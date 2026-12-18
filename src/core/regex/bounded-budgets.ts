// SPDX-License-Identifier: Apache-2.0
/**
 * Bounded quantifier counter budgets across alternations, nested loops (F-4b unconditional outer
 * bridged-var tracking), and sequences.
 */

import { SIGMA_ERROR_CODES, SigmaError } from '../errors.js';
import { summarizeBoundedSequence } from './bounded-sequence.js';
import {
  canMaskBridgeNode,
  capLeadingBridgedVars,
  capSipserTargets,
  capTrailingBridgedVars,
  computeCombinedBridgePeriod,
  computeItemLiteralStride,
} from './literal-bridge.js';
import {
  intervalKey,
  maskHasBothKinds,
  masksOverlap,
  mergeNullableMasks,
  orMaskInto,
  orMasks,
} from './minterm.js';
import {
  type AstNode,
  type BoundedSummary,
  capBoundedWork,
  isAstStartAnchored,
  type LeadingBridgedVar,
  MAX_ANCHORED_SPLIT_PRODUCT,
  MAX_BOUNDED_REPEAT_MAX,
  MAX_BOUNDED_VARIABLE_SPAN,
  MAX_EXPANDED_NFA_ATOMS,
  MAX_NESTED_BOUNDED_REPETITIONS,
  MAX_SINGLE_BOUNDED_REPEAT,
  MAX_UNANCHORED_SPLIT_PRODUCT,
  type MintermPartition,
  powBounded,
  type SipserBoundedTarget,
  type TrailingBridgedVar,
} from './types.js';

/** Summary metrics produced by {@link assertBoundedCounterBudgets}. */
export interface BoundedBudgetResult {
  readonly boundedVarSpan: number;
  readonly boundedRepeats: number;
  readonly expandedAtoms: number;
  readonly hasFiniteAmbiguity: boolean;
  readonly prefixStride: number;
}

function unwrapBoundedChild(astNode: AstNode): AstNode {
  let cur = astNode;
  while (true) {
    if (cur.kind === 'capture') { cur = cur.child; continue; }
    if (cur.kind === 'seq' && cur.items.length === 1) { cur = cur.items[0]!; continue; }
    if (cur.kind === 'alt' && cur.branches.length === 1) { cur = cur.branches[0]!; continue; }
    return cur;
  }
}

function isPureSingleClassBranch(astNode: AstNode): boolean {
  const core = unwrapBoundedChild(astNode);
  if (core.kind === 'class') return true;
  return core.kind === 'alt' && core.branches.length >= 1 && core.branches.every(isPureSingleClassBranch);
}

function hasNestedNonSingleClassAlt(astNode: AstNode): boolean {
  const core = unwrapBoundedChild(astNode);
  switch (core.kind) {
    case 'empty':
    case 'assert':
    case 'class':
      return false;
    case 'capture':
    case 'repeat':
      return hasNestedNonSingleClassAlt(core.child);
    case 'seq':
      return core.items.some(hasNestedNonSingleClassAlt);
    case 'alt':
      if (core.branches.length >= 2 && !core.branches.every(isPureSingleClassBranch)) {
        return true;
      }
      return core.branches.some(hasNestedNonSingleClassAlt);
  }
}

function failReDoS(msg: string): never {
  throw new SigmaError(SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED, msg);
}

function zeroSummary(
  mask: Uint32Array,
  expandedAtoms: number,
  trailingWordAssert = false,
  trailingMlAssert = false,
): BoundedSummary {
  return {
    canMatchEmpty: expandedAtoms === 0,
    hasUnbounded: false,
    unboundedLastMask: null,
    firstMask: mask,
    lastMask: mask,
    isVariableBounded: false,
    splitFactor: 1,
    varEntryMask: null,
    varLastMask: null,
    boundedVarSpan: 0,
    boundedRepeats: 0,
    expandedAtoms,
    hasFiniteAmbiguity: false,
    sipserRepeatMax: 0,
    sipserTargets: [],
    isSingleCharFixed: expandedAtoms === 1,
    trailingWordAssert,
    trailingMlAssert,
    leadingBridgedVars: [],
    trailingBridgedVars: [],
    prefixStride: 1,
  };
}

function checkAltOverlapBudget(
  branchSums: readonly BoundedSummary[],
  overlapLimit: number,
  partition: MintermPartition,
  predWords: number,
): { readonly maxVarSpan: number; readonly maxQuantRepeats: number } {
  const quantBranches = branchSums.filter((bs) => bs.boundedVarSpan > 0 || bs.boundedRepeats > 0);
  if (quantBranches.length < 2) return { maxVarSpan: 0, maxQuantRepeats: 0 };

  let emptyVarCount = 0;
  let emptyVarSpan = 0;
  let emptyQuantCount = 0;
  let emptyQuantRepeats = 0;
  const anyQuantFirstMask = new Uint32Array(predWords);
  const nonEmpty: BoundedSummary[] = [];
  for (const bs of quantBranches) {
    if (bs.canMatchEmpty) {
      if (bs.boundedVarSpan > 0) {
        emptyVarCount += 1;
        emptyVarSpan = capBoundedWork(emptyVarSpan + bs.boundedVarSpan);
      }
      if (bs.boundedRepeats > 0) {
        emptyQuantCount += 1;
        emptyQuantRepeats = capBoundedWork(emptyQuantRepeats + bs.boundedRepeats);
      }
    } else {
      orMaskInto(anyQuantFirstMask, bs.firstMask, predWords);
      nonEmpty.push(bs);
    }
  }
  let maxVarSpan = emptyVarCount >= 2 ? emptyVarSpan : 0;
  let maxQuantRepeats = emptyQuantCount >= 2 ? emptyQuantRepeats : 0;
  if (maxVarSpan > overlapLimit || maxQuantRepeats > overlapLimit) {
    failReDoS('Parallel overlapping bounded-variable alternation exceeds safe ambiguity budget');
  }

  if (nonEmpty.length > 0) {
    for (let c = 0; c < partition.numRuntimeClasses; c += 1) {
      const w = c >>> 5;
      const bit = (1 << (c & 31)) >>> 0;
      if ((anyQuantFirstMask[w]! & bit) === 0) continue;
      let varCount = emptyVarCount;
      let varSpan = emptyVarSpan;
      let quantCount = emptyQuantCount;
      let quantRepeats = emptyQuantRepeats;
      for (const bs of nonEmpty) {
        if ((bs.firstMask[w]! & bit) !== 0) {
          if (bs.boundedVarSpan > 0) {
            varCount += 1;
            varSpan = capBoundedWork(varSpan + bs.boundedVarSpan);
          }
          if (bs.boundedRepeats > 0) {
            quantCount += 1;
            quantRepeats = capBoundedWork(quantRepeats + bs.boundedRepeats);
          }
        }
      }
      if (varCount >= 2 && varSpan > maxVarSpan) maxVarSpan = varSpan;
      if (quantCount >= 2 && quantRepeats > maxQuantRepeats) maxQuantRepeats = quantRepeats;
      if (maxVarSpan > overlapLimit || maxQuantRepeats > overlapLimit) {
        failReDoS('Parallel overlapping bounded-variable alternation exceeds safe ambiguity budget');
      }
    }
  }
  return { maxVarSpan, maxQuantRepeats };
}

/**
 * Enforces finite quantifier budgets across `astNode`, rejecting exponential finite nesting,
 * overlapping variable alternations, and unanchored Sipser exponential-DFA repetitions.
 */
export function assertBoundedCounterBudgets(
  astNode: AstNode,
  partition: MintermPartition,
  isStartAnchored: boolean,
  allowRootPrefixStride = true,
): BoundedBudgetResult {
  const predWords = partition.predWords;
  const predBits = partition.predClassBits;
  const emptyMask = new Uint32Array(predWords);
  const pidMaskCache: (Uint32Array | undefined)[] = [];
  let nextLeadId = 1;

  const getPidMask = (pid: number): Uint32Array => {
    let m = pidMaskCache[pid];
    if (m === undefined) {
      m = predBits.subarray(pid * predWords, (pid + 1) * predWords);
      pidMaskCache[pid] = m;
    }
    return m;
  };

  const summarize = (cur: AstNode, anchored: boolean, allowStride: boolean): BoundedSummary => {
    switch (cur.kind) {
      case 'empty':
        return zeroSummary(emptyMask, 0);
      case 'assert':
        return zeroSummary(
          emptyMask,
          0,
          cur.assertKind === 'word' || cur.assertKind === 'non_word',
          (cur.assertKind === 'start' || cur.assertKind === 'end') && cur.multiline,
        );
      case 'class':
        return zeroSummary(getPidMask(partition.predIntervalKeys.get(intervalKey(cur.intervals)) ?? 0), 1);
      case 'capture':
        return summarize(cur.child, anchored, allowStride);
      case 'seq':
        return summarizeBoundedSequence(cur, anchored, allowStride, partition, getPidMask, emptyMask, summarize);
      case 'alt': {
        const branchSums = cur.branches.map((b) => summarize(b, anchored, allowStride));
        const firstMask = new Uint32Array(predWords);
        const lastMask = new Uint32Array(predWords);
        const seenBranchFirstMask = new Uint32Array(predWords);
        let canMatchEmpty = false;
        let hasUnbounded = false;
        let altUnboundedLastMask: Uint32Array | null = null;
        let isVariableBounded = false;
        let splitFactor = 1;
        let varEntryMask: Uint32Array | null = null;
        let varLastMask: Uint32Array | null = null;
        let altBoundedRepeats = 0;
        let altExpandedAtoms = 0;
        let maxBranchVarSpan = 0;
        let altFiniteAmbiguity = false;
        let sipserRepeatMax = 0;
        const sipserAll: SipserBoundedTarget[] = [];
        const leadingAll: LeadingBridgedVar[] = [];
        const trailingAll: TrailingBridgedVar[] = [];

        for (const bs of branchSums) {
          orMaskInto(firstMask, bs.firstMask, predWords);
          orMaskInto(lastMask, bs.lastMask, predWords);
          if (bs.canMatchEmpty) canMatchEmpty = true;
          if (bs.hasUnbounded) hasUnbounded = true;
          if (bs.unboundedLastMask !== null) {
            altUnboundedLastMask = mergeNullableMasks(altUnboundedLastMask, bs.unboundedLastMask, predWords);
          }
          if (bs.hasFiniteAmbiguity) altFiniteAmbiguity = true;
          if (branchSums.length >= 2) {
            if (bs.canMatchEmpty || masksOverlap(seenBranchFirstMask, bs.firstMask, predWords)) {
              altFiniteAmbiguity = true;
            }
            orMaskInto(seenBranchFirstMask, bs.firstMask, predWords);
          }
          if (bs.isVariableBounded) {
            isVariableBounded = true;
            if (bs.splitFactor > splitFactor) splitFactor = bs.splitFactor;
            if (bs.varEntryMask !== null) {
              varEntryMask ??= new Uint32Array(predWords);
              orMaskInto(varEntryMask, bs.varEntryMask, predWords);
            }
            if (bs.varLastMask !== null) {
              varLastMask ??= new Uint32Array(predWords);
              orMaskInto(varLastMask, bs.varLastMask, predWords);
            }
          }
          altBoundedRepeats = capBoundedWork(altBoundedRepeats + bs.boundedRepeats);
          altExpandedAtoms = capBoundedWork(altExpandedAtoms + bs.expandedAtoms);
          if (bs.boundedVarSpan > maxBranchVarSpan) maxBranchVarSpan = bs.boundedVarSpan;
          if (bs.sipserRepeatMax > sipserRepeatMax) sipserRepeatMax = bs.sipserRepeatMax;
          sipserAll.push(...bs.sipserTargets);
          leadingAll.push(...bs.leadingBridgedVars);
          trailingAll.push(...bs.trailingBridgedVars);
        }

        if (altBoundedRepeats > MAX_BOUNDED_REPEAT_MAX) {
          failReDoS(`Alternation finite regex repetition count (${altBoundedRepeats}) exceeds safe limit (${MAX_BOUNDED_REPEAT_MAX})`);
        }
        if (altExpandedAtoms > MAX_EXPANDED_NFA_ATOMS) {
          failReDoS(`Alternation expanded regex NFA atom count (${altExpandedAtoms}) exceeds safe limit (${MAX_EXPANDED_NFA_ATOMS})`);
        }
        const altAnchored = anchored || (cur.branches.length > 0 && cur.branches.every((b) => isAstStartAnchored(b)));
        const { maxVarSpan } = checkAltOverlapBudget(
          branchSums,
          altAnchored ? MAX_BOUNDED_REPEAT_MAX : MAX_BOUNDED_VARIABLE_SPAN,
          partition,
          predWords,
        );

        return {
          canMatchEmpty,
          hasUnbounded,
          unboundedLastMask: altUnboundedLastMask,
          firstMask,
          lastMask,
          isVariableBounded,
          splitFactor,
          varEntryMask,
          varLastMask,
          boundedVarSpan: Math.max(maxBranchVarSpan, maxVarSpan),
          boundedRepeats: altBoundedRepeats,
          expandedAtoms: altExpandedAtoms,
          hasFiniteAmbiguity: altFiniteAmbiguity,
          sipserRepeatMax: hasUnbounded ? Number.POSITIVE_INFINITY : sipserRepeatMax,
          sipserTargets: capSipserTargets(sipserAll, predWords),
          isSingleCharFixed: cur.branches.length > 0 && branchSums.every((bs) => bs.isSingleCharFixed),
          trailingWordAssert: branchSums.some((bs) => bs.trailingWordAssert),
          trailingMlAssert: branchSums.some((bs) => bs.trailingMlAssert),
          leadingBridgedVars: capLeadingBridgedVars(leadingAll, predWords),
          trailingBridgedVars: capTrailingBridgedVars(trailingAll, predWords),
          prefixStride: 1,
        };
      }
      case 'repeat': {
        if (cur.max < Number.POSITIVE_INFINITY) {
          if (cur.max > MAX_SINGLE_BOUNDED_REPEAT) {
            failReDoS(`Finite regex repetition count (${cur.max}) exceeds safe limit (${MAX_SINGLE_BOUNDED_REPEAT})`);
          }
          if (cur.max > cur.min && cur.max - cur.min > MAX_BOUNDED_VARIABLE_SPAN) {
            failReDoS(`Bounded variable regex quantifier span (${cur.max - cur.min}) exceeds safe limit (${MAX_BOUNDED_VARIABLE_SPAN})`);
          }
        } else if (cur.min > MAX_EXPANDED_NFA_ATOMS) {
          failReDoS(`Unbounded regex repetition minimum (${cur.min}) exceeds safe limit (${MAX_EXPANDED_NFA_ATOMS})`);
        }
        const childSum = summarize(cur.child, false, false);
        if (cur.max === 0) return zeroSummary(emptyMask, 0);

        const isBounded = cur.max < Number.POSITIVE_INFINITY && cur.max >= 1;
        const expandedAtoms =
          cur.max < Number.POSITIVE_INFINITY
            ? capBoundedWork(Math.max(1, childSum.expandedAtoms) * cur.max)
            : capBoundedWork(Math.max(1, childSum.expandedAtoms) * Math.max(1, cur.min));
        if (expandedAtoms > MAX_EXPANDED_NFA_ATOMS) {
          failReDoS(`Expanded regex NFA atom count (${expandedAtoms}) exceeds safe limit (${MAX_EXPANDED_NFA_ATOMS})`);
        }
        let nodeBoundedVarSpan = childSum.boundedVarSpan;
        let nodeBoundedRepeats = childSum.boundedRepeats;
        if (isBounded) {
          const selfVarSpan = cur.max > cur.min ? cur.max - cur.min : 0;
          nodeBoundedVarSpan = capBoundedWork(
            selfVarSpan + (childSum.boundedVarSpan > 0 ? childSum.boundedVarSpan * cur.max : 0),
          );
          nodeBoundedRepeats =
            childSum.boundedRepeats > 0 ? capBoundedWork(childSum.boundedRepeats * cur.max) : cur.max;
          if (cur.max >= 2 && childSum.boundedRepeats > 0 && nodeBoundedRepeats > MAX_NESTED_BOUNDED_REPETITIONS) {
            failReDoS(`Nested bounded regex repetition count (${nodeBoundedRepeats}) exceeds safe limit (${MAX_NESTED_BOUNDED_REPETITIONS})`);
          }
          if (nodeBoundedRepeats > MAX_BOUNDED_REPEAT_MAX) {
            failReDoS(`Cumulative finite regex repetition count (${nodeBoundedRepeats}) exceeds safe limit (${MAX_BOUNDED_REPEAT_MAX})`);
          }
          if (!anchored && cur.max >= 2 && nodeBoundedRepeats >= 64) {
            if (hasNestedNonSingleClassAlt(cur.child)) {
              failReDoS('Unanchored exponential-DFA bounded alternation repetition detected in regex');
            }
            const hasSelfOverlappingSeq = (curAst: AstNode): boolean => {
              const core = unwrapBoundedChild(curAst);
              switch (core.kind) {
                case 'empty':
                case 'assert':
                case 'class':
                  return false;
                case 'capture':
                case 'repeat':
                  return hasSelfOverlappingSeq(core.child);
                case 'alt':
                  return core.branches.some(hasSelfOverlappingSeq);
                case 'seq': {
                  const subSums = core.items.map((it) => summarize(it, false, false));
                  for (let si = 1; si < subSums.length; si += 1) {
                    const prevS = subSums[si - 1]!;
                    const curS = subSums[si]!;
                    if (
                      (prevS.trailingWordAssert &&
                        maskHasBothKinds(curS.firstMask, partition.clsIsWord, partition.numRuntimeClasses)) ||
                      (prevS.trailingMlAssert &&
                        maskHasBothKinds(curS.firstMask, partition.clsIsLineTerm, partition.numRuntimeClasses))
                    ) {
                      return true;
                    }
                    if (
                      computeItemLiteralStride(core.items[si - 1]!) <= 3 &&
                      masksOverlap(prevS.lastMask, curS.firstMask, predWords)
                    ) {
                      const absorbMask = prevS.isSingleCharFixed ? prevS.lastMask : null;
                      for (let w = 0; w < predWords; w += 1) {
                        const absW = absorbMask !== null ? absorbMask[w]! : 0;
                        if ((curS.firstMask[w]! & ~absW) !== 0) return true;
                      }
                    }
                  }
                  return core.items.some(hasSelfOverlappingSeq);
                }
              }
            };
            if (hasSelfOverlappingSeq(cur.child)) {
              failReDoS('Unanchored exponential-DFA bounded sequence repetition detected in regex');
            }
          }
        }

        const limit = anchored ? MAX_ANCHORED_SPLIT_PRODUCT : MAX_UNANCHORED_SPLIT_PRODUCT;
        if (
          isBounded &&
          cur.max >= 2 &&
          childSum.isVariableBounded &&
          childSum.splitFactor >= 2 &&
          ((childSum.varLastMask !== null && masksOverlap(childSum.varLastMask, childSum.firstMask, predWords)) ||
            (childSum.varEntryMask !== null && masksOverlap(childSum.varEntryMask, childSum.firstMask, predWords))) &&
          Math.pow(childSum.splitFactor, cur.max) > limit
        ) {
          failReDoS('Nested overlapping bounded-variable quantifiers exceed safe ambiguity budget');
        }

        let loopBoundaryOverlap = false;
        const loopExtraTrail = new Map<number, { prod: number; len: number }>();
        const loopExtraLead = new Map<number, { prod: number; len: number }>();
        if (isBounded && cur.max >= 2 && childSum.trailingBridgedVars.length > 0 && childSum.leadingBridgedVars.length > 0) {
          for (let ti = 0; ti < childSum.trailingBridgedVars.length; ti += 1) {
            const trail = childSum.trailingBridgedVars[ti]!;
            for (const lead of childSum.leadingBridgedVars) {
              if (!lead.prefixBridgeNodes.every((m) => canMaskBridgeNode(trail.varBodyMask, m, partition, getPidMask))) continue;
              if (!masksOverlap(trail.varBodyMask, lead.firstMask, predWords)) continue;
              const bridgePeriod = computeCombinedBridgePeriod(
                trail.sepLiteralCodes,
                trail.sepAcceptingLiteralPrefix,
                trail.sepFoldedMask,
                trail.sepUnboundedLastMask,
                lead,
                predWords,
              );
              const bridgedSplit = Math.floor(trail.selfSpan / bridgePeriod) + 1;
              if (bridgedSplit < 2) continue;

              loopBoundaryOverlap = true;
              const perIterStep = capBoundedWork(trail.prefixProd * bridgedSplit);
              const loopProd = capBoundedWork(powBounded(perIterStep, cur.max - 1) * lead.maxSubChainProd);
              if (loopProd > limit) {
                failReDoS('Repeated group loop-boundary overlapping bounded quantifiers exceed safe budget');
              }
              const extraPrefixProd = capBoundedWork(powBounded(perIterStep, cur.max - 1) * trail.prefixProd);
              const extraPrefixLen = capBoundedWork((cur.max - 1) * trail.prefixChainLen + trail.prefixChainLen);
              const prevT = loopExtraTrail.get(ti);
              if (prevT === undefined || extraPrefixProd > prevT.prod) loopExtraTrail.set(ti, { prod: extraPrefixProd, len: extraPrefixLen });
              const prevL = loopExtraLead.get(lead.leadId);
              if (prevL === undefined || loopProd > prevL.prod) {
                loopExtraLead.set(lead.leadId, { prod: loopProd, len: capBoundedWork((cur.max - 1) * trail.prefixChainLen + lead.chainLen) });
              }
            }
          }
        }

        const selfVariable = isBounded && cur.max > cur.min;
        const selfSplit = selfVariable ? cur.max - cur.min + 1 : 1;
        const outLeading: LeadingBridgedVar[] = [];
        const outTrailing: TrailingBridgedVar[] = [];
        if (isBounded) {
          for (const lead of childSum.leadingBridgedVars) {
            const extra = loopExtraLead.get(lead.leadId);
            outLeading.push(
              extra === undefined || extra.prod <= lead.maxSubChainProd
                ? lead
                : { ...lead, maxSubChainProd: extra.prod, chainLen: Math.max(lead.chainLen, extra.len) },
            );
          }
          let outerLeadId: number | null = null;
          if (selfVariable) {
            outerLeadId = nextLeadId++;
            outLeading.push({
              leadId: outerLeadId,
              varBodyMask: orMasks(childSum.firstMask, childSum.lastMask, predWords),
              firstMask: childSum.firstMask,
              maxSubChainProd: selfSplit,
              chainLen: 1,
              prefixBridgeNodes: [],
              prefixLiteralCodes: [],
              prefixAcceptingLiteralPrefix: true,
              prefixFoldedMask: 0,
              prefixUnboundedLastMask: null,
            });
          }
          for (let ti = 0; ti < childSum.trailingBridgedVars.length; ti += 1) {
            const trail = childSum.trailingBridgedVars[ti]!;
            const extra = loopExtraTrail.get(ti);
            outTrailing.push(
              extra === undefined || extra.prod <= trail.prefixProd
                ? trail
                : { ...trail, prefixProd: extra.prod, prefixChainLen: Math.max(trail.prefixChainLen, extra.len) },
            );
          }
          if (selfVariable) {
            const bodyMask = childSum.boundedVarSpan > 0 ? childSum.lastMask : orMasks(childSum.lastMask, childSum.firstMask, predWords);
            outTrailing.push({
              varBodyMask: bodyMask,
              selfSpan: cur.max - cur.min,
              prefixProd: 1,
              prefixChainLen: 1,
              sepLiteralCodes: [],
              sepAcceptingLiteralPrefix: true,
              sepFoldedMask: 0,
              sepUnboundedLastMask: null,
              fromLeads: [{ leadId: outerLeadId ?? nextLeadId++, factor: 1, len: 1 }],
            });
          }
        }

        const repeatSelfOverlap =
          cur.max >= 2 &&
          (childSum.canMatchEmpty ||
            loopBoundaryOverlap ||
            (childSum.varLastMask !== null && masksOverlap(childSum.varLastMask, childSum.firstMask, predWords)) ||
            (childSum.varEntryMask !== null && masksOverlap(childSum.varEntryMask, childSum.firstMask, predWords)));

        const repeatSipserTargets: SipserBoundedTarget[] = [];
        if (isBounded || cur.max === Number.POSITIVE_INFINITY) {
          for (const t of childSum.sipserTargets) {
            repeatSipserTargets.push({
              firstMask: t.firstMask,
              maxRep: isBounded ? capBoundedWork(t.maxRep * cur.max) : t.maxRep,
              expandedAtoms: isBounded ? capBoundedWork(t.expandedAtoms * cur.max) : t.expandedAtoms,
              canMatchEmpty: cur.min === 0 || t.canMatchEmpty,
            });
          }
          if (isBounded && !childSum.hasUnbounded && (cur.max >= 2 || expandedAtoms >= 2)) {
            repeatSipserTargets.push({
              firstMask: childSum.firstMask,
              maxRep: capBoundedWork(cur.max * Math.max(1, childSum.sipserRepeatMax)),
              expandedAtoms,
              canMatchEmpty: cur.min === 0 || childSum.canMatchEmpty,
            });
          }
        }

        return {
          canMatchEmpty: cur.min === 0 || childSum.canMatchEmpty,
          hasUnbounded: cur.max === Number.POSITIVE_INFINITY || childSum.hasUnbounded,
          unboundedLastMask: cur.max === Number.POSITIVE_INFINITY
            ? mergeNullableMasks(childSum.unboundedLastMask, childSum.lastMask, predWords) : childSum.unboundedLastMask,
          firstMask: childSum.firstMask, lastMask: childSum.lastMask,
          isVariableBounded: selfVariable || (isBounded && childSum.isVariableBounded),
          splitFactor: selfVariable ? selfSplit : isBounded ? childSum.splitFactor : 1,
          varEntryMask: selfVariable ? childSum.firstMask : isBounded ? childSum.varEntryMask : null,
          varLastMask: selfVariable ? childSum.lastMask : isBounded ? childSum.varLastMask : null,
          boundedVarSpan: nodeBoundedVarSpan, boundedRepeats: nodeBoundedRepeats, expandedAtoms,
          hasFiniteAmbiguity: childSum.hasFiniteAmbiguity || repeatSelfOverlap,
          sipserRepeatMax: cur.max === Number.POSITIVE_INFINITY || childSum.hasUnbounded
            ? Number.POSITIVE_INFINITY : capBoundedWork(cur.max * Math.max(1, childSum.sipserRepeatMax)),
          sipserTargets: capSipserTargets(repeatSipserTargets, predWords),
          isSingleCharFixed: cur.min === 1 && cur.max === 1 && childSum.isSingleCharFixed,
          trailingWordAssert: childSum.trailingWordAssert, trailingMlAssert: childSum.trailingMlAssert,
          leadingBridgedVars: capLeadingBridgedVars(outLeading, predWords),
          trailingBridgedVars: capTrailingBridgedVars(outTrailing, predWords),
          prefixStride: 1,
        };
      }
    }
  };

  const root = summarize(astNode, isStartAnchored, allowRootPrefixStride);
  if (root.boundedRepeats > MAX_BOUNDED_REPEAT_MAX) {
    failReDoS(`Cumulative finite regex repetition count (${root.boundedRepeats}) exceeds safe limit (${MAX_BOUNDED_REPEAT_MAX})`);
  }
  if (root.expandedAtoms > MAX_EXPANDED_NFA_ATOMS) {
    failReDoS(`Expanded regex NFA atom count (${root.expandedAtoms}) exceeds safe limit (${MAX_EXPANDED_NFA_ATOMS})`);
  }
  return {
    boundedVarSpan: root.boundedVarSpan,
    boundedRepeats: root.boundedRepeats,
    expandedAtoms: root.expandedAtoms,
    hasFiniteAmbiguity: root.hasFiniteAmbiguity,
    prefixStride: root.prefixStride,
  };
}
