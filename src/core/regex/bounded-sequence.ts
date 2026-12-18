// SPDX-License-Identifier: Apache-2.0
/**
 * Sequence summarization for bounded-counter budgets with F-4a keep-31+1 conservative
 * trail/origin merges (`MERGED_ORIGIN_ID = -1`), F-4c Layer 3.2 `prefixStride`, and
 * F-4c Layer 3.3 Sipser exponential-DFA structural guard.
 */

import { SIGMA_ERROR_CODES, SigmaError } from '../errors.js';
import {
  canMaskBridgeNode,
  capLeadContributions,
  capLeadingBridgedVars,
  capSipserTargets,
  capTrailingBridgedVars,
  computeCombinedBridgePeriod,
  computeItemLiteralStride,
  computeSeqPrefixStride,
  extractLeadingLiteralPrefix,
} from './literal-bridge.js';
import {
  intervalKey,
  maskHasBothKinds,
  masksOverlap,
  mergeNullableMasks,
  orMaskInto,
} from './minterm.js';
import {
  type AstNode,
  type BoundedSummary,
  capBoundedWork,
  isAstStartAnchored,
  type LeadingBridgedVar,
  MAX_ANCHORED_SPLIT_PRODUCT,
  MAX_BOUNDED_REPEAT_MAX,
  MAX_BRIDGED_VAR_ENTRIES,
  MAX_EXPANDED_NFA_ATOMS,
  MAX_LITERAL_BRIDGE_LEN,
  MAX_UNANCHORED_SPLIT_PRODUCT,
  MERGED_ORIGIN_ID,
  MIN_SIPSER_REPEAT_GUARD,
  type MintermPartition,
  type SipserBoundedTarget,
  type TrailingBridgedVar,
} from './types.js';

interface MutableLeadRecord {
  readonly leadId: number;
  readonly varBodyMask: Uint32Array;
  readonly firstMask: Uint32Array;
  maxSubChainProd: number;
  chainLen: number;
  readonly prefixBridgeNodes: readonly AstNode[];
  readonly prefixLiteralCodes: readonly number[];
  readonly prefixAcceptingLiteralPrefix: boolean;
  readonly prefixFoldedMask: number;
  readonly prefixUnboundedLastMask: Uint32Array | null;
}

interface OriginLeadEntry {
  readonly leadRecordIdx: number;
  readonly factorFromLead: number;
  readonly lenFromLead: number;
}

interface ActiveTrailEntry {
  readonly varBodyMask: Uint32Array;
  readonly selfSpan: number;
  readonly prefixProd: number;
  readonly prefixChainLen: number;
  readonly startsAtFirstVar: boolean;
  readonly sepLiteralCodes: readonly number[];
  readonly sepAcceptingLiteralPrefix: boolean;
  readonly sepFoldedMask: number;
  readonly sepUnboundedLastMask: Uint32Array | null;
  readonly originLeads: readonly OriginLeadEntry[];
}

function capOriginLeads(entries: readonly OriginLeadEntry[]): OriginLeadEntry[] {
  const byIdx = new Map<number, { factorFromLead: number; lenFromLead: number }>();
  for (const e of entries) {
    const prev = byIdx.get(e.leadRecordIdx);
    if (prev === undefined) byIdx.set(e.leadRecordIdx, { factorFromLead: e.factorFromLead, lenFromLead: e.lenFromLead });
    else {
      if (e.factorFromLead > prev.factorFromLead) prev.factorFromLead = e.factorFromLead;
      if (e.lenFromLead > prev.lenFromLead) prev.lenFromLead = e.lenFromLead;
    }
  }
  const all = Array.from(byIdx, ([leadRecordIdx, info]) => ({ leadRecordIdx, ...info }));
  if (all.length <= MAX_BRIDGED_VAR_ENTRIES) return all;
  let mergedF = 0;
  let mergedL = 0;
  const concrete: OriginLeadEntry[] = [];
  for (const item of all) {
    if (item.leadRecordIdx === MERGED_ORIGIN_ID) {
      mergedF = Math.max(mergedF, item.factorFromLead);
      mergedL = Math.max(mergedL, item.lenFromLead);
    } else concrete.push(item);
  }
  concrete.sort((a, b) => b.factorFromLead - a.factorFromLead || b.lenFromLead - a.lenFromLead);
  const keep = MAX_BRIDGED_VAR_ENTRIES - 1;
  const head = concrete.slice(0, keep);
  for (let i = keep; i < concrete.length; i += 1) {
    mergedF = Math.max(mergedF, concrete[i]!.factorFromLead);
    mergedL = Math.max(mergedL, concrete[i]!.lenFromLead);
  }
  head.push({ leadRecordIdx: MERGED_ORIGIN_ID, factorFromLead: mergedF, lenFromLead: mergedL });
  return head;
}

function capActiveTrails(entries: readonly ActiveTrailEntry[], predWords: number): ActiveTrailEntry[] {
  if (entries.length <= MAX_BRIDGED_VAR_ENTRIES) return [...entries];
  const sorted = [...entries].sort(
    (a, b) => b.prefixProd * (b.selfSpan + 1) - a.prefixProd * (a.selfSpan + 1) || b.prefixChainLen - a.prefixChainLen,
  );
  const keep = MAX_BRIDGED_VAR_ENTRIES - 1;
  const head = sorted.slice(0, keep);
  const varBodyMask = new Uint32Array(predWords);
  let selfSpan = 0;
  let prefixProd = 0;
  let prefixChainLen = 0;
  let startsAtFirstVar = true;
  let sepUnboundedLastMask: Uint32Array | null = null;
  const origs: OriginLeadEntry[] = [];
  for (let i = keep; i < sorted.length; i += 1) {
    const e = sorted[i]!;
    orMaskInto(varBodyMask, e.varBodyMask, predWords);
    selfSpan = Math.max(selfSpan, e.selfSpan);
    prefixProd = Math.max(prefixProd, e.prefixProd);
    prefixChainLen = Math.max(prefixChainLen, e.prefixChainLen);
    if (!e.startsAtFirstVar) startsAtFirstVar = false;
    if (e.sepUnboundedLastMask !== null) sepUnboundedLastMask = mergeNullableMasks(sepUnboundedLastMask, e.sepUnboundedLastMask, predWords);
    origs.push(...e.originLeads);
  }
  head.push({
    varBodyMask,
    selfSpan,
    prefixProd,
    prefixChainLen,
    startsAtFirstVar,
    sepLiteralCodes: [],
    sepAcceptingLiteralPrefix: false,
    sepFoldedMask: 0,
    sepUnboundedLastMask,
    originLeads: capOriginLeads(origs),
  });
  return head;
}

function isFixedLiteralSummary(s: BoundedSummary): boolean {
  return (
    s.boundedRepeats === 0 &&
    s.expandedAtoms <= 16 &&
    !s.isVariableBounded &&
    !s.hasUnbounded &&
    s.boundedVarSpan === 0 &&
    !s.canMatchEmpty
  );
}

function checkSipserForSeq(
  seqAnchored: boolean,
  items: readonly AstNode[],
  sums: readonly BoundedSummary[],
  leadingLitCount: number,
  leadingStride: number,
  partition: MintermPartition,
): void {
  const predWords = partition.predWords;
  let sawUnbounded = false;
  for (let j = 0; j < sums.length; j += 1) {
    const qj = sums[j]!;
    if ((!seqAnchored || sawUnbounded) && qj.sipserTargets.length > 0) {
      for (const target of qj.sipserTargets) {
        if (target.maxRep < MIN_SIPSER_REPEAT_GUARD && target.expandedAtoms < MIN_SIPSER_REPEAT_GUARD) continue;
        for (let k = j - 1; k >= 0; k -= 1) {
          const pk = sums[k]!;
          if (
            (pk.trailingWordAssert &&
              maskHasBothKinds(target.firstMask, partition.clsIsWord, partition.numRuntimeClasses)) ||
            (pk.trailingMlAssert &&
              maskHasBothKinds(target.firstMask, partition.clsIsLineTerm, partition.numRuntimeClasses))
          ) {
            throw new SigmaError(
              SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
              'Assertion-prefixed Sipser exponential-DFA bounded repetition detected in regex',
            );
          }
          let absorbed = false;
          let hasMask = false;
          for (let w = 0; w < predWords; w += 1) {
            if (pk.lastMask[w]! !== 0) { hasMask = true; break; }
          }
          if (hasMask) {
            const isSafeBoundedTrailingZeroMin =
              pk.hasUnbounded && target.canMatchEmpty && target.maxRep <= 64 && k > 0;
            if (!isSafeBoundedTrailingZeroMin) {
              let pStride = pk.hasUnbounded
                ? 1
                : k < leadingLitCount && !sawUnbounded
                  ? Math.max(leadingStride, computeItemLiteralStride(items[k]!))
                  : computeItemLiteralStride(items[k]!);
              if (!pk.hasUnbounded && !sawUnbounded && isFixedLiteralSummary(pk)) {
                let runStart = k;
                while (runStart > 0 && isFixedLiteralSummary(sums[runStart - 1]!)) {
                  runStart -= 1;
                }
                if (runStart < k) {
                  pStride = Math.max(
                    pStride,
                    computeSeqPrefixStride(items.slice(runStart, k + 1), k + 1 - runStart),
                  );
                }
              }
              if (
                (pStride <= 3 || target.maxRep > 128 || target.expandedAtoms > 128) &&
                masksOverlap(pk.lastMask, target.firstMask, predWords)
              ) {
                const absorbMask = pk.hasUnbounded
                  ? pk.unboundedLastMask
                  : pk.isSingleCharFixed && !qj.hasUnbounded
                    ? pk.lastMask
                    : null;
                for (let w = 0; w < predWords; w += 1) {
                  const absW = absorbMask !== null ? absorbMask[w]! : 0;
                  if ((target.firstMask[w]! & ~absW) !== 0) {
                    throw new SigmaError(
                      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
                      'Unanchored Sipser exponential-DFA bounded repetition detected in regex',
                    );
                  }
                }
                if (!pk.hasUnbounded && pk.isSingleCharFixed && !qj.hasUnbounded) absorbed = true;
              }
            }
          }
          if (!pk.canMatchEmpty && !absorbed) break;
        }
      }
    }
    if (qj.hasUnbounded) sawUnbounded = true;
  }
}

function isZeroWidthStartAnchor(astNode: AstNode): boolean {
  if (astNode.kind === 'empty') return true;
  if (astNode.kind === 'assert') return astNode.assertKind === 'start' && !astNode.multiline;
  return astNode.kind === 'capture' && isZeroWidthStartAnchor(astNode.child);
}

/** Summarizes a `seq` AST node across F-4a bridged tracking, Layer 3.2 stride, and Layer 3.3 Sipser. */
export function summarizeBoundedSequence(
  seqNode: AstNode & { readonly kind: 'seq' },
  anchored: boolean,
  allowPrefixStride: boolean,
  partition: MintermPartition,
  getPidMask: (pid: number) => Uint32Array,
  _emptyMask: Uint32Array,
  summarizeChild: (astNode: AstNode, childAnchored: boolean, childStride: boolean) => BoundedSummary,
): BoundedSummary {
  const predWords = partition.predWords;
  const seqAnchored = anchored || isAstStartAnchored(seqNode);
  let stillAtAnchoredStart = seqAnchored;
  const sums: BoundedSummary[] = [];
  for (let idx = 0; idx < seqNode.items.length; idx += 1) {
    const item = seqNode.items[idx]!;
    sums.push(summarizeChild(item, stillAtAnchoredStart, allowPrefixStride && idx === 0));
    if (!isZeroWidthStartAnchor(item)) stillAtAnchoredStart = false;
  }

  const firstVarIdx = sums.findIndex(
    (s) => s.isVariableBounded || s.hasUnbounded || s.boundedVarSpan > 0 || s.leadingBridgedVars.length > 0 || s.trailingBridgedVars.length > 0,
  );
  let fixedLitLimit = 0;
  for (let k = 0; k < sums.length; k += 1) {
    if (!isFixedLiteralSummary(sums[k]!)) break;
    fixedLitLimit = k + 1;
  }
  const rootPrefixStride = allowPrefixStride && !seqAnchored && fixedLitLimit > 0 ? computeSeqPrefixStride(seqNode.items, fixedLitLimit) : 1;
  const firstChainPrefixStride = allowPrefixStride && !seqAnchored && firstVarIdx > 0 ? computeSeqPrefixStride(seqNode.items, firstVarIdx) : 1;
  checkSipserForSeq(seqAnchored, seqNode.items, sums, fixedLitLimit, rootPrefixStride, partition);

  const baseLimit = seqAnchored ? MAX_ANCHORED_SPLIT_PRODUCT : MAX_UNANCHORED_SPLIT_PRODUCT;
  const allLeads: MutableLeadRecord[] = [];
  let activeTrails: ActiveTrailEntry[] = [];
  const prefixBridgeNodes: AstNode[] = [];
  const seenPrefixClassPids = new Set<number>();
  let prefixLiteralCodes: number[] = [];
  let prefixAcceptingLiteralPrefix = true;
  let prefixFoldedMask = 0;
  let prefixUnboundedLastMask: Uint32Array | null = null;
  let sawUnboundedPrefix = false;
  let seqFiniteAmbiguity = false;

  for (let j = 0; j < sums.length; j += 1) {
    const item = seqNode.items[j]!;
    const ej = sums[j]!;
    if (ej.hasFiniteAmbiguity) seqFiniteAmbiguity = true;

    const bestIncoming = new Map<number, { prod: number; len: number; startsAtFirstVar: boolean; origins: OriginLeadEntry[] }>();
    if (ej.leadingBridgedVars.length > 0 && activeTrails.length > 0) {
      for (const lead of ej.leadingBridgedVars) {
        let bestIncProd = 0;
        let bestIncLen = 0;
        let bestIncFirstVar = false;
        const bestOrigins: OriginLeadEntry[] = [];
        for (const trail of activeTrails) {
          if (!lead.prefixBridgeNodes.every((m) => canMaskBridgeNode(trail.varBodyMask, m, partition, getPidMask))) continue;
          if (!masksOverlap(trail.varBodyMask, lead.firstMask, predWords)) continue;
          const period = computeCombinedBridgePeriod(trail.sepLiteralCodes, trail.sepAcceptingLiteralPrefix, trail.sepFoldedMask, trail.sepUnboundedLastMask, lead, predWords);
          const bridgedSplit = Math.floor(trail.selfSpan / period) + 1;
          if (bridgedSplit < 2) continue;

          seqFiniteAmbiguity = true;
          const candProd = capBoundedWork(trail.prefixProd * bridgedSplit * lead.maxSubChainProd);
          const effectiveLimit = sawUnboundedPrefix
            ? MAX_UNANCHORED_SPLIT_PRODUCT
            : seqAnchored
              ? MAX_ANCHORED_SPLIT_PRODUCT
              : baseLimit * (trail.startsAtFirstVar ? firstChainPrefixStride : 1);
          if (candProd > effectiveLimit) {
            throw new SigmaError(SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED, 'Adjacent overlapping bounded-variable quantifiers exceed safe ambiguity budget');
          }
          for (const orig of trail.originLeads) {
            const subProd = capBoundedWork(orig.factorFromLead * bridgedSplit * lead.maxSubChainProd);
            const subLen = orig.lenFromLead + lead.chainLen;
            if (orig.leadRecordIdx === MERGED_ORIGIN_ID) {
              for (const rec of allLeads) {
                if (subProd > rec.maxSubChainProd) rec.maxSubChainProd = subProd;
                if (subLen > rec.chainLen) rec.chainLen = subLen;
              }
            } else {
              const rec = allLeads[orig.leadRecordIdx]!;
              if (subProd > rec.maxSubChainProd) rec.maxSubChainProd = subProd;
              rec.chainLen = Math.max(rec.chainLen, subLen);
            }
            bestOrigins.push({ leadRecordIdx: orig.leadRecordIdx, factorFromLead: capBoundedWork(orig.factorFromLead * bridgedSplit), lenFromLead: orig.lenFromLead });
          }
          const incProd = capBoundedWork(trail.prefixProd * bridgedSplit);
          if (incProd > bestIncProd) { bestIncProd = incProd; bestIncLen = trail.prefixChainLen; bestIncFirstVar = trail.startsAtFirstVar; }
        }
        if (bestIncProd > 0) {
          const prev = bestIncoming.get(lead.leadId);
          if (prev === undefined || bestIncProd > prev.prod) {
            bestIncoming.set(lead.leadId, {
              prod: bestIncProd,
              len: bestIncLen,
              startsAtFirstVar: prev === undefined ? bestIncFirstVar : prev.startsAtFirstVar && bestIncFirstVar,
              origins: prev === undefined ? bestOrigins : [...prev.origins, ...bestOrigins],
            });
          }
        }
      }
    }

    const itemLeadRecsById = new Map<number, number[]>();
    const itemAllRecIdxs: number[] = [];
    for (const lead of ej.leadingBridgedVars) {
      let combinedCodes = prefixLiteralCodes;
      let combinedAccepting = false;
      let combinedFolded = prefixFoldedMask;
      if (prefixAcceptingLiteralPrefix && lead.prefixLiteralCodes.length > 0 && (prefixFoldedMask | lead.prefixFoldedMask) !== 3 && prefixLiteralCodes.length + lead.prefixLiteralCodes.length <= MAX_LITERAL_BRIDGE_LEN) {
        combinedCodes = [...prefixLiteralCodes, ...lead.prefixLiteralCodes];
        combinedAccepting = lead.prefixAcceptingLiteralPrefix;
        combinedFolded = prefixFoldedMask | lead.prefixFoldedMask;
      } else if (prefixAcceptingLiteralPrefix && lead.prefixLiteralCodes.length === 0) {
        combinedAccepting = lead.prefixAcceptingLiteralPrefix;
      }
      const recIdx = allLeads.length;
      allLeads.push({
        leadId: lead.leadId,
        varBodyMask: lead.varBodyMask,
        firstMask: lead.firstMask,
        maxSubChainProd: lead.maxSubChainProd,
        chainLen: lead.chainLen,
        prefixBridgeNodes: [...prefixBridgeNodes, ...lead.prefixBridgeNodes],
        prefixLiteralCodes: combinedCodes,
        prefixAcceptingLiteralPrefix: combinedAccepting,
        prefixFoldedMask: combinedFolded,
        prefixUnboundedLastMask: mergeNullableMasks(prefixUnboundedLastMask, lead.prefixUnboundedLastMask, predWords),
      });
      itemAllRecIdxs.push(recIdx);
      const bucket = itemLeadRecsById.get(lead.leadId);
      if (bucket === undefined) itemLeadRecsById.set(lead.leadId, [recIdx]);
      else bucket.push(recIdx);
    }

    const nextTrails: ActiveTrailEntry[] = [];
    const itemLeadLit = ej.canMatchEmpty ? null : extractLeadingLiteralPrefix(item, MAX_LITERAL_BRIDGE_LEN);
    for (const trail of activeTrails) {
      const nextUnb = mergeNullableMasks(trail.sepUnboundedLastMask, ej.unboundedLastMask, predWords);
      if (ej.canMatchEmpty) {
        nextTrails.push({ ...trail, sepAcceptingLiteralPrefix: false, sepUnboundedLastMask: nextUnb });
      } else if (canMaskBridgeNode(trail.varBodyMask, item, partition, getPidMask)) {
        let nextCodes = trail.sepLiteralCodes;
        let nextAccepting = false;
        let nextFolded = trail.sepFoldedMask;
        if (trail.sepAcceptingLiteralPrefix && itemLeadLit !== null && itemLeadLit.codes.length > 0 && (trail.sepFoldedMask | itemLeadLit.foldedMask) !== 3 && trail.sepLiteralCodes.length + itemLeadLit.codes.length <= MAX_LITERAL_BRIDGE_LEN) {
          nextCodes = [...trail.sepLiteralCodes, ...itemLeadLit.codes];
          nextAccepting = itemLeadLit.isCompleteFixedLiteral;
          nextFolded = trail.sepFoldedMask | itemLeadLit.foldedMask;
        }
        nextTrails.push({ ...trail, sepLiteralCodes: nextCodes, sepAcceptingLiteralPrefix: nextAccepting, sepFoldedMask: nextFolded, sepUnboundedLastMask: nextUnb });
      }
    }

    for (const t of ej.trailingBridgedVars) {
      let bestProd = t.prefixProd;
      let bestLen = t.prefixChainLen;
      let startsAtFirstVar = j === firstVarIdx;
      const seenOrig = new Map<number, OriginLeadEntry>();
      const pushOrigin = (entry: OriginLeadEntry): void => {
        const prev = seenOrig.get(entry.leadRecordIdx);
        if (prev === undefined || entry.factorFromLead > prev.factorFromLead) seenOrig.set(entry.leadRecordIdx, entry);
      };
      for (const contrib of t.fromLeads) {
        const localRecs = contrib.leadId === MERGED_ORIGIN_ID ? itemAllRecIdxs : (itemLeadRecsById.get(contrib.leadId) ?? itemLeadRecsById.get(MERGED_ORIGIN_ID) ?? []);
        for (const recIdx of localRecs) pushOrigin({ leadRecordIdx: recIdx, factorFromLead: contrib.factor, lenFromLead: contrib.len });
        const hit = contrib.leadId === MERGED_ORIGIN_ID ? null : (bestIncoming.get(contrib.leadId) ?? bestIncoming.get(MERGED_ORIGIN_ID));
        const incList = contrib.leadId === MERGED_ORIGIN_ID ? Array.from(bestIncoming.values()) : hit ? [hit] : [];
        for (const inc of incList) {
          const candProd = capBoundedWork(inc.prod * contrib.factor);
          const candLen = inc.len + contrib.len;
          if (candProd > bestProd || (candProd === bestProd && candLen > bestLen)) {
            bestProd = candProd; bestLen = candLen; startsAtFirstVar = inc.startsAtFirstVar;
          }
          for (const orig of inc.origins) pushOrigin({ leadRecordIdx: orig.leadRecordIdx, factorFromLead: capBoundedWork(orig.factorFromLead * contrib.factor), lenFromLead: orig.lenFromLead + contrib.len });
        }
      }
      nextTrails.push({
        varBodyMask: t.varBodyMask,
        selfSpan: t.selfSpan,
        prefixProd: bestProd,
        prefixChainLen: bestLen,
        startsAtFirstVar,
        sepLiteralCodes: t.sepLiteralCodes,
        sepAcceptingLiteralPrefix: t.sepAcceptingLiteralPrefix,
        sepFoldedMask: t.sepFoldedMask,
        sepUnboundedLastMask: t.sepUnboundedLastMask,
        originLeads: capOriginLeads(Array.from(seenOrig.values())),
      });
    }
    activeTrails = capActiveTrails(nextTrails, predWords);

    if (ej.canMatchEmpty) {
      prefixAcceptingLiteralPrefix = false;
    } else {
      if (item.kind === 'class') {
        const pid = partition.predIntervalKeys.get(intervalKey(item.intervals)) ?? 0;
        if (!seenPrefixClassPids.has(pid)) { seenPrefixClassPids.add(pid); prefixBridgeNodes.push(item); }
      } else prefixBridgeNodes.push(item);
      if (prefixAcceptingLiteralPrefix && itemLeadLit !== null && itemLeadLit.codes.length > 0 && (prefixFoldedMask | itemLeadLit.foldedMask) !== 3 && prefixLiteralCodes.length + itemLeadLit.codes.length <= MAX_LITERAL_BRIDGE_LEN) {
        prefixLiteralCodes = [...prefixLiteralCodes, ...itemLeadLit.codes];
        prefixAcceptingLiteralPrefix = itemLeadLit.isCompleteFixedLiteral;
        prefixFoldedMask |= itemLeadLit.foldedMask;
      } else prefixAcceptingLiteralPrefix = false;
    }
    prefixUnboundedLastMask = mergeNullableMasks(prefixUnboundedLastMask, ej.unboundedLastMask, predWords);
    if (ej.hasUnbounded) sawUnboundedPrefix = true;
  }

  const outTrailingVars: TrailingBridgedVar[] = activeTrails.map((trail) => {
    let maxProd = trail.prefixProd;
    for (const orig of trail.originLeads) maxProd = Math.max(maxProd, orig.factorFromLead);
    return {
      varBodyMask: trail.varBodyMask, selfSpan: trail.selfSpan, prefixProd: maxProd, prefixChainLen: trail.prefixChainLen,
      sepLiteralCodes: trail.sepLiteralCodes, sepAcceptingLiteralPrefix: trail.sepAcceptingLiteralPrefix, sepFoldedMask: trail.sepFoldedMask, sepUnboundedLastMask: trail.sepUnboundedLastMask,
      fromLeads: capLeadContributions(trail.originLeads.map((o) => ({ leadId: o.leadRecordIdx === MERGED_ORIGIN_ID ? MERGED_ORIGIN_ID : allLeads[o.leadRecordIdx]!.leadId, factor: o.factorFromLead, len: o.lenFromLead }))),
    };
  });

  let seqBoundedVarSpan = 0;
  let seqBoundedRepeats = 0;
  let seqExpandedAtoms = 0;
  let sipserRepeatMax = 0;
  const anyUnbounded = sums.some((s) => s.hasUnbounded);
  for (const s of sums) {
    seqBoundedVarSpan = capBoundedWork(seqBoundedVarSpan + s.boundedVarSpan);
    seqBoundedRepeats = capBoundedWork(seqBoundedRepeats + s.boundedRepeats);
    seqExpandedAtoms = capBoundedWork(seqExpandedAtoms + s.expandedAtoms);
    if (!anyUnbounded && s.sipserRepeatMax > sipserRepeatMax) sipserRepeatMax = s.sipserRepeatMax;
  }
  if (seqBoundedRepeats > MAX_BOUNDED_REPEAT_MAX) throw new SigmaError(SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED, `Cumulative finite regex repetition count (${seqBoundedRepeats}) exceeds safe limit (${MAX_BOUNDED_REPEAT_MAX})`);
  if (seqExpandedAtoms > MAX_EXPANDED_NFA_ATOMS) throw new SigmaError(SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED, `Sequence expanded regex NFA atom count (${seqExpandedAtoms}) exceeds safe limit (${MAX_EXPANDED_NFA_ATOMS})`);

  const firstMask = new Uint32Array(predWords);
  let canMatchEmpty = true;
  for (const s of sums) { orMaskInto(firstMask, s.firstMask, predWords); if (!s.canMatchEmpty) { canMatchEmpty = false; break; } }
  const lastMask = new Uint32Array(predWords);
  for (let k = sums.length - 1; k >= 0; k -= 1) { orMaskInto(lastMask, sums[k]!.lastMask, predWords); if (!sums[k]!.canMatchEmpty) break; }
  let isVariableBounded = false;
  let splitFactor = 1;
  let varEntryMask: Uint32Array | null = null;
  let varLastMask: Uint32Array | null = null;
  for (let k = sums.length - 1; k >= 0; k -= 1) {
    const sk = sums[k]!;
    if (sk.isVariableBounded) {
      isVariableBounded = true; splitFactor = Math.max(splitFactor, sk.splitFactor);
      if (sk.varEntryMask !== null) { varEntryMask ??= new Uint32Array(predWords); orMaskInto(varEntryMask, sk.varEntryMask, predWords); }
      if (sk.varLastMask !== null) { varLastMask ??= new Uint32Array(predWords); orMaskInto(varLastMask, sk.varLastMask, predWords); }
    }
    if (!sk.canMatchEmpty) break;
  }
  let seqUnboundedLastMask: Uint32Array | null = null;
  for (const s of sums) if (s.unboundedLastMask !== null) seqUnboundedLastMask = mergeNullableMasks(seqUnboundedLastMask, s.unboundedLastMask, predWords);

  const seqSipserTargets: SipserBoundedTarget[] = [];
  for (const s of sums) {
    seqSipserTargets.push(...s.sipserTargets);
    if (!s.canMatchEmpty) break;
  }
  let leadingFiniteAtoms = 0;
  let leadingFiniteReps = 0;
  let leadingFiniteSipserMax = 0;
  for (const s of sums) {
    if (s.hasUnbounded) break;
    leadingFiniteAtoms = capBoundedWork(leadingFiniteAtoms + s.expandedAtoms);
    leadingFiniteReps = capBoundedWork(leadingFiniteReps + s.boundedRepeats);
    if (s.sipserRepeatMax > leadingFiniteSipserMax) {
      leadingFiniteSipserMax = s.sipserRepeatMax;
    }
  }
  if (
    leadingFiniteAtoms >= 64 ||
    leadingFiniteSipserMax >= MIN_SIPSER_REPEAT_GUARD ||
    leadingFiniteReps >= MIN_SIPSER_REPEAT_GUARD
  ) {
    seqSipserTargets.push({
      firstMask,
      maxRep: Math.max(leadingFiniteSipserMax, leadingFiniteReps),
      expandedAtoms: leadingFiniteAtoms,
      canMatchEmpty,
    });
  }
  let trailingWordAssert = false;
  let trailingMlAssert = false;
  for (let k = sums.length - 1; k >= 0; k -= 1) {
    const sk = sums[k]!;
    if (sk.trailingWordAssert) trailingWordAssert = true;
    if (sk.trailingMlAssert) trailingMlAssert = true;
    if (!sk.canMatchEmpty) break;
  }

  return {
    canMatchEmpty, hasUnbounded: anyUnbounded, unboundedLastMask: seqUnboundedLastMask, firstMask, lastMask, isVariableBounded, splitFactor, varEntryMask, varLastMask,
    boundedVarSpan: seqBoundedVarSpan, boundedRepeats: seqBoundedRepeats, expandedAtoms: seqExpandedAtoms, hasFiniteAmbiguity: seqFiniteAmbiguity,
    sipserRepeatMax: anyUnbounded ? Number.POSITIVE_INFINITY : sipserRepeatMax,
    sipserTargets: capSipserTargets(seqSipserTargets, predWords),
    isSingleCharFixed: sums.length === 1 && sums[0]!.isSingleCharFixed,
    trailingWordAssert,
    trailingMlAssert,
    leadingBridgedVars: capLeadingBridgedVars(allLeads, predWords), trailingBridgedVars: capTrailingBridgedVars(outTrailingVars, predWords), prefixStride: rootPrefixStride,
  };
}
