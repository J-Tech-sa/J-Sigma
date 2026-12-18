// SPDX-License-Identifier: Apache-2.0
/**
 * Sigma-profile regex safety rules (`policy: 'sigma'`): enforces length <= 2048, nesting <= 16,
 * ambiguous repeat <= 4, bounded-wraps-unbounded <= 2, adjacent/bridged unbounded chains
 * (F-4a keep-31+1 merge), and lookaround restrictions over the single parsed AST + minterms.
 */

import { SIGMA_ERROR_CODES, SigmaError } from '../errors.js';
import { intervalKey, masksOverlap, mergeNullableMasks, orMaskInto } from './minterm.js';
import {
  type AstNode,
  capBoundedWork,
  MAX_AMBIGUOUS_BOUNDED_REPEAT,
  MAX_BRIDGED_VAR_ENTRIES,
  MAX_REGEX_GROUP_DEPTH,
  MAX_SIGMA_REGEX_PATTERN_LENGTH,
  MERGED_ORIGIN_ID,
  type MintermPartition,
  type ParsedRegexAstResult,
} from './types.js';
import { DOT_NON_DOTALL_INTERVALS, isWildcardIntervals } from './unicode-tables.js';

const MAX_SIGMA_PATHS = 32_768;
const MAX_SIGMA_VAR_SPAN = 256;

interface UnboundedChain {
  readonly mask: Uint32Array;
  readonly isWildcard: boolean;
  readonly directRunLen: number;
  readonly bridgedRunLen: number;
  readonly bridged: boolean;
  readonly curSepMinChars: number;
  readonly minSepChars: number;
  readonly shortSepLinks: number;
  readonly shortSep2Links: number;
  readonly maxLinkSepMinChars: number;
  readonly totalLinkSepMinChars: number;
  readonly curSepFirstMask: Uint32Array | null;
  readonly sepFirstMasks: readonly Uint32Array[];
  readonly prefixMinChars: number;
  readonly originIds?: readonly number[];
}

interface LeadingEntry {
  readonly originId: number;
  readonly prefixElements: readonly SigmaNodeScan[];
  readonly prefixMinChars: number;
  readonly entryMask: Uint32Array;
  readonly exitMask: Uint32Array;
  readonly isWildcard: boolean;
  readonly elemMinChars: number;
  readonly elemMinFixedWidth: number;
  readonly linkedEntries: readonly UnboundedChain[];
}

interface SigmaNodeScan {
  readonly canMatchEmpty: boolean;
  readonly hasUnbounded: boolean;
  readonly maxUnboundedRepeat: number;
  readonly firstMask: Uint32Array;
  readonly lastMask: Uint32Array;
  readonly isVariable: boolean;
  readonly isFixedWidth: boolean;
  readonly minChars: number;
  readonly minFixedWidth: number;
  readonly isLiteralDotStar: boolean;
  readonly literalCode: number | null;
  readonly varLastMask: Uint32Array | null;
  readonly varEntryMask: Uint32Array | null;
  readonly splitFactor: number;
  readonly unboundedLastMask: Uint32Array | null;
  readonly anyUnboundedLastMask: Uint32Array | null;
  readonly leadUnboundedMask: Uint32Array | null;
  readonly trailBridgedUnboundedMask: Uint32Array | null;
  readonly internalAmbig: boolean;
  readonly deepAmbig: boolean;
  readonly hasLookaround: boolean;
  readonly maxAmbigRepeat: number;
  readonly paths: number;
  readonly varSpan: number;
  readonly repeats: number;
  readonly elements?: readonly SigmaNodeScan[];
  readonly branches?: readonly SigmaNodeScan[];
  readonly leadingBridgedEntries: readonly LeadingEntry[];
  readonly trailingBridgedEntries: readonly UnboundedChain[];
}

const failSigma = (msg: string): never => {
  throw new SigmaError(SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED, msg);
};
const capPaths = (n: number): number =>
  !Number.isFinite(n) || n > MAX_SIGMA_PATHS + 1 ? MAX_SIGMA_PATHS + 1 : Math.max(1, Math.floor(n));
const powPaths = (base: number, exp: number): number => {
  let acc = 1;
  for (let k = 0; k < exp && base > 1; k += 1) { acc = capPaths(acc * base); if (acc > MAX_SIGMA_PATHS) return acc; }
  return acc;
};
const mergeOrigins = (existing: readonly number[] | undefined, extra: number | undefined): readonly number[] | undefined => {
  if (extra === undefined) return existing;
  if (!existing || existing.length === 0) return [extra];
  if (existing.includes(extra) || existing.includes(MERGED_ORIGIN_ID)) return existing;
  return existing.length < MAX_BRIDGED_VAR_ENTRIES ? [...existing, extra] : [...existing.slice(0, MAX_BRIDGED_VAR_ENTRIES - 1), MERGED_ORIGIN_ID];
};
const originsMatch = (originIds: readonly number[] | undefined, oid: number): boolean =>
  originIds !== undefined && (originIds.includes(MERGED_ORIGIN_ID) || originIds.includes(oid));
const sepChain = (c: UnboundedChain, addLen: number, firstMask: Uint32Array | null): UnboundedChain => ({
  ...c, bridged: true, curSepMinChars: c.curSepMinChars + addLen, curSepFirstMask: c.curSepFirstMask ?? (addLen > 0 ? firstMask : null),
});
const sortChainsDesc = (chains: UnboundedChain[]): UnboundedChain[] =>
  [...chains].sort((a, b) => b.bridgedRunLen - a.bridgedRunLen || b.directRunLen - a.directRunLen || b.shortSepLinks - a.shortSepLinks || b.shortSep2Links - a.shortSep2Links || a.minSepChars - b.minSepChars);

/** F-4a sound overflow cap for `UnboundedChain` (keep 31 + 1 conservative merge). */
function boundActiveChains(chains: UnboundedChain[], predWords: number): UnboundedChain[] {
  if (chains.length <= MAX_BRIDGED_VAR_ENTRIES) return chains;
  const sorted = sortChainsDesc(chains);
  const keep = MAX_BRIDGED_VAR_ENTRIES - 1, head = sorted.slice(0, keep), mask = new Uint32Array(predWords);
  let isWildcard = true, directRunLen = 1, bridgedRunLen = 1, bridged = true, shortSepLinks = 0, shortSep2Links = 0;
  let curSepMinChars = Number.POSITIVE_INFINITY, minSepChars = Number.POSITIVE_INFINITY, maxLinkSepMinChars = Number.POSITIVE_INFINITY;
  let totalLinkSepMinChars = Number.POSITIVE_INFINITY, prefixMinChars = Number.POSITIVE_INFINITY;
  let curSepFirstMask: Uint32Array | null = null, sepFirstMasks: readonly Uint32Array[] = [], originIds: readonly number[] | undefined = undefined;
  for (let i = keep; i < sorted.length; i += 1) {
    const e = sorted[i]!;
    orMaskInto(mask, e.mask, predWords);
    if (!e.isWildcard) isWildcard = false;
    if (!e.bridged) bridged = false;
    directRunLen = Math.max(directRunLen, e.directRunLen); bridgedRunLen = Math.max(bridgedRunLen, e.bridgedRunLen);
    curSepMinChars = Math.min(curSepMinChars, e.curSepMinChars); minSepChars = Math.min(minSepChars, e.minSepChars);
    shortSepLinks = Math.max(shortSepLinks, e.shortSepLinks); shortSep2Links = Math.max(shortSep2Links, e.shortSep2Links);
    maxLinkSepMinChars = Math.min(maxLinkSepMinChars, e.maxLinkSepMinChars); totalLinkSepMinChars = Math.min(totalLinkSepMinChars, e.totalLinkSepMinChars);
    prefixMinChars = Math.min(prefixMinChars, e.prefixMinChars);
    if (e.curSepFirstMask !== null) curSepFirstMask = mergeNullableMasks(curSepFirstMask, e.curSepFirstMask, predWords);
    if (e.sepFirstMasks.length > sepFirstMasks.length) sepFirstMasks = e.sepFirstMasks;
    if (e.originIds) for (const id of e.originIds) originIds = mergeOrigins(originIds, id);
  }
  head.push({
    mask, isWildcard, directRunLen, bridgedRunLen, bridged, shortSepLinks, shortSep2Links, curSepFirstMask, sepFirstMasks,
    curSepMinChars: Number.isFinite(curSepMinChars) ? curSepMinChars : 0, minSepChars,
    maxLinkSepMinChars: Number.isFinite(maxLinkSepMinChars) ? maxLinkSepMinChars : 0,
    totalLinkSepMinChars: Number.isFinite(totalLinkSepMinChars) ? totalLinkSepMinChars : 0,
    prefixMinChars: Number.isFinite(prefixMinChars) ? prefixMinChars : 0, ...(originIds ? { originIds } : {}),
  });
  return head;
}

function validateFinishedChain(e: UnboundedChain, hasTrailMismatch: boolean, endsWild: boolean, leadAnchor: boolean, trailAnchor: boolean, numClasses: number): void {
  if (!e.isWildcard) {
    if (e.bridgedRunLen >= 3 || (e.bridgedRunLen === 2 && (e.minSepChars <= 1 || e.prefixMinChars < 3))) failSigma('Overlapping bridged unbounded quantifiers detected in regex');
    return;
  }
  let maxSepOverlap = 0;
  for (let c = 0; c < numClasses; c += 1) {
    const w = c >>> 5, bit = (1 << (c & 31)) >>> 0;
    let cnt = 0;
    for (const m of e.sepFirstMasks) if ((m[w]! & bit) !== 0) cnt += 1;
    if (cnt > maxSepOverlap) maxSepOverlap = cnt;
  }
  const w1 = e.bridgedRunLen >= 5;
  const w2 = hasTrailMismatch && (
    e.shortSepLinks >= 3 || (e.shortSepLinks >= 2 && (trailAnchor || e.prefixMinChars < 3 || e.curSepMinChars <= 1)) ||
    (e.bridgedRunLen >= 3 && e.prefixMinChars < 3) || e.shortSep2Links >= 3 ||
    (e.shortSep2Links >= 2 && (trailAnchor || e.prefixMinChars < 3 || e.curSepMinChars <= 1)) ||
    (e.bridgedRunLen >= 4 && (maxSepOverlap >= 3 || e.maxLinkSepMinChars <= 4 || e.totalLinkSepMinChars < 12))
  );
  if (w1 || w2 || (e.bridgedRunLen >= 3 && (leadAnchor || trailAnchor) && !endsWild)) failSigma('Excessive wildcard quantifier chain detected in regex');
}

function checkSigmaAstTree(astNode: AstNode, partition: MintermPartition, isRootPattern: boolean, lookaroundVarSpan: number, lookaroundRepeats: number): void {
  const predWords = partition.predWords, numClasses = partition.numRuntimeClasses, predBits = partition.predClassBits;
  const emptyMask = new Uint32Array(predWords), allMask = new Uint32Array(predWords);
  for (let c = 0; c < numClasses; c += 1) allMask[c >>> 5] = (allMask[c >>> 5]! | (1 << (c & 31))) >>> 0;
  const getPidMask = (pid: number): Uint32Array => predBits.subarray(pid * predWords, (pid + 1) * predWords);
  const dotPid = partition.predIntervalKeys.get(intervalKey(DOT_NON_DOTALL_INTERVALS));
  const dotMask = dotPid !== undefined ? getPidMask(dotPid) : allMask;
  const isWildMask = (m: Uint32Array): boolean => { for (let w = 0; w < predWords; w += 1) if ((m[w]! & dotMask[w]!) !== dotMask[w]!) return false; return true; };
  const canBridge = (pm: Uint32Array, e: SigmaNodeScan): boolean =>
    e.canMatchEmpty || (e.branches === undefined ? masksOverlap(pm, e.firstMask, predWords) : e.branches.some((b) => b.canMatchEmpty || (b.elements ?? []).every((sub) => canBridge(pm, sub))));
  const hasAmbigAlt = (branches: readonly SigmaNodeScan[]): boolean => {
    if (branches.length < 2) return false;
    const seen = new Uint32Array(predWords);
    for (const br of branches) { if (br.canMatchEmpty || masksOverlap(seen, br.firstMask, predWords)) return true; orMaskInto(seen, br.firstMask, predWords); }
    return false;
  };
  const varOverlaps = (e: SigmaNodeScan, target: Uint32Array): boolean =>
    (e.varLastMask !== null && masksOverlap(e.varLastMask, target, predWords)) || (e.varEntryMask !== null && masksOverlap(e.varEntryMask, target, predWords));
  const overlapsNext = (es: readonly SigmaNodeScan[], idx: number): boolean => {
    const e = es[idx]!;
    if (!e.isVariable || (e.varLastMask === null && e.varEntryMask === null)) return false;
    for (let j = idx + 1; j < es.length; j += 1) { if (varOverlaps(e, es[j]!.firstMask)) return true; if (!es[j]!.canMatchEmpty) break; }
    return false;
  };
  const reachesEnd = (es: readonly SigmaNodeScan[], idx: number): boolean => { for (let j = idx + 1; j < es.length; j += 1) if (!es[j]!.canMatchEmpty) return false; return true; };
  const loopMask = (branches: readonly SigmaNodeScan[]): Uint32Array => { const s = new Uint32Array(predWords); for (const br of branches) orMaskInto(s, br.firstMask, predWords); return s; };
  const hasLoopVarOvlp = (branches: readonly SigmaNodeScan[]): boolean => {
    const sm = loopMask(branches);
    return branches.some((b) => (b.elements ?? []).some((e, i, es) => e.isVariable && (e.varLastMask !== null || e.varEntryMask !== null) && (overlapsNext(es, i) || (reachesEnd(es, i) && varOverlaps(e, sm)))));
  };
  const loopSplitFactor = (branches: readonly SigmaNodeScan[]): number => {
    const sm = loopMask(branches);
    return branches.reduce((maxF, br) => Math.max(maxF, (br.elements ?? []).reduce((acc, e, i, es) => e.isVariable && (e.varLastMask !== null || e.varEntryMask !== null) && reachesEnd(es, i) && varOverlaps(e, sm) && !overlapsNext(es, i) ? capPaths(acc * Math.max(2, e.splitFactor)) : acc, 1)), 1);
  };
  const hasUnboundedBoundaryOvlp = (branches: readonly SigmaNodeScan[]): boolean => {
    const sm = loopMask(branches);
    return branches.some((b) => (b.unboundedLastMask !== null && masksOverlap(b.unboundedLastMask, sm, predWords)) || (b.trailBridgedUnboundedMask !== null && masksOverlap(b.trailBridgedUnboundedMask, sm, predWords)));
  };
  const isUniformCounter = (isRoot: boolean, la: boolean, ta: boolean, es: readonly SigmaNodeScan[]): boolean => {
    if (!isRoot || la || ta || es.length < 3 || es.length % 2 === 0 || (es.length - 1) / 2 > 14) return false;
    const code = es[0]!.literalCode;
    return code !== null && es.every((e, i) => (i % 2 === 0 ? e.isFixedWidth && e.minChars === 1 && e.literalCode === code : e.isLiteralDotStar));
  };
  const unwrapClass = (cur: AstNode): { readonly intervals: readonly number[] } | null =>
    cur.kind === 'class' ? cur : cur.kind === 'capture' ? unwrapClass(cur.child) : cur.kind === 'seq' && cur.items.length === 1 ? unwrapClass(cur.items[0]!) : cur.kind === 'alt' && cur.branches.length === 1 ? unwrapClass(cur.branches[0]!) : null;
  let nextOriginId = 1;

  const scanBranch = (items: readonly AstNode[], isRootBranch: boolean): SigmaNodeScan => {
    let branchHasUnb = false, branchMandatoryUnb = false, branchAllEmpty = true, leadAnchor = false, trailAnchor = false, hasLook = false, maxUnbRepeat = 1, branchMinChars = 0, sawNoise = false;
    let activeChains: UnboundedChain[] = [];
    const completed: { entry: UnboundedChain; hasTrailMismatch: boolean }[] = [], leadPrefix: SigmaNodeScan[] = [], leadingBuilders: Omit<LeadingEntry, 'linkedEntries'>[] = [], elems: SigmaNodeScan[] = [];

    const stepNonUnb = (e: SigmaNodeScan): void => {
      if (e.canMatchEmpty) return;
      const next: UnboundedChain[] = [];
      for (const p of activeChains) { if (canBridge(p.mask, e)) next.push(sepChain(p, e.minChars, e.firstMask)); else completed.push({ entry: p, hasTrailMismatch: true }); }
      activeChains = boundActiveChains(next, predWords);
    };

    const stepUnb = (canEmpty: boolean, entryM: Uint32Array, exitM: Uint32Array, prefMin: number, eMin: number, eFixed: number, oid?: number): void => {
      const uWild = isWildMask(exitM), next: UnboundedChain[] = [];
      let bestDir = 1, dir2Ok = true, hasBr = false, bestBr = 1, bestS = 0, bestS2 = 0, bestMax = 0, bestTot = 0, bestMin = Number.POSITIVE_INFINITY, carried = prefMin;
      let bestMasks: readonly Uint32Array[] = [], mergedOrig = mergeOrigins(undefined, oid);
      for (const p of activeChains) {
        if (!masksOverlap(p.mask, entryM, predWords)) { if (canEmpty) next.push(p); else completed.push({ entry: p, hasTrailMismatch: true }); continue; }
        if (!p.bridged) {
          const cand = p.directRunLen + 1;
          bestDir = Math.max(bestDir, cand);
          if (cand >= 3 || (cand === 2 && !(p.prefixMinChars >= 3 && eFixed >= 3))) dir2Ok = false;
          if (p.isWildcard && !uWild) next.push(sepChain(p, eMin, entryM));
          else if (canEmpty) next.push(p);
          continue;
        }
        if (p.isWildcard && !uWild) { next.push(sepChain(p, eMin, entryM)); continue; }
        hasBr = true;
        const cRun = p.bridgedRunLen + 1, cS = p.shortSepLinks + (p.curSepMinChars <= 1 ? 1 : 0), cS2 = p.shortSep2Links + (p.curSepMinChars <= 2 ? 1 : 0);
        const cMax = Math.max(p.maxLinkSepMinChars, p.curSepMinChars), cTot = p.totalLinkSepMinChars + p.curSepMinChars, cMin = Math.min(p.minSepChars, p.curSepMinChars);
        if (cRun > bestBr || (cRun === bestBr && (cS > bestS || (cS === bestS && (cS2 > bestS2 || (cS2 === bestS2 && (cMax < bestMax || (cMax === bestMax && (cTot < bestTot || (cTot === bestTot && cMin < bestMin)))))))))) {
          bestBr = cRun; bestS = cS; bestS2 = cS2; bestMax = cMax; bestTot = cTot; bestMin = cMin; carried = p.prefixMinChars;
          bestMasks = p.curSepFirstMask ? [...p.sepFirstMasks, p.curSepFirstMask] : p.sepFirstMasks;
        }
        if (p.originIds) for (const id of p.originIds) mergedOrig = mergeOrigins(mergedOrig, id);
      }
      if (bestDir >= 3 || (bestDir === 2 && !dir2Ok)) failSigma('Adjacent overlapping unbounded quantifiers detected in regex');
      next.push({ mask: exitM, isWildcard: uWild, directRunLen: bestDir, bridgedRunLen: hasBr ? bestBr : 1, bridged: false, curSepMinChars: 0, minSepChars: hasBr ? bestMin : Number.POSITIVE_INFINITY, shortSepLinks: hasBr ? bestS : 0, shortSep2Links: hasBr ? bestS2 : 0, maxLinkSepMinChars: hasBr ? bestMax : 0, totalLinkSepMinChars: hasBr ? bestTot : 0, curSepFirstMask: null, sepFirstMasks: hasBr ? bestMasks : [], prefixMinChars: hasBr ? carried : prefMin, ...(mergedOrig ? { originIds: mergedOrig } : {}) });
      activeChains = boundActiveChains(next, predWords);
    };

    const stepUnbGroup = (inner: SigmaNodeScan, qMinZero: boolean, collect: boolean): void => {
      const next: UnboundedChain[] = [], survived = new Set<UnboundedChain>();
      if (qMinZero) for (const p of activeChains) { survived.add(p); next.push(p); }
      for (const br of inner.branches ?? []) {
        if (!br.hasUnbounded) {
          for (const p of activeChains) {
            if (br.canMatchEmpty) { survived.add(p); next.push(p); }
            else if ((br.elements ?? []).every((e) => canBridge(p.mask, e))) { survived.add(p); next.push(sepChain(p, br.minChars, br.firstMask)); }
          }
          continue;
        }
        for (const lead of br.leadingBridgedEntries) {
          const outerId = collect ? nextOriginId++ : undefined;
          if (outerId !== undefined) leadingBuilders.push({ ...lead, originId: outerId, prefixElements: [...leadPrefix, ...lead.prefixElements], prefixMinChars: branchMinChars + lead.prefixMinChars });
          let consumed = false, dirCarry = 1;
          for (const prev of activeChains) {
            let ap = prev, ok = true;
            for (const pe of lead.prefixElements) {
              if (pe.canMatchEmpty) continue;
              if (canBridge(ap.mask, pe)) ap = sepChain(ap, pe.minChars, pe.firstMask); else { ok = false; break; }
            }
            if (!ok || !masksOverlap(ap.mask, lead.entryMask, predWords)) continue;
            if (!ap.bridged) {
              const cand = ap.directRunLen + 1;
              if (cand >= 3 || (cand === 2 && !(ap.prefixMinChars >= 3 && lead.elemMinFixedWidth >= 3))) failSigma('Adjacent overlapping unbounded quantifiers detected in regex');
              dirCarry = Math.max(dirCarry, cand);
            }
            if (ap.isWildcard && !isWildMask(lead.exitMask)) {
              if ((br.elements ?? []).every((e) => canBridge(ap.mask, e))) { survived.add(prev); next.push({ ...ap, bridged: ap.bridged || br.minChars > 0, curSepMinChars: ap.curSepMinChars + br.minChars, curSepFirstMask: ap.curSepFirstMask ?? (br.minChars > 0 ? br.firstMask : null) }); }
              continue;
            }
            survived.add(prev); consumed = true;
            if (!ap.bridged) {
              for (const lk of lead.linkedEntries) {
                const originIds = mergeOrigins(ap.originIds, outerId);
                next.push({ ...lk, directRunLen: !lk.bridged && lk.bridgedRunLen === 1 ? Math.max(lk.directRunLen, ap.directRunLen + 1) : lk.directRunLen, prefixMinChars: ap.prefixMinChars, ...(originIds ? { originIds } : {}) });
              }
              continue;
            }
            const sRun = ap.bridgedRunLen + 1, sS = ap.shortSepLinks + (ap.curSepMinChars <= 1 ? 1 : 0), sS2 = ap.shortSep2Links + (ap.curSepMinChars <= 2 ? 1 : 0);
            const sMax = Math.max(ap.maxLinkSepMinChars, ap.curSepMinChars), sTot = ap.totalLinkSepMinChars + ap.curSepMinChars, sMin = Math.min(ap.minSepChars, ap.curSepMinChars);
            const sMasks = ap.curSepFirstMask ? [...ap.sepFirstMasks, ap.curSepFirstMask] : ap.sepFirstMasks;
            if (lead.linkedEntries.length === 0) {
              completed.push({ entry: { mask: lead.exitMask, isWildcard: ap.isWildcard && lead.isWildcard, directRunLen: 1, bridgedRunLen: sRun, bridged: false, curSepMinChars: 0, minSepChars: sMin, shortSepLinks: sS, shortSep2Links: sS2, maxLinkSepMinChars: sMax, totalLinkSepMinChars: sTot, curSepFirstMask: null, sepFirstMasks: sMasks, prefixMinChars: ap.prefixMinChars }, hasTrailMismatch: true });
            } else {
              for (const lk of lead.linkedEntries) {
                let comb = mergeOrigins(ap.originIds, outerId);
                if (lk.originIds) for (const oid of lk.originIds) if (oid !== lead.originId) comb = mergeOrigins(comb, oid);
                next.push({ mask: lk.mask, isWildcard: lk.isWildcard, directRunLen: lk.directRunLen, bridgedRunLen: sRun + (lk.bridgedRunLen - 1), bridged: lk.bridged, curSepMinChars: lk.curSepMinChars, minSepChars: Math.min(sMin, lk.minSepChars), shortSepLinks: sS + lk.shortSepLinks, shortSep2Links: sS2 + lk.shortSep2Links, maxLinkSepMinChars: Math.max(sMax, lk.maxLinkSepMinChars), totalLinkSepMinChars: sTot + lk.totalLinkSepMinChars, curSepFirstMask: lk.curSepFirstMask, sepFirstMasks: [...sMasks, ...lk.sepFirstMasks], prefixMinChars: ap.prefixMinChars, ...(comb ? { originIds: comb } : {}) });
              }
            }
          }
          if (!consumed) for (const lk of lead.linkedEntries) {
            const originIds = mergeOrigins(undefined, outerId);
            next.push({ ...lk, directRunLen: !lk.bridged && lk.bridgedRunLen === 1 ? Math.max(lk.directRunLen, dirCarry) : lk.directRunLen, prefixMinChars: branchMinChars + lk.prefixMinChars, ...(originIds ? { originIds } : {}) });
          }
        }
        for (const tr of br.trailingBridgedEntries) next.push({ ...tr, prefixMinChars: branchMinChars + tr.prefixMinChars });
      }
      for (const prev of activeChains) if (!survived.has(prev)) completed.push({ entry: prev, hasTrailMismatch: true });
      activeChains = boundActiveChains(next, predWords);
    };

    const mkAtom = (mask: Uint32Array, minChars: number, literalCode: number | null, isLiteralDotStar: boolean, isUnbounded: boolean, isVariable: boolean): SigmaNodeScan => ({
      canMatchEmpty: minChars === 0, hasUnbounded: isUnbounded, maxUnboundedRepeat: 1, firstMask: mask, lastMask: mask, isVariable, isFixedWidth: !isUnbounded && !isVariable,
      minChars, minFixedWidth: !isUnbounded && !isVariable ? minChars : 0, isLiteralDotStar, literalCode, varLastMask: isVariable || isUnbounded ? mask : null,
      varEntryMask: isVariable || isUnbounded ? mask : null, splitFactor: 1, unboundedLastMask: isUnbounded ? mask : null, anyUnboundedLastMask: isUnbounded ? mask : null,
      leadUnboundedMask: isUnbounded ? mask : null, trailBridgedUnboundedMask: isUnbounded ? mask : null, internalAmbig: false, deepAmbig: false, hasLookaround: false,
      maxAmbigRepeat: 0, paths: 1, varSpan: 0, repeats: 0, leadingBridgedEntries: [], trailingBridgedEntries: [],
    });

    for (const item of items) {
      if (item.kind === 'empty') {
        if (item.isLookaround) { hasLook = true; const le = { ...mkAtom(emptyMask, 0, null, false, false, false), hasLookaround: true }; elems.push(le); if (!branchMandatoryUnb) leadPrefix.push(le); stepNonUnb(le); }
        continue;
      }
      if (item.kind === 'assert') {
        if (item.assertKind === 'start' && !item.multiline && elems.length === 0 && !sawNoise) leadAnchor = true;
        else { if (item.assertKind === 'end' && !item.multiline) trailAnchor = true; sawNoise = true; }
        continue;
      }
      trailAnchor = false; sawNoise = true;
      if (item.kind === 'class') {
        branchAllEmpty = false;
        const m = getPidMask(partition.predIntervalKeys.get(intervalKey(item.intervals)) ?? 0);
        const e = mkAtom(m, 1, item.intervals.length === 2 && item.intervals[0] === item.intervals[1] ? item.intervals[0]! : null, false, false, false);
        elems.push(e); if (!branchMandatoryUnb) leadPrefix.push(e); stepNonUnb(e); branchMinChars += 1; continue;
      }
      const qMin = item.kind === 'repeat' ? item.min : 1, qMax = item.kind === 'repeat' ? item.max : 1, target = item.kind === 'repeat' ? item.child : item;
      const qUnb = qMax === Number.POSITIVE_INFINITY, qMinZero = qMin === 0, qZero = qMax === 0;
      if (item.kind === 'repeat' && qUnb) {
        const cls = unwrapClass(target);
        if (cls !== null) {
          branchHasUnb = true; if (!qMinZero) branchAllEmpty = false;
          const m = getPidMask(partition.predIntervalKeys.get(intervalKey(cls.intervals)) ?? 0);
          const e = mkAtom(m, qMin, null, qMinZero && isWildcardIntervals(cls.intervals), true, true);
          let oid: number | undefined;
          if (!branchMandatoryUnb) {
            oid = nextOriginId++;
            leadingBuilders.push({ originId: oid, prefixElements: [...leadPrefix], prefixMinChars: branchMinChars, entryMask: m, exitMask: m, isWildcard: isWildMask(m), elemMinChars: qMin, elemMinFixedWidth: 0 });
            if (!qMinZero) branchMandatoryUnb = true; else leadPrefix.push(e);
          }
          stepUnb(qMinZero, m, m, branchMinChars, qMin, 0, oid); elems.push(e); branchMinChars += qMin; continue;
        }
      }

      const inner = scanGroup(target);
      if (inner.hasLookaround) { if (item.kind === 'repeat') failSigma('Quantified group containing lookaround assertion is not permitted'); hasLook = true; }
      if (qUnb) {
        if (inner.hasUnbounded) failSigma('Nested unbounded quantifiers detected in regex group');
        if ((inner.branches ?? []).some((b) => b.canMatchEmpty)) failSigma('Empty-matchable branch inside unbounded quantified regex group');
        if (hasAmbigAlt(inner.branches ?? [])) failSigma('Overlapping or empty alternation inside unbounded quantified regex group');
        if (inner.internalAmbig) failSigma('Ambiguous nested expression inside unbounded quantified regex group');
        if (hasLoopVarOvlp(inner.branches ?? [])) failSigma('Overlapping variable-width repetition inside unbounded quantified regex group');
        branchHasUnb = true;
      }

      let effAmbigRepeat = 0, ePaths = inner.paths, splitF = item.kind !== 'repeat' ? inner.splitFactor : 1;
      if (item.kind === 'repeat' && !qUnb) {
        if (inner.hasUnbounded) {
          const effU = inner.maxUnboundedRepeat * qMax;
          if (effU > 2) failSigma('Bounded quantifier wraps unbounded regex group beyond safe limit');
          if (effU >= 2 && hasUnboundedBoundaryOvlp(inner.branches ?? [])) failSigma('Self-overlapping unbounded group inside bounded quantifier');
          maxUnbRepeat = Math.max(maxUnbRepeat, effU);
        }
        const hasEmptyBr = (inner.branches ?? []).some((b) => b.canMatchEmpty);
        const hasDeep = hasAmbigAlt(inner.branches ?? []) || inner.deepAmbig || inner.internalAmbig || inner.maxAmbigRepeat > 0 || (qMax >= 2 && (hasEmptyBr || hasLoopVarOvlp(inner.branches ?? [])));
        effAmbigRepeat = qZero || !hasDeep ? 0 : Math.max(inner.maxAmbigRepeat, 1) * qMax;
        if (effAmbigRepeat > MAX_AMBIGUOUS_BOUNDED_REPEAT) failSigma('Ambiguous or self-overlapping expression inside bounded quantified regex group');
        ePaths = qZero ? 1 : powPaths(qMax >= 2 ? capPaths(Math.max(inner.paths, hasEmptyBr ? 2 : 1) * loopSplitFactor(inner.branches ?? [])) : inner.paths, qMax);
        if (ePaths > MAX_SIGMA_PATHS) failSigma('Cumulative bounded group ambiguity exceeds safe limit');
        splitF = qMin === 0 && qMax === 1 ? capPaths(inner.paths * inner.splitFactor + 1) : qMin === 1 && qMax === 1 ? inner.splitFactor : qMin < qMax ? qMax - qMin + 1 : 1;
      } else if (inner.hasUnbounded) maxUnbRepeat = Math.max(maxUnbRepeat, inner.maxUnboundedRepeat);

      if (inner.hasUnbounded) branchHasUnb = true;
      const canEmpty = qMinZero || (inner.branches ?? []).some((b) => b.canMatchEmpty);
      if (!canEmpty) branchAllEmpty = false;
      const qIsVar = qMax === Number.POSITIVE_INFINITY || qMin < qMax, eFirst = qZero ? emptyMask : inner.firstMask, eLast = qZero ? emptyMask : inner.lastMask, eMin = qZero ? 0 : inner.minChars * qMin;
      const elem: SigmaNodeScan = {
        canMatchEmpty: canEmpty, hasUnbounded: qUnb || inner.hasUnbounded, maxUnboundedRepeat: maxUnbRepeat, firstMask: eFirst, lastMask: eLast,
        isVariable: !qZero && (qIsVar || inner.varLastMask !== null), isFixedWidth: !canEmpty && !qIsVar && inner.minFixedWidth > 0, minChars: eMin,
        minFixedWidth: !qIsVar && !canEmpty && inner.minFixedWidth > 0 ? eMin : 0, isLiteralDotStar: qUnb && qMinZero && isWildMask(eFirst) && isWildMask(eLast),
        literalCode: null, varLastMask: qZero ? null : qIsVar ? inner.lastMask : inner.varLastMask, varEntryMask: qZero ? null : qIsVar ? inner.firstMask : inner.varEntryMask,
        splitFactor: splitF, unboundedLastMask: qZero ? null : qUnb ? inner.lastMask : inner.unboundedLastMask, anyUnboundedLastMask: qZero ? null : qUnb ? eLast : inner.anyUnboundedLastMask,
        leadUnboundedMask: qZero ? null : qUnb ? eFirst : inner.leadUnboundedMask, trailBridgedUnboundedMask: qZero ? null : qUnb ? inner.lastMask : inner.trailBridgedUnboundedMask,
        internalAmbig: !qZero && (inner.internalAmbig || effAmbigRepeat > 0 || (qMin === 0 && qMax === 1 && inner.minChars > 0 && inner.paths > 1)),
        deepAmbig: !qZero && (inner.deepAmbig || hasAmbigAlt(inner.branches ?? []) || (qMax >= 2 && (inner.branches ?? []).some((b) => b.canMatchEmpty))),
        hasLookaround: inner.hasLookaround, maxAmbigRepeat: item.kind === 'repeat' && !qUnb ? effAmbigRepeat : inner.maxAmbigRepeat, paths: qZero ? 1 : ePaths,
        varSpan: qZero ? 0 : qUnb ? inner.varSpan : capBoundedWork((qMax > qMin ? qMax - qMin : 0) + inner.varSpan * qMax),
        repeats: qZero ? 0 : qUnb ? inner.repeats : inner.repeats > 0 ? capBoundedWork(inner.repeats * qMax) : qMax,
        branches: inner.branches, leadingBridgedEntries: [], trailingBridgedEntries: [],
      };
      elems.push(elem);

      if (!qZero && qUnb) {
        let oid: number | undefined;
        if (!branchMandatoryUnb) {
          oid = nextOriginId++;
          leadingBuilders.push({ originId: oid, prefixElements: [...leadPrefix], prefixMinChars: branchMinChars, entryMask: eFirst, exitMask: eLast, isWildcard: isWildMask(eLast), elemMinChars: eMin, elemMinFixedWidth: inner.minFixedWidth });
          if (!canEmpty) branchMandatoryUnb = true; else leadPrefix.push(elem);
        }
        stepUnb(canEmpty, eFirst, eLast, branchMinChars, eMin, inner.minFixedWidth, oid);
      } else if (!qZero && inner.hasUnbounded) {
        const collect = !branchMandatoryUnb;
        stepUnbGroup(inner, qMinZero, collect);
        if (collect) { if (!canEmpty) branchMandatoryUnb = true; else leadPrefix.push(elem); }
      } else { if (!branchMandatoryUnb) leadPrefix.push(elem); stepNonUnb(elem); }
      branchMinChars += eMin;
    }

    const hasSeqOvlp = elems.some((_e, idx) => overlapsNext(elems, idx));
    let brPaths = 1, brSpan = lookaroundVarSpan, brRep = lookaroundRepeats;
    for (const e of elems) { brPaths = capPaths(brPaths * e.paths); brSpan = capBoundedWork(brSpan + e.varSpan); brRep = capBoundedWork(brRep + e.repeats); }
    if (brPaths > MAX_SIGMA_PATHS) failSigma('Cumulative ambiguity across Sigma regex branch exceeds safe limit');
    if (hasLook && (branchHasUnb || hasSeqOvlp || elems.some((e) => e.internalAmbig || e.deepAmbig) || brPaths > 1 || (lookaroundVarSpan > 0 && brSpan > MAX_SIGMA_VAR_SPAN) || (lookaroundRepeats > 0 && brRep > MAX_SIGMA_VAR_SPAN))) {
      failSigma('Lookaround combined with unbounded or ambiguous regex expression');
    }
    if (!isUniformCounter(isRootBranch, leadAnchor, trailAnchor, elems)) {
      for (const c of completed) validateFinishedChain(c.entry, c.hasTrailMismatch, false, leadAnchor, false, numClasses);
      for (const e of activeChains) validateFinishedChain(e, e.bridged || trailAnchor, !e.bridged && e.isWildcard, leadAnchor, trailAnchor, numClasses);
    }

    const firstMask = new Uint32Array(predWords), lastMask = new Uint32Array(predWords);
    for (const e of elems) { orMaskInto(firstMask, e.firstMask, predWords); if (!e.canMatchEmpty) break; }
    for (let k = elems.length - 1; k >= 0; k -= 1) { orMaskInto(lastMask, elems[k]!.lastMask, predWords); if (!elems[k]!.canMatchEmpty) break; }
    let leadUnb: Uint32Array | null = null, trUnb: Uint32Array | null = null, trVar: Uint32Array | null = null, trVarEnt: Uint32Array | null = null, anyUnb: Uint32Array | null = null, splitFact = 1;
    for (const e of elems) { if (e.leadUnboundedMask !== null) leadUnb = mergeNullableMasks(leadUnb, e.leadUnboundedMask, predWords); if (!e.canMatchEmpty) break; }
    for (let k = elems.length - 1; k >= 0; k -= 1) {
      const e = elems[k]!;
      if (e.unboundedLastMask !== null) trUnb = mergeNullableMasks(trUnb, e.unboundedLastMask, predWords);
      if (e.varLastMask !== null) trVar = mergeNullableMasks(trVar, e.varLastMask, predWords);
      if (e.varEntryMask !== null) trVarEnt = mergeNullableMasks(trVarEnt, e.varEntryMask, predWords);
      if (e.isVariable && e.splitFactor > splitFact) splitFact = e.splitFactor;
      if (!e.canMatchEmpty) break;
    }
    let trBrUnb: Uint32Array | null = trUnb;
    for (const entry of activeChains) trBrUnb = mergeNullableMasks(trBrUnb, entry.mask, predWords);
    for (const e of elems) if (e.anyUnboundedLastMask !== null) anyUnb = mergeNullableMasks(anyUnb, e.anyUnboundedLastMask, predWords);
    const leadOut = isRootBranch || leadingBuilders.length === 0 ? [] : leadingBuilders.map((l) => ({ ...l, linkedEntries: activeChains.filter((e) => originsMatch(e.originIds, l.originId)) }));
    const trailOut = isRootBranch || activeChains.length === 0 ? [] : leadingBuilders.length === 0 ? [...activeChains] : activeChains.filter((e) => !leadingBuilders.some((l) => originsMatch(e.originIds, l.originId)));
    return { canMatchEmpty: branchAllEmpty, hasUnbounded: branchHasUnb, maxUnboundedRepeat: maxUnbRepeat, firstMask, lastMask, isVariable: elems.some((e) => e.isVariable), isFixedWidth: false, minChars: branchMinChars, minFixedWidth: 0, isLiteralDotStar: false, literalCode: null, varLastMask: trVar, varEntryMask: trVarEnt, splitFactor: splitFact, unboundedLastMask: trUnb, anyUnboundedLastMask: anyUnb, leadUnboundedMask: leadUnb, trailBridgedUnboundedMask: trBrUnb, internalAmbig: hasSeqOvlp || elems.some((e) => e.internalAmbig), deepAmbig: elems.some((e) => e.deepAmbig), hasLookaround: hasLook, maxAmbigRepeat: Math.max(0, ...elems.map((e) => e.maxAmbigRepeat)), paths: brPaths, varSpan: brSpan, repeats: brRep, elements: elems, leadingBridgedEntries: leadOut, trailingBridgedEntries: boundActiveChains(trailOut, predWords) };
  };

  const scanGroup = (cur: AstNode): SigmaNodeScan => {
    const raw = cur.kind === 'alt' ? cur.branches.map((b) => (b.kind === 'seq' ? b.items : [b])) : [cur.kind === 'seq' ? cur.items : cur.kind === 'capture' ? (cur.child.kind === 'seq' ? cur.child.items : [cur.child]) : [cur]];
    const branches = raw.map((items) => scanBranch(items, cur === astNode && isRootPattern));
    const firstMask = new Uint32Array(predWords), lastMask = new Uint32Array(predWords);
    let leadUnb: Uint32Array | null = null, trUnb: Uint32Array | null = null, anyUnb: Uint32Array | null = null, trBrUnb: Uint32Array | null = null, trVar: Uint32Array | null = null, trVarEnt: Uint32Array | null = null, anyEmpty = false, anyNonEmpty = false, maxSpan = 0, grpReps = 0;
    for (const br of branches) {
      orMaskInto(firstMask, br.firstMask, predWords); orMaskInto(lastMask, br.lastMask, predWords);
      leadUnb = mergeNullableMasks(leadUnb, br.leadUnboundedMask, predWords); trUnb = mergeNullableMasks(trUnb, br.unboundedLastMask, predWords); anyUnb = mergeNullableMasks(anyUnb, br.anyUnboundedLastMask, predWords); trBrUnb = mergeNullableMasks(trBrUnb, br.trailBridgedUnboundedMask, predWords);
      trVar = mergeNullableMasks(trVar, br.varLastMask, predWords); trVarEnt = mergeNullableMasks(trVarEnt, br.varEntryMask, predWords);
      if (br.canMatchEmpty) anyEmpty = true; else anyNonEmpty = true; maxSpan = Math.max(maxSpan, br.varSpan); grpReps = capBoundedWork(grpReps + br.repeats);
    }
    if (anyEmpty && anyNonEmpty) { trVar = mergeNullableMasks(trVar, lastMask, predWords); trVarEnt = mergeNullableMasks(trVarEnt, firstMask, predWords); }
    let grpPaths = Math.max(1, ...branches.map((b) => b.paths));
    if (branches.length >= 2) {
      for (let c = 0; c < numClasses; c += 1) {
        const w = c >>> 5, bit = (1 << (c & 31)) >>> 0; let sum = 0;
        for (const br of branches) if (br.canMatchEmpty || (br.firstMask[w]! & bit) !== 0) sum = capPaths(sum + br.paths);
        if (sum > grpPaths) grpPaths = sum;
      }
    }
    if (grpPaths > MAX_SIGMA_PATHS) failSigma('Cumulative ambiguity across Sigma regex alternations exceeds safe limit');
    const ambigAlt = hasAmbigAlt(branches);
    return { canMatchEmpty: anyEmpty, hasUnbounded: branches.some((b) => b.hasUnbounded), maxUnboundedRepeat: Math.max(1, ...branches.map((b) => b.maxUnboundedRepeat)), firstMask, lastMask, isVariable: false, isFixedWidth: false, minChars: Math.min(...branches.map((b) => b.minChars)), minFixedWidth: branches.every((b) => (b.elements ?? []).every((e) => e.isFixedWidth) && b.minChars >= 3) ? Math.min(...branches.map((b) => b.minChars)) : 0, isLiteralDotStar: false, literalCode: null, varLastMask: trVar, varEntryMask: trVarEnt, splitFactor: Math.max(1, ...branches.map((b) => b.splitFactor)), unboundedLastMask: trUnb, anyUnboundedLastMask: anyUnb, leadUnboundedMask: leadUnb, trailBridgedUnboundedMask: trBrUnb, internalAmbig: ambigAlt || branches.some((b) => b.internalAmbig), deepAmbig: ambigAlt || branches.some((b) => b.deepAmbig), hasLookaround: branches.some((b) => b.hasLookaround), maxAmbigRepeat: Math.max(0, ...branches.map((b) => b.maxAmbigRepeat), ambigAlt ? 1 : 0), paths: grpPaths, varSpan: maxSpan, repeats: grpReps, branches, leadingBridgedEntries: [], trailingBridgedEntries: [] };
  };

  scanGroup(astNode);
}

/**
 * Enforces strict Sigma-profile regex safety (`policy === 'sigma'`) over `rawPattern`,
 * `normalizedJs`, the already-parsed {@link ParsedRegexAstResult}, and its {@link MintermPartition}.
 */
export function assertSigmaRegexPolicy(rawPattern: string, normalizedJs: string, parsed: ParsedRegexAstResult, partition: MintermPartition, lookaroundVarSpan: number, lookaroundRepeats: number, skipMaxLengthCheck = false): void {
  const maxLen = MAX_SIGMA_REGEX_PATTERN_LENGTH * (skipMaxLengthCheck ? 6 : 1);
  if (rawPattern.length > maxLen || normalizedJs.length > maxLen) {
    failSigma(`Regex pattern exceeds maximum safe length (${maxLen})`);
  }
  if (parsed.maxGroupDepth > MAX_REGEX_GROUP_DEPTH) failSigma(`Regex group nesting exceeds safe depth (${MAX_REGEX_GROUP_DEPTH})`);
  if (parsed.syntaxError) return;
  if (parsed.hasNestedLookaround) failSigma('Nested regex lookarounds are not permitted under Sigma policy');
  if (parsed.hasQuantifiedLookaround) failSigma('Quantified regex lookarounds are not permitted under Sigma policy');
  if (parsed.hasLookaround && parsed.hasLookaroundAfterVariable) failSigma('Lookaround combined with variable-width prefix under Sigma policy');
  checkSigmaAstTree(parsed.ast, partition, true, lookaroundVarSpan, lookaroundRepeats);
}
