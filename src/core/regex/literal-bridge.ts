// SPDX-License-Identifier: Apache-2.0
/**
 * Literal separator extraction, KMP period/stride calculators, and F-4a sound keep-31+1
 * conservative-summary overflow capping for bridged bounded-variable tracking.
 */

import { intervalKey, masksOverlap, mergeNullableMasks, orMaskInto } from './minterm.js';
import {
  type AstNode,
  type LeadContribution,
  type LeadingBridgedVar,
  MAX_BRIDGED_VAR_ENTRIES,
  MAX_LITERAL_BRIDGE_LEN,
  MAX_PREFIX_STRIDE,
  MERGED_ORIGIN_ID,
  type MintermPartition,
  type SipserBoundedTarget,
  type TrailingBridgedVar,
} from './types.js';

/** Fixed literal code-unit sequence extracted from an AST subtree. */
export interface LiteralExtract {
  readonly codes: readonly number[];
  readonly foldedMask: number;
}

/** Leading fixed literal prefix extracted from a partial or full AST subtree. */
export interface LeadingLiteralPrefixExtract {
  readonly codes: readonly number[];
  readonly isCompleteFixedLiteral: boolean;
  readonly foldedMask: number;
}

/** Returns canonical literal code and case-folding parity for a single-char class, or `null`. */
export function extractClassLiteralCode(
  intervals: readonly number[],
): { readonly code: number; readonly foldedMask: number } | null {
  if (intervals.length === 2 && intervals[0] === intervals[1]) {
    const code = intervals[0]!;
    const isAsciiLetter = (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
    return { code, foldedMask: isAsciiLetter ? 2 : 0 };
  }
  if (
    intervals.length === 4 &&
    intervals[0] === intervals[1] &&
    intervals[2] === intervals[3] &&
    intervals[0]! >= 65 &&
    intervals[0]! <= 90 &&
    intervals[2]! === intervals[0]! + 32
  ) {
    return { code: intervals[2]!, foldedMask: 1 };
  }
  return null;
}

/** Extracts an exact fixed-length literal string from `astNode`, or `null` if non-literal. */
export function extractFixedLiteralCodes(
  astNode: AstNode,
  maxLen = MAX_LITERAL_BRIDGE_LEN,
): LiteralExtract | null {
  switch (astNode.kind) {
    case 'empty':
    case 'assert':
      return null;
    case 'class': {
      const cls = extractClassLiteralCode(astNode.intervals);
      return cls === null || maxLen < 1 ? null : { codes: [cls.code], foldedMask: cls.foldedMask };
    }
    case 'capture':
      return extractFixedLiteralCodes(astNode.child, maxLen);
    case 'alt':
      return astNode.branches.length === 1 ? extractFixedLiteralCodes(astNode.branches[0]!, maxLen) : null;
    case 'repeat': {
      if (astNode.min !== astNode.max || astNode.min < 1 || astNode.min > maxLen) return null;
      const inner = extractFixedLiteralCodes(astNode.child, maxLen);
      if (inner === null || inner.codes.length === 0 || inner.codes.length * astNode.min > maxLen) {
        return null;
      }
      const codes: number[] = [];
      for (let k = 0; k < astNode.min; k += 1) codes.push(...inner.codes);
      return { codes, foldedMask: inner.foldedMask };
    }
    case 'seq': {
      if (astNode.items.length === 0) return null;
      const codes: number[] = [];
      let foldedMask = 0;
      for (const item of astNode.items) {
        const part = extractFixedLiteralCodes(item, maxLen - codes.length);
        if (part === null) return null;
        foldedMask |= part.foldedMask;
        if (foldedMask === 3) return null;
        codes.push(...part.codes);
        if (codes.length > maxLen) return null;
      }
      return codes.length > 0 ? { codes, foldedMask } : null;
    }
  }
}

/** Extracts the maximal leading literal prefix from `astNode` up to `maxLen` code units. */
export function extractLeadingLiteralPrefix(
  astNode: AstNode,
  maxLen = MAX_LITERAL_BRIDGE_LEN,
): LeadingLiteralPrefixExtract {
  const exact = extractFixedLiteralCodes(astNode, maxLen);
  if (exact !== null) {
    return { codes: exact.codes, isCompleteFixedLiteral: true, foldedMask: exact.foldedMask };
  }
  switch (astNode.kind) {
    case 'capture':
      return extractLeadingLiteralPrefix(astNode.child, maxLen);
    case 'alt':
      return astNode.branches.length === 1
        ? extractLeadingLiteralPrefix(astNode.branches[0]!, maxLen)
        : { codes: [], isCompleteFixedLiteral: false, foldedMask: 0 };
    case 'seq': {
      const codes: number[] = [];
      let foldedMask = 0;
      for (const item of astNode.items) {
        const part = extractLeadingLiteralPrefix(item, maxLen - codes.length);
        if (part.codes.length === 0) return { codes, isCompleteFixedLiteral: false, foldedMask };
        const combinedMask = foldedMask | part.foldedMask;
        if (combinedMask === 3 || codes.length + part.codes.length > maxLen) {
          return { codes, isCompleteFixedLiteral: false, foldedMask };
        }
        foldedMask = combinedMask;
        codes.push(...part.codes);
        if (!part.isCompleteFixedLiteral) return { codes, isCompleteFixedLiteral: false, foldedMask };
      }
      return { codes, isCompleteFixedLiteral: codes.length > 0, foldedMask };
    }
    case 'repeat': {
      if (astNode.min >= 1 && astNode.min <= maxLen && astNode.max === astNode.min) {
        const part = extractLeadingLiteralPrefix(astNode.child, maxLen);
        if (part.codes.length > 0 && part.isCompleteFixedLiteral && part.codes.length * astNode.min <= maxLen) {
          const codes: number[] = [];
          for (let k = 0; k < astNode.min; k += 1) codes.push(...part.codes);
          return { codes, isCompleteFixedLiteral: true, foldedMask: part.foldedMask };
        }
      }
      return { codes: [], isCompleteFixedLiteral: false, foldedMask: 0 };
    }
    case 'empty':
    case 'assert':
    case 'class':
      return { codes: [], isCompleteFixedLiteral: false, foldedMask: 0 };
  }
}

/** Expands up to `maxBranches` fixed-literal alternative strings from `astNode`, or `null`. */
export function extractAltLiteralBranches(
  astNode: AstNode,
  maxBranches = MAX_PREFIX_STRIDE,
  maxLen = MAX_LITERAL_BRIDGE_LEN,
): { readonly branches: readonly (readonly number[])[]; readonly foldedMask: number } | null {
  switch (astNode.kind) {
    case 'empty':
    case 'assert':
      return null;
    case 'class': {
      const cls = extractClassLiteralCode(astNode.intervals);
      return cls === null || maxLen < 1 ? null : { branches: [[cls.code]], foldedMask: cls.foldedMask };
    }
    case 'capture':
      return extractAltLiteralBranches(astNode.child, maxBranches, maxLen);
    case 'repeat': {
      if (astNode.min !== astNode.max || astNode.min < 1 || astNode.min > maxLen) return null;
      const inner = extractAltLiteralBranches(astNode.child, maxBranches, maxLen);
      if (inner === null || inner.branches.length !== 1) return null;
      const single = inner.branches[0]!;
      if (single.length * astNode.min > maxLen) return null;
      const repeated: number[] = [];
      for (let k = 0; k < astNode.min; k += 1) repeated.push(...single);
      return { branches: [repeated], foldedMask: inner.foldedMask };
    }
    case 'alt': {
      if (astNode.branches.length === 0 || astNode.branches.length > maxBranches) return null;
      const out: number[][] = [];
      let foldedMask = 0;
      for (const br of astNode.branches) {
        const sub = extractAltLiteralBranches(br, maxBranches, maxLen);
        if (sub === null) return null;
        foldedMask |= sub.foldedMask;
        if (foldedMask === 3) return null;
        for (const sb of sub.branches) {
          if (sb.length === 0 || sb.length > maxLen) return null;
          out.push([...sb]);
          if (out.length > maxBranches) return null;
        }
      }
      return out.length > 0 ? { branches: out, foldedMask } : null;
    }
    case 'seq': {
      if (astNode.items.length === 0) return null;
      let acc: number[][] = [[]];
      let foldedMask = 0;
      for (const item of astNode.items) {
        const sub = extractAltLiteralBranches(item, maxBranches, maxLen);
        if (sub === null) return null;
        foldedMask |= sub.foldedMask;
        if (foldedMask === 3 || acc.length * sub.branches.length > maxBranches) return null;
        const nextAcc: number[][] = [];
        for (const prefix of acc) {
          for (const suffix of sub.branches) {
            if (prefix.length + suffix.length > maxLen) return null;
            nextAcc.push([...prefix, ...suffix]);
          }
        }
        acc = nextAcc;
      }
      return acc.every((b) => b.length > 0) ? { branches: acc, foldedMask } : null;
    }
  }
}

/** Computes the minimal period of `codes` via the KMP prefix function. */
export function computeMinStringPeriod(codes: readonly number[]): number {
  const n = codes.length;
  if (n <= 1) return Math.max(1, n);
  const pi = new Int32Array(n);
  for (let i = 1; i < n; i += 1) {
    let j = pi[i - 1]!;
    while (j > 0 && codes[i] !== codes[j]) j = pi[j - 1]!;
    if (codes[i] === codes[j]) j += 1;
    pi[i] = j;
  }
  return n - pi[n - 1]!;
}

/** Computes the minimum overlap shift stride across fixed-literal prefix branches. */
export function computeAltLiteralStride(branches: readonly (readonly number[])[]): number {
  if (branches.length === 0) return 1;
  let minLen = Number.POSITIVE_INFINITY;
  for (const b of branches) {
    if (b.length === 0) return 1;
    if (b.length < minLen) minLen = b.length;
  }
  let minStride = Math.min(MAX_PREFIX_STRIDE, minLen);
  for (let i = 0; i < branches.length; i += 1) {
    const sa = branches[i]!;
    for (let j = 0; j < branches.length; j += 1) {
      const sb = branches[j]!;
      const dLimit = Math.min(sa.length, minStride);
      for (let d = 1; d < dLimit; d += 1) {
        const overlapLen = Math.min(sa.length - d, sb.length);
        let matches = true;
        for (let t = 0; t < overlapLen; t += 1) {
          if (sa[d + t] !== sb[t]) {
            matches = false;
            break;
          }
        }
        if (matches) {
          minStride = d;
          break;
        }
      }
    }
  }
  return Math.min(MAX_PREFIX_STRIDE, minStride);
}

/** Computes minimum overlap stride across a leading sequence of literal prefix items. */
export function computeSeqPrefixStride(items: readonly AstNode[], limitIdx: number): number {
  let branches: number[][] = [[]];
  let foldedMask = 0;
  for (let k = 0; k < limitIdx; k += 1) {
    const sub = extractAltLiteralBranches(items[k]!, MAX_PREFIX_STRIDE, MAX_LITERAL_BRIDGE_LEN);
    if (sub === null) return 1;
    foldedMask |= sub.foldedMask;
    if (foldedMask === 3 || branches.length * sub.branches.length > MAX_PREFIX_STRIDE) return 1;
    const next: number[][] = [];
    for (const p of branches) {
      for (const s of sub.branches) {
        if (p.length + s.length > MAX_LITERAL_BRIDGE_LEN) return 1;
        next.push([...p, ...s]);
      }
    }
    branches = next;
  }
  return branches.every((b) => b.length > 0)
    ? Math.min(MAX_PREFIX_STRIDE, computeAltLiteralStride(branches))
    : 1;
}

/** Computes minimum overlap stride of a single AST item when it expands to fixed literals. */
export function computeItemLiteralStride(astNode: AstNode): number {
  const sub = extractAltLiteralBranches(astNode, MAX_PREFIX_STRIDE, MAX_LITERAL_BRIDGE_LEN);
  return sub === null || sub.branches.some((b) => b.length === 0)
    ? 1
    : Math.min(MAX_PREFIX_STRIDE, computeAltLiteralStride(sub.branches));
}

/** Returns `true` when characters matched by `mask` can satisfy `astNode` across a bridge. */
export function canMaskBridgeNode(
  mask: Uint32Array,
  astNode: AstNode,
  partition: MintermPartition,
  getPidMask: (pid: number) => Uint32Array,
): boolean {
  switch (astNode.kind) {
    case 'empty':
    case 'assert':
      return true;
    case 'class': {
      const pid = partition.predIntervalKeys.get(intervalKey(astNode.intervals)) ?? 0;
      return masksOverlap(mask, getPidMask(pid), partition.predWords);
    }
    case 'capture':
      return canMaskBridgeNode(mask, astNode.child, partition, getPidMask);
    case 'seq':
      return astNode.items.every((item) => canMaskBridgeNode(mask, item, partition, getPidMask));
    case 'alt':
      return astNode.branches.some((b) => canMaskBridgeNode(mask, b, partition, getPidMask));
    case 'repeat':
      return astNode.min === 0 || canMaskBridgeNode(mask, astNode.child, partition, getPidMask);
  }
}

/** Computes the minimum period across the joined separator and leading prefix literals. */
export function computeCombinedBridgePeriod(
  sepLiteralCodes: readonly number[],
  sepAcceptingLiteralPrefix: boolean,
  sepFoldedMask: number,
  sepUnboundedLastMask: Uint32Array | null,
  lead: LeadingBridgedVar,
  predWords: number,
): number {
  const combUnboundedLastMask = mergeNullableMasks(
    sepUnboundedLastMask,
    lead.prefixUnboundedLastMask,
    predWords,
  );
  if (
    combUnboundedLastMask !== null &&
    masksOverlap(combUnboundedLastMask, lead.firstMask, predWords)
  ) {
    return 1;
  }
  if (
    sepAcceptingLiteralPrefix &&
    lead.prefixLiteralCodes.length > 0 &&
    (sepFoldedMask | lead.prefixFoldedMask) !== 3 &&
    sepLiteralCodes.length + lead.prefixLiteralCodes.length <= MAX_LITERAL_BRIDGE_LEN
  ) {
    return computeMinStringPeriod([...sepLiteralCodes, ...lead.prefixLiteralCodes]);
  }
  return sepLiteralCodes.length > 0 ? computeMinStringPeriod(sepLiteralCodes) : 1;
}

/** Deduplicates `entries` and folds overflow past 31 into 1 `MERGED_ORIGIN_ID` wildcard. */
export function capLeadContributions(entries: readonly LeadContribution[]): LeadContribution[] {
  const byId = new Map<number, { factor: number; len: number }>();
  for (const e of entries) {
    const prev = byId.get(e.leadId);
    if (prev === undefined) {
      byId.set(e.leadId, { factor: e.factor, len: e.len });
    } else {
      if (e.factor > prev.factor) prev.factor = e.factor;
      if (e.len > prev.len) prev.len = e.len;
    }
  }
  if (byId.size <= MAX_BRIDGED_VAR_ENTRIES) {
    const out: LeadContribution[] = [];
    for (const [leadId, info] of byId) {
      out.push({ leadId, factor: info.factor, len: info.len });
    }
    return out;
  }

  let mergedFactor = 0;
  let mergedLen = 0;
  const concrete: LeadContribution[] = [];
  for (const [leadId, info] of byId) {
    if (leadId === MERGED_ORIGIN_ID) {
      if (info.factor > mergedFactor) mergedFactor = info.factor;
      if (info.len > mergedLen) mergedLen = info.len;
    } else {
      concrete.push({ leadId, factor: info.factor, len: info.len });
    }
  }
  concrete.sort((a, b) => b.factor - a.factor || b.len - a.len);
  const keepCount = MAX_BRIDGED_VAR_ENTRIES - 1;
  const head = concrete.slice(0, keepCount);
  for (let i = keepCount; i < concrete.length; i += 1) {
    const item = concrete[i]!;
    if (item.factor > mergedFactor) mergedFactor = item.factor;
    if (item.len > mergedLen) mergedLen = item.len;
  }
  head.push({ leadId: MERGED_ORIGIN_ID, factor: mergedFactor, len: mergedLen });
  return head;
}

/** Caps leading bridged-var entries at 32 by keeping top 31 + 1 sound conservative merge. */
export function capLeadingBridgedVars(
  entries: readonly LeadingBridgedVar[],
  predWords: number,
): LeadingBridgedVar[] {
  if (entries.length <= MAX_BRIDGED_VAR_ENTRIES) return [...entries];
  const sorted = [...entries].sort(
    (a, b) => b.maxSubChainProd - a.maxSubChainProd || b.chainLen - a.chainLen,
  );
  const keepCount = MAX_BRIDGED_VAR_ENTRIES - 1;
  const head = sorted.slice(0, keepCount);
  const tail = sorted.slice(keepCount);
  const varBodyMask = new Uint32Array(predWords);
  const firstMask = new Uint32Array(predWords);
  let maxSubChainProd = 0;
  let chainLen = 0;
  let prefixUnboundedLastMask: Uint32Array | null = null;
  for (const e of tail) {
    orMaskInto(varBodyMask, e.varBodyMask, predWords);
    orMaskInto(firstMask, e.firstMask, predWords);
    if (e.maxSubChainProd > maxSubChainProd) maxSubChainProd = e.maxSubChainProd;
    if (e.chainLen > chainLen) chainLen = e.chainLen;
    if (e.prefixUnboundedLastMask !== null) {
      prefixUnboundedLastMask = mergeNullableMasks(
        prefixUnboundedLastMask,
        e.prefixUnboundedLastMask,
        predWords,
      );
    }
  }
  head.push({
    leadId: MERGED_ORIGIN_ID,
    varBodyMask,
    firstMask,
    maxSubChainProd,
    chainLen,
    prefixBridgeNodes: [],
    prefixLiteralCodes: [],
    prefixAcceptingLiteralPrefix: false,
    prefixFoldedMask: 0,
    prefixUnboundedLastMask,
  });
  return head;
}

/** Caps trailing bridged-var entries at 32 by keeping top 31 + 1 sound conservative merge. */
export function capTrailingBridgedVars(
  entries: readonly TrailingBridgedVar[],
  predWords: number,
): TrailingBridgedVar[] {
  if (entries.length <= MAX_BRIDGED_VAR_ENTRIES) return [...entries];
  const sorted = [...entries].sort(
    (a, b) =>
      b.prefixProd * (b.selfSpan + 1) - a.prefixProd * (a.selfSpan + 1) ||
      b.prefixChainLen - a.prefixChainLen,
  );
  const keepCount = MAX_BRIDGED_VAR_ENTRIES - 1;
  const head = sorted.slice(0, keepCount);
  const tail = sorted.slice(keepCount);
  const varBodyMask = new Uint32Array(predWords);
  let selfSpan = 0;
  let prefixProd = 0;
  let prefixChainLen = 0;
  let sepUnboundedLastMask: Uint32Array | null = null;
  const combinedFromLeads: LeadContribution[] = [];
  for (const e of tail) {
    orMaskInto(varBodyMask, e.varBodyMask, predWords);
    if (e.selfSpan > selfSpan) selfSpan = e.selfSpan;
    if (e.prefixProd > prefixProd) prefixProd = e.prefixProd;
    if (e.prefixChainLen > prefixChainLen) prefixChainLen = e.prefixChainLen;
    if (e.sepUnboundedLastMask !== null) {
      sepUnboundedLastMask = mergeNullableMasks(
        sepUnboundedLastMask,
        e.sepUnboundedLastMask,
        predWords,
      );
    }
    combinedFromLeads.push(...e.fromLeads);
  }
  head.push({
    varBodyMask,
    selfSpan,
    prefixProd,
    prefixChainLen,
    sepLiteralCodes: [],
    sepAcceptingLiteralPrefix: false,
    sepFoldedMask: 0,
    sepUnboundedLastMask,
    fromLeads: capLeadContributions(combinedFromLeads),
  });
  return head;
}

/** Caps Sipser bounded targets at 32 by keeping top 31 + 1 sound conservative OR-merge. */
export function capSipserTargets(
  entries: readonly SipserBoundedTarget[],
  predWords: number,
): SipserBoundedTarget[] {
  if (entries.length <= MAX_BRIDGED_VAR_ENTRIES) return [...entries];
  const score = (e: SipserBoundedTarget): number =>
    Math.max(e.maxRep, e.expandedAtoms) || e.maxRep || e.expandedAtoms;
  const sorted = [...entries].sort(
    (a, b) => score(b) - score(a) || b.maxRep - a.maxRep || b.expandedAtoms - a.expandedAtoms,
  );
  const keepCount = MAX_BRIDGED_VAR_ENTRIES - 1;
  const head = sorted.slice(0, keepCount);
  const tail = sorted.slice(keepCount);
  const firstMask = new Uint32Array(predWords);
  let maxRep = 0;
  let expandedAtoms = 0;
  for (const e of tail) {
    orMaskInto(firstMask, e.firstMask, predWords);
    if (e.maxRep > maxRep) maxRep = e.maxRep;
    if (e.expandedAtoms > expandedAtoms) expandedAtoms = e.expandedAtoms;
  }
  head.push({
    firstMask,
    maxRep,
    expandedAtoms,
    canMatchEmpty: tail.every((e) => e.canMatchEmpty),
  });
  return head;
}
