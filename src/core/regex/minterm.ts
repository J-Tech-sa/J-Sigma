// SPDX-License-Identifier: Apache-2.0
/**
 * Minterm alphabet partition over `[0, 65535]`, predicate class bitmask builders,
 * and shared multi-word bitset operations.
 */

import {
  type AstNode,
  isLineTerminatorCode,
  isWordCode,
  MAX_ANALYSIS_MINT_CLASSES,
  type MintermPartition,
} from './types.js';
import { WORD_INTERVALS } from './unicode-tables.js';

const LINE_TERMINATOR_INTERVALS: readonly number[] = [10, 10, 13, 13, 0x2028, 0x2029];

/** Builds a compact string key for a sorted interval array. */
export function intervalKey(intervals: readonly number[]): string {
  if (intervals.length === 2) {
    return `${intervals[0]!},${intervals[1]!}`;
  }
  return intervals.join(',');
}

/** Binary-searches whether `code` lies inside sorted `[lo, hi]` interval pairs. */
export function codeInIntervals(code: number, ivs: readonly number[]): boolean {
  let left = 0;
  let right = ivs.length >>> 1;
  while (left < right) {
    const mid = (left + right) >>> 1;
    const lo = ivs[mid * 2]!;
    const hi = ivs[mid * 2 + 1]!;
    if (code < lo) {
      right = mid;
    } else if (code > hi) {
      left = mid + 1;
    } else {
      return true;
    }
  }
  return false;
}

function collectClassPredicates(
  astNode: AstNode,
  keyToId: Map<string, number>,
  uniqueIntervals: (readonly number[])[],
  priorityFlag: boolean[],
  assertFlags: { hasWord: boolean; hasMl: boolean },
): void {
  switch (astNode.kind) {
    case 'empty':
      return;
    case 'assert':
      if (astNode.assertKind === 'word' || astNode.assertKind === 'non_word') {
        assertFlags.hasWord = true;
      } else if ((astNode.assertKind === 'start' || astNode.assertKind === 'end') && astNode.multiline) {
        assertFlags.hasMl = true;
      }
      return;
    case 'capture':
      collectClassPredicates(astNode.child, keyToId, uniqueIntervals, priorityFlag, assertFlags);
      return;
    case 'class': {
      const k = intervalKey(astNode.intervals);
      let id = keyToId.get(k);
      if (id === undefined) {
        id = uniqueIntervals.length;
        keyToId.set(k, id);
        uniqueIntervals.push(astNode.intervals);
        priorityFlag.push(astNode.inLoopOrAlt);
      } else if (astNode.inLoopOrAlt) {
        priorityFlag[id] = true;
      }
      return;
    }
    case 'seq':
      for (const item of astNode.items) {
        collectClassPredicates(item, keyToId, uniqueIntervals, priorityFlag, assertFlags);
      }
      return;
    case 'alt':
      for (const br of astNode.branches) {
        collectClassPredicates(br, keyToId, uniqueIntervals, priorityFlag, assertFlags);
      }
      return;
    case 'repeat':
      collectClassPredicates(astNode.child, keyToId, uniqueIntervals, priorityFlag, assertFlags);
      return;
  }
}

/** Partitions `[0, 65535]` into minimal disjoint character minterm classes for `ast`. */
export function buildMintermPartition(ast: AstNode): MintermPartition {
  const predIntervalKeys = new Map<string, number>();
  const uniqueIntervals: (readonly number[])[] = [];
  const predPriority: boolean[] = [];
  const assertFlags = { hasWord: false, hasMl: false };
  collectClassPredicates(ast, predIntervalKeys, uniqueIntervals, predPriority, assertFlags);

  const splitIntervals: (readonly number[])[] = [...uniqueIntervals];
  if (assertFlags.hasWord) splitIntervals.push(WORD_INTERVALS);
  if (assertFlags.hasMl) splitIntervals.push(LINE_TERMINATOR_INTERVALS);

  const boundarySet = new Set<number>([0, 65536]);
  for (const ivs of splitIntervals) {
    for (let i = 0; i < ivs.length; i += 2) {
      boundarySet.add(ivs[i]!);
      boundarySet.add(ivs[i + 1]! + 1);
    }
  }
  const boundaries = Array.from(boundarySet).sort((a, b) => a - b);
  const numElems = boundaries.length - 1;
  const elemClass = new Int32Array(numElems);
  let numRuntimeClasses = 1;

  const classSplitTarget = new Int32Array(Math.max(16, numElems));
  const inPred = new Uint8Array(numElems);

  for (const ivs of splitIntervals) {
    inPred.fill(0);
    let bIdx = 0;
    for (let i = 0; i < ivs.length; i += 2) {
      const lo = ivs[i]!;
      const hiPlus1 = ivs[i + 1]! + 1;
      while (bIdx < numElems && boundaries[bIdx + 1]! <= lo) {
        bIdx += 1;
      }
      while (bIdx < numElems && boundaries[bIdx]! < hiPlus1) {
        inPred[bIdx] = 1;
        bIdx += 1;
      }
    }

    const seenState = new Uint8Array(numRuntimeClasses);
    for (let e = 0; e < numElems; e += 1) {
      const c = elemClass[e]!;
      seenState[c] = (seenState[c]! | (inPred[e] === 1 ? 2 : 1)) as number;
    }
    classSplitTarget.fill(-1, 0, numRuntimeClasses);
    let nextClassCount = numRuntimeClasses;
    for (let c = 0; c < numRuntimeClasses; c += 1) {
      if (seenState[c] === 3) {
        classSplitTarget[c] = nextClassCount;
        nextClassCount += 1;
      }
    }
    if (nextClassCount > numRuntimeClasses) {
      for (let e = 0; e < numElems; e += 1) {
        if (inPred[e] === 1) {
          const target = classSplitTarget[elemClass[e]!]!;
          if (target >= 0) {
            elemClass[e] = target;
          }
        }
      }
      numRuntimeClasses = nextClassCount;
    }
  }

  const asciiClass = new Uint16Array(128);
  const nonAsciiStartsList: number[] = [];
  const nonAsciiClassesList: number[] = [];
  for (let e = 0; e < numElems; e += 1) {
    const start = boundaries[e]!;
    const end = boundaries[e + 1]!;
    const cls = elemClass[e]!;
    if (start < 128) {
      const asciiEnd = Math.min(end, 128);
      for (let code = start; code < asciiEnd; code += 1) {
        asciiClass[code] = cls;
      }
    }
    if (end > 128) {
      const naStart = Math.max(start, 128);
      if (
        nonAsciiClassesList.length > 0 &&
        nonAsciiClassesList[nonAsciiClassesList.length - 1] === cls
      ) {
        // Adjacent non-ASCII segments sharing the same minterm class coalesce directly
      } else {
        nonAsciiStartsList.push(naStart);
        nonAsciiClassesList.push(cls);
      }
    }
  }

  const nonAsciiStarts = Int32Array.from(nonAsciiStartsList);
  const nonAsciiClasses = Uint16Array.from(nonAsciiClassesList);

  const numPreds = uniqueIntervals.length;
  const predWords = Math.max(1, Math.ceil(numRuntimeClasses / 32));
  const predClassBits = new Uint32Array(Math.max(1, numPreds) * predWords);

  const elemRepByClass = new Int32Array(numRuntimeClasses).fill(-1);
  for (let e = 0; e < numElems; e += 1) {
    const c = elemClass[e]!;
    if (elemRepByClass[c] === -1) {
      elemRepByClass[c] = boundaries[e]!;
    }
  }

  const classInLoopOrAlt = new Uint8Array(numRuntimeClasses);
  const classFreq = new Int32Array(numRuntimeClasses);
  for (let p = 0; p < numPreds; p += 1) {
    const ivs = uniqueIntervals[p]!;
    const isPrio = predPriority[p]!;
    const baseOff = p * predWords;
    for (let c = 0; c < numRuntimeClasses; c += 1) {
      const rep = elemRepByClass[c]!;
      if (codeInIntervals(rep, ivs)) {
        predClassBits[baseOff + (c >>> 5)] =
          (predClassBits[baseOff + (c >>> 5)]! | (1 << (c & 31))) >>> 0;
        classFreq[c] = (classFreq[c] ?? 0) + 1;
        if (isPrio) {
          classInLoopOrAlt[c] = 1;
        }
      }
    }
  }

  const runtimeToAnalysis = new Uint16Array(numRuntimeClasses);
  let numAnalysisClasses = numRuntimeClasses;
  if (numRuntimeClasses <= MAX_ANALYSIS_MINT_CLASSES) {
    for (let c = 0; c < numRuntimeClasses; c += 1) {
      runtimeToAnalysis[c] = c;
    }
  } else {
    const order = Array.from({ length: numRuntimeClasses }, (_, c) => c);
    order.sort((a, b) => {
      const pa = classInLoopOrAlt[a]!;
      const pb = classInLoopOrAlt[b]!;
      if (pa !== pb) return pb - pa;
      const fa = classFreq[a]!;
      const fb = classFreq[b]!;
      if (fa !== fb) return fb - fa;
      return a - b;
    });
    for (let idx = 0; idx < order.length; idx += 1) {
      const c = order[idx]!;
      runtimeToAnalysis[c] = idx < 63 ? idx : 63;
    }
    numAnalysisClasses = MAX_ANALYSIS_MINT_CLASSES;
  }

  const analysisPredMaskLo = new Uint32Array(Math.max(1, numPreds));
  const analysisPredMaskHi = new Uint32Array(Math.max(1, numPreds));
  for (let p = 0; p < numPreds; p += 1) {
    const baseOff = p * predWords;
    let lo = 0;
    let hi = 0;
    for (let c = 0; c < numRuntimeClasses; c += 1) {
      if ((predClassBits[baseOff + (c >>> 5)]! & (1 << (c & 31))) !== 0) {
        const ac = runtimeToAnalysis[c]!;
        if (ac < 32) {
          lo = (lo | (1 << ac)) >>> 0;
        } else {
          hi = (hi | (1 << (ac - 32))) >>> 0;
        }
      }
    }
    analysisPredMaskLo[p] = lo;
    analysisPredMaskHi[p] = hi;
  }

  const clsIsWord = new Uint8Array(numRuntimeClasses);
  const clsIsLineTerm = new Uint8Array(numRuntimeClasses);
  for (let c = 0; c < numRuntimeClasses; c += 1) {
    const rep = elemRepByClass[c]!;
    if (rep >= 0) {
      if (isWordCode(rep)) clsIsWord[c] = 1;
      if (isLineTerminatorCode(rep)) clsIsLineTerm[c] = 1;
    }
  }

  return {
    numRuntimeClasses,
    numAnalysisClasses,
    asciiClass,
    nonAsciiStarts,
    nonAsciiClasses,
    runtimeToAnalysis,
    predIntervalKeys,
    predClassBits,
    predWords,
    analysisPredMaskLo,
    analysisPredMaskHi,
    clsIsWord,
    clsIsLineTerm,
  };
}

/** Clones `partition` with an extendable predicate table so fused class unions add no new minterms. */
export function clonePartitionForFusion(partition: MintermPartition): MintermPartition {
  return {
    ...partition,
    predIntervalKeys: new Map(partition.predIntervalKeys),
    predClassBits: partition.predClassBits.slice(),
  };
}

/** Registers a union predicate over existing member predicates without altering minterms. */
export function registerUnionPredicate(
  partition: MintermPartition,
  mergedIntervals: readonly number[],
  memberIntervals: readonly (readonly number[])[],
): number {
  const key = intervalKey(mergedIntervals);
  const existing = partition.predIntervalKeys.get(key);
  if (existing !== undefined) {
    return existing;
  }
  const predWords = partition.predWords;
  const newPid = partition.predIntervalKeys.size;
  const needed = (newPid + 1) * predWords;
  if (partition.predClassBits.length < needed) {
    const grown = new Uint32Array(Math.max(partition.predClassBits.length * 2, needed));
    grown.set(partition.predClassBits);
    partition.predClassBits = grown;
  }
  const newOff = newPid * predWords;
  for (const ivs of memberIntervals) {
    const pid = partition.predIntervalKeys.get(intervalKey(ivs)) ?? 0;
    const srcOff = pid * predWords;
    for (let w = 0; w < predWords; w += 1) {
      partition.predClassBits[newOff + w] =
        (partition.predClassBits[newOff + w]! | partition.predClassBits[srcOff + w]!) >>> 0;
    }
  }
  partition.predIntervalKeys.set(key, newPid);
  return newPid;
}

/** Bitwise ORs `src` into `dst` across `predWords` 32-bit words. */
export function orMaskInto(dst: Uint32Array, src: Uint32Array, predWords: number): void {
  for (let w = 0; w < predWords; w += 1) {
    dst[w] = (dst[w]! | src[w]!) >>> 0;
  }
}

/** Returns a newly allocated bitwise OR union of masks `a` and `b`. */
export function orMasks(a: Uint32Array, b: Uint32Array, predWords: number): Uint32Array {
  const out = new Uint32Array(predWords);
  for (let w = 0; w < predWords; w += 1) {
    out[w] = (a[w]! | b[w]!) >>> 0;
  }
  return out;
}

/** Returns `true` when bitmasks `a` and `b` share at least one minterm class bit. */
export function masksOverlap(a: Uint32Array, b: Uint32Array, predWords: number): boolean {
  for (let w = 0; w < predWords; w += 1) {
    if ((a[w]! & b[w]!) !== 0) return true;
  }
  return false;
}

/** Returns `true` when `mask` contains at least one class with `clsFlag === 1` and one with `clsFlag === 0`. */
export function maskHasBothKinds(
  mask: Uint32Array,
  clsFlag: Uint8Array,
  numClasses: number,
): boolean {
  let hasTrue = false;
  let hasFalse = false;
  for (let c = 0; c < numClasses; c += 1) {
    if ((mask[c >>> 5]! & (1 << (c & 31))) !== 0) {
      if (clsFlag[c] === 1) hasTrue = true;
      else hasFalse = true;
      if (hasTrue && hasFalse) return true;
    }
  }
  return false;
}

/** Combines two nullable masks via bitwise OR, preserving `null` when both are `null`. */
export function mergeNullableMasks(
  a: Uint32Array | null,
  b: Uint32Array | null,
  predWords: number,
): Uint32Array | null {
  if (a === null) return b;
  if (b === null) return a;
  return orMasks(a, b, predWords);
}

/** Maps a UTF-16 code unit to its runtime minterm class ID. */
export function lookupRuntimeClass(partition: MintermPartition, code: number): number {
  if (code < 128) {
    return partition.asciiClass[code]!;
  }
  const starts = partition.nonAsciiStarts;
  let left = 0;
  let right = starts.length - 1;
  let ans = 0;
  while (left <= right) {
    const mid = (left + right) >>> 1;
    if (starts[mid]! <= code) {
      ans = mid;
      left = mid + 1;
    } else {
      right = mid - 1;
    }
  }
  return partition.nonAsciiClasses[ans] ?? 0;
}
