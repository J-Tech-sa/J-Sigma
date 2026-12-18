// SPDX-License-Identifier: Apache-2.0
/**
 * Word-parallel `Uint32Array` Shift-And bit-parallel matcher (`F-4c` Layer 3.1c) for pure linear
 * fixed-length consume chains (`32 < M <= 2,048`, `W = ceil(M / 32) <= 64`) with fixed-point skip.
 */

import { intervalKey, lookupRuntimeClass } from './minterm.js';
import {
  type AstNode,
  isLineTerminatorCode,
  MAX_SHIFT_AND_CLASSES,
  MAX_SHIFT_AND_LENGTH,
  MIN_SHIFT_AND_LENGTH,
  type MintermPartition,
} from './types.js';

type AnchorStartMode = 'none' | 'start' | 'start_ml';
type AnchorEndMode = 'none' | 'end' | 'end_ml';

/** Word-parallel Shift-And matcher executing fixed-width character-class chains in `O(W * N)` or faster. */
export class ShiftAndMatcher {
  readonly chainLength: number;
  readonly startAnchored: boolean;
  readonly endAnchored: boolean;
  private readonly startMode: AnchorStartMode;
  private readonly endMode: AnchorEndMode;
  private readonly trailingRepeatPid: number;
  private readonly canCrossLines: boolean;
  private readonly wordCount: number;
  private readonly hiWord: number;
  private readonly hiMask: number;
  private readonly classMasks: Uint32Array;
  private readonly stateWords: Uint32Array;
  private readonly partition: MintermPartition;

  /** Constructs a word-parallel Shift-And matcher for compiled linear chain `classMasks`. */
  constructor(
    chainLength: number,
    startMode: AnchorStartMode,
    endMode: AnchorEndMode,
    trailingRepeatPid: number,
    canCrossLines: boolean,
    wordCount: number,
    classMasks: Uint32Array,
    partition: MintermPartition,
  ) {
    this.chainLength = chainLength;
    this.startMode = startMode;
    this.endMode = endMode;
    this.startAnchored = startMode === 'start';
    this.endAnchored = endMode === 'end';
    this.trailingRepeatPid = trailingRepeatPid;
    this.canCrossLines = canCrossLines;
    this.wordCount = wordCount;
    this.hiWord = (chainLength - 1) >>> 5;
    this.hiMask = (1 << ((chainLength - 1) & 31)) >>> 0;
    this.classMasks = classMasks;
    this.stateWords = new Uint32Array(wordCount);
    this.partition = partition;
  }

  /**
   * Resolves the greedy end offset for a match beginning at `matchStart`, extending past `chainLength`
   * when the pattern ends with a greedy unbounded class loop (e.g. `a{1001,}`).
   */
  findMatchEnd(input: string, matchStart: number): number {
    let end = matchStart + this.chainLength;
    if (this.trailingRepeatPid < 0) return end;
    const len = input.length;
    const asciiClass = this.partition.asciiClass;
    const predBits = this.partition.predClassBits;
    const predOff = this.trailingRepeatPid * this.partition.predWords;
    while (end < len) {
      const code = input.charCodeAt(end);
      const cls = code < 128 ? asciiClass[code]! : lookupRuntimeClass(this.partition, code);
      if ((predBits[predOff + (cls >>> 5)]! & (1 << (cls & 31))) === 0) break;
      end += 1;
    }
    return end;
  }

  /**
   * Finds the earliest match starting at `>= startPos` (or anchored at `startPos` when
   * `isSticky || this.startAnchored`). Returns match start index, or `-1` on mismatch.
   */
  findMatchStart(input: string, startPos: number, isSticky: boolean): number {
    const M = this.chainLength;
    const len = input.length;
    if (startPos > len || len - startPos < M) return -1;
    if (this.startMode === 'start' && startPos > 0) return -1;

    const fixedStartOnly = this.startMode === 'start' || isSticky;
    if (this.endMode === 'end' && fixedStartOnly && startPos + M !== len) return -1;
    if (
      this.startMode === 'start_ml' &&
      isSticky &&
      startPos > 0 &&
      !isLineTerminatorCode(input.charCodeAt(startPos - 1))
    ) {
      return -1;
    }

    const scanStart =
      this.endMode === 'end' && !fixedStartOnly ? Math.max(startPos, len - M) : startPos;
    const W = this.wordCount;
    const hiWord = this.hiWord;
    const hiMask = this.hiMask;
    const masks = this.classMasks;
    const S = this.stateWords;
    const asciiClass = this.partition.asciiClass;
    const partition = this.partition;
    const isStartMl = this.startMode === 'start_ml';

    if (isStartMl && !this.canCrossLines) {
      let lineStart = scanStart;
      if (lineStart > 0 && !isLineTerminatorCode(input.charCodeAt(lineStart - 1))) {
        while (lineStart < len && !isLineTerminatorCode(input.charCodeAt(lineStart))) lineStart += 1;
        lineStart += 1;
      }
      while (lineStart <= len - M) {
        let j = 0;
        while (j < M) {
          const code = input.charCodeAt(lineStart + j);
          const cls = code < 128 ? asciiClass[code]! : lookupRuntimeClass(partition, code);
          if ((masks[cls * W + (j >>> 5)]! & (1 << (j & 31))) === 0) break;
          j += 1;
        }
        if (j === M) {
          const matchEnd = lineStart + M;
          if (
            this.endMode === 'none' ||
            (this.endMode === 'end'
              ? matchEnd === len
              : matchEnd === len || isLineTerminatorCode(input.charCodeAt(matchEnd)))
          ) {
            return lineStart;
          }
        }
        if (isSticky) return -1;
        let nextPos = lineStart + j;
        while (nextPos < len && !isLineTerminatorCode(input.charCodeAt(nextPos))) nextPos += 1;
        lineStart = nextPos + 1;
      }
      return -1;
    }

    S.fill(0);
    let hiActive = -1;

    for (let pos = scanStart; pos < len; pos += 1) {
      const code = input.charCodeAt(pos);
      const cls = code < 128 ? asciiClass[code]! : lookupRuntimeClass(partition, code);
      const base = cls * W;
      let carry: number;
      if (fixedStartOnly) {
        carry = pos === scanStart ? 1 : 0;
      } else if (isStartMl) {
        carry = pos === 0 || isLineTerminatorCode(input.charCodeAt(pos - 1)) ? 1 : 0;
      } else {
        carry = 1;
      }
      let changed = 0;
      let nextHi = -1;
      const wLimit =
        hiActive >= 0
          ? hiActive + 1 < W
            ? hiActive + 1
            : W - 1
          : carry !== 0
            ? 0
            : -1;

      for (let w = 0; w <= wLimit; w += 1) {
        const cur = S[w]!;
        const shifted = ((cur << 1) | carry) >>> 0;
        carry = cur >>> 31;
        const next = (shifted & masks[base + w]!) >>> 0;
        changed = (changed | (next ^ cur)) >>> 0;
        if (next !== 0) nextHi = w;
        S[w] = next;
      }
      hiActive = nextHi;
      const anyAlive = nextHi >= 0;

      if (nextHi >= hiWord && (S[hiWord]! & hiMask) !== 0) {
        const matchEnd = pos + 1;
        if (
          this.endMode === 'none' ||
          (this.endMode === 'end' ? matchEnd === len : matchEnd === len || isLineTerminatorCode(input.charCodeAt(matchEnd)))
        ) {
          return matchEnd - M;
        }
      }

      if (fixedStartOnly && (pos - scanStart + 1 >= M || !anyAlive)) {
        return -1;
      }

      if (isStartMl && !fixedStartOnly && !anyAlive && !isLineTerminatorCode(code)) {
        while (pos + 1 < len && !isLineTerminatorCode(input.charCodeAt(pos + 1))) {
          pos += 1;
        }
        continue;
      }

      // Safe fixed-point skip on runs of identical minterm classes when unanchored and non-multiline
      if (!fixedStartOnly && !isStartMl && this.endMode === 'none' && changed === 0) {
        while (pos + 1 < len) {
          const nc = input.charCodeAt(pos + 1);
          const ncls = nc < 128 ? asciiClass[nc]! : lookupRuntimeClass(partition, nc);
          if (ncls !== cls) break;
          pos += 1;
        }
      }
    }

    return -1;
  }
}

interface LinearFlattenState {
  startMode: AnchorStartMode;
  endMode: AnchorEndMode;
  trailingRepeatPid: number;
  invalid: boolean;
}

function unwrapPureClassNode(astNode: AstNode): (AstNode & { readonly kind: 'class' }) | null {
  let cur = astNode;
  while (true) {
    if (cur.kind === 'class') return cur;
    if (cur.kind === 'seq' && cur.items.length === 1) { cur = cur.items[0]!; continue; }
    if (cur.kind === 'alt' && cur.branches.length === 1) { cur = cur.branches[0]!; continue; }
    return null;
  }
}

function flattenLinearAst(
  astNode: AstNode,
  outAtoms: number[],
  partition: MintermPartition,
  state: LinearFlattenState,
): void {
  if (state.invalid) return;
  switch (astNode.kind) {
    case 'empty':
      if (astNode.isLookaround) state.invalid = true;
      return;
    case 'assert':
      if (state.trailingRepeatPid >= 0) { state.invalid = true; return; }
      if (astNode.assertKind === 'start' && outAtoms.length === 0 && state.startMode === 'none') {
        state.startMode = astNode.multiline ? 'start_ml' : 'start';
      } else if (astNode.assertKind === 'end' && state.endMode === 'none') {
        state.endMode = astNode.multiline ? 'end_ml' : 'end';
      } else {
        state.invalid = true;
      }
      return;
    case 'class': {
      if (state.endMode !== 'none' || state.trailingRepeatPid >= 0) { state.invalid = true; return; }
      const pid = partition.predIntervalKeys.get(intervalKey(astNode.intervals)) ?? 0;
      outAtoms.push(pid);
      return;
    }
    case 'capture':
      flattenLinearAst(astNode.child, outAtoms, partition, state);
      return;
    case 'seq':
      for (const item of astNode.items) flattenLinearAst(item, outAtoms, partition, state);
      return;
    case 'alt':
      if (astNode.branches.length !== 1) { state.invalid = true; return; }
      flattenLinearAst(astNode.branches[0]!, outAtoms, partition, state);
      return;
    case 'repeat': {
      if (state.endMode !== 'none' || state.trailingRepeatPid >= 0) {
        state.invalid = true;
        return;
      }
      if (astNode.max === Number.POSITIVE_INFINITY) {
        const cls = unwrapPureClassNode(astNode.child);
        if (cls === null || astNode.min < 1 || astNode.lazy) {
          state.invalid = true;
          return;
        }
        const pid = partition.predIntervalKeys.get(intervalKey(cls.intervals)) ?? 0;
        if (outAtoms.length + astNode.min > MAX_SHIFT_AND_LENGTH) {
          state.invalid = true;
          return;
        }
        for (let k = 0; k < astNode.min; k += 1) outAtoms.push(pid);
        state.trailingRepeatPid = pid;
        return;
      }
      if (astNode.min !== astNode.max) {
        state.invalid = true;
        return;
      }
      if (astNode.min === 0) return;
      const unitAtoms: number[] = [];
      const childState: LinearFlattenState = {
        startMode: 'none',
        endMode: 'none',
        trailingRepeatPid: -1,
        invalid: false,
      };
      flattenLinearAst(astNode.child, unitAtoms, partition, childState);
      if (
        childState.invalid ||
        childState.startMode !== 'none' ||
        childState.endMode !== 'none' ||
        childState.trailingRepeatPid >= 0 ||
        unitAtoms.length === 0
      ) {
        state.invalid = true;
        return;
      }
      if (outAtoms.length + unitAtoms.length * astNode.min > MAX_SHIFT_AND_LENGTH) {
        state.invalid = true;
        return;
      }
      for (let k = 0; k < astNode.min; k += 1) {
        for (let i = 0; i < unitAtoms.length; i += 1) outAtoms.push(unitAtoms[i]!);
      }
      return;
    }
  }
}

/**
 * Attempts to compile `astNode` + `partition` into a word-parallel {@link ShiftAndMatcher}.
 * Returns `null` if the AST is not a pure linear chain of length `33..2048`.
 */
export function tryCompileShiftAnd(
  astNode: AstNode,
  partition: MintermPartition,
): ShiftAndMatcher | null {
  if (partition.numRuntimeClasses > MAX_SHIFT_AND_CLASSES || partition.numRuntimeClasses <= 0) {
    return null;
  }
  const atoms: number[] = [];
  const state: LinearFlattenState = {
    startMode: 'none',
    endMode: 'none',
    trailingRepeatPid: -1,
    invalid: false,
  };
  flattenLinearAst(astNode, atoms, partition, state);
  const M = atoms.length;
  if (state.invalid || M < MIN_SHIFT_AND_LENGTH || M > MAX_SHIFT_AND_LENGTH) {
    return null;
  }

  const W = Math.ceil(M / 32);
  const K = partition.numRuntimeClasses;
  const predWords = partition.predWords;
  const predBits = partition.predClassBits;
  const classMasks = new Uint32Array(K * W);

  for (let pos = 0; pos < M; pos += 1) {
    const pid = atoms[pos]!;
    const pidOff = pid * predWords;
    const bitWord = pos >>> 5;
    const bitMask = (1 << (pos & 31)) >>> 0;
    for (let c = 0; c < K; c += 1) {
      if ((predBits[pidOff + (c >>> 5)]! & (1 << (c & 31))) !== 0) {
        classMasks[c * W + bitWord] = (classMasks[c * W + bitWord]! | bitMask) >>> 0;
      }
    }
  }

  let canCrossLines = false;
  if (state.startMode === 'start_ml') {
    const ltCodes = [10, 13, 0x2028, 0x2029];
    for (const code of ltCodes) {
      const ltCls = code < 128 ? partition.asciiClass[code]! : lookupRuntimeClass(partition, code);
      const base = ltCls * W;
      for (let w = 0; w < W; w += 1) {
        if (classMasks[base + w]! !== 0) {
          canCrossLines = true;
          break;
        }
      }
      if (canCrossLines) break;
    }
  }

  return new ShiftAndMatcher(
    M,
    state.startMode,
    state.endMode,
    state.trailingRepeatPid,
    canCrossLines,
    W,
    classMasks,
    partition,
  );
}
