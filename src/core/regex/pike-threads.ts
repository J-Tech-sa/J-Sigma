// SPDX-License-Identifier: Apache-2.0
/**
 * Pike VM epsilon-closure expanders (fast capture-free and full capture/zero-width undo paths),
 * dead-consume memoization state, and shared ECMA-262 zero-width assertion evaluators.
 */

import {
  FRAME_UNDO_RESET,
  FRAME_UNDO_SAVE,
  FRAME_UNDO_ZERO,
  isLineTerminatorCode,
  isWordCode,
  MAX_DEAD_BITMAP_BYTES,
  MAX_DEAD_SET_ENTRIES,
  MAX_DEAD_TRACE_ENTRIES,
  OP_ASSERT_END,
  OP_ASSERT_END_ML,
  OP_ASSERT_NON_WORD,
  OP_ASSERT_START,
  OP_ASSERT_START_ML,
  OP_ASSERT_WORD,
  OP_CONSUME,
  OP_JMP,
  OP_MATCH,
  OP_RESET_CAPS,
  OP_SAVE,
  OP_SPLIT,
  OP_ZERO_CHECK_BEGIN,
  OP_ZERO_CHECK_END,
  type PikeProgram,
} from './types.js';

/** Reusable typed-array thread & DFS state allocated lazily by {@link PikeVmExecutor}. */
export interface PikeStateBuffers {
  threadCap: number;
  curPc: Int32Array;
  nextPc: Int32Array;
  curData: Int32Array;
  nextData: Int32Array;
  dfsStack: Int32Array;
  undoStack: Int32Array | null;
  visitedGen: Int32Array;
  visitedMaskLo: Int32Array | null;
  visitedMaskHi: Int32Array | null;
  visitedExtra: Map<number, number[]> | null;
  genCounter: number;
  workSlots: Int32Array | null;
  workZeroPos: Int32Array | null;
  bestSlots: Int32Array | null;
  simpleEpsCache: (Int32Array | null | undefined)[] | null;
  simpleEpsGen: Int32Array | null;
  simpleEpsGenCounter: number;
  noSaveCache: (Int32Array | null | undefined)[] | null;
  noSaveGen: Int32Array | null;
  noSaveCounter: number;
}

/** Input-scoped dead `(consumeInstIdx, pos)` memoization tables eliminating quadratic retries. */
export interface DeadMemoState {
  hasBits: boolean;
  bitmap: Uint32Array | null;
  bitmapStride: number;
  set: Set<number> | null;
  tracePos: Int32Array | null;
  traceCIdx: Int32Array | null;
  traceLen: number;
  traceMaxPos: number;
}

/** Creates an initialized empty {@link DeadMemoState}. */
export function createDeadMemoState(): DeadMemoState {
  return {
    hasBits: false,
    bitmap: null,
    bitmapStride: 0,
    set: null,
    tracePos: null,
    traceCIdx: null,
    traceLen: 0,
    traceMaxPos: -1,
  };
}

/** Resets {@link DeadMemoState} when matching shifts to a new input string. */
export function resetDeadMemoState(memo: DeadMemoState): void {
  memo.hasBits = false;
  memo.bitmap = null;
  memo.set = null;
  memo.bitmapStride = 0;
  memo.traceLen = 0;
  memo.traceMaxPos = -1;
}

/** Returns `true` if consume instruction `cIdx` at position `pos` was proven dead on this input. */
export function isDeadConsume(memo: DeadMemoState, cIdx: number, pos: number): boolean {
  if (memo.bitmap !== null) {
    const bitIdx = pos * memo.bitmapStride + cIdx;
    return (memo.bitmap[bitIdx >>> 5]! & (1 << (bitIdx & 31))) !== 0;
  }
  return memo.set !== null ? memo.set.has(pos * memo.bitmapStride + cIdx) : false;
}

/** Commits pending dead-consume trace entries strictly past `bestEnd` into the memo bitmap/set. */
export function commitDeadTrace(
  memo: DeadMemoState,
  len: number,
  numConsumeInsts: number,
  bestEnd: number,
): void {
  if (memo.traceLen <= 0 || memo.traceMaxPos <= bestEnd || numConsumeInsts <= 0) {
    memo.traceLen = 0;
    memo.traceMaxPos = -1;
    return;
  }
  if (memo.bitmap === null && memo.set === null) {
    memo.bitmapStride = numConsumeInsts;
    const totalBits = numConsumeInsts * (len + 1);
    const wordCount = Math.ceil(totalBits / 32);
    if (totalBits > 0 && wordCount * 4 <= MAX_DEAD_BITMAP_BYTES && Number.isSafeInteger(totalBits)) {
      memo.bitmap = new Uint32Array(wordCount);
    } else {
      memo.set = new Set<number>();
    }
  }
  const tp = memo.tracePos!;
  const tc = memo.traceCIdx!;
  for (let t = 0; t < memo.traceLen; t += 1) {
    if (tp[t]! > bestEnd) {
      const bitIdx = tp[t]! * memo.bitmapStride + tc[t]!;
      if (memo.bitmap !== null) {
        const w = bitIdx >>> 5;
        memo.bitmap[w] = (memo.bitmap[w]! | (1 << (bitIdx & 31))) >>> 0;
      } else if (memo.set !== null && memo.set.size < MAX_DEAD_SET_ENTRIES) {
        memo.set.add(bitIdx);
      }
    }
  }
  memo.hasBits = true;
  memo.traceLen = 0;
  memo.traceMaxPos = -1;
}

/** Records a provisional `(pos, cIdx)` consumption step before checking if it reaches a match. */
export function pushDeadTrace(memo: DeadMemoState, pos: number, cIdx: number): void {
  if (memo.traceLen >= MAX_DEAD_TRACE_ENTRIES) return;
  if (memo.tracePos === null || memo.traceCIdx === null) {
    memo.tracePos = new Int32Array(1024);
    memo.traceCIdx = new Int32Array(1024);
  } else if (memo.traceLen >= memo.tracePos.length) {
    const nextCap = Math.min(MAX_DEAD_TRACE_ENTRIES, memo.tracePos.length * 2);
    const np = new Int32Array(nextCap);
    np.set(memo.tracePos);
    memo.tracePos = np;
    const nc = new Int32Array(nextCap);
    nc.set(memo.traceCIdx);
    memo.traceCIdx = nc;
  }
  const idx = memo.traceLen++;
  memo.tracePos[idx] = pos;
  memo.traceCIdx[idx] = cIdx;
  if (pos > memo.traceMaxPos) memo.traceMaxPos = pos;
}

/** Evaluates a zero-width ECMA-262 assertion opcode (`OP_ASSERT_*`) at `pos` inside `str`. */
export function evalZeroWidthAssert(code: number, str: string, len: number, pos: number): boolean {
  switch (code) {
    case OP_ASSERT_START:
      return pos === 0;
    case OP_ASSERT_START_ML:
      return pos === 0 || isLineTerminatorCode(str.charCodeAt(pos - 1));
    case OP_ASSERT_END:
      return pos === len;
    case OP_ASSERT_END_ML:
      return pos === len || isLineTerminatorCode(str.charCodeAt(pos));
    case OP_ASSERT_WORD: {
      const prevW = pos > 0 && isWordCode(str.charCodeAt(pos - 1));
      const currW = pos < len && isWordCode(str.charCodeAt(pos));
      return prevW !== currW;
    }
    case OP_ASSERT_NON_WORD: {
      const prevW = pos > 0 && isWordCode(str.charCodeAt(pos - 1));
      const currW = pos < len && isWordCode(str.charCodeAt(pos));
      return prevW === currW;
    }
    default:
      return false;
  }
}

/** Returns cached assertion-free epsilon closure `[hasMatch, ...consumePcs]` from `u`, or `null`. */
export function getSimpleEpsClosure(
  buf: PikeStateBuffers,
  prog: PikeProgram,
  u: number,
): Int32Array | null {
  let cache = buf.simpleEpsCache;
  if (cache === null) {
    cache = new Array<Int32Array | null | undefined>(prog.numInsts);
    buf.simpleEpsCache = cache;
    buf.simpleEpsGen = new Int32Array(prog.numInsts);
  }
  const existing = cache[u];
  if (existing !== undefined) return existing;

  const eGenArr = buf.simpleEpsGen!;
  buf.simpleEpsGenCounter = buf.simpleEpsGenCounter >= 0x7ffffff0 ? (eGenArr.fill(0), 1) : buf.simpleEpsGenCounter + 1;
  const eGen = buf.simpleEpsGenCounter;
  const op = prog.op, out1 = prog.out1, out2 = prog.out2;
  const work: number[] = [u];
  const targets: number[] = [];
  let hasMatch = 0;

  while (work.length > 0) {
    const s = work.pop()!;
    if (eGenArr[s] === eGen) continue;
    eGenArr[s] = eGen;
    const code = op[s]!;
    if (code === OP_MATCH) { hasMatch = 1; break; }
    if (code === OP_SPLIT) {
      if (out2[s]! >= 0) work.push(out2[s]!);
      if (out1[s]! >= 0) work.push(out1[s]!);
    } else if (code === OP_JMP || code === OP_SAVE) {
      if (out1[s]! >= 0) work.push(out1[s]!);
    } else if (code === OP_CONSUME) {
      targets.push(s);
    } else {
      cache[u] = null;
      return null;
    }
  }

  const packed = new Int32Array(1 + targets.length);
  packed[0] = hasMatch;
  for (let i = 0; i < targets.length; i += 1) packed[1 + i] = targets[i]!;
  cache[u] = packed;
  return packed;
}

/** Returns cached save/reset/assertion-free epsilon closure `[hasMatch, ...consumePcs]` from `u`, or `null`. */
export function getNoSaveEpsClosure(
  buf: PikeStateBuffers,
  prog: PikeProgram,
  u: number,
): Int32Array | null {
  let cache = buf.noSaveCache;
  if (cache === null) {
    cache = new Array<Int32Array | null | undefined>(prog.numInsts);
    buf.noSaveCache = cache;
    buf.noSaveGen = new Int32Array(prog.numInsts);
  }
  const existing = cache[u];
  if (existing !== undefined) return existing;

  const genArr = buf.noSaveGen!;
  buf.noSaveCounter = buf.noSaveCounter >= 0x7ffffff0 ? (genArr.fill(0), 1) : buf.noSaveCounter + 1;
  const gen = buf.noSaveCounter;
  const op = prog.op, out1 = prog.out1, out2 = prog.out2;
  const work: number[] = [u];
  const targets: number[] = [];
  let hasMatch = 0;

  while (work.length > 0) {
    const s = work.pop()!;
    if (genArr[s] === gen) continue;
    genArr[s] = gen;
    const code = op[s]!;
    if (code === OP_CONSUME) targets.push(s);
    else if (code === OP_MATCH) { hasMatch = 1; break; }
    else if (code === OP_SPLIT) {
      if (out2[s]! >= 0) work.push(out2[s]!);
      if (out1[s]! >= 0) work.push(out1[s]!);
    } else if (code === OP_JMP) {
      if (out1[s]! >= 0) work.push(out1[s]!);
    } else {
      cache[u] = null;
      return null;
    }
  }

  const packed = new Int32Array(1 + targets.length);
  packed[0] = hasMatch;
  for (let i = 0; i < targets.length; i += 1) packed[1 + i] = targets[i]!;
  cache[u] = packed;
  return packed;
}

/** Expands capture-free epsilon closure onto `outPc`/`outStart`, returning count or `-(count + 1)` on match. */
export function addThreadSimple(
  buf: PikeStateBuffers,
  memo: DeadMemoState,
  prog: PikeProgram,
  str: string,
  len: number,
  entryPc: number,
  matchStart: number,
  pos: number,
  gen: number,
  outPc: Int32Array,
  outStart: Int32Array,
  curOutLen: number,
  useDead: boolean,
): number {
  const visited = buf.visitedGen;
  const arg2 = prog.arg2;
  const closure = getSimpleEpsClosure(buf, prog, entryPc);
  if (closure !== null) {
    let count = curOutLen;
    for (let i = 1; i < closure.length; i += 1) {
      const t = closure[i]!;
      if (visited[t] !== gen) {
        visited[t] = gen;
        if (!useDead || !isDeadConsume(memo, arg2[t]!, pos)) {
          outPc[count] = t;
          outStart[count] = matchStart;
          count += 1;
        }
      }
    }
    return closure[0] === 1 ? -(count + 1) : count;
  }

  let stack = buf.dfsStack;
  const op = prog.op, out1 = prog.out1, out2 = prog.out2;
  let top = 0;
  stack[top++] = entryPc;
  let count = curOutLen;
  const push = (pc: number): void => {
    if (pc < 0) return;
    if (top >= stack.length) {
      const grown = new Int32Array(stack.length * 2);
      grown.set(stack);
      stack = grown;
      buf.dfsStack = grown;
    }
    stack[top++] = pc;
  };

  while (top > 0) {
    const pc = stack[--top]!;
    if (visited[pc] === gen) continue;
    visited[pc] = gen;
    const code = op[pc]!;
    if (code === OP_CONSUME) {
      if (!useDead || !isDeadConsume(memo, arg2[pc]!, pos)) {
        outPc[count] = pc;
        outStart[count] = matchStart;
        count += 1;
      }
    } else if (code === OP_MATCH) {
      return -(count + 1);
    } else if (code === OP_SPLIT) {
      push(out2[pc]!);
      push(out1[pc]!);
    } else if (code === OP_JMP || code === OP_SAVE) {
      push(out1[pc]!);
    } else if (evalZeroWidthAssert(code, str, len, pos)) {
      push(out1[pc]!);
    }
  }
  return count;
}

/** Expands full leftmost-first Pike VM epsilon closure with capture save/reset and zero-width repeat undo. */
export function addThreadFull(
  buf: PikeStateBuffers,
  memo: DeadMemoState,
  prog: PikeProgram,
  str: string,
  len: number,
  entryPc: number,
  pos: number,
  gen: number,
  curOutLen: number,
  useDead: boolean,
): number {
  let stack = buf.dfsStack;
  let undo = buf.undoStack!;
  const visitedGen = buf.visitedGen;
  const visitedMaskLo = buf.visitedMaskLo;
  const visitedMaskHi = buf.visitedMaskHi;
  const hasZero = prog.numZeroSlots > 0;
  const numSlots = prog.numSlots;
  const numZero = prog.numZeroSlots;
  const stride = numSlots + numZero;
  const workSlots = buf.workSlots!;
  const workZeroPos = buf.workZeroPos;
  const op = prog.op, out1 = prog.out1, out2 = prog.out2, arg1 = prog.arg1, arg2 = prog.arg2;

  const ensureStack = (need: number): void => {
    if (top + need > stack.length) {
      const grown = new Int32Array(Math.max(stack.length * 2, top + need));
      grown.set(stack);
      stack = grown;
      buf.dfsStack = grown;
    }
  };
  const ensureUndo = (need: number): void => {
    if (uTop + need > undo.length) {
      const grown = new Int32Array(Math.max(undo.length * 2, uTop + need + 16));
      grown.set(undo);
      undo = grown;
      buf.undoStack = grown;
    }
  };

  let top = 0, uTop = 0, curMaskLo = 0, curMaskHi = 0, count = curOutLen;
  stack[top++] = entryPc;

  while (top > 0) {
    const item = stack[--top]!;
    if (item < 0) {
      if (item === FRAME_UNDO_SAVE) {
        const slot = undo[--uTop]!;
        workSlots[slot] = undo[--uTop]!;
      } else if (item === FRAME_UNDO_RESET) {
        const n = undo[--uTop]!;
        for (let r = 0; r < n; r += 1) {
          const slot = undo[--uTop]!;
          workSlots[slot] = undo[--uTop]!;
        }
      } else if (item === FRAME_UNDO_ZERO) {
        curMaskHi = undo[--uTop]!;
        curMaskLo = undo[--uTop]!;
        const oldZ = undo[--uTop]!;
        const zSlot = undo[--uTop]!;
        workZeroPos![zSlot] = oldZ;
      }
      continue;
    }

    const pc = item;
    const code = op[pc]!;
    if (code === OP_ZERO_CHECK_END && workZeroPos![arg1[pc]!] === pos) continue;

    if (!hasZero) {
      if (visitedGen[pc] === gen) continue;
      visitedGen[pc] = gen;
    } else if (visitedGen[pc] !== gen) {
      visitedGen[pc] = gen;
      visitedMaskLo![pc] = curMaskLo;
      visitedMaskHi![pc] = curMaskHi;
    } else if (visitedMaskLo![pc] === curMaskLo && visitedMaskHi![pc] === curMaskHi) {
      continue;
    } else {
      let extraMap = buf.visitedExtra;
      if (extraMap === null) { extraMap = new Map(); buf.visitedExtra = extraMap; }
      const list = extraMap.get(pc);
      if (list === undefined) extraMap.set(pc, [curMaskLo, curMaskHi]);
      else {
        let seen = false;
        for (let i = 0; i < list.length; i += 2) {
          if (list[i] === curMaskLo && list[i + 1] === curMaskHi) { seen = true; break; }
        }
        if (seen) continue;
        list.push(curMaskLo, curMaskHi);
      }
    }

    if (code === OP_CONSUME) {
      if (!useDead || !isDeadConsume(memo, arg2[pc]!, pos)) {
        if (count >= buf.threadCap) {
          const newCap = buf.threadCap * 2;
          const nCurPc = new Int32Array(newCap); nCurPc.set(buf.curPc); buf.curPc = nCurPc;
          const nNextPc = new Int32Array(newCap); nNextPc.set(buf.nextPc); buf.nextPc = nNextPc;
          const nCurD = new Int32Array(newCap * stride); nCurD.set(buf.curData); buf.curData = nCurD;
          const nNextD = new Int32Array(newCap * stride); nNextD.set(buf.nextData); buf.nextData = nNextD;
          buf.threadCap = newCap;
        }
        buf.nextPc[count] = pc;
        const base = count * stride;
        buf.nextData.set(workSlots, base);
        if (numZero > 0) buf.nextData.set(workZeroPos!, base + numSlots);
        count += 1;
      }
    } else if (code === OP_MATCH) {
      buf.bestSlots!.set(workSlots);
      return -(count + 1);
    } else if (code === OP_SPLIT) {
      ensureStack(2);
      if (out2[pc]! >= 0) stack[top++] = out2[pc]!;
      if (out1[pc]! >= 0) stack[top++] = out1[pc]!;
    } else if (code === OP_JMP || code === OP_ZERO_CHECK_END) {
      const o1 = out1[pc]!;
      if (o1 >= 0) { ensureStack(1); stack[top++] = o1; }
    } else if (code === OP_SAVE) {
      ensureStack(2); ensureUndo(2);
      const slot = arg1[pc]!;
      undo[uTop++] = workSlots[slot]!;
      undo[uTop++] = slot;
      stack[top++] = FRAME_UNDO_SAVE;
      workSlots[slot] = pos;
      stack[top++] = out1[pc]!;
    } else if (code === OP_RESET_CAPS) {
      const firstCap = arg1[pc]!, lastCap = arg2[pc]!, capSlots = (lastCap - firstCap + 1) * 2;
      ensureStack(2); ensureUndo(capSlots * 2 + 1);
      for (let s = firstCap * 2; s <= lastCap * 2 + 1; s += 1) {
        undo[uTop++] = workSlots[s]!;
        undo[uTop++] = s;
        workSlots[s] = -1;
      }
      undo[uTop++] = capSlots;
      stack[top++] = FRAME_UNDO_RESET;
      stack[top++] = out1[pc]!;
    } else if (code === OP_ZERO_CHECK_BEGIN) {
      ensureStack(2); ensureUndo(4);
      const zSlot = arg1[pc]!;
      undo[uTop++] = zSlot;
      undo[uTop++] = workZeroPos![zSlot]!;
      undo[uTop++] = curMaskLo;
      undo[uTop++] = curMaskHi;
      stack[top++] = FRAME_UNDO_ZERO;
      workZeroPos![zSlot] = pos;
      if (zSlot < 32) curMaskLo |= 1 << zSlot;
      else curMaskHi |= 1 << (zSlot - 32);
      stack[top++] = out1[pc]!;
    } else if (evalZeroWidthAssert(code, str, len, pos)) {
      const o1 = out1[pc]!;
      if (o1 >= 0) { ensureStack(1); stack[top++] = o1; }
    }
  }
  return count;
}
