// SPDX-License-Identifier: Apache-2.0
/** Bytecode compiler emitting Leftmost-First Pike VM instructions from a runtime AST. */

import { intervalKey } from './minterm.js';
import { stripAstCaptures } from './nfa-compiler.js';
import {
  astCanMatchEmpty,
  type AstNode,
  capBoundedWork,
  CAPTURE_WORK_BASE_WEIGHT,
  type MintermPartition,
  type NfaFragment,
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
  type PikeProgramWorkMetrics,
} from './types.js';

/** Returns inclusive `[minCap, maxCap]` capture group indices inside `astNode`, or `null`. */
export function getAstCaptureRange(astNode: AstNode): { minCap: number; maxCap: number } | null {
  switch (astNode.kind) {
    case 'empty':
    case 'assert':
    case 'class':
      return null;
    case 'capture': {
      const inner = getAstCaptureRange(astNode.child);
      return inner === null
        ? { minCap: astNode.index, maxCap: astNode.index }
        : { minCap: Math.min(astNode.index, inner.minCap), maxCap: Math.max(astNode.index, inner.maxCap) };
    }
    case 'seq':
    case 'alt': {
      const list = astNode.kind === 'seq' ? astNode.items : astNode.branches;
      let minCap = Number.POSITIVE_INFINITY;
      let maxCap = 0;
      for (const item of list) {
        const r = getAstCaptureRange(item);
        if (r !== null) {
          if (r.minCap < minCap) minCap = r.minCap;
          if (r.maxCap > maxCap) maxCap = r.maxCap;
        }
      }
      return maxCap > 0 ? { minCap, maxCap } : null;
    }
    case 'repeat':
      return astNode.max === 0 ? null : getAstCaptureRange(astNode.child);
  }
}

/** Compiles `astNode` and `partition` into a flat {@link PikeProgram} for exact capture matching. */
export function compilePikeProgram(
  astNode: AstNode,
  partition: MintermPartition,
  captureCount: number,
): PikeProgram {
  const op: number[] = [];
  const out1: number[] = [];
  const out2: number[] = [];
  const arg1: number[] = [];
  const arg2: number[] = [];
  let numConsumeInsts = 0;
  let maxZeroSlots = 0;

  const addInst = (opcode: number, o1 = -1, o2 = -1, a1 = 0, a2 = 0): number => {
    const id = op.length;
    op.push(opcode);
    out1.push(o1);
    out2.push(o2);
    arg1.push(a1);
    arg2.push(a2);
    return id;
  };

  const linkExit = (fromPc: number, toPc: number): void => {
    if (out1[fromPc] === -1) out1[fromPc] = toPc;
    else if (out2[fromPc] === -1) out2[fromPc] = toPc;
  };

  const chainPieces = (pieces: readonly NfaFragment[]): NfaFragment => {
    if (pieces.length === 0) {
      const s = addInst(OP_JMP);
      return { entry: s, exit: s };
    }
    if (pieces.length === 1) return pieces[0]!;
    for (let i = 0; i < pieces.length - 1; i += 1) linkExit(pieces[i]!.exit, pieces[i + 1]!.entry);
    return { entry: pieces[0]!.entry, exit: pieces[pieces.length - 1]!.exit };
  };

  const makeSplit = (targets: readonly number[]): number => {
    if (targets.length === 0) return addInst(OP_JMP);
    if (targets.length === 1) return targets[0]!;
    if (targets.length === 2) return addInst(OP_SPLIT, targets[0]!, targets[1]!);
    const mid = targets.length >>> 1;
    return addInst(OP_SPLIT, makeSplit(targets.slice(0, mid)), makeSplit(targets.slice(mid)));
  };

  const compileNode = (cur: AstNode, zeroDepth: number): NfaFragment => {
    switch (cur.kind) {
      case 'empty': {
        const s = addInst(OP_JMP);
        return { entry: s, exit: s };
      }
      case 'assert': {
        const code =
          cur.assertKind === 'start'
            ? cur.multiline
              ? OP_ASSERT_START_ML
              : OP_ASSERT_START
            : cur.assertKind === 'end'
              ? cur.multiline
                ? OP_ASSERT_END_ML
                : OP_ASSERT_END
              : cur.assertKind === 'word'
                ? OP_ASSERT_WORD
                : OP_ASSERT_NON_WORD;
        const s = addInst(code);
        return { entry: s, exit: s };
      }
      case 'class': {
        const pid = partition.predIntervalKeys.get(intervalKey(cur.intervals)) ?? 0;
        const predOff = pid * partition.predWords;
        const cIdx = numConsumeInsts++;
        const s = addInst(OP_CONSUME, -1, -1, predOff, cIdx);
        return { entry: s, exit: s };
      }
      case 'capture': {
        const saveStart = addInst(OP_SAVE, -1, -1, cur.index * 2, 0);
        const inner = compileNode(cur.child, zeroDepth);
        const saveEnd = addInst(OP_SAVE, -1, -1, cur.index * 2 + 1, 0);
        linkExit(saveStart, inner.entry);
        linkExit(inner.exit, saveEnd);
        return { entry: saveStart, exit: saveEnd };
      }
      case 'seq': {
        if (cur.items.length === 0) {
          const s = addInst(OP_JMP);
          return { entry: s, exit: s };
        }
        const first = compileNode(cur.items[0]!, zeroDepth);
        let curExit = first.exit;
        for (let i = 1; i < cur.items.length; i += 1) {
          const next = compileNode(cur.items[i]!, zeroDepth);
          linkExit(curExit, next.entry);
          curExit = next.exit;
        }
        return { entry: first.entry, exit: curExit };
      }
      case 'alt': {
        const frags = cur.branches.map((b) => compileNode(b, zeroDepth));
        const exit = addInst(OP_JMP);
        for (const f of frags) linkExit(f.exit, exit);
        return { entry: makeSplit(frags.map((f) => f.entry)), exit };
      }
      case 'repeat': {
        if (cur.max === 0) {
          const s = addInst(OP_JMP);
          return { entry: s, exit: s };
        }
        const childRange = getAstCaptureRange(cur.child);
        const needsZero = cur.max > cur.min && astCanMatchEmpty(cur.child);
        const compileIter = (withZero: boolean): NfaFragment => {
          const parts: NfaFragment[] = [];
          if (withZero) {
            if (zeroDepth + 1 > maxZeroSlots) maxZeroSlots = zeroDepth + 1;
            const zb = addInst(OP_ZERO_CHECK_BEGIN, -1, -1, zeroDepth, 0);
            parts.push({ entry: zb, exit: zb });
          }
          if (childRange !== null) {
            const rc = addInst(OP_RESET_CAPS, -1, -1, childRange.minCap, childRange.maxCap);
            parts.push({ entry: rc, exit: rc });
          }
          parts.push(compileNode(cur.child, withZero ? zeroDepth + 1 : zeroDepth));
          if (withZero) {
            const ze = addInst(OP_ZERO_CHECK_END, -1, -1, zeroDepth, 0);
            parts.push({ entry: ze, exit: ze });
          }
          return chainPieces(parts);
        };

        const pieces: NfaFragment[] = [];
        if (cur.min >= 2 && childRange !== null) {
          const strippedChild = stripAstCaptures(cur.child);
          for (let k = 0; k < cur.min - 1; k += 1) {
            pieces.push(compileNode(strippedChild, zeroDepth));
          }
          pieces.push(compileIter(false));
        } else {
          for (let k = 0; k < cur.min; k += 1) pieces.push(compileIter(false));
        }

        if (cur.max === Number.POSITIVE_INFINITY) {
          const optIter = compileIter(needsZero);
          const splitPc = addInst(OP_SPLIT);
          const exitPc = addInst(OP_JMP);
          if (cur.lazy) {
            out1[splitPc] = exitPc;
            out2[splitPc] = optIter.entry;
          } else {
            out1[splitPc] = optIter.entry;
            out2[splitPc] = exitPc;
          }
          linkExit(optIter.exit, splitPc);
          pieces.push({ entry: splitPc, exit: exitPc });
          return chainPieces(pieces);
        }

        const extra = cur.max - cur.min;
        if (extra === 0) return chainPieces(pieces);
        const exitPc = addInst(OP_JMP);
        for (let k = 0; k < extra; k += 1) {
          const optIter = compileIter(needsZero);
          const hub = addInst(OP_SPLIT);
          if (cur.lazy) {
            out1[hub] = exitPc;
            out2[hub] = optIter.entry;
          } else {
            out1[hub] = optIter.entry;
            out2[hub] = exitPc;
          }
          pieces.push({ entry: hub, exit: optIter.exit });
        }
        for (let i = 0; i < pieces.length - 1; i += 1) linkExit(pieces[i]!.exit, pieces[i + 1]!.entry);
        linkExit(pieces[pieces.length - 1]!.exit, exitPc);
        return { entry: pieces[0]!.entry, exit: exitPc };
      }
    }
  };

  const save0Start = addInst(OP_SAVE, -1, -1, 0, 0);
  const rootFrag = compileNode(astNode, 0);
  const save0End = addInst(OP_SAVE, -1, -1, 1, 0);
  const matchPc = addInst(OP_MATCH);
  linkExit(save0Start, rootFrag.entry);
  linkExit(rootFrag.exit, save0End);
  linkExit(save0End, matchPc);

  return {
    numInsts: op.length,
    startPc: save0Start,
    op: Uint8Array.from(op),
    out1: Int32Array.from(out1),
    out2: Int32Array.from(out2),
    arg1: Int32Array.from(arg1),
    arg2: Int32Array.from(arg2),
    numSlots: (captureCount + 1) * 2,
    numZeroSlots: maxZeroSlots,
    numConsumeInsts,
    hasZeroCheck: maxZeroSlots > 0,
  };
}

/**
 * Inspects emitted {@link PikeProgram} opcodes to measure per-character VM execution and
 * epsilon-closure DFS complexity without AST proxy heuristics.
 */
export function measurePikeProgramWork(
  prog: PikeProgram,
  captureCount: number,
): PikeProgramWorkMetrics {
  const op = prog.op;
  const numInsts = prog.numInsts;
  let splitOps = 0;
  let jmpOps = 0;
  let totalSaveOps = 0;
  let resetCapOps = 0;
  let assertOps = 0;
  let zeroCheckOps = 0;

  for (let pc = 0; pc < numInsts; pc += 1) {
    const code = op[pc]!;
    switch (code) {
      case OP_SPLIT:
        splitOps += 1;
        break;
      case OP_JMP:
        jmpOps += 1;
        break;
      case OP_SAVE:
        totalSaveOps += 1;
        break;
      case OP_RESET_CAPS:
        resetCapOps += 1;
        break;
      case OP_ASSERT_START:
      case OP_ASSERT_START_ML:
      case OP_ASSERT_END:
      case OP_ASSERT_END_ML:
      case OP_ASSERT_WORD:
      case OP_ASSERT_NON_WORD:
        assertOps += 1;
        break;
      case OP_ZERO_CHECK_BEGIN:
        zeroCheckOps += 1;
        break;
      default:
        break;
    }
  }

  const innerSaveOps = Math.max(0, totalSaveOps - 2);
  const repeatedSaveResetOps = Math.max(0, innerSaveOps - captureCount * 2) + resetCapOps;
  const dfsOps = capBoundedWork(repeatedSaveResetOps + assertOps + zeroCheckOps);
  const captureWorkUnits = capBoundedWork(
    (captureCount + (prog.numZeroSlots > 0 ? 2 : 0) + CAPTURE_WORK_BASE_WEIGHT) *
      capBoundedWork(prog.numConsumeInsts + dfsOps * 2),
  );

  return {
    numInsts,
    numConsumeInsts: prog.numConsumeInsts,
    numSlots: prog.numSlots,
    numZeroSlots: prog.numZeroSlots,
    splitOps,
    jmpOps,
    assertOps,
    zeroCheckOps,
    repeatedSaveResetOps,
    dfsOps,
    captureWorkUnits,
  };
}
