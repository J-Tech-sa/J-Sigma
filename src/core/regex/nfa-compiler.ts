// SPDX-License-Identifier: Apache-2.0
/**
 * Thompson NFA compiler for analysis, bounded-DAG, and runtime execution modes, plus
 * runtime-only capture-free alternation-of-class fusion (`F-4c` Layer 3.1a).
 */

import { clonePartitionForFusion, intervalKey, registerUnionPredicate } from './minterm.js';
import {
  type AstNode,
  type BuildMode,
  type MintermPartition,
  type NfaBuildResult,
  type NfaFragment,
  STATE_ACCEPT,
  STATE_ASSERT_END,
  STATE_ASSERT_END_ML,
  STATE_ASSERT_NON_WORD_BOUND,
  STATE_ASSERT_START,
  STATE_ASSERT_START_ML,
  STATE_ASSERT_WORD_BOUND,
  STATE_CONSUME,
  STATE_EPSILON,
} from './types.js';
import { normalizeIntervals } from './unicode-tables.js';

/** Returns `true` when `kind` encodes a zero-width NFA assertion state. */
export function isAssertKind(kind: number): boolean {
  return (
    kind === STATE_ASSERT_START ||
    kind === STATE_ASSERT_START_ML ||
    kind === STATE_ASSERT_END ||
    kind === STATE_ASSERT_END_ML ||
    kind === STATE_ASSERT_WORD_BOUND ||
    kind === STATE_ASSERT_NON_WORD_BOUND
  );
}

/** Clamps repeat bounds aggressively in analysis / bounded-DAG modes while keeping runtime exact. */
export function resolveClampedBounds(
  rawMin: number,
  rawMax: number,
  mode: BuildMode,
  tight: boolean,
): { min: number; max: number } {
  if (mode === 'runtime') return { min: rawMin, max: rawMax };
  if (mode === 'analysis') {
    const minCap = tight ? 2 : 4;
    if (rawMax === Number.POSITIVE_INFINITY) {
      return { min: Math.min(rawMin, minCap), max: Number.POSITIVE_INFINITY };
    }
    if (rawMax > (tight ? 4 : 8)) {
      const clampedMin = Math.min(rawMin, minCap);
      const clampedMax = clampedMin + (rawMax > rawMin ? (tight ? 1 : 2) : 0);
      return { min: clampedMin, max: clampedMax };
    }
    return { min: rawMin, max: rawMax };
  }
  const dagCap = tight ? 8 : 32;
  if (rawMax === Number.POSITIVE_INFINITY) {
    if (rawMin === 0) return { min: 0, max: 1 };
    const clampedMin = Math.min(rawMin, dagCap);
    return { min: clampedMin, max: clampedMin };
  }
  const clampedMin = Math.min(rawMin, dagCap);
  const extra = Math.min(rawMax - rawMin, dagCap);
  return { min: clampedMin, max: clampedMin + extra };
}

/** Estimates compiled NFA state count to trigger tight clamping before overflow occurs. */
export function estimateRepeatCount(astNode: AstNode, mode: BuildMode, tight: boolean): number {
  switch (astNode.kind) {
    case 'empty':
    case 'assert':
    case 'class':
      return 1;
    case 'capture':
      return estimateRepeatCount(astNode.child, mode, tight);
    case 'seq': {
      let s = 0;
      for (const item of astNode.items) {
        s += estimateRepeatCount(item, mode, tight);
        if (s > 10_000) return 10_000;
      }
      return Math.max(1, s);
    }
    case 'alt': {
      let s = astNode.branches.length * 2;
      for (const b of astNode.branches) {
        s += estimateRepeatCount(b, mode, tight);
        if (s > 10_000) return 10_000;
      }
      return s;
    }
    case 'repeat': {
      const childEst = estimateRepeatCount(astNode.child, mode, tight);
      const { min, max } = resolveClampedBounds(astNode.min, astNode.max, mode, tight);
      const copies = max === Number.POSITIVE_INFINITY ? Math.max(1, min) : Math.max(1, max);
      return Math.min(10_000, copies * (childEst + 2));
    }
  }
}

function unwrapPureClassNode(
  astNode: AstNode,
): { readonly intervals: readonly number[]; readonly inLoopOrAlt: boolean } | null {
  if (astNode.kind === 'class') return astNode;
  if (astNode.kind === 'seq' && astNode.items.length === 1) {
    return unwrapPureClassNode(astNode.items[0]!);
  }
  if (astNode.kind === 'alt' && astNode.branches.length === 1) {
    return unwrapPureClassNode(astNode.branches[0]!);
  }
  return null;
}

/**
 * Recursively removes all `capture` wrappers from `astNode` for boolean Lazy-DFA compilation
 * while preserving structural sharing on unchanged subtrees.
 */
export function stripAstCaptures(astNode: AstNode): AstNode {
  switch (astNode.kind) {
    case 'empty':
    case 'assert':
    case 'class':
      return astNode;
    case 'capture':
      return stripAstCaptures(astNode.child);
    case 'repeat': {
      const child = stripAstCaptures(astNode.child);
      return child === astNode.child ? astNode : { ...astNode, child };
    }
    case 'seq': {
      let changed = false;
      const items: AstNode[] = [];
      for (const item of astNode.items) {
        const next = stripAstCaptures(item);
        if (next !== item) changed = true;
        items.push(next);
      }
      return changed ? { kind: 'seq', items } : astNode;
    }
    case 'alt': {
      let changed = false;
      const branches: AstNode[] = [];
      for (const b of astNode.branches) {
        const next = stripAstCaptures(b);
        if (next !== b) changed = true;
        branches.push(next);
      }
      return changed ? { kind: 'alt', branches } : astNode;
    }
  }
}

/**
 * Runtime-only optimization (run after analysis so EDA-1 / Sigma alternation checks keep full
 * AST structure): fuses contiguous capture-free single-code-unit `alt` branches into union
 * `class` nodes so repeated alternations like `(?:a|b){1000}0` drop from ~4k to ~1k NFA states.
 */
export function fuseRuntimeAltOfClassAst(
  astNode: AstNode,
  partition: MintermPartition,
): { readonly ast: AstNode; readonly partition: MintermPartition } {
  let fusedPartition: MintermPartition | null = null;

  const ensureFusedPartition = (): MintermPartition => {
    if (fusedPartition === null) fusedPartition = clonePartitionForFusion(partition);
    return fusedPartition;
  };

  const visit = (cur: AstNode): AstNode => {
    switch (cur.kind) {
      case 'empty':
      case 'assert':
      case 'class':
        return cur;
      case 'capture': {
        const child = visit(cur.child);
        return child === cur.child ? cur : { ...cur, child };
      }
      case 'repeat': {
        const child = visit(cur.child);
        return child === cur.child ? cur : { ...cur, child };
      }
      case 'seq': {
        let changed = false;
        const items: AstNode[] = [];
        for (const item of cur.items) {
          const next = visit(item);
          if (next !== item) changed = true;
          items.push(next);
        }
        return changed ? { kind: 'seq', items } : cur;
      }
      case 'alt': {
        let changed = false;
        const visited: AstNode[] = [];
        for (const b of cur.branches) {
          const nb = visit(b);
          if (nb !== b) changed = true;
          visited.push(nb);
        }
        const merged: AstNode[] = [];
        let run: { readonly intervals: readonly number[]; readonly inLoopOrAlt: boolean }[] = [];
        const flushRun = (): void => {
          if (run.length === 0) return;
          if (run.length === 1) {
            merged.push({
              kind: 'class',
              intervals: run[0]!.intervals,
              inLoopOrAlt: run[0]!.inLoopOrAlt,
            });
          } else {
            changed = true;
            const raw: number[] = [];
            const members: (readonly number[])[] = [];
            let inLoopOrAlt = false;
            for (const c of run) {
              for (const v of c.intervals) raw.push(v);
              members.push(c.intervals);
              if (c.inLoopOrAlt) inLoopOrAlt = true;
            }
            const mergedIntervals = normalizeIntervals(raw);
            registerUnionPredicate(ensureFusedPartition(), mergedIntervals, members);
            merged.push({ kind: 'class', intervals: mergedIntervals, inLoopOrAlt });
          }
          run = [];
        };

        for (const b of visited) {
          const pure = unwrapPureClassNode(b);
          if (pure !== null) {
            run.push(pure);
          } else {
            flushRun();
            merged.push(b);
          }
        }
        flushRun();

        if (!changed) return cur;
        return merged.length === 1 ? merged[0]! : { kind: 'alt', branches: merged };
      }
    }
  };

  const nextAst = visit(astNode);
  return { ast: nextAst, partition: fusedPartition ?? partition };
}

/** Compiles `astNode` and `partition` into a flat Thompson NFA bounded by `stateLimit`. */
export function buildNfa(
  astNode: AstNode,
  partition: MintermPartition,
  mode: BuildMode,
  stateLimit: number,
  tightThreshold = stateLimit,
): NfaBuildResult {
  const est = estimateRepeatCount(astNode, mode, false);
  const tight = mode !== 'runtime' && est > tightThreshold;

  const stateKind: number[] = [];
  const out1: number[] = [];
  const out2: number[] = [];
  const predId: number[] = [];
  let overflowed = false;

  const addState = (kind: number, o1 = -1, o2 = -1, pid = -1): number => {
    if (stateKind.length >= stateLimit) {
      overflowed = true;
      return 0;
    }
    const id = stateKind.length;
    stateKind.push(kind);
    out1.push(o1);
    out2.push(o2);
    predId.push(pid);
    return id;
  };

  const makeSplit = (targets: readonly number[]): number => {
    if (targets.length === 0) return addState(STATE_EPSILON);
    if (targets.length === 1) return targets[0]!;
    if (targets.length === 2) return addState(STATE_EPSILON, targets[0]!, targets[1]!);
    const mid = targets.length >>> 1;
    const left = makeSplit(targets.slice(0, mid));
    const right = makeSplit(targets.slice(mid));
    return addState(STATE_EPSILON, left, right);
  };

  const linkExit = (fromExit: number, toEntry: number): void => {
    if (out1[fromExit] === -1) out1[fromExit] = toEntry;
    else if (out2[fromExit] === -1) out2[fromExit] = toEntry;
  };

  const chainFragments = (pieces: readonly NfaFragment[]): NfaFragment => {
    if (pieces.length === 0) {
      const s = addState(STATE_EPSILON);
      return { entry: s, exit: s };
    }
    if (pieces.length === 1) return pieces[0]!;
    for (let i = 0; i < pieces.length - 1; i += 1) {
      linkExit(pieces[i]!.exit, pieces[i + 1]!.entry);
    }
    return { entry: pieces[0]!.entry, exit: pieces[pieces.length - 1]!.exit };
  };

  const compileNode = (cur: AstNode): NfaFragment => {
    if (overflowed) return { entry: 0, exit: 0 };

    switch (cur.kind) {
      case 'empty': {
        const s = addState(STATE_EPSILON);
        return { entry: s, exit: s };
      }
      case 'capture':
        return compileNode(cur.child);
      case 'assert': {
        const kind =
          cur.assertKind === 'start'
            ? cur.multiline
              ? STATE_ASSERT_START_ML
              : STATE_ASSERT_START
            : cur.assertKind === 'end'
              ? cur.multiline
                ? STATE_ASSERT_END_ML
                : STATE_ASSERT_END
              : cur.assertKind === 'word'
                ? STATE_ASSERT_WORD_BOUND
                : STATE_ASSERT_NON_WORD_BOUND;
        const entry = addState(kind);
        return { entry, exit: entry };
      }
      case 'class': {
        const pid = partition.predIntervalKeys.get(intervalKey(cur.intervals)) ?? 0;
        const entry = addState(STATE_CONSUME, -1, -1, pid);
        return { entry, exit: entry };
      }
      case 'seq': {
        if (cur.items.length === 0) {
          const s = addState(STATE_EPSILON);
          return { entry: s, exit: s };
        }
        const first = compileNode(cur.items[0]!);
        let curExit = first.exit;
        for (let i = 1; i < cur.items.length; i += 1) {
          if (overflowed) break;
          const next = compileNode(cur.items[i]!);
          linkExit(curExit, next.entry);
          curExit = next.exit;
        }
        return { entry: first.entry, exit: curExit };
      }
      case 'alt': {
        const frags = cur.branches.map((b) => compileNode(b));
        const exit = addState(STATE_EPSILON);
        for (const f of frags) linkExit(f.exit, exit);
        const entry = makeSplit(frags.map((f) => f.entry));
        return { entry, exit };
      }
      case 'repeat': {
        const ensureEpsExit = (frag: NfaFragment): NfaFragment => {
          if (stateKind[frag.exit] === STATE_EPSILON && out1[frag.exit] === -1 && out2[frag.exit] === -1) {
            return frag;
          }
          const eps = addState(STATE_EPSILON);
          linkExit(frag.exit, eps);
          return { entry: frag.entry, exit: eps };
        };

        const { min, max } = resolveClampedBounds(cur.min, cur.max, mode, tight);
        if (max === 0) {
          const s = addState(STATE_EPSILON);
          return { entry: s, exit: s };
        }

        const pieces: NfaFragment[] = [];
        if (max === Number.POSITIVE_INFINITY) {
          if (min === 0) {
            const child = ensureEpsExit(compileNode(cur.child));
            const entry = addState(STATE_EPSILON);
            const exit = addState(STATE_EPSILON);
            if (cur.lazy) {
              out1[entry] = exit;
              out2[entry] = child.entry;
              out1[child.exit] = exit;
              out2[child.exit] = child.entry;
            } else {
              out1[entry] = child.entry;
              out2[entry] = exit;
              out1[child.exit] = child.entry;
              out2[child.exit] = exit;
            }
            return { entry, exit };
          }
          for (let k = 0; k < min - 1; k += 1) {
            if (overflowed) break;
            pieces.push(compileNode(cur.child));
          }
          const last = ensureEpsExit(compileNode(cur.child));
          const exit = addState(STATE_EPSILON);
          if (cur.lazy) {
            out1[last.exit] = exit;
            out2[last.exit] = last.entry;
          } else {
            out1[last.exit] = last.entry;
            out2[last.exit] = exit;
          }
          pieces.push({ entry: last.entry, exit });
          return chainFragments(pieces);
        }

        for (let k = 0; k < min; k += 1) {
          if (overflowed) break;
          pieces.push(compileNode(cur.child));
        }
        const extra = max - min;
        if (extra === 0) return chainFragments(pieces);

        const exit = addState(STATE_EPSILON);
        for (let k = 0; k < extra; k += 1) {
          if (overflowed) break;
          const opt = compileNode(cur.child);
          const hub = addState(STATE_EPSILON);
          if (cur.lazy) {
            out1[hub] = exit;
            out2[hub] = opt.entry;
          } else {
            out1[hub] = opt.entry;
            out2[hub] = exit;
          }
          pieces.push({ entry: hub, exit: opt.exit });
        }
        if (pieces.length === 0) {
          const s = addState(STATE_EPSILON);
          return { entry: s, exit: s };
        }
        for (let idx = 0; idx < pieces.length - 1; idx += 1) {
          linkExit(pieces[idx]!.exit, pieces[idx + 1]!.entry);
        }
        linkExit(pieces[pieces.length - 1]!.exit, exit);
        return { entry: pieces[0]!.entry, exit };
      }
    }
  };

  const root = compileNode(astNode);
  const acceptState = addState(STATE_ACCEPT);
  if (!overflowed) linkExit(root.exit, acceptState);

  return {
    numStates: stateKind.length,
    startState: root.entry,
    acceptState,
    stateKind: Uint8Array.from(stateKind),
    out1: Int32Array.from(out1),
    out2: Int32Array.from(out2),
    predId: Int32Array.from(predId),
    overflowed,
  };
}
