// SPDX-License-Identifier: Apache-2.0
/**
 * Pike VM executor (`pikeExec`), ECMA-262 `RegExpExecArray` result builder, and replacement
 * template evaluator with Lazy-DFA fast rejection + Shift-And window delegation.
 */

import { LazyDfaRunner } from './lazy-dfa.js';
import { lookupRuntimeClass } from './minterm.js';
import { stripAstCaptures } from './nfa-compiler.js';
import { compilePikeProgram } from './pike-compiler.js';
import {
  addThreadFull,
  addThreadSimple,
  commitDeadTrace,
  createDeadMemoState,
  type DeadMemoState,
  getNoSaveEpsClosure,
  isDeadConsume,
  type PikeStateBuffers,
  pushDeadTrace,
  resetDeadMemoState,
} from './pike-threads.js';
import { type ShiftAndMatcher } from './shift-and.js';
import {
  type AstNode,
  DEAD_MEMO_THRESHOLD,
  type MintermPartition,
  type PikeProgram,
} from './types.js';

interface CompiledUnit {
  readonly prog: PikeProgram;
  readonly bufs: PikeStateBuffers;
  readonly memo: DeadMemoState;
  readonly epsT1: Int32Array;
  readonly epsT2: Int32Array;
}

/** Executes full leftmost-first Pike VM searches with Lazy-DFA fast reject and Shift-And capture windowing. */
export class PikeVmExecutor {
  private readonly runtimeAst: AstNode;
  private readonly partition: MintermPartition;
  private readonly nfaStartAnchored: boolean;
  private readonly hasIndices: boolean;
  private readonly captureCount: number;
  private readonly captureNames: readonly (string | undefined)[];
  private readonly hasNamedCaptures: boolean;
  private readonly dfaRunner: LazyDfaRunner | null;
  private readonly shiftAnd: ShiftAndMatcher | null;
  private readonly isStickyRegExp: boolean;
  private readonly maxMatchLen: number | null;

  private mainUnit: CompiledUnit | null = null;
  private endOnlyUnit: CompiledUnit | null = null;
  private memoStr: string | null = null;
  private memoNoMatchFrom = 0;
  private windowStartPos = 0;
  private windowExactStart = false;
  private simpleBestStart = -1;

  /** Constructs a Pike VM executor backed by a fused runtime AST, partition, and optional Shift-And / Lazy-DFA. */
  constructor(
    runtimeAst: AstNode, partition: MintermPartition, nfaStartAnchored: boolean,
    hasIndices: boolean, isStickyRegExp: boolean, captureCount: number,
    captureNames: readonly (string | undefined)[], hasNamedCaptures: boolean,
    dfaRunner: LazyDfaRunner | null, shiftAnd: ShiftAndMatcher | null, maxMatchLen: number | null = null,
  ) {
    this.runtimeAst = runtimeAst; this.partition = partition; this.nfaStartAnchored = nfaStartAnchored;
    this.hasIndices = hasIndices; this.isStickyRegExp = isStickyRegExp; this.captureCount = captureCount;
    this.captureNames = captureNames; this.hasNamedCaptures = hasNamedCaptures;
    this.dfaRunner = dfaRunner; this.shiftAnd = shiftAnd; this.maxMatchLen = maxMatchLen;
  }

  private compileUnit(astNode: AstNode, captureCount: number): CompiledUnit {
    const prog = compilePikeProgram(astNode, this.partition, captureCount);
    const cap = Math.max(32, prog.numInsts), hasCaps = captureCount > 0 || prog.numZeroSlots > 0;
    const stride = hasCaps ? prog.numSlots + prog.numZeroSlots : 1, n = prog.numInsts;
    const bufs: PikeStateBuffers = {
      threadCap: cap, curPc: new Int32Array(cap), nextPc: new Int32Array(cap),
      curData: new Int32Array(cap * stride), nextData: new Int32Array(cap * stride),
      dfsStack: new Int32Array(Math.max(256, n * 2)), undoStack: hasCaps ? new Int32Array(Math.max(256, n * 4)) : null,
      visitedGen: new Int32Array(n), visitedMaskLo: prog.numZeroSlots > 0 ? new Int32Array(n) : null,
      visitedMaskHi: prog.numZeroSlots > 0 ? new Int32Array(n) : null, visitedExtra: null, genCounter: 0,
      workSlots: hasCaps ? new Int32Array(prog.numSlots) : null,
      workZeroPos: prog.numZeroSlots > 0 ? new Int32Array(prog.numZeroSlots) : null,
      bestSlots: hasCaps ? new Int32Array(prog.numSlots) : null,
      simpleEpsCache: new Array<Int32Array | null | undefined>(n),
      simpleEpsGen: new Int32Array(n), simpleEpsGenCounter: 0,
      noSaveCache: hasCaps ? new Array<Int32Array | null | undefined>(n) : null,
      noSaveGen: hasCaps ? new Int32Array(n) : null, noSaveCounter: 0,
    };
    return {
      prog, bufs, memo: createDeadMemoState(),
      epsT1: new Int32Array(n).fill(-1),
      epsT2: new Int32Array(n).fill(-1),
    };
  }

  private ensureMainUnit(): CompiledUnit {
    return (this.mainUnit ??= this.compileUnit(this.runtimeAst, this.captureCount));
  }

  private ensureEndOnlyUnit(): CompiledUnit {
    if (this.captureCount === 0) return this.ensureMainUnit();
    return (this.endOnlyUnit ??= this.compileUnit(stripAstCaptures(this.runtimeAst), 0));
  }

  private nextGen(bufs: PikeStateBuffers): number {
    if (bufs.visitedExtra !== null && bufs.visitedExtra.size > 0) bufs.visitedExtra.clear();
    bufs.genCounter = bufs.genCounter >= 0x7ffffff0 ? (bufs.visitedGen.fill(0), 1) : bufs.genCounter + 1;
    return bufs.genCounter;
  }

  private buildSimpleMatchResult(str: string, mStart: number, mEnd: number): RegExpExecArray {
    const out = [str.slice(mStart, mEnd)] as RegExpExecArray;
    out.index = mStart;
    out.input = str;
    out.groups = undefined;
    if (this.hasIndices) {
      const indices = [[mStart, mEnd]] as RegExpIndicesArray;
      indices.groups = undefined;
      out.indices = indices;
    }
    return out;
  }

  private buildNamedGroups<V>(vals: readonly (V | undefined)[]): { [key: string]: V } {
    const groups = Object.create(null) as Record<string, V | undefined>;
    for (let c = 1; c <= this.captureCount; c += 1) {
      const name = this.captureNames[c];
      if (name !== undefined && (!Object.prototype.hasOwnProperty.call(groups, name) || vals[c] !== undefined)) {
        groups[name] = vals[c];
      }
    }
    return groups as { [key: string]: V };
  }

  private buildMatchResult(str: string, slots: Int32Array): RegExpExecArray {
    const capCount = this.captureCount;
    const arr = new Array<string | undefined>(1 + capCount);
    const indArr = this.hasIndices ? new Array<[number, number] | undefined>(1 + capCount) : null;
    const mStart = slots[0]!;
    const mEnd = slots[1]!;
    arr[0] = str.slice(mStart, mEnd);
    if (indArr !== null) indArr[0] = [mStart, mEnd];
    for (let c = 1; c <= capCount; c += 1) {
      const cs = slots[c * 2]!;
      const ce = slots[c * 2 + 1]!;
      const valid = cs >= 0 && ce >= cs;
      arr[c] = valid ? str.slice(cs, ce) : undefined;
      if (indArr !== null) indArr[c] = valid ? [cs, ce] : undefined;
    }
    const out = arr as RegExpExecArray;
    out.index = mStart;
    out.input = str;
    out.groups = this.hasNamedCaptures ? this.buildNamedGroups(arr) : undefined;
    if (indArr !== null) {
      const indices = indArr as RegExpIndicesArray;
      indices.groups = this.hasNamedCaptures ? this.buildNamedGroups(indArr) : undefined;
      out.indices = indices;
    }
    return out;
  }

  private prepareSearchWindow(str: string, startPos: number, isSticky: boolean, maxEndPos: number | undefined): boolean {
    const len = str.length;
    if (
      maxEndPos === undefined && !isSticky && !this.isStickyRegExp && !this.nfaStartAnchored &&
      this.dfaRunner !== null && this.dfaRunner.maxEndAnchoredLen !== null && len - startPos > this.dfaRunner.maxEndAnchoredLen
    ) {
      startPos = len - this.dfaRunner.maxEndAnchoredLen;
    }

    if (this.memoStr !== str) {
      this.memoStr = str;
      this.memoNoMatchFrom = len + 1;
      if (this.mainUnit !== null) resetDeadMemoState(this.mainUnit.memo);
      if (this.endOnlyUnit !== null) resetDeadMemoState(this.endOnlyUnit.memo);
    }
    if (!isSticky && startPos >= this.memoNoMatchFrom) return false;

    // Fast Lazy-DFA existence check and match-end upper-bound windowing before Pike VM execution
    let foundExactStart = false;
    if (
      maxEndPos === undefined && !isSticky && !this.isStickyRegExp &&
      len - startPos >= 256 && this.dfaRunner !== null && this.dfaRunner.hasActiveDfa()
    ) {
      const endBound = this.dfaRunner.findFirstMatchEndBound(str, startPos);
      if (endBound === -1) {
        if (startPos < this.memoNoMatchFrom) this.memoNoMatchFrom = startPos;
        return false;
      }
      if (endBound >= 0 && !this.nfaStartAnchored && this.maxMatchLen !== null) {
        const clampedStart = endBound - this.maxMatchLen - 1;
        if (clampedStart > startPos) startPos = clampedStart;
        if (endBound - startPos > 16) {
          const anchoredRes = this.dfaRunner.findFirstAnchoredStart(str, startPos, endBound);
          if (anchoredRes >= 0) {
            startPos = anchoredRes;
            foundExactStart = true;
          } else if (anchoredRes <= -2) {
            const resumeStart = -anchoredRes - 2;
            if (resumeStart > startPos) startPos = resumeStart;
          }
        }
      }
    }
    this.windowStartPos = startPos;
    this.windowExactStart = foundExactStart;
    return true;
  }

  private growFullBuffers(bufs: PikeStateBuffers, stride: number): void {
    const newCap = bufs.threadCap * 2;
    const nCurPc = new Int32Array(newCap); nCurPc.set(bufs.curPc); bufs.curPc = nCurPc;
    const nNextPc = new Int32Array(newCap); nNextPc.set(bufs.nextPc); bufs.nextPc = nNextPc;
    const nCurD = new Int32Array(newCap * stride); nCurD.set(bufs.curData); bufs.curData = nCurD;
    const nNextD = new Int32Array(newCap * stride); nNextD.set(bufs.nextData); bufs.nextData = nNextD;
    bufs.threadCap = newCap;
  }

  private recordSimplePair(unit: CompiledUnit, entryPc: number): void {
    const c = unit.bufs.simpleEpsCache![entryPc];
    if (c !== undefined && c !== null && c[0] === 0 && (c.length === 2 || c.length === 3)) {
      unit.epsT1![entryPc] = c[1]!;
      unit.epsT2![entryPc] = c.length === 3 ? c[2]! : -2;
    }
  }

  private stepSimpleSlow(
    unit: CompiledUnit, str: string, pos: number, gen: number,
    nextEntry: number, mStart: number, nxtLen: number, useDead: boolean,
  ): number {
    const { prog, bufs, memo } = unit;
    const sCache = bufs.simpleEpsCache!, visited = bufs.visitedGen;
    const nxtPc = bufs.nextPc, nxtStart = bufs.nextData, arg2 = prog.arg2;
    const cached = sCache[nextEntry];
    if (cached !== undefined && cached !== null) {
      for (let j = 1; j < cached.length; j += 1) {
        const t = cached[j]!;
        if (visited[t] !== gen) {
          visited[t] = gen;
          if (!useDead || !isDeadConsume(memo, arg2[t]!, pos + 1)) {
            nxtPc[nxtLen] = t;
            nxtStart[nxtLen++] = mStart;
          }
        }
      }
      if (cached[0] === 1) return -(nxtLen + 1);
      if (!useDead) this.recordSimplePair(unit, nextEntry);
      return nxtLen;
    }
    const enc = addThreadSimple(bufs, memo, prog, str, str.length, nextEntry, mStart, pos + 1, gen, nxtPc, nxtStart, nxtLen, useDead);
    if (!useDead) this.recordSimplePair(unit, nextEntry);
    return enc;
  }

  private runSimpleLoop(
    unit: CompiledUnit, str: string, startPos: number, endLimit: number, isSticky: boolean, canAdvance: boolean,
  ): number {
    const { prog, bufs, memo } = unit;
    const len = str.length;
    const allowDead = !prog.hasZeroCheck && prog.numConsumeInsts > 0;
    const useDead = allowDead && memo.hasBits;
    memo.traceLen = 0;
    memo.traceMaxPos = -1;

    const partition = this.partition, asciiClass = partition.asciiClass, predBits = partition.predClassBits;
    const out1 = prog.out1, arg1 = prog.arg1, arg2 = prog.arg2, startPc = prog.startPc;
    const epsT1 = unit.epsT1!, epsT2 = unit.epsT2!, sCache = bufs.simpleEpsCache!, visited = bufs.visitedGen;
    let bestStart = -1, bestEnd = -1;
    let curPc = bufs.curPc, curStart = bufs.curData, nxtPc = bufs.nextPc, nxtStart = bufs.nextData;
    let gen = this.nextGen(bufs);
    let enc = addThreadSimple(bufs, memo, prog, str, len, startPc, startPos, startPos, gen, curPc, curStart, 0, useDead);
    let curLen = enc < 0 ? ((bestStart = startPos), (bestEnd = startPos), -enc - 1) : enc;

    for (let pos = startPos; pos < endLimit; pos += 1) {
      if (curLen === 0 && (!canAdvance || bestEnd >= 0)) break;
      if (allowDead && bestEnd >= 0 && (useDead || pos - bestEnd > DEAD_MEMO_THRESHOLD)) {
        for (let i = 0; i < curLen; i += 1) pushDeadTrace(memo, pos, arg2[curPc[i]!]!);
      }
      const code = str.charCodeAt(pos);
      const cls = code < 128 ? asciiClass[code]! : lookupRuntimeClass(partition, code);
      const clsWord = cls >>> 5, clsMask = (1 << (cls & 31)) >>> 0;
      gen = gen >= 0x7ffffff0 ? (visited.fill(0), 1) : gen + 1;
      let nxtLen = 0, matched = false;

      for (let i = 0; i < curLen; i += 1) {
        const pc = curPc[i]!;
        if ((predBits[arg1[pc]! + clsWord]! & clsMask) !== 0) {
          const mStart = curStart[i]!, nextEntry = out1[pc]!;
          const t1 = !useDead ? epsT1[nextEntry]! : -1;
          if (t1 >= 0) {
            if (visited[t1] !== gen) { visited[t1] = gen; nxtPc[nxtLen] = t1; nxtStart[nxtLen++] = mStart; }
            const t2 = epsT2[nextEntry]!;
            if (t2 >= 0 && visited[t2] !== gen) { visited[t2] = gen; nxtPc[nxtLen] = t2; nxtStart[nxtLen++] = mStart; }
          } else {
            const cached = !useDead ? sCache[nextEntry] : undefined;
            if (cached !== undefined && cached !== null) {
              for (let j = 1; j < cached.length; j += 1) {
                const t = cached[j]!;
                if (visited[t] !== gen) { visited[t] = gen; nxtPc[nxtLen] = t; nxtStart[nxtLen++] = mStart; }
              }
              if (cached[0] === 1) { bestStart = mStart; bestEnd = pos + 1; matched = true; break; }
            } else {
              enc = this.stepSimpleSlow(unit, str, pos, gen, nextEntry, mStart, nxtLen, useDead);
              if (enc < 0) { bestStart = mStart; bestEnd = pos + 1; nxtLen = -enc - 1; matched = true; break; }
              nxtLen = enc;
            }
          }
        }
      }
      if (!matched && bestEnd < 0 && canAdvance) {
        const st = !useDead ? epsT1[startPc]! : -1;
        if (st >= 0) {
          if (visited[st] !== gen) { visited[st] = gen; nxtPc[nxtLen] = st; nxtStart[nxtLen++] = pos + 1; }
          const st2 = epsT2[startPc]!;
          if (st2 >= 0 && visited[st2] !== gen) { visited[st2] = gen; nxtPc[nxtLen] = st2; nxtStart[nxtLen++] = pos + 1; }
        } else {
          enc = this.stepSimpleSlow(unit, str, pos, gen, startPc, pos + 1, nxtLen, useDead);
          if (enc < 0) { bestStart = pos + 1; bestEnd = pos + 1; nxtLen = -enc - 1; } else nxtLen = enc;
        }
      }
      const tp = curPc; curPc = nxtPc; nxtPc = tp;
      const ts = curStart; curStart = nxtStart; nxtStart = ts;
      bufs.curPc = curPc; bufs.nextPc = nxtPc; bufs.curData = curStart; bufs.nextData = nxtStart;
      curLen = nxtLen;
    }
    bufs.genCounter = gen;
    if (allowDead) commitDeadTrace(memo, len, prog.numConsumeInsts, bestEnd);
    if (bestEnd < 0) {
      if (!isSticky && startPos < this.memoNoMatchFrom) this.memoNoMatchFrom = startPos;
      return -1;
    }
    this.simpleBestStart = bestStart;
    return bestEnd;
  }

  private runFullLoop(
    unit: CompiledUnit, str: string, startPos: number, endLimit: number, isSticky: boolean, canAdvance: boolean,
  ): number {
    const { prog, bufs, memo } = unit;
    const len = str.length;
    const allowDead = !prog.hasZeroCheck && prog.numConsumeInsts > 0;
    const useDead = allowDead && memo.hasBits;
    memo.traceLen = 0;
    memo.traceMaxPos = -1;

    const asciiClass = this.partition.asciiClass, predBits = this.partition.predClassBits;
    const out1 = prog.out1, arg1 = prog.arg1, arg2 = prog.arg2, startPc = prog.startPc;
    const numSlots = prog.numSlots, numZero = prog.numZeroSlots, stride = numSlots + numZero;
    const workSlots = bufs.workSlots!, workZero = bufs.workZeroPos, bestSlots = bufs.bestSlots!;
    const visited = bufs.visitedGen, epsT1 = unit.epsT1, epsT2 = unit.epsT2;
    workSlots.fill(-1);
    if (workZero !== null) workZero.fill(-1);

    let bestEnd = -1, gen = this.nextGen(bufs);
    let enc = addThreadFull(bufs, memo, prog, str, len, startPc, startPos, gen, 0, useDead);
    let curLen = enc < 0 ? ((bestEnd = startPos), -enc - 1) : enc;
    let curPc = bufs.nextPc, nextPc = bufs.curPc, curData = bufs.nextData, nextData = bufs.curData;
    bufs.curPc = curPc; bufs.nextPc = nextPc; bufs.curData = curData; bufs.nextData = nextData;
    let threadCap = bufs.threadCap;
    const canUseFastEps = !useDead && numZero === 0;

    for (let pos = startPos; pos < endLimit; pos += 1) {
      if (curLen === 0 && (!canAdvance || bestEnd >= 0)) break;
      if (allowDead && bestEnd >= 0 && (useDead || pos - bestEnd > DEAD_MEMO_THRESHOLD)) {
        for (let i = 0; i < curLen; i += 1) pushDeadTrace(memo, pos, arg2[curPc[i]!]!);
      }
      const code = str.charCodeAt(pos);
      const cls = code < 128 ? asciiClass[code]! : lookupRuntimeClass(this.partition, code);
      const clsWord = cls >>> 5, clsMask = (1 << (cls & 31)) >>> 0;
      gen = this.nextGen(bufs);
      let nxtLen = 0, matched = false;
      for (let i = 0; i < curLen; i += 1) {
        const pc = curPc[i]!;
        if ((predBits[arg1[pc]! + clsWord]! & clsMask) !== 0) {
          const base = i * stride, nextEntry = out1[pc]!;
          if (canUseFastEps) {
            const t1 = epsT1[nextEntry]!;
            if (t1 >= 0) {
              if (visited[t1] !== gen) {
                visited[t1] = gen;
                if (nxtLen >= threadCap) {
                  this.growFullBuffers(bufs, stride);
                  curPc = bufs.curPc; nextPc = bufs.nextPc; curData = bufs.curData; nextData = bufs.nextData;
                  threadCap = bufs.threadCap;
                }
                nextPc[nxtLen] = t1;
                const dstBase = nxtLen * stride;
                for (let s = 0; s < stride; s += 1) nextData[dstBase + s] = curData[base + s]!;
                nxtLen += 1;
              }
              const t2 = epsT2[nextEntry]!;
              if (t2 >= 0 && visited[t2] !== gen) {
                visited[t2] = gen;
                if (nxtLen >= threadCap) {
                  this.growFullBuffers(bufs, stride);
                  curPc = bufs.curPc; nextPc = bufs.nextPc; curData = bufs.curData; nextData = bufs.nextData;
                  threadCap = bufs.threadCap;
                }
                nextPc[nxtLen] = t2;
                const dstBase = nxtLen * stride;
                for (let s = 0; s < stride; s += 1) nextData[dstBase + s] = curData[base + s]!;
                nxtLen += 1;
              }
              continue;
            }
            const cached = getNoSaveEpsClosure(bufs, prog, nextEntry);
            if (cached !== null) {
              for (let j = 1; j < cached.length; j += 1) {
                const t = cached[j]!;
                if (visited[t] !== gen) {
                  visited[t] = gen;
                  if (nxtLen >= threadCap) {
                    this.growFullBuffers(bufs, stride);
                    curPc = bufs.curPc; nextPc = bufs.nextPc; curData = bufs.curData; nextData = bufs.nextData;
                    threadCap = bufs.threadCap;
                  }
                  nextPc[nxtLen] = t;
                  const dstBase = nxtLen * stride;
                  for (let s = 0; s < stride; s += 1) nextData[dstBase + s] = curData[base + s]!;
                  nxtLen += 1;
                }
              }
              if (cached[0] === 1) {
                for (let s = 0; s < numSlots; s += 1) bestSlots[s] = curData[base + s]!;
                bestEnd = pos + 1; matched = true; break;
              }
              if (cached.length === 2 || cached.length === 3) {
                epsT1[nextEntry] = cached[1]!;
                epsT2[nextEntry] = cached.length === 3 ? cached[2]! : -2;
              }
              continue;
            }
          }
          for (let s = 0; s < numSlots; s += 1) workSlots[s] = curData[base + s]!;
          if (workZero !== null) for (let s = 0; s < numZero; s += 1) workZero[s] = curData[base + numSlots + s]!;
          enc = addThreadFull(bufs, memo, prog, str, len, nextEntry, pos + 1, gen, nxtLen, useDead);
          curPc = bufs.curPc; nextPc = bufs.nextPc; curData = bufs.curData; nextData = bufs.nextData;
          threadCap = bufs.threadCap;
          if (enc < 0) { bestEnd = pos + 1; nxtLen = -enc - 1; matched = true; break; }
          nxtLen = enc;
        }
      }
      if (!matched && bestEnd < 0 && canAdvance) {
        workSlots.fill(-1);
        if (workZero !== null) workZero.fill(-1);
        enc = addThreadFull(bufs, memo, prog, str, len, startPc, pos + 1, gen, nxtLen, useDead);
        curPc = bufs.curPc; nextPc = bufs.nextPc; curData = bufs.curData; nextData = bufs.nextData;
        threadCap = bufs.threadCap;
        if (enc < 0) { bestEnd = pos + 1; nxtLen = -enc - 1; } else nxtLen = enc;
      }
      const tp = curPc; curPc = nextPc; nextPc = tp;
      const td = curData; curData = nextData; nextData = td;
      bufs.curPc = curPc; bufs.nextPc = nextPc; bufs.curData = curData; bufs.nextData = nextData;
      curLen = nxtLen;
    }

    if (allowDead) commitDeadTrace(memo, len, prog.numConsumeInsts, bestEnd);
    if (bestEnd < 0) {
      if (!isSticky && startPos < this.memoNoMatchFrom) this.memoNoMatchFrom = startPos;
      return -1;
    }
    return bestEnd;
  }

  /** Executes linear-time leftmost-first match on `str` from `startPos` (`isSticky` or unanchored). */
  pikeExec(str: string, startPos: number, isSticky: boolean, maxEndPos?: number): RegExpExecArray | null {
    const len = str.length;
    if (startPos > len) return null;

    if (this.shiftAnd !== null && maxEndPos === undefined) {
      const matchStart = this.shiftAnd.findMatchStart(str, startPos, isSticky);
      if (matchStart < 0) return null;
      const matchEnd = this.shiftAnd.findMatchEnd(str, matchStart);
      if (this.captureCount === 0) return this.buildSimpleMatchResult(str, matchStart, matchEnd);
      return this.pikeExec(str, matchStart, true, matchEnd);
    }

    if (!this.prepareSearchWindow(str, startPos, isSticky, maxEndPos)) return null;
    const effStart = this.windowStartPos;
    const canAdvance = !isSticky && !this.nfaStartAnchored && !this.windowExactStart;
    const endLimit = maxEndPos !== undefined ? Math.min(len, maxEndPos) : len;

    const unit = this.ensureMainUnit();
    if (this.captureCount === 0 && unit.prog.numZeroSlots === 0) {
      const bestEnd = this.runSimpleLoop(unit, str, effStart, endLimit, isSticky, canAdvance);
      return bestEnd < 0 ? null : this.buildSimpleMatchResult(str, this.simpleBestStart, bestEnd);
    }
    const bestEnd = this.runFullLoop(unit, str, effStart, endLimit, isSticky, canAdvance);
    return bestEnd < 0 ? null : this.buildMatchResult(str, unit.bufs.bestSlots!);
  }

  /**
   * Executes capture-free linear-time match returning `matchEnd` (or `-1` on mismatch) without
   * copying capture slots or allocating a `RegExpExecArray`.
   */
  findMatchEndOnly(str: string, startPos: number, isSticky: boolean): number {
    const len = str.length;
    if (startPos > len) return -1;

    if (this.shiftAnd !== null) {
      const matchStart = this.shiftAnd.findMatchStart(str, startPos, isSticky);
      return matchStart < 0 ? -1 : this.shiftAnd.findMatchEnd(str, matchStart);
    }

    if (!this.prepareSearchWindow(str, startPos, isSticky, undefined)) return -1;
    const effStart = this.windowStartPos;
    const canAdvance = !isSticky && !this.nfaStartAnchored && !this.windowExactStart;

    const unit = this.ensureEndOnlyUnit();
    if (unit.prog.numZeroSlots === 0) {
      return this.runSimpleLoop(unit, str, effStart, len, isSticky, canAdvance);
    }
    return this.runFullLoop(unit, str, effStart, len, isSticky, canAdvance);
  }
}

/** Applies an `ECMA-262` replacement template string against a {@link RegExpExecArray} capture array. */
export function applyReplacementTemplate(
  matched: string, str: string, position: number, captures: RegExpExecArray,
  namedCaptures: Record<string, string | undefined> | undefined, template: string,
): string {
  const nCaptures = captures.length - 1;
  let out = '';
  let lastIdx = 0;
  let idx = template.indexOf('$');
  while (idx >= 0) {
    out += template.slice(lastIdx, idx);
    const nextIdx = idx + 1;
    if (nextIdx >= template.length) {
      out += '$';
      lastIdx = nextIdx;
      break;
    }
    const ch = template[nextIdx]!;
    if (ch === '$') { out += '$'; lastIdx = nextIdx + 1; }
    else if (ch === '&') { out += matched; lastIdx = nextIdx + 1; }
    else if (ch === '`') { out += str.slice(0, position); lastIdx = nextIdx + 1; }
    else if (ch === "'") { out += str.slice(position + matched.length); lastIdx = nextIdx + 1; }
    else if (ch === '<') {
      const gtIdx = namedCaptures === undefined ? -1 : template.indexOf('>', nextIdx + 1);
      if (gtIdx < 0) { out += '$<'; lastIdx = nextIdx + 1; }
      else {
        const capVal = namedCaptures![template.slice(nextIdx + 1, gtIdx)];
        out += capVal === undefined ? '' : String(capVal);
        lastIdx = gtIdx + 1;
      }
    } else if (ch >= '0' && ch <= '9') {
      const d1 = ch.charCodeAt(0) - 48;
      const ch2 = nextIdx + 1 < template.length ? template[nextIdx + 1]! : '';
      if (ch2 >= '0' && ch2 <= '9') {
        const nn = d1 * 10 + (ch2.charCodeAt(0) - 48);
        if (nn >= 1 && nn <= nCaptures) { out += captures[nn] ?? ''; lastIdx = nextIdx + 2; }
        else if (d1 >= 1 && d1 <= nCaptures) { out += captures[d1] ?? ''; lastIdx = nextIdx + 1; }
        else { out += `$${ch}`; lastIdx = nextIdx + 1; }
      } else if (d1 >= 1 && d1 <= nCaptures) { out += captures[d1] ?? ''; lastIdx = nextIdx + 1; }
      else { out += `$${ch}`; lastIdx = nextIdx + 1; }
    } else {
      out += `$${ch}`;
      lastIdx = nextIdx + 1;
    }
    idx = template.indexOf('$', lastIdx);
  }
  return lastIdx < template.length ? out + template.slice(lastIdx) : out;
}
