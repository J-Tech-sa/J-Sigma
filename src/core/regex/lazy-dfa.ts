// SPDX-License-Identifier: Apache-2.0
/**
 * Lazy-DFA & NFA `hasMatch` runner (`F-4c` Layer 3.1b, `F-5b` assertion-aware, `F-8a` sparse cache):
 * 4,096 max states using a 512 KiB dense matrix (`<= 32` classes) or 8-way {@link SparseDfaTransCache}.
 */

import { SparseDfaTransCache } from './dfa-cache.js';
import { lookupRuntimeClass } from './minterm.js';
import {
  DFA_DEAD, DFA_FALLBACK, DFA_MATCH, DFA_UNCOMPUTED, isLineTerminatorCode, isWordCode,
  MAX_LAZY_DFA_STATES, type MintermPartition, type NfaBuildResult, STATE_ACCEPT,
  STATE_ASSERT_END, STATE_ASSERT_END_ML, STATE_ASSERT_NON_WORD_BOUND, STATE_ASSERT_START,
  STATE_ASSERT_START_ML, STATE_ASSERT_WORD_BOUND, STATE_CONSUME, STATE_EPSILON,
} from './types.js';

const DFA_HASH_BUCKETS = 4096;

function assertPasses(k: number, atStart: boolean, prevLt: boolean, prevW: boolean, atEnd: boolean, currLt: boolean, currW: boolean): boolean {
  if (k === STATE_ASSERT_START) return atStart;
  if (k === STATE_ASSERT_START_ML) return atStart || prevLt;
  if (k === STATE_ASSERT_END) return atEnd;
  if (k === STATE_ASSERT_END_ML) return atEnd || currLt;
  if (k === STATE_ASSERT_WORD_BOUND) return prevW !== currW;
  return k === STATE_ASSERT_NON_WORD_BOUND && prevW === currW;
}

/** Lazy-DFA + Thompson NFA existence matcher used for `.test()` and fast `.exec()` rejection. */
export class LazyDfaRunner {
  readonly canUseDfa: boolean;
  readonly maxEndAnchoredLen: number | null;
  private readonly numStates: number;
  private readonly startState: number;
  private readonly stateKind: Uint8Array;
  private readonly out1: Int32Array;
  private readonly out2: Int32Array;
  private readonly predOffset: Int32Array;
  private readonly partition: MintermPartition;
  private readonly allowAdvance: boolean;
  private readonly maxDfaStates: number;
  private readonly usesStart: boolean;
  private readonly usesMlStart: boolean;
  private readonly usesWord: boolean;
  private readonly useSparseTrans: boolean;

  private readonly curList: Int32Array;
  private readonly nextList: Int32Array;
  private readonly dfsStack: Int32Array;
  private readonly visitedGen: Int32Array;
  private genCounter = 0;

  private pureEpsCache: (Int32Array | undefined)[] | null = null;
  private epsCacheGen: Int32Array | null = null;
  private epsWork: Int32Array | null = null;
  private epsTargetsScratch: Int32Array | null = null;
  private epsCacheCounter = 0;

  private dfaTrans: Int32Array | null = null;
  private dfaSparseTrans: SparseDfaTransCache | null = null;
  private dfaAcceptAtEof: Uint8Array | null = null;
  private dfaStateCtx: Uint8Array | null = null;
  private dfaConsumeStates: Int32Array[] = [];
  private dfaDeferredStates: (Int32Array | null)[] = [];
  private dfaStateKeys: Int32Array[] = [];
  private dfaStateHash2: Int32Array | null = null;
  private dfaHashHeads: Int32Array | null = null;
  private dfaHashNext: Int32Array | null = null;
  private dfaScratchConsumes: Int32Array | null = null;
  private dfaScratchEnds: Int32Array | null = null;
  private dfaScratchAll: Int32Array | null = null;
  private dfaCount = 0;
  private dfaCap = 0;
  private readonly dfaInitStates = new Int32Array(8).fill(DFA_UNCOMPUTED);
  private dfaOverflowed = false;

  /** Constructs a runner bound to a compiled runtime NFA and minterm partition. */
  constructor(
    nfa: NfaBuildResult, partition: MintermPartition, predOffset: Int32Array,
    allowAdvance: boolean, maxEndAnchoredLen: number | null = null,
  ) {
    this.numStates = nfa.numStates; this.startState = nfa.startState;
    this.stateKind = nfa.stateKind; this.out1 = nfa.out1; this.out2 = nfa.out2;
    this.predOffset = predOffset; this.partition = partition;
    this.allowAdvance = allowAdvance; this.maxEndAnchoredLen = maxEndAnchoredLen;
    let usesStart = false, usesMlStart = false, usesWord = false;
    for (let s = 0; s < nfa.numStates; s += 1) {
      const k = nfa.stateKind[s]!;
      if (k === STATE_ASSERT_START) usesStart = true;
      else if (k === STATE_ASSERT_START_ML) usesMlStart = true;
      else if (k === STATE_ASSERT_WORD_BOUND || k === STATE_ASSERT_NON_WORD_BOUND) usesWord = true;
    }
    this.usesStart = usesStart; this.usesMlStart = usesMlStart; this.usesWord = usesWord;
    this.canUseDfa = partition.numRuntimeClasses <= 65_536;
    this.useSparseTrans = partition.numRuntimeClasses > 32;
    this.maxDfaStates = MAX_LAZY_DFA_STATES;
    this.curList = new Int32Array(nfa.numStates); this.nextList = new Int32Array(nfa.numStates);
    this.dfsStack = new Int32Array(nfa.numStates); this.visitedGen = new Int32Array(nfa.numStates);
  }

  /** Returns `true` when Lazy-DFA is active and has not exhausted its state/cell cap. */
  hasActiveDfa(): boolean {
    return this.canUseDfa && !this.dfaOverflowed;
  }

  private nextGeneration(): number {
    if (this.genCounter >= 0x7ffffff0) {
      this.visitedGen.fill(0);
      this.genCounter = 1;
    } else this.genCounter += 1;
    return this.genCounter;
  }

  private getPureEpsClosure(u: number): Int32Array {
    let cache = this.pureEpsCache;
    if (cache === null) {
      cache = new Array<Int32Array | undefined>(this.numStates);
      this.pureEpsCache = cache;
      this.epsCacheGen = new Int32Array(this.numStates);
      this.epsWork = new Int32Array(this.numStates);
      this.epsTargetsScratch = new Int32Array(this.numStates);
    }
    const existing = cache[u];
    if (existing !== undefined) return existing;

    const eGenArr = this.epsCacheGen!;
    this.epsCacheCounter = this.epsCacheCounter >= 0x7ffffff0 ? (eGenArr.fill(0), 1) : this.epsCacheCounter + 1;
    const eGen = this.epsCacheCounter;
    const kindArr = this.stateKind;
    const out1 = this.out1;
    const out2 = this.out2;

    const work = this.epsWork!;
    const targets = this.epsTargetsScratch!;
    let wTop = 1;
    work[0] = u;
    eGenArr[u] = eGen;
    let tCount = 0;
    let hasAccept = 0;
    while (wTop > 0) {
      const s = work[--wTop]!;
      const k = kindArr[s]!;
      if (k === STATE_ACCEPT) hasAccept = 1;
      else if (k === STATE_EPSILON) {
        const o2 = out2[s]!;
        const o1 = out1[s]!;
        if (o2 >= 0 && eGenArr[o2] !== eGen) { eGenArr[o2] = eGen; work[wTop++] = o2; }
        if (o1 >= 0 && eGenArr[o1] !== eGen) { eGenArr[o1] = eGen; work[wTop++] = o1; }
      } else targets[tCount++] = s;
    }
    const packed = new Int32Array(1 + tCount);
    packed[0] = hasAccept;
    if (tCount > 0) packed.set(targets.subarray(0, tCount), 1);
    cache[u] = packed;
    return packed;
  }

  private expandFrontier(
    input: string,
    len: number,
    pos: number,
    gen: number,
    stackTop: number,
    outList: Int32Array,
  ): number {
    const visited = this.visitedGen;
    const stack = this.dfsStack;
    const kindArr = this.stateKind;
    const out1 = this.out1;
    let top = stackTop;
    let count = 0;

    const pushIfFresh = (o1: number): void => {
      if (o1 >= 0 && visited[o1] !== gen) {
        visited[o1] = gen;
        stack[top++] = o1;
      }
    };

    const atStart = pos === 0;
    const prevLt = pos > 0 && isLineTerminatorCode(input.charCodeAt(pos - 1));
    const prevW = pos > 0 && isWordCode(input.charCodeAt(pos - 1));
    const atEnd = pos === len;
    const currLt = !atEnd && isLineTerminatorCode(input.charCodeAt(pos));
    const currW = !atEnd && isWordCode(input.charCodeAt(pos));

    while (top > 0) {
      const s = stack[--top]!;
      const k = kindArr[s]!;
      if (k === STATE_ACCEPT) return -1;
      if (k === STATE_EPSILON) {
        const closure = this.getPureEpsClosure(s);
        if (closure[0] === 1) return -1;
        for (let i = 1; i < closure.length; i += 1) {
          const t = closure[i]!;
          if (visited[t] !== gen) {
            visited[t] = gen;
            if (kindArr[t] === STATE_CONSUME) outList[count++] = t;
            else stack[top++] = t;
          }
        }
      } else if (k === STATE_CONSUME) outList[count++] = s;
      else if (assertPasses(k, atStart, prevLt, prevW, atEnd, currLt, currW)) pushIfFresh(out1[s]!);
    }
    return count;
  }

  private ensureDfaInit(): void {
    if (this.dfaCap !== 0) return;
    const initCap = Math.min(32, this.maxDfaStates);
    if (this.useSparseTrans) {
      this.dfaSparseTrans = new SparseDfaTransCache();
    } else {
      this.dfaTrans = new Int32Array(initCap * this.partition.numRuntimeClasses).fill(DFA_UNCOMPUTED);
    }
    this.dfaAcceptAtEof = new Uint8Array(initCap);
    this.dfaStateCtx = new Uint8Array(initCap);
    this.dfaConsumeStates = [];
    this.dfaDeferredStates = [];
    this.dfaStateKeys = [];
    this.dfaStateHash2 = new Int32Array(initCap);
    this.dfaHashHeads = new Int32Array(DFA_HASH_BUCKETS).fill(-1);
    this.dfaHashNext = new Int32Array(initCap).fill(-1);
    this.dfaScratchConsumes = new Int32Array(this.numStates);
    this.dfaScratchEnds = new Int32Array(this.numStates);
    this.dfaScratchAll = new Int32Array(this.numStates);
    this.dfaCap = initCap;
  }

  private growDfa(): void {
    const newCap = Math.min(this.dfaCap * 2, this.maxDfaStates);
    if (!this.useSparseTrans) {
      const nextTrans = new Int32Array(newCap * this.partition.numRuntimeClasses).fill(DFA_UNCOMPUTED);
      nextTrans.set(this.dfaTrans!);
      this.dfaTrans = nextTrans;
    }
    const nextEof = new Uint8Array(newCap); nextEof.set(this.dfaAcceptAtEof!); this.dfaAcceptAtEof = nextEof;
    const nextCtx = new Uint8Array(newCap); nextCtx.set(this.dfaStateCtx!); this.dfaStateCtx = nextCtx;
    const nextH2 = new Int32Array(newCap); nextH2.set(this.dfaStateHash2!); this.dfaStateHash2 = nextH2;
    const nextHashNext = new Int32Array(newCap).fill(-1); nextHashNext.set(this.dfaHashNext!); this.dfaHashNext = nextHashNext;
    this.dfaCap = newCap;
  }

  private getOrAddDfaState(seed: Int32Array, seedLen: number, ctx: number): number {
    if (seedLen === 0) return DFA_DEAD;
    const atStart = (ctx & 1) !== 0;
    const prevLt = (ctx & 2) !== 0;
    const prevW = (ctx & 4) !== 0;
    const visited = this.visitedGen;
    const stack = this.dfsStack;
    const kindArr = this.stateKind;
    const out1 = this.out1;
    const out2 = this.out2;

    const gen = this.nextGeneration();
    let top = 0;
    for (let i = 0; i < seedLen; i += 1) {
      const s = seed[i]!;
      if (visited[s] !== gen) { visited[s] = gen; stack[top++] = s; }
    }

    const consumes = this.dfaScratchConsumes!;
    const ends = this.dfaScratchEnds!;
    const all = this.dfaScratchAll!;
    let cCount = 0, eCount = 0, aCount = 0;

    while (top > 0) {
      const s = stack[--top]!;
      const k = kindArr[s]!;
      if (k === STATE_ACCEPT) return DFA_MATCH;
      if (k === STATE_EPSILON) {
        const closure = this.getPureEpsClosure(s);
        if (closure[0] === 1) return DFA_MATCH;
        for (let i = 1; i < closure.length; i += 1) {
          const t = closure[i]!;
          if (visited[t] !== gen) {
            visited[t] = gen;
            if (kindArr[t] === STATE_CONSUME) {
              consumes[cCount++] = t;
              all[aCount++] = t;
            } else {
              stack[top++] = t;
            }
          }
        }
      } else if (k === STATE_ASSERT_START || k === STATE_ASSERT_START_ML) {
        const o1 = out1[s]!;
        if ((k === STATE_ASSERT_START ? atStart : atStart || prevLt) && o1 >= 0 && visited[o1] !== gen) {
          visited[o1] = gen;
          stack[top++] = o1;
        }
      } else if (k === STATE_CONSUME) {
        consumes[cCount++] = s;
        all[aCount++] = s;
      } else {
        ends[eCount++] = s;
        all[aCount++] = s;
      }
    }
    if (aCount === 0 && !(this.allowAdvance && this.usesMlStart)) return DFA_DEAD;

    const view = all.subarray(0, aCount);
    if (aCount === 2) {
      if (all[0]! > all[1]!) { const t = all[0]!; all[0] = all[1]!; all[1] = t; }
    } else if (aCount > 2 && aCount <= 32) {
      for (let i = 1; i < aCount; i += 1) {
        const x = all[i]!;
        let j = i - 1;
        while (j >= 0 && all[j]! > x) { all[j + 1] = all[j]!; j -= 1; }
        all[j + 1] = x;
      }
    } else if (aCount > 32) {
      view.sort();
    }
    const keyCtx = eCount === 0 ? 0 : ctx;
    let h1 = (0x811c9dc5 ^ keyCtx) | 0;
    let h2 = (0x9e3779b9 + keyCtx) | 0;
    for (let i = 0; i < aCount; i += 1) {
      const v = view[i]! | 0;
      h1 = Math.imul(h1 ^ v, 0x01000193);
      h2 = Math.imul((h2 + v + 0x85ebca6b) | 0, 0xc2b2ae35);
    }
    const bucket = (h1 ^ (h1 >>> 16)) & (DFA_HASH_BUCKETS - 1);
    const heads = this.dfaHashHeads!;
    const hNext = this.dfaHashNext!;
    const h2Arr = this.dfaStateHash2!;
    const ctxArr = this.dfaStateCtx!;
    let probe = heads[bucket]!;
    while (probe !== -1) {
      if (h2Arr[probe] === h2 && ctxArr[probe] === keyCtx) {
        const existingKey = this.dfaStateKeys[probe]!;
        if (existingKey.length === aCount) {
          let eq = true;
          for (let i = 0; i < aCount; i += 1) {
            if (existingKey[i] !== view[i]) { eq = false; break; }
          }
          if (eq) return probe;
        }
      }
      probe = hNext[probe]!;
    }

    if (this.dfaCount >= this.maxDfaStates) {
      this.dfaOverflowed = true;
      return DFA_FALLBACK;
    }
    if (this.dfaCount >= this.dfaCap) this.growDfa();

    let acceptAtEof = 0;
    if (eCount > 0) {
      const gen2 = this.nextGeneration();
      let top2 = 0;
      for (let i = 0; i < eCount; i += 1) {
        const es = ends[i]!;
        if (visited[es] !== gen2) { visited[es] = gen2; stack[top2++] = es; }
      }
      while (top2 > 0) {
        const s2 = stack[--top2]!;
        const k2 = kindArr[s2]!;
        if (k2 === STATE_ACCEPT) { acceptAtEof = 1; break; }
        if (k2 === STATE_EPSILON) {
          const o2 = out2[s2]!, o1 = out1[s2]!;
          if (o2 >= 0 && visited[o2] !== gen2) { visited[o2] = gen2; stack[top2++] = o2; }
          if (o1 >= 0 && visited[o1] !== gen2) { visited[o1] = gen2; stack[top2++] = o1; }
        } else if (k2 !== STATE_CONSUME && assertPasses(k2, false, prevLt, prevW, true, false, false)) {
          const o1 = out1[s2]!;
          if (o1 >= 0 && visited[o1] !== gen2) { visited[o1] = gen2; stack[top2++] = o1; }
        }
      }
    }

    const id = this.dfaCount++;
    const keyCopy = view.slice();
    this.dfaAcceptAtEof![id] = acceptAtEof;
    this.dfaStateCtx![id] = keyCtx;
    this.dfaStateKeys[id] = keyCopy;
    this.dfaConsumeStates[id] = aCount === 0 || eCount === 0 ? keyCopy : consumes.slice(0, cCount);
    this.dfaDeferredStates[id] = eCount === 0 ? null : ends.slice(0, eCount);
    h2Arr[id] = h2;
    hNext[id] = heads[bucket]!;
    heads[bucket] = id;
    return id;
  }

  private setDfaTrans(dfaState: number, cls: number, val: number): number {
    if (this.useSparseTrans) this.dfaSparseTrans!.set(dfaState, cls, val);
    else this.dfaTrans![dfaState * this.partition.numRuntimeClasses + cls] = val;
    return val;
  }

  private computeDfaTransition(dfaState: number, cls: number): number {
    const consumes = this.dfaConsumeStates[dfaState]!;
    const deferred = this.dfaDeferredStates[dfaState]!;
    const predBits = this.partition.predClassBits;
    const predOffset = this.predOffset;
    const out1 = this.out1;
    const out2 = this.out2;
    const seedArr = this.curList;
    const clsWord = cls >>> 5;
    const clsMask = (1 << (cls & 31)) >>> 0;
    const currLt = this.partition.clsIsLineTerm[cls] === 1;
    const currW = this.partition.clsIsWord[cls] === 1;
    let seedLen = 0;

    let dLen = 0;
    const dTargets = this.nextList;
    if (deferred !== null) {
      const curCtx = this.dfaStateCtx![dfaState]!;
      const atStart = (curCtx & 1) !== 0, prevLt = (curCtx & 2) !== 0, prevW = (curCtx & 4) !== 0;
      const kindArr = this.stateKind, visited = this.visitedGen, stack = this.dfsStack;
      const gen1 = this.nextGeneration();
      let top = 0;
      for (let i = 0; i < deferred.length; i += 1) {
        const ds = deferred[i]!;
        if (visited[ds] !== gen1) { visited[ds] = gen1; stack[top++] = ds; }
      }
      while (top > 0) {
        const s = stack[--top]!;
        const k = kindArr[s]!;
        if (k === STATE_ACCEPT) return this.setDfaTrans(dfaState, cls, DFA_MATCH);
        if (k === STATE_EPSILON) {
          const o2 = out2[s]!, o1 = out1[s]!;
          if (o2 >= 0 && visited[o2] !== gen1) { visited[o2] = gen1; stack[top++] = o2; }
          if (o1 >= 0 && visited[o1] !== gen1) { visited[o1] = gen1; stack[top++] = o1; }
        } else if (k === STATE_CONSUME) {
          if ((predBits[predOffset[s]! + clsWord]! & clsMask) !== 0) {
            const target = out1[s]!;
            if (target >= 0) dTargets[dLen++] = target;
          }
        } else if (assertPasses(k, atStart, prevLt, prevW, false, currLt, currW)) {
          const o1 = out1[s]!;
          if (o1 >= 0 && visited[o1] !== gen1) { visited[o1] = gen1; stack[top++] = o1; }
        }
      }
    }
    const gen2 = dLen > 0 ? this.nextGeneration() : 0;
    const visited = this.visitedGen;
    for (let i = 0; i < consumes.length; i += 1) {
      const s = consumes[i]!;
      if ((predBits[predOffset[s]! + clsWord]! & clsMask) !== 0) {
        const t = out1[s]!;
        if (t >= 0 && (dLen === 0 || visited[t] !== gen2)) {
          if (dLen > 0) visited[t] = gen2;
          seedArr[seedLen++] = t;
        }
      }
    }
    for (let i = 0; i < dLen; i += 1) {
      const t = dTargets[i]!;
      if (visited[t] !== gen2) { visited[t] = gen2; seedArr[seedLen++] = t; }
    }
    if (this.allowAdvance && (dLen === 0 || visited[this.startState] !== gen2)) {
      if (dLen > 0) visited[this.startState] = gen2;
      seedArr[seedLen++] = this.startState;
    }

    const nextCtx = (this.usesMlStart && currLt ? 2 : 0) | (this.usesWord && currW ? 4 : 0);
    const nextState = this.getOrAddDfaState(seedArr, seedLen, nextCtx);
    if (nextState === DFA_FALLBACK) return DFA_FALLBACK;
    return this.setDfaTrans(dfaState, cls, nextState);
  }

  private computeScanPos(startPos: number, len: number): number {
    return this.allowAdvance && this.maxEndAnchoredLen !== null
      ? Math.max(startPos, len - this.maxEndAnchoredLen)
      : startPos;
  }

  /**
   * Finds an upper bound `endBound` (`earliestMatchEnd <= endBound <= earliestMatchEnd + 1`)
   * for the earliest match ending in `input` at or after `startPos`, returning `-1` on no match
   * or `-2` when Lazy-DFA is disabled or overflowed.
   */
  findFirstMatchEndBound(input: string, startPos: number): number {
    const len = input.length;
    if (startPos > len) return -1;
    const scanPos = this.computeScanPos(startPos, len);
    if (!this.canUseDfa || this.dfaOverflowed) return -2;
    if (scanPos === len) return this.runNfaMatch(input, scanPos, this.allowAdvance, null) > 0 ? len : -1;
    this.ensureDfaInit();
    const initCtx =
      ((this.usesStart || this.usesMlStart) && scanPos === 0 ? 1 : 0) |
      (this.usesMlStart && scanPos > 0 && isLineTerminatorCode(input.charCodeAt(scanPos - 1)) ? 2 : 0) |
      (this.usesWord && scanPos > 0 && isWordCode(input.charCodeAt(scanPos - 1)) ? 4 : 0);
    let state = this.dfaInitStates[initCtx]!;
    if (state === DFA_UNCOMPUTED) {
      this.curList[0] = this.startState;
      state = this.getOrAddDfaState(this.curList, 1, initCtx);
      if (state !== DFA_FALLBACK) this.dfaInitStates[initCtx] = state;
    }
    if (state < 0) return state === DFA_MATCH ? scanPos : state === DFA_DEAD ? -1 : -2;
    const asciiClass = this.partition.asciiClass;
    const sparse = this.dfaSparseTrans;
    if (sparse !== null) {
      for (let pos = scanPos; pos < len; pos += 1) {
        const code = input.charCodeAt(pos);
        const cls = code < 128 ? asciiClass[code]! : lookupRuntimeClass(this.partition, code);
        let next = sparse.get(state, cls);
        if (next === DFA_UNCOMPUTED) next = this.computeDfaTransition(state, cls);
        if (next < 0) return next === DFA_MATCH ? pos + 1 : next === DFA_DEAD ? -1 : -2;
        state = next;
      }
    } else {
      const k = this.partition.numRuntimeClasses;
      let trans = this.dfaTrans!;
      for (let pos = scanPos; pos < len; pos += 1) {
        const code = input.charCodeAt(pos);
        const cls = code < 128 ? asciiClass[code]! : lookupRuntimeClass(this.partition, code);
        let next = trans[state * k + cls]!;
        if (next === DFA_UNCOMPUTED) {
          next = this.computeDfaTransition(state, cls);
          trans = this.dfaTrans!;
        }
        if (next < 0) return next === DFA_MATCH ? pos + 1 : next === DFA_DEAD ? -1 : -2;
        state = next;
      }
    }
    return this.dfaAcceptAtEof![state] === 1 ? len : -1;
  }

  /** Returns `true` if `input` matches at or after `startPos` (`O(N)` Lazy-DFA with NFA fallback). */
  hasMatch(input: string, startPos: number): boolean {
    const bound = this.findFirstMatchEndBound(input, startPos);
    if (bound !== -2) return bound >= 0;
    return this.runNfaMatch(input, this.computeScanPos(startPos, input.length), this.allowAdvance, null) > 0;
  }

  /**
   * Probes anchored NFA matches in `[fromPos, min(len, maxStart)]` under `stepBudget`, returning
   * the leftmost matching start `>= fromPos`, `-1` if none exists, or `-(nextS + 2)` on budget exhaustion.
   */
  findFirstAnchoredStart(input: string, fromPos: number, maxStart: number, stepBudget = 16_384): number {
    const endPos = Math.min(input.length, maxStart);
    const budget = { left: stepBudget };
    for (let s = fromPos; s <= endPos; s += 1) {
      const res = this.runNfaMatch(input, s, false, budget);
      if (res > 0) return s;
      if (res < 0) return -(s + 2);
    }
    return -1;
  }

  private runNfaMatch(input: string, startPos: number, allowAdvance: boolean, budget: { left: number } | null): number {
    const len = input.length;
    if (startPos > len) return 0;
    const stack = this.dfsStack, visited = this.visitedGen, startState = this.startState;
    let gen = this.nextGeneration();
    visited[startState] = gen;
    stack[0] = startState;
    let curA = this.curList, nxtA = this.nextList;
    let curCount = this.expandFrontier(input, len, startPos, gen, 1, curA);
    if (curCount < 0) return 1;
    if (curCount === 0 && !allowAdvance) return 0;

    const predBits = this.partition.predClassBits, predOffset = this.predOffset;
    const asciiClass = this.partition.asciiClass, out1 = this.out1;
    for (let pos = startPos; pos < len; pos += 1) {
      if (budget !== null) {
        budget.left -= curCount + 1;
        if (budget.left <= 0) return -1;
      }
      const code = input.charCodeAt(pos);
      const cls = code < 128 ? asciiClass[code]! : lookupRuntimeClass(this.partition, code);
      const clsWord = cls >>> 5, clsMask = (1 << (cls & 31)) >>> 0;
      gen = this.nextGeneration();
      let top = 0;
      for (let i = 0; i < curCount; i += 1) {
        const s = curA[i]!;
        if ((predBits[predOffset[s]! + clsWord]! & clsMask) !== 0) {
          const target = out1[s]!;
          if (target >= 0 && visited[target] !== gen) { visited[target] = gen; stack[top++] = target; }
        }
      }
      if (allowAdvance && visited[startState] !== gen) { visited[startState] = gen; stack[top++] = startState; }
      if (top === 0) return 0;
      curCount = this.expandFrontier(input, len, pos + 1, gen, top, nxtA);
      if (curCount < 0) return 1;
      const swap = curA; curA = nxtA; nxtA = swap;
      if (curCount === 0 && !allowAdvance) return 0;
    }
    return 0;
  }
}
