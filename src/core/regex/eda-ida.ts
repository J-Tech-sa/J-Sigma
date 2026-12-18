// SPDX-License-Identifier: Apache-2.0
/**
 * Product-automaton Exponential / Infinite Degree of Ambiguity (`EDA-0`/`EDA-1`/`EDA-2`/`IDA`)
 * analyzer over Thompson NFAs using Weideman-van der Merwe symbol-transition graphs.
 */

import { SIGMA_ERROR_CODES, SigmaError } from '../errors.js';
import { buildNfa, isAssertKind } from './nfa-compiler.js';
import { tarjanSccIterative } from './tarjan-scc.js';
import {
  ANALYSIS_TIGHT_THRESHOLD,
  type AstNode,
  astHasUnbounded,
  MAX_ANALYSIS_NFA_STATES,
  MAX_IDA_NODES,
  type MintermPartition,
  type NfaBuildResult,
  STATE_CONSUME,
  STATE_EPSILON,
} from './types.js';

interface SymEdge {
  readonly target: number;
  readonly maskLo: number;
  readonly maskHi: number;
  readonly mult: number;
}

function computeLiveMask(nfa: NfaBuildResult): Uint8Array {
  const N = nfa.numStates;
  const nfaOut1 = nfa.out1;
  const nfaOut2 = nfa.out2;
  const revCount = new Int32Array(N);
  for (let u = 0; u < N; u += 1) {
    const o1 = nfaOut1[u]!;
    const o2 = nfaOut2[u]!;
    if (o1 >= 0) revCount[o1] = revCount[o1]! + 1;
    if (o2 >= 0) revCount[o2] = revCount[o2]! + 1;
  }
  const revHead = new Int32Array(N + 1);
  for (let u = 0; u < N; u += 1) revHead[u + 1] = revHead[u]! + revCount[u]!;
  const revEdges = new Int32Array(revHead[N]!);
  const revCursor = revHead.slice();
  for (let u = 0; u < N; u += 1) {
    const o1 = nfaOut1[u]!;
    const o2 = nfaOut2[u]!;
    if (o1 >= 0) {
      revEdges[revCursor[o1]!] = u;
      revCursor[o1] = revCursor[o1]! + 1;
    }
    if (o2 >= 0) {
      revEdges[revCursor[o2]!] = u;
      revCursor[o2] = revCursor[o2]! + 1;
    }
  }

  const fromStart = new Uint8Array(N);
  const toAccept = new Uint8Array(N);
  const q = new Int32Array(N);
  let qTail = 0;
  q[qTail++] = nfa.startState;
  fromStart[nfa.startState] = 1;
  for (let head = 0; head < qTail; head += 1) {
    const u = q[head]!;
    const o1 = nfaOut1[u]!;
    const o2 = nfaOut2[u]!;
    if (o1 >= 0 && !fromStart[o1]) {
      fromStart[o1] = 1;
      q[qTail++] = o1;
    }
    if (o2 >= 0 && !fromStart[o2]) {
      fromStart[o2] = 1;
      q[qTail++] = o2;
    }
  }
  qTail = 0;
  q[qTail++] = nfa.acceptState;
  toAccept[nfa.acceptState] = 1;
  for (let head = 0; head < qTail; head += 1) {
    const u = q[head]!;
    const end = revHead[u + 1]!;
    for (let e = revHead[u]!; e < end; e += 1) {
      const v = revEdges[e]!;
      if (!toAccept[v]) {
        toAccept[v] = 1;
        q[qTail++] = v;
      }
    }
  }

  const live = new Uint8Array(N);
  for (let u = 0; u < N; u += 1) {
    if (fromStart[u] && toAccept[u]) live[u] = 1;
  }
  return live;
}

/**
 * Analyzes `astNode` for exponential (`EDA-0`/`EDA-1`/`EDA-2`) and polynomial (`IDA >= 1`)
 * NFA ambiguity, throwing `ERR_SIGMA_REGEX_REDOS_REJECTED` on exponential patterns.
 */
export function analyzeEdaAndIda(
  astNode: AstNode,
  partition: MintermPartition,
  isStartAnchored: boolean,
): { readonly ida: number } {
  if (!astHasUnbounded(astNode)) return { ida: 0 };
  const nfa = buildNfa(
    astNode,
    partition,
    'analysis',
    MAX_ANALYSIS_NFA_STATES,
    ANALYSIS_TIGHT_THRESHOLD,
  );
  if (nfa.overflowed) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
      'Regex NFA analysis state budget exceeded',
    );
  }

  const N = nfa.numStates;
  const live = computeLiveMask(nfa);
  if (!live[nfa.startState] || !live[nfa.acceptState]) return { ida: 0 };

  const epsAdj: (number[] | undefined)[] = new Array(N);
  const emptyList: readonly number[] = [];
  for (let u = 0; u < N; u += 1) {
    if (!live[u]) continue;
    const k = nfa.stateKind[u]!;
    if (k !== STATE_EPSILON && !isAssertKind(k)) continue;
    const o1 = nfa.out1[u]!;
    const o2 = nfa.out2[u]!;
    const list: number[] = [];
    if (o1 >= 0 && live[o1]) list.push(o1);
    if (o2 >= 0 && live[o2]) list.push(o2);
    if (list.length > 0) epsAdj[u] = list;
  }

  // EDA-0: check epsilon cycle among live states
  const epsScc = tarjanSccIterative(N, (u) => epsAdj[u] ?? emptyList);
  for (let u = 0; u < N; u += 1) {
    if (!live[u]) continue;
    if (epsScc.sccSizes[epsScc.sccId[u]!]! >= 2) {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
        'Epsilon cycle (EDA-0) detected in regex NFA',
      );
    }
    const eList = epsAdj[u];
    if (eList !== undefined) {
      for (const v of eList) {
        if (v === u) {
          throw new SigmaError(
            SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
            'Self epsilon cycle (EDA-0) detected in regex NFA',
          );
        }
      }
    }
  }

  // Topological order on live epsilon DAG
  const epsTopo: number[] = [];
  const inDeg = new Int32Array(N);
  for (let u = 0; u < N; u += 1) {
    const eList = epsAdj[u];
    if (eList !== undefined) {
      for (const v of eList) inDeg[v] = inDeg[v]! + 1;
    }
  }
  const topoQ: number[] = [];
  for (let u = 0; u < N; u += 1) {
    if (live[u] && inDeg[u] === 0) topoQ.push(u);
  }
  for (let head = 0; head < topoQ.length; head += 1) {
    const u = topoQ[head]!;
    epsTopo.push(u);
    const eList = epsAdj[u];
    if (eList !== undefined) {
      for (const v of eList) {
        inDeg[v] = inDeg[v]! - 1;
        if (inDeg[v] === 0) topoQ.push(v);
      }
    }
  }

  const epsReach: (Map<number, number> | undefined)[] = new Array(N);
  const unconditionalAccept = new Uint8Array(N);
  for (let idx = epsTopo.length - 1; idx >= 0; idx -= 1) {
    const u = epsTopo[idx]!;
    const isPureU = nfa.stateKind[u] === STATE_EPSILON;
    if (u === nfa.acceptState) unconditionalAccept[u] = 1;
    const nbrs = epsAdj[u];
    if (nbrs === undefined) continue;
    const reach = new Map<number, number>([[u, 1]]);
    for (const v of nbrs) {
      const vReach = epsReach[v];
      if (vReach === undefined) {
        reach.set(v, Math.min(2, (reach.get(v) ?? 0) + 1));
      } else {
        for (const [t, mv] of vReach) reach.set(t, Math.min(2, (reach.get(t) ?? 0) + mv));
      }
      if (isPureU && unconditionalAccept[v]) unconditionalAccept[u] = 1;
    }
    epsReach[u] = reach;
  }

  // Eliminate leading epsilons into symbol-transition graph G_sym
  const symEdges: SymEdge[][] = Array.from({ length: N }, () => []);
  const symNeighbors: number[][] = Array.from({ length: N }, () => []);
  for (let u = 0; u < N; u += 1) {
    if (!live[u]) continue;
    const uReach = epsReach[u];
    if (uReach === undefined) {
      if (nfa.stateKind[u] === STATE_CONSUME) {
        const w = nfa.out1[u]!;
        if (w >= 0 && live[w]) {
          const pid = nfa.predId[u]!;
          const mLo = partition.analysisPredMaskLo[pid]!;
          const mHi = partition.analysisPredMaskHi[pid]!;
          if (mLo !== 0 || mHi !== 0) {
            symEdges[u]!.push({ target: w, maskLo: mLo, maskHi: mHi, mult: 1 });
            symNeighbors[u]!.push(w);
          }
        }
      }
      continue;
    }
    const edgeAccum = new Map<number, { lo: number; hi: number; mult: number }>();
    for (const [x, mUx] of uReach) {
      if (nfa.stateKind[x] !== STATE_CONSUME) continue;
      const w = nfa.out1[x]!;
      if (w < 0 || !live[w]) continue;
      const pid = nfa.predId[x]!;
      const mLo = partition.analysisPredMaskLo[pid]!;
      const mHi = partition.analysisPredMaskHi[pid]!;
      if (mLo === 0 && mHi === 0) continue;
      const existing = edgeAccum.get(w);
      if (!existing) {
        edgeAccum.set(w, { lo: mLo, hi: mHi, mult: mUx });
      } else {
        if ((existing.lo & mLo) !== 0 || (existing.hi & mHi) !== 0) {
          existing.mult = Math.min(2, existing.mult + mUx);
        }
        existing.lo = (existing.lo | mLo) >>> 0;
        existing.hi = (existing.hi | mHi) >>> 0;
      }
    }
    for (const [w, info] of edgeAccum) {
      symEdges[u]!.push({ target: w, maskLo: info.lo, maskHi: info.hi, mult: info.mult });
      symNeighbors[u]!.push(w);
    }
  }

  const gScc = tarjanSccIterative(N, (u) => (live[u] ? symNeighbors[u]! : []));
  const isNonTrivialGScc = new Uint8Array(gScc.numSccs);
  for (let u = 0; u < N; u += 1) {
    if (!live[u]) continue;
    const s = gScc.sccId[u]!;
    if (gScc.sccSizes[s]! >= 2) {
      isNonTrivialGScc[s] = 1;
    } else {
      for (const e of symEdges[u]!) {
        if (e.target === u) {
          isNonTrivialGScc[s] = 1;
          break;
        }
      }
    }
  }

  // EDA-1: parallel intra-SCC multiplicity >= 2
  for (let u = 0; u < N; u += 1) {
    if (!live[u]) continue;
    const su = gScc.sccId[u]!;
    if (!isNonTrivialGScc[su]) continue;
    for (const e of symEdges[u]!) {
      if (e.mult >= 2 && gScc.sccId[e.target] === su) {
        throw new SigmaError(
          SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
          'Parallel intra-SCC multiplicity (EDA-1) detected in regex NFA',
        );
      }
    }
  }

  let minIdaPairs = 0;
  for (let s = 0; s < gScc.numSccs; s += 1) {
    if (isNonTrivialGScc[s]) {
      const sz = gScc.sccSizes[s]!;
      if (sz >= 2) {
        minIdaPairs += sz * (sz - 1);
        if (minIdaPairs >= MAX_IDA_NODES) {
          throw new SigmaError(
            SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
            'Regex IDA pair graph budget exceeded',
          );
        }
      }
    }
  }

  const reachWords = Math.max(1, Math.ceil(N / 32));
  const sccMembers: number[][] = Array.from({ length: gScc.numSccs }, () => []);
  for (let u = 0; u < N; u += 1) {
    if (live[u]) sccMembers[gScc.sccId[u]!]!.push(u);
  }
  const sccReach = new Uint32Array(gScc.numSccs * reachWords);
  for (let s = 0; s < gScc.numSccs; s += 1) {
    const base = s * reachWords;
    const members = sccMembers[s]!;
    if (isNonTrivialGScc[s]) {
      for (const u of members) {
        sccReach[base + (u >>> 5)] = (sccReach[base + (u >>> 5)]! | (1 << (u & 31))) >>> 0;
      }
    }
    for (const u of members) {
      for (const v of symNeighbors[u]!) {
        sccReach[base + (v >>> 5)] = (sccReach[base + (v >>> 5)]! | (1 << (v & 31))) >>> 0;
        const sv = gScc.sccId[v]!;
        if (sv !== s) {
          const svBase = sv * reachWords;
          for (let w = 0; w < reachWords; w += 1) {
            sccReach[base + w] = (sccReach[base + w]! | sccReach[svBase + w]!) >>> 0;
          }
        }
      }
    }
  }
  const canReachPlus = (u: number, v: number): boolean =>
    (sccReach[gScc.sccId[u]! * reachWords + (v >>> 5)]! & (1 << (v & 31))) !== 0;

  // Product Automaton EDA-2
  const prodIndex = new Map<number, number>();
  const prodNodes: number[] = [];
  const enqueueSameSccPair = (p: number, r: number): void => {
    const key = p * N + r;
    if (!prodIndex.has(key)) {
      if (prodNodes.length >= MAX_IDA_NODES) {
        throw new SigmaError(
          SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
          'Regex product automaton state budget exceeded',
        );
      }
      prodIndex.set(key, prodNodes.length);
      prodNodes.push(key);
    }
  };

  for (let qState = 0; qState < N; qState += 1) {
    if (live[qState] && isNonTrivialGScc[gScc.sccId[qState]!]) {
      enqueueSameSccPair(qState, qState);
    }
  }

  const sameSccAdj: number[][] = [];
  for (let head = 0; head < prodNodes.length; head += 1) {
    const key = prodNodes[head]!;
    const p = Math.floor(key / N);
    const r = key % N;
    const scc = gScc.sccId[p]!;
    const nbrs: number[] = [];
    for (const ep of symEdges[p]!) {
      if (gScc.sccId[ep.target] !== scc) continue;
      for (const er of symEdges[r]!) {
        if (gScc.sccId[er.target] !== scc) continue;
        if ((ep.maskLo & er.maskLo) !== 0 || (ep.maskHi & er.maskHi) !== 0) {
          enqueueSameSccPair(ep.target, er.target);
          nbrs.push(prodIndex.get(ep.target * N + er.target)!);
        }
      }
    }
    sameSccAdj.push(nbrs);
  }

  if (prodNodes.length > 0) {
    const pScc = tarjanSccIterative(prodNodes.length, (idx) => sameSccAdj[idx]!);
    const hasDiag = new Uint8Array(pScc.numSccs);
    const hasOffDiag = new Uint8Array(pScc.numSccs);
    for (let idx = 0; idx < prodNodes.length; idx += 1) {
      const key = prodNodes[idx]!;
      const p = Math.floor(key / N);
      const r = key % N;
      const sid = pScc.sccId[idx]!;
      if (p === r) hasDiag[sid] = 1;
      else hasOffDiag[sid] = 1;
    }
    for (let sid = 0; sid < pScc.numSccs; sid += 1) {
      if (hasDiag[sid] && hasOffDiag[sid]) {
        throw new SigmaError(
          SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
          'Exponential ambiguity (EDA-2) detected in product automaton',
        );
      }
    }
  }

  // IDA Check 1: anchored 2+ loops
  const loopStates: number[] = [];
  for (let u = 0; u < N; u += 1) {
    if (live[u] && isNonTrivialGScc[gScc.sccId[u]!]) loopStates.push(u);
  }
  if (loopStates.length >= 2) {
    const idaNodes: number[] = [];
    for (const p of loopStates) {
      for (const qState of loopStates) {
        if (p !== qState && canReachPlus(p, qState)) {
          if (idaNodes.length >= MAX_IDA_NODES) {
            throw new SigmaError(
              SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
              'Regex IDA pair graph budget exceeded',
            );
          }
          idaNodes.push(p * N + qState);
        }
      }
    }
    if (idaNodes.length > 0) {
      const idaPairToIdx = new Map<number, number>();
      for (let i = 0; i < idaNodes.length; i += 1) idaPairToIdx.set(idaNodes[i]!, i);
      const idaAdj: number[][] = Array.from({ length: idaNodes.length }, () => []);
      for (let i = 0; i < idaNodes.length; i += 1) {
        const key = idaNodes[i]!;
        const p = Math.floor(key / N);
        const qState = key % N;
        for (const ep of symEdges[p]!) {
          if (!isNonTrivialGScc[gScc.sccId[ep.target]!]) continue;
          for (const eq of symEdges[qState]!) {
            if (!isNonTrivialGScc[gScc.sccId[eq.target]!]) continue;
            if ((ep.maskLo & eq.maskLo) !== 0 || (ep.maskHi & eq.maskHi) !== 0) {
              const targetIdx = idaPairToIdx.get(ep.target * N + eq.target);
              if (targetIdx !== undefined) {
                if (targetIdx === i) return { ida: 1 };
                idaAdj[i]!.push(targetIdx);
              }
            }
          }
        }
      }
      const idaScc = tarjanSccIterative(idaNodes.length, (idx) => idaAdj[idx]!);
      for (let sid = 0; sid < idaScc.numSccs; sid += 1) {
        if (idaScc.sccSizes[sid]! >= 2) return { ida: 1 };
      }
    }
  }

  // IDA Check 2: unanchored re-entrant single loop
  if (!isStartAnchored && loopStates.length > 0) {
    for (const qLoop of loopStates) {
      if (unconditionalAccept[qLoop]) continue;
      const targetGScc = gScc.sccId[qLoop]!;
      const seen = new Set<number>();
      const bfs: number[] = [];
      const initKey = qLoop * N + nfa.startState;
      seen.add(initKey);
      bfs.push(initKey);
      for (let head = 0; head < bfs.length; head += 1) {
        const key = bfs[head]!;
        const a = Math.floor(key / N);
        const b = key % N;
        if (head > 0 && b === qLoop && gScc.sccId[a] === targetGScc) return { ida: 1 };
        for (const ea of symEdges[a]!) {
          if (gScc.sccId[ea.target] !== targetGScc) continue;
          for (const eb of symEdges[b]!) {
            if ((ea.maskLo & eb.maskLo) !== 0 || (ea.maskHi & eb.maskHi) !== 0) {
              const nxtKey = ea.target * N + eb.target;
              if (!seen.has(nxtKey)) {
                if (seen.size >= MAX_IDA_NODES) {
                  throw new SigmaError(
                    SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
                    'Regex IDA re-entrant BFS budget exceeded',
                  );
                }
                seen.add(nxtKey);
                bfs.push(nxtKey);
              }
            }
          }
        }
      }
    }
  }

  return { ida: 0 };
}
