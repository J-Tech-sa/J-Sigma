// SPDX-License-Identifier: Apache-2.0
/**
 * Beam-guided Bounded-Ambiguity DAG path-multiplicity analyzer with bitmask partition
 * refinement (`MAX_DAG_TRANSITION_OPS = 12_000` per F-4b).
 */

import { SIGMA_ERROR_CODES, SigmaError } from '../errors.js';
import { buildNfa, isAssertKind } from './nfa-compiler.js';
import {
  AMBIGUITY_WEIGHT_CAP,
  type AstNode,
  astHasAltOrRepeat,
  BEAM_MAX_DEPTH,
  BEAM_WIDTH,
  MAX_BOUNDED_DAG_STATES,
  MAX_BOUNDED_WEIGHT_LIMIT,
  MAX_DAG_TRANSITION_OPS,
  type MintermPartition,
  STATE_CONSUME,
  STATE_EPSILON,
} from './types.js';

interface DagSymTransition {
  readonly target: number;
  readonly maskLo: number;
  readonly maskHi: number;
  readonly mult: number;
}

/**
 * Verifies that finite bounded quantifier expansions in `astNode` do not induce exponential
 * backtracking path multiplicity over any reachable symbol sequence.
 */
export function analyzeBoundedAmbiguityDag(astNode: AstNode, partition: MintermPartition): void {
  if (!astHasAltOrRepeat(astNode)) return;
  const nfa = buildNfa(astNode, partition, 'bounded_dag', MAX_BOUNDED_DAG_STATES);
  if (nfa.overflowed) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
      'Bounded-ambiguity regex DAG state limit exceeded',
    );
  }

  const N = nfa.numStates;
  const epsAdj: number[][] = Array.from({ length: N }, () => []);
  const symOut: { target: number; maskLo: number; maskHi: number }[] = new Array(N);
  const hasSymOut = new Uint8Array(N);

  for (let u = 0; u < N; u += 1) {
    const k = nfa.stateKind[u]!;
    const o1 = nfa.out1[u]!;
    const o2 = nfa.out2[u]!;
    if (k === STATE_CONSUME && o1 >= 0) {
      const pid = nfa.predId[u]!;
      const maskLo = partition.analysisPredMaskLo[pid]!;
      const maskHi = partition.analysisPredMaskHi[pid]!;
      if (maskLo !== 0 || maskHi !== 0) {
        hasSymOut[u] = 1;
        symOut[u] = { target: o1, maskLo, maskHi };
      }
    } else if (k === STATE_EPSILON || isAssertKind(k)) {
      if (o1 >= 0) epsAdj[u]!.push(o1);
      if (o2 >= 0) epsAdj[u]!.push(o2);
    }
  }

  // Topological order over acyclic epsilon + symbol DAG
  const inDeg = new Int32Array(N);
  for (let u = 0; u < N; u += 1) {
    for (const v of epsAdj[u]!) inDeg[v] = inDeg[v]! + 1;
    if (hasSymOut[u]) inDeg[symOut[u]!.target] = inDeg[symOut[u]!.target]! + 1;
  }
  const fullTopo: number[] = [];
  const q: number[] = [];
  for (let u = 0; u < N; u += 1) {
    if (inDeg[u] === 0) q.push(u);
  }
  for (let head = 0; head < q.length; head += 1) {
    const u = q[head]!;
    fullTopo.push(u);
    for (const v of epsAdj[u]!) {
      inDeg[v] = inDeg[v]! - 1;
      if (inDeg[v] === 0) q.push(v);
    }
    if (hasSymOut[u]) {
      const t = symOut[u]!.target;
      inDeg[t] = inDeg[t]! - 1;
      if (inDeg[t] === 0) q.push(t);
    }
  }

  const epsTargets: Map<number, number>[] = Array.from({ length: N }, () => new Map());
  for (let i = fullTopo.length - 1; i >= 0; i -= 1) {
    const u = fullTopo[i]!;
    const m = epsTargets[u]!;
    if (hasSymOut[u] || u === nfa.acceptState) m.set(u, 1);
    for (const v of epsAdj[u]!) {
      for (const [t, mult] of epsTargets[v]!) {
        m.set(t, Math.min(AMBIGUITY_WEIGHT_CAP, (m.get(t) ?? 0) + mult));
      }
    }
  }

  const dagTrans: DagSymTransition[][] = Array.from({ length: N }, () => []);
  for (let u = 0; u < N; u += 1) {
    if (!hasSymOut[u]) continue;
    const edge = symOut[u]!;
    for (const [v, mult] of epsTargets[edge.target]!) {
      dagTrans[u]!.push({ target: v, maskLo: edge.maskLo, maskHi: edge.maskHi, mult });
    }
  }

  // Per-target-symbol upper-bound potential: disjoint next-character classes never add together
  const dagPotential = new Int32Array(N);
  const classPotLo = new Int32Array(32);
  const classPotHi = new Int32Array(32);
  const computeNextCharPotential = (
    entries: Iterable<readonly [number, number]>,
    weightForTarget: (target: number, mult: number) => number,
    cap: number,
  ): number => {
    let usedLo = 0;
    let usedHi = 0;
    let acceptPot = 0;
    for (const [target, mult] of entries) {
      const contrib = Math.min(cap, weightForTarget(target, mult));
      if (target === nfa.acceptState) {
        if (contrib > acceptPot) acceptPot = contrib;
        continue;
      }
      if (!hasSymOut[target]) continue;
      const edge = symOut[target]!;
      let ml = edge.maskLo >>> 0;
      while (ml !== 0) {
        const bit = (ml & -ml) >>> 0;
        ml = (ml ^ bit) >>> 0;
        const c = Math.clz32(bit) ^ 31;
        classPotLo[c] = (usedLo & bit) === 0 ? contrib : Math.min(cap, classPotLo[c]! + contrib);
        usedLo = (usedLo | bit) >>> 0;
      }
      let mh = edge.maskHi >>> 0;
      while (mh !== 0) {
        const bit = (mh & -mh) >>> 0;
        mh = (mh ^ bit) >>> 0;
        const c = Math.clz32(bit) ^ 31;
        classPotHi[c] = (usedHi & bit) === 0 ? contrib : Math.min(cap, classPotHi[c]! + contrib);
        usedHi = (usedHi | bit) >>> 0;
      }
    }
    let pot = acceptPot;
    while (usedLo !== 0) {
      const bit = (usedLo & -usedLo) >>> 0;
      usedLo = (usedLo ^ bit) >>> 0;
      const val = classPotLo[Math.clz32(bit) ^ 31]!;
      if (val > pot) pot = val;
    }
    while (usedHi !== 0) {
      const bit = (usedHi & -usedHi) >>> 0;
      usedHi = (usedHi ^ bit) >>> 0;
      const val = classPotHi[Math.clz32(bit) ^ 31]!;
      if (val > pot) pot = val;
    }
    return pot;
  };

  for (let i = fullTopo.length - 1; i >= 0; i -= 1) {
    const u = fullTopo[i]!;
    if (u === nfa.acceptState) {
      dagPotential[u] = 1;
      continue;
    }
    const pot = hasSymOut[u]
      ? computeNextCharPotential(
          epsTargets[symOut[u]!.target]!,
          (target, mult) => mult * Math.max(1, dagPotential[target]!),
          AMBIGUITY_WEIGHT_CAP,
        )
      : epsTargets[u]!.has(nfa.acceptState)
        ? 1
        : 0;
    dagPotential[u] = Math.max(1, pot);
  }

  interface Frontier {
    readonly weights: Map<number, number>;
    readonly maxWeight: number;
    readonly potentialScore: number;
  }

  const makeFrontier = (weights: Map<number, number>): Frontier => {
    let maxWeight = 0;
    for (const [, w] of weights) {
      if (w > maxWeight) maxWeight = w;
    }
    const potentialScore = computeNextCharPotential(
      weights,
      (s, w) => (s === nfa.acceptState ? w : w * dagPotential[s]!),
      AMBIGUITY_WEIGHT_CAP * 64,
    );
    return { weights, maxWeight, potentialScore };
  };

  const initFrontier = makeFrontier(new Map<number, number>(epsTargets[nfa.startState]!));
  if (initFrontier.maxWeight > MAX_BOUNDED_WEIGHT_LIMIT) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
      'Bounded regex DAG ambiguity exceeds safe limit',
    );
  }
  if (initFrontier.potentialScore <= MAX_BOUNDED_WEIGHT_LIMIT) return;

  let beam: Frontier[] = [initFrontier];
  const seenSignatures = new Set<string>();
  let dagTransitionOps = 0;
  const loBitToRepIdx = new Int32Array(32);
  const hiBitToRepIdx = new Int32Array(32);
  const ftTarget: number[] = [];
  const ftMaskLo: number[] = [];
  const ftMaskHi: number[] = [];
  const ftAdded: number[] = [];
  const umLo: number[] = [];
  const umHi: number[] = [];
  const grpLo = new Uint32Array(64);
  const grpHi = new Uint32Array(64);
  const repStates: number[][] = Array.from({ length: 64 }, () => []);
  let repStamp = new Int32Array(0);
  let repWeight = new Int32Array(0);
  let frontierStamp = 0;

  for (let step = 0; step < BEAM_MAX_DEPTH; step += 1) {
    const candidates: Frontier[] = [];
    seenSignatures.clear();

    for (const f of beam) {
      if (f.potentialScore <= MAX_BOUNDED_WEIGHT_LIMIT) continue;

      let activeMaskLo = 0;
      let activeMaskHi = 0;
      ftTarget.length = 0;
      ftMaskLo.length = 0;
      ftMaskHi.length = 0;
      ftAdded.length = 0;
      umLo.length = 0;
      umHi.length = 0;

      for (const [u, wu] of f.weights) {
        for (const tr of dagTrans[u]!) {
          dagTransitionOps += 1;
          if (dagTransitionOps > MAX_DAG_TRANSITION_OPS) {
            throw new SigmaError(
              SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
              'Bounded regex DAG transition analysis budget exceeded',
            );
          }
          activeMaskLo = (activeMaskLo | tr.maskLo) >>> 0;
          activeMaskHi = (activeMaskHi | tr.maskHi) >>> 0;
          ftTarget.push(tr.target);
          ftMaskLo.push(tr.maskLo);
          ftMaskHi.push(tr.maskHi);
          ftAdded.push(Math.min(AMBIGUITY_WEIGHT_CAP, wu * tr.mult));
          let dup = false;
          for (let i = 0; i < umLo.length; i += 1) {
            if (umLo[i] === tr.maskLo && umHi[i] === tr.maskHi) {
              dup = true;
              break;
            }
          }
          if (!dup) {
            umLo.push(tr.maskLo);
            umHi.push(tr.maskHi);
          }
        }
      }
      if (activeMaskLo === 0 && activeMaskHi === 0) continue;

      grpLo[0] = activeMaskLo;
      grpHi[0] = activeMaskHi;
      let grpCount = 1;
      for (let mIdx = 0; mIdx < umLo.length; mIdx += 1) {
        const curUmLo = umLo[mIdx]!;
        const curUmHi = umHi[mIdx]!;
        if ((curUmLo & activeMaskLo) === activeMaskLo && (curUmHi & activeMaskHi) === activeMaskHi) {
          continue;
        }
        const curGrpCount = grpCount;
        for (let gIdx = 0; gIdx < curGrpCount; gIdx += 1) {
          dagTransitionOps += 1;
          if (dagTransitionOps > MAX_DAG_TRANSITION_OPS) {
            throw new SigmaError(
              SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
              'Bounded regex DAG transition analysis budget exceeded',
            );
          }
          const gLo = grpLo[gIdx]!;
          const gHi = grpHi[gIdx]!;
          const hitLo = (gLo & curUmLo) >>> 0;
          const hitHi = (gHi & curUmHi) >>> 0;
          if (hitLo === 0 && hitHi === 0) continue;
          const missLo = (gLo & ~curUmLo) >>> 0;
          const missHi = (gHi & ~curUmHi) >>> 0;
          if (missLo === 0 && missHi === 0) continue;
          grpLo[gIdx] = missLo;
          grpHi[gIdx] = missHi;
          grpLo[grpCount] = hitLo;
          grpHi[grpCount] = hitHi;
          grpCount += 1;
        }
      }

      let repLoBits = 0;
      let repHiBits = 0;
      let repCount = 0;
      loBitToRepIdx.fill(-1);
      hiBitToRepIdx.fill(-1);
      for (let gIdx = 0; gIdx < grpCount; gIdx += 1) {
        const gLo = grpLo[gIdx]!;
        const gHi = grpHi[gIdx]!;
        if (gLo !== 0) {
          const bit = (gLo & -gLo) >>> 0;
          loBitToRepIdx[Math.clz32(bit) ^ 31] = repCount;
          repLoBits = (repLoBits | bit) >>> 0;
          repCount += 1;
        } else if (gHi !== 0) {
          const bit = (gHi & -gHi) >>> 0;
          hiBitToRepIdx[Math.clz32(bit) ^ 31] = repCount;
          repHiBits = (repHiBits | bit) >>> 0;
          repCount += 1;
        }
      }
      if (repCount === 0) continue;

      const neededSlots = repCount * N;
      if (repStamp.length < neededSlots) {
        repStamp = new Int32Array(neededSlots);
        repWeight = new Int32Array(neededSlots);
      }
      frontierStamp += 1;
      for (let r = 0; r < repCount; r += 1) repStates[r]!.length = 0;
      const hasActiveNonAcceptByRep = new Uint8Array(repCount);

      const applyMatchedRep = (repIdx: number, target: number, added: number): void => {
        dagTransitionOps += 1;
        if (dagTransitionOps > MAX_DAG_TRANSITION_OPS) {
          throw new SigmaError(
            SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
            'Bounded regex DAG transition analysis budget exceeded',
          );
        }
        const slot = repIdx * N + target;
        const isFresh = repStamp[slot] !== frontierStamp;
        const sum = Math.min(AMBIGUITY_WEIGHT_CAP, (isFresh ? 0 : repWeight[slot]!) + added);
        if (sum > MAX_BOUNDED_WEIGHT_LIMIT) {
          throw new SigmaError(
            SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
            'Bounded regex DAG path multiplicity exceeds safe threshold',
          );
        }
        if (isFresh) {
          repStamp[slot] = frontierStamp;
          repStates[repIdx]!.push(target);
        }
        repWeight[slot] = sum;
        if (target !== nfa.acceptState) hasActiveNonAcceptByRep[repIdx] = 1;
      };

      const ftLen = ftTarget.length;
      for (let ti = 0; ti < ftLen; ti += 1) {
        const target = ftTarget[ti]!;
        const added = ftAdded[ti]!;
        let mLo = (ftMaskLo[ti]! & repLoBits) >>> 0;
        while (mLo !== 0) {
          const bit = (mLo & -mLo) >>> 0;
          mLo = (mLo ^ bit) >>> 0;
          applyMatchedRep(loBitToRepIdx[Math.clz32(bit) ^ 31]!, target, added);
        }
        let mHi = (ftMaskHi[ti]! & repHiBits) >>> 0;
        while (mHi !== 0) {
          const bit = (mHi & -mHi) >>> 0;
          mHi = (mHi ^ bit) >>> 0;
          applyMatchedRep(hiBitToRepIdx[Math.clz32(bit) ^ 31]!, target, added);
        }
      }

      const transitionGroupSeen = new Set<string>();
      for (let r = 0; r < repCount; r += 1) {
        if (!hasActiveNonAcceptByRep[r]) continue;
        const states = repStates[r]!;
        if (states.length === 0) continue;
        if (states.length > 1) states.sort((a, b) => a - b);
        const rowBase = r * N;
        let sig: string;
        if (states.length === 1) {
          const s0 = states[0]!;
          sig = `${s0}:${repWeight[rowBase + s0]!}`;
        } else {
          const sigParts: string[] = new Array(states.length);
          for (let i = 0; i < states.length; i += 1) {
            const s = states[i]!;
            sigParts[i] = `${s}:${repWeight[rowBase + s]!}`;
          }
          sig = sigParts.join('|');
        }
        if (transitionGroupSeen.has(sig) || seenSignatures.has(sig)) continue;
        transitionGroupSeen.add(sig);
        seenSignatures.add(sig);
        const nextWeights = new Map<number, number>();
        for (let i = 0; i < states.length; i += 1) {
          const s = states[i]!;
          nextWeights.set(s, repWeight[rowBase + s]!);
        }
        candidates.push(makeFrontier(nextWeights));
      }
    }

    if (candidates.length === 0) break;
    candidates.sort((a, b) => {
      if (b.maxWeight !== a.maxWeight) return b.maxWeight - a.maxWeight;
      if (b.potentialScore !== a.potentialScore) return b.potentialScore - a.potentialScore;
      return b.weights.size - a.weights.size;
    });
    beam = candidates.slice(0, BEAM_WIDTH);
  }
}
