// SPDX-License-Identifier: Apache-2.0
/** Iterative Tarjan strongly-connected-components (SCC) solver without recursion stack overflow. */

/** Output produced by {@link tarjanSccIterative}. */
export interface IterativeTarjanResult {
  readonly sccId: Int32Array;
  readonly sccSizes: Int32Array;
  readonly numSccs: number;
}

/**
 * Computes strongly connected components in reverse topological order using an explicit heap
 * stack (`O(V + E)` time, immune to JS call-stack overflow on deep regex NFAs).
 */
export function tarjanSccIterative(
  numNodes: number,
  getNeighbors: (u: number) => readonly number[],
): IterativeTarjanResult {
  const index = new Int32Array(numNodes).fill(-1);
  const lowlink = new Int32Array(numNodes);
  const onStack = new Uint8Array(numNodes);
  const sccId = new Int32Array(numNodes).fill(-1);
  const sccSizesList: number[] = [];
  const tarjanStack: number[] = [];
  let nextIndex = 0;

  const callNode: number[] = [];
  const callNeighbors: (readonly number[])[] = [];
  const callEdgeIdx: number[] = [];

  for (let start = 0; start < numNodes; start += 1) {
    if (index[start] !== -1) continue;

    index[start] = nextIndex;
    lowlink[start] = nextIndex;
    nextIndex += 1;
    tarjanStack.push(start);
    onStack[start] = 1;
    callNode.push(start);
    callNeighbors.push(getNeighbors(start));
    callEdgeIdx.push(0);

    while (callNode.length > 0) {
      const top = callNode.length - 1;
      const u = callNode[top]!;
      const nbrs = callNeighbors[top]!;
      const ei = callEdgeIdx[top]!;

      if (ei < nbrs.length) {
        callEdgeIdx[top] = ei + 1;
        const v = nbrs[ei]!;
        if (index[v] === -1) {
          index[v] = nextIndex;
          lowlink[v] = nextIndex;
          nextIndex += 1;
          tarjanStack.push(v);
          onStack[v] = 1;
          callNode.push(v);
          callNeighbors.push(getNeighbors(v));
          callEdgeIdx.push(0);
        } else if (onStack[v] === 1 && index[v]! < lowlink[u]!) {
          lowlink[u] = index[v]!;
        }
      } else {
        callNode.pop();
        callNeighbors.pop();
        callEdgeIdx.pop();
        if (callNode.length > 0) {
          const parent = callNode[callNode.length - 1]!;
          if (lowlink[u]! < lowlink[parent]!) {
            lowlink[parent] = lowlink[u]!;
          }
        }
        if (lowlink[u] === index[u]) {
          const sid = sccSizesList.length;
          let size = 0;
          while (tarjanStack.length > 0) {
            const w = tarjanStack.pop()!;
            onStack[w] = 0;
            sccId[w] = sid;
            size += 1;
            if (w === u) break;
          }
          sccSizesList.push(size);
        }
      }
    }
  }

  return {
    sccId,
    sccSizes: Int32Array.from(sccSizesList),
    numSccs: sccSizesList.length,
  };
}
