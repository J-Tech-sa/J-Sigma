// SPDX-License-Identifier: Apache-2.0
/**
 * Fixed 512 KiB (`65,536`-slot, 8-way linear-probing) sparse Lazy-DFA transition cache (`F-8a`)
 * bounding memory at `131,072` `Int32` cells for regexes with `33..65,536` minterm classes.
 */

import { DFA_UNCOMPUTED } from './types.js';

const SPARSE_CACHE_SLOTS = 65_536;
const SPARSE_CACHE_MASK = SPARSE_CACHE_SLOTS - 1;
const SPARSE_PROBE_WAYS = 8;

function hashKey(key: number): number {
  const h = Math.imul(key ^ (key >>> 16), 0x45d9f3b);
  return (h ^ (h >>> 16)) & SPARSE_CACHE_MASK;
}

/**
 * Fixed-memory 8-way open-addressed transition cache mapping `(state, cls)` pairs (`state` in
 * `0..4095`, `cls` in `0..65535`) to next DFA state or sentinel values within `512 KiB`.
 */
export class SparseDfaTransCache {
  /** Packed positive 29-bit `(state, cls)` keys (`0` denotes an empty slot). */
  readonly keys = new Int32Array(SPARSE_CACHE_SLOTS);
  /** Cached destination DFA state IDs or sentinels aligned with {@link keys}. */
  readonly vals = new Int32Array(SPARSE_CACHE_SLOTS);
  private evictCursor = 0;

  /**
   * Looks up the cached transition for `(state, cls)`, returning {@link DFA_UNCOMPUTED} on a miss.
   */
  get(state: number, cls: number): number {
    const key = (state + 1) * 65_536 + cls;
    const base = hashKey(key);
    const keys = this.keys;
    for (let i = 0; i < SPARSE_PROBE_WAYS; i += 1) {
      const slot = (base + i) & SPARSE_CACHE_MASK;
      const k = keys[slot]!;
      if (k === key) return this.vals[slot]!;
      if (k === 0) return DFA_UNCOMPUTED;
    }
    return DFA_UNCOMPUTED;
  }

  /**
   * Stores `(state, cls) -> nextState` in the first matching or empty probe slot, evicting an
   * existing entry round-robin across the 8-way probe window when full.
   */
  set(state: number, cls: number, nextState: number): void {
    const key = (state + 1) * 65_536 + cls;
    const base = hashKey(key);
    const keys = this.keys;
    for (let i = 0; i < SPARSE_PROBE_WAYS; i += 1) {
      const slot = (base + i) & SPARSE_CACHE_MASK;
      const k = keys[slot]!;
      if (k === key || k === 0) {
        keys[slot] = key;
        this.vals[slot] = nextState;
        return;
      }
    }
    const evictSlot = (base + this.evictCursor) & SPARSE_CACHE_MASK;
    this.evictCursor = (this.evictCursor + 1) & 7;
    keys[evictSlot] = key;
    this.vals[evictSlot] = nextState;
  }

  /** Resets all cached transitions to empty (`0`) and resets the round-robin eviction cursor. */
  clear(): void {
    this.keys.fill(0);
    this.evictCursor = 0;
  }
}
