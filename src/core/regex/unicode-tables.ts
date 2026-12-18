// SPDX-License-Identifier: Apache-2.0
/**
 * Unicode/ASCII code-unit interval tables, normalization, complementation,
 * and case-folding helpers over UTF-16 code units `[0, 65535]`.
 */

/** Interval list for `\d` (`[0-9]`). */
export const DIGIT_INTERVALS: readonly number[] = [48, 57];

/** Interval list for `\w` (`[0-9A-Za-z_]`). */
export const WORD_INTERVALS: readonly number[] = [48, 57, 65, 90, 95, 95, 97, 122];

/** Interval list for ECMA-262 `\s`. */
export const SPACE_INTERVALS: readonly number[] = [
  9, 13, 32, 32, 160, 160, 5760, 5760, 8192, 8202, 8232, 8233, 8239, 8239, 8287, 8287, 12288, 12288,
  65279, 65279,
];

/** Interval list matching every UTF-16 code unit `[0, 65535]`. */
export const ALL_CHARS_INTERVALS: readonly number[] = [0, 65535];

/** Interval list for `.` without `/s` (all UTF-16 code units except line terminators). */
export const DOT_NON_DOTALL_INTERVALS: readonly number[] = [0, 9, 11, 12, 14, 8231, 8234, 65535];

let nonAsciiEquivCache: Map<number, readonly number[]> | null = null;
let nonAsciiFoldCodesCache: number[] | null = null;

function ensureNonAsciiFoldTables(): {
  equivMap: Map<number, readonly number[]>;
  foldCodes: readonly number[];
} {
  if (nonAsciiEquivCache !== null && nonAsciiFoldCodesCache !== null) {
    return { equivMap: nonAsciiEquivCache, foldCodes: nonAsciiFoldCodesCache };
  }
  const byCanon = new Map<number, number[]>();
  for (let c = 0; c <= 0xffff; c += 1) {
    const upper = String.fromCharCode(c).toUpperCase();
    let canon = c;
    if (upper.length === 1) {
      const uc = upper.charCodeAt(0);
      if (!(c >= 128 && uc < 128)) {
        canon = uc;
      }
    }
    let list = byCanon.get(canon);
    if (!list) {
      list = [c];
      byCanon.set(canon, list);
    } else {
      list.push(c);
    }
  }
  const equivMap = new Map<number, readonly number[]>();
  const foldCodes: number[] = [];
  for (const group of byCanon.values()) {
    if (group.length < 2) continue;
    let hasNonAscii = false;
    for (const code of group) {
      if (code >= 128) {
        hasNonAscii = true;
        break;
      }
    }
    if (!hasNonAscii) continue;
    for (const code of group) {
      if (code >= 128) {
        equivMap.set(code, group);
        foldCodes.push(code);
      }
    }
  }
  foldCodes.sort((a, b) => a - b);
  nonAsciiEquivCache = equivMap;
  nonAsciiFoldCodesCache = foldCodes;
  return { equivMap, foldCodes };
}

/** Sorts and merges overlapping or adjacent `[lo, hi]` interval pairs. */
export function normalizeIntervals(raw: number[]): readonly number[] {
  if (raw.length === 0) return [];
  const pairs: Array<[number, number]> = [];
  for (let i = 0; i < raw.length; i += 2) {
    const lo = raw[i]!;
    const hi = raw[i + 1]!;
    if (lo <= hi) {
      pairs.push([lo, hi]);
    }
  }
  if (pairs.length === 0) return [];
  pairs.sort((a, b) => (a[0] !== b[0] ? a[0] - b[0] : a[1] - b[1]));
  const out: number[] = [pairs[0]![0], pairs[0]![1]];
  for (let i = 1; i < pairs.length; i += 1) {
    const [lo, hi] = pairs[i]!;
    const prevHi = out[out.length - 1]!;
    if (lo <= prevHi + 1) {
      if (hi > prevHi) {
        out[out.length - 1] = hi;
      }
    } else {
      out.push(lo, hi);
    }
  }
  return out;
}

/** Returns the UTF-16 complement `[0, 65535] \ intervals` of sorted disjoint intervals. */
export function complementIntervals(intervals: readonly number[]): readonly number[] {
  if (intervals.length === 0) return ALL_CHARS_INTERVALS;
  const out: number[] = [];
  let cursor = 0;
  for (let i = 0; i < intervals.length; i += 2) {
    const lo = intervals[i]!;
    const hi = intervals[i + 1]!;
    if (cursor < lo) {
      out.push(cursor, lo - 1);
    }
    cursor = hi + 1;
  }
  if (cursor <= 65535) {
    out.push(cursor, 65535);
  }
  return out;
}

/** Expands sorted intervals with ECMA-262 case-insensitive partners (ASCII and non-ASCII). */
export function foldCaseIntervals(intervals: readonly number[]): readonly number[] {
  if (intervals.length === 0) return intervals;
  if (intervals.length === 2 && intervals[0] === 0 && intervals[1] === 65535) {
    return intervals;
  }
  const out: number[] = [...intervals];
  let touchesNonAscii = false;
  for (let i = 0; i < intervals.length; i += 2) {
    const lo = intervals[i]!;
    const hi = intervals[i + 1]!;
    if (lo <= 90 && hi >= 65) {
      out.push(Math.max(lo, 65) + 32, Math.min(hi, 90) + 32);
    }
    if (lo <= 122 && hi >= 97) {
      out.push(Math.max(lo, 97) - 32, Math.min(hi, 122) - 32);
    }
    if (hi >= 128) {
      touchesNonAscii = true;
    }
  }
  if (touchesNonAscii) {
    const { equivMap, foldCodes } = ensureNonAsciiFoldTables();
    for (let i = 0; i < intervals.length; i += 2) {
      const lo = Math.max(128, intervals[i]!);
      const hi = intervals[i + 1]!;
      if (lo > hi) continue;
      let left = 0;
      let right = foldCodes.length;
      while (left < right) {
        const mid = (left + right) >>> 1;
        if (foldCodes[mid]! < lo) left = mid + 1;
        else right = mid;
      }
      for (let idx = left; idx < foldCodes.length; idx += 1) {
        const code = foldCodes[idx]!;
        if (code > hi) break;
        const partners = equivMap.get(code);
        if (partners) {
          for (const p of partners) {
            out.push(p, p);
          }
        }
      }
    }
  }
  return normalizeIntervals(out);
}

/** Returns `true` when `intervals` matches a wildcard (`ALL_CHARS` or `DOT_NON_DOTALL`). */
export function isWildcardIntervals(intervals: readonly number[]): boolean {
  if (intervals === ALL_CHARS_INTERVALS || intervals === DOT_NON_DOTALL_INTERVALS) {
    return true;
  }
  if (intervals.length === 2 && intervals[0] === 0 && intervals[1] === 65535) {
    return true;
  }
  return (
    intervals.length === 8 &&
    intervals[0] === 0 &&
    intervals[1] === 9 &&
    intervals[2] === 11 &&
    intervals[3] === 12 &&
    intervals[4] === 14 &&
    intervals[5] === 8231 &&
    intervals[6] === 8234 &&
    intervals[7] === 65535
  );
}

/** Interval list for `\D`. */
export const NON_DIGIT_INTERVALS = complementIntervals(DIGIT_INTERVALS);

/** Interval list for `\W`. */
export const NON_WORD_INTERVALS = complementIntervals(WORD_INTERVALS);

/** Interval list for `\S`. */
export const NON_SPACE_INTERVALS = complementIntervals(SPACE_INTERVALS);
