// SPDX-License-Identifier: Apache-2.0
/**
 * Character class parser (`[...]`, `[^...]`, escapes, ranges, legacy octals, and case folding)
 * following ECMA-262 regular expression character class semantics.
 */

import type { FlagState } from './types.js';
import {
  complementIntervals,
  DIGIT_INTERVALS,
  foldCaseIntervals,
  NON_DIGIT_INTERVALS,
  NON_SPACE_INTERVALS,
  NON_WORD_INTERVALS,
  normalizeIntervals,
  SPACE_INTERVALS,
  WORD_INTERVALS,
} from './unicode-tables.js';

/** Reads up to 3 octal digits (`<= 255`) starting at `startIdx`. */
export function readLegacyOctal(
  pattern: string,
  startIdx: number,
): { readonly code: number; readonly nextIdx: number } {
  let val = 0;
  let count = 0;
  let cur = startIdx;
  while (cur < pattern.length && count < 3) {
    const c = pattern.charCodeAt(cur);
    if (c < 48 || c > 55) break;
    const candidate = val * 8 + (c - 48);
    if (candidate > 255) break;
    val = candidate;
    cur += 1;
    count += 1;
  }
  return { code: val, nextIdx: cur };
}

/** Reads exactly `count` hexadecimal digits starting at `startIdx`, or returns `null`. */
export function readHexDigits(pattern: string, startIdx: number, count: number): number | null {
  if (startIdx + count > pattern.length) return null;
  let val = 0;
  for (let k = 0; k < count; k += 1) {
    const c = pattern.charCodeAt(startIdx + k);
    let d = -1;
    if (c >= 48 && c <= 57) d = c - 48;
    else if (c >= 65 && c <= 70) d = c - 55;
    else if (c >= 97 && c <= 102) d = c - 87;
    if (d < 0) return null;
    val = (val << 4) | d;
  }
  return val;
}

type ClassAtom =
  | { readonly kind: 'char'; readonly code: number }
  | { readonly kind: 'set'; readonly intervals: readonly number[] };

/**
 * Parses a `[...]` character class starting at `startPos` (`pattern[startPos] === '['`),
 * returning folded/complemented intervals, updated cursor `nextPos`, and syntax error flag.
 */
export function parseCharClass(
  pattern: string,
  startPos: number,
  curFlags: FlagState,
): {
  readonly intervals: readonly number[];
  readonly nextPos: number;
  readonly syntaxError: boolean;
  readonly hasUnicodePropertyEscape: boolean;
} {
  let pos = startPos + 1;
  let syntaxError = false;
  let hasUnicodePropertyEscape = false;
  let negated = false;
  if (pos < pattern.length && pattern[pos] === '^') {
    negated = true;
    pos += 1;
  }

  const readClassAtom = (): ClassAtom => {
    const ch = pattern[pos]!;
    if (ch !== '\\') {
      pos += 1;
      return { kind: 'char', code: ch.charCodeAt(0) };
    }
    pos += 1;
    if (pos >= pattern.length) {
      syntaxError = true;
      return { kind: 'char', code: 92 };
    }
    const next = pattern[pos]!;
    pos += 1;
    if (
      (next === 'p' || next === 'P') &&
      /^([pP])(?:\{([A-Za-z][A-Za-z0-9_=:-]*)\}|([LMNPSZC]))/.test(pattern.slice(pos - 1))
    ) {
      hasUnicodePropertyEscape = true;
    }
    switch (next) {
      case 'd':
        return { kind: 'set', intervals: DIGIT_INTERVALS };
      case 'D':
        return { kind: 'set', intervals: NON_DIGIT_INTERVALS };
      case 'w':
        return { kind: 'set', intervals: WORD_INTERVALS };
      case 'W':
        return { kind: 'set', intervals: NON_WORD_INTERVALS };
      case 's':
        return { kind: 'set', intervals: SPACE_INTERVALS };
      case 'S':
        return { kind: 'set', intervals: NON_SPACE_INTERVALS };
      case 'b':
        return { kind: 'char', code: 8 };
      case 't':
        return { kind: 'char', code: 9 };
      case 'n':
        return { kind: 'char', code: 10 };
      case 'v':
        return { kind: 'char', code: 11 };
      case 'f':
        return { kind: 'char', code: 12 };
      case 'r':
        return { kind: 'char', code: 13 };
      case 'c': {
        const ctrl = pattern[pos];
        if (ctrl !== undefined && /[A-Za-z0-9_]/.test(ctrl)) {
          pos += 1;
          return { kind: 'char', code: ctrl.charCodeAt(0) & 0x1f };
        }
        return { kind: 'char', code: 99 };
      }
      case 'x': {
        const hex = readHexDigits(pattern, pos, 2);
        if (hex !== null) {
          pos += 2;
          return { kind: 'char', code: hex };
        }
        return { kind: 'char', code: 120 };
      }
      case 'u': {
        const hex4 = readHexDigits(pattern, pos, 4);
        if (hex4 !== null) {
          pos += 4;
          return { kind: 'char', code: hex4 };
        }
        return { kind: 'char', code: 117 };
      }
      default: {
        if (next >= '0' && next <= '7') {
          const oct = readLegacyOctal(pattern, pos - 1);
          pos = oct.nextIdx;
          return { kind: 'char', code: oct.code };
        }
        return { kind: 'char', code: next.charCodeAt(0) };
      }
    }
  };

  const raw: number[] = [];
  let closed = false;
  while (pos < pattern.length) {
    if (pattern[pos] === ']') {
      pos += 1;
      closed = true;
      break;
    }
    const first = readClassAtom();
    if (pos < pattern.length && pattern[pos] === '-' && pos + 1 < pattern.length && pattern[pos + 1] !== ']') {
      pos += 1;
      const second = readClassAtom();
      if (first.kind === 'char' && second.kind === 'char') {
        if (first.code > second.code) {
          syntaxError = true;
        } else {
          raw.push(first.code, second.code);
        }
      } else {
        if (first.kind === 'char') raw.push(first.code, first.code);
        else raw.push(...first.intervals);
        raw.push(45, 45);
        if (second.kind === 'char') raw.push(second.code, second.code);
        else raw.push(...second.intervals);
      }
    } else if (first.kind === 'char') {
      raw.push(first.code, first.code);
    } else {
      raw.push(...first.intervals);
    }
  }

  if (!closed) {
    syntaxError = true;
  }

  let intervals = normalizeIntervals(raw);
  if (curFlags.i) {
    intervals = foldCaseIntervals(intervals);
  }
  if (negated) {
    intervals = complementIntervals(intervals);
  }
  return { intervals, nextPos: pos, syntaxError, hasUnicodePropertyEscape };
}
