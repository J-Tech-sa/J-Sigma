// SPDX-License-Identifier: Apache-2.0
/**
 * Linear-Time OpenSearch `wildcard` Query Matcher (Zero Quadratic Star-Backtracking).
 */

interface WildcardLiteralRun {
  readonly offset: number;
  readonly text: string;
}

interface CompiledWildcardSegment {
  readonly length: number;
  readonly runs: readonly WildcardLiteralRun[];
  readonly pureLiteral: string | null;
  readonly anchorRunIndex: number;
  readonly lowerChars: readonly (string | null)[] | null;
  readonly firstLitOffset: number;
  readonly lastLitOffset: number;
}

function buildWildcardSegment(
  rawChars: readonly (string | null)[],
  caseInsensitive: boolean,
  patLowerSafe: boolean,
): CompiledWildcardSegment {
  const runs: WildcardLiteralRun[] = [];
  let runStart = -1;
  let runText = '';
  const lowerChars: (string | null)[] | null = caseInsensitive
    ? new Array<string | null>(rawChars.length)
    : null;
  let firstLitOffset = -1;
  let lastLitOffset = -1;

  for (let i = 0; i < rawChars.length; i += 1) {
    const ch = rawChars[i]!;
    if (ch === null) {
      if (lowerChars) lowerChars[i] = null;
      if (runStart !== -1) {
        runs.push({ offset: runStart, text: runText });
        runStart = -1;
        runText = '';
      }
      continue;
    }

    if (firstLitOffset === -1) firstLitOffset = i;
    lastLitOffset = i;

    const folded = caseInsensitive ? ch.toLowerCase() : ch;
    if (lowerChars) lowerChars[i] = folded;

    if (!caseInsensitive || patLowerSafe) {
      if (runStart === -1) {
        runStart = i;
        runText = folded;
      } else {
        runText += folded;
      }
    }
  }
  if (runStart !== -1) {
    runs.push({ offset: runStart, text: runText });
  }

  let pureLiteral: string | null = null;
  if (!caseInsensitive || patLowerSafe) {
    if (rawChars.length === 0) {
      pureLiteral = '';
    } else if (runs.length === 1 && runs[0]!.text.length === rawChars.length) {
      pureLiteral = runs[0]!.text;
    }
  }

  let anchorRunIndex = 0;
  for (let i = 1; i < runs.length; i += 1) {
    if (runs[i]!.text.length > runs[anchorRunIndex]!.text.length) {
      anchorRunIndex = i;
    }
  }

  return {
    length: rawChars.length,
    runs,
    pureLiteral,
    anchorRunIndex,
    lowerChars,
    firstLitOffset,
    lastLitOffset,
  };
}

function charLowerEquals(text: string, idx: number, expectedLower: string): boolean {
  const code = text.charCodeAt(idx);
  if (code < 128) {
    const lowerCode = code >= 65 && code <= 90 ? code + 32 : code;
    return expectedLower.length === 1 && lowerCode === expectedLower.charCodeAt(0);
  }
  return text[idx]!.toLowerCase() === expectedLower;
}

function matchSegmentFast(str: string, start: number, seg: CompiledWildcardSegment): boolean {
  if (seg.pureLiteral !== null) {
    return str.startsWith(seg.pureLiteral, start);
  }
  const runs = seg.runs;
  for (let i = runs.length - 1; i >= 0; i -= 1) {
    const run = runs[i]!;
    if (!str.startsWith(run.text, start + run.offset)) {
      return false;
    }
  }
  return true;
}

function matchSegmentCodeUnits(text: string, start: number, seg: CompiledWildcardSegment): boolean {
  const chars = seg.lowerChars!;
  if (seg.lastLitOffset < 0) {
    return true;
  }
  if (!charLowerEquals(text, start + seg.lastLitOffset, chars[seg.lastLitOffset]!)) {
    return false;
  }
  if (
    seg.firstLitOffset !== seg.lastLitOffset &&
    !charLowerEquals(text, start + seg.firstLitOffset, chars[seg.firstLitOffset]!)
  ) {
    return false;
  }
  for (let j = seg.firstLitOffset + 1; j < seg.lastLitOffset; j += 1) {
    const expected = chars[j];
    if (expected !== null && expected !== undefined && !charLowerEquals(text, start + j, expected)) {
      return false;
    }
  }
  return true;
}

function findMiddleSegmentFast(
  str: string,
  pos: number,
  limit: number,
  seg: CompiledWildcardSegment,
): number {
  const maxStart = limit - seg.length;
  if (maxStart < pos) return -1;

  if (seg.pureLiteral !== null) {
    const found = str.indexOf(seg.pureLiteral, pos);
    return found !== -1 && found <= maxStart ? found : -1;
  }

  const runs = seg.runs;
  if (runs.length === 0) {
    return pos;
  }
  if (runs.length === 1) {
    const onlyRun = runs[0]!;
    const found = str.indexOf(onlyRun.text, pos + onlyRun.offset);
    if (found === -1) return -1;
    const cand = found - onlyRun.offset;
    return cand <= maxStart ? cand : -1;
  }

  const anchorRun = runs[seg.anchorRunIndex]!;
  const lastRun = runs[runs.length - 1]!;
  let searchPos = pos;

  if (lastRun !== anchorRun) {
    const firstLast = str.indexOf(lastRun.text, pos + lastRun.offset);
    if (firstLast === -1 || firstLast > maxStart + lastRun.offset) {
      return -1;
    }
    const minCand = firstLast - lastRun.offset;
    if (minCand > searchPos) {
      searchPos = minCand;
    }
  }

  const anchorMax = maxStart + anchorRun.offset;
  while (searchPos <= maxStart) {
    const anchorIdx = str.indexOf(anchorRun.text, searchPos + anchorRun.offset);
    if (anchorIdx === -1 || anchorIdx > anchorMax) {
      return -1;
    }
    const cand = anchorIdx - anchorRun.offset;

    if (lastRun !== anchorRun && !str.startsWith(lastRun.text, cand + lastRun.offset)) {
      const nextLast = str.indexOf(lastRun.text, cand + lastRun.offset + 1);
      if (nextLast === -1 || nextLast > maxStart + lastRun.offset) {
        return -1;
      }
      const jumped = nextLast - lastRun.offset;
      searchPos = jumped > cand + 1 ? jumped : cand + 1;
      continue;
    }

    let matched = true;
    for (let i = 0; i < runs.length; i += 1) {
      if (i === seg.anchorRunIndex || (lastRun !== anchorRun && i === runs.length - 1)) {
        continue;
      }
      const run = runs[i]!;
      if (!str.startsWith(run.text, cand + run.offset)) {
        const nextRun = str.indexOf(run.text, cand + run.offset + 1);
        if (nextRun === -1 || nextRun > maxStart + run.offset) {
          return -1;
        }
        const jumped = nextRun - run.offset;
        searchPos = jumped > cand + 1 ? jumped : cand + 1;
        matched = false;
        break;
      }
    }
    if (matched) {
      return cand;
    }
  }
  return -1;
}

function findMiddleSegmentCodeUnits(
  text: string,
  pos: number,
  limit: number,
  seg: CompiledWildcardSegment,
): number {
  const maxStart = limit - seg.length;
  if (maxStart < pos) return -1;
  if (seg.lastLitOffset < 0) return pos;
  for (let cand = pos; cand <= maxStart; cand += 1) {
    if (matchSegmentCodeUnits(text, cand, seg)) {
      return cand;
    }
  }
  return -1;
}

function matchAnchoredSegments(
  input: string,
  startSeg: CompiledWildcardSegment | null,
  endSeg: CompiledWildcardSegment | null,
  middleSegments: readonly CompiledWildcardSegment[],
  matchSeg: (s: string, start: number, seg: CompiledWildcardSegment) => boolean,
  findMiddle: (s: string, pos: number, limit: number, seg: CompiledWildcardSegment) => number,
): boolean {
  let pos = 0;
  if (startSeg !== null) {
    if (!matchSeg(input, 0, startSeg)) return false;
    pos = startSeg.length;
  }
  let limit = input.length;
  if (endSeg !== null) {
    const endStart = input.length - endSeg.length;
    if (endStart < pos || !matchSeg(input, endStart, endSeg)) return false;
    limit = endStart;
  }
  for (let i = 0; i < middleSegments.length; i += 1) {
    const seg = middleSegments[i]!;
    const found = findMiddle(input, pos, limit, seg);
    if (found === -1) return false;
    pos = found + seg.length;
  }
  return true;
}

/**
 * Compiles an OpenSearch `wildcard` pattern (`*`, `?`, and `\` escapes) into a linear-time predicate.
 */
export function compileOpenSearchWildcardMatcher(
  pattern: string,
  caseInsensitive: boolean,
): (text: string) => boolean {
  const rawSegments: Array<Array<string | null>> = [[]];
  let hasStar = false;
  let patLowerSafe = true;

  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i]!;
    if (ch === '\\') {
      const lit = i + 1 < pattern.length ? pattern[++i]! : '\\';
      if (caseInsensitive && lit.toLowerCase().length !== 1) {
        patLowerSafe = false;
      }
      rawSegments[rawSegments.length - 1]!.push(lit);
    } else if (ch === '*') {
      hasStar = true;
      while (i + 1 < pattern.length && pattern[i + 1] === '*') {
        i += 1;
      }
      rawSegments.push([]);
    } else if (ch === '?') {
      rawSegments[rawSegments.length - 1]!.push(null);
    } else {
      if (caseInsensitive && ch.toLowerCase().length !== 1) {
        patLowerSafe = false;
      }
      rawSegments[rawSegments.length - 1]!.push(ch);
    }
  }

  if (!hasStar) {
    const seg = buildWildcardSegment(rawSegments[0]!, caseInsensitive, patLowerSafe);
    const len = seg.length;
    if (!caseInsensitive) {
      if (seg.pureLiteral !== null) {
        const lit = seg.pureLiteral;
        return (text: string): boolean => text === lit;
      }
      return (text: string): boolean => text.length === len && matchSegmentFast(text, 0, seg);
    }
    if (patLowerSafe) {
      if (seg.pureLiteral !== null) {
        const lit = seg.pureLiteral;
        return (text: string): boolean => {
          if (text.length !== len) return false;
          const lower = text.toLowerCase();
          if (lower.length === len) return lower === lit;
          return matchSegmentCodeUnits(text, 0, seg);
        };
      }
      return (text: string): boolean => {
        if (text.length !== len) return false;
        const lower = text.toLowerCase();
        if (lower.length === len) return matchSegmentFast(lower, 0, seg);
        return matchSegmentCodeUnits(text, 0, seg);
      };
    }
    return (text: string): boolean => text.length === len && matchSegmentCodeUnits(text, 0, seg);
  }

  const rawStart = rawSegments[0]!;
  const rawEnd = rawSegments[rawSegments.length - 1]!;
  const startSeg = rawStart.length > 0 ? buildWildcardSegment(rawStart, caseInsensitive, patLowerSafe) : null;
  const endSeg = rawEnd.length > 0 ? buildWildcardSegment(rawEnd, caseInsensitive, patLowerSafe) : null;
  const middleSegments: CompiledWildcardSegment[] = [];
  let minTotalLength = (startSeg?.length ?? 0) + (endSeg?.length ?? 0);
  for (let s = 1; s < rawSegments.length - 1; s += 1) {
    const seg = buildWildcardSegment(rawSegments[s]!, caseInsensitive, patLowerSafe);
    middleSegments.push(seg);
    minTotalLength += seg.length;
  }

  if (startSeg === null && endSeg === null && middleSegments.length === 0) {
    return (): boolean => true;
  }

  if (!caseInsensitive) {
    return (text: string): boolean => {
      if (text.length < minTotalLength) return false;
      return matchAnchoredSegments(text, startSeg, endSeg, middleSegments, matchSegmentFast, findMiddleSegmentFast);
    };
  }
  if (patLowerSafe) {
    return (text: string): boolean => {
      if (text.length < minTotalLength) return false;
      const lower = text.toLowerCase();
      if (lower.length === text.length) {
        return matchAnchoredSegments(lower, startSeg, endSeg, middleSegments, matchSegmentFast, findMiddleSegmentFast);
      }
      return matchAnchoredSegments(text, startSeg, endSeg, middleSegments, matchSegmentCodeUnits, findMiddleSegmentCodeUnits);
    };
  }
  return (text: string): boolean => {
    if (text.length < minTotalLength) return false;
    return matchAnchoredSegments(text, startSeg, endSeg, middleSegments, matchSegmentCodeUnits, findMiddleSegmentCodeUnits);
  };
}

/**
 * `RegExp` wrapper delegating `.test()` to a linear-time {@link compileOpenSearchWildcardMatcher} callback
 * so callers supplying a shared `regexCache: Map<string, RegExp>` avoid quadratic backtracking.
 */
export class LinearWildcardRegExp extends RegExp {
  private readonly matcher: (text: string) => boolean;

  /**
   * Wraps a compiled wildcard matcher predicate with matching `i` flag metadata.
   */
  constructor(caseInsensitive: boolean, matcher: (text: string) => boolean) {
    super('(?:)', caseInsensitive ? 'i' : '');
    this.matcher = matcher;
  }

  /**
   * Evaluates the linear-time wildcard matcher against `str`.
   */
  override test(str: string): boolean {
    return this.matcher(String(str));
  }
}
