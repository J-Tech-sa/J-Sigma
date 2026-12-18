// SPDX-License-Identifier: Apache-2.0
/**
 * PCRE-to-Lucene DFA `regexp` Translator & Reverse Lucene-to-Linear-JS Compiler.
 */

import { SIGMA_ERROR_CODES, SigmaError } from '../errors.js';
import { analyzeJsRegexSafety, compileLinearOrNativeRegExp } from '../linear-regex.js';
import {
  assertSafeJsRegexPattern,
  compileJsRegExp,
  MAX_SIGMA_REGEX_PATTERN_LENGTH,
  normalizeExtendedRegexPattern,
} from '../modifiers.js';
import { assertRegexEngineCompatibility } from './regex-compat.js';

function findCharClassEnd(pattern: string, openIdx: number): number {
  let classAtStart = true;
  let canBeLeadingRightBracket = true;
  for (let i = openIdx + 1; i < pattern.length; i += 1) {
    const ch = pattern[i]!;
    if (ch === '\\' && i + 1 < pattern.length) {
      i += 1;
      classAtStart = false;
      canBeLeadingRightBracket = false;
      continue;
    }
    if (ch === '^' && classAtStart) {
      classAtStart = false;
      canBeLeadingRightBracket = true;
      continue;
    }
    if (ch === ']' && canBeLeadingRightBracket) {
      classAtStart = false;
      canBeLeadingRightBracket = false;
      continue;
    }
    if (
      ch === '[' &&
      i + 1 < pattern.length &&
      (pattern[i + 1] === ':' || pattern[i + 1] === '=' || pattern[i + 1] === '.')
    ) {
      const posixKind = pattern[i + 1]!;
      const closeIdx = pattern.indexOf(`${posixKind}]`, i + 2);
      if (closeIdx !== -1) {
        i = closeIdx + 1;
        classAtStart = false;
        canBeLeadingRightBracket = false;
        continue;
      }
    }
    if (ch === ']') {
      return i;
    }
    classAtStart = false;
    canBeLeadingRightBracket = false;
  }
  return pattern.length - 1;
}

/**
 * Splits a regex pattern on top-level `|` alternations outside groups and character classes.
 */
export function splitTopLevelAlternation(pattern: string): string[] {
  const branches: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i]!;
    if (ch === '\\') {
      i += 1;
      continue;
    }
    if (ch === '[') {
      i = findCharClassEnd(pattern, i);
      continue;
    }
    if (ch === '(') depth += 1;
    else if (ch === ')' && depth > 0) depth -= 1;
    else if (ch === '|' && depth === 0) {
      branches.push(pattern.slice(start, i));
      start = i + 1;
    }
  }
  branches.push(pattern.slice(start));
  return branches;
}

function translatePcreEscapeInClass(next: string): string {
  switch (next) {
    case 'd': return '0-9';
    case 'w': return 'A-Za-z0-9_';
    case 's': return ' \t\n\r\f\u000b';
    case 'n': return '\n';
    case 'r': return '\r';
    case 't': return '\t';
    case 'f': return '\f';
    case 'v': return '\u000b';
    default: return `\\${next}`;
  }
}

function escapeLiteralCharForLucene(ch: string): string {
  if ('\\.*?+|{}[]()"'.includes(ch)) return `\\${ch}`;
  return ch;
}

function translatePcreBodyToLucene(body: string): string {
  let out = '';
  let inClass = false;
  let classAtStart = false;

  for (let i = 0; i < body.length; i += 1) {
    const ch = body[i]!;

    if (ch === '\\' && i + 1 < body.length) {
      const next = body[i + 1]!;
      i += 1;
      if (inClass) {
        if (next === 'x' && i + 2 < body.length && /^[0-9a-fA-F]{2}$/.test(body.slice(i + 1, i + 3))) {
          const code = Number.parseInt(body.slice(i + 1, i + 3), 16);
          i += 2;
          out += escapeLiteralCharForLucene(String.fromCharCode(code));
        } else {
          out += translatePcreEscapeInClass(next);
        }
        classAtStart = false;
        continue;
      }

      if (next === 'd') out += '[0-9]';
      else if (next === 'D') out += '[^0-9]';
      else if (next === 'w') out += '[A-Za-z0-9_]';
      else if (next === 'W') out += '[^A-Za-z0-9_]';
      else if (next === 's') out += '[ \t\n\r\f\u000b]';
      else if (next === 'S') out += '[^ \t\n\r\f\u000b]';
      else if (next === 'n') out += '\n';
      else if (next === 'r') out += '\r';
      else if (next === 't') out += '\t';
      else if (next === 'f') out += '\f';
      else if (next === 'v') out += '\u000b';
      else if (next === 'x' && i + 2 < body.length && /^[0-9a-fA-F]{2}$/.test(body.slice(i + 1, i + 3))) {
        const code = Number.parseInt(body.slice(i + 1, i + 3), 16);
        i += 2;
        out += escapeLiteralCharForLucene(String.fromCharCode(code));
      } else if (next === '/') {
        out += '/';
      } else {
        out += `\\${next}`;
      }
      continue;
    }

    if (inClass) {
      if (ch === ']' && !classAtStart) {
        inClass = false;
        out += ']';
      } else if (ch === '"') {
        out += '\\"';
        classAtStart = false;
      } else {
        out += ch;
        classAtStart = ch === '^' && classAtStart;
      }
      continue;
    }

    if (ch === '[') {
      inClass = true;
      classAtStart = true;
      out += '[';
      continue;
    }

    if (ch === '(' && body.slice(i, i + 3) === '(?:') {
      out += '(';
      i += 2;
      continue;
    }

    if (
      ch === '(' &&
      body[i + 1] === '?' &&
      body[i + 2] === '<' &&
      body[i + 3] !== '=' &&
      body[i + 3] !== '!'
    ) {
      const closeGt = body.indexOf('>', i + 3);
      if (closeGt > i + 3) {
        out += '(';
        i = closeGt;
        continue;
      }
    }

    if (ch === '(' && body[i + 1] === '?' && /^\(\?[imsx-]+(?:\)|:)/.test(body.slice(i))) {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE,
        `Mid-pattern inline regex flag modifier '${body.slice(i, Math.min(body.length, i + 12))}' is unsupported by OpenSearch Lucene regexp`,
      );
    }

    if (ch === '?' && (body[i - 1] === '*' || body[i - 1] === '+' || body[i - 1] === '?' || body[i - 1] === '}')) {
      continue;
    }

    if (ch === '"') {
      out += '\\"';
      continue;
    }
    if (ch === '^' || ch === '$') {
      out += `\\${ch}`;
      continue;
    }

    out += ch;
  }

  return out;
}

function unwrapWholeGroup(s: string): string | null {
  if (!s.startsWith('(') || !s.endsWith(')')) return null;
  if (s[1] === '?' && !s.startsWith('(?:')) return null;
  let depth = 0;
  for (let i = 0; i < s.length; i += 1) {
    const ch = s[i]!;
    if (ch === '\\') {
      i += 1;
      continue;
    }
    if (ch === '[') {
      i = findCharClassEnd(s, i);
      continue;
    }
    if (ch === '(') {
      depth += 1;
    } else if (ch === ')') {
      depth -= 1;
      if (depth === 0) {
        if (i < s.length - 1) return null;
        return s.startsWith('(?:') ? s.slice(3, -1) : s.slice(1, -1);
      }
    }
  }
  return null;
}

function unwrapAllOuterGroups(s: string): string {
  let cur = s;
  while (true) {
    const inner = unwrapWholeGroup(cur);
    if (inner === null) return cur;
    cur = inner;
  }
}

function hasLeadingAnchor(s: string): boolean {
  return s.startsWith('^') || s.startsWith('\\A');
}

function hasTrailingAnchor(s: string): boolean {
  if (s.endsWith('\\z')) {
    let bsCount = 0;
    for (let j = s.length - 3; j >= 0 && s[j] === '\\'; j -= 1) bsCount += 1;
    return bsCount % 2 === 0;
  }
  if (s.endsWith('$')) {
    let bsCount = 0;
    for (let j = s.length - 2; j >= 0 && s[j] === '\\'; j -= 1) bsCount += 1;
    return bsCount % 2 === 0;
  }
  return false;
}

type BranchAnchorKind = 'none' | 'string' | 'line';

/**
 * Lucene full-match prefix representing multiline line-start (`(?m)^`).
 */
export const LUCENE_LINE_PREFIX = '(.*\n)?';

/**
 * Lucene full-match suffix representing multiline line-end (`(?m)$`).
 */
export const LUCENE_LINE_SUFFIX = '(\n.*)?';

function stripBranchAnchors(
  branch: string,
  multiline: boolean,
): {
  core: string;
  startAnchor: BranchAnchorKind;
  endAnchor: BranchAnchorKind;
} {
  let s = unwrapAllOuterGroups(branch);
  const unwrapped = s !== branch;
  const hasTopLevelAlt = splitTopLevelAlternation(s).length > 1;

  let startAnchor: BranchAnchorKind = 'none';
  let endAnchor: BranchAnchorKind = 'none';
  if (!hasTopLevelAlt) {
    if (s.startsWith('^')) {
      startAnchor = multiline ? 'line' : 'string';
      s = s.slice(1);
    } else if (s.startsWith('\\A')) {
      startAnchor = 'string';
      s = s.slice(2);
    }

    if (hasTrailingAnchor(s)) {
      if (s.endsWith('\\z')) {
        endAnchor = 'string';
        s = s.slice(0, -2);
      } else {
        endAnchor = multiline ? 'line' : 'string';
        s = s.slice(0, -1);
      }
    }
  }

  const finalCore = unwrapped && hasTopLevelAlt ? `(${s})` : s;
  return { core: finalCore, startAnchor, endAnchor };
}

/**
 * Validates and translates a Sigma PCRE pattern and flags into a Lucene-compatible `regexp` query string.
 */
export function translatePcreToLuceneRegexp(
  rawPattern: string,
  modifiers: readonly string[],
): { lucenePattern: string; caseInsensitive: boolean } {
  if (rawPattern.length > MAX_SIGMA_REGEX_PATTERN_LENGTH) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
      `Regex pattern exceeds maximum safe length (${MAX_SIGMA_REGEX_PATTERN_LENGTH})`,
    );
  }
  assertRegexEngineCompatibility(rawPattern, 'opensearch_dsl');

  const modSet = new Set(modifiers);
  const inlineFlags = [
    modSet.has('i') ? 'i' : '',
    modSet.has('m') ? 'm' : '',
    modSet.has('s') ? 's' : '',
  ].join('');
  const combinedInput = inlineFlags ? `(?${inlineFlags})${rawPattern}` : rawPattern;

  let pattern = normalizeExtendedRegexPattern(combinedInput);
  while (true) {
    const m = /^\(\?([imsx-]+)\)/.exec(pattern);
    if (!m) break;
    pattern = pattern.slice(m[0].length);
  }
  translatePcreBodyToLucene(pattern);

  const compiledMeta = compileJsRegExp(combinedInput);
  const flagSet = new Set(compiledMeta.flags.split('').filter(Boolean));
  const caseInsensitive = flagSet.has('i');
  const multiline = flagSet.has('m');

  pattern = unwrapAllOuterGroups(pattern);
  const branches: string[] = [];
  const pending = splitTopLevelAlternation(pattern);
  while (pending.length > 0) {
    const b = pending.shift()!;
    const unwrapped = unwrapAllOuterGroups(b);
    const sub = splitTopLevelAlternation(unwrapped);
    if (
      sub.length > 1 &&
      sub.some((part) => {
        const u = unwrapAllOuterGroups(part);
        return hasLeadingAnchor(u) || hasTrailingAnchor(u);
      })
    ) {
      pending.unshift(...sub);
    } else {
      branches.push(b);
    }
  }
  const translatedBranches = branches.map((b) => {
    const { core, startAnchor, endAnchor } = stripBranchAnchors(b, multiline);
    const luceneBody = translatePcreBodyToLucene(core);
    const prefix =
      startAnchor === 'string' ? '' : startAnchor === 'line' ? LUCENE_LINE_PREFIX : '.*';
    const suffix =
      endAnchor === 'string' ? '' : endAnchor === 'line' ? LUCENE_LINE_SUFFIX : '.*';
    return `${prefix}${luceneBody}${suffix}`;
  });

  const lucenePattern = translatedBranches.join('|');
  if (lucenePattern.length > MAX_SIGMA_REGEX_PATTERN_LENGTH) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
      `Translated Lucene regex pattern exceeds maximum safe length (${MAX_SIGMA_REGEX_PATTERN_LENGTH})`,
    );
  }
  luceneRegexpToJsRegex(lucenePattern, caseInsensitive);

  return {
    lucenePattern,
    caseInsensitive,
  };
}

/**
 * Converts a single full-string Lucene `regexp` branch into an anchored ReDoS-checked JS regex string.
 */
export function luceneBranchToJsPattern(pattern: string, branch: string): string {
  if (
    pattern.length > MAX_SIGMA_REGEX_PATTERN_LENGTH ||
    branch.length > MAX_SIGMA_REGEX_PATTERN_LENGTH
  ) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
      `Lucene regex pattern exceeds maximum safe length (${MAX_SIGMA_REGEX_PATTERN_LENGTH})`,
    );
  }
  let leadMode: 'exact' | 'wild' | 'line' = 'exact';
  let trailMode: 'exact' | 'wild' | 'line' = 'exact';
  let startIdx = 0;
  if (branch.startsWith(LUCENE_LINE_PREFIX)) {
    leadMode = 'line';
    startIdx = LUCENE_LINE_PREFIX.length;
  } else if (branch.startsWith('.*')) {
    leadMode = 'wild';
    startIdx = 2;
  }

  let js = '';
  let inClass = false;
  let classAtStart = false;
  let canBeLeadingRightBracket = false;
  let parenDepth = 0;
  let parenExpansionBytes = 0;
  for (let i = startIdx; i < branch.length; i += 1) {
    const ch = branch[i]!;
    if (ch === '\\' && i + 1 < branch.length) {
      const next = branch[i + 1]!;
      if (next === '^' || next === '$') {
        js += `\\${next}`;
      } else {
        js += ch + next;
      }
      i += 1;
      if (inClass) {
        classAtStart = false;
        canBeLeadingRightBracket = false;
      }
      continue;
    }
    if (inClass) {
      if (ch === '^' && classAtStart) {
        classAtStart = false;
        canBeLeadingRightBracket = true;
        js += ch;
        continue;
      }
      if (ch === ']' && canBeLeadingRightBracket) {
        classAtStart = false;
        canBeLeadingRightBracket = false;
        js += ch;
        continue;
      }
      if (ch === ']') {
        inClass = false;
        classAtStart = false;
        canBeLeadingRightBracket = false;
        js += ch;
        continue;
      }
      classAtStart = false;
      canBeLeadingRightBracket = false;
      js += ch;
      continue;
    }
    if (ch === '[') {
      inClass = true;
      classAtStart = true;
      canBeLeadingRightBracket = true;
      js += ch;
      continue;
    }
    if (
      parenDepth === 0 &&
      i === branch.length - LUCENE_LINE_SUFFIX.length &&
      branch.slice(i) === LUCENE_LINE_SUFFIX
    ) {
      trailMode = 'line';
      break;
    }
    if (ch === '.' && i === branch.length - 2 && branch[i + 1] === '*') {
      trailMode = 'wild';
      break;
    }
    if (ch === '(') {
      parenDepth += 1;
      if (branch[i + 1] !== '?') {
        js += '(?:';
        parenExpansionBytes += 2;
        continue;
      }
    } else if (ch === ')' && parenDepth > 0) {
      parenDepth -= 1;
    }
    if (ch === '.') {
      js += '[\\s\\S]';
      continue;
    }
    if (ch === '^' || ch === '$') {
      js += `\\${ch}`;
      continue;
    }
    js += ch;
  }

  if (js.length <= MAX_SIGMA_REGEX_PATTERN_LENGTH) {
    assertSafeJsRegexPattern(pattern, js);
  } else if (js.length - parenExpansionBytes <= MAX_SIGMA_REGEX_PATTERN_LENGTH) {
    analyzeJsRegexSafety(js, '', { policy: 'sigma', skipMaxLengthCheck: true });
  } else {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
      `Regex pattern exceeds maximum safe length (${MAX_SIGMA_REGEX_PATTERN_LENGTH})`,
    );
  }
  const leadPrefix = leadMode === 'line' ? '(?:^|\\n)' : leadMode === 'wild' ? '' : '^';
  const trailSuffix = trailMode === 'line' ? '(?:\\n|$)' : trailMode === 'wild' ? '' : '$';
  return `${leadPrefix}(?:${js})${trailSuffix}`;
}

/**
 * Compiles a Lucene `regexp` pattern into a linear-time or native `RegExp` for in-memory DSL evaluation.
 */
export function luceneRegexpToJsRegex(pattern: string, caseInsensitive: boolean): RegExp {
  if (pattern.length > MAX_SIGMA_REGEX_PATTERN_LENGTH) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
      `Lucene regex pattern exceeds maximum safe length (${MAX_SIGMA_REGEX_PATTERN_LENGTH})`,
    );
  }
  const branches = splitTopLevelAlternation(pattern);
  const jsBranches = branches.map((b) => luceneBranchToJsPattern(pattern, b));
  return compileLinearOrNativeRegExp(jsBranches.join('|'), caseInsensitive ? 'i' : '');
}
