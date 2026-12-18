// SPDX-License-Identifier: Apache-2.0
/**
 * Single-Source Sigma Regex Policy Bridge (`policy: 'sigma'`) & Parameterized SQL Regex Predicate Builder.
 */

import { SIGMA_ERROR_CODES, SigmaError } from '../errors.js';
import { analyzeInternal, analyzeJsRegexSafety } from '../regex/analyzer.js';
import {
  extractLeadingInlineFlags,
  normalizeExtendedRegexPattern,
  normalizeJsRegexPattern,
} from '../regex/flags-normalize.js';
import { compileLinearOrNativeRegExp } from '../regex/linear-regexp.js';
import {
  MAX_NESTED_BOUNDED_REPETITIONS,
  MAX_SIGMA_REGEX_PATTERN_LENGTH,
} from '../regex/types.js';
import type { SqlDialect, SqlPredicateFragment } from './types.js';

export {
  MAX_NESTED_BOUNDED_REPETITIONS,
  MAX_SIGMA_REGEX_PATTERN_LENGTH,
  normalizeExtendedRegexPattern,
};

/**
 * Validates regex length (`<= 1000`), group nesting (`<= 16`), capturing groups (`<= 16`),
 * single/nested bounded repetitions (`<= 256`), cumulative finite repetitions (`<= 320`),
 * Sigma expanded atoms (`<= 512`, exempting pure single-class unbounded repeats), single
 * bounded-variable span (`<= 256`), adjacent overlapping chains, and catastrophic backtracking
 * safety, throwing {@link SigmaError} (`ERR_SIGMA_REGEX_REDOS_REJECTED`) on unsafe patterns.
 */
export function assertSafeJsRegexPattern(rawPattern: string, normalizedJs: string): void {
  if (
    rawPattern.length > MAX_SIGMA_REGEX_PATTERN_LENGTH ||
    normalizedJs.length > MAX_SIGMA_REGEX_PATTERN_LENGTH
  ) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
      `Regex pattern exceeds maximum safe length (${MAX_SIGMA_REGEX_PATTERN_LENGTH})`,
    );
  }
  const { flags } = extractLeadingInlineFlags(rawPattern);
  analyzeJsRegexSafety(normalizedJs, flags, { policy: 'sigma' });
}

/**
 * Rewrites unnamed `(` and named `(?<name>` capturing groups outside `[...]` character classes
 * and `\` escapes into non-capturing `(?:` groups while preserving `(?:`, lookarounds, and
 * inline flag groups.
 */
export function stripCapturingGroupsToNonCapturing(pattern: string): string {
  let out = '';
  let inClass = false;
  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i]!;
    if (ch === '\\') {
      if (i + 1 < pattern.length) {
        out += ch + pattern[i + 1]!;
        i += 1;
      } else {
        out += ch;
      }
      continue;
    }
    if (inClass) {
      if (ch === ']') inClass = false;
      out += ch;
      continue;
    }
    if (ch === '[') {
      inClass = true;
      out += ch;
      continue;
    }
    if (ch === '(') {
      if (pattern[i + 1] !== '?') {
        out += '(?:';
        continue;
      }
      if (pattern[i + 2] === '<' && pattern[i + 3] !== '=' && pattern[i + 3] !== '!') {
        const nameEnd = pattern.indexOf('>', i + 3);
        if (nameEnd > i + 3) {
          out += '(?:';
          i = nameEnd;
          continue;
        }
      }
    }
    out += ch;
  }
  return out;
}

/**
 * Normalizes Sigma/PCRE inline flags, verifies ReDoS safety under the `'sigma'` SIEM envelope
 * (`<= 1000` chars, `<= 16` captures, `<= 256` single/nested finite repeat, `<= 320` cumulative
 * finite span, `<= 512` expanded atoms), strips unreferenced capturing groups into `(?:` for
 * zero-capture boolean execution when no backreferences exist, and compiles a `RegExp`
 * (returning {@link LinearRegExp} when polynomial ambiguity `IDA >= 1` or high-atom scanning is detected).
 */
export function compileJsRegExp(rawPattern: string): {
  regex: RegExp;
  normalizedPattern: string;
  flags: string;
} {
  if (rawPattern.length > MAX_SIGMA_REGEX_PATTERN_LENGTH) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
      `Regex pattern exceeds maximum safe length (${MAX_SIGMA_REGEX_PATTERN_LENGTH})`,
    );
  }
  const { normalizedJs, flags } = normalizeJsRegexPattern(rawPattern);
  if (normalizedJs.length > MAX_SIGMA_REGEX_PATTERN_LENGTH) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
      `Regex pattern exceeds maximum safe length (${MAX_SIGMA_REGEX_PATTERN_LENGTH})`,
    );
  }
  const plan = analyzeInternal(normalizedJs, flags, 'sigma');
  const regex =
    !plan.parsed.syntaxError && !plan.parsed.hasBackref && plan.parsed.captureCount > 0
      ? compileLinearOrNativeRegExp(stripCapturingGroupsToNonCapturing(normalizedJs), flags, {
          policy: 'runtime',
        })
      : compileLinearOrNativeRegExp(normalizedJs, flags, { policy: 'sigma' });
  return { regex, normalizedPattern: rawPattern, flags };
}

/**
 * Normalizes extended mode (`(?x)`), validates ReDoS safety, and builds a parameterized SQL regex predicate.
 */
export function buildRegexPredicate(
  colExpr: string,
  pattern: string,
  dialect: SqlDialect,
): SqlPredicateFragment {
  const effectivePattern = normalizeExtendedRegexPattern(pattern);
  compileJsRegExp(effectivePattern);
  if (dialect === 'sqlite') {
    return {
      sql: `${colExpr} REGEXP ?`,
      params: [effectivePattern],
    };
  }
  return {
    sql: `regexp_matches(${colExpr}, ?)`,
    params: [effectivePattern],
  };
}
