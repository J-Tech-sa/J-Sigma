// SPDX-License-Identifier: Apache-2.0
/**
 * PCRE / RE2 (DuckDB) / Lucene DFA (OpenSearch) Regex Portability Inspector & Guard.
 */

import { SIGMA_ERROR_CODES, SigmaError } from '../errors.js';
import type { SigmaTargetDialect } from '../modifiers.js';
import { MAX_SIGMA_REGEX_PATTERN_LENGTH } from '../regex/types.js';
import type { RegexCompatibilityIssue, RegexCompatibilityReport } from './types.js';

function isPrecededByBraceQuantifier(pattern: string, closeBraceIdx: number): boolean {
  for (let j = closeBraceIdx - 1; j >= 0 && closeBraceIdx - j <= 32; j -= 1) {
    if (pattern[j] === '{') {
      let bs = 0;
      for (let k = j - 1; k >= 0 && pattern[k] === '\\'; k -= 1) bs += 1;
      if (bs % 2 === 1) return false;
      const inner = pattern.slice(j + 1, closeBraceIdx);
      return /^(?:\d+(?:,\d*)?|,\d+)$/.test(inner);
    }
    if (!/[0-9,]/.test(pattern[j]!)) return false;
  }
  return false;
}

/**
 * Scans a PCRE/JS regular expression for constructs unsupported by DuckDB RE2 or OpenSearch Lucene `regexp`.
 */
export function inspectRegexCompatibility(rawPattern: string): RegexCompatibilityReport {
  const issues: RegexCompatibilityIssue[] = [];

  let startIdx = 0;
  let hasX = false;
  while (startIdx < rawPattern.length) {
    const m = /^\(\?([imsx-]+)\)/.exec(rawPattern.slice(startIdx));
    if (!m) break;
    const spec = m[1] ?? '';
    let negate = false;
    for (const c of spec) {
      if (c === '-') negate = true;
      else if (c === 'x') hasX = !negate;
    }
    startIdx += m[0].length;
  }

  let inClass = false;
  let justEnteredClass = false;
  let canBeLeadingRightBracket = false;

  for (let i = startIdx; i < rawPattern.length; i += 1) {
    const ch = rawPattern[i]!;

    if (inClass) {
      if (ch === '\\' && i + 1 < rawPattern.length) {
        i += 1;
        justEnteredClass = false;
        canBeLeadingRightBracket = false;
        continue;
      }
      if (ch === '^' && justEnteredClass) {
        justEnteredClass = false;
        canBeLeadingRightBracket = true;
        continue;
      }
      if (ch === ']' && canBeLeadingRightBracket) {
        justEnteredClass = false;
        canBeLeadingRightBracket = false;
        continue;
      }
      if (
        ch === '[' &&
        i + 1 < rawPattern.length &&
        (rawPattern[i + 1] === ':' || rawPattern[i + 1] === '=' || rawPattern[i + 1] === '.')
      ) {
        const posixKind = rawPattern[i + 1]!;
        const closeIdx = rawPattern.indexOf(`${posixKind}]`, i + 2);
        if (closeIdx !== -1) {
          i = closeIdx + 1;
          justEnteredClass = false;
          canBeLeadingRightBracket = false;
          continue;
        }
      }
      if (ch === ']') {
        inClass = false;
        justEnteredClass = false;
        canBeLeadingRightBracket = false;
        continue;
      }
      justEnteredClass = false;
      canBeLeadingRightBracket = false;
      continue;
    }

    if (hasX) {
      if (/\s/.test(ch)) continue;
      if (ch === '#') {
        while (i + 1 < rawPattern.length && rawPattern[i] !== '\n') {
          i += 1;
        }
        continue;
      }
    }

    if (ch === '\\' && i + 1 < rawPattern.length) {
      const next = rawPattern[i + 1]!;
      if (next >= '1' && next <= '9') {
        issues.push({
          kind: 'numeric_backreference',
          token: `\\${next}`,
          offset: i,
          unsupportedTargets: ['duckdb', 'opensearch_dsl'],
          detail: `Numeric backreference '\\${next}' is unsupported in RE2 (DuckDB) and Lucene DFA (OpenSearch)`,
        });
      } else if (next === 'k') {
        const rest = rawPattern.slice(i + 2);
        const m = /^(?:<[^>]*>|'[^']*')/.exec(rest);
        if (m) {
          issues.push({
            kind: 'named_backreference',
            token: `\\k${m[0]}`,
            offset: i,
            unsupportedTargets: ['duckdb', 'opensearch_dsl'],
            detail: `Named backreference '\\k${m[0]}' is unsupported in RE2 (DuckDB) and Lucene DFA (OpenSearch)`,
          });
          i += 1 + m[0].length;
          continue;
        }
      } else if (next === 'g') {
        const rest = rawPattern.slice(i + 2);
        const m = /^(?:\{[^}]*\}|<[^>]*>|'[^']*'|[+-]?\d+)/.exec(rest);
        if (m) {
          const isSubroutine = m[0].startsWith('<') || m[0].startsWith("'");
          issues.push({
            kind: isSubroutine ? 'subroutine_or_recursion' : 'named_backreference',
            token: `\\g${m[0]}`,
            offset: i,
            unsupportedTargets: ['duckdb', 'opensearch_dsl'],
            detail: `PCRE reference '\\g${m[0]}' is unsupported in RE2 (DuckDB) and Lucene DFA (OpenSearch)`,
          });
          i += 1 + m[0].length;
          continue;
        }
      } else if (next === 'b' || next === 'B') {
        issues.push({
          kind: 'word_boundary',
          token: `\\${next}`,
          offset: i,
          unsupportedTargets: ['opensearch_dsl'],
          detail: `Word boundary '\\${next}' is unsupported in Lucene DFA regexp (supported in RE2/DuckDB)`,
        });
      }
      i += 1;
      continue;
    }

    if (ch === '[') {
      inClass = true;
      justEnteredClass = true;
      canBeLeadingRightBracket = true;
      continue;
    }

    if (ch === '(' && rawPattern[i + 1] === '?') {
      if (rawPattern.startsWith('(?<=', i)) {
        issues.push({
          kind: 'lookbehind_positive',
          token: '(?<=',
          offset: i,
          unsupportedTargets: ['duckdb', 'opensearch_dsl'],
          detail: `Positive lookbehind '(?<=' is unsupported in RE2 (DuckDB) and Lucene DFA (OpenSearch)`,
        });
        i += 3;
        continue;
      }
      if (rawPattern.startsWith('(?<!', i)) {
        issues.push({
          kind: 'lookbehind_negative',
          token: '(?<!',
          offset: i,
          unsupportedTargets: ['duckdb', 'opensearch_dsl'],
          detail: `Negative lookbehind '(?<!' is unsupported in RE2 (DuckDB) and Lucene DFA (OpenSearch)`,
        });
        i += 3;
        continue;
      }
      if (rawPattern.startsWith('(?=', i)) {
        issues.push({
          kind: 'lookahead_positive',
          token: '(?=',
          offset: i,
          unsupportedTargets: ['duckdb', 'opensearch_dsl'],
          detail: `Positive lookahead '(?=' is unsupported in RE2 (DuckDB) and Lucene DFA (OpenSearch)`,
        });
        i += 2;
        continue;
      }
      if (rawPattern.startsWith('(?!', i)) {
        issues.push({
          kind: 'lookahead_negative',
          token: '(?!',
          offset: i,
          unsupportedTargets: ['duckdb', 'opensearch_dsl'],
          detail: `Negative lookahead '(?!' is unsupported in RE2 (DuckDB) and Lucene DFA (OpenSearch)`,
        });
        i += 2;
        continue;
      }
      if (rawPattern.startsWith('(?>', i)) {
        issues.push({
          kind: 'atomic_group',
          token: '(?>',
          offset: i,
          unsupportedTargets: ['duckdb', 'opensearch_dsl'],
          detail: `Atomic group '(?>' is unsupported in RE2 (DuckDB) and Lucene DFA (OpenSearch)`,
        });
        i += 2;
        continue;
      }
      if (rawPattern.startsWith('(?(', i)) {
        issues.push({
          kind: 'conditional_group',
          token: '(?(',
          offset: i,
          unsupportedTargets: ['duckdb', 'opensearch_dsl'],
          detail: `Conditional group '(?(' is unsupported in RE2 (DuckDB) and Lucene DFA (OpenSearch)`,
        });
        i += 2;
        continue;
      }
      const subM = /^\(\?(?:R\)|0\)|&[A-Za-z_][A-Za-z0-9_]*\)?|P>[A-Za-z_][A-Za-z0-9_]*\)?|[+-]?\d+\))/.exec(
        rawPattern.slice(i),
      );
      if (subM) {
        issues.push({
          kind: 'subroutine_or_recursion',
          token: subM[0],
          offset: i,
          unsupportedTargets: ['duckdb', 'opensearch_dsl'],
          detail: `Recursive/subroutine pattern '${subM[0]}' is unsupported in RE2 (DuckDB) and Lucene DFA (OpenSearch)`,
        });
        i += subM[0].length - 1;
        continue;
      }
      const extM = /^\(\?[imsx-]*x[imsx-]*(?:\)|:)/.exec(rawPattern.slice(i));
      if (extM) {
        issues.push({
          kind: 'extended_mode_flag',
          token: extM[0],
          offset: i,
          unsupportedTargets: ['duckdb', 'opensearch_dsl'],
          detail: `Mid-pattern extended mode flag '${extM[0]}' is unsupported in RE2 (DuckDB) and Lucene DFA (OpenSearch)`,
        });
        i += extM[0].length - 1;
        continue;
      }
      i += 1;
      continue;
    }

    if (ch === '{') {
      const qm = /^\{(\d+)(?:,(\d*))?\}/.exec(rawPattern.slice(i));
      if (qm) {
        const minVal = Number(qm[1]!);
        const maxStr = qm[2];
        const maxVal = maxStr !== undefined && maxStr.length > 0 ? Number(maxStr) : undefined;
        if (minVal > 1000 || (maxVal !== undefined && maxVal > 1000)) {
          issues.push({
            kind: 're2_quantifier_limit',
            token: qm[0],
            offset: i,
            unsupportedTargets: ['duckdb'],
            detail: `Bounded quantifier '${qm[0]}' exceeds DuckDB RE2 maximum repetition count of 1000`,
          });
        }
        i += qm[0].length - 2;
        continue;
      }
    }

    if ((ch === '*' || ch === '+' || ch === '?') && rawPattern[i + 1] === '+') {
      issues.push({
        kind: 'possessive_quantifier',
        token: `${ch}+`,
        offset: i,
        unsupportedTargets: ['duckdb', 'opensearch_dsl'],
        detail: `Possessive quantifier '${ch}+' is unsupported in RE2 (DuckDB) and Lucene DFA (OpenSearch)`,
      });
      i += 1;
      continue;
    }

    if (ch === '}' && rawPattern[i + 1] === '+' && isPrecededByBraceQuantifier(rawPattern, i)) {
      issues.push({
        kind: 'possessive_quantifier',
        token: '}+',
        offset: i,
        unsupportedTargets: ['duckdb', 'opensearch_dsl'],
        detail: `Possessive quantifier '}+' is unsupported in RE2 (DuckDB) and Lucene DFA (OpenSearch)`,
      });
      i += 1;
      continue;
    }
  }

  const re2Compatible = !issues.some((iss) => iss.unsupportedTargets.includes('duckdb'));
  const luceneCompatible = !issues.some((iss) => iss.unsupportedTargets.includes('opensearch_dsl'));

  return {
    pattern: rawPattern,
    re2Compatible,
    luceneCompatible,
    issues,
  };
}

/**
 * Enforces engine regex compatibility for `duckdb` (RE2) or `opensearch_dsl` (Lucene DFA), throwing
 * {@link SigmaError} (`ERR_SIGMA_REGEX_UNSUPPORTED_RE2` / `ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE`) on unsupported constructs.
 */
export function assertRegexEngineCompatibility(
  rawPattern: string,
  target: SigmaTargetDialect,
): RegexCompatibilityReport {
  if (rawPattern.length > MAX_SIGMA_REGEX_PATTERN_LENGTH) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
      `Regex pattern exceeds maximum safe length (${MAX_SIGMA_REGEX_PATTERN_LENGTH})`,
    );
  }
  const report = inspectRegexCompatibility(rawPattern);
  if (target === 'duckdb' && !report.re2Compatible) {
    const details = report.issues
      .filter((iss) => iss.unsupportedTargets.includes('duckdb'))
      .map((iss) => `${iss.token}@${iss.offset} (${iss.kind})`)
      .join(', ');
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_UNSUPPORTED_RE2,
      `Regex '${rawPattern}' contains PCRE features unsupported by DuckDB RE2: ${details}`,
    );
  }
  if (target === 'opensearch_dsl' && !report.luceneCompatible) {
    const details = report.issues
      .filter((iss) => iss.unsupportedTargets.includes('opensearch_dsl'))
      .map((iss) => `${iss.token}@${iss.offset} (${iss.kind})`)
      .join(', ');
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE,
      `Regex '${rawPattern}' contains PCRE features unsupported by OpenSearch Lucene regexp: ${details}`,
    );
  }
  return report;
}
