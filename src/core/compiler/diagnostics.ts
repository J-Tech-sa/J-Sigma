// SPDX-License-Identifier: Apache-2.0
/**
 * Null-Predicate AST Collection & Regex Engine Compatibility Diagnostics for Sigma Rules.
 */

import {
  isFieldlessModifierKey,
  parseFieldAndModifiers,
  parseFieldlessModifiers,
  type SigmaTargetDialect,
} from '../modifiers.js';
import {
  assertRegexEngineCompatibility,
  inspectRegexCompatibility,
} from '../opensearch-dsl/regex-compat.js';
import type { RegexCompatibilityIssue, RegexCompatibilityReport } from '../opensearch-dsl/types.js';
import type { SigmaSchemaRegistry } from '../schema-registry.js';
import type {
  SigmaDetectionRule,
  SigmaSelectionMap,
  SigmaSelectionValue,
} from '../schema.js';
import type { NullPredicateAstIssue } from './types.js';

/**
 * Extracts normalized selection maps from a single-map or list-of-maps Sigma selection value.
 */
export function extractSelectionMaps(selectionValue: SigmaSelectionValue): readonly SigmaSelectionMap[] {
  if (!Array.isArray(selectionValue)) {
    return [selectionValue as SigmaSelectionMap];
  }
  if (selectionValue.length === 0) return [];
  const first = selectionValue[0];
  if (first !== null && typeof first === 'object') {
    return selectionValue as readonly SigmaSelectionMap[];
  }
  return [];
}

/**
 * Collects field predicates in a detection rule that explicitly match `null` or `|exists: false`.
 */
export function collectNullPredicateAstIssues(
  rule: SigmaDetectionRule,
  schemaRegistry?: SigmaSchemaRegistry,
): NullPredicateAstIssue[] {
  const issues: NullPredicateAstIssue[] = [];
  for (const [selName, selVal] of Object.entries(rule.detection)) {
    if (selName === 'condition' || selName === 'timeframe') continue;
    const maps = extractSelectionMaps(selVal as SigmaSelectionValue);
    for (const mapObj of maps) {
      for (const [rawKey, rawVal] of Object.entries(mapObj)) {
        if (isFieldlessModifierKey(rawKey)) continue;
        const { column, modifiers } = parseFieldAndModifiers(rawKey, schemaRegistry);
        const modSet = new Set(modifiers);
        const values = Array.isArray(rawVal) ? rawVal : [rawVal];

        if (modSet.has('exists')) {
          if (values.some((v) => v === false)) {
            issues.push({
              selectionName: selName,
              rawFieldKey: rawKey,
              ocsfColumn: column,
              kind: 'exists_false',
            });
          }
          if (modSet.has('neq') && values.some((v) => v === true)) {
            issues.push({
              selectionName: selName,
              rawFieldKey: rawKey,
              ocsfColumn: column,
              kind: 'exists_neq_true',
            });
          }
        }
        if (values.some((v) => v === null)) {
          issues.push({
            selectionName: selName,
            rawFieldKey: rawKey,
            ocsfColumn: column,
            kind: 'null_predicate',
          });
        }
      }
    }
  }
  return issues;
}

function checkDuckDbRe2Report(
  report: RegexCompatibilityReport,
  patternForCheck: string,
  deferredRe2LimitPatterns: string[],
): void {
  if (report.re2Compatible) return;
  const hasNonLimitDuckDbIssue = report.issues.some(
    (iss) =>
      iss.unsupportedTargets.includes('duckdb') &&
      iss.kind !== 're2_quantifier_limit',
  );
  if (hasNonLimitDuckDbIssue) {
    assertRegexEngineCompatibility(patternForCheck, 'duckdb');
  } else {
    deferredRe2LimitPatterns.push(patternForCheck);
  }
}

/**
 * Inspects all `|re` patterns in a Sigma detection rule for RE2 (DuckDB) and Lucene (OpenSearch) compatibility,
 * enforcing dialect guards and collecting warnings plus deferred `re2_quantifier_limit` patterns.
 */
export function inspectAndGuardRuleRegexes(
  rule: SigmaDetectionRule,
  targetDialect: SigmaTargetDialect,
  strictRegexCompatibility: boolean,
  schemaRegistry?: SigmaSchemaRegistry,
): { warnings: RegexCompatibilityIssue[]; deferredRe2LimitPatterns: string[] } {
  const warnings: RegexCompatibilityIssue[] = [];
  const deferredRe2LimitPatterns: string[] = [];
  for (const [selName, selVal] of Object.entries(rule.detection)) {
    if (selName === 'condition' || selName === 'timeframe') continue;
    const maps = extractSelectionMaps(selVal as SigmaSelectionValue);
    for (const mapObj of maps) {
      for (const [rawKey, rawVal] of Object.entries(mapObj)) {
        const modifiers = isFieldlessModifierKey(rawKey)
          ? parseFieldlessModifiers(rawKey)
          : parseFieldAndModifiers(rawKey, schemaRegistry).modifiers;
        const modSet = new Set(modifiers);
        if (!modSet.has('re')) continue;
        const inlineFlags = [
          modSet.has('i') ? 'i' : '',
          modSet.has('m') ? 'm' : '',
          modSet.has('s') ? 's' : '',
        ].join('');
        const values = Array.isArray(rawVal) ? rawVal : [rawVal];
        for (const v of values) {
          if (typeof v !== 'string') continue;
          const patternForCheck = inlineFlags ? `(?${inlineFlags})${v}` : v;
          if (targetDialect === 'opensearch_dsl') {
            assertRegexEngineCompatibility(patternForCheck, 'opensearch_dsl');
          } else if (targetDialect === 'duckdb') {
            const report = inspectRegexCompatibility(patternForCheck);
            checkDuckDbRe2Report(report, patternForCheck, deferredRe2LimitPatterns);
          } else {
            const report = inspectRegexCompatibility(patternForCheck);
            if (report.issues.length > 0) {
              warnings.push(...report.issues);
              if (strictRegexCompatibility) {
                checkDuckDbRe2Report(report, patternForCheck, deferredRe2LimitPatterns);
                if (!report.luceneCompatible) {
                  assertRegexEngineCompatibility(patternForCheck, 'opensearch_dsl');
                }
              }
            }
          }
        }
      }
    }
  }
  return { warnings, deferredRe2LimitPatterns };
}
