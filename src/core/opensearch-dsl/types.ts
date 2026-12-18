// SPDX-License-Identifier: Apache-2.0
/**
 * Public Type Contracts for the OpenSearch Query DSL Compiler, Regex Compatibility Checker & Evaluator.
 */

import type { SigmaTargetDialect } from '../modifiers.js';

/**
 * Parameterized, strictly scriptless OpenSearch Query DSL JSON node (`0` Painless scripts).
 */
export type OpenSearchDslQuery = Record<string, unknown>;

/**
 * Output produced by {@link compileValidatedDetectionRuleToOpenSearchDsl}.
 */
export interface OpenSearchCompileResult {
  readonly compiledQueryJson: OpenSearchDslQuery;
  readonly paramCount: number;
  readonly referencedColumns: readonly string[];
  readonly referencedFields: readonly string[];
}

/**
 * PCRE regular-expression construct identifier flagged by RE2/Lucene portability checks.
 */
export type RegexUnsupportedFeatureKind =
  | 'lookahead_positive'
  | 'lookahead_negative'
  | 'lookbehind_positive'
  | 'lookbehind_negative'
  | 'numeric_backreference'
  | 'named_backreference'
  | 'subroutine_or_recursion'
  | 'possessive_quantifier'
  | 'atomic_group'
  | 'conditional_group'
  | 'word_boundary'
  | 'extended_mode_flag'
  | 're2_quantifier_limit';

/**
 * Individual RE2 or OpenSearch Lucene compatibility diagnostic produced by {@link inspectRegexCompatibility}.
 */
export interface RegexCompatibilityIssue {
  readonly kind: RegexUnsupportedFeatureKind;
  readonly token: string;
  readonly offset: number;
  readonly unsupportedTargets: readonly ('duckdb' | 'opensearch_dsl')[];
  readonly detail: string;
}

/**
 * Aggregated regex portability report across DuckDB (RE2) and OpenSearch (Lucene DFA) targets.
 */
export interface RegexCompatibilityReport {
  readonly pattern: string;
  readonly re2Compatible: boolean;
  readonly luceneCompatible: boolean;
  readonly issues: readonly RegexCompatibilityIssue[];
}

/**
 * Options controlling field/IP lookup and regex caching in {@link evaluateOpenSearchDslOnEvent}.
 */
export interface OpenSearchDslEvalOptions {
  readonly ipColumns?: ReadonlySet<string> | undefined;
  readonly unmappedPrefix?: string | undefined;
  readonly regexCache?: Map<string, RegExp> | undefined;
}

/**
 * Evaluatable rule contract accepted by {@link InMemoryOpenSearchDslEngine}.
 *
 * Includes a neutral External Evaluator Extension Seam (`isCorrelation`,
 * `correlationPlan`, `evaluateCorrelationInMemory`) so downstream callers can
 * pass external multi-event evaluation plans without altering `@j-tech-sa/sigma`'s
 * single-event compilation scope.
 */
export interface DslEvaluatableRule {
  readonly valid: boolean;
  readonly ruleId: string;
  readonly title: string;
  /**
   * External Evaluator Extension Seam: identifies a rule produced by an external
   * multi-event compiler (`false` for all rules compiled by `@j-tech-sa/sigma`).
   */
  readonly isCorrelation?: boolean;
  readonly compiledQueryJson?: OpenSearchDslQuery | undefined;
  /**
   * External Evaluator Extension Seam: opaque query or execution plan passed through
   * to an injected `correlationEvaluator` callback when `isCorrelation === true`.
   */
  readonly correlationPlan?: unknown;
  /**
   * External Evaluator Extension Seam: optional rule-level evaluator callback invoked
   * by `InMemoryOpenSearchDslEngine.evaluateRule` when `isCorrelation === true`.
   */
  readonly evaluateCorrelationInMemory?: (
    events: readonly Record<string, unknown>[],
  ) => ReadonlyArray<Record<string, unknown>>;
  readonly errors: readonly string[];
}

/**
 * Result returned by `InMemoryOpenSearchDslEngine.evaluateRule`.
 */
export interface DslRuleEvalResult {
  readonly ruleId: string;
  readonly title: string;
  readonly matchedCount: number;
  readonly matchedEventUids: readonly string[];
  readonly rows: ReadonlyArray<Record<string, unknown>>;
  readonly elapsedMs: number;
}

/**
 * Batch evaluation summary returned by `InMemoryOpenSearchDslEngine.evaluateBatch`.
 */
export interface DslBatchEvalResult {
  readonly dialect: SigmaTargetDialect;
  readonly totalEvents: number;
  readonly totalRules: number;
  readonly elapsedMs: number;
  readonly eventsPerSec: number;
  readonly matchesByRuleId: Readonly<Record<string, readonly string[]>>;
  /**
   * External Evaluator Extension Seam: populated only when an external
   * multi-event rule evaluator supplies aggregated rows for rules with
   * `isCorrelation === true`. Single-event core leaves this map empty.
   */
  readonly correlationRowsByRuleId: Readonly<Record<string, ReadonlyArray<Record<string, unknown>>>>;
}
