// SPDX-License-Identifier: Apache-2.0
/**
 * Shared Options, Diagnostics & Compiled Output Contracts for the Core Sigma Compiler.
 */

import type { SigmaDialectPlugin, SigmaDialectPluginCompileResult } from '../dialect-plugin.js';
import type { SigmaTargetDialect, SqlBindParam, SqlDialect } from '../modifiers.js';
import type { NormalizedLogsource } from '../ocsf-mapper.js';
import type { OpenSearchDslQuery, RegexCompatibilityIssue } from '../opensearch-dsl/types.js';
import type { SigmaSchemaRegistry } from '../schema-registry.js';
import type { SigmaRuleLevel, SigmaScalar } from '../schema.js';

/**
 * Configuration options for {@link compileSigmaRule} and {@link compileValidatedDetectionRule}.
 */
export interface CompileSigmaOptions {
  readonly dialect?: SigmaTargetDialect;
  readonly targetDialect?: SigmaTargetDialect;
  readonly sqlFallbackDialect?: SqlDialect;
  readonly tableName?: string;
  readonly strictRegexCompatibility?: boolean;
  readonly schemaRegistry?: SigmaSchemaRegistry;
}

/**
 * Classification of null or field-existence predicates identified by {@link collectNullPredicateAstIssues}.
 */
export type NullPredicateKind = 'exists_false' | 'exists_neq_true' | 'null_predicate';

/**
 * Diagnostic descriptor for a Sigma field selection using `null` or `|exists: false`.
 */
export interface NullPredicateAstIssue {
  readonly selectionName: string;
  readonly rawFieldKey: string;
  readonly ocsfColumn: string;
  readonly kind: NullPredicateKind;
}

/**
 * Structured output returned by {@link compileSigmaRule}, {@link compileSigmaRuleToSql},
 * and {@link compileSigmaRuleToOpenSearchDsl}.
 */
export interface CompiledSigmaRule {
  readonly valid: boolean;
  readonly dialect: SigmaTargetDialect;
  readonly targetDialect: SigmaTargetDialect;
  readonly sqlFallbackDialect?: SqlDialect | undefined;
  readonly tableName: string;
  readonly sql: string;
  readonly whereClause: string;
  readonly params: readonly SqlBindParam[];
  readonly detectionWhereClause?: string | undefined;
  readonly detectionParams?: readonly SqlBindParam[] | undefined;
  readonly compiledQueryJson?: OpenSearchDslQuery | undefined;
  readonly paramCount: number;
  readonly referencedColumns: readonly string[];
  readonly referencedFields?: readonly string[] | undefined;
  readonly ocsfClassUid: number;
  readonly logsource: NormalizedLogsource;
  readonly title: string;
  readonly ruleId: string;
  /** Optional frozen copy of validated Sigma rule `tags` (omitted when absent or invalid). */
  readonly tags?: readonly string[] | undefined;
  /** Optional validated Sigma rule severity `level` (omitted when absent or invalid). */
  readonly level?: SigmaRuleLevel | undefined;
  /** Active OCSF schema profile identifier used during compilation (when resolved). */
  readonly schemaProfileId?: string | undefined;
  /** Lowercase SHA-256 hex digest of the bounded input Sigma YAML source (when bounded). */
  readonly sourceSha256?: string | undefined;
  /**
   * External Evaluator Extension Seam: optional flag allowing external engines to
   * distinguish multi-event correlation outputs (`true`) from core single-event rules (`false`).
   */
  readonly isCorrelation?: boolean;
  readonly nullPredicateIssues?: readonly NullPredicateAstIssue[] | undefined;
  readonly regexCompatibilityWarnings?: readonly RegexCompatibilityIssue[] | undefined;
  readonly errors: readonly string[];
}

/**
 * Built-in SIEM dialect plugin identifiers supported by {@link compileSigma}.
 */
export type BuiltinPluginDialect = 'splunk_spl' | 'sentinel_kql' | 'qradar_aql';

/**
 * Target dialect string or custom plugin object accepted by {@link compileSigma}.
 */
export type SigmaDialectSpecifier =
  | SigmaTargetDialect
  | BuiltinPluginDialect
  | SigmaDialectPlugin;

/**
 * Configuration options accepted by the unified {@link compileSigma} compiler facade.
 */
export interface CompileSigmaUnifiedOptions {
  /** Target core dialect, built-in SIEM dialect ID, or custom {@link SigmaDialectPlugin} (defaults to `'sqlite'`). */
  readonly dialect?: SigmaDialectSpecifier | undefined;
  /** Explicit target dialect or plugin overriding {@link dialect} when both are specified. */
  readonly targetDialect?: SigmaDialectSpecifier | undefined;
  /** SQL fallback dialect paired with `'opensearch_dsl'` compilations (`'sqlite'` or `'duckdb'`). */
  readonly sqlFallbackDialect?: SqlDialect | undefined;
  /** Target OCSF SQL table identifier (defaults to `'ocsf_events'`). */
  readonly tableName?: string | undefined;
  /** Target SIEM index identifier for index-based plugins (defaults to `'ocsf_events'`). */
  readonly indexName?: string | undefined;
  /** When `true`, promotes RE2/Lucene regex compatibility warnings to fail-closed compilation errors. */
  readonly strictRegexCompatibility?: boolean | undefined;
  /** Custom {@link SigmaSchemaRegistry} controlling OCSF column mapping and unmapped attribute allowlists. */
  readonly schemaRegistry?: SigmaSchemaRegistry | undefined;
}

/**
 * Unified compilation output returned by {@link compileSigma} across core SQL/OpenSearch dialects
 * and built-in or custom SIEM {@link SigmaDialectPlugin} translators.
 */
export interface UnifiedCompiledSigmaRule {
  /** Distinguishes core SQL/DSL compilations (`'core'`) from dialect plugin translations (`'plugin'`). */
  readonly kind: 'core' | 'plugin';
  /** `true` when YAML parsing, schema validation, compilation, and strict regex checks succeeded. */
  readonly valid: boolean;
  /** Normalized target dialect identifier (e.g. `'sqlite'`, `'opensearch_dsl'`, `'splunk_spl'`, or custom plugin ID). */
  readonly dialect: string;
  /** Emitted query string (SQL or SIEM query) or scriptless {@link OpenSearchDslQuery} object. */
  readonly query: string | OpenSearchDslQuery;
  /** Ordered positional bind parameters matching placeholders in {@link query}. */
  readonly params: readonly SigmaScalar[];
  /** Total bind parameter count (or OpenSearch DSL parameter count). */
  readonly paramCount: number;
  /** Normalized OCSF columns or canonical unmapped fields referenced by the compiled rule. */
  readonly referencedFields: readonly string[];
  /** Normalized Sigma logsource paired with its mapped OCSF `class_uid`. */
  readonly logsource: NormalizedLogsource;
  /** Rule `title` parsed from YAML (or `''` on early failure). */
  readonly title: string;
  /** Rule `id`, `name`, or `title` parsed from YAML (or `''` on early failure). */
  readonly ruleId: string;
  /** Optional frozen copy of validated Sigma rule `tags` (omitted when absent or invalid). */
  readonly tags?: readonly string[] | undefined;
  /** Optional validated Sigma rule severity `level` (omitted when absent or invalid). */
  readonly level?: SigmaRuleLevel | undefined;
  /** Active OCSF schema profile identifier used during compilation (when resolved). */
  readonly schemaProfileId?: string | undefined;
  /** Lowercase SHA-256 hex digest of the bounded input Sigma YAML source (when bounded). */
  readonly sourceSha256?: string | undefined;
  /** Always `false` in pure single-event `@j-tech-sa/sigma` core compilation. */
  readonly isCorrelation: false;
  /** Fail-closed `ERR_SIGMA_*` diagnostics when {@link valid} is `false`. */
  readonly errors: readonly string[];
  /** Underlying core compiler result when {@link kind} is `'core'`. */
  readonly coreResult?: CompiledSigmaRule | undefined;
  /** Underlying plugin compiler result when {@link kind} is `'plugin'`. */
  readonly pluginResult?: SigmaDialectPluginCompileResult | undefined;
  /** Non-fatal RE2/Lucene regex compatibility warnings collected during compilation. */
  readonly regexCompatibilityWarnings?: readonly RegexCompatibilityIssue[] | undefined;
  /** Optional dialect-specific plugin metadata (such as resolved `tableName` or `indexName`). */
  readonly metadata?: Readonly<Record<string, unknown>> | undefined;
}
