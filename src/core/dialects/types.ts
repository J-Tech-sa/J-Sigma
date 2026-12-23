// SPDX-License-Identifier: Apache-2.0
/**
 * Shared Types & Registration Helper for Pluggable Sigma Dialect Translators.
 */

import type { ConditionAst } from '../condition-parser.js';
import { SIGMA_ERROR_CODES, SigmaError } from '../errors.js';
import type { WildcardToken } from '../modifiers.js';
import type { NormalizedLogsource, SigmaSchemaRegistry } from '../ocsf-mapper.js';
import type { SigmaResolvedFieldTarget } from '../schema-registry.js';
import type { SigmaDetectionRule, SigmaRuleLevel, SigmaScalar } from '../schema.js';

/**
 * Execution context supplied to {@link SigmaDialectPlugin.compileDetectionRule}.
 */
export interface SigmaDialectPluginContext {
  readonly rule: SigmaDetectionRule;
  readonly conditionAst: ConditionAst;
  readonly logsource: NormalizedLogsource;
  readonly schemaRegistry?: SigmaSchemaRegistry | undefined;
  readonly tableName: string;
  readonly indexName: string;
  readonly keywordColumns: readonly string[];
}

/**
 * Compiled query string, bind parameters, and field references returned by {@link SigmaDialectPlugin.compileDetectionRule}.
 */
export interface SigmaDialectPluginOutput {
  readonly query: string;
  readonly params: readonly SigmaScalar[];
  readonly referencedFields: readonly string[];
  readonly metadata?: Readonly<Record<string, unknown>> | undefined;
}

/**
 * Custom or built-in SIEM dialect translator plugin registered via {@link defineSigmaDialectPlugin}.
 */
export interface SigmaDialectPlugin {
  readonly id: string;
  readonly displayName: string;
  readonly queryLanguage: string;
  compileDetectionRule(ctx: SigmaDialectPluginContext): SigmaDialectPluginOutput;
}

/**
 * Options passed to {@link compileSigmaRuleWithPlugin} for schema mapping and target table/index naming.
 */
export interface SigmaCompileWithPluginOptions {
  readonly schemaRegistry?: SigmaSchemaRegistry | undefined;
  readonly tableName?: string | undefined;
  readonly indexName?: string | undefined;
}

/**
 * Result returned by {@link compileSigmaRuleWithPlugin}, carrying compiled query text or fail-closed `errors`.
 */
export interface SigmaDialectPluginCompileResult {
  readonly valid: boolean;
  readonly dialectId: string;
  readonly queryLanguage: string;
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
  readonly query: string;
  readonly params: readonly SigmaScalar[];
  readonly paramCount: number;
  readonly referencedFields: readonly string[];
  readonly logsource: NormalizedLogsource;
  readonly metadata?: Readonly<Record<string, unknown>> | undefined;
  readonly errors: readonly string[];
}

/**
 * Validates and registers a custom {@link SigmaDialectPlugin}, throwing {@link SigmaError} (`ERR_SIGMA_PLUGIN_INVALID`) on malformed plugins.
 */
export function defineSigmaDialectPlugin(plugin: SigmaDialectPlugin): SigmaDialectPlugin {
  if (!plugin || typeof plugin.id !== 'string' || !/^[a-z0-9][a-z0-9_-]*$/i.test(plugin.id)) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_PLUGIN_INVALID,
      `Invalid dialect plugin id '${plugin?.id ?? ''}'`,
    );
  }
  if (typeof plugin.compileDetectionRule !== 'function') {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_PLUGIN_INVALID,
      `Plugin '${plugin.id}' must define compileDetectionRule()`,
    );
  }
  return plugin;
}

/**
 * Normalized scalar match descriptor produced during dialect plugin lowering.
 */
export interface DialectScalarPattern {
  readonly kind: 'exists' | 'null' | 'cmp' | 'cidr' | 'regex' | 'string' | 'number';
  readonly cmpOp?: '>' | '>=' | '<' | '<=';
  readonly value: SigmaScalar;
  readonly tokens?: readonly WildcardToken[];
  readonly literalString?: string;
  readonly hasWildcard?: boolean;
  readonly contains?: boolean;
  readonly startswith?: boolean;
  readonly endswith?: boolean;
  readonly cased?: boolean;
  readonly regexPattern?: string;
  readonly regexFlags?: string;
}

/**
 * Renderer callbacks passed to {@link compileRuleToDialectQuery} to translate Sigma AST predicates into a target SIEM syntax.
 */
export interface DialectFieldRenderConfig {
  readonly renderFieldExpr?: ((target: SigmaResolvedFieldTarget) => string) | undefined;
  readonly renderExists: (target: SigmaResolvedFieldTarget, wantPresent: boolean) => string;
  readonly renderNull: (target: SigmaResolvedFieldTarget, wantNull: boolean) => string;
  readonly renderCmp: (
    target: SigmaResolvedFieldTarget,
    op: '>' | '>=' | '<' | '<=',
    value: string | number,
    params: SigmaScalar[],
  ) => string;
  readonly renderCidr: (target: SigmaResolvedFieldTarget, cidr: string, params: SigmaScalar[]) => string;
  readonly renderRegex: (
    target: SigmaResolvedFieldTarget,
    pattern: string,
    flags: string,
    params: SigmaScalar[],
  ) => string;
  readonly renderStringMatch: (
    target: SigmaResolvedFieldTarget,
    info: {
      readonly value: string;
      readonly tokens: readonly WildcardToken[];
      readonly literalString: string;
      readonly hasWildcard: boolean;
      readonly contains: boolean;
      readonly startswith: boolean;
      readonly endswith: boolean;
      readonly cased: boolean;
    },
    params: SigmaScalar[],
  ) => string;
  readonly renderNumberEq: (target: SigmaResolvedFieldTarget, value: number, params: SigmaScalar[]) => string;
  readonly renderNot: (expr: string, nullSafeTarget?: SigmaResolvedFieldTarget) => string;
  readonly joinAnd: (parts: readonly string[]) => string;
  readonly joinOr: (parts: readonly string[]) => string;
  readonly renderQuantifierAtLeast: (parts: readonly string[], count: number, params: SigmaScalar[]) => string;
  readonly renderKeywordSearch: (
    keyword: string,
    keywordColumns: readonly string[],
    params: SigmaScalar[],
  ) => string;
}

/**
 * Configuration options accepted by {@link createSqlDialectHooks} to build a reusable SQL
 * {@link DialectFieldRenderConfig} for custom SIEM or SQL dialect plugins.
 */
export interface SqlDialectHooksOptions {
  /** Formats a 1-based positional bind parameter placeholder (defaults to `() => '?'`). */
  readonly placeholder?: ((index1Based: number) => string) | undefined;
  /** Formats a resolved OCSF column or unmapped attribute expression (defaults to `t.column` or `${t.column}->>'${key}'`). */
  readonly formatField?: ((target: SigmaResolvedFieldTarget) => string) | undefined;
  /** Case-insensitive SQL LIKE operator (defaults to `'ILIKE'`). */
  readonly ilikeOperator?: string | undefined;
  /** Trailing SQL LIKE escape clause (defaults to `" ESCAPE '\\'"`). */
  readonly likeEscapeClause?: string | undefined;
  /** Renders case-insensitive equality when wildcards are absent (defaults to `LOWER(f) = LOWER(ph)`). */
  readonly caseInsensitiveEquals?: ((fieldExpr: string, placeholder: string) => string) | undefined;
  /** Optional custom CIDR predicate renderer replacing the parameterized `CIDR_MATCH(f, ph)` default. */
  readonly renderCidr?: DialectFieldRenderConfig['renderCidr'] | undefined;
  /** Optional custom regex predicate renderer replacing the parameterized `REGEXP_LIKE(f, ph)` default. */
  readonly renderRegex?: DialectFieldRenderConfig['renderRegex'] | undefined;
  /** Optional partial {@link DialectFieldRenderConfig} overrides merged on top of generated SQL hooks. */
  readonly overrides?: Partial<DialectFieldRenderConfig> | undefined;
}
