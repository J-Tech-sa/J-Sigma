// SPDX-License-Identifier: Apache-2.0
/**
 * Public YAML-to-SQL / OpenSearch DSL Compilation Entrypoints for `@j-tech-sa/sigma`.
 */

import {
  compileSigmaRuleWithPlugin,
  defineSigmaDialectPlugin,
  type SigmaDialectPlugin,
  type SigmaDialectPluginCompileResult,
} from '../dialect-plugin.js';
import { SIGMA_ERROR_CODES, SigmaError } from '../errors.js';
import { parseValidatedSingleEventRule } from '../lowering.js';
import type { SigmaTargetDialect, SqlDialect } from '../modifiers.js';
import { assertSafeSqlIdentifier, type SigmaSchemaRegistry } from '../ocsf-mapper.js';
import { getBuiltinDialectPlugin } from '../plugins/index.js';
import { compileValidatedDetectionRule, resolveTargetDialects } from './sql-compiler.js';
import type {
  CompiledSigmaRule,
  CompileSigmaOptions,
  CompileSigmaUnifiedOptions,
  UnifiedCompiledSigmaRule,
} from './types.js';

/**
 * Compiles a single-event Sigma YAML string into parameterized `sqlite`/`duckdb` SQL or scriptless `opensearch_dsl` JSON.
 * Fails closed without throwing, returning `valid: false` and `ERR_SIGMA_*` codes in `errors`.
 */
export function compileSigmaRule(
  sigmaYaml: string,
  options: CompileSigmaOptions = {},
): CompiledSigmaRule {
  const rawTargetDialect =
    options.targetDialect !== undefined
      ? options.targetDialect
      : options.dialect !== undefined
        ? options.dialect
        : 'sqlite';
  const targetDialect = rawTargetDialect as SigmaTargetDialect;
  const rawTableName = options.tableName ?? 'ocsf_events';
  let title = '';
  let ruleId = '';

  try {
    resolveTargetDialects(options);
    const safeTable = assertSafeSqlIdentifier(rawTableName, 'tableName');
    const validated = parseValidatedSingleEventRule(sigmaYaml, 'core', (t, id) => {
      title = t;
      ruleId = id;
    });
    return compileValidatedDetectionRule(validated, {
      ...options,
      targetDialect,
      tableName: safeTable,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      valid: false,
      dialect: targetDialect,
      targetDialect,
      tableName: rawTableName,
      sql: '',
      whereClause: '',
      params: [],
      paramCount: 0,
      referencedColumns: [],
      referencedFields: [],
      ocsfClassUid: 1000,
      logsource: { ocsfClassUid: 1000 },
      title,
      ruleId,
      isCorrelation: false,
      errors: [msg],
    };
  }
}

/**
 * Compiles a single-event Sigma YAML string into parameterized SQL for `sqlite` or `duckdb`.
 */
export function compileSigmaRuleToSql(
  sigmaYaml: string,
  options: CompileSigmaOptions,
): CompiledSigmaRule {
  return compileSigmaRule(sigmaYaml, options);
}

/**
 * Compiles a single-event Sigma YAML string into scriptless OpenSearch Query DSL JSON with SQL fallback metadata.
 */
export function compileSigmaRuleToOpenSearchDsl(
  sigmaYaml: string,
  sqlFallbackDialect: SqlDialect = 'duckdb',
  schemaRegistry?: SigmaSchemaRegistry,
): CompiledSigmaRule {
  return compileSigmaRule(sigmaYaml, {
    targetDialect: 'opensearch_dsl',
    sqlFallbackDialect,
    ...(schemaRegistry ? { schemaRegistry } : {}),
  });
}

function buildUnifiedFailure(
  kind: 'core' | 'plugin',
  dialect: string,
  errors: readonly string[],
  pluginResult?: SigmaDialectPluginCompileResult,
): UnifiedCompiledSigmaRule {
  return {
    kind,
    valid: false,
    dialect,
    query: '',
    params: [],
    paramCount: 0,
    referencedFields: [],
    logsource: { ocsfClassUid: 1000 },
    title: pluginResult?.title ?? '',
    ruleId: pluginResult?.ruleId ?? '',
    isCorrelation: false,
    errors,
    ...(pluginResult !== undefined ? { pluginResult } : {}),
  };
}

function compileUnifiedWithPlugin(
  sigmaYaml: string,
  plugin: SigmaDialectPlugin,
  options: CompileSigmaUnifiedOptions,
): UnifiedCompiledSigmaRule {
  const pluginRes = compileSigmaRuleWithPlugin(sigmaYaml, plugin, {
    ...(options.schemaRegistry !== undefined ? { schemaRegistry: options.schemaRegistry } : {}),
    ...(options.tableName !== undefined ? { tableName: options.tableName } : {}),
    ...(options.indexName !== undefined ? { indexName: options.indexName } : {}),
  });

  if (!pluginRes.valid) {
    return {
      kind: 'plugin',
      valid: false,
      dialect: pluginRes.dialectId,
      query: pluginRes.query,
      params: pluginRes.params,
      paramCount: pluginRes.paramCount,
      referencedFields: pluginRes.referencedFields,
      logsource: pluginRes.logsource,
      title: pluginRes.title,
      ruleId: pluginRes.ruleId,
      isCorrelation: false,
      errors: pluginRes.errors,
      pluginResult: pluginRes,
      ...(pluginRes.metadata !== undefined ? { metadata: pluginRes.metadata } : {}),
    };
  }

  const regexCheck = compileSigmaRule(sigmaYaml, {
    targetDialect: 'sqlite',
    ...(options.schemaRegistry !== undefined ? { schemaRegistry: options.schemaRegistry } : {}),
    ...(options.strictRegexCompatibility !== undefined
      ? { strictRegexCompatibility: options.strictRegexCompatibility }
      : {}),
  });

  const strictFailed = Boolean(options.strictRegexCompatibility && !regexCheck.valid);
  return {
    kind: 'plugin',
    valid: !strictFailed,
    dialect: pluginRes.dialectId,
    query: strictFailed ? '' : pluginRes.query,
    params: strictFailed ? [] : pluginRes.params,
    paramCount: strictFailed ? 0 : pluginRes.paramCount,
    referencedFields: strictFailed ? [] : pluginRes.referencedFields,
    logsource: pluginRes.logsource,
    title: pluginRes.title,
    ruleId: pluginRes.ruleId,
    isCorrelation: false,
    errors: strictFailed ? regexCheck.errors : pluginRes.errors,
    pluginResult: pluginRes,
    ...(regexCheck.regexCompatibilityWarnings !== undefined
      ? { regexCompatibilityWarnings: regexCheck.regexCompatibilityWarnings }
      : {}),
    ...(pluginRes.metadata !== undefined ? { metadata: pluginRes.metadata } : {}),
  };
}

/**
 * Compiles a single-event Sigma YAML rule across any built-in core dialect (`sqlite`, `duckdb`, `opensearch_dsl`),
 * built-in SIEM dialect (`splunk_spl`, `sentinel_kql`, `qradar_aql`), or custom {@link SigmaDialectPlugin}.
 * Fails closed without throwing, returning `valid: false` and `ERR_SIGMA_*` codes in `errors`.
 */
export function compileSigma(
  sigmaYaml: string,
  options: CompileSigmaUnifiedOptions = {},
): UnifiedCompiledSigmaRule {
  const dialectSpec =
    options.targetDialect !== undefined
      ? options.targetDialect
      : options.dialect !== undefined
        ? options.dialect
        : 'sqlite';

  if (typeof dialectSpec === 'string') {
    const normalized = dialectSpec.trim().toLowerCase();
    if (
      normalized === 'sqlite' ||
      normalized === 'duckdb' ||
      normalized === 'opensearch_dsl'
    ) {
      const coreRes = compileSigmaRule(sigmaYaml, {
        targetDialect: normalized,
        ...(options.sqlFallbackDialect !== undefined
          ? { sqlFallbackDialect: options.sqlFallbackDialect }
          : {}),
        ...(options.tableName !== undefined ? { tableName: options.tableName } : {}),
        ...(options.strictRegexCompatibility !== undefined
          ? { strictRegexCompatibility: options.strictRegexCompatibility }
          : {}),
        ...(options.schemaRegistry !== undefined ? { schemaRegistry: options.schemaRegistry } : {}),
      });
      return {
        kind: 'core',
        valid: coreRes.valid,
        dialect: coreRes.dialect,
        query:
          coreRes.dialect === 'opensearch_dsl'
            ? (coreRes.compiledQueryJson ?? { match_none: {} })
            : coreRes.sql,
        params: coreRes.params,
        paramCount: coreRes.paramCount,
        referencedFields: coreRes.referencedFields ?? coreRes.referencedColumns,
        logsource: coreRes.logsource,
        title: coreRes.title,
        ruleId: coreRes.ruleId,
        isCorrelation: false,
        errors: coreRes.errors,
        coreResult: coreRes,
        ...(coreRes.regexCompatibilityWarnings !== undefined
          ? { regexCompatibilityWarnings: coreRes.regexCompatibilityWarnings }
          : {}),
      };
    }

    const builtinPlugin = getBuiltinDialectPlugin(normalized);
    if (!builtinPlugin) {
      return buildUnifiedFailure('plugin', normalized || dialectSpec, [
        new SigmaError(
          SIGMA_ERROR_CODES.ERR_SIGMA_DIALECT_MISMATCH,
          `Unsupported dialect '${dialectSpec}'; expected 'sqlite', 'duckdb', 'opensearch_dsl', 'splunk_spl', 'sentinel_kql', 'qradar_aql', or a SigmaDialectPlugin`,
        ).message,
      ]);
    }
    return compileUnifiedWithPlugin(sigmaYaml, builtinPlugin, options);
  }

  if (dialectSpec !== null && typeof dialectSpec === 'object') {
    let validatedPlugin: SigmaDialectPlugin;
    try {
      validatedPlugin = defineSigmaDialectPlugin(dialectSpec);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const rawId =
        typeof (dialectSpec as { id?: unknown }).id === 'string'
          ? (dialectSpec as { id: string }).id
          : '';
      return buildUnifiedFailure('plugin', rawId, [msg]);
    }
    return compileUnifiedWithPlugin(sigmaYaml, validatedPlugin, options);
  }

  return buildUnifiedFailure('core', String(dialectSpec), [
    new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_DIALECT_MISMATCH,
      `Unsupported dialect '${String(dialectSpec)}'; expected a dialect string or SigmaDialectPlugin`,
    ).message,
  ]);
}
