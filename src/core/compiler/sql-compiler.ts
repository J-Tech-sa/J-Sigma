// SPDX-License-Identifier: Apache-2.0
/**
 * Core Validated Sigma Detection Rule Compiler (SQLite, DuckDB & OpenSearch Query DSL JSON).
 */

import { parseCondition } from '../condition-parser.js';
import { SIGMA_ERROR_CODES, SigmaError } from '../errors.js';
import { lowerConditionAst, resolveLogsourceFilterPlan } from '../lowering.js';
import {
  compileFieldConditionWithRegistry,
  compileFieldlessSqlCondition,
  isFieldlessModifierKey,
  joinFragmentsBalanced,
  type SigmaTargetDialect,
  type SqlBindParam,
  type SqlDialect,
  type SqlPredicateFragment,
  tokenizeSigmaWildcards,
  tokensToLikePattern,
} from '../modifiers.js';
import {
  assertSafeSqlIdentifier,
  DEFAULT_OCSF_EXTENDED_PROFILE,
  EXTENDED_KEYWORD_SEARCH_COLUMNS,
  normalizeLogsource,
  type SigmaSchemaRegistry,
} from '../ocsf-mapper.js';
import { compileValidatedDetectionRuleToOpenSearchDsl } from '../opensearch-dsl/query-compiler.js';
import { assertRegexEngineCompatibility } from '../opensearch-dsl/regex-compat.js';
import type { OpenSearchDslQuery } from '../opensearch-dsl/types.js';
import type {
  SigmaDetectionRule,
  SigmaScalar,
  SigmaSelectionMap,
  SigmaSelectionValue,
} from '../schema.js';
import {
  collectNullPredicateAstIssues,
  inspectAndGuardRuleRegexes,
} from './diagnostics.js';
import type { CompiledSigmaRule, CompileSigmaOptions } from './types.js';

function compileSelectionMap(
  mapObj: SigmaSelectionMap,
  dialect: SqlDialect,
  referencedColumns: Set<string>,
  referencedFields: Set<string>,
  keywordColumns: readonly string[],
  schemaRegistry?: SigmaSchemaRegistry,
): SqlPredicateFragment {
  const entries = Object.entries(mapObj);
  if (entries.length === 0) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_EMPTY_SELECTION_MAP,
      'Selection object must contain at least one field',
    );
  }
  const parts: SqlPredicateFragment[] = [];
  for (const [rawKey, rawVal] of entries) {
    if (isFieldlessModifierKey(rawKey)) {
      const fragment = compileFieldlessSqlCondition(rawKey, rawVal, dialect, keywordColumns);
      for (const col of keywordColumns) {
        referencedColumns.add(col);
        referencedFields.add(col);
      }
      parts.push(fragment);
      continue;
    }
    const { column, target, fragment } = compileFieldConditionWithRegistry(
      rawKey,
      rawVal,
      dialect,
      schemaRegistry,
    );
    referencedColumns.add(target.column);
    referencedFields.add(column);
    parts.push(fragment);
  }
  return joinFragmentsBalanced(parts, ' AND ');
}

function compileKeywordItem(
  scalar: SigmaScalar,
  dialect: SqlDialect,
  referencedColumns: Set<string>,
  referencedFields: Set<string>,
  keywordColumns: readonly string[],
): SqlPredicateFragment {
  if (scalar === null) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_NULL_KEYWORD,
      'Keyword search list cannot contain null',
    );
  }
  const { tokens } = tokenizeSigmaWildcards(String(scalar));
  const pattern = tokensToLikePattern(tokens, true, true);
  const op = dialect === 'sqlite' ? "LIKE ? ESCAPE '\\'" : "ILIKE ? ESCAPE '\\'";

  const clauses: string[] = [];
  const params: SqlBindParam[] = [];
  for (const col of keywordColumns) {
    referencedColumns.add(col);
    referencedFields.add(col);
    clauses.push(`${col} ${op}`);
    params.push(pattern);
  }
  return {
    sql: `(${clauses.join(' OR ')})`,
    params,
  };
}

function compileSelectionValue(
  selectionValue: SigmaSelectionValue,
  dialect: SqlDialect,
  referencedColumns: Set<string>,
  referencedFields: Set<string>,
  keywordColumns: readonly string[],
  schemaRegistry?: SigmaSchemaRegistry,
): SqlPredicateFragment {
  if (!Array.isArray(selectionValue)) {
    return compileSelectionMap(
      selectionValue as SigmaSelectionMap,
      dialect,
      referencedColumns,
      referencedFields,
      keywordColumns,
      schemaRegistry,
    );
  }

  if (selectionValue.length === 0) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_EMPTY_SELECTION_LIST,
      'Selection array cannot be empty',
    );
  }

  const first = selectionValue[0];
  if (first !== null && typeof first === 'object') {
    const mapParts = (selectionValue as readonly SigmaSelectionMap[]).map((m) =>
      compileSelectionMap(
        m,
        dialect,
        referencedColumns,
        referencedFields,
        keywordColumns,
        schemaRegistry,
      ),
    );
    return joinFragmentsBalanced(mapParts, ' OR ');
  }

  const kwParts = (selectionValue as readonly SigmaScalar[]).map((s) =>
    compileKeywordItem(s, dialect, referencedColumns, referencedFields, keywordColumns),
  );
  return joinFragmentsBalanced(kwParts, ' OR ');
}

/**
 * Validates and resolves the primary {@link SigmaTargetDialect} and SQL fallback {@link SqlDialect}
 * from compilation options.
 */
export function resolveTargetDialects(options: CompileSigmaOptions): {
  targetDialect: SigmaTargetDialect;
  sqlDialect: SqlDialect;
} {
  const rawTargetDialect =
    options.targetDialect !== undefined
      ? options.targetDialect
      : options.dialect !== undefined
        ? options.dialect
        : 'sqlite';
  if (
    rawTargetDialect !== 'sqlite' &&
    rawTargetDialect !== 'duckdb' &&
    rawTargetDialect !== 'opensearch_dsl'
  ) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_DIALECT_MISMATCH,
      `Unsupported targetDialect '${String(rawTargetDialect)}'; expected 'sqlite', 'duckdb', or 'opensearch_dsl'`,
    );
  }
  if (
    options.sqlFallbackDialect !== undefined &&
    options.sqlFallbackDialect !== 'sqlite' &&
    options.sqlFallbackDialect !== 'duckdb'
  ) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_DIALECT_MISMATCH,
      `Unsupported sqlFallbackDialect '${String(options.sqlFallbackDialect)}'; expected 'sqlite' or 'duckdb'`,
    );
  }
  const sqlDialect: SqlDialect =
    rawTargetDialect === 'opensearch_dsl'
      ? (options.sqlFallbackDialect ?? 'duckdb')
      : rawTargetDialect;
  return { targetDialect: rawTargetDialect, sqlDialect };
}

/**
 * Compiles an already-validated {@link SigmaDetectionRule} AST into parameterized SQL or OpenSearch Query DSL JSON.
 */
export function compileValidatedDetectionRule(
  rule: SigmaDetectionRule,
  options: CompileSigmaOptions,
): CompiledSigmaRule {
  return compileValidatedDetectionRuleInternal(rule, options);
}

/**
 * Internal counterpart to {@link compileValidatedDetectionRule} accepting an optional precomputed source SHA-256 digest.
 */
export function compileValidatedDetectionRuleInternal(
  rule: SigmaDetectionRule,
  options: CompileSigmaOptions,
  sourceSha256?: string,
): CompiledSigmaRule {
  const { targetDialect, sqlDialect } = resolveTargetDialects(options);
  const tableName = assertSafeSqlIdentifier(options.tableName ?? 'ocsf_events', 'tableName');
  const schemaRegistry = options.schemaRegistry;

  const nullPredicateIssues = collectNullPredicateAstIssues(rule, schemaRegistry);
  const {
    warnings: regexCompatibilityWarnings,
    deferredRe2LimitPatterns,
  } = inspectAndGuardRuleRegexes(
    rule,
    targetDialect,
    Boolean(options.strictRegexCompatibility),
    schemaRegistry,
  );
  const logsource = normalizeLogsource(rule.logsource);
  const referencedColumns = new Set<string>();
  const referencedFields = new Set<string>();
  const profile = schemaRegistry?.getProfile();
  const keywordColumns =
    profile?.keywordSearchColumns ?? EXTENDED_KEYWORD_SEARCH_COLUMNS;

  const whereParts: SqlPredicateFragment[] = [];
  let subcategoryGuard: SqlPredicateFragment | undefined;

  const lsPlan = resolveLogsourceFilterPlan(logsource, profile);
  if (!lsPlan.omitted) {
    if (lsPlan.product) {
      referencedColumns.add(lsPlan.product.column);
      referencedFields.add(lsPlan.product.column);
      whereParts.push({
        sql: `${lsPlan.product.column} = ?`,
        params: [lsPlan.product.value],
      });
    }

    if (lsPlan.categoryFilter) {
      const cf = lsPlan.categoryFilter;
      switch (cf.kind) {
        case 'exact':
          referencedColumns.add(cf.column);
          referencedFields.add(cf.column);
          whereParts.push({
            sql: `${cf.column} = ?`,
            params: [cf.value],
          });
          break;
        case 'category_or_raw':
          referencedColumns.add(cf.column);
          referencedFields.add(cf.column);
          whereParts.push({
            sql: `(${cf.column} = ? OR ${cf.column} = ?)`,
            params: [cf.category, cf.rawCategory],
          });
          break;
        case 'subcategory_with_codes': {
          referencedColumns.add(cf.categoryColumn);
          referencedFields.add(cf.categoryColumn);
          referencedColumns.add(cf.eventCodeColumn);
          referencedFields.add(cf.eventCodeColumn);
          const placeholders = cf.eventCodes.map(() => '?').join(', ');
          subcategoryGuard = {
            sql: `((${cf.categoryColumn} = ? AND ${cf.eventCodeColumn} IN (${placeholders})) OR ${cf.categoryColumn} = ?)`,
            params: [cf.category, ...cf.eventCodes, cf.rawCategory],
          };
          whereParts.push(subcategoryGuard);
          break;
        }
        case 'event_codes_only': {
          referencedColumns.add(cf.eventCodeColumn);
          referencedFields.add(cf.eventCodeColumn);
          const placeholders = cf.eventCodes.map(() => '?').join(', ');
          subcategoryGuard = {
            sql: `${cf.eventCodeColumn} IN (${placeholders})`,
            params: cf.eventCodes,
          };
          whereParts.push(subcategoryGuard);
          break;
        }
      }
    }
  }

  const compiledSelections = new Map<string, SqlPredicateFragment>();
  const selectionNames: string[] = [];

  for (const [key, val] of Object.entries(rule.detection)) {
    if (key === 'condition' || key === 'timeframe') continue;
    const frag = compileSelectionValue(
      val as SigmaSelectionValue,
      sqlDialect,
      referencedColumns,
      referencedFields,
      keywordColumns,
      schemaRegistry,
    );
    compiledSelections.set(key, frag);
    selectionNames.push(key);
  }

  for (const pat of deferredRe2LimitPatterns) {
    assertRegexEngineCompatibility(pat, 'duckdb');
  }

  const condInput = rule.detection['condition'] as string | readonly string[];
  const ast = parseCondition(condInput);
  const condFrag = lowerConditionAst(ast, compiledSelections, selectionNames, {
    not: (operand) => ({
      sql: `(NOT COALESCE((${operand.sql}), FALSE))`,
      params: operand.params,
    }),
    joinAnd: (operands) => joinFragmentsBalanced(operands, ' AND '),
    joinOr: (operands) => joinFragmentsBalanced(operands, ' OR '),
    atLeast: (operands, count) => {
      const sumExpr = operands
        .map((f) => `CASE WHEN (${f.sql}) THEN 1 ELSE 0 END`)
        .join(' + ');
      return {
        sql: `((${sumExpr}) >= ?)`,
        params: [...operands.flatMap((f) => f.params), count],
      };
    },
  });
  whereParts.push(condFrag);

  const detectionFrag: SqlPredicateFragment = subcategoryGuard
    ? {
        sql: `(${subcategoryGuard.sql}) AND (${condFrag.sql})`,
        params: [...subcategoryGuard.params, ...condFrag.params],
      }
    : condFrag;

  const whereClause =
    whereParts.length === 1
      ? whereParts[0]!.sql
      : whereParts.map((p) => `(${p.sql})`).join(' AND ');
  const params = whereParts.flatMap((p) => p.params);
  const sql = `SELECT * FROM ${tableName} WHERE ${whereClause}`;

  let compiledQueryJson: OpenSearchDslQuery | undefined;
  let totalParamCount = params.length;
  if (targetDialect === 'opensearch_dsl') {
    const dslRes = compileValidatedDetectionRuleToOpenSearchDsl(
      rule,
      logsource,
      ast,
      schemaRegistry,
    );
    compiledQueryJson = dslRes.compiledQueryJson;
    totalParamCount = dslRes.paramCount;
    for (const c of dslRes.referencedColumns) referencedColumns.add(c);
    for (const f of dslRes.referencedFields) referencedFields.add(f);
  }

  return {
    valid: true,
    dialect: targetDialect,
    targetDialect,
    ...(targetDialect === 'opensearch_dsl' ? { sqlFallbackDialect: sqlDialect } : {}),
    tableName,
    sql,
    whereClause,
    params,
    detectionWhereClause: detectionFrag.sql,
    detectionParams: detectionFrag.params,
    ...(compiledQueryJson !== undefined ? { compiledQueryJson } : {}),
    paramCount: totalParamCount,
    referencedColumns: Array.from(referencedColumns),
    referencedFields: Array.from(referencedFields),
    ocsfClassUid: logsource.ocsfClassUid,
    logsource,
    title: rule.title,
    ruleId: rule.id ?? rule.name ?? rule.title,
    ...(rule.tags !== undefined ? { tags: Object.freeze([...rule.tags]) } : {}),
    ...(rule.level !== undefined ? { level: rule.level } : {}),
    schemaProfileId: profile?.id ?? DEFAULT_OCSF_EXTENDED_PROFILE.id,
    ...(sourceSha256 !== undefined ? { sourceSha256 } : {}),
    isCorrelation: false,
    nullPredicateIssues,
    regexCompatibilityWarnings,
    errors: [],
  };
}
