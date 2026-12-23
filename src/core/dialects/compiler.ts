// SPDX-License-Identifier: Apache-2.0
/**
 * Pluggable Sigma Dialect Plugin Compiler & AST Lowering Driver.
 */

import { parseCondition } from '../condition-parser.js';
import { SIGMA_ERROR_CODES, SigmaError } from '../errors.js';
import {
  computeBoundedSigmaYamlSha256,
  lowerConditionAst,
  parseValidatedSingleEventRule,
  resolveLogsourceFilterPlan,
} from '../lowering.js';
import {
  isFieldlessModifierKey,
  parseFieldAndModifiers,
  parseFieldlessModifiers,
  resolveEffectiveFieldlessModifiers,
  tokenizeSigmaWildcards,
  validateModifierCombination,
} from '../modifiers.js';
import {
  assertSafeSqlIdentifier,
  DEFAULT_OCSF_EXTENDED_PROFILE,
  EXTENDED_KEYWORD_SEARCH_COLUMNS,
  normalizeLogsource,
} from '../ocsf-mapper.js';
import type { SigmaResolvedFieldTarget } from '../schema-registry.js';
import type { SigmaScalar, SigmaSelectionMap, SigmaSelectionValue } from '../schema.js';
import { expandScalarVariants } from './scalar-variants.js';
import type {
  DialectFieldRenderConfig,
  DialectScalarPattern,
  SigmaCompileWithPluginOptions,
  SigmaDialectPlugin,
  SigmaDialectPluginCompileResult,
  SigmaDialectPluginContext,
} from './types.js';

/**
 * Lowers a validated Sigma detection rule's selections, modifiers, encodings, and condition AST
 * using dialect-specific predicate callbacks supplied in `cfg`.
 */
export function compileRuleToDialectQuery(
  ctx: SigmaDialectPluginContext,
  cfg: DialectFieldRenderConfig,
): {
  readonly logsourceClauses: readonly string[];
  readonly conditionClause: string;
  readonly params: readonly SigmaScalar[];
  readonly referencedFields: readonly string[];
} {
  const params: SigmaScalar[] = [];
  const referenced = new Set<string>();
  const logsourceClauses: string[] = [];

  const renderExactTargetMatch = (target: SigmaResolvedFieldTarget, exactValue: string): string => {
    const tok = tokenizeSigmaWildcards(exactValue);
    return cfg.renderStringMatch(
      target,
      {
        value: exactValue,
        tokens: tok.tokens,
        literalString: tok.literalString,
        hasWildcard: false,
        contains: false,
        startswith: false,
        endswith: false,
        cased: true,
      },
      params,
    );
  };

  const renderExactColumnMatch = (colName: string, exactValue: string): string =>
    renderExactTargetMatch(
      {
        column: colName,
        fieldType: 'string',
        canonicalField: colName,
      },
      exactValue,
    );

  const renderSubEventCodes = (
    colName: string,
    codes: readonly string[],
    isNumericEventCode: boolean,
  ): string => {
    const codeTarget: SigmaResolvedFieldTarget = {
      column: colName,
      fieldType: isNumericEventCode ? 'integer' : 'string',
      canonicalField: colName,
    };
    const codeClauses = codes.map((code) => {
      if (isNumericEventCode && /^-?\d+$/.test(code)) {
        return cfg.renderNumberEq(codeTarget, Number(code), params);
      }
      return renderExactTargetMatch(codeTarget, code);
    });
    return codeClauses.length === 1 ? codeClauses[0]! : cfg.joinOr(codeClauses);
  };

  const profile = ctx.schemaRegistry?.getProfile();
  const lsPlan = resolveLogsourceFilterPlan(ctx.logsource, profile);
  if (!lsPlan.omitted) {
    if (lsPlan.product) {
      referenced.add(lsPlan.product.column);
      logsourceClauses.push(renderExactColumnMatch(lsPlan.product.column, lsPlan.product.value));
    }

    if (lsPlan.categoryFilter) {
      const cf = lsPlan.categoryFilter;
      switch (cf.kind) {
        case 'exact':
          referenced.add(cf.column);
          logsourceClauses.push(renderExactColumnMatch(cf.column, cf.value));
          break;
        case 'category_or_raw':
          referenced.add(cf.column);
          logsourceClauses.push(
            cfg.joinOr([
              renderExactColumnMatch(cf.column, cf.category),
              renderExactColumnMatch(cf.column, cf.rawCategory),
            ]),
          );
          break;
        case 'subcategory_with_codes': {
          referenced.add(cf.categoryColumn);
          referenced.add(cf.eventCodeColumn);
          const normClause = renderExactColumnMatch(cf.categoryColumn, cf.category);
          const codeExpr = renderSubEventCodes(
            cf.eventCodeColumn,
            cf.rawEventCodes,
            cf.isNumericEventCode,
          );
          const rawClause = renderExactColumnMatch(cf.categoryColumn, cf.rawCategory);
          logsourceClauses.push(cfg.joinOr([cfg.joinAnd([normClause, codeExpr]), rawClause]));
          break;
        }
        case 'event_codes_only':
          referenced.add(cf.eventCodeColumn);
          logsourceClauses.push(
            renderSubEventCodes(cf.eventCodeColumn, cf.rawEventCodes, cf.isNumericEventCode),
          );
          break;
      }
    }
  }

  const compilePattern = (target: SigmaResolvedFieldTarget, pat: DialectScalarPattern): string => {
    switch (pat.kind) {
      case 'exists':
        return cfg.renderExists(target, Boolean(pat.value));
      case 'null':
        return cfg.renderNull(target, true);
      case 'cmp':
        return cfg.renderCmp(target, pat.cmpOp!, pat.value as string | number, params);
      case 'cidr':
        return cfg.renderCidr(target, String(pat.value), params);
      case 'regex':
        return cfg.renderRegex(target, pat.regexPattern!, pat.regexFlags ?? '', params);
      case 'number':
        return cfg.renderNumberEq(target, Number(pat.value), params);
      case 'string':
        return cfg.renderStringMatch(
          target,
          {
            value: String(pat.value),
            tokens: pat.tokens ?? [],
            literalString: pat.literalString ?? String(pat.value),
            hasWildcard: Boolean(pat.hasWildcard),
            contains: Boolean(pat.contains),
            startswith: Boolean(pat.startswith),
            endswith: Boolean(pat.endswith),
            cased: Boolean(pat.cased),
          },
          params,
        );
    }
  };

  const compileField = (rawKey: string, rawVal: SigmaScalar | readonly SigmaScalar[]): string => {
    const values: readonly SigmaScalar[] = Array.isArray(rawVal) ? rawVal : [rawVal as SigmaScalar];

    if (isFieldlessModifierKey(rawKey)) {
      if (values.length === 0) {
        throw new SigmaError(
          SIGMA_ERROR_CODES.ERR_SIGMA_EMPTY_VALUE_LIST,
          `Field '${rawKey}' has an empty array`,
        );
      }
      if (ctx.keywordColumns.length === 0) {
        throw new SigmaError(
          SIGMA_ERROR_CODES.ERR_SIGMA_EMPTY_JOIN,
          'Cannot compile fieldless keyword map with zero keywordColumns',
        );
      }

      const modifiers = parseFieldlessModifiers(rawKey, values);
      const { useAll, hasNeq, effectivePositiveModifiers } =
        resolveEffectiveFieldlessModifiers(modifiers);
      for (const kc of ctx.keywordColumns) {
        referenced.add(kc);
      }

      const valueExprs = values.map((val) => {
        const colExprs = ctx.keywordColumns.map((kc) => {
          const colTarget: SigmaResolvedFieldTarget = {
            column: kc,
            fieldType: 'string',
            canonicalField: kc,
          };
          const variants = expandScalarVariants(colTarget, effectivePositiveModifiers, val);
          const rendered = variants.map((v) => compilePattern(colTarget, v));
          return rendered.length === 1 ? rendered[0]! : cfg.joinOr(rendered);
        });
        return colExprs.length === 1 ? colExprs[0]! : cfg.joinOr(colExprs);
      });

      const combined =
        valueExprs.length === 1
          ? valueExprs[0]!
          : useAll
            ? cfg.joinAnd(valueExprs)
            : cfg.joinOr(valueExprs);
      return hasNeq ? cfg.renderNot(combined) : combined;
    }

    const { target, modifiers } = parseFieldAndModifiers(rawKey, ctx.schemaRegistry);
    referenced.add(target.canonicalField);
    const modSet = new Set(modifiers);
    const hasNeq = modSet.has('neq');
    const hasExists = modSet.has('exists');
    const useAll = modSet.has('all');

    if (values.length === 0) {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_EMPTY_VALUE_LIST,
        `Field '${rawKey}' has an empty array`,
      );
    }

    validateModifierCombination(modifiers, rawKey, values);

    if (hasExists) {
      if (values.length !== 1 || typeof values[0] !== 'boolean') {
        throw new SigmaError(
          SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_VALUE,
          `'exists' modifier requires boolean value`,
        );
      }
      const wantPresent = hasNeq ? !values[0] : values[0];
      return cfg.renderExists(target, wantPresent);
    }

    if (hasNeq && values.length === 1 && values[0] === null) {
      return cfg.renderNull(target, false);
    }

    const valueExprs = values.map((val) => {
      const variants = expandScalarVariants(target, modifiers, val);
      const rendered = variants.map((v) => compilePattern(target, v));
      return rendered.length === 1 ? rendered[0]! : cfg.joinOr(rendered);
    });

    const combined =
      valueExprs.length === 1
        ? valueExprs[0]!
        : useAll
          ? cfg.joinAnd(valueExprs)
          : cfg.joinOr(valueExprs);

    if (!hasNeq) return combined;
    return cfg.renderNot(combined, values.some((v) => v === null) ? undefined : target);
  };

  const compileSelectionMap = (mapObj: SigmaSelectionMap): string => {
    const entries = Object.entries(mapObj);
    if (entries.length === 0) {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_EMPTY_SELECTION_MAP,
        'Selection object must contain at least one field',
      );
    }
    const parts = entries.map(([k, v]) => compileField(k, v));
    return parts.length === 1 ? parts[0]! : cfg.joinAnd(parts);
  };

  const compileSelectionValue = (selVal: SigmaSelectionValue): string => {
    if (!Array.isArray(selVal)) {
      return compileSelectionMap(selVal as SigmaSelectionMap);
    }
    if (selVal.length === 0) {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_EMPTY_SELECTION_LIST,
        'Selection array cannot be empty',
      );
    }
    const first = selVal[0];
    if (first !== null && typeof first === 'object') {
      const parts = (selVal as readonly SigmaSelectionMap[]).map((m) => compileSelectionMap(m));
      return parts.length === 1 ? parts[0]! : cfg.joinOr(parts);
    }
    const kwParts = (selVal as readonly SigmaScalar[]).map((s) => {
      if (s === null) {
        throw new SigmaError(
          SIGMA_ERROR_CODES.ERR_SIGMA_NULL_KEYWORD,
          'Keyword search list cannot contain null',
        );
      }
      for (const kc of ctx.keywordColumns) referenced.add(kc);
      return cfg.renderKeywordSearch(String(s), ctx.keywordColumns, params);
    });
    return kwParts.length === 1 ? kwParts[0]! : cfg.joinOr(kwParts);
  };

  const compiledSelections = new Map<string, string>();
  const selectionNames: string[] = [];
  for (const [k, v] of Object.entries(ctx.rule.detection)) {
    if (k === 'condition' || k === 'timeframe') continue;
    compiledSelections.set(k, compileSelectionValue(v as SigmaSelectionValue));
    selectionNames.push(k);
  }

  const conditionClause = lowerConditionAst(ctx.conditionAst, compiledSelections, selectionNames, {
    not: (operand) => cfg.renderNot(operand),
    joinAnd: (operands) => joinDialectBalanced(operands, cfg.joinAnd),
    joinOr: (operands) => joinDialectBalanced(operands, cfg.joinOr),
    atLeast: (operands, count) => cfg.renderQuantifierAtLeast(operands, count, params),
  });

  return {
    logsourceClauses,
    conditionClause,
    params,
    referencedFields: Array.from(referenced),
  };
}

function joinDialectBalanced(
  parts: readonly string[],
  joinFn: (pair: readonly string[]) => string,
): string {
  if (parts.length === 0) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_EMPTY_JOIN,
      'Cannot join zero dialect predicate clauses',
    );
  }
  if (parts.length === 1) return parts[0]!;
  let level: string[] = [...parts];
  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 < level.length) {
        next.push(joinFn([level[i]!, level[i + 1]!]));
      } else {
        next.push(level[i]!);
      }
    }
    level = next;
  }
  return level[0]!;
}

function assertSafeIndexIdentifier(indexName: string): string {
  if (!/^[A-Za-z0-9_.*-]+$/.test(indexName)) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_INVALID_INDEX_NAME,
      `Unsafe index name '${indexName}'`,
    );
  }
  return indexName;
}

/**
 * Parses, validates, and compiles a single-event Sigma YAML rule using the given {@link SigmaDialectPlugin}.
 * Fails closed without throwing, returning `valid: false` and `ERR_SIGMA_*` messages in `errors`.
 */
export function compileSigmaRuleWithPlugin(
  sigmaYaml: string,
  plugin: SigmaDialectPlugin,
  options: SigmaCompileWithPluginOptions = {},
): SigmaDialectPluginCompileResult {
  return compileSigmaRuleWithPluginInternal(sigmaYaml, plugin, options, undefined);
}

/**
 * Internal counterpart to {@link compileSigmaRuleWithPlugin} supporting a precomputed bounded YAML SHA-256 digest
 * (`undefined` computes it, `string` reuses it, `null` records that the source exceeded bounds or was non-string).
 */
export function compileSigmaRuleWithPluginInternal(
  sigmaYaml: string,
  plugin: SigmaDialectPlugin,
  options: SigmaCompileWithPluginOptions = {},
  precomputedSourceSha256?: string | null,
): SigmaDialectPluginCompileResult {
  const sourceSha256 =
    precomputedSourceSha256 === undefined
      ? computeBoundedSigmaYamlSha256(sigmaYaml)
      : (precomputedSourceSha256 ?? undefined);
  let schemaProfileId: string | undefined;
  try {
    schemaProfileId = options.schemaRegistry?.getProfile().id ?? DEFAULT_OCSF_EXTENDED_PROFILE.id;
  } catch {
    schemaProfileId = undefined;
  }
  let title = '';
  let ruleId = '';
  try {
    const rule = parseValidatedSingleEventRule(sigmaYaml, 'plugin', (t, id) => {
      title = t;
      ruleId = id;
    });
    const logsource = normalizeLogsource(rule.logsource);
    const conditionAst = parseCondition(rule.detection['condition'] as string | readonly string[]);
    const tableName = assertSafeSqlIdentifier(options.tableName ?? 'ocsf_events', 'tableName');
    const indexName = assertSafeIndexIdentifier(options.indexName ?? 'ocsf_events');
    const keywordColumns =
      options.schemaRegistry?.getProfile().keywordSearchColumns ?? EXTENDED_KEYWORD_SEARCH_COLUMNS;

    const out = plugin.compileDetectionRule({
      rule,
      conditionAst,
      logsource,
      schemaRegistry: options.schemaRegistry,
      tableName,
      indexName,
      keywordColumns,
    });

    return {
      valid: true,
      dialectId: plugin.id,
      queryLanguage: plugin.queryLanguage,
      title: rule.title,
      ruleId: rule.id ?? rule.name ?? rule.title,
      ...(rule.tags !== undefined ? { tags: Object.freeze([...rule.tags]) } : {}),
      ...(rule.level !== undefined ? { level: rule.level } : {}),
      ...(schemaProfileId !== undefined ? { schemaProfileId } : {}),
      ...(sourceSha256 !== undefined ? { sourceSha256 } : {}),
      query: out.query,
      params: out.params,
      paramCount: out.params.length,
      referencedFields: out.referencedFields,
      logsource,
      ...(out.metadata !== undefined ? { metadata: out.metadata } : {}),
      errors: [],
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      valid: false,
      dialectId: plugin.id,
      queryLanguage: plugin.queryLanguage,
      title,
      ruleId,
      ...(schemaProfileId !== undefined ? { schemaProfileId } : {}),
      ...(sourceSha256 !== undefined ? { sourceSha256 } : {}),
      query: '',
      params: [],
      paramCount: 0,
      referencedFields: [],
      logsource: { ocsfClassUid: 1000 },
      errors: [msg],
    };
  }
}
