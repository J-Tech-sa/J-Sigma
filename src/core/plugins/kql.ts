// SPDX-License-Identifier: Apache-2.0
/**
 * Built-in Microsoft Sentinel KQL Dialect Plugin (`sentinel_kql`).
 */

import {
  compileRuleToDialectQuery,
  defineSigmaDialectPlugin,
  type SigmaDialectPlugin,
} from '../dialect-plugin.js';
import {
  normalizeExtendedRegexPattern,
  tokenizeSigmaWildcards,
  type WildcardToken,
} from '../modifiers.js';
import { assertRegexEngineCompatibility } from '../opensearch-dsl.js';
import type { SigmaResolvedFieldTarget } from '../schema-registry.js';

function escapeKqlString(value: string): string {
  return value
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\n/g, '\\n')
    .replace(/\r/g, '\\r')
    .replace(/\t/g, '\\t')
    .replace(/\0/g, '\\u0000');
}

function kqlRawFieldExpr(target: SigmaResolvedFieldTarget): string {
  if (target.unmappedKey) {
    return `parse_json(${target.column})["${escapeKqlString(target.unmappedKey)}"]`;
  }
  return target.column;
}

function kqlFieldExpr(target: SigmaResolvedFieldTarget): string {
  if (target.unmappedKey) {
    return `tostring(${kqlRawFieldExpr(target)})`;
  }
  return target.column;
}

function kqlStringFieldExpr(target: SigmaResolvedFieldTarget): string {
  const baseExpr = kqlFieldExpr(target);
  return !target.unmappedKey && target.fieldType === 'integer' ? `tostring(${baseExpr})` : baseExpr;
}

function kqlNullCheck(target: SigmaResolvedFieldTarget, wantNull: boolean): string {
  if (target.unmappedKey) {
    const raw = kqlRawFieldExpr(target);
    return wantNull ? `isnull(${raw})` : `isnotnull(${raw})`;
  }
  if (target.fieldType === 'integer') {
    return wantNull ? `isnull(${target.column})` : `isnotnull(${target.column})`;
  }
  return wantNull ? `isempty(${target.column})` : `isnotempty(${target.column})`;
}

function wildcardToKqlRegex(
  tokens: readonly WildcardToken[],
  prepend: boolean,
  append: boolean,
  cased = true,
): string {
  const prefix = cased ? '(?s)' : '(?is)';
  let rx = '';
  let prevMulti = false;

  if (!prepend) {
    rx += '^';
  } else if (tokens[0]?.kind !== 'multi') {
    rx += '.*';
    prevMulti = true;
  }

  for (const tok of tokens) {
    if (tok.kind === 'multi') {
      if (!prevMulti) {
        rx += '.*';
        prevMulti = true;
      }
    } else if (tok.kind === 'single') {
      rx += '.';
      prevMulti = false;
    } else {
      rx += tok.ch.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      prevMulti = false;
    }
  }

  if (!append) {
    rx += '$';
  } else if (tokens[tokens.length - 1]?.kind !== 'multi' && !prevMulti) {
    rx += '.*';
  }

  return `${prefix}${rx}`;
}

/**
 * Built-in Microsoft Sentinel KQL dialect plugin (`sentinel_kql`) with RE2 regex safety and identifier validation.
 */
export const kqlDialectPlugin: SigmaDialectPlugin = defineSigmaDialectPlugin({
  id: 'sentinel_kql',
  displayName: 'Microsoft Sentinel KQL',
  queryLanguage: 'KQL',
  compileDetectionRule(ctx) {
    const compiled = compileRuleToDialectQuery(ctx, {
      renderFieldExpr: kqlFieldExpr,
      renderExists: (target, wantPresent) => kqlNullCheck(target, !wantPresent),
      renderNull: (target, wantNull) => kqlNullCheck(target, wantNull),
      renderCmp: (target, op, value, params) => {
        params.push(value);
        if (typeof value === 'number') {
          const f = kqlFieldExpr(target);
          const numExpr = !target.unmappedKey && target.fieldType === 'integer' ? f : `todouble(${f})`;
          return `${numExpr} ${op} ${value}`;
        }
        return `${kqlStringFieldExpr(target)} ${op} "${escapeKqlString(String(value))}"`;
      },
      renderCidr: (target, cidr, params) => {
        const f = kqlFieldExpr(target);
        params.push(cidr);
        if (cidr.includes(':')) {
          return `ipv6_is_in_range(${f}, "${escapeKqlString(cidr)}")`;
        }
        return `ipv4_is_in_range(${f}, "${escapeKqlString(cidr)}")`;
      },
      renderRegex: (target, pattern, flags, params) => {
        const f = kqlStringFieldExpr(target);
        const normalized = normalizeExtendedRegexPattern(pattern);
        const re2Pat = flags && !normalized.startsWith('(?') ? `(?${flags})${normalized}` : normalized;
        assertRegexEngineCompatibility(re2Pat, 'duckdb');
        params.push(re2Pat);
        return `${f} matches regex "${escapeKqlString(re2Pat)}"`;
      },
      renderStringMatch: (target, info, params) => {
        const f = kqlStringFieldExpr(target);
        const needsWildcard = info.contains || info.startswith || info.endswith || info.hasWildcard;

        if (!needsWildcard) {
          params.push(info.literalString);
          return `${f} ${info.cased ? '==' : '=~'} "${escapeKqlString(info.literalString)}"`;
        }

        if (!info.hasWildcard) {
          params.push(info.literalString);
          const quoted = `"${escapeKqlString(info.literalString)}"`;
          if (info.contains) return `${f} ${info.cased ? 'contains_cs' : 'contains'} ${quoted}`;
          if (info.startswith) return `${f} ${info.cased ? 'startswith_cs' : 'startswith'} ${quoted}`;
          if (info.endswith) return `${f} ${info.cased ? 'endswith_cs' : 'endswith'} ${quoted}`;
        }

        const rx = wildcardToKqlRegex(
          info.tokens,
          info.contains || info.endswith,
          info.contains || info.startswith,
          info.cased,
        );
        params.push(rx);
        return `${f} matches regex "${escapeKqlString(rx)}"`;
      },
      renderNumberEq: (target, value, params) => {
        const f = kqlFieldExpr(target);
        params.push(value);
        return `${f} == ${value}`;
      },
      renderNot: (expr, nullSafeTarget) => {
        if (nullSafeTarget) {
          return `(${kqlNullCheck(nullSafeTarget, true)} or not (${expr}))`;
        }
        return `(not (coalesce((${expr}), false)))`;
      },
      joinAnd: (parts) => `(${parts.join(' and ')})`,
      joinOr: (parts) => `(${parts.join(' or ')})`,
      renderQuantifierAtLeast: (parts, count, params) => {
        params.push(count);
        const sumTerms = parts.map((p) => `iff((${p}), 1, 0)`).join(' + ');
        return `((${sumTerms}) >= ${count})`;
      },
      renderKeywordSearch: (keyword, keywordColumns, params) => {
        const { tokens, hasWildcard, literalString } = tokenizeSigmaWildcards(keyword);
        if (!hasWildcard) {
          params.push(literalString);
          const quoted = `"${escapeKqlString(literalString)}"`;
          const clauses = keywordColumns.map((col) => `${col} contains ${quoted}`);
          return `(${clauses.join(' or ')})`;
        }
        const rx = wildcardToKqlRegex(tokens, true, true, false);
        params.push(rx);
        const quoted = `"${escapeKqlString(rx)}"`;
        const clauses = keywordColumns.map((col) => `${col} matches regex ${quoted}`);
        return `(${clauses.join(' or ')})`;
      },
    });

    const whereParts = [...compiled.logsourceClauses, compiled.conditionClause];
    const query = `${ctx.tableName}\n| where ${whereParts.join(' and ')}`;
    return {
      query,
      params: compiled.params,
      referencedFields: compiled.referencedFields,
      metadata: { tableName: ctx.tableName },
    };
  },
});
