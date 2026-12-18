// SPDX-License-Identifier: Apache-2.0
/**
 * Composable SQL Dialect Render Hooks Builder (`createSqlDialectHooks`).
 */

import { tokenizeSigmaWildcards, tokensToLikePattern } from '../modifiers.js';
import { assertSafeUnmappedKey } from '../ocsf-mapper.js';
import type { SigmaResolvedFieldTarget } from '../schema-registry.js';
import type { SigmaScalar } from '../schema.js';
import type { DialectFieldRenderConfig, SqlDialectHooksOptions } from './types.js';

/**
 * Builds a stateless {@link DialectFieldRenderConfig} for SQL-oriented dialect plugins with
 * customizable placeholders, JSON field extraction, escaping, and callback overrides.
 */
export function createSqlDialectHooks(options?: SqlDialectHooksOptions): DialectFieldRenderConfig {
  const placeholder = options?.placeholder ?? (() => '?');
  const bind = (params: SigmaScalar[], val: SigmaScalar): string => (params.push(val), placeholder(params.length));
  const fieldExpr =
    options?.formatField ??
    ((t: SigmaResolvedFieldTarget) =>
      t.unmappedKey ? `${t.column}->>'${assertSafeUnmappedKey(t.unmappedKey)}'` : t.column);
  const ilikeOp = options?.ilikeOperator ?? 'ILIKE';
  const escapeClause = options?.likeEscapeClause ?? " ESCAPE '\\'";
  const ciEq = options?.caseInsensitiveEquals ?? ((f: string, ph: string) => `LOWER(${f}) = LOWER(${ph})`);

  const defaults: DialectFieldRenderConfig = {
    renderFieldExpr: fieldExpr,
    renderExists: (t, wantPresent) => `${fieldExpr(t)} ${wantPresent ? 'IS NOT NULL' : 'IS NULL'}`,
    renderNull: (t, wantNull) => `${fieldExpr(t)} ${wantNull ? 'IS NULL' : 'IS NOT NULL'}`,
    renderCmp: (t, op, val, params) => `${fieldExpr(t)} ${op} ${bind(params, val)}`,
    renderCidr: options?.renderCidr ?? ((t, cidr, params) => `CIDR_MATCH(${fieldExpr(t)}, ${bind(params, cidr)})`),
    renderRegex:
      options?.renderRegex ??
      ((t, pat, flags, params) =>
        `REGEXP_LIKE(${fieldExpr(t)}, ${bind(params, flags && !pat.startsWith('(?') ? `(?${flags})${pat}` : pat)})`),
    renderStringMatch: (t, info, params) => {
      const f = fieldExpr(t);
      if (!info.contains && !info.startswith && !info.endswith && !info.hasWildcard) {
        const ph = bind(params, info.literalString);
        return info.cased ? `${f} = ${ph}` : ciEq(f, ph);
      }
      const pat = tokensToLikePattern(info.tokens, info.contains || info.endswith, info.contains || info.startswith);
      return `${f} ${info.cased ? 'LIKE' : ilikeOp} ${bind(params, pat)}${escapeClause}`;
    },
    renderNumberEq: (t, val, params) => `${fieldExpr(t)} = ${bind(params, val)}`,
    renderNot: (expr, nullSafeTarget) =>
      nullSafeTarget ? `(${fieldExpr(nullSafeTarget)} IS NULL OR NOT (${expr}))` : `(NOT COALESCE((${expr}), FALSE))`,
    joinAnd: (parts) => (parts.length === 1 ? parts[0]! : `(${parts.join(' AND ')})`),
    joinOr: (parts) => (parts.length === 1 ? parts[0]! : `(${parts.join(' OR ')})`),
    renderQuantifierAtLeast: (parts, count, params) =>
      `((${parts.map((p) => `CASE WHEN (${p}) THEN 1 ELSE 0 END`).join(' + ')}) >= ${bind(params, count)})`,
    renderKeywordSearch: (kw, cols, params) => {
      const pat = tokensToLikePattern(tokenizeSigmaWildcards(kw).tokens, true, true);
      return `(${cols.map((col) => `${fieldExpr({ column: col, fieldType: 'string', canonicalField: col })} ${ilikeOp} ${bind(params, pat)}${escapeClause}`).join(' OR ')})`;
    },
  };
  if (!options?.overrides) return defaults;
  const cleaned = Object.fromEntries(Object.entries(options.overrides).filter(([, v]) => v !== undefined));
  return { ...defaults, ...(cleaned as Partial<DialectFieldRenderConfig>) };
}
