// SPDX-License-Identifier: Apache-2.0
/**
 * Shared Types, Modifier Allowlists & SQL Target Helpers for Sigma Field Compilation.
 */

import { SIGMA_ERROR_CODES, SigmaError } from '../errors.js';
import { assertSafeUnmappedKey } from '../ocsf-mapper.js';
import type { SigmaResolvedFieldTarget } from '../schema-registry.js';

/**
 * SQL evaluation backend target (`sqlite` or `duckdb`).
 */
export type SqlDialect = 'sqlite' | 'duckdb';

/**
 * Built-in core compiler target dialect (`sqlite`, `duckdb`, or `opensearch_dsl`).
 */
export type SigmaTargetDialect = SqlDialect | 'opensearch_dsl';

/**
 * Parameterized SQL bind scalar emitted alongside `?` placeholders.
 */
export type SqlBindParam = string | number | null;

/**
 * Parameterized SQL WHERE fragment paired with its ordered positional bind values.
 */
export interface SqlPredicateFragment {
  /** Parameterized SQL expression containing `?` placeholders. */
  readonly sql: string;
  /** Ordered positional bind values matching each `?` placeholder in {@link sql}. */
  readonly params: readonly SqlBindParam[];
}

/**
 * Joins SQL predicate fragments as a balanced binary tree to avoid deep linear SQL AST nesting limits.
 */
export function joinFragmentsBalanced(
  parts: readonly SqlPredicateFragment[],
  op: ' AND ' | ' OR ',
): SqlPredicateFragment {
  if (parts.length === 0) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_EMPTY_JOIN,
      'Cannot join zero SQL predicate fragments',
    );
  }
  if (parts.length === 1) return parts[0]!;
  let level: SqlPredicateFragment[] = [...parts];
  while (level.length > 1) {
    const next: SqlPredicateFragment[] = [];
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 < level.length) {
        const a = level[i]!;
        const b = level[i + 1]!;
        next.push({
          sql: `(${a.sql}${op}${b.sql})`,
          params: [...a.params, ...b.params],
        });
      } else {
        next.push(level[i]!);
      }
    }
    level = next;
  }
  return level[0]!;
}

/**
 * Token emitted by {@link tokenizeSigmaWildcards} representing a literal character, `*` (`multi`), or `?` (`single`).
 */
export type WildcardToken =
  | { readonly kind: 'lit'; readonly ch: string }
  | { readonly kind: 'multi' }
  | { readonly kind: 'single' };

/**
 * Allowlist of the 23 supported Sigma field modifiers enforced during rule parsing and compilation.
 */
export const ALLOWED_MODIFIERS = new Set([
  'contains',
  'startswith',
  'endswith',
  'all',
  'cased',
  're',
  'i',
  'm',
  's',
  'base64',
  'base64offset',
  'wide',
  'utf16le',
  'utf16be',
  'utf16',
  'cidr',
  'windash',
  'gt',
  'gte',
  'lt',
  'lte',
  'exists',
  'neq',
]);

/** Relational comparison Sigma modifiers (`gt`, `gte`, `lt`, `lte`). */
export const RELATIONAL_MODIFIERS = ['gt', 'gte', 'lt', 'lte'] as const;
/** Positional string-matching Sigma modifiers (`contains`, `startswith`, `endswith`). */
export const POSITIONAL_STRING_MODIFIERS = ['contains', 'startswith', 'endswith'] as const;
/** UTF-16 byte-encoding Sigma modifiers (`wide`, `utf16le`, `utf16be`, `utf16`). */
export const ENCODING_MODIFIERS = ['wide', 'utf16le', 'utf16be', 'utf16'] as const;
/** Regex flag Sigma modifiers requiring `re` (`i`, `m`, `s`). */
export const REGEX_FLAG_MODIFIERS = ['i', 'm', 's'] as const;

function buildJsonExtractExpr(fnName: string, column: string, safeKey: string): string {
  if (safeKey.includes('.')) {
    const nestedPath = safeKey
      .split('.')
      .map((segment) => (segment.includes('-') ? `"${segment}"` : segment))
      .join('.');
    return `COALESCE(${fnName}(${column}, '$."${safeKey}"'), ${fnName}(${column}, '$.${nestedPath}'))`;
  }
  const jsonPath = safeKey.includes('-') ? `$."${safeKey}"` : `$.${safeKey}`;
  return `${fnName}(${column}, '${jsonPath}')`;
}

/**
 * Resolves the raw SQL column or JSON extraction expression for a resolved OCSF field target.
 */
export function resolveSqlRawExpr(target: SigmaResolvedFieldTarget, dialect: SqlDialect): string {
  if (!target.unmappedKey) {
    return target.column;
  }
  const safeKey = assertSafeUnmappedKey(target.unmappedKey);
  const fnName = dialect === 'sqlite' ? 'json_extract' : 'json_extract_string';
  return buildJsonExtractExpr(fnName, target.column, safeKey);
}

/**
 * Resolves the text-coerced SQL expression for string, regex, and CIDR comparisons.
 */
export function resolveSqlTextExpr(target: SigmaResolvedFieldTarget, dialect: SqlDialect): string {
  if (target.unmappedKey) {
    const safeKey = assertSafeUnmappedKey(target.unmappedKey);
    if (dialect === 'sqlite') {
      const rawExpr = resolveSqlRawExpr(target, 'sqlite');
      const typeExpr = buildJsonExtractExpr('json_type', target.column, safeKey);
      return `(CASE ${typeExpr} WHEN 'true' THEN 'true' WHEN 'false' THEN 'false' ELSE CAST(${rawExpr} AS TEXT) END)`;
    }
    return resolveSqlRawExpr(target, 'duckdb');
  }
  if (target.fieldType !== 'integer' && target.column !== 'event_code') {
    return target.column;
  }
  return dialect === 'sqlite' ? `CAST(${target.column} AS TEXT)` : `CAST(${target.column} AS VARCHAR)`;
}

/**
 * Normalizes a direct column string or resolved OCSF target descriptor into a {@link SigmaResolvedFieldTarget}.
 */
export function targetFromColumnOrTarget(
  columnOrTarget: string | SigmaResolvedFieldTarget,
): SigmaResolvedFieldTarget {
  if (typeof columnOrTarget !== 'string') return columnOrTarget;
  return {
    column: columnOrTarget,
    fieldType: 'string',
    canonicalField: columnOrTarget,
  };
}
