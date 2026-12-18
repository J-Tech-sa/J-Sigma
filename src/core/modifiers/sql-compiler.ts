// SPDX-License-Identifier: Apache-2.0
/**
 * Parameterized SQLite & DuckDB Condition Compilers for Sigma Field and Fieldless Selections.
 */

import { SIGMA_ERROR_CODES, SigmaError } from '../errors.js';
import type { SigmaResolvedFieldTarget, SigmaSchemaRegistry } from '../schema-registry.js';
import type { SigmaScalar } from '../schema.js';
import { compileCidrPredicate } from './cidr-ipv6.js';
import {
  encodeBase64Offsets,
  encodeStringWithEncoding,
  expandWindashVariants,
} from './encoding.js';
import {
  parseFieldAndModifiers,
  parseFieldlessModifiers,
  resolveEffectiveFieldlessModifiers,
  validateModifierCombination,
} from './field-keys.js';
import { buildRegexPredicate } from './regex-api.js';
import {
  joinFragmentsBalanced,
  resolveSqlRawExpr,
  resolveSqlTextExpr,
  type SqlDialect,
  type SqlPredicateFragment,
} from './types.js';
import {
  tokenizeSigmaWildcards,
  tokensToGlobPattern,
  tokensToLikePattern,
} from './wildcards.js';

function compileStringMatch(
  target: SigmaResolvedFieldTarget,
  value: string,
  hasContains: boolean,
  hasStartswith: boolean,
  hasEndswith: boolean,
  isCased: boolean,
  dialect: SqlDialect,
): SqlPredicateFragment {
  const colExpr = resolveSqlTextExpr(target, dialect);
  const { tokens, hasWildcard, literalString } = tokenizeSigmaWildcards(value);
  const needsPattern = hasContains || hasStartswith || hasEndswith || hasWildcard;

  if (!needsPattern) {
    if (isCased) {
      return {
        sql: `${colExpr} = ?`,
        params: [literalString],
      };
    }
    return {
      sql: `LOWER(${colExpr}) = LOWER(?)`,
      params: [literalString],
    };
  }

  const prependWildcard = hasContains || hasEndswith;
  const appendWildcard = hasContains || hasStartswith;

  if (isCased) {
    if (dialect === 'sqlite') {
      if (hasContains && !hasStartswith && !hasEndswith && !hasWildcard) {
        return {
          sql: `INSTR(${colExpr}, ?) > 0`,
          params: [literalString],
        };
      }
      const globPat = tokensToGlobPattern(tokens, prependWildcard, appendWildcard);
      return {
        sql: `${colExpr} GLOB ?`,
        params: [globPat],
      };
    }
    const likePat = tokensToLikePattern(tokens, prependWildcard, appendWildcard);
    return {
      sql: `${colExpr} LIKE ? ESCAPE '\\'`,
      params: [likePat],
    };
  }

  const likePat = tokensToLikePattern(tokens, prependWildcard, appendWildcard);
  if (dialect === 'sqlite') {
    return {
      sql: `${colExpr} LIKE ? ESCAPE '\\'`,
      params: [likePat],
    };
  }
  return {
    sql: `${colExpr} ILIKE ? ESCAPE '\\'`,
    params: [likePat],
  };
}

function compileSingleScalarPositivePredicate(
  target: SigmaResolvedFieldTarget,
  positiveModifiers: readonly string[],
  rawValue: SigmaScalar,
  dialect: SqlDialect,
): SqlPredicateFragment {
  const modSet = new Set(positiveModifiers);
  const rawExpr = resolveSqlRawExpr(target, dialect);
  const textExpr = resolveSqlTextExpr(target, dialect);
  const isDirectNumeric = !target.unmappedKey && target.fieldType === 'integer';

  if (modSet.has('exists')) {
    if (typeof rawValue !== 'boolean') {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_VALUE,
        `'exists' modifier requires boolean value`,
      );
    }
    return {
      sql: rawValue ? `${rawExpr} IS NOT NULL` : `${rawExpr} IS NULL`,
      params: [],
    };
  }

  if (rawValue === null) {
    if (positiveModifiers.some((m) => m !== 'all')) {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_CONFLICT,
        `null value cannot be combined with modifiers [${positiveModifiers.join(', ')}]`,
      );
    }
    return {
      sql: `${rawExpr} IS NULL`,
      params: [],
    };
  }

  const cmpOp = modSet.has('gt')
    ? '>'
    : modSet.has('gte')
      ? '>='
      : modSet.has('lt')
        ? '<'
        : modSet.has('lte')
          ? '<='
          : null;

  if (cmpOp !== null) {
    for (const bad of ['contains', 'startswith', 'endswith', 're', 'base64', 'base64offset', 'cidr', 'windash']) {
      if (modSet.has(bad)) {
        throw new SigmaError(
          SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_CONFLICT,
          `Cannot combine '${cmpOp}' with '${bad}'`,
        );
      }
    }
    if (typeof rawValue === 'number') {
      if (isDirectNumeric) {
        return { sql: `${rawExpr} ${cmpOp} ?`, params: [rawValue] };
      }
      if (dialect === 'duckdb') {
        return { sql: `TRY_CAST(${textExpr} AS DOUBLE) ${cmpOp} ?`, params: [rawValue] };
      }
      return {
        sql: `(${rawExpr} IS NOT NULL AND ${textExpr} REGEXP ? AND CAST(${textExpr} AS REAL) ${cmpOp} ?)`,
        params: ['^-?[0-9]+(?:\\.[0-9]+)?$', rawValue],
      };
    }
    if (typeof rawValue === 'string') {
      if (isDirectNumeric && /^-?\d+(\.\d+)?$/.test(rawValue.trim())) {
        return { sql: `${rawExpr} ${cmpOp} ?`, params: [Number(rawValue.trim())] };
      }
      return { sql: `${textExpr} ${cmpOp} ?`, params: [rawValue] };
    }
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_VALUE,
      `Relational operator '${cmpOp}' requires number or string`,
    );
  }

  if (modSet.has('cidr')) {
    for (const bad of ['contains', 'startswith', 'endswith', 're', 'base64', 'base64offset', 'windash']) {
      if (modSet.has(bad)) {
        throw new SigmaError(
          SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_CONFLICT,
          `Cannot combine 'cidr' with '${bad}'`,
        );
      }
    }
    if (typeof rawValue !== 'string') {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_VALUE,
        `'cidr' requires string CIDR value`,
      );
    }
    return compileCidrPredicate(target, rawValue, dialect);
  }

  if (modSet.has('re')) {
    for (const bad of ['contains', 'startswith', 'endswith', 'base64', 'base64offset', 'windash']) {
      if (modSet.has(bad)) {
        throw new SigmaError(
          SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_CONFLICT,
          `Cannot combine 're' with '${bad}'`,
        );
      }
    }
    if (typeof rawValue !== 'string') {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_VALUE,
        `'re' requires string regex pattern`,
      );
    }
    const inlineFlags = [
      modSet.has('i') ? 'i' : '',
      modSet.has('m') ? 'm' : '',
      modSet.has('s') ? 's' : '',
    ].join('');
    const finalPattern = inlineFlags ? `(?${inlineFlags})${rawValue}` : rawValue;
    return buildRegexPredicate(textExpr, finalPattern, dialect);
  }

  const hasContains = modSet.has('contains');
  const hasStartswith = modSet.has('startswith');
  const hasEndswith = modSet.has('endswith');
  const hasCased = modSet.has('cased');
  const hasBase64 = modSet.has('base64');
  const hasBase64Offset = modSet.has('base64offset');
  const hasWindash = modSet.has('windash');

  const encoding: 'utf8' | 'utf16le' | 'utf16be' =
    modSet.has('utf16be') ? 'utf16be'
    : (modSet.has('wide') || modSet.has('utf16le') || modSet.has('utf16')) ? 'utf16le'
    : 'utf8';

  if (hasBase64Offset) {
    const strVal = String(rawValue);
    const variants = hasWindash ? expandWindashVariants(strVal) : [strVal];
    const encodedSlices: string[] = [];
    for (const v of variants) {
      for (const s of encodeBase64Offsets(v, encoding)) {
        if (!encodedSlices.includes(s)) encodedSlices.push(s);
      }
    }
    if (encodedSlices.length === 0) {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_BASE64OFFSET_EMPTY,
        `Value '${strVal}' yielded zero stable base64offset fragments`,
      );
    }
    const parts = encodedSlices.map((frag) =>
      compileStringMatch(target, frag, true, false, false, true, dialect),
    );
    if (parts.length === 1) return parts[0]!;
    return {
      sql: `(${parts.map((p) => p.sql).join(' OR ')})`,
      params: parts.flatMap((p) => p.params),
    };
  }

  if (hasBase64) {
    const strVal = String(rawValue);
    const variants = hasWindash ? expandWindashVariants(strVal) : [strVal];
    const parts = variants.map((v) => {
      const encoded = encodeStringWithEncoding(v, encoding).toString('base64');
      return compileStringMatch(target, encoded, hasContains, hasStartswith, hasEndswith, true, dialect);
    });
    if (parts.length === 1) return parts[0]!;
    return {
      sql: `(${parts.map((p) => p.sql).join(' OR ')})`,
      params: parts.flatMap((p) => p.params),
    };
  }

  if (hasWindash) {
    const variants = expandWindashVariants(String(rawValue));
    const parts = variants.map((v) =>
      compileStringMatch(target, v, hasContains, hasStartswith, hasEndswith, hasCased, dialect),
    );
    if (parts.length === 1) return parts[0]!;
    return {
      sql: `(${parts.map((p) => p.sql).join(' OR ')})`,
      params: parts.flatMap((p) => p.params),
    };
  }

  if (
    isDirectNumeric &&
    !hasContains &&
    !hasStartswith &&
    !hasEndswith &&
    !hasCased &&
    (typeof rawValue === 'number' || (typeof rawValue === 'string' && /^-?\d+$/.test(rawValue.trim())))
  ) {
    const numVal = typeof rawValue === 'number' ? rawValue : Number(rawValue.trim());
    return {
      sql: `${rawExpr} = ?`,
      params: [numVal],
    };
  }

  return compileStringMatch(
    target,
    String(rawValue),
    hasContains,
    hasStartswith,
    hasEndswith,
    hasCased,
    dialect,
  );
}

/**
 * Compiles a Sigma field key/value pair into a parameterized SQL predicate using the provided or default schema registry.
 */
export function compileFieldConditionWithRegistry(
  rawFieldKey: string,
  rawFieldValue: SigmaScalar | readonly SigmaScalar[],
  dialect: SqlDialect,
  schemaRegistry?: SigmaSchemaRegistry,
): { column: string; target: SigmaResolvedFieldTarget; fragment: SqlPredicateFragment } {
  const { column, target, modifiers } = parseFieldAndModifiers(rawFieldKey, schemaRegistry);
  const modSet = new Set(modifiers);
  const useAll = modSet.has('all');
  const hasNeq = modSet.has('neq');
  const hasExists = modSet.has('exists');
  const values: readonly SigmaScalar[] = Array.isArray(rawFieldValue)
    ? rawFieldValue
    : [rawFieldValue as SigmaScalar];

  if (values.length === 0) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_EMPTY_VALUE_LIST,
      `Field '${rawFieldKey}' has an empty array`,
    );
  }

  validateModifierCombination(modifiers, rawFieldKey, values);

  const rawExpr = resolveSqlRawExpr(target, dialect);

  if (hasExists) {
    if (values.length !== 1 || typeof values[0] !== 'boolean') {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_VALUE,
        `'exists' modifier requires boolean value`,
      );
    }
    const wantPresent = hasNeq ? !values[0] : values[0];
    return {
      column,
      target,
      fragment: {
        sql: wantPresent ? `${rawExpr} IS NOT NULL` : `${rawExpr} IS NULL`,
        params: [],
      },
    };
  }

  const positiveModifiers = hasNeq ? modifiers.filter((m) => m !== 'neq') : modifiers;

  if (hasNeq && values.length === 1 && values[0] === null) {
    return {
      column,
      target,
      fragment: {
        sql: `${rawExpr} IS NOT NULL`,
        params: [],
      },
    };
  }

  const compiledParts = values.map((val) =>
    compileSingleScalarPositivePredicate(target, positiveModifiers, val, dialect),
  );

  const joiner = useAll ? ' AND ' : ' OR ';
  const positiveFrag =
    compiledParts.length === 1
      ? compiledParts[0]!
      : joinFragmentsBalanced(compiledParts, joiner);

  if (!hasNeq) {
    return {
      column,
      target,
      fragment: positiveFrag,
    };
  }

  if (values.some((v) => v === null)) {
    return {
      column,
      target,
      fragment: {
        sql: `(NOT COALESCE((${positiveFrag.sql}), FALSE))`,
        params: positiveFrag.params,
      },
    };
  }

  return {
    column,
    target,
    fragment: {
      sql: `(${rawExpr} IS NULL OR NOT (${positiveFrag.sql}))`,
      params: positiveFrag.params,
    },
  };
}

/**
 * Compiles a Sigma field key/value pair against the default extended OCSF registry for `sqlite` or `duckdb`.
 */
export function compileFieldCondition(
  rawFieldKey: string,
  rawFieldValue: SigmaScalar | readonly SigmaScalar[],
  dialect: SqlDialect,
): { column: string; fragment: SqlPredicateFragment } {
  const { column, fragment } = compileFieldConditionWithRegistry(rawFieldKey, rawFieldValue, dialect);
  return { column, fragment };
}

/**
 * Compiles a fieldless Sigma keyword-map entry (e.g. `|all`, `|re`) across `keywordColumns`
 * for parameterized `sqlite` or `duckdb` SQL evaluation.
 */
export function compileFieldlessSqlCondition(
  rawFieldKey: string,
  rawFieldValue: SigmaScalar | readonly SigmaScalar[],
  dialect: SqlDialect,
  keywordColumns: readonly string[],
): SqlPredicateFragment {
  const values: readonly SigmaScalar[] = Array.isArray(rawFieldValue)
    ? rawFieldValue
    : [rawFieldValue as SigmaScalar];

  if (values.length === 0) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_EMPTY_VALUE_LIST,
      `Field '${rawFieldKey}' has an empty array`,
    );
  }
  if (keywordColumns.length === 0) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_EMPTY_JOIN,
      'Cannot compile fieldless keyword map with zero keywordColumns',
    );
  }

  const modifiers = parseFieldlessModifiers(rawFieldKey, values);
  const { useAll, hasNeq, effectivePositiveModifiers } =
    resolveEffectiveFieldlessModifiers(modifiers);

  const valueFrags = values.map((val) => {
    const colFrags = keywordColumns.map((col) =>
      compileSingleScalarPositivePredicate(
        { column: col, fieldType: 'string', canonicalField: col },
        effectivePositiveModifiers,
        val,
        dialect,
      ),
    );
    return joinFragmentsBalanced(colFrags, ' OR ');
  });

  const positiveFrag = joinFragmentsBalanced(valueFrags, useAll ? ' AND ' : ' OR ');
  if (!hasNeq) {
    return positiveFrag;
  }
  return {
    sql: `(NOT COALESCE((${positiveFrag.sql}), FALSE))`,
    params: positiveFrag.params,
  };
}
