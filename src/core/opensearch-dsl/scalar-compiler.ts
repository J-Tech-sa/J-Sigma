// SPDX-License-Identifier: Apache-2.0
/**
 * OpenSearch Query DSL Selection, Field, Fieldless-Modifier & Scalar Clause Compiler.
 */

import { SIGMA_ERROR_CODES, SigmaError } from '../errors.js';
import {
  compileCidrPredicate,
  encodeBase64Offsets,
  encodeStringWithEncoding,
  expandWindashVariants,
  isFieldlessModifierKey,
  parseFieldAndModifiers,
  parseFieldlessModifiers,
  parseIpv4ToUint32,
  parseIpv6ToHextets,
  resolveEffectiveFieldlessModifiers,
  tokenizeSigmaWildcards,
  validateModifierCombination,
  type WildcardToken,
} from '../modifiers.js';
import { assertSafeUnmappedKey } from '../ocsf-mapper.js';
import type { SigmaResolvedFieldTarget, SigmaSchemaRegistry } from '../schema-registry.js';
import type { SigmaScalar, SigmaSelectionMap, SigmaSelectionValue } from '../schema.js';
import { translatePcreToLuceneRegexp } from './regex-translate.js';
import type { OpenSearchDslQuery } from './types.js';

function escapeOpenSearchWildcardLiteral(ch: string): string {
  return ch === '*' || ch === '?' || ch === '\\' ? `\\${ch}` : ch;
}

function tokensToOpenSearchWildcard(
  tokens: readonly WildcardToken[],
  prependWildcard: boolean,
  appendWildcard: boolean,
): string {
  let out = '';
  const needsLead = prependWildcard && tokens[0]?.kind !== 'multi';
  const needsTrail = appendWildcard && tokens[tokens.length - 1]?.kind !== 'multi';
  if (needsLead) out += '*';
  for (const tok of tokens) {
    if (tok.kind === 'multi') out += '*';
    else if (tok.kind === 'single') out += '?';
    else out += escapeOpenSearchWildcardLiteral(tok.ch);
  }
  if (needsTrail) out += '*';
  return out;
}

function isSimpleIpLiteral(val: string): boolean {
  return parseIpv4ToUint32(val) !== null || parseIpv6ToHextets(val) !== null;
}

function resolveDslBaseField(target: SigmaResolvedFieldTarget, unmappedPrefix = 'unmapped'): string {
  if (target.unmappedKey) {
    const safeKey = assertSafeUnmappedKey(target.unmappedKey);
    return `${unmappedPrefix}.${safeKey}`;
  }
  return target.column;
}

function dslFieldNameForString(target: SigmaResolvedFieldTarget, unmappedPrefix = 'unmapped'): string {
  const base = resolveDslBaseField(target, unmappedPrefix);
  return !target.unmappedKey && target.fieldType === 'ip' ? `${base}.keyword` : base;
}

function assertNoConflictingModifiers(
  modSet: ReadonlySet<string>,
  operatorMod: string,
  disallowed: readonly string[],
): void {
  for (const bad of disallowed) {
    if (modSet.has(bad)) {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_CONFLICT,
        `Cannot combine '${operatorMod}' with '${bad}'`,
      );
    }
  }
}

/**
 * Wraps an OpenSearch Query DSL clause in `{ bool: { must_not: [clause] } }`.
 */
export function makeDslNot(clause: OpenSearchDslQuery): OpenSearchDslQuery {
  return { bool: { must_not: [clause] } };
}

/**
 * Conjoins one or more OpenSearch Query DSL clauses using `{ bool: { must: [...] } }`.
 */
export function makeDslAnd(clauses: readonly OpenSearchDslQuery[]): OpenSearchDslQuery {
  if (clauses.length === 1) return clauses[0]!;
  return { bool: { must: [...clauses] } };
}

/**
 * Disjoins one or more OpenSearch Query DSL clauses using `{ bool: { should: [...], minimum_should_match: 1 } }`.
 */
export function makeDslOr(clauses: readonly OpenSearchDslQuery[]): OpenSearchDslQuery {
  if (clauses.length === 1) return clauses[0]!;
  return { bool: { should: [...clauses], minimum_should_match: 1 } };
}

/**
 * Compiles a single Sigma scalar value and positive modifier set into an OpenSearch Query DSL predicate.
 */
export function compileSingleDslScalar(
  target: SigmaResolvedFieldTarget,
  positiveModifiers: readonly string[],
  rawValue: SigmaScalar,
  unmappedPrefix: string,
): { clause: OpenSearchDslQuery; paramCount: number } {
  const modSet = new Set(positiveModifiers);
  const dslBaseField = resolveDslBaseField(target, unmappedPrefix);
  const isDirectNumeric = !target.unmappedKey && target.fieldType === 'integer';
  const isDirectIp = !target.unmappedKey && target.fieldType === 'ip';

  if (modSet.has('exists')) {
    if (typeof rawValue !== 'boolean') {
      throw new SigmaError(SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_VALUE, `'exists' modifier requires boolean value`);
    }
    const existsClause: OpenSearchDslQuery = { exists: { field: dslBaseField } };
    return { clause: rawValue ? existsClause : makeDslNot(existsClause), paramCount: 1 };
  }

  if (rawValue === null) {
    validateModifierCombination(positiveModifiers, target.canonicalField, [rawValue]);
    return { clause: makeDslNot({ exists: { field: dslBaseField } }), paramCount: 1 };
  }

  const cmpKey = modSet.has('gt')
    ? 'gt'
    : modSet.has('gte')
      ? 'gte'
      : modSet.has('lt')
        ? 'lt'
        : modSet.has('lte')
          ? 'lte'
          : null;

  if (cmpKey !== null) {
    assertNoConflictingModifiers(modSet, cmpKey, [
      'contains', 'startswith', 'endswith', 're', 'base64', 'base64offset', 'cidr', 'windash',
    ]);
    if (typeof rawValue !== 'number' && typeof rawValue !== 'string') {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_VALUE,
        `Relational operator '${cmpKey}' requires number or string`,
      );
    }
    const rangeVal =
      typeof rawValue === 'number'
        ? rawValue
        : isDirectNumeric && /^-?\d+(\.\d+)?$/.test(rawValue.trim())
          ? Number(rawValue.trim())
          : rawValue;
    return { clause: { range: { [dslBaseField]: { [cmpKey]: rangeVal } } }, paramCount: 1 };
  }

  if (modSet.has('cidr')) {
    assertNoConflictingModifiers(modSet, 'cidr', [
      'contains', 'startswith', 'endswith', 're', 'base64', 'base64offset', 'windash',
    ]);
    if (typeof rawValue !== 'string') {
      throw new SigmaError(SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_VALUE, `'cidr' requires string CIDR value`);
    }
    compileCidrPredicate(target, rawValue, 'sqlite');
    return { clause: { term: { [dslBaseField]: rawValue.trim() } }, paramCount: 1 };
  }

  if (modSet.has('re')) {
    assertNoConflictingModifiers(modSet, 're', [
      'contains', 'startswith', 'endswith', 'base64', 'base64offset', 'windash',
    ]);
    if (typeof rawValue !== 'string') {
      throw new SigmaError(SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_VALUE, `'re' requires string regex pattern`);
    }
    const { lucenePattern, caseInsensitive } = translatePcreToLuceneRegexp(rawValue, positiveModifiers);
    const targetField = dslFieldNameForString(target, unmappedPrefix);
    return {
      clause: {
        regexp: {
          [targetField]: { value: lucenePattern, flags: 'NONE', case_insensitive: caseInsensitive },
        },
      },
      paramCount: 1,
    };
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

  const compileDslString = (
    val: string,
    c: boolean,
    sw: boolean,
    ew: boolean,
    cased: boolean,
  ): OpenSearchDslQuery => {
    const { tokens, hasWildcard, literalString } = tokenizeSigmaWildcards(val);
    const needsPattern = c || sw || ew || hasWildcard;

    if (!needsPattern) {
      if (isDirectNumeric && /^-?\d+$/.test(literalString.trim())) {
        return { term: { [dslBaseField]: Number(literalString.trim()) } };
      }
      if (isDirectIp) {
        if (isSimpleIpLiteral(literalString)) {
          return { term: { [dslBaseField]: literalString.trim() } };
        }
        return {
          term: { [`${dslBaseField}.keyword`]: { value: literalString, case_insensitive: !cased } },
        };
      }
      return { term: { [dslBaseField]: { value: literalString, case_insensitive: !cased } } };
    }

    const strField = dslFieldNameForString(target, unmappedPrefix);
    if (sw && !c && !ew && !hasWildcard) {
      return { prefix: { [strField]: { value: literalString, case_insensitive: !cased } } };
    }

    const wildcardPat = tokensToOpenSearchWildcard(tokens, c || ew, c || sw);
    return { wildcard: { [strField]: { value: wildcardPat, case_insensitive: !cased } } };
  };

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
        `Value '${strVal}' yielded zero base64offset fragments`,
      );
    }
    const clauses = encodedSlices.map((frag) => compileDslString(frag, true, false, false, true));
    return { clause: makeDslOr(clauses), paramCount: clauses.length };
  }

  if (hasBase64) {
    const strVal = String(rawValue);
    const variants = hasWindash ? expandWindashVariants(strVal) : [strVal];
    const clauses = variants.map((v) =>
      compileDslString(
        encodeStringWithEncoding(v, encoding).toString('base64'),
        hasContains,
        hasStartswith,
        hasEndswith,
        true,
      ),
    );
    return { clause: makeDslOr(clauses), paramCount: clauses.length };
  }

  if (hasWindash) {
    const variants = expandWindashVariants(String(rawValue));
    const clauses = variants.map((v) =>
      compileDslString(v, hasContains, hasStartswith, hasEndswith, hasCased),
    );
    return { clause: makeDslOr(clauses), paramCount: clauses.length };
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
    return { clause: { term: { [dslBaseField]: numVal } }, paramCount: 1 };
  }

  return {
    clause: compileDslString(String(rawValue), hasContains, hasStartswith, hasEndswith, hasCased),
    paramCount: 1,
  };
}

/**
 * Compiles a named Sigma selection field (with optional modifiers and value list) into OpenSearch Query DSL.
 */
export function compileFieldToDsl(
  rawFieldKey: string,
  rawFieldValue: SigmaScalar | readonly SigmaScalar[],
  referencedColumns: Set<string>,
  referencedFields: Set<string>,
  schemaRegistry?: SigmaSchemaRegistry,
): { clause: OpenSearchDslQuery; paramCount: number } {
  const { target, modifiers } = parseFieldAndModifiers(rawFieldKey, schemaRegistry);
  const unmappedPrefix = schemaRegistry?.getProfile().unmappedOpenSearchPrefix ?? 'unmapped';
  const dslBaseField = resolveDslBaseField(target, unmappedPrefix);
  referencedColumns.add(target.column);
  referencedFields.add(target.canonicalField);

  const modSet = new Set(modifiers);
  const useAll = modSet.has('all');
  const hasNeq = modSet.has('neq');
  const hasExists = modSet.has('exists');
  const values: readonly SigmaScalar[] = Array.isArray(rawFieldValue)
    ? rawFieldValue
    : [rawFieldValue as SigmaScalar];

  if (values.length === 0) {
    throw new SigmaError(SIGMA_ERROR_CODES.ERR_SIGMA_EMPTY_VALUE_LIST, `Field '${rawFieldKey}' has an empty array`);
  }

  validateModifierCombination(modifiers, rawFieldKey, values);

  if (hasExists) {
    if (values.length !== 1 || typeof values[0] !== 'boolean') {
      throw new SigmaError(SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_VALUE, `'exists' modifier requires boolean value`);
    }
    const wantPresent = hasNeq ? !values[0] : values[0];
    const existsClause: OpenSearchDslQuery = { exists: { field: dslBaseField } };
    return { clause: wantPresent ? existsClause : makeDslNot(existsClause), paramCount: 1 };
  }

  const positiveModifiers = hasNeq ? modifiers.filter((m) => m !== 'neq') : modifiers;
  const posModSet = new Set(positiveModifiers);

  if (hasNeq && values.length === 1 && values[0] === null) {
    return { clause: { exists: { field: dslBaseField } }, paramCount: 1 };
  }

  const wrapNeq = (inner: { clause: OpenSearchDslQuery; paramCount: number }) =>
    hasNeq ? { clause: makeDslNot(inner.clause), paramCount: inner.paramCount } : inner;

  const isDirectNumeric = !target.unmappedKey && target.fieldType === 'integer';
  const isDirectIp = !target.unmappedKey && target.fieldType === 'ip';

  if (
    values.length > 1 &&
    !useAll &&
    (positiveModifiers.length === 0 || (positiveModifiers.length === 1 && posModSet.has('cased')))
  ) {
    const isCased = posModSet.has('cased');
    const allSimple = values.every((v) => {
      if (v === null || typeof v === 'boolean') return false;
      const s = String(v);
      const tok = tokenizeSigmaWildcards(s);
      if (tok.hasWildcard) return false;
      if (isDirectNumeric) return /^-?\d+$/.test(s.trim());
      if (isDirectIp) return isSimpleIpLiteral(s);
      return isCased || !/[a-zA-Z]/.test(s);
    });
    if (allSimple) {
      const normalizedVals = values.map((v) => (isDirectNumeric ? Number(String(v).trim()) : String(v)));
      return wrapNeq({ clause: { terms: { [dslBaseField]: normalizedVals } }, paramCount: normalizedVals.length });
    }
  }

  const compiled = values.map((val) => compileSingleDslScalar(target, positiveModifiers, val, unmappedPrefix));
  const totalParams = compiled.reduce((acc, c) => acc + c.paramCount, 0);
  if (compiled.length === 1) {
    return wrapNeq({ clause: compiled[0]!.clause, paramCount: totalParams });
  }
  const clauses = compiled.map((c) => c.clause);
  return wrapNeq({ clause: useAll ? makeDslAnd(clauses) : makeDslOr(clauses), paramCount: totalParams });
}

/**
 * Compiles a fieldless modifier selection key (e.g. `|all`, `|re`) across `keywordColumns` into OpenSearch Query DSL.
 */
export function compileFieldlessToDsl(
  rawFieldKey: string,
  rawFieldValue: SigmaScalar | readonly SigmaScalar[],
  referencedColumns: Set<string>,
  referencedFields: Set<string>,
  keywordColumns: readonly string[],
  schemaRegistry?: SigmaSchemaRegistry,
): { clause: OpenSearchDslQuery; paramCount: number } {
  const values: readonly SigmaScalar[] = Array.isArray(rawFieldValue)
    ? rawFieldValue
    : [rawFieldValue as SigmaScalar];

  if (values.length === 0) {
    throw new SigmaError(SIGMA_ERROR_CODES.ERR_SIGMA_EMPTY_VALUE_LIST, `Field '${rawFieldKey}' has an empty array`);
  }
  if (keywordColumns.length === 0) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_EMPTY_JOIN,
      'Cannot compile fieldless keyword map with zero keywordColumns',
    );
  }

  const modifiers = parseFieldlessModifiers(rawFieldKey, values);
  const { useAll, hasNeq, effectivePositiveModifiers } = resolveEffectiveFieldlessModifiers(modifiers);
  const unmappedPrefix = schemaRegistry?.getProfile().unmappedOpenSearchPrefix ?? 'unmapped';

  for (const col of keywordColumns) {
    referencedColumns.add(col);
    referencedFields.add(col);
  }

  let paramCount = 0;
  const valueClauses = values.map((val) => {
    const colClauses = keywordColumns.map((col) => {
      const compiled = compileSingleDslScalar(
        { column: col, fieldType: 'string', canonicalField: col },
        effectivePositiveModifiers,
        val,
        unmappedPrefix,
      );
      paramCount += compiled.paramCount;
      return compiled.clause;
    });
    return makeDslOr(colClauses);
  });

  const combined = useAll ? makeDslAnd(valueClauses) : makeDslOr(valueClauses);
  return { clause: hasNeq ? makeDslNot(combined) : combined, paramCount };
}

function compileDslSelectionMap(
  mapObj: SigmaSelectionMap,
  referencedColumns: Set<string>,
  referencedFields: Set<string>,
  keywordColumns: readonly string[],
  schemaRegistry?: SigmaSchemaRegistry,
): { clause: OpenSearchDslQuery; paramCount: number } {
  const entries = Object.entries(mapObj);
  if (entries.length === 0) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_EMPTY_SELECTION_MAP,
      'Selection object must contain at least one field',
    );
  }
  const parts = entries.map(([k, v]) =>
    isFieldlessModifierKey(k)
      ? compileFieldlessToDsl(k, v, referencedColumns, referencedFields, keywordColumns, schemaRegistry)
      : compileFieldToDsl(k, v, referencedColumns, referencedFields, schemaRegistry),
  );
  return { clause: makeDslAnd(parts.map((p) => p.clause)), paramCount: parts.reduce((a, p) => a + p.paramCount, 0) };
}

function compileDslKeywordItem(
  scalar: SigmaScalar,
  referencedColumns: Set<string>,
  referencedFields: Set<string>,
  keywordColumns: readonly string[],
): { clause: OpenSearchDslQuery; paramCount: number } {
  if (scalar === null) {
    throw new SigmaError(SIGMA_ERROR_CODES.ERR_SIGMA_NULL_KEYWORD, 'Keyword search list cannot contain null');
  }
  const { tokens } = tokenizeSigmaWildcards(String(scalar));
  const pat = tokensToOpenSearchWildcard(tokens, true, true);
  const clauses: OpenSearchDslQuery[] = [];
  for (const col of keywordColumns) {
    referencedColumns.add(col);
    referencedFields.add(col);
    clauses.push({ wildcard: { [col]: { value: pat, case_insensitive: true } } });
  }
  return { clause: makeDslOr(clauses), paramCount: clauses.length };
}

/**
 * Compiles a named Sigma selection body (field map, list of field maps, or keyword list) into OpenSearch Query DSL.
 */
export function compileDslSelectionValue(
  selectionValue: SigmaSelectionValue,
  referencedColumns: Set<string>,
  referencedFields: Set<string>,
  keywordColumns: readonly string[],
  schemaRegistry?: SigmaSchemaRegistry,
): { clause: OpenSearchDslQuery; paramCount: number } {
  if (!Array.isArray(selectionValue)) {
    return compileDslSelectionMap(
      selectionValue as SigmaSelectionMap,
      referencedColumns,
      referencedFields,
      keywordColumns,
      schemaRegistry,
    );
  }
  if (selectionValue.length === 0) {
    throw new SigmaError(SIGMA_ERROR_CODES.ERR_SIGMA_EMPTY_SELECTION_LIST, 'Selection array cannot be empty');
  }
  const first = selectionValue[0];
  if (first !== null && typeof first === 'object') {
    const parts = (selectionValue as readonly SigmaSelectionMap[]).map((m) =>
      compileDslSelectionMap(m, referencedColumns, referencedFields, keywordColumns, schemaRegistry),
    );
    return { clause: makeDslOr(parts.map((p) => p.clause)), paramCount: parts.reduce((a, p) => a + p.paramCount, 0) };
  }
  const kwParts = (selectionValue as readonly SigmaScalar[]).map((s) =>
    compileDslKeywordItem(s, referencedColumns, referencedFields, keywordColumns),
  );
  return { clause: makeDslOr(kwParts.map((p) => p.clause)), paramCount: kwParts.reduce((a, p) => a + p.paramCount, 0) };
}
