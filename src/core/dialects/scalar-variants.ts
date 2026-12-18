// SPDX-License-Identifier: Apache-2.0
/**
 * Scalar Modifier & Encoding Expansion for Sigma Dialect Plugin Lowering.
 */

import { SIGMA_ERROR_CODES, SigmaError } from '../errors.js';
import {
  compileCidrPredicate,
  compileJsRegExp,
  encodeBase64Offsets,
  encodeStringWithEncoding,
  expandWindashVariants,
  tokenizeSigmaWildcards,
  validateModifierCombination,
} from '../modifiers.js';
import type { SigmaResolvedFieldTarget } from '../schema-registry.js';
import type { SigmaScalar } from '../schema.js';
import type { DialectScalarPattern } from './types.js';

/**
 * Validates modifiers and expands a scalar field value into normalized {@link DialectScalarPattern} variants.
 */
export function expandScalarVariants(
  target: SigmaResolvedFieldTarget,
  modifiers: readonly string[],
  rawValue: SigmaScalar,
): DialectScalarPattern[] {
  validateModifierCombination(modifiers, target.canonicalField, [rawValue]);
  const posSet = new Set(modifiers.filter((m) => m !== 'neq'));

  if (posSet.has('exists')) {
    if (typeof rawValue !== 'boolean') {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_VALUE,
        `'exists' modifier requires boolean value`,
      );
    }
    return [{ kind: 'exists', value: rawValue }];
  }

  if (rawValue === null) {
    return [{ kind: 'null', value: null }];
  }

  const cmpOp = posSet.has('gt')
    ? '>'
    : posSet.has('gte')
      ? '>='
      : posSet.has('lt')
        ? '<'
        : posSet.has('lte')
          ? '<='
          : undefined;
  if (cmpOp) {
    if (typeof rawValue !== 'number' && typeof rawValue !== 'string') {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_VALUE,
        `Relational operator '${cmpOp}' requires number or string`,
      );
    }
    const coercedValue =
      typeof rawValue === 'string' &&
      !target.unmappedKey &&
      target.fieldType === 'integer' &&
      /^-?\d+(\.\d+)?$/.test(rawValue.trim())
        ? Number(rawValue.trim())
        : rawValue;
    return [{ kind: 'cmp', cmpOp, value: coercedValue }];
  }

  if (posSet.has('cidr')) {
    if (typeof rawValue !== 'string') {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_VALUE,
        `'cidr' requires string CIDR value`,
      );
    }
    compileCidrPredicate(target, rawValue, 'sqlite');
    return [{ kind: 'cidr', value: rawValue.trim() }];
  }

  if (posSet.has('re')) {
    if (typeof rawValue !== 'string') {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_VALUE,
        `'re' requires string regex pattern`,
      );
    }
    const inlineFlags = [
      posSet.has('i') ? 'i' : '',
      posSet.has('m') ? 'm' : '',
      posSet.has('s') ? 's' : '',
    ].join('');
    const finalPattern = inlineFlags ? `(?${inlineFlags})${rawValue}` : rawValue;
    const compiled = compileJsRegExp(finalPattern);
    return [{ kind: 'regex', value: finalPattern, regexPattern: finalPattern, regexFlags: compiled.flags }];
  }

  const hasContains = posSet.has('contains');
  const hasStartswith = posSet.has('startswith');
  const hasEndswith = posSet.has('endswith');
  const hasCased = posSet.has('cased');
  const hasBase64 = posSet.has('base64');
  const hasBase64Offset = posSet.has('base64offset');
  const hasWindash = posSet.has('windash');
  const encoding: 'utf8' | 'utf16le' | 'utf16be' =
    posSet.has('utf16be') ? 'utf16be'
    : (posSet.has('wide') || posSet.has('utf16le') || posSet.has('utf16')) ? 'utf16le'
    : 'utf8';

  const makeStringPat = (val: string, c: boolean, sw: boolean, ew: boolean, cased: boolean): DialectScalarPattern => {
    const tok = tokenizeSigmaWildcards(val);
    return {
      kind: 'string',
      value: val,
      tokens: tok.tokens,
      literalString: tok.literalString,
      hasWildcard: tok.hasWildcard,
      contains: c,
      startswith: sw,
      endswith: ew,
      cased,
    };
  };

  if (hasBase64Offset) {
    const strVal = String(rawValue);
    const variants = hasWindash ? expandWindashVariants(strVal) : [strVal];
    const slices: string[] = [];
    for (const v of variants) {
      for (const s of encodeBase64Offsets(v, encoding)) {
        if (!slices.includes(s)) slices.push(s);
      }
    }
    if (slices.length === 0) {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_BASE64OFFSET_EMPTY,
        `Value '${strVal}' yielded zero base64offset fragments`,
      );
    }
    return slices.map((s) => makeStringPat(s, true, false, false, true));
  }

  if (hasBase64) {
    const strVal = String(rawValue);
    const variants = hasWindash ? expandWindashVariants(strVal) : [strVal];
    return variants.map((v) =>
      makeStringPat(
        encodeStringWithEncoding(v, encoding).toString('base64'),
        hasContains,
        hasStartswith,
        hasEndswith,
        true,
      ),
    );
  }

  if (hasWindash) {
    return expandWindashVariants(String(rawValue)).map((v) =>
      makeStringPat(v, hasContains, hasStartswith, hasEndswith, hasCased),
    );
  }

  if (
    !target.unmappedKey &&
    target.fieldType === 'integer' &&
    !hasContains &&
    !hasStartswith &&
    !hasEndswith &&
    !hasCased &&
    (typeof rawValue === 'number' || (typeof rawValue === 'string' && /^-?\d+$/.test(rawValue.trim())))
  ) {
    return [{
      kind: 'number',
      value: typeof rawValue === 'number' ? rawValue : Number(rawValue.trim()),
    }];
  }

  return [makeStringPat(String(rawValue), hasContains, hasStartswith, hasEndswith, hasCased)];
}
