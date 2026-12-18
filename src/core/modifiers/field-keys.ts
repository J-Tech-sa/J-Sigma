// SPDX-License-Identifier: Apache-2.0
/**
 * Sigma Field Key & Modifier Combination Parser and Validator.
 */

import { SIGMA_ERROR_CODES, SigmaError } from '../errors.js';
import { resolveSigmaFieldTarget, type SigmaSchemaRegistry } from '../ocsf-mapper.js';
import type { SigmaResolvedFieldTarget } from '../schema-registry.js';
import type { SigmaScalar } from '../schema.js';
import {
  ALLOWED_MODIFIERS,
  ENCODING_MODIFIERS,
  POSITIONAL_STRING_MODIFIERS,
  REGEX_FLAG_MODIFIERS,
  RELATIONAL_MODIFIERS,
} from './types.js';

/**
 * Validates that Sigma field modifiers belong to {@link ALLOWED_MODIFIERS} and have no conflicting combinations.
 */
export function validateModifierCombination(
  modifiers: readonly string[],
  rawFieldKey = '',
  values?: readonly SigmaScalar[],
): void {
  for (const mod of modifiers) {
    if (!ALLOWED_MODIFIERS.has(mod)) {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_UNKNOWN_MODIFIER,
        `Unsupported Sigma modifier '${mod}' on '${rawFieldKey}'`,
      );
    }
  }

  if (values !== undefined && values.some((v) => v === null)) {
    if (modifiers.some((m) => m !== 'all' && m !== 'neq')) {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_CONFLICT,
        `null value cannot be combined with modifiers [${modifiers.join(', ')}]`,
      );
    }
  }

  const modSet = new Set(modifiers);

  if (modSet.has('exists')) {
    for (const mod of modSet) {
      if (mod !== 'exists' && mod !== 'neq') {
        throw new SigmaError(
          SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_CONFLICT,
          `Cannot combine 'exists' with '${mod}' on '${rawFieldKey}'`,
        );
      }
    }
  }

  const relOps = RELATIONAL_MODIFIERS.filter((op) => modSet.has(op));
  if (relOps.length > 1) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_CONFLICT,
      `Cannot combine relational modifiers [${relOps.join(', ')}] on '${rawFieldKey}'`,
    );
  }
  if (relOps.length === 1) {
    const op = relOps[0]!;
    for (const mod of modSet) {
      if (mod !== op && mod !== 'all' && mod !== 'neq') {
        throw new SigmaError(
          SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_CONFLICT,
          `Cannot combine '${op}' with '${mod}' on '${rawFieldKey}'`,
        );
      }
    }
  }

  if (modSet.has('cidr')) {
    for (const mod of modSet) {
      if (mod !== 'cidr' && mod !== 'all' && mod !== 'neq') {
        throw new SigmaError(
          SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_CONFLICT,
          `Cannot combine 'cidr' with '${mod}' on '${rawFieldKey}'`,
        );
      }
    }
  }

  if (modSet.has('re')) {
    for (const mod of modSet) {
      if (mod !== 're' && mod !== 'i' && mod !== 'm' && mod !== 's' && mod !== 'all' && mod !== 'neq') {
        throw new SigmaError(
          SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_CONFLICT,
          `Cannot combine 're' with '${mod}' on '${rawFieldKey}'`,
        );
      }
    }
  } else {
    for (const flag of REGEX_FLAG_MODIFIERS) {
      if (modSet.has(flag)) {
        throw new SigmaError(
          SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_CONFLICT,
          `Regex flag modifier '${flag}' requires 're' modifier on '${rawFieldKey}'`,
        );
      }
    }
  }

  const posOps = POSITIONAL_STRING_MODIFIERS.filter((op) => modSet.has(op));
  if (posOps.length > 1) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_CONFLICT,
      `Cannot combine positional modifiers [${posOps.join(', ')}] on '${rawFieldKey}'`,
    );
  }

  if (modSet.has('base64') && modSet.has('base64offset')) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_CONFLICT,
      `Cannot combine 'base64' with 'base64offset' on '${rawFieldKey}'`,
    );
  }

  const encOps = ENCODING_MODIFIERS.filter((op) => modSet.has(op));
  if (encOps.length > 1) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_CONFLICT,
      `Cannot combine encoding modifiers [${encOps.join(', ')}] on '${rawFieldKey}'`,
    );
  }
}

/**
 * Parsed Sigma field key splitting the resolved OCSF target from validated lowercase modifier names.
 */
export interface ParsedFieldAndModifiers {
  /** Canonical OCSF column or target field identifier. */
  readonly column: string;
  /** Resolved schema target metadata including optional unmapped JSON key details. */
  readonly target: SigmaResolvedFieldTarget;
  /** Validated lowercase Sigma modifier names in declaration order. */
  readonly modifiers: string[];
}

/**
 * Splits a `Field|mod1|mod2` selection key, validates its modifiers, and resolves its OCSF field target.
 */
export function parseFieldAndModifiers(
  rawFieldKey: string,
  schemaRegistry?: SigmaSchemaRegistry,
): ParsedFieldAndModifiers {
  const parts = rawFieldKey.split('|');
  const fieldName = parts[0] ?? '';
  const modifiers = parts.slice(1).map((m) => m.trim().toLowerCase());
  validateModifierCombination(modifiers, rawFieldKey);
  const target = resolveSigmaFieldTarget(fieldName, schemaRegistry);
  return { column: target.canonicalField, target, modifiers };
}

const FIELD_ONLY_MODIFIERS: ReadonlySet<string> = new Set([
  'exists',
  'cidr',
  'gt',
  'gte',
  'lt',
  'lte',
]);

/**
 * Returns `true` when a Sigma selection map key specifies fieldless keyword modifiers (e.g. `|all`, `|re`).
 */
export function isFieldlessModifierKey(rawFieldKey: string): boolean {
  return rawFieldKey.startsWith('|');
}

/**
 * Parses and validates modifiers on a fieldless keyword-map key (e.g. `|all`, `|re`),
 * rejecting malformed modifiers, `null` keyword values, and field-only modifiers.
 */
export function parseFieldlessModifiers(
  rawFieldKey: string,
  values?: readonly SigmaScalar[],
): string[] {
  if (!isFieldlessModifierKey(rawFieldKey)) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_UNKNOWN_MODIFIER,
      `Invalid fieldless modifier key '${rawFieldKey}'`,
    );
  }
  const modifiers = rawFieldKey
    .split('|')
    .slice(1)
    .map((m) => m.trim().toLowerCase());
  if (modifiers.length === 0 || modifiers.some((m) => m.length === 0 || !ALLOWED_MODIFIERS.has(m))) {
    const bad = modifiers.find((m) => m.length === 0 || !ALLOWED_MODIFIERS.has(m)) ?? '';
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_UNKNOWN_MODIFIER,
      `Unsupported Sigma modifier '${bad}' on '${rawFieldKey}'`,
    );
  }
  if (values !== undefined && values.some((v) => v === null)) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_NULL_KEYWORD,
      `Fieldless keyword map '${rawFieldKey}' cannot contain null`,
    );
  }
  validateModifierCombination(modifiers, rawFieldKey, values);
  for (const mod of modifiers) {
    if (FIELD_ONLY_MODIFIERS.has(mod)) {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_CONFLICT,
        `Fieldless keyword map '${rawFieldKey}' cannot use field-only modifier '${mod}'`,
      );
    }
  }
  return modifiers;
}

/**
 * Resolves `all`, `neq`, and effective positive modifiers for a fieldless keyword map,
 * defaulting to `contains` when no positional string or regex modifier is supplied.
 */
export function resolveEffectiveFieldlessModifiers(modifiers: readonly string[]): {
  useAll: boolean;
  hasNeq: boolean;
  effectivePositiveModifiers: string[];
} {
  const modSet = new Set(modifiers);
  const useAll = modSet.has('all');
  const hasNeq = modSet.has('neq');
  const effectivePositiveModifiers = modifiers.filter((m) => m !== 'all' && m !== 'neq');
  if (
    !effectivePositiveModifiers.some(
      (m) => m === 're' || m === 'contains' || m === 'startswith' || m === 'endswith',
    )
  ) {
    effectivePositiveModifiers.push('contains');
  }
  return { useAll, hasNeq, effectivePositiveModifiers };
}
