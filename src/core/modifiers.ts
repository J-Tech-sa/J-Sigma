// SPDX-License-Identifier: Apache-2.0
/**
 * Sigma Field Modifier Compiler (SQLite & DuckDB Parameterized Predicates + Shared Encoders).
 */

export { LinearRegExp } from './linear-regex.js';
export {
  ALLOWED_MODIFIERS,
  joinFragmentsBalanced,
  type SigmaTargetDialect,
  type SqlBindParam,
  type SqlDialect,
  type SqlPredicateFragment,
  type WildcardToken,
} from './modifiers/types.js';
export {
  isFieldlessModifierKey,
  type ParsedFieldAndModifiers,
  parseFieldAndModifiers,
  parseFieldlessModifiers,
  resolveEffectiveFieldlessModifiers,
  validateModifierCombination,
} from './modifiers/field-keys.js';
export {
  tokenizeSigmaWildcards,
  tokensToGlobPattern,
  tokensToLikePattern,
} from './modifiers/wildcards.js';
export {
  encodeBase64Offsets,
  type EncodedByteView,
  encodeStringWithEncoding,
  expandWindashVariants,
} from './modifiers/encoding.js';
export {
  matchIpCidr,
  parseIpv4ToUint32,
  parseIpv6ToBigInt,
  parseIpv6ToHextets,
} from './modifiers/cidr-ip.js';
export {
  compileCidrPredicate,
  compileIpv4CidrPredicate,
  compileIpv6CidrPredicate,
} from './modifiers/cidr-ipv6.js';
export {
  assertSafeJsRegexPattern,
  compileJsRegExp,
  MAX_NESTED_BOUNDED_REPETITIONS,
  MAX_SIGMA_REGEX_PATTERN_LENGTH,
  normalizeExtendedRegexPattern,
} from './modifiers/regex-api.js';
export {
  compileFieldCondition,
  compileFieldConditionWithRegistry,
  compileFieldlessSqlCondition,
} from './modifiers/sql-compiler.js';
