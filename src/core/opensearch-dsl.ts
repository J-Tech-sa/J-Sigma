// SPDX-License-Identifier: Apache-2.0
/**
 * Strictly Parameterized OpenSearch Query DSL (JSON) Compiler & Local Evaluator Facade.
 */

export type {
  DslBatchEvalResult,
  DslEvaluatableRule,
  DslRuleEvalResult,
  OpenSearchCompileResult,
  OpenSearchDslEvalOptions,
  OpenSearchDslQuery,
  RegexCompatibilityIssue,
  RegexCompatibilityReport,
  RegexUnsupportedFeatureKind,
} from './opensearch-dsl/types.js';
export {
  assertRegexEngineCompatibility,
  inspectRegexCompatibility,
} from './opensearch-dsl/regex-compat.js';
export { translatePcreToLuceneRegexp } from './opensearch-dsl/regex-translate.js';
export { compileValidatedDetectionRuleToOpenSearchDsl } from './opensearch-dsl/query-compiler.js';
export { evaluateOpenSearchDslOnEvent } from './opensearch-dsl/evaluator.js';
export { InMemoryOpenSearchDslEngine } from './opensearch-dsl/engine.js';
