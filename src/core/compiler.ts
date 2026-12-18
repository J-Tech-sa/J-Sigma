// SPDX-License-Identifier: Apache-2.0
/**
 * Sovereign Sigma Compiler (SQLite, DuckDB & Parameterized OpenSearch Query DSL JSON).
 */

export type {
  BuiltinPluginDialect,
  CompileSigmaOptions,
  CompileSigmaUnifiedOptions,
  CompiledSigmaRule,
  NullPredicateAstIssue,
  NullPredicateKind,
  SigmaDialectSpecifier,
  UnifiedCompiledSigmaRule,
} from './compiler/types.js';
export {
  collectNullPredicateAstIssues,
  extractSelectionMaps,
} from './compiler/diagnostics.js';
export { compileValidatedDetectionRule } from './compiler/sql-compiler.js';
export {
  compileSigma,
  compileSigmaRule,
  compileSigmaRuleToOpenSearchDsl,
  compileSigmaRuleToSql,
} from './compiler/entrypoints.js';
