// SPDX-License-Identifier: Apache-2.0
/**
 * Optional DuckDB Sigma Analytical Evaluation Engine (lazy optional DuckDB Node API loader).
 */

export { type SigmaSchemaProfile, SigmaSchemaRegistry } from './schema-registry.js';
export type {
  BatchEvalResult,
  OcsfEventRecord,
  RollingWindowPruneOptions,
  RollingWindowPruneResult,
  RuleEvalResult,
  StreamLoadOptions,
  StreamLoadResult,
} from './engines/shared.js';
export type {
  DuckDbAppenderLike,
  DuckDbConnectionLike,
  DuckDbInstanceLike,
  DuckDbNodeApiModuleLike,
  DuckDbResultReaderLike,
  DuckDbSigmaEngineOptions,
} from './engines/duckdb-types.js';
export { DuckDbSigmaEngine } from './engines/duckdb.js';
