// SPDX-License-Identifier: Apache-2.0
/**
 * SQLite Sigma Analytical Evaluation Engine + Shared Engine Contracts.
 */

export {
  assertCompatibleSqlDialect,
  type BatchEvalResult,
  buildComplexityBoundedChunks,
  buildCreateTableSqlForProfile,
  clampStreamBatchSize,
  coerceProfileColumnValue,
  DEFAULT_STREAM_BATCH_SIZE,
  type LogsourcePartition,
  normalizeRowObject,
  normalizeRowValue,
  type OcsfEventRecord,
  partitionRulesByActiveLogsource,
  type ResolvedRollingWindowBounds,
  type RollingWindowPruneOptions,
  type RollingWindowPruneResult,
  type RuleEvalResult,
  type StreamLoadOptions,
  type StreamLoadResult,
  validateRollingWindowOptions,
} from './engines/shared.js';
export { assertSafeSqliteFilePath } from './fs-safety.js';
export { SqliteSigmaEngine, type SqliteSigmaEngineOptions } from './engines/sqlite.js';
