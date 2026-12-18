// SPDX-License-Identifier: Apache-2.0
/**
 * Shared Engine Contracts, SQL Helpers, Logsource Partition Pruning & NDJSON Streaming.
 */

import fs from 'node:fs';
import { StringDecoder } from 'node:string_decoder';
import type { CompiledSigmaRule } from '../compiler.js';
import { SIGMA_ERROR_CODES, SigmaError } from '../errors.js';
import type { SigmaTargetDialect, SqlBindParam, SqlDialect } from '../modifiers.js';
import { assertSafeSqlIdentifier } from '../ocsf-mapper.js';
import {
  assertPlainOcsfEventRecord,
  type ExtendedOcsfColumnName,
  type SigmaSchemaProfile,
} from '../schema-registry.js';

/**
 * Default batch size (`4,096` rows) used when streaming NDJSON telemetry into SQLite or DuckDB.
 */
export const DEFAULT_STREAM_BATCH_SIZE = 4096;

/**
 * Maximum single NDJSON line length permitted during streaming ingestion (`4 MiB`).
 */
export const MAX_NDJSON_LINE_CHARS = 4 * 1024 * 1024;

/**
 * Normalized OCSF telemetry event record accepted by local evaluation engines.
 */
export type OcsfEventRecord = Partial<Record<ExtendedOcsfColumnName, string | number | null>> & {
  readonly unmapped?: Readonly<Record<string, string | number | boolean | null>> | undefined;
  readonly [extraKey: string]: unknown;
};

/**
 * Rolling retention bounds passed to `SqliteSigmaEngine.pruneRollingWindow()`,
 * `DuckDbSigmaEngine.pruneRollingWindow()`, and `loadFromNdjsonStream({ rollingWindow })`.
 */
export interface RollingWindowPruneOptions {
  readonly maxAgeSeconds?: number | undefined;
  readonly maxRows?: number | undefined;
  readonly referenceTimeIso?: string | undefined;
}

/**
 * Validated rolling-window retention bounds resolved by {@link validateRollingWindowOptions}.
 */
export interface ResolvedRollingWindowBounds {
  readonly maxAgeSeconds?: number | undefined;
  readonly maxRows?: number | undefined;
  readonly cutoffEpochSeconds?: number | undefined;
}

/**
 * Validates rolling-window retention options (`maxAgeSeconds`, `maxRows`, `referenceTimeIso`)
 * and resolves an optional UTC epoch cutoff in seconds.
 */
export function validateRollingWindowOptions(
  options: RollingWindowPruneOptions,
): ResolvedRollingWindowBounds {
  if (!options || typeof options !== 'object') {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_INVALID_ROLLING_WINDOW,
      'Rolling window options must be an object',
    );
  }
  if (options.maxAgeSeconds !== undefined) {
    if (!Number.isFinite(options.maxAgeSeconds) || options.maxAgeSeconds < 0) {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_INVALID_ROLLING_WINDOW,
        `maxAgeSeconds must be finite >= 0 (got ${String(options.maxAgeSeconds)})`,
      );
    }
  }
  if (options.maxRows !== undefined) {
    if (!Number.isInteger(options.maxRows) || !Number.isFinite(options.maxRows) || options.maxRows < 0) {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_INVALID_ROLLING_WINDOW,
        `maxRows must be a finite non-negative integer (got ${String(options.maxRows)})`,
      );
    }
  }

  let cutoffEpochSeconds: number | undefined;
  if (options.maxAgeSeconds !== undefined && options.maxAgeSeconds > 0) {
    const refIso = options.referenceTimeIso ?? new Date().toISOString();
    const refMs = typeof refIso === 'string' ? Date.parse(refIso) : Number.NaN;
    if (!Number.isFinite(refMs)) {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_INVALID_REFERENCE_TIME,
        `Invalid ISO timestamp '${String(refIso)}'`,
      );
    }
    cutoffEpochSeconds = Math.floor(refMs / 1000) - Math.trunc(options.maxAgeSeconds);
  }

  return {
    ...(options.maxAgeSeconds !== undefined ? { maxAgeSeconds: options.maxAgeSeconds } : {}),
    ...(options.maxRows !== undefined ? { maxRows: options.maxRows } : {}),
    ...(cutoffEpochSeconds !== undefined ? { cutoffEpochSeconds } : {}),
  };
}

/**
 * Summary of rows inspected and deleted during a SQLite or DuckDB rolling-window prune transaction.
 */
export interface RollingWindowPruneResult {
  readonly beforeCount: number;
  readonly afterCount: number;
  readonly prunedRows: number;
  readonly prunedByAge: number;
  readonly prunedByMaxRows: number;
  readonly cutoffEpochSeconds?: number | undefined;
}

/**
 * Options controlling chunked NDJSON streaming ingestion via `loadFromNdjsonStream()`.
 */
export interface StreamLoadOptions {
  readonly batchSize?: number | undefined;
  readonly maxLines?: number | undefined;
  readonly onBatch?: (info: {
    readonly batchIndex: number;
    readonly batchRows: number;
    readonly totalLoaded: number;
    readonly rssBytes: number;
  }) => void | Promise<void>;
  readonly rollingWindow?: RollingWindowPruneOptions | undefined;
}

/**
 * Ingestion metrics returned by `loadFromNdjsonStream()`.
 */
export interface StreamLoadResult {
  readonly loadedRows: number;
  readonly batches: number;
  readonly peakRssBytes: number;
  readonly elapsedMs: number;
  readonly prunedRows?: number | undefined;
}

/**
 * Evaluation result for a single compiled Sigma rule against loaded OCSF events.
 */
export interface RuleEvalResult {
  readonly ruleId: string;
  readonly title: string;
  readonly matchedCount: number;
  readonly matchedEventUids: readonly string[];
  readonly rows: ReadonlyArray<Record<string, unknown>>;
  readonly elapsedMs: number;
}

/**
 * Batch evaluation summary returned by `SqliteSigmaEngine.evaluateBatch` and `DuckDbSigmaEngine.evaluateBatch`.
 */
export interface BatchEvalResult {
  readonly dialect: SigmaTargetDialect;
  readonly totalEvents: number;
  readonly totalRules: number;
  readonly elapsedMs: number;
  readonly eventsPerSec: number;
  readonly matchesByRuleId: Readonly<Record<string, readonly string[]>>;
  /**
   * External Evaluator Extension Seam: populated only when an external
   * multi-event rule evaluator provides pre-aggregated rows for rules carrying
   * `isCorrelation === true`. Single-event core compilation leaves this empty.
   */
  readonly correlationRowsByRuleId: Readonly<Record<string, ReadonlyArray<Record<string, unknown>>>>;
}

/**
 * Verifies a compiled rule is valid and targets `expectedDialect` (or `opensearch_dsl` with matching `sqlFallbackDialect`).
 */
export function assertCompatibleSqlDialect(
  compiled: CompiledSigmaRule,
  expectedDialect: SqlDialect,
): void {
  if (!compiled.valid) {
    const prefix = compiled.ruleId ? `${compiled.ruleId}: ` : '';
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_EVAL_INVALID_RULE,
      `${prefix}${compiled.errors.join('; ')}`,
    );
  }
  if (compiled.dialect === 'opensearch_dsl') {
    if (compiled.sqlFallbackDialect !== expectedDialect) {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_DIALECT_MISMATCH,
        `Rule '${compiled.ruleId}' compiled for 'opensearch_dsl' with sqlFallbackDialect='${String(compiled.sqlFallbackDialect ?? 'unset')}' cannot be evaluated on '${expectedDialect}'`,
      );
    }
  } else if (compiled.dialect !== expectedDialect) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_DIALECT_MISMATCH,
      `Expected '${expectedDialect}', got '${compiled.dialect}' for rule '${compiled.ruleId}'`,
    );
  }
  if (typeof compiled.sql !== 'string' || compiled.sql.trim().length === 0) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_DIALECT_MISMATCH,
      `Rule '${compiled.ruleId}' compiled for '${compiled.dialect}' has empty SQL`,
    );
  }
}

/**
 * Clamps streaming NDJSON batch size into `[64, 16384]`, defaulting to {@link DEFAULT_STREAM_BATCH_SIZE}.
 */
export function clampStreamBatchSize(batchSize?: number): number {
  if (batchSize === undefined || !Number.isFinite(batchSize)) {
    return DEFAULT_STREAM_BATCH_SIZE;
  }
  return Math.max(64, Math.min(16384, Math.trunc(batchSize)));
}

/**
 * Converts safe `bigint` SQL result scalars to JS `number` (or string outside safe integer bounds).
 */
export function normalizeRowValue(v: unknown): unknown {
  if (typeof v === 'bigint') {
    if (v >= BigInt(Number.MIN_SAFE_INTEGER) && v <= BigInt(Number.MAX_SAFE_INTEGER)) {
      return Number(v);
    }
    return v.toString();
  }
  return v;
}

/**
 * Normalizes all column values in a SQL result row object via {@link normalizeRowValue}.
 */
export function normalizeRowObject(row: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(row)) {
    out[k] = normalizeRowValue(v);
  }
  return out;
}

/**
 * Generates an identifier-validated `CREATE TABLE IF NOT EXISTS` DDL statement for the active {@link SigmaSchemaProfile}.
 */
export function buildCreateTableSqlForProfile(
  dialect: 'sqlite' | 'duckdb',
  tableName: string,
  profile: SigmaSchemaProfile,
): string {
  const safeTable = assertSafeSqlIdentifier(tableName, 'tableName');
  const colDefs = profile.columns.map((col) => {
    const sqlType = profile.numericColumns.has(col)
      ? 'INTEGER'
      : dialect === 'sqlite'
        ? 'TEXT'
        : 'VARCHAR';
    return `  ${col} ${sqlType}`;
  });
  return `CREATE TABLE IF NOT EXISTS ${safeTable} (\n${colDefs.join(',\n')}\n)`;
}

/**
 * Partitions compiled rules into SQL `CASE` evaluation chunks bounded by rule count and bind-parameter count.
 */
export function buildComplexityBoundedChunks(
  rules: readonly CompiledSigmaRule[],
  maxChunkSize: number,
  maxChunkParams: number,
): CompiledSigmaRule[][] {
  const chunks: CompiledSigmaRule[][] = [];
  let current: CompiledSigmaRule[] = [];
  let currentParams = 0;
  for (const rule of rules) {
    const pLen = rule.detectionParams?.length ?? rule.params.length;
    if (pLen > maxChunkParams) {
      if (current.length > 0) {
        chunks.push(current);
        current = [];
        currentParams = 0;
      }
      chunks.push([rule]);
      continue;
    }
    if (current.length >= maxChunkSize || currentParams + pLen > maxChunkParams) {
      chunks.push(current);
      current = [];
      currentParams = 0;
    }
    current.push(rule);
    currentParams += pLen;
  }
  if (current.length > 0) chunks.push(current);
  return chunks;
}

/**
 * Coerces an OCSF event property value to the column's SQL type (`INTEGER`, JSON text, or scalar text/null).
 */
export function coerceProfileColumnValue(
  col: string,
  val: unknown,
  profile: SigmaSchemaProfile,
): string | number | null {
  if (val === undefined || val === null) return null;
  if (profile.numericColumns.has(col)) {
    if (typeof val === 'number' && Number.isFinite(val)) return Math.trunc(val);
    if (typeof val === 'string' && /^-?\d+$/.test(val.trim())) return Number(val.trim());
    return null;
  }
  if (col === profile.unmappedJsonColumn && typeof val === 'object') {
    return JSON.stringify(val);
  }
  return typeof val === 'string' ? val : String(val);
}

/**
 * Compiled rules grouped by active `(logsource_product, logsource_category)` partition for outer `WHERE` pruning.
 */
export interface LogsourcePartition {
  readonly product: string;
  readonly category: string;
  readonly outerWhereSql: string;
  readonly outerWhereParams: readonly SqlBindParam[];
  readonly rules: CompiledSigmaRule[];
}

/**
 * Prunes detection rules whose `(product, category)` logsource has zero ingested rows and groups survivors by partition.
 */
export function partitionRulesByActiveLogsource(
  detectionRules: readonly CompiledSigmaRule[],
  activeBuckets: ReadonlyMap<string, number>,
  activeByProduct: ReadonlyMap<string, number>,
  activeByCategory: ReadonlyMap<string, number>,
  totalEvents: number,
): LogsourcePartition[] {
  if (totalEvents === 0) return [];
  const grouped = new Map<
    string,
    { product: string; category: string; activeCats: Set<string>; rules: CompiledSigmaRule[] }
  >();

  for (const rule of detectionRules) {
    const prod = rule.logsource.product ?? '';
    const cat = rule.logsource.category ?? '';
    const rawCat = rule.logsource.rawCategory;
    const matchedCats: string[] = [];
    if (cat) {
      const catPresent = prod
        ? activeBuckets.has(`${prod}\u0000${cat}`)
        : activeByCategory.has(cat);
      if (catPresent) matchedCats.push(cat);
      if (
        rawCat &&
        rawCat !== cat &&
        (prod ? activeBuckets.has(`${prod}\u0000${rawCat}`) : activeByCategory.has(rawCat))
      ) {
        matchedCats.push(rawCat);
      }
      if (matchedCats.length === 0) continue;
    } else if (prod) {
      if (!activeByProduct.has(prod)) continue;
    }

    const key = `${prod}\u0000${cat}`;
    let part = grouped.get(key);
    if (!part) {
      part = {
        product: prod,
        category: cat,
        activeCats: new Set<string>(),
        rules: [],
      };
      grouped.set(key, part);
    }
    for (const mc of matchedCats) part.activeCats.add(mc);
    part.rules.push(rule);
  }

  return Array.from(grouped.values()).map((g) => {
    const conds: string[] = [];
    const params: SqlBindParam[] = [];
    if (g.product) {
      conds.push('logsource_product = ?');
      params.push(g.product);
    }
    if (g.activeCats.size === 1) {
      const onlyCat = Array.from(g.activeCats)[0]!;
      conds.push('logsource_category = ?');
      params.push(onlyCat);
    } else if (g.activeCats.size > 1) {
      const cats = Array.from(g.activeCats);
      conds.push(`logsource_category IN (${cats.map(() => '?').join(', ')})`);
      params.push(...cats);
    }
    return {
      product: g.product,
      category: g.category,
      outerWhereSql: conds.length > 0 ? ` WHERE ${conds.join(' AND ')}` : '',
      outerWhereParams: params,
      rules: g.rules,
    };
  });
}

/**
 * Callbacks and options controlling {@link streamNdjsonLines} bounded batch ingestion.
 */
export interface NdjsonLineStreamCallbacks {
  readonly options?: StreamLoadOptions | undefined;
  readonly onRecord: (record: OcsfEventRecord) => void;
  readonly onFlushBatch: (pendingCount: number) => number | Promise<number>;
}

/**
 * Streams an NDJSON file in bounded UTF-8 chunks (`64 KiB` HWM, max `4 MiB` per line),
 * validates each plain OCSF object, invokes `onRecord`, flushes bounded batches via
 * `onFlushBatch`, and emits progress metrics.
 */
export async function streamNdjsonLines(
  ndjsonPath: string,
  callbacks: NdjsonLineStreamCallbacks,
): Promise<StreamLoadResult> {
  const { options } = callbacks;
  const t0 = performance.now();
  const batchSize = clampStreamBatchSize(options?.batchSize);
  const maxLines =
    options?.maxLines !== undefined && Number.isInteger(options.maxLines) && options.maxLines > 0
      ? options.maxLines
      : undefined;

  let peakRssBytes = process.memoryUsage().rss;
  let loadedRows = 0;
  let batches = 0;
  let pendingInBatch = 0;
  let inCallback = false;

  const flushBatch = async (): Promise<void> => {
    if (pendingInBatch === 0) return;
    const count = await callbacks.onFlushBatch(pendingInBatch);
    pendingInBatch = 0;
    loadedRows += count;
    batches += 1;
    const rss = process.memoryUsage().rss;
    if (rss > peakRssBytes) peakRssBytes = rss;
    if (options?.onBatch) {
      await options.onBatch({
        batchIndex: batches,
        batchRows: count,
        totalLoaded: loadedRows,
        rssBytes: rss,
      });
    }
  };

  const processLine = async (rawLine: string): Promise<boolean> => {
    const trimmed = rawLine.trim();
    if (trimmed.length === 0) return false;
    inCallback = true;
    const parsed = JSON.parse(trimmed) as unknown;
    assertPlainOcsfEventRecord(parsed, 'NDJSON stream line');
    callbacks.onRecord(parsed as OcsfEventRecord);
    pendingInBatch += 1;
    if (maxLines !== undefined && loadedRows + pendingInBatch >= maxLines) {
      await flushBatch();
      inCallback = false;
      return true;
    }
    if (pendingInBatch >= batchSize) {
      await flushBatch();
    }
    inCallback = false;
    return false;
  };

  const throwLineTooLong = (): never => {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_CLI_IO,
      `NDJSON line exceeds maximum allowed length (${MAX_NDJSON_LINE_CHARS} chars) in '${ndjsonPath}'`,
    );
  };

  let stream: fs.ReadStream | undefined;
  const decoder = new StringDecoder('utf8');
  let leftover = '';
  let stopRequested = false;

  try {
    stream = fs.createReadStream(ndjsonPath, { highWaterMark: 64 * 1024 });
    for await (const rawChunk of stream) {
      const chunkText =
        typeof rawChunk === 'string' ? rawChunk : decoder.write(rawChunk as Uint8Array);
      if (chunkText.length === 0) continue;

      let start = 0;
      let nlIdx = chunkText.indexOf('\n');
      if (nlIdx === -1) {
        if (leftover.length + chunkText.length > MAX_NDJSON_LINE_CHARS) throwLineTooLong();
        leftover += chunkText;
        continue;
      }
      while (nlIdx !== -1) {
        const segLen = leftover.length + (nlIdx - start);
        if (segLen > MAX_NDJSON_LINE_CHARS) throwLineTooLong();
        const line =
          leftover.length > 0
            ? leftover + chunkText.slice(start, nlIdx)
            : chunkText.slice(start, nlIdx);
        leftover = '';
        start = nlIdx + 1;
        if (await processLine(line)) {
          stopRequested = true;
          break;
        }
        nlIdx = chunkText.indexOf('\n', start);
      }
      if (stopRequested) break;
      const remLen = chunkText.length - start;
      if (remLen > MAX_NDJSON_LINE_CHARS) throwLineTooLong();
      if (remLen > 0) leftover = chunkText.slice(start);
    }

    if (!stopRequested) {
      const decoderTail = decoder.end();
      if (decoderTail.length > 0) {
        if (leftover.length + decoderTail.length > MAX_NDJSON_LINE_CHARS) {
          throwLineTooLong();
        }
        leftover += decoderTail;
      }
      if (leftover.length > 0) {
        await processLine(leftover);
        leftover = '';
      }
    }

    inCallback = true;
    await flushBatch();
    inCallback = false;

    peakRssBytes = Math.max(peakRssBytes, process.memoryUsage().rss);
    return {
      loadedRows,
      batches,
      peakRssBytes,
      elapsedMs: Math.max(performance.now() - t0, 0.001),
    };
  } catch (err) {
    if (err instanceof SigmaError || inCallback) {
      throw err;
    }
    const msg = err instanceof Error ? err.message : String(err);
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_CLI_IO,
      `Failed to read events NDJSON '${ndjsonPath}': ${msg}`,
      { cause: err },
    );
  } finally {
    if (stream && !stream.destroyed) {
      stream.destroy();
    }
  }
}
