// SPDX-License-Identifier: Apache-2.0
/**
 * DuckDB Ingestion Loaders (NDJSON Streaming, SQLite Bulk Copy) & Rolling-Window Pruning.
 */

import { SIGMA_ERROR_CODES, SigmaError } from '../errors.js';
import { assertSafeSqliteFilePath } from '../fs-safety.js';
import { assertSafeSqlIdentifier } from '../ocsf-mapper.js';
import {
  assertPlainOcsfEventRecord,
  enrichOcsfEventExtendedFields,
  type SigmaSchemaProfile,
} from '../schema-registry.js';
import { getDatabaseSyncConstructor } from '../sqlite-builtin.js';
import {
  type DuckDbAppenderLike,
  type DuckDbConnectionLike,
  SQLITE_STREAM_BATCH_SIZE,
} from './duckdb-types.js';
import {
  coerceProfileColumnValue,
  normalizeRowValue,
  type OcsfEventRecord,
  type RollingWindowPruneOptions,
  type RollingWindowPruneResult,
  type StreamLoadOptions,
  type StreamLoadResult,
  streamNdjsonLines,
  validateRollingWindowOptions,
} from './shared.js';

/**
 * Returns the total number of OCSF event rows currently stored in a DuckDB table.
 */
export async function countDuckDbEvents(
  conn: DuckDbConnectionLike,
  tableName: string,
): Promise<number> {
  const res = await conn.runAndReadAll(`SELECT COUNT(*) AS cnt FROM ${tableName}`);
  const rows = res.getRowObjects();
  return Number(normalizeRowValue(rows[0]?.['cnt']) ?? 0);
}

/**
 * Enriches and appends a single OCSF event record into an active `DuckDBAppender`.
 */
export function appendEnrichedRow(
  appender: DuckDbAppenderLike,
  rawEv: OcsfEventRecord,
  schemaProfile: SigmaSchemaProfile,
): void {
  const ev = enrichOcsfEventExtendedFields(rawEv, schemaProfile);
  const numericCols = schemaProfile.numericColumns;
  for (const col of schemaProfile.columns) {
    const coerced = coerceProfileColumnValue(col, ev[col], schemaProfile);
    if (coerced === null) {
      appender.appendNull();
    } else if (numericCols.has(col)) {
      appender.appendInteger(Number(coerced));
    } else {
      appender.appendVarchar(String(coerced));
    }
  }
  appender.endRow();
}

/**
 * Transactionally prunes aged or excess OCSF rows from DuckDB by `maxAgeSeconds` and/or `maxRows`.
 */
export async function pruneRollingWindowDuckDb(
  conn: DuckDbConnectionLike,
  tableName: string,
  options: RollingWindowPruneOptions,
): Promise<RollingWindowPruneResult> {
  const { cutoffEpochSeconds, maxRows } = validateRollingWindowOptions(options);

  await conn.run('BEGIN TRANSACTION');
  try {
    const beforeCount = await countDuckDbEvents(conn, tableName);
    let currentCount = beforeCount;
    let prunedByAge = 0;
    let prunedByMaxRows = 0;

    if (cutoffEpochSeconds !== undefined && beforeCount > 0) {
      await conn.run(
        `DELETE FROM ${tableName} WHERE epoch(TRY_CAST(time AS TIMESTAMPTZ)) < ?`,
        [cutoffEpochSeconds],
      );
      const afterAgeCount = await countDuckDbEvents(conn, tableName);
      prunedByAge = Math.max(0, beforeCount - afterAgeCount);
      currentCount = afterAgeCount;
    }

    if (maxRows !== undefined && maxRows > 0 && currentCount > maxRows) {
      await conn.run(
        `DELETE FROM ${tableName} WHERE rowid IN (SELECT rowid FROM (SELECT rowid, ROW_NUMBER() OVER (ORDER BY TRY_CAST(time AS TIMESTAMPTZ) DESC NULLS LAST, event_uid DESC NULLS LAST, rowid DESC) AS _rn FROM ${tableName}) _ranked WHERE _ranked._rn > ?)`,
        [maxRows],
      );
      const afterRowsCount = await countDuckDbEvents(conn, tableName);
      prunedByMaxRows = Math.max(0, currentCount - afterRowsCount);
      currentCount = afterRowsCount;
    }

    await conn.run('COMMIT');
    return {
      beforeCount,
      afterCount: currentCount,
      prunedRows: Math.max(0, beforeCount - currentCount),
      prunedByAge,
      prunedByMaxRows,
      ...(cutoffEpochSeconds !== undefined ? { cutoffEpochSeconds } : {}),
    };
  } catch (err) {
    try {
      await conn.run('ROLLBACK');
    } catch {
      // Ignore rollback failure when transaction already aborted
    }
    throw err;
  }
}

/**
 * Streams an NDJSON event file into DuckDB via a single reused appender and applies optional rolling-window pruning.
 */
export async function loadFromNdjsonStreamDuckDb(
  conn: DuckDbConnectionLike,
  tableName: string,
  schemaProfile: SigmaSchemaProfile,
  ndjsonPath: string,
  options?: StreamLoadOptions,
  pruneFn?: (pruneOptions: RollingWindowPruneOptions) => Promise<RollingWindowPruneResult>,
): Promise<StreamLoadResult> {
  const t0 = performance.now();
  // Reuse a single DuckDB appender with flushSync() per batch to avoid multi-appender native heap spikes.
  const appender = await conn.createAppender(tableName);
  let appenderClosed = false;
  const closeAppenderOnce = (): void => {
    if (!appenderClosed) {
      appenderClosed = true;
      appender.closeSync();
    }
  };

  let streamRes: StreamLoadResult;
  try {
    streamRes = await streamNdjsonLines(ndjsonPath, {
      options,
      onRecord: (record) => {
        appendEnrichedRow(appender, record, schemaProfile);
      },
      onFlushBatch: (pendingCount) => {
        appender.flushSync();
        return pendingCount;
      },
    });
    closeAppenderOnce();
  } finally {
    try {
      closeAppenderOnce();
    } catch {
      // Preserve upstream parse/stream error if appender cleanup also throws
    }
  }

  let prunedRows: number | undefined;
  if (options?.rollingWindow) {
    const pruneRes = pruneFn
      ? await pruneFn(options.rollingWindow)
      : await pruneRollingWindowDuckDb(conn, tableName, options.rollingWindow);
    prunedRows = pruneRes.prunedRows;
  }

  const peakRssBytes = Math.max(streamRes.peakRssBytes, process.memoryUsage().rss);
  return {
    loadedRows: streamRes.loadedRows,
    batches: streamRes.batches,
    peakRssBytes,
    elapsedMs: Math.max(performance.now() - t0, 0.001),
    ...(prunedRows !== undefined ? { prunedRows } : {}),
  };
}

/**
 * Reads OCSF rows from a symlink-validated local SQLite database file and ingests them into DuckDB.
 */
export async function loadFromSqliteDuckDb(
  conn: DuckDbConnectionLike,
  tableName: string,
  schemaProfile: SigmaSchemaProfile,
  sqliteDbPath: string,
  sourceTable = 'ocsf_events',
): Promise<number> {
  const safeSrc = assertSafeSqlIdentifier(sourceTable, 'sourceTable');
  const safeSqlitePath = assertSafeSqliteFilePath(sqliteDbPath, { mustExist: true });
  const DatabaseSync = getDatabaseSyncConstructor();
  const sdb = new DatabaseSync(safeSqlitePath, { readOnly: true });
  try {
    const existingTable = sdb
      .prepare(
        "SELECT name FROM sqlite_master WHERE type IN ('table', 'view') AND LOWER(name) = LOWER(?) LIMIT 1",
      )
      .get(safeSrc) as { name?: string } | undefined;
    if (!existingTable?.name) {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_SOURCE_TABLE_NOT_FOUND,
        `SQLite source table '${safeSrc}' does not exist in '${safeSqlitePath}'`,
        { details: { sourceTable: safeSrc, sqliteDbPath: safeSqlitePath } },
      );
    }
    const infoRows = sdb.prepare(`PRAGMA table_info(${safeSrc})`).all() as Array<{ name?: string }>;
    const srcCols = new Set(infoRows.map((r) => String(r.name ?? '')).filter(Boolean));
    const selectCols = schemaProfile.columns.filter((c) => srcCols.has(c));
    if (selectCols.length === 0) {
      return 0;
    }
    const stmt = sdb.prepare(`SELECT ${selectCols.join(', ')} FROM ${safeSrc}`);
    // Reuse a single DuckDB appender with flushSync() every 2,048 rows to avoid multi-appender heap spikes.
    let appender: DuckDbAppenderLike | undefined;
    let appenderClosed = false;
    const closeAppenderOnce = (): void => {
      if (appender && !appenderClosed) {
        appenderClosed = true;
        appender.closeSync();
      }
    };
    let totalLoaded = 0;
    let pendingInBatch = 0;
    try {
      for (const row of stmt.iterate()) {
        assertPlainOcsfEventRecord(row, `sqliteRow[${totalLoaded}]`);
        if (!appender) {
          appender = await conn.createAppender(tableName);
        }
        appendEnrichedRow(appender, row as OcsfEventRecord, schemaProfile);
        totalLoaded += 1;
        pendingInBatch += 1;
        if (pendingInBatch >= SQLITE_STREAM_BATCH_SIZE) {
          appender.flushSync();
          pendingInBatch = 0;
        }
      }
      if (appender && pendingInBatch > 0) {
        appender.flushSync();
        pendingInBatch = 0;
      }
      closeAppenderOnce();
    } finally {
      try {
        closeAppenderOnce();
      } catch {
        // Preserve upstream iteration/validation error if appender cleanup also throws
      }
    }
    return totalLoaded;
  } finally {
    sdb.close();
  }
}
