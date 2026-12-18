// SPDX-License-Identifier: Apache-2.0
/**
 * SQLite Sigma Analytical Evaluation Engine (`node:sqlite` lazy WAL evaluator).
 */

import fs from 'node:fs';
import { StringDecoder } from 'node:string_decoder';
import type { CompiledSigmaRule } from '../compiler.js';
import { assertSafeSqliteFilePath, resolveEngineDbPath } from '../fs-safety.js';
import { compileJsRegExp, matchIpCidr } from '../modifiers.js';
import { assertSafeSqlIdentifier, type SigmaSchemaRegistry } from '../ocsf-mapper.js';
import {
  assertPlainOcsfEventRecord,
  DEFAULT_OCSF_EXTENDED_PROFILE,
  enrichOcsfEventExtendedFields,
  type SigmaSchemaProfile,
} from '../schema-registry.js';
import {
  getDatabaseSyncConstructor,
  type NodeDatabaseSync,
  type SQLInputValue,
} from '../sqlite-builtin.js';
import {
  assertCompatibleSqlDialect,
  type BatchEvalResult,
  buildComplexityBoundedChunks,
  buildCreateTableSqlForProfile,
  coerceProfileColumnValue,
  DEFAULT_STREAM_BATCH_SIZE,
  normalizeRowObject,
  type OcsfEventRecord,
  partitionRulesByActiveLogsource,
  type RollingWindowPruneOptions,
  type RollingWindowPruneResult,
  type RuleEvalResult,
  type StreamLoadOptions,
  type StreamLoadResult,
  streamNdjsonLines,
  validateRollingWindowOptions,
} from './shared.js';

/**
 * Configuration options for {@link SqliteSigmaEngine}.
 */
export interface SqliteSigmaEngineOptions {
  readonly dbPath?: string | undefined;
  readonly allowInMemory?: boolean | undefined;
  readonly tableName?: string | undefined;
  readonly schemaRegistry?: SigmaSchemaRegistry | undefined;
  readonly schemaProfile?: SigmaSchemaProfile | undefined;
}

/**
 * Local SQLite Sigma evaluation engine backed by lazy `node:sqlite` (`DatabaseSync`),
 * WAL persistence, deterministic `regexp()`/`cidr_match()` functions, and logsource partition pruning.
 */
export class SqliteSigmaEngine {
  private readonly db: NodeDatabaseSync;
  private readonly tableName: string;
  private readonly schemaProfile: SigmaSchemaProfile;
  private readonly regexCache = new Map<string, RegExp>();

  /**
   * Opens an ephemeral `:memory:` or symlink-hardened persistent WAL SQLite engine and creates the OCSF table.
   */
  constructor(options?: SqliteSigmaEngineOptions) {
    this.tableName = assertSafeSqlIdentifier(options?.tableName ?? 'ocsf_events', 'tableName');
    this.schemaProfile =
      options?.schemaProfile ?? options?.schemaRegistry?.getProfile() ?? DEFAULT_OCSF_EXTENDED_PROFILE;
    const resolvedDbPath = resolveEngineDbPath({
      dbPath: options?.dbPath,
      allowInMemory: options?.allowInMemory,
      engineName: 'SqliteSigmaEngine',
      validateFilePath: (filePath) => assertSafeSqliteFilePath(filePath),
    });
    const DatabaseSync = getDatabaseSyncConstructor();
    this.db = new DatabaseSync(resolvedDbPath);
    if (resolvedDbPath !== ':memory:') {
      this.db.exec('PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;');
    }
    this.registerFunctions();
    this.db.exec(buildCreateTableSqlForProfile('sqlite', this.tableName, this.schemaProfile));
  }

  /**
   * Returns the active {@link SigmaSchemaProfile} bound to this SQLite engine instance.
   */
  getSchemaProfile(): SigmaSchemaProfile {
    return this.schemaProfile;
  }

  private registerFunctions(): void {
    this.db.function('regexp', { deterministic: true }, (patternArg, valueArg) => {
      if (valueArg === null || valueArg === undefined) return 0;
      const pattern = String(patternArg ?? '');
      let rx = this.regexCache.get(pattern);
      if (!rx) {
        if (this.regexCache.size > 4096) {
          this.regexCache.clear();
        }
        rx = compileJsRegExp(pattern).regex;
        this.regexCache.set(pattern, rx);
      }
      return rx.test(String(valueArg)) ? 1 : 0;
    });
    this.db.function('cidr_match', { deterministic: true }, (ipArg, cidrArg) => {
      if (ipArg === null || ipArg === undefined || cidrArg === null || cidrArg === undefined) return 0;
      return matchIpCidr(String(ipArg), String(cidrArg)) ? 1 : 0;
    });
  }

  /**
   * Validates and transactionally inserts normalized OCSF event records into SQLite.
   */
  loadEvents(events: readonly OcsfEventRecord[]): number {
    if (events.length === 0) return 0;
    for (let i = 0; i < events.length; i += 1) {
      assertPlainOcsfEventRecord(events[i], `events[${i}]`);
    }
    const cols = this.schemaProfile.columns;
    const placeholders = cols.map(() => '?').join(', ');
    const insertSql = `INSERT INTO ${this.tableName} (${cols.join(', ')}) VALUES (${placeholders})`;
    const stmt = this.db.prepare(insertSql);

    this.db.exec('BEGIN IMMEDIATE');
    try {
      for (const rawEv of events) {
        const ev = enrichOcsfEventExtendedFields(rawEv, this.schemaProfile);
        const vals: SQLInputValue[] = cols.map((col) =>
          coerceProfileColumnValue(col, ev[col], this.schemaProfile),
        );
        stmt.run(...vals);
      }
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
    return events.length;
  }

  /**
   * Synchronously reads an NDJSON event file in 64 KiB UTF-8 chunks and inserts all valid event objects into SQLite.
   */
  loadFromNdjson(ndjsonPath: string): number {
    const chunkBytes = 64 * 1024;
    const decoder = new StringDecoder('utf8');
    const buf = Buffer.allocUnsafe(chunkBytes);
    const fd = fs.openSync(ndjsonPath, 'r');
    let leftover = '';
    const batch: OcsfEventRecord[] = [];
    let total = 0;

    try {
      while (true) {
        const bytesRead = fs.readSync(fd, buf, 0, chunkBytes, null);
        if (bytesRead === 0) break;
        const text = leftover + decoder.write(buf.subarray(0, bytesRead));
        let start = 0;
        let nlIdx = text.indexOf('\n', start);
        while (nlIdx !== -1) {
          const line = text.slice(start, nlIdx).trim();
          if (line.length > 0) {
            const parsed = JSON.parse(line) as unknown;
            assertPlainOcsfEventRecord(parsed, 'NDJSON line');
            batch.push(parsed as OcsfEventRecord);
            if (batch.length >= DEFAULT_STREAM_BATCH_SIZE) {
              total += this.loadEvents(batch);
              batch.length = 0;
            }
          }
          start = nlIdx + 1;
          nlIdx = text.indexOf('\n', start);
        }
        leftover = text.slice(start);
      }
      const tail = (leftover + decoder.end()).trim();
      if (tail.length > 0) {
        const parsed = JSON.parse(tail) as unknown;
        assertPlainOcsfEventRecord(parsed, 'NDJSON line');
        batch.push(parsed as OcsfEventRecord);
      }
      if (batch.length > 0) {
        total += this.loadEvents(batch);
        batch.length = 0;
      }
      return total;
    } finally {
      fs.closeSync(fd);
    }
  }

  /**
   * Asynchronously streams an NDJSON event file into SQLite in bounded batches with optional rolling-window retention pruning.
   */
  async loadFromNdjsonStream(
    ndjsonPath: string,
    options?: StreamLoadOptions,
  ): Promise<StreamLoadResult> {
    const t0 = performance.now();
    const rollingWindow = options?.rollingWindow;
    if (rollingWindow !== undefined) {
      validateRollingWindowOptions(rollingWindow);
    }
    const batch: OcsfEventRecord[] = [];
    const streamRes = await streamNdjsonLines(ndjsonPath, {
      options,
      onRecord: (record) => {
        batch.push(record);
      },
      onFlushBatch: () => {
        const count = this.loadEvents(batch);
        batch.length = 0;
        return count;
      },
    });
    let prunedRows: number | undefined;
    if (rollingWindow !== undefined) {
      const pruneRes = this.pruneRollingWindow(rollingWindow);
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
   * Transactionally prunes aged or excess OCSF rows from SQLite by `maxAgeSeconds` and/or `maxRows`.
   */
  pruneRollingWindow(options: RollingWindowPruneOptions): RollingWindowPruneResult {
    const { cutoffEpochSeconds, maxRows } = validateRollingWindowOptions(options);
    const colSet = new Set(this.schemaProfile.columns);
    const hasTimeCol = colSet.has('time');
    const hasEventUidCol = colSet.has('event_uid');

    this.db.exec('BEGIN IMMEDIATE');
    try {
      const beforeCount = this.countEvents();
      let currentCount = beforeCount;
      let prunedByAge = 0;
      let prunedByMaxRows = 0;

      if (cutoffEpochSeconds !== undefined && beforeCount > 0 && hasTimeCol) {
        this.db
          .prepare(`DELETE FROM ${this.tableName} WHERE unixepoch(time, 'subsec') < ?`)
          .run(cutoffEpochSeconds);
        const afterAgeCount = this.countEvents();
        prunedByAge = Math.max(0, beforeCount - afterAgeCount);
        currentCount = afterAgeCount;
      }

      if (maxRows !== undefined && maxRows > 0 && currentCount > maxRows) {
        const orderByTerms: string[] = [];
        if (hasTimeCol) {
          orderByTerms.push("unixepoch(time, 'subsec') DESC NULLS LAST");
        }
        if (hasEventUidCol) {
          orderByTerms.push('event_uid DESC NULLS LAST');
        }
        orderByTerms.push('rowid DESC');
        this.db
          .prepare(
            `DELETE FROM ${this.tableName} WHERE rowid IN (SELECT rowid FROM (SELECT rowid, ROW_NUMBER() OVER (ORDER BY ${orderByTerms.join(', ')}) AS _rn FROM ${this.tableName}) _ranked WHERE _ranked._rn > ?)`,
          )
          .run(maxRows);
        const afterRowsCount = this.countEvents();
        prunedByMaxRows = Math.max(0, currentCount - afterRowsCount);
        currentCount = afterRowsCount;
      }

      this.db.exec('COMMIT');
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
        this.db.exec('ROLLBACK');
      } catch {
        // Ignore rollback failure when transaction already aborted
      }
      throw err;
    }
  }

  /**
   * Returns the total number of OCSF event rows currently stored in SQLite.
   */
  countEvents(): number {
    const row = this.db.prepare(`SELECT COUNT(*) AS cnt FROM ${this.tableName}`).get() as
      | { cnt?: number }
      | undefined;
    return Number(row?.cnt ?? 0);
  }

  /**
   * Evaluates a single compiled `sqlite` (or `sqlFallbackDialect: 'sqlite'`) Sigma rule and returns matched event rows.
   */
  evaluateRule(compiled: CompiledSigmaRule): RuleEvalResult {
    assertCompatibleSqlDialect(compiled, 'sqlite');
    const t0 = performance.now();
    const stmt = this.db.prepare(compiled.sql);
    const rawRows = stmt.all(...(compiled.params as SQLInputValue[])) as Array<Record<string, unknown>>;
    const rows = rawRows.map((r) => normalizeRowObject({ ...r }));
    const matchedEventUids = rows
      .map((r) => r['event_uid'])
      .filter((v): v is string => typeof v === 'string');
    const elapsedMs = performance.now() - t0;

    return {
      ruleId: compiled.ruleId,
      title: compiled.title,
      matchedCount: rows.length,
      matchedEventUids,
      rows,
      elapsedMs,
    };
  }

  /**
   * Evaluates multiple compiled Sigma rules using logsource partition pruning and `CASE`-multiplexed SQL chunks.
   */
  evaluateBatch(
    compiledRules: readonly CompiledSigmaRule[],
    options?: { chunkSize?: number },
  ): BatchEvalResult {
    const totalEvents = this.countEvents();
    const t0 = performance.now();
    const matchesByRuleId: Record<string, string[]> = {};
    const correlationRowsByRuleId: Record<string, Array<Record<string, unknown>>> = {};

    const detectionRules: CompiledSigmaRule[] = [];
    const correlationRules: CompiledSigmaRule[] = [];

    for (const r of compiledRules) {
      assertCompatibleSqlDialect(r, 'sqlite');
      if (r.isCorrelation) {
        correlationRules.push(r);
      } else {
        detectionRules.push(r);
        matchesByRuleId[r.ruleId] = [];
      }
    }

    if (detectionRules.length > 0 && totalEvents > 0) {
      const activeRows = this.db
        .prepare(
          `SELECT COALESCE(logsource_product, '') AS prod, COALESCE(logsource_category, '') AS cat, COUNT(*) AS cnt FROM ${this.tableName} GROUP BY 1, 2`,
        )
        .all() as Array<{ prod?: string; cat?: string; cnt?: number }>;

      const activeBuckets = new Map<string, number>();
      const activeByProd = new Map<string, number>();
      const activeByCat = new Map<string, number>();
      for (const ar of activeRows) {
        const p = String(ar.prod ?? '');
        const c = String(ar.cat ?? '');
        const cnt = Number(ar.cnt ?? 0);
        if (cnt <= 0) continue;
        activeBuckets.set(`${p}\u0000${c}`, cnt);
        if (p) activeByProd.set(p, (activeByProd.get(p) ?? 0) + cnt);
        if (c) activeByCat.set(c, (activeByCat.get(c) ?? 0) + cnt);
      }

      const partitions = partitionRulesByActiveLogsource(
        detectionRules,
        activeBuckets,
        activeByProd,
        activeByCat,
        totalEvents,
      );
      const maxChunkSize = Math.max(1, Math.min(options?.chunkSize ?? 32, 64));

      for (const part of partitions) {
        const chunks = buildComplexityBoundedChunks(part.rules, maxChunkSize, 400);
        for (const chunk of chunks) {
          if (chunk.length === 1) {
            const single = chunk[0]!;
            const res = this.evaluateRule(single);
            matchesByRuleId[single.ruleId] = [...res.matchedEventUids];
            continue;
          }

          const useDetectionClause = chunk.every((r) => r.detectionWhereClause !== undefined);
          const caseCols = chunk.map((r, idx) => {
            const expr = useDetectionClause ? r.detectionWhereClause! : r.whereClause;
            return `CASE WHEN (${expr}) THEN 1 ELSE 0 END AS r${idx}`;
          });
          const condFilter = chunk.map((_, idx) => `r${idx} = 1`).join(' OR ');
          const sql = [
            'SELECT event_uid,',
            chunk.map((_, idx) => `r${idx}`).join(', '),
            'FROM (',
            `  SELECT event_uid, ${caseCols.join(', ')}`,
            `  FROM ${this.tableName}${useDetectionClause ? part.outerWhereSql : ''}`,
            ') _sub',
            `WHERE (${condFilter})`,
          ].join('\n');
          const params: SQLInputValue[] = [
            ...chunk.flatMap(
              (r) => (useDetectionClause ? (r.detectionParams ?? r.params) : r.params) as SQLInputValue[],
            ),
            ...(useDetectionClause ? (part.outerWhereParams as SQLInputValue[]) : []),
          ];
          const rows = this.db.prepare(sql).all(...params) as Array<Record<string, unknown>>;
          for (const row of rows) {
            const uid = row['event_uid'];
            if (typeof uid !== 'string') continue;
            for (let idx = 0; idx < chunk.length; idx += 1) {
              if (Number(row[`r${idx}`]) === 1) {
                matchesByRuleId[chunk[idx]!.ruleId]!.push(uid);
              }
            }
          }
        }
      }
    }

    for (const corrRule of correlationRules) {
      const res = this.evaluateRule(corrRule);
      correlationRowsByRuleId[corrRule.ruleId] = [...res.rows];
      matchesByRuleId[corrRule.ruleId] = res.rows.map((_, i) => `${corrRule.ruleId}#${i}`);
    }

    const elapsedMs = Math.max(performance.now() - t0, 0.001);
    const eventsPerSec = totalEvents > 0 ? totalEvents / (elapsedMs / 1000) : 0;

    return {
      dialect: 'sqlite',
      totalEvents,
      totalRules: compiledRules.length,
      elapsedMs,
      eventsPerSec,
      matchesByRuleId,
      correlationRowsByRuleId,
    };
  }

  /**
   * Closes the underlying `node:sqlite` `DatabaseSync` connection.
   */
  close(): void {
    this.db.close();
  }
}
