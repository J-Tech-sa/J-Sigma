// SPDX-License-Identifier: Apache-2.0
/**
 * Optional DuckDB Sigma Analytical Evaluation Engine (lazy optional DuckDB Node API loader).
 *
 * Implements logsource partition pruning, small-table single-thread threshold (`< 50_000`
 * rows -> `SET threads = 1`), and bounded multi-connection concurrent chunk execution
 * (`SET preserve_insertion_order = false`) for positive multi-core scaling at `>= 50_000` rows.
 */

import os from 'node:os';
import type { CompiledSigmaRule } from '../compiler.js';
import { assertSafeDuckDbFilePath, resolveEngineDbPath } from '../fs-safety.js';
import type { SqlBindParam } from '../modifiers.js';
import { assertSafeSqlIdentifier } from '../ocsf-mapper.js';
import {
  assertPlainOcsfEventRecord,
  DEFAULT_OCSF_EXTENDED_PROFILE,
  type SigmaSchemaProfile,
} from '../schema-registry.js';
import {
  appendEnrichedRow,
  countDuckDbEvents,
  loadFromNdjsonStreamDuckDb,
  loadFromSqliteDuckDb,
  pruneRollingWindowDuckDb,
} from './duckdb-loaders.js';
import {
  type ChunkWorkTask,
  type DuckDbConnectionLike,
  type DuckDbInstanceLike,
  type DuckDbSigmaEngineOptions,
  loadDuckDbModule,
  resolveDuckDbMemoryLimit,
} from './duckdb-types.js';
import {
  assertCompatibleSqlDialect,
  type BatchEvalResult,
  buildComplexityBoundedChunks,
  buildCreateTableSqlForProfile,
  normalizeRowObject,
  normalizeRowValue,
  type OcsfEventRecord,
  partitionRulesByActiveLogsource,
  type RollingWindowPruneOptions,
  type RollingWindowPruneResult,
  type RuleEvalResult,
  type StreamLoadOptions,
  type StreamLoadResult,
} from './shared.js';

/**
 * Analytical DuckDB Sigma rule evaluation engine with `SET enable_external_access = false`,
 * symlink hardening, bounded memory (`256MB` default), rolling-window retention, and adaptive pooling.
 */
export class DuckDbSigmaEngine {
  private readonly instance: DuckDbInstanceLike;
  private readonly conn: DuckDbConnectionLike;
  private readonly workerPool: DuckDbConnectionLike[] = [];
  private readonly tableName: string;
  private readonly dbPath: string;
  private readonly configuredThreads: number;
  private readonly schemaProfile: SigmaSchemaProfile;
  private closed = false;

  private constructor(
    instance: DuckDbInstanceLike,
    conn: DuckDbConnectionLike,
    tableName: string,
    dbPath: string,
    configuredThreads: number,
    schemaProfile: SigmaSchemaProfile,
  ) {
    this.instance = instance;
    this.conn = conn;
    this.tableName = tableName;
    this.dbPath = dbPath;
    this.configuredThreads = configuredThreads;
    this.schemaProfile = schemaProfile;
  }

  /**
   * Creates a locked-down {@link DuckDbSigmaEngine} instance, lazily importing optional `@duckdb/node-api`.
   */
  static async create(options?: DuckDbSigmaEngineOptions): Promise<DuckDbSigmaEngine> {
    const tableName = assertSafeSqlIdentifier(options?.tableName ?? 'ocsf_events', 'tableName');
    const schemaProfile =
      options?.schemaProfile ?? options?.schemaRegistry?.getProfile() ?? DEFAULT_OCSF_EXTENDED_PROFILE;
    const targetDbPath = resolveEngineDbPath({
      dbPath: options?.dbPath,
      allowInMemory: options?.allowInMemory,
      engineName: 'DuckDbSigmaEngine',
      validateFilePath: (filePath) => assertSafeDuckDbFilePath(filePath),
    });

    const detectedThreads = Math.max(1, Math.min(os.availableParallelism(), 8));
    const configuredThreads =
      options?.threads !== undefined && Number.isInteger(options.threads) && options.threads > 0
        ? Math.min(options.threads, 16)
        : detectedThreads;
    const memoryLimit = resolveDuckDbMemoryLimit(options?.memoryLimit);

    const { DuckDBInstance } = await loadDuckDbModule(options?.moduleLoader);
    const instance = await DuckDBInstance.create(targetDbPath, {
      threads: String(configuredThreads),
      memory_limit: memoryLimit,
      autoinstall_known_extensions: 'false',
      autoload_known_extensions: 'false',
      allow_community_extensions: 'false',
    });
    let conn: DuckDbConnectionLike | undefined;
    try {
      conn = await instance.connect();
      await conn.run('SET enable_external_access = false');
      await conn.run(buildCreateTableSqlForProfile('duckdb', tableName, schemaProfile));
    } catch (err) {
      if (conn) {
        try {
          conn.closeSync();
        } catch {
          // Ignore close error on setup failure
        }
      }
      try {
        instance.closeSync();
      } catch {
        // Ignore close error on setup failure
      }
      throw err;
    }
    return new DuckDbSigmaEngine(
      instance,
      conn,
      tableName,
      targetDbPath,
      configuredThreads,
      schemaProfile,
    );
  }

  /**
   * Returns the resolved database target path (`':memory:'` or local filesystem path).
   */
  getDbPath(): string {
    return this.dbPath;
  }

  /**
   * Returns the active {@link SigmaSchemaProfile} bound to this DuckDB engine instance.
   */
  getSchemaProfile(): SigmaSchemaProfile {
    return this.schemaProfile;
  }

  private async ensureWorkerPool(targetSize: number): Promise<DuckDbConnectionLike[]> {
    const clamped = Math.max(1, Math.min(targetSize, 4));
    if (clamped <= 1) return [this.conn];
    while (this.workerPool.length < clamped - 1) {
      this.workerPool.push(await this.instance.connect());
    }
    return [this.conn, ...this.workerPool.slice(0, clamped - 1)];
  }

  /**
   * Validates and appends in-memory OCSF event records into the DuckDB table via `DuckDBAppender`.
   */
  async loadEvents(events: readonly OcsfEventRecord[]): Promise<number> {
    if (events.length === 0) return 0;
    for (let i = 0; i < events.length; i += 1) {
      assertPlainOcsfEventRecord(events[i], `events[${i}]`);
    }
    const appender = await this.conn.createAppender(this.tableName);
    try {
      for (const rawEv of events) {
        appendEnrichedRow(appender, rawEv, this.schemaProfile);
      }
    } finally {
      appender.closeSync();
    }
    return events.length;
  }

  /**
   * Streams an NDJSON event file into DuckDB in bounded batches with optional rolling-window retention pruning.
   */
  async loadFromNdjsonStream(
    ndjsonPath: string,
    options?: StreamLoadOptions,
  ): Promise<StreamLoadResult> {
    return await loadFromNdjsonStreamDuckDb(
      this.conn,
      this.tableName,
      this.schemaProfile,
      ndjsonPath,
      options,
      (pruneOpts) => this.pruneRollingWindow(pruneOpts),
    );
  }

  /**
   * Loads all JSON object lines from an NDJSON file into DuckDB and returns the inserted row count.
   */
  async loadFromNdjson(ndjsonPath: string): Promise<number> {
    return (await this.loadFromNdjsonStream(ndjsonPath)).loadedRows;
  }

  /**
   * Transactionally prunes aged or excess OCSF rows from DuckDB by `maxAgeSeconds` and/or `maxRows`.
   */
  async pruneRollingWindow(options: RollingWindowPruneOptions): Promise<RollingWindowPruneResult> {
    return await pruneRollingWindowDuckDb(this.conn, this.tableName, options);
  }

  /**
   * Reads OCSF rows from a validated local SQLite database file and ingests them into DuckDB.
   */
  async loadFromSqlite(sqliteDbPath: string, sourceTable = 'ocsf_events'): Promise<number> {
    return await loadFromSqliteDuckDb(
      this.conn,
      this.tableName,
      this.schemaProfile,
      sqliteDbPath,
      sourceTable,
    );
  }

  /**
   * Returns the total number of OCSF event rows currently stored in DuckDB.
   */
  async countEvents(): Promise<number> {
    return await countDuckDbEvents(this.conn, this.tableName);
  }

  /**
   * Evaluates a single compiled `duckdb` (or `sqlFallbackDialect: 'duckdb'`) Sigma rule and returns matched event rows.
   */
  async evaluateRule(compiled: CompiledSigmaRule): Promise<RuleEvalResult> {
    assertCompatibleSqlDialect(compiled, 'duckdb');
    const t0 = performance.now();
    const res = await this.conn.runAndReadAll(
      compiled.sql,
      compiled.params as Array<SqlBindParam>,
    );
    const rows = res.getRowObjects().map((r) => normalizeRowObject(r));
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

  private async runChunkOnConnection(
    conn: DuckDbConnectionLike,
    task: ChunkWorkTask,
    matchesByRuleId: Record<string, string[]>,
  ): Promise<void> {
    const { chunk, outerWhereSql, outerWhereParams } = task;
    if (chunk.length === 1) {
      const single = chunk[0]!;
      const res = await conn.runAndReadAll(single.sql, single.params as Array<SqlBindParam>);
      const rows = res.getRowObjects();
      const uids: string[] = [];
      for (const row of rows) {
        const uid = row['event_uid'];
        if (typeof uid === 'string') uids.push(uid);
      }
      matchesByRuleId[single.ruleId] = uids;
      return;
    }

    const useDetectionClause =
      !task.useFullWhereClause && chunk.every((r) => r.detectionWhereClause !== undefined);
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
      `  FROM ${this.tableName}${useDetectionClause ? outerWhereSql : ''}`,
      ') _sub',
      `WHERE (${condFilter})`,
    ].join('\n');
    const params: SqlBindParam[] = [
      ...chunk.flatMap((r) => [...(useDetectionClause ? (r.detectionParams ?? r.params) : r.params)]),
      ...(useDetectionClause ? [...outerWhereParams] : []),
    ];
    const reader = await conn.runAndReadAll(sql, params);
    const rows = reader.getRowObjects();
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

  /**
   * Evaluates a batch of compiled Sigma rules using logsource partition pruning, CASE-multiplexed SQL chunks,
   * and adaptive multi-connection pooling at `>= 50,000` events.
   */
  async evaluateBatch(
    compiledRules: readonly CompiledSigmaRule[],
    options?: { chunkSize?: number },
  ): Promise<BatchEvalResult> {
    const totalEvents = await this.countEvents();
    const t0 = performance.now();
    const matchesByRuleId: Record<string, string[]> = {};
    const correlationRowsByRuleId: Record<string, Array<Record<string, unknown>>> = {};

    const detectionRules: CompiledSigmaRule[] = [];
    const correlationRules: CompiledSigmaRule[] = [];

    for (const r of compiledRules) {
      assertCompatibleSqlDialect(r, 'duckdb');
      if (r.isCorrelation) {
        correlationRules.push(r);
      } else {
        detectionRules.push(r);
        matchesByRuleId[r.ruleId] = [];
      }
    }

    if (detectionRules.length > 0 && totalEvents > 0) {
      const hardwareThreads = Math.max(1, os.availableParallelism());
      const effectiveThreads = Math.min(this.configuredThreads, hardwareThreads);

      if (totalEvents < 50_000 || effectiveThreads <= 1) {
        await this.conn.run('SET threads = 1');
      } else {
        await this.conn.run('SET preserve_insertion_order = false');
        await this.conn.run(`SET threads = ${effectiveThreads}`);
      }

      const maxChunkSize = Math.max(1, Math.min(options?.chunkSize ?? 32, 64));
      const tasks: ChunkWorkTask[] = [];
      const colSet = new Set(this.schemaProfile.columns);
      const lsCols = this.schemaProfile.logsourceColumns;
      const canUseDefaultLogsourcePruning =
        !this.schemaProfile.omitLogsourcePredicates &&
        (lsCols?.product === undefined || lsCols.product === 'logsource_product') &&
        (lsCols?.category === undefined || lsCols.category === 'logsource_category') &&
        colSet.has('logsource_product') &&
        colSet.has('logsource_category');

      if (canUseDefaultLogsourcePruning) {
        const activeReader = await this.conn.runAndReadAll(
          `SELECT COALESCE(logsource_product, '') AS prod, COALESCE(logsource_category, '') AS cat, COUNT(*) AS cnt FROM ${this.tableName} GROUP BY 1, 2`,
        );
        const activeRows = activeReader.getRowObjects();
        const activeBuckets = new Map<string, number>();
        const activeByProd = new Map<string, number>();
        const activeByCat = new Map<string, number>();
        for (const ar of activeRows) {
          const p = String(ar['prod'] ?? '');
          const c = String(ar['cat'] ?? '');
          const cnt = Number(normalizeRowValue(ar['cnt']) ?? 0);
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

        for (const part of partitions) {
          const chunks = buildComplexityBoundedChunks(part.rules, maxChunkSize, 800);
          for (const chunk of chunks) {
            tasks.push({
              outerWhereSql: part.outerWhereSql,
              outerWhereParams: part.outerWhereParams,
              chunk,
            });
          }
        }
      } else {
        const chunks = buildComplexityBoundedChunks(detectionRules, maxChunkSize, 800);
        for (const chunk of chunks) {
          tasks.push({
            outerWhereSql: '',
            outerWhereParams: [],
            chunk,
            useFullWhereClause: true,
          });
        }
      }

      if (tasks.length > 0) {
        const useConcurrentPool =
          effectiveThreads > 1 &&
          tasks.length > 1 &&
          (totalEvents >= 50_000 || tasks.length >= 4);
        const poolSize = useConcurrentPool ? Math.min(effectiveThreads, 4, tasks.length) : 1;

        if (poolSize <= 1) {
          for (const task of tasks) {
            await this.runChunkOnConnection(this.conn, task, matchesByRuleId);
          }
        } else {
          const conns = await this.ensureWorkerPool(poolSize);
          let cursor = 0;
          await Promise.all(
            conns.map(async (workerConn) => {
              while (true) {
                const idx = cursor;
                cursor += 1;
                if (idx >= tasks.length) break;
                await this.runChunkOnConnection(workerConn, tasks[idx]!, matchesByRuleId);
              }
            }),
          );
        }
      }
    }

    for (const corrRule of correlationRules) {
      const res = await this.evaluateRule(corrRule);
      correlationRowsByRuleId[corrRule.ruleId] = [...res.rows];
      matchesByRuleId[corrRule.ruleId] = res.rows.map((_, i) => `${corrRule.ruleId}#${i}`);
    }

    const elapsedMs = Math.max(performance.now() - t0, 0.001);
    const eventsPerSec = totalEvents > 0 ? totalEvents / (elapsedMs / 1000) : 0;

    return {
      dialect: 'duckdb',
      totalEvents,
      totalRules: compiledRules.length,
      elapsedMs,
      eventsPerSec,
      matchesByRuleId,
      correlationRowsByRuleId,
    };
  }

  /**
   * Closes all pooled worker connections, primary connection, and the underlying DuckDB instance.
   */
  close(): void {
    if (this.closed) return;
    this.closed = true;
    for (const w of this.workerPool) {
      try {
        w.closeSync();
      } catch {
        // Ignore worker close error on teardown
      }
    }
    this.workerPool.length = 0;
    this.conn.closeSync();
    this.instance.closeSync();
  }
}
