// SPDX-License-Identifier: Apache-2.0
/**
 * Structural DuckDB Contracts, Configuration Guards & Lazy Optional Module Loader.
 */

import type { CompiledSigmaRule } from '../compiler.js';
import { SIGMA_ERROR_CODES, SigmaError } from '../errors.js';
import type { SqlBindParam } from '../modifiers.js';
import type { SigmaSchemaProfile, SigmaSchemaRegistry } from '../schema-registry.js';

/**
 * Structural DuckDB bulk appender interface decoupling public `.d.ts` types from optional `@duckdb/node-api`.
 */
export interface DuckDbAppenderLike {
  appendNull(): void;
  appendInteger(value: number): void;
  appendVarchar(value: string): void;
  endRow(): void;
  flushSync(): void;
  closeSync(): void;
}

/**
 * Structural DuckDB query result reader interface exposing row objects.
 */
export interface DuckDbResultReaderLike {
  getRowObjects(): Array<Record<string, unknown>>;
}

/**
 * Structural DuckDB connection interface supporting parameterized SQL execution and bulk appending.
 */
export interface DuckDbConnectionLike {
  run(sql: string, values?: SqlBindParam[]): Promise<unknown>;
  runAndReadAll(sql: string, values?: SqlBindParam[]): Promise<DuckDbResultReaderLike>;
  createAppender(table: string): Promise<DuckDbAppenderLike>;
  closeSync(): void;
}

/**
 * Structural DuckDB database instance interface managing worker connections and lifecycle.
 */
export interface DuckDbInstanceLike {
  connect(): Promise<DuckDbConnectionLike>;
  closeSync(): void;
}

/**
 * Structural contract satisfied by `@duckdb/node-api` or a custom injected `moduleLoader`.
 */
export interface DuckDbNodeApiModuleLike {
  readonly DuckDBInstance: {
    create(path?: string, options?: Record<string, string>): Promise<DuckDbInstanceLike>;
  };
}

/**
 * Configuration options for {@link DuckDbSigmaEngine.create}.
 */
export interface DuckDbSigmaEngineOptions {
  readonly dbPath?: string | undefined;
  readonly allowInMemory?: boolean | undefined;
  readonly tableName?: string | undefined;
  readonly threads?: number | undefined;
  readonly memoryLimit?: string | undefined;
  readonly schemaRegistry?: SigmaSchemaRegistry | undefined;
  readonly schemaProfile?: SigmaSchemaProfile | undefined;
  readonly moduleLoader?: (() => Promise<DuckDbNodeApiModuleLike>) | undefined;
}

/**
 * Work unit scheduled onto a DuckDB worker connection during batch `CASE`-multiplexed evaluation.
 */
export interface ChunkWorkTask {
  readonly outerWhereSql: string;
  readonly outerWhereParams: readonly SqlBindParam[];
  readonly chunk: readonly CompiledSigmaRule[];
  readonly useFullWhereClause?: boolean;
}

/**
 * Default memory limit (`'256MB'`) applied to DuckDB instances created by `DuckDbSigmaEngine.create()`.
 */
export const DEFAULT_DUCKDB_MEMORY_LIMIT = '256MB';

/**
 * Flush batch size (`2,048` rows) used when streaming SQLite rows into a DuckDB appender.
 */
export const SQLITE_STREAM_BATCH_SIZE = 2048;

const DUCKDB_MEMORY_LIMIT_REGEX = /^\d+(?:\.\d+)?\s*(?:B|KB|MB|GB|KiB|MiB|GiB)$/i;

/**
 * Validates and normalizes an optional DuckDB `memory_limit` setting (defaulting to {@link DEFAULT_DUCKDB_MEMORY_LIMIT}).
 */
export function resolveDuckDbMemoryLimit(raw?: string): string {
  if (raw === undefined) return DEFAULT_DUCKDB_MEMORY_LIMIT;
  const trimmed = typeof raw === 'string' ? raw.trim() : '';
  if (!trimmed || !DUCKDB_MEMORY_LIMIT_REGEX.test(trimmed)) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_DUCKDB_INVALID_MEMORY_LIMIT,
      `memoryLimit must match <number>(B|KB|MB|GB|KiB|MiB|GiB) (got '${String(raw)}')`,
    );
  }
  return trimmed;
}

/**
 * Lazily imports optional `@duckdb/node-api` (or invokes `customLoader`), failing closed with `ERR_SIGMA_DUCKDB_UNAVAILABLE`.
 */
export async function loadDuckDbModule(
  customLoader?: () => Promise<DuckDbNodeApiModuleLike>,
): Promise<DuckDbNodeApiModuleLike> {
  try {
    if (customLoader) {
      return await customLoader();
    }
    const specifier = '@duckdb/node-api';
    return (await import(specifier)) as DuckDbNodeApiModuleLike;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_DUCKDB_UNAVAILABLE,
      `Optional dependency '@duckdb/node-api' is unavailable (${msg})`,
      { cause: err },
    );
  }
}
