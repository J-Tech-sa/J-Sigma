// SPDX-License-Identifier: Apache-2.0
/**
 * Lazy `node:sqlite` Built-in Module Loader (`process.getBuiltinModule('node:sqlite')`).
 *
 * Keeps typechecking strictly bound to `node:sqlite` declarations while ensuring
 * importing `@j-tech-sa/sigma`, `@j-tech-sa/sigma/core`, `@j-tech-sa/sigma/dialects`,
 * or `@j-tech-sa/sigma/duckdb` emits zero `ExperimentalWarning: SQLite` unless
 * `SqliteSigmaEngine` or `DuckDbSigmaEngine.loadFromSqlite()` is actually executed.
 */

import type {
  DatabaseSync as NodeSqliteDatabaseSync,
  SQLInputValue as NodeSqliteInputValue,
} from 'node:sqlite';
import { SIGMA_ERROR_CODES, SigmaError } from './errors.js';

/**
 * Type alias for Node.js's built-in `node:sqlite` `DatabaseSync` class without an eager runtime import.
 */
export type NodeDatabaseSync = NodeSqliteDatabaseSync;

/**
 * Type alias for Node.js's built-in `node:sqlite` `SQLInputValue` bind parameter scalar without an eager runtime import.
 */
export type SQLInputValue = NodeSqliteInputValue;

/**
 * Type shape of Node.js's built-in `node:sqlite` module loaded lazily at runtime.
 */
export type NodeSqliteModule = typeof import('node:sqlite');

let cachedSqliteModule: NodeSqliteModule | undefined;

function validateLoadedSqliteModule(mod: unknown): NodeSqliteModule {
  if (
    !mod ||
    typeof mod !== 'object' ||
    typeof (mod as { DatabaseSync?: unknown }).DatabaseSync !== 'function'
  ) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_SQLITE_UNAVAILABLE,
      "Built-in 'node:sqlite' module is unavailable in this Node.js runtime (requires Node.js >= 22.18.0)",
    );
  }
  return mod as NodeSqliteModule;
}

/**
 * Synchronously resolves and caches Node's built-in `node:sqlite` module on first use.
 * Fails closed with {@link SigmaError} (`ERR_SIGMA_SQLITE_UNAVAILABLE`) if unavailable.
 */
export function loadNodeSqliteModule(
  customLoader?: (id: 'node:sqlite') => NodeSqliteModule | undefined,
): NodeSqliteModule {
  if (customLoader !== undefined) {
    let customLoaded: unknown;
    try {
      customLoaded = customLoader('node:sqlite');
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_SQLITE_UNAVAILABLE,
        `Built-in 'node:sqlite' module failed to load (${msg})`,
        { cause: err },
      );
    }
    return validateLoadedSqliteModule(customLoaded);
  }

  if (cachedSqliteModule !== undefined) {
    return cachedSqliteModule;
  }

  if (typeof process.getBuiltinModule !== 'function') {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_SQLITE_UNAVAILABLE,
      "process.getBuiltinModule() is unavailable; cannot lazy-load 'node:sqlite'",
    );
  }

  let loaded: NodeSqliteModule | undefined;
  try {
    loaded = process.getBuiltinModule('node:sqlite');
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_SQLITE_UNAVAILABLE,
      `Built-in 'node:sqlite' module failed to load (${msg})`,
      { cause: err },
    );
  }

  const verified = validateLoadedSqliteModule(loaded);
  cachedSqliteModule = verified;
  return verified;
}

/**
 * Synchronously returns the `DatabaseSync` constructor from built-in `node:sqlite`.
 */
export function getDatabaseSyncConstructor(): NodeSqliteModule['DatabaseSync'] {
  return loadNodeSqliteModule().DatabaseSync;
}
