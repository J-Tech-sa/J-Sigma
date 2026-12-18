// SPDX-License-Identifier: Apache-2.0
/**
 * Filesystem Path & Symlink Safety Guards for Local SQLite & DuckDB Engines.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { SIGMA_ERROR_CODES, SigmaError, type SigmaErrorCode } from './errors.js';

/**
 * Safely calls `fs.lstatSync()`, returning `null` when the target or an ancestor does not exist.
 */
function lstatSafe(targetPath: string): fs.Stats | null {
  try {
    return fs.lstatSync(targetPath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT' || code === 'ENOTDIR') return null;
    throw err;
  }
}

/**
 * Configuration for {@link validateSafeLocalDatabasePath}.
 */
export interface ValidateLocalDbPathOptions {
  readonly engineLabel: string;
  readonly sidecarSuffixes: readonly string[];
  readonly invalidPathCode: SigmaErrorCode;
  readonly parentSymlinkCode: SigmaErrorCode;
  readonly dbSymlinkCode: SigmaErrorCode;
  readonly rejectModeMemory?: boolean | undefined;
  readonly mustExist?: boolean | undefined;
  readonly invalidPathMessage?: ((rawPath: string) => string) | undefined;
}

/**
 * Validates that a local database file path is non-memory, free of `file:`/null-byte schemes,
 * free of symlinks across all ancestor directories, and free of symlinks on the DB file and sidecars.
 */
export function validateSafeLocalDatabasePath(
  dbPath: string,
  options: ValidateLocalDbPathOptions,
): string {
  const trimmed = typeof dbPath === 'string' ? dbPath.trim() : '';
  const hasModeMemory = options.rejectModeMemory === true && /mode=memory/i.test(trimmed);
  if (
    trimmed.length === 0 ||
    /^:memory:$/i.test(trimmed) ||
    /^file:/i.test(trimmed) ||
    hasModeMemory ||
    trimmed.includes('\0')
  ) {
    const detail = options.invalidPathMessage
      ? options.invalidPathMessage(String(dbPath))
      : `invalid ${options.engineLabel} dbPath "${String(dbPath)}"`;
    throw new SigmaError(options.invalidPathCode, detail);
  }

  const resolved = path.resolve(trimmed);
  const parent = path.dirname(resolved);
  const tmpRoot = path.resolve(os.tmpdir());
  const realTmpRoot = (() => {
    try {
      return fs.realpathSync(tmpRoot);
    } catch {
      return tmpRoot;
    }
  })();
  const fsRoot = path.parse(resolved).root;

  let probe = parent;
  while (probe !== fsRoot && probe !== tmpRoot && probe !== realTmpRoot) {
    const st = lstatSafe(probe);
    if (st && (st.isSymbolicLink() || !st.isDirectory())) {
      throw new SigmaError(
        options.parentSymlinkCode,
        `${options.engineLabel} parent directory must be a non-symlink directory (${probe})`,
      );
    }
    const up = path.dirname(probe);
    if (up === probe) break;
    probe = up;
  }

  if (!options.mustExist) {
    fs.mkdirSync(parent, { recursive: true, mode: 0o700 });
    const parentStat = fs.lstatSync(parent);
    if (
      parent !== tmpRoot &&
      parent !== realTmpRoot &&
      (parentStat.isSymbolicLink() || !parentStat.isDirectory())
    ) {
      throw new SigmaError(
        options.parentSymlinkCode,
        `${options.engineLabel} parent directory must be a non-symlink directory (${parent})`,
      );
    }
  } else if (!lstatSafe(resolved)) {
    throw new SigmaError(
      options.invalidPathCode,
      `${options.engineLabel} database file does not exist (${resolved})`,
    );
  }

  const candidates = [resolved, ...options.sidecarSuffixes.map((suffix) => `${resolved}${suffix}`)];
  for (const candidate of candidates) {
    const st = lstatSafe(candidate);
    if (st && (st.isSymbolicLink() || !st.isFile())) {
      throw new SigmaError(
        options.dbSymlinkCode,
        `${options.engineLabel} database path must be a regular non-symlink file (${candidate})`,
      );
    }
  }

  return resolved;
}

/**
 * Validates that a local SQLite database path is non-memory, free of `file:`/null-byte schemes,
 * and free of symlinks across ancestor directories and `-wal`/`-shm`/`-journal` sidecars.
 */
export function assertSafeSqliteFilePath(
  dbPath: string,
  options?: { readonly mustExist?: boolean },
): string {
  return validateSafeLocalDatabasePath(dbPath, {
    engineLabel: 'SQLite',
    sidecarSuffixes: ['-wal', '-shm', '-journal'],
    invalidPathCode: SIGMA_ERROR_CODES.ERR_SIGMA_INVALID_DB_PATH,
    parentSymlinkCode: SIGMA_ERROR_CODES.ERR_SIGMA_PARENT_SYMLINK,
    dbSymlinkCode: SIGMA_ERROR_CODES.ERR_SIGMA_DB_SYMLINK,
    rejectModeMemory: true,
    mustExist: options?.mustExist,
    invalidPathMessage: (raw) => `invalid SQLite dbPath "${raw}"`,
  });
}

/**
 * Validates that a local DuckDB database path is non-memory, free of `file:`/null-byte schemes,
 * and free of symlinks across ancestor directories and `.wal`/`.tmp` sidecars.
 */
export function assertSafeDuckDbFilePath(dbPath: string): string {
  return validateSafeLocalDatabasePath(dbPath, {
    engineLabel: 'DuckDB',
    sidecarSuffixes: ['.wal', '.tmp'],
    invalidPathCode: SIGMA_ERROR_CODES.ERR_DUCKDB_PATH_INVALID,
    parentSymlinkCode: SIGMA_ERROR_CODES.ERR_DUCKDB_PARENT_SYMLINK,
    dbSymlinkCode: SIGMA_ERROR_CODES.ERR_DUCKDB_DB_SYMLINK,
    rejectModeMemory: false,
    mustExist: false,
    invalidPathMessage: (raw) => `Persistent DuckDB path must be a valid local file path (got '${raw}')`,
  });
}

/**
 * Options for resolving a local engine `dbPath` with explicit `:memory:` opt-in enforcement.
 */
export interface ResolveEngineDbPathOptions {
  readonly dbPath?: string | undefined;
  readonly allowInMemory?: boolean | undefined;
  readonly engineName: string;
  readonly validateFilePath: (filePath: string) => string;
}

/**
 * Resolves an engine database target (`':memory:'` when omitted or explicitly opted in via
 * `allowInMemory: true`, otherwise validated via `validateFilePath`).
 */
export function resolveEngineDbPath(options: ResolveEngineDbPathOptions): string {
  if (options.dbPath === undefined) {
    return ':memory:';
  }
  const trimmed = typeof options.dbPath === 'string' ? options.dbPath.trim() : '';
  if (/^:memory:$/i.test(trimmed)) {
    if (options.allowInMemory !== true) {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_IN_MEMORY_REQUIRES_OPT_IN,
        `pass allowInMemory: true for explicit :memory: ${options.engineName}`,
      );
    }
    return ':memory:';
  }
  return options.validateFilePath(options.dbPath);
}
