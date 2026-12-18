// SPDX-License-Identifier: Apache-2.0
/**
 * Canonical Error Codes & Structured Error Contract for `@j-tech-sa/sigma`.
 */

/**
 * Canonical fail-closed error codes emitted across `@j-tech-sa/sigma` parsers,
 * compilers, dialect plugins, evaluation engines, and CLI commands.
 */
export const SIGMA_ERROR_CODES = {
  // YAML, Schema & Single-Event Scope
  ERR_SIGMA_EMPTY_YAML: 'ERR_SIGMA_EMPTY_YAML',
  ERR_SIGMA_YAML_TOO_LARGE: 'ERR_SIGMA_YAML_TOO_LARGE',
  ERR_SIGMA_YAML_PARSE: 'ERR_SIGMA_YAML_PARSE',
  ERR_SIGMA_YAML_ROOT: 'ERR_SIGMA_YAML_ROOT',
  ERR_SIGMA_UNSAFE_KEY: 'ERR_SIGMA_UNSAFE_KEY',
  ERR_SIGMA_SCHEMA_VALIDATION: 'ERR_SIGMA_SCHEMA_VALIDATION',
  ERR_SIGMA_MULTI_DOC: 'ERR_SIGMA_MULTI_DOC',
  ERR_SIGMA_CORRELATION_RULE: 'ERR_SIGMA_CORRELATION_RULE',

  // Registry, Fields & SQL Identifiers
  ERR_SIGMA_INVALID_SQL_IDENTIFIER: 'ERR_SIGMA_INVALID_SQL_IDENTIFIER',
  ERR_SIGMA_INVALID_INDEX_NAME: 'ERR_SIGMA_INVALID_INDEX_NAME',
  ERR_SIGMA_DISALLOWED_FIELD: 'ERR_SIGMA_DISALLOWED_FIELD',
  ERR_SIGMA_UNMAPPED_FIELD: 'ERR_SIGMA_UNMAPPED_FIELD',
  ERR_SIGMA_SCHEMA_NO_UNMAPPED_BAG: 'ERR_SIGMA_SCHEMA_NO_UNMAPPED_BAG',

  // Compiler, Condition AST, Modifiers, Regex, CIDR & Plugins
  ERR_SIGMA_CONDITION_SYNTAX: 'ERR_SIGMA_CONDITION_SYNTAX',
  ERR_SIGMA_EMPTY_JOIN: 'ERR_SIGMA_EMPTY_JOIN',
  ERR_SIGMA_EMPTY_SELECTION_MAP: 'ERR_SIGMA_EMPTY_SELECTION_MAP',
  ERR_SIGMA_EMPTY_SELECTION_LIST: 'ERR_SIGMA_EMPTY_SELECTION_LIST',
  ERR_SIGMA_EMPTY_VALUE_LIST: 'ERR_SIGMA_EMPTY_VALUE_LIST',
  ERR_SIGMA_NULL_KEYWORD: 'ERR_SIGMA_NULL_KEYWORD',
  ERR_SIGMA_UNKNOWN_SELECTION: 'ERR_SIGMA_UNKNOWN_SELECTION',
  ERR_SIGMA_QUANTIFIER_EMPTY: 'ERR_SIGMA_QUANTIFIER_EMPTY',
  ERR_SIGMA_QUANTIFIER_EXCEEDS_MATCHES: 'ERR_SIGMA_QUANTIFIER_EXCEEDS_MATCHES',
  ERR_SIGMA_UNKNOWN_MODIFIER: 'ERR_SIGMA_UNKNOWN_MODIFIER',
  ERR_SIGMA_MODIFIER_CONFLICT: 'ERR_SIGMA_MODIFIER_CONFLICT',
  ERR_SIGMA_MODIFIER_VALUE: 'ERR_SIGMA_MODIFIER_VALUE',
  ERR_SIGMA_BASE64OFFSET_EMPTY: 'ERR_SIGMA_BASE64OFFSET_EMPTY',
  ERR_SIGMA_INVALID_CIDR: 'ERR_SIGMA_INVALID_CIDR',
  ERR_SIGMA_REGEX_REDOS_REJECTED: 'ERR_SIGMA_REGEX_REDOS_REJECTED',
  ERR_SIGMA_REGEX_UNSUPPORTED_RE2: 'ERR_SIGMA_REGEX_UNSUPPORTED_RE2',
  ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE: 'ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE',
  ERR_SIGMA_PLUGIN_INVALID: 'ERR_SIGMA_PLUGIN_INVALID',

  // Evaluation Engines, Filesystem Guards & Retention
  ERR_SIGMA_SQLITE_UNAVAILABLE: 'ERR_SIGMA_SQLITE_UNAVAILABLE',
  ERR_SIGMA_DUCKDB_UNAVAILABLE: 'ERR_SIGMA_DUCKDB_UNAVAILABLE',
  ERR_SIGMA_EVAL_INVALID_RULE: 'ERR_SIGMA_EVAL_INVALID_RULE',
  ERR_SIGMA_EVAL_INVALID_DSL: 'ERR_SIGMA_EVAL_INVALID_DSL',
  ERR_SIGMA_DIALECT_MISMATCH: 'ERR_SIGMA_DIALECT_MISMATCH',
  ERR_SIGMA_UNSUPPORTED_DSL_NODE: 'ERR_SIGMA_UNSUPPORTED_DSL_NODE',
  ERR_SIGMA_INVALID_DB_PATH: 'ERR_SIGMA_INVALID_DB_PATH',
  ERR_SIGMA_IN_MEMORY_REQUIRES_OPT_IN: 'ERR_SIGMA_IN_MEMORY_REQUIRES_OPT_IN',
  ERR_SIGMA_PARENT_SYMLINK: 'ERR_SIGMA_PARENT_SYMLINK',
  ERR_SIGMA_DB_SYMLINK: 'ERR_SIGMA_DB_SYMLINK',
  ERR_SIGMA_SOURCE_TABLE_NOT_FOUND: 'ERR_SIGMA_SOURCE_TABLE_NOT_FOUND',
  ERR_SIGMA_INVALID_ROLLING_WINDOW: 'ERR_SIGMA_INVALID_ROLLING_WINDOW',
  ERR_SIGMA_ROLLING_WINDOW_UNSUPPORTED: 'ERR_SIGMA_ROLLING_WINDOW_UNSUPPORTED',
  ERR_SIGMA_INVALID_REFERENCE_TIME: 'ERR_SIGMA_INVALID_REFERENCE_TIME',

  // Canonical DuckDB Storage & Configuration Codes
  ERR_DUCKDB_PATH_INVALID: 'ERR_DUCKDB_PATH_INVALID',
  ERR_DUCKDB_PARENT_SYMLINK: 'ERR_DUCKDB_PARENT_SYMLINK',
  ERR_DUCKDB_DB_SYMLINK: 'ERR_DUCKDB_DB_SYMLINK',
  ERR_DUCKDB_INVALID_MEMORY_LIMIT: 'ERR_DUCKDB_INVALID_MEMORY_LIMIT',

  // CLI Codes
  ERR_CLI_ARGS: 'ERR_CLI_ARGS',
  ERR_CLI_INVALID_SCHEMA: 'ERR_CLI_INVALID_SCHEMA',
  ERR_CLI_IO: 'ERR_CLI_IO',
  ERR_CLI_NO_RULES: 'ERR_CLI_NO_RULES',
  ERR_CLI_UNKNOWN_COMMAND: 'ERR_CLI_UNKNOWN_COMMAND',
  ERR_CLI_UNKNOWN_DIALECT: 'ERR_CLI_UNKNOWN_DIALECT',
  ERR_CLI_UNKNOWN_ENGINE: 'ERR_CLI_UNKNOWN_ENGINE',
} as const;

/**
 * Union of all canonical J-Sigma error code strings.
 */
export type SigmaErrorCode = (typeof SIGMA_ERROR_CODES)[keyof typeof SIGMA_ERROR_CODES];

const KNOWN_ERROR_CODE_SET: ReadonlySet<string> = new Set<string>(
  Object.values(SIGMA_ERROR_CODES),
);

/**
 * Optional metadata attached to a structured {@link SigmaError}.
 */
export interface SigmaErrorOptions {
  readonly cause?: unknown;
  readonly details?: Readonly<Record<string, unknown>> | undefined;
}

/**
 * Structured error carrying a canonical {@link SigmaErrorCode} while preserving
 * the standard `CODE: message` prefix format for callers matching error strings.
 */
export class SigmaError extends Error {
  /**
   * Canonical {@link SigmaErrorCode} identifying the fail-closed failure reason.
   */
  readonly code: SigmaErrorCode;
  /**
   * Optional structured diagnostic metadata attached to this {@link SigmaError} instance.
   */
  readonly details?: Readonly<Record<string, unknown>> | undefined;

  /**
   * Constructs a structured {@link SigmaError} enforcing the canonical `CODE: message` prefix.
   */
  constructor(code: SigmaErrorCode, detailMessage: string, options?: SigmaErrorOptions) {
    const formatted =
      detailMessage.length === 0
        ? code
        : detailMessage.startsWith(`${code}:`)
          ? detailMessage
          : `${code}: ${detailMessage}`;
    super(formatted, options?.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = 'SigmaError';
    this.code = code;
    if (options?.details !== undefined) {
      this.details = options.details;
    }
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

/**
 * Type guard verifying whether an unknown error value is a {@link SigmaError}
 * (and optionally checking for a specific {@link SigmaErrorCode}).
 */
export function isSigmaError(err: unknown, code?: SigmaErrorCode): err is SigmaError {
  if (!(err instanceof SigmaError)) {
    return false;
  }
  return code === undefined || err.code === code;
}

/**
 * Extracts a canonical {@link SigmaErrorCode} from a {@link SigmaError} instance
 * or an `Error`/message formatted with a `ERR_SIGMA_*`, `ERR_DUCKDB_*`, or `ERR_CLI_*` prefix.
 */
export function extractSigmaErrorCode(err: unknown): SigmaErrorCode | undefined {
  if (err instanceof SigmaError) {
    return err.code;
  }
  const msg = err instanceof Error ? err.message : typeof err === 'string' ? err : '';
  const match = /^(ERR_(?:SIGMA|DUCKDB|CLI)_[A-Z0-9_]+)(?::|\b)/.exec(msg);
  if (!match) {
    return undefined;
  }
  const candidate = match[1];
  if (candidate && KNOWN_ERROR_CODE_SET.has(candidate)) {
    return candidate as SigmaErrorCode;
  }
  return undefined;
}
