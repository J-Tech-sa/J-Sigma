// SPDX-License-Identifier: Apache-2.0
/**
 * CLI Types, Argument Validation, Flag Parsing, Package Version Lookup & Usage Text.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * Structured output returned by {@link runSigmaCli} across all CLI subcommands.
 */
export interface CliResult {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
}

/**
 * CLI-level validation or I/O error carrying a deterministic process exit code.
 */
export class CliError extends Error {
  readonly exitCode: number;

  /**
   * Creates a {@link CliError} with a structured `ERR_CLI_*` message and exit code.
   */
  constructor(message: string, exitCode: number) {
    super(message);
    this.exitCode = exitCode;
  }
}

/**
 * Supported OCSF schema profile names selectable via `--schema`.
 */
export type SchemaProfileChoice = 'extended' | 'legacy29';

/**
 * Canonical subcommands supported by `j-sigma`.
 */
export type CliCommandName =
  | 'demo'
  | 'dialects'
  | 'validate'
  | 'compile'
  | 'explain'
  | 'eval'
  | 'parity-check';

/**
 * Declarative boolean and value-taking flags accepted by each {@link CliCommandName}.
 */
export const COMMAND_ARG_SPECS: Readonly<
  Record<CliCommandName, { readonly bool: readonly string[]; readonly val: readonly string[] }>
> = {
  demo: { bool: ['--json'], val: [] },
  dialects: { bool: ['--json'], val: [] },
  validate: {
    bool: ['--json', '--allow-partial', '--strict-regex'],
    val: ['--rules', '--rule', '--dialect', '--schema'],
  },
  compile: {
    bool: ['--json', '--stdin', '--strict-regex'],
    val: ['--dialect', '--rule', '--table', '--index', '--schema'],
  },
  explain: {
    bool: ['--json', '--stdin', '--strict-regex'],
    val: ['--dialect', '--rule', '--table', '--index', '--schema'],
  },
  eval: {
    bool: ['--json', '--strict-regex'],
    val: ['--engine', '--rules', '--events', '--schema'],
  },
  'parity-check': {
    bool: ['--json', '--strict-regex'],
    val: ['--rules', '--events', '--engines', '--schema'],
  },
};

/**
 * Reads `@j-tech-sa/sigma`'s version string from the nearest `package.json` relative to `dist/` or `src/`.
 */
export function readCliPackageVersion(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  for (const rel of ['../../../../package.json', '../../../package.json', '../../package.json']) {
    const candidate = path.resolve(here, rel);
    try {
      if (!fs.existsSync(candidate)) continue;
      const pkg = JSON.parse(fs.readFileSync(candidate, 'utf8')) as {
        name?: unknown;
        version?: unknown;
      };
      if (pkg.name === '@j-tech-sa/sigma' && typeof pkg.version === 'string' && pkg.version.trim()) {
        return pkg.version.trim();
      }
    } catch {
      // Try next relative package.json candidate
    }
  }
  return '0.0.0';
}

/**
 * Strictly validates CLI flags and positional tokens for `cmd`, throwing {@link CliError} (`ERR_CLI_ARGS`) on invalid arguments.
 */
export function validateCommandArgs(cmd: CliCommandName, rest: readonly string[]): void {
  const spec = COMMAND_ARG_SPECS[cmd];
  const boolFlags = new Set<string>(spec.bool);
  const valFlags = new Set<string>(spec.val);

  for (let i = 0; i < rest.length; i += 1) {
    const token = rest[i]!;
    if (boolFlags.has(token)) {
      continue;
    }
    if (valFlags.has(token)) {
      const next = i + 1 < rest.length ? rest[i + 1] : undefined;
      if (next === undefined || next.length === 0 || next.startsWith('--')) {
        throw new CliError(
          `ERR_CLI_ARGS: Flag '${token}' requires a value${next?.startsWith('--') ? ` (got flag '${next}')` : ''}`,
          2,
        );
      }
      i += 1;
      continue;
    }
    const eqIdx = token.indexOf('=');
    if (eqIdx > 0) {
      const flag = token.slice(0, eqIdx);
      if (valFlags.has(flag)) {
        const val = token.slice(eqIdx + 1);
        if (val.length === 0) {
          throw new CliError(`ERR_CLI_ARGS: Flag '${flag}' requires a non-empty value`, 2);
        }
        continue;
      }
    }
    throw new CliError(`ERR_CLI_ARGS: Unknown or unexpected argument '${token}' for '${cmd}'`, 2);
  }
}

/**
 * Returns a flag-lookup helper supporting both `--flag value` and `--flag=value` forms.
 */
export function createFlagReader(rest: readonly string[]): (flag: string) => string | undefined {
  return (flag: string): string | undefined => {
    let found: string | undefined;
    const eqPrefix = `${flag}=`;
    for (let i = 0; i < rest.length; i += 1) {
      const token = rest[i]!;
      if (token.startsWith(eqPrefix)) {
        const val = token.slice(eqPrefix.length);
        if (val.length === 0) {
          throw new CliError(`ERR_CLI_ARGS: Flag '${flag}' requires a non-empty value`, 2);
        }
        found = val;
        continue;
      }
      if (token === flag) {
        const next = i + 1 < rest.length ? rest[i + 1] : undefined;
        if (next === undefined || next.length === 0 || next.startsWith('--')) {
          throw new CliError(
            `ERR_CLI_ARGS: Flag '${flag}' requires a value${next?.startsWith('--') ? ` (got flag '${next}')` : ''}`,
            2,
          );
        }
        found = next;
        i += 1;
      }
    }
    return found;
  };
}

/**
 * Formats the help text displayed for `--help`, `-h`, empty invocations, and unknown commands.
 */
export function usageText(): string {
  return [
    'j-sigma (Apache-2.0 Open-Core Sigma-to-OCSF Compiler & Evaluator)',
    '',
    'Global Options:',
    '  -h, --help                                             Show CLI usage',
    '  -v, -V, --version                                      Print package version',
    '',
    'Commands:',
    '  demo         [--json]                                  Compile synthetic rule across 6 dialects & evaluate offline',
    '  dialects     [--json]                                  List supported built-in dialects & plugins',
    '  validate     --rules <file-or-dir> [--dialect <d|all>] Validate Sigma YAML rules against OCSF schema',
    '               [--schema <extended|legacy29>] [--allow-partial] [--strict-regex] [--json] (single or all 6 dialects)',
    '  compile      [--dialect <dialect>] (--rule <file> | --stdin)  Compile a Sigma YAML rule',
    '               [--table <name>] [--index <name>] [--strict-regex]',
    '               [--schema <extended|legacy29>] [--json]',
    '  explain      (--rule <file> | --stdin) [--dialect <d>] Compile and explain fields, params & SQL/query AST',
    '               [--table <name>] [--index <name>] [--strict-regex] [--schema <extended|legacy29>] [--json]',
    '  eval         --engine <sqlite|duckdb|opensearch_dsl>   Evaluate rule(s) against NDJSON events',
    '               --rules <file-or-dir> --events <ndjson> [--schema <extended|legacy29>] [--strict-regex] [--json]',
    '  parity-check --rules <file-or-dir> --events <ndjson>   Cross-check SQLite/OpenSearch DSL/DuckDB parity',
    '               [--engines sqlite,opensearch_dsl[,duckdb]] [--schema <extended|legacy29>] [--strict-regex] [--json]',
    '',
    'Dialects: sqlite, duckdb, opensearch_dsl, splunk_spl, sentinel_kql, qradar_aql',
  ].join('\n');
}
