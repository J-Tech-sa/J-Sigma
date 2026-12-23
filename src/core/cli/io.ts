// SPDX-License-Identifier: Apache-2.0
/**
 * CLI Filesystem/Stdin I/O Helpers, Schema Profile Resolution & Shared Core/Plugin Compilation.
 */

import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import type { CompiledSigmaRule } from '../compiler.js';
import { compileSigmaRuleInternal } from '../compiler/entrypoints.js';
import type { SigmaDialectPluginCompileResult } from '../dialect-plugin.js';
import { compileSigmaRuleWithPluginInternal } from '../dialects/compiler.js';
import type { OcsfEventRecord } from '../engines/shared.js';
import { computeBoundedSigmaYamlSha256 } from '../lowering.js';
import type { SigmaTargetDialect } from '../modifiers.js';
import type { RegexCompatibilityIssue } from '../opensearch-dsl.js';
import { getBuiltinDialectPlugin } from '../plugins/index.js';
import {
  DEFAULT_OCSF_EXTENDED_PROFILE,
  LEGACY_29COL_OCSF_PROFILE,
  SigmaSchemaRegistry,
} from '../schema-registry.js';
import { CliError, type SchemaProfileChoice } from './types-and-args.js';

/**
 * Verifies an NDJSON events file exists, is not a directory, and is readable before engine initialization.
 */
export function assertReadableEventsFile(eventsPath: string): void {
  try {
    const st = fs.statSync(eventsPath);
    if (st.isDirectory()) {
      throw new Error('EISDIR: illegal operation on a directory, read');
    }
    const fd = fs.openSync(eventsPath, 'r');
    fs.closeSync(fd);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new CliError(`ERR_CLI_IO: Failed to read events NDJSON '${eventsPath}': ${msg}`, 1);
  }
}

/**
 * Reads a UTF-8 text file or throws {@link CliError} (`ERR_CLI_IO`) with exit code `1`.
 */
export function readTextFileOrThrowIo(filePath: string, label: string): string {
  try {
    return fs.readFileSync(filePath, 'utf8');
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new CliError(`ERR_CLI_IO: Failed to read ${label} '${filePath}': ${msg}`, 1);
  }
}

/**
 * Reads UTF-8 text from standard input (`fd = 0`) or throws {@link CliError} (`ERR_CLI_IO`).
 */
export function readStdinOrThrowIo(): string {
  try {
    return fs.readFileSync(0, 'utf8');
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new CliError(`ERR_CLI_IO: Failed to read stdin: ${msg}`, 1);
  }
}

/**
 * Reads and parses an NDJSON file into plain OCSF event records, throwing {@link CliError} (`ERR_CLI_IO`) on malformed JSON.
 */
export function parseNdjsonEvents(eventsPath: string): OcsfEventRecord[] {
  const raw = readTextFileOrThrowIo(eventsPath, 'events NDJSON');
  const lines = raw.split('\n');
  const events: OcsfEventRecord[] = [];
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!.trim();
    if (!line) continue;
    try {
      const parsed = JSON.parse(line) as unknown;
      if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('Event entry must be a JSON object');
      }
      events.push(parsed as OcsfEventRecord);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new CliError(
        `ERR_CLI_IO: Invalid JSON event in '${eventsPath}' at line ${i + 1}: ${msg}`,
        1,
      );
    }
  }
  return events;
}

/**
 * Streams an NDJSON events file line-by-line via `node:readline` and flushes bounded batches to `onBatch`
 * without buffering the entire file in memory.
 */
export async function streamNdjsonBatchesForCli(
  eventsPath: string,
  batchSize: number,
  onBatch: (batch: readonly OcsfEventRecord[]) => void | Promise<void>,
): Promise<number> {
  const effectiveBatchSize =
    Number.isFinite(batchSize) && batchSize >= 1 ? Math.trunc(batchSize) : 4096;
  let stream: fs.ReadStream | undefined;
  let rl: readline.Interface | undefined;
  let lineNumber = 0;
  let totalEvents = 0;
  let batch: OcsfEventRecord[] = [];
  let inCallback = false;

  const flushCurrentBatch = async (): Promise<void> => {
    if (batch.length === 0) return;
    const toFlush = batch;
    batch = [];
    inCallback = true;
    await onBatch(toFlush);
    inCallback = false;
  };

  try {
    stream = fs.createReadStream(eventsPath, { encoding: 'utf8', highWaterMark: 64 * 1024 });
    stream.on('error', () => {});
    rl = readline.createInterface({ input: stream, crlfDelay: Infinity });

    for await (const line of rl) {
      lineNumber += 1;
      const trimmed = line.trim();
      if (trimmed.length === 0) continue;

      let parsedObj: OcsfEventRecord;
      try {
        const parsed = JSON.parse(trimmed) as unknown;
        if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
          throw new Error('Event entry must be a JSON object');
        }
        parsedObj = parsed as OcsfEventRecord;
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        throw new CliError(
          `ERR_CLI_IO: Invalid JSON event in '${eventsPath}' at line ${lineNumber}: ${msg}`,
          1,
        );
      }

      batch.push(parsedObj);
      totalEvents += 1;
      if (batch.length >= effectiveBatchSize) {
        await flushCurrentBatch();
      }
    }

    await flushCurrentBatch();
    return totalEvents;
  } catch (err) {
    if (err instanceof CliError || inCallback) {
      throw err;
    }
    const msg = err instanceof Error ? err.message : String(err);
    throw new CliError(`ERR_CLI_IO: Failed to read events NDJSON '${eventsPath}': ${msg}`, 1);
  } finally {
    rl?.close();
    if (stream && !stream.destroyed) {
      stream.destroy();
    }
  }
}

/**
 * Recursively collects sorted `.yml`/`.yaml` rule paths from a single file or directory.
 */
export function collectYamlFiles(targetPath: string): string[] {
  try {
    const st = fs.statSync(targetPath);
    if (st.isFile()) return [targetPath];
    if (!st.isDirectory()) {
      throw new CliError(`ERR_CLI_IO: Rules path '${targetPath}' is not a file or directory`, 1);
    }
    const out: string[] = [];
    const walk = (dir: string) => {
      for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
        const p = path.join(dir, ent.name);
        if (ent.isDirectory()) walk(p);
        else if (ent.name.endsWith('.yml') || ent.name.endsWith('.yaml')) out.push(p);
      }
    };
    walk(targetPath);
    out.sort();
    return out;
  } catch (err) {
    if (err instanceof CliError) throw err;
    const msg = err instanceof Error ? err.message : String(err);
    throw new CliError(`ERR_CLI_IO: Failed to inspect rules path '${targetPath}': ${msg}`, 1);
  }
}

/**
 * Parses and validates `--schema` (`extended` or `legacy29`) into a {@link SigmaSchemaRegistry}.
 */
export function resolveSchemaOption(rawSchema: string | undefined): {
  readonly schema: SchemaProfileChoice;
  readonly schemaRegistry: SigmaSchemaRegistry;
} {
  const normalized = (rawSchema ?? 'extended').trim().toLowerCase();
  if (normalized === 'extended') {
    return {
      schema: 'extended',
      schemaRegistry: new SigmaSchemaRegistry(DEFAULT_OCSF_EXTENDED_PROFILE),
    };
  }
  if (normalized === 'legacy29') {
    return {
      schema: 'legacy29',
      schemaRegistry: new SigmaSchemaRegistry(LEGACY_29COL_OCSF_PROFILE),
    };
  }
  throw new CliError(
    `ERR_CLI_INVALID_SCHEMA: Invalid schema '${rawSchema ?? ''}' (expected 'extended' or 'legacy29')`,
    2,
  );
}

/**
 * Type guard verifying whether `dialect` is one of the 3 built-in core dialects (`sqlite`, `duckdb`, `opensearch_dsl`).
 */
export function isCoreDialect(dialect: string): dialect is SigmaTargetDialect {
  return dialect === 'sqlite' || dialect === 'duckdb' || dialect === 'opensearch_dsl';
}

/**
 * Options passed to {@link compileRuleForTargetOrPlugin}.
 */
export interface CompileRuleForTargetOptions {
  readonly dialect: string;
  readonly schemaRegistry: SigmaSchemaRegistry;
  readonly strictRegex?: boolean | undefined;
  readonly tableName?: string | undefined;
  readonly indexName?: string | undefined;
  readonly includeWarnings?: boolean | undefined;
}

/**
 * Discriminated compilation output returned by {@link compileRuleForTargetOrPlugin}.
 */
export type TargetOrPluginCompileResult =
  | {
      readonly kind: 'core';
      readonly result: CompiledSigmaRule;
      readonly warnings: readonly RegexCompatibilityIssue[];
    }
  | {
      readonly kind: 'plugin';
      readonly result: SigmaDialectPluginCompileResult;
      readonly warnings: readonly RegexCompatibilityIssue[];
    };

/**
 * Compiles a Sigma YAML rule for either a core target dialect or a built-in SIEM dialect plugin,
 * applying `--strict-regex` and optional regex compatibility warning collection uniformly.
 */
export function compileRuleForTargetOrPlugin(
  sigmaYaml: string,
  options: CompileRuleForTargetOptions,
): TargetOrPluginCompileResult {
  const { dialect, schemaRegistry, strictRegex, tableName, indexName, includeWarnings } = options;
  if (isCoreDialect(dialect)) {
    const res = compileSigmaRuleInternal(sigmaYaml, {
      targetDialect: dialect,
      schemaRegistry,
      ...(tableName ? { tableName } : {}),
      ...(strictRegex ? { strictRegexCompatibility: true } : {}),
    });
    return {
      kind: 'core',
      result: res,
      warnings: res.regexCompatibilityWarnings ?? [],
    };
  }

  const plugin = getBuiltinDialectPlugin(dialect);
  if (!plugin) {
    throw new CliError(`ERR_CLI_UNKNOWN_DIALECT: Unknown dialect '${dialect}'`, 2);
  }

  const precomputedSha256 = computeBoundedSigmaYamlSha256(sigmaYaml) ?? null;
  let finalRes = compileSigmaRuleWithPluginInternal(
    sigmaYaml,
    plugin,
    {
      schemaRegistry,
      ...(tableName ? { tableName } : {}),
      ...(indexName ? { indexName } : {}),
    },
    precomputedSha256,
  );
  let warnings: readonly RegexCompatibilityIssue[] = [];
  if (finalRes.valid && (strictRegex || includeWarnings)) {
    const regexCheck = compileSigmaRuleInternal(
      sigmaYaml,
      {
        targetDialect: 'sqlite',
        schemaRegistry,
        ...(strictRegex ? { strictRegexCompatibility: true } : {}),
      },
      precomputedSha256,
    );
    warnings = regexCheck.regexCompatibilityWarnings ?? [];
    if (strictRegex && !regexCheck.valid) {
      const { tags: _omittedTags, level: _omittedLevel, ...rest } = finalRes;
      finalRes = { ...rest, valid: false, errors: regexCheck.errors };
    }
  }

  return {
    kind: 'plugin',
    result: finalRes,
    warnings,
  };
}
