// SPDX-License-Identifier: Apache-2.0
/**
 * CLI `eval` & `parity-check` Subcommand Handlers.
 */

import { type CompiledSigmaRule, compileSigmaRule } from '../compiler.js';
import { DuckDbSigmaEngine } from '../duckdb-engine.js';
import type { SigmaTargetDialect } from '../modifiers.js';
import { InMemoryOpenSearchDslEngine } from '../opensearch-dsl.js';
import type { SigmaSchemaRegistry } from '../schema-registry.js';
import { SqliteSigmaEngine } from '../sqlite-engine.js';
import {
  assertReadableEventsFile,
  collectYamlFiles,
  readTextFileOrThrowIo,
  resolveSchemaOption,
  streamNdjsonBatchesForCli,
} from './io.js';
import type { CliResult } from './types-and-args.js';

type EngineBatchSummary = {
  readonly dialect: string;
  readonly totalEvents: number;
  readonly totalRules: number;
  readonly elapsedMs: number;
  readonly eventsPerSec: number;
  readonly matchesByRuleId: Readonly<Record<string, readonly string[]>>;
  readonly correlationRowsByRuleId: Readonly<Record<string, ReadonlyArray<Record<string, unknown>>>>;
};

async function evaluateEventsWithEngine(
  engineKind: 'sqlite' | 'duckdb' | 'opensearch_dsl',
  eventsPath: string,
  compiled: readonly CompiledSigmaRule[],
  schemaRegistry: SigmaSchemaRegistry,
  duckdbThreads?: number,
): Promise<EngineBatchSummary> {
  if (engineKind === 'sqlite') {
    let eng: SqliteSigmaEngine | undefined;
    try {
      await streamNdjsonBatchesForCli(eventsPath, 4096, (batch) => {
        eng ??= new SqliteSigmaEngine({ schemaRegistry });
        eng.loadEvents(batch);
      });
      eng ??= new SqliteSigmaEngine({ schemaRegistry });
      return eng.evaluateBatch(compiled);
    } finally {
      eng?.close();
    }
  }
  if (engineKind === 'duckdb') {
    let eng: DuckDbSigmaEngine | undefined;
    try {
      await streamNdjsonBatchesForCli(eventsPath, 4096, async (batch) => {
        eng ??= await DuckDbSigmaEngine.create({
          schemaRegistry,
          ...(duckdbThreads !== undefined ? { threads: duckdbThreads } : {}),
        });
        await eng.loadEvents(batch);
      });
      eng ??= await DuckDbSigmaEngine.create({
        schemaRegistry,
        ...(duckdbThreads !== undefined ? { threads: duckdbThreads } : {}),
      });
      return await eng.evaluateBatch(compiled);
    } finally {
      eng?.close();
    }
  }
  const eng = new InMemoryOpenSearchDslEngine({ schemaRegistry });
  return await eng.evaluateBatchStream(eventsPath, compiled);
}

/**
 * Executes the `eval` subcommand across `sqlite`, `duckdb`, or `opensearch_dsl`.
 */
export async function runEvalCommand(
  asJson: boolean,
  strictRegex: boolean,
  readFlag: (flag: string) => string | undefined,
): Promise<CliResult> {
  const engineKind = (readFlag('--engine') ?? 'sqlite').trim().toLowerCase();
  const rulesPath = readFlag('--rules');
  const eventsPath = readFlag('--events');
  const { schema, schemaRegistry } = resolveSchemaOption(readFlag('--schema'));
  if (!rulesPath || !eventsPath) {
    return { exitCode: 2, stdout: '', stderr: 'ERR_CLI_ARGS: eval requires --rules <path> and --events <ndjson>\n' };
  }
  if (engineKind !== 'sqlite' && engineKind !== 'duckdb' && engineKind !== 'opensearch_dsl') {
    return { exitCode: 2, stdout: '', stderr: `ERR_CLI_UNKNOWN_ENGINE: Unknown engine '${engineKind}'\n` };
  }

  const yamlFiles = collectYamlFiles(rulesPath);
  if (yamlFiles.length === 0) {
    return {
      exitCode: 1,
      stdout: '',
      stderr: `ERR_CLI_NO_RULES: No Sigma YAML rule files found at '${rulesPath}'\n`,
    };
  }

  const compiled: CompiledSigmaRule[] = [];
  const skippedRuleFiles: Array<{ file: string; errors: readonly string[] }> = [];
  for (const f of yamlFiles) {
    const res = compileSigmaRule(readTextFileOrThrowIo(f, 'rule file'), {
      targetDialect: engineKind as SigmaTargetDialect,
      schemaRegistry,
      ...(strictRegex ? { strictRegexCompatibility: true } : {}),
    });
    if (res.valid) {
      compiled.push(res);
    } else {
      skippedRuleFiles.push({ file: f, errors: res.errors });
    }
  }

  if (compiled.length === 0) {
    const errMsg = `ERR_CLI_NO_RULES: Zero of ${yamlFiles.length} rule(s) compiled cleanly for '${engineKind}'`;
    const failPayload = {
      ok: false,
      dialect: engineKind,
      schema,
      compiledRules: 0,
      skippedRules: skippedRuleFiles.length,
      skippedRuleFiles,
      errors: [errMsg],
    };
    return {
      exitCode: 1,
      stdout: asJson ? `${JSON.stringify(failPayload, null, 2)}\n` : '',
      stderr: `${errMsg}\n`,
    };
  }

  assertReadableEventsFile(eventsPath);

  const batchSummary = await evaluateEventsWithEngine(
    engineKind as 'sqlite' | 'duckdb' | 'opensearch_dsl',
    eventsPath,
    compiled,
    schemaRegistry,
  );

  const payload = {
    ...batchSummary,
    schema,
    compiledRules: compiled.length,
    skippedRules: skippedRuleFiles.length,
    skippedRuleFiles,
  };

  if (asJson) {
    return { exitCode: 0, stdout: `${JSON.stringify(payload, null, 2)}\n`, stderr: '' };
  }

  const matchedLines = Object.entries(batchSummary.matchesByRuleId)
    .filter(([, uids]) => uids.length > 0)
    .map(([rid, uids]) => `  - ${rid}: ${uids.length} match(es) [${uids.join(', ')}]`);
  const plainLines = [
    `eval(${engineKind}, schema=${schema}): events=${batchSummary.totalEvents} rules=${compiled.length}/${yamlFiles.length} skippedRules=${skippedRuleFiles.length} matchedRules=${matchedLines.length}`,
    ...matchedLines,
  ];
  if (skippedRuleFiles.length > 0) {
    plainLines.push(`skippedRuleFiles: ${skippedRuleFiles.map((s) => s.file).join(', ')}`);
  }
  return { exitCode: 0, stdout: `${plainLines.join('\n')}\n`, stderr: '' };
}

/**
 * Executes the `parity-check` subcommand comparing matched event sets across 2+ engines.
 */
export async function runParityCheckCommand(
  asJson: boolean,
  strictRegex: boolean,
  readFlag: (flag: string) => string | undefined,
): Promise<CliResult> {
  const rulesPath = readFlag('--rules');
  const eventsPath = readFlag('--events');
  const enginesArg = readFlag('--engines') ?? 'sqlite,opensearch_dsl';
  const { schemaRegistry } = resolveSchemaOption(readFlag('--schema'));
  if (!rulesPath || !eventsPath) {
    return {
      exitCode: 2,
      stdout: '',
      stderr: 'ERR_CLI_ARGS: parity-check requires --rules <file-or-dir> and --events <ndjson>\n',
    };
  }
  const engines = enginesArg
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  if (engines.length < 2) {
    return { exitCode: 2, stdout: '', stderr: 'ERR_CLI_ARGS: parity-check requires at least 2 engines\n' };
  }
  for (const eng of engines) {
    if (eng !== 'sqlite' && eng !== 'duckdb' && eng !== 'opensearch_dsl') {
      return { exitCode: 2, stdout: '', stderr: `ERR_CLI_UNKNOWN_ENGINE: Unknown engine '${eng}'\n` };
    }
  }
  if (new Set(engines).size !== engines.length) {
    return {
      exitCode: 2,
      stdout: '',
      stderr: `ERR_CLI_ARGS: parity-check requires distinct engines (got '${engines.join(',')}')\n`,
    };
  }

  const yamlFiles = collectYamlFiles(rulesPath);
  if (yamlFiles.length === 0) {
    return {
      exitCode: 1,
      stdout: '',
      stderr: `ERR_CLI_NO_RULES: No Sigma YAML rule files found at '${rulesPath}'\n`,
    };
  }
  assertReadableEventsFile(eventsPath);

  const matchesByEngine: Record<string, Readonly<Record<string, readonly string[]>>> = {};
  const validRuleIdsByEngine: Record<string, Set<string>> = {};
  const skippedErrorsByFile = new Map<string, string[]>();

  for (const engName of engines) {
    const compiled: CompiledSigmaRule[] = [];
    const idSet = new Set<string>();
    for (const f of yamlFiles) {
      const res = compileSigmaRule(readTextFileOrThrowIo(f, 'rule file'), {
        targetDialect: engName as SigmaTargetDialect,
        schemaRegistry,
        ...(strictRegex ? { strictRegexCompatibility: true } : {}),
      });
      if (res.valid) {
        compiled.push(res);
        idSet.add(res.ruleId);
      } else {
        const fileErrors = skippedErrorsByFile.get(f) ?? [];
        if (res.errors.length > 0) {
          for (const errMsg of res.errors) {
            fileErrors.push(`${engName}: ${errMsg}`);
          }
        } else {
          fileErrors.push(`${engName}: compilation failed`);
        }
        skippedErrorsByFile.set(f, fileErrors);
      }
    }
    validRuleIdsByEngine[engName] = idSet;

    const engSummary = await evaluateEventsWithEngine(
      engName as 'sqlite' | 'duckdb' | 'opensearch_dsl',
      eventsPath,
      compiled,
      schemaRegistry,
      engName === 'duckdb' ? 1 : undefined,
    );
    matchesByEngine[engName] = engSummary.matchesByRuleId;
  }

  const skippedRuleFiles: Array<{ file: string; errors: readonly string[] }> = yamlFiles
    .filter((f) => skippedErrorsByFile.has(f))
    .map((f) => ({ file: f, errors: skippedErrorsByFile.get(f)! }));

  const baselineEngine = engines[0]!;
  const commonRuleIds = [...(validRuleIdsByEngine[baselineEngine] ?? [])].filter((rid) =>
    engines.every((eng) => validRuleIdsByEngine[eng]?.has(rid)),
  );
  commonRuleIds.sort();

  const mismatches: Array<{ ruleId: string; countsByEngine: Record<string, number> }> = [];
  for (const rid of commonRuleIds) {
    const baseSet = (matchesByEngine[baselineEngine]?.[rid] ?? []).slice().sort().join('\0');
    const differs = engines
      .slice(1)
      .some((eng) => (matchesByEngine[eng]?.[rid] ?? []).slice().sort().join('\0') !== baseSet);
    if (differs) {
      const countsByEngine: Record<string, number> = {};
      for (const eng of engines) {
        countsByEngine[eng] = (matchesByEngine[eng]?.[rid] ?? []).length;
      }
      mismatches.push({ ruleId: rid, countsByEngine });
    }
  }

  const exactMatchRules = commonRuleIds.length - mismatches.length;
  const parityPct =
    commonRuleIds.length > 0 ? Number(((100 * exactMatchRules) / commonRuleIds.length).toFixed(2)) : 0;
  const report = {
    ok: commonRuleIds.length > 0 && mismatches.length === 0,
    engines,
    rulesChecked: commonRuleIds.length,
    exactMatchRules,
    parityPct,
    skippedRules: skippedRuleFiles.length,
    skippedRuleFiles,
    mismatches,
  };
  const skippedPlainSuffix = skippedRuleFiles.length > 0 ? ` skippedRules=${skippedRuleFiles.length}` : '';
  const stdout = asJson
    ? `${JSON.stringify(report, null, 2)}\n`
    : `parity-check(${engines.join(',')}): exact=${exactMatchRules}/${commonRuleIds.length} (${parityPct}%)${skippedPlainSuffix}\n`;
  let stderr = '';
  if (!report.ok) {
    if (commonRuleIds.length === 0) {
      stderr = `ERR_CLI_NO_RULES: Zero of ${yamlFiles.length} rule(s) compiled cleanly across all requested engines (${engines.join(',')})\n`;
    } else {
      const mismatchSummary = mismatches
        .map(
          (m) =>
            `${m.ruleId} (${Object.entries(m.countsByEngine)
              .map(([eng, cnt]) => `${eng}=${cnt}`)
              .join(', ')})`,
        )
        .join('; ');
      stderr = `parity-check(${engines.join(',')}): ${mismatches.length} of ${commonRuleIds.length} rule(s) mismatched (${parityPct}% parity): ${mismatchSummary}\n`;
    }
  }
  return { exitCode: report.ok ? 0 : 1, stdout, stderr };
}
