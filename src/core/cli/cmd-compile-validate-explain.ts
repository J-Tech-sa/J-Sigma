// SPDX-License-Identifier: Apache-2.0
/**
 * CLI `compile`, `validate` & `explain` Subcommand Handlers.
 */

import { getBuiltinDialectPlugin, listBuiltinDialectPlugins } from '../plugins/index.js';
import {
  collectYamlFiles,
  compileRuleForTargetOrPlugin,
  isCoreDialect,
  readStdinOrThrowIo,
  readTextFileOrThrowIo,
  resolveSchemaOption,
} from './io.js';
import type { CliResult } from './types-and-args.js';

function validateRuleOrStdinInput(
  cmd: 'compile' | 'explain',
  ruleFile: string | undefined,
  useStdin: boolean,
): CliResult | undefined {
  if (ruleFile && useStdin) {
    return {
      exitCode: 2,
      stdout: '',
      stderr: `ERR_CLI_ARGS: ${cmd} cannot combine --rule and --stdin; specify exactly one input source\n`,
    };
  }
  if (!ruleFile && !useStdin) {
    return {
      exitCode: 2,
      stdout: '',
      stderr: `ERR_CLI_ARGS: ${cmd} requires --rule <file> or --stdin\n`,
    };
  }
  return undefined;
}

/**
 * Executes the `compile` subcommand for any core or built-in plugin dialect.
 */
export function runCompileCommand(
  rest: readonly string[],
  asJson: boolean,
  strictRegex: boolean,
  readFlag: (flag: string) => string | undefined,
  stdinText?: string,
): CliResult {
  const dialect = (readFlag('--dialect') ?? 'sqlite').trim().toLowerCase();
  const ruleFile = readFlag('--rule');
  const useStdin = rest.includes('--stdin');
  const tableName = readFlag('--table');
  const indexName = readFlag('--index');
  const { schemaRegistry } = resolveSchemaOption(readFlag('--schema'));

  const inputErr = validateRuleOrStdinInput('compile', ruleFile, useStdin);
  if (inputErr) return inputErr;
  const coreDialect = isCoreDialect(dialect);
  if (!coreDialect && !getBuiltinDialectPlugin(dialect)) {
    return { exitCode: 2, stdout: '', stderr: `ERR_CLI_UNKNOWN_DIALECT: Unknown dialect '${dialect}'\n` };
  }
  const sigmaYaml = useStdin
    ? (stdinText ?? readStdinOrThrowIo())
    : readTextFileOrThrowIo(ruleFile!, 'rule file');

  const compiled = compileRuleForTargetOrPlugin(sigmaYaml, {
    dialect,
    schemaRegistry,
    strictRegex,
    tableName,
    indexName,
  });

  if (compiled.kind === 'core') {
    const res = compiled.result;
    const jsonPayload = {
      ...res,
      query: dialect === 'opensearch_dsl' ? (res.compiledQueryJson ?? null) : res.sql,
    };
    if (!res.valid) {
      return {
        exitCode: 1,
        stdout: asJson ? `${JSON.stringify(jsonPayload, null, 2)}\n` : '',
        stderr: `${res.errors.join('; ')}\n`,
      };
    }
    const stdout = asJson
      ? `${JSON.stringify(jsonPayload, null, 2)}\n`
      : dialect === 'opensearch_dsl'
        ? `${JSON.stringify(res.compiledQueryJson, null, 2)}\n`
        : `${res.sql}\n`;
    return { exitCode: 0, stdout, stderr: '' };
  }

  const finalRes = compiled.result;
  const jsonPayload = {
    ...finalRes,
    dialect: finalRes.dialectId,
  };
  if (!finalRes.valid) {
    return {
      exitCode: 1,
      stdout: asJson ? `${JSON.stringify(jsonPayload, null, 2)}\n` : '',
      stderr: `${finalRes.errors.join('; ')}\n`,
    };
  }
  const stdout = asJson ? `${JSON.stringify(jsonPayload, null, 2)}\n` : `${finalRes.query}\n`;
  return { exitCode: 0, stdout, stderr: '' };
}

/**
 * Executes the `validate` subcommand against a rule file or directory for one dialect or `--dialect all`.
 */
export function runValidateCommand(
  rest: readonly string[],
  asJson: boolean,
  strictRegex: boolean,
  readFlag: (flag: string) => string | undefined,
): CliResult {
  const rulesArg = readFlag('--rules');
  const ruleFallback = readFlag('--rule');
  const rulesPath = rulesArg ?? ruleFallback;
  const dialect = (readFlag('--dialect') ?? 'sqlite').trim().toLowerCase();
  const { schema, schemaRegistry } = resolveSchemaOption(readFlag('--schema'));
  const allowPartial = rest.includes('--allow-partial');
  if (!rulesPath) {
    return { exitCode: 2, stdout: '', stderr: 'ERR_CLI_ARGS: validate requires --rules <file-or-dir>\n' };
  }
  const isAllDialects = dialect === 'all';
  const coreDialect = isCoreDialect(dialect);
  if (!isAllDialects && !coreDialect && !getBuiltinDialectPlugin(dialect)) {
    return { exitCode: 2, stdout: '', stderr: `ERR_CLI_UNKNOWN_DIALECT: Unknown dialect '${dialect}'\n` };
  }

  const allDialects = [
    'sqlite',
    'duckdb',
    'opensearch_dsl',
    ...listBuiltinDialectPlugins().map((p) => p.id),
  ] as const;

  const yamlFiles = collectYamlFiles(rulesPath);
  if (yamlFiles.length === 0) {
    const errMsg = `ERR_CLI_NO_RULES: No Sigma YAML rule files found at '${rulesPath}'`;
    const emptySummary = {
      ok: false,
      dialect,
      ...(isAllDialects ? { dialects: allDialects } : {}),
      schema,
      total: 0,
      valid: 0,
      invalid: 0,
      errors: [{ file: rulesPath, errors: [errMsg] }],
    };
    return {
      exitCode: 1,
      stdout: asJson ? `${JSON.stringify(emptySummary, null, 2)}\n` : '',
      stderr: `${errMsg}\n`,
    };
  }

  if (isAllDialects) {
    const errors: Array<{ file: string; errors: readonly string[] }> = [];
    const byDialect: Record<
      string,
      { valid: number; invalid: number; errors: Array<{ file: string; errors: readonly string[] }> }
    > = {};
    for (const d of allDialects) {
      byDialect[d] = { valid: 0, invalid: 0, errors: [] };
    }

    let validCount = 0;
    for (const f of yamlFiles) {
      const ruleYaml = readTextFileOrThrowIo(f, 'rule file');
      const fileErrors: string[] = [];
      for (const d of allDialects) {
        const compiled = compileRuleForTargetOrPlugin(ruleYaml, {
          dialect: d,
          schemaRegistry,
          strictRegex,
        });
        if (compiled.result.valid) {
          byDialect[d]!.valid += 1;
        } else {
          byDialect[d]!.invalid += 1;
          byDialect[d]!.errors.push({ file: f, errors: compiled.result.errors });
          for (const errMsg of compiled.result.errors) {
            fileErrors.push(`${d}: ${errMsg}`);
          }
        }
      }
      if (fileErrors.length === 0) {
        validCount += 1;
      } else {
        errors.push({ file: f, errors: fileErrors });
      }
    }

    const summary = {
      ok: errors.length === 0 || (allowPartial && validCount > 0),
      dialect: 'all',
      dialects: allDialects,
      schema,
      total: yamlFiles.length,
      valid: validCount,
      invalid: errors.length,
      errors,
      byDialect,
    };
    const exitCode = summary.ok ? 0 : 1;
    const perDialectText = allDialects
      .map((d) => `${d}=${byDialect[d]!.valid}/${yamlFiles.length}`)
      .join(', ');
    const stdout = asJson
      ? `${JSON.stringify(summary, null, 2)}\n`
      : `validate(all): valid=${validCount}/${yamlFiles.length} invalid=${errors.length} (${perDialectText})\n`;
    return {
      exitCode,
      stdout,
      stderr: errors.length > 0 && !asJson ? `${errors.map((e) => `${e.file}: ${e.errors.join('; ')}`).join('\n')}\n` : '',
    };
  }

  const errors: Array<{ file: string; errors: readonly string[] }> = [];
  let validCount = 0;
  for (const f of yamlFiles) {
    const ruleYaml = readTextFileOrThrowIo(f, 'rule file');
    const compiled = compileRuleForTargetOrPlugin(ruleYaml, {
      dialect,
      schemaRegistry,
      strictRegex,
    });
    if (compiled.result.valid) {
      validCount += 1;
    } else {
      errors.push({ file: f, errors: compiled.result.errors });
    }
  }
  const summary = {
    ok: errors.length === 0 || (allowPartial && validCount > 0),
    dialect,
    schema,
    total: yamlFiles.length,
    valid: validCount,
    invalid: errors.length,
    errors,
  };
  const exitCode = summary.ok ? 0 : 1;
  const stdout = asJson
    ? `${JSON.stringify(summary, null, 2)}\n`
    : `validate(${dialect}): valid=${validCount}/${yamlFiles.length} invalid=${errors.length}\n`;
  return {
    exitCode,
    stdout,
    stderr: errors.length > 0 && !asJson ? `${errors.map((e) => `${e.file}: ${e.errors.join('; ')}`).join('\n')}\n` : '',
  };
}

/**
 * Executes the `explain` subcommand returning referenced fields, bind params, query output, and compatibility warnings.
 */
export function runExplainCommand(
  rest: readonly string[],
  asJson: boolean,
  strictRegex: boolean,
  readFlag: (flag: string) => string | undefined,
  stdinText?: string,
): CliResult {
  const dialect = (readFlag('--dialect') ?? 'sqlite').trim().toLowerCase();
  const ruleFile = readFlag('--rule');
  const useStdin = rest.includes('--stdin');
  const tableName = readFlag('--table');
  const indexName = readFlag('--index');
  const { schema, schemaRegistry } = resolveSchemaOption(readFlag('--schema'));

  const inputErr = validateRuleOrStdinInput('explain', ruleFile, useStdin);
  if (inputErr) return inputErr;
  const coreDialect = isCoreDialect(dialect);
  if (!coreDialect && !getBuiltinDialectPlugin(dialect)) {
    return { exitCode: 2, stdout: '', stderr: `ERR_CLI_UNKNOWN_DIALECT: Unknown dialect '${dialect}'\n` };
  }
  const sigmaYaml = useStdin
    ? (stdinText ?? readStdinOrThrowIo())
    : readTextFileOrThrowIo(ruleFile!, 'rule file');

  const compiled = compileRuleForTargetOrPlugin(sigmaYaml, {
    dialect,
    schemaRegistry,
    strictRegex,
    tableName,
    indexName,
    includeWarnings: true,
  });

  let explanation: Record<string, unknown>;
  let valid = false;
  let errList: readonly string[] = [];

  if (compiled.kind === 'core') {
    const res = compiled.result;
    valid = res.valid;
    errList = res.errors;
    explanation = {
      valid: res.valid,
      ruleId: res.ruleId,
      title: res.title,
      ...(res.valid && res.tags !== undefined ? { tags: res.tags } : {}),
      ...(res.valid && res.level !== undefined ? { level: res.level } : {}),
      ...(res.schemaProfileId !== undefined ? { schemaProfileId: res.schemaProfileId } : {}),
      ...(res.sourceSha256 !== undefined ? { sourceSha256: res.sourceSha256 } : {}),
      dialect,
      schema,
      logsource: res.logsource,
      referencedColumns: res.referencedColumns,
      referencedFields: res.referencedFields ?? res.referencedColumns,
      paramCount: res.params.length,
      params: res.params,
      query: dialect === 'opensearch_dsl' ? res.compiledQueryJson : res.sql,
      warnings: compiled.warnings,
      errors: res.errors,
    };
  } else {
    const res = compiled.result;
    valid = res.valid;
    errList = res.errors;
    explanation = {
      valid,
      ruleId: res.ruleId,
      title: res.title,
      ...(valid && res.tags !== undefined ? { tags: res.tags } : {}),
      ...(valid && res.level !== undefined ? { level: res.level } : {}),
      ...(res.schemaProfileId !== undefined ? { schemaProfileId: res.schemaProfileId } : {}),
      ...(res.sourceSha256 !== undefined ? { sourceSha256: res.sourceSha256 } : {}),
      dialect: res.dialectId,
      queryLanguage: res.queryLanguage,
      schema,
      logsource: res.logsource,
      referencedFields: res.referencedFields,
      paramCount: res.paramCount,
      params: res.params,
      query: res.query,
      warnings: compiled.warnings,
      errors: errList,
    };
  }

  if (!valid) {
    return {
      exitCode: 1,
      stdout: asJson ? `${JSON.stringify(explanation, null, 2)}\n` : '',
      stderr: `${errList.join('; ')}\n`,
    };
  }
  const stdout = asJson
    ? `${JSON.stringify(explanation, null, 2)}\n`
    : `rule=${explanation['ruleId']} dialect=${dialect} fields=[${(explanation['referencedFields'] as string[]).join(', ')}] params=${explanation['paramCount']}\nquery: ${typeof explanation['query'] === 'string' ? explanation['query'] : JSON.stringify(explanation['query'])}\n`;
  return { exitCode: 0, stdout, stderr: '' };
}
