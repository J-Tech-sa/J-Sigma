// SPDX-License-Identifier: Apache-2.0
/**
 * CLI `demo` & `dialects` Subcommand Handlers.
 */

import { compileSigmaRule } from '../compiler.js';
import { compileSigmaRuleWithPlugin } from '../dialect-plugin.js';
import { DuckDbSigmaEngine } from '../duckdb-engine.js';
import { InMemoryOpenSearchDslEngine } from '../opensearch-dsl.js';
import { getBuiltinDialectPlugin, listBuiltinDialectPlugins } from '../plugins/index.js';
import { type OcsfEventRecord, SqliteSigmaEngine } from '../sqlite-engine.js';
import type { CliResult } from './types-and-args.js';

/**
 * Built-in synthetic Sigma YAML rule used by `j-sigma demo`.
 */
export const DEMO_SYNTHETIC_RULE_YAML = [
  'title: Synthetic Encoded PowerShell Execution',
  'id: j-sigma-demo-001',
  'status: stable',
  'logsource:',
  '  product: windows',
  '  category: process_creation',
  'detection:',
  '  sel:',
  '    Image|endswith: "\\\\powershell.exe"',
  '    CommandLine|contains: "-EncodedCommand"',
  '  condition: sel',
  'level: high',
].join('\n');

/**
 * Built-in 100% synthetic OCSF telemetry fixtures evaluated by `j-sigma demo`.
 */
export const DEMO_SYNTHETIC_EVENTS: readonly OcsfEventRecord[] = [
  {
    event_uid: 'demo-ev-001',
    time: '2026-12-15T00:00:00Z',
    class_uid: 1007,
    category_uid: 1,
    severity_id: 4,
    event_code: '1',
    logsource_product: 'windows',
    logsource_category: 'process_creation',
    process_name: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
    process_cmd_line: 'powershell.exe -NoProfile -EncodedCommand ZQBjAGgAbwAgAGgAaQ==',
    actor_user_name: 'demo_user',
    host_name: 'DEMO-HOST-01',
    raw_message: 'Synthetic encoded PowerShell execution',
  },
  {
    event_uid: 'demo-ev-002',
    time: '2026-12-15T00:00:01Z',
    class_uid: 1007,
    category_uid: 1,
    severity_id: 1,
    event_code: '1',
    logsource_product: 'windows',
    logsource_category: 'process_creation',
    process_name: 'C:\\Windows\\System32\\svchost.exe',
    process_cmd_line: 'svchost.exe -k netsvcs',
    actor_user_name: 'SYSTEM',
    host_name: 'DEMO-HOST-01',
    raw_message: 'Synthetic baseline service host',
  },
  {
    event_uid: 'demo-ev-003',
    time: '2026-12-15T00:00:02Z',
    class_uid: 1007,
    category_uid: 1,
    severity_id: 2,
    event_code: '1',
    logsource_product: 'windows',
    logsource_category: 'process_creation',
    process_name: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
    process_cmd_line: 'powershell.exe -Command Get-Date',
    actor_user_name: 'demo_user',
    host_name: 'DEMO-HOST-01',
    raw_message: 'Synthetic benign PowerShell invocation',
  },
];

/**
 * Executes the offline `demo` subcommand across all 6 dialects and local evaluation engines.
 */
export async function runDemoCommand(asJson: boolean): Promise<CliResult> {
  const compiledSqlite = compileSigmaRule(DEMO_SYNTHETIC_RULE_YAML, { targetDialect: 'sqlite' });
  const compiledDuck = compileSigmaRule(DEMO_SYNTHETIC_RULE_YAML, { targetDialect: 'duckdb' });
  const compiledDsl = compileSigmaRule(DEMO_SYNTHETIC_RULE_YAML, { targetDialect: 'opensearch_dsl' });
  const compiledSpl = compileSigmaRuleWithPlugin(
    DEMO_SYNTHETIC_RULE_YAML,
    getBuiltinDialectPlugin('splunk_spl')!,
  );
  const compiledKql = compileSigmaRuleWithPlugin(
    DEMO_SYNTHETIC_RULE_YAML,
    getBuiltinDialectPlugin('sentinel_kql')!,
  );
  const compiledAql = compileSigmaRuleWithPlugin(
    DEMO_SYNTHETIC_RULE_YAML,
    getBuiltinDialectPlugin('qradar_aql')!,
  );

  let sqliteMatchedUids: string[] = [];
  const sqliteEng = new SqliteSigmaEngine();
  try {
    sqliteEng.loadEvents(DEMO_SYNTHETIC_EVENTS);
    sqliteMatchedUids = [...sqliteEng.evaluateRule(compiledSqlite).matchedEventUids];
  } finally {
    sqliteEng.close();
  }

  const dslEng = new InMemoryOpenSearchDslEngine();
  dslEng.loadEvents(DEMO_SYNTHETIC_EVENTS);
  const dslMatchedUids = [...dslEng.evaluateRule(compiledDsl).matchedEventUids];

  let duckdbEval:
    | { readonly status: 'evaluated'; readonly matchedCount: number; readonly matchedEventUids: readonly string[] }
    | { readonly status: 'skipped'; readonly note: string; readonly matchedEventUids: null };

  try {
    const duckEng = await DuckDbSigmaEngine.create({ threads: 1 });
    try {
      await duckEng.loadEvents(DEMO_SYNTHETIC_EVENTS);
      const dkRes = await duckEng.evaluateRule(compiledDuck);
      duckdbEval = {
        status: 'evaluated',
        matchedCount: dkRes.matchedCount,
        matchedEventUids: [...dkRes.matchedEventUids],
      };
    } finally {
      duckEng.close();
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (msg.includes('ERR_SIGMA_DUCKDB_UNAVAILABLE')) {
      duckdbEval = {
        status: 'skipped',
        note: 'Optional @duckdb/node-api not installed; DuckDB SQL compiled and SQLite/OpenSearch DSL fallback verified',
        matchedEventUids: null,
      };
    } else {
      throw err;
    }
  }

  const report = {
    ok:
      compiledSqlite.valid &&
      compiledDuck.valid &&
      compiledDsl.valid &&
      compiledSpl.valid &&
      compiledKql.valid &&
      compiledAql.valid,
    offline: true,
    wanEgressBytes: 0,
    ruleId: compiledSqlite.ruleId,
    title: compiledSqlite.title,
    eventCount: DEMO_SYNTHETIC_EVENTS.length,
    matchedEventUids: sqliteMatchedUids,
    dialects: {
      sqlite: {
        valid: compiledSqlite.valid,
        query: compiledSqlite.sql,
        params: compiledSqlite.params,
      },
      duckdb: {
        valid: compiledDuck.valid,
        query: compiledDuck.sql,
        params: compiledDuck.params,
        evaluationStatus: duckdbEval.status,
        ...(duckdbEval.status === 'skipped' ? { note: duckdbEval.note } : {}),
      },
      opensearch_dsl: {
        valid: compiledDsl.valid,
        query: compiledDsl.compiledQueryJson,
      },
      splunk_spl: {
        valid: compiledSpl.valid,
        query: compiledSpl.query,
        params: compiledSpl.params,
      },
      sentinel_kql: {
        valid: compiledKql.valid,
        query: compiledKql.query,
        params: compiledKql.params,
      },
      qradar_aql: {
        valid: compiledAql.valid,
        query: compiledAql.query,
        params: compiledAql.params,
      },
    },
    evaluations: {
      sqlite: {
        status: 'evaluated',
        matchedCount: sqliteMatchedUids.length,
        matchedEventUids: sqliteMatchedUids,
      },
      duckdb: duckdbEval,
      opensearch_dsl: {
        status: 'evaluated',
        matchedCount: dslMatchedUids.length,
        matchedEventUids: dslMatchedUids,
      },
    },
  };

  if (asJson) {
    return { exitCode: 0, stdout: `${JSON.stringify(report, null, 2)}\n`, stderr: '' };
  }

  const lines = [
    `j-sigma offline demo (ok=${report.ok}, offline=true, wanEgressBytes=0)`,
    `rule=${report.ruleId} events=${report.eventCount} matchedEventUids=[${report.matchedEventUids.join(', ')}]`,
    `sqlite:         ${compiledSqlite.sql}`,
    `duckdb:         ${compiledDuck.sql} (${duckdbEval.status}${duckdbEval.status === 'skipped' ? `: ${duckdbEval.note}` : ''})`,
    `opensearch_dsl: ${JSON.stringify(compiledDsl.compiledQueryJson)}`,
    `splunk_spl:     ${compiledSpl.query}`,
    `sentinel_kql:   ${compiledKql.query.replace(/\n/g, ' ')}`,
    `qradar_aql:     ${compiledAql.query}`,
  ];
  return { exitCode: 0, stdout: `${lines.join('\n')}\n`, stderr: '' };
}

/**
 * Executes the `dialects` subcommand listing built-in core dialects and SIEM plugins.
 */
export function runDialectsCommand(asJson: boolean): CliResult {
  const plugins = listBuiltinDialectPlugins().map((p) => ({
    id: p.id,
    displayName: p.displayName,
    queryLanguage: p.queryLanguage,
  }));
  const payload = {
    coreDialects: ['sqlite', 'duckdb', 'opensearch_dsl'],
    pluginDialects: plugins,
  };
  const stdout = asJson
    ? `${JSON.stringify(payload, null, 2)}\n`
    : `Core: sqlite, duckdb, opensearch_dsl\nPlugins: ${plugins.map((p) => `${p.id} (${p.queryLanguage})`).join(', ')}\n`;
  return { exitCode: 0, stdout, stderr: '' };
}
