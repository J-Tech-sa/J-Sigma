// SPDX-License-Identifier: Apache-2.0
/**
 * J-Sigma TypeScript SDK Quickstart Example:
 * 1. Imports `@j-tech-sa/sigma/compiler` (zero-node:* pure compiler subpath) and compiles
 *    a synthetic single-event Sigma rule across all 6 built-in dialects via `compileSigma()`.
 * 2. Generates opt-in OCSF indexes via `buildCreateIndexesSql()`, evaluates synthetic OCSF
 *    events in `SqliteSigmaEngine`, and prunes rows via `pruneRollingWindow()`.
 */

import assert from 'node:assert/strict';
import { SqliteSigmaEngine, type OcsfEventRecord } from '@j-tech-sa/sigma';
import { compileSigma, createDefaultSchemaRegistry } from '@j-tech-sa/sigma/compiler';

const SYNTHETIC_RULE_YAML = `
title: Synthetic Encoded Shell Execution
id: synthetic-example-0001
status: stable
description: Synthetic detection rule for encoded command-line activity excluding baseline health tasks.
logsource:
  product: windows
  category: process_creation
detection:
  sel_proc:
    Image|endswith: '\\powershell.exe'
    CommandLine|contains|all:
      - '-NoProfile'
      - '-EncodedCommand'
  filter_health:
    User: 'svc_baseline_health'
    CommandLine|contains: 'HealthCheckStub'
  condition: sel_proc and not filter_health
level: high
`;

function main(): void {
  const registry = createDefaultSchemaRegistry();
  const indexSqlStatements = registry.buildCreateIndexesSql('sqlite', 'ocsf_events');
  assert.ok(indexSqlStatements.length >= 3);
  assert.ok(indexSqlStatements.every((stmt) => stmt.startsWith('CREATE INDEX IF NOT EXISTS ')));

  const sqliteCompiled = compileSigma(SYNTHETIC_RULE_YAML, {
    targetDialect: 'sqlite',
    schemaRegistry: registry,
  });
  const duckdbCompiled = compileSigma(SYNTHETIC_RULE_YAML, {
    targetDialect: 'duckdb',
    schemaRegistry: registry,
  });
  const opensearchCompiled = compileSigma(SYNTHETIC_RULE_YAML, {
    targetDialect: 'opensearch_dsl',
    schemaRegistry: registry,
  });
  const splunkCompiled = compileSigma(SYNTHETIC_RULE_YAML, {
    targetDialect: 'splunk_spl',
    indexName: 'synthetic_ocsf',
    schemaRegistry: registry,
  });
  const kqlCompiled = compileSigma(SYNTHETIC_RULE_YAML, {
    targetDialect: 'sentinel_kql',
    tableName: 'SecurityEvent',
    schemaRegistry: registry,
  });
  const aqlCompiled = compileSigma(SYNTHETIC_RULE_YAML, {
    targetDialect: 'qradar_aql',
    tableName: 'events',
    schemaRegistry: registry,
  });

  for (const res of [
    sqliteCompiled,
    duckdbCompiled,
    opensearchCompiled,
    splunkCompiled,
    kqlCompiled,
    aqlCompiled,
  ]) {
    assert.equal(res.valid, true, res.errors.join('; '));
  }
  assert.ok(sqliteCompiled.coreResult);
  assert.equal(typeof opensearchCompiled.query, 'object');

  const syntheticEvents: OcsfEventRecord[] = [
    {
      event_uid: 'synth-ev-hit-01',
      time: '2026-12-15T08:00:00Z',
      class_uid: 1007,
      category_uid: 1,
      severity_id: 4,
      event_code: '1',
      logsource_product: 'windows',
      logsource_category: 'process_creation',
      process_name: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
      process_cmd_line: 'powershell.exe -NoProfile -EncodedCommand cwB5AG4AdABoAA==',
      actor_user_name: 'synth_analyst_01',
      host_name: 'SYNTH-WS-01',
    },
    {
      event_uid: 'synth-ev-benign-01',
      time: '2026-12-15T08:00:05Z',
      class_uid: 1007,
      category_uid: 1,
      severity_id: 1,
      event_code: '1',
      logsource_product: 'windows',
      logsource_category: 'process_creation',
      process_name: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
      process_cmd_line: 'powershell.exe -NoProfile -EncodedCommand HealthCheckStub',
      actor_user_name: 'svc_baseline_health',
      host_name: 'SYNTH-WS-01',
    },
    {
      event_uid: 'synth-ev-benign-02',
      time: '2026-12-15T08:00:10Z',
      class_uid: 1007,
      category_uid: 1,
      severity_id: 1,
      event_code: '1',
      logsource_product: 'windows',
      logsource_category: 'process_creation',
      process_name: 'C:\\Windows\\System32\\svchost.exe',
      process_cmd_line: 'svchost.exe -k netsvcs',
      actor_user_name: 'SYSTEM',
      host_name: 'SYNTH-WS-02',
    },
  ];

  const engine = new SqliteSigmaEngine({
    allowInMemory: true,
    dbPath: ':memory:',
    schemaRegistry: registry,
  });
  try {
    engine.loadEvents(syntheticEvents);
    const evalResult = engine.evaluateRule(sqliteCompiled.coreResult!);
    assert.deepEqual(evalResult.matchedEventUids, ['synth-ev-hit-01']);

    const pruneResult = engine.pruneRollingWindow({ maxRows: 2 });
    assert.equal(pruneResult.beforeCount, 3);
    assert.equal(pruneResult.prunedRows, 1);
    assert.equal(pruneResult.afterCount, 2);

    console.log(
      JSON.stringify(
        {
          ok: true,
          matchedEventUids: evalResult.matchedEventUids,
          indexStatementsCreated: indexSqlStatements.length,
          rollingWindowPrune: pruneResult,
          dialectsCompiled: [
            sqliteCompiled.dialect,
            duckdbCompiled.dialect,
            opensearchCompiled.dialect,
            splunkCompiled.dialect,
            kqlCompiled.dialect,
            aqlCompiled.dialect,
          ],
          sampleQueries: {
            sqlite: String(sqliteCompiled.query),
            duckdb: String(duckdbCompiled.query),
            splunk_spl: String(splunkCompiled.query),
            sentinel_kql: String(kqlCompiled.query),
            qradar_aql: String(aqlCompiled.query),
          },
        },
        null,
        2,
      ),
    );
  } finally {
    engine.close();
  }
}

main();
