// SPDX-License-Identifier: Apache-2.0
/**
 * Extended OCSF Schema Registry, Legacy 29-Col Compatibility, SourceImage/TargetImage
 * Separation, and Full 6-Dialect + 3-Engine Parity Tests Across Non-Windows Ecosystems.
 */

import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import {
  assertSafeUnmappedKey,
  type CompiledSigmaRule,
  compileSigmaRule,
  compileSigmaRuleWithPlugin,
  createDefaultSchemaRegistry,
  DEFAULT_OCSF_EXTENDED_PROFILE,
  defineSchemaProfile,
  DuckDbSigmaEngine,
  enrichOcsfEventExtendedFields,
  EXTENDED_UNMAPPED_SIGMAHQ_FIELDS,
  InMemoryOpenSearchDslEngine,
  isSigmaError,
  kqlDialectPlugin,
  LEGACY_29COL_OCSF_PROFILE,
  NUMERIC_OCSF_COLUMNS,
  type OcsfEventRecord,
  qradarAqlDialectPlugin,
  SIGMA_ERROR_CODES,
  type SigmaResolvedFieldTarget,
  SigmaSchemaRegistry,
  splunkSplDialectPlugin,
  SqliteSigmaEngine,
} from '../src/index.js';
import { getDatabaseSyncConstructor } from '../src/core/sqlite-builtin.js';

function makeSyntheticEvent(
  overrides: Partial<OcsfEventRecord> & Record<string, unknown> = {},
): OcsfEventRecord {
  return {
    event_uid: 'ev-schema-default',
    time: '2026-12-15T10:00:00Z',
    class_uid: 1007,
    category_uid: 1,
    severity_id: 2,
    source_dataset: 'synthetic_unit',
    campaign_id: 'camp-nonwin',
    split: 'test',
    mitre_technique: 'T1059',
    event_code: '1',
    logsource_category: 'process_creation',
    logsource_product: 'windows',
    process_name: 'C:\\Windows\\System32\\cmd.exe',
    process_cmd_line: 'cmd.exe /c whoami',
    parent_process_name: 'C:\\Windows\\explorer.exe',
    parent_cmd_line: 'C:\\Windows\\explorer.exe',
    original_file_name: 'Cmd.Exe',
    actor_user_name: 'synthetic_analyst',
    host_name: 'LAB-HOST-01',
    src_ip: '192.0.2.10',
    dst_ip: '198.51.100.20',
    dst_port: 443,
    dns_query: null,
    file_path: null,
    reg_key: null,
    reg_details: null,
    script_block: null,
    hashes: null,
    raw_message: 'Synthetic baseline message',
    ...overrides,
  };
}

function assertCompilesAcrossAllSixDialects(ruleYaml: string): {
  sqlite: CompiledSigmaRule;
  duckdb: CompiledSigmaRule;
  opensearch: CompiledSigmaRule;
  splunkQuery: string;
  kqlQuery: string;
  aqlQuery: string;
} {
  const sqlite = compileSigmaRule(ruleYaml, { targetDialect: 'sqlite' });
  const duckdb = compileSigmaRule(ruleYaml, { targetDialect: 'duckdb' });
  const opensearch = compileSigmaRule(ruleYaml, { targetDialect: 'opensearch_dsl' });
  const spl = compileSigmaRuleWithPlugin(ruleYaml, splunkSplDialectPlugin, { indexName: 'ocsf_sec' });
  const kql = compileSigmaRuleWithPlugin(ruleYaml, kqlDialectPlugin, { tableName: 'OcsfEvents' });
  const aql = compileSigmaRuleWithPlugin(ruleYaml, qradarAqlDialectPlugin, { tableName: 'events' });

  assert.equal(sqlite.valid, true, `sqlite compile failed: ${sqlite.errors.join('; ')}`);
  assert.equal(duckdb.valid, true, `duckdb compile failed: ${duckdb.errors.join('; ')}`);
  assert.equal(opensearch.valid, true, `opensearch_dsl compile failed: ${opensearch.errors.join('; ')}`);
  assert.equal(spl.valid, true, `splunk_spl compile failed: ${spl.errors.join('; ')}`);
  assert.equal(kql.valid, true, `sentinel_kql compile failed: ${kql.errors.join('; ')}`);
  assert.equal(aql.valid, true, `qradar_aql compile failed: ${aql.errors.join('; ')}`);

  return {
    sqlite,
    duckdb,
    opensearch,
    splunkQuery: spl.query,
    kqlQuery: kql.query,
    aqlQuery: aql.query,
  };
}

async function assertThreeEngineParity(
  ruleYaml: string,
  events: readonly OcsfEventRecord[],
  expectedMatchedUids: readonly string[],
): Promise<{
  sqlite: CompiledSigmaRule;
  duckdb: CompiledSigmaRule;
  opensearch: CompiledSigmaRule;
  splunkQuery: string;
  kqlQuery: string;
  aqlQuery: string;
}> {
  const compiled = assertCompilesAcrossAllSixDialects(ruleYaml);
  const sq = new SqliteSigmaEngine();
  const dk = await DuckDbSigmaEngine.create({ threads: 1 });
  const dsl = new InMemoryOpenSearchDslEngine();
  try {
    sq.loadEvents(events);
    await dk.loadEvents(events);
    dsl.loadEvents(events);

    const sqHits = [...sq.evaluateRule(compiled.sqlite).matchedEventUids].sort();
    const dkHits = [...(await dk.evaluateRule(compiled.duckdb)).matchedEventUids].sort();
    const dslHits = [...dsl.evaluateRule(compiled.opensearch).matchedEventUids].sort();
    const expectedSorted = [...expectedMatchedUids].sort();

    assert.deepEqual(sqHits, expectedSorted, `SQLite mismatch for ${compiled.sqlite.ruleId}`);
    assert.deepEqual(dkHits, expectedSorted, `DuckDB mismatch for ${compiled.duckdb.ruleId}`);
    assert.deepEqual(dslHits, expectedSorted, `OpenSearch DSL mismatch for ${compiled.opensearch.ruleId}`);
  } finally {
    sq.close();
    dk.close();
  }
  return compiled;
}

test('schema profile counts lock 79 extended columns, 29 legacy columns, 254 unique unmapped fields, and numeric http_status', () => {
  assert.equal(DEFAULT_OCSF_EXTENDED_PROFILE.columns.length, 79);
  assert.equal(LEGACY_29COL_OCSF_PROFILE.columns.length, 29);
  assert.equal(new Set(EXTENDED_UNMAPPED_SIGMAHQ_FIELDS).size, 254);
  assert.equal(NUMERIC_OCSF_COLUMNS.has('http_status'), true);
  assert.equal(DEFAULT_OCSF_EXTENDED_PROFILE.numericColumns.has('http_status'), true);
  assert.equal(DEFAULT_OCSF_EXTENDED_PROFILE.columns.includes('http_method'), true);
  assert.equal(DEFAULT_OCSF_EXTENDED_PROFILE.columns.includes('http_uri'), true);
  assert.equal(DEFAULT_OCSF_EXTENDED_PROFILE.columns.includes('http_user_agent'), true);
  assert.equal(DEFAULT_OCSF_EXTENDED_PROFILE.columns.includes('http_host'), true);
  assert.equal(DEFAULT_OCSF_EXTENDED_PROFILE.columns.includes('http_status'), true);
  assert.equal(LEGACY_29COL_OCSF_PROFILE.columns.includes('http_status'), false);
});

test('ocsf-legacy-29 preserves collided mappings and rejects CallTrace and promoted HTTP fields fail-closed', () => {
  const legacyReg = new SigmaSchemaRegistry(LEGACY_29COL_OCSF_PROFILE);

  assert.equal(legacyReg.getColumns().length, 29);
  assert.equal(legacyReg.resolveField('IntegrityLevel').column, 'raw_message');
  assert.equal(legacyReg.resolveField('SourceImage').column, 'process_name');
  assert.equal(legacyReg.resolveField('TargetImage').column, 'process_name');
  assert.throws(() => legacyReg.resolveField('CallTrace'), /ERR_SIGMA_UNMAPPED_FIELD/);

  for (const httpField of ['cs-method', 'c-uri', 'c-useragent', 'cs-host', 'sc-status']) {
    assert.throws(
      () => legacyReg.resolveField(httpField),
      /ERR_SIGMA_UNMAPPED_FIELD/,
      `ocsf-legacy-29 must not promote ${httpField}`,
    );
  }

  const legacyRejectsCallTrace = compileSigmaRule(
    `
title: Legacy Reject CallTrace
id: leg-reject-calltrace
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    CallTrace|contains: 'ntdll.dll'
  condition: sel
`,
    { targetDialect: 'sqlite', schemaRegistry: legacyReg },
  );
  assert.equal(legacyRejectsCallTrace.valid, false);
  assert.match(legacyRejectsCallTrace.errors[0] ?? '', /ERR_SIGMA_UNMAPPED_FIELD/);

  const legacyRejectsHttp = compileSigmaRule(
    `
title: Legacy Reject HTTP Status
id: leg-reject-http
logsource:
  category: webserver
detection:
  sel:
    sc-status|gte: 400
  condition: sel
`,
    { targetDialect: 'sqlite', schemaRegistry: legacyReg },
  );
  assert.equal(legacyRejectsHttp.valid, false);
  assert.match(legacyRejectsHttp.errors[0] ?? '', /ERR_SIGMA_UNMAPPED_FIELD/);
});

test('extended schema un-collides raw_message fields, validates unmapped keys, and enriches Key=Value/Key: Value safely', () => {
  const extendedReg = createDefaultSchemaRegistry();

  assert.equal(extendedReg.resolveField('IntegrityLevel').column, 'integrity_level');
  assert.equal(extendedReg.resolveField('GrantedAccess').column, 'granted_access');
  assert.equal(extendedReg.resolveField('LogonType').column, 'logon_type');
  assert.equal(extendedReg.resolveField('CallTrace').column, 'call_trace');
  const trustTarget = extendedReg.resolveField('HasFullTrust');
  assert.equal(trustTarget.column, 'unmapped_attrs');
  assert.equal(trustTarget.unmappedKey, 'HasFullTrust');

  assert.throws(() => assertSafeUnmappedKey("bad' OR 1=1"), /ERR_SIGMA_DISALLOWED_FIELD/);
  assert.throws(() => assertSafeUnmappedKey('1startsWithDigit'), /ERR_SIGMA_DISALLOWED_FIELD/);
  assert.equal(assertSafeUnmappedKey('Target.Nested_1'), 'Target.Nested_1');
  assert.equal(assertSafeUnmappedKey('cs-uri-query'), 'cs-uri-query');

  const enriched = enrichOcsfEventExtendedFields(
    makeSyntheticEvent({
      event_uid: 'enrich-1',
      raw_message:
        'Process Create:\nIntegrity Level: High\nGrantedAccess=0x1410\nLogonType=3\nCurrentDirectory: C:\\Users\\synthetic_analyst\\\nHasFullTrust=true',
      process_cmd_line: 'original cmdline untouched',
    }),
    DEFAULT_OCSF_EXTENDED_PROFILE,
  );
  assert.equal(enriched.process_cmd_line, 'original cmdline untouched');
  assert.equal(enriched.integrity_level, 'High');
  assert.equal(enriched.granted_access, '0x1410');
  assert.equal(enriched.logon_type, '3');
  assert.equal(enriched.current_directory, 'C:\\Users\\synthetic_analyst\\');
  assert.ok(typeof enriched.unmapped_attrs === 'string');
  assert.equal(JSON.parse(enriched.unmapped_attrs as string)['HasFullTrust'], 'true');
});

test('SigmaSchemaRegistry.extend() supports custom columns, mapped fields, and unmapped fields identically across 3 engines', async () => {
  const customReg = createDefaultSchemaRegistry().extend({
    id: 'custom-siem-test',
    extraColumns: [{ name: 'tenant_zone', type: 'string' }],
    fieldMappings: { 'custom.zone': 'tenant_zone' },
    unmappedFields: ['VendorScore'],
  });
  assert.equal(customReg.resolveField('custom.zone').column, 'tenant_zone');
  assert.equal(customReg.resolveField('VendorScore').unmappedKey, 'VendorScore');

  const unmappedRuleYaml = `
title: Un-collided + Unmapped Boolean & String Match
id: ext-unmapped-rule-01
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    IntegrityLevel: High
    CallTrace|contains: 'UNKNOWN'
    HasFullTrust: true
    VendorScore: '99'
    custom.zone: 'zone-lab'
  condition: sel
`;
  const events: OcsfEventRecord[] = [
    makeSyntheticEvent({
      event_uid: 'ext-match',
      integrity_level: 'High',
      call_trace: 'C:\\Windows\\SYSTEM32\\ntdll.dll+9d4a4|UNKNOWN(00007FF81234)',
      HasFullTrust: true,
      VendorScore: '99',
      'custom.zone': 'zone-lab',
    }),
    makeSyntheticEvent({
      event_uid: 'ext-miss-trust',
      integrity_level: 'High',
      call_trace: 'C:\\Windows\\SYSTEM32\\ntdll.dll+9d4a4|UNKNOWN(00007FF81234)',
      HasFullTrust: false,
      VendorScore: '99',
      'custom.zone': 'zone-lab',
    }),
    makeSyntheticEvent({
      event_uid: 'ext-miss-level',
      integrity_level: 'Medium',
      call_trace: 'UNKNOWN',
      HasFullTrust: true,
      VendorScore: '99',
      'custom.zone': 'zone-lab',
    }),
  ];

  const sqCompiled = compileSigmaRule(unmappedRuleYaml, {
    targetDialect: 'sqlite',
    schemaRegistry: customReg,
  });
  const duckCompiled = compileSigmaRule(unmappedRuleYaml, {
    targetDialect: 'duckdb',
    schemaRegistry: customReg,
  });
  const dslCompiled = compileSigmaRule(unmappedRuleYaml, {
    targetDialect: 'opensearch_dsl',
    schemaRegistry: customReg,
  });
  assert.equal(sqCompiled.valid, true, sqCompiled.errors.join('; '));
  assert.equal(duckCompiled.valid, true, duckCompiled.errors.join('; '));
  assert.equal(dslCompiled.valid, true, dslCompiled.errors.join('; '));

  const sqlite = new SqliteSigmaEngine({ schemaRegistry: customReg });
  const duck = await DuckDbSigmaEngine.create({ threads: 1, schemaRegistry: customReg });
  const dsl = new InMemoryOpenSearchDslEngine({ schemaRegistry: customReg });
  try {
    sqlite.loadEvents(events);
    await duck.loadEvents(events);
    dsl.loadEvents(events.map((e) => enrichOcsfEventExtendedFields(e, customReg.getProfile())));

    assert.deepEqual(sqlite.evaluateRule(sqCompiled).matchedEventUids, ['ext-match']);
    assert.deepEqual((await duck.evaluateRule(duckCompiled)).matchedEventUids, ['ext-match']);
    assert.deepEqual(dsl.evaluateRule(dslCompiled).matchedEventUids, ['ext-match']);
  } finally {
    sqlite.close();
    duck.close();
  }
});

test('separates SourceImage and TargetImage from process_name across Event 4688 and Event 10 on all 3 engines', async () => {
  const extendedReg = createDefaultSchemaRegistry();
  const legacyReg = new SigmaSchemaRegistry(LEGACY_29COL_OCSF_PROFILE);

  assert.equal(extendedReg.resolveField('SourceImage').column, 'source_image');
  assert.equal(extendedReg.resolveField('TargetImage').column, 'target_image');
  assert.equal(legacyReg.resolveField('SourceImage').column, 'process_name');
  assert.equal(legacyReg.resolveField('TargetImage').column, 'process_name');

  const sourceRuleYaml = `
title: Remote Thread Relevant SourceImage
id: crt-src-test
logsource:
  product: windows
  category: create_remote_thread
detection:
  sel:
    SourceImage|endswith: '\\vssvc.exe'
  condition: sel
`;
  const targetRuleYaml = `
title: Process Access LSASS TargetImage
id: pa-tgt-test
logsource:
  product: windows
  category: process_access
detection:
  sel:
    SourceImage|endswith: '\\procdump.exe'
    TargetImage|endswith: '\\lsass.exe'
  filter_benign:
    SourceImage: 'C:\\Windows\\System32\\svchost.exe'
  condition: sel and not filter_benign
`;
  const procEvents: OcsfEventRecord[] = [
    makeSyntheticEvent({
      event_uid: 'ev-4688-vssvc',
      event_code: '4688',
      process_name: 'C:\\Windows\\System32\\VSSVC.exe',
    }),
    makeSyntheticEvent({
      event_uid: 'ev-10-lsass-dump',
      event_code: '10',
      process_name: 'C:\\Tools\\procdump.exe',
      raw_message:
        'Process accessed:\nSourceImage: C:\\Tools\\procdump.exe\nTargetImage: C:\\Windows\\System32\\lsass.exe',
    }),
  ];

  const sq = new SqliteSigmaEngine();
  const dk = await DuckDbSigmaEngine.create({ threads: 1 });
  const dsl = new InMemoryOpenSearchDslEngine();
  try {
    sq.loadEvents(procEvents);
    await dk.loadEvents(procEvents);
    dsl.loadEvents(procEvents);

    for (const [yaml, expected] of [
      [sourceRuleYaml, []],
      [targetRuleYaml, ['ev-10-lsass-dump']],
    ] as const) {
      const s = compileSigmaRule(yaml, { targetDialect: 'sqlite' });
      const d = compileSigmaRule(yaml, { targetDialect: 'duckdb' });
      const o = compileSigmaRule(yaml, { targetDialect: 'opensearch_dsl' });
      assert.equal(s.valid, true, s.errors.join('; '));
      assert.equal(d.valid, true, d.errors.join('; '));
      assert.equal(o.valid, true, o.errors.join('; '));
      assert.deepEqual(sq.evaluateRule(s).matchedEventUids, [...expected]);
      assert.deepEqual((await dk.evaluateRule(d)).matchedEventUids, [...expected]);
      assert.deepEqual(dsl.evaluateRule(o).matchedEventUids, [...expected]);
    }
  } finally {
    sq.close();
    dk.close();
  }
});

test('W3C/Webserver/Proxy promoted HTTP columns (cs-method, c-uri, cs-uri, c-useragent, cs-host, sc-status >= 400) compile and match identically across 3 engines', async () => {
  const webserverRuleYaml = `
title: Webserver Suspicious Admin Probe
id: nonwin-web-promoted-01
logsource:
  category: webserver
detection:
  sel:
    cs-method: POST
    c-uri|startswith: '/admin/api/'
    c-useragent|contains: 'SyntheticScanner'
    cs-host: 'portal.example'
    sc-status|gte: 400
  condition: sel
`;
  const proxyCsUriRuleYaml = `
title: Proxy cs-uri Alias Match
id: nonwin-proxy-csuri-02
logsource:
  category: proxy
detection:
  sel:
    cs-uri|contains: '/oauth/token'
    sc-status: 403
  condition: sel
`;

  const webEvents: OcsfEventRecord[] = [
    makeSyntheticEvent({
      event_uid: 'web-hit-1',
      logsource_product: 'webserver',
      logsource_category: 'network_connection',
      class_uid: 4001,
      'cs-method': 'POST',
      'c-uri': '/admin/api/export',
      'c-useragent': 'SyntheticScanner/2.1',
      'cs-host': 'portal.example',
      'sc-status': 403,
    }),
    makeSyntheticEvent({
      event_uid: 'web-hit-proxy-2',
      logsource_product: 'proxy',
      logsource_category: 'network_connection',
      class_uid: 4001,
      'cs-method': 'GET',
      'cs-uri': '/oauth/token?grant=client',
      'c-useragent': 'SynthBrowser/1.0',
      'cs-host': 'auth.example',
      'sc-status': 403,
    }),
    makeSyntheticEvent({
      event_uid: 'web-miss-200',
      logsource_product: 'webserver',
      logsource_category: 'network_connection',
      class_uid: 4001,
      'cs-method': 'POST',
      'c-uri': '/admin/api/export',
      'c-useragent': 'SyntheticScanner/2.1',
      'cs-host': 'portal.example',
      'sc-status': 200,
    }),
  ];

  await assertThreeEngineParity(webserverRuleYaml, webEvents, ['web-hit-1']);
  await assertThreeEngineParity(proxyCsUriRuleYaml, webEvents, ['web-hit-proxy-2']);
});

test('W3C/Proxy hyphenated unmapped fields emit $."cs-uri-query" in SQL, \'unmapped.cs-uri-query\' in SPL, and match across 3 engines', async () => {
  const hyphenatedRuleYaml = `
title: Proxy Hyphenated Unmapped Fields
id: nonwin-web-unmapped-01
logsource:
  category: proxy
detection:
  sel:
    c-uri-extension: 'php'
    c-uri-query|contains: 'cmd=status'
    cs-cookie|contains: 'session_token='
    cs-referer|startswith: 'https://portal.example/'
    cs-uri-query|contains: 'mode=diag'
  condition: sel
`;

  const events: OcsfEventRecord[] = [
    makeSyntheticEvent({
      event_uid: 'proxy-hyph-hit',
      logsource_product: 'proxy',
      logsource_category: 'network_connection',
      class_uid: 4001,
      'c-uri-extension': 'php',
      'c-uri-query': 'cmd=status&v=1',
      'cs-cookie': 'session_token=synthetic123',
      'cs-referer': 'https://portal.example/dashboard',
      'cs-uri-query': 'mode=diag',
    }),
    makeSyntheticEvent({
      event_uid: 'proxy-hyph-miss',
      logsource_product: 'proxy',
      logsource_category: 'network_connection',
      class_uid: 4001,
      'c-uri-extension': 'php',
      'c-uri-query': 'cmd=status&v=1',
      'cs-cookie': 'session_token=synthetic123',
      'cs-referer': 'https://portal.example/dashboard',
      'cs-uri-query': 'mode=normal',
    }),
  ];

  const compiled = await assertThreeEngineParity(hyphenatedRuleYaml, events, ['proxy-hyph-hit']);
  assert.equal(compiled.sqlite.sql.includes('$."cs-uri-query"'), true, compiled.sqlite.sql);
  assert.equal(compiled.duckdb.sql.includes('$."cs-uri-query"'), true, compiled.duckdb.sql);
  assert.equal(compiled.sqlite.sql.includes('$."c-uri-extension"'), true);
  assert.equal(compiled.sqlite.sql.includes('$."cs-cookie"'), true);
  assert.equal(compiled.sqlite.sql.includes('$."cs-referer"'), true);
  assert.equal(
    compiled.splunkQuery.includes("'unmapped.cs-uri-query'"),
    true,
    compiled.splunkQuery,
  );
});

test('Zeek ecosystem (id.orig_h, id.orig_p -> src_port, id.resp_p, proto -> protocol) compiles across 6 dialects and matches across 3 engines', async () => {
  const reg = createDefaultSchemaRegistry();
  assert.equal(reg.resolveField('id.orig_h').column, 'src_ip');
  assert.equal(reg.resolveField('id.orig_p').column, 'src_port');
  assert.equal(reg.resolveField('id.orig_p').fieldType, 'integer');
  assert.equal(reg.resolveField('id.resp_p').column, 'dst_port');
  assert.equal(reg.resolveField('proto').column, 'protocol');

  const zeekYaml = `
title: Zeek High Ephemeral Source Port Tunnel
id: nonwin-zeek-01
logsource:
  product: zeek
  service: conn
detection:
  sel:
    id.orig_h|cidr: '10.0.0.0/8'
    id.orig_p|gt: 40000
    id.resp_p: 4444
    proto: tcp
  condition: sel
`;
  const events: OcsfEventRecord[] = [
    makeSyntheticEvent({
      event_uid: 'zeek-hit-1',
      logsource_product: 'zeek',
      logsource_category: undefined,
      src_ip: undefined,
      src_port: undefined,
      dst_port: undefined,
      protocol: undefined,
      'id.orig_h': '10.42.1.8',
      'id.orig_p': 54321,
      'id.resp_p': 4444,
      proto: 'tcp',
    }),
    makeSyntheticEvent({
      event_uid: 'zeek-miss-port',
      logsource_product: 'zeek',
      logsource_category: undefined,
      src_ip: undefined,
      src_port: undefined,
      dst_port: undefined,
      protocol: undefined,
      'id.orig_h': '10.42.1.8',
      'id.orig_p': 1024,
      'id.resp_p': 4444,
      proto: 'tcp',
    }),
    makeSyntheticEvent({
      event_uid: 'zeek-miss-proto',
      logsource_product: 'zeek',
      logsource_category: undefined,
      src_ip: undefined,
      src_port: undefined,
      dst_port: undefined,
      protocol: undefined,
      'id.orig_h': '10.42.1.8',
      'id.orig_p': 54321,
      'id.resp_p': 4444,
      proto: 'udp',
    }),
  ];

  await assertThreeEngineParity(zeekYaml, events, ['zeek-hit-1']);
});

test('Kubernetes Audit ecosystem compiles across 6 dialects and evaluates identically across 3 engines', async () => {
  const k8sYaml = `
title: Kubernetes Privileged Pod Exec Audit
id: nonwin-k8s-01
logsource:
  product: kubernetes
  service: audit
detection:
  sel:
    verb: create
    objectRef.resource: pods
    objectRef.subresource: exec
    objectRef.name|startswith: 'synth-pod-'
    objectRef.apiVersion: v1
    user.username: 'synth-operator@cluster.example'
    user.groups|contains: 'system:masters'
    sourceIPs|contains: '198.51.100.50'
    stage: ResponseComplete
    responseStatus.reason: Forbidden
  condition: sel
`;
  const events: OcsfEventRecord[] = [
    makeSyntheticEvent({
      event_uid: 'k8s-hit-1',
      logsource_product: 'kubernetes',
      logsource_category: undefined,
      verb: 'create',
      'objectRef.resource': 'pods',
      'objectRef.subresource': 'exec',
      'objectRef.name': 'synth-pod-01',
      'objectRef.apiVersion': 'v1',
      'user.username': 'synth-operator@cluster.example',
      'user.groups': ['system:masters', 'synth-admins'],
      sourceIPs: ['198.51.100.50'],
      stage: 'ResponseComplete',
      'responseStatus.reason': 'Forbidden',
    }),
    makeSyntheticEvent({
      event_uid: 'k8s-miss-stage',
      logsource_product: 'kubernetes',
      logsource_category: undefined,
      verb: 'create',
      'objectRef.resource': 'pods',
      'objectRef.subresource': 'exec',
      'objectRef.name': 'synth-pod-01',
      'objectRef.apiVersion': 'v1',
      'user.username': 'synth-operator@cluster.example',
      'user.groups': ['system:masters'],
      sourceIPs: ['198.51.100.50'],
      stage: 'RequestReceived',
      'responseStatus.reason': 'Forbidden',
    }),
  ];

  await assertThreeEngineParity(k8sYaml, events, ['k8s-hit-1']);
});

test('AWS CloudTrail ecosystem compiles across 6 dialects and evaluates identically across 3 engines', async () => {
  const awsYaml = `
title: AWS CloudTrail Synthetic AccessKey Creation
id: nonwin-aws-01
logsource:
  product: aws
  service: cloudtrail
detection:
  sel:
    eventSource: iam.amazonaws.com
    eventName: CreateAccessKey
    sourceIPAddress|cidr: '198.51.100.0/24'
    awsRegion: me-central-1
    recipientAccountId: '000000000000'
    eventCategory: Management
    userIdentity.type: IAMUser
    userIdentity.arn: 'arn:aws:iam::000000000000:user/synth-admin'
    userIdentity.accountId: '000000000000'
    userIdentity.principalId: 'SYNTHPRINCIPAL01'
    userIdentity.userName: 'synth-admin'
    userIdentity.accessKeyId: 'SYNTHKEY000001'
    userIdentity.invokedBy: 'signin.amazonaws.com'
  condition: sel
`;
  const events: OcsfEventRecord[] = [
    makeSyntheticEvent({
      event_uid: 'aws-hit-1',
      logsource_product: 'aws',
      logsource_category: undefined,
      src_ip: undefined,
      eventSource: 'iam.amazonaws.com',
      eventName: 'CreateAccessKey',
      sourceIPAddress: '198.51.100.42',
      awsRegion: 'me-central-1',
      recipientAccountId: '000000000000',
      eventCategory: 'Management',
      'userIdentity.type': 'IAMUser',
      'userIdentity.arn': 'arn:aws:iam::000000000000:user/synth-admin',
      'userIdentity.accountId': '000000000000',
      'userIdentity.principalId': 'SYNTHPRINCIPAL01',
      'userIdentity.userName': 'synth-admin',
      'userIdentity.accessKeyId': 'SYNTHKEY000001',
      'userIdentity.invokedBy': 'signin.amazonaws.com',
    }),
    makeSyntheticEvent({
      event_uid: 'aws-miss-ip',
      logsource_product: 'aws',
      logsource_category: undefined,
      src_ip: undefined,
      eventSource: 'iam.amazonaws.com',
      eventName: 'CreateAccessKey',
      sourceIPAddress: '203.0.113.9',
      awsRegion: 'me-central-1',
      recipientAccountId: '000000000000',
      eventCategory: 'Management',
      'userIdentity.type': 'IAMUser',
      'userIdentity.arn': 'arn:aws:iam::000000000000:user/synth-admin',
      'userIdentity.accountId': '000000000000',
      'userIdentity.principalId': 'SYNTHPRINCIPAL01',
      'userIdentity.userName': 'synth-admin',
      'userIdentity.accessKeyId': 'SYNTHKEY000001',
      'userIdentity.invokedBy': 'signin.amazonaws.com',
    }),
  ];

  await assertThreeEngineParity(awsYaml, events, ['aws-hit-1']);
});

test('Azure / Entra ID / M365 ecosystem compiles across 6 dialects and evaluates identically across 3 engines', async () => {
  const azureYaml = `
title: Azure Entra Risky SignIn and Admin Operation
id: nonwin-azure-01
logsource:
  product: azure
  service: signinlogs
detection:
  sel:
    operationName: Sign-in activity
    riskEventType: anomalousToken
    ResultType: '0'
    Parameters|contains: 'AllowLegacyAuth'
    OperationProperties|contains: 'SessionId'
    AppDisplayName: 'Synthetic Admin Portal'
    UserPrincipalName: 'synth.user@tenant.example'
    CorrelationId: '00000000-0000-4000-8000-000000000001'
    RiskLevelDuringSignIn: high
  condition: sel
`;
  const events: OcsfEventRecord[] = [
    makeSyntheticEvent({
      event_uid: 'azure-hit-1',
      logsource_product: 'azure',
      logsource_category: undefined,
      operationName: 'Sign-in activity',
      riskEventType: 'anomalousToken',
      ResultType: '0',
      Parameters: 'Policy=AllowLegacyAuth',
      OperationProperties: 'SessionId=synth-01',
      AppDisplayName: 'Synthetic Admin Portal',
      UserPrincipalName: 'synth.user@tenant.example',
      CorrelationId: '00000000-0000-4000-8000-000000000001',
      RiskLevelDuringSignIn: 'high',
    }),
    makeSyntheticEvent({
      event_uid: 'azure-miss-risk',
      logsource_product: 'azure',
      logsource_category: undefined,
      operationName: 'Sign-in activity',
      riskEventType: 'anomalousToken',
      ResultType: '0',
      Parameters: 'Policy=AllowLegacyAuth',
      OperationProperties: 'SessionId=synth-01',
      AppDisplayName: 'Synthetic Admin Portal',
      UserPrincipalName: 'synth.user@tenant.example',
      CorrelationId: '00000000-0000-4000-8000-000000000001',
      RiskLevelDuringSignIn: 'low',
    }),
  ];

  await assertThreeEngineParity(azureYaml, events, ['azure-hit-1']);
});

test('Okta ecosystem compiles across 6 dialects and evaluates identically across 3 engines', async () => {
  const oktaYaml = `
title: Okta Proxy Session Policy Bypass
id: nonwin-okta-01
logsource:
  product: okta
  service: okta
detection:
  sel:
    securityContext.isProxy: true
    outcome.result: SUCCESS
    actor.type: User
    actor.displayName: 'Synthetic Okta User'
    client.ipAddress: '203.0.113.77'
    client.userAgent.rawUserAgent|contains: 'SynthClient/3.0'
    target.alternateId: 'target.user@corp.example'
  condition: sel
`;
  const events: OcsfEventRecord[] = [
    makeSyntheticEvent({
      event_uid: 'okta-hit-1',
      logsource_product: 'okta',
      logsource_category: undefined,
      'securityContext.isProxy': true,
      'outcome.result': 'SUCCESS',
      'actor.type': 'User',
      'actor.displayName': 'Synthetic Okta User',
      'client.ipAddress': '203.0.113.77',
      'client.userAgent.rawUserAgent': 'SynthClient/3.0 (Linux)',
      'target.alternateId': 'target.user@corp.example',
    }),
    makeSyntheticEvent({
      event_uid: 'okta-miss-proxy',
      logsource_product: 'okta',
      logsource_category: undefined,
      'securityContext.isProxy': false,
      'outcome.result': 'SUCCESS',
      'actor.type': 'User',
      'actor.displayName': 'Synthetic Okta User',
      'client.ipAddress': '203.0.113.77',
      'client.userAgent.rawUserAgent': 'SynthClient/3.0 (Linux)',
      'target.alternateId': 'target.user@corp.example',
    }),
  ];

  await assertThreeEngineParity(oktaYaml, events, ['okta-hit-1']);
});

test('Linux auditd ecosystem compiles across 6 dialects and evaluates identically across 3 engines', async () => {
  const auditdYaml = `
title: Linux Auditd Privileged Execve
id: nonwin-auditd-01
logsource:
  product: linux
  service: auditd
detection:
  sel:
    SYSCALL: execve
    a0|endswith: '/curl'
    argc: '3'
    tty: pts0
    ses: '42'
    egid: '0'
    suid: '0'
    cwd: '/var/tmp/lab-work'
  condition: sel
`;
  const events: OcsfEventRecord[] = [
    makeSyntheticEvent({
      event_uid: 'auditd-hit-1',
      logsource_product: 'linux',
      logsource_category: undefined,
      SYSCALL: 'execve',
      a0: '/usr/bin/curl',
      argc: '3',
      tty: 'pts0',
      ses: '42',
      egid: '0',
      suid: '0',
      cwd: '/var/tmp/lab-work',
    }),
    makeSyntheticEvent({
      event_uid: 'auditd-miss-cwd',
      logsource_product: 'linux',
      logsource_category: undefined,
      SYSCALL: 'execve',
      a0: '/usr/bin/curl',
      argc: '3',
      tty: 'pts0',
      ses: '42',
      egid: '0',
      suid: '0',
      cwd: '/var/log',
    }),
  ];

  await assertThreeEngineParity(auditdYaml, events, ['auditd-hit-1']);
});

test('GCP Audit ecosystem compiles across 6 dialects and evaluates identically across 3 engines', async () => {
  const gcpYaml = `
title: GCP Audit SetIamPolicy Change
id: nonwin-gcp-01
logsource:
  product: gcp
  service: gcp.audit
detection:
  sel:
    gcp.audit.method_name|contains: SetIamPolicy
    protoPayload.serviceName: cloudresourcemanager.googleapis.com
    data.protoPayload.authorizationInfo.granted: true
  condition: sel
`;
  const events: OcsfEventRecord[] = [
    makeSyntheticEvent({
      event_uid: 'gcp-hit-1',
      logsource_product: 'gcp',
      logsource_category: undefined,
      'gcp.audit.method_name': 'google.iam.admin.v1.SetIamPolicy',
      'protoPayload.serviceName': 'cloudresourcemanager.googleapis.com',
      'data.protoPayload.authorizationInfo.granted': true,
    }),
    makeSyntheticEvent({
      event_uid: 'gcp-miss-granted',
      logsource_product: 'gcp',
      logsource_category: undefined,
      'gcp.audit.method_name': 'google.iam.admin.v1.SetIamPolicy',
      'protoPayload.serviceName': 'cloudresourcemanager.googleapis.com',
      'data.protoPayload.authorizationInfo.granted': false,
    }),
  ];

  await assertThreeEngineParity(gcpYaml, events, ['gcp-hit-1']);
});

test('evaluateBatch maintains 100% 3-engine parity across all 7 non-Windows ecosystems simultaneously', async () => {
  const batchRulesYaml = [
    `
title: Batch W3C
id: batch-web
logsource:
  category: webserver
detection:
  sel:
    cs-method: POST
    sc-status|gte: 500
  condition: sel
`,
    `
title: Batch Zeek
id: batch-zeek
logsource:
  product: zeek
  service: conn
detection:
  sel:
    id.orig_p|gt: 30000
    proto: tcp
  condition: sel
`,
    `
title: Batch K8s
id: batch-k8s
logsource:
  product: kubernetes
  service: audit
detection:
  sel:
    verb: create
    objectRef.resource: secrets
  condition: sel
`,
    `
title: Batch AWS
id: batch-aws
logsource:
  product: aws
  service: cloudtrail
detection:
  sel:
    eventName: CreateAccessKey
    userIdentity.accessKeyId: 'SYNTHKEY000001'
  condition: sel
`,
    `
title: Batch Azure
id: batch-azure
logsource:
  product: azure
  service: signinlogs
detection:
  sel:
    riskEventType: anomalousToken
    RiskLevelDuringSignIn: high
  condition: sel
`,
    `
title: Batch Okta
id: batch-okta
logsource:
  product: okta
  service: okta
detection:
  sel:
    securityContext.isProxy: true
    outcome.result: SUCCESS
  condition: sel
`,
    `
title: Batch Linux Auditd
id: batch-auditd
logsource:
  product: linux
  service: auditd
detection:
  sel:
    SYSCALL: execve
    cwd: '/var/tmp/lab-work'
  condition: sel
`,
    `
title: Batch GCP Audit
id: batch-gcp
logsource:
  product: gcp
  service: gcp.audit
detection:
  sel:
    gcp.audit.method_name|contains: SetIamPolicy
  condition: sel
`,
  ];

  const mixedEvents: OcsfEventRecord[] = [
    makeSyntheticEvent({
      event_uid: 'm-web',
      logsource_product: 'webserver',
      logsource_category: 'network_connection',
      'cs-method': 'POST',
      'sc-status': 502,
    }),
    makeSyntheticEvent({
      event_uid: 'm-zeek',
      logsource_product: 'zeek',
      logsource_category: undefined,
      'id.orig_p': 45000,
      proto: 'tcp',
    }),
    makeSyntheticEvent({
      event_uid: 'm-k8s',
      logsource_product: 'kubernetes',
      logsource_category: undefined,
      verb: 'create',
      'objectRef.resource': 'secrets',
    }),
    makeSyntheticEvent({
      event_uid: 'm-aws',
      logsource_product: 'aws',
      logsource_category: undefined,
      eventName: 'CreateAccessKey',
      'userIdentity.accessKeyId': 'SYNTHKEY000001',
    }),
    makeSyntheticEvent({
      event_uid: 'm-azure',
      logsource_product: 'azure',
      logsource_category: undefined,
      riskEventType: 'anomalousToken',
      RiskLevelDuringSignIn: 'high',
    }),
    makeSyntheticEvent({
      event_uid: 'm-okta',
      logsource_product: 'okta',
      logsource_category: undefined,
      'securityContext.isProxy': true,
      'outcome.result': 'SUCCESS',
    }),
    makeSyntheticEvent({
      event_uid: 'm-auditd',
      logsource_product: 'linux',
      logsource_category: undefined,
      SYSCALL: 'execve',
      cwd: '/var/tmp/lab-work',
    }),
    makeSyntheticEvent({
      event_uid: 'm-gcp',
      logsource_product: 'gcp',
      logsource_category: undefined,
      'gcp.audit.method_name': 'SetIamPolicy',
    }),
  ];

  const sq = new SqliteSigmaEngine();
  const dk = await DuckDbSigmaEngine.create({ threads: 2 });
  const dsl = new InMemoryOpenSearchDslEngine();
  try {
    sq.loadEvents(mixedEvents);
    await dk.loadEvents(mixedEvents);
    dsl.loadEvents(mixedEvents);

    const sqBatch = sq.evaluateBatch(
      batchRulesYaml.map((y) => compileSigmaRule(y, { targetDialect: 'sqlite' })),
    );
    const dkBatch = await dk.evaluateBatch(
      batchRulesYaml.map((y) => compileSigmaRule(y, { targetDialect: 'duckdb' })),
    );
    const dslBatch = dsl.evaluateBatch(
      batchRulesYaml.map((y) => compileSigmaRule(y, { targetDialect: 'opensearch_dsl' })),
    );

    assert.deepEqual(dkBatch.matchesByRuleId, sqBatch.matchesByRuleId);
    assert.deepEqual(dslBatch.matchesByRuleId, sqBatch.matchesByRuleId);
    assert.deepEqual(sqBatch.matchesByRuleId, {
      'batch-web': ['m-web'],
      'batch-zeek': ['m-zeek'],
      'batch-k8s': ['m-k8s'],
      'batch-aws': ['m-aws'],
      'batch-azure': ['m-azure'],
      'batch-okta': ['m-okta'],
      'batch-auditd': ['m-auditd'],
      'batch-gcp': ['m-gcp'],
    });
  } finally {
    sq.close();
    dk.close();
  }
});

test('referencedFields and referencedColumns stay consistent on promoted HTTP columns across all 6 dialects', () => {
  const httpYaml = `
title: HTTP Promoted Referenced Fields
id: ref-http-01
logsource:
  category: webserver
detection:
  sel:
    cs-method: GET
    c-uri: '/health'
    c-useragent: 'Probe/1.0'
    cs-host: 'api.example'
    sc-status: 200
  condition: sel
`;
  const compiled = assertCompilesAcrossAllSixDialects(httpYaml);
  const expectedHttpCols = ['http_method', 'http_uri', 'http_user_agent', 'http_host', 'http_status'];

  for (const coreRes of [compiled.sqlite, compiled.duckdb, compiled.opensearch]) {
    assert.equal(coreRes.referencedColumns.includes('unmapped_attrs'), false);
    for (const col of expectedHttpCols) {
      assert.ok(coreRes.referencedColumns.includes(col), `${coreRes.dialect} missing column ${col}`);
      assert.ok(coreRes.referencedFields?.includes(col), `${coreRes.dialect} missing field ${col}`);
    }
  }

  for (const plugin of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
    const res = compileSigmaRuleWithPlugin(httpYaml, plugin);
    assert.equal(res.valid, true);
    for (const col of expectedHttpCols) {
      assert.ok(res.referencedFields.includes(col), `${plugin.id} missing referencedField ${col}`);
    }
  }
});

test('referencedFields and referencedColumns stay consistent on hyphenated and dotted unmapped fields across all 6 dialects', () => {
  const unmappedYaml = `
title: Unmapped Hyphenated And Dotted Referenced Fields
id: ref-unmapped-01
logsource:
  category: proxy
detection:
  sel:
    cs-uri-query|contains: 'q=1'
    c-uri-extension: 'jsp'
    objectRef.resource: pods
    userIdentity.accessKeyId: 'SYNTHKEY000001'
    gcp.audit.method_name: 'SetIamPolicy'
  condition: sel
`;
  const expectedPrefixed = [
    'unmapped.cs-uri-query',
    'unmapped.c-uri-extension',
    'unmapped.objectRef.resource',
    'unmapped.userIdentity.accessKeyId',
    'unmapped.gcp.audit.method_name',
  ];

  for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
    const res = compileSigmaRule(unmappedYaml, { targetDialect: dialect });
    assert.equal(res.valid, true, res.errors.join('; '));
    assert.ok(res.referencedColumns.includes('unmapped_attrs'));
    for (const f of expectedPrefixed) {
      assert.ok(res.referencedFields?.includes(f), `${dialect} missing ${f}`);
    }
  }

  for (const plugin of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
    const res = compileSigmaRuleWithPlugin(unmappedYaml, plugin);
    assert.equal(res.valid, true, res.errors.join('; '));
    for (const f of expectedPrefixed) {
      assert.ok(res.referencedFields.includes(f), `${plugin.id} missing ${f}`);
    }
  }
});

test('dotted and hyphenated unmapped attributes resolve equivalently from top-level fields, unmapped object, and nested unmapped_attrs JSON', async () => {
  const ruleYaml = `
title: Nested Unmapped JSON Equivalence
id: nonwin-nested-equiv-01
logsource:
  product: kubernetes
  service: audit
detection:
  sel:
    objectRef.resource: pods
    objectRef.subresource: exec
    cs-uri-query: 'timeout=5'
  condition: sel
`;

  const events: OcsfEventRecord[] = [
    makeSyntheticEvent({
      event_uid: 'form-top-level',
      logsource_product: 'kubernetes',
      logsource_category: undefined,
      'objectRef.resource': 'pods',
      'objectRef.subresource': 'exec',
      'cs-uri-query': 'timeout=5',
    }),
    makeSyntheticEvent({
      event_uid: 'form-unmapped-obj',
      logsource_product: 'kubernetes',
      logsource_category: undefined,
      unmapped: {
        'objectRef.resource': 'pods',
        'objectRef.subresource': 'exec',
        'cs-uri-query': 'timeout=5',
      },
    }),
    makeSyntheticEvent({
      event_uid: 'form-nested-json',
      logsource_product: 'kubernetes',
      logsource_category: undefined,
      unmapped_attrs: JSON.stringify({
        objectRef: { resource: 'pods', subresource: 'exec' },
        'cs-uri-query': 'timeout=5',
      }),
    }),
    makeSyntheticEvent({
      event_uid: 'form-miss',
      logsource_product: 'kubernetes',
      logsource_category: undefined,
      unmapped_attrs: JSON.stringify({
        objectRef: { resource: 'configmaps', subresource: 'exec' },
        'cs-uri-query': 'timeout=5',
      }),
    }),
  ];

  await assertThreeEngineParity(ruleYaml, events, [
    'form-top-level',
    'form-unmapped-obj',
    'form-nested-json',
  ]);
});

test('keeps process_id and parent_process_id as TEXT/VARCHAR and preserves hex Windows PIDs (0x1a2c) across 6 dialects and 3 engines', async () => {
  assert.equal(NUMERIC_OCSF_COLUMNS.has('process_id' as never), false);
  assert.equal(NUMERIC_OCSF_COLUMNS.has('parent_process_id' as never), false);

  const reg = createDefaultSchemaRegistry();
  assert.equal(reg.isNumericColumn('process_id'), false);
  assert.equal(reg.isNumericColumn('parent_process_id'), false);
  assert.equal(reg.resolveField('ProcessId').fieldType, 'string');
  assert.equal(reg.resolveField('ParentProcessId').fieldType, 'string');
  assert.match(reg.buildCreateTableSql('sqlite', 'ocsf_events'), /\bprocess_id TEXT\b/);
  assert.match(reg.buildCreateTableSql('duckdb', 'ocsf_events'), /\bprocess_id VARCHAR\b/);

  const enriched = enrichOcsfEventExtendedFields<Record<string, unknown>>({
    event_uid: 'hex-pid-enrich',
    ProcessId: '0x1a2c',
    ParentProcessId: '0x0f80',
  });
  assert.equal(enriched['process_id'], '0x1a2c');
  assert.equal(enriched['parent_process_id'], '0x0f80');

  const hexPidRule = `
title: Windows Hex ProcessId Detection
id: win-hex-pid-01
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    ProcessId: '0x1a2c'
    ParentProcessId: '0x0f80'
  condition: sel
`;
  const events: OcsfEventRecord[] = [
    makeSyntheticEvent({
      event_uid: 'hex-pid-hit',
      process_id: '0x1a2c',
      parent_process_id: '0x0f80',
    }),
    makeSyntheticEvent({
      event_uid: 'hex-pid-miss',
      process_id: '0x2b3d',
      parent_process_id: '0x0f80',
    }),
  ];

  await assertThreeEngineParity(hexPidRule, events, ['hex-pid-hit']);
});

test('remaps keywordSearchColumns cleanly across 6 dialects and 3 engines without scanning raw_message when overridden', async () => {
  const customKwRegistry = createDefaultSchemaRegistry().extend({
    id: 'custom-keyword-col-v1',
    extraColumns: [{ name: 'CustomBody', type: 'string' }],
    fieldMappings: { CustomBody: 'CustomBody' },
    keywordSearchColumns: ['CustomBody'],
  });

  const kwRuleYaml = `
title: Remapped Keyword Search Column
id: kw-remap-01
logsource:
  product: windows
  category: process_creation
detection:
  kw:
    - needle-synth-token
  condition: kw
`;

  const sqRule = compileSigmaRule(kwRuleYaml, {
    targetDialect: 'sqlite',
    schemaRegistry: customKwRegistry,
  });
  const dkRule = compileSigmaRule(kwRuleYaml, {
    targetDialect: 'duckdb',
    schemaRegistry: customKwRegistry,
  });
  const dslRule = compileSigmaRule(kwRuleYaml, {
    targetDialect: 'opensearch_dsl',
    schemaRegistry: customKwRegistry,
  });
  assert.equal(sqRule.valid, true, sqRule.errors.join('; '));
  assert.equal(dkRule.valid, true, dkRule.errors.join('; '));
  assert.equal(dslRule.valid, true, dslRule.errors.join('; '));
  assert.deepEqual(sqRule.referencedColumns, ['logsource_product', 'logsource_category', 'CustomBody']);
  assert.deepEqual(dslRule.referencedColumns, ['logsource_product', 'logsource_category', 'CustomBody']);

  for (const plugin of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
    const res = compileSigmaRuleWithPlugin(kwRuleYaml, plugin, {
      schemaRegistry: customKwRegistry,
    });
    assert.equal(res.valid, true, res.errors.join('; '));
    assert.ok(res.query.includes('CustomBody'), `${plugin.id} query missing CustomBody: ${res.query}`);
    assert.equal(
      res.query.includes('raw_message'),
      false,
      `${plugin.id} should not query raw_message after override: ${res.query}`,
    );
  }

  const events: OcsfEventRecord[] = [
    makeSyntheticEvent({
      event_uid: 'kw-hit-custombody',
      CustomBody: 'payload contains needle-synth-token here',
      raw_message: 'benign raw message',
    }),
    makeSyntheticEvent({
      event_uid: 'kw-miss-rawonly',
      CustomBody: 'benign custom body',
      raw_message: 'needle-synth-token only in raw_message',
    }),
  ];

  const sq = new SqliteSigmaEngine({ schemaRegistry: customKwRegistry });
  const dk = await DuckDbSigmaEngine.create({ threads: 1, schemaRegistry: customKwRegistry });
  const dsl = new InMemoryOpenSearchDslEngine({ schemaRegistry: customKwRegistry });
  try {
    sq.loadEvents(events);
    await dk.loadEvents(events);
    dsl.loadEvents(events);

    assert.deepEqual(sq.evaluateRule(sqRule).matchedEventUids, ['kw-hit-custombody']);
    assert.deepEqual((await dk.evaluateRule(dkRule)).matchedEventUids, ['kw-hit-custombody']);
    assert.deepEqual(dsl.evaluateRule(dslRule).matchedEventUids, ['kw-hit-custombody']);
  } finally {
    sq.close();
    dk.close();
  }
});

test('DuckDbSigmaEngine.loadFromSqlite() streams > 2,048 rows (5,000 rows across 3 batches) preserving boundaries, hex PIDs, and empty tables', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'j-sigma-sqlite-stream-'));
  const sqliteDbPath = path.join(tmpDir, 'stream-5k.sqlite');
  const emptySqlitePath = path.join(tmpDir, 'empty.sqlite');

  const sqSeed = new SqliteSigmaEngine({ dbPath: sqliteDbPath });
  const sqEmpty = new SqliteSigmaEngine({ dbPath: emptySqlitePath });
  sqEmpty.close();

  try {
    const totalRows = 5000;
    const rows: OcsfEventRecord[] = [];
    for (let i = 0; i < totalRows; i += 1) {
      const isBoundaryTarget = i === 0 || i === 2047 || i === 2048 || i === 4999;
      rows.push(
        makeSyntheticEvent({
          event_uid: `stream-ev-${i}`,
          process_id: isBoundaryTarget ? '0x1a2c' : `0x${(0x2000 + i).toString(16)}`,
          process_cmd_line: isBoundaryTarget
            ? `cmd.exe /c marker-batch-boundary-${i}`
            : `cmd.exe /c benign-${i}`,
          unmapped: isBoundaryTarget ? { HasFullTrust: 'true' } : { HasFullTrust: 'false' },
        }),
      );
    }
    sqSeed.loadEvents(rows);
    sqSeed.close();

    const duck = await DuckDbSigmaEngine.create({ threads: 1 });
    try {
      const loadedCount = await duck.loadFromSqlite(sqliteDbPath);
      assert.equal(loadedCount, totalRows);
      assert.equal(await duck.countEvents(), totalRows);

      const boundaryRule = compileSigmaRule(
        `
title: Multi-Batch SQLite Stream Boundary Check
id: stream-boundary-01
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    ProcessId: '0x1a2c'
    CommandLine|contains: 'marker-batch-boundary-'
    HasFullTrust: 'true'
  condition: sel
`,
        { targetDialect: 'duckdb' },
      );
      assert.equal(boundaryRule.valid, true, boundaryRule.errors.join('; '));
      const evalRes = await duck.evaluateRule(boundaryRule);
      assert.deepEqual([...evalRes.matchedEventUids].sort(), [
        'stream-ev-0',
        'stream-ev-2047',
        'stream-ev-2048',
        'stream-ev-4999',
      ]);

      // Empty SQLite source table cleanly loads 0 rows
      const duckEmpty = await DuckDbSigmaEngine.create({ threads: 1 });
      try {
        assert.equal(await duckEmpty.loadFromSqlite(emptySqlitePath), 0);
        assert.equal(await duckEmpty.countEvents(), 0);

        // Missing source table in populated SQLite DB throws ERR_SIGMA_SOURCE_TABLE_NOT_FOUND
        await assert.rejects(
          () => duckEmpty.loadFromSqlite(sqliteDbPath, 'nonexistent_table'),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_SOURCE_TABLE_NOT_FOUND),
        );

        // Blank SQLite DB (0 tables) throws ERR_SIGMA_SOURCE_TABLE_NOT_FOUND
        const blankSqlitePath = path.join(tmpDir, 'blank.sqlite');
        const DatabaseSync = getDatabaseSyncConstructor();
        const blankDb = new DatabaseSync(blankSqlitePath);
        blankDb.exec('CREATE TABLE _seed (id INTEGER); DROP TABLE _seed;');
        blankDb.close();
        await assert.rejects(
          () => duckEmpty.loadFromSqlite(blankSqlitePath),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_SOURCE_TABLE_NOT_FOUND),
        );
      } finally {
        duckEmpty.close();
      }
    } finally {
      duck.close();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('SigmaSchemaRegistry.buildCreateIndexesSql() emits idempotent SQLite/DuckDB index DDL, handles minimal schemas, and keeps buildCreateTableSql() single-statement', async () => {
  const defaultReg = createDefaultSchemaRegistry();
  const tableSqlSq = defaultReg.buildCreateTableSql('sqlite', 'ocsf_events');
  const tableSqlDk = defaultReg.buildCreateTableSql('duckdb', 'ocsf_events');
  assert.equal(tableSqlSq.includes(';'), false);
  assert.equal(tableSqlDk.includes(';'), false);
  assert.equal(tableSqlSq.includes('CREATE INDEX'), false);
  assert.equal(tableSqlDk.includes('CREATE INDEX'), false);

  const expectedDefaultSqls = [
    'CREATE INDEX IF NOT EXISTS idx_custom_events_logsource ON custom_events (logsource_product, logsource_category)',
    'CREATE INDEX IF NOT EXISTS idx_custom_events_class_uid ON custom_events (class_uid)',
    'CREATE INDEX IF NOT EXISTS idx_custom_events_time ON custom_events (time)',
  ];
  assert.deepEqual(defaultReg.buildCreateIndexesSql('sqlite', 'custom_events'), expectedDefaultSqls);
  assert.deepEqual(defaultReg.buildCreateIndexesSql('duckdb', 'custom_events'), expectedDefaultSqls);

  // Idempotent execution against SQLite and DuckDB
  const DatabaseSync = getDatabaseSyncConstructor();
  const sdb = new DatabaseSync(':memory:');
  try {
    sdb.exec(defaultReg.buildCreateTableSql('sqlite', 'custom_events'));
    for (const stmt of defaultReg.buildCreateIndexesSql('sqlite', 'custom_events')) {
      sdb.exec(stmt);
      sdb.exec(stmt);
    }
    const sqIndexes = sdb
      .prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'custom_events'")
      .all()
      .map((r) => String((r as { name?: string }).name ?? ''))
      .sort();
    assert.deepEqual(sqIndexes, [
      'idx_custom_events_class_uid',
      'idx_custom_events_logsource',
      'idx_custom_events_time',
    ]);
  } finally {
    sdb.close();
  }

  const { DuckDBInstance } = await import('@duckdb/node-api');
  const dkInst = await DuckDBInstance.create(':memory:');
  const dkConn = await dkInst.connect();
  try {
    await dkConn.run(defaultReg.buildCreateTableSql('duckdb', 'custom_events'));
    for (const stmt of defaultReg.buildCreateIndexesSql('duckdb', 'custom_events')) {
      await dkConn.run(stmt);
      await dkConn.run(stmt);
    }
    const dkRes = await dkConn.runAndReadAll(
      "SELECT index_name FROM duckdb_indexes() WHERE table_name = 'custom_events'",
    );
    const dkIndexes = dkRes
      .getRowObjects()
      .map((r) => String(r['index_name'] ?? ''))
      .sort();
    assert.deepEqual(dkIndexes, [
      'idx_custom_events_class_uid',
      'idx_custom_events_logsource',
      'idx_custom_events_time',
    ]);
  } finally {
    dkConn.closeSync();
    dkInst.closeSync();
  }

  // Single-column logsource fallback
  const prodOnlyReg = new SigmaSchemaRegistry(
    defineSchemaProfile({
      id: 'prod-only-v1',
      description: 'Only logsource_product present',
      columns: ['event_uid', 'logsource_product', 'raw_message'],
      numericColumns: new Set(),
      ipColumns: new Set(),
      keywordSearchColumns: ['raw_message'],
      fieldMappings: new Map([
        ['event_uid', { column: 'event_uid', fieldType: 'string', canonicalField: 'event_uid' }],
      ]),
      unmappedFieldAliases: new Map(),
      allowArbitraryUnmappedKeys: false,
    }),
  );
  assert.deepEqual(prodOnlyReg.buildCreateIndexesSql('sqlite', 'events_p'), [
    'CREATE INDEX IF NOT EXISTS idx_events_p_logsource_product ON events_p (logsource_product)',
  ]);

  const catOnlyReg = new SigmaSchemaRegistry(
    defineSchemaProfile({
      id: 'cat-only-v1',
      description: 'Only logsource_category present',
      columns: ['event_uid', 'logsource_category', 'raw_message'],
      numericColumns: new Set(),
      ipColumns: new Set(),
      keywordSearchColumns: ['raw_message'],
      fieldMappings: new Map([
        ['event_uid', { column: 'event_uid', fieldType: 'string', canonicalField: 'event_uid' }],
      ]),
      unmappedFieldAliases: new Map(),
      allowArbitraryUnmappedKeys: false,
    }),
  );
  assert.deepEqual(catOnlyReg.buildCreateIndexesSql('duckdb', 'events_c'), [
    'CREATE INDEX IF NOT EXISTS idx_events_c_logsource_category ON events_c (logsource_category)',
  ]);

  // Minimal schema without logsource/class_uid/time returns []
  const minimalReg = new SigmaSchemaRegistry(
    defineSchemaProfile({
      id: 'minimal-no-index-cols-v1',
      description: 'Minimal custom table without indexed OCSF columns',
      columns: ['event_uid', 'raw_message'],
      numericColumns: new Set(),
      ipColumns: new Set(),
      keywordSearchColumns: ['raw_message'],
      fieldMappings: new Map([
        ['event_uid', { column: 'event_uid', fieldType: 'string', canonicalField: 'event_uid' }],
      ]),
      unmappedFieldAliases: new Map(),
      allowArbitraryUnmappedKeys: false,
    }),
  );
  assert.deepEqual(minimalReg.buildCreateIndexesSql('sqlite', 'min_events'), []);
  assert.deepEqual(minimalReg.buildCreateIndexesSql('duckdb', 'min_events'), []);

  // Unsafe table names and invalid dialect fail closed
  for (const badTable of ['', 'bad;drop', '123events', 'ocsf events', 'a.b']) {
    assert.throws(
      () => defaultReg.buildCreateIndexesSql('sqlite', badTable),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_INVALID_SQL_IDENTIFIER),
    );
  }
  assert.throws(
    () => defaultReg.buildCreateIndexesSql('opensearch_dsl' as 'sqlite', 'ocsf_events'),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_DIALECT_MISMATCH),
  );
});

test('supports SecurityEvent logsourceColumns ({ product: null, category: null, eventCode: EventID }) across all 6 dialects and 3 engines (including DuckDB evaluateBatch)', async () => {
  const fieldMappings = new Map<string, SigmaResolvedFieldTarget>([
    ['event_uid', { column: 'event_uid', fieldType: 'string', canonicalField: 'event_uid' }],
    ['eventid', { column: 'EventID', fieldType: 'integer', canonicalField: 'EventID' }],
    ['image', { column: 'Image', fieldType: 'string', canonicalField: 'Image' }],
    ['commandline', { column: 'CommandLine', fieldType: 'string', canonicalField: 'CommandLine' }],
    ['targetimage', { column: 'TargetImage', fieldType: 'string', canonicalField: 'TargetImage' }],
    ['message', { column: 'Message', fieldType: 'string', canonicalField: 'Message' }],
  ]);
  const securityEventProfile = defineSchemaProfile({
    id: 'security-event-minimal-v1',
    description: 'Vendor SecurityEvent schema without OCSF logsource_product/logsource_category columns',
    columns: ['event_uid', 'EventID', 'Image', 'CommandLine', 'TargetImage', 'Message'],
    numericColumns: new Set(['EventID']),
    ipColumns: new Set(),
    keywordSearchColumns: ['Message', 'CommandLine'],
    logsourceColumns: {
      product: null,
      category: null,
      eventCode: 'EventID',
    },
    fieldMappings,
    unmappedFieldAliases: new Map(),
    allowArbitraryUnmappedKeys: false,
  });
  const secRegistry = new SigmaSchemaRegistry(securityEventProfile);

  const ruleYaml = `
title: SecurityEvent LSASS Access Without OCSF Logsource Columns
id: sec-ev-lsass-01
logsource:
  product: windows
  category: process_access
detection:
  sel:
    TargetImage|endswith: '\\lsass.exe'
  condition: sel
`;

  const sqCompiled = compileSigmaRule(ruleYaml, { targetDialect: 'sqlite', schemaRegistry: secRegistry });
  const dkCompiled = compileSigmaRule(ruleYaml, { targetDialect: 'duckdb', schemaRegistry: secRegistry });
  const dslCompiled = compileSigmaRule(ruleYaml, {
    targetDialect: 'opensearch_dsl',
    schemaRegistry: secRegistry,
  });
  assert.equal(sqCompiled.valid, true, sqCompiled.errors.join('; '));
  assert.equal(dkCompiled.valid, true, dkCompiled.errors.join('; '));
  assert.equal(dslCompiled.valid, true, dslCompiled.errors.join('; '));

  for (const res of [sqCompiled, dkCompiled, dslCompiled]) {
    assert.equal(res.referencedColumns.includes('logsource_product'), false);
    assert.equal(res.referencedColumns.includes('logsource_category'), false);
    assert.equal(res.referencedColumns.includes('EventID'), true);
    assert.equal(res.referencedColumns.includes('TargetImage'), true);
  }
  assert.equal(sqCompiled.sql.includes('logsource_product'), false);
  assert.equal(sqCompiled.sql.includes('logsource_category'), false);
  assert.match(sqCompiled.sql, /\bEventID IN \(\?\)/);

  for (const plugin of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
    const res = compileSigmaRuleWithPlugin(ruleYaml, plugin, { schemaRegistry: secRegistry });
    assert.equal(res.valid, true, res.errors.join('; '));
    assert.equal(res.query.includes('logsource_product'), false, res.query);
    assert.equal(res.query.includes('logsource_category'), false, res.query);
    assert.equal(res.query.includes('EventID'), true, res.query);
  }

  const secEvents: OcsfEventRecord[] = [
    {
      event_uid: 'sec-hit-10',
      EventID: 10,
      Image: 'C:\\Tools\\procdump.exe',
      CommandLine: 'procdump.exe lsass',
      TargetImage: 'C:\\Windows\\System32\\lsass.exe',
      Message: 'Process accessed',
    },
    {
      event_uid: 'sec-miss-eid',
      EventID: 1,
      Image: 'C:\\Tools\\procdump.exe',
      CommandLine: 'procdump.exe lsass',
      TargetImage: 'C:\\Windows\\System32\\lsass.exe',
      Message: 'Wrong EventID',
    },
    {
      event_uid: 'sec-miss-target',
      EventID: 10,
      Image: 'C:\\Tools\\procdump.exe',
      CommandLine: 'procdump.exe notepad',
      TargetImage: 'C:\\Windows\\notepad.exe',
      Message: 'Wrong target',
    },
  ];

  const sq = new SqliteSigmaEngine({ schemaRegistry: secRegistry });
  const dk = await DuckDbSigmaEngine.create({ threads: 1, schemaRegistry: secRegistry });
  const dsl = new InMemoryOpenSearchDslEngine({ schemaRegistry: secRegistry });
  try {
    sq.loadEvents(secEvents);
    await dk.loadEvents(secEvents);
    dsl.loadEvents(secEvents);

    assert.deepEqual(sq.evaluateRule(sqCompiled).matchedEventUids, ['sec-hit-10']);
    assert.deepEqual((await dk.evaluateRule(dkCompiled)).matchedEventUids, ['sec-hit-10']);
    assert.deepEqual(dsl.evaluateRule(dslCompiled).matchedEventUids, ['sec-hit-10']);

    const dkBatch = await dk.evaluateBatch([dkCompiled]);
    assert.deepEqual(dkBatch.matchesByRuleId[dkCompiled.ruleId], ['sec-hit-10']);
  } finally {
    sq.close();
    dk.close();
  }
});

test('omitLogsourcePredicates: true skips all logsource predicates and referenced columns across 6 dialects and 3 engines', async () => {
  const omitRegistry = createDefaultSchemaRegistry().extend({
    id: 'omit-logsource-v1',
    omitLogsourcePredicates: true,
  });

  const ruleYaml = `
title: Omit Logsource Predicates Rule
id: omit-ls-01
logsource:
  product: windows
  category: process_access
detection:
  sel:
    TargetImage|endswith: '\\lsass.exe'
  condition: sel
`;

  const sqCompiled = compileSigmaRule(ruleYaml, { targetDialect: 'sqlite', schemaRegistry: omitRegistry });
  const dkCompiled = compileSigmaRule(ruleYaml, { targetDialect: 'duckdb', schemaRegistry: omitRegistry });
  const dslCompiled = compileSigmaRule(ruleYaml, {
    targetDialect: 'opensearch_dsl',
    schemaRegistry: omitRegistry,
  });

  for (const res of [sqCompiled, dkCompiled, dslCompiled]) {
    assert.equal(res.valid, true, res.errors.join('; '));
    assert.deepEqual(res.referencedColumns, ['target_image']);
    assert.deepEqual(res.referencedFields, ['target_image']);
  }
  assert.equal(sqCompiled.sql.includes('logsource_product'), false);
  assert.equal(sqCompiled.sql.includes('logsource_category'), false);
  assert.equal(sqCompiled.sql.includes('event_code'), false);

  for (const plugin of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
    const res = compileSigmaRuleWithPlugin(ruleYaml, plugin, { schemaRegistry: omitRegistry });
    assert.equal(res.valid, true, res.errors.join('; '));
    assert.equal(res.query.includes('logsource_product'), false, res.query);
    assert.equal(res.query.includes('logsource_category'), false, res.query);
    assert.equal(res.query.includes('event_code'), false, res.query);
  }

  const events: OcsfEventRecord[] = [
    makeSyntheticEvent({
      event_uid: 'omit-ls-match-mismatch-meta',
      logsource_product: 'linux',
      logsource_category: 'file_event',
      event_code: '999',
      target_image: 'C:\\Windows\\System32\\lsass.exe',
    }),
    makeSyntheticEvent({
      event_uid: 'omit-ls-miss-target',
      logsource_product: 'windows',
      logsource_category: 'process_access',
      event_code: '10',
      target_image: 'C:\\Windows\\System32\\svchost.exe',
    }),
  ];

  const sq = new SqliteSigmaEngine({ schemaRegistry: omitRegistry });
  const dk = await DuckDbSigmaEngine.create({ threads: 1, schemaRegistry: omitRegistry });
  const dsl = new InMemoryOpenSearchDslEngine({ schemaRegistry: omitRegistry });
  try {
    sq.loadEvents(events);
    await dk.loadEvents(events);
    dsl.loadEvents(events);

    assert.deepEqual(sq.evaluateRule(sqCompiled).matchedEventUids, ['omit-ls-match-mismatch-meta']);
    assert.deepEqual((await dk.evaluateRule(dkCompiled)).matchedEventUids, [
      'omit-ls-match-mismatch-meta',
    ]);
    assert.deepEqual(dsl.evaluateRule(dslCompiled).matchedEventUids, [
      'omit-ls-match-mismatch-meta',
    ]);
    const dkBatch = await dk.evaluateBatch([dkCompiled]);
    assert.deepEqual(dkBatch.matchesByRuleId[dkCompiled.ruleId], ['omit-ls-match-mismatch-meta']);
  } finally {
    sq.close();
    dk.close();
  }
});
