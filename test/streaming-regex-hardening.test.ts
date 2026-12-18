// SPDX-License-Identifier: Apache-2.0
/**
 * Streaming Scale (255k rows), Multi-Byte UTF-8 NDJSON Chunking,
 * RE2 / Lucene Regex Compatibility Guards, and ReDoS Hardening Tests
 * for `@j-tech-sa/sigma`.
 */

import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import {
  assertPlainOcsfEventRecord,
  assertRegexEngineCompatibility,
  compileCidrPredicate,
  compileJsRegExp,
  compileSigmaRule,
  compileSigmaRuleToOpenSearchDsl,
  compileSigmaRuleToSql,
  compileSigmaRuleWithPlugin,
  DEFAULT_STREAM_BATCH_SIZE,
  defineSchemaProfile,
  DuckDbSigmaEngine,
  enrichOcsfEventExtendedFields,
  evaluateOpenSearchDslOnEvent,
  InMemoryOpenSearchDslEngine,
  inspectRegexCompatibility,
  isSigmaError,
  kqlDialectPlugin,
  LinearRegExp,
  type OcsfEventRecord,
  qradarAqlDialectPlugin,
  SIGMA_ERROR_CODES,
  SigmaSchemaRegistry,
  splunkSplDialectPlugin,
  SqliteSigmaEngine,
  translatePcreToLuceneRegexp,
} from '../src/index.js';
import {
  analyzeJsRegexSafety,
  compileLinearOrNativeRegExp,
} from '../src/core/linear-regex.js';
import { parseJsRegexAst } from '../src/core/regex/ast-parser.js';
import { SparseDfaTransCache } from '../src/core/regex/dfa-cache.js';
import { LazyDfaRunner } from '../src/core/regex/lazy-dfa.js';
import { capSipserTargets } from '../src/core/regex/literal-bridge.js';
import { buildMintermPartition, maskHasBothKinds } from '../src/core/regex/minterm.js';
import { buildNfa, fuseRuntimeAltOfClassAst, stripAstCaptures } from '../src/core/regex/nfa-compiler.js';
import { DFA_UNCOMPUTED, MAX_RUNTIME_NFA_STATES } from '../src/core/regex/types.js';

const FAST_GUARD_BUDGET_MS = process.env.CI ? 35 : 5;

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function makeOcsfEvent(overrides: OcsfEventRecord & { event_uid: string }): OcsfEventRecord {
  return {
    time: '2026-12-12T10:00:00Z',
    class_uid: 1007,
    category_uid: 1,
    severity_id: 2,
    source_dataset: 'streaming-unit',
    campaign_id: 'camp-stream',
    split: 'test',
    mitre_technique: 'T1059',
    event_code: '1',
    logsource_category: 'process_creation',
    logsource_product: 'windows',
    process_name: 'C:\\Windows\\System32\\svchost.exe',
    process_cmd_line: 'svchost.exe -k netsvcs',
    parent_process_name: 'C:\\Windows\\System32\\services.exe',
    parent_cmd_line: 'services.exe',
    original_file_name: 'svchost.exe',
    actor_user_name: 'SYSTEM',
    host_name: 'WS-STR-01',
    src_ip: '10.10.2.50',
    dst_ip: '192.168.50.25',
    dst_port: 443,
    dns_query: null,
    file_path: null,
    reg_key: null,
    reg_details: null,
    script_block: null,
    hashes: null,
    raw_message: 'Baseline host telemetry event',
    ...overrides,
  };
}

describe('J-Sigma @j-tech-sa/sigma Streaming Scale & Regex Hardening', () => {
  after(() => {
    for (const d of tempDirs) {
      fs.rmSync(d, { recursive: true, force: true });
    }
  });

  it('streams 255,000 NDJSON rows into DuckDbSigmaEngine and SqliteSigmaEngine under 512 MiB peak RSS', async (t) => {
    assert.equal(DEFAULT_STREAM_BATCH_SIZE, 4096);
    const workDir = makeTempDir('j-sigma-255k-');
    const ndjsonPath = path.join(workDir, 'events_255k.jsonl');
    const duckDbPath = path.join(workDir, 'nested', 'stream_255k.duckdb');
    const sqliteDbPath = path.join(workDir, 'nested', 'stream_255k.sqlite');

    const totalRows = 255_000;

    // Write 255k NDJSON rows with buffered string chunks so generator itself uses minimal memory and CPU
    const fd = fs.openSync(ndjsonPath, 'w', 0o600);
    try {
      let chunk = '';
      let inChunk = 0;
      for (let i = 0; i < totalRows; i += 1) {
        const isHit = i === 17 || i === 65_432 || i === 254_999;
        chunk += isHit
          ? `{"event_uid":"ev-stream-${i}","time":"2026-12-12T10:00:00Z","class_uid":1007,"category_uid":1,"severity_id":5,"logsource_category":"process_creation","logsource_product":"windows","process_name":"C:\\\\Windows\\\\Temp\\\\mimikatz_probe.exe","process_cmd_line":"mimikatz_probe.exe --sekurlsa","actor_user_name":"attacker_01","host_name":"WS-${i & 127}","dst_port":443}\n`
          : `{"event_uid":"ev-stream-${i}","time":"2026-12-12T10:00:00Z","class_uid":1007,"category_uid":1,"severity_id":1,"logsource_category":"process_creation","logsource_product":"windows","process_name":"C:\\\\Windows\\\\System32\\\\svchost.exe","process_cmd_line":"svchost.exe -k netsvcs","actor_user_name":"SYSTEM","host_name":"WS-${i & 127}","dst_port":443}\n`;
        inChunk += 1;
        if (inChunk >= 8192) {
          fs.writeSync(fd, chunk, null, 'utf8');
          chunk = '';
          inChunk = 0;
        }
      }
      if (inChunk > 0) {
        fs.writeSync(fd, chunk, null, 'utf8');
      }
    } finally {
      fs.closeSync(fd);
    }

    const probeRuleYaml = `
title: Streaming Scale Probe Detection
id: rule-stream-probe-01
logsource:
  category: process_creation
  product: windows
detection:
  sel:
    Image|endswith: '\\mimikatz_probe.exe'
    CommandLine|contains: '--sekurlsa'
  condition: sel
`;

    const rssLimitBytes = 512 * 1024 * 1024;
    let duckBatchCallbacks = 0;

    const duckEngine = await DuckDbSigmaEngine.create({ dbPath: duckDbPath, threads: 2 });
    try {
      const duckStreamRes = await duckEngine.loadFromNdjsonStream(ndjsonPath, {
        batchSize: 4096,
        onBatch: () => {
          duckBatchCallbacks += 1;
        },
      });
      assert.equal(duckStreamRes.loadedRows, totalRows);
      assert.equal(duckBatchCallbacks, Math.ceil(totalRows / 4096));
      assert.equal(duckStreamRes.batches, Math.ceil(totalRows / 4096));
      assert.ok(
        duckStreamRes.peakRssBytes < rssLimitBytes,
        `DuckDB stream peakRssBytes ${duckStreamRes.peakRssBytes} exceeded 512 MiB`,
      );
      t.diagnostic(
        `DuckDB 255k stream: loaded=${duckStreamRes.loadedRows}, batches=${duckStreamRes.batches}, peakRssMiB=${(duckStreamRes.peakRssBytes / (1024 * 1024)).toFixed(2)}, elapsedMs=${duckStreamRes.elapsedMs.toFixed(1)}`,
      );
      assert.equal(await duckEngine.countEvents(), totalRows);

      const duckCompiled = compileSigmaRuleToSql(probeRuleYaml, { dialect: 'duckdb' });
      assert.equal(duckCompiled.valid, true);
      const duckEval = await duckEngine.evaluateRule(duckCompiled);
      assert.deepEqual([...duckEval.matchedEventUids].sort(), [
        'ev-stream-17',
        'ev-stream-254999',
        'ev-stream-65432',
      ]);
    } finally {
      duckEngine.close();
    }

    const sqliteEngine = new SqliteSigmaEngine({ dbPath: sqliteDbPath });
    try {
      const sqliteStreamRes = await sqliteEngine.loadFromNdjsonStream(ndjsonPath, {
        batchSize: 4096,
      });
      assert.equal(sqliteStreamRes.loadedRows, totalRows);
      assert.equal(sqliteStreamRes.batches, Math.ceil(totalRows / 4096));
      assert.ok(
        sqliteStreamRes.peakRssBytes < rssLimitBytes,
        `SQLite stream peakRssBytes ${sqliteStreamRes.peakRssBytes} exceeded 512 MiB`,
      );
      t.diagnostic(
        `SQLite 255k stream: loaded=${sqliteStreamRes.loadedRows}, batches=${sqliteStreamRes.batches}, peakRssMiB=${(sqliteStreamRes.peakRssBytes / (1024 * 1024)).toFixed(2)}, elapsedMs=${sqliteStreamRes.elapsedMs.toFixed(1)}`,
      );
      assert.equal(sqliteEngine.countEvents(), totalRows);

      const sqliteCompiled = compileSigmaRuleToSql(probeRuleYaml, { dialect: 'sqlite' });
      assert.equal(sqliteCompiled.valid, true);
      const sqliteEval = sqliteEngine.evaluateRule(sqliteCompiled);
      assert.deepEqual([...sqliteEval.matchedEventUids].sort(), [
        'ev-stream-17',
        'ev-stream-254999',
        'ev-stream-65432',
      ]);
    } finally {
      sqliteEngine.close();
    }
  });

  it('handles sync 64 KiB Buffer loadFromNdjson with multi-byte UTF-8 boundary split cleanly', async () => {
    const workDir = makeTempDir('j-sigma-sync-utf8-');
    const ndjsonPath = path.join(workDir, 'multibyte.jsonl');

    // Pad past 64 KiB boundary with Arabic & em-dash UTF-8 sequences
    const fillerMsg = 'بيانات-سجل-الأمان—اختبار-'.repeat(12);
    const total = 450;
    const rows: string[] = [];
    for (let i = 0; i < total; i += 1) {
      rows.push(
        JSON.stringify(
          makeOcsfEvent({
            event_uid: `mb-${i}`,
            raw_message: `${fillerMsg}-${i}`,
          }),
        ),
      );
    }
    fs.writeFileSync(ndjsonPath, rows.join('\n') + '\n', 'utf8');
    assert.ok(fs.statSync(ndjsonPath).size > 128 * 1024);

    const sq = new SqliteSigmaEngine();
    const duck = await DuckDbSigmaEngine.create({ threads: 1 });
    try {
      const loaded = sq.loadFromNdjson(ndjsonPath);
      assert.equal(loaded, total);
      assert.equal(sq.countEvents(), total);

      const duckLoaded = await duck.loadFromNdjson(ndjsonPath);
      assert.equal(duckLoaded, total);
      assert.equal(await duck.countEvents(), total);

      // Verify maxLines early termination on stream loader
      const sqMax = new SqliteSigmaEngine();
      try {
        const maxRes = await sqMax.loadFromNdjsonStream(ndjsonPath, { maxLines: 50, batchSize: 16 });
        assert.equal(maxRes.loadedRows, 50);
        assert.equal(sqMax.countEvents(), 50);
      } finally {
        sqMax.close();
      }
    } finally {
      sq.close();
      duck.close();
    }
  });

  it('enforces RE2 (DuckDB) and Lucene (OpenSearch) regex guards while allowing inline flags and character classes', () => {
    const unsupportedBothPatterns = [
      '(?=foo)bar',
      '(?!foo)bar',
      '(?<=foo)bar',
      '(?<!foo)bar',
      '(abc)\\1',
      '(?<tok>abc)\\k<tok>',
      "(?<tok>abc)\\k'tok'",
      '(abc)\\g{1}',
      'a*+',
      'a++',
      'a?+',
      'a{1,3}+',
      '(?>abc)d',
      '(?(1)a|b)',
      '(?R)',
      '(?0)',
      '(?&sub)',
    ];

    for (const pat of unsupportedBothPatterns) {
      const report = inspectRegexCompatibility(pat);
      assert.equal(report.re2Compatible, false, `Expected !re2Compatible for ${pat}`);
      assert.equal(report.luceneCompatible, false, `Expected !luceneCompatible for ${pat}`);
      assert.throws(
        () => assertRegexEngineCompatibility(pat, 'duckdb'),
        /ERR_SIGMA_REGEX_UNSUPPORTED_RE2/,
      );
      assert.throws(
        () => assertRegexEngineCompatibility(pat, 'opensearch_dsl'),
        /ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE/,
      );
      assert.throws(
        () => translatePcreToLuceneRegexp(pat, []),
        /ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE/,
      );
    }

    // \b and \B: allowed on DuckDB (RE2), rejected on OpenSearch (Lucene)
    for (const wbPat of ['\\bwhoami\\b', '\\Badmin\\B', '(?i)\\bcmd\\.exe\\b']) {
      const rep = inspectRegexCompatibility(wbPat);
      assert.equal(rep.re2Compatible, true, `Expected RE2 compatible for ${wbPat}`);
      assert.equal(rep.luceneCompatible, false, `Expected Lucene incompatible for ${wbPat}`);
      assert.doesNotThrow(() => assertRegexEngineCompatibility(wbPat, 'duckdb'));
      assert.throws(
        () => assertRegexEngineCompatibility(wbPat, 'opensearch_dsl'),
        /ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE/,
      );
      assert.throws(
        () => translatePcreToLuceneRegexp(wbPat, []),
        /ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE/,
      );
    }

    // Leading inline flags (?i), (?is), (?-i) and char classes [?!*+], []?!], [^]?!], escaped \(?=)
    const compatibleEverywhere = [
      '(?i)^powershell\\.exe$',
      '(?is)line1.*line2',
      '(?-i)CaseSensitive',
      '^[?!*+]+$',
      '^[]?!*+]+$',
      '^[^]?!*+]+$',
      '\\(?=literal\\)',
      'literal\\*+end',
    ];
    for (const okPat of compatibleEverywhere) {
      const rep = inspectRegexCompatibility(okPat);
      assert.equal(rep.re2Compatible, true, `Unexpected RE2 failure for ${okPat}`);
      assert.equal(rep.luceneCompatible, true, `Unexpected Lucene failure for ${okPat}`);
      assert.equal(rep.issues.length, 0, `Unexpected issues for ${okPat}`);
    }

    // Escaped backslash before real lookahead MUST still be caught
    assert.throws(
      () => assertRegexEngineCompatibility('\\\\(?=lookahead)x', 'duckdb'),
      /ERR_SIGMA_REGEX_UNSUPPORTED_RE2/,
    );

    // Integration via compileSigmaRule across all 3 dialects
    const wbRuleYaml = `
title: Word Boundary Regex Rule
id: rule-re-wb-01
logsource:
  category: process_creation
  product: windows
detection:
  sel:
    CommandLine|re|i: '\\bwhoami\\b'
  condition: sel
`;
    const wbSq = compileSigmaRule(wbRuleYaml, { targetDialect: 'sqlite' });
    assert.equal(wbSq.valid, true);
    assert.ok((wbSq.regexCompatibilityWarnings?.length ?? 0) > 0);
    assert.equal(
      compileSigmaRule(wbRuleYaml, { targetDialect: 'sqlite', strictRegexCompatibility: true })
        .valid,
      false,
    );
    assert.equal(compileSigmaRule(wbRuleYaml, { targetDialect: 'duckdb' }).valid, true);
    const wbDsl = compileSigmaRule(wbRuleYaml, { targetDialect: 'opensearch_dsl' });
    assert.equal(wbDsl.valid, false);
    assert.match(wbDsl.errors[0] ?? '', /ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE/);
  });

  it('compiles and matches expanded Linux/ECS/Windows OCSF field and logsource aliases across all 3 dialects', async () => {
    const aliasEvents: OcsfEventRecord[] = [
      makeOcsfEvent({
        event_uid: 'alias-linux-1',
        logsource_product: 'linux',
        logsource_category: 'process_creation',
        process_name: '/usr/bin/python3',
        process_cmd_line: 'python3 -c import os',
        parent_process_name: '/bin/bash',
        parent_cmd_line: 'bash -l',
        actor_user_name: 'www-data',
        host_name: 'edge-lin-01',
        src_ip: '10.99.1.5',
        dst_ip: '198.51.100.44',
        dst_port: 8443,
        file_path: '/tmp/drop.sh',
        hashes: 'SHA256=deadbeef1234',
        event_code: '59',
        raw_message: 'auditd SYSCALL execve',
      }),
      makeOcsfEvent({
        event_uid: 'alias-dns-1',
        logsource_product: 'windows',
        logsource_category: 'dns_query',
        dns_query: 'c2.bad.example',
        reg_key: 'HKCU\\Software\\Test',
        reg_details: 'enabled',
      }),
    ];

    const linuxRule = `
title: Linux ECS Alias Rule
id: rule-alias-linux-01
logsource:
  category: process_creation
  product: linux
detection:
  sel:
    exe|endswith: '/python3'
    proctitle|contains: '-c import'
    parent.name|endswith: '/bash'
    parent.command_line|startswith: 'bash'
    user.name: 'www-data'
    host.hostname: 'edge-lin-01'
    source.ip: '10.99.1.5'
    destination.ip: '198.51.100.44'
    destination.port: 8443
    file.path: '/tmp/drop.sh'
    file.hash.sha256|contains: 'deadbeef'
    event.code: '59'
    event.original|contains: 'execve'
  condition: sel
`;

    const dnsAliasRule = `
title: DNS Request Alias Rule
id: rule-alias-dns-01
logsource:
  category: dns_request
  product: windows
detection:
  sel:
    dns.question.name: 'c2.bad.example'
    registry.key|contains: 'Software\\Test'
    registry.data.strings: 'enabled'
  condition: sel
`;

    const sq = new SqliteSigmaEngine();
    const duck = await DuckDbSigmaEngine.create({ threads: 1 });
    const dsl = new InMemoryOpenSearchDslEngine();
    sq.loadEvents(aliasEvents);
    await duck.loadEvents(aliasEvents);
    dsl.loadEvents(aliasEvents);

    try {
      for (const [yaml, expectedUid] of [
        [linuxRule, 'alias-linux-1'],
        [dnsAliasRule, 'alias-dns-1'],
      ] as const) {
        const s = compileSigmaRuleToSql(yaml, { dialect: 'sqlite' });
        const d = compileSigmaRuleToSql(yaml, { dialect: 'duckdb' });
        const o = compileSigmaRuleToOpenSearchDsl(yaml);
        assert.equal(s.valid, true, s.errors.join('; '));
        assert.equal(d.valid, true, d.errors.join('; '));
        assert.equal(o.valid, true, o.errors.join('; '));
        assert.deepEqual(sq.evaluateRule(s).matchedEventUids, [expectedUid]);
        assert.deepEqual((await duck.evaluateRule(d)).matchedEventUids, [expectedUid]);
        assert.deepEqual(dsl.evaluateRule(o).matchedEventUids, [expectedUid]);
      }
    } finally {
      sq.close();
      duck.close();
    }
  });

  it('rejects ReDoS patterns (>1000 length, nested quantifiers, ambiguous alternations) while preserving SigmaHQ regexes', () => {
    const redosPatterns = [
      'a'.repeat(1001),
      '(a+)+',
      '([a-zA-Z]+)*',
      '(.*)+',
      '(.*)*',
      '(.+)+',
      '(a+){1,}',
      '([a-z]+\\s*){2,}',
      '(a|aa)+',
      '(a|a?)+',
      '(a|ab)+',
      '(\\w|\\d)+',
      '((a+)b)+',
      '^(?:a+)+$',
    ];
    for (const pat of redosPatterns) {
      assert.throws(
        () => compileJsRegExp(pat),
        /ERR_SIGMA_REGEX_REDOS_REJECTED/,
        `Expected ERR_SIGMA_REGEX_REDOS_REJECTED for ${pat.slice(0, 48)}`,
      );
      const res = compileSigmaRule(
        `
title: ReDoS Guard Rule
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    CommandLine|re: ${JSON.stringify(pat)}
  condition: sel
`,
        { targetDialect: 'sqlite' },
      );
      assert.equal(res.valid, false);
      assert.match(res.errors[0] ?? '', /ERR_SIGMA_REGEX_REDOS_REJECTED/);
    }

    // Legitimate complex SigmaHQ regexes must still compile cleanly
    const validSigmaHqRegexes = [
      'cmd.{0,5}(?:/c|/r)(?:\\s|)"set\\s[a-zA-Z]{3,6}.*(?:\\{\\d\\}){1,}\\\\"\\s+?-f[^)]*\\).*"',
      '(.){200,}',
      'https?://(?:(?:25[0-5]|(?:2[0-4]|1\\d|[1-9])?\\d)(?:\\.|\\b)){4}',
      '(?:[Pp]rogram[Dd]ata|%(?:[Ll]ocal)?[Aa]pp[Dd]ata%|\\\\[Aa]pp[Dd]ata\\\\(?:[Ll]ocal(?:[Ll]ow)?|[Rr]oaming))\\\\[^\\\\]{1,256}$',
      '-(W|R)\\s?(\\s|"|\')([0-9a-fA-F]{2}\\s?){2,20}(\\s|"|\')',
    ];
    for (const okPat of validSigmaHqRegexes) {
      assert.doesNotThrow(() => compileJsRegExp(okPat), `Unexpected ReDoS reject on SigmaHQ pattern: ${okPat}`);
    }
  });

  it('prunes empty logsource partitions and scales DuckDB across >= 50k events identically to SQLite', async () => {
    const procYaml = `
title: Duck Proc Match
id: duck-proc-01
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    CommandLine|contains: 'invoke-mimikatz'
  condition: sel
`;
    const emptyCategoryYaml = `
title: Unused Registry Partition
id: duck-reg-empty-01
logsource:
  product: windows
  category: registry_set
detection:
  sel:
    TargetObject|contains: 'RunOnce'
  condition: sel
`;
    const procIntYaml = `
title: Duck Mixed Numeric And Wildcard Chunk Partner
id: duck-proc-int-02
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    DestinationPort: 443
    Image|endswith: '\\cmd.exe'
    CommandLine|contains: 'invoke-mimikatz'
  condition: sel
`;

    const procRule = compileSigmaRule(procYaml, { targetDialect: 'duckdb' });
    const procIntRule = compileSigmaRule(procIntYaml, { targetDialect: 'duckdb' });
    const emptyCategoryRule = compileSigmaRule(emptyCategoryYaml, { targetDialect: 'duckdb' });
    const procRuleSq = compileSigmaRule(procYaml, { targetDialect: 'sqlite' });
    const procIntRuleSq = compileSigmaRule(procIntYaml, { targetDialect: 'sqlite' });
    const regRuleSq = compileSigmaRule(emptyCategoryYaml, { targetDialect: 'sqlite' });

    // Generate 52,000 events (>= 50_000 threshold triggers multi-connection parallel DuckDB chunking)
    const rows = new Array<OcsfEventRecord>(52_000);
    for (let i = 0; i < 52_000; i += 1) {
      const isHit = i === 1234 || i === 49_999;
      rows[i] = {
        event_uid: `scale-${i}`,
        time: '2026-12-12T10:00:00Z',
        class_uid: 1007,
        category_uid: 1,
        severity_id: 2,
        logsource_category: 'process_creation',
        logsource_product: 'windows',
        process_name: 'C:\\Windows\\System32\\cmd.exe',
        process_cmd_line: isHit ? 'powershell.exe invoke-mimikatz' : `cmd.exe /c echo ${i}`,
        actor_user_name: 'alice',
        host_name: 'WS-SCALE-01',
        dst_port: 443,
      };
    }

    const sq = new SqliteSigmaEngine();
    const dk = await DuckDbSigmaEngine.create({ threads: 4 });
    try {
      await dk.loadEvents(rows);
      const dkBatchPromise = dk.evaluateBatch([procRule, procIntRule, emptyCategoryRule]);
      sq.loadEvents(rows);
      const sqRes = sq.evaluateBatch([procRuleSq, procIntRuleSq, regRuleSq]);
      const dkRes = await dkBatchPromise;

      assert.deepEqual([...(dkRes.matchesByRuleId['duck-proc-01'] ?? [])].sort(), [
        'scale-1234',
        'scale-49999',
      ]);
      assert.deepEqual(
        [...(dkRes.matchesByRuleId['duck-proc-01'] ?? [])].sort(),
        [...(sqRes.matchesByRuleId['duck-proc-01'] ?? [])].sort(),
      );
      assert.deepEqual(
        [...(dkRes.matchesByRuleId['duck-proc-int-02'] ?? [])].sort(),
        ['scale-1234', 'scale-49999'],
      );
      assert.deepEqual(
        [...(sqRes.matchesByRuleId['duck-proc-int-02'] ?? [])].sort(),
        ['scale-1234', 'scale-49999'],
      );
      assert.equal(dkRes.matchesByRuleId['duck-reg-empty-01']?.length ?? 0, 0);
      assert.equal(dkRes.totalRules, 3);
    } finally {
      sq.close();
      dk.close();
    }
  });

  it('rejects DuckDB ancestor symlinks on deep non-existent paths, DB/sidecar symlinks, invalid paths, :memory:, and bad memoryLimit', async () => {
    const workDir = makeTempDir('j-sigma-duck-fs-');
    const realRoot = path.join(workDir, 'real-root');
    const existingSub = path.join(realRoot, 'existing');
    fs.mkdirSync(existingSub, { recursive: true });
    const symAncestor = path.join(workDir, 'sym-ancestor');
    fs.symlinkSync(realRoot, symAncestor, 'dir');

    // Deep non-existent nested path under symlinked ancestor
    const missingNested = path.join(symAncestor, 'existing', 'missing');
    await assert.rejects(
      () => DuckDbSigmaEngine.create({ dbPath: path.join(missingNested, 'db.duckdb') }),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_DUCKDB_PARENT_SYMLINK),
    );
    assert.equal(fs.existsSync(path.join(existingSub, 'missing')), false);

    // Direct DB symlink
    const realTarget = path.join(workDir, 'real-target.duckdb');
    fs.writeFileSync(realTarget, '');
    const dbLink = path.join(workDir, 'linked.duckdb');
    fs.symlinkSync(realTarget, dbLink, 'file');
    await assert.rejects(
      () => DuckDbSigmaEngine.create({ dbPath: dbLink }),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_DUCKDB_DB_SYMLINK),
    );

    // Sidecar .wal and .tmp symlinks
    const sidecarBase = path.join(workDir, 'sidecar-test.duckdb');
    fs.symlinkSync(realTarget, `${sidecarBase}.wal`, 'file');
    await assert.rejects(
      () => DuckDbSigmaEngine.create({ dbPath: sidecarBase }),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_DUCKDB_DB_SYMLINK),
    );
    fs.unlinkSync(`${sidecarBase}.wal`);

    fs.symlinkSync(realTarget, `${sidecarBase}.tmp`, 'file');
    await assert.rejects(
      () => DuckDbSigmaEngine.create({ dbPath: sidecarBase }),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_DUCKDB_DB_SYMLINK),
    );
    fs.unlinkSync(`${sidecarBase}.tmp`);

    // Invalid paths
    for (const badPath of ['file:evil.duckdb', 'bad\0path.duckdb', '', '   ']) {
      await assert.rejects(
        () => DuckDbSigmaEngine.create({ dbPath: badPath }),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_DUCKDB_PATH_INVALID),
      );
    }

    // Explicit :memory: opt-in
    await assert.rejects(
      () => DuckDbSigmaEngine.create({ dbPath: ':memory:' }),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_IN_MEMORY_REQUIRES_OPT_IN),
    );
    const optInMem = await DuckDbSigmaEngine.create({ dbPath: ':memory:', allowInMemory: true });
    optInMem.close();

    // Invalid memoryLimit
    for (const badLimit of ['', '256', 'abcMB', '-10MB', '256TB']) {
      await assert.rejects(
        () => DuckDbSigmaEngine.create({ memoryLimit: badLimit }),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_DUCKDB_INVALID_MEMORY_LIMIT),
      );
    }
    const validMem = await DuckDbSigmaEngine.create({ memoryLimit: '128MiB', threads: 1 });
    validMem.close();
  });

  it('rejects SQLite ancestor/parent symlinks, direct DB/sidecar (-wal, -shm, -journal) symlinks, and invalid paths', () => {
    const workDir = makeTempDir('j-sigma-sqlite-fs-');
    const realRoot = path.join(workDir, 'real-root');
    const existingSub = path.join(realRoot, 'existing');
    fs.mkdirSync(existingSub, { recursive: true });
    const symAncestor = path.join(workDir, 'sym-ancestor');
    fs.symlinkSync(realRoot, symAncestor, 'dir');

    // Deep non-existent nested path under symlinked ancestor
    assert.throws(
      () => new SqliteSigmaEngine({ dbPath: path.join(symAncestor, 'existing', 'missing', 'db.sqlite') }),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_PARENT_SYMLINK),
    );
    assert.equal(fs.existsSync(path.join(existingSub, 'missing')), false);

    // Direct parent symlink
    assert.throws(
      () => new SqliteSigmaEngine({ dbPath: path.join(symAncestor, 'direct.sqlite') }),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_PARENT_SYMLINK),
    );

    // Direct DB symlink
    const realTarget = path.join(workDir, 'real-target.sqlite');
    fs.writeFileSync(realTarget, '');
    const dbLink = path.join(workDir, 'linked.sqlite');
    fs.symlinkSync(realTarget, dbLink, 'file');
    assert.throws(
      () => new SqliteSigmaEngine({ dbPath: dbLink }),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_DB_SYMLINK),
    );

    // Sidecar symlinks (-wal, -shm, -journal)
    const sidecarBase = path.join(workDir, 'sidecar.sqlite');
    for (const suffix of ['-wal', '-shm', '-journal'] as const) {
      fs.symlinkSync(realTarget, `${sidecarBase}${suffix}`, 'file');
      assert.throws(
        () => new SqliteSigmaEngine({ dbPath: sidecarBase }),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_DB_SYMLINK),
      );
      fs.unlinkSync(`${sidecarBase}${suffix}`);
    }

    // Invalid dbPath strings
    for (const badPath of [
      '',
      '   ',
      'file:evil.sqlite',
      'bad\0.sqlite',
      'local.sqlite?mode=memory',
      'local.sqlite?MODE=MEMORY',
    ]) {
      assert.throws(
        () => new SqliteSigmaEngine({ dbPath: badPath }),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_INVALID_DB_PATH),
      );
    }
  });

  it('hardens DuckDbSigmaEngine.loadFromSqlite() against symlinks, invalid paths, and missing files while preserving rows', async () => {
    const workDir = makeTempDir('j-sigma-load-sqlite-');
    const realDir = path.join(workDir, 'real');
    fs.mkdirSync(realDir, { recursive: true });
    const validSqlitePath = path.join(realDir, 'valid.sqlite');

    const sqSeed = new SqliteSigmaEngine({ dbPath: validSqlitePath });
    sqSeed.loadEvents([
      makeOcsfEvent({ event_uid: 'sq-1', process_cmd_line: 'cmd.exe /c alpha', unmapped: { HasFullTrust: 'true' } }),
      makeOcsfEvent({ event_uid: 'sq-2', process_cmd_line: 'cmd.exe /c beta', dst_port: 8443 }),
    ]);
    sqSeed.close();

    const symDir = path.join(workDir, 'sym-dir');
    fs.symlinkSync(realDir, symDir, 'dir');
    const symDb = path.join(workDir, 'link.sqlite');
    fs.symlinkSync(validSqlitePath, symDb, 'file');

    const duck = await DuckDbSigmaEngine.create({ threads: 1 });
    try {
      for (const badPath of [
        ':memory:',
        ':MEMORY:',
        ':Memory:',
        ' :MeMoRy: ',
        'file:valid.sqlite',
        'bad\0.sqlite',
        path.join(realDir, 'missing.sqlite'),
      ]) {
        await assert.rejects(
          () => duck.loadFromSqlite(badPath),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_INVALID_DB_PATH),
        );
      }

      await assert.rejects(
        () => duck.loadFromSqlite(path.join(symDir, 'valid.sqlite')),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_PARENT_SYMLINK),
      );

      await assert.rejects(
        () => duck.loadFromSqlite(symDb),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_DB_SYMLINK),
      );

      for (const suffix of ['-wal', '-shm'] as const) {
        fs.symlinkSync(validSqlitePath, `${validSqlitePath}${suffix}`, 'file');
        await assert.rejects(
          () => duck.loadFromSqlite(validSqlitePath),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_DB_SYMLINK),
        );
        fs.unlinkSync(`${validSqlitePath}${suffix}`);
      }

      const loaded = await duck.loadFromSqlite(validSqlitePath);
      assert.equal(loaded, 2);
      assert.equal(await duck.countEvents(), 2);

      const compiled = compileSigmaRuleToSql(
        `
title: Loaded From SQLite Check
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    HasFullTrust: 'true'
  condition: sel
`,
        { dialect: 'duckdb' },
      );
      assert.deepEqual((await duck.evaluateRule(compiled)).matchedEventUids, ['sq-1']);
    } finally {
      duck.close();
    }
  });

  it('handles case-insensitive /^:memory:$/i opt-in across SqliteSigmaEngine and DuckDbSigmaEngine without disk side effects', async () => {
    for (const memVariant of [':MEMORY:', ':Memory:', ' :MeMoRy: ']) {
      assert.throws(
        () => new SqliteSigmaEngine({ dbPath: memVariant }),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_IN_MEMORY_REQUIRES_OPT_IN),
      );
      await assert.rejects(
        () => DuckDbSigmaEngine.create({ dbPath: memVariant, threads: 1 }),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_IN_MEMORY_REQUIRES_OPT_IN),
      );

      const sqMem = new SqliteSigmaEngine({ dbPath: memVariant, allowInMemory: true });
      const dkMem = await DuckDbSigmaEngine.create({
        dbPath: memVariant,
        allowInMemory: true,
        threads: 1,
      });
      try {
        assert.equal(dkMem.getDbPath(), ':memory:');
        sqMem.loadEvents([makeOcsfEvent({ event_uid: 'ci-mem-1', actor_user_name: 'ci_mem_user' })]);
        await dkMem.loadEvents([
          makeOcsfEvent({ event_uid: 'ci-mem-1', actor_user_name: 'ci_mem_user' }),
        ]);
        assert.equal(sqMem.countEvents(), 1);
        assert.equal(await dkMem.countEvents(), 1);
        assert.equal(fs.existsSync(memVariant), false);
        assert.equal(fs.existsSync(memVariant.trim()), false);
      } finally {
        sqMem.close();
        dkMem.close();
      }
    }
  });

  it('enforces DuckDB enable_external_access=false and disabled extension flags while preserving JSON, batch eval, prune, and reopen', async () => {
    const workDir = makeTempDir('j-sigma-duck-ext-');
    const persistDbPath = path.join(workDir, 'hardened.duckdb');
    const csvPath = path.join(workDir, 'probe.csv');
    const otherDbPath = path.join(workDir, 'other.duckdb');
    fs.writeFileSync(csvPath, 'a,b\n1,2\n', 'utf8');

    const otherEngine = await DuckDbSigmaEngine.create({ dbPath: otherDbPath, threads: 1 });
    otherEngine.close();

    const capturedCreateOpts: Array<Record<string, string> | undefined> = [];
    const capturedConnections: Array<{ run: (sql: string) => Promise<unknown>; runAndReadAll: (sql: string) => Promise<{ getRowObjects: () => Array<Record<string, unknown>> }> }> = [];

    const realDuckMod = await import('@duckdb/node-api');
    const wrappedModuleLoader = async () => ({
      ...realDuckMod,
      DuckDBInstance: {
        ...realDuckMod.DuckDBInstance,
        create: async (dbPathArg?: string, optionsArg?: Record<string, string>) => {
          capturedCreateOpts.push(optionsArg);
          const inst = await realDuckMod.DuckDBInstance.create(dbPathArg, optionsArg);
          const origConnect = inst.connect.bind(inst);
          inst.connect = async () => {
            const conn = await origConnect();
            capturedConnections.push(conn);
            return conn;
          };
          return inst;
        },
      } as unknown as typeof realDuckMod.DuckDBInstance,
    });

    const engine = await DuckDbSigmaEngine.create({
      dbPath: persistDbPath,
      threads: 1,
      moduleLoader: wrappedModuleLoader,
    });

    try {
      assert.equal(capturedCreateOpts.length, 1);
      assert.equal(capturedCreateOpts[0]?.['autoinstall_known_extensions'], 'false');
      assert.equal(capturedCreateOpts[0]?.['autoload_known_extensions'], 'false');
      assert.equal(capturedCreateOpts[0]?.['allow_community_extensions'], 'false');
      assert.ok(capturedConnections.length >= 1);

      const conn = capturedConnections[0]!;
      const settingsRes = await conn.runAndReadAll(
        "SELECT value FROM duckdb_settings() WHERE name = 'enable_external_access'",
      );
      const extVal = settingsRes.getRowObjects()[0]?.['value'];
      assert.equal(String(extVal), 'false');

      await assert.rejects(() => conn.run(`SELECT * FROM read_csv_auto('${csvPath.replace(/'/g, "''")}')`));
      await assert.rejects(() => conn.run(`ATTACH '${otherDbPath.replace(/'/g, "''")}' AS ext_db`));

      await engine.loadEvents([
        makeOcsfEvent({
          event_uid: 'ext-old',
          time: '2026-12-14T08:00:00Z',
          unmapped: { HasFullTrust: 'true' },
        }),
        makeOcsfEvent({
          event_uid: 'ext-new',
          time: '2026-12-14T10:04:30Z',
          unmapped: { HasFullTrust: 'true' },
        }),
      ]);

      const unmappedRule = compileSigmaRule(
        `
title: Unmapped JSON Extract Check
id: duck-unmapped-json-01
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    HasFullTrust: 'true'
  condition: sel
`,
        { targetDialect: 'duckdb' },
      );
      const batchBefore = await engine.evaluateBatch([unmappedRule]);
      assert.deepEqual([...(batchBefore.matchesByRuleId['duck-unmapped-json-01'] ?? [])].sort(), [
        'ext-new',
        'ext-old',
      ]);

      const pruned = await engine.pruneRollingWindow({
        maxAgeSeconds: 120,
        referenceTimeIso: '2026-12-14T10:05:00Z',
      });
      assert.equal(pruned.prunedByAge, 1);
      assert.equal(pruned.afterCount, 1);
    } finally {
      engine.close();
    }

    // Reopen persistent DB and verify surviving row + unmapped JSON query still work
    const reopened = await DuckDbSigmaEngine.create({ dbPath: persistDbPath, threads: 1 });
    try {
      assert.equal(await reopened.countEvents(), 1);
      const compiled = compileSigmaRule(
        `
title: Reopen Unmapped Check
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    HasFullTrust: 'true'
  condition: sel
`,
        { targetDialect: 'duckdb' },
      );
      assert.deepEqual((await reopened.evaluateRule(compiled)).matchedEventUids, ['ext-new']);
    } finally {
      reopened.close();
    }
  });

  it('enforces SqliteSigmaEngine & DuckDbSigmaEngine pruneRollingWindow parity, bounds, tie-breaking, and NDJSON streaming', async () => {
    assert.equal(
      SIGMA_ERROR_CODES.ERR_SIGMA_ROLLING_WINDOW_UNSUPPORTED,
      'ERR_SIGMA_ROLLING_WINDOW_UNSUPPORTED',
    );
    assert.equal(Object.keys(SIGMA_ERROR_CODES).length, 56);

    const workDir = makeTempDir('j-sigma-rolling-');
    const ndjsonPath = path.join(workDir, 'rolling.jsonl');
    const lines = [
      JSON.stringify(makeOcsfEvent({ event_uid: 'rw-1', time: '2026-12-14T09:00:00Z' })),
      JSON.stringify(makeOcsfEvent({ event_uid: 'rw-2', time: '2026-12-14T10:03:30Z' })),
      JSON.stringify(makeOcsfEvent({ event_uid: 'rw-3', time: '2026-12-14T10:04:00Z' })),
      JSON.stringify(makeOcsfEvent({ event_uid: 'rw-4', time: '2026-12-14T10:04:30Z' })),
    ];
    fs.writeFileSync(ndjsonPath, `${lines.join('\n')}\n`, 'utf8');

    const probeRuleSq = compileSigmaRule(
      `
title: Rolling Window Survivor Probe
id: rw-survivor-probe
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    User: SYSTEM
  condition: sel
`,
      { targetDialect: 'sqlite' },
    );
    const probeRuleDk = compileSigmaRule(
      `
title: Rolling Window Survivor Probe
id: rw-survivor-probe
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    User: SYSTEM
  condition: sel
`,
      { targetDialect: 'duckdb' },
    );
    assert.equal(probeRuleSq.valid, true);
    assert.equal(probeRuleDk.valid, true);

    const sq = new SqliteSigmaEngine();
    const dk = await DuckDbSigmaEngine.create({ threads: 1 });
    try {
      for (const invalidOpts of [
        { maxAgeSeconds: -1 },
        { maxAgeSeconds: Number.NaN },
        { maxRows: -1 },
        { maxRows: 2.5 },
      ]) {
        assert.throws(
          () => sq.pruneRollingWindow(invalidOpts),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_INVALID_ROLLING_WINDOW),
        );
        await assert.rejects(
          () => dk.pruneRollingWindow(invalidOpts),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_INVALID_ROLLING_WINDOW),
        );
        await assert.rejects(
          () => sq.loadFromNdjsonStream(ndjsonPath, { rollingWindow: invalidOpts }),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_INVALID_ROLLING_WINDOW),
        );
      }

      assert.throws(
        () => sq.pruneRollingWindow({ maxAgeSeconds: 60, referenceTimeIso: 'not-an-iso-timestamp' }),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_INVALID_REFERENCE_TIME),
      );
      await assert.rejects(
        () => dk.pruneRollingWindow({ maxAgeSeconds: 60, referenceTimeIso: 'not-an-iso-timestamp' }),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_INVALID_REFERENCE_TIME),
      );
      await assert.rejects(
        () =>
          sq.loadFromNdjsonStream(ndjsonPath, {
            rollingWindow: { maxAgeSeconds: 60, referenceTimeIso: 'not-an-iso-timestamp' },
          }),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_INVALID_REFERENCE_TIME),
      );
      assert.equal(sq.countEvents(), 0);

      const rollingOpts = {
        maxAgeSeconds: 180,
        maxRows: 2,
        referenceTimeIso: '2026-12-14T10:05:00Z',
      };
      const sqStreamRes = await sq.loadFromNdjsonStream(ndjsonPath, { rollingWindow: rollingOpts });
      const dkStreamRes = await dk.loadFromNdjsonStream(ndjsonPath, { rollingWindow: rollingOpts });
      assert.equal(sqStreamRes.loadedRows, 4);
      assert.equal(sqStreamRes.prunedRows, 2);
      assert.equal(dkStreamRes.loadedRows, 4);
      assert.equal(dkStreamRes.prunedRows, 2);
      assert.equal(sq.countEvents(), 2);
      assert.equal(await dk.countEvents(), 2);

      const sqSurvivors = [...sq.evaluateRule(probeRuleSq).matchedEventUids].sort();
      const dkSurvivors = [...(await dk.evaluateRule(probeRuleDk)).matchedEventUids].sort();
      assert.deepEqual(sqSurvivors, ['rw-3', 'rw-4']);
      assert.deepEqual(dkSurvivors, ['rw-3', 'rw-4']);
    } finally {
      sq.close();
      dk.close();
    }

    // Subsecond, timezone offset, null/invalid timestamp, and event_uid/rowid tie-breaking parity
    const parityEvents: OcsfEventRecord[] = [
      makeOcsfEvent({ event_uid: 'rw-old-z', time: '2026-12-14T09:59:59.999Z' }),
      makeOcsfEvent({ event_uid: 'rw-tz-old', time: '2026-12-14T13:01:59+03:00' }),
      makeOcsfEvent({ event_uid: 'rw-tz-keep', time: '2026-12-14T13:02:00+03:00' }),
      makeOcsfEvent({ event_uid: 'rw-subsec-a', time: '2026-12-14T10:04:00.100Z' }),
      makeOcsfEvent({ event_uid: 'rw-subsec-b', time: '2026-12-14T10:04:00.500Z' }),
      makeOcsfEvent({ event_uid: 'rw-tie-1', time: '2026-12-14T10:04:30.000Z' }),
      makeOcsfEvent({ event_uid: 'rw-tie-2', time: '2026-12-14T10:04:30.000Z' }),
      makeOcsfEvent({ event_uid: 'rw-null-ts', time: null }),
      makeOcsfEvent({ event_uid: 'rw-bad-ts', time: 'invalid-timestamp' }),
    ];

    const sqParity = new SqliteSigmaEngine();
    const dkParity = await DuckDbSigmaEngine.create({ threads: 1 });
    try {
      sqParity.loadEvents(parityEvents);
      await dkParity.loadEvents(parityEvents);

      const sqAgeRes = sqParity.pruneRollingWindow({
        maxAgeSeconds: 180,
        referenceTimeIso: '2026-12-14T10:05:00Z',
      });
      const dkAgeRes = await dkParity.pruneRollingWindow({
        maxAgeSeconds: 180,
        referenceTimeIso: '2026-12-14T10:05:00Z',
      });
      assert.deepEqual(sqAgeRes, dkAgeRes);
      assert.equal(sqAgeRes.beforeCount, 9);
      assert.equal(sqAgeRes.prunedByAge, 2);
      assert.equal(sqAgeRes.prunedByMaxRows, 0);
      assert.equal(sqAgeRes.afterCount, 7);

      const sqRowsRes = sqParity.pruneRollingWindow({ maxRows: 4 });
      const dkRowsRes = await dkParity.pruneRollingWindow({ maxRows: 4 });
      assert.deepEqual(sqRowsRes, dkRowsRes);
      assert.equal(sqRowsRes.beforeCount, 7);
      assert.equal(sqRowsRes.prunedByMaxRows, 3);
      assert.equal(sqRowsRes.afterCount, 4);

      const sqRemaining = [...sqParity.evaluateRule(probeRuleSq).matchedEventUids].sort();
      const dkRemaining = [...(await dkParity.evaluateRule(probeRuleDk)).matchedEventUids].sort();
      const expectedTop4 = ['rw-subsec-a', 'rw-subsec-b', 'rw-tie-1', 'rw-tie-2'];
      assert.deepEqual(sqRemaining, expectedTop4);
      assert.deepEqual(dkRemaining, expectedTop4);
    } finally {
      sqParity.close();
      dkParity.close();
    }

    // Identical time + event_uid breaks ties by rowid DESC identically on SQLite and DuckDB
    const rowidTieEvents: OcsfEventRecord[] = [
      makeOcsfEvent({ event_uid: 'same-uid', time: '2026-12-14T10:04:30Z', process_cmd_line: 'first-row' }),
      makeOcsfEvent({ event_uid: 'same-uid', time: '2026-12-14T10:04:30Z', process_cmd_line: 'second-row' }),
    ];
    const sqRowidTie = new SqliteSigmaEngine();
    const dkRowidTie = await DuckDbSigmaEngine.create({ threads: 1 });
    try {
      sqRowidTie.loadEvents(rowidTieEvents);
      await dkRowidTie.loadEvents(rowidTieEvents);
      assert.equal(sqRowidTie.pruneRollingWindow({ maxRows: 1 }).prunedByMaxRows, 1);
      assert.equal((await dkRowidTie.pruneRollingWindow({ maxRows: 1 })).prunedByMaxRows, 1);
      assert.equal(sqRowidTie.evaluateRule(probeRuleSq).rows[0]?.['process_cmd_line'], 'second-row');
      assert.equal(
        (await dkRowidTie.evaluateRule(probeRuleDk)).rows[0]?.['process_cmd_line'],
        'second-row',
      );
    } finally {
      sqRowidTie.close();
      dkRowidTie.close();
    }

    // Minimal schema without time/event_uid columns still supports SqliteSigmaEngine.pruneRollingWindow() via rowid DESC
    const minReg = new SigmaSchemaRegistry(
      defineSchemaProfile({
        id: 'minimal-rw-v1',
        description: 'Minimal schema without time or event_uid',
        columns: ['raw_message'],
        numericColumns: new Set(),
        ipColumns: new Set(),
        keywordSearchColumns: ['raw_message'],
        omitLogsourcePredicates: true,
        fieldMappings: new Map([
          ['raw_message', { column: 'raw_message', fieldType: 'string', canonicalField: 'raw_message' }],
        ]),
        unmappedFieldAliases: new Map(),
        allowArbitraryUnmappedKeys: false,
      }),
    );
    const sqMin = new SqliteSigmaEngine({ schemaRegistry: minReg });
    try {
      sqMin.loadEvents([{ raw_message: 'msg-1' }, { raw_message: 'msg-2' }, { raw_message: 'msg-3' }]);
      const minRes = sqMin.pruneRollingWindow({
        maxAgeSeconds: 60,
        maxRows: 1,
        referenceTimeIso: '2026-12-14T10:05:00Z',
      });
      assert.equal(minRes.beforeCount, 3);
      assert.equal(minRes.prunedByAge, 0);
      assert.equal(minRes.prunedByMaxRows, 2);
      assert.equal(minRes.afterCount, 1);
      const minProbe = compileSigmaRule(
        'title: Min Probe\nlogsource:\n  product: windows\ndetection:\n  kw:\n    - msg-\n  condition: kw\n',
        { targetDialect: 'sqlite', schemaRegistry: minReg },
      );
      assert.equal(sqMin.evaluateRule(minProbe).rows[0]?.['raw_message'], 'msg-3');
    } finally {
      sqMin.close();
    }
  });

  it('rejects missing optional @duckdb/node-api via moduleLoader with ERR_SIGMA_DUCKDB_UNAVAILABLE', async () => {
    await assert.rejects(
      () =>
        DuckDbSigmaEngine.create({
          moduleLoader: async () => {
            throw new Error('simulated optional package absent');
          },
        }),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_DUCKDB_UNAVAILABLE),
    );
  });

  it('rejects excessive regex group depth (>16), nested bounded repetitions (>256), and capture count (>16) with ERR_SIGMA_REGEX_REDOS_REJECTED', () => {
    const deep17 = `${'('.repeat(17)}abc${')'.repeat(17)}`;
    const deep16 = `${'('.repeat(16)}abc${')'.repeat(16)}`;
    assert.throws(
      () => compileJsRegExp(deep17),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
    );
    assert.doesNotThrow(() => compileJsRegExp(deep16));

    assert.throws(
      () => compileJsRegExp('(a{50}){25}'),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
    );
    assert.throws(
      () => compileJsRegExp('(a{20}){13}'),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
    );
    assert.doesNotThrow(() => compileJsRegExp('(a{16}){16}'));
    assert.doesNotThrow(() => compileJsRegExp('(a{10}){10}'));
    assert.throws(
      () => compileJsRegExp('(a)'.repeat(17)),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
    );
    assert.doesNotThrow(() => compileJsRegExp('(a)'.repeat(16)));
  });

  it('skips blank NDJSON lines, handles empty tables in evaluateBatch, and fails cleanly on malformed NDJSON', async () => {
    const workDir = makeTempDir('j-sigma-empty-bad-');
    const blankLinesPath = path.join(workDir, 'blanks.jsonl');
    const badJsonPath = path.join(workDir, 'malformed.jsonl');

    fs.writeFileSync(
      blankLinesPath,
      `\n  \n${JSON.stringify(makeOcsfEvent({ event_uid: 'blank-1' }))}\n\n`,
      'utf8',
    );
    fs.writeFileSync(badJsonPath, '{"event_uid":"ok"}\n{broken-json\n', 'utf8');

    const sqEmpty = new SqliteSigmaEngine();
    const dkEmpty = await DuckDbSigmaEngine.create({ threads: 1 });
    try {
      const rSq = compileSigmaRule(
        'title: Empty Check\nid: empty-01\nlogsource:\n  product: windows\ndetection:\n  sel:\n    User: alice\n  condition: sel\n',
        { targetDialect: 'sqlite' },
      );
      const rDk = compileSigmaRule(
        'title: Empty Check\nid: empty-01\nlogsource:\n  product: windows\ndetection:\n  sel:\n    User: alice\n  condition: sel\n',
        { targetDialect: 'duckdb' },
      );
      assert.deepEqual(sqEmpty.evaluateBatch([rSq]).matchesByRuleId['empty-01'], []);
      assert.deepEqual((await dkEmpty.evaluateBatch([rDk])).matchesByRuleId['empty-01'], []);

      assert.equal(sqEmpty.loadFromNdjson(blankLinesPath), 1);
      assert.equal((await dkEmpty.loadFromNdjsonStream(blankLinesPath)).loadedRows, 1);

      await assert.rejects(() => sqEmpty.loadFromNdjsonStream(badJsonPath), SyntaxError);
      await assert.rejects(() => dkEmpty.loadFromNdjsonStream(badJsonPath), SyntaxError);
    } finally {
      sqEmpty.close();
      dkEmpty.close();
    }
  });

  it('rejects null, primitive, and array JSON event records fail-closed with SigmaError(ERR_SIGMA_SCHEMA_VALIDATION)', async () => {
    const workDir = makeTempDir('j-sigma-non-object-');
    const badRecords: readonly unknown[] = [null, 42, 'str', true, []];

    for (const bad of badRecords) {
      assert.throws(
        () => assertPlainOcsfEventRecord(bad, 'unit-check'),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_SCHEMA_VALIDATION),
      );
      assert.throws(
        () => enrichOcsfEventExtendedFields(bad as Record<string, unknown>),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_SCHEMA_VALIDATION),
      );
    }

    const sq = new SqliteSigmaEngine();
    const dk = await DuckDbSigmaEngine.create({ threads: 1 });
    const dsl = new InMemoryOpenSearchDslEngine();
    try {
      const validSeed = makeOcsfEvent({ event_uid: 'valid-seed' });

      for (const bad of badRecords) {
        assert.throws(
          () => sq.loadEvents([validSeed, bad as OcsfEventRecord]),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_SCHEMA_VALIDATION),
        );
        assert.equal(sq.countEvents(), 0, 'SQLite loadEvents must remain atomic on invalid record');

        await assert.rejects(
          () => dk.loadEvents([validSeed, bad as OcsfEventRecord]),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_SCHEMA_VALIDATION),
        );
        assert.equal(await dk.countEvents(), 0, 'DuckDB loadEvents must remain atomic on invalid record');

        assert.throws(
          () => dsl.loadEvents([bad as Record<string, unknown>]),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_SCHEMA_VALIDATION),
        );

        const badNdjsonPath = path.join(workDir, `bad-${String(bad).replace(/[^a-z0-9]/gi, '_')}.jsonl`);
        fs.writeFileSync(badNdjsonPath, `${JSON.stringify(bad)}\n`, 'utf8');

        assert.throws(
          () => sq.loadFromNdjson(badNdjsonPath),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_SCHEMA_VALIDATION),
        );
        await assert.rejects(
          () => sq.loadFromNdjsonStream(badNdjsonPath),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_SCHEMA_VALIDATION),
        );
        await assert.rejects(
          () => dk.loadFromNdjsonStream(badNdjsonPath),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_SCHEMA_VALIDATION),
        );
      }

      const tailBadPath = path.join(workDir, 'tail-null.jsonl');
      fs.writeFileSync(tailBadPath, `${JSON.stringify(validSeed)}\nnull`, 'utf8');
      assert.throws(
        () => sq.loadFromNdjson(tailBadPath),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_SCHEMA_VALIDATION),
      );
      assert.equal(sq.countEvents(), 0, 'SQLite loadFromNdjson must fail atomically on tail null');

      const syntaxErrPath = path.join(workDir, 'syntax-err.jsonl');
      fs.writeFileSync(syntaxErrPath, '{not-valid-json\n', 'utf8');
      assert.throws(() => sq.loadFromNdjson(syntaxErrPath), SyntaxError);
      await assert.rejects(() => sq.loadFromNdjsonStream(syntaxErrPath), SyntaxError);
      await assert.rejects(() => dk.loadFromNdjsonStream(syntaxErrPath), SyntaxError);
    } finally {
      sq.close();
      dk.close();
    }
  });

  it('evaluates worst-case adversarial multi-* wildcards in < 1 ms via non-backtracking matcher in evaluateOpenSearchDslOnEvent and InMemoryOpenSearchDslEngine', () => {
    const adversarialCases: ReadonlyArray<readonly [string, string, string]> = [
      ['14-star-a-bang', `${'*a'.repeat(14)}!`, 'a'.repeat(28)],
      ['25-star-a-bang', `${'*a'.repeat(25)}!`, 'a'.repeat(50)],
      ['50-star-a-bang', `${'*a'.repeat(50)}!`, 'a'.repeat(100)],
      ['50-star-a-bang-star', `${'*a'.repeat(50)}!*`, 'a'.repeat(100)],
      ['30-star-a-q-a-bang-star', `${'*a?a'.repeat(30)}!*`, 'a'.repeat(120)],
      ['500-a-q-b-star', `*${'a'.repeat(500)}?b*`, 'a'.repeat(5000)],
    ];

    for (const [label, pattern, nonMatchInput] of adversarialCases) {
      for (const caseInsensitive of [true, false]) {
        const dslNode = {
          wildcard: {
            process_cmd_line: {
              value: pattern,
              case_insensitive: caseInsensitive,
            },
          },
        };
        const ev = { process_cmd_line: nonMatchInput };

        // 1. Direct evaluateOpenSearchDslOnEvent (2-arg default bounded wildcard cache)
        assert.equal(evaluateOpenSearchDslOnEvent(dslNode, ev), false, `${label} warmup failed`);
        const tDirect0 = performance.now();
        const directRes = evaluateOpenSearchDslOnEvent(dslNode, ev);
        const directMs = performance.now() - tDirect0;
        assert.equal(directRes, false);
        assert.ok(
          directMs < 1,
          `${label} (ci=${caseInsensitive}) direct evaluateOpenSearchDslOnEvent took ${directMs.toFixed(4)} ms (>= 1 ms)`,
        );

        // 2. Direct evaluateOpenSearchDslOnEvent with explicit regexCache Map<string, RegExp>
        const sharedCache = new Map<string, RegExp>();
        assert.equal(
          evaluateOpenSearchDslOnEvent(dslNode, ev, { regexCache: sharedCache }),
          false,
        );
        const cachedEntry = sharedCache.get(`wc:${caseInsensitive ? 'i' : 's'}:${pattern}`);
        assert.ok(cachedEntry instanceof RegExp, `${label} regexCache entry must remain instanceof RegExp`);
        const tCached0 = performance.now();
        const cachedRes = evaluateOpenSearchDslOnEvent(dslNode, ev, { regexCache: sharedCache });
        const cachedMs = performance.now() - tCached0;
        assert.equal(cachedRes, false);
        assert.ok(
          cachedMs < 1,
          `${label} (ci=${caseInsensitive}) cached evaluateOpenSearchDslOnEvent took ${cachedMs.toFixed(4)} ms (>= 1 ms)`,
        );

        // 3. InMemoryOpenSearchDslEngine compiled from Sigma YAML rule
        const fieldKey = caseInsensitive ? 'CommandLine' : 'CommandLine|cased';
        const compiled = compileSigmaRule(
          `
title: Adversarial Multi-Star Wildcard ${label}
id: adv-wc-${label}-${caseInsensitive ? 'ci' : 'cs'}
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    ${fieldKey}: ${JSON.stringify(pattern)}
  condition: sel
`,
          { targetDialect: 'opensearch_dsl' },
        );
        assert.equal(compiled.valid, true, compiled.errors.join('; '));

        const engine = new InMemoryOpenSearchDslEngine();
        engine.loadEvents([
          makeOcsfEvent({
            event_uid: 'adv-nonmatch',
            process_cmd_line: nonMatchInput,
          }),
        ]);
        assert.equal(engine.evaluateRule(compiled).matchedCount, 0);
        const tEng0 = performance.now();
        const engRes = engine.evaluateRule(compiled);
        const engMs = performance.now() - tEng0;
        assert.equal(engRes.matchedCount, 0);
        assert.ok(
          engMs < 1,
          `${label} (ci=${caseInsensitive}) InMemoryOpenSearchDslEngine took ${engMs.toFixed(4)} ms (>= 1 ms)`,
        );
      }
    }

    // Positive match verification for multi-segment mixed patterns and length-changing Unicode fold (\u0130)
    const positiveEngine = new InMemoryOpenSearchDslEngine();
    const posCompiled = compileSigmaRule(
      `
title: Mixed Multi-Star Positive Check
id: adv-wc-positive
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    CommandLine: ${JSON.stringify(`*${'a'.repeat(500)}?b*`)}
  condition: sel
`,
      { targetDialect: 'opensearch_dsl' },
    );
    assert.equal(posCompiled.valid, true);
    positiveEngine.loadEvents([
      makeOcsfEvent({
        event_uid: 'adv-pos-hit',
        process_cmd_line: `prefix-${'A'.repeat(500)}Xb-suffix`,
      }),
      makeOcsfEvent({
        event_uid: 'adv-pos-miss',
        process_cmd_line: `${'a'.repeat(5000)}`,
      }),
    ]);
    assert.deepEqual(positiveEngine.evaluateRule(posCompiled).matchedEventUids, ['adv-pos-hit']);

    // Length-changing Unicode case fold (\u0130 -> i + \u0307): ? must still match exactly 1 UTF-16 code unit
    assert.equal(
      evaluateOpenSearchDslOnEvent(
        { wildcard: { process_cmd_line: { value: 'a?b', case_insensitive: true } } },
        { process_cmd_line: 'A\u0130B' },
      ),
      true,
    );
    assert.equal(
      evaluateOpenSearchDslOnEvent(
        { wildcard: { process_cmd_line: { value: '\u0130?', case_insensitive: true } } },
        { process_cmd_line: '\u0130x' },
      ),
      true,
    );
    assert.equal(
      evaluateOpenSearchDslOnEvent(
        { wildcard: { process_cmd_line: { value: '\u0130?', case_insensitive: true } } },
        { process_cmd_line: 'i\u0307x' },
      ),
      false,
    );
    assert.equal(
      evaluateOpenSearchDslOnEvent(
        { wildcard: { process_cmd_line: { value: `*${'a'.repeat(500)}?b*`, case_insensitive: true } } },
        { process_cmd_line: `\u0130${'a'.repeat(5000)}` },
      ),
      false,
    );

    // Bounded cache eviction stability (> 4096 unique wildcard patterns)
    for (let i = 0; i < 4200; i += 1) {
      assert.equal(
        evaluateOpenSearchDslOnEvent(
          { wildcard: { process_cmd_line: { value: `evict-${i}-*`, case_insensitive: true } } },
          { process_cmd_line: `evict-${i}-ok` },
        ),
        true,
      );
    }
  });

  it('maintains exact 3-engine wildcard parity across escapes, case sensitivity, multiline newlines, edge cases, and keyword lists', async () => {
    const events: OcsfEventRecord[] = [
      makeOcsfEvent({ event_uid: 'wc-empty', process_cmd_line: '' }),
      makeOcsfEvent({ event_uid: 'wc-single-a', process_cmd_line: 'a' }),
      makeOcsfEvent({ event_uid: 'wc-aa', process_cmd_line: 'aa' }),
      makeOcsfEvent({ event_uid: 'wc-aba', process_cmd_line: 'aba' }),
      makeOcsfEvent({ event_uid: 'wc-nl', process_cmd_line: 'alpha\nbeta' }),
      makeOcsfEvent({ event_uid: 'wc-crlf', process_cmd_line: 'alpha\r\nbeta' }),
      makeOcsfEvent({ event_uid: 'wc-esc-hit', process_cmd_line: 'run *test? \\path\\end\\' }),
      makeOcsfEvent({ event_uid: 'wc-esc-miss', process_cmd_line: 'run XtestY \\path\\end\\' }),
      makeOcsfEvent({ event_uid: 'wc-case-lo', process_cmd_line: 'cmd.exe /c whoami' }),
      makeOcsfEvent({ event_uid: 'wc-case-hi', process_cmd_line: 'CMD.EXE /C WHOAMI' }),
      makeOcsfEvent({
        event_uid: 'wc-kw-raw',
        process_cmd_line: 'baseline',
        raw_message: 'ALERT: lateral*probe?99',
      }),
      makeOcsfEvent({
        event_uid: 'wc-kw-raw-miss',
        process_cmd_line: 'baseline',
        raw_message: 'ALERT: lateralXprobeY99',
      }),
      makeOcsfEvent({
        event_uid: 'wc-kw-data',
        process_cmd_line: 'baseline',
        event_data: 'ModuleLoaded=Temp\\Stage_A1.bin',
      }),
    ];

    const sq = new SqliteSigmaEngine();
    const dk = await DuckDbSigmaEngine.create({ threads: 1 });
    const dsl = new InMemoryOpenSearchDslEngine();
    sq.loadEvents(events);
    await dk.loadEvents(events);
    dsl.loadEvents(events);

    try {
      const parityRules: ReadonlyArray<{
        readonly id: string;
        readonly fieldKey: string;
        readonly value: string;
        readonly expected: readonly string[];
      }> = [
        { id: 'wc-esc-literals', fieldKey: 'CommandLine', value: '*\\*test\\?*\\\\', expected: ['wc-esc-hit'] },
        { id: 'wc-trail-bs', fieldKey: 'CommandLine', value: '*\\end\\', expected: ['wc-esc-hit', 'wc-esc-miss'] },
        { id: 'wc-esc-cased', fieldKey: 'CommandLine|cased', value: '*\\*test\\?*\\\\', expected: ['wc-esc-hit'] },
        { id: 'wc-ci-default', fieldKey: 'CommandLine', value: 'cmd.exe*whoami', expected: ['wc-case-hi', 'wc-case-lo'] },
        { id: 'wc-cs-lo', fieldKey: 'CommandLine|cased', value: 'cmd.exe*whoami', expected: ['wc-case-lo'] },
        { id: 'wc-cs-hi', fieldKey: 'CommandLine|cased', value: 'CMD.EXE*WHOAMI', expected: ['wc-case-hi'] },
        { id: 'wc-nl-star', fieldKey: 'CommandLine', value: 'alpha*beta', expected: ['wc-crlf', 'wc-nl'] },
        { id: 'wc-nl-q', fieldKey: 'CommandLine', value: 'alpha?beta', expected: ['wc-nl'] },
        { id: 'wc-crlf-qq', fieldKey: 'CommandLine', value: 'alpha??beta', expected: ['wc-crlf'] },
        { id: 'wc-nl-cased', fieldKey: 'CommandLine|cased', value: 'alpha?beta', expected: ['wc-nl'] },
        { id: 'wc-deg-empty', fieldKey: 'CommandLine', value: '', expected: ['wc-empty'] },
        {
          id: 'wc-deg-star',
          fieldKey: 'CommandLine',
          value: '*',
          expected: events.map((e) => String(e['event_uid'])).sort(),
        },
        {
          id: 'wc-deg-stars',
          fieldKey: 'CommandLine',
          value: '***',
          expected: events.map((e) => String(e['event_uid'])).sort(),
        },
        { id: 'wc-deg-q', fieldKey: 'CommandLine', value: '?', expected: ['wc-single-a'] },
        {
          id: 'wc-deg-star-q',
          fieldKey: 'CommandLine',
          value: '*?',
          expected: events
            .filter((e) => e['event_uid'] !== 'wc-empty')
            .map((e) => String(e['event_uid']))
            .sort(),
        },
        {
          id: 'wc-deg-q-star',
          fieldKey: 'CommandLine',
          value: '?*',
          expected: events
            .filter((e) => e['event_uid'] !== 'wc-empty')
            .map((e) => String(e['event_uid']))
            .sort(),
        },
        { id: 'wc-deg-a-star-a', fieldKey: 'CommandLine', value: 'a*a', expected: ['wc-aa', 'wc-aba', 'wc-crlf', 'wc-nl'] },
      ];

      for (const spec of parityRules) {
        const yml = `
title: Wildcard Parity ${spec.id}
id: ${spec.id}
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    ${spec.fieldKey}: ${JSON.stringify(spec.value)}
  condition: sel
`;
        const sqRule = compileSigmaRule(yml, { targetDialect: 'sqlite' });
        const dkRule = compileSigmaRule(yml, { targetDialect: 'duckdb' });
        const dslRule = compileSigmaRule(yml, { targetDialect: 'opensearch_dsl' });
        assert.equal(sqRule.valid, true, sqRule.errors.join('; '));
        assert.equal(dkRule.valid, true, dkRule.errors.join('; '));
        assert.equal(dslRule.valid, true, dslRule.errors.join('; '));

        const sqHits = [...sq.evaluateRule(sqRule).matchedEventUids].sort();
        const dkHits = [...(await dk.evaluateRule(dkRule)).matchedEventUids].sort();
        const dslHits = [...dsl.evaluateRule(dslRule).matchedEventUids].sort();

        assert.deepEqual(dslHits, [...spec.expected].sort(), `${spec.id}: DSL mismatch`);
        assert.deepEqual(sqHits, dslHits, `${spec.id}: SQLite vs DSL mismatch`);
        assert.deepEqual(dkHits, dslHits, `${spec.id}: DuckDB vs DSL mismatch`);
      }

      // Keyword / full-text wildcard selection lists (multi-column wildcard clauses across raw_message + event_data)
      const kwYaml = `
title: Keyword Wildcard Selection Parity
id: wc-kw-parity-01
logsource:
  product: windows
  category: process_creation
detection:
  keywords:
    - 'lateral\\*probe\\?*'
    - '*temp\\\\stage_?1.bin'
  condition: keywords
`;
      const kwSq = [...sq.evaluateRule(compileSigmaRule(kwYaml, { targetDialect: 'sqlite' })).matchedEventUids].sort();
      const kwDk = [...(await dk.evaluateRule(compileSigmaRule(kwYaml, { targetDialect: 'duckdb' }))).matchedEventUids].sort();
      const kwDsl = [...dsl.evaluateRule(compileSigmaRule(kwYaml, { targetDialect: 'opensearch_dsl' })).matchedEventUids].sort();
      assert.deepEqual(kwDsl, ['wc-kw-data', 'wc-kw-raw']);
      assert.deepEqual(kwSq, kwDsl);
      assert.deepEqual(kwDk, kwDsl);

      // Direct DSL raw wildcard edge cases: trailing lone backslash, \x escape, \u2028/\u2029 line separators, and a*\*
      assert.equal(
        evaluateOpenSearchDslOnEvent({ wildcard: { process_cmd_line: 'abc\\' } }, { process_cmd_line: 'abc\\' }),
        true,
      );
      assert.equal(
        evaluateOpenSearchDslOnEvent({ wildcard: { process_cmd_line: 'abc\\' } }, { process_cmd_line: 'abc' }),
        false,
      );
      assert.equal(
        evaluateOpenSearchDslOnEvent({ wildcard: { process_cmd_line: 'a\\xb' } }, { process_cmd_line: 'axb' }),
        true,
      );
      assert.equal(
        evaluateOpenSearchDslOnEvent({ wildcard: { process_cmd_line: 'a?b' } }, { process_cmd_line: 'a\u2028b' }),
        true,
      );
      assert.equal(
        evaluateOpenSearchDslOnEvent({ wildcard: { process_cmd_line: 'a?b' } }, { process_cmd_line: 'a\u2029b' }),
        true,
      );
      assert.equal(
        evaluateOpenSearchDslOnEvent({ wildcard: { process_cmd_line: 'a*\\*' } }, { process_cmd_line: 'a' }),
        false,
      );
      assert.equal(
        evaluateOpenSearchDslOnEvent({ wildcard: { process_cmd_line: 'a*\\*' } }, { process_cmd_line: 'a*' }),
        true,
      );
      assert.equal(
        evaluateOpenSearchDslOnEvent({ wildcard: { process_cmd_line: 'a*a' } }, { process_cmd_line: 'a' }),
        false,
      );
      assert.equal(
        evaluateOpenSearchDslOnEvent({ wildcard: { process_cmd_line: 'a*a' } }, { process_cmd_line: 'aa' }),
        true,
      );
    } finally {
      sq.close();
      dk.close();
    }
  });

  it('verifies LinearRegExp differential parity vs native V8 RegExp across flags, anchors, Unicode, character classes, quantifiers, and 3-engine 10 KB execution', async () => {
    const differentialSpecs: ReadonlyArray<readonly [string, string]> = [
      ['^alpha.*beta$', ''],
      ['^alpha.*beta$', 'm'],
      ['^alpha.*beta$', 's'],
      ['^alpha.*beta$', 'ims'],
      ['\\bcmd\\B|\\Bcmd\\b', 'i'],
      ['[^a]\\d+\\D+\\w+\\W+\\s+\\S+', 'i'],
      ['^[^\\u03c3]+$', 'i'],
      ['^[]?a+$', ''],
      ['^[^]+$', ''],
      ['a+?b*?c??d{1,3}?', ''],
      ['(?:ab|cd){0,2}$', 'm'],
      ['\\0\\t\\n\\v\\f\\r\\x41\\u0042\\cA', ''],
      ['%\\$\\{env:path\\}%|clipboard]::', 'i'],
      ['[\\d-a][a-\\d][-x][x-]', ''],
      ['a.*b', 'g'],
      ['a.*b', 'y'],
      ['a\\d', 'gy'],
      ['[\\s\\S]*line[0-9]+', 'm'],
      ['(?:a|^)c', ''],
      ['^a?$', ''],
      ['(?:a|b)*a(?:a|b){5}', ''],
    ];

    const corpusInputs: readonly string[] = [
      '',
      'a',
      'ab',
      'c',
      'bc',
      'xb',
      'ba1',
      'b'.repeat(600) + 'a' + 'ab'.repeat(5),
      'b'.repeat(600),
      'alpha_beta',
      'alpha\nbeta',
      'alpha\r\nbeta',
      'alpha\u2028beta',
      'alpha\u2029beta',
      'ALPHA\nMID\r\nBETA',
      'cmd',
      'xcmd',
      'cmdx',
      'xcmdx',
      'CMD',
      'b1a_! \u00a0X',
      'A1a_! \ufeffX',
      'σ',
      'Σ',
      'ς',
      'بيانات-سجل-الأمان',
      '🚀',
      '\0\t\n\x0b\f\rAB\x01',
      '%${ENV:PATH}%',
      'CLIPBOARD]::',
      '0-a',
      '-x',
      'x-',
      'a1b a2b',
      'xa1b',
      'first\nline42\nlast',
    ];

    for (const [pattern, flags] of differentialSpecs) {
      const linear = new LinearRegExp(pattern, flags);
      const native = new RegExp(pattern, flags);
      assert.equal(linear instanceof RegExp, true);
      assert.equal(linear.isLinearNfa, true);
      assert.equal(linear.source, native.source);
      assert.equal(linear.flags, native.flags);

      for (const input of corpusInputs) {
        if (flags.includes('g') || flags.includes('y')) {
          linear.lastIndex = 0;
          native.lastIndex = 0;
          for (let step = 0; step < 3; step += 1) {
            assert.equal(
              linear.test(input),
              native.test(input),
              `g/y .test() mismatch for /${pattern}/${flags} on ${JSON.stringify(input)} step=${step}`,
            );
            assert.equal(
              linear.lastIndex,
              native.lastIndex,
              `g/y lastIndex mismatch after .test() for /${pattern}/${flags}`,
            );
          }

          linear.lastIndex = 0;
          native.lastIndex = 0;
          for (let step = 0; step < 3; step += 1) {
            const linExec = linear.exec(input);
            const natExec = native.exec(input);
            assert.equal(
              linExec === null,
              natExec === null,
              `g/y .exec() null mismatch for /${pattern}/${flags}`,
            );
            assert.equal(linExec?.[0], natExec?.[0]);
            assert.equal(linExec?.index, natExec?.index);
            assert.equal(linear.lastIndex, native.lastIndex);
          }

          // Out-of-bounds lastIndex reset parity
          linear.lastIndex = input.length + 10;
          native.lastIndex = input.length + 10;
          assert.equal(linear.test(input), native.test(input));
          assert.equal(linear.lastIndex, native.lastIndex);
        } else {
          assert.equal(
            linear.test(input),
            native.test(input),
            `.test() mismatch for /${pattern}/${flags} on ${JSON.stringify(input)}`,
          );
          const linExec = linear.exec(input);
          const natExec = native.exec(input);
          assert.equal(linExec === null, natExec === null);
          assert.equal(linExec?.[0], natExec?.[0]);
          assert.equal(linExec?.index, natExec?.index);
        }
      }
    }

    // Direct LinearRegExp fail-closed guards (>4096 states & unsupported lookarounds/backrefs)
    assert.throws(
      () => new LinearRegExp('a{4200}'),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
    );
    for (const unsupported of ['(?=a)a', '(?!a)b', '(?<=a)b', '(?<!a)b', '(a)\\1']) {
      assert.throws(
        () => new LinearRegExp(unsupported),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
      );
    }

    // 3-engine parity + < 5 ms 10 KB execution for multi-.* pattern routed through LinearRegExp
    const polyPattern = '(?i)&&set.*(\\{\\d\\}){2,}\\"\\s+?-f.*&&.*cmd.*/c';
    const { regex: polyRx } = compileJsRegExp(polyPattern);
    assert.equal(polyRx instanceof LinearRegExp, true);

    const yaml = `
title: LinearRegExp 3-Engine Parity Check
id: linear-parity-10k
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    CommandLine|re: ${JSON.stringify(polyPattern)}
  condition: sel
`;
    const sqCompiled = compileSigmaRule(yaml, { targetDialect: 'sqlite' });
    const dkCompiled = compileSigmaRule(yaml, { targetDialect: 'duckdb' });
    const dslCompiled = compileSigmaRule(yaml, { targetDialect: 'opensearch_dsl' });
    assert.equal(sqCompiled.valid, true, sqCompiled.errors.join('; '));
    assert.equal(dkCompiled.valid, true, dkCompiled.errors.join('; '));
    assert.equal(dslCompiled.valid, true, dslCompiled.errors.join('; '));

    const events10k: OcsfEventRecord[] = [
      makeOcsfEvent({
        event_uid: 'lin-hit-1',
        process_cmd_line: 'cmd.exe /c &&set v={0}{1}" -f x,y && cmd /c whoami',
      }),
      makeOcsfEvent({
        event_uid: 'lin-miss-10k',
        process_cmd_line: '&&set {0}{1}" -f ' + 'a'.repeat(10_000),
      }),
    ];

    const sq = new SqliteSigmaEngine();
    const dk = await DuckDbSigmaEngine.create({ threads: 1 });
    const dsl = new InMemoryOpenSearchDslEngine();
    sq.loadEvents(events10k);
    await dk.loadEvents(events10k);
    dsl.loadEvents(events10k);
    try {
      // Warmup
      assert.deepEqual(sq.evaluateRule(sqCompiled).matchedEventUids, ['lin-hit-1']);
      assert.deepEqual((await dk.evaluateRule(dkCompiled)).matchedEventUids, ['lin-hit-1']);
      assert.deepEqual(dsl.evaluateRule(dslCompiled).matchedEventUids, ['lin-hit-1']);

      const ciTimingBudgetMs = FAST_GUARD_BUDGET_MS;
      const measureBestMs = (fn: () => void, runs = 3): number => {
        let best = Number.POSITIVE_INFINITY;
        for (let i = 0; i < runs; i += 1) {
          const t0 = performance.now();
          fn();
          best = Math.min(best, performance.now() - t0);
        }
        return best;
      };

      assert.ok(
        measureBestMs(() => {
          assert.deepEqual(sq.evaluateRule(sqCompiled).matchedEventUids, ['lin-hit-1']);
        }) < ciTimingBudgetMs,
      );

      assert.ok(
        measureBestMs(() => {
          assert.deepEqual(dsl.evaluateRule(dslCompiled).matchedEventUids, ['lin-hit-1']);
        }) < ciTimingBudgetMs,
      );
    } finally {
      sq.close();
      dk.close();
    }
  });

  it('executes Pike VM leftmost-first captures, named Object.create(null) groups, loop resets, zero-width checks, /d hasIndices, scoped (?m:...), and /g /y lastIndex identically to V8', () => {
    const captureAndQuantCases: ReadonlyArray<readonly [string, string, string]> = [
      ['(?:(a)|(b))+', '', 'ab'],
      ['(x)(?:(a)|(b))+', '', 'xab'],
      ['((a)|(b))+', '', 'ab'],
      ['((a)?b)+', '', 'ab'],
      ['((a)?b)+', '', 'abb'],
      ['(a*){2,5}', '', 'a'],
      ['(a*){2,5}', '', ''],
      ['(a*)?', '', ''],
      ['(a*)?', '', 'a'],
      ['(a*){0,3}', '', ''],
      ['(a*){0,3}', '', 'a'],
      ['(a*?){2,4}', '', 'aaaa'],
      ['(a*?){2,4}', '', 'a'],
      ['(a*?){2,4}', '', ''],
      ['((a|b)*?){2,4}', '', 'ab'],
      ['(?:(a)|b)*', '', 'a'],
      ['(?:(a)|b)+', '', 'ab'],
      ['((a)|){1,3}', '', 'a'],
      ['((a)|){1,3}', '', ''],
      ['(?<first>\\w+)-(?<opt>\\d+)?-(?<last>[a-z]+)', 'd', 'abc--xyz'],
      ['(?<first>\\w+)-(?<opt>\\d+)?-(?<last>[a-z]+)', 'id', 'ABC-42-XYZ'],
      ['^line1.*line2$', 'ms', 'line1\nmid\nline2'],
      ['\\b(cat|dog)\\b', 'i', 'The CAT sat'],
      ['\\B(cat)\\B', '', 'xcaty'],
      ['a+?b*?c??d{1,3}?', '', 'aaabbbcccdddd'],
      ['(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)(k)(l)', 'd', 'abcdefghijkl'],
    ];

    for (const [pat, flags, input] of captureAndQuantCases) {
      const nat = new RegExp(pat, flags);
      const lin = new LinearRegExp(pat, flags);
      const nm = nat.exec(input);
      const lm = lin.exec(input);
      assert.equal(lm === null, nm === null, `null mismatch for /${pat}/${flags} on ${JSON.stringify(input)}`);
      if (nm !== null && lm !== null) {
        assert.deepEqual([...lm], [...nm], `capture array mismatch for /${pat}/${flags}`);
        assert.equal(lm.index, nm.index);
        assert.equal(lm.input, nm.input);
        assert.equal('groups' in lm, true);
        if (nm.groups === undefined) {
          assert.equal(lm.groups, undefined);
        } else {
          assert.equal(Object.getPrototypeOf(lm.groups), null);
          assert.deepEqual({ ...lm.groups }, { ...nm.groups });
        }
        if (flags.includes('d')) {
          assert.ok(lm.indices !== undefined && nm.indices !== undefined);
          assert.deepEqual([...lm.indices], [...nm.indices]);
          if (nm.indices.groups === undefined) {
            assert.equal(lm.indices.groups, undefined);
          } else {
            assert.equal(Object.getPrototypeOf(lm.indices.groups), null);
            assert.deepEqual({ ...lm.indices.groups }, { ...nm.indices.groups });
          }
        } else {
          assert.equal('indices' in lm, false);
        }
      }
    }

    // Scoped (?m:...) / (?-m:...) AST/NFA safety & runtime parity (Node 24 ES2025 or Node 22 SyntaxError)
    assert.equal(analyzeJsRegexSafety('(?m:^a.*b)').ida >= 1, true);
    assert.equal(analyzeJsRegexSafety('(?-m:^a.*b)', 'm').ida, 0);
    let supportsScopedModifiers = true;
    try {
      new RegExp('(?m:^a)');
    } catch {
      supportsScopedModifiers = false;
    }
    if (supportsScopedModifiers) {
      const mlScoped = new LinearRegExp('(?m:^foo)');
      const mlScopedNat = new RegExp('(?m:^foo)');
      assert.equal(mlScoped.test('bar\nfoo'), mlScopedNat.test('bar\nfoo'));
      assert.deepEqual(mlScoped.exec('bar\nfoo')?.[0], mlScopedNat.exec('bar\nfoo')?.[0]);
      const nonMlScoped = new LinearRegExp('(?-m:^foo)', 'm');
      const nonMlScopedNat = new RegExp('(?-m:^foo)', 'm');
      assert.equal(nonMlScoped.test('bar\nfoo'), nonMlScopedNat.test('bar\nfoo'));
      assert.equal(nonMlScoped.exec('bar\nfoo'), nonMlScopedNat.exec('bar\nfoo'));
    } else {
      assert.throws(() => new LinearRegExp('(?m:^foo)'), SyntaxError);
    }

    // Explicit u/v flag rejection
    for (const uFlag of ['u', 'v']) {
      assert.throws(
        () => new LinearRegExp('a', uFlag),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
      );
    }

    // /g and /y lastIndex semantics (+Infinity -> -1 / null & reset to 0; NaN / -Infinity / <= 0 -> 0)
    for (const li of [Number.NaN, Number.NEGATIVE_INFINITY, -5, -0.5, 0, 1.9, 10, Number.POSITIVE_INFINITY]) {
      for (const flags of ['g', 'y', 'gy']) {
        const nat = new RegExp('a+', flags);
        const lin = new LinearRegExp('a+', flags);
        nat.lastIndex = li;
        lin.lastIndex = li;
        const nm = nat.exec('baab');
        const lm = lin.exec('baab');
        assert.deepEqual(lm ? [...lm] : null, nm ? [...nm] : null, `exec lastIndex=${li} flags=${flags}`);
        assert.equal(lm?.index, nm?.index);
        assert.equal(lin.lastIndex, nat.lastIndex);

        nat.lastIndex = li;
        lin.lastIndex = li;
        assert.equal(lin.test('baab'), nat.test('baab'), `test lastIndex=${li} flags=${flags}`);
        assert.equal(lin.lastIndex, nat.lastIndex);
      }
    }

    // Randomized differential parity across captures, named groups, /d, /g, /y, /i, /m, /s
    let seed = 0x13579bdf;
    const rand = (n: number): number => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return seed % n;
    };
    const atoms = ['a', 'b', '.', '\\d', '\\w', '[ab]', '[^a]', '(a)', '(?:a|b)', '(a?b)', '\\ba', '^a', 'a$'];
    const quants = ['', '', '', '?', '*', '+', '{1,2}', '{0,2}', '*?', '+?', '??'];
    const flagSets = ['', 'i', 'm', 's', 'g', 'y', 'd', 'id', 'gm', 'gy', 'imsd'];
    const inputs = ['', 'a', 'b', 'ab', 'ba', 'aaab', 'a\nb', '1a2b', 'A_B\nC1', 'x a1b y', 'abab', ' \n\r'];
    for (let idx = 0; idx < 250; idx += 1) {
      const atomCount = 1 + rand(3);
      let pat = idx % 5 === 0 ? '(?<g0>a|)' : '';
      for (let k = 0; k < atomCount; k += 1) {
        const a = atoms[rand(atoms.length)]!;
        const q = a.startsWith('\\b') || a.startsWith('^') || a.endsWith('$') ? '' : quants[rand(quants.length)]!;
        pat += a + q;
      }
      const flags = flagSets[rand(flagSets.length)]!;
      const nat = new RegExp(pat, flags);
      const lin = new LinearRegExp(pat, flags);
      for (const s of inputs) {
        nat.lastIndex = 0;
        lin.lastIndex = 0;
        for (let step = 0; step < 3; step += 1) {
          const nm = nat.exec(s);
          const lm = lin.exec(s);
          assert.equal(lm === null, nm === null, `diff null /${pat}/${flags} on ${JSON.stringify(s)}`);
          assert.equal(lin.lastIndex, nat.lastIndex, `diff lastIndex /${pat}/${flags}`);
          if (nm !== null && lm !== null) {
            assert.deepEqual([...lm], [...nm], `diff captures /${pat}/${flags} on ${JSON.stringify(s)}`);
            assert.equal(lm.index, nm.index);
            if (flags.includes('d') && nm.indices && lm.indices) {
              assert.deepEqual([...lm.indices], [...nm.indices]);
            }
          }
        }
      }
    }
  });

  it('supports RegExp SpeciesConstructor clones, Symbol.* overrides, direct constructor ReDoS rejection, and <= 5 ms O(N) 10 KB barrier execution across all 8 methods', () => {
    // 1. Direct constructor Layer A guard (< 1 ms) and SpeciesConstructor RegExp cloning
    try {
      new LinearRegExp('(b+)+c');
    } catch {
      // Warmup
    }
    const tDirect = performance.now();
    assert.throws(
      () => new LinearRegExp('(a+)+b'),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
    );
    const directRejectMs = performance.now() - tDirect;
    assert.ok(directRejectMs < 1, `Direct constructor rejection took ${directRejectMs.toFixed(3)}ms (>= 1 ms)`);

    const baseRx = new LinearRegExp('a.*a.*b', 'i');
    const clonedNoFlags = new LinearRegExp(baseRx, '');
    assert.equal(clonedNoFlags.test('xyz'), false);
    assert.equal(clonedNoFlags.flags, '');
    assert.equal(clonedNoFlags.test('A_A_B'), false);
    assert.equal(clonedNoFlags.test('a_a_b'), true);

    // 2. [Symbol.replace], [Symbol.split], [Symbol.search], [Symbol.match], [Symbol.matchAll] parity
    const replaceCases: ReadonlyArray<readonly [string, string, string, string | ((sub: string, ...args: unknown[]) => string)]> = [
      ['(?<x>a)(?<y>b)?', 'g', 'aba', '$<x>|$<y>|$<z>|$<>|$<unclosed|$$|$&|$`|$\'|$1|$01|$0|$00'],
      ['(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)(k)(l)', '', 'abcdefghijkl', '$1|$12|$01|$13|$99'],
      ['(?<x>a)', 'g', 'aba', (...args: unknown[]) => JSON.stringify(args)],
      ['(a)', 'g', 'aba', (...args: unknown[]) => JSON.stringify(args)],
      ['a*', 'g', 'ba', 'X'],
    ];
    for (const [pat, flags, input, replacer] of replaceCases) {
      const nat = new RegExp(pat, flags);
      const lin = new LinearRegExp(pat, flags);
      assert.equal(input.replace(lin, replacer as string), input.replace(nat, replacer as string));
      if (flags.includes('g')) {
        assert.equal(input.replaceAll(lin, replacer as string), input.replaceAll(nat, replacer as string));
      }
    }

    const splitCases: ReadonlyArray<readonly [string, string, string, number | undefined]> = [
      ['a*', '', '', undefined],
      ['a', '', '', undefined],
      ['a*', '', 'a', undefined],
      ['a*', '', 'ab', undefined],
      ['b*', '', 'ab', undefined],
      ['b*$', '', 'ab', undefined],
      ['(?:)', '', 'ab', undefined],
      ['(a)', '', 'ab', undefined],
      ['(c)?', '', 'ab', undefined],
      ['(x)|(y)', '', 'axb', undefined],
      ['(x)|(y)', '', 'axb', 2],
      ['(x)|(y)', '', 'axb', 0],
      ['$', '', 'ab', undefined],
      ['^', '', 'ab', undefined],
      ['a', 'y', 'aba', undefined],
    ];
    for (const [pat, flags, input, lim] of splitCases) {
      const nat = new RegExp(pat, flags);
      const lin = new LinearRegExp(pat, flags);
      nat.lastIndex = 2;
      lin.lastIndex = 2;
      assert.deepEqual(input.split(lin, lim), input.split(nat, lim));
      assert.equal(lin.lastIndex, 2);
    }

    const searchLin = new LinearRegExp('b', 'y');
    searchLin.lastIndex = 2;
    assert.equal('aba'.search(searchLin), -1);
    assert.equal(searchLin.lastIndex, 2);

    const maLin = new LinearRegExp('a', 'g');
    maLin.lastIndex = 1;
    const maIter = 'aba'.matchAll(maLin);
    maLin.lastIndex = 0;
    assert.deepEqual([...maIter].map((m) => m.index), [2]);
    assert.equal(maLin.lastIndex, 0);

    // 3. 1 KB / 3 KB / 10 KB newline-barrier matching inputs <= 5 ms across all 8 methods
    const barrierSpecs: ReadonlyArray<{
      readonly label: string;
      readonly pattern: string;
      readonly buildMatch: (n: number) => string;
    }> = [
      {
        label: 'RT-13',
        pattern: 'xyz.*abcde.*fghij.*klmno.*qr',
        buildMatch: (n) => `xyz${'a'.repeat(n)}\nxyz_abcde_fghij_klmno_qr`,
      },
      {
        label: 'RT-15',
        pattern: 'xyz.*ab.*ab.*xy',
        buildMatch: (n) => `xyz${'a'.repeat(n)}\nxyz_ab_ab_xy`,
      },
      {
        label: 'RT-35',
        pattern: `${'a.*'.repeat(15)}z`,
        buildMatch: (n) => `${'a'.repeat(n)}\n${'a_'.repeat(15)}z`,
      },
      {
        label: 'echo-clip',
        pattern: 'echo.*clip.*&&.*(?:Clipboard|Clip)',
        buildMatch: (n) => `echo clip ${'a'.repeat(n)}\necho clip && Clipboard`,
      },
      {
        label: 'plus-chain-14',
        pattern: `${'\\+.*'.repeat(14)}end`,
        buildMatch: (n) => `${'+'.repeat(n)}\n${'+x'.repeat(14)}end`,
      },
    ];

    const ciTimingBudgetMs = FAST_GUARD_BUDGET_MS;
    const measureBestMs = (fn: () => void, runs = 3): number => {
      let best = Number.POSITIVE_INFINITY;
      for (let i = 0; i < runs; i += 1) {
        const t0 = performance.now();
        fn();
        best = Math.min(best, performance.now() - t0);
      }
      return best;
    };

    for (const spec of barrierSpecs) {
      const rx = compileLinearOrNativeRegExp(spec.pattern);
      const rxG = new LinearRegExp(spec.pattern, 'g');
      assert.ok(rx instanceof LinearRegExp, `${spec.label} must route to LinearRegExp`);
      for (const size of [1000, 3000, 10_000]) {
        const input = spec.buildMatch(size);
        for (let w = 0; w < 5; w += 1) {
          rx.exec(input);
          rxG.lastIndex = 0;
          rxG.test(input);
          input.match(rx);
          rxG.lastIndex = 0;
          for (const _ of input.matchAll(rxG)) {
            // Warm up iterator path for V8 TurboFan
          }
          input.replace(rx, 'HIT');
          input.replaceAll(rxG, 'HIT');
          input.search(rx);
          input.split(rx);
        }

        assert.ok(
          measureBestMs(() => {
            assert.ok(rx.exec(input) !== null);
          }) <= ciTimingBudgetMs,
          `${spec.label} @${size} exec exceeded ${ciTimingBudgetMs} ms`,
        );

        assert.ok(
          measureBestMs(() => {
            rxG.lastIndex = 0;
            assert.equal(rxG.test(input), true);
          }) <= ciTimingBudgetMs,
          `${spec.label} @${size} /g test exceeded ${ciTimingBudgetMs} ms`,
        );

        assert.ok(
          measureBestMs(() => {
            assert.ok(input.match(rx) !== null);
          }) <= ciTimingBudgetMs,
          `${spec.label} @${size} match exceeded ${ciTimingBudgetMs} ms`,
        );

        assert.ok(
          measureBestMs(() => {
            rxG.lastIndex = 0;
            assert.equal([...input.matchAll(rxG)].length, 1);
          }) <= ciTimingBudgetMs,
          `${spec.label} @${size} matchAll exceeded ${ciTimingBudgetMs} ms`,
        );

        assert.ok(
          measureBestMs(() => {
            assert.ok(input.replace(rx, 'HIT').includes('HIT'));
          }) <= ciTimingBudgetMs,
          `${spec.label} @${size} replace exceeded ${ciTimingBudgetMs} ms`,
        );

        assert.ok(
          measureBestMs(() => {
            rxG.lastIndex = 0;
            assert.ok(input.replaceAll(rxG, 'HIT').includes('HIT'));
          }) <= ciTimingBudgetMs,
          `${spec.label} @${size} replaceAll exceeded ${ciTimingBudgetMs} ms`,
        );

        assert.ok(
          measureBestMs(() => {
            assert.ok(input.search(rx) > 0);
          }) <= ciTimingBudgetMs,
          `${spec.label} @${size} search exceeded ${ciTimingBudgetMs} ms`,
        );

        assert.ok(
          measureBestMs(() => {
            assert.equal(input.split(rx).length, 2);
          }) <= ciTimingBudgetMs,
          `${spec.label} @${size} split exceeded ${ciTimingBudgetMs} ms`,
        );
      }
    }

    // 4. Dead-state memoizer & single-pass O(N) split (10k split, 3k zero-width /g, 3k + \naab /g)
    const rx10kSplit = new LinearRegExp('a.*a.*b');
    const str10k = 'a'.repeat(10_000);
    for (let w = 0; w < 5; w += 1) str10k.split(rx10kSplit);
    assert.ok(
      measureBestMs(() => {
        assert.deepEqual(str10k.split(rx10kSplit), [str10k]);
      }) <= ciTimingBudgetMs,
      `10k split exceeded ${ciTimingBudgetMs} ms`,
    );

    const rx3kZw = new LinearRegExp('(?:a.*a.*b)|', 'g');
    const str3k = 'a'.repeat(3000);
    for (let w = 0; w < 5; w += 1) str3k.match(rx3kZw);
    assert.ok(
      measureBestMs(() => {
        rx3kZw.lastIndex = 0;
        const zwMatches = str3k.match(rx3kZw);
        assert.equal(zwMatches?.length, 3001);
      }) <= ciTimingBudgetMs,
      `3k zero-width /g match exceeded ${ciTimingBudgetMs} ms`,
    );

    const rx3kAlt = new LinearRegExp('(?:a.*a.*b)|a', 'g');
    const str3kAlt = `${'a'.repeat(3000)}\naab`;
    for (let w = 0; w < 5; w += 1) {
      rx3kAlt.lastIndex = 0;
      while (rx3kAlt.exec(str3kAlt) !== null) {
        // Warmup loop
      }
    }
    assert.ok(
      measureBestMs(() => {
        rx3kAlt.lastIndex = 0;
        const execHits: string[] = [];
        let m: RegExpExecArray | null;
        while ((m = rx3kAlt.exec(str3kAlt)) !== null) {
          execHits.push(m[0]);
        }
        assert.equal(execHits.length, 3001);
        assert.equal(execHits[3000], 'aab');
      }) <= ciTimingBudgetMs,
      `3k + \\naab while(exec) exceeded ${ciTimingBudgetMs} ms`,
    );
  });

  it('enforces MAX_IDA_NODES (< 5 ms, <= 10 MiB RSS delta) and bounded-counter budgets without regressing SigmaHQ or IDA === 0 native patterns', () => {
    for (let w = 0; w < 5; w += 1) {
      try {
        analyzeJsRegexSafety(`(?:${'a'.repeat(1400 + w)})+`);
      } catch {
        // Expected warmup rejection
      }
    }

    const rssBefore = process.memoryUsage().rss;
    let bestMs = Number.POSITIVE_INFINITY;
    for (let run = 0; run < 3; run += 1) {
      const t0 = performance.now();
      assert.throws(
        () => analyzeJsRegexSafety(`(?:${'a'.repeat(1500)})+`),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
      );
      bestMs = Math.min(bestMs, performance.now() - t0);
    }
    const rssDeltaMiB = (process.memoryUsage().rss - rssBefore) / (1024 * 1024);
    assert.ok(bestMs < FAST_GUARD_BUDGET_MS, `MAX_IDA_NODES rejection took ${bestMs.toFixed(2)}ms (>= 5 ms)`);
    assert.ok(rssDeltaMiB <= 10, `MAX_IDA_NODES RSS delta ${rssDeltaMiB.toFixed(2)} MiB (> 10 MiB)`);

    const boundedReproducers = [
      '[a-z]{1,1000}[a-z]{1,1000}0',
      '[a-z]{1,30}[a-z]{1,30}[a-z]{1,30}0',
      '.{1,1000}[a-z]{1,1000}0',
      '[a-z]{1,10000}0',
      '(?:a|b){1,1000}0',
      '[a-z]{1,1000}0',
      '(?=[a-z]{1,1000}0)[a-z]{1,1000}0',
    ];
    for (const pat of boundedReproducers) {
      assert.throws(
        () => analyzeJsRegexSafety(pat),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
        `Expected ERR_SIGMA_REGEX_REDOS_REJECTED for ${pat}`,
      );
      assert.throws(
        () => compileLinearOrNativeRegExp(pat),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
      );
    }

    const preservedIdaZeroPatterns = [
      '([0-9a-fA-F]{2}\\s?){2,20}',
      '(Copy-Item|cpi) .{2,128} -Destination .{1,32}\\\\Windows\\\\(System32|SysWOW64)',
      'a{0,64}',
    ];
    for (const okPat of preservedIdaZeroPatterns) {
      const analysis = analyzeJsRegexSafety(okPat);
      assert.equal(analysis.ida, 0, `Expected ida === 0 for ${okPat}`);
      assert.equal(analysis.useLinearNfa, false);
      const compiled = compileLinearOrNativeRegExp(okPat);
      assert.equal(compiled.constructor, RegExp);
      assert.equal(compiled instanceof LinearRegExp, false);
    }

    const routedLinearIdaZeroPatterns = [
      '(a{16}){16}',
      '(?:[a-z]{1,10}\\.){1,20}',
      '[^\\\\]{1,256}$',
    ];
    for (const linPat of routedLinearIdaZeroPatterns) {
      const analysis = analyzeJsRegexSafety(linPat);
      assert.equal(analysis.safe, true);
      assert.equal(analysis.ida, 0, `Expected ida === 0 for ${linPat}`);
      assert.equal(analysis.useLinearNfa, true, `Expected useLinearNfa === true for ${linPat}`);
      const compiled = compileLinearOrNativeRegExp(linPat);
      assert.equal(compiled instanceof LinearRegExp, true);
    }
  });

  it('closes Open P0 F-2 parallel bounded-variable alternation, cumulative expansion, and stacked/quantified lookarounds in <= 5 ms while preserving IDA === 0, fixed-width lookarounds, and IPv6 CIDRs', async () => {
    // Warmup JIT paths before timing <= 5 ms fail-closed rejections
    for (const warmupPat of ['(?:[a-z]{1,256}|[a-z]{1,256})0', '(?![a-z]{1,256}0){3}a']) {
      try {
        analyzeJsRegexSafety(warmupPat);
      } catch {
        // Expected warmup rejection
      }
      try {
        compileLinearOrNativeRegExp(warmupPat);
      } catch {
        // Expected warmup rejection
      }
      try {
        new LinearRegExp(warmupPat);
      } catch {
        // Expected warmup rejection
      }
    }

    const alt10 = `(?:${Array.from({ length: 10 }, () => '[a-z]{1,256}').join('|')})0`;
    const distinctAlt20 = `(?:${Array.from({ length: 20 }, (_, i) => `[a-${String.fromCharCode(103 + i)}]{1,256}`).join('|')})0`;
    const alt50 = `(?:${Array.from({ length: 50 }, () => '[a-z]{1,256}').join('|')})0`;
    const disjointAnchored26 = `^(?:${Array.from({ length: 26 }, (_, i) => `${String.fromCharCode(97 + i)}{1,256}`).join('|')})0$`;
    const anchoredAlt4 = `^(?:${Array.from({ length: 4 }, () => '[a-z]{1,256}').join('|')})0$`;
    const negLook2 = '(?![a-z]{1,256}0)(?![a-z]{1,256}0)[a-z]{1,256}0';
    const negLook15 = `${'(?![a-z]{1,256}0)'.repeat(15)}[a-z]{1,256}0`;
    const negLook80 = `${'(?![a-z]{1,256}0)'.repeat(80)}[a-z]{1,256}0`;
    const negLook4Fixed200 = `${'(?![a-z]{200}0)'.repeat(4)}[a-z]{200}0`;

    const f2RejectedSpecs: ReadonlyArray<{
      readonly label: string;
      readonly pattern: string;
      readonly flags?: string;
      readonly skipDirectCtor?: boolean;
    }> = [
      { label: 'alt2', pattern: '(?:[a-z]{1,256}|[a-z]{1,256})0' },
      { label: 'alt3', pattern: '(?:[a-z]{1,256}|[a-z]{1,256}|[a-z]{1,256})0' },
      { label: 'alt10', pattern: alt10 },
      { label: 'distinctAlt20', pattern: distinctAlt20 },
      { label: 'alt50', pattern: alt50 },
      { label: 'disjoint-anchored-26x256', pattern: disjointAnchored26 },
      { label: 'alt3_120', pattern: '(?:[a-z]{1,120}|[a-z]{1,120}|[a-z]{1,120})0' },
      { label: 'nested-parallel-alt', pattern: '(?:(?:[a-z]{1,90}|[a-z]{1,90})|[a-z]{1,90})0' },
      {
        label: 'nested-parallel-alt-4x150',
        pattern: '(?:(?:[a-z]{1,150}|[a-z]{1,150})|(?:[a-z]{1,150}|[a-z]{1,150}))0',
      },
      { label: 'alt3_fixed330', pattern: '(?:[a-z]{330}|[a-z]{330}|[a-z]{330})0' },
      { label: 'multiline-anchored-alt2', pattern: '^(?:[a-z]{1,256}|[a-z]{1,256})0$', flags: 'm' },
      {
        label: 'scoped-multiline-alt2',
        pattern: '(?m:^(?:[a-z]{1,256}|[a-z]{1,256})0$)',
        skipDirectCtor: true,
      },
      { label: 'post-consume-anchored-alt2', pattern: '^a(?:[a-z]{1,256}|[a-z]{1,256})0$' },
      { label: 'anchored-alt4-over-1000', pattern: anchoredAlt4 },
      { label: 'negLook2', pattern: negLook2 },
      { label: 'negLook2-fixed-tail', pattern: '(?![a-z]{1,256}0)(?![a-z]{1,256}0)a' },
      { label: 'negLook15', pattern: negLook15 },
      { label: 'negLook15-fixed-tail', pattern: `${'(?![a-z]{1,256}0)'.repeat(15)}a` },
      { label: 'negLook80', pattern: negLook80 },
      { label: 'negLook80-fixed-tail', pattern: `${'(?![a-z]{1,256}0)'.repeat(80)}a` },
      { label: 'posLook-plus-outer-256', pattern: '(?=[a-z]{1,256}0)[a-z]{1,256}0' },
      { label: 'anchored-posLook-plus-outer-256', pattern: '^(?=[a-z]{1,256}0)[a-z]{1,256}0$' },
      { label: 'negLook4-fixed200', pattern: negLook4Fixed200 },
      { label: 'quantified-lookaround-direct', pattern: '(?![a-z]{1,256}0){3}a' },
      { label: 'quantified-lookaround-grouped', pattern: '(?:(?![a-z]{1,256}0)){3}a' },
      { label: 'post-var-lookahead-120', pattern: '[a-z]{1,120}(?=[a-z]{1,120}0)0' },
      { label: 'post-var-lookahead-wrapped', pattern: '[a-z]{1,120}(?:(?=[a-z]{1,120}0)0)' },
      { label: 'post-var-lookahead-lit-a', pattern: '[a-z]{1,120}(?=a{1,120}0)0' },
      { label: 'post-var-lookbehind-120', pattern: '[a-z]{1,120}(?<=[a-z]{1,120})1' },
      { label: 'post-var-lookahead-20x200', pattern: '[a-z]{1,20}(?=[a-z]{1,200}0)0' },
      { label: 'post-var-lookahead-40x40', pattern: '[a-z]{1,40}(?=[a-z]{1,40}0)0' },
      { label: 'post-var-lookahead-16x16', pattern: '[a-z]{1,16}(?=[a-z]{1,16}0)0' },
      { label: 'post-var-lookahead-fixed-repeat', pattern: '[a-z]{1,200}(?=a{5})1' },
      { label: 'post-var-lookahead-fixed-lit10', pattern: '[a-z]{1,256}(?=aaaaaaaaaa)1' },
      { label: 'post-var-lookbehind-fixed50', pattern: '[a-z]{1,120}(?<=a{50})1' },
      { label: 'post-var-bridged-lit-lookahead', pattern: '[a-z]{1,120}a(?=[a-z]{1,120}0)0' },
      { label: 'post-var-alt-lookahead', pattern: '(?:[a-z]{1,120}|b)(?=[a-z]{1,120}0)0' },
      {
        label: 'nested-lookaround-4deep',
        pattern: '(?=[a-z]{1,15}(?=[a-z]{1,15}(?=[a-z]{1,15}(?=[a-z]{1,15}0))))a',
      },
      { label: 'unbounded-plus-lookaround-fixed', pattern: '^a+(?=a{200})1' },
      { label: 'unbounded-plus-lookaround-var', pattern: '^a+(?=[a-z]{1,200}0)0' },
      { label: 'lookaround-with-unbounded-body', pattern: '(?=[a-z]+)a' },
      { label: 'lookaround-followed-by-unbounded', pattern: '(?=a)a+' },
      { label: 'finite-ambig-outer-8x-lookaround', pattern: `${'(?:a|a)'.repeat(8)}(?=[a-z]{1,200}0)0` },
      {
        label: 'finite-ambig-outer-10branch-lookaround',
        pattern: `(?:${Array.from({ length: 10 }, (_, i) => (i === 0 ? 'a' : i === 1 ? 'aa' : `a{${i + 1}}`)).join('|')})(?=[a-z]{1,200}0)0`,
      },
      { label: 'finite-ambig-inner-14x-lookaround', pattern: `(?=${'(?:a|a)'.repeat(14)}0)a` },
    ];

    for (const spec of f2RejectedSpecs) {
      const f = spec.flags ?? '';
      for (let w = 0; w < 3; w += 1) {
        assert.throws(
          () => analyzeJsRegexSafety(spec.pattern, f),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `Expected analyzeJsRegexSafety rejection for ${spec.label}`,
        );
      }
      let analyzeMs = Number.POSITIVE_INFINITY;
      for (let run = 0; run < 3; run += 1) {
        const tAnalyze = performance.now();
        assert.throws(
          () => analyzeJsRegexSafety(spec.pattern, f),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `Expected analyzeJsRegexSafety rejection for ${spec.label}`,
        );
        analyzeMs = Math.min(analyzeMs, performance.now() - tAnalyze);
      }
      assert.ok(analyzeMs <= FAST_GUARD_BUDGET_MS, `${spec.label} analyzeJsRegexSafety took ${analyzeMs.toFixed(2)}ms (> 5 ms)`);

      for (let w = 0; w < 3; w += 1) {
        assert.throws(
          () => compileLinearOrNativeRegExp(spec.pattern, f),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `Expected compileLinearOrNativeRegExp rejection for ${spec.label}`,
        );
      }
      let compileMs = Number.POSITIVE_INFINITY;
      for (let run = 0; run < 3; run += 1) {
        const tCompile = performance.now();
        assert.throws(
          () => compileLinearOrNativeRegExp(spec.pattern, f),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `Expected compileLinearOrNativeRegExp rejection for ${spec.label}`,
        );
        compileMs = Math.min(compileMs, performance.now() - tCompile);
      }
      assert.ok(compileMs <= FAST_GUARD_BUDGET_MS, `${spec.label} compileLinearOrNativeRegExp took ${compileMs.toFixed(2)}ms (> 5 ms)`);

      if (!spec.skipDirectCtor) {
        for (let w = 0; w < 3; w += 1) {
          assert.throws(
            () => new LinearRegExp(spec.pattern, f),
            (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
            `Expected new LinearRegExp rejection for ${spec.label}`,
          );
        }
        let ctorMs = Number.POSITIVE_INFINITY;
        for (let run = 0; run < 3; run += 1) {
          const tCtor = performance.now();
          assert.throws(
            () => new LinearRegExp(spec.pattern, f),
            (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
            `Expected new LinearRegExp rejection for ${spec.label}`,
          );
          ctorMs = Math.min(ctorMs, performance.now() - tCtor);
        }
        assert.ok(ctorMs <= FAST_GUARD_BUDGET_MS, `${spec.label} new LinearRegExp took ${ctorMs.toFixed(2)}ms (> 5 ms)`);
      }
    }

    // Inline (?m)^...$ PCRE form compiled through compileJsRegExp and compileSigmaRule
    const inlineMlPat = '(?m)^(?:[a-z]{1,256}|[a-z]{1,256})0$';
    assert.throws(
      () => compileJsRegExp(inlineMlPat),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
    );
    const inlineMlRule = `
title: Inline Multiline F2 Probe
id: inline-ml-f2
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    CommandLine|re: ${JSON.stringify(inlineMlPat)}
  condition: sel
`;
    for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
      const res = compileSigmaRule(inlineMlRule, { targetDialect: dialect });
      assert.equal(res.valid, false);
      assert.ok(
        res.errors.some((e) => e.includes(SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED)),
        `Expected ERR_SIGMA_REGEX_REDOS_REJECTED on ${dialect}`,
      );
    }

    // Preserved IDA === 0 native patterns (including ^(?:a|b){0,256}$ and brace_unbounded a{1001,})
    const preservedNativeCases: ReadonlyArray<readonly [string, string, string]> = [
      ['([0-9a-fA-F]{2}\\s?){2,20}', 'de ad be ef', 'zzzz'],
      [
        '(Copy-Item|cpi) .{2,128} -Destination .{1,32}\\\\Windows\\\\(System32|SysWOW64)',
        'Copy-Item payload.dll -Destination C:\\Windows\\System32\\evil.dll',
        'whoami.exe',
      ],
      ['a{0,64}', 'aaa', ''],
      ['^(?:a|b){0,256}$', 'abba', 'abc'],
    ];
    for (const [pat, hit, miss] of preservedNativeCases) {
      const analysis = analyzeJsRegexSafety(pat);
      assert.equal(analysis.safe, true, `Expected safe for ${pat}`);
      assert.equal(analysis.supportedForNfa, true, `Expected supportedForNfa for ${pat}`);
      assert.equal(analysis.ida, 0, `Expected ida === 0 for ${pat}`);
      assert.equal(analysis.useLinearNfa, false, `Expected useLinearNfa === false for ${pat}`);
      const rx = compileLinearOrNativeRegExp(pat);
      assert.equal(rx.constructor, RegExp);
      assert.equal(rx instanceof LinearRegExp, false);
      assert.equal(rx.test(hit), true, `Expected hit match for ${pat}`);
      if (miss.length > 0) {
        assert.equal(rx.test(miss), false, `Expected miss non-match for ${pat}`);
      }
    }

    // Layer 3.2 length-routed linear patterns (IDA === 0, useLinearNfa: true, 100 KB <= 5 ms)
    const routedLinearZeroIdaCases: ReadonlyArray<readonly [string, string, string, string]> = [
      ['(a{16}){16}', 'a'.repeat(256), 'a'.repeat(10), 'a'.repeat(100_000)],
      ['(?:[a-z]{1,10}\\.){1,20}', 'abc.def.', '12345', 'a'.repeat(100_000)],
      ['[^\\\\]{1,256}$', 'cmd.exe', '\\', `${'a'.repeat(99_999)}\\`],
      ['a{1001,}', 'a'.repeat(1001), 'a'.repeat(1000), 'b'.repeat(100_000)],
    ];
    for (const [pat, hit, miss, bigInput] of routedLinearZeroIdaCases) {
      const analysis = analyzeJsRegexSafety(pat);
      assert.equal(analysis.safe, true, `Expected safe for ${pat}`);
      assert.equal(analysis.supportedForNfa, true, `Expected supportedForNfa for ${pat}`);
      assert.equal(analysis.ida, 0, `Expected ida === 0 for ${pat}`);
      assert.equal(analysis.useLinearNfa, true, `Expected useLinearNfa === true for ${pat}`);
      const rx = compileLinearOrNativeRegExp(pat);
      assert.equal(rx instanceof LinearRegExp, true, `Expected LinearRegExp for ${pat}`);
      assert.equal(rx.test(hit), true, `Expected hit match for ${pat}`);
      if (miss.length > 0) {
        assert.equal(rx.test(miss), false, `Expected miss non-match for ${pat}`);
      }
      const expectedBig = pat === '(a{16}){16}';
      for (let w = 0; w < 5; w += 1) {
        assert.equal(rx.test(bigInput), expectedBig);
      }
      let dt = Number.POSITIVE_INFINITY;
      for (let run = 0; run < 3; run += 1) {
        const t0 = performance.now();
        assert.equal(rx.test(bigInput), expectedBig);
        dt = Math.min(dt, performance.now() - t0);
      }
      assert.ok(dt <= 20, `${pat} 100 KB took ${dt.toFixed(2)}ms`);
    }

    // Preserved fixed-width lookarounds (supportedForNfa: false, ida: 0, native RegExp)
    const fixedWidthLookarounds: ReadonlyArray<readonly [string, string, string]> = [
      ['(?=cmd)cmd\\.exe', 'cmd.exe', 'powershell.exe'],
      ['(?=foo)foobar', 'foobar', 'foobaz'],
      ['(?!foo)bar', 'bar', 'baz'],
      ['(?<=foo)bar', 'foobar', 'bazbar'],
      ['(?<!foo)bar', 'bazbar', 'foobar'],
      ['(?<=sudo\\s)whoami', 'sudo whoami', 'root whoami'],
      ['(?<!safe_)exec', 'run_exec', 'safe_exec'],
    ];
    for (const [pat, hit, miss] of fixedWidthLookarounds) {
      const analysis = analyzeJsRegexSafety(pat);
      assert.equal(analysis.safe, true, `Expected safe fixed-width lookaround: ${pat}`);
      assert.equal(analysis.supportedForNfa, false);
      assert.equal(analysis.ida, 0);
      assert.equal(analysis.useLinearNfa, false);
      const rx = compileLinearOrNativeRegExp(pat);
      assert.equal(rx.constructor, RegExp);
      assert.equal(rx.test(hit), true, `Expected match for ${pat} on ${hit}`);
      assert.equal(rx.test(miss), false, `Expected non-match for ${pat} on ${miss}`);
    }

    // Preserved Option A anchored IPv6 CIDRs (::/81, ::/97, ::/0) across compiler and engines
    const ipv6CidrCases: ReadonlyArray<readonly [string, string, string]> = [
      ['::/81', '::1', 'fe80::1'],
      ['::/97', '::ffff', '::1:0:0'],
      ['::/0', '2001:db8::1', 'not-an-ip'],
    ];
    const dk = await DuckDbSigmaEngine.create({ threads: 1 });
    const dsl = new InMemoryOpenSearchDslEngine();
    try {
      const ipEvents: OcsfEventRecord[] = [
        makeOcsfEvent({ event_uid: 'ip-1', src_ip: '::1' }),
        makeOcsfEvent({ event_uid: 'ip-ffff', src_ip: '::ffff' }),
        makeOcsfEvent({ event_uid: 'ip-fe80', src_ip: 'fe80::1' }),
        makeOcsfEvent({ event_uid: 'ip-doc', src_ip: '2001:db8::1' }),
        makeOcsfEvent({ event_uid: 'ip-bad', src_ip: 'not-an-ip' }),
      ];
      await dk.loadEvents(ipEvents);
      dsl.loadEvents(ipEvents);

      for (const [cidr, matchIp, missIp] of ipv6CidrCases) {
        const pred = compileCidrPredicate('src_ip', cidr, 'duckdb');
        assert.ok(pred.params.length === 1 && typeof pred.params[0] === 'string');

        const cidrYaml = `
title: IPv6 CIDR Preservation ${cidr}
id: ipv6-${cidr.replace(/[^a-z0-9]/gi, '_')}
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    SourceIp|cidr: ${JSON.stringify(cidr)}
  condition: sel
`;
        const dkCompiled = compileSigmaRule(cidrYaml, { targetDialect: 'duckdb' });
        const dslCompiled = compileSigmaRule(cidrYaml, { targetDialect: 'opensearch_dsl' });
        assert.equal(dkCompiled.valid, true, dkCompiled.errors.join('; '));
        assert.equal(dslCompiled.valid, true, dslCompiled.errors.join('; '));

        const dkRes = await dk.evaluateRule(dkCompiled);
        const dslRes = dsl.evaluateRule(dslCompiled);
        assert.deepEqual(dkRes.matchedEventUids, dslRes.matchedEventUids);
        const matchedIps = new Set(
          ipEvents.filter((e) => dkRes.matchedEventUids.includes(String(e.event_uid))).map((e) => e.src_ip),
        );
        assert.equal(matchedIps.has(matchIp), true, `Expected ${cidr} to match ${matchIp}`);
        assert.equal(matchedIps.has(missIp), false, `Expected ${cidr} not to match ${missIp}`);
      }
    } finally {
      dk.close();
    }
  });

  it('closes F-3 bounded separator/group/loop bridging, multiline anchor, expanded atom, and slow DAG paths in <= 5 ms while preserving legitimate patterns', async () => {
    const makeRuleYaml = (pattern: string, modifier = 're'): string => [
      'title: F-3 Regex Safety Regression Rule',
      'id: synth-f3-regex-001',
      'logsource:',
      '  product: windows',
      '  category: process_creation',
      'detection:',
      '  sel:',
      `    CommandLine|${modifier}: '${pattern.replace(/'/g, "''")}'`,
      '  condition: sel',
    ].join('\n');

    const measureWarmBestMs = (fn: () => void): number => {
      let best = Number.POSITIVE_INFINITY;
      for (let i = 0; i < 3; i += 1) {
        const t0 = performance.now();
        fn();
        best = Math.min(best, performance.now() - t0);
      }
      return best;
    };

    // Warm up regex parser/analyzer, bounded DAG beam loop, compiler, and local engine paths
    try { analyzeJsRegexSafety('(a+)+'); } catch { /* expected warmup */ }
    try { compileJsRegExp('(a+)+'); } catch { /* expected warmup */ }
    const warmDagPat = `^${Array.from({ length: 16 }, (_, i) => {
      const c = String.fromCharCode(97 + (i % 26));
      const d = String.fromCharCode(65 + (i % 26));
      return `(?:${c}${d}?|${c}?)`;
    }).join('')}$`;
    for (let w = 0; w < 5; w += 1) {
      try { analyzeJsRegexSafety(warmDagPat); } catch { /* expected warmup */ }
    }
    compileSigmaRule(makeRuleYaml('(a+)+'), { targetDialect: 'sqlite' });

    const f3RejectPatterns: ReadonlyArray<{
      readonly pattern: string;
      readonly flags?: string;
      readonly yamlModifier?: string;
      readonly skipRawDsl?: boolean;
    }> = [
      // F-3a: separator-bridged, group-wrapped, loop-boundary, and tightened <= 100 unanchored product
      { pattern: '[a-z]{1,125}x[a-z]{1,125}0' },
      { pattern: '[a-z]{1,125}x{1}[a-z]{1,125}0' },
      { pattern: '[a-z]{1,125}(?:x|y)[a-z]{1,125}0' },
      { pattern: '(?:[a-z]{1,125}x)[a-z]{1,125}0' },
      { pattern: '[a-z]{1,125}(?:x[a-z]{1,125}0|b)' },
      { pattern: '(?:[a-z]{1,50}x){1,15}0' },
      { pattern: '[a-z]{1,15}[a-z]{1,15}0' },
      { pattern: '[a-z]{1,11}[a-z]{1,11}0' },
      { pattern: '(?:aaaa|bbbb)[a-z]{1,20}x[a-z]{1,20}0' },
      { pattern: '(?:abcd|bcda)[a-z]{1,20}x[a-z]{1,20}0' },
      { pattern: '[a-z]{1,20}a{10}[a-z]{1,20}0' },
      { pattern: '[a-z]{1,20}(?:ab|aa)[a-z]{1,20}0' },
      { pattern: '[a-z\\s]{1,20}abcdefghij\\s+[a-z\\s]{1,20}0' },
      { pattern: '[a-z\\s]{1,20}abcdefghij(?:x|\\s+)[a-z\\s]{1,20}0' },
      // F-3b: multiline and partial-alternation anchors
      { pattern: '^[a-z]{1,100}x[a-z]{1,100}y[a-z]{1,100}0', flags: 'm', yamlModifier: 're|m', skipRawDsl: true },
      { pattern: '(?m:^[a-z]{1,100}x[a-z]{1,100}y[a-z]{1,100}0)', skipRawDsl: true },
      { pattern: '(?:^|b)[a-z]{1,100}x[a-z]{1,100}0' },
      // F-3c: multi-branch bounded expanded NFA atom blowups (> 2048) & lookaround accumulation
      { pattern: '(?:aaaaaaaaaa|bbbbbbbbbb|cccccccccc|dddddddddd|eeeeeeeeee|ffffffffff|gggggggggg|hhhhhhhhhh|iiiiiiiiii|jjjjjjjjjj){1000}0' },
      { pattern: '(?:aaaaaaaa|bbbbbbbb|cccccccc|dddddddd|eeeeeeee|ffffffff|gggggggg|hhhhhhhh|iiiiiiii|jjjjjjjj|kkkkkkkk|llllllll|mmmmmmmm|nnnnnnnn|oooooooo|pppppppp|qqqqqqqq|rrrrrrrr|ssssssss|tttttttt|uuuuuuuu|vvvvvvvv|wwwwwwww|xxxxxxxx|yyyyyyyy|zzzzzzzz){1000}0' },
      { pattern: '(?:a|b|c){683}0' },
      { pattern: '(?=(?:a|b|c){500})(?:d|e|f){200}x', skipRawDsl: true },
      // Slow DAG tails (caught pre-DAG or via DAG op cap in <= 5 ms)
      { pattern: '[a-z]{1,20}x[a-z]{1,20}y[a-z]{1,20}z[a-z]{1,20}0' },
      { pattern: '(?=[a-z]{1,120}x[a-z]{1,120}0)x', skipRawDsl: true },
    ];

    const sq = new SqliteSigmaEngine();
    const dk = await DuckDbSigmaEngine.create({ threads: 1 });
    const dsl = new InMemoryOpenSearchDslEngine();
    const probeEvent = makeOcsfEvent({
      event_uid: 'synth-f3-probe-1',
      process_cmd_line: 'aaaaaaaaaabbbbbbbbbb!',
    });
    sq.loadEvents([probeEvent]);
    await dk.loadEvents([probeEvent]);
    dsl.loadEvents([probeEvent]);

    try {
      for (const tc of f3RejectPatterns) {
        const flags = tc.flags ?? '';
        const safetyMs = measureWarmBestMs(() => {
          assert.throws(
            () => analyzeJsRegexSafety(tc.pattern, flags),
            (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
            `analyzeJsRegexSafety should reject '${tc.pattern}' (${flags})`,
          );
        });
        assert.ok(safetyMs <= FAST_GUARD_BUDGET_MS, `analyzeJsRegexSafety('${tc.pattern}') took ${safetyMs}ms (> 5ms)`);

        const linMs = measureWarmBestMs(() => {
          assert.throws(
            () => compileLinearOrNativeRegExp(tc.pattern, flags),
            (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          );
        });
        assert.ok(linMs <= FAST_GUARD_BUDGET_MS, `compileLinearOrNativeRegExp('${tc.pattern}') took ${linMs}ms (> 5ms)`);

        const jsPat = flags === 'm' ? `(?m)${tc.pattern}` : tc.pattern;
        assert.throws(
          () => compileJsRegExp(jsPat),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `compileJsRegExp should reject '${jsPat}'`,
        );

        const yaml = makeRuleYaml(tc.pattern, tc.yamlModifier ?? 're');
        for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
          const compiled = compileSigmaRule(yaml, { targetDialect: dialect });
          assert.equal(compiled.valid, false, `${dialect} should reject '${tc.pattern}'`);
          const expectedPattern =
            dialect === 'sqlite'
              ? /ERR_SIGMA_REGEX_REDOS_REJECTED/
              : /ERR_SIGMA_REGEX_(?:REDOS_REJECTED|UNSUPPORTED_(?:RE2|LUCENE))/;
          assert.match(compiled.errors[0] ?? '', expectedPattern);
        }

        if (!tc.skipRawDsl) {
          assert.throws(
            () =>
              dsl.evaluateRule({
                valid: true,
                ruleId: 'raw-f3-dsl',
                title: 'Raw DSL F3',
                errors: [],
                compiledQueryJson: { regexp: { process_cmd_line: tc.pattern } },
              }),
            (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
            `InMemoryOpenSearchDslEngine should reject '${tc.pattern}'`,
          );
        }

        assert.throws(
          () =>
            sq.evaluateRule({
              valid: true,
              dialect: 'sqlite',
              targetDialect: 'sqlite',
              tableName: 'ocsf_events',
              sql: 'SELECT event_uid FROM ocsf_events WHERE process_cmd_line REGEXP ?',
              whereClause: 'process_cmd_line REGEXP ?',
              params: [jsPat],
              paramCount: 1,
              referencedColumns: ['process_cmd_line'],
              ocsfClassUid: 1007,
              logsource: { product: 'windows', category: 'process_creation', ocsfClassUid: 1007 },
              title: 'SQLite F3',
              ruleId: 'sq-f3',
              errors: [],
            }),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `SqliteSigmaEngine should reject '${jsPat}'`,
        );
      }

      // Direct DAG transition budget (MAX_DAG_TRANSITION_OPS = 25_000) protection fails closed cleanly
      const multiStageDag = `^${Array.from({ length: 20 }, (_, i) => {
        const c = String.fromCharCode(97 + (i % 26));
        const d = String.fromCharCode(65 + (i % 26));
        return `(?:${c}${d}?|${c}?)`;
      }).join('')}$`;
      const dagRejectMs = measureWarmBestMs(() => {
        assert.throws(
          () => analyzeJsRegexSafety(multiStageDag),
          (err: unknown) =>
            isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED) &&
            err.message.includes('Bounded regex DAG transition analysis budget exceeded'),
        );
      });
      assert.ok(dagRejectMs <= 15, `DAG op budget rejection took ${dagRejectMs}ms (> 15ms)`);

      // Warm uncached Copy-Item prefixStride preservation (native RegExp, useLinearNfa: false, <= 4.37 ms)
      for (let w = 0; w < 5; w += 1) {
        analyzeJsRegexSafety(`(Copy-Item|cpi) .{2,128} -Destination .{1,32}\\\\Windows\\\\(System32|SysWOW${80 + w})`);
      }
      let bestCopyItemMs = Number.POSITIVE_INFINITY;
      for (let k = 0; k < 5; k += 1) {
        const uniquePat = `(Copy-Item|cpi) .{2,128} -Destination .{1,32}\\\\Windows\\\\(System32|SysWOW${64 + k})`;
        const t0 = performance.now();
        const analysis = analyzeJsRegexSafety(uniquePat);
        const dt = performance.now() - t0;
        assert.equal(analysis.safe, true);
        assert.equal(analysis.useLinearNfa, false);
        bestCopyItemMs = Math.min(bestCopyItemMs, dt);
        assert.ok(dt <= 10, `Warm uncached Copy-Item variant ${k} took ${dt}ms (> 10ms)`);
      }
      assert.ok(bestCopyItemMs <= 4.37, `Warm uncached Copy-Item best took ${bestCopyItemMs}ms (> 4.37ms)`);

      // Preserved legitimate patterns & F-3 exact allow boundaries
      const allowedCases: ReadonlyArray<{
        readonly pattern: string;
        readonly flags?: string;
        readonly modifier?: string;
        readonly expectLinear?: boolean;
        readonly dialects?: readonly ('sqlite' | 'duckdb' | 'opensearch_dsl')[];
        readonly sampleHit: string;
        readonly sampleMiss: string;
      }> = [
        {
          pattern: '(Copy-Item|cpi) .{2,128} -Destination .{1,32}\\\\Windows\\\\(System32|SysWOW64)',
          expectLinear: false,
          sampleHit: 'Copy-Item synth.dll -Destination C:\\Windows\\System32',
          sampleMiss: 'Get-Process synth',
        },
        {
          pattern: '\\.exe[\\"\\\']?\\s+[^\\"]{0,64}werfaultsecure\\.exe[\\"\\\']?\\s+\\d{2,10}',
          flags: 'i',
          modifier: 're|i',
          expectLinear: true,
          sampleHit: 'runner.exe werfaultsecure.exe 1234',
          sampleMiss: 'runner.exe other.exe 1234',
        },
        {
          pattern: '(?:[a-z]{1,10}\\.){1,20}',
          expectLinear: true,
          sampleHit: 'alpha.beta.',
          sampleMiss: '12345',
        },
        {
          pattern: '([0-9a-fA-F]{2}\\s?){2,20}',
          expectLinear: false,
          sampleHit: '0a 1b 2c',
          sampleMiss: 'zz',
        },
        {
          pattern: '(a{16}){16}',
          expectLinear: true,
          sampleHit: 'a'.repeat(256),
          sampleMiss: 'a'.repeat(10),
        },
        {
          pattern: '^(?:a|b){0,256}$',
          expectLinear: false,
          sampleHit: 'abba',
          sampleMiss: 'abc',
        },
        {
          pattern: 'a{1001,}',
          expectLinear: true,
          dialects: ['sqlite'],
          sampleHit: 'a'.repeat(1001),
          sampleMiss: 'a'.repeat(500),
        },
        {
          pattern: '[a-z]{1,10}[a-z]{1,10}0',
          expectLinear: false,
          sampleHit: 'aa0',
          sampleMiss: 'bbbb',
        },
        {
          pattern: '(?:a|b|c){170}0',
          expectLinear: true,
          sampleHit: `${'a'.repeat(170)}0`,
          sampleMiss: 'abc',
        },
      ];

      for (const tc of allowedCases) {
        const analysis = analyzeJsRegexSafety(tc.pattern, tc.flags ?? '');
        assert.equal(analysis.safe, true);
        if (tc.expectLinear !== undefined) {
          assert.equal(analysis.useLinearNfa, tc.expectLinear, `Unexpected useLinearNfa for ${tc.pattern}`);
        }
        const compiled = compileLinearOrNativeRegExp(tc.pattern, tc.flags ?? '');
        assert.equal(compiled instanceof LinearRegExp, analysis.useLinearNfa);
        assert.equal(compiled.test(tc.sampleHit), true, `Expected match for ${tc.pattern}`);
        assert.equal(compiled.test(tc.sampleMiss), false, `Expected non-match for ${tc.pattern}`);

        const yaml = makeRuleYaml(tc.pattern, tc.modifier ?? 're');
        for (const dialect of tc.dialects ?? (['sqlite', 'duckdb', 'opensearch_dsl'] as const)) {
          const rule = compileSigmaRule(yaml, { targetDialect: dialect });
          assert.equal(rule.valid, true, `${dialect} should allow '${tc.pattern}': ${rule.errors.join('; ')}`);
        }
      }

      // IPv6 CIDR ::/52, ::/68, and ::/84 DuckDB regex predicates stay within DAG transition ops budget
      for (const cidr of ['::/52', '::/68', '::/84']) {
        const frag = compileCidrPredicate('src_ip', cidr, 'duckdb');
        assert.ok(String(frag.params[0] ?? '').length > 0);
      }
    } finally {
      sq.close();
      dk.close();
    }
  });

  it('closes F-4a overflow merges, F-4b loop-bridged repeats, F-4c Shift-And / Lazy-DFA / Sipser guards, and policy cache isolation', () => {
    // 1. ANALYSIS_PLAN_CACHE policy isolation ('runtime' vs 'sigma' never poison each other)
    for (const sigmaRejected of ['(a*){2,5}', '(a+){2}', '(a|ab)+', '((a+)b)+', '(a|aa){5}']) {
      const rt = analyzeJsRegexSafety(sigmaRejected, '', { policy: 'runtime' });
      assert.equal(rt.safe, true);
      assert.throws(
        () => analyzeJsRegexSafety(sigmaRejected, '', { policy: 'sigma' }),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
      );
      const rtAfter = analyzeJsRegexSafety(sigmaRejected);
      assert.equal(rtAfter.safe, true);
    }

    // 2. F-4a conservative overflow merge: hiding ambiguous repeats past slot 31 still rejects
    const decoyBranches = Array.from({ length: 34 }, (_, idx) => `(?:q${idx}x{1,2})`).join('|');
    assert.throws(
      () => analyzeJsRegexSafety(`(?:${decoyBranches}|(?:a{1,20}){1,20})`),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
    );
    const trailingDecoys = Array.from({ length: 33 }, (_, idx) => `p${idx}?`).join('');
    assert.throws(
      () => analyzeJsRegexSafety(`a{1,40}a{1,40}(?:${trailingDecoys}|a{1,20})a{1,20}`, '', { policy: 'sigma' }),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
    );

    // 3. F-4b nested outer variable repeats & tightened DAG transition budget
    assert.throws(
      () => analyzeJsRegexSafety('(?:a{1,8}b?){2}(?:a{1,8}b?){2}(?:a{1,8}b?){2}0'),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
    );

    // 4. F-4c Layer 3.1/3.2: Shift-And 100 KB execution + capture slicing + fail-closed unanchored lookaround
    assert.throws(
      () => analyzeJsRegexSafety('(?=.)a{200}0'),
      (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
    );

    for (const pat of ['(?:a|b){250}0', '(?:a|b|c){170}0', 'a{256}0']) {
      const rx = compileLinearOrNativeRegExp(pat);
      assert.ok(rx instanceof LinearRegExp, `${pat} must use LinearRegExp`);
      const adv = 'ab'.repeat(50_000);
      for (let w = 0; w < 5; w += 1) {
        assert.equal(rx.test(adv), false);
      }
      let dt = Number.POSITIVE_INFINITY;
      for (let run = 0; run < 3; run += 1) {
        const t0 = performance.now();
        assert.equal(rx.test(adv), false);
        dt = Math.min(dt, performance.now() - t0);
      }
      assert.ok(dt <= 10, `${pat} 100 KB mismatch took ${dt.toFixed(2)}ms`);
      assert.equal(rx.test(`${'a'.repeat(256)}0`), true);
    }

    const capShift = compileLinearOrNativeRegExp('(?<head>a{50})(?<tail>[0-9]{50})', 'd');
    assert.ok(capShift instanceof LinearRegExp);
    const hitStr = `${'z'.repeat(1000)}${'a'.repeat(50)}${'7'.repeat(50)}`;
    const m = capShift.exec(hitStr);
    assert.ok(m !== null);
    assert.equal(m.index, 1000);
    assert.equal(m[1], 'a'.repeat(50));
    assert.equal(m[2], '7'.repeat(50));
    assert.equal(m.groups?.['head'], 'a'.repeat(50));
    assert.deepEqual(m.indices?.[2], [1050, 1100]);

    // 5. F-4c Layer 3.3 Sipser exponential-DFA guards (all 7 probes fail <= 5 ms; anchored allowed)
    const sipserProbes = [
      'a[ab]{1000}0',
      'a(?:a|b|c|d){500}0',
      'a.{200}0',
      'a[ab]{250}0',
      'a.{128}0',
      'a(?:a|b){128}0',
      'a.{64}0',
    ];
    for (let w = 0; w < 5; w += 1) {
      for (const sip of sipserProbes) {
        try {
          analyzeJsRegexSafety(sip);
        } catch {
          // Expected warmup rejection
        }
      }
    }
    for (const sip of sipserProbes) {
      let bestMs = Number.POSITIVE_INFINITY;
      for (let run = 0; run < 3; run += 1) {
        const t0 = performance.now();
        assert.throws(
          () => analyzeJsRegexSafety(sip),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
        );
        bestMs = Math.min(bestMs, performance.now() - t0);
      }
      assert.ok(bestMs <= FAST_GUARD_BUDGET_MS, `Sipser rejection for ${sip} took ${bestMs.toFixed(2)}ms (> 5 ms)`);
    }
    const anchoredSipser = analyzeJsRegexSafety('^a[ab]{256}0');
    assert.equal(anchoredSipser.safe, true);
  });

  it('closes Sipser/exponential-DFA bypasses, runs Shift-And (?m)^ & a{1001,} <= 5 ms cold/multi-row, and preserves DuckDB wsass/anchored', async () => {
    const tmpDir = makeTempDir('j-sigma-veto-reg-');
    const dk = await DuckDbSigmaEngine.create({
      dbPath: path.join(tmpDir, 'veto.duckdb'),
      memoryLimit: '128MB',
    });
    const sq = new SqliteSigmaEngine();
    const dsl = new InMemoryOpenSearchDslEngine();
    try {
      let seed = 918273645;
      let randAB = '';
      for (let i = 0; i < 100_000; i += 1) {
        seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
        randAB += ((seed >>> 30) & 1) === 1 ? 'a' : 'b';
      }
      const a100k = 'a'.repeat(100_000);
      const aabb100k = 'aabb'.repeat(25_000);
      const mlMiss100k = `\n${'a'.repeat(999)}`.repeat(100);
      const mlHit100k = `${mlMiss100k.slice(0, 99_000)}\r${'a'.repeat(250)}0`;

      await dk.loadEvents([
        { event_uid: 'r-a', logsource_product: 'windows', logsource_category: 'process_creation', process_cmd_line: a100k },
        { event_uid: 'r-aabb', logsource_product: 'windows', logsource_category: 'process_creation', process_cmd_line: aabb100k },
        { event_uid: 'r-rand', logsource_product: 'windows', logsource_category: 'process_creation', process_cmd_line: randAB },
        { event_uid: 'r-ml', logsource_product: 'windows', logsource_category: 'process_creation', process_cmd_line: mlHit100k },
      ]);
      sq.loadEvents([
        { event_uid: 'r-a', logsource_product: 'windows', logsource_category: 'process_creation', process_cmd_line: a100k },
        { event_uid: 'r-rand', logsource_product: 'windows', logsource_category: 'process_creation', process_cmd_line: randAB },
      ]);
      dsl.loadEvents([
        { event_uid: 'r-rand', logsource_product: 'windows', logsource_category: 'process_creation', process_cmd_line: randAB },
      ]);

      // 1. All Sipser & unanchored exponential-DFA bypass patterns reject <= 5 ms on both policies and all 3 engines
      const rejectedBypasses = [
        '(?:aa|bb){500}0',
        '(?:(?:aa|bb){2}){250}0',
        '(?:(?:aa|bb){32}){2}0',
        '(?:c(?:aa|bb)){250}0',
        '(?:(?:a[ab]){2}){125}0',
        'a(?:aa|ab){500}0',
        'b+[ab]{1000}0',
        'a+[ab]{1000}0',
        '(?:a|b+)[ab]{1000}0',
        '(?:^|a)[ab]{1000}0',
        '(a[ab]){500}0',
        'b+[ab]{0,200}0',
        'b+[ab]{1,200}0',
      ];
      for (let w = 0; w < 5; w += 1) {
        for (const pat of rejectedBypasses) {
          for (const policy of ['sigma', 'runtime'] as const) {
            try {
              compileLinearOrNativeRegExp(pat, '', { policy });
            } catch {
              // Expected warmup rejection
            }
          }
        }
      }
      for (const pat of rejectedBypasses) {
        for (const policy of ['sigma', 'runtime'] as const) {
          let dt = Number.POSITIVE_INFINITY;
          for (let run = 0; run < 3; run += 1) {
            const t0 = performance.now();
            assert.throws(
              () => compileLinearOrNativeRegExp(pat, '', { policy }),
              (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
              `Expected ${policy} rejection for ${pat}`,
            );
            dt = Math.min(dt, performance.now() - t0);
          }
          assert.ok(dt <= FAST_GUARD_BUDGET_MS, `${policy} rejection for ${pat} took ${dt.toFixed(2)}ms (> 5ms)`);
        }
        assert.throws(
          () => compileJsRegExp(pat),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
        );
        for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
          const yaml = `title: Bypass ${pat}\nlogsource:\n  product: windows\n  category: process_creation\ndetection:\n  sel:\n    CommandLine|re: ${JSON.stringify(pat)}\n  condition: sel\n`;
          const res = compileSigmaRule(yaml, { targetDialect: dialect });
          assert.equal(res.valid, false, `${dialect} must reject ${pat}`);
          assert.match(res.errors[0] ?? '', /ERR_SIGMA_REGEX_REDOS_REJECTED/);
        }
        assert.throws(
          () =>
            dsl.evaluateRule({
              valid: true,
              ruleId: `dsl-bypass-${pat}`,
              title: 'DSL bypass',
              errors: [],
              compiledQueryJson: { regexp: { process_cmd_line: pat } },
            }),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
        );
      }

      // 2. Shift-And (?m)^ & a{1001,} & end-anchored [^\\]{1,256}$ run <= 5 ms on 100 KB multi-row inputs with full .exec() parity
      const mlCompiled = compileJsRegExp('(?m)^(?:a|b){250}0').regex;
      assert.ok(mlCompiled instanceof LinearRegExp);
      for (let w = 0; w < 5; w += 1) {
        assert.equal(mlCompiled.test(mlMiss100k), false);
      }
      let mlMissMs = Number.POSITIVE_INFINITY;
      for (let run = 0; run < 3; run += 1) {
        const tMlMiss = performance.now();
        assert.equal(mlCompiled.test(mlMiss100k), false);
        mlMissMs = Math.min(mlMissMs, performance.now() - tMlMiss);
      }
      assert.ok(mlMissMs <= FAST_GUARD_BUDGET_MS, `(?m)^(?:a|b){250}0 100KB miss took ${mlMissMs.toFixed(2)}ms`);
      assert.equal(mlCompiled.test(mlHit100k), true);
      const mlExec = mlCompiled.exec(mlHit100k);
      assert.equal(mlExec?.[0], `${'a'.repeat(250)}0`);
      const stickyMl = compileLinearOrNativeRegExp('^(?:a|b){100}0', 'my');
      assert.ok(stickyMl instanceof LinearRegExp);
      stickyMl.lastIndex = 1;
      assert.equal(stickyMl.test(`\n${'a'.repeat(100)}0`), true);
      stickyMl.lastIndex = 2;
      assert.equal(stickyMl.test(`\nx${'a'.repeat(100)}0`), false);

      const plusTrailing = compileLinearOrNativeRegExp('a{1001,}');
      assert.ok(plusTrailing instanceof LinearRegExp);
      for (let w = 0; w < 5; w += 1) {
        assert.equal(plusTrailing.test(a100k), true);
      }
      let plusMs = Number.POSITIVE_INFINITY;
      for (let run = 0; run < 3; run += 1) {
        const tPlus = performance.now();
        assert.equal(plusTrailing.test(a100k), true);
        plusMs = Math.min(plusMs, performance.now() - tPlus);
      }
      assert.ok(plusMs <= FAST_GUARD_BUDGET_MS, `a{1001,} 100KB took ${plusMs.toFixed(2)}ms`);
      assert.equal(plusTrailing.exec(`zz${'a'.repeat(1050)}zz`)?.[0], 'a'.repeat(1050));

      const endWin = compileJsRegExp('[^\\\\]{1,256}$').regex;
      assert.ok(endWin instanceof LinearRegExp);
      const endWinMiss = `${a100k}\\`;
      for (let w = 0; w < 5; w += 1) {
        assert.equal(endWin.test(endWinMiss), false);
      }
      let endWinMs = Number.POSITIVE_INFINITY;
      for (let run = 0; run < 3; run += 1) {
        const tEndWin = performance.now();
        assert.equal(endWin.test(endWinMiss), false);
        endWinMs = Math.min(endWinMs, performance.now() - tEndWin);
      }
      assert.ok(endWinMs <= FAST_GUARD_BUDGET_MS, `[^\\\\]{1,256}$ 100KB miss took ${endWinMs.toFixed(2)}ms`);
      assert.equal(endWin.exec(`\\\\${'a'.repeat(300)}`)?.index, 46);

      // 3. Preserved SigmaHQ wsass, (?:ab){200}0, [ab]+[ab]{256}0, and anchored ^(?:aa|bb){120}0$ compile and run cleanly on DuckDB
      for (const safePat of [
        '(?i)\\.exe["\']?\\s+[^"]{0,64}werfaultsecure\\.exe["\']?\\s+\\d{2,10}',
        '(?:ab){200}0',
        '[ab]+[ab]{256}0',
        '^(?:aa|bb){120}0$',
        '(?:(?:a|b){2}){120}0',
      ]) {
        const y = `title: Safe\nlogsource:\n  product: windows\n  category: process_creation\ndetection:\n  sel:\n    CommandLine|re: ${JSON.stringify(safePat)}\n  condition: sel\n`;
        const compiled = compileSigmaRule(y, { targetDialect: 'duckdb' });
        assert.equal(compiled.valid, true, `DuckDB should accept preserved pattern ${safePat}`);
        const res = await dk.evaluateRule(compiled);
        assert.deepEqual(res.matchedEventUids, safePat === '(?:(?:a|b){2}){120}0' ? ['r-ml'] : []);
      }
    } finally {
      await dk.close();
      sq.close();
    }
  });

  it('closes F-5a alternation Sipser, F-5b assertion-aware Lazy-DFA & assertion Sipser, and F-5c multi-char prefix Sipser <= 5 ms while preserving guarded patterns', async () => {
    const tmpDir = makeTempDir('j-sigma-f5-reg-');
    const dk = await DuckDbSigmaEngine.create({
      dbPath: path.join(tmpDir, 'f5.duckdb'),
      memoryLimit: '128MB',
    });
    const sq = new SqliteSigmaEngine();
    const dsl = new InMemoryOpenSearchDslEngine();
    try {
      const nlA100k = '\na'.repeat(50_000);
      const spaceA100k = ' a'.repeat(50_000);
      let seed = 0x12345678;
      const randAbc100k = Array.from({ length: 100_000 }, () => {
        seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
        return 'abc'[seed % 3]!;
      }).join('');

      await dk.loadEvents([
        { event_uid: 'r-nl', logsource_product: 'windows', logsource_category: 'process_creation', process_cmd_line: nlA100k },
        { event_uid: 'r-abc', logsource_product: 'windows', logsource_category: 'process_creation', process_cmd_line: randAbc100k },
      ]);
      sq.loadEvents([
        { event_uid: 'r-nl', logsource_product: 'windows', logsource_category: 'process_creation', process_cmd_line: nlA100k },
        { event_uid: 'r-space', logsource_product: 'windows', logsource_category: 'process_creation', process_cmd_line: spaceA100k },
        { event_uid: 'r-abc', logsource_product: 'windows', logsource_category: 'process_creation', process_cmd_line: randAbc100k },
      ]);
      dsl.loadEvents([
        { event_uid: 'r-nl', logsource_product: 'windows', logsource_category: 'process_creation', process_cmd_line: nlA100k },
        { event_uid: 'r-abc', logsource_product: 'windows', logsource_category: 'process_creation', process_cmd_line: randAbc100k },
      ]);

      // 1. Unit-verify capSipserTargets (keep-31+1 OR-merge with canMatchEmpty: every) and minterm assertion classes
      const targets35 = Array.from({ length: 35 }, (_, idx) => {
        const m = new Uint32Array(2);
        m[idx >>> 5] = (1 << (idx & 31)) >>> 0;
        return {
          firstMask: m,
          maxRep: 100 + idx,
          expandedAtoms: 100 + idx,
          canMatchEmpty: idx !== 0,
        };
      });
      const cappedTargets = capSipserTargets(targets35, 2);
      assert.equal(cappedTargets.length, 32);
      assert.equal(cappedTargets[31]!.canMatchEmpty, false);
      assert.equal(cappedTargets[31]!.maxRep, 103);

      const wordAst = parseJsRegexAst('\\b[a-z ]{64}', '');
      const wordPart = buildMintermPartition(wordAst.ast);
      const clsA = wordPart.asciiClass[97]!;
      const clsSp = wordPart.asciiClass[32]!;
      const spaceWordMask = new Uint32Array(wordPart.predWords);
      spaceWordMask[clsA >>> 5] = (spaceWordMask[clsA >>> 5]! | (1 << (clsA & 31))) >>> 0;
      spaceWordMask[clsSp >>> 5] = (spaceWordMask[clsSp >>> 5]! | (1 << (clsSp & 31))) >>> 0;
      assert.equal(maskHasBothKinds(spaceWordMask, wordPart.clsIsWord, wordPart.numRuntimeClasses), true);
      const wordOnlyMask = new Uint32Array(wordPart.predWords);
      wordOnlyMask[clsA >>> 5] = (wordOnlyMask[clsA >>> 5]! | (1 << (clsA & 31))) >>> 0;
      assert.equal(maskHasBothKinds(wordOnlyMask, wordPart.clsIsWord, wordPart.numRuntimeClasses), false);

      // 2. All F-5a, F-5b Layer (b), and F-5c probes reject <= 5 ms across compile, dialects, plugins, & DSL
      const f5RejectProbes = [
        // F-5a
        'a(?:[ab]{1000}|0+)0',
        'a(?:[ab]{250}|0+)0',
        'a(?:.{200}|0+)0',
        'a(?:[ab]{200}|0+)0',
        'a(?:.{64}|0+)0',
        'a(?:[ab]{128}|0+)0',
        'a(?:[ab]{32}[ab]{32}|0+)0',
        'a(?:[ab]{1000})+0',
        'a(?:[ab]{1000}|0+)+0',
        // F-5b Layer (b)
        '\\B.{1000}0',
        '\\b.{1000}0',
        '\\b[a-z ]{1000}0',
        '\\b.{500}0',
        '\\b.{250}0',
        '\\b.{200}0',
        '(?m)^[a-z\\n]{1000}0',
        '(?m)$[a-z\\n]{1000}0',
        '(?:\\b[a-z ]{2}){64}0',
        // F-5b/a absorbed single-char prefix chain bypasses (#8)
        '\\B[a-z ].[a-z ]{1000}0',
        '\\b[a-z ][a-z ]{1000}0',
        '\\b.[a-z ]{1000}0',
        '\\b[a-z ].[a-z ]{1000}0',
        '\\b[a-z ](?:[a-z ]{1000}|0+)0',
        '(?m)^[a-z\\n][a-z\\n]{1000}0',
        '(?m)^[a-z\\n](?:[a-z\\n]{1000}|0+)0',
        'a[ab][ab]{1000}0',
        'a..{200}0',
        'a.(?:.{200}|0+)0',
        // F-5c
        '(?:aa|bb|cc)[abc]{990,1000}0',
        '(?:abc|acb)[abc]{990,1000}0',
        'abc[abc]{990,1000}0',
        '(?:abc)[abc]{990,1000}0',
        'abcd[abcd]{200}0',
        'abcd[abcd]{200,1000}0',
        'abcd[abcd]{990,1000}0',
        '(?:(?:aa|bb|cc)[abc]){64}0',
      ];
      for (const pat of f5RejectProbes) {
        const jsPat = pat.startsWith('(?m)') ? pat.slice(4) : pat;
        const jsFlags = pat.startsWith('(?m)') ? 'm' : '';
        assert.throws(
          () => compileJsRegExp(pat),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
        );
        assert.throws(
          () => compileLinearOrNativeRegExp(jsPat, jsFlags, { policy: 'runtime' }),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
        );
        for (let w = 0; w < 4; w += 1) {
          try {
            compileJsRegExp(pat);
          } catch {
            // Expected warmup rejection
          }
        }
        let f5BestMs = Number.POSITIVE_INFINITY;
        for (let run = 0; run < 3; run += 1) {
          const t0 = performance.now();
          assert.throws(
            () => compileJsRegExp(pat),
            (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          );
          f5BestMs = Math.min(f5BestMs, performance.now() - t0);
        }
        assert.ok(f5BestMs <= FAST_GUARD_BUDGET_MS, `Warm rejection for ${pat} took ${f5BestMs.toFixed(2)}ms (> 5 ms)`);

        const yaml = `title: F5 ${pat}\nlogsource:\n  product: windows\n  category: process_creation\ndetection:\n  sel:\n    CommandLine|re: ${JSON.stringify(pat)}\n  condition: sel\n`;
        for (const dialect of ['sqlite', 'duckdb', 'opensearch_dsl'] as const) {
          const res = compileSigmaRule(yaml, { targetDialect: dialect });
          assert.equal(res.valid, false, `${dialect} must reject ${pat}`);
          const codeRe =
            dialect === 'opensearch_dsl'
              ? /ERR_SIGMA_REGEX_(?:REDOS_REJECTED|UNSUPPORTED_LUCENE)/
              : /ERR_SIGMA_REGEX_REDOS_REJECTED/;
          assert.match(res.errors[0] ?? '', codeRe);
        }
        for (const plugin of [splunkSplDialectPlugin, kqlDialectPlugin, qradarAqlDialectPlugin]) {
          const res = compileSigmaRuleWithPlugin(yaml, plugin);
          assert.equal(res.valid, false, `${plugin.id} must reject ${pat}`);
          assert.match(res.errors[0] ?? '', /ERR_SIGMA_REGEX_REDOS_REJECTED/);
        }
        assert.throws(
          () =>
            dsl.evaluateRule({
              valid: true,
              ruleId: `f5-dsl-${pat}`,
              title: 'F5 DSL',
              errors: [],
              compiledQueryJson: { regexp: { process_cmd_line: pat } },
            }),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
        );
      }

      // 3. F-5b Layer (a): Assertion-aware Lazy-DFA runs <= 5 ms on 100 KB with active DFA and ECMA-262 parity
      const dfaCases = [
        { pat: '(?m)[a-z\\n]{256}$0', miss: nlA100k, hit: null },
        { pat: '(?m)[a-z\\n]{250}$0', miss: nlA100k, hit: null },
        { pat: '(?m)[a-z\\n]{256}(?:$1|0)', miss: nlA100k, hit: `${'a'.repeat(256)}0` },
        { pat: '(?m)[a\\n]{256}(?:^0|0)', miss: nlA100k, hit: `${'a'.repeat(256)}0` },
        { pat: '\\b\\w{256}0', miss: spaceA100k, hit: ` ${'a'.repeat(256)}0` },
      ];
      for (const tc of dfaCases) {
        const jsPat = tc.pat.startsWith('(?m)') ? tc.pat.slice(4) : tc.pat;
        const jsFlags = tc.pat.startsWith('(?m)') ? 'm' : '';
        const compiled = compileJsRegExp(tc.pat).regex;
        assert.ok(compiled instanceof LinearRegExp, `${tc.pat} must route to LinearRegExp`);

        const parsed = parseJsRegexAst(jsPat, jsFlags);
        const part = buildMintermPartition(parsed.ast);
        const nfa = buildNfa(parsed.ast, part, 'runtime', MAX_RUNTIME_NFA_STATES + 1);
        const pOff = new Int32Array(nfa.numStates);
        for (let s = 0; s < nfa.numStates; s += 1) {
          const pid = nfa.predId[s]!;
          pOff[s] = pid >= 0 ? pid * part.predWords : 0;
        }
        const runner = new LazyDfaRunner(nfa, part, pOff, !parsed.isStartAnchored);
        assert.equal(runner.hasMatch(tc.miss, 0), false);
        assert.equal(runner.hasActiveDfa(), true, `${tc.pat} LazyDfaRunner must stay active`);

        compiled.test('warmup');
        let bestMs = Number.POSITIVE_INFINITY;
        for (let k = 0; k < 5; k += 1) {
          const t0 = performance.now();
          assert.equal(compiled.test(tc.miss), false);
          bestMs = Math.min(bestMs, performance.now() - t0);
        }
        assert.ok(bestMs <= FAST_GUARD_BUDGET_MS, `${tc.pat} 100 KB Lazy-DFA miss took ${bestMs.toFixed(2)}ms (> 5ms)`);
        if (tc.hit !== null) {
          const native = new RegExp(jsPat, jsFlags);
          assert.equal(compiled.test(tc.hit), native.test(tc.hit));
          assert.equal(compiled.exec(tc.hit)?.[0], native.exec(tc.hit)?.[0]);
        }
      }

      // Differential ECMA-262 match parity across line terminators & word boundaries
      for (const [pat, flags, samples] of [
        ['^a$', 'm', ['', 'a', 'x\na\ny', 'x\r\na\r\ny', 'x\u2028a\u2029y', 'ab']],
        ['[a\\n]{3}(?:$\\n|0)', 'm', ['aaa0', 'aaa\n', 'aaa\n1', 'aa\n\n']],
        ['\\b[a-z]{3}\\b', '', ['abc', ' abc ', 'xabcy', 'a_bcd', '0abc ']],
        ['\\B[a-z]{3}\\B', '', ['xabcy', ' abc ', 'abc', '123']],
      ] as const) {
        const lin = new LinearRegExp(pat, flags);
        const nat = new RegExp(pat, flags);
        for (const s of samples) {
          assert.equal(lin.test(s), nat.test(s), `Parity mismatch on /${pat}/${flags} for ${JSON.stringify(s)}`);
          assert.equal(lin.exec(s)?.[0] ?? null, nat.exec(s)?.[0] ?? null);
        }
      }

      // 4. Preserved safe patterns (Copy-Item, wsass, ProgramData, [ab]+[ab]{256}0, (?m)^(?:a|b){250}0, \b\w{256}0)
      const copyPat = '(Copy-Item|cpi) .{2,128} -Destination .{1,32}\\\\Windows\\\\(System32|SysWOW64)';
      const copyRx = compileJsRegExp(copyPat).regex;
      assert.equal(copyRx instanceof LinearRegExp, false);
      assert.equal(analyzeJsRegexSafety('^(?:a|b){100}0', 'my').safe, true);
      assert.equal(analyzeJsRegexSafety('(?:[Pp]rogram[Dd]ata|Users)\\\\[^\\\\]{1,256}$').safe, true);
      for (const safePat of [
        '(?m)^(?:a|b){250}0',
        '[ab]+[ab]{256}0',
        '(?i)\\.exe["\']?\\s+[^"]{0,64}werfaultsecure\\.exe["\']?\\s+\\d{2,10}',
      ]) {
        const y = `title: F5 Safe\nlogsource:\n  product: windows\n  category: process_creation\ndetection:\n  sel:\n    CommandLine|re: ${JSON.stringify(safePat)}\n  condition: sel\n`;
        const sqRule = compileSigmaRule(y, { targetDialect: 'sqlite' });
        const dkRule = compileSigmaRule(y, { targetDialect: 'duckdb' });
        assert.equal(sqRule.valid, true);
        assert.equal(dkRule.valid, true);
        assert.deepEqual(sq.evaluateRule(sqRule).matchedEventUids, []);
        assert.deepEqual((await dk.evaluateRule(dkRule)).matchedEventUids, []);
      }
    } finally {
      await dk.close();
      sq.close();
    }
  });

  it('bounds SparseDfaTransCache to 512 KiB, keeps high-class LazyDfaRunner active <= 5 ms, and windows late-hit .exec() <= 5 ms with ECMA-262 capture parity', () => {
    // 1. SparseDfaTransCache unit contract: 512 KiB fixed budget, injective 29-bit keys, 8-way probe + round-robin eviction, clear()
    const cache = new SparseDfaTransCache();
    assert.equal(cache.keys.length, 65_536);
    assert.equal(cache.vals.length, 65_536);
    assert.equal(cache.keys.byteLength + cache.vals.byteLength, 512 * 1024);
    assert.equal(cache.get(0, 0), DFA_UNCOMPUTED);

    const boundaryPairs: ReadonlyArray<readonly [number, number, number]> = [
      [0, 0, 10],
      [0, 65_535, 11],
      [1, 0, 12],
      [4095, 0, 13],
      [4095, 65_535, 14],
      [63, 4095, 15],
      [4095, 63, 16],
    ];
    for (const [st, cls, nextSt] of boundaryPairs) {
      cache.set(st, cls, nextSt);
    }
    for (const [st, cls, nextSt] of boundaryPairs) {
      assert.equal(cache.get(st, cls), nextSt, `Injective key miss at (${st}, ${cls})`);
    }
    cache.clear();
    for (const [st, cls] of boundaryPairs) {
      assert.equal(cache.get(st, cls), DFA_UNCOMPUTED);
    }

    // Collect 10 distinct (state, cls) pairs hashing to the exact same 16-bit bucket
    const hashBucket = (st: number, cls: number): number => {
      const key = (st + 1) * 65_536 + cls;
      const h = Math.imul(key ^ (key >>> 16), 0x45d9f3b);
      return (h ^ (h >>> 16)) & 0xffff;
    };
    const targetBucket = hashBucket(0, 0);
    const colliding: Array<readonly [number, number]> = [[0, 0]];
    for (let cls = 1; cls <= 65_535 && colliding.length < 10; cls += 1) {
      if (hashBucket(0, cls) === targetBucket) colliding.push([0, cls]);
    }
    for (let st = 1; st <= 4095 && colliding.length < 10; st += 1) {
      for (let cls = 0; cls <= 65_535 && colliding.length < 10; cls += 1) {
        if (hashBucket(st, cls) === targetBucket) colliding.push([st, cls]);
      }
    }
    assert.equal(colliding.length, 10);

    for (let i = 0; i < 8; i += 1) {
      const [st, cls] = colliding[i]!;
      cache.set(st, cls, 100 + i);
    }
    for (let i = 0; i < 8; i += 1) {
      const [st, cls] = colliding[i]!;
      assert.equal(cache.get(st, cls), 100 + i);
    }
    // 9th collision evicts slot (base + 0) -> colliding[0]
    cache.set(colliding[8]![0], colliding[8]![1], 108);
    assert.equal(cache.get(colliding[0]![0], colliding[0]![1]), DFA_UNCOMPUTED);
    for (let i = 1; i <= 8; i += 1) {
      assert.equal(cache.get(colliding[i]![0], colliding[i]![1]), 100 + i);
    }
    // Updating an existing item in place does not evict peers
    cache.set(colliding[5]![0], colliding[5]![1], 205);
    assert.equal(cache.get(colliding[5]![0], colliding[5]![1]), 205);
    assert.equal(cache.get(colliding[1]![0], colliding[1]![1]), 101);
    // 10th collision evicts slot (base + 1) -> colliding[1]
    cache.set(colliding[9]![0], colliding[9]![1], 109);
    assert.equal(cache.get(colliding[1]![0], colliding[1]![1]), DFA_UNCOMPUTED);
    assert.equal(cache.get(colliding[9]![0], colliding[9]![1]), 109);
    // clear() resets entries and evictCursor back to 0
    cache.clear();
    for (let i = 0; i < 9; i += 1) {
      cache.set(colliding[i]![0], colliding[i]![1], 300 + i);
    }
    assert.equal(cache.get(colliding[0]![0], colliding[0]![1]), DFA_UNCOMPUTED);
    assert.equal(cache.get(colliding[8]![0], colliding[8]![1]), 308);

    // 2. High-class (600 distinct non-ASCII classes, 50-rep) LazyDfaRunner stays active via SparseDfaTransCache <= 5 ms
    let seed = 0x51a7b3c9;
    let randAB100k = '';
    for (let i = 0; i < 100_000; i += 1) {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      randAB100k += ((seed >>> 30) & 1) === 1 ? 'a' : 'b';
    }
    const chars600 = Array.from({ length: 600 }, (_, i) => String.fromCharCode(0x100 + i));
    const pat600 = `(?:${chars600.join('|')})?[ab]{50}0`;
    const parsed600 = parseJsRegexAst(pat600, '');
    const part600 = buildMintermPartition(parsed600.ast);
    assert.ok(part600.numRuntimeClasses >= 603);
    const nfa600 = buildNfa(parsed600.ast, part600, 'runtime', MAX_RUNTIME_NFA_STATES + 1);
    const pOff600 = new Int32Array(nfa600.numStates);
    for (let s = 0; s < nfa600.numStates; s += 1) {
      const pid = nfa600.predId[s]!;
      pOff600[s] = pid >= 0 ? pid * part600.predWords : 0;
    }
    const runner600 = new LazyDfaRunner(nfa600, part600, pOff600, !parsed600.isStartAnchored);
    assert.equal(runner600.hasMatch(randAB100k, 0), false);
    assert.equal(runner600.hasActiveDfa(), true);
    let best600Ms = Number.POSITIVE_INFINITY;
    for (let k = 0; k < 5; k += 1) {
      const t0 = performance.now();
      assert.equal(runner600.hasMatch(randAB100k, 0), false);
      assert.equal(runner600.findFirstMatchEndBound(randAB100k, 0), -1);
      best600Ms = Math.min(best600Ms, performance.now() - t0);
    }
    assert.ok(best600Ms <= FAST_GUARD_BUDGET_MS, `600-class LazyDfaRunner 100 KB miss took ${best600Ms.toFixed(2)}ms (> 5 ms)`);
    assert.equal(runner600.hasActiveDfa(), true);
    const hit600 = `${chars600[555]!}${'a'.repeat(50)}0`;
    assert.equal(runner600.hasMatch(hit600, 0), true);
    assert.equal(runner600.findFirstMatchEndBound(hit600, 0), 52);

    // End-to-end LinearRegExp with > 512 minterm classes and <= 1,000 pattern chars via binary-coded overlapping char classes
    const highClassGroups = Array.from({ length: 10 }, (_, bit) => {
      let body = '';
      let i = 0;
      while (i < 520) {
        if (((i >>> bit) & 1) === 0) { i += 1; continue; }
        const start = i;
        while (i < 520 && ((i >>> bit) & 1) !== 0) i += 1;
        const end = i - 1;
        const c0 = String.fromCharCode(0x100 + start);
        const c1 = String.fromCharCode(0x100 + end);
        body += start === end ? c0 : start + 1 === end ? `${c0}${c1}` : `${c0}-${c1}`;
      }
      return `[${body}]`;
    }).join('');
    const highClassLinPat = `${highClassGroups}a.*xyz.*b`;
    const highClassPart = buildMintermPartition(parseJsRegexAst(highClassLinPat, '').ast);
    assert.ok(highClassPart.numRuntimeClasses > 512, `Expected > 512 minterm classes, got ${highClassPart.numRuntimeClasses}`);
    const highClassRx = compileLinearOrNativeRegExp(highClassLinPat);
    assert.ok(highClassRx instanceof LinearRegExp);
    assert.ok(compileJsRegExp(highClassLinPat).regex instanceof LinearRegExp);
    highClassRx.test('warmup');
    let bestEndToEnd600Ms = Number.POSITIVE_INFINITY;
    for (let k = 0; k < 5; k += 1) {
      const t0 = performance.now();
      assert.equal(highClassRx.test(randAB100k), false);
      bestEndToEnd600Ms = Math.min(bestEndToEnd600Ms, performance.now() - t0);
    }
    assert.ok(bestEndToEnd600Ms <= FAST_GUARD_BUDGET_MS, `High-class LinearRegExp 100 KB miss took ${bestEndToEnd600Ms.toFixed(2)}ms (> 5 ms)`);
    const hitHighClass = `${Array.from({ length: 10 }, (_, b) => String.fromCharCode(0x100 + (1 << b))).join('')}a_xyz_b`;
    assert.equal(highClassRx.test(hitHighClass), true);

    // 3. stripAstCaptures + fuseRuntimeAltOfClassAst structural sharing & ECMA-262 capture/flag parity
    const capFreeAst = parseJsRegexAst('[ab]{10}0', '').ast;
    assert.equal(stripAstCaptures(capFreeAst), capFreeAst);
    const capAltPat = `(?:${Array.from({ length: 20 }, (_, i) => `(${String.fromCharCode(0x100 + i)})`).join('|')})0`;
    const parsedCapAlt = parseJsRegexAst(capAltPat, '');
    const strippedCapAlt = stripAstCaptures(parsedCapAlt.ast);
    const fusedStripped = fuseRuntimeAltOfClassAst(strippedCapAlt, buildMintermPartition(parsedCapAlt.ast));
    assert.equal(fusedStripped.ast.kind, 'seq');
    if (fusedStripped.ast.kind === 'seq') {
      assert.equal(fusedStripped.ast.items[0]?.kind, 'class');
    }

    for (const [pat, flags, samples] of [
      ['(?<lead>a|b)(?:(c)|(d))?\\b(?<tail>[a-z]{2})', 'dg', ['xacxy bdzz', 'bc00 acqr', 'xx']],
      ['^(?<line>(?:[a-z]{1,3}|123))\\b', 'mg', ['abc def\n123 ghi\n_bad']],
      ['(?:(Ā)|(ā)|(Ă)){1,2}[ab]{2}', 'g', ['zzĀĂab yyāab']],
    ] as const) {
      const lin = new LinearRegExp(pat, flags);
      const nat = new RegExp(pat, flags);
      for (const s of samples) {
        lin.lastIndex = 0;
        nat.lastIndex = 0;
        while (true) {
          const lm = lin.exec(s);
          const nm = nat.exec(s);
          assert.equal(lm === null, nm === null, `Nullability mismatch for /${pat}/${flags} on ${s}`);
          if (lm === null || nm === null) break;
          assert.equal(lm.index, nm.index);
          assert.deepEqual([...lm], [...nm]);
          assert.deepEqual(lm.groups, nm.groups);
          assert.deepEqual(lm.indices ? [...lm.indices] : undefined, nm.indices ? [...nm.indices] : undefined);
          assert.equal(lin.lastIndex, nat.lastIndex);
          if (lm[0] === '') {
            lin.lastIndex += 1;
            nat.lastIndex += 1;
          }
        }
      }
    }

    // 4. Late-hit .exec() <= 5 ms + leftmost-first parity on a[ab]{5}|b and anchored/boundary late hits
    const ab100k = 'ab'.repeat(50_000);
    const lateSimplePat = '[ab]{200,256}0';
    const lateSimpleRx = new LinearRegExp(lateSimplePat);
    const lateSimpleHit = `${ab100k}0`;
    lateSimpleRx.exec('warmup');
    let bestLateSimpleMs = Number.POSITIVE_INFINITY;
    let lateSimpleMatch: RegExpExecArray | null = null;
    for (let k = 0; k < 3; k += 1) {
      const t0 = performance.now();
      lateSimpleMatch = lateSimpleRx.exec(lateSimpleHit);
      bestLateSimpleMs = Math.min(bestLateSimpleMs, performance.now() - t0);
    }
    assert.ok(bestLateSimpleMs <= FAST_GUARD_BUDGET_MS, `Late-hit ${lateSimplePat} .exec() took ${bestLateSimpleMs.toFixed(2)}ms (> 5 ms)`);
    assert.equal(lateSimpleMatch?.index, 99_744);
    assert.equal(lateSimpleMatch?.[0], `${'ab'.repeat(128)}0`);

    const cap5Branches = Array.from({ length: 5 }, (_, i) => `(${String.fromCharCode(0x100 + i)})`).join('|');
    const lateCapPat = `[ab]{200,256}(?:${cap5Branches})0`;
    const lateCapRx = new LinearRegExp(lateCapPat);
    const lateCapHit1 = `${ab100k}\u01000`;
    const lateCapHit4 = `${ab100k}\u01030`;
    for (let w = 0; w < 5; w += 1) {
      lateCapRx.exec(lateCapHit1);
      lateCapRx.exec(lateCapHit4);
    }
    let bestLateCapMs = Number.POSITIVE_INFINITY;
    let lateCapMatch: RegExpExecArray | null = null;
    for (let k = 0; k < 3; k += 1) {
      const t0 = performance.now();
      lateCapMatch = lateCapRx.exec(lateCapHit1);
      bestLateCapMs = Math.min(bestLateCapMs, performance.now() - t0);
    }
    assert.ok(bestLateCapMs <= FAST_GUARD_BUDGET_MS, `Late-hit 5-cap .exec() took ${bestLateCapMs.toFixed(2)}ms (> 5 ms)`);
    assert.equal(lateCapMatch?.index, 99_744);
    assert.equal(lateCapMatch?.[0], `${'ab'.repeat(128)}\u01000`);
    assert.equal(lateCapMatch?.[1], '\u0100');
    for (let c = 2; c <= 5; c += 1) {
      assert.equal(lateCapMatch?.[c], undefined);
    }
    let bestLateCap4Ms = Number.POSITIVE_INFINITY;
    let lateCapMatch4: RegExpExecArray | null = null;
    for (let k = 0; k < 3; k += 1) {
      const t0 = performance.now();
      lateCapMatch4 = lateCapRx.exec(lateCapHit4);
      bestLateCap4Ms = Math.min(bestLateCap4Ms, performance.now() - t0);
    }
    assert.ok(bestLateCap4Ms <= FAST_GUARD_BUDGET_MS, `Late-hit 5-cap branch 4 .exec() took ${bestLateCap4Ms.toFixed(2)}ms (> 5 ms)`);
    assert.equal(lateCapMatch4?.index, 99_744);
    assert.equal(lateCapMatch4?.[0], `${'ab'.repeat(128)}\u01030`);
    assert.equal(lateCapMatch4?.[4], '\u0103');
    for (const c of [1, 2, 3, 5]) {
      assert.equal(lateCapMatch4?.[c], undefined);
    }

    // Leftmost-first parity at late offsets where an earlier-ending alternative ('b') competes with a longer earlier-starting match
    const x100k = 'x'.repeat(100_000);
    for (const [pat, flags, tail] of [
      ['a[ab]{5}|b', '', 'abaaaaa'],
      ['(a[ab]{5})|(b)', '', 'abaaaaa'],
      ['(a[ab]{5})|(b)', '', 'baaaaa'],
      ['a[ab]{10}|b', '', `a${'b'.repeat(10)}`],
      ['(?m)^[ab]{200,256}0', '', `\n${'ab'.repeat(120)}0`],
      ['\\b[ab]{200,256}0', '', ` ${'ab'.repeat(120)}0`],
    ] as const) {
      const effectiveFlags = pat.startsWith('(?m)') ? 'm' : flags;
      const effectivePat = pat.startsWith('(?m)') ? pat.slice(4) : pat;
      const lin = new LinearRegExp(effectivePat, effectiveFlags);
      const nat = new RegExp(effectivePat, effectiveFlags);
      const fullInput = `${x100k}${tail}`;
      lin.exec('x'.repeat(300));
      let bestParityMs = Number.POSITIVE_INFINITY;
      let lm: RegExpExecArray | null = null;
      for (let k = 0; k < 3; k += 1) {
        const t0 = performance.now();
        lm = lin.exec(fullInput);
        bestParityMs = Math.min(bestParityMs, performance.now() - t0);
      }
      const nm = nat.exec(fullInput);
      assert.ok(bestParityMs <= FAST_GUARD_BUDGET_MS, `Late-offset parity ${pat} took ${bestParityMs.toFixed(2)}ms (> 5 ms)`);
      assert.equal(lm?.index, nm?.index);
      assert.deepEqual(lm ? [...lm] : null, nm ? [...nm] : null);
    }

    // Anchored-probe step-budget exhaustion fallback retains exact ECMA-262 leftmost-first parity
    const a100k = 'a'.repeat(100_000);
    for (const pat of ['a{200,256}0', '(a{200,256})0']) {
      const lin = new LinearRegExp(pat);
      const nat = new RegExp(pat);
      const advInput = `${a100k}x${'a'.repeat(200)}0`;
      lin.exec('x'.repeat(300));
      const lm = lin.exec(advInput);
      const nm = nat.exec(advInput);
      assert.equal(lm?.index, nm?.index);
      assert.deepEqual(lm ? [...lm] : null, nm ? [...nm] : null);
    }
  });

  it('closes F-9a wsass O(N) .exec() & /g .test(), <= 50 ms boolean, D-7 boolean 100 KB <= 25 ms, /g /y test parity, D-6 rejects, and D-9 O(M * N) scaling', () => {
    // 1. Strict 'sigma' policy rejections (>256 single repeat, >320 cumulative span, >1,000 chars, >16 captures)
    for (const rejectPat of ['a{257}', '[ab]{257}0', 'a{200}b{121}', `${'[a-z]'.repeat(200)}a`, '(a)'.repeat(17)]) {
      assert.throws(
        () => analyzeJsRegexSafety(rejectPat, '', { policy: 'sigma' }),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
        `Expected sigma reject for ${rejectPat.slice(0, 32)}`,
      );
      assert.throws(
        () => compileJsRegExp(rejectPat),
        (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
      );
    }

    // 2. Real SigmaHQ wsass: <= 50 ms boolean SLA (<= 25 ms compileJsRegExp, <= 5 ms non-/g & /g-miss) + D-9 O(N) .exec() & /g .test()
    const wsassPat = '\\.exe["\']?\\s+[^"]{0,64}werfaultsecure\\.exe["\']?\\s+\\d{2,10}';
    const wsassInput25k = `.exe${' '.repeat(24_950)}werfaultsecure.exe 1234`;
    const wsassInput = `.exe${' '.repeat(99_950)}werfaultsecure.exe 1234`;
    const wsassMiss = `.exe${' '.repeat(99_950)}other.exe 1234`;
    const wsassExecRx = new LinearRegExp(wsassPat, 'i');
    const wsassGlobalRx = new LinearRegExp(wsassPat, 'ig');
    const wsassCompiledRx = compileJsRegExp(wsassPat).regex;

    for (let w = 0; w < 5; w += 1) {
      wsassCompiledRx.test(wsassInput);
      wsassCompiledRx.test(wsassMiss);
      wsassExecRx.test(wsassInput);
      wsassExecRx.test(wsassMiss);
      wsassGlobalRx.lastIndex = 0;
      wsassGlobalRx.test(wsassMiss);
      wsassExecRx.exec(wsassInput25k);
      wsassExecRx.exec(wsassInput);
      wsassGlobalRx.lastIndex = 0;
      wsassGlobalRx.test(wsassInput25k);
      wsassGlobalRx.lastIndex = 0;
      wsassGlobalRx.test(wsassInput);
    }

    let wsassCompHitMs = Number.POSITIVE_INFINITY;
    let wsassCompMissMs = Number.POSITIVE_INFINITY;
    let wsassBoolHitMs = Number.POSITIVE_INFINITY;
    let wsassBoolMissMs = Number.POSITIVE_INFINITY;
    let wsassGlobalMissMs = Number.POSITIVE_INFINITY;
    for (let run = 0; run < 3; run += 1) {
      const tCh = performance.now();
      assert.equal(wsassCompiledRx.test(wsassInput), true);
      wsassCompHitMs = Math.min(wsassCompHitMs, performance.now() - tCh);

      const tCm = performance.now();
      assert.equal(wsassCompiledRx.test(wsassMiss), false);
      wsassCompMissMs = Math.min(wsassCompMissMs, performance.now() - tCm);

      const tBh = performance.now();
      assert.equal(wsassExecRx.test(wsassInput), true);
      wsassBoolHitMs = Math.min(wsassBoolHitMs, performance.now() - tBh);

      const tBm = performance.now();
      assert.equal(wsassExecRx.test(wsassMiss), false);
      wsassBoolMissMs = Math.min(wsassBoolMissMs, performance.now() - tBm);

      wsassGlobalRx.lastIndex = 0;
      const tGm = performance.now();
      assert.equal(wsassGlobalRx.test(wsassMiss), false);
      wsassGlobalMissMs = Math.min(wsassGlobalMissMs, performance.now() - tGm);
      assert.equal(wsassGlobalRx.lastIndex, 0);
    }
    assert.ok(wsassCompHitMs <= 25, `wsass compileJsRegExp 100 KB hit took ${wsassCompHitMs.toFixed(2)}ms (> 25 ms)`);
    assert.ok(wsassCompMissMs <= 25, `wsass compileJsRegExp 100 KB miss took ${wsassCompMissMs.toFixed(2)}ms (> 25 ms)`);
    assert.ok(wsassBoolHitMs <= FAST_GUARD_BUDGET_MS, `wsass non-/g 100 KB .test() hit took ${wsassBoolHitMs.toFixed(2)}ms (> 5 ms)`);
    assert.ok(wsassBoolMissMs <= FAST_GUARD_BUDGET_MS, `wsass non-/g 100 KB .test() miss took ${wsassBoolMissMs.toFixed(2)}ms (> 5 ms)`);
    assert.ok(wsassGlobalMissMs <= FAST_GUARD_BUDGET_MS, `wsass /g LazyDfa 100 KB miss took ${wsassGlobalMissMs.toFixed(2)}ms (> 5 ms)`);

    let wsassExecMs25 = Number.POSITIVE_INFINITY;
    let wsassExecMs100 = Number.POSITIVE_INFINITY;
    for (let run = 0; run < 3; run += 1) {
      const t25 = performance.now();
      const wsassMatch25 = wsassExecRx.exec(wsassInput25k);
      wsassExecMs25 = Math.min(wsassExecMs25, performance.now() - t25);
      assert.equal(wsassMatch25?.index, 0);
      assert.equal(wsassMatch25?.[0].length, 24_977);

      const t100 = performance.now();
      const wsassMatch = wsassExecRx.exec(wsassInput);
      wsassExecMs100 = Math.min(wsassExecMs100, performance.now() - t100);
      assert.equal(wsassMatch?.index, 0);
      assert.equal(wsassMatch?.[0].length, 99_977);
    }
    const wsassExecRatio = wsassExecMs100 / Math.max(0.5, wsassExecMs25);
    assert.ok(
      wsassExecMs100 <= FAST_GUARD_BUDGET_MS || wsassExecRatio <= 6.5,
      `wsass .exec() O(N) scaling T(100KB)/T(25KB) = ${wsassExecRatio.toFixed(2)}x (> 6.5x; ${wsassExecMs25.toFixed(2)}ms -> ${wsassExecMs100.toFixed(2)}ms)`,
    );

    let wsassTestGMs25 = Number.POSITIVE_INFINITY;
    let wsassTestGMs100 = Number.POSITIVE_INFINITY;
    for (let run = 0; run < 3; run += 1) {
      wsassGlobalRx.lastIndex = 0;
      const t25 = performance.now();
      const wsassHit25 = wsassGlobalRx.test(wsassInput25k);
      wsassTestGMs25 = Math.min(wsassTestGMs25, performance.now() - t25);
      assert.equal(wsassHit25, true);
      assert.equal(wsassGlobalRx.lastIndex, 24_977);

      wsassGlobalRx.lastIndex = 0;
      const t100 = performance.now();
      const wsassHit = wsassGlobalRx.test(wsassInput);
      wsassTestGMs100 = Math.min(wsassTestGMs100, performance.now() - t100);
      assert.equal(wsassHit, true);
      assert.equal(wsassGlobalRx.lastIndex, 99_977);
    }
    const wsassTestGRatio = wsassTestGMs100 / Math.max(0.5, wsassTestGMs25);
    assert.ok(
      wsassTestGMs100 <= FAST_GUARD_BUDGET_MS || wsassTestGRatio <= 6.5,
      `wsass /g .test() O(N) scaling T(100KB)/T(25KB) = ${wsassTestGRatio.toFixed(2)}x (> 6.5x; ${wsassTestGMs25.toFixed(2)}ms -> ${wsassTestGMs100.toFixed(2)}ms)`,
    );
    assert.equal(wsassGlobalRx.test(wsassInput), false);
    assert.equal(wsassGlobalRx.lastIndex, 0);
    assert.equal(wsassGlobalRx.test(wsassMiss), false);
    assert.equal(wsassGlobalRx.lastIndex, 0);

    // 3. compileJsRegExp boolean 100 KB evaluation on capture-bearing patterns <= 25 ms
    const ab100kMiss = 'ab'.repeat(50_000);
    const ab100kHit = `${ab100kMiss}0`;
    for (const capPat of ['([ab]+)([ab]{200})0', '(?<p>[ab]+)(?<q>[ab]{200})0', '(?:^)?([ab]+)([ab]{200})0']) {
      const { regex } = compileJsRegExp(capPat);
      for (let w = 0; w < 5; w += 1) {
        regex.test(ab100kMiss);
        regex.test(ab100kHit);
      }
      let missMs = Number.POSITIVE_INFINITY;
      for (let run = 0; run < 3; run += 1) {
        const tMiss = performance.now();
        assert.equal(regex.test(ab100kMiss), false);
        missMs = Math.min(missMs, performance.now() - tMiss);
      }
      assert.ok(missMs <= 25, `compileJsRegExp(${capPat}) 100 KB miss took ${missMs.toFixed(2)}ms (> 25 ms)`);

      let hitMs = Number.POSITIVE_INFINITY;
      for (let run = 0; run < 3; run += 1) {
        const tHit = performance.now();
        assert.equal(regex.test(ab100kHit), true);
        hitMs = Math.min(hitMs, performance.now() - tHit);
      }
      assert.ok(hitMs <= 25, `compileJsRegExp(${capPat}) 100 KB hit took ${hitMs.toFixed(2)}ms (> 25 ms)`);
    }

    // 4. ECMA-262 /g & /y .test() + lastIndex parity against native RegExp (capture-in-loop, zero-width loop, named captures)
    const parityCases: ReadonlyArray<readonly [string, readonly string[]]> = [
      ['(?:(a)|b)+', ['', 'ab', 'abaab', 'ccababa', 'baaa']],
      ['(?:(a)|b)*', ['', 'a', 'ab', 'xab']],
      ['(?:^)?([ab]+)([ab]{50})0', ['', `${'ab'.repeat(30)}0`, `xyz${'ab'.repeat(30)}0xyz${'ab'.repeat(30)}0`, `${'ab'.repeat(25)}0`]],
      ['(?<lead>a|b)(?:(?<mid>c)|d)*(?<end>[a-z]{2})', ['', 'acxybdzz', 'xxacpq', 'nomatch']],
    ];
    for (const [pat, samples] of parityCases) {
      for (const flags of ['g', 'y', 'gy']) {
        const lin = new LinearRegExp(pat, flags);
        const nat = new RegExp(pat, flags);
        for (const s of samples) {
          for (const initIdx of [0, 1, 3, s.length, s.length + 5]) {
            lin.lastIndex = initIdx;
            nat.lastIndex = initIdx;
            for (let step = 0; step < 6; step += 1) {
              const prevLinIdx = lin.lastIndex;
              const prevNatIdx = nat.lastIndex;
              const lRes = lin.test(s);
              const nRes = nat.test(s);
              assert.equal(lRes, nRes, `/g/y test parity mismatch /${pat}/${flags} on ${JSON.stringify(s)} step=${step}`);
              assert.equal(lin.lastIndex, nat.lastIndex, `lastIndex mismatch /${pat}/${flags} on ${JSON.stringify(s)} step=${step}`);
              if (!lRes) break;
              if (lin.lastIndex === prevLinIdx) lin.lastIndex = Number(lin.lastIndex) + 1;
              if (nat.lastIndex === prevNatIdx) nat.lastIndex = Number(nat.lastIndex) + 1;
            }
          }
        }
      }
    }

    // 5. D-9 linear O(M * N) scaling (T(100KB)/T(25KB) <= 6.5x or T(100KB) <= 5 ms) on LinearRegExp.exec()
    const scalingSpecs: ReadonlyArray<readonly [string, (n: number) => string]> = [
      ['([ab]+)([ab]{200})0', (n) => `${'ab'.repeat(n / 2)}0`],
      ['(?:^)?([ab]+)([ab]{200})0', (n) => `${'ab'.repeat(n / 2)}0`],
      ['a+a{30}0', (n) => `${'a'.repeat(n)}0`],
      ['(a+)(a{10})0', (n) => `${'a'.repeat(n)}0`],
    ];
    for (const [pat, mkInput] of scalingSpecs) {
      const rx = new LinearRegExp(pat);
      const in10k = mkInput(10_000);
      const in25k = mkInput(25_000);
      const in100k = mkInput(100_000);
      for (let w = 0; w < 5; w += 1) {
        rx.exec(in10k);
        rx.exec(in25k);
        rx.exec(in100k);
      }

      const m10 = rx.exec(in10k);
      assert.ok(m10 !== null && m10.index === 0 && m10[0].length === in10k.length);

      let ms25 = Number.POSITIVE_INFINITY;
      for (let run = 0; run < 3; run += 1) {
        const t25 = performance.now();
        const m25 = rx.exec(in25k);
        ms25 = Math.min(ms25, performance.now() - t25);
        assert.ok(m25 !== null && m25.index === 0 && m25[0].length === in25k.length);
      }

      let ms100 = Number.POSITIVE_INFINITY;
      for (let run = 0; run < 3; run += 1) {
        const t100 = performance.now();
        const m100 = rx.exec(in100k);
        ms100 = Math.min(ms100, performance.now() - t100);
        assert.ok(m100 !== null && m100.index === 0 && m100[0].length === in100k.length);
      }

      const ratio = ms100 / Math.max(0.5, ms25);
      assert.ok(
        ms100 <= FAST_GUARD_BUDGET_MS || ratio <= 6.5,
        `D-9 ${pat} scaling T(100KB)/T(25KB) = ${ratio.toFixed(2)}x (> 6.5x; ${ms25.toFixed(2)}ms -> ${ms100.toFixed(2)}ms)`,
      );
    }
  });

  it('enforces D-9 capture-span & bytecode work bounds <= 5 ms across policies and preserves O(N) scaling on multi-capture exec()', () => {
    const mkCap = (k: number, n: number): string => '([ab]+)' + '([ab])'.repeat(k - 2) + '([ab]{' + String(n) + '})0';

    // Non-subset multi-capture patterns exceeding capture-span budget or runtime capture cap reject <= 5 ms under both policies
    const rejectedCases: ReadonlyArray<readonly [string, string]> = [
      ['6cap_256', mkCap(6, 256)],
      ['8cap_256', mkCap(8, 256)],
      ['16cap_150', mkCap(16, 150)],
      ['16cap_200', mkCap(16, 200)],
      ['16cap_256', mkCap(16, 256)],
      ['32cap_120', mkCap(32, 120)],
      ['32cap_200', mkCap(32, 200)],
      ['33cap_120', mkCap(33, 120)],
      ['48cap_span60', mkCap(48, 12)],
      ['60cap_span61', '([ab]+)' + '([ab])'.repeat(59) + '0'],
      ['empty_200_ab0', '()'.repeat(200) + '[ab]+0'],
    ];
    for (const [label, pat] of rejectedCases) {
      const surfaces: ReadonlyArray<readonly [string, () => unknown]> = [
        ['analyzeJsRegexSafety(sigma)', () => analyzeJsRegexSafety(pat, '', { policy: 'sigma' })],
        ['compileJsRegExp', () => compileJsRegExp(pat)],
        ['analyzeJsRegexSafety(runtime)', () => analyzeJsRegexSafety(pat, '', { policy: 'runtime' })],
        ['new LinearRegExp', () => new LinearRegExp(pat)],
      ];
      for (const [surfaceName, invoke] of surfaces) {
        for (let w = 0; w < 5; w += 1) {
          assert.throws(
            invoke,
            (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
            `Warmup expected ERR_SIGMA_REGEX_REDOS_REJECTED for ${label} on ${surfaceName}`,
          );
        }
        let bestMs = Number.POSITIVE_INFINITY;
        for (let run = 0; run < 5; run += 1) {
          const t0 = performance.now();
          assert.throws(
            invoke,
            (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
            `Expected ERR_SIGMA_REGEX_REDOS_REJECTED for ${label} on ${surfaceName}`,
          );
          bestMs = Math.min(bestMs, performance.now() - t0);
        }
        assert.ok(bestMs <= FAST_GUARD_BUDGET_MS, `${label} ${surfaceName} rejection took ${bestMs.toFixed(2)}ms (> 5 ms)`);
      }
    }

    // Accepted boundary multi-capture patterns execute 10 KB / 25 KB / 100 KB LinearRegExp.exec() in O(N) with full capture parity
    const in10k = 'ab'.repeat(5_000) + '0';
    const in25k = 'ab'.repeat(12_500) + '0';
    const in100k = 'ab'.repeat(50_000) + '0';
    const acceptedCases: ReadonlyArray<{
      readonly label: string;
      readonly pat: string;
      readonly captures: number;
      readonly sigmaAllowed: boolean;
    }> = [
      { label: '4cap_256', pat: mkCap(4, 256), captures: 4, sigmaAllowed: true },
      { label: '5cap_256', pat: mkCap(5, 256), captures: 5, sigmaAllowed: true },
      {
        label: '4cap_320_lit',
        pat: '([ab]+)([ab])([ab])([ab]{256})' + '[ab]'.repeat(64) + '0',
        captures: 4,
        sigmaAllowed: true,
      },
      {
        label: '6cap_nest_249',
        pat: '([ab]+)' + '('.repeat(4) + '([ab]{249})' + ')'.repeat(4) + '0',
        captures: 6,
        sigmaAllowed: true,
      },
      { label: '16cap_80', pat: mkCap(16, 80), captures: 16, sigmaAllowed: true },
      { label: '32cap_15', pat: mkCap(32, 15), captures: 32, sigmaAllowed: false },
      {
        label: '32cap_nest_46',
        pat: '([ab]+)' + '('.repeat(30) + '([ab]{45})' + ')'.repeat(30) + '0',
        captures: 32,
        sigmaAllowed: false,
      },
    ];
    for (const tc of acceptedCases) {
      assert.equal(analyzeJsRegexSafety(tc.pat, '', { policy: 'runtime' }).safe, true, `${tc.label} runtime policy failed`);
      if (tc.sigmaAllowed) {
        assert.equal(analyzeJsRegexSafety(tc.pat, '', { policy: 'sigma' }).safe, true, `${tc.label} sigma policy failed`);
        assert.equal(compileJsRegExp(tc.pat).regex.test(in10k), true, `${tc.label} compileJsRegExp match failed`);
      } else {
        assert.throws(
          () => analyzeJsRegexSafety(tc.pat, '', { policy: 'sigma' }),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `${tc.label} expected sigma rejection (> 16 captures)`,
        );
        assert.throws(
          () => compileJsRegExp(tc.pat),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `${tc.label} compileJsRegExp expected sigma rejection (> 16 captures)`,
        );
      }

      const rx = new LinearRegExp(tc.pat);
      for (let w = 0; w < 3; w += 1) {
        rx.exec(in10k);
        rx.exec(in25k);
        rx.exec(in100k);
      }
      const m = rx.exec(in10k);
      assert.ok(m !== null && m.index === 0 && m[0].length === in10k.length, `${tc.label} full-input match failed`);
      assert.equal(m.length, tc.captures + 1, `${tc.label} expected ${tc.captures} capturing groups`);
      for (let c = 1; c <= tc.captures; c += 1) {
        assert.ok(typeof m[c] === 'string' && m[c]!.length >= 1, `${tc.label} capture group ${c} missing`);
      }

      let ms25 = Number.POSITIVE_INFINITY;
      for (let run = 0; run < 3; run += 1) {
        const t0 = performance.now();
        const m25 = rx.exec(in25k);
        ms25 = Math.min(ms25, performance.now() - t0);
        assert.ok(m25 !== null && m25.index === 0 && m25[0].length === in25k.length);
      }
      let ms100 = Number.POSITIVE_INFINITY;
      for (let run = 0; run < 3; run += 1) {
        const t0 = performance.now();
        const m100 = rx.exec(in100k);
        ms100 = Math.min(ms100, performance.now() - t0);
        assert.ok(m100 !== null && m100.index === 0 && m100[0].length === in100k.length);
      }
      const ratio = ms100 / Math.max(0.5, ms25);
      assert.ok(
        ms100 <= FAST_GUARD_BUDGET_MS || ratio <= 6.5,
        `${tc.label} D-9 O(N) scaling T(100KB)/T(25KB) = ${ratio.toFixed(2)}x (> 6.5x; ${ms25.toFixed(2)}ms -> ${ms100.toFixed(2)}ms)`,
      );
    }
  });

  it('verifies mandatory-prefix elision capture & /d parity, lazy a{97,}? parity, D-9 O(N) scaling, 100 KB boolean SLAs, Spot A/B bounds, and CQA-2 / /u / /v compile rejections', () => {
    // 1. ECMA-262 capture & /d indices parity for mandatory-prefix elision + lazy a{97,}? parity
    const prefixParityCases: ReadonlyArray<readonly [string, readonly string[]]> = [
      ['([ab]+)([ab]){256}0', [`${'ab'.repeat(129)}0`, `${'ab'.repeat(130)}x${'ab'.repeat(129)}0`, 'ab'.repeat(128)]],
      ['(?:(a)|(b)){3}', ['aba', 'aab', 'bbb', 'bab', 'ax']],
      ['(?:(a)?b){3}', ['babab', 'abbb', 'bbb', 'babb', 'bb']],
      ['^(?:(a)|){3}$', ['', 'a', 'aa', 'aaa', 'aaaa']],
      ['(.){200,}', ['x'.repeat(200), 'xy'.repeat(125), 'a'.repeat(199)]],
      ['((a|b){3}){4}', ['abababababab', 'aaabbbababba', 'ababab']],
      ['([0-9a-fA-F]{2}\\s?){2,20}', ['de ad be ef', '01 23 45 67 89', 'zzzz']],
      ['((?:(a)|b){2,4})', ['ab', 'ba', 'aba', 'b']],
    ];
    for (const [pat, samples] of prefixParityCases) {
      for (const flags of ['d', 'dg'] as const) {
        const lin = new LinearRegExp(pat, flags);
        const nat = new RegExp(pat, flags);
        for (const s of samples) {
          lin.lastIndex = 0;
          nat.lastIndex = 0;
          for (let step = 0; step < 3; step += 1) {
            const lm = lin.exec(s);
            const nm = nat.exec(s);
            assert.equal(lm === null, nm === null, `Prefix elision null mismatch /${pat}/${flags} on ${JSON.stringify(s)}`);
            assert.equal(lin.lastIndex, nat.lastIndex, `Prefix elision lastIndex mismatch /${pat}/${flags}`);
            if (lm !== null && nm !== null) {
              assert.equal(lm.index, nm.index);
              assert.deepEqual([...lm], [...nm], `Prefix elision captures mismatch /${pat}/${flags}`);
              assert.deepEqual(
                lm.indices ? [...lm.indices] : undefined,
                nm.indices ? [...nm.indices] : undefined,
                `Prefix elision /d indices mismatch /${pat}/${flags}`,
              );
            }
            if (lm === null) break;
            if (lm[0] === '') {
              lin.lastIndex += 1;
              nat.lastIndex += 1;
            }
          }
        }
      }
    }

    // Lazy unbounded repeat a{97,}? preserves exact ECMA-262 lazy match length 97 (Shift-And excluded)
    const lazyPat = 'a{97,}?';
    const lazyLin = compileLinearOrNativeRegExp(lazyPat);
    const lazyNat = new RegExp(lazyPat);
    const lazyLinG = new LinearRegExp(lazyPat, 'g');
    const lazyNatG = new RegExp(lazyPat, 'g');
    assert.equal(lazyLin.test('a'.repeat(96)), false);
    assert.equal(lazyLin.test('a'.repeat(97)), true);
    assert.equal(lazyLin.exec('a'.repeat(200))?.[0].length, 97);
    assert.equal(lazyLin.exec('a'.repeat(200))?.[0], lazyNat.exec('a'.repeat(200))?.[0]);
    const a200 = 'a'.repeat(200);
    for (let step = 0; step < 3; step += 1) {
      assert.equal(lazyLinG.test(a200), lazyNatG.test(a200));
      assert.equal(lazyLinG.lastIndex, lazyNatG.lastIndex);
    }
    assert.equal(compileJsRegExp(lazyPat).regex.test('a'.repeat(97)), true);
    assert.equal(compileJsRegExp(lazyPat).regex.test('a'.repeat(96)), false);

    // 2. D-9 O(N) scaling across LinearRegExp.exec() and matching /g & /y .test()
    const d9ExecSpecs: ReadonlyArray<{
      readonly label: string;
      readonly pat: string;
      readonly flags: string;
      readonly mkInput: (n: number) => string;
    }> = [
      { label: '([ab]+)([ab]){256}0', pat: '([ab]+)([ab]){256}0', flags: '', mkInput: (n) => `${'ab'.repeat(n / 2)}0` },
      {
        label: 'wsass',
        pat: '\\.exe["\']?\\s+[^"]{0,64}werfaultsecure\\.exe["\']?\\s+\\d{2,10}',
        flags: 'i',
        mkInput: (n) => `.exe${' '.repeat(n - 27)}werfaultsecure.exe 1234`,
      },
    ];
    for (const spec of d9ExecSpecs) {
      const rx = new LinearRegExp(spec.pat, spec.flags);
      const in25k = spec.mkInput(25_000);
      const in100k = spec.mkInput(100_000);
      for (let w = 0; w < 3; w += 1) {
        rx.exec(in25k);
        rx.exec(in100k);
      }
      let ms25 = Number.POSITIVE_INFINITY;
      for (let r = 0; r < 3; r += 1) {
        const t0 = performance.now();
        const m25 = rx.exec(in25k);
        ms25 = Math.min(ms25, performance.now() - t0);
        assert.ok(m25 !== null && m25.index === 0 && m25[0].length === in25k.length);
      }
      let ms100 = Number.POSITIVE_INFINITY;
      for (let r = 0; r < 3; r += 1) {
        const t0 = performance.now();
        const m100 = rx.exec(in100k);
        ms100 = Math.min(ms100, performance.now() - t0);
        assert.ok(m100 !== null && m100.index === 0 && m100[0].length === in100k.length);
      }
      const ratio = ms100 / Math.max(0.5, ms25);
      assert.ok(
        ms100 <= FAST_GUARD_BUDGET_MS || ratio <= 6.5,
        `D-9 ${spec.label} .exec() scaling T(100KB)/T(25KB) = ${ratio.toFixed(2)}x (${ms25.toFixed(2)}ms -> ${ms100.toFixed(2)}ms)`,
      );
    }

    const d9RuntimeTestSpecs: ReadonlyArray<{
      readonly label: string;
      readonly pat: string;
      readonly flags: string;
      readonly mkInput: (n: number) => string;
      readonly expectedLastIndex: (inputLen: number) => number;
    }> = [
      {
        label: 'Spot A /g',
        pat: '(?:0[ab]+[ab]{0,256}2|0)',
        flags: 'g',
        mkInput: (n) => `0${'ab'.repeat(n / 2)}`,
        expectedLastIndex: () => 1,
      },
      {
        label: 'Spot B /g',
        pat: '[ab]+[ab]{250}0',
        flags: 'g',
        mkInput: (n) => `${'ab'.repeat(n / 2)}0`,
        expectedLastIndex: (inputLen) => inputLen,
      },
      {
        label: '4cap_320_lit /y',
        pat: '([ab]+)([ab])([ab])([ab]{256})' + '[ab]'.repeat(64) + '0',
        flags: 'y',
        mkInput: (n) => `${'ab'.repeat(n / 2)}0`,
        expectedLastIndex: (inputLen) => inputLen,
      },
    ];
    for (const spec of d9RuntimeTestSpecs) {
      const rx = new LinearRegExp(spec.pat, spec.flags);
      const in25k = spec.mkInput(25_000);
      const in100k = spec.mkInput(100_000);
      for (let w = 0; w < 3; w += 1) {
        rx.lastIndex = 0;
        rx.test(in25k);
        rx.lastIndex = 0;
        rx.test(in100k);
      }
      let ms25 = Number.POSITIVE_INFINITY;
      for (let r = 0; r < 3; r += 1) {
        rx.lastIndex = 0;
        const t0 = performance.now();
        assert.equal(rx.test(in25k), true);
        ms25 = Math.min(ms25, performance.now() - t0);
        assert.equal(rx.lastIndex, spec.expectedLastIndex(in25k.length));
      }
      let ms100 = Number.POSITIVE_INFINITY;
      for (let r = 0; r < 3; r += 1) {
        rx.lastIndex = 0;
        const t0 = performance.now();
        assert.equal(rx.test(in100k), true);
        ms100 = Math.min(ms100, performance.now() - t0);
        assert.equal(rx.lastIndex, spec.expectedLastIndex(in100k.length));
      }
      const ratio = ms100 / Math.max(0.5, ms25);
      assert.ok(
        ms100 <= FAST_GUARD_BUDGET_MS || ratio <= 6.5,
        `D-9 ${spec.label} .test() scaling T(100KB)/T(25KB) = ${ratio.toFixed(2)}x (${ms25.toFixed(2)}ms -> ${ms100.toFixed(2)}ms)`,
      );
    }

    // 3. 100 KB boolean .test() <= 50 ms SLA (< 5 ms non-/g & misses) + Spot A <= 16 MiB RSS delta
    const spotAPat = '(?:0[ab]+[ab]{0,256}2|0)';
    const spotAIn = `0${'ab'.repeat(50_000)}`;
    const spotABool = new LinearRegExp(spotAPat);
    for (let w = 0; w < 5; w += 1) spotABool.test(spotAIn);
    let spotABoolMs = Number.POSITIVE_INFINITY;
    for (let r = 0; r < 3; r += 1) {
      const t0 = performance.now();
      assert.equal(spotABool.test(spotAIn), true);
      spotABoolMs = Math.min(spotABoolMs, performance.now() - t0);
    }
    assert.ok(spotABoolMs < FAST_GUARD_BUDGET_MS, `Spot A non-/g 100 KB .test() took ${spotABoolMs.toFixed(2)}ms (>= 5 ms)`);

    const spotAExecRx = new LinearRegExp(spotAPat);
    const spotAGlobalRx = new LinearRegExp(spotAPat, 'g');
    spotAExecRx.exec('0ab');
    spotAGlobalRx.test('0ab');
    spotAGlobalRx.lastIndex = 0;
    const rssSpotABefore = process.memoryUsage().rss;
    const spotAExecMatch = spotAExecRx.exec(spotAIn);
    assert.equal(spotAExecMatch?.index, 0);
    assert.equal(spotAExecMatch?.[0], '0');
    assert.equal(spotAGlobalRx.test(spotAIn), true);
    assert.equal(spotAGlobalRx.lastIndex, 1);
    const spotARssDeltaMiB = (process.memoryUsage().rss - rssSpotABefore) / (1024 * 1024);
    assert.ok(spotARssDeltaMiB <= 16, `Spot A 100 KB .exec() + /g .test() RSS delta ${spotARssDeltaMiB.toFixed(2)} MiB (> 16 MiB)`);

    const spotBPat = '[ab]+[ab]{250}0';
    const spotBMiss = 'ab'.repeat(50_000);
    const spotBHit = `${spotBMiss}0`;
    const spotBRx = new LinearRegExp(spotBPat);
    const spotBRxG = new LinearRegExp(spotBPat, 'g');
    const spotBRxY = new LinearRegExp(spotBPat, 'y');
    for (let w = 0; w < 5; w += 1) {
      spotBRx.test(spotBMiss);
      spotBRx.test(spotBHit);
      spotBRxG.lastIndex = 0;
      spotBRxG.test(spotBMiss);
      spotBRxY.lastIndex = 0;
      spotBRxY.test(spotBMiss);
    }
    let spotBMissMs = Number.POSITIVE_INFINITY;
    let spotBHitMs = Number.POSITIVE_INFINITY;
    let spotBGMissMs = Number.POSITIVE_INFINITY;
    let spotBYMissMs = Number.POSITIVE_INFINITY;
    for (let r = 0; r < 3; r += 1) {
      const t0 = performance.now();
      assert.equal(spotBRx.test(spotBMiss), false);
      spotBMissMs = Math.min(spotBMissMs, performance.now() - t0);

      const t1 = performance.now();
      assert.equal(spotBRx.test(spotBHit), true);
      spotBHitMs = Math.min(spotBHitMs, performance.now() - t1);

      spotBRxG.lastIndex = 0;
      const t2 = performance.now();
      assert.equal(spotBRxG.test(spotBMiss), false);
      spotBGMissMs = Math.min(spotBGMissMs, performance.now() - t2);
      assert.equal(spotBRxG.lastIndex, 0);

      spotBRxY.lastIndex = 0;
      const t3 = performance.now();
      assert.equal(spotBRxY.test(spotBMiss), false);
      spotBYMissMs = Math.min(spotBYMissMs, performance.now() - t3);
      assert.equal(spotBRxY.lastIndex, 0);
    }
    assert.ok(spotBMissMs < FAST_GUARD_BUDGET_MS, `Spot B non-/g 100 KB miss took ${spotBMissMs.toFixed(2)}ms`);
    assert.ok(spotBHitMs < FAST_GUARD_BUDGET_MS, `Spot B non-/g 100 KB hit took ${spotBHitMs.toFixed(2)}ms`);
    assert.ok(spotBGMissMs < FAST_GUARD_BUDGET_MS, `Spot B /g 100 KB miss took ${spotBGMissMs.toFixed(2)}ms`);
    assert.ok(spotBYMissMs < FAST_GUARD_BUDGET_MS, `Spot B /y 100 KB miss took ${spotBYMissMs.toFixed(2)}ms`);

    // compileJsRegExp & Shift-And /g /y 100 KB boolean <= 50 ms
    for (const [pat, hitIn] of [
      [spotAPat, spotAIn],
      [spotBPat, spotBHit],
      ['([ab]+)([ab]){256}0', spotBHit],
      ['([ab]+)([ab])([ab])([ab]){256}' + '[ab]'.repeat(60) + '0', spotBHit],
    ] as const) {
      const { regex } = compileJsRegExp(pat);
      for (let w = 0; w < 5; w += 1) regex.test(hitIn);
      let ms = Number.POSITIVE_INFINITY;
      for (let r = 0; r < 3; r += 1) {
        const t0 = performance.now();
        assert.equal(regex.test(hitIn), true);
        ms = Math.min(ms, performance.now() - t0);
      }
      assert.ok(ms <= 50, `compileJsRegExp(${pat}) 100 KB took ${ms.toFixed(2)}ms (> 50 ms)`);
    }

    const a100kShift = 'a'.repeat(100_000);
    const b100kShift = 'b'.repeat(100_000);
    for (const shiftFlags of ['g', 'y'] as const) {
      const shiftRx = new LinearRegExp('a{1001,}', shiftFlags);
      for (let w = 0; w < 5; w += 1) {
        shiftRx.lastIndex = 0;
        shiftRx.test(a100kShift);
        shiftRx.lastIndex = 0;
        shiftRx.test(b100kShift);
      }
      let hitMs = Number.POSITIVE_INFINITY;
      let missMs = Number.POSITIVE_INFINITY;
      for (let r = 0; r < 3; r += 1) {
        shiftRx.lastIndex = 0;
        const t0 = performance.now();
        assert.equal(shiftRx.test(a100kShift), true);
        hitMs = Math.min(hitMs, performance.now() - t0);
        assert.equal(shiftRx.lastIndex, 100_000);

        shiftRx.lastIndex = 0;
        const t1 = performance.now();
        assert.equal(shiftRx.test(b100kShift), false);
        missMs = Math.min(missMs, performance.now() - t1);
        assert.equal(shiftRx.lastIndex, 0);
      }
      assert.ok(hitMs <= 50, `Shift-And /${shiftFlags} 100 KB hit took ${hitMs.toFixed(2)}ms (> 50 ms)`);
      assert.ok(missMs <= 50, `Shift-And /${shiftFlags} 100 KB miss took ${missMs.toFixed(2)}ms (> 50 ms)`);
    }

    // 4. <= 5 ms warmed (<= 50 ms) compile rejections: CQA-2a/2b, OP_JMP amplification, 0-cap axes, and V8-valid /u & /v
    const d9RejectPatterns: ReadonlyArray<{ readonly label: string; readonly pat: string; readonly flags?: string }> = [
      { label: 'cqa2a-opt-0-256', pat: '([ab]+)([ab]){0,256}0' },
      { label: 'cqa2a-opt-1-200', pat: '([ab]+)(?:(a)){1,200}0' },
      { label: 'cqa2a-3cap-rep150', pat: '(?:(a)[bc]){150}(?:(d)|(e))[fg]{50}0' },
      { label: 'cqa2b-1cap-dot510', pat: `([ab]+)${'.'.repeat(510)}0` },
      { label: 'cqa2b-4cap-dot970', pat: `([ab]+)([ab])([ab])([ab])${'.'.repeat(970)}0` },
      { label: 'cqa2b-3cap-dot328', pat: `([ab]+)([ab])([ab])${'.'.repeat(328)}0` },
      { label: 'cqa2b-3cap-ab330', pat: `([ab]+)([ab])([ab])${'[ab]'.repeat(330)}0` },
      { label: 'opjmp-brace-1900', pat: '([ab]+)(?:){1900}0' },
      { label: 'opjmp-unroll-1900', pat: `([ab]+)${'(?:)'.repeat(1900)}0` },
      { label: 'opjmp-unroll-450', pat: `([ab]+)${'(?:)'.repeat(450)}0` },
      { label: 'opjmp-0cap-unroll-1900', pat: `[ab]+${'(?:)'.repeat(1900)}0` },
      { label: '0cap-atoms-520', pat: `[ab]+${'.'.repeat(520)}0` },
      { label: '0cap-zerowidth-330', pat: `[ab]+(?:a?){0,1}${'.'.repeat(330)}0` },
      { label: '0cap-assert-85', pat: `[ab]+${'a\\B'.repeat(85)}0` },
      { label: 'lazy-unbounded-1001', pat: 'a{1001,}?' },
      { label: 'u-prop-escape', pat: '^(?:a|\\p{ASCII_Hex_Digit})+b', flags: 'u' },
      { label: 'v-prop-escape', pat: '^(?:a|\\p{ASCII_Hex_Digit})+b', flags: 'v' },
      { label: 'u-codepoint-quant', pat: '^(?:a|\\u{61}+)+b', flags: 'u' },
      { label: 'v-codepoint-quant', pat: '^(?:a|\\u{61}+)+b', flags: 'v' },
      { label: 'u-astral-range', pat: '^(?:[😀-🤖]|😀)+b', flags: 'u' },
      { label: 'v-astral-range', pat: '^(?:[😀-🤖]|😀)+b', flags: 'v' },
    ];
    for (const tc of d9RejectPatterns) {
      const f = tc.flags ?? '';
      const surfaces: ReadonlyArray<readonly [string, () => unknown]> = [
        ['analyzeJsRegexSafety(sigma)', () => analyzeJsRegexSafety(tc.pat, f, { policy: 'sigma' })],
        ['analyzeJsRegexSafety(runtime)', () => analyzeJsRegexSafety(tc.pat, f, { policy: 'runtime' })],
        ['compileLinearOrNativeRegExp', () => compileLinearOrNativeRegExp(tc.pat, f)],
        ['new LinearRegExp', () => new LinearRegExp(tc.pat, f)],
      ];
      for (const [surfaceName, invoke] of surfaces) {
        const tCold = performance.now();
        assert.throws(
          invoke,
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `Cold reject failed for ${tc.label} on ${surfaceName}`,
        );
        assert.ok(performance.now() - tCold <= 50, `${tc.label} ${surfaceName} cold reject > 50 ms`);
        for (let w = 0; w < 4; w += 1) {
          assert.throws(
            invoke,
            (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          );
        }
        let warmMs = Number.POSITIVE_INFINITY;
        for (let r = 0; r < 3; r += 1) {
          const t0 = performance.now();
          assert.throws(
            invoke,
            (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          );
          warmMs = Math.min(warmMs, performance.now() - t0);
        }
        assert.ok(warmMs <= FAST_GUARD_BUDGET_MS, `${tc.label} ${surfaceName} warmed reject took ${warmMs.toFixed(2)}ms (> 5 ms)`);
      }
      if (f === '') {
        assert.throws(
          () => compileJsRegExp(tc.pat),
          (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED),
          `compileJsRegExp reject failed for ${tc.label}`,
        );
      }
    }

    assert.throws(() => compileLinearOrNativeRegExp('\\p{Invalid_Prop_XYZ}', 'u'), SyntaxError);
    assert.throws(() => new LinearRegExp('\\p{Invalid_Prop_XYZ}', 'u'), SyntaxError);
  });
});
