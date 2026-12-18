// SPDX-License-Identifier: Apache-2.0
/**
 * CLI Contract, Error Code Pass-Through & Subprocess Behavior Tests for `@j-tech-sa/sigma`.
 */

import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { promisify } from 'node:util';
import {
  compileSigmaRule,
  type DslEvaluatableRule,
  extractSigmaErrorCode,
  InMemoryOpenSearchDslEngine,
  isSigmaError,
  type OcsfEventRecord,
  runSigmaCli,
  SIGMA_ERROR_CODES,
  SigmaError,
} from '../src/index.js';

const execFileAsync = promisify(execFile);

const pkgRoot = path.resolve(import.meta.dirname, '..', '..');
const cliBin = path.join(pkgRoot, 'dist', 'src', 'core', 'cli-bin.js');
const cliPure = path.join(pkgRoot, 'dist', 'src', 'core', 'cli.js');
const pkgVersion = (
  JSON.parse(fs.readFileSync(path.join(pkgRoot, 'package.json'), 'utf8')) as { version: string }
).version;

interface CliRunResult {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
}

async function execCliBin(args: readonly string[]): Promise<CliRunResult> {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [cliBin, ...args], {
      cwd: pkgRoot,
      encoding: 'utf8',
    });
    return { exitCode: 0, stdout, stderr };
  } catch (err) {
    const execErr = err as { code?: unknown; stdout?: unknown; stderr?: unknown };
    if (typeof execErr.code !== 'number') {
      throw err;
    }
    return {
      exitCode: execErr.code,
      stdout: typeof execErr.stdout === 'string' ? execErr.stdout : '',
      stderr: typeof execErr.stderr === 'string' ? execErr.stderr : '',
    };
  }
}

async function execCliBinWithStdin(
  args: readonly string[],
  stdinText: string,
): Promise<CliRunResult> {
  return await new Promise<CliRunResult>((resolve, reject) => {
    const child = execFile(
      process.execPath,
      [cliBin, ...args],
      { cwd: pkgRoot, encoding: 'utf8' },
      (err, stdout, stderr) => {
        if (err && typeof (err as NodeJS.ErrnoException).code === 'string') {
          reject(err);
          return;
        }
        const exitCode = err ? Number((err as { code?: number }).code ?? 1) : 0;
        resolve({ exitCode, stdout, stderr });
      },
    );
    child.stdin?.end(stdinText);
  });
}

function makeSyntheticEvent(
  overrides: Partial<OcsfEventRecord> & Record<string, unknown> = {},
): OcsfEventRecord {
  return {
    event_uid: 'ev-cli-default',
    time: '2026-12-15T10:00:00Z',
    class_uid: 1007,
    category_uid: 1,
    severity_id: 2,
    source_dataset: 'synthetic_unit',
    campaign_id: 'camp-cli',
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
    raw_message: 'Synthetic process creation line',
    ...overrides,
  };
}

let tmpDir = '';
let rulesDir = '';
let emptyDir = '';
let invalidOnlyDir = '';
let mixedCompatDir = '';
let baseRulePath = '';
let extendedRulePath = '';
let invalidRulePath = '';
let callTraceRulePath = '';
let unmappedRulePath = '';
let wbRulePath = '';
let eventsPath = '';
let badJsonEventsPath = '';

interface PrewarmedSubprocesses {
  binHelp: CliRunResult;
  binShortHelp: CliRunResult;
  binVerLong: CliRunResult;
  binVerLower: CliRunResult;
  binVerUpper: CliRunResult;
  pureVersion: { stdout: string; stderr: string };
  pureDialects: { stdout: string; stderr: string };
  binDialectsJson: CliRunResult;
  binDialectsPlain: CliRunResult;
  binUnknownCmd: CliRunResult;
  binUnknownDialect: CliRunResult;
  binCompileUnknownDialectMissingRule: CliRunResult;
  binExplainUnknownDialectMissingRule: CliRunResult;
  binUnknownFlagCompile: CliRunResult;
  binEvalMissingEventsSqlite: CliRunResult;
  binEvalDirEventsSqlite: CliRunResult;
  binEvalMissingEventsDuckdb: CliRunResult;
  binUnknownEngine: CliRunResult;
  binEqCompile: CliRunResult;
  binDupParity: CliRunResult;
  binInvalidSchema: CliRunResult;
  binEvalZero: CliRunResult;
  binMissingRule: CliRunResult;
  binBadNdjson: CliRunResult;
  binValidate: CliRunResult;
  binStrictCompile: CliRunResult;
  binSplPlain: CliRunResult;
  binStdinJson: CliRunResult;
  binExplain: CliRunResult;
  binEvalSqlite: CliRunResult;
  binParity: CliRunResult;
  binDemoJson: CliRunResult;
  binDemoPlain: CliRunResult;
  subDuckPathErr: { stdout: string; stderr: string };
  subDuckSigmaErr: { stdout: string; stderr: string };
  subDuckUnavailable: { stdout: string; stderr: string };
}

let subs: PrewarmedSubprocesses;

const baseRuleYaml = [
  'title: CLI Base Whoami Rule',
  'id: cli-base-01',
  'logsource:',
  '  product: windows',
  '  category: process_creation',
  'detection:',
  '  sel:',
  '    Image|endswith: "\\\\whoami.exe"',
  '  condition: sel',
].join('\n');

const extendedIntegrityYaml = [
  'title: CLI Extended IntegrityLevel Rule',
  'id: cli-ext-02',
  'logsource:',
  '  product: windows',
  '  category: process_creation',
  'detection:',
  '  sel:',
  '    IntegrityLevel: High',
  '  condition: sel',
].join('\n');

const callTraceRuleYaml = [
  'title: CLI Extended CallTrace Rule',
  'id: cli-calltrace-04',
  'logsource:',
  '  product: windows',
  '  category: process_creation',
  'detection:',
  '  sel:',
  '    CallTrace|contains: "ntdll.dll"',
  '  condition: sel',
].join('\n');

const unmappedRuleYaml = [
  'title: CLI Unmapped HasFullTrust Rule',
  'id: cli-unmapped-01',
  'logsource:',
  '  product: windows',
  '  category: process_creation',
  'detection:',
  '  sel:',
  '    HasFullTrust: true',
  '  condition: sel',
].join('\n');

const wbRuleYaml = [
  'title: CLI Word Boundary Strict Regex',
  'id: cli-wb-01',
  'logsource:',
  '  product: windows',
  '  category: process_creation',
  'detection:',
  '  sel:',
  '    CommandLine|re: "\\\\bwhoami\\\\b"',
  '  condition: sel',
].join('\n');

const invalidRuleYaml = 'title: Broken\ndetection:\n  condition: missing_sel\n';

function buildDuckdbHookScript(
  ruleFile: string,
  eventsFile: string,
  throwCode: 'ERR_DUCKDB_PATH_INVALID' | 'SIGMA_ERROR' | 'UNAVAILABLE',
): string {
  return [
    "import mod from 'node:module';",
    "import path from 'node:path';",
    "import { pathToFileURL } from 'node:url';",
    "const errorsHref = pathToFileURL(path.resolve('dist/src/core/errors.js')).href;",
    'mod.registerHooks({',
    '  load(url, ctx, next) {',
    "    if (url.includes('@duckdb/node-api')) {",
    throwCode === 'UNAVAILABLE'
      ? "      throw new Error('simulated missing optional duckdb');"
      : throwCode === 'ERR_DUCKDB_PATH_INVALID'
        ? `      return { format: 'module', shortCircuit: true, source: 'export const DuckDBInstance = { async create() { throw new Error("ERR_DUCKDB_PATH_INVALID: simulated path failure"); } };' };`
        : '      return { format: \'module\', shortCircuit: true, source: `import { SigmaError, SIGMA_ERROR_CODES } from ${JSON.stringify(errorsHref)}; export const DuckDBInstance = { async create() { throw new SigmaError(SIGMA_ERROR_CODES.ERR_DUCKDB_DB_SYMLINK, "simulated symlink"); } };` };',
    '    }',
    '    return next(url, ctx);',
    '  },',
    '});',
    "const { runSigmaCli } = await import('./dist/src/core/cli.js');",
    `const res = await runSigmaCli(['eval', '--engine', 'duckdb', '--rules', ${JSON.stringify(ruleFile)}, '--events', ${JSON.stringify(eventsFile)}]);`,
    'process.stdout.write(JSON.stringify(res));',
  ].join('\n');
}

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'j-sigma-cli-contract-'));
  rulesDir = path.join(tmpDir, 'rules');
  emptyDir = path.join(tmpDir, 'empty-rules');
  invalidOnlyDir = path.join(tmpDir, 'invalid-only');
  mixedCompatDir = path.join(tmpDir, 'mixed-compat');
  fs.mkdirSync(rulesDir, { recursive: true });
  fs.mkdirSync(emptyDir, { recursive: true });
  fs.mkdirSync(invalidOnlyDir, { recursive: true });
  fs.mkdirSync(mixedCompatDir, { recursive: true });

  baseRulePath = path.join(rulesDir, '01-base.yml');
  extendedRulePath = path.join(rulesDir, '02-extended.yml');
  invalidRulePath = path.join(rulesDir, '03-invalid.yml');
  callTraceRulePath = path.join(rulesDir, '04-calltrace.yml');
  unmappedRulePath = path.join(tmpDir, 'unmapped-rule.yml');
  wbRulePath = path.join(tmpDir, 'wb-rule.yml');
  eventsPath = path.join(tmpDir, 'events.ndjson');
  badJsonEventsPath = path.join(tmpDir, 'bad-events.ndjson');

  fs.writeFileSync(baseRulePath, baseRuleYaml, 'utf8');
  fs.writeFileSync(extendedRulePath, extendedIntegrityYaml, 'utf8');
  fs.writeFileSync(invalidRulePath, invalidRuleYaml, 'utf8');
  fs.writeFileSync(callTraceRulePath, callTraceRuleYaml, 'utf8');
  fs.writeFileSync(unmappedRulePath, unmappedRuleYaml, 'utf8');
  fs.writeFileSync(wbRulePath, wbRuleYaml, 'utf8');
  fs.writeFileSync(path.join(invalidOnlyDir, 'bad.yml'), invalidRuleYaml, 'utf8');
  fs.writeFileSync(path.join(mixedCompatDir, '01-base.yml'), baseRuleYaml, 'utf8');
  fs.writeFileSync(path.join(mixedCompatDir, '02-wb.yml'), wbRuleYaml, 'utf8');

  fs.writeFileSync(
    eventsPath,
    [
      JSON.stringify(
        makeSyntheticEvent({
          event_uid: 'ev-h-1',
          process_name: 'C:\\Windows\\System32\\whoami.exe',
          integrity_level: 'High',
          call_trace: 'C:\\Windows\\SYSTEM32\\ntdll.dll+1234',
          HasFullTrust: true,
        }),
      ),
      JSON.stringify(
        makeSyntheticEvent({
          event_uid: 'ev-h-2',
          process_name: 'C:\\Windows\\System32\\svchost.exe',
          integrity_level: 'Medium',
          HasFullTrust: false,
        }),
      ),
    ].join('\n') + '\n',
    'utf8',
  );
  fs.writeFileSync(badJsonEventsPath, '{"event_uid":"ok"}\n{not-valid-json}\n', 'utf8');

  const [
    binHelp,
    binShortHelp,
    binVerLong,
    binVerLower,
    binVerUpper,
    pureVersion,
    pureDialects,
    binDialectsJson,
    binDialectsPlain,
    binUnknownCmd,
    binUnknownDialect,
    binCompileUnknownDialectMissingRule,
    binExplainUnknownDialectMissingRule,
    binUnknownFlagCompile,
    binEvalMissingEventsSqlite,
    binEvalDirEventsSqlite,
    binEvalMissingEventsDuckdb,
    binUnknownEngine,
    binEqCompile,
    binDupParity,
    binInvalidSchema,
    binEvalZero,
    binMissingRule,
    binBadNdjson,
    binValidate,
    binStrictCompile,
    binSplPlain,
    binStdinJson,
    binExplain,
    binEvalSqlite,
    binParity,
    binDemoJson,
    binDemoPlain,
    subDuckPathErr,
    subDuckSigmaErr,
    subDuckUnavailable,
  ] = await Promise.all([
    execCliBin(['--help']),
    execCliBin(['-h']),
    execCliBin(['--version']),
    execCliBin(['-v']),
    execCliBin(['-V']),
    execFileAsync(process.execPath, [cliPure, '--version'], { cwd: pkgRoot, encoding: 'utf8' }),
    execFileAsync(process.execPath, [cliPure, 'dialects', '--json'], {
      cwd: pkgRoot,
      encoding: 'utf8',
    }),
    execCliBin(['dialects', '--json']),
    execCliBin(['dialects']),
    execCliBin(['unknown-subcommand']),
    execCliBin(['validate', '--rules', baseRulePath, '--dialect', 'bogus_siem']),
    execCliBin(['compile', '--dialect', 'bogus_siem', '--rule', path.join(tmpDir, 'never-read.yml')]),
    execCliBin(['explain', '--dialect', 'bogus_siem', '--rule', path.join(tmpDir, 'never-read.yml')]),
    execCliBin(['compile', '--dialct', 'sqlite', '--rule', baseRulePath]),
    execCliBin([
      'eval',
      '--engine',
      'sqlite',
      '--rules',
      baseRulePath,
      '--events',
      path.join(tmpDir, 'missing-events.ndjson'),
    ]),
    execCliBin(['eval', '--engine', 'sqlite', '--rules', baseRulePath, '--events', emptyDir]),
    execCliBin([
      'eval',
      '--engine',
      'duckdb',
      '--rules',
      baseRulePath,
      '--events',
      path.join(tmpDir, 'missing-events.ndjson'),
    ]),
    execCliBin(['eval', '--engine', 'bogus_eng', '--rules', baseRulePath, '--events', eventsPath]),
    execCliBin([
      'compile',
      '--dialect=splunk_spl',
      `--rule=${baseRulePath}`,
      '--schema=Extended',
    ]),
    execCliBin([
      'parity-check',
      '--rules',
      baseRulePath,
      '--events',
      eventsPath,
      '--engines',
      'sqlite,sqlite',
    ]),
    execCliBin(['compile', '--dialect', 'sqlite', '--rule', baseRulePath, '--schema', 'bogus']),
    execCliBin([
      'eval',
      '--engine',
      'sqlite',
      '--rules',
      invalidOnlyDir,
      '--events',
      eventsPath,
      '--json',
    ]),
    execCliBin(['compile', '--rule', path.join(tmpDir, 'missing.yml')]),
    execCliBin([
      'eval',
      '--engine',
      'sqlite',
      '--rules',
      baseRulePath,
      '--events',
      badJsonEventsPath,
    ]),
    execCliBin(['validate', '--rules', baseRulePath, '--dialect', 'sqlite', '--json']),
    execCliBin(['compile', '--dialect', 'sqlite', '--rule', wbRulePath, '--strict-regex']),
    execCliBin(['compile', '--dialect', 'splunk_spl', '--rule', extendedRulePath]),
    execCliBinWithStdin(['compile', '--dialect', 'sqlite', '--stdin', '--json'], baseRuleYaml),
    execCliBin(['explain', '--rule', unmappedRulePath, '--dialect', 'opensearch_dsl', '--json']),
    execCliBin([
      'eval',
      '--engine',
      'sqlite',
      '--rules',
      baseRulePath,
      '--events',
      eventsPath,
      '--json',
    ]),
    execCliBin([
      'parity-check',
      '--rules',
      baseRulePath,
      '--events',
      eventsPath,
      '--engines',
      'sqlite,opensearch_dsl',
      '--json',
    ]),
    execCliBin(['demo', '--json']),
    execCliBin(['demo']),
    execFileAsync(
      process.execPath,
      [
        '--input-type=module',
        '-e',
        buildDuckdbHookScript(baseRulePath, eventsPath, 'ERR_DUCKDB_PATH_INVALID'),
      ],
      { cwd: pkgRoot, encoding: 'utf8' },
    ),
    execFileAsync(
      process.execPath,
      ['--input-type=module', '-e', buildDuckdbHookScript(baseRulePath, eventsPath, 'SIGMA_ERROR')],
      { cwd: pkgRoot, encoding: 'utf8' },
    ),
    execFileAsync(
      process.execPath,
      ['--input-type=module', '-e', buildDuckdbHookScript(baseRulePath, eventsPath, 'UNAVAILABLE')],
      { cwd: pkgRoot, encoding: 'utf8' },
    ),
  ]);

  subs = {
    binHelp,
    binShortHelp,
    binVerLong,
    binVerLower,
    binVerUpper,
    pureVersion,
    pureDialects,
    binDialectsJson,
    binDialectsPlain,
    binUnknownCmd,
    binUnknownDialect,
    binCompileUnknownDialectMissingRule,
    binExplainUnknownDialectMissingRule,
    binUnknownFlagCompile,
    binEvalMissingEventsSqlite,
    binEvalDirEventsSqlite,
    binEvalMissingEventsDuckdb,
    binUnknownEngine,
    binEqCompile,
    binDupParity,
    binInvalidSchema,
    binEvalZero,
    binMissingRule,
    binBadNdjson,
    binValidate,
    binStrictCompile,
    binSplPlain,
    binStdinJson,
    binExplain,
    binEvalSqlite,
    binParity,
    binDemoJson,
    binDemoPlain,
    subDuckPathErr,
    subDuckSigmaErr,
    subDuckUnavailable,
  };
});

after(() => {
  if (tmpDir) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('usageText and --help / -h / empty argv document required CLI flags and commands across API & cli-bin', async () => {
  const [apiEmpty, apiHelp, apiShort] = await Promise.all([
    runSigmaCli([]),
    runSigmaCli(['--help']),
    runSigmaCli(['-h']),
  ]);

  for (const res of [apiEmpty, apiHelp, apiShort, subs.binHelp, subs.binShortHelp]) {
    assert.equal(res.exitCode, 0);
    assert.equal(res.stderr, '');
    assert.match(res.stdout, /--stdin/);
    assert.match(res.stdout, /--strict-regex/);
    assert.match(res.stdout, /-v, -V, --version/);
    assert.match(res.stdout, /-h, --help/);
    assert.match(res.stdout, /demo\s+\[--json\]/);
    assert.match(res.stdout, /validate\s+--rules <file-or-dir> \[--dialect <d\|all>\]/);
    assert.match(res.stdout, /compile\s+\[--dialect <dialect>\]/);
    assert.match(res.stdout, /eval[\s\S]*--schema <extended\|legacy29>/);
    assert.match(res.stdout, /sqlite, duckdb, opensearch_dsl, splunk_spl, sentinel_kql, qradar_aql/);
  }
  assert.equal(subs.binHelp.stdout, apiHelp.stdout);
});

test('--version, -v, and -V match package.json version across runSigmaCli and cli-bin subprocesses', async () => {
  const [apiLong, apiLower, apiUpper] = await Promise.all([
    runSigmaCli(['--version']),
    runSigmaCli(['-v']),
    runSigmaCli(['-V']),
  ]);

  for (const res of [
    apiLong,
    apiLower,
    apiUpper,
    subs.binVerLong,
    subs.binVerLower,
    subs.binVerUpper,
  ]) {
    assert.equal(res.exitCode, 0);
    assert.equal(res.stderr, '');
    assert.equal(res.stdout, `${pkgVersion}\n`);
  }
});

test('direct execution of dist/src/core/cli.js emits empty stdout, empty stderr, and exit 0', () => {
  assert.equal(subs.pureVersion.stdout, '');
  assert.equal(subs.pureVersion.stderr, '');
  assert.equal(subs.pureDialects.stdout, '');
  assert.equal(subs.pureDialects.stderr, '');
});

test('dialects and dialects --json return exact 3 core dialects and 3 plugin dialects via cli-bin and API', async () => {
  const [apiJson, apiPlain] = await Promise.all([
    runSigmaCli(['dialects', '--json']),
    runSigmaCli(['dialects']),
  ]);

  for (const res of [apiJson, subs.binDialectsJson]) {
    assert.equal(res.exitCode, 0);
    assert.equal(res.stderr, '');
    const parsed = JSON.parse(res.stdout) as {
      coreDialects: string[];
      pluginDialects: Array<{ id: string; queryLanguage: string }>;
    };
    assert.deepEqual(parsed.coreDialects, ['sqlite', 'duckdb', 'opensearch_dsl']);
    assert.deepEqual(
      parsed.pluginDialects.map((p) => p.id),
      ['splunk_spl', 'sentinel_kql', 'qradar_aql'],
    );
  }
  for (const res of [apiPlain, subs.binDialectsPlain]) {
    assert.equal(res.exitCode, 0);
    assert.equal(res.stderr, '');
    assert.match(res.stdout, /Core:\s*sqlite, duckdb, opensearch_dsl/);
    assert.match(res.stdout, /splunk_spl \(SPL\)/);
    assert.match(res.stdout, /sentinel_kql \(KQL\)/);
    assert.match(res.stdout, /qradar_aql \(AQL\)/);
  }
});

test('unknown CLI command fails with exitCode 2 and ERR_CLI_UNKNOWN_COMMAND across API & cli-bin', async () => {
  const apiRes = await runSigmaCli(['unknown-subcommand']);

  for (const res of [apiRes, subs.binUnknownCmd]) {
    assert.equal(res.exitCode, 2);
    assert.equal(res.stdout, '');
    assert.match(res.stderr, /^ERR_CLI_UNKNOWN_COMMAND:/);
    assert.match(res.stderr, /Global Options:/);
  }
});

test('unknown dialect fails with exitCode 2 and ERR_CLI_UNKNOWN_DIALECT across compile, validate, and explain', async () => {
  const cases: string[][] = [
    ['compile', '--dialect', 'bogus_siem', '--rule', baseRulePath],
    ['validate', '--rules', baseRulePath, '--dialect', 'bogus_siem'],
    ['explain', '--rule', baseRulePath, '--dialect', 'bogus_siem'],
  ];
  const apiResults = await Promise.all(cases.map((args) => runSigmaCli(args)));

  for (const res of [subs.binUnknownDialect, ...apiResults]) {
    assert.equal(res.exitCode, 2);
    assert.equal(res.stdout, '');
    assert.match(res.stderr, /^ERR_CLI_UNKNOWN_DIALECT:/);
  }
});

test('compile and explain validate --dialect before reading rule file or stdin', async () => {
  const missingRule = path.join(tmpDir, 'does-not-exist-rule.yml');
  const [apiCompileMissing, apiExplainMissing, apiCompileStdin, apiExplainStdin] = await Promise.all([
    runSigmaCli(['compile', '--dialect', 'bogus_siem', '--rule', missingRule]),
    runSigmaCli(['explain', '--dialect', 'bogus_siem', '--rule', missingRule]),
    runSigmaCli(['compile', '--dialect', 'bogus_siem', '--stdin']),
    runSigmaCli(['explain', '--dialect', 'bogus_siem', '--stdin']),
  ]);

  for (const res of [
    subs.binCompileUnknownDialectMissingRule,
    subs.binExplainUnknownDialectMissingRule,
    apiCompileMissing,
    apiExplainMissing,
    apiCompileStdin,
    apiExplainStdin,
  ]) {
    assert.equal(res.exitCode, 2);
    assert.equal(res.stdout, '');
    assert.match(res.stderr, /^ERR_CLI_UNKNOWN_DIALECT:/);
    assert.equal(res.stderr.includes('ERR_CLI_IO'), false);
  }
});

test('unknown flags, --boolflag=val, short flags, and positional tokens fail with exitCode 2 and ERR_CLI_ARGS across all 7 subcommands', async () => {
  const unknownArgCases: string[][] = [
    ['demo', '--bogus'],
    ['demo', 'extra-positional'],
    ['demo', '--json=true'],
    ['dialects', '--bogus'],
    ['dialects', '-x'],
    ['dialects', '--json=1'],
    ['validate', '--rules', baseRulePath, '--bogus'],
    ['validate', '--rules', baseRulePath, '--allow-partial=true'],
    ['validate', '--rules', baseRulePath, 'extra'],
    ['compile', '--dialct', 'sqlite', '--rule', baseRulePath],
    ['compile', '--dialect', 'sqlite', '--rule', baseRulePath, 'unexpected-token'],
    ['compile', '--dialect', 'sqlite', '--stdin=true'],
    ['compile', '--dialect', 'sqlite', '--rule', baseRulePath, '-x'],
    ['explain', '--rule', baseRulePath, '--bogus'],
    ['explain', '--rule', baseRulePath, '--strict-regex=1'],
    ['eval', '--engine', 'sqlite', '--rules', baseRulePath, '--events', eventsPath, '--bogus'],
    ['eval', '--rules', baseRulePath, '--events', eventsPath, '-x'],
    ['parity-check', '--rules', baseRulePath, '--events', eventsPath, '--bogus'],
    ['parity-check', '--rules', baseRulePath, '--events', eventsPath, '--json=false'],
  ];

  const apiResults = await Promise.all(unknownArgCases.map((args) => runSigmaCli(args)));

  for (const res of [subs.binUnknownFlagCompile, ...apiResults]) {
    assert.equal(res.exitCode, 2);
    assert.equal(res.stdout, '');
    assert.match(res.stderr, /^ERR_CLI_ARGS:/);
  }
});

test('unknown engine fails with exitCode 2 and ERR_CLI_UNKNOWN_ENGINE across eval and parity-check', async () => {
  const cases: string[][] = [
    ['eval', '--engine', 'bogus_eng', '--rules', baseRulePath, '--events', eventsPath],
    [
      'parity-check',
      '--rules',
      baseRulePath,
      '--events',
      eventsPath,
      '--engines',
      'sqlite,bogus_eng',
    ],
  ];
  const apiResults = await Promise.all(cases.map((args) => runSigmaCli(args)));

  for (const res of [subs.binUnknownEngine, ...apiResults]) {
    assert.equal(res.exitCode, 2);
    assert.equal(res.stdout, '');
    assert.match(res.stderr, /^ERR_CLI_UNKNOWN_ENGINE:/);
  }
});

test('flag parser supports --flag=val and rejects missing, adjacent, and duplicate parity-check args with ERR_CLI_ARGS', async () => {
  const eqCompileApi = await runSigmaCli([
    'compile',
    '--dialect=splunk_spl',
    `--rule=${baseRulePath}`,
    '--schema=Extended',
  ]);

  for (const okRes of [eqCompileApi, subs.binEqCompile]) {
    assert.equal(okRes.exitCode, 0, okRes.stderr);
    assert.ok(
      okRes.stdout.includes('like(lower(process_name), lower("%\\\\whoami.exe"))'),
      `Unexpected SPL stdout: ${okRes.stdout}`,
    );
  }

  const badFlagCases: string[][] = [
    ['compile', '--dialect', '--rule', baseRulePath],
    ['compile', '--rule', '--json'],
    ['compile', '--dialect', 'sqlite', '--rule'],
    ['compile', '--dialect=', '--stdin'],
    ['compile', '--dialect', 'sqlite'],
    ['validate'],
    ['validate', '--rules', baseRulePath, '--rule'],
    ['eval', '--rules', '--events', eventsPath],
    ['eval', '--rules', baseRulePath],
    ['explain', '--dialect', 'sqlite'],
    ['explain', '--rule', '--dialect', 'sqlite'],
    ['parity-check', '--rules', baseRulePath, '--events'],
    ['parity-check', '--rules', baseRulePath, '--events', eventsPath, '--engines', 'sqlite'],
    [
      'parity-check',
      '--rules',
      baseRulePath,
      '--events',
      eventsPath,
      '--engines',
      'sqlite,sqlite',
    ],
  ];

  const apiBadResults = await Promise.all(badFlagCases.map((args) => runSigmaCli(args)));

  for (const res of [subs.binDupParity, ...apiBadResults]) {
    assert.equal(res.exitCode, 2);
    assert.equal(res.stdout, '');
    assert.match(res.stderr, /^ERR_CLI_ARGS:/);
  }
});

test('strict --schema validation rejects invalid schema with exitCode 2 and ERR_CLI_INVALID_SCHEMA across all 5 commands', async () => {
  const invalidSchemaCases: string[][] = [
    ['compile', '--dialect', 'sqlite', '--rule', baseRulePath, '--schema', 'bogus'],
    ['validate', '--rules', baseRulePath, '--schema=v99'],
    ['explain', '--rule', baseRulePath, '--schema', 'unknown'],
    ['eval', '--rules', baseRulePath, '--events', eventsPath, '--schema', 'legacy99'],
    ['parity-check', '--rules', baseRulePath, '--events', eventsPath, '--schema', 'invalid'],
  ];

  const apiResults = await Promise.all(invalidSchemaCases.map((args) => runSigmaCli(args)));

  for (const res of [subs.binInvalidSchema, ...apiResults]) {
    assert.equal(res.exitCode, 2);
    assert.equal(res.stdout, '');
    assert.match(res.stderr, /^ERR_CLI_INVALID_SCHEMA:/);
  }
});

test('ERR_CLI_NO_RULES fails closed with exitCode 1 on empty directories and 0-compiled eval runs', async () => {
  const [emptyVal, emptyValPartial, emptyEval, emptyParity, evalZeroJson, evalZeroPlain] =
    await Promise.all([
      runSigmaCli(['validate', '--rules', emptyDir]),
      runSigmaCli(['validate', '--rules', emptyDir, '--allow-partial', '--json']),
      runSigmaCli(['eval', '--rules', emptyDir, '--events', eventsPath]),
      runSigmaCli(['parity-check', '--rules', emptyDir, '--events', eventsPath]),
      runSigmaCli([
        'eval',
        '--engine',
        'sqlite',
        '--rules',
        invalidOnlyDir,
        '--events',
        eventsPath,
        '--json',
      ]),
      runSigmaCli([
        'eval',
        '--engine',
        'sqlite',
        '--rules',
        invalidOnlyDir,
        '--events',
        eventsPath,
      ]),
    ]);

  assert.equal(emptyVal.exitCode, 1);
  assert.match(emptyVal.stderr, /^ERR_CLI_NO_RULES:/);

  assert.equal(emptyValPartial.exitCode, 1);
  assert.match(emptyValPartial.stderr, /^ERR_CLI_NO_RULES:/);
  assert.equal(JSON.parse(emptyValPartial.stdout).ok, false);

  assert.equal(emptyEval.exitCode, 1);
  assert.match(emptyEval.stderr, /^ERR_CLI_NO_RULES:/);

  assert.equal(emptyParity.exitCode, 1);
  assert.match(emptyParity.stderr, /^ERR_CLI_NO_RULES:/);

  assert.equal(evalZeroPlain.exitCode, 1);
  assert.equal(evalZeroPlain.stdout, '');
  assert.match(evalZeroPlain.stderr, /^ERR_CLI_NO_RULES:/);

  for (const zeroRes of [evalZeroJson, subs.binEvalZero]) {
    assert.equal(zeroRes.exitCode, 1);
    assert.match(zeroRes.stderr, /^ERR_CLI_NO_RULES:/);
    const parsed = JSON.parse(zeroRes.stdout) as { ok: boolean; compiledRules: number; skippedRules: number };
    assert.equal(parsed.ok, false);
    assert.equal(parsed.compiledRules, 0);
    assert.equal(parsed.skippedRules, 1);
  }
});

test('missing files and malformed NDJSON return exitCode 1 with ERR_CLI_IO and never uncaught ENOENT/SyntaxError', async () => {
  const ioCases: string[][] = [
    ['compile', '--rule', path.join(tmpDir, 'missing.yml')],
    ['validate', '--rules', path.join(tmpDir, 'missing-dir')],
    ['explain', '--rule', path.join(tmpDir, 'missing.yml')],
    [
      'eval',
      '--engine',
      'sqlite',
      '--rules',
      baseRulePath,
      '--events',
      path.join(tmpDir, 'missing.ndjson'),
    ],
    ['eval', '--engine', 'sqlite', '--rules', baseRulePath, '--events', badJsonEventsPath],
    ['eval', '--engine', 'duckdb', '--rules', baseRulePath, '--events', badJsonEventsPath],
    [
      'eval',
      '--engine',
      'opensearch_dsl',
      '--rules',
      baseRulePath,
      '--events',
      badJsonEventsPath,
    ],
    ['parity-check', '--rules', baseRulePath, '--events', badJsonEventsPath],
  ];

  const apiResults = await Promise.all(ioCases.map((args) => runSigmaCli(args)));

  for (const res of [subs.binMissingRule, subs.binBadNdjson, ...apiResults]) {
    assert.equal(res.exitCode, 1);
    assert.match(res.stderr, /^ERR_CLI_IO:/);
    assert.equal(/^SyntaxError:/m.test(res.stderr), false);
    assert.equal(/^ENOENT:/m.test(res.stderr), false);
  }

  for (const subRes of [
    subs.binEvalMissingEventsSqlite,
    subs.binEvalDirEventsSqlite,
    subs.binEvalMissingEventsDuckdb,
  ]) {
    assert.equal(subRes.exitCode, 1);
    assert.equal(subRes.stdout, '');
    assert.match(subRes.stderr, /^ERR_CLI_IO:/);
    assert.equal(
      subRes.stderr.includes('ExperimentalWarning'),
      false,
      `Missing/unreadable --events must fail before SQLite init (stderr: ${subRes.stderr})`,
    );
  }
});

test('validate supports all 6 dialects, --allow-partial, and plain vs --json output', async () => {
  const allDialects = [
    'sqlite',
    'duckdb',
    'opensearch_dsl',
    'splunk_spl',
    'sentinel_kql',
    'qradar_aql',
  ] as const;

  const [partialFail, partialPass, ...dialectResults] = await Promise.all([
    runSigmaCli(['validate', '--rules', rulesDir, '--dialect', 'sqlite']),
    runSigmaCli(['validate', '--rules', rulesDir, '--dialect', 'sqlite', '--allow-partial', '--json']),
    ...allDialects.map((d) => runSigmaCli(['validate', '--rules', baseRulePath, '--dialect', d, '--json'])),
  ]);

  assert.equal(subs.binValidate.exitCode, 0, subs.binValidate.stderr);
  assert.equal(JSON.parse(subs.binValidate.stdout).ok, true);
  assert.equal(JSON.parse(subs.binValidate.stdout).valid, 1);

  for (const [idx, d] of allDialects.entries()) {
    const res = dialectResults[idx]!;
    assert.equal(res.exitCode, 0, `validate failed for ${d}: ${res.stderr}`);
    const parsed = JSON.parse(res.stdout) as { ok: boolean; dialect: string; valid: number; invalid: number };
    assert.equal(parsed.ok, true);
    assert.equal(parsed.dialect, d);
    assert.equal(parsed.valid, 1);
    assert.equal(parsed.invalid, 0);
  }

  assert.equal(partialFail.exitCode, 1);
  assert.match(partialFail.stdout, /validate\(sqlite\): valid=3\/4 invalid=1/);
  assert.match(partialFail.stderr, /03-invalid\.yml/);

  assert.equal(partialPass.exitCode, 0);
  const partialJson = JSON.parse(partialPass.stdout) as { ok: boolean; valid: number; invalid: number };
  assert.equal(partialJson.ok, true);
  assert.equal(partialJson.valid, 3);
  assert.equal(partialJson.invalid, 1);
});

test('--strict-regex fails closed on \\b word boundary with ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE across core & plugin dialects', async () => {
  const [compileSqlite, compileSplunk, validateSqlite, validateSplunk, explainSplunk] =
    await Promise.all([
      runSigmaCli(['compile', '--dialect', 'sqlite', '--rule', wbRulePath, '--strict-regex']),
      runSigmaCli(['compile', '--dialect', 'splunk_spl', '--rule', wbRulePath, '--strict-regex', '--json']),
      runSigmaCli(['validate', '--rules', wbRulePath, '--dialect', 'sqlite', '--strict-regex']),
      runSigmaCli(['validate', '--rules', wbRulePath, '--dialect', 'splunk_spl', '--strict-regex']),
      runSigmaCli(['explain', '--rule', wbRulePath, '--dialect', 'splunk_spl', '--strict-regex', '--json']),
    ]);

  for (const res of [compileSqlite, compileSplunk, validateSqlite, validateSplunk, explainSplunk, subs.binStrictCompile]) {
    assert.equal(res.exitCode, 1);
    assert.match(res.stderr, /ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE/);
  }
  assert.equal(JSON.parse(compileSplunk.stdout).valid, false);
  assert.equal(JSON.parse(explainSplunk.stdout).valid, false);
});

test('compile supports --stdin, --rule, --json, plain output, --strict-regex portable, custom --table/--index, and --schema legacy29 via cli-bin and API', async () => {
  const portableRegexRule = [
    'title: Portable Regex Rule',
    'id: cli-portable-re-01',
    'logsource:',
    '  product: windows',
    '  category: process_creation',
    'detection:',
    '  sel:',
    '    CommandLine|re: "whoami.*all"',
    '  condition: sel',
  ].join('\n');

  const [apiStdinDslPlain, apiCustomTable, apiCustomIndex, apiStrictPortable, apiLegacyReject] =
    await Promise.all([
      runSigmaCli(['compile', '--dialect', 'opensearch_dsl', '--stdin'], baseRuleYaml),
      runSigmaCli(['compile', '--dialect', 'sqlite', '--table', 'custom_ocsf', '--stdin'], baseRuleYaml),
      runSigmaCli(
        ['compile', '--dialect', 'splunk_spl', '--index', 'custom_sec_idx', '--stdin'],
        baseRuleYaml,
      ),
      runSigmaCli(
        ['compile', '--dialect', 'sqlite', '--strict-regex', '--stdin', '--json'],
        portableRegexRule,
      ),
      runSigmaCli(['compile', '--dialect', 'sqlite', '--rule', callTraceRulePath, '--schema', 'legacy29']),
    ]);

  assert.equal(subs.binSplPlain.exitCode, 0, subs.binSplPlain.stderr);
  assert.match(subs.binSplPlain.stdout, /lower\(integrity_level\)=lower\("High"\)/);

  assert.equal(subs.binStdinJson.exitCode, 0, subs.binStdinJson.stderr);
  const compiledSqlite = JSON.parse(subs.binStdinJson.stdout) as { valid: boolean; ruleId: string; sql: string };
  assert.equal(compiledSqlite.valid, true);
  assert.equal(compiledSqlite.ruleId, 'cli-base-01');
  assert.match(compiledSqlite.sql, /^SELECT \* FROM ocsf_events WHERE /);

  assert.equal(apiStdinDslPlain.exitCode, 0, apiStdinDslPlain.stderr);
  const dslQuery = JSON.parse(apiStdinDslPlain.stdout) as { bool?: { must?: unknown[] } };
  assert.ok(Array.isArray(dslQuery.bool?.must));

  assert.equal(apiCustomTable.exitCode, 0, apiCustomTable.stderr);
  assert.match(apiCustomTable.stdout, /^SELECT \* FROM custom_ocsf WHERE /);

  assert.equal(apiCustomIndex.exitCode, 0, apiCustomIndex.stderr);
  assert.match(apiCustomIndex.stdout, /^index="custom_sec_idx" \| where /);

  assert.equal(apiStrictPortable.exitCode, 0, apiStrictPortable.stderr);
  assert.equal(JSON.parse(apiStrictPortable.stdout).valid, true);

  assert.equal(apiLegacyReject.exitCode, 1);
  assert.match(apiLegacyReject.stderr, /ERR_SIGMA_UNMAPPED_FIELD/);
});

test('explain verifies both referencedColumns and referencedFields (unmapped_attrs + unmapped.HasFullTrust) across sqlite, duckdb, opensearch_dsl, and plugins', async () => {
  const [expSqlite, expDuckdb, expDsl, expSplunk, expPlain] = await Promise.all([
    runSigmaCli(['explain', '--rule', unmappedRulePath, '--dialect', 'sqlite', '--json']),
    runSigmaCli(['explain', '--rule', unmappedRulePath, '--dialect', 'duckdb', '--json']),
    runSigmaCli(['explain', '--rule', unmappedRulePath, '--dialect', 'opensearch_dsl', '--json']),
    runSigmaCli(['explain', '--rule', unmappedRulePath, '--dialect', 'splunk_spl', '--json']),
    runSigmaCli(['explain', '--rule', unmappedRulePath, '--dialect', 'sqlite']),
  ]);

  for (const res of [subs.binExplain, expSqlite, expDuckdb, expDsl]) {
    assert.equal(res.exitCode, 0, res.stderr);
    const parsed = JSON.parse(res.stdout) as {
      valid: boolean;
      ruleId: string;
      referencedColumns: string[];
      referencedFields: string[];
    };
    assert.equal(parsed.valid, true);
    assert.equal(parsed.ruleId, 'cli-unmapped-01');
    assert.ok(parsed.referencedColumns.includes('unmapped_attrs'));
    assert.ok(parsed.referencedFields.includes('unmapped.HasFullTrust'));
  }

  assert.equal(expSplunk.exitCode, 0, expSplunk.stderr);
  const splParsed = JSON.parse(expSplunk.stdout) as {
    valid: boolean;
    queryLanguage: string;
    referencedFields: string[];
  };
  assert.equal(splParsed.valid, true);
  assert.equal(splParsed.queryLanguage, 'SPL');
  assert.ok(splParsed.referencedFields.includes('unmapped.HasFullTrust'));

  assert.equal(expPlain.exitCode, 0, expPlain.stderr);
  assert.match(expPlain.stdout, /rule=cli-unmapped-01 dialect=sqlite/);
  assert.match(expPlain.stdout, /unmapped\.HasFullTrust/);
  assert.match(expPlain.stdout, /query: SELECT \* FROM ocsf_events/);
});

test('explain on invalid rule returns exitCode 1 and empty referencedFields across core & plugin dialects', async () => {
  const [expSqlBad, expDslBad, expSplBad] = await Promise.all([
    runSigmaCli(['explain', '--rule', invalidRulePath, '--dialect', 'sqlite', '--json']),
    runSigmaCli(['explain', '--rule', invalidRulePath, '--dialect', 'opensearch_dsl', '--json']),
    runSigmaCli(['explain', '--rule', invalidRulePath, '--dialect', 'splunk_spl', '--json']),
  ]);

  for (const res of [expSqlBad, expDslBad, expSplBad]) {
    assert.equal(res.exitCode, 1);
    const parsed = JSON.parse(res.stdout) as {
      valid: boolean;
      referencedColumns?: string[];
      referencedFields: string[];
      errors: string[];
    };
    assert.equal(parsed.valid, false);
    assert.deepEqual(parsed.referencedFields, []);
    assert.ok(parsed.errors.length > 0);
    if (parsed.referencedColumns !== undefined) {
      assert.deepEqual(parsed.referencedColumns, []);
    }
  }
});

test('eval supports plain vs --json output across sqlite and opensearch_dsl via cli-bin and API', async () => {
  const [apiPlain, apiDslJson] = await Promise.all([
    runSigmaCli([
      'eval',
      '--engine',
      'sqlite',
      '--rules',
      rulesDir,
      '--events',
      eventsPath,
      '--schema',
      'Extended',
    ]),
    runSigmaCli([
      'eval',
      '--engine',
      'opensearch_dsl',
      '--rules',
      rulesDir,
      '--events',
      eventsPath,
      '--schema',
      'extended',
      '--json',
    ]),
  ]);

  assert.equal(subs.binEvalSqlite.exitCode, 0, subs.binEvalSqlite.stderr);
  const binJson = JSON.parse(subs.binEvalSqlite.stdout) as {
    matchesByRuleId: Record<string, string[]>;
    skippedRules: number;
  };
  assert.deepEqual(binJson.matchesByRuleId['cli-base-01'], ['ev-h-1']);
  assert.equal(binJson.skippedRules, 0);

  assert.equal(apiPlain.exitCode, 0, apiPlain.stderr);
  assert.equal(apiPlain.stdout.trimStart().startsWith('{'), false);
  assert.match(apiPlain.stdout, /eval\(sqlite, schema=extended\)/);
  assert.match(apiPlain.stdout, /skippedRules=1/);
  assert.match(apiPlain.stdout, /skippedRuleFiles:/);
  assert.match(apiPlain.stdout, /cli-base-01: 1 match\(es\) \[ev-h-1\]/);
  assert.match(apiPlain.stdout, /cli-ext-02: 1 match\(es\) \[ev-h-1\]/);
  assert.match(apiPlain.stdout, /cli-calltrace-04: 1 match\(es\) \[ev-h-1\]/);

  assert.equal(apiDslJson.exitCode, 0, apiDslJson.stderr);
  const dslJson = JSON.parse(apiDslJson.stdout) as {
    schema: string;
    compiledRules: number;
    skippedRules: number;
    skippedRuleFiles: Array<{ file: string; errors: string[] }>;
    matchesByRuleId: Record<string, string[]>;
  };
  assert.equal(dslJson.schema, 'extended');
  assert.equal(dslJson.compiledRules, 3);
  assert.equal(dslJson.skippedRules, 1);
  assert.equal(dslJson.skippedRuleFiles.length, 1);
  assert.deepEqual(dslJson.matchesByRuleId['cli-base-01'], ['ev-h-1']);
  assert.deepEqual(dslJson.matchesByRuleId['cli-ext-02'], ['ev-h-1']);
  assert.deepEqual(dslJson.matchesByRuleId['cli-calltrace-04'], ['ev-h-1']);
});

test('eval --schema legacy29 increments skippedRules/skippedRuleFiles on extended CallTrace and routes IntegrityLevel to raw_message', async () => {
  const evalLegacyJsonRes = await runSigmaCli([
    'eval',
    '--engine',
    'duckdb',
    '--rules',
    rulesDir,
    '--events',
    eventsPath,
    '--schema',
    'LEGACY29',
    '--json',
  ]);
  assert.equal(evalLegacyJsonRes.exitCode, 0, evalLegacyJsonRes.stderr);
  const evalLegacyJson = JSON.parse(evalLegacyJsonRes.stdout) as {
    schema: string;
    compiledRules: number;
    skippedRules: number;
    skippedRuleFiles: Array<{ file: string; errors: string[] }>;
    matchesByRuleId: Record<string, string[]>;
  };
  assert.equal(evalLegacyJson.schema, 'legacy29');
  assert.equal(evalLegacyJson.compiledRules, 2);
  assert.equal(evalLegacyJson.skippedRules, 2);
  assert.equal(evalLegacyJson.skippedRuleFiles.length, 2);
  assert.deepEqual(evalLegacyJson.matchesByRuleId['cli-base-01'], ['ev-h-1']);
  assert.deepEqual(evalLegacyJson.matchesByRuleId['cli-ext-02'], []);
});

test('parity-check achieves 100% parity for sqlite,opensearch_dsl and sqlite,duckdb,opensearch_dsl via cli-bin and API', async () => {
  const [apiThreeJson, apiThreePlain] = await Promise.all([
    runSigmaCli([
      'parity-check',
      '--rules',
      rulesDir,
      '--events',
      eventsPath,
      '--engines',
      'sqlite,duckdb,opensearch_dsl',
      '--json',
    ]),
    runSigmaCli([
      'parity-check',
      '--rules',
      baseRulePath,
      '--events',
      eventsPath,
      '--engines',
      'sqlite,duckdb,opensearch_dsl',
    ]),
  ]);

  assert.equal(subs.binParity.exitCode, 0, subs.binParity.stderr);
  const binJson = JSON.parse(subs.binParity.stdout) as {
    ok: boolean;
    parityPct: number;
    rulesChecked: number;
    mismatches: unknown[];
  };
  assert.equal(binJson.ok, true);
  assert.equal(binJson.rulesChecked, 1);
  assert.equal(binJson.parityPct, 100);
  assert.deepEqual(binJson.mismatches, []);

  assert.equal(apiThreeJson.exitCode, 0, apiThreeJson.stderr);
  const threeJson = JSON.parse(apiThreeJson.stdout) as {
    ok: boolean;
    engines: string[];
    rulesChecked: number;
    exactMatchRules: number;
    parityPct: number;
    skippedRules: number;
    skippedRuleFiles: Array<{ file: string; errors: string[] }>;
    mismatches: unknown[];
  };
  assert.equal(threeJson.ok, true);
  assert.deepEqual(threeJson.engines, ['sqlite', 'duckdb', 'opensearch_dsl']);
  assert.equal(threeJson.rulesChecked, 3);
  assert.equal(threeJson.exactMatchRules, 3);
  assert.equal(threeJson.parityPct, 100);
  assert.equal(threeJson.skippedRules, 1);
  assert.equal(threeJson.skippedRuleFiles.length, 1);
  assert.equal(threeJson.skippedRuleFiles[0]!.file, invalidRulePath);
  assert.equal(apiThreeJson.stderr, '');
  assert.deepEqual(threeJson.mismatches, []);

  assert.equal(apiThreePlain.exitCode, 0, apiThreePlain.stderr);
  assert.match(apiThreePlain.stdout, /parity-check\(sqlite,duckdb,opensearch_dsl\): exact=1\/1 \(100%\)/);
  assert.equal(apiThreePlain.stdout.includes('skippedRules='), false);
});

test('parity-check fails closed with parityPct=0 and descriptive stderr when 0 rules compile cleanly, and reports skippedRules on mixed directories', async () => {
  const [invalidOnlyJson, wbIncompatJson, wbIncompatPlain, mixedRulesPlain, mixedCompatJson] =
    await Promise.all([
      runSigmaCli([
        'parity-check',
        '--rules',
        invalidOnlyDir,
        '--events',
        eventsPath,
        '--engines',
        'sqlite,opensearch_dsl',
        '--json',
      ]),
      runSigmaCli([
        'parity-check',
        '--rules',
        wbRulePath,
        '--events',
        eventsPath,
        '--engines',
        'sqlite,opensearch_dsl',
        '--json',
      ]),
      runSigmaCli([
        'parity-check',
        '--rules',
        wbRulePath,
        '--events',
        eventsPath,
        '--engines',
        'sqlite,opensearch_dsl',
      ]),
      runSigmaCli([
        'parity-check',
        '--rules',
        rulesDir,
        '--events',
        eventsPath,
        '--engines',
        'sqlite,duckdb,opensearch_dsl',
      ]),
      runSigmaCli([
        'parity-check',
        '--rules',
        mixedCompatDir,
        '--events',
        eventsPath,
        '--engines',
        'sqlite,opensearch_dsl',
        '--json',
      ]),
    ]);

  for (const failJsonRes of [invalidOnlyJson, wbIncompatJson]) {
    assert.equal(failJsonRes.exitCode, 1);
    assert.match(failJsonRes.stderr, /^ERR_CLI_NO_RULES:/);
    const parsed = JSON.parse(failJsonRes.stdout) as {
      ok: boolean;
      rulesChecked: number;
      exactMatchRules: number;
      parityPct: number;
      skippedRules: number;
      skippedRuleFiles: Array<{ file: string; errors: string[] }>;
    };
    assert.equal(parsed.ok, false);
    assert.equal(parsed.rulesChecked, 0);
    assert.equal(parsed.exactMatchRules, 0);
    assert.equal(parsed.parityPct, 0);
    assert.ok(parsed.skippedRules >= 1);
    assert.ok(parsed.skippedRuleFiles.length >= 1);
    assert.ok(parsed.skippedRuleFiles[0]!.errors.length >= 1);
  }

  assert.ok(
    wbIncompatJson.stdout.includes('opensearch_dsl: ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE'),
    `Expected engine-prefixed Lucene error in skippedRuleFiles: ${wbIncompatJson.stdout}`,
  );

  assert.equal(wbIncompatPlain.exitCode, 1);
  assert.match(wbIncompatPlain.stdout, /parity-check\(sqlite,opensearch_dsl\): exact=0\/0 \(0%\) skippedRules=1/);
  assert.match(wbIncompatPlain.stderr, /^ERR_CLI_NO_RULES:/);

  assert.equal(mixedRulesPlain.exitCode, 0, mixedRulesPlain.stderr);
  assert.equal(mixedRulesPlain.stderr, '');
  assert.match(
    mixedRulesPlain.stdout,
    /parity-check\(sqlite,duckdb,opensearch_dsl\): exact=3\/3 \(100%\) skippedRules=1/,
  );

  assert.equal(mixedCompatJson.exitCode, 0, mixedCompatJson.stderr);
  assert.equal(mixedCompatJson.stderr, '');
  const mixedParsed = JSON.parse(mixedCompatJson.stdout) as {
    ok: boolean;
    rulesChecked: number;
    exactMatchRules: number;
    parityPct: number;
    skippedRules: number;
    skippedRuleFiles: Array<{ file: string; errors: string[] }>;
  };
  assert.equal(mixedParsed.ok, true);
  assert.equal(mixedParsed.rulesChecked, 1);
  assert.equal(mixedParsed.exactMatchRules, 1);
  assert.equal(mixedParsed.parityPct, 100);
  assert.equal(mixedParsed.skippedRules, 1);
  assert.equal(mixedParsed.skippedRuleFiles.length, 1);
  assert.ok(
    mixedParsed.skippedRuleFiles[0]!.errors.some((e) =>
      e.includes('opensearch_dsl: ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE'),
    ),
  );
});

test('demo and demo --json verify offline=true, wanEgressBytes=0, all 6 dialects valid, and demo-ev-001 across cli-bin and API', async () => {
  const [apiJson, apiPlain] = await Promise.all([
    runSigmaCli(['demo', '--json']),
    runSigmaCli(['demo']),
  ]);

  assert.equal(apiJson.stderr, '');
  assert.equal(apiPlain.stderr, '');
  for (const res of [subs.binDemoJson, subs.binDemoPlain]) {
    assert.equal(res.stderr.includes('ERR_'), false, `Unexpected CLI error in demo stderr: ${res.stderr}`);
  }

  for (const res of [apiJson, subs.binDemoJson]) {
    assert.equal(res.exitCode, 0, res.stderr);
    const parsed = JSON.parse(res.stdout) as {
      ok: boolean;
      offline: boolean;
      wanEgressBytes: number;
      matchedEventUids: string[];
      dialects: Record<string, { valid: boolean }>;
      evaluations: Record<string, { status: string; matchedEventUids: string[] | null }>;
    };
    assert.equal(parsed.ok, true);
    assert.equal(parsed.offline, true);
    assert.equal(parsed.wanEgressBytes, 0);
    assert.deepEqual(parsed.matchedEventUids, ['demo-ev-001']);
    assert.deepEqual(Object.keys(parsed.dialects).sort(), [
      'duckdb',
      'opensearch_dsl',
      'qradar_aql',
      'sentinel_kql',
      'splunk_spl',
      'sqlite',
    ]);
    for (const d of Object.values(parsed.dialects)) {
      assert.equal(d.valid, true);
    }
    assert.deepEqual(parsed.evaluations['sqlite']?.matchedEventUids, ['demo-ev-001']);
    assert.deepEqual(parsed.evaluations['opensearch_dsl']?.matchedEventUids, ['demo-ev-001']);
    assert.ok(
      parsed.evaluations['duckdb']?.status === 'evaluated' ||
        parsed.evaluations['duckdb']?.status === 'skipped',
    );
    if (parsed.evaluations['duckdb']?.status === 'evaluated') {
      assert.deepEqual(parsed.evaluations['duckdb']?.matchedEventUids, ['demo-ev-001']);
    }
  }

  for (const res of [apiPlain, subs.binDemoPlain]) {
    assert.equal(res.exitCode, 0, res.stderr);
    assert.match(res.stdout, /offline=true/);
    assert.match(res.stdout, /wanEgressBytes=0/);
    assert.match(res.stdout, /demo-ev-001/);
    assert.match(res.stdout, /sqlite:/);
    assert.match(res.stdout, /duckdb:/);
    assert.match(res.stdout, /opensearch_dsl:/);
    assert.match(res.stdout, /splunk_spl:/);
    assert.match(res.stdout, /sentinel_kql:/);
    assert.match(res.stdout, /qradar_aql:/);
  }
});

test('SigmaError, isSigmaError, extractSigmaErrorCode, and SIGMA_ERROR_CODES uphold structured error contract', () => {
  const err = new SigmaError(SIGMA_ERROR_CODES.ERR_DUCKDB_PATH_INVALID, 'bad path', {
    details: { field: 'dbPath' },
  });
  assert.equal(err.name, 'SigmaError');
  assert.equal(err.code, 'ERR_DUCKDB_PATH_INVALID');
  assert.equal(err.message, 'ERR_DUCKDB_PATH_INVALID: bad path');
  assert.deepEqual(err.details, { field: 'dbPath' });
  assert.equal(isSigmaError(err), true);
  assert.equal(isSigmaError(err, SIGMA_ERROR_CODES.ERR_DUCKDB_PATH_INVALID), true);
  assert.equal(isSigmaError(err, SIGMA_ERROR_CODES.ERR_CLI_IO), false);
  assert.equal(isSigmaError(new Error('ERR_DUCKDB_PATH_INVALID: bad')), false);

  const prefixed = new SigmaError(
    SIGMA_ERROR_CODES.ERR_SIGMA_SQLITE_UNAVAILABLE,
    'ERR_SIGMA_SQLITE_UNAVAILABLE: already prefixed',
  );
  assert.equal(prefixed.message, 'ERR_SIGMA_SQLITE_UNAVAILABLE: already prefixed');

  assert.equal(
    extractSigmaErrorCode(new Error('ERR_DUCKDB_PATH_INVALID: bad')),
    'ERR_DUCKDB_PATH_INVALID',
  );
  assert.equal(
    extractSigmaErrorCode('ERR_SIGMA_UNSAFE_KEY: unsafe'),
    'ERR_SIGMA_UNSAFE_KEY',
  );
  assert.equal(extractSigmaErrorCode(err), 'ERR_DUCKDB_PATH_INVALID');
  assert.equal(extractSigmaErrorCode(new Error('ERR_UNKNOWN_FAKE: nope')), undefined);
});

test('ERR_DUCKDB_* and SigmaError codes pass through runSigmaCli without mis-wrapping as ERR_CLI_IO', async () => {
  const corrYaml = [
    'title: Correlation Rejected',
    'correlation:',
    '  type: event_count',
    '  rules:',
    '    - base',
    '  timespan: 5m',
    '  condition:',
    '    gte: 5',
  ].join('\n');

  const corrCompile = await runSigmaCli(['compile', '--dialect', 'sqlite', '--stdin'], corrYaml);
  assert.equal(corrCompile.exitCode, 1);
  assert.match(corrCompile.stderr, /^ERR_SIGMA_CORRELATION_RULE:/);
  assert.equal(corrCompile.stderr.includes('ERR_CLI_IO'), false);

  const duckPathRes = JSON.parse(subs.subDuckPathErr.stdout) as CliRunResult;
  assert.equal(duckPathRes.exitCode, 1);
  assert.match(duckPathRes.stderr, /^ERR_DUCKDB_PATH_INVALID:/);
  assert.equal(duckPathRes.stderr.includes('ERR_CLI_IO'), false);

  const duckSigmaRes = JSON.parse(subs.subDuckSigmaErr.stdout) as CliRunResult;
  assert.equal(duckSigmaRes.exitCode, 1);
  assert.match(duckSigmaRes.stderr, /^ERR_DUCKDB_DB_SYMLINK:/);
  assert.equal(duckSigmaRes.stderr.includes('ERR_CLI_IO'), false);

  const duckUnavailRes = JSON.parse(subs.subDuckUnavailable.stdout) as CliRunResult;
  assert.equal(duckUnavailRes.exitCode, 1);
  assert.match(duckUnavailRes.stderr, /^ERR_SIGMA_DUCKDB_UNAVAILABLE:/);
  assert.equal(duckUnavailRes.stderr.includes('ERR_CLI_IO'), false);
});

test('compile --json provides additive query and dialect aliases consistently across core and plugin dialects', async () => {
  const [
    coreSql,
    coreDuck,
    coreDsl,
    coreSqlBad,
    plugSpl,
    plugKql,
    plugAql,
    plugSplStrictFail,
  ] = await Promise.all([
    runSigmaCli(['compile', '--dialect', 'sqlite', '--stdin', '--json'], baseRuleYaml),
    runSigmaCli(['compile', '--dialect', 'duckdb', '--stdin', '--json'], baseRuleYaml),
    runSigmaCli(['compile', '--dialect', 'opensearch_dsl', '--stdin', '--json'], baseRuleYaml),
    runSigmaCli(['compile', '--dialect', 'sqlite', '--stdin', '--json'], invalidRuleYaml),
    runSigmaCli(['compile', '--dialect', 'splunk_spl', '--stdin', '--json'], baseRuleYaml),
    runSigmaCli(['compile', '--dialect', 'sentinel_kql', '--stdin', '--json'], baseRuleYaml),
    runSigmaCli(['compile', '--dialect', 'qradar_aql', '--stdin', '--json'], baseRuleYaml),
    runSigmaCli(['compile', '--dialect', 'splunk_spl', '--strict-regex', '--stdin', '--json'], wbRuleYaml),
  ]);

  for (const res of [coreSql, coreDuck]) {
    assert.equal(res.exitCode, 0, res.stderr);
    const body = JSON.parse(res.stdout) as {
      valid: boolean;
      dialect: string;
      sql: string;
      query: string;
    };
    assert.equal(body.valid, true);
    assert.equal(typeof body.sql, 'string');
    assert.equal(body.query, body.sql);
  }

  assert.equal(coreDsl.exitCode, 0, coreDsl.stderr);
  const dslBody = JSON.parse(coreDsl.stdout) as {
    valid: boolean;
    dialect: string;
    compiledQueryJson: Record<string, unknown>;
    query: Record<string, unknown>;
  };
  assert.equal(dslBody.valid, true);
  assert.equal(dslBody.dialect, 'opensearch_dsl');
  assert.deepEqual(dslBody.query, dslBody.compiledQueryJson);

  assert.equal(coreSqlBad.exitCode, 1);
  const badCoreBody = JSON.parse(coreSqlBad.stdout) as { valid: boolean; sql: string; query: string };
  assert.equal(badCoreBody.valid, false);
  assert.equal(badCoreBody.sql, '');
  assert.equal(badCoreBody.query, '');

  for (const [res, expectedId] of [
    [plugSpl, 'splunk_spl'],
    [plugKql, 'sentinel_kql'],
    [plugAql, 'qradar_aql'],
  ] as const) {
    assert.equal(res.exitCode, 0, res.stderr);
    const body = JSON.parse(res.stdout) as {
      valid: boolean;
      dialect: string;
      dialectId: string;
      query: string;
    };
    assert.equal(body.valid, true);
    assert.equal(body.dialectId, expectedId);
    assert.equal(body.dialect, expectedId);
    assert.ok(body.query.length > 0);
  }

  assert.equal(plugSplStrictFail.exitCode, 1);
  const failPlugBody = JSON.parse(plugSplStrictFail.stdout) as {
    valid: boolean;
    dialect: string;
    dialectId: string;
    errors: string[];
  };
  assert.equal(failPlugBody.valid, false);
  assert.equal(failPlugBody.dialectId, 'splunk_spl');
  assert.equal(failPlugBody.dialect, 'splunk_spl');
  assert.ok(failPlugBody.errors.some((e) => e.includes('ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE')));
});

test('validate --dialect all validates across all 6 dialects cleanly while compile/explain reject all', async () => {
  const [
    valAllSingleJson,
    valAllSinglePlain,
    valAllMixedFail,
    valAllMixedPartial,
    valAllMixedStrictFail,
    valAllEmpty,
    compileAllReject,
    explainAllReject,
  ] = await Promise.all([
    runSigmaCli(['validate', '--rules', baseRulePath, '--dialect', 'all', '--json']),
    runSigmaCli(['validate', '--rules', baseRulePath, '--dialect', 'all']),
    runSigmaCli(['validate', '--rules', rulesDir, '--dialect', 'all', '--json']),
    runSigmaCli(['validate', '--rules', rulesDir, '--dialect', 'all', '--allow-partial', '--json']),
    runSigmaCli([
      'validate',
      '--rules',
      mixedCompatDir,
      '--dialect',
      'all',
      '--strict-regex',
      '--json',
    ]),
    runSigmaCli(['validate', '--rules', emptyDir, '--dialect', 'all', '--json']),
    runSigmaCli(['compile', '--dialect', 'all', '--rule', baseRulePath]),
    runSigmaCli(['explain', '--dialect', 'all', '--rule', baseRulePath]),
  ]);

  assert.equal(valAllSingleJson.exitCode, 0, valAllSingleJson.stderr);
  const singleParsed = JSON.parse(valAllSingleJson.stdout) as {
    ok: boolean;
    dialect: string;
    dialects: string[];
    total: number;
    valid: number;
    invalid: number;
    byDialect: Record<string, { valid: number; invalid: number }>;
  };
  assert.equal(singleParsed.ok, true);
  assert.equal(singleParsed.dialect, 'all');
  assert.deepEqual(singleParsed.dialects, [
    'sqlite',
    'duckdb',
    'opensearch_dsl',
    'splunk_spl',
    'sentinel_kql',
    'qradar_aql',
  ]);
  assert.equal(singleParsed.total, 1);
  assert.equal(singleParsed.valid, 1);
  assert.equal(singleParsed.invalid, 0);
  for (const d of singleParsed.dialects) {
    assert.equal(singleParsed.byDialect[d]?.valid, 1);
    assert.equal(singleParsed.byDialect[d]?.invalid, 0);
  }

  assert.equal(valAllSinglePlain.exitCode, 0);
  assert.match(valAllSinglePlain.stdout, /validate\(all\): valid=1\/1 invalid=0/);
  assert.match(valAllSinglePlain.stdout, /sqlite=1\/1/);
  assert.match(valAllSinglePlain.stdout, /qradar_aql=1\/1/);

  assert.equal(valAllMixedFail.exitCode, 1);
  const mixedFailParsed = JSON.parse(valAllMixedFail.stdout) as {
    ok: boolean;
    valid: number;
    invalid: number;
  };
  assert.equal(mixedFailParsed.ok, false);
  assert.equal(mixedFailParsed.valid, 3);
  assert.equal(mixedFailParsed.invalid, 1);

  assert.equal(valAllMixedPartial.exitCode, 0);
  assert.equal(JSON.parse(valAllMixedPartial.stdout).ok, true);

  assert.equal(valAllMixedStrictFail.exitCode, 1);
  const strictFailParsed = JSON.parse(valAllMixedStrictFail.stdout) as {
    ok: boolean;
    valid: number;
    invalid: number;
    byDialect: Record<string, { valid: number; invalid: number }>;
  };
  assert.equal(strictFailParsed.ok, false);
  assert.equal(strictFailParsed.valid, 1);
  assert.equal(strictFailParsed.invalid, 1);
  assert.equal(strictFailParsed.byDialect['opensearch_dsl']?.invalid, 1);

  assert.equal(valAllEmpty.exitCode, 1);
  assert.match(valAllEmpty.stderr, /^ERR_CLI_NO_RULES:/);
  assert.equal(JSON.parse(valAllEmpty.stdout).dialect, 'all');

  for (const rejectRes of [compileAllReject, explainAllReject]) {
    assert.equal(rejectRes.exitCode, 2);
    assert.match(rejectRes.stderr, /^ERR_CLI_UNKNOWN_DIALECT:/);
  }
});

test('explain populates regex compatibility warnings on plugin dialects identically to core dialects', async () => {
  const [expSqliteWb, expSplunkWb, expKqlWb] = await Promise.all([
    runSigmaCli(['explain', '--rule', wbRulePath, '--dialect', 'sqlite', '--json']),
    runSigmaCli(['explain', '--rule', wbRulePath, '--dialect', 'splunk_spl', '--json']),
    runSigmaCli(['explain', '--rule', wbRulePath, '--dialect', 'sentinel_kql', '--json']),
  ]);

  const sqlParsed = JSON.parse(expSqliteWb.stdout) as {
    valid: boolean;
    warnings: Array<{ code?: string; feature?: string }>;
  };
  assert.equal(sqlParsed.valid, true);
  assert.ok(sqlParsed.warnings.length >= 1);

  for (const res of [expSplunkWb, expKqlWb]) {
    assert.equal(res.exitCode, 0, res.stderr);
    const parsed = JSON.parse(res.stdout) as {
      valid: boolean;
      warnings: Array<{ code?: string; feature?: string }>;
    };
    assert.equal(parsed.valid, true);
    assert.deepEqual(parsed.warnings, sqlParsed.warnings);
  }
});

test('InMemoryOpenSearchDslEngine.evaluateBatchStream matches evaluateBatch without buffering single-event rows and supports D-1 correlation seam', async () => {
  const streamNdjsonPath = path.join(tmpDir, 'dsl-stream-events.ndjson');
  const lines: string[] = [];
  const allLoadedEvents: Record<string, unknown>[] = [];
  for (let i = 0; i < 60; i += 1) {
    if (i % 15 === 0) {
      lines.push('');
      lines.push('   ');
    }
    const isHit = i === 7 || i === 42;
    const ev = makeSyntheticEvent({
      event_uid: `dsl-s-${i}`,
      process_name: isHit
        ? 'C:\\Windows\\System32\\whoami.exe'
        : 'C:\\Windows\\System32\\svchost.exe',
      integrity_level: i === 42 ? 'High' : 'Medium',
      HasFullTrust: i === 7,
    });
    allLoadedEvents.push(ev);
    lines.push(JSON.stringify(ev));
  }
  fs.writeFileSync(streamNdjsonPath, `${lines.join('\n')}\n`, 'utf8');

  const compiledBase = compileSigmaRule(baseRuleYaml, { targetDialect: 'opensearch_dsl' });
  const compiledExt = compileSigmaRule(extendedIntegrityYaml, { targetDialect: 'opensearch_dsl' });
  const compiledUnmapped = compileSigmaRule(unmappedRuleYaml, { targetDialect: 'opensearch_dsl' });

  const batchEng = new InMemoryOpenSearchDslEngine();
  batchEng.loadEvents(allLoadedEvents);
  const expectedBatch = batchEng.evaluateBatch([compiledBase, compiledExt, compiledUnmapped]);

  const streamEng = new InMemoryOpenSearchDslEngine();
  const streamed = await streamEng.evaluateBatchStream(streamNdjsonPath, [
    compiledBase,
    compiledExt,
    compiledUnmapped,
  ]);
  assert.equal(streamed.dialect, 'opensearch_dsl');
  assert.equal(streamed.totalEvents, 60);
  assert.equal(streamed.totalRules, 3);
  assert.deepEqual(streamed.matchesByRuleId, expectedBatch.matchesByRuleId);
  assert.deepEqual(streamed.correlationRowsByRuleId, {});
  assert.deepEqual(streamed.matchesByRuleId['cli-base-01'], ['dsl-s-7', 'dsl-s-42']);
  assert.deepEqual(streamed.matchesByRuleId['cli-ext-02'], ['dsl-s-42']);
  assert.deepEqual(streamed.matchesByRuleId['cli-unmapped-01'], ['dsl-s-7']);

  // Single-event streaming must NOT buffer rows into engine memory (`this.events`)
  assert.equal(streamEng.evaluateRule(compiledBase).matchedCount, 0);
  assert.deepEqual(streamEng.evaluateRule(compiledBase).matchedEventUids, []);

  // Previously loaded events on the engine remain isolated from `evaluateBatchStream`
  streamEng.loadEvents([
    makeSyntheticEvent({
      event_uid: 'preloaded-only-1',
      process_name: 'C:\\Windows\\System32\\whoami.exe',
    }),
  ]);
  const streamAgain = await streamEng.evaluateBatchStream(streamNdjsonPath, [compiledBase]);
  assert.equal(streamAgain.totalEvents, 60);
  assert.deepEqual(streamEng.evaluateRule(compiledBase).matchedEventUids, ['preloaded-only-1']);

  // External Evaluator Extension Seam: rule-level `evaluateCorrelationInMemory` and engine-level `correlationEvaluator`
  let observedRuleLevelCount = -1;
  const corrRuleWithMethod: DslEvaluatableRule = {
    valid: true,
    ruleId: 'corr-stream-method-01',
    title: 'Rule-level correlation seam',
    isCorrelation: true,
    evaluateCorrelationInMemory: (events) => {
      observedRuleLevelCount = events.length;
      const highRows = events.filter((e) => e['integrity_level'] === 'High');
      return highRows.length > 0 ? [{ groupedCount: highRows.length, sampleUid: highRows[0]?.['event_uid'] }] : [];
    },
    errors: [],
  };
  const corrRuleWithPlan: DslEvaluatableRule = {
    valid: true,
    ruleId: 'corr-stream-plan-02',
    title: 'Engine-level correlation seam',
    isCorrelation: true,
    correlationPlan: { field: 'HasFullTrust', expected: true },
    errors: [],
  };

  let observedEnginePlanCount = -1;
  const corrEng = new InMemoryOpenSearchDslEngine({
    correlationEvaluator: (events, plan) => {
      observedEnginePlanCount = events.length;
      const p = plan as { field: string; expected: unknown };
      const hits = events.filter((e) => {
        const bag = e['unmapped'] as Record<string, unknown> | undefined;
        return bag?.[p.field] === p.expected;
      });
      return [{ count: hits.length }];
    },
  });

  const corrBatchRes = await corrEng.evaluateBatchStream(streamNdjsonPath, [
    compiledBase,
    corrRuleWithMethod,
    corrRuleWithPlan,
  ]);
  assert.equal(corrBatchRes.totalEvents, 60);
  assert.equal(corrBatchRes.totalRules, 3);
  assert.equal(observedRuleLevelCount, 60);
  assert.equal(observedEnginePlanCount, 60);
  assert.deepEqual(corrBatchRes.matchesByRuleId['cli-base-01'], ['dsl-s-7', 'dsl-s-42']);
  assert.deepEqual(corrBatchRes.matchesByRuleId['corr-stream-method-01'], ['corr-stream-method-01#0']);
  assert.deepEqual(corrBatchRes.matchesByRuleId['corr-stream-plan-02'], ['corr-stream-plan-02#0']);
  assert.deepEqual(corrBatchRes.correlationRowsByRuleId['corr-stream-method-01'], [
    { groupedCount: 1, sampleUid: 'dsl-s-42' },
  ]);
  assert.deepEqual(corrBatchRes.correlationRowsByRuleId['corr-stream-plan-02'], [{ count: 1 }]);
  assert.equal(corrEng.evaluateRule(compiledBase).matchedCount, 0);
});

test('InMemoryOpenSearchDslEngine.evaluateBatchStream validates rules upfront and reports ERR_CLI_IO with 1-based line numbers', async () => {
  const missingNdjson = path.join(tmpDir, 'never-opened.ndjson');
  const eng = new InMemoryOpenSearchDslEngine();

  await assert.rejects(
    () =>
      eng.evaluateBatchStream(missingNdjson, [
        { valid: false, ruleId: 'bad-rule', title: 'Bad', errors: ['broken rule'] },
      ]),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_EVAL_INVALID_DSL),
  );
  await assert.rejects(
    () =>
      eng.evaluateBatchStream(missingNdjson, [
        { valid: true, ruleId: 'missing-json', title: 'Missing JSON', errors: [] },
      ]),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_EVAL_INVALID_DSL),
  );
  await assert.rejects(
    () =>
      eng.evaluateBatchStream(missingNdjson, [
        { valid: true, ruleId: 'missing-corr', title: 'Missing Corr', isCorrelation: true, errors: [] },
      ]),
    (err: unknown) => isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_EVAL_INVALID_DSL),
  );

  // Stream open errors (missing file & directory) produce ERR_CLI_IO without double-wrapping
  for (const badTarget of [missingNdjson, emptyDir]) {
    await assert.rejects(
      () => eng.evaluateBatchStream(badTarget, []),
      (err: unknown) =>
        isSigmaError(err, SIGMA_ERROR_CODES.ERR_CLI_IO) &&
        err instanceof SigmaError &&
        err.message.startsWith(`ERR_CLI_IO: Failed to read events NDJSON '${badTarget}':`) &&
        err.message.indexOf('ERR_CLI_IO:', 1) === -1,
    );
  }

  // Blank lines increment 1-based lineNumber accurately before malformed JSON or non-object JSON
  const blankThenBadPath = path.join(tmpDir, 'blank-then-bad.ndjson');
  fs.writeFileSync(blankThenBadPath, '{"event_uid":"ok-1"}\n\n   \n{bad-json}\n', 'utf8');
  await assert.rejects(
    () => eng.evaluateBatchStream(blankThenBadPath, []),
    (err: unknown) =>
      isSigmaError(err, SIGMA_ERROR_CODES.ERR_CLI_IO) &&
      err instanceof SigmaError &&
      err.message.startsWith(`ERR_CLI_IO: Invalid JSON event in '${blankThenBadPath}' at line 4:`) &&
      err.details?.['line'] === 4 &&
      err.details?.['path'] === blankThenBadPath,
  );

  const blankThenArrayPath = path.join(tmpDir, 'blank-then-array.ndjson');
  fs.writeFileSync(blankThenArrayPath, '{"event_uid":"ok-1"}\n\n[1, 2, 3]\n', 'utf8');
  await assert.rejects(
    () => eng.evaluateBatchStream(blankThenArrayPath, []),
    (err: unknown) =>
      isSigmaError(err, SIGMA_ERROR_CODES.ERR_CLI_IO) &&
      err instanceof SigmaError &&
      err.message.startsWith(`ERR_CLI_IO: Invalid JSON event in '${blankThenArrayPath}' at line 3:`) &&
      err.details?.['line'] === 3,
  );
});

test('CLI eval (all 3 engines) and parity-check stream >4096-event NDJSON and report exact ERR_CLI_IO line numbers after blank lines', async () => {
  const largeNdjsonPath = path.join(tmpDir, 'large-stream-4150.ndjson');
  const lines: string[] = [];
  for (let i = 0; i < 4150; i += 1) {
    if (i === 10 || i === 4100) {
      lines.push('');
    }
    const isHit = i === 5 || i === 4120;
    lines.push(
      JSON.stringify(
        makeSyntheticEvent({
          event_uid: `large-ev-${i}`,
          process_name: isHit
            ? 'C:\\Windows\\System32\\whoami.exe'
            : 'C:\\Windows\\System32\\svchost.exe',
        }),
      ),
    );
  }
  fs.writeFileSync(largeNdjsonPath, `${lines.join('\n')}\n`, 'utf8');

  const [evalSq, evalDk, evalDsl, parityAll] = await Promise.all([
    runSigmaCli(['eval', '--engine', 'sqlite', '--rules', baseRulePath, '--events', largeNdjsonPath, '--json']),
    runSigmaCli(['eval', '--engine', 'duckdb', '--rules', baseRulePath, '--events', largeNdjsonPath, '--json']),
    runSigmaCli([
      'eval',
      '--engine',
      'opensearch_dsl',
      '--rules',
      baseRulePath,
      '--events',
      largeNdjsonPath,
      '--json',
    ]),
    runSigmaCli([
      'parity-check',
      '--rules',
      baseRulePath,
      '--events',
      largeNdjsonPath,
      '--engines',
      'sqlite,duckdb,opensearch_dsl',
      '--json',
    ]),
  ]);

  for (const res of [evalSq, evalDk, evalDsl]) {
    assert.equal(res.exitCode, 0, res.stderr);
    const body = JSON.parse(res.stdout) as {
      totalEvents: number;
      matchesByRuleId: Record<string, string[]>;
    };
    assert.equal(body.totalEvents, 4150);
    assert.deepEqual(body.matchesByRuleId['cli-base-01'], ['large-ev-5', 'large-ev-4120']);
  }

  assert.equal(parityAll.exitCode, 0, parityAll.stderr);
  const parityBody = JSON.parse(parityAll.stdout) as {
    ok: boolean;
    rulesChecked: number;
    exactMatchRules: number;
    parityPct: number;
  };
  assert.equal(parityBody.ok, true);
  assert.equal(parityBody.rulesChecked, 1);
  assert.equal(parityBody.exactMatchRules, 1);
  assert.equal(parityBody.parityPct, 100);

  // Blank lines + malformed NDJSON line number precision across eval & parity-check
  const badWithBlankPath = path.join(tmpDir, 'cli-blank-bad-line5.ndjson');
  fs.writeFileSync(badWithBlankPath, '{"event_uid":"e1"}\n\n{"event_uid":"e2"}\n   \n{broken\n', 'utf8');

  const [
    badSq,
    badDk,
    badDsl,
    badParitySqlFirst,
    badParityDslFirst,
    binParityMissing,
    binParityDir,
  ] = await Promise.all([
    runSigmaCli(['eval', '--engine', 'sqlite', '--rules', baseRulePath, '--events', badWithBlankPath]),
    runSigmaCli(['eval', '--engine', 'duckdb', '--rules', baseRulePath, '--events', badWithBlankPath]),
    runSigmaCli([
      'eval',
      '--engine',
      'opensearch_dsl',
      '--rules',
      baseRulePath,
      '--events',
      badWithBlankPath,
    ]),
    runSigmaCli([
      'parity-check',
      '--rules',
      baseRulePath,
      '--events',
      badWithBlankPath,
      '--engines',
      'sqlite,opensearch_dsl',
    ]),
    runSigmaCli([
      'parity-check',
      '--rules',
      baseRulePath,
      '--events',
      badWithBlankPath,
      '--engines',
      'opensearch_dsl,sqlite',
    ]),
    execCliBin([
      'parity-check',
      '--rules',
      baseRulePath,
      '--events',
      path.join(tmpDir, 'missing-parity.ndjson'),
    ]),
    execCliBin(['parity-check', '--rules', baseRulePath, '--events', emptyDir]),
  ]);

  for (const res of [badSq, badDk, badDsl, badParitySqlFirst, badParityDslFirst]) {
    assert.equal(res.exitCode, 1);
    assert.equal(res.stdout, '');
    assert.match(res.stderr, new RegExp(`^ERR_CLI_IO: Invalid JSON event in '${badWithBlankPath.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}' at line 5:`));
  }

  for (const res of [binParityMissing, binParityDir]) {
    assert.equal(res.exitCode, 1);
    assert.equal(res.stdout, '');
    assert.match(res.stderr, /^ERR_CLI_IO: Failed to read events NDJSON/);
    assert.equal(
      res.stderr.includes('ExperimentalWarning'),
      false,
      `parity-check missing/dir --events must fail before SQLite init (stderr: ${res.stderr})`,
    );
  }
});

test('compile and explain enforce mutual exclusion of --rule and --stdin with ERR_CLI_ARGS exitCode 2', async () => {
  const conflictCases: string[][] = [
    ['compile', '--rule', baseRulePath, '--stdin'],
    ['compile', `--rule=${baseRulePath}`, '--stdin'],
    ['compile', '--stdin', '--rule', baseRulePath, '--dialect', 'splunk_spl'],
    ['explain', '--rule', baseRulePath, '--stdin'],
    ['explain', `--rule=${baseRulePath}`, '--stdin'],
    ['explain', '--stdin', '--rule', baseRulePath, '--dialect', 'opensearch_dsl'],
  ];

  const [apiResults, binCompileConflict, binExplainConflict] = await Promise.all([
    Promise.all(conflictCases.map((args) => runSigmaCli(args, baseRuleYaml))),
    execCliBinWithStdin(['compile', `--rule=${baseRulePath}`, '--stdin'], baseRuleYaml),
    execCliBinWithStdin(['explain', '--rule', baseRulePath, '--stdin'], baseRuleYaml),
  ]);

  for (const res of [...apiResults, binCompileConflict, binExplainConflict]) {
    assert.equal(res.exitCode, 2);
    assert.equal(res.stdout, '');
    assert.match(
      res.stderr,
      /^ERR_CLI_ARGS: (?:compile|explain) cannot combine --rule and --stdin; specify exactly one input source/,
    );
  }
});

test('CLI scopes --help/-h and --version/-v/-V strictly and passes -v/-h as --rule path values', async () => {
  const commands = [
    'demo',
    'dialects',
    'validate',
    'compile',
    'explain',
    'eval',
    'parity-check',
  ] as const;

  const subHelpCases = commands.flatMap((cmd) => [[cmd, '--help'], [cmd, '-h']]);
  const scopedArgErrCases: string[][] = [
    ['--version', '--bogus'],
    ['-v', 'extra'],
    ['-V', '--json'],
    ['--help', 'extra'],
    ['-h', 'compile'],
    ['compile', '-v'],
    ['compile', '-V'],
    ['compile', '--version'],
    ['dialects', '--version'],
    ['demo', '-v'],
    ['compile', '--bogus', '--help'],
    ['compile', '--rule', baseRulePath, '--help'],
    ['eval', '--rules', baseRulePath, '--events', eventsPath, '-h'],
  ];
  const unknownCmdHelpCases: string[][] = [
    ['unknown-cmd', '--help'],
    ['unknown-cmd', '-h'],
    ['unknown-cmd', '--version'],
  ];
  const valueFlagShortTokens: string[][] = [
    ['compile', '--rule', '-v'],
    ['compile', '--rule', '-h'],
    ['compile', '--rule=-v'],
    ['explain', '--rule', '-h'],
    ['explain', '--rule=-v'],
  ];

  const [
    subHelpResults,
    binSubHelp,
    scopedErrResults,
    binVerBogus,
    unknownCmdResults,
    valueTokenResults,
  ] = await Promise.all([
    Promise.all(subHelpCases.map((args) => runSigmaCli(args))),
    execCliBin(['compile', '--help']),
    Promise.all(scopedArgErrCases.map((args) => runSigmaCli(args))),
    execCliBin(['--version', '--bogus']),
    Promise.all(unknownCmdHelpCases.map((args) => runSigmaCli(args))),
    Promise.all(valueFlagShortTokens.map((args) => runSigmaCli(args))),
  ]);

  for (const res of [...subHelpResults, binSubHelp]) {
    assert.equal(res.exitCode, 0, res.stderr);
    assert.equal(res.stderr, '');
    assert.equal(res.stdout, subs.binHelp.stdout);
  }

  for (const res of [...scopedErrResults, binVerBogus]) {
    assert.equal(res.exitCode, 2);
    assert.equal(res.stdout, '');
    assert.match(res.stderr, /^ERR_CLI_ARGS:/);
  }

  for (const res of unknownCmdResults) {
    assert.equal(res.exitCode, 2);
    assert.equal(res.stdout, '');
    assert.match(res.stderr, /^ERR_CLI_UNKNOWN_COMMAND:/);
  }

  for (const res of valueTokenResults) {
    assert.equal(res.exitCode, 1);
    assert.equal(res.stdout, '');
    assert.match(res.stderr, /^ERR_CLI_IO: Failed to read rule file '-(?:v|h)'/);
  }
});
