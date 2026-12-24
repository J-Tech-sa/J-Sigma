<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="brand/assets/logo-cyan-rev.png">
    <source media="(prefers-color-scheme: light)" srcset="brand/assets/logo-cyan.png">
    <img alt="J-Tech — J-Sigma" src="brand/assets/logo-cyan.png" width="120">
  </picture>
</p>

<h1 align="center">J-Sigma</h1>

<p align="center">
  <strong>Sovereign Apache-2.0 Sigma-to-OCSF Compiler, 6-Dialect Query Translator &amp; Local Evaluator</strong><br>
  <code>0.0 B</code> default WAN egress · Parameterized SQL &amp; scriptless OpenSearch DSL · Strict <code>TypeScript</code> ESM
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: Apache-2.0" src="brand/assets/badge-license.svg" height="20"></a>
  <a href="package.json"><img alt="Node.js >= 22.18" src="brand/assets/badge-node.svg" height="20"></a>
  <a href="tsconfig.json"><img alt="TypeScript Strict ESM" src="brand/assets/badge-typescript.svg" height="20"></a>
  <a href="src/core/plugins/index.ts"><img alt="Dialects: 6 Built-In" src="brand/assets/badge-dialects.svg" height="20"></a>
  <a href="SECURITY.md"><img alt="WAN Egress: 0.0 B" src="brand/assets/badge-wan.svg" height="20"></a>
  <br>
  <strong>English</strong> · <a href="README.ar.md">العربية</a> · <a href="https://github.com/J-Tech-sa/J-Sigma">GitHub</a> · <a href="https://github.com/J-Tech-sa/J-Sigma/discussions">Discussions</a> · <a href="https://starify.thej.sa/">Website</a>
</p>

---

## Contents

- [Quickstart and 10-Second CLI Demo](#quickstart-and-10-second-cli-demo)
  - [npm, pnpm, and npx Quickstart](#npm-pnpm-and-npx-quickstart)
  - [Build from Source](#build-from-source)
  - [TypeScript SDK and Schema Profiles](#typescript-sdk-and-schema-profiles)
- [AI-Agent Setup Prompts](#ai-agent-setup-prompts)
- [Why J-Sigma](#why-j-sigma)
  - [Peer Comparison and When Not to Use J-Sigma](#peer-comparison-and-when-not-to-use-j-sigma)
- [Architecture Overview](#architecture-overview)
- [Built-In Dialects and Custom Plugins](#built-in-dialects-and-custom-plugins)
  - [Extensible OCSF Schema Profiles](#extensible-ocsf-schema-profiles)
- [Verified Benchmarks and Parity Results](#verified-benchmarks-and-parity-results)
  - [Candid Single-Event Core Scope Disclosure](#candid-single-event-core-scope-disclosure)
- [Documentation and Guides](#documentation-and-guides)
- [J-Tech Ecosystem](#j-tech-ecosystem)
- [Security, Privacy, and Apache-2.0 License](#security-privacy-and-apache-20-license)

---

> **Release `v1.1.0`:** **`@j-tech-sa/sigma`** (`Apache-2.0`) at [`https://github.com/J-Tech-sa/J-Sigma`](https://github.com/J-Tech-sa/J-Sigma) · **Requires Node.js `>= 22.18.0`** (lazy `node:sqlite`, `0 B` stderr / `0` `ExperimentalWarning: SQLite` on package import; plus a pure zero-`node:*` `@j-tech-sa/sigma/compiler` subpath for edge/browser/QuickJS workers) · Runtime deps `yaml@2.9.1` (`ISC`) & `zod@^4.0.0` (`MIT`) + optional `@duckdb/node-api@2.0.1-r.1` (`MIT`) · **`272` passing tests across `11` test files (`0` failures, `0.0 B` WAN egress)** · `5` package subpaths (`56` `SIGMA_ERROR_CODES`) · `7` streaming CLI subcommands (`dialects`, `validate`, `compile`, `explain`, `eval`, `parity-check`, `demo`)

## Quickstart and 10-Second CLI Demo

### npm, pnpm, and npx Quickstart

Install `@j-tech-sa/sigma` directly from `npm` (or invoke `j-sigma` immediately with `npx`) without running install lifecycle scripts:

```bash
# 1. Install with npm or pnpm
npm install --ignore-scripts @j-tech-sa/sigma
pnpm add --ignore-scripts @j-tech-sa/sigma

# 2. Run the offline 6-dialect compilation & evaluation demo via npx
#    (on npm >= 12, add --silent when piping --json output strictly)
npx --yes --ignore-scripts --package @j-tech-sa/sigma j-sigma demo --json

# 3. Optional: SQLite-only install omitting @duckdb/node-api (saves ~43.12% peak RSS)
npm install --omit=optional --ignore-scripts @j-tech-sa/sigma
pnpm add --no-optional --ignore-scripts @j-tech-sa/sigma
```

### Build from Source

Clone [`https://github.com/J-Tech-sa/J-Sigma`](https://github.com/J-Tech-sa/J-Sigma), install locked dependencies without lifecycle scripts, build `@j-tech-sa/sigma`, and run `dist/src/core/cli-bin.js` locally (`0` network calls, `0` external binaries):

```bash
git clone https://github.com/J-Tech-sa/J-Sigma.git
cd J-Sigma
pnpm install --frozen-lockfile --ignore-scripts
pnpm build

# 1. Inspect the 6 built-in core dialects & SIEM plugins
node dist/src/core/cli-bin.js dialects --json

# 2. Compile a Sigma YAML rule to Splunk SPL (splunk_spl) from stdin
printf '%s\n' \
  'title: Whoami Process Execution' \
  'id: demo-whoami-001' \
  'logsource:' \
  '  product: windows' \
  '  category: process_creation' \
  'detection:' \
  '  selection:' \
  '    Image|endswith: "\\whoami.exe"' \
  '  condition: selection' \
  | node dist/src/core/cli-bin.js compile --dialect splunk_spl --stdin --json

# 3. Run the built-in offline 6-dialect & parity demo
node dist/src/core/cli-bin.js demo --json
```

The `j-sigma` CLI exposes `7` subcommands: `dialects`, `validate`, `compile`, `explain`, `eval`, `parity-check`, and `demo`. For SQLite-only source deployments without DuckDB, run `pnpm install --frozen-lockfile --no-optional --ignore-scripts` (DuckDB calls fail closed cleanly with `ERR_SIGMA_DUCKDB_UNAVAILABLE`).

### TypeScript SDK and Schema Profiles

Runnable offline SDK examples live in [`examples/ts-sdk-quickstart.ts`](examples/ts-sdk-quickstart.ts) and [`examples/custom-dialect-plugin.ts`](examples/custom-dialect-plugin.ts) (demonstrating all `5` subpaths including pure edge-safe `@j-tech-sa/sigma/compiler`, unified `compileSigma()`, `createSqlDialectHooks()`, `buildCreateIndexesSql()`, and `SqliteSigmaEngine.pruneRollingWindow()`):

```typescript
import {
  compileSigmaRule,
  compileSigmaRuleWithPlugin,
  createDefaultSchemaRegistry,
  DEFAULT_OCSF_EXTENDED_PROFILE,
  SqliteSigmaEngine,
  splunkSplDialectPlugin,
  type SigmaSchemaProfile,
} from '@j-tech-sa/sigma';
import { compileSigma } from '@j-tech-sa/sigma/compiler';

const sigmaYaml = `
title: LSASS Process Access Detection
id: demo-lsass-access-001
logsource:
  product: windows
  category: process_access
detection:
  sel:
    SourceImage|endswith: '\\procdump.exe'
    TargetImage|endswith: '\\lsass.exe'
  condition: sel
`;

// 1. Extended OCSF Schema Registry separates SourceImage (source_image) & TargetImage (target_image)
const profile: SigmaSchemaProfile = DEFAULT_OCSF_EXTENDED_PROFILE;
const registry = createDefaultSchemaRegistry();

// 2. Compile to parameterized SQLite SQL (or use unified compileSigma across any of the 6 dialects)
const compiledSql = compileSigmaRule(sigmaYaml, {
  targetDialect: 'sqlite',
  schemaRegistry: registry,
});
const unifiedKql = compileSigma(sigmaYaml, { targetDialect: 'sentinel_kql', schemaRegistry: registry });

const engine = new SqliteSigmaEngine({ allowInMemory: true, dbPath: ':memory:', schemaProfile: profile });
engine.loadEvents([
  {
    event_uid: 'ev-10-synthetic',
    class_uid: 1007,
    logsource_product: 'windows',
    logsource_category: 'process_access',
    source_image: 'C:\\Tools\\procdump.exe',
    target_image: 'C:\\Windows\\System32\\lsass.exe',
  },
]);
const evalResult = engine.evaluateRule(compiledSql);
engine.pruneRollingWindow({ maxRows: 10_000 });
engine.close();

// 3. Translate the exact same rule to Splunk SPL via built-in splunk_spl plugin
const splResult = compileSigmaRuleWithPlugin(sigmaYaml, splunkSplDialectPlugin, {
  schemaRegistry: registry,
  indexName: 'windows_ocsf',
});

console.log({
  matchedCount: evalResult.matchedCount,
  splunkQuery: splResult.query,
  kqlValid: unifiedKql.valid,
});
```

---

## AI-Agent Setup Prompts

Paste any of the prompts below directly into **Claude Code, Cursor, Antigravity, Windsurf, Codex, Copilot, or `J-Agent`**. Each prompt enforces [`AGENTS.md`](AGENTS.md) and [`SECURITY.md`](SECURITY.md) invariants automatically.

### Prompt 1 — Compile and Validate Sigma Rules Across 6 Dialects

```text
Read AGENTS.md and SECURITY.md first. Compile and validate the Sigma YAML rule(s) in <path-or-inline> across all 6 @j-tech-sa/sigma dialects (sqlite, duckdb, opensearch_dsl, splunk_spl, sentinel_kql, qradar_aql) using the 79-column / 254-key ocsf-extended-v1 schema profile (or extend it cleanly with SigmaSchemaRegistry.extend() for custom fields while keeping allowArbitraryUnmappedKeys: false). Run `node dist/src/core/cli-bin.js validate --strict-regex --json` and `node dist/src/core/cli-bin.js explain --json`, and report any fail-closed ERR_SIGMA_* diagnostics without relaxing ReDoS or identifier guards.
```

### Prompt 2 — Run Offline Local Evaluation and 3-Engine Parity

```text
Read AGENTS.md and SECURITY.md first. Write an offline evaluation and parity script using SqliteSigmaEngine (with transactional pruneRollingWindow), optional DuckDbSigmaEngine (@j-tech-sa/sigma/duckdb), and InMemoryOpenSearchDslEngine (including streaming evaluateBatchStream) against 100% synthetic OCSF events compliant with Saudi PDPL Article 29 (zero real hostnames, user PII, or secrets). Keep allowArbitraryUnmappedKeys: false as the fail-closed default, assert 0.0 B WAN egress under scripts/wan-egress-guard.mjs (ERR_WAN_EGRESS_NONZERO on any network surface), and verify identical matchedEventUids across engines via `node dist/src/core/cli-bin.js parity-check --json`.
```

### Prompt 3 — Build a Custom SIEM Dialect Plugin

```text
Read AGENTS.md and SECURITY.md first, and review examples/custom-dialect-plugin.ts. Implement a new custom SIEM dialect plugin in TypeScript using defineSigmaDialectPlugin(), createSqlDialectHooks(), compileRuleToDialectQuery(), and compileSigmaRuleWithPlugin() from `@j-tech-sa/sigma/dialects` (or `@j-tech-sa/sigma/compiler` for edge workers) and verify compilation through unified `compileSigma()`. Validate every table, index, and column name via assertSafeSqlIdentifier(), emit positional bind parameters rather than string-interpolated literals, throw structured SigmaError codes on unsupported constructs, and add unit tests under node:test running with scripts/wan-egress-guard.mjs.
```

---

## Why J-Sigma

Security teams frequently maintain duplicate detection logic because external Sigma pipelines sit in Python subprocesses, mix licensing boundaries, or emit unsafe string-interpolated queries. **`J-Sigma`** resolves these gaps in a compact, pure `TypeScript` ESM library:

| What Breaks Without J-Sigma | What J-Sigma Delivers | Verified Metric |
| :--- | :--- | :--- |
| **Python subprocesses & copyleft entanglement** force Node.js/TypeScript security pipelines into cross-runtime IPC or `LGPL`/`GPL`/`RPL` compliance risk | **Pure `Apache-2.0` TypeScript ESM Library & CLI:** Zero subprocess bridge, `0` copyleft dependencies (`yaml@2.9.1` `ISC`, `zod@^4.0.0` `MIT`, optional `@duckdb/node-api@2.0.1-r.1` `MIT`), `$0.00` external API rent, and zero-`node:*` `@j-tech-sa/sigma/compiler` subpath | **`0` copyleft deps** (`0.0 B` WAN egress, `$0.00` API cost) · **`105.39 ms` `p50`** CLI cold start (`c0-7`, `0 B` stderr) |
| **String-interpolated SIEM queries & unescaped wildcards** leak injection vectors, corrupt `%`/`_`/`\` literals, or run Painless scripts | **Strictly Parameterized & Escaped 6-Dialect Compilation:** `?`-bound SQL (`sqlite`/`duckdb`), scriptless OpenSearch Query DSL JSON, single-level literal `\` `like()` + `match()` fallback for literal `%`/`_` (`splunk_spl`), unified `compileSigma()`, `createSqlDialectHooks()`, and `assertSafeSqlIdentifier()` / `assertSafeUnmappedKey()` | **`6` dialects** compiled at **`7,445.34`–`8,470.61` compiles/s** (`c0-7` `p50`, `300`-rule batch, `0` failed) · **`0`** Painless scripts |
| **Catastrophic regexes, YAML alias bombs & `__proto__` keys** stall workers or hijack objects on untrusted rules | **Fail-Closed ReDoS, Bytecode, AST & YAML Guards:** Single-source Thompson NFA / dense & `512 KiB` sparse Lazy-DFA / non-lazy `Shift-And` regex safety (`1,000` length, depth `16`, `16` Sigma / `32` runtime captures, `256` single/nested bounded repetition, `320` cumulative span, uniform `512` expanded atoms with non-lazy `Shift-And` exemption, `12` Sipser guard, V8-checked `/u`/`/v` & `'sigma'` `\p{...}` rejection, `16,384` minterm budget, and compiled-bytecode Pike VM work bounds with floor-guarded `O(N)` scaling & `100 KB <= 50 ms` boolean SLA; full thresholds in [`SECURITY.md`](SECURITY.md)), condition depth (`64`), YAML alias cap (`50`), and recursive `__proto__`/`constructor`/`prototype` blocking | **`100%` (`7/7` ReDoS patterns)** rejected at **`0.1731 ms` `p99`** single call · **`50x` `*`** guard (`0` matches on `10k` `'a'`s) |
| **Flat 29-column schemas collide dual-process fields** (`SourceImage` vs `TargetImage`) or leak arbitrary JSON column names | **Un-Collided Extensible `ocsf-extended-v1` Registry:** Separates `source_image` & `target_image` across **`79` typed OCSF columns + `254` allowlisted `unmapped_attrs` keys** (`allowArbitraryUnmappedKeys: false`), opt-in `buildCreateIndexesSql()`, plus `ocsf-legacy-29` compatibility | **`79` typed columns** + **`254` allowlisted keys** · fail-closed `ERR_SIGMA_UNMAPPED_FIELD` on undeclared fields |
| **Cloud evaluators risk `PDPL Article 29` telemetry egress**, spam `ExperimentalWarning: SQLite`, or bloat edge containers | **Zero-Egress Lazy Local Engines:** Lazy `node:sqlite` (`0 B` stderr on import) with `pruneRollingWindow()`, chunked NDJSON streaming capped at `MAX_NDJSON_LINE_CHARS = 4 MiB` (`ERR_CLI_IO`), optional `DuckDbSigmaEngine` (`256MB` cap, `enable_external_access = false`, idempotent `close()`), streaming `InMemoryOpenSearchDslEngine.evaluateBatchStream()`, and `12`-surface WAN guard | **`12 / 12`** WAN surfaces blocked (`ERR_WAN_EGRESS_NONZERO`) · **`--omit=optional`** saves **`43.12%` peak RSS** (`140.27 -> 79.78 MiB`) · **`272 / 272`** tests pass |
| **Silent rule drops & SQL-vs-DSL divergence** create blind spots between offline checks and production SIEMs | **Verified `SigmaHQ` Coverage & Deterministic Parity:** Explicit `ERR_SIGMA_*` fail-closed diagnostics across `6` dialects plus multi-scale SHA-256 match-set parity (`sqlite` vs `duckdb`) | **`99.72%`** (`3,154 / 3,163` BYO `SigmaHQ` across `5` dialects) · **`99.56%`** (`opensearch_dsl`) · **`100%` (`6 / 6`) SHA-256 parity** (up to **`630,042.70 ev/s`** DuckDB) |

### Peer Comparison and When Not to Use J-Sigma

| Tool / Library | License | Language / Delivery | Primary Strength & Architectural Tradeoff |
| :--- | :---: | :--- | :--- |
| **`@j-tech-sa/sigma` (`J-Sigma`)** | `Apache-2.0` | TypeScript ESM + `j-sigma` CLI (`Node.js >= 22.18.0`) | Single-event Sigma-to-OCSF compiler (`6` dialects + plugin SPI), ReDoS/prototype/WAN guards, and local SQLite/DuckDB/OpenSearch parity; excludes correlation rules in core |
| **`SigmaHQ/pySigma`** | `LGPL-2.1` | Python library + backend plugins | Broad community Sigma ecosystem, wide SIEM backend coverage, and correlation support via extensions; requires Python runtime and `LGPL-2.1` dependency hygiene |
| **`jopohl/sigma-rust`** & **`timescale/rsigma`** | `MIT OR Apache-2.0` (`sigma-rust`), `MIT` (`rsigma`) | Rust libraries | Native Rust rule parsing and in-memory/AST matching engines for Rust services; does not ship Node.js ESM OCSF SQL/DSL/SIEM dialect plugins |
| **`WithSecureLabs/chainsaw`** | `GPL-3.0` | Rust CLI binary | Purpose-built DFIR `.evtx`/MFT hunting tool on forensic artifacts; `GPL-3.0` copyleft CLI rather than an embeddable `Apache-2.0` Node.js compiler library |
| **`Yamato-Security/hayabusa`** | `RPL-1.5` + `DRL-1.1` rules | Rust CLI binary | Fast Windows `.evtx` timeline generator and alert scanner with bundled rules; `RPL-1.5` / `DRL-1.1` licensing rather than `Apache-2.0` pure open-core SDK |
| **`bradleyjkemp/sigma-go`** & **`markuskont/go-sigma-rule-engine`** | `MIT` (`sigma-go`), `Apache-2.0` (`go-sigma-rule-engine`) | Go libraries | Go Sigma parsing and in-process event matching for Go telemetry pipelines rather than TypeScript/Node.js SQLite/DuckDB/OpenSearch workflows |

Zero unmeasured throughput, latency, or coverage claims are fabricated for peer tools; see [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) for the full architectural comparison and sealed `J-Sigma` metrics.

**When Not to Use `J-Sigma`:**

- **Stateful multi-event correlation out-of-the-box:** Core compilation accepts single-event rules only and fails closed on `correlation:` YAML blocks (`ERR_SIGMA_CORRELATION_RULE`); attach an external downstream correlation runner or choose a correlation-capable engine if you need stateful windowing out-of-the-box.
- **Raw `.evtx` or NTFS MFT DFIR artifact scanning:** `J-Sigma` evaluates normalized OCSF JSON/NDJSON events rather than parsing binary Windows Event Logs (`.evtx`) or NTFS MFT artifacts directly (use `WithSecureLabs/chainsaw` or `Yamato-Security/hayabusa` for raw DFIR triage).
- **Python-only `pySigma` backend ecosystems:** If your pipeline already runs in Python and relies on specialized community `pySigma` backend plugins, stay on `SigmaHQ/pySigma` rather than bridging into Node.js.
- **Local SQLite / DuckDB storage engines & CLI outside Node.js `>= 22.18.0`:** Pure parsing, schema mapping, ReDoS protection, `6`-dialect compilation, and `InMemoryOpenSearchDslEngine` single-event evaluation run in pure edge/browser/QuickJS environments via the zero-`node:*`, zero-`Buffer`, zero-`process` `@j-tech-sa/sigma/compiler` subpath, whereas `SqliteSigmaEngine` (`node:sqlite`), `DuckDbSigmaEngine` (`@duckdb/node-api`), NDJSON filesystem streaming, and the `j-sigma` CLI require Node.js `>= 22.18.0`.

---

## Architecture Overview

```mermaid
flowchart LR
    YAML["Sigma YAML Rule"] --> Guard["YAML Prototype & Strict Zod Guard"]
    Guard --> Cond["Condition AST + 23 Modifiers + Single-Source ReDoS Engine"]
    Cond --> Schema["SigmaSchemaRegistry (79-col / 254-key ocsf-extended-v1 / Custom)"]
    Schema --> CoreComp["Core Compiler + compileSigma() (@j-tech-sa/sigma/compiler)"]
    Schema --> PluginSPI["Dialect Plugin SPI (defineSigmaDialectPlugin / createSqlDialectHooks)"]
    CoreComp --> Sqlite["SqliteSigmaEngine (lazy node:sqlite WAL + pruneRollingWindow)"]
    CoreComp --> Duckdb["DuckDbSigmaEngine (Optional @duckdb/node-api)"]
    CoreComp --> OSDsl["InMemoryOpenSearchDslEngine (Scriptless Query DSL + Streaming)"]
    PluginSPI --> Builtins["Built-Ins: splunk_spl / sentinel_kql / qradar_aql / Custom"]
```

For full pipeline internals, AST rules, and logsource normalization details, see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## Built-In Dialects and Custom Plugins

| Dialect ID | Entrypoint | Output Form | Security / Escaping Behavior |
| :--- | :--- | :--- | :--- |
| `sqlite` | Core (`compileSigmaRule`) | Parameterized SQL (`?` bindings) | Lazy built-in `node:sqlite` deterministic `regexp()` with bounded cache |
| `duckdb` | Core (`compileSigmaRule`) | Parameterized SQL (`?` bindings) | RE2 regex compatibility guard + `256MB` default memory limit + `enable_external_access = false` |
| `opensearch_dsl` | Core (`compileSigmaRule`) | Parameterized Query DSL JSON | Zero Painless scripts; Lucene regex guard (`ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE`) |
| `splunk_spl` | Plugin (`@j-tech-sa/sigma/dialects`) | Splunk Search Processing Language | Escaped SPL literals (metadata-only `params`); single-level literal `\` in `like()` + `match()` fallback for literal `%`/`_` |
| `sentinel_kql` | Plugin (`@j-tech-sa/sigma/dialects`) | Microsoft Sentinel KQL | Validated table/column identifiers and typed string/numeric predicates |
| `qradar_aql` | Plugin (`@j-tech-sa/sigma/dialects`) | IBM QRadar AQL | Escaped `ILIKE`/`MATCHES` predicates over normalized OCSF attributes |

Extend `J-Sigma` with a custom SIEM target using `defineSigmaDialectPlugin()`, `createSqlDialectHooks()`, `compileRuleToDialectQuery()`, and `compileSigmaRuleWithPlugin()` from `@j-tech-sa/sigma/dialects` (or `@j-tech-sa/sigma/compiler` in pure edge/browser bundles), or dispatch across all `6` built-ins and custom plugins through the unified `compileSigma()` facade — see [`examples/custom-dialect-plugin.ts`](examples/custom-dialect-plugin.ts) and the [SIEM Migration Cookbook & Compatibility Matrix](docs/DIALECT-PLUGINS-AND-TROUBLESHOOTING.md#sigma-specification-compatibility-matrix).

### Extensible OCSF Schema Profiles

`SigmaSchemaRegistry` wraps a `SigmaSchemaProfile` (`DEFAULT_OCSF_EXTENDED_PROFILE` with `79` typed columns + `254` allowlisted `unmapped_attrs` keys, or `LEGACY_29COL_OCSF_PROFILE` with `29` columns). Call `registry.extend(...)` to register organization-specific OCSF columns or custom `unmapped_attrs` keys without editing library source:

```typescript
import { createDefaultSchemaRegistry } from '@j-tech-sa/sigma';

const customRegistry = createDefaultSchemaRegistry().extend({
  id: 'org-extended-v1',
  extraColumns: [{ name: 'cloud_account_id', type: 'string' }],
  fieldMappings: {
    CloudAccountId: 'cloud_account_id',
    TenantTag: 'unmapped.TenantTag',
  },
  unmappedFields: ['CustomVendorField'],
});
```

Unknown keys fail closed with `ERR_SIGMA_UNMAPPED_FIELD` unless explicitly declared on the active `SigmaSchemaProfile` or opted in via `allowArbitraryUnmappedKeys: true`.

---

## Verified Benchmarks and Parity Results

All sealed Schema `2.0.0` receipts live in [`benchmarks/results/SHA256SUMS.txt`](benchmarks/results/SHA256SUMS.txt) and were executed offline (`0.0 B` WAN egress, `0.0 MiB` GPU VRAM, `$0.00` external API cost) on an **`HP ZBook Fury G1i 16`** (`Intel Core Ultra 9 285HX`, `128 GiB DDR5`) pinned to `taskset -c 0` (`c0`) and `taskset -c 0-7` (`c0-7`), contrasted against a customer edge SLA of `<= 512 MiB` peak RSS and `256MB` DuckDB memory limit:

| Suite & Receipt | Scope | Measured Sealed Result |
| :--- | :--- | :--- |
| **Suite 1 — Cold Starts & 6-Dialect Compile** ([`suite1-shootout-c0-7.json`](benchmarks/results/suite1-shootout-c0-7.json), [`suite1-shootout-c0.json`](benchmarks/results/suite1-shootout-c0.json)) | Isolated child processes (`cli-bin.js --version`, ESM 6-dialect import, engine init, `300`-rule compile) | `--version`: **`105.39 ms` `p50`** (`77.40 MiB`, `0 B` stderr on `c0-7`; `117.81 ms` on `c0`) · ESM + 6-dialect first compile: **`115.23 ms` `p50`** (`78.84 MiB`) · `SqliteSigmaEngine` init **`100.12 ms` `p50`** (`79.48 MiB`) vs `DuckDbSigmaEngine` **`121.74 ms` `p50`** (`121.29 MiB`) · `300`-rule throughput (`c0-7` `p50`): **`7,445.34`–`8,470.61` compiles/s** across all `6` dialects (`7,984.80` combined) |
| **Suite 2 — BYO `SigmaHQ` Multi-Dialect Coverage** ([`suite2-sigmahq-coverage.json`](benchmarks/results/suite2-sigmahq-coverage.json)) | `3,163` single-event rules (`SigmaHQ @ 97a340da810a1dc0a0f937caf462c912a9923528`, `2,426` Windows + `737` non-Windows) | **`3,154 / 3,163` (`99.72%`)** across `5` dialects (`sqlite`, `duckdb`, `splunk_spl`, `sentinel_kql`, `qradar_aql`; **`3,572.12`–`3,631.09` rules/s** `p50`) · **`3,149 / 3,163` (`99.56%`)** on `opensearch_dsl` (**`3,393.59` rules/s** `p50`, **`295.73 MiB`** peak RSS) · Windows: **`99.71%`** (`2,419/2,426`) / `opensearch_dsl` **`99.55%`** (`2,415/2,426`) · Non-Windows: **`99.73%`** (`735/737`) / `opensearch_dsl` **`99.59%`** (`734/737`) |
| **Suite 3 — Isolated Scale & Parity** ([`suite3-scale-c0-7.json`](benchmarks/results/suite3-scale-c0-7.json), [`suite3-scale-c0.json`](benchmarks/results/suite3-scale-c0.json)) | `0.5%–5.0%` selectivity (`1k`–`100k × 100`, `10k × 1,500`, `100k × 1,500` with `memoryLimit: '256MB'`) | **`100%` exact SHA-256 match-set parity (`6 / 6` points)** on `c0` & `c0-7` · `100k × 100` (`c0-7`): SQLite **`95,181.89 ev/s`** (`1,050.62 ms` `p50`, `412.43 MiB`) vs DuckDB **`630,042.70 ev/s`** (`158.72 ms` `p50`, `487.02 MiB`) = **`6.619x` speedup** (crossover at `5,000 × 100` `c0-7` / `20,000 × 100` `c0` [`3.242x` at `100k`]) · `10k × 1,500` (`c0-7`): SQLite **`7,800.97 ev/s`** vs DuckDB **`25,453.02 ev/s`** (**`3.263x`**) · `100k × 1,500` DuckDB (`256MB` cap): `c0` **`15,451.78 ev/s`** (`647.13 MiB`) -> `c0-7` **`30,525.62 ev/s`** (`3,275.94 ms` `p50`, `712.08 MiB`) |
| **Suite 4 — Adversarial & `--omit=optional`** ([`suite4-adversarial-portability.json`](benchmarks/results/suite4-adversarial-portability.json)) | ReDoS torture (`7` patterns, `5,800` ops/batch), `12`-surface WAN probe, SQLite-only footprint | ReDoS `100%` rejected (`ERR_SIGMA_REGEX_REDOS_REJECTED`) at **`0.1731 ms` `p99`** single call (`1.1543 ms` max) · **`12 / 12`** Node networking surfaces blocked (`ERR_WAN_EGRESS_NONZERO`, `0 B` WAN) · `--omit=optional` SQLite-only saves **`43.12%` peak RSS** (`140.27 -> 79.78 MiB`) and cuts cold start (`183.51 -> 105.15 ms` `p50`) |

See [`benchmarks/README.md`](benchmarks/README.md), [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md), and [`benchmarks/results/SHA256SUMS.txt`](benchmarks/results/SHA256SUMS.txt) for full statistical invariants (`p50`/`p95`/`p99`/`cvPct`) and reproducible CLI invocations (`pnpm bench:verify`).

### Candid Single-Event Core Scope Disclosure

To keep `J-Sigma` strictly modular, predictable, and `Apache-2.0` pure:

- **Single-Event Rules Only & External Evaluator Extension Seam:** Multi-document YAML streams fail closed with `ERR_SIGMA_MULTI_DOC`, and stateful `correlation:` rules fail closed with `ERR_SIGMA_CORRELATION_RULE`. To support downstream correlation runners cleanly without altering core semantics, `compiler.ts`, `opensearch-dsl.ts`, `sqlite-engine.ts`, and `duckdb-engine.ts` preserve a neutral External Evaluator Extension Seam (`isCorrelation`, `correlationPlan`, `evaluateCorrelationInMemory`, `correlationEvaluator`, `correlationRowsByRuleId`), with core single-event compilation always emitting `isCorrelation: false`.
- **Normalized OCSF JSON/NDJSON Input Only:** Local evaluators (`SqliteSigmaEngine`, `DuckDbSigmaEngine`, `InMemoryOpenSearchDslEngine`) and `j-sigma eval` / `parity-check` consume normalized OCSF JSON/NDJSON event records only; `J-Sigma` does not parse raw Windows `.evtx` files or NTFS MFT binaries.
- **OCSF Column Names in Built-In SIEM Dialects:** Built-in `splunk_spl`, `sentinel_kql`, and `qradar_aql` plugins emit queries targeting normalized OCSF column names (such as `process_name`, `command_line`, `source_image`, `target_image`, `dst_port`) unless customized via `SigmaSchemaRegistry.extend()`.
- **Runtime Scope (`Node.js >= 22.18.0` vs Pure `@j-tech-sa/sigma/compiler`):** Pure parsing, OCSF schema validation, `6`-dialect compilation, and single-event `evaluateOpenSearchDslOnEvent` run with zero `node:*`, zero `Buffer`, and zero `process` via `@j-tech-sa/sigma/compiler` (suitable for edge/browser/QuickJS sandboxes), whereas `SqliteSigmaEngine` (`node:sqlite`), `DuckDbSigmaEngine` (`@duckdb/node-api`), NDJSON file streaming, and the `j-sigma` CLI target Node.js `>= 22.18.0`.
- **Downstream False-Positive Baselining:** Raw community Sigma rule packs require downstream false-positive baselining and environment-specific tuning outside `@j-tech-sa/sigma` before production alerting.
- **OpenSearch DSL Execution Model:** `compileSigmaRule(..., { targetDialect: 'opensearch_dsl' })` emits scriptless Query DSL JSON for production OpenSearch clusters (`0` Painless scripts). `InMemoryOpenSearchDslEngine` is an in-memory evaluator intended for offline rule testing and SQL/DSL parity verification.
- **Word-Boundary Regex Portability:** Regex patterns using `\b` or `\B` are supported in SQLite/DuckDB RE2 execution, while OpenSearch Lucene `regexp` rejects `\b`/`\B` fail-closed (`ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE`).
- **Optional External BYO `pySigma` Comparator:** An optional external BYO comparator lives at [`benchmarks/comparators/pysigma-comparator.py`](benchmarks/comparators/pysigma-comparator.py) (`LGPL-2.1`, never bundled or imported by `@j-tech-sa/sigma`); default sealed runs skip it cleanly (`status: "skipped_not_requested"`).

---

## Documentation and Guides

| Resource | Purpose |
| :--- | :--- |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Compilation pipeline, condition AST, `SigmaSchemaRegistry` internals, and dual SQL/DSL lowering |
| [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) | Offline installs (`--ignore-scripts`, `pnpm --no-optional` / `npm --omit=optional`), SQLite WAL & DuckDB configuration, and `j-sigma` CLI reference |
| [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) & [`benchmarks/README.md`](benchmarks/README.md) | Sealed Schema `2.0.0` 4-suite methodology, [`SHA256SUMS.txt`](benchmarks/results/SHA256SUMS.txt) manifests, and BYO `SigmaHQ` runner |
| [`docs/DIALECT-PLUGINS-AND-TROUBLESHOOTING.md`](docs/DIALECT-PLUGINS-AND-TROUBLESHOOTING.md) | Custom `defineSigmaDialectPlugin()` / `createSqlDialectHooks()` authoring, OCSF schema extensions, [SIEM Migration Cookbook](docs/DIALECT-PLUGINS-AND-TROUBLESHOOTING.md#siem-migration-and-field-remapping-cookbook), [Sigma Spec Compatibility Matrix](docs/DIALECT-PLUGINS-AND-TROUBLESHOOTING.md#sigma-specification-compatibility-matrix), and `56`-code `SIGMA_ERROR_CODES` troubleshooting |
| [`examples/ts-sdk-quickstart.ts`](examples/ts-sdk-quickstart.ts) & [`examples/custom-dialect-plugin.ts`](examples/custom-dialect-plugin.ts) | Runnable TypeScript SDK quickstart and custom SIEM dialect plugin examples (`pnpm examples:verify`) |
| [`AGENTS.md`](AGENTS.md) & [`CONTRIBUTING.md`](CONTRIBUTING.md) | Module map, `11`-step sequential verification workflow, coding invariants, and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) |

---

## J-Tech Ecosystem

Built and maintained in Riyadh, Saudi Arabia under the **`J-Tech`** brand ([starify.thej.sa](https://starify.thej.sa/)). Protected sibling marks under [`TRADEMARKS.md`](TRADEMARKS.md) are **`J-Tech`**, **`J-Sigma`**, **`J-TaaC`**, **`J-Decision`**, **`J-Airlock`**, **`J-Agent`**, **`J-Star`**, and **`J-Cyber`**:

| Project | Role | License |
| :--- | :--- | :---: |
| [**`J-TaaC`**](https://github.com/J-Tech-sa/J-TaaC) (`@j-tech-sa/taac*`) | Sovereign runtime protocol (`definePort()` / `defineTool()`), zero-trust capability gates, and reversible execution primitives | `Apache-2.0` |
| [**`J-Decision`**](https://github.com/J-Tech-sa/J-Decision) (`@j-tech-sa/decision*`, `j-decision`) | Calibrated single-pass System-1 decision control plane, conformal/OOD abstention, and bilingual EN/AR compliance gates | `Apache-2.0` |
| **`J-Sigma`** (`@j-tech-sa/sigma`) | Sovereign Sigma-to-OCSF compiler, `6`-dialect query translator, and local SQLite/DuckDB/OpenSearch evaluator | `Apache-2.0` |
| [**`J-Airlock`**](https://github.com/J-Tech-sa/J-Airlock) (`@j-tech-sa/airlock*`) | Bidirectional AI operations airlock, reversible MCP/OpenAPI proxy, and `.jflight` post-quantum custody | `Apache-2.0` |
| [**`J-Agent`**](https://starify.thej.sa/) *(powered by `J-Star`)* | Sovereign enterprise AI platform (`الكائن التقني`) built on `J-Tech` open-source foundations | Commercial |
| [**`J-Cyber`**](https://starify.thej.sa/) | Sovereign SecOps control plane consuming `@j-tech-sa/sigma` offline with enterprise correlation | Commercial |

---

## Security, Privacy, and Apache-2.0 License

- **Zero Telemetry & PDPL Article 29 Hygiene:** `J-Sigma` never initiates outbound network calls (`0.0 B` default WAN egress) and includes an offline socket/fetch guard in its test runner (`ERR_WAN_EGRESS_NONZERO` across `12` networking surfaces). Always use synthetic, anonymized event payloads when filing issues in accordance with **Saudi PDPL Article 29** residency principles.
- **Security Reporting & Governance:** Report suspected ReDoS, parser, or query-escaping vulnerabilities privately via [`SECURITY.md`](SECURITY.md) (`security@j-tech.sa`; `48h` initial acknowledgment / `5` business days triage SLA). Review [`CONTRIBUTING.md`](CONTRIBUTING.md), [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md), and [`CHANGELOG.md`](CHANGELOG.md) before opening pull requests.
- **Licensing & Trademarks:** Licensed under the [Apache License 2.0](LICENSE). See [`NOTICE`](NOTICE) for third-party dependency attributions (`yaml@2.9.1` `ISC`, `zod@^4.0.0` `MIT`, optional `@duckdb/node-api@2.0.1-r.1` `MIT`) and [`TRADEMARKS.md`](TRADEMARKS.md) for brand guidelines.
- **Origin & Website:** Built by [**`J-Tech`**](https://starify.thej.sa/) in Riyadh, Saudi Arabia — [`https://starify.thej.sa/`](https://starify.thej.sa/).
