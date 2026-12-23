# AGENTS.md — Engineering Standards & AI Agent Guide for `J-Sigma`

> **Maintainer:** `J-Tech` Systems Architecture Board (Saudi Arabia)  
> **Project:** **`J-Sigma`** (*Sovereign Apache-2.0 Sigma-to-OCSF Compiler, 6-Dialect Query Translator & Local SQLite / DuckDB / OpenSearch Evaluator*)  
> **Primary Documentation:** [`README.md`](./README.md) · [`README.ar.md`](./README.ar.md) · [`CONTRIBUTING.md`](./CONTRIBUTING.md) · [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md) · [`SECURITY.md`](./SECURITY.md) · [`TRADEMARKS.md`](./TRADEMARKS.md) · [`CHANGELOG.md`](./CHANGELOG.md)

Every external developer and AI coding agent (including **Gemini / Antigravity, Claude Code, Cursor, Codex, Windsurf, Copilot, and `J-Agent`**) working in this repository MUST read [`README.md`](./README.md), [`CONTRIBUTING.md`](./CONTRIBUTING.md), [`SECURITY.md`](./SECURITY.md), and [`TRADEMARKS.md`](./TRADEMARKS.md) before proposing changes or writing code, and MUST follow the **Quick Reference**, **Quickstart Flows**, **Sequential Verification Commands**, and **Public Engineering Rules** below.

---

## 1. Quick Reference & Module Map

| Path | Export / Artifact | Purpose & Scope |
| :--- | :--- | :--- |
| [`src/index.ts`](./src/index.ts) & [`src/core/index.ts`](./src/core/index.ts) | `@j-tech-sa/sigma`, `@j-tech-sa/sigma/core` | Unified package entrypoints across `87` acyclic TypeScript files (`<= 600` LOC max `586`, `13` facades = `4` entrypoints + `9` thin `src/core/` facades `<= 60` LOC) re-exporting Sigma parsing, compilation, OCSF schema registry, built-in dialect plugins, local evaluators (`SqliteSigmaEngine`, `DuckDbSigmaEngine`, `InMemoryOpenSearchDslEngine`), and `runSigmaCli`. |
| [`src/core/compiler-entry.ts`](./src/core/compiler-entry.ts) | `@j-tech-sa/sigma/compiler` | **Pure zero-`node:*`, zero-`Buffer`, zero-`process` compiler subpath** (`66` emitted `.js` / `68` reachable TS modules in transitive graph) exporting YAML parsing, OCSF schema mapping, `23` modifiers, linear regex engine, pure-JS SHA-256 provenance digests, OpenSearch DSL compiler/in-memory evaluator, dialect plugin SPI (`createSqlDialectHooks`), and `compileSigma()` for edge/browser/QuickJS environments. |
| [`src/core/errors.ts`](./src/core/errors.ts) | `SIGMA_ERROR_CODES` (`56` codes), `SigmaError`, `isSigmaError`, `extractSigmaErrorCode` | Canonical structured error contract enforcing fail-closed `CODE: message` diagnostics (`57` concrete runtime `ERR_*` codes total including `ERR_WAN_EGRESS_NONZERO`) across parsers, compilers, dialect plugins, local engines (`ERR_SIGMA_SOURCE_TABLE_NOT_FOUND`), and CLI commands. |
| [`src/core/schema.ts`](./src/core/schema.ts) & [`src/core/lowering.ts`](./src/core/lowering.ts) | `SIGMA_RULE_LEVELS`, `SigmaRuleLevel`, `SigmaDetectionRuleSchema`, `parseYamlDocuments`, `validateDetectionRuleObject`, `parseValidatedSingleEventRule`, `computeBoundedSigmaYamlSha256` | Safe `TextEncoder`-bounded YAML parsing (`MAX_SIGMA_YAML_BYTES = 262_144`, `MAX_SIGMA_YAML_ALIAS_COUNT = 50`) with recursive `__proto__` / `constructor` / `prototype` blocking (`ERR_SIGMA_UNSAFE_KEY`), single-document (`ERR_SIGMA_MULTI_DOC`) and single-event (`ERR_SIGMA_CORRELATION_RULE`) enforcement, canonical `SIGMA_RULE_LEVELS`, JIT-less `zod` (`^4.0.0`), bounded `sourceSha256` helper, and shared AST lowering. |
| [`src/core/sha256.ts`](./src/core/sha256.ts) | `sha256Hex` (internal leaf) | Zero-import pure-JS FIPS 180-4 SHA-256 digest helper (no Node built-ins or host globals, not re-exported from public barrels) powering `computeBoundedSigmaYamlSha256` across `./compiler`, core, plugin, and CLI paths. |
| [`src/core/schema/`](./src/core/schema), [`src/core/schema-registry.ts`](./src/core/schema-registry.ts) & [`src/core/ocsf-mapper.ts`](./src/core/ocsf-mapper.ts) | `SigmaSchemaRegistry`, `SigmaSchemaProfile`, `DEFAULT_OCSF_EXTENDED_PROFILE`, `LEGACY_29COL_OCSF_PROFILE`, `buildCreateIndexesSql()` | Modular OCSF field mapping (`ocsf-extended-v1` with `79` typed columns + `254` allowlisted `unmapped_attrs` keys, `ocsf-legacy-29` with `29` columns), un-collided `source_image` / `target_image` columns, `allowArbitraryUnmappedKeys: false` fail-closed default, opt-in `buildCreateIndexesSql(dialect, tableName)`, and SQL identifier safety (`assertSafeSqlIdentifier`, `assertSafeUnmappedKey`). |
| [`src/core/regex/`](./src/core/regex), [`src/core/modifiers/`](./src/core/modifiers), [`src/core/linear-regex.ts`](./src/core/linear-regex.ts) & [`src/core/modifiers.ts`](./src/core/modifiers.ts) | `ALLOWED_MODIFIERS` (`23`), `MAX_SIGMA_REGEX_PATTERN_LENGTH = 1000`, `MAX_NESTED_BOUNDED_REPETITIONS = 256`, `LinearRegExp`, `compileJsRegExp`, `assertSafeJsRegexPattern`, `compileCidrPredicate` | Unified single-source Thompson NFA / Pike VM (mandatory-prefix `stripAstCaptures` capture elision, full-unit `epsT1`/`epsT2` `runFullLoop()` fastpath, `bestEnd >= 0` & `MAX_DEAD_TRACE_ENTRIES = 32_768` dead-trace bounds, pre-allocated `simpleEpsCache`/`simpleEpsGen`, `/g`/`/y` `shiftAnd`/`dfaRunner.hasMatch` + capture-free `findMatchEndOnly()` for exact `lastIndex` parity, finite-length `.exec()` windowing) / 64-bit hashed dense & `512 KiB` sparse (`dfa-cache.ts`) Lazy DFA / non-lazy `Uint32Array` `Shift-And` regex engine (`policy: 'runtime' \| 'sigma'`, `MAX_SINGLE_BOUNDED_REPEAT = 256`, `MAX_BOUNDED_REPEAT_MAX = 320`, `cur.min <= 2_048` on `{min,}`, uniform `MAX_SIGMA_EXPANDED_ATOMS = 512` across `'sigma'` & `'runtime'` with non-lazy `Shift-And` exemption, `MAX_SIGMA_CAPTURE_GROUPS = 16`, `MAX_RUNTIME_CAPTURE_GROUPS = 32`, `MIN_SIPSER_REPEAT_GUARD = 12` with `!qj.hasUnbounded` single-char absorption guard, V8-checked `/u`/`/v` & `'sigma'` `\p{...}`/`\pL` fail-closed rejection, overflow-merge bridged-var caps, `MAX_DAG_TRANSITION_OPS = 12_000`, `MAX_DFA_CELLS_WORK_BUDGET = 16_384` gated by `MIN_MINT_CLASS_GUARD = 32` & `MIN_SPAN_GUARD = 64`, fused-AST compiled-bytecode Pike VM bounds `MAX_CAPTURE_WORK_BUDGET = 2_600` / `MIN_CAPTURE_GUARD = 0` / `CAPTURE_WORK_BASE_WEIGHT = 4` / `MAX_CAPTURE_EFFECTIVE_SPAN = 328` / `MAX_RUNTIME_DFS_OPS = 80` / `MAX_PIKE_PROGRAM_INSTS = 1_200` / `MAX_PIKE_SPLIT_JMP_OPS = 400`, boolean capture stripping in `compileJsRegExp` [`100 KB <= 50 ms` boolean SLA] vs floor-guarded `O(N)` `ECMA-262` `LinearRegExp`), portable `TextEncoder`/`Uint8Array` `base64`/`utf16*` encoding (`0` `Buffer`), `windash`, and direct DuckDB/SQLite IPv4/IPv6 CIDR predicates. |
| [`src/core/condition-parser.ts`](./src/core/condition-parser.ts) | `parseCondition`, `MAX_CONDITION_DEPTH = 64` | Deterministic depth-bounded recursive-descent AST parser for `and` / `or` / `not`, parentheses, and `1\|all\|N of <pattern\|them>` quantifiers. |
| [`src/core/compiler/`](./src/core/compiler), [`src/core/compiler.ts`](./src/core/compiler.ts), [`src/core/opensearch-dsl/`](./src/core/opensearch-dsl) & [`src/core/opensearch-dsl.ts`](./src/core/opensearch-dsl.ts) | `compileSigma`, `compileSigmaRule`, `compileSigmaRuleToSql`, `compileSigmaRuleToOpenSearchDsl`, `translatePcreToLuceneRegexp`, `inspectRegexCompatibility`, `assertRegexEngineCompatibility`, `InMemoryOpenSearchDslEngine` | Unified `compileSigma()` + strictly `?`-parameterized SQL (`sqlite`, `duckdb`) + scriptless OpenSearch Query DSL JSON (`opensearch_dsl`), `4` optional metadata/provenance fields (`tags`, `level`, `schemaProfileId`, `sourceSha256`; `tags`/`level` omitted fail-closed when `valid: false`; single-hash reuse across unified/CLI plugin paths), Lucene regex translation/compatibility (`(?<name>...)` -> `(`, mid-pattern `(?i:...)` & `\b`/`\B` rejected via `ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE`, `(` -> `(?:` with `skipMaxLengthCheck` parity), and streaming `evaluateBatchStream(ndjsonPath, compiledRules)` with `Object.prototype.hasOwnProperty.call` lookup safety. |
| [`src/core/dialects/`](./src/core/dialects), [`src/core/dialect-plugin.ts`](./src/core/dialect-plugin.ts) & [`src/core/plugins/`](./src/core/plugins) | `@j-tech-sa/sigma/dialects`, `defineSigmaDialectPlugin`, `createSqlDialectHooks`, `compileRuleToDialectQuery`, `compileSigmaRuleWithPlugin`, `splunkSplDialectPlugin`, `kqlDialectPlugin`, `qradarAqlDialectPlugin` | Typed dialect plugin framework with `createSqlDialectHooks()` (`<= 25`-LOC SQL plugins) and built-in `splunk_spl`, `sentinel_kql`, and `qradar_aql` translators (`splunk_spl` single-level literal `\` `like()` + `match()` fallback for literal `%`/`_`). |
| [`src/core/fs-safety.ts`](./src/core/fs-safety.ts) & [`src/core/sqlite-builtin.ts`](./src/core/sqlite-builtin.ts) | `resolveEngineDbPath`, `assertSafeSqliteFilePath`, `assertSafeDuckDbFilePath`, `loadNodeSqliteModule`, `getDatabaseSyncConstructor` | Shared ancestor/DB/sidecar symlink isolation, case-insensitive `/^:memory:$/i` opt-in enforcement, and lazy `node:sqlite` loader via `process.getBuiltinModule('node:sqlite')` (`0 B` stderr on import). |
| [`src/core/engines/`](./src/core/engines), [`src/core/sqlite-engine.ts`](./src/core/sqlite-engine.ts) & [`src/core/duckdb-engine.ts`](./src/core/duckdb-engine.ts) | `SqliteSigmaEngine`, `@j-tech-sa/sigma/duckdb`, `DuckDbSigmaEngine` | Shared chunked `StringDecoder` NDJSON streaming (`MAX_NDJSON_LINE_CHARS = 4 MiB` immediate `ERR_CLI_IO` abort + FS-stream error wrapping, preserving callback/DB errors), partitioning, and retention core (`engines/shared.ts` with `0` DuckDB->SQLite edge); `SqliteSigmaEngine` WAL evaluator with transactional `pruneRollingWindow()` & `loadFromNdjsonStream({ rollingWindow })`; optional `DuckDbSigmaEngine` (`256MB`, `enable_external_access = false`, `ERR_SIGMA_SOURCE_TABLE_NOT_FOUND` on missing `loadFromSqlite()` table, adaptive pooling, idempotent `close()`). |
| [`src/core/cli/`](./src/core/cli), [`src/core/cli.ts`](./src/core/cli.ts) & [`src/core/cli-bin.ts`](./src/core/cli-bin.ts) | `runSigmaCli`, `CliResult`, `j-sigma` binary (`dist/src/core/cli-bin.js`) | Side-effect-free streaming CLI library and `j-sigma` binary supporting `dialects`, `validate`, `compile`, `explain`, `eval` (streaming NDJSON across all `3` engines), `parity-check` (streaming), and `demo`, enforcing mutually-exclusive `--rule`/`--stdin` and scoped global flags. |
| [`scripts/wan-egress-guard.mjs`](./scripts/wan-egress-guard.mjs) | Offline network guard | Preloaded during all `272` tests across `11` test files (`--import`, `--test-concurrency=1`) and benchmarks to block `12` Node networking surfaces (`net`, `tls`, `http`, `https`, `http2`, `dgram`, `dns`, `dns/promises`, `fetch`, `WebSocket`, etc.) with `ERR_WAN_EGRESS_NONZERO`. |

**Documentation Guides:** [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md) · [`docs/DEPLOYMENT.md`](./docs/DEPLOYMENT.md) · [`docs/BENCHMARKS.md`](./docs/BENCHMARKS.md) · [`docs/DIALECT-PLUGINS-AND-TROUBLESHOOTING.md`](./docs/DIALECT-PLUGINS-AND-TROUBLESHOOTING.md) · [`benchmarks/README.md`](./benchmarks/README.md)

---

## 2. Quickstart & Offline CLI Flows

Requires **Node.js `>= 22.18.0`** and **`pnpm >= 10.0.0`**. Zero network access, external APIs, or proprietary binaries are required:

```bash
# 1. Deterministic dependency install (locked, zero install scripts)
pnpm install --frozen-lockfile --ignore-scripts

# 2. Compile TypeScript package and CLI binary
pnpm build

# 3. Inspect built-in dialects and compile a Sigma YAML rule to Splunk SPL
node dist/src/core/cli-bin.js dialects --json
printf '%s\n' \
  'title: Whoami Process' \
  'logsource:' \
  '  product: windows' \
  '  category: process_creation' \
  'detection:' \
  '  sel:' \
  '    Image|endswith: "\\whoami.exe"' \
  '  condition: sel' \
  | node dist/src/core/cli-bin.js compile --dialect splunk_spl --stdin --json
```

See [`docs/DEPLOYMENT.md`](./docs/DEPLOYMENT.md) for `pnpm --no-optional` (and `npm install --omit=optional --ignore-scripts`) SQLite-only deployments (disabling DuckDB cleanly via `ERR_SIGMA_DUCKDB_UNAVAILABLE`), CLI `validate` / `eval` / `parity-check` / `demo` pipelines, and programmatic OCSF integration.

---

## 3. Sequential Verification Commands

Run all repository checks sequentially from the repository root in the order listed below:

| Order | Command | Scope | Pass Requirement |
| :---: | :--- | :--- | :--- |
| `1` | `pnpm install --frozen-lockfile --ignore-scripts` | Locked install (`yaml` `ISC`, `zod` `MIT`, optional `@duckdb/node-api` `MIT`) | `exit 0` |
| `2` | `pnpm verify:gates` | Permissive licensing, pure open-core boundary, Markdown/TOC links, and repository hygiene | `exit 0` (`0` violations) |
| `3` | `pnpm typecheck` | Strict `tsc --noEmit` across `tsconfig.json` and `tsconfig.test.json` | `exit 0` |
| `4` | `pnpm build` | Emit `dist/` JavaScript and `.d.ts` declarations (`chmod +x dist/src/core/cli-bin.js`) | `exit 0` |
| `5` | `pnpm lint:file-sizes` | File size limits, `0`-cycle Tarjan DAG, and `.d.ts` hygiene | `exit 0` |
| `6` | `pnpm test` | Build + full Node test runner (`272` tests across `11` test files, `--test-concurrency=1`) under `wan-egress-guard.mjs` (`0.0 B` WAN egress) | `exit 0` (`0` failures) |
| `7` | `pnpm lint:boundary` | Verify pure Apache-2.0 open-core boundary (`0` commercial symbols/files) | `exit 0` |
| `8` | `node dist/src/core/cli-bin.js demo --json` | Run built-in offline synthetic 6-dialect compilation & evaluation demo | `exit 0` (`ok: true`) |
| `9` | `pnpm bench:verify` | Verify sealed offline benchmark artifact digests (`benchmarks/results/SHA256SUMS.txt`) | `exit 0` |
| `10` | `pnpm examples:verify` | Typecheck and execute offline TypeScript SDK & custom dialect examples | `exit 0` |
| `11` | `pnpm pack:release` | Create and audit deterministic release `.tgz` tarball (`dist`, `README.md`, `LICENSE`, `NOTICE`) | `exit 0` (`0` leaks) |

---

## 4. Public Engineering Rules

1. **Single-Event Apache-2.0 Scope (`0` Proprietary or Copyleft Code):**
   - Keep `@j-tech-sa/sigma` strictly scoped to single-event Sigma detection rules (`ERR_SIGMA_MULTI_DOC` on multi-doc YAML, `ERR_SIGMA_CORRELATION_RULE` on `correlation:` blocks).
   - **External Evaluator Extension Seam Invariant:** Preserve the `5` optional pass-through fields (`isCorrelation`, `correlationPlan`, `evaluateCorrelationInMemory`, `correlationEvaluator`, `correlationRowsByRuleId`) across [`src/core/compiler.ts`](./src/core/compiler.ts), [`src/core/opensearch-dsl.ts`](./src/core/opensearch-dsl.ts), [`src/core/sqlite-engine.ts`](./src/core/sqlite-engine.ts), and [`src/core/duckdb-engine.ts`](./src/core/duckdb-engine.ts) (plus batch CLI propagation in [`src/core/cli.ts`](./src/core/cli.ts)) so external callers can attach downstream correlation evaluators without modifying core, while core compilation always emits `isCorrelation: false` and fails closed on `correlation:` YAML blocks with `ERR_SIGMA_CORRELATION_RULE`.
   - Never add `GPL`, `LGPL`, `AGPL`, `SSPL`, `BSL`, `ELv2`, `RPL-1.5`, or `MPL-2.0` dependencies (such as `pySigma` at runtime), and never bundle third-party GPL/DRL rule packs inside the package.
   - Every TypeScript source file in `src/` must begin with `// SPDX-License-Identifier: Apache-2.0`.

2. **Fail-Closed Compilation & Query Safety:**
   - Emit strictly `?`-parameterized SQL for `sqlite` and `duckdb`, and strictly scriptless JSON Query DSL for `opensearch_dsl` (`0` Painless scripts).
   - Preserve `ocsf-extended-v1` (`79` typed columns + `254` allowlisted `unmapped_attrs` keys, `allowArbitraryUnmappedKeys: false`) and `ocsf-legacy-29` (`29` columns), and never relax `assertSafeSqlIdentifier()`, `assertSafeUnmappedKey()`, `MAX_CONDITION_DEPTH` (`64`), `MAX_SIGMA_YAML_ALIAS_COUNT` (`50`), `MAX_NDJSON_LINE_CHARS` (`4 MiB`), ReDoS length/depth/repetition/capture/Sipser/compiled-bytecode guards (`1000` / `16` / `256` single & nested, `320` cumulative span, `cur.min <= 2_048`, `16` Sigma & `32` runtime captures, uniform `512` expanded atoms across `'sigma'` & `'runtime'` with non-lazy `Shift-And` exemption, V8-checked `/u`/`/v` & `'sigma'` `\p{...}`/`\pL` fail-closed rejection, `MAX_CAPTURE_WORK_BUDGET = 2_600`, `MIN_CAPTURE_GUARD = 0`, `CAPTURE_WORK_BASE_WEIGHT = 4`, `MAX_CAPTURE_EFFECTIVE_SPAN = 328`, `MAX_RUNTIME_DFS_OPS = 80`, `MAX_PIKE_PROGRAM_INSTS = 1_200`, `MAX_PIKE_SPLIT_JMP_OPS = 400`, `MAX_DEAD_TRACE_ENTRIES = 32_768`, `16_384` minterm work budget, Sipser `>= 12`, floor-guarded `O(N)` scaling & `100 KB <= 50 ms` boolean Sigma SLA), or `splunk_spl` single-level literal `\` `like()` + `match()` fallback for literal `%`/`_`.
   - Keep `InMemoryOpenSearchDslEngine` strictly compliant with Lucene regex guards (`ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE` on `\b`/`\B`) and `Object.prototype.hasOwnProperty.call` own-property lookup checks.

3. **Offline Sovereignty (`0.0 B` Default WAN Egress) & Synthetic Fixtures:**
   - Never add telemetry, remote rule downloaders, analytics SDKs, or outbound HTTP/socket calls. All tests must pass under `--import ./scripts/wan-egress-guard.mjs` (`12` blocked networking surfaces emitting `ERR_WAN_EGRESS_NONZERO`).
   - Keep all test fixtures and examples `100%` synthetic and anonymized in compliance with **Saudi PDPL Article 29** (`0` real hostnames, user PII, or secrets).

4. **Packaging, Brand Naming & Documentation Hygiene:**
   - Per [`TRADEMARKS.md`](./TRADEMARKS.md) and [`NOTICE`](./NOTICE), always write all `8` canonical marks — **`J-Tech`**, **`J-Sigma`**, **`J-TaaC`**, **`J-Decision`**, **`J-Airlock`**, **`J-Agent`**, **`J-Star`**, and **`J-Cyber`** — in **English Latin letters** across code, package metadata, and documentation, with zero private internals disclosed.
   - Preserve exact `"files"` allowlist (`["dist", "README.md", "LICENSE", "NOTICE"]`) in [`package.json`](./package.json) with zero `.map` sourcemaps, `src/`, `test/`, or `AGENTS.md` files inside packed `.tgz` tarballs.
   - Keep all Markdown files free of external badge/font CDNs (use local [`brand/assets/`](./brand/assets)), keyboard-shortcut markup or global key listeners, broken relative links, broken TOC anchors, and invalid `json` code fences, and wrap currency strings like `$0.00` in backticks.
