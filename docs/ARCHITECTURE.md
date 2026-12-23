# Architecture Guide

This document details the internal architecture of **`J-Sigma`** (`@j-tech-sa/sigma`), a pure `TypeScript` ESM library and CLI that compiles single-event Sigma detection rules into parameterized SQL (`sqlite`, `duckdb`), scriptless OpenSearch Query DSL JSON (`opensearch_dsl`), and SIEM dialect queries (`splunk_spl`, `sentinel_kql`, `qradar_aql`, plus custom plugins).

---

## Contents

- [Compilation Pipeline](#compilation-pipeline)
  - [Modular 87-File Acyclic DAG and 5 Package Subpaths](#modular-87-file-acyclic-dag-and-5-package-subpaths)
- [Parsing AST and Single-Event Boundaries](#parsing-ast-and-single-event-boundaries)
  - [Pure Single-Event Apache-2.0 Boundary](#pure-single-event-apache-20-boundary)
  - [External Evaluator Extension Seam](#external-evaluator-extension-seam)
- [Condition Parser and 23 Modifiers](#condition-parser-and-23-modifiers)
- [OCSF Schema Registry and Logsource Normalization](#ocsf-schema-registry-and-logsource-normalization)
- [SQL and OpenSearch DSL Lowering](#sql-and-opensearch-dsl-lowering)
- [Local Execution Engines and Lazy SQLite Loader](#local-execution-engines-and-lazy-sqlite-loader)
  - [Lazy node:sqlite Loader](#lazy-nodesqlite-loader)
  - [SqliteSigmaEngine](#sqlitesigmaengine)
  - [DuckDbSigmaEngine](#duckdbsigmaengine)
  - [InMemoryOpenSearchDslEngine](#inmemoryopensearchdslengine)
- [Structured Error Contract](#structured-error-contract)
- [Library CLI vs Executable Binary](#library-cli-vs-executable-binary)
- [Security Architecture Summary](#security-architecture-summary)

---

## Compilation Pipeline

```mermaid
flowchart LR
    In["Sigma YAML Input"] --> Yaml["parseYamlDocuments (Prototype Guard)"]
    Yaml --> Zod["validateDetectionRuleObject (JIT-less Zod)"]
    Zod --> Log["normalizeLogsource -> OCSF class_uid"]
    Zod --> Cond["parseCondition -> ConditionAst"]
    Cond --> Mod["Modifier & Regex/CIDR Lowering"]
    Log --> Reg["SigmaSchemaRegistry (79-col / 254-key ocsf-extended-v1 / custom)"]
    Mod --> Reg
    Reg --> SQL["SQL Compiler (sqlite / duckdb)"]
    Reg --> DSL["OpenSearch DSL Compiler (Scriptless JSON)"]
    Reg --> SPI["Dialect Plugin Compiler (splunk_spl / sentinel_kql / qradar_aql / custom)"]
    SQL --> Sqlite["SqliteSigmaEngine (Lazy node:sqlite)"]
    SQL --> Duckdb["DuckDbSigmaEngine (Optional @duckdb/node-api)"]
    DSL --> MemDsl["InMemoryOpenSearchDslEngine"]
```

Core public entrypoints are exposed across **`5` subpath exports** (each declaring `types`, `import`, and `default` conditions in [`package.json`](../package.json)):

| Subpath | Source Entrypoint | Scope & Runtime Dependencies |
| :--- | :--- | :--- |
| `@j-tech-sa/sigma` (`.`) | [`src/index.ts`](../src/index.ts) | Full public SDK re-exporting core compilation, schema registry, dialect plugins, SQLite/DuckDB/OpenSearch evaluators, and `runSigmaCli` (`Node.js >= 22.18.0`) |
| `@j-tech-sa/sigma/core` (`./core`) | [`src/core/index.ts`](../src/core/index.ts) | Full core SDK barrel (`0` commercial/external workspace dependencies) |
| `@j-tech-sa/sigma/compiler` (`./compiler`) | [`src/core/compiler-entry.ts`](../src/core/compiler-entry.ts) | **Pure zero-`node:*`, zero-`Buffer`, zero-`process` compiler subpath** (`66` emitted `.js` / `68` reachable TS modules in its transitive graph): YAML parsing, OCSF schema mapping, `23` modifiers, linear regex/ReDoS engine, pure-JS SHA-256 provenance digests, OpenSearch DSL compiler/in-memory evaluator, dialect plugin SPI (`createSqlDialectHooks`), and `compileSigma()` for edge/browser/QuickJS workers |
| `@j-tech-sa/sigma/dialects` (`./dialects`) | [`src/core/plugins/index.ts`](../src/core/plugins/index.ts) | Built-in `splunk_spl`, `sentinel_kql`, and `qradar_aql` plugins plus custom plugin helpers (`defineSigmaDialectPlugin`, `compileRuleToDialectQuery`, `compileSigmaRuleWithPlugin`, `createSqlDialectHooks`) |
| `@j-tech-sa/sigma/duckdb` (`./duckdb`) | [`src/core/duckdb-engine.ts`](../src/core/duckdb-engine.ts) | Optional analytical `DuckDbSigmaEngine` backed by `@duckdb/node-api` |

### Modular 87-File Acyclic DAG and 5 Package Subpaths

The codebase is organized as an **`87`-file, `<= 600`-LOC, Tarjan `0`-cycle directed acyclic graph** (maximum single logic module length: `586` lines in `src/core/regex/bounded-budgets.ts`), backed by `13` `<= 60`-LOC facades (`4` package/core entrypoints + `9` thin `src/core/` facades):

- **Regex & Single-Source ReDoS Engine (`src/core/regex/`, `22` files + `linear-regex.ts`):** Unified pure-TypeScript AST parser, minterm partitioner, Thompson NFA `EDA`/`IDA` product analyzer, bounded-ambiguity DAG (`MAX_BOUNDED_DAG_STATES = 2048`, `MAX_DAG_TRANSITION_OPS = 12_000`), overflow-merge bridged-variable tracker (keep top `31` + `1` conservative summary), unconditional outer repeat lead/trail tracking, non-lazy `Uint32Array` `Shift-And`, `4,096`-state assertion-aware 64-bit hashed Lazy DFA (dense `<= 32`-class matrix + `512 KiB` `SparseDfaTransCache` in `dfa-cache.ts` for `33..65,536` classes), Pike VM (mandatory-prefix `stripAstCaptures()` capture elision for `cur.min >= 2`, full-unit `epsT1`/`epsT2` closure fastpath in `runFullLoop()`, `bestEnd >= 0` & `MAX_DEAD_TRACE_ENTRIES = 32_768` dead-trace bounds in `commitDeadTrace()`/`pushDeadTrace()`, pre-allocated `simpleEpsCache`/`simpleEpsGen` in `compileUnit`, `/g`/`/y` `shiftAnd`/`dfaRunner.hasMatch` + capture-free `findMatchEndOnly()` preserving exact `ECMA-262` `lastIndex` parity, and finite-length late-match `.exec()` windowing), sound `sipserTargets` & assertion-prefixed Sipser RE2 guard (`MIN_SIPSER_REPEAT_GUARD = 12` with `!qj.hasUnbounded` single-char absorption guard), SIEM envelope caps (`MAX_SIGMA_REGEX_PATTERN_LENGTH = 1000`, `MAX_SINGLE_BOUNDED_REPEAT = 256`, `MAX_NESTED_BOUNDED_REPETITIONS = 256`, `MAX_BOUNDED_REPEAT_MAX = 320`, `cur.min <= 2_048` on unbounded `{min,}`, uniform `MAX_SIGMA_EXPANDED_ATOMS = 512` across `'sigma'` & `'runtime'` exempting non-lazy capture-free pure single-class `{m,} <= 2_048` via `Shift-And`, `MAX_SIGMA_CAPTURE_GROUPS = 16`, `MAX_RUNTIME_CAPTURE_GROUPS = 32`), V8 syntax-checked `/u`/`/v` fail-closed rejection (preserving `SyntaxError` on malformed `/u` and `'runtime'` `(?i)`) + `'sigma'` `\p{...}`/`\pL` Unicode property escape rejection, joint minterm guard (`MAX_DFA_CELLS_WORK_BUDGET = 16_384` gated by `MIN_MINT_CLASS_GUARD = 32` & `MIN_SPAN_GUARD = 64`), **fused-AST compiled-bytecode Pike VM work bounds** (`measurePikeProgramWork(compilePikeProgram(fused.ast, ...))`: `MAX_PIKE_PROGRAM_INSTS = 1_200`, `MAX_RUNTIME_DFS_OPS = 80`, `MAX_CAPTURE_WORK_BUDGET = 2_600`, `MIN_CAPTURE_GUARD = 0`, `CAPTURE_WORK_BASE_WEIGHT = 4`, `MAX_CAPTURE_EFFECTIVE_SPAN = 328`, `MAX_PIKE_SPLIT_JMP_OPS = 400`), smart `useLinearNfa` routing, floor-guarded `O(N)` scaling (`ms100 <= 5 || ms100 / Math.max(0.5, ms25) <= 6.5`) & `100 KB <= 50 ms` boolean Sigma evaluation SLA, and `policy: 'runtime' | 'sigma'` (`sigma-policy.ts`).
- **Modifiers & Portable Encoding (`src/core/modifiers/`, `8` files + `modifiers.ts`):** Implements all `23` modifiers, IPv4/IPv6 CIDR matching (with `compileIpv6CidrPredicate()` emitting `regexp_matches` directly on DuckDB across `/0..128`), wildcard tokenization, parameterized SQL predicates, portable `TextEncoder`/`Uint8Array` Base64/UTF-16 byte views (`0` runtime `Buffer` dependency), and single-pass `regex-api.ts` delegation into `src/core/regex/` (including `stripCapturingGroupsToNonCapturing()` boolean capture stripping in `compileJsRegExp()` after `'sigma'` validation).
- **Schema, Lowering & Provenance (`src/core/schema/`, `5` files + `schema.ts`, `ocsf-mapper.ts`, `schema-registry.ts`, `lowering.ts`, `sha256.ts`):** Separates column definitions, `ocsf-legacy-29`/`ocsf-extended-v1` data tables, event enrichment, `SigmaSchemaRegistry` (`buildCreateTableSql`, `buildCreateIndexesSql`), `SIGMA_RULE_LEVELS`/`SigmaRuleLevel`, pure zero-import FIPS 180-4 SHA-256 (`src/core/sha256.ts`, internal only), and shared `lowering.ts` (`parseValidatedSingleEventRule`, `computeBoundedSigmaYamlSha256`, `resolveLogsourceFilterPlan`, `lowerConditionAst`) feeding optional rule metadata/provenance (`tags`, `level`, `schemaProfileId`, `sourceSha256`, omitting `tags`/`level` fail-closed when `valid: false`).
- **OpenSearch DSL (`src/core/opensearch-dsl/`, `8` files + `opensearch-dsl.ts`):** Separates types, RE2/Lucene regex compatibility (`inspectRegexCompatibility`, `assertRegexEngineCompatibility`), PCRE-to-Lucene translation (`translatePcreToLuceneRegexp` rewriting `(?<name>...)` to `(` and rejecting mid-pattern `(?i:...)` with `ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE`; `luceneBranchToJsPattern` rewriting unescaped `(` to `(?:` with `skipMaxLengthCheck` parity when translation expands past `1_000` chars), wildcard collapsing, scalar/query compilation, event evaluation, and `InMemoryOpenSearchDslEngine` (`evaluateBatchStream`).
- **Dialects, Plugins & Compiler (`src/core/dialects/` `4` files, `src/core/plugins/` `4` files, `src/core/compiler/` `4` files + `compiler-entry.ts`):** Exposes `createSqlDialectHooks()`, `compileRuleToDialectQuery()`, `compileSigmaRule()`, `compileSigmaRuleToSql()`, `compileSigmaRuleToOpenSearchDsl()`, and the unified `compileSigma(sigmaYaml, options)` facade covering all `6` dialects and custom plugins.
- **Filesystem Safety, Engines & CLI (`src/core/fs-safety.ts`, `src/core/sqlite-builtin.ts`, `src/core/engines/` `5` files, `src/core/cli/` `6` files + `cli-bin.ts`):** Isolates `node:*` filesystem symlink/path guards, lazy `node:sqlite` loading, shared chunked `StringDecoder` NDJSON streaming (aborting immediately at `MAX_NDJSON_LINE_CHARS = 4 MiB` with `ERR_CLI_IO` and wrapping FS/stream errors while preserving callback/DB errors), logsource partitioning and rolling-window validation (`engines/shared.ts` with zero `duckdb -> sqlite-engine` edge), `SqliteSigmaEngine`, `DuckDbSigmaEngine` (idempotent `close()`), and the streaming `j-sigma` CLI.

---

## Parsing AST and Single-Event Boundaries

[`src/core/schema.ts`](../src/core/schema.ts) parses and validates incoming YAML fail-closed before any query lowering occurs:

1. **YAML Size & Alias Caps (`ERR_SIGMA_YAML_TOO_LARGE`, `ERR_SIGMA_YAML_PARSE`, `ERR_SIGMA_EMPTY_YAML`, `ERR_SIGMA_YAML_ROOT`):** `parseYamlDocuments()` enforces `MAX_SIGMA_YAML_BYTES = 262_144` (`262,144` UTF-8 bytes), requires non-empty YAML mapping documents, and caps YAML alias expansion at `MAX_SIGMA_YAML_ALIAS_COUNT = 50` in both `YAML.parseAllDocuments()` and `doc.toJS()`.
2. **Prototype Pollution Guard (`ERR_SIGMA_UNSAFE_KEY`):** `assertSafeYamlAst()` traverses every YAML pair and resolved alias prior to JS object materialization, and `assertNoUnsafeJsKeys()` recursively inspects materialized values and prototypes, rejecting `__proto__`, `constructor`, and `prototype`.
3. **Strict JIT-Less Schema (`ERR_SIGMA_SCHEMA_VALIDATION`):** `zod` (`^4.0.0`) configured with `z.config({ jitless: true })` enforces `.strict()` detection structure (`SigmaDetectionRuleSchema`) without dynamic `eval` or `Function` code generation, while blocking disallowed SQL syntax or quote characters inside `detection.condition`.

### Pure Single-Event Apache-2.0 Boundary

Both `compileSigmaRule()` ([`src/core/compiler.ts`](../src/core/compiler.ts)) and `compileSigmaRuleWithPlugin()` ([`src/core/dialect-plugin.ts`](../src/core/dialect-plugin.ts)) enforce a strict single-event `Apache-2.0` boundary:

- **Single Document Only (`ERR_SIGMA_MULTI_DOC`):** Multi-document YAML streams (`---` yielding more than one mapping document) fail closed cleanly.
- **No Core Correlation Windows (`ERR_SIGMA_CORRELATION_RULE`):** Stateful multi-event `correlation:` blocks fail closed at compile time so `@j-tech-sa/sigma` maintains predictable single-event compilation and evaluation semantics.
- **Downstream Alert Baselining:** Raw community Sigma rule packs require downstream false-positive baselining and environment-specific tuning outside `@j-tech-sa/sigma` prior to production alerting.

### External Evaluator Extension Seam

While core compilation always emits `isCorrelation: false` and fails closed on `correlation:` YAML rules, `@j-tech-sa/sigma` preserves a neutral `5`-field **External Evaluator Extension Seam** across [`src/core/compiler.ts`](../src/core/compiler.ts), [`src/core/opensearch-dsl.ts`](../src/core/opensearch-dsl.ts), [`src/core/sqlite-engine.ts`](../src/core/sqlite-engine.ts), [`src/core/duckdb-engine.ts`](../src/core/duckdb-engine.ts), and [`src/core/cli.ts`](../src/core/cli.ts) so external callers can plug in multi-event correlation evaluators without modifying core source:

| Seam Field / Option | Modules | Role in Core vs External Callers |
| :--- | :--- | :--- |
| `isCorrelation` | `compiler.ts`, `opensearch-dsl.ts`, `sqlite-engine.ts`, `duckdb-engine.ts` | Always `false` for core single-event rules (`CompiledSigmaRule`); routed separately by `evaluateBatch()` / `evaluateRule()` when an external object supplies `true`. |
| `correlationPlan` | `opensearch-dsl.ts` | Optional opaque execution plan on `DslEvaluatableRule` passed through to an injected `correlationEvaluator`. |
| `evaluateCorrelationInMemory` | `opensearch-dsl.ts` | Optional per-rule `(events) => rows` callback invoked by `InMemoryOpenSearchDslEngine.evaluateRule()` when `isCorrelation === true`. |
| `correlationEvaluator` | `opensearch-dsl.ts` | Optional `(events, plan) => rows` callback on `InMemoryOpenSearchDslEngine` constructor options for rules supplying `isCorrelation === true` and `correlationPlan`. |
| `correlationRowsByRuleId` | `sqlite-engine.ts`, `duckdb-engine.ts`, `opensearch-dsl.ts`, `cli.ts` | Batch result map (`Readonly<Record<string, ReadonlyArray<Record<string, unknown>>>>`) propagated through engine batches and CLI `eval --json` payloads (`{}` for core single-event runs). |

---

## Condition Parser and 23 Modifiers

[`src/core/condition-parser.ts`](../src/core/condition-parser.ts) implements a deterministic recursive-descent parser bounded by exported `MAX_CONDITION_DEPTH = 64` (`ERR_SIGMA_CONDITION_SYNTAX` on depth overflow or malformed syntax), yielding an immutable `ConditionAst` (`ident`, `not`, `and`, `or`, `quantifier` nodes for `1|all|N of <them|glob>`). Undefined selection references (`ERR_SIGMA_UNKNOWN_SELECTION`) and unsatisfiable quantifiers (`ERR_SIGMA_QUANTIFIER_EMPTY`, `ERR_SIGMA_QUANTIFIER_EXCEEDS_MATCHES`) fail compilation deterministically.

[`src/core/modifiers.ts`](../src/core/modifiers.ts) (backed by [`src/core/modifiers/`](../src/core/modifiers) and the single-source analyzer in [`src/core/regex/analyzer.ts`](../src/core/regex/analyzer.ts)) implements all `23` supported modifiers (`ALLOWED_MODIFIERS`):

| Category | Supported Modifiers | Security Bounds and Semantics |
| :--- | :--- | :--- |
| **String Matching** | `contains`, `startswith`, `endswith`, `all`, `cased` | Default case-insensitive Sigma semantics; `cased` switches to case-sensitive comparison |
| **Regex & Flags** | `re`, `i`, `m`, `s` | Single-source `policy: 'sigma'` / `'runtime'` analysis bounded to `MAX_SIGMA_REGEX_PATTERN_LENGTH = 1000` (on raw/normalized JS and translated Lucene output, with `skipMaxLengthCheck` up to `6_000` for expanded Lucene `(?:`), `MAX_SINGLE_BOUNDED_REPEAT = 256`, `MAX_NESTED_BOUNDED_REPETITIONS = 256`, `MAX_BOUNDED_REPEAT_MAX = 320`, `cur.min <= 2_048` on `{min,}`, uniform `MAX_SIGMA_EXPANDED_ATOMS = 512` across `'sigma'` & `'runtime'` (exempting non-lazy capture-free pure single-class `{m,} <= 2_048` via `Shift-And`), `MAX_SIGMA_CAPTURE_GROUPS = 16` (`MAX_RUNTIME_CAPTURE_GROUPS = 32` under `'runtime'`), `MAX_REGEX_GROUP_DEPTH = 16`, `MAX_BOUNDED_DAG_STATES = 2048`, `MAX_DAG_TRANSITION_OPS = 12_000`, `MAX_IDA_NODES = 16_384`, `MAX_DFA_CELLS_WORK_BUDGET = 16_384` (`MIN_MINT_CLASS_GUARD = 32`, `MIN_SPAN_GUARD = 64`), V8-checked `/u`/`/v` fail-closed rejection + `'sigma'` `\p{...}`/`\pL` Unicode property escape rejection, **fused-AST compiled-bytecode Pike VM work bounds** (`MAX_CAPTURE_WORK_BUDGET = 2_600`, `MIN_CAPTURE_GUARD = 0`, `CAPTURE_WORK_BASE_WEIGHT = 4`, `MAX_CAPTURE_EFFECTIVE_SPAN = 328`, `MAX_RUNTIME_DFS_OPS = 80`, `MAX_PIKE_PROGRAM_INSTS = 1_200`, `MAX_PIKE_SPLIT_JMP_OPS = 400`, `MAX_DEAD_TRACE_ENTRIES = 32_768`), `MIN_SIPSER_REPEAT_GUARD = 12` (with `!qj.hasUnbounded` single-char absorption guard), overflow-merge bridged-var caps, boolean capture stripping in `compileJsRegExp()` (`stripCapturingGroupsToNonCapturing()`, `100 KB <= 50 ms` boolean Sigma SLA), and `LinearRegExp` (floor-guarded `O(N)` `ECMA-262` `Pike VM` with `stripAstCaptures()` mandatory-prefix elision, `epsT1`/`epsT2` `runFullLoop()` fastpath, `bestEnd >= 0` & `32_768`-entry dead-trace bounds, pre-allocated `simpleEpsCache`/`simpleEpsGen`, `/g`/`/y` `shiftAnd`/`dfaRunner.hasMatch` + capture-free `findMatchEndOnly()`, and late-match windowing / dense & `512 KiB` sparse Lazy DFA in `dfa-cache.ts` / non-lazy `Uint32Array` `Shift-And`) execution (`ERR_SIGMA_REGEX_REDOS_REJECTED`) |
| **Payload Encoding** | `base64`, `base64offset`, `wide`, `utf16le`, `utf16be`, `utf16`, `windash` | Bounded combinatorial expansion implemented over portable `TextEncoder`/`Uint8Array` byte views (`0` runtime `Buffer`); rejects empty `base64offset` outputs (`ERR_SIGMA_BASE64OFFSET_EMPTY`) |
| **Numeric & Existence** | `gt`, `gte`, `lt`, `lte`, `exists`, `neq` | Type-checked against target OCSF numeric vs string columns (`ERR_SIGMA_MODIFIER_VALUE`, `ERR_SIGMA_MODIFIER_CONFLICT`) |
| **Network CIDR** | `cidr` | Validates IPv4 and IPv6 prefix lengths via `compileCidrPredicate()` (`ERR_SIGMA_INVALID_CIDR`) |

Fieldless keyword modifier keys (such as `|all` or `|re` without a field prefix) expand across the active profile's `keywordSearchColumns` (`['raw_message', 'event_data']` in `ocsf-extended-v1`).

---

## OCSF Schema Registry and Logsource Normalization

[`src/core/schema-registry.ts`](../src/core/schema-registry.ts) and [`src/core/ocsf-mapper.ts`](../src/core/ocsf-mapper.ts) map Sigma `logsource` metadata and Sigma field names onto deterministic OCSF tables:

- **`DEFAULT_OCSF_EXTENDED_PROFILE` (`ocsf-extended-v1`):**
  - Defines **`79` typed OCSF columns** (`EXTENDED_OCSF_COLUMNS`: the `29` core `ALLOWED_OCSF_COLUMNS` plus `50` `EXTENDED_ONLY_OCSF_COLUMNS`, including `unmapped_attrs`) and **`254` allowlisted `unmapped_attrs` keys** (`EXTENDED_UNMAPPED_SIGMAHQ_FIELDS`) across Windows, Linux `auditd`/`systemd`, AWS CloudTrail, Azure/Entra ID/M365, GCP, Okta, GitHub, Kubernetes, Zeek, and DNS logsources.
  - Un-collides `SourceImage` (`source_image`) and `TargetImage` (`target_image`) from `Image` (`process_name`), preventing Windows Event `4688`/`1` vs Sysmon Event `10` false positives.
  - Separates `event_data`, `query_results`, `description`, `provider_name`, `integrity_level`, `granted_access`, `object_type`, `access_list`, `company`, `product`, `signed`, `initiated`, `logon_type`, and `auth_package` out of `raw_message`, alongside high-frequency typed Sysmon/Security/network and HTTP (`http_method`, `http_uri`, `http_user_agent`, `http_host`, `http_status`) columns.
  - Preserves **`allowArbitraryUnmappedKeys: false`** as the fail-closed default: undeclared field names fail with `ERR_SIGMA_UNMAPPED_FIELD` unless explicitly declared via `SigmaSchemaRegistry.extend()` (or explicitly opted in via `allowArbitraryUnmappedKeys: true`).
  - Enriches incoming telemetry via `enrichOcsfEventExtendedFields()` from top-level attributes, `unmapped`/`unmapped_attrs` objects, and structured `Key=Value` / multiline `Key: Value` pairs in `raw_message` and `event_data` without overwriting populated core columns.
- **`LEGACY_29COL_OCSF_PROFILE` (`ocsf-legacy-29`):**
  - Preserves backward compatibility with `29`-column OCSF schemas (`ALLOWED_OCSF_COLUMNS`), with `allowArbitraryUnmappedKeys: false` and no `unmapped_attrs` JSON bag (`ERR_SIGMA_SCHEMA_NO_UNMAPPED_BAG` if `unmappedFields` extension is attempted).
- **Identifier, Index & Logsource Safety:**
  - `assertSafeSqlIdentifier()` (re-exported in [`src/core/ocsf-mapper.ts`](../src/core/ocsf-mapper.ts), backed by `assertSafeSchemaIdentifier()`) and `assertSafeUnmappedKey()` reject unsafe table, column, and JSON attribute names (`ERR_SIGMA_INVALID_SQL_IDENTIFIER`, `ERR_SIGMA_DISALLOWED_FIELD`).
  - `SigmaSchemaRegistry.buildCreateTableSql(dialect, tableName)` emits a single `CREATE TABLE IF NOT EXISTS` DDL statement, while opt-in `SigmaSchemaRegistry.buildCreateIndexesSql(dialect, tableName)` emits idempotent `CREATE INDEX IF NOT EXISTS` statements covering present `(logsource_product, logsource_category)`, `class_uid`, and `time` columns.
  - `normalizeLogsource()` maps Sigma `category`/`product`/`service` to `ocsfClassUid`, and `getWindowsSubcategoryEventCodes()` appends explicit Windows `event_code` guards for Sysmon/Security subcategories (`process_access`, `registry_set`, etc.).

---

## SQL and OpenSearch DSL Lowering

[`src/core/compiler.ts`](../src/core/compiler.ts) (plus [`src/core/compiler/`](../src/core/compiler) and [`src/core/lowering.ts`](../src/core/lowering.ts)), [`src/core/opensearch-dsl.ts`](../src/core/opensearch-dsl.ts), and [`src/core/dialect-plugin.ts`](../src/core/dialect-plugin.ts) lower validated ASTs into target queries:

1. **Unified Facade (`compileSigma`):** `compileSigma(sigmaYaml, options)` dispatches across all `6` built-in core/SIEM dialects (`sqlite`, `duckdb`, `opensearch_dsl`, `splunk_spl`, `sentinel_kql`, `qradar_aql`) and custom `SigmaDialectPlugin` objects through one fail-closed interface (`UnifiedCompiledSigmaRule`), while preserving `compileSigmaRule()`, `compileSigmaRuleToSql()`, `compileSigmaRuleToOpenSearchDsl()`, and `compileSigmaRuleWithPlugin()`.
2. **SQL (`sqlite` and `duckdb`):**
   - Emits strictly positional `?` bind parameters (`params`) — zero string concatenation of user or rule literal values into SQL predicates.
   - Maps regex predicates to `regexp(?, col)` (`sqlite`) or `regexp_matches(col, ?)` (`duckdb`), and validates RE2 safety (`ERR_SIGMA_REGEX_UNSUPPORTED_RE2`).
   - Records null-predicate edge ASTs (`nullPredicateIssues`: `exists_false`, `exists_neq_true`, `null_predicate`) for caller inspection.
3. **OpenSearch Query DSL (`opensearch_dsl`):**
   - Emits parameterized scriptless Query DSL JSON (`bool`, `term`, `terms`, `prefix`, `wildcard`, `regexp`, `range`, `exists`) with `0` Painless scripts.
   - Translates PCRE patterns to Lucene regex syntax via `translatePcreToLuceneRegexp()`, failing closed on unsupported constructs such as `\b` / `\B` (`ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE`), and reports cross-engine warnings via `inspectRegexCompatibility()`.
4. **Dialect Plugin SPI (`@j-tech-sa/sigma/dialects`):**
   - [`src/core/dialect-plugin.ts`](../src/core/dialect-plugin.ts), [`src/core/dialects/sql-hooks.ts`](../src/core/dialects/sql-hooks.ts), and [`src/core/plugins/`](../src/core/plugins) expose `defineSigmaDialectPlugin()`, `compileRuleToDialectQuery()`, `compileSigmaRuleWithPlugin()`, and `createSqlDialectHooks(options?)` (enabling `<= 25`-LOC custom SQL dialect plugins), powering built-in `splunk_spl`, `sentinel_kql`, and `qradar_aql` translators as well as custom plugins. See [Dialect Plugins and Troubleshooting](./DIALECT-PLUGINS-AND-TROUBLESHOOTING.md) for the SPI guide.

---

## Local Execution Engines and Lazy SQLite Loader

### Lazy node:sqlite Loader

[`src/core/sqlite-builtin.ts`](../src/core/sqlite-builtin.ts) provides `loadNodeSqliteModule()` and `getDatabaseSyncConstructor()` using `process.getBuiltinModule('node:sqlite')` rather than a static top-level `import 'node:sqlite'`. Because loading is deferred until `SqliteSigmaEngine` or `DuckDbSigmaEngine.loadFromSqlite()` actually runs:

- Importing `@j-tech-sa/sigma`, `@j-tech-sa/sigma/core`, `@j-tech-sa/sigma/compiler`, `@j-tech-sa/sigma/dialects`, or `@j-tech-sa/sigma/duckdb` emits **`0 B` stderr** and **zero `ExperimentalWarning: SQLite`** during normal compilation, CLI `--version`, or plugin translation.
- If the runtime lacks `process.getBuiltinModule` or built-in `node:sqlite` (`DatabaseSync`), `loadNodeSqliteModule()` fails closed with `SigmaError` (`ERR_SIGMA_SQLITE_UNAVAILABLE`, requiring Node.js `>= 22.18.0`).

### SqliteSigmaEngine

[`src/core/sqlite-engine.ts`](../src/core/sqlite-engine.ts) (implemented in [`src/core/engines/sqlite.ts`](../src/core/engines/sqlite.ts) with shared helpers in [`src/core/engines/shared.ts`](../src/core/engines/shared.ts) and [`src/core/fs-safety.ts`](../src/core/fs-safety.ts)) executes compiled `sqlite` rules over Node's built-in `node:sqlite`:

- **In-Memory Opt-In & Path Hardening:** Omitting `dbPath` uses an ephemeral `:memory:` database, while passing explicit `dbPath: ':memory:'` (matched case-insensitively via `/^:memory:$/i`) requires `allowInMemory: true` (`ERR_SIGMA_IN_MEMORY_REQUIRES_OPT_IN`). Rejects `file:` URIs, `mode=memory`, empty strings, and null bytes (`ERR_SIGMA_INVALID_DB_PATH`).
- **Symlink & WAL Isolation:** Walks ancestor directories against symbolic links (`ERR_SIGMA_PARENT_SYMLINK`), creates parent directories with mode `0o700`, checks DB files and `-wal`/`-shm`/`-journal` sidecars (`ERR_SIGMA_DB_SYMLINK`), and configures `PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;` on persistent files.
- **Functions, Streaming, Rolling Retention & Pruning:** Registers deterministic `regexp()` (backed by a bounded `4096`-entry cache) and `cidr_match()`, streams NDJSON in `64 KiB` UTF-8 chunks via chunked `StringDecoder` (`loadFromNdjson()`, `loadFromNdjsonStream()`, `DEFAULT_STREAM_BATCH_SIZE = 4096`, clamping custom `batchSize` to `64..16384`), aborts immediately with `ERR_CLI_IO` when a single newline-free NDJSON line exceeds `MAX_NDJSON_LINE_CHARS = 4 MiB` (`4,194,304` chars) while wrapping FS/stream errors into `SigmaError(ERR_CLI_IO)` and preserving callback/DB errors, supports transactional **`pruneRollingWindow(options)`** and **`loadFromNdjsonStream(path, { rollingWindow })`** (`maxAgeSeconds`, `maxRows`, `referenceTimeIso` matching DuckDB retention semantics), and accelerates `evaluateBatch()` via `partitionRulesByActiveLogsource()` and complexity-bounded `CASE WHEN` chunks (`maxChunkParams = 400`, `maxChunkSize <= 64`).

### DuckDbSigmaEngine

[`src/core/duckdb-engine.ts`](../src/core/duckdb-engine.ts) (`@j-tech-sa/sigma/duckdb`, implemented in [`src/core/engines/duckdb.ts`](../src/core/engines/duckdb.ts) and [`src/core/engines/duckdb-loaders.ts`](../src/core/engines/duckdb-loaders.ts)) executes compiled `duckdb` rules over optional `@duckdb/node-api`:

- **Lazy Optional Binding & Lockdown:** Dynamically imports `@duckdb/node-api` inside `create()` (`ERR_SIGMA_DUCKDB_UNAVAILABLE` if omitted with `--no-optional` / `--omit=optional`), requires `allowInMemory: true` for explicit `/^:memory:$/i` (`ERR_SIGMA_IN_MEMORY_REQUIRES_OPT_IN`), enforces `DEFAULT_DUCKDB_MEMORY_LIMIT = '256MB'` (`ERR_DUCKDB_INVALID_MEMORY_LIMIT`), disables external access (`SET enable_external_access = false`), disables extension autoloading/autoinstall/community extensions, validates persistent paths/parents and `.wal`/`.tmp` sidecars (`ERR_DUCKDB_PATH_INVALID`, `ERR_DUCKDB_PARENT_SYMLINK`, `ERR_DUCKDB_DB_SYMLINK`), and keeps `close()` idempotent (`private closed = false`).
- **Ingestion, SQLite Bridge & Adaptive Pooling:** Ingests events via `DuckDBAppender` with `flushSync()` over chunked `StringDecoder` NDJSON streams bounded by `MAX_NDJSON_LINE_CHARS = 4 MiB` (`ERR_CLI_IO` on oversized lines or FS/stream errors), imports existing SQLite tables via `loadFromSqlite()` (validating the SQLite file and sidecars via `assertSafeSqliteFilePath(..., { mustExist: true })`, lazy `node:sqlite`, and explicit `sqlite_master` table verification throwing `ERR_SIGMA_SOURCE_TABLE_NOT_FOUND` when `sourceTable` does not exist while returning `0` on empty existing tables), prunes rows transactionally via `pruneRollingWindow()` (`ERR_SIGMA_INVALID_ROLLING_WINDOW`, `ERR_SIGMA_INVALID_REFERENCE_TIME`), and switches automatically between single-thread execution (`SET threads = 1` at `< 50,000` rows) and a bounded worker pool (`SET preserve_insertion_order = false`, up to `4` connections when `>= 50,000` rows or `>= 4` chunks with `effectiveThreads > 1`).

### InMemoryOpenSearchDslEngine

[`src/core/opensearch-dsl.ts`](../src/core/opensearch-dsl.ts) (implemented in [`src/core/opensearch-dsl/engine.ts`](../src/core/opensearch-dsl/engine.ts)) evaluates compiled OpenSearch Query DSL JSON documents directly in memory for offline rule validation and SQL/DSL parity verification. Field and `unmapped` attribute lookups use own-property `Object.prototype.hasOwnProperty.call` checks while rejecting `__proto__`, `constructor`, and `prototype` path segments, consecutive `*` wildcards are collapsed to prevent quadratic wildcard backtracking, Lucene regex constraints are enforced (`ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE`), `evaluateBatchStream(ndjsonPath, compiledRules)` streams NDJSON line-by-line without buffering single-event rows, and the External Evaluator Extension Seam callbacks (`evaluateCorrelationInMemory`, `correlationEvaluator`) are invoked only when an external rule sets `isCorrelation === true` (buffering correlation events only when needed).

---

## Structured Error Contract

[`src/core/errors.ts`](../src/core/errors.ts) defines the canonical error contract shared across all parsers, compilers, plugins, local engines, and CLI commands:

- **`SIGMA_ERROR_CODES` (`56` canonical constants; `57` concrete runtime `ERR_*` codes total including `ERR_WAN_EGRESS_NONZERO`):**
  - **`45` `ERR_SIGMA_*` codes:** YAML/schema/single-event boundaries, registry/field/identifier validation, condition AST/modifier/regex/CIDR/plugin compilation, and SQLite/DSL/DuckDB availability and filesystem/retention guards (including `ERR_SIGMA_SOURCE_TABLE_NOT_FOUND` on missing `loadFromSqlite()` tables, while preserving `ERR_SIGMA_ROLLING_WINDOW_UNSUPPORTED` in the `1.x` enum for backwards compatibility).
  - **`4` `ERR_DUCKDB_*` codes:** `ERR_DUCKDB_PATH_INVALID`, `ERR_DUCKDB_PARENT_SYMLINK`, `ERR_DUCKDB_DB_SYMLINK`, `ERR_DUCKDB_INVALID_MEMORY_LIMIT`.
  - **`7` `ERR_CLI_*` codes:** `ERR_CLI_ARGS`, `ERR_CLI_INVALID_SCHEMA`, `ERR_CLI_IO`, `ERR_CLI_NO_RULES`, `ERR_CLI_UNKNOWN_COMMAND`, `ERR_CLI_UNKNOWN_DIALECT`, `ERR_CLI_UNKNOWN_ENGINE`.
- **`SigmaError`, `isSigmaError()`, and `extractSigmaErrorCode()`:**
  - `SigmaError extends Error` preserves the standard `CODE: message` prefix on `.message` while carrying typed `.code: SigmaErrorCode`, optional `.details`, and `.cause`.
  - `isSigmaError(err, code?)` narrows unknown caught values to `SigmaError` (optionally matching a specific `SigmaErrorCode`), and `extractSigmaErrorCode(err)` extracts a validated `SigmaErrorCode` from either a `SigmaError` instance or a `CODE: ...` formatted `Error`/string.

```typescript
import {
  compileSigmaRule,
  extractSigmaErrorCode,
  isSigmaError,
  SIGMA_ERROR_CODES,
  SqliteSigmaEngine,
} from '@j-tech-sa/sigma';

const badYaml = `
title: Multi Doc
logsource:
  product: windows
detection:
  sel:
    Image: 'cmd.exe'
  condition: sel
---
title: Second Doc
logsource:
  product: windows
detection:
  sel:
    Image: 'whoami.exe'
  condition: sel
`;

const compiled = compileSigmaRule(badYaml);
const firstCode = extractSigmaErrorCode(compiled.errors[0]);
console.log({ valid: compiled.valid, firstCode });

const engine = new SqliteSigmaEngine({ allowInMemory: true, dbPath: ':memory:' });
try {
  engine.evaluateRule(compiled);
} catch (err: unknown) {
  if (isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_EVAL_INVALID_RULE)) {
    console.log({ caughtCode: err.code });
  }
} finally {
  engine.close();
}
```

---

## Library CLI vs Executable Binary

`@j-tech-sa/sigma` separates the importable CLI module from the executable process wrapper:

- **Side-Effect-Free CLI Library ([`src/core/cli.ts`](../src/core/cli.ts) backed by [`src/core/cli/`](../src/core/cli)):** Exports `runSigmaCli(argv, stdinText?)` and `CliResult` (`{ exitCode, stdout, stderr }`), re-exported by `@j-tech-sa/sigma` and `@j-tech-sa/sigma/core`. Importing `cli.ts` performs zero `process.argv` parsing, zero `stdout`/`stderr` writes, and zero `process.exitCode` mutations, streams NDJSON line-by-line across `eval` (all `3` engines) and `parity-check` with exact `ERR_CLI_IO` line diagnostics, rejects mutually exclusive `--rule` + `--stdin` combinations (`ERR_CLI_ARGS`, exit `2`), and scopes global `-h`/`--help`/`-v`/`-V`/`--version` flags strictly.
- **Executable Binary Entrypoint ([`src/core/cli-bin.ts`](../src/core/cli-bin.ts)):** Compiles to `dist/src/core/cli-bin.js` (published via `"bin": { "j-sigma": "./dist/src/core/cli-bin.js" }` in [`package.json`](../package.json)) with `#!/usr/bin/env node`. It forwards `process.argv.slice(2)` to `runSigmaCli()`, writes returned `stdout`/`stderr` streams, sets `process.exitCode`, and formats unexpected exceptions with `ERR_CLI_IO:`.

---

## Security Architecture Summary

Every layer obeys fail-closed input validation, zero dynamic code generation, structured `SigmaError` diagnostics, and zero outbound network access (`0.0 B` WAN egress, verified by [`scripts/wan-egress-guard.mjs`](../scripts/wan-egress-guard.mjs) blocking `12` Node.js networking surfaces with `ERR_WAN_EGRESS_NONZERO`), with `100%` synthetic telemetry aligned with Saudi PDPL Article 29. See [`SECURITY.md`](../SECURITY.md) for the complete threat model and [`DIALECT-PLUGINS-AND-TROUBLESHOOTING.md`](./DIALECT-PLUGINS-AND-TROUBLESHOOTING.md) for dialect matrices and error resolution.
