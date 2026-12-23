# Security Policy

> **Authority:** `J-Tech` Systems Architecture Board (Saudi Arabia)

**`J-Sigma`** (`@j-tech-sa/sigma`) compiles untrusted or third-party Sigma YAML detection rules and OCSF telemetry events into strictly parameterized SQL queries, scriptless OpenSearch Query DSL JSON, and SIEM dialect queries. We treat parser hardening, query-injection prevention, local database isolation, and `0.0 B` offline sovereignty as fail-closed runtime invariants.

---

## Supported Versions

| Version | Security Support | Release State |
| :--- | :--- | :--- |
| **`1.1.x`** | Supported | Current release baseline (`Apache-2.0`) |
| **`1.0.x`** | Supported | Previous `1.x` release (`Apache-2.0`) |
| **`< 1.0.0`** | Unsupported | Pre-release; upgrade to `1.1.x` |

---

## Private Vulnerability Reporting (`0` Pre-Patch Public Disclosure)

**Do NOT open public GitHub issues, pull requests, or forum posts for suspected security vulnerabilities before a coordinated patch is released.**

Report suspected vulnerabilities privately using either channel:

1. **GitHub Security Advisories:** Submit a private report at [github.com/J-Tech-sa/J-Sigma/security/advisories/new](https://github.com/J-Tech-sa/J-Sigma/security/advisories/new).
2. **Direct Security Contact:** Email `security@j-tech.sa` with required subject prefix **`[SECURITY][J-Sigma]`**.

### What to Include (Synthetic Data Only)

- Affected `@j-tech-sa/sigma` version, export subpath (`.`, `./core`, `./compiler`, `./dialects`, `./duckdb`), or CLI command (`j-sigma`) and Node.js runtime (`>= 22.18.0`).
- Target dialect or engine (`sqlite`, `duckdb`, `opensearch_dsl`, `splunk_spl`, `sentinel_kql`, `qradar_aql`, or custom `defineSigmaDialectPlugin` plugin).
- Minimal deterministic reproduction (Sigma YAML + OCSF JSON) using **100% synthetic and anonymized fixtures** (`0` live customer logs, production hostnames, usernames, National IDs, Iqamas, IBANs, phone numbers, credentials, or PII in compliance with **Saudi PDPL Article 29** cross-border and residency protections).
- Expected fail-closed behavior vs. observed behavior, plus impact assessment (ReDoS, query/DSL/SPL/KQL/AQL injection, prototype pollution, symlink/filesystem escape, or WAN egress).

### Response Commitments

- **Initial acknowledgment:** within **48 hours** (`48h`).
- **Initial triage and remediation plan:** within **5 business days** (`5d`).
- **Coordinated fix and advisory:** patched and verified against the full test, benchmark verification, and gate suite prior to public disclosure.

---

## Threat Model & Core Security Invariants

### Trust Boundaries

1. **Boundary 1 — Untrusted Sigma YAML Rules and Condition Expressions to Compiler:** Untrusted YAML documents, Sigma field modifiers, regex patterns, CIDR specifications, and `detection.condition` expressions cross into `parseYamlDocuments()`, `validateDetectionRuleObject()`, `parseCondition()`, and the core/plugin compilers.
2. **Boundary 2 — Untrusted OCSF Telemetry Payloads and Unmapped Attributes to Evaluators:** Telemetry JSON/NDJSON events, structured `Key=Value` / `Key: Value` extractions from `raw_message` / `event_data`, `unmapped` / `unmapped_attrs` JSON bags, and custom schema extension fields cross into `enrichOcsfEventExtendedFields()`, `SqliteSigmaEngine`, `DuckDbSigmaEngine`, and `InMemoryOpenSearchDslEngine`.
3. **Boundary 3 — Compiled Queries to Downstream SQL / OpenSearch DSL / SIEM Backends:** Emitted SQL (`sqlite`, `duckdb`), OpenSearch Query DSL JSON (`opensearch_dsl`), and SIEM query strings (`splunk_spl`, `sentinel_kql`, `qradar_aql`, or custom dialect plugins) cross into local or external analytical execution engines.
4. **Boundary 4 — Local Filesystem Databases, Symlinks, and Optional DuckDB Native Loader:** Local `dbPath` / `sqliteDbPath` paths, WAL/SHM/TMP sidecar files, NDJSON input streams, and lazy native/built-in module loaders (`node:sqlite` via `src/core/sqlite-builtin.ts` and optional `@duckdb/node-api`) cross local filesystem and native-binding boundaries.

### Attacker Capabilities

- **Adversarial Rule Author:** Supplies ReDoS regexes (nested unbounded/bounded quantifiers, ambiguous alternations, deep group nesting, oversized patterns, uncollapsed wildcards, or PCRE/RE2/Lucene incompatibilities), YAML alias bombs, oversized YAML payloads, prototype-pollution keys (`__proto__`, `constructor`, `prototype`), multi-document YAML streams, stateful `correlation:` blocks, deeply nested conditions, or SQL/DSL/SPL/KQL/AQL injection payloads in field names, table/index names, or scalar values.
- **Malicious Telemetry Producer:** Supplies prototype-pollution keys inside OCSF events or `unmapped_attrs` JSON, crafted numeric/string coercion edge cases, or un-allowlisted attributes attempting to bypass `SigmaSchemaRegistry` scoping.
- **Local Filesystem / Runtime Adversary:** Plants symlinks or non-regular files at database targets, ancestor directories, or sidecar files (`-wal`, `-shm`, `-journal`, `.wal`, `.tmp`), attempts DuckDB external filesystem/network access or extension autoloading, or attempts unauthorized outbound WAN egress during offline execution or test runs.

### In-Scope vs. Out-of-Scope

- **In Scope:** Single-event YAML/AST/condition/regex/CIDR compiler hardening, prototype-pollution and unmapped-attribute allowlist enforcement, strictly `?`-bound SQL and scriptless OpenSearch DSL emission, `6`-dialect query escaping (`sqlite`, `duckdb`, `opensearch_dsl`, `splunk_spl`, `sentinel_kql`, `qradar_aql`), `SqliteSigmaEngine` & `DuckDbSigmaEngine` local filesystem/symlink/memory-limit/external-access isolation, lazy `node:sqlite` and optional `@duckdb/node-api` loading, structured `SigmaError` fail-closed diagnostics, and `0.0 B` default WAN egress / permissive non-PRC supply-chain hygiene.
- **Out of Scope (Host / Infrastructure Responsibility):** Compromise of the host OS kernel, root/`uid` permissions, or container sandbox; network TLS, authentication, RBAC, and cluster authorization on external OpenSearch, Splunk, Microsoft Sentinel, or IBM QRadar backends; and external multi-event correlation engines or downstream alert-triage and false-positive suppression layers built outside `@j-tech-sa/sigma`.

### Core Security Invariants & Mitigations

| Security Control Domain | Enforced Invariants & Implementation Controls | Fail-Closed Error Code(s) |
| :--- | :--- | :--- |
| **YAML Bomb & Prototype-Pollution Defense** | `parseYamlDocuments()` (`src/core/schema.ts`) enforces `MAX_SIGMA_YAML_BYTES = 262144` (`262_144`), caps YAML alias expansion at `MAX_SIGMA_YAML_ALIAS_COUNT = 50` in both `YAML.parseAllDocuments` and `doc.toJS()`, recursively blocks `__proto__`, `constructor`, and `prototype` in AST nodes (`assertSafeYamlAst`) and JS objects (`assertNoUnsafeJsKeys`), and validates via JIT-less `zod` (`z.config({ jitless: true })`). | `ERR_SIGMA_YAML_TOO_LARGE`, `ERR_SIGMA_YAML_PARSE`, `ERR_SIGMA_UNSAFE_KEY`, `ERR_SIGMA_SCHEMA_VALIDATION` |
| **Single-Event Scope & Condition Nesting Guard** | Rejects multi-document YAML streams and `correlation:` blocks cleanly (`compileSigmaRule()`); `parseCondition()` (`src/core/condition-parser.ts`) caps recursive `not` and parenthesized nesting at `MAX_CONDITION_DEPTH = 64`. | `ERR_SIGMA_MULTI_DOC`, `ERR_SIGMA_CORRELATION_RULE`, `ERR_SIGMA_CONDITION_SYNTAX` |
| **ReDoS, Wildcard & Regex Engine Bounds** | Single-source Thompson NFA / Pike VM (mandatory-prefix `stripAstCaptures()` elision, full-unit `epsT1`/`epsT2` `runFullLoop()` fastpath, `bestEnd >= 0` & `MAX_DEAD_TRACE_ENTRIES = 32_768` dead-trace bounds, pre-allocated `simpleEpsCache`/`simpleEpsGen`, `/g`/`/y` `shiftAnd`/`dfaRunner.hasMatch` + capture-free `findMatchEndOnly()` preserving exact `ECMA-262` `lastIndex` parity, finite-length `.exec()` windowing) / dense & `512 KiB` sparse (`dfa-cache.ts`) Lazy-DFA / non-lazy `Shift-And` regex safety analyzer (`src/core/regex/*`, `src/core/modifiers/regex-api.ts`, `src/core/opensearch-dsl/regex-translate.ts`) enforces `MAX_SIGMA_REGEX_PATTERN_LENGTH = 1000` (on both raw/normalized JS and translated Lucene output with `skipMaxLengthCheck` parity up to `6_000` for expanded `(?:`), `MAX_REGEX_GROUP_DEPTH = 16`, `MAX_SIGMA_CAPTURE_GROUPS = 16`, `MAX_RUNTIME_CAPTURE_GROUPS = 32`, `MAX_SINGLE_BOUNDED_REPEAT = 256`, `MAX_NESTED_BOUNDED_REPETITIONS = 256`, `MAX_BOUNDED_REPEAT_MAX = 320`, `cur.min <= 2_048` on unbounded `{min,}`, uniform `MAX_SIGMA_EXPANDED_ATOMS = 512` across `'sigma'` & `'runtime'` (exempting non-lazy capture-free pure single-class unbounded `{m,} <= 2_048` via `Shift-And`), V8 syntax-checked `/u`/`/v` fail-closed rejection (preserving `SyntaxError` on malformed `/u` and `'runtime'` `(?i)`) + `'sigma'` `\p{...}`/`\pL` Unicode property escape rejection, `MAX_DAG_TRANSITION_OPS = 12_000`, `MAX_DFA_CELLS_WORK_BUDGET = 16_384` (`MIN_MINT_CLASS_GUARD = 32`, `MIN_SPAN_GUARD = 64`), **fused-AST compiled-bytecode Pike VM work bounds** (`MAX_CAPTURE_WORK_BUDGET = 2_600`, `MIN_CAPTURE_GUARD = 0`, `CAPTURE_WORK_BASE_WEIGHT = 4`, `MAX_CAPTURE_EFFECTIVE_SPAN = 328`, `MAX_RUNTIME_DFS_OPS = 80`, `MAX_PIKE_PROGRAM_INSTS = 1_200`, `MAX_PIKE_SPLIT_JMP_OPS = 400`), `MIN_SIPSER_REPEAT_GUARD = 12` (with `!qj.hasUnbounded` single-char absorption guard), boolean capture stripping in `compileJsRegExp()` (`stripCapturingGroupsToNonCapturing()`, `100 KB <= 50 ms` boolean SLA) vs floor-guarded `O(N)` `ECMA-262` `LinearRegExp`, and adjacent overlapping unbounded quantifier detection; `evaluateOpenSearchDslOnEvent()` collapses consecutive `*` wildcards to prevent quadratic wildcard backtracking; RE2 and Lucene compatibility guards rewrite `(?<name>...)` -> `(` and `(` -> `(?:` and reject unsupported constructs including `\b` / `\B` word boundaries and mid-pattern `(?i:...)` in `opensearch_dsl`. | `ERR_SIGMA_REGEX_REDOS_REJECTED`, `ERR_SIGMA_REGEX_UNSUPPORTED_RE2`, `ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE` |
| **Identifier Allowlisting & Own-Property Lookups** | `assertSafeSqlIdentifier()`, `assertSafeUnmappedKey()`, and `SigmaSchemaRegistry` block unsafe SQL/field/unmapped identifiers (`allowArbitraryUnmappedKeys` defaults to `false` fail-closed); `InMemoryOpenSearchDslEngine` (`readDslEventField`, `readUnmappedBag`) and `enrichOcsfEventExtendedFields()` use own-property `Object.prototype.hasOwnProperty.call` checks while rejecting `__proto__`, `constructor`, and `prototype` path segments. | `ERR_SIGMA_INVALID_SQL_IDENTIFIER`, `ERR_SIGMA_DISALLOWED_FIELD`, `ERR_SIGMA_UNMAPPED_FIELD` |
| **Multi-Dialect Query & CIDR Escaping** | Emits strictly `?`-bound SQL (`sqlite`, `duckdb`) and strictly scriptless OpenSearch Query DSL JSON (`0` Painless scripts); `splunk_spl` emits single-level literal `\` in `like()` with `match()` fallback for literal `%`/`_` (and `escapeSplString` on string literals); `qradar_aql` escapes `'`, routes `%`/`_`-literal wildcards away from `ILIKE` to `MATCHES`/`IMATCHES`, and validates anchoring; `sentinel_kql` escapes string and regex literals and checks RE2 safety; `matchIpCidr()` / `compileCidrPredicate()` strictly validate IPv4/IPv6 CIDR masks. | `ERR_SIGMA_UNSUPPORTED_DSL_NODE`, `ERR_SIGMA_INVALID_CIDR`, `ERR_SIGMA_PLUGIN_INVALID` |
| **SQLite Filesystem & Lazy Loader Isolation** | `SqliteSigmaEngine` requires explicit `allowInMemory: true` opt-in when `/^:memory:$/i` `dbPath` is passed; `assertSafeSqliteFilePath()` (`src/core/fs-safety.ts`) rejects `:memory:`/`file:`/null-byte paths, walks all ancestor directories against symlinks, creates directories `0o700`, and blocks symlinks or non-regular files on the DB path and `-wal` / `-shm` / `-journal` sidecars; chunked `StringDecoder` NDJSON streaming (`streamNdjsonLines`) aborts immediately with `ERR_CLI_IO` on lines exceeding `MAX_NDJSON_LINE_CHARS = 4 MiB` (`4,194,304` chars) and wraps FS/stream errors while preserving callback/DB errors; `src/core/sqlite-builtin.ts` lazy-loads `node:sqlite` via `process.getBuiltinModule('node:sqlite')` with zero import-time warnings. | `ERR_SIGMA_IN_MEMORY_REQUIRES_OPT_IN`, `ERR_SIGMA_INVALID_DB_PATH`, `ERR_SIGMA_PARENT_SYMLINK`, `ERR_SIGMA_DB_SYMLINK`, `ERR_SIGMA_SQLITE_UNAVAILABLE`, `ERR_CLI_IO` |
| **DuckDB Lockdown & Symlink Isolation** | `DuckDbSigmaEngine.create()` runs `SET enable_external_access = false`, disables extension autoload/autoinstall/community extensions, caps memory (`memoryLimit: '256MB'` default), requires `allowInMemory: true` when passing `/^:memory:$/i`, walks full ancestor directories (`assertSafeDuckDbFilePath`) and checks `.wal`/`.tmp` sidecars on `create()`, enforces `MAX_NDJSON_LINE_CHARS = 4 MiB` streaming `ERR_CLI_IO` limits, keeps `close()` idempotent (`private closed = false`), and validates SQLite source files, sidecars (`assertSafeSqliteFilePath(..., { mustExist: true })`), and `sqlite_master` table presence in `loadFromSqlite()`. | `ERR_DUCKDB_PATH_INVALID`, `ERR_DUCKDB_PARENT_SYMLINK`, `ERR_DUCKDB_DB_SYMLINK`, `ERR_DUCKDB_INVALID_MEMORY_LIMIT`, `ERR_SIGMA_SOURCE_TABLE_NOT_FOUND`, `ERR_SIGMA_DUCKDB_UNAVAILABLE`, `ERR_CLI_IO` |
| **Structured Error Contract & Zero-WAN Guard** | `SigmaError` exports `56` canonical `SIGMA_ERROR_CODES` (`ERR_SIGMA_*`, `ERR_DUCKDB_*`, `ERR_CLI_*`); test suites run under `scripts/wan-egress-guard.mjs`, intercepting `12` network/DNS/fetch/WebSocket surfaces (`net.Socket.connect`, `tls.connect`, `http.request`, `http.get`, `https.request`, `https.get`, `http2.connect`, `dgram.createSocket`, `dns.*`, `dns.promises.*`, `globalThis.fetch`, `globalThis.WebSocket`) to enforce `0.0 B` WAN egress. | `ERR_WAN_EGRESS_NONZERO` |
