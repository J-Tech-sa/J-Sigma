# Deployment and CLI Guide

This guide covers offline installation, air-gapped `.tarballs/` distribution, `--omit=optional` SQLite-only sizing, Node.js runtime prerequisites, engine tuning, SemVer stability guarantees, and full `j-sigma` CLI operation for **`J-Sigma`** (`@j-tech-sa/sigma`).

---

## Contents

- [Runtime Prerequisites and Optional Dependencies](#runtime-prerequisites-and-optional-dependencies)
- [Offline and Locked Installation](#offline-and-locked-installation)
  - [SQLite-Only Deployment Without Optional DuckDB](#sqlite-only-deployment-without-optional-duckdb)
  - [Offline `.tarballs/` Air-Gap Install](#offline-tarballs-air-gap-install)
- [Engine Sizing and Persistent Storage](#engine-sizing-and-persistent-storage)
  - [SQLite Engine (`SqliteSigmaEngine`)](#sqlite-engine-sqlitesigmaengine)
  - [DuckDB Engine (`DuckDbSigmaEngine`)](#duckdb-engine-duckdbsigmaengine)
- [j-sigma CLI Reference](#j-sigma-cli-reference)
  - [CLI Pipeline Examples](#cli-pipeline-examples)
- [Production OpenSearch Cluster Integration](#production-opensearch-cluster-integration)
- [Air-Gapped CI and Verification Sequence](#air-gapped-ci-and-verification-sequence)
- [SemVer and Stability Policy](#semver-and-stability-policy)

---

## Runtime Prerequisites and Optional Dependencies

| Requirement | Supported Range | Purpose |
| :--- | :--- | :--- |
| **Node.js** | `>= 22.18.0` (tested on Node `22` and `24`) | Built-in `node:sqlite`, native TypeScript/ESM execution (`@j-tech-sa/sigma/compiler` also runs in pure edge/browser/QuickJS workers with `0` `node:*`, `0` `Buffer`, `0` `process`) |
| **pnpm** | `>= 10.0.0` (CI uses `11.9.0`) | Locked workspace builds and tarball verification |
| **`yaml` and `zod`** | `yaml@2.9.1` (`ISC`), `zod@^4.0.0` (`MIT`) | Only required runtime dependencies |
| **`@duckdb/node-api`** | `2.0.1-r.1` (`MIT`, optional) | Analytical acceleration engine (`@j-tech-sa/sigma/duckdb`) |

---

## Offline and Locked Installation

Always install with `--frozen-lockfile --ignore-scripts` in sovereign or air-gapped environments:

```bash
# Full install (includes optional @duckdb/node-api native bindings)
pnpm install --frozen-lockfile --ignore-scripts
pnpm build

# Minimal install without DuckDB using pnpm (SQLite + OpenSearch DSL + SIEM plugins only)
pnpm install --frozen-lockfile --no-optional --ignore-scripts
pnpm build

# Minimal consumer install without DuckDB using npm
npm install --omit=optional --ignore-scripts @j-tech-sa/sigma
```

### SQLite-Only Deployment Without Optional DuckDB

For resource-constrained endpoints or environments that do not need native DuckDB bindings, install with `npm install --omit=optional --ignore-scripts @j-tech-sa/sigma` (or `pnpm install --frozen-lockfile --no-optional --ignore-scripts`):

- **Measured Footprint Savings (Sealed Suite 4):** Omitting `@duckdb/node-api` reduces peak RSS by **`43.12%`** (`140.27 -> 79.78 MiB`, saving `61,940 KiB`) and lowers isolated process cold-start `p50` latency from `183.51 ms` to `105.15 ms` (`benchmarks/results/suite4-adversarial-portability.json`).
- **Fail-Closed DuckDB Guard:** All core compilers (including the zero-`node:*` `@j-tech-sa/sigma/compiler` edge subpath), built-in dialect plugins (`splunk_spl`, `sentinel_kql`, `qradar_aql`), `SqliteSigmaEngine`, and `InMemoryOpenSearchDslEngine` remain `100%` operational. Calling `DuckDbSigmaEngine.create()` fails closed cleanly with `ERR_SIGMA_DUCKDB_UNAVAILABLE`.

### Offline `.tarballs/` Air-Gap Install

`pnpm pack:release` (`scripts/pack-release.mjs`) builds a deterministic release archive inside `.tarballs/`, validates zero leaked sourcemaps/`.map`/tests/`src/`, verifies `dist/src/core/cli-bin.js` permissions (`0755`) and canonical Apache-2.0 `LICENSE` SHA-256, and executes clean-room offline smoke tests (both full and `--no-optional`):

```bash
# 1. Build and emit deterministic .tarballs/ artifact + manifest
pnpm pack:release

# 2. Verify SHA-256 digest against .tarballs/manifest.json before air-gap transfer
sha256sum .tarballs/j-tech-sa-sigma-1.1.0.tgz
node -e "const m=JSON.parse(require('node:fs').readFileSync('.tarballs/manifest.json','utf8')); console.log(m.filename, m.sizeBytes, m.sha256);"
```

Install the verified `.tgz` into an air-gapped consumer workspace without network access:

- **With `npm` (single-archive offline install):**

```bash
# Full offline install from local .tarballs/ archive
npm install --offline --ignore-scripts ./.tarballs/j-tech-sa-sigma-1.1.0.tgz

# SQLite-only offline install (omitting optional @duckdb/node-api)
npm install --offline --omit=optional --ignore-scripts ./.tarballs/j-tech-sa-sigma-1.1.0.tgz
```

- **With `pnpm` (isolated offline store + pinned `pnpm-workspace.yaml` overrides):**

```yaml
packages:
  - "."
nodeLinker: isolated
blockExoticSubdeps: true
minimumReleaseAge: 0
overrides:
  "@j-tech-sa/sigma": "file:./.tarballs/j-tech-sa-sigma-1.1.0.tgz"
  "yaml": "2.9.1"
  "zod": "4.6.7"
  "@duckdb/node-api": "2.0.1-r.1"
  "@types/node": "22.20.8"
  "typescript": "5.9.3"
```

```bash
# Install using a pre-populated local pnpm content-addressable store
pnpm install --offline --ignore-scripts --store-dir <store>

# Or SQLite-only offline install omitting @duckdb/node-api
pnpm install --offline --ignore-scripts --no-optional --store-dir <store>
```

---

## Engine Sizing and Persistent Storage

### SQLite Engine (`SqliteSigmaEngine`)

- **Persistent WAL Path:** Supply a standard file path (never `file:` URI or `mode=memory`). `SqliteSigmaEngine` configures `PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;` automatically.
- **In-Memory Mode:** Omitting `dbPath` defaults to an ephemeral `:memory:` database; passing explicit `dbPath: ':memory:'` (matched case-insensitively via `/^:memory:$/i`) requires `allowInMemory: true` (`ERR_SIGMA_IN_MEMORY_REQUIRES_OPT_IN` otherwise).
- **Streaming Ingest, Opt-In Indexes & Rolling Retention:** `loadFromNdjson()` and `loadFromNdjsonStream()` process NDJSON in bounded `4096`-row chunks (`DEFAULT_STREAM_BATCH_SIZE = 4096`, `64 KiB` read buffer via chunked `StringDecoder`, aborting immediately with `ERR_CLI_IO` when any single newline-free line exceeds `MAX_NDJSON_LINE_CHARS = 4 MiB` and wrapping FS/stream errors cleanly; configurable `batchSize` clamped to `64..16384` on `loadFromNdjsonStream()`). `SqliteSigmaEngine.pruneRollingWindow(options)` and `loadFromNdjsonStream(path, { rollingWindow })` prune aged or excess rows transactionally (`maxAgeSeconds`, `maxRows`, `referenceTimeIso`) matching DuckDB semantics, and `SigmaSchemaRegistry.buildCreateIndexesSql('sqlite', tableName)` generates opt-in `CREATE INDEX IF NOT EXISTS` statements for `(logsource_product, logsource_category)`, `class_uid`, and `time`.

### DuckDB Engine (`DuckDbSigmaEngine`)

- **Memory Cap & In-Memory Opt-In:** Defaults to `memoryLimit: '256MB'`. Override via `DuckDbSigmaEngineOptions` (`<number>(B|KB|MB|GB|KiB|MiB|GiB)`). Explicit `/^:memory:$/i` `dbPath` values require `allowInMemory: true` (`ERR_SIGMA_IN_MEMORY_REQUIRES_OPT_IN`), and `close()` is idempotent.
- **Symlink Hardening & SQLite Bridge:** Persistent `dbPath` values validate every ancestor directory outside the OS temporary root and reject symbolic links (`ERR_DUCKDB_PARENT_SYMLINK`, `ERR_DUCKDB_DB_SYMLINK`). `loadFromSqlite()` validates SQLite files/sidecars and fails closed with `ERR_SIGMA_SOURCE_TABLE_NOT_FOUND` if `sourceTable` does not exist in `sqlite_master` (returning `0` when the table exists and is empty).
- **Streaming Ingest, Opt-In Indexes & Rolling-Window Pruning:** `loadFromNdjsonStream()` and `pruneRollingWindow()` ingest NDJSON in bounded chunks via chunked `StringDecoder` + `DuckDBAppender` (aborting immediately with `ERR_CLI_IO` on lines exceeding `MAX_NDJSON_LINE_CHARS = 4 MiB` and wrapping FS/stream errors) and prune old or excess rows (`maxAgeSeconds`, `maxRows`, `referenceTimeIso`) transactionally, and `SigmaSchemaRegistry.buildCreateIndexesSql('duckdb', tableName)` generates opt-in `CREATE INDEX IF NOT EXISTS` DDL.
- **Adaptive Concurrency:** Datasets below `50,000` events run single-threaded (`SET threads = 1`) to avoid synchronization overhead; datasets at or above `50,000` events activate a bounded connection pool (up to `4` connections with `preserve_insertion_order = false`).

---

## j-sigma CLI Reference

Run via `node dist/src/core/cli-bin.js <command>` (or `j-sigma <command>` when linked via `bin`; programmatic callers can import `runSigmaCli` from `@j-tech-sa/sigma`).

**Global Flags:** `-h` / `--help` prints full CLI usage and exits `0`; `-v` / `-V` / `--version` prints the package version (`1.1.0`) and exits `0` (trailing arguments after global flags fail closed with `ERR_CLI_ARGS`, exit `2`). Both `compile` and `explain` enforce strict mutual exclusion between `--rule` and `--stdin` (`ERR_CLI_ARGS`, exit `2`), and `eval` / `parity-check` stream `--events` NDJSON line-by-line across all `3` engines (including `InMemoryOpenSearchDslEngine.evaluateBatchStream()`) with exact `ERR_CLI_IO` line diagnostics.

| Subcommand | Required Flags | Optional Flags | Output |
| :--- | :--- | :--- | :--- |
| `dialects` | — | `--json` | Lists core (`sqlite`, `duckdb`, `opensearch_dsl`) and plugin dialects (`splunk_spl`, `sentinel_kql`, `qradar_aql`) |
| `validate` | `--rules <file-or-dir>` | `--dialect <dialect\|all>` (single dialect or `'all'` `6` dialects; default `sqlite`), `--schema <extended\|legacy29>`, `--allow-partial`, `--strict-regex`, `--json` | Validates YAML syntax, schema compliance, and single- or multi-dialect compilation (`byDialect` summary on `all`) |
| `compile` | `--rule <file>` or `--stdin` | `[--dialect <dialect>]` (all `6` built-in dialects; default `sqlite`), `--table <name>`, `--index <name>`, `--schema <extended\|legacy29>`, `--strict-regex`, `--json` | Emits parameterized SQL, OpenSearch DSL JSON, or SPL/KQL/AQL query (`--json` includes unified `.query`, `.dialect`, `schemaProfileId`, bounded `sourceSha256`, and optional `tags`/`level` when present and `valid: true`) |
| `explain` | `--rule <file>` or `--stdin` | `[--dialect <dialect>]` (all `6` built-in dialects; default `sqlite`), `--table <name>`, `--index <name>`, `--schema <extended\|legacy29>`, `--strict-regex`, `--json` | Reports `logsource`, `referencedFields`, `paramCount`, `params`, regex compatibility `warnings`, `schemaProfileId`, bounded `sourceSha256`, optional `tags`/`level` (omitted when absent or `valid: false`), and compiled query |
| `eval` | `--rules <path>`, `--events <ndjson>` | `--engine <sqlite\|duckdb\|opensearch_dsl>` (default `sqlite`), `--schema <extended\|legacy29>`, `--strict-regex`, `--json` | Loads synthetic NDJSON OCSF events and evaluates valid rules in batch |
| `parity-check` | `--rules <file-or-dir>`, `--events <ndjson>` | `--engines sqlite,opensearch_dsl[,duckdb]` (default `sqlite,opensearch_dsl`), `--schema <extended\|legacy29>`, `--strict-regex`, `--json` | Compares match counts across local engines (`exit 1` on any mismatch) |
| `demo` | — | `--json` | Runs built-in offline synthetic Sigma compilation and evaluation demo (`0.0 B` WAN egress) |

### CLI Pipeline Examples

```bash
# Validate a directory of synthetic or BYO rules against extended OCSF + all 6 dialects (or one dialect)
node dist/src/core/cli-bin.js validate --rules ./rules --dialect all --schema extended --strict-regex --json

# Compile a single rule from stdin to Splunk SPL (defaults to sqlite if --dialect is omitted)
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

# Explain referenced columns, bind parameters, and OpenSearch DSL warnings
node dist/src/core/cli-bin.js explain --rule ./rules/proc_access.yml --dialect opensearch_dsl --strict-regex --json

# Verify 100% SQLite / OpenSearch DSL / DuckDB match parity on local NDJSON telemetry
node dist/src/core/cli-bin.js parity-check \
  --rules ./rules \
  --events ./synthetic-ocsf.jsonl \
  --engines sqlite,opensearch_dsl,duckdb \
  --json
```

---

## Production OpenSearch Cluster Integration

1. Compile rules offline with `compileSigmaRule(yaml, { targetDialect: 'opensearch_dsl', strictRegexCompatibility: false })` or `--dialect opensearch_dsl`.
2. **OpenSearch `>= 2.12` Mapping Requirement (`case_insensitive: true` & `unmapped.*`):** `opensearch_dsl` emits `"case_insensitive": true` on default case-insensitive `term`, `prefix`, `wildcard`, and `regexp` clauses, which requires **OpenSearch `>= 2.12`** and **`keyword`-mapped fields** (OpenSearch rejects `case_insensitive` on analyzed-only `text` fields without a `keyword` mapping). Index top-level OCSF fields with `keyword` / `ip` / `integer` types matching your active `SigmaSchemaProfile`, and add a `dynamic_templates` rule mapping `unmapped.*` strings as `keyword` (with an optional `.text` sub-field if full-text analysis is also needed):

```json
{
  "mappings": {
    "dynamic_templates": [
      {
        "unmapped_strings_as_keyword": {
          "path_match": "unmapped.*",
          "match_mapping_type": "string",
          "mapping": {
            "type": "keyword",
            "fields": {
              "text": {
                "type": "text"
              }
            }
          }
        }
      }
    ]
  }
}
```
3. Submit `res.compiledQueryJson` directly inside OpenSearch `_search` request bodies — zero Painless scripting permissions are required on your cluster.
4. For Splunk (`splunk_spl`), Microsoft Sentinel (`sentinel_kql`), IBM QRadar (`qradar_aql`), custom OCSF field-remapping recipes (`SigmaSchemaRegistry.extend()`), and modifier/category compatibility tables, see the [Dialect Plugins, SIEM Migration Cookbook, and Compatibility Matrix](./DIALECT-PLUGINS-AND-TROUBLESHOOTING.md).

---

## Air-Gapped CI and Verification Sequence

```bash
pnpm install --frozen-lockfile --ignore-scripts
pnpm verify:gates
pnpm typecheck
pnpm build
pnpm lint:file-sizes
pnpm test
pnpm lint:boundary
node dist/src/core/cli-bin.js demo --json
pnpm bench:verify
pnpm examples:verify
pnpm pack:release
```

All tests execute with `--import ./scripts/wan-egress-guard.mjs`, guaranteeing `0.0 B` outbound network traffic (`ERR_WAN_EGRESS_NONZERO`).

---

## SemVer and Stability Policy

`@j-tech-sa/sigma` follows [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html) across the `1.x` release line:

- **Public Package Entrypoints:** The `5` subpath exports defined in `package.json` (`.` / `@j-tech-sa/sigma`, `./core`, `./compiler`, `./dialects`, and `./duckdb`, each declaring `types`, `import`, and `default` conditions) maintain additive-only TypeScript and runtime API stability throughout `1.x`.
- **Structured Error Codes:** All `56` canonical `SIGMA_ERROR_CODES` identifiers (`ERR_SIGMA_*`, `ERR_DUCKDB_*`, `ERR_CLI_*`) and `SigmaError` / `isSigmaError()` / `extractSigmaErrorCode()` signatures remain backwards-compatible across `1.x`.
- **CLI Contract:** `j-sigma` subcommands (`dialects`, `validate`, `compile`, `explain`, `eval`, `parity-check`, `demo`), documented flag names/defaults, exit codes, and `--json` output envelopes remain stable across `1.x` minor/patch updates.
- **Runtime Baseline:** The minimum `Node.js >= 22.18.0` engine requirement (preserving lazy `node:sqlite` loading with `0 B` import-time `stderr`) is held steady across `1.x`; raising the minimum Node.js floor or introducing breaking API/CLI/error changes is reserved for major (`2.0.0`) releases.
