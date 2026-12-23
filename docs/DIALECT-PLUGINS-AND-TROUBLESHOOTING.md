# Dialect Plugins and Troubleshooting

Learn how to extend `J-Sigma`'s OCSF schema mapping, build custom `defineSigmaDialectPlugin()` / `createSqlDialectHooks()` SIEM translators, understand dialect behavior differences, and resolve all `57` runtime compiler, engine, CLI, and offline-guard error codes. See [`../examples/README.md`](../examples/README.md) and [`../examples/non-windows-and-error-handling.ts`](../examples/non-windows-and-error-handling.ts) for runnable end-to-end TypeScript examples.

---

## Contents

- [Extending OCSF Mappings Safely](#extending-ocsf-mappings-safely)
- [Authoring a Custom Dialect Plugin](#authoring-a-custom-dialect-plugin)
- [Dialect Behavior Matrix](#dialect-behavior-matrix)
- [SIEM Migration and Field-Remapping Cookbook](#siem-migration-and-field-remapping-cookbook)
  - [Side-by-Side SPL, KQL, AQL, and OpenSearch DSL Output](#side-by-side-spl-kql-aql-and-opensearch-dsl-output)
  - [Remapping OCSF Defaults to Splunk CIM and Sentinel SecurityEvent](#remapping-ocsf-defaults-to-splunk-cim-and-sentinel-securityevent)
  - [Copy-Paste GitHub Actions CI Validation and Parity Workflow](#copy-paste-github-actions-ci-validation-and-parity-workflow)
- [Sigma Specification Compatibility Matrix](#sigma-specification-compatibility-matrix)
  - [Supported Sigma Field Modifiers (23)](#supported-sigma-field-modifiers-23)
  - [Windows Subcategory Event-Code Normalization (17 Rules)](#windows-subcategory-event-code-normalization-17-rules)
  - [Verified SigmaHQ Coverage and Exact 0.28% Fail-Closed Exclusions](#verified-sigmahq-coverage-and-exact-028-fail-closed-exclusions)
- [Error Code Reference and Troubleshooting](#error-code-reference-and-troubleshooting)
  - [Structured Error Helpers](#structured-error-helpers)
  - [YAML and Schema Validation](#yaml-and-schema-validation)
  - [Condition AST and Selections](#condition-ast-and-selections)
  - [Modifiers, Regex, and CIDR](#modifiers-regex-and-cidr)
  - [OCSF Schema Registry and Dialect Plugins](#ocsf-schema-registry-and-dialect-plugins)
  - [Local Evaluators, Filesystem Guards, and Retention](#local-evaluators-filesystem-guards-and-retention)
  - [CLI and Offline WAN Guard](#cli-and-offline-wan-guard)

---

## Extending OCSF Mappings Safely

Never allow arbitrary unvalidated field names directly into SQL column interpolation. Instead, extend `SigmaSchemaRegistry`:

```typescript
import {
  compileSigmaRule,
  createDefaultSchemaRegistry,
  SqliteSigmaEngine,
} from '@j-tech-sa/sigma';

const orgRegistry = createDefaultSchemaRegistry().extend({
  id: 'bank-soc-ocsf-v1',
  description: 'Organization OCSF profile with explicit cloud and PAM columns',
  extraColumns: [
    { name: 'cloud_account_id', type: 'string' },
    { name: 'pam_session_risk', type: 'integer' },
  ],
  fieldMappings: {
    AccountId: 'cloud_account_id',
    PamRiskScore: 'pam_session_risk',
    VaultSafe: 'unmapped.VaultSafe',
  },
  unmappedFields: ['CyberArkAction', 'SwiftTerminalId'],
  allowArbitraryUnmappedKeys: false,
});

const yaml = `
title: High Risk PAM Session
id: custom-schema-001
logsource:
  product: custom
detection:
  sel:
    PamRiskScore|gte: 80
    VaultSafe: 'Tier0-Prod'
  condition: sel
`;

const compiled = compileSigmaRule(yaml, {
  targetDialect: 'sqlite',
  schemaRegistry: orgRegistry,
});

const engine = new SqliteSigmaEngine({
  allowInMemory: true,
  dbPath: ':memory:',
  schemaRegistry: orgRegistry,
});
```

Every `extraColumns` entry and `fieldMappings` target passes `assertSafeSchemaIdentifier()` / `assertSafeUnmappedKey()` before any SQL is generated, `allowArbitraryUnmappedKeys: false` keeps undeclared fields fail-closed (`ERR_SIGMA_UNMAPPED_FIELD`), and `orgRegistry.buildCreateIndexesSql('sqlite', 'ocsf_events')` generates opt-in `CREATE INDEX IF NOT EXISTS` statements for `(logsource_product, logsource_category)`, `class_uid`, and `time`. For a runnable multi-platform example covering Linux `auditd`, AWS CloudTrail, and Kubernetes Audit extensions, see [`../examples/non-windows-and-error-handling.ts`](../examples/non-windows-and-error-handling.ts).

---

## Authoring a Custom Dialect Plugin

Import `defineSigmaDialectPlugin`, `createSqlDialectHooks`, `compileRuleToDialectQuery`, and `compileSigmaRuleWithPlugin` from `@j-tech-sa/sigma/dialects` (or `@j-tech-sa/sigma/compiler` in pure edge/browser environments) to target proprietary or domain-specific query languages in `<= 25` lines of SQL plugin code (see [`../examples/custom-dialect-plugin.ts`](../examples/custom-dialect-plugin.ts) and [`../examples/README.md`](../examples/README.md)):

```typescript
import { compileSigma } from '@j-tech-sa/sigma/compiler';
import {
  compileRuleToDialectQuery,
  createSqlDialectHooks,
  defineSigmaDialectPlugin,
} from '@j-tech-sa/sigma/dialects';

export const acmeSqlPlugin = defineSigmaDialectPlugin({
  id: 'acme_sql',
  displayName: 'Acme Telemetry SQL',
  queryLanguage: 'SQL',
  compileDetectionRule(ctx) {
    const hooks = createSqlDialectHooks({
      formatField: (t) => (t.unmappedKey ? `json_str(unmapped_attrs, '${t.unmappedKey}')` : t.column),
    });
    const compiled = compileRuleToDialectQuery(ctx, hooks);
    const clauses = [...compiled.logsourceClauses, compiled.conditionClause].filter(Boolean);
    return {
      query: `SELECT * FROM ${ctx.tableName}${clauses.length ? ` WHERE ${clauses.join(' AND ')}` : ''}`,
      params: compiled.params,
      referencedFields: compiled.referencedFields,
    };
  },
});

const out = compileSigma(
  `title: Sample\nlogsource:\n  product: linux\ndetection:\n  sel:\n    CommandLine|contains: curl\n  condition: sel\n`,
  { targetDialect: acmeSqlPlugin },
);
```

`createSqlDialectHooks()` accepts `placeholder`, `formatField`, `ilikeOperator`, `likeEscapeClause`, `caseInsensitiveEquals`, `renderCidr`, `renderRegex`, and partial `overrides` for non-standard SQL engines, while `compileRuleToDialectQuery()` automatically handles condition AST precedence, negation, `1|all|N of ...` quantifiers, `base64`/`base64offset`/`utf16*`, `windash`, and `all` modifier lists. Use `compileSigma()` to compile uniformly across all `6` built-in dialects or any custom `SigmaDialectPlugin`.

---

## Dialect Behavior Matrix

| Feature | `sqlite` | `duckdb` | `opensearch_dsl` | `splunk_spl` | `sentinel_kql` | `qradar_aql` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Parameterized Bindings (`params`)** | `?` | `?` | Query DSL JSON | Escaped SPL literals (metadata-only `params`) | Escaped KQL literals (metadata-only `params`) | Escaped AQL literals (metadata-only `params`) |
| **Word-Boundary `\b` / `\B` Regex** | Supported (RE2) | Supported (RE2) | Rejected (`ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE`) | Escaped regex | Supported (RE2) | Escaped regex |
| **Case-Sensitive Matching (`\|cased`)** | `=` / `INSTR(col, ?) > 0` (`\|contains\|cased`) / `GLOB` / `regexp()` | `=` / `LIKE ... ESCAPE '\\'` / `regexp_matches()` | `case_insensitive: false` on `term` / `prefix` / `wildcard` / `regexp` (`.keyword` for IP fallback) | `=` / `like(field, ...)` (single-level literal `\`) / `match()` (`match()` fallback when literal `%`/`_` appear or explicit `\|re`) | `==` / `contains_cs` / `startswith_cs` / `endswith_cs` / `matches regex` | `=` / `LIKE` / `MATCHES` (`MATCHES` fallback when `%`/`_` literals appear or explicit `\|re`) |
| **Extended `unmapped_attrs` Lookup** | `json_extract` | `json_extract_string` | `unmapped.<Key>` | `unmapped.<Key>` | `parse_json(unmapped_attrs)["<Key>"]` | `"unmapped_attrs.<Key>"` |

> **Metadata-Only `params` on SIEM Plugins:** Core SQL targets (`sqlite`, `duckdb`) emit `?` placeholders bound separately from `params`, whereas built-in SIEM plugin dialects (`splunk_spl`, `sentinel_kql`, `qradar_aql`) emit self-contained queries with escaped inline literals and return `params` purely as inspection/audit metadata.

---

## SIEM Migration and Field-Remapping Cookbook

By default, built-in `J-Sigma` dialects target normalized OCSF columns (`ocsf-extended-v1`). The recipes below show exact multi-dialect output for one rule, how to remap fields onto vendor SIEM schemas (`Splunk CIM` and `Microsoft Sentinel` `SecurityEvent`), and how to enforce offline validation and parity in CI.

### Side-by-Side SPL, KQL, AQL, and OpenSearch DSL Output

Given one single-event Windows `process_creation` rule:

```yaml
title: Synthetic Encoded PowerShell Execution
id: cookbook-ps-001
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    Image|endswith: "\\powershell.exe"
    CommandLine|contains: "-EncodedCommand"
    DestinationPort|gte: 443
  condition: sel
```

`J-Sigma` (`@j-tech-sa/sigma`) emits the following escaped/parameterized outputs across all `4` downstream SIEM/search targets:

- **Splunk SPL (`splunk_spl`):**

```text
index="ocsf_events" | where logsource_product="windows" AND logsource_category="process_creation" AND (like(lower(process_name), lower("%\\powershell.exe")) AND like(lower(process_cmd_line), lower("%-EncodedCommand%")) AND dst_port>=443)
```

- **Microsoft Sentinel KQL (`sentinel_kql`):**

```text
ocsf_events
| where logsource_product == "windows" and logsource_category == "process_creation" and (process_name endswith "\\powershell.exe" and process_cmd_line contains "-EncodedCommand" and dst_port >= 443)
```

- **IBM QRadar AQL (`qradar_aql`):**

```sql
SELECT * FROM ocsf_events WHERE logsource_product = 'windows' AND logsource_category = 'process_creation' AND (process_name ILIKE '%\powershell.exe' AND process_cmd_line ILIKE '%-EncodedCommand%' AND dst_port >= 443)
```

- **OpenSearch Query DSL (`opensearch_dsl`, scriptless):**

```json
{
  "bool": {
    "must": [
      {
        "term": {
          "logsource_product": {
            "value": "windows",
            "case_insensitive": false
          }
        }
      },
      {
        "term": {
          "logsource_category": {
            "value": "process_creation",
            "case_insensitive": false
          }
        }
      },
      {
        "bool": {
          "must": [
            {
              "wildcard": {
                "process_name": {
                  "value": "*\\\\powershell.exe",
                  "case_insensitive": true
                }
              }
            },
            {
              "wildcard": {
                "process_cmd_line": {
                  "value": "*-EncodedCommand*",
                  "case_insensitive": true
                }
              }
            },
            {
              "range": {
                "dst_port": {
                  "gte": 443
                }
              }
            }
          ]
        }
      }
    ]
  }
}
```

### Remapping OCSF Defaults to Splunk CIM and Sentinel SecurityEvent

Use `createDefaultSchemaRegistry().extend(...)` to remap Sigma field names onto organization-specific SIEM schemas while preserving `allowArbitraryUnmappedKeys: false` and SQL identifier safety (`assertSafeSchemaIdentifier()`):

```typescript
import { compileSigmaRuleWithPlugin, createDefaultSchemaRegistry } from '@j-tech-sa/sigma';
import { kqlDialectPlugin, splunkSplDialectPlugin } from '@j-tech-sa/sigma/dialects';

const sampleYaml = `
title: Remapped Suspicious Shell Execution
id: cookbook-remap-001
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    Image|endswith: '\\powershell.exe'
    CommandLine|contains: '-EncodedCommand'
    ParentImage|endswith: '\\cmd.exe'
    User: 'SYNTHETIC\\analyst'
  condition: sel
`;

// 1. Remap Sigma fields to Splunk CIM Endpoint.Processes field names
const splunkCimRegistry = createDefaultSchemaRegistry().extend({
  id: 'splunk-cim-endpoint-v1',
  extraColumns: [
    { name: 'process_path', type: 'string' },
    { name: 'process', type: 'string' },
    { name: 'parent_process_path', type: 'string' },
    { name: 'user', type: 'string' },
  ],
  fieldMappings: {
    Image: 'process_path',
    CommandLine: 'process',
    ParentImage: 'parent_process_path',
    User: 'user',
  },
  keywordSearchColumns: ['process', 'process_path'],
  omitLogsourcePredicates: true,
  allowArbitraryUnmappedKeys: false,
});

const cimSpl = compileSigmaRuleWithPlugin(sampleYaml, splunkSplDialectPlugin, {
  schemaRegistry: splunkCimRegistry,
  indexName: 'endpoint_cim',
});

// 2. Remap Sigma fields to Microsoft Sentinel SecurityEvent columns
const sentinelSecurityRegistry = createDefaultSchemaRegistry().extend({
  id: 'sentinel-securityevent-v1',
  extraColumns: [
    { name: 'EventID', type: 'integer' },
    { name: 'NewProcessName', type: 'string' },
    { name: 'CommandLine', type: 'string' },
    { name: 'ParentProcessName', type: 'string' },
    { name: 'SubjectUserName', type: 'string' },
  ],
  fieldMappings: {
    Image: 'NewProcessName',
    CommandLine: 'CommandLine',
    ParentImage: 'ParentProcessName',
    User: 'SubjectUserName',
  },
  logsourceColumns: { product: null, category: null, eventCode: 'EventID' },
  keywordSearchColumns: ['CommandLine', 'NewProcessName'],
  allowArbitraryUnmappedKeys: false,
});

const sentinelKql = compileSigmaRuleWithPlugin(sampleYaml, kqlDialectPlugin, {
  schemaRegistry: sentinelSecurityRegistry,
  tableName: 'SecurityEvent',
});

console.log({ cimSpl: cimSpl.query, sentinelKql: sentinelKql.query });
```

> **Customizing `logsource` & Keyword Scoping:** By default, `J-Sigma` emits `logsource_product`, `logsource_category`, and `event_code` predicates and searches `['raw_message', 'event_data']` for fieldless keywords. Use `omitLogsourcePredicates: true` when an index already scopes events (as in `splunkCimRegistry` above), use `logsourceColumns` (`product`, `category`, `eventCode`) to suppress individual dimensions with `null` or remap `eventCode` to an integer column such as `EventID` (emitting `EventID == 10` on Windows `process_access` subcategories), and set `keywordSearchColumns` to target schema-specific text columns.

### Copy-Paste GitHub Actions CI Validation and Parity Workflow

Enforce all `6` dialects, strict RE2/Lucene regex portability (`--strict-regex`), and SQLite-vs-OpenSearch DSL parity (`parity-check`) in GitHub Actions without running install scripts, using `100%` synthetic fixtures compliant with **Saudi PDPL Article 29**:

```yaml
name: Sigma Rule Validation and Parity

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  sigma-gates:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false

      - uses: actions/setup-node@v7
        with:
          node-version: "22.18.0"

      - name: Install @j-tech-sa/sigma without lifecycle scripts
        run: npm ci --omit=optional --ignore-scripts

      - name: Validate rules across all 6 dialects with strict regex portability
        # On npm >= 12, --silent keeps stdout strictly JSON when piping npx output
        run: npx --silent --no-install j-sigma validate --rules ./rules --dialect all --strict-regex --json

      - name: Verify SQLite vs OpenSearch DSL parity on synthetic PDPL Article 29 events
        run: npx --silent --no-install j-sigma parity-check --rules ./rules --events ./fixtures/synthetic-ocsf.ndjson --engines sqlite,opensearch_dsl --json
```

---

## Sigma Specification Compatibility Matrix

### Supported Sigma Field Modifiers (23)

`J-Sigma` enforces `ALLOWED_MODIFIERS` (`23` modifiers) across all `6` built-in dialects (`sqlite`, `duckdb`, `opensearch_dsl`, `splunk_spl`, `sentinel_kql`, `qradar_aql`) and custom `defineSigmaDialectPlugin()` targets:

| Category | Modifiers | Exact Behavior & Cross-Dialect Parity Notes |
| :--- | :--- | :--- |
| **String & List Semantics (`5`)** | `contains`, `startswith`, `endswith`, `all`, `cased` | Expands Sigma `*`/`?` wildcards and `\*`/`\?`/`\\` escapes; `all` joins multi-value lists with `AND` instead of `OR`; `cased` switches case-insensitive matching to exact-case (`GLOB`/`INSTR` in SQLite, `LIKE` in DuckDB/QRadar, `*_cs` in KQL, `like()`/`match()` without `lower()`/`(?is)` in SPL, `case_insensitive: false` in OpenSearch DSL). |
| **Regex & Inline Flags (`4`)** | `re`, `i`, `m`, `s` | Compiles JavaScript `RegExp` with SIEM ReDoS and fused-AST compiled-bytecode Pike VM bounds (`1,000` length on raw/normalized JS and translated Lucene output with `skipMaxLengthCheck` up to `6_000` for expanded `(?:`, depth `16`, `16` Sigma / `32` runtime captures [`MAX_RUNTIME_CAPTURE_GROUPS = 32`], `256` single/nested bounded repetitions, `320` cumulative finite span, `cur.min <= 2_048` on `{min,}`, uniform `512` expanded atoms across `'sigma'` & `'runtime'` exempting non-lazy capture-free pure single-class `{m,} <= 2_048` via `Shift-And`, `MIN_SIPSER_REPEAT_GUARD = 12`, `MAX_DFA_CELLS_WORK_BUDGET = 16_384`, `MAX_CAPTURE_WORK_BUDGET = 2_600`, `MIN_CAPTURE_GUARD = 0`, `CAPTURE_WORK_BASE_WEIGHT = 4`, `MAX_CAPTURE_EFFECTIVE_SPAN = 328`, `MAX_RUNTIME_DFS_OPS = 80`, `MAX_PIKE_PROGRAM_INSTS = 1_200`, `MAX_PIKE_SPLIT_JMP_OPS = 400`, `MAX_DEAD_TRACE_ENTRIES = 32_768`, V8-checked `/u`/`/v` fail-closed rejection + `'sigma'` `\p{...}`/`\pL` Unicode property escape rejection, with boolean capture stripping in `compileJsRegExp()` [`100 KB <= 50 ms` boolean SLA] vs floor-guarded `O(N)` `ECMA-262` `LinearRegExp` with mandatory-prefix elision and `epsT1`/`epsT2` fastpath); supports inline `(?i)`, `(?m)`, `(?s)` and flag modifiers (`(?<name>...)` rewritten to `(` and mid-pattern `(?i:...)` rejected in Lucene); enforces RE2 rules on `duckdb`/`sentinel_kql` (`ERR_SIGMA_REGEX_UNSUPPORTED_RE2`) and Lucene DFA rules rejecting `\b`/`\B` on `opensearch_dsl` (`ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE`). |
| **Payload Encodings & Switches (`7`)** | `base64`, `base64offset`, `wide`, `utf16le`, `utf16be`, `utf16`, `windash` | `base64` encodes exact UTF-8/UTF-16LE/UTF-16BE payloads; `base64offset` computes all `3` alignment-independent Base64 slices (`ERR_SIGMA_BASE64OFFSET_EMPTY` on empty input); `wide` aliases `utf16le`; `windash` expands `-`/`/` switch prefixes across Windows dash characters (`-`, `/`, `\u2013`, `\u2014`, `\u2015`). |
| **Relational, Existence & Nulls (`6`)** | `gt`, `gte`, `lt`, `lte`, `exists`, `neq` | Coerces numeric strings on integer OCSF columns across core and plugin dialects (`dst_port >= 443`); `exists` emits `IS [NOT] NULL` / `exists`; `neq` wraps non-null predicates with null-safe `IS NULL OR NOT (...)` (preserving SQL `NULL` semantics across engines). |
| **Network CIDR (`1`)** | `cidr` | Supports full IPv4 and compressed/mapped/zone-scoped IPv6 CIDRs via `cidr_match()` (SQLite), compiled exact IPv4/IPv6 regex predicates (DuckDB), OpenSearch `term` CIDR queries + `matchIpCidr()`, `cidrmatch()` (SPL), `ipv4_is_in_range()`/`ipv6_is_in_range()` (KQL), and `INCIDR()` (QRadar AQL). |

> **Unsupported Cross-Field Modifiers:** Cross-column `|fieldref` comparisons are intentionally excluded in `1.x` single-event core and fail closed with `ERR_SIGMA_UNKNOWN_MODIFIER`.

### Windows Subcategory Event-Code Normalization (17 Rules)

When `logsource.product === 'windows'` specifies a Sysmon or PowerShell subcategory (`getWindowsSubcategoryEventCodes()`), `J-Sigma` normalizes `logsource_category` to its canonical OCSF category and scopes matching to exact Windows `event_code` values (`OR logsource_category = <rawCategory>`):

| Windows `logsource.category` | Normalized OCSF Category | OCSF `class_uid` | Enforced `event_code` Values |
| :--- | :--- | :---: | :--- |
| `ps_module` | `ps_script` | `1009` | `4103` |
| `ps_classic_start` | `ps_script` | `1009` | `400`, `403` |
| `file_delete` | `file_event` | `1001` | `23`, `26` |
| `create_stream_hash` | `file_event` | `1001` | `15` |
| `file_change` | `file_event` | `1001` | `2` |
| `file_block_executable` | `file_event` | `1001` | `27` |
| `file_block_shredding` | `file_event` | `1001` | `28` |
| `file_executable_detected` | `file_event` | `1001` | `29` |
| `create_remote_thread` | `process_creation` | `1007` | `8` |
| `process_access` | `process_creation` | `1007` | `10` |
| `process_termination` | `process_creation` | `1007` | `5`, `4689` |
| `process_tampering` | `process_creation` | `1007` | `25` |
| `driver_load` | `image_load` | `1005` | `6` |
| `registry_set` | `registry_event` | `201001` | `13`, `4657` |
| `registry_add` | `registry_event` | `201001` | `12`, `4657` |
| `registry_delete` | `registry_event` | `201001` | `12`, `4657` |
| `registry_rename` | `registry_event` | `201001` | `14` |

### Verified SigmaHQ Coverage and Exact 0.28% Fail-Closed Exclusions

Evaluated strictly offline against the pinned BYO `SigmaHQ` corpus (`commit 97a340da810a1dc0a0f937caf462c912a9923528`, `3,163` single-event YAML rules across `2,426` Windows and `737` non-Windows rules; see [`BENCHMARKS.md`](BENCHMARKS.md)):

| Corpus / Dialect Group | Compiled / Total | Coverage Rate | Exact Fail-Closed Exclusions |
| :--- | :---: | :---: | :--- |
| **`5` Core & Plugin Dialects** (`sqlite`, `duckdb`, `splunk_spl`, `sentinel_kql`, `qradar_aql`) | **`3,154 / 3,163`** | **`99.72%`** | **`9` excluded (`0.28%`):** `5` `\|fieldref` rules (`ERR_SIGMA_UNKNOWN_MODIFIER`), `3` nested-quantifier ReDoS rules (`ERR_SIGMA_REGEX_REDOS_REJECTED`), `1` oversized `> 262,144 B` driver rule (`ERR_SIGMA_YAML_TOO_LARGE`) |
| **Non-Windows Subdirectories (`11` buckets)** (`5` dialects) | **`735 / 737`** | **`99.73%`** | **`2` excluded (`0.27%`):** `2` AWS CloudTrail `\|fieldref` rules (`100%` coverage across `web`, `linux/auditd`, `cloud/azure`, `cloud/okta`, `cloud/gcp`, `application/kubernetes`, `network/zeek`, `network/dns`, `macos`, `other`) |
| **`opensearch_dsl`** (Total / Non-Windows) | **`3,149 / 3,163`** (`734 / 737`) | **`99.56%`** (`99.59%`) | Adds **`5` Lucene `\b` word-boundary exclusions** (`ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE`: `4` Windows + `1` macOS) over the `9` shared fail-closed rules |

---

## Error Code Reference and Troubleshooting

`@j-tech-sa/sigma` exports `56` canonical runtime error constants in `SIGMA_ERROR_CODES` (`45` `ERR_SIGMA_*`, `4` `ERR_DUCKDB_*`, `7` `ERR_CLI_*`), plus `ERR_WAN_EGRESS_NONZERO` enforced by [`scripts/wan-egress-guard.mjs`](../scripts/wan-egress-guard.mjs) during offline execution (`57` concrete runtime `ERR_*` codes total).

### Structured Error Helpers

- `compileSigmaRule()` and `compileSigmaRuleWithPlugin()` fail closed without throwing, returning `{ valid: false, errors: ['CODE: message'] }`; extract the typed code with `extractSigmaErrorCode(res.errors[0])`.
- Direct validators, regex guards, and local engine APIs throw `SigmaError`, which preserves the standard `CODE: message` prefix while exposing `.code`, optional `.details`, and `.cause`. Use `isSigmaError(err, code?)` to narrow caught errors safely.

```typescript
import {
  compileJsRegExp,
  compileSigmaRule,
  extractSigmaErrorCode,
  isSigmaError,
  SIGMA_ERROR_CODES,
} from '@j-tech-sa/sigma';

const compiled = compileSigmaRule(
  'title: Correlation Sample\nlogsource:\n  product: linux\ndetection:\n  sel:\n    exe: /bin/sh\n  condition: sel\ncorrelation:\n  type: event_count\n',
);
if (!compiled.valid) {
  const code = extractSigmaErrorCode(compiled.errors[0]);
  if (code === SIGMA_ERROR_CODES.ERR_SIGMA_CORRELATION_RULE) {
    console.error('Correlation blocked in single-event core:', compiled.errors[0]);
  }
}

try {
  compileJsRegExp('(a+)+$');
} catch (err: unknown) {
  if (isSigmaError(err, SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED)) {
    console.error(err.code, err.message);
  }
}
```

See [`../examples/non-windows-and-error-handling.ts`](../examples/non-windows-and-error-handling.ts) for a complete runnable demonstration.

### YAML and Schema Validation

`8` error codes covering input size, YAML syntax, prototype safety, strict `zod` AST validation, and single-event boundaries (`src/core/schema.ts`, `src/core/compiler.ts`, `src/core/dialect-plugin.ts`):

| Error Code | Root Cause | Resolution |
| :--- | :--- | :--- |
| `ERR_SIGMA_EMPTY_YAML` | Input YAML is empty, whitespace-only, non-string, or yields zero non-null documents | Pass a non-empty single-event Sigma YAML string |
| `ERR_SIGMA_YAML_TOO_LARGE` | Input YAML UTF-8 byte length exceeds `MAX_SIGMA_YAML_BYTES` (`262_144` bytes) | Split large rules or trim excessive value lists so each rule is `<= 262,144` bytes |
| `ERR_SIGMA_YAML_PARSE` | Malformed YAML syntax, duplicate keys (`uniqueKeys: true`), or YAML alias count above `MAX_SIGMA_YAML_ALIAS_COUNT` (`50`) | Fix YAML syntax/duplicate keys and keep YAML aliases `<= 50` |
| `ERR_SIGMA_YAML_ROOT` | Top-level YAML value is scalar, array, or non-mapping object | Ensure the rule root is a YAML mapping with `title`, `logsource`, and `detection` |
| `ERR_SIGMA_UNSAFE_KEY` | YAML AST or JS object contains `__proto__`, `constructor`, or `prototype` keys (or non-plain prototype) | Remove prototype-pollution keys from the YAML source or input object |
| `ERR_SIGMA_SCHEMA_VALIDATION` | `SigmaDetectionRuleSchema` (`zod`) failed (missing `title`/`logsource`/`detection.condition`, SQL syntax in `condition`, invalid identifiers, or unknown root keys) | Inspect the reported path in error details and fix the rule schema structure |
| `ERR_SIGMA_MULTI_DOC` | YAML stream contains multiple `---` documents | Split documents and compile one single-event rule per call |
| `ERR_SIGMA_CORRELATION_RULE` | Rule contains a top-level `correlation:` block | Single-event compiler excludes multi-event correlation blocks; handle correlation downstream outside core |

### Condition AST and Selections

`9` error codes covering `detection.condition` parsing, selection blocks, and `of` quantifiers (`src/core/condition-parser.ts`, `src/core/compiler.ts`, `src/core/opensearch-dsl.ts`, `src/core/dialect-plugin.ts`, `src/core/modifiers.ts`):

| Error Code | Root Cause | Resolution |
| :--- | :--- | :--- |
| `ERR_SIGMA_CONDITION_SYNTAX` | Empty condition, unexpected token/character, unmatched `)`, quantifier count `< 1`, wildcard outside `of`, or nesting above `MAX_CONDITION_DEPTH` (`64`) | Fix boolean syntax, balance parentheses, keep depth `<= 64`, and pair wildcards with `<1\|all\|N> of` |
| `ERR_SIGMA_EMPTY_JOIN` | Internal/structural join guard received zero predicate fragments (`AND`/`OR`) | Ensure every selection and value group resolves to at least one non-empty predicate |
| `ERR_SIGMA_EMPTY_SELECTION_MAP` | Selection mapping `{}` contains zero fields or fieldless modifiers | Add at least one field predicate or fieldless modifier to the selection object |
| `ERR_SIGMA_EMPTY_SELECTION_LIST` | Selection array `[]` is empty | Supply at least one keyword scalar or selection object inside the array |
| `ERR_SIGMA_EMPTY_VALUE_LIST` | Field value array (`Field: []`) is empty | Provide at least one scalar value or remove the empty field |
| `ERR_SIGMA_NULL_KEYWORD` | Keyword search list or fieldless modifier list (`\|...`) contains `null` | Remove `null` from keyword lists and check explicit fields via `Field: null` or `Field\|exists: false` |
| `ERR_SIGMA_UNKNOWN_SELECTION` | `detection.condition` names a selection not defined under `detection:` | Define the referenced selection under `detection:` or correct the spelling in `condition` |
| `ERR_SIGMA_QUANTIFIER_EMPTY` | `<1\|all\|N> of <pattern>` matched zero selection names under `detection:` | Update the glob pattern or define matching selections under `detection:` |
| `ERR_SIGMA_QUANTIFIER_EXCEEDS_MATCHES` | Numeric quantifier `N of <pattern>` asks for `N` greater than the matched selection count | Lower `N` or define enough matching selections under `detection:` |

### Modifiers, Regex, and CIDR

`8` error codes covering field modifiers, ReDoS protection, RE2/Lucene portability, and IPv4/IPv6 CIDR validation (`src/core/modifiers.ts`, `src/core/opensearch-dsl.ts`, `src/core/dialect-plugin.ts`):

| Error Code | Root Cause | Resolution |
| :--- | :--- | :--- |
| `ERR_SIGMA_UNKNOWN_MODIFIER` | Field or fieldless key specifies an unsupported modifier outside `ALLOWED_MODIFIERS` (`23` allowed) or an empty `\|` segment | Use supported modifiers (`contains`, `startswith`, `endswith`, `all`, `cased`, `re`, `i`, `m`, `s`, `base64`, `base64offset`, `wide`, `utf16*`, `cidr`, `windash`, `gt`/`gte`/`lt`/`lte`, `exists`, `neq`) |
| `ERR_SIGMA_MODIFIER_CONFLICT` | Incompatible modifiers combined (e.g., `contains`+`startswith`, `base64`+`base64offset`, `gt`+`lt`, `re`+`contains`, `i`/`m`/`s` without `re`, multiple encodings, `null` with extra modifiers, or field-only modifiers on fieldless `\|...` maps) | Split conflicting modifiers across separate fields/selections or drop incompatible flags |
| `ERR_SIGMA_MODIFIER_VALUE` | Scalar type does not match modifier (`exists` needs boolean; `cidr` and `re` need string; `gt`/`gte`/`lt`/`lte` need number or string) | Pass a scalar value of the type required by the modifier |
| `ERR_SIGMA_BASE64OFFSET_EMPTY` | Value passed to `\|base64offset` yielded zero stable offset fragments (for example, an empty string) | Supply a non-empty string value with `\|base64offset` |
| `ERR_SIGMA_INVALID_CIDR` | Malformed IPv4/IPv6 address or prefix length out of range (`0..32` IPv4, `0..128` IPv6) | Correct the IP literal and `/prefix` mask on `\|cidr` |
| `ERR_SIGMA_REGEX_REDOS_REJECTED` | Pattern fails JS `RegExp` parse, uses V8-valid `/u`/`/v` flags or `'sigma'` `\p{...}`/`\pL` Unicode property escapes, exceeds `1,000` chars (raw/normalized JS or translated Lucene output), group depth `16`, `16` Sigma / `32` runtime captures, `256` single/nested bounded repetitions, `320` cumulative finite span, `cur.min <= 2_048` unbounded repeat, uniform `512` expanded atoms across `'sigma'` & `'runtime'` (non-lazy `Shift-And` exempt), Sipser `>= 12` guard, or minterm / compiled-bytecode Pike VM work-budget amplification caps (`16_384` / `2_600` with `MIN_CAPTURE_GUARD = 0`, `CAPTURE_WORK_BASE_WEIGHT = 4`, `328` span, `80` DFS ops, `1_200` insts, `400` branch/jump ops), or contains nested/overlapping unbounded quantifiers or ambiguous quantified alternation | Simplify quantifier nesting (for example `(a+)+`), drop `/u`/`/v`/`\p{...}`, or rewrite using `contains`/`startswith`/`endswith` |
| `ERR_SIGMA_REGEX_UNSUPPORTED_RE2` | Regex uses PCRE features unsupported by RE2 (`duckdb`, `sentinel_kql`), such as lookarounds, backreferences, subroutines, possessive quantifiers, or conditional groups | Remove lookarounds/backreferences for `duckdb`/`sentinel_kql`, or target `sqlite`/`splunk_spl`/`qradar_aql` |
| `ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE` | Regex uses features rejected by OpenSearch Lucene DFA (`opensearch_dsl`), such as `\b`/`\B` word boundaries, mid-pattern inline/scoped flag modifiers (e.g. `(?i:...)`), or lookarounds/backreferences | Rewrite without `\b`/`\B`, mid-pattern flag groups, or lookarounds when targeting `opensearch_dsl`, or target SQLite/DuckDB RE2 |

### OCSF Schema Registry and Dialect Plugins

`6` error codes covering SQL/index identifier allowlisting, schema registry mapping, and custom plugin registration (`src/core/schema-registry.ts`, `src/core/ocsf-mapper.ts`, `src/core/dialect-plugin.ts`):

| Error Code | Root Cause | Resolution |
| :--- | :--- | :--- |
| `ERR_SIGMA_INVALID_SQL_IDENTIFIER` | `tableName`, `sourceTable`, schema column, or `unmappedJsonColumn` fails `/^[A-Za-z_][A-Za-z0-9_]*$/` | Use SQL identifiers composed only of letters, digits, and underscores starting with a letter or `_` |
| `ERR_SIGMA_INVALID_INDEX_NAME` | `indexName` in `compileSigmaRuleWithPlugin()` fails `/^[A-Za-z0-9_.*-]+$/` | Pass an index pattern containing only `[A-Za-z0-9_.*-]` |
| `ERR_SIGMA_DISALLOWED_FIELD` | Field name or `unmapped_attrs` key fails safe-key syntax or contains `__proto__`, `constructor`, or `prototype` segments | Rename the field/key to a safe identifier free of prototype-pollution segments |
| `ERR_SIGMA_UNMAPPED_FIELD` | Rule uses a field unmapped in the active `SigmaSchemaProfile` (`allowArbitraryUnmappedKeys: false`), or `extend({ fieldMappings })` targets an undeclared column | Register fields via `SigmaSchemaRegistry.extend({ extraColumns, fieldMappings, unmappedFields })` |
| `ERR_SIGMA_SCHEMA_NO_UNMAPPED_BAG` | `extend({ unmappedFields })` called on a profile without `unmappedJsonColumn` (such as `LEGACY_29COL_OCSF_PROFILE`) | Extend `DEFAULT_OCSF_EXTENDED_PROFILE` (`ocsf-extended-v1`) or map fields to `extraColumns` |
| `ERR_SIGMA_PLUGIN_INVALID` | `defineSigmaDialectPlugin()` received an invalid/missing `id` (`/^[a-z0-9][a-z0-9_-]*$/i`) or missing `compileDetectionRule()` method | Set a valid plugin `id` and implement `compileDetectionRule(ctx)` |

### Local Evaluators, Filesystem Guards, and Retention

`18` error codes (`14` `ERR_SIGMA_*` + `4` `ERR_DUCKDB_*`) covering lazy runtime loading, DSL node safety, symlink/path hardening, SQLite table lookup, memory caps, and rolling-window retention (`src/core/sqlite-builtin.ts`, `src/core/fs-safety.ts`, `src/core/engines/`, `src/core/opensearch-dsl/engine.ts`):

| Error Code | Root Cause | Resolution |
| :--- | :--- | :--- |
| `ERR_SIGMA_SQLITE_UNAVAILABLE` | `process.getBuiltinModule('node:sqlite')` or `DatabaseSync` is unavailable in the current runtime | Run on Node.js `>= 22.18.0` |
| `ERR_SIGMA_DUCKDB_UNAVAILABLE` | `@duckdb/node-api` was omitted via `pnpm --no-optional` / `npm install --omit=optional` or failed native load | Install optional `@duckdb/node-api` or evaluate with `SqliteSigmaEngine` / `InMemoryOpenSearchDslEngine` |
| `ERR_SIGMA_EVAL_INVALID_RULE` | Passed an invalid `CompiledSigmaRule` (`valid: false`) to `SqliteSigmaEngine` or `DuckDbSigmaEngine` | Verify `compiled.valid === true` and inspect `compiled.errors` before evaluation |
| `ERR_SIGMA_EVAL_INVALID_DSL` | Passed an invalid DSL rule, missing `compiledQueryJson`, or correlation rule missing an evaluator callback to `InMemoryOpenSearchDslEngine` | Compile with `targetDialect: 'opensearch_dsl'` and verify `compiled.valid` and `compiledQueryJson` |
| `ERR_SIGMA_DIALECT_MISMATCH` | Compiled rule dialect (or `sqlFallbackDialect`) does not match the target SQL engine, `buildCreateIndexesSql()` dialect is unsupported, or `compiled.sql` is empty | Pass `'sqlite'` / `'duckdb'` matching the target engine |
| `ERR_SIGMA_UNSUPPORTED_DSL_NODE` | `InMemoryOpenSearchDslEngine` received a Query DSL node outside `bool`, `exists`, `term`, `terms`, `prefix`, `wildcard`, `regexp`, and `range` | Limit Query DSL nodes to the scriptless predicates emitted by `compileSigmaRule()` |
| `ERR_SIGMA_INVALID_DB_PATH` | Empty SQLite `dbPath`, `file:` URI, `mode=memory`, null byte, `:memory:` passed to `assertSafeSqliteFilePath()`, or missing DB file on `loadFromSqlite()` | Supply a valid local filesystem path (not `file:`) and ensure the source SQLite file exists |
| `ERR_SIGMA_IN_MEMORY_REQUIRES_OPT_IN` | Explicit `/^:memory:$/i` passed to `SqliteSigmaEngine` or `DuckDbSigmaEngine.create()` without `allowInMemory: true` | Pass `{ dbPath: ':memory:', allowInMemory: true }` for ephemeral runs or supply a persistent file path |
| `ERR_SIGMA_PARENT_SYMLINK` | An ancestor directory of SQLite `dbPath` (outside the OS temp root) is a symlink or non-directory | Use a real local directory hierarchy without symlinks |
| `ERR_SIGMA_DB_SYMLINK` | SQLite database file or its `-wal`, `-shm`, or `-journal` sidecar is a symlink or non-regular file | Remove symlinked DB/sidecars and point `dbPath` to a regular file |
| `ERR_SIGMA_SOURCE_TABLE_NOT_FOUND` | `DuckDbSigmaEngine.loadFromSqlite()` could not find `sourceTable` in `sqlite_master` | Verify the SQLite source table name (existing empty tables return `0` without throwing) |
| `ERR_SIGMA_INVALID_ROLLING_WINDOW` | `rollingWindow.maxAgeSeconds` is negative/non-finite or `maxRows` is negative/non-integer/non-finite | Provide finite non-negative `maxAgeSeconds` and non-negative integer `maxRows` |
| `ERR_SIGMA_ROLLING_WINDOW_UNSUPPORTED` | Reserved `1.x` compatibility constant in `SIGMA_ERROR_CODES` (both `SqliteSigmaEngine` and `DuckDbSigmaEngine` now implement `pruneRollingWindow()` and `loadFromNdjsonStream({ rollingWindow })` natively) | Use `pruneRollingWindow()` or `loadFromNdjsonStream(path, { rollingWindow })` on SQLite or DuckDB |
| `ERR_SIGMA_INVALID_REFERENCE_TIME` | `rollingWindow.referenceTimeIso` failed ISO timestamp parsing (`Date.parse`) | Pass a valid ISO-8601 timestamp such as `'2026-12-15T00:00:00Z'` |
| `ERR_DUCKDB_PATH_INVALID` | Empty DuckDB `dbPath`, `file:` URI, or path containing null bytes | Pass a valid local filesystem path (or `{ dbPath: ':memory:', allowInMemory: true }`) |
| `ERR_DUCKDB_PARENT_SYMLINK` | An ancestor directory of DuckDB `dbPath` (outside the OS temp root) is a symlink or non-directory | Point `dbPath` to a real local directory without symlinks |
| `ERR_DUCKDB_DB_SYMLINK` | DuckDB database file or its `.wal` / `.tmp` sidecar is a symlink or non-regular file | Point `dbPath` to a regular non-symlink file without symlinked sidecars |
| `ERR_DUCKDB_INVALID_MEMORY_LIMIT` | DuckDB `memoryLimit` does not match `<number>(B\|KB\|MB\|GB\|KiB\|MiB\|GiB)` | Specify a valid limit string such as `'256MB'` or `'512MiB'` |

### CLI and Offline WAN Guard

`8` error codes (`7` `ERR_CLI_*` + `1` `ERR_WAN_EGRESS_NONZERO`) covering `j-sigma` CLI execution (`src/core/cli.ts`, `src/core/cli/`, `src/core/cli-bin.ts`) and the offline network guard (`scripts/wan-egress-guard.mjs`):

| Error Code | Root Cause | Resolution |
| :--- | :--- | :--- |
| `ERR_CLI_ARGS` | Missing required CLI flags, mutually-exclusive `--rule` and `--stdin` combined, unexpected trailing args after `-h`/`--help`/`-v`/`-V`/`--version`, empty flag value, `< 2` engines, or duplicate engines in `parity-check` | Run `node dist/src/core/cli-bin.js --help` and supply valid, non-conflicting flags |
| `ERR_CLI_INVALID_SCHEMA` | `--schema` value is neither `'extended'` nor `'legacy29'` | Pass `--schema extended` (default) or `--schema legacy29` |
| `ERR_CLI_IO` | Failed to read `--rule`/`--rules`/`--events`/stdin, underlying NDJSON file-stream read failure, NDJSON line exceeding `MAX_NDJSON_LINE_CHARS = 4 MiB` (`4,194,304` chars), malformed JSON line in NDJSON, or unexpected CLI I/O error | Verify file paths, permissions, single-line NDJSON lengths (`<= 4 MiB`), and well-formed NDJSON object lines |
| `ERR_CLI_NO_RULES` | Zero `.yml`/`.yaml` files found under `--rules`, or zero rules compiled cleanly during `eval` | Point `--rules` to `.yml`/`.yaml` Sigma rules and fix validation errors via `validate` |
| `ERR_CLI_UNKNOWN_COMMAND` | Unrecognized `j-sigma` subcommand | Invoke one of `dialects`, `validate`, `compile`, `explain`, `eval`, `parity-check`, or `demo` |
| `ERR_CLI_UNKNOWN_DIALECT` | `--dialect` value is not one of the `6` built-in dialects | Run `j-sigma dialects` and use `sqlite`, `duckdb`, `opensearch_dsl`, `splunk_spl`, `sentinel_kql`, or `qradar_aql` |
| `ERR_CLI_UNKNOWN_ENGINE` | `--engine` (or `--engines` entry) is not `sqlite`, `duckdb`, or `opensearch_dsl` | Select `sqlite`, `duckdb`, or `opensearch_dsl` |
| `ERR_WAN_EGRESS_NONZERO` | Code attempted an outbound call via any of the `12` guarded Node networking surfaces (`net`, `tls`, `http`, `https`, `http2`, `dgram`, `dns`, `dns.promises`, `fetch`, `WebSocket`) under `wan-egress-guard.mjs` | Remove all network calls; `J-Sigma` strictly maintains `0.0 B` WAN egress |
