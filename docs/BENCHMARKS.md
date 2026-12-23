# Benchmark and Parity Scorecard

All metrics in this scorecard trace directly to the **`6` sealed Schema `2.0.0` benchmark receipts** under [`benchmarks/results/`](../benchmarks/results/SHA256SUMS.txt), executed offline (`0.0 B` WAN egress, `0.0 MiB` GPU VRAM, `$0.00` external API cost) under `--import ./scripts/wan-egress-guard.mjs` with deterministic synthetic corpora (`mulberry32`, seed `20261215`) compliant with Saudi PDPL Article 29.

---

## Contents

- [Sealed Provenance and Hardware SLA](#sealed-provenance-and-hardware-sla)
  - [Dev Host vs CPU-Only Edge SLA](#dev-host-vs-cpu-only-edge-sla)
  - [Schema 2.0.0 Statistical Invariants](#schema-200-statistical-invariants)
- [Suite 1 Cold Starts and 6-Dialect Compile Throughput](#suite-1-cold-starts-and-6-dialect-compile-throughput)
  - [Cold-Start Probes](#cold-start-probes)
  - [300-Rule 6-Dialect Compilation Throughput](#300-rule-6-dialect-compilation-throughput)
- [Suite 2 Pinned BYO SigmaHQ Multi-Dialect Coverage](#suite-2-pinned-byo-sigmahq-multi-dialect-coverage)
  - [Dialect Coverage and Compilation Throughput](#dialect-coverage-and-compilation-throughput)
  - [Windows vs Non-Windows Breakdown](#windows-vs-non-windows-breakdown)
  - [Non-Windows Subdirectory Breakdown](#non-windows-subdirectory-breakdown)
  - [Exact Fail-Closed Error Histogram](#exact-fail-closed-error-histogram)
- [Suite 3 Isolated Scale Crossover and Parity](#suite-3-isolated-scale-crossover-and-parity)
  - [SQLite vs DuckDB Crossover Ladder](#sqlite-vs-duckdb-crossover-ladder)
  - [Parity Anchor and DuckDB 256MB Scale](#parity-anchor-and-duckdb-256mb-scale)
- [Suite 4 Adversarial Hardening and Optional Footprint](#suite-4-adversarial-hardening-and-optional-footprint)
  - [ReDoS Torture and 50x Wildcard Guard](#redos-torture-and-50x-wildcard-guard)
  - [12-Surface Active WAN Guard Verification](#12-surface-active-wan-guard-verification)
  - [SQLite-Only Footprint with --omit=optional](#sqlite-only-footprint-with---omitoptional)
- [Reproducible CLI and BYO SigmaHQ Commands](#reproducible-cli-and-byo-sigmahq-commands)
- [Harness Fail-Closed Guard Codes](#harness-fail-closed-guard-codes)
- [Candid Architectural Comparison](#candid-architectural-comparison)
- [Scope Boundaries and Portability Notes](#scope-boundaries-and-portability-notes)

---

## Sealed Provenance and Hardware SLA

Every sealed receipt carries identical provenance anchors verified by [`benchmarks/verify-benchmarks.mjs`](../benchmarks/verify-benchmarks.mjs):

- **Package & Commit:** `@j-tech-sa/sigma@1.1.0`, `schemaVersion: "2.0.0"`, `gitCommitSha: "dd8298bdf081667c7d849045b0630408c20a32c0"`, `Node.js v22.22.3`, `@duckdb/node-api 2.0.1-r.1` (`memoryLimit: "256MB"`).
- **Offline Determinism:** `prng: "mulberry32"`, `seed: 20261215`, `wanGuardActive: true`, `wanEgressBytes: 0`, `wanBlockedAttempts: 0`, `gpuUsedMiB: 0`, `cudaVisibleDevices: ""`.

| Receipt File | SHA-256 Digest ([`SHA256SUMS.txt`](../benchmarks/results/SHA256SUMS.txt)) | Pin | Scope |
| :--- | :--- | :---: | :--- |
| [`suite1-shootout-c0.json`](../benchmarks/results/suite1-shootout-c0.json) | `8e2713c19f074ed8040607b073164cd3b37e6801f501668ed1e5400fb276c286` | `c0` | Cold starts + `300`-rule × `20`-repeat `6`-dialect compile |
| [`suite1-shootout-c0-7.json`](../benchmarks/results/suite1-shootout-c0-7.json) | `de08a7b86d94ee2f60e6f20bedd51d52c43ad27d0c1d358399a61be1d892caba` | `c0-7` | Cold starts + `300`-rule × `20`-repeat `6`-dialect compile |
| [`suite2-sigmahq-coverage.json`](../benchmarks/results/suite2-sigmahq-coverage.json) | `cda937abd4d9863e95d61c37d8b674d5584e8828a7bc7bb791a461028cc933ee` | `c0-7` | Pinned BYO `SigmaHQ` (`3,163` single-event rules, `6` dialects) |
| [`suite3-scale-c0.json`](../benchmarks/results/suite3-scale-c0.json) | `8ce95996dc9ca80bb19ae17b65de4df0fda9b0912837d910c11510a2fb69ba7b` | `c0` | `1k`–`100k × 100` ladder, `10k × 1,500` parity, `100k × 1,500` DuckDB |
| [`suite3-scale-c0-7.json`](../benchmarks/results/suite3-scale-c0-7.json) | `071662eaf07a1c15e6e65579e6b3e2071b87a05369b3822948bb508d3c81ce24` | `c0-7` | `1k`–`100k × 100` ladder, `10k × 1,500` parity, `100k × 1,500` DuckDB |
| [`suite4-adversarial-portability.json`](../benchmarks/results/suite4-adversarial-portability.json) | `876ffd1b817d8198bb90be7b6aac8a05d375ae51cd454a935561439375928801` | `c0-7` | ReDoS torture, `12`-surface WAN probe, `--omit=optional` RSS |

### Dev Host vs CPU-Only Edge SLA

| Dimension | Benchmark Dev Host | Customer Edge SLA Target |
| :--- | :--- | :--- |
| **Platform / CPU** | `HP ZBook Fury G1i 16` · `Intel(R) Core(TM) Ultra 9 285HX` (`24` cores visible, Linux `7.2.15-76070215-generic`, `powersave` governor) | `CPU-only` edge runtime (`executionTarget: "cpu_only"`) |
| **CPU Affinity Pinning** | `taskset -c 0` (`c0`, `1` core) and `taskset -c 0-7` (`c0-7`, `8` cores) | Single-core to `8`-core CPU nodes |
| **System RAM vs Edge RSS Target** | `128 GiB DDR5` (`128,231 MiB` total host RAM) | **`<= 512 MiB`** peak RSS (`customerEdgeSlaMaxRssMiB: 512`) |
| **DuckDB Memory Limit** | `memoryLimit: "256MB"` (`DEFAULT_DUCKDB_MEMORY_LIMIT`) | `memoryLimit: "256MB"` bounded analytical pool |
| **GPU VRAM / Network** | `CUDA_VISIBLE_DEVICES=""` · **`0.0 MiB` GPU VRAM** · `0.0 B` WAN egress | **`0.0 MiB` GPU VRAM** · **`0.0 B`** WAN egress |

- **Edge SLA Compliance Accounting:** All Suite 1 cold starts (`77.40–121.29 MiB`), Suite 2 compilation + active evaluation (`295.73 MiB`), Suite 4 `--omit=optional` SQLite-only (`79.78 MiB`), all Suite 3 SQLite cells (`177.83–412.43 MiB`), all Suite 3 `1k`–`100k × 100` DuckDB crossover cells on both `c0` (`237.16–481.21 MiB`) and `c0-7` (`241.52–487.02 MiB`), and both `10k × 1,500` DuckDB parity anchor cells (`354.22 MiB` on `c0` and `403.93 MiB` on `c0-7`) stay within the `<= 512 MiB` edge RSS envelope. Only the large **`100k × 1,500` DuckDB** cells (`647.13 MiB` on `c0` and `712.08 MiB` on `c0-7`) exceed `512 MiB` because Node/V8 heap and compiled rule buffers coexist with DuckDB's `256MB` buffer pool and thread buffers; strict `<= 512 MiB` edge nodes running `100k × 1,500`-scale batches should prefer SQLite (`--omit=optional`) or shard rule sets.

### Schema 2.0.0 Statistical Invariants

Enforced programmatically across every distribution by [`benchmarks/lib/stats.mjs`](../benchmarks/lib/stats.mjs) and [`benchmarks/verify-benchmarks.mjs`](../benchmarks/verify-benchmarks.mjs):

- **Warmup & Stability:** `warmupIterations >= 5` discarded warmups (`discardedWarmup: true`) followed by `measuredIterations >= 10` timed runs (`20` for cold starts, `12` for Suite 1 throughput, `10`–`15` for Suites 2–4), with `cvPct <= 15.0%` on all full runs and raw `samplesMs[]` arrays stored in each receipt.
- **Monotonic Quantiles & Latency-Derived Throughput:** `0 < minMs <= q25Ms <= p50Ms <= q75Ms <= p95Ms <= p99Ms <= maxMs`, and every throughput metric equals `unitCount / (latencyMs / 1000)`, guaranteeing `p99PerSec <= p95PerSec <= p50PerSec` with zero `p95` throughput inversions.
- **Process Isolation & `VmHWM` Before `.close()`:** Cold-start probes, every Suite 3 `(engine, eventCount, ruleCount)` cell, and Suite 4 `--omit=optional` probes run in fresh child processes and read `/proc/self/status` `VmHWM` **before** calling `.close()` (`measuredBeforeClose: true`).

---

## Suite 1 Cold Starts and 6-Dialect Compile Throughput

Receipts: [`suite1-shootout-c0.json`](../benchmarks/results/suite1-shootout-c0.json) (`c0`) and [`suite1-shootout-c0-7.json`](../benchmarks/results/suite1-shootout-c0-7.json) (`c0-7`). Optional Python `pySigma` comparison was not requested (`comparator.status: "skipped_not_requested"`; external `pySigma` is never bundled).

### Cold-Start Probes

Measured over `20` isolated child processes (`5` discarded warmups) per probe; `cli-bin.js --version` emitted `0 B` stderr on all `20` runs:

| Probe | Pin | `p50` (`ms`) | `p95` (`ms`) | `p99` (`ms`) | `cvPct` | Peak VmHWM (`MiB` / `KiB`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `dist/src/core/cli-bin.js --version` (`0 B` stderr) | `c0` | `117.81` | `122.27` | `124.78` | `1.86%` | `77.63` (`79,496`) |
| `dist/src/core/cli-bin.js --version` (`0 B` stderr) | `c0-7` | `105.39` | `118.03` | `124.30` | `6.06%` | `77.40` (`79,256`) |
| `esmImportAndFirst6DialectCompile` (`6` dialects) | `c0` | `132.04` | `137.37` | `137.91` | `1.47%` | `78.68` (`80,568`) |
| `esmImportAndFirst6DialectCompile` (`6` dialects) | `c0-7` | `115.23` | `130.38` | `138.17` | `6.91%` | `78.84` (`80,728`) |
| `sqliteEngineInit` (`node:sqlite` lazy load) | `c0` | `119.20` | `123.10` | `123.73` | `1.61%` | `78.32` (`80,200`) |
| `sqliteEngineInit` (`node:sqlite` lazy load) | `c0-7` | `100.12` | `106.32` | `106.83` | `2.54%` | `79.48` (`81,392`) |
| `duckdbEngineInit` (`memoryLimit: "256MB"`) | `c0` | `173.16` | `190.86` | `196.05` | `5.63%` | `121.25` (`124,156`) |
| `duckdbEngineInit` (`memoryLimit: "256MB"`) | `c0-7` | `121.74` | `131.51` | `132.49` | `3.76%` | `121.29` (`124,200`) |

### 300-Rule 6-Dialect Compilation Throughput

Compiled `300` calibrated rules × `20` repeats (`6,000` compilations per dialect, `36,000` combined) over `12` measured runs (`6` discarded warmups), `0` failed rules:

| Dialect | Pin | `p50` (`ms`) | `p95` (`ms`) | `p99` (`ms`) | `cvPct` | `p50` (`compiles/s`) | `p95` (`compiles/s`) | `p99` (`compiles/s`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `sqlite` | `c0` | `745.62` | `760.82` | `761.63` | `1.65%` | `8,047.04` | `7,886.27` | `7,877.80` |
| `sqlite` | `c0-7` | `780.55` | `823.71` | `826.47` | `3.58%` | `7,686.93` | `7,284.14` | `7,259.79` |
| `duckdb` | `c0` | `771.25` | `782.65` | `784.48` | `2.21%` | `7,779.54` | `7,666.27` | `7,648.39` |
| `duckdb` | `c0-7` | `752.25` | `760.23` | `760.71` | `1.80%` | `7,976.06` | `7,892.31` | `7,887.37` |
| `opensearch_dsl` | `c0` | `820.68` | `838.34` | `840.65` | `2.03%` | `7,310.97` | `7,156.97` | `7,137.37` |
| `opensearch_dsl` | `c0-7` | `805.87` | `814.50` | `814.52` | `0.93%` | `7,445.34` | `7,366.44` | `7,366.28` |
| `splunk_spl` | `c0` | `761.30` | `773.15` | `774.52` | `1.77%` | `7,881.25` | `7,760.50` | `7,746.70` |
| `splunk_spl` | `c0-7` | `744.95` | `764.06` | `776.15` | `1.43%` | `8,054.19` | `7,852.76` | `7,730.47` |
| `sentinel_kql` | `c0` | `748.12` | `761.70` | `764.79` | `1.62%` | `8,020.14` | `7,877.16` | `7,845.24` |
| `sentinel_kql` | `c0-7` | `718.10` | `734.55` | `735.66` | `2.35%` | `8,355.43` | `8,168.23` | `8,155.94` |
| `qradar_aql` | `c0` | `765.08` | `787.53` | `792.83` | `2.37%` | `7,842.32` | `7,618.74` | `7,567.81` |
| `qradar_aql` | `c0-7` | `708.33` | `727.64` | `735.48` | `1.48%` | `8,470.61` | `8,245.84` | `8,157.96` |
| **Combined (`36,000`)** | `c0` | `5,098.54` | `5,538.66` | `5,598.88` | `4.57%` | `7,060.84` | `6,499.77` | `6,429.85` |
| **Combined (`36,000`)** | `c0-7` | `4,508.56` | `4,638.40` | `4,698.48` | `2.26%` | `7,984.80` | `7,761.30` | `7,662.06` |

---

## Suite 2 Pinned BYO SigmaHQ Multi-Dialect Coverage

Receipt: [`suite2-sigmahq-coverage.json`](../benchmarks/results/suite2-sigmahq-coverage.json), executed against an external pinned `SigmaHQ` checkout (`commit 97a340da810a1dc0a0f937caf462c912a9923528`, `corpusMode: "byo_sigmahq"`, never bundled) on `c0-7` (`5` warmups, `10` measured runs, `295.73 MiB` / `302,824 KiB` peak VmHWM measured before `.close()`, `comparator.status: "skipped_not_requested"`).

### Dialect Coverage and Compilation Throughput

Total rules evaluated: **`3,163`** single-event rules (`18,978` total rule × dialect compilations across `6` dialects):

| Dialect | Compiled / `3,163` | Failed | Compile Rate | `p50` (`ms`) | `p95` (`ms`) | `p99` (`ms`) | `cvPct` | `p50` (`rules/s`) | `p95` (`rules/s`) | `p99` (`rules/s`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `sqlite` | `3,154` | `9` | **`99.72%`** | `872.14` | `927.03` | `947.35` | `3.13%` | `3,626.70` | `3,411.97` | `3,338.79` |
| `duckdb` | `3,154` | `9` | **`99.72%`** | `874.99` | `924.16` | `949.81` | `3.13%` | `3,614.91` | `3,422.58` | `3,330.14` |
| `opensearch_dsl` | `3,149` | `14` | **`99.56%`** | `932.05` | `1,052.43` | `1,092.20` | `5.94%` | `3,393.59` | `3,005.43` | `2,895.98` |
| `splunk_spl` | `3,154` | `9` | **`99.72%`** | `885.47` | `970.91` | `986.72` | `4.50%` | `3,572.12` | `3,257.77` | `3,205.56` |
| `sentinel_kql` | `3,154` | `9` | **`99.72%`** | `883.37` | `977.76` | `994.03` | `5.13%` | `3,580.60` | `3,234.95` | `3,181.99` |
| `qradar_aql` | `3,154` | `9` | **`99.72%`** | `871.09` | `972.88` | `982.07` | `4.99%` | `3,631.09` | `3,251.17` | `3,220.73` |
| **Combined (`18,978`)** | — | — | — | `5,297.48` | `5,746.94` | `5,793.40` | `3.73%` | `3,582.46` | `3,302.28` | `3,275.79` |

### Windows vs Non-Windows Breakdown

| Corpus Split | Rules | `sqlite` / `duckdb` / `splunk_spl` / `sentinel_kql` / `qradar_aql` | `opensearch_dsl` |
| :--- | :---: | :---: | :---: |
| **Windows** | `2,426` | **`2,419 / 2,426` (`99.71%`)** (`7` failed) | **`2,415 / 2,426` (`99.55%`)** (`11` failed) |
| **Non-Windows** | `737` | **`735 / 737` (`99.73%`)** (`2` failed) | **`734 / 737` (`99.59%`)** (`3` failed) |

### Non-Windows Subdirectory Breakdown

| Subdirectory Bucket | Rules | `sqlite` / `duckdb` / `splunk_spl` / `sentinel_kql` / `qradar_aql` | `opensearch_dsl` |
| :--- | :---: | :---: | :---: |
| `web` | `45` | `45 / 45` (`100%`) | `45 / 45` (`100%`) |
| `linux/auditd` | `53` | `53 / 53` (`100%`) | `53 / 53` (`100%`) |
| `cloud/aws` | `58` | `56 / 58` (`96.55%`, `2` failed) | `56 / 58` (`96.55%`, `2` failed) |
| `cloud/azure` | `123` | `123 / 123` (`100%`) | `123 / 123` (`100%`) |
| `cloud/okta` | `21` | `21 / 21` (`100%`) | `21 / 21` (`100%`) |
| `cloud/gcp` | `26` | `26 / 26` (`100%`) | `26 / 26` (`100%`) |
| `application/kubernetes` | `16` | `16 / 16` (`100%`) | `16 / 16` (`100%`) |
| `network/zeek` | `21` | `21 / 21` (`100%`) | `21 / 21` (`100%`) |
| `network/dns` | `8` | `8 / 8` (`100%`) | `8 / 8` (`100%`) |
| `macos` | `69` | `69 / 69` (`100%`) | `68 / 69` (`98.55%`, `1` failed) |
| `other` | `297` | `297 / 297` (`100%`) | `297 / 297` (`100%`) |

### Exact Fail-Closed Error Histogram

Across all `18,978` compilations (`3,163 × 6` dialects), all **`59`** uncompiled rule-dialect pairs failed closed cleanly with canonical `ERR_SIGMA_*` diagnostics:

| Error Code | Total Failures (`59`) | Breakdown by Dialect |
| :--- | :---: | :--- |
| `ERR_SIGMA_UNKNOWN_MODIFIER` | `30` | `5` rules across all `6` dialects (`5 × 6`) |
| `ERR_SIGMA_REGEX_REDOS_REJECTED` | `18` | `3` rules across all `6` dialects (`3 × 6`) |
| `ERR_SIGMA_YAML_TOO_LARGE` | `6` | `1` oversized YAML file across all `6` dialects (`1 × 6`) |
| `ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE` | `5` | `5` rules on `opensearch_dsl` only (`\b` / `\B` or Lucene-incompatible anchors) |

---

## Suite 3 Isolated Scale Crossover and Parity

Receipts: [`suite3-scale-c0.json`](../benchmarks/results/suite3-scale-c0.json) (`c0`) and [`suite3-scale-c0-7.json`](../benchmarks/results/suite3-scale-c0-7.json) (`c0-7`). Every cell runs inside an isolated child process under `scripts/wan-egress-guard.mjs`, uses calibrated `0.5%–5.0%` selectivity (`rulesWithZeroMatches: 0`, `rulesAt100PctMatches: 0`), measures `/proc/self/status` `peakVmHwmKiB` before `.close()`, caps DuckDB at `memoryLimit: "256MB"`, and verifies **`6 / 6` (`100%`) exact SHA-256 match-set parity** on both `c0` and `c0-7`.

### SQLite vs DuckDB Crossover Ladder

First DuckDB crossover cell (`duckdbP50EvPerSec > sqliteP50EvPerSec`): **`20,000 × 100`** on `c0` (`1.865x`, peaking at **`3.242x`** at `100k × 100`) and **`5,000 × 100`** on `c0-7` (`2.235x`, peaking at **`6.619x`** at `100k × 100`):

| Cell (`events × rules`) | Pin | Engine | Ingest `p50` (`ms` / `ev/s`) | Eval `p50` / `p95` / `p99` (`ms`) | `cvPct` | Eval `p50` / `p95` / `p99` (`ev/s`) | DuckDB Speedup | Peak VmHWM (`MiB` / `KiB`) |
| :--- | :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `1,000 × 100` (`c700588c10b3...`) | `c0` | `sqlite` | `7.56` / `132,306.63` | `9.36` / `9.47` / `9.48` | `0.73%` | `106,882.14` / `105,621.16` / `105,455.20` | — | `177.83` (`182,100`) |
| `1,000 × 100` (`c700588c10b3...`) | `c0` | `duckdb` | `12.00` / `83,347.22` | `35.04` / `35.62` / `35.76` | `1.07%` | `28,534.90` / `28,073.80` / `27,961.55` | `0.267x` | `237.16` (`242,856`) |
| `1,000 × 100` (`c700588c10b3...`) | `c0-7` | `sqlite` | `7.03` / `142,215.14` | `8.68` / `8.71` / `8.71` | `0.34%` | `115,199.41` / `114,830.34` / `114,817.15` | — | `183.65` (`188,060`) |
| `1,000 × 100` (`c700588c10b3...`) | `c0-7` | `duckdb` | `14.20` / `70,424.52` | `14.15` / `15.05` / `15.07` | `3.32%` | `70,661.89` / `66,430.62` / `66,378.14` | `0.613x` | `241.52` (`247,320`) |
| `5,000 × 100` (`de0c35d5b2a5...`) | `c0` | `sqlite` | `38.20` / `130,874.98` | `43.31` / `44.28` / `44.32` | `1.17%` | `115,441.98` / `112,929.27` / `112,805.45` | — | `210.37` (`215,416`) |
| `5,000 × 100` (`de0c35d5b2a5...`) | `c0` | `duckdb` | `54.20` / `92,253.65` | `47.96` / `51.30` / `51.45` | `3.72%` | `104,255.28` / `97,466.08` / `97,190.04` | `0.903x` | `256.41` (`262,560`) |
| `5,000 × 100` (`de0c35d5b2a5...`) | `c0-7` | `sqlite` | `37.94` / `131,772.44` | `42.98` / `45.98` / `46.35` | `4.21%` | `116,339.67` / `108,733.24` / `107,872.07` | — | `202.24` (`207,096`) |
| `5,000 × 100` (`de0c35d5b2a5...`) | `c0-7` | `duckdb` | `60.23` / `83,010.15` | `19.23` / `22.12` / `23.47` | `10.29%` | `260,072.61` / `226,009.13` / `213,070.60` | **`2.235x`** | `260.89` (`267,152`) |
| `20,000 × 100` (`589bf249fa2a...`) | `c0` | `sqlite` | `154.55` / `129,404.94` | `185.20` / `195.11` / `199.51` | `2.88%` | `107,993.87` / `102,504.54` / `100,244.14` | — | `236.25` (`241,916`) |
| `20,000 × 100` (`589bf249fa2a...`) | `c0` | `duckdb` | `222.89` / `89,728.91` | `99.31` / `103.10` / `103.52` | `2.45%` | `201,396.89` / `193,988.49` / `193,207.41` | **`1.865x`** | `408.45` (`418,256`) |
| `20,000 × 100` (`589bf249fa2a...`) | `c0-7` | `sqlite` | `148.50` / `134,676.96` | `177.28` / `181.86` / `182.00` | `1.99%` | `112,818.43` / `109,976.10` / `109,887.94` | — | `216.04` (`221,228`) |
| `20,000 × 100` (`589bf249fa2a...`) | `c0-7` | `duckdb` | `231.96` / `86,221.76` | `43.54` / `49.29` / `50.30` | `7.58%` | `459,355.11` / `405,740.42` / `397,596.92` | **`4.072x`** | `414.07` (`424,008`) |
| `50,000 × 100` (`06f4dfc94f71...`) | `c0` | `sqlite` | `525.36` / `95,172.00` | `497.55` / `518.69` / `518.88` | `2.24%` | `100,493.36` / `96,396.02` / `96,361.88` | — | `249.68` (`255,672`) |
| `50,000 × 100` (`06f4dfc94f71...`) | `c0` | `duckdb` | `793.34` / `63,024.40` | `211.42` / `235.02` / `235.02` | `5.98%` | `236,492.49` / `212,751.92` / `212,744.77` | **`2.353x`** | `432.17` (`442,540`) |
| `50,000 × 100` (`06f4dfc94f71...`) | `c0-7` | `sqlite` | `484.07` / `103,291.68` | `481.15` / `498.44` / `503.29` | `2.51%` | `103,917.81` / `100,313.32` / `99,345.55` | — | `275.96` (`282,580`) |
| `50,000 × 100` (`06f4dfc94f71...`) | `c0-7` | `duckdb` | `757.58` / `65,999.31` | `90.50` / `99.71` / `99.92` | `5.14%` | `552,481.30` / `501,456.23` / `500,379.29` | **`5.317x`** | `457.93` (`468,916`) |
| `100,000 × 100` (`9297b20b1f32...`) | `c0` | `sqlite` | `1,135.86` / `88,039.07` | `1,132.39` / `1,161.45` / `1,164.35` | `1.36%` | `88,308.77` / `86,099.15` / `85,885.12` | — | `412.30` (`422,200`) |
| `100,000 × 100` (`9297b20b1f32...`) | `c0` | `duckdb` | `1,707.79` / `58,555.08` | `349.33` / `374.36` / `379.73` | `3.14%` | `286,260.63` / `267,119.70` / `263,345.91` | **`3.242x`** | `481.21` (`492,760`) |
| `100,000 × 100` (`9297b20b1f32...`) | `c0-7` | `sqlite` | `971.96` / `102,884.84` | `1,050.62` / `1,077.14` / `1,080.79` | `1.60%` | `95,181.89` / `92,838.16` / `92,525.04` | — | `412.43` (`422,324`) |
| `100,000 × 100` (`9297b20b1f32...`) | `c0-7` | `duckdb` | `1,623.81` / `61,583.48` | `158.72` / `176.80` / `177.30` | `5.15%` | **`630,042.70`** / `565,607.02` / `564,029.47` | **`6.619x`** | `487.02` (`498,704`) |

### Parity Anchor and DuckDB 256MB Scale

| Role & Cell (`events × rules`) | Pin | Engine | Ingest `p50` (`ms` / `ev/s`) | Eval `p50` / `p95` / `p99` (`ms`) | `cvPct` | Eval `p50` / `p95` / `p99` (`ev/s`) | Peak VmHWM (`MiB` / `KiB`) | Match SHA-256 |
| :--- | :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `parity_anchor`: `10,000 × 1,500` | `c0` | `sqlite` | `77.04` / `129,801.86` | `1,440.32` / `1,466.01` / `1,468.29` | `1.28%` | `6,942.91` / `6,821.22` / `6,810.65` | `281.98` (`288,748`) | `689873845af7...` (`100%` parity) |
| `parity_anchor`: `10,000 × 1,500` | `c0` | `duckdb` (`1` thread) | `111.19` / `89,932.75` | `974.92` / `1,023.30` / `1,040.74` | `2.73%` | `10,257.28` / `9,772.34` / `9,608.51` (`1.477x`) | `354.22` (`362,724`) | `689873845af7...` (`100%` parity) |
| `parity_anchor`: `10,000 × 1,500` | `c0-7` | `sqlite` | `74.89` / `133,528.11` | `1,281.89` / `1,312.66` / `1,315.54` | `1.98%` | `7,800.97` / `7,618.11` / `7,601.45` | `290.29` (`297,252`) | `689873845af7...` (`100%` parity) |
| `parity_anchor`: `10,000 × 1,500` | `c0-7` | `duckdb` (`8` threads) | `106.86` / `93,582.93` | `392.88` / `402.39` / `402.95` | `2.13%` | `25,453.02` / `24,851.25` / `24,817.03` (**`3.263x`**) | `403.93` (`413,624`) | `689873845af7...` (`100%` parity) |
| `external_256mb_scale`: `100,000 × 1,500` | `c0` | `duckdb` (`256MB`, `1` thread) | `1,812.28` / `55,179.12` | `6,471.75` / `6,771.12` / `6,779.26` | `2.26%` | `15,451.78` / `14,768.61` / `14,750.88` | `647.13` (`662,664`) | `590c85515ea3...` |
| `external_256mb_scale`: `100,000 × 1,500` | `c0-7` | `duckdb` (`256MB`, `8` threads) | `1,668.89` / `59,920.13` | `3,275.94` / `3,336.55` / `3,360.04` | `2.01%` | **`30,525.62`** / `29,971.05` / `29,761.55` (**`1.976x`** vs `c0`) | `712.08` (`729,172`) | `590c85515ea3...` |

---

## Suite 4 Adversarial Hardening and Optional Footprint

Receipt: [`suite4-adversarial-portability.json`](../benchmarks/results/suite4-adversarial-portability.json) (`c0-7`, `5` warmups, `10` measured runs).

### ReDoS Torture and 50x Wildcard Guard

- **Patterns Tested (`7`):** `(a+){1,30}$`, `(?:.*\)){1,}`, `(a+a){2,}$`, `(a{1,50}){1,50}`, `a+a+a+a+a+b`, `(a|aa)+$`, `([a-zA-Z]+)*$`.
- **Fail-Closed Rejection:** **`100%`** rejected with `ERR_SIGMA_REGEX_REDOS_REJECTED` across `sqlite`, `duckdb`, `opensearch_dsl` compilation and `InMemoryOpenSearchDslEngine` evaluation (`5,800` ops/batch over `200` runs/batch).
- **Bounded Latency:** **`0.1731 ms`** single-call worst-case `p99` (`1.1543 ms` single-call max); **`559.53 ms` `p50`** batch (`613.77 ms` `p95`, `621.72 ms` `p99`, `cvPct: 4.47%`; **`10,365.76 ops/s`** `p50`, `9,449.87` `p95`, `9,329.00` `p99`).
- **Wildcard Backtracking Guard:** Evaluating a `50x` `*` wildcard (`*`×50 + `z`) over `10,000` `'a'` characters returned `0` matches (`wildcard50Over10kAsMatched: false`) cleanly via wildcard collapse.

### 12-Surface Active WAN Guard Verification

All **`12 / 12`** Node.js networking surfaces actively probed under [`scripts/wan-egress-guard.mjs`](../scripts/wan-egress-guard.mjs) were blocked fail-closed with **`ERR_WAN_EGRESS_NONZERO`** (`wanEgressBytes: 0`, `wanBlockedAttemptsAfterReset: 0`):

`net.Socket.connect`, `tls.connect`, `http.request`, `http.get`, `https.request`, `https.get`, `http2.connect`, `dgram.createSocket`, `dns.lookup`, `dns.promises.lookup`, `globalThis.fetch`, and `globalThis.WebSocket`.

### SQLite-Only Footprint with `--omit=optional`

Measured across isolated child processes (`measuredBeforeClose: true`), simulating `npm install --omit=optional` / `pnpm --no-optional` deployments while verifying `DuckDbSigmaEngine.create()` fails closed with `ERR_SIGMA_DUCKDB_UNAVAILABLE` (`errDuckDbUnavailableVerified: true`):

| Configuration | Peak VmHWM (`MiB` / `KiB`) | Cold-Start `p50` (`ms`) | `p95` (`ms`) | `p99` (`ms`) | `cvPct` | Savings vs DuckDB-Enabled |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `duckdbEnabled` (optional `@duckdb/node-api` loaded) | `140.27` (`143,636`) | `183.51` | `192.65` | `192.93` | `4.56%` | Baseline |
| `sqliteOnly` (`--omit=optional` simulation) | **`79.78`** (`81,696`) | **`105.15`** | `107.29` | `107.61` | `2.63%` | **`43.12%` RSS saved** (`61,940 KiB`), **`1.745x`** faster cold start |

---

## Reproducible CLI and BYO SigmaHQ Commands

See [`benchmarks/README.md`](../benchmarks/README.md) for runner options. All benchmark scripts enforce `--import ./scripts/wan-egress-guard.mjs`:

```bash
# 1. Verify sealed Schema 2.0.0 receipts, SHA256SUMS.txt, monotonicity, selectivity, and parity
pnpm bench:verify

# 2. Fast offline synthetic smoke verification (writes to isolated temp dir; leaves benchmarks/results/ untouched)
pnpm bench:smoke

# 3. Full 4-suite benchmark run across c0 and c0-7 pins (writes Schema 2.0.0 artifacts + SHA256SUMS.txt)
pnpm bench:run

# 4. Re-seal existing 6 required suite JSONs in benchmarks/results/ into SHA256SUMS.txt
pnpm bench:seal

# 5. Opt-in: fetch pinned external SigmaHQ corpus (97a340da810a1dc0a0f937caf462c912a9923528) into gitignored .bench-cache/sigmahq/
pnpm bench:byo:fetch-sigmahq

# 6. Run Suite 2 strictly offline against the pinned BYO SigmaHQ checkout
node --import ./scripts/wan-egress-guard.mjs benchmarks/suite2-sigmahq-coverage.mjs \
  --pin c0-7 --out /tmp/suite2-sigmahq-coverage.json

# 7. Optional: enable external Python pySigma comparator (never bundled in @j-tech-sa/sigma)
node --import ./scripts/wan-egress-guard.mjs benchmarks/suite1-engine-shootout.mjs \
  --pin c0-7 --with-pysigma --pysigma-python /path/to/venv/bin/python3 --out /tmp/suite1.json
```

---

## Harness Fail-Closed Guard Codes

The benchmark harness (`benchmarks/`) throws explicit `ERR_BENCH_*` diagnostics when provenance, stability, selectivity, parity, or guard invariants are violated:

| Guard Code | Triggering Modules | Fail-Closed Invariant |
| :--- | :--- | :--- |
| `ERR_BENCH_ARGS` | `run-benchmarks.mjs`, `verify-benchmarks.mjs`, `suite1`–`suite4`, `fetch-sigmahq.mjs` | Invalid/missing CLI flags or `--smoke` combined with `--write-results` |
| `ERR_BENCH_FIXTURE` | `run-benchmarks.mjs`, `suite2-sigmahq-coverage.mjs`, `fetch-sigmahq.mjs` | Missing suite/rules directory, unpinned SigmaHQ commit (`!= 97a340d...`), dirty checkout, or unlisted JSON during seal |
| `ERR_BENCH_SCALE_COMPILE` | `suite3-scale-crossover.mjs` | Any calibrated scaling rule failed to compile on SQLite or DuckDB |
| `ERR_BENCH_STATS` | `lib/stats.mjs` | Quantile monotonicity (`min <= q25 <= p50 <= q75 <= p95 <= p99 <= max`), latency-derived throughput ordering (`p99PerSec <= p95PerSec <= p50PerSec`), or finite sample invariants violated |
| `ERR_BENCH_GENERATOR`, `ERR_BENCH_SELECTIVITY` | `lib/synthetic-generator.mjs`, `suite3-scale-crossover.mjs` | Invalid synthetic count or selectivity outside `0.5%–5.0%` (`rulesWithZeroMatches !== 0` or `rulesAt100PctMatches !== 0`) |
| `ERR_BENCH_WAN_GUARD_INACTIVE`, `ERR_BENCH_WAN_PROBE` | `lib/wan-guard-check.mjs`, `suite4-adversarial-portability.mjs` | Harness started without `--import ./scripts/wan-egress-guard.mjs` or fewer than `12 / 12` WAN surfaces blocked |
| `ERR_BENCH_PROBE_FAILED`, `ERR_BENCH_CLI_STDERR_NONZERO`, `ERR_BENCH_CLI_VERSION_MISMATCH`, `ERR_BENCH_MEMORY_PROBE` | `suite1-engine-shootout.mjs`, `suite3-scale-crossover.mjs`, `suite4-adversarial-portability.mjs` | Non-zero child exit, non-zero stderr on `--version`, version mismatch, or non-positive `peakVmHwmKiB` |
| `ERR_BENCH_DIALECT`, `ERR_BENCH_COMPILE_FAILED` | `suite1-engine-shootout.mjs` | Unknown benchmark dialect or rule compilation failure during Suite 1 throughput loop |
| `ERR_BENCH_CELL_FAILED`, `ERR_BENCH_PARITY_MISMATCH` | `suite3-scale-crossover.mjs` | Isolated scale worker failure or SQLite vs DuckDB `matchSetSha256` mismatch |
| `ERR_BENCH_REDOS_SETUP`, `ERR_BENCH_REDOS_FAILED`, `ERR_BENCH_REDOS_SLOW`, `ERR_BENCH_PORTABILITY_CHILD`, `ERR_BENCH_OMIT_OPTIONAL` | `suite4-adversarial-portability.mjs` | Adversarial regex missed `ERR_SIGMA_REGEX_REDOS_REJECTED`, `50x` wildcard matched, ReDoS single-call `p99 >= 5.0 ms`, or `--omit=optional` failed `ERR_SIGMA_DUCKDB_UNAVAILABLE` |

---

## Candid Architectural Comparison

| Project | License | Runtime / Delivery | Core Scope & Tradeoffs |
| :--- | :---: | :--- | :--- |
| **`@j-tech-sa/sigma`** (`J-Sigma`) | `Apache-2.0` | TypeScript ESM library + `j-sigma` CLI (Node.js `>= 22.18.0`, lazy `node:sqlite`, optional `@duckdb/node-api`, zero-`node:*` `@j-tech-sa/sigma/compiler` subpath) | Single-event compiler (`sqlite`, `duckdb`, scriptless `opensearch_dsl`, `splunk_spl`, `sentinel_kql`, `qradar_aql` + `compileSigma()` + `createSqlDialectHooks()` plugin SPI), local SQLite/DuckDB/DSL parity engines, ReDoS/prototype/WAN guards, `79`-col OCSF schema; excludes correlation rules in core |
| **`SigmaHQ/pySigma`** | `LGPL-2.1` | Python library + backend plugin ecosystem | Broad community Sigma ecosystem, correlation support via extensions, and wide SIEM backend coverage; requires Python runtime and `LGPL-2.1` dependency hygiene |
| **`jopohl/sigma-rust`** & **`timescale/rsigma`** | `MIT OR Apache-2.0` (`sigma-rust`), `MIT` (`rsigma`) | Rust libraries | Native Rust rule parsing and in-memory/AST matching engines suited for Rust services and native binaries; does not ship Node.js ESM OCSF SQL/DSL/SIEM dialect plugins |
| **`WithSecureLabs/chainsaw`** | `GPL-3.0` | Rust CLI binary | Purpose-built DFIR EVTX/MFT hunting tool supporting Sigma rules directly on forensic artifacts; `GPL-3.0` copyleft CLI rather than an embeddable `Apache-2.0` Node.js compiler library |
| **`Yamato-Security/hayabusa`** | `RPL-1.5` + `DRL-1.1` rules | Rust CLI binary | Fast Windows EVTX timeline generator and Sigma alert scanner with bundled rules; `RPL-1.5` / `DRL-1.1` licensing rather than `Apache-2.0` pure open-core SDK |
| **`bradleyjkemp/sigma-go`** & **`markuskont/go-sigma-rule-engine`** | `MIT` (`sigma-go`), `Apache-2.0` (`go-sigma-rule-engine`) | Go libraries | Go Sigma parsing and in-process event matching libraries suited for Go telemetry pipelines rather than TypeScript/Node.js SQLite/DuckDB/OpenSearch workflows |

> **Measurement Honesty Note:** Zero unmeasured throughput, latency, or coverage numbers are fabricated for peer tools (`SigmaHQ/pySigma`, `jopohl/sigma-rust`, `timescale/rsigma`, `WithSecureLabs/chainsaw`, `Yamato-Security/hayabusa`, `bradleyjkemp/sigma-go`, or `markuskont/go-sigma-rule-engine`). Only metrics recorded inside the `6` sealed Schema `2.0.0` receipts under [`benchmarks/results/`](../benchmarks/results/SHA256SUMS.txt) are reported numerically in this scorecard.

---

## Scope Boundaries and Portability Notes

- **Single-Event Boundary & External Evaluator Extension Seam:** Multi-document YAML streams (`ERR_SIGMA_MULTI_DOC`) and stateful `correlation:` blocks (`ERR_SIGMA_CORRELATION_RULE`) fail closed in core compilation (`isCorrelation: false`), while `compiler.ts`, `opensearch-dsl.ts`, `sqlite-engine.ts`, `duckdb-engine.ts`, and `cli.ts` preserve the neutral `5`-field External Evaluator Extension Seam (`isCorrelation`, `correlationPlan`, `evaluateCorrelationInMemory`, `correlationEvaluator`, `correlationRowsByRuleId`) for downstream callers.
- **Word-Boundary Regex Portability:** Patterns using `\b` or `\B` are supported in SQLite and DuckDB RE2 execution, whereas `opensearch_dsl` rejects `\b`/`\B` fail closed (`ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE`) to preserve Lucene `regexp` semantics.
- **Downstream False-Positive Baselining:** Raw community Sigma rule packs require downstream false-positive baselining and environment-specific tuning outside `@j-tech-sa/sigma` before production alerting.
