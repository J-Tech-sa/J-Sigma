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

- **Package & Commit:** `@j-tech-sa/sigma@1.0.0`, `schemaVersion: "2.0.0"`, `gitCommitSha: "2400ad8c5ba58cb793529becd894dcdf2677bd6d"`, `Node.js v22.22.3`, `@duckdb/node-api 2.0.1-r.1` (`memoryLimit: "256MB"`).
- **Offline Determinism:** `prng: "mulberry32"`, `seed: 20261215`, `wanGuardActive: true`, `wanEgressBytes: 0`, `wanBlockedAttempts: 0`, `gpuUsedMiB: 0`, `cudaVisibleDevices: ""`.

| Receipt File | SHA-256 Digest ([`SHA256SUMS.txt`](../benchmarks/results/SHA256SUMS.txt)) | Pin | Scope |
| :--- | :--- | :---: | :--- |
| [`suite1-shootout-c0.json`](../benchmarks/results/suite1-shootout-c0.json) | `28a21a4fb833057125bd617443d1ddb41460178093ea621c016ac5ed6827f116` | `c0` | Cold starts + `300`-rule × `20`-repeat `6`-dialect compile |
| [`suite1-shootout-c0-7.json`](../benchmarks/results/suite1-shootout-c0-7.json) | `aff411e96bf9cab35ecf100d35a8912c40061716a995675abeed1bb7737b2f9a` | `c0-7` | Cold starts + `300`-rule × `20`-repeat `6`-dialect compile |
| [`suite2-sigmahq-coverage.json`](../benchmarks/results/suite2-sigmahq-coverage.json) | `12798f3a5156160e7d93abb23ce7df8a7534e83fd3b6afbd1bc81597a65f971d` | `c0-7` | Pinned BYO `SigmaHQ` (`3,163` single-event rules, `6` dialects) |
| [`suite3-scale-c0.json`](../benchmarks/results/suite3-scale-c0.json) | `627fa9d6c738f31c75c32de84ee22ec23012148c48a4888c8d25264f8019e469` | `c0` | `1k`–`100k × 100` ladder, `10k × 1,500` parity, `100k × 1,500` DuckDB |
| [`suite3-scale-c0-7.json`](../benchmarks/results/suite3-scale-c0-7.json) | `f6bfe344d9965cca88bbb200a8edaad1b341eb632d24d1270cf5ad808210004f` | `c0-7` | `1k`–`100k × 100` ladder, `10k × 1,500` parity, `100k × 1,500` DuckDB |
| [`suite4-adversarial-portability.json`](../benchmarks/results/suite4-adversarial-portability.json) | `68107197e8956d4082fbc0e21df3d9191796150c17650d61ed43a907ecba4941` | `c0-7` | ReDoS torture, `12`-surface WAN probe, `--omit=optional` RSS |

### Dev Host vs CPU-Only Edge SLA

| Dimension | Benchmark Dev Host | Customer Edge SLA Target |
| :--- | :--- | :--- |
| **Platform / CPU** | `HP ZBook Fury G1i 16` · `Intel(R) Core(TM) Ultra 9 285HX` (`24` cores visible, Linux `7.2.15-76070215-generic`, `powersave` governor) | `CPU-only` edge runtime (`executionTarget: "cpu_only"`) |
| **CPU Affinity Pinning** | `taskset -c 0` (`c0`, `1` core) and `taskset -c 0-7` (`c0-7`, `8` cores) | Single-core to `8`-core CPU nodes |
| **System RAM vs Edge RSS Target** | `128 GiB DDR5` (`128,231 MiB` total host RAM) | **`<= 512 MiB`** peak RSS (`customerEdgeSlaMaxRssMiB: 512`) |
| **DuckDB Memory Limit** | `memoryLimit: "256MB"` (`DEFAULT_DUCKDB_MEMORY_LIMIT`) | `memoryLimit: "256MB"` bounded analytical pool |
| **GPU VRAM / Network** | `CUDA_VISIBLE_DEVICES=""` · **`0.0 MiB` GPU VRAM** · `0.0 B` WAN egress | **`0.0 MiB` GPU VRAM** · **`0.0 B`** WAN egress |

- **Edge SLA Compliance Accounting:** All Suite 1 cold starts (`78.56–136.29 MiB`), Suite 2 compilation + active evaluation (`297.14 MiB`), Suite 4 `--omit=optional` SQLite-only (`80.95 MiB`), all Suite 3 SQLite cells (`177.26–352.84 MiB`), all Suite 3 `1k`–`100k × 100` DuckDB crossover cells on `c0` (`255.94–491.20 MiB`), Suite 3 `1k`–`50k × 100` DuckDB crossover cells on `c0-7` (`257.42–497.35 MiB`), and both `10k × 1,500` DuckDB parity anchor cells (`361.93 MiB` on `c0` and `485.45 MiB` on `c0-7`) stay within the `<= 512 MiB` edge RSS envelope. Only the multi-thread **`100k × 100` DuckDB** cell on `c0-7` (`517.44 MiB`) and the large **`100k × 1,500` DuckDB** cells (`733.13 MiB` on `c0` and `736.70 MiB` on `c0-7`) exceed `512 MiB` because Node/V8 heap and compiled rule buffers coexist with DuckDB's `256MB` buffer pool and multi-thread buffers; strict `<= 512 MiB` edge nodes running `>= 100k`-event batches with DuckDB should prefer SQLite (`--omit=optional`), keep multi-thread DuckDB batches within `50k × 100`, or run single-threaded (`<= 100k × 100`) / shard rule sets.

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
| `dist/src/core/cli-bin.js --version` (`0 B` stderr) | `c0` | `108.64` | `112.99` | `117.33` | `2.30%` | `78.56` (`80,444`) |
| `dist/src/core/cli-bin.js --version` (`0 B` stderr) | `c0-7` | `89.94` | `91.12` | `91.68` | `1.28%` | `78.78` (`80,668`) |
| `esmImportAndFirst6DialectCompile` (`6` dialects) | `c0` | `120.07` | `125.07` | `127.94` | `2.16%` | `79.65` (`81,564`) |
| `esmImportAndFirst6DialectCompile` (`6` dialects) | `c0-7` | `99.97` | `102.10` | `102.26` | `1.10%` | `79.92` (`81,836`) |
| `sqliteEngineInit` (`node:sqlite` lazy load) | `c0` | `108.40` | `110.89` | `111.88` | `1.38%` | `79.37` (`81,272`) |
| `sqliteEngineInit` (`node:sqlite` lazy load) | `c0-7` | `89.88` | `91.97` | `92.07` | `1.63%` | `80.34` (`82,264`) |
| `duckdbEngineInit` (`memoryLimit: "256MB"`) | `c0` | `155.36` | `163.55` | `164.68` | `3.73%` | `136.29` (`139,556`) |
| `duckdbEngineInit` (`memoryLimit: "256MB"`) | `c0-7` | `105.97` | `108.85` | `109.32` | `1.61%` | `136.22` (`139,488`) |

### 300-Rule 6-Dialect Compilation Throughput

Compiled `300` calibrated rules × `20` repeats (`6,000` compilations per dialect, `36,000` combined) over `12` measured runs (`6` discarded warmups), `0` failed rules:

| Dialect | Pin | `p50` (`ms`) | `p95` (`ms`) | `p99` (`ms`) | `cvPct` | `p50` (`compiles/s`) | `p95` (`compiles/s`) | `p99` (`compiles/s`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `sqlite` | `c0` | `633.85` | `669.23` | `675.31` | `4.17%` | `9,466.02` | `8,965.56` | `8,884.87` |
| `sqlite` | `c0-7` | `639.35` | `660.76` | `669.86` | `3.08%` | `9,384.53` | `9,080.50` | `8,957.16` |
| `duckdb` | `c0` | `623.89` | `643.13` | `645.52` | `2.20%` | `9,617.14` | `9,329.35` | `9,294.86` |
| `duckdb` | `c0-7` | `641.60` | `651.98` | `653.08` | `1.54%` | `9,351.66` | `9,202.73` | `9,187.17` |
| `opensearch_dsl` | `c0` | `793.86` | `828.23` | `833.57` | `3.35%` | `7,558.02` | `7,244.40` | `7,197.98` |
| `opensearch_dsl` | `c0-7` | `677.69` | `707.85` | `709.70` | `2.69%` | `8,853.54` | `8,476.39` | `8,454.33` |
| `splunk_spl` | `c0` | `775.06` | `819.03` | `821.85` | `5.82%` | `7,741.31` | `7,325.75` | `7,300.61` |
| `splunk_spl` | `c0-7` | `637.67` | `695.04` | `715.96` | `4.79%` | `9,409.27` | `8,632.62` | `8,380.30` |
| `sentinel_kql` | `c0` | `647.86` | `679.40` | `688.04` | `3.13%` | `9,261.29` | `8,831.36` | `8,720.44` |
| `sentinel_kql` | `c0-7` | `613.07` | `689.78` | `695.35` | `6.96%` | `9,786.79` | `8,698.47` | `8,628.70` |
| `qradar_aql` | `c0` | `680.80` | `720.97` | `723.01` | `3.12%` | `8,813.15` | `8,322.16` | `8,298.61` |
| `qradar_aql` | `c0-7` | `621.72` | `658.92` | `670.91` | `4.01%` | `9,650.70` | `9,105.77` | `8,943.13` |
| **Combined (`36,000`)** | `c0` | `4,093.59` | `4,239.35` | `4,287.06` | `2.86%` | `8,794.24` | `8,491.87` | `8,397.37` |
| **Combined (`36,000`)** | `c0-7` | `3,847.18` | `4,009.07` | `4,021.72` | `2.63%` | `9,357.51` | `8,979.65` | `8,951.39` |

---

## Suite 2 Pinned BYO SigmaHQ Multi-Dialect Coverage

Receipt: [`suite2-sigmahq-coverage.json`](../benchmarks/results/suite2-sigmahq-coverage.json), executed against an external pinned `SigmaHQ` checkout (`commit 97a340da810a1dc0a0f937caf462c912a9923528`, `corpusMode: "byo_sigmahq"`, never bundled) on `c0-7` (`5` warmups, `10` measured runs, `297.14 MiB` / `304,276 KiB` peak VmHWM measured before `.close()`, `comparator.status: "skipped_not_requested"`).

### Dialect Coverage and Compilation Throughput

Total rules evaluated: **`3,163`** single-event rules (`18,978` total rule × dialect compilations across `6` dialects):

| Dialect | Compiled / `3,163` | Failed | Compile Rate | `p50` (`ms`) | `p95` (`ms`) | `p99` (`ms`) | `cvPct` | `p50` (`rules/s`) | `p95` (`rules/s`) | `p99` (`rules/s`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `sqlite` | `3,154` | `9` | **`99.72%`** | `766.10` | `812.07` | `822.92` | `4.67%` | `4,128.69` | `3,895.01` | `3,843.62` |
| `duckdb` | `3,154` | `9` | **`99.72%`** | `767.94` | `783.04` | `785.88` | `2.32%` | `4,118.82` | `4,039.38` | `4,024.77` |
| `opensearch_dsl` | `3,149` | `14` | **`99.56%`** | `817.17` | `853.12` | `868.49` | `2.89%` | `3,870.67` | `3,707.58` | `3,641.96` |
| `splunk_spl` | `3,154` | `9` | **`99.72%`** | `770.17` | `796.76` | `798.26` | `2.49%` | `4,106.90` | `3,969.81` | `3,962.35` |
| `sentinel_kql` | `3,154` | `9` | **`99.72%`** | `756.25` | `811.72` | `812.90` | `4.14%` | `4,182.46` | `3,896.67` | `3,891.02` |
| `qradar_aql` | `3,154` | `9` | **`99.72%`** | `755.94` | `789.00` | `789.03` | `3.34%` | `4,184.19` | `4,008.85` | `4,008.71` |
| **Combined (`18,978`)** | — | — | — | `4,598.58` | `4,792.62` | `4,814.74` | `2.39%` | `4,126.92` | `3,959.84` | `3,941.64` |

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

First DuckDB crossover cell (`duckdbP50EvPerSec > sqliteP50EvPerSec`): **`20,000 × 100`** on `c0` (`1.830x`, peaking at **`3.138x`** at `100k × 100`) and **`5,000 × 100`** on `c0-7` (`2.087x`, peaking at **`6.358x`** at `100k × 100`):

| Cell (`events × rules`) | Pin | Engine | Ingest `p50` (`ms` / `ev/s`) | Eval `p50` / `p95` / `p99` (`ms`) | `cvPct` | Eval `p50` / `p95` / `p99` (`ev/s`) | DuckDB Speedup | Peak VmHWM (`MiB` / `KiB`) |
| :--- | :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `1,000 × 100` (`c700588c10b3...`) | `c0` | `sqlite` | `6.64` / `150,679.56` | `8.10` / `8.23` / `8.29` | `1.07%` | `123,430.88` / `121,468.31` / `120,644.73` | — | `177.26` (`181,516`) |
| `1,000 × 100` (`c700588c10b3...`) | `c0` | `duckdb` | `10.51` / `95,163.78` | `30.35` / `31.04` / `31.24` | `1.22%` | `32,947.08` / `32,217.53` / `32,013.93` | `0.267x` | `255.94` (`262,080`) |
| `1,000 × 100` (`c700588c10b3...`) | `c0-7` | `sqlite` | `6.47` / `154,583.40` | `8.08` / `8.39` / `8.41` | `1.78%` | `123,826.74` / `119,213.67` / `118,839.65` | — | `184.04` (`188,456`) |
| `1,000 × 100` (`c700588c10b3...`) | `c0-7` | `duckdb` | `11.58` / `86,339.38` | `13.22` / `13.88` / `13.92` | `3.31%` | `75,667.00` / `72,047.67` / `71,838.56` | `0.611x` | `257.42` (`263,596`) |
| `5,000 × 100` (`de0c35d5b2a5...`) | `c0` | `sqlite` | `33.50` / `149,251.95` | `37.41` / `37.88` / `38.00` | `0.98%` | `133,639.10` / `132,007.62` / `131,570.29` | — | `206.75` (`211,712`) |
| `5,000 × 100` (`de0c35d5b2a5...`) | `c0` | `duckdb` | `47.65` / `104,932.01` | `41.82` / `43.72` / `43.99` | `3.03%` | `119,551.73` / `114,358.64` / `113,652.89` | `0.895x` | `289.31` (`296,252`) |
| `5,000 × 100` (`de0c35d5b2a5...`) | `c0-7` | `sqlite` | `31.56` / `158,423.87` | `35.94` / `39.45` / `41.23` | `4.49%` | `139,102.57` / `126,742.39` / `121,270.04` | — | `207.40` (`212,376`) |
| `5,000 × 100` (`de0c35d5b2a5...`) | `c0-7` | `duckdb` | `52.02` / `96,108.01` | `17.22` / `20.22` / `21.48` | `10.34%` | `290,299.36` / `247,246.91` / `232,823.45` | **`2.087x`** | `277.83` (`284,496`) |
| `20,000 × 100` (`589bf249fa2a...`) | `c0` | `sqlite` | `132.56` / `150,872.12` | `154.57` / `166.55` / `173.29` | `4.26%` | `129,387.28` / `120,086.01` / `115,415.40` | — | `224.77` (`230,168`) |
| `20,000 × 100` (`589bf249fa2a...`) | `c0` | `duckdb` | `190.84` / `104,802.08` | `84.45` / `88.96` / `90.16` | `2.86%` | `236,821.76` / `224,809.02` / `221,817.53` | **`1.830x`** | `416.04` (`426,028`) |
| `20,000 × 100` (`589bf249fa2a...`) | `c0-7` | `sqlite` | `136.44` / `146,589.41` | `151.65` / `169.14` / `171.25` | `5.30%` | `131,882.45` / `118,243.77` / `116,784.91` | — | `219.79` (`225,064`) |
| `20,000 × 100` (`589bf249fa2a...`) | `c0-7` | `duckdb` | `203.53` / `98,264.26` | `38.46` / `41.87` / `41.97` | `5.77%` | `519,999.17` / `477,631.33` / `476,566.06` | **`3.943x`** | `435.82` (`446,280`) |
| `50,000 × 100` (`06f4dfc94f71...`) | `c0` | `sqlite` | `451.33` / `110,783.83` | `430.41` / `447.67` / `449.02` | `2.29%` | `116,168.01` / `111,690.31` / `111,354.73` | — | `278.99` (`285,684`) |
| `50,000 × 100` (`06f4dfc94f71...`) | `c0` | `duckdb` | `652.99` / `76,570.75` | `168.08` / `169.65` / `170.00` | `1.05%` | `297,477.75` / `294,718.00` / `294,117.30` | **`2.561x`** | `468.21` (`479,444`) |
| `50,000 × 100` (`06f4dfc94f71...`) | `c0-7` | `sqlite` | `444.67` / `112,441.85` | `444.15` / `497.21` / `515.78` | `6.31%` | `112,573.39` / `100,560.67` / `96,939.73` | — | `288.09` (`295,004`) |
| `50,000 × 100` (`06f4dfc94f71...`) | `c0-7` | `duckdb` | `695.96` / `71,843.70` | `77.64` / `86.80` / `87.41` | `6.25%` | `643,997.11` / `576,035.54` / `571,988.79` | **`5.721x`** | `497.35` (`509,288`) |
| `100,000 × 100` (`9297b20b1f32...`) | `c0` | `sqlite` | `904.16` / `110,599.91` | `943.46` / `974.52` / `976.48` | `2.60%` | `105,992.99` / `102,614.09` / `102,408.33` | — | `352.84` (`361,304`) |
| `100,000 × 100` (`9297b20b1f32...`) | `c0` | `duckdb` | `1,455.28` / `68,715.31` | `300.64` / `310.17` / `310.71` | `1.88%` | `332,628.71` / `322,401.14` / `321,848.18` | **`3.138x`** | `491.20` (`502,992`) |
| `100,000 × 100` (`9297b20b1f32...`) | `c0-7` | `sqlite` | `911.46` / `109,713.96` | `936.18` / `1,056.38` / `1,094.87` | `6.20%` | `106,817.61` / `94,662.48` / `91,335.34` | — | `333.23` (`341,224`) |
| `100,000 × 100` (`9297b20b1f32...`) | `c0-7` | `duckdb` | `1,602.56` / `62,400.29` | `147.25` / `157.76` / `158.95` | `4.09%` | **`679,113.00`** / `633,873.84` / `629,132.22` | **`6.358x`** | `517.44` (`529,856`) |

### Parity Anchor and DuckDB 256MB Scale

| Role & Cell (`events × rules`) | Pin | Engine | Ingest `p50` (`ms` / `ev/s`) | Eval `p50` / `p95` / `p99` (`ms`) | `cvPct` | Eval `p50` / `p95` / `p99` (`ev/s`) | Peak VmHWM (`MiB` / `KiB`) | Match SHA-256 |
| :--- | :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `parity_anchor`: `10,000 × 1,500` | `c0` | `sqlite` | `65.88` / `151,792.06` | `1,237.80` / `1,278.64` / `1,290.78` | `2.29%` | `8,078.84` / `7,820.81` / `7,747.23` | `287.04` (`293,924`) | `689873845af7...` (`100%` parity) |
| `parity_anchor`: `10,000 × 1,500` | `c0` | `duckdb` (`1` thread) | `95.14` / `105,108.15` | `818.80` / `852.97` / `854.24` | `2.27%` | `12,212.95` / `11,723.70` / `11,706.27` (`1.512x`) | `361.93` (`370,620`) | `689873845af7...` (`100%` parity) |
| `parity_anchor`: `10,000 × 1,500` | `c0-7` | `sqlite` | `66.19` / `151,082.51` | `1,206.40` / `1,219.36` / `1,220.23` | `1.22%` | `8,289.16` / `8,201.02` / `8,195.17` | `280.91` (`287,656`) | `689873845af7...` (`100%` parity) |
| `parity_anchor`: `10,000 × 1,500` | `c0-7` | `duckdb` (`8` threads) | `103.28` / `96,822.57` | `368.07` / `375.50` / `375.57` | `2.71%` | `27,168.45` / `26,630.92` / `26,626.37` (**`3.278x`**) | `485.45` (`497,100`) | `689873845af7...` (`100%` parity) |
| `external_256mb_scale`: `100,000 × 1,500` | `c0` | `duckdb` (`256MB`, `1` thread) | `1,466.54` / `68,187.59` | `5,535.48` / `5,573.39` / `5,582.95` | `0.37%` | `18,065.27` / `17,942.39` / `17,911.66` | `733.13` (`750,724`) | `590c85515ea3...` |
| `external_256mb_scale`: `100,000 × 1,500` | `c0-7` | `duckdb` (`256MB`, `8` threads) | `1,551.76` / `64,443.05` | `2,913.77` / `3,026.61` / `3,040.94` | `2.20%` | **`34,319.84`** / `33,040.27` / `32,884.60` (**`1.900x`** vs `c0`) | `736.70` (`754,384`) | `590c85515ea3...` |

---

## Suite 4 Adversarial Hardening and Optional Footprint

Receipt: [`suite4-adversarial-portability.json`](../benchmarks/results/suite4-adversarial-portability.json) (`c0-7`, `5` warmups, `10` measured runs).

### ReDoS Torture and 50x Wildcard Guard

- **Patterns Tested (`7`):** `(a+){1,30}$`, `(?:.*\)){1,}`, `(a+a){2,}$`, `(a{1,50}){1,50}`, `a+a+a+a+a+b`, `(a|aa)+$`, `([a-zA-Z]+)*$`.
- **Fail-Closed Rejection:** **`100%`** rejected with `ERR_SIGMA_REGEX_REDOS_REJECTED` across `sqlite`, `duckdb`, `opensearch_dsl` compilation and `InMemoryOpenSearchDslEngine` evaluation (`5,800` ops/batch over `200` runs/batch).
- **Bounded Latency:** **`0.1828 ms`** single-call worst-case `p99` (`1.3792 ms` single-call max); **`562.58 ms` `p50`** batch (`577.81 ms` `p95`, `581.13 ms` `p99`, `cvPct: 2.61%`; **`10,309.57 ops/s`** `p50`, `10,037.90` `p95`, `9,980.57` `p99`).
- **Wildcard Backtracking Guard:** Evaluating a `50x` `*` wildcard (`*`×50 + `z`) over `10,000` `'a'` characters returned `0` matches (`wildcard50Over10kAsMatched: false`) cleanly via wildcard collapse.

### 12-Surface Active WAN Guard Verification

All **`12 / 12`** Node.js networking surfaces actively probed under [`scripts/wan-egress-guard.mjs`](../scripts/wan-egress-guard.mjs) were blocked fail-closed with **`ERR_WAN_EGRESS_NONZERO`** (`wanEgressBytes: 0`, `wanBlockedAttemptsAfterReset: 0`):

`net.Socket.connect`, `tls.connect`, `http.request`, `http.get`, `https.request`, `https.get`, `http2.connect`, `dgram.createSocket`, `dns.lookup`, `dns.promises.lookup`, `globalThis.fetch`, and `globalThis.WebSocket`.

### SQLite-Only Footprint with `--omit=optional`

Measured across isolated child processes (`measuredBeforeClose: true`), simulating `npm install --omit=optional` / `pnpm --no-optional` deployments while verifying `DuckDbSigmaEngine.create()` fails closed with `ERR_SIGMA_DUCKDB_UNAVAILABLE` (`errDuckDbUnavailableVerified: true`):

| Configuration | Peak VmHWM (`MiB` / `KiB`) | Cold-Start `p50` (`ms`) | `p95` (`ms`) | `p99` (`ms`) | `cvPct` | Savings vs DuckDB-Enabled |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `duckdbEnabled` (optional `@duckdb/node-api` loaded) | `155.50` (`159,228`) | `166.65` | `174.51` | `175.25` | `2.70%` | Baseline |
| `sqliteOnly` (`--omit=optional` simulation) | **`80.95`** (`82,892`) | **`98.52`** | `100.26` | `100.35` | `1.56%` | **`47.94%` RSS saved** (`76,336 KiB`), **`1.692x`** faster cold start |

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
