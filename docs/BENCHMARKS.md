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

- **Package & Commit:** `@j-tech-sa/sigma@1.0.0`, `schemaVersion: "2.0.0"`, `gitCommitSha: "13fd777be8d199a1d1e12dd6c060f34be4f82f93"`, `Node.js v22.22.3`, `@duckdb/node-api 2.0.1-r.1` (`memoryLimit: "256MB"`).
- **Offline Determinism:** `prng: "mulberry32"`, `seed: 20261215`, `wanGuardActive: true`, `wanEgressBytes: 0`, `wanBlockedAttempts: 0`, `gpuUsedMiB: 0`, `cudaVisibleDevices: ""`.

| Receipt File | SHA-256 Digest ([`SHA256SUMS.txt`](../benchmarks/results/SHA256SUMS.txt)) | Pin | Scope |
| :--- | :--- | :---: | :--- |
| [`suite1-shootout-c0.json`](../benchmarks/results/suite1-shootout-c0.json) | `4d329d91bc86626f67cb2bd626d4e0b9c01c74726cf3f4ec3fd1c475b5f03b28` | `c0` | Cold starts + `300`-rule × `20`-repeat `6`-dialect compile |
| [`suite1-shootout-c0-7.json`](../benchmarks/results/suite1-shootout-c0-7.json) | `8b9586c9ed7a5e7679b01196b964a0eb86e4d5977c47b2dc9cb7b49026e5bd22` | `c0-7` | Cold starts + `300`-rule × `20`-repeat `6`-dialect compile |
| [`suite2-sigmahq-coverage.json`](../benchmarks/results/suite2-sigmahq-coverage.json) | `8a1842273c2c9b31fbe10ef6a92aea7b27cd6233e795df7ad4d79540d78bfe47` | `c0-7` | Pinned BYO `SigmaHQ` (`3,163` single-event rules, `6` dialects) |
| [`suite3-scale-c0.json`](../benchmarks/results/suite3-scale-c0.json) | `74e8880532bbb7af8217d7e6d2d42390d28bb3119d5e20494b6c78cbc8965381` | `c0` | `1k`–`100k × 100` ladder, `10k × 1,500` parity, `100k × 1,500` DuckDB |
| [`suite3-scale-c0-7.json`](../benchmarks/results/suite3-scale-c0-7.json) | `f0f8bdf6fcc09f8a095ba8b7f20cdbeff9debe95196b03691b8a206ff60fc575` | `c0-7` | `1k`–`100k × 100` ladder, `10k × 1,500` parity, `100k × 1,500` DuckDB |
| [`suite4-adversarial-portability.json`](../benchmarks/results/suite4-adversarial-portability.json) | `6e1ee3e9186762ee3cac1e2690677a88abff8daa1177687716722567572482a9` | `c0-7` | ReDoS torture, `12`-surface WAN probe, `--omit=optional` RSS |

### Dev Host vs CPU-Only Edge SLA

| Dimension | Benchmark Dev Host | Customer Edge SLA Target |
| :--- | :--- | :--- |
| **Platform / CPU** | `HP ZBook Fury G1i 16` · `Intel(R) Core(TM) Ultra 9 285HX` (`24` cores visible, Linux `7.2.15-76070215-generic`, `powersave` governor) | `CPU-only` edge runtime (`executionTarget: "cpu_only"`) |
| **CPU Affinity Pinning** | `taskset -c 0` (`c0`, `1` core) and `taskset -c 0-7` (`c0-7`, `8` cores) | Single-core to `8`-core CPU nodes |
| **System RAM vs Edge RSS Target** | `128 GiB DDR5` (`128,231 MiB` total host RAM) | **`<= 512 MiB`** peak RSS (`customerEdgeSlaMaxRssMiB: 512`) |
| **DuckDB Memory Limit** | `memoryLimit: "256MB"` (`DEFAULT_DUCKDB_MEMORY_LIMIT`) | `memoryLimit: "256MB"` bounded analytical pool |
| **GPU VRAM / Network** | `CUDA_VISIBLE_DEVICES=""` · **`0.0 MiB` GPU VRAM** · `0.0 B` WAN egress | **`0.0 MiB` GPU VRAM** · **`0.0 B`** WAN egress |

- **Edge SLA Compliance Accounting:** All Suite 1 cold starts (`78.84–136.41 MiB`), Suite 2 compilation + active evaluation (`284.31 MiB`), Suite 4 `--omit=optional` SQLite-only (`80.82 MiB`), all Suite 3 SQLite cells (`174.09–399.73 MiB`), Suite 3 `1k`–`50k × 100` DuckDB crossover cells on `c0` (`257.59–467.46 MiB`), all Suite 3 `1k`–`100k × 100` DuckDB crossover cells on `c0-7` (`255.41–511.01 MiB`), and both `10k × 1,500` DuckDB parity anchor cells (`354.94 MiB` on `c0` and `417.22 MiB` on `c0-7`) stay within the `<= 512 MiB` edge RSS envelope. Only the single-thread **`100k × 100` DuckDB** cell on `c0` (`517.39 MiB`) and the large **`100k × 1,500` DuckDB** cells (`682.45 MiB` on `c0` and `828.58 MiB` on `c0-7`) exceed `512 MiB` because Node/V8 heap and compiled rule buffers coexist with DuckDB's `256MB` buffer pool and thread buffers; strict `<= 512 MiB` edge nodes running `>= 100k`-event batches should prefer SQLite (`--omit=optional`), keep single-threaded DuckDB batches within `50k × 100`, or shard rule sets.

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
| `dist/src/core/cli-bin.js --version` (`0 B` stderr) | `c0` | `105.48` | `108.54` | `113.54` | `2.34%` | `79.15` (`81,052`) |
| `dist/src/core/cli-bin.js --version` (`0 B` stderr) | `c0-7` | `89.42` | `91.48` | `91.91` | `1.28%` | `78.84` (`80,736`) |
| `esmImportAndFirst6DialectCompile` (`6` dialects) | `c0` | `119.26` | `127.73` | `129.65` | `2.92%` | `79.59` (`81,504`) |
| `esmImportAndFirst6DialectCompile` (`6` dialects) | `c0-7` | `101.65` | `110.25` | `112.02` | `3.38%` | `79.49` (`81,400`) |
| `sqliteEngineInit` (`node:sqlite` lazy load) | `c0` | `109.46` | `111.72` | `115.26` | `1.93%` | `79.98` (`81,900`) |
| `sqliteEngineInit` (`node:sqlite` lazy load) | `c0-7` | `90.78` | `92.40` | `92.44` | `1.73%` | `80.24` (`82,164`) |
| `duckdbEngineInit` (`memoryLimit: "256MB"`) | `c0` | `151.66` | `155.81` | `157.70` | `3.89%` | `136.27` (`139,536`) |
| `duckdbEngineInit` (`memoryLimit: "256MB"`) | `c0-7` | `107.57` | `111.16` | `112.73` | `2.48%` | `136.41` (`139,684`) |

### 300-Rule 6-Dialect Compilation Throughput

Compiled `300` calibrated rules × `20` repeats (`6,000` compilations per dialect, `36,000` combined) over `12` measured runs (`6` discarded warmups), `0` failed rules:

| Dialect | Pin | `p50` (`ms`) | `p95` (`ms`) | `p99` (`ms`) | `cvPct` | `p50` (`compiles/s`) | `p95` (`compiles/s`) | `p99` (`compiles/s`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `sqlite` | `c0` | `664.28` | `688.01` | `691.83` | `4.77%` | `9,032.28` | `8,720.84` | `8,672.63` |
| `sqlite` | `c0-7` | `629.86` | `663.37` | `663.61` | `3.88%` | `9,525.86` | `9,044.68` | `9,041.40` |
| `duckdb` | `c0` | `662.71` | `701.05` | `706.86` | `4.08%` | `9,053.74` | `8,558.65` | `8,488.29` |
| `duckdb` | `c0-7` | `620.72` | `656.11` | `674.48` | `2.93%` | `9,666.16` | `9,144.84` | `8,895.76` |
| `opensearch_dsl` | `c0` | `716.80` | `747.78` | `748.02` | `3.58%` | `8,370.53` | `8,023.74` | `8,021.21` |
| `opensearch_dsl` | `c0-7` | `654.44` | `726.16` | `775.78` | `6.28%` | `9,168.18` | `8,262.61` | `7,734.14` |
| `splunk_spl` | `c0` | `637.54` | `691.23` | `711.81` | `4.97%` | `9,411.22` | `8,680.13` | `8,429.27` |
| `splunk_spl` | `c0-7` | `634.14` | `667.86` | `695.21` | `3.42%` | `9,461.64` | `8,983.91` | `8,630.44` |
| `sentinel_kql` | `c0` | `687.90` | `719.78` | `723.87` | `4.24%` | `8,722.18` | `8,335.93` | `8,288.83` |
| `sentinel_kql` | `c0-7` | `617.31` | `695.03` | `700.31` | `6.81%` | `9,719.53` | `8,632.78` | `8,567.64` |
| `qradar_aql` | `c0` | `648.66` | `687.14` | `706.99` | `3.44%` | `9,249.86` | `8,731.88` | `8,486.67` |
| `qradar_aql` | `c0-7` | `593.76` | `634.83` | `635.39` | `4.24%` | `10,105.09` | `9,451.36` | `9,442.97` |
| **Combined (`36,000`)** | `c0` | `3,981.20` | `4,123.04` | `4,204.10` | `2.10%` | `9,042.49` | `8,731.41` | `8,563.07` |
| **Combined (`36,000`)** | `c0-7` | `3,690.72` | `3,823.32` | `3,835.20` | `3.03%` | `9,754.19` | `9,415.90` | `9,386.74` |

---

## Suite 2 Pinned BYO SigmaHQ Multi-Dialect Coverage

Receipt: [`suite2-sigmahq-coverage.json`](../benchmarks/results/suite2-sigmahq-coverage.json), executed against an external pinned `SigmaHQ` checkout (`commit 97a340da810a1dc0a0f937caf462c912a9923528`, `corpusMode: "byo_sigmahq"`, never bundled) on `c0-7` (`5` warmups, `10` measured runs, `284.31 MiB` / `291,132 KiB` peak VmHWM measured before `.close()`, `comparator.status: "skipped_not_requested"`).

### Dialect Coverage and Compilation Throughput

Total rules evaluated: **`3,163`** single-event rules (`18,978` total rule × dialect compilations across `6` dialects):

| Dialect | Compiled / `3,163` | Failed | Compile Rate | `p50` (`ms`) | `p95` (`ms`) | `p99` (`ms`) | `cvPct` | `p50` (`rules/s`) | `p95` (`rules/s`) | `p99` (`rules/s`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `sqlite` | `3,154` | `9` | **`99.72%`** | `724.76` | `766.05` | `782.75` | `3.18%` | `4,364.23` | `4,128.98` | `4,040.91` |
| `duckdb` | `3,154` | `9` | **`99.72%`** | `718.97` | `737.43` | `745.40` | `2.49%` | `4,399.33` | `4,289.21` | `4,243.39` |
| `opensearch_dsl` | `3,149` | `14` | **`99.56%`** | `773.85` | `798.25` | `809.29` | `2.52%` | `4,087.35` | `3,962.44` | `3,908.35` |
| `splunk_spl` | `3,154` | `9` | **`99.72%`** | `729.11` | `799.75` | `818.52` | `4.95%` | `4,338.18` | `3,955.00` | `3,864.31` |
| `sentinel_kql` | `3,154` | `9` | **`99.72%`** | `715.70` | `751.75` | `757.02` | `3.63%` | `4,419.46` | `4,207.51` | `4,178.24` |
| `qradar_aql` | `3,154` | `9` | **`99.72%`** | `721.96` | `743.65` | `749.65` | `2.81%` | `4,381.10` | `4,253.32` | `4,219.30` |
| **Combined (`18,978`)** | — | — | — | `4,398.71` | `4,538.52` | `4,564.83` | `2.39%` | `4,314.45` | `4,181.54` | `4,157.44` |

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

First DuckDB crossover cell (`duckdbP50EvPerSec > sqliteP50EvPerSec`): **`20,000 × 100`** on `c0` (`1.806x`, peaking at **`3.168x`** at `100k × 100`) and **`5,000 × 100`** on `c0-7` (`2.188x`, peaking at **`6.337x`** at `100k × 100`):

| Cell (`events × rules`) | Pin | Engine | Ingest `p50` (`ms` / `ev/s`) | Eval `p50` / `p95` / `p99` (`ms`) | `cvPct` | Eval `p50` / `p95` / `p99` (`ev/s`) | DuckDB Speedup | Peak VmHWM (`MiB` / `KiB`) |
| :--- | :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `1,000 × 100` (`c700588c10b3...`) | `c0` | `sqlite` | `6.43` / `155,460.55` | `7.89` / `7.97` / `7.99` | `0.76%` | `126,794.14` / `125,495.71` / `125,106.34` | — | `179.38` (`183,684`) |
| `1,000 × 100` (`c700588c10b3...`) | `c0` | `duckdb` | `10.24` / `97,609.54` | `29.81` / `30.57` / `30.59` | `1.35%` | `33,545.11` / `32,713.09` / `32,686.04` | `0.265x` | `257.59` (`263,776`) |
| `1,000 × 100` (`c700588c10b3...`) | `c0-7` | `sqlite` | `6.48` / `154,371.02` | `7.85` / `7.98` / `8.02` | `1.20%` | `127,309.07` / `125,372.98` / `124,764.51` | — | `174.09` (`178,264`) |
| `1,000 × 100` (`c700588c10b3...`) | `c0-7` | `duckdb` | `11.68` / `85,612.77` | `13.50` / `14.19` / `14.39` | `4.52%` | `74,070.78` / `70,469.18` / `69,501.40` | `0.582x` | `255.41` (`261,540`) |
| `5,000 × 100` (`de0c35d5b2a5...`) | `c0` | `sqlite` | `32.66` / `153,102.31` | `36.84` / `37.50` / `37.64` | `1.06%` | `135,717.62` / `133,344.00` / `132,831.41` | — | `204.73` (`209,648`) |
| `5,000 × 100` (`de0c35d5b2a5...`) | `c0` | `duckdb` | `46.40` / `107,749.80` | `41.59` / `42.68` / `43.64` | `2.84%` | `120,209.65` / `117,138.81` / `114,586.65` | `0.886x` | `278.79` (`285,484`) |
| `5,000 × 100` (`de0c35d5b2a5...`) | `c0-7` | `sqlite` | `34.57` / `144,620.27` | `36.80` / `37.26` / `37.26` | `2.26%` | `135,862.92` / `134,203.33` / `134,202.97` | — | `206.13` (`211,076`) |
| `5,000 × 100` (`de0c35d5b2a5...`) | `c0-7` | `duckdb` | `51.06` / `97,933.60` | `16.82` / `19.14` / `19.51` | `9.96%` | `297,235.12` / `261,220.74` / `256,234.18` | **`2.188x`** | `275.76` (`282,376`) |
| `20,000 × 100` (`589bf249fa2a...`) | `c0` | `sqlite` | `130.85` / `152,845.60` | `151.42` / `161.93` / `163.80` | `3.26%` | `132,085.30` / `123,507.26` / `122,098.18` | — | `228.78` (`234,272`) |
| `20,000 × 100` (`589bf249fa2a...`) | `c0` | `duckdb` | `189.57` / `105,499.75` | `83.82` / `88.34` / `90.50` | `3.31%` | `238,597.43` / `226,391.09` / `220,987.88` | **`1.806x`** | `429.80` (`440,112`) |
| `20,000 × 100` (`589bf249fa2a...`) | `c0-7` | `sqlite` | `131.54` / `152,039.80` | `156.69` / `161.00` / `161.52` | `1.90%` | `127,643.17` / `124,225.61` / `123,825.82` | — | `221.22` (`226,528`) |
| `20,000 × 100` (`589bf249fa2a...`) | `c0-7` | `duckdb` | `202.75` / `98,645.79` | `38.71` / `40.18` / `40.31` | `4.14%` | `516,718.42` / `497,717.96` / `496,170.80` | **`4.048x`** | `434.46` (`444,888`) |
| `50,000 × 100` (`06f4dfc94f71...`) | `c0` | `sqlite` | `438.80` / `113,947.21` | `407.92` / `430.48` / `433.35` | `2.44%` | `122,574.29` / `116,150.22` / `115,379.67` | — | `293.16` (`300,196`) |
| `50,000 × 100` (`06f4dfc94f71...`) | `c0` | `duckdb` | `641.12` / `77,988.63` | `162.93` / `165.58` / `165.87` | `0.82%` | `306,879.69` / `301,969.38` / `301,432.35` | **`2.504x`** | `467.46` (`478,684`) |
| `50,000 × 100` (`06f4dfc94f71...`) | `c0-7` | `sqlite` | `422.47` / `118,350.62` | `417.64` / `437.49` / `437.85` | `2.24%` | `119,720.13` / `114,289.61` / `114,193.73` | — | `280.96` (`287,704`) |
| `50,000 × 100` (`06f4dfc94f71...`) | `c0-7` | `duckdb` | `659.78` / `75,783.15` | `74.76` / `79.73` / `81.99` | `3.68%` | `668,838.16` / `627,147.98` / `609,831.21` | **`5.587x`** | `485.03` (`496,668`) |
| `100,000 × 100` (`9297b20b1f32...`) | `c0` | `sqlite` | `882.68` / `113,291.62` | `929.50` / `957.52` / `961.65` | `1.75%` | `107,585.30` / `104,436.49` / `103,987.89` | — | `394.77` (`404,248`) |
| `100,000 × 100` (`9297b20b1f32...`) | `c0` | `duckdb` | `1,425.42` / `70,154.56` | `293.36` / `313.26` / `319.32` | `3.35%` | `340,874.85` / `319,220.08` / `313,164.10` | **`3.168x`** | `517.39` (`529,812`) |
| `100,000 × 100` (`9297b20b1f32...`) | `c0-7` | `sqlite` | `862.25` / `115,975.32` | `874.06` / `917.49` / `923.37` | `2.28%` | `114,408.90` / `108,992.44` / `108,298.46` | — | `399.73` (`409,328`) |
| `100,000 × 100` (`9297b20b1f32...`) | `c0-7` | `duckdb` | `1,437.77` / `69,552.31` | `137.93` / `151.93` / `154.87` | `4.91%` | **`724,990.19`** / `658,214.32` / `645,703.26` | **`6.337x`** | `511.01` (`523,276`) |

### Parity Anchor and DuckDB 256MB Scale

| Role & Cell (`events × rules`) | Pin | Engine | Ingest `p50` (`ms` / `ev/s`) | Eval `p50` / `p95` / `p99` (`ms`) | `cvPct` | Eval `p50` / `p95` / `p99` (`ev/s`) | Peak VmHWM (`MiB` / `KiB`) | Match SHA-256 |
| :--- | :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `parity_anchor`: `10,000 × 1,500` | `c0` | `sqlite` | `64.67` / `154,620.68` | `1,197.48` / `1,212.03` / `1,212.35` | `1.63%` | `8,350.84` / `8,250.60` / `8,248.43` | `294.42` (`301,484`) | `689873845af7...` (`100%` parity) |
| `parity_anchor`: `10,000 × 1,500` | `c0` | `duckdb` (`1` thread) | `91.75` / `108,997.53` | `811.34` / `835.03` / `836.63` | `2.02%` | `12,325.30` / `11,975.60` / `11,952.74` (`1.476x`) | `354.94` (`363,456`) | `689873845af7...` (`100%` parity) |
| `parity_anchor`: `10,000 × 1,500` | `c0-7` | `sqlite` | `65.80` / `151,979.61` | `1,134.47` / `1,147.97` / `1,150.80` | `0.95%` | `8,814.72` / `8,711.00` / `8,689.64` | `281.80` (`288,560`) | `689873845af7...` (`100%` parity) |
| `parity_anchor`: `10,000 × 1,500` | `c0-7` | `duckdb` (`8` threads) | `101.90` / `98,133.69` | `357.16` / `368.57` / `369.36` | `3.23%` | `27,998.81` / `27,132.25` / `27,074.16` (**`3.176x`**) | `417.22` (`427,236`) | `689873845af7...` (`100%` parity) |
| `external_256mb_scale`: `100,000 × 1,500` | `c0` | `duckdb` (`256MB`, `1` thread) | `1,417.79` / `70,532.20` | `5,458.02` / `5,608.72` / `5,610.53` | `1.69%` | `18,321.68` / `17,829.38` / `17,823.63` | `682.45` (`698,824`) | `590c85515ea3...` |
| `external_256mb_scale`: `100,000 × 1,500` | `c0-7` | `duckdb` (`256MB`, `8` threads) | `1,472.21` / `67,925.01` | `2,799.80` / `2,831.45` / `2,833.76` | `1.33%` | **`35,716.85`** / `35,317.62` / `35,288.81` (**`1.949x`** vs `c0`) | `828.58` (`848,464`) | `590c85515ea3...` |

---

## Suite 4 Adversarial Hardening and Optional Footprint

Receipt: [`suite4-adversarial-portability.json`](../benchmarks/results/suite4-adversarial-portability.json) (`c0-7`, `5` warmups, `10` measured runs).

### ReDoS Torture and 50x Wildcard Guard

- **Patterns Tested (`7`):** `(a+){1,30}$`, `(?:.*\)){1,}`, `(a+a){2,}$`, `(a{1,50}){1,50}`, `a+a+a+a+a+b`, `(a|aa)+$`, `([a-zA-Z]+)*$`.
- **Fail-Closed Rejection:** **`100%`** rejected with `ERR_SIGMA_REGEX_REDOS_REJECTED` across `sqlite`, `duckdb`, `opensearch_dsl` compilation and `InMemoryOpenSearchDslEngine` evaluation (`5,800` ops/batch over `200` runs/batch).
- **Bounded Latency:** **`0.1735 ms`** single-call worst-case `p99` (`1.3897 ms` single-call max); **`535.94 ms` `p50`** batch (`542.19 ms` `p95`, `542.52 ms` `p99`, `cvPct: 0.84%`; **`10,822.16 ops/s`** `p50`, `10,697.45` `p95`, `10,690.85` `p99`).
- **Wildcard Backtracking Guard:** Evaluating a `50x` `*` wildcard (`*`×50 + `z`) over `10,000` `'a'` characters returned `0` matches (`wildcard50Over10kAsMatched: false`) cleanly via wildcard collapse.

### 12-Surface Active WAN Guard Verification

All **`12 / 12`** Node.js networking surfaces actively probed under [`scripts/wan-egress-guard.mjs`](../scripts/wan-egress-guard.mjs) were blocked fail-closed with **`ERR_WAN_EGRESS_NONZERO`** (`wanEgressBytes: 0`, `wanBlockedAttemptsAfterReset: 0`):

`net.Socket.connect`, `tls.connect`, `http.request`, `http.get`, `https.request`, `https.get`, `http2.connect`, `dgram.createSocket`, `dns.lookup`, `dns.promises.lookup`, `globalThis.fetch`, and `globalThis.WebSocket`.

### SQLite-Only Footprint with `--omit=optional`

Measured across isolated child processes (`measuredBeforeClose: true`), simulating `npm install --omit=optional` / `pnpm --no-optional` deployments while verifying `DuckDbSigmaEngine.create()` fails closed with `ERR_SIGMA_DUCKDB_UNAVAILABLE` (`errDuckDbUnavailableVerified: true`):

| Configuration | Peak VmHWM (`MiB` / `KiB`) | Cold-Start `p50` (`ms`) | `p95` (`ms`) | `p99` (`ms`) | `cvPct` | Savings vs DuckDB-Enabled |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `duckdbEnabled` (optional `@duckdb/node-api` loaded) | `155.43` (`159,160`) | `162.12` | `163.34` | `163.96` | `0.63%` | Baseline |
| `sqliteOnly` (`--omit=optional` simulation) | **`80.82`** (`82,764`) | **`95.59`** | `97.07` | `97.39` | `1.15%` | **`48.00%` RSS saved** (`76,396 KiB`), **`1.696x`** faster cold start |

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
