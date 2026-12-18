# J-Sigma Benchmark Suite (`2.0.0`)

Reproducible, offline-sovereign benchmark harness for **`J-Sigma`** (`@j-tech-sa/sigma`). All benchmark runs execute under `--import ./scripts/wan-egress-guard.mjs` (`0.0 B` WAN egress), using deterministic synthetic corpora (`mulberry32`, seed `20261215`) compliant with Saudi PDPL Article 29.

---

## Contents

- [Architecture and Four-Suite Layout](#architecture-and-four-suite-layout)
- [Schema 2.0.0 Statistical Invariants](#schema-200-statistical-invariants)
- [Isolated Memory and CPU Pinning](#isolated-memory-and-cpu-pinning)
- [Hardware Profile and Customer Edge SLA](#hardware-profile-and-customer-edge-sla)
- [Opt-In BYO SigmaHQ and Local Comparator Usage](#opt-in-byo-sigmahq-and-local-comparator-usage)
- [CLI Usage](#cli-usage)

---

## Architecture and Four-Suite Layout

| Suite / Module | Scope | Output Artifact (`benchmarks/results/`) |
| :--- | :--- | :--- |
| [suite1-engine-shootout.mjs](./suite1-engine-shootout.mjs) | Cold-start probes (`dist/src/core/cli-bin.js --version`, ESM 6-dialect import, SQLite/DuckDB init) + 6-dialect compilation throughput (`300` calibrated rules) | `suite1-shootout-c0.json`, `suite1-shootout-c0-7.json` |
| [suite2-sigmahq-coverage.mjs](./suite2-sigmahq-coverage.mjs) | Multi-dialect coverage, Windows vs non-Windows breakdown, `ERR_SIGMA_*` error histogram, and optional parity comparison | `suite2-sigmahq-coverage.json` |
| [suite3-scale-crossover.mjs](./suite3-scale-crossover.mjs) | Isolated SQLite vs DuckDB scaling ladder (`1k`–`100k` events × `100` rules), `100k × 1,500` (`256MB` memory limit), and `10k × 1,500` exact parity anchor | `suite3-scale-c0.json`, `suite3-scale-c0-7.json` |
| [suite4-adversarial-portability.mjs](./suite4-adversarial-portability.mjs) | ReDoS torture (`ERR_SIGMA_REGEX_REDOS_REJECTED`), 12-surface active WAN block probe, and `--omit=optional` SQLite-only RSS comparison | `suite4-adversarial-portability.json` |
| [lib/stats.mjs](./lib/stats.mjs) | Distribution calculations, quantile interpolation, sample `cvPct`, and latency-derived throughput | Shared helper |
| [lib/wan-guard-check.mjs](./lib/wan-guard-check.mjs) | Offline guard verification and 12-surface active block probe | Shared helper |
| [lib/provenance.mjs](./lib/provenance.mjs) | `/proc/self/status` `VmHWM`, `Cpus_allowed_list`, governor, thermal/load snapshots, and SHA-256 helpers | Shared helper |
| [lib/synthetic-generator.mjs](./lib/synthetic-generator.mjs) | Stratified 6-family OCSF rules & synthetic PDPL Article 29 events (`0.5%`–`5.0%` selectivity) | Shared helper |

---

## Schema 2.0.0 Statistical Invariants

Every latency distribution in Schema `2.0.0` reports raw sample transparency and strict quantile ordering computed directly from the rounded `samplesMs[]` array in [lib/stats.mjs](./lib/stats.mjs):

- **Warmup Discipline:** `warmupIterations >= 5` discarded warmups (`discardedWarmup: true`) followed by `measuredIterations >= 10` timed runs.
- **Full Quantile & Spread Summary:** `minMs`, `q25Ms`, `p50Ms`, `q75Ms`, `iqrMs` (`q75Ms - q25Ms`), `p95Ms`, `p99Ms`, `maxMs`, `meanMs`, `stdDevMs` (`n - 1` sample denominator), `cvPct`, and full `samplesMs[]`.
- **Monotonicity Invariant:** `0 < minMs <= q25Ms <= p50Ms <= q75Ms <= p95Ms <= p99Ms <= maxMs`.
- **Latency-Derived Throughput:** `deriveLatencyThroughput(unitCount, dist)` computes `p50PerSec`, `meanPerSec`, `p95PerSec`, and `p99PerSec` directly as `unitCount / (latencyMs / 1000)`, guaranteeing `p99PerSec <= p95PerSec <= p50PerSec` with zero `p95` throughput inversions.
- **Calibrated Selectivity:** Synthetic scaling rules span `windows/process_creation`, `windows/registry_event`, `windows/network_connection`, `linux/auditd`, `aws/cloudtrail`, and `windows/dns_query` across `8` modifiers (`equals`, `contains`, `startswith`, `endswith`, `re`, `cidr`, `windash`, `base64`), maintaining `0.5% <= selectivity <= 5.0%` (`rulesWithZeroMatches === 0` and `rulesAt100PctMatches === 0`).

---

## Isolated Memory and CPU Pinning

- **Process Isolation:** Cold-start probes in [suite1-engine-shootout.mjs](./suite1-engine-shootout.mjs), every `(engine, eventCount, ruleCount)` cell in [suite3-scale-crossover.mjs](./suite3-scale-crossover.mjs), and `--omit=optional` probes in [suite4-adversarial-portability.mjs](./suite4-adversarial-portability.mjs) spawn fresh Node.js child processes preloaded with [wan-egress-guard.mjs](../scripts/wan-egress-guard.mjs).
- **Peak Memory (`VmHWM`):** Each child reads `/proc/self/status` `VmHWM` and `VmRSS` **before** calling `.close()` (`measuredBeforeClose: true`, `peakVmHwmKiB > 0`), preventing cross-engine allocator reuse from distorting peak RSS.
- **Affinity Pinning:** Single-core `c0` runs under `taskset -c 0` (`procCpusAllowedList: "0"`, `availableParallelism: 1`) and multi-core `c0-7` runs under `taskset -c 0-7` (`procCpusAllowedList: "0-7"`, `availableParallelism: 8`).

---

## Hardware Profile and Customer Edge SLA

- **Developer Benchmark Host:** HP ZBook Fury G1i 16 (`Intel Core Ultra 9 285HX`, `128 GiB DDR5`), running CPU-only execution (`executionTarget: "cpu_only"`, `gpuUsedMiB: 0`, `CUDA_VISIBLE_DEVICES=""`).
- **Customer Edge SLA Target:** All core single-event workloads are engineered for CPU-only edge nodes with `0 MiB` GPU VRAM (`customerEdgeSlaGpuVramMiB: 0`), `256MB` default DuckDB memory limit (`DEFAULT_DUCKDB_MEMORY_LIMIT`), and `<= 512 MiB` edge RSS envelope (`customerEdgeSlaMaxRssMiB: 512`), verified alongside `--omit=optional` SQLite-only memory footprints in Suite 4.
- **Environmental Provenance:** Pre- and post-run snapshots (`envPre`, `envPost`) record `/proc/loadavg`, CPU scaling governor, and `/sys/class/thermal/thermal_zone*` temperatures.

---

## Opt-In BYO SigmaHQ and Local Comparator Usage

`@j-tech-sa/sigma` ships strictly under `Apache-2.0` with **zero** bundled `DRL-1.1` rules or `LGPL-2.1` dependencies (see [package.json](../package.json) and [BENCHMARKS.md](../docs/BENCHMARKS.md)). External rule corpora and comparators are strictly opt-in:

```bash
# 1. Opt-in: fetch pinned SigmaHQ corpus into git-ignored .bench-cache/sigmahq/
#    Pinned commit SHA: 97a340da810a1dc0a0f937caf462c912a9923528
pnpm bench:byo:fetch-sigmahq

# 2. Run Suite 2 against the pinned BYO corpus (or pass --sigmahq-dir <path>)
node --import ./scripts/wan-egress-guard.mjs benchmarks/suite2-sigmahq-coverage.mjs \
  --pin c0-7 --out /tmp/suite2-sigmahq-coverage.json

# 3. Optional: enable local Python pySigma comparator when installed in a user venv
node --import ./scripts/wan-egress-guard.mjs benchmarks/suite1-engine-shootout.mjs \
  --pin c0-7 --with-pysigma --pysigma-python /path/to/venv/bin/python3 --out /tmp/suite1.json
```

When `--with-pysigma` is omitted or no local `sigma` Python package is installed, benchmarks fail-safe cleanly (`status: "skipped_not_requested"` or `"unavailable"`).

---

## CLI Usage

```bash
# Fast offline synthetic smoke verification (writes to isolated temp directory, leaves benchmarks/results/ untouched)
pnpm bench:smoke

# Full 4-suite benchmark run across c0 and c0-7 pins (writes Schema 2.0.0 artifacts + SHA256SUMS.txt)
pnpm bench:run

# Verify sealed benchmark artifacts, SHA256SUMS.txt, monotonicity, selectivity, and parity invariants
pnpm bench:verify
```
