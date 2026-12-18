// SPDX-License-Identifier: Apache-2.0
/**
 * Statistical distribution and latency-derived throughput utilities for J-Sigma benchmarks.
 */

export function isFinitePositive(val) {
  return typeof val === 'number' && Number.isFinite(val) && val > 0;
}

export function isFiniteNonNegative(val) {
  return typeof val === 'number' && Number.isFinite(val) && val >= 0;
}

export function roundNum(val, decimals = 4) {
  if (typeof val !== 'number' || !Number.isFinite(val)) {
    throw new Error(`ERR_BENCH_STATS: Expected finite number for roundNum, got ${String(val)}`);
  }
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 12) {
    throw new Error(`ERR_BENCH_STATS: Invalid decimals (${String(decimals)})`);
  }
  const rounded = Number(val.toFixed(decimals));
  return Object.is(rounded, -0) ? 0 : rounded;
}

export function quantileSorted(sorted, q) {
  if (!Array.isArray(sorted) || sorted.length === 0) {
    throw new Error('ERR_BENCH_STATS: quantileSorted requires a non-empty sorted array');
  }
  if (typeof q !== 'number' || !Number.isFinite(q) || q < 0 || q > 1) {
    throw new Error(`ERR_BENCH_STATS: Quantile q must be in [0, 1], got ${String(q)}`);
  }
  const n = sorted.length;
  if (n === 1) {
    return sorted[0];
  }
  const pos = (n - 1) * q;
  const lo = Math.floor(pos);
  const hi = Math.ceil(pos);
  const w = pos - lo;
  return sorted[lo] * (1 - w) + sorted[hi] * w;
}

export function computeLatencyDistribution(
  rawSamplesMs,
  { warmupIterations = 5, discardedWarmup = true, decimals = 4 } = {},
) {
  if (!Array.isArray(rawSamplesMs) || rawSamplesMs.length === 0) {
    throw new Error('ERR_BENCH_STATS: computeLatencyDistribution requires non-empty rawSamplesMs');
  }

  const samplesMs = rawSamplesMs.map((v, idx) => {
    if (v === null || v === undefined || typeof v === 'boolean') {
      throw new Error(`ERR_BENCH_STATS: Non-numeric sample at index ${idx}: ${String(v)}`);
    }
    const num = Number(v);
    if (!Number.isFinite(num)) {
      throw new Error(`ERR_BENCH_STATS: Non-finite sample at index ${idx}: ${String(v)}`);
    }
    const clamped = Math.max(num, 0.0001);
    const rounded = roundNum(clamped, decimals);
    return Math.max(rounded, 0.0001);
  });

  const sorted = [...samplesMs].sort((a, b) => a - b);
  const n = sorted.length;

  const minMs = roundNum(sorted[0], decimals);
  const q25Ms = roundNum(quantileSorted(sorted, 0.25), decimals);
  const p50Ms = roundNum(quantileSorted(sorted, 0.5), decimals);
  const q75Ms = roundNum(quantileSorted(sorted, 0.75), decimals);
  const iqrMs = roundNum(q75Ms - q25Ms, decimals);
  const p95Ms = roundNum(quantileSorted(sorted, 0.95), decimals);
  const p99Ms = roundNum(quantileSorted(sorted, 0.99), decimals);
  const maxMs = roundNum(sorted[n - 1], decimals);

  let sum = 0;
  for (const s of samplesMs) {
    sum += s;
  }
  const meanRaw = sum / n;
  const meanMs = roundNum(meanRaw, decimals);

  let stdDevMs = 0;
  if (n > 1) {
    let sqDiffSum = 0;
    for (const s of samplesMs) {
      const diff = s - meanRaw;
      sqDiffSum += diff * diff;
    }
    stdDevMs = roundNum(Math.sqrt(sqDiffSum / (n - 1)), decimals);
  }

  const cvPct = meanMs > 0 ? roundNum((stdDevMs / meanMs) * 100, decimals) : 0;

  if (
    !(
      0 < minMs &&
      minMs <= q25Ms &&
      q25Ms <= p50Ms &&
      p50Ms <= q75Ms &&
      q75Ms <= p95Ms &&
      p95Ms <= p99Ms &&
      p99Ms <= maxMs
    )
  ) {
    throw new Error('ERR_BENCH_STATS: Latency quantile monotonicity invariant violated');
  }

  return {
    warmupIterations,
    measuredIterations: n,
    discardedWarmup,
    minMs,
    q25Ms,
    p50Ms,
    q75Ms,
    iqrMs,
    p95Ms,
    p99Ms,
    maxMs,
    meanMs,
    stdDevMs,
    cvPct,
    samplesMs,
  };
}

export function deriveLatencyThroughput(unitCount, dist) {
  if (!isFinitePositive(unitCount)) {
    throw new Error(`ERR_BENCH_STATS: unitCount must be finite positive, got ${String(unitCount)}`);
  }
  if (
    !dist ||
    !isFinitePositive(dist.p50Ms) ||
    !isFinitePositive(dist.meanMs) ||
    !isFinitePositive(dist.p95Ms) ||
    !isFinitePositive(dist.p99Ms)
  ) {
    throw new Error('ERR_BENCH_STATS: deriveLatencyThroughput requires valid latency distribution');
  }

  const p50PerSec = roundNum(unitCount / (dist.p50Ms / 1000), 2);
  const meanPerSec = roundNum(unitCount / (dist.meanMs / 1000), 2);
  const p95PerSec = roundNum(unitCount / (dist.p95Ms / 1000), 2);
  const p99PerSec = roundNum(unitCount / (dist.p99Ms / 1000), 2);

  if (!(p99PerSec <= p95PerSec && p95PerSec <= p50PerSec)) {
    throw new Error('ERR_BENCH_STATS: Latency-derived throughput monotonicity invariant violated');
  }

  return {
    unitCount,
    p50PerSec,
    meanPerSec,
    p95PerSec,
    p99PerSec,
  };
}
