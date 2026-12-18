// SPDX-License-Identifier: Apache-2.0
/**
 * Runtime provenance, isolated memory (VmHWM), thermal/governor, and SHA-256 helpers.
 */

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { roundNum } from './stats.mjs';
import { getWanGuardMetrics } from './wan-guard-check.mjs';

export const SCHEMA_VERSION = '2.0.0';
export const PACKAGE_NAME = '@j-tech-sa/sigma';
export const DEFAULT_DUCKDB_MEMORY_LIMIT = '256MB';
export const REQUIRED_SUITE_FILES = [
  'suite1-shootout-c0.json',
  'suite1-shootout-c0-7.json',
  'suite2-sigmahq-coverage.json',
  'suite3-scale-c0.json',
  'suite3-scale-c0-7.json',
  'suite4-adversarial-portability.json',
];

function readTextSafe(filePath) {
  try {
    return fs.readFileSync(filePath, 'utf8');
  } catch {
    return null;
  }
}

export function readProcVmHwmKiB() {
  const raw = readTextSafe('/proc/self/status');
  if (raw) {
    const hwmMatch = /^VmHWM:\s+(\d+)\s+kB/m.exec(raw);
    const rssMatch = /^VmRSS:\s+(\d+)\s+kB/m.exec(raw);
    const peakVmHwmKiB = hwmMatch ? Number(hwmMatch[1]) : 0;
    const peakVmRssKiB = rssMatch ? Number(rssMatch[1]) : 0;
    if (peakVmHwmKiB > 0 || peakVmRssKiB > 0) {
      return {
        peakVmHwmKiB: peakVmHwmKiB > 0 ? peakVmHwmKiB : peakVmRssKiB,
        peakVmRssKiB: peakVmRssKiB > 0 ? peakVmRssKiB : peakVmHwmKiB,
        source: 'proc_self_status',
      };
    }
  }
  const fallbackKiB = Math.max(1, Math.round(process.memoryUsage().rss / 1024));
  return {
    peakVmHwmKiB: fallbackKiB,
    peakVmRssKiB: fallbackKiB,
    source: 'process_memory_usage_fallback',
  };
}

export function readProcCpusAllowedList() {
  const raw = readTextSafe('/proc/self/status');
  if (!raw) return 'unknown';
  const match = /^Cpus_allowed_list:\s*([^\r\n]+)/m.exec(raw);
  return match?.[1]?.trim() || 'unknown';
}

export function readCpuGovernor() {
  const direct = readTextSafe('/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor');
  if (direct && direct.trim()) {
    return direct.trim();
  }
  try {
    const cpuBase = '/sys/devices/system/cpu';
    for (const entry of fs.readdirSync(cpuBase)) {
      if (!/^cpu\d+$/.test(entry)) continue;
      const gov = readTextSafe(path.join(cpuBase, entry, 'cpufreq', 'scaling_governor'));
      if (gov && gov.trim()) {
        return gov.trim();
      }
    }
  } catch {
    // Ignore missing cpufreq sysfs
  }
  return 'unknown';
}

export function readEnvSnapshot() {
  const loadRaw = readTextSafe('/proc/loadavg');
  let loadAvg1m = 0;
  let loadAvg5m = 0;
  let loadAvg15m = 0;
  if (loadRaw) {
    const parts = loadRaw.trim().split(/\s+/);
    loadAvg1m = Number(parts[0] ?? 0) || 0;
    loadAvg5m = Number(parts[1] ?? 0) || 0;
    loadAvg15m = Number(parts[2] ?? 0) || 0;
  } else {
    const avg = os.loadavg();
    loadAvg1m = roundNum(avg[0] ?? 0, 2);
    loadAvg5m = roundNum(avg[1] ?? 0, 2);
    loadAvg15m = roundNum(avg[2] ?? 0, 2);
  }

  const thermalZones = [];
  const thermalRoot = '/sys/class/thermal';
  try {
    const entries = fs.readdirSync(thermalRoot).filter((n) => n.startsWith('thermal_zone')).sort();
    for (const zone of entries) {
      const zoneDir = path.join(thermalRoot, zone);
      const typeRaw = readTextSafe(path.join(zoneDir, 'type'));
      const tempRaw = readTextSafe(path.join(zoneDir, 'temp'));
      if (tempRaw === null) continue;
      const milliC = Number(tempRaw.trim());
      if (!Number.isFinite(milliC)) continue;
      thermalZones.push({
        zone,
        type: typeRaw ? typeRaw.trim() : 'unknown',
        tempC: roundNum(milliC / 1000, 1),
      });
    }
  } catch {
    // Ignore missing thermal sysfs
  }

  return {
    capturedAtIso: new Date().toISOString(),
    loadAvg1m: roundNum(loadAvg1m, 2),
    loadAvg5m: roundNum(loadAvg5m, 2),
    loadAvg15m: roundNum(loadAvg15m, 2),
    cpuGovernor: readCpuGovernor(),
    thermalZones,
  };
}

export function readGitCommitSha(repoRoot) {
  try {
    const out = execFileSync('git', ['rev-parse', 'HEAD'], {
      cwd: repoRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    return /^[0-9a-f]{40}$/i.test(out) ? out : 'unknown';
  } catch {
    return 'unknown';
  }
}

export function readPackageMeta(repoRoot) {
  const pkgPath = path.join(repoRoot, 'package.json');
  const pkgRaw = readTextSafe(pkgPath);
  const pkg = pkgRaw ? JSON.parse(pkgRaw) : {};
  const packageName = typeof pkg.name === 'string' ? pkg.name : PACKAGE_NAME;
  const packageVersion = typeof pkg.version === 'string' ? pkg.version : '0.0.0';

  const duckdbPkgPath = path.join(repoRoot, 'node_modules', '@duckdb', 'node-api', 'package.json');
  const duckdbRaw = readTextSafe(duckdbPkgPath);
  let duckdbVersion = 'unavailable';
  if (duckdbRaw) {
    const dPkg = JSON.parse(duckdbRaw);
    if (typeof dPkg.version === 'string' && dPkg.version.trim()) {
      duckdbVersion = dPkg.version.trim();
    }
  } else if (typeof pkg.optionalDependencies?.['@duckdb/node-api'] === 'string') {
    duckdbVersion = pkg.optionalDependencies['@duckdb/node-api'];
  }

  return {
    packageName,
    packageVersion,
    duckdbVersion,
  };
}

export function sha256Hex(input) {
  return crypto.createHash('sha256').update(input).digest('hex');
}

export function buildProvenance({
  repoRoot,
  pinLabel,
  envPre,
  envPost,
  duckdbMemoryLimit = DEFAULT_DUCKDB_MEMORY_LIMIT,
  eventCorpusSha256,
  ruleCorpusSha256,
  corpusSha256,
  sigmahqCommitSha = null,
  comparatorInfo = null,
}) {
  const pkgMeta = readPackageMeta(repoRoot);
  const gitCommitSha = readGitCommitSha(repoRoot);
  const cpus = os.cpus();
  const cpuModel = cpus[0]?.model?.trim() || 'unknown';
  const totalMemMiB = Math.round(os.totalmem() / (1024 * 1024));
  const wan = getWanGuardMetrics();

  return {
    schemaVersion: SCHEMA_VERSION,
    packageName: PACKAGE_NAME,
    packageVersion: pkgMeta.packageVersion,
    gitCommitSha,
    nodeVersion: process.version,
    duckdbVersion: pkgMeta.duckdbVersion,
    duckdbMemoryLimit,
    platform: os.platform(),
    arch: os.arch(),
    kernelRelease: os.release(),
    cpuModel,
    cpuCoresVisible: cpus.length,
    availableParallelism: os.availableParallelism(),
    cpuGovernor: readCpuGovernor(),
    procCpusAllowedList: readProcCpusAllowedList(),
    envPre,
    envPost,
    totalMemMiB,
    cudaVisibleDevices: process.env.CUDA_VISIBLE_DEVICES ?? '',
    gpuUsedMiB: 0,
    hardwareProfile: {
      executionTarget: 'cpu_only',
      hostLabel: 'HP ZBook Fury G1i 16 (Intel Core Ultra 9 285HX, 128 GiB DDR5)',
      customerEdgeSlaMaxRssMiB: 512,
      customerEdgeSlaGpuVramMiB: 0,
      duckdbMemoryLimit,
    },
    pinLabel,
    wanGuardActive: wan.wanGuardActive,
    wanEgressBytes: wan.wanEgressBytes,
    wanBlockedAttempts: wan.wanBlockedAttempts,
    prng: 'mulberry32',
    seed: 20261215,
    eventCorpusSha256,
    ruleCorpusSha256,
    corpusSha256,
    ...(sigmahqCommitSha ? { sigmahqCommitSha } : {}),
    ...(comparatorInfo ? { comparator: comparatorInfo } : {}),
  };
}
