// SPDX-License-Identifier: Apache-2.0
/**
 * Offline WAN-egress guard assertions and 12-surface active block probe.
 */

import dgram from 'node:dgram';
import dns from 'node:dns';
import dnsPromises from 'node:dns/promises';
import http from 'node:http';
import http2 from 'node:http2';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';

export function assertWanGuardActive() {
  const guard = globalThis.__JSIGMA_WAN_GUARD__;
  if (!guard || guard.active !== true) {
    const err = new Error(
      'ERR_BENCH_WAN_GUARD_INACTIVE: Benchmarks must run under node --import ./scripts/wan-egress-guard.mjs',
    );
    err.code = 'ERR_BENCH_WAN_GUARD_INACTIVE';
    throw err;
  }
  return guard;
}

export function getWanGuardMetrics() {
  const guard = assertWanGuardActive();
  return {
    wanGuardActive: true,
    wanEgressBytes: Number(guard.getWanEgressBytes()),
    wanBlockedAttempts: Number(guard.getBlockedAttempts()),
  };
}

function isExpectedWanBlockError(err) {
  return (
    err instanceof Error &&
    (err.code === 'ERR_WAN_EGRESS_NONZERO' || err.message.includes('ERR_WAN_EGRESS_NONZERO'))
  );
}

async function runSurfaceProbe(surface, fn) {
  try {
    await fn();
    return {
      surface,
      blocked: false,
      errorCode: 'NONE',
    };
  } catch (err) {
    const blocked = isExpectedWanBlockError(err);
    return {
      surface,
      blocked,
      errorCode: blocked ? 'ERR_WAN_EGRESS_NONZERO' : String(err?.code ?? 'UNEXPECTED_ERROR'),
    };
  }
}

export async function probeAllGuardedNetworkSurfaces() {
  const guard = assertWanGuardActive();
  const surfaces = [];

  try {
    surfaces.push(
      await runSurfaceProbe('net.Socket.connect', () => {
        const sock = new net.Socket();
        try {
          sock.connect({ host: '192.0.2.1', port: 80 });
        } finally {
          sock.destroy();
        }
      }),
    );

    surfaces.push(
      await runSurfaceProbe('tls.connect', () => {
        const sock = tls.connect({ host: '192.0.2.1', port: 443 });
        sock?.destroy?.();
      }),
    );

    surfaces.push(
      await runSurfaceProbe('http.request', () => {
        const req = http.request('http://192.0.2.1:80/');
        req?.destroy?.();
      }),
    );

    surfaces.push(
      await runSurfaceProbe('http.get', () => {
        const req = http.get('http://192.0.2.1:80/');
        req?.destroy?.();
      }),
    );

    surfaces.push(
      await runSurfaceProbe('https.request', () => {
        const req = https.request('https://192.0.2.1:443/');
        req?.destroy?.();
      }),
    );

    surfaces.push(
      await runSurfaceProbe('https.get', () => {
        const req = https.get('https://192.0.2.1:443/');
        req?.destroy?.();
      }),
    );

    surfaces.push(
      await runSurfaceProbe('http2.connect', () => {
        const sess = http2.connect('https://192.0.2.1:443');
        sess?.close?.();
      }),
    );

    surfaces.push(
      await runSurfaceProbe('dgram.createSocket', () => {
        const sock = dgram.createSocket('udp4');
        sock?.close?.();
      }),
    );

    surfaces.push(
      await runSurfaceProbe('dns.lookup', () => {
        dns.lookup('offline.invalid', () => {});
      }),
    );

    surfaces.push(
      await runSurfaceProbe('dns.promises.lookup', async () => {
        await dnsPromises.lookup('offline.invalid');
      }),
    );

    surfaces.push(
      await runSurfaceProbe('globalThis.fetch', async () => {
        await globalThis.fetch('https://offline.invalid/');
      }),
    );

    surfaces.push(
      await runSurfaceProbe('globalThis.WebSocket', () => {
        const ws = new globalThis.WebSocket('wss://offline.invalid/');
        ws?.close?.();
      }),
    );
  } finally {
    guard.resetBlockedAttemptsForTest();
  }

  const wanBlockedAttemptsAfterReset = Number(guard.getBlockedAttempts());
  const wanEgressBytes = Number(guard.getWanEgressBytes());
  const allSurfacesBlocked =
    surfaces.length === 12 &&
    surfaces.every((entry) => entry.blocked === true && entry.errorCode === 'ERR_WAN_EGRESS_NONZERO');

  return {
    probedSurfacesCount: surfaces.length,
    allSurfacesBlocked,
    surfaces,
    wanEgressBytes,
    wanBlockedAttemptsAfterReset,
  };
}
