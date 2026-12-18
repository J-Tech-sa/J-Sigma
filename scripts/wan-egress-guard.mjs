// SPDX-License-Identifier: Apache-2.0
import module from 'node:module';
import net from 'node:net';
import tls from 'node:tls';
import http from 'node:http';
import https from 'node:https';
import http2 from 'node:http2';
import dgram from 'node:dgram';
import dns from 'node:dns';
import dnsPromises from 'node:dns/promises';

let blockedAttempts = 0;

function makeBlockedError(surface, target) {
  blockedAttempts += 1;
  const err = new Error(
    `ERR_WAN_EGRESS_NONZERO: Network socket/fetch egress disabled in J-Sigma offline mode (${surface}: ${String(target ?? 'unknown')})`,
  );
  err.code = 'ERR_WAN_EGRESS_NONZERO';
  return err;
}

const origSocketConnect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function blockedSocketConnect(...args) {
  const first = args[0];
  const target =
    typeof first === 'object' && first !== null
      ? first.path
        ? `unix:${first.path}`
        : `${first.host ?? 'localhost'}:${first.port ?? ''}`
      : args.slice(0, 2).join(':');
  throw makeBlockedError('net.Socket.connect', target);
};

const origTlsConnect = tls.connect;
tls.connect = function blockedTlsConnect(...args) {
  throw makeBlockedError('tls.connect', typeof args[0] === 'object' ? args[0]?.host : args[0]);
};

http.request = function blockedHttpRequest(urlOrOpts) {
  const target =
    typeof urlOrOpts === 'string' || urlOrOpts instanceof URL
      ? String(urlOrOpts)
      : `${urlOrOpts?.hostname ?? urlOrOpts?.host ?? 'unknown'}:${urlOrOpts?.port ?? 80}`;
  throw makeBlockedError('http.request', target);
};

http.get = function blockedHttpGet(urlOrOpts) {
  const target =
    typeof urlOrOpts === 'string' || urlOrOpts instanceof URL
      ? String(urlOrOpts)
      : `${urlOrOpts?.hostname ?? urlOrOpts?.host ?? 'unknown'}:${urlOrOpts?.port ?? 80}`;
  throw makeBlockedError('http.get', target);
};

https.request = function blockedHttpsRequest(urlOrOpts) {
  const target =
    typeof urlOrOpts === 'string' || urlOrOpts instanceof URL
      ? String(urlOrOpts)
      : `${urlOrOpts?.hostname ?? urlOrOpts?.host ?? 'unknown'}:${urlOrOpts?.port ?? 443}`;
  throw makeBlockedError('https.request', target);
};

https.get = function blockedHttpsGet(urlOrOpts) {
  const target =
    typeof urlOrOpts === 'string' || urlOrOpts instanceof URL
      ? String(urlOrOpts)
      : `${urlOrOpts?.hostname ?? urlOrOpts?.host ?? 'unknown'}:${urlOrOpts?.port ?? 443}`;
  throw makeBlockedError('https.get', target);
};

http2.connect = function blockedHttp2Connect(authority) {
  const target =
    typeof authority === 'string' || authority instanceof URL
      ? String(authority)
      : `${authority?.hostname ?? authority?.host ?? 'unknown'}:${authority?.port ?? 443}`;
  throw makeBlockedError('http2.connect', target);
};

dgram.createSocket = function blockedDgramCreateSocket() {
  throw makeBlockedError('dgram.createSocket', 'udp');
};

const DNS_DIRECT_METHODS = new Set(['lookup', 'lookupService', 'reverse']);

function isDnsQueryMethod(name) {
  return DNS_DIRECT_METHODS.has(name) || name.startsWith('resolve');
}

function formatDnsTarget(fnName, args) {
  if (fnName === 'lookupService') {
    return `${String(args[0] ?? 'unknown')}:${String(args[1] ?? '')}`;
  }
  return args[0];
}

function hookDnsObject(targetObj, prefix, isAsync) {
  if (!targetObj || typeof targetObj !== 'object') return;
  for (const fnName of Object.getOwnPropertyNames(targetObj)) {
    if (!isDnsQueryMethod(fnName) || typeof targetObj[fnName] !== 'function') continue;
    const surface = `${prefix}.${fnName}`;
    if (isAsync) {
      targetObj[fnName] = async function blockedDnsPromiseMethod(...args) {
        throw makeBlockedError(surface, formatDnsTarget(fnName, args));
      };
    } else {
      targetObj[fnName] = function blockedDnsMethod(...args) {
        throw makeBlockedError(surface, formatDnsTarget(fnName, args));
      };
    }
  }
}

hookDnsObject(dns, 'dns', false);
hookDnsObject(dns.Resolver?.prototype, 'dns', false);
hookDnsObject(dnsPromises, 'dns.promises', true);
hookDnsObject(dnsPromises.Resolver?.prototype, 'dns.promises', true);
if (dns.promises && dns.promises !== dnsPromises) {
  hookDnsObject(dns.promises, 'dns.promises', true);
  hookDnsObject(dns.promises.Resolver?.prototype, 'dns.promises', true);
}

if (typeof globalThis.fetch === 'function') {
  globalThis.fetch = async function blockedFetch(input) {
    throw makeBlockedError('globalThis.fetch', typeof input === 'string' ? input : input?.url);
  };
}

class BlockedWebSocket {
  static CONNECTING = 0;
  static OPEN = 1;
  static CLOSING = 2;
  static CLOSED = 3;

  constructor(url) {
    throw makeBlockedError('globalThis.WebSocket', url instanceof URL ? String(url) : url);
  }
}

globalThis.WebSocket = BlockedWebSocket;

module.syncBuiltinESMExports();

globalThis.__JSIGMA_WAN_GUARD__ = {
  active: true,
  mode: 'offline_zero_egress',
  getWanEgressBytes: () => 0,
  getBlockedAttempts: () => blockedAttempts,
  resetBlockedAttemptsForTest: () => {
    blockedAttempts = 0;
  },
  origSocketConnectRefCount: typeof origSocketConnect === 'function' && typeof origTlsConnect === 'function' ? 1 : 0,
};
