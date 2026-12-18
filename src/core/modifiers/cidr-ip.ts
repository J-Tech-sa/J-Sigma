// SPDX-License-Identifier: Apache-2.0
/**
 * IPv4 / IPv6 Address Parsers, Direct CIDR Matching & Decimal-Trie Octet Regex Helpers.
 */

const OCTET_ANY_RE = '(?:0|1\\d{0,2}|2(?:[0-4]\\d?|5[0-5]?|[6-9])?|[3-9]\\d?)';

interface DecimalTrieNode {
  terminal: boolean;
  readonly children: Map<number, DecimalTrieNode>;
}

function formatDecimalDigitClass(digits: readonly number[]): string {
  if (digits.length === 1) return String(digits[0]!);
  const ranges: string[] = [];
  let start = digits[0]!;
  let prev = start;
  for (let i = 1; i <= digits.length; i += 1) {
    const cur = digits[i];
    if (cur !== undefined && cur === prev + 1) {
      prev = cur;
      continue;
    }
    if (prev === start) {
      ranges.push(String(start));
    } else if (prev === start + 1) {
      ranges.push(`${start}${prev}`);
    } else {
      ranges.push(`${start}-${prev}`);
    }
    if (cur !== undefined) {
      start = cur;
      prev = cur;
    }
  }
  return `[${ranges.join('')}]`;
}

function renderDecimalTrie(trieNode: DecimalTrieNode): string {
  if (trieNode.children.size === 0) return '';
  const groups = new Map<string, number[]>();
  const sortedDigits = Array.from(trieNode.children.keys()).sort((a, b) => a - b);
  for (const digit of sortedDigits) {
    const childPat = renderDecimalTrie(trieNode.children.get(digit)!);
    const existing = groups.get(childPat);
    if (existing) {
      existing.push(digit);
    } else {
      groups.set(childPat, [digit]);
    }
  }

  const alts: string[] = [];
  for (const [childPat, digits] of groups.entries()) {
    alts.push(`${formatDecimalDigitClass(digits)}${childPat}`);
  }

  if (alts.length === 1) {
    const single = alts[0]!;
    if (!trieNode.terminal) return single;
    if (/^(?:\d|\[[^\]]+\])$/.test(single)) {
      return `${single}?`;
    }
    return `(?:${single})?`;
  }

  const union = `(?:${alts.join('|')})`;
  return trieNode.terminal ? `${union}?` : union;
}

function digitRangePattern(min: number, max: number): string {
  if (min === 0 && max === 255) return OCTET_ANY_RE;
  if (min === max) return String(min);
  const root: DecimalTrieNode = { terminal: false, children: new Map() };
  for (let n = min; n <= max; n += 1) {
    let cur = root;
    const s = String(n);
    for (let i = 0; i < s.length; i += 1) {
      const d = s.charCodeAt(i) - 48;
      let next = cur.children.get(d);
      if (!next) {
        next = { terminal: false, children: new Map() };
        cur.children.set(d, next);
      }
      cur = next;
    }
    cur.terminal = true;
  }
  return renderDecimalTrie(root);
}

/**
 * Parses a dotted-quad IPv4 literal into an unsigned 32-bit integer, returning `null` on invalid addresses.
 */
export function parseIpv4ToUint32(addr: string): number | null {
  const parts = addr.trim().split('.');
  if (parts.length !== 4) return null;
  const nums = parts.map((p) => (/^\d{1,3}$/.test(p) ? Number(p) : -1));
  if (nums.some((n) => n < 0 || n > 255)) return null;
  return (((nums[0]! << 24) | (nums[1]! << 16) | (nums[2]! << 8) | nums[3]!) >>> 0);
}

/**
 * Parses a full, compressed (`::`), IPv4-mapped, or zone-scoped IPv6 address into 8 big-endian 16-bit hextets.
 */
export function parseIpv6ToHextets(addr: string): number[] | null {
  const trimmed = addr.trim().toLowerCase();
  const pctIdx = trimmed.indexOf('%');
  let clean = trimmed;
  if (pctIdx !== -1) {
    const zone = trimmed.slice(pctIdx + 1);
    if (!/^[0-9a-z_.-]+$/.test(zone)) return null;
    clean = trimmed.slice(0, pctIdx);
  }
  if (!clean || !clean.includes(':')) return null;
  const parts = clean.split('::');
  if (parts.length > 2) return null;

  const parseSide = (side: string): number[] | null => {
    if (!side) return [];
    const tokens = side.split(':');
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i]!;
      if (tok.includes('.')) {
        if (i !== tokens.length - 1) return null;
        const v4 = tok.split('.');
        if (v4.length !== 4) return null;
        const b = v4.map((x) => (/^\d{1,3}$/.test(x) ? Number(x) : -1));
        if (b.some((n) => n < 0 || n > 255)) return null;
        out.push(((b[0]! << 8) | b[1]!) >>> 0, ((b[2]! << 8) | b[3]!) >>> 0);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
        out.push(Number.parseInt(tok, 16));
      }
    }
    return out;
  };

  if (parts.length === 1) {
    const groups = parseSide(parts[0]!);
    return groups && groups.length === 8 ? groups : null;
  }

  const left = parseSide(parts[0]!);
  const right = parseSide(parts[1]!);
  if (!left || !right) return null;
  const fillCount = 8 - (left.length + right.length);
  if (fillCount < 1) return null;
  return [...left, ...Array<number>(fillCount).fill(0), ...right];
}

/**
 * Parses an IPv6 address into an unsigned 128-bit `bigint`, returning `null` if malformed.
 */
export function parseIpv6ToBigInt(addr: string): bigint | null {
  const hextets = parseIpv6ToHextets(addr);
  if (!hextets) return null;
  let val = 0n;
  for (const h of hextets) {
    val = (val << 16n) | BigInt(h);
  }
  return val;
}

/**
 * Evaluates whether `ipRaw` falls within the IPv4 or IPv6 `cidrRaw` network block.
 */
export function matchIpCidr(ipRaw: string, cidrRaw: string): boolean {
  const trimmedCidr = cidrRaw.trim();
  const slashIdx = trimmedCidr.lastIndexOf('/');
  if (slashIdx <= 0) return false;
  const netPart = trimmedCidr.slice(0, slashIdx).trim();
  const prefixStr = trimmedCidr.slice(slashIdx + 1).trim();

  if (netPart.includes(':')) {
    if (!/^\d{1,3}$/.test(prefixStr)) return false;
    const prefix = Number(prefixStr);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) return false;
    const netBig = parseIpv6ToBigInt(netPart);
    const ipBig = parseIpv6ToBigInt(ipRaw);
    if (netBig === null || ipBig === null) return false;
    if (prefix === 0) return true;
    const shift = BigInt(128 - prefix);
    return (ipBig >> shift) === (netBig >> shift);
  }

  if (!/^\d{1,2}$/.test(prefixStr)) return false;
  const prefix = Number(prefixStr);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
  const netU32 = parseIpv4ToUint32(netPart);
  const ipU32 = parseIpv4ToUint32(ipRaw);
  if (netU32 === null || ipU32 === null) return false;
  if (prefix === 0) return true;
  const mask = (0xffffffff << (32 - prefix)) >>> 0;
  return ((ipU32 & mask) >>> 0) === ((netU32 & mask) >>> 0);
}

/**
 * Builds an exact dotted-quad IPv4 regex body covering the address block `[netInt, prefix]`.
 */
export function buildIpv4AddressRegexBody(netInt: number, prefix: number): string {
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const start = (netInt & mask) >>> 0;
  const end = (start | (~mask >>> 0)) >>> 0;
  const sOctets = [
    (start >>> 24) & 0xff,
    (start >>> 16) & 0xff,
    (start >>> 8) & 0xff,
    start & 0xff,
  ];
  const eOctets = [
    (end >>> 24) & 0xff,
    (end >>> 16) & 0xff,
    (end >>> 8) & 0xff,
    end & 0xff,
  ];
  return sOctets.map((sVal, idx) => digitRangePattern(sVal, eOctets[idx]!)).join('\\.');
}
