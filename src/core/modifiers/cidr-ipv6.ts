// SPDX-License-Identifier: Apache-2.0
/**
 * IPv4 & IPv6 CIDR SQL Predicate Compilers for SQLite (`cidr_match`) and DuckDB (Exact Regex).
 */

import { SIGMA_ERROR_CODES, SigmaError } from '../errors.js';
import type { SigmaResolvedFieldTarget } from '../schema-registry.js';
import { buildIpv4AddressRegexBody, parseIpv6ToHextets } from './cidr-ip.js';
import { buildRegexPredicate } from './regex-api.js';
import {
  resolveSqlTextExpr,
  type SqlDialect,
  type SqlPredicateFragment,
  targetFromColumnOrTarget,
} from './types.js';

const IPV6_HEX_GROUP_RE = '[\\da-f]{1,4}';
const IPV6_ZERO_GROUP_RE = '0{1,4}';

function formatHexNibbleRange(minNib: number, maxNib: number): string {
  if (minNib === maxNib) {
    return minNib.toString(16);
  }
  let inner = '';
  if (minNib <= 9) {
    const dEnd = Math.min(maxNib, 9);
    if (dEnd - minNib >= 2) {
      inner += `${minNib}-${dEnd}`;
    } else {
      for (let d = minNib; d <= dEnd; d += 1) inner += String(d);
    }
  }
  if (maxNib >= 10) {
    const aStart = Math.max(minNib, 10);
    if (maxNib - aStart >= 2) {
      inner += `${aStart.toString(16)}-${maxNib.toString(16)}`;
    } else {
      for (let a = aStart; a <= maxNib; a += 1) inner += a.toString(16);
    }
  }
  return `[${inner}]`;
}

function buildZeroPrefixedBoundedHex(nibbleIdx: number, maxNib: number): string {
  const allLow = formatHexNibbleRange(0, maxNib);
  const nzLow = formatHexNibbleRange(1, maxNib);
  const high = formatHexNibbleRange(maxNib + 1, 15);
  if (nibbleIdx === 0) {
    return `(?:${allLow}[\\da-f]{0,3}|${high}[\\da-f]{0,2})`;
  }
  if (nibbleIdx === 1) {
    return `(?:0?${allLow}[\\da-f]{2}|[\\da-f]{1,2})`;
  }
  if (nibbleIdx === 2) {
    return `(?:0(?:0?${allLow}[\\da-f]|[\\da-f]?)|${nzLow}[\\da-f]?|${high})`;
  }
  return `(?:0(?:0(?:0${allLow}?|${nzLow})?|${nzLow})?|${nzLow})`;
}

function formatOptionalZeros(count: number): string {
  if (count <= 0) return '';
  if (count === 1) return '0?';
  return `0{0,${count}}`;
}

function repeatColonSuffix(pat: string, count: number): string {
  if (count <= 0) return '';
  if (count === 1) return `:${pat}`;
  return `(?::${pat}){${count}}`;
}

function repeatColonPrefix(pat: string, count: number): string {
  if (count <= 0) return '';
  if (count === 1) return `${pat}:`;
  return `(?:${pat}:){${count}}`;
}

function formatColonGroupSeq(groups: readonly string[]): string {
  if (groups.length === 0) return '';
  const parts: string[] = [];
  let i = 0;
  while (i < groups.length) {
    const g = groups[i]!;
    let run = 1;
    while (i + run < groups.length && groups[i + run] === g) {
      run += 1;
    }
    if (i + run === groups.length) {
      if (run === 1) {
        parts.push(g);
      } else {
        parts.push(`${repeatColonPrefix(g, run - 1)}${g}`);
      }
      break;
    }
    parts.push(repeatColonPrefix(g, run));
    i += run;
  }
  return parts.join('');
}

function formatColonGroupPrefix(groups: readonly string[]): string {
  if (groups.length === 0) return '';
  const parts: string[] = [];
  let i = 0;
  while (i < groups.length) {
    const g = groups[i]!;
    let run = 1;
    while (i + run < groups.length && groups[i + run] === g) {
      run += 1;
    }
    parts.push(repeatColonPrefix(g, run));
    i += run;
  }
  return parts.join('');
}

function buildIpv6PrefixGroupPattern(
  lo: number,
  hi: number,
  isFull: boolean,
  remBits: number,
): string {
  if (isFull) {
    if (lo === 0) return IPV6_ZERO_GROUP_RE;
    const hHex = lo.toString(16);
    const leadZeros = 4 - hHex.length;
    return `${formatOptionalZeros(leadZeros)}${hHex}`;
  }

  const loHex = lo.toString(16).padStart(4, '0');
  const hiHex = hi.toString(16).padStart(4, '0');
  const nibbleIdx = Math.floor(remBits / 4);
  const nibbleRem = remBits % 4;
  if (nibbleRem === 0) {
    const fixed = loHex.slice(0, nibbleIdx);
    const rest = 4 - nibbleIdx;
    const trimmedFixed = fixed.replace(/^0+/, '');
    if (trimmedFixed.length === 0) {
      const tailAny = rest === 1 ? '[0-9a-f]' : `[0-9a-f]{1,${rest}}`;
      return `${formatOptionalZeros(nibbleIdx)}${tailAny}`;
    }
    const leadZeros = fixed.length - trimmedFixed.length;
    const tailExact = rest === 1 ? '[0-9a-f]' : `[0-9a-f]{${rest}}`;
    return `${formatOptionalZeros(leadZeros)}${trimmedFixed}${tailExact}`;
  }

  const fixedPrefix = loHex.slice(0, nibbleIdx);
  const minNib = Number.parseInt(loHex[nibbleIdx]!, 16);
  const maxNib = Number.parseInt(hiHex[nibbleIdx]!, 16);
  const prefixTrim = fixedPrefix.replace(/^0+/, '');
  if (prefixTrim.length === 0 && minNib === 0) {
    return buildZeroPrefixedBoundedHex(nibbleIdx, maxNib);
  }
  const nibClass = formatHexNibbleRange(minNib, maxNib);
  const tailLen = 3 - nibbleIdx;
  const leadZeros = fixedPrefix.length - prefixTrim.length;
  const tailExact = tailLen === 0 ? '' : tailLen === 1 ? '[0-9a-f]' : `[0-9a-f]{${tailLen}}`;
  return `${formatOptionalZeros(leadZeros)}${prefixTrim}${nibClass}${tailExact}`;
}

function buildColonLeft(prefixGroups: readonly string[], extraHexCount: number): string {
  if (prefixGroups.length === 0 && extraHexCount === 0) return '';
  if (prefixGroups.length === 0) {
    return `${IPV6_HEX_GROUP_RE}${repeatColonSuffix(IPV6_HEX_GROUP_RE, extraHexCount - 1)}`;
  }
  return `${formatColonGroupSeq(prefixGroups)}${repeatColonSuffix(IPV6_HEX_GROUP_RE, extraHexCount)}`;
}

function ipv6SuffixUpTo(maxGroups: number): string {
  if (maxGroups <= 0) return '';
  if (maxGroups === 1) return `(?:${IPV6_HEX_GROUP_RE})?`;
  return `(?:${IPV6_HEX_GROUP_RE}(?::${IPV6_HEX_GROUP_RE}){0,${maxGroups - 1}})?`;
}

function ipv6ColonSuffixUpTo(maxGroups: number): string {
  if (maxGroups <= 0) return '';
  if (maxGroups === 1) return `(?:${IPV6_HEX_GROUP_RE}:)?`;
  return `(?:${IPV6_HEX_GROUP_RE}:){0,${maxGroups}}`;
}

function ipv6ZeroPrefixRun(maxZeros: number): string {
  if (maxZeros <= 0) return '';
  if (maxZeros === 1) return `(?:${IPV6_ZERO_GROUP_RE}:)?`;
  return `(?:${IPV6_ZERO_GROUP_RE}:){0,${maxZeros}}`;
}

function buildPure8Ipv6Alternatives(
  groupPatterns: readonly string[],
  canBeZero: readonly boolean[],
): string[] {
  const pLen = groupPatterns.length;
  const alts: string[] = [buildColonLeft(groupPatterns, 8 - pLen)];

  for (let zStart = 0; zStart < 8; zStart += 1) {
    if (zStart < pLen) {
      if (!canBeZero[zStart]) continue;
      let runEnd = zStart;
      while (runEnd + 1 < pLen && canBeZero[runEnd + 1]) {
        runEnd += 1;
      }
      const left = formatColonGroupSeq(groupPatterns.slice(0, zStart));
      if (runEnd === pLen - 1) {
        alts.push(`${left}::${ipv6SuffixUpTo(8 - pLen)}`);
        if (zStart < pLen - 1) {
          const midZeros = ipv6ZeroPrefixRun(pLen - 2 - zStart);
          const remPrefix = groupPatterns[pLen - 1]!;
          const tail = repeatColonSuffix(IPV6_HEX_GROUP_RE, 8 - pLen);
          alts.push(`${left}::${midZeros}${remPrefix}${tail}`);
        }
      } else {
        const midZeros = ipv6ZeroPrefixRun(runEnd - zStart);
        const remPrefix = formatColonGroupSeq(groupPatterns.slice(runEnd + 1, pLen));
        const tail = repeatColonSuffix(IPV6_HEX_GROUP_RE, 8 - pLen);
        alts.push(`${left}::${midZeros}${remPrefix}${tail}`);
      }
    } else {
      const left = buildColonLeft(groupPatterns, zStart - pLen);
      alts.push(`${left}::${ipv6SuffixUpTo(7 - zStart)}`);
    }
  }

  return alts;
}

function buildMixed6Ipv6HeadAlternatives(
  groupPatterns: readonly string[],
  canBeZero: readonly boolean[],
): string[] {
  const p6 = Math.min(groupPatterns.length, 6);
  const headPatterns = groupPatterns.slice(0, p6);
  const alts: string[] = [`${buildColonLeft(headPatterns, 6 - p6)}:`];

  for (let zStart = 0; zStart < 6; zStart += 1) {
    if (zStart < p6) {
      if (!canBeZero[zStart]) continue;
      let runEnd6 = zStart;
      while (runEnd6 + 1 < p6 && canBeZero[runEnd6 + 1]) {
        runEnd6 += 1;
      }
      const left = formatColonGroupSeq(headPatterns.slice(0, zStart));
      if (runEnd6 === p6 - 1) {
        alts.push(`${left}::${ipv6ColonSuffixUpTo(6 - p6)}`);
        if (zStart < p6 - 1) {
          const midZeros = ipv6ZeroPrefixRun(p6 - 2 - zStart);
          const remPrefix = headPatterns[p6 - 1]!;
          const tail = repeatColonPrefix(IPV6_HEX_GROUP_RE, 6 - p6);
          alts.push(`${left}::${midZeros}${remPrefix}:${tail}`);
        }
      } else {
        const midZeros = ipv6ZeroPrefixRun(runEnd6 - zStart);
        const remPrefix = formatColonGroupPrefix(headPatterns.slice(runEnd6 + 1, p6));
        const tail = repeatColonPrefix(IPV6_HEX_GROUP_RE, 6 - p6);
        alts.push(`${left}::${midZeros}${remPrefix}${tail}`);
      }
    } else {
      const left = buildColonLeft(headPatterns, zStart - p6);
      alts.push(`${left}::${ipv6ColonSuffixUpTo(5 - zStart)}`);
    }
  }

  return alts;
}

/**
 * Compiles an IPv6 CIDR predicate to SQLite `cidr_match()` or DuckDB full-address regex matching.
 */
export function compileIpv6CidrPredicate(
  columnOrTarget: string | SigmaResolvedFieldTarget,
  cidrRaw: string,
  dialect: SqlDialect,
): SqlPredicateFragment {
  const target = targetFromColumnOrTarget(columnOrTarget);
  const colExpr = resolveSqlTextExpr(target, dialect);
  const slashIdx = cidrRaw.lastIndexOf('/');
  if (slashIdx <= 0) {
    throw new SigmaError(SIGMA_ERROR_CODES.ERR_SIGMA_INVALID_CIDR, `Invalid IPv6 CIDR '${cidrRaw}'`);
  }
  const addrPart = cidrRaw.slice(0, slashIdx).trim();
  const prefixStr = cidrRaw.slice(slashIdx + 1).trim();
  if (!/^\d{1,3}$/.test(prefixStr)) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_INVALID_CIDR,
      `Invalid IPv6 CIDR prefix '${cidrRaw}'`,
    );
  }
  const prefix = Number(prefixStr);
  const hextets = parseIpv6ToHextets(addrPart);
  if (!hextets || prefix < 0 || prefix > 128) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_INVALID_CIDR,
      `Out-of-range IPv6 CIDR '${cidrRaw}'`,
    );
  }

  if (dialect === 'sqlite') {
    return {
      sql: `cidr_match(${colExpr}, ?) = 1`,
      params: [`${addrPart}/${prefix}`],
    };
  }

  let addrBig = 0n;
  for (const h of hextets) {
    addrBig = (addrBig << 16n) | BigInt(h);
  }
  const hostBits = BigInt(128 - prefix);
  const maskBig = (((1n << 128n) - 1n) >> hostBits) << hostBits;
  const startBig = addrBig & maskBig;
  const endBig = startBig | ((1n << hostBits) - 1n);

  const toHextets = (val: bigint): number[] => {
    const out: number[] = [];
    for (let i = 7; i >= 0; i -= 1) {
      out.push(Number((val >> BigInt(i * 16)) & 0xffffn));
    }
    return out;
  };
  const sHextets = toHextets(startBig);
  const eHextets = toHextets(endBig);

  const fullGroups = Math.floor(prefix / 16);
  const remBits = prefix % 16;
  const groupPatterns: string[] = [];
  const canBeZero: boolean[] = [];

  for (let i = 0; i < fullGroups; i += 1) {
    const val = sHextets[i]!;
    groupPatterns.push(buildIpv6PrefixGroupPattern(val, val, true, 0));
    canBeZero.push(val === 0);
  }
  if (remBits > 0) {
    const lo = sHextets[fullGroups]!;
    const hi = eHextets[fullGroups]!;
    groupPatterns.push(buildIpv6PrefixGroupPattern(lo, hi, false, remBits));
    canBeZero.push(lo === 0);
  }

  const pure8Alts = buildPure8Ipv6Alternatives(groupPatterns, canBeZero);
  const v6Head6Alts = buildMixed6Ipv6HeadAlternatives(groupPatterns, canBeZero);
  const v4TailPattern =
    prefix <= 96
      ? buildIpv4AddressRegexBody(0, 0)
      : buildIpv4AddressRegexBody(((sHextets[6]! << 16) | sHextets[7]!) >>> 0, prefix - 96);
  const mixedAlt = `(?:${v6Head6Alts.join('|')})${v4TailPattern}`;
  const fullPattern = `(?i)^(?:${[...pure8Alts, mixedAlt].join('|')})(?:%[0-9a-z_.-]+)?$`;
  return {
    sql: `regexp_matches(${colExpr}, ?)`,
    params: [fullPattern],
  };
}

/**
 * Compiles an IPv4 or IPv6 CIDR match predicate for SQLite (`cidr_match`) or DuckDB (exact regex).
 */
export function compileCidrPredicate(
  columnOrTarget: string | SigmaResolvedFieldTarget,
  cidrRaw: string,
  dialect: SqlDialect,
): SqlPredicateFragment {
  if (cidrRaw.includes(':')) {
    return compileIpv6CidrPredicate(columnOrTarget, cidrRaw, dialect);
  }
  const target = targetFromColumnOrTarget(columnOrTarget);
  const colExpr = resolveSqlTextExpr(target, dialect);
  const trimmedCidr = cidrRaw.trim();
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(trimmedCidr);
  if (!m) {
    throw new SigmaError(SIGMA_ERROR_CODES.ERR_SIGMA_INVALID_CIDR, `Invalid IPv4 CIDR '${cidrRaw}'`);
  }
  const octets = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  const prefix = Number(m[5]);
  if (
    octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255) ||
    !Number.isInteger(prefix) ||
    prefix < 0 ||
    prefix > 32
  ) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_INVALID_CIDR,
      `Out-of-range IPv4 CIDR '${cidrRaw}'`,
    );
  }

  if (dialect === 'sqlite') {
    return {
      sql: `cidr_match(${colExpr}, ?) = 1`,
      params: [trimmedCidr],
    };
  }

  const netInt = (((octets[0]! << 24) | (octets[1]! << 16) | (octets[2]! << 8) | octets[3]!) >>> 0);
  if (prefix === 32) {
    return {
      sql: `${colExpr} = ?`,
      params: [`${octets[0]}.${octets[1]}.${octets[2]}.${octets[3]}`],
    };
  }

  const regexPattern = `^${buildIpv4AddressRegexBody(netInt, prefix)}$`;
  return buildRegexPredicate(colExpr, regexPattern, dialect);
}

/**
 * Compiles an IPv4 or IPv6 CIDR SQL predicate (legacy wrapper).
 *
 * @deprecated Use {@link compileCidrPredicate} instead; supports both IPv4 and IPv6 CIDRs.
 */
export function compileIpv4CidrPredicate(
  columnOrTarget: string | SigmaResolvedFieldTarget,
  cidrRaw: string,
  dialect: SqlDialect,
): SqlPredicateFragment {
  return compileCidrPredicate(columnOrTarget, cidrRaw, dialect);
}
