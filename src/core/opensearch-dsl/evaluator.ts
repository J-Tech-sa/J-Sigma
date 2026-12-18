// SPDX-License-Identifier: Apache-2.0
/**
 * In-Memory OpenSearch Query DSL AST Evaluator with Own-Property Safety & Shared IP/CIDR Helpers.
 */

import { SIGMA_ERROR_CODES, SigmaError } from '../errors.js';
import { matchIpCidr, parseIpv4ToUint32, parseIpv6ToBigInt } from '../modifiers.js';
import { DEFAULT_OCSF_EXTENDED_PROFILE } from '../schema-registry.js';
import { luceneRegexpToJsRegex } from './regex-translate.js';
import type { OpenSearchDslEvalOptions, OpenSearchDslQuery } from './types.js';
import { compileOpenSearchWildcardMatcher, LinearWildcardRegExp } from './wildcard-matcher.js';

function matchIpOrCidr(eventIpRaw: string, queryIpOrCidr: string): boolean {
  if (!queryIpOrCidr.includes('/')) {
    const v4a = parseIpv4ToUint32(eventIpRaw);
    const v4b = parseIpv4ToUint32(queryIpOrCidr);
    if (v4a !== null && v4b !== null) return v4a === v4b;
    const v6a = parseIpv6ToBigInt(eventIpRaw);
    const v6b = parseIpv6ToBigInt(queryIpOrCidr);
    if (v6a !== null && v6b !== null) return v6a === v6b;
    return eventIpRaw.trim().toLowerCase() === queryIpOrCidr.trim().toLowerCase();
  }
  return matchIpCidr(eventIpRaw, queryIpOrCidr);
}

const UNSAFE_DSL_SEGMENTS = new Set(['__proto__', 'constructor', 'prototype']);

function hasUnsafeDslSegment(fieldPath: string): boolean {
  if (!fieldPath) return true;
  for (const seg of fieldPath.split('.')) {
    if (!seg || UNSAFE_DSL_SEGMENTS.has(seg)) {
      return true;
    }
  }
  return false;
}

const MAX_DSL_REGEX_CACHE_ENTRIES = 4096;
const DEFAULT_DSL_WILDCARD_CACHE = new Map<string, (text: string) => boolean>();

function getOrCompileCachedValue<T>(
  cache: Map<string, T> | undefined,
  key: string,
  compile: () => T,
): T {
  if (!cache) return compile();
  const cached = cache.get(key);
  if (cached !== undefined) return cached;
  if (cache.size >= MAX_DSL_REGEX_CACHE_ENTRIES) {
    cache.clear();
  }
  const compiled = compile();
  cache.set(key, compiled);
  return compiled;
}

function parseStrictNumericDslValue(rawVal: unknown): number | null {
  if (typeof rawVal === 'number') {
    return Number.isFinite(rawVal) ? rawVal : null;
  }
  if (typeof rawVal === 'string') {
    if (!/^-?\d+(?:\.\d+)?$/.test(rawVal)) return null;
    const parsed = Number(rawVal);
    return Number.isFinite(parsed) ? parsed : null;
  }
  return null;
}

const UNMAPPED_JSON_PARSE_CACHE = new WeakMap<object, Record<string, unknown>>();

function readUnmappedBag(
  event: Record<string, unknown>,
  unmappedPrefix = 'unmapped',
): Record<string, unknown> | undefined {
  if (
    unmappedPrefix &&
    !UNSAFE_DSL_SEGMENTS.has(unmappedPrefix) &&
    Object.prototype.hasOwnProperty.call(event, unmappedPrefix)
  ) {
    const prefixedObj = event[unmappedPrefix];
    if (prefixedObj && typeof prefixedObj === 'object' && !Array.isArray(prefixedObj)) {
      return prefixedObj as Record<string, unknown>;
    }
  }
  const unmappedObj = Object.prototype.hasOwnProperty.call(event, 'unmapped')
    ? event['unmapped']
    : undefined;
  if (unmappedObj && typeof unmappedObj === 'object' && !Array.isArray(unmappedObj)) {
    return unmappedObj as Record<string, unknown>;
  }
  const attrs = Object.prototype.hasOwnProperty.call(event, 'unmapped_attrs')
    ? event['unmapped_attrs']
    : undefined;
  if (attrs && typeof attrs === 'object' && !Array.isArray(attrs)) {
    return attrs as Record<string, unknown>;
  }
  if (typeof attrs === 'string' && attrs.trim().startsWith('{')) {
    const cached = UNMAPPED_JSON_PARSE_CACHE.get(event);
    if (cached) return cached;
    try {
      const parsed = JSON.parse(attrs) as unknown;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        UNMAPPED_JSON_PARSE_CACHE.set(event, parsed as Record<string, unknown>);
        return parsed as Record<string, unknown>;
      }
    } catch {
      return undefined;
    }
  }
  return undefined;
}

function readDslEventField(
  event: Record<string, unknown>,
  rawField: string,
  unmappedPrefix = 'unmapped',
): unknown {
  const baseField = rawField.endsWith('.keyword') ? rawField.slice(0, -8) : rawField;
  if (!baseField || hasUnsafeDslSegment(baseField)) {
    return undefined;
  }
  if (Object.prototype.hasOwnProperty.call(event, baseField) && event[baseField] !== undefined) {
    return event[baseField];
  }
  const prefixDot = `${unmappedPrefix}.`;
  if (baseField.startsWith(prefixDot)) {
    const key = baseField.slice(prefixDot.length);
    if (!key || hasUnsafeDslSegment(key)) {
      return undefined;
    }
    const bag = readUnmappedBag(event, unmappedPrefix);
    if (bag) {
      if (Object.prototype.hasOwnProperty.call(bag, key)) {
        return bag[key];
      }
      if (key.includes('.')) {
        let cur: unknown = bag;
        for (const seg of key.split('.')) {
          if (!seg || UNSAFE_DSL_SEGMENTS.has(seg)) {
            cur = undefined;
            break;
          }
          if (!cur || typeof cur !== 'object' || Array.isArray(cur)) {
            cur = undefined;
            break;
          }
          const rec = cur as Record<string, unknown>;
          if (!Object.prototype.hasOwnProperty.call(rec, seg)) {
            cur = undefined;
            break;
          }
          cur = rec[seg];
        }
        if (cur !== undefined) return cur;
      }
    }
    if (Object.prototype.hasOwnProperty.call(event, key)) {
      return event[key];
    }
  }
  return undefined;
}

/**
 * Evaluates a compiled scriptless OpenSearch Query DSL AST against an in-memory event object using own-property lookups.
 */
export function evaluateOpenSearchDslOnEvent(
  node: OpenSearchDslQuery,
  event: Record<string, unknown>,
  options?: OpenSearchDslEvalOptions,
): boolean {
  const unmappedPrefix = options?.unmappedPrefix ?? 'unmapped';
  const ipColumns = options?.ipColumns ?? DEFAULT_OCSF_EXTENDED_PROFILE.ipColumns;

  if ('bool' in node && node['bool'] && typeof node['bool'] === 'object') {
    const b = node['bool'] as {
      must?: OpenSearchDslQuery[];
      filter?: OpenSearchDslQuery[];
      must_not?: OpenSearchDslQuery[];
      should?: OpenSearchDslQuery[];
      minimum_should_match?: number;
    };
    if (b.must && !b.must.every((c) => evaluateOpenSearchDslOnEvent(c, event, options))) return false;
    if (b.filter && !b.filter.every((c) => evaluateOpenSearchDslOnEvent(c, event, options))) return false;
    if (b.must_not && b.must_not.some((c) => evaluateOpenSearchDslOnEvent(c, event, options))) return false;
    if (b.should && b.should.length > 0) {
      const minMatch = typeof b.minimum_should_match === 'number' ? b.minimum_should_match : 1;
      let matched = 0;
      for (const c of b.should) {
        if (evaluateOpenSearchDslOnEvent(c, event, options)) matched += 1;
      }
      if (matched < minMatch) return false;
    }
    return true;
  }

  if ('exists' in node && node['exists'] && typeof node['exists'] === 'object') {
    const field = (node['exists'] as { field: string }).field;
    const val = readDslEventField(event, field, unmappedPrefix);
    return val !== null && val !== undefined;
  }

  if ('term' in node && node['term'] && typeof node['term'] === 'object') {
    const entries = Object.entries(node['term'] as Record<string, unknown>);
    const [field, spec] = entries[0]!;
    const rawVal = readDslEventField(event, field, unmappedPrefix);
    if (rawVal === null || rawVal === undefined) return false;
    const isObj = typeof spec === 'object' && spec !== null;
    const expected = isObj ? (spec as { value: unknown }).value : spec;
    const ci = isObj ? Boolean((spec as { case_insensitive?: boolean }).case_insensitive) : false;

    if (ipColumns.has(field)) {
      return matchIpOrCidr(String(rawVal), String(expected));
    }
    if (typeof expected === 'number') {
      const numVal = parseStrictNumericDslValue(rawVal);
      return numVal !== null && numVal === expected;
    }
    const a = String(rawVal);
    const b = String(expected);
    return ci ? a.toLowerCase() === b.toLowerCase() : a === b;
  }

  if ('terms' in node && node['terms'] && typeof node['terms'] === 'object') {
    const [field, vals] = Object.entries(node['terms'] as Record<string, unknown[]>)[0]!;
    const rawVal = readDslEventField(event, field, unmappedPrefix);
    if (rawVal === null || rawVal === undefined) return false;
    return vals.some((v) => {
      if (ipColumns.has(field)) return matchIpOrCidr(String(rawVal), String(v));
      if (typeof v === 'number') {
        const numVal = parseStrictNumericDslValue(rawVal);
        return numVal !== null && numVal === v;
      }
      return String(rawVal) === String(v);
    });
  }

  if ('prefix' in node && node['prefix'] && typeof node['prefix'] === 'object') {
    const [field, spec] = Object.entries(node['prefix'] as Record<string, unknown>)[0]!;
    const rawVal = readDslEventField(event, field, unmappedPrefix);
    if (rawVal === null || rawVal === undefined) return false;
    const isObj = typeof spec === 'object' && spec !== null;
    const expected = isObj ? (spec as { value: unknown }).value : spec;
    const ci = isObj ? Boolean((spec as { case_insensitive?: boolean }).case_insensitive) : false;
    const s = String(rawVal);
    const p = String(expected);
    return ci ? s.toLowerCase().startsWith(p.toLowerCase()) : s.startsWith(p);
  }

  if ('wildcard' in node && node['wildcard'] && typeof node['wildcard'] === 'object') {
    const [field, spec] = Object.entries(node['wildcard'] as Record<string, unknown>)[0]!;
    const rawVal = readDslEventField(event, field, unmappedPrefix);
    if (rawVal === null || rawVal === undefined) return false;
    const isObj = typeof spec === 'object' && spec !== null;
    const pattern = isObj ? (spec as { value: unknown }).value : spec;
    const ci = isObj ? Boolean((spec as { case_insensitive?: boolean }).case_insensitive) : false;
    const pat = String(pattern);
    const cacheKey = `wc:${ci ? 'i' : 's'}:${pat}`;
    if (options?.regexCache) {
      const rx = getOrCompileCachedValue(
        options.regexCache,
        cacheKey,
        () => new LinearWildcardRegExp(ci, compileOpenSearchWildcardMatcher(pat, ci)),
      );
      return rx.test(String(rawVal));
    }
    const matcher = getOrCompileCachedValue(
      DEFAULT_DSL_WILDCARD_CACHE,
      cacheKey,
      () => compileOpenSearchWildcardMatcher(pat, ci),
    );
    return matcher(String(rawVal));
  }

  if ('regexp' in node && node['regexp'] && typeof node['regexp'] === 'object') {
    const [field, spec] = Object.entries(node['regexp'] as Record<string, unknown>)[0]!;
    const rawVal = readDslEventField(event, field, unmappedPrefix);
    if (rawVal === null || rawVal === undefined) return false;
    const isObj = typeof spec === 'object' && spec !== null;
    const pattern = isObj ? (spec as { value: unknown }).value : spec;
    const ci = isObj ? Boolean((spec as { case_insensitive?: boolean }).case_insensitive) : false;
    const pat = String(pattern);
    const rx = getOrCompileCachedValue(
      options?.regexCache,
      `rx:${ci ? 'i' : 's'}:${pat}`,
      () => luceneRegexpToJsRegex(pat, ci),
    );
    return rx.test(String(rawVal));
  }

  if ('range' in node && node['range'] && typeof node['range'] === 'object') {
    const [field, spec] = Object.entries(
      node['range'] as Record<string, Record<string, string | number>>,
    )[0]!;
    const rawVal = readDslEventField(event, field, unmappedPrefix);
    if (rawVal === null || rawVal === undefined) return false;
    for (const [op, bound] of Object.entries(spec)) {
      let lhs: string | number;
      if (typeof bound === 'number') {
        const parsed = parseStrictNumericDslValue(rawVal);
        if (parsed === null) return false;
        lhs = parsed;
      } else {
        lhs = String(rawVal);
      }
      if (op === 'gt' && !(lhs > bound)) return false;
      if (op === 'gte' && !(lhs >= bound)) return false;
      if (op === 'lt' && !(lhs < bound)) return false;
      if (op === 'lte' && !(lhs <= bound)) return false;
    }
    return true;
  }

  throw new SigmaError(
    SIGMA_ERROR_CODES.ERR_SIGMA_UNSUPPORTED_DSL_NODE,
    JSON.stringify(node),
  );
}
