// SPDX-License-Identifier: Apache-2.0
/**
 * Built-in IBM QRadar Ariel AQL Dialect Plugin (`qradar_aql`).
 */

import {
  compileRuleToDialectQuery,
  defineSigmaDialectPlugin,
  type SigmaDialectPlugin,
} from '../dialect-plugin.js';
import { SIGMA_ERROR_CODES, SigmaError } from '../errors.js';
import {
  normalizeExtendedRegexPattern,
  tokenizeSigmaWildcards,
  type WildcardToken,
} from '../modifiers.js';
import { assertSafeUnmappedKey } from '../ocsf-mapper.js';
import type { SigmaResolvedFieldTarget } from '../schema-registry.js';

function escapeAqlString(value: string): string {
  if (value.includes('\0')) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_MODIFIER_VALUE,
      'QRadar AQL string literals cannot contain NUL (\\0) bytes',
    );
  }
  return value.replace(/'/g, "''");
}

function aqlFieldExpr(target: SigmaResolvedFieldTarget): string {
  if (target.unmappedKey) {
    const safeKey = assertSafeUnmappedKey(target.unmappedKey);
    return `"${target.column}.${safeKey}"`;
  }
  return target.column;
}

function aqlStringFieldExpr(target: SigmaResolvedFieldTarget): string {
  const baseExpr = aqlFieldExpr(target);
  return !target.unmappedKey && target.fieldType === 'integer' ? `STR(${baseExpr})` : baseExpr;
}

function hasAqlLikeMetaLiteral(tokens: readonly WildcardToken[]): boolean {
  return tokens.some((t) => t.kind === 'lit' && (t.ch === '%' || t.ch === '_'));
}

function tokensToAqlLikePattern(
  tokens: readonly WildcardToken[],
  prepend: boolean,
  append: boolean,
): string {
  let out = '';
  let prevMulti = false;
  if (prepend && tokens[0]?.kind !== 'multi') {
    out += '%';
    prevMulti = true;
  }
  for (const tok of tokens) {
    if (tok.kind === 'multi') {
      if (!prevMulti) {
        out += '%';
        prevMulti = true;
      }
    } else if (tok.kind === 'single') {
      out += '_';
      prevMulti = false;
    } else {
      out += tok.ch;
      prevMulti = false;
    }
  }
  if (append && tokens[tokens.length - 1]?.kind !== 'multi' && !prevMulti) {
    out += '%';
  }
  return out;
}

function tokensToAqlRegex(
  tokens: readonly WildcardToken[],
  prepend: boolean,
  append: boolean,
): string {
  let rx = '(?s)';
  let prevMulti = false;
  if (prepend && tokens[0]?.kind !== 'multi') {
    rx += '.*';
    prevMulti = true;
  }
  for (const tok of tokens) {
    if (tok.kind === 'multi') {
      if (!prevMulti) {
        rx += '.*';
        prevMulti = true;
      }
    } else if (tok.kind === 'single') {
      rx += '.';
      prevMulti = false;
    } else {
      rx += tok.ch.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      prevMulti = false;
    }
  }
  if (append && tokens[tokens.length - 1]?.kind !== 'multi' && !prevMulti) {
    rx += '.*';
  }
  return rx;
}

function hasTopLevelAlternation(body: string): boolean {
  let depth = 0;
  let inClass = false;
  let classAtStart = false;
  for (let i = 0; i < body.length; i += 1) {
    const ch = body[i]!;
    if (ch === '\\' && i + 1 < body.length) {
      i += 1;
      if (inClass) classAtStart = false;
      continue;
    }
    if (inClass) {
      if (ch === ']' && !classAtStart) {
        inClass = false;
      } else {
        classAtStart = ch === '^' && classAtStart;
      }
      continue;
    }
    if (ch === '[') {
      inClass = true;
      classAtStart = true;
      continue;
    }
    if (ch === '(') {
      depth += 1;
    } else if (ch === ')' && depth > 0) {
      depth -= 1;
    } else if (ch === '|' && depth === 0) {
      return true;
    }
  }
  return false;
}

function endsWithUnescapedAnchor(body: string, multiline: boolean): boolean {
  if (!multiline && body.endsWith('$')) {
    let bs = 0;
    for (let i = body.length - 2; i >= 0 && body[i] === '\\'; i -= 1) bs += 1;
    return bs % 2 === 0;
  }
  if (body.endsWith('z')) {
    let bs = 0;
    for (let i = body.length - 2; i >= 0 && body[i] === '\\'; i -= 1) bs += 1;
    return bs % 2 === 1;
  }
  return false;
}

function isFullyAnchoredAqlRegex(body: string, multiline: boolean): boolean {
  const startsAnchored = body.startsWith('\\A') || (!multiline && body.startsWith('^'));
  return (
    startsAnchored &&
    endsWithUnescapedAnchor(body, multiline) &&
    !hasTopLevelAlternation(body)
  );
}

/**
 * Built-in IBM QRadar Ariel AQL dialect plugin (`qradar_aql`) with escaped string/regex literals and OCSF attribute quoting.
 */
export const qradarAqlDialectPlugin: SigmaDialectPlugin = defineSigmaDialectPlugin({
  id: 'qradar_aql',
  displayName: 'IBM QRadar Ariel AQL',
  queryLanguage: 'AQL',
  compileDetectionRule(ctx) {
    const compiled = compileRuleToDialectQuery(ctx, {
      renderFieldExpr: aqlFieldExpr,
      renderExists: (target, wantPresent) => {
        const f = aqlFieldExpr(target);
        return wantPresent ? `${f} IS NOT NULL` : `${f} IS NULL`;
      },
      renderNull: (target, wantNull) => {
        const f = aqlFieldExpr(target);
        return wantNull ? `${f} IS NULL` : `${f} IS NOT NULL`;
      },
      renderCmp: (target, op, value, params) => {
        params.push(value);
        if (typeof value === 'number') {
          const f = aqlFieldExpr(target);
          const numExpr = !target.unmappedKey && target.fieldType === 'integer' ? f : `DOUBLE(${f})`;
          return `${numExpr} ${op} ${value}`;
        }
        return `${aqlStringFieldExpr(target)} ${op} '${escapeAqlString(String(value))}'`;
      },
      renderCidr: (target, cidr, params) => {
        const f = aqlFieldExpr(target);
        params.push(cidr);
        return `INCIDR('${escapeAqlString(cidr)}', ${f})`;
      },
      renderRegex: (target, pattern, flags, params) => {
        const f = aqlStringFieldExpr(target);
        const useImatches = flags.includes('i');
        const op = useImatches ? 'IMATCHES' : 'MATCHES';

        let body = normalizeExtendedRegexPattern(pattern);
        const flagSet = new Set<string>(
          flags.split('').filter((ch) => ch === 'i' || ch === 'm' || ch === 's'),
        );
        while (true) {
          const m = /^\(\?([imsx-]+)\)/.exec(body);
          if (!m) break;
          const spec = m[1] ?? '';
          let negate = false;
          for (const ch of spec) {
            if (ch === '-') {
              negate = true;
            } else if (ch === 'i' || ch === 'm' || ch === 's' || ch === 'x') {
              if (negate) flagSet.delete(ch);
              else flagSet.add(ch);
            }
          }
          body = body.slice(m[0].length);
        }
        if (useImatches) {
          flagSet.delete('i');
        }
        const preservedFlags = ['i', 'm', 's'].filter((ch) => flagSet.has(ch)).join('');
        const flagPrefix = preservedFlags ? `(?${preservedFlags})` : '';
        const fullBody = isFullyAnchoredAqlRegex(body, flagSet.has('m'))
          ? body
          : `[\\s\\S]*(?:${body})[\\s\\S]*`;
        const finalPattern = `${flagPrefix}${fullBody}`;

        params.push(finalPattern);
        return `${f} ${op} '${escapeAqlString(finalPattern)}'`;
      },
      renderStringMatch: (target, info, params) => {
        const f = aqlStringFieldExpr(target);
        const needsWildcard = info.contains || info.startswith || info.endswith || info.hasWildcard;
        if (!needsWildcard) {
          params.push(info.literalString);
          if (info.cased) {
            return `${f} = '${escapeAqlString(info.literalString)}'`;
          }
          return `LOWER(${f}) = LOWER('${escapeAqlString(info.literalString)}')`;
        }
        const prepend = info.contains || info.endswith;
        const append = info.contains || info.startswith;
        if (!hasAqlLikeMetaLiteral(info.tokens)) {
          const pat = tokensToAqlLikePattern(info.tokens, prepend, append);
          params.push(pat);
          const op = info.cased ? 'LIKE' : 'ILIKE';
          return `${f} ${op} '${escapeAqlString(pat)}'`;
        }
        const rx = tokensToAqlRegex(info.tokens, prepend, append);
        params.push(rx);
        const op = info.cased ? 'MATCHES' : 'IMATCHES';
        return `${f} ${op} '${escapeAqlString(rx)}'`;
      },
      renderNumberEq: (target, value, params) => {
        const f = aqlFieldExpr(target);
        params.push(value);
        return `${f} = ${value}`;
      },
      renderNot: (expr, nullSafeTarget) => {
        if (nullSafeTarget) {
          const f = aqlFieldExpr(nullSafeTarget);
          return `(${f} IS NULL OR NOT (${expr}))`;
        }
        return `((CASE WHEN (${expr}) THEN 0 ELSE 1 END) = 1)`;
      },
      joinAnd: (parts) => `(${parts.join(' AND ')})`,
      joinOr: (parts) => `(${parts.join(' OR ')})`,
      renderQuantifierAtLeast: (parts, count, params) => {
        params.push(count);
        const sumTerms = parts.map((p) => `CASE WHEN (${p}) THEN 1 ELSE 0 END`).join(' + ');
        return `((${sumTerms}) >= ${count})`;
      },
      renderKeywordSearch: (keyword, keywordColumns, params) => {
        const { tokens } = tokenizeSigmaWildcards(keyword);
        if (!hasAqlLikeMetaLiteral(tokens)) {
          const pat = tokensToAqlLikePattern(tokens, true, true);
          params.push(pat);
          const escaped = escapeAqlString(pat);
          const clauses = keywordColumns.map((col) => `${col} ILIKE '${escaped}'`);
          return `(${clauses.join(' OR ')})`;
        }
        const rx = tokensToAqlRegex(tokens, true, true);
        params.push(rx);
        const escaped = escapeAqlString(rx);
        const clauses = keywordColumns.map((col) => `${col} IMATCHES '${escaped}'`);
        return `(${clauses.join(' OR ')})`;
      },
    });

    const whereParts = [...compiled.logsourceClauses, compiled.conditionClause];
    const query = `SELECT * FROM ${ctx.tableName} WHERE ${whereParts.join(' AND ')}`;
    return {
      query,
      params: compiled.params,
      referencedFields: compiled.referencedFields,
      metadata: { tableName: ctx.tableName },
    };
  },
});
