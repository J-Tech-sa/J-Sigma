// SPDX-License-Identifier: Apache-2.0
/**
 * Built-in Splunk SPL Dialect Plugin (`splunk_spl`).
 */

import {
  compileRuleToDialectQuery,
  defineSigmaDialectPlugin,
  type SigmaDialectPlugin,
} from '../dialect-plugin.js';
import { tokenizeSigmaWildcards, type WildcardToken } from '../modifiers.js';
import type { SigmaResolvedFieldTarget } from '../schema-registry.js';

function escapeSplString(value: string): string {
  return value
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\n/g, '\\n')
    .replace(/\r/g, '\\r')
    .replace(/\t/g, '\\t')
    .replace(/\0/g, '\\0');
}

function splFieldRef(target: SigmaResolvedFieldTarget): string {
  if (target.unmappedKey) {
    const ref = `unmapped.${target.unmappedKey}`;
    return target.unmappedKey.includes('-') ? `'${ref}'` : ref;
  }
  return target.column.includes('-') ? `'${target.column}'` : target.column;
}

function hasSplLikeMetaLiteral(tokens: readonly WildcardToken[]): boolean {
  return tokens.some((t) => t.kind === 'lit' && (t.ch === '%' || t.ch === '_'));
}

function tokensToSplLikePattern(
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

function tokensToSplRegex(
  tokens: readonly WildcardToken[],
  prepend: boolean,
  append: boolean,
  cased: boolean,
): string {
  const prefix = cased ? '(?s)' : '(?is)';
  let rx = '';
  let prevMulti = false;

  if (!prepend) {
    rx += '^';
  } else if (tokens[0]?.kind !== 'multi') {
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

  if (!append) {
    rx += '$';
  } else if (tokens[tokens.length - 1]?.kind !== 'multi' && !prevMulti) {
    rx += '.*';
  }

  return `${prefix}${rx}`;
}

/**
 * Built-in Splunk Enterprise Security SPL dialect plugin (`splunk_spl`) with `like()` wildcard escaping and parameterized literals.
 */
export const splunkSplDialectPlugin: SigmaDialectPlugin = defineSigmaDialectPlugin({
  id: 'splunk_spl',
  displayName: 'Splunk Enterprise Security SPL',
  queryLanguage: 'SPL',
  compileDetectionRule(ctx) {
    const compiled = compileRuleToDialectQuery(ctx, {
      renderFieldExpr: splFieldRef,
      renderExists: (target, wantPresent) => {
        const f = splFieldRef(target);
        return wantPresent ? `isnotnull(${f})` : `isnull(${f})`;
      },
      renderNull: (target, wantNull) => {
        const f = splFieldRef(target);
        return wantNull ? `isnull(${f})` : `isnotnull(${f})`;
      },
      renderCmp: (target, op, value, params) => {
        const f = splFieldRef(target);
        params.push(value);
        if (typeof value === 'number') {
          const numExpr = !target.unmappedKey && target.fieldType === 'integer' ? f : `tonumber(${f})`;
          return `${numExpr}${op}${value}`;
        }
        return `${f}${op}"${escapeSplString(String(value))}"`;
      },
      renderCidr: (target, cidr, params) => {
        const f = splFieldRef(target);
        params.push(cidr);
        return `cidrmatch("${escapeSplString(cidr)}", ${f})`;
      },
      renderRegex: (target, pattern, _flags, params) => {
        const f = splFieldRef(target);
        params.push(pattern);
        return `match(${f}, "${escapeSplString(pattern)}")`;
      },
      renderStringMatch: (target, info, params) => {
        const f = splFieldRef(target);
        const needsWildcard = info.contains || info.startswith || info.endswith || info.hasWildcard;
        if (!needsWildcard) {
          params.push(info.literalString);
          if (info.cased) {
            return `${f}="${escapeSplString(info.literalString)}"`;
          }
          return `lower(${f})=lower("${escapeSplString(info.literalString)}")`;
        }
        const prepend = info.contains || info.endswith;
        const append = info.contains || info.startswith;
        if (!hasSplLikeMetaLiteral(info.tokens)) {
          const likePat = tokensToSplLikePattern(info.tokens, prepend, append);
          params.push(likePat);
          if (info.cased) {
            return `like(${f}, "${escapeSplString(likePat)}")`;
          }
          return `like(lower(${f}), lower("${escapeSplString(likePat)}"))`;
        }
        const rx = tokensToSplRegex(info.tokens, prepend, append, info.cased);
        params.push(rx);
        return `match(${f}, "${escapeSplString(rx)}")`;
      },
      renderNumberEq: (target, value, params) => {
        const f = splFieldRef(target);
        params.push(value);
        return `${f}=${value}`;
      },
      renderNot: (expr, nullSafeTarget) => {
        if (nullSafeTarget) {
          const f = splFieldRef(nullSafeTarget);
          return `(isnull(${f}) OR NOT (${expr}))`;
        }
        return `(if((${expr}), false(), true()))`;
      },
      joinAnd: (parts) => `(${parts.join(' AND ')})`,
      joinOr: (parts) => `(${parts.join(' OR ')})`,
      renderQuantifierAtLeast: (parts, count, params) => {
        params.push(count);
        const sumTerms = parts.map((p) => `if((${p}), 1, 0)`).join(' + ');
        return `((${sumTerms}) >= ${count})`;
      },
      renderKeywordSearch: (keyword, keywordColumns, params) => {
        const { tokens } = tokenizeSigmaWildcards(keyword);
        if (!hasSplLikeMetaLiteral(tokens)) {
          const likePat = tokensToSplLikePattern(tokens, true, true);
          params.push(likePat);
          const escaped = escapeSplString(likePat);
          const clauses = keywordColumns.map(
            (col) => `like(lower(${col.includes('-') ? `'${col}'` : col}), lower("${escaped}"))`,
          );
          return `(${clauses.join(' OR ')})`;
        }
        const rx = tokensToSplRegex(tokens, true, true, false);
        params.push(rx);
        const escaped = escapeSplString(rx);
        const clauses = keywordColumns.map(
          (col) => `match(${col.includes('-') ? `'${col}'` : col}, "${escaped}")`,
        );
        return `(${clauses.join(' OR ')})`;
      },
    });

    const whereParts = [...compiled.logsourceClauses, compiled.conditionClause];
    const query = `index="${escapeSplString(ctx.indexName)}" | where ${whereParts.join(' AND ')}`;
    return {
      query,
      params: compiled.params,
      referencedFields: compiled.referencedFields,
      metadata: { indexName: ctx.indexName },
    };
  },
});
