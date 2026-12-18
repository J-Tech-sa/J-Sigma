// SPDX-License-Identifier: Apache-2.0
/**
 * Sigma Wildcard Tokenizer & Escaped SQL `LIKE`/`GLOB`/SPL Pattern Formatters.
 */

import type { WildcardToken } from './types.js';

/**
 * Parses Sigma wildcard syntax (`*`, `?`, and escaped `\*`/`\?`/`\\`) into structured {@link WildcardToken}s.
 */
export function tokenizeSigmaWildcards(input: string): {
  tokens: WildcardToken[];
  hasWildcard: boolean;
  literalString: string;
} {
  const tokens: WildcardToken[] = [];
  let hasWildcard = false;
  let literalString = '';

  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i]!;
    if (ch === '\\') {
      const next = i + 1 < input.length ? input[i + 1] : undefined;
      if (next === '*' || next === '?' || next === '\\') {
        tokens.push({ kind: 'lit', ch: next });
        literalString += next;
        i += 1;
      } else {
        tokens.push({ kind: 'lit', ch: '\\' });
        literalString += '\\';
      }
    } else if (ch === '*') {
      tokens.push({ kind: 'multi' });
      hasWildcard = true;
      literalString += '*';
    } else if (ch === '?') {
      tokens.push({ kind: 'single' });
      hasWildcard = true;
      literalString += '?';
    } else {
      tokens.push({ kind: 'lit', ch });
      literalString += ch;
    }
  }

  return { tokens, hasWildcard, literalString };
}

/**
 * Converts {@link WildcardToken}s into an escaped SQL `LIKE`/`ILIKE` / Splunk `like()` pattern using `ESCAPE '\'`.
 */
export function tokensToLikePattern(
  tokens: readonly WildcardToken[],
  prependWildcard: boolean,
  appendWildcard: boolean,
): string {
  let out = '';
  const needsLead = prependWildcard && tokens[0]?.kind !== 'multi';
  const needsTrail = appendWildcard && tokens[tokens.length - 1]?.kind !== 'multi';

  if (needsLead) out += '%';
  for (const tok of tokens) {
    if (tok.kind === 'multi') {
      out += '%';
    } else if (tok.kind === 'single') {
      out += '_';
    } else if (tok.ch === '%' || tok.ch === '_' || tok.ch === '\\') {
      out += `\\${tok.ch}`;
    } else {
      out += tok.ch;
    }
  }
  if (needsTrail) out += '%';
  return out;
}

/**
 * Converts {@link WildcardToken}s into a case-sensitive SQLite `GLOB` pattern (`*`, `?`, and `[...]` escapes).
 */
export function tokensToGlobPattern(
  tokens: readonly WildcardToken[],
  prependWildcard: boolean,
  appendWildcard: boolean,
): string {
  let out = '';
  const needsLead = prependWildcard && tokens[0]?.kind !== 'multi';
  const needsTrail = appendWildcard && tokens[tokens.length - 1]?.kind !== 'multi';

  if (needsLead) out += '*';
  for (const tok of tokens) {
    if (tok.kind === 'multi') {
      out += '*';
    } else if (tok.kind === 'single') {
      out += '?';
    } else if (tok.ch === '*') {
      out += '[*]';
    } else if (tok.ch === '?') {
      out += '[?]';
    } else if (tok.ch === '[') {
      out += '[[]';
    } else {
      out += tok.ch;
    }
  }
  if (needsTrail) out += '*';
  return out;
}
