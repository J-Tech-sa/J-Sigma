// SPDX-License-Identifier: Apache-2.0
/**
 * Recursive-Descent Parser for Sigma `detection.condition` Expressions.
 */

import { SIGMA_ERROR_CODES, SigmaError } from './errors.js';

/**
 * Maximum recursive nesting depth permitted while parsing Sigma `detection.condition` expressions.
 */
export const MAX_CONDITION_DEPTH = 64;

/**
 * Maximum number of lexical tokens permitted in a single Sigma `detection.condition` expression (`4096`).
 */
export const MAX_CONDITION_TOKENS = 4096;

/**
 * Discriminated union AST node produced by {@link parseCondition} for Sigma `detection.condition` expressions.
 */
export type ConditionAst =
  | { readonly kind: 'ident'; readonly name: string }
  | { readonly kind: 'not'; readonly operand: ConditionAst }
  | { readonly kind: 'and'; readonly left: ConditionAst; readonly right: ConditionAst }
  | { readonly kind: 'or'; readonly left: ConditionAst; readonly right: ConditionAst }
  | {
      readonly kind: 'quantifier';
      readonly count: number | 'all';
      readonly target: 'them' | string;
    };

type Token =
  | { readonly type: 'LPAREN' }
  | { readonly type: 'RPAREN' }
  | { readonly type: 'AND' }
  | { readonly type: 'OR' }
  | { readonly type: 'NOT' }
  | { readonly type: 'OF' }
  | { readonly type: 'THEM' }
  | { readonly type: 'ALL' }
  | { readonly type: 'NUM'; readonly value: number }
  | { readonly type: 'IDENT'; readonly value: string };

/**
 * Lexes a Sigma `detection.condition` boolean expression into typed condition tokens.
 */
export function tokenizeCondition(input: string): Token[] {
  const tokens: Token[] = [];
  const pushToken = (tok: Token): void => {
    if (tokens.length >= MAX_CONDITION_TOKENS) {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_CONDITION_SYNTAX,
        `Condition token count exceeds maximum limit (${MAX_CONDITION_TOKENS})`,
      );
    }
    tokens.push(tok);
  };

  let i = 0;
  while (i < input.length) {
    const ch = input[i]!;
    if (/\s/.test(ch)) {
      i += 1;
      continue;
    }
    if (ch === '(') {
      pushToken({ type: 'LPAREN' });
      i += 1;
      continue;
    }
    if (ch === ')') {
      pushToken({ type: 'RPAREN' });
      i += 1;
      continue;
    }
    if (/[A-Za-z0-9_*?-]/.test(ch)) {
      let word = '';
      while (i < input.length && /[A-Za-z0-9_*?.-]/.test(input[i]!)) {
        word += input[i]!;
        i += 1;
      }
      if (word.includes('..') || word.endsWith('.')) {
        throw new SigmaError(
          SIGMA_ERROR_CODES.ERR_SIGMA_CONDITION_SYNTAX,
          `Invalid identifier '${word}' in condition '${input}'`,
        );
      }
      const lower = word.toLowerCase();
      if (lower === 'and') pushToken({ type: 'AND' });
      else if (lower === 'or') pushToken({ type: 'OR' });
      else if (lower === 'not') pushToken({ type: 'NOT' });
      else if (lower === 'of') pushToken({ type: 'OF' });
      else if (lower === 'them') pushToken({ type: 'THEM' });
      else if (lower === 'all') pushToken({ type: 'ALL' });
      else if (/^\d+$/.test(word)) pushToken({ type: 'NUM', value: Number(word) });
      else pushToken({ type: 'IDENT', value: word });
      continue;
    }
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_CONDITION_SYNTAX,
      `Unexpected character '${ch}' in condition '${input}'`,
    );
  }
  return tokens;
}

/**
 * Parses a Sigma `detection.condition` string or string array into a depth-bounded {@link ConditionAst}.
 */
export function parseCondition(conditionInput: string | readonly string[]): ConditionAst {
  const condStr = Array.isArray(conditionInput)
    ? conditionInput.map((c) => `(${c})`).join(' or ')
    : String(conditionInput);

  const tokens = tokenizeCondition(condStr);
  if (tokens.length === 0) {
    throw new SigmaError(SIGMA_ERROR_CODES.ERR_SIGMA_CONDITION_SYNTAX, 'Empty condition');
  }

  let pos = 0;

  function peek(): Token | undefined {
    return tokens[pos];
  }

  function consume(): Token {
    const tok = tokens[pos];
    if (!tok) {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_CONDITION_SYNTAX,
        'Unexpected end of condition',
      );
    }
    pos += 1;
    return tok;
  }

  function parseOr(depth: number): ConditionAst {
    let left = parseAnd(depth);
    while (peek()?.type === 'OR') {
      consume();
      const right = parseAnd(depth);
      left = { kind: 'or', left, right };
    }
    return left;
  }

  function parseAnd(depth: number): ConditionAst {
    let left = parseNot(depth);
    while (peek()?.type === 'AND') {
      consume();
      const right = parseNot(depth);
      left = { kind: 'and', left, right };
    }
    return left;
  }

  function parseNot(depth: number): ConditionAst {
    if (peek()?.type === 'NOT') {
      if (depth >= MAX_CONDITION_DEPTH) {
        throw new SigmaError(
          SIGMA_ERROR_CODES.ERR_SIGMA_CONDITION_SYNTAX,
          `Condition nesting exceeds maximum depth (${MAX_CONDITION_DEPTH})`,
        );
      }
      consume();
      return { kind: 'not', operand: parseNot(depth + 1) };
    }
    return parsePrimary(depth);
  }

  function parsePrimary(depth: number): ConditionAst {
    const tok = peek();
    if (!tok) {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_CONDITION_SYNTAX,
        'Unexpected end of condition',
      );
    }

    if (tok.type === 'LPAREN') {
      if (depth >= MAX_CONDITION_DEPTH) {
        throw new SigmaError(
          SIGMA_ERROR_CODES.ERR_SIGMA_CONDITION_SYNTAX,
          `Condition nesting exceeds maximum depth (${MAX_CONDITION_DEPTH})`,
        );
      }
      consume();
      const inner = parseOr(depth + 1);
      const close = peek();
      if (close?.type !== 'RPAREN') {
        throw new SigmaError(
          SIGMA_ERROR_CODES.ERR_SIGMA_CONDITION_SYNTAX,
          `Expected ')' in condition '${condStr}'`,
        );
      }
      consume();
      return inner;
    }

    if (tok.type === 'NUM' || tok.type === 'ALL') {
      const next = tokens[pos + 1];
      if (next?.type === 'OF') {
        consume();
        consume(); // 'of'
        const targetTok = consume();
        const count = tok.type === 'ALL' ? 'all' : tok.value;
        if (typeof count === 'number' && count < 1) {
          throw new SigmaError(
            SIGMA_ERROR_CODES.ERR_SIGMA_CONDITION_SYNTAX,
            `Quantifier count must be >= 1, got ${count}`,
          );
        }
        if (targetTok.type === 'THEM') {
          return { kind: 'quantifier', count, target: 'them' };
        }
        if (targetTok.type === 'IDENT') {
          return { kind: 'quantifier', count, target: targetTok.value };
        }
        throw new SigmaError(
          SIGMA_ERROR_CODES.ERR_SIGMA_CONDITION_SYNTAX,
          `Invalid 'of' target in condition '${condStr}'`,
        );
      }
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_CONDITION_SYNTAX,
        `Expected 'of' after '${tok.type}' in condition '${condStr}'`,
      );
    }

    if (tok.type === 'IDENT') {
      consume();
      if (tok.value.includes('*') || tok.value.includes('?')) {
        throw new SigmaError(
          SIGMA_ERROR_CODES.ERR_SIGMA_CONDITION_SYNTAX,
          `Wildcard identifier '${tok.value}' requires '<N|all> of'`,
        );
      }
      return { kind: 'ident', name: tok.value };
    }

    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_CONDITION_SYNTAX,
      `Unexpected token '${tok.type}' in condition '${condStr}'`,
    );
  }

  const ast = parseOr(0);
  if (pos !== tokens.length) {
    const trailing = tokens[pos];
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_CONDITION_SYNTAX,
      `Unexpected trailing token '${trailing?.type}' in condition '${condStr}'`,
    );
  }
  return ast;
}

/**
 * Resolves a quantifier target (`'them'` or wildcard glob pattern) against declared detection selection names.
 */
export function matchSelectionGlob(pattern: string, selectionNames: readonly string[]): string[] {
  if (pattern === 'them') {
    return [...selectionNames];
  }
  let rxStr = '^';
  for (const ch of pattern) {
    if (ch === '*') rxStr += '.*';
    else if (ch === '?') rxStr += '.';
    else if (/[.+^${}()|[\]\\]/.test(ch)) rxStr += `\\${ch}`;
    else rxStr += ch;
  }
  rxStr += '$';
  const rx = new RegExp(rxStr);
  return selectionNames.filter((name) => rx.test(name));
}
