// SPDX-License-Identifier: Apache-2.0
/**
 * Recursive-descent JavaScript regex AST parser, capture scanner, start-anchor detector,
 * and AST structural predicates (tracking `maxGroupDepth` even on syntax errors).
 */

import { SIGMA_ERROR_CODES, SigmaError } from '../errors.js';
import { parseCharClass, readHexDigits, readLegacyOctal } from './class-parser.js';
import {
  type AstNode,
  type FlagState,
  isAstStartAnchored,
  MAX_AST_DEPTH,
  type ParsedRegexAstResult,
  scanCaptureMetadata,
} from './types.js';
import {
  ALL_CHARS_INTERVALS,
  DIGIT_INTERVALS,
  DOT_NON_DOTALL_INTERVALS,
  foldCaseIntervals,
  NON_DIGIT_INTERVALS,
  NON_SPACE_INTERVALS,
  NON_WORD_INTERVALS,
  SPACE_INTERVALS,
  WORD_INTERVALS,
} from './unicode-tables.js';

function isQuantifierChar(ch: string | undefined): boolean {
  return ch === '*' || ch === '+' || ch === '?';
}

function isBraceQuantifierStart(pattern: string, idx: number): boolean {
  return pattern[idx] === '{' && /^\{\d+(?:,\d*)?\}/.test(pattern.slice(idx));
}

function markLoopFlag(astNode: AstNode): AstNode {
  switch (astNode.kind) {
    case 'empty':
    case 'assert':
      return astNode;
    case 'capture':
      return { ...astNode, child: markLoopFlag(astNode.child) };
    case 'class':
      return astNode.inLoopOrAlt ? astNode : { ...astNode, inLoopOrAlt: true };
    case 'seq':
      return { kind: 'seq', items: astNode.items.map(markLoopFlag) };
    case 'alt':
      return { kind: 'alt', branches: astNode.branches.map(markLoopFlag) };
    case 'repeat':
      return { ...astNode, child: markLoopFlag(astNode.child) };
  }
}

function inspectLookaroundAst(
  astNode: AstNode,
  onLookaroundAfterVar: () => void,
): { readonly hasLookaround: boolean; readonly hasVariable: boolean; readonly hasUnbounded: boolean } {
  switch (astNode.kind) {
    case 'empty':
      return { hasLookaround: astNode.isLookaround === true, hasVariable: false, hasUnbounded: false };
    case 'assert':
    case 'class':
      return { hasLookaround: false, hasVariable: false, hasUnbounded: false };
    case 'capture':
      return inspectLookaroundAst(astNode.child, onLookaroundAfterVar);
    case 'repeat': {
      if (astNode.max === 0) {
        return { hasLookaround: false, hasVariable: false, hasUnbounded: false };
      }
      const child = inspectLookaroundAst(astNode.child, onLookaroundAfterVar);
      const isUnbounded = astNode.max === Number.POSITIVE_INFINITY;
      return {
        hasLookaround: child.hasLookaround,
        hasVariable: isUnbounded || astNode.max > astNode.min || child.hasVariable,
        hasUnbounded: isUnbounded || child.hasUnbounded,
      };
    }
    case 'alt': {
      let hasLookaround = false;
      let hasVariable = false;
      let hasUnbounded = false;
      for (const br of astNode.branches) {
        const s = inspectLookaroundAst(br, onLookaroundAfterVar);
        if (s.hasLookaround) hasLookaround = true;
        if (s.hasVariable) hasVariable = true;
        if (s.hasUnbounded) hasUnbounded = true;
      }
      return { hasLookaround, hasVariable, hasUnbounded };
    }
    case 'seq': {
      let seenVariable = false;
      let hasLookaround = false;
      let hasVariable = false;
      let hasUnbounded = false;
      for (const item of astNode.items) {
        const s = inspectLookaroundAst(item, onLookaroundAfterVar);
        if (seenVariable && s.hasLookaround) onLookaroundAfterVar();
        if (s.hasVariable || s.hasUnbounded) seenVariable = true;
        if (s.hasLookaround) hasLookaround = true;
        if (s.hasVariable) hasVariable = true;
        if (s.hasUnbounded) hasUnbounded = true;
      }
      return { hasLookaround, hasVariable, hasUnbounded };
    }
  }
}

/** Parses `pattern` and `flags` into an {@link AstNode} tree and structural metadata. */
export function parseJsRegexAst(pattern: string, flags: string): ParsedRegexAstResult {
  const initialFlags: FlagState = {
    i: flags.includes('i'),
    m: flags.includes('m'),
    s: flags.includes('s'),
  };
  const { totalCaptures, namedGroups } = scanCaptureMetadata(pattern);
  let pos = 0;
  let supportedForNfa = !flags.includes('u') && !flags.includes('v');
  let syntaxError = false;
  let hasInlineFlagModifier = false;
  let hasLookaround = false;
  let hasNestedLookaround = false;
  let hasQuantifiedLookaround = false;
  let hasBackref = false;
  let maxGroupDepth = 0;
  const lookaroundBodies: Array<{ ast: AstNode; flags: FlagState }> = [];
  const captureNames: (string | undefined)[] = [undefined];
  let hasNamedCaptures = false;
  let hasUnicodePropertyEscape = false;

  const applyScopedFlags = (base: FlagState, spec: string): FlagState => {
    let iFlag = base.i;
    let mFlag = base.m;
    let sFlag = base.s;
    let negate = false;
    for (const ch of spec) {
      if (ch === '-') negate = true;
      else if (ch === 'i') iFlag = !negate;
      else if (ch === 'm') mFlag = !negate;
      else if (ch === 's') sFlag = !negate;
      else {
        syntaxError = true;
        supportedForNfa = false;
      }
    }
    return { i: iFlag, m: mFlag, s: sFlag };
  };

  const readQuantifier = (): { min: number; max: number; lazy: boolean; hasQuant: boolean } => {
    if (pos >= pattern.length) {
      return { min: 1, max: 1, lazy: false, hasQuant: false };
    }
    const ch = pattern[pos]!;
    let min = 1;
    let max = 1;
    let hasQuant = false;
    if (ch === '*') {
      min = 0;
      max = Number.POSITIVE_INFINITY;
      pos += 1;
      hasQuant = true;
    } else if (ch === '+') {
      min = 1;
      max = Number.POSITIVE_INFINITY;
      pos += 1;
      hasQuant = true;
    } else if (ch === '?') {
      min = 0;
      max = 1;
      pos += 1;
      hasQuant = true;
    } else if (ch === '{') {
      const m = /^\{(\d+)(?:,(\d*))?\}/.exec(pattern.slice(pos));
      if (m) {
        min = Number(m[1]);
        const hasComma = m[2] !== undefined;
        const maxStr = m[2] ?? '';
        max = hasComma && maxStr === '' ? Number.POSITIVE_INFINITY : hasComma ? Number(maxStr) : min;
        pos += m[0].length;
        hasQuant = true;
        if (max < min) {
          syntaxError = true;
          supportedForNfa = false;
        }
      }
    }
    let lazy = false;
    if (hasQuant && pos < pattern.length && pattern[pos] === '?') {
      lazy = true;
      pos += 1;
    }
    if (hasQuant && pos < pattern.length && (isQuantifierChar(pattern[pos]) || isBraceQuantifierStart(pattern, pos))) {
      syntaxError = true;
      supportedForNfa = false;
    }
    return { min, max, lazy, hasQuant };
  };

  const parseEscapeAtom = (curFlags: FlagState, inLoopOrAlt: boolean, curSeq: AstNode[]): {
    atom: AstNode;
    canQuantify: boolean;
  } => {
    pos += 1;
    if (pos >= pattern.length) {
      syntaxError = true;
      supportedForNfa = false;
      return { atom: { kind: 'class', intervals: [92, 92], inLoopOrAlt }, canQuantify: true };
    }
    const next = pattern[pos]!;
    pos += 1;
    if (next === 'b' || next === 'B') {
      return {
        atom: { kind: 'assert', assertKind: next === 'b' ? 'word' : 'non_word' },
        canQuantify: false,
      };
    }
    const simpleMap: Record<string, readonly number[]> = {
      d: DIGIT_INTERVALS,
      D: NON_DIGIT_INTERVALS,
      w: WORD_INTERVALS,
      W: NON_WORD_INTERVALS,
      s: SPACE_INTERVALS,
      S: NON_SPACE_INTERVALS,
      t: [9, 9],
      n: [10, 10],
      v: [11, 11],
      f: [12, 12],
      r: [13, 13],
    };
    const mapped = simpleMap[next];
    if (mapped !== undefined) {
      return { atom: { kind: 'class', intervals: mapped, inLoopOrAlt }, canQuantify: true };
    }
    if (next === 'c') {
      const ctrl = pattern[pos];
      if (ctrl !== undefined && /[A-Za-z]/.test(ctrl)) {
        pos += 1;
        const code = ctrl.charCodeAt(0) & 0x1f;
        return { atom: { kind: 'class', intervals: [code, code], inLoopOrAlt }, canQuantify: true };
      }
      curSeq.push({ kind: 'class', intervals: [92, 92], inLoopOrAlt });
      return {
        atom: { kind: 'class', intervals: curFlags.i ? foldCaseIntervals([99, 99]) : [99, 99], inLoopOrAlt },
        canQuantify: true,
      };
    }
    if (next === 'x' || next === 'u') {
      const width = next === 'x' ? 2 : 4;
      const hex = readHexDigits(pattern, pos, width);
      if (hex !== null) {
        pos += width;
        return {
          atom: { kind: 'class', intervals: curFlags.i ? foldCaseIntervals([hex, hex]) : [hex, hex], inLoopOrAlt },
          canQuantify: true,
        };
      }
      const fallback = next.charCodeAt(0);
      return {
        atom: { kind: 'class', intervals: curFlags.i ? foldCaseIntervals([fallback, fallback]) : [fallback, fallback], inLoopOrAlt },
        canQuantify: true,
      };
    }
    if (next === 'k') {
      const nameM = /^<([^>]+)>/.exec(pattern.slice(pos));
      if (nameM && namedGroups.has(nameM[1]!)) {
        pos += nameM[0].length;
        hasBackref = true;
        supportedForNfa = false;
        return { atom: { kind: 'class', intervals: ALL_CHARS_INTERVALS, inLoopOrAlt }, canQuantify: true };
      }
      return {
        atom: { kind: 'class', intervals: curFlags.i ? foldCaseIntervals([107, 107]) : [107, 107], inLoopOrAlt },
        canQuantify: true,
      };
    }
    if (next >= '1' && next <= '9') {
      let numStr = next;
      let look = pos;
      while (look < pattern.length && pattern[look]! >= '0' && pattern[look]! <= '9') {
        const cand = Number(numStr + pattern[look]!);
        if (cand > totalCaptures) break;
        numStr += pattern[look]!;
        look += 1;
      }
      if (Number(numStr) <= totalCaptures) {
        pos = look;
        hasBackref = true;
        supportedForNfa = false;
        return { atom: { kind: 'class', intervals: ALL_CHARS_INTERVALS, inLoopOrAlt }, canQuantify: true };
      }
    }
    if (next >= '0' && next <= '7') {
      const oct = readLegacyOctal(pattern, pos - 1);
      pos = oct.nextIdx;
      const ivs = [oct.code, oct.code];
      return {
        atom: { kind: 'class', intervals: curFlags.i ? foldCaseIntervals(ivs) : ivs, inLoopOrAlt },
        canQuantify: true,
      };
    }
    if (
      (next === 'p' || next === 'P') &&
      /^([pP])(?:\{([A-Za-z][A-Za-z0-9_=:-]*)\}|([LMNPSZC]))/.test(pattern.slice(pos - 1))
    ) {
      hasUnicodePropertyEscape = true;
    }
    const code = next.charCodeAt(0);
    return {
      atom: { kind: 'class', intervals: curFlags.i ? foldCaseIntervals([code, code]) : [code, code], inLoopOrAlt },
      canQuantify: true,
    };
  };

  const parseAlt = (
    curFlagsArg: FlagState,
    depth: number,
    inLoopOrAlt: boolean,
    lookaroundDepth: number,
  ): AstNode => {
    let curFlags = curFlagsArg;
    if (depth > maxGroupDepth) maxGroupDepth = depth;
    if (depth > MAX_AST_DEPTH) {
      throw new SigmaError(SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED, `Regex AST nesting exceeds safe depth (${MAX_AST_DEPTH})`);
    }
    const branches: AstNode[] = [];
    let curSeq: AstNode[] = [];
    const flushBranch = () => {
      branches.push(
        curSeq.length === 0 ? { kind: 'empty' } : curSeq.length === 1 ? curSeq[0]! : { kind: 'seq', items: curSeq },
      );
      curSeq = [];
    };

    while (pos < pattern.length) {
      const ch = pattern[pos]!;
      if (ch === ')') {
        if (depth === 0) {
          syntaxError = true;
          supportedForNfa = false;
          pos += 1;
          continue;
        }
        break;
      }
      if (ch === '|') {
        flushBranch();
        pos += 1;
        continue;
      }
      if (ch === '^' || ch === '$') {
        pos += 1;
        if (pos < pattern.length && (isQuantifierChar(pattern[pos]) || isBraceQuantifierStart(pattern, pos))) {
          syntaxError = true;
          supportedForNfa = false;
        }
        curSeq.push({ kind: 'assert', assertKind: ch === '^' ? 'start' : 'end', multiline: curFlags.m });
        continue;
      }
      if (isQuantifierChar(ch) || isBraceQuantifierStart(pattern, pos)) {
        syntaxError = true;
        supportedForNfa = false;
        pos += 1;
        continue;
      }

      let atom: AstNode;
      let atomCanBeQuantified = true;
      let atomIsLookaround = false;
      const lookCountBefore = lookaroundBodies.length;

      if (ch === '(') {
        pos += 1;
        let innerFlags = curFlags;
        let isLookaround = false;
        let captureIndex = 0;
        let captureName: string | undefined = undefined;
        if (pattern[pos] === '?') {
          const rest = pattern.slice(pos + 1);
          if (rest.startsWith(':')) {
            pos += 2;
          } else if (rest.startsWith('<=') || rest.startsWith('<!')) {
            pos += 3;
            isLookaround = true;
          } else if (rest.startsWith('=') || rest.startsWith('!')) {
            pos += 2;
            isLookaround = true;
          } else {
            const namedM = /^<([^>]+)>/.exec(rest);
            if (namedM) {
              pos += 1 + namedM[0].length;
              captureIndex = captureNames.length;
              captureName = namedM[1]!;
              captureNames.push(captureName);
              hasNamedCaptures = true;
            } else {
              const flagGroupM = /^([imsx-]+):/.exec(rest);
              if (flagGroupM) {
                pos += 1 + flagGroupM[0].length;
                innerFlags = applyScopedFlags(curFlags, flagGroupM[1]!);
              } else {
                const inlineFlagM = /^([imsx-]+)\)/.exec(rest);
                if (inlineFlagM) {
                  pos += 1 + inlineFlagM[0].length;
                  curFlags = applyScopedFlags(curFlags, inlineFlagM[1]!);
                  hasInlineFlagModifier = true; supportedForNfa = false; continue;
                }
                syntaxError = true; supportedForNfa = false;
              }
            }
          }
        } else {
          captureIndex = captureNames.length;
          captureNames.push(undefined);
        }

        const innerAst = parseAlt(
          innerFlags,
          depth + 1,
          inLoopOrAlt || isLookaround,
          isLookaround ? lookaroundDepth + 1 : lookaroundDepth,
        );
        if (pos < pattern.length && pattern[pos] === ')') {
          pos += 1;
        } else {
          syntaxError = true;
          supportedForNfa = false;
        }

        if (isLookaround) {
          if (lookaroundDepth > 0) hasNestedLookaround = true;
          hasLookaround = true;
          supportedForNfa = false;
          atomIsLookaround = true;
          lookaroundBodies.push({ ast: innerAst, flags: innerFlags });
          atom = { kind: 'empty', isLookaround: true };
        } else if (captureIndex > 0) {
          atom = { kind: 'capture', index: captureIndex, name: captureName, child: innerAst };
        } else {
          atom = innerAst;
        }
      } else if (ch === '[') {
        const cls = parseCharClass(pattern, pos, curFlags);
        pos = cls.nextPos;
        if (cls.syntaxError) {
          syntaxError = true;
          supportedForNfa = false;
        }
        if (cls.hasUnicodePropertyEscape) {
          hasUnicodePropertyEscape = true;
        }
        atom = { kind: 'class', intervals: cls.intervals, inLoopOrAlt };
      } else if (ch === '.') {
        pos += 1;
        atom = {
          kind: 'class',
          intervals: curFlags.s ? ALL_CHARS_INTERVALS : DOT_NON_DOTALL_INTERVALS,
          inLoopOrAlt,
        };
      } else if (ch === '\\') {
        const esc = parseEscapeAtom(curFlags, inLoopOrAlt, curSeq);
        atom = esc.atom;
        atomCanBeQuantified = esc.canQuantify;
      } else {
        pos += 1;
        const code = ch.charCodeAt(0);
        atom = {
          kind: 'class',
          intervals: curFlags.i ? foldCaseIntervals([code, code]) : [code, code],
          inLoopOrAlt,
        };
      }

      if (!atomCanBeQuantified) {
        if (pos < pattern.length && (isQuantifierChar(pattern[pos]) || isBraceQuantifierStart(pattern, pos))) {
          syntaxError = true;
          supportedForNfa = false;
        }
        curSeq.push(atom);
        continue;
      }

      const quant = readQuantifier();
      if (quant.hasQuant && (atomIsLookaround || lookaroundBodies.length > lookCountBefore)) {
        hasQuantifiedLookaround = true;
      }
      if (!quant.hasQuant || atomIsLookaround) {
        curSeq.push(atom);
      } else {
        curSeq.push({
          kind: 'repeat',
          child: markLoopFlag(atom),
          min: quant.min,
          max: quant.max,
          lazy: quant.lazy,
        });
      }
    }

    flushBranch();
    if (branches.length === 1) return branches[0]!;
    return { kind: 'alt', branches: branches.map((b) => markLoopFlag(b)) };
  };

  const ast = parseAlt(initialFlags, 0, false, 0);
  let hasLookaroundAfterVariable = false;
  const outerLookScan = inspectLookaroundAst(ast, () => {
    hasLookaroundAfterVariable = true;
  });
  const hasUnbounded =
    outerLookScan.hasUnbounded ||
    lookaroundBodies.some((lb) => inspectLookaroundAst(lb.ast, () => undefined).hasUnbounded);

  return {
    ast,
    supportedForNfa,
    syntaxError,
    hasInlineFlagModifier,
    hasLookaround,
    hasNestedLookaround,
    hasQuantifiedLookaround,
    hasLookaroundAfterVariable,
    hasUnbounded,
    hasBackref,
    maxGroupDepth,
    lookaroundBodies,
    isStartAnchored: isAstStartAnchored(ast),
    captureCount: captureNames.length - 1,
    captureNames,
    hasNamedCaptures,
    hasUnicodePropertyEscape,
  };
}
