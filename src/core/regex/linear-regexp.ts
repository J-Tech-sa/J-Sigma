// SPDX-License-Identifier: Apache-2.0
/**
 * {@link LinearRegExp} subclass and {@link compileLinearOrNativeRegExp} adaptive compiler
 * combining Lazy-DFA, word-parallel Shift-And, and Leftmost-First Pike VM execution.
 */

import { SIGMA_ERROR_CODES, SigmaError } from '../errors.js';
import { analyzeInternal } from './analyzer.js';
import { LazyDfaRunner } from './lazy-dfa.js';
import { buildNfa, fuseRuntimeAltOfClassAst, stripAstCaptures } from './nfa-compiler.js';
import { applyReplacementTemplate, PikeVmExecutor } from './pike-exec.js';
import { type ShiftAndMatcher, tryCompileShiftAnd } from './shift-and.js';
import {
  type AstNode,
  type InternalCompiledPlan,
  MAX_RUNTIME_NFA_STATES,
  type RegexSafetyPolicy,
} from './types.js';

function computeFiniteMatchMaxLen(astNode: AstNode): number | null {
  switch (astNode.kind) {
    case 'empty':
      return astNode.isLookaround ? null : 0;
    case 'assert':
      return 0;
    case 'class':
      return 1;
    case 'capture':
      return computeFiniteMatchMaxLen(astNode.child);
    case 'seq': {
      let sum = 0;
      for (const it of astNode.items) {
        const sub = computeFiniteMatchMaxLen(it);
        if (sub === null) return null;
        sum += sub;
        if (!Number.isSafeInteger(sum)) return null;
      }
      return sum;
    }
    case 'alt': {
      let mx = 0;
      for (const br of astNode.branches) {
        const sub = computeFiniteMatchMaxLen(br);
        if (sub === null) return null;
        if (sub > mx) mx = sub;
      }
      return mx;
    }
    case 'repeat': {
      if (astNode.max === Number.POSITIVE_INFINITY) return null;
      if (astNode.max === 0) return 0;
      const sub = computeFiniteMatchMaxLen(astNode.child);
      if (sub === null) return null;
      const prod = sub * astNode.max;
      return Number.isSafeInteger(prod) ? prod : null;
    }
  }
}

function computeEndAnchoredMaxLen(astNode: AstNode): number | null {
  let cur: AstNode = astNode;
  while (cur.kind === 'capture' || (cur.kind === 'alt' && cur.branches.length === 1)) {
    cur = cur.kind === 'capture' ? cur.child : cur.branches[0]!;
  }
  if (cur.kind !== 'seq' || cur.items.length < 2) return null;
  let endIdx = cur.items.length - 1;
  while (endIdx >= 0) {
    const tail = cur.items[endIdx]!;
    if (tail.kind === 'empty' && !tail.isLookaround) {
      endIdx -= 1;
    } else {
      break;
    }
  }
  if (endIdx < 1) return null;
  const last = cur.items[endIdx]!;
  if (last.kind !== 'assert' || last.assertKind !== 'end' || last.multiline) return null;
  let sum = 0;
  for (let i = 0; i < endIdx; i += 1) {
    const sub = computeFiniteMatchMaxLen(cur.items[i]!);
    if (sub === null) return null;
    sum += sub;
    if (!Number.isSafeInteger(sum)) return null;
  }
  return sum;
}

let pendingRuntimePlan: {
  readonly pattern: string;
  readonly flags: string;
  readonly policy: RegexSafetyPolicy;
  readonly plan: InternalCompiledPlan;
} | null = null;

/**
 * Guaranteed linear-time `O(M * N)` Thompson NFA / Lazy-DFA & Leftmost-First Pike VM `RegExp`
 * subclass used for patterns with polynomial backtracking ambiguity (`IDA >= 1`) while preserving
 * full `RegExp` inheritance and `ECMA-262` semantics.
 */
export class LinearRegExp extends RegExp {
  /**
   * Marker indicating that this `RegExp` instance executes `.test()`, `.exec()`, and `Symbol.*`
   * operations via the deterministic linear-time Thompson NFA / Lazy-DFA / Pike VM engine.
   */
  readonly isLinearNfa = true;

  private readonly shiftAnd: ShiftAndMatcher | null;
  private readonly dfaRunner: LazyDfaRunner | null;
  private readonly executor: PikeVmExecutor;

  /**
   * Compiles `pattern` and `flags` into a flat typed-array Thompson NFA bounded at `4096` states
   * with full Layer A safety validation and lazy Pike VM compilation, throwing {@link SigmaError}
   * (`ERR_SIGMA_REGEX_REDOS_REJECTED`) if unsafe, unsupported, or oversized.
   */
  constructor(pattern: string | RegExp, flags?: string) {
    super(pattern as string, flags);
    const sourceStr =
      pattern === undefined ? '' : pattern instanceof RegExp ? pattern.source : String(pattern);
    const normFlags = this.flags;
    const pending =
      typeof pattern === 'string' &&
      pendingRuntimePlan !== null &&
      pendingRuntimePlan.pattern === pattern &&
      pendingRuntimePlan.flags === (flags ?? '')
        ? pendingRuntimePlan
        : null;
    pendingRuntimePlan = null;

    const plan = pending?.plan ?? analyzeInternal(sourceStr, normFlags, 'runtime');
    const parsed = plan.parsed;
    if (!parsed.supportedForNfa || parsed.syntaxError) {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
        'LinearRegExp does not support lookarounds, backreferences, or Unicode mode flags',
      );
    }

    const fused = fuseRuntimeAltOfClassAst(parsed.ast, plan.partition);
    const shiftAnd = tryCompileShiftAnd(fused.ast, fused.partition);
    let dfaRunner: LazyDfaRunner | null = null;

    if (shiftAnd === null || parsed.captureCount > 0) {
      const dfaFused =
        parsed.captureCount > 0
          ? fuseRuntimeAltOfClassAst(stripAstCaptures(parsed.ast), plan.partition)
          : fused;
      const nfa = buildNfa(dfaFused.ast, dfaFused.partition, 'runtime', MAX_RUNTIME_NFA_STATES + 1);
      if (nfa.overflowed || nfa.numStates > MAX_RUNTIME_NFA_STATES) {
        throw new SigmaError(
          SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
          `LinearRegExp NFA state count exceeds safe cap (${MAX_RUNTIME_NFA_STATES})`,
        );
      }
      const pOff = new Int32Array(nfa.numStates);
      for (let s = 0; s < nfa.numStates; s += 1) {
        const pid = nfa.predId[s]!;
        pOff[s] = pid >= 0 ? pid * dfaFused.partition.predWords : 0;
      }
      dfaRunner = new LazyDfaRunner(
        nfa,
        dfaFused.partition,
        pOff,
        !parsed.isStartAnchored && !this.sticky,
        computeEndAnchoredMaxLen(dfaFused.ast),
      );
    }

    this.shiftAnd = shiftAnd;
    this.dfaRunner = dfaRunner;
    this.executor = new PikeVmExecutor(
      fused.ast,
      fused.partition,
      parsed.isStartAnchored,
      this.hasIndices,
      this.sticky,
      parsed.captureCount,
      parsed.captureNames,
      parsed.hasNamedCaptures,
      dfaRunner,
      shiftAnd,
      computeFiniteMatchMaxLen(fused.ast),
    );
  }

  private normalizeLastIndex(len: number): number {
    const raw = Number(this.lastIndex);
    if (Number.isNaN(raw) || raw <= 0) return 0;
    if (raw === Number.POSITIVE_INFINITY) return -1;
    const idx = Math.trunc(raw);
    return idx > len ? -1 : idx;
  }

  /**
   * Executes a deterministic linear-time `O(M * N)` search for a match in `input`, preserving
   * `RegExp` `global` (`/g`) and `sticky` (`/y`) `lastIndex` semantics.
   */
  override test(input: string): boolean {
    const str = String(input);
    if (!this.global && !this.sticky) {
      if (this.shiftAnd !== null) {
        return this.shiftAnd.findMatchStart(str, 0, false) >= 0;
      }
      if (this.dfaRunner !== null) {
        return this.dfaRunner.hasMatch(str, 0);
      }
      return this.executor.findMatchEndOnly(str, 0, false) >= 0;
    }
    const startPos = this.normalizeLastIndex(str.length);
    if (startPos < 0) {
      this.lastIndex = 0;
      return false;
    }
    if (this.shiftAnd !== null) {
      const matchStart = this.shiftAnd.findMatchStart(str, startPos, this.sticky);
      if (matchStart < 0) {
        this.lastIndex = 0;
        return false;
      }
      this.lastIndex = this.shiftAnd.findMatchEnd(str, matchStart);
      return true;
    }
    if (this.dfaRunner !== null && !this.dfaRunner.hasMatch(str, startPos)) {
      this.lastIndex = 0;
      return false;
    }
    const matchEnd = this.executor.findMatchEndOnly(str, startPos, this.sticky);
    this.lastIndex = matchEnd >= 0 ? matchEnd : 0;
    return matchEnd >= 0;
  }

  /**
   * Executes a deterministic linear-time `O(M * N)` leftmost-first match with full numbered/named
   * captures, `/d` `hasIndices`, and `/g`/`/y` `lastIndex` semantics without delegating to V8 backtracking.
   */
  override exec(input: string): RegExpExecArray | null {
    const str = String(input);
    if (!this.global && !this.sticky) return this.executor.pikeExec(str, 0, false);
    const startPos = this.normalizeLastIndex(str.length);
    if (startPos < 0) {
      this.lastIndex = 0;
      return null;
    }
    const match = this.executor.pikeExec(str, startPos, this.sticky);
    if (match === null) {
      this.lastIndex = 0;
      return null;
    }
    this.lastIndex = match.index + match[0].length;
    return match;
  }

  /** Executes `ECMA-262` `[Symbol.match]` via linear-time {@link exec} without invoking V8's backtracking engine. */
  override [Symbol.match](input: string): RegExpMatchArray | null {
    const str = String(input);
    if (!this.global) return this.exec(str);
    this.lastIndex = 0;
    const out: string[] = [];
    while (true) {
      const match = this.exec(str);
      if (match === null) break;
      const matchStr = match[0];
      out.push(matchStr);
      if (matchStr === '') this.lastIndex = Number(this.lastIndex) + 1;
    }
    return out.length === 0 ? null : (out as RegExpMatchArray);
  }

  private *iterateMatchAll(
    str: string,
    startPos: number,
    isGlobal: boolean,
    isSticky: boolean,
  ): Generator<RegExpExecArray, undefined, unknown> {
    if (startPos < 0) return undefined;
    let nextPos = startPos;
    while (true) {
      const match = this.executor.pikeExec(str, nextPos, isSticky);
      if (match === null) return undefined;
      if (!isGlobal) {
        yield match;
        return undefined;
      }
      const matchEnd = match.index + match[0].length;
      nextPos = match[0].length === 0 ? matchEnd + 1 : matchEnd;
      yield match;
      if (nextPos > str.length) return undefined;
    }
  }

  /** Executes `ECMA-262` `[Symbol.matchAll]` over an eagerly snapshotted `lastIndex` using linear-time Pike VM matching. */
  override [Symbol.matchAll](input: string): RegExpStringIterator<RegExpMatchArray> {
    const str = String(input);
    const isGlobal = this.global;
    const isSticky = this.sticky;
    const startPos = !isGlobal && !isSticky ? 0 : this.normalizeLastIndex(str.length);
    return this.iterateMatchAll(
      str,
      startPos,
      isGlobal,
      isSticky,
    ) as unknown as RegExpStringIterator<RegExpMatchArray>;
  }

  /**
   * Executes `ECMA-262` `[Symbol.replace]` (supporting `$$`, `$&`, `` $` ``, `$'`, `$n`/`$nn`, `$<name>`, and function replacers)
   * via linear-time {@link exec} without invoking V8's backtracking engine.
   */
  override [Symbol.replace](
    input: string,
    replaceValue: string | ((substring: string, ...args: any[]) => string),
  ): string {
    const str = String(input);
    const functionalReplace = typeof replaceValue === 'function';
    const replaceStr = functionalReplace ? '' : String(replaceValue);
    const isGlobal = this.global;
    if (isGlobal) this.lastIndex = 0;

    const results: RegExpExecArray[] = [];
    while (true) {
      const result = this.exec(str);
      if (result === null) break;
      results.push(result);
      if (!isGlobal) break;
      if (result[0] === '') this.lastIndex = Number(this.lastIndex) + 1;
    }
    if (results.length === 0) return str;

    let accumulated = '';
    let nextSourcePos = 0;
    for (const res of results) {
      const matched = res[0];
      const position = Math.max(0, Math.min(res.index, str.length));
      const namedCaptures = res.groups;
      let replacement: string;
      if (functionalReplace) {
        const callArgs: unknown[] = [matched];
        for (let c = 1; c < res.length; c += 1) callArgs.push(res[c]);
        callArgs.push(position, str);
        if (namedCaptures !== undefined) callArgs.push(namedCaptures);
        replacement = String(Reflect.apply(replaceValue, undefined, callArgs));
      } else {
        replacement = applyReplacementTemplate(matched, str, position, res, namedCaptures, replaceStr);
      }
      if (position >= nextSourcePos) {
        accumulated += str.slice(nextSourcePos, position) + replacement;
        nextSourcePos = position + matched.length;
      }
    }
    return nextSourcePos < str.length ? accumulated + str.slice(nextSourcePos) : accumulated;
  }

  /** Executes `ECMA-262` `[Symbol.search]` (saving and restoring `lastIndex`) via linear-time {@link exec}. */
  override [Symbol.search](input: string): number {
    const str = String(input);
    const prevLastIndex = this.lastIndex;
    if (!Object.is(prevLastIndex, 0)) this.lastIndex = 0;
    try {
      const result = this.exec(str);
      return result === null ? -1 : result.index;
    } finally {
      if (!Object.is(this.lastIndex, prevLastIndex)) this.lastIndex = prevLastIndex;
    }
  }

  /** Executes single-pass `O(N)` `ECMA-262` `[Symbol.split]` via non-sticky `pikeExec` without mutating `lastIndex`. */
  override [Symbol.split](input: string, limit?: number): string[] {
    const str = String(input);
    const lim = limit === undefined ? 0xffffffff : Number(limit) >>> 0;
    if (lim === 0) return [];
    const size = str.length;
    if (size === 0) {
      return this.executor.pikeExec(str, 0, false) !== null ? [] : [str];
    }

    const out: string[] = [];
    let p = 0;
    let q = 0;
    while (q < size) {
      const m = this.executor.pikeExec(str, q, false);
      if (m === null || m.index >= size) break;
      const matchStart = m.index;
      const matchEnd = matchStart + m[0].length;
      if (matchEnd === p) { q = p + 1; continue; }
      out.push(str.slice(p, matchStart));
      if (out.length === lim) return out;
      p = matchEnd;
      for (let i = 1; i < m.length; i += 1) {
        out.push(m[i] as string);
        if (out.length === lim) return out;
      }
      q = p;
    }
    out.push(str.slice(p));
    return out;
  }
}

/**
 * Analyzes `pattern` and `flags` via {@link analyzeJsRegexSafety} and returns either a native V8
 * `RegExp` (when `IDA === 0` or unsupported by NFA) or a linear-time {@link LinearRegExp} (when
 * `IDA >= 1`), without parsing the AST twice.
 */
export function compileLinearOrNativeRegExp(
  pattern: string,
  flags = '',
  options?: { readonly policy?: RegexSafetyPolicy },
): RegExp {
  const policy = options?.policy ?? 'runtime';
  const plan = analyzeInternal(pattern, flags, policy);
  if (!plan.useLinearNfa) return new RegExp(pattern, flags);
  pendingRuntimePlan = { pattern, flags, policy, plan };
  try {
    return new LinearRegExp(pattern, flags);
  } finally {
    pendingRuntimePlan = null;
  }
}
