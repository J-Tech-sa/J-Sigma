// SPDX-License-Identifier: Apache-2.0
/**
 * Unified pure-TypeScript regex safety analyzer combining Thompson NFA EDA/IDA,
 * bounded-ambiguity DAG & budgets (F-4a/b/c), and optional strict Sigma policy checks.
 */

import { SIGMA_ERROR_CODES, SigmaError } from '../errors.js';
import { parseJsRegexAst } from './ast-parser.js';
import { assertBoundedCounterBudgets } from './bounded-budgets.js';
import { analyzeBoundedAmbiguityDag } from './bounded-dag.js';
import { analyzeEdaAndIda } from './eda-ida.js';
import { buildMintermPartition } from './minterm.js';
import { fuseRuntimeAltOfClassAst } from './nfa-compiler.js';
import { compilePikeProgram, measurePikeProgramWork } from './pike-compiler.js';
import { tryCompileShiftAnd } from './shift-and.js';
import { assertSigmaRegexPolicy } from './sigma-policy.js';
import {
  type AstNode,
  capBoundedWork,
  CAPTURE_WORK_BASE_WEIGHT,
  type InternalCompiledPlan,
  isAstStartAnchored,
  type JsRegexSafetyAnalysis,
  MAX_BOUNDED_REPEAT_MAX,
  MAX_BOUNDED_VARIABLE_SPAN,
  MAX_CAPTURE_EFFECTIVE_SPAN,
  MAX_CAPTURE_WORK_BUDGET,
  MAX_DFA_CELLS_WORK_BUDGET,
  MAX_EXPANDED_NFA_ATOMS,
  MAX_PIKE_PROGRAM_INSTS,
  MAX_PIKE_SPLIT_JMP_OPS,
  MAX_REGEX_GROUP_DEPTH,
  MAX_RUNTIME_CAPTURE_GROUPS,
  MAX_RUNTIME_DFS_OPS,
  MAX_SIGMA_CAPTURE_GROUPS,
  MAX_SIGMA_EXPANDED_ATOMS,
  MAX_SIGMA_REGEX_PATTERN_LENGTH,
  MIN_CAPTURE_GUARD,
  MIN_MINT_CLASS_GUARD,
  MIN_SPAN_GUARD,
  type RegexSafetyPolicy,
} from './types.js';

function isSingleClassAtom(node: AstNode): boolean {
  switch (node.kind) {
    case 'class':
      return true;
    case 'seq':
      return node.items.length === 1 && isSingleClassAtom(node.items[0]!);
    case 'alt':
      return node.branches.length >= 1 && node.branches.every(isSingleClassAtom);
    case 'empty':
    case 'assert':
    case 'capture':
    case 'repeat':
      return false;
  }
}

function isCaptureFreePureSingleClassUnbounded(astNode: AstNode): boolean {
  let cur: AstNode = astNode;
  while (true) {
    if (cur.kind === 'alt') {
      if (cur.branches.length !== 1) return false;
      cur = cur.branches[0]!;
      continue;
    }
    if (cur.kind === 'seq') {
      let target: AstNode | null = null;
      for (const item of cur.items) {
        if (item.kind === 'empty') {
          if (item.isLookaround === true) return false;
          continue;
        }
        if (item.kind === 'assert') continue;
        if (target !== null) return false;
        target = item;
      }
      if (target === null) return false;
      cur = target;
      continue;
    }
    break;
  }
  return (
    cur.kind === 'repeat' &&
    !cur.lazy &&
    cur.max === Number.POSITIVE_INFINITY &&
    cur.min >= 1 &&
    isSingleClassAtom(cur.child)
  );
}

const MAX_ANALYSIS_PLAN_CACHE_ENTRIES = 512;
const ANALYSIS_PLAN_CACHE = new Map<string, InternalCompiledPlan>();

function getAstFlagCacheKey(flags: string): string {
  return (
    (flags.includes('i') ? 'i' : '') +
    (flags.includes('m') ? 'm' : '') +
    (flags.includes('s') ? 's' : '') +
    (flags.includes('u') ? 'u' : '') +
    (flags.includes('v') ? 'v' : '')
  );
}

function cacheAndReturnPlan(cacheKey: string, plan: InternalCompiledPlan): InternalCompiledPlan {
  ANALYSIS_PLAN_CACHE.set(cacheKey, plan);
  if (ANALYSIS_PLAN_CACHE.size > MAX_ANALYSIS_PLAN_CACHE_ENTRIES) {
    const oldest = ANALYSIS_PLAN_CACHE.keys().next().value;
    if (oldest !== undefined) ANALYSIS_PLAN_CACHE.delete(oldest);
  }
  return plan;
}

/**
 * Analyzes `pattern` + `flags` under `policy` (`'runtime'` by default, or `'sigma'`), caching
 * compiled plans keyed cleanly by `${policy}\0${skipMaxLengthCheck ? '1' : '0'}\0${flags}\0${pattern}`.
 */
export function analyzeInternal(
  pattern: string,
  flags: string,
  policy: RegexSafetyPolicy = 'runtime',
  skipMaxLengthCheck = false,
): InternalCompiledPlan {
  const maxPatternLength = MAX_SIGMA_REGEX_PATTERN_LENGTH * (skipMaxLengthCheck ? 6 : 1);
  if (policy === 'sigma' && pattern.length > maxPatternLength) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
      `Regex pattern exceeds maximum safe length (${maxPatternLength})`,
    );
  }
  const cacheKey = `${policy}\0${skipMaxLengthCheck ? '1' : '0'}\0${getAstFlagCacheKey(flags)}\0${pattern}`;
  const cached = ANALYSIS_PLAN_CACHE.get(cacheKey);
  if (cached !== undefined) {
    ANALYSIS_PLAN_CACHE.delete(cacheKey);
    ANALYSIS_PLAN_CACHE.set(cacheKey, cached);
    return cached;
  }

  const parsed = parseJsRegexAst(pattern, flags);
  if (
    flags.includes('u') ||
    flags.includes('v') ||
    (policy === 'runtime' && parsed.hasInlineFlagModifier)
  ) {
    try {
      new RegExp(pattern, flags);
    } catch {
      const partition = buildMintermPartition(parsed.ast);
      return cacheAndReturnPlan(cacheKey, { parsed, partition, ida: 0, useLinearNfa: false });
    }
    if (flags.includes('u') || flags.includes('v')) {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
        'Unicode mode regex flags (/u, /v) are not supported by linear-time regex evaluation',
      );
    }
  }
  if (policy === 'sigma' && parsed.hasUnicodePropertyEscape) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
      'Unicode property escapes (\\p{...}, \\P{...}) are not permitted under Sigma policy',
    );
  }
  if (policy === 'sigma' && parsed.maxGroupDepth > MAX_REGEX_GROUP_DEPTH) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
      `Regex group nesting exceeds safe depth (${MAX_REGEX_GROUP_DEPTH})`,
    );
  }
  if (policy === 'sigma' && parsed.captureCount > MAX_SIGMA_CAPTURE_GROUPS) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
      `Regex capture group count (${parsed.captureCount}) exceeds safe limit (${MAX_SIGMA_CAPTURE_GROUPS})`,
    );
  }
  if (
    policy === 'runtime' &&
    !parsed.syntaxError &&
    parsed.captureCount > MAX_RUNTIME_CAPTURE_GROUPS
  ) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
      `Regex capture group count (${parsed.captureCount}) exceeds runtime limit (${MAX_RUNTIME_CAPTURE_GROUPS})`,
    );
  }

  const partition = buildMintermPartition(parsed.ast);
  if (parsed.syntaxError) {
    return cacheAndReturnPlan(cacheKey, { parsed, partition, ida: 0, useLinearNfa: false });
  }

  if (parsed.hasNestedLookaround) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
      'Nested lookaround assertion is not permitted',
    );
  }
  if (parsed.hasQuantifiedLookaround) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
      'Quantified lookaround assertion is not permitted',
    );
  }
  if (parsed.hasLookaround && parsed.hasUnbounded) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
      'Lookaround assertion combined with unbounded quantifier is not permitted',
    );
  }
  if (parsed.hasLookaroundAfterVariable) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
      'Lookaround assertion preceded by variable-width quantifier is not permitted',
    );
  }

  const rootBudget = assertBoundedCounterBudgets(parsed.ast, partition, parsed.isStartAnchored, true);
  const fused = parsed.supportedForNfa ? fuseRuntimeAltOfClassAst(parsed.ast, partition) : null;
  const isPureSingleClassUnbounded =
    parsed.captureCount === 0 && isCaptureFreePureSingleClassUnbounded(parsed.ast);
  const isShiftAndExempt =
    isPureSingleClassUnbounded &&
    (policy === 'sigma' || (fused !== null && tryCompileShiftAnd(fused.ast, fused.partition) !== null));
  if (rootBudget.expandedAtoms > MAX_SIGMA_EXPANDED_ATOMS && !isShiftAndExempt) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
      `Expanded regex atom count (${rootBudget.expandedAtoms}) exceeds safe limit (${MAX_SIGMA_EXPANDED_ATOMS})`,
    );
  }
  // F-8b & D-9: Bound minterm-class * span and compiled Pike VM bytecode work uniformly
  const effectiveSpan = Math.max(rootBudget.boundedRepeats, rootBudget.expandedAtoms);
  if (
    partition.numRuntimeClasses > MIN_MINT_CLASS_GUARD &&
    effectiveSpan >= MIN_SPAN_GUARD &&
    partition.numRuntimeClasses * effectiveSpan > MAX_DFA_CELLS_WORK_BUDGET
  ) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
      `Regex minterm-class work budget exceeded (${partition.numRuntimeClasses} * ${effectiveSpan} > ${MAX_DFA_CELLS_WORK_BUDGET})`,
    );
  }
  if (fused !== null && !isShiftAndExempt) {
    const pikeProg = compilePikeProgram(fused.ast, fused.partition, parsed.captureCount);
    const work = measurePikeProgramWork(pikeProg, parsed.captureCount);
    if (work.numInsts > MAX_PIKE_PROGRAM_INSTS) {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
        `Regex compiled Pike VM instruction count (${work.numInsts}) exceeds safe limit (${MAX_PIKE_PROGRAM_INSTS})`,
      );
    }
    if (work.dfsOps > MAX_RUNTIME_DFS_OPS) {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
        `Regex compiled Pike VM DFS operation count (${work.dfsOps}) exceeds safe limit (${MAX_RUNTIME_DFS_OPS})`,
      );
    }
    if (parsed.captureCount > MIN_CAPTURE_GUARD || work.numZeroSlots > 0) {
      if (
        work.numConsumeInsts > MAX_CAPTURE_EFFECTIVE_SPAN ||
        effectiveSpan > MAX_CAPTURE_EFFECTIVE_SPAN
      ) {
        throw new SigmaError(
          SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
          `Regex capture effective span (${Math.max(work.numConsumeInsts, effectiveSpan)}) exceeds safe limit (${MAX_CAPTURE_EFFECTIVE_SPAN})`,
        );
      }
      if (work.splitOps + work.jmpOps > MAX_PIKE_SPLIT_JMP_OPS) {
        throw new SigmaError(
          SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
          `Regex Pike VM branch/jump ops (${work.splitOps + work.jmpOps}) exceed safe limit (${MAX_PIKE_SPLIT_JMP_OPS})`,
        );
      }
      if (work.captureWorkUnits > MAX_CAPTURE_WORK_BUDGET) {
        throw new SigmaError(
          SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
          `Regex capture-span work budget exceeded (${work.captureWorkUnits} > ${MAX_CAPTURE_WORK_BUDGET})`,
        );
      }
    }
  } else if (fused === null && parsed.captureCount > MIN_CAPTURE_GUARD) {
    const fallbackWorkUnits = (parsed.captureCount + CAPTURE_WORK_BASE_WEIGHT) * effectiveSpan;
    if (effectiveSpan > MAX_CAPTURE_EFFECTIVE_SPAN || fallbackWorkUnits > MAX_CAPTURE_WORK_BUDGET) {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
        `Regex capture-span work budget exceeded (${fallbackWorkUnits} > ${MAX_CAPTURE_WORK_BUDGET})`,
      );
    }
  }
  if (!parsed.supportedForNfa && parsed.hasLookaround && rootBudget.hasFiniteAmbiguity) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
      'Finite ambiguity combined with lookaround assertion is not permitted',
    );
  }

  let totalLookaroundVarSpan = 0;
  let totalLookaroundRepeats = 0;
  let totalLookaroundExpandedAtoms = 0;
  for (const lb of parsed.lookaroundBodies) {
    const lbPartition = buildMintermPartition(lb.ast);
    const lbBudget = assertBoundedCounterBudgets(lb.ast, lbPartition, false, false);
    if (lbBudget.hasFiniteAmbiguity) {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
        'Ambiguous alternation or repetition inside lookaround assertion is not permitted',
      );
    }
    if (
      lbBudget.boundedVarSpan > MAX_BOUNDED_VARIABLE_SPAN ||
      lbBudget.boundedRepeats > MAX_BOUNDED_VARIABLE_SPAN
    ) {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
        'Lookaround bounded repetition budget exceeded',
      );
    }
    totalLookaroundVarSpan = capBoundedWork(totalLookaroundVarSpan + lbBudget.boundedVarSpan);
    totalLookaroundRepeats = capBoundedWork(totalLookaroundRepeats + lbBudget.boundedRepeats);
    totalLookaroundExpandedAtoms = capBoundedWork(totalLookaroundExpandedAtoms + lbBudget.expandedAtoms);
    if (
      (totalLookaroundVarSpan > 0 &&
        totalLookaroundVarSpan + rootBudget.boundedVarSpan > MAX_BOUNDED_VARIABLE_SPAN) ||
      (totalLookaroundRepeats > 0 &&
        totalLookaroundRepeats + rootBudget.boundedRepeats > MAX_BOUNDED_VARIABLE_SPAN) ||
      totalLookaroundRepeats + rootBudget.boundedRepeats > MAX_BOUNDED_REPEAT_MAX ||
      totalLookaroundExpandedAtoms + rootBudget.expandedAtoms > MAX_EXPANDED_NFA_ATOMS ||
      totalLookaroundExpandedAtoms + rootBudget.expandedAtoms > MAX_SIGMA_EXPANDED_ATOMS
    ) {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
        'Cumulative lookaround bounded repetition or expanded NFA atom budget exceeded',
      );
    }
    analyzeEdaAndIda(lb.ast, lbPartition, isAstStartAnchored(lb.ast));
    analyzeBoundedAmbiguityDag(lb.ast, lbPartition);
    if (policy === 'sigma') {
      assertSigmaRegexPolicy(pattern, pattern, { ...parsed, ast: lb.ast, lookaroundBodies: [] }, lbPartition, 0, 0, skipMaxLengthCheck);
    }
  }

  const edaIda = analyzeEdaAndIda(parsed.ast, partition, parsed.isStartAnchored);
  analyzeBoundedAmbiguityDag(parsed.ast, partition);
  if (!parsed.supportedForNfa && edaIda.ida >= 1) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
      'Polynomial ambiguity combined with lookaround or backreference is not permitted',
    );
  }

  if (policy === 'sigma') {
    assertSigmaRegexPolicy(
      pattern,
      pattern,
      parsed,
      partition,
      totalLookaroundVarSpan,
      totalLookaroundRepeats,
      skipMaxLengthCheck,
    );
  }

  // F-4c Layer 3.2: fail closed for unanchored high-atom non-NFA patterns; route NFA patterns to linear engine
  const needsLinearForLength =
    !parsed.isStartAnchored &&
    ((rootBudget.expandedAtoms > 96 && rootBudget.prefixStride <= 1) ||
      rootBudget.expandedAtoms > 256);
  const needsLinearForAnchoredUnbounded =
    parsed.isStartAnchored &&
    parsed.supportedForNfa &&
    parsed.hasUnbounded &&
    rootBudget.expandedAtoms > 32;
  if (!parsed.supportedForNfa && needsLinearForLength) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
      'Unanchored high-atom pattern unsupported by linear NFA engine',
    );
  }

  return cacheAndReturnPlan(cacheKey, {
    parsed,
    partition,
    ida: parsed.supportedForNfa ? edaIda.ida : 0,
    useLinearNfa:
      parsed.supportedForNfa &&
      (edaIda.ida >= 1 || needsLinearForLength || needsLinearForAnchoredUnbounded),
  });
}

/**
 * Performs Layer A pure-TypeScript Thompson NFA safety analysis (Product-Automaton EDA/IDA +
 * Bounded-Ambiguity DAG Path-Multiplicity), throwing {@link SigmaError}
 * (`ERR_SIGMA_REGEX_REDOS_REJECTED`) on exponential or bounded-exponential ambiguity.
 */
export function analyzeJsRegexSafety(
  pattern: string,
  flags = '',
  options?: { readonly policy?: RegexSafetyPolicy; readonly skipMaxLengthCheck?: boolean },
): JsRegexSafetyAnalysis {
  const plan = analyzeInternal(
    pattern,
    flags,
    options?.policy ?? 'runtime',
    options?.skipMaxLengthCheck ?? false,
  );
  return {
    safe: true,
    supportedForNfa: plan.parsed.supportedForNfa,
    ida: plan.ida,
    useLinearNfa: plan.useLinearNfa,
  };
}
