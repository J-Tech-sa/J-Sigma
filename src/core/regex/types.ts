// SPDX-License-Identifier: Apache-2.0
/**
 * Shared constants, limits, opcode tags, AST/NFA/Minterm types, and bounded arithmetic
 * helpers for the single-source `@j-tech-sa/sigma` regex safety analyzer and Thompson NFA engine.
 */

/** Maximum character length allowed for Sigma `|re` patterns (`1000`). */
export const MAX_SIGMA_REGEX_PATTERN_LENGTH = 1_000;

/** Maximum cumulative nested bounded repetition factor allowed inside quantified regex groups (`256`). */
export const MAX_NESTED_BOUNDED_REPETITIONS = 256;

/** Maximum repetition count allowed on any single finite bounded quantifier (`256`). */
export const MAX_SINGLE_BOUNDED_REPEAT = 256;

/** Maximum expanded NFA consume atoms allowed under the `'sigma'` portability policy (`512`). */
export const MAX_SIGMA_EXPANDED_ATOMS = 512;

/** Maximum capturing groups allowed under the `'sigma'` portability policy (`16`). */
export const MAX_SIGMA_CAPTURE_GROUPS = 16;

/** Maximum capturing groups allowed under the `'runtime'` policy (`32`). */
export const MAX_RUNTIME_CAPTURE_GROUPS = 32;

/** Minimum trailing repetition count activating the Sipser exponential-DFA structural guard (`12`). */
export const MIN_SIPSER_REPEAT_GUARD = 12;

/** Maximum parenthesized group nesting depth allowed under the `'sigma'` portability policy (`16`). */
export const MAX_REGEX_GROUP_DEPTH = 16;

/** Maximum ambiguous bounded repetition product allowed under the `'sigma'` portability policy (`4`). */
export const MAX_AMBIGUOUS_BOUNDED_REPEAT = 4;

/** Maximum recursive AST depth permitted during regex parsing (`64`). */
export const MAX_AST_DEPTH = 64;

/** Threshold for switching analysis NFA construction into tight repeat clamping (`256`). */
export const ANALYSIS_TIGHT_THRESHOLD = 256;

/** Maximum Thompson NFA states permitted during EDA/IDA product-automaton analysis (`2048`). */
export const MAX_ANALYSIS_NFA_STATES = 2048;

/** Maximum states permitted in bounded-ambiguity DAG construction (`2048`). */
export const MAX_BOUNDED_DAG_STATES = 2048;

/** Maximum states permitted in the runtime Thompson NFA for {@link LinearRegExp} (`4096`). */
export const MAX_RUNTIME_NFA_STATES = 4096;

/** Maximum minterm equivalence classes retained in EDA/IDA 64-bit bitmasks (`64`). */
export const MAX_ANALYSIS_MINT_CLASSES = 64;

/** Maximum path multiplicity allowed in bounded-ambiguity DAG evaluation (`32_768`). */
export const MAX_BOUNDED_WEIGHT_LIMIT = 32_768;

/** Maximum product-automaton pair graph entries permitted in IDA/EDA checks (`16_384`). */
export const MAX_IDA_NODES = 16_384;

/** Maximum cumulative finite repetition count across bounded quantifiers (`320`). */
export const MAX_BOUNDED_REPEAT_MAX = 320;

/** Maximum variable span `max - min` for a single bounded variable quantifier (`256`). */
export const MAX_BOUNDED_VARIABLE_SPAN = 256;

/** Maximum split product permitted for unanchored bounded-variable chains (`100`). */
export const MAX_UNANCHORED_SPLIT_PRODUCT = 100;

/** Maximum split product permitted for anchored bounded-variable chains (`32_768`). */
export const MAX_ANCHORED_SPLIT_PRODUCT = 32_768;

/** Maximum expanded NFA consume atoms permitted across a pattern (`2_048`). */
export const MAX_EXPANDED_NFA_ATOMS = 2_048;

/** Maximum transition operations permitted in bounded-ambiguity DAG beam search (`12_000`). */
export const MAX_DAG_TRANSITION_OPS = 12_000;

/** Maximum entries kept in bridged-variable / active-chain lists (`31` kept + `1` conservative summary). */
export const MAX_BRIDGED_VAR_ENTRIES = 32;

/** Wildcard origin ID used when overflow entries are collapsed into a conservative summary (`-1`). */
export const MERGED_ORIGIN_ID = -1;

/** Maximum literal prefix stride factor credited to unanchored bounded chains (`8`). */
export const MAX_PREFIX_STRIDE = 8;

/** Maximum literal separator/prefix length tracked for KMP bridge period analysis (`256`). */
export const MAX_LITERAL_BRIDGE_LEN = 256;

/** Saturating cap for path multiplicity weights (`1_000_000`). */
export const AMBIGUITY_WEIGHT_CAP = 1_000_000;

/** Beam width for bounded-ambiguity DAG search (`8`). */
export const BEAM_WIDTH = 8;

/** Maximum depth for bounded-ambiguity DAG search (`128`). */
export const BEAM_MAX_DEPTH = 128;

/** Saturating cap for bounded work counters (`1_000_000`). */
export const BOUNDED_WORK_CAP = 1_000_000;

/** Maximum entries retained in the regex safety analysis plan cache (`512`). */
export const MAX_ANALYSIS_PLAN_CACHE_ENTRIES = 512;

/** NFA epsilon transition state kind. */
export const STATE_EPSILON = 0;
/** NFA character-class consumption state kind. */
export const STATE_CONSUME = 1;
/** NFA accepting terminal state kind. */
export const STATE_ACCEPT = 2;
/** NFA non-multiline start anchor (`^`) state kind. */
export const STATE_ASSERT_START = 3;
/** NFA multiline start anchor (`^`) state kind. */
export const STATE_ASSERT_START_ML = 4;
/** NFA non-multiline end anchor (`$`) state kind. */
export const STATE_ASSERT_END = 5;
/** NFA multiline end anchor (`$`) state kind. */
export const STATE_ASSERT_END_ML = 6;
/** NFA ASCII word-boundary (`\b`) state kind. */
export const STATE_ASSERT_WORD_BOUND = 7;
/** NFA ASCII non-word-boundary (`\B`) state kind. */
export const STATE_ASSERT_NON_WORD_BOUND = 8;

/** Pike VM instruction opcode matching one predicate class. */
export const OP_CONSUME = 0;
/** Pike VM accepting instruction opcode. */
export const OP_MATCH = 1;
/** Pike VM two-way epsilon split instruction opcode. */
export const OP_SPLIT = 2;
/** Pike VM unconditional jump instruction opcode. */
export const OP_JMP = 3;
/** Pike VM capture-slot save instruction opcode. */
export const OP_SAVE = 4;
/** Pike VM capture-slot reset instruction opcode on loop re-entry. */
export const OP_RESET_CAPS = 5;
/** Pike VM non-multiline start anchor (`^`) instruction opcode. */
export const OP_ASSERT_START = 6;
/** Pike VM multiline start anchor (`^`) instruction opcode. */
export const OP_ASSERT_START_ML = 7;
/** Pike VM non-multiline end anchor (`$`) instruction opcode. */
export const OP_ASSERT_END = 8;
/** Pike VM multiline end anchor (`$`) instruction opcode. */
export const OP_ASSERT_END_ML = 9;
/** Pike VM ASCII word-boundary (`\b`) instruction opcode. */
export const OP_ASSERT_WORD = 10;
/** Pike VM ASCII non-word-boundary (`\B`) instruction opcode. */
export const OP_ASSERT_NON_WORD = 11;
/** Pike VM zero-width loop progress checkpoint open opcode. */
export const OP_ZERO_CHECK_BEGIN = 12;
/** Pike VM zero-width loop progress checkpoint close opcode. */
export const OP_ZERO_CHECK_END = 13;

/** Pike VM backtracking stack tag for saved capture restore. */
export const FRAME_UNDO_SAVE = -1;
/** Pike VM backtracking stack tag for capture reset restore. */
export const FRAME_UNDO_RESET = -2;
/** Pike VM backtracking stack tag for zero-width mark restore. */
export const FRAME_UNDO_ZERO = -3;

/** Dead-consume memoization state threshold (`64`). */
export const DEAD_MEMO_THRESHOLD = 64;
/** Maximum memory budget for dead-consume bitmaps (`2 MiB`). */
export const MAX_DEAD_BITMAP_BYTES = 2 * 1024 * 1024;
/** Maximum sparse dead-consume memo set entries (`262_144`). */
export const MAX_DEAD_SET_ENTRIES = 262_144;

/** Lazy DFA uncomputed transition sentinel (`-1`). */
export const DFA_UNCOMPUTED = -1;
/** Lazy DFA accepting state sentinel (`-2`). */
export const DFA_MATCH = -2;
/** Lazy DFA dead sink state sentinel (`-3`). */
export const DFA_DEAD = -3;
/** Lazy DFA overflow/assertion fallback sentinel (`-4`). */
export const DFA_FALLBACK = -4;
/** Maximum states cached in Lazy DFA before Pike fallback (`4_096`). */
export const MAX_LAZY_DFA_STATES = 4_096;
/** Maximum transition table cells allocated in Lazy DFA (`131_072`, 512 KiB Int32). */
export const MAX_LAZY_DFA_CELLS = 131_072;
/** Maximum joint minterm-class × effective-span budget permitted before F-8b rejection (`16_384`). */
export const MAX_DFA_CELLS_WORK_BUDGET = 16_384;
/** Maximum capture-span work units permitted when `captureCount > MIN_CAPTURE_GUARD` or `numZeroSlots > 0` (`2_600`). */
export const MAX_CAPTURE_WORK_BUDGET = 2_600;
/** Base weight added to `captureCount` when computing {@link PikeProgramWorkMetrics.captureWorkUnits} (`4`). */
export const CAPTURE_WORK_BASE_WEIGHT = 4;
/** Maximum effective consume span permitted when `captureCount > MIN_CAPTURE_GUARD` or `numZeroSlots > 0` (`328`). */
export const MAX_CAPTURE_EFFECTIVE_SPAN = 328;
/** Maximum runtime Pike VM backtracking/DFS-like operations permitted across fused ASTs (`80`). */
export const MAX_RUNTIME_DFS_OPS = 80;
/** Maximum compiled Pike VM bytecode instructions permitted across fused ASTs (`1_200`). */
export const MAX_PIKE_PROGRAM_INSTS = 1_200;
/** Maximum combined `OP_SPLIT + OP_JMP` instructions permitted when `captureCount > MIN_CAPTURE_GUARD` or `numZeroSlots > 0` (`400`). */
export const MAX_PIKE_SPLIT_JMP_OPS = 400;
/** Maximum dead-consume trace entries retained per Pike VM execution (`32_768`). */
export const MAX_DEAD_TRACE_ENTRIES = 32_768;
/** Minimum runtime minterm class count activating the F-8b joint class-span guard (`32`). */
export const MIN_MINT_CLASS_GUARD = 32;
/** Minimum capturing group count activating the capture-span work budget guard (`0`). */
export const MIN_CAPTURE_GUARD = 0;
/** Minimum effective repetition/atom span activating the `MIN_MINT_CLASS_GUARD` joint class-span guard (`64`). */
export const MIN_SPAN_GUARD = 64;

/** Minimum linear chain length activating Shift-And word-parallel scan (`33`). */
export const MIN_SHIFT_AND_LENGTH = 33;
/** Maximum linear chain length supported by 64-word Shift-And (`2_048`). */
export const MAX_SHIFT_AND_LENGTH = 2_048;
/** Maximum distinct minterm classes supported by Shift-And (`512`). */
export const MAX_SHIFT_AND_CLASSES = 512;

/**
 * Safety policy mode controlling whether runtime-only Thompson NFA linear patterns (`'runtime'`)
 * or stricter Sigma SIEM portability rules (`'sigma'`) are enforced.
 */
export type RegexSafetyPolicy = 'runtime' | 'sigma';

/**
 * Result of Layer A pure-TypeScript NFA ReDoS and polynomial ambiguity analysis.
 */
export interface JsRegexSafetyAnalysis {
  /** Whether the pattern passed all Layer A exponential and bounded-ambiguity safety checks. */
  readonly safe: boolean;
  /** Whether the pattern is fully representable on the linear-time Thompson NFA runtime. */
  readonly supportedForNfa: boolean;
  /** Infinite Degree of Ambiguity (`0` = linear in V8, `>= 1` = polynomial ambiguity handled by {@link LinearRegExp}). */
  readonly ida: number;
  /** Whether compilation routes to {@link LinearRegExp} (`supportedForNfa` with `ida >= 1` or high-atom unanchored chain). */
  readonly useLinearNfa: boolean;
}

/** Active regex flag state (`i`, `m`, `s`). */
export interface FlagState {
  readonly i: boolean;
  readonly m: boolean;
  readonly s: boolean;
}

/** Parsed regular expression AST node. */
export type AstNode =
  | { readonly kind: 'empty'; readonly isLookaround?: boolean }
  | { readonly kind: 'class'; readonly intervals: readonly number[]; readonly inLoopOrAlt: boolean }
  | { readonly kind: 'assert'; readonly assertKind: 'start' | 'end'; readonly multiline: boolean }
  | { readonly kind: 'assert'; readonly assertKind: 'word' | 'non_word' }
  | {
      readonly kind: 'capture';
      readonly index: number;
      readonly name: string | undefined;
      readonly child: AstNode;
    }
  | { readonly kind: 'seq'; readonly items: readonly AstNode[] }
  | { readonly kind: 'alt'; readonly branches: readonly AstNode[] }
  | {
      readonly kind: 'repeat';
      readonly child: AstNode;
      readonly min: number;
      readonly max: number;
      readonly lazy: boolean;
    };

/** Result of parsing a JavaScript regex pattern and flags into a structural AST. */
export interface ParsedRegexAstResult {
  readonly ast: AstNode;
  readonly supportedForNfa: boolean;
  readonly syntaxError: boolean;
  readonly hasInlineFlagModifier: boolean;
  readonly hasLookaround: boolean;
  readonly hasNestedLookaround: boolean;
  readonly hasQuantifiedLookaround: boolean;
  readonly hasLookaroundAfterVariable: boolean;
  readonly hasUnbounded: boolean;
  readonly hasBackref: boolean;
  readonly maxGroupDepth: number;
  readonly lookaroundBodies: readonly { readonly ast: AstNode; readonly flags: FlagState }[];
  readonly isStartAnchored: boolean;
  readonly captureCount: number;
  readonly captureNames: readonly (string | undefined)[];
  readonly hasNamedCaptures: boolean;
  readonly hasUnicodePropertyEscape?: boolean;
}

/** Character minterm equivalence partition over UTF-16 code units `[0, 65535]`. */
export interface MintermPartition {
  readonly numRuntimeClasses: number;
  readonly numAnalysisClasses: number;
  readonly asciiClass: Uint16Array;
  readonly nonAsciiStarts: Int32Array;
  readonly nonAsciiClasses: Uint16Array;
  readonly runtimeToAnalysis: Uint16Array;
  readonly predIntervalKeys: Map<string, number>;
  predClassBits: Uint32Array;
  readonly predWords: number;
  readonly analysisPredMaskLo: Uint32Array;
  readonly analysisPredMaskHi: Uint32Array;
  readonly clsIsWord: Uint8Array;
  readonly clsIsLineTerm: Uint8Array;
}

/** NFA fragment linking an entry state to a single open exit state. */
export interface NfaFragment {
  readonly entry: number;
  readonly exit: number;
}

/** NFA compilation mode controlling quantifier clamping. */
export type BuildMode = 'analysis' | 'bounded_dag' | 'runtime';

/** Flat typed-array Thompson NFA representation. */
export interface NfaBuildResult {
  readonly numStates: number;
  readonly startState: number;
  readonly acceptState: number;
  readonly stateKind: Uint8Array;
  readonly out1: Int32Array;
  readonly out2: Int32Array;
  readonly predId: Int32Array;
  readonly overflowed: boolean;
}

/** Leading bounded-variable entry propagated backward across sequence elements. */
export interface LeadingBridgedVar {
  readonly leadId: number;
  readonly varBodyMask: Uint32Array;
  readonly firstMask: Uint32Array;
  readonly maxSubChainProd: number;
  readonly chainLen: number;
  readonly prefixBridgeNodes: readonly AstNode[];
  readonly prefixLiteralCodes: readonly number[];
  readonly prefixAcceptingLiteralPrefix: boolean;
  readonly prefixFoldedMask: number;
  readonly prefixUnboundedLastMask: Uint32Array | null;
}

/** Origin contribution linking a trailing bounded-variable entry to a leading origin. */
export interface LeadContribution {
  readonly leadId: number;
  readonly factor: number;
  readonly len: number;
}

/** Trailing bounded-variable entry propagated forward across sequence elements. */
export interface TrailingBridgedVar {
  readonly varBodyMask: Uint32Array;
  readonly selfSpan: number;
  readonly prefixProd: number;
  readonly prefixChainLen: number;
  readonly sepLiteralCodes: readonly number[];
  readonly sepAcceptingLiteralPrefix: boolean;
  readonly sepFoldedMask: number;
  readonly sepUnboundedLastMask: Uint32Array | null;
  readonly fromLeads: readonly LeadContribution[];
}

/** Sound bounded-repetition target tracked across alternations and groups for Sipser checks. */
export interface SipserBoundedTarget {
  readonly firstMask: Uint32Array;
  readonly maxRep: number;
  readonly expandedAtoms: number;
  readonly canMatchEmpty: boolean;
}

/** Structural summary computed during bounded-counter and Sipser budget checks. */
export interface BoundedSummary {
  readonly canMatchEmpty: boolean;
  readonly hasUnbounded: boolean;
  readonly unboundedLastMask: Uint32Array | null;
  readonly firstMask: Uint32Array;
  readonly lastMask: Uint32Array;
  readonly isVariableBounded: boolean;
  readonly splitFactor: number;
  readonly varEntryMask: Uint32Array | null;
  readonly varLastMask: Uint32Array | null;
  readonly boundedVarSpan: number;
  readonly boundedRepeats: number;
  readonly expandedAtoms: number;
  readonly hasFiniteAmbiguity: boolean;
  readonly sipserRepeatMax: number;
  readonly sipserTargets: readonly SipserBoundedTarget[];
  readonly isSingleCharFixed: boolean;
  readonly trailingWordAssert: boolean;
  readonly trailingMlAssert: boolean;
  readonly leadingBridgedVars: readonly LeadingBridgedVar[];
  readonly trailingBridgedVars: readonly TrailingBridgedVar[];
  readonly prefixStride: number;
}

/** Cached safety analysis plan shared between analysis and compilation. */
export interface InternalCompiledPlan {
  readonly parsed: ParsedRegexAstResult;
  readonly partition: MintermPartition;
  readonly ida: number;
  readonly useLinearNfa: boolean;
}

/** Compiled Pike VM instruction bytecode program. */
export interface PikeProgram {
  readonly numInsts: number;
  readonly startPc: number;
  readonly op: Uint8Array;
  readonly out1: Int32Array;
  readonly out2: Int32Array;
  readonly arg1: Int32Array;
  readonly arg2: Int32Array;
  readonly numSlots: number;
  readonly numZeroSlots: number;
  readonly numConsumeInsts: number;
  readonly hasZeroCheck: boolean;
}

/** Compiled Pike VM instruction work metrics measured directly on emitted {@link PikeProgram} opcodes. */
export interface PikeProgramWorkMetrics {
  readonly numInsts: number;
  readonly numConsumeInsts: number;
  readonly numSlots: number;
  readonly numZeroSlots: number;
  readonly splitOps: number;
  readonly jmpOps: number;
  readonly assertOps: number;
  readonly zeroCheckOps: number;
  readonly repeatedSaveResetOps: number;
  readonly dfsOps: number;
  readonly captureWorkUnits: number;
}

/** Clamps a bounded work metric into `[0, BOUNDED_WORK_CAP]`. */
export function capBoundedWork(n: number): number {
  return !Number.isFinite(n) || n >= BOUNDED_WORK_CAP
    ? BOUNDED_WORK_CAP
    : Math.max(0, Math.floor(n));
}

/** Raises `base` to `exp` while saturating at {@link BOUNDED_WORK_CAP}. */
export function powBounded(base: number, exp: number): number {
  if (exp <= 0 || base <= 1) return 1;
  let acc = 1;
  for (let k = 0; k < exp; k += 1) {
    acc = capBoundedWork(acc * base);
    if (acc >= BOUNDED_WORK_CAP) return BOUNDED_WORK_CAP;
  }
  return acc;
}

/** Returns `true` when `code` is an ECMA-262 line terminator code unit. */
export function isLineTerminatorCode(code: number): boolean {
  return code === 10 || code === 13 || code === 0x2028 || code === 0x2029;
}

/** Returns `true` when `code` belongs to ECMA-262 `\w` (`[A-Za-z0-9_]`). */
export function isWordCode(code: number): boolean {
  return (
    (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 90) ||
    code === 95 ||
    (code >= 97 && code <= 122)
  );
}

/** Pre-scans capture count and named capturing group names across `pattern`. */
export function scanCaptureMetadata(pattern: string): {
  totalCaptures: number;
  namedGroups: ReadonlySet<string>;
} {
  let totalCaptures = 0;
  const namedGroups = new Set<string>();
  let inClass = false;
  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i]!;
    if (ch === '\\') {
      i += 1;
      continue;
    }
    if (inClass) {
      if (ch === ']') inClass = false;
      continue;
    }
    if (ch === '[') {
      inClass = true;
      continue;
    }
    if (ch === '(') {
      if (pattern[i + 1] !== '?') {
        totalCaptures += 1;
        continue;
      }
      if (pattern[i + 2] === '<' && pattern[i + 3] !== '=' && pattern[i + 3] !== '!') {
        const nameEnd = pattern.indexOf('>', i + 3);
        if (nameEnd > i + 3) {
          namedGroups.add(pattern.slice(i + 3, nameEnd));
          totalCaptures += 1;
        }
      }
    }
  }
  return { totalCaptures, namedGroups };
}

/** Returns `true` when `astNode` is unconditionally anchored at string start (non-multiline `^`). */
export function isAstStartAnchored(astNode: AstNode): boolean {
  switch (astNode.kind) {
    case 'assert':
      return astNode.assertKind === 'start' && !astNode.multiline;
    case 'capture':
      return isAstStartAnchored(astNode.child);
    case 'seq':
      return astNode.items.length > 0 && isAstStartAnchored(astNode.items[0]!);
    case 'alt':
      return astNode.branches.length > 0 && astNode.branches.every((b) => isAstStartAnchored(b));
    case 'repeat':
      return astNode.min >= 1 && isAstStartAnchored(astNode.child);
    case 'class':
    case 'empty':
      return false;
  }
}

/** Returns `true` when `astNode` contains any unbounded (`*`, `+`, `{m,}`) repetition. */
export function astHasUnbounded(astNode: AstNode): boolean {
  switch (astNode.kind) {
    case 'empty':
    case 'assert':
    case 'class':
      return false;
    case 'capture':
      return astHasUnbounded(astNode.child);
    case 'seq':
      return astNode.items.some(astHasUnbounded);
    case 'alt':
      return astNode.branches.some(astHasUnbounded);
    case 'repeat':
      return astNode.max === Number.POSITIVE_INFINITY || astHasUnbounded(astNode.child);
  }
}

/** Returns `true` when `astNode` contains any alternation or repetition construct. */
export function astHasAltOrRepeat(astNode: AstNode): boolean {
  switch (astNode.kind) {
    case 'empty':
    case 'assert':
    case 'class':
      return false;
    case 'capture':
      return astHasAltOrRepeat(astNode.child);
    case 'seq':
      return astNode.items.some(astHasAltOrRepeat);
    case 'alt':
    case 'repeat':
      return true;
  }
}

/** Returns `true` when `astNode` can match the empty string. */
export function astCanMatchEmpty(astNode: AstNode): boolean {
  switch (astNode.kind) {
    case 'empty':
    case 'assert':
      return true;
    case 'class':
      return false;
    case 'capture':
      return astCanMatchEmpty(astNode.child);
    case 'seq':
      return astNode.items.every(astCanMatchEmpty);
    case 'alt':
      return astNode.branches.some(astCanMatchEmpty);
    case 'repeat':
      return astNode.min === 0 || astCanMatchEmpty(astNode.child);
  }
}
