// SPDX-License-Identifier: Apache-2.0
/**
 * Shared Single-Event Rule Parsing, Logsource Filter Planning & Iterative Condition AST Lowering.
 */

import { type ConditionAst, matchSelectionGlob } from './condition-parser.js';
import { SIGMA_ERROR_CODES, SigmaError } from './errors.js';
import {
  assertSafeSqlIdentifier,
  getWindowsSubcategoryEventCodes,
  type NormalizedLogsource,
} from './ocsf-mapper.js';
import {
  MAX_SIGMA_YAML_BYTES,
  parseYamlDocuments,
  type SigmaDetectionRule,
  validateDetectionRuleObject,
} from './schema.js';
import type { SigmaSchemaProfile } from './schema-registry.js';
import { sha256Hex } from './sha256.js';

const UTF8_TEXT_ENCODER = new TextEncoder();

/**
 * Computes the lowercase SHA-256 hex digest of a Sigma YAML string when it is a string
 * within {@link MAX_SIGMA_YAML_BYTES} UTF-8 bytes; returns `undefined` otherwise.
 */
export function computeBoundedSigmaYamlSha256(sigmaYaml: unknown): string | undefined {
  if (typeof sigmaYaml !== 'string' || sigmaYaml.length > MAX_SIGMA_YAML_BYTES) {
    return undefined;
  }
  const bytes = UTF8_TEXT_ENCODER.encode(sigmaYaml);
  if (bytes.byteLength > MAX_SIGMA_YAML_BYTES) {
    return undefined;
  }
  return sha256Hex(bytes);
}

/**
 * Parses a single-event Sigma YAML string, extracts header metadata (`title`, `ruleId`),
 * enforces single-document (`ERR_SIGMA_MULTI_DOC`) and single-event (`ERR_SIGMA_CORRELATION_RULE`)
 * boundaries, and validates against {@link SigmaDetectionRuleSchema}.
 */
export function parseValidatedSingleEventRule(
  sigmaYaml: string,
  compilerLabel: 'core' | 'plugin',
  onHeader?: (title: string, ruleId: string) => void,
): SigmaDetectionRule {
  const docs = parseYamlDocuments(sigmaYaml);
  if (docs.length > 1) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_MULTI_DOC,
      `Multi-document Sigma YAML is not supported by single-rule ${compilerLabel} compiler`,
    );
  }
  const doc = docs[0]!;
  const title = typeof doc['title'] === 'string' ? doc['title'] : '';
  const ruleId =
    typeof doc['id'] === 'string'
      ? doc['id']
      : typeof doc['name'] === 'string'
        ? doc['name']
        : title;
  onHeader?.(title, ruleId);

  if (doc['correlation'] !== undefined) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_CORRELATION_RULE,
      `Correlation rules are not supported by single-rule ${compilerLabel} compiler`,
    );
  }

  return validateDetectionRuleObject(doc);
}

/**
 * Dialect-agnostic normalized Sigma `logsource` filter plan resolved against an active {@link SigmaSchemaProfile}.
 */
export interface LogsourceFilterPlan {
  /** `true` when the active profile omits all logsource predicates (`omitLogsourcePredicates: true`). */
  readonly omitted: boolean;
  /** Optional product equality filter (`logsource.product` against resolved `product` column). */
  readonly product?: { readonly column: string; readonly value: string } | undefined;
  /** Optional category / Windows-subcategory event-code filter descriptor. */
  readonly categoryFilter?:
    | { readonly kind: 'exact'; readonly column: string; readonly value: string }
    | {
        readonly kind: 'category_or_raw';
        readonly column: string;
        readonly category: string;
        readonly rawCategory: string;
      }
    | {
        readonly kind: 'subcategory_with_codes';
        readonly categoryColumn: string;
        readonly eventCodeColumn: string;
        readonly category: string;
        readonly rawCategory: string;
        readonly eventCodes: readonly (string | number)[];
        readonly rawEventCodes: readonly string[];
        readonly isNumericEventCode: boolean;
      }
    | {
        readonly kind: 'event_codes_only';
        readonly eventCodeColumn: string;
        readonly eventCodes: readonly (string | number)[];
        readonly rawEventCodes: readonly string[];
        readonly isNumericEventCode: boolean;
      }
    | undefined;
}

function resolveLogsourceColumn(
  custom: string | null | undefined,
  defaultCol: string,
  label: string,
): string | null {
  if (custom === null) return null;
  if (custom === undefined) return defaultCol;
  return assertSafeSqlIdentifier(custom, label);
}

/**
 * Resolves a normalized Sigma `logsource` and optional schema profile into a dialect-agnostic {@link LogsourceFilterPlan}.
 */
export function resolveLogsourceFilterPlan(
  logsource: NormalizedLogsource,
  profile?: SigmaSchemaProfile,
): LogsourceFilterPlan {
  if (profile?.omitLogsourcePredicates) {
    return { omitted: true };
  }

  const lsCols = profile?.logsourceColumns;
  const productCol = resolveLogsourceColumn(
    lsCols?.product,
    'logsource_product',
    'logsourceColumns.product',
  );
  const categoryCol = resolveLogsourceColumn(
    lsCols?.category,
    'logsource_category',
    'logsourceColumns.category',
  );
  const eventCodeCol = resolveLogsourceColumn(
    lsCols?.eventCode,
    'event_code',
    'logsourceColumns.eventCode',
  );
  const isNumericEventCode =
    eventCodeCol !== null && Boolean(profile?.numericColumns.has(eventCodeCol));

  const product =
    logsource.product && productCol !== null
      ? { column: productCol, value: logsource.product }
      : undefined;

  let categoryFilter: LogsourceFilterPlan['categoryFilter'];
  if (logsource.category) {
    const subEventCodes = getWindowsSubcategoryEventCodes(logsource);
    const hasSubcategory = Boolean(subEventCodes && subEventCodes.length > 0 && logsource.rawCategory);
    const boundSubEventCodes: (string | number)[] = subEventCodes
      ? isNumericEventCode
        ? subEventCodes.map((c) => (/^-?\d+$/.test(c) ? Number(c) : c))
        : [...subEventCodes]
      : [];

    if (categoryCol !== null && eventCodeCol !== null) {
      if (hasSubcategory && subEventCodes && logsource.rawCategory) {
        categoryFilter = {
          kind: 'subcategory_with_codes',
          categoryColumn: categoryCol,
          eventCodeColumn: eventCodeCol,
          category: logsource.category,
          rawCategory: logsource.rawCategory,
          eventCodes: boundSubEventCodes,
          rawEventCodes: subEventCodes,
          isNumericEventCode,
        };
      } else {
        categoryFilter = {
          kind: 'exact',
          column: categoryCol,
          value: logsource.category,
        };
      }
    } else if (categoryCol !== null) {
      if (hasSubcategory && logsource.rawCategory) {
        categoryFilter = {
          kind: 'category_or_raw',
          column: categoryCol,
          category: logsource.category,
          rawCategory: logsource.rawCategory,
        };
      } else {
        categoryFilter = {
          kind: 'exact',
          column: categoryCol,
          value: logsource.category,
        };
      }
    } else if (eventCodeCol !== null && hasSubcategory && subEventCodes) {
      categoryFilter = {
        kind: 'event_codes_only',
        eventCodeColumn: eventCodeCol,
        eventCodes: boundSubEventCodes,
        rawEventCodes: subEventCodes,
        isNumericEventCode,
      };
    }
  }

  return {
    omitted: false,
    ...(product !== undefined ? { product } : {}),
    ...(categoryFilter !== undefined ? { categoryFilter } : {}),
  };
}

/**
 * Target-dialect combinator callbacks supplied to {@link lowerConditionAst}.
 */
export interface ConditionLoweringOps<T> {
  /** Negates a compiled condition operand (`not <operand>`). */
  readonly not: (operand: T) => T;
  /** Conjoins two or more compiled operands (`and`). */
  readonly joinAnd: (operands: readonly T[]) => T;
  /** Disjoins two or more compiled operands (`or`). */
  readonly joinOr: (operands: readonly T[]) => T;
  /** Renders a threshold quantifier (`N of <pattern>` where `1 < N < matches`). */
  readonly atLeast: (operands: readonly T[], count: number) => T;
}

type ConditionLowerFrame =
  | { readonly kind: 'visit'; readonly node: ConditionAst }
  | { readonly kind: 'apply_not' }
  | { readonly kind: 'apply_join'; readonly op: 'and' | 'or'; readonly count: number };

/**
 * Iteratively lowers a {@link ConditionAst} using an explicit workstack and associative `and`/`or` flattening,
 * throwing `ERR_SIGMA_UNKNOWN_SELECTION`, `ERR_SIGMA_QUANTIFIER_EMPTY`, or `ERR_SIGMA_QUANTIFIER_EXCEEDS_MATCHES` on invalid references.
 */
export function lowerConditionAst<T>(
  ast: ConditionAst,
  compiledSelections: ReadonlyMap<string, T>,
  selectionNames: readonly string[],
  ops: ConditionLoweringOps<T>,
): T {
  const stack: ConditionLowerFrame[] = [{ kind: 'visit', node: ast }];
  const values: T[] = [];

  while (stack.length > 0) {
    const frame = stack.pop()!;
    if (frame.kind === 'apply_not') {
      const operand = values.pop()!;
      values.push(ops.not(operand));
      continue;
    }
    if (frame.kind === 'apply_join') {
      const children = values.splice(values.length - frame.count, frame.count);
      values.push(frame.op === 'and' ? ops.joinAnd(children) : ops.joinOr(children));
      continue;
    }

    const cur = frame.node;
    switch (cur.kind) {
      case 'ident': {
        const sel = compiledSelections.get(cur.name);
        if (sel === undefined) {
          throw new SigmaError(
            SIGMA_ERROR_CODES.ERR_SIGMA_UNKNOWN_SELECTION,
            `Condition references undefined selection '${cur.name}'`,
          );
        }
        values.push(sel);
        break;
      }
      case 'not':
        stack.push({ kind: 'apply_not' });
        stack.push({ kind: 'visit', node: cur.operand });
        break;
      case 'and':
      case 'or': {
        const op = cur.kind;
        const operands: ConditionAst[] = [];
        const collectStack: ConditionAst[] = [cur];
        while (collectStack.length > 0) {
          const item = collectStack.pop()!;
          if (item.kind === op) {
            collectStack.push(item.right);
            collectStack.push(item.left);
          } else {
            operands.push(item);
          }
        }
        stack.push({ kind: 'apply_join', op, count: operands.length });
        for (let idx = operands.length - 1; idx >= 0; idx -= 1) {
          stack.push({ kind: 'visit', node: operands[idx]! });
        }
        break;
      }
      case 'quantifier': {
        const matchedNames = matchSelectionGlob(cur.target, selectionNames);
        if (matchedNames.length === 0) {
          throw new SigmaError(
            SIGMA_ERROR_CODES.ERR_SIGMA_QUANTIFIER_EMPTY,
            `No detection selection matched '${cur.target}'`,
          );
        }
        const frags = matchedNames.map((n) => compiledSelections.get(n)!);
        if (cur.count === 1) {
          values.push(frags.length === 1 ? frags[0]! : ops.joinOr(frags));
        } else if (cur.count === 'all' || cur.count === frags.length) {
          values.push(frags.length === 1 ? frags[0]! : ops.joinAnd(frags));
        } else if (cur.count > frags.length) {
          throw new SigmaError(
            SIGMA_ERROR_CODES.ERR_SIGMA_QUANTIFIER_EXCEEDS_MATCHES,
            `Requested ${cur.count} of '${cur.target}' but only ${frags.length} matched`,
          );
        } else {
          values.push(ops.atLeast(frags, cur.count));
        }
        break;
      }
    }
  }

  return values[0]!;
}
