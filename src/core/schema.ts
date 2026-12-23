// SPDX-License-Identifier: Apache-2.0
/**
 * Strict Zod v4 (jitless CSP-safe) Sigma Detection YAML Schema Validator.
 */

import YAML from 'yaml';
import { z } from 'zod';
import { SIGMA_ERROR_CODES, SigmaError } from './errors.js';

z.config({ jitless: true });

const SAFE_FIELD_KEY_RE =
  /^(?:[A-Za-z_][A-Za-z0-9_]*(?:-[A-Za-z0-9_]+)*(?:\.[A-Za-z_][A-Za-z0-9_]*(?:-[A-Za-z0-9_]+)*)*(?:\|[A-Za-z0-9_-]+)*|(?:\|[A-Za-z0-9_-]+)+)$/;
const SAFE_SELECTION_KEY_RE = /^[A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_][A-Za-z0-9_-]*)*$/;
const UNSAFE_POLLUTION_KEYS = new Set<string>(['__proto__', 'constructor', 'prototype']);

function hasUnsafeDotSegment(key: string): boolean {
  return key.split('.').some((segment) => UNSAFE_POLLUTION_KEYS.has(segment));
}
const SQL_INJECTION_TEXT_RE =
  /;\s*(?:DROP|DELETE|INSERT|UPDATE|ALTER|CREATE|ATTACH|PRAGMA|EXEC)\b|\bUNION\s+ALL\s+SELECT\b|\bUNION\s+SELECT\b/i;

/**
 * Primitive scalar value allowed inside a Sigma detection rule field or keyword list.
 */
export type SigmaScalar = string | number | boolean | null;

/**
 * Single scalar or non-empty list of scalars assigned to a Sigma selection field.
 */
export type SigmaFieldValue = SigmaScalar | readonly SigmaScalar[];

/**
 * Mapping of field keys (with optional `|modifier` suffixes) or fieldless `|modifier` keys to values.
 */
export type SigmaSelectionMap = Readonly<Record<string, SigmaFieldValue>>;

/**
 * Value allowed for a named selection under Sigma `detection:`: a field map, keyword list, or list of maps.
 */
export type SigmaSelectionValue =
  | SigmaSelectionMap
  | readonly SigmaScalar[]
  | readonly SigmaSelectionMap[];

const SigmaScalarSchema: z.ZodType<SigmaScalar> = z.union([
  z.string(),
  z.number().finite(),
  z.boolean(),
  z.null(),
]);

const SigmaFieldValueSchema: z.ZodType<SigmaFieldValue> = z.union([
  SigmaScalarSchema,
  z.array(SigmaScalarSchema).min(1),
]);

const SigmaSelectionMapSchema: z.ZodType<SigmaSelectionMap> = z.record(
  z.string().refine(
    (k) => {
      if (!SAFE_FIELD_KEY_RE.test(k)) return false;
      const pipeIdx = k.indexOf('|');
      const baseField = pipeIdx === -1 ? k : k.slice(0, pipeIdx);
      return baseField.length === 0 || !hasUnsafeDotSegment(baseField);
    },
    {
      message: 'Invalid Sigma field key or unsafe syntax in field name',
    },
  ),
  SigmaFieldValueSchema,
);

const SigmaSelectionValueSchema: z.ZodType<SigmaSelectionValue> = z.union([
  SigmaSelectionMapSchema,
  z.array(SigmaScalarSchema).min(1),
  z.array(SigmaSelectionMapSchema).min(1),
]);

/**
 * Strict Zod schema validating Sigma `logsource` (`category`, `product`, `service`, `definition`).
 */
export const LogsourceSchema = z
  .object({
    category: z.string().min(1).max(128).optional(),
    product: z.string().min(1).max(128).optional(),
    service: z.string().min(1).max(128).optional(),
    definition: z.string().min(1).max(4096).optional(),
  })
  .strict();

const RelatedItemSchema = z
  .object({
    id: z.string().min(1).max(128),
    type: z.enum(['derived', 'obsolete', 'obsoletes', 'merged', 'similar', 'renamed']),
  })
  .strict();

const YamlDateSchema = z.union([
  z.string().min(1).max(64),
  z.date().transform((d) => d.toISOString().slice(0, 10)),
]);

/**
 * Canonical severity levels permitted on a Sigma detection rule `level` field.
 */
export const SIGMA_RULE_LEVELS = ['informational', 'low', 'medium', 'high', 'critical'] as const;

/**
 * Union of canonical Sigma detection rule severity levels.
 */
export type SigmaRuleLevel = (typeof SIGMA_RULE_LEVELS)[number];

/**
 * Strict JIT-less Zod schema validating single-event Sigma YAML detection rules.
 */
export const SigmaDetectionRuleSchema = z
  .object({
    title: z.string().min(1).max(500),
    id: z.string().min(1).max(128).optional(),
    name: z.string().min(1).max(128).optional(),
    related: z.array(RelatedItemSchema).optional(),
    status: z.enum(['stable', 'test', 'experimental', 'deprecated', 'unsupported']).optional(),
    description: z.string().max(16000).optional(),
    references: z.array(z.string().max(2048)).optional(),
    author: z.string().max(1024).optional(),
    date: YamlDateSchema.optional(),
    modified: YamlDateSchema.optional(),
    tags: z.array(z.string().max(256)).optional(),
    logsource: LogsourceSchema,
    detection: z
      .record(z.string().min(1), z.unknown())
      .superRefine((det, ctx) => {
        if (det['condition'] === undefined) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path: ['condition'],
            message: 'detection.condition is required',
          });
        } else {
          const condRes = z
            .union([z.string().min(1), z.array(z.string().min(1)).min(1)])
            .safeParse(det['condition']);
          if (!condRes.success) {
            ctx.addIssue({
              code: z.ZodIssueCode.custom,
              path: ['condition'],
              message: 'detection.condition must be a non-empty string or string array',
            });
          } else {
            const condStr = Array.isArray(condRes.data) ? condRes.data.join(' ') : condRes.data;
            if (SQL_INJECTION_TEXT_RE.test(condStr) || /[;`"']/.test(condStr)) {
              ctx.addIssue({
                code: z.ZodIssueCode.custom,
                path: ['condition'],
                message: 'detection.condition contains disallowed characters or SQL syntax',
              });
            }
          }
        }

        let selectionCount = 0;
        for (const [key, val] of Object.entries(det)) {
          if (key === 'condition' || key === 'timeframe') continue;
          if (!SAFE_SELECTION_KEY_RE.test(key) || hasUnsafeDotSegment(key)) {
            ctx.addIssue({
              code: z.ZodIssueCode.custom,
              path: [key],
              message: `Invalid Sigma detection identifier '${key}'`,
            });
            continue;
          }
          const parsedSel = SigmaSelectionValueSchema.safeParse(val);
          if (!parsedSel.success) {
            ctx.addIssue({
              code: z.ZodIssueCode.custom,
              path: [key],
              message: `Invalid selection body for '${key}': ${parsedSel.error.issues[0]?.message ?? 'malformed'}`,
            });
          } else {
            selectionCount += 1;
          }
        }
        if (selectionCount === 0) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            message: 'detection must define at least one named selection or filter',
          });
        }
      }),
    falsepositives: z.array(z.string().max(2048)).optional(),
    level: z.enum(SIGMA_RULE_LEVELS).optional(),
    fields: z.array(z.string().max(256)).optional(),
    license: z.string().max(256).optional(),
    scope: z.array(z.string().max(256)).optional(),
    regression_tests_path: z.string().max(512).optional(),
    simulation: z.unknown().optional(),
    taxonomy: z.string().max(128).optional(),
    deprecated: z.boolean().optional(),
    custom_attributes: z.record(z.string(), z.unknown()).optional(),
  })
  .strict();

/**
 * Inferred TypeScript representation of a validated single-event Sigma detection rule.
 */
export type SigmaDetectionRule = z.infer<typeof SigmaDetectionRuleSchema>;

function throwUnsafeKey(): never {
  throw new SigmaError(
    SIGMA_ERROR_CODES.ERR_SIGMA_UNSAFE_KEY,
    'Prototype pollution keys are prohibited',
  );
}

function extractYamlKeyCandidate(keyNode: unknown, doc: YAML.Document): string | undefined {
  if (typeof keyNode === 'string') return keyNode;
  if (YAML.isAlias(keyNode)) {
    const resolved = keyNode.resolve(doc);
    return resolved ? extractYamlKeyCandidate(resolved, doc) : undefined;
  }
  if (YAML.isScalar(keyNode)) {
    const val = keyNode.value;
    if (typeof val === 'string') return val;
    if (val !== null && val !== undefined) return String(val);
    if (typeof keyNode.source === 'string') return keyNode.source;
  }
  return undefined;
}

function assertSafeYamlAst(node: unknown, doc: YAML.Document, visited = new Set<unknown>()): void {
  if (node === null || node === undefined || typeof node !== 'object') return;
  if (visited.has(node)) return;
  visited.add(node);

  if (YAML.isAlias(node)) {
    assertSafeYamlAst(node.resolve(doc), doc, visited);
    return;
  }

  if (YAML.isPair(node)) {
    const keyCandidate = extractYamlKeyCandidate(node.key, doc);
    if (keyCandidate !== undefined && UNSAFE_POLLUTION_KEYS.has(keyCandidate)) {
      throwUnsafeKey();
    }
    if (
      YAML.isScalar(node.key) &&
      typeof node.key.source === 'string' &&
      UNSAFE_POLLUTION_KEYS.has(node.key.source)
    ) {
      throwUnsafeKey();
    }
    assertSafeYamlAst(node.key, doc, visited);
    assertSafeYamlAst(node.value, doc, visited);
    return;
  }

  if (YAML.isMap(node) || YAML.isSeq(node)) {
    for (const item of node.items) {
      assertSafeYamlAst(item, doc, visited);
    }
  }
}

function assertNoUnsafeJsKeys(val: unknown, visited = new Set<unknown>()): void {
  if (val === null || val === undefined || typeof val !== 'object') return;
  if (visited.has(val)) return;
  visited.add(val);

  if (ArrayBuffer.isView(val)) {
    const proto = Object.getPrototypeOf(val);
    if (proto === null) throwUnsafeKey();
    return;
  }

  if (Array.isArray(val)) {
    if (Object.getPrototypeOf(val) !== Array.prototype) {
      throwUnsafeKey();
    }
  } else if (!(val instanceof Date)) {
    const proto = Object.getPrototypeOf(val);
    if (proto !== Object.prototype && proto !== null) {
      throwUnsafeKey();
    }
  }

  for (const key of Object.getOwnPropertyNames(val)) {
    if (UNSAFE_POLLUTION_KEYS.has(key)) {
      throwUnsafeKey();
    }
    assertNoUnsafeJsKeys((val as Record<string, unknown>)[key], visited);
  }
}

const UTF8_TEXT_ENCODER = new TextEncoder();

/**
 * Maximum UTF-8 byte size permitted for a single Sigma YAML document (`262,144` bytes).
 */
export const MAX_SIGMA_YAML_BYTES = 262_144;

/**
 * Maximum YAML alias expansion count permitted to prevent billion-laughs YAML bombs (`50`).
 */
export const MAX_SIGMA_YAML_ALIAS_COUNT = 50;

/**
 * Parses Sigma YAML text safely with size, duplicate-key, alias-count, and prototype-pollution guards.
 */
export function parseYamlDocuments(sigmaYaml: string): Array<Record<string, unknown>> {
  if (typeof sigmaYaml !== 'string' || sigmaYaml.trim().length === 0) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_EMPTY_YAML,
      'sigmaYaml must be a non-empty string',
    );
  }
  if (
    sigmaYaml.length > MAX_SIGMA_YAML_BYTES ||
    UTF8_TEXT_ENCODER.encode(sigmaYaml).byteLength > MAX_SIGMA_YAML_BYTES
  ) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_YAML_TOO_LARGE,
      `Sigma YAML exceeds maximum allowed size (${MAX_SIGMA_YAML_BYTES} bytes)`,
    );
  }
  const yamlParseOptions: YAML.ParseOptions & YAML.DocumentOptions & YAML.SchemaOptions & YAML.ToJSOptions = {
    uniqueKeys: true,
    maxAliasCount: MAX_SIGMA_YAML_ALIAS_COUNT,
  };
  let docs: ReturnType<typeof YAML.parseAllDocuments>;
  try {
    docs = YAML.parseAllDocuments(sigmaYaml, yamlParseOptions);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (err instanceof Error && msg.includes('ERR_SIGMA_')) throw err;
    throw new SigmaError(SIGMA_ERROR_CODES.ERR_SIGMA_YAML_PARSE, msg);
  }
  const parsed: Array<Record<string, unknown>> = [];
  for (const doc of docs) {
    if (doc.errors.length > 0) {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_YAML_PARSE,
        doc.errors[0]?.message ?? 'Invalid YAML syntax',
      );
    }
    assertSafeYamlAst(doc.contents, doc);
    let val: unknown;
    try {
      val = doc.toJS({ maxAliasCount: MAX_SIGMA_YAML_ALIAS_COUNT });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (err instanceof Error && msg.includes('ERR_SIGMA_')) throw err;
      throw new SigmaError(SIGMA_ERROR_CODES.ERR_SIGMA_YAML_PARSE, msg);
    }
    if (val === null || val === undefined) continue;
    if (typeof val !== 'object' || Array.isArray(val)) {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_YAML_ROOT,
        'Each Sigma YAML document must be a mapping object',
      );
    }
    assertNoUnsafeJsKeys(val);
    parsed.push(val as Record<string, unknown>);
  }
  if (parsed.length === 0) {
    throw new SigmaError(SIGMA_ERROR_CODES.ERR_SIGMA_EMPTY_YAML, 'No valid YAML document found');
  }
  return parsed;
}

/**
 * Validates a parsed Sigma YAML object against prototype-pollution rules and {@link SigmaDetectionRuleSchema}.
 */
export function validateDetectionRuleObject(raw: Record<string, unknown>): SigmaDetectionRule {
  assertNoUnsafeJsKeys(raw);
  const res = SigmaDetectionRuleSchema.safeParse(raw);
  if (!res.success) {
    const details = res.error.issues
      .map((i) => `${i.path.join('.') || 'root'}: ${i.message}`)
      .join('; ');
    throw new SigmaError(SIGMA_ERROR_CODES.ERR_SIGMA_SCHEMA_VALIDATION, details);
  }
  return res.data;
}
