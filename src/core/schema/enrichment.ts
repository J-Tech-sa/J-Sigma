// SPDX-License-Identifier: Apache-2.0
/**
 * OCSF Event Validation & Extended Attribute Extraction (`enrichOcsfEventExtendedFields`).
 */

import { SIGMA_ERROR_CODES, SigmaError } from '../errors.js';
import {
  ALLOWED_OCSF_COLUMN_SET,
  hasUnsafeKeySegment,
  SAFE_FIELD_ID_RE,
  SAFE_UNMAPPED_KEY_RE,
  type SigmaSchemaProfile,
} from './ocsf-columns.js';
import { DEFAULT_OCSF_EXTENDED_PROFILE } from './registry.js';

// Normalization table for multi-word Windows EVTX `Message` labels (`Object Type:` -> `ObjectType`)
const EVTX_MESSAGE_LABEL_TO_FIELD: ReadonlyMap<string, string> = new Map<string, string>([
  ['security id', 'SubjectUserSid'],
  ['account name', 'SubjectUserName'],
  ['account domain', 'SubjectDomainName'],
  ['logon id', 'LogonId'],
  ['logon type', 'LogonType'],
  ['logon process', 'LogonProcessName'],
  ['authentication package', 'AuthenticationPackageName'],
  ['object type', 'ObjectType'],
  ['object server', 'ObjectServer'],
  ['object name', 'ObjectName'],
  ['object value name', 'ObjectValueName'],
  ['source address', 'SourceIp'],
  ['source port', 'SourcePort'],
  ['destination address', 'DestAddress'],
  ['destination port', 'DestinationPort'],
  ['access mask', 'AccessMask'],
  ['accesses', 'AccessList'],
  ['access list', 'AccessList'],
  ['privileges', 'PrivilegeList'],
  ['privilege list', 'PrivilegeList'],
  ['integrity level', 'IntegrityLevel'],
  ['granted access', 'GrantedAccess'],
  ['call trace', 'CallTrace'],
  ['signature status', 'SignatureStatus'],
  ['current directory', 'CurrentDirectory'],
  ['event type', 'EventType'],
  ['task name', 'TaskName'],
  ['target server name', 'TargetServerName'],
  ['target name', 'TargetName'],
  ['target user sid', 'TargetUserSid'],
  ['subject user sid', 'SubjectUserSid'],
  ['filter name', 'FilterName'],
  ['filter origin', 'FilterOrigin'],
  ['provider name', 'Provider_Name'],
  ['file version', 'FileVersion'],
  ['remote name', 'RemoteName'],
  ['local name', 'LocalName'],
  ['start module', 'StartModule'],
  ['start address', 'StartAddress'],
  ['start function', 'StartFunction'],
  ['source image', 'SourceImage'],
  ['target image', 'TargetImage'],
]);

const KV_EQUALS_RE = /(?:^|[\s,;])([A-Za-z_][A-Za-z0-9_]{1,63})=(?:"([^"]*)"|([^\s,;]+))/g;
const KV_COLON_LINE_RE = /^[ \t]*([A-Za-z][A-Za-z0-9_ ]{1,48}?):[ \t]+(.+?)\s*$/;

function isPlainJsonObject(val: unknown): val is Record<string, unknown> {
  if (typeof val !== 'object' || val === null || Array.isArray(val)) return false;
  const proto = Object.getPrototypeOf(val);
  return proto === Object.prototype || proto === null;
}

/**
 * Asserts that an untrusted telemetry entry is a non-null, non-array plain JSON object (`ERR_SIGMA_SCHEMA_VALIDATION`).
 */
export function assertPlainOcsfEventRecord(
  val: unknown,
  context?: string,
): asserts val is Record<string, unknown> {
  if (!isPlainJsonObject(val)) {
    const suffix = context ? ` (${context})` : '';
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_SCHEMA_VALIDATION,
      `OCSF event record must be a plain JSON object${suffix}`,
    );
  }
}

function normalizeStructuredScalar(val: unknown): string | number | boolean | null {
  if (val === null || val === undefined) return null;
  if (typeof val === 'string' || typeof val === 'number' || typeof val === 'boolean') return val;
  if (Array.isArray(val)) {
    return val.map((item) => (item === null || item === undefined ? '' : String(item))).join('\n');
  }
  return JSON.stringify(val);
}

function isSafeBagKey(key: string): boolean {
  return SAFE_UNMAPPED_KEY_RE.test(key) && !hasUnsafeKeySegment(key);
}

/**
 * Extracts structured `Key=Value` / `Key: Value` pairs from `raw_message` and
 * normalizes top-level extended/unmapped attributes into typed extended columns and
 * validated `unmapped_attrs` JSON without mutating existing core 29 OCSF columns.
 */
export function enrichOcsfEventExtendedFields<T extends Record<string, unknown>>(
  event: T,
  profile: SigmaSchemaProfile = DEFAULT_OCSF_EXTENDED_PROFILE,
): T {
  assertPlainOcsfEventRecord(event);
  const unmappedBag: Record<string, unknown> = {};
  let hasUnmapped = false;
  let mutated = false;
  const cloned: Record<string, unknown> = { ...event };

  // 1. Seed from existing `unmapped` object or `unmapped_attrs` JSON string
  const existingUnmappedObj = event['unmapped'];
  if (isPlainJsonObject(existingUnmappedObj)) {
    for (const [uk, uv] of Object.entries(existingUnmappedObj)) {
      if (uv === undefined || uv === null || !isSafeBagKey(uk)) continue;
      const canonical = profile.unmappedFieldAliases.get(uk.toLowerCase()) ?? uk;
      if (hasUnsafeKeySegment(canonical)) continue;
      unmappedBag[canonical] = uv;
      hasUnmapped = true;
    }
  }
  const existingAttrsRaw = event['unmapped_attrs'];
  if (typeof existingAttrsRaw === 'string' && existingAttrsRaw.trim().startsWith('{')) {
    try {
      const parsed = JSON.parse(existingAttrsRaw) as unknown;
      if (isPlainJsonObject(parsed)) {
        for (const [uk, uv] of Object.entries(parsed)) {
          if (uv === undefined || uv === null || !isSafeBagKey(uk)) continue;
          const canonical = profile.unmappedFieldAliases.get(uk.toLowerCase()) ?? uk;
          if (hasUnsafeKeySegment(canonical)) continue;
          if (!Object.prototype.hasOwnProperty.call(unmappedBag, canonical)) {
            unmappedBag[canonical] = uv;
            hasUnmapped = true;
          }
        }
      }
    } catch {
      // Preserve caller's string if malformed JSON
    }
  } else if (isPlainJsonObject(existingAttrsRaw)) {
    for (const [uk, uv] of Object.entries(existingAttrsRaw)) {
      if (uv === undefined || uv === null || !isSafeBagKey(uk)) continue;
      const canonical = profile.unmappedFieldAliases.get(uk.toLowerCase()) ?? uk;
      if (hasUnsafeKeySegment(canonical)) continue;
      if (!Object.prototype.hasOwnProperty.call(unmappedBag, canonical)) {
        unmappedBag[canonical] = uv;
        hasUnmapped = true;
      }
    }
  }

  const assignTarget = (rawKey: string, rawVal: unknown, allowCore29Backfill: boolean): void => {
    if (rawVal === undefined || rawVal === null) return;
    const trimmedKey = rawKey.trim();
    if (!SAFE_FIELD_ID_RE.test(trimmedKey) || hasUnsafeKeySegment(trimmedKey)) return;
    const target = profile.fieldMappings.get(trimmedKey.toLowerCase());
    if (!target) {
      if (profile.allowArbitraryUnmappedKeys && isSafeBagKey(trimmedKey)) {
        if (!Object.prototype.hasOwnProperty.call(unmappedBag, trimmedKey)) {
          unmappedBag[trimmedKey] = normalizeStructuredScalar(rawVal);
          hasUnmapped = true;
        }
      }
      return;
    }
    if (target.unmappedKey) {
      if (
        !hasUnsafeKeySegment(target.unmappedKey) &&
        !Object.prototype.hasOwnProperty.call(unmappedBag, target.unmappedKey)
      ) {
        unmappedBag[target.unmappedKey] = normalizeStructuredScalar(rawVal);
        hasUnmapped = true;
      }
      return;
    }
    // Never overwrite existing populated fields or backfill 29-col core fields from raw_message text
    if (!allowCore29Backfill && ALLOWED_OCSF_COLUMN_SET.has(target.column)) {
      return;
    }
    if (cloned[target.column] === undefined || cloned[target.column] === null) {
      const normalized = normalizeStructuredScalar(rawVal);
      if (normalized !== null) {
        if (profile.numericColumns.has(target.column)) {
          if (typeof normalized === 'number' && Number.isFinite(normalized)) {
            cloned[target.column] = Math.trunc(normalized);
            mutated = true;
          } else if (typeof normalized === 'string' && /^-?\d+$/.test(normalized.trim())) {
            cloned[target.column] = Number(normalized.trim());
            mutated = true;
          }
        } else {
          cloned[target.column] = typeof normalized === 'string' ? normalized : String(normalized);
          mutated = true;
        }
      }
    }
  };

  // 2. Map any non-column top-level keys on `event` (e.g. `CallTrace`, `Contents`, `EventData`, `IntegrityLevel`)
  const profileColSet = new Set(profile.columns);
  for (const [k, v] of Object.entries(event)) {
    if (k === 'unmapped' || k === 'unmapped_attrs' || v === undefined || v === null) continue;
    if (profileColSet.has(k)) continue;
    assignTarget(k, v, true);
  }

  // 3. Parse structured `Key=Value` and multiline `Key: Value` pairs from `raw_message` / `event_data`
  for (const textField of ['raw_message', 'event_data'] as const) {
    const textVal = cloned[textField];
    if (typeof textVal !== 'string' || textVal.length === 0) continue;
    const hasEq = textVal.includes('=');
    const hasColon = textVal.includes(':');
    if (!hasEq && !hasColon) continue;

    if (hasEq) {
      KV_EQUALS_RE.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = KV_EQUALS_RE.exec(textVal)) !== null) {
        const key = m[1];
        const val = m[2] ?? m[3];
        if (key && val !== undefined) {
          assignTarget(key, val, false);
        }
      }
    }

    if (hasColon && (textVal.includes('\n') || textVal.includes('\r'))) {
      const lines = textVal.split(/\r?\n/);
      for (const line of lines) {
        if (!line.includes(':')) continue;
        const m = KV_COLON_LINE_RE.exec(line);
        if (!m) continue;
        const rawLabel = m[1]!.trim();
        const val = m[2]!.trim();
        if (!val) continue;
        const knownField = EVTX_MESSAGE_LABEL_TO_FIELD.get(rawLabel.toLowerCase());
        const fieldKey = knownField ?? rawLabel.replace(/\s+/g, '');
        assignTarget(fieldKey, val, false);
      }
    }
  }

  if (hasUnmapped && profile.unmappedJsonColumn) {
    cloned[profile.unmappedJsonColumn] = JSON.stringify(unmappedBag);
    cloned[profile.unmappedOpenSearchPrefix ?? 'unmapped'] = unmappedBag;
    mutated = true;
  }

  return (mutated ? cloned : event) as T;
}
