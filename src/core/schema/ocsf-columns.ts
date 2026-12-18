// SPDX-License-Identifier: Apache-2.0
/**
 * Canonical OCSF Column Definitions, Type Sets, Profile Interfaces & Identifier Guards.
 */

import { SIGMA_ERROR_CODES, SigmaError } from '../errors.js';

/**
 * Canonical ordered list of the 29 legacy OCSF event columns preserved by {@link LEGACY_29COL_OCSF_PROFILE}.
 */
export const ALLOWED_OCSF_COLUMNS = [
  'event_uid',
  'time',
  'class_uid',
  'category_uid',
  'severity_id',
  'source_dataset',
  'campaign_id',
  'split',
  'mitre_technique',
  'event_code',
  'logsource_category',
  'logsource_product',
  'process_name',
  'process_cmd_line',
  'parent_process_name',
  'parent_cmd_line',
  'original_file_name',
  'actor_user_name',
  'host_name',
  'src_ip',
  'dst_ip',
  'dst_port',
  'dns_query',
  'file_path',
  'reg_key',
  'reg_details',
  'script_block',
  'hashes',
  'raw_message',
] as const;

/**
 * Union of the 29 legacy OCSF column names in {@link ALLOWED_OCSF_COLUMNS}.
 */
export type OcsfColumnName = (typeof ALLOWED_OCSF_COLUMNS)[number];

/**
 * Typed OCSF columns added in `ocsf-extended-v1` beyond the legacy 29-column schema (`50` columns, `79` total).
 */
export const EXTENDED_ONLY_OCSF_COLUMNS = [
  // Un-collided typed columns (from previously collided raw_message aliases)
  'event_data',
  'query_results',
  'description',
  'provider_name',
  'integrity_level',
  'granted_access',
  'object_type',
  'access_list',
  'company',
  'product',
  'signed',
  'initiated',
  'logon_type',
  'auth_package',
  // High-frequency typed Windows / Sysmon / Network / Security columns
  'source_image',
  'target_image',
  'src_port',
  'call_trace',
  'event_type',
  'access_mask',
  'signature_status',
  'current_directory',
  'target_user_sid',
  'subject_user_sid',
  'logon_id',
  'task_name',
  'status',
  'action',
  'channel',
  'file_version',
  'privilege_list',
  'object_server',
  'object_class',
  'filter_name',
  'remote_name',
  'local_name',
  'target_name',
  'logon_process_name',
  'start_module',
  'start_address',
  'start_function',
  'process_id',
  'parent_process_id',
  'protocol',
  // Typed HTTP / Web / Proxy OCSF columns
  'http_method',
  'http_uri',
  'http_user_agent',
  'http_host',
  'http_status',
  // Validated JSON attribute bag for remaining SigmaHQ & custom SIEM fields
  'unmapped_attrs',
] as const;

/**
 * All 79 typed columns defining the default `ocsf-extended-v1` OCSF schema profile.
 */
export const EXTENDED_OCSF_COLUMNS = [
  ...ALLOWED_OCSF_COLUMNS,
  ...EXTENDED_ONLY_OCSF_COLUMNS,
] as const;

/**
 * Union of all 79 typed OCSF column names in {@link EXTENDED_OCSF_COLUMNS}.
 */
export type ExtendedOcsfColumnName = (typeof EXTENDED_OCSF_COLUMNS)[number];

/**
 * Fast lookup set of the 29 legacy OCSF column names.
 */
export const ALLOWED_OCSF_COLUMN_SET: ReadonlySet<string> = new Set<string>(ALLOWED_OCSF_COLUMNS);

/**
 * Fast lookup set of all 79 extended OCSF column names.
 */
export const EXTENDED_OCSF_COLUMN_SET: ReadonlySet<string> = new Set<string>(EXTENDED_OCSF_COLUMNS);

/**
 * Set of integer-typed OCSF columns subject to numeric coercion and relational comparison.
 */
export const NUMERIC_OCSF_COLUMNS: ReadonlySet<ExtendedOcsfColumnName> = new Set<ExtendedOcsfColumnName>([
  'class_uid',
  'category_uid',
  'severity_id',
  'dst_port',
  'src_port',
  'http_status',
]);

/**
 * Set of OCSF columns holding IPv4 or IPv6 addresses (`src_ip`, `dst_ip`).
 */
export const IP_OCSF_COLUMNS: ReadonlySet<ExtendedOcsfColumnName> = new Set<ExtendedOcsfColumnName>([
  'src_ip',
  'dst_ip',
]);

/**
 * Default keyword-search OCSF columns for the legacy 29-column profile (`['raw_message']`).
 */
export const KEYWORD_SEARCH_COLUMNS: readonly OcsfColumnName[] = ['raw_message'];

/**
 * Default keyword-search OCSF columns for `ocsf-extended-v1` (`['raw_message', 'event_data']`).
 */
export const EXTENDED_KEYWORD_SEARCH_COLUMNS: readonly ExtendedOcsfColumnName[] = [
  'raw_message',
  'event_data',
];

/**
 * Strict regular expression validating safe `unmapped_attrs` JSON keys (dotted segments with safe identifiers).
 */
export const SAFE_UNMAPPED_KEY_RE =
  /^[A-Za-z_][A-Za-z0-9_]*(?:-[A-Za-z0-9_]+)*(?:\.[A-Za-z_][A-Za-z0-9_]*(?:-[A-Za-z0-9_]+)*)*$/;

/**
 * Strict regular expression validating safe Sigma field identifier syntax.
 */
export const SAFE_FIELD_ID_RE =
  /^[A-Za-z_][A-Za-z0-9_]*(?:-[A-Za-z0-9_]+)*(?:\.[A-Za-z_][A-Za-z0-9_]*(?:-[A-Za-z0-9_]+)*)*$/;

const UNSAFE_BAG_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/**
 * Returns `true` if any dot-separated segment of `key` is a prototype-pollution identifier.
 */
export function hasUnsafeKeySegment(key: string): boolean {
  return key.split('.').some((segment) => UNSAFE_BAG_KEYS.has(segment));
}

/**
 * Validates that an `unmapped_attrs` JSON attribute key matches {@link SAFE_UNMAPPED_KEY_RE}
 * and contains no `__proto__`, `constructor`, or `prototype` segments.
 */
export function assertSafeUnmappedKey(key: string): string {
  const trimmed = key.trim();
  if (!SAFE_UNMAPPED_KEY_RE.test(trimmed) || hasUnsafeKeySegment(trimmed)) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_DISALLOWED_FIELD,
      `Illegal unmapped attribute key '${key}'`,
    );
  }
  return trimmed;
}

/**
 * Validates that a schema table or column identifier matches `/^[A-Za-z_][A-Za-z0-9_]*$/`.
 */
export function assertSafeSchemaIdentifier(identifier: string, label = 'identifier'): string {
  if (typeof identifier !== 'string' || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(identifier)) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_INVALID_SQL_IDENTIFIER,
      `Unsafe ${label} '${String(identifier)}'`,
    );
  }
  return identifier;
}

/**
 * Logical OCSF scalar type assigned to a mapped schema column.
 */
export type SigmaFieldValueType = 'string' | 'integer' | 'ip' | 'datetime' | 'json';

/**
 * Resolved target column (or `unmapped_attrs` key) and value type for a Sigma field name.
 */
export interface SigmaResolvedFieldTarget {
  readonly column: string;
  readonly fieldType: SigmaFieldValueType;
  readonly unmappedKey?: string | undefined;
  readonly canonicalField: string;
}

/**
 * Custom typed SQL column definition accepted by `SigmaSchemaRegistry.extend`.
 */
export interface SigmaCustomColumnDef {
  readonly name: string;
  readonly type: SigmaFieldValueType;
}

/**
 * Optional column mapping overrides for Sigma `logsource` predicates (`product`, `category`, `eventCode`).
 *
 * Setting a property to `null` omits that logsource predicate; leaving a property `undefined`
 * inherits the active profile's value or defaults to OCSF `logsource_product` / `logsource_category` / `event_code`.
 */
export interface SigmaLogsourceColumns {
  /** Column name storing logsource product, or `null` to omit product predicates. */
  readonly product?: string | null | undefined;
  /** Column name storing logsource category, or `null` to omit category predicates. */
  readonly category?: string | null | undefined;
  /** Column name storing event code / Event ID, or `null` to omit subcategory event-code guards. */
  readonly eventCode?: string | null | undefined;
}

/**
 * Immutable OCSF schema profile defining SQL columns, numeric/IP sets, field mappings, and unmapped allowlists.
 */
export interface SigmaSchemaProfile {
  readonly id: string;
  readonly description: string;
  readonly columns: readonly string[];
  readonly numericColumns: ReadonlySet<string>;
  readonly ipColumns: ReadonlySet<string>;
  readonly keywordSearchColumns: readonly string[];
  readonly logsourceColumns?: SigmaLogsourceColumns | undefined;
  readonly omitLogsourcePredicates?: boolean | undefined;
  readonly unmappedJsonColumn?: string | undefined;
  readonly unmappedOpenSearchPrefix?: string | undefined;
  readonly fieldMappings: ReadonlyMap<string, SigmaResolvedFieldTarget>;
  readonly unmappedFieldAliases: ReadonlyMap<string, string>;
  readonly allowArbitraryUnmappedKeys?: boolean | undefined;
}

/**
 * Options passed to `SigmaSchemaRegistry.extend` to declare additional columns, mappings, or unmapped keys.
 */
export interface SigmaSchemaRegistryExtendOptions {
  readonly id?: string | undefined;
  readonly description?: string | undefined;
  readonly extraColumns?: readonly SigmaCustomColumnDef[] | undefined;
  readonly fieldMappings?: Readonly<Record<string, string>> | undefined;
  readonly unmappedFields?: readonly (string | readonly [string, string])[] | undefined;
  readonly keywordSearchColumns?: readonly string[] | undefined;
  readonly logsourceColumns?: SigmaLogsourceColumns | undefined;
  readonly omitLogsourcePredicates?: boolean | undefined;
  readonly allowArbitraryUnmappedKeys?: boolean | undefined;
}
