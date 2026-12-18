// SPDX-License-Identifier: Apache-2.0
/**
 * OCSF Field Mapper, Schema Registry Bridge & Windows Logsource Normalizer.
 */

import {
  ALLOWED_OCSF_COLUMNS,
  ALLOWED_OCSF_COLUMN_SET,
  assertSafeSchemaIdentifier,
  assertSafeUnmappedKey,
  DEFAULT_OCSF_EXTENDED_PROFILE,
  EXTENDED_KEYWORD_SEARCH_COLUMNS,
  EXTENDED_OCSF_COLUMNS,
  EXTENDED_OCSF_COLUMN_SET,
  type ExtendedOcsfColumnName,
  IP_OCSF_COLUMNS,
  KEYWORD_SEARCH_COLUMNS,
  NUMERIC_OCSF_COLUMNS,
  type OcsfColumnName,
  resolveFieldWithDefaultRegistry,
  type SigmaResolvedFieldTarget,
  SigmaSchemaRegistry,
} from './schema-registry.js';

export {
  ALLOWED_OCSF_COLUMNS,
  ALLOWED_OCSF_COLUMN_SET,
  assertSafeUnmappedKey,
  EXTENDED_KEYWORD_SEARCH_COLUMNS,
  EXTENDED_OCSF_COLUMNS,
  EXTENDED_OCSF_COLUMN_SET,
  IP_OCSF_COLUMNS,
  KEYWORD_SEARCH_COLUMNS,
  NUMERIC_OCSF_COLUMNS,
  type ExtendedOcsfColumnName,
  type OcsfColumnName,
};

const LOGSOURCE_CATEGORY_ALIASES: ReadonlyMap<string, string> = new Map<string, string>([
  ['process_creation', 'process_creation'],
  ['process_access', 'process_creation'],
  ['create_remote_thread', 'process_creation'],
  ['process_termination', 'process_creation'],
  ['process_tampering', 'process_creation'],
  ['file_event', 'file_event'],
  ['file_change', 'file_event'],
  ['file_delete', 'file_event'],
  ['file_rename', 'file_event'],
  ['file_access', 'file_event'],
  ['file_executable_detected', 'file_event'],
  ['file_block_shredding', 'file_event'],
  ['file_block_executable', 'file_event'],
  ['create_stream_hash', 'file_event'],
  ['image_load', 'image_load'],
  ['driver_load', 'image_load'],
  ['registry_set', 'registry_event'],
  ['registry_add', 'registry_event'],
  ['registry_delete', 'registry_event'],
  ['registry_rename', 'registry_event'],
  ['registry_event', 'registry_event'],
  ['network_connection', 'network_connection'],
  ['firewall', 'network_connection'],
  ['proxy', 'network_connection'],
  ['webserver', 'network_connection'],
  ['dns_query', 'dns_query'],
  ['dns_request', 'dns_query'],
  ['dns', 'dns_query'],
  ['powershell_script', 'ps_script'],
  ['ps_script', 'ps_script'],
  ['ps_module', 'ps_script'],
  ['ps_classic_start', 'ps_script'],
  ['ps_classic_provider_start', 'ps_script'],
  ['authentication', 'authentication'],
  ['logon', 'authentication'],
  ['wmi_event', 'wmi_event'],
  ['pipe_created', 'pipe_created'],
  ['scheduled_task', 'scheduled_task'],
]);

const CATEGORY_TO_OCSF_CLASS_UID: ReadonlyMap<string, number> = new Map<string, number>([
  ['process_creation', 1007],
  ['file_event', 1001],
  ['image_load', 1005],
  ['registry_event', 201001],
  ['network_connection', 4001],
  ['dns_query', 4003],
  ['ps_script', 1009],
  ['authentication', 3002],
  ['wmi_event', 1006],
  ['pipe_created', 1006],
  ['scheduled_task', 1006],
]);

/**
 * Normalized Sigma logsource fields paired with the mapped OCSF `class_uid`.
 */
export interface NormalizedLogsource {
  readonly category?: string;
  readonly rawCategory?: string;
  readonly product?: string;
  readonly service?: string;
  readonly ocsfClassUid: number;
}

const WINDOWS_SUBCATEGORY_EVENT_CODES: ReadonlyMap<string, readonly string[]> = new Map<
  string,
  readonly string[]
>([
  ['ps_module', ['4103']],
  ['ps_classic_start', ['400', '403']],
  ['file_delete', ['23', '26']],
  ['create_stream_hash', ['15']],
  ['file_change', ['2']],
  ['file_block_executable', ['27']],
  ['file_block_shredding', ['28']],
  ['file_executable_detected', ['29']],
  ['create_remote_thread', ['8']],
  ['process_access', ['10']],
  ['process_termination', ['5', '4689']],
  ['process_tampering', ['25']],
  ['driver_load', ['6']],
  ['registry_set', ['13', '4657']],
  ['registry_add', ['12', '4657']],
  ['registry_delete', ['12', '4657']],
  ['registry_rename', ['14']],
]);

/**
 * Returns Windows Sysmon/Security `event_code` filters when a Windows logsource subcategory narrows an OCSF category.
 */
export function getWindowsSubcategoryEventCodes(
  logsource: NormalizedLogsource,
): readonly string[] | undefined {
  if (
    logsource.product !== 'windows' ||
    !logsource.rawCategory ||
    !logsource.category ||
    logsource.rawCategory === logsource.category
  ) {
    return undefined;
  }
  return WINDOWS_SUBCATEGORY_EVENT_CODES.get(logsource.rawCategory);
}

/**
 * Returns `true` when `column` belongs to the legacy 29-column `ALLOWED_OCSF_COLUMNS` schema.
 */
export function isAllowedOcsfColumn(column: string): column is OcsfColumnName {
  return ALLOWED_OCSF_COLUMN_SET.has(column);
}

/**
 * Returns `true` when `column` belongs to the 79-column `EXTENDED_OCSF_COLUMNS` schema.
 */
export function isExtendedOcsfColumn(column: string): column is ExtendedOcsfColumnName {
  return EXTENDED_OCSF_COLUMN_SET.has(column);
}

/**
 * Returns `true` when `column` is stored and compared as an integer OCSF column.
 */
export function isNumericOcsfColumn(column: string): boolean {
  return NUMERIC_OCSF_COLUMNS.has(column as ExtendedOcsfColumnName);
}

/**
 * Returns `true` when `column` holds an IPv4/IPv6 network address in the OCSF schema.
 */
export function isIpOcsfColumn(column: string): boolean {
  return IP_OCSF_COLUMNS.has(column as ExtendedOcsfColumnName);
}

/**
 * Resolves a Sigma field name to a typed OCSF column or allowlisted `unmapped_attrs` target using the provided or default registry.
 */
export function resolveSigmaFieldTarget(
  fieldName: string,
  schemaRegistry?: SigmaSchemaRegistry,
): SigmaResolvedFieldTarget {
  if (schemaRegistry) {
    return schemaRegistry.resolveField(fieldName);
  }
  return resolveFieldWithDefaultRegistry(fieldName);
}

/**
 * Maps a Sigma rule field name to its canonical OCSF column or `unmapped.<Key>` identifier.
 */
export function mapSigmaFieldToOcsf(
  fieldName: string,
  schemaRegistry?: SigmaSchemaRegistry,
): string {
  return resolveSigmaFieldTarget(fieldName, schemaRegistry).canonicalField;
}

/**
 * Normalizes Sigma `logsource` metadata (`category`, `product`, `service`) and resolves its target OCSF `class_uid`.
 */
export function normalizeLogsource(logsource?: {
  category?: string | undefined;
  product?: string | undefined;
  service?: string | undefined;
}): NormalizedLogsource {
  const rawCategory = logsource?.category?.trim().toLowerCase();
  const normalizedCategory = rawCategory
    ? (LOGSOURCE_CATEGORY_ALIASES.get(rawCategory) ?? rawCategory)
    : undefined;
  const normalizedProduct = logsource?.product?.trim().toLowerCase() || undefined;
  const normalizedService = logsource?.service?.trim().toLowerCase() || undefined;

  let ocsfClassUid = 1000;
  if (normalizedCategory && CATEGORY_TO_OCSF_CLASS_UID.has(normalizedCategory)) {
    ocsfClassUid = CATEGORY_TO_OCSF_CLASS_UID.get(normalizedCategory) ?? 1000;
  } else if (normalizedService === 'powershell' || normalizedService === 'powershell-classic') {
    ocsfClassUid = 1009;
  } else if (normalizedService === 'security') {
    ocsfClassUid = 3002;
  } else if (normalizedService === 'sysmon') {
    ocsfClassUid = 1007;
  }

  return {
    ...(normalizedCategory ? { category: normalizedCategory } : {}),
    ...(rawCategory ? { rawCategory } : {}),
    ...(normalizedProduct ? { product: normalizedProduct } : {}),
    ...(normalizedService ? { service: normalizedService } : {}),
    ocsfClassUid,
  };
}

/**
 * Validates that a SQL table or column identifier matches `/^[A-Za-z_][A-Za-z0-9_]*$/`, throwing {@link SigmaError} (`ERR_SIGMA_INVALID_SQL_IDENTIFIER`) otherwise.
 */
export function assertSafeSqlIdentifier(identifier: string, label = 'identifier'): string {
  return assertSafeSchemaIdentifier(identifier, label);
}

export { DEFAULT_OCSF_EXTENDED_PROFILE, SigmaSchemaRegistry };
