// SPDX-License-Identifier: Apache-2.0
/**
 * Pluggable OCSF + Custom SIEM Schema Registry Facade.
 *
 * Preserves the backward-compatible 29-column `ALLOWED_OCSF_COLUMNS` surface while
 * providing `DEFAULT_OCSF_EXTENDED_PROFILE` and `LEGACY_29COL_OCSF_PROFILE`.
 */

export {
  ALLOWED_OCSF_COLUMNS,
  ALLOWED_OCSF_COLUMN_SET,
  assertSafeSchemaIdentifier,
  assertSafeUnmappedKey,
  EXTENDED_KEYWORD_SEARCH_COLUMNS,
  EXTENDED_OCSF_COLUMNS,
  EXTENDED_OCSF_COLUMN_SET,
  EXTENDED_ONLY_OCSF_COLUMNS,
  type ExtendedOcsfColumnName,
  IP_OCSF_COLUMNS,
  KEYWORD_SEARCH_COLUMNS,
  NUMERIC_OCSF_COLUMNS,
  type OcsfColumnName,
  SAFE_UNMAPPED_KEY_RE,
  type SigmaCustomColumnDef,
  type SigmaFieldValueType,
  type SigmaLogsourceColumns,
  type SigmaResolvedFieldTarget,
  type SigmaSchemaProfile,
  type SigmaSchemaRegistryExtendOptions,
} from './schema/ocsf-columns.js';
export { EXTENDED_UNMAPPED_SIGMAHQ_FIELDS } from './schema/ocsf-mappings-extended.js';
export {
  createDefaultSchemaRegistry,
  DEFAULT_OCSF_EXTENDED_PROFILE,
  defineSchemaProfile,
  LEGACY_29COL_OCSF_PROFILE,
  resolveFieldWithDefaultRegistry,
  SigmaSchemaRegistry,
} from './schema/registry.js';
export { assertPlainOcsfEventRecord, enrichOcsfEventExtendedFields } from './schema/enrichment.js';
