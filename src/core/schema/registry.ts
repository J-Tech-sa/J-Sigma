// SPDX-License-Identifier: Apache-2.0
/**
 * OCSF Schema Profiles & Extensible Field-Resolution Registry (`SigmaSchemaRegistry`).
 */

import { SIGMA_ERROR_CODES, SigmaError } from '../errors.js';
import {
  ALLOWED_OCSF_COLUMNS,
  assertSafeSchemaIdentifier,
  assertSafeUnmappedKey,
  EXTENDED_KEYWORD_SEARCH_COLUMNS,
  EXTENDED_OCSF_COLUMNS,
  hasUnsafeKeySegment,
  IP_OCSF_COLUMNS,
  NUMERIC_OCSF_COLUMNS,
  SAFE_FIELD_ID_RE,
  type SigmaFieldValueType,
  type SigmaLogsourceColumns,
  type SigmaResolvedFieldTarget,
  type SigmaSchemaProfile,
  type SigmaSchemaRegistryExtendOptions,
} from './ocsf-columns.js';
import {
  EXTENDED_UNCOLLIDED_MAPPINGS,
  EXTENDED_UNMAPPED_SIGMAHQ_FIELDS,
} from './ocsf-mappings-extended.js';
import {
  LEGACY_29COL_COLLIDED_ALIASES,
  LEGACY_29COL_FIELD_MAP_ENTRIES,
} from './ocsf-mappings-legacy.js';

function columnValueType(
  col: string,
  numericCols: ReadonlySet<string>,
  ipCols: ReadonlySet<string>,
): SigmaFieldValueType {
  if (col === 'time') return 'datetime';
  if (col === 'unmapped_attrs') return 'json';
  if (numericCols.has(col)) return 'integer';
  if (ipCols.has(col)) return 'ip';
  return 'string';
}

function buildDirectTarget(
  col: string,
  numericCols: ReadonlySet<string>,
  ipCols: ReadonlySet<string>,
): SigmaResolvedFieldTarget {
  return {
    column: col,
    fieldType: columnValueType(col, numericCols, ipCols),
    canonicalField: col,
  };
}

function buildUnmappedTarget(
  unmappedJsonColumn: string,
  unmappedOpenSearchPrefix: string,
  canonicalKey: string,
): SigmaResolvedFieldTarget {
  const safeKey = assertSafeUnmappedKey(canonicalKey);
  return {
    column: unmappedJsonColumn,
    fieldType: 'string',
    unmappedKey: safeKey,
    canonicalField: `${unmappedOpenSearchPrefix}.${safeKey}`,
  };
}

function createLegacy29Profile(): SigmaSchemaProfile {
  const numericColumns = new Set<string>(['class_uid', 'category_uid', 'severity_id', 'dst_port']);
  const ipColumns = new Set<string>(['src_ip', 'dst_ip']);
  const fieldMappings = new Map<string, SigmaResolvedFieldTarget>();
  for (const [k, col] of [...LEGACY_29COL_FIELD_MAP_ENTRIES, ...LEGACY_29COL_COLLIDED_ALIASES]) {
    fieldMappings.set(k.toLowerCase(), buildDirectTarget(col, numericColumns, ipColumns));
  }
  return {
    id: 'ocsf-legacy-29',
    description: 'Legacy 29-column OCSF baseline schema profile (backward compatibility)',
    columns: [...ALLOWED_OCSF_COLUMNS],
    numericColumns,
    ipColumns,
    keywordSearchColumns: ['raw_message'],
    fieldMappings,
    unmappedFieldAliases: new Map<string, string>(),
    allowArbitraryUnmappedKeys: false,
  };
}

function createExtendedOcsfProfile(): SigmaSchemaProfile {
  const numericColumns = new Set<string>(NUMERIC_OCSF_COLUMNS);
  const ipColumns = new Set<string>(IP_OCSF_COLUMNS);
  const fieldMappings = new Map<string, SigmaResolvedFieldTarget>();
  const unmappedFieldAliases = new Map<string, string>();

  for (const [k, col] of LEGACY_29COL_FIELD_MAP_ENTRIES) {
    fieldMappings.set(k.toLowerCase(), buildDirectTarget(col, numericColumns, ipColumns));
  }
  for (const [k, col] of EXTENDED_UNCOLLIDED_MAPPINGS) {
    fieldMappings.set(k.toLowerCase(), buildDirectTarget(col, numericColumns, ipColumns));
  }
  for (const canonicalKey of EXTENDED_UNMAPPED_SIGMAHQ_FIELDS) {
    const lower = canonicalKey.toLowerCase();
    unmappedFieldAliases.set(lower, canonicalKey);
    fieldMappings.set(lower, buildUnmappedTarget('unmapped_attrs', 'unmapped', canonicalKey));
  }
  // Normalize case variants (`processPath` -> `ProcessPath`)
  unmappedFieldAliases.set('processpath', 'ProcessPath');

  return {
    id: 'ocsf-extended-v1',
    description:
      'Extended OCSF + validated unmapped_attrs JSON schema profile (full Windows SigmaHQ coverage)',
    columns: [...EXTENDED_OCSF_COLUMNS],
    numericColumns,
    ipColumns,
    keywordSearchColumns: [...EXTENDED_KEYWORD_SEARCH_COLUMNS],
    unmappedJsonColumn: 'unmapped_attrs',
    unmappedOpenSearchPrefix: 'unmapped',
    fieldMappings,
    unmappedFieldAliases,
    allowArbitraryUnmappedKeys: false,
  };
}

/**
 * Backward-compatible 29-column OCSF schema profile (`ocsf-legacy-29`).
 */
export const LEGACY_29COL_OCSF_PROFILE: SigmaSchemaProfile = createLegacy29Profile();

/**
 * Default 79-column, 254-allowlisted-key OCSF schema profile (`ocsf-extended-v1`) separating
 * `source_image`/`target_image` and all un-collided telemetry attributes.
 */
export const DEFAULT_OCSF_EXTENDED_PROFILE: SigmaSchemaProfile = createExtendedOcsfProfile();

/**
 * Validates all SQL column and unmapped-bag identifiers on a {@link SigmaSchemaProfile}.
 */
export function defineSchemaProfile(profile: SigmaSchemaProfile): SigmaSchemaProfile {
  const columnSet = new Set<string>();
  for (const col of profile.columns) {
    assertSafeSchemaIdentifier(col, 'schema column');
    columnSet.add(col);
  }
  if (profile.unmappedJsonColumn) {
    assertSafeSchemaIdentifier(profile.unmappedJsonColumn, 'unmappedJsonColumn');
  }
  if (profile.keywordSearchColumns.length === 0) {
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_EMPTY_JOIN,
      'keywordSearchColumns must contain at least one declared column',
    );
  }
  for (const kwCol of profile.keywordSearchColumns) {
    const safeCol = assertSafeSchemaIdentifier(kwCol, 'keywordSearchColumn');
    if (!columnSet.has(safeCol)) {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_UNMAPPED_FIELD,
        `keywordSearchColumn '${safeCol}' is not declared in schema profile`,
      );
    }
  }
  if (profile.logsourceColumns) {
    for (const key of ['product', 'category', 'eventCode'] as const) {
      const colVal = profile.logsourceColumns[key];
      if (colVal !== undefined && colVal !== null) {
        const safeCol = assertSafeSchemaIdentifier(colVal, `logsourceColumns.${key}`);
        if (!columnSet.has(safeCol)) {
          throw new SigmaError(
            SIGMA_ERROR_CODES.ERR_SIGMA_UNMAPPED_FIELD,
            `logsourceColumns.${key} '${safeCol}' is not declared in schema profile`,
          );
        }
      }
    }
  }
  return profile;
}

/**
 * Extensible OCSF field-resolution registry enforcing fail-closed allowlisting (`allowArbitraryUnmappedKeys: false`)
 * and SQL identifier validation across compilers and local engines.
 */
export class SigmaSchemaRegistry {
  private readonly profile: SigmaSchemaProfile;

  /**
   * Constructs a registry validating and wrapping the given {@link SigmaSchemaProfile} (defaults to {@link DEFAULT_OCSF_EXTENDED_PROFILE}).
   */
  constructor(profile: SigmaSchemaProfile = DEFAULT_OCSF_EXTENDED_PROFILE) {
    this.profile = defineSchemaProfile(profile);
  }

  /**
   * Returns the validated immutable {@link SigmaSchemaProfile} held by this registry.
   */
  getProfile(): SigmaSchemaProfile {
    return this.profile;
  }

  /**
   * Returns the ordered list of SQL table columns declared in the active profile.
   */
  getColumns(): readonly string[] {
    return this.profile.columns;
  }

  /**
   * Returns `true` when `column` is typed as an integer column in the active profile.
   */
  isNumericColumn(column: string): boolean {
    return this.profile.numericColumns.has(column);
  }

  /**
   * Returns `true` when `column` is typed as an IP address column in the active profile.
   */
  isIpColumn(column: string): boolean {
    return this.profile.ipColumns.has(column);
  }

  /**
   * Resolves a Sigma rule field name to its typed column or allowlisted `unmapped_attrs` target,
   * throwing {@link SigmaError} (`ERR_SIGMA_UNMAPPED_FIELD` or `ERR_SIGMA_DISALLOWED_FIELD`) if unmapped or unsafe.
   */
  resolveField(fieldName: string): SigmaResolvedFieldTarget {
    const trimmed = fieldName.trim();
    if (!SAFE_FIELD_ID_RE.test(trimmed) || hasUnsafeKeySegment(trimmed)) {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_DISALLOWED_FIELD,
        `Illegal field identifier '${fieldName}'`,
      );
    }

    const lower = trimmed.toLowerCase();
    const mapped = this.profile.fieldMappings.get(lower);
    if (mapped) {
      return mapped;
    }

    if (this.profile.unmappedJsonColumn) {
      const aliasKey = this.profile.unmappedFieldAliases.get(lower);
      if (aliasKey) {
        return buildUnmappedTarget(
          this.profile.unmappedJsonColumn,
          this.profile.unmappedOpenSearchPrefix ?? 'unmapped',
          aliasKey,
        );
      }
      if (this.profile.allowArbitraryUnmappedKeys) {
        return buildUnmappedTarget(
          this.profile.unmappedJsonColumn,
          this.profile.unmappedOpenSearchPrefix ?? 'unmapped',
          trimmed,
        );
      }
    }

    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_UNMAPPED_FIELD,
      `Field '${fieldName}' is not mapped in schema profile '${this.profile.id}'`,
    );
  }

  /**
   * Returns a new {@link SigmaSchemaRegistry} extended with custom columns, field mappings, and unmapped attribute allowlists.
   */
  extend(options: SigmaSchemaRegistryExtendOptions): SigmaSchemaRegistry {
    const columns = [...this.profile.columns];
    const columnSet = new Set<string>(columns);
    const numericColumns = new Set<string>(this.profile.numericColumns);
    const ipColumns = new Set<string>(this.profile.ipColumns);
    const fieldMappings = new Map<string, SigmaResolvedFieldTarget>(this.profile.fieldMappings);
    const unmappedFieldAliases = new Map<string, string>(this.profile.unmappedFieldAliases);

    for (const extra of options.extraColumns ?? []) {
      const safeName = assertSafeSchemaIdentifier(extra.name, 'extraColumn');
      if (!columnSet.has(safeName)) {
        columns.push(safeName);
        columnSet.add(safeName);
      }
      if (extra.type === 'integer') {
        numericColumns.add(safeName);
      } else if (extra.type === 'ip') {
        ipColumns.add(safeName);
      }
      fieldMappings.set(safeName.toLowerCase(), buildDirectTarget(safeName, numericColumns, ipColumns));
    }

    for (const [sigmaField, targetSpec] of Object.entries(options.fieldMappings ?? {})) {
      const trimmedField = sigmaField.trim();
      if (!SAFE_FIELD_ID_RE.test(trimmedField) || hasUnsafeKeySegment(trimmedField)) {
        throw new SigmaError(
          SIGMA_ERROR_CODES.ERR_SIGMA_DISALLOWED_FIELD,
          `Illegal field identifier '${sigmaField}'`,
        );
      }
      const lower = trimmedField.toLowerCase();
      const prefix = this.profile.unmappedOpenSearchPrefix ?? 'unmapped';
      if (typeof targetSpec === 'string' && targetSpec.startsWith(`${prefix}.`)) {
        if (!this.profile.unmappedJsonColumn) {
          throw new SigmaError(
            SIGMA_ERROR_CODES.ERR_SIGMA_SCHEMA_NO_UNMAPPED_BAG,
            `Profile '${this.profile.id}' has no unmapped JSON column`,
          );
        }
        const key = assertSafeUnmappedKey(targetSpec.slice(prefix.length + 1));
        unmappedFieldAliases.set(lower, key);
        fieldMappings.set(lower, buildUnmappedTarget(this.profile.unmappedJsonColumn, prefix, key));
      } else {
        const safeCol = assertSafeSchemaIdentifier(targetSpec, 'targetColumn');
        if (!columnSet.has(safeCol)) {
          throw new SigmaError(
            SIGMA_ERROR_CODES.ERR_SIGMA_UNMAPPED_FIELD,
            `Target column '${safeCol}' is not declared in schema profile`,
          );
        }
        fieldMappings.set(lower, buildDirectTarget(safeCol, numericColumns, ipColumns));
      }
    }

    if (options.unmappedFields && options.unmappedFields.length > 0) {
      if (!this.profile.unmappedJsonColumn) {
        throw new SigmaError(
          SIGMA_ERROR_CODES.ERR_SIGMA_SCHEMA_NO_UNMAPPED_BAG,
          `Profile '${this.profile.id}' has no unmapped JSON column`,
        );
      }
      const prefix = this.profile.unmappedOpenSearchPrefix ?? 'unmapped';
      for (const entry of options.unmappedFields) {
        const [sigmaKey, canonicalKey] = Array.isArray(entry) ? entry : [entry, entry];
        const trimmedSigmaKey = sigmaKey.trim();
        if (!SAFE_FIELD_ID_RE.test(trimmedSigmaKey) || hasUnsafeKeySegment(trimmedSigmaKey)) {
          throw new SigmaError(
            SIGMA_ERROR_CODES.ERR_SIGMA_DISALLOWED_FIELD,
            `Illegal field identifier '${sigmaKey}'`,
          );
        }
        const safeKey = assertSafeUnmappedKey(canonicalKey);
        unmappedFieldAliases.set(trimmedSigmaKey.toLowerCase(), safeKey);
        fieldMappings.set(
          trimmedSigmaKey.toLowerCase(),
          buildUnmappedTarget(this.profile.unmappedJsonColumn, prefix, safeKey),
        );
      }
    }

    let keywordSearchColumns: string[];
    if (options.keywordSearchColumns !== undefined) {
      if (options.keywordSearchColumns.length === 0) {
        throw new SigmaError(
          SIGMA_ERROR_CODES.ERR_SIGMA_EMPTY_JOIN,
          'keywordSearchColumns must contain at least one declared column',
        );
      }
      const seen = new Set<string>();
      keywordSearchColumns = [];
      for (const col of options.keywordSearchColumns) {
        const safeCol = assertSafeSchemaIdentifier(col, 'keywordSearchColumn');
        if (!columnSet.has(safeCol)) {
          throw new SigmaError(
            SIGMA_ERROR_CODES.ERR_SIGMA_UNMAPPED_FIELD,
            `keywordSearchColumn '${safeCol}' is not declared in schema profile`,
          );
        }
        if (!seen.has(safeCol)) {
          seen.add(safeCol);
          keywordSearchColumns.push(safeCol);
        }
      }
    } else {
      keywordSearchColumns = [...this.profile.keywordSearchColumns];
    }

    let mergedLogsourceColumns: SigmaLogsourceColumns | undefined;
    if (options.logsourceColumns !== undefined || this.profile.logsourceColumns !== undefined) {
      const resolveLogsourceCol = (key: keyof SigmaLogsourceColumns): string | null | undefined => {
        const override = options.logsourceColumns?.[key];
        const candidate = override !== undefined ? override : this.profile.logsourceColumns?.[key];
        if (candidate === undefined || candidate === null) {
          return candidate;
        }
        const safeCol = assertSafeSchemaIdentifier(candidate, `logsourceColumns.${key}`);
        if (!columnSet.has(safeCol)) {
          throw new SigmaError(
            SIGMA_ERROR_CODES.ERR_SIGMA_UNMAPPED_FIELD,
            `logsourceColumns.${key} '${safeCol}' is not declared in schema profile`,
          );
        }
        return safeCol;
      };
      const product = resolveLogsourceCol('product');
      const category = resolveLogsourceCol('category');
      const eventCode = resolveLogsourceCol('eventCode');
      if (product !== undefined || category !== undefined || eventCode !== undefined) {
        mergedLogsourceColumns = {
          ...(product !== undefined ? { product } : {}),
          ...(category !== undefined ? { category } : {}),
          ...(eventCode !== undefined ? { eventCode } : {}),
        };
      }
    }

    const omitLogsourcePredicates =
      options.omitLogsourcePredicates ?? this.profile.omitLogsourcePredicates;

    return new SigmaSchemaRegistry({
      id: options.id ?? `${this.profile.id}-custom`,
      description: options.description ?? this.profile.description,
      columns,
      numericColumns,
      ipColumns,
      keywordSearchColumns,
      ...(mergedLogsourceColumns !== undefined ? { logsourceColumns: mergedLogsourceColumns } : {}),
      ...(omitLogsourcePredicates !== undefined ? { omitLogsourcePredicates } : {}),
      ...(this.profile.unmappedJsonColumn ? { unmappedJsonColumn: this.profile.unmappedJsonColumn } : {}),
      ...(this.profile.unmappedOpenSearchPrefix
        ? { unmappedOpenSearchPrefix: this.profile.unmappedOpenSearchPrefix }
        : {}),
      fieldMappings,
      unmappedFieldAliases,
      allowArbitraryUnmappedKeys:
        options.allowArbitraryUnmappedKeys ?? this.profile.allowArbitraryUnmappedKeys ?? false,
    });
  }

  /**
   * Generates a `CREATE TABLE IF NOT EXISTS` SQL statement matching this registry's column types for `sqlite` or `duckdb`.
   */
  buildCreateTableSql(dialect: 'sqlite' | 'duckdb', tableName: string): string {
    const safeTable = assertSafeSchemaIdentifier(tableName, 'tableName');
    const colDefs = this.profile.columns.map((col) => {
      const sqlType = this.profile.numericColumns.has(col)
        ? 'INTEGER'
        : dialect === 'sqlite'
          ? 'TEXT'
          : 'VARCHAR';
      return `  ${col} ${sqlType}`;
    });
    return `CREATE TABLE IF NOT EXISTS ${safeTable} (\n${colDefs.join(',\n')}\n)`;
  }

  /**
   * Generates opt-in, idempotent `CREATE INDEX IF NOT EXISTS` DDL statements for `sqlite` or `duckdb`
   * covering present OCSF query and pruning columns (`logsource_product`/`logsource_category`, `class_uid`, `time`).
   */
  buildCreateIndexesSql(dialect: 'sqlite' | 'duckdb', tableName: string): string[] {
    if (dialect !== 'sqlite' && dialect !== 'duckdb') {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_DIALECT_MISMATCH,
        `Unsupported SQL index dialect '${String(dialect)}' (expected 'sqlite' or 'duckdb')`,
      );
    }
    const safeTable = assertSafeSchemaIdentifier(tableName, 'tableName');
    const colSet = new Set(this.profile.columns);
    const statements: string[] = [];

    const hasProduct = colSet.has('logsource_product');
    const hasCategory = colSet.has('logsource_category');
    if (hasProduct && hasCategory) {
      statements.push(
        `CREATE INDEX IF NOT EXISTS idx_${safeTable}_logsource ON ${safeTable} (logsource_product, logsource_category)`,
      );
    } else if (hasProduct) {
      statements.push(
        `CREATE INDEX IF NOT EXISTS idx_${safeTable}_logsource_product ON ${safeTable} (logsource_product)`,
      );
    } else if (hasCategory) {
      statements.push(
        `CREATE INDEX IF NOT EXISTS idx_${safeTable}_logsource_category ON ${safeTable} (logsource_category)`,
      );
    }

    if (colSet.has('class_uid')) {
      statements.push(
        `CREATE INDEX IF NOT EXISTS idx_${safeTable}_class_uid ON ${safeTable} (class_uid)`,
      );
    }
    if (colSet.has('time')) {
      statements.push(`CREATE INDEX IF NOT EXISTS idx_${safeTable}_time ON ${safeTable} (time)`);
    }

    return statements;
  }
}

/**
 * Creates a new {@link SigmaSchemaRegistry} initialized with {@link DEFAULT_OCSF_EXTENDED_PROFILE}.
 */
export function createDefaultSchemaRegistry(): SigmaSchemaRegistry {
  return new SigmaSchemaRegistry(DEFAULT_OCSF_EXTENDED_PROFILE);
}

const DEFAULT_REGISTRY = createDefaultSchemaRegistry();

/**
 * Resolves a Sigma field name against the shared default {@link DEFAULT_OCSF_EXTENDED_PROFILE} registry.
 */
export function resolveFieldWithDefaultRegistry(fieldName: string): SigmaResolvedFieldTarget {
  return DEFAULT_REGISTRY.resolveField(fieldName);
}
