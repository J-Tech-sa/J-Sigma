// SPDX-License-Identifier: Apache-2.0
/**
 * J-Sigma Custom Dialect Plugin Example:
 * 1. Demonstrates a concise custom SQL dialect plugin via `createSqlDialectHooks()`
 *    and unified `compileSigma()` from `@j-tech-sa/sigma/compiler` & `/dialects`.
 * 2. Demonstrates a full custom non-SQL plugin via `defineSigmaDialectPlugin()`,
 *    `compileRuleToDialectQuery()`, and `compileSigmaRuleWithPlugin()`.
 */

import assert from 'node:assert/strict';
import { compileSigma } from '@j-tech-sa/sigma/compiler';
import {
  assertSafeSqlIdentifier,
  compileRuleToDialectQuery,
  compileSigmaRuleWithPlugin,
  createSqlDialectHooks,
  defineSigmaDialectPlugin,
  tokensToGlobPattern,
  type SigmaDialectPlugin,
  type SigmaResolvedFieldTarget,
  type SigmaScalar,
} from '@j-tech-sa/sigma/dialects';

const conciseSqlPlugin: SigmaDialectPlugin = defineSigmaDialectPlugin({
  id: 'acme_pg_sql',
  displayName: 'Acme Postgres-Style SQL',
  queryLanguage: 'SQL',
  compileDetectionRule(ctx) {
    const tableName = assertSafeSqlIdentifier(ctx.tableName, 'tableName');
    const hooks = createSqlDialectHooks({ placeholder: (idx) => `$${idx}` });
    const lowered = compileRuleToDialectQuery(ctx, hooks);
    const clauses = [...lowered.logsourceClauses, lowered.conditionClause];
    return {
      query: `SELECT * FROM ${tableName} WHERE ${clauses.join(' AND ')}`,
      params: lowered.params,
      referencedFields: lowered.referencedFields,
    };
  },
});

function formatField(target: SigmaResolvedFieldTarget): string {
  return target.unmappedKey ? `${target.column}['${target.unmappedKey}']` : target.column;
}

const customHuntPlugin: SigmaDialectPlugin = defineSigmaDialectPlugin({
  id: 'custom_hunt_ql',
  displayName: 'Custom Sovereign Hunt Query',
  queryLanguage: 'HUNT_QL',
  compileDetectionRule(ctx) {
    const tableName = assertSafeSqlIdentifier(ctx.tableName, 'tableName');
    const pushParam = (params: SigmaScalar[], val: SigmaScalar): string => {
      params.push(val);
      return `$${params.length}`;
    };

    const lowered = compileRuleToDialectQuery(ctx, {
      renderFieldExpr: formatField,
      renderExists: (target, wantPresent) =>
        `${formatField(target)} ${wantPresent ? 'EXISTS' : 'MISSING'}`,
      renderNull: (target, wantNull) =>
        `${formatField(target)} ${wantNull ? 'IS NULL' : 'IS NOT NULL'}`,
      renderCmp: (target, op, value, params) =>
        `${formatField(target)} ${op} ${pushParam(params, value)}`,
      renderCidr: (target, cidr, params) =>
        `CIDR_MATCH(${formatField(target)}, ${pushParam(params, cidr)})`,
      renderRegex: (target, pattern, flags, params) =>
        `REGEX_MATCH(${formatField(target)}, ${pushParam(params, flags ? `(?${flags})${pattern}` : pattern)})`,
      renderStringMatch: (target, info, params) => {
        const field = formatField(target);
        if (info.hasWildcard) {
          const globPat = tokensToGlobPattern(
            info.tokens,
            info.contains || info.endswith,
            info.contains || info.startswith,
          );
          return `GLOB(${field}, ${pushParam(params, globPat)})`;
        }
        const placeholder = pushParam(params, info.literalString);
        if (info.contains) return `CONTAINS(${field}, ${placeholder})`;
        if (info.startswith) return `STARTS_WITH(${field}, ${placeholder})`;
        if (info.endswith) return `ENDS_WITH(${field}, ${placeholder})`;
        return `${field} ${info.cased ? '===' : '=='} ${placeholder}`;
      },
      renderNumberEq: (target, value, params) =>
        `${formatField(target)} == ${pushParam(params, value)}`,
      renderNot: (expr) => `NOT (${expr})`,
      joinAnd: (parts) => `(${parts.join(' AND ')})`,
      joinOr: (parts) => `(${parts.join(' OR ')})`,
      renderQuantifierAtLeast: (parts, count, params) => {
        const countPh = pushParam(params, count);
        return `AT_LEAST(${countPh}, [${parts.join(', ')}])`;
      },
      renderKeywordSearch: (keyword, keywordColumns, params) => {
        const ph = pushParam(params, keyword);
        return `(${keywordColumns.map((col) => `CONTAINS(${col}, ${ph})`).join(' OR ')})`;
      },
    });

    const allClauses = [...lowered.logsourceClauses, lowered.conditionClause];
    return {
      query: `FIND IN ${tableName} WHERE ${allClauses.join(' AND ')}`,
      params: lowered.params,
      referencedFields: lowered.referencedFields,
      metadata: { tableName },
    };
  },
});

const SYNTHETIC_RULE_YAML = `
title: Synthetic Custom Dialect Rule
id: synthetic-custom-plugin-0001
logsource:
  product: windows
  category: network_connection
detection:
  sel_conn:
    Image|endswith: '\\rundll32.exe'
    DestinationIp|cidr: '198.51.100.0/24'
    DestinationPort: 8443
  condition: sel_conn
`;

const WILDCARD_ESCAPING_RULE_YAML = `
title: Synthetic Custom Dialect Wildcard & Escaping Rule
id: synthetic-custom-plugin-wildcard-0002
logsource:
  product: windows
  category: process_creation
detection:
  sel_wild:
    CommandLine|contains: 'foo*bar'
    ParentCommandLine|contains: 'a\\*b'
  condition: sel_wild
`;

function main(): void {
  const result = compileSigmaRuleWithPlugin(SYNTHETIC_RULE_YAML, customHuntPlugin, {
    tableName: 'ocsf_events',
  });

  assert.equal(result.valid, true, result.errors.join('; '));
  assert.equal(result.dialectId, 'custom_hunt_ql');
  assert.equal(result.queryLanguage, 'HUNT_QL');
  assert.ok(result.query.startsWith('FIND IN ocsf_events WHERE '));
  assert.ok(result.paramCount >= 4);

  const conciseSqlResult = compileSigma(SYNTHETIC_RULE_YAML, {
    targetDialect: conciseSqlPlugin,
    tableName: 'ocsf_events',
  });
  assert.equal(conciseSqlResult.valid, true, conciseSqlResult.errors.join('; '));
  assert.equal(conciseSqlResult.kind, 'plugin');
  assert.equal(conciseSqlResult.dialect, 'acme_pg_sql');
  assert.ok(String(conciseSqlResult.query).startsWith('SELECT * FROM ocsf_events WHERE '));

  const wildcardResult = compileSigmaRuleWithPlugin(WILDCARD_ESCAPING_RULE_YAML, customHuntPlugin, {
    tableName: 'ocsf_events',
  });
  assert.equal(wildcardResult.valid, true, wildcardResult.errors.join('; '));
  assert.match(wildcardResult.query, /GLOB\(process_cmd_line, \$\d+\)/);
  assert.ok(wildcardResult.params.includes('*foo*bar*'));
  assert.match(wildcardResult.query, /CONTAINS\(parent_cmd_line, \$\d+\)/);
  assert.equal(wildcardResult.query.includes('GLOB(parent_cmd_line'), false);
  assert.ok(wildcardResult.params.includes('a*b'));

  console.log(
    JSON.stringify(
      {
        ok: true,
        dialectId: result.dialectId,
        queryLanguage: result.queryLanguage,
        query: result.query,
        params: result.params,
        referencedFields: result.referencedFields,
        conciseSqlDialect: conciseSqlResult.dialect,
        conciseSqlQuery: conciseSqlResult.query,
        conciseSqlParams: conciseSqlResult.params,
        wildcardQuery: wildcardResult.query,
        wildcardParams: wildcardResult.params,
      },
      null,
      2,
    ),
  );
}

main();
