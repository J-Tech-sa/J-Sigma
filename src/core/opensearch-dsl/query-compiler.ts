// SPDX-License-Identifier: Apache-2.0
/**
 * Scriptless OpenSearch Query DSL Rule Compiler (`compileValidatedDetectionRuleToOpenSearchDsl`).
 */

import type { ConditionAst } from '../condition-parser.js';
import { lowerConditionAst, resolveLogsourceFilterPlan } from '../lowering.js';
import {
  EXTENDED_KEYWORD_SEARCH_COLUMNS,
  type NormalizedLogsource,
  type SigmaSchemaRegistry,
} from '../ocsf-mapper.js';
import type { SigmaDetectionRule, SigmaSelectionValue } from '../schema.js';
import {
  compileDslSelectionValue,
  makeDslAnd,
  makeDslNot,
  makeDslOr,
} from './scalar-compiler.js';
import type { OpenSearchCompileResult, OpenSearchDslQuery } from './types.js';

/**
 * Compiles a validated single-event {@link SigmaDetectionRule} AST into scriptless OpenSearch Query DSL JSON.
 */
export function compileValidatedDetectionRuleToOpenSearchDsl(
  rule: SigmaDetectionRule,
  logsource: NormalizedLogsource,
  ast: ConditionAst,
  schemaRegistry?: SigmaSchemaRegistry,
): OpenSearchCompileResult {
  const referencedColumns = new Set<string>();
  const referencedFields = new Set<string>();
  const mustClauses: OpenSearchDslQuery[] = [];
  let paramCount = 0;

  const profile = schemaRegistry?.getProfile();
  const lsPlan = resolveLogsourceFilterPlan(logsource, profile);
  if (!lsPlan.omitted) {
    if (lsPlan.product) {
      referencedColumns.add(lsPlan.product.column);
      referencedFields.add(lsPlan.product.column);
      mustClauses.push({
        term: { [lsPlan.product.column]: { value: lsPlan.product.value, case_insensitive: false } },
      });
      paramCount += 1;
    }

    const cf = lsPlan.categoryFilter;
    if (cf) {
      switch (cf.kind) {
        case 'subcategory_with_codes':
          referencedColumns.add(cf.categoryColumn);
          referencedFields.add(cf.categoryColumn);
          referencedColumns.add(cf.eventCodeColumn);
          referencedFields.add(cf.eventCodeColumn);
          mustClauses.push({
            bool: {
              should: [
                {
                  bool: {
                    must: [
                      {
                        term: {
                          [cf.categoryColumn]: { value: cf.category, case_insensitive: false },
                        },
                      },
                      { terms: { [cf.eventCodeColumn]: [...cf.eventCodes] } },
                    ],
                  },
                },
                {
                  term: {
                    [cf.categoryColumn]: { value: cf.rawCategory, case_insensitive: false },
                  },
                },
              ],
              minimum_should_match: 1,
            },
          });
          paramCount += 2 + cf.eventCodes.length;
          break;
        case 'exact':
          referencedColumns.add(cf.column);
          referencedFields.add(cf.column);
          mustClauses.push({
            term: { [cf.column]: { value: cf.value, case_insensitive: false } },
          });
          paramCount += 1;
          break;
        case 'category_or_raw':
          referencedColumns.add(cf.column);
          referencedFields.add(cf.column);
          mustClauses.push({
            bool: {
              should: [
                { term: { [cf.column]: { value: cf.category, case_insensitive: false } } },
                { term: { [cf.column]: { value: cf.rawCategory, case_insensitive: false } } },
              ],
              minimum_should_match: 1,
            },
          });
          paramCount += 2;
          break;
        case 'event_codes_only':
          referencedColumns.add(cf.eventCodeColumn);
          referencedFields.add(cf.eventCodeColumn);
          mustClauses.push({ terms: { [cf.eventCodeColumn]: [...cf.eventCodes] } });
          paramCount += cf.eventCodes.length;
          break;
      }
    }
  }

  const keywordColumns =
    profile?.keywordSearchColumns ?? EXTENDED_KEYWORD_SEARCH_COLUMNS;

  const compiledSelections = new Map<string, OpenSearchDslQuery>();
  const selectionNames: string[] = [];
  for (const [key, val] of Object.entries(rule.detection)) {
    if (key === 'condition' || key === 'timeframe') continue;
    const { clause, paramCount: pCount } = compileDslSelectionValue(
      val as SigmaSelectionValue,
      referencedColumns,
      referencedFields,
      keywordColumns,
      schemaRegistry,
    );
    compiledSelections.set(key, clause);
    selectionNames.push(key);
    paramCount += pCount;
  }

  const condClause = lowerConditionAst<OpenSearchDslQuery>(
    ast,
    compiledSelections,
    selectionNames,
    {
      not: makeDslNot,
      joinAnd: makeDslAnd,
      joinOr: makeDslOr,
      atLeast: (frags, count) => ({
        bool: {
          should: [...frags],
          minimum_should_match: count,
        },
      }),
    },
  );
  mustClauses.push(condClause);

  const compiledQueryJson: OpenSearchDslQuery = {
    bool: {
      must: mustClauses,
    },
  };

  return {
    compiledQueryJson,
    paramCount,
    referencedColumns: Array.from(referencedColumns),
    referencedFields: Array.from(referencedFields),
  };
}
