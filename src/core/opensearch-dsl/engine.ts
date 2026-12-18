// SPDX-License-Identifier: Apache-2.0
/**
 * Deterministic In-Memory OpenSearch Query DSL Evaluator (`InMemoryOpenSearchDslEngine`).
 */

import { SIGMA_ERROR_CODES, SigmaError } from '../errors.js';
import {
  assertPlainOcsfEventRecord,
  DEFAULT_OCSF_EXTENDED_PROFILE,
  enrichOcsfEventExtendedFields,
  type SigmaSchemaProfile,
  type SigmaSchemaRegistry,
} from '../schema-registry.js';
import { evaluateOpenSearchDslOnEvent } from './evaluator.js';
import type {
  DslBatchEvalResult,
  DslEvaluatableRule,
  DslRuleEvalResult,
  OpenSearchDslEvalOptions,
} from './types.js';

interface NodeReadStreamLike extends AsyncIterable<string> {
  readonly destroyed?: boolean;
  on?(event: 'error', listener: (err: unknown) => void): unknown;
  destroy?(error?: Error): void;
}

interface NodeReadlineInterfaceLike extends AsyncIterable<string> {
  close(): void;
}

interface NodeFsStreamingModuleLike {
  createReadStream(
    filePath: string,
    options: { readonly encoding: 'utf8'; readonly highWaterMark: number },
  ): NodeReadStreamLike;
}

interface NodeReadlineModuleLike {
  createInterface(options: {
    readonly input: NodeReadStreamLike;
    readonly crlfDelay: number;
  }): NodeReadlineInterfaceLike;
}

async function loadNodeStreamingModules(): Promise<{
  readonly fs: NodeFsStreamingModuleLike;
  readonly readline: NodeReadlineModuleLike;
}> {
  const fsModuleId: string = 'node:fs';
  const readlineModuleId: string = 'node:readline';
  try {
    const [fsMod, readlineMod] = await Promise.all([
      import(fsModuleId) as Promise<
        Partial<NodeFsStreamingModuleLike> & { readonly default?: Partial<NodeFsStreamingModuleLike> }
      >,
      import(readlineModuleId) as Promise<
        Partial<NodeReadlineModuleLike> & { readonly default?: Partial<NodeReadlineModuleLike> }
      >,
    ]);
    const fsObj = typeof fsMod.createReadStream === 'function' ? fsMod : fsMod.default;
    const rlObj = typeof readlineMod.createInterface === 'function' ? readlineMod : readlineMod.default;
    if (
      !fsObj ||
      typeof fsObj.createReadStream !== 'function' ||
      !rlObj ||
      typeof rlObj.createInterface !== 'function'
    ) {
      throw new Error('Streaming file reader requires Node.js fs and readline APIs');
    }
    return {
      fs: fsObj as NodeFsStreamingModuleLike,
      readline: rlObj as NodeReadlineModuleLike,
    };
  } catch (err) {
    if (err instanceof SigmaError) {
      throw err;
    }
    const msg = err instanceof Error ? err.message : String(err);
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_CLI_IO,
      `Failed to load Node streaming modules for NDJSON evaluation: ${msg}`,
      { cause: err },
    );
  }
}

function parseNdjsonEventLine(
  trimmedLine: string,
  ndjsonPath: string,
  lineNumber: number,
): Record<string, unknown> {
  try {
    const parsed = JSON.parse(trimmedLine) as unknown;
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Event entry must be a JSON object');
    }
    assertPlainOcsfEventRecord(parsed);
    return parsed;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_CLI_IO,
      `Invalid JSON event in '${ndjsonPath}' at line ${lineNumber}: ${msg}`,
      { cause: err, details: { path: ndjsonPath, line: lineNumber } },
    );
  }
}

/**
 * Deterministic in-memory OpenSearch Query DSL evaluator for offline rule testing and SQL/DSL parity verification.
 */
export class InMemoryOpenSearchDslEngine {
  private readonly events: Array<Record<string, unknown>> = [];
  private readonly schemaProfile: SigmaSchemaProfile;
  private readonly regexCache = new Map<string, RegExp>();
  private readonly correlationEvaluator?:
    | ((events: readonly Record<string, unknown>[], plan: unknown) => ReadonlyArray<Record<string, unknown>>)
    | undefined;

  /**
   * Constructs an in-memory DSL evaluator using the given schema profile/registry and optional external correlation seam callback.
   */
  constructor(options?: {
    readonly schemaRegistry?: SigmaSchemaRegistry | undefined;
    readonly schemaProfile?: SigmaSchemaProfile | undefined;
    /**
     * External Evaluator Extension Seam: optional evaluator callback invoked for
     * rules supplying `isCorrelation === true` and `correlationPlan`.
     */
    readonly correlationEvaluator?:
      | ((events: readonly Record<string, unknown>[], plan: unknown) => ReadonlyArray<Record<string, unknown>>)
      | undefined;
  }) {
    this.schemaProfile =
      options?.schemaProfile ?? options?.schemaRegistry?.getProfile() ?? DEFAULT_OCSF_EXTENDED_PROFILE;
    this.correlationEvaluator = options?.correlationEvaluator;
  }

  /**
   * Returns the active {@link SigmaSchemaProfile} bound to this evaluator instance.
   */
  getSchemaProfile(): SigmaSchemaProfile {
    return this.schemaProfile;
  }

  /**
   * Enriches and stores normalized OCSF telemetry events in memory for evaluation.
   */
  loadEvents(events: readonly Record<string, unknown>[]): number {
    for (const ev of events) {
      this.events.push(enrichOcsfEventExtendedFields(ev, this.schemaProfile));
    }
    return events.length;
  }

  private createEvalOptions(): OpenSearchDslEvalOptions {
    return {
      ipColumns: this.schemaProfile.ipColumns,
      unmappedPrefix: this.schemaProfile.unmappedOpenSearchPrefix ?? 'unmapped',
      regexCache: this.regexCache,
    };
  }

  private assertValidDslRule(compiled: DslEvaluatableRule): void {
    if (!compiled.valid) {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_EVAL_INVALID_DSL,
        compiled.errors.join('; ') || 'invalid compiled rule',
      );
    }
    if (compiled.isCorrelation) {
      const hasRuleEval = typeof compiled.evaluateCorrelationInMemory === 'function';
      const hasEngineEval =
        this.correlationEvaluator !== undefined && compiled.correlationPlan !== undefined;
      if (!hasRuleEval && !hasEngineEval) {
        throw new SigmaError(
          SIGMA_ERROR_CODES.ERR_SIGMA_EVAL_INVALID_DSL,
          `${compiled.ruleId}: correlation rule missing evaluateCorrelationInMemory / correlationEvaluator`,
        );
      }
      return;
    }
    if (!compiled.compiledQueryJson) {
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_SIGMA_EVAL_INVALID_DSL,
        compiled.errors.join('; ') || 'missing compiledQueryJson',
      );
    }
  }

  private evaluateCorrelationRuleRows(
    compiled: DslEvaluatableRule,
    events: readonly Record<string, unknown>[],
  ): ReadonlyArray<Record<string, unknown>> {
    if (typeof compiled.evaluateCorrelationInMemory === 'function') {
      return compiled.evaluateCorrelationInMemory(events);
    }
    if (this.correlationEvaluator && compiled.correlationPlan !== undefined) {
      return this.correlationEvaluator(events, compiled.correlationPlan);
    }
    throw new SigmaError(
      SIGMA_ERROR_CODES.ERR_SIGMA_EVAL_INVALID_DSL,
      `${compiled.ruleId}: correlation rule missing evaluateCorrelationInMemory / correlationEvaluator`,
    );
  }

  /**
   * Evaluates a single compiled `opensearch_dsl` rule (or external correlation rule) against loaded events.
   */
  evaluateRule(compiled: DslEvaluatableRule): DslRuleEvalResult {
    this.assertValidDslRule(compiled);
    if (compiled.isCorrelation) {
      const t0 = performance.now();
      const rows = this.evaluateCorrelationRuleRows(compiled, this.events);
      return {
        ruleId: compiled.ruleId,
        title: compiled.title,
        matchedCount: rows.length,
        matchedEventUids: [],
        rows,
        elapsedMs: performance.now() - t0,
      };
    }

    const t0 = performance.now();
    const matchedRows: Array<Record<string, unknown>> = [];
    const matchedEventUids: string[] = [];
    const evalOptions = this.createEvalOptions();
    const queryJson = compiled.compiledQueryJson!;
    for (const ev of this.events) {
      if (evaluateOpenSearchDslOnEvent(queryJson, ev, evalOptions)) {
        matchedRows.push(ev);
        if (typeof ev['event_uid'] === 'string') matchedEventUids.push(ev['event_uid']);
      }
    }
    return {
      ruleId: compiled.ruleId,
      title: compiled.title,
      matchedCount: matchedRows.length,
      matchedEventUids,
      rows: matchedRows,
      elapsedMs: performance.now() - t0,
    };
  }

  /**
   * Evaluates a batch of compiled `opensearch_dsl` rules against all loaded events and returns per-rule matched UIDs.
   */
  evaluateBatch(compiledRules: readonly DslEvaluatableRule[]): DslBatchEvalResult {
    const t0 = performance.now();
    const matchesByRuleId: Record<string, string[]> = {};
    const correlationRowsByRuleId: Record<string, Array<Record<string, unknown>>> = {};
    for (const r of compiledRules) {
      const res = this.evaluateRule(r);
      if (r.isCorrelation) {
        correlationRowsByRuleId[r.ruleId] = [...res.rows];
        matchesByRuleId[r.ruleId] = res.rows.map((_, i) => `${r.ruleId}#${i}`);
      } else {
        matchesByRuleId[r.ruleId] = [...res.matchedEventUids];
      }
    }
    const elapsedMs = Math.max(performance.now() - t0, 0.001);
    return {
      dialect: 'opensearch_dsl',
      totalEvents: this.events.length,
      totalRules: compiledRules.length,
      elapsedMs,
      eventsPerSec: this.events.length > 0 ? this.events.length / (elapsedMs / 1000) : 0,
      matchesByRuleId,
      correlationRowsByRuleId,
    };
  }

  /**
   * Streams an NDJSON event file line-by-line and evaluates compiled `opensearch_dsl` rules without buffering single-event rows.
   *
   * Only when at least one rule has `isCorrelation === true` are enriched events collected into a temporary
   * correlation buffer for post-stream evaluation via `evaluateCorrelationInMemory` or `correlationEvaluator`.
   */
  async evaluateBatchStream(
    ndjsonPath: string,
    compiledRules: readonly DslEvaluatableRule[],
  ): Promise<DslBatchEvalResult> {
    const t0 = performance.now();
    const matchesByRuleId: Record<string, string[]> = {};
    const correlationRowsByRuleId: Record<string, Array<Record<string, unknown>>> = {};
    const singleEventRules: DslEvaluatableRule[] = [];
    const correlationRules: DslEvaluatableRule[] = [];

    for (const r of compiledRules) {
      this.assertValidDslRule(r);
      if (r.isCorrelation) {
        correlationRules.push(r);
      } else {
        singleEventRules.push(r);
        matchesByRuleId[r.ruleId] = [];
      }
    }

    const hasCorrelation = correlationRules.length > 0;
    const correlationBuffer: Array<Record<string, unknown>> = [];
    const { fs, readline } = await loadNodeStreamingModules();
    const evalOptions = this.createEvalOptions();

    let totalEvents = 0;
    let lineNumber = 0;
    let stream: NodeReadStreamLike | undefined;
    let rl: NodeReadlineInterfaceLike | undefined;

    try {
      stream = fs.createReadStream(ndjsonPath, {
        encoding: 'utf8',
        highWaterMark: 64 * 1024,
      });
      stream.on?.('error', () => {});
      rl = readline.createInterface({ input: stream, crlfDelay: Infinity });

      for await (const line of rl) {
        lineNumber += 1;
        const trimmed = line.trim();
        if (trimmed.length === 0) continue;

        const parsed = parseNdjsonEventLine(trimmed, ndjsonPath, lineNumber);
        const enriched = enrichOcsfEventExtendedFields(parsed, this.schemaProfile);
        totalEvents += 1;

        const uid = enriched['event_uid'];
        for (const r of singleEventRules) {
          if (evaluateOpenSearchDslOnEvent(r.compiledQueryJson!, enriched, evalOptions)) {
            if (typeof uid === 'string') {
              matchesByRuleId[r.ruleId]!.push(uid);
            }
          }
        }
        if (hasCorrelation) {
          correlationBuffer.push(enriched);
        }
      }
    } catch (err) {
      if (err instanceof SigmaError) {
        throw err;
      }
      const msg = err instanceof Error ? err.message : String(err);
      throw new SigmaError(
        SIGMA_ERROR_CODES.ERR_CLI_IO,
        `Failed to read events NDJSON '${ndjsonPath}': ${msg}`,
        { cause: err },
      );
    } finally {
      rl?.close();
      if (stream && !stream.destroyed) {
        stream.destroy?.();
      }
    }

    for (const r of correlationRules) {
      const rows = this.evaluateCorrelationRuleRows(r, correlationBuffer);
      correlationRowsByRuleId[r.ruleId] = [...rows];
      matchesByRuleId[r.ruleId] = rows.map((_, i) => `${r.ruleId}#${i}`);
    }

    const elapsedMs = Math.max(performance.now() - t0, 0.001);
    return {
      dialect: 'opensearch_dsl',
      totalEvents,
      totalRules: compiledRules.length,
      elapsedMs,
      eventsPerSec: totalEvents > 0 ? totalEvents / (elapsedMs / 1000) : 0,
      matchesByRuleId,
      correlationRowsByRuleId,
    };
  }
}
