// SPDX-License-Identifier: Apache-2.0
/**
 * Built-in Sigma Dialect Plugin Registry (`splunk_spl`, `sentinel_kql`, `qradar_aql`) + Plugin SPI.
 */

export * from '../dialect-plugin.js';
export { SIGMA_ERROR_CODES, SigmaError } from '../errors.js';
export { assertSafeSqlIdentifier } from '../ocsf-mapper.js';
export { assertSafeUnmappedKey, type SigmaResolvedFieldTarget } from '../schema-registry.js';
export {
  tokenizeSigmaWildcards,
  tokensToGlobPattern,
  tokensToLikePattern,
  type WildcardToken,
} from '../modifiers.js';
export type { SigmaScalar } from '../schema.js';
export { splunkSplDialectPlugin } from './splunk-spl.js';
export { kqlDialectPlugin } from './kql.js';
export { qradarAqlDialectPlugin } from './qradar-aql.js';

import type { SigmaDialectPlugin } from '../dialect-plugin.js';
import { kqlDialectPlugin } from './kql.js';
import { qradarAqlDialectPlugin } from './qradar-aql.js';
import { splunkSplDialectPlugin } from './splunk-spl.js';

/**
 * Map of built-in SIEM dialect plugins keyed by lowercase dialect ID (`splunk_spl`, `sentinel_kql`, `qradar_aql`).
 */
export const SIGMA_DIALECT_PLUGINS: ReadonlyMap<string, SigmaDialectPlugin> = new Map<string, SigmaDialectPlugin>([
  [splunkSplDialectPlugin.id, splunkSplDialectPlugin],
  [kqlDialectPlugin.id, kqlDialectPlugin],
  [qradarAqlDialectPlugin.id, qradarAqlDialectPlugin],
]);

/**
 * Looks up a built-in SIEM {@link SigmaDialectPlugin} by case-insensitive dialect identifier.
 */
export function getBuiltinDialectPlugin(id: string): SigmaDialectPlugin | undefined {
  return SIGMA_DIALECT_PLUGINS.get(id.trim().toLowerCase());
}

/**
 * Returns all built-in SIEM {@link SigmaDialectPlugin} implementations in registry order.
 */
export function listBuiltinDialectPlugins(): readonly SigmaDialectPlugin[] {
  return Array.from(SIGMA_DIALECT_PLUGINS.values());
}
