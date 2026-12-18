// SPDX-License-Identifier: Apache-2.0
/**
 * Pluggable Sigma Dialect Plugin SPI (`defineSigmaDialectPlugin()` & `compileSigmaRuleWithPlugin()`).
 */

export {
  type DialectFieldRenderConfig,
  type DialectScalarPattern,
  type SigmaCompileWithPluginOptions,
  type SigmaDialectPlugin,
  type SigmaDialectPluginCompileResult,
  type SigmaDialectPluginContext,
  type SigmaDialectPluginOutput,
  type SqlDialectHooksOptions,
  defineSigmaDialectPlugin,
} from './dialects/types.js';
export {
  compileRuleToDialectQuery,
  compileSigmaRuleWithPlugin,
} from './dialects/compiler.js';
export { createSqlDialectHooks } from './dialects/sql-hooks.js';
