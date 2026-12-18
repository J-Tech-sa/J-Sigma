// SPDX-License-Identifier: Apache-2.0
/**
 * Guaranteed linear-time `O(M * N)` regex safety analyzer, Thompson NFA / Lazy-DFA / Shift-And
 * & Pike VM compiler facade.
 */

export type { JsRegexSafetyAnalysis } from './regex/types.js';
export { analyzeJsRegexSafety } from './regex/analyzer.js';
export { LinearRegExp, compileLinearOrNativeRegExp } from './regex/linear-regexp.js';
