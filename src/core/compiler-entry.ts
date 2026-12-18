// SPDX-License-Identifier: Apache-2.0
/**
 * Edge/Browser-Safe Pure Sigma Compiler Entrypoint (`@j-tech-sa/sigma/compiler`).
 *
 * Exposes Sigma parsing, OCSF schema mapping, modifiers, linear regex, OpenSearch DSL,
 * dialect plugins, and the unified `compileSigma()` facade with zero Node built-ins,
 * Node globals, or local storage engine dependencies.
 */

export * from './errors.js';
export * from './schema.js';
export * from './schema-registry.js';
export * from './ocsf-mapper.js';
export * from './condition-parser.js';
export * from './linear-regex.js';
export * from './modifiers.js';
export * from './opensearch-dsl.js';
export * from './dialect-plugin.js';
export * from './plugins/index.js';
export * from './compiler.js';
