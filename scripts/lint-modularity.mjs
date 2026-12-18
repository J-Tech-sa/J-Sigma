#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
/** J-Sigma Modularity, Acyclic DAG, L0-L4 Purity & Declaration Surface Auditor. */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const FACADES = new Set([
  'src/index.ts', 'src/core/index.ts', 'src/core/compiler-entry.ts', 'src/core/plugins/index.ts',
  'src/core/cli.ts', 'src/core/compiler.ts', 'src/core/dialect-plugin.ts', 'src/core/duckdb-engine.ts',
  'src/core/linear-regex.ts', 'src/core/modifiers.ts', 'src/core/opensearch-dsl.ts', 'src/core/schema-registry.ts', 'src/core/sqlite-engine.ts',
]);
const NODE_HOST = new Set([
  'src/index.ts', 'src/core/index.ts', 'src/core/fs-safety.ts', 'src/core/sqlite-builtin.ts',
  'src/core/sqlite-engine.ts', 'src/core/duckdb-engine.ts', 'src/core/cli.ts', 'src/core/cli-bin.ts',
]);
const ENTRYPOINT_DTS = [
  'dist/src/index.d.ts', 'dist/src/core/index.d.ts', 'dist/src/core/compiler-entry.d.ts',
  'dist/src/core/plugins/index.d.ts', 'dist/src/core/duckdb-engine.d.ts',
];
const TABLE_FORBIDDEN = new Set([
  ts.SyntaxKind.FunctionDeclaration, ts.SyntaxKind.FunctionExpression, ts.SyntaxKind.ArrowFunction,
  ts.SyntaxKind.ClassDeclaration, ts.SyntaxKind.ClassExpression, ts.SyntaxKind.MethodDeclaration,
  ts.SyntaxKind.GetAccessor, ts.SyntaxKind.SetAccessor,
]);
const PROP_NAME_PARENTS = new Set([
  ts.SyntaxKind.PropertyAssignment, ts.SyntaxKind.PropertySignature, ts.SyntaxKind.PropertyDeclaration,
  ts.SyntaxKind.MethodSignature, ts.SyntaxKind.MethodDeclaration, ts.SyntaxKind.GetAccessor, ts.SyntaxKind.SetAccessor, ts.SyntaxKind.EnumMember,
]);

function walkFiles(dir, suffix, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, e.name);
    if (e.isDirectory()) walkFiles(full, suffix, out);
    else if (e.name.endsWith(suffix)) out.push(full);
  }
  return out.sort();
}

function collectSpecifiers(sf) {
  const dagSpecs = [], allSpecs = [];
  const visit = (n) => {
    if ((ts.isImportDeclaration(n) || ts.isExportDeclaration(n)) && n.moduleSpecifier && ts.isStringLiteral(n.moduleSpecifier)) {
      dagSpecs.push(n.moduleSpecifier.text); allSpecs.push(n.moduleSpecifier.text);
    } else if (ts.isImportEqualsDeclaration(n) && ts.isExternalModuleReference(n.moduleReference) && ts.isStringLiteral(n.moduleReference.expression)) {
      dagSpecs.push(n.moduleReference.expression.text); allSpecs.push(n.moduleReference.expression.text);
    } else if (ts.isCallExpression(n) && n.arguments[0] && ts.isStringLiteral(n.arguments[0])) {
      if (n.expression.kind === ts.SyntaxKind.ImportKeyword) { dagSpecs.push(n.arguments[0].text); allSpecs.push(n.arguments[0].text); }
      else if (ts.isIdentifier(n.expression) && n.expression.text === 'require') allSpecs.push(n.arguments[0].text);
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return { dagSpecs, allSpecs };
}

function findDagCycles(relPaths, adj) {
  const n = relPaths.length, index = new Int32Array(n).fill(-1), low = new Int32Array(n), onStack = new Uint8Array(n);
  const sccStack = [], callStack = [], out = [];
  let nextIdx = 0;
  for (let u = 0; u < n; u += 1) if (adj[u].includes(u)) out.push(`[MODULARITY-DAG] Self-loop detected in ${relPaths[u]}`);
  for (let s = 0; s < n; s += 1) {
    if (index[s] !== -1) continue;
    index[s] = low[s] = nextIdx++; sccStack.push(s); onStack[s] = 1; callStack.push([s, 0]);
    while (callStack.length > 0) {
      const f = callStack[callStack.length - 1], u = f[0], nbrs = adj[u];
      if (f[1] < nbrs.length) {
        const v = nbrs[f[1]++];
        if (index[v] === -1) { index[v] = low[v] = nextIdx++; sccStack.push(v); onStack[v] = 1; callStack.push([v, 0]); }
        else if (onStack[v] === 1 && index[v] < low[u]) low[u] = index[v];
      } else {
        callStack.pop();
        if (callStack.length > 0 && low[u] < low[callStack[callStack.length - 1][0]]) low[callStack[callStack.length - 1][0]] = low[u];
        if (low[u] === index[u]) {
          const scc = [];
          while (sccStack.length > 0) { const w = sccStack.pop(); onStack[w] = 0; scc.push(relPaths[w]); if (w === u) break; }
          if (scc.length > 1) out.push(`[MODULARITY-DAG] Import cycle (${scc.length}): ${scc.reverse().join(' -> ')}`);
        }
      }
    }
  }
  return out;
}

function isFreeGlobalIdent(node) {
  const p = node.parent;
  if (!p) return true;
  if (ts.isPropertyAccessExpression(p) && p.name === node) return ts.isIdentifier(p.expression) && p.expression.text === 'globalThis';
  if (ts.isQualifiedName(p) && p.right === node) return ts.isIdentifier(p.left) && p.left.text === 'globalThis';
  if (ts.isImportSpecifier(p) || ts.isExportSpecifier(p) || ts.isNamespaceImport(p)) return false;
  if (ts.isBindingElement(p) && p.propertyName === node) return false;
  if (PROP_NAME_PARENTS.has(p.kind) && p.name === node) return false;
  if (ts.isLabeledStatement(p) && p.label === node) return false;
  return true;
}

function auditDistDeclarations(rootDir, requireDist, violations) {
  const distDir = path.join(rootDir, 'dist');
  if (!fs.existsSync(distDir)) { if (requireDist) violations.push('[DIST-MISSING] dist/ directory not found (run pnpm build)'); return; }
  const dtsFiles = walkFiles(distDir, '.d.ts');
  if (dtsFiles.length === 0) { violations.push('[DIST-DTS] No .d.ts files found under dist/'); return; }
  const isDuck = (s) => s === '@duckdb/node-api' || s.startsWith('@duckdb/node-api/');
  for (const abs of dtsFiles) {
    const rel = path.relative(rootDir, abs).replace(/\\/g, '/'), raw = fs.readFileSync(abs, 'utf8');
    if (/\bBuffer\b/.test(raw)) violations.push(`[DTS-BUFFER-LEAK] ${rel} leaks Buffer type reference`);
    const sf = ts.createSourceFile(abs, raw, ts.ScriptTarget.Latest, true);
    const scanDts = (n) => {
      if ((ts.isImportDeclaration(n) || ts.isExportDeclaration(n)) && n.moduleSpecifier && ts.isStringLiteral(n.moduleSpecifier) && isDuck(n.moduleSpecifier.text)) {
        violations.push(`[DTS-DUCKDB-LEAK] ${rel} imports/exports @duckdb/node-api`);
      } else if (ts.isImportEqualsDeclaration(n) && ts.isExternalModuleReference(n.moduleReference) && ts.isStringLiteral(n.moduleReference.expression) && isDuck(n.moduleReference.expression.text)) {
        violations.push(`[DTS-DUCKDB-LEAK] ${rel} references @duckdb/node-api`);
      } else if (ts.isImportTypeNode(n) && ts.isLiteralTypeNode(n.argument) && ts.isStringLiteral(n.argument.literal) && isDuck(n.argument.literal.text)) {
        violations.push(`[DTS-DUCKDB-LEAK] ${rel} has ImportTypeNode referencing @duckdb/node-api`);
      }
      ts.forEachChild(n, scanDts);
    };
    scanDts(sf);
  }
  const epPaths = ENTRYPOINT_DTS.map((ep) => path.join(rootDir, ep)).filter((abs, i) => fs.existsSync(abs) || (violations.push(`[DTS-ENTRYPOINT] Missing ${ENTRYPOINT_DTS[i]}`), false));
  if (epPaths.length !== ENTRYPOINT_DTS.length) return;
  const program = ts.createProgram(epPaths, { target: ts.ScriptTarget.ES2023, module: ts.ModuleKind.NodeNext, moduleResolution: ts.ModuleResolutionKind.NodeNext, skipLibCheck: true });
  const checker = program.getTypeChecker();
  for (const abs of epPaths) {
    const rel = path.relative(rootDir, abs).replace(/\\/g, '/'), sf = program.getSourceFile(abs);
    const modSym = sf ? checker.getSymbolAtLocation(sf) : undefined, exports = modSym ? checker.getExportsOfModule(modSym) : [];
    if (exports.length === 0) { violations.push(`[DTS-JSDOC] ${rel} has 0 module exports`); continue; }
    for (const sym of exports) {
      const target = (sym.flags & ts.SymbolFlags.Alias) ? checker.getAliasedSymbol(sym) : sym;
      if (target.getDocumentationComment(checker).length === 0) violations.push(`[DTS-JSDOC] ${rel} export "${sym.name}" missing JSDoc`);
    }
  }
}

export function auditModularity(rootDir, { requireDist = false } = {}) {
  const violations = [], srcFiles = walkFiles(path.join(rootDir, 'src'), '.ts');
  if (srcFiles.length === 0) return ['[MODULARITY] No TypeScript files found under src/'];
  const relPaths = srcFiles.map((f) => path.relative(rootDir, f).replace(/\\/g, '/'));
  const relIdx = new Map(relPaths.map((r, i) => [r, i])), adj = relPaths.map(() => []), parsed = [];
  for (let i = 0; i < srcFiles.length; i += 1) {
    const abs = srcFiles[i], rel = relPaths[i], raw = fs.readFileSync(abs, 'utf8');
    const loc = raw.length === 0 ? 0 : (raw.endsWith('\n') ? raw.slice(0, -1) : raw).split(/\r?\n/).length;
    const sf = ts.createSourceFile(abs, raw, ts.ScriptTarget.Latest, true);
    const isDataTable = /^\s*\/\/\s*@j-sigma-data-profile-table:\s*true\b/m.test(raw.split(/\r?\n/, 5).join('\n'));
    if (FACADES.has(rel)) { if (loc > 60) violations.push(`[MODULARITY-LOC] Facade ${rel} is ${loc} LOC (limit <= 60)`); }
    else if (isDataTable) {
      if (loc > 1200) violations.push(`[MODULARITY-LOC] Data table ${rel} is ${loc} LOC (limit <= 1200)`);
      const scanTbl = (n) => { if (TABLE_FORBIDDEN.has(n.kind)) violations.push(`[DATA-TABLE-AST] ${rel} contains ${ts.SyntaxKind[n.kind]}`); ts.forEachChild(n, scanTbl); };
      scanTbl(sf);
    } else if (loc > 600) violations.push(`[MODULARITY-LOC] Module ${rel} is ${loc} LOC (limit <= 600)`);
    const { dagSpecs, allSpecs } = collectSpecifiers(sf);
    for (const s of dagSpecs) {
      if (!s.startsWith('./') && !s.startsWith('../')) continue;
      let t = path.resolve(path.dirname(abs), s);
      t = t.endsWith('.js') ? `${t.slice(0, -3)}.ts` : (t.endsWith('.ts') ? t : `${t}.ts`);
      const targetRel = path.relative(rootDir, t).replace(/\\/g, '/');
      if (relIdx.has(targetRel)) adj[i].push(relIdx.get(targetRel));
    }
    parsed.push({ rel, sf, allSpecs });
  }
  violations.push(...findDagCycles(relPaths, adj));
  const ceIdx = relIdx.get('src/core/compiler-entry.ts'), pureSet = new Set();
  if (ceIdx === undefined) violations.push('[PURE-COMPILER] Missing src/core/compiler-entry.ts');
  else {
    const q = [ceIdx], reached = new Set([ceIdx]);
    while (q.length > 0) for (const v of adj[q.shift()]) if (!reached.has(v)) { reached.add(v); q.push(v); }
    if (reached.size < 60) violations.push(`[PURE-COMPILER] Expected >= 60 files in compiler-entry graph, found ${reached.size}`);
    for (const idx of reached) pureSet.add(idx);
  }
  for (let i = 0; i < relPaths.length; i += 1) {
    if (!NODE_HOST.has(relPaths[i]) && !relPaths[i].startsWith('src/core/engines/') && !relPaths[i].startsWith('src/core/cli/')) pureSet.add(i);
  }
  for (const idx of [...pureSet].sort((a, b) => a - b)) {
    const { rel, sf, allSpecs } = parsed[idx];
    for (const s of allSpecs) if (s.startsWith('node:')) violations.push(`[PURE-COMPILER] ${rel} references Node built-in "${s}"`);
    const scanPure = (n) => {
      if (ts.isIdentifier(n) && (n.text === 'Buffer' || n.text === 'process') && isFreeGlobalIdent(n)) {
        violations.push(`[PURE-COMPILER] ${rel} references Node global "${n.text}"`);
      } else if (ts.isElementAccessExpression(n) && ts.isIdentifier(n.expression) && n.expression.text === 'globalThis' && ts.isStringLiteral(n.argument) && (n.argument.text === 'Buffer' || n.argument.text === 'process')) {
        violations.push(`[PURE-COMPILER] ${rel} references globalThis["${n.argument.text}"]`);
      }
      ts.forEachChild(n, scanPure);
    };
    scanPure(sf);
  }
  auditDistDeclarations(rootDir, requireDist, violations);
  return violations;
}

const isMain = (() => {
  if (!process.argv[1]) return false;
  try { return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url)); }
  catch { return path.resolve(process.argv[1]) === fileURLToPath(import.meta.url); }
})();
if (isMain) {
  const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const srcOnly = process.argv.slice(2).includes('--src-only');
  const violations = auditModularity(rootDir, { requireDist: !srcOnly });
  if (violations.length > 0) {
    console.error(`❌ [lint-modularity] FAILED with ${violations.length} violation(s):`);
    for (const v of violations) console.error(`  - ${v}`);
    process.exit(1);
  }
  console.log(`✅ [lint-modularity] PASSED (<=600/<=60 LOC · 0 DAG cycles · Pure compiler L0-L4${srcOnly ? ' · --src-only' : ' · 100% 5-subpath .d.ts JSDoc'})`);
}
