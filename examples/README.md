# J-Sigma TypeScript Examples

Runnable, `100%` offline TypeScript SDK examples for **`J-Sigma`** (`@j-tech-sa/sigma`). All fixtures are synthetic and anonymized in compliance with **Saudi PDPL Article 29** (`0` real hostnames, user PII, or credentials) and execute with `0.0 B` WAN egress.

---

## Prerequisites

- **Node.js:** `>= 22.18.0` (built-in `node:sqlite` and native `--experimental-strip-types`)
- **pnpm:** `>= 10.0.0`
- **Built Artifacts:** Run `pnpm build` first so package self-references (`@j-tech-sa/sigma`, `@j-tech-sa/sigma/compiler`, `@j-tech-sa/sigma/dialects`) resolve against `dist/`

```bash
pnpm install --frozen-lockfile --ignore-scripts
pnpm build
```

---

## Available Examples

| Example | Scope & Demonstrates | Source |
| :--- | :--- | :--- |
| **TypeScript SDK Quickstart** | Imports pure `@j-tech-sa/sigma/compiler`, compiles a synthetic Windows Sigma rule across all `6` dialects via unified `compileSigma()`, generates opt-in DDL indexes (`buildCreateIndexesSql()`), evaluates synthetic OCSF events in `SqliteSigmaEngine`, and enforces transactional retention (`pruneRollingWindow()`) | [`ts-sdk-quickstart.ts`](./ts-sdk-quickstart.ts) |
| **Custom Dialect Plugin** | Builds both a concise `<= 25`-LOC custom SQL plugin via `createSqlDialectHooks()` + unified `compileSigma()` and a full custom query DSL plugin (`defineSigmaDialectPlugin()`, `compileRuleToDialectQuery()`, `compileSigmaRuleWithPlugin()`) with positional `$1..$N` bindings | [`custom-dialect-plugin.ts`](./custom-dialect-plugin.ts) |
| **Non-Windows Rules & Error Handling** | Evaluates synthetic Linux `auditd`, AWS CloudTrail, and Kubernetes Audit rules across `SqliteSigmaEngine` and `InMemoryOpenSearchDslEngine` (`ocsf-extended-v1` + `SigmaSchemaRegistry.extend({ allowArbitraryUnmappedKeys: false })`), and verifies `56` `SIGMA_ERROR_CODES` (`isSigmaError()`, `extractSigmaErrorCode()`, case-insensitive `:MEMORY:` opt-in, and the `1,000`-char / `256`-repeat / `2,600` compiled-bytecode Pike VM work [`MIN_CAPTURE_GUARD = 0`, `CAPTURE_WORK_BASE_WEIGHT = 4`, `328` span, `80` DFS ops, `1,200` insts, `400` branch/jump ops, `32,768` dead-trace cap, uniform `512` atoms] / `/u`/`/v` & `'sigma'` `\p{...}` rejection / `32` runtime capture / `4 MiB` NDJSON line SIEM safety envelope) | [`non-windows-and-error-handling.ts`](./non-windows-and-error-handling.ts) |

---

## Verification and Offline Execution Commands

Run the full TypeScript check (`examples/tsconfig.json`) and execute all `3` examples sequentially:

```bash
pnpm examples:verify
```

Or run each example individually under the `12`-surface offline WAN-egress guard ([`scripts/wan-egress-guard.mjs`](../scripts/wan-egress-guard.mjs), failing with `ERR_WAN_EGRESS_NONZERO` on any socket/DNS/`fetch` attempt):

```bash
node --import ./scripts/wan-egress-guard.mjs --experimental-strip-types examples/ts-sdk-quickstart.ts
node --import ./scripts/wan-egress-guard.mjs --experimental-strip-types examples/custom-dialect-plugin.ts
node --import ./scripts/wan-egress-guard.mjs --experimental-strip-types examples/non-windows-and-error-handling.ts
```

For full CLI usage and custom dialect documentation, see [`docs/DEPLOYMENT.md`](../docs/DEPLOYMENT.md), [`docs/DIALECT-PLUGINS-AND-TROUBLESHOOTING.md`](../docs/DIALECT-PLUGINS-AND-TROUBLESHOOTING.md), and [`README.md`](../README.md).
