# Contributing to `J-Sigma`

Thank you for helping improve **`J-Sigma`** (`@j-tech-sa/sigma`)! Every contribution must follow the standing engineering standards in [`AGENTS.md`](AGENTS.md), uphold our [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md), and respect our [`SECURITY.md`](SECURITY.md), [`TRADEMARKS.md`](TRADEMARKS.md), [`LICENSE`](LICENSE), and [`NOTICE`](NOTICE) guarantees.

---

## Scope & Licensing Boundaries

`J-Sigma` is a **100% Apache-2.0** single-event Sigma-to-OCSF compiler, `6`-dialect query translator, and local SQLite/DuckDB/OpenSearch evaluator:

1. **Permissive Non-PRC Dependencies Only:** All runtime, optional, and dev dependencies must use approved permissive OSI licenses compatible with `Apache-2.0` (`MIT`, `ISC`, `BSD-2-Clause`, `BSD-3-Clause`, `Apache-2.0`, `0BSD`, `BlueOak-1.0.0`, `CC0-1.0`, `Unlicense`), `sha512-` lockfile integrity, and zero PRC-origin dependencies or endpoints. Do **not** introduce `GPL`, `LGPL`, `AGPL`, `SSPL`, `BSL`, `ELv2`, `RPL-1.5`, or `MPL-2.0` dependencies (such as `pySigma` at runtime), and never bundle third-party `DRL-1.1` or external rule packs.
2. **Pure Single-Event Scope:** Multi-document YAML streams (`ERR_SIGMA_MULTI_DOC`), stateful `correlation:` rules (`ERR_SIGMA_CORRELATION_RULE`), and external alert-triage layers remain outside `@j-tech-sa/sigma` core compilation while keeping the neutral External Evaluator Extension Seam intact.
3. **Zero Telemetry & `0.0 B` Default WAN Egress:** Runtime code must maintain `0.0 B` WAN egress and never add telemetry, analytics SDKs, remote rule downloaders, or outbound HTTP/socket calls.
4. **Saudi PDPL Article 29 Synthetic Fixtures:** All test fixtures, benchmark inputs, examples, and bug reproductions must be `100%` synthetic and anonymized (`0` real hostnames, user PII, National IDs, Iqamas, IBANs, or secrets in compliance with **Saudi PDPL Article 29**).
5. **Defensive Security Only:** Contributions must adhere to defensive detection engineering and never introduce exploit payloads or offensive tooling.
6. **SPDX Headers & Brand Naming:** Every TypeScript source file in `src/` must begin with `// SPDX-License-Identifier: Apache-2.0`. Always write all **`8` canonical marks** (`J-Tech`, `J-Sigma`, `J-TaaC`, `J-Decision`, `J-Airlock`, `J-Agent`, `J-Star`, and `J-Cyber`) in **English Latin letters** across code, package metadata, documentation, UIs, receipts, and logs (`0` phonetic transliterations or altered hyphenation).
7. **Behavioral Testing (`node:test`) & Acyclic Modularity (`<= 600` LOC):** Write real behavioral unit and integration tests under `test/` using `node:test` and `node:assert/strict` (`0` source-grepping tests via `fs.readFileSync`). Keep logic modules `<= 600` LOC, barrel/compat facades `<= 60` LOC, imports strictly acyclic (`0` Tarjan cycles), and `@j-tech-sa/sigma/compiler` (`src/core/compiler-entry.ts`) free of `node:*`, `Buffer`, and `process` across its transitive graph.

---

## Sequential Verification Commands

Prerequisites: **Node.js `>= 22.18.0`** and **`pnpm >= 10.0.0`**. Run all `11` checks **sequentially** from the repository root before opening a pull request:

| Order | Command | Scope | Pass Requirement |
| :---: | :--- | :--- | :--- |
| `1` | `pnpm install --frozen-lockfile --ignore-scripts` | Locked deterministic install (`yaml`, `zod`, optional `@duckdb/node-api`) | `exit 0` |
| `2` | `pnpm verify:gates` | Permissive licensing, pure open-core boundary, Markdown/TOC links, and hygiene | `exit 0` (`0` violations) |
| `3` | `pnpm typecheck` | Strict `tsc --noEmit` across `tsconfig.json` and `tsconfig.test.json` | `exit 0` |
| `4` | `pnpm build` | Emit `dist/` JavaScript and `.d.ts` declarations (`chmod +x dist/src/core/cli-bin.js`) | `exit 0` |
| `5` | `pnpm lint:file-sizes` | File size limits, `0`-cycle Tarjan DAG, and `.d.ts` hygiene | `exit 0` |
| `6` | `pnpm test` | Build + `265` tests across `10` files (`--test-concurrency=1`) under `scripts/wan-egress-guard.mjs` (`0.0 B` WAN egress) | `exit 0` (`0` failures) |
| `7` | `pnpm lint:boundary` | Verify pure Apache-2.0 open-core boundary (`0` commercial symbols/files) | `exit 0` |
| `8` | `node dist/src/core/cli-bin.js demo --json` | Run built-in offline synthetic `6`-dialect compilation & evaluation demo | `exit 0` (`ok: true`) |
| `9` | `pnpm bench:verify` | Verify sealed offline benchmark artifact digests (`benchmarks/results/SHA256SUMS.txt`) | `exit 0` |
| `10` | `pnpm examples:verify` | Typecheck and execute offline TypeScript SDK & custom dialect examples | `exit 0` |
| `11` | `pnpm pack:release` | Create and audit deterministic `.tgz` (`dist`, `README.md`, `LICENSE`, `NOTICE`) | `exit 0` (`0` leaks) |

```bash
pnpm install --frozen-lockfile --ignore-scripts
pnpm verify:gates
pnpm typecheck
pnpm build
pnpm lint:file-sizes
pnpm test
pnpm lint:boundary
node dist/src/core/cli-bin.js demo --json
pnpm bench:verify
pnpm examples:verify
pnpm pack:release
```

All tests automatically run under `--import ./scripts/wan-egress-guard.mjs`, which fails fast (`ERR_WAN_EGRESS_NONZERO`) if any socket, DNS, WebSocket, or `fetch` egress attempt occurs.

---

## Documentation & Packaging Hygiene

- Update `README.md`, `README.ar.md`, `AGENTS.md`, and the relevant guide in `docs/` (including clickable TOCs) whenever adding public exports, CLI flags, OCSF columns/mappings, or built-in dialect plugins.
- Keep all Markdown files free of external badge/font CDN URLs (use local `brand/assets/`), broken relative links, broken `#anchor` targets, and machine-local paths.
- Preserve the exact `"files"` allowlist (`["dist", "README.md", "LICENSE", "NOTICE"]`) in `package.json` with zero `.map`, `src/`, `test/`, or `AGENTS.md` leaks in packed tarballs.

---

## Pull Request Process & DCO

1. Complete all items in [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md) locally.
2. Keep pull requests focused, small, and strictly typed (`strict: true`, `noUncheckedIndexedAccess: true`).
3. Confirm you have the legal right to contribute the code under the [`Apache License 2.0`](LICENSE) (Developer Certificate of Origin — DCO).
4. Report suspected security vulnerabilities privately per [`SECURITY.md`](SECURITY.md) rather than through public issues or pull requests.
