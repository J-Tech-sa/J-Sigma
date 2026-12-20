> **Security Notice:** Do **NOT** open a public pull request or issue for an unpatched security vulnerability. Report suspected vulnerabilities privately through [GitHub Security Advisories](https://github.com/J-Tech-sa/J-Sigma/security/advisories/new) as documented in [`SECURITY.md`](../SECURITY.md).

## Summary

<!-- Describe what this pull request changes and why, per ../AGENTS.md. -->

## Type of Change

- [ ] Bug fix (non-breaking fix for compilation, mapping, or evaluator parity)
- [ ] New dialect / OCSF field mapping / modifier enhancement
- [ ] Documentation or benchmark update ([`README.md`](../README.md), [`README.ar.md`](../README.ar.md), [`docs/`](../docs/))
- [ ] Build, CI, or dependency maintenance

## Pre-Merge Verification Checklist

Verify all standing checks from [`AGENTS.md`](../AGENTS.md) sequentially before requesting review:

- [ ] `pnpm install --frozen-lockfile --ignore-scripts`
- [ ] `pnpm verify:gates` (`SPDX`, license, boundary, link, TOC, and hygiene checks)
- [ ] `pnpm typecheck` (`tsconfig.json` and `tsconfig.test.json`)
- [ ] `pnpm build`
- [ ] `pnpm lint:file-sizes` (file size limits, 0-cycle Tarjan DAG, and `.d.ts` hygiene)
- [ ] `pnpm test` (`node:test` suite under offline WAN-egress guard, `0.0 B` network calls)
- [ ] `pnpm lint:boundary` (`0` commercial or restricted artifacts in core)
- [ ] `node dist/src/core/cli-bin.js demo --json` (`ok: true`, `offline: true`, `wanEgressBytes: 0`)
- [ ] `pnpm bench:verify` (sealed offline benchmark digests)
- [ ] `pnpm examples:verify` (TypeScript examples typecheck and execution)
- [ ] `pnpm pack:release` (deterministic `.tgz`, offline 5-subpath NodeNext/Bundler consumer smokes)

## Security, Privacy & Brand Compliance

- [ ] **Saudi PDPL Article 29 Synthetic Data:** All added or modified test fixtures, examples, rules, and logs are 100% synthetic and anonymized (`0` real hostnames, user PII, credentials, or secrets).
- [ ] **Safety Invariants Preserved:** Strictly `?`-parameterized SQL, scriptless OpenSearch DSL, ReDoS bounds, fail-closed unmapped-field checks, and symlink isolation remain intact ([`SECURITY.md`](../SECURITY.md)).
- [ ] **Brand Naming Compliance:** All `8` canonical marks (`J-Tech`, `J-Sigma`, `J-TaaC`, `J-Decision`, `J-Airlock`, `J-Agent`, `J-Star`, and `J-Cyber`) are written in English Latin letters per [`TRADEMARKS.md`](../TRADEMARKS.md).
- [ ] **Documentation Hygiene:** [`README.md`](../README.md), [`README.ar.md`](../README.ar.md), and [`docs/`](../docs/) (including clickable TOCs) are updated if public APIs, CLI flags, or metrics changed.
