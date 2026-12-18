#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
/**
 * Executable CLI entrypoint for `@j-tech-sa/sigma` (`j-sigma`).
 */

import { runSigmaCli } from './cli.js';

runSigmaCli(process.argv.slice(2))
  .then((res) => {
    if (res.stdout) process.stdout.write(res.stdout);
    if (res.stderr) process.stderr.write(res.stderr);
    process.exitCode = res.exitCode;
  })
  .catch((err: unknown) => {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`ERR_CLI_IO: ${msg}\n`);
    process.exitCode = 1;
  });
