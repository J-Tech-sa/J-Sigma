// SPDX-License-Identifier: Apache-2.0
/**
 * CLI Command Dispatcher & Top-Level Structured Error Boundary.
 */

import { SigmaError } from '../errors.js';
import {
  runCompileCommand,
  runExplainCommand,
  runValidateCommand,
} from './cmd-compile-validate-explain.js';
import { runDemoCommand, runDialectsCommand } from './cmd-demo-dialects.js';
import { runEvalCommand, runParityCheckCommand } from './cmd-eval-parity.js';
import {
  CliError,
  type CliResult,
  createFlagReader,
  readCliPackageVersion,
  usageText,
  validateCommandArgs,
} from './types-and-args.js';

const KNOWN_CLI_COMMANDS = new Set<string>([
  'demo',
  'dialects',
  'validate',
  'compile',
  'explain',
  'eval',
  'parity-check',
]);

/**
 * Parses global flags, validates subcommand arguments, and dispatches execution to the matching handler.
 */
export async function dispatchSigmaCli(
  argv: readonly string[],
  stdinText?: string,
): Promise<CliResult> {
  if (argv.length === 0) {
    return { exitCode: 0, stdout: `${usageText()}\n`, stderr: '' };
  }
  const first = argv[0]!;
  if (first === '--help' || first === '-h') {
    if (argv.length > 1) {
      throw new CliError(`ERR_CLI_ARGS: Global flag '${first}' does not accept additional arguments`, 2);
    }
    return { exitCode: 0, stdout: `${usageText()}\n`, stderr: '' };
  }
  if (first === '--version' || first === '-v' || first === '-V') {
    if (argv.length > 1) {
      throw new CliError(`ERR_CLI_ARGS: Global flag '${first}' does not accept additional arguments`, 2);
    }
    return { exitCode: 0, stdout: `${readCliPackageVersion()}\n`, stderr: '' };
  }

  const cmd = first;
  const rest = argv.slice(1);
  if (KNOWN_CLI_COMMANDS.has(cmd) && rest.length === 1 && (rest[0] === '--help' || rest[0] === '-h')) {
    return { exitCode: 0, stdout: `${usageText()}\n`, stderr: '' };
  }

  const asJson = rest.includes('--json');
  const strictRegex = rest.includes('--strict-regex');
  const readFlag = createFlagReader(rest);

  switch (cmd) {
    case 'demo':
      validateCommandArgs('demo', rest);
      return runDemoCommand(asJson);
    case 'dialects':
      validateCommandArgs('dialects', rest);
      return runDialectsCommand(asJson);
    case 'compile':
      validateCommandArgs('compile', rest);
      return runCompileCommand(rest, asJson, strictRegex, readFlag, stdinText);
    case 'eval':
      validateCommandArgs('eval', rest);
      return runEvalCommand(asJson, strictRegex, readFlag);
    case 'validate':
      validateCommandArgs('validate', rest);
      return runValidateCommand(rest, asJson, strictRegex, readFlag);
    case 'explain':
      validateCommandArgs('explain', rest);
      return runExplainCommand(rest, asJson, strictRegex, readFlag, stdinText);
    case 'parity-check':
      validateCommandArgs('parity-check', rest);
      return runParityCheckCommand(asJson, strictRegex, readFlag);
    default:
      return { exitCode: 2, stdout: '', stderr: `ERR_CLI_UNKNOWN_COMMAND: '${cmd}'\n${usageText()}\n` };
  }
}

/**
 * Executes the standalone `j-sigma` CLI dispatcher (`dialects`, `validate`, `compile`,
 * `explain`, `eval`, `parity-check`, `demo`) with structured exit codes and zero side effects.
 */
export async function runSigmaCli(
  argv: readonly string[],
  stdinText?: string,
): Promise<CliResult> {
  try {
    return await dispatchSigmaCli(argv, stdinText);
  } catch (err) {
    if (err instanceof CliError) {
      return { exitCode: err.exitCode, stdout: '', stderr: `${err.message}\n` };
    }
    if (err instanceof SigmaError) {
      return { exitCode: 1, stdout: '', stderr: `${err.message}\n` };
    }
    const msg = err instanceof Error ? err.message : String(err);
    if (
      msg.startsWith('ERR_CLI_') ||
      msg.startsWith('ERR_SIGMA_') ||
      msg.startsWith('ERR_DUCKDB_')
    ) {
      return { exitCode: 1, stdout: '', stderr: `${msg}\n` };
    }
    return { exitCode: 1, stdout: '', stderr: `ERR_CLI_IO: ${msg}\n` };
  }
}
