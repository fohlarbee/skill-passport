// Thin wrappers around the `openshell` and `openshell-prover` command-line tools.

import { spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';

function run(command, args, { timeoutMs = 60_000 } = {}) {
  const result = spawnSync(command, args, {
    encoding: 'utf8', timeout: timeoutMs, stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 256 * 1024 * 1024,
  });
  if (result.error?.code === 'ENOENT') {
    throw new Error(`"${command}" is not installed or not on PATH`);
  }
  if (result.error && result.error.code !== 'ETIMEDOUT') {
    throw new Error(`${command} could not be run: ${result.error.message}`);
  }
  return {
    code: result.status ?? (result.error?.code === 'ETIMEDOUT' ? 124 : 1),
    output: `${result.stdout ?? ''}${result.stderr ?? ''}`,
  };
}

function mustRun(command, args, options) {
  const result = run(command, args, options);
  if (result.code !== 0) {
    throw new Error(`${command} ${args.slice(0, 3).join(' ')} failed:\n${result.output.trim()}`);
  }
  return result.output;
}

export function gatewayConnected() {
  return /Status:\s+Connected/.test(run('openshell', ['status']).output);
}

export function version() {
  return mustRun('openshell', ['--version']).trim();
}

function phase(name) {
  const line = run('openshell', ['sandbox', 'list']).output.split('\n').find((l) => l.startsWith(`${name} `));
  return line?.trim().split(/\s+/).at(-1);
}

export const BAIT = 'skill-passport-bait';

/**
 * Registers the bait once: a fake credential tied to a host that does not exist.
 * A sandbox it is attached to holds only a placeholder for it, and OpenShell
 * refuses any request that carries that placeholder anywhere else.
 * An existing provider is kept as it is; the profile is imported only if missing.
 */
export function ensureBait(profilePath) {
  if (run('openshell', ['provider', 'get', BAIT]).code === 0) return;
  if (run('openshell', ['profile', 'describe', BAIT]).code !== 0) {
    mustRun('openshell', ['profile', 'import', '--file', profilePath]);
  }
  mustRun('openshell', ['provider', 'create', '--name', BAIT, '--type', BAIT, '--credential', `API_KEY=bait-${randomBytes(12).toString('hex')}`]);
}

export async function createSandbox(name, { image, policyPath, cpu, memory }) {
  mustRun('openshell', [
    'sandbox', 'create', '--name', name, '--from', image, '--policy', policyPath, '--provider', BAIT,
    '--cpu', String(cpu), '--memory', memory, '--no-auto-providers', '--detach',
  ], { timeoutMs: 300_000 });
  for (let i = 0; i < 120; i++) {
    const current = phase(name);
    if (current === 'Ready') return;
    if (current === 'Error') throw new Error(`sandbox ${name} failed to start`);
    await sleep(500);
  }
  throw new Error(`sandbox ${name} was not ready after 60 seconds`);
}

export function upload(name, localPath, destination) {
  mustRun('openshell', ['sandbox', 'upload', '--no-git-ignore', name, localPath, destination]);
}

/**
 * Runs a shell command inside the sandbox and returns its exit code and output.
 * In our tests a command that hit the sandbox's memory limit ended with code 137.
 * A command that outlasts our own time limit is reported as code 124.
 */
export function exec(name, command, { workdir, timeoutSeconds }) {
  return run('openshell', [
    'sandbox', 'exec', name, '--workdir', workdir, '--timeout', String(timeoutSeconds), '--no-tty',
    '--', 'sh', '-c', command,
  ], { timeoutMs: (timeoutSeconds + 15) * 1000 });
}

const MAX_LOG_LINES = 100_000;

/**
 * Log lines reach the gateway a few seconds late. The log is taken as complete
 * once it shows at least as many ended processes as commands we ran and has
 * not changed across two intervals in a row (three matching fetches).
 * An incomplete log would hide requests, so a log that never settles, or that
 * is as long as the most we ask for, is an error rather than a partial record.
 */
export async function logs(name, commandsRun) {
  const fetch = () => mustRun('openshell', ['logs', name, '-n', String(MAX_LOG_LINES), '--source', 'sandbox']);
  let previous = fetch();
  let unchanged = 0;
  for (let i = 0; i < 30; i++) {
    await sleep(1500);
    const current = fetch();
    const ended = current.split('PROC:TERMINATE').length - 1;
    unchanged = current === previous ? unchanged + 1 : 0;
    // Two quiet intervals in a row, because lines can arrive a few seconds late.
    if (ended >= commandsRun && unchanged >= 2) {
      if (current.split('\n').length >= MAX_LOG_LINES) {
        throw new Error(`the log of sandbox ${name} is too long to read in full, so its record may be incomplete`);
      }
      return current;
    }
    previous = current;
  }
  throw new Error(`the log of sandbox ${name} did not settle, so its record may be incomplete`);
}

/**
 * Deleting took about five seconds in our tests, so it runs in the background.
 * If the delete cannot be started, that is reported with the command to remove
 * the sandbox by hand. A delete that starts and then fails is not noticed.
 */
export function deleteSandbox(name) {
  const child = spawn('openshell', ['sandbox', 'delete', name], { detached: true, stdio: 'ignore' });
  child.on('error', () => {
    console.error(`skill-passport: could not delete sandbox ${name}; remove it with: openshell sandbox delete ${name}`);
  });
  child.unref();
}

export function lint(policyPath) {
  return run('openshell', ['policy', 'lint', policyPath]);
}

/** Checks a policy stays within a boundary policy. Returns the prover's JSON verdict. */
export function prove(policyPath, boundaryPath) {
  const { output } = run('openshell-prover', ['check', policyPath, '--boundary', boundaryPath, '--output', 'json']);
  try {
    return JSON.parse(output);
  } catch {
    throw new Error(`openshell-prover gave no verdict:\n${output.trim()}`);
  }
}
