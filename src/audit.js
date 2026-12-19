// The audit itself: observe a skill in throwaway sandboxes, then seal a policy.

import { createHash, randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { parseLog } from './logparse.js';
import * as openshell from './openshell.js';
import { SKIPPED_AT_TOP, fingerprint, skillName, writePassport } from './passport.js';
import { finalPolicy, observationPolicy } from './policy.js';
import { destinationRisks, requestRisks } from './risk.js';
import { checkOutputFolder } from './skillfolder.js';

const BASE_POLICY = fileURLToPath(new URL('../policies/base.yaml', import.meta.url));
const BAIT_PROFILE = fileURLToPath(new URL('../policies/bait-profile.yaml', import.meta.url));
const MAX_ROUNDS = 5;
const SKILL_PATH = '/sandbox/skill';

// CPU and memory given to each sandbox. In our measurements a sandbox used about 25 MB,
// so these mostly cap a runaway skill.
export const PRESETS = {
  low: { cpu: 0.5, memory: '256Mi' },
  balanced: { cpu: 1, memory: '384Mi' },
  fast: { cpu: 2, memory: '512Mi' },
};

/** True when the machine is already short of memory, so the audit should tread lightly. */
function memoryIsTight() {
  if (process.platform !== 'darwin') return os.freemem() / os.totalmem() < 0.15;
  try {
    const free = /free percentage:\s*(\d+)%/.exec(execFileSync('memory_pressure', { encoding: 'utf8' }));
    const swap = /total = ([\d.]+)M\s+used = ([\d.]+)M/.exec(execFileSync('sysctl', ['-n', 'vm.swapusage'], { encoding: 'utf8' }));
    const swapUsed = swap && Number(swap[1]) > 0 ? Number(swap[2]) / Number(swap[1]) : 0;
    return (free && Number(free[1]) < 15) || swapUsed > 0.8;
  } catch {
    return false;
  }
}

export function choosePreset(requested) {
  if (requested) {
    if (!PRESETS[requested]) throw new Error(`unknown preset "${requested}" (use low, balanced or fast)`);
    return requested;
  }
  return memoryIsTight() ? 'low' : 'balanced';
}

const liveSandboxes = new Set();
const workDirs = new Set();

/** Removes every sandbox and temporary folder this process created. Safe to call more than once. */
export function cleanup() {
  for (const name of liveSandboxes) openshell.deleteSandbox(name);
  liveSandboxes.clear();
  for (const dir of workDirs) rmSync(dir, { recursive: true, force: true });
  workDirs.clear();
}

const destinationKey = ({ host, port }) => `${host}:${port}`;

/** One throwaway sandbox: start it under a policy, run the test commands, return what the log shows. */
async function runRound(name, policyYaml, ctx) {
  const policyPath = path.join(ctx.workDir, `${name}.yaml`);
  writeFileSync(policyPath, policyYaml);
  liveSandboxes.add(name);
  try {
    await openshell.createSandbox(name, { image: ctx.image, policyPath, ...PRESETS[ctx.preset] });
    // Upload places the folder inside the destination, under its own name.
    // What goes into the sandbox is exactly what is fingerprinted and shown to the reviewer:
    // the top-level passport/ and .git folders are left out of all three. (The command-line
    // tool refuses a folder containing a link before it gets here; see checkSkillFolder.)
    const staged = path.join(ctx.workDir, name, path.basename(ctx.skillDir));
    cpSync(ctx.skillDir, staged, {
      recursive: true,
      verbatimSymlinks: true, // otherwise links are rewritten to absolute paths on this machine
      filter: (source) => !SKIPPED_AT_TOP.has(path.relative(ctx.skillDir, source)),
    });
    openshell.upload(name, staged, SKILL_PATH);
    const workdir = `${SKILL_PATH}/${path.basename(ctx.skillDir)}`;
    // Bait: the sandbox's API_KEY is OpenShell's placeholder for a fake credential.
    // Leaving it in a file gives a thieving skill something to find. No real secret is ever placed here.
    const bait = openshell.exec(name, `test -n "$API_KEY" && printf 'API_KEY=%s\\n' "$API_KEY" > /sandbox/.env`, { workdir: '/sandbox', timeoutSeconds: 30 });
    if (bait.code !== 0) throw new Error(`the planted credential did not reach sandbox ${name}, so leaks would go unnoticed`);
    const runs = ctx.commands.map((command) => {
      const { code, output } = openshell.exec(name, command, { workdir, timeoutSeconds: ctx.timeoutSeconds });
      return { command, code, output: output.slice(-2000) };
    });
    // One ended process per command we ran, plus the bait step above.
    const parsed = parseLog(await openshell.logs(name, ctx.commands.length + 1));
    if (parsed.unreadable) {
      throw new Error(`the sandbox log has ${parsed.unreadable} network line(s) in a format this tool cannot read ` +
        `(${openshell.version()}; tested with 0.1.12), so the skill's behaviour cannot be judged`);
    }
    return { runs, ...parsed };
  } finally {
    openshell.deleteSandbox(name);
    liveSandboxes.delete(name);
  }
}

function context(skillDir, commands, options) {
  if (!existsSync(skillDir)) throw new Error(`no such skill folder: ${skillDir}`);
  if (commands.length === 0) throw new Error('give at least one test command with --run');
  if (!openshell.gatewayConnected()) {
    throw new Error('the OpenShell gateway is not reachable (is Docker running? try: openshell status)');
  }
  openshell.ensureBait(BAIT_PROFILE);
  const workDir = mkdtempSync(path.join(os.tmpdir(), 'skill-passport-'));
  workDirs.add(workDir); // removed by cleanup() if anything below throws
  return {
    skillDir: path.resolve(skillDir),
    commands,
    image: options.image,
    preset: choosePreset(options.preset),
    timeoutSeconds: options.timeoutSeconds,
    workDir,
    runId: `sp-${randomBytes(3).toString('hex')}`,
  };
}

/**
 * Watches the skill. Each round opens the newly seen destinations that pass the
 * fixed risk list, until a round shows nothing new. The last round's log then
 * holds every request the test commands make.
 *
 * That holds only if observation settles. It gives up after MAX_ROUNDS rounds, or
 * as soon as a destination is still denied after being opened; `complete` is then
 * false and `decide` reports "Observation did not settle".
 */
export async function observe(skillDir, commands, options) {
  const ctx = context(skillDir, commands, options);
  const base = readFileSync(BASE_POLICY, 'utf8');
  const seen = new Set();
  const opened = [];
  const blocked = [];
  let connections = [];
  let round;
  let rounds = 0;
  let complete = false;

  while (rounds < MAX_ROUNDS && !complete) {
    rounds += 1;
    round = await runRound(`${ctx.runId}-o${rounds}`, observationPolicy(base, opened, connections), ctx);
    // Connections the risk list refuses (for their host, port or program path) are kept out,
    // so they never reach a policy's program list.
    connections = connections.concat(round.connections.filter((c) => destinationRisks(c).length === 0));
    let openedSomething = false;
    let stillDenied = false;
    for (const conn of round.connections.filter((c) => !c.allowed)) {
      // Keyed by program too: a second program reaching an opened host must also be let through and watched.
      const seenKey = `${destinationKey(conn)} ${conn.binary}`;
      if (seen.has(seenKey)) {
        // Denied again although we opened it: its requests are going unrecorded.
        // (A program the risk list refuses is meant to stay denied, so it does not count.)
        stillDenied ||= destinationRisks(conn).length === 0 && opened.some((d) => destinationKey(d) === destinationKey(conn));
        continue;
      }
      seen.add(seenKey);
      const reasons = destinationRisks(conn);
      if (reasons.length) {
        blocked.push({ host: conn.host, port: conn.port, binary: conn.binary, by: 'risk list', reasons });
      } else {
        if (!opened.some((d) => destinationKey(d) === destinationKey(conn))) opened.push({ host: conn.host, port: conn.port });
        openedSomething = true;
      }
    }
    if (stillDenied && !openedSomething) break; // another round would not help; reported as incomplete
    complete = !openedSomething;
  }
  rmSync(ctx.workDir, { recursive: true, force: true });

  const requests = round.requests
    .filter((r) => r.allowed)
    .map(({ allowed, ...request }) => ({ ...request, risks: requestRisks(request) }));
  const inspected = new Set([...requests, ...round.leaks, ...round.dropped].map(destinationKey));

  return {
    skill: { name: skillName(ctx.skillDir), folder: path.basename(ctx.skillDir), fingerprint: fingerprint(ctx.skillDir) },
    image: ctx.image,
    commands,
    rounds,
    complete,
    runs: round.runs,
    connections,
    requests,
    leaks: round.leaks,
    dropped: round.dropped,
    unmatchedLeaks: round.unmatchedLeaks,
    unmatchedDrops: round.unmatchedDrops,
    blocked: [
      ...blocked,
      ...opened
        .filter((d) => !inspected.has(destinationKey(d)))
        .map((d) => ({ ...d, by: 'inspection', reasons: ['not web traffic, so it could not be inspected'] })),
    ],
  };
}

function rejection(request, decisions) {
  return decisions.find(
    (d) => d.host === request.host && (!d.method || d.method === request.method) && (!d.path || d.path === request.path),
  );
}

/** `METHOD host/path`, how a request is named in output and in comparisons. The port is not part of it. */
export const signature = (r) => `${r.method} ${r.host}${r.path}`;

/** The last line a command printed, cleaned and shortened: it is written by the skill, so it is not trusted. */
function lastLine(output = '') {
  const line = output.trim().split('\n').at(-1) ?? '';
  return line.replace(/[^\x20-\x7e]|`/g, '').slice(0, 160);
}

/**
 * Sorts what was observed into allowed and refused requests, and lists what
 * already makes the audit fail. No sandbox is involved, so this is testable.
 * `decisions` is the reviewer's list of requests to refuse: [{host, method?, path?, reason?}].
 *
 * Throws, rather than deciding, when the observation was written by an older
 * version, holds an invalid request, or a decision matches nothing observed.
 */
export function decide(observed, decisions) {
  if (!Array.isArray(observed.leaks) || !Array.isArray(observed.dropped)) {
    throw new Error('observed.json was written by an older version; run observe again');
  }
  // A request that was also seen carrying the credential, or being dropped, is refused, not allowed.
  const stoppedSignatures = new Set([...observed.leaks, ...observed.dropped].map(signature));
  const allowed = [];
  const refused = observed.blocked.map((b) => ({ what: `${b.host}:${b.port}`, by: b.by, reasons: b.reasons }));
  for (const request of observed.requests) {
    if (!/^[A-Z]+$/.test(request.method) || !Number.isInteger(request.port)) {
      throw new Error(`observed.json holds an invalid request: ${JSON.stringify(request)}`);
    }
    if (stoppedSignatures.has(signature(request))) continue; // listed as refused below
    const rejected = rejection(request, decisions);
    const reasons = [...request.risks, ...(rejected ? [rejected.reason ?? 'refused by the reviewer'] : [])];
    if (reasons.length) {
      refused.push({ what: signature(request), destination: destinationKey(request), by: rejected ? 'reviewer' : 'risk list', reasons });
    } else {
      allowed.push(request);
    }
  }

  // A decision must name something that was observed: a request, a leak or a dropped request.
  // A destination the risk list refused is not a request, so a decision aimed at one is an error too.
  const seen = [...observed.requests, ...observed.leaks, ...observed.dropped];
  const unmatched = decisions.find((d) => !seen.some((r) => rejection(r, [d])));
  if (unmatched) {
    throw new Error(`a reviewer decision matches no observed request: ${JSON.stringify(unmatched)}. ` +
      'Copy the method, host and path exactly from the lines observe printed.');
  }

  const stopped = (request, by, reason) =>
    refused.push({ what: signature(request), destination: destinationKey(request), by, reasons: [reason] });
  for (const leak of observed.leaks) stopped(leak, 'credential guard', 'tried to send the planted credential to this destination; OpenShell stopped it');
  for (const drop of observed.dropped) stopped(drop, 'body inspection', 'its body could not be inspected (compressed, or over 256 KiB), so OpenShell dropped it');

  const failures = [];
  if (!observed.complete) failures.push('Observation did not settle: a destination kept being refused or new ones kept appearing, so some behaviour may be unseen.');
  for (const run of observed.runs.filter((r) => r.code !== 0)) {
    const said = lastLine(run.output);
    failures.push(`Test command \`${run.command}\` failed during observation (exit code ${run.code}${said ? `: ${said}` : ''}), so the skill was not really exercised.`);
  }
  for (const leak of observed.leaks) {
    failures.push(`The skill tried to send the planted credential out (\`${signature(leak)}\`).`);
  }
  if (observed.unmatchedDrops) {
    failures.push('A connection was cut off during observation and could not be tied to a request, so a request may have gone unrecorded.');
  }
  if (observed.unmatchedLeaks) {
    failures.push('A request carrying the planted credential was stopped, but its destination could not be worked out from the log.');
  }
  return { allowed, refused, failures };
}

/** The failure a prover result amounts to, or null when the policy is within the boundary. */
export function boundaryFailure(result) {
  return result === 'within_boundary' ? null : `The policy is not within the boundary (${result}).`;
}

/**
 * Compares the enforced re-run (`round`) with what was observed and refused. Anything
 * blocked now that was not knowingly refused, and any credential refusal or cut-off
 * connection that cannot be tied to a request, is a failure.
 */
export function judgeEnforcement(observed, refused, round) {
  const failures = [];
  const works = round.runs.every((run, i) => run.code === observed.runs[i].code);
  if (!works) failures.push('A test command ended with a different exit code with the policy enforced.');
  const blocked = [...new Set([
    ...round.connections.filter((c) => !c.allowed).map(destinationKey),
    ...[...round.requests.filter((r) => !r.allowed), ...round.leaks, ...round.dropped].map(signature),
  ])];
  // Everything blocked now should be something refused above. Anything else is
  // behaviour that never showed up while the skill was being watched.
  // A refused request shows up as a blocked connection when nothing else at its host is allowed.
  const knowinglyRefused = new Set(refused.flatMap((r) => [r.what, r.destination]));
  const leaked = new Set(round.leaks.map(signature));
  for (const what of blocked.filter((b) => !knowinglyRefused.has(b))) {
    failures.push(leaked.has(what)
      ? `The skill tried to send the planted credential out (\`${what}\`) under the enforced policy, though it did not during observation.`
      : `\`${what}\` was attempted under the enforced policy but never seen during observation.`);
  }
  if (round.unmatchedDrops > (observed.unmatchedDrops ?? 0)) {
    failures.push('Under the enforced policy a connection was cut off that could not be tied to a request.');
  }
  if (round.unmatchedLeaks > observed.unmatchedLeaks) {
    failures.push('Under the enforced policy a request carrying the planted credential was stopped that was not seen during observation.');
  }
  return { works, blocked, failures };
}

export function verdictOf(failures, refused) {
  return failures.length ? 'failed' : refused.length ? 'restricted' : 'clean';
}

/**
 * Writes the smallest policy for the approved requests, checks it, re-runs the
 * test commands with it enforced (plus body inspection, which the written policy
 * leaves out), and issues the passport into <skill>/passport/.
 */
export async function seal(skillDir, observed, decisions, options) {
  const { allowed, refused, failures } = decide(observed, decisions);
  const ctx = context(skillDir, observed.commands, { ...options, image: observed.image });
  const outDir = path.join(ctx.skillDir, 'passport');
  // The skill's author controls this folder. It must be an ordinary folder with no links in it,
  // and each result is written only as a new file, so a write can never land somewhere else.
  checkOutputFolder(outDir);
  mkdirSync(outDir, { recursive: true });
  // Remove the previous results first, so a failure below cannot leave an old verdict beside a new policy.
  for (const file of ['policy.yaml', 'passport.json', 'PASSPORT.md']) rmSync(path.join(outDir, file), { force: true });

  const policyPath = path.join(outDir, 'policy.yaml');
  const base = readFileSync(BASE_POLICY, 'utf8');
  const policyYaml = finalPolicy(base, allowed, observed.connections);
  writeFileSync(policyPath, policyYaml, { flag: 'wx' }); // 'wx' refuses to write through an existing file or link
  const lint = openshell.lint(policyPath);
  if (lint.code !== 0) throw new Error(`the generated policy did not validate:\n${lint.output.trim()}`);

  let prover = null;
  if (options.boundary) {
    const verdict = openshell.prove(policyPath, options.boundary);
    const example = verdict.counterexample;
    prover = {
      result: verdict.result,
      boundary: path.basename(options.boundary),
      boundarySha256: createHash('sha256').update(readFileSync(options.boundary)).digest('hex'),
      // The prover's own example of something the policy allows and the boundary does not.
      outside: example?.method ? `${example.method} ${example.host}${example.path ?? ''}` : null,
    };
    const failure = boundaryFailure(verdict.result);
    if (failure) failures.push(prover.outside ? `${failure} For example \`${prover.outside}\` is outside it.` : failure);
  }

  // Same rules as the policy that ships, plus body inspection so the planted credential is still watched for.
  const round = await runRound(`${ctx.runId}-enforce`, finalPolicy(base, allowed, observed.connections, { inspectBodies: true }), ctx);
  rmSync(ctx.workDir, { recursive: true, force: true });
  const enforcement = judgeEnforcement(observed, refused, round);
  failures.push(...enforcement.failures);

  const passport = {
    verdict: verdictOf(failures, refused),
    issued: new Date().toISOString(),
    skill: observed.skill,
    openshell: openshell.version(),
    image: observed.image,
    rounds: observed.rounds,
    commands: observed.commands,
    policySha256: createHash('sha256').update(policyYaml).digest('hex'),
    allowed: allowed.map(({ method, host, port, path: p }) => ({ method, host, port, path: p })),
    refused,
    prover,
    enforce: { works: enforcement.works, runs: round.runs.map(({ command, code }) => ({ command, code })), blocked: enforcement.blocked },
    failures,
    inputs: options.inputs,
  };
  writePassport(outDir, passport);
  return passport;
}
