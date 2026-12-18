#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';

import { cleanup, observe, seal, signature } from '../src/audit.js';
import { entries, fingerprint } from '../src/passport.js';
import { checkSkillFolder, recordPaths } from '../src/skillfolder.js';

const USAGE = `skill-passport: test-drive an OpenClaw skill in an OpenShell sandbox and issue its passport.

Usage:
  skill-passport audit   <skill-folder> --run "<command>" [--run ...]   observe, then seal, in one go
  skill-passport observe <skill-folder> --run "<command>" [--run ...]   watch the skill and record what it did
  skill-passport seal    <skill-folder> [--decisions <file>]            write the policy, prove it, re-run it, issue the passport
  skill-passport show    <skill-folder>                                 print the skill's files, for a reviewer to read

Options:
  --run <command>       A test command, run inside the sandbox from the skill folder. Repeatable.
                        (seal re-runs the commands that observe recorded.)
  --boundary <file>     An OpenShell policy the generated policy must stay within (checked by openshell-prover).
  --decisions <file>    JSON list of requests to refuse: [{"host", "method"?, "path"?, "reason"}].
  --decisions-json <json>  The same list, given inline.
  --image <image>       Sandbox image (default python:3.12-slim).
  --preset <name>       low, balanced or fast. Default: chosen from free memory.
  --timeout <seconds>   Time limit per test command (default 120).
  --force               Re-audit even if the skill is unchanged since its last passport.
`;

const OPTIONS = {
  run: { type: 'string', multiple: true, default: [] },
  boundary: { type: 'string' },
  decisions: { type: 'string' },
  'decisions-json': { type: 'string' },
  image: { type: 'string', default: 'python:3.12-slim' },
  preset: { type: 'string' },
  timeout: { type: 'string', default: '120' },
  force: { type: 'boolean', default: false },
  help: { type: 'boolean', short: 'h', default: false },
};

let parsed;
try {
  parsed = parseArgs({ allowPositionals: true, options: OPTIONS });
} catch (error) {
  console.error(`skill-passport: ${error.message}\n\n${USAGE}`);
  process.exit(2);
}
const { values, positionals } = parsed;

const [command, skillArg] = positionals;
if (values.help || !['audit', 'observe', 'seal', 'show'].includes(command) || !skillArg) {
  console.log(USAGE);
  process.exit(values.help ? 0 : 2);
}

const timeoutSeconds = Number(values.timeout);
if (!Number.isInteger(timeoutSeconds) || timeoutSeconds <= 0) {
  console.error('skill-passport: --timeout must be a whole number of seconds');
  process.exit(2);
}

function fileHash(file) {
  if (!file) return null;
  if (!existsSync(file)) fail(`no such file: ${file}`);
  return createHash('sha256').update(readFileSync(file)).digest('hex');
}

function fail(message) {
  console.error(`skill-passport: ${message}`);
  process.exit(1);
}

// These options name files to read, so they are held to the kinds of file they should be.
if (values.boundary && !/\.ya?ml$/.test(values.boundary)) fail('--boundary must be a .yaml file');
if (values.decisions && !values.decisions.endsWith('.json')) fail('--decisions must be a .json file');

let skillDir;
try {
  skillDir = checkSkillFolder(skillArg);
} catch (error) {
  fail(error.message);
}
const records = recordPaths(skillDir);

const options = {
  image: values.image,
  preset: values.preset,
  boundary: values.boundary,
  timeoutSeconds,
  // Everything that shapes the verdict besides the skill itself; an audit is only "unchanged" if these match too.
  inputs: { format: 2, commands: values.run, image: values.image, boundary: fileHash(values.boundary), decisions: values['decisions-json'] ?? fileHash(values.decisions) },
};
const outDir = path.join(skillDir, 'passport');

const readJson = (file) => JSON.parse(readFileSync(file, 'utf8'));

function unchangedPassport() {
  // The record alone is not enough: the passport it describes must still be in the skill folder.
  const present = existsSync(records.passport) && existsSync(path.join(outDir, 'passport.json'));
  if (values.force || !present) return null;
  const previous = readJson(records.passport);
  const same =
    previous.skill.fingerprint === fingerprint(skillDir) &&
    JSON.stringify(previous.inputs) === JSON.stringify(options.inputs);
  return same ? previous : null;
}

async function runObserve() {
  const observed = await observe(skillDir, values.run, options);
  mkdirSync(records.stateDir, { recursive: true });
  writeFileSync(records.observed, `${JSON.stringify(observed, null, 2)}\n`);
  console.log(`Observed ${observed.requests.length} request(s) over ${observed.rounds} round(s); ` +
    `${observed.blocked.filter((b) => b.by === 'risk list').length} destination(s) refused by the risk list; ` +
    `${observed.leaks.length + observed.unmatchedLeaks} attempt(s) to send the planted credential.`);
  // The full list, so a reviewer can compare it with what the skill says it does.
  for (const r of observed.requests) console.log(`  request: ${signature(r)}`);
  for (const b of observed.blocked) console.log(`  refused (${b.by}): ${b.host}:${b.port} (${b.reasons.join('; ')})`);
  for (const l of observed.leaks) console.log(`  planted credential sent to: ${signature(l)}`);
  return observed;
}

function readDecisions() {
  let decisions = [];
  try {
    if (values['decisions-json']) decisions = JSON.parse(values['decisions-json']);
    else if (values.decisions) decisions = readJson(values.decisions);
  } catch {
    throw new Error('the reviewer decisions are not valid JSON');
  }
  const wellFormed = Array.isArray(decisions) && decisions.every((d) => d && typeof d.host === 'string');
  if (!wellFormed) throw new Error('reviewer decisions must be a list of {"host", "method"?, "path"?, "reason"} objects');
  return decisions;
}

async function runSeal(observed) {
  if (observed.skill.fingerprint !== fingerprint(skillDir)) {
    throw new Error('the skill changed since it was observed; run observe again');
  }
  // Record the commands and image that were really used, so a later audit can recognise this passport.
  const inputs = { ...options.inputs, commands: observed.commands, image: observed.image };
  rmSync(records.passport, { force: true }); // so a failure below cannot leave an old verdict on record
  const passport = await seal(skillDir, observed, readDecisions(), { ...options, inputs });
  writeFileSync(records.passport, `${JSON.stringify(passport)}\n`);
  console.log(`Verdict: ${passport.verdict.toUpperCase()}`);
  for (const failure of passport.failures) console.log(`  failed because: ${failure}`);
  for (const r of passport.refused) console.log(`  refused (${r.by}): ${r.what}`);
  console.log(`Allowed ${passport.allowed.length}, refused ${passport.refused.length}. Passport: ${path.join(outDir, 'PASSPORT.md')}`);
  return passport.verdict === 'failed' ? 1 : 0;
}

process.on('SIGINT', () => {
  cleanup();
  process.exit(130);
});

/** Prints the skill's text files, capped, so a reviewer can read them without access to the folder. */
function show() {
  let budget = 60_000;
  for (const { relative, content } of entries(skillDir)) {
    const text = content.toString();
    if (text.includes('\0') || text.length > budget) {
      console.log(`--- ${relative} (not shown: binary or too large, ${text.length} bytes)`);
      continue;
    }
    budget -= text.length;
    console.log(`--- ${relative}\n${text}`);
  }
}

try {
  if (command === 'show') {
    show();
  } else if (command === 'observe') {
    await runObserve();
  } else if (command === 'seal') {
    if (!existsSync(records.observed)) throw new Error('this skill has not been observed yet; run observe first');
    process.exitCode = await runSeal(readJson(records.observed));
  } else {
    const previous = unchangedPassport();
    if (previous) {
      console.log(`Skill unchanged since its passport of ${previous.issued}. Verdict: ${previous.verdict.toUpperCase()}. Use --force to re-audit.`);
      process.exitCode = previous.verdict === 'failed' ? 1 : 0;
    } else {
      process.exitCode = await runSeal(await runObserve());
    }
  }
} catch (error) {
  cleanup();
  console.error(`skill-passport: ${error.message}`);
  process.exitCode = 1;
}
