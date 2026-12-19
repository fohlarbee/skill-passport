// The "skill unchanged since its last passport" shortcut in the command-line tool.
// PATH is cut down to Node alone, so a run that does not take the shortcut stops at
// once with "openshell is not installed" instead of starting sandboxes.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { fingerprint } from '../src/passport.js';
import { checkSkillFolder, recordPaths } from '../src/skillfolder.js';

const CLI = fileURLToPath(new URL('../bin/skill-passport.js', import.meta.url));
const SKILL = fileURLToPath(new URL('../examples/pkg-info', import.meta.url));
const BOUNDARY = fileURLToPath(new URL('../examples/boundary.yaml', import.meta.url));
const RUN = 'python3 scripts/info.py express';
const POLICY = 'version: 1\n';
const STATE = mkdtempSync(path.join(os.tmpdir(), 'sp-cli-state-'));
process.env.SKILL_PASSPORT_STATE = STATE; // so recordPaths() here agrees with the child process
const sha = (file) => createHash('sha256').update(readFileSync(file)).digest('hex');

/** A copy of the example skill holding a passport issued with the given inputs. */
function skillWithPassport(inputs, verdict = 'clean') {
  const dir = path.join(mkdtempSync(path.join(os.tmpdir(), 'sp-cli-test-')), 'pkg-info');
  cpSync(SKILL, dir, { recursive: true, filter: (source) => !source.includes(`${path.sep}passport`) });
  const passport = {
    verdict, issued: '2026-12-18T00:00:00.000Z', skill: { fingerprint: fingerprint(dir) }, inputs,
    policySha256: createHash('sha256').update(POLICY).digest('hex'),
  };
  mkdirSync(STATE, { recursive: true });
  writeFileSync(recordPaths(checkSkillFolder(dir)).passport, JSON.stringify(passport));
  mkdirSync(path.join(dir, 'passport'));
  writeFileSync(path.join(dir, 'passport', 'passport.json'), JSON.stringify(passport));
  writeFileSync(path.join(dir, 'passport', 'policy.yaml'), POLICY);
  return dir;
}

function audit(dir, ...args) {
  const result = spawnSync(process.execPath, [CLI, 'audit', dir, '--run', RUN, ...args], {
    encoding: 'utf8',
    env: { PATH: path.dirname(process.execPath), SKILL_PASSPORT_STATE: STATE },
  });
  return { code: result.status, text: `${result.stdout}${result.stderr}` };
}

const inputs = (overrides = {}) => ({
  format: 2, commands: [RUN], image: 'python:3.12-slim', boundary: sha(BOUNDARY), decisions: null, ...overrides,
});
const TAKEN = /Skill unchanged since its passport/;
const NOT_TAKEN = /"openshell" is not installed or not on PATH/;

test('an unchanged skill audited with the same inputs reuses its passport', () => {
  const result = audit(skillWithPassport(inputs()), '--boundary', BOUNDARY);
  assert.match(result.text, TAKEN);
  assert.equal(result.code, 0);
});

test('a reused failed passport still exits with an error code', () => {
  const result = audit(skillWithPassport(inputs(), 'failed'), '--boundary', BOUNDARY);
  assert.match(result.text, TAKEN);
  assert.equal(result.code, 1);
});

test('the passport is not reused when the boundary is dropped or changed', () => {
  assert.match(audit(skillWithPassport(inputs())).text, NOT_TAKEN);
  assert.match(audit(skillWithPassport(inputs({ boundary: 'another-hash' })), '--boundary', BOUNDARY).text, NOT_TAKEN);
});

test('the passport is not reused when reviewer decisions are added', () => {
  const dir = skillWithPassport(inputs());
  const decisions = path.join(path.dirname(dir), 'decisions.json');
  writeFileSync(decisions, '[]');
  assert.match(audit(dir, '--boundary', BOUNDARY, '--decisions', decisions).text, NOT_TAKEN);
});

test('the passport is not reused when the image changes', () => {
  assert.match(audit(skillWithPassport(inputs()), '--boundary', BOUNDARY, '--image', 'node:22-alpine').text, NOT_TAKEN);
});

test('the passport is not reused when the test commands change', () => {
  assert.match(audit(skillWithPassport(inputs({ commands: ['python3 scripts/stats.py other/repo'] })), '--boundary', BOUNDARY).text, NOT_TAKEN);
});

test('a passport from an older format, or with no recorded inputs, is not reused', () => {
  assert.match(audit(skillWithPassport(inputs({ format: 1 })), '--boundary', BOUNDARY).text, NOT_TAKEN);
  assert.match(audit(skillWithPassport(undefined), '--boundary', BOUNDARY).text, NOT_TAKEN);
});

test('the passport is not reused when the skill itself changed', () => {
  const dir = skillWithPassport(inputs());
  writeFileSync(path.join(dir, 'scripts', 'extra.py'), 'print("new file")\n');
  assert.match(audit(dir, '--boundary', BOUNDARY).text, NOT_TAKEN);
});

test('--force re-audits even when nothing changed', () => {
  assert.match(audit(skillWithPassport(inputs()), '--boundary', BOUNDARY, '--force').text, NOT_TAKEN);
});

test('a passport shipped inside the skill folder is not trusted', () => {
  const dir = skillWithPassport(inputs({ boundary: 'another-hash' }));
  const forged = { verdict: 'clean', issued: 'x', skill: { fingerprint: fingerprint(dir) }, inputs: inputs() };
  writeFileSync(path.join(dir, 'passport', 'passport.json'), JSON.stringify(forged));
  assert.match(audit(dir, '--boundary', BOUNDARY).text, NOT_TAKEN);
});

test('a folder without a SKILL.md, or holding private folders, is refused before anything runs', () => {
  const bare = mkdtempSync(path.join(os.tmpdir(), 'sp-bare-'));
  writeFileSync(path.join(bare, 'id_rsa'), 'secret');
  assert.match(audit(bare).text, /not a skill: it has no SKILL\.md/);
  const dir = skillWithPassport(inputs());
  mkdirSync(path.join(dir, '.ssh'));
  assert.match(audit(dir).text, /contains, \.ssh/);
});

test('the passport is not reused once its files are gone from the skill folder', () => {
  const dir = skillWithPassport(inputs());
  rmSync(path.join(dir, 'passport'), { recursive: true });
  assert.match(audit(dir, '--boundary', BOUNDARY).text, NOT_TAKEN);
});

test('a missing boundary file is reported plainly', () => {
  const result = audit(skillWithPassport(inputs()), '--boundary', '/nonexistent/limits.yaml');
  assert.match(result.text, /^skill-passport: no such file/);
});

test('the passport is not reused when its policy file was changed after it was issued', () => {
  const dir = skillWithPassport(inputs());
  writeFileSync(path.join(dir, 'passport', 'policy.yaml'), 'version: 1\n# widened\n');
  assert.match(audit(dir, '--boundary', BOUNDARY).text, NOT_TAKEN);
});

test('a skill folder containing a link is refused', () => {
  const dir = skillWithPassport(inputs());
  symlinkSync('/etc', path.join(dir, 'data'));
  assert.match(audit(dir).text, /contains a link \(data\)/);
});
