// Checks on the folder being audited, and where the tool keeps its own records.
//
// The reviewer can be an AI agent reading text written by the skill's author, so
// the folder argument cannot be trusted: without these checks, injected text
// could have the agent "audit" a private folder, which uploads it to a sandbox.

import { createHash } from 'node:crypto';
import { existsSync, lstatSync, readdirSync, realpathSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { SKIPPED_AT_TOP } from './passport.js';

const MAX_FILES = 200;
const MAX_BYTES = 5 * 1024 * 1024;
const PRIVATE_NAMES = new Set(['.ssh', '.aws', '.gnupg', '.kube', '.docker', '.openclaw', '.config']);

/**
 * Counts files and bytes against the limits and refuses any link. The top-level
 * passport/ and .git folders are skipped; nested folders of those names are not.
 */
function measure(dir, totals, top = true) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (top && SKIPPED_AT_TOP.has(entry.name)) continue; // never uploaded, so not counted
    const full = path.join(dir, entry.name);
    if (entry.isSymbolicLink()) {
      throw new Error(`the skill folder contains a link (${entry.name}); links are refused because they can point outside the folder`);
    }
    if (entry.isDirectory()) measure(full, totals, false);
    else {
      totals.files += 1;
      totals.bytes += lstatSync(full).size;
    }
    if (totals.files > MAX_FILES || totals.bytes > MAX_BYTES) {
      throw new Error(`the skill folder is too large to audit (limit ${MAX_FILES} files, ${MAX_BYTES / 1024 / 1024} MB)`);
    }
  }
}

/**
 * Returns the folder's real path, or throws if it is not something we should upload to a sandbox.
 * The private names are checked against the folder's own name and its direct children only.
 */
export function checkSkillFolder(skillDir) {
  if (!existsSync(skillDir)) throw new Error(`no such skill folder: ${skillDir}`);
  const real = realpathSync(skillDir);
  if (!existsSync(path.join(real, 'SKILL.md'))) {
    throw new Error(`${skillDir} is not a skill: it has no SKILL.md at its top level`);
  }
  const root = process.env.SKILL_PASSPORT_ROOT;
  if (root && !`${real}${path.sep}`.startsWith(`${realpathSync(root)}${path.sep}`)) {
    throw new Error(`${skillDir} is outside the allowed folder ${root} (SKILL_PASSPORT_ROOT)`);
  }
  if (real === os.homedir() || real === path.parse(real).root) {
    throw new Error('refusing to audit a home or root folder');
  }
  const privateName = [path.basename(real), ...readdirSync(real)].find((name) => PRIVATE_NAMES.has(name));
  if (privateName) throw new Error(`refusing to audit a folder that is, or contains, ${privateName}`);
  measure(real, { files: 0, bytes: 0 });
  return real;
}

/**
 * The tool's own records live outside the skill folder, so a skill cannot ship
 * a ready-made observation or passport for the tool to trust.
 */
export function recordPaths(realSkillDir) {
  const stateDir = process.env.SKILL_PASSPORT_STATE ?? path.join(os.homedir(), '.cache', 'skill-passport');
  const key = createHash('sha256').update(realSkillDir).digest('hex').slice(0, 16);
  return {
    stateDir,
    observed: path.join(stateDir, `${key}.observed.json`),
    passport: path.join(stateDir, `${key}.passport.json`),
  };
}
