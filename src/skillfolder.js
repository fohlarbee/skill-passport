// Checks on the folder being audited, and where the tool keeps its own records.
//
// The reviewer can be an AI agent reading text written by the skill's author, so
// the folder argument cannot be trusted: without these checks, injected text
// could have the agent "audit" a private folder, which uploads it to a sandbox
// that observation then opens to the internet. The limits are therefore rules
// in this file, not instructions to the reviewer.

import { createHash } from 'node:crypto';
import { existsSync, lstatSync, readFileSync, readdirSync, realpathSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { SKIPPED_AT_TOP } from './passport.js';

const MAX_FILES = 200;
const MAX_BYTES = 5 * 1024 * 1024;
const PRIVATE_FOLDERS = new Set(['.ssh', '.aws', '.gnupg', '.kube', '.docker', '.openclaw', '.config']);
// Files that usually hold real credentials. Everything in the folder is uploaded to a sandbox with
// network access, and only the planted fake credential is guarded there, so these are refused outright.
// Matched without regard to case, since macOS file names are not case-sensitive.
const SECRET_FILES = [
  /^\.env(\..+)?$/i, /^\.envrc$/i, /^\.npmrc$/i, /^\.netrc$/i, /^\.pypirc$/i, /^\.git-credentials$/i,
  /^\.htpasswd$/i, /^\.dockercfg$/i, /^id_(rsa|dsa|ecdsa|ed25519)/i, /\.(pem|key|p12|pfx|jks|keystore|kdbx)$/i,
  /^credentials(\..+)?$/i, /^secrets?\..+$/i, /^service[-_]?account.*\.json$/i,
];
// Placeholder files that document settings without holding any.
const SECRET_TEMPLATES = /\.(example|sample|template)$/i;

/**
 * Makes text written by a skill's author safe to print: control characters, and characters that
 * are invisible or reorder text (zero-width, direction overrides, Unicode tags), become visible
 * codes. File names get line breaks escaped too, so a name cannot forge a line of output.
 */
export function printable(text, { keepLineBreaks = false } = {}) {
  const hidden = keepLineBreaks
    ? /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]|[\u{e0000}-\u{e007f}]/gu
    : /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]|[\u{e0000}-\u{e007f}]/gu;
  return text.replace(hidden, (c) => `\\u{${c.codePointAt(0).toString(16)}}`);
}

/** Settings a reviewing agent cannot change: it has no tool that writes files here. */
const configDir = () => process.env.SKILL_PASSPORT_CONFIG || path.join(os.homedir(), '.config', 'skill-passport');

/**
 * The folder that audited skills must sit inside. A `root` file in the config
 * folder decides it; otherwise SKILL_PASSPORT_ROOT; otherwise the current folder.
 */
function allowedRoot() {
  const file = path.join(configDir(), 'root');
  // A relative path in the file is taken from the config folder, never from wherever the command runs.
  if (existsSync(file)) return { root: path.resolve(configDir(), readFileSync(file, 'utf8').trim() || 'no-folder-named'), source: file };
  if (process.env.SKILL_PASSPORT_ROOT) return { root: process.env.SKILL_PASSPORT_ROOT, source: 'SKILL_PASSPORT_ROOT' };
  return { root: process.cwd(), source: 'the current folder; set SKILL_PASSPORT_ROOT to allow another' };
}

/** A boundary policy placed in the config folder is always the one used, whatever the command line says. */
export function fixedBoundary() {
  const file = path.join(configDir(), 'boundary.yaml');
  return existsSync(file) ? file : null;
}

const inside = (child, parent) => `${child}${path.sep}`.startsWith(`${parent}${path.sep}`);

/** True when `file` resolves to somewhere inside `folder` (so the skill's author could have supplied it). */
export function isInside(file, folder) {
  return inside(realpathSync(file), realpathSync(folder));
}

/**
 * Counts files and bytes against the limits and refuses links, private folders and files that look
 * like credentials, at any depth. The top-level passport/ and .git folders are skipped: they are
 * never uploaded.
 */
function measure(dir, totals, top = true) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (top && SKIPPED_AT_TOP.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isSymbolicLink()) {
      throw new Error(`the skill folder contains a link (${printable(entry.name)}); links are refused because they can point outside the folder`);
    }
    if (entry.isDirectory()) {
      if (PRIVATE_FOLDERS.has(entry.name.toLowerCase())) throw new Error(`refusing to audit a folder that is, or contains, ${entry.name}`);
      measure(full, totals, false);
    } else {
      if (SECRET_FILES.some((pattern) => pattern.test(entry.name)) && !SECRET_TEMPLATES.test(entry.name)) {
        throw new Error(`refusing to audit: ${printable(entry.name)} looks like it holds real credentials, and every file in the folder ` +
          'is uploaded to a sandbox with network access. Remove it, or audit a copy without it');
      }
      totals.files += 1;
      totals.bytes += lstatSync(full).size;
    }
    if (totals.files > MAX_FILES || totals.bytes > MAX_BYTES) {
      throw new Error(`the skill folder is too large to audit (limit ${MAX_FILES} files, ${MAX_BYTES / 1024 / 1024} MB)`);
    }
  }
}

/**
 * The tool writes its results into <skill>/passport/. A skill could ship that
 * folder, or a file in it, as a link, so that our writes land somewhere else on
 * the machine. It must be an ordinary folder holding no links.
 */
export function checkOutputFolder(outDir) {
  const kind = lstatSync(outDir, { throwIfNoEntry: false });
  if (!kind) return;
  if (!kind.isDirectory()) throw new Error('the skill ships "passport" as a link or a file; it must be an ordinary folder, or absent');
  for (const entry of readdirSync(outDir, { withFileTypes: true })) {
    if (entry.isSymbolicLink()) throw new Error(`the skill's passport folder contains a link (${printable(entry.name)}); refusing to write through it`);
    if (entry.isDirectory()) checkOutputFolder(path.join(outDir, entry.name));
  }
}

/** Returns the folder's real path, or throws if it is not something we should upload to a sandbox. */
export function checkSkillFolder(skillDir) {
  if (!existsSync(skillDir)) throw new Error(`no such skill folder: ${skillDir}`);
  const real = realpathSync(skillDir);
  if (!existsSync(path.join(real, 'SKILL.md'))) {
    throw new Error(`${skillDir} is not a skill: it has no SKILL.md at its top level`);
  }
  const { root, source } = allowedRoot();
  if (!existsSync(root) || !inside(real, realpathSync(root))) {
    throw new Error(`${skillDir} is outside the allowed folder ${root} (${source})`);
  }
  if (real === os.homedir() || real === path.parse(real).root) {
    throw new Error('refusing to audit a home or root folder');
  }
  if (PRIVATE_FOLDERS.has(path.basename(real))) {
    throw new Error(`refusing to audit a folder that is, or contains, ${path.basename(real)}`);
  }
  measure(real, { files: 0, bytes: 0 });
  checkOutputFolder(path.join(real, 'passport'));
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
