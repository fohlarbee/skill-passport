// The passport: a fingerprint of the skill plus what was tested, allowed and refused.

import { createHash } from 'node:crypto';
import { readFileSync, readdirSync, readlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';

// Left out at the top level only, from the fingerprint, from `show` and from the copy sent to
// the sandbox: our own output folder and git's metadata. Nested folders of those names count.
export const SKIPPED_AT_TOP = new Set(['.git', 'passport']);

/** Every file and link under the folder, with a link's content being its target. */
export function entries(dir, prefix = '') {
  return readdirSync(dir, { withFileTypes: true })
    .filter((entry) => prefix !== '' || !SKIPPED_AT_TOP.has(entry.name))
    .flatMap((entry) => {
      const relative = path.join(prefix, entry.name);
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) return entries(full, relative);
      const link = entry.isSymbolicLink();
      return [{ relative, link, content: link ? readlinkSync(full) : readFileSync(full) }];
    });
}

/**
 * SHA-256 over every entry's kind (file or link), path and contents, in path order.
 * Each entry is framed by its kind and lengths, so different file sets cannot hash alike.
 */
export function fingerprint(skillDir) {
  const hash = createHash('sha256');
  for (const { relative, link, content } of entries(skillDir).sort((a, b) => (a.relative < b.relative ? -1 : 1))) {
    // Kind and lengths first, so a link cannot pass for a file, nor one file's contents for the start of another.
    hash.update(`${link ? 'L' : 'F'}${Buffer.byteLength(relative)}:${Buffer.byteLength(content)}:`).update(relative).update(content);
  }
  return hash.digest('hex');
}

export function skillName(skillDir) {
  try {
    // Only the frontmatter counts, and the name is cleaned: it is written by the skill's author.
    const frontmatter = /^---\n([\s\S]*?)\n---/.exec(readFileSync(path.join(skillDir, 'SKILL.md'), 'utf8'));
    const name = /^name:\s*(.+)$/m.exec(frontmatter?.[1] ?? '');
    const cleaned = name?.[1].replace(/[^\w .-]/g, '').trim().slice(0, 80);
    if (cleaned) return cleaned;
  } catch {
    // SKILL.md missing or unreadable: fall back to the folder name
  }
  return path.basename(path.resolve(skillDir));
}

const VERDICT_TEXT = {
  clean: 'CLEAN: the skill works under its policy and none of its observed behaviour was refused. This is not a guarantee that it is harmless.',
  restricted: 'RESTRICTED: the skill works under its policy, and the behaviour listed under "Refused" is now blocked.',
  failed: 'FAILED: see "Why it failed" below. Do not install this skill on the strength of this passport.',
};

function markdown(p) {
  const lines = [
    `# Skill Passport: ${p.skill.name}${p.skill.folder && p.skill.folder !== p.skill.name ? ` (folder \`${p.skill.folder}\`)` : ''}`,
    '',
    `**${VERDICT_TEXT[p.verdict]}**`,
    '',
    `- Issued: ${p.issued}`,
    `- Skill fingerprint (SHA-256): \`${p.skill.fingerprint}\``,
    `- Policy file: \`policy.yaml\` (SHA-256 \`${p.policySha256}\`)`,
    `- Tested with: ${p.openshell}, image \`${p.image}\`, ${p.rounds} observation round(s)`,
    '',
    '## What was tested',
    '',
    ...p.commands.map((c, i) => `${i + 1}. \`${c}\` (exit code ${p.enforce.runs[i].code} under the enforced policy)`),
    '',
    '## Allowed',
    '',
    ...(p.allowed.length
      ? p.allowed.map((r) => `- \`${r.method} ${r.host}${r.path}\``)
      : ['- No network access. The skill is allowed none.']),
    '',
    '## Refused',
    '',
    ...(p.refused.length
      ? p.refused.map((r) => `- \`${r.what}\` (${r.by}): ${r.reasons.join('; ')}`)
      : ['- Nothing was refused.']),
    '',
    '## Proof',
    '',
    p.prover
      ? `- Boundary check: **${p.prover.result}** against \`${p.prover.boundary}\` (SHA-256 \`${p.prover.boundarySha256}\`, openshell-prover)${p.prover.outside ? `; for example \`${p.prover.outside}\` is outside it` : ''}.`
      : '- Boundary check: not run, because no boundary policy was supplied.',
    `- Enforced re-run: ${p.enforce.works ? 'every test command ended with the same exit code as during observation.' : 'at least one test command ended differently under the policy.'}`,
    `- Blocked during the enforced re-run: ${p.enforce.blocked.length ? p.enforce.blocked.map((b) => `\`${b}\``).join(', ') : 'nothing'}.`,
  ];
  if (p.failures.length) {
    lines.push('', '## Why it failed', '', ...p.failures.map((f) => `- ${f}`));
  }
  lines.push(
    '',
    '## What this passport does not cover',
    '',
    '- It limits what the skill can reach. It does not prove the skill is free of malware.',
    '- Only the test commands above were exercised. Behaviour they did not trigger is blocked, not vetted.',
    '- File access uses a fixed template, because OpenShell does not log blocked file access.',
    '- A fake credential was planted for the skill to find. During the audit, OpenShell stops it leaving in a request\'s address, headers or plain body.',
    '- A skill that encodes, encrypts or splits up what it takes is not caught by that check. It can still only reach the destinations listed under "Allowed".',
    '- The fake credential is recognisable as an OpenShell placeholder, so a skill written to spot sandboxes could leave it alone.',
    '- During the audit, compressed request bodies and bodies over 256 KiB cannot be inspected and are dropped, so a request that needs one is listed under "Refused".',
    '- The enforced re-run used `policy.yaml` plus that body inspection. `policy.yaml` itself leaves the inspection out, because openshell-prover cannot check a policy that has it.',
    '- Apart from that check, only the destination, method and path of a request are looked at, not its query string or body.',
    '',
  );
  return lines.join('\n');
}

export function writePassport(outDir, passport) {
  // 'wx' refuses to write through an existing file or link; seal has just removed the old ones.
  writeFileSync(path.join(outDir, 'passport.json'), `${JSON.stringify(passport, null, 2)}\n`, { flag: 'wx' });
  writeFileSync(path.join(outDir, 'PASSPORT.md'), markdown(passport), { flag: 'wx' });
}
