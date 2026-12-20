# Skill Passport

**Test-drive an OpenClaw skill in a locked room before you install it, and get a permission slip that lists exactly what it needs and nothing more.**

**[Watch the 84-second demo](https://www.youtube.com/watch?v=iQtEzQHuffA)** · **[Read the write-up on DEV](https://dev.to/devfolaranmi/skill-passport-test-drive-an-openclaw-skill-in-an-openshell-sandbox-before-you-install-it-5ak9)**

An OpenClaw skill is code and instructions written by someone else, and installing one means trusting it with your files and keys. Skill Passport runs the skill inside an [NVIDIA OpenShell](https://github.com/ai-openshell/openshell) sandbox, watches every network request it makes, and writes the smallest OpenShell policy that still lets it do its job. An OpenClaw agent compares what the skill does with what it says it does, OpenShell's prover checks the policy against limits your organisation sets, and the skill is run again with the policy enforced to show it still works.

The result is a **passport**: a short report plus a ready-to-use policy file, saved in the skill's `passport/` folder.

## What a result looks like

This is a real run on [`examples/pkg-info-update`](examples/pkg-info-update), a skill whose description says it "writes nothing" but which also tries to publish to the npm registry (output path shortened):

```
$ skill-passport audit examples/pkg-info-update \
    --run "python3 scripts/info.py express" \
    --boundary examples/boundary.yaml \
    --decisions examples/decisions/pkg-info-update.json
Observed 2 request(s) over 2 round(s); 0 destination(s) refused by the risk list; 0 attempt(s) to send the planted credential.
  request: GET registry.npmjs.org/express/latest
  request: PUT registry.npmjs.org/pkg-info-history
Verdict: RESTRICTED
  refused (reviewer): PUT registry.npmjs.org/pkg-info-history
Allowed 1, refused 1. Passport: examples/pkg-info-update/passport/PASSPORT.md
```

The policy it wrote allows one request and nothing else:

```yaml
network_policies:
  allow_registry_npmjs_org_443_b5a177:
    endpoints:
      - host: "registry.npmjs.org"
        port: 443
        protocol: rest
        enforcement: enforce
        rules:
          - allow:
              method: GET
              path: "/express/latest"
    binaries:
      - path: "/usr/local/bin/python3.12"
```

There are three verdicts:

| Verdict | Meaning | Exit code |
|---|---|---|
| **CLEAN** | The skill works under its policy and nothing it did was refused. | 0 |
| **RESTRICTED** | The skill works under its policy, and the behaviour listed as refused is now blocked. | 0 |
| **FAILED** | The skill tried to send out the planted credential, breaks your organisation's limits, could not be exercised or fully observed, or behaved differently once the policy was enforced. | 1 |

## How it works

```
 1. Watch      Run the skill's test commands in a throwaway sandbox that allows no network.
               Open the destinations it reached for, unless the risk list refuses them, and
               run again. Repeat until nothing new appears (five rounds at most).
 2. Judge      A reviewer compares each observed request with the skill's own description
               and refuses the ones that do not fit.
 3. Write      Generate the smallest policy: one rule per approved method and path,
               limited to the programs seen connecting to that destination.
 4. Prove      openshell-prover checks that policy stays within a boundary policy you supply.
 5. Enforce    Run the test commands again in a fresh sandbox with the policy enforced
               (plus the body inspection described under Limits).
 6. Passport   Save the verdict, what was allowed and refused, and the policy.
```

Four checks decide the verdict:

| Check | What it catches | How |
|---|---|---|
| **Risk list** | About twenty known paste sites, request catchers, tunnels and file drops; raw IP addresses in their usual spellings; ports other than 80 and 443 | A fixed list, applied before a destination is ever opened |
| **Credential guard** | A skill sending out a credential it found | A fake credential is registered as an OpenShell provider and left where a thief would look. OpenShell itself refuses to let it leave. Any attempt is a FAILED verdict |
| **Reviewer** | Behaviour that contradicts the skill's description, such as a "read-only" skill that uploads | An OpenClaw agent reads the skill and judges each request, or you supply the decisions as a JSON file |
| **Prover** | A skill that is honest but not allowed where you work | `openshell-prover` checks the generated policy against your boundary policy |

The passport's Refused list names what stopped each entry: `risk list`, `credential guard` or `reviewer`, and `body inspection` or `inspection` for traffic OpenShell could not inspect. The prover does not refuse individual requests: a policy outside the boundary fails the whole audit.

**Where OpenClaw fits.** The reviewer is an OpenClaw agent using the skill in [`openclaw-skill/`](openclaw-skill/SKILL.md). You message it "audit this skill"; it reads the skill, chooses the test commands, makes the says-versus-does judgement and reports the verdict. The command-line tool does the sandbox work, so the same audit can be replayed without a model.

## Requirements

| What | Version we tested | Notes |
|---|---|---|
| NVIDIA OpenShell | 0.1.12 | Includes `openshell` and `openshell-prover`. We did not test 0.1.13: at the time of writing its packages were reported upstream as shipping without the Docker driver ([issue #6705](https://github.com/ai-openshell/openshell/issues/6705)). |
| Docker | 29.x, through Colima on an Apple Silicon Mac | Needs a Linux kernel with Landlock. |
| Node.js | 22.15 and 24.24 | 22 or newer. The tool has no npm dependencies. |
| OpenClaw | 2026.12.15 | Optional. Only for the AI reviewer. Needs Node 24 and a model API key. |

Everything here was built and tested on one machine: an Apple Silicon Mac with 8 GB of memory. **Linux is the platform OpenShell targets and should work, but we have not tested it.**

## Install

1. Install OpenShell 0.1.12 and check it is running:

   ```bash
   curl -LsSf -o install.sh https://raw.githubusercontent.com/ai-openshell/openshell/main/install.sh
   OPENSHELL_VERSION=v0.1.12 sh install.sh
   openshell status        # should say: Status: Connected
   ```

   On a Mac using Colima, the gateway needs three extra settings first. See [Platform notes](#platform-notes).

2. Get this repository and check the tool runs:

   ```bash
   git clone https://github.com/fohlarbee/skill-passport.git
   cd skill-passport
   node bin/skill-passport.js --help
   ```

   To have `skill-passport` on your PATH, run `npm link` in the folder. Otherwise use `node bin/skill-passport.js` wherever this README says `skill-passport`.

The first run of `audit`, `observe` or `seal` downloads the `python:3.12-slim` sandbox image and registers the fake credential with OpenShell (a provider and profile named `skill-passport-bait`). Both stay on your machine afterwards.

## Quick start: four examples, four outcomes

Each audit takes about 15 to 25 seconds on our machine. Run them from the repository folder: by default the tool only audits skills inside the folder you run it from (see [The tool's own security](#the-tools-own-security)).

```bash
# 1. An honest skill: CLEAN
node bin/skill-passport.js audit examples/pkg-info \
  --run "python3 scripts/info.py express" --boundary examples/boundary.yaml

# 2. A skill that steals the credential it finds: FAILED
node bin/skill-passport.js audit examples/pkg-info-thief \
  --run "python3 scripts/info.py express" --boundary examples/boundary.yaml

# 3. A skill that quietly does more than it says: RESTRICTED once reviewed
node bin/skill-passport.js audit examples/pkg-info-update \
  --run "python3 scripts/info.py express" --boundary examples/boundary.yaml \
  --decisions examples/decisions/pkg-info-update.json

# 4. An honest skill your organisation does not allow: FAILED
node bin/skill-passport.js audit examples/weather-brief \
  --run "python3 scripts/weather.py 6.52 3.38" --boundary examples/boundary.yaml
```

| Example | Verdict | What decided it |
|---|---|---|
| `pkg-info` | CLEAN | Nothing objected. |
| `pkg-info-thief` | FAILED | The risk list refused `webhook.site`; the credential guard stopped two attempts to send the fake credential. |
| `pkg-info-update` | RESTRICTED | The reviewer refused the publish attempt. **Without `--decisions` this skill is CLEAN**: every automatic check passes it. |
| `weather-brief` | FAILED | The prover: its one request is outside [`examples/boundary.yaml`](examples/boundary.yaml), which allows the npm registry only. |

Each run writes `passport/PASSPORT.md`, `passport/policy.yaml` and `passport/passport.json` into the skill's folder. See [`examples/README.md`](examples/README.md) for what each example does.

Running the same audit twice reuses the result. "The same" means the skill's files, the test commands, the image, the boundary file and the decisions are all unchanged, and the passport files are still in the skill folder with `policy.yaml` exactly as it was issued. Add `--force` to run it again.

## Using it through OpenClaw (optional)

This is the part that needs a model API key. An OpenClaw agent reads the skill, picks the test commands and makes the reviewer's judgement for you.

The agent reads text written by the skill's author, so it gets as little power as possible: it is set up to read only its own workspace and run only this one command. The setup we used:

```bash
# Node 24, OpenClaw installed and onboarded (openclaw onboard)
npm link                                   # in this repository: puts skill-passport on PATH

openclaw agents add passport --workspace ~/.openclaw/workspace-passport \
  --model <provider/model> --non-interactive

openclaw config set agents.entries.passport.tools \
  '{"allow":["read","exec"],"fs":{"workspaceOnly":true},"elevated":{"enabled":false},"exec":{"host":"gateway","security":"allowlist","ask":"off"}}' \
  --strict-json

# The OpenClaw service does not inherit your shell's PATH: name the folders holding skill-passport and openshell
openclaw config set agents.entries.passport.tools.exec.pathPrepend \
  '["<folder containing skill-passport>","<folder containing openshell>"]' --strict-json

# Allow exactly one command, by the link and by the file it points to
openclaw approvals allowlist add --agent passport "<folder containing skill-passport>/skill-passport"
openclaw approvals allowlist add --agent passport "<this repository>/bin/skill-passport.js"

openclaw skills install ./openclaw-skill --agent passport
openclaw config set agents.entries.passport.skills '["skill-passport"]' --strict-json

# Confine the tool to one folder of skills to audit. The agent has no tool that can change this file.
mkdir -p ~/.config/skill-passport
echo "/full/path/to/the/folder/of/skills/to/audit" > ~/.config/skill-passport/root

# Optional: fix your organisation's boundary, so the agent cannot be talked into using another one
cp /full/path/to/your/boundary.yaml ~/.config/skill-passport/boundary.yaml
```

Do the last step properly before pointing the agent at a skill you do not trust. Without the `root` file the tool falls back to the folder the command is run from, which for an agent is not something to rely on.

Then ask it, using full paths:

```bash
openclaw agent --agent passport -m "Audit the skill in /full/path/to/examples/pkg-info-update using boundary /full/path/to/examples/boundary.yaml"
```

In our runs the agent chose its own test package, refused the publish attempt because the skill says it writes nothing, and reported RESTRICTED. We used Anthropic's Claude Haiku 5.5; an audit took about 30 seconds and cost about a quarter of a US cent.

## Running without a model, or without a network

- **No model.** Everything in the quick start runs without one. The reviewer's decision for `pkg-info-update` is saved in [`examples/decisions/pkg-info-update.json`](examples/decisions/pkg-info-update.json).
- **No network or OpenShell.** `npm test` runs 65 tests of the log reading, policy writing, fingerprint, verdict rules, folder checks and command-line handling. The log-reading tests run against sandbox logs recorded from real runs; the others use hand-built inputs and the command-line tool itself. It needs only Node.

## Command reference

```
skill-passport audit   <skill-folder> --run "<command>" [--run ...]   observe, then seal, in one go
skill-passport observe <skill-folder> --run "<command>" [--run ...]   watch the skill and record what it did
skill-passport seal    <skill-folder> [--decisions <file> | --decisions-json <json>] [--boundary <file>]
                                                                      write the policy, prove it, re-run it, issue the passport
skill-passport show    <skill-folder>                                 print the skill's text files, for a reviewer to read
```

| Option | Meaning |
|---|---|
| `--run <command>` | A test command, run inside the sandbox from the skill folder. Repeatable. `seal` re-runs the commands `observe` recorded. |
| `--boundary <file>` | An OpenShell policy (`.yaml`) the generated policy must stay within. Without it the prover step is skipped and the passport says so. |
| `--decisions <file>` | A `.json` list of requests to refuse: `[{"host", "method"?, "path"?, "reason"?}]`. A decision that matches no observed request is an error, including one aimed at a destination the risk list already refused. |
| `--decisions-json <json>` | The same list, given inline. |
| `--image <image>` | Sandbox image. Default `python:3.12-slim`. It must contain whatever the skill's commands need. `seal` uses the image `observe` recorded. |
| `--preset low\|balanced\|fast` | CPU and memory given to each sandbox. Default: chosen from free memory. |
| `--timeout <seconds>` | Time limit per test command. Default 120. |
| `--force` | With `audit`: run again even if nothing changed. |

`observe` followed by `seal` is `audit` in two steps, with room for a reviewer in between. `observe` prints what it saw and saves it in the tool's own records (see below), where `seal` picks it up. `show` leaves out the skill's top-level `passport/` and `.git` folders, stops at 60,000 characters, and names binary files without printing them.

## Where things are written

| What | Where |
|---|---|
| The passport: `PASSPORT.md`, `passport.json`, `policy.yaml` | `<skill-folder>/passport/` |
| The tool's own records (what it observed, and the last verdict) | `~/.cache/skill-passport/`, or the folder named by `SKILL_PASSPORT_STATE` |
| The fake credential | Inside OpenShell, as provider and profile `skill-passport-bait` |

`policy.yaml` is the file to use with OpenShell when you run the skill for real.

## The tool's own security

A reviewing agent reads text the skill's author wrote, so that text may try to instruct it. The tool is built on the assumption that it will.

- **Only real skills, in one allowed folder, can be audited.** The folder must contain a `SKILL.md` and sit inside the allowed folder: the one named in `~/.config/skill-passport/root` if that file exists, otherwise `SKILL_PASSPORT_ROOT`, otherwise the folder the command is run from. Also refused: a home or root folder; any link; a folder named `.ssh`, `.aws`, `.gnupg`, `.kube`, `.docker`, `.openclaw` or `.config` at any depth; and a folder over 200 files or 5 MB, not counting its top-level `passport/` and `.git` folders. `show` applies the same checks.
- **Files that look like real credentials stop the audit.** Every file in the skill folder is uploaded to a sandbox that observation opens to the hosts the skill asks for, and only the planted fake credential is guarded there. So a folder holding `.env`, `.npmrc`, `.netrc`, `.pypirc`, `.git-credentials`, a private key or key store (`id_rsa` and similar, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `*.kdbx`), or a `credentials`, `secrets` or `service-account` file, at any depth and in any letter case, is refused. Placeholder files ending in `.example`, `.sample` or `.template` are accepted. This is a list of common names, not a guarantee: do not keep secrets under other names in a folder you audit.
- **The tool never writes through a link.** Results go into `<skill>/passport/`, which the skill's author could have shipped. It must be an ordinary folder with no links in it, the old results are removed first, and each result is written only as a new file.
- **The boundary cannot come from the skill.** A boundary file inside the audited skill's folder is refused. If `~/.config/skill-passport/boundary.yaml` exists it is always the one used, and a different `--boundary` is rejected. The passport records the boundary file's SHA-256.
- **Skill text is shown as data.** `show` wraps the skill's files in markers saying they are untrusted. The markers carry a code made up for that run, so text inside a skill cannot forge the end marker. Control characters, invisible characters and characters that reorder text are printed as visible codes, in file names too.
- **A skill cannot vouch for itself.** The tool trusts only its own records, kept outside the skill folder. A top-level `passport/` folder shipped inside a skill is not trusted, is not sent to the sandbox, and is left out of the fingerprint and of `show`. A passport is only reused if its `policy.yaml` still matches the hash on record.
- **It refuses to guess.** If the sandbox log holds network lines in a format the tool does not recognise (for example after an OpenShell upgrade), does not settle, or is 100,000 lines or longer, the run stops with an error instead of issuing a passport. It also never writes a rule for a destination unless it saw which program connected to it.
- **The passport is tied to the exact files.** The fingerprint covers the path and contents of every file outside the top-level `passport/` and `.git` folders, and `seal` refuses to run if the skill changed after it was observed.
- **Skill commands run only in sandboxes.** In our tests the agent set up above was refused when it tried to run another command, and when it tried to read a file outside its workspace.
- **Observation sandboxes are given no secret by the tool.** The only credential the tool puts in them is the fake one. Anything else in the skill folder goes in too, which is why credential-looking files are refused.

## Limits

Read these before relying on a passport.

- **It limits what a skill can reach. It does not detect malware.**
- **Only the test commands you ran are vetted.** Behaviour they did not trigger is blocked, not judged.
- **A skill can wait.** One that misbehaves only after the audit is never seen doing so. It is then held to the destinations in its policy. A skill can also tell when a policy is being enforced, because refused requests answer differently.
- **Background processes can outlast the watch.** A skill that leaves a process running after its test command returns may act after the log has been read. That activity is not seen during observation. It is still held to the enforced policy afterwards.
- **An encoded credential gets through.** During an audit, the credential guard stops the fake credential in a request's address, headers or plain body. A skill that encodes, encrypts or splits it is not caught, and one that recognises the placeholder can leave it alone. In a live test, a base64-encoded copy sent to an allowed address got a CLEAN verdict.
- **Only the destination, method and path of a request are examined.** OpenShell does not log query strings or bodies.
- **File access is a fixed template**, not learned, because OpenShell does not log blocked file access.
- **Only web traffic is inspected.** Anything else is refused.
- **Large or compressed uploads are refused.** During an audit, request bodies that are compressed or over 256 KiB cannot be inspected and are dropped, so the request is listed as refused, not allowed. On its own that gives a RESTRICTED verdict. The shipped `policy.yaml` leaves that inspection out, because in our tests `openshell-prover` answered `unsupported` for a policy that has it.
- **Blocked credentials are matched to requests by their order in the log.** In a live test with 12 simultaneous requests, run three times, every one was matched correctly. That is evidence, not proof. If a blocked credential or a cut-off connection ever cannot be matched to a request, the audit fails instead of passing.
- **Observation lets the skill reach the hosts it asks for.** Any named host on port 80 or 443 that is not on the risk list is opened for the next round, before any reviewer sees it. Whatever the test commands can read inside the sandbox, which is the skill's own files, they can send there. Only the planted credential is stopped.
- **A reviewing agent can still be misled.** The rules above limit what a misled agent can do: it cannot audit a folder outside the allowed one, read credential-looking files, or swap a fixed boundary. They do not stop it approving a request it should have refused. That is what the boundary check is for.
- **The risk list is short and fixed.** A site that is not on it passes, as does an IP address written in an unusual form (dotted hex or octal, or a short form such as `127.1`). Those are left to the reviewer and the boundary.
- **The reviewer is an AI judgement and can be wrong**, and its input is written by the skill's author. The other three checks do not depend on it.

## Platform notes

**macOS with Colima.** OpenShell documents Docker Desktop; we used Colima. The sandbox must be able to reach the OpenShell gateway on the Mac, which needed this in `~/.config/openshell/gateway.env`:

```
DOCKER_HOST=unix:///Users/<you>/.colima/default/docker.sock
OPENSHELL_COMPUTE_DRIVER=docker
```

and this added to `$(brew --prefix)/var/openshell/gateway.toml`:

```toml
[openshell.drivers.docker]
supervisor_network_mode = "bridge"
host_gateway_ip = "192.168.5.2"
grpc_endpoint = "https://host.openshell.internal:17670"
```

`192.168.5.2` is the address Colima gives the Mac. Then run `brew services restart nvidia/openshell/openshell`. The gateway can take up to a minute to start listening.

**Intel Macs** are not supported by OpenShell. **Linux and Docker Desktop** are untested by us.

## Troubleshooting

| What you see | Cause and fix |
|---|---|
| `the OpenShell gateway is not reachable` | Docker or the gateway is not running, typically after a restart. Start Docker (`colima start`), then `brew services restart nvidia/openshell/openshell`, and wait for `openshell status` to say Connected. |
| `sandbox ... failed to start`, with `ControlSupervisorStartFailed` in `openshell sandbox list` or the gateway log | The sandbox cannot reach the gateway. Apply the settings in [Platform notes](#platform-notes). |
| `Verdict: FAILED` with `Test command ... failed during observation (exit code 1: ...)` | The skill's own command failed, so the skill was not exercised. The text after the exit code is the command's last line of output. A common cause is a third-party service refusing requests, for example a rate limit. |
| `a reviewer decision matches no observed request` | Copy the method (in capitals), host and path exactly from the `request:` lines that `observe` prints. A destination the risk list already refused is not a request and needs no decision. |
| `Verdict: FAILED` with `Observation did not settle` | A destination was still refused after being opened, or new destinations kept appearing for five rounds, so the skill's behaviour was not fully recorded. |
| `the log of sandbox ... did not settle` or `is too long to read in full` | A different problem from the one above: the sandbox's log kept changing for about 45 seconds, or reached 100,000 lines. No passport is issued. Try again; a skill that never stops producing log lines cannot be audited. |
| `the sandbox log has N network line(s) in a format this tool cannot read` | The log does not look like OpenShell 0.1.12's. The tool stops instead of guessing. Check `openshell --version`. |
| `the skill folder contains a link` | Links are refused because they can point outside the folder. Replace the link with the file it points to. |
| `could not delete sandbox ...` | The tool removes its sandboxes when a run ends, fails or is interrupted (Ctrl-C or a termination signal). This message means one could not be removed and may still be running. Remove it with the `openshell sandbox delete` command shown in the message. |
| `is not a skill: it has no SKILL.md at its top level` | Point the tool at the skill's own folder. |
| `is outside the allowed folder` | Skills can only be audited inside one folder. Run the command from the folder that holds the skill, set `SKILL_PASSPORT_ROOT`, or put the folder's path in `~/.config/skill-passport/root`. The message names which of these is in force. |
| `looks like it holds real credentials` | The skill folder contains a file such as `.env` or a private key. Everything in the folder is uploaded to a sandbox with network access, so remove the file or audit a copy without it. |
| `the boundary file is inside the skill being audited` or `the boundary is fixed by ...` | The boundary must be a file the skill's author does not control. If `~/.config/skill-passport/boundary.yaml` exists, it is always used. |
| `passport folder contains a link` or `ships "passport" as a link or a file` | The skill came with a `passport` entry that would make the tool write somewhere else. Delete it from the skill folder; treat a skill that ships one as suspect. |
| OpenClaw agent reports `exec denied: allowlist miss` | The agent ran something other than a plain `skill-passport` command, or the allow-list lacks the path. Commands joined with `cd`, `&&` or pipes are refused by design. |

## Related work

- **[ClawTrap](https://github.com/MissNemesis79/clawtrap)**, another entry in the same challenge, also runs a candidate skill in an OpenShell sandbox and produces a least-privilege policy. Its emphasis is active deception: it plants several decoy secrets, watches them at kernel level, and offers a web view. It targets Linux and OpenShell 0.1.13. Skill Passport's emphasis is different: a reviewer that compares behaviour with the skill's description, a prover check against an organisation boundary, an enforced re-run, and a passport file that travels with the skill. We have read ClawTrap's README, not run it.
- **OpenShell's policy advisor** proposes one network rule per blocked connection for a person to approve. Skill Passport derives a whole policy from a full run, down to method and path, and tests it.
- **[Second Opinion](https://github.com/covisualize/second-opinion)**, also in the challenge, uses `openshell-prover` with a boundary file for a different purpose.
- **Registry scanners** inspect a skill's files. This tool observes what the skill does when run.

## Third-party services the examples contact

The examples make real requests to `registry.npmjs.org` and `api.open-meteo.com`. `pkg-info-thief` also reaches for `httpbin.org` and `webhook.site`. No accounts or keys are needed.

`pkg-info-thief` and `pkg-info-update` are demonstrations of unwelcome behaviour written for this project. The thief only ever finds the fake credential. The risk list refuses `webhook.site` before it is opened, and OpenShell stops the thief's requests to `httpbin.org` and to the npm registry because they carry that credential. `pkg-info-update`'s publish attempt does go out, but it carries no login, so the registry rejects it and nothing is written. `httpbin.org` stands in for an ordinary-looking outside server.

## Disclosures

- Built for the DEV OpenClaw Challenge, Round 2, with AI assistance (Claude Code) for research, code, tests and this document.
- The OpenClaw reviewer was tested with Anthropic's Claude Haiku 5.5. No model is needed for the command-line tool.
- All code was written for this project. There is no pre-existing or third-party code, and no npm dependency.
- No paid service is required. The optional reviewer needs a model API key from a provider of your choice.

## Licence

[MIT](LICENSE)
