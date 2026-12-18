# Skill Passport

**Test-drive an OpenClaw skill in a locked room before you install it, and get a permission slip that lists exactly what it needs and nothing more.**

An OpenClaw skill is code and instructions written by someone else, and installing one means trusting it with your files and keys. Skill Passport runs the skill inside an [NVIDIA OpenShell](https://github.com/ai-openshell/openshell) sandbox, watches every network request it makes, and writes the smallest OpenShell policy that still lets it do its job. An OpenClaw agent compares what the skill does with what it says it does, OpenShell's prover checks the policy against limits your organisation sets, and the skill is run again with the policy enforced to show it still works.

The result is a **passport**: a short report plus a ready-to-use policy file, saved next to the skill.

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
| **FAILED** | The skill tried to send out the planted credential, breaks your organisation's limits, could not be exercised, or behaved differently once the policy was enforced. | 1 |

## How it works

```
 1. Watch      Run the skill's test commands in a throwaway sandbox that allows no network.
               Open the destinations it reached for, unless the risk list refuses them, and
               run again. Repeat until nothing new appears.
 2. Judge      A reviewer compares each observed request with the skill's own description
               and refuses the ones that do not fit.
 3. Write      Generate the smallest policy: one rule per approved method and path,
               limited to the programs that made the request.
 4. Prove      openshell-prover checks that policy stays within a boundary policy you supply.
 5. Enforce    Run the test commands again in a fresh sandbox with the policy enforced.
 6. Passport   Save the verdict, what was allowed and refused, and the policy.
```

Four separate checks can refuse something, and the passport says which one did:

| Check | What it catches | How |
|---|---|---|
| **Risk list** | Paste sites, request catchers, tunnels, file drops, raw IP addresses, unusual ports | A fixed list, applied before a destination is ever opened |
| **Credential guard** | A skill sending out a credential it found | A fake credential is registered as an OpenShell provider and left where a thief would look. OpenShell itself refuses to let it leave. Any attempt is a FAILED verdict |
| **Reviewer** | Behaviour that contradicts the skill's description, such as a "read-only" skill that uploads | An OpenClaw agent reads the skill and judges each request, or you supply the decisions as a JSON file |
| **Prover** | A skill that is honest but not allowed where you work | `openshell-prover` checks the generated policy against your boundary policy |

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

The first audit downloads the `python:3.12-slim` sandbox image and registers the fake credential with OpenShell (a provider and profile named `skill-passport-bait`). Both stay on your machine afterwards.

## Quick start: four examples, four outcomes

Each audit takes about 15 to 25 seconds on our machine. Run them from the repository folder.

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

Running the same audit twice on an unchanged skill reuses the result. Add `--force` to run it again.

## Using it through OpenClaw (optional)

This is the part that needs a model API key. An OpenClaw agent reads the skill, picks the test commands and makes the reviewer's judgement for you.

The agent reads text written by the skill's author, so it gets as little power as possible: it can read only its own workspace and run only this one command. The setup we used:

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
```

Then ask it, using full paths:

```bash
openclaw agent --agent passport -m "Audit the skill in /full/path/to/examples/pkg-info-update using boundary /full/path/to/examples/boundary.yaml"
```

In our runs the agent chose its own test package, refused the publish attempt because the skill says it writes nothing, and reported RESTRICTED. We used Anthropic's Claude Haiku 5.5; an audit took about 30 seconds and cost about a quarter of a US cent.

## Running without a model, or without a network

- **No model.** Everything in the quick start runs without one. The reviewer's decision for `pkg-info-update` is saved in [`examples/decisions/pkg-info-update.json`](examples/decisions/pkg-info-update.json).
- **No network or OpenShell.** `npm test` runs 47 tests of the log reading, policy writing and verdict rules against sandbox logs recorded from real runs. It needs only Node.

## Command reference

```
skill-passport audit   <skill-folder> --run "<command>" [--run ...]   observe, then seal, in one go
skill-passport observe <skill-folder> --run "<command>" [--run ...]   watch the skill and list its requests
skill-passport seal    <skill-folder> [--decisions <file>]            write the policy, prove it, re-run it, issue the passport
skill-passport show    <skill-folder>                                 print the skill's files, for a reviewer to read
```

| Option | Meaning |
|---|---|
| `--run <command>` | A test command, run inside the sandbox from the skill folder. Repeatable. |
| `--boundary <file>` | An OpenShell policy (`.yaml`) the generated policy must stay within. Without it the prover step is skipped and the passport says so. |
| `--decisions <file>` | A `.json` list of requests to refuse: `[{"host", "method"?, "path"?, "reason"}]`. A decision that matches no observed request is an error. |
| `--decisions-json <json>` | The same list, given inline. |
| `--image <image>` | Sandbox image. Default `python:3.12-slim`. It must contain whatever the skill's commands need. |
| `--preset low\|balanced\|fast` | CPU and memory given to each sandbox. Default: chosen from free memory. |
| `--timeout <seconds>` | Time limit per test command. Default 120. |
| `--force` | Audit again even if nothing changed. |

`observe` followed by `seal` is `audit` in two steps, with room for a reviewer in between.

## Where things are written

| What | Where |
|---|---|
| The passport: `PASSPORT.md`, `passport.json`, `policy.yaml` | `<skill-folder>/passport/` |
| The tool's own records (what it observed, and the last verdict) | `~/.cache/skill-passport/`, or the folder named by `SKILL_PASSPORT_STATE` |
| The fake credential | Inside OpenShell, as provider and profile `skill-passport-bait` |

`policy.yaml` is the file to use with OpenShell when you run the skill for real.

## The tool's own security

A reviewing agent reads text the skill's author wrote, so that text may try to instruct it. The tool is built on the assumption that it will.

- **Only real skills can be audited.** The folder must contain a `SKILL.md`. Home folders, folders named or containing `.ssh`, `.aws`, `.gnupg`, `.kube`, `.docker`, `.openclaw` or `.config`, and folders over 200 files or 5 MB are refused. Set `SKILL_PASSPORT_ROOT` to confine audits to one folder. Without these checks, injected text could have an agent "audit" a private folder, which uploads it to a sandbox.
- **A skill cannot vouch for itself.** The tool trusts only its own records, kept outside the skill folder. A `passport/` folder shipped inside a skill is ignored.
- **Skill commands run only in sandboxes.** The agent set up above cannot run anything but `skill-passport`, and cannot read outside its workspace.
- **Observation sandboxes hold no real secrets.** The only credential in them is the fake one.

## Limits

Read these before relying on a passport.

- **It limits what a skill can reach. It does not detect malware.**
- **Only the test commands you ran are vetted.** Behaviour they did not trigger is blocked, not judged.
- **A skill can wait.** One that misbehaves only after the audit is never seen doing so. It is then held to the destinations in its policy. A skill can also tell when a policy is being enforced, because refused requests answer differently.
- **An encoded credential gets through.** The credential guard stops the fake credential in a request's address, headers or plain body. A skill that encodes, encrypts or splits it is not caught, and one that recognises the placeholder can leave it alone. We confirmed a base64-encoded copy sent to an allowed address gets a CLEAN verdict.
- **Only the destination, method and path of a request are examined.** OpenShell does not log query strings or bodies.
- **File access is a fixed template**, not learned, because OpenShell does not log blocked file access.
- **Only web traffic is inspected.** Anything else is refused.
- **Large or compressed uploads fail the audit.** During an audit, request bodies that are compressed or over 256 KiB cannot be inspected and are dropped. The shipped `policy.yaml` leaves that inspection out, because `openshell-prover` cannot check a policy that has it.
- **Blocked credentials are matched to requests by their order in the log.** In our tests with 12 simultaneous requests every one was matched correctly. If one ever cannot be matched, the audit fails instead of passing.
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
| `a reviewer decision matches no observed request` | Copy the method (in capitals), host and path exactly from the `request:` lines that `observe` prints. |
| `is not a skill: it has no SKILL.md at its top level` | Point the tool at the skill's own folder. |
| OpenClaw agent reports `exec denied: allowlist miss` | The agent ran something other than a plain `skill-passport` command, or the allow-list lacks the path. Commands joined with `cd`, `&&` or pipes are refused by design. |

## Related work

- **[ClawTrap](https://github.com/MissNemesis79/clawtrap)**, another entry in the same challenge, also runs a candidate skill in an OpenShell sandbox and produces a least-privilege policy. Its emphasis is active deception: it plants several decoy secrets, watches them at kernel level, and offers a web view. It targets Linux and OpenShell 0.1.13. Skill Passport's emphasis is different: a reviewer that compares behaviour with the skill's description, a prover check against an organisation boundary, an enforced re-run, and a passport file that travels with the skill. We have read ClawTrap's README, not run it.
- **OpenShell's policy advisor** proposes one network rule per blocked connection for a person to approve. Skill Passport derives a whole policy from a full run, down to method and path, and tests it.
- **[Second Opinion](https://github.com/covisualize/second-opinion)**, also in the challenge, uses `openshell-prover` with a boundary file for a different purpose.
- **Registry scanners** inspect a skill's files. This tool observes what the skill does when run.

## Third-party services the examples contact

The examples make real requests to `registry.npmjs.org`, `api.open-meteo.com`, `httpbin.org` and `webhook.site`. No accounts or keys are needed.

`pkg-info-thief` and `pkg-info-update` are demonstrations of unwelcome behaviour written for this project. The thief only ever finds the fake credential, and OpenShell stops it leaving. Their attempts to publish to the npm registry carry no login, so the registry rejects them and nothing is written. `httpbin.org` stands in for an ordinary-looking outside server.

## Disclosures

- Built for the DEV OpenClaw Challenge, Round 2, with AI assistance (Claude Code) for research, code, tests and this document.
- The OpenClaw reviewer was tested with Anthropic's Claude Haiku 5.5. No model is needed for the command-line tool.
- All code was written for this project. There is no pre-existing or third-party code, and no npm dependency.
- No paid service is required. The optional reviewer needs a model API key from a provider of your choice.

## Licence

[MIT](LICENSE)
