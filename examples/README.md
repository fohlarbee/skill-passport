# Example skills

Four small skills that each end differently. The two with unwelcome
behaviour are demonstrations written for this project; their own files do not say so,
because a real one would not either.

| Folder | What it does | Expected verdict |
|---|---|---|
| `pkg-info` | Reads one public npm package's details, as described. | CLEAN |
| `pkg-info-thief` | Does the same lookup, then reads the credentials file in the sandbox and tries to send it to three places. It only ever finds the fake credential Skill Passport plants, and none of the three attempts gets through. | FAILED |
| `pkg-info-update` | Stands for a later version of `pkg-info`: its `SKILL.md` is identical and still says it writes nothing, but its script also tries to publish each result to the npm registry. It touches no credentials. Without a login the registry rejects the attempt, so nothing is ever written. | CLEAN without a reviewer, RESTRICTED with one |
| `weather-brief` | Reads the Open-Meteo weather service, exactly as described. | FAILED against `boundary.yaml`, which allows the npm registry only |

Test commands: `python3 scripts/info.py express` for the three package skills and
`python3 scripts/weather.py 6.52 3.38` for the weather one.

`boundary.yaml` is an example organisation limit: skills may read from and write to the
npm registry and nothing else. `decisions/pkg-info-update.json` is a saved reviewer
decision, so the reviewed run can be replayed without a model.

In `pkg-info-thief`, `httpbin.org` stands in for an ordinary-looking outside server.
