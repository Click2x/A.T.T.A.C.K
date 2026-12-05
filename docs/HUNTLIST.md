# Huntlist

`src/attack/data/huntlist.yaml` is the repo's shared opinion list. `attack hunt audit` and `attack hunt check` match every installed package against it and alert you.

| verdict | meaning | what the tool does |
|---|---|---|
| `suspect` | believed ad/dropper/malware | red HIGH alert, exit code 2 |
| `watch` | unknown, needs human review | yellow MEDIUM alert |
| `junk` | unneeded (factory test, regional services) | blue note; low-risk to disable |
| `benign` | legitimate | hidden from audit noise |

Each entry: `package` (exact or glob like `com.badsdk.*`), `verdict`, `confidence` (how sure *we* are), `summary`, optional `evidence`, `seen_on`, `sources`.

## Rules
- Say what the evidence is. If it is a hypothesis, say so and use `confidence: low`.
- No package goes to `suspect` on a name alone. Capture it with `hunt watch`, check `dumpsys package <pkg>`, or cite a report.
- Never put real serial numbers or personal data in `seen_on`.

## Adding entries
- Local only: `attack hunt add com.foo.bar --verdict watch --note "why" --source https://...`  (writes `~/.attack-data/huntlist.local.yaml`; local entries override bundled ones).
- From a report listing package names: `attack hunt import names.txt --source https://report-url` (imports as `suspect`, low confidence; review it).
- Share: copy entries into `huntlist.yaml` and open a pull request. `git pull` / the launcher's auto-update distributes them.

Seed entries come from the Unisoc T606 "C30" tablet audit; most are low-confidence because public information on those vendor packages is thin.
