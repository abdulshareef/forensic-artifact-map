# Forensic Artifact Map

**You have a technique ID. What do you collect, from where, and how?**

A forensic collection map for **MITRE ATT&CK**, **MITRE ATLAS** and the **OWASP Top 10** lists (web, API, LLM, agentic).

![ATT&CK 20.2](https://img.shields.io/badge/ATT%26CK-20.2-red) ![ATLAS 2026.12](https://img.shields.io/badge/ATLAS-2026.12-blue) ![OWASP](https://img.shields.io/badge/OWASP-4%20lists-black) ![License](https://img.shields.io/badge/code-Apache--2.0-green)

## Quick start

```bash
python3 tools/fam.py T1190                  # exploit public-facing application
python3 tools/fam.py AML.T0051 LLM01:2026   # prompt injection
python3 tools/fam.py --search "web shell"
```
No dependencies. Or just browse the pages below.

| Framework | Entries | Browse | Mapping basis |
| --- | --- | --- | --- |
| ATT&CK Enterprise 20.2 | 706 | [by tactic](docs/attack/README.md) | MITRE's published log sources linked to collection recipes, plus a few marked author additions. 50 techniques have none and point to external intelligence |
| ATLAS 2026.12 | 240 | [by tactic](docs/atlas/README.md) | Author mapping |
| OWASP (4 lists) | 40 | [one page](docs/owasp.md) | Author mapping |

Also: [collection method](docs/method.md) · [all recipes](docs/recipes.md) · [mapping.csv](mapping.csv) · [mapping.json](mapping.json)

## What this adds
ATT&CK already publishes detection strategies and log sources. They tell you what to monitor. This project adds what an examiner needs after the alert: where the evidence lives, a collection command, how to preserve it, and the same for ATLAS and OWASP.

## How far it is tested
Coverage is checked by the test suite. Each command in the recipes carries its own status:

| Status | Commands |
| --- | --- |
| syntax-checked only, not run on Windows | 23 |
| ran on Linux, produced output | 18 |
| not tested | 18 |
| syntax-checked, produced no output in test environment | 7 |
| syntax-checked, not run | 4 |
| options accepted by AWS CLI, not run against an account | 3 |

**Test commands in a lab before case use.** Recipes are a starting set, not every artifact for every technique. Mappings are grouped by artifact class, so techniques that share a data source share recipes.

## Rebuild from new releases
```bash
pip install pyyaml
python3 tools/build.py enterprise-attack.json ATLAS-latest.yaml
python3 -m unittest discover -s tests
```
Sources: [attack-stix-data](https://github.com/mitre-attack/attack-stix-data), [atlas-data](https://github.com/mitre-atlas/atlas-data).

## Contribute
Fork it, run a command on a real Windows, macOS, cloud or network platform, and send the result. See [CONTRIBUTING.md](CONTRIBUTING.md). If it saved you time, star it.

## Credits
Created by **Dr. Abdul Shareef Pallivalappil (Digit)**, DFIR and AI Security. GitHub: [@abdulshareef](https://github.com/abdulshareef)

## Licence and attribution
Code: Apache-2.0. Documentation and mappings written for this project: CC BY 4.0. Third-party names and data keep their own terms, see [NOTICE](NOTICE). Not affiliated with or endorsed by MITRE, OWASP, NIST or ISO.
