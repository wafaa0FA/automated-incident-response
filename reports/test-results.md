# Test results - Automated Incident Response 0.1.0

Environment: Windows 11 (10.0.26300), Python 3.13.17, FastAPI 0.165, SQLite (stdlib), Edge via Playwright. Date: 2026-12-04.

## Checks
| Check | Command | Result |
|---|---|---|
| Unit and API tests | `python -m pytest -q` | 19 passed, 1 skipped (browser test gated) |
| Browser E2E | `IR_E2E=1 python -m pytest tests/e2e -q` | 1 passed: incident opens, approval by a second person, dry-run step recorded, no page errors, no horizontal overflow at 375 px |
| Dependency audit | `pip-audit -r requirements.txt` | No known vulnerabilities found |
| Secret scan | `gitleaks dir .` | no leaks found |

## Behaviour verified by tests
- Playbook steps created in order; severity raised for protected assets.
- Contain steps refused before approval; approval refused for the opening analyst (case-insensitive); only contain steps take approval.
- Approved contain step runs the adapter once; protected asset containment refused and the adapter not called.
- Contained status when all contain steps are done; closing needs all steps and lessons; closed incidents read-only.
- Unknown adapter actions refused; adapter is dry-run by default.

## Defects found and fixed during development
1. **Raw dictionary in the step result**: the UI showed Python dict text. Now "would run: revoke_sessions on alice".
2. **Convoluted containment status rule**: rewritten with named counts.
3. **Ambiguous test selector**: two approval buttons for two contain steps; the test now selects the first.

## Not tested
Real identity providers or firewalls (no real adapter exists), concurrent approvers, approval expiry, playbook versioning, large incident volumes, clean-machine install.
