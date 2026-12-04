# Automated Incident Response

![Overview](screenshots/overview.png)

A **playbook engine** for security incidents. An alert opens an incident with a playbook of ordered steps. Read-only enrichment and drafting run on their own. Steps that change a system need an approver who did not open the incident. Protected assets are never contained automatically. Every action goes into an append-only audit trail.

> **Simulated actions only.** The only adapter in this project records what it would do and changes nothing. No real account, host or firewall is touched. Playbooks are not run by an external workflow tool (see the design choice below).

## Problem statement
Responders lose time on the same steps for each alert, and automation that acts without a person is risky: a containment step on a domain controller, or on the wrong account, can cause more harm than the attack. The engine automates the sequence and the record, and keeps the decision to change a system with a second person.

## Objectives
- Map each alert type to a playbook with explicit step kinds: enrich, contain, notify, human.
- Require a second person's approval before any contain step runs.
- Never auto-contain a protected asset; escalate it to a person.
- Record every decision and action in an audit trail that can only grow.
- Measure time to containment from the timestamps.

## Features
| Area | Detail |
|---|---|
| Playbooks | four: phishing click, account compromise, malware on host, password spray |
| Step kinds | `enrich` (read-only), `contain` (approval first), `notify` (draft only; never sent), `human` (recorded by a person) |
| Approval | the analyst who opened the incident cannot approve its containment (case-insensitive name check) |
| Protected assets | dc-01, dc-02, payroll-db, edge-fw-01: severity raised to critical; containment refused |
| Lifecycle | open → in progress → contained → closed, or escalated; closing needs every step done and lessons learned |
| Adapter | simulated only; dry run by default; unknown actions refused |
| Metrics | status counts, adapter calls, minutes from open to containment |
| UI | vanilla JS, DOM-built, strict CSP |

## Architecture
```mermaid
flowchart LR
  A[Alert] --> P[playbook for alert type]
  P --> S[steps: enrich, contain, notify, human]
  S -->|contain| G{approved by someone else?}
  G -->|yes, not protected| AD[simulated adapter, dry run]
  G -->|protected asset| H[refused: a person acts]
  S --> AU[(audit, append-only)]
  AD --> AU
```

## Design choice: no external workflow tool
The plan named n8n as an option. This project keeps the playbooks and approval rules in tested Python instead. The reasons: the approval and protected-asset rules must be enforced in code, a visual workflow tool would need its own image download and credentials, and a workflow that is only drawn is hard to test. An integration with a workflow tool could be added later behind the same adapter interface.

## Technology stack
Python 3.13, FastAPI, Uvicorn, Pydantic, SQLite (stdlib), pytest, httpx, Playwright (Edge channel, E2E and screenshot only).

## Installation
```powershell
cd 18-automated-incident-response
python -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
```

## Usage
```powershell
$env:IR_DB="$PWD\ir.db"
python -m uvicorn ir.app:create_app --factory --host 127.0.0.1 --port 8970
```
Open http://127.0.0.1:8970, open an incident, approve a containment step as a second person, then run it.

## Testing
```powershell
python -m pytest -q                              # playbooks, approvals, protected assets, lifecycle, API
$env:IR_E2E="1"; python -m pytest tests/e2e -q   # browser: open, approve, run, layout at 375 px
python -m pip_audit -r requirements.txt
gitleaks dir .
```

## Actual test results
Executed 2026-12-04; full detail in [reports/test-results.md](reports/test-results.md).
- **19 unit and API tests passed**; **1 browser E2E passed** (gated by `IR_E2E`).
- `pip-audit`: no known vulnerabilities. `gitleaks`: no leaks.
- Defects found and fixed: the step result showed a raw Python dictionary (now a readable summary); a containment status rule was convoluted (simplified); a browser test matched two approval buttons (scoped to the first).

## Security considerations
- Containment requires a second person by name; the name check is not identity proof (see SECURITY.md).
- Protected assets cannot be contained by the engine.
- Notification steps draft text only; nothing is sent.
- Audit rows are only inserted.
- No authentication; bind to loopback.

## Known limitations
- Simulated adapter only: the engine has not been tested against any real identity provider or firewall.
- Four playbooks with generic steps; they are not tuned to an organisation's processes.
- Names are typed by the caller; there is no SSO or directory lookup.
- Protected-asset list is fixed in code.
- Minutes-to-containment is measured on the simulated run, so it says nothing about real response times.

## Future improvements
A reviewed adapter for one identity provider in a lab tenant, directory-backed identities, a hash-chained audit, playbook versioning, and a dry-run report that shows what would change before any approval.

## Repository layout
`ir/` (`playbooks`, `adapters`, `service`, `app`, `static/`) · `samples/` (sample alerts) · `tests/` (+`tests/e2e`) · `reports/` · `screenshots/` · `SECURITY.md` · `CHANGELOG.md` · `LICENSE`
