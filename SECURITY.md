# Security Policy

## Scope
A playbook engine with a simulated adapter. It changes no real system.

## Reporting
Open an issue, or contact the owner privately. Do not post real incident data, host names or addresses publicly.

## Controls in this build
- Containment needs a second person; protected assets are refused.
- Notifications are drafts only.
- Unknown adapter actions refused; dry run by default.
- Input length limits; SQLite parameterised queries; strict CSP and frame headers; text rendered with `textContent`.

## Known gaps
No authentication; the separation-of-duties check compares names the caller typed; the audit trail is not tamper-evident; a real adapter would need its own credential handling and review.
