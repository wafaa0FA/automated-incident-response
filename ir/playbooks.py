"""Playbooks: ordered steps for each alert type, with a kind that decides what the engine may do.

Step kinds:
- enrich:  read-only; reads only the data already in the incident (no lookups outside the record).
- contain: changes a system (disable an account, isolate a host). Needs an approver who is not the analyst who
           opened the incident. Protected assets are never contained automatically: they go to a human.
- notify:  drafts a message for a person to send. The engine never sends messages.
- human:   a person does the work and records completion.

Playbooks are data. Adding one does not add any capability: every action is still run through the adapter layer,
which is simulated in this project.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Step:
    key: str
    kind: str          # enrich | contain | notify | human
    action: str        # adapter method name, or "" for human/notify steps
    text: str


PLAYBOOKS: dict[str, dict] = {
    "phishing_click": {
        "title": "User clicked a phishing link",
        "severity": "high",
        "steps": [
            Step("scope", "enrich", "", "List other recipients of the same message from the alert record."),
            Step("revoke_sessions", "contain", "revoke_sessions", "Revoke the user's active sessions and tokens."),
            Step("reset_password", "contain", "reset_password", "Force a password reset at next sign-in."),
            Step("notify_user", "notify", "", "Draft a short note to the user explaining what to do and what not to do."),
            Step("review_mail", "human", "", "Review mailbox rules and forwarding for changes made after the click."),
        ],
    },
    "account_compromise": {
        "title": "Account shows signs of compromise",
        "severity": "critical",
        "steps": [
            Step("scope", "enrich", "", "List the sign-in locations and times from the alert record."),
            Step("disable_account", "contain", "disable_account", "Disable the account (not deletion)."),
            Step("revoke_sessions", "contain", "revoke_sessions", "Revoke all sessions and refresh tokens."),
            Step("notify_manager", "notify", "", "Draft a message to the account owner's manager."),
            Step("review_privilege", "human", "", "Review what the account could reach and what it did."),
        ],
    },
    "malware_on_host": {
        "title": "Malware detected on a workstation",
        "severity": "high",
        "steps": [
            Step("scope", "enrich", "", "List the processes and hashes named in the alert."),
            Step("isolate_host", "contain", "isolate_host", "Isolate the host from the network, keep it powered on."),
            Step("collect", "human", "", "Collect a memory image and triage files under change control."),
            Step("notify_user", "notify", "", "Draft a note to the device owner."),
        ],
    },
    "password_spray": {
        "title": "Password spray from one source",
        "severity": "medium",
        "steps": [
            Step("scope", "enrich", "", "List the accounts targeted and the outcome for each from the alert record."),
            Step("block_source", "contain", "block_source", "Block the source address at the perimeter for 24 hours."),
            Step("notify_owners", "notify", "", "Draft a note to owners of any account with a successful sign-in."),
            Step("review", "human", "", "Review successful sign-ins from that source in the last 7 days."),
        ],
    },
}

CONTAIN_ACTIONS = {s.action for p in PLAYBOOKS.values() for s in p["steps"] if s.kind == "contain"}


def playbook_for(alert_type: str) -> dict | None:
    return PLAYBOOKS.get(alert_type)
