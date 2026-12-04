"""Incident service: alert intake, playbook steps, approval gates, protected assets and an append-only audit trail.

Rules enforced here (not in the UI):
- A step runs only after the previous steps in its playbook are done.
- A contain step needs an approval by a person other than the analyst who opened the incident.
- A protected asset is never contained automatically: its contain steps are refused with a reason.
- Actions go through the adapter; with the simulated adapter nothing real changes.
- Closing an incident needs a lessons-learned note. Closed incidents are read-only.
- Audit rows are only inserted.
"""
from __future__ import annotations

import sqlite3
from datetime import datetime, timezone

from .adapters import SimulatedAdapter
from .playbooks import playbook_for

PROTECTED = {"dc-01", "dc-02", "payroll-db", "edge-fw-01"}   # never contained automatically
MAX_TEXT = 500
SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (
  id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, alert_type TEXT NOT NULL,
  subject TEXT NOT NULL, severity TEXT NOT NULL, opened_by TEXT NOT NULL, status TEXT NOT NULL,
  opened_at TEXT NOT NULL, contained_at TEXT, closed_at TEXT, lessons TEXT);
CREATE TABLE IF NOT EXISTS steps (
  incident_id INTEGER NOT NULL REFERENCES incidents(id), step_key TEXT NOT NULL, kind TEXT NOT NULL,
  action TEXT NOT NULL, text TEXT NOT NULL, state TEXT NOT NULL, approver TEXT, done_by TEXT, done_at TEXT,
  result TEXT, PRIMARY KEY (incident_id, step_key));
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id INTEGER NOT NULL, at TEXT NOT NULL,
  actor TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL);
"""


class IRError(ValueError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _text(value: str, label: str, limit: int = MAX_TEXT) -> str:
    v = (value or "").strip()
    if not v or len(v) > limit:
        raise IRError(f"{label} is required (max {limit} characters)")
    return v


class IncidentService:
    def __init__(self, path: str = ":memory:", adapter: SimulatedAdapter | None = None, clock=_now) -> None:
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        self.adapter = adapter or SimulatedAdapter()
        self.clock = clock

    # ---- helpers
    def _audit(self, iid: int, actor: str, action: str, detail: str) -> None:
        self.db.execute("INSERT INTO audit (incident_id, at, actor, action, detail) VALUES (?,?,?,?,?)",
                        (iid, self.clock(), actor, action, detail[:MAX_TEXT]))

    def _incident(self, iid: int):
        row = self.db.execute("SELECT * FROM incidents WHERE id=?", (iid,)).fetchone()
        if row is None:
            raise LookupError("incident not found")
        return row

    def _open(self, row) -> None:
        if row["status"] == "closed":
            raise IRError("incident is closed and cannot change")

    def _step(self, iid: int, key: str):
        row = self.db.execute("SELECT * FROM steps WHERE incident_id=? AND step_key=?", (iid, key)).fetchone()
        if row is None:
            raise IRError(f"no step {key!r} in this playbook")
        return row

    # ---- operations
    def open_incident(self, opened_by: str, alert_type: str, subject: str, severity_hint: str = "") -> dict:
        opened_by = _text(opened_by, "analyst", 80)
        subject = _text(subject, "subject", 120)
        pb = playbook_for(alert_type)
        if pb is None:
            raise IRError(f"no playbook for alert type {alert_type!r}")
        severity = pb["severity"]
        if subject.lower() in PROTECTED:
            severity = "critical"
        now = self.clock()
        cur = self.db.execute(
            "INSERT INTO incidents (title, alert_type, subject, severity, opened_by, status, opened_at) VALUES (?,?,?,?,?,?,?)",
            (pb["title"], alert_type, subject, severity, opened_by, "open", now))
        iid = cur.lastrowid
        for s in pb["steps"]:
            self.db.execute("INSERT INTO steps (incident_id, step_key, kind, action, text, state) VALUES (?,?,?,?,?,?)",
                            (iid, s.key, s.kind, s.action, s.text, "pending"))
        detail = f"{alert_type} on {subject}, severity {severity}"
        if subject.lower() in PROTECTED:
            detail += "; protected asset: contain steps need a person"
        self._audit(iid, opened_by, "opened", detail)
        self.db.commit()
        return self.get(iid)

    def approve(self, iid: int, step_key: str, approver: str) -> dict:
        approver = _text(approver, "approver", 80)
        row = self._incident(iid)
        self._open(row)
        step = self._step(iid, step_key)
        if step["kind"] != "contain":
            raise IRError(f"{step_key} does not need approval")
        if approver.lower() == row["opened_by"].lower():
            raise IRError("separation of duties: the analyst who opened the incident cannot approve its containment")
        if step["state"] != "pending":
            raise IRError(f"{step_key} is {step['state']}")
        self.db.execute("UPDATE steps SET state='approved', approver=? WHERE incident_id=? AND step_key=?",
                        (approver, iid, step_key))
        self._audit(iid, approver, "approved", step_key)
        self.db.commit()
        return self.get(iid)

    def complete(self, iid: int, step_key: str, actor: str) -> dict:
        actor = _text(actor, "actor", 80)
        row = self._incident(iid)
        self._open(row)
        step = self._step(iid, step_key)
        if step["state"] == "done":
            raise IRError(f"{step_key} is already done")
        now = self.clock()
        result = ""
        if step["kind"] == "contain":
            if step["state"] != "approved":
                raise IRError(f"{step_key} needs approval before it runs")
            if row["subject"].lower() in PROTECTED:
                raise IRError("protected asset: containment is not automated here; a person must act and record it")
            rec = self.adapter.run(step["action"], row["subject"])
            result = f"{rec['status'].replace('_', ' ')}: {rec['action']} on {rec['target']}"
        elif step["kind"] == "enrich" or step["kind"] == "notify":
            result = "recorded by analyst"
        self.db.execute("UPDATE steps SET state='done', done_by=?, done_at=?, result=? WHERE incident_id=? AND step_key=?",
                        (actor, now, result, iid, step_key))
        self._audit(iid, actor, "completed", step_key + (f" -> {result}" if result else ""))
        total_contain = self.db.execute(
            "SELECT COUNT(*) FROM steps WHERE incident_id=? AND kind='contain'", (iid,)).fetchone()[0]
        open_contain = self.db.execute(
            "SELECT COUNT(*) FROM steps WHERE incident_id=? AND kind='contain' AND state!='done'", (iid,)).fetchone()[0]
        if total_contain and open_contain == 0 and row["contained_at"] is None:
            self.db.execute("UPDATE incidents SET contained_at=?, status='contained' WHERE id=?", (now, iid))
            self._audit(iid, "system", "contained", "all containment steps done")
        elif row["status"] == "open":
            self.db.execute("UPDATE incidents SET status='in_progress' WHERE id=?", (iid,))
        self.db.commit()
        return self.get(iid)

    def escalate(self, iid: int, actor: str, reason: str) -> dict:
        actor = _text(actor, "actor", 80)
        reason = _text(reason, "reason", 300)
        row = self._incident(iid)
        self._open(row)
        self._audit(iid, actor, "escalated", reason)
        self.db.execute("UPDATE incidents SET status='escalated' WHERE id=?", (iid,))
        self.db.commit()
        return self.get(iid)

    def close(self, iid: int, actor: str, lessons: str) -> dict:
        actor = _text(actor, "actor", 80)
        lessons = _text(lessons, "lessons learned", 2000)
        row = self._incident(iid)
        self._open(row)
        pending = self.db.execute("SELECT COUNT(*) FROM steps WHERE incident_id=? AND state!='done'", (iid,)).fetchone()[0]
        if pending:
            raise IRError(f"{pending} step(s) still pending; finish or record them before closing")
        now = self.clock()
        self.db.execute("UPDATE incidents SET status='closed', closed_at=?, lessons=? WHERE id=?", (now, lessons, iid))
        self._audit(iid, actor, "closed", "lessons recorded")
        self.db.commit()
        return self.get(iid)

    def get(self, iid: int) -> dict:
        row = self._incident(iid)
        out = dict(row)
        out["steps"] = [dict(s) for s in self.db.execute("SELECT * FROM steps WHERE incident_id=? ORDER BY rowid", (iid,))]
        out["audit"] = [dict(a) for a in self.db.execute("SELECT at, actor, action, detail FROM audit WHERE incident_id=? ORDER BY id", (iid,))]
        out["protected"] = row["subject"].lower() in PROTECTED
        out["minutes_to_contain"] = _minutes(row["opened_at"], row["contained_at"])
        return out

    def list(self) -> list[dict]:
        return [dict(r) for r in self.db.execute(
            "SELECT id, title, subject, severity, status, opened_at FROM incidents ORDER BY id DESC")]

    def metrics(self) -> dict:
        rows = self.db.execute("SELECT status, COUNT(*) n FROM incidents GROUP BY status").fetchall()
        return {"by_status": {r["status"]: r["n"] for r in rows},
                "total": sum(r["n"] for r in rows),
                "adapter_calls": len(self.adapter.calls),
                "adapter_mode": "dry run" if self.adapter.dry_run else "simulated (no real adapter exists)"}


def _minutes(start: str, end: str | None):
    if not end:
        return None
    a = datetime.fromisoformat(start)
    b = datetime.fromisoformat(end)
    return round((b - a).total_seconds() / 60, 1)
