import pytest

from ir.adapters import AdapterError, SimulatedAdapter
from ir.playbooks import CONTAIN_ACTIONS, PLAYBOOKS
from ir.service import IncidentService, IRError


@pytest.fixture()
def svc():
    return IncidentService(":memory:")


def finish_all_steps(s, iid, analyst="analyst.one", approver="analyst.two"):
    inc = s.get(iid)
    for st in inc["steps"]:
        if st["kind"] == "contain" and st["state"] == "pending":
            s.approve(iid, st["step_key"], approver)
        if st["state"] != "done":
            s.complete(iid, st["step_key"], analyst)
    return s.get(iid)


def test_playbook_steps_created_in_order(svc):
    inc = svc.open_incident("analyst.one", "account_compromise", "svc-backup")
    assert [x["step_key"] for x in inc["steps"]] == [x.key for x in PLAYBOOKS["account_compromise"]["steps"]]
    assert inc["severity"] == "critical" and inc["status"] == "open"


def test_unknown_alert_and_empty_fields_rejected(svc):
    with pytest.raises(IRError):
        svc.open_incident("a", "zero_day_magic", "host")
    with pytest.raises(IRError):
        svc.open_incident("", "phishing_click", "alice")
    with pytest.raises(IRError):
        svc.open_incident("a", "phishing_click", "x" * 121)


def test_contain_step_needs_approval_before_running(svc):
    inc = svc.open_incident("analyst.one", "phishing_click", "alice")
    with pytest.raises(IRError, match="needs approval"):
        svc.complete(inc["id"], "revoke_sessions", "analyst.one")


def test_separation_of_duties_for_approval(svc):
    inc = svc.open_incident("analyst.one", "phishing_click", "alice")
    with pytest.raises(IRError, match="separation of duties"):
        svc.approve(inc["id"], "revoke_sessions", "Analyst.One")


def test_only_contain_steps_take_approval(svc):
    inc = svc.open_incident("analyst.one", "phishing_click", "alice")
    with pytest.raises(IRError, match="does not need approval"):
        svc.approve(inc["id"], "scope", "analyst.two")


def test_approved_contain_step_calls_adapter_once(svc):
    inc = svc.open_incident("analyst.one", "phishing_click", "alice")
    svc.approve(inc["id"], "revoke_sessions", "analyst.two")
    out = svc.complete(inc["id"], "revoke_sessions", "analyst.one")
    step = next(s for s in out["steps"] if s["step_key"] == "revoke_sessions")
    assert step["result"] == "would run: revoke_sessions on alice"
    assert len(svc.adapter.calls) == 1 and svc.adapter.calls[0]["target"] == "alice"
    with pytest.raises(IRError, match="already done"):
        svc.complete(inc["id"], "revoke_sessions", "analyst.one")


def test_protected_asset_escalated_and_never_contained(svc):
    inc = svc.open_incident("analyst.two", "malware_on_host", "dc-01")
    assert inc["severity"] == "critical" and inc["protected"] is True
    svc.approve(inc["id"], "isolate_host", "analyst.one")
    with pytest.raises(IRError, match="protected asset"):
        svc.complete(inc["id"], "isolate_host", "analyst.one")
    assert svc.adapter.calls == []


def test_contained_status_when_all_contain_steps_done(svc):
    inc = svc.open_incident("analyst.one", "account_compromise", "svc-backup")
    done = finish_all_steps(svc, inc["id"])
    assert done["status"] in ("contained", "in_progress")
    assert done["contained_at"] is not None
    assert sorted(c["action"] for c in svc.adapter.calls) == ["disable_account", "revoke_sessions"]


def test_close_requires_all_steps_and_lessons(svc):
    inc = svc.open_incident("analyst.one", "phishing_click", "alice")
    with pytest.raises(IRError, match="still pending"):
        svc.close(inc["id"], "analyst.one", "done")
    finish_all_steps(svc, inc["id"])
    with pytest.raises(IRError):
        svc.close(inc["id"], "analyst.one", "   ")
    closed = svc.close(inc["id"], "analyst.one", "Users need phishing training refresher.")
    assert closed["status"] == "closed"


def test_closed_incident_is_read_only(svc):
    inc = svc.open_incident("analyst.one", "password_spray", "203.0.113.50")
    finish_all_steps(svc, inc["id"])
    svc.close(inc["id"], "analyst.one", "Blocked for 24 hours.")
    with pytest.raises(IRError, match="closed"):
        svc.escalate(inc["id"], "analyst.two", "reopen?")


def test_escalation_recorded(svc):
    inc = svc.open_incident("analyst.one", "malware_on_host", "ws-204")
    out = svc.escalate(inc["id"], "analyst.one", "Needs the forensics team")
    assert out["status"] == "escalated" and out["audit"][-1]["action"] == "escalated"


def test_audit_is_ordered_and_complete(svc):
    inc = svc.open_incident("analyst.one", "phishing_click", "alice")
    svc.approve(inc["id"], "revoke_sessions", "analyst.two")
    svc.complete(inc["id"], "revoke_sessions", "analyst.one")
    actions = [a["action"] for a in svc.get(inc["id"])["audit"]]
    assert actions == ["opened", "approved", "completed"]


def test_adapter_refuses_unknown_action_and_is_dry_run_by_default():
    a = SimulatedAdapter()
    assert a.dry_run is True
    with pytest.raises(AdapterError):
        a.run("format_disk", "ws-1")


def test_every_contain_action_has_an_adapter():
    assert CONTAIN_ACTIONS <= set(SimulatedAdapter.ACTIONS)


def test_metrics_report_adapter_mode(svc):
    m = svc.metrics()
    assert m["adapter_mode"] == "dry run" and m["total"] == 0
