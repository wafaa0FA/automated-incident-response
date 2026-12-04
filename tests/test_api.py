from fastapi.testclient import TestClient

from ir.app import create_app


def client():
    return TestClient(create_app(":memory:"))


def test_headers_and_index():
    c = client()
    r = c.get("/")
    assert r.status_code == 200 and "Incident Response" in r.text
    assert r.headers["x-frame-options"] == "DENY"
    assert "default-src 'self'" in r.headers["content-security-policy"]


def test_open_approve_complete_over_http():
    c = client()
    inc = c.post("/api/incidents", json={"analyst": "analyst.one", "alert_type": "phishing_click", "subject": "alice"}).json()
    iid = inc["id"]
    assert c.post(f"/api/incidents/{iid}/complete", json={"step": "revoke_sessions", "actor": "analyst.one"}).status_code == 400
    assert c.post(f"/api/incidents/{iid}/approve", json={"step": "revoke_sessions", "actor": "analyst.one"}).status_code == 400
    assert c.post(f"/api/incidents/{iid}/approve", json={"step": "revoke_sessions", "actor": "analyst.two"}).status_code == 200
    assert c.post(f"/api/incidents/{iid}/complete", json={"step": "revoke_sessions", "actor": "analyst.one"}).status_code == 200


def test_not_found_and_validation():
    c = client()
    assert c.get("/api/incidents/404").status_code == 404
    assert c.post("/api/incidents", json={"analyst": "a", "alert_type": "phishing_click", "subject": "s" * 121}).status_code == 422
    assert c.post("/api/incidents", json={"analyst": "a", "alert_type": "nope", "subject": "s"}).status_code == 400


def test_metrics_endpoint():
    c = client()
    c.post("/api/incidents", json={"analyst": "a", "alert_type": "password_spray", "subject": "203.0.113.50"})
    m = c.get("/api/metrics").json()
    assert m["total"] == 1 and m["adapter_mode"] == "dry run"
