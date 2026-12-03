from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

os.environ.setdefault("MCP_OFFLINE", "1")

from fastapi.testclient import TestClient

from db.seed_data import main as seed_main
from api.main import app

seed_main()

client = TestClient(app)


def test_false_positive_auto_close():
    # pick a false positive alert
    resp = client.get("/api/alerts", params={"status": "OPEN"})
    assert resp.status_code == 200
    alerts = resp.json()["alerts"]
    fp = next(a for a in alerts if a["alert_id"].startswith("A_FP_"))
    r = client.post(f"/api/alerts/{fp['alert_id']}/investigate")
    assert r.status_code == 200
    data = r.json()
    assert data["status"] == "AUTO_CLOSED"


def test_structuring_hitl_resolve():
    resp = client.get("/api/alerts", params={"status": "OPEN"})
    alerts = resp.json()["alerts"]
    st = next(a for a in alerts if a["alert_id"].startswith("A_ST_"))
    r = client.post(f"/api/alerts/{st['alert_id']}/investigate")
    assert r.status_code == 200
    assert r.json()["status"] == "PENDING_REVIEW"

    # packet available
    p = client.get(f"/api/alerts/{st['alert_id']}/packet")
    assert p.status_code == 200

    # resolve
    res = client.post(
        f"/api/alerts/{st['alert_id']}/resolve",
        json={"decision": "APPROVE_ESCALATION", "analyst_id": "analyst_42", "notes": "confirmed"},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "ESCALATED"

    # verify audit log has reviewer
    from db.connection import connect

    conn = connect()
    cur = conn.cursor()
    cur.execute("SELECT human_reviewer FROM compliance_audit_logs WHERE alert_id = ?", (st["alert_id"],))
    row = cur.fetchone()
    conn.close()
    assert row is not None
    reviewer = row[0] if not hasattr(row, "keys") else row["human_reviewer"]
    assert reviewer == "analyst_42"
