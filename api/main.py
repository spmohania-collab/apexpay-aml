from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware

from db.connection import connect, placeholder
from agents.graph import GRAPH, Command

app = FastAPI(title="ApexPay AML API", version="1.0.0")


@app.get("/health")
def health():
    return {"status": "ok"}
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

INVESTIGATION_CACHE: dict[str, dict[str, Any]] = {}


def _ph(conn):
    return placeholder(conn)


def _fetch_alert(conn, alert_id: str):
    ph = _ph(conn)
    cur = conn.cursor()
    cur.execute(
        f"SELECT alert_id, merchant_id, triggered_txn_id, trigger_reason, status, created_at "
        f"FROM alerts WHERE alert_id = {ph}",
        (alert_id,),
    )
    row = cur.fetchone()
    if row is None:
        return None
    if hasattr(row, "keys"):
        return dict(row)
    cols = [c[0] for c in cur.description]
    return dict(zip(cols, row))


def _audit_for_alert(conn, alert_id: str):
    ph = _ph(conn)
    cur = conn.cursor()
    cur.execute(
        f"SELECT risk_level, confidence_score, verdict FROM compliance_audit_logs "
        f"WHERE alert_id = {ph} ORDER BY created_at DESC LIMIT 1",
        (alert_id,),
    )
    row = cur.fetchone()
    if row is None:
        return None
    if hasattr(row, "keys"):
        return dict(row)
    cols = [c[0] for c in cur.description]
    return dict(zip(cols, row))


@app.get("/api/alerts")
def list_alerts(status: str | None = Query(default=None)):
    conn = connect()
    try:
        ph = _ph(conn)
        if status:
            cur = conn.cursor()
            cur.execute(
                f"SELECT alert_id, merchant_id, triggered_txn_id, trigger_reason, status, created_at "
                f"FROM alerts WHERE status = {ph} ORDER BY created_at DESC",
                (status.upper(),),
            )
        else:
            cur = conn.cursor()
            cur.execute(
                "SELECT alert_id, merchant_id, triggered_txn_id, trigger_reason, status, created_at "
                "FROM alerts ORDER BY created_at DESC"
            )
        rows = cur.fetchall()
        cols = [c[0] for c in cur.description]
        alerts = []
        for row in rows:
            d = dict(zip(cols, row)) if not hasattr(row, "keys") else dict(row)
            audit = _audit_for_alert(conn, d["alert_id"])
            cached = INVESTIGATION_CACHE.get(d["alert_id"], {})
            verdict = cached.get("final_verdict")
            alerts.append(
                {
                    "alert_id": d["alert_id"],
                    "merchant_id": d["merchant_id"],
                    "triggered_txn_id": d["triggered_txn_id"],
                    "trigger_reason": d["trigger_reason"],
                    "status": d["status"],
                    "created_at": d["created_at"],
                    "risk_level": (audit or {}).get("risk_level") or (getattr(verdict, "risk_level", None) if verdict else None),
                    "confidence_score": (audit or {}).get("confidence_score") or (getattr(verdict, "confidence_score", None) if verdict else None),
                }
            )
        return {"alerts": alerts, "count": len(alerts)}
    finally:
        conn.close()


@app.post("/api/alerts/{alert_id}/investigate")
def investigate_alert(alert_id: str):
    conn = connect()
    try:
        alert = _fetch_alert(conn, alert_id)
        if alert is None:
            raise HTTPException(status_code=404, detail="Alert not found")
    finally:
        conn.close()

    initial_state = {
        "alert_id": alert_id,
        "merchant_id": alert["merchant_id"],
        "triggered_txn_id": alert["triggered_txn_id"],
        "execution_trace": [],
    }
    config = {"configurable": {"thread_id": alert_id}}
    result = GRAPH.invoke(initial_state, config=config)

    if "__interrupt__" in result:
        # mark pending review
        conn = connect()
        try:
            cur = conn.cursor()
            cur.execute(f"UPDATE alerts SET status = {_ph(conn)} WHERE alert_id = {_ph(conn)}", ("PENDING_REVIEW", alert_id))
            conn.commit()
        finally:
            conn.close()
        INVESTIGATION_CACHE[alert_id] = result
        verdict = result.get("final_verdict")
        return {
            "alert_id": alert_id,
            "status": "PENDING_REVIEW",
            "verdict": verdict.model_dump() if verdict and hasattr(verdict, "model_dump") else verdict,
            "risk_level": getattr(verdict, "risk_level", None),
            "confidence_score": getattr(verdict, "confidence_score", None),
        }

    verdict = result.get("final_verdict")
    INVESTIGATION_CACHE[alert_id] = result
    # status updated by graph (AUTO_CLOSED)
    return {
        "alert_id": alert_id,
        "status": result.get("alert_status_update", "AUTO_CLOSED"),
        "verdict": verdict.model_dump() if verdict and hasattr(verdict, "model_dump") else verdict,
        "risk_level": getattr(verdict, "risk_level", None),
        "confidence_score": getattr(verdict, "confidence_score", None),
    }


@app.get("/api/alerts/{alert_id}/packet")
def get_packet(alert_id: str):
    cached = INVESTIGATION_CACHE.get(alert_id)
    conn = connect()
    try:
        alert = _fetch_alert(conn, alert_id)
        if alert is None:
            raise HTTPException(status_code=404, detail="Alert not found")
    finally:
        conn.close()

    if cached is None:
        raise HTTPException(status_code=404, detail="No investigation found for alert")

    kyb = cached.get("kyb_profile")
    metrics = cached.get("forensics_metrics")
    citations = cached.get("policy_citations", [])
    trace = cached.get("execution_trace", [])
    verdict = cached.get("final_verdict")

    return {
        "alert_id": alert_id,
        "merchant": kyb.model_dump() if kyb and hasattr(kyb, "model_dump") else kyb,
        "forensics": metrics.model_dump() if metrics and hasattr(metrics, "model_dump") else metrics,
        "policy_citations": [c.model_dump() if hasattr(c, "model_dump") else c for c in citations],
        "execution_trace": trace,
        "verdict": verdict.model_dump() if verdict and hasattr(verdict, "model_dump") else verdict,
        "human_decision": cached.get("human_decision"),
    }


@app.post("/api/alerts/{alert_id}/resolve")
def resolve_alert(alert_id: str, payload: dict[str, Any]):
    decision_raw = str(payload.get("decision", "")).upper()
    if decision_raw in ("APPROVE_ESCALATION", "APPROVE"):
        decision = "approve_escalation"
    elif decision_raw in ("OVERRIDE_FALSE_POSITIVE", "OVERRIDE"):
        decision = "override_close"
    else:
        raise HTTPException(status_code=400, detail="Invalid decision")

    analyst_id = payload.get("analyst_id") or payload.get("reviewer") or "HUMAN_ANALYST"
    notes = payload.get("notes", "")

    config = {"configurable": {"thread_id": alert_id}}
    result = GRAPH.invoke(
        Command(resume={"decision": decision, "reviewer": analyst_id, "notes": notes}),
        config=config,
    )
    INVESTIGATION_CACHE[alert_id] = result

    verdict = result.get("final_verdict")
    return {
        "alert_id": alert_id,
        "status": result.get("alert_status_update"),
        "decision": decision,
        "analyst_id": analyst_id,
        "verdict": verdict.model_dump() if verdict and hasattr(verdict, "model_dump") else verdict,
    }


@app.get("/api/metrics")
def metrics():
    conn = connect()
    try:
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) FROM alerts")
        total = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM alerts WHERE status = 'AUTO_CLOSED'")
        auto_closed = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM alerts WHERE status = 'PENDING_REVIEW'")
        pending = cur.fetchone()[0]
        cur.execute("SELECT COALESCE(AVG(confidence_score),0) FROM compliance_audit_logs")
        avg_conf = float(cur.fetchone()[0] or 0)
        cur.execute("SELECT COUNT(*) FROM compliance_audit_logs WHERE human_reviewer = 'SYSTEM_AUTO'")
        auto_audits = cur.fetchone()[0]
    finally:
        conn.close()

    auto_close_rate = (auto_closed / total * 100.0) if total else 0.0
    hours_saved = auto_closed * 0.5
    return {
        "total_alerts": total,
        "auto_closed": auto_closed,
        "pending_hitl": pending,
        "auto_close_rate_pct": round(auto_close_rate, 2),
        "average_confidence_score": round(avg_conf, 4),
        "estimated_analyst_hours_saved": round(hours_saved, 2),
    }


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("api.main:app", host="0.0.0.0", port=8000, reload=True)
