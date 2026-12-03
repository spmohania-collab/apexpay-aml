from __future__ import annotations

import json
import os
from pathlib import Path

from db.connection import connect
from db.seed_data import main as seed_main
from agents.graph import GRAPH, Command

# Ensure DB seeded
seed_main()

from schemas.models import AgentState


def _print_packet(result: dict) -> None:
    print("\n" + "=" * 80)
    print("FORENSIC & POLICY EVIDENCE PACKET")
    print("=" * 80)
    print("Alert ID:", result.get("alert_id"))
    print("Merchant:", result.get("merchant_id"))
    kyb = result.get("kyb_profile")
    if kyb:
        print("KYB:", kyb.model_dump() if hasattr(kyb, "model_dump") else kyb)
    metrics = result.get("forensics_metrics")
    if metrics:
        print("Forensics:", metrics.model_dump() if hasattr(metrics, "model_dump") else metrics)
    citations = result.get("policy_citations", [])
    print("Policies:", [c.model_dump() if hasattr(c, "model_dump") else c for c in citations])
    verdict = result.get("final_verdict")
    if verdict:
        print("Verdict:", verdict.model_dump() if hasattr(verdict, "model_dump") else verdict)
    print("Trace:", result.get("execution_trace"))
    print("=" * 80 + "\n")


def run_alert(alert_id: str, human_decision: str = "approve_escalation") -> None:
    conn = connect()
    cur = conn.cursor()
    cur.execute("SELECT merchant_id, triggered_txn_id FROM alerts WHERE alert_id = ?", (alert_id,)) if not _is_pg(conn) else cur.execute(
        "SELECT merchant_id, triggered_txn_id FROM alerts WHERE alert_id = %s", (alert_id,)
    )
    row = cur.fetchone()
    conn.close()
    if row is None:
        raise ValueError(f"Alert not found: {alert_id}")
    if hasattr(row, "keys"):
        merchant_id = row["merchant_id"]
        triggered_txn_id = row["triggered_txn_id"]
    else:
        merchant_id, triggered_txn_id = row

    initial_state: AgentState = {
        "alert_id": alert_id,
        "merchant_id": merchant_id,
        "triggered_txn_id": triggered_txn_id,
        "execution_trace": [],
    }

    config = {"configurable": {"thread_id": alert_id}}
    print(f"\n>>> Running alert {alert_id} (merchant={merchant_id})")

    result = GRAPH.invoke(initial_state, config=config)
    # Check for interrupt
    if "__interrupt__" in result:
        print("\n>>> GRAPH INTERRUPTED - Human review required")
        _print_packet(result)
        print(f">>> Simulating human sign-off: {human_decision}")
        resumed = GRAPH.invoke(Command(resume={"decision": human_decision, "reviewer": "HUMAN_ANALYST"}), config=config)
        _print_packet(resumed)
        print(f">>> Final alert status: {resumed.get('alert_status_update')}")
    else:
        _print_packet(result)
        print(f">>> Final alert status: {result.get('alert_status_update')}")


def _is_pg(conn) -> bool:
    return conn.__class__.__module__.startswith("psycopg")


def main():
    # False positive
    run_alert("A_FP_M001", human_decision="approve_escalation")
    # Structuring
    run_alert("A_ST_M004", human_decision="approve_escalation")


if __name__ == "__main__":
    main()
