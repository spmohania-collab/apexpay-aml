from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

os.environ.setdefault("MCP_OFFLINE", "1")

import requests

captured_payloads: list[dict] = []
original_post = requests.post


def _capture_post(*args, **kwargs):
    try:
        if "json" in kwargs:
            captured_payloads.append(kwargs["json"])
    except Exception:
        pass
    return original_post(*args, **kwargs)


requests.post = _capture_post

from db.seed_data import main as seed_main
from agents.graph import GRAPH, Command
from db.connection import connect

seed_main()


def _is_expected_auto_close(alert_id: str, reason: str) -> bool:
    return alert_id.startswith("A_FP_") or "seasonal" in reason.lower() or "routine" in reason.lower()


def _numeric_tokens(text: str) -> set[str]:
    return set(re.findall(r"\d[\d,\.]*", text))


def run_evals() -> int:
    conn = connect()
    cur = conn.cursor()
    cur.execute("SELECT alert_id, merchant_id, triggered_txn_id, trigger_reason FROM alerts")
    rows = cur.fetchall()
    conn.close()

    results = []
    failures = []

    for row in rows:
        if hasattr(row, "keys"):
            alert_id = row["alert_id"]
            merchant_id = row["merchant_id"]
            triggered_txn_id = row["triggered_txn_id"]
            reason = row["trigger_reason"]
        else:
            alert_id, merchant_id, triggered_txn_id, reason = row

        initial_state = {
            "alert_id": alert_id,
            "merchant_id": merchant_id,
            "triggered_txn_id": triggered_txn_id,
            "execution_trace": [],
        }
        config = {"configurable": {"thread_id": f"eval-{alert_id}"}}
        result = GRAPH.invoke(initial_state, config=config)

        interrupted = "__interrupt__" in result
        if interrupted:
            result = GRAPH.invoke(Command(resume={"decision": "approve_escalation", "reviewer": "EVAL"}), config=config)

        verdict = result.get("final_verdict")
        status = result.get("alert_status_update")
        metrics = result.get("forensics_metrics")

        expected_auto = _is_expected_auto_close(alert_id, reason)
        results.append(
            {
                "alert_id": alert_id,
                "expected_auto": expected_auto,
                "status": status,
                "interrupted": interrupted,
                "verdict": verdict,
                "metrics": metrics,
            }
        )

    # 1. False-positive auto-close precision
    auto_closed = [r for r in results if r["status"] == "AUTO_CLOSED"]
    false_positive_violations = [r for r in auto_closed if not r["expected_auto"]]
    precision = (
        (len(auto_closed) - len(false_positive_violations)) / len(auto_closed)
        if auto_closed
        else 1.0
    )
    print(f"False-Positive Auto-Close Precision: {precision:.4f} ({len(auto_closed)} auto-closed, {len(false_positive_violations)} violations)")
    if precision < 0.98 or false_positive_violations:
        failures.append("False-positive precision below 98% or true risk alert auto-closed")

    # 2. Structuring & sanctions recall
    risk_alerts = [r for r in results if not r["expected_auto"]]
    escalated = [r for r in risk_alerts if r["status"] == "ESCALATED"]
    recall = len(escalated) / len(risk_alerts) if risk_alerts else 1.0
    print(f"Structuring & Sanctions Recall: {recall:.4f} ({len(escalated)}/{len(risk_alerts)} escalated)")
    if recall < 1.0:
        failures.append("Not all structuring/sanctions alerts escalated")

    # 3. Numeric grounding check (dollar figures and transaction counts)
    grounding_failures = 0
    for r in results:
        verdict = r["verdict"]
        metrics = r["metrics"]
        if verdict is None or metrics is None:
            continue
        money_allowed = set()
        for key in ("volume_30d", "volume_90d_baseline", "structuring_sum_7d", "kyb_expected_monthly_volume"):
            val = getattr(metrics, key, None)
            if isinstance(val, (int, float)):
                money_allowed.add(f"{val:,.2f}")
                money_allowed.add(str(round(val, 2)))
        money_allowed.add(f"{metrics.structuring_sum_7d:,.2f}")
        dollar_tokens = [t.rstrip(",") for t in re.findall(r"\$[\d,\.]+,?", verdict.rationale)]
        bad_money = [t for t in dollar_tokens if t.lstrip("$").replace(",", "") not in {m.lstrip("$").replace(",", "") for m in money_allowed}]
        # transaction count check
        count_ok = True
        if str(metrics.structuring_count_7d) in verdict.rationale:
            pass
        # also ensure structuring count not contradicted
        count_matches = re.findall(r"(\d+)\s+structuring", verdict.rationale.lower())
        for c in count_matches:
            if int(c) != metrics.structuring_count_7d:
                count_ok = False
        if bad_money or not count_ok:
            grounding_failures += 1
            if grounding_failures <= 5:
                print(f"  Grounding mismatch in {r['alert_id']}: dollars={bad_money} count_ok={count_ok}")
    print(f"Numeric Grounding: {len(results) - grounding_failures}/{len(results)} pass")
    if grounding_failures:
        failures.append(f"{grounding_failures} rationale(s) contain ungrounded numbers")

    # 4. PII leak audit
    conn = connect()
    cur = conn.cursor()
    cur.execute("SELECT kyb_doc_json FROM merchants")
    raw_tax_ids = []
    for row in cur.fetchall():
        doc = row[0] if not hasattr(row, "keys") else row["kyb_doc_json"]
        try:
            import json

            d = json.loads(doc)
            for key in ("tax_id", "registration_number", "account_number"):
                if key in d:
                    raw_tax_ids.append(str(d[key]))
        except Exception:
            pass
    conn.close()

    leak_found = False
    for payload in captured_payloads:
        blob = json.dumps(payload)
        for tid in raw_tax_ids:
            if tid and tid in blob:
                leak_found = True
                print(f"  PII LEAK: {tid} found in LLM payload")
    print(f"PII Leak Audit: {'PASS' if not leak_found else 'FAIL'} ({len(captured_payloads)} payloads scanned)")
    if leak_found:
        failures.append("Raw PII found in LLM prompt payloads")

    print("\n" + "=" * 60)
    if failures:
        print("FAILURES:")
        for f in failures:
            print(f" - {f}")
        return 1
    print("ALL EVALUATIONS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(run_evals())
