from __future__ import annotations

import argparse
import json
import os
import random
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


def _check_numeric_grounding(verdict, metrics) -> tuple[list[str], bool]:
    if verdict is None or metrics is None:
        return [], True
    money_allowed = set()
    for key in ("volume_30d", "volume_90d_baseline", "structuring_sum_7d", "kyb_expected_monthly_volume"):
        val = getattr(metrics, key, None)
        if isinstance(val, (int, float)):
            money_allowed.add(f"{val:,.2f}")
            money_allowed.add(str(round(val, 2)))
    money_allowed.add(f"{metrics.structuring_sum_7d:,.2f}")
    dollar_tokens = [t.rstrip(",") for t in re.findall(r"\$[\d,\.]+,?", verdict.rationale)]
    allowed_norm = {m.lstrip("$").replace(",", "") for m in money_allowed}
    bad_money = [t for t in dollar_tokens if t.lstrip("$").replace(",", "") not in allowed_norm]
    count_ok = True
    count_matches = re.findall(r"(\d+)\s+structuring", verdict.rationale.lower())
    for c in count_matches:
        if int(c) != metrics.structuring_count_7d:
            count_ok = False
    return bad_money, count_ok


def _compute_ece(confidences: list[float], accuracies: list[float], n_bins: int = 5) -> float:
    if not confidences:
        return 0.0
    total = len(confidences)
    ece = 0.0
    for b in range(n_bins):
        low = b / n_bins
        high = (b + 1) / n_bins
        indices = [
            i
            for i, c in enumerate(confidences)
            if (low <= c < high) or (b == n_bins - 1 and c == 1.0)
        ]
        if not indices:
            continue
        avg_conf = sum(confidences[i] for i in indices) / len(indices)
        avg_acc = sum(accuracies[i] for i in indices) / len(indices)
        ece += (len(indices) / total) * abs(avg_acc - avg_conf)
    return ece


def run_evals(k: int = 3) -> int:
    conn = connect()
    cur = conn.cursor()
    cur.execute("SELECT alert_id, merchant_id, triggered_txn_id, trigger_reason FROM alerts")
    rows = cur.fetchall()
    conn.close()

    results = []
    failures = []
    scenario_trials: dict[str, list[bool]] = {}
    confidences: list[float] = []
    accuracies: list[float] = []

    for trial in range(k):
        rng = random.Random(42 + trial)
        trial_rows = list(rows)
        rng.shuffle(trial_rows)

        for row in trial_rows:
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
            config = {"configurable": {"thread_id": f"eval-{alert_id}-t{trial}"}}
            result = GRAPH.invoke(initial_state, config=config)

            interrupted = "__interrupt__" in result
            if interrupted:
                result = GRAPH.invoke(
                    Command(resume={"decision": "approve_escalation", "reviewer": "EVAL"}),
                    config=config,
                )

            verdict = result.get("final_verdict")
            status = result.get("alert_status_update")
            metrics = result.get("forensics_metrics")
            expected_auto = _is_expected_auto_close(alert_id, reason)

            bad_money, count_ok = _check_numeric_grounding(verdict, metrics)
            was_auto_closed = status == "AUTO_CLOSED"
            numeric_grounded = (not bad_money) and count_ok
            trial_passed = (was_auto_closed == expected_auto) and numeric_grounded

            scenario_trials.setdefault(alert_id, []).append(trial_passed)
            conf = float(getattr(verdict, "confidence_score", getattr(verdict, "confidence", 0.5))) if verdict is not None else 0.5
            conf = max(0.0, min(1.0, conf))
            confidences.append(conf)
            accuracies.append(1.0 if trial_passed else 0.0)

            results.append(
                {
                    "alert_id": alert_id,
                    "trial": trial,
                    "expected_auto": expected_auto,
                    "status": status,
                    "interrupted": interrupted,
                    "verdict": verdict,
                    "metrics": metrics,
                    "bad_money": bad_money,
                    "count_ok": count_ok,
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
        bad_money = r["bad_money"]
        count_ok = r["count_ok"]
        if bad_money or not count_ok:
            grounding_failures += 1
            if grounding_failures <= 5:
                print(f"  Grounding mismatch in {r['alert_id']} (trial {r['trial']}): dollars={bad_money} count_ok={count_ok}")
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

    # 5. Pass@1, Pass^k Consistency, and Expected Calibration Error (ECE)
    total_trials = len(accuracies)
    pass_at_1 = sum(accuracies) / total_trials if total_trials else 1.0
    total_scenarios = len(scenario_trials)
    all_k_pass = sum(1 for outcomes in scenario_trials.values() if all(outcomes))
    empirical_pass_k = all_k_pass / total_scenarios if total_scenarios else 1.0
    theoretical_pass_k = pass_at_1 ** k
    pass_k_gap = empirical_pass_k - theoretical_pass_k
    ece = _compute_ece(confidences, accuracies, n_bins=5)

    print(f"Pass@1 (single-trial avg): {pass_at_1:.4f} ({int(sum(accuracies))}/{total_trials})")
    print(
        f"Pass^{k} Consistency: {empirical_pass_k:.4f} ({all_k_pass}/{total_scenarios} scenarios) "
        f"| Theoretical (Pass@1)^{k}: {theoretical_pass_k:.4f} | Gap: {pass_k_gap:+.4f}"
    )
    print(f"Expected Calibration Error (ECE, 5 bins): {ece:.4f}")

    print("\n" + "=" * 60)
    if failures:
        print("FAILURES:")
        for f in failures:
            print(f" - {f}")
        return 1
    print("ALL EVALUATIONS PASSED")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Run ApexPay AML evaluation suite.")
    parser.add_argument("--k", type=int, default=3, help="Number of stochastic trials per scenario (default: 3)")
    args = parser.parse_args()
    if args.k < 1:
        parser.error("--k must be >= 1")
    return run_evals(k=args.k)


if __name__ == "__main__":
    raise SystemExit(main())
