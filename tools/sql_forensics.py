from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

from db.connection import is_postgres, placeholder
from schemas.models import ForensicsMetrics


def _ph(conn: Any) -> str:
    return placeholder(conn)


import re


def validate_read_only_sql(sql: str) -> None:
    normalized = (sql or "").strip().rstrip(";").strip()
    if not normalized:
        raise ValueError("Empty SQL statement")
    if not re.match(r"^(SELECT|WITH)\b", normalized, re.IGNORECASE):
        raise ValueError("Only SELECT/WITH statements are allowed")
    forbidden = re.compile(r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|TRUNCATE|GRANT|REVOKE|ATTACH|COPY|PRAGMA)\b", re.IGNORECASE)
    if forbidden.search(normalized):
        raise ValueError("Mutating or dangerous SQL detected")
    if ";" in normalized:
        raise ValueError("Multiple statements are not allowed")


def _execute(conn: Any, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    validate_read_only_sql(sql)
    cur = conn.cursor()
    cur.execute(sql, params)
    columns = [c[0] for c in (cur.description or [])]
    rows = cur.fetchall()
    result = []
    for row in rows:
        if isinstance(row, dict):
            result.append(row)
        elif hasattr(row, "keys"):
            result.append(dict(row))
        else:
            result.append(dict(zip(columns, row)))
    return result


def _scalar(conn: Any, sql: str, params: tuple[Any, ...] = ()) -> Any:
    rows = _execute(conn, sql, params)
    if not rows:
        return None
    first = rows[0]
    return list(first.values())[0] if isinstance(first, dict) else first[0]


def _json_loads(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return {}
    return {}


def get_volume_metrics(conn: Any, merchant_id: str, as_of: datetime | None = None) -> dict[str, float]:
    """30-day volume vs 90-day baseline and KYB expected monthly volume ratio (read-only)."""
    if as_of is None:
        as_of = datetime.now(timezone.utc)
    ph = _ph(conn)
    thirty_start = as_of - timedelta(days=30)
    ninety_start = as_of - timedelta(days=90)

    vol_30 = _scalar(
        conn,
        f"SELECT COALESCE(SUM(amount), 0) FROM transactions WHERE merchant_id = {ph} "
        f"AND created_at >= {ph} AND created_at < {ph}",
        (merchant_id, thirty_start.isoformat(), as_of.isoformat()),
    )
    vol_90 = _scalar(
        conn,
        f"SELECT COALESCE(SUM(amount), 0) FROM transactions WHERE merchant_id = {ph} "
        f"AND created_at >= {ph} AND created_at < {ph}",
        (merchant_id, ninety_start.isoformat(), as_of.isoformat()),
    )
    # 90-day baseline normalized to monthly
    baseline_monthly = (float(vol_90 or 0) / 3.0) if vol_90 else 0.0
    return {
        "volume_30d": float(vol_30 or 0),
        "volume_90d_total": float(vol_90 or 0),
        "volume_90d_baseline_monthly": baseline_monthly,
    }


def get_structuring_metrics(conn: Any, merchant_id: str, days: int = 7) -> dict[str, Any]:
    """Count and sum of sub-$10,000 transactions ($9,000-$9,999) in recent window."""
    ph = _ph(conn)
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    count = _scalar(
        conn,
        f"SELECT COUNT(*) FROM transactions WHERE merchant_id = {ph} "
        f"AND amount >= 9000 AND amount < 10000 AND created_at >= {ph}",
        (merchant_id, cutoff),
    )
    total = _scalar(
        conn,
        f"SELECT COALESCE(SUM(amount), 0) FROM transactions WHERE merchant_id = {ph} "
        f"AND amount >= 9000 AND amount < 10000 AND created_at >= {ph}",
        (merchant_id, cutoff),
    )
    return {"structuring_count_7d": int(count or 0), "structuring_sum_7d": float(total or 0)}


def get_counterparty_concentration(conn: Any, merchant_id: str, days: int = 30) -> dict[str, Any]:
    ph = _ph(conn)
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    rows = _execute(
        conn,
        f"SELECT counterparty_name, COALESCE(SUM(amount),0) AS total "
        f"FROM transactions WHERE merchant_id = {ph} AND created_at >= {ph} "
        f"GROUP BY counterparty_name ORDER BY total DESC LIMIT 5",
        (merchant_id, cutoff),
    )
    grand = _scalar(
        conn,
        f"SELECT COALESCE(SUM(amount),0) FROM transactions WHERE merchant_id = {ph} AND created_at >= {ph}",
        (merchant_id, cutoff),
    )
    grand = float(grand or 0)
    if rows:
        top = rows[0]
        top_name = top["counterparty_name"]
        top_total = float(top["total"] or 0)
        top_pct = (top_total / grand * 100.0) if grand else 0.0
    else:
        top_name = "N/A"
        top_pct = 0.0
    return {
        "top_counterparty_name": top_name,
        "top_counterparty_pct": round(top_pct, 2),
        "grand_total_window": grand,
    }


def get_cross_border_breakdown(conn: Any, merchant_id: str, days: int = 30) -> dict[str, Any]:
    ph = _ph(conn)
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    rows = _execute(
        conn,
        f"SELECT counterparty_country, COALESCE(SUM(amount),0) AS total "
        f"FROM transactions WHERE merchant_id = {ph} AND created_at >= {ph} "
        f"GROUP BY counterparty_country ORDER BY total DESC",
        (merchant_id, cutoff),
    )
    breakdown = {r["counterparty_country"]: float(r["total"] or 0) for r in rows}
    countries = list(breakdown.keys())
    return {"cross_border_countries": countries, "cross_border_breakdown": breakdown}


def run_forensics(conn: Any, merchant_id: str, triggered_txn_id: str | None = None) -> ForensicsMetrics:
    """Deterministic forensics aggregation (all arithmetic in SQL/Python)."""
    volume = get_volume_metrics(conn, merchant_id)
    structuring = get_structuring_metrics(conn, merchant_id, days=7)
    concentration = get_counterparty_concentration(conn, merchant_id, days=30)
    cross_border = get_cross_border_breakdown(conn, merchant_id, days=30)

    # KYB expected monthly volume
    ph = _ph(conn)
    kyb_raw = _scalar(
        conn,
        f"SELECT kyb_doc_json FROM merchants WHERE merchant_id = {ph}",
        (merchant_id,),
    )
    kyb = _json_loads(kyb_raw)
    expected = float(kyb.get("expected_monthly_volume", 0) or 0)

    vol_30 = volume["volume_30d"]
    ratio = (vol_30 / expected) if expected > 0 else 0.0

    # High-risk flags (deterministic)
    flags: list[str] = []
    if ratio > 1.5:
        flags.append("VOLUME_SPIKE_OVER_KYB")
    if structuring["structuring_count_7d"] >= 3:
        flags.append("STRUCTURING_SUB_10K")
    high_risk_countries = {"IR", "KP", "SY", "RU", "CU", "VE"}
    if high_risk_countries.intersection(set(cross_border["cross_border_countries"])):
        flags.append("HIGH_RISK_CORRIDOR")
    if concentration["top_counterparty_pct"] >= 60.0:
        flags.append("COUNTERPARTY_CONCENTRATION")
    # Mismatched business category heuristic
    if kyb.get("industry") in {"Retail", "Software"} and any(
        c in high_risk_countries for c in cross_border["cross_border_countries"]
    ):
        flags.append("MISMATCHED_BUSINESS_CATEGORY")

    return ForensicsMetrics(
        merchant_id=merchant_id,
        volume_30d=round(vol_30, 2),
        volume_90d_baseline=round(volume["volume_90d_baseline_monthly"], 2),
        kyb_expected_monthly_volume=round(expected, 2),
        volume_ratio_30d_vs_kyb=round(ratio, 4),
        structuring_count_7d=structuring["structuring_count_7d"],
        structuring_sum_7d=round(structuring["structuring_sum_7d"], 2),
        top_counterparty_name=concentration["top_counterparty_name"],
        top_counterparty_pct=concentration["top_counterparty_pct"],
        cross_border_countries=cross_border["cross_border_countries"],
        cross_border_breakdown=cross_border["cross_border_breakdown"],
        high_risk_flags=flags,
    )
