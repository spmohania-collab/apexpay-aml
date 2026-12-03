from __future__ import annotations

import json
import os
import random
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from db.connection import connect, get_database_url, is_postgres, placeholder

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_SQL = (Path(__file__).parent / "schema.sql").read_text(encoding="utf-8")

RNG = random.Random(42)

MERCHANT_COUNT = 15
TXN_COUNT = 1000
ALERT_COUNT = 50


def _exec(conn, sql, params=()):
    cur = conn.cursor()
    cur.execute(sql, params)
    return cur


def _table_exists(conn, table):
    if is_postgres(conn):
        cur = conn.cursor()
        cur.execute(
            "SELECT 1 FROM information_schema.tables WHERE table_name = %s", (table,)
        )
        return cur.fetchone() is not None
    cur = conn.cursor()
    cur.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name=?", (table,)
    )
    return cur.fetchone() is not None


def init_schema(conn):
    if is_postgres(conn):
        with conn.cursor() as cur:
            cur.execute(SCHEMA_SQL)
        conn.commit()
        return

    # SQLite-compatible schema
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS merchants (
            merchant_id TEXT PRIMARY KEY,
            business_name TEXT NOT NULL,
            industry TEXT NOT NULL,
            expected_monthly_volume REAL NOT NULL,
            country TEXT NOT NULL,
            kyb_doc_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS transactions (
            txn_id TEXT PRIMARY KEY,
            merchant_id TEXT NOT NULL REFERENCES merchants(merchant_id),
            amount REAL NOT NULL,
            currency TEXT NOT NULL,
            counterparty_name TEXT NOT NULL,
            counterparty_country TEXT NOT NULL,
            status TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS alerts (
            alert_id TEXT PRIMARY KEY,
            merchant_id TEXT NOT NULL REFERENCES merchants(merchant_id),
            triggered_txn_id TEXT REFERENCES transactions(txn_id),
            trigger_reason TEXT NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('OPEN','PENDING_REVIEW','AUTO_CLOSED','ESCALATED')),
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS compliance_audit_logs (
            log_id TEXT PRIMARY KEY,
            alert_id TEXT NOT NULL REFERENCES alerts(alert_id),
            verdict TEXT NOT NULL,
            risk_level TEXT NOT NULL,
            confidence_score REAL NOT NULL,
            sql_evidence_json TEXT NOT NULL,
            policy_citations_json TEXT NOT NULL,
            human_reviewer TEXT,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_transactions_merchant_created ON transactions(merchant_id, created_at);
        CREATE INDEX IF NOT EXISTS idx_alerts_merchant ON alerts(merchant_id);
        CREATE INDEX IF NOT EXISTS idx_audit_alert ON compliance_audit_logs(alert_id);
        """
    )
    conn.commit()


def reset_tables(conn):
    for t in ("compliance_audit_logs", "alerts", "transactions", "merchants"):
        _exec(conn, f"DELETE FROM {t}")
    conn.commit()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _ts(dt: datetime) -> str:
    return dt.isoformat()


def seed_merchants(conn):
    industries = ["Retail", "Software", "Logistics", "Healthcare", "Hospitality", "Manufacturing"]
    countries = ["US", "GB", "DE", "SG", "AE", "IN"]
    merchants = []
    ph = placeholder(conn)
    for i in range(MERCHANT_COUNT):
        mid = f"M{i+1:03d}"
        industry = industries[i % len(industries)]
        expected = round(RNG.uniform(50000, 500000), 2)
        country = countries[i % len(countries)]
        kyb = {
            "business_name": f"Merchant {i+1} LLC",
            "industry": industry,
            "expected_monthly_volume": expected,
            "country": country,
            "approved_corridors": RNG.sample(["US", "GB", "DE", "SG", "CA", "AU"], k=3),
            "high_risk_industries": ["Gambling", "Crypto", "Arms"],
            "tax_id": f"XX-{RNG.randint(100000,999999)}",
            "registration_number": f"REG-{RNG.randint(1000,9999)}",
        }
        merchants.append((mid, kyb["business_name"], industry, expected, country, json.dumps(kyb), _ts(_now() - timedelta(days=180))))
    sql = (
        f"INSERT INTO merchants (merchant_id, business_name, industry, expected_monthly_volume, "
        f"country, kyb_doc_json, created_at) VALUES ({ph},{ph},{ph},{ph},{ph},{ph},{ph})"
    )
    for m in merchants:
        _exec(conn, sql, m)
    conn.commit()
    return [m[0] for m in merchants]


def seed_transactions(conn, merchant_ids):
    ph = placeholder(conn)
    merchants_meta = {}
    cur = conn.cursor()
    cur.execute("SELECT merchant_id, kyb_doc_json FROM merchants")
    for row in cur.fetchall():
        merchants_meta[row[0] if not isinstance(row, dict) else row["merchant_id"]] = json.loads(
            row[1] if not isinstance(row, dict) else row["kyb_doc_json"]
        )

    base_time = _now() - timedelta(days=95)
    rows = []
    txn_counter = 0

    # Helper to add txn
    def add_txn(mid, amount, country, days_offset, status="COMPLETED"):
        nonlocal txn_counter
        txn_counter += 1
        tid = f"T{txn_counter:06d}"
        created = base_time + timedelta(days=days_offset, hours=RNG.randint(0, 23), minutes=RNG.randint(0, 59))
        cp_name = RNG.choice(["Acme Corp", "Globex", "Initech", "Umbrella", "Hooli", "Soylent"])
        rows.append(
            (tid, mid, round(amount, 2), "USD", cp_name, country, status, _ts(created))
        )

    # Distribute ~1000 transactions
    # 1. False positive: legitimate seasonal spike for a few merchants
    fp_merchants = merchant_ids[:3]
    for mid in fp_merchants:
        meta = merchants_meta[mid]
        approved = meta["approved_corridors"]
        for d in range(0, 90, 3):
            # occasional large B2B payments within expected volume
            if RNG.random() < 0.35:
                add_txn(mid, RNG.uniform(5000, 25000), RNG.choice(approved), d)

    # 2. Structuring merchants
    struct_merchants = merchant_ids[3:6]
    recent_base = _now() - timedelta(days=2)
    for mid in struct_merchants:
        meta = merchants_meta[mid]
        approved = meta["approved_corridors"]
        for _ in range(RNG.randint(6, 9)):
            txn_counter += 1
            tid = f"T{txn_counter:06d}"
            created = recent_base + timedelta(hours=RNG.randint(0, 40), minutes=RNG.randint(0, 59))
            cp_name = RNG.choice(["Acme Corp", "Globex", "Initech", "Umbrella", "Hooli", "Soylent"])
            rows.append((tid, mid, round(RNG.uniform(9200, 9900), 2), "USD", cp_name, RNG.choice(approved), "COMPLETED", _ts(created)))

    # 3. High-risk / sanctions corridor
    hr_merchants = merchant_ids[6:9]
    high_risk_countries = ["IR", "KP", "SY", "RU"]
    hr_base = _now() - timedelta(days=15)
    for mid in hr_merchants:
        for _ in range(RNG.randint(5, 12)):
            txn_counter += 1
            tid = f"T{txn_counter:06d}"
            created = hr_base + timedelta(days=RNG.randint(0, 10), hours=RNG.randint(0, 23))
            cp_name = RNG.choice(["Acme Corp", "Globex", "Initech", "Umbrella", "Hooli", "Soylent"])
            rows.append((tid, mid, round(RNG.uniform(15000, 80000), 2), "USD", cp_name, RNG.choice(high_risk_countries), "COMPLETED", _ts(created)))

    # Fill remaining with normal traffic
    normal_merchants = merchant_ids[9:]
    while len(rows) < TXN_COUNT:
        mid = RNG.choice(normal_merchants + merchant_ids[:3])
        meta = merchants_meta[mid]
        approved = meta["approved_corridors"]
        country = RNG.choice(approved) if RNG.random() < 0.9 else RNG.choice(["US", "GB", "DE"])
        amount = RNG.choice([
            RNG.uniform(100, 2000),
            RNG.uniform(2000, 10000),
        ])
        add_txn(mid, amount, country, RNG.randint(0, 94))

    # Trim to exact count
    rows = rows[:TXN_COUNT]

    sql = (
        f"INSERT INTO transactions (txn_id, merchant_id, amount, currency, counterparty_name, "
        f"counterparty_country, status, created_at) VALUES ({ph},{ph},{ph},{ph},{ph},{ph},{ph},{ph})"
    )
    for r in rows:
        _exec(conn, sql, r)
    conn.commit()
    return rows


def seed_alerts(conn, merchant_ids, txn_rows):
    ph = placeholder(conn)
    # Map merchant -> txns
    by_merchant: dict[str, list[str]] = {}
    for r in txn_rows:
        by_merchant.setdefault(r[1], []).append(r[0])

    alerts = []
    # False positive alerts for first 3 merchants
    for mid in merchant_ids[:3]:
        tid = by_merchant[mid][0] if by_merchant[mid] else None
        alerts.append((f"A_FP_{mid}", mid, tid, "Seasonal B2B volume spike - auto review", "OPEN"))

    # Structuring alerts
    for mid in merchant_ids[3:6]:
        tid = by_merchant[mid][0] if by_merchant[mid] else None
        alerts.append((f"A_ST_{mid}", mid, tid, "Multiple sub-$10k transactions in 48h", "OPEN"))

    # High-risk alerts
    for mid in merchant_ids[6:9]:
        tid = by_merchant[mid][0] if by_merchant[mid] else None
        alerts.append((f"A_HR_{mid}", mid, tid, "Transfer to high-risk jurisdiction", "OPEN"))

    # Fill remaining alerts with mixed merchants
    i = 0
    while len(alerts) < ALERT_COUNT:
        mid = merchant_ids[i % MERCHANT_COUNT]
        tlist = by_merchant.get(mid, [])
        tid = tlist[i % len(tlist)] if tlist else None
        alerts.append((f"A_GEN_{i:03d}", mid, tid, "Routine monitoring alert", "OPEN"))
        i += 1

    alerts = alerts[:ALERT_COUNT]
    sql = (
        f"INSERT INTO alerts (alert_id, merchant_id, triggered_txn_id, trigger_reason, status, created_at) "
        f"VALUES ({ph},{ph},{ph},{ph},{ph},{ph})"
    )
    now = _now()
    for a in alerts:
        _exec(conn, sql, (*a, _ts(now)))
    conn.commit()
    return alerts


def main():
    conn = connect()
    init_schema(conn)
    reset_tables(conn)
    merchant_ids = seed_merchants(conn)
    txn_rows = seed_transactions(conn, merchant_ids)
    alerts = seed_alerts(conn, merchant_ids, txn_rows)
    conn.close()
    print(f"Seeded {len(merchant_ids)} merchants, {len(txn_rows)} transactions, {len(alerts)} alerts.")
    print(f"Database: {get_database_url() or 'local SQLite'}")


if __name__ == "__main__":
    main()
