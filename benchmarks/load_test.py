from __future__ import annotations

import asyncio
import os
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

os.environ.setdefault("MCP_OFFLINE", "1")

import httpx
from httpx import ASGITransport

from db.seed_data import main as seed_main
from api.main import app

seed_main()


async def _investigate(client: httpx.AsyncClient, alert_id: str):
    start = time.perf_counter()
    resp = await client.post(f"/api/alerts/{alert_id}/investigate")
    latency = (time.perf_counter() - start) * 1000.0
    return alert_id, resp.status_code, latency, resp.json() if resp.status_code == 200 else {}


async def main():
    # gather 50 alerts
    r = await _dummy_list()
    alert_ids = [a["alert_id"] for a in r][:50]

    transport = ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test", timeout=60.0) as client:
        start = time.perf_counter()
        tasks = [_investigate(client, aid) for aid in alert_ids]
        results = await asyncio.gather(*tasks)
        total_time = time.perf_counter() - start

    latencies = [x[2] for x in results]
    ok = [x for x in results if x[1] == 200]
    throughput = len(ok) / total_time if total_time else 0

    print("=" * 60)
    print("LOAD TEST REPORT")
    print("=" * 60)
    print(f"Total alerts: {len(alert_ids)}")
    print(f"Successful: {len(ok)}")
    print(f"Total time: {total_time:.2f}s")
    print(f"Throughput: {throughput:.2f} alerts/sec")
    print(f"p50 latency: {statistics.median(latencies):.2f} ms")
    p95 = sorted(latencies)[int(0.95 * len(latencies)) - 1]
    print(f"p95 latency: {p95:.2f} ms")
    print(f"min/max: {min(latencies):.2f}/{max(latencies):.2f} ms")

    # DB integrity check
    from db.connection import connect

    conn = connect()
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM compliance_audit_logs")
    audit_count = cur.fetchone()[0]
    cur.execute("SELECT COUNT(DISTINCT alert_id) FROM compliance_audit_logs")
    distinct_alerts = cur.fetchone()[0]
    cur.execute("SELECT status, COUNT(*) FROM alerts GROUP BY status")
    status_counts = cur.fetchall()
    conn.close()

    print("\nDB Integrity:")
    print(f"  audit rows: {audit_count}, distinct alerts: {distinct_alerts}")
    print(f"  duplicate audit logs: {audit_count - distinct_alerts}")
    print(f"  status counts: {status_counts}")
    assert audit_count == distinct_alerts, "Duplicate audit logs detected"
    print("  Integrity check: PASS")


async def _dummy_list():
    transport = ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test", timeout=30.0) as client:
        resp = await client.get("/api/alerts")
        return resp.json()["alerts"]


if __name__ == "__main__":
    asyncio.run(main())
