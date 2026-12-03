from __future__ import annotations

import os
from typing import Any

import requests
import streamlit as st

API_BASE = os.getenv("API_BASE", "http://127.0.0.1:8000")

st.set_page_config(page_title="ApexPay Compliance Workstation", page_icon="🛡️", layout="wide")
st.markdown(
    """
    <style>
    .stApp { background-color: #0b1220; color: #e5e7eb; }
    </style>
    """,
    unsafe_allow_html=True,
)

st.title("🛡️ ApexPay Compliance Analyst Workstation")


def api_get(path: str, params: dict | None = None):
    return requests.get(f"{API_BASE}{path}", params=params, timeout=30)


def api_post(path: str, json: dict | None = None):
    return requests.post(f"{API_BASE}{path}", json=json, timeout=60)


# KPI ribbon
metrics_resp = api_get("/api/metrics")
metrics = metrics_resp.json() if metrics_resp.ok else {}
m1, m2, m3, m4 = st.columns(4)
m1.metric("Auto-Close Rate %", metrics.get("auto_close_rate_pct", 0))
m2.metric("Pending Escalations", metrics.get("pending_hitl", 0))
m3.metric("False Positives Cleared", metrics.get("auto_closed", 0))
m4.metric("Est. Cost Saved (hrs)", metrics.get("estimated_analyst_hours_saved", 0))

st.divider()

# Triage queue
status_filter = st.selectbox("Filter by status", ["ALL", "OPEN", "PENDING_REVIEW", "AUTO_CLOSED", "ESCALATED"])
params = {} if status_filter == "ALL" else {"status": status_filter}
resp = api_get("/api/alerts", params=params)
alerts = resp.json().get("alerts", []) if resp.ok else []
st.subheader("Triage Queue")
st.dataframe(alerts, use_container_width=True, hide_index=True)

if alerts:
    selected_id = st.selectbox("Select alert", [a["alert_id"] for a in alerts])
    col1, col2 = st.columns(2)
    with col1:
        if st.button("Run Investigation"):
            r = api_post(f"/api/alerts/{selected_id}/investigate")
            st.json(r.json() if r.ok else {"error": r.text})
    with col2:
        if st.button("Load Evidence Packet"):
            r = api_get(f"/api/alerts/{selected_id}/packet")
            st.session_state["packet"] = r.json() if r.ok else {"error": r.text}

    packet = st.session_state.get("packet")
    if packet and "error" not in packet:
        st.divider()
        st.subheader("Forensic Evidence & Policy Inspector")
        c1, c2 = st.columns(2)
        with c1:
            st.markdown("**Merchant KYB**")
            st.json(packet.get("merchant", {}))
            st.markdown("**Forensics Metrics**")
            st.json(packet.get("forensics", {}))
        with c2:
            st.markdown("**Policy Citations**")
            st.json(packet.get("policy_citations", []))
            st.markdown("**Execution Trace**")
            for t in packet.get("execution_trace", []):
                st.write(f"- {t}")

        st.divider()
        st.subheader("Human-in-the-Loop Action Bar")
        reviewer = st.text_input("Reviewer name", value="analyst_1")
        notes = st.text_area("Review notes")
        b1, b2 = st.columns(2)
        if b1.button("Confirm Escalation & Freeze Payout"):
            r = api_post(f"/api/alerts/{selected_id}/resolve", json={"decision": "APPROVE_ESCALATION", "analyst_id": reviewer, "notes": notes})
            st.json(r.json() if r.ok else {"error": r.text})
        if b2.button("Override & Clear False Positive"):
            r = api_post(f"/api/alerts/{selected_id}/resolve", json={"decision": "OVERRIDE_FALSE_POSITIVE", "analyst_id": reviewer, "notes": notes})
            st.json(r.json() if r.ok else {"error": r.text})
else:
    st.info("No alerts found. Seed the database first.")
