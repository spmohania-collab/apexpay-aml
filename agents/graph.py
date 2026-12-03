from __future__ import annotations

import json
import os
import uuid
from datetime import datetime, timezone
from typing import Any

from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt

from db.connection import connect, is_postgres, placeholder
from schemas.models import (
    AgentState,
    ComplianceVerdict,
    ForensicsMetrics,
    KYBProfile,
    PolicyCitation,
)
from tools.kyb_parser import fetch_kyb_profile
from tools.policy_mcp import search_policies
from tools.sql_forensics import run_forensics

# Optional persistent checkpointer (Postgres)
try:
    from langgraph.checkpoint.postgres import PostgresSaver  # type: ignore

    _HAS_POSTGRES_SAVER = True
except Exception:
    PostgresSaver = None  # type: ignore
    _HAS_POSTGRES_SAVER = False

# Optional SQLite checkpointer
try:
    from langgraph.checkpoint.sqlite import SqliteSaver  # type: ignore

    _HAS_SQLITE_SAVER = True
except Exception:
    SqliteSaver = None  # type: ignore
    _HAS_SQLITE_SAVER = False


def _ph(conn: Any) -> str:
    return placeholder(conn)


def _update_alert_status(conn: Any, alert_id: str, status: str) -> None:
    ph = _ph(conn)
    cur = conn.cursor()
    cur.execute(f"UPDATE alerts SET status = {ph} WHERE alert_id = {ph}", (status, alert_id))
    conn.commit()


def _write_audit_log(
    conn: Any,
    alert_id: str,
    verdict: ComplianceVerdict,
    sql_evidence: dict[str, Any],
    policy_citations: list[PolicyCitation],
    human_reviewer: str | None = None,
) -> str:
    log_id = str(uuid.uuid4())
    ph = _ph(conn)
    sql = (
        f"INSERT INTO compliance_audit_logs (log_id, alert_id, verdict, risk_level, confidence_score, "
        f"sql_evidence_json, policy_citations_json, human_reviewer, created_at) "
        f"VALUES ({ph},{ph},{ph},{ph},{ph},{ph},{ph},{ph},{ph})"
    )
    now = datetime.now(timezone.utc).isoformat()
    params = (
        log_id,
        alert_id,
        verdict.verdict,
        verdict.risk_level,
        verdict.confidence_score,
        json.dumps(sql_evidence, default=str),
        json.dumps([p.model_dump() for p in policy_citations], default=str),
        human_reviewer,
        now,
    )
    cur = conn.cursor()
    cur.execute(sql, params)
    conn.commit()
    return log_id


def _structured_llm_adjudicate(prompt: str) -> ComplianceVerdict | None:
    """Use LangChain's with_structured_output when a provider is installed."""
    try:
        from langchain_openai import ChatOpenAI
    except Exception:
        ChatOpenAI = None  # type: ignore
    try:
        from langchain_groq import ChatGroq
    except Exception:
        ChatGroq = None  # type: ignore

    llm = None
    groq_key = os.getenv("GROQ_API_KEY", "").strip()
    router_key = os.getenv("OPENROUTER_API_KEY", "").strip()
    openai_key = os.getenv("OPENAI_API_KEY", "").strip()

    try:
        if groq_key and ChatGroq is not None:
            llm = ChatGroq(model="openai/gpt-oss-20b", api_key=groq_key, temperature=0.0)
        elif router_key and ChatOpenAI is not None:
            llm = ChatOpenAI(
                model="openrouter/free",
                api_key=router_key,
                base_url="https://openrouter.ai/api/v1",
                temperature=0.0,
            )
        elif openai_key and ChatOpenAI is not None:
            llm = ChatOpenAI(model="gpt-4o-mini", api_key=openai_key, temperature=0.0)
    except Exception:
        return None

    if llm is None:
        return None
    try:
        structured_llm = llm.with_structured_output(ComplianceVerdict)
        result = structured_llm.invoke(prompt)
        if isinstance(result, ComplianceVerdict):
            return result
        if isinstance(result, dict):
            return ComplianceVerdict(**result)
    except Exception:
        return None
    return None


def _llm_adjudicate(state: AgentState) -> ComplianceVerdict:
    """Produce structured verdict. Uses LLM if available, else deterministic rules."""
    metrics: ForensicsMetrics = state["forensics_metrics"]  # type: ignore
    kyb: KYBProfile = state["kyb_profile"]  # type: ignore
    citations: list[PolicyCitation] = state.get("policy_citations", [])

    flags = metrics.high_risk_flags
    trace = list(state.get("execution_trace", []))

    # Deterministic baseline scoring
    risk_level = "LOW"
    confidence = 0.97
    verdict = "AUTO_CLOSE"

    if "HIGH_RISK_CORRIDOR" in flags or "MISMATCHED_BUSINESS_CATEGORY" in flags:
        risk_level = "HIGH"
        confidence = 0.92
        verdict = "ESCALATE"
    elif "STRUCTURING_SUB_10K" in flags:
        risk_level = "HIGH"
        confidence = 0.94
        verdict = "ESCALATE"
    elif "VOLUME_SPIKE_OVER_KYB" in flags and metrics.volume_ratio_30d_vs_kyb > 2.0:
        risk_level = "MEDIUM"
        confidence = 0.90
        verdict = "ESCALATE"
    elif metrics.top_counterparty_pct >= 80.0:
        risk_level = "MEDIUM"
        confidence = 0.88
        verdict = "ESCALATE"

    prompt = (
        "You are an AML compliance adjudicator. Return ONLY valid JSON with keys: "
        "verdict (AUTO_CLOSE or ESCALATE), risk_level (LOW/MEDIUM/HIGH), "
        "confidence_score (0-1), rationale (string), audit_trail (list of strings).\n"
        f"Merchant: {kyb.business_name} ({kyb.industry})\n"
        f"Flags: {flags}\n"
        f"Metrics: {metrics.model_dump()}\n"
        f"Policies: {[p.policy_id for p in citations]}\n"
        "Rules: LOW risk + confidence>=0.95 => AUTO_CLOSE else ESCALATE."
    )

    # Preferred path: LangChain structured output
    structured = _structured_llm_adjudicate(prompt)
    if structured is not None:
        return structured

    # Fallback: direct provider JSON call
    try:
        import requests

        api_key = os.getenv("GROQ_API_KEY", "").strip()
        url = "https://api.groq.com/openai/v1/chat/completions"
        model = "openai/gpt-oss-20b"
        if not api_key:
            api_key = os.getenv("OPENROUTER_API_KEY", "").strip()
            url = "https://openrouter.ai/api/v1/chat/completions"
            model = "openrouter/free"

        if api_key:
            resp = requests.post(
                url,
                headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
                json={
                    "model": model,
                    "messages": [{"role": "user", "content": prompt}],
                    "temperature": 0.0,
                },
                timeout=20,
            )
            if resp.status_code == 200:
                content = resp.json()["choices"][0]["message"]["content"]
                # extract JSON
                start = content.find("{")
                end = content.rfind("}") + 1
                if start >= 0 and end > start:
                    data = json.loads(content[start:end])
                    return ComplianceVerdict(
                        verdict=data.get("verdict", verdict),
                        risk_level=data.get("risk_level", risk_level),
                        confidence_score=float(data.get("confidence_score", confidence)),
                        rationale=str(data.get("rationale", "LLM adjudication")),
                        audit_trail=list(data.get("audit_trail", trace)),
                    )
    except Exception:
        pass

    rationale = (
        f"Automated adjudication: flags={flags or ['none']}, "
        f"volume_ratio={metrics.volume_ratio_30d_vs_kyb:.2f}, "
        f"structuring_count={metrics.structuring_count_7d}, "
        f"top_counterparty_pct={metrics.top_counterparty_pct}."
    )
    return ComplianceVerdict(
        verdict=verdict,
        risk_level=risk_level,
        confidence_score=confidence,
        rationale=rationale,
        audit_trail=trace + [f"Adjudicated with flags={flags}"],
    )


def triage_kyb_node(state: AgentState) -> dict[str, Any]:
    conn = connect()
    try:
        profile = fetch_kyb_profile(conn, state["merchant_id"])
    finally:
        conn.close()
    trace = list(state.get("execution_trace", [])) + ["triage_kyb_node: KYB profile loaded and PII masked"]
    return {"kyb_profile": profile, "execution_trace": trace}


def sql_forensics_node(state: AgentState) -> dict[str, Any]:
    conn = connect()
    try:
        metrics = run_forensics(conn, state["merchant_id"], state.get("triggered_txn_id"))
    finally:
        conn.close()
    trace = list(state.get("execution_trace", [])) + [
        f"sql_forensics_node: metrics computed flags={metrics.high_risk_flags}"
    ]
    return {"forensics_metrics": metrics, "execution_trace": trace}


def policy_check_node(state: AgentState) -> dict[str, Any]:
    metrics = state["forensics_metrics"]
    kyb = state["kyb_profile"]
    citations: list[PolicyCitation] = []
    flags = list(metrics.high_risk_flags) if metrics else []
    trace_extra = ""

    try:
        from mcp_server.client import call_mcp_tools

        mcp_result = call_mcp_tools(
            flags,
            kyb.industry if kyb else "Unknown",
            [(metrics.top_counterparty_name, kyb.country if kyb else "")],
        )
    except Exception:
        mcp_result = None

    if mcp_result:
        # mcp tool returns CallToolResult; handle structured content
        policy_items = mcp_result.get("policies")
        if hasattr(policy_items, "structured_content"):
            policy_items = (policy_items.structured_content or {}).get("result", [])
        elif isinstance(policy_items, dict):
            policy_items = policy_items.get("result") or policy_items.get("structuredContent") or policy_items.get("content") or []
        if isinstance(policy_items, list):
            for item in policy_items:
                data = item.get("json", item) if isinstance(item, dict) else item
                if isinstance(data, dict):
                    citations.append(
                        PolicyCitation(
                            policy_id=data.get("policy_id", "MCP-POLICY"),
                            clause=data.get("clause", "MCP clause"),
                            description=data.get("description", ""),
                            matched_flags=data.get("matched_flags", []),
                        )
                    )
        # sanctions
        sanctions_list = mcp_result.get("sanctions", [])
        sanctions_hit = False
        for s in sanctions_list:
            payload = s.structured_content if hasattr(s, "structured_content") else s
            if isinstance(payload, dict) and payload.get("sanctions_hit"):
                sanctions_hit = True
                if "HIGH_RISK_CORRIDOR" not in flags:
                    flags.append("HIGH_RISK_CORRIDOR")
        if sanctions_hit and metrics is not None:
            metrics.high_risk_flags = flags
        trace_extra = f" (MCP: {len(citations)} policies, sanctions_hit={sanctions_hit})"
    else:
        citations = search_policies(metrics, kyb)  # type: ignore
        trace_extra = " (fallback direct policy search)"

    if not citations:
        citations = search_policies(metrics, kyb)  # type: ignore

    trace = list(state.get("execution_trace", [])) + [
        f"policy_check_node: {len(citations)} policy citations matched{trace_extra}"
    ]
    return {"policy_citations": citations, "forensics_metrics": metrics, "execution_trace": trace}


def adjudicate_node(state: AgentState) -> dict[str, Any]:
    verdict = _llm_adjudicate(state)
    trace = list(state.get("execution_trace", [])) + [
        f"adjudicate_node: verdict={verdict.verdict} risk={verdict.risk_level} conf={verdict.confidence_score}"
    ]
    return {"final_verdict": verdict, "execution_trace": trace}


def auto_close_node(state: AgentState) -> dict[str, Any]:
    verdict = state["final_verdict"]
    metrics = state["forensics_metrics"]
    conn = connect()
    try:
        _update_alert_status(conn, state["alert_id"], "AUTO_CLOSED")
        _write_audit_log(
            conn,
            state["alert_id"],
            verdict,  # type: ignore
            {"forensics": metrics.model_dump() if metrics else {}},
            state.get("policy_citations", []),
            human_reviewer="SYSTEM_AUTO",
        )
    finally:
        conn.close()
    trace = list(state.get("execution_trace", [])) + ["auto_close_node: alert AUTO_CLOSED and audit log written"]
    return {"execution_trace": trace, "alert_status_update": "AUTO_CLOSED"}


def human_review_node(state: AgentState) -> dict[str, Any]:
    verdict = state["final_verdict"]
    metrics = state["forensics_metrics"]
    # Pause for human compliance analyst
    decision = interrupt(
        {
            "alert_id": state["alert_id"],
            "merchant_id": state["merchant_id"],
            "verdict": verdict.model_dump() if verdict else None,
            "forensics": metrics.model_dump() if metrics else None,
            "policy_citations": [p.model_dump() for p in state.get("policy_citations", [])],
            "message": "Human review required. Resume with Command(resume={'decision': 'approve_escalation'|'override_close'})",
        }
    )
    human_decision = decision if isinstance(decision, dict) else {"decision": str(decision)}
    conn = connect()
    try:
        if human_decision.get("decision") == "override_close":
            _update_alert_status(conn, state["alert_id"], "AUTO_CLOSED")
            status = "AUTO_CLOSED"
        else:
            _update_alert_status(conn, state["alert_id"], "ESCALATED")
            status = "ESCALATED"
        _write_audit_log(
            conn,
            state["alert_id"],
            verdict,  # type: ignore
            {"forensics": metrics.model_dump() if metrics else {}, "human_decision": human_decision},
            state.get("policy_citations", []),
            human_reviewer=human_decision.get("reviewer", "HUMAN_ANALYST"),
        )
    finally:
        conn.close()
    trace = list(state.get("execution_trace", [])) + [
        f"human_review_node: resumed decision={human_decision.get('decision')} status={status}"
    ]
    return {"human_decision": human_decision, "execution_trace": trace, "alert_status_update": status}


def route_after_adjudication(state: AgentState) -> str:
    verdict = state.get("final_verdict")
    if verdict is not None and verdict.risk_level == "LOW" and verdict.confidence_score >= 0.95:
        return "auto_close"
    return "human_review"


def build_checkpointer():
    from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer

    serde = JsonPlusSerializer(
        allowed_msgpack_modules=[
            ("schemas.models", "KYBProfile"),
            ("schemas.models", "ForensicsMetrics"),
            ("schemas.models", "PolicyCitation"),
            ("schemas.models", "ComplianceVerdict"),
        ]
    )
    db_url = os.getenv("DATABASE_URL", "").strip()
    if db_url.startswith("postgres") and _HAS_POSTGRES_SAVER:
        try:
            cp = PostgresSaver.from_conn_string(db_url, serde=serde)
            cp.setup()
            return cp
        except Exception:
            pass
    if _HAS_SQLITE_SAVER:
        try:
            import sqlite3

            conn = sqlite3.connect(os.getenv("CHECKPOINT_DB", "checkpoints.db"), check_same_thread=False)
            return SqliteSaver(conn, serde=serde)
        except Exception:
            pass
    return MemorySaver(serde=serde)


def build_graph():
    builder = StateGraph(AgentState)
    builder.add_node("triage_kyb", triage_kyb_node)
    builder.add_node("sql_forensics", sql_forensics_node)
    builder.add_node("policy_check", policy_check_node)
    builder.add_node("adjudicate", adjudicate_node)
    builder.add_node("auto_close", auto_close_node)
    builder.add_node("human_review", human_review_node)

    builder.add_edge(START, "triage_kyb")
    builder.add_edge("triage_kyb", "sql_forensics")
    builder.add_edge("sql_forensics", "policy_check")
    builder.add_edge("policy_check", "adjudicate")
    builder.add_conditional_edges(
        "adjudicate",
        route_after_adjudication,
        {"auto_close": "auto_close", "human_review": "human_review"},
    )
    builder.add_edge("auto_close", END)
    builder.add_edge("human_review", END)

    checkpointer = build_checkpointer()
    return builder.compile(checkpointer=checkpointer)


GRAPH = build_graph()
