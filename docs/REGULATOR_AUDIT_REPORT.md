# ApexPay Autonomous Multi-Agent AML & Transaction Compliance — Regulator Audit Report

## 1. System Architecture & Data Flow

```mermaid
flowchart LR
    A[Alert Ingestion] --> B[LangGraph AgentState]
    B --> C[triage_kyb_node]
    C --> D[sql_forensics_node]
    D --> E[policy_check_node]
    E --> F[adjudicate_node]
    F -->|LOW + conf>=0.95| G[auto_close_node]
    F -->|otherwise| H[interrupt HITL]
    G --> I[(compliance_audit_logs)]
    H --> J[Human Analyst Resume]
    J --> I
    D --> K[(PostgreSQL/SQLite)]
    E --> L[MCP Server Tools]
```

Components:
- **Deterministic SQL tools** (`tools/sql_forensics.py`): read-only SELECT queries compute volumes, structuring counts, concentration, cross-border breakdown.
- **MCP server** (`mcp_server/server.py`): exposes AML policy search, sanctions watchlist, peer benchmarks.
- **LangGraph checkpoints**: persistent state for HITL resume.

## 2. Zero-Hallucination & Numeric Grounding Controls
- All financial math occurs in SQL/Python; the LLM only narrates precomputed metrics.
- Pydantic v2 strict models (`ComplianceVerdict`) enforce schema and ranges.
- Numeric grounding eval verifies dollar figures/counts in rationales against `ForensicsMetrics`.

## 3. PII Redaction & Access Controls
- `security/pii_guard.py` replaces sensitive values with reversible tokens before LLM calls.
- SQL guard ensures only SELECT statements execute; mutation keywords blocked.
- Audit logs store re-hydrated, immutable records.

## 4. Human-in-the-Loop Governance
- Mandatory escalation for non-LOW or low-confidence cases via LangGraph `interrupt()`.
- Human reviewer identity and notes recorded in `compliance_audit_logs.human_reviewer`.
- Alert status transitions: OPEN -> PENDING_REVIEW -> ESCALATED/AUTO_CLOSED.

## 5. Validation Scorecard Summary
- Eval suite (`evals/run_evals.py`): 50 alerts
  - False-Positive Auto-Close Precision: 1.0000
  - Structuring & Sanctions Recall: 1.0000
  - Numeric Grounding: 50/50
  - PII Leak Audit: PASS
- Load test (`benchmarks/load_test.py`):
  - 50 concurrent alerts, 20.51 alerts/sec, p95 1929.64 ms
  - Zero duplicate audit logs, integrity PASS
- Integration tests: `pytest tests/test_api_hitl.py` -> 2 passed
```<|end|><|start|>write to=assistant<|channel|>analysis<|message|>Created file successfully: C:/Users/Shakti/.gemini/antigravity/scratch/apexpay_aml/docs/REGULATOR_AUDIT_REPORT.md