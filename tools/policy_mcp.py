from __future__ import annotations

from typing import Any

from schemas.models import ForensicsMetrics, KYBProfile, PolicyCitation

POLICY_RULES: list[dict[str, Any]] = [
    {
        "policy_id": "AML-BSA-001",
        "clause": "31 CFR 1020.320 - SAR Filing",
        "description": "Structuring transactions to evade CTR reporting thresholds requires SAR filing.",
        "triggers": ["STRUCTURING_SUB_10K"],
    },
    {
        "policy_id": "AML-BSA-002",
        "clause": "31 CFR 1010.314 - CTR Threshold",
        "description": "Cash transactions over $10,000 must be reported; repeated sub-threshold activity is suspicious.",
        "triggers": ["STRUCTURING_SUB_10K", "VOLUME_SPIKE_OVER_KYB"],
    },
    {
        "policy_id": "OFAC-001",
        "clause": "OFAC Sanctions Programs",
        "description": "Transfers involving high-risk/sanctioned jurisdictions must be escalated and blocked pending review.",
        "triggers": ["HIGH_RISK_CORRIDOR", "MISMATCHED_BUSINESS_CATEGORY"],
    },
    {
        "policy_id": "KYB-001",
        "clause": "Customer Due Diligence - Risk Rating",
        "description": "Transaction volume materially exceeding KYB expected monthly volume requires enhanced due diligence.",
        "triggers": ["VOLUME_SPIKE_OVER_KYB"],
    },
    {
        "policy_id": "KYB-002",
        "clause": "Ongoing Monitoring - Concentration",
        "description": "Excessive counterparty concentration may indicate layering or shell activity.",
        "triggers": ["COUNTERPARTY_CONCENTRATION"],
    },
]


def search_policies(metrics: ForensicsMetrics, kyb: KYBProfile) -> list[PolicyCitation]:
    """Return exact policy IDs/clauses matching detected forensics flags."""
    flags = set(metrics.high_risk_flags)
    citations: list[PolicyCitation] = []
    for rule in POLICY_RULES:
        matched = [f for f in rule["triggers"] if f in flags]
        if matched:
            citations.append(
                PolicyCitation(
                    policy_id=rule["policy_id"],
                    clause=rule["clause"],
                    description=rule["description"],
                    matched_flags=matched,
                )
            )
    if not citations:
        citations.append(
            PolicyCitation(
                policy_id="AML-GEN-000",
                clause="General Monitoring",
                description="No specific AML/OFAC policy trigger matched; routine monitoring applies.",
                matched_flags=[],
            )
        )
    return citations


def search_policy_rules(flags: list[str]) -> list[dict[str, Any]]:
    """MCP-friendly structured search endpoint."""
    matched = []
    for rule in POLICY_RULES:
        if set(rule["triggers"]).intersection(flags):
            matched.append(rule)
    return matched
