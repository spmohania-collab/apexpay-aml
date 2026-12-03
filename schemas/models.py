from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, TypedDict

from pydantic import BaseModel, ConfigDict, Field, field_validator


class KYBProfile(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    merchant_id: str
    business_name: str
    industry: str
    expected_monthly_volume: float = Field(ge=0)
    country: str
    approved_corridors: list[str] = Field(default_factory=list)
    high_risk_industries: list[str] = Field(default_factory=list)
    masked_tax_id: str | None = None
    raw_pii_masked: bool = True


class ForensicsMetrics(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    merchant_id: str
    volume_30d: float = Field(ge=0)
    volume_90d_baseline: float = Field(ge=0)
    kyb_expected_monthly_volume: float = Field(ge=0)
    volume_ratio_30d_vs_kyb: float = Field(ge=0)
    structuring_count_7d: int = Field(ge=0)
    structuring_sum_7d: float = Field(ge=0)
    top_counterparty_name: str
    top_counterparty_pct: float = Field(ge=0, le=100)
    cross_border_countries: list[str] = Field(default_factory=list)
    cross_border_breakdown: dict[str, float] = Field(default_factory=dict)
    high_risk_flags: list[str] = Field(default_factory=list)


class PolicyCitation(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    policy_id: str
    clause: str
    description: str
    matched_flags: list[str] = Field(default_factory=list)


class ComplianceVerdict(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    verdict: Literal["AUTO_CLOSE", "ESCALATE"]
    risk_level: Literal["LOW", "MEDIUM", "HIGH"]
    confidence_score: float = Field(ge=0.0, le=1.0)
    rationale: str
    audit_trail: list[str] = Field(default_factory=list)

    @field_validator("confidence_score")
    @classmethod
    def _round_confidence(cls, v: float) -> float:
        return round(float(v), 4)


class AgentState(TypedDict, total=False):
    alert_id: str
    merchant_id: str
    triggered_txn_id: str
    kyb_profile: KYBProfile | None
    forensics_metrics: ForensicsMetrics | None
    policy_citations: list[PolicyCitation]
    boundary_conditions: dict[str, Any]
    draft_verdict: ComplianceVerdict | None
    critique_notes: list[str]
    critique_passed: bool
    revision_count: int
    final_verdict: ComplianceVerdict | None
    execution_trace: list[str]
    human_decision: dict[str, Any] | None
    db_path: str
    database_url: str
    alert_status_update: str | None
