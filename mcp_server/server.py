from __future__ import annotations

import difflib
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from mcp.server.mcpserver import MCPServer

app = MCPServer("apexpay-aml-mcp")

HIGH_RISK_COUNTRIES = {"IR", "KP", "SY", "RU", "CU", "VE", "MM", "AF"}
SANCTIONS_ENTITIES = {
    "Acme Shell LLC": "IR",
    "Globex Sanctions Trading": "RU",
    "Hooli Darknet Services": "KP",
}


@app.tool()
def search_aml_policies(flags: list[str], industry: str) -> list[dict[str, Any]]:
    from tools.policy_mcp import POLICY_RULES

    matched = []
    for rule in POLICY_RULES:
        if set(rule["triggers"]).intersection(flags):
            matched.append(
                {
                    "policy_id": rule["policy_id"],
                    "clause": rule["clause"],
                    "description": rule["description"],
                    "matched_flags": [f for f in rule["triggers"] if f in flags],
                    "industry_context": industry,
                }
            )
    if not matched:
        matched.append(
            {
                "policy_id": "AML-GEN-000",
                "clause": "General Monitoring",
                "description": "No specific AML/OFAC policy trigger matched; routine monitoring applies.",
                "matched_flags": [],
                "industry_context": industry,
            }
        )
    return matched


@app.tool()
def check_sanctions_watchlist(counterparty_name: str, country_code: str) -> dict[str, Any]:
    country = (country_code or "").upper()
    name = (counterparty_name or "").strip()
    country_hit = country in HIGH_RISK_COUNTRIES
    entity_hit = None
    best_score = 0.0
    for ent, ent_country in SANCTIONS_ENTITIES.items():
        score = difflib.SequenceMatcher(None, name.lower(), ent.lower()).ratio()
        if score > best_score:
            best_score = score
            entity_hit = ent if score >= 0.85 else None
    exact = name.lower() in {k.lower() for k in SANCTIONS_ENTITIES}
    return {
        "counterparty_name": name,
        "country_code": country,
        "country_high_risk": country_hit,
        "entity_match": entity_hit,
        "fuzzy_score": round(best_score, 3),
        "exact_match": exact,
        "sanctions_hit": bool(country_hit or entity_hit or exact),
    }


@app.tool()
def get_peer_group_benchmark(industry: str) -> dict[str, Any]:
    benchmarks = {
        "Retail": {"p50_monthly_volume": 120000, "p90_monthly_volume": 450000, "structuring_threshold_count": 3},
        "Software": {"p50_monthly_volume": 80000, "p90_monthly_volume": 300000, "structuring_threshold_count": 2},
        "Logistics": {"p50_monthly_volume": 200000, "p90_monthly_volume": 700000, "structuring_threshold_count": 4},
        "Healthcare": {"p50_monthly_volume": 150000, "p90_monthly_volume": 500000, "structuring_threshold_count": 3},
        "Hospitality": {"p50_monthly_volume": 90000, "p90_monthly_volume": 350000, "structuring_threshold_count": 3},
        "Manufacturing": {"p50_monthly_volume": 250000, "p90_monthly_volume": 900000, "structuring_threshold_count": 5},
    }
    return benchmarks.get(
        industry,
        {"p50_monthly_volume": 100000, "p90_monthly_volume": 400000, "structuring_threshold_count": 3},
    )


if __name__ == "__main__":
    app.run()
