from __future__ import annotations

import json
import re
from typing import Any

from db.connection import placeholder
from schemas.models import KYBProfile


SENSITIVE_KEYS = ("tax", "ssn", "ein", "tin", "passport", "account", "secret")


def _mask_value(value: Any) -> Any:
    if isinstance(value, str):
        if len(value) <= 4:
            return "***"
        return value[:2] + "*" * (len(value) - 4) + value[-2:]
    return "***"


def mask_pii(doc: dict[str, Any]) -> dict[str, Any]:
    masked: dict[str, Any] = {}
    for key, value in doc.items():
        if any(s in key.lower() for s in SENSITIVE_KEYS):
            masked[key] = _mask_value(value)
        elif isinstance(value, dict):
            masked[key] = mask_pii(value)
        elif isinstance(value, list):
            masked[key] = [mask_pii(v) if isinstance(v, dict) else v for v in value]
        else:
            masked[key] = value
    return masked


def fetch_kyb_profile(conn: Any, merchant_id: str) -> KYBProfile:
    ph = placeholder(conn)
    cur = conn.cursor()
    cur.execute(f"SELECT business_name, industry, expected_monthly_volume, country, kyb_doc_json FROM merchants WHERE merchant_id = {ph}", (merchant_id,))
    row = cur.fetchone()
    if row is None:
        raise ValueError(f"Merchant not found: {merchant_id}")

    if hasattr(row, "keys"):
        business_name = row["business_name"]
        industry = row["industry"]
        expected = row["expected_monthly_volume"]
        country = row["country"]
        kyb_raw = row["kyb_doc_json"]
    else:
        business_name, industry, expected, country, kyb_raw = row

    doc = kyb_raw if isinstance(kyb_raw, dict) else json.loads(kyb_raw)
    masked_doc = mask_pii(doc)

    return KYBProfile(
        merchant_id=merchant_id,
        business_name=business_name or masked_doc.get("business_name", "Unknown"),
        industry=industry or masked_doc.get("industry", "Unknown"),
        expected_monthly_volume=float(expected or masked_doc.get("expected_monthly_volume", 0)),
        country=country or masked_doc.get("country", "Unknown"),
        approved_corridors=list(masked_doc.get("approved_corridors", [])),
        high_risk_industries=list(masked_doc.get("high_risk_industries", [])),
        masked_tax_id=masked_doc.get("tax_id"),
        raw_pii_masked=True,
    )
