from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

SENSITIVE_PATTERNS = [
    (re.compile(r"\b\d{2}-\d{7}\b"), "TAX_ID"),          # EIN-like
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "SSN"),
    (re.compile(r"\b[A-Z]{2}\d{6,10}\b"), "TAX_ID"),
    (re.compile(r"\b\d{9,18}\b"), "ACCOUNT_NO"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "EMAIL"),
]


@dataclass
class RedactionResult:
    redacted_text: str
    token_map: dict[str, str] = field(default_factory=dict)
    reverse_map: dict[str, str] = field(default_factory=dict)


class PIIGuard:
    """Deterministic reversible PII redaction before external LLM calls."""

    def __init__(self) -> None:
        self._counters: dict[str, int] = {}

    def _next_token(self, label: str) -> str:
        self._counters[label] = self._counters.get(label, 0) + 1
        return f"[{label}_{self._counters[label]}]"

    def redact(self, text: str) -> RedactionResult:
        token_map: dict[str, str] = {}
        reverse_map: dict[str, str] = {}
        result = text
        for pattern, label in SENSITIVE_PATTERNS:
            for match in list(pattern.finditer(result)):
                value = match.group(0)
                if value in reverse_map:
                    token = reverse_map[value]
                else:
                    token = self._next_token(label)
                    token_map[token] = value
                    reverse_map[value] = token
                result = result.replace(value, token)
        return RedactionResult(redacted_text=result, token_map=token_map, reverse_map=reverse_map)

    def redact_dict(self, payload: dict[str, Any]) -> tuple[dict[str, Any], RedactionResult]:
        raw = str(payload)
        redacted = self.redact(raw)
        return {"redacted": redacted.redacted_text}, redacted

    @staticmethod
    def rehydrate(text: str, token_map: dict[str, str]) -> str:
        result = text
        for token, value in token_map.items():
            result = result.replace(token, value)
        return result
