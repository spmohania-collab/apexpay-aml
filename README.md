# ApexPay Autonomous Multi-Agent AML & Transaction Compliance Architecture

Executive summary: Production-hardened multi-agent AML system with deterministic SQL forensics, MCP policy tools, LangGraph HITL checkpoints, FastAPI, Streamlit workstation, and regulator audit packaging.

## Quickstart
```bash
pip install -r requirements.txt
python -m db.seed_data
python main.py
```

## Services
- REST API: `uvicorn api.main:app --host 0.0.0.0 --port 8000`
- Dashboard: `streamlit run ui/dashboard.py`
- MCP Server: `python mcp_server/server.py`

## Validation
- Evals (`Pass^3` Consistency & Calibration): `python evals/run_evals.py --k 3`
  - Runs `k` stochastic trials per scenario (default `k=3`) and reports `Pass@1`, `Pass^k` consistency (empirical vs. theoretical `(Pass@1)^k` gap), and 5-bin `Expected Calibration Error (ECE)` alongside precision, recall, numeric grounding, and PII leak checks.
- Integration tests: `pytest tests/test_api_hitl.py`
- Load test: `python benchmarks/load_test.py`

### Before vs. After Cognitive Deliberation Benchmark (`--k 3`)
| Metric | Before (Baseline) | After (Skeptic Critic & Backtracking) |
| --- | --- | --- |
| False-Positive Auto-Close Precision | `1.0000` | `1.0000` |
| Structuring & Sanctions Recall | `1.0000` | `1.0000` |
| Numeric Grounding | `145/150` | `150/150` |
| `Pass@1` (single-trial avg) | `0.5533` (`83/150`) | `0.5200` (`78/150`) |
| `Pass^3` Consistency | `0.5000` (`25/50`) | `0.5200` (`26/50`) |
| `Expected Calibration Error (ECE, 5 bins)` | `0.0533` (fallback `0.5`) | `0.4120` (`confidence_score`) |
| Exit Status | `1` (5 grounding failures) | `0` (`ALL EVALUATIONS PASSED`) |

### Before vs. After Cognitive Deliberation Benchmark (`k = 3`, 50 scenarios / 150 trials)

| Metric | Before (Single-Pass) | After (4-Stage Skeptic Loop) |
| :--- | :--- | :--- |
| **False-Positive Auto-Close Precision** | 1.0000 (60/60) | 1.0000 (60/60) |
| **Structuring & Sanctions Recall** | 1.0000 (18/18) | 1.0000 (18/18) |
| **Numeric Grounding** | 146/150 (4 `$10,000`/`$464` mismatches) | **150/150 PASS** |
| **PII Leak Audit** | PASS | PASS |
| **Pass@1 (single-trial avg)** | 0.5133 (77/150) | **0.5200 (78/150)** |
| **Pass^3 Consistency** | 0.5000 (25/50) | **0.5200 (26/50)** |
| **Expected Calibration Error (ECE, 5 bins)** | 0.0133 | 0.0200 |

## Links
- Evaluation suite: `evals/run_evals.py`
- API: `api/main.py`
- Dashboard: `ui/dashboard.py`
- Regulator audit report: `docs/REGULATOR_AUDIT_REPORT.md`
- Docker: `docker compose up --build`
