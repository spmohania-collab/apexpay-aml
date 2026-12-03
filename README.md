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

## Links
- Evaluation suite: `evals/run_evals.py`
- API: `api/main.py`
- Dashboard: `ui/dashboard.py`
- Regulator audit report: `docs/REGULATOR_AUDIT_REPORT.md`
- Docker: `docker compose up --build`
