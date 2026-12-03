-- ApexPay AML & Transaction Compliance - PostgreSQL Schema
-- Milestone 1

CREATE TABLE IF NOT EXISTS merchants (
    merchant_id VARCHAR(64) PRIMARY KEY,
    business_name VARCHAR(255) NOT NULL,
    industry VARCHAR(120) NOT NULL,
    expected_monthly_volume NUMERIC(18,2) NOT NULL,
    country VARCHAR(64) NOT NULL,
    kyb_doc_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS transactions (
    txn_id VARCHAR(64) PRIMARY KEY,
    merchant_id VARCHAR(64) NOT NULL REFERENCES merchants(merchant_id),
    amount NUMERIC(18,2) NOT NULL,
    currency VARCHAR(8) NOT NULL,
    counterparty_name VARCHAR(255) NOT NULL,
    counterparty_country VARCHAR(64) NOT NULL,
    status VARCHAR(32) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id VARCHAR(64) PRIMARY KEY,
    merchant_id VARCHAR(64) NOT NULL REFERENCES merchants(merchant_id),
    triggered_txn_id VARCHAR(64) REFERENCES transactions(txn_id),
    trigger_reason TEXT NOT NULL,
    status VARCHAR(16) NOT NULL CHECK (status IN ('OPEN','PENDING_REVIEW','AUTO_CLOSED','ESCALATED')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS compliance_audit_logs (
    log_id VARCHAR(64) PRIMARY KEY,
    alert_id VARCHAR(64) NOT NULL REFERENCES alerts(alert_id),
    verdict VARCHAR(16) NOT NULL,
    risk_level VARCHAR(8) NOT NULL,
    confidence_score DOUBLE PRECISION NOT NULL,
    sql_evidence_json JSONB NOT NULL,
    policy_citations_json JSONB NOT NULL,
    human_reviewer VARCHAR(128),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_transactions_merchant_created ON transactions(merchant_id, created_at);
CREATE INDEX IF NOT EXISTS idx_alerts_merchant ON alerts(merchant_id);
CREATE INDEX IF NOT EXISTS idx_audit_alert ON compliance_audit_logs(alert_id);
