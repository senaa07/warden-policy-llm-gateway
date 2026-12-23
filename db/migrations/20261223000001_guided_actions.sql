-- migrate:up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The company bank account and its transfers (the mock bank keeps money here, not in memory). The balance only
-- changes together with a bank_transfers row, in one transaction; tool_call_id makes a repeat harmless.
CREATE TABLE bank_accounts (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL,
    iban       TEXT NOT NULL,
    currency   TEXT NOT NULL CHECK (currency = 'EUR'),
    balance    NUMERIC(14,2) NOT NULL CHECK (balance >= 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE bank_transfers (
    id             TEXT PRIMARY KEY,
    tool_call_id   TEXT NOT NULL UNIQUE,
    account_id     TEXT NOT NULL REFERENCES bank_accounts (id),
    requested_by   TEXT NOT NULL,
    recipient_iban TEXT NOT NULL,
    amount         NUMERIC(14,2) NOT NULL CHECK (amount > 0),
    currency       TEXT NOT NULL CHECK (currency = 'EUR'),
    memo           TEXT NOT NULL DEFAULT '',
    balance_after  NUMERIC(14,2) NOT NULL CHECK (balance_after >= 0),
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO bank_accounts (id, name, iban, currency, balance)
VALUES ('company', 'Acme company account', 'DE75512108001245126199', 'EUR', 1000000.00);

-- The bank backend's own narrow role. Placeholder password: bank-db-init sets the real one.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'warden_bank') THEN
        CREATE ROLE warden_bank LOGIN PASSWORD 'placeholder-reset-by-make';
    END IF;
END $$;
GRANT SELECT, UPDATE ON bank_accounts TO warden_bank;
GRANT SELECT, INSERT, DELETE ON bank_transfers TO warden_bank;

-- user_confirm: the run's own user confirms the exact call. approver: someone with the approver role decides.
ALTER TABLE approvals ADD COLUMN kind TEXT NOT NULL DEFAULT 'approver';
ALTER TABLE approvals ADD CONSTRAINT approvals_kind_check CHECK (kind IN ('approver', 'user_confirm')) NOT VALID;
ALTER TABLE approvals VALIDATE CONSTRAINT approvals_kind_check;

-- How a run ended: {"outcome", "code", "missing": [{"tool", "arg"}]}. Codes and names only, never content.
ALTER TABLE runs ADD COLUMN result JSONB;

-- migrate:down
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

ALTER TABLE runs DROP COLUMN IF EXISTS result;
ALTER TABLE approvals DROP CONSTRAINT IF EXISTS approvals_kind_check;
ALTER TABLE approvals DROP COLUMN IF EXISTS kind;
REVOKE ALL ON bank_accounts, bank_transfers FROM warden_bank;
DROP TABLE IF EXISTS bank_transfers;
DROP TABLE IF EXISTS bank_accounts;
DROP ROLE IF EXISTS warden_bank;
