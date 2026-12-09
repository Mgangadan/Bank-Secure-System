USE bankguard_db;

-- Run once after the transaction-management and authorization migrations.
ALTER TABLE bank_accounts
  ADD COLUMN opening_balance DECIMAL(18, 2) NOT NULL DEFAULT 0.00,
  ADD COLUMN opening_balance_date DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP;

-- Existing recorded balances become the reconciliation baseline. Historical
-- transactions before this point will not be replayed against that balance.
UPDATE bank_accounts
SET opening_balance = balance,
    opening_balance_date = CURRENT_TIMESTAMP;

ALTER TABLE transactions
  ADD COLUMN fee_parent_transaction_id BIGINT UNSIGNED NULL,
  ADD KEY ix_transactions_fee_parent (fee_parent_transaction_id),
  ADD CONSTRAINT fk_transactions_fee_parent
    FOREIGN KEY (fee_parent_transaction_id)
    REFERENCES transactions (transaction_id) ON DELETE SET NULL;

-- Link pre-existing separately-recorded fees to their originating transaction.
UPDATE transactions AS fee
JOIN transactions AS parent
  ON parent.customer_id = fee.customer_id
 AND parent.idempotency_key = LEFT(
       fee.idempotency_key,
       LENGTH(fee.idempotency_key) - 4
     )
SET fee.fee_parent_transaction_id = parent.transaction_id
WHERE fee.transaction_type = 'bank_fee'
  AND fee.idempotency_key LIKE '%:fee';

ALTER TABLE fraud_alerts
  ADD COLUMN transaction_id BIGINT UNSIGNED NULL,
  ADD COLUMN account_id BIGINT UNSIGNED NULL,
  ADD COLUMN risk_score TINYINT UNSIGNED NOT NULL DEFAULT 0,
  ADD COLUMN detection_category VARCHAR(64) NOT NULL DEFAULT 'legacy_alert',
  ADD COLUMN detection_key VARCHAR(160) NULL,
  ADD COLUMN active_key TINYINT GENERATED ALWAYS AS (
    CASE WHEN investigation_status IN ('open', 'investigating') THEN 1 ELSE NULL END
  ) STORED,
  ADD UNIQUE KEY uq_fraud_alert_active_detection (detection_key, active_key),
  ADD KEY ix_fraud_alerts_transaction (transaction_id),
  ADD KEY ix_fraud_alerts_account (account_id),
  ADD KEY ix_fraud_alerts_status_risk (investigation_status, risk_level);

UPDATE fraud_alerts AS fa
LEFT JOIN transactions AS t
  ON t.transaction_reference = fa.transaction_ref
  OR t.reference = fa.transaction_ref
SET fa.transaction_id = t.transaction_id,
    fa.account_id = t.bank_account_id,
    fa.risk_score = CASE fa.risk_level
      WHEN 'high' THEN 75
      WHEN 'medium' THEN 45
      ELSE 15
    END;

ALTER TABLE fraud_alerts
  ADD CONSTRAINT fk_fraud_alerts_transaction
    FOREIGN KEY (transaction_id) REFERENCES transactions (transaction_id)
    ON DELETE CASCADE,
  ADD CONSTRAINT fk_fraud_alerts_account
    FOREIGN KEY (account_id) REFERENCES bank_accounts (account_id)
    ON DELETE SET NULL;

CREATE TABLE IF NOT EXISTS fraud_alert_audit_logs (
  audit_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  alert_id BIGINT UNSIGNED NOT NULL,
  actor_user_id BIGINT UNSIGNED NULL,
  action VARCHAR(60) NOT NULL,
  previous_status ENUM('open', 'investigating', 'resolved') NULL,
  new_status ENUM('open', 'investigating', 'resolved') NOT NULL,
  decision VARCHAR(500) NOT NULL DEFAULT '',
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (audit_id),
  KEY ix_fraud_audit_alert_date (alert_id, created_at),
  CONSTRAINT fk_fraud_audit_alert FOREIGN KEY (alert_id)
    REFERENCES fraud_alerts (alert_id) ON DELETE CASCADE,
  CONSTRAINT fk_fraud_audit_actor FOREIGN KEY (actor_user_id)
    REFERENCES users (user_id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS fraud_detection_failures (
  failure_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  user_id BIGINT UNSIGNED NULL,
  transaction_id BIGINT UNSIGNED NULL,
  operation VARCHAR(60) NOT NULL,
  error_type VARCHAR(100) NOT NULL,
  error_message VARCHAR(500) NOT NULL,
  investigation_status ENUM('open', 'reviewed') NOT NULL DEFAULT 'open',
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (failure_id),
  KEY ix_fraud_failures_status_date (investigation_status, created_at),
  CONSTRAINT fk_fraud_failure_user FOREIGN KEY (user_id)
    REFERENCES users (user_id) ON DELETE SET NULL,
  CONSTRAINT fk_fraud_failure_transaction FOREIGN KEY (transaction_id)
    REFERENCES transactions (transaction_id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS account_adjustments (
  adjustment_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  account_id BIGINT UNSIGNED NOT NULL,
  user_id BIGINT UNSIGNED NOT NULL,
  amount DECIMAL(18, 2) NOT NULL,
  adjustment_type ENUM('fee', 'tax', 'correction', 'other') NOT NULL,
  reason VARCHAR(500) NOT NULL,
  adjustment_status ENUM('pending', 'approved', 'rejected') NOT NULL DEFAULT 'pending',
  created_by BIGINT UNSIGNED NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (adjustment_id),
  KEY ix_account_adjustments_owner_date (account_id, adjustment_status, created_at),
  CONSTRAINT fk_account_adjustments_account FOREIGN KEY (account_id)
    REFERENCES bank_accounts (account_id) ON DELETE CASCADE,
  CONSTRAINT fk_account_adjustments_user FOREIGN KEY (user_id)
    REFERENCES users (user_id) ON DELETE CASCADE,
  CONSTRAINT fk_account_adjustments_actor FOREIGN KEY (created_by)
    REFERENCES users (user_id) ON DELETE SET NULL
) ENGINE=InnoDB;
