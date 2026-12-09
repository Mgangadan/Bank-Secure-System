USE bankguard_db;

-- Run once after 20261205_transaction_management.sql on an older database.
-- The transaction-management migration preserves existing transaction IDs.
ALTER TABLE transactions
  ADD COLUMN investigation_flagged BOOLEAN NOT NULL DEFAULT FALSE,
  ADD COLUMN investigation_reason VARCHAR(80) NULL;

CREATE TABLE IF NOT EXISTS authorizations (
  authorization_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  transaction_id BIGINT UNSIGNED NOT NULL,
  transaction_reference VARCHAR(64) NOT NULL,
  customer_id BIGINT UNSIGNED NOT NULL,
  authorization_method ENUM(
    'customer_confirmed',
    'verified_customer_approval',
    'simulated_bank_record'
  ) NOT NULL,
  authorization_status ENUM('authorized', 'pending', 'rejected')
    NOT NULL DEFAULT 'pending',
  authorization_date DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (authorization_id),
  KEY ix_authorizations_transaction (transaction_id, authorization_id),
  KEY ix_authorizations_reference (transaction_reference),
  KEY ix_authorizations_customer_date (customer_id, authorization_date),
  CONSTRAINT fk_authorizations_transaction FOREIGN KEY (transaction_id)
    REFERENCES transactions (transaction_id) ON DELETE CASCADE,
  CONSTRAINT fk_authorizations_customer FOREIGN KEY (customer_id)
    REFERENCES users (user_id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS transaction_authorization_reports (
  report_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  transaction_id BIGINT UNSIGNED NOT NULL,
  customer_id BIGINT UNSIGNED NOT NULL,
  transaction_reference VARCHAR(64) NOT NULL,
  explanation VARCHAR(500) NOT NULL,
  report_status ENUM('open', 'reviewing', 'resolved') NOT NULL DEFAULT 'open',
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (report_id),
  UNIQUE KEY uq_authorization_report_customer_transaction
    (customer_id, transaction_id),
  KEY ix_authorization_reports_status_date (report_status, created_at),
  CONSTRAINT fk_authorization_reports_transaction FOREIGN KEY (transaction_id)
    REFERENCES transactions (transaction_id) ON DELETE CASCADE,
  CONSTRAINT fk_authorization_reports_customer FOREIGN KEY (customer_id)
    REFERENCES users (user_id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS authorization_audit_logs (
  audit_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  transaction_id BIGINT UNSIGNED NOT NULL,
  actor_user_id BIGINT UNSIGNED NULL,
  action VARCHAR(60) NOT NULL,
  result VARCHAR(60) NOT NULL,
  detail VARCHAR(500) NOT NULL DEFAULT '',
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (audit_id),
  KEY ix_authorization_audit_transaction_date (transaction_id, created_at),
  KEY ix_authorization_audit_actor_date (actor_user_id, created_at),
  CONSTRAINT fk_authorization_audit_transaction FOREIGN KEY (transaction_id)
    REFERENCES transactions (transaction_id) ON DELETE CASCADE,
  CONSTRAINT fk_authorization_audit_actor FOREIGN KEY (actor_user_id)
    REFERENCES users (user_id) ON DELETE SET NULL
) ENGINE=InnoDB;

-- Historical transactions have no original authorization evidence. Flag them
-- for review without labeling them fraudulent or creating authorization rows.
UPDATE transactions AS t
SET t.investigation_flagged = 1,
    t.investigation_reason = 'missing_authorization'
WHERE NOT EXISTS (
  SELECT 1
  FROM authorizations AS a
  WHERE a.transaction_id = t.transaction_id
);

INSERT INTO authorization_audit_logs (
  transaction_id, actor_user_id, action, result, detail
)
SELECT t.transaction_id, NULL, 'legacy_authorization_check',
       'pending_verification',
       'No authorization evidence existed during the Step 7 migration'
FROM transactions AS t
WHERE NOT EXISTS (
  SELECT 1
  FROM authorizations AS a
  WHERE a.transaction_id = t.transaction_id
);
