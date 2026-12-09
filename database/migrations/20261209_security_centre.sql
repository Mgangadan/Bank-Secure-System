USE bankguard_db;

CREATE TABLE IF NOT EXISTS protective_actions (
  action_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  customer_id BIGINT UNSIGNED NOT NULL,
  account_id BIGINT UNSIGNED NOT NULL,
  transaction_id BIGINT UNSIGNED NULL,
  alert_id BIGINT UNSIGNED NULL,
  action_type ENUM(
    'temporary_protection',
    'unauthorized_transaction',
    'security_review',
    'transaction_investigation'
  ) NOT NULL,
  reason VARCHAR(500) NOT NULL,
  status ENUM(
    'Requested',
    'Pending Review',
    'Approved',
    'Rejected',
    'Completed'
  ) NOT NULL DEFAULT 'Requested',
  administrator_response VARCHAR(500) NULL,
  administrator_id BIGINT UNSIGNED NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  reviewed_at DATETIME NULL,
  PRIMARY KEY (action_id),
  KEY ix_protective_actions_customer_date (customer_id, created_at),
  KEY ix_protective_actions_account_status (account_id, status),
  KEY ix_protective_actions_status_date (status, created_at),
  KEY ix_protective_actions_transaction (transaction_id),
  KEY ix_protective_actions_alert (alert_id),
  CONSTRAINT fk_protective_actions_customer FOREIGN KEY (customer_id)
    REFERENCES users (user_id) ON DELETE CASCADE,
  CONSTRAINT fk_protective_actions_account FOREIGN KEY (account_id)
    REFERENCES bank_accounts (account_id) ON DELETE CASCADE,
  CONSTRAINT fk_protective_actions_transaction FOREIGN KEY (transaction_id)
    REFERENCES transactions (transaction_id) ON DELETE SET NULL,
  CONSTRAINT fk_protective_actions_alert FOREIGN KEY (alert_id)
    REFERENCES fraud_alerts (alert_id) ON DELETE SET NULL,
  CONSTRAINT fk_protective_actions_administrator FOREIGN KEY (administrator_id)
    REFERENCES users (user_id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS audit_logs (
  audit_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  actor_user_id BIGINT UNSIGNED NULL,
  customer_id BIGINT UNSIGNED NULL,
  action VARCHAR(80) NOT NULL,
  entity_type VARCHAR(60) NOT NULL,
  entity_id BIGINT UNSIGNED NULL,
  details VARCHAR(1000) NOT NULL DEFAULT '',
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (audit_id),
  KEY ix_audit_logs_customer_date (customer_id, created_at),
  KEY ix_audit_logs_actor_date (actor_user_id, created_at),
  KEY ix_audit_logs_entity (entity_type, entity_id),
  CONSTRAINT fk_audit_logs_actor FOREIGN KEY (actor_user_id)
    REFERENCES users (user_id) ON DELETE SET NULL,
  CONSTRAINT fk_audit_logs_customer FOREIGN KEY (customer_id)
    REFERENCES users (user_id) ON DELETE SET NULL
) ENGINE=InnoDB;
