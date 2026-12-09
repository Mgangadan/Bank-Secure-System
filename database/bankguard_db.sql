CREATE DATABASE IF NOT EXISTS bankguard_db
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE bankguard_db;

CREATE TABLE IF NOT EXISTS users (
  user_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  full_name VARCHAR(120) NOT NULL,
  email VARCHAR(254) NOT NULL,
  phone VARCHAR(24) NOT NULL,
  username VARCHAR(32) NOT NULL,
  password_hash VARCHAR(255) NOT NULL,
  role ENUM('customer', 'administrator') NOT NULL DEFAULT 'customer',
  account_status ENUM('active', 'suspended') NOT NULL DEFAULT 'active',
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (user_id),
  UNIQUE KEY uq_users_email (email),
  UNIQUE KEY uq_users_username (username),
  KEY ix_users_account_status (account_status)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS accounts (
  account_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  user_id BIGINT UNSIGNED NOT NULL,
  bank_name VARCHAR(120) NOT NULL,
  account_last4 CHAR(4) NOT NULL,
  account_type VARCHAR(32) NOT NULL,
  currency CHAR(3) NOT NULL DEFAULT 'KES',
  available_balance DECIMAL(18, 2) NOT NULL DEFAULT 0.00,
  monitoring_status ENUM('record_only', 'paused') NOT NULL DEFAULT 'record_only',
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (account_id),
  KEY ix_accounts_user_id (user_id),
  CONSTRAINT fk_accounts_user FOREIGN KEY (user_id)
    REFERENCES users (user_id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS bank_accounts (
  account_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  user_id BIGINT UNSIGNED NOT NULL,
  bank_name VARCHAR(120) NOT NULL,
  account_number VARCHAR(20) NOT NULL,
  account_holder_name VARCHAR(120) NOT NULL,
  account_type ENUM('Savings', 'Current') NOT NULL,
  balance DECIMAL(18, 2) NOT NULL DEFAULT 0.00,
  opening_balance DECIMAL(18, 2) NOT NULL DEFAULT 0.00,
  opening_balance_date DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  currency CHAR(3) NOT NULL DEFAULT 'KES',
  monitoring_status ENUM('active', 'inactive') NOT NULL DEFAULT 'active',
  account_description VARCHAR(500) NOT NULL DEFAULT '',
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (account_id),
  UNIQUE KEY uq_bank_accounts_user_number (user_id, account_number),
  KEY ix_bank_accounts_user_date (user_id, created_at),
  CONSTRAINT fk_bank_accounts_user FOREIGN KEY (user_id)
    REFERENCES users (user_id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS transactions (
  transaction_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  customer_id BIGINT UNSIGNED NOT NULL,
  account_id BIGINT UNSIGNED NULL,
  bank_account_id BIGINT UNSIGNED NULL,
  destination_bank_account_id BIGINT UNSIGNED NULL,
  reference VARCHAR(64) NOT NULL,
  transaction_reference VARCHAR(64) NOT NULL,
  transaction_type ENUM('deposit', 'withdrawal', 'transfer', 'bank_fee') NOT NULL,
  amount DECIMAL(18, 2) NOT NULL,
  transaction_fee DECIMAL(18, 2) NOT NULL DEFAULT 0.00,
  currency CHAR(3) NOT NULL DEFAULT 'KES',
  transaction_date DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  status ENUM('successful', 'pending', 'failed') NOT NULL DEFAULT 'successful',
  transaction_status ENUM('successful', 'pending', 'failed')
    NOT NULL DEFAULT 'successful',
  security_status ENUM('secure', 'review', 'suspicious') NOT NULL DEFAULT 'secure',
  description VARCHAR(500) NOT NULL DEFAULT '',
  fee_description VARCHAR(255) NOT NULL DEFAULT '',
  idempotency_key VARCHAR(64) NULL,
  fee_parent_transaction_id BIGINT UNSIGNED NULL,
  investigation_flagged BOOLEAN NOT NULL DEFAULT FALSE,
  investigation_reason VARCHAR(80) NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (transaction_id),
  UNIQUE KEY uq_transactions_reference (reference),
  UNIQUE KEY uq_transactions_transaction_reference (transaction_reference),
  UNIQUE KEY uq_transactions_idempotency_key (idempotency_key),
  KEY ix_transactions_account_date (account_id, transaction_date),
  KEY ix_transactions_customer_date (customer_id, transaction_date),
  KEY ix_transactions_bank_account (bank_account_id),
  KEY ix_transactions_destination_account (destination_bank_account_id),
  KEY ix_transactions_fee_parent (fee_parent_transaction_id),
  CONSTRAINT fk_transactions_customer FOREIGN KEY (customer_id)
    REFERENCES users (user_id) ON DELETE CASCADE,
  CONSTRAINT fk_transactions_account FOREIGN KEY (account_id)
    REFERENCES accounts (account_id) ON DELETE CASCADE,
  CONSTRAINT fk_transactions_bank_account FOREIGN KEY (bank_account_id)
    REFERENCES bank_accounts (account_id),
  CONSTRAINT fk_transactions_destination_bank_account
    FOREIGN KEY (destination_bank_account_id)
    REFERENCES bank_accounts (account_id),
  CONSTRAINT fk_transactions_fee_parent FOREIGN KEY (fee_parent_transaction_id)
    REFERENCES transactions (transaction_id) ON DELETE SET NULL
) ENGINE=InnoDB;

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

CREATE TABLE IF NOT EXISTS fraud_alerts (
  alert_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  transaction_id BIGINT UNSIGNED NULL,
  user_id BIGINT UNSIGNED NOT NULL,
  account_id BIGINT UNSIGNED NULL,
  transaction_ref VARCHAR(64) NOT NULL,
  amount DECIMAL(18, 2) NOT NULL DEFAULT 0.00,
  currency CHAR(3) NOT NULL DEFAULT 'KES',
  risk_level ENUM('low', 'medium', 'high') NOT NULL,
  risk_score TINYINT UNSIGNED NOT NULL DEFAULT 0,
  detection_category VARCHAR(64) NOT NULL DEFAULT 'legacy_alert',
  detection_key VARCHAR(160) NULL,
  reason VARCHAR(500) NOT NULL,
  investigation_status ENUM(
    'open',
    'new',
    'investigating',
    'awaiting_customer_information',
    'confirmed_suspicious',
    'not_fraud',
    'resolved'
  )
    NOT NULL DEFAULT 'open',
  acknowledged_at DATETIME NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  active_key TINYINT GENERATED ALWAYS AS (
    CASE WHEN investigation_status IN (
      'open',
      'new',
      'investigating',
      'awaiting_customer_information',
      'confirmed_suspicious'
    ) THEN 1 ELSE NULL END
  ) STORED,
  PRIMARY KEY (alert_id),
  UNIQUE KEY uq_fraud_alert_active_detection (detection_key, active_key),
  KEY ix_fraud_alerts_user_date (user_id, created_at),
  KEY ix_fraud_alerts_transaction (transaction_id),
  KEY ix_fraud_alerts_account (account_id),
  KEY ix_fraud_alerts_status_risk (investigation_status, risk_level),
  CONSTRAINT fk_fraud_alerts_user FOREIGN KEY (user_id)
    REFERENCES users (user_id) ON DELETE CASCADE,
  CONSTRAINT fk_fraud_alerts_transaction FOREIGN KEY (transaction_id)
    REFERENCES transactions (transaction_id) ON DELETE CASCADE,
  CONSTRAINT fk_fraud_alerts_account FOREIGN KEY (account_id)
    REFERENCES bank_accounts (account_id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS fraud_alert_audit_logs (
  audit_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  alert_id BIGINT UNSIGNED NOT NULL,
  actor_user_id BIGINT UNSIGNED NULL,
  action VARCHAR(60) NOT NULL,
  previous_status ENUM(
    'open',
    'new',
    'investigating',
    'awaiting_customer_information',
    'confirmed_suspicious',
    'not_fraud',
    'resolved'
  ) NULL,
  new_status ENUM(
    'open',
    'new',
    'investigating',
    'awaiting_customer_information',
    'confirmed_suspicious',
    'not_fraud',
    'resolved'
  ) NOT NULL,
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

CREATE TABLE IF NOT EXISTS notifications (
  notification_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  user_id BIGINT UNSIGNED NOT NULL,
  title VARCHAR(160) NOT NULL,
  message VARCHAR(500) NOT NULL,
  notification_type ENUM('security', 'transaction', 'account', 'system')
    NOT NULL DEFAULT 'system',
  source_alert_id BIGINT UNSIGNED NULL,
  protective_action_id BIGINT UNSIGNED NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  read_at DATETIME NULL,
  PRIMARY KEY (notification_id),
  UNIQUE KEY uq_notifications_source_alert (source_alert_id),
  UNIQUE KEY uq_notifications_protective_action (protective_action_id),
  KEY ix_notifications_user_date (user_id, created_at),
  CONSTRAINT fk_notifications_user FOREIGN KEY (user_id)
    REFERENCES users (user_id) ON DELETE CASCADE,
  CONSTRAINT fk_notifications_source_alert FOREIGN KEY (source_alert_id)
    REFERENCES fraud_alerts (alert_id) ON DELETE SET NULL,
  CONSTRAINT fk_notifications_protective_action FOREIGN KEY (protective_action_id)
    REFERENCES protective_actions (action_id) ON DELETE SET NULL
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
