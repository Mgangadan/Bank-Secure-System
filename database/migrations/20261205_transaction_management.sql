USE bankguard_db;

-- Run once against the existing schema after taking a database backup.
-- Existing transaction rows and references are retained and backfilled.
CREATE TABLE IF NOT EXISTS bank_accounts (
  account_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  user_id BIGINT UNSIGNED NOT NULL,
  bank_name VARCHAR(120) NOT NULL,
  account_number VARCHAR(20) NOT NULL,
  account_holder_name VARCHAR(120) NOT NULL,
  account_type ENUM('Savings', 'Current') NOT NULL,
  balance DECIMAL(18, 2) NOT NULL DEFAULT 0.00,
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

ALTER TABLE transactions
  MODIFY account_id BIGINT UNSIGNED NULL,
  MODIFY transaction_type ENUM('deposit', 'withdrawal', 'transfer', 'bank_fee')
    NOT NULL,
  ADD COLUMN customer_id BIGINT UNSIGNED NULL AFTER transaction_id,
  ADD COLUMN bank_account_id BIGINT UNSIGNED NULL AFTER account_id,
  ADD COLUMN destination_bank_account_id BIGINT UNSIGNED NULL
    AFTER bank_account_id,
  ADD COLUMN transaction_reference VARCHAR(64) NULL AFTER reference,
  ADD COLUMN transaction_fee DECIMAL(18, 2) NOT NULL DEFAULT 0.00 AFTER amount,
  ADD COLUMN transaction_status ENUM('successful', 'pending', 'failed')
    NULL AFTER status,
  ADD COLUMN description VARCHAR(500) NOT NULL DEFAULT '' AFTER security_status,
  ADD COLUMN fee_description VARCHAR(255) NOT NULL DEFAULT '',
  ADD COLUMN idempotency_key VARCHAR(64) NULL,
  ADD COLUMN created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  ADD UNIQUE KEY uq_transactions_transaction_reference (transaction_reference),
  ADD UNIQUE KEY uq_transactions_idempotency_key (idempotency_key),
  ADD KEY ix_transactions_customer_date (customer_id, transaction_date),
  ADD KEY ix_transactions_bank_account (bank_account_id),
  ADD KEY ix_transactions_destination_account (destination_bank_account_id);

UPDATE transactions AS t
LEFT JOIN accounts AS a ON a.account_id = t.account_id
SET t.customer_id = a.user_id,
    t.transaction_reference = t.reference,
    t.transaction_status = t.status
WHERE t.customer_id IS NULL;

ALTER TABLE transactions
  MODIFY customer_id BIGINT UNSIGNED NOT NULL,
  MODIFY transaction_reference VARCHAR(64) NOT NULL,
  MODIFY transaction_status ENUM('successful', 'pending', 'failed')
    NOT NULL DEFAULT 'successful',
  ADD CONSTRAINT fk_transactions_customer
    FOREIGN KEY (customer_id) REFERENCES users (user_id) ON DELETE CASCADE,
  ADD CONSTRAINT fk_transactions_bank_account
    FOREIGN KEY (bank_account_id) REFERENCES bank_accounts (account_id),
  ADD CONSTRAINT fk_transactions_destination_bank_account
    FOREIGN KEY (destination_bank_account_id) REFERENCES bank_accounts (account_id);
