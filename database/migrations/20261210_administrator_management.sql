USE bankguard_db;

-- Keep the existing alerts and their evidence while adding administrator case outcomes.
ALTER TABLE fraud_alerts
  DROP INDEX uq_fraud_alert_active_detection,
  DROP COLUMN active_key,
  MODIFY investigation_status ENUM(
    'open',
    'new',
    'investigating',
    'awaiting_customer_information',
    'confirmed_suspicious',
    'not_fraud',
    'resolved'
  ) NOT NULL DEFAULT 'open',
  ADD COLUMN active_key TINYINT GENERATED ALWAYS AS (
    CASE
      WHEN investigation_status IN (
        'open',
        'new',
        'investigating',
        'awaiting_customer_information',
        'confirmed_suspicious'
      ) THEN 1
      ELSE NULL
    END
  ) STORED,
  ADD UNIQUE KEY uq_fraud_alert_active_detection (detection_key, active_key);

ALTER TABLE fraud_alert_audit_logs
  MODIFY previous_status ENUM(
    'open',
    'new',
    'investigating',
    'awaiting_customer_information',
    'confirmed_suspicious',
    'not_fraud',
    'resolved'
  ) NULL,
  MODIFY new_status ENUM(
    'open',
    'new',
    'investigating',
    'awaiting_customer_information',
    'confirmed_suspicious',
    'not_fraud',
    'resolved'
  ) NOT NULL;

ALTER TABLE notifications
  ADD COLUMN protective_action_id BIGINT UNSIGNED NULL AFTER source_alert_id,
  ADD UNIQUE KEY uq_notifications_protective_action (protective_action_id),
  ADD CONSTRAINT fk_notifications_protective_action
    FOREIGN KEY (protective_action_id)
    REFERENCES protective_actions (action_id) ON DELETE SET NULL;
