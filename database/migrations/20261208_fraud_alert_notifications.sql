USE bankguard_db;

-- Customer-visible alert actions and one in-app notification per alert.
ALTER TABLE fraud_alerts
  ADD COLUMN acknowledged_at DATETIME NULL;

ALTER TABLE notifications
  ADD COLUMN source_alert_id BIGINT UNSIGNED NULL,
  ADD UNIQUE KEY uq_notifications_source_alert (source_alert_id),
  ADD CONSTRAINT fk_notifications_source_alert
    FOREIGN KEY (source_alert_id) REFERENCES fraud_alerts (alert_id)
    ON DELETE SET NULL;
