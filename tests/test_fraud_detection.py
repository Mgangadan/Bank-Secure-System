import os
import unittest
from datetime import datetime, timedelta
from decimal import Decimal
from unittest.mock import patch

os.environ.setdefault("SECRET_KEY", "test-only-secret-key")

from app import create_app
from models.fraud_model import save_fraud_alerts
from services.fraud_detection import analyze_fraud_data


class FraudDetectionTestCase(unittest.TestCase):
    def setUp(self):
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-only-secret-key",
                "WTF_CSRF_ENABLED": False,
                "RATELIMIT_ENABLED": False,
            }
        )
        self.client = self.app.test_client()

    def test_fraud_alerts_require_login(self):
        response = self.client.get("/fraud-alerts")
        self.assertEqual(response.status_code, 302)

    def test_customer_fraud_alerts_are_user_scoped(self):
        with self.client.session_transaction() as session:
            session["user_id"] = 11
            session["role"] = "customer"
        with patch(
            "routes.alert_routes.list_customer_fraud_alerts", return_value=[]
        ) as load:
            response = self.client.get("/fraud-alerts?risk_level=high")
        self.assertEqual(response.status_code, 200)
        load.assert_called_once_with(11, {
            "risk_level": "high",
            "investigation_status": "",
            "detection_category": "",
            "reference": "",
        })

    def test_customer_cannot_open_another_customers_alert(self):
        with self.client.session_transaction() as session:
            session["user_id"] = 11
            session["role"] = "customer"
        with patch(
            "routes.alert_routes.get_customer_fraud_alert", return_value=None
        ) as load:
            response = self.client.get("/alerts/93")
        self.assertEqual(response.status_code, 404)
        load.assert_called_once_with(11, 93)

    def test_alert_acknowledgement_is_customer_scoped(self):
        with self.client.session_transaction() as session:
            session["user_id"] = 11
            session["role"] = "customer"
        with patch(
            "routes.alert_routes.acknowledge_customer_fraud_alert",
            return_value=False,
        ) as acknowledge:
            response = self.client.post("/alerts/93/acknowledge")
        self.assertEqual(response.status_code, 404)
        acknowledge.assert_called_once_with(11, 93)

    def test_customer_report_requires_confirmation_and_short_explanation(self):
        alert = {
            "alert_id": 93,
            "transaction_id": 51,
            "created_at": datetime(2026, 12, 1, 10, 0),
            "transaction_ref": "BG-51",
            "transaction_type": "withdrawal",
            "amount": Decimal("12.00"),
            "currency": "KES",
        }
        with self.client.session_transaction() as session:
            session["user_id"] = 11
            session["role"] = "customer"
        with patch(
            "routes.alert_routes.get_customer_fraud_alert", return_value=alert
        ), patch("routes.alert_routes.report_customer_fraud_alert") as save_report:
            response = self.client.post(
                "/alerts/93/report",
                data={"explanation": "I did not make this payment."},
            )
        self.assertEqual(response.status_code, 400)
        save_report.assert_not_called()

    def test_customer_report_is_saved_for_the_logged_in_customer(self):
        alert = {
            "alert_id": 93,
            "transaction_id": 51,
            "created_at": datetime(2026, 12, 1, 10, 0),
            "transaction_ref": "BG-51",
            "transaction_type": "withdrawal",
            "amount": Decimal("12.00"),
            "currency": "KES",
        }
        with self.client.session_transaction() as session:
            session["user_id"] = 11
            session["role"] = "customer"
        with patch(
            "routes.alert_routes.get_customer_fraud_alert", return_value=alert
        ), patch(
            "routes.alert_routes.report_customer_fraud_alert",
            return_value="created",
        ) as save_report:
            response = self.client.post(
                "/alerts/93/report",
                data={
                    "unrecognized_confirmation": "confirmed",
                    "explanation": "I did not make this payment.",
                },
            )
        self.assertEqual(response.status_code, 302)
        save_report.assert_called_once_with(
            11, 93, "I did not make this payment."
        )

    def test_notifications_are_customer_scoped_and_can_be_marked_read(self):
        with self.client.session_transaction() as session:
            session["user_id"] = 11
            session["role"] = "customer"
        with patch(
            "routes.notification_routes.list_customer_notifications",
            return_value=[],
        ) as load, patch(
            "routes.notification_routes.mark_customer_notification_read",
            return_value=True,
        ) as mark_read:
            page = self.client.get("/notifications")
            response = self.client.post("/notifications/30/read")
        self.assertEqual(page.status_code, 200)
        self.assertEqual(response.status_code, 302)
        load.assert_called_once_with(11)
        mark_read.assert_called_once_with(11, 30)

    def test_customer_can_mark_all_notifications_read(self):
        with self.client.session_transaction() as session:
            session["user_id"] = 11
            session["role"] = "customer"
        with patch(
            "routes.notification_routes.mark_all_customer_notifications_read",
            return_value=3,
        ) as mark_all:
            response = self.client.post("/notifications/read-all")
        self.assertEqual(response.status_code, 302)
        mark_all.assert_called_once_with(11)

    def test_customer_cannot_run_administrator_fraud_scan(self):
        with self.client.session_transaction() as session:
            session["user_id"] = 11
            session["role"] = "customer"
        with patch("routes.admin_routes.run_fraud_scan") as run_scan:
            response = self.client.post("/admin/fraud-scan")
        self.assertEqual(response.status_code, 403)
        run_scan.assert_not_called()

    def test_administrator_can_run_a_manual_scan(self):
        with self.client.session_transaction() as session:
            session["user_id"] = 1
            session["role"] = "administrator"
        with patch(
            "routes.admin_routes.run_fraud_scan",
            return_value={
                "scanned_transactions": 14,
                "scanned_accounts": 3,
                "alert_count": 2,
            },
        ) as run_scan:
            response = self.client.post("/admin/fraud-scan")
        self.assertEqual(response.status_code, 302)
        run_scan.assert_called_once_with()


class FraudRuleTestCase(unittest.TestCase):
    @staticmethod
    def transaction(
        transaction_id=1,
        reference="BG-1",
        transaction_type="withdrawal",
        amount="50.00",
        when=None,
        fee="0.00",
        fee_parent=None,
    ):
        return {
            "transaction_id": transaction_id,
            "customer_id": 8,
            "account_id": 3,
            "destination_bank_account_id": None,
            "transaction_reference": reference,
            "transaction_type": transaction_type,
            "amount": Decimal(amount),
            "transaction_fee": Decimal(fee),
            "fee_parent_transaction_id": fee_parent,
            "fee_description": "Documented service fee" if Decimal(fee) else "",
            "description": "Simulated activity",
            "currency": "KES",
            "transaction_date": when or datetime(2026, 12, 1, 10, 0),
            "transaction_status": "successful",
        }

    @staticmethod
    def authorization(transaction):
        return {
            "transaction_id": transaction["transaction_id"],
            "customer_id": transaction["customer_id"],
            "transaction_reference": transaction["transaction_reference"],
            "authorization_status": "authorized",
        }

    def analyze(self, transactions, authorizations=None, accounts=None, adjustments=None, thresholds=None):
        return analyze_fraud_data(
            {
                "transactions": transactions,
                "authorizations": authorizations or [],
                "accounts": accounts or [],
                "adjustments": adjustments or [],
            },
            threshold_overrides=thresholds,
        )

    def test_missing_and_mismatched_authorizations_are_review_signals(self):
        transaction = self.transaction()
        missing = self.analyze([transaction])
        self.assertEqual(missing[0]["detection_category"], "missing_authorization")
        self.assertIn("not proof of fraud", missing[0]["reason"])
        self.assertEqual(missing[0]["risk_level"], "low")

        mismatch = self.authorization(transaction)
        mismatch["customer_id"] = 99
        inconsistent = self.analyze([transaction], [mismatch])
        self.assertEqual(inconsistent[0]["detection_category"], "inconsistent_authorization")
        self.assertEqual(inconsistent[0]["risk_level"], "high")

    def test_duplicate_authorization_and_transaction_references_are_detected(self):
        transaction = self.transaction()
        duplicated_auth = self.authorization(transaction)
        findings = self.analyze(
            [transaction],
            [self.authorization(transaction), duplicated_auth],
        )
        self.assertEqual(findings[0]["detection_category"], "inconsistent_authorization")

        duplicate = self.transaction(transaction_id=2, reference="BG-1")
        findings = self.analyze(
            [transaction, duplicate],
            [self.authorization(transaction), self.authorization(duplicate)],
        )
        self.assertTrue(
            any(
                finding["detection_category"] == "duplicate_transaction_reference"
                for finding in findings
            )
        )

    def test_same_amount_alone_is_not_a_duplicate_deduction(self):
        first = self.transaction(
            transaction_id=1, reference="BG-1", transaction_type="deposit"
        )
        second = self.transaction(
            transaction_id=2,
            reference="BG-2",
            transaction_type="deposit",
            when=first["transaction_date"] + timedelta(minutes=1),
        )
        findings = self.analyze(
            [first, second],
            [self.authorization(first), self.authorization(second)],
        )
        self.assertFalse(
            any(
                finding["detection_category"] == "possible_repeated_deduction"
                for finding in findings
            )
        )

    def test_separate_withdrawals_require_matching_account_and_close_time(self):
        first = self.transaction(transaction_id=1, reference="BG-1", amount="10.00")
        second = self.transaction(
            transaction_id=2,
            reference="BG-2",
            amount="10.00",
            when=first["transaction_date"] + timedelta(minutes=7),
        )
        findings = self.analyze(
            [first, second],
            [self.authorization(first), self.authorization(second)],
        )
        self.assertFalse(
            any(
                finding["detection_category"] == "possible_repeated_deduction"
                for finding in findings
            )
        )

    def test_balance_reconciliation_detects_a_one_shilling_gap_and_counts_fees(self):
        withdrawal = self.transaction(
            transaction_id=1,
            reference="BG-WITHDRAW",
            amount="10.00",
            fee="1.00",
        )
        fee = self.transaction(
            transaction_id=2,
            reference="BG-FEE",
            transaction_type="bank_fee",
            amount="1.00",
            fee_parent=1,
        )
        account = {
            "account_id": 3,
            "user_id": 8,
            "balance": Decimal("988.00"),
            "opening_balance": Decimal("1000.00"),
            "opening_balance_date": datetime(2026, 11, 30),
            "currency": "KES",
        }
        findings = self.analyze(
            [withdrawal, fee],
            [self.authorization(withdrawal), self.authorization(fee)],
            [account],
        )
        small_gap = next(
            item for item in findings
            if item["detection_category"] == "unexplained_small_deduction"
        )
        self.assertEqual(small_gap["amount"], Decimal("1.00"))

        account["balance"] = Decimal("989.00")
        findings = self.analyze(
            [withdrawal, fee],
            [self.authorization(withdrawal), self.authorization(fee)],
            [account],
        )
        self.assertFalse(
            any(
                item["detection_category"] in {
                    "unexplained_small_deduction",
                    "balance_reconciliation",
                }
                for item in findings
            )
        )

    def test_large_transaction_threshold_is_configurable(self):
        transaction = self.transaction(amount="100.00", transaction_type="deposit")
        finding = self.analyze(
            [transaction],
            [self.authorization(transaction)],
            thresholds={"large_transaction_amount": "50.00"},
        )
        self.assertEqual(finding[0]["detection_category"], "unusually_large_transaction")


class FraudPersistenceTestCase(unittest.TestCase):
    class FakeConnection:
        def __init__(self, alert_rowcount):
            self.alert_rowcount = alert_rowcount
            self.queries = []
            self.committed = False

        def cursor(self):
            return self.FakeCursor(self)

        def start_transaction(self):
            pass

        def commit(self):
            self.committed = True

        def rollback(self):
            pass

        def close(self):
            pass

        class FakeCursor:
            def __init__(self, connection):
                self.connection = connection
                self.rowcount = 0
                self.lastrowid = 0

            def execute(self, query, params):
                self.connection.queries.append((query, params))
                if query.lstrip().startswith("INSERT INTO fraud_alerts"):
                    self.rowcount = self.connection.alert_rowcount
                    self.lastrowid = 19
                else:
                    self.rowcount = 1

            def close(self):
                pass

    @staticmethod
    def alert():
        return {
            "transaction_id": 12,
            "user_id": 5,
            "account_id": 8,
            "transaction_reference": "BG-12",
            "amount": Decimal("1.00"),
            "currency": "KES",
            "risk_level": "medium",
            "risk_score": 50,
            "detection_category": "unexplained_small_deduction",
            "detection_key": "unexplained_small_deduction:12",
            "reason": "A one-shilling balance difference needs review.",
        }

    def test_unresolved_alerts_are_idempotent_and_audited(self):
        created = self.FakeConnection(alert_rowcount=1)
        with patch("models.fraud_model.get_connection", return_value=created):
            self.assertEqual(save_fraud_alerts([self.alert()]), 1)
        self.assertTrue(created.committed)
        self.assertTrue(any("INSERT INTO fraud_alert_audit_logs" in sql for sql, _ in created.queries))
        notification_queries = [
            sql for sql, _ in created.queries
            if "INSERT INTO notifications" in sql
        ]
        self.assertEqual(len(notification_queries), 1)
        self.assertIn("source_alert_id", notification_queries[0])
        alert_query = next(sql for sql, _ in created.queries if "INSERT INTO fraud_alerts" in sql)
        self.assertIn("ON DUPLICATE KEY UPDATE", alert_query)
        alert_params = next(params for sql, params in created.queries if "INSERT INTO fraud_alerts" in sql)
        self.assertEqual(alert_params[1], 5)

        existing = self.FakeConnection(alert_rowcount=0)
        with patch("models.fraud_model.get_connection", return_value=existing):
            self.assertEqual(save_fraud_alerts([self.alert()]), 0)
        self.assertFalse(any("INSERT INTO fraud_alert_audit_logs" in sql for sql, _ in existing.queries))
        self.assertFalse(any("INSERT INTO notifications" in sql for sql, _ in existing.queries))
