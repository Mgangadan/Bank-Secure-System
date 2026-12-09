import os
import unittest
from datetime import datetime
from decimal import Decimal
from unittest.mock import patch

os.environ.setdefault("SECRET_KEY", "test-only-secret-key")

from app import create_app
from models.authorization_model import (
    report_customer_unrecognized_transaction,
    verify_customer_transaction_authorization,
)


class AuthorizationRouteTestCase(unittest.TestCase):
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

    def log_in_customer(self, user_id=42):
        with self.client.session_transaction() as session:
            session["user_id"] = user_id
            session["role"] = "customer"

    def test_authorization_page_requires_customer_login(self):
        self.assertEqual(self.client.get("/transaction-authorization").status_code, 302)
        with self.client.session_transaction() as session:
            session["user_id"] = 4
            session["role"] = "administrator"
        self.assertEqual(self.client.get("/transaction-authorization").status_code, 403)

    def test_authorization_filter_is_customer_scoped(self):
        self.log_in_customer(31)
        with patch(
            "routes.authorization_routes.list_customer_authorizations",
            return_value=[],
        ) as load:
            response = self.client.get("/transaction-authorization?status=missing")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Without authorization record", response.data)
        load.assert_called_once_with(31, "missing")

    def test_unrecognized_report_requires_confirmation_and_explanation(self):
        self.log_in_customer()
        transaction = {
            "transaction_id": 27,
            "transaction_reference": "BGREF27",
            "transaction_type": "withdrawal",
            "amount": Decimal("75.00"),
            "transaction_date": datetime(2026, 12, 1, 10, 30),
            "bank_name": "Equity Bank",
            "account_last4": "4567",
            "verification_status": "Authorized",
            "authorization": None,
        }
        with patch(
            "routes.authorization_routes.verify_transaction_authorization",
            return_value=transaction,
        ), patch(
            "routes.authorization_routes.report_customer_unrecognized_transaction",
            return_value="created",
        ) as report:
            page = self.client.get("/transaction-authorization/report/27")
            invalid = self.client.post(
                "/transaction-authorization/report/27",
                data={
                    "unrecognized_confirmation": "confirmed",
                    "explanation": "short",
                },
            )
            response = self.client.post(
                "/transaction-authorization/report/27",
                data={
                    "unrecognized_confirmation": "confirmed",
                    "explanation": "I do not recognize this withdrawal.",
                },
            )

        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Report unrecognized transaction", page.data)
        self.assertEqual(invalid.status_code, 400)
        self.assertEqual(response.status_code, 302)
        report.assert_called_once_with(
            42, 27, "I do not recognize this withdrawal."
        )

    def test_customer_cannot_report_another_customers_transaction(self):
        self.log_in_customer()
        with patch(
            "routes.authorization_routes.verify_transaction_authorization",
            return_value=None,
        ):
            response = self.client.get("/transaction-authorization/report/999")
        self.assertEqual(response.status_code, 404)


class AuthorizationModelTestCase(unittest.TestCase):
    class FakeConnection:
        def __init__(
            self, transaction, account=None, authorizations=None, reference_count=1
        ):
            self.one_results = [transaction]
            if account is not None:
                self.one_results.append(account)
                self.one_results.append({"reference_count": reference_count})
            self.all_results = [authorizations or []]
            self.queries = []
            self.committed = False
            self.rolled_back = False

        def cursor(self, **kwargs):
            return self.FakeCursor(self)

        def start_transaction(self):
            pass

        def commit(self):
            self.committed = True

        def rollback(self):
            self.rolled_back = True

        def close(self):
            pass

        class FakeCursor:
            def __init__(self, connection):
                self.connection = connection

            def execute(self, query, params=None):
                self.connection.queries.append((query, params))

            def fetchone(self):
                return self.connection.one_results.pop(0)

            def fetchall(self):
                return self.connection.all_results.pop(0)

            def close(self):
                pass

    @staticmethod
    def transaction_record(customer_id=7):
        return {
            "transaction_id": 27,
            "customer_id": customer_id,
            "transaction_reference": "BGREF27",
            "transaction_type": "withdrawal",
            "amount": Decimal("75.00"),
            "transaction_date": datetime(2026, 12, 1, 10, 30),
            "transaction_status": "successful",
            "description": "Simulated withdrawal",
            "bank_account_id": 12,
        }

    @staticmethod
    def authorization(customer_id=7, reference="BGREF27", status="authorized"):
        return {
            "authorization_id": 4,
            "transaction_id": 27,
            "transaction_reference": reference,
            "customer_id": customer_id,
            "authorization_method": "customer_confirmed",
            "authorization_status": status,
            "authorization_date": datetime(2026, 12, 1, 10, 30),
        }

    def check_verification(
        self, records, expected_status, customer_id=7, reference_count=1
    ):
        connection = self.FakeConnection(
            self.transaction_record(),
            {"bank_name": "KCB", "account_last4": "0192"},
            records,
            reference_count,
        )
        with patch(
            "models.authorization_model.get_connection",
            return_value=connection,
        ):
            result = verify_customer_transaction_authorization(customer_id, 27)
        self.assertEqual(result["verification_status"], expected_status)
        self.assertTrue(connection.committed)
        self.assertTrue(
            any("INSERT INTO authorization_audit_logs" in sql for sql, _ in connection.queries)
        )
        return connection

    def test_valid_authorization_is_verified(self):
        connection = self.check_verification(
            [self.authorization()], "Authorized"
        )
        self.assertFalse(any("UPDATE transactions" in sql for sql, _ in connection.queries))

    def test_missing_authorization_is_pending_and_flagged_for_review(self):
        connection = self.check_verification([], "Pending Verification")
        updates = [query for query, _ in connection.queries if "UPDATE transactions" in query]
        self.assertEqual(len(updates), 1)
        self.assertIn("investigation_flagged = 1", updates[0])

    def test_authorization_for_another_customer_is_not_authorized(self):
        connection = self.check_verification(
            [self.authorization(customer_id=8)],
            "Unauthorized Record Found",
        )
        self.assertTrue(any("UPDATE transactions" in sql for sql, _ in connection.queries))

    def test_duplicate_authorization_reference_fails_verification(self):
        duplicate = self.authorization()
        connection = self.check_verification(
            [self.authorization(), duplicate],
            "Verification Failed",
        )
        self.assertTrue(any("duplicate_authorization" in str(params) for _, params in connection.queries))

    def test_reference_reused_by_another_authorization_fails_verification(self):
        self.check_verification(
            [self.authorization()],
            "Verification Failed",
            reference_count=2,
        )

    def test_mismatched_reference_fails_as_unauthorized_record(self):
        self.check_verification(
            [self.authorization(reference="OTHER-REF")],
            "Unauthorized Record Found",
        )

    def test_customer_report_writes_report_notification_and_audit(self):
        transaction = {
            "transaction_id": 27,
            "transaction_reference": "BGREF27",
        }
        connection = self.FakeConnection(transaction)
        with patch(
            "models.authorization_model.get_connection",
            return_value=connection,
        ):
            result = report_customer_unrecognized_transaction(
                7, 27, "Customer does not recognize this transaction."
            )
        self.assertEqual(result, "created")
        self.assertTrue(connection.committed)
        statements = [query for query, _ in connection.queries]
        self.assertTrue(any("INSERT INTO transaction_authorization_reports" in sql for sql in statements))
        self.assertTrue(any("INSERT INTO notifications" in sql for sql in statements))
        self.assertTrue(any("INSERT INTO authorization_audit_logs" in sql for sql in statements))
        self.assertTrue(any("investigation_flagged = 1" in sql for sql in statements))
        self.assertFalse(any("UPDATE authorizations" in sql for sql in statements))
