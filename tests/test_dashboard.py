import os
import unittest
from datetime import date
from decimal import Decimal
from unittest.mock import patch

os.environ.setdefault("SECRET_KEY", "test-only-secret-key")

from app import create_app
from models.dashboard_model import get_dashboard_data, get_transaction_activity


class DashboardModelTestCase(unittest.TestCase):
    def test_dashboard_queries_are_parameterized_and_customer_scoped(self):
        customer = {
            "full_name": "Jamie Customer",
            "username": "jamie",
            "email": "jamie@example.test",
        }
        account_summary = {
            "total_accounts": 0,
            "total_monitored_accounts": 0,
            "total_balance": Decimal("0.00"),
        }
        transaction_summary = {
            "total_transactions": 0,
            "suspicious_transactions": 0,
            "total_deposits": Decimal("0.00"),
            "total_withdrawals": Decimal("0.00"),
            "authorized_transactions": 0,
            "pending_authorizations": 0,
            "investigation_transactions": 0,
        }
        security_summary = {
            "total_fraud_alerts": 0,
            "unresolved_alerts": 0,
            "suspicious_transactions": 0,
            "high_risk_alerts": 0,
            "medium_risk_alerts": 0,
            "low_risk_alerts": 0,
        }

        class FakeCursor:
            def __init__(self):
                self.results = [
                    ("one", customer),
                    ("one", account_summary),
                    ("one", transaction_summary),
                    ("all", []),
                    ("all", []),
                    ("all", []),
                    ("all", []),
                    ("one", security_summary),
                    ("one", {"unread_notifications": 0}),
                ]
                self.queries = []

            def execute(self, query, params):
                self.queries.append((query, params))

            def fetchone(self):
                result_type, result = self.results.pop(0)
                if result_type != "one":
                    raise AssertionError("Expected fetchone result")
                return result

            def fetchall(self):
                result_type, result = self.results.pop(0)
                if result_type != "all":
                    raise AssertionError("Expected fetchall result")
                return result

            def close(self):
                pass

        class FakeConnection:
            def __init__(self):
                self.fake_cursor = FakeCursor()

            def cursor(self, **kwargs):
                return self.fake_cursor

            def close(self):
                pass

        connection = FakeConnection()
        with patch(
            "models.dashboard_model.get_connection", return_value=connection
        ):
            result = get_dashboard_data(42)

        self.assertEqual(result["customer"], customer)
        self.assertEqual(result["summary"]["total_accounts"], 0)
        self.assertEqual(result["summary"]["total_monitored_accounts"], 0)
        self.assertTrue(all(params == (42,) for _, params in connection.fake_cursor.queries))
        account_query = connection.fake_cursor.queries[3][0]
        self.assertIn("account_last4", account_query)
        self.assertIn("RIGHT(account_number, 4)", account_query)
        self.assertNotIn("SELECT account_number", account_query)

    def test_activity_chart_returns_real_rows_with_zero_filled_days(self):
        class FakeCursor:
            def execute(self, query, params):
                self.query = query
                self.params = params

            def fetchall(self):
                return [
                    {
                        "activity_date": date.today(),
                        "transaction_type": "deposit",
                        "total_amount": Decimal("125.50"),
                    }
                ]

            def close(self):
                pass

        class FakeConnection:
            def __init__(self):
                self.fake_cursor = FakeCursor()

            def cursor(self, **kwargs):
                return self.fake_cursor

            def close(self):
                pass

        connection = FakeConnection()
        with patch(
            "models.dashboard_model.get_connection", return_value=connection
        ):
            activity = get_transaction_activity(91, "weekly")

        self.assertEqual(len(activity["labels"]), 7)
        self.assertEqual(activity["deposits"][-1], 125.5)
        self.assertEqual(activity["withdrawals"], [0.0] * 7)
        self.assertEqual(connection.fake_cursor.params[0], 91)


class DashboardTestCase(unittest.TestCase):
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

    def test_customer_dashboard_requires_login(self):
        response = self.client.get("/dashboard")
        self.assertEqual(response.status_code, 302)

    def test_admin_dashboard_requires_administrator_role(self):
        with self.client.session_transaction() as session:
            session["user_id"] = 7
            session["role"] = "customer"
        response = self.client.get("/admin")
        self.assertEqual(response.status_code, 403)

    def test_dashboard_renders_database_empty_states_and_customer_name(self):
        dashboard_data = {
            "customer": {
                "full_name": "Jamie Customer",
                "username": "jamie",
                "email": "jamie@example.test",
            },
            "summary": {
                "total_accounts": 0,
                "total_monitored_accounts": 0,
                "total_balance": Decimal("0.00"),
                "total_transactions": 0,
                "suspicious_transactions": 0,
                "total_deposits": Decimal("0.00"),
                "total_withdrawals": Decimal("0.00"),
                "authorized_transactions": 0,
                "pending_authorizations": 0,
                "investigation_transactions": 0,
                "high_risk_alerts": 0,
                "medium_risk_alerts": 0,
                "low_risk_alerts": 0,
                "monitoring_status": "No accounts monitored",
                "unresolved_alerts": 0,
                "total_fraud_alerts": 0,
            },
            "accounts": [],
            "transactions": [],
            "alerts": [],
            "notifications": [],
            "unread_notifications": 0,
        }
        with self.client.session_transaction() as session:
            session["user_id"] = 123
            session["role"] = "customer"

        with patch(
            "routes.dashboard_routes.get_dashboard_data",
            return_value=dashboard_data,
        ) as load_dashboard:
            response = self.client.get("/dashboard")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Welcome back, Jamie", response.data)
        self.assertIn(b"No bank accounts added", response.data)
        self.assertIn(b"No transactions recorded", response.data)
        load_dashboard.assert_called_once_with(123)

    def test_dashboard_activity_is_authenticated_and_validates_period(self):
        self.assertEqual(
            self.client.get("/api/dashboard/activity?period=weekly").status_code,
            302,
        )
        with self.client.session_transaction() as session:
            session["user_id"] = 123
            session["role"] = "customer"

        with patch("routes.dashboard_routes.get_transaction_activity") as load_activity:
            response = self.client.get("/api/dashboard/activity?period=yearly")

        self.assertEqual(response.status_code, 400)
        load_activity.assert_not_called()

    def test_dashboard_activity_returns_customer_scoped_chart_data(self):
        activity = {
            "labels": ["Dec 01"],
            "deposits": [100.0],
            "withdrawals": [0.0],
            "transfers": [0.0],
        }
        with self.client.session_transaction() as session:
            session["user_id"] = 123
            session["role"] = "customer"

        with patch(
            "routes.dashboard_routes.get_transaction_activity",
            return_value=activity,
        ) as load_activity:
            response = self.client.get("/api/dashboard/activity?period=weekly")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), activity)
        load_activity.assert_called_once_with(123, "weekly")
