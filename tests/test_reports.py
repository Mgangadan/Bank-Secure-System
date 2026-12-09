import os
import unittest
from datetime import date, datetime
from decimal import Decimal
from unittest.mock import patch

os.environ.setdefault("SECRET_KEY", "test-only-secret-key")

from app import create_app
from models.report_model import _classify_deduction, load_customer_reports


def report_fixture():
    return {
        "customer": {"full_name": "Amina Customer", "email": "amina@example.test"},
        "summary": {
            "total_transactions": 2,
            "total_deposits": Decimal("100.00"),
            "total_withdrawals": Decimal("20.00"),
            "total_transfer_amount": Decimal("12.00"),
            "total_transfers": 1,
            "total_recorded_fees": Decimal("1.00"),
            "suspicious_transactions": 1,
            "unresolved_alerts": 1,
            "resolved_alerts": 1,
            "high_risk_alerts": 1,
            "medium_risk_alerts": 0,
            "low_risk_alerts": 1,
            "protective_action_requests": 1,
            "pending_protective_actions": 1,
        },
        "type_distribution": [
            {"transaction_type": "deposit", "transaction_count": 1},
            {"transaction_type": "withdrawal", "transaction_count": 1},
        ],
        "daily_activity": [
            {
                "activity_date": date(2026, 12, 1),
                "transaction_type": "deposit",
                "transaction_count": 1,
                "total_amount": Decimal("100.00"),
                "recorded_fees": Decimal("0.00"),
            },
            {
                "activity_date": date(2026, 12, 2),
                "transaction_type": "withdrawal",
                "transaction_count": 1,
                "total_amount": Decimal("20.00"),
                "recorded_fees": Decimal("1.00"),
            },
        ],
        "monthly_transactions": [
            {
                "activity_month": "2026-12",
                "transaction_count": 2,
                "deposits": Decimal("100.00"),
                "withdrawals": Decimal("20.00"),
                "transfers": Decimal("0.00"),
                "recorded_fees": Decimal("1.00"),
            }
        ],
        "daily_fraud": [
            {"activity_date": date(2026, 12, 2), "risk_level": "high", "alert_count": 1}
        ],
        "fraud_alerts": [
            {
                "alert_id": 8,
                "transaction_id": 11,
                "account_id": 3,
                "transaction_ref": "BG-A1",
                "amount": Decimal("20.00"),
                "currency": "KES",
                "risk_level": "high",
                "detection_category": "unexplained_small_deduction",
                "reason": "A simulated deduction requires review.",
                "investigation_status": "open",
                "created_at": datetime(2026, 12, 2, 10, 0),
                "bank_name": "Example Bank",
                "account_last4": "1234",
            }
        ],
        "transactions": [
            {
                "transaction_id": 11,
                "transaction_reference": "=FORMULA",
                "transaction_type": "withdrawal",
                "amount": Decimal("20.00"),
                "transaction_fee": Decimal("1.00"),
                "transaction_date": datetime(2026, 12, 2, 10, 0),
                "transaction_status": "successful",
                "security_status": "review",
                "description": "Test",
                "fee_description": "Documented fee",
                "currency": "KES",
                "bank_name": "Example Bank",
                "account_last4": "1234",
                "destination_bank_name": None,
                "destination_last4": None,
            }
        ],
        "deductions": [],
        "unauthorized_reports": [],
        "protective_actions": [],
        "accounts": [
            {
                "account_id": 3,
                "bank_name": "Example Bank",
                "account_last4": "1234",
                "account_type": "Savings",
                "currency": "KES",
                "balance": Decimal("79.00"),
                "opening_balance": Decimal("0.00"),
                "opening_balance_date": datetime(2026, 1, 1),
                "monitoring_status": "active",
            }
        ],
        "reconciliation_findings": [],
    }


class ReportRouteTestCase(unittest.TestCase):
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

    def login_as(self, role="customer", user_id=42):
        with self.client.session_transaction() as session:
            session["user_id"] = user_id
            session["role"] = role

    def test_reports_require_customer_authentication(self):
        self.assertEqual(self.client.get("/reports").status_code, 302)
        self.login_as("administrator")
        self.assertEqual(self.client.get("/reports").status_code, 403)

    def test_customer_report_is_loaded_only_for_the_logged_in_customer(self):
        self.login_as(user_id=27)
        with patch(
            "routes.report_routes.load_customer_reports",
            return_value=report_fixture(),
        ) as load:
            response = self.client.get("/reports")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Reports &amp; analytics", response.data)
        load.assert_called_once()
        self.assertEqual(load.call_args.args[0], 27)

    def test_custom_date_range_is_validated_and_passed_to_data_access(self):
        self.login_as()
        with patch(
            "routes.report_routes.load_customer_reports",
            return_value=report_fixture(),
        ) as load:
            response = self.client.get(
                "/reports/transactions?period=custom&start_date=2026-12-01&end_date=2026-12-06"
            )
        self.assertEqual(response.status_code, 200)
        load.assert_called_once_with(42, date(2026, 12, 1), date(2026, 12, 6))

    def test_invalid_date_range_does_not_query_report_records(self):
        self.login_as()
        with patch("routes.report_routes.load_customer_reports") as load:
            response = self.client.get(
                "/reports?period=custom&start_date=2026-12-08&end_date=2026-12-01"
            )
        self.assertEqual(response.status_code, 302)
        self.assertIn("/reports?period=last30", response.headers["Location"])
        load.assert_not_called()

    def test_csv_export_uses_masked_accounts_and_neutralizes_formulas(self):
        self.login_as()
        with patch(
            "routes.report_routes.load_customer_reports",
            return_value=report_fixture(),
        ):
            response = self.client.get("/reports/export/csv?report=transactions")
        self.assertEqual(response.status_code, 200)
        self.assertIn("attachment; filename=bankguard-transactions-", response.headers["Content-Disposition"])
        self.assertIn("'=FORMULA", response.get_data(as_text=True))
        self.assertNotIn("0123456789012345", response.get_data(as_text=True))

    def test_printable_report_is_ready_for_browser_pdf_print(self):
        self.login_as()
        with patch(
            "routes.report_routes.load_customer_reports",
            return_value=report_fixture(),
        ):
            response = self.client.get("/reports/export/pdf?report=security")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Print / Save as PDF", response.data)
        self.assertIn("no live bank connection", response.get_data(as_text=True).lower())


class DeductionClassificationTestCase(unittest.TestCase):
    def test_one_shilling_with_recorded_fee_is_documented_not_fraud(self):
        flags = _classify_deduction(
            {
                "transaction_type": "bank_fee",
                "amount": Decimal("1.00"),
                "transaction_fee": Decimal("0.00"),
                "fee_description": "Monthly service fee",
                "description": "Disclosed bank fee",
                "authorization_count": 1,
                "valid_authorization_count": 1,
                "duplicate_reference_count": 1,
                "is_repeated": False,
            }
        )
        self.assertEqual(flags, ["Documented bank fee"])
        self.assertNotIn("fraud", " ".join(flags).lower())

    def test_one_shilling_unexplained_withdrawal_is_review_only(self):
        flags = _classify_deduction(
            {
                "transaction_type": "withdrawal",
                "amount": Decimal("1.00"),
                "transaction_fee": Decimal("0.00"),
                "fee_description": "",
                "description": "",
                "authorization_count": 1,
                "valid_authorization_count": 1,
                "duplicate_reference_count": 1,
                "is_repeated": False,
            }
        )
        self.assertEqual(
            flags,
            ["Small withdrawal — review only; not classified as fraud"],
        )

    def test_missing_authorization_and_repetition_are_separate_indicators(self):
        flags = _classify_deduction(
            {
                "transaction_type": "withdrawal",
                "amount": Decimal("25.00"),
                "transaction_fee": Decimal("0.00"),
                "fee_description": "",
                "description": "",
                "authorization_count": 0,
                "valid_authorization_count": 0,
                "duplicate_reference_count": 1,
                "is_repeated": True,
            }
        )
        self.assertEqual(
            flags,
            [
                "No matching authorized record",
                "Similar deduction recorded within five minutes",
            ],
        )


class ReportModelTestCase(unittest.TestCase):
    class FakeDatabase:
        def __init__(self):
            self.queries = []

        def cursor(self, **kwargs):
            return self.FakeCursor(self)

        def close(self):
            pass

        class FakeCursor:
            def __init__(self, database):
                self.database = database
                self.rows = []
                self.row = None

            def execute(self, query, params=()):
                self.database.queries.append((query, params))
                if "FROM users" in query:
                    self.row = {"full_name": "Amina Customer", "email": "a@example.test"}
                elif "AS total_transactions" in query:
                    self.row = {
                        "total_transactions": 5,
                        "total_deposits": Decimal("120.00"),
                        "total_withdrawals": Decimal("31.00"),
                        "total_transfer_amount": Decimal("20.00"),
                        "total_transfers": 2,
                        "total_recorded_fees": Decimal("1.00"),
                        "suspicious_transactions": 1,
                    }
                elif "AS unresolved_alerts" in query:
                    self.row = {
                        "unresolved_alerts": 2,
                        "resolved_alerts": 1,
                        "high_risk_alerts": 1,
                        "medium_risk_alerts": 1,
                        "low_risk_alerts": 1,
                    }
                elif "AS protective_action_requests" in query:
                    self.row = {
                        "protective_action_requests": 3,
                        "pending_protective_actions": 2,
                    }
                elif "GROUP BY DATE_FORMAT" in query:
                    self.rows = [
                        {
                            "activity_month": "2026-12",
                            "transaction_count": 5,
                            "deposits": Decimal("120.00"),
                            "withdrawals": Decimal("31.00"),
                            "transfers": Decimal("20.00"),
                            "recorded_fees": Decimal("1.00"),
                        }
                    ]
                elif "GROUP BY transaction_type" in query:
                    self.rows = [
                        {"transaction_type": "deposit", "transaction_count": 2, "total_amount": Decimal("120.00")}
                    ]
                else:
                    self.row = None
                    self.rows = []

            def fetchone(self):
                return self.row

            def fetchall(self):
                return self.rows

            def close(self):
                pass

    def test_summary_and_monthly_data_use_customer_scoped_filtered_queries(self):
        database = self.FakeDatabase()
        with patch("models.report_model.get_connection", return_value=database), patch(
            "models.report_model.fetch_fraud_scan_data",
            return_value={"transactions": [], "authorizations": [], "accounts": [], "adjustments": []},
        ), patch("models.report_model.analyze_fraud_data", return_value=[]):
            data = load_customer_reports(42, date(2026, 12, 1), date(2026, 12, 31))
        summary_query = next(query for query, _ in database.queries if "AS total_transactions" in query)
        self.assertIn("WHERE customer_id = %s", summary_query)
        self.assertIn("transaction_date >= %s", summary_query)
        self.assertEqual(data["summary"]["total_transactions"], 5)
        self.assertEqual(data["summary"]["total_deposits"], Decimal("120.00"))
        self.assertEqual(data["monthly_transactions"][0]["activity_month"], "2026-12")
        self.assertEqual(data["summary"]["total_recorded_fees"], Decimal("1.00"))
        self.assertTrue(all(params[0] == 42 for _, params in database.queries if len(params) == 3))
