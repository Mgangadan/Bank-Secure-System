import os
import unittest
from datetime import datetime
from decimal import Decimal
from unittest.mock import patch

os.environ.setdefault("SECRET_KEY", "test-only-secret-key")

from app import create_app


class AdministratorRouteTestCase(unittest.TestCase):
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

    def set_session(self, user_id, role):
        with self.client.session_transaction() as session:
            session["user_id"] = user_id
            session["role"] = role

    def test_administrator_login_uses_role_and_password_hash_verification(self):
        user = {
            "user_id": 5,
            "username": "bankadmin",
            "role": "administrator",
            "account_status": "active",
        }
        with patch(
            "routes.admin_routes.find_user_by_login", return_value=user
        ) as find_user, patch(
            "routes.admin_routes.verify_password", return_value=True
        ) as verify, patch(
            "routes.admin_routes.record_admin_login"
        ) as audit:
            response = self.client.post(
                "/admin/login",
                data={"identifier": "bankadmin", "password": "test-password"},
            )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers["Location"].endswith("/admin"))
        find_user.assert_called_once_with("bankadmin")
        verify.assert_called_once_with(user, "test-password")
        audit.assert_called_once_with(5)
        with self.client.session_transaction() as session:
            self.assertEqual(session["role"], "administrator")
            self.assertEqual(session["user_id"], 5)

    def test_customer_credentials_are_rejected_by_administrator_login(self):
        user = {
            "user_id": 25,
            "username": "customer",
            "role": "customer",
            "account_status": "active",
        }
        with patch("routes.admin_routes.find_user_by_login", return_value=user), patch(
            "routes.admin_routes.verify_password", return_value=True
        ), patch("routes.admin_routes.record_admin_login") as audit:
            response = self.client.post(
                "/admin/login",
                data={"identifier": "customer", "password": "customer-password"},
            )
        self.assertEqual(response.status_code, 401)
        audit.assert_not_called()
        with self.client.session_transaction() as session:
            self.assertNotIn("user_id", session)

    def test_suspended_administrator_cannot_sign_in(self):
        user = {
            "user_id": 5,
            "username": "bankadmin",
            "role": "administrator",
            "account_status": "suspended",
        }
        with patch("routes.admin_routes.find_user_by_login", return_value=user), patch(
            "routes.admin_routes.verify_password", return_value=True
        ), patch("routes.admin_routes.record_admin_login") as audit:
            response = self.client.post(
                "/admin/login",
                data={"identifier": "bankadmin", "password": "test-password"},
            )
        self.assertEqual(response.status_code, 401)
        audit.assert_not_called()

    def test_protected_admin_urls_redirect_unauthenticated_and_forbid_customers(self):
        paths = [
            "/admin",
            "/admin/customers",
            "/admin/system",
            "/admin/fraud-alerts",
            "/admin/protective-actions",
            "/admin/reports",
        ]
        for path in paths:
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 302)
        self.set_session(42, "customer")
        for path in paths:
            with self.subTest(path=path, role="customer"):
                self.assertEqual(self.client.get(path).status_code, 403)

    def test_administrator_dashboard_uses_database_summary(self):
        self.set_session(5, "administrator")
        dashboard = {
            "summary": {
                "total_customers": 2,
                "monitored_accounts": 3,
                "total_transactions": 14,
                "suspicious_transactions": 1,
                "high_risk_alerts": 2,
                "unresolved_alerts": 1,
                "resolved_fraud_cases": 4,
                "pending_protective_actions": 1,
            },
            "recent_transactions": [],
            "recent_alerts": [],
            "recent_admin_actions": [],
            "security_events": [],
        }
        with patch(
            "routes.admin_routes.get_admin_dashboard_data",
            return_value=dashboard,
        ) as load:
            response = self.client.get("/admin")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Registered customers", response.data)
        self.assertIn(b"Pending protective requests", response.data)
        load.assert_called_once_with()

    def test_customer_management_search_and_status_change_are_admin_only(self):
        self.set_session(5, "administrator")
        customer = {
            "user_id": 42,
            "full_name": "Amina Customer",
            "username": "amina",
            "email": "amina@example.test",
            "phone": "+254700000000",
            "account_status": "active",
            "created_at": datetime(2026, 12, 1),
            "bank_account_count": 1,
            "last_transaction_at": None,
        }
        with patch(
            "routes.admin_routes.list_admin_customers",
            return_value=(1, [customer]),
        ) as search, patch(
            "routes.admin_routes.set_customer_account_status",
            return_value=True,
        ) as update:
            page = self.client.get("/admin/customers?q=amina")
            response = self.client.post(
                "/admin/customers/42/status",
                data={"account_status": "suspended"},
            )
        self.assertEqual(page.status_code, 200)
        search.assert_called_once_with("amina", 25, 0)
        self.assertIn(b"amina@example.test", page.data)
        self.assertNotIn(b"password_hash", page.data)
        self.assertEqual(response.status_code, 302)
        update.assert_called_once_with(42, 5, "suspended")

    def test_fraud_case_details_and_admin_report_exports_are_protected(self):
        self.set_session(5, "administrator")
        report_rows = [{"customer_id": 42, "full_name": "Amina", "amount": Decimal("12.00")}]
        with patch(
            "routes.admin_routes.get_admin_fraud_case",
            return_value=None,
        ), patch(
            "routes.admin_routes.load_admin_report",
            return_value=report_rows,
        ) as load:
            missing_case = self.client.get("/admin/fraud-alerts/9999")
            csv_response = self.client.get(
                "/admin/reports/export/csv?report=fraud&start_date=2026-12-01&end_date=2026-12-07"
            )
            pdf_response = self.client.get(
                "/admin/reports/export/pdf?report=fraud&start_date=2026-12-01&end_date=2026-12-07"
            )
        self.assertEqual(missing_case.status_code, 404)
        self.assertEqual(csv_response.status_code, 200)
        self.assertIn("attachment; filename=bankguard-admin-fraud-", csv_response.headers["Content-Disposition"])
        self.assertIn("Amina", csv_response.get_data(as_text=True))
        self.assertEqual(pdf_response.status_code, 200)
        self.assertIn(b"Print / Save as PDF", pdf_response.data)
        self.assertEqual(load.call_count, 2)

    def test_administrator_can_sign_out_with_post(self):
        self.set_session(5, "administrator")
        response = self.client.post("/admin/logout")
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers["Location"].endswith("/admin/login"))
        with self.client.session_transaction() as session:
            self.assertNotIn("user_id", session)
