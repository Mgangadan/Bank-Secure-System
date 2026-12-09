import os
import unittest
from unittest.mock import patch

os.environ.setdefault("SECRET_KEY", "test-only-secret-key")

from app import create_app
from models.user_model import DuplicateUserError, create_customer
from werkzeug.security import check_password_hash


class AuthRoutesTestCase(unittest.TestCase):
    def setUp(self):
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-only-secret-key",
                "WTF_CSRF_ENABLED": False,
                "RATELIMIT_ENABLED": False,
                "SESSION_COOKIE_SECURE": False,
                "MYSQL_HOST": "127.0.0.1",
                "MYSQL_PORT": 3306,
                "MYSQL_USER": "test",
                "MYSQL_PASSWORD": "",
                "MYSQL_DATABASE": "bankguard_db",
            }
        )
        self.client = self.app.test_client()

    def registration_data(self):
        return {
            "full_name": "Alex Morgan",
            "email": "alex@example.com",
            "phone": "+1 555 010 1234",
            "username": "alexmorgan",
            "password": "a-secure-password-123",
            "confirm_password": "a-secure-password-123",
            "terms": "accepted",
        }

    def test_registration_saves_customer_then_login_opens_dashboard(self):
        user = {
            "user_id": 7,
            "full_name": "Alex Morgan",
            "username": "alexmorgan",
            "password_hash": "hash",
            "role": "customer",
            "account_status": "active",
        }
        with patch("routes.auth_routes.create_customer", return_value=7) as create_customer:
            response = self.client.post("/register", data=self.registration_data())

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/login")
        login_page = self.client.get("/login")
        self.assertIn(b"account has been created. Please sign in", login_page.data)
        self.assertEqual(self.client.get("/dashboard").status_code, 302)

        with patch("routes.auth_routes.find_user_by_login", return_value=user), patch(
            "routes.auth_routes.verify_password", return_value=True
        ):
            login = self.client.post(
                "/login",
                data={"identifier": "alexmorgan", "password": "a-secure-password-123"},
            )
        self.assertEqual(login.status_code, 302)
        self.assertEqual(login.headers["Location"], "/dashboard")

        with patch(
            "routes.dashboard_routes.get_dashboard_data",
            return_value=self.empty_dashboard_data(),
        ):
            dashboard = self.client.get("/dashboard")
        self.assertEqual(dashboard.status_code, 200)
        create_customer.assert_called_once_with(
            "Alex Morgan",
            "alex@example.com",
            "+1 555 010 1234",
            "alexmorgan",
            "a-secure-password-123",
        )

    def test_registration_handles_database_connection_error(self):
        with patch(
            "routes.auth_routes.create_customer",
            side_effect=ConnectionError("Unable to connect to the MySQL database."),
        ):
            response = self.client.post("/register", data=self.registration_data())

        self.assertEqual(response.status_code, 503)
        self.assertIn(b"connect to the database", response.data)
        self.assertNotIn(b"Traceback", response.data)

    def test_registration_rejects_mismatch_and_unaccepted_terms(self):
        data = self.registration_data()
        data["confirm_password"] = "different-password"
        data.pop("terms")
        response = self.client.post("/register", data=data)

        self.assertEqual(response.status_code, 400)
        self.assertIn(b"passwords do not match", response.data)
        self.assertIn(b"accept the terms", response.data)

    def test_duplicate_registration_is_reported(self):
        with patch(
            "routes.auth_routes.create_customer",
            side_effect=DuplicateUserError,
        ):
            response = self.client.post("/register", data=self.registration_data())

        self.assertEqual(response.status_code, 409)
        self.assertIn(b"already registered", response.data)

    def test_login_dashboard_and_logout(self):
        user = {
            "user_id": 7,
            "full_name": "Alex Morgan",
            "username": "alexmorgan",
            "password_hash": "hash",
            "role": "customer",
            "account_status": "active",
        }
        with patch("routes.auth_routes.find_user_by_login", return_value=user), patch(
            "routes.auth_routes.verify_password", return_value=True
        ):
            response = self.client.post(
                "/login",
                data={"identifier": "alexmorgan", "password": "password", "remember_me": "on"},
            )

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/dashboard")
        with patch(
            "routes.dashboard_routes.get_dashboard_data",
            return_value=self.empty_dashboard_data(),
        ):
            dashboard = self.client.get("/dashboard")
        self.assertEqual(dashboard.status_code, 200)
        self.assertIn(b"Welcome back, Alex", dashboard.data)

        logout = self.client.post("/logout")
        self.assertEqual(logout.status_code, 302)
        self.assertEqual(self.client.get("/dashboard").status_code, 302)

    def test_dashboard_requires_login_and_invalid_login_is_generic(self):
        self.assertEqual(self.client.get("/dashboard").status_code, 302)
        with patch("routes.auth_routes.find_user_by_login", return_value=None):
            response = self.client.post(
                "/login",
                data={"identifier": "not-a-user", "password": "incorrect"},
            )
        self.assertEqual(response.status_code, 401)
        self.assertIn(b"Invalid username/email or password", response.data)

    def test_administrator_cannot_use_customer_login(self):
        admin = {
            "user_id": 8,
            "full_name": "Protected Admin",
            "username": "admin",
            "password_hash": "hash",
            "role": "administrator",
            "account_status": "active",
        }
        with patch("routes.auth_routes.find_user_by_login", return_value=admin), patch(
            "routes.auth_routes.verify_password"
        ) as verify:
            response = self.client.post(
                "/login", data={"identifier": "admin", "password": "password"}
            )
        self.assertEqual(response.status_code, 401)
        verify.assert_not_called()
        self.assertEqual(self.client.get("/dashboard").status_code, 302)

    def test_login_is_rate_limited(self):
        limited_app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-only-secret-key",
                "WTF_CSRF_ENABLED": False,
                "RATELIMIT_ENABLED": True,
                "RATELIMIT_STORAGE_URI": "memory://",
            }
        )
        client = limited_app.test_client()
        with patch("routes.auth_routes.find_user_by_login", return_value=None):
            responses = [
                client.post(
                    "/login", data={"identifier": "unknown", "password": "incorrect"}
                )
                for _ in range(6)
            ]
        self.assertEqual([response.status_code for response in responses[:5]], [401] * 5)
        self.assertEqual(responses[5].status_code, 429)

    def test_csrf_blocks_post_without_token(self):
        csrf_app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-only-secret-key",
                "WTF_CSRF_ENABLED": True,
                "RATELIMIT_ENABLED": False,
            }
        )
        response = csrf_app.test_client().post(
            "/login", data={"identifier": "alex", "password": "password"}
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn(b"CSRF", response.data)

    def test_customer_creation_hashes_password_and_sets_customer_role(self):
        class FakeCursor:
            query = None
            values = None
            lastrowid = 7

            def execute(self, query, values):
                self.query = query
                self.values = values

            def close(self):
                pass

        class FakeConnection:
            def __init__(self):
                self.cursor_instance = FakeCursor()
                self.committed = False

            def cursor(self, **kwargs):
                return self.cursor_instance

            def commit(self):
                self.committed = True

            def rollback(self):
                pass

            def close(self):
                pass

        connection = FakeConnection()
        with patch("models.user_model.get_connection", return_value=connection):
            create_customer("Alex Morgan", "alex@example.com", "1234567890", "alex", "strong-pass-123")

        stored_hash = connection.cursor_instance.values[4]
        self.assertNotEqual(stored_hash, "strong-pass-123")
        self.assertTrue(check_password_hash(stored_hash, "strong-pass-123"))
        self.assertIn("'customer'", connection.cursor_instance.query)
        self.assertTrue(connection.committed)

    @staticmethod
    def empty_dashboard_data():
        return {
            "customer": {
                "full_name": "Alex Morgan",
                "username": "alexmorgan",
                "email": "alex@example.com",
            },
            "summary": {
                "total_accounts": 0,
                "total_monitored_accounts": 0,
                "total_balance": 0,
                "total_transactions": 0,
                "suspicious_transactions": 0,
                "total_deposits": 0,
                "total_withdrawals": 0,
                "authorized_transactions": 0,
                "pending_authorizations": 0,
                "investigation_transactions": 0,
                "high_risk_alerts": 0,
                "medium_risk_alerts": 0,
                "low_risk_alerts": 0,
                "unresolved_alerts": 0,
                "monitoring_status": "No accounts monitored",
            },
            "accounts": [],
            "transactions": [],
            "alerts": [],
            "notifications": [],
        }


if __name__ == "__main__":
    unittest.main()
