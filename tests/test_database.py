import os
import unittest
from unittest.mock import patch

os.environ.setdefault("SECRET_KEY", "test-only-secret-key")

from app import create_app
from database import close_database_resources


class DatabaseTestCase(unittest.TestCase):
    def setUp(self):
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-only-secret-key",
                "WTF_CSRF_ENABLED": False,
                "RATELIMIT_ENABLED": False,
                "DB_HOST": "127.0.0.1",
                "DB_PORT": 3306,
                "DB_USER": "test",
                "DB_PASSWORD": "",
                "DB_NAME": "bankguard_db",
            }
        )
        self.client = self.app.test_client()

    def test_database_route_reports_success(self):
        class FakeCursor:
            def execute(self, query):
                self.query = query

            def fetchone(self):
                return ("bankguard_db",)

            def close(self):
                pass

        class FakeConnection:
            def cursor(self):
                return FakeCursor()

            def close(self):
                pass

        with patch("app.open_database_connection", return_value=FakeConnection()):
            response = self.client.get("/db-test")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["status"], "success")

    def test_database_route_reports_connection_error(self):
        with patch(
            "app.open_database_connection",
            side_effect=ConnectionError("Unable to connect"),
        ):
            response = self.client.get("/db-test")

        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.get_json()["status"], "error")

    def test_close_resources_accepts_none(self):
        close_database_resources(None, None)


if __name__ == "__main__":
    unittest.main()
