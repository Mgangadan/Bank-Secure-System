import os
import unittest
from datetime import datetime
from decimal import Decimal
from unittest.mock import patch

os.environ.setdefault("SECRET_KEY", "test-only-secret-key")

from app import create_app
from models.account_model import (
    create_customer_bank_account,
    delete_customer_bank_account,
    get_customer_bank_account,
    toggle_customer_bank_account_monitoring,
    update_customer_bank_account,
)


class AccountRoutesTestCase(unittest.TestCase):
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
        with self.client.session_transaction() as session:
            session["user_id"] = 42
            session["role"] = "customer"

    @staticmethod
    def account_data():
        return {
            "bank_name": "Equity Bank",
            "account_number": "001234567890",
            "account_holder_name": "Jamie Customer",
            "account_type": "Savings",
            "balance": "1250.50",
            "account_description": "Emergency savings",
        }

    @staticmethod
    def account_record(include_number=False):
        account = {
            "account_id": 11,
            "bank_name": "Equity Bank",
            "account_last4": "7890",
            "account_holder_name": "Jamie Customer",
            "account_type": "Savings",
            "balance": Decimal("1250.50"),
            "currency": "KES",
            "monitoring_status": "active",
            "account_description": "Emergency savings",
            "created_at": datetime(2026, 1, 2, 12, 0),
        }
        if include_number:
            account["account_number"] = "001234567890"
        return account

    def test_account_pages_require_customer_authentication(self):
        client = self.app.test_client()
        self.assertEqual(client.get("/accounts").status_code, 302)
        with client.session_transaction() as session:
            session["user_id"] = 5
            session["role"] = "administrator"
        self.assertEqual(client.get("/accounts").status_code, 403)

    def test_add_account_validates_and_saves_for_current_customer(self):
        with patch(
            "routes.account_routes.create_customer_bank_account", return_value=11
        ) as create_account:
            response = self.client.post("/accounts/add", data=self.account_data())

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/accounts")
        create_account.assert_called_once_with(
            42,
            {
                "bank_name": "Equity Bank",
                "account_number": "001234567890",
                "account_holder_name": "Jamie Customer",
                "account_type": "Savings",
                "balance": Decimal("1250.50"),
                "account_description": "Emergency savings",
            },
        )

        invalid_data = self.account_data()
        invalid_data["account_number"] = "1234-567"
        invalid_data["balance"] = "-1.00"
        with patch("routes.account_routes.create_customer_bank_account") as create_invalid:
            invalid = self.client.post("/accounts/add", data=invalid_data)
        self.assertEqual(invalid.status_code, 400)
        self.assertIn(b"Account number must contain 6", invalid.data)
        self.assertIn(b"valid opening balance", invalid.data)
        create_invalid.assert_not_called()

    def test_account_list_and_details_only_render_masked_number(self):
        account = self.account_record()
        with patch(
            "routes.account_routes.list_customer_bank_accounts", return_value=[account]
        ) as list_accounts:
            listing = self.client.get("/accounts")
        self.assertEqual(listing.status_code, 200)
        self.assertIn(b"7890", listing.data)
        self.assertNotIn(b"001234567890", listing.data)
        list_accounts.assert_called_once_with(42)

        with patch(
            "routes.account_routes.get_customer_bank_account", return_value=account
        ) as get_account:
            details = self.client.get("/accounts/view/11")
        self.assertEqual(details.status_code, 200)
        self.assertIn(b"Equity Bank", details.data)
        self.assertIn(b"1,250.50", details.data)
        self.assertIn(b"No transactions are linked", details.data)
        self.assertNotIn(b"001234567890", details.data)
        get_account.assert_called_once_with(42, 11)

    def test_customer_cannot_view_another_customers_account(self):
        with patch(
            "routes.account_routes.get_customer_bank_account", return_value=None
        ) as get_account:
            response = self.client.get("/accounts/view/999")
        self.assertEqual(response.status_code, 404)
        get_account.assert_called_once_with(42, 999)

    def test_edit_updates_only_the_current_customers_account(self):
        with patch(
            "routes.account_routes.get_customer_bank_account",
            return_value=self.account_record(include_number=True),
        ) as get_account, patch(
            "routes.account_routes.update_customer_bank_account", return_value=True
        ) as update_account:
            edit_page = self.client.get("/accounts/edit/11")
            response = self.client.post(
                "/accounts/edit/11",
                data={**self.account_data(), "balance": "1400.00"},
            )

        self.assertEqual(edit_page.status_code, 200)
        self.assertNotIn(b'value="001234567890"', edit_page.data)
        self.assertIn(b"keep", edit_page.data)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/accounts/view/11")
        update_account.assert_called_once_with(
            42,
            11,
            {
                "bank_name": "Equity Bank",
                "account_number": "001234567890",
                "account_holder_name": "Jamie Customer",
                "account_type": "Savings",
                "balance": Decimal("1400.00"),
                "account_description": "Emergency savings",
            },
        )
        self.assertEqual(get_account.call_count, 2)

    def test_monitoring_can_be_toggled_and_account_removed(self):
        with patch(
            "routes.account_routes.toggle_customer_bank_account_monitoring",
            return_value=True,
        ) as toggle_account:
            toggled = self.client.post("/accounts/toggle-monitoring/11")
        self.assertEqual(toggled.status_code, 302)
        toggle_account.assert_called_once_with(42, 11)

        with patch(
            "routes.account_routes.delete_customer_bank_account", return_value=True
        ) as remove_account:
            removed = self.client.post("/accounts/delete/11")
        self.assertEqual(removed.status_code, 302)
        self.assertEqual(removed.headers["Location"], "/accounts")
        remove_account.assert_called_once_with(42, 11)


class AccountModelTestCase(unittest.TestCase):
    def test_create_and_update_use_parameterized_customer_scoped_queries(self):
        class FakeCursor:
            lastrowid = 11

            def __init__(self):
                self.queries = []

            def execute(self, query, values):
                self.queries.append((query, values))

            def fetchone(self):
                return (11,)

            def close(self):
                pass

        class FakeConnection:
            def __init__(self):
                self.fake_cursor = FakeCursor()
                self.commits = 0

            def cursor(self, **kwargs):
                return self.fake_cursor

            def commit(self):
                self.commits += 1

            def rollback(self):
                pass

            def close(self):
                pass

        connection = FakeConnection()
        account = {
            "bank_name": "KCB",
            "account_number": "123456789012",
            "account_holder_name": "Jamie Customer",
            "account_type": "Current",
            "balance": Decimal("200.00"),
            "account_description": "",
        }
        with patch("models.account_model.get_connection", return_value=connection):
            self.assertEqual(create_customer_bank_account(42, account), 11)
            self.assertTrue(update_customer_bank_account(42, 11, account))

        insert_query, insert_values = connection.fake_cursor.queries[0]
        self.assertIn("INSERT INTO bank_accounts", insert_query)
        self.assertNotIn("123456789012", insert_query)
        self.assertEqual(insert_values[0], 42)
        self.assertEqual(insert_values[2], "123456789012")
        update_lock_query, lock_values = connection.fake_cursor.queries[1]
        self.assertIn("user_id = %s", update_lock_query)
        self.assertEqual(lock_values, (11, 42))
        update_query, update_values = connection.fake_cursor.queries[2]
        self.assertIn("WHERE account_id = %s AND user_id = %s", update_query)
        self.assertEqual(update_values[-2:], (11, 42))
        self.assertEqual(connection.commits, 2)

    def test_account_lookup_and_removal_are_scoped_by_customer(self):
        class FakeCursor:
            rowcount = 1

            def __init__(self):
                self.query = None
                self.values = None

            def execute(self, query, values):
                self.query = query
                self.values = values

            def fetchone(self):
                return {"account_id": 11}

            def close(self):
                pass

        class FakeConnection:
            def __init__(self):
                self.fake_cursor = FakeCursor()

            def cursor(self, **kwargs):
                return self.fake_cursor

            def commit(self):
                pass

            def rollback(self):
                pass

            def close(self):
                pass

        connection = FakeConnection()
        with patch("models.account_model.get_connection", return_value=connection):
            self.assertEqual(get_customer_bank_account(42, 11), {"account_id": 11})
            self.assertTrue(delete_customer_bank_account(42, 11))

        self.assertIn("user_id = %s", connection.fake_cursor.query)
        self.assertEqual(connection.fake_cursor.values, (11, 42))

    def test_monitoring_toggle_flips_saved_setting(self):
        class FakeCursor:
            rowcount = 1

            def __init__(self):
                self.status = "active"
                self.query = None
                self.values = None

            def execute(self, query, values):
                self.query = query
                self.values = values
                self.status = "inactive" if self.status == "active" else "active"

            def close(self):
                pass

        class FakeConnection:
            def __init__(self):
                self.fake_cursor = FakeCursor()

            def cursor(self, **kwargs):
                return self.fake_cursor

            def commit(self):
                pass

            def rollback(self):
                pass

            def close(self):
                pass

        connection = FakeConnection()
        with patch("models.account_model.get_connection", return_value=connection):
            self.assertTrue(toggle_customer_bank_account_monitoring(42, 11))
            self.assertEqual(connection.fake_cursor.status, "inactive")
            self.assertTrue(toggle_customer_bank_account_monitoring(42, 11))
            self.assertEqual(connection.fake_cursor.status, "active")

        self.assertIn("CASE", connection.fake_cursor.query)
        self.assertEqual(connection.fake_cursor.values, (11, 42))


if __name__ == "__main__":
    unittest.main()
