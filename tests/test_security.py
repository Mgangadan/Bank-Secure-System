import os
import unittest
from unittest.mock import patch

os.environ.setdefault("SECRET_KEY", "test-only-secret-key")

from app import create_app
from models.security_model import (
    create_customer_protective_action,
    load_customer_security_centre,
    update_protective_action_decision,
)


EMPTY_SECURITY_CENTRE = {
    "accounts": [],
    "incidents": [],
    "alerts": [],
    "actions": [],
    "transactions": [],
    "summary": {
        "account_count": 0,
        "incident_count": 0,
        "pending_action_count": 0,
        "active_protection_count": 0,
    },
}


class SecurityCentreRouteTestCase(unittest.TestCase):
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

    def set_role(self, role, user_id=42):
        with self.client.session_transaction() as session:
            session["user_id"] = user_id
            session["role"] = role

    def test_security_centre_requires_customer_authentication_and_role(self):
        self.assertEqual(self.client.get("/security").status_code, 302)
        self.set_role("administrator")
        self.assertEqual(self.client.get("/security").status_code, 403)

    def test_security_centre_loads_only_the_signed_in_customer(self):
        self.set_role("customer", 42)
        with patch(
            "routes.security_routes.load_customer_security_centre",
            return_value=EMPTY_SECURITY_CENTRE,
        ) as load:
            response = self.client.get("/security")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Security Centre", response.data)
        load.assert_called_once_with(42)

    def test_temporary_protection_requires_simulation_confirmation(self):
        self.set_role("customer")
        with patch(
            "routes.security_routes.load_customer_security_centre",
            return_value=EMPTY_SECURITY_CENTRE,
        ), patch("routes.security_routes.create_customer_protective_action") as save:
            response = self.client.post(
                "/security/actions",
                data={
                    "action_type": "temporary_protection",
                    "account_id": "17",
                    "reason": "I want a pause while this account is reviewed.",
                },
            )
        self.assertEqual(response.status_code, 400)
        save.assert_not_called()

    def test_customer_can_submit_a_temporary_protection_request(self):
        self.set_role("customer")
        with patch(
            "routes.security_routes.create_customer_protective_action",
            return_value=True,
        ) as save:
            response = self.client.post(
                "/security/actions",
                data={
                    "action_type": "temporary_protection",
                    "account_id": "17",
                    "reason": "I want a pause while this account is reviewed.",
                    "confirmation": "confirmed",
                },
            )
        self.assertEqual(response.status_code, 302)
        save.assert_called_once_with(
            42,
            {
                "action_type": "temporary_protection",
                "account_id": 17,
                "transaction_id": None,
                "alert_id": None,
                "reason": "I want a pause while this account is reviewed.",
            },
        )

    def test_customer_report_links_the_selected_transaction_and_alert(self):
        self.set_role("customer")
        with patch(
            "routes.security_routes.create_customer_protective_action",
            return_value=True,
        ) as save:
            response = self.client.post(
                "/security/actions",
                data={
                    "action_type": "unauthorized_transaction",
                    "transaction_id": "72",
                    "alert_id": "81",
                    "reason": "I did not make or authorize this withdrawal.",
                },
            )
        self.assertEqual(response.status_code, 302)
        save.assert_called_once_with(
            42,
            {
                "action_type": "unauthorized_transaction",
                "account_id": None,
                "transaction_id": 72,
                "alert_id": 81,
                "reason": "I did not make or authorize this withdrawal.",
            },
        )

    def test_customer_can_request_account_review_and_transaction_investigation(self):
        self.set_role("customer")
        with patch(
            "routes.security_routes.create_customer_protective_action",
            return_value=True,
        ) as save:
            review = self.client.post(
                "/security/actions",
                data={
                    "action_type": "security_review",
                    "account_id": "17",
                    "reason": "Please review these unexplained deductions.",
                },
            )
            investigation = self.client.post(
                "/security/actions",
                data={
                    "action_type": "transaction_investigation",
                    "transaction_id": "72",
                    "reason": "Please verify this transaction reference.",
                },
            )
        self.assertEqual(review.status_code, 302)
        self.assertEqual(investigation.status_code, 302)
        self.assertEqual(save.call_count, 2)

    def test_customer_cannot_change_an_administrator_decision(self):
        self.set_role("customer")
        with patch("routes.admin_routes.update_protective_action_decision") as decide:
            response = self.client.post(
                "/admin/protective-actions/15/decision",
                data={
                    "status": "Approved",
                    "administrator_response": "Approved after review.",
                },
            )
        self.assertEqual(response.status_code, 403)
        decide.assert_not_called()

    def test_administrator_can_review_requests_and_record_a_decision(self):
        self.set_role("administrator", 1)
        with patch(
            "routes.admin_routes.list_admin_protective_actions",
            return_value=[],
        ) as load, patch(
            "routes.admin_routes.update_protective_action_decision",
            return_value=True,
        ) as decide:
            page = self.client.get("/admin/protective-actions")
            response = self.client.post(
                "/admin/protective-actions/15/decision",
                data={
                    "status": "Approved",
                    "administrator_response": "Approved after reviewing the request.",
                },
            )
        self.assertEqual(page.status_code, 200)
        load.assert_called_once_with("")
        self.assertEqual(response.status_code, 302)
        decide.assert_called_once_with(
            15,
            1,
            "Approved",
            "Approved after reviewing the request.",
        )

    def test_administrator_must_use_valid_status_and_explanation(self):
        self.set_role("administrator", 1)
        with patch("routes.admin_routes.update_protective_action_decision") as decide:
            response = self.client.post(
                "/admin/protective-actions/15/decision",
                data={"status": "Requested", "administrator_response": "No."},
            )
        self.assertEqual(response.status_code, 302)
        decide.assert_not_called()


class SecurityActionModelTestCase(unittest.TestCase):
    class FakeDatabase:
        def __init__(self):
            self.transaction_customer_id = 42
            self.account_owner_id = 42
            self.alert_transaction_id = 72
            self.alert_customer_id = 42
            self.alert_account_id = 17
            self.executed = []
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
            def __init__(self, database):
                self.database = database
                self.row = None
                self.lastrowid = None

            def execute(self, query, params=()):
                self.database.executed.append((query, params))
                if "SELECT t.transaction_id, t.bank_account_id" in query:
                    transaction_id, customer_id = params
                    if (
                        transaction_id == 72
                        and customer_id == self.database.transaction_customer_id
                    ):
                        self.row = {
                            "transaction_id": 72,
                            "bank_account_id": 17,
                        }
                    else:
                        self.row = None
                elif "SELECT alert_id" in query:
                    alert_id, customer_id, transaction_id, account_id = params
                    self.row = (
                        {"alert_id": alert_id}
                        if (
                            alert_id == 81
                            and customer_id == self.database.alert_customer_id
                            and transaction_id == self.database.alert_transaction_id
                            and account_id == self.database.alert_account_id
                        )
                        else None
                    )
                elif "INSERT INTO protective_actions" in query:
                    self.lastrowid = 54
                elif "SELECT account_id" in query and "FROM bank_accounts" in query:
                    self.row = (
                        {"account_id": 17}
                        if params == (17, self.database.account_owner_id)
                        else None
                    )

            def fetchone(self):
                return self.row

            def close(self):
                pass

    def test_request_is_saved_with_alert_link_and_customer_audit_entry(self):
        database = self.FakeDatabase()
        with patch("models.security_model.get_connection", return_value=database):
            created = create_customer_protective_action(
                42,
                {
                    "action_type": "unauthorized_transaction",
                    "account_id": None,
                    "transaction_id": 72,
                    "alert_id": 81,
                    "reason": "I did not make or authorize this withdrawal.",
                },
            )
        inserts = [
            (query, params)
            for query, params in database.executed
            if query.lstrip().startswith("INSERT")
        ]
        self.assertTrue(created)
        self.assertTrue(database.committed)
        self.assertEqual(inserts[0][1], (42, 17, 72, 81, "unauthorized_transaction", "I did not make or authorize this withdrawal."))
        self.assertIn("INSERT INTO audit_logs", inserts[1][0])
        self.assertEqual(inserts[1][1], (42, 42, 54, "Action type: unauthorized_transaction"))

    def test_foreign_transaction_cannot_be_reported_or_audited(self):
        database = self.FakeDatabase()
        database.transaction_customer_id = 99
        with patch("models.security_model.get_connection", return_value=database):
            created = create_customer_protective_action(
                42,
                {
                    "action_type": "transaction_investigation",
                    "account_id": None,
                    "transaction_id": 72,
                    "alert_id": None,
                    "reason": "Please verify this transaction reference.",
                },
            )
        self.assertFalse(created)
        self.assertTrue(database.rolled_back)
        self.assertFalse(any(query.lstrip().startswith("INSERT") for query, _ in database.executed))

    def test_security_history_query_is_scoped_to_customer_id(self):
        database = self.FakeDatabase()

        class EmptyCursor(database.FakeCursor):
            def execute(self, query, params=()):
                self.database.executed.append((query, params))
                self.row = None

            def fetchall(self):
                return []

        database.cursor = lambda **kwargs: EmptyCursor(database)
        with patch("models.security_model.get_connection", return_value=database):
            load_customer_security_centre(42)
        action_query = next(
            (query, params)
            for query, params in database.executed
            if "WHERE pa.customer_id = %s" in query
        )
        self.assertIn("WHERE pa.customer_id = %s", action_query[0])
        self.assertEqual(action_query[1], (42,))

    def test_admin_decision_is_saved_with_admin_identity_and_audit(self):
        database = self.FakeDatabase()

        class AdminCursor:
            def __init__(self, database):
                self.database = database
                self.row = None

            def execute(self, query, params=()):
                self.database.executed.append((query, params))
                if "SELECT account_id FROM protective_actions" in query:
                    self.row = {"account_id": 17}
                elif "SELECT account_id FROM bank_accounts" in query:
                    self.row = {"account_id": 17}
                elif "SELECT customer_id, account_id, action_type, status" in query:
                    self.row = {
                        "customer_id": 42,
                        "account_id": 17,
                        "action_type": "temporary_protection",
                        "status": "Requested",
                    }
                elif "FROM notifications" in query:
                    self.row = None

            def fetchone(self):
                return self.row

            def close(self):
                pass

        database.cursor = lambda **kwargs: AdminCursor(database)
        with patch("models.security_model.get_connection", return_value=database):
            updated = update_protective_action_decision(
                54, 1, "Approved", "Approved after review."
            )
        updates = [
            params
            for query, params in database.executed
            if query.lstrip().startswith("UPDATE protective_actions")
        ]
        audit = next(
            params
            for query, params in database.executed
            if "INSERT INTO audit_logs" in query
        )
        self.assertTrue(updated)
        self.assertTrue(database.committed)
        self.assertEqual(updates, [("Approved", "Approved after review.", 1, 54)])
        self.assertEqual(audit, (1, 42, 54, "Status: Approved; Approved after review."))

    def test_admin_cannot_skip_from_requested_to_completed(self):
        database = self.FakeDatabase()

        class RequestedActionCursor(database.FakeCursor):
            def execute(self, query, params=()):
                self.database.executed.append((query, params))
                if "SELECT account_id FROM protective_actions" in query:
                    self.row = {"account_id": 17}
                elif "SELECT account_id FROM bank_accounts" in query:
                    self.row = {"account_id": 17}
                elif "SELECT customer_id, account_id, action_type, status" in query:
                    self.row = {
                        "customer_id": 42,
                        "account_id": 17,
                        "action_type": "temporary_protection",
                        "status": "Requested",
                    }

        database.cursor = lambda **kwargs: RequestedActionCursor(database)
        with patch("models.security_model.get_connection", return_value=database):
            updated = update_protective_action_decision(
                54, 1, "Completed", "This should not be allowed."
            )
        self.assertFalse(updated)
        self.assertTrue(database.rolled_back)
        self.assertFalse(any(query.lstrip().startswith("UPDATE") for query, _ in database.executed))
