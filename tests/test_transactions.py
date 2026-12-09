import os
import unittest
from decimal import Decimal
from unittest.mock import patch

os.environ.setdefault("SECRET_KEY", "test-only-secret-key")

from app import create_app
from models.transaction_model import (
    AccountProtectionActiveError,
    create_customer_transaction,
)


class TransactionTestCase(unittest.TestCase):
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

    def test_transactions_require_login(self):
        response = self.client.get("/transactions")
        self.assertEqual(response.status_code, 302)

    def test_customer_transaction_pages_require_customer_role(self):
        with self.client.session_transaction() as session:
            session["user_id"] = 17
            session["role"] = "administrator"
        self.assertEqual(self.client.get("/transactions").status_code, 403)
        self.assertEqual(self.client.get("/transactions/add").status_code, 403)

    def test_transaction_history_filters_are_validated_and_customer_scoped(self):
        with self.client.session_transaction() as session:
            session["user_id"] = 42
            session["role"] = "customer"
        with patch(
            "routes.transaction_routes.list_customer_transactions", return_value=[]
        ) as load:
            response = self.client.get(
                "/transactions/search?reference=BG123&type=transfer"
                "&status=successful&start_date=2026-01-01&end_date=2026-01-31"
                "&sort=oldest"
            )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"No transactions found", response.data)
        load.assert_called_once_with(
            42,
            {
                "reference": "BG123",
                "type": "transfer",
                "status": "successful",
                "sort": "oldest",
                "start_date": "2026-01-01",
                "end_date": "2026-01-31",
            },
        )

    def test_add_transaction_validates_amount_and_records_a_simulation(self):
        account = {
            "account_id": 11,
            "bank_name": "Equity Bank",
            "account_last4": "7890",
            "balance": Decimal("100.00"),
        }
        with self.client.session_transaction() as session:
            session["user_id"] = 42
            session["role"] = "customer"

        payload = {
            "transaction_type": "deposit",
            "account_id": "11",
            "amount": "25.50",
            "fee": "",
            "description": "Cash deposit",
            "fee_description": "",
            "idempotency_key": "cc9e21c5-a0fa-40d2-8b12-57f8074eb4a1",
        }
        with patch(
            "routes.transaction_routes.list_customer_bank_accounts",
            return_value=[account],
        ), patch(
            "routes.transaction_routes.create_customer_transaction", return_value=8
        ) as create, patch(
            "routes.transaction_routes.monitor_new_transaction"
        ) as monitor:
            response = self.client.post("/transactions/add", data=payload)

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/transactions")
        values = create.call_args.args[1]
        self.assertEqual(values["amount"], Decimal("25.50"))
        self.assertEqual(values["type"], "deposit")
        self.assertEqual(values["account_id"], 11)
        self.assertEqual(values["description"], "Cash deposit")
        monitor.assert_called_once_with(42, 8)

        payload["amount"] = "0"
        with patch(
            "routes.transaction_routes.list_customer_bank_accounts",
            return_value=[account],
        ), patch(
            "routes.transaction_routes.create_customer_transaction"
        ) as create_invalid:
            invalid = self.client.post("/transactions/add", data=payload)
        self.assertEqual(invalid.status_code, 400)
        create_invalid.assert_not_called()

    def test_transaction_detail_is_customer_scoped(self):
        with self.client.session_transaction() as session:
            session["user_id"] = 42
            session["role"] = "customer"
        with patch(
            "routes.transaction_routes.get_customer_transaction", return_value=None
        ) as get_transaction:
            response = self.client.get("/transactions/view/800")
        self.assertEqual(response.status_code, 404)
        get_transaction.assert_called_once_with(42, 800)

    def test_fraud_screening_failure_does_not_undo_saved_transaction(self):
        account = {
            "account_id": 11,
            "bank_name": "Equity Bank",
            "account_last4": "7890",
            "balance": Decimal("100.00"),
        }
        with self.client.session_transaction() as session:
            session["user_id"] = 42
            session["role"] = "customer"
        payload = {
            "transaction_type": "deposit",
            "account_id": "11",
            "amount": "25.50",
            "fee": "",
            "description": "Cash deposit",
            "fee_description": "",
            "idempotency_key": "cc9e21c5-a0fa-40d2-8b12-57f8074eb4a1",
        }
        with patch(
            "routes.transaction_routes.list_customer_bank_accounts",
            return_value=[account],
        ), patch(
            "routes.transaction_routes.create_customer_transaction", return_value=15
        ) as create, patch(
            "routes.transaction_routes.monitor_new_transaction",
            side_effect=RuntimeError("test scan failure"),
        ), patch(
            "routes.transaction_routes.handle_detection_failure"
        ) as log_failure:
            response = self.client.post("/transactions/add", data=payload)

        self.assertEqual(response.status_code, 302)
        create.assert_called_once()
        log_failure.assert_called_once()
        with self.client.session_transaction() as session:
            self.assertIn("automated fraud screening is temporarily unavailable", session["_flashes"][0][1])

    def test_approved_simulation_protection_prevents_new_transaction(self):
        account = {
            "account_id": 11,
            "bank_name": "Equity Bank",
            "account_last4": "7890",
            "balance": Decimal("100.00"),
        }
        with self.client.session_transaction() as session:
            session["user_id"] = 42
            session["role"] = "customer"
        payload = {
            "transaction_type": "deposit",
            "account_id": "11",
            "amount": "25.50",
            "fee": "",
            "description": "Cash deposit",
            "fee_description": "",
            "idempotency_key": "cc9e21c5-a0fa-40d2-8b12-57f8074eb4a1",
        }
        with patch(
            "routes.transaction_routes.list_customer_bank_accounts",
            return_value=[account],
        ), patch(
            "routes.transaction_routes.create_customer_transaction",
            side_effect=AccountProtectionActiveError,
        ) as create:
            response = self.client.post("/transactions/add", data=payload)
        self.assertEqual(response.status_code, 302)
        create.assert_called_once()
        with self.client.session_transaction() as session:
            self.assertIn("real bank services are unaffected", session["_flashes"][0][1])


class SimulatedTransactionModelTestCase(unittest.TestCase):
    class FakeDatabase:
        def __init__(self):
            self.accounts = {
                1: {"account_id": 1, "user_id": 9, "balance": Decimal("100.00")},
                2: {"account_id": 2, "user_id": 9, "balance": Decimal("25.00")},
                3: {"account_id": 3, "user_id": 10, "balance": Decimal("500.00")},
            }
            self.records = []
            self.next_id = 1
            self.snapshot = None

        def cursor(self, **kwargs):
            return self.FakeCursor(self)

        def start_transaction(self):
            self.snapshot = (
                {key: value["balance"] for key, value in self.accounts.items()},
                list(self.records),
            )

        def commit(self):
            self.snapshot = None

        def rollback(self):
            if self.snapshot:
                balances, records = self.snapshot
                for key, balance in balances.items():
                    self.accounts[key]["balance"] = balance
                self.records = records
                self.snapshot = None

        def close(self):
            pass

        class FakeCursor:
            def __init__(self, database):
                self.database = database
                self.rows = []
                self.lastrowid = None

            def execute(self, query, params):
                if "SELECT account_id, balance" in query:
                    user_id, *account_ids = params
                    self.rows = [
                        {
                            "account_id": account_id,
                            "balance": account["balance"],
                            "protection_active": account.get("protection_active", False),
                        }
                        for account_id, account in self.database.accounts.items()
                        if account_id in account_ids and account["user_id"] == user_id
                    ]
                elif "SET balance = balance + %s - %s" in query:
                    amount, fee, account_id, user_id = params
                    self.database.accounts[account_id]["balance"] += amount - fee
                elif query.startswith("UPDATE bank_accounts SET balance = balance -"):
                    if " - %s" in query:
                        amount, fee, account_id, user_id = params
                    else:
                        amount, account_id, user_id = params
                        fee = Decimal("0")
                    self.database.accounts[account_id]["balance"] -= amount + fee
                elif "SET balance = balance + %s WHERE" in query:
                    amount, account_id, user_id = params
                    self.database.accounts[account_id]["balance"] += amount
                elif query.lstrip().startswith("INSERT INTO transactions"):
                    self.database.records.append(params)
                    self.lastrowid = self.database.next_id
                    self.database.next_id += 1

            def fetchall(self):
                return self.rows

            def close(self):
                pass

    def setUp(self):
        self.database = self.FakeDatabase()
        self.patch_connection = patch(
            "models.transaction_model.get_connection",
            return_value=self.database,
        )
        self.patch_connection.start()
        self.addCleanup(self.patch_connection.stop)

    @staticmethod
    def transaction(**overrides):
        data = {
            "account_id": 1,
            "destination_account_id": None,
            "type": "deposit",
            "amount": Decimal("50.00"),
            "fee": Decimal("0.00"),
            "description": "Test transaction",
            "fee_description": "",
            "reference": "BGTEST1",
            "fee_reference": "BGFTEST1",
            "idempotency_key": "test-key",
        }
        data.update(overrides)
        return data

    def test_deposit_increases_balance_and_commits(self):
        result = create_customer_transaction(9, self.transaction())
        self.assertEqual(result, 1)
        self.assertEqual(self.database.accounts[1]["balance"], Decimal("150.00"))
        self.assertEqual(len(self.database.records), 1)
        self.assertIsNone(self.database.snapshot)

    def test_transfer_moves_funds_to_customer_owned_destination(self):
        data = self.transaction(
            type="transfer",
            destination_account_id=2,
            amount=Decimal("40.00"),
        )
        create_customer_transaction(9, data)
        self.assertEqual(self.database.accounts[1]["balance"], Decimal("60.00"))
        self.assertEqual(self.database.accounts[2]["balance"], Decimal("65.00"))

    def test_withdrawal_fee_is_deducted_once_and_logged_separately(self):
        data = self.transaction(
            type="withdrawal",
            amount=Decimal("40.00"),
            fee=Decimal("2.00"),
            fee_description="Disclosed service fee",
        )
        create_customer_transaction(9, data)
        self.assertEqual(self.database.accounts[1]["balance"], Decimal("58.00"))
        self.assertEqual(len(self.database.records), 2)

    def test_insufficient_balance_and_foreign_destination_roll_back(self):
        from models.transaction_model import (
            InsufficientBalanceError,
            InvalidTransactionAccountError,
        )

        with self.assertRaises(InsufficientBalanceError):
            create_customer_transaction(
                9,
                self.transaction(type="withdrawal", amount=Decimal("101.00")),
            )
        self.assertEqual(self.database.accounts[1]["balance"], Decimal("100.00"))
        self.assertEqual(self.database.records, [])

        with self.assertRaises(InvalidTransactionAccountError):
            create_customer_transaction(
                9,
                self.transaction(
                    type="transfer",
                    destination_account_id=3,
                    amount=Decimal("10.00"),
                ),
            )
        self.assertEqual(self.database.accounts[3]["balance"], Decimal("500.00"))

    def test_approved_simulation_protection_blocks_balance_updates(self):
        from models.transaction_model import AccountProtectionActiveError

        self.database.accounts[1]["protection_active"] = True
        with self.assertRaises(AccountProtectionActiveError):
            create_customer_transaction(9, self.transaction())
        self.assertEqual(self.database.accounts[1]["balance"], Decimal("100.00"))
        self.assertEqual(self.database.records, [])
        self.assertIsNone(self.database.snapshot)
