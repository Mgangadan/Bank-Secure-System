"""Customer-scoped simulated transaction data access."""

import mysql.connector

from database import close_database_resources, get_connection


class InsufficientBalanceError(Exception):
    """Raised when an account cannot cover a simulated transaction."""


class InvalidTransactionAccountError(Exception):
    """Raised when an account is not owned by the active customer."""


class AccountProtectionActiveError(Exception):
    """Raised when an administrator-approved simulation protection is active."""


def _record_transaction_authorization(cursor, user_id, transaction_id, reference):
    cursor.execute(
        """
        INSERT INTO authorizations (
            transaction_id, transaction_reference, customer_id,
            authorization_method, authorization_status, authorization_date
        )
        VALUES (%s, %s, %s, 'customer_confirmed', 'authorized', NOW())
        """,
        (transaction_id, reference, user_id),
    )
    cursor.execute(
        """
        INSERT INTO authorization_audit_logs (
            transaction_id, actor_user_id, action, result, detail
        )
        VALUES (%s, %s, 'simulated_authorization_recorded',
                'authorized', 'Customer confirmation captured at transaction creation')
        """,
        (transaction_id, user_id),
    )


def list_customer_transactions(user_id, filters=None, limit=None):
    filters = filters or {}
    conditions = ["t.customer_id = %s"]
    params = [user_id]
    if filters.get("reference"):
        conditions.append("t.transaction_reference LIKE %s")
        params.append("%" + filters["reference"] + "%")
    if filters.get("type"):
        conditions.append("t.transaction_type = %s")
        params.append(filters["type"])
    if filters.get("status"):
        conditions.append("t.transaction_status = %s")
        params.append(filters["status"])
    if filters.get("start_date"):
        conditions.append("t.transaction_date >= %s")
        params.append(filters["start_date"])
    if filters.get("end_date"):
        conditions.append("t.transaction_date < DATE_ADD(%s, INTERVAL 1 DAY)")
        params.append(filters["end_date"])
    if filters.get("transaction_id"):
        conditions.append("t.transaction_id = %s")
        params.append(filters["transaction_id"])
    sort_order = "ASC" if filters.get("sort") == "oldest" else "DESC"
    limit_clause = ""
    if limit is not None:
        limit_clause = " LIMIT %s"
        params.append(limit)

    connection = get_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        cursor.execute(
            """
            SELECT t.transaction_id, t.transaction_reference, t.transaction_type,
                   t.amount, t.transaction_fee, t.transaction_date,
                   t.transaction_status, t.description, t.fee_description,
                   t.currency, source.bank_name AS bank_name,
                   RIGHT(source.account_number, 4) AS account_last4,
                   destination.bank_name AS destination_bank_name,
                   RIGHT(destination.account_number, 4) AS destination_last4
            FROM transactions AS t
            LEFT JOIN bank_accounts AS source
                ON source.account_id = t.bank_account_id
            LEFT JOIN bank_accounts AS destination
                ON destination.account_id = t.destination_bank_account_id
            WHERE """
            + " AND ".join(conditions)
            + " ORDER BY t.transaction_date "
            + sort_order
            + ", t.transaction_id "
            + sort_order
            + limit_clause,
            tuple(params),
        )
        return cursor.fetchall()
    finally:
        close_database_resources(cursor, connection)


def get_customer_transaction(user_id, transaction_id):
    rows = list_customer_transactions(user_id, {"transaction_id": transaction_id})
    return rows[0] if rows else None


def create_customer_transaction(user_id, data):
    connection = get_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        connection.start_transaction()
        account_ids = sorted(
            {data["account_id"]}
            | ({data["destination_account_id"]} if data.get("destination_account_id") else set())
        )
        placeholders = ", ".join(["%s"] * len(account_ids))
        cursor.execute(
            """
            SELECT account_id, balance,
                   EXISTS (
                       SELECT 1
                       FROM protective_actions AS pa
                       WHERE pa.account_id = bank_accounts.account_id
                         AND pa.action_type = 'temporary_protection'
                         AND pa.status = 'Approved'
                   ) AS protection_active
            FROM bank_accounts
            WHERE user_id = %s AND account_id IN ("""
            + placeholders
            + ") ORDER BY account_id FOR UPDATE",
            tuple([user_id] + account_ids),
        )
        accounts = {row["account_id"]: row for row in cursor.fetchall()}
        if len(accounts) != len(account_ids):
            raise InvalidTransactionAccountError

        source = accounts[data["account_id"]]
        if source.get("protection_active"):
            raise AccountProtectionActiveError

        destination_id = data.get("destination_account_id")
        if destination_id == data["account_id"]:
            raise InvalidTransactionAccountError
        amount = data["amount"]
        fee = data["fee"]
        transaction_type = data["type"]
        if transaction_type == "deposit" and source["balance"] + amount < fee:
            raise InsufficientBalanceError
        if transaction_type in {"withdrawal", "transfer", "bank_fee"}:
            total_debit = amount + fee if transaction_type != "bank_fee" else amount
            if source["balance"] < total_debit:
                raise InsufficientBalanceError

        if transaction_type == "deposit":
            cursor.execute(
                "UPDATE bank_accounts SET balance = balance + %s - %s WHERE account_id = %s AND user_id = %s",
                (amount, fee, data["account_id"], user_id),
            )
        elif transaction_type == "withdrawal":
            cursor.execute(
                "UPDATE bank_accounts SET balance = balance - %s - %s WHERE account_id = %s AND user_id = %s",
                (amount, fee, data["account_id"], user_id),
            )
        elif transaction_type == "transfer":
            cursor.execute(
                "UPDATE bank_accounts SET balance = balance - %s - %s WHERE account_id = %s AND user_id = %s",
                (amount, fee, data["account_id"], user_id),
            )
            cursor.execute(
                "UPDATE bank_accounts SET balance = balance + %s WHERE account_id = %s AND user_id = %s",
                (amount, destination_id, user_id),
            )
        else:
            cursor.execute(
                "UPDATE bank_accounts SET balance = balance - %s WHERE account_id = %s AND user_id = %s",
                (amount, data["account_id"], user_id),
            )

        reference = data["reference"]
        cursor.execute(
            """
            INSERT INTO transactions (
                customer_id, account_id, bank_account_id,
                destination_bank_account_id, reference, transaction_reference,
                transaction_type, amount, transaction_fee, currency,
                transaction_date, status, transaction_status, security_status,
                description, fee_description, idempotency_key
            )
            VALUES (%s, NULL, %s, %s, %s, %s, %s, %s, %s, 'KES',
                    NOW(), 'successful', 'successful', 'secure', %s, %s, %s)
            """,
            (
                user_id,
                data["account_id"],
                destination_id,
                reference,
                reference,
                transaction_type,
                amount,
                fee,
                data["description"],
                data["fee_description"],
                data["idempotency_key"],
            ),
        )
        transaction_id = cursor.lastrowid
        _record_transaction_authorization(
            cursor, user_id, transaction_id, reference
        )

        if fee and transaction_type != "bank_fee":
            fee_reference = data["fee_reference"]
            cursor.execute(
                """
                INSERT INTO transactions (
                    customer_id, account_id, bank_account_id,
                    fee_parent_transaction_id, reference, transaction_reference,
                    transaction_type, amount,
                    transaction_fee, currency, transaction_date, status,
                    transaction_status, security_status, description,
                    fee_description, idempotency_key
                )
                VALUES (%s, NULL, %s, %s, %s, %s, 'bank_fee', %s, 0, 'KES',
                        NOW(), 'successful', 'successful', 'secure', %s, %s, %s)
                """,
                (
                    user_id,
                    data["account_id"],
                    transaction_id,
                    fee_reference,
                    fee_reference,
                    fee,
                    data["fee_description"],
                    data["fee_description"],
                    data["idempotency_key"] + ":fee",
                ),
            )
            fee_transaction_id = cursor.lastrowid
            _record_transaction_authorization(
                cursor, user_id, fee_transaction_id, fee_reference
            )
        connection.commit()
        return transaction_id
    except mysql.connector.IntegrityError as error:
        connection.rollback()
        if error.errno == 1062:
            return None
        raise
    except Exception:
        connection.rollback()
        raise
    finally:
        close_database_resources(cursor, connection)
