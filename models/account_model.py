import mysql.connector

from database import close_database_resources, get_connection


class DuplicateBankAccountError(Exception):
    """Raised when a customer adds the same simulated account twice."""


def list_customer_bank_accounts(user_id):
    connection = get_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        cursor.execute(
            """
            SELECT account_id, bank_name, RIGHT(account_number, 4) AS account_last4,
                   account_holder_name, account_type, balance, currency,
                   monitoring_status, account_description, created_at
            FROM bank_accounts
            WHERE user_id = %s
            ORDER BY created_at DESC, account_id DESC
            """,
            (user_id,),
        )
        return cursor.fetchall()
    finally:
        close_database_resources(cursor, connection)


def get_customer_bank_account(user_id, account_id, include_account_number=False):
    account_number_column = ", account_number" if include_account_number else ""
    connection = get_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        cursor.execute(
            f"""
            SELECT account_id, bank_name, RIGHT(account_number, 4) AS account_last4
                   {account_number_column},
                   account_holder_name, account_type, balance, currency,
                   monitoring_status, account_description, created_at
            FROM bank_accounts
            WHERE account_id = %s AND user_id = %s
            LIMIT 1
            """,
            (account_id, user_id),
        )
        return cursor.fetchone()
    finally:
        close_database_resources(cursor, connection)


def create_customer_bank_account(user_id, account):
    connection = get_connection()
    cursor = connection.cursor()
    try:
        cursor.execute(
            """
            INSERT INTO bank_accounts (
                user_id, bank_name, account_number, account_holder_name,
                account_type, balance, opening_balance, opening_balance_date,
                currency, account_description
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, NOW(), 'KES', %s)
            """,
            (
                user_id,
                account["bank_name"],
                account["account_number"],
                account["account_holder_name"],
                account["account_type"],
                account["balance"],
                account["balance"],
                account["account_description"],
            ),
        )
        connection.commit()
        return cursor.lastrowid
    except mysql.connector.IntegrityError as error:
        connection.rollback()
        if error.errno == 1062:
            raise DuplicateBankAccountError from error
        raise
    except mysql.connector.Error:
        connection.rollback()
        raise
    finally:
        close_database_resources(cursor, connection)


def update_customer_bank_account(user_id, account_id, account):
    connection = get_connection()
    cursor = connection.cursor()
    try:
        cursor.execute(
            """
            SELECT account_id
            FROM bank_accounts
            WHERE account_id = %s AND user_id = %s
            FOR UPDATE
            """,
            (account_id, user_id),
        )
        if cursor.fetchone() is None:
            connection.rollback()
            return False

        cursor.execute(
            """
            UPDATE bank_accounts
            SET bank_name = %s, account_number = %s, account_holder_name = %s,
                account_type = %s, balance = %s, account_description = %s
            WHERE account_id = %s AND user_id = %s
            """,
            (
                account["bank_name"],
                account["account_number"],
                account["account_holder_name"],
                account["account_type"],
                account["balance"],
                account["account_description"],
                account_id,
                user_id,
            ),
        )
        connection.commit()
        return True
    except mysql.connector.IntegrityError as error:
        connection.rollback()
        if error.errno == 1062:
            raise DuplicateBankAccountError from error
        raise
    except mysql.connector.Error:
        connection.rollback()
        raise
    finally:
        close_database_resources(cursor, connection)


def toggle_customer_bank_account_monitoring(user_id, account_id):
    connection = get_connection()
    cursor = connection.cursor()
    try:
        cursor.execute(
            """
            UPDATE bank_accounts
            SET monitoring_status = CASE
                WHEN monitoring_status = 'active' THEN 'inactive'
                ELSE 'active'
            END
            WHERE account_id = %s AND user_id = %s
            """,
            (account_id, user_id),
        )
        connection.commit()
        return cursor.rowcount == 1
    except mysql.connector.Error:
        connection.rollback()
        raise
    finally:
        close_database_resources(cursor, connection)


def delete_customer_bank_account(user_id, account_id):
    connection = get_connection()
    cursor = connection.cursor()
    try:
        cursor.execute(
            "DELETE FROM bank_accounts WHERE account_id = %s AND user_id = %s",
            (account_id, user_id),
        )
        connection.commit()
        return cursor.rowcount == 1
    except mysql.connector.Error:
        connection.rollback()
        raise
    finally:
        close_database_resources(cursor, connection)
