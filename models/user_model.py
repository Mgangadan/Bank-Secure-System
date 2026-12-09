import mysql.connector
from werkzeug.security import check_password_hash, generate_password_hash

from database import close_database_resources, get_connection


class DuplicateUserError(Exception):
    """Raised when an email address or username is already registered."""


def create_customer(full_name, email, phone, username, password):
    connection = get_connection()
    cursor = connection.cursor()
    try:
        cursor.execute(
            """
            INSERT INTO users (full_name, email, phone, username, password_hash, role)
            VALUES (%s, %s, %s, %s, %s, 'customer')
            """,
            (
                full_name,
                email,
                phone,
                username,
                generate_password_hash(password),
            ),
        )
        connection.commit()
        return cursor.lastrowid
    except mysql.connector.IntegrityError as error:
        connection.rollback()
        if error.errno == 1062:
            raise DuplicateUserError from error
        raise
    except mysql.connector.Error:
        connection.rollback()
        raise
    finally:
        close_database_resources(cursor, connection)


def find_user_by_login(identifier):
    connection = get_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        cursor.execute(
            """
            SELECT user_id, full_name, username, password_hash, role, account_status
            FROM users
            WHERE username = %s OR email = %s
            LIMIT 1
            """,
            (identifier, identifier),
        )
        return cursor.fetchone()
    finally:
        close_database_resources(cursor, connection)


def verify_password(user, password):
    return bool(user and check_password_hash(user["password_hash"], password))
