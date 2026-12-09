import mysql.connector
from mysql.connector import Error

from flask import current_app, has_app_context


def open_database_connection(
    host=None,
    port=None,
    user=None,
    password=None,
    database=None,
):
    """Open a MySQL connection from explicit values or Flask configuration."""
    try:
        if has_app_context():
            config = current_app.config
            host = host or config.get("DB_HOST") or config.get("MYSQL_HOST")
            port = port or config.get("DB_PORT") or config.get("MYSQL_PORT", 3306)
            user = user or config.get("DB_USER") or config.get("MYSQL_USER")
            password = (
                password
                if password is not None
                else config.get("DB_PASSWORD", config.get("MYSQL_PASSWORD", ""))
            )
            database = database or config.get("DB_NAME") or config.get("MYSQL_DATABASE")

        return mysql.connector.connect(
            host=host,
            port=int(port or 3306),
            user=user,
            password=password,
            database=database,
            connection_timeout=5,
        )
    except (Error, ValueError, TypeError) as error:
        raise ConnectionError("Unable to connect to the MySQL database.") from error


def get_connection():
    """Reusable Flask-compatible connection function."""
    return open_database_connection()


def close_database_resources(cursor=None, connection=None):
    """Safely close an optional cursor and connection."""
    for resource in (cursor, connection):
        if resource is not None:
            try:
                resource.close()
            except (Error, AttributeError):
                pass
