"""Customer-scoped in-app notification access."""

from database import close_database_resources, get_connection


def list_customer_notifications(user_id):
    connection = get_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        cursor.execute(
            """
            SELECT notification_id, title, message, notification_type,
                   source_alert_id, created_at, read_at
            FROM notifications
            WHERE user_id = %s
            ORDER BY created_at DESC, notification_id DESC
            """,
            (user_id,),
        )
        return cursor.fetchall()
    finally:
        close_database_resources(cursor, connection)


def mark_customer_notification_read(user_id, notification_id):
    connection = get_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        connection.start_transaction()
        cursor.execute(
            """
            SELECT notification_id, read_at
            FROM notifications
            WHERE notification_id = %s AND user_id = %s
            FOR UPDATE
            """,
            (notification_id, user_id),
        )
        notification = cursor.fetchone()
        if notification is None:
            connection.rollback()
            return False
        if notification["read_at"] is None:
            cursor.execute(
                """
                UPDATE notifications
                SET read_at = NOW()
                WHERE notification_id = %s AND user_id = %s
                """,
                (notification_id, user_id),
            )
        connection.commit()
        return True
    except Exception:
        connection.rollback()
        raise
    finally:
        close_database_resources(cursor, connection)


def mark_all_customer_notifications_read(user_id):
    connection = get_connection()
    cursor = connection.cursor()
    try:
        cursor.execute(
            """
            UPDATE notifications
            SET read_at = NOW()
            WHERE user_id = %s AND read_at IS NULL
            """,
            (user_id,),
        )
        marked = cursor.rowcount
        connection.commit()
        return marked
    except Exception:
        connection.rollback()
        raise
    finally:
        close_database_resources(cursor, connection)
