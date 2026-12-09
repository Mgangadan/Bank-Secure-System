"""Customer-scoped security centre and protective-action data access."""

from database import close_database_resources, get_connection


def load_customer_security_centre(user_id):
    connection = get_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        cursor.execute(
            """
            SELECT ba.account_id, ba.bank_name,
                   RIGHT(ba.account_number, 4) AS account_last4,
                   ba.account_type, ba.balance, ba.currency,
                   ba.monitoring_status, ba.created_at,
                   CASE
                     WHEN EXISTS (
                       SELECT 1 FROM protective_actions AS pa
                       WHERE pa.account_id = ba.account_id
                         AND pa.action_type = 'temporary_protection'
                         AND pa.status = 'Approved'
                     ) THEN 'Protection Active (simulation)'
                     WHEN EXISTS (
                       SELECT 1 FROM fraud_alerts AS fa
                       WHERE fa.account_id = ba.account_id
                         AND fa.investigation_status IN (
                           'investigating', 'awaiting_customer_information'
                         )
                     ) THEN 'Under Investigation'
                     WHEN EXISTS (
                       SELECT 1 FROM fraud_alerts AS fa
                       WHERE fa.account_id = ba.account_id
                         AND fa.investigation_status IN (
                           'open', 'new', 'confirmed_suspicious'
                         )
                     ) THEN 'Suspicious Activity Detected'
                     WHEN EXISTS (
                       SELECT 1 FROM protective_actions AS pa
                       WHERE pa.account_id = ba.account_id
                         AND pa.action_type = 'temporary_protection'
                         AND pa.status IN ('Requested', 'Pending Review')
                     ) THEN 'Protection Requested'
                     WHEN ba.monitoring_status = 'inactive' THEN 'Monitoring Disabled'
                     ELSE 'Secure'
                   END AS security_status
            FROM bank_accounts AS ba
            WHERE ba.user_id = %s
            ORDER BY ba.created_at DESC, ba.account_id DESC
            """,
            (user_id,),
        )
        accounts = cursor.fetchall()

        cursor.execute(
            """
            SELECT fa.alert_id, fa.transaction_id, fa.transaction_ref,
                   fa.account_id, fa.amount, fa.currency, fa.risk_level,
                   fa.reason, fa.investigation_status, fa.created_at,
                   ba.bank_name, RIGHT(ba.account_number, 4) AS account_last4
            FROM fraud_alerts AS fa
            LEFT JOIN bank_accounts AS ba ON ba.account_id = fa.account_id
            WHERE fa.user_id = %s
              AND fa.investigation_status IN (
                'open', 'new', 'investigating',
                'awaiting_customer_information', 'confirmed_suspicious'
              )
            ORDER BY fa.created_at DESC, fa.alert_id DESC
            LIMIT 8
            """,
            (user_id,),
        )
        incidents = cursor.fetchall()

        cursor.execute(
            """
            SELECT alert_id, transaction_id, transaction_ref, risk_level
            FROM fraud_alerts
            WHERE user_id = %s AND transaction_id IS NOT NULL
            ORDER BY created_at DESC, alert_id DESC
            LIMIT 50
            """,
            (user_id,),
        )
        alerts = cursor.fetchall()

        cursor.execute(
            """
            SELECT pa.action_id, pa.account_id, pa.transaction_id,
                   pa.alert_id, pa.action_type, pa.reason, pa.status,
                   pa.administrator_response, pa.created_at, pa.reviewed_at,
                   ba.bank_name, RIGHT(ba.account_number, 4) AS account_last4,
                   t.transaction_reference
            FROM protective_actions AS pa
            JOIN bank_accounts AS ba ON ba.account_id = pa.account_id
            LEFT JOIN transactions AS t ON t.transaction_id = pa.transaction_id
            WHERE pa.customer_id = %s
            ORDER BY pa.created_at DESC, pa.action_id DESC
            LIMIT 20
            """,
            (user_id,),
        )
        actions = cursor.fetchall()

        cursor.execute(
            """
            SELECT t.transaction_id, t.transaction_reference, t.transaction_type,
                   t.amount, t.currency, t.transaction_date, t.description,
                   ba.account_id, ba.bank_name,
                   RIGHT(ba.account_number, 4) AS account_last4
            FROM transactions AS t
            JOIN bank_accounts AS ba ON ba.account_id = t.bank_account_id
            WHERE t.customer_id = %s AND ba.user_id = %s
            ORDER BY t.transaction_date DESC, t.transaction_id DESC
            LIMIT 50
            """,
            (user_id, user_id),
        )
        transactions = cursor.fetchall()

        return {
            "accounts": accounts,
            "incidents": incidents,
            "alerts": alerts,
            "actions": actions,
            "transactions": transactions,
            "summary": {
                "account_count": len(accounts),
                "incident_count": len(incidents),
                "pending_action_count": sum(
                    action["status"] in {"Requested", "Pending Review"}
                    for action in actions
                ),
                "active_protection_count": sum(
                    account["security_status"] == "Protection Active (simulation)"
                    for account in accounts
                ),
            },
        }
    finally:
        close_database_resources(cursor, connection)


def create_customer_protective_action(customer_id, action):
    action_type = action["action_type"]
    transaction_id = action.get("transaction_id")
    alert_id = action.get("alert_id")
    account_id = action.get("account_id")
    if action_type in {"unauthorized_transaction", "transaction_investigation"}:
        if transaction_id is None or account_id is not None:
            return False
    elif action_type in {"temporary_protection", "security_review"}:
        if account_id is None or transaction_id is not None:
            return False
    else:
        return False

    connection = get_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        connection.start_transaction()
        if transaction_id is not None:
            cursor.execute(
                """
                SELECT t.transaction_id, t.bank_account_id
                FROM transactions AS t
                JOIN bank_accounts AS ba
                  ON ba.account_id = t.bank_account_id
                 AND ba.user_id = t.customer_id
                WHERE t.transaction_id = %s AND t.customer_id = %s
                FOR UPDATE
                """,
                (transaction_id, customer_id),
            )
            transaction = cursor.fetchone()
            if transaction is None or transaction["bank_account_id"] is None:
                connection.rollback()
                return False
            account_id = transaction["bank_account_id"]
        else:
            cursor.execute(
                """
                SELECT account_id
                FROM bank_accounts
                WHERE account_id = %s AND user_id = %s
                FOR UPDATE
                """,
                (account_id, customer_id),
            )
            if cursor.fetchone() is None:
                connection.rollback()
                return False

        if alert_id is not None:
            if transaction_id is None:
                connection.rollback()
                return False
            cursor.execute(
                """
                SELECT alert_id
                FROM fraud_alerts
                WHERE alert_id = %s AND user_id = %s
                  AND transaction_id = %s
                  AND (account_id = %s OR account_id IS NULL)
                FOR UPDATE
                """,
                (alert_id, customer_id, transaction_id, account_id),
            )
            if cursor.fetchone() is None:
                connection.rollback()
                return False

        cursor.execute(
            """
            INSERT INTO protective_actions (
                customer_id, account_id, transaction_id, alert_id,
                action_type, reason, status
            )
            VALUES (%s, %s, %s, %s, %s, %s, 'Requested')
            """,
            (
                customer_id,
                account_id,
                transaction_id,
                alert_id,
                action_type,
                action["reason"],
            ),
        )
        action_id = cursor.lastrowid
        cursor.execute(
            """
            INSERT INTO audit_logs (
                actor_user_id, customer_id, action, entity_type, entity_id, details
            )
            VALUES (%s, %s, 'protective_action_requested',
                    'protective_action', %s, %s)
            """,
            (
                customer_id,
                customer_id,
                action_id,
                "Action type: " + action_type,
            ),
        )
        connection.commit()
        return True
    except Exception:
        connection.rollback()
        raise
    finally:
        close_database_resources(cursor, connection)


def list_admin_protective_actions(status=""):
    connection = get_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        query = """
            SELECT pa.action_id, pa.customer_id, pa.account_id,
                   pa.transaction_id, pa.alert_id, pa.action_type, pa.reason,
                   pa.status, pa.administrator_response, pa.created_at,
                   pa.reviewed_at, pa.administrator_id, u.full_name,
                   u.email, ba.bank_name,
                   RIGHT(ba.account_number, 4) AS account_last4,
                   t.transaction_reference
            FROM protective_actions AS pa
            JOIN users AS u ON u.user_id = pa.customer_id
            JOIN bank_accounts AS ba ON ba.account_id = pa.account_id
            LEFT JOIN transactions AS t ON t.transaction_id = pa.transaction_id
        """
        params = ()
        if status:
            query += " WHERE pa.status = %s"
            params = (status,)
        query += " ORDER BY pa.created_at ASC, pa.action_id ASC"
        cursor.execute(query, params)
        return cursor.fetchall()
    finally:
        close_database_resources(cursor, connection)


def update_protective_action_decision(
    action_id, administrator_id, new_status, response
):
    transitions = {
        "Requested": {"Pending Review", "Approved", "Rejected"},
        "Pending Review": {"Approved", "Rejected"},
        "Approved": {"Completed"},
    }
    connection = get_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        connection.start_transaction()
        cursor.execute(
            "SELECT account_id FROM protective_actions WHERE action_id = %s",
            (action_id,),
        )
        initial = cursor.fetchone()
        if initial is None:
            connection.rollback()
            return False

        cursor.execute(
            "SELECT account_id FROM bank_accounts WHERE account_id = %s FOR UPDATE",
            (initial["account_id"],),
        )
        if cursor.fetchone() is None:
            connection.rollback()
            return False

        cursor.execute(
            """
            SELECT customer_id, account_id, action_type, status
            FROM protective_actions
            WHERE action_id = %s
            FOR UPDATE
            """,
            (action_id,),
        )
        action = cursor.fetchone()
        if action is None:
            connection.rollback()
            return False
        if new_status not in transitions.get(action["status"], set()):
            connection.rollback()
            return False

        cursor.execute(
            """
            UPDATE protective_actions
            SET status = %s, administrator_response = %s,
                administrator_id = %s, reviewed_at = NOW()
            WHERE action_id = %s
            """,
            (new_status, response, administrator_id, action_id),
        )
        cursor.execute(
            """
            INSERT INTO audit_logs (
                actor_user_id, customer_id, action, entity_type, entity_id, details
            )
            VALUES (%s, %s, 'protective_action_status_changed',
                    'protective_action', %s, %s)
            """,
            (
                administrator_id,
                action["customer_id"],
                action_id,
                "Status: " + new_status + "; " + response,
            ),
        )
        notification_title = "Protective action request updated"
        notification_message = (
            "Your {} request is now {}. Administrator response: {}".format(
                action["action_type"].replace("_", " "),
                new_status,
                response,
            )
        )
        cursor.execute(
            """
            SELECT notification_id
            FROM notifications
            WHERE protective_action_id = %s
            FOR UPDATE
            """,
            (action_id,),
        )
        notification = cursor.fetchone()
        if notification is None:
            cursor.execute(
                """
                INSERT INTO notifications (
                    user_id, title, message, notification_type,
                    protective_action_id
                )
                VALUES (%s, %s, %s, 'security', %s)
                """,
                (
                    action["customer_id"],
                    notification_title,
                    notification_message,
                    action_id,
                ),
            )
        else:
            cursor.execute(
                """
                UPDATE notifications
                SET title = %s, message = %s, read_at = NULL
                WHERE notification_id = %s AND user_id = %s
                """,
                (
                    notification_title,
                    notification_message,
                    notification["notification_id"],
                    action["customer_id"],
                ),
            )
        connection.commit()
        return True
    except Exception:
        connection.rollback()
        raise
    finally:
        close_database_resources(cursor, connection)
