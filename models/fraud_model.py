"""Fraud scan inputs, alert persistence, and investigation data access."""

import mysql.connector

from database import close_database_resources, get_connection


def fetch_fraud_scan_data(user_id=None):
    connection = get_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        transaction_condition = "WHERE 1 = 1"
        transaction_params = []
        account_condition = ""
        account_params = []
        adjustment_condition = "WHERE adjustment_status = 'approved'"
        adjustment_params = []
        if user_id is not None:
            transaction_condition += " AND t.customer_id = %s"
            transaction_params.append(user_id)
            account_condition = "WHERE ba.user_id = %s"
            account_params.append(user_id)
            adjustment_condition += " AND user_id = %s"
            adjustment_params.append(user_id)

        cursor.execute(
            """
            SELECT t.transaction_id, t.customer_id,
                   t.bank_account_id AS account_id,
                   t.destination_bank_account_id,
                   t.transaction_reference, t.transaction_type, t.amount,
                   t.transaction_fee, t.fee_parent_transaction_id,
                   t.fee_description, t.description, t.currency,
                   t.transaction_date, t.transaction_status
            FROM transactions AS t
            """
            + transaction_condition
            + " ORDER BY t.customer_id, t.transaction_date, t.transaction_id",
            tuple(transaction_params),
        )
        transactions = cursor.fetchall()

        transaction_ids = [row["transaction_id"] for row in transactions]
        references = list(
            {
                row["transaction_reference"]
                for row in transactions
                if row["transaction_reference"]
            }
        )
        authorizations = []
        if transaction_ids or references:
            conditions = []
            params = []
            if transaction_ids:
                placeholders = ", ".join(["%s"] * len(transaction_ids))
                conditions.append("transaction_id IN (" + placeholders + ")")
                params.extend(transaction_ids)
            if references:
                placeholders = ", ".join(["%s"] * len(references))
                conditions.append("transaction_reference IN (" + placeholders + ")")
                params.extend(references)
            cursor.execute(
                """
                SELECT authorization_id, transaction_id, customer_id,
                       transaction_reference, authorization_status
                FROM authorizations
                WHERE """
                + " OR ".join(conditions),
                tuple(params),
            )
            authorizations = cursor.fetchall()

        cursor.execute(
            """
            SELECT ba.account_id, ba.user_id, ba.bank_name,
                   RIGHT(ba.account_number, 4) AS account_last4,
                   ba.balance, ba.opening_balance,
                   ba.opening_balance_date, ba.currency
            FROM bank_accounts AS ba
            """
            + account_condition,
            tuple(account_params),
        )
        accounts = cursor.fetchall()

        cursor.execute(
            """
            SELECT account_id, amount, adjustment_type, reason, created_at
            FROM account_adjustments
            """
            + adjustment_condition
            + " ORDER BY created_at",
            tuple(adjustment_params),
        )
        adjustments = cursor.fetchall()
        return {
            "transactions": transactions,
            "authorizations": authorizations,
            "accounts": accounts,
            "adjustments": adjustments,
        }
    finally:
        close_database_resources(cursor, connection)


def save_fraud_alerts(alerts):
    if not alerts:
        return 0
    connection = get_connection()
    cursor = connection.cursor()
    created = 0
    try:
        connection.start_transaction()
        for alert in alerts:
            cursor.execute(
                """
                INSERT INTO fraud_alerts (
                    transaction_id, user_id, account_id, transaction_ref,
                    amount, currency, risk_level, risk_score,
                    detection_category, detection_key, reason,
                    investigation_status
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'open')
                ON DUPLICATE KEY UPDATE alert_id = LAST_INSERT_ID(alert_id)
                """,
                (
                    alert["transaction_id"],
                    alert["user_id"],
                    alert["account_id"],
                    alert["transaction_reference"],
                    alert["amount"],
                    alert["currency"],
                    alert["risk_level"],
                    alert["risk_score"],
                    alert["detection_category"],
                    alert["detection_key"],
                    alert["reason"][:500],
                ),
            )
            if cursor.rowcount == 1:
                created += 1
                alert_id = cursor.lastrowid
                cursor.execute(
                    """
                    INSERT INTO fraud_alert_audit_logs (
                        alert_id, actor_user_id, action, previous_status,
                        new_status, decision
                    )
                    VALUES (%s, NULL, 'detection_created', NULL, 'open', %s)
                    """,
                    (
                        alert_id,
                        alert["reason"][:500],
                    ),
                )
                if alert["transaction_id"] is not None:
                    cursor.execute(
                        """
                        UPDATE transactions
                        SET investigation_flagged = 1,
                            investigation_reason = %s
                        WHERE transaction_id = %s
                        """,
                        (
                            alert["detection_category"],
                            alert["transaction_id"],
                        ),
                    )
                notification_copy = {
                    "high": (
                        "HIGH RISK: Suspicious activity detected – investigation required.",
                        "BANKGUARD has detected suspicious activity involving your account. "
                        "Please review this transaction immediately.",
                    ),
                    "medium": (
                        "MEDIUM RISK: Suspicious activity detected – investigation required.",
                        "An unusual transaction has been detected and requires your attention.",
                    ),
                    "low": (
                        "LOW RISK: Suspicious activity detected – investigation required.",
                        "BANKGUARD has identified an activity that may require review.",
                    ),
                }
                title, message = notification_copy[alert["risk_level"]]
                cursor.execute(
                    """
                    INSERT INTO notifications (
                        user_id, title, message, notification_type,
                        source_alert_id
                    )
                    VALUES (%s, %s, %s, 'security', %s)
                    """,
                    (alert["user_id"], title, message, alert_id),
                )
        connection.commit()
        return created
    except Exception:
        connection.rollback()
        raise
    finally:
        close_database_resources(cursor, connection)


def record_fraud_detection_failure(user_id, transaction_id, operation, error):
    connection = get_connection()
    cursor = connection.cursor()
    try:
        cursor.execute(
            """
            INSERT INTO fraud_detection_failures (
                user_id, transaction_id, operation, error_type, error_message
            )
            VALUES (%s, %s, %s, %s, %s)
            """,
            (
                user_id,
                transaction_id,
                operation[:60],
                type(error).__name__[:100],
                str(error)[:500],
            ),
        )
        connection.commit()
    except mysql.connector.Error:
        connection.rollback()
        raise
    finally:
        close_database_resources(cursor, connection)


def list_customer_fraud_alerts(user_id, filters=None):
    filters = filters or {}
    conditions = ["fa.user_id = %s"]
    params = [user_id]
    for key, column in (
        ("risk_level", "fa.risk_level"),
        ("investigation_status", "fa.investigation_status"),
        ("detection_category", "fa.detection_category"),
    ):
        if filters.get(key):
            conditions.append(column + " = %s")
            params.append(filters[key])
    if filters.get("reference"):
        conditions.append("fa.transaction_ref LIKE %s")
        params.append("%" + filters["reference"] + "%")
    connection = get_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        cursor.execute(
            """
            SELECT fa.alert_id, fa.transaction_id, fa.transaction_ref,
                   fa.account_id, fa.amount, fa.currency, fa.risk_level,
                   fa.risk_score, fa.detection_category, fa.reason,
                   fa.investigation_status, fa.created_at, fa.acknowledged_at,
                   ba.bank_name, RIGHT(ba.account_number, 4) AS account_last4
            FROM fraud_alerts AS fa
            LEFT JOIN bank_accounts AS ba ON ba.account_id = fa.account_id
            WHERE """
            + " AND ".join(conditions)
            + " ORDER BY fa.created_at DESC, fa.alert_id DESC",
            tuple(params),
        )
        return cursor.fetchall()
    finally:
        close_database_resources(cursor, connection)


def get_customer_fraud_alert(user_id, alert_id):
    connection = get_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        cursor.execute(
            """
            SELECT fa.alert_id, fa.transaction_id, fa.user_id,
                   fa.transaction_ref, fa.account_id, fa.amount, fa.currency,
                   fa.risk_level, fa.risk_score, fa.detection_category,
                   fa.reason, fa.investigation_status, fa.created_at,
                   fa.acknowledged_at, ba.bank_name,
                   RIGHT(ba.account_number, 4) AS account_last4,
                   t.transaction_type, t.transaction_date,
                   report.report_status, report.explanation AS report_explanation,
                   report.created_at AS report_created_at
            FROM fraud_alerts AS fa
            LEFT JOIN bank_accounts AS ba ON ba.account_id = fa.account_id
            LEFT JOIN transactions AS t
                ON t.transaction_id = fa.transaction_id
               AND t.customer_id = fa.user_id
            LEFT JOIN transaction_authorization_reports AS report
                ON report.transaction_id = fa.transaction_id
               AND report.customer_id = fa.user_id
            WHERE fa.alert_id = %s AND fa.user_id = %s
            LIMIT 1
            """,
            (alert_id, user_id),
        )
        return cursor.fetchone()
    finally:
        close_database_resources(cursor, connection)


def acknowledge_customer_fraud_alert(user_id, alert_id):
    connection = get_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        connection.start_transaction()
        cursor.execute(
            """
            SELECT investigation_status, acknowledged_at
            FROM fraud_alerts
            WHERE alert_id = %s AND user_id = %s
            FOR UPDATE
            """,
            (alert_id, user_id),
        )
        alert = cursor.fetchone()
        if alert is None:
            connection.rollback()
            return False
        if alert["acknowledged_at"] is None:
            cursor.execute(
                """
                UPDATE fraud_alerts
                SET acknowledged_at = NOW()
                WHERE alert_id = %s AND user_id = %s
                """,
                (alert_id, user_id),
            )
            cursor.execute(
                """
                INSERT INTO fraud_alert_audit_logs (
                    alert_id, actor_user_id, action, previous_status,
                    new_status, decision
                )
                VALUES (%s, %s, 'customer_acknowledged', %s, %s,
                        'Customer acknowledged the alert; detection evidence unchanged')
                """,
                (
                    alert_id,
                    user_id,
                    alert["investigation_status"],
                    alert["investigation_status"],
                ),
            )
        connection.commit()
        return True
    except Exception:
        connection.rollback()
        raise
    finally:
        close_database_resources(cursor, connection)


def report_customer_fraud_alert(user_id, alert_id, explanation):
    connection = get_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        connection.start_transaction()
        cursor.execute(
            """
            SELECT fa.transaction_id, fa.transaction_ref
            FROM fraud_alerts AS fa
            JOIN transactions AS t
              ON t.transaction_id = fa.transaction_id
             AND t.customer_id = fa.user_id
            WHERE fa.alert_id = %s AND fa.user_id = %s
            FOR UPDATE
            """,
            (alert_id, user_id),
        )
        alert = cursor.fetchone()
        if alert is None:
            connection.rollback()
            return "not_found"

        cursor.execute(
            """
            INSERT INTO transaction_authorization_reports (
                transaction_id, customer_id, transaction_reference,
                explanation, report_status
            )
            VALUES (%s, %s, %s, %s, 'open')
            """,
            (
                alert["transaction_id"],
                user_id,
                alert["transaction_ref"],
                explanation,
            ),
        )
        cursor.execute(
            """
            UPDATE transactions
            SET investigation_flagged = 1,
                investigation_reason = 'customer_unrecognized_report'
            WHERE transaction_id = %s AND customer_id = %s
            """,
            (alert["transaction_id"], user_id),
        )
        cursor.execute(
            """
            INSERT INTO notifications (
                user_id, title, message, notification_type
            )
            VALUES (%s, 'Unrecognized transaction report received',
                    %s, 'security')
            """,
            (
                user_id,
                f"Your report for transaction {alert['transaction_ref']} was recorded for review.",
            ),
        )
        cursor.execute(
            """
            INSERT INTO fraud_alert_audit_logs (
                alert_id, actor_user_id, action, previous_status,
                new_status, decision
            )
            SELECT alert_id, %s, 'customer_reported_unrecognized',
                   investigation_status, investigation_status, %s
            FROM fraud_alerts
            WHERE alert_id = %s AND user_id = %s
            """,
            (user_id, explanation, alert_id, user_id),
        )
        connection.commit()
        return "created"
    except mysql.connector.IntegrityError as error:
        connection.rollback()
        if error.errno == 1062:
            return "duplicate"
        raise
    except Exception:
        connection.rollback()
        raise
    finally:
        close_database_resources(cursor, connection)


def list_admin_fraud_alerts(filters=None):
    filters = filters or {}
    conditions = ["1 = 1"]
    params = []
    if filters.get("risk_level"):
        conditions.append("fa.risk_level = %s")
        params.append(filters["risk_level"])
    if filters.get("investigation_status"):
        conditions.append("fa.investigation_status = %s")
        params.append(filters["investigation_status"])
    if filters.get("reference"):
        conditions.append("fa.transaction_ref LIKE %s")
        params.append("%" + filters["reference"] + "%")
    connection = get_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        cursor.execute(
            """
            SELECT fa.alert_id, fa.transaction_id, fa.user_id, u.full_name,
                   fa.transaction_ref, fa.account_id, fa.amount, fa.currency,
                   fa.risk_level, fa.risk_score, fa.detection_category,
                   fa.reason, fa.investigation_status, fa.created_at,
                   ba.bank_name, RIGHT(ba.account_number, 4) AS account_last4
            FROM fraud_alerts AS fa
            JOIN users AS u ON u.user_id = fa.user_id
            LEFT JOIN bank_accounts AS ba ON ba.account_id = fa.account_id
            WHERE """
            + " AND ".join(conditions)
            + " ORDER BY fa.created_at DESC, fa.alert_id DESC",
            tuple(params),
        )
        return cursor.fetchall()
    finally:
        close_database_resources(cursor, connection)


def list_open_detection_failures():
    connection = get_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        cursor.execute(
            """
            SELECT failure_id, user_id, transaction_id, operation,
                   error_type, error_message, created_at
            FROM fraud_detection_failures
            WHERE investigation_status = 'open'
            ORDER BY created_at DESC, failure_id DESC
            """
        )
        return cursor.fetchall()
    finally:
        close_database_resources(cursor, connection)


def record_fraud_investigation_decision(
    alert_id, administrator_id, new_status, decision
):
    transitions = {
        "open": {
            "new", "investigating", "awaiting_customer_information",
            "confirmed_suspicious", "not_fraud", "resolved",
        },
        "new": {
            "investigating", "awaiting_customer_information",
            "confirmed_suspicious", "not_fraud", "resolved",
        },
        "investigating": {
            "investigating", "awaiting_customer_information",
            "confirmed_suspicious", "not_fraud", "resolved",
        },
        "awaiting_customer_information": {
            "investigating", "confirmed_suspicious", "not_fraud", "resolved",
        },
        "confirmed_suspicious": {"resolved", "not_fraud"},
        "not_fraud": set(),
        "resolved": set(),
    }
    if new_status not in transitions:
        return False
    connection = get_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        connection.start_transaction()
        cursor.execute(
            """
            SELECT user_id, investigation_status
            FROM fraud_alerts
            WHERE alert_id = %s
            FOR UPDATE
            """,
            (alert_id,),
        )
        row = cursor.fetchone()
        if row is None:
            connection.rollback()
            return False
        if new_status not in transitions.get(row["investigation_status"], set()):
            connection.rollback()
            return False
        cursor.execute(
            """
            UPDATE fraud_alerts
            SET investigation_status = %s
            WHERE alert_id = %s
            """,
            (new_status, alert_id),
        )
        cursor.execute(
            """
            INSERT INTO fraud_alert_audit_logs (
                alert_id, actor_user_id, action, previous_status,
                new_status, decision
            )
            VALUES (%s, %s, 'investigation_decision', %s, %s, %s)
            """,
            (
                alert_id,
                administrator_id,
                row["investigation_status"],
                new_status,
                decision,
            ),
        )
        cursor.execute(
            """
            INSERT INTO audit_logs (
                actor_user_id, customer_id, action, entity_type, entity_id, details
            )
            VALUES (%s, %s, 'fraud_investigation_decision',
                    'fraud_alert', %s, %s)
            """,
            (
                administrator_id,
                row["user_id"],
                alert_id,
                "Status: {}; {}".format(new_status, decision),
            ),
        )
        connection.commit()
        return True
    except Exception:
        connection.rollback()
        raise
    finally:
        close_database_resources(cursor, connection)


def create_valid_account_adjustment(
    account_id, administrator_id, amount, adjustment_type, reason
):
    connection = get_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        connection.start_transaction()
        cursor.execute(
            "SELECT user_id, balance FROM bank_accounts WHERE account_id = %s FOR UPDATE",
            (account_id,),
        )
        account = cursor.fetchone()
        if account is None:
            connection.rollback()
            return False
        if account["balance"] + amount < 0:
            connection.rollback()
            return None
        cursor.execute(
            """
            UPDATE bank_accounts SET balance = balance + %s
            WHERE account_id = %s
            """,
            (amount, account_id),
        )
        cursor.execute(
            """
            INSERT INTO account_adjustments (
                account_id, user_id, amount, adjustment_type, reason,
                adjustment_status, created_by
            )
            VALUES (%s, %s, %s, %s, %s, 'approved', %s)
            """,
            (
                account_id,
                account["user_id"],
                amount,
                adjustment_type,
                reason,
                administrator_id,
            ),
        )
        cursor.execute(
            """
            INSERT INTO audit_logs (
                actor_user_id, customer_id, action, entity_type, entity_id, details
            )
            VALUES (%s, %s, 'simulated_account_adjustment',
                    'account_adjustment', LAST_INSERT_ID(), %s)
            """,
            (
                administrator_id,
                account["user_id"],
                "{} {} adjustment: {}".format(
                    adjustment_type, amount, reason
                ),
            ),
        )
        connection.commit()
        return True
    except Exception:
        connection.rollback()
        raise
    finally:
        close_database_resources(cursor, connection)
