from datetime import date, timedelta

from database import close_database_resources, get_connection


def get_dashboard_data(user_id):
    connection = get_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        cursor.execute(
            """
            SELECT full_name, username, email
            FROM users
            WHERE user_id = %s AND role = 'customer'
            LIMIT 1
            """,
            (user_id,),
        )
        customer = cursor.fetchone()
        if customer is None:
            return None

        cursor.execute(
            """
            SELECT COUNT(*) AS total_accounts,
                   COALESCE(SUM(monitoring_status = 'active'), 0)
                       AS total_monitored_accounts,
                   COALESCE(
                       SUM(CASE WHEN currency = 'KES' THEN balance ELSE 0 END),
                       0
                   ) AS total_balance
            FROM bank_accounts
            WHERE user_id = %s
            """,
            (user_id,),
        )
        account_summary = cursor.fetchone()

        cursor.execute(
            """
            SELECT COUNT(*) AS total_transactions,
                   COALESCE(SUM(t.security_status = 'suspicious'), 0)
                       AS suspicious_transactions,
                   COALESCE(SUM(CASE WHEN t.transaction_type = 'deposit'
                       AND t.transaction_status = 'successful' THEN t.amount ELSE 0 END), 0)
                       AS total_deposits,
                   COALESCE(SUM(CASE WHEN t.transaction_type = 'withdrawal'
                       AND t.transaction_status = 'successful' THEN t.amount ELSE 0 END), 0)
                       AS total_withdrawals,
                   COALESCE(SUM(CASE WHEN (
                       SELECT COUNT(*) FROM authorizations AS a
                       WHERE a.transaction_id = t.transaction_id
                   ) = 1 AND EXISTS (
                       SELECT 1 FROM authorizations AS a
                       WHERE a.transaction_id = t.transaction_id
                         AND a.customer_id = t.customer_id
                         AND a.transaction_reference = t.transaction_reference
                         AND a.authorization_status = 'authorized'
                         AND (SELECT COUNT(*) FROM authorizations AS dup
                              WHERE dup.transaction_reference =
                                    a.transaction_reference) = 1
                   ) THEN 1 ELSE 0 END), 0) AS authorized_transactions,
                   COALESCE(SUM(CASE WHEN (
                       SELECT COUNT(*) FROM authorizations AS a
                       WHERE a.transaction_id = t.transaction_id
                   ) = 0 OR EXISTS (
                       SELECT 1 FROM authorizations AS a
                       WHERE a.transaction_id = t.transaction_id
                         AND a.customer_id = t.customer_id
                         AND a.transaction_reference = t.transaction_reference
                         AND a.authorization_status = 'pending'
                         AND (SELECT COUNT(*) FROM authorizations AS dup
                              WHERE dup.transaction_reference =
                                    a.transaction_reference) = 1
                   ) THEN 1 ELSE 0 END), 0) AS pending_authorizations,
                   COALESCE(SUM(t.investigation_flagged = 1), 0)
                       AS investigation_transactions
            FROM transactions AS t
            WHERE t.customer_id = %s
            """,
            (user_id,),
        )
        transaction_summary = cursor.fetchone()

        cursor.execute(
            """
            SELECT account_id, bank_name, RIGHT(account_number, 4) AS account_last4,
                   account_type, currency, balance AS available_balance,
                   monitoring_status
            FROM bank_accounts
            WHERE user_id = %s
            ORDER BY created_at DESC
            LIMIT 5
            """,
            (user_id,),
        )
        accounts = cursor.fetchall()

        cursor.execute(
            """
            SELECT t.transaction_id, t.transaction_reference AS reference,
                   COALESCE(bank.bank_name, legacy_bank.bank_name) AS bank_name,
                   t.transaction_type, t.amount, t.currency, t.transaction_date,
                   t.transaction_status AS status, t.security_status,
                   t.transaction_fee, t.description
            FROM transactions AS t
            LEFT JOIN bank_accounts AS bank ON bank.account_id = t.bank_account_id
            LEFT JOIN accounts AS legacy_bank ON legacy_bank.account_id = t.account_id
            WHERE t.customer_id = %s
            ORDER BY t.transaction_date DESC
            LIMIT 10
            """,
            (user_id,),
        )
        transactions = cursor.fetchall()

        cursor.execute(
            """
            SELECT fa.alert_id, fa.transaction_id, fa.transaction_ref,
                   fa.account_id, fa.amount, fa.currency, fa.risk_level,
                   fa.risk_score, fa.detection_category, fa.reason,
                   fa.investigation_status, fa.created_at, ba.bank_name,
                   RIGHT(ba.account_number, 4) AS account_last4
            FROM fraud_alerts AS fa
            LEFT JOIN bank_accounts AS ba ON ba.account_id = fa.account_id
            WHERE fa.user_id = %s
            ORDER BY fa.created_at DESC
            LIMIT 5
            """,
            (user_id,),
        )
        alerts = cursor.fetchall()

        cursor.execute(
            """
            SELECT notification_id, title, message, notification_type,
                   source_alert_id, created_at, read_at
            FROM notifications
            WHERE user_id = %s
            ORDER BY created_at DESC
            LIMIT 5
            """,
            (user_id,),
        )
        notifications = cursor.fetchall()

        cursor.execute(
            """
            SELECT COUNT(*) AS total_fraud_alerts,
                   COALESCE(SUM(
                       investigation_status IN (
                           'open', 'new', 'investigating',
                           'awaiting_customer_information', 'confirmed_suspicious'
                       )
                   ), 0) AS unresolved_alerts,
                   COUNT(DISTINCT CASE
                       WHEN investigation_status IN (
                           'open', 'new', 'investigating',
                           'awaiting_customer_information', 'confirmed_suspicious'
                       )
                       THEN transaction_id END)
                       + COALESCE(SUM(
                           transaction_id IS NULL
                           AND investigation_status IN (
                               'open', 'new', 'investigating',
                               'awaiting_customer_information', 'confirmed_suspicious'
                           )
                       ), 0) AS suspicious_transactions,
                   COALESCE(SUM(
                       risk_level = 'high'
                       AND investigation_status IN (
                           'open', 'new', 'investigating',
                           'awaiting_customer_information', 'confirmed_suspicious'
                       )
                   ), 0) AS high_risk_alerts,
                   COALESCE(SUM(
                       risk_level = 'medium'
                       AND investigation_status IN (
                           'open', 'new', 'investigating',
                           'awaiting_customer_information', 'confirmed_suspicious'
                       )
                   ), 0) AS medium_risk_alerts,
                   COALESCE(SUM(
                       risk_level = 'low'
                       AND investigation_status IN (
                           'open', 'new', 'investigating',
                           'awaiting_customer_information', 'confirmed_suspicious'
                       )
                   ), 0) AS low_risk_alerts
            FROM fraud_alerts
            WHERE user_id = %s
            """,
            (user_id,),
        )
        security_summary = cursor.fetchone()

        cursor.execute(
            """
            SELECT COUNT(*) AS unread_notifications
            FROM notifications
            WHERE user_id = %s AND read_at IS NULL
            """,
            (user_id,),
        )
        notification_summary = cursor.fetchone()

        return {
            "customer": customer,
            "summary": {
                "total_accounts": account_summary["total_accounts"],
                "total_monitored_accounts": account_summary[
                    "total_monitored_accounts"
                ],
                "total_balance": account_summary["total_balance"],
                "total_transactions": transaction_summary["total_transactions"],
                "suspicious_transactions": security_summary[
                    "suspicious_transactions"
                ],
                "total_deposits": transaction_summary["total_deposits"],
                "total_withdrawals": transaction_summary["total_withdrawals"],
                "authorized_transactions": transaction_summary[
                    "authorized_transactions"
                ],
                "pending_authorizations": transaction_summary[
                    "pending_authorizations"
                ],
                "investigation_transactions": transaction_summary[
                    "investigation_transactions"
                ],
                "high_risk_alerts": security_summary["high_risk_alerts"],
                "medium_risk_alerts": security_summary["medium_risk_alerts"],
                "low_risk_alerts": security_summary["low_risk_alerts"],
                "total_fraud_alerts": security_summary["total_fraud_alerts"],
                "unresolved_alerts": security_summary["unresolved_alerts"],
                "monitoring_status": (
                    "Simulated monitoring active"
                    if account_summary["total_monitored_accounts"]
                    else "No accounts monitored"
                ),
            },
            "accounts": accounts,
            "transactions": transactions,
            "alerts": alerts,
            "notifications": notifications,
            "unread_notifications": notification_summary["unread_notifications"],
        }
    finally:
        close_database_resources(cursor, connection)


def get_transaction_activity(user_id, period):
    days = {"weekly": 7, "monthly": 30}[period]
    start_date = date.today() - timedelta(days=days - 1)
    connection = get_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        cursor.execute(
            """
            SELECT DATE(t.transaction_date) AS activity_date,
                   t.transaction_type,
                   COALESCE(SUM(t.amount), 0) AS total_amount
            FROM transactions AS t
            WHERE t.customer_id = %s AND t.transaction_date >= %s AND t.currency = 'KES'
            GROUP BY DATE(t.transaction_date), t.transaction_type
            ORDER BY activity_date
            """,
            (user_id, start_date),
        )
        rows = cursor.fetchall()
    finally:
        close_database_resources(cursor, connection)

    labels = [start_date + timedelta(days=offset) for offset in range(days)]
    series = {
        "deposit": [0.0] * days,
        "withdrawal": [0.0] * days,
        "transfer": [0.0] * days,
    }
    label_indexes = {label: index for index, label in enumerate(labels)}
    for row in rows:
        index = label_indexes.get(row["activity_date"])
        transaction_type = row["transaction_type"]
        if index is not None and transaction_type in series:
            series[transaction_type][index] = float(row["total_amount"])

    return {
        "labels": [label.strftime("%b %d") for label in labels],
        "deposits": series["deposit"],
        "withdrawals": series["withdrawal"],
        "transfers": series["transfer"],
    }
