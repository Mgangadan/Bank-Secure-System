"""Administrator-only dashboard and management data access."""

from database import close_database_resources, get_connection


def record_admin_login(administrator_id):
    connection = get_connection()
    cursor = connection.cursor()
    try:
        cursor.execute(
            """
            INSERT INTO audit_logs (
                actor_user_id, action, entity_type, entity_id, details
            )
            VALUES (%s, 'administrator_login', 'session', %s,
                    'Administrator sign-in succeeded')
            """,
            (administrator_id, administrator_id),
        )
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        close_database_resources(cursor, connection)


def record_admin_action(
    administrator_id, action, entity_type, entity_id, details, customer_id=None
):
    connection = get_connection()
    cursor = connection.cursor()
    try:
        cursor.execute(
            """
            INSERT INTO audit_logs (
                actor_user_id, customer_id, action, entity_type, entity_id, details
            )
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            (
                administrator_id,
                customer_id,
                action,
                entity_type,
                entity_id,
                details[:1000],
            ),
        )
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        close_database_resources(cursor, connection)


def get_admin_dashboard_data():
    connection = get_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        cursor.execute(
            """
            SELECT
              (SELECT COUNT(*) FROM users WHERE role = 'customer')
                  AS total_customers,
              (SELECT COUNT(*) FROM bank_accounts WHERE monitoring_status = 'active')
                  AS monitored_accounts,
              (SELECT COUNT(*) FROM transactions)
                  AS total_transactions,
              (SELECT COUNT(DISTINCT t.transaction_id)
               FROM transactions AS t
               WHERE t.security_status IN ('review', 'suspicious')
                  OR EXISTS (
                    SELECT 1 FROM fraud_alerts AS fa
                    WHERE fa.transaction_id = t.transaction_id
                      AND fa.user_id = t.customer_id
                  )) AS suspicious_transactions,
              (SELECT COUNT(*) FROM fraud_alerts WHERE risk_level = 'high')
                  AS high_risk_alerts,
              (SELECT COUNT(*) FROM fraud_alerts
               WHERE investigation_status IN (
                 'open', 'new', 'investigating',
                 'awaiting_customer_information', 'confirmed_suspicious'
               )) AS unresolved_alerts,
              (SELECT COUNT(*) FROM fraud_alerts
               WHERE investigation_status IN ('resolved', 'not_fraud'))
                  AS resolved_fraud_cases,
              (SELECT COUNT(*) FROM protective_actions
               WHERE status IN ('Requested', 'Pending Review'))
                  AS pending_protective_actions
            """
        )
        summary = cursor.fetchone()

        cursor.execute(
            """
            SELECT t.transaction_id, t.transaction_reference,
                   t.transaction_type, t.amount, t.currency,
                   t.transaction_date, t.transaction_status,
                   u.full_name, t.customer_id, ba.bank_name,
                   RIGHT(ba.account_number, 4) AS account_last4
            FROM transactions AS t
            JOIN users AS u ON u.user_id = t.customer_id
            LEFT JOIN bank_accounts AS ba
              ON ba.account_id = t.bank_account_id AND ba.user_id = t.customer_id
            ORDER BY t.transaction_date DESC, t.transaction_id DESC
            LIMIT 8
            """
        )
        recent_transactions = cursor.fetchall()

        cursor.execute(
            """
            SELECT fa.alert_id, fa.transaction_ref, fa.risk_level,
                   fa.investigation_status, fa.reason, fa.created_at,
                   fa.user_id, u.full_name, fa.amount, fa.currency,
                   ba.bank_name, RIGHT(ba.account_number, 4) AS account_last4
            FROM fraud_alerts AS fa
            JOIN users AS u ON u.user_id = fa.user_id
            LEFT JOIN bank_accounts AS ba
              ON ba.account_id = fa.account_id AND ba.user_id = fa.user_id
            ORDER BY fa.created_at DESC, fa.alert_id DESC
            LIMIT 8
            """
        )
        recent_alerts = cursor.fetchall()

        cursor.execute(
            """
            SELECT l.audit_id, l.actor_user_id, l.customer_id, l.action,
                   l.entity_type, l.entity_id, l.details, l.created_at,
                   u.full_name AS actor_name
            FROM audit_logs AS l
            LEFT JOIN users AS u ON u.user_id = l.actor_user_id
            ORDER BY l.created_at DESC, l.audit_id DESC
            LIMIT 10
            """
        )
        recent_admin_actions = cursor.fetchall()

        cursor.execute(
            """
            SELECT failure_id, user_id, transaction_id, operation,
                   error_type, error_message, created_at
            FROM fraud_detection_failures
            WHERE investigation_status = 'open'
            ORDER BY created_at DESC, failure_id DESC
            LIMIT 8
            """
        )
        security_events = cursor.fetchall()
        return {
            "summary": summary,
            "recent_transactions": recent_transactions,
            "recent_alerts": recent_alerts,
            "recent_admin_actions": recent_admin_actions,
            "security_events": security_events,
        }
    finally:
        close_database_resources(cursor, connection)


def list_admin_customers(search, limit, offset):
    connection = get_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        where_sql = "role = 'customer'"
        params = []
        if search:
            where_sql += " AND (full_name LIKE %s OR username LIKE %s OR email LIKE %s)"
            match = "%" + search + "%"
            params.extend((match, match, match))
        cursor.execute(
            "SELECT COUNT(*) AS total FROM users WHERE " + where_sql,
            tuple(params),
        )
        total = cursor.fetchone()["total"]
        cursor.execute(
            """
            SELECT u.user_id, u.full_name, u.username, u.email, u.phone,
                   u.account_status, u.created_at,
                   (SELECT COUNT(*) FROM bank_accounts AS ba
                    WHERE ba.user_id = u.user_id) AS bank_account_count,
                   (SELECT MAX(t.transaction_date) FROM transactions AS t
                    WHERE t.customer_id = u.user_id) AS last_transaction_at
            FROM users AS u
            WHERE """
            + where_sql
            + " ORDER BY u.created_at DESC, u.user_id DESC LIMIT %s OFFSET %s",
            tuple(params + [limit, offset]),
        )
        return total, cursor.fetchall()
    finally:
        close_database_resources(cursor, connection)


def get_admin_customer_detail(customer_id):
    connection = get_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        cursor.execute(
            """
            SELECT user_id, full_name, username, email, phone,
                   account_status, created_at
            FROM users
            WHERE user_id = %s AND role = 'customer'
            LIMIT 1
            """,
            (customer_id,),
        )
        customer = cursor.fetchone()
        if customer is None:
            return None

        cursor.execute(
            """
            SELECT account_id, bank_name,
                   RIGHT(account_number, 4) AS account_last4,
                   account_holder_name, account_type, currency, balance,
                   monitoring_status, created_at
            FROM bank_accounts
            WHERE user_id = %s
            ORDER BY created_at DESC
            """,
            (customer_id,),
        )
        accounts = cursor.fetchall()

        cursor.execute(
            """
            SELECT t.transaction_id, t.transaction_reference,
                   t.transaction_type, t.amount, t.transaction_fee,
                   t.fee_description, t.transaction_date,
                   t.transaction_status, t.security_status, t.description,
                   ba.bank_name, RIGHT(ba.account_number, 4) AS account_last4
            FROM transactions AS t
            LEFT JOIN bank_accounts AS ba
              ON ba.account_id = t.bank_account_id AND ba.user_id = t.customer_id
            WHERE t.customer_id = %s
            ORDER BY t.transaction_date DESC, t.transaction_id DESC
            LIMIT 50
            """,
            (customer_id,),
        )
        transactions = cursor.fetchall()

        cursor.execute(
            """
            SELECT alert_id, transaction_id, transaction_ref, amount, currency,
                   risk_level, detection_category, reason,
                   investigation_status, created_at
            FROM fraud_alerts
            WHERE user_id = %s
            ORDER BY created_at DESC, alert_id DESC
            LIMIT 50
            """,
            (customer_id,),
        )
        alerts = cursor.fetchall()

        cursor.execute(
            """
            SELECT pa.action_id, pa.action_type, pa.reason, pa.status,
                   pa.administrator_response, pa.created_at, ba.bank_name,
                   RIGHT(ba.account_number, 4) AS account_last4,
                   t.transaction_reference
            FROM protective_actions AS pa
            JOIN bank_accounts AS ba
              ON ba.account_id = pa.account_id AND ba.user_id = pa.customer_id
            LEFT JOIN transactions AS t
              ON t.transaction_id = pa.transaction_id
             AND t.customer_id = pa.customer_id
            WHERE pa.customer_id = %s
            ORDER BY pa.created_at DESC
            LIMIT 30
            """,
            (customer_id,),
        )
        protective_actions = cursor.fetchall()

        cursor.execute(
            """
            SELECT audit_id, action, entity_type, entity_id, details, created_at
            FROM audit_logs
            WHERE customer_id = %s
            ORDER BY created_at DESC, audit_id DESC
            LIMIT 30
            """,
            (customer_id,),
        )
        activity = cursor.fetchall()
        return {
            "customer": customer,
            "accounts": accounts,
            "transactions": transactions,
            "alerts": alerts,
            "protective_actions": protective_actions,
            "activity": activity,
        }
    finally:
        close_database_resources(cursor, connection)


def set_customer_account_status(customer_id, administrator_id, status):
    connection = get_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        connection.start_transaction()
        cursor.execute(
            """
            SELECT account_status
            FROM users
            WHERE user_id = %s AND role = 'customer'
            FOR UPDATE
            """,
            (customer_id,),
        )
        customer = cursor.fetchone()
        if customer is None:
            connection.rollback()
            return False
        if customer["account_status"] == status:
            connection.rollback()
            return None
        cursor.execute(
            """
            UPDATE users
            SET account_status = %s
            WHERE user_id = %s AND role = 'customer'
            """,
            (status, customer_id),
        )
        cursor.execute(
            """
            INSERT INTO audit_logs (
                actor_user_id, customer_id, action, entity_type, entity_id, details
            )
            VALUES (%s, %s, 'customer_access_status_changed',
                    'customer', %s, %s)
            """,
            (
                administrator_id,
                customer_id,
                customer_id,
                "Customer access changed from {} to {}".format(
                    customer["account_status"], status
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


def get_admin_fraud_case(alert_id):
    connection = get_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        cursor.execute(
            """
            SELECT fa.alert_id, fa.transaction_id, fa.user_id,
                   fa.transaction_ref, fa.account_id, fa.amount, fa.currency,
                   fa.risk_level, fa.risk_score, fa.detection_category,
                   fa.reason, fa.investigation_status, fa.created_at,
                   u.full_name, u.username, u.email,
                   ba.bank_name, RIGHT(ba.account_number, 4) AS account_last4,
                   t.transaction_type, t.transaction_date, t.transaction_status,
                   t.transaction_fee, t.fee_description, t.description,
                   t.security_status
            FROM fraud_alerts AS fa
            JOIN users AS u ON u.user_id = fa.user_id
            LEFT JOIN bank_accounts AS ba
              ON ba.account_id = fa.account_id AND ba.user_id = fa.user_id
            LEFT JOIN transactions AS t
              ON t.transaction_id = fa.transaction_id AND t.customer_id = fa.user_id
            WHERE fa.alert_id = %s
            LIMIT 1
            """,
            (alert_id,),
        )
        alert = cursor.fetchone()
        if alert is None:
            return None

        transaction_id = alert["transaction_id"]
        if transaction_id is not None:
            cursor.execute(
                """
                SELECT authorization_id, transaction_reference,
                       authorization_method, authorization_status,
                       authorization_date
                FROM authorizations
                WHERE transaction_id = %s
                ORDER BY authorization_id
                """,
                (transaction_id,),
            )
            authorizations = cursor.fetchall()
        else:
            authorizations = []

        cursor.execute(
            """
            SELECT transaction_id, customer_id, transaction_reference,
                   transaction_type, amount, transaction_fee, fee_description,
                   transaction_date, transaction_status, description
            FROM transactions
            WHERE customer_id = %s AND transaction_reference = %s
            ORDER BY transaction_date DESC
            """,
            (alert["user_id"], alert["transaction_ref"]),
        )
        duplicate_references = cursor.fetchall()

        cursor.execute(
            """
            SELECT t.transaction_id, t.transaction_reference, t.transaction_type,
                   t.amount, t.transaction_fee, t.fee_description,
                   t.transaction_date, t.transaction_status, t.currency,
                   ba.bank_name, RIGHT(ba.account_number, 4) AS account_last4
            FROM transactions AS t
            LEFT JOIN bank_accounts AS ba
              ON ba.account_id = t.bank_account_id AND ba.user_id = t.customer_id
            WHERE t.customer_id = %s
            ORDER BY t.transaction_date DESC, t.transaction_id DESC
            LIMIT 25
            """,
            (alert["user_id"],),
        )
        transaction_history = cursor.fetchall()

        cursor.execute(
            """
            SELECT report_id, transaction_reference, explanation,
                   report_status, created_at
            FROM transaction_authorization_reports
            WHERE customer_id = %s AND transaction_id = %s
            ORDER BY created_at DESC
            """,
            (alert["user_id"], transaction_id or 0),
        )
        customer_reports = cursor.fetchall()

        cursor.execute(
            """
            SELECT adjustment_id, amount, adjustment_type, reason,
                   adjustment_status, created_at
            FROM account_adjustments
            WHERE user_id = %s AND account_id = %s
            ORDER BY created_at DESC
            LIMIT 20
            """,
            (alert["user_id"], alert["account_id"] or 0),
        )
        adjustments = cursor.fetchall()

        cursor.execute(
            """
            SELECT l.audit_id, l.action, l.previous_status, l.new_status,
                   l.decision, l.created_at, u.full_name AS administrator_name
            FROM fraud_alert_audit_logs AS l
            LEFT JOIN users AS u ON u.user_id = l.actor_user_id
            WHERE l.alert_id = %s
            ORDER BY l.created_at DESC, l.audit_id DESC
            """,
            (alert_id,),
        )
        audit_history = cursor.fetchall()
        return {
            "alert": alert,
            "authorizations": authorizations,
            "duplicate_references": duplicate_references,
            "transaction_history": transaction_history,
            "customer_reports": customer_reports,
            "adjustments": adjustments,
            "audit_history": audit_history,
        }
    finally:
        close_database_resources(cursor, connection)


def load_admin_report(report_type, start_date, end_date):
    connection = get_connection()
    cursor = connection.cursor(dictionary=True)
    params = (start_date, end_date)
    try:
        if report_type == "customers":
            cursor.execute(
                """
                SELECT user_id, full_name, username, email, account_status,
                       created_at,
                       (SELECT COUNT(*) FROM bank_accounts AS ba
                        WHERE ba.user_id = users.user_id) AS bank_account_count
                FROM users
                WHERE role = 'customer' AND created_at >= %s
                  AND created_at < DATE_ADD(%s, INTERVAL 1 DAY)
                ORDER BY created_at DESC
                """,
                params,
            )
            rows = cursor.fetchall()
        elif report_type == "transactions":
            cursor.execute(
                """
                SELECT t.transaction_id, t.transaction_reference,
                       t.transaction_type, t.amount, t.transaction_fee,
                       t.currency, t.transaction_status, t.transaction_date,
                       u.full_name, t.customer_id, ba.bank_name,
                       RIGHT(ba.account_number, 4) AS account_last4
                FROM transactions AS t
                JOIN users AS u ON u.user_id = t.customer_id
                LEFT JOIN bank_accounts AS ba
                  ON ba.account_id = t.bank_account_id AND ba.user_id = t.customer_id
                WHERE t.transaction_date >= %s
                  AND t.transaction_date < DATE_ADD(%s, INTERVAL 1 DAY)
                ORDER BY t.transaction_date DESC
                """,
                params,
            )
            rows = cursor.fetchall()
        elif report_type in {"fraud", "high-risk"}:
            risk_clause = " AND fa.risk_level = 'high'" if report_type == "high-risk" else ""
            cursor.execute(
                """
                SELECT fa.alert_id, fa.transaction_ref, fa.risk_level,
                       fa.risk_score, fa.detection_category, fa.reason,
                       fa.investigation_status, fa.amount, fa.currency,
                       fa.created_at, u.full_name, fa.user_id, ba.bank_name,
                       RIGHT(ba.account_number, 4) AS account_last4
                FROM fraud_alerts AS fa
                JOIN users AS u ON u.user_id = fa.user_id
                LEFT JOIN bank_accounts AS ba
                  ON ba.account_id = fa.account_id AND ba.user_id = fa.user_id
                WHERE fa.created_at >= %s
                  AND fa.created_at < DATE_ADD(%s, INTERVAL 1 DAY)
                """
                + risk_clause
                + " ORDER BY fa.created_at DESC",
                params,
            )
            rows = cursor.fetchall()
        elif report_type == "deductions":
            cursor.execute(
                """
                SELECT t.transaction_reference, t.transaction_type, t.amount,
                       t.transaction_fee, t.fee_description, t.description,
                       t.transaction_date, t.currency, u.full_name,
                       t.customer_id, ba.bank_name,
                       RIGHT(ba.account_number, 4) AS account_last4,
                       (SELECT COUNT(*) FROM authorizations AS a
                        WHERE a.transaction_id = t.transaction_id)
                           AS authorization_count
                FROM transactions AS t
                JOIN users AS u ON u.user_id = t.customer_id
                LEFT JOIN bank_accounts AS ba
                  ON ba.account_id = t.bank_account_id AND ba.user_id = t.customer_id
                WHERE t.transaction_date >= %s
                  AND t.transaction_date < DATE_ADD(%s, INTERVAL 1 DAY)
                  AND t.transaction_status = 'successful'
                  AND (t.transaction_type = 'withdrawal'
                    OR (t.transaction_type = 'bank_fee'
                        AND t.fee_parent_transaction_id IS NULL))
                ORDER BY t.transaction_date DESC
                """,
                params,
            )
            rows = cursor.fetchall()
        elif report_type == "protective-actions":
            cursor.execute(
                """
                SELECT pa.action_id, pa.action_type, pa.reason, pa.status,
                       pa.administrator_response, pa.created_at, u.full_name,
                       pa.customer_id, ba.bank_name,
                       RIGHT(ba.account_number, 4) AS account_last4,
                       t.transaction_reference
                FROM protective_actions AS pa
                JOIN users AS u ON u.user_id = pa.customer_id
                JOIN bank_accounts AS ba
                  ON ba.account_id = pa.account_id AND ba.user_id = pa.customer_id
                LEFT JOIN transactions AS t
                  ON t.transaction_id = pa.transaction_id
                 AND t.customer_id = pa.customer_id
                WHERE pa.created_at >= %s
                  AND pa.created_at < DATE_ADD(%s, INTERVAL 1 DAY)
                ORDER BY pa.created_at DESC
                """,
                params,
            )
            rows = cursor.fetchall()
        elif report_type == "monthly":
            cursor.execute(
                """
                SELECT DATE_FORMAT(transaction_date, '%Y-%m') AS report_month,
                       COUNT(*) AS transaction_count,
                       COALESCE(SUM(CASE WHEN transaction_type = 'deposit'
                         AND transaction_status = 'successful' THEN amount ELSE 0 END), 0)
                         AS deposits,
                       COALESCE(SUM(CASE WHEN transaction_type = 'withdrawal'
                         AND transaction_status = 'successful' THEN amount ELSE 0 END), 0)
                         AS withdrawals,
                       COALESCE(SUM(CASE WHEN transaction_type = 'transfer'
                         AND transaction_status = 'successful' THEN amount ELSE 0 END), 0)
                         AS transfers
                FROM transactions
                WHERE transaction_date >= %s
                  AND transaction_date < DATE_ADD(%s, INTERVAL 1 DAY)
                GROUP BY DATE_FORMAT(transaction_date, '%Y-%m')
                ORDER BY report_month
                """,
                params,
            )
            transaction_months = cursor.fetchall()
            cursor.execute(
                """
                SELECT DATE_FORMAT(created_at, '%Y-%m') AS report_month,
                       COUNT(*) AS alert_count,
                       SUM(risk_level = 'high') AS high_risk_alerts
                FROM fraud_alerts
                WHERE created_at >= %s
                  AND created_at < DATE_ADD(%s, INTERVAL 1 DAY)
                GROUP BY DATE_FORMAT(created_at, '%Y-%m')
                """,
                params,
            )
            alert_months = cursor.fetchall()
            cursor.execute(
                """
                SELECT DATE_FORMAT(created_at, '%Y-%m') AS report_month,
                       COUNT(*) AS protective_action_count
                FROM protective_actions
                WHERE created_at >= %s
                  AND created_at < DATE_ADD(%s, INTERVAL 1 DAY)
                GROUP BY DATE_FORMAT(created_at, '%Y-%m')
                """,
                params,
            )
            action_months = cursor.fetchall()
            months = {
                row["report_month"]: {
                    "report_month": row["report_month"],
                    "transaction_count": row["transaction_count"],
                    "deposits": row["deposits"],
                    "withdrawals": row["withdrawals"],
                    "transfers": row["transfers"],
                    "alert_count": 0,
                    "high_risk_alerts": 0,
                    "protective_action_count": 0,
                }
                for row in transaction_months
            }
            for rows_to_merge, fields in (
                (alert_months, ("alert_count", "high_risk_alerts")),
                (action_months, ("protective_action_count",)),
            ):
                for row in rows_to_merge:
                    month = months.setdefault(
                        row["report_month"],
                        {
                            "report_month": row["report_month"],
                            "transaction_count": 0,
                            "deposits": 0,
                            "withdrawals": 0,
                            "transfers": 0,
                            "alert_count": 0,
                            "high_risk_alerts": 0,
                            "protective_action_count": 0,
                        },
                    )
                    for field in fields:
                        month[field] = row[field]
            rows = [months[key] for key in sorted(months)]
        else:
            raise ValueError("Unsupported administrator report type.")
        return rows
    finally:
        close_database_resources(cursor, connection)
