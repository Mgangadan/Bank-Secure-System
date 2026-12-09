"""Customer-scoped report and analytics data access."""

from database import close_database_resources, get_connection
from models.fraud_model import fetch_fraud_scan_data
from services.fraud_detection import analyze_fraud_data


def _classify_deduction(record):
    flags = []
    transaction_type = record["transaction_type"]
    fee_amount = record["transaction_fee"] or 0
    has_fee_description = bool(
        (record.get("fee_description") or "").strip()
        or (record.get("description") or "").strip()
    )

    if record.get("duplicate_reference_count", 0) > 1:
        flags.append("Duplicate transaction reference")
    if (
        record.get("authorization_count", 0) == 0
        or record.get("valid_authorization_count", 0) == 0
    ):
        flags.append("No matching authorized record")
    if record.get("is_repeated"):
        flags.append("Similar deduction recorded within five minutes")

    if transaction_type == "bank_fee":
        flags.append(
            "Documented bank fee"
            if has_fee_description
            else "Unexplained fee entry"
        )
    elif fee_amount > 0:
        flags.append(
            "Documented transaction fee"
            if has_fee_description
            else "Fee has no recorded explanation"
        )

    if transaction_type == "withdrawal" and record["amount"] <= 10:
        flags.append("Small withdrawal — review only; not classified as fraud")
    return flags


def load_customer_reports(user_id, start_date, end_date):
    connection = get_connection()
    cursor = connection.cursor(dictionary=True)
    date_params = (user_id, start_date, end_date)
    try:
        cursor.execute(
            """
            SELECT full_name, email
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
            SELECT COUNT(*) AS total_transactions,
                   COALESCE(SUM(
                     CASE WHEN transaction_type = 'deposit'
                               AND transaction_status = 'successful'
                          THEN amount ELSE 0 END
                   ), 0) AS total_deposits,
                   COALESCE(SUM(
                     CASE WHEN transaction_type = 'withdrawal'
                               AND transaction_status = 'successful'
                          THEN amount ELSE 0 END
                   ), 0) AS total_withdrawals,
                   COALESCE(SUM(
                     CASE WHEN transaction_type = 'transfer'
                               AND transaction_status = 'successful'
                          THEN amount ELSE 0 END
                   ), 0) AS total_transfer_amount,
                   COALESCE(SUM(
                     CASE WHEN transaction_type = 'transfer' THEN 1 ELSE 0 END
                   ), 0) AS total_transfers,
                   COALESCE(SUM(
                     CASE WHEN transaction_status = 'successful'
                                AND fee_parent_transaction_id IS NULL
                          THEN CASE WHEN transaction_type = 'bank_fee'
                                    THEN amount ELSE transaction_fee END
                          ELSE 0 END
                   ), 0) AS total_recorded_fees,
                   COUNT(DISTINCT CASE
                     WHEN security_status IN ('review', 'suspicious')
                       OR EXISTS (
                         SELECT 1 FROM fraud_alerts AS fa
                         WHERE fa.transaction_id = t.transaction_id
                           AND fa.user_id = t.customer_id
                       )
                     THEN t.transaction_id END
                   ) AS suspicious_transactions
            FROM transactions AS t
            WHERE customer_id = %s
              AND transaction_date >= %s
              AND transaction_date < DATE_ADD(%s, INTERVAL 1 DAY)
            """,
            date_params,
        )
        transaction_summary = cursor.fetchone()

        cursor.execute(
            """
            SELECT
              COALESCE(SUM(investigation_status IN (
                'open', 'new', 'investigating',
                'awaiting_customer_information', 'confirmed_suspicious'
              )), 0)
                  AS unresolved_alerts,
              COALESCE(SUM(investigation_status = 'resolved'), 0)
                  AS resolved_alerts,
              COALESCE(SUM(risk_level = 'high'), 0) AS high_risk_alerts,
              COALESCE(SUM(risk_level = 'medium'), 0) AS medium_risk_alerts,
              COALESCE(SUM(risk_level = 'low'), 0) AS low_risk_alerts
            FROM fraud_alerts
            WHERE user_id = %s
              AND created_at >= %s
              AND created_at < DATE_ADD(%s, INTERVAL 1 DAY)
            """,
            date_params,
        )
        fraud_summary = cursor.fetchone()

        cursor.execute(
            """
            SELECT COUNT(*) AS protective_action_requests,
                   COALESCE(SUM(status IN ('Requested', 'Pending Review')), 0)
                       AS pending_protective_actions
            FROM protective_actions
            WHERE customer_id = %s
              AND created_at >= %s
              AND created_at < DATE_ADD(%s, INTERVAL 1 DAY)
            """,
            date_params,
        )
        action_summary = cursor.fetchone()

        cursor.execute(
            """
            SELECT transaction_type, COUNT(*) AS transaction_count,
                   COALESCE(SUM(amount), 0) AS total_amount
            FROM transactions
            WHERE customer_id = %s
              AND transaction_date >= %s
              AND transaction_date < DATE_ADD(%s, INTERVAL 1 DAY)
            GROUP BY transaction_type
            ORDER BY transaction_type
            """,
            date_params,
        )
        type_distribution = cursor.fetchall()

        cursor.execute(
            """
            SELECT DATE(transaction_date) AS activity_date,
                   transaction_type, COUNT(*) AS transaction_count,
                   COALESCE(SUM(amount), 0) AS total_amount,
                   COALESCE(SUM(
                     CASE WHEN transaction_status = 'successful'
                                AND fee_parent_transaction_id IS NULL
                          THEN CASE WHEN transaction_type = 'bank_fee'
                                    THEN amount ELSE transaction_fee END
                          ELSE 0 END
                   ), 0) AS recorded_fees
            FROM transactions
            WHERE customer_id = %s
              AND transaction_date >= %s
              AND transaction_date < DATE_ADD(%s, INTERVAL 1 DAY)
            GROUP BY DATE(transaction_date), transaction_type
            ORDER BY activity_date, transaction_type
            """,
            date_params,
        )
        daily_activity = cursor.fetchall()

        cursor.execute(
            """
            SELECT DATE_FORMAT(transaction_date, '%Y-%m') AS activity_month,
                   COUNT(*) AS transaction_count,
                   COALESCE(SUM(CASE WHEN transaction_type = 'deposit'
                       AND transaction_status = 'successful' THEN amount ELSE 0 END), 0)
                       AS deposits,
                   COALESCE(SUM(CASE WHEN transaction_type = 'withdrawal'
                       AND transaction_status = 'successful' THEN amount ELSE 0 END), 0)
                       AS withdrawals,
                   COALESCE(SUM(CASE WHEN transaction_type = 'transfer'
                       AND transaction_status = 'successful' THEN amount ELSE 0 END), 0)
                       AS transfers,
                   COALESCE(SUM(CASE WHEN transaction_status = 'successful'
                       AND fee_parent_transaction_id IS NULL
                       THEN CASE WHEN transaction_type = 'bank_fee'
                                 THEN amount ELSE transaction_fee END
                       ELSE 0 END), 0) AS recorded_fees
            FROM transactions
            WHERE customer_id = %s
              AND transaction_date >= %s
              AND transaction_date < DATE_ADD(%s, INTERVAL 1 DAY)
            GROUP BY DATE_FORMAT(transaction_date, '%Y-%m')
            ORDER BY activity_month
            """,
            date_params,
        )
        monthly_transactions = cursor.fetchall()

        cursor.execute(
            """
            SELECT t.transaction_id, t.transaction_reference,
                   t.transaction_type, t.amount, t.transaction_fee,
                   t.transaction_date, t.transaction_status, t.security_status,
                   t.description, t.fee_description, t.currency,
                   source.bank_name AS bank_name,
                   RIGHT(source.account_number, 4) AS account_last4,
                   destination.bank_name AS destination_bank_name,
                   RIGHT(destination.account_number, 4) AS destination_last4
            FROM transactions AS t
            LEFT JOIN bank_accounts AS source
              ON source.account_id = t.bank_account_id
             AND source.user_id = t.customer_id
            LEFT JOIN bank_accounts AS destination
              ON destination.account_id = t.destination_bank_account_id
             AND destination.user_id = t.customer_id
            WHERE t.customer_id = %s
              AND t.transaction_date >= %s
              AND t.transaction_date < DATE_ADD(%s, INTERVAL 1 DAY)
            ORDER BY t.transaction_date DESC, t.transaction_id DESC
            """,
            date_params,
        )
        transactions = cursor.fetchall()

        cursor.execute(
            """
            SELECT DATE(fa.created_at) AS activity_date, fa.risk_level,
                   COUNT(*) AS alert_count
            FROM fraud_alerts AS fa
            WHERE fa.user_id = %s
              AND fa.created_at >= %s
              AND fa.created_at < DATE_ADD(%s, INTERVAL 1 DAY)
            GROUP BY DATE(fa.created_at), fa.risk_level
            ORDER BY activity_date, fa.risk_level
            """,
            date_params,
        )
        daily_fraud = cursor.fetchall()

        cursor.execute(
            """
            SELECT fa.alert_id, fa.transaction_id, fa.account_id,
                   fa.transaction_ref, fa.amount, fa.currency, fa.risk_level,
                   fa.detection_category, fa.reason, fa.investigation_status,
                   fa.created_at, ba.bank_name,
                   RIGHT(ba.account_number, 4) AS account_last4
            FROM fraud_alerts AS fa
            LEFT JOIN bank_accounts AS ba
              ON ba.account_id = fa.account_id AND ba.user_id = fa.user_id
            WHERE fa.user_id = %s
              AND fa.created_at >= %s
              AND fa.created_at < DATE_ADD(%s, INTERVAL 1 DAY)
            ORDER BY fa.created_at DESC, fa.alert_id DESC
            """,
            date_params,
        )
        fraud_alerts = cursor.fetchall()

        cursor.execute(
            """
            SELECT t.transaction_id, t.transaction_reference,
                   t.transaction_type, t.amount, t.transaction_fee,
                   t.transaction_date, t.transaction_status, t.description,
                   t.fee_description, t.security_status, t.currency,
                   t.fee_parent_transaction_id, ba.bank_name,
                   RIGHT(ba.account_number, 4) AS account_last4,
                   legacy.bank_name AS legacy_bank_name,
                   legacy.account_last4 AS legacy_account_last4,
                   (SELECT COUNT(*) FROM authorizations AS a
                    WHERE a.transaction_id = t.transaction_id)
                       AS authorization_count,
                   (SELECT COUNT(*) FROM authorizations AS a
                    WHERE a.transaction_id = t.transaction_id
                      AND a.customer_id = t.customer_id
                      AND a.transaction_reference = t.transaction_reference
                      AND a.authorization_status = 'authorized')
                       AS valid_authorization_count,
                   (SELECT COUNT(*) FROM transactions AS duplicate
                    WHERE duplicate.customer_id = t.customer_id
                      AND duplicate.transaction_reference = t.transaction_reference)
                       AS duplicate_reference_count,
                   EXISTS (
                     SELECT 1 FROM transactions AS repeated
                     WHERE repeated.customer_id = t.customer_id
                       AND repeated.bank_account_id = t.bank_account_id
                       AND repeated.transaction_id <> t.transaction_id
                       AND repeated.transaction_type = t.transaction_type
                       AND repeated.amount = t.amount
                       AND repeated.transaction_status = 'successful'
                       AND repeated.fee_parent_transaction_id IS NULL
                       AND repeated.transaction_date BETWEEN
                           DATE_SUB(t.transaction_date, INTERVAL 5 MINUTE)
                           AND DATE_ADD(t.transaction_date, INTERVAL 5 MINUTE)
                   ) AS is_repeated
            FROM transactions AS t
            LEFT JOIN bank_accounts AS ba
              ON ba.account_id = t.bank_account_id AND ba.user_id = t.customer_id
            LEFT JOIN accounts AS legacy
              ON legacy.account_id = t.account_id AND legacy.user_id = t.customer_id
            WHERE t.customer_id = %s
              AND t.transaction_date >= %s
              AND t.transaction_date < DATE_ADD(%s, INTERVAL 1 DAY)
              AND t.transaction_status = 'successful'
              AND (t.transaction_type = 'withdrawal'
                   OR (t.transaction_type = 'bank_fee'
                       AND t.fee_parent_transaction_id IS NULL))
            ORDER BY t.transaction_date DESC, t.transaction_id DESC
            """,
            date_params,
        )
        deductions = cursor.fetchall()
        for record in deductions:
            record["bank_name"] = record["bank_name"] or record["legacy_bank_name"]
            record["account_last4"] = (
                record["account_last4"] or record["legacy_account_last4"]
            )
            record["review_flags"] = _classify_deduction(record)

        cursor.execute(
            """
            SELECT report.report_id, report.transaction_id,
                   report.transaction_reference, report.explanation,
                   report.report_status, report.created_at,
                   t.transaction_type, t.amount, t.currency,
                   COALESCE(ba.bank_name, legacy.bank_name) AS bank_name,
                   COALESCE(RIGHT(ba.account_number, 4), legacy.account_last4)
                       AS account_last4
            FROM transaction_authorization_reports AS report
            JOIN transactions AS t
              ON t.transaction_id = report.transaction_id
             AND t.customer_id = report.customer_id
            LEFT JOIN bank_accounts AS ba
              ON ba.account_id = t.bank_account_id AND ba.user_id = t.customer_id
            LEFT JOIN accounts AS legacy
              ON legacy.account_id = t.account_id AND legacy.user_id = t.customer_id
            WHERE report.customer_id = %s
              AND report.created_at >= %s
              AND report.created_at < DATE_ADD(%s, INTERVAL 1 DAY)
            ORDER BY report.created_at DESC
            """,
            date_params,
        )
        unauthorized_reports = cursor.fetchall()

        cursor.execute(
            """
            SELECT pa.action_id, pa.account_id, pa.transaction_id,
                   pa.alert_id, pa.action_type, pa.reason, pa.status,
                   pa.administrator_response, pa.created_at,
                   ba.bank_name, RIGHT(ba.account_number, 4) AS account_last4,
                   t.transaction_reference
            FROM protective_actions AS pa
            JOIN bank_accounts AS ba
              ON ba.account_id = pa.account_id AND ba.user_id = pa.customer_id
            LEFT JOIN transactions AS t
              ON t.transaction_id = pa.transaction_id
             AND t.customer_id = pa.customer_id
            WHERE pa.customer_id = %s
              AND pa.created_at >= %s
              AND pa.created_at < DATE_ADD(%s, INTERVAL 1 DAY)
            ORDER BY pa.created_at DESC, pa.action_id DESC
            """,
            date_params,
        )
        protective_actions = cursor.fetchall()

        cursor.execute(
            """
            SELECT account_id, bank_name,
                   RIGHT(account_number, 4) AS account_last4,
                   account_type, currency, balance, opening_balance,
                   opening_balance_date, monitoring_status
            FROM bank_accounts
            WHERE user_id = %s
            ORDER BY created_at DESC, account_id DESC
            """,
            (user_id,),
        )
        accounts = cursor.fetchall()
    finally:
        close_database_resources(cursor, connection)

    # Reconciliation compares the current stored balance with the full ledger
    # since each account's opening-balance baseline, independent of report dates.
    fraud_scan_data = fetch_fraud_scan_data(user_id)
    reconciliation_findings = [
        finding
        for finding in analyze_fraud_data(fraud_scan_data)
        if finding["detection_category"]
        in {"balance_reconciliation", "unexplained_small_deduction"}
    ]
    account_map = {account["account_id"]: account for account in accounts}
    for finding in reconciliation_findings:
        account = account_map.get(finding["account_id"])
        finding["bank_name"] = account["bank_name"] if account else "Simulated account"
        finding["account_last4"] = account["account_last4"] if account else None

    return {
        "customer": customer,
        "summary": {
            **transaction_summary,
            **fraud_summary,
            **action_summary,
        },
        "type_distribution": type_distribution,
        "daily_activity": daily_activity,
        "monthly_transactions": monthly_transactions,
        "transactions": transactions,
        "daily_fraud": daily_fraud,
        "fraud_alerts": fraud_alerts,
        "deductions": deductions,
        "unauthorized_reports": unauthorized_reports,
        "protective_actions": protective_actions,
        "accounts": accounts,
        "reconciliation_findings": reconciliation_findings,
    }
