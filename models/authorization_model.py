"""Authorization verification and customer transaction-report persistence."""

import mysql.connector

from database import close_database_resources, get_connection


def _authorization_filter_sql(status):
    filters = {
        "authorized": "verification_status = 'Authorized'",
        "pending": "verification_status = 'Pending Verification' AND missing_authorization = 0",
        "missing": "missing_authorization = 1",
        "failed": "verification_status = 'Verification Failed'",
        "unauthorized": "verification_status = 'Unauthorized Record Found'",
    }
    return filters.get(status)


def list_customer_authorizations(user_id, status=""):
    filter_sql = _authorization_filter_sql(status)
    outer_filter = " WHERE " + filter_sql if filter_sql else ""
    connection = get_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        cursor.execute(
            """
            SELECT records.*
            FROM (
                SELECT t.transaction_id, t.transaction_reference,
                       t.transaction_type, t.amount, t.transaction_date,
                       t.transaction_status, t.description, t.customer_id,
                       COALESCE(bank.bank_name, legacy_bank.bank_name) AS bank_name,
                       COALESCE(
                           RIGHT(bank.account_number, 4),
                           legacy_bank.account_last4
                       ) AS account_last4,
                       COALESCE(auth_summary.authorization_count, 0)
                           AS authorization_count,
                       auth.authorization_method, auth.authorization_status,
                       auth.authorization_date,
                       (SELECT COUNT(*) FROM authorizations AS duplicate_ref
                        WHERE duplicate_ref.transaction_reference =
                              auth.transaction_reference)
                           AS authorization_reference_count,
                       (auth_summary.authorization_count IS NULL)
                           AS missing_authorization,
                       CASE
                           WHEN auth_summary.authorization_count IS NULL
                               THEN 'Pending Verification'
                           WHEN auth_summary.authorization_count > 1
                               OR (SELECT COUNT(*) FROM authorizations AS duplicate_ref
                                   WHERE duplicate_ref.transaction_reference =
                                         auth.transaction_reference) > 1
                               THEN 'Verification Failed'
                           WHEN auth.customer_id <> t.customer_id
                               OR auth.transaction_reference <> t.transaction_reference
                               THEN 'Unauthorized Record Found'
                           WHEN auth.authorization_status = 'authorized'
                               THEN 'Authorized'
                           WHEN auth.authorization_status = 'pending'
                               THEN 'Pending Verification'
                           ELSE 'Unauthorized Record Found'
                       END AS verification_status
                FROM transactions AS t
                LEFT JOIN bank_accounts AS bank
                    ON bank.account_id = t.bank_account_id
                LEFT JOIN accounts AS legacy_bank
                    ON legacy_bank.account_id = t.account_id
                LEFT JOIN (
                    SELECT transaction_id, COUNT(*) AS authorization_count,
                           MIN(authorization_id) AS first_authorization_id
                    FROM authorizations
                    GROUP BY transaction_id
                ) AS auth_summary ON auth_summary.transaction_id = t.transaction_id
                LEFT JOIN authorizations AS auth
                    ON auth.authorization_id = auth_summary.first_authorization_id
                WHERE t.customer_id = %s
            ) AS records
            """
            + outer_filter
            + " ORDER BY transaction_date DESC, transaction_id DESC",
            (user_id,),
        )
        return cursor.fetchall()
    finally:
        close_database_resources(cursor, connection)


def verify_customer_transaction_authorization(user_id, transaction_id):
    connection = get_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        connection.start_transaction()
        cursor.execute(
            """
            SELECT transaction_id, customer_id, transaction_reference,
                   transaction_type, amount, transaction_date,
                   transaction_status, description, bank_account_id, account_id
            FROM transactions
            WHERE transaction_id = %s AND customer_id = %s
            FOR UPDATE
            """,
            (transaction_id, user_id),
        )
        transaction = cursor.fetchone()
        if transaction is None:
            connection.rollback()
            return None
        if transaction["bank_account_id"] is not None:
            cursor.execute(
                """
                SELECT bank_name, RIGHT(account_number, 4) AS account_last4
                FROM bank_accounts
                WHERE account_id = %s AND user_id = %s
                """,
                (transaction["bank_account_id"], user_id),
            )
        elif transaction["account_id"] is not None:
            cursor.execute(
                """
                SELECT bank_name, account_last4
                FROM accounts
                WHERE account_id = %s AND user_id = %s
                """,
                (transaction["account_id"], user_id),
            )
        else:
            cursor.execute("SELECT NULL AS bank_name, NULL AS account_last4", ())
        account = cursor.fetchone()
        if account:
            transaction.update(account)

        cursor.execute(
            """
            SELECT authorization_id, transaction_id, transaction_reference,
                   customer_id, authorization_method, authorization_status,
                   authorization_date
            FROM authorizations
            WHERE transaction_id = %s
            ORDER BY authorization_id
            FOR UPDATE
            """,
            (transaction_id,),
        )
        authorizations = cursor.fetchall()
        if not authorizations:
            verification_status = "Pending Verification"
            investigation_reason = "missing_authorization"
        elif len(authorizations) > 1:
            verification_status = "Verification Failed"
            investigation_reason = "duplicate_authorization"
        else:
            authorization = authorizations[0]
            transaction["authorization"] = authorization
            cursor.execute(
                """
                SELECT COUNT(*) AS reference_count
                FROM authorizations
                WHERE transaction_reference = %s
                """,
                (authorization["transaction_reference"],),
            )
            duplicate_reference = cursor.fetchone()["reference_count"] > 1
            transaction["authorization_reference_count"] = (
                2 if duplicate_reference else 1
            )
            if duplicate_reference:
                verification_status = "Verification Failed"
                investigation_reason = "duplicate_authorization_reference"
            elif (
                authorization["customer_id"] != transaction["customer_id"]
                or authorization["transaction_reference"]
                != transaction["transaction_reference"]
            ):
                verification_status = "Unauthorized Record Found"
                investigation_reason = "authorization_mismatch"
            elif authorization["authorization_status"] == "authorized":
                verification_status = "Authorized"
                investigation_reason = None
            elif authorization["authorization_status"] == "pending":
                verification_status = "Pending Verification"
                investigation_reason = None
            else:
                verification_status = "Unauthorized Record Found"
                investigation_reason = "authorization_not_valid"

        transaction["verification_status"] = verification_status
        transaction["authorization_count"] = len(authorizations)
        if investigation_reason:
            cursor.execute(
                """
                UPDATE transactions
                SET investigation_flagged = 1, investigation_reason = %s
                WHERE transaction_id = %s AND customer_id = %s
                """,
                (investigation_reason, transaction_id, user_id),
            )
        cursor.execute(
            """
            INSERT INTO authorization_audit_logs (
                transaction_id, actor_user_id, action, result, detail
            )
            VALUES (%s, %s, 'verification_checked', %s, %s)
            """,
            (
                transaction_id,
                user_id,
                verification_status,
                f"{len(authorizations)} authorization record(s) checked",
            ),
        )
        connection.commit()
        return transaction
    except Exception:
        connection.rollback()
        raise
    finally:
        close_database_resources(cursor, connection)


def report_customer_unrecognized_transaction(user_id, transaction_id, explanation):
    connection = get_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        connection.start_transaction()
        cursor.execute(
            """
            SELECT transaction_id, transaction_reference
            FROM transactions
            WHERE transaction_id = %s AND customer_id = %s
            FOR UPDATE
            """,
            (transaction_id, user_id),
        )
        transaction = cursor.fetchone()
        if transaction is None:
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
                transaction_id,
                user_id,
                transaction["transaction_reference"],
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
            (transaction_id, user_id),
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
                f"Your report for transaction {transaction['transaction_reference']} was recorded for review.",
            ),
        )
        cursor.execute(
            """
            INSERT INTO authorization_audit_logs (
                transaction_id, actor_user_id, action, result, detail
            )
            VALUES (%s, %s, 'customer_reported_unrecognized',
                    'investigation_opened', %s)
            """,
            (
                transaction_id,
                user_id,
                "Customer submitted an unrecognized transaction report",
            ),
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


def list_authorization_investigations():
    connection = get_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        cursor.execute(
            """
            SELECT t.transaction_id, t.transaction_reference,
                   t.customer_id, u.full_name, t.transaction_type, t.amount,
                   t.transaction_date, t.investigation_reason,
                   (SELECT COUNT(*) FROM authorizations AS a
                    WHERE a.transaction_id = t.transaction_id)
                       AS authorization_count,
                   CASE
                       WHEN NOT EXISTS (
                           SELECT 1 FROM authorizations AS a
                           WHERE a.transaction_id = t.transaction_id
                       ) THEN 'missing_authorization'
                       WHEN (SELECT COUNT(*) FROM authorizations AS a
                             WHERE a.transaction_id = t.transaction_id) > 1
                           THEN 'duplicate_authorization'
                       WHEN EXISTS (
                           SELECT 1 FROM authorizations AS a
                           WHERE a.transaction_id = t.transaction_id
                             AND (a.customer_id <> t.customer_id
                               OR a.transaction_reference <> t.transaction_reference)
                       ) THEN 'authorization_mismatch'
                       WHEN EXISTS (
                           SELECT 1 FROM authorizations AS a
                           WHERE a.transaction_id = t.transaction_id
                             AND a.authorization_status = 'rejected'
                       ) THEN 'authorization_not_valid'
                       WHEN t.investigation_reason IS NOT NULL
                           THEN t.investigation_reason
                       ELSE 'duplicate_authorization_reference'
                   END AS review_reason,
                   r.explanation AS customer_report,
                   r.created_at AS report_created_at
            FROM transactions AS t
            JOIN users AS u ON u.user_id = t.customer_id
            LEFT JOIN transaction_authorization_reports AS r
                ON r.transaction_id = t.transaction_id
               AND r.customer_id = t.customer_id
            WHERE t.investigation_flagged = 1
               OR NOT EXISTS (
                    SELECT 1 FROM authorizations AS a
                    WHERE a.transaction_id = t.transaction_id
               )
               OR (SELECT COUNT(*) FROM authorizations AS a
                   WHERE a.transaction_id = t.transaction_id) > 1
               OR EXISTS (
                    SELECT 1 FROM authorizations AS a
                    WHERE a.transaction_id = t.transaction_id
                      AND (a.customer_id <> t.customer_id
                        OR a.transaction_reference <> t.transaction_reference
                        OR a.authorization_status = 'rejected')
               )
               OR EXISTS (
                    SELECT 1 FROM authorizations AS a
                    WHERE a.transaction_reference = t.transaction_reference
                    GROUP BY a.transaction_reference
                    HAVING COUNT(*) > 1
               )
            ORDER BY t.transaction_date DESC, t.transaction_id DESC
            """
        )
        return cursor.fetchall()
    finally:
        close_database_resources(cursor, connection)
