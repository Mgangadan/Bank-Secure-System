"""Rule-based fraud screening for BANKGUARD simulated transaction records."""

from collections import Counter, defaultdict
from datetime import timedelta
from decimal import Decimal
import math

from flask import current_app, has_app_context

from models.fraud_model import (
    fetch_fraud_scan_data,
    record_fraud_detection_failure,
    save_fraud_alerts,
)

DEFAULT_THRESHOLDS = {
    "large_transaction_amount": Decimal("500000.00"),
    "small_deduction_maximum": Decimal("10.00"),
    "repeat_withdrawal_window_minutes": 10,
    "repeat_withdrawal_count": 3,
    "repeated_deduction_window_minutes": 5,
    "transaction_frequency_window_minutes": 15,
    "transaction_frequency_count": 8,
    "pattern_minimum_history": 5,
    "pattern_standard_deviation_multiplier": 2.5,
    "medium_risk_score": 30,
    "high_risk_score": 60,
}

RULE_SCORES = {
    "missing_authorization": 20,
    "pending_authorization": 15,
    "inconsistent_authorization": 70,
    "duplicate_transaction_reference": 80,
    "possible_repeated_deduction": 45,
    "repeated_withdrawal_frequency": 40,
    "unusual_transaction_frequency": 25,
    "unusually_large_transaction": 35,
    "unusual_customer_pattern": 25,
    "undocumented_transaction_fee": 35,
    "unexplained_small_deduction": 50,
    "balance_reconciliation": 70,
}


def _thresholds(overrides=None):
    configured = {}
    if has_app_context():
        configured.update(
            current_app.config.get("FRAUD_DETECTION_THRESHOLDS", {})
        )
    configured.update(overrides or {})
    values = dict(DEFAULT_THRESHOLDS)
    values.update(configured)
    values["large_transaction_amount"] = Decimal(
        str(values["large_transaction_amount"])
    )
    values["small_deduction_maximum"] = Decimal(
        str(values["small_deduction_maximum"])
    )
    values["pattern_standard_deviation_multiplier"] = float(
        values["pattern_standard_deviation_multiplier"]
    )
    return values


def _risk_level(score, thresholds):
    if score >= thresholds["high_risk_score"]:
        return "high"
    if score >= thresholds["medium_risk_score"]:
        return "medium"
    return "low"


def _finding(transaction, category, reason, account_id=None, amount=None):
    transaction = transaction or {}
    score = RULE_SCORES[category]
    return {
        "transaction_id": transaction.get("transaction_id"),
        "user_id": transaction.get("customer_id", transaction.get("user_id")),
        "account_id": account_id or transaction.get("account_id"),
        "transaction_reference": transaction.get("transaction_reference")
        or f"ACCOUNT-{account_id or transaction.get('account_id') or 'RECON'}",
        "amount": amount if amount is not None else transaction.get("amount", Decimal("0.00")),
        "currency": transaction.get("currency", "KES"),
        "detection_category": category,
        "detection_key": f"{category}:{transaction.get('transaction_id') or 'account-' + str(account_id)}",
        "risk_score": score,
        "risk_level": None,
        "reason": reason,
    }


def _auth_findings(transactions, authorizations, findings):
    by_transaction = defaultdict(list)
    reference_counts = Counter(
        record["transaction_reference"]
        for record in authorizations
        if record.get("transaction_reference")
    )
    for authorization in authorizations:
        by_transaction[authorization["transaction_id"]].append(authorization)
    for transaction in transactions:
        records = by_transaction.get(transaction["transaction_id"], [])
        ref = transaction["transaction_reference"]
        if not records:
            if reference_counts[ref]:
                findings.append(
                    _finding(
                        transaction,
                        "inconsistent_authorization",
                        f"Authorization reference {ref} exists but is linked to a different transaction.",
                    )
                )
            else:
                findings.append(
                    _finding(
                        transaction,
                        "missing_authorization",
                        f"No matching simulated authorization record exists for {ref}. "
                        "This is a verification gap and is not proof of fraud.",
                    )
                )
            continue
        if len(records) != 1 or reference_counts[ref] > 1:
            findings.append(
                _finding(
                    transaction,
                    "inconsistent_authorization",
                    f"Authorization evidence for {ref} is duplicated and requires review.",
                )
            )
            continue
        authorization = records[0]
        if (
            authorization["customer_id"] != transaction["customer_id"]
            or authorization["transaction_reference"] != ref
        ):
            findings.append(
                _finding(
                    transaction,
                    "inconsistent_authorization",
                    f"Authorization evidence does not match the owner and reference for {ref}.",
                )
            )
        elif authorization["authorization_status"] == "pending":
            findings.append(
                _finding(
                    transaction,
                    "pending_authorization",
                    f"Authorization evidence for {ref} is still pending verification.",
                )
            )
        elif authorization["authorization_status"] != "authorized":
            findings.append(
                _finding(
                    transaction,
                    "inconsistent_authorization",
                    f"Authorization status for {ref} is not valid.",
                )
            )


def _transaction_findings(transactions, findings, thresholds):
    refs = defaultdict(list)
    customer_records = defaultdict(list)
    withdrawals = defaultdict(list)
    deductions = defaultdict(list)
    for transaction in transactions:
        refs[transaction["transaction_reference"]].append(transaction)
        if transaction["transaction_status"] != "successful":
            continue
        if transaction.get("fee_parent_transaction_id") is None:
            customer_records[transaction["customer_id"]].append(transaction)
        if transaction["transaction_type"] == "withdrawal":
            withdrawals[(transaction["customer_id"], transaction["account_id"])].append(
                transaction
            )
        if (
            transaction["transaction_type"] in {"withdrawal", "bank_fee"}
            and transaction.get("fee_parent_transaction_id") is None
            and transaction.get("account_id") is not None
        ):
            deductions[
                (transaction["customer_id"], transaction["account_id"])
            ].append(transaction)
        fee = transaction.get("transaction_fee") or Decimal("0.00")
        if fee > 0 and not (transaction.get("fee_description") or "").strip():
            findings.append(
                _finding(
                    transaction,
                    "undocumented_transaction_fee",
                    f"Transaction {transaction['transaction_reference']} includes a fee "
                    "without a recorded explanation.",
                )
            )
        if transaction["transaction_type"] != "bank_fee" and transaction["amount"] >= thresholds[
            "large_transaction_amount"
        ]:
            findings.append(
                _finding(
                    transaction,
                    "unusually_large_transaction",
                    f"Amount KSh {transaction['amount']:,.2f} exceeds the configured large-transaction threshold.",
                )
            )

    for reference, matching in refs.items():
        if len(matching) > 1:
            for transaction in matching:
                findings.append(
                    _finding(
                        transaction,
                        "duplicate_transaction_reference",
                        f"Transaction reference {reference} appears more than once.",
                    )
                )

    repeated_window = timedelta(
        minutes=thresholds["repeated_deduction_window_minutes"]
    )
    for records in deductions.values():
        records.sort(key=lambda item: item["transaction_date"])
        for index, current in enumerate(records):
            for previous in reversed(records[:index]):
                elapsed = current["transaction_date"] - previous["transaction_date"]
                if elapsed > repeated_window:
                    break
                if (
                    current["transaction_type"] == previous["transaction_type"]
                    and current["amount"] == previous["amount"]
                    and current["transaction_reference"]
                    != previous["transaction_reference"]
                ):
                    findings.append(
                        _finding(
                            current,
                            "possible_repeated_deduction",
                            f"Similar {current['transaction_type']} deductions of "
                            f"KSh {current['amount']:,.2f} were recorded within "
                            f"{thresholds['repeated_deduction_window_minutes']} minutes "
                            "on the same account. Same amounts alone are not treated as duplicates.",
                        )
                    )
                    break

    withdrawal_window = timedelta(
        minutes=thresholds["repeat_withdrawal_window_minutes"]
    )
    for records in withdrawals.values():
        records.sort(key=lambda item: item["transaction_date"])
        for index, transaction in enumerate(records):
            count = sum(
                transaction["transaction_date"] - previous["transaction_date"]
                <= withdrawal_window
                for previous in records[: index + 1]
            )
            if count >= thresholds["repeat_withdrawal_count"]:
                findings.append(
                    _finding(
                        transaction,
                        "repeated_withdrawal_frequency",
                        f"{count} withdrawals were recorded on this account within "
                        f"{thresholds['repeat_withdrawal_window_minutes']} minutes.",
                    )
                )

    frequency_window = timedelta(
        minutes=thresholds["transaction_frequency_window_minutes"]
    )
    minimum_frequency = thresholds["transaction_frequency_count"]
    for records in customer_records.values():
        records.sort(key=lambda item: item["transaction_date"])
        for index, transaction in enumerate(records):
            count = sum(
                transaction["transaction_date"] - previous["transaction_date"]
                <= frequency_window
                for previous in records[: index + 1]
            )
            if count >= minimum_frequency:
                findings.append(
                    _finding(
                        transaction,
                        "unusual_transaction_frequency",
                        f"{count} customer transactions occurred within "
                        f"{thresholds['transaction_frequency_window_minutes']} minutes.",
                    )
                )

    for records in customer_records.values():
        records.sort(key=lambda item: item["transaction_date"])
        for index, transaction in enumerate(records):
            history = [
                float(previous["amount"])
                for previous in records[:index]
                if previous["transaction_type"] == transaction["transaction_type"]
                and previous["transaction_type"] != "bank_fee"
            ]
            minimum_history = thresholds["pattern_minimum_history"]
            if len(history) < minimum_history:
                continue
            mean = sum(history) / len(history)
            deviation = math.sqrt(
                sum((value - mean) ** 2 for value in history) / len(history)
            )
            unusual_at = mean + (
                thresholds["pattern_standard_deviation_multiplier"] * deviation
            )
            if float(transaction["amount"]) > unusual_at:
                findings.append(
                    _finding(
                        transaction,
                        "unusual_customer_pattern",
                        f"Amount KSh {transaction['amount']:,.2f} is unusually high "
                        "compared with this customer's prior transactions of the same type.",
                    )
                )


def _reconciliation_findings(data, findings, thresholds):
    transactions_by_account = defaultdict(list)
    adjustments_by_account = defaultdict(Decimal)
    for transaction in data["transactions"]:
        source_id = transaction.get("account_id")
        if source_id is not None:
            transactions_by_account[source_id].append(transaction)
        destination_id = transaction.get("destination_bank_account_id")
        if destination_id is not None:
            transactions_by_account[destination_id].append(transaction)
    for adjustment in data["adjustments"]:
        adjustments_by_account[adjustment["account_id"]] += adjustment["amount"]

    for account in data["accounts"]:
        if account["currency"] != "KES":
            continue
        account_id = account["account_id"]
        expected = account["opening_balance"] + adjustments_by_account[account_id]
        related = transactions_by_account[account_id]
        latest = None
        for transaction in related:
            if transaction["transaction_status"] != "successful":
                continue
            if transaction["transaction_date"] < account["opening_balance_date"]:
                continue
            transaction_type = transaction["transaction_type"]
            amount = transaction["amount"]
            fee = transaction["transaction_fee"] or Decimal("0.00")
            source_id = transaction.get("account_id")
            if source_id == account_id:
                if transaction_type == "deposit":
                    expected += amount - fee
                elif transaction_type in {"withdrawal", "transfer"}:
                    expected -= amount + fee
                elif (
                    transaction_type == "bank_fee"
                    and transaction.get("fee_parent_transaction_id") is None
                ):
                    expected -= amount
            if transaction.get("destination_bank_account_id") == account_id:
                expected += amount
            if latest is None or transaction["transaction_date"] > latest["transaction_date"]:
                latest = transaction

        difference = account["balance"] - expected
        if difference == 0:
            continue
        if difference < 0 and abs(difference) <= thresholds["small_deduction_maximum"]:
            category = "unexplained_small_deduction"
            reason = (
                f"Stored balance is KSh {abs(difference):,.2f} below the expected "
                "balance after recorded transactions, disclosed fees and approved adjustments."
            )
        else:
            category = "balance_reconciliation"
            reason = (
                f"Stored balance differs from the calculated balance by "
                f"KSh {difference:,.2f} after recorded transactions, disclosed fees "
                "and approved adjustments."
            )
        finding = _finding(
            latest or {"user_id": account["user_id"], "currency": account["currency"]},
            category,
            reason,
            account_id=account_id,
            amount=abs(difference),
        )
        finding["transaction_reference"] = (
            latest["transaction_reference"]
            if latest
            else f"ACCOUNT-{account_id}-RECON"
        )
        findings.append(finding)


def analyze_fraud_data(data, threshold_overrides=None):
    thresholds = _thresholds(threshold_overrides)
    findings = []
    transactions = data["transactions"]
    _auth_findings(transactions, data["authorizations"], findings)
    _transaction_findings(transactions, findings, thresholds)
    _reconciliation_findings(data, findings, thresholds)
    for finding in findings:
        finding["risk_level"] = _risk_level(finding["risk_score"], thresholds)
    return findings


def run_fraud_scan(user_id=None):
    data = fetch_fraud_scan_data(user_id)
    findings = analyze_fraud_data(data)
    created_alerts = save_fraud_alerts(findings)
    return {
        "findings": findings,
        "alert_count": created_alerts,
        "scanned_transactions": len(data["transactions"]),
        "scanned_accounts": len(data["accounts"]),
    }


def monitor_new_transaction(user_id, transaction_id):
    result = run_fraud_scan(user_id)
    result["trigger_transaction_id"] = transaction_id
    return result


def handle_detection_failure(user_id, transaction_id, operation, error):
    if has_app_context():
        current_app.logger.exception(
            "Fraud detection failed during %s for transaction %s",
            operation,
            transaction_id,
        )
    try:
        record_fraud_detection_failure(
            user_id,
            transaction_id,
            operation,
            error,
        )
    except Exception:
        if has_app_context():
            current_app.logger.exception(
                "Unable to persist fraud detection failure for transaction %s",
                transaction_id,
            )


