import csv
import io
from calendar import monthrange
from datetime import date, datetime, timedelta
from functools import wraps

import mysql.connector
from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    make_response,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from models.report_model import load_customer_reports
from routes.auth_routes import login_required

report_bp = Blueprint("reports", __name__)
REPORT_TYPES = {"transactions", "fraud", "deductions", "security"}
PERIOD_LABELS = {
    "today": "Today",
    "last7": "Last 7 days",
    "last30": "Last 30 days",
    "last3months": "Last 3 months",
    "thisyear": "This year",
    "custom": "Custom date range",
}


def _customer_required(view):
    @wraps(view)
    @login_required
    def wrapped_view(*args, **kwargs):
        if session.get("role") != "customer":
            abort(403)
        return view(*args, **kwargs)

    return wrapped_view


def _subtract_months(value, months):
    month_index = value.month - months
    year = value.year + (month_index - 1) // 12
    month = (month_index - 1) % 12 + 1
    day = min(value.day, monthrange(year, month)[1])
    return date(year, month, day)


def _resolve_period():
    period = request.args.get("period", "last30").strip()
    today = date.today()
    if period == "today":
        return period, today, today
    if period == "last7":
        return period, today - timedelta(days=6), today
    if period == "last30":
        return period, today - timedelta(days=29), today
    if period == "last3months":
        return period, _subtract_months(today, 3), today
    if period == "thisyear":
        return period, date(today.year, 1, 1), today
    if period != "custom":
        raise ValueError("Choose a valid reporting period.")

    try:
        start_date = date.fromisoformat(request.args.get("start_date", ""))
        end_date = date.fromisoformat(request.args.get("end_date", ""))
    except ValueError as error:
        raise ValueError("Enter valid start and end dates.") from error
    if start_date > end_date:
        raise ValueError("The start date must be on or before the end date.")
    if end_date > today:
        raise ValueError("The end date cannot be in the future.")
    if end_date - start_date > timedelta(days=365):
        raise ValueError("Choose a date range of 366 days or fewer.")
    return period, start_date, end_date


def _report_data_or_error():
    try:
        period, start_date, end_date = _resolve_period()
    except ValueError as error:
        flash(str(error), "error")
        return None
    try:
        data = load_customer_reports(session["user_id"], start_date, end_date)
    except (mysql.connector.Error, ConnectionError):
        current_app.logger.exception("Unable to load customer reports")
        return "database_error"
    if data is None:
        abort(404)
    data["period"] = period
    data["period_label"] = PERIOD_LABELS[period]
    data["start_date"] = start_date
    data["end_date"] = end_date
    data["today"] = date.today()
    data["generated_at"] = datetime.now()
    data["chart_data"] = _chart_data(data, start_date, end_date)
    return data


def _chart_data(data, start_date, end_date):
    day_count = (end_date - start_date).days + 1
    labels = [
        start_date + timedelta(days=index)
        for index in range(day_count)
    ]
    indexes = {value: index for index, value in enumerate(labels)}
    transaction_types = ("deposit", "withdrawal", "transfer", "bank_fee")
    activity = {
        transaction_type: [0] * day_count
        for transaction_type in transaction_types
    }
    activity_counts = {
        transaction_type: [0] * day_count
        for transaction_type in transaction_types
    }
    fee_series = [0] * day_count
    for row in data["daily_activity"]:
        activity_date = row["activity_date"]
        if isinstance(activity_date, datetime):
            activity_date = activity_date.date()
        index = indexes.get(activity_date)
        transaction_type = row["transaction_type"]
        if index is None or transaction_type not in activity:
            continue
        activity[transaction_type][index] = float(row["total_amount"] or 0)
        activity_counts[transaction_type][index] = int(row["transaction_count"] or 0)
        fee_series[index] += float(row["recorded_fees"] or 0)

    fraud_series = {
        risk: [0] * day_count for risk in ("high", "medium", "low")
    }
    for row in data["daily_fraud"]:
        activity_date = row["activity_date"]
        if isinstance(activity_date, datetime):
            activity_date = activity_date.date()
        index = indexes.get(activity_date)
        if index is not None and row["risk_level"] in fraud_series:
            fraud_series[row["risk_level"]][index] = int(row["alert_count"])

    monthly = data["monthly_transactions"]
    return {
        "labels": [value.strftime("%b %d") for value in labels],
        "deposits": activity["deposit"],
        "withdrawals": activity["withdrawal"],
        "transfers": activity["transfer"],
        "bank_fees": activity["bank_fee"],
        "transaction_counts": [
            sum(values[index] for values in activity_counts.values())
            for index in range(day_count)
        ],
        "deductions": [
            activity["withdrawal"][index] + activity["bank_fee"][index]
            for index in range(day_count)
        ],
        "fees": fee_series,
        "fraud_high": fraud_series["high"],
        "fraud_medium": fraud_series["medium"],
        "fraud_low": fraud_series["low"],
        "type_labels": [
            row["transaction_type"].replace("_", " ").title()
            for row in data["type_distribution"]
        ],
        "type_counts": [int(row["transaction_count"]) for row in data["type_distribution"]],
        "months": [row["activity_month"] for row in monthly],
        "monthly_deposits": [float(row["deposits"] or 0) for row in monthly],
        "monthly_withdrawals": [float(row["withdrawals"] or 0) for row in monthly],
        "monthly_fees": [float(row["recorded_fees"] or 0) for row in monthly],
    }


def _load_page(report_type=None):
    data = _report_data_or_error()
    if data is None:
        return redirect(url_for(request.endpoint, period="last30"))
    if data == "database_error":
        return render_template(
            "errors/500.html",
            message="Report data is temporarily unavailable.",
        ), 503
    return render_template(
        "customer/reports.html" if report_type is None else "customer/report_detail.html",
        data=data,
        report_type=report_type,
    )


@report_bp.get("/reports")
@_customer_required
def reports():
    return _load_page()


@report_bp.get("/reports/transactions")
@_customer_required
def transaction_report():
    return _load_page("transactions")


@report_bp.get("/reports/fraud")
@_customer_required
def fraud_report():
    return _load_page("fraud")


@report_bp.get("/reports/deductions")
@_customer_required
def deduction_report():
    return _load_page("deductions")


@report_bp.get("/reports/security")
@_customer_required
def security_report():
    return _load_page("security")


def _csv_cell(value):
    if value is None:
        return ""
    if isinstance(value, (date, datetime)):
        return value.isoformat(sep=" ") if isinstance(value, datetime) else value.isoformat()
    text = str(value)
    if text.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + text
    return text


def _export_rows(report_type, data):
    if report_type == "transactions":
        rows = [
            ["Reference", "Date", "Type", "Amount", "Currency", "Status",
             "Account", "Account last four", "Destination", "Destination last four",
             "Recorded fee", "Security status", "Description"],
        ]
        rows.extend(
            [
                transaction["transaction_reference"],
                transaction["transaction_date"],
                transaction["transaction_type"],
                transaction["amount"],
                transaction["currency"],
                transaction["transaction_status"],
                transaction["bank_name"],
                transaction["account_last4"],
                transaction["destination_bank_name"],
                transaction["destination_last4"],
                transaction["transaction_fee"],
                transaction["security_status"],
                transaction["description"],
            ]
            for transaction in data["transactions"]
        )
        return rows
    if report_type == "fraud":
        rows = [["Alert reference", "Date", "Risk", "Category", "Status",
                 "Amount", "Currency", "Bank", "Account last four", "Reason"]]
        rows.extend(
            [
                alert["transaction_ref"], alert["created_at"], alert["risk_level"],
                alert["detection_category"], alert["investigation_status"],
                alert["amount"], alert["currency"], alert["bank_name"],
                alert["account_last4"], alert["reason"],
            ]
            for alert in data["fraud_alerts"]
        )
        return rows
    if report_type == "deductions":
        rows = [["Reference", "Date", "Type", "Amount", "Currency", "Bank",
                 "Account last four", "Review findings"]]
        rows.extend(
            [
                record["transaction_reference"], record["transaction_date"],
                record["transaction_type"], record["amount"], record["currency"],
                record["bank_name"], record["account_last4"],
                "; ".join(record["review_flags"]),
            ]
            for record in data["deductions"]
        )
        rows.append([])
        rows.append(["Balance reconciliation", "Account", "Difference", "Currency", "Details"])
        rows.extend(
            [
                finding["transaction_reference"],
                "{} •••• {}".format(finding["bank_name"], finding["account_last4"] or "----"),
                finding["amount"],
                finding["currency"],
                finding["reason"],
            ]
            for finding in data["reconciliation_findings"]
        )
        return rows
    rows = [["Account", "Account last four", "Type", "Balance", "Currency", "Monitoring"]]
    rows.extend(
        [
            account["bank_name"], account["account_last4"], account["account_type"],
            account["balance"], account["currency"], account["monitoring_status"],
        ]
        for account in data["accounts"]
    )
    rows.append([])
    rows.append(["Action type", "Date", "Status", "Account", "Account last four",
                 "Transaction", "Reason", "Administrator response"])
    rows.extend(
        [
            action["action_type"], action["created_at"], action["status"],
            action["bank_name"], action["account_last4"],
            action["transaction_reference"], action["reason"],
            action["administrator_response"],
        ]
        for action in data["protective_actions"]
    )
    return rows


@report_bp.get("/reports/export/csv")
@_customer_required
def export_csv():
    report_type = request.args.get("report", "transactions").strip()
    if report_type not in REPORT_TYPES:
        abort(400)
    data = _report_data_or_error()
    if data is None:
        return redirect(url_for("reports.reports", period="last30"))
    if data == "database_error":
        return render_template(
            "errors/500.html",
            message="The report could not be exported right now.",
        ), 503

    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow([_csv_cell("BANKGUARD " + report_type.title() + " report")])
    writer.writerow(["Customer", _csv_cell(data["customer"]["full_name"])])
    writer.writerow(["Reporting period", data["period_label"]])
    writer.writerow(["From", data["start_date"], "To", data["end_date"]])
    writer.writerow(["Generated at", data["generated_at"]])
    writer.writerow([])
    for row in _export_rows(report_type, data):
        writer.writerow([_csv_cell(value) for value in row])

    response = make_response(output.getvalue())
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    response.headers["Content-Disposition"] = (
        f"attachment; filename=bankguard-{report_type}-{date.today().isoformat()}.csv"
    )
    return response


@report_bp.get("/reports/export/pdf")
@_customer_required
def export_pdf():
    report_type = request.args.get("report", "transactions").strip()
    if report_type not in REPORT_TYPES:
        abort(400)
    data = _report_data_or_error()
    if data is None:
        return redirect(url_for("reports.reports", period="last30"))
    if data == "database_error":
        return render_template(
            "errors/500.html",
            message="The report could not be prepared for printing.",
        ), 503
    return render_template(
        "customer/report_print.html",
        data=data,
        report_type=report_type,
        rows=_export_rows(report_type, data),
    )
