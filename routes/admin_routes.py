import csv
import io
import re
from datetime import date, datetime, timedelta
from decimal import Decimal, InvalidOperation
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

from models.fraud_model import (
    create_valid_account_adjustment,
    list_admin_fraud_alerts,
    list_open_detection_failures,
    record_fraud_investigation_decision,
)
from models.admin_model import (
    get_admin_customer_detail,
    get_admin_dashboard_data,
    get_admin_fraud_case,
    list_admin_customers,
    load_admin_report,
    record_admin_action,
    record_admin_login,
    set_customer_account_status,
)
from models.security_model import (
    list_admin_protective_actions,
    update_protective_action_decision,
)
from models.user_model import find_user_by_login, verify_password
from routes.auth_routes import limiter
from services.fraud_detection import handle_detection_failure, run_fraud_scan

admin_bp = Blueprint("admin", __name__)
FRAUD_STATUSES = {
    "open",
    "new",
    "investigating",
    "awaiting_customer_information",
    "confirmed_suspicious",
    "not_fraud",
    "resolved",
}
FRAUD_TRANSITIONS = {
    "open": {"new", "investigating", "awaiting_customer_information", "confirmed_suspicious", "not_fraud", "resolved"},
    "new": {"investigating", "awaiting_customer_information", "confirmed_suspicious", "not_fraud", "resolved"},
    "investigating": {"investigating", "awaiting_customer_information", "confirmed_suspicious", "not_fraud", "resolved"},
    "awaiting_customer_information": {"investigating", "confirmed_suspicious", "not_fraud", "resolved"},
    "confirmed_suspicious": {"resolved", "not_fraud"},
    "not_fraud": set(),
    "resolved": set(),
}
ADJUSTMENT_TYPES = {"fee", "tax", "correction", "other"}
MAX_ADJUSTMENT = Decimal("9999999999999999.99")
PROTECTIVE_STATUSES = {
    "Requested",
    "Pending Review",
    "Approved",
    "Rejected",
    "Completed",
}
PROTECTIVE_TRANSITIONS = {
    "Requested": {"Pending Review", "Approved", "Rejected"},
    "Pending Review": {"Approved", "Rejected"},
    "Approved": {"Completed"},
}
ADMIN_REPORT_TYPES = {
    "customers",
    "transactions",
    "fraud",
    "high-risk",
    "deductions",
    "protective-actions",
    "monthly",
}
ADMIN_REPORT_TITLES = {
    "customers": "Customer registration report",
    "transactions": "Transaction activity report",
    "fraud": "Fraud detection report",
    "high-risk": "High-risk activity report",
    "deductions": "Unexplained deduction report",
    "protective-actions": "Protective action report",
    "monthly": "Monthly system performance summary",
}


def _require_administrator():
    if "user_id" not in session or session.get("role") != "administrator":
        abort(403)


def administrator_required(view):
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("admin.admin_login"))
        if session.get("role") != "administrator":
            abort(403)
        return view(*args, **kwargs)

    return wrapped_view


@admin_bp.get("/admin")
@administrator_required
def admin_dashboard():
    _require_administrator()
    try:
        dashboard = get_admin_dashboard_data()
    except (mysql.connector.Error, ConnectionError):
        current_app.logger.exception("Unable to load administrator dashboard")
        return render_template(
            "errors/500.html",
            message="Administrator dashboard data is temporarily unavailable.",
        ), 503
    return render_template("admin/dashboard.html", dashboard=dashboard)


@admin_bp.route("/admin/login", methods=["GET", "POST"])
@limiter.limit("5 per minute")
def admin_login():
    if session.get("role") == "administrator":
        return redirect(url_for("admin.admin_dashboard"))
    if request.method == "GET":
        return render_template("admin/login.html")

    identifier = request.form.get("identifier", "").strip()
    password = request.form.get("password", "")
    if not identifier or not password or len(identifier) > 254 or len(password) > 128:
        flash("Invalid administrator username/email or password.", "error")
        return render_template("admin/login.html"), 400
    try:
        user = find_user_by_login(identifier)
    except (mysql.connector.Error, ConnectionError):
        current_app.logger.exception("Unable to authenticate administrator")
        return render_template(
            "errors/500.html",
            message="Administrator sign-in is temporarily unavailable.",
        ), 503
    if (
        not user
        or user["role"] != "administrator"
        or user["account_status"] != "active"
        or not verify_password(user, password)
    ):
        flash("Invalid administrator username/email or password.", "error")
        return render_template("admin/login.html"), 401
    try:
        record_admin_login(user["user_id"])
    except (mysql.connector.Error, ConnectionError):
        current_app.logger.exception("Unable to audit administrator sign-in")
        return render_template(
            "errors/500.html",
            message="Administrator sign-in could not be completed securely.",
        ), 503
    session.clear()
    session["user_id"] = user["user_id"]
    session["role"] = "administrator"
    session.permanent = False
    return redirect(url_for("admin.admin_dashboard"))


@admin_bp.post("/admin/logout")
@administrator_required
def admin_logout():
    session.clear()
    flash("Administrator session ended.", "success")
    return redirect(url_for("admin.admin_login"))


@admin_bp.get("/admin/customers")
@administrator_required
def admin_customers():
    search = request.args.get("q", "").strip()[:80]
    try:
        page = max(1, int(request.args.get("page", "1")))
    except ValueError:
        page = 1
    page_size = 25
    try:
        total, customers = list_admin_customers(
            search, page_size, (page - 1) * page_size
        )
    except (mysql.connector.Error, ConnectionError):
        current_app.logger.exception("Unable to load administrator customer list")
        return render_template(
            "errors/500.html",
            message="Customer records are temporarily unavailable.",
        ), 503
    return render_template(
        "admin/customers.html",
        customers=customers,
        search=search,
        page=page,
        page_size=page_size,
        total=total,
    )


@admin_bp.get("/admin/customers/<int:customer_id>")
@administrator_required
def admin_customer_detail(customer_id):
    try:
        customer_data = get_admin_customer_detail(customer_id)
    except (mysql.connector.Error, ConnectionError):
        current_app.logger.exception("Unable to load administrator customer details")
        return render_template(
            "errors/500.html",
            message="Customer details are temporarily unavailable.",
        ), 503
    if customer_data is None:
        abort(404)
    return render_template("admin/customer_detail.html", data=customer_data)


@admin_bp.post("/admin/customers/<int:customer_id>/status")
@administrator_required
def update_customer_status(customer_id):
    status = request.form.get("account_status", "").strip()
    if status not in {"active", "suspended"}:
        flash("Choose a valid customer access status.", "error")
        return redirect(
            url_for("admin.admin_customer_detail", customer_id=customer_id)
        )
    try:
        updated = set_customer_account_status(
            customer_id, session["user_id"], status
        )
    except (mysql.connector.Error, ConnectionError):
        current_app.logger.exception("Unable to update customer access status")
        return render_template(
            "errors/500.html",
            message="Customer access status could not be updated.",
        ), 503
    if updated is False:
        abort(404)
    if updated is None:
        flash("That customer already has the selected access status.", "info")
    else:
        flash(
            "Customer access status updated. This affects BANKGUARD sign-in only.",
            "success",
        )
    return redirect(
        url_for("admin.admin_customer_detail", customer_id=customer_id)
    )


@admin_bp.get("/admin/system")
@administrator_required
def admin_system_monitoring():
    try:
        dashboard = get_admin_dashboard_data()
    except (mysql.connector.Error, ConnectionError):
        current_app.logger.exception("Unable to load system monitoring records")
        return render_template(
            "errors/500.html",
            message="System monitoring records are temporarily unavailable.",
        ), 503
    return render_template("admin/system_monitoring.html", dashboard=dashboard)


@admin_bp.get("/admin/fraud-alerts/<int:alert_id>")
@administrator_required
def admin_fraud_case(alert_id):
    try:
        case = get_admin_fraud_case(alert_id)
    except (mysql.connector.Error, ConnectionError):
        current_app.logger.exception("Unable to load administrator fraud case")
        return render_template(
            "errors/500.html",
            message="Fraud case evidence is temporarily unavailable.",
        ), 503
    if case is None:
        abort(404)
    return render_template(
        "admin/fraud_case.html",
        case=case,
        statuses=sorted(FRAUD_STATUSES),
        transitions=sorted(
            FRAUD_TRANSITIONS.get(case["alert"]["investigation_status"], set())
        ),
    )


def _admin_report_period():
    today = date.today()
    raw_start = request.args.get("start_date", "").strip()
    raw_end = request.args.get("end_date", "").strip()
    if not raw_start and not raw_end:
        return today - timedelta(days=29), today
    try:
        start_date = date.fromisoformat(raw_start)
        end_date = date.fromisoformat(raw_end)
    except ValueError as error:
        raise ValueError("Enter valid report start and end dates.") from error
    if start_date > end_date or end_date > today:
        raise ValueError("Choose a valid date range ending today or earlier.")
    if end_date - start_date > timedelta(days=365):
        raise ValueError("Choose a date range of 366 days or fewer.")
    return start_date, end_date


def _load_admin_report(report_type):
    try:
        start_date, end_date = _admin_report_period()
    except ValueError as error:
        flash(str(error), "error")
        return None
    try:
        rows = load_admin_report(report_type, start_date, end_date)
    except (mysql.connector.Error, ConnectionError):
        current_app.logger.exception("Unable to load administrator report")
        return "database_error"
    return {
        "rows": rows,
        "start_date": start_date,
        "end_date": end_date,
        "today": date.today(),
        "generated_at": datetime.now(),
        "report_type": report_type,
        "report_title": ADMIN_REPORT_TITLES[report_type],
    }


@admin_bp.get("/admin/reports")
@administrator_required
def admin_reports():
    report_type = request.args.get("report", "monthly").strip()
    if report_type not in ADMIN_REPORT_TYPES:
        report_type = "monthly"
    data = _load_admin_report(report_type)
    if data is None:
        return redirect(url_for("admin.admin_reports", report=report_type))
    if data == "database_error":
        return render_template(
            "errors/500.html",
            message="Administrator reports are temporarily unavailable.",
        ), 503
    return render_template(
        "admin/reports.html",
        data=data,
        report_types=ADMIN_REPORT_TYPES,
        report_titles=ADMIN_REPORT_TITLES,
    )


def _admin_csv_value(value):
    if value is None:
        return ""
    if isinstance(value, datetime):
        return value.isoformat(sep=" ")
    if isinstance(value, date):
        return value.isoformat()
    text = str(value)
    if text.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + text
    return text


@admin_bp.get("/admin/reports/export/csv")
@administrator_required
def export_admin_report_csv():
    report_type = request.args.get("report", "monthly").strip()
    if report_type not in ADMIN_REPORT_TYPES:
        abort(400)
    data = _load_admin_report(report_type)
    if data is None:
        return redirect(url_for("admin.admin_reports", report=report_type))
    if data == "database_error":
        return render_template(
            "errors/500.html",
            message="The report could not be exported right now.",
        ), 503
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow([data["report_title"]])
    writer.writerow(["Period", data["start_date"], data["end_date"]])
    writer.writerow(["Generated", data["generated_at"]])
    writer.writerow([])
    if data["rows"]:
        columns = list(data["rows"][0].keys())
        writer.writerow(columns)
        for row in data["rows"]:
            writer.writerow([_admin_csv_value(row.get(column)) for column in columns])
    response = make_response(output.getvalue())
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    response.headers["Content-Disposition"] = (
        "attachment; filename=bankguard-admin-{}-{}.csv".format(
            report_type, date.today().isoformat()
        )
    )
    return response


@admin_bp.get("/admin/reports/export/pdf")
@administrator_required
def export_admin_report_pdf():
    report_type = request.args.get("report", "monthly").strip()
    if report_type not in ADMIN_REPORT_TYPES:
        abort(400)
    data = _load_admin_report(report_type)
    if data is None:
        return redirect(url_for("admin.admin_reports", report=report_type))
    if data == "database_error":
        return render_template(
            "errors/500.html",
            message="The report could not be prepared for printing.",
        ), 503
    return render_template("admin/report_print.html", data=data)


@admin_bp.get("/admin/protective-actions")
@administrator_required
def admin_protective_actions():
    _require_administrator()
    status = request.args.get("status", "").strip()
    if status not in PROTECTIVE_STATUSES:
        status = ""
    try:
        actions = list_admin_protective_actions(status)
    except (mysql.connector.Error, ConnectionError):
        current_app.logger.exception("Unable to load administrator protective actions")
        return render_template(
            "errors/500.html",
            message="Protective action requests are temporarily unavailable.",
        ), 503
    transitions = {
        action["action_id"]: sorted(
            PROTECTIVE_TRANSITIONS.get(action["status"], set())
        )
        for action in actions
    }
    return render_template(
        "admin/protective_actions.html",
        actions=actions,
        statuses=sorted(PROTECTIVE_STATUSES),
        transitions=transitions,
        selected_status=status,
    )


@admin_bp.post("/admin/protective-actions/<int:action_id>/decision")
@administrator_required
def update_protective_action(action_id):
    _require_administrator()
    new_status = request.form.get("status", "").strip()
    response_text = request.form.get("administrator_response", "").strip()
    if (
        new_status not in PROTECTIVE_STATUSES - {"Requested"}
        or not 5 <= len(response_text) <= 500
    ):
        flash("Choose a valid action status and enter an explanation (5–500 characters).", "error")
        return redirect(url_for("admin.admin_protective_actions"))
    try:
        updated = update_protective_action_decision(
            action_id,
            session["user_id"],
            new_status,
            response_text,
        )
    except (mysql.connector.Error, ConnectionError):
        current_app.logger.exception("Unable to record a protective action decision")
        return render_template(
            "errors/500.html",
            message="The protective action decision could not be saved.",
        ), 503
    if not updated:
        flash(
            "The request was not found or that status change is not allowed.",
            "error",
        )
        return redirect(url_for("admin.admin_protective_actions"))
    flash("Protective action decision recorded in the audit log.", "success")
    return redirect(url_for("admin.admin_protective_actions"))


@admin_bp.post("/admin/fraud-scan")
@administrator_required
def manual_fraud_scan():
    _require_administrator()
    try:
        result = run_fraud_scan()
    except Exception as error:
        handle_detection_failure(
            None,
            None,
            "manual_fraud_scan",
            error,
        )
        flash("The fraud scan failed. The failure was logged for review.", "error")
    else:
        try:
            record_admin_action(
                session["user_id"],
                "manual_fraud_scan",
                "fraud_scan",
                None,
                "{} transactions, {} accounts, {} alert(s)".format(
                    result["scanned_transactions"],
                    result["scanned_accounts"],
                    result["alert_count"],
                ),
            )
        except (mysql.connector.Error, ConnectionError):
            current_app.logger.exception("Unable to audit the manual fraud scan")
            flash(
                "The fraud scan completed, but its administrator audit event "
                "could not be recorded.",
                "warning",
            )
        else:
            flash(
                f"Fraud scan complete: {result['scanned_transactions']} transactions and "
                f"{result['scanned_accounts']} accounts checked; "
                f"{result['alert_count']} new alert(s) created.",
                "success",
            )
    return redirect(url_for("admin.admin_dashboard"))


@admin_bp.get("/admin/fraud-alerts")
@administrator_required
def admin_fraud_alerts():
    _require_administrator()
    filters = {
        "risk_level": request.args.get("risk_level", "").strip(),
        "investigation_status": request.args.get("status", "").strip(),
        "reference": request.args.get("reference", "").strip()[:64],
    }
    if filters["risk_level"] not in {"low", "medium", "high"}:
        filters["risk_level"] = ""
    if filters["investigation_status"] not in FRAUD_STATUSES:
        filters["investigation_status"] = ""
    if not re.fullmatch(r"[A-Za-z0-9-]*", filters["reference"]):
        filters["reference"] = ""
    try:
        alerts = list_admin_fraud_alerts(filters)
        failures = list_open_detection_failures()
    except (mysql.connector.Error, ConnectionError):
        current_app.logger.exception("Unable to load administrator fraud review")
        return render_template(
            "errors/500.html",
            message="Fraud review records are temporarily unavailable.",
        ), 503
    return render_template(
        "admin/fraud_alerts.html",
        alerts=alerts,
        failures=failures,
        filters=filters,
        statuses=sorted(FRAUD_STATUSES),
    )


@admin_bp.post("/admin/fraud-alerts/<int:alert_id>/decision")
@administrator_required
def update_fraud_alert_decision(alert_id):
    _require_administrator()
    new_status = request.form.get("status", "").strip()
    decision = request.form.get("decision", "").strip()
    if new_status not in FRAUD_STATUSES or not 5 <= len(decision) <= 500:
        flash("Choose a valid status and enter a decision (5–500 characters).", "error")
        return redirect(url_for("admin.admin_fraud_alerts"))
    try:
        updated = record_fraud_investigation_decision(
            alert_id,
            session["user_id"],
            new_status,
            decision,
        )
    except (mysql.connector.Error, ConnectionError):
        current_app.logger.exception("Unable to record fraud investigation decision")
        return render_template(
            "errors/500.html",
            message="The investigation decision could not be saved.",
        ), 503
    if not updated:
        flash("The case was not found or that status transition is not available.", "error")
        return redirect(url_for("admin.admin_fraud_alerts"))
    flash("Investigation decision recorded in the audit log.", "success")
    return redirect(url_for("admin.admin_fraud_alerts"))


@admin_bp.post("/admin/account-adjustments")
@administrator_required
def add_account_adjustment():
    _require_administrator()
    try:
        account_id = int(request.form.get("account_id", ""))
        if account_id <= 0:
            raise ValueError
    except ValueError:
        flash("Enter a valid simulated account ID.", "error")
        return redirect(url_for("admin.admin_fraud_alerts"))
    raw_amount = request.form.get("amount", "").strip()
    adjustment_type = request.form.get("adjustment_type", "").strip()
    reason = request.form.get("reason", "").strip()
    try:
        amount = Decimal(raw_amount)
        valid_amount = (
            amount.is_finite()
            and amount != 0
            and abs(amount) <= MAX_ADJUSTMENT
            and amount == amount.quantize(Decimal("0.01"))
        )
    except (InvalidOperation, ValueError):
        valid_amount = False
        amount = Decimal("0.00")
    if (
        not valid_amount
        or adjustment_type not in ADJUSTMENT_TYPES
        or not 5 <= len(reason) <= 500
    ):
        flash("Enter a valid signed adjustment, type and explanation.", "error")
        return redirect(url_for("admin.admin_fraud_alerts"))
    try:
        result = create_valid_account_adjustment(
            account_id,
            session["user_id"],
            amount,
            adjustment_type,
            reason,
        )
    except (mysql.connector.Error, ConnectionError):
        current_app.logger.exception("Unable to record approved account adjustment")
        return render_template(
            "errors/500.html",
            message="The account adjustment could not be saved.",
        ), 503
    if result is False:
        abort(404)
    if result is None:
        flash("The adjustment would make the simulated balance negative.", "error")
        return redirect(url_for("admin.admin_fraud_alerts"))
    flash("Approved simulated account adjustment recorded.", "success")
    return redirect(url_for("admin.admin_fraud_alerts"))
