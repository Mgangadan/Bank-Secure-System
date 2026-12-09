import re
from functools import wraps

import mysql.connector
from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    render_template,
    request,
    redirect,
    session,
    url_for,
)

from models.fraud_model import (
    acknowledge_customer_fraud_alert,
    get_customer_fraud_alert,
    list_customer_fraud_alerts,
    report_customer_fraud_alert,
)
from routes.auth_routes import login_required

alert_bp = Blueprint("alerts", __name__)
ALERT_RISKS = {"low", "medium", "high"}
ALERT_STATUSES = {
    "open",
    "new",
    "investigating",
    "awaiting_customer_information",
    "confirmed_suspicious",
    "not_fraud",
    "resolved",
}
ALERT_CATEGORIES = {
    "missing_authorization",
    "pending_authorization",
    "inconsistent_authorization",
    "duplicate_transaction_reference",
    "possible_repeated_deduction",
    "repeated_withdrawal_frequency",
    "unusual_transaction_frequency",
    "unusually_large_transaction",
    "unusual_customer_pattern",
    "undocumented_transaction_fee",
    "unexplained_small_deduction",
    "balance_reconciliation",
}
REFERENCE_PATTERN = re.compile(r"^[A-Z0-9-]{0,64}$")


def customer_required(view):
    @wraps(view)
    @login_required
    def wrapped_view(*args, **kwargs):
        if session.get("role") != "customer":
            abort(403)
        return view(*args, **kwargs)

    return wrapped_view


@alert_bp.get("/alerts")
@alert_bp.get("/fraud-alerts")
@customer_required
def fraud_alerts():
    filters = {
        "risk_level": request.args.get("risk_level", "").strip(),
        "investigation_status": request.args.get("status", "").strip(),
        "detection_category": request.args.get("category", "").strip(),
        "reference": request.args.get("reference", "").strip()[:64],
    }
    if filters["risk_level"] not in ALERT_RISKS:
        filters["risk_level"] = ""
    if filters["investigation_status"] not in ALERT_STATUSES:
        filters["investigation_status"] = ""
    if filters["detection_category"] not in ALERT_CATEGORIES:
        filters["detection_category"] = ""
    if not REFERENCE_PATTERN.fullmatch(filters["reference"]):
        filters["reference"] = ""
    try:
        alerts = list_customer_fraud_alerts(session["user_id"], filters)
    except (mysql.connector.Error, ConnectionError):
        current_app.logger.exception("Unable to load customer fraud alerts")
        return render_template(
            "errors/500.html",
            message="Fraud detection results are temporarily unavailable.",
        ), 503
    return render_template("customer/fraud_alerts.html", alerts=alerts, filters=filters)


@alert_bp.get("/alerts/<int:alert_id>")
@customer_required
def alert_detail(alert_id):
    try:
        alert = get_customer_fraud_alert(session["user_id"], alert_id)
    except (mysql.connector.Error, ConnectionError):
        current_app.logger.exception("Unable to load customer fraud alert details")
        return render_template(
            "errors/500.html",
            message="Fraud alert details are temporarily unavailable.",
        ), 503
    if alert is None:
        abort(404)
    return render_template("customer/fraud_alert_detail.html", alert=alert)


@alert_bp.post("/alerts/<int:alert_id>/acknowledge")
@customer_required
def acknowledge_alert(alert_id):
    try:
        acknowledged = acknowledge_customer_fraud_alert(
            session["user_id"], alert_id
        )
    except (mysql.connector.Error, ConnectionError):
        current_app.logger.exception("Unable to acknowledge customer fraud alert")
        return render_template(
            "errors/500.html",
            message="The alert could not be acknowledged. Please try again.",
        ), 503
    if not acknowledged:
        abort(404)
    flash("Alert acknowledged. Its detection evidence and investigation status were not changed.", "success")
    return redirect(url_for("alerts.alert_detail", alert_id=alert_id))


@alert_bp.route("/alerts/<int:alert_id>/report", methods=["GET", "POST"])
@customer_required
def report_alert(alert_id):
    try:
        alert = get_customer_fraud_alert(session["user_id"], alert_id)
    except (mysql.connector.Error, ConnectionError):
        current_app.logger.exception("Unable to load fraud alert for customer report")
        return render_template(
            "errors/500.html",
            message="The alert report form is temporarily unavailable.",
        ), 503
    if alert is None:
        abort(404)
    if alert["transaction_id"] is None:
        abort(404)
    if request.method == "GET":
        return render_template("customer/report_fraud_alert.html", alert=alert)

    explanation = request.form.get("explanation", "").strip()
    if (
        request.form.get("unrecognized_confirmation") != "confirmed"
        or not 10 <= len(explanation) <= 500
    ):
        flash(
            "Confirm that you do not recognize this transaction and enter an explanation (10–500 characters).",
            "error",
        )
        return render_template(
            "customer/report_fraud_alert.html",
            alert=alert,
        ), 400
    try:
        result = report_customer_fraud_alert(
            session["user_id"], alert_id, explanation
        )
    except (mysql.connector.Error, ConnectionError):
        current_app.logger.exception("Unable to save customer fraud alert report")
        return render_template(
            "errors/500.html",
            message="The report could not be saved. Please try again.",
        ), 503
    if result == "not_found":
        abort(404)
    if result == "duplicate":
        flash("A report for this transaction is already on file.", "info")
    else:
        flash(
            "Your report was recorded for investigation. The original transaction and detection evidence remain unchanged.",
            "success",
        )
    return redirect(url_for("alerts.alert_detail", alert_id=alert_id))
