import mysql.connector
from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from models.security_model import (
    create_customer_protective_action,
    load_customer_security_centre,
)
from routes.auth_routes import login_required

security_bp = Blueprint("security", __name__)
ACTION_TYPES = {
    "temporary_protection",
    "unauthorized_transaction",
    "security_review",
    "transaction_investigation",
}


def _require_customer():
    if session.get("role") != "customer":
        abort(403)


def _render_security_centre(status=200):
    try:
        security_data = load_customer_security_centre(session["user_id"])
    except (mysql.connector.Error, ConnectionError):
        current_app.logger.exception("Unable to load the customer security centre")
        return render_template(
            "errors/500.html",
            message="Security centre records are temporarily unavailable.",
        ), 503
    return render_template(
        "customer/security_centre.html",
        accounts=security_data["accounts"],
        incidents=security_data["incidents"],
        alerts=security_data["alerts"],
        actions=security_data["actions"],
        transactions=security_data["transactions"],
        summary=security_data["summary"],
    ), status


@security_bp.get("/security")
@login_required
def security():
    _require_customer()
    return _render_security_centre()


@security_bp.post("/security/actions")
@login_required
def request_protective_action():
    _require_customer()
    action_type = request.form.get("action_type", "").strip()
    reason = request.form.get("reason", "").strip()
    errors = []

    if action_type not in ACTION_TYPES:
        errors.append("Choose a valid protective action.")
    if not 10 <= len(reason) <= 500:
        errors.append("Enter a reason between 10 and 500 characters.")
    if action_type == "temporary_protection" and request.form.get("confirmation") != "confirmed":
        errors.append("Confirm that you understand protection only affects BANKGUARD simulations.")

    account_id = None
    transaction_id = None
    alert_id = None
    try:
        raw_account_id = request.form.get("account_id", "").strip()
        if raw_account_id:
            account_id = int(raw_account_id)
            if account_id <= 0:
                raise ValueError
    except ValueError:
        errors.append("Choose a valid bank account.")

    try:
        raw_transaction_id = request.form.get("transaction_id", "").strip()
        if raw_transaction_id:
            transaction_id = int(raw_transaction_id)
            if transaction_id <= 0:
                raise ValueError
    except ValueError:
        errors.append("Choose a valid transaction.")

    try:
        raw_alert_id = request.form.get("alert_id", "").strip()
        if raw_alert_id:
            alert_id = int(raw_alert_id)
            if alert_id <= 0:
                raise ValueError
    except ValueError:
        errors.append("Choose a valid fraud alert.")

    if action_type in {"unauthorized_transaction", "transaction_investigation"}:
        if transaction_id is None:
            errors.append("Choose the transaction that needs attention.")
        if account_id is not None:
            errors.append("The account is determined from the selected transaction.")
    elif action_type in {"temporary_protection", "security_review"} and account_id is None:
        errors.append("Choose the account that needs attention.")

    if errors:
        for error in errors:
            flash(error, "error")
        return _render_security_centre(status=400)

    try:
        created = create_customer_protective_action(
            session["user_id"],
            {
                "action_type": action_type,
                "account_id": account_id,
                "transaction_id": transaction_id,
                "alert_id": alert_id,
                "reason": reason,
            },
        )
    except (mysql.connector.Error, ConnectionError):
        current_app.logger.exception("Unable to save a customer protective action")
        return render_template(
            "errors/500.html",
            message="Your request could not be recorded. Please try again.",
        ), 503
    if not created:
        abort(404)

    flash(
        "Your request was recorded in BANKGUARD and is pending administrator review. "
        "It does not contact or change any real bank account or transaction.",
        "success",
    )
    return redirect(url_for("security.security"))
