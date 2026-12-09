from functools import wraps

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

from models.authorization_model import (
    list_authorization_investigations,
    list_customer_authorizations,
    report_customer_unrecognized_transaction,
)
from routes.auth_routes import login_required
from services.authorization_service import verify_transaction_authorization

authorization_bp = Blueprint("authorization", __name__)
ADMIN_AUTHORIZATION_STATUSES = {
    "Authorized",
    "Pending Verification",
    "Unauthorized Record Found",
    "Verification Failed",
}


def customer_required(view):
    @wraps(view)
    @login_required
    def wrapped_view(*args, **kwargs):
        if session.get("role") != "customer":
            abort(403)
        return view(*args, **kwargs)

    return wrapped_view


def _database_unavailable():
    current_app.logger.exception("Database error in transaction authorization")
    return (
        render_template(
            "errors/500.html",
            message="Authorization records are temporarily unavailable. Please try again later.",
        ),
        503,
    )


@authorization_bp.get("/transaction-authorization")
@customer_required
def authorization_history():
    filter_status = request.args.get("status", "").strip()
    allowed_filters = {"authorized", "pending", "missing", "failed", "unauthorized"}
    if filter_status not in allowed_filters:
        filter_status = ""
    try:
        records = list_customer_authorizations(session["user_id"], filter_status)
    except (mysql.connector.Error, ConnectionError):
        return _database_unavailable()
    return render_template(
        "customer/authorization.html",
        records=records,
        filter_status=filter_status,
    )


@authorization_bp.get("/transaction-authorization/view/<int:transaction_id>")
@customer_required
def authorization_detail(transaction_id):
    try:
        transaction = verify_transaction_authorization(
            session["user_id"], transaction_id
        )
    except (mysql.connector.Error, ConnectionError):
        return _database_unavailable()
    if transaction is None:
        abort(404)
    if transaction["verification_status"] not in ADMIN_AUTHORIZATION_STATUSES:
        abort(500)
    return render_template(
        "customer/authorization_detail.html",
        transaction=transaction,
    )


@authorization_bp.route(
    "/transaction-authorization/report/<int:transaction_id>",
    methods=["GET", "POST"],
)
@customer_required
def report_unrecognized_transaction(transaction_id):
    try:
        transaction = verify_transaction_authorization(
            session["user_id"], transaction_id
        )
    except (mysql.connector.Error, ConnectionError):
        return _database_unavailable()
    if transaction is None:
        abort(404)

    if request.method == "GET":
        return render_template(
            "customer/report_unrecognized.html",
            transaction=transaction,
        )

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
            "customer/report_unrecognized.html",
            transaction=transaction,
        ), 400

    try:
        result = report_customer_unrecognized_transaction(
            session["user_id"], transaction_id, explanation
        )
    except (mysql.connector.Error, ConnectionError):
        return _database_unavailable()
    if result == "not_found":
        abort(404)
    if result == "duplicate":
        flash("A report for this transaction is already on file.", "info")
    else:
        flash(
            "Your unrecognized-transaction report was recorded and flagged for investigation. This is not a fraud conclusion.",
            "success",
        )
    return redirect(url_for("authorization.authorization_history"))


@authorization_bp.get("/admin/transaction-authorizations")
def admin_authorization_review():
    if "user_id" not in session or session.get("role") != "administrator":
        abort(403)
    try:
        records = list_authorization_investigations()
    except (mysql.connector.Error, ConnectionError):
        return _database_unavailable()
    return render_template("admin/authorization_review.html", records=records)
