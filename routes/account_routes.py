from decimal import Decimal, InvalidOperation
from functools import wraps
import re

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

from models.account_model import (
    DuplicateBankAccountError,
    create_customer_bank_account,
    delete_customer_bank_account,
    get_customer_bank_account,
    list_customer_bank_accounts,
    toggle_customer_bank_account_monitoring,
    update_customer_bank_account,
)
from routes.auth_routes import login_required

account_bp = Blueprint("accounts", __name__)
BANK_NAMES = {"Equity Bank", "KCB", "Co-operative Bank", "Other"}
ACCOUNT_TYPES = {"Savings", "Current"}
ACCOUNT_NUMBER_PATTERN = re.compile(r"^[0-9]{6,20}$")
MAX_BALANCE = Decimal("9999999999999999.99")
MAX_DESCRIPTION_LENGTH = 500


def customer_required(view):
    @wraps(view)
    @login_required
    def wrapped_view(*args, **kwargs):
        if session.get("role") != "customer":
            abort(403)
        return view(*args, **kwargs)

    return wrapped_view


def _validated_account_form(existing_account_number=None):
    values = {
        "bank_name": request.form.get("bank_name", "").strip(),
        "account_number": request.form.get("account_number", "").strip(),
        "account_holder_name": request.form.get("account_holder_name", "").strip(),
        "account_type": request.form.get("account_type", "").strip(),
        "balance": request.form.get("balance", "").strip(),
        "account_description": request.form.get("account_description", "").strip(),
    }
    errors = []

    if values["bank_name"] not in BANK_NAMES:
        errors.append("Choose a bank from the list.")
    if not values["account_number"] and existing_account_number is not None:
        values["account_number"] = existing_account_number
    elif not ACCOUNT_NUMBER_PATTERN.fullmatch(values["account_number"]):
        errors.append("Account number must contain 6–20 digits.")
    if not 2 <= len(values["account_holder_name"]) <= 120:
        errors.append("Enter the account holder name (2–120 characters).")
    if values["account_type"] not in ACCOUNT_TYPES:
        errors.append("Choose Savings or Current as the account type.")
    try:
        balance = Decimal(values["balance"])
        if (
            not balance.is_finite()
            or balance < 0
            or balance > MAX_BALANCE
            or balance != balance.quantize(Decimal("0.01"))
        ):
            raise InvalidOperation
        values["balance"] = balance
    except (InvalidOperation, ValueError):
        errors.append(
            "Enter a valid opening balance with no more than two decimal places."
        )
    if len(values["account_description"]) > MAX_DESCRIPTION_LENGTH:
        errors.append("Description must be 500 characters or fewer.")

    return values, errors


def _render_account_form(account=None, status=200):
    return (
        render_template(
            "customer/account_form.html",
            account=account,
            bank_names=sorted(BANK_NAMES),
            account_types=sorted(ACCOUNT_TYPES),
        ),
        status,
    )


def _database_unavailable():
    current_app.logger.exception("Database error in bank account management")
    return (
        render_template(
            "errors/500.html",
            message="Bank account records are temporarily unavailable. Please try again later.",
        ),
        503,
    )


@account_bp.get("/accounts")
@customer_required
def accounts():
    try:
        bank_accounts = list_customer_bank_accounts(session["user_id"])
    except (mysql.connector.Error, ConnectionError):
        return _database_unavailable()
    return render_template("customer/accounts.html", accounts=bank_accounts)


@account_bp.route("/accounts/add", methods=["GET", "POST"])
@customer_required
def add_account():
    if request.method == "GET":
        return _render_account_form()

    account, errors = _validated_account_form()
    if errors:
        for error in errors:
            flash(error, "error")
        return _render_account_form(status=400)

    try:
        create_customer_bank_account(session["user_id"], account)
    except DuplicateBankAccountError:
        flash("That account number is already on your profile.", "error")
        return _render_account_form(status=409)
    except (mysql.connector.Error, ConnectionError):
        return _database_unavailable()

    flash("Simulated bank account added.", "success")
    return redirect(url_for("accounts.accounts"))


@account_bp.get("/accounts/view/<int:account_id>")
@customer_required
def view_account(account_id):
    try:
        account = get_customer_bank_account(session["user_id"], account_id)
    except (mysql.connector.Error, ConnectionError):
        return _database_unavailable()
    if account is None:
        abort(404)
    return render_template(
        "customer/account_detail.html",
        account=account,
        recent_transactions=[],
    )


@account_bp.route("/accounts/edit/<int:account_id>", methods=["GET", "POST"])
@customer_required
def edit_account(account_id):
    try:
        account = get_customer_bank_account(
            session["user_id"],
            account_id,
            include_account_number=request.method == "POST",
        )
    except (mysql.connector.Error, ConnectionError):
        return _database_unavailable()
    if account is None:
        abort(404)

    if request.method == "GET":
        return _render_account_form(account=account)

    existing_account_number = account.pop("account_number")
    updated_account, errors = _validated_account_form(existing_account_number)
    if errors:
        for error in errors:
            flash(error, "error")
        return _render_account_form(
            account=account,
            status=400,
        )

    try:
        updated = update_customer_bank_account(
            session["user_id"], account_id, updated_account
        )
    except DuplicateBankAccountError:
        flash("That account number is already on your profile.", "error")
        return _render_account_form(
            account=account,
            status=409,
        )
    except (mysql.connector.Error, ConnectionError):
        return _database_unavailable()
    if not updated:
        abort(404)

    flash("Bank account details updated.", "success")
    return redirect(url_for("accounts.view_account", account_id=account_id))


@account_bp.post("/accounts/toggle-monitoring/<int:account_id>")
@customer_required
def toggle_monitoring(account_id):
    try:
        updated = toggle_customer_bank_account_monitoring(
            session["user_id"], account_id
        )
    except (mysql.connector.Error, ConnectionError):
        return _database_unavailable()
    if not updated:
        abort(404)
    flash("Prototype monitoring setting updated.", "success")
    return redirect(url_for("accounts.accounts"))


@account_bp.post("/accounts/delete/<int:account_id>")
@customer_required
def delete_account(account_id):
    try:
        deleted = delete_customer_bank_account(session["user_id"], account_id)
    except (mysql.connector.Error, ConnectionError):
        return _database_unavailable()
    if not deleted:
        abort(404)
    flash("Bank account record removed.", "success")
    return redirect(url_for("accounts.accounts"))
