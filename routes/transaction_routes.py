import re
import secrets
import uuid
from datetime import date
from decimal import Decimal, InvalidOperation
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

from models.account_model import list_customer_bank_accounts
from models.transaction_model import (
    AccountProtectionActiveError,
    InsufficientBalanceError,
    InvalidTransactionAccountError,
    create_customer_transaction,
    get_customer_transaction,
    list_customer_transactions,
)
from routes.auth_routes import login_required
from services.fraud_detection import handle_detection_failure, monitor_new_transaction

transaction_bp = Blueprint("transactions", __name__)
TRANSACTION_TYPES = {"deposit", "withdrawal", "transfer", "bank_fee"}
TRANSACTION_STATUSES = {"successful", "pending", "failed"}
MAX_AMOUNT = Decimal("9999999999999999.99")
REFERENCE_PATTERN = re.compile(r"^[A-Z0-9-]{0,64}$")


def customer_required(view):
    @wraps(view)
    @login_required
    def wrapped_view(*args, **kwargs):
        if session.get("role") != "customer":
            abort(403)
        return view(*args, **kwargs)

    return wrapped_view


def _database_unavailable():
    current_app.logger.exception("Database error in simulated transaction management")
    return (
        render_template(
            "errors/500.html",
            message="Transaction records are temporarily unavailable. Please try again later.",
        ),
        503,
    )


def _parse_amount(raw_value, label, errors, required=True):
    if not raw_value and not required:
        return Decimal("0.00")
    try:
        amount = Decimal(raw_value)
        if (
            not amount.is_finite()
            or amount <= 0
            or amount > MAX_AMOUNT
            or amount != amount.quantize(Decimal("0.01"))
        ):
            raise InvalidOperation
        return amount
    except (InvalidOperation, ValueError):
        errors.append(f"Enter a valid {label} greater than zero with at most two decimal places.")
        return None


def _render_transaction_form(accounts, status=200):
    raw_key = request.form.get("idempotency_key", "")
    try:
        key = str(uuid.UUID(raw_key))
    except (ValueError, AttributeError):
        key = str(uuid.uuid4())
    return render_template(
        "customer/transaction_form.html",
        accounts=accounts,
        idempotency_key=key,
        form=request.form,
        transaction_types=sorted(TRANSACTION_TYPES),
    ), status


@transaction_bp.get("/transactions")
@customer_required
def transactions():
    return _transaction_history()


@transaction_bp.get("/transactions/search")
@customer_required
def search_transactions():
    return _transaction_history()


def _transaction_history():
    filters = {
        "reference": request.args.get("reference", "").strip()[:64],
        "type": request.args.get("type", "").strip(),
        "status": request.args.get("status", "").strip(),
        "sort": request.args.get("sort", "newest").strip(),
        "start_date": request.args.get("start_date", "").strip(),
        "end_date": request.args.get("end_date", "").strip(),
    }
    if not REFERENCE_PATTERN.fullmatch(filters["reference"]):
        filters["reference"] = ""
    if filters["type"] not in TRANSACTION_TYPES:
        filters["type"] = ""
    if filters["status"] not in TRANSACTION_STATUSES:
        filters["status"] = ""
    if filters["sort"] not in {"newest", "oldest"}:
        filters["sort"] = "newest"

    for field in ("start_date", "end_date"):
        if filters[field]:
            try:
                date.fromisoformat(filters[field])
            except ValueError:
                filters[field] = ""

    try:
        records = list_customer_transactions(session["user_id"], filters)
    except (mysql.connector.Error, ConnectionError):
        return _database_unavailable()
    return render_template(
        "customer/transactions.html",
        transactions=records,
        filters=filters,
    )


@transaction_bp.route("/transactions/add", methods=["GET", "POST"])
@customer_required
def add_transaction():
    try:
        accounts = list_customer_bank_accounts(session["user_id"])
    except (mysql.connector.Error, ConnectionError):
        return _database_unavailable()

    if request.method == "GET":
        return _render_transaction_form(accounts)

    values = {
        "type": request.form.get("transaction_type", "").strip(),
        "account_id": request.form.get("account_id", "").strip(),
        "destination_account_id": request.form.get("destination_account_id", "").strip(),
        "description": request.form.get("description", "").strip(),
        "fee_description": request.form.get("fee_description", "").strip(),
        "idempotency_key": request.form.get("idempotency_key", "").strip(),
    }
    errors = []
    if values["type"] not in TRANSACTION_TYPES:
        errors.append("Choose a valid transaction type.")
    try:
        values["account_id"] = int(values["account_id"])
        if values["account_id"] <= 0:
            raise ValueError
    except ValueError:
        errors.append("Choose a source account.")
    if values["type"] == "transfer":
        try:
            values["destination_account_id"] = int(values["destination_account_id"])
            if values["destination_account_id"] <= 0:
                raise ValueError
        except ValueError:
            errors.append("Choose a destination account for the transfer.")
        if values.get("account_id") == values.get("destination_account_id"):
            errors.append("Choose a different destination account.")
    else:
        values["destination_account_id"] = None

    amount = _parse_amount(
        request.form.get("amount", "").strip(),
        "transaction amount",
        errors,
    )
    fee = _parse_amount(
        request.form.get("fee", "").strip(),
        "fee amount",
        errors,
        required=False,
    )
    values["amount"] = amount
    values["fee"] = fee
    if values["type"] == "bank_fee":
        if amount is not None:
            values["fee"] = amount
            values["amount"] = amount
        values["fee_description"] = values["description"]
        values["description"] = "Disclosed bank fee"
    elif fee and not values["fee_description"]:
        errors.append("Explain the disclosed transaction fee.")
    if len(values["description"]) > 500:
        errors.append("Description must be 500 characters or fewer.")
    if len(values["fee_description"]) > 255:
        errors.append("Fee explanation must be 255 characters or fewer.")
    try:
        values["idempotency_key"] = str(uuid.UUID(values["idempotency_key"]))
    except (ValueError, AttributeError):
        errors.append("Refresh the form and submit again.")

    if errors:
        for error in errors:
            flash(error, "error")
        return _render_transaction_form(accounts, status=400)

    values["reference"] = "BG" + secrets.token_hex(8).upper()
    values["fee_reference"] = "BGF" + secrets.token_hex(8).upper()
    try:
        transaction_id = create_customer_transaction(session["user_id"], values)
    except AccountProtectionActiveError:
        flash(
            "This simulated account has administrator-approved temporary protection. "
            "New BANKGUARD simulated transactions are paused; real bank services are unaffected.",
            "warning",
        )
        return redirect(url_for("transactions.transactions"))
    except InsufficientBalanceError:
        flash("The selected account does not have enough simulated balance.", "error")
        return _render_transaction_form(accounts, status=400)
    except InvalidTransactionAccountError:
        abort(404)
    except (mysql.connector.Error, ConnectionError):
        return _database_unavailable()

    if transaction_id is None:
        flash("This transaction was already recorded. Duplicate processing was prevented.", "info")
    else:
        try:
            monitor_new_transaction(session["user_id"], transaction_id)
        except Exception as error:
            handle_detection_failure(
                session["user_id"],
                transaction_id,
                "post_transaction_scan",
                error,
            )
            flash(
                "The simulated transaction was saved, but automated fraud screening is temporarily unavailable. The failure was logged.",
                "warning",
            )
        else:
            flash("Simulated transaction recorded and screened. No real bank transaction occurred.", "success")
    return redirect(url_for("transactions.transactions"))


@transaction_bp.get("/transactions/view/<int:transaction_id>")
@customer_required
def view_transaction(transaction_id):
    try:
        transaction = get_customer_transaction(session["user_id"], transaction_id)
    except (mysql.connector.Error, ConnectionError):
        return _database_unavailable()
    if transaction is None:
        abort(404)
    return render_template("customer/transaction_detail.html", transaction=transaction)
