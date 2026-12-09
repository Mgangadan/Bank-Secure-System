import re
from functools import wraps

import mysql.connector
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask import (
    Blueprint,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from models.user_model import (
    DuplicateUserError,
    create_customer,
    find_user_by_login,
    verify_password,
)

auth_bp = Blueprint("auth", __name__)
limiter = Limiter(key_func=get_remote_address)

EMAIL_PATTERN = re.compile(r"^[^@\s]{1,64}@[^@\s.]+(?:\.[^@\s.]+)+$")
PHONE_PATTERN = re.compile(r"^[+0-9(). -]{7,24}$")
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")


def login_required(view):
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to continue.", "info")
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)

    return wrapped_view


def _form_value(name):
    return request.form.get(name, "").strip()


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        return render_template("auth/register.html")

    full_name = _form_value("full_name")
    email = _form_value("email").lower()
    phone = _form_value("phone")
    username = _form_value("username")
    password = request.form.get("password", "")
    confirm_password = request.form.get("confirm_password", "")

    errors = []
    if not 2 <= len(full_name) <= 120:
        errors.append("Enter your full name (2–120 characters).")
    if len(email) > 254 or not EMAIL_PATTERN.fullmatch(email):
        errors.append("Enter a valid email address.")
    if not PHONE_PATTERN.fullmatch(phone):
        errors.append("Enter a valid phone number.")
    if not USERNAME_PATTERN.fullmatch(username):
        errors.append("Username must be 3–32 characters using letters, numbers, dots, hyphens or underscores.")
    if not 12 <= len(password) <= 128:
        errors.append("Password must be between 12 and 128 characters.")
    if password != confirm_password:
        errors.append("The passwords do not match.")
    if request.form.get("terms") != "accepted":
        errors.append("You must accept the terms and conditions.")

    for error in errors:
        flash(error, "error")
    if errors:
        return render_template("auth/register.html"), 400

    try:
        create_customer(full_name, email, phone, username, password)
    except DuplicateUserError:
        flash("That email address or username is already registered.", "error")
        return render_template("auth/register.html"), 409
    except ConnectionError as error:
        current_app.logger.exception("Database connection failed during customer registration")
        if getattr(error.__cause__, "errno", None) == 1045:
            message = (
                "MySQL rejected the database username or password. Set DB_USER and "
                "DB_PASSWORD in your .env file to valid MySQL credentials, then restart Flask."
            )
        else:
            message = (
                "We couldn't connect to the database. Check that MySQL is running and "
                "DB_HOST, DB_USER, DB_PASSWORD, and DB_NAME are correct in .env."
            )
        flash(
            message,
            "error",
        )
        return render_template("auth/register.html"), 503
    except mysql.connector.Error:
        current_app.logger.exception("Database error while creating a customer")
        flash(
            "Registration storage is not ready. Check the database setup and try again.",
            "error",
        )
        return render_template("auth/register.html"), 503

    session.clear()
    flash("Your account has been created. Please sign in to continue.", "success")
    return redirect(url_for("auth.login"))


@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute")
def login():
    if request.method == "GET":
        return render_template("auth/login.html")

    identifier = _form_value("identifier")
    password = request.form.get("password", "")
    if not identifier or not password or len(identifier) > 254 or len(password) > 128:
        flash("Invalid username/email or password.", "error")
        return render_template("auth/login.html"), 400

    try:
        user = find_user_by_login(identifier)
    except (mysql.connector.Error, ConnectionError):
        current_app.logger.exception("Database error while authenticating a customer")
        flash("We couldn't sign you in right now. Please try again later.", "error")
        return render_template("auth/login.html"), 503

    if (
        not user
        or user["account_status"] != "active"
        or user["role"] != "customer"
        or not verify_password(user, password)
    ):
        flash("Invalid username/email or password.", "error")
        return render_template("auth/login.html"), 401

    session.clear()
    session["user_id"] = user["user_id"]
    session["role"] = user["role"]
    session.permanent = request.form.get("remember_me") == "on"
    return redirect(url_for("dashboard.customer_dashboard"))


@auth_bp.get("/forgot-password")
def forgot_password():
    return render_template("auth/forgot_password.html")


@auth_bp.post("/logout")
@login_required
def logout():
    session.clear()
    flash("You have been securely logged out.", "success")
    return redirect(url_for("auth.login"))
