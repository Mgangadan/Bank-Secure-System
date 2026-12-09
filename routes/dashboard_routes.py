from datetime import date

from flask import Blueprint, current_app, jsonify, render_template, request, session
from mysql.connector import Error

from models.dashboard_model import get_dashboard_data, get_transaction_activity
from routes.auth_routes import login_required

dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.get("/customer/dashboard")
@dashboard_bp.get("/dashboard")
@login_required
def customer_dashboard():
    try:
        dashboard = get_dashboard_data(session["user_id"])
    except (ConnectionError, Error):
        current_app.logger.exception("Unable to load customer dashboard data")
        return render_template(
            "errors/500.html",
            message="Dashboard data is temporarily unavailable. Please try again later.",
        ), 503

    if dashboard is None:
        session.clear()
        return render_template("errors/403.html"), 403

    full_name = dashboard["customer"]["full_name"]
    dashboard["customer"]["initials"] = "".join(
        part[0] for part in full_name.split()[:2]
    ).upper()
    return render_template(
        "customer/dashboard.html",
        dashboard=dashboard,
        today=date.today(),
    )


@dashboard_bp.get("/api/dashboard/activity")
@login_required
def dashboard_activity():
    period = request.args.get("period", "weekly")
    if period not in {"weekly", "monthly"}:
        return jsonify({"error": "Choose weekly or monthly activity."}), 400

    try:
        activity = get_transaction_activity(session["user_id"], period)
    except (ConnectionError, Error):
        current_app.logger.exception("Unable to load customer transaction activity")
        return jsonify({"error": "Transaction activity is temporarily unavailable."}), 503
    return jsonify(activity)
