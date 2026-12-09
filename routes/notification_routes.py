from functools import wraps

import mysql.connector
from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    redirect,
    render_template,
    session,
    url_for,
)

from models.notification_model import (
    list_customer_notifications,
    mark_all_customer_notifications_read,
    mark_customer_notification_read,
)
from routes.auth_routes import login_required

notification_bp = Blueprint("notifications", __name__)


def customer_required(view):
    @wraps(view)
    @login_required
    def wrapped_view(*args, **kwargs):
        if session.get("role") != "customer":
            abort(403)
        return view(*args, **kwargs)

    return wrapped_view


def _database_unavailable():
    current_app.logger.exception("Database error in customer notifications")
    return render_template(
        "errors/500.html",
        message="Notifications are temporarily unavailable. Please try again later.",
    ), 503


@notification_bp.get("/notifications")
@customer_required
def notifications():
    try:
        records = list_customer_notifications(session["user_id"])
    except (mysql.connector.Error, ConnectionError):
        return _database_unavailable()
    unread_count = sum(record["read_at"] is None for record in records)
    return render_template(
        "customer/notifications.html",
        notifications=records,
        unread_count=unread_count,
    )


@notification_bp.post("/notifications/<int:notification_id>/read")
@customer_required
def mark_notification_read(notification_id):
    try:
        marked = mark_customer_notification_read(
            session["user_id"], notification_id
        )
    except (mysql.connector.Error, ConnectionError):
        return _database_unavailable()
    if not marked:
        abort(404)
    flash("Notification marked as read.", "success")
    return redirect(url_for("notifications.notifications"))


@notification_bp.post("/notifications/read-all")
@customer_required
def mark_notifications_read_all():
    try:
        marked = mark_all_customer_notifications_read(session["user_id"])
    except (mysql.connector.Error, ConnectionError):
        return _database_unavailable()
    flash(f"{marked} notification(s) marked as read.", "success")
    return redirect(url_for("notifications.notifications"))
