from flask import Blueprint, render_template

from routes.auth_routes import login_required

profile_bp = Blueprint("profile", __name__)


@profile_bp.get("/profile")
@login_required
def profile():
    return render_template("customer/profile.html")


@profile_bp.get("/settings")
@login_required
def settings():
    return render_template("customer/settings.html")
