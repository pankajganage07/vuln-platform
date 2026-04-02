"""
User profile routes.
Vulnerability: Broken Access Control / IDOR
"""

from flask import Blueprint, render_template

from models.user import User

users_bp = Blueprint("users", __name__)


@users_bp.route("/user/<int:user_id>")
def user_profile(user_id):
    # VULN: No authorisation check — any visitor can view any user profile
    user = User.find_by_id(user_id)
    if user:
        # VULN: to_dict() exposes password
        return render_template("user_profile.html", user=user.to_dict())
    return "User not found", 404
