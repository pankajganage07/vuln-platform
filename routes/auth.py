"""
Authentication routes.
Vulnerabilities: SQL Injection, XSS
"""

from flask import Blueprint, request, render_template
from markupsafe import escape

from models.user import User

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    message = ""
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        # SECURITY: SQL injection is handled in User.find_by_credentials (models/user.py must use parameterized queries)
        user = User.find_by_credentials(username, password)

        if user:
            # SECURITY: Log only username, never password
            User.log_action("login_success", f"User {user.username} logged in")
            # SECURITY: Escape user-controlled data to prevent XSS
            message = (
                f"<p style='color:lime'>Welcome, {escape(user.username)}! Role: {escape(user.role)}</p>"
            )
        else:
            # SECURITY: Escape username to prevent XSS when reflecting user input
            message = f"<p style='color:red'>Invalid credentials for: {escape(username)}</p>"

    # SECURITY: Message now contains escaped content; template should not use |safe filter
    return render_template("login.html", message=message)