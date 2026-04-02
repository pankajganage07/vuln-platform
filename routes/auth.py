"""
Authentication routes.
Vulnerabilities: SQL Injection, XSS
"""

from flask import Blueprint, request, render_template

from models.user import User

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    message = ""
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        # VULN: SQL Injection via User model
        user = User.find_by_credentials(username, password)

        if user:
            # VULN: Logs contain password
            User.log_action("login_success", f"User {user.username} logged in")
            message = (
                f"<p style='color:lime'>Welcome, {user.username}! Role: {user.role}</p>"
            )
        else:
            # VULN: XSS — username reflected without escaping
            message = f"<p style='color:red'>Invalid credentials for: {username}</p>"

    # VULN: render_template with |safe in template allows XSS
    return render_template("login.html", message=message)
