"""
Redirect routes.
Vulnerability: Open Redirect
"""

from flask import Blueprint, request, redirect as flask_redirect, render_template

redirect_bp = Blueprint("redirect", __name__)


@redirect_bp.route("/redirect")
def open_redirect():
    url = request.args.get("url", "")
    if url:
        # VULN: redirects to any URL without validation
        return flask_redirect(url)
    return render_template("redirect.html")
