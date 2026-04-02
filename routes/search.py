"""
Search routes.
Vulnerability: Reflected XSS
"""

from flask import Blueprint, request, render_template

search_bp = Blueprint("search", __name__)


@search_bp.route("/search")
def search():
    q = request.args.get("q", "")
    # VULN: user input passed to template and rendered with |safe
    return render_template("search.html", query=q)
