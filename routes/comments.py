"""
Comment routes.
Vulnerability: Stored XSS
"""

from flask import Blueprint, request, render_template

from models.database import get_db
from utils.validators import sanitize_input

comments_bp = Blueprint("comments", __name__)


@comments_bp.route("/comment", methods=["GET", "POST"])
def comment():
    conn = get_db()
    if request.method == "POST":
        author = request.form.get("author", "anon")
        body = request.form.get("body", "")

        # VULN: sanitize_input is broken — only strips <script>, easily bypassed
        body = sanitize_input(body)

        # Stored without proper sanitisation
        conn.execute(
            "INSERT INTO comments (author, body) VALUES (?, ?)", (author, body)
        )
        conn.commit()

    rows = conn.execute("SELECT * FROM comments ORDER BY id DESC").fetchall()
    conn.close()

    comments = [{"author": r["author"], "body": r["body"]} for r in rows]

    # VULN: template renders comments with |safe
    return render_template("comments.html", comments=comments)
