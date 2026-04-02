"""
Admin / debug routes.
Vulnerabilities: Information Disclosure, Exposed Credentials
"""

import os

from flask import Blueprint, jsonify, render_template

from config import Config

admin_bp = Blueprint("admin", __name__)


@admin_bp.route("/debug")
def debug():
    # VULN: exposes environment variables and internal paths without auth
    env_vars = dict(os.environ)
    server_info = {
        "app_root": os.path.abspath("."),
        "db_path": Config.DB_PATH,
        "python": os.sys.executable,
        "pid": os.getpid(),
    }
    return render_template("debug.html", env_vars=env_vars, server_info=server_info)


@admin_bp.route("/api/config")
def api_config():
    # VULN: sensitive config exposed without authentication
    return jsonify(
        {
            "database": Config.DB_PATH,
            "secret_key": Config.SECRET_KEY,
            "api_key": Config.API_KEY,
            "admin_password": Config.ADMIN_PASSWORD,
            "db_connection_string": Config.DB_CONNECTION_STRING,
            "smtp_password": Config.SMTP_PASSWORD,
            "debug": Config.DEBUG,
            "aws_access_key": Config.AWS_ACCESS_KEY,
            "aws_secret_key": Config.AWS_SECRET_KEY,
        }
    )
