"""
Network utility routes.
Vulnerabilities: Command Injection, SSRF
"""

import os

from flask import Blueprint, request, render_template

from utils.helpers import run_system_command, fetch_url
from utils.validators import validate_host, validate_url

network_bp = Blueprint("network", __name__)


@network_bp.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")

    # VULN: validate_host is broken — allows semicolons, pipes, backticks
    if not validate_host(host):
        return "Invalid host", 400

    # VULN: Command Injection — unsanitised input to shell
    if os.name == "nt":
        command = f"ping -n 2 {host}"
    else:
        command = f"ping -c 2 {host}"

    output = run_system_command(command)
    return render_template("ping.html", host=host, output=output)


@network_bp.route("/fetch")
def fetch():
    url = request.args.get("url", "")
    content = ""
    if url:
        # VULN: validate_url only checks prefix, allows internal IPs
        if not validate_url(url):
            return "Invalid URL — must start with http(s)://", 400

        # VULN: SSRF — fetches any URL including internal services
        content = fetch_url(url)

    return render_template("fetch.html", url=url, content=content)
