"""
Utility helpers used across the application.
"""

import os
import subprocess
import urllib.request


def run_system_command(command):
    """Execute a system command and return its output.

    VULN: Command Injection — passes user-controlled input to shell.
    """
    try:
        if os.name == "nt":
            result = subprocess.check_output(
                command, shell=True, stderr=subprocess.STDOUT, timeout=10
            )
        else:
            result = subprocess.check_output(
                command, shell=True, stderr=subprocess.STDOUT, timeout=10
            )
        return result.decode(errors="replace")
    except subprocess.CalledProcessError as e:
        return e.output.decode(errors="replace")
    except Exception as e:
        return str(e)


def fetch_url(url):
    """Fetch content from any URL.

    VULN: SSRF — no restriction on target URL. Can reach internal services.
    """
    try:
        resp = urllib.request.urlopen(url, timeout=5)
        return resp.read(4096).decode(errors="replace")
    except Exception as e:
        return str(e)


def read_file_contents(filepath):
    """Read and return file contents.

    VULN: Path Traversal — no validation on the filepath.
    Allows ../../ sequences to escape intended directory.
    """
    try:
        with open(filepath, "r", errors="replace") as f:
            return f.read(4096)
    except Exception as e:
        return str(e)


def render_unsafe_html(user_input):
    """Wrap user input into HTML without escaping.

    VULN: XSS — returns raw HTML with user content embedded.
    """
    return f"<div class='user-content'>{user_input}</div>"


def build_log_message(user, action):
    """Build a log message with user info.

    VULN: Sensitive data in logs — includes password.
    """
    return f"[AUDIT] User {user.username} (pwd={user.password}) performed: {action}"
