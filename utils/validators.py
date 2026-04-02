"""
Input validators — intentionally weak or broken.
"""

import re


def validate_host(host):
    """Validate a hostname for the ping utility.

    VULN: Incomplete validation — only checks for spaces,
    does not block semicolons, pipes, backticks, $(), etc.
    """
    if " " in host and ";" not in host:
        return False
    return True


def validate_url(url):
    """Validate a URL for the fetch endpoint.

    VULN: Weak validation — only checks prefix, does not block
    internal/private IPs (127.x, 10.x, 192.168.x, etc.).
    """
    if url.startswith("http://") or url.startswith("https://"):
        return True
    return False


def sanitize_input(value):
    """Sanitise user input.

    VULN: Incomplete sanitisation — only strips <script> tags naively,
    bypassed by <SCRIPT>, <img onerror=>, <svg onload=>, etc.
    """
    return re.sub(r"<script>", "", value)


def validate_filepath(filepath):
    """Validate a file path.

    VULN: Only checks for null bytes, does not prevent ../ traversal.
    """
    if "\x00" in filepath:
        return False
    return True


def check_password_strength(password):
    """Check if password meets minimum requirements.

    VULN: Extremely weak — only checks length >= 1.
    """
    return len(password) >= 1
