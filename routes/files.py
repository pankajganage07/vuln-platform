"""
File reader routes.
Vulnerability: Path Traversal
"""

from flask import Blueprint, render_template

from utils.helpers import read_file_contents
from utils.validators import validate_filepath

files_bp = Blueprint("files", __name__)


@files_bp.route("/file/<path:filepath>")
def read_file_route(filepath):
    # VULN: validate_filepath only blocks null bytes, not ../
    if not validate_filepath(filepath):
        return "Invalid path", 400

    # VULN: Path Traversal — reads arbitrary files from disk
    content = read_file_contents(filepath)
    return render_template("file_reader.html", filepath=filepath, content=content)
