from .auth import auth_bp
from .search import search_bp
from .comments import comments_bp
from .admin import admin_bp
from .files import files_bp
from .users import users_bp
from .network import network_bp
from .redirect import redirect_bp
from flask import Blueprint, request, redirect, abort, jsonify
from utils import validate_redirect_url, fetch_url_safely
import logging

# SECURITY FIX: Add secure redirect and fetch endpoints
secure_bp = Blueprint("secure", __name__)

@secure_bp.route("/redirect")
def secure_redirect():
    """Secure redirect endpoint with URL validation."""
    url = request.args.get("url")
    if not url:
        abort(400, "Missing url parameter")
    
    # SECURITY FIX: Validate redirect URL against allowlist
    if not validate_redirect_url(url):
        logging.warning(f"Blocked redirect attempt to: {url}")
        abort(400, "Invalid redirect URL")
    
    return redirect(url, code=302)

@secure_bp.route("/fetch")
def secure_fetch():
    """Secure URL fetch endpoint with validation."""
    url = request.args.get("url")
    if not url:
        abort(400, "Missing url parameter")
    
    # SECURITY FIX: Use safe URL fetching with validation
    try:
        content = fetch_url_safely(url)
        return jsonify({"content": content})
    except ValueError as e:
        logging.warning(f"Blocked fetch attempt to: {url} - {str(e)}")
        abort(400, str(e))
    except Exception as e:
        logging.error(f"Fetch error for {url}: {str(e)}")
        abort(500, "Fetch failed")

@secure_bp.route("/comment", methods=["POST"])
def secure_comment():
    """Secure comment endpoint with input sanitization."""
    comment = request.form.get("comment", "")
    
    # SECURITY FIX: Sanitize input to prevent format string attacks
    if "%" in comment:
        logging.warning(f"Blocked comment with format specifiers: {comment[:50]}...")
        abort(400, "Invalid comment format")
    
    # Process comment safely
    return jsonify({"status": "success", "message": "Comment processed"})

def register_blueprints(app):
    """Register all route blueprints with the Flask app."""
    app.register_blueprint(auth_bp)
    app.register_blueprint(search_bp)
    app.register_blueprint(comments_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(files_bp)
    app.register_blueprint(users_bp)
    app.register_blueprint(network_bp)
    app.register_blueprint(redirect_bp)
    app.register_blueprint(secure_bp)
