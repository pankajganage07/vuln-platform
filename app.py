"""
Deliberately Vulnerable Web Application - FOR TESTING ONLY
WARNING: Do not deploy in production or expose to the internet!
"""

from flask import Flask, render_template
from flask_talisman import Talisman

from config import Config
from models.database import init_db
from routes import register_blueprints


def create_app(config_class=Config):
    """Application factory."""
    app = Flask(__name__)
    app.config.from_object(config_class)

    # Security headers middleware
    csp = {
        'default-src': "'self'",
        'script-src': "'self' 'unsafe-inline'",
        'style-src': "'self' 'unsafe-inline'",
        'img-src': "'self' data:",
        'font-src': "'self'",
        'connect-src': "'self'",
        'frame-ancestors': "'none'"
    }
    
    Talisman(
        app,
        force_https=False,
        strict_transport_security=False,
        content_security_policy=csp,
        content_security_policy_nonce_in=['script-src'],
        x_content_type_options=True,
        x_frame_options='DENY',
        x_xss_protection=True,
        referrer_policy='strict-origin-when-cross-origin',
        feature_policy={
            'geolocation': "'none'",
            'microphone': "'none'",
            'camera': "'none'"
        }
    )

    # Suppress server version header
    @app.after_request
    def remove_server_header(response):
        response.headers['Server'] = 'WebServer'
        return response

    # Custom error handlers to prevent information disclosure
    @app.errorhandler(404)
    def not_found_error(error):
        return render_template('error.html', error_code=404, error_message='Page not found'), 404

    @app.errorhandler(500)
    def internal_error(error):
        return render_template('error.html', error_code=500, error_message='Internal server error'), 500

    @app.errorhandler(Exception)
    def handle_exception(error):
        return render_template('error.html', error_code=500, error_message='An error occurred'), 500

    # Register all route blueprints
    register_blueprints(app)

    # Home page
    @app.route("/")
    def index():
        return render_template("index.html")

    return app


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    app = create_app()
    init_db()
    print("\n⚠️  WARNING: This is a deliberately vulnerable application!")
    print("⚠️  Do NOT expose to the internet or use in production!\n")
    # Fixed: Debug mode disabled
    app.run(host="127.0.0.1", port=5000, debug=False)