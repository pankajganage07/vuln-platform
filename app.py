"""
Deliberately Vulnerable Web Application - FOR TESTING ONLY
WARNING: Do not deploy in production or expose to the internet!
"""

from flask import Flask, render_template

from config import Config
from models.database import init_db
from routes import register_blueprints
from middleware.csrf import init_csrf_protection


def create_app(config_class=Config):
    """Application factory."""
    app = Flask(__name__)
    app.config.from_object(config_class)

    # Initialize CSRF protection
    init_csrf_protection(app)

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
    # VULN: Debug mode enabled in production
    app.run(host="127.0.0.1", port=5000, debug=True)
