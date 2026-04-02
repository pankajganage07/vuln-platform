from .auth import auth_bp
from .search import search_bp
from .comments import comments_bp
from .admin import admin_bp
from .files import files_bp
from .users import users_bp
from .network import network_bp
from .redirect import redirect_bp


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
