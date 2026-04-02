"""
Application configuration.
"""

import os


class Config:
    """Base configuration."""

    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
    DB_PATH = os.path.join(BASE_DIR, "vuln.db")

    # VULN: Hardcoded secret key
    SECRET_KEY = "super-secret-key-12345"

    # VULN: Hardcoded API keys
    API_KEY = "sk-live-FAKE-KEY-FOR-TESTING-abc123xyz"

    # VULN: Hardcoded database credentials
    DB_CONNECTION_STRING = "postgresql://admin:admin123@localhost:5432/prod"

    # VULN: Hardcoded SMTP credentials
    SMTP_HOST = "smtp.example.com"
    SMTP_PORT = 587
    SMTP_USER = "noreply@vulnplatform.com"
    SMTP_PASSWORD = "mailpass789"

    # VULN: Hardcoded AWS credentials
    AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
    AWS_SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    AWS_REGION = "us-east-1"

    # VULN: Debug enabled
    DEBUG = True

    # VULN: Admin password in config
    ADMIN_PASSWORD = "admin123"


class DevelopmentConfig(Config):
    """Development configuration."""

    DEBUG = True
    TESTING = False


class ProductionConfig(Config):
    """Production configuration — still uses hardcoded secrets."""

    # VULN: Same hardcoded secrets in production config
    DEBUG = False
    SECRET_KEY = "prod-secret-key-67890"
    DB_CONNECTION_STRING = "postgresql://prod_admin:Pr0dP@ss!@db.internal:5432/prod"


config_by_name = {
    "development": DevelopmentConfig,
    "production": ProductionConfig,
    "default": DevelopmentConfig,
}
