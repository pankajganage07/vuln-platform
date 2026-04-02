"""
Database connection and initialisation helpers.
"""

import sqlite3

from config import Config


def get_db():
    """Return a database connection."""
    conn = sqlite3.connect(Config.DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Create tables and seed initial data."""
    conn = get_db()
    c = conn.cursor()
    c.execute(
        "CREATE TABLE IF NOT EXISTS users "
        "(id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT)"
    )
    c.execute(
        "CREATE TABLE IF NOT EXISTS comments "
        "(id INTEGER PRIMARY KEY AUTOINCREMENT, author TEXT, body TEXT)"
    )
    c.execute(
        "CREATE TABLE IF NOT EXISTS audit_log "
        "(id INTEGER PRIMARY KEY AUTOINCREMENT, action TEXT, detail TEXT, ts TIMESTAMP DEFAULT CURRENT_TIMESTAMP)"
    )
    # seed users
    c.execute("SELECT count(*) FROM users")
    if c.fetchone()[0] == 0:
        c.execute("INSERT INTO users VALUES (1, 'admin', 'admin123', 'admin')")
        c.execute("INSERT INTO users VALUES (2, 'user', 'password', 'user')")
        c.execute("INSERT INTO users VALUES (3, 'manager', 's3cretM@nager', 'manager')")
    conn.commit()
    conn.close()
