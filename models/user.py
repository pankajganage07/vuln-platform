"""
User model — data access layer for the users table.
"""

from models.database import get_db


class User:
    """Simple user data-access object."""

    def __init__(self, id, username, password, role):
        self.id = id
        self.username = username
        self.password = password
        self.role = role

    def to_dict(self):
        # VULN: exposes password in serialised representation
        return {
            "id": self.id,
            "username": self.username,
            "password": self.password,
            "role": self.role,
        }

    # ------------------------------------------------------------------
    # Query helpers
    # ------------------------------------------------------------------

    @staticmethod
    def find_by_credentials(username, password):
        """Authenticate a user.

        VULN: SQL Injection — uses string formatting instead of parameterised query.
        """
        conn = get_db()
        query = (
            f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
        )
        try:
            row = conn.execute(query).fetchone()
        except Exception:
            row = None
        conn.close()
        if row:
            return User(row["id"], row["username"], row["password"], row["role"])
        return None

    @staticmethod
    def find_by_id(user_id):
        """Look up a user by primary key.

        VULN: No authorisation check — caller can request any user.
        """
        conn = get_db()
        row = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        conn.close()
        if row:
            return User(row["id"], row["username"], row["password"], row["role"])
        return None

    @staticmethod
    def search(keyword):
        """Search users by username.

        VULN: SQL Injection — string concatenation in LIKE clause.
        """
        conn = get_db()
        query = f"SELECT * FROM users WHERE username LIKE '%{keyword}%'"
        try:
            rows = conn.execute(query).fetchall()
        except Exception:
            rows = []
        conn.close()
        return [User(r["id"], r["username"], r["password"], r["role"]) for r in rows]

    @staticmethod
    def log_action(action, detail):
        """Write to the audit log.

        VULN: SQL Injection — detail parameter concatenated.
        """
        conn = get_db()
        query = (
            f"INSERT INTO audit_log (action, detail) VALUES ('{action}', '{detail}')"
        )
        try:
            conn.execute(query)
            conn.commit()
        except Exception:
            pass
        conn.close()
