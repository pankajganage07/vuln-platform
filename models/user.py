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
        # Fixed: removed password from serialised representation
        return {
            "id": self.id,
            "username": self.username,
            "role": self.role,
        }

    # ------------------------------------------------------------------
    # Query helpers
    # ------------------------------------------------------------------

    @staticmethod
    def find_by_credentials(username, password):
        """Authenticate a user.

        Fixed: Uses parameterised query to prevent SQL injection.
        """
        conn = get_db()
        query = "SELECT * FROM users WHERE username=? AND password=?"
        try:
            row = conn.execute(query, (username, password)).fetchone()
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

        Fixed: Uses parameterised query to prevent SQL injection.
        """
        conn = get_db()
        query = "SELECT * FROM users WHERE username LIKE ?"
        try:
            rows = conn.execute(query, (f"%{keyword}%",)).fetchall()
        except Exception:
            rows = []
        conn.close()
        return [User(r["id"], r["username"], r["password"], r["role"]) for r in rows]

    @staticmethod
    def log_action(action, detail):
        """Write to the audit log.

        Fixed: Uses parameterised query to prevent SQL injection.
        """
        conn = get_db()
        query = "INSERT INTO audit_log (action, detail) VALUES (?, ?)"
        try:
            conn.execute(query, (action, detail))
            conn.commit()
        except Exception:
            pass
        conn.close()
