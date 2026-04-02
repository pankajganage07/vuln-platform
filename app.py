"""
Deliberately Vulnerable Web Application - FOR TESTING ONLY
WARNING: Do not deploy in production or expose to the internet!
"""

import os
import sqlite3
import subprocess
import urllib.request

from flask import (
    Flask,
    request,
    redirect,
    jsonify,
    render_template_string,
)

app = Flask(__name__)

DB_PATH = os.path.join(os.path.dirname(__file__), "vuln.db")

# ---------------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------------


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    c = conn.cursor()
    c.execute(
        "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT)"
    )
    c.execute(
        "CREATE TABLE IF NOT EXISTS comments (id INTEGER PRIMARY KEY AUTOINCREMENT, author TEXT, body TEXT)"
    )
    # seed users
    c.execute("SELECT count(*) FROM users")
    if c.fetchone()[0] == 0:
        c.execute("INSERT INTO users VALUES (1, 'admin', 'admin123', 'admin')")
        c.execute("INSERT INTO users VALUES (2, 'user', 'password', 'user')")
        c.execute("INSERT INTO users VALUES (3, 'manager', 's3cretM@nager', 'manager')")
    conn.commit()
    conn.close()


# ---------------------------------------------------------------------------
# HTML template (mirrors the screenshot)
# ---------------------------------------------------------------------------

HOME_PAGE = """
<!DOCTYPE html>
<html>
<head><title>Vuln Platform</title>
<style>
  body { background: #1a1a2e; color: #eee; font-family: Arial, sans-serif; padding: 2rem; }
  h1 { color: #e94560; }
  a { color: #0f3460; background: #e94560; padding: 2px 8px; border-radius: 4px; text-decoration: none; }
  a:hover { opacity: .85; }
  ul { line-height: 2; }
  .warn { color: #e94560; font-weight: bold; }
</style>
</head>
<body>
<h1>&#128680; VULNERABLE APPLICATION - FOR TESTING ONLY &#128680;</h1>
<p class="warn">WARNING: This application contains intentional security vulnerabilities.</p>
<p>Do not deploy in production or expose to the internet!</p>

<h2>Available Endpoints:</h2>
<ul>
  <li><a href="/login">/login</a> - SQL Injection, XSS</li>
  <li><a href="/search?q=test">/search</a> - Reflected XSS</li>
  <li><a href="/comment">/comment</a> - Stored XSS</li>
  <li><a href="/ping?host=127.0.0.1">/ping</a> - Command Injection</li>
  <li><a href="/file/etc/passwd">/file/&lt;path&gt;</a> - Path Traversal</li>
  <li><a href="/user/1">/user/&lt;id&gt;</a> - Broken Access Control, IDOR</li>
  <li><a href="/debug">/debug</a> - Information Disclosure</li>
  <li><a href="/redirect?url=https://example.com">/redirect</a> - Open Redirect</li>
  <li><a href="/fetch?url=http://127.0.0.1:5000">/fetch</a> - SSRF</li>
  <li><a href="/api/config">/api/config</a> - Exposed Credentials</li>
</ul>

<h2>Test Credentials:</h2>
<ul>
  <li>Username: admin, Password: admin123</li>
  <li>Username: user, Password: password</li>
  <li>SQL Injection: ' OR '1'='1</li>
</ul>
</body>
</html>
"""

# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@app.route("/")
def index():
    return HOME_PAGE


# 1) SQL Injection + XSS on login
@app.route("/login", methods=["GET", "POST"])
def login():
    message = ""
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        conn = get_db()
        # VULN: SQL Injection — string concatenation in query
        query = (
            f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
        )
        try:
            row = conn.execute(query).fetchone()
            if row:
                message = f"<p style='color:lime'>Welcome, {row['username']}! Role: {row['role']}</p>"
            else:
                # VULN: XSS — username reflected without escaping
                message = (
                    f"<p style='color:red'>Invalid credentials for: {username}</p>"
                )
        except Exception as e:
            message = f"<p style='color:orange'>SQL error: {e}</p>"
        conn.close()

    return render_template_string(
        """
    <!DOCTYPE html><html><head><title>Login</title>
    <style>body{background:#1a1a2e;color:#eee;font-family:Arial;padding:2rem}
    input{padding:6px;margin:4px 0;width:220px}button{padding:8px 16px;cursor:pointer}</style></head>
    <body><h2>Login</h2>
    """
        + message
        + """
    <form method="POST">
      <input name="username" placeholder="Username"><br>
      <input name="password" type="password" placeholder="Password"><br>
      <button type="submit">Login</button>
    </form>
    <p><a href="/" style="color:#e94560">Back</a></p>
    </body></html>
    """
    )


# 2) Reflected XSS
@app.route("/search")
def search():
    q = request.args.get("q", "")
    # VULN: user input reflected directly in HTML
    return render_template_string(
        """
    <!DOCTYPE html><html><head><title>Search</title>
    <style>body{background:#1a1a2e;color:#eee;font-family:Arial;padding:2rem}
    input{padding:6px;width:300px}button{padding:8px 16px}</style></head>
    <body><h2>Search</h2>
    <form><input name="q" value=\""""
        + q
        + """"><button>Search</button></form>
    <p>Results for: """
        + q
        + """</p>
    <p><a href="/" style="color:#e94560">Back</a></p>
    </body></html>
    """
    )


# 3) Stored XSS
@app.route("/comment", methods=["GET", "POST"])
def comment():
    conn = get_db()
    if request.method == "POST":
        author = request.form.get("author", "anon")
        body = request.form.get("body", "")
        # VULN: stored without sanitisation
        conn.execute(
            "INSERT INTO comments (author, body) VALUES (?, ?)", (author, body)
        )
        conn.commit()

    rows = conn.execute("SELECT * FROM comments ORDER BY id DESC").fetchall()
    conn.close()

    comments_html = ""
    for r in rows:
        # VULN: rendered without escaping
        comments_html += f"<div style='border:1px solid #444;padding:8px;margin:6px 0'><b>{r['author']}</b>: {r['body']}</div>"

    return f"""
    <!DOCTYPE html><html><head><title>Comments</title>
    <style>body{{background:#1a1a2e;color:#eee;font-family:Arial;padding:2rem}}
    input,textarea{{padding:6px;width:300px}}button{{padding:8px 16px}}</style></head>
    <body><h2>Comments</h2>
    <form method="POST">
      <input name="author" placeholder="Name"><br>
      <textarea name="body" placeholder="Comment"></textarea><br>
      <button type="submit">Post</button>
    </form>
    <h3>All Comments</h3>
    {comments_html}
    <p><a href="/" style="color:#e94560">Back</a></p>
    </body></html>
    """


# 4) Command Injection
@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # VULN: unsanitised input passed to shell
    try:
        if os.name == "nt":
            result = subprocess.check_output(
                f"ping -n 2 {host}", shell=True, stderr=subprocess.STDOUT, timeout=10
            )
        else:
            result = subprocess.check_output(
                f"ping -c 2 {host}", shell=True, stderr=subprocess.STDOUT, timeout=10
            )
        output = result.decode(errors="replace")
    except subprocess.CalledProcessError as e:
        output = e.output.decode(errors="replace")
    except Exception as e:
        output = str(e)

    return f"""
    <!DOCTYPE html><html><head><title>Ping</title>
    <style>body{{background:#1a1a2e;color:#eee;font-family:Arial;padding:2rem}}
    input{{padding:6px;width:220px}}button{{padding:8px 16px}}pre{{background:#111;padding:1rem;overflow:auto}}</style></head>
    <body><h2>Ping Utility</h2>
    <form><input name="host" value="{host}" placeholder="Host"><button>Ping</button></form>
    <pre>{output}</pre>
    <p><a href="/" style="color:#e94560">Back</a></p>
    </body></html>
    """


# 5) Path Traversal
@app.route("/file/<path:filepath>")
def read_file_route(filepath):
    # VULN: no path validation, allows ../../ traversal
    try:
        with open(filepath, "r", errors="replace") as f:
            content = f.read(4096)
    except Exception as e:
        content = str(e)

    return f"""
    <!DOCTYPE html><html><head><title>File Reader</title>
    <style>body{{background:#1a1a2e;color:#eee;font-family:Arial;padding:2rem}}
    pre{{background:#111;padding:1rem;overflow:auto}}</style></head>
    <body><h2>File: {filepath}</h2>
    <pre>{content}</pre>
    <p><a href="/" style="color:#e94560">Back</a></p>
    </body></html>
    """


# 6) Broken Access Control / IDOR
@app.route("/user/<int:user_id>")
def user_profile(user_id):
    # VULN: no authorisation check — any user can view any profile
    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    conn.close()
    if row:
        data = dict(row)
        return f"""
        <!DOCTYPE html><html><head><title>User Profile</title>
        <style>body{{background:#1a1a2e;color:#eee;font-family:Arial;padding:2rem}}
        pre{{background:#111;padding:1rem}}</style></head>
        <body><h2>User Profile</h2>
        <pre>{data}</pre>
        <p>Try /user/1, /user/2, /user/3 ...</p>
        <p><a href="/" style="color:#e94560">Back</a></p>
        </body></html>
        """
    return "User not found", 404


# 7) Information Disclosure
@app.route("/debug")
def debug():
    # VULN: exposes environment variables and internal paths
    env_vars = dict(os.environ)
    return f"""
    <!DOCTYPE html><html><head><title>Debug</title>
    <style>body{{background:#1a1a2e;color:#eee;font-family:Arial;padding:2rem}}
    pre{{background:#111;padding:1rem;overflow:auto;max-height:600px}}</style></head>
    <body><h2>Debug Information</h2>
    <h3>Environment Variables</h3>
    <pre>{env_vars}</pre>
    <h3>Server Paths</h3>
    <pre>App root: {os.path.abspath('.')}
DB path: {DB_PATH}
Python: {os.sys.executable}
PID: {os.getpid()}</pre>
    <p><a href="/" style="color:#e94560">Back</a></p>
    </body></html>
    """


# 8) Open Redirect
@app.route("/redirect")
def open_redirect():
    url = request.args.get("url", "")
    if url:
        # VULN: redirects to any URL without validation
        return redirect(url)
    return """
    <!DOCTYPE html><html><head><title>Redirect</title>
    <style>body{background:#1a1a2e;color:#eee;font-family:Arial;padding:2rem}
    input{padding:6px;width:300px}button{padding:8px 16px}</style></head>
    <body><h2>Open Redirect</h2>
    <form><input name="url" placeholder="URL to redirect to"><button>Go</button></form>
    <p><a href="/" style="color:#e94560">Back</a></p>
    </body></html>
    """


# 9) SSRF
@app.route("/fetch")
def fetch():
    url = request.args.get("url", "")
    content = ""
    if url:
        # VULN: fetches any URL including internal services
        try:
            resp = urllib.request.urlopen(url, timeout=5)
            content = resp.read(4096).decode(errors="replace")
        except Exception as e:
            content = str(e)

    return f"""
    <!DOCTYPE html><html><head><title>Fetch</title>
    <style>body{{background:#1a1a2e;color:#eee;font-family:Arial;padding:2rem}}
    input{{padding:6px;width:300px}}button{{padding:8px 16px}}pre{{background:#111;padding:1rem;overflow:auto}}</style></head>
    <body><h2>URL Fetcher (SSRF)</h2>
    <form><input name="url" value="{url}" placeholder="URL"><button>Fetch</button></form>
    <pre>{content}</pre>
    <p><a href="/" style="color:#e94560">Back</a></p>
    </body></html>
    """


# 10) Exposed Credentials
@app.route("/api/config")
def api_config():
    # VULN: sensitive config exposed without auth
    return jsonify(
        {
            "database": DB_PATH,
            "secret_key": "super-secret-key-12345",
            "api_key": "sk-live-FAKE-KEY-FOR-TESTING-abc123xyz",
            "admin_password": "admin123",
            "db_connection_string": "postgresql://admin:admin123@localhost:5432/prod",
            "smtp_password": "mailpass789",
            "debug": True,
            "aws_access_key": "AKIAIOSFODNN7EXAMPLE",
            "aws_secret_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        }
    )


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    init_db()
    print("\n⚠️  WARNING: This is a deliberately vulnerable application!")
    print("⚠️  Do NOT expose to the internet or use in production!\n")
    app.run(host="127.0.0.1", port=5000, debug=True)
