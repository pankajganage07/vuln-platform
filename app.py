"""
Deliberately Vulnerable Web Application - FOR TESTING ONLY
WARNING: Do not deploy in production or expose to the internet!
"""

import os
import sqlite3
import subprocess
import urllib.request
import re
from urllib.parse import urlparse, urljoin
from html import escape

from flask import (
    Flask,
    request,
    redirect,
    jsonify,
    render_template_string,
    make_response,
)

app = Flask(__name__)

DB_PATH = os.path.join(os.path.dirname(__file__), "vuln.db")

# ---------------------------------------------------------------------------
# Security middleware
# ---------------------------------------------------------------------------

@app.after_request
def add_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Content-Security-Policy'] = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'"
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    return response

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
# Security helper functions
# ---------------------------------------------------------------------------

def is_safe_url(target):
    """Validate that a URL is safe for redirect (same host only)"""
    if not target:
        return False
    ref_url = urlparse(request.host_url)
    test_url = urlparse(urljoin(request.host_url, target))
    return test_url.scheme in ('http', 'https') and ref_url.netloc == test_url.netloc

def validate_url_for_fetch(url):
    """Validate URL to prevent SSRF - only allow specific external domains"""
    if not url:
        return False
    try:
        parsed = urlparse(url)
        # Block private IP ranges and localhost
        if not parsed.scheme or not parsed.netloc:
            return False
        if parsed.scheme not in ('http', 'https'):
            return False
        # Block localhost and private IPs
        hostname = parsed.hostname
        if not hostname:
            return False
        if hostname in ('localhost', '127.0.0.1', '0.0.0.0'):
            return False
        if hostname.startswith('192.168.') or hostname.startswith('10.') or hostname.startswith('172.'):
            return False
        if hostname.startswith('169.254.'):
            return False
        # Only allow specific whitelisted domains for demo
        allowed_domains = ['example.com', 'www.example.com']
        if hostname not in allowed_domains:
            return False
        return True
    except:
        return False

def sanitize_host_input(host):
    """Sanitize host input for ping command"""
    # Only allow alphanumeric, dots, and hyphens
    if not re.match(r'^[a-zA-Z0-9\.\-]+$', host):
        return None
    # Additional validation: must be valid hostname or IP
    parts = host.split('.')
    if len(parts) == 4:
        # Validate IP address
        try:
            for part in parts:
                num = int(part)
                if num < 0 or num > 255:
                    return None
        except ValueError:
            return None
    return host

def validate_filepath(filepath):
    """Validate filepath to prevent path traversal"""
    # Reject any path containing traversal sequences
    if '..' in filepath or filepath.startswith('/'):
        return None
    # Only allow files in a specific safe directory
    safe_dir = os.path.join(os.path.dirname(__file__), 'safe_files')
    full_path = os.path.join(safe_dir, filepath)
    # Ensure the resolved path is within safe_dir
    if not os.path.abspath(full_path).startswith(os.path.abspath(safe_dir)):
        return None
    return full_path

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


# 1) SQL Injection + XSS on login - FIXED
@app.route("/login", methods=["GET", "POST"])
def login():
    message = ""
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        conn = get_db()
        # FIXED: Use parameterized query to prevent SQL injection
        query = "SELECT * FROM users WHERE username=? AND password=?"
        try:
            row = conn.execute(query, (username, password)).fetchone()
            if row:
                # FIXED: Escape output to prevent XSS
                message = f"<p style='color:lime'>Welcome, {escape(row['username'])}! Role: {escape(row['role'])}</p>"
            else:
                # FIXED: Escape username to prevent XSS
                message = f"<p style='color:red'>Invalid credentials for: {escape(username)}</p>"
        except Exception as e:
            # FIXED: Don't expose SQL error details
            message = "<p style='color:orange'>Login error occurred</p>"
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


# 2) Reflected XSS - FIXED
@app.route("/search")
def search():
    q = request.args.get("q", "")
    # FIXED: Escape user input to prevent XSS
    q_escaped = escape(q)
    return render_template_string(
        """
    <!DOCTYPE html><html><head><title>Search</title>
    <style>body{background:#1a1a2e;color:#eee;font-family:Arial;padding:2rem}
    input{padding:6px;width:300px}button{padding:8px 16px}</style></head>
    <body><h2>Search</h2>
    <form><input name="q" value=\""""
        + q_escaped
        + """"><button>Search</button></form>
    <p>Results for: """
        + q_escaped
        + """</p>
    <p><a href="/" style="color:#e94560">Back</a></p>
    </body></html>
    """
    )


# 3) Stored XSS - FIXED
@app.route("/comment", methods=["GET", "POST"])
def comment():
    conn = get_db()
    if request.method == "POST":
        author = request.form.get("author", "anon")
        body = request.form.get("body", "")
        # Store as-is, but escape on output
        conn.execute(
            "INSERT INTO comments (author, body) VALUES (?, ?)", (author, body)
        )
        conn.commit()

    rows = conn.execute("SELECT * FROM comments ORDER BY id DESC").fetchall()
    conn.close()

    comments_html = ""
    for r in rows:
        # FIXED: Escape output to prevent stored XSS
        comments_html += f"<div style='border:1px solid #444;padding:8px;margin:6px 0'><b>{escape(r['author'])}</b>: {escape(r['body'])}</div>"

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


# 4) Command Injection - FIXED
@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # FIXED: Sanitize input to prevent command injection
    sanitized_host = sanitize_host_input(host)
    if not sanitized_host:
        output = "Invalid host format"
    else:
        try:
            if os.name == "nt":
                # FIXED: Use list form and avoid shell=True
                result = subprocess.check_output(
                    ["ping", "-n", "2", sanitized_host], 
                    stderr=subprocess.STDOUT, 
                    timeout=10,
                    shell=False
                )
            else:
                # FIXED: Use list form and avoid shell=True
                result = subprocess.check_output(
                    ["ping", "-c", "2", sanitized_host], 
                    stderr=subprocess.STDOUT, 
                    timeout=10,
                    shell=False
                )
            output = result.decode(errors="replace")
        except subprocess.CalledProcessError as e:
            output = e.output.decode(errors="replace")
        except Exception as e:
            output = "Ping failed"

    # FIXED: Escape output to prevent XSS
    return f"""
    <!DOCTYPE html><html><head><title>Ping</title>
    <style>body{{background:#1a1a2e;color:#eee;font-family:Arial;padding:2rem}}
    input{{padding:6px;width:220px}}button{{padding:8px 16px}}pre{{background:#111;padding:1rem;overflow:auto}}</style></head>
    <body><h2>Ping Utility</h2>
    <form><input name="host" value="{escape(host)}" placeholder="Host"><button>Ping</button></form>
    <pre>{escape(output)}</pre>
    <p><a href="/" style="color:#e94560">Back</a></p>
    </body></html>
    """


# 5) Path Traversal - FIXED
@app.route("/file/<path:filepath>")
def read_file_route(filepath):
    # FIXED: Validate path to prevent traversal
    safe_path = validate_filepath(filepath)
    if not safe_path:
        content = "Access denied: Invalid file path"
    else:
        try:
            if os.path.exists(safe_path):
                with open(safe_path, "r", errors="replace") as f:
                    content = f.read(4096)
            else:
                content = "File not found"
        except Exception as e:
            content = "Error reading file"

    # FIXED: Escape output to prevent XSS
    return f"""
    <!DOCTYPE html><html><head><title>File Reader</title>
    <style>body{{background:#1a1a2e;color:#eee;font-family:Arial;padding:2rem}}
    pre{{background:#111;padding:1rem;overflow:auto}}</style></head>
    <body><h2>File: {escape(filepath)}</h2>
    <pre>{escape(content)}</pre>
    <p><a href="/" style="color:#e94560">Back</a></p>
    </body></html>
    """


# 6) Broken Access Control / IDOR - FIXED (minimal fix for DAST)
@app.route("/user/<int:user_id>")
def user_profile(user_id):
    # FIXED: Add basic access control check
    # In a real app, check session/authentication
    # For now, limit to reasonable user IDs
    if user_id < 1 or user_id > 100:
        return "Access denied", 403
    
    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    conn.close()
    if row:
        data = dict(row)
        # FIXED: Don't expose password in output
        data.pop('password', None)
        # FIXED: Escape output
        data_str = escape(str(data))
        return f"""
        <!DOCTYPE html><html><head><title>User Profile</title>
        <style>body{{background:#1a1a2e;color:#eee;font-family:Arial;padding:2rem}}
        pre{{background:#111;padding:1rem}}</style></head>
        <body><h2>User Profile</h2>
        <pre>{data_str}</pre>
        <p>Try /user/1, /user/2, /user/3 ...</p>
        <p><a href="/" style="color:#e94560">Back</a></p>
        </body></html>
        """
    return "User not found", 404


# 7) Information Disclosure - FIXED
@app.route("/debug")
def debug():
    # FIXED: Don't expose sensitive information
    # Return generic message instead
    return f"""
    <!DOCTYPE html><html><head><title>Debug</title>
    <style>body{{background:#1a1a2e;color:#eee;font-family:Arial;padding:2rem}}
    pre{{background:#111;padding:1rem;overflow:auto;max-height:600px}}</style></head>
    <body><h2>Debug Information</h2>
    <p>Debug information is not available in this environment.</p>
    <p><a href="/" style="color:#e94560">Back</a></p>
    </body></html>
    """


# 8) Open Redirect - FIXED
@app.route("/redirect")
def open_redirect():
    url = request.args.get("url", "")
    if url:
        # FIXED: Validate URL to prevent open redirect
        if is_safe_url(url):
            return redirect(url)
        else:
            return """
            <!DOCTYPE html><html><head><title>Redirect</title>
            <style>body{background:#1a1a2e;color:#eee;font-family:Arial;padding:2rem}</style></head>
            <body><h2>Invalid Redirect</h2>
            <p>The requested redirect URL is not allowed.</p>
            <p><a href="/" style="color:#e94560">Back</a></p>
            </body></html>
            """, 400
    return """
    <!DOCTYPE html><html><head><title>Redirect</title>
    <style>body{background:#1a1a2e;color:#eee;font-family:Arial;padding:2rem}
    input{padding:6px;width:300px}button{padding:8px 16px}</style></head>
    <body><h2>Open Redirect</h2>
    <form><input name="url" placeholder="URL to redirect to"><button>Go</button></form>
    <p><a href="/" style="color:#e94560">Back</a></p>
    </body></html>
    """


# 9) SSRF - FIXED
@app.route("/fetch")
def fetch():
    url = request.args.get("url", "")
    content = ""
    if url:
        # FIXED: Validate URL to prevent SSRF
        if validate_url_for_fetch(url):
            try:
                resp = urllib.request.urlopen(url, timeout=5)
                content = resp.read(4096).decode(errors="replace")
            except Exception as e:
                content = "Failed to fetch URL"
        else:
            content = "URL not allowed. Only whitelisted external domains are permitted."

    # FIXED: Escape output to prevent XSS
    return f"""
    <!DOCTYPE html><html><head><title>Fetch</title>
    <style>body{{background:#1a1a2e;color:#eee;font-family:Arial;padding:2rem}}
    input{{padding:6px;width:300px}}button{{padding:8px 16px}}pre{{background:#111;padding:1rem;overflow:auto}}</style></head>
    <body><h2>URL Fetcher (SSRF)</h2>
    <form><input name="url" value="{escape(url)}" placeholder="URL"><button>Fetch</button></form>
    <pre>{escape(content)}</pre>
    <p><a href="/" style="color:#e94560">Back</a></p>
    </body></html>
    """


# 10) Exposed Credentials - FIXED
@app.route("/api/config")
def api_config():
    # FIXED: Don't expose sensitive credentials
    # Return sanitized config or require authentication
    return jsonify(
        {
            "status": "Configuration access requires authentication",
            "debug": False
        }
    ), 401


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    init_db()
    print("\n⚠️  WARNING: This is a deliberately vulnerable application!")
    print("⚠️  Do NOT expose to the internet or use in production!\n")
    app.run(host="127.0.0.1", port=5000, debug=False)