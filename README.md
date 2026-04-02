# Vulnerable Test Platform

> **WARNING:** This application contains intentional security vulnerabilities. Do **NOT** deploy in production or expose to the internet.

## Project Structure

```
vuln-platform/
├── app.py                  # Entry point (Flask factory pattern)
├── config.py               # Configuration — hardcoded secrets
├── requirements.txt
├── README.md
├── models/
│   ├── __init__.py
│   ├── database.py         # DB connection & init
│   └── user.py             # User model (SQL Injection)
├── routes/
│   ├── __init__.py         # Blueprint registration
│   ├── auth.py             # SQL Injection, XSS
│   ├── search.py           # Reflected XSS
│   ├── comments.py         # Stored XSS
│   ├── admin.py            # Info Disclosure, Exposed Config
│   ├── files.py            # Path Traversal
│   ├── users.py            # IDOR / Broken Access Control
│   ├── network.py          # Command Injection, SSRF
│   └── redirect.py         # Open Redirect
├── templates/
│   ├── base.html           # Layout template
│   ├── index.html
│   ├── login.html          # XSS via |safe
│   ├── search.html         # autoescape false
│   ├── comments.html       # Stored XSS via |safe
│   ├── ping.html
│   ├── file_reader.html    # autoescape false
│   ├── user_profile.html
│   ├── debug.html
│   ├── redirect.html
│   └── fetch.html          # autoescape false
├── static/
│   ├── css/style.css
│   └── js/app.js           # DOM-based XSS
└── utils/
    ├── __init__.py
    ├── helpers.py           # Command Injection, SSRF, Path Traversal
    └── validators.py        # Weak / broken validators
```

## Quick Start

```powershell
# 1. Navigate to the project folder
cd c:\Users\PankajSunilGanage\Documents\RAVEN\vuln-platform

# 2. Create a virtual environment
python -m venv venv

# 3. Activate it
.\venv\Scripts\Activate

# 4. Install dependencies
pip install -r requirements.txt

# 5. Run the app
python app.py
```

The app will start at **http://127.0.0.1:5000**.

## Endpoints & Vulnerabilities

| Endpoint | File(s) | Vulnerability |
|---|---|---|
| `/login` | `routes/auth.py`, `models/user.py`, `templates/login.html` | SQL Injection, XSS |
| `/search` | `routes/search.py`, `templates/search.html` | Reflected XSS |
| `/comment` | `routes/comments.py`, `utils/validators.py`, `templates/comments.html` | Stored XSS |
| `/ping` | `routes/network.py`, `utils/helpers.py` | Command Injection |
| `/file/<path>` | `routes/files.py`, `utils/helpers.py`, `utils/validators.py` | Path Traversal |
| `/user/<id>` | `routes/users.py`, `models/user.py` | Broken Access Control (IDOR) |
| `/debug` | `routes/admin.py`, `templates/debug.html` | Information Disclosure |
| `/redirect` | `routes/redirect.py` | Open Redirect |
| `/fetch` | `routes/network.py`, `utils/helpers.py`, `utils/validators.py` | SSRF |
| `/api/config` | `routes/admin.py`, `config.py` | Exposed Credentials |
| *any page* | `static/js/app.js` | DOM-based XSS (hash fragment) |

## Test Credentials

| Username | Password |
|---|---|
| admin | admin123 |
| user | password |
| manager | s3cretM@nager |

**SQL Injection payload:** `' OR '1'='1`
