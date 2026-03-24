# Vulnerable Test Platform

> **WARNING:** This application contains intentional security vulnerabilities. Do **NOT** deploy in production or expose to the internet.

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

| Endpoint | Vulnerability |
|---|---|
| `/login` | SQL Injection, XSS |
| `/search` | Reflected XSS |
| `/comment` | Stored XSS |
| `/ping` | Command Injection |
| `/file/<path>` | Path Traversal |
| `/user/<id>` | Broken Access Control (IDOR) |
| `/debug` | Information Disclosure |
| `/redirect` | Open Redirect |
| `/fetch` | SSRF |
| `/api/config` | Exposed Credentials |

## Test Credentials

| Username | Password |
|---|---|
| admin | admin123 |
| user | password |
| manager | s3cretM@nager |

**SQL Injection payload:** `' OR '1'='1`
