Want a clear-cut comparison before and after taking a snapshot of a linux host? Snaplens is just there for zooming through these differences.
Who am I ? A simple security and drift detector site developed using Flask and SQLite.

************************************************************************
Snaplens — Linux Configuration Drift Detector
************************************************************************

# Snaplens — Linux Configuration Drift Detector

## Project Overview
Snaplens is a secure web application built to solve a real problem in Linux server administration: configuration drift. During routine patch cycles, system administrators take snapshots of machines to allow for rollbacks. However, when a customer later reports missing data, pinpointing exactly *which* file was changed, deleted, or truncated is incredibly difficult.

Snaplens fixes this. It allows engineers to capture cryptographic snapshots of critical Linux configuration files and compares them against previous versions. It provides a clear, line-by-line diff so you can see exactly what changed, while maintaining an immutable audit trail of who did what.

## Features & Security Objectives
- **Role-Based Access Control (RBAC):** Three distinct roles (Engineer, Reviewer, Admin) ensure users only see and do what their job requires.
- **Snapshot Diffing:** Automatically normalises line endings and uses SHA-256 hashes to compare current files against previous snapshots.
- **Audit Logging:** Every critical action (logins, access denials, snapshot capture, deletion) is recorded in an append-only SQLite database table.
- **Path Traversal Prevention:** The application strictly enforces allow-listed directories. It will refuse to read files outside of permitted configuration paths (e.g., `/etc/ssh/`).
- **SQL Injection Prevention:** The data layer uses exclusively parameterised SQL queries.
- **Hardened Sessions & CSRF:** Session cookies are protected with `HttpOnly` and `SameSite=Lax`. All POST requests require a valid CSRF token.

## Technologies Used & Justification
- **Python 3.10 & Flask:** Chosen for its minimal footprint and explicit routing. This makes it much easier to apply custom security decorators (like `@roles_required`) at the application layer.
- **SQLite:** Chosen for zero-configuration local persistence. It natively supports parameterised queries via Python's `sqlite3` module, which made securing against SQL injection straightforward.
- **Werkzeug Security:** Used for industry-standard Scrypt password hashing. Plaintext passwords are never stored or logged.
- **Flask-WTF:** Used to handle form generation and built-in CSRF protection.

## Project Structure
```text
snaplens/
├── app.py              # Application factory and main route definitions
├── auth.py             # Authentication blueprint and RBAC decorators
├── snapdiff.py         # Core logic for reading, hashing, and diffing files
├── testdb.py           # Database schema, migrations, and audit logging
├── requirements.txt    # Python dependencies
├── sample_configs/     # Safe test files for local demonstration
├── templates/          # Jinja2 HTML templates (login, dashboard)
├── static/             # CSS and logo assets
└── snaplens.db         # SQLite database (generated on first run)
