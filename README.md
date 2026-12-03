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
## Setup and Installation

To run Snaplens locally, follow these steps:

1. **Clone the repository:**
   ```bash
   git clone https://github.com/luxi2021/snaplens.git
   cd snaplens
2. **Create an active virtual environment:**
# Windows
  python -m venv .venv
  .venv\Scripts\activate

# Linux/Mac
  python3 -m venv .venv
  source .venv/bin/activate

3. **Install dependencies**
    pip install -r requirements.txt

4. Initial DB
   python -c "import testdb; testdb.init_db(); testdb._default_users()"

5. To run application,
   py app.py or python app.py

### 2. Usage Guidelines
**How it should look in the file:**
```markdown
## Usage Guidelines

Once the app is running, log in using one of the demo accounts.

*Note: For security reasons, the demo account passwords are not documented here in plaintext. They are pulled from environment variables. If the variables are not set, the application uses the fallback development passwords defined in `testdb.py::seed_default_users`.*

*   **Engineer:** `engi_demo` (Role: Capture snapshots and view diffs)
*   **Reviewer:** `revw_demo` (Role: Review flagged snapshots and approve changes)
*   **Admin:** `sysadm_demo` (Role: Manage the system, view audit logs, delete snapshots)

**To test the drift detector:** Log in as the Engineer, enter a host label and a path to a file inside the `sample_configs/` folder, and hit capture. Edit the file slightly, capture it again, and the dashboard will show you the exact line differences.

## Database Schema

Snaplens uses three core tables to manage state and security:

*   `users`: Stores `id`, `username`, `password_hash`, `role`, and `is_active` status.
*   `snapshots`: Stores `id`, `host_label`, `target_path`, `diff_json` (the line changes), and `review_status`.
*   `audit_logs`: An append-only table storing `id`, `actor_username`, `action` (e.g., `LOGIN_SUCCESS`, `ACCESS_DENIED`), `target_id`, and `created_at`.

## Testing Process

*   **Static Analysis (SAST):** The codebase was scanned using **Bandit v1.9.4**. A scan of 1,102 lines of code returned **0 High, 0 Medium, and 0 Low severity issues**, confirming safe SQL practices and a lack of hardcoded production secrets. 
*   **Functional Testing:** Manual tests confirmed that RBAC correctly blocks unauthorized access, session cookies contain `HttpOnly` and `SameSite` flags, and path allowlisting blocks directory traversal.

## How to trigger security defenses

To verify the security controls implemented in Snaplens, you can run through the following checks exactly as I did during testing:

*   **Path Allowlisting & Traversal Defence:** Attempt to capture a file outside the permitted roots (for example, `/etc/passwd` or a local file like `t1.txt`). The `resolve_allowed_path()` function blocks targets outside the allowlisted directories and prevents the snapshot from being captured.
*   **File Size Guard (1 MiB Limit):** Attempt to capture a file that exceeds 1,048,576 bytes (such as a large presentation file or `.pptx`). The size check rejects oversized inputs *before* the file is loaded into memory or stored, ensuring large files are blocked cleanly.
*   **RBAC & Step-Up Authentication:** Log in with a restricted role such as Reviewer (`revw_demo`) and attempt an Engineer-only action like `/snapshots/capture`. Alternatively, test the Admin step-up verification window (`sysadm_demo`). Unauthorized requests are denied and immediately recorded as `ACCESS_DENIED` events in the `audit_logs` table.
*   **SQL Injection Prevention:** Submit a payload such as `' OR '1'='1' --` into a query or filter input field. The parameterised `sqlite3` queries treat the input as literal text rather than executable SQL. You can also run the static check across the `.py` files to confirm there are no unparameterised SQL execution patterns.
*   **Session Hardening, Safe Redirects & CSRF Protection:** Check the browser cookies to verify `HttpOnly` and `SameSite=Lax` attributes are set. Test the login redirect against an untrusted external URL. Finally, submit a state-changing form with the hidden CSRF token removed; Flask-WTF will reject the request with a `400 Bad Request`.

## Known Limitations

While the security controls are robust, the following are acknowledged limitations:

*   **Local Storage:** The SQLite database is stored locally. In a real production environment, this would be migrated to a centralised database (like PostgreSQL) to handle concurrent writes.
*   **Audit Log Shipping:** Audit logs are stored in the local database. For true tamper-resistance in production, these should be shipped to a centralised SIEM (like Splunk or ELK).
*   **Diffing Algorithm:** The current diff treats a moved line as an "add" and a "remove". A future iteration could implement Myers' algorithm to detect moved blocks.

## Author & Contributions

**Author:** Luxi Shanu (ID: 25226282)

This project was developed individually for the Secure Web Development module at NCI. I designed the database schema, implemented the RBAC middleware, built the diffing algorithm, and conducted all manual and automated security testing.
