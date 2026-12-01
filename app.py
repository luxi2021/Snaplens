# """
# app.py — application factory and route table for Snaplens.

# Boot order matters
# ------------------
# 1. Configure Flask (secret key + cookie flags).
# 2. Attach CSRF protection to the app BEFORE any form renders.
# 3. Initialise the DB and seed demo users (both idempotent).
# 4. Register the `before_request` hook that hydrates `g.user`.
# 5. Register the auth blueprint.
# 6. Register application routes.

# The `g.user` hook (#4) MUST come before any route decorator that calls
# `@login_required` / `@roles_required`, otherwise every protected request
# sees `g.user is None` and redirects to /login forever.
# """
# import os
# from datetime import datetime, timedelta, timezone
# from flask import Flask, g, redirect, render_template, url_for,request,flash
# from auth import auth_bp, csrf, load_current_user, login_required, roles_required
# import testdb
# import json, sqlite3,snapdiff
# from pathlib import Path
# from werkzeug.security import check_password_hash

# # --------------------------------------------------------------------------- #
# # Configuration
# # --------------------------------------------------------------------------- #

# # Used only when SNAPLENS_SECRET_KEY is unset (local dev). Set the env var
# # in any shared/production deployment.
# _DEV_SECRET_KEY = "dev-local-secret-change-me"
# _AUDIT_STEPUP_MINUTES = 15
# _COORDINATION_MESSAGES: list[dict] = []

# def _configure(app: Flask) -> None:
#     """Apply security-relevant Flask config in one place."""
#     app.config["SECRET_KEY"] = os.environ.get("SNAPLENS_SECRET_KEY", _DEV_SECRET_KEY)
#     app.config["SESSION_COOKIE_HTTPONLY"] = True       # JS cannot read the cookie
#     app.config["SESSION_COOKIE_SAMESITE"] = "Lax"      # blocks most CSRF via cross-site POSTs

# ALLOWED_CONFIG_ROOTS: list[Path] = [
#     Path(__file__).resolve().parent / "sample_configs",
#     Path("/etc/ssh"),
#     Path("/etc/sysctl.d"),
# ]

# def _parse_diff_payload(diff_json_str: str | None) -> dict:
#     if not diff_json_str:
#         return {"added": [], "modified": [], "removed": [], "lines": [], "sha256": ""}
#     try:
#         parsed = json.loads(diff_json_str)
#         if isinstance(parsed, dict):
#             return {
#                 "added": parsed.get("added") or [],
#                 "modified": parsed.get("modified") or [],
#                 "removed": parsed.get("removed") or [],
#                 "lines": parsed.get("lines") or [],
#                 "sha256": parsed.get("sha256") or "",
#             }
#     except (TypeError, ValueError):
#         pass
#     return {"added": [], "modified": [], "removed": [], "lines": [], "sha256": ""}

# def _is_audit_stepup_valid() -> bool:
#     expires_raw = session.get("audit_stepup_expires")
#     if not session.get("audit_stepup_verified") or not expires_raw:
#         return False
#     try:
#         return datetime.now(timezone.utc) < datetime.fromisoformat(expires_raw)
#     except ValueError:
#         return False


# def _clear_audit_stepup() -> None:
#     session.pop("audit_stepup_verified", None)
#     session.pop("audit_stepup_expires", None)

# def _actor_dict(actor) -> dict:
#     """Convert sqlite3.Row or mapping actor to a plain dict safely."""
#     if actor is None:
#         return {}
#     if isinstance(actor, dict):
#         return actor
#     try:
#         return dict(actor)
#     except (TypeError, ValueError):
#         return {}

# def _fetch_user_password_hash(user_id: int | None, username: str | None) -> str | None:
#     with testdb.get_connection() as conn:
#         conn.row_factory = sqlite3.Row
#         row = None
#         if user_id is not None:
#             row = conn.execute(
#                 "SELECT password_hash FROM users WHERE id = ?",
#                 (user_id,),
#             ).fetchone()
#         if row is None and username:
#             row = conn.execute(
#                 "SELECT password_hash FROM users WHERE username = ?",
#                 (username,),
#             ).fetchone()
#         if row:
#             return row["password_hash"]
#     return None


# def _list_snapshots_safe(host_label: str | None, limit: int = 50) -> list:
#     if hasattr(testdb, "list_snapshots"):
#         return testdb.list_snapshots(host_label=host_label, limit=limit)
#     return testdb.list_snapshot(host_label=host_label, limit=limit)

# def _log_event_safe(
#     actor: dict,
#     action: str,
#     target_type: str,
#     target_id: str,
#     details: str,
# ) -> None:
#     if hasattr(testdb, "log_audit_event"):
#         testdb.log_audit_event(
#             actor_id=actor.get("id"),
#             actor_username=actor.get("username", "unknown"),
#             actor_role=actor.get("role", "unknown"),
#             action=action,
#             target_type=target_type,
#             target_id=target_id,
#             details=details,
#         )
# # --------------------------------------------------------------------------- #
# # Route table
# # --------------------------------------------------------------------------- #

# # Each entry: (URL rule, endpoint, view function, required roles or None).
# # Kept as data so the whole access model is visible in one screen.
# #
# # Roles: None           → any authenticated user
# #        ("engineer",)  → engineers and admins (admin is added by helper)
# #        ("admin",)     → admins only
# def _register_routes(app: Flask) -> None:
#     """Attach every application route to `app`."""

#     @app.route("/")
#     def index():
#         """Send anonymous users to /login, signed-in users to /dashboard."""
#         if g.get("user") is None:
#             return redirect(url_for("auth.login"))
#         return redirect(url_for("dashboard"))

# #    @app.route("/dashboard")
# #    @login_required
# #    def dashboard():
# #        return render_template(
# #            "mydashboard.html",
# #            user=g.user,
# #            section="General Dashboard",
# #        )
    
# # Update dashboard to pass the results of snapshots , selected snapshot, selected_diff, audit_logs and host_filter to mydashboard.html page
#     # def dashboard():
#     #     actor = g.user
#     #     host_filter = (request.args.get("host_label") or "").strip() or None
#     #     selected_id_raw = request.args.get("snapshot_id")

#     #     snapshots = testdb.list_snapshot(host_label=host_filter, limit=50)
#     #     selected_snapshot = None

#     #     if selected_id_raw and selected_id_raw.isdigit():
#     #         selected_snapshot = testdb.get_snapshot_by_id(int(selected_id_raw))
#     #     elif snapshots:
#     #         selected_snapshot = snapshots[0]

#     #     selected_diff = _parse_diff_payload(
#     #         selected_snapshot["diff_json"] if selected_snapshot else None
#     #     )

#     #     with testdb.get_connection() as conn:
#     #         audit_logs = None
#     #         if actor.get("role") == "admin" and _is_audit_stepup_valid():
#     #             with testdb.get_connection() as conn:
#     #                 conn.row_factory = sqlite3.Row
#     #                 audit_logs = [
#     #                  dict(r)
#     #                 for r in conn.execute(
#     #                     "SELECT * FROM audit_logs ORDER BY id DESC LIMIT 50"
#     #                 ).fetchall()
#     #             ]
                    
#     #     return render_template(
#     #         "mydashboard.html",
#     #         user=actor,
#     #         actor=actor,
#     #         section="General Dashboard",
#     #         snapshots=snapshots,
#     #         selected_snapshot=selected_snapshot,
#     #         selected_diff=selected_diff,
#     #         audit_logs=audit_logs,
#     #         host_filter=host_filter or "",
#     #         audit_unlocked=(actor.get("role") =="admin" and _is_audit_stepup_valid()),
#     #         coordination_messages=_COORDINATION_MESSAGES
#     #     )
#     @app.route("/dashboard")
#     @login_required
#     def dashboard():
#         actor = g.user
#         actor_data = _actor_dict(actor)
#         host_filter = (request.args.get("host_label") or "").strip() or None
#         selected_id_raw = request.args.get("snapshot_id")

#         snapshots = testdb.list_snapshot(host_label=host_filter, limit=50)
#         selected_snapshot = None

#         if selected_id_raw and selected_id_raw.isdigit():
#             selected_snapshot = testdb.get_snapshot_by_id(int(selected_id_raw))
#         elif snapshots:
#             selected_snapshot = snapshots[0]
#             selected_diff = _parse_diff_payload(
#             selected_snapshot["diff_json"] if selected_snapshot else None
#         )
#             audit_logs = None
#         if actor_data.get("role") == "admin" and _is_audit_stepup_valid():
#             with testdb.get_connection() as conn:
#                 conn.row_factory = sqlite3.Row
#                 audit_logs = [
#                     dict(r)
#                     for r in conn.execute(
#                         "SELECT * FROM audit_logs ORDER BY id DESC LIMIT 50"
#                     ).fetchall()
#                 ]

#         return render_template(
#             "mydashboard.html",
#             user=actor,
#             actor=actor,
#             snapshots=snapshots,
#             selected_snapshot=selected_snapshot,
#             selected_diff=selected_diff,
#             audit_logs=audit_logs,
#             host_filter=host_filter or "",
#             audit_unlocked=(actor_data.get("role") == "admin" and _is_audit_stepup_valid()),
#             coordination_messages=_COORDINATION_MESSAGES,
#         )
#     @app.route("/coordination/message", methods=["POST"])
#     @login_required
#     @roles_required("engineer", "reviewer")
#     def post_coordination_message():
#       actor = g.user
#       recipient_role = (request.form.get("recipient_role") or "").strip()
#       message_text = (request.form.get("message") or "").strip()

#       if recipient_role not in {"engineer", "reviewer"} or not message_text:
#           flash("Please provide a valid recipient and message.", "error")
#           return redirect(url_for("dashboard"))

#       _COORDINATION_MESSAGES.append(
#           {
#               "sender": actor.get("username", "unknown"),
#               "sender_role": actor.get("role", "unknown"),
#               "recipient_role": recipient_role,
#               "message": message_text,
#           }
#       )
#       flash("Coordination message posted.", "success")
#       return redirect(url_for("dashboard"))
  
#     @app.route("/engineer/capture")
#     @roles_required("engineer")
#     def engineer_capture():
#         return redirect(url_for("dashboard"))

#     @app.route("/reviewer/queue")
#     @roles_required("reviewer")
#     def reviewer_queue():
#         return redirect(url_for("dashboard"))

#     @app.route("/admin/users")
#     @roles_required("admin")
#     def admin_users():
#         return redirect(url_for("admin_audit_trail"))
# # -------------------------------------------------------------------------
# # app routes for integrating user input forms, snapshot table & audit into it.
# # -----------------------------------------------------------------------
# #    @app.route("/dashboard")
# #    @login_required
# #    def dashboard():
# #         #actor = g.user
# #         host_filter = (request.args.get("host_label") or "").strip() or None
# #         selected_id_raw = request.args.get("snapshot_id")

# #         snapshots = testdb.list_snapshots(host_label=host_filter, limit=50)
# #         selected_snapshot = None

# #         if selected_id_raw and selected_id_raw.isdigit():
# #             selected_snapshot = testdb.get_snapshot_by_id(int(selected_id_raw))
# #         elif snapshots:
# #             selected_snapshot = snapshots[0]

# #         selected_diff = _parse_diff_payload(
# #             selected_snapshot["diff_json"] if selected_snapshot else None
# #         )

# #         with testdb.get_connection() as conn:
# #             conn.row_factory = sqlite3.Row
# #             audit_logs = [
# #                 dict(r)
# #                 for r in conn.execute(
# #                     "SELECT * FROM audit_logs ORDER BY id DESC LIMIT 25"
# #                 ).fetchall()
# #             ]

# #         return render_template(
# #             "mydashboard.html",
# #             user=actor,
# #             actor=actor,
# #             section="General Dashboard",
# #             snapshots=snapshots,
# #             selected_snapshot=selected_snapshot,
# #             selected_diff=selected_diff,
# #             audit_logs=audit_logs,
# #             host_filter=host_filter or "",
# #         )
#     @app.route("/admin/audit/verify", methods=["POST"])
#     @login_required
#     @roles_required("admin")
#     def admin_stepup_verify():
#       actor = g.user
#       secret_input = (request.form.get("stepup_secret") or "").strip()
#       stored_hash = _fetch_user_password_hash(actor.get("id"), actor.get("username"))

#       if not stored_hash or not check_password_hash(stored_hash, secret_input):
#           _clear_audit_stepup()
#           _log_event_safe(
#               actor=actor,
#               action="AUDIT_STEPUP_FAILED",
#               target_type="audit_trail",
#               target_id="admin",
#               details="Step-up password verification failed for SysAdmin & Audit Area",
#           )
#           flash("Step-up verification failed. Invalid password.", "error")
#           return redirect(url_for("dashboard"))

#       session["audit_stepup_verified"] = True
#       session["audit_stepup_expires"] = (
#           datetime.now(timezone.utc) + timedelta(minutes=_AUDIT_STEPUP_MINUTES)
#       ).isoformat()

#       _log_event_safe(
#           actor=actor,
#           action="AUDIT_STEPUP_VERIFIED",
#           target_type="audit_trail",
#           target_id="admin",
#           details=f"Step-up verification passed ({_AUDIT_STEPUP_MINUTES}m window)",
#       )
#       flash(
#           f"Step-up verification succeeded. Audit log trail unlocked for {_AUDIT_STEPUP_MINUTES} minutes.",
#           "success",
#       )
#       return redirect(url_for("admin_audit_trail"))

#     @app.route("/admin/audit")
#     @login_required
#     @roles_required("admin")
#     def admin_audit_trail():
#       actor = g.user
#       if not _is_audit_stepup_valid():
#           flash("Additional verification required to view the full audit log trail.", "error")
#           return redirect(url_for("dashboard"))

#       with testdb.get_connection() as conn:
#           conn.row_factory = sqlite3.Row
#           audit_logs = [
#               dict(r)
#               for r in conn.execute(
#                   "SELECT * FROM audit_logs ORDER BY id DESC LIMIT 100"
#               ).fetchall()
#           ]

#       return render_template(
#           "mydashboard.html",
#           user=actor,
#           actor=actor,
#           snapshots=_list_snapshots_safe(host_label=None, limit=50),
#           selected_snapshot=None,
#           selected_diff=_parse_diff_payload(None),
#           audit_logs=audit_logs,
#           audit_unlocked=True,
#           coordination_messages=_COORDINATION_MESSAGES,
#           host_filter="",
#       )

#     @app.route("/snapshots/capture", methods=["POST"])
#     @login_required
#     @roles_required("engineer")
#     def capture_snapshot_route():
#         actor = g.user
#         host_label = (request.form.get("host_label") or "").strip()
#         snapshot_tag = (request.form.get("snapshot_tag") or "").strip()
#         target_path = (request.form.get("target_path") or "").strip()

#         if not host_label or not snapshot_tag or not target_path:
#             flash("Host label, snapshot tag, and target path are required.", "error")
#             return redirect(url_for("dashboard"))

#         try:
#             result = snapdiff.capture_and_diff_snapshot(
#                 host_label=host_label,
#                 snapshot_tag=snapshot_tag,
#                 target_path=target_path,
#                 actor=actor,
#                 allowed_roots=ALLOWED_CONFIG_ROOTS,
#                 review_status="pending_review",
#             )
#             flash(
#                 f"Captured snapshot #{result['id']} ({snapshot_tag}) — "
#                 f"+{result['added_count']} added, ~{result['modified_count']} modified, "
#                 f"-{result['removed_count']} removed.",
#                 "success",
#             )
#         except (FileNotFoundError, PermissionError, ValueError) as exc:
#             flash(f"Snapshot capture blocked or failed: {exc}", "error")

#         return redirect(url_for("dashboard", host_label=host_label))

#     @app.route("/snapshots/<int:snapshot_id>/review", methods=["POST"])
#     @login_required
#     @roles_required("reviewer")
#     def review_snapshot_route(snapshot_id: int):
#         actor = g.user
#         new_status = (request.form.get("review_status") or "").strip()
#         review_notes = (request.form.get("review_notes") or "").strip()

#         if new_status not in testdb.VALID_REVIEW_STATUSES:
#             flash("Invalid review status selected.", "error")
#             return redirect(url_for("dashboard", snapshot_id=snapshot_id))

#         snap = testdb.get_snapshot_by_id(snapshot_id)
#         if not snap:
#             flash("Snapshot not found.", "error")
#             return redirect(url_for("dashboard"))

#         updated = testdb.update_snapshot_review(
#             snapshot_id=snapshot_id,
#             review_status=new_status,
#             reviewed_by=actor.get("id"),
#             review_notes=review_notes,
#         )

#         if updated:
#             testdb.log_audit_event(
#                 actor_id=actor.get("id"),
#                 actor_username=actor.get("username", "unknown"),
#                 actor_role=actor.get("role", "unknown"),
#                 action="SNAPSHOT_REVIEWED",
#                 target_type="snapshot",
#                 target_id=str(snapshot_id),
#                 details=json.dumps(
#                     {
#                         "host_label": snap["host_label"],
#                         "snapshot_tag": snap["snapshot_tag"],
#                         "review_status": new_status,
#                         "review_notes": review_notes,
#                     }
#                 ),
#             )
#             flash(f"Snapshot #{snapshot_id} marked as '{new_status}'.", "success")
#         else:
#             flash("Could not update snapshot review status.", "error")

#         return redirect(url_for("dashboard", snapshot_id=snapshot_id))

# # --------------------------------------------------------------------------- #
# # Application factory
# # --------------------------------------------------------------------------- #

# def create_app() -> Flask:
#     """Build and return the configured Flask app."""
#     app = Flask(__name__)
#     # 1. Security config first — before anything reads app.config.
#     _configure(app)

#     # 2. CSRF before any form renders.
#     csrf.init_app(app)

#     # 3. Idempotent DB bootstrap — safe to run on every start.
#     testdb.init_db()
#     testdb.seed_default_users()

#     # 4. Hydrate g.user on every request. MUST be before blueprint/routes
#     #    that depend on it (login_required, roles_required).
#     app.before_request(load_current_user)

#     # 5. Auth blueprint (login/logout routes).
#     app.register_blueprint(auth_bp)

#     # 6. Application routes (dashboard, role-gated areas).
#     _register_routes(app)

#     return app


# # Module-level instance so `flask --app app run` works and WSGI servers
# # (gunicorn/uwsgi) can import it directly.
# app = create_app()


# if __name__ == "__main__":
#     # debug=False intentionally: the Flask debugger must never be exposed
#     # when this is reachable from a browser, even on localhost.
#     app.run(host="127.0.0.1", port=5000, debug=False)

#VERSION -- LATEST

"""
app.py — application factory and route table for Snaplens.

Boot order matters
------------------
1. Configure Flask (secret key + cookie flags).
2. Attach CSRF protection to the app BEFORE any form renders.
3. Initialise the DB and seed demo users (both idempotent).
4. Register the `before_request` hook that hydrates `g.user`.
5. Register the auth blueprint.
6. Register application routes.

The `g.user` hook (#4) MUST come before any route decorator that calls
`@login_required` / `@roles_required`, otherwise every protected request
sees `g.user is None` and redirects to /login forever.
"""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sqlite3

from flask import Flask, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash

from auth import auth_bp, csrf, load_current_user, login_required, roles_required
import snapdiff
import testdb

# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #

# Used only when SNAPLENS_SECRET_KEY is unset (local dev). Set the env var
# in any shared/production deployment.
_DEV_SECRET_KEY = "dev-local-secret-change-me"
_AUDIT_STEPUP_MINUTES = 15
_COORDINATION_MESSAGES: list[dict] = []


def _configure(app: Flask) -> None:
    """Apply security-relevant Flask config in one place."""
    app.config["SECRET_KEY"] = os.environ.get("SNAPLENS_SECRET_KEY", _DEV_SECRET_KEY)
    app.config["SESSION_COOKIE_HTTPONLY"] = True       # JS cannot read the cookie
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"      # blocks most CSRF via cross-site POSTs


ALLOWED_CONFIG_ROOTS: list[Path] = [
    Path(__file__).resolve().parent / "sample_configs",
    Path("/etc/ssh"),
    Path("/etc/sysctl.d"),
]


def _parse_diff_payload(diff_json_str: str | None) -> dict:
    if not diff_json_str:
        return {"added": [], "modified": [], "removed": [], "lines": [], "sha256": ""}
    try:
        parsed = json.loads(diff_json_str)
        if isinstance(parsed, dict):
            return {
                "added": parsed.get("added") or [],
                "modified": parsed.get("modified") or [],
                "removed": parsed.get("removed") or [],
                "lines": parsed.get("lines") or [],
                "sha256": parsed.get("sha256") or "",
            }
    except (TypeError, ValueError):
        pass
    return {"added": [], "modified": [], "removed": [], "lines": [], "sha256": ""}


def _is_audit_stepup_valid() -> bool:
    expires_raw = session.get("audit_stepup_expires")
    if not session.get("audit_stepup_verified") or not expires_raw:
        return False
    try:
        return datetime.now(timezone.utc) < datetime.fromisoformat(expires_raw)
    except ValueError:
        return False


def _clear_audit_stepup() -> None:
    session.pop("audit_stepup_verified", None)
    session.pop("audit_stepup_expires", None)


def _actor_dict(actor) -> dict:
    """Convert sqlite3.Row or mapping actor to a plain dict safely."""
    if actor is None:
        return {}
    if isinstance(actor, dict):
        return actor
    try:
        return dict(actor)
    except (TypeError, ValueError):
        return {}


def _fetch_user_password_hash(user_id: int | None, username: str | None) -> str | None:
    with testdb.get_connection() as conn:
        conn.row_factory = sqlite3.Row
        row = None
        if user_id is not None:
            row = conn.execute(
                "SELECT password_hash FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
        if row is None and username:
            row = conn.execute(
                "SELECT password_hash FROM users WHERE username = ?",
                (username,),
            ).fetchone()
        if row:
            return row["password_hash"]
    return None


def _list_snapshots_safe(host_label: str | None, limit: int = 50) -> list:
    if hasattr(testdb, "list_snapshots"):
        return testdb.list_snapshots(host_label=host_label, limit=limit)
    return testdb.list_snapshot(host_label=host_label, limit=limit)


def _log_event_safe(
    actor: dict,
    action: str,
    target_type: str,
    target_id: str,
    details: str,
) -> None:
    if hasattr(testdb, "log_audit_event"):
        testdb.log_audit_event(
            actor_id=actor.get("id"),
            actor_username=actor.get("username", "unknown"),
            actor_role=actor.get("role", "unknown"),
            action=action,
            target_type=target_type,
            target_id=target_id,
            details=details,
        )


# --------------------------------------------------------------------------- #
# Route table
# --------------------------------------------------------------------------- #


def _register_routes(app: Flask) -> None:
    """Attach every application route to `app`."""

    @app.route("/")
    def index():
        """Send anonymous users to /login, signed-in users to /dashboard."""
        if g.get("user") is None:
            return redirect(url_for("auth.login"))
        return redirect(url_for("dashboard"))

    @app.route("/dashboard")
    @login_required
    def dashboard():
        actor = g.user
        actor_data = _actor_dict(actor)
        host_filter = (request.args.get("host_label") or "").strip() or None
        selected_id_raw = request.args.get("snapshot_id")

        snapshots = _list_snapshots_safe(host_label=host_filter, limit=50)
        selected_snapshot = None

        if selected_id_raw and selected_id_raw.isdigit():
            selected_snapshot = testdb.get_snapshot_by_id(int(selected_id_raw))
        elif snapshots:
            selected_snapshot = snapshots[0]

        selected_diff = _parse_diff_payload(
            selected_snapshot["diff_json"] if selected_snapshot else None
        )

        stepup_ok = actor_data.get("role") == "admin" and _is_audit_stepup_valid()
        audit_logs = []
        if stepup_ok:
            with testdb.get_connection() as conn:
                conn.row_factory = sqlite3.Row
                audit_logs = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM audit_logs ORDER BY id DESC LIMIT 50"
                    ).fetchall()
                ]

        return render_template(
            "mydashboard.html",
            user=actor_data,
            actor=actor_data,
            snapshots=snapshots,
            selected_snapshot=selected_snapshot,
            selected_diff=selected_diff,
            audit_logs=audit_logs,
            host_filter=host_filter or "",
            audit_unlocked=stepup_ok,
            coordination_messages=_COORDINATION_MESSAGES,
        )

    @app.route("/coordination/message", methods=["POST"])
    @login_required
    @roles_required("engineer", "reviewer")
    def post_coordination_message():
        actor_data = _actor_dict(g.user)
        recipient_role = (request.form.get("recipient_role") or "").strip()
        message_text = (request.form.get("message") or "").strip()

        if recipient_role not in {"engineer", "reviewer"} or not message_text:
            flash("Please provide a valid recipient and message.", "error")
            return redirect(url_for("dashboard"))

        _COORDINATION_MESSAGES.append(
            {
                "sender": actor_data.get("username", "unknown"),
                "sender_role": actor_data.get("role", "unknown"),
                "recipient_role": recipient_role,
                "message": message_text,
            }
        )
        flash("Coordination message posted.", "success")
        return redirect(url_for("dashboard"))

    @app.route("/engineer/capture")
    @login_required
    @roles_required("engineer")
    def engineer_capture():
        return redirect(url_for("dashboard"))

    @app.route("/reviewer/queue")
    @login_required
    @roles_required("reviewer")
    def reviewer_queue():
        return redirect(url_for("dashboard"))

    @app.route("/admin/users")
    @login_required
    @roles_required("admin")
    def admin_users():
        return redirect(url_for("admin_audit_trail"))

    @app.route("/admin/audit/verify", methods=["POST"])
    @login_required
    @roles_required("admin")
    def admin_stepup_verify():
        actor_data = _actor_dict(g.user)
        secret_input = (request.form.get("stepup_secret") or "").strip()
        stored_hash = _fetch_user_password_hash(
            actor_data.get("id"), actor_data.get("username")
        )

        if not stored_hash or not check_password_hash(stored_hash, secret_input):
            _clear_audit_stepup()
            _log_event_safe(
                actor=actor_data,
                action="AUDIT_STEPUP_FAILED",
                target_type="audit_trail",
                target_id="admin",
                details="Step-up password verification failed for SysAdmin & Audit Area",
            )
            flash("Step-up verification failed. Invalid password.", "error")
            return redirect(url_for("dashboard"))

        session["audit_stepup_verified"] = True
        session["audit_stepup_expires"] = (
            datetime.now(timezone.utc) + timedelta(minutes=_AUDIT_STEPUP_MINUTES)
        ).isoformat()

        _log_event_safe(
            actor=actor_data,
            action="AUDIT_STEPUP_VERIFIED",
            target_type="audit_trail",
            target_id="admin",
            details=f"Step-up verification passed ({_AUDIT_STEPUP_MINUTES}m window)",
        )
        flash(
            f"Step-up verification succeeded. Audit log trail unlocked for {_AUDIT_STEPUP_MINUTES} minutes.",
            "success",
        )
        return redirect(url_for("admin_audit_trail"))

    @app.route("/admin/audit")
    @login_required
    @roles_required("admin")
    def admin_audit_trail():
        actor_data = _actor_dict(g.user)
        if not _is_audit_stepup_valid():
            flash("Additional verification required to view the full audit log trail.", "error")
            return redirect(url_for("dashboard"))

        with testdb.get_connection() as conn:
            conn.row_factory = sqlite3.Row
            audit_logs = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM audit_logs ORDER BY id DESC LIMIT 100"
                ).fetchall()
            ]

        return render_template(
            "mydashboard.html",
            user=actor_data,
            actor=actor_data,
            snapshots=_list_snapshots_safe(host_label=None, limit=50),
            selected_snapshot=None,
            selected_diff=_parse_diff_payload(None),
            audit_logs=audit_logs,
            audit_unlocked=True,
            coordination_messages=_COORDINATION_MESSAGES,
            host_filter="",
        )

    @app.route("/snapshots/capture", methods=["POST"])
    @login_required
    @roles_required("engineer")
    def capture_snapshot_route():
        actor = g.user
        actor_data = _actor_dict(actor)
        host_label = (request.form.get("host_label") or "").strip()
        snapshot_tag = (request.form.get("snapshot_tag") or "").strip()
        target_path = (request.form.get("target_path") or "").strip()

        if not host_label or not snapshot_tag or not target_path:
            flash("Host label, snapshot tag, and target path are required.", "error")
            return redirect(url_for("dashboard"))

        try:
            result = snapdiff.capture_and_diff_snapshot(
                host_label=host_label,
                snapshot_tag=snapshot_tag,
                target_path=target_path,
                actor=actor_data,
                allowed_roots=ALLOWED_CONFIG_ROOTS,
                review_status="pending_review",
            )
            flash(
                f"Captured snapshot #{result['id']} ({snapshot_tag}) — "
                f"+{result['added_count']} added, ~{result['modified_count']} modified, "
                f"-{result['removed_count']} removed.",
                "success",
            )
        except (FileNotFoundError, PermissionError, ValueError) as exc:
            flash(f"Snapshot capture blocked or failed: {exc}", "error")

        return redirect(url_for("dashboard", host_label=host_label))

    @app.route("/snapshots/<int:snapshot_id>/review", methods=["POST"])
    @login_required
    @roles_required("reviewer")
    def review_snapshot_route(snapshot_id: int):
        actor_data = _actor_dict(g.user)
        new_status = (request.form.get("review_status") or "").strip()
        review_notes = (request.form.get("review_notes") or "").strip()

        if new_status not in testdb.VALID_REVIEW_STATUSES:
            flash("Invalid review status selected.", "error")
            return redirect(url_for("dashboard", snapshot_id=snapshot_id))

        snap = testdb.get_snapshot_by_id(snapshot_id)
        if not snap:
            flash("Snapshot not found.", "error")
            return redirect(url_for("dashboard"))

        updated = testdb.update_snapshot_reviews(
            snapshot_id=snapshot_id,
            review_status=new_status,
            reviewed_by=actor_data.get("id"),
            review_notes=review_notes,
        )

        if updated:
            _log_event_safe(
                actor=actor_data,
                action="SNAPSHOT_REVIEWED",
                target_type="snapshot",
                target_id=str(snapshot_id),
                details=json.dumps(
                    {
                        "host_label": snap["host_label"],
                        "snapshot_tag": snap["snapshot_tag"],
                        "review_status": new_status,
                        "review_notes": review_notes,
                    }
                ),
            )
            flash(f"Snapshot #{snapshot_id} marked as '{new_status}'.", "success")
        else:
            flash("Could not update snapshot review status.", "error")

        return redirect(url_for("dashboard", snapshot_id=snapshot_id))
  
    @app.route("/snapshots/<int:snapshot_id>/delete", methods=["POST"])
    @login_required
    @roles_required("admin")
    def delete_snapshot_route(snapshot_id: int):
        actor_data = _actor_dict(g.user)
        snap = testdb.get_snapshot_by_id(snapshot_id)
        deleted = testdb.delete_snapshot_by_id(snapshot_id)

        if deleted:
            _log_event_safe(
                actor=actor_data,
                action="SNAPSHOT_DELETED",
                target_type="snapshot",
                target_id=str(snapshot_id),
                details=json.dumps(
                    {
                        "host_label": snap["host_label"] if snap else None,
                        "snapshot_tag": snap["snapshot_tag"] if snap else None,
                    }
                ),
            )
            flash(f"Snapshot #{snapshot_id} deleted.", "success")
        else:
            flash(f"Snapshot #{snapshot_id} was not found.", "warning")

        return redirect(url_for("dashboard"))

# --------------------------------------------------------------------------- #
# Application factory
# --------------------------------------------------------------------------- #


def create_app() -> Flask:
    """Build and return the configured Flask app."""
    app = Flask(__name__)
    # 1. Security config first — before anything reads app.config.
    _configure(app)

    # 2. CSRF before any form renders.
    csrf.init_app(app)

    # 3. Idempotent DB bootstrap — safe to run on every start.
    testdb.init_db()
    testdb.seed_default_users()

    # 4. Hydrate g.user on every request. MUST be before blueprint/routes
    #    that depend on it (login_required, roles_required).
    app.before_request(load_current_user)

    # 5. Auth blueprint (login/logout routes).
    app.register_blueprint(auth_bp)

    # 6. Application routes (dashboard, role-gated areas).
    _register_routes(app)

    return app


# Module-level instance so `flask --app app run` works and WSGI servers
# (gunicorn/uwsgi) can import it directly.
app = create_app()


if __name__ == "__main__":
    # debug=False intentionally: the Flask debugger must never be exposed
    # when this is reachable from a browser, even on localhost.
    app.run(host="127.0.0.1", port=5000, debug=False)



















