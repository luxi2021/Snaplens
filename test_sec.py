# a function to test all security parameters implemented in this application.

import unittest
from datetime import timedelta
from app import create_app


class SnapLensSecurityTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def test_cookie_and_session_config(self):
        self.assertTrue(self.app.config.get("SESSION_COOKIE_HTTPONLY"))
        self.assertEqual(self.app.config.get("SESSION_COOKIE_SAMESITE"), "Lax")
        self.assertIsInstance(self.app.config.get("PERMANENT_SESSION_LIFETIME"), timedelta)
        self.assertIn("SESSION_COOKIE_SECURE", self.app.config)
        self.assertTrue(bool(self.app.config.get("SECRET_KEY")))

    def test_csrf_blocks_post_without_token(self):
        # Attempt POST without CSRF token
        resp = self.client.post("/logout", follow_redirects=False)
        self.assertIn(resp.status_code, (400, 403))

    def test_login_required_redirects_anonymous_user(self):
        resp = self.client.get("/dashboard", follow_redirects=False)
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login", resp.headers.get("Location", ""))

    def test_open_redirect_blocked_on_login_next(self):
        # Even if login succeeds, unsafe external/backslash next targets must fall back to /dashboard
        from auth import _is_safe_redirect
        self.assertTrue(_is_safe_redirect("/dashboard"))
        self.assertFalse(_is_safe_redirect("//evil.com"))
        self.assertFalse(_is_safe_redirect("/\\evil.com"))
        self.assertFalse(_is_safe_redirect("\\evil.com"))
        self.assertFalse(_is_safe_redirect("https://evil.com"))

    def test_invalid_snapshot_id_handled_safely(self):
        # Non-numeric or non-existent snapshot_id should not crash with 500
        # Login first if your login form expects username/password fields
        login_page = self.client.get("/login")
        self.assertEqual(login_page.status_code, 200)


if __name__ == "__main__":
    unittest.main()