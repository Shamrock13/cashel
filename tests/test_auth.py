"""Tests for multi-user auth — user_store.py and web integration.

Run with:  python -m pytest tests/test_auth.py -v
"""

import os
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import cashel.db as db_mod
from cashel import user_store as us
from cashel.user_store import UserValidationError


# ── Isolated temp DB decorator ────────────────────────────────────────────────


def _tmp_db(fn):
    def wrapper(*args, **kwargs):
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
            tmp = f.name
        orig_path = db_mod.DB_PATH
        orig_conn = getattr(db_mod._local, "conn", None)
        try:
            db_mod.DB_PATH = tmp
            db_mod._local.conn = None
            db_mod.init_db()
            return fn(*args, **kwargs)
        finally:
            conn = getattr(db_mod._local, "conn", None)
            if conn:
                conn.close()
            db_mod.DB_PATH = orig_path
            db_mod._local.conn = orig_conn
            try:
                os.unlink(tmp)
            except OSError:
                pass

    wrapper.__name__ = fn.__name__
    return wrapper


# ── user_store unit tests ─────────────────────────────────────────────────────


class TestUserStore(unittest.TestCase):
    @_tmp_db
    def test_has_users_false_when_empty(self):
        self.assertFalse(us.has_users())

    @_tmp_db
    def test_create_user_success(self):
        user = us.create_user("alice", "supersecretpass1", "admin")
        self.assertEqual(user["username"], "alice")
        self.assertEqual(user["role"], "admin")
        self.assertIn("id", user)
        self.assertNotIn("password_hash", user)
        self.assertNotIn("api_key_enc", user)
        self.assertFalse(user["has_api_key"])

    @_tmp_db
    def test_create_user_duplicate_username_raises(self):
        us.create_user("bob", "supersecretpass1", "viewer")
        with self.assertRaises(UserValidationError):
            us.create_user("bob", "anotherlongpassword", "viewer")

    @_tmp_db
    def test_create_user_short_password_raises(self):
        with self.assertRaises(UserValidationError):
            us.create_user("carol", "short", "viewer")

    @_tmp_db
    def test_create_user_short_username_raises(self):
        with self.assertRaises(UserValidationError):
            us.create_user("ab", "supersecretpass1", "viewer")

    @_tmp_db
    def test_create_user_invalid_role_raises(self):
        with self.assertRaises(UserValidationError):
            us.create_user("dave", "supersecretpass1", "superuser")

    @_tmp_db
    def test_check_password_correct(self):
        us.create_user("eve", "correcthorsebattery", "auditor")
        result = us.check_password("eve", "correcthorsebattery")
        self.assertIsNotNone(result)
        self.assertEqual(result["username"], "eve")

    @_tmp_db
    def test_check_password_wrong_password(self):
        us.create_user("frank", "correcthorsebattery", "viewer")
        result = us.check_password("frank", "wrongpassword123")
        self.assertIsNone(result)

    @_tmp_db
    def test_check_password_wrong_username(self):
        result = us.check_password("nobody", "correcthorsebattery")
        self.assertIsNone(result)

    @_tmp_db
    def test_list_users_excludes_hashes(self):
        us.create_user("grace", "supersecretpass1", "viewer")
        us.create_user("heidi", "supersecretpass1", "auditor")
        users = us.list_users()
        self.assertEqual(len(users), 2)
        for u in users:
            self.assertNotIn("password_hash", u)
            self.assertNotIn("api_key_enc", u)
            self.assertIn("has_api_key", u)

    @_tmp_db
    def test_delete_user_success(self):
        us.create_user("ivan", "supersecretpass1", "viewer")
        us.create_user("admin1", "supersecretpass1", "admin")
        users = us.list_users()
        ivan = next(u for u in users if u["username"] == "ivan")
        result = us.delete_user(ivan["id"])
        self.assertTrue(result)
        self.assertEqual(len(us.list_users()), 1)

    @_tmp_db
    def test_delete_last_admin_raises(self):
        us.create_user("judy", "supersecretpass1", "admin")
        users = us.list_users()
        judy = users[0]
        with self.assertRaises(UserValidationError):
            us.delete_user(judy["id"])

    @_tmp_db
    def test_change_password_success(self):
        us.create_user("ken", "supersecretpass1", "viewer")
        user = us.list_users()[0]
        us.change_password(user["id"], "brandnewpassword!")
        result = us.check_password("ken", "brandnewpassword!")
        self.assertIsNotNone(result)
        # Old password must no longer work
        self.assertIsNone(us.check_password("ken", "supersecretpass1"))

    @_tmp_db
    def test_change_password_too_short_raises(self):
        us.create_user("laura", "supersecretpass1", "viewer")
        user = us.list_users()[0]
        with self.assertRaises(UserValidationError):
            us.change_password(user["id"], "short")

    @_tmp_db
    def test_generate_api_key_returns_plaintext(self):
        us.create_user("mallory", "supersecretpass1", "viewer")
        user = us.list_users()[0]
        key = us.generate_api_key(user["id"])
        self.assertTrue(key.startswith("csh_"))
        self.assertGreater(len(key), 10)
        # User should now have_api_key = True
        updated = us.get_user_by_id(user["id"])
        self.assertTrue(updated["has_api_key"])

    @_tmp_db
    def test_get_user_by_api_key_correct(self):
        us.create_user("niaj", "supersecretpass1", "auditor")
        user = us.list_users()[0]
        key = us.generate_api_key(user["id"])
        found = us.get_user_by_api_key(key)
        self.assertIsNotNone(found)
        self.assertEqual(found["username"], "niaj")

    @_tmp_db
    def test_get_user_by_api_key_wrong_key(self):
        us.create_user("oscar", "supersecretpass1", "viewer")
        user = us.list_users()[0]
        us.generate_api_key(user["id"])
        found = us.get_user_by_api_key("csh_wrongkey")
        self.assertIsNone(found)

    @_tmp_db
    def test_revoke_api_key_clears_key(self):
        us.create_user("peggy", "supersecretpass1", "viewer")
        user = us.list_users()[0]
        key = us.generate_api_key(user["id"])
        us.revoke_api_key(user["id"])
        found = us.get_user_by_api_key(key)
        self.assertIsNone(found)
        updated = us.get_user_by_id(user["id"])
        self.assertFalse(updated["has_api_key"])


# ── Web integration tests ─────────────────────────────────────────────────────


def _make_client():
    """Create a Flask test client with CSRF disabled and auth enabled."""
    # Must be imported after sys.path adjustment
    import cashel.web as web_mod

    app = web_mod.app
    app.config["TESTING"] = True
    app.config["WTF_CSRF_ENABLED"] = False
    app.config["WTF_CSRF_CHECK_DEFAULT"] = False
    return app.test_client()


class TestWebAuth(unittest.TestCase):
    def _setup(self):
        """Return (client, tmp_path) with an isolated DB."""
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
            tmp = f.name
        orig_path = db_mod.DB_PATH
        orig_conn = getattr(db_mod._local, "conn", None)
        db_mod.DB_PATH = tmp
        db_mod._local.conn = None
        db_mod.init_db()

        client = _make_client()
        return client, tmp, orig_path, orig_conn

    def _teardown(self, tmp, orig_path, orig_conn):
        conn = getattr(db_mod._local, "conn", None)
        if conn:
            conn.close()
        db_mod.DB_PATH = orig_path
        db_mod._local.conn = orig_conn
        try:
            os.unlink(tmp)
        except OSError:
            pass

    def test_setup_get_200_when_no_users(self):
        client, tmp, orig, orig_conn = self._setup()
        try:
            resp = client.get("/setup")
            self.assertEqual(resp.status_code, 200)
            self.assertIn(b"Setup", resp.data)
        finally:
            self._teardown(tmp, orig, orig_conn)

    def test_setup_post_creates_admin_and_enables_auth(self):
        client, tmp, orig, orig_conn = self._setup()
        try:
            resp = client.post(
                "/setup",
                data={
                    "username": "adminuser",
                    "password": "strongpassword1",
                    "confirm_password": "strongpassword1",
                },
                follow_redirects=False,
            )
            # Should redirect to index after setup
            self.assertIn(resp.status_code, (302, 200))
            users = us.list_users()
            self.assertEqual(len(users), 1)
            self.assertEqual(users[0]["role"], "admin")
        finally:
            self._teardown(tmp, orig, orig_conn)

    def test_setup_redirects_to_login_when_users_exist(self):
        client, tmp, orig, orig_conn = self._setup()
        try:
            us.create_user("existing", "supersecretpass1", "admin")
            resp = client.get("/setup", follow_redirects=False)
            self.assertEqual(resp.status_code, 302)
            self.assertIn("/login", resp.headers["Location"])
        finally:
            self._teardown(tmp, orig, orig_conn)

    def test_login_success_sets_session(self):
        client, tmp, orig, orig_conn = self._setup()
        try:
            us.create_user("testuser", "supersecretpass1", "admin")
            # Enable auth via settings
            from cashel.settings import save_settings, get_settings

            save_settings({**get_settings(), "auth_enabled": True})

            resp = client.post(
                "/login",
                data={
                    "username": "testuser",
                    "password": "supersecretpass1",
                },
                follow_redirects=False,
            )
            self.assertEqual(resp.status_code, 302)
            with client.session_transaction() as sess:
                self.assertTrue(sess.get("authenticated"))
                self.assertIsNotNone(sess.get("user_id"))
        finally:
            self._teardown(tmp, orig, orig_conn)

    def test_login_wrong_password_401(self):
        client, tmp, orig, orig_conn = self._setup()
        try:
            us.create_user("testuser2", "supersecretpass1", "viewer")
            from cashel.settings import save_settings, get_settings

            save_settings({**get_settings(), "auth_enabled": True})

            resp = client.post(
                "/login",
                data={
                    "username": "testuser2",
                    "password": "wrongpassword!!",
                },
            )
            self.assertEqual(resp.status_code, 401)
        finally:
            self._teardown(tmp, orig, orig_conn)

    def test_login_generic_error_message(self):
        """Error message must not reveal whether user exists or password is wrong."""
        client, tmp, orig, orig_conn = self._setup()
        try:
            us.create_user("testuser3", "supersecretpass1", "viewer")
            from cashel.settings import save_settings, get_settings

            save_settings({**get_settings(), "auth_enabled": True})

            resp = client.post(
                "/login",
                data={
                    "username": "testuser3",
                    "password": "badpassword1234",
                },
            )
            body = resp.data.decode()
            self.assertIn("Invalid username or password", body)
            self.assertNotIn("wrong password", body.lower())
            self.assertNotIn("wrong user", body.lower())
        finally:
            self._teardown(tmp, orig, orig_conn)

    def test_login_lockout_after_five_failures(self):
        client, tmp, orig, orig_conn = self._setup()
        try:
            us.create_user("lockme", "supersecretpass1", "viewer")
            from cashel.settings import save_settings, get_settings

            save_settings({**get_settings(), "auth_enabled": True})

            for _ in range(5):
                client.post("/login", data={"username": "lockme", "password": "bad"})
            resp = client.post("/login", data={"username": "lockme", "password": "bad"})
            self.assertEqual(resp.status_code, 429)
            self.assertIn(b"locked", resp.data.lower())
        finally:
            self._teardown(tmp, orig, orig_conn)

    def test_api_key_auth_grants_access(self):
        client, tmp, orig, orig_conn = self._setup()
        try:
            us.create_user("apiuser", "supersecretpass1", "auditor")
            users = us.list_users()
            api_key = us.generate_api_key(users[0]["id"])
            from cashel.settings import save_settings, get_settings

            save_settings({**get_settings(), "auth_enabled": True})

            resp = client.get("/schedules", headers={"X-API-Key": api_key})
            # Should not redirect to login
            self.assertNotEqual(resp.status_code, 302)
            self.assertIn(resp.status_code, (200, 404))
        finally:
            self._teardown(tmp, orig, orig_conn)

    def test_query_api_key_auth_works_when_turned_on_and_audits(self):
        client, tmp, orig, orig_conn = self._setup()
        orig_allow_query = os.environ.get("CASHEL_ALLOW_QUERY_API_KEY")
        try:
            us.create_user("queryapiuser", "supersecretpass1", "auditor")
            users = us.list_users()
            api_key = us.generate_api_key(users[0]["id"])
            from cashel.auth_audit import AUTH_QUERY_API_KEY_USED, list_auth_events
            from cashel.settings import save_settings, get_settings

            save_settings({**get_settings(), "auth_enabled": True})
            os.environ["CASHEL_ALLOW_QUERY_API_KEY"] = "true"

            with self.assertLogs("cashel._helpers", level="WARNING") as logs:
                resp = client.get(f"/schedules?api_key={api_key}")

            self.assertNotEqual(resp.status_code, 302)
            self.assertIn(resp.status_code, (200, 404))
            log_output = "\n".join(logs.output)
            self.assertIn("Deprecated query-string API key auth used", log_output)
            self.assertNotIn(api_key, log_output)
            events = [
                event
                for event in list_auth_events()
                if event["event"] == AUTH_QUERY_API_KEY_USED
            ]
            self.assertTrue(events)
            self.assertTrue(events[0]["success"])
            self.assertEqual(events[0]["details"]["auth_source"], "query")
        finally:
            if orig_allow_query is None:
                os.environ.pop("CASHEL_ALLOW_QUERY_API_KEY", None)
            else:
                os.environ["CASHEL_ALLOW_QUERY_API_KEY"] = orig_allow_query
            self._teardown(tmp, orig, orig_conn)

    def test_query_api_key_disabled_rejects_api_routes(self):
        client, tmp, orig, orig_conn = self._setup()
        orig_allow_query = os.environ.get("CASHEL_ALLOW_QUERY_API_KEY")
        try:
            us.create_user("disabledquery", "supersecretpass1", "auditor")
            users = us.list_users()
            api_key = us.generate_api_key(users[0]["id"])
            from cashel.auth_audit import (
                AUTH_QUERY_API_KEY_DISABLED,
                list_auth_events,
            )
            from cashel.settings import save_settings, get_settings

            save_settings({**get_settings(), "auth_enabled": True})
            os.environ["CASHEL_ALLOW_QUERY_API_KEY"] = "false"

            with self.assertLogs("cashel._helpers", level="WARNING") as logs:
                resp = client.get(f"/api/v1/audit?api_key={api_key}")

            self.assertEqual(resp.status_code, 401)
            self.assertEqual(
                resp.get_json()["error"],
                "Query-string API keys are disabled. Use the X-API-Key header.",
            )
            log_output = "\n".join(logs.output)
            self.assertIn("Rejected deprecated query-string API key auth", log_output)
            self.assertNotIn(api_key, log_output)
            events = [
                event
                for event in list_auth_events()
                if event["event"] == AUTH_QUERY_API_KEY_DISABLED
            ]
            self.assertTrue(events)
            self.assertFalse(events[0]["success"])
            self.assertEqual(events[0]["details"]["auth_source"], "query")
        finally:
            if orig_allow_query is None:
                os.environ.pop("CASHEL_ALLOW_QUERY_API_KEY", None)
            else:
                os.environ["CASHEL_ALLOW_QUERY_API_KEY"] = orig_allow_query
            self._teardown(tmp, orig, orig_conn)

    def test_query_api_key_disabled_keeps_header_api_key_working(self):
        client, tmp, orig, orig_conn = self._setup()
        orig_allow_query = os.environ.get("CASHEL_ALLOW_QUERY_API_KEY")
        try:
            us.create_user("headerstillworks", "supersecretpass1", "auditor")
            users = us.list_users()
            api_key = us.generate_api_key(users[0]["id"])
            from cashel.settings import save_settings, get_settings

            save_settings({**get_settings(), "auth_enabled": True})
            os.environ.pop("CASHEL_ALLOW_QUERY_API_KEY", None)

            resp = client.get("/schedules", headers={"X-API-Key": api_key})

            self.assertNotEqual(resp.status_code, 302)
            self.assertIn(resp.status_code, (200, 404))
        finally:
            if orig_allow_query is None:
                os.environ.pop("CASHEL_ALLOW_QUERY_API_KEY", None)
            else:
                os.environ["CASHEL_ALLOW_QUERY_API_KEY"] = orig_allow_query
            self._teardown(tmp, orig, orig_conn)

    def test_invalid_query_api_key_does_not_leak_key_material(self):
        client, tmp, orig, orig_conn = self._setup()
        orig_allow_query = os.environ.get("CASHEL_ALLOW_QUERY_API_KEY")
        try:
            us.create_user("invalidquery", "supersecretpass1", "auditor")
            secret_key = "csh_super_secret_query_key"
            from cashel.settings import save_settings, get_settings

            save_settings({**get_settings(), "auth_enabled": True})
            os.environ["CASHEL_ALLOW_QUERY_API_KEY"] = "true"

            with self.assertLogs("cashel._helpers", level="WARNING") as logs:
                resp = client.get(f"/api/v1/audit?api_key={secret_key}")

            self.assertEqual(resp.status_code, 401)
            self.assertEqual(resp.get_json()["error"], "Invalid API key.")
            self.assertNotIn(secret_key, resp.get_data(as_text=True))
            self.assertNotIn(secret_key, "\n".join(logs.output))
        finally:
            if orig_allow_query is None:
                os.environ.pop("CASHEL_ALLOW_QUERY_API_KEY", None)
            else:
                os.environ["CASHEL_ALLOW_QUERY_API_KEY"] = orig_allow_query
            self._teardown(tmp, orig, orig_conn)

    def test_health_remains_public_when_auth_enabled(self):
        client, tmp, orig, orig_conn = self._setup()
        try:
            us.create_user("healthadmin", "supersecretpass1", "admin")
            from cashel.settings import save_settings, get_settings

            save_settings({**get_settings(), "auth_enabled": True})

            resp = client.get("/health")

            self.assertEqual(resp.status_code, 200)
            self.assertTrue(resp.get_json()["ok"])
        finally:
            self._teardown(tmp, orig, orig_conn)

    def test_api_docs_require_auth_by_default(self):
        client, tmp, orig, orig_conn = self._setup()
        try:
            us.create_user("docsadmin", "supersecretpass1", "admin")
            from cashel.settings import save_settings, get_settings

            save_settings({**get_settings(), "auth_enabled": True})
            os.environ.pop("CASHEL_PUBLIC_API_DOCS", None)

            resp = client.get("/api/docs", follow_redirects=False)

            self.assertEqual(resp.status_code, 401)
            self.assertEqual(resp.get_json()["error"], "Authentication required.")
        finally:
            self._teardown(tmp, orig, orig_conn)

    def test_apispec_requires_auth_by_default(self):
        client, tmp, orig, orig_conn = self._setup()
        try:
            us.create_user("specadmin", "supersecretpass1", "admin")
            from cashel.settings import save_settings, get_settings

            save_settings({**get_settings(), "auth_enabled": True})
            os.environ.pop("CASHEL_PUBLIC_API_DOCS", None)

            resp = client.get("/apispec.json", follow_redirects=False)

            self.assertEqual(resp.status_code, 302)
            self.assertIn("/login", resp.headers["Location"])
        finally:
            self._teardown(tmp, orig, orig_conn)

    def test_public_api_docs_env_keeps_docs_public(self):
        client, tmp, orig, orig_conn = self._setup()
        orig_public_docs = os.environ.get("CASHEL_PUBLIC_API_DOCS")
        try:
            us.create_user("publicdocs", "supersecretpass1", "admin")
            from cashel.settings import save_settings, get_settings

            save_settings({**get_settings(), "auth_enabled": True})
            os.environ["CASHEL_PUBLIC_API_DOCS"] = "true"

            resp = client.get("/api/docs")

            self.assertEqual(resp.status_code, 200)
            self.assertIn(b"swagger", resp.data.lower())
        finally:
            if orig_public_docs is None:
                os.environ.pop("CASHEL_PUBLIC_API_DOCS", None)
            else:
                os.environ["CASHEL_PUBLIC_API_DOCS"] = orig_public_docs
            self._teardown(tmp, orig, orig_conn)

    def test_public_api_docs_env_keeps_apispec_public(self):
        client, tmp, orig, orig_conn = self._setup()
        orig_public_docs = os.environ.get("CASHEL_PUBLIC_API_DOCS")
        try:
            us.create_user("publicspec", "supersecretpass1", "admin")
            from cashel.settings import save_settings, get_settings

            save_settings({**get_settings(), "auth_enabled": True})
            os.environ["CASHEL_PUBLIC_API_DOCS"] = "yes"

            resp = client.get("/apispec.json")

            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.get_json()["info"]["title"], "Cashel API")
        finally:
            if orig_public_docs is None:
                os.environ.pop("CASHEL_PUBLIC_API_DOCS", None)
            else:
                os.environ["CASHEL_PUBLIC_API_DOCS"] = orig_public_docs
            self._teardown(tmp, orig, orig_conn)

    def test_authenticated_users_can_access_private_api_docs_and_spec(self):
        client, tmp, orig, orig_conn = self._setup()
        try:
            os.environ.pop("CASHEL_PUBLIC_API_DOCS", None)
            us.create_user("privatedocs", "supersecretpass1", "admin")
            from cashel.settings import save_settings, get_settings

            save_settings({**get_settings(), "auth_enabled": True})
            login_resp = client.post(
                "/login",
                data={
                    "username": "privatedocs",
                    "password": "supersecretpass1",
                },
                follow_redirects=False,
            )
            self.assertEqual(login_resp.status_code, 302)

            docs_resp = client.get("/api/docs")
            spec_resp = client.get("/apispec.json")

            self.assertEqual(docs_resp.status_code, 200)
            self.assertEqual(spec_resp.status_code, 200)
            self.assertEqual(spec_resp.get_json()["info"]["title"], "Cashel API")
        finally:
            self._teardown(tmp, orig, orig_conn)

    def test_schedule_routes_create_update_run_delete(self):
        client, tmp, orig, orig_conn = self._setup()
        try:
            us.create_user("scheduler", "supersecretpass1", "auditor")
            users = us.list_users()
            api_key = us.generate_api_key(users[0]["id"])
            from cashel.settings import save_settings, get_settings
            import cashel.blueprints.schedules as schedules_bp

            save_settings({**get_settings(), "auth_enabled": True})
            orig_run_now = schedules_bp.scheduler_run_now
            schedules_bp.scheduler_run_now = lambda schedule_id: None
            try:
                payload = {
                    "name": "Daily ASA",
                    "vendor": "asa",
                    "host": "192.0.2.10",
                    "port": 22,
                    "username": "audit",
                    "frequency": "daily",
                    "hour": 2,
                    "minute": 0,
                    "enabled": True,
                    "notify_on_critical": True,
                    "notify_on_finding": True,
                    "notify_on_error": True,
                }
                created = client.post(
                    "/schedules",
                    headers={"X-API-Key": api_key},
                    json=payload,
                )
                self.assertEqual(created.status_code, 201)
                schedule_id = created.get_json()["id"]

                updated = client.put(
                    f"/schedules/{schedule_id}",
                    headers={"X-API-Key": api_key},
                    json={"enabled": False, "notify_on_critical": False},
                )
                self.assertEqual(updated.status_code, 200)
                self.assertFalse(updated.get_json()["enabled"])
                self.assertFalse(updated.get_json()["notify_on_critical"])

                run = client.post(
                    f"/schedules/{schedule_id}/run",
                    headers={"X-API-Key": api_key},
                )
                self.assertEqual(run.status_code, 200)
                self.assertTrue(run.get_json()["queued"])

                deleted = client.delete(
                    f"/schedules/{schedule_id}",
                    headers={"X-API-Key": api_key},
                )
                self.assertEqual(deleted.status_code, 200)
                self.assertTrue(deleted.get_json()["deleted"])
                again = client.delete(
                    f"/schedules/{schedule_id}",
                    headers={"X-API-Key": api_key},
                )
                self.assertEqual(again.status_code, 200)
                self.assertFalse(again.get_json()["deleted"])
            finally:
                schedules_bp.scheduler_run_now = orig_run_now
        finally:
            self._teardown(tmp, orig, orig_conn)

    def test_viewer_cannot_run_audit(self):
        client, tmp, orig, orig_conn = self._setup()
        try:
            us.create_user("viewonly", "supersecretpass1", "viewer")
            users = us.list_users()
            api_key = us.generate_api_key(users[0]["id"])
            from cashel.settings import save_settings, get_settings

            save_settings({**get_settings(), "auth_enabled": True})

            for path in ("/audit", "/api/v1/audit"):
                resp = client.post(
                    path, headers={"X-API-Key": api_key}, data={"vendor": "asa"}
                )
                self.assertEqual(resp.status_code, 403, path)
        finally:
            self._teardown(tmp, orig, orig_conn)

    def test_auditor_can_run_audit(self):
        """Auditor role gets past _require_role (file missing → 400, not 403)."""
        client, tmp, orig, orig_conn = self._setup()
        try:
            us.create_user("audituser", "supersecretpass1", "auditor")
            users = us.list_users()
            api_key = us.generate_api_key(users[0]["id"])
            from cashel.settings import save_settings, get_settings

            save_settings({**get_settings(), "auth_enabled": True})

            resp = client.post(
                "/audit", headers={"X-API-Key": api_key}, data={"vendor": "asa"}
            )
            # 400 means it passed role check but failed file validation — correct
            self.assertNotEqual(resp.status_code, 403)
        finally:
            self._teardown(tmp, orig, orig_conn)

    def test_admin_can_manage_users(self):
        client, tmp, orig, orig_conn = self._setup()
        try:
            us.create_user("adminonly", "supersecretpass1", "admin")
            users = us.list_users()
            api_key = us.generate_api_key(users[0]["id"])
            from cashel.settings import save_settings, get_settings

            save_settings({**get_settings(), "auth_enabled": True})

            resp = client.get("/auth/users", headers={"X-API-Key": api_key})
            self.assertEqual(resp.status_code, 200)
        finally:
            self._teardown(tmp, orig, orig_conn)

    def test_viewer_cannot_manage_users(self):
        client, tmp, orig, orig_conn = self._setup()
        try:
            us.create_user("viewer2", "supersecretpass1", "viewer")
            users = us.list_users()
            api_key = us.generate_api_key(users[0]["id"])
            from cashel.settings import save_settings, get_settings

            save_settings({**get_settings(), "auth_enabled": True})

            resp = client.get("/auth/users", headers={"X-API-Key": api_key})
            self.assertEqual(resp.status_code, 403)
        finally:
            self._teardown(tmp, orig, orig_conn)

    def test_change_password_success(self):
        client, tmp, orig, orig_conn = self._setup()
        try:
            us.create_user("chpwuser", "supersecretpass1", "viewer")
            users = us.list_users()
            api_key = us.generate_api_key(users[0]["id"])
            from cashel.settings import save_settings, get_settings

            save_settings({**get_settings(), "auth_enabled": True})

            import json

            resp = client.post(
                "/auth/change-password",
                headers={"X-API-Key": api_key, "Content-Type": "application/json"},
                data=json.dumps({"new_password": "brandnewpassword!"}),
            )
            self.assertEqual(resp.status_code, 200)
            data = resp.get_json()
            self.assertTrue(data["ok"])
        finally:
            self._teardown(tmp, orig, orig_conn)

    def test_a_deleted_user_loses_access_at_once(self):
        client, tmp, orig, orig_conn = self._setup()
        try:
            us.create_user("owner", "supersecretpass1", "admin")
            viewer = us.create_user("viewonly", "supersecretpass1", "viewer")
            from cashel.settings import save_settings, get_settings

            save_settings({**get_settings(), "auth_enabled": True})
            login = {"username": "viewonly", "password": "supersecretpass1"}
            client.post("/login", data=login)
            self.assertEqual(client.get("/archive").status_code, 200)
            self.assertEqual(client.get("/settings").status_code, 403)
            us.delete_user(viewer["id"])
            self.assertEqual(client.get("/api/v1/history").status_code, 401)
            for path in ("/archive", "/settings", "/auth/users"):
                self.assertEqual(client.get(path).status_code, 302, path)
            new = {"username": "evil", "password": "supersecretpass1", "role": "admin"}
            client.post("/auth/users", json=new)
            self.assertIsNone(us.get_user_by_username("evil"))
        finally:
            self._teardown(tmp, orig, orig_conn)

    def test_an_alert_that_could_never_fire_is_refused(self):
        client, tmp, orig, orig_conn = self._setup()
        try:
            owner = us.create_user("owner", "supersecretpass1", "admin")
            headers = {"X-API-Key": us.generate_api_key(owner["id"])}
            alert = {"operator": "lt", "threshold_value": 80}
            for metric, code in (("pci", 400), ("score", 201)):
                saved = client.post(
                    "/settings/alert-thresholds",
                    json={**alert, "metric": metric},
                    headers=headers,
                )
                self.assertEqual(saved.status_code, code)
        finally:
            self._teardown(tmp, orig, orig_conn)

    def test_a_lost_settings_file_does_not_open_cashel(self):
        import cashel.settings as settings

        client, tmp, orig, orig_conn = self._setup()
        path = os.path.join(tempfile.mkdtemp(), "settings.json")
        try:
            us.create_user("owner", "supersecretpass1", "admin")
            with patch.object(settings, "SETTINGS_FILE", path):
                self.assertEqual(client.get("/settings").status_code, 302)
                self.assertEqual(client.get("/api/v1/history").status_code, 401)
                # Saving other settings must not switch the login off either.
                settings.save_settings({"smtp_host": "mail.example.com"})
                self.assertEqual(client.get("/settings").status_code, 302)
                # An admin can still switch it off on purpose.
                settings.save_settings({"auth_enabled": False})
                self.assertEqual(client.get("/settings").status_code, 200)
        finally:
            self._teardown(tmp, orig, orig_conn)

    def test_generate_api_key_returns_key(self):
        client, tmp, orig, orig_conn = self._setup()
        try:
            us.create_user("keygen", "supersecretpass1", "auditor")
            users = us.list_users()
            api_key = us.generate_api_key(users[0]["id"])
            from cashel.settings import save_settings, get_settings

            save_settings({**get_settings(), "auth_enabled": True})

            resp = client.post(
                "/auth/generate-api-key",
                headers={"X-API-Key": api_key},
            )
            self.assertEqual(resp.status_code, 200)
            data = resp.get_json()
            self.assertTrue(data["ok"])
            self.assertTrue(data["api_key"].startswith("csh_"))
        finally:
            self._teardown(tmp, orig, orig_conn)


if __name__ == "__main__":
    unittest.main()
