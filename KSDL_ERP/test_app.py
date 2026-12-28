import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import app as inventory_app


class AuthenticationTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test.db"
        self.db_patch = patch.object(inventory_app, "DB_PATH", self.db_path)
        self.db_patch.start()
        inventory_app.init_db()
        inventory_app.app.config.update(TESTING=True, SECRET_KEY="test-secret")
        self.admin_client = inventory_app.app.test_client()

    def tearDown(self):
        self.db_patch.stop()
        self.temp_dir.cleanup()

    def csrf_token(self, client):
        with client.session_transaction() as session:
            token = session.get("_csrf_token")
            if token is None:
                token = "test-csrf-token"
                session["_csrf_token"] = token
            return token

    def create_first_admin(self):
        token = self.csrf_token(self.admin_client)
        return self.admin_client.post("/setup", data={
            "csrf_token": token,
            "username": "Site Admin",
            "email": "admin@example.com",
            "password": "secure-password",
            "confirm_password": "secure-password",
        })

    def test_setup_creates_first_admin_and_admin_can_write_inventory(self):
        response = self.create_first_admin()
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.admin_client.get("/").status_code, 200)

        token = self.csrf_token(self.admin_client)
        response = self.admin_client.post(
            "/api/materials",
            json={
                "name": "Test Oil",
                "category": "Raw Material",
                "unit": "litre",
                "quantity": 5,
                "min_stock": 1,
            },
            headers={"X-CSRF-Token": token},
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            self.admin_client.get("/api/materials").get_json()[0]["name"],
            "Test Oil",
        )

    def test_registered_user_can_read_but_cannot_write_inventory(self):
        self.create_first_admin()
        user_client = inventory_app.app.test_client()
        token = self.csrf_token(user_client)
        response = user_client.post("/register", data={
            "csrf_token": token,
            "username": "Inventory User",
            "email": "user@example.com",
            "password": "secure-password",
            "confirm_password": "secure-password",
        })
        self.assertEqual(response.status_code, 200)

        token = self.csrf_token(user_client)
        response = user_client.post("/login", data={
            "csrf_token": token,
            "email": "user@example.com",
            "password": "secure-password",
        })
        self.assertEqual(response.status_code, 302)
        token = self.csrf_token(user_client)
        response = user_client.post(
            "/api/materials",
            json={"name": "Forbidden", "category": "Other", "unit": "pcs"},
            headers={"X-CSRF-Token": token},
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(user_client.get("/api/materials").status_code, 200)

    def test_api_requires_login_and_mutations_require_csrf(self):
        response = self.admin_client.get("/api/materials")
        self.assertEqual(response.status_code, 401)

        self.create_first_admin()
        response = self.admin_client.post(
            "/api/materials",
            json={"name": "Missing Token", "category": "Other", "unit": "pcs"},
        )
        self.assertEqual(response.status_code, 400)

    def test_last_admin_cannot_be_demoted(self):
        self.create_first_admin()
        token = self.csrf_token(self.admin_client)
        response = self.admin_client.patch(
            "/api/users/1/role",
            json={"role": "user"},
            headers={"X-CSRF-Token": token},
        )
        self.assertEqual(response.status_code, 400)


if __name__ == "__main__":
    unittest.main()
