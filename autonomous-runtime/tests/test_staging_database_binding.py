"""Regression tests for the staging gateway's isolated D1 binding."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "control-plane"))
from render_gateway_staging import ACCOUNT, STAGING_DATABASE_ID, render


class StagingDatabaseBindingTest(unittest.TestCase):
    def setUp(self):
        self.settings = {
            "CLOUDFLARE_ACCOUNT_ID": ACCOUNT,
            "CONTROL_PLANE_STAGING_D1_ID": STAGING_DATABASE_ID,
            "CONTROL_PLANE_OAUTH_ISSUER": "https://identity.example.test",
            "CONTROL_PLANE_OAUTH_JWKS_URL": "https://identity.example.test/jwks",
            "CONTROL_PLANE_TENANT_ID": "fixture-tenant",
            "CONTROL_PLANE_APPROVED_COMMIT": "a" * 40,
        }

    def test_dedicated_database_is_bound_with_previews_disabled(self):
        manifest = render(self.settings)
        self.assertFalse(manifest["workers_dev"])
        self.assertFalse(manifest["preview_urls"])
        bindings = manifest["d1_databases"]
        self.assertEqual(1, len(bindings))
        self.assertEqual("DB", bindings[0]["binding"])
        self.assertEqual("okamoto-control-plane-staging", bindings[0]["database_name"])
        self.assertEqual(STAGING_DATABASE_ID, bindings[0]["database_id"])

    def test_different_valid_ids_are_rejected(self):
        for database in (
            "12345678-1234-4234-9234-123456789abc",
            "00000000-0000-0000-0000-000000000000",
        ):
            with self.subTest(database=database), self.assertRaisesRegex(
                ValueError, "Invalid isolated staging configuration"
            ):
                render(dict(self.settings, CONTROL_PLANE_STAGING_D1_ID=database))

    def test_missing_and_malformed_ids_are_rejected(self):
        del self.settings["CONTROL_PLANE_STAGING_D1_ID"]
        with self.assertRaises(ValueError):
            render(self.settings)
        with self.assertRaises(ValueError):
            render(dict(self.settings, CONTROL_PLANE_STAGING_D1_ID="not-a-uuid"))

    def test_unapproved_account_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "Invalid isolated staging configuration"):
            render(dict(self.settings, CLOUDFLARE_ACCOUNT_ID="wrong-account"))


if __name__ == "__main__":
    unittest.main()
