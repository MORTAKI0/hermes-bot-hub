"""Wave 11: runtime platform_toolsets / disabled_toolsets enforcement and read-only fleet MCP."""
import json
import os
import stat
from pathlib import Path
from unittest import mock

from test_wave1 import Wave1Tests
import bridge as b


class Wave11Tests(Wave1Tests):
    def test_set_bot_toolsets_writes_platform_toolsets_and_disabled_toolsets(self):
        rev = b.list_bot_toolsets("alpha")["revision"]
        preview = b.set_bot_toolsets(
            "alpha",
            ["skills", "session_search", "mcp-hermes-bot-hub-ro"],
            expected_revision=rev,
            dry_run=True,
            platforms=["default"],
            disabled_toolsets=["terminal", "file", "execute_code", "cron", "browser"],
        )
        self.assertFalse(preview["applied"])
        self.assertEqual(
            preview["after_platform_toolsets"],
            {
                "api_server": ["skills", "session_search", "mcp-hermes-bot-hub-ro"],
                "cron": ["skills", "session_search", "mcp-hermes-bot-hub-ro"],
                "cli": ["skills", "session_search", "mcp-hermes-bot-hub-ro"],
            },
        )
        self.assertEqual(preview["after_disabled_toolsets"], ["terminal", "file", "execute_code", "cron", "browser"])
        # Preview must not write to disk.
        self.assertEqual(b.list_bot_toolsets("alpha")["platform_toolsets"], {})
        self.assertEqual(b.list_bot_toolsets("alpha")["disabled_toolsets"], [])

        applied = b.set_bot_toolsets(
            "alpha",
            ["skills", "session_search", "mcp-hermes-bot-hub-ro"],
            expected_revision=rev,
            dry_run=False,
            platforms=["api_server", "cron", "cli"],
            disabled_toolsets=["terminal", "file", "execute_code", "cron", "browser"],
        )
        self.assertTrue(applied["applied"])
        self.assertIn("gateway_reload_note", applied)

        listed = b.list_bot_toolsets("alpha")
        self.assertEqual(listed["enabled_toolsets"], ["skills", "session_search", "mcp-hermes-bot-hub-ro"])
        self.assertEqual(
            listed["platform_toolsets"]["api_server"],
            ["skills", "session_search", "mcp-hermes-bot-hub-ro"],
        )
        self.assertEqual(listed["disabled_toolsets"], ["terminal", "file", "execute_code", "cron", "browser"])

        with self.assertRaises(b.BridgeError):
            b.set_bot_toolsets("alpha", ["skills"], platforms=["not-a-platform"])
        with self.assertRaises(b.BridgeError):
            b.set_bot_toolsets("alpha", ["skills"], disabled_toolsets=["bad name"])

    def test_attach_readonly_fleet_mcp_preview_apply_and_strict_readonly_policy(self):
        self.policy(allowed_bots=["alpha", "beta"], allowed_tiers=["read", "operate", "admin"])
        rev = b.list_bot_toolsets("alpha")["revision"]

        preview = b.attach_readonly_fleet_mcp("alpha", expected_revision=rev, dry_run=True)
        self.assertFalse(preview["applied"])
        self.assertEqual(preview["server_name"], "hermes-bot-hub-ro")
        self.assertEqual(preview["toolset_name"], "mcp-hermes-bot-hub-ro")
        self.assertEqual(preview["allowed_bots"], ["alpha", "beta"])
        self.assertEqual(preview["allowed_tiers"], ["read"])
        ro_path = Path(preview["readonly_policy_path"])
        self.assertFalse(ro_path.exists())

        applied = b.attach_readonly_fleet_mcp("alpha", expected_revision=rev, dry_run=False)
        self.assertTrue(applied["applied"])
        self.assertIn("gateway_reload_note", applied)
        self.assertTrue(ro_path.is_file())
        self.assertEqual(stat.S_IMODE(ro_path.stat().st_mode), 0o600)

        ro_data = json.loads(ro_path.read_text())
        self.assertEqual(ro_data, {"allowed_bots": ["alpha", "beta"], "allowed_tiers": ["read"]})

        cfg = self.load(self.home / "config.yaml")
        server = cfg["mcp_servers"]["hermes-bot-hub-ro"]
        self.assertTrue(server["enabled"])
        self.assertEqual(server["env"]["HERMES_BRIDGE_POLICY"], str(ro_path))
        self.assertTrue(server["args"][0].endswith("bridge.py"))

        # Verify the generated policy strictly permits read and denies operate/admin.
        with mock.patch.dict(os.environ, {"HERMES_BRIDGE_POLICY": str(ro_path)}):
            self.assertEqual(b.list_bots()["count"], 2)
            with self.assertRaises(b.BridgeError):
                b.set_bot_model("beta", "new", "m1", dry_run=True)
            with self.assertRaises(b.BridgeError):
                b.create_bot("gamma", "Gamma")

    def test_attach_readonly_fleet_mcp_respects_policy_scope_and_admin_tier(self):
        self.policy(allowed_bots=["alpha"], allowed_tiers=["read", "operate"])
        with self.assertRaises(b.BridgeError):
            b.attach_readonly_fleet_mcp("alpha", dry_run=False)

        self.policy(allowed_bots=["alpha"], allowed_tiers=["read", "operate", "admin"])
        with self.assertRaises(b.BridgeError):
            b.attach_readonly_fleet_mcp("alpha", allowed_bots=["alpha", "beta"], dry_run=False)
