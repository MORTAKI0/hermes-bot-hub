"""Wave 9: bot-creation policy, auto-registration and idempotency; synthetic only."""
import json
import stat
from unittest import mock

from test_wave1 import Wave1Tests
import bridge as b
import wave1 as w


class Wave9Tests(Wave1Tests):
    def native(self, code, payload=None, **kwargs):
        if code == b.CREATE_PROFILE_CODE:
            name = payload["name"]
            home = b.PROFILES / name
            home.mkdir(parents=True, exist_ok=True)
            (home / "cron").mkdir(exist_ok=True)
            meta = {}
            if payload.get("title"):
                meta["ui_meta"] = {"hermes-bots": {"title": payload["title"]}}
            if payload.get("description") is not None:
                meta["description"] = payload["description"]
            (home / "profile.yaml").write_text(json.dumps(meta))
            cfg = {"other": 42}
            if payload.get("model"):
                cfg["model"] = {"provider": "old", "default": payload["model"], "base_url": ""}
            (home / "config.yaml").write_text(json.dumps(cfg))
            (home / "SOUL.md").write_text(payload.get("soul") or "")
            return {"ok": True}
        return super().native(code, payload, **kwargs)

    def creation_policy(self, **creation_overrides):
        creation = dict(enabled=True, allowed_patterns=["ega-*"], auto_register=True,
                        default_tiers=["read", "operate", "admin"])
        creation.update(creation_overrides)
        self.policy(bot_creation=creation,
                    allowed_models=["opencode-go/*", "new/*", "old/*"])

    def audit_rows(self):
        path = b.BASE / "audit.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]

    def policy_data(self):
        return json.loads((b.BASE / "policy.json").read_text())

    def test_creation_denied_without_bot_creation_and_audited(self):
        self.policy()
        with self.assertRaises(b.BridgeError):
            b.create_bot("ega-agent-architect", "Agent Architect")
        with self.assertRaises(b.BridgeError):
            b.create_bot_from_template("release-watcher", "ega-release-bot")
        rows = self.audit_rows()
        self.assertTrue(any(r["action"] == "create_bot" and r["outcome"] == "error" for r in rows))
        self.assertTrue(any(r["action"] == "create_bot_from_template" and r["outcome"] == "error" for r in rows))
        self.assertFalse((b.PROFILES / "ega-agent-architect").exists())
        self.assertFalse((b.PROFILES / "ega-release-bot").exists())

        self.creation_policy(enabled=False)
        with self.assertRaises(b.BridgeError):
            b.create_bot("ega-agent-architect", "Agent Architect")
        with self.assertRaises(b.BridgeError):
            b.create_bot_from_template("release-watcher", "ega-release-bot")

    def test_creation_denied_for_pattern_mismatch_and_non_global_admin(self):
        self.creation_policy()
        with self.assertRaises(b.BridgeError):
            b.create_bot("other-bot", "Other")
        with self.assertRaises(b.BridgeError):
            b.create_bot_from_template("release-watcher", "other-bot")
        self.assertFalse((b.PROFILES / "other-bot").exists())

        self.policy(allowed_tiers={"alpha": ["read", "operate", "admin"]},
                    allowed_models=["opencode-go/*", "new/*", "old/*"],
                    bot_creation=dict(enabled=True, allowed_patterns=["ega-*"], auto_register=True))
        with self.assertRaises(b.BridgeError):
            b.create_bot("ega-agent-architect", "Agent Architect")
        with self.assertRaises(b.BridgeError):
            b.create_bot_from_template("release-watcher", "ega-release-bot")
        self.assertFalse((b.PROFILES / "ega-agent-architect").exists())

    def test_invalid_bot_creation_policy_fails_closed(self):
        for creation in (dict(enabled="yes"), dict(enabled=True),
                         dict(enabled=True, allowed_patterns=[]),
                         dict(enabled=True, allowed_patterns=["ega-*"], auto_register="yes"),
                         dict(enabled=True, allowed_patterns=["ega-*"], default_tiers=["root"])):
            self.policy(bot_creation=creation)
            with self.assertRaises(b.BridgeError):
                b.list_bots()

    def test_create_bot_dry_run_previews_without_writes(self):
        self.creation_policy()
        policy_path = b.BASE / "policy.json"
        before = policy_path.read_bytes()
        result = b.create_bot("ega-agent-architect", "Agent Architect", dry_run=True)
        self.assertEqual(result["bot"], "ega-agent-architect")
        self.assertEqual(result["id"], "ega-agent-architect")
        self.assertFalse(result["created"])
        self.assertTrue(result["dry_run"])
        self.assertFalse(result["applied"])
        self.assertTrue(result["will_auto_register"])
        self.assertFalse((b.PROFILES / "ega-agent-architect").exists())
        self.assertEqual(policy_path.read_bytes(), before)
        self.assertFalse(any(r["action"] == "create_bot" for r in self.audit_rows()))

    def test_create_bot_registers_and_unlocks_tools(self):
        self.creation_policy()
        result = b.create_bot("ega-agent-architect", "Agent Architect", dry_run=False, request_id="create-arch-1")
        self.assertTrue(result["created"])
        self.assertTrue(result["policy_registered"])
        self.assertTrue((b.PROFILES / "ega-agent-architect").is_dir())

        policy_path = b.BASE / "policy.json"
        data = self.policy_data()
        self.assertIn("ega-agent-architect", data["allowed_bots"])
        self.assertEqual(data["allowed_bots"], sorted(data["allowed_bots"]))
        self.assertEqual(stat.S_IMODE(policy_path.stat().st_mode), 0o600)
        self.assertEqual(data["bots"]["ega-agent-architect"]["allowed_tiers"], ["read", "operate", "admin"])

        rows = self.audit_rows()
        self.assertTrue(any(r["bot"] == "ega-agent-architect" and r["action"] == "create_bot" and r["outcome"] == "success" for r in rows))
        self.assertTrue(any(r["bot"] == "ega-agent-architect" and r["action"] == "register_bot_in_policy" and r["outcome"] == "success" for r in rows))

        self.assertIn("ega-agent-architect", [bot["name"] for bot in b.list_bots()["bots"]])
        self.assertEqual(b.get_bot_profile("ega-agent-architect")["title"], "Agent Architect")
        self.assertEqual(b.get_bot_status("ega-agent-architect")["bot"], "ega-agent-architect")
        provisioned = b.provision_bot_api_key("ega-agent-architect", dry_run=False)
        self.assertEqual(provisioned["status"], "provisioned")
        self.assertTrue(provisioned["applied"])

        with self.assertRaises(b.BridgeError):
            b.get_bot_profile("unlisted-bot")
        with self.assertRaises(b.BridgeError):
            b.get_bot_status("unlisted-bot")

    def test_create_bot_idempotent_replay_and_conflict(self):
        self.creation_policy()
        first = b.create_bot("ega-agent-architect", "Agent Architect", dry_run=False, request_id="create-arch-1")
        self.assertTrue(first["created"])
        replay = b.create_bot("ega-agent-architect", "Agent Architect", dry_run=False, request_id="create-arch-1")
        self.assertTrue(replay["replayed"])
        self.assertTrue(replay["created"])
        conflict = b.create_bot("ega-agent-architect", "Different Title", dry_run=False, request_id="create-arch-1")
        self.assertEqual(conflict["code"], "idempotency_key_conflict")
        self.assertEqual(conflict["status"], "conflict")
        self.assertEqual(conflict["http_status"], 409)
        self.assertFalse(conflict["created"])

    def test_create_bot_from_template_registers_and_sets_model(self):
        self.creation_policy()
        preview = b.create_bot_from_template("release-watcher", "ega-release-bot",
                                             provider="opencode-go", model="deepseek-v4.1-flash")
        self.assertTrue(preview["will_auto_register"])
        self.assertFalse((b.PROFILES / "ega-release-bot").exists())

        result = b.create_bot_from_template("release-watcher", "ega-release-bot",
                                            provider="opencode-go", model="deepseek-v4.1-flash", dry_run=False)
        self.assertTrue(result["applied"])
        self.assertTrue(result["policy_registered"])
        self.assertTrue((b.PROFILES / "ega-release-bot").is_dir())

        data = self.policy_data()
        self.assertIn("ega-release-bot", data["allowed_bots"])
        self.assertEqual(stat.S_IMODE((b.BASE / "policy.json").stat().st_mode), 0o600)
        home = b.PROFILES / "ega-release-bot"
        self.assertEqual(w.route(home)["provider"], "opencode-go")
        self.assertEqual(w.route(home)["model"], "deepseek-v4.1-flash")
        self.assertEqual(b.get_bot_status("ega-release-bot")["bot"], "ega-release-bot")

    def test_no_policy_creation_stays_backward_compatible(self):
        result = b.create_bot("ega-legacy", "Legacy", dry_run=False)
        self.assertTrue(result["created"])
        self.assertFalse(result["policy_registered"])
        preview = b.create_bot_from_template("mail-radar", "ega-legacy-template")
        self.assertFalse(preview["will_auto_register"])


# Reuse fixture methods, not inherited test cases.
for _name in list(vars(Wave1Tests)):
    if _name.startswith("test_") and _name not in Wave9Tests.__dict__:
        setattr(Wave9Tests, _name, None)
del Wave1Tests
