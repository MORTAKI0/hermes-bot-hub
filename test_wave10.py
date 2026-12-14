"""Wave 10: provider authentication lifecycle, readiness separation, and structured errors."""
import json
import stat
from unittest import mock

from test_wave1 import Wave1Tests
import bridge as b
import wave1 as w


class Wave10Tests(Wave1Tests):
    def test_model_code_clears_host_env_loads_profile_dotenv_and_catches_errors(self):
        self.assertIn("clear_env_keys", w.MODEL_CODE)
        self.assertIn("load_hermes_dotenv(hermes_home=home_path)", w.MODEL_CODE)
        self.assertNotIn("project_env=None", w.MODEL_CODE)
        self.assertIn("env_file = home_path / '.env'", w.MODEL_CODE)
        self.assertIn("'error_type'", w.MODEL_CODE)

    def test_env_value_quoting_round_trips_special_characters(self):
        special_secret = "ocg-key#with $pecial spaces"
        b._atomic_install_env_vars(self.home, {"OPENCODE_GO_API_KEY": special_secret})
        raw = (self.home / ".env").read_text()
        self.assertIn(f"OPENCODE_GO_API_KEY='{special_secret}'", raw)
        parsed = b._read_env_vars(self.home)
        self.assertEqual(parsed["OPENCODE_GO_API_KEY"], special_secret)

    def test_set_bot_model_structured_provider_not_authenticated(self):
        before = b._profile_revision(self.home)
        payload = {
            "ok": False,
            "error_type": "ModelAssignmentRejected",
            "error": "OpenCode Go is not connected: no API key or login was found for it.",
        }
        with mock.patch.object(b, "_run_hermes", return_value=payload) as run_mock:
            result = b.set_bot_model("alpha", "opencode-go", "deepseek-v4.1-flash", dry_run=False)
        self.assertIn("OPENCODE_GO_API_KEY", run_mock.call_args.args[1]["clear_env_keys"])
        self.assertFalse(result["applied"])
        self.assertEqual(result["code"], "provider_not_authenticated")
        self.assertEqual(result["error_type"], "ModelAssignmentRejected")
        self.assertIn("OpenCode Go is not connected", result["error"])
        self.assertIn("sync_bot_provider_credentials", result["hint"])
        self.assertEqual(b._profile_revision(self.home), before)
        receipts = b.get_audit_log("alpha")["receipts"]
        self.assertEqual(receipts[-1]["action"], "set_bot_model")
        self.assertEqual(receipts[-1]["outcome"], "error")

    def test_provider_auth_status_separates_api_key_from_provider_key(self):
        (self.home / ".env").write_text("API_SERVER_KEY=synthetic-valid-0123456789\n")
        (self.home / "config.yaml").write_text(
            json.dumps({"model": {"provider": "opencode-go", "default": "deepseek-v4.1-flash", "base_url": ""}})
        )
        status = b.get_bot_provider_auth_status("alpha", provider="opencode-go")
        self.assertEqual(status["api_credential_state"], "configured")
        self.assertFalse(status["configured_provider_authenticated"])
        self.assertFalse(status["inference_ready"])
        self.assertEqual(status["providers"][0]["provider"], "opencode-go")
        self.assertFalse(status["providers"][0]["authenticated"])

        # Adding OPENCODE_GO_API_KEY flips provider auth and inference_ready without leaking secret.
        secret = "ocg-secret-value-9876543210"
        (self.home / ".env").write_text(
            f"API_SERVER_KEY=synthetic-valid-0123456789\nOPENCODE_GO_API_KEY={secret}\n"
        )
        status2 = b.get_bot_provider_auth_status("alpha", provider="opencode-go")
        self.assertTrue(status2["configured_provider_authenticated"])
        self.assertTrue(status2["inference_ready"])
        self.assertEqual(status2["providers"][0]["configured_env_vars"], ["OPENCODE_GO_API_KEY"])
        self.assertNotIn(secret, json.dumps(status2))

    def test_sync_provider_credentials_from_default_and_preserve_api_key(self):
        secret = "ocg-live-secret-abcdef123456"
        other_api_key = "default-api-server-key-000000000"
        tg_token = "123456:telegram-secret-token"
        (self.root / ".env").write_text(
            f"API_SERVER_KEY={other_api_key}\n"
            f"TELEGRAM_BOT_TOKEN={tg_token}\n"
            f"OPENCODE_GO_API_KEY={secret}\n"
            f"OPENCODE_GO_BASE_URL=https://opencode.ai/inference/go/openai/v1\n"
        )
        alpha_api_key = "alpha-api-server-key-999999999"
        (self.home / ".env").write_text(f"API_SERVER_KEY={alpha_api_key}\n")

        preview = b.sync_bot_provider_credentials("alpha", ["opencode-go"], source_bot="default", dry_run=True)
        self.assertFalse(preview["applied"])
        self.assertEqual(preview["status"], "preview")
        self.assertEqual(preview["will_copy_keys"], ["OPENCODE_GO_API_KEY", "OPENCODE_GO_BASE_URL"])
        self.assertNotIn(secret, json.dumps(preview))
        self.assertNotIn("OPENCODE_GO_API_KEY", (self.home / ".env").read_text())

        applied = b.sync_bot_provider_credentials("alpha", ["opencode-go"], source_bot="default", dry_run=False)
        self.assertTrue(applied["applied"])
        self.assertEqual(applied["status"], "synced")
        self.assertEqual(applied["copied_keys"], ["OPENCODE_GO_API_KEY", "OPENCODE_GO_BASE_URL"])
        self.assertIn("gateway_reload_note", applied)
        self.assertNotIn(secret, json.dumps(applied))
        self.assertEqual(stat.S_IMODE((self.home / ".env").stat().st_mode), 0o600)

        env_vars = b._read_env_vars(self.home)
        self.assertEqual(env_vars["API_SERVER_KEY"], alpha_api_key)
        self.assertEqual(env_vars["OPENCODE_GO_API_KEY"], secret)
        self.assertEqual(env_vars["OPENCODE_GO_BASE_URL"], "https://opencode.ai/inference/go/openai/v1")
        self.assertNotIn("TELEGRAM_BOT_TOKEN", env_vars)

        # Second call with overwrite=False skips existing keys.
        again = b.sync_bot_provider_credentials("alpha", ["opencode-go"], source_bot="default", dry_run=False)
        self.assertFalse(again["applied"])
        self.assertEqual(again["status"], "already_configured")
        self.assertEqual(again["skipped_existing_keys"], ["OPENCODE_GO_API_KEY", "OPENCODE_GO_BASE_URL"])

        # Audit log never contains secret values.
        audit_text = (b.BASE / "audit.jsonl").read_text()
        self.assertNotIn(secret, audit_text)
        self.assertNotIn(other_api_key, audit_text)

    def test_sync_provider_credentials_policy_enforcement(self):
        (self.root / ".env").write_text("OPENCODE_GO_API_KEY=ocg-secret-12345678\n")
        self.policy(
            allowed_bots=["alpha", "beta"],
            provider_credentials=dict(
                allow_copy_from_default=False,
                allowed_sources=["beta"],
                allowed_providers=["opencode-go"],
            ),
        )
        with self.assertRaises(b.BridgeError):
            b.sync_bot_provider_credentials("alpha", ["opencode-go"], source_bot="default", dry_run=False)

        (b.PROFILES / "beta" / ".env").write_text("OPENCODE_GO_API_KEY=ocg-beta-secret-123456\n")
        with self.assertRaises(b.BridgeError):
            b.sync_bot_provider_credentials("alpha", ["openrouter"], source_bot="beta", dry_run=False)

        ok = b.sync_bot_provider_credentials("alpha", ["opencode-go"], source_bot="beta", dry_run=False)
        self.assertTrue(ok["applied"])
        self.assertEqual(ok["source_bot"], "beta")

        # Invalid provider_credentials schema fails closed.
        self.policy(provider_credentials=dict(allow_copy_from_default="yes"))
        with self.assertRaises(b.BridgeError):
            b.list_bots()

    def test_list_bot_models_separates_catalog_vs_profile_auth_and_available_only_filter(self):
        (self.home / ".env").write_text("API_SERVER_KEY=synthetic-valid-0123456789\n")
        payload = {
            "providers": [
                {"provider": "opencode-go", "authenticated": True, "models": ["deepseek-v4.1-flash"]},
            ],
            "models": [
                {"provider": "openrouter", "model": "missing-flag-model"},
            ],
        }
        with mock.patch.object(b, "_api", new=mock.AsyncMock(return_value=payload)):
            result = self.call(b.list_bot_models("alpha"))
            filtered = self.call(b.list_bot_models("alpha", available_only=True))
        self.assertEqual(result["api_credential_state"], "configured")
        self.assertEqual(result["availability"], "available")
        self.assertEqual(result["authenticated_availability"], "unauthenticated_in_profile")
        # available_only=True must exclude models whose provider is unauthenticated in this profile.
        self.assertEqual(filtered["models"], [])
        self.assertEqual(filtered["total_matched"], 0)

        by_model = {m["model"]: m for m in result["models"]}
        self.assertEqual(by_model["deepseek-v4.1-flash"]["catalog_availability"], "available")
        self.assertFalse(by_model["deepseek-v4.1-flash"]["profile_authenticated"])
        self.assertFalse(by_model["deepseek-v4.1-flash"]["ready_for_profile"])
        self.assertFalse(by_model["missing-flag-model"]["profile_authenticated"])
        self.assertFalse(by_model["missing-flag-model"]["ready_for_profile"])

    def test_get_bot_status_separates_gateway_health_from_inference_readiness(self):
        self.state()
        (self.home / ".env").write_text("API_SERVER_KEY=synthetic-valid-0123456789\n")
        (self.home / "config.yaml").write_text(
            json.dumps({"model": {"provider": "opencode-go", "default": "deepseek-v4.1-flash", "base_url": ""}})
        )
        status = b.get_bot_status("alpha")
        self.assertEqual(status["status"], "healthy")
        self.assertEqual(status["api_credential_state"], "configured")
        self.assertFalse(status["provider_authenticated"])
        self.assertFalse(status["inference_ready"])

    def test_bot_inference_preflight_and_probe_uses_api_server_model_id(self):
        (self.home / ".env").write_text("API_SERVER_KEY=synthetic-valid-0123456789\n")
        (self.home / "config.yaml").write_text(
            json.dumps({"model": {"provider": "opencode-go", "default": "deepseek-v4.1-flash", "base_url": ""}})
        )
        blocked = self.call(b.test_bot_inference("alpha"))
        self.assertFalse(blocked["ready"])
        self.assertEqual(blocked["code"], "provider_not_authenticated")

        (self.home / ".env").write_text(
            "API_SERVER_KEY=synthetic-valid-0123456789\nOPENCODE_GO_API_KEY=ocg-secret-12345678\n"
        )
        models_resp = {"data": [{"id": "hermes-agent"}]}
        chat_resp = {"choices": [{"message": {"content": "OK"}}]}
        with mock.patch.object(b, "_api", new=mock.AsyncMock(side_effect=[models_resp, chat_resp])) as api:
            ok = self.call(b.test_bot_inference("alpha"))
        self.assertTrue(ok["ready"])
        self.assertEqual(ok["response_preview"], "OK")
        self.assertEqual(api.call_args_list[0].args[2], "/v1/models")
        self.assertEqual(api.call_args_list[1].args[2], "/v1/chat/completions")
        self.assertEqual(api.call_args_list[1].kwargs["payload"]["model"], "hermes-agent")
