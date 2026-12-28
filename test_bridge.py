"""Isolated tests for the private Hermes Bot Hub bridge.

No network, no real profile, no Hermes source import: every profile lives in a temp
directory and every gateway response is mocked. Run with:
    .venv/bin/python -m unittest -v test_bridge
"""
import asyncio
import json
import os
import select
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

import bridge as b


class FakeResponse:
    def __init__(self, status=200, payload=None, text=""):
        self.status_code = status
        self._payload = payload
        self.text = text

    def json(self):
        if self._payload is None:
            raise ValueError("not json")
        return self._payload


class FakeClient:
    def __init__(self, handler):
        self.handler = handler
        self.calls = handler.calls

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def request(self, method, url, headers=None, params=None, json=None):
        self.calls.append({
            "method": method, "url": url, "headers": dict(headers or {}),
            "params": dict(params or {}), "json": json,
        })
        return self.handler(method, url, params or {}, json)


class Handler:
    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def __call__(self, method, url, params, payload):
        path = url.split("127.0.0.1:8642", 1)[1]
        for (want_method, want_path), response in self.routes:
            if method == want_method and path == want_path:
                return response(params, payload) if callable(response) else response
        return FakeResponse(404, {"error": {"message": f"no mock for {method} {path}", "code": "mock_missing"}})


class BridgeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="hermes-bridge-test-"))
        self.home_patch = mock.patch.object(b, "HOME", self.tmp)
        self.home_patch.start()
        self.addCleanup(self.home_patch.stop)
        self.base_patch = mock.patch.object(b, "BASE", self.tmp / "bridge")
        self.base_patch.start()
        self.addCleanup(self.base_patch.stop)
        self.profiles = self.tmp / "profiles"
        self.profiles.mkdir()
        self._saved = (b.PROFILES, b.BASE, b.GATEWAY_STATE)
        b.PROFILES = self.profiles
        b.BASE = self.tmp / "bridge"
        b.GATEWAY_STATE = self.tmp / "gateway_state.json"

    def tearDown(self):
        b.PROFILES, b.BASE, b.GATEWAY_STATE = self._saved

    def profile(self, name, env=None, markers=("config.yaml",)):
        home = self.profiles / name
        home.mkdir(parents=True)
        for marker in markers:
            (home / marker).write_text("x")
        if env is not None:
            (home / ".env").write_text(env)
            os.chmod(home / ".env", 0o600)
        return home

    # -- discovery ---------------------------------------------------------------

    def test_list_bots_discovers_only_valid_local_profiles(self):
        self.profile("alpha", env="FOO=1\n")
        self.profile("beta", markers=("state.db",))
        (self.profiles / "ghost").mkdir()
        (self.profiles / "ghost" / "cron").mkdir()
        real = self.profile("real")
        os.symlink(real, self.profiles / "linked")
        tomb = self.profile("gone")
        (self.profiles / ".deleted").mkdir()
        (self.profiles / ".deleted" / "gone").write_text("1")
        self.assertIsNotNone(tomb)

        names = [row["name"] for row in b.list_bots()["bots"]]
        self.assertEqual(names, ["alpha", "beta", "real"])  # "real" is the symlink target
        self.assertTrue(all(row["approved"] for row in b.list_bots()["bots"]))

    def test_list_bots_never_provisions_and_never_prints_a_key(self):
        home = self.profiles / "alpha"
        home.mkdir(parents=True, exist_ok=True)
        (home / "config.yaml").write_text("model:\n  default: m0\n")
        (home / "profile.yaml").write_text("{}\n")
        before = sorted(p.name for p in home.iterdir())
        roster = b.list_bots()
        self.assertFalse((home / ".env").exists())
        self.assertEqual(sorted(p.name for p in home.iterdir()), before)
        self.assertNotIn("API_SERVER_KEY", json.dumps(roster))
        self.assertIs(roster["bots"][0]["api_key_configured"], False)

    def test_served_hint_is_read_only(self):
        self.profile("alpha", env="FOO=1\n")
        b.GATEWAY_STATE.write_text(json.dumps({"served_profiles": ["default", "alpha"]}))
        self.assertTrue(b.list_bots()["bots"][0]["served"])

    def test_rejects_bad_names_and_escapes(self):
        self.profile("alpha")
        for bad in ("../alpha", "alpha/beta", "", "default", "Alpha Beta", "a" * 65):
            with self.assertRaises(b.BridgeError):
                b._profile_home(bad)
        with self.assertRaises(b.BridgeError):
            b._profile_home("missing")

    def test_rejects_symlinked_profile_dir(self):
        real = self.profile("real")
        os.symlink(real, self.profiles / "alias")
        with self.assertRaises(b.BridgeError):
            b._profile_home("alias")

    # -- key provisioning --------------------------------------------------------

    def test_generates_key_0600_named_and_idempotent(self):
        home = self.profile("alpha")
        key = b.api_key("alpha")
        self.assertGreaterEqual(len(key), 32)
        self.assertRegex(key, r"^[A-Za-z0-9_-]+$")
        env = home / ".env"
        self.assertEqual(stat.S_IMODE(env.stat().st_mode), 0o600)
        self.assertEqual(env.read_text(), f"API_SERVER_KEY={key}\n")
        self.assertEqual(b.api_key("alpha"), key)
        self.assertEqual(env.read_text().count("API_SERVER_KEY="), 1)

    def test_preserves_existing_key_and_every_other_line(self):
        original = "# keep me\nFOO=bar\nAPI_SERVER_KEY=existing-key-0123456789\nBAZ=qux\n"
        home = self.profile("alpha", env=original)
        self.assertEqual(b.api_key("alpha"), "existing-key-0123456789")
        self.assertEqual((home / ".env").read_text(), original)
        self.assertEqual(stat.S_IMODE((home / ".env").stat().st_mode), 0o600)

    def test_fills_empty_key_preserving_other_lines(self):
        home = self.profile("alpha", env="FOO=bar\nAPI_SERVER_KEY=\nBAZ=qux\n")
        key = b.api_key("alpha")
        text = (home / ".env").read_text()
        self.assertIn("FOO=bar\n", text)
        self.assertIn("BAZ=qux\n", text)
        self.assertIn(f"API_SERVER_KEY={key}\n", text)
        self.assertEqual(text.count("API_SERVER_KEY="), 1)

    def test_rejects_weak_existing_key_without_overwrite(self):
        weak = "sk-weak"
        original = f"API_SERVER_KEY={weak}\n"
        home = self.profile("alpha", env=original)
        with self.assertRaises(b.BridgeError) as ctx:
            b.api_key("alpha")
        self.assertNotIn(weak, str(ctx.exception))
        self.assertEqual((home / ".env").read_text(), original)

    def test_rejects_symlinked_env(self):
        home = self.profile("alpha")
        target = self.tmp / "elsewhere.env"
        target.write_text("API_SERVER_KEY=existing-key-0123456789\n")
        os.symlink(target, home / ".env")
        with self.assertRaises(b.BridgeError):
            b.api_key("alpha")
        self.assertEqual(target.read_text(), "API_SERVER_KEY=existing-key-0123456789\n")

    def test_concurrent_provisioning_creates_one_key(self):
        home = self.profile("alpha")
        with ThreadPoolExecutor(max_workers=4) as pool:
            keys = list(pool.map(lambda _: b.api_key("alpha"), range(4)))
        self.assertEqual(len(set(keys)), 1)
        self.assertEqual((home / ".env").read_text().count("API_SERVER_KEY="), 1)
        self.assertEqual(sorted(p.name for p in home.iterdir()), [".env", "config.yaml"])

    # -- gateway call harness ----------------------------------------------------

    def _patch(self, routes):
        handler = Handler(routes)
        shim = types.SimpleNamespace(
            AsyncClient=lambda **kwargs: FakeClient(handler),
            TimeoutException=Exception,
            RequestError=Exception,
        )
        patcher = mock.patch.object(b, "httpx", shim)
        patcher.start()
        self.addCleanup(patcher.stop)
        return handler

    def _run(self, coro):
        return asyncio.run(coro)

    # -- list_conversations ------------------------------------------------------

    def test_list_is_blocked_without_api_or_provisioning(self):
        home = self.profile("alpha")
        with mock.patch.object(b, "_api", side_effect=AssertionError("network called")):
            for kwargs in ({}, {"title": "Bot Chat"}):
                with self.assertRaises(b.BridgeError):
                    self._run(b.list_conversations("alpha", **kwargs))
            self.assertEqual(self._run(b.list_conversations("alpha", include_hidden=True))["code"], "unsupported")
        self.assertFalse((home / ".env").exists())

    def test_status_does_not_provision_or_send(self):
        home = self.profile("alpha")
        with mock.patch.object(b, "_api", side_effect=AssertionError("network called")):
            status = b.get_bot_status("alpha")
        self.assertEqual(status["credential_state"], "missing")
        self.assertEqual(status["admission"], "unknown")
        self.assertFalse((home / ".env").exists())

    def test_selected_send_is_blocked_without_dispatch(self):
        self.profile("alpha")
        with mock.patch.object(b, "_api", side_effect=AssertionError("network called")):
            result = self._run(b.send_to_conversation("alpha", "session1", "hello", "retry-1"))
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["session_id"], "session1")

    def test_list_conversations_rejects_bad_paging(self):
        self.profile("alpha")
        for kwargs in ({"limit": 0}, {"limit": 201}, {"offset": -1}):
            with self.assertRaises(b.BridgeError):
                self._run(b.list_conversations("alpha", **kwargs))

    # -- read_conversation -------------------------------------------------------

    def test_read_is_blocked_without_api_or_provisioning(self):
        home = self.profile("alpha")
        with mock.patch.object(b, "_api", side_effect=AssertionError("network called")):
            with self.assertRaises(b.BridgeError):
                asyncio.run(b.read_conversation("alpha", "valid-session"))
        self.assertFalse((home / ".env").exists())

    def test_read_rejects_invalid_bot_and_session(self):
        self.profile("alpha")
        with self.assertRaises(b.BridgeError):
            asyncio.run(b.read_conversation("alpha", "../bad"))
        with self.assertRaises(b.BridgeError):
            asyncio.run(b.read_conversation("missing", "valid-session"))

    # -- ask_bot -----------------------------------------------------------------

    def test_default_ask_requires_existing_key_before_lookup_or_dispatch(self):
        self.profile("alpha")
        with mock.patch.object(b, "_api", side_effect=AssertionError("network called")), \
             mock.patch.object(b, "_canonical_bot_chat", side_effect=AssertionError("lookup called")):
            result = self._run(b.ask_bot("alpha", "hello", request_id="retry-1"))
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["code"], "api_key_missing")

    def test_hidden_request_is_explicitly_blocked_without_api(self):
        self.profile("alpha")
        with mock.patch.object(b, "_api", side_effect=AssertionError("network called")):
            result = self._run(b.list_conversations("alpha", include_hidden=True))
        self.assertEqual(result["code"], "unsupported")

    def test_ask_bot_explicit_session_cannot_bypass_block(self):
        self.profile("alpha")
        with mock.patch.object(b, "_api", side_effect=AssertionError("network called")):
            result = self._run(b.ask_bot("alpha", "hi", request_id="req-1", session_id="desktop-owned"))
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["code"], "unsafe_operation_blocked")

    def test_get_bot_run_surfaces_legacy_bot_chat_hint(self):
        self.profile("alpha", env="API_SERVER_KEY=existing-key-0123456789\n")
        self._patch([
            (("GET", "/p/alpha/v1/runs/run_legacy"),
             FakeResponse(200, {"run_id": "run_legacy", "status": "failed",
                                "reason": "bot_chat_not_local"})),
        ])
        result = self._run(b.get_bot_run("alpha", "run_legacy"))
        self.assertEqual(result["status"], "failed")
        self.assertIn("will not delete, rename, or replace", result["hint"])

    def test_401_hint_does_not_echo_key(self):
        self.profile("alpha", env="API_SERVER_KEY=existing-key-0123456789\n")
        self._patch([
            (("GET", "/p/alpha/v1/runs/x"),
             FakeResponse(401, {"error": {"message": "Invalid gateway API key", "code": "gateway_auth_failed"}})),
        ])
        result = self._run(b.get_bot_run("alpha", "x"))
        self.assertEqual(result["http_status"], 401)
        self.assertNotIn("existing-key", json.dumps(result))

    # -- MCP protocol / hygiene --------------------------------------------------

    def test_bridge_error_is_mcp_tool_error(self):
        from mcp.server.mcpserver.exceptions import ToolError
        self.assertTrue(issubclass(b.BridgeError, ToolError))

    def test_modern_mcp_discover_and_tools_list(self):
        env = dict(os.environ)
        env['HOME'] = str(self.tmp)
        env['PYTHONDONTWRITEBYTECODE'] = '1'
        env.pop('HERMES_BRIDGE_POLICY', None)
        env.pop('HERMES_HOME', None)
        proc = subprocess.Popen(
            [sys.executable, str(Path(b.__file__).resolve())],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, bufsize=1, env=env)
        try:
            meta = {
                'io.modelcontextprotocol/protocolVersion': '2026-07-28',
                'io.modelcontextprotocol/clientCapabilities': {},
                'io.modelcontextprotocol/clientInfo': {'name': 'bridge-test', 'version': '1.0'},
            }

            def send(request):
                proc.stdin.write(json.dumps(request) + '\n')
                proc.stdin.flush()

            def receive():
                ready, _, _ = select.select([proc.stdout], [], [], 10)
                self.assertTrue(ready, 'timed out waiting for MCP response')
                line = proc.stdout.readline()
                self.assertTrue(line, 'MCP bridge exited before responding')
                return json.loads(line)

            send({'jsonrpc': '2.0', 'id': 'discover', 'method': 'server/discover',
                  'params': {'_meta': meta}})
            discover = receive()['result']
            self.assertEqual(discover['resultType'], 'complete')
            self.assertIn('2026-07-28', discover['supportedVersions'])
            self.assertIn('tools', discover['capabilities'])

            send({'jsonrpc': '2.0', 'id': 'tools', 'method': 'tools/list',
                  'params': {'_meta': meta}})
            tools = receive()['result']['tools']
            names = {tool['name'] for tool in tools}
            self.assertEqual(len(tools), len(asyncio.run(b.mcp.list_tools())))
            self.assertIn('draft_skill_from_run', names)
            self.assertIn('get_bot_status', names)

            proc.stdin.close()
            self.assertEqual(proc.wait(timeout=10), 0)
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=10)
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream is not None:
                    stream.close()
        self.assertEqual(list(self.profiles.iterdir()), [])
        self.assertFalse((self.tmp / '.local').exists())

    # -- syntax/source hygiene ---------------------------------------------------

    def test_compile(self):
        source = Path(b.__file__).read_text()
        compile(source, b.__file__, "exec")


if __name__ == "__main__":
    unittest.main(verbosity=2)


class BotProfileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="hermes-profile-test-"))
        self.home_patch = mock.patch.object(b, "HOME", self.tmp)
        self.home_patch.start()
        self.addCleanup(self.home_patch.stop)
        self.base_patch = mock.patch.object(b, "BASE", self.tmp / "bridge")
        self.base_patch.start()
        self.addCleanup(self.base_patch.stop)
        self.profiles = self.tmp / "profiles"
        self.profiles.mkdir()
        self._saved = (b.PROFILES,)
        os.environ["HERMES_BOT_HUB_TEST"] = "1"
        b.PROFILES = self.profiles

    def tearDown(self):
        b.PROFILES = self._saved[0]
        os.environ.pop("HERMES_BOT_HUB_TEST", None)

    def test_create_read_update_roundtrip(self):
        created = b.create_bot("demo-bot", "Demo Title", description="desc", soul="be helpful", model="m1")
        self.assertTrue(created["created"])
        profile = b.get_bot_profile("demo-bot")
        self.assertEqual(profile["title"], "Demo Title")
        self.assertEqual(profile["description"], "desc")
        self.assertEqual(profile["soul"], "be helpful")
        self.assertEqual(profile["model"], "m1")
        updated = b.update_bot("demo-bot", title="New Title", model="")
        self.assertTrue(updated["updated"])
        self.assertIn("title", updated["applied"])
        self.assertIn("model", updated["applied"])
        reread = b.get_bot_profile("demo-bot")
        self.assertEqual(reread["title"], "New Title")
        self.assertIsNone(reread["model"])

    def test_duplicate_profile_rejected(self):
        b.create_bot("dup", "First")
        with self.assertRaises(b.BridgeError):
            b.create_bot("dup", "Second")

    def test_symlinked_soul_is_rejected(self):
        b.create_bot("safe", "Safe", soul="secret")
        soul = self.profiles / "safe" / "SOUL.md"
        soul.unlink()
        target = self.tmp / "secret.txt"
        target.write_text("TOP SECRET")
        os.symlink(target, soul)
        with self.assertRaises(b.BridgeError):
            b.get_bot_profile("safe")

    def test_scalar_model_configuration_is_preserved(self):
        home = self.profiles / "scalar"
        home.mkdir()
        (home / "profile.yaml").write_text("ui_meta:\n  hermes-bots:\n    title: Scalar\n")
        (home / "config.yaml").write_text("model: legacy-model\nother: keep\n")
        result = b.update_bot("scalar", model="new-model")
        self.assertTrue(result["updated"])
        config = (home / "config.yaml").read_text()
        self.assertIn("other: keep", config)
        self.assertIn("new-model", config)


class BotProfileSecondReviewTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="hermes-profile-review-"))
        self.home_patch = mock.patch.object(b, "HOME", self.tmp)
        self.home_patch.start()
        self.addCleanup(self.home_patch.stop)
        self.base_patch = mock.patch.object(b, "BASE", self.tmp / "bridge")
        self.base_patch.start()
        self.addCleanup(self.base_patch.stop)
        self.profiles = self.tmp / "profiles"
        self.profiles.mkdir()
        self._saved = (b.PROFILES,)
        os.environ["HERMES_BOT_HUB_TEST"] = "1"
        b.PROFILES = self.profiles

    def tearDown(self):
        b.PROFILES = self._saved[0]
        os.environ.pop("HERMES_BOT_HUB_TEST", None)

    def test_model_clear_removes_both_representations(self):
        home = self.profiles / "both"
        home.mkdir()
        (home / "profile.yaml").write_text("ui_meta:\n  hermes-bots:\n    title: Both\n")
        (home / "config.yaml").write_text("model:\n  default: old-default\n  model: old-model\nother: keep\n")
        result = b.update_bot("both", model="")
        self.assertTrue(result["updated"])
        config = (home / "config.yaml").read_text()
        self.assertIn("other: keep", config)
        self.assertNotIn("old-default", config)
        self.assertNotIn("old-model", config)

    def test_malformed_profile_yaml_is_not_replaced(self):
        home = self.profiles / "bad"
        home.mkdir()
        (home / "profile.yaml").write_text("- not a mapping\n")
        (home / "config.yaml").write_text("model: x\n")
        with self.assertRaises(b.BridgeError):
            b.update_bot("bad", description="changed")
        self.assertEqual((home / "profile.yaml").read_text(), "- not a mapping\n")


class BotProfileThirdReviewTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="hermes-profile-third-"))
        self.home_patch = mock.patch.object(b, "HOME", self.tmp)
        self.home_patch.start()
        self.addCleanup(self.home_patch.stop)
        self.base_patch = mock.patch.object(b, "BASE", self.tmp / "bridge")
        self.base_patch.start()
        self.addCleanup(self.base_patch.stop)
        self.profiles = self.tmp / "profiles"
        self.profiles.mkdir()
        self._saved = (b.PROFILES,)
        os.environ["HERMES_BOT_HUB_TEST"] = "1"
        b.PROFILES = self.profiles

    def tearDown(self):
        b.PROFILES = self._saved[0]
        os.environ.pop("HERMES_BOT_HUB_TEST", None)

    def test_combined_four_field_update_succeeds(self):
        b.create_bot("combo", "Old Title", description="old desc", soul="old soul", model="old-model")
        result = b.update_bot("combo", title="New Title", description="new desc", soul="new soul", model="new-model")
        self.assertTrue(result["updated"])
        self.assertEqual(set(result["applied"]), {"title", "description", "soul", "model"})
        profile = b.get_bot_profile("combo")
        self.assertEqual(profile["title"], "New Title")
        self.assertEqual(profile["description"], "new desc")
        self.assertEqual(profile["soul"], "new soul")
        self.assertEqual(profile["model"], "new-model")

    def test_seed_model_false_does_not_inherit_provider_config(self):
        b.create_bot("isolated", "Isolated")
        profile = b.get_bot_profile("isolated")
        self.assertIsNone(profile["model"])
        config = (self.profiles / "isolated" / "config.yaml").read_text()
        self.assertNotIn("base_url", config)
        self.assertNotIn("api_key", config)


class BotProfileFinalAcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="hermes-profile-final-"))
        self.home_patch = mock.patch.object(b, "HOME", self.tmp)
        self.home_patch.start()
        self.addCleanup(self.home_patch.stop)
        self.base_patch = mock.patch.object(b, "BASE", self.tmp / "bridge")
        self.base_patch.start()
        self.addCleanup(self.base_patch.stop)
        self.profiles = self.tmp / "profiles"
        self.profiles.mkdir()
        self._saved = (b.PROFILES,)
        b.PROFILES = self.profiles
        os.environ["HERMES_BOT_HUB_TEST"] = "1"

    def tearDown(self):
        b.PROFILES = self._saved[0]
        os.environ.pop("HERMES_BOT_HUB_TEST", None)

    def test_subprocess_exception_after_publication_is_uncertain(self):
        def fake_run(code, payload, timeout=None):
            if "content" in (payload or {}):
                return {}
            home = self.profiles / payload["name"]
            home.mkdir(exist_ok=True)
            (home / "config.yaml").write_text("{}\n")
            raise b.BridgeError("simulated timeout")
        with mock.patch.object(b, "_run_hermes", side_effect=fake_run):
            result = b.create_bot("uncertain", "Title")
        self.assertIsNone(result["created"])
        self.assertEqual(result["code"], "creation_uncertain")
        self.assertTrue((self.profiles / "uncertain").is_dir())

    def test_structured_duplicate_result_raises_duplicate(self):
        def fake_run(code, payload, timeout=None):
            if "content" in (payload or {}):
                return {}
            return {"ok": False, "error": "race lost", "duplicate": True}
        with mock.patch.object(b, "_run_hermes", side_effect=fake_run):
            with self.assertRaises(b.BridgeError) as ctx:
                b.create_bot("duplicate", "Title")
        self.assertIn("already exists", str(ctx.exception))

    def test_unstructured_failure_after_publication_is_uncertain(self):
        def fake_run(code, payload, timeout=None):
            if "content" in (payload or {}):
                return {}
            home = self.profiles / payload["name"]
            home.mkdir(exist_ok=True)
            (home / "config.yaml").write_text("{}\n")
            return {"ok": False, "error": "partial publication"}
        with mock.patch.object(b, "_run_hermes", side_effect=fake_run):
            result = b.create_bot("uncertain2", "Title")
        self.assertIsNone(result["created"])
        self.assertEqual(result["code"], "creation_uncertain")

    def test_read_conversation_gateway_compacted_and_lineage_dedup(self):
        home = self.profiles / "alpha"
        home.mkdir(parents=True, exist_ok=True)
        (home / "config.yaml").write_text("{}\n")
        (home / ".env").write_text("API_SERVER_KEY=existing-key-0123456789\n")
        dup_msgs = [
            {"id": 1, "session_id": "s-parent", "role": "user", "content": "Hello", "timestamp": "2026-12-28T10:00:00Z"},
            {"id": 2, "session_id": "s-child", "role": "user", "content": "Hello", "timestamp": "2026-12-28T10:00:00Z"},
            {"id": 3, "session_id": "s-child", "role": "assistant", "content": "Hi there", "timestamp": "2026-12-28T10:00:05Z"},
        ]
        with mock.patch.object(b, "_api", new_callable=mock.AsyncMock, return_value={"messages": dup_msgs, "lineage": ["s-parent", "s-child"]}) as api:
            res = asyncio.run(b.read_conversation("alpha", "s-child", include_compacted=True))
        self.assertEqual(res["source"], "gateway")
        self.assertTrue(res["include_compacted"])
        self.assertTrue(res["deduplicated"])
        self.assertEqual(res["count"], 2)
        self.assertIn("include_compacted=true", api.call_args.args[2])

        # Without API key, include_compacted returns unsupported without network
        (home / ".env").unlink()
        with mock.patch.object(b, "_api", side_effect=AssertionError("network called")):
            unsup = asyncio.run(b.read_conversation("alpha", "s-child", include_compacted=True))
        self.assertEqual(unsup["code"], "unsupported")

        # SQLite multi-session lineage deduplicates repeated compression copies
        import sqlite3
        with sqlite3.connect(home / "state.db") as db:
            db.execute("CREATE TABLE sessions (id TEXT PRIMARY KEY, parent_session_id TEXT, end_reason TEXT, source TEXT, model_config TEXT, started_at TEXT, title TEXT, hidden INTEGER, archived INTEGER)")
            db.execute("CREATE TABLE messages (id INTEGER PRIMARY KEY, session_id TEXT, role TEXT, content TEXT, tool_name TEXT, timestamp TEXT, finish_reason TEXT, display_kind TEXT, active INTEGER)")
            db.execute("INSERT INTO sessions VALUES ('s-parent', NULL, 'compression', 'api_server', '{}', '2026-12-28T10:00:00Z', 'T', 0, 0)")
            db.execute("INSERT INTO sessions VALUES ('s-child', 's-parent', NULL, 'api_server', '{}', '2026-12-28T10:00:01Z', 'T', 0, 0)")
            db.execute("INSERT INTO messages VALUES (1, 's-parent', 'user', 'Repeated turn', NULL, '2026-12-28T10:00:00Z', NULL, NULL, 1)")
            db.execute("INSERT INTO messages VALUES (2, 's-child', 'user', 'Repeated turn', NULL, '2026-12-28T10:00:00Z', NULL, NULL, 1)")
            db.execute("INSERT INTO messages VALUES (3, 's-child', 'assistant', 'Fresh reply', NULL, '2026-12-28T10:00:05Z', 'stop', NULL, 1)")
        sql_res = asyncio.run(b.read_conversation("alpha", "s-child"))
        self.assertEqual(sql_res["source"], "sqlite")
        self.assertTrue(sql_res["deduplicated"])
        self.assertEqual(sql_res["count"], 2)

    def test_avatar_ui_meta_and_model_options_validation_and_persistence(self):
        # Reject invalid avatar fields/values
        for bad in (
            "not-a-dict",
            {"unknown_field": "x"},
            {"style": "malicious"},
            {"color": "not a color!"},
            {"label": "<script>alert(1)</script>"},
            {"seed": "https://evil.example/a.png"},
            {"icon": "../etc/passwd"},
        ):
            with self.assertRaises(b.BridgeError):
                b._validate_avatar(bad)
        for bad_re in ("ultra", 123):
            with self.assertRaises(b.BridgeError):
                b._validate_reasoning_effort(bad_re)
        for bad_st in ("turbo", 99):
            with self.assertRaises(b.BridgeError):
                b._validate_service_tier(bad_st)

        # Dry-run create_bot with provider+model policy check, avatar, reasoning_effort, service_tier
        (b.BASE).mkdir(parents=True, exist_ok=True)
        (b.BASE / "policy.json").write_text(json.dumps({
            "allowed_bots": ["alpha", "people-radar"],
            "allowed_tiers": ["read", "operate", "admin"],
            "allowed_models": ["openrouter/*"],
            "bot_creation": {"enabled": True, "allowed_patterns": ["people-*"], "auto_register": True},
        }))
        preview = b.create_bot(
            "people-radar",
            "People Radar",
            description="Public people updates",
            soul="Use public sources only.",
            provider="openrouter",
            model="qwen/qwen3-32b",
            reasoning_effort="medium",
            service_tier="fast",
            avatar={"style": "geometric", "color": "#2563EB", "accent": "#10B981", "seed": "people-radar"},
            dry_run=True,
        )
        self.assertTrue(preview["dry_run"])
        self.assertEqual(preview["provider"], "openrouter")
        self.assertEqual(preview["reasoning_effort"], "medium")
        self.assertEqual(preview["service_tier"], "fast")
        self.assertEqual(preview["avatar"]["style"], "geometric")
        with self.assertRaises(b.BridgeError):
            b.create_bot("people-radar", "People Radar", provider="openai", model="gpt-5", dry_run=True)

        # Verify _apply_ui_meta_avatar + _apply_model_options persistence and get_bot_profile readback
        home = self.profiles / "alpha"
        home.mkdir(parents=True, exist_ok=True)
        (home / "config.yaml").write_text("model:\n  default: m0\n")
        (home / "profile.yaml").write_text("{}\n")
        import yaml as _yaml
        with mock.patch.object(b.wave1, "parse_config", side_effect=lambda txt: _yaml.safe_load(txt) or {}),              mock.patch.object(b, "_yaml_dump", side_effect=lambda data: _yaml.safe_dump(data, sort_keys=False)),              mock.patch.object(b, "_yaml_load", side_effect=lambda p: (_yaml.safe_load(p.read_text()) or {}) if p.exists() else {}):
            av = b._validate_avatar({"style": "blob", "color": "#7C3AED", "label": "PR"})
            b._apply_ui_meta_avatar(home, "alpha", av)
            b._apply_model_options(home, "high", "priority")
            prof = b.get_bot_profile("alpha")
            self.assertEqual(prof["avatar"], av)
            self.assertEqual(prof["reasoning_effort"], "high")
            self.assertEqual(prof["service_tier"], "priority")
            # Clearing avatar & options
            b._apply_ui_meta_avatar(home, "alpha", {})
            b._apply_model_options(home, "", "")
            prof2 = b.get_bot_profile("alpha")
            self.assertIsNone(prof2["avatar"])
            self.assertIsNone(prof2["reasoning_effort"])
            self.assertIsNone(prof2["service_tier"])
