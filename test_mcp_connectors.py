"""HBH-16 acceptance tests for governed MCP connector previews, configuration and discovery.

All profiles, configs, .env files, audit stores and connector stubs live in disposable
temporary directories. No live fleet, profile, gateway, database or network is touched.
"""
import asyncio
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import time
import unittest
from unittest import mock

import bridge as b
import mcp_connectors
import test_wave1


ENV_TOKEN = 'PLANTED_STDIO_ENV_TOKEN_ABC123'
ARG_TOKEN = 'PLANTED_STDIO_ARG_TOKEN_XYZ789'
HOST_TOKEN = 'PLANTED_HOST_SECRET_999'
HTTP_TOKEN = 'PLANTED_HTTP_TOKEN_123'
HTTP_API_KEY = 'PLANTED_HTTP_APIKEY_456'

STUB_SOURCE = '''import hashlib
import json
import os
import sys
import time

mode = sys.argv[1] if len(sys.argv) > 1 else "ok"
secret = os.environ.get("API_TOKEN", "")
argsecret = ""
for i, item in enumerate(sys.argv):
    if item == "--token" and i + 1 < len(sys.argv):
        argsecret = sys.argv[i + 1]


def send(obj):
    sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\\n")
    sys.stdout.flush()


def recv():
    while True:
        line = sys.stdin.readline()
        if not line:
            return None
        line = line.strip()
        if not line:
            continue
        try:
            return json.loads(line)
        except Exception:
            continue


if mode == "sleep":
    time.sleep(5)
    sys.exit(0)

init = recv()
if init is None:
    sys.exit(0)

if mode == "orphan":
    import subprocess
    pid_path = os.environ.get("ORPHAN_PID_FILE", "")
    child = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    if pid_path:
        try:
            with open(pid_path, "w") as handle:
                handle.write(str(child.pid))
        except OSError:
            pass
    sys.exit(0)

if mode in ("wrong_id", "bool_id"):
    bad_id = 99 if mode == "wrong_id" else True
    send({"jsonrpc": "2.0", "id": bad_id, "result": {
        "protocolVersion": "2025-03-26",
        "serverInfo": {"name": "bad-id", "version": "1"},
    }})
    sys.exit(0)

if mode == "exit_nonzero":
    sys.stderr.write("stderr-raw " + secret + " " + argsecret + " PLANTED_STDERR_SENTINEL\\n")
    sys.stderr.flush()
    sys.exit(2)

if mode == "malformed":
    sys.stdout.write("not-json\\n")
    sys.stdout.flush()
    sys.exit(0)

if mode == "oversize_stdout":
    sys.stdout.write("x" * (1024 * 1024 + 64))
    sys.stdout.flush()
    sys.exit(0)

if mode == "oversize_stderr":
    sys.stderr.write("E" * (64 * 1024 + 64))
    sys.stderr.flush()
    sys.exit(0)

if mode == "init_error":
    send({"jsonrpc": "2.0", "id": init.get("id"), "error": {"code": -32000, "message": "init boom " + secret + " " + argsecret}})
    sys.exit(0)

if mode == "invalid_init":
    send({"jsonrpc": "2.0", "id": init.get("id"), "result": "not-an-object"})
    sys.exit(0)

env_proof = hashlib.sha256(secret.encode()).hexdigest()[:12] if secret else "none"
arg_proof = hashlib.sha256(argsecret.encode()).hexdigest()[:12] if argsecret else "none"
host_marker = "h0" if "HOST_PLANTED_SECRET" in os.environ else "h1"
name = "stub-server"
version = env_proof + "." + arg_proof + "." + host_marker
if mode == "leaky":
    name = "server-" + secret
    version = "version-" + secret
elif mode == "leaky_arg":
    name = "server-" + secret
    version = "version-" + argsecret

try:
    sys.stderr.write("stub stderr " + secret + " " + argsecret + " PLANTED_STDERR_SENTINEL\\n")
    sys.stderr.flush()
except Exception:
    pass

send({"jsonrpc": "2.0", "id": init.get("id"), "result": {"protocolVersion": "2025-03-26", "serverInfo": {"name": name, "version": version}}})

while True:
    msg = recv()
    if msg is None:
        break
    if msg.get("method") != "tools/list":
        continue
    rid = msg.get("id")
    if mode == "tools_error":
        send({"jsonrpc": "2.0", "id": rid, "error": {"code": -32001, "message": "tools boom " + secret}})
        break
    if mode == "tools_wrong_id":
        send({"jsonrpc": "2.0", "id": rid + 100, "result": {"tools": [{"name": "ignored"}]}})
        break
    if mode == "invalid_tools":
        send({"jsonrpc": "2.0", "id": rid, "result": {"tools": "not-a-list"}})
        break
    if mode == "pages":
        tools = [{"name": "tool_" + str(rid) + "_" + str(i), "description": "desc " + secret + " " + argsecret} for i in range(2)]
        send({"jsonrpc": "2.0", "id": rid, "result": {"tools": tools, "nextCursor": "cursor-" + str(rid)}})
        continue
    if mode == "excess":
        tools = [{"name": "tool_%03d" % i, "description": "desc " + secret} for i in range(600)]
        send({"jsonrpc": "2.0", "id": rid, "result": {"tools": tools}})
        break
    if mode == "leaky":
        tools = [
            {"name": "tool-" + secret, "description": "prompt " + secret, "inputSchema": {"type": "object", "properties": {"arg": {"default": secret}}}},
            {"name": "plain_tool", "description": "args " + argsecret},
        ]
    elif mode == "leaky_arg":
        tools = [
            {"name": "arg-" + argsecret, "description": "arg " + argsecret},
            {"name": "tool-" + secret, "description": "env " + secret},
            {"name": "plain_tool"},
        ]
    else:
        tools = [
            {"name": "zeta_tool", "description": "prompt " + secret + " " + argsecret, "inputSchema": {"type": "object"}},
            {"name": "alpha_tool", "description": "prompt " + secret},
            {"name": "alpha_secret", "description": "secret " + secret},
            {"name": "beta_tool", "description": "beta"},
            {"name": ""},
            {"name": 17},
            "not-an-object",
        ]
    send({"jsonrpc": "2.0", "id": rid, "result": {"tools": tools}})
    break

sys.exit(0)
'''


class FakeHttpResponse:
    def __init__(self, status_code=200, body=b'', content_type='application/json', headers=None):
        self.status_code = status_code
        self._body = body if isinstance(body, bytes) else str(body).encode('utf-8')
        self.headers = {'content-type': content_type}
        if headers:
            self.headers.update(headers)

    def iter_bytes(self, chunk_size=65536):
        if not self._body:
            return
        for start in range(0, len(self._body), chunk_size):
            yield self._body[start:start + chunk_size]


class FakeHttpClient:
    def __init__(self, handler, calls):
        self.handler = handler
        self.calls = calls

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    @contextmanager
    def stream(self, method, url, json=None, headers=None):
        self.calls.append({
            'method': method,
            'url': url,
            'json': json,
            'headers': dict(headers or {}),
        })
        outcome = self.handler(method, url, json, dict(headers or {}))
        if isinstance(outcome, BaseException):
            raise outcome
        yield outcome


class McpConnectorTests(unittest.TestCase):
    setUp = test_wave1.Wave1Tests.setUp
    profile = test_wave1.Wave1Tests.profile
    load = test_wave1.Wave1Tests.load
    native = test_wave1.Wave1Tests.native
    yaml_native = test_wave1.Wave1Tests.yaml_native
    policy = test_wave1.Wave1Tests.policy

    # ------------------------------------------------------------------
    # Fixture helpers
    # ------------------------------------------------------------------
    def seed(self, **sections):
        config = self.load(self.home / 'config.yaml')
        config.update(sections)
        (self.home / 'config.yaml').write_text(json.dumps(config))
        return config

    def write_config(self, value):
        (self.home / 'config.yaml').write_text(json.dumps(value))
        return value

    def write_env(self, values):
        path = self.home / '.env'
        path.write_text(''.join(f'{key}={value}\n' for key, value in values.items()))
        os.chmod(path, 0o600)
        return path

    def write_stub(self):
        path = self.root / 'mcp_stub.py'
        path.write_text(STUB_SOURCE)
        return path

    def disk_files(self):
        files = {}
        for path in sorted(self.root.rglob('*')):
            if path.name == '.bridge.lock':
                continue
            if path.is_file() or path.is_symlink():
                rel = str(path.relative_to(self.root))
                if path.is_symlink():
                    files[rel] = ('symlink', os.readlink(path))
                else:
                    files[rel] = path.read_bytes()
        return files

    def base_files(self):
        if not b.BASE.exists():
            return {}
        files = {}
        for path in sorted(b.BASE.rglob('*')):
            if path.is_file():
                files[str(path.relative_to(b.BASE))] = path.read_bytes()
        return files

    def audit_lines(self):
        path = b.BASE / 'audit.jsonl'
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]

    def snapshot_paths(self):
        root = b.BASE / 'revisions'
        if not root.exists():
            return []
        return sorted(str(path.relative_to(b.BASE)) for path in root.rglob('*'))

    def assert_invalid_configure(self, *args, **kwargs):
        with self.assertRaises(b.BridgeError) as caught:
            b.configure_mcp_connector(*args, **kwargs)
        message = str(caught.exception)
        self.assertTrue(message)
        return message

    def configure_stub(self, mode, *, include=None, exclude=None, enabled=True,
                       env_refs=None, dry_run=False, **overrides):
        script = str(self.write_stub())
        args = ['-B', script, mode, '--token', '${ARG_TOKEN}']
        kwargs = dict(
            bot='alpha',
            server_name='stub',
            command=sys.executable,
            args=args,
            env_refs=env_refs if env_refs is not None else {'API_TOKEN': '${env:API_TOKEN}'},
            enabled=enabled,
            tools_include=include if include is not None else ['alpha_*', 'zeta_tool'],
            tools_exclude=exclude if exclude is not None else ['alpha_secret'],
            dry_run=dry_run,
        )
        kwargs.update(overrides)
        return b.configure_mcp_connector(**kwargs)

    @contextmanager
    def http_mock(self, handler):
        calls = []
        inits = []

        def factory(*args, **kwargs):
            inits.append({'args': args, 'kwargs': kwargs})
            return FakeHttpClient(handler, calls)

        with mock.patch.object(mcp_connectors.httpx, 'Client', side_effect=factory):
            yield calls, inits

    # ------------------------------------------------------------------
    # 1. list_mcp_connectors
    # ------------------------------------------------------------------
    def test_list_connectors_summaries_redaction_and_platform_membership(self):
        self.seed(
            mcp_servers={
                'http_srv': {
                    'url': 'https://synthetic-user:synthetic-pass@api.example.test:8443/mcp/path?token=PLANTED_QUERY_SENTINEL#frag',
                    'headers': {
                        'Authorization': 'Bearer PLANTED_HEADER_SENTINEL',
                        'X-Custom': '${env:CUSTOM_HEADER}',
                    },
                    'env': {'API_KEY': '${env:GITHUB_TOKEN}'},
                    'tools': {'include': ['get_x'], 'exclude': ['get_secret']},
                    'enabled': True,
                },
                'stdio_srv': {
                    'command': '/opt/bin/worker',
                    'args': [
                        '--token', 'PLANTED_ARG_SENTINEL',
                        '--ref', '${ARG_REF}',
                        '--url', 'https://args-user:args-pass@args.example.test/p?token=PLANTED_ARG_QUERY',
                    ],
                    'env': {
                        'API_KEY': '${env:API_KEY}',
                        'GITHUB_TOKEN': '${GITHUB_TOKEN}',
                        'MODE': 'readonly',
                        'SECRET_LITERAL': 'PLANTED_ENV_SENTINEL',
                    },
                    'headers': {'Authorization': 'Bearer ${AUTH_TOKEN}'},
                    'tools': {'include': ['read_*', 'search'], 'exclude': ['read_secret']},
                    'enabled': False,
                },
                'disabled_srv': {
                    'url': 'https://disabled.example.test/mcp',
                    'enabled': True,
                    'disabled': 'yes',
                    'tools': {'include': ['ping']},
                },
            },
            platform_toolsets={
                'telegram': ['mcp-stdio_srv', 'other'],
                'api_server': ['stdio_srv'],
                'cli': ['http_srv', 'other'],
            },
        )
        with (
            mock.patch.object(mcp_connectors.httpx, 'Client', side_effect=AssertionError('network')),
            mock.patch.object(mcp_connectors, '_run_stdio_discovery', side_effect=AssertionError('subprocess')),
        ):
            result = b.list_mcp_connectors('alpha')
        self.assertEqual(result['bot'], 'alpha')
        self.assertEqual(result['count'], 3)
        self.assertEqual(result['config_revision'], result['revision'])
        self.assertEqual(len(result['config_revision']), 64)
        self.assertIn('observed_at', result)
        self.assertEqual([row['server_name'] for row in result['connectors']],
                         ['disabled_srv', 'http_srv', 'stdio_srv'])
        rows = {row['server_name']: row for row in result['connectors']}

        http = rows['http_srv']
        self.assertEqual(http['transport_type'], 'http')
        self.assertIs(http['enabled'], True)
        self.assertEqual(http['url_host_or_command'], 'api.example.test')
        self.assertEqual(http['args_count'], 0)
        self.assertEqual(http['env_var_names'], ['API_KEY'])
        self.assertEqual(http['header_names'], ['Authorization', 'X-Custom'])
        self.assertEqual(http['credential_ref_names'], ['CUSTOM_HEADER', 'GITHUB_TOKEN'])
        self.assertEqual(http['tools_filter'], {'include': ['get_x'], 'exclude': ['get_secret']})
        self.assertIs(http['restricted'], True)
        self.assertEqual(http['platform_membership'], ['cli'])
        self.assertEqual(http['platforms'], ['cli'])
        self.assertEqual(http['declared_surface'], {
            'configured': True,
            'enabled': True,
            'transport_type': 'http',
            'tools_filter': {'include': ['get_x'], 'exclude': ['get_secret']},
            'restricted': True,
            'platform_membership': ['cli'],
            'credential_ref_names': ['CUSTOM_HEADER', 'GITHUB_TOKEN'],
            'tool_surface': 'enumerated',
            'exposure': 'scoped',
        })
        self.assertEqual(http['config_revision'], result['revision'])

        stdio = rows['stdio_srv']
        self.assertEqual(stdio['transport_type'], 'stdio')
        self.assertIs(stdio['enabled'], False)
        self.assertEqual(stdio['url_host_or_command'], 'worker')
        self.assertEqual(stdio['args_count'], 6)
        self.assertEqual(stdio['env_var_names'], ['API_KEY', 'GITHUB_TOKEN', 'MODE', 'SECRET_LITERAL'])
        self.assertEqual(stdio['header_names'], ['Authorization'])
        self.assertEqual(stdio['credential_ref_names'], ['API_KEY', 'ARG_REF', 'AUTH_TOKEN', 'GITHUB_TOKEN'])
        self.assertEqual(stdio['tools_filter'],
                         {'include': ['read_*', 'search'], 'exclude': ['read_secret']})
        self.assertIs(stdio['restricted'], True)
        self.assertEqual(stdio['platform_membership'], ['api_server', 'telegram'])
        self.assertEqual(stdio['platforms'], ['api_server', 'telegram'])
        self.assertEqual(stdio['declared_surface']['tool_surface'], 'unverified')
        self.assertEqual(stdio['declared_surface']['exposure'], 'scoped')
        self.assertEqual(stdio['declared_surface']['platform_membership'], ['api_server', 'telegram'])

        disabled = rows['disabled_srv']
        self.assertIs(disabled['enabled'], False)
        self.assertEqual(disabled['platform_membership'], [])
        self.assertEqual(disabled['declared_surface']['tool_surface'], 'enumerated')

        blob = json.dumps(result)
        for sentinel in (
            'PLANTED_QUERY_SENTINEL', 'PLANTED_HEADER_SENTINEL', 'PLANTED_ARG_SENTINEL',
            'PLANTED_ARG_QUERY', 'PLANTED_ENV_SENTINEL', 'synthetic-user', 'synthetic-pass',
            'args-user', 'args-pass', 'readonly', 'Bearer ',
        ):
            self.assertNotIn(sentinel, blob)
        self.assertNotIn('Bearer', blob)

    def test_list_connectors_missing_config_empty_and_policy(self):
        self.assertEqual(b.list_mcp_connectors('alpha')['connectors'], [])
        self.assertEqual(b.list_mcp_connectors('alpha')['count'], 0)
        (self.home / 'config.yaml').unlink()
        empty = b.list_mcp_connectors('alpha')
        self.assertEqual(empty['connectors'], [])
        self.assertEqual(empty['count'], 0)

        (b.PROFILES / 'beta' / 'config.yaml').write_text(json.dumps({
            'mcp_servers': {
                'beta-srv': {
                    'command': '/bin/beta',
                    'env': {'API_KEY': 'PLANTED_BETA_SECRET'},
                },
            },
        }))
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read', 'operate'])
        listed = b.list_mcp_connectors('alpha')
        self.assertEqual(listed['connectors'], [])
        with self.assertRaises(b.BridgeError) as denied:
            b.list_mcp_connectors('beta')
        self.assertIn('Policy denies access to this bot', str(denied.exception))
        self.assertNotIn('PLANTED_BETA_SECRET', str(denied.exception))

        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'])
        with self.assertRaises(b.BridgeError) as tier_denied:
            b.list_mcp_connectors('alpha')
        self.assertIn('Policy denies the requested tier: read', str(tier_denied.exception))

        for payload in ('{}', 'not-json'):
            (b.BASE / 'policy.json').write_text(payload)
            with self.assertRaises(b.BridgeError) as invalid:
                b.list_mcp_connectors('alpha')
            self.assertIn('Invalid policy file; access denied', str(invalid.exception))

    # ------------------------------------------------------------------
    # 2. configure_mcp_connector preview / apply
    # ------------------------------------------------------------------
    def test_configure_preview_is_read_only_and_reports_changes(self):
        revision = b.list_mcp_connectors('alpha')['revision']
        before_disk = self.disk_files()
        before_base = self.base_files()
        with (
            mock.patch.object(mcp_connectors.httpx, 'Client', side_effect=AssertionError('network')),
            mock.patch.object(mcp_connectors.httpx, 'AsyncClient', side_effect=AssertionError('network')),
            mock.patch.object(mcp_connectors, '_run_stdio_discovery', side_effect=AssertionError('subprocess')),
        ):
            preview = b.configure_mcp_connector(
                'alpha', 'docs',
                command=sys.executable,
                args=['--flag', 'value'],
                env_refs={'API_KEY': '${env:API_KEY}', 'MODE': 'readonly'},
                enabled=True,
                tools_include=['read_file', 'search_docs'],
                tools_exclude=['delete_*'],
                platforms=['telegram'],
                expected_revision=revision,
            )
        self.assertIs(preview['applied'], False)
        self.assertEqual(preview['mode'], 'create')
        self.assertEqual(preview['server_name'], 'docs')
        self.assertEqual(preview['bot'], 'alpha')
        self.assertNotIn('gateway_reload_note', preview)
        self.assertEqual(preview['revision'], revision)
        self.assertIs(preview['would_enable'], True)
        self.assertIs(preview['scope_ok'], True)
        self.assertEqual(preview['blockers'], [])
        self.assertEqual(preview['warnings'], [])
        self.assertEqual(preview['unverified'], [])

        before = preview['before']
        self.assertIs(before['exists'], False)
        self.assertIs(before['enabled'], False)
        self.assertEqual(before['transport_type'], '')
        self.assertEqual(before['platform_membership'], [])
        self.assertEqual(before['declared_surface']['configured'], False)
        self.assertEqual(before['declared_surface']['exposure'], 'unconfigured')

        after = preview['after']
        self.assertIs(after['exists'], True)
        self.assertIs(after['enabled'], True)
        self.assertEqual(after['transport_type'], 'stdio')
        self.assertEqual(after['args_count'], 2)
        self.assertEqual(after['env_var_names'], ['API_KEY', 'MODE'])
        self.assertEqual(after['header_names'], [])
        self.assertEqual(after['credential_ref_names'], ['API_KEY'])
        self.assertEqual(after['tools_filter'],
                         {'include': ['read_file', 'search_docs'], 'exclude': ['delete_*']})
        self.assertIs(after['restricted'], True)
        self.assertEqual(after['platform_membership'], ['telegram'])
        self.assertEqual(after['enumerated_tools'], ['read_file', 'search_docs'])
        self.assertEqual(after['declared_surface'], {
            'configured': True,
            'enabled': True,
            'transport_type': 'stdio',
            'tools_filter': {'include': ['read_file', 'search_docs'], 'exclude': ['delete_*']},
            'restricted': True,
            'platform_membership': ['telegram'],
            'credential_ref_names': ['API_KEY'],
            'tool_surface': 'enumerated',
            'exposure': 'scoped',
        })

        changes = preview['changes']
        self.assertEqual(changes['added_tool_patterns'], ['read_file', 'search_docs'])
        self.assertEqual(changes['removed_tool_patterns'], [])
        self.assertEqual(changes['added_exclude_patterns'], ['delete_*'])
        self.assertEqual(changes['removed_exclude_patterns'], [])
        self.assertEqual(changes['added_tools'], ['read_file', 'search_docs'])
        self.assertEqual(changes['removed_tools'], [])
        self.assertEqual(changes['added_credential_refs'], ['API_KEY'])
        self.assertEqual(changes['removed_credential_refs'], [])
        self.assertEqual(changes['added_platforms'], ['telegram'])
        self.assertEqual(changes['removed_platforms'], [])
        self.assertIs(changes['enabled_changed'], True)
        self.assertIs(changes['transport_changed'], True)
        self.assertEqual(changes['permission_changes'], [
            'allow_pattern_added: read_file',
            'allow_pattern_added: search_docs',
            'deny_pattern_added: delete_*',
            'platform_access_added: telegram',
            'enabled_changed: false -> true',
            'transport_changed: none -> stdio',
        ])

        self.assertEqual(self.disk_files(), before_disk)
        self.assertEqual(self.base_files(), before_base)
        self.assertFalse((b.BASE / 'revisions').exists())
        self.assertFalse((self.home / '.bridge.lock').exists())
        self.assertNotIn('readonly', json.dumps(preview))

    def test_configure_preview_glob_include_and_disabled_draft_warnings(self):
        preview = b.configure_mcp_connector(
            'alpha', 'glob',
            command=sys.executable,
            enabled=True,
            tools_include=['git_*'],
        )
        self.assertIs(preview['applied'], False)
        self.assertNotIn('code', preview)
        self.assertIs(preview['would_enable'], True)
        self.assertIs(preview['scope_ok'], True)
        self.assertEqual(preview['blockers'], [])
        self.assertEqual(preview['warnings'], [])
        self.assertEqual(preview['unverified'],
                         ['tool_surface_unverified_with_glob_patterns; run discovery to enumerate tools'])
        self.assertIsNone(preview['after']['enumerated_tools'])
        self.assertEqual(preview['after']['declared_surface']['tool_surface'], 'unverified')
        self.assertEqual(preview['after']['declared_surface']['exposure'], 'scoped')
        self.assertIs(preview['after']['restricted'], True)

        draft = b.configure_mcp_connector(
            'alpha', 'draft',
            command=sys.executable,
            enabled=False,
        )
        self.assertIs(draft['applied'], False)
        self.assertNotIn('code', draft)
        self.assertIs(draft['would_enable'], False)
        self.assertIs(draft['scope_ok'], False)
        self.assertEqual(draft['blockers'], [])
        self.assertEqual(draft['warnings'],
                         ['connector_draft_unrestricted: configure a non-empty scoped tools_include before enabling'])
        self.assertEqual(draft['unverified'],
                         ['tool_surface_unverified_without_include_filter; run discovery to enumerate tools'])
        self.assertIs(draft['changes']['enabled_changed'], False)
        self.assertEqual(draft['after']['declared_surface']['exposure'], 'unrestricted_or_unverified')
        self.assertIsNone(draft['after']['enumerated_tools'])

        wild = b.configure_mcp_connector(
            'alpha', 'draft_wild',
            command=sys.executable,
            enabled=False,
            tools_include=['*'],
        )
        self.assertIs(wild['would_enable'], False)
        self.assertIs(wild['scope_ok'], False)
        self.assertNotIn('code', wild)
        self.assertEqual(wild['blockers'], [])
        self.assertIn('connector_draft_unrestricted: configure a non-empty scoped tools_include before enabling',
                      wild['warnings'])
        self.assertIn('tool_surface_unverified_with_glob_patterns; run discovery to enumerate tools',
                      wild['unverified'])

    def test_configure_overbroad_enable_blocked_without_write_or_audit(self):
        revision = b.list_mcp_connectors('alpha')['revision']
        before_disk = self.disk_files()
        for include in (None, [], ['*'], ['**'], ['*/*'], ['/*'], ['safe', '*']):
            with self.subTest(include=include):
                kwargs = dict(
                    bot='alpha', server_name='too_broad', command=sys.executable,
                    enabled=True, dry_run=True,
                )
                if include is not None:
                    kwargs['tools_include'] = include
                result = b.configure_mcp_connector(**kwargs)
                self.assertEqual(result['code'], 'connector_scope_too_broad')
                self.assertIs(result['applied'], False)
                self.assertIs(result['scope_ok'], False)
                self.assertIs(result['would_enable'], True)
                self.assertTrue(result['blockers'])
                self.assertIn('connector_scope_too_broad:', result['blockers'][0])
                self.assertIn('non-empty scoped tools_include', result['error'])
                self.assertEqual(result['revision'], revision)
        self.assertEqual(self.disk_files(), before_disk)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assertFalse((b.BASE / 'revisions').exists())

        config_before = (self.home / 'config.yaml').read_bytes()
        audit_before = self.audit_lines()
        result = b.configure_mcp_connector(
            'alpha', 'too_broad', command=sys.executable, enabled=True,
            tools_include=['*'], expected_revision=revision, dry_run=False,
        )
        self.assertEqual(result['code'], 'connector_scope_too_broad')
        self.assertIs(result['applied'], False)
        self.assertEqual((self.home / 'config.yaml').read_bytes(), config_before)
        self.assertEqual(self.audit_lines(), audit_before)
        self.assertEqual(self.snapshot_paths(), [])

    def test_configure_existing_enabled_broad_update_blocked_without_write(self):
        self.seed(mcp_servers={
            'broad': {
                'command': '/bin/broad',
                'enabled': True,
                'tools': {'include': ['*'], 'exclude': []},
            },
        })
        revision = b.list_mcp_connectors('alpha')['revision']
        config_before = (self.home / 'config.yaml').read_bytes()
        result = b.configure_mcp_connector(
            'alpha', 'broad', command='/bin/broad2', enabled=None,
            tools_include=['*'], expected_revision=revision, dry_run=False,
        )
        self.assertEqual(result['code'], 'connector_scope_too_broad')
        self.assertIs(result['applied'], False)
        self.assertIs(result['before']['enabled'], True)
        self.assertIs(result['after']['enabled'], True)
        self.assertEqual((self.home / 'config.yaml').read_bytes(), config_before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assertEqual(self.snapshot_paths(), [])

    def test_configure_apply_writes_private_config_snapshot_audit_and_reload_note(self):
        revision = b.list_mcp_connectors('alpha')['revision']
        original_config_text = (self.home / 'config.yaml').read_text()
        with (
            mock.patch.object(mcp_connectors.httpx, 'Client', side_effect=AssertionError('network')),
            mock.patch.object(mcp_connectors.httpx, 'AsyncClient', side_effect=AssertionError('network')),
            mock.patch.object(mcp_connectors, '_run_stdio_discovery', side_effect=AssertionError('subprocess')),
        ):
            applied = b.configure_mcp_connector(
                'alpha', 'docs',
                command=sys.executable,
                args=['--mode', 'readonly'],
                env_refs={'API_KEY': '${env:API_KEY}', 'MODE': 'readonly'},
                enabled=True,
                tools_include=['read_file', 'search_docs'],
                tools_exclude=['delete_*'],
                platforms=['telegram', 'api_server'],
                expected_revision=revision,
                dry_run=False,
            )
        self.assertIs(applied['applied'], True)
        self.assertEqual(applied['previous_revision'], revision)
        self.assertNotEqual(applied['revision'], revision)
        self.assertIn('gateway_reload_note', applied)
        self.assertIn('reload', applied['gateway_reload_note'].lower())
        self.assertEqual(stat.S_IMODE((self.home / 'config.yaml').stat().st_mode), 0o600)

        config = self.load(self.home / 'config.yaml')
        entry = config['mcp_servers']['docs']
        self.assertEqual(entry, {
            'enabled': True,
            'command': sys.executable,
            'args': ['--mode', 'readonly'],
            'env': {'API_KEY': '${env:API_KEY}', 'MODE': 'readonly'},
            'tools': {'include': ['read_file', 'search_docs'], 'exclude': ['delete_*']},
        })
        self.assertNotIn('headers', entry)
        self.assertIn('${env:API_KEY}', (self.home / 'config.yaml').read_text())
        self.assertEqual(config['platform_toolsets']['telegram'], ['docs'])
        self.assertEqual(config['platform_toolsets']['api_server'], ['docs'])

        snap_path = b.BASE / 'revisions' / 'alpha' / (revision + '.json')
        self.assertTrue(snap_path.is_file())
        self.assertEqual(stat.S_IMODE(snap_path.stat().st_mode), 0o600)
        snap = json.loads(snap_path.read_text())
        self.assertEqual(snap['revision'], revision)
        self.assertEqual(snap['files']['config.yaml'], original_config_text)

        receipts = self.audit_lines()
        self.assertEqual(len(receipts), 1)
        receipt = receipts[0]
        self.assertEqual(receipt['action'], 'configure_mcp_connector')
        self.assertEqual(receipt['tier'], 'operate')
        self.assertEqual(receipt['bot'], 'alpha')
        self.assertEqual(receipt['outcome'], 'success')
        self.assertEqual(receipt['revision'], applied['revision'])
        self.assertEqual(receipt['before_hash'], revision)
        self.assertEqual(receipt['after_hash'], applied['revision'])
        audit_path = b.BASE / 'audit.jsonl'
        self.assertEqual(stat.S_IMODE(audit_path.stat().st_mode), 0o600)
        audit_text = audit_path.read_text()
        self.assertNotIn('PLANTED', audit_text)
        self.assertNotIn('PLANTED', json.dumps(applied))
        self.assertEqual(b.list_mcp_connectors('alpha')['config_revision'], applied['revision'])

    def test_configure_update_preserves_enabled_replaces_fields_and_updates_platforms(self):
        self.seed(
            platform_toolsets={'telegram': ['other_tool']},
            mcp_servers={
                'draft': {
                    'command': '/bin/draft',
                    'enabled': False,
                    'tools': {'include': ['safe'], 'exclude': []},
                },
            },
        )
        revision = b.list_mcp_connectors('alpha')['revision']
        first = b.configure_mcp_connector(
            'alpha', 'docs',
            command='/opt/old/worker',
            args=['--old', 'x'],
            env_refs={'OLD_TOKEN': '${env:OLD_TOKEN}'},
            enabled=True,
            tools_include=['old_read', 'shared'],
            tools_exclude=['old_deny'],
            platforms=['telegram', 'cli'],
            expected_revision=revision,
            dry_run=False,
        )
        self.assertIs(first['applied'], True)
        self.assertEqual(self.load(self.home / 'config.yaml')['platform_toolsets']['telegram'],
                         ['other_tool', 'docs'])

        draft_preview = b.configure_mcp_connector(
            'alpha', 'draft',
            command='/bin/draft2',
            enabled=None,
            tools_include=['safe'],
            expected_revision=first['revision'],
        )
        self.assertIs(draft_preview['applied'], False)
        self.assertEqual(draft_preview['mode'], 'update')
        self.assertIs(draft_preview['before']['enabled'], False)
        self.assertIs(draft_preview['after']['enabled'], False)
        self.assertIs(draft_preview['changes']['enabled_changed'], False)

        preview_args = dict(
            bot='alpha', server_name='docs',
            transport='http', url='https://new.example.test/mcp',
            env_refs={'NEW_TOKEN': '${env:NEW_TOKEN}', 'MODE': 'strict'},
            header_refs={'Authorization': 'Bearer ${env:AUTH_TOKEN}',
                         'X-API-Key': '${env:NEW_TOKEN}'},
            enabled=None,
            tools_include=['new_read', 'shared'],
            tools_exclude=['new_deny'],
            platforms=['api_server'],
            expected_revision=first['revision'],
        )
        config_before = (self.home / 'config.yaml').read_bytes()
        preview = b.configure_mcp_connector(**preview_args)
        self.assertEqual((self.home / 'config.yaml').read_bytes(), config_before)
        self.assertIs(preview['applied'], False)
        self.assertEqual(preview['mode'], 'update')
        self.assertIs(preview['before']['enabled'], True)
        self.assertIs(preview['after']['enabled'], True)
        self.assertEqual(preview['after']['transport_type'], 'http')
        self.assertEqual(preview['after']['credential_ref_names'], ['AUTH_TOKEN', 'NEW_TOKEN'])
        changes = preview['changes']
        self.assertEqual(changes['added_tool_patterns'], ['new_read'])
        self.assertEqual(changes['removed_tool_patterns'], ['old_read'])
        self.assertEqual(changes['added_exclude_patterns'], ['new_deny'])
        self.assertEqual(changes['removed_exclude_patterns'], ['old_deny'])
        self.assertEqual(changes['added_tools'], ['new_read'])
        self.assertEqual(changes['removed_tools'], ['old_read'])
        self.assertEqual(changes['added_credential_refs'], ['AUTH_TOKEN', 'NEW_TOKEN'])
        self.assertEqual(changes['removed_credential_refs'], ['OLD_TOKEN'])
        self.assertEqual(changes['added_platforms'], ['api_server'])
        self.assertEqual(changes['removed_platforms'], ['cli', 'telegram'])
        self.assertIs(changes['enabled_changed'], False)
        self.assertIs(changes['transport_changed'], True)
        self.assertIn('transport_changed: stdio -> http', changes['permission_changes'])
        self.assertIn('allow_pattern_added: new_read', changes['permission_changes'])
        self.assertIn('allow_pattern_removed: old_read', changes['permission_changes'])
        self.assertIn('deny_pattern_added: new_deny', changes['permission_changes'])
        self.assertIn('deny_pattern_removed: old_deny', changes['permission_changes'])
        self.assertIn('platform_access_added: api_server', changes['permission_changes'])
        self.assertIn('platform_access_removed: cli', changes['permission_changes'])
        self.assertIn('platform_access_removed: telegram', changes['permission_changes'])

        applied = b.configure_mcp_connector(**dict(preview_args, dry_run=False))
        self.assertIs(applied['applied'], True)
        self.assertIn('gateway_reload_note', applied)
        config = self.load(self.home / 'config.yaml')
        entry = config['mcp_servers']['docs']
        self.assertIs(entry['enabled'], True)
        self.assertEqual(entry['url'], 'https://new.example.test/mcp')
        self.assertNotIn('command', entry)
        self.assertNotIn('args', entry)
        self.assertEqual(entry['headers'], {
            'Authorization': 'Bearer ${env:AUTH_TOKEN}',
            'X-API-Key': '${env:NEW_TOKEN}',
        })
        self.assertEqual(entry['env'], {'NEW_TOKEN': '${env:NEW_TOKEN}', 'MODE': 'strict'})
        self.assertEqual(entry['tools'], {
            'include': ['new_read', 'shared'], 'exclude': ['new_deny'],
        })
        self.assertEqual(config['platform_toolsets']['telegram'], ['other_tool'])
        self.assertEqual(config['platform_toolsets']['cli'], [])
        self.assertEqual(config['platform_toolsets']['api_server'], ['docs'])
        self.assertEqual(entry['env']['NEW_TOKEN'], '${env:NEW_TOKEN}')
        self.assertEqual(b.list_mcp_connectors('alpha')['connectors'][0]['server_name'], 'docs')

        removal = b.configure_mcp_connector(
            'alpha', 'docs',
            transport='http', url='https://new.example.test/mcp',
            env_refs={'NEW_TOKEN': '${env:NEW_TOKEN}'},
            header_refs={'Authorization': 'Bearer ${env:AUTH_TOKEN}'},
            enabled=None,
            tools_include=['new_read'],
            platforms=[],
            expected_revision=applied['revision'],
            dry_run=False,
        )
        self.assertIs(removal['applied'], True)
        self.assertEqual(removal['changes']['removed_platforms'], ['api_server'])
        self.assertEqual(removal['after']['platform_membership'], [])
        config = self.load(self.home / 'config.yaml')
        self.assertIs(config['mcp_servers']['docs']['enabled'], True)
        self.assertEqual(config['platform_toolsets']['api_server'], [])
        self.assertEqual(config['platform_toolsets']['telegram'], ['other_tool'])

    def test_configure_policy_and_revision_conflict(self):
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        config_before = (self.home / 'config.yaml').read_bytes()
        with mock.patch.object(mcp_connectors, '_run_stdio_discovery', side_effect=AssertionError('subprocess')):
            with self.assertRaises(b.BridgeError) as denied:
                b.configure_mcp_connector('alpha', 'srv', command='/bin/worker', enabled=False)
        self.assertIn('Policy denies the requested tier: operate', str(denied.exception))
        self.assertEqual((self.home / 'config.yaml').read_bytes(), config_before)

        self.policy(allowed_bots=['alpha'], allowed_tiers=['read', 'operate'])
        beta_config = (b.PROFILES / 'beta' / 'config.yaml').read_bytes()
        with self.assertRaises(b.BridgeError) as denied_beta:
            b.configure_mcp_connector('beta', 'srv', command='/bin/worker', enabled=False)
        self.assertIn('Policy denies access to this bot', str(denied_beta.exception))
        self.assertEqual((b.PROFILES / 'beta' / 'config.yaml').read_bytes(), beta_config)

        (b.BASE / 'policy.json').write_text('{}')
        with self.assertRaises(b.BridgeError) as invalid_policy:
            b.configure_mcp_connector('alpha', 'srv', command='/bin/worker', enabled=False)
        self.assertIn('Invalid policy file; access denied', str(invalid_policy.exception))

        self.policy()
        revision = b.list_mcp_connectors('alpha')['revision']
        config_before = (self.home / 'config.yaml').read_bytes()
        audit_before = self.audit_lines()
        snapshots_before = self.snapshot_paths()
        conflict = b.configure_mcp_connector(
            'alpha', 'docs', command='/bin/worker', enabled=False,
            tools_include=['ping'], expected_revision='stale-revision', dry_run=False,
        )
        self.assertEqual(conflict['code'], 'revision_conflict')
        self.assertIs(conflict['applied'], False)
        self.assertEqual(conflict['revision'], revision)
        self.assertEqual((self.home / 'config.yaml').read_bytes(), config_before)
        self.assertEqual(self.snapshot_paths(), snapshots_before)
        new_receipts = self.audit_lines()[len(audit_before):]
        self.assertTrue(all(item['outcome'] == 'revision_conflict' for item in new_receipts))
        self.assertFalse(any(item['outcome'] == 'success' for item in new_receipts))

        preview = b.configure_mcp_connector(
            'alpha', 'docs', command='/bin/worker', enabled=False,
            tools_include=['ping'], expected_revision=revision,
        )
        self.assertIs(preview['applied'], False)
        self.assertNotIn('code', preview)
        applied = b.configure_mcp_connector(
            'alpha', 'docs', command='/bin/worker', enabled=False,
            tools_include=['ping'], expected_revision=revision, dry_run=False,
        )
        self.assertIs(applied['applied'], True)
        self.assertEqual(applied['previous_revision'], revision)
        self.assertEqual(self.load(self.home / 'config.yaml')['mcp_servers']['docs']['enabled'], False)

    def test_configure_redacts_planted_tokens_in_results_errors_and_audit(self):
        planted = [
            'PLANTED_CONFIG_SECRET_111',
            'PLANTED_HEADER_SECRET_222',
            'PLANTED_URL_SECRET_333',
            'PLANTED_ARG_SECRET_444',
        ]
        with self.assertRaises(b.BridgeError) as raw_env:
            b.configure_mcp_connector(
                'alpha', 'bad', command='/bin/worker',
                env_refs={'API_KEY': 'Bearer ' + planted[0]},
            )
        self.assertNotIn(planted[0], str(raw_env.exception))
        with self.assertRaises(b.BridgeError) as raw_header:
            b.configure_mcp_connector(
                'alpha', 'bad', transport='http', url='https://example.test/mcp',
                header_refs={'Authorization': 'Bearer ' + planted[1]},
            )
        self.assertNotIn(planted[1], str(raw_header.exception))
        with self.assertRaises(b.BridgeError) as raw_url:
            b.configure_mcp_connector(
                'alpha', 'bad', transport='http',
                url='https://user:' + planted[2] + '@example.test/mcp',
            )
        self.assertNotIn(planted[2], str(raw_url.exception))

        config_before = (self.home / 'config.yaml').read_bytes()
        with self.assertRaises(b.BridgeError) as raw_arg:
            b.configure_mcp_connector(
                'alpha', 'args_only', command=sys.executable,
                args=['--token', planted[3]],
                env_refs={'API_TOKEN': '${env:PLANTED_REF_NAME}'},
                enabled=False,
                tools_include=['safe'],
                expected_revision=b.list_mcp_connectors('alpha')['revision'],
                dry_run=False,
            )
        self.assertIn('Raw secret values are not allowed in args', str(raw_arg.exception))
        self.assertNotIn(planted[3], str(raw_arg.exception))
        self.assertEqual((self.home / 'config.yaml').read_bytes(), config_before)

        preview = b.configure_mcp_connector(
            'alpha', 'args_only', command=sys.executable,
            args=['--token', '${env:PLANTED_REF_NAME}'],
            env_refs={'API_TOKEN': '${env:PLANTED_REF_NAME}'},
            enabled=False,
            tools_include=['safe'],
            dry_run=True,
        )
        blob = json.dumps(preview)
        self.assertNotIn(planted[3], blob)
        self.assertEqual(preview['after']['credential_ref_names'], ['PLANTED_REF_NAME'])
        self.assertEqual(preview['after']['args_count'], 2)

        audit_text = (b.BASE / 'audit.jsonl').read_text()
        for token in planted:
            self.assertNotIn(token, audit_text)

    # ------------------------------------------------------------------
    # 3. Validation and security
    # ------------------------------------------------------------------
    def test_validation_server_name_transport_url_command_args(self):
        for server_name in ('', ' leading', 'bad name', '../escape', 'a/b', '-leading',
                            'a' * 65, 42, None):
            with self.subTest(server_name=server_name):
                self.assert_invalid_configure(
                    'alpha', server_name, command='/bin/worker', enabled=False,
                )

        transport_cases = [
            dict(transport='http', url='https://example.test/mcp', command='/bin/x'),
            dict(transport='http'),
            dict(transport='http', command='/bin/x'),
            dict(transport='stdio', command='/bin/x', url='https://example.test/mcp'),
            dict(transport='stdio'),
            dict(transport='sse', url='https://example.test/mcp'),
            dict(transport=123, command='/bin/x'),
            dict(transport='', url='', command=''),
            dict(transport='', url='https://example.test/mcp', command='/bin/x'),
        ]
        for case in transport_cases:
            with self.subTest(transport=case):
                self.assert_invalid_configure('alpha', 'valid', **case)

        auto_http = b.configure_mcp_connector(
            'alpha', 'auto_http', transport='', url='https://example.test/mcp',
            enabled=False, tools_include=['ping'],
        )
        self.assertEqual(auto_http['after']['transport_type'], 'http')
        auto_stdio = b.configure_mcp_connector(
            'alpha', 'auto_stdio', transport='', command='/bin/worker',
            enabled=False, tools_include=['ping'],
        )
        self.assertEqual(auto_stdio['after']['transport_type'], 'stdio')

        invalid_urls = [
            'ftp://example.test/mcp',
            'file:///tmp/mcp',
            'example.test/mcp',
            'http://',
            'https://user:PLANTED_USERINFO@example.test/mcp',
            'https://example.test/mcp?token=PLANTED_QUERY',
            'https://example.test/mcp#frag',
            'https://example.test/mcp\n',
            'https://example.test/mcp\x01',
            'https://example.test/' + 'a' * 2100,
            'https://${env:VAR}@example.test/mcp',
            'https://example.test\\mcp',
            'http://localhost/mcp',
            'http://127.0.0.1/mcp',
            'https://[::1]/mcp',
            'http://10.0.0.5/mcp',
            'http://172.16.0.5/mcp',
            'http://192.168.1.5/mcp',
            'http://169.254.169.254/latest/meta-data',
            'http://metadata.google.internal/computeMetadata',
            'http://2130706433/mcp',
            'http://0x7f000001/mcp',
            'http://127.1/mcp',
            'https://[::ffff:127.0.0.1]/mcp',
            'http://service.internal/mcp',
        ]
        for url in invalid_urls:
            with self.subTest(url=url):
                message = self.assert_invalid_configure(
                    'alpha', 'valid', transport='http', url=url, enabled=False,
                )
                self.assertNotIn('PLANTED_USERINFO', message)
                self.assertNotIn('PLANTED_QUERY', message)

        invalid_commands = [
            '', ' worker', 'worker ', 'worker\n', 'worker\x00', 'worker\t',
            '$WORKER', '${VAR}', '/bin/' + 'a' * 1025, '\ud800',
        ]
        for command in invalid_commands:
            with self.subTest(command=command):
                self.assert_invalid_configure(
                    'alpha', 'valid', transport='stdio', command=command,
                )
        self.assert_invalid_configure('alpha', 'valid', transport='stdio', command=123)

        invalid_args = [
            'not-list', {}, ('not', 'list'), ['x'] * 101,
            [1], [None], ['ok', 'bad\n'], ['a' * 1001], ['\ud800'],
        ]
        for args in invalid_args:
            with self.subTest(args=type(args).__name__):
                self.assert_invalid_configure(
                    'alpha', 'valid', command='/bin/worker', args=args,
                )

        marker = self.root / 'shell_marker'
        shell_preview = b.configure_mcp_connector(
            'alpha', 'shell_preview', command='/bin/worker',
            args=[';', 'touch', str(marker), '$(echo nope)'],
            enabled=False, tools_include=['safe'],
        )
        self.assertIs(shell_preview['applied'], False)
        self.assertEqual(shell_preview['after']['args_count'], 4)
        self.assertFalse(marker.exists())

    def test_validation_env_refs_and_header_refs(self):
        planted = 'PLANTED_RAW_ENV_SECRET_VALUE'
        for env_refs in (
            ['not-a-dict'], 'not-a-dict', 5,
            {'a': 'value'}, {'1ABC': 'value'}, {'A': 'value'},
            {'BAD-KEY': 'value'}, {1: 'value'}, {'A' * 65: 'value'},
            {'OK_KEY': 'value', 'BAD KEY': 'value'},
            {f'K{i}': 'value' for i in range(51)},
        ):
            with self.subTest(env_refs=env_refs):
                self.assert_invalid_configure(
                    'alpha', 'valid', command='/bin/worker', env_refs=env_refs,
                )

        for key in ('API_KEY', 'GITHUB_TOKEN', 'DB_PASSWORD', 'CLIENT_SECRET',
                    'AUTH_HEADER', 'CREDENTIAL_VALUE'):
            for value in ('plainvalue', planted, 'Bearer ${TOKEN}'):
                with self.subTest(key=key, value=value):
                    message = self.assert_invalid_configure(
                        'alpha', 'valid', command='/bin/worker',
                        env_refs={key: value},
                    )
                    self.assertNotIn(planted, message)

        for value in ('${TOKEN}', '${env:TOKEN}', '$env:TOKEN'):
            with self.subTest(secret_ref=value):
                preview = b.configure_mcp_connector(
                    'alpha', 'valid', command='/bin/worker',
                    env_refs={'API_KEY': value}, enabled=False, tools_include=['safe'],
                )
                self.assertEqual(preview['after']['env_var_names'], ['API_KEY'])
                self.assertEqual(preview['after']['credential_ref_names'], ['TOKEN'])

        for value in ('${token}', '${TOKEN', '${1TOKEN}', '${TOKEN}x'):
            with self.subTest(bad_secret_ref=value):
                self.assert_invalid_configure(
                    'alpha', 'valid', command='/bin/worker',
                    env_refs={'API_KEY': value},
                )

        valid_literals = {
            'MODE': 'readonly', 'REGION': 'us-east-1', 'BASE_PATH': '/opt/app/v1',
            'NUM': '123', 'MODE_WITH_REF': 'prefix-${VAR}',
        }
        literals_preview = b.configure_mcp_connector(
            'alpha', 'valid', command='/bin/worker',
            env_refs=valid_literals, enabled=False, tools_include=['safe'],
        )
        self.assertEqual(set(literals_preview['after']['env_var_names']), set(valid_literals))

        for value in (
            'sk-abcdef123456', 'ghp_abcdefghijklmnop', 'Bearer abc123',
            'api_key=abcdef', 'eyJabcdEFGH1234567890.abcdefghijklmnop',
            'my-password-here', 'token-value', '-----BEGIN PRIVATE KEY-----',
            'pa$$word', '${lower}', '${VAR', 'x',
        ):
            if value == 'x':
                continue
            with self.subTest(obvious_secret=value):
                message = self.assert_invalid_configure(
                    'alpha', 'valid', command='/bin/worker',
                    env_refs={'MODE': value},
                )
                self.assertNotIn(value, message)

        for value in ('', 'x' * 513, 5, 'bad\nvalue', 'bad\x01value', '\ud800'):
            with self.subTest(bad_literal=value):
                self.assert_invalid_configure(
                    'alpha', 'valid', command='/bin/worker',
                    env_refs={'MODE': value},
                )

        self.assert_invalid_configure(
            'alpha', 'valid', command='/bin/worker',
            header_refs={'Authorization': 'Bearer ${TOKEN}'},
        )

        invalid_header_names = (
            '', 'Bad Header', 'X:Bad', 'X\nBad', 1,
            'Host', 'Content-Length', 'Transfer-Encoding', 'Connection', 'Upgrade',
        )
        for name in invalid_header_names:
            with self.subTest(header_name=name):
                self.assert_invalid_configure(
                    'alpha', 'valid', transport='http', url='https://example.test/mcp',
                    header_refs={name: 'Bearer ${TOKEN}'},
                )
        self.assert_invalid_configure(
            'alpha', 'valid', transport='http', url='https://example.test/mcp',
            header_refs={'Authorization': 'Bearer ${A}', 'authorization': 'Bearer ${B}'},
        )
        invalid_header_values = (
            'raw-token', 'Bearer raw-token', 'Bearer PLANTED_HEADER_TOKEN',
            'sk-abcdef123456', '${lower}', '${TOKEN', ' Bearer ${TOKEN}',
            'Bearer ${TOKEN} ', '', 5, 'Bearer ${TOKEN}\n', 'x' * 513,
        )
        for value in invalid_header_values:
            with self.subTest(header_value=value):
                message = self.assert_invalid_configure(
                    'alpha', 'valid', transport='http', url='https://example.test/mcp',
                    header_refs={'Authorization': value},
                )
                self.assertNotIn('PLANTED_HEADER_TOKEN', message)

        valid_headers = {
            'Authorization': 'Bearer ${KEY}',
            'X-API-Key': '${env:KEY}',
            'X-Combined': 'Bearer ${KEY}:${OTHER}',
            'X-Alt': 'Token $env:KEY',
        }
        headers_preview = b.configure_mcp_connector(
            'alpha', 'headers_ok', transport='http', url='https://example.test/mcp',
            header_refs=valid_headers, enabled=False, tools_include=['safe'],
        )
        self.assertEqual(headers_preview['after']['header_names'], sorted(valid_headers))
        self.assertEqual(headers_preview['after']['credential_ref_names'], ['KEY', 'OTHER'])
        audit_text = (b.BASE / 'audit.jsonl').read_text() if (b.BASE / 'audit.jsonl').exists() else ''
        for token in (planted, 'PLANTED_HEADER_TOKEN', 'Bearer PLANTED_HEADER_TOKEN'):
            self.assertNotIn(token, audit_text)

    def test_validation_patterns_platforms_flags_and_timeout(self):
        invalid_pattern_values = [
            'not-a-list', 5, {}, [''] * 1, [1], [None],
            ['ok', ''], ['bad pattern'], ['bad/pattern'], ['tool[abc]'],
            ['tool?'], ['tool\n'], ['tool\x01'], ['a' * 129], ['*' * 129],
            ['tool$'], ['${VAR}'], ['x'] * 201,
        ]
        for field in ('tools_include', 'tools_exclude'):
            for value in invalid_pattern_values:
                with self.subTest(field=field, value=value):
                    kwargs = {
                        'bot': 'alpha', 'server_name': 'valid', 'command': '/bin/worker',
                        'enabled': False, field: value,
                    }
                    self.assert_invalid_configure(**kwargs)

        preview = b.configure_mcp_connector(
            'alpha', 'patterns', command='/bin/worker', enabled=False,
            tools_include=['b', 'a', 'b'], tools_exclude=['x', 'x'],
        )
        self.assertEqual(preview['after']['tools_filter'],
                         {'include': ['b', 'a'], 'exclude': ['x']})
        for universal in (['*'], ['**'], ['*/*']):
            with self.subTest(universal=universal):
                preview = b.configure_mcp_connector(
                    'alpha', 'wild', command='/bin/worker', enabled=False,
                    tools_include=universal,
                )
                self.assertIs(preview['would_enable'], False)
                self.assertNotIn('code', preview)

        for platforms in ('telegram', 5, ['web'], [42], ['telegram', 'bad'],
                          ['telegram'] * 201):
            with self.subTest(platforms=platforms):
                self.assert_invalid_configure(
                    'alpha', 'valid', command='/bin/worker', platforms=platforms,
                )
        platform_preview = b.configure_mcp_connector(
            'alpha', 'platforms', command='/bin/worker', enabled=False,
            tools_include=['safe'], platforms=['telegram', 'api_server', 'telegram'],
        )
        self.assertEqual(platform_preview['after']['platform_membership'], ['api_server', 'telegram'])

        for enabled in (1, 0, 'true', 'false', [], {}):
            with self.subTest(enabled=enabled):
                self.assert_invalid_configure(
                    'alpha', 'valid', command='/bin/worker', enabled=enabled,
                )
        self.assertIs(b.configure_mcp_connector(
            'alpha', 'none_enabled', command='/bin/worker', enabled=None,
            tools_include=['safe'],
        )['after']['enabled'], False)

        for dry_run in ('true', 1, 0, None, []):
            with self.subTest(dry_run=dry_run):
                self.assert_invalid_configure(
                    'alpha', 'valid', command='/bin/worker', enabled=False,
                    dry_run=dry_run,
                )
        for expected_revision in (1, None, [], {}, True):
            with self.subTest(expected_revision=expected_revision):
                self.assert_invalid_configure(
                    'alpha', 'valid', command='/bin/worker', enabled=False,
                    expected_revision=expected_revision,
                )

        with (
            mock.patch.object(mcp_connectors.httpx, 'Client', side_effect=AssertionError('network')),
            mock.patch.object(mcp_connectors, '_run_stdio_discovery', side_effect=AssertionError('subprocess')),
        ):
            for timeout in (0, 31, -1, True, False, '10', float('nan'), float('inf'), None):
                with self.subTest(timeout=timeout):
                    with self.assertRaises(b.BridgeError) as invalid_timeout:
                        b.discover_mcp_connector('alpha', 'valid', timeout_seconds=timeout)
                    self.assertIn('timeout_seconds', str(invalid_timeout.exception))

    def test_config_malformed_untrusted_and_symlink_fail_closed(self):
        secret = 'PLANTED_CONFIG_SECRET_VALUE'
        config_path = self.home / 'config.yaml'

        config_path.write_text(json.dumps([]))
        for operation in (
            lambda: b.list_mcp_connectors('alpha'),
            lambda: b.discover_mcp_connector('alpha', 'srv'),
            lambda: b.configure_mcp_connector('alpha', 'srv', command='/bin/worker', enabled=False),
        ):
            with self.assertRaises(b.BridgeError) as caught:
                operation()
            self.assertIn('Invalid profile config', str(caught.exception))
            self.assertNotIn(secret, str(caught.exception))

        self.write_config({'mcp_servers': ['bad']})
        for operation in (
            lambda: b.list_mcp_connectors('alpha'),
            lambda: b.discover_mcp_connector('alpha', 'srv'),
            lambda: b.configure_mcp_connector('alpha', 'srv', command='/bin/worker', enabled=False),
        ):
            with self.assertRaises(b.BridgeError) as caught:
                operation()
            self.assertIn('Invalid mcp_servers configuration', str(caught.exception))

        config_before = config_path.read_bytes()
        self.assert_invalid_configure(
            'alpha', 'srv', command='/bin/worker', enabled=False,
            platforms=['telegram'],
        )
        self.assertEqual(config_path.read_bytes(), config_before)

        self.write_config({'mcp_servers': {}, 'platform_toolsets': ['bad']})
        config_before = config_path.read_bytes()
        message = self.assert_invalid_configure(
            'alpha', 'srv', command='/bin/worker', enabled=False,
            platforms=['telegram'],
        )
        self.assertIn('Invalid platform_toolsets configuration', message)
        self.assertEqual(config_path.read_bytes(), config_before)

        config_path.unlink()
        config_path.symlink_to(self.root / 'outside-config.yaml')
        outside = self.root / 'outside-config.yaml'
        outside.write_text(json.dumps({
            'mcp_servers': {'srv': {'command': '/bin/x', 'env': {'API_KEY': secret}}},
        }))
        outside_before = outside.read_bytes()
        for operation in (
            lambda: b.list_mcp_connectors('alpha'),
            lambda: b.discover_mcp_connector('alpha', 'srv'),
            lambda: b.configure_mcp_connector('alpha', 'srv', command='/bin/worker', enabled=False),
        ):
            with self.assertRaises(b.BridgeError) as caught:
                operation()
            self.assertNotIn(secret, str(caught.exception))
        self.assertEqual(outside.read_bytes(), outside_before)
        self.assertTrue(config_path.is_symlink())

        config_path.unlink()
        hardlink_target = self.root / 'hardlink-config.yaml'
        hardlink_target.write_text(json.dumps({
            'mcp_servers': {'srv': {'command': '/bin/x', 'env': {'API_KEY': secret}}},
        }))
        os.link(hardlink_target, config_path)
        with self.assertRaises(b.BridgeError) as hardlink_error:
            b.list_mcp_connectors('alpha')
        self.assertNotIn(secret, str(hardlink_error.exception))
        config_path.unlink()
        hardlink_target.unlink()

        config_path.write_text(json.dumps({'other': 42}))
        with mock.patch.object(b, '_run_hermes',
                               side_effect=b.BridgeError('synthetic-parser-secret')):
            with self.assertRaises(b.BridgeError) as parser_list:
                b.list_mcp_connectors('alpha')
            self.assertEqual(str(parser_list.exception), 'Cannot read profile config')
            with self.assertRaises(b.BridgeError) as parser_configure:
                b.configure_mcp_connector('alpha', 'srv', command='/bin/worker', enabled=False)
            self.assertEqual(str(parser_configure.exception), 'Cannot read profile config')
            with self.assertRaises(b.BridgeError) as parser_discover:
                b.discover_mcp_connector('alpha', 'srv')
            self.assertEqual(str(parser_discover.exception), 'Cannot read profile config')
        audit_text = (b.BASE / 'audit.jsonl').read_text() if (b.BASE / 'audit.jsonl').exists() else ''
        self.assertNotIn('synthetic-parser-secret', audit_text)
        self.assertNotIn(secret, audit_text)

    # ------------------------------------------------------------------
    # 4. discover_mcp_connector: stdio
    # ------------------------------------------------------------------
    def test_discover_stdio_healthy_env_resolution_filtering_and_read_only(self):
        self.write_env({'API_TOKEN': ENV_TOKEN, 'ARG_TOKEN': ARG_TOKEN})
        configured = self.configure_stub(
            'ok', include=['alpha_*', 'zeta_tool'], exclude=['alpha_secret'],
            enabled=True, platforms=['telegram'],
        )
        self.assertIs(configured['applied'], True)
        config_before = (self.home / 'config.yaml').read_bytes()
        audit_before = self.audit_lines()
        base_before = self.base_files()
        with mock.patch.dict(os.environ, {'HOST_PLANTED_SECRET': HOST_TOKEN, 'API_TOKEN': 'HOST_WRONG'}):
            result = b.discover_mcp_connector('alpha', 'stub', timeout_seconds=5)
        self.assertEqual(result['bot'], 'alpha')
        self.assertEqual(result['server_name'], 'stub')
        self.assertEqual(result['status'], 'healthy')
        self.assertIs(result['healthy'], True)
        self.assertEqual(result['transport'], 'stdio')
        self.assertIs(result['enabled'], True)
        self.assertIs(result['restricted'], True)
        self.assertEqual(result['tools_filter'],
                         {'include': ['alpha_*', 'zeta_tool'], 'exclude': ['alpha_secret']})
        self.assertEqual(result['tools'],
                         ['alpha_secret', 'alpha_tool', 'beta_tool', 'zeta_tool'])
        self.assertEqual(result['tool_count'], 4)
        self.assertEqual(result['effective_tools'], ['alpha_tool', 'zeta_tool'])
        self.assertEqual(result['effective_count'], 2)
        self.assertEqual(result['credential_ref_names'], ['API_TOKEN', 'ARG_TOKEN'])
        self.assertEqual(result['platforms'], ['telegram'])
        self.assertEqual(result['platform_membership'], ['telegram'])
        self.assertIs(result['truncated'], False)
        self.assertEqual(result['protocol_version'], '2025-03-26')
        env_proof = hashlib.sha256(ENV_TOKEN.encode()).hexdigest()[:12]
        arg_proof = hashlib.sha256(ARG_TOKEN.encode()).hexdigest()[:12]
        self.assertEqual(result['server_info'], {
            'name': 'stub-server',
            'version': f'{env_proof}.{arg_proof}.h1',
        })
        summary = result['permission_summary']
        self.assertIs(summary['enabled'], True)
        self.assertIs(summary['restricted'], True)
        self.assertEqual(summary['tools_include'], ['alpha_*', 'zeta_tool'])
        self.assertEqual(summary['tools_exclude'], ['alpha_secret'])
        self.assertEqual(summary['platform_membership'], ['telegram'])
        self.assertEqual(summary['declared_surface'], result['permission_summary']['declared_surface'])
        self.assertIsInstance(result['latency_ms'], int)
        self.assertGreaterEqual(result['latency_ms'], 0)
        self.assertIn('observed_at', result)

        blob = json.dumps(result)
        for sentinel in (ENV_TOKEN, ARG_TOKEN, HOST_TOKEN, 'PLANTED_STDERR_SENTINEL',
                         'stub stderr', 'prompt '):
            self.assertNotIn(sentinel, blob)
        self.assertNotIn('description', blob)
        self.assertNotIn('"headers"', blob)
        self.assertNotIn('"env"', blob)
        self.assertNotIn('"args"', blob)

        self.assertEqual((self.home / 'config.yaml').read_bytes(), config_before)
        self.assertEqual(self.audit_lines(), audit_before)
        self.assertEqual(self.base_files(), base_before)

    def test_discover_stdio_disabled_reported_and_metadata_redacted(self):
        self.write_env({'API_TOKEN': ENV_TOKEN, 'ARG_TOKEN': ARG_TOKEN})
        disabled = self.configure_stub(
            'ok', include=['alpha_*'], exclude=[], enabled=False, dry_run=False,
        )
        self.assertIs(disabled['applied'], True)
        result = b.discover_mcp_connector('alpha', 'stub', timeout_seconds=5)
        self.assertEqual(result['status'], 'healthy')
        self.assertIs(result['healthy'], True)
        self.assertIs(result['enabled'], False)
        self.assertIs(result['permission_summary']['enabled'], False)
        self.assertEqual(result['effective_tools'], ['alpha_secret', 'alpha_tool'])

        leaky = self.configure_stub(
            'leaky', include=['tool-*', 'plain_tool'], exclude=[], enabled=True, dry_run=False,
        )
        self.assertIs(leaky['applied'], True)
        result = b.discover_mcp_connector('alpha', 'stub', timeout_seconds=5)
        self.assertEqual(result['status'], 'healthy')
        blob = json.dumps(result)
        self.assertNotIn(ENV_TOKEN, blob)
        self.assertNotIn(ARG_TOKEN, blob)
        self.assertIn('[REDACTED]', blob)
        self.assertEqual(result['server_info']['name'], 'server-[REDACTED]')
        self.assertEqual(result['server_info']['version'], 'version-[REDACTED]')
        self.assertEqual(result['tools'], ['plain_tool', 'tool-[REDACTED]'])
        self.assertEqual(result['effective_tools'], ['plain_tool', 'tool-[REDACTED]'])

    def test_discover_redacts_short_referenced_credentials(self):
        short_env = 'q7'
        short_arg = 'z9'
        self.write_env({'API_TOKEN': short_env, 'ARG_TOKEN': short_arg})
        configured = self.configure_stub(
            'leaky_arg', include=['arg-*', 'tool-*'], exclude=[], enabled=True,
        )
        self.assertIs(configured['applied'], True)
        result = b.discover_mcp_connector('alpha', 'stub', timeout_seconds=5)
        self.assertEqual(result['status'], 'healthy')
        self.assertEqual(result['server_info'], {
            'name': 'server-[REDACTED]', 'version': 'version-[REDACTED]',
        })
        self.assertEqual(result['tools'], ['arg-[REDACTED]', 'plain_tool', 'tool-[REDACTED]'])
        self.assertEqual(result['effective_tools'], ['arg-[REDACTED]', 'tool-[REDACTED]'])
        blob = json.dumps(result)
        self.assertNotIn(short_env, blob)
        self.assertNotIn(short_arg, blob)

    def test_discover_stdio_failure_modes_bounded_and_redacted(self):
        self.write_env({'API_TOKEN': ENV_TOKEN, 'ARG_TOKEN': ARG_TOKEN})
        cases = [
            ('exit_nonzero', 'error', ('protocol_error',)),
            ('malformed', 'error', ('protocol_error',)),
            ('init_error', 'error', ('jsonrpc_error',)),
            ('tools_error', 'error', ('jsonrpc_error',)),
            ('invalid_init', 'error', ('protocol_error',)),
            ('invalid_tools', 'error', ('protocol_error',)),
            ('wrong_id', 'error', ('protocol_error',)),
            ('bool_id', 'error', ('protocol_error',)),
            ('tools_wrong_id', 'error', ('protocol_error',)),
            ('oversize_stdout', 'error', ('response_too_large',)),
            ('oversize_stderr', 'error', ('response_too_large',)),
        ]
        for mode, expected_status, expected_codes in cases:
            with self.subTest(mode=mode):
                configured = self.configure_stub(
                    mode, include=['alpha_*'], exclude=[], enabled=True,
                )
                self.assertIs(configured['applied'], True)
                result = b.discover_mcp_connector('alpha', 'stub', timeout_seconds=3)
                self.assertEqual(result['status'], expected_status)
                self.assertIn(result['code'], expected_codes)
                self.assertIs(result['healthy'], False)
                self.assertEqual(result['tools'], [])
                self.assertEqual(result['effective_tools'], [])
                self.assertEqual(result['tool_count'], 0)
                self.assertTrue(result['error'])
                blob = json.dumps(result)
                for sentinel in (ENV_TOKEN, ARG_TOKEN, 'PLANTED_STDERR_SENTINEL', 'stub stderr'):
                    self.assertNotIn(sentinel, blob)

        configured = self.configure_stub('sleep', include=['alpha_*'], exclude=[], enabled=True)
        self.assertIs(configured['applied'], True)
        timed_out = b.discover_mcp_connector('alpha', 'stub', timeout_seconds=1)
        self.assertEqual(timed_out['status'], 'error')
        self.assertEqual(timed_out['code'], 'timeout')
        self.assertIs(timed_out['healthy'], False)
        self.assertEqual(timed_out['error'], 'Connector discovery timed out')
        self.assertNotIn(ENV_TOKEN, json.dumps(timed_out))

        revision = b.list_mcp_connectors('alpha')['revision']
        spawn = b.configure_mcp_connector(
            'alpha', 'stub', command='/nonexistent/hermes-mcp-stub-abc',
            args=[], enabled=True, tools_include=['alpha_*'], tools_exclude=[],
            expected_revision=revision, dry_run=False,
        )
        self.assertIs(spawn['applied'], True)
        unspawnable = b.discover_mcp_connector('alpha', 'stub', timeout_seconds=3)
        self.assertEqual(unspawnable['status'], 'unreachable')
        self.assertEqual(unspawnable['code'], 'spawn_failed')
        self.assertIs(unspawnable['healthy'], False)
        self.assertIn('could not start', unspawnable['error'])
        self.assertNotIn(ENV_TOKEN, json.dumps(unspawnable))

    def test_discover_stdio_pagination_cap_and_excess_tools_truncated(self):
        self.write_env({'API_TOKEN': ENV_TOKEN, 'ARG_TOKEN': ARG_TOKEN})
        configured = self.configure_stub(
            'pages', include=['tool_*'], exclude=[], enabled=True,
        )
        self.assertIs(configured['applied'], True)
        pages = b.discover_mcp_connector('alpha', 'stub', timeout_seconds=5)
        self.assertEqual(pages['status'], 'healthy')
        self.assertEqual(pages['tool_count'], 10)
        self.assertEqual(len(pages['tools']), 10)
        request_ids = set()
        for name in pages['tools']:
            parts = name.split('_')
            request_ids.add(int(parts[1]))
        self.assertEqual(request_ids, {2, 3, 4, 5, 6})
        self.assertEqual(pages['effective_count'], 10)
        self.assertIs(pages['truncated'], True)
        self.assertIs(pages['pagination_truncated'], True)
        self.assertNotIn(ENV_TOKEN, json.dumps(pages))

        configured = self.configure_stub(
            'excess', include=['tool_0*'], exclude=[], enabled=True,
        )
        self.assertIs(configured['applied'], True)
        excess = b.discover_mcp_connector('alpha', 'stub', timeout_seconds=5)
        self.assertEqual(excess['status'], 'healthy')
        self.assertIs(excess['truncated'], True)
        self.assertEqual(excess['tool_count'], 500)
        self.assertEqual(len(excess['tools']), 500)
        self.assertEqual(excess['tools'][0], 'tool_000')
        self.assertEqual(excess['tools'][-1], 'tool_499')
        self.assertEqual(excess['effective_count'], 100)
        self.assertEqual(len(excess['effective_tools']), 100)
        self.assertTrue(all(name.startswith('tool_0') for name in excess['effective_tools']))
        self.assertNotIn(ENV_TOKEN, json.dumps(excess))

    def test_discover_missing_credentials_and_invalid_existing_config(self):
        self.write_env({'ARG_TOKEN': ARG_TOKEN})
        self.configure_stub(
            'ok', include=['alpha_*'], exclude=[], enabled=True,
            env_refs={'API_TOKEN': '${env:UNSET_ENV_TOKEN}'},
        )
        config_before = (self.home / 'config.yaml').read_bytes()
        audit_before = self.audit_lines()
        with (
            mock.patch.object(mcp_connectors, '_run_stdio_discovery', side_effect=AssertionError('subprocess')),
            mock.patch.object(mcp_connectors.httpx, 'Client', side_effect=AssertionError('network')),
        ):
            missing = b.discover_mcp_connector('alpha', 'stub', timeout_seconds=3)
        self.assertEqual(missing['status'], 'error')
        self.assertEqual(missing['code'], 'missing_credentials')
        self.assertIs(missing['healthy'], False)
        self.assertEqual(missing['missing_refs'], ['UNSET_ENV_TOKEN'])
        self.assertEqual(missing['error'], 'Unresolved credential reference')
        self.assertEqual((self.home / 'config.yaml').read_bytes(), config_before)
        self.assertEqual(self.audit_lines(), audit_before)

        planted = 'PLANTED_INVALID_CONFIG_SECRET'
        self.write_config({
            'mcp_servers': {
                'both': {'url': 'https://example.test/mcp', 'command': '/bin/x', 'unused': planted},
                'neither': {},
                'badenv': {'command': '/bin/x', 'env': ['bad'], 'unused': planted},
                'badheaders': {'url': 'https://example.test/mcp', 'headers': {'X': 5}},
                'badargs': {'command': '/bin/x', 'args': [1]},
                'badtools': {'command': '/bin/x', 'tools': ['bad']},
            },
        })
        with (
            mock.patch.object(mcp_connectors, '_run_stdio_discovery', side_effect=AssertionError('subprocess')),
            mock.patch.object(mcp_connectors.httpx, 'Client', side_effect=AssertionError('network')),
        ):
            for name in ('both', 'neither', 'badenv', 'badheaders', 'badargs', 'badtools'):
                with self.subTest(name=name):
                    result = b.discover_mcp_connector('alpha', name, timeout_seconds=3)
                    self.assertEqual(result['status'], 'error')
                    self.assertEqual(result['code'], 'invalid_connector_config')
                    self.assertIs(result['healthy'], False)
                    self.assertEqual(result['error'], 'Connector configuration is invalid')
                    self.assertNotIn(planted, json.dumps(result))

    # ------------------------------------------------------------------
    # 4. discover_mcp_connector: HTTP with mocked httpx
    # ------------------------------------------------------------------
    def test_discover_http_healthy_headers_sse_and_no_writes(self):
        self.write_env({'HTTP_TOKEN': HTTP_TOKEN, 'API_KEY': HTTP_API_KEY})
        configured = b.configure_mcp_connector(
            'alpha', 'remote',
            url='https://mcp.example.test/rpc',
            header_refs={
                'Authorization': 'Bearer ${env:HTTP_TOKEN}',
                'X-Api-Key': '${API_KEY}',
            },
            env_refs={'LOCAL_MODE': 'strict'},
            enabled=True,
            tools_include=['remote_a', 'remote_z'],
            tools_exclude=['remote_z'],
            platforms=['telegram'],
            dry_run=False,
        )
        self.assertIs(configured['applied'], True)
        config_before = (self.home / 'config.yaml').read_bytes()
        audit_before = self.audit_lines()
        base_before = self.base_files()

        def handler(method, url, payload, headers):
            self.assertEqual(url, 'https://mcp.example.test/rpc')
            self.assertEqual(headers.get('Authorization'), 'Bearer ' + HTTP_TOKEN)
            self.assertEqual(headers.get('X-Api-Key'), HTTP_API_KEY)
            self.assertEqual(headers.get('Content-Type'), 'application/json')
            self.assertEqual(headers.get('Accept'), 'application/json, text/event-stream')
            name = payload.get('method')
            if name == 'initialize':
                self.assertEqual(payload['id'], 1)
                return FakeHttpResponse(200, json.dumps({
                    'jsonrpc': '2.0', 'id': 1,
                    'result': {
                        'protocolVersion': '2025-06-18',
                        'serverInfo': {'name': 'remote-server', 'version': '3.0'},
                    },
                }))
            if name == 'notifications/initialized':
                self.assertNotIn('id', payload)
                return FakeHttpResponse(202, b'', 'application/json')
            if name == 'tools/list':
                self.assertEqual(payload['id'], 2)
                event = {
                    'jsonrpc': '2.0', 'id': 2,
                    'result': {'tools': [
                        {'name': 'remote_z', 'description': 'PLANTED_HTTP_RESPONSE ' + HTTP_TOKEN,
                         'inputSchema': {'type': 'object'}},
                        {'name': 'remote_a'},
                        {'name': ''},
                    ]},
                }
                body = ('data: {broken\n\n'
                        'event: message\n'
                        'data: ' + json.dumps(event) + '\n\n')
                return FakeHttpResponse(200, body, 'text/event-stream')
            raise AssertionError('unexpected method')

        with self.http_mock(handler) as (calls, inits):
            result = b.discover_mcp_connector('alpha', 'remote', timeout_seconds=3)
        self.assertEqual(result['status'], 'healthy')
        self.assertIs(result['healthy'], True)
        self.assertEqual(result['transport'], 'http')
        self.assertIs(result['enabled'], True)
        self.assertEqual(result['protocol_version'], '2025-06-18')
        self.assertEqual(result['server_info'], {'name': 'remote-server', 'version': '3.0'})
        self.assertEqual(result['tools'], ['remote_a', 'remote_z'])
        self.assertEqual(result['effective_tools'], ['remote_a'])
        self.assertEqual(result['tool_count'], 2)
        self.assertEqual(result['effective_count'], 1)
        self.assertIs(result['restricted'], True)
        self.assertEqual(result['credential_ref_names'], ['API_KEY', 'HTTP_TOKEN'])
        self.assertEqual(result['platform_membership'], ['telegram'])
        self.assertIs(result['truncated'], False)
        self.assertEqual([call['method'] for call in calls], ['POST', 'POST', 'POST'])
        self.assertEqual([call['json']['method'] for call in calls],
                         ['initialize', 'notifications/initialized', 'tools/list'])
        self.assertEqual(len(inits), 1)
        kwargs = inits[0]['kwargs']
        self.assertEqual(kwargs['timeout'], 3.0)
        self.assertIs(kwargs['follow_redirects'], False)
        self.assertIs(kwargs['trust_env'], False)
        blob = json.dumps(result)
        for sentinel in (HTTP_TOKEN, HTTP_API_KEY, 'PLANTED_HTTP_RESPONSE'):
            self.assertNotIn(sentinel, blob)
        self.assertNotIn('"headers"', blob)
        self.assertNotIn('"env"', blob)
        self.assertEqual((self.home / 'config.yaml').read_bytes(), config_before)
        self.assertEqual(self.audit_lines(), audit_before)
        self.assertEqual(self.base_files(), base_before)

    def test_discover_http_pagination_and_url_reference_resolution(self):
        self.write_env({'HOST': 'mcp.example.test', 'HTTP_TOKEN': HTTP_TOKEN})
        self.seed(mcp_servers={
            'remote': {
                'url': 'https://${env:HOST}/rpc',
                'headers': {'Authorization': 'Bearer ${env:HTTP_TOKEN}'},
                'tools': {'include': ['tool_*'], 'exclude': []},
                'enabled': True,
            },
        })

        def handler(method, url, payload, headers):
            self.assertEqual(url, 'https://mcp.example.test/rpc')
            self.assertEqual(headers.get('Authorization'), 'Bearer ' + HTTP_TOKEN)
            name = payload.get('method')
            if name == 'initialize':
                return FakeHttpResponse(200, json.dumps({
                    'jsonrpc': '2.0', 'id': 1,
                    'result': {'protocolVersion': '2025-06-18', 'serverInfo': {'name': 'pager', 'version': '1'}},
                }))
            if name == 'notifications/initialized':
                return FakeHttpResponse(204, b'', 'application/json')
            if name == 'tools/list':
                if payload['id'] == 2:
                    self.assertEqual(payload.get('params'), {})
                    return FakeHttpResponse(200, json.dumps({
                        'jsonrpc': '2.0', 'id': 2,
                        'result': {'tools': [{'name': 'tool_b', 'description': HTTP_TOKEN}],
                                   'nextCursor': 'page-2'},
                    }))
                self.assertEqual(payload['id'], 3)
                self.assertEqual(payload.get('params'), {'cursor': 'page-2'})
                return FakeHttpResponse(200, json.dumps({
                    'jsonrpc': '2.0', 'id': 3,
                    'result': {'tools': [{'name': 'tool_a'}]},
                }))
            raise AssertionError('unexpected method')

        with self.http_mock(handler) as (calls, inits):
            result = b.discover_mcp_connector('alpha', 'remote', timeout_seconds=4)
        self.assertEqual(result['status'], 'healthy')
        self.assertEqual(result['tools'], ['tool_a', 'tool_b'])
        self.assertEqual(result['effective_tools'], ['tool_a', 'tool_b'])
        self.assertIs(result['truncated'], False)
        self.assertIs(result['pagination_truncated'], False)
        self.assertEqual(len(calls), 4)
        self.assertEqual([call['json']['method'] for call in calls],
                         ['initialize', 'notifications/initialized', 'tools/list', 'tools/list'])
        self.assertNotIn(HTTP_TOKEN, json.dumps(result))
        self.assertIs(inits[0]['kwargs']['follow_redirects'], False)
        self.assertIs(inits[0]['kwargs']['trust_env'], False)

    def test_discover_http_pagination_cap_marks_truncated(self):
        self.write_env({'HTTP_TOKEN': HTTP_TOKEN})
        self.seed(mcp_servers={
            'remote': {
                'url': 'https://mcp.example.test/rpc',
                'headers': {'Authorization': 'Bearer ${env:HTTP_TOKEN}'},
                'tools': {'include': ['tool_*'], 'exclude': []},
                'enabled': True,
            },
        })

        def handler(method, url, payload, headers):
            name = payload.get('method')
            if name == 'initialize':
                return FakeHttpResponse(200, json.dumps({
                    'jsonrpc': '2.0', 'id': 1,
                    'result': {'protocolVersion': '2025-06-18',
                               'serverInfo': {'name': 'pager', 'version': '1'}},
                }))
            if name == 'notifications/initialized':
                return FakeHttpResponse(204, b'', 'application/json')
            if name == 'tools/list':
                rid = payload.get('id')
                self.assertLessEqual(rid, 6)
                return FakeHttpResponse(200, json.dumps({
                    'jsonrpc': '2.0', 'id': rid,
                    'result': {'tools': [{'name': 'tool_%d' % rid}],
                               'nextCursor': 'next-%d' % rid},
                }))
            raise AssertionError('unexpected method')

        with self.http_mock(handler) as (calls, inits):
            result = b.discover_mcp_connector('alpha', 'remote', timeout_seconds=4)
        self.assertEqual(result['status'], 'healthy')
        self.assertEqual(result['tools'], ['tool_2', 'tool_3', 'tool_4', 'tool_5', 'tool_6'])
        self.assertIs(result['truncated'], True)
        self.assertIs(result['pagination_truncated'], True)
        self.assertEqual(len(calls), 7)
        self.assertEqual([call['json'].get('id') for call in calls[2:]],
                         [2, 3, 4, 5, 6])
        self.assertNotIn(HTTP_TOKEN, json.dumps(result))
        self.assertIs(inits[0]['kwargs']['follow_redirects'], False)
        self.assertIs(inits[0]['kwargs']['trust_env'], False)

    def test_discover_http_error_statuses_and_transport_failures_redacted(self):
        self.write_env({'HTTP_TOKEN': HTTP_TOKEN, 'API_KEY': HTTP_API_KEY})
        self.seed(mcp_servers={
            'remote': {
                'url': 'https://mcp.example.test/rpc',
                'headers': {
                    'Authorization': 'Bearer ${env:HTTP_TOKEN}',
                    'X-Api-Key': '${API_KEY}',
                },
                'tools': {'include': ['remote_*'], 'exclude': []},
                'enabled': True,
            },
        })
        body_secret = 'PLANTED_HTTP_BODY_SECRET'
        timeout_secret = 'PLANTED_HTTP_TIMEOUT_SECRET'
        connect_secret = 'PLANTED_HTTP_CONNECT_SECRET'
        os_secret = 'PLANTED_HTTP_OSERROR_SECRET'

        def ok_init():
            return FakeHttpResponse(200, json.dumps({
                'jsonrpc': '2.0', 'id': 1,
                'result': {'protocolVersion': '2025-06-18', 'serverInfo': {'name': 'r', 'version': '1'}},
            }))

        def handler_for(scenario):
            def handler(method, url, payload, headers):
                name = payload.get('method')
                if scenario.startswith('init_'):
                    if name != 'initialize':
                        raise AssertionError('expected initialize')
                    if scenario == 'init_401':
                        return FakeHttpResponse(401, body_secret)
                    if scenario == 'init_403':
                        return FakeHttpResponse(403, body_secret)
                    if scenario == 'init_500':
                        return FakeHttpResponse(500, body_secret + ' ' + HTTP_TOKEN)
                    if scenario == 'init_302':
                        return FakeHttpResponse(302, body_secret, headers={'location': 'https://evil.test/'})
                    if scenario == 'init_malformed':
                        return FakeHttpResponse(200, '{not-json')
                    if scenario == 'init_sse_bad':
                        return FakeHttpResponse(200, 'data: not-json\n\n', 'text/event-stream')
                    if scenario == 'init_jsonrpc':
                        return FakeHttpResponse(200, json.dumps({
                            'jsonrpc': '2.0', 'id': 1,
                            'error': {'code': -1, 'message': body_secret},
                        }))
                    if scenario == 'init_invalid_result':
                        return FakeHttpResponse(200, json.dumps({
                            'jsonrpc': '2.0', 'id': 1, 'result': 'bad',
                        }))
                    if scenario == 'init_timeout':
                        return mcp_connectors.httpx.ReadTimeout(timeout_secret)
                    if scenario == 'init_connect':
                        return mcp_connectors.httpx.ConnectError(connect_secret)
                    if scenario == 'init_oserror':
                        return OSError(os_secret)
                    if scenario == 'init_oversize':
                        return FakeHttpResponse(200, b'x' * (mcp_connectors.MAX_OUTPUT_BYTES + 16))
                    if scenario == 'init_wrong_id':
                        return wrong_id_response(99, 'init')
                    if scenario == 'init_bool_id':
                        return wrong_id_response(True, 'bool')
                    if scenario == 'init_sse_wrong_id':
                        event = json.dumps({
                            'jsonrpc': '2.0', 'id': 99,
                            'result': {'protocolVersion': '2025-06-18',
                                       'serverInfo': {'name': 'wrong-id-sse', 'version': '1'}},
                        })
                        return FakeHttpResponse(200, 'data: ' + event + '\n\n', 'text/event-stream')
                    raise AssertionError('unknown init scenario')
                if name == 'initialize':
                    return ok_init()
                if name == 'notifications/initialized':
                    if scenario == 'notif_403':
                        return FakeHttpResponse(403, body_secret)
                    if scenario == 'notif_500':
                        return FakeHttpResponse(500, body_secret)
                    if scenario == 'notif_timeout':
                        return mcp_connectors.httpx.ReadTimeout(timeout_secret)
                    return FakeHttpResponse(204, b'', 'application/json')
                if name == 'tools/list':
                    rid = payload.get('id')
                    if scenario == 'tools_401':
                        return FakeHttpResponse(401, body_secret)
                    if scenario == 'tools_malformed':
                        return FakeHttpResponse(200, '{not-json')
                    if scenario == 'tools_jsonrpc':
                        return FakeHttpResponse(200, json.dumps({
                            'jsonrpc': '2.0', 'id': rid,
                            'error': {'code': -2, 'message': body_secret},
                        }))
                    if scenario == 'tools_invalid':
                        return FakeHttpResponse(200, json.dumps({
                            'jsonrpc': '2.0', 'id': rid, 'result': {'tools': 'bad'},
                        }))
                    if scenario == 'tools_timeout':
                        return mcp_connectors.httpx.ReadTimeout(timeout_secret)
                    if scenario == 'tools_oversize':
                        return FakeHttpResponse(200, b'x' * (mcp_connectors.MAX_OUTPUT_BYTES + 16))
                    if scenario == 'tools_wrong_id':
                        return wrong_id_response(rid + 100, 'tools')
                    raise AssertionError('unknown tools scenario')
                raise AssertionError('unexpected method')
            return handler

        cases = [
            ('init_401', 'error', 'auth_failed'),
            ('init_403', 'error', 'auth_failed'),
            ('init_500', 'error', 'http_error'),
            ('init_302', 'error', 'http_error'),
            ('init_malformed', 'error', 'protocol_error'),
            ('init_sse_bad', 'error', 'protocol_error'),
            ('init_wrong_id', 'error', 'protocol_error'),
            ('init_bool_id', 'error', 'protocol_error'),
            ('init_sse_wrong_id', 'error', 'protocol_error'),
            ('init_jsonrpc', 'error', 'jsonrpc_error'),
            ('init_invalid_result', 'error', 'protocol_error'),
            ('init_timeout', 'unreachable', 'timeout'),
            ('init_connect', 'unreachable', 'unreachable'),
            ('init_oserror', 'unreachable', 'unreachable'),
            ('init_oversize', 'error', 'response_too_large'),
            ('notif_403', 'error', 'auth_failed'),
            ('notif_500', 'error', 'http_error'),
            ('notif_timeout', 'unreachable', 'timeout'),
            ('tools_401', 'error', 'auth_failed'),
            ('tools_malformed', 'error', 'protocol_error'),
            ('tools_jsonrpc', 'error', 'jsonrpc_error'),
            ('tools_invalid', 'error', 'protocol_error'),
            ('tools_wrong_id', 'error', 'protocol_error'),
            ('tools_timeout', 'unreachable', 'timeout'),
            ('tools_oversize', 'error', 'response_too_large'),
        ]
        def wrong_id_response(rid, label):
            return FakeHttpResponse(200, json.dumps({
                'jsonrpc': '2.0', 'id': rid, 'result': {
                    'protocolVersion': '2025-06-18',
                    'serverInfo': {'name': 'wrong-id-' + label, 'version': '1'},
                    'tools': [{'name': 'wrong-id-tool'}],
                },
            }))

        forbidden = (
            body_secret, timeout_secret, connect_secret, os_secret,
            HTTP_TOKEN, HTTP_API_KEY, 'evil.test',
        )
        for scenario, expected_status, expected_code in cases:
            with self.subTest(scenario=scenario):
                with self.http_mock(handler_for(scenario)) as (calls, inits):
                    result = b.discover_mcp_connector('alpha', 'remote', timeout_seconds=2)
                self.assertEqual(result['status'], expected_status)
                self.assertEqual(result['code'], expected_code)
                self.assertIs(result['healthy'], False)
                self.assertEqual(result['tools'], [])
                self.assertEqual(result['effective_tools'], [])
                self.assertTrue(result['error'])
                self.assertEqual(result['message'], result['error'])
                blob = json.dumps(result)
                for forbidden_value in forbidden:
                    self.assertNotIn(forbidden_value, blob)
                self.assertEqual(len(inits), 1)
                self.assertIs(inits[0]['kwargs']['follow_redirects'], False)
                self.assertIs(inits[0]['kwargs']['trust_env'], False)
                if scenario == 'init_302':
                    self.assertEqual(len(calls), 1)
                if scenario == 'init_401':
                    self.assertEqual(result['error'], 'Connector returned HTTP 401')

    def test_discover_http_missing_credentials_invalid_url_and_policy(self):
        self.write_env({'HTTP_TOKEN': HTTP_TOKEN})
        self.seed(mcp_servers={
            'remote': {
                'url': 'https://mcp.example.test/rpc',
                'headers': {'Authorization': 'Bearer ${env:HTTP_TOKEN}'},
                'tools': {'include': ['remote_*'], 'exclude': []},
                'enabled': True,
            },
        })
        with (
            mock.patch.object(mcp_connectors.httpx, 'Client', side_effect=AssertionError('network')),
            mock.patch.object(mcp_connectors, '_run_stdio_discovery', side_effect=AssertionError('subprocess')),
        ):
            policy_denied = None
            self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
            try:
                b.discover_mcp_connector('alpha', 'remote')
            except b.BridgeError as exc:
                policy_denied = str(exc)
            self.assertIsNotNone(policy_denied)
            self.assertIn('Policy denies the requested tier: operate', policy_denied)
            self.assertNotIn(HTTP_TOKEN, policy_denied)

            self.policy(allowed_bots=['alpha'], allowed_tiers=['read', 'operate'])
            with self.assertRaises(b.BridgeError) as beta_denied:
                b.discover_mcp_connector('beta', 'remote')
            self.assertIn('Policy denies access to this bot', str(beta_denied.exception))
            self.assertNotIn(HTTP_TOKEN, str(beta_denied.exception))

            (b.BASE / 'policy.json').write_text('{}')
            with self.assertRaises(b.BridgeError) as invalid_policy:
                b.discover_mcp_connector('alpha', 'remote')
            self.assertIn('Invalid policy file; access denied', str(invalid_policy.exception))

        self.policy()
        config_before = (self.home / 'config.yaml').read_bytes()
        audit_before = self.audit_lines()
        with (
            mock.patch.object(mcp_connectors.httpx, 'Client', side_effect=AssertionError('network')),
            mock.patch.object(mcp_connectors, '_run_stdio_discovery', side_effect=AssertionError('subprocess')),
        ):
            missing_connector = b.discover_mcp_connector('alpha', 'absent')
        self.assertEqual(missing_connector['code'], 'connector_not_found')
        self.assertEqual(missing_connector['bot'], 'alpha')
        self.assertEqual(missing_connector['server_name'], 'absent')
        self.assertEqual(missing_connector['error'], 'MCP connector is not configured')
        self.assertNotIn(HTTP_TOKEN, json.dumps(missing_connector))
        self.assertEqual((self.home / 'config.yaml').read_bytes(), config_before)
        self.assertEqual(self.audit_lines(), audit_before)

        self.write_env({'HTTP_TOKEN': HTTP_TOKEN})
        self.seed(mcp_servers={
            'remote': {
                'url': 'https://mcp.example.test/rpc',
                'headers': {'Authorization': 'Bearer ${env:MISSING_HTTP_TOKEN}'},
                'env': {'LOCAL': '${env:MISSING_ENV_TOKEN}'},
                'tools': {'include': ['remote_*'], 'exclude': []},
                'enabled': True,
            },
        })
        with (
            mock.patch.object(mcp_connectors.httpx, 'Client', side_effect=AssertionError('network')),
            mock.patch.object(mcp_connectors, '_run_stdio_discovery', side_effect=AssertionError('subprocess')),
        ):
            missing = b.discover_mcp_connector('alpha', 'remote', timeout_seconds=2)
        self.assertEqual(missing['status'], 'error')
        self.assertEqual(missing['code'], 'missing_credentials')
        self.assertEqual(missing['missing_refs'], ['MISSING_ENV_TOKEN', 'MISSING_HTTP_TOKEN'])
        self.assertEqual(missing['error'], 'Unresolved credential reference')
        self.assertNotIn(HTTP_TOKEN, json.dumps(missing))

        self.write_env({'TARGET_URL': 'ftp://PLANTED_URL_SECRET@example.test/mcp'})
        self.seed(mcp_servers={
            'remote': {
                'url': '${env:TARGET_URL}',
                'tools': {'include': ['remote_*'], 'exclude': []},
                'enabled': True,
            },
        })
        with (
            mock.patch.object(mcp_connectors.httpx, 'Client', side_effect=AssertionError('network')),
            mock.patch.object(mcp_connectors, '_run_stdio_discovery', side_effect=AssertionError('subprocess')),
        ):
            invalid_url = b.discover_mcp_connector('alpha', 'remote', timeout_seconds=2)
        self.assertEqual(invalid_url['status'], 'error')
        self.assertEqual(invalid_url['code'], 'invalid_url')
        self.assertEqual(invalid_url['error'], 'Connector URL is invalid')
        self.assertNotIn('PLANTED_URL_SECRET', json.dumps(invalid_url))

    def test_discover_http_rejects_ssrf_urls_before_network(self):
        self.write_env({'TARGET_URL': 'http://127.0.0.1:9/mcp'})
        urls = (
            'http://127.0.0.1/mcp',
            'http://localhost/mcp',
            'http://[::1]/mcp',
            'http://169.254.169.254/latest/meta-data',
            'http://metadata.google.internal/computeMetadata',
            'http://10.0.0.5/mcp',
            '${env:TARGET_URL}',
        )
        for url in urls:
            with self.subTest(url=url):
                self.seed(mcp_servers={
                    'remote': {
                        'url': url,
                        'tools': {'include': ['remote_*'], 'exclude': []},
                        'enabled': True,
                    },
                })
                with (
                    mock.patch.object(mcp_connectors.httpx, 'Client',
                                      side_effect=AssertionError('network')),
                    mock.patch.object(mcp_connectors, '_run_stdio_discovery',
                                      side_effect=AssertionError('subprocess')),
                ):
                    result = b.discover_mcp_connector('alpha', 'remote', timeout_seconds=2)
                self.assertEqual(result['status'], 'error')
                self.assertEqual(result['code'], 'invalid_url')
                self.assertIs(result['healthy'], False)
                self.assertEqual(result['error'], 'Connector URL is invalid')
                self.assertNotIn('127.0.0.1', json.dumps(result))

    def test_discover_secret_redaction_covers_args_url_and_composite_headers(self):
        self.write_env({'API_TOKEN': ENV_TOKEN, 'ARG_TOKEN': ARG_TOKEN})
        configured = self.configure_stub(
            'leaky_arg', include=['arg-*', 'tool-*', 'plain_tool'], exclude=[],
            enabled=True,
        )
        self.assertIs(configured['applied'], True)
        result = b.discover_mcp_connector('alpha', 'stub', timeout_seconds=5)
        self.assertEqual(result['status'], 'healthy')
        self.assertEqual(result['server_info']['name'], 'server-[REDACTED]')
        self.assertEqual(result['server_info']['version'], 'version-[REDACTED]')
        self.assertEqual(result['tools'],
                         ['arg-[REDACTED]', 'plain_tool', 'tool-[REDACTED]'])
        blob = json.dumps(result)
        self.assertNotIn(ENV_TOKEN, blob)
        self.assertNotIn(ARG_TOKEN, blob)

        url_token = 'PLANTED_URL_PATH_TOKEN_777'
        self.write_env({'HTTP_TOKEN': HTTP_TOKEN, 'API_KEY': HTTP_API_KEY,
                        'URL_TOKEN': url_token})
        self.seed(mcp_servers={
            'remote': {
                'url': 'https://mcp.example.test/${env:URL_TOKEN}',
                'headers': {'X-Combined': 'Bearer ${env:HTTP_TOKEN}:${API_KEY}'},
                'tools': {'include': ['tool-*'], 'exclude': []},
                'enabled': True,
            },
        })

        def handler(method, url, payload, headers):
            self.assertEqual(url, 'https://mcp.example.test/' + url_token)
            self.assertEqual(headers.get('X-Combined'),
                             'Bearer ' + HTTP_TOKEN + ':' + HTTP_API_KEY)
            name = payload.get('method')
            if name == 'initialize':
                return FakeHttpResponse(200, json.dumps({
                    'jsonrpc': '2.0', 'id': 1,
                    'result': {
                        'protocolVersion': '2025-06-18',
                        'serverInfo': {'name': 'server-' + HTTP_API_KEY,
                                       'version': 'version-' + url_token},
                    },
                }))
            if name == 'notifications/initialized':
                return FakeHttpResponse(204, b'', 'application/json')
            if name == 'tools/list':
                self.assertEqual(payload['id'], 2)
                return FakeHttpResponse(200, json.dumps({
                    'jsonrpc': '2.0', 'id': 2,
                    'result': {'tools': [
                        {'name': 'tool-' + HTTP_TOKEN},
                        {'name': 'plain_tool'},
                    ]},
                }))
            raise AssertionError('unexpected method')

        with self.http_mock(handler):
            result = b.discover_mcp_connector('alpha', 'remote', timeout_seconds=3)
        self.assertEqual(result['status'], 'healthy')
        self.assertEqual(result['server_info'], {
            'name': 'server-[REDACTED]', 'version': 'version-[REDACTED]',
        })
        self.assertEqual(result['tools'], ['plain_tool', 'tool-[REDACTED]'])
        self.assertEqual(result['effective_tools'], ['tool-[REDACTED]'])
        blob = json.dumps(result)
        for token in (HTTP_TOKEN, HTTP_API_KEY, url_token):
            self.assertNotIn(token, blob)

    def test_security_existing_config_bounds_and_recursive_reference_names(self):
        invalid_entries = {
            'too_many_env': {'command': '/bin/x',
                             'env': {f'K{i}': '${env:V}' for i in range(51)}},
            'long_env': {'command': '/bin/x', 'env': {'OK': 'x' * 513}},
            'dup_headers': {
                'url': 'https://example.test/mcp',
                'headers': {'Authorization': 'Bearer ${A}', 'authorization': 'Bearer ${B}'},
            },
            'forbidden_header': {
                'url': 'https://example.test/mcp',
                'headers': {'Host': '${H}'},
            },
            'too_many_args': {'command': '/bin/x', 'args': ['a'] * 101},
            'long_arg': {'command': '/bin/x', 'args': ['a' * 1001]},
        }
        self.seed(mcp_servers=invalid_entries)
        with (
            mock.patch.object(mcp_connectors.httpx, 'Client',
                              side_effect=AssertionError('network')),
            mock.patch.object(mcp_connectors, '_run_stdio_discovery',
                              side_effect=AssertionError('subprocess')),
        ):
            for name in invalid_entries:
                with self.subTest(name=name):
                    result = b.discover_mcp_connector('alpha', name, timeout_seconds=3)
                    self.assertEqual(result['status'], 'error')
                    self.assertEqual(result['code'], 'invalid_connector_config')
                    self.assertEqual(result['error'], 'Connector configuration is invalid')

        deep = 'x'
        for _ in range(500):
            deep = [deep]
        refs = mcp_connectors._reference_names({'deep': deep, 'ref': '${TOKEN}'})
        self.assertEqual(refs, {'TOKEN'})

    def test_discover_stdio_terminates_orphaned_process_group(self):
        self.write_env({'ARG_TOKEN': ARG_TOKEN})
        pidfile = self.root / 'orphan.pid'
        configured = self.configure_stub(
            'orphan', include=['alpha_*'], exclude=[], enabled=True,
            env_refs={'ORPHAN_PID_FILE': str(pidfile)},
        )
        self.assertIs(configured['applied'], True)
        result = b.discover_mcp_connector('alpha', 'stub', timeout_seconds=3)
        self.assertEqual(result['status'], 'error')
        self.assertEqual(result['code'], 'protocol_error')
        pid = int(pidfile.read_text().strip())
        self.assertGreater(pid, 0)
        alive = True
        try:
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    alive = False
                    break
                try:
                    state = Path(f'/proc/{pid}/stat').read_text().split()[2]
                    if state == 'Z':
                        alive = False
                        break
                except OSError:
                    alive = False
                    break
                time.sleep(0.02)
        finally:
            if alive:
                try:
                    os.kill(pid, 9)
                except OSError:
                    pass
        self.assertFalse(alive, 'orphaned connector child process was not terminated')

    # ------------------------------------------------------------------
    # 5. MCP catalog
    # ------------------------------------------------------------------
    def test_mcp_catalog_registration_and_schemas(self):
        tools = {tool.name: tool for tool in asyncio.run(b.mcp.list_tools())}
        self.assertEqual(len(tools), 135)
        for _goal_tool in ('create_bot_goal', 'get_bot_goal', 'list_bot_goals'):
            self.assertIn(_goal_tool, tools)
        for _event_tool in ('configure_event_trigger', 'simulate_event_trigger',
                            'ingest_event_trigger', 'get_event_trigger'):
            self.assertIn(_event_tool, tools)
            self.assertTrue(callable(getattr(b, _event_tool)))
        for _collector_tool in ('list_job_collectors', 'run_approved_collector',
                                'create_collector_job', 'get_collector_job'):
            self.assertIn(_collector_tool, tools)
        self.assertIn('run_replay_experiment', tools)
        for _bundle_tool in ('apply_bot_config_bundle', 'get_bot_config_bundle_state'):
            self.assertIn(_bundle_tool, tools)
            self.assertTrue(callable(getattr(b, _bundle_tool)))
        new_tools = ('list_mcp_connectors', 'configure_mcp_connector', 'discover_mcp_connector')
        for name in new_tools:
            self.assertIn(name, tools)
            self.assertTrue(callable(getattr(b, name)))
        for name in ('list_bot_toolsets', 'set_bot_toolsets', 'toggle_bot_mcp_server',
                     'get_bot_model_routing', 'set_bot_fallback_models'):
            self.assertIn(name, tools)

        list_schema = tools['list_mcp_connectors'].input_schema
        self.assertEqual(list_schema['type'], 'object')
        self.assertEqual(list_schema['required'], ['bot'])
        self.assertEqual(list_schema['properties']['bot']['type'], 'string')

        configure_schema = tools['configure_mcp_connector'].input_schema
        self.assertEqual(configure_schema['type'], 'object')
        self.assertEqual(set(configure_schema['required']), {'bot', 'server_name'})
        props = configure_schema['properties']
        self.assertEqual(props['bot']['type'], 'string')
        self.assertEqual(props['server_name']['type'], 'string')
        self.assertEqual(props['transport']['type'], 'string')
        self.assertEqual(props['transport']['default'], '')
        self.assertEqual(props['command']['type'], 'string')
        self.assertEqual(props['command']['default'], '')
        self.assertEqual(props['url']['type'], 'string')
        self.assertEqual(props['url']['default'], '')
        self.assertEqual(props['expected_revision']['type'], 'string')
        self.assertEqual(props['expected_revision']['default'], '')
        self.assertEqual(props['dry_run']['type'], 'boolean')
        self.assertIs(props['dry_run']['default'], True)
        for field in ('args', 'tools_include', 'tools_exclude', 'platforms'):
            variants = props[field]['anyOf']
            self.assertIn({'type': 'null'}, variants)
            self.assertTrue(any(item.get('type') == 'array' for item in variants))
        for field in ('env_refs', 'header_refs'):
            variants = props[field]['anyOf']
            self.assertIn({'type': 'null'}, variants)
            self.assertTrue(any(item.get('type') == 'object' for item in variants))
        enabled_variants = props['enabled']['anyOf']
        self.assertIn({'type': 'boolean'}, enabled_variants)
        self.assertIn({'type': 'null'}, enabled_variants)
        self.assertIsNone(props['enabled']['default'])

        discover_schema = tools['discover_mcp_connector'].input_schema
        self.assertEqual(discover_schema['type'], 'object')
        self.assertEqual(set(discover_schema['required']), {'bot', 'server_name'})
        dprops = discover_schema['properties']
        self.assertEqual(dprops['bot']['type'], 'string')
        self.assertEqual(dprops['server_name']['type'], 'string')
        self.assertEqual(dprops['timeout_seconds']['type'], 'number')
        self.assertEqual(dprops['timeout_seconds']['default'], 10)


if __name__ == '__main__':
    unittest.main()
