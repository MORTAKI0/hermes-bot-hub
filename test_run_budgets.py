"""HBH-04 per-bot run budget acceptance using disposable fixtures only."""
import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import tempfile
import threading
import unittest
from unittest import mock

import bridge as b
import run_budgets as rb
import wave1 as w
import wave2 as v


OPS_SCHEMA = '''CREATE TABLE operations (
    bot TEXT, request_id TEXT, payload_hash TEXT, mode TEXT, session_id TEXT, run_id TEXT,
    requested_provider TEXT, requested_model TEXT, actual_provider TEXT, actual_model TEXT,
    model_lock TEXT, status TEXT, result TEXT, error TEXT, created_at TEXT, updated_at TEXT,
    PRIMARY KEY(bot, request_id));'''

MESSAGES_SCHEMA = '''CREATE TABLE messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT, role TEXT, content TEXT,
    tool_name TEXT, tool_calls TEXT, timestamp TEXT);'''

STATE_SCHEMA = '''
CREATE TABLE IF NOT EXISTS run_states (
    bot TEXT NOT NULL,
    request_id TEXT NOT NULL,
    run_id TEXT,
    session_id TEXT,
    budget_revision TEXT,
    budget_json TEXT,
    state TEXT NOT NULL,
    limit_kind TEXT,
    limit_value INTEGER,
    observed_json TEXT,
    progress_json TEXT,
    created_at TEXT,
    updated_at TEXT,
    PRIMARY KEY(bot, request_id)
);'''


class RunBudgetTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='bot-hub-budgets-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for attr, value in [
            ('PROFILES', self.root / 'profiles'),
            ('BASE', self.root / 'bridge'),
            ('GATEWAY_STATE', self.root / 'gateway.json'),
            ('HOME', self.root),
            ('POLICY_PATH', None),
        ]:
            patch = mock.patch.object(b, attr, value)
            patch.start()
            self.addCleanup(patch.stop)
        self.env = mock.patch.dict(os.environ, {}, clear=False)
        self.env.start()
        self.addCleanup(self.env.stop)
        os.environ.pop('HERMES_BRIDGE_POLICY', None)
        b.PROFILES.mkdir()
        self.home = self.profile('alpha')
        self.beta_home = self.profile('beta')
        patch = mock.patch.object(
            b, '_run_hermes', side_effect=AssertionError('Unexpected Hermes subprocess')
        )
        patch.start()
        self.addCleanup(patch.stop)

    def profile(self, name):
        home = b.PROFILES / name
        home.mkdir()
        (home / 'config.yaml').write_text(json.dumps(
            {'model': {'provider': 'old', 'default': 'm0', 'base_url': 'https://old'}}
        ))
        (home / 'profile.yaml').write_text('{}')
        (home / 'SOUL.md').write_text('Helpful')
        (home / 'cron').mkdir()
        return home

    def write_key(self, home=None):
        ((home or self.home) / '.env').write_text(
            'API_SERVER_KEY=synthetic-existing-key-0123456789\n'
        )

    def call(self, coro):
        return asyncio.run(coro)

    def policy(self, **kwargs):
        b.BASE.mkdir(parents=True, exist_ok=True, mode=0o700)
        data = dict(
            allowed_bots=['alpha'],
            allowed_tiers=['read', 'operate', 'admin'],
            allowed_models=['new/*', 'old/*'],
        )
        data.update(kwargs)
        (b.BASE / 'policy.json').write_text(json.dumps(data))

    def write_budget(self, default=None, bots=None):
        b.BASE.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = b.BASE / rb.CONFIG_NAME
        if path.exists() or path.is_symlink():
            path.unlink()
        path.write_text(json.dumps({
            'version': 1,
            'default': default or {},
            'bots': bots or {},
        }))
        os.chmod(path, 0o600)

    def write_raw_config(self, text):
        b.BASE.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = b.BASE / rb.CONFIG_NAME
        path.write_text(text)
        os.chmod(path, 0o600)

    def _write_db(self, path, schemas, rows):
        path.parent.mkdir(parents=True, exist_ok=True)
        for suffix in ('', '-wal', '-shm'):
            sidecar = Path(str(path) + suffix)
            if sidecar.exists() or sidecar.is_symlink():
                if sidecar.is_dir():
                    shutil.rmtree(sidecar)
                else:
                    sidecar.unlink()
        conn = sqlite3.connect(str(path))
        try:
            for schema in schemas:
                conn.executescript(schema)
            for table, row in rows:
                keys = list(row)
                conn.execute(
                    'INSERT INTO ' + table + ' (' + ', '.join(keys) + ') VALUES ('
                    + ', '.join('?' * len(keys)) + ')',
                    [row[key] for key in keys],
                )
            conn.commit()
        finally:
            conn.close()

    def op(self, **kwargs):
        row = dict(
            bot='alpha', request_id='req-op', payload_hash='HASH', mode='runs',
            session_id='', run_id='', requested_provider='', requested_model='',
            actual_provider='', actual_model='', model_lock='', status='running',
            result=None, error='', created_at='2026-01-01T00:00:00+00:00',
            updated_at='2026-01-01T00:00:00+00:00',
        )
        row.update(kwargs)
        return row

    def write_operations(self, rows):
        self._write_db(
            b.BASE / 'operations.db', [OPS_SCHEMA],
            [('operations', row) for row in rows],
        )

    def write_messages(self, home, rows):
        self._write_db(
            home / 'state.db', [MESSAGES_SCHEMA],
            [('messages', row) for row in rows],
        )

    def snapshot(self, root):
        if not root.exists():
            return {}
        entries = {}
        for path in sorted(root.rglob('*')):
            rel = str(path.relative_to(root))
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode):
                entries[rel] = ('link', os.readlink(path))
            elif stat.S_ISDIR(info.st_mode):
                entries[rel] = ('dir', stat.S_IMODE(info.st_mode))
            else:
                entries[rel] = ('file', path.read_bytes(), stat.S_IMODE(info.st_mode))
        return entries

    def remove_path(self, path):
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
        elif path.exists() or path.is_symlink():
            path.unlink()

    def state_rows(self, bot='alpha'):
        result = b.get_bot_run_budget_state(bot)
        return result['states']

    # ------------------------------------------------------------------
    # 1. Budget configuration resolution, preview, apply and validation
    # ------------------------------------------------------------------
    def test_default_unconfigured_budget_resolution_and_metadata(self):
        result = b.get_bot_run_budget('alpha')
        self.assertFalse(result['policy_active'])
        self.assertFalse(result['configured'])
        self.assertEqual(result['bot'], 'alpha')
        self.assertEqual(len(result['revision']), 64)
        for field in rb.LIMIT_FIELDS:
            self.assertEqual(result['effective'][field], {'value': None, 'source': 'default'})
            self.assertEqual(result['limits'][field], {'value': None, 'source': 'default'})
            self.assertIsNone(result['defaults'][field])
            self.assertIsNone(result['override'][field])
        caps = result['enforcement_capabilities']
        self.assertEqual(caps, result['enforcement'])
        for field in rb.LIMIT_FIELDS:
            self.assertTrue(caps[field]['supported'])
            self.assertTrue(caps[field]['description'])
            self.assertTrue(caps[field]['evidence'])
        self.assertTrue(caps['max_concurrent_runs']['hard'])
        self.assertFalse(caps['token_limit']['hard'])
        self.assertFalse(caps['token_limit']['hard_mid_run_preemption'])
        self.assertTrue(result['unsupported_cases'])
        self.assertTrue(result['notes'])
        self.assertFalse(b.BASE.exists())

    def test_preview_writes_nothing_and_reports_proposed_resolution(self):
        preview = b.set_bot_run_budget(
            'alpha', token_limit=100, turn_limit=4, time_limit_seconds=90,
            max_concurrent_runs=2,
        )
        self.assertTrue(preview['dry_run'])
        self.assertFalse(preview['applied'])
        self.assertFalse(preview['revision_conflict'])
        self.assertEqual(preview['previous_revision'], preview['current_revision'])
        self.assertEqual(preview['revision'], preview['current_revision'])
        self.assertNotEqual(preview['revision'], preview['proposed_revision'])
        self.assertEqual(preview['after']['token_limit'],
                         {'value': 100, 'source': 'bot_override'})
        self.assertEqual(preview['after_effective']['max_concurrent_runs'],
                         {'value': 2, 'source': 'bot_override'})
        self.assertIsNone(preview['before']['token_limit']['value'])
        self.assertEqual(preview['override'], dict(
            token_limit=100, turn_limit=4, time_limit_seconds=90,
            max_concurrent_runs=2,
        ))
        self.assertFalse(b.BASE.exists())
        self.assertFalse((b.BASE / rb.CONFIG_NAME).exists())
        self.assertFalse((b.BASE / rb.LOCK_NAME).exists())
        self.assertFalse((b.BASE / rb.STATE_NAME).exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

    def test_apply_creates_private_atomic_config_and_redacted_audit(self):
        before = b.get_bot_run_budget('alpha')['revision']
        result = b.set_bot_run_budget(
            'alpha', token_limit=1000, turn_limit=5, time_limit_seconds=60,
            max_concurrent_runs=2, expected_revision=before, dry_run=False,
        )
        self.assertFalse(result['dry_run'])
        self.assertTrue(result['applied'])
        self.assertFalse(result['revision_conflict'])
        self.assertEqual(result['previous_revision'], before)
        self.assertEqual(result['revision'], result['proposed_revision'])
        self.assertNotEqual(result['revision'], before)
        self.assertEqual(result['audit'], dict(
            action='set_bot_run_budget', outcome='success',
            revision=result['revision'], before_hash=before,
            after_hash=result['revision'],
        ))
        path = b.BASE / rb.CONFIG_NAME
        self.assertTrue(path.is_file())
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(b.BASE.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((b.BASE / rb.LOCK_NAME).stat().st_mode), 0o600)
        stored = json.loads(path.read_text())
        self.assertEqual(stored, {
            'version': 1,
            'default': {field: None for field in rb.LIMIT_FIELDS},
            'bots': {'alpha': {
                'token_limit': 1000, 'turn_limit': 5,
                'time_limit_seconds': 60, 'max_concurrent_runs': 2,
            }},
        })
        self.assertEqual(sorted(p.name for p in b.BASE.iterdir()), [
            rb.LOCK_NAME, 'audit.jsonl', rb.CONFIG_NAME,
        ])
        audit_lines = (b.BASE / 'audit.jsonl').read_text().splitlines()
        self.assertEqual(len(audit_lines), 1)
        receipt = json.loads(audit_lines[0])
        self.assertEqual(receipt['action'], 'set_bot_run_budget')
        self.assertEqual(receipt['tier'], 'operate')
        self.assertEqual(receipt['outcome'], 'success')
        self.assertEqual(receipt['revision'], result['revision'])
        self.assertEqual(receipt['before_hash'], before)
        self.assertEqual(receipt['after_hash'], result['revision'])
        self.assertNotIn('API_SERVER_KEY', json.dumps(receipt))

        resolved = b.get_bot_run_budget('alpha')
        self.assertTrue(resolved['configured'])
        self.assertEqual(resolved['revision'], result['revision'])
        self.assertFalse(resolved['policy_active'])
        self.assertEqual(resolved['effective'], {
            'token_limit': {'value': 1000, 'source': 'bot_override'},
            'turn_limit': {'value': 5, 'source': 'bot_override'},
            'time_limit_seconds': {'value': 60, 'source': 'bot_override'},
            'max_concurrent_runs': {'value': 2, 'source': 'bot_override'},
        })
        self.assertEqual(resolved['defaults'], {field: None for field in rb.LIMIT_FIELDS})
        self.assertEqual(resolved['override'], result['override'])

    def test_default_layer_overrides_and_clearing_fields_with_none(self):
        self.write_budget(
            default={'token_limit': 50, 'turn_limit': 3},
            bots={'beta': {'max_concurrent_runs': 1}},
        )
        alpha = b.get_bot_run_budget('alpha')
        self.assertTrue(alpha['configured'])
        self.assertEqual(alpha['effective']['token_limit'],
                         {'value': 50, 'source': 'default'})
        self.assertEqual(alpha['effective']['turn_limit'],
                         {'value': 3, 'source': 'default'})
        self.assertIsNone(alpha['effective']['max_concurrent_runs']['value'])
        beta = b.get_bot_run_budget('beta')
        self.assertEqual(beta['effective']['max_concurrent_runs'],
                         {'value': 1, 'source': 'bot_override'})
        self.assertEqual(beta['effective']['token_limit'],
                         {'value': 50, 'source': 'default'})

        applied = b.set_bot_run_budget(
            'alpha', token_limit=80, max_concurrent_runs=2, dry_run=False,
        )
        self.assertTrue(applied['applied'])
        self.assertEqual(applied['after']['token_limit'],
                         {'value': 80, 'source': 'bot_override'})
        stored = json.loads((b.BASE / rb.CONFIG_NAME).read_text())
        self.assertEqual(stored['default'], {
            'token_limit': 50, 'turn_limit': 3,
            'time_limit_seconds': None, 'max_concurrent_runs': None,
        })
        self.assertEqual(stored['bots']['alpha']['turn_limit'], None)

        cleared = b.set_bot_run_budget(
            'alpha', token_limit=None, max_concurrent_runs=2, dry_run=False,
        )
        self.assertTrue(cleared['applied'])
        self.assertEqual(cleared['after']['token_limit'],
                         {'value': 50, 'source': 'default'})
        self.assertEqual(cleared['after']['turn_limit'],
                         {'value': 3, 'source': 'default'})
        self.assertEqual(cleared['after']['max_concurrent_runs'],
                         {'value': 2, 'source': 'bot_override'})
        stored = json.loads((b.BASE / rb.CONFIG_NAME).read_text())
        self.assertIsNone(stored['bots']['alpha']['token_limit'])
        self.assertEqual(stored['bots']['alpha']['max_concurrent_runs'], 2)
        resolved = b.get_bot_run_budget('alpha')
        self.assertEqual(resolved['override'], {
            'token_limit': None, 'turn_limit': None,
            'time_limit_seconds': None, 'max_concurrent_runs': 2,
        })

    def test_revision_conflict_returns_conflict_without_config_write(self):
        initial = b.set_bot_run_budget('alpha', token_limit=10, dry_run=False)
        revision = initial['revision']
        path = b.BASE / rb.CONFIG_NAME
        before = path.read_bytes()
        audit_before = (b.BASE / 'audit.jsonl').read_text().splitlines()
        conflict = b.set_bot_run_budget(
            'alpha', token_limit=20, expected_revision='stale-revision',
            dry_run=False,
        )
        self.assertEqual(conflict['status'], 'revision_conflict')
        self.assertEqual(conflict['code'], 'revision_conflict')
        self.assertFalse(conflict['applied'])
        self.assertTrue(conflict['revision_conflict'])
        self.assertEqual(conflict['revision'], revision)
        self.assertEqual(conflict['current_revision'], revision)
        self.assertIn('refresh the revision', conflict['error'])
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(b.get_bot_run_budget('alpha')['effective']['token_limit'],
                         {'value': 10, 'source': 'bot_override'})
        audit_after = (b.BASE / 'audit.jsonl').read_text().splitlines()
        self.assertEqual(len(audit_after), len(audit_before) + 1)
        self.assertEqual(json.loads(audit_after[-1])['outcome'], 'revision_conflict')

        preview_conflict = b.set_bot_run_budget(
            'alpha', token_limit=30, expected_revision='stale-revision',
        )
        self.assertEqual(preview_conflict['status'], 'revision_conflict')
        self.assertTrue(preview_conflict['revision_conflict'])
        self.assertFalse(preview_conflict['applied'])
        self.assertNotIn('code', preview_conflict)
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(
            len((b.BASE / 'audit.jsonl').read_text().splitlines()),
            len(audit_after),
        )

    def test_set_invalid_values_and_types_raise_without_config_write(self):
        bad_values = {
            'token_limit': [True, False, 1.0, '10', 0, -1, 10 ** 12 + 1],
            'turn_limit': [True, 1.0, '10', 0, -1, 10001],
            'time_limit_seconds': [True, 1.0, '10', 0, -1, 604801],
            'max_concurrent_runs': [True, 1.0, '10', 0, -1, 1001],
        }
        for field, values in bad_values.items():
            for value in values:
                with self.subTest(field=field, value=value):
                    with self.assertRaisesRegex(b.BridgeError, field):
                        b.set_bot_run_budget('alpha', **{field: value})
        for value in (1, 0, 'true', None):
            with self.subTest(dry_run=value):
                with self.assertRaisesRegex(b.BridgeError, 'dry_run must be a boolean'):
                    b.set_bot_run_budget('alpha', token_limit=10, dry_run=value)
        for value in (None, 1, [], {}):
            with self.subTest(expected_revision=value):
                with self.assertRaisesRegex(b.BridgeError, 'expected_revision'):
                    b.set_bot_run_budget('alpha', token_limit=10, expected_revision=value)
        with self.assertRaisesRegex(b.BridgeError, 'token_limit'):
            b.set_bot_run_budget('alpha', token_limit=0, dry_run=False)
        self.assertFalse((b.BASE / rb.CONFIG_NAME).exists())
        self.assertFalse((b.BASE / rb.STATE_NAME).exists())

    def test_malformed_and_invalid_budget_config_fails_closed_without_leak(self):
        cases = [
            '{"version":1,"default":{"token_limit":10,"password":"CONFIG_SECRET"}}',
            '{"version":1,"default":{"token_limit":"sk-CONFIG_SECRET"}}',
            '{"version":1,',
            '{"version":1,"default":{"token_limit":10}',
            '[1,2,3]',
            '{"version":2,"default":{},"bots":{}}',
            '{"version":true,"default":{},"bots":{}}',
            '{"version":1,"default":{"token_limit":true}}',
            '{"version":1,"default":{"token_limit":1.5}}',
            '{"version":1,"default":{"token_limit":0}}',
            '{"version":1,"default":{"token_limit":-5}}',
            '{"version":1,"default":{"token_limit":1000000000001}}',
            '{"version":1,"default":{"token_limit":10},"bots":{"default":{"token_limit":1}}}',
            '{"version":1,"default":{},"bots":{"../bad":{"token_limit":1}}}',
            '{"version":1,"default":{},"bots":[]}',
            '{"version":1,"default":{},"bots":{},"extra":"CONFIG_SECRET"}',
            '{"version":1,"default":{},"bots":{"alpha":{"turn_limit":10001}}}',
        ]
        for raw in cases:
            with self.subTest(raw=raw[:80]):
                self.write_raw_config(raw)
                path = b.BASE / rb.CONFIG_NAME
                before = path.read_bytes()
                with self.assertRaisesRegex(b.BridgeError, 'Invalid run budget configuration') as raised:
                    b.get_bot_run_budget('alpha')
                self.assertNotIn('CONFIG_SECRET', str(raised.exception))
                with self.assertRaisesRegex(b.BridgeError, 'Invalid run budget configuration') as raised:
                    b.set_bot_run_budget('alpha', token_limit=10)
                self.assertNotIn('CONFIG_SECRET', str(raised.exception))
                self.assertEqual(path.read_bytes(), before)
        audit_text = (b.BASE / 'audit.jsonl').read_text()
        self.assertNotIn('CONFIG_SECRET', audit_text)

    def test_untrusted_budget_config_files_fail_closed_without_leak(self):
        self.write_budget(default={'token_limit': 10})
        config = b.BASE / rb.CONFIG_NAME
        original = config.read_bytes()
        external = self.root / 'external_config.json'
        external.write_text('{"version":1,"default":{"token_limit":"CONFIG_SECRET"}}')
        self.remove_path(config)
        config.symlink_to(external)
        with self.assertRaisesRegex(b.BridgeError, 'untrusted file') as raised:
            b.get_bot_run_budget('alpha')
        self.assertNotIn('CONFIG_SECRET', str(raised.exception))
        with self.assertRaisesRegex(b.BridgeError, 'untrusted file') as raised:
            b.set_bot_run_budget('alpha', token_limit=20)
        self.assertNotIn('CONFIG_SECRET', str(raised.exception))
        with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
            b.set_bot_run_budget('alpha', token_limit=20, dry_run=False)
        self.assertTrue(config.is_symlink())
        self.assertEqual(config.read_bytes(), external.read_bytes())
        self.assertNotIn('CONFIG_SECRET', (b.BASE / 'audit.jsonl').read_text())
        config.unlink()

        hard = self.root / 'hard_config.json'
        hard.write_text(json.dumps({
            'version': 1, 'default': {'token_limit': 10}, 'bots': {},
        }))
        os.chmod(hard, 0o600)
        os.link(hard, config)
        with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
            b.get_bot_run_budget('alpha')
        with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
            b.set_bot_run_budget('alpha', token_limit=20)
        self.assertEqual(hard.read_text(), config.read_text())
        config.unlink()

        config.mkdir()
        with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
            b.get_bot_run_budget('alpha')
        with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
            b.set_bot_run_budget('alpha', token_limit=20)
        config.rmdir()

        oversized = '{"version":1,"default":{},"bots":{},"pad":"' + (
            'x' * (rb.MAX_CONFIG_BYTES + 10)
        ) + ' CONFIG_SECRET"}'
        self.write_raw_config(oversized)
        with self.assertRaisesRegex(b.BridgeError, 'untrusted file') as raised:
            b.get_bot_run_budget('alpha')
        self.assertNotIn('CONFIG_SECRET', str(raised.exception))
        self.assertEqual((b.BASE / rb.CONFIG_NAME).stat().st_size, len(oversized))
        self.assertNotEqual(original, b'{}')

    def test_get_budget_policy_read_tier_and_invalid_policy_fails_closed(self):
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        result = b.get_bot_run_budget('alpha')
        self.assertTrue(result['policy_active'])
        self.assertFalse(result['configured'])
        state = b.get_bot_run_budget_state('alpha')
        self.assertTrue(state['policy_active'])
        self.assertFalse(state['store_available'])
        with self.assertRaisesRegex(b.BridgeError, 'operate'):
            b.set_bot_run_budget('alpha', token_limit=10)
        self.assertFalse((b.BASE / rb.CONFIG_NAME).exists())
        audit = (b.BASE / 'audit.jsonl').read_text()
        self.assertIn('"outcome": "error"', audit)
        self.assertNotIn('"outcome": "success"', audit)

        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'])
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: read'):
            b.get_bot_run_budget('alpha')
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: read'):
            b.get_bot_run_budget_state('alpha')

        self.policy(allowed_bots=['beta'])
        for operation in (
            lambda: b.get_bot_run_budget('alpha'),
            lambda: b.get_bot_run_budget_state('alpha'),
            lambda: b.set_bot_run_budget('alpha', token_limit=10),
        ):
            with self.assertRaisesRegex(b.BridgeError, 'Policy denies access to this bot'):
                operation()
        self.assertFalse((b.BASE / rb.CONFIG_NAME).exists())

        policy_path = b.BASE / 'policy.json'
        self.remove_path(policy_path)
        policy_path.write_text('{"allowed_bots": ["alpha"], "secret": "POLICY_SECRET"')
        with self.assertRaisesRegex(b.BridgeError, 'Invalid policy file') as raised:
            b.get_bot_run_budget('alpha')
        self.assertNotIn('POLICY_SECRET', str(raised.exception))
        with self.assertRaisesRegex(b.BridgeError, 'Invalid policy file'):
            b.set_bot_run_budget('alpha', token_limit=10)
        self.assertNotIn('POLICY_SECRET', (b.BASE / 'audit.jsonl').read_text())

        policy_path.unlink()
        external = self.root / 'external_policy.json'
        external.write_text('{"allowed_bots": ["alpha"], "allowed_tiers": ["read"]}')
        policy_path.symlink_to(external)
        with self.assertRaisesRegex(b.BridgeError, 'Invalid policy file'):
            b.get_bot_run_budget('alpha')
        with self.assertRaisesRegex(b.BridgeError, 'Invalid policy file'):
            b.get_bot_run_budget_state('alpha')

    # ------------------------------------------------------------------
    # 2. Concurrency admission
    # ------------------------------------------------------------------
    def test_concurrency_blocks_second_and_releases_after_terminal(self):
        self.write_key()
        self.write_budget(default={'max_concurrent_runs': 1})
        with mock.patch.object(
            b, '_api', new_callable=mock.AsyncMock,
            return_value={'run_id': 'run-1', 'status': 'pending'},
        ) as api:
            first = self.call(b.ask_bot('alpha', 'hello', request_id='req-1'))
        self.assertEqual(first['status'], 'pending')
        self.assertEqual(first['run_id'], 'run-1')
        self.assertEqual(api.call_count, 1)
        self.assertEqual(api.call_args.args[1], 'POST')
        self.assertEqual(api.call_args.args[2], '/v1/runs')
        with v.database('operations') as db:
            rows = db.execute('SELECT request_id, status FROM operations').fetchall()
        self.assertEqual([tuple(row) for row in rows], [('req-1', 'pending')])
        self.assertEqual(len(self.state_rows()), 1)
        self.assertEqual(self.state_rows()[0]['request_id'], 'req-1')

        with mock.patch.object(
            b, '_api', new_callable=mock.AsyncMock,
            side_effect=AssertionError('API must not be called for blocked admission'),
        ) as api:
            for _ in range(2):
                blocked = self.call(b.ask_bot('alpha', 'hello', request_id='req-2'))
                self.assertEqual(blocked['status'], 'blocked')
                self.assertEqual(blocked['code'], 'budget_exceeded')
                self.assertEqual(blocked['limit_kind'], 'max_concurrent_runs')
                self.assertEqual(blocked['limit_value'], 1)
                self.assertEqual(blocked['active_runs'], 1)
                self.assertFalse(blocked['applied'])
                self.assertFalse(blocked['retry_restart_allowed'])
                self.assertFalse(blocked['policy_active'])
            api.assert_not_awaited()
        with v.database('operations') as db:
            self.assertEqual(
                db.execute('SELECT COUNT(*) FROM operations').fetchone()[0], 1
            )
            self.assertIsNone(db.execute(
                "SELECT 1 FROM operations WHERE request_id='req-2'"
            ).fetchone())
        self.assertEqual(len(self.state_rows()), 1)

        with mock.patch.object(
            b, '_api', new_callable=mock.AsyncMock,
            return_value={'status': 'completed', 'output': 'done'},
        ):
            self.call(b.get_bot_run('alpha', 'run-1'))
        with v.database('operations') as db:
            self.assertEqual(
                db.execute("SELECT status FROM operations WHERE request_id='req-1'").fetchone()[0],
                'completed',
            )
        with mock.patch.object(
            b, '_api', new_callable=mock.AsyncMock,
            return_value={'run_id': 'run-2', 'status': 'completed', 'output': 'done2'},
        ) as api:
            released = self.call(b.ask_bot('alpha', 'hello', request_id='req-3'))
        self.assertEqual(released['status'], 'completed')
        self.assertEqual(released['result'], 'done2')
        self.assertEqual(api.call_count, 1)
        self.assertEqual(api.call_args.args[1], 'POST')
        with v.database('operations') as db:
            rows = db.execute(
                'SELECT request_id, status FROM operations ORDER BY request_id'
            ).fetchall()
        self.assertEqual([tuple(row) for row in rows], [
            ('req-1', 'completed'), ('req-3', 'completed'),
        ])
        self.assertEqual(len(self.state_rows()), 2)

    def test_replay_request_id_does_not_allocate_slot_or_dispatch_again(self):
        self.write_key()
        self.write_budget(default={'max_concurrent_runs': 1})
        with mock.patch.object(
            b, '_api', new_callable=mock.AsyncMock,
            return_value={'run_id': 'run-1', 'status': 'running'},
        ) as api:
            first = self.call(b.ask_bot('alpha', 'hello', request_id='req-1'))
        self.assertEqual(first['run_id'], 'run-1')
        self.assertEqual(api.call_count, 1)
        with mock.patch.object(
            b, '_api', new_callable=mock.AsyncMock,
            return_value={'run_id': 'run-1', 'status': 'running'},
        ) as api:
            replay = self.call(b.ask_bot('alpha', 'hello', request_id='req-1'))
            self.assertTrue(replay['replayed'])
            self.assertEqual(replay['run_id'], 'run-1')
            self.assertNotEqual(replay.get('code'), 'budget_exceeded')
            api.assert_awaited_once()
            self.assertEqual(api.call_args.args[1], 'GET')
            self.assertEqual(api.call_args.args[2], '/v1/runs/run-1')
        with v.database('operations') as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM operations').fetchone()[0], 1)
        self.assertEqual(len(self.state_rows()), 1)
        with mock.patch.object(
            b, '_api', new_callable=mock.AsyncMock,
            side_effect=AssertionError('blocked request must not dispatch'),
        ) as api:
            blocked = self.call(b.ask_bot('alpha', 'hello', request_id='req-2'))
            self.assertEqual(blocked['code'], 'budget_exceeded')
            self.assertEqual(blocked['active_runs'], 1)
            api.assert_not_awaited()

    def test_concurrency_counts_active_statuses_and_is_per_bot(self):
        self.write_key()
        self.write_key(self.beta_home)
        self.write_budget(
            default={'max_concurrent_runs': 3},
            bots={'beta': {'max_concurrent_runs': 2}},
        )
        self.write_operations([
            self.op(bot='alpha', request_id='done', status='completed'),
            self.op(bot='alpha', request_id='failed', status='failed'),
            self.op(bot='alpha', request_id='cancelled', status='cancelled'),
            self.op(bot='alpha', request_id='pending', status='pending'),
            self.op(bot='alpha', request_id='unknown', status='unknown'),
            self.op(bot='beta', request_id='beta-run', status='running'),
            self.op(bot='beta', request_id='beta-pend', status='pending'),
        ])
        with mock.patch.object(
            b, '_api', new_callable=mock.AsyncMock,
            return_value={'run_id': 'run-new', 'status': 'running'},
        ) as api:
            allowed = self.call(b.ask_bot('alpha', 'hello', request_id='new'))
        self.assertEqual(allowed['status'], 'running')
        self.assertEqual(api.call_count, 1)
        with mock.patch.object(
            b, '_api', new_callable=mock.AsyncMock,
            side_effect=AssertionError('blocked request must not dispatch'),
        ) as api:
            blocked = self.call(b.ask_bot('alpha', 'hello', request_id='blocked'))
            self.assertEqual(blocked['status'], 'blocked')
            self.assertEqual(blocked['limit_kind'], 'max_concurrent_runs')
            self.assertEqual(blocked['active_runs'], 3)
            self.assertEqual(blocked['limit_value'], 3)
            beta_blocked = self.call(b.ask_bot('beta', 'hello', request_id='beta-new'))
            self.assertEqual(beta_blocked['status'], 'blocked')
            self.assertEqual(beta_blocked['active_runs'], 2)
            self.assertEqual(beta_blocked['limit_value'], 2)
            api.assert_not_awaited()

    def test_no_budget_config_ask_bot_behavior_unchanged(self):
        self.write_key()
        with mock.patch.object(
            b, '_api', new_callable=mock.AsyncMock,
            return_value={'run_id': 'run-1', 'status': 'completed', 'output': 'done'},
        ) as api:
            result = self.call(b.ask_bot('alpha', 'hello', request_id='req-1'))
        self.assertEqual(result['status'], 'completed')
        self.assertEqual(result['result'], 'done')
        self.assertEqual(api.call_count, 1)
        self.assertTrue((b.BASE / 'operations.db').is_file())
        self.assertFalse((b.BASE / rb.CONFIG_NAME).exists())
        self.assertFalse((b.BASE / rb.LOCK_NAME).exists())
        self.assertFalse((b.BASE / rb.STATE_NAME).exists())
        self.assertNotIn('budget_exceeded', json.dumps(result))
        with mock.patch.object(
            b, '_api', new_callable=mock.AsyncMock,
            return_value={'run_id': 'run-2', 'status': 'running'},
        ) as api:
            second = self.call(b.ask_bot('alpha', 'hello', request_id='req-2'))
        self.assertEqual(second['status'], 'running')
        self.assertEqual(api.call_count, 1)
        self.assertFalse((b.BASE / rb.STATE_NAME).exists())

    # ------------------------------------------------------------------
    # 3. Token limit enforcement
    # ------------------------------------------------------------------
    def test_token_limit_wait_stops_once_persists_state_and_replay_is_blocked(self):
        self.write_key()
        self.write_budget(default={'token_limit': 100})
        calls = []

        async def transport(bot, method, path, **kwargs):
            calls.append((bot, method, path, kwargs))
            if method == 'POST' and path == '/v1/runs':
                return {'run_id': 'run-1', 'session_id': 'sess-1', 'status': 'running'}
            if method == 'GET' and path == '/v1/runs/run-1':
                return {
                    'run_id': 'run-1', 'session_id': 'sess-1', 'status': 'running',
                    'usage': {'total_tokens': 125},
                }
            if method == 'POST' and path == '/v1/runs/run-1/stop':
                return {'status': 'cancelled'}
            raise AssertionError('unexpected API call ' + method + ' ' + path)

        with mock.patch.object(b, '_api', side_effect=transport), \
                mock.patch.object(v, 'POLL_INTERVAL_SECONDS', 0):
            result = self.call(b.ask_bot(
                'alpha', 'hello token=PROMPT_SECRET', request_id='req-token',
                wait_seconds=5,
            ))
        self.assertEqual(result['status'], 'cancelled')
        self.assertEqual(result['error'], 'budget_stopped: token_limit')
        self.assertEqual(result['code'], 'budget_exceeded')
        self.assertEqual(result['state'], 'stopped')
        self.assertEqual(result['limit_kind'], 'token_limit')
        self.assertEqual(result['limit_value'], 100)
        self.assertFalse(result['retry_restart_allowed'])
        self.assertFalse(result['auto_retry'])
        self.assertEqual(result['observed']['tokens'], 125)
        self.assertEqual(result['observed']['token']['source'], 'usage.total_tokens')
        self.assertEqual(result['progress']['tokens'], 125)
        self.assertEqual(result['progress']['run_id'], 'run-1')
        self.assertEqual(result['progress']['session_id'], 'sess-1')
        self.assertTrue(result['progress']['saved_progress'])
        self.assertEqual(result['progress']['stopped_reason'], 'token_limit')
        self.assertEqual(result['budget_stopped']['limit_kind'], 'token_limit')
        self.assertIn('waited_seconds', result)
        stop_calls = [call for call in calls if call[2].endswith('/stop')]
        self.assertEqual(len(stop_calls), 1)
        self.assertEqual(stop_calls[0][1], 'POST')
        self.assertEqual(stop_calls[0][2], '/v1/runs/run-1/stop')
        self.assertEqual(len([c for c in calls if c[1] == 'POST' and c[2] == '/v1/runs']), 1)

        with v.database('operations') as db:
            row = db.execute(
                "SELECT status, error FROM operations WHERE request_id='req-token'"
            ).fetchone()
        self.assertEqual(tuple(row), ('cancelled', 'budget_stopped: token_limit'))
        state = b.get_bot_run_budget_state('alpha', request_id='req-token')
        self.assertTrue(state['store_available'])
        self.assertEqual(state['count'], 1)
        row = state['states'][0]
        self.assertEqual(row['state'], 'stopped')
        self.assertEqual(row['limit_kind'], 'token_limit')
        self.assertEqual(row['limit_value'], 100)
        self.assertEqual(row['stopped_reason'], 'token_limit')
        self.assertEqual(row['observed']['tokens'], 125)
        self.assertEqual(row['progress']['tokens'], 125)
        self.assertEqual(row['progress']['run_id'], 'run-1')
        self.assertEqual(row['progress']['session_id'], 'sess-1')
        self.assertTrue(row['progress']['stop_requested'])
        self.assertEqual(row['progress']['stop_outcome'], 'cancelled')
        self.assertEqual(row['progress']['saved_progress'], True)
        self.assertNotIn('PROMPT_SECRET', json.dumps(state))

        with mock.patch.object(
            b, '_api', new_callable=mock.AsyncMock,
            side_effect=AssertionError('replay must not dispatch or stop again'),
        ) as api:
            replay = self.call(b.ask_bot(
                'alpha', 'hello token=PROMPT_SECRET', request_id='req-token',
                wait_seconds=5,
            ))
            api.assert_not_awaited()
        self.assertTrue(replay['replayed'])
        self.assertEqual(replay['status'], 'cancelled')
        self.assertEqual(replay['code'], 'budget_exceeded')
        self.assertEqual(replay['state'], 'stopped')
        self.assertEqual(replay['limit_kind'], 'token_limit')
        self.assertEqual(replay['limit_value'], 100)
        self.assertEqual(replay['observed']['tokens'], 125)
        self.assertEqual(replay['progress']['tokens'], 125)
        self.assertEqual(replay['progress']['run_id'], 'run-1')

        stop_calls = []

        async def observe_transport(bot, method, path, **kwargs):
            if method == 'GET' and path == '/v1/runs/run-1':
                return {
                    'run_id': 'run-1', 'session_id': 'sess-1', 'status': 'running',
                    'usage': {'total_tokens': 125},
                }
            if method == 'POST' and path == '/v1/runs/run-1/stop':
                stop_calls.append((bot, path))
                return {'status': 'cancelled'}
            raise AssertionError('unexpected API call ' + method + ' ' + path)

        with mock.patch.object(b, '_api', side_effect=observe_transport):
            observed = self.call(b.get_bot_run('alpha', 'run-1'))
            observed_again = self.call(b.get_bot_run('alpha', 'run-1'))
        self.assertEqual(stop_calls, [])
        for observation in (observed, observed_again):
            self.assertEqual(observation['status'], 'cancelled')
            self.assertEqual(observation['code'], 'budget_exceeded')
            self.assertEqual(observation['limit_kind'], 'token_limit')
            self.assertEqual(observation['limit_value'], 100)
        state = b.get_bot_run_budget_state('alpha', request_id='req-token')
        self.assertEqual(state['states'][0]['state'], 'stopped')
        self.assertTrue(state['states'][0]['progress']['stop_requested'])

    def test_token_limit_get_bot_run_stops_once_with_input_output_fallback(self):
        self.write_key()
        self.write_budget(default={'token_limit': 100})
        with mock.patch.object(
            b, '_api', new_callable=mock.AsyncMock,
            return_value={'run_id': 'run-1', 'session_id': 'sess-1', 'status': 'running'},
        ):
            first = self.call(b.ask_bot('alpha', 'hello', request_id='req-get'))
        self.assertEqual(first['status'], 'running')
        stop_calls = []

        async def transport(bot, method, path, **kwargs):
            if method == 'GET' and path == '/v1/runs/run-1':
                return {
                    'run_id': 'run-1', 'session_id': 'sess-1', 'status': 'running',
                    'usage': {'input_tokens': 70, 'output_tokens': 30},
                }
            if method == 'POST' and path == '/v1/runs/run-1/stop':
                stop_calls.append((bot, path))
                return {'status': 'stopping'}
            raise AssertionError('unexpected API call ' + method + ' ' + path)

        with mock.patch.object(b, '_api', side_effect=transport):
            result = self.call(b.get_bot_run('alpha', 'run-1'))
        self.assertEqual(len(stop_calls), 1)
        self.assertEqual(result['status'], 'cancelled')
        self.assertEqual(result['code'], 'budget_exceeded')
        self.assertEqual(result['state'], 'stopped')
        self.assertEqual(result['limit_kind'], 'token_limit')
        self.assertEqual(result['limit_value'], 100)
        self.assertEqual(result['observed']['tokens'], 100)
        self.assertEqual(result['observed']['token']['source'],
                         'usage.input_tokens+output_tokens')
        self.assertEqual(result['progress']['tokens'], 100)
        self.assertTrue(result['progress']['saved_progress'])
        with v.database('operations') as db:
            row = db.execute(
                "SELECT status, error FROM operations WHERE request_id='req-get'"
            ).fetchone()
        self.assertEqual(tuple(row), ('cancelled', 'budget_stopped: token_limit'))

        stop_calls = []

        async def observe_transport(bot, method, path, **kwargs):
            if method == 'GET' and path == '/v1/runs/run-1':
                return {
                    'run_id': 'run-1', 'session_id': 'sess-1', 'status': 'running',
                    'usage': {'input_tokens': 70, 'output_tokens': 30},
                }
            if method == 'POST' and path == '/v1/runs/run-1/stop':
                stop_calls.append((bot, path))
                return {'status': 'cancelled'}
            raise AssertionError('unexpected API call ' + method + ' ' + path)

        with mock.patch.object(b, '_api', side_effect=observe_transport):
            second = self.call(b.get_bot_run('alpha', 'run-1'))
        self.assertEqual(stop_calls, [])
        self.assertEqual(second['status'], 'cancelled')
        self.assertEqual(second['limit_kind'], 'token_limit')
        state = b.get_bot_run_budget_state('alpha', request_id='req-get')
        self.assertEqual(state['states'][0]['state'], 'stopped')
        self.assertEqual(state['states'][0]['limit_kind'], 'token_limit')

    def test_token_limit_under_limit_continues_and_cache_not_added(self):
        self.write_key()
        self.write_budget(default={'token_limit': 100})
        stop_calls = []
        gets = [
            {
                'run_id': 'run-under', 'session_id': 'sess-under', 'status': 'running',
                'usage': {'total_tokens': 50, 'cache_read_tokens': 5000,
                          'cache_write_tokens': 5000},
            },
            {
                'run_id': 'run-under', 'session_id': 'sess-under', 'status': 'completed',
                'output': 'done', 'usage': {'total_tokens': 99},
            },
        ]

        async def transport(bot, method, path, **kwargs):
            if method == 'POST' and path == '/v1/runs':
                return {'run_id': 'run-under', 'session_id': 'sess-under', 'status': 'running'}
            if method == 'GET' and path == '/v1/runs/run-under':
                return dict(gets.pop(0))
            if method == 'POST' and path == '/v1/runs/run-under/stop':
                stop_calls.append(path)
                return {'status': 'cancelled'}
            raise AssertionError('unexpected API call ' + method + ' ' + path)

        with mock.patch.object(b, '_api', side_effect=transport), \
                mock.patch.object(v, 'POLL_INTERVAL_SECONDS', 0):
            result = self.call(b.ask_bot(
                'alpha', 'hello', request_id='req-under', wait_seconds=5,
            ))
        self.assertEqual(stop_calls, [])
        self.assertEqual(result['status'], 'completed')
        self.assertEqual(result['result'], 'done')
        self.assertNotIn('code', result)
        with v.database('operations') as db:
            row = db.execute(
                "SELECT status, error FROM operations WHERE request_id='req-under'"
            ).fetchone()
        self.assertEqual(tuple(row), ('completed', ''))
        state = b.get_bot_run_budget_state('alpha', request_id='req-under')
        self.assertTrue(state['store_available'])
        row = state['states'][0]
        self.assertEqual(row['state'], 'active')
        self.assertIsNone(row['limit_kind'])
        self.assertEqual(row['observed']['tokens'], 99)
        self.assertTrue(row['observed']['token']['available'])
        self.assertEqual(row['observed']['token']['source'], 'usage.total_tokens')
        self.assertEqual(row['progress']['tokens'], 99)

    def test_token_limit_missing_or_cache_only_evidence_no_false_stop(self):
        self.write_key()
        self.write_budget(default={'token_limit': 100})
        stop_calls = []
        gets = [
            {
                'run_id': 'run-none', 'status': 'running',
                'usage': {'cache_read_tokens': 900, 'cache_write_tokens': 900},
            },
            {'run_id': 'run-none', 'status': 'completed', 'output': 'done'},
        ]

        async def transport(bot, method, path, **kwargs):
            if method == 'POST' and path == '/v1/runs':
                return {'run_id': 'run-none', 'status': 'running'}
            if method == 'GET' and path == '/v1/runs/run-none':
                return dict(gets.pop(0))
            if method == 'POST' and path == '/v1/runs/run-none/stop':
                stop_calls.append(path)
                return {'status': 'cancelled'}
            raise AssertionError('unexpected API call ' + method + ' ' + path)

        with mock.patch.object(b, '_api', side_effect=transport), \
                mock.patch.object(v, 'POLL_INTERVAL_SECONDS', 0):
            result = self.call(b.ask_bot(
                'alpha', 'hello', request_id='req-none', wait_seconds=5,
            ))
        self.assertEqual(stop_calls, [])
        self.assertEqual(result['status'], 'completed')
        self.assertEqual(result['result'], 'done')
        state = b.get_bot_run_budget_state('alpha', request_id='req-none')
        row = state['states'][0]
        self.assertEqual(row['state'], 'active')
        self.assertIsNone(row['observed']['tokens'])
        self.assertNotEqual(row['observed']['tokens'], 0)
        self.assertFalse(row['observed']['token']['available'])
        self.assertEqual(row['observed']['token']['source'], 'unavailable')
        self.assertIn('cache tokens ignored', row['observed']['token']['reason'])
        self.assertIn('token_limit', row['unavailable_limits'])
        self.assertIn('token_limit', row['unsupported_limits'])
        self.assertIn('token_limit', row['observed']['unavailable_limits'])
        self.assertTrue(row['unavailable_evidence']['token_limit'])
        self.assertIn('token_limit', row['progress']['unavailable_limits'])
        self.assertTrue(row['progress']['unavailable_evidence']['token_limit'])

    def test_usage_extraction_priority_cache_exclusion_and_malformed_inputs(self):
        self.write_budget(default={'token_limit': 100})
        stopped_cases = [
            ('usage-total', {'usage': {'total_tokens': 150}}, 150, 'usage.total_tokens'),
            ('metrics-total', {'metrics': {'total_tokens': 150}}, 150, 'metrics.total_tokens'),
            ('run-total', {'total_tokens': 150}, 150, 'run_data.total_tokens'),
            ('fallback', {'usage': {'input_tokens': 60, 'output_tokens': 40}},
             100, 'usage.input_tokens+output_tokens'),
        ]
        for name, data, expected, source in stopped_cases:
            with self.subTest(case=name):
                decision = rb.evaluate_run(
                    'alpha', 'req-' + name, data=dict(data, status='running'),
                    run_id='run-' + name,
                )
                self.assertEqual(decision['state'], 'stopped')
                self.assertEqual(decision['limit_kind'], 'token_limit')
                self.assertEqual(decision['limit_value'], 100)
                self.assertEqual(decision['observed']['tokens'], expected)
                self.assertEqual(decision['observed']['token']['source'], source)
                self.assertTrue(decision['observed']['token']['available'])

        active_cases = [
            ('fallback-under', {'usage': {'input_tokens': 40, 'output_tokens': 30}},
             70, 'usage.input_tokens+output_tokens'),
            ('cache-not-added', {'usage': {
                'total_tokens': 50, 'cache_read_tokens': 10000,
                'cache_write_tokens': 5000,
            }}, 50, 'usage.total_tokens'),
            ('valid-zero', {'usage': {'total_tokens': 0}},
             0, 'usage.total_tokens'),
        ]
        for name, data, expected, source in active_cases:
            with self.subTest(case=name):
                decision = rb.evaluate_run(
                    'alpha', 'req-' + name, data=dict(data, status='running'),
                    run_id='run-' + name,
                )
                self.assertEqual(decision['state'], 'active')
                self.assertIsNone(decision['limit_kind'])
                self.assertEqual(decision['observed']['tokens'], expected)
                self.assertEqual(decision['observed']['token']['source'], source)
                self.assertTrue(decision['observed']['token']['available'])
                self.assertNotIn('token_limit', decision['unavailable_limits'])

        for name, data in [
            ('cache-only', {'usage': {
                'cache_read_tokens': 500, 'cache_write_tokens': 500,
            }}),
            ('malformed', {'usage': {
                'total_tokens': True, 'input_tokens': '60', 'output_tokens': -1,
            }}),
            ('missing', {}),
        ]:
            with self.subTest(case=name):
                decision = rb.evaluate_run(
                    'alpha', 'req-' + name, data=dict(data, status='running'),
                    run_id='run-' + name,
                )
                self.assertEqual(decision['state'], 'active')
                self.assertIsNone(decision['limit_kind'])
                self.assertIsNone(decision['observed']['tokens'])
                self.assertFalse(decision['observed']['token']['available'])
                self.assertEqual(decision['observed']['token']['source'], 'unavailable')
                self.assertIn('token_limit', decision['unavailable_limits'])
                self.assertTrue(decision['unavailable_evidence']['token_limit'])

    # ------------------------------------------------------------------
    # 4. Turn limit enforcement
    # ------------------------------------------------------------------
    def test_turn_limit_run_data_under_then_at_limit_stops_once(self):
        self.write_key()
        self.write_budget(default={'turn_limit': 3})
        stop_calls = []
        gets = [
            {
                'run_id': 'run-turn', 'session_id': 'sess-turn', 'status': 'running',
                'usage': {'turns': 2},
            },
            {
                'run_id': 'run-turn', 'session_id': 'sess-turn', 'status': 'running',
                'usage': {'turn_count': 3},
            },
        ]

        async def transport(bot, method, path, **kwargs):
            if method == 'POST' and path == '/v1/runs':
                return {'run_id': 'run-turn', 'session_id': 'sess-turn', 'status': 'running'}
            if method == 'GET' and path == '/v1/runs/run-turn':
                return dict(gets.pop(0))
            if method == 'POST' and path == '/v1/runs/run-turn/stop':
                stop_calls.append((bot, path))
                return {'status': 'cancelled'}
            raise AssertionError('unexpected API call ' + method + ' ' + path)

        with mock.patch.object(b, '_api', side_effect=transport), \
                mock.patch.object(v, 'POLL_INTERVAL_SECONDS', 0):
            result = self.call(b.ask_bot(
                'alpha', 'hello', request_id='req-turn', wait_seconds=5,
            ))
        self.assertEqual(len(stop_calls), 1)
        self.assertEqual(result['status'], 'cancelled')
        self.assertEqual(result['code'], 'budget_exceeded')
        self.assertEqual(result['error'], 'budget_stopped: turn_limit')
        self.assertEqual(result['limit_kind'], 'turn_limit')
        self.assertEqual(result['state'], 'stopped')
        self.assertEqual(result['limit_value'], 3)
        self.assertEqual(result['observed']['turns'], 3)
        self.assertEqual(result['observed']['turn']['source'], 'usage.turn_count')
        self.assertEqual(result['progress']['turns'], 3)
        self.assertTrue(result['progress']['saved_progress'])
        with v.database('operations') as db:
            row = db.execute(
                "SELECT status, error FROM operations WHERE request_id='req-turn'"
            ).fetchone()
        self.assertEqual(tuple(row), ('cancelled', 'budget_stopped: turn_limit'))
        state = b.get_bot_run_budget_state('alpha', request_id='req-turn')
        row = state['states'][0]
        self.assertEqual(row['state'], 'stopped')
        self.assertEqual(row['limit_kind'], 'turn_limit')
        self.assertEqual(row['limit_value'], 3)
        self.assertEqual(row['observed']['turns'], 3)
        self.assertEqual(row['progress']['turns'], 3)

    def test_turn_limit_state_db_assistant_tool_message_fallback(self):
        self.write_key()
        self.write_budget(default={'turn_limit': 2})
        self.write_messages(self.home, [
            dict(session_id='sess-db', role='user', content='ignored',
                 timestamp='2030-01-01T00:00:00+00:00'),
            dict(session_id='sess-db', role='assistant', content='old',
                 timestamp='2000-01-01T00:00:00+00:00'),
            dict(session_id='other', role='assistant', content='other session',
                 timestamp='2030-01-01T00:00:00+00:00'),
        ])
        with mock.patch.object(
            b, '_api', new_callable=mock.AsyncMock,
            return_value={'run_id': 'run-db', 'session_id': 'sess-db', 'status': 'running'},
        ):
            first = self.call(b.ask_bot('alpha', 'hello', request_id='req-db'))
        self.assertEqual(first['status'], 'running')
        self.write_messages(self.home, [
            dict(session_id='sess-db', role='user', content='ignored',
                 timestamp='2030-01-01T00:00:00+00:00'),
            dict(session_id='sess-db', role='assistant', content='old',
                 timestamp='2000-01-01T00:00:00+00:00'),
            dict(session_id='other', role='assistant', content='other session',
                 timestamp='2030-01-01T00:00:00+00:00'),
            dict(session_id='sess-db', role='assistant', content='RAW_MESSAGE_SENTINEL',
                 timestamp='2030-01-01T00:00:01+00:00'),
            dict(session_id='sess-db', role='tool', content='RAW_TOOL_SENTINEL',
                 tool_name='terminal', timestamp='2030-01-01T00:00:02+00:00'),
        ])
        stop_calls = []

        async def transport(bot, method, path, **kwargs):
            if method == 'GET' and path == '/v1/runs/run-db':
                return {'run_id': 'run-db', 'session_id': 'sess-db', 'status': 'running'}
            if method == 'POST' and path == '/v1/runs/run-db/stop':
                stop_calls.append((bot, path))
                return {'status': 'cancelled'}
            raise AssertionError('unexpected API call ' + method + ' ' + path)

        with mock.patch.object(b, '_api', side_effect=transport):
            result = self.call(b.get_bot_run('alpha', 'run-db'))
        self.assertEqual(len(stop_calls), 1)
        self.assertEqual(result['status'], 'cancelled')
        self.assertEqual(result['limit_kind'], 'turn_limit')
        self.assertEqual(result['limit_value'], 2)
        self.assertEqual(result['observed']['turns'], 2)
        self.assertIn('profile_state_messages',
                      result['observed']['turn']['source'])
        self.assertEqual(result['progress']['turns'], 2)
        state = b.get_bot_run_budget_state('alpha', request_id='req-db')
        row = state['states'][0]
        self.assertEqual(row['state'], 'stopped')
        self.assertEqual(row['limit_kind'], 'turn_limit')
        self.assertEqual(row['observed']['turns'], 2)
        serialized = json.dumps(state)
        self.assertNotIn('RAW_MESSAGE_SENTINEL', serialized)
        self.assertNotIn('RAW_TOOL_SENTINEL', serialized)

    def test_turn_limit_variants_and_missing_or_untrusted_evidence(self):
        self.write_budget(default={'turn_limit': 1})
        for field in ('turn_count', 'turns', 'iterations', 'api_calls'):
            with self.subTest(field=field):
                decision = rb.evaluate_run(
                    'alpha', 'req-field-' + field,
                    data={'status': 'running', 'usage': {field: 1}},
                    run_id='run-field-' + field,
                )
                self.assertEqual(decision['state'], 'stopped')
                self.assertEqual(decision['limit_kind'], 'turn_limit')
                self.assertEqual(decision['limit_value'], 1)
                self.assertEqual(decision['observed']['turns'], 1)
                self.assertEqual(decision['observed']['turn']['source'], 'usage.' + field)

        over = rb.evaluate_run(
            'alpha', 'req-turn-over',
            data={'status': 'running', 'usage': {'iterations': 5}},
            run_id='run-turn-over',
        )
        self.assertEqual(over['state'], 'stopped')
        self.assertEqual(over['limit_kind'], 'turn_limit')
        self.assertEqual(over['observed']['turns'], 5)
        self.assertEqual(over['observed']['turn']['source'], 'usage.iterations')

        under = rb.evaluate_run(
            'alpha', 'req-turn-zero',
            data={'status': 'running', 'usage': {'turn_count': 0}},
            run_id='run-turn-zero',
        )
        self.assertEqual(under['state'], 'active')
        self.assertEqual(under['observed']['turns'], 0)
        self.assertTrue(under['observed']['turn']['available'])

        missing = rb.evaluate_run(
            'alpha', 'req-turn-missing', data={'status': 'running'},
            run_id='run-turn-missing',
        )
        self.assertEqual(missing['state'], 'active')
        self.assertIsNone(missing['observed']['turns'])
        self.assertFalse(missing['observed']['turn']['available'])
        self.assertIn('turn_limit', missing['unavailable_limits'])
        self.assertTrue(missing['unavailable_evidence']['turn_limit'])

        external = self.root / 'external_state.db'
        self._write_db(external, [MESSAGES_SCHEMA], [
            ('messages', dict(
                session_id='sess-untrusted', role='assistant',
                content='STATE_SECRET', timestamp='2030-01-01T00:00:00+00:00',
            )),
        ])
        (self.home / 'state.db').symlink_to(external)
        untrusted = rb.evaluate_run(
            'alpha', 'req-turn-untrusted',
            data={'status': 'running', 'session_id': 'sess-untrusted'},
            run_id='run-turn-untrusted', started_at='2026-01-01T00:00:00+00:00',
        )
        self.assertEqual(untrusted['state'], 'active')
        self.assertIsNone(untrusted['observed']['turns'])
        self.assertFalse(untrusted['observed']['turn']['available'])
        self.assertIn('turn_limit', untrusted['unavailable_limits'])
        self.assertIn('untrusted', untrusted['observed']['turn']['reason'].lower())
        self.assertNotIn('STATE_SECRET', json.dumps(untrusted))

    def test_turn_limit_missing_evidence_integration_no_false_stop(self):
        self.write_key()
        self.write_budget(default={'turn_limit': 2})
        stop_calls = []
        gets = [
            {'run_id': 'run-none', 'status': 'running'},
            {'run_id': 'run-none', 'status': 'completed', 'output': 'done'},
        ]

        async def transport(bot, method, path, **kwargs):
            if method == 'POST' and path == '/v1/runs':
                return {'run_id': 'run-none', 'status': 'running'}
            if method == 'GET' and path == '/v1/runs/run-none':
                return dict(gets.pop(0))
            if method == 'POST' and path == '/v1/runs/run-none/stop':
                stop_calls.append(path)
                return {'status': 'cancelled'}
            raise AssertionError('unexpected API call ' + method + ' ' + path)

        with mock.patch.object(b, '_api', side_effect=transport), \
                mock.patch.object(v, 'POLL_INTERVAL_SECONDS', 0):
            result = self.call(b.ask_bot(
                'alpha', 'hello', request_id='req-turn-none', wait_seconds=5,
            ))
        self.assertEqual(stop_calls, [])
        self.assertEqual(result['status'], 'completed')
        self.assertEqual(result['result'], 'done')
        row = b.get_bot_run_budget_state(
            'alpha', request_id='req-turn-none'
        )['states'][0]
        self.assertEqual(row['state'], 'active')
        self.assertIsNone(row['observed']['turns'])
        self.assertFalse(row['observed']['turn']['available'])
        self.assertIn('turn_limit', row['unavailable_limits'])
        self.assertTrue(row['unavailable_evidence']['turn_limit'])

    # ------------------------------------------------------------------
    # 5. Time limit enforcement
    # ------------------------------------------------------------------
    def test_time_limit_clock_boundaries_stop_once_and_recent_run_not_stopped(self):
        self.write_key()
        self.write_budget(default={'time_limit_seconds': 60})
        start = '2026-01-01T00:00:00+00:00'
        with mock.patch.object(w, 'now', return_value=start), \
                mock.patch.object(
                    b, '_api', new_callable=mock.AsyncMock,
                    return_value={
                        'run_id': 'run-time', 'session_id': 'sess-time',
                        'status': 'running',
                    },
                ):
            first = self.call(b.ask_bot('alpha', 'hello', request_id='req-time'))
        self.assertEqual(first['status'], 'running')
        state0 = b.get_bot_run_budget_state('alpha', request_id='req-time')['states'][0]
        self.assertEqual(state0['state'], 'active')
        self.assertEqual(state0['progress']['time_seconds'], 0.0)

        stop_calls = []

        async def transport(bot, method, path, **kwargs):
            if method == 'GET' and path == '/v1/runs/run-time':
                return {'run_id': 'run-time', 'session_id': 'sess-time',
                        'status': 'running'}
            if method == 'POST' and path == '/v1/runs/run-time/stop':
                stop_calls.append((bot, path))
                return {'status': 'cancelled'}
            raise AssertionError('unexpected API call ' + method + ' ' + path)

        with mock.patch.object(w, 'now', return_value='2026-01-01T00:00:59+00:00'), \
                mock.patch.object(b, '_api', side_effect=transport):
            recent = self.call(b.get_bot_run('alpha', 'run-time'))
        self.assertEqual(stop_calls, [])
        self.assertEqual(recent['status'], 'running')
        row = b.get_bot_run_budget_state('alpha', request_id='req-time')['states'][0]
        self.assertEqual(row['state'], 'active')
        self.assertAlmostEqual(row['observed']['time_seconds'], 59.0, places=3)
        self.assertAlmostEqual(row['progress']['time_seconds'], 59.0, places=3)

        stop_calls = []
        with mock.patch.object(w, 'now', return_value='2026-01-01T00:01:00+00:00'), \
                mock.patch.object(b, '_api', side_effect=transport):
            boundary = self.call(b.get_bot_run('alpha', 'run-time'))
        self.assertEqual(len(stop_calls), 1)
        self.assertEqual(boundary['status'], 'cancelled')
        self.assertEqual(boundary['code'], 'budget_exceeded')
        self.assertEqual(boundary['error'], 'budget_stopped: time_limit_seconds')
        self.assertEqual(boundary['limit_kind'], 'time_limit_seconds')
        self.assertEqual(boundary['state'], 'stopped')
        self.assertEqual(boundary['limit_value'], 60)
        self.assertAlmostEqual(boundary['observed']['time_seconds'], 60.0, places=3)
        self.assertAlmostEqual(boundary['progress']['time_seconds'], 60.0, places=3)
        self.assertTrue(boundary['progress']['saved_progress'])
        with v.database('operations') as db:
            op_row = db.execute(
                "SELECT status, error FROM operations WHERE request_id='req-time'"
            ).fetchone()
        self.assertEqual(tuple(op_row), ('cancelled', 'budget_stopped: time_limit_seconds'))
        state = b.get_bot_run_budget_state('alpha', request_id='req-time')['states'][0]
        self.assertEqual(state['state'], 'stopped')
        self.assertEqual(state['limit_kind'], 'time_limit_seconds')
        self.assertEqual(state['limit_value'], 60)
        self.assertAlmostEqual(state['observed']['time_seconds'], 60.0, places=3)
        self.assertAlmostEqual(state['progress']['time_seconds'], 60.0, places=3)
        self.assertEqual(state['progress']['stopped_reason'], 'time_limit_seconds')
        self.assertTrue(state['progress']['stop_requested'])

        stop_calls = []

        async def observe_transport(bot, method, path, **kwargs):
            if method == 'GET' and path == '/v1/runs/run-time':
                return {'run_id': 'run-time', 'session_id': 'sess-time',
                        'status': 'running'}
            if method == 'POST' and path == '/v1/runs/run-time/stop':
                stop_calls.append((bot, path))
                return {'status': 'cancelled'}
            raise AssertionError('unexpected API call ' + method + ' ' + path)

        with mock.patch.object(w, 'now', return_value='2026-01-01T00:02:00+00:00'), \
                mock.patch.object(b, '_api', side_effect=observe_transport):
            later = self.call(b.get_bot_run('alpha', 'run-time'))
        self.assertEqual(stop_calls, [])
        self.assertEqual(later['status'], 'cancelled')
        self.assertEqual(later['limit_kind'], 'time_limit_seconds')
        state = b.get_bot_run_budget_state('alpha', request_id='req-time')['states'][0]
        self.assertEqual(state['state'], 'stopped')
        self.assertAlmostEqual(state['observed']['time_seconds'], 60.0, places=3)

    def test_time_limit_missing_start_evidence_is_unavailable_not_stop(self):
        self.write_budget(default={'time_limit_seconds': 60})
        decision = rb.evaluate_run(
            'alpha', 'req-time-unavailable',
            data={'status': 'running'}, run_id='run-time-unavailable',
            started_at='not-a-timestamp',
            now_iso='2026-01-01T00:01:00+00:00',
        )
        self.assertEqual(decision['state'], 'active')
        self.assertIsNone(decision['limit_kind'])
        self.assertIsNone(decision['observed']['time_seconds'])
        self.assertFalse(decision['observed']['time']['available'])
        self.assertIn('time_limit_seconds', decision['unavailable_limits'])
        self.assertTrue(decision['unavailable_evidence']['time_limit_seconds'])

    # ------------------------------------------------------------------
    # 6. State tool, persistence, redaction and edges
    # ------------------------------------------------------------------
    def test_state_tool_validation_and_absent_store_no_writes(self):
        for run_id in (
            42, None, '   ', '../bad', 'bad space', 'x' * 129,
            'bad/run', 'bad\nrun',
        ):
            with self.subTest(run_id=run_id):
                with self.assertRaises(b.BridgeError):
                    b.get_bot_run_budget_state('alpha', run_id=run_id)
        for request_id in (
            42, None, ' ', 'bad id', 'bad\tid', 'bad\nid', 'é', 'x' * 256,
        ):
            with self.subTest(request_id=request_id):
                with self.assertRaises(b.BridgeError):
                    b.get_bot_run_budget_state('alpha', request_id=request_id)
        self.assertFalse(b.BASE.exists())
        result = b.get_bot_run_budget_state('alpha', run_id='Run-2026.12:01_ok')
        self.assertEqual(result['states'], [])
        self.assertEqual(result['count'], 0)
        self.assertFalse(result['store_available'])
        self.assertEqual(result['unavailable_reason'],
                         'Run budget state store is not present')
        self.assertFalse(b.BASE.exists())

    def test_state_tool_lookup_by_run_and_request_and_recent_bound(self):
        self.write_budget(default={'token_limit': 100})
        base = datetime(2026, 1, 1, tzinfo=timezone.utc)
        for index in range(55):
            rb.create_run_state(
                'alpha', f'req-{index:03d}', run_id=f'run-{index:03d}',
                session_id=f'sess-{index:03d}',
                started_at=(base + timedelta(seconds=index)).isoformat(),
            )
        listed = b.get_bot_run_budget_state('alpha')
        self.assertTrue(listed['store_available'])
        self.assertEqual(listed['count'], 50)
        self.assertEqual(len(listed['states']), 50)
        self.assertEqual(listed['states'][0]['request_id'], 'req-054')
        self.assertEqual(listed['states'][-1]['request_id'], 'req-005')
        self.assertEqual(
            len({item['request_id'] for item in listed['states']}), 50
        )
        by_run = b.get_bot_run_budget_state('alpha', run_id='run-054')
        self.assertEqual(by_run['count'], 1)
        self.assertEqual(by_run['states'][0]['request_id'], 'req-054')
        self.assertEqual(by_run['states'][0]['bot'], 'alpha')
        by_request = b.get_bot_run_budget_state('alpha', request_id='req-000')
        self.assertEqual(by_request['count'], 1)
        self.assertEqual(by_request['states'][0]['run_id'], 'run-000')
        mismatch = b.get_bot_run_budget_state(
            'alpha', run_id='run-054', request_id='req-000',
        )
        self.assertEqual(mismatch['count'], 0)
        self.assertEqual(mismatch['states'], [])

    def test_state_tool_policy_scope_hidden_bot_and_denial(self):
        self.write_budget(default={'token_limit': 100})
        rb.create_run_state(
            'alpha', 'req-alpha', run_id='run-alpha',
            started_at='2026-01-01T00:00:00+00:00',
        )
        rb.create_run_state(
            'beta', 'req-beta', run_id='run-beta',
            started_at='2026-01-01T00:00:00+00:00',
        )
        unscoped = b.get_bot_run_budget_state('alpha')
        self.assertEqual(unscoped['count'], 1)
        self.assertEqual(unscoped['states'][0]['bot'], 'alpha')
        self.assertNotIn('req-beta', json.dumps(unscoped))
        self.assertNotIn('run-beta', json.dumps(unscoped))

        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        allowed = b.get_bot_run_budget_state('alpha')
        self.assertTrue(allowed['policy_active'])
        self.assertEqual(allowed['count'], 1)
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies access to this bot'):
            b.get_bot_run_budget_state('beta')
        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'])
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: read'):
            b.get_bot_run_budget_state('alpha')
        self.policy(allowed_bots=['alpha'], allowed_tiers={'alpha': ['read']})
        scoped = b.get_bot_run_budget_state('alpha')
        self.assertTrue(scoped['policy_active'])
        self.assertEqual(scoped['count'], 1)

    def test_state_tool_redacts_planted_state_progress_and_errors(self):
        self.write_key()
        self.write_budget(default={'token_limit': 100})
        created = '2026-01-01T00:00:00+00:00'
        with rb._state_db() as db:
            db.execute(
                'INSERT INTO run_states (bot, request_id, run_id, session_id, '
                'budget_revision, budget_json, state, limit_kind, limit_value, '
                'observed_json, progress_json, created_at, updated_at) '
                'VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',
                (
                    'alpha', 'req-raw', 'run-raw', 'sess-raw',
                    'sk-REV_SECRET',
                    json.dumps({'token_limit': 'sk-BUDGET_SECRET'}),
                    'stopped', 'token=KIND_SECRET', 100,
                    json.dumps({
                        'tokens': 5,
                        'token': {
                            'value': 5, 'available': True,
                            'source': 'Bearer OBS_BEARER_SECRET',
                            'reason': 'sk-OBS_SECRET token=EVIDENCE_SECRET',
                        },
                        'unavailable_limits': ['token_limit'],
                        'unavailable_evidence': {
                            'token_limit': 'password=EVIDENCE_PASSWORD',
                        },
                    }),
                    json.dumps({
                        'request_id': 'req-raw', 'run_id': 'run-raw',
                        'route': {
                            'provider': 'sk-PROGRESS_SECRET',
                            'model': 'Bearer PROGRESS_BEARER_SECRET',
                        },
                        'note': 'password=PROGRESS_PASSWORD',
                    }),
                    created, created,
                ),
            )
        secret_values = (
            'REV_SECRET', 'BUDGET_SECRET', 'KIND_SECRET', 'OBS_BEARER_SECRET',
            'OBS_SECRET', 'EVIDENCE_SECRET', 'EVIDENCE_PASSWORD',
            'PROGRESS_SECRET', 'PROGRESS_BEARER_SECRET', 'PROGRESS_PASSWORD',
        )
        result = b.get_bot_run_budget_state('alpha', request_id='req-raw')
        serialized = json.dumps(result)
        for secret in secret_values:
            self.assertNotIn(secret, serialized)
        self.assertIn('[REDACTED]', serialized)
        row = result['states'][0]
        self.assertEqual(row['state'], 'stopped')
        self.assertEqual(row['limit_kind'], 'token=[REDACTED]')
        self.assertEqual(row['budget']['token_limit'], '[REDACTED]')

        with mock.patch.object(
            b, '_atomic_write_text',
            side_effect=OSError(
                'token=AUDIT_TOKEN_SECRET Bearer AUDIT_BEARER_SECRET sk-AUDIT_SK_SECRET'
            ),
        ):
            with self.assertRaises(OSError):
                b.set_bot_run_budget('alpha', token_limit=50, dry_run=False)
        audit = (b.BASE / 'audit.jsonl').read_text()
        for secret in (
            'AUDIT_TOKEN_SECRET', 'AUDIT_BEARER_SECRET', 'AUDIT_SK_SECRET',
        ):
            self.assertNotIn(secret, audit)
        self.assertIn('set_bot_run_budget', audit)

        with mock.patch.object(
            b, '_api', new_callable=mock.AsyncMock,
            side_effect=Exception(
                'token=API_ERROR_SECRET Bearer API_BEARER_SECRET sk-API_SK_SECRET'
            ),
        ):
            failed = self.call(b.ask_bot('alpha', 'prompt token=PROMPT_SECRET',
                                         request_id='req-error'))
        self.assertEqual(failed['status'], 'unknown')
        operations_text = ''
        with v.database('operations') as db:
            row = db.execute(
                "SELECT error, result FROM operations WHERE request_id='req-error'"
            ).fetchone()
            operations_text = json.dumps(dict(row))
        audit = (b.BASE / 'audit.jsonl').read_text()
        for secret in (
            'API_ERROR_SECRET', 'API_BEARER_SECRET', 'API_SK_SECRET',
            'PROMPT_SECRET',
        ):
            self.assertNotIn(secret, json.dumps(failed))
            self.assertNotIn(secret, operations_text)
            self.assertNotIn(secret, audit)

    def test_state_tool_handles_untrusted_malformed_and_unavailable_store(self):
        self.write_budget(default={'token_limit': 100})
        path = b.BASE / rb.STATE_NAME
        external = self.root / 'external_state_secret.db'

        self._write_db(external, [STATE_SCHEMA], [
            ('run_states', dict(
                bot='alpha', request_id='req-ext', run_id='run-ext',
                session_id='', budget_revision='rev',
                budget_json='{"token_limit":100}', state='stopped',
                limit_kind='token_limit', limit_value=100,
                observed_json='{}', progress_json='{"secret":"sk-EXTERNAL_SECRET"}',
                created_at='2026-01-01T00:00:00+00:00',
                updated_at='2026-01-01T00:00:00+00:00',
            )),
        ])
        path.symlink_to(external)
        result = b.get_bot_run_budget_state('alpha')
        self.assertEqual(result['states'], [])
        self.assertEqual(result['count'], 0)
        self.assertFalse(result['store_available'])
        self.assertIn('untrusted', result['unavailable_reason'])
        self.assertNotIn('EXTERNAL_SECRET', json.dumps(result))
        unavailable = rb.evaluate_run(
            'alpha', 'req-eval-untrusted',
            data={'status': 'running', 'usage': {'total_tokens': 500}},
            run_id='run-eval-untrusted',
        )
        self.assertFalse(unavailable['configured'])
        self.assertFalse(unavailable['available'])
        self.assertEqual(unavailable['decision'], 'unavailable')
        self.assertEqual(unavailable['state'], 'unknown')
        self.assertIn('unavailable', unavailable['error'])
        with self.assertRaises(b.BridgeError):
            rb.create_run_state('alpha', 'req-write-untrusted')
        self.assertTrue(path.is_symlink())
        path.unlink()

        os.link(external, path)
        result = b.get_bot_run_budget_state('alpha')
        self.assertFalse(result['store_available'])
        self.assertEqual(result['states'], [])
        self.assertIn('untrusted', result['unavailable_reason'])
        path.unlink()

        path.write_bytes(b'not sqlite token=RAW_STATE_FILE_SECRET')
        os.chmod(path, 0o600)
        result = b.get_bot_run_budget_state('alpha')
        self.assertFalse(result['store_available'])
        self.assertEqual(result['states'], [])
        self.assertNotIn('RAW_STATE_FILE_SECRET', json.dumps(result))
        path.unlink()

        self._write_db(path, ['CREATE TABLE other (id INTEGER);'], [])
        result = b.get_bot_run_budget_state('alpha')
        self.assertFalse(result['store_available'])
        self.assertEqual(result['states'], [])
        self.assertIn('schema', result['unavailable_reason'])
        self.remove_path(path)

        path.mkdir()
        result = b.get_bot_run_budget_state('alpha')
        self.assertFalse(result['store_available'])
        self.assertEqual(result['states'], [])
        self.assertIn('untrusted', result['unavailable_reason'])
        path.rmdir()

    def test_state_tool_preserves_progress_without_prompt_or_result_secrets(self):
        self.write_key()
        self.write_budget(default={'token_limit': 100})
        gets = [
            {'run_id': 'run-redact', 'session_id': 'sess-redact', 'status': 'running',
             'usage': {'total_tokens': 10}},
            {
                'run_id': 'run-redact', 'session_id': 'sess-redact', 'status': 'completed',
                'output': 'RESULT_SENTINEL sk-RESULT_SECRET Bearer RESULT_BEARER',
                'usage': {'total_tokens': 20},
            },
        ]

        async def transport(bot, method, path, **kwargs):
            if method == 'POST' and path == '/v1/runs':
                return {'run_id': 'run-redact', 'session_id': 'sess-redact',
                        'status': 'running'}
            if method == 'GET' and path == '/v1/runs/run-redact':
                return dict(gets.pop(0))
            raise AssertionError('unexpected API call ' + method + ' ' + path)

        with mock.patch.object(b, '_api', side_effect=transport), \
                mock.patch.object(v, 'POLL_INTERVAL_SECONDS', 0):
            result = self.call(b.ask_bot(
                'alpha', 'PROMPT_SENTINEL token=PROMPT_SECRET',
                request_id='req-redact', wait_seconds=5,
            ))
        self.assertEqual(result['status'], 'completed')
        state = b.get_bot_run_budget_state('alpha', request_id='req-redact')
        serialized = json.dumps(state)
        for secret in (
            'PROMPT_SENTINEL', 'PROMPT_SECRET', 'RESULT_SENTINEL',
            'RESULT_SECRET', 'RESULT_BEARER',
        ):
            self.assertNotIn(secret, serialized)
        row = state['states'][0]
        self.assertEqual(row['progress']['tokens'], 20)
        self.assertNotIn('result', row['progress'])
        self.assertNotIn('prompt', row['progress'])
        with v.database('operations') as db:
            op_row = dict(db.execute(
                "SELECT result, error FROM operations WHERE request_id='req-redact'"
            ).fetchone())
        self.assertEqual(json.loads(op_row['result']), 'RESULT_SENTINEL [REDACTED] Bearer [REDACTED]')
        audit = (b.BASE / 'audit.jsonl').read_text()
        for secret in ('PROMPT_SENTINEL', 'PROMPT_SECRET', 'RESULT_SENTINEL',
                       'RESULT_SECRET', 'RESULT_BEARER'):
            self.assertNotIn(secret, audit)

    # ------------------------------------------------------------------
    # 7. Read-only invariants
    # ------------------------------------------------------------------
    def test_read_tools_and_preview_do_not_write_or_call_out_when_base_absent(self):
        before = self.snapshot(self.root)
        self.assertFalse(b.BASE.exists())
        with (
            mock.patch.object(b, '_api',
                              side_effect=AssertionError('live API call')),
            mock.patch.object(b.httpx, 'AsyncClient',
                              side_effect=AssertionError('network client')),
            mock.patch.object(b, '_run_hermes',
                              side_effect=AssertionError('hermes subprocess')),
            mock.patch.object(b.subprocess, 'run',
                              side_effect=AssertionError('subprocess call')),
            mock.patch.object(b, '_provision_key',
                              side_effect=AssertionError('key provisioning')),
            mock.patch.object(w, 'record_audit',
                              side_effect=AssertionError('audit write')),
        ):
            budget = b.get_bot_run_budget('alpha')
            state = b.get_bot_run_budget_state('alpha')
            preview = b.set_bot_run_budget(
                'alpha', token_limit=100, max_concurrent_runs=1,
            )
        self.assertFalse(budget['configured'])
        self.assertFalse(state['store_available'])
        self.assertTrue(preview['dry_run'])
        self.assertFalse(preview['applied'])
        self.assertFalse(b.BASE.exists())
        self.assertEqual(before, self.snapshot(self.root))

    def test_read_tools_and_preview_preserve_existing_fixture_snapshot(self):
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read', 'operate'])
        self.write_budget(
            default={'token_limit': 100},
            bots={'alpha': {'token_limit': 150}},
        )
        rb.create_run_state(
            'alpha', 'req-ro', run_id='run-ro',
            started_at='2026-01-01T00:00:00+00:00',
        )
        before = self.snapshot(self.root)
        config_before = (b.BASE / rb.CONFIG_NAME).read_bytes()
        with (
            mock.patch.object(b, '_api',
                              side_effect=AssertionError('live API call')),
            mock.patch.object(b.httpx, 'AsyncClient',
                              side_effect=AssertionError('network client')),
            mock.patch.object(b, '_run_hermes',
                              side_effect=AssertionError('hermes subprocess')),
            mock.patch.object(b.subprocess, 'run',
                              side_effect=AssertionError('subprocess call')),
            mock.patch.object(b, '_provision_key',
                              side_effect=AssertionError('key provisioning')),
            mock.patch.object(w, 'record_audit',
                              side_effect=AssertionError('audit write')),
        ):
            budget = b.get_bot_run_budget('alpha')
            by_request = b.get_bot_run_budget_state('alpha', request_id='req-ro')
            by_run = b.get_bot_run_budget_state('alpha', run_id='run-ro')
            all_states = b.get_bot_run_budget_state('alpha')
            preview = b.set_bot_run_budget(
                'alpha', token_limit=200, turn_limit=3, dry_run=True,
            )
        self.assertTrue(budget['policy_active'])
        self.assertEqual(budget['effective']['token_limit'],
                         {'value': 150, 'source': 'bot_override'})
        self.assertEqual(by_request['count'], 1)
        self.assertEqual(by_run['count'], 1)
        self.assertEqual(all_states['count'], 1)
        self.assertTrue(preview['dry_run'])
        self.assertFalse(preview['applied'])
        self.assertEqual(preview['after']['token_limit']['value'], 200)
        self.assertEqual((b.BASE / rb.CONFIG_NAME).read_bytes(), config_before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assertEqual(before, self.snapshot(self.root))

    # ------------------------------------------------------------------
    # 7b. Security regressions: strict config, races, URL validation, bounds
    # ------------------------------------------------------------------
    def test_top_level_null_duplicate_missing_and_nonfinite_config_fail_closed(self):
        cases = [
            'null',
            'true',
            '1',
            '"text"',
            '[]',
            '{"version":1,"default":{},"bots":{}} {"extra":1}',
            '{"version":1,"default":{},"default":{"token_limit":1},"bots":{}}',
            '{"version":1,"default":{"token_limit":1,"token_limit":2},"bots":{}}',
            '{"version":1,"default":{},"bots":{},"bots":{"alpha":{"token_limit":1}}}',
            '{"version":1,"default":null,"bots":{}}',
            '{"version":1,"default":{},"bots":{"alpha":null}}',
            '{"version":1,"default":{}}',
            '{"version":1,"bots":{}}',
            '{"version":1,"default":{"token_limit":NaN},"bots":{}}',
            '{"version":1,"default":{"token_limit":Infinity},"bots":{}}',
            '{"version":1,"default":{},"bots":{"Alpha":{"token_limit":1}}}',
            '{"version":1,"default":{},"bots":{"alpha":{"turn_limit":10001}}}',
        ]
        for raw in cases:
            with self.subTest(raw=raw[:90]):
                self.write_raw_config(raw)
                path = b.BASE / rb.CONFIG_NAME
                before = path.read_bytes()
                with self.assertRaisesRegex(b.BridgeError, 'Invalid run budget configuration'):
                    b.get_bot_run_budget('alpha')
                with self.assertRaisesRegex(b.BridgeError, 'Invalid run budget configuration'):
                    b.set_bot_run_budget('alpha', token_limit=10)
                with self.assertRaisesRegex(b.BridgeError, 'Invalid run budget configuration'):
                    b.set_bot_run_budget('alpha', token_limit=10, dry_run=False)
                self.assertEqual(path.read_bytes(), before)
        self.assertFalse((b.BASE / rb.STATE_NAME).exists())
        self.assertNotIn('CONFIG_SECRET', (b.BASE / 'audit.jsonl').read_text())

    def test_null_budget_config_blocks_ask_bot_before_dispatch(self):
        self.write_key()
        self.write_raw_config('null')
        with mock.patch.object(
            b, '_api', new_callable=mock.AsyncMock,
            side_effect=AssertionError('dispatch must not happen'),
        ) as api, mock.patch.object(
            b.subprocess, 'run', side_effect=AssertionError('no subprocess'),
        ), mock.patch.object(
            b.httpx, 'AsyncClient', side_effect=AssertionError('no network'),
        ):
            with self.assertRaisesRegex(b.BridgeError, 'Invalid run budget configuration'):
                self.call(b.ask_bot('alpha', 'hello', request_id='req-null-config'))
            api.assert_not_awaited()
        with v.database('operations') as db:
            self.assertIsNone(db.execute(
                "SELECT 1 FROM operations WHERE request_id='req-null-config'"
            ).fetchone())
        self.assertFalse((b.BASE / 'audit.jsonl').read_text().count('CONFIG_SECRET'))

    def test_untrusted_base_directory_and_oversized_expected_revision(self):
        external = self.root / 'external_budget_dir'
        external.mkdir(mode=0o700)
        (external / rb.CONFIG_NAME).write_text(json.dumps({
            'version': 1, 'default': {'token_limit': 10}, 'bots': {},
        }))
        os.chmod(external / rb.CONFIG_NAME, 0o600)
        b.BASE.symlink_to(external)
        with self.assertRaisesRegex(b.BridgeError, 'untrusted'):
            b.get_bot_run_budget('alpha')
        with self.assertRaisesRegex(b.BridgeError, 'untrusted'):
            b.set_bot_run_budget('alpha', token_limit=20)
        state = b.get_bot_run_budget_state('alpha')
        self.assertFalse(state['store_available'])
        self.assertIn('untrusted', state['unavailable_reason'])
        self.assertTrue(b.BASE.is_symlink())
        self.assertFalse((external / rb.STATE_NAME).exists())
        b.BASE.unlink()

        b.BASE.mkdir(mode=0o755)
        os.chmod(b.BASE, 0o755)
        with self.assertRaisesRegex(b.BridgeError, 'untrusted'):
            b.set_bot_run_budget('alpha', token_limit=20, dry_run=False)
        self.assertFalse((b.BASE / rb.CONFIG_NAME).exists())
        os.chmod(b.BASE, 0o700)

        with self.assertRaisesRegex(b.BridgeError, 'expected_revision'):
            b.set_bot_run_budget('alpha', token_limit=10, expected_revision='r' * 300)

    def test_claim_stop_is_atomic_single_claim_under_concurrency(self):
        self.write_budget(default={'token_limit': 10})
        rb.create_run_state(
            'alpha', 'req-race-stop', run_id='run-race-stop',
            started_at='2026-01-01T00:00:00+00:00',
        )
        decision = rb.evaluate_run(
            'alpha', 'req-race-stop',
            data={'status': 'running', 'usage': {'total_tokens': 11}},
            run_id='run-race-stop',
            started_at='2026-01-01T00:00:00+00:00',
            now_iso='2026-01-01T00:00:01+00:00',
        )
        self.assertEqual(decision['state'], 'stopped')
        self.assertFalse(decision['progress'].get('stop_requested'))

        original = rb._get_row
        first_inside = threading.Event()
        second_entered = threading.Event()
        calls = []
        guard = threading.Lock()

        def wrapped(db, bot, request_id):
            with guard:
                calls.append(1)
                index = len(calls)
            if index == 2:
                second_entered.set()
            row = original(db, bot, request_id)
            if index == 1:
                first_inside.set()
                second_entered.wait(0.4)
            return row

        results = []
        with mock.patch.object(rb, '_get_row', side_effect=wrapped):
            first = threading.Thread(target=lambda: results.append(
                rb.claim_stop('alpha', 'req-race-stop')))
            first.start()
            self.assertTrue(first_inside.wait(2))
            second = threading.Thread(target=lambda: results.append(
                rb.claim_stop('alpha', 'req-race-stop')))
            second.start()
            first.join(5)
            second.join(5)
        self.assertFalse(first.is_alive())
        self.assertFalse(second.is_alive())
        self.assertEqual(len(results), 2)
        self.assertEqual(results.count(True), 1)
        self.assertEqual(results.count(False), 1)
        state = b.get_bot_run_budget_state('alpha', request_id='req-race-stop')
        self.assertTrue(state['states'][0]['progress']['stop_requested'])

    def test_budget_stop_rejects_unvalidated_run_id_path_injection(self):
        self.write_key()
        self.write_budget(default={'token_limit': 5})
        calls = []

        async def transport(bot, method, path, **kwargs):
            calls.append((method, path))
            if method == 'POST' and path == '/v1/runs':
                return {
                    'run_id': '../escape', 'session_id': 'sess-escape',
                    'status': 'running', 'usage': {'total_tokens': 10},
                }
            raise AssertionError('unexpected API call ' + method + ' ' + path)

        with mock.patch.object(b, '_api', side_effect=transport):
            result = self.call(b.ask_bot('alpha', 'hello', request_id='req-bad-run'))
        self.assertEqual(result['state'], 'stopped')
        self.assertEqual(result['code'], 'budget_exceeded')
        self.assertFalse([call for call in calls if call[1].endswith('/stop')])
        self.assertFalse([call for call in calls if '..' in call[1]])
        state = b.get_bot_run_budget_state('alpha', request_id='req-bad-run')
        self.assertEqual(state['states'][0]['state'], 'stopped')
        self.assertFalse(state['states'][0]['progress'].get('stop_requested'))

    def test_budget_stop_error_is_single_attempt_redacted_and_not_completed(self):
        self.write_key()
        self.write_budget(default={'token_limit': 5})
        stop_calls = []

        async def transport(bot, method, path, **kwargs):
            if method == 'POST' and path == '/v1/runs':
                return {'run_id': 'run-stop-err', 'session_id': 'sess-stop-err',
                        'status': 'running'}
            if method == 'GET' and path == '/v1/runs/run-stop-err':
                return {'run_id': 'run-stop-err', 'session_id': 'sess-stop-err',
                        'status': 'running', 'usage': {'total_tokens': 9}}
            if method == 'POST' and path == '/v1/runs/run-stop-err/stop':
                stop_calls.append(path)
                return {'error': 'gateway failed token=STOP_SECRET Bearer STOP_BEARER'}
            raise AssertionError('unexpected API call ' + method + ' ' + path)

        with mock.patch.object(b, '_api', side_effect=transport), \
                mock.patch.object(v, 'POLL_INTERVAL_SECONDS', 0):
            result = self.call(b.ask_bot(
                'alpha', 'prompt=PROMPT_SECRET', request_id='req-stop-err',
                wait_seconds=5,
            ))
        self.assertEqual(len(stop_calls), 1)
        self.assertNotEqual(result['status'], 'completed')
        self.assertEqual(result['state'], 'stopped')
        self.assertEqual(result['code'], 'budget_exceeded')
        for text in (json.dumps(result), (b.BASE / 'audit.jsonl').read_text()):
            self.assertNotIn('STOP_SECRET', text)
            self.assertNotIn('STOP_BEARER', text)
            self.assertNotIn('PROMPT_SECRET', text)
        state = b.get_bot_run_budget_state('alpha', request_id='req-stop-err')
        self.assertEqual(state['states'][0]['state'], 'stopped')
        self.assertIn('stop_error', state['states'][0]['progress'])
        self.assertNotIn('STOP_SECRET', json.dumps(state))
        self.assertNotIn('STOP_BEARER', json.dumps(state))

        with mock.patch.object(
            b, '_api', new_callable=mock.AsyncMock,
            side_effect=AssertionError('replay must not stop again'),
        ) as api:
            replay = self.call(b.ask_bot(
                'alpha', 'prompt=PROMPT_SECRET', request_id='req-stop-err',
                wait_seconds=5,
            ))
            api.assert_not_awaited()
        self.assertTrue(replay['replayed'])
        self.assertEqual(len(stop_calls), 1)
        self.assertEqual(replay['state'], 'stopped')

    def test_replay_completes_pending_budget_stop_at_most_once(self):
        self.write_key()
        self.write_budget(default={'token_limit': 10})
        digest = hashlib.sha256(
            json.dumps(['hello', '', '', False]).encode()
        ).hexdigest()
        self.write_operations([self.op(
            request_id='req-crash-stop', payload_hash=digest,
            status='running', run_id='run-crash-stop', session_id='sess-crash',
        )])
        rb.create_run_state(
            'alpha', 'req-crash-stop', run_id='run-crash-stop',
            session_id='sess-crash',
            started_at='2026-01-01T00:00:00+00:00',
        )
        decision = rb.evaluate_run(
            'alpha', 'req-crash-stop',
            data={'status': 'running', 'usage': {'total_tokens': 11}},
            run_id='run-crash-stop', session_id='sess-crash',
            started_at='2026-01-01T00:00:00+00:00',
            now_iso='2026-01-01T00:00:01+00:00',
        )
        self.assertEqual(decision['state'], 'stopped')
        self.assertFalse(decision['progress'].get('stop_requested'))
        stop_calls = []

        async def transport(bot, method, path, **kwargs):
            if method == 'POST' and path == '/v1/runs/run-crash-stop/stop':
                stop_calls.append(path)
                return {'status': 'cancelled'}
            raise AssertionError('unexpected API call ' + method + ' ' + path)

        with mock.patch.object(b, '_api', side_effect=transport):
            replay = self.call(b.ask_bot('alpha', 'hello', request_id='req-crash-stop'))
        self.assertTrue(replay['replayed'])
        self.assertEqual(replay['state'], 'stopped')
        self.assertEqual(stop_calls, ['/v1/runs/run-crash-stop/stop'])
        with mock.patch.object(
            b, '_api', new_callable=mock.AsyncMock,
            side_effect=AssertionError('second replay must not stop again'),
        ) as api:
            replay_again = self.call(b.ask_bot('alpha', 'hello', request_id='req-crash-stop'))
            api.assert_not_awaited()
        self.assertEqual(stop_calls, ['/v1/runs/run-crash-stop/stop'])
        self.assertEqual(replay_again['state'], 'stopped')

    def test_evaluate_run_redacts_planted_active_state_and_rejects_bool_or_huge_evidence(self):
        self.write_budget(default={
            'token_limit': 100, 'turn_limit': 5, 'time_limit_seconds': 60,
        })
        created = '2026-01-01T00:00:00+00:00'
        with rb._state_db() as db:
            db.execute(
                'INSERT INTO run_states (bot, request_id, run_id, session_id, '
                'budget_revision, budget_json, state, limit_kind, limit_value, '
                'observed_json, progress_json, created_at, updated_at) '
                'VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',
                (
                    'alpha', 'req-planted-active', 'run-planted-active',
                    'sess-planted', 'sk-REV_SECRET',
                    json.dumps({
                        'token_limit': 100, 'turn_limit': 5,
                        'time_limit_seconds': 60, 'max_concurrent_runs': None,
                    }),
                    'active', None, None,
                    json.dumps({'tokens': True, 'turns': -4}),
                    json.dumps({'note': 'password=PROGRESS_SECRET'}),
                    created, created,
                ),
            )
        decision = rb.evaluate_run(
            'alpha', 'req-planted-active',
            data={'status': 'running', 'usage': {'total_tokens': True, 'turns': False}},
            run_id='run-planted-active', session_id='',
            started_at=created, now_iso='2026-01-01T00:00:10+00:00',
        )
        self.assertEqual(decision['state'], 'active')
        self.assertIsNone(decision['observed']['tokens'])
        self.assertIsNone(decision['observed']['turns'])
        self.assertFalse(decision['observed']['token']['available'])
        self.assertFalse(decision['observed']['turn']['available'])
        self.assertIn('token_limit', decision['unavailable_limits'])
        self.assertIn('turn_limit', decision['unavailable_limits'])
        serialized = json.dumps(decision)
        self.assertNotIn('REV_SECRET', serialized)
        self.assertNotIn('PROGRESS_SECRET', serialized)

        for index, payload in enumerate((
            {'usage': {'total_tokens': 10 ** 30}},
            {'usage': {'turn_count': 10 ** 30}},
            {'usage': {'input_tokens': 10 ** 15, 'output_tokens': 10 ** 15}},
        )):
            huge = rb.evaluate_run(
                'alpha', f'req-huge-{index}',
                data=dict(payload, status='running'),
                run_id=f'run-huge-{index}', started_at=created,
                now_iso='2026-01-01T00:00:10+00:00',
            )
            self.assertEqual(huge['state'], 'active')
            self.assertIsNone(huge['observed']['tokens'])
            self.assertIsNone(huge['observed']['turns'])
            self.assertIn('token_limit', huge['unavailable_limits'])

        for bad_time in ('nan', '1e300', 'not-a-timestamp'):
            bad = rb.evaluate_run(
                'alpha', 'req-bad-time-' + bad_time.replace('.', '_'),
                data={'status': 'running'}, run_id='run-bad-time',
                started_at=bad_time, now_iso=created,
            )
            self.assertEqual(bad['state'], 'active')
            self.assertIsNone(bad['observed']['time_seconds'])
            self.assertIn('time_limit_seconds', bad['unavailable_limits'])
        terminal = rb.evaluate_run(
            'alpha', 'req-terminal-time', data={'status': 'completed'},
            run_id='run-terminal-time', started_at=created,
            now_iso='2026-01-02T00:00:00+00:00',
        )
        self.assertEqual(terminal['state'], 'active')
        self.assertIsNone(terminal['observed']['time_seconds'])
        self.assertIn('time_limit_seconds', terminal['unavailable_limits'])

    def test_turn_limit_profile_messages_without_valid_timestamps_are_unavailable(self):
        self.write_budget(default={'turn_limit': 1})
        self._write_db(
            self.home / 'state.db',
            ['CREATE TABLE messages (session_id TEXT, role TEXT, content TEXT);'],
            [('messages', dict(session_id='sess-no-ts', role='assistant',
                               content='old message'))],
        )
        no_ts = rb.evaluate_run(
            'alpha', 'req-no-ts', data={'status': 'running', 'session_id': 'sess-no-ts'},
            run_id='run-no-ts', started_at='2026-01-01T00:00:00+00:00',
            now_iso='2026-01-01T00:00:05+00:00',
        )
        self.assertEqual(no_ts['state'], 'active')
        self.assertIsNone(no_ts['observed']['turns'])
        self.assertFalse(no_ts['observed']['turn']['available'])
        self.assertIn('turn_limit', no_ts['unavailable_limits'])
        self.assertIn('timestamp', no_ts['unavailable_evidence']['turn_limit'])

        self._write_db(self.home / 'state.db', [MESSAGES_SCHEMA], [
            ('messages', dict(
                session_id='sess-mixed', role='assistant', content='new',
                timestamp='2026-01-01T00:00:02+00:00',
            )),
            ('messages', dict(
                session_id='sess-mixed', role='assistant', content='bad',
                timestamp='not-a-timestamp',
            )),
        ])
        mixed = rb.evaluate_run(
            'alpha', 'req-mixed', data={'status': 'running', 'session_id': 'sess-mixed'},
            run_id='run-mixed', started_at='2026-01-01T00:00:00+00:00',
            now_iso='2026-01-01T00:00:05+00:00',
        )
        self.assertEqual(mixed['state'], 'active')
        self.assertIsNone(mixed['observed']['turns'])
        self.assertFalse(mixed['observed']['turn']['available'])
        self.assertIn('turn_limit', mixed['unavailable_limits'])

    def test_planted_operations_budget_error_is_redacted_on_replay(self):
        digest = hashlib.sha256(
            json.dumps(['hello', '', '', False]).encode()
        ).hexdigest()
        self.write_operations([self.op(
            request_id='req-planted-op', payload_hash=digest,
            status='cancelled', error='budget_stopped: sk-OPS_SECRET',
        )])
        with mock.patch.object(
            b, '_api', new_callable=mock.AsyncMock,
            side_effect=AssertionError('replay must not call API'),
        ) as api:
            result = self.call(b.ask_bot('alpha', 'hello', request_id='req-planted-op'))
            api.assert_not_awaited()
        self.assertTrue(result['replayed'])
        self.assertNotIn('OPS_SECRET', json.dumps(result))
        with v.database('operations') as db:
            row = db.execute(
                "SELECT status, error FROM operations WHERE request_id='req-planted-op'"
            ).fetchone()
        self.assertEqual(row['status'], 'cancelled')
        self.assertNotIn('OPS_SECRET', row['error'])

    def test_explicit_session_conversation_cannot_bypass_concurrency_limit(self):
        self.write_key()
        self.write_budget(default={'max_concurrent_runs': 1})
        self.write_operations([self.op(
            bot='alpha', request_id='already-active', status='running',
        )])
        row = {'id': 'sess-owned'}
        with mock.patch.object(
            b.wave4, 'ownership', return_value=(row, None),
        ), mock.patch.object(
            b, '_api', new_callable=mock.AsyncMock,
            side_effect=AssertionError('blocked session chat must not dispatch'),
        ) as api:
            blocked = self.call(b.ask_bot(
                'alpha', 'hello', session_id='sess-owned', request_id='req-session-blocked',
            ))
            api.assert_not_awaited()
        self.assertEqual(blocked['status'], 'blocked')
        self.assertEqual(blocked['code'], 'budget_exceeded')
        self.assertEqual(blocked['limit_kind'], 'max_concurrent_runs')
        self.assertEqual(blocked['limit_value'], 1)
        self.assertEqual(blocked['active_runs'], 1)
        self.assertFalse(blocked['retry_restart_allowed'])
        with v.database('operations') as db:
            self.assertIsNone(db.execute(
                "SELECT 1 FROM operations WHERE request_id='req-session-blocked'"
            ).fetchone())

    def test_oversized_planted_state_json_is_bounded_and_not_returned(self):
        self.write_budget(default={'token_limit': 100})
        created = '2026-01-01T00:00:00+00:00'
        huge = json.dumps({'pad': 'X' * (rb.MAX_STATE_JSON_BYTES + 100)})
        with rb._state_db() as db:
            db.execute(
                'INSERT INTO run_states (bot, request_id, run_id, session_id, '
                'budget_revision, budget_json, state, limit_kind, limit_value, '
                'observed_json, progress_json, created_at, updated_at) '
                'VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',
                (
                    'alpha', 'req-huge-json', 'run-huge-json', '',
                    'rev', json.dumps({'token_limit': 100}),
                    'active', None, None, huge, huge, created, created,
                ),
            )
        result = b.get_bot_run_budget_state('alpha', request_id='req-huge-json')
        self.assertEqual(result['count'], 1)
        row = result['states'][0]
        self.assertEqual(row['observed'], {})
        self.assertEqual(row['progress'], {})
        self.assertLess(len(json.dumps(result)), 10000)
        self.assertNotIn('XXXX', json.dumps(result))

        with rb._state_db() as db:
            db.execute(
                'INSERT INTO run_states (bot, request_id, run_id, session_id, '
                'budget_revision, budget_json, state, limit_kind, limit_value, '
                'observed_json, progress_json, created_at, updated_at) '
                'VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',
                (
                    'alpha', 'req-huge-blob', 'run-huge-blob', '',
                    'rev', json.dumps({'token_limit': 100}),
                    'active', None, None, sqlite3.Binary(b'X' * 4096),
                    sqlite3.Binary(b'Y' * 4096), created, created,
                ),
            )
        blob = b.get_bot_run_budget_state('alpha', request_id='req-huge-blob')
        self.assertEqual(blob['count'], 1)
        self.assertEqual(blob['states'][0]['observed'], {})
        self.assertEqual(blob['states'][0]['progress'], {})

    # ------------------------------------------------------------------
    # 8. MCP registration compatibility
    # ------------------------------------------------------------------
    def test_mcp_catalog_and_budget_tool_schemas(self):
        tools = {tool.name: tool for tool in self.call(b.mcp.list_tools())}
        self.assertEqual(len(tools), 127)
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
        for name in ('list_mcp_connectors', 'configure_mcp_connector',
                     'discover_mcp_connector'):
            self.assertIn(name, tools)
        for name in (
            'get_bot_run_budget', 'set_bot_run_budget', 'get_bot_run_budget_state',
            'get_bot_run', 'ask_bot', 'preview_bot_job_schedule',
            'ingest_gateway_heartbeat_observation', 'get_external_heartbeat_status',
            'add_kanban_dependency', 'remove_kanban_dependency', 'request_kanban_review',
            'record_kanban_review_receipt', 'complete_kanban_card', 'get_kanban_card_review',
        ):
            self.assertIn(name, tools)
        budget_schema = tools['get_bot_run_budget'].input_schema
        self.assertEqual(budget_schema['properties']['bot']['type'], 'string')
        self.assertIn('bot', budget_schema['required'])
        set_schema = tools['set_bot_run_budget'].input_schema
        props = set_schema['properties']
        self.assertEqual(props['bot']['type'], 'string')
        self.assertIn('bot', set_schema['required'])
        self.assertEqual(props['dry_run']['type'], 'boolean')
        self.assertEqual(props['dry_run']['default'], True)
        self.assertEqual(props['expected_revision']['default'], '')
        for field in rb.LIMIT_FIELDS:
            self.assertIn(field, props)
            self.assertIsNone(props[field]['default'])
            self.assertIn({'type': 'integer'}, props[field]['anyOf'])
            self.assertIn({'type': 'null'}, props[field]['anyOf'])
        state_schema = tools['get_bot_run_budget_state'].input_schema
        self.assertEqual(state_schema['properties']['bot']['type'], 'string')
        for field in ('run_id', 'request_id'):
            self.assertEqual(state_schema['properties'][field]['default'], '')
            self.assertEqual(state_schema['properties'][field]['type'], 'string')
        self.assertEqual(state_schema['required'], ['bot'])


    # ------------------------------------------------------------------
    # 7c. Correctness/security review regressions
    # ------------------------------------------------------------------
    def test_failed_budget_stop_preserves_slot_unknown_and_records_once(self):
        self.write_key()
        self.write_budget(default={'token_limit': 5, 'max_concurrent_runs': 1})
        stop_calls = []

        async def transport(bot, method, path, **kwargs):
            if method == 'POST' and path == '/v1/runs':
                return {'run_id': 'run-fail', 'session_id': 'sess-fail',
                        'status': 'running'}
            if method == 'GET' and path == '/v1/runs/run-fail':
                return {'run_id': 'run-fail', 'session_id': 'sess-fail',
                        'status': 'running', 'usage': {'total_tokens': 9}}
            if method == 'POST' and path == '/v1/runs/run-fail/stop':
                stop_calls.append(path)
                return {'error': 'gateway unavailable token=STOP_SECRET Bearer STOP_BEARER'}
            raise AssertionError('unexpected API call ' + method + ' ' + path)

        with mock.patch.object(b, '_api', side_effect=transport), \
                mock.patch.object(v, 'POLL_INTERVAL_SECONDS', 0):
            result = self.call(b.ask_bot(
                'alpha', 'prompt=PROMPT_SECRET', request_id='req-fail',
                wait_seconds=5,
            ))
        self.assertEqual(len(stop_calls), 1)
        self.assertEqual(result['status'], 'unknown')
        self.assertEqual(result['state'], 'stopped')
        self.assertEqual(result['code'], 'budget_exceeded')
        self.assertTrue(result['reconcile_required'])
        self.assertEqual(result['limit_kind'], 'token_limit')
        with v.database('operations') as db:
            row = tuple(db.execute(
                "SELECT status, error FROM operations WHERE request_id='req-fail'"
            ).fetchone())
        self.assertEqual(row, ('unknown', 'budget_stopped: token_limit'))
        state = b.get_bot_run_budget_state('alpha', request_id='req-fail')
        self.assertEqual(state['states'][0]['state'], 'stopped')
        self.assertEqual(state['states'][0]['progress']['stop_outcome'], 'error')
        serialized = json.dumps(state)
        self.assertNotIn('STOP_SECRET', serialized)
        self.assertNotIn('STOP_BEARER', serialized)
        audit_text = (b.BASE / 'audit.jsonl').read_text()
        self.assertIn('"action": "budget_stop"', audit_text)
        self.assertNotIn('STOP_SECRET', audit_text)
        self.assertNotIn('STOP_BEARER', audit_text)
        self.assertNotIn('PROMPT_SECRET', audit_text)

        with mock.patch.object(
            b, '_api', new_callable=mock.AsyncMock,
            side_effect=AssertionError('replay must not retry stop'),
        ) as api:
            replay = self.call(b.ask_bot(
                'alpha', 'prompt=PROMPT_SECRET', request_id='req-fail',
                wait_seconds=5,
            ))
            api.assert_not_awaited()
        self.assertTrue(replay['replayed'])
        self.assertEqual(replay['status'], 'unknown')
        self.assertEqual(len(stop_calls), 1)

        with mock.patch.object(
            b, '_api', new_callable=mock.AsyncMock,
            side_effect=AssertionError('failed stop must retain concurrency slot'),
        ) as api:
            blocked = self.call(b.ask_bot('alpha', 'second', request_id='req-next'))
            api.assert_not_awaited()
        self.assertEqual(blocked['status'], 'blocked')
        self.assertEqual(blocked['code'], 'budget_exceeded')
        self.assertEqual(blocked['active_runs'], 1)

        async def late_transport(bot, method, path, **kwargs):
            if method == 'GET' and path == '/v1/runs/run-fail':
                return {'run_id': 'run-fail', 'session_id': 'sess-fail',
                        'status': 'cancelled'}
            raise AssertionError('unexpected API call ' + method + ' ' + path)

        with mock.patch.object(b, '_api', side_effect=late_transport):
            later = self.call(b.get_bot_run('alpha', 'run-fail'))
        self.assertEqual(later['status'], 'cancelled')
        self.assertEqual(later['code'], 'budget_exceeded')
        with v.database('operations') as db:
            row = db.execute(
                "SELECT status FROM operations WHERE request_id='req-fail'"
            ).fetchone()
        self.assertEqual(row[0], 'cancelled')
        with mock.patch.object(
            b, '_api', new_callable=mock.AsyncMock,
            return_value={'run_id': 'run-new', 'status': 'running'},
        ) as api:
            admitted = self.call(b.ask_bot('alpha', 'second', request_id='req-next'))
        self.assertEqual(admitted['status'], 'running')
        self.assertEqual(api.call_count, 1)

    def test_read_tier_get_bot_run_enforces_only_over_budget_with_audit(self):
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        self.write_key()
        self.write_budget(default={'token_limit': 10})
        self.write_operations([self.op(
            request_id='req-ro', run_id='run-ro', session_id='sess-ro',
            status='running',
        )])
        rb.create_run_state(
            'alpha', 'req-ro', run_id='run-ro', session_id='sess-ro',
            started_at='2026-01-01T00:00:00+00:00',
        )
        stop_calls = []

        async def under_transport(bot, method, path, **kwargs):
            if method == 'GET' and path == '/v1/runs/run-ro':
                return {'run_id': 'run-ro', 'session_id': 'sess-ro',
                        'status': 'running', 'usage': {'total_tokens': 5}}
            if method == 'POST' and path == '/v1/runs/run-ro/stop':
                stop_calls.append(path)
                return {'status': 'cancelled'}
            raise AssertionError('unexpected API call ' + method + ' ' + path)

        with mock.patch.object(b, '_api', side_effect=under_transport):
            under = self.call(b.get_bot_run('alpha', 'run-ro'))
        self.assertEqual(under['status'], 'running')
        self.assertEqual(stop_calls, [])
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

        with self.assertRaisesRegex(b.BridgeError, 'operate'):
            b.set_bot_run_budget('alpha', token_limit=20)
        with mock.patch.object(
            b, '_api', new_callable=mock.AsyncMock,
            side_effect=AssertionError('denied caller must not call API'),
        ) as api:
            with self.assertRaisesRegex(b.BridgeError, 'Policy denies access'):
                self.call(b.get_bot_run('beta', 'run-ro'))
            api.assert_not_awaited()

        async def over_transport(bot, method, path, **kwargs):
            if method == 'GET' and path == '/v1/runs/run-ro':
                return {'run_id': 'run-ro', 'session_id': 'sess-ro',
                        'status': 'running', 'usage': {'total_tokens': 11}}
            if method == 'POST' and path == '/v1/runs/run-ro/stop':
                stop_calls.append(path)
                return {'status': 'cancelled'}
            raise AssertionError('unexpected API call ' + method + ' ' + path)

        with mock.patch.object(b, '_api', side_effect=over_transport):
            over = self.call(b.get_bot_run('alpha', 'run-ro'))
        self.assertEqual(stop_calls, ['/v1/runs/run-ro/stop'])
        self.assertEqual(over['status'], 'cancelled')
        self.assertEqual(over['state'], 'stopped')
        self.assertEqual(over['code'], 'budget_exceeded')
        self.assertEqual(over['limit_kind'], 'token_limit')
        audit_lines = [
            json.loads(line)
            for line in (b.BASE / 'audit.jsonl').read_text().splitlines()
        ]
        stops = [line for line in audit_lines if line['action'] == 'budget_stop']
        self.assertEqual(len(stops), 1)
        self.assertEqual(stops[0]['bot'], 'alpha')
        self.assertEqual(stops[0]['tier'], 'operate')
        self.assertEqual(stops[0]['outcome'], 'cancelled')

        with mock.patch.object(
            b, '_api', new_callable=mock.AsyncMock,
            return_value={'run_id': 'run-ro', 'session_id': 'sess-ro',
                          'status': 'running', 'usage': {'total_tokens': 11}},
        ) as api:
            again = self.call(b.get_bot_run('alpha', 'run-ro'))
        api.assert_awaited_once()
        self.assertEqual(api.call_args.args[1], 'GET')
        self.assertEqual(again['status'], 'cancelled')
        self.assertEqual(len(stop_calls), 1)

    def test_budget_increase_after_stop_does_not_restart_or_retry(self):
        self.write_key()
        self.write_budget(default={'token_limit': 5})
        stop_calls = []

        async def transport(bot, method, path, **kwargs):
            if method == 'POST' and path == '/v1/runs':
                return {'run_id': 'run-raise', 'session_id': 'sess-raise',
                        'status': 'running'}
            if method == 'GET' and path == '/v1/runs/run-raise':
                return {'run_id': 'run-raise', 'session_id': 'sess-raise',
                        'status': 'running', 'usage': {'total_tokens': 6}}
            if method == 'POST' and path == '/v1/runs/run-raise/stop':
                stop_calls.append(path)
                return {'status': 'cancelled'}
            raise AssertionError('unexpected API call ' + method + ' ' + path)

        with mock.patch.object(b, '_api', side_effect=transport), \
                mock.patch.object(v, 'POLL_INTERVAL_SECONDS', 0):
            stopped = self.call(b.ask_bot(
                'alpha', 'hello', request_id='req-raise', wait_seconds=5,
            ))
        self.assertEqual(stopped['status'], 'cancelled')
        self.assertEqual(len(stop_calls), 1)
        applied = b.set_bot_run_budget('alpha', token_limit=1000, dry_run=False)
        self.assertTrue(applied['applied'])
        with mock.patch.object(
            b, '_api', new_callable=mock.AsyncMock,
            side_effect=AssertionError('replay must not dispatch or retry'),
        ) as api:
            replay = self.call(b.ask_bot(
                'alpha', 'hello', request_id='req-raise', wait_seconds=5,
            ))
            api.assert_not_awaited()
        self.assertTrue(replay['replayed'])
        self.assertEqual(replay['status'], 'cancelled')
        self.assertEqual(replay['code'], 'budget_exceeded')
        self.assertEqual(replay['limit_kind'], 'token_limit')
        self.assertEqual(replay['limit_value'], 5)
        self.assertEqual(len(stop_calls), 1)

    def test_state_tool_redacts_sensitive_key_values(self):
        self.write_budget(default={'token_limit': 100})
        created = '2026-01-01T00:00:00+00:00'
        with rb._state_db() as db:
            db.execute(
                'INSERT INTO run_states (bot, request_id, run_id, session_id, '
                'budget_revision, budget_json, state, limit_kind, limit_value, '
                'observed_json, progress_json, created_at, updated_at) '
                'VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',
                (
                    'alpha', 'req-keys', 'run-keys', '',
                    'rev', json.dumps({'token_limit': 'PLAIN_BUDGET_SECRET'}),
                    'active', None, None,
                    json.dumps({
                        'password': 'PLAIN_PASSWORD_SECRET',
                        'api_key': 'PLAIN_API_KEY_SECRET',
                        'token': 'PLAIN_TOKEN_SECRET',
                    }),
                    json.dumps({
                        'credential': 'PLAIN_CREDENTIAL_SECRET',
                        'nested': {'authorization': 'PLAIN_AUTH_SECRET'},
                    }),
                    created, created,
                ),
            )
        result = b.get_bot_run_budget_state('alpha', request_id='req-keys')
        serialized = json.dumps(result)
        for secret in (
            'PLAIN_BUDGET_SECRET', 'PLAIN_PASSWORD_SECRET',
            'PLAIN_API_KEY_SECRET', 'PLAIN_TOKEN_SECRET',
            'PLAIN_CREDENTIAL_SECRET', 'PLAIN_AUTH_SECRET',
        ):
            self.assertNotIn(secret, serialized)
        row = result['states'][0]
        self.assertEqual(row['budget']['token_limit'], '[REDACTED]')
        self.assertEqual(row['observed']['password'], '[REDACTED]')
        self.assertEqual(row['observed']['api_key'], '[REDACTED]')
        self.assertEqual(row['observed']['token'], '[REDACTED]')
        self.assertEqual(row['progress']['credential'], '[REDACTED]')
        self.assertEqual(row['progress']['nested']['authorization'], '[REDACTED]')

    def test_state_execute_rejects_untrusted_wal_sidecar(self):
        self.write_budget(default={'token_limit': 100})
        rb.create_run_state(
            'alpha', 'req-sidecar',
            started_at='2026-01-01T00:00:00+00:00',
        )
        state_path = b.BASE / rb.STATE_NAME
        external = self.root / 'external_wal'
        external.write_text('UNTRUSTED_WAL_SECRET')
        sidecar = Path(str(state_path) + '-wal')
        sidecar.symlink_to(external)
        try:
            with self.assertRaisesRegex(b.BridgeError, 'untrusted'):
                with rb._state_db():
                    pass
            with self.assertRaisesRegex(b.BridgeError, 'untrusted'):
                rb.create_run_state('alpha', 'req-new-state')
            self.assertTrue(sidecar.is_symlink())
            self.assertEqual(external.read_text(), 'UNTRUSTED_WAL_SECRET')
            result = b.get_bot_run_budget_state('alpha')
            self.assertFalse(result['store_available'])
            self.assertNotIn('UNTRUSTED_WAL_SECRET', json.dumps(result))
        finally:
            sidecar.unlink()


if __name__ == '__main__':
    unittest.main()
