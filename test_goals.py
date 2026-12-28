"""HBH-12 bounded goals acceptance using disposable profiles and fixtures only."""
import asyncio
from contextlib import closing, contextmanager
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
import threading
import unittest
from unittest import mock

import bridge as b
import goals as g


SECRET_KEYS = (
    'objective-secret-111',
    'criteria-secret-222',
    'scope-secret-333',
    'stop-secret-444',
    'constraint-secret-555',
    'goal-secret-123',
    'bearer-goal-secret',
    'reason-secret-456',
    'pause-secret-789',
    'contract-secret-out',
    'contract-secret-ver',
    'contract-secret-bnd',
    'contract-secret-stop',
    'subgoal-secret',
    'gate-secret',
    'native-secret-777',
)


def snapshot_tree(root):
    entries = {}
    if not root.exists():
        return entries
    for path in sorted(root.rglob('*')):
        relative = str(path.relative_to(root))
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode):
            entries[relative] = ('link', os.readlink(path))
        elif stat.S_ISDIR(info.st_mode):
            entries[relative] = ('dir', stat.S_IMODE(info.st_mode))
        elif stat.S_ISREG(info.st_mode):
            entries[relative] = ('file', stat.S_IMODE(info.st_mode), path.read_bytes())
        else:
            entries[relative] = ('other', stat.S_IMODE(info.st_mode))
    return entries


class GoalsTestCase(unittest.TestCase):
    real_native = staticmethod(b._run_hermes)
    maxDiff = None

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='bot-hub-hbh12-')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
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
        b.BASE.mkdir(mode=0o700)
        os.chmod(b.BASE, 0o700)
        self.alpha = self.make_profile('alpha')
        self.beta = self.make_profile('beta')
        self.policy()
        self.native_calls = []
        self.goal_native_calls = []
        self.goal_rollback_calls = []
        self.goal_override = None
        self.native_lock = threading.Lock()
        patch = mock.patch.object(b, '_run_hermes', side_effect=self.fake_native)
        self.native_mock = patch.start()
        self.addCleanup(patch.stop)

    # ------------------------------------------------------------------ fixtures

    def make_profile(self, name, config=None):
        home = b.PROFILES / name
        home.mkdir(mode=0o700)
        os.chmod(home, 0o700)
        data = config if config is not None else {
            'model': {'provider': 'old', 'default': 'm0', 'base_url': 'https://old'},
            'other': 42,
        }
        (home / 'config.yaml').write_text(json.dumps(data))
        (home / 'profile.yaml').write_text('{}')
        (home / 'SOUL.md').write_text('Helpful')
        return home

    def set_config(self, data, home=None):
        (home or self.alpha).joinpath('config.yaml').write_text(json.dumps(data))

    def policy(self, **kwargs):
        data = dict(
            allowed_bots=['alpha', 'beta'],
            allowed_tiers=['read', 'operate', 'admin'],
            allowed_models=['new/*', 'old/*'],
        )
        data.update(kwargs)
        b.BASE.mkdir(exist_ok=True)
        os.chmod(b.BASE, 0o700)
        path = b.BASE / 'policy.json'
        path.write_text(json.dumps(data))
        return path

    def clear_policy(self):
        path = b.BASE / 'policy.json'
        if path.exists():
            path.unlink()

    def seed_run_budget(self, default=None, bots=None):
        b.BASE.mkdir(exist_ok=True)
        os.chmod(b.BASE, 0o700)
        empty = dict(token_limit=None, turn_limit=None,
                     time_limit_seconds=None, max_concurrent_runs=None)
        default_data = dict(empty)
        default_data.update(default or {})
        bots_data = {}
        for name, limits in (bots or {}).items():
            entry = dict(empty)
            entry.update(limits)
            bots_data[name] = entry
        path = b.BASE / 'run_budgets.json'
        path.write_text(json.dumps({
            'version': 1,
            'default': default_data,
            'bots': bots_data,
        }))
        os.chmod(path, 0o600)
        return path

    def seed_state_rows(self, rows, home=None):
        path = (home or self.alpha) / 'state.db'
        with closing(sqlite3.connect(str(path))) as db, db:
            db.execute(
                'CREATE TABLE IF NOT EXISTS state_meta '
                '(key TEXT PRIMARY KEY, value TEXT)')
            for key, value in rows:
                db.execute(
                    'INSERT OR REPLACE INTO state_meta (key, value) VALUES (?, ?)',
                    (key, value))

    def seed_goal(self, session_id, state, home=None):
        raw = state if isinstance(state, str) else json.dumps(state)
        self.seed_state_rows([('goal:' + session_id, raw)], home=home)
        return raw

    def read_state_goal(self, session_id, home=None):
        path = (home or self.alpha) / 'state.db'
        if not path.exists():
            return None
        with b._read_sqlite(path, allow_closed_wal=True) as db:
            columns = {str(row[1]) for row in db.execute(
                'PRAGMA table_info(state_meta)').fetchall()}
            if not {'key', 'value'} <= columns:
                return None
            row = db.execute(
                'SELECT value FROM state_meta WHERE key = ? LIMIT 1',
                ('goal:' + session_id,)).fetchone()
        return row['value'] if row is not None else None

    def guard_rows(self):
        path = b.BASE / g.STORE_NAME
        if not path.exists() or path.is_symlink():
            return []
        try:
            with closing(sqlite3.connect(str(path))) as db:
                db.row_factory = sqlite3.Row
                return [dict(row) for row in db.execute(
                    'SELECT * FROM bot_goals ORDER BY bot, session_id').fetchall()]
        except sqlite3.Error:
            return []

    def audit_rows(self):
        path = b.BASE / 'audit.jsonl'
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text().splitlines() if line]

    def audit_bytes(self):
        path = b.BASE / 'audit.jsonl'
        return path.read_bytes() if path.exists() else b''

    def goal_args(self, **overrides):
        data = dict(
            bot='alpha',
            session_id='session-1',
            objective='Complete fixture work',
            success_criteria='Fixture verification passes',
            scope='Only disposable fixture files',
            stop_conditions='Stop after fixture tests pass',
            allowed_tools=['terminal'],
            constraints='No network access',
        )
        data.update(overrides)
        return data

    def assert_no_secrets(self, value, secrets=SECRET_KEYS):
        text = value if isinstance(value, str) else json.dumps(value, default=str)
        for secret in secrets:
            self.assertNotIn(secret, text)

    def assert_hash(self, value):
        self.assertIsInstance(value, str)
        self.assertEqual(len(value), 64)
        int(value, 16)

    # ------------------------------------------------------------------ fake native boundary

    def fake_native(self, code, payload=None, timeout=30):
        with self.native_lock:
            self.native_calls.append((
                code, dict(payload) if isinstance(payload, dict) else payload))
        if payload and set(payload) == {'content'}:
            return json.loads(payload['content'] or '{}')
        if payload and set(payload) == {'data'}:
            return {'content': json.dumps(payload['data'])}
        if code == g.GOAL_NATIVE:
            with self.native_lock:
                self.goal_native_calls.append(dict(payload))
                override = self.goal_override
                self.goal_override = None
            if override is not None:
                if isinstance(override, BaseException):
                    raise override
                if callable(override):
                    return override(payload)
                return override
            return self._store_native_goal(payload)
        if code == g.GOAL_CLEAR_NATIVE:
            with self.native_lock:
                self.goal_rollback_calls.append(('clear', dict(payload)))
            return self._clear_native_goal(payload)
        if code == g.GOAL_RESTORE_NATIVE:
            with self.native_lock:
                self.goal_rollback_calls.append(('restore', dict(payload)))
            return self._restore_native_goal(payload)
        raise AssertionError('Unexpected Hermes boundary: ' + repr(payload))

    def _store_native_goal(self, payload):
        home = Path(payload['home'])
        home.mkdir(exist_ok=True)
        path = home / 'state.db'
        created = 1700000000.0
        state = dict(
            goal=payload['outcome'],
            status='active',
            turns_used=0,
            max_turns=payload['max_turns'],
            created_at=created,
            last_turn_at=0.0,
            contract=payload.get('contract') or {},
            subgoals=[],
            gates=[],
        )
        with closing(sqlite3.connect(str(path))) as db, db:
            db.execute(
                'CREATE TABLE IF NOT EXISTS state_meta '
                '(key TEXT PRIMARY KEY, value TEXT)')
            db.execute(
                'INSERT OR REPLACE INTO state_meta (key, value) VALUES (?, ?)',
                ('goal:' + payload['session_id'], json.dumps(state)))
        return dict(status='active', max_turns=payload['max_turns'],
                    turns_used=0, created_at=created)

    def _read_native_state(self, payload):
        path = Path(payload['home']) / 'state.db'
        if not path.exists():
            raise ValueError('state database missing')
        with closing(sqlite3.connect(str(path))) as db:
            row = db.execute(
                'SELECT value FROM state_meta WHERE key = ? LIMIT 1',
                ('goal:' + payload['session_id'],)).fetchone()
        if row is None:
            raise ValueError('goal missing')
        return json.loads(row[0])

    def _write_native_state(self, payload, state):
        path = Path(payload['home']) / 'state.db'
        with closing(sqlite3.connect(str(path))) as db, db:
            db.execute(
                'INSERT OR REPLACE INTO state_meta (key, value) VALUES (?, ?)',
                ('goal:' + payload['session_id'], json.dumps(state)))

    def _check_native_match(self, payload, state):
        if state.get('status') != 'active':
            raise ValueError('Goal is no longer active')
        if (state.get('goal') or '').strip() != (
                payload.get('expected_goal') or '').strip():
            raise ValueError('Goal no longer matches')
        expected = payload.get('expected_created_at')
        if expected is not None and abs(
                float(state.get('created_at') or 0.0) - float(expected)) > 1e-6:
            raise ValueError('Goal creation timestamp mismatch')

    def _clear_native_goal(self, payload):
        state = self._read_native_state(payload)
        self._check_native_match(payload, state)
        state['status'] = 'cleared'
        self._write_native_state(payload, state)
        return {'status': 'cleared'}

    def _restore_native_goal(self, payload):
        state = self._read_native_state(payload)
        self._check_native_match(payload, state)
        previous = json.loads(payload['previous_raw'])
        path = Path(payload['home']) / 'state.db'
        with closing(sqlite3.connect(str(path))) as db, db:
            db.execute(
                'INSERT OR REPLACE INTO state_meta (key, value) VALUES (?, ?)',
                ('goal:' + payload['session_id'], payload['previous_raw']))
        return {'status': previous.get('status', 'active')}

    def _unexpected_live_call(self, *args, **kwargs):
        raise AssertionError('Unexpected live call: %r %r' % (args, kwargs))

    # ------------------------------------------------------------------ preview / validation

    def test_preview_defaults_writes_nothing_and_returns_required_fields(self):
        self.seed_run_budget(default=dict(
            token_limit=1000, turn_limit=5,
            time_limit_seconds=120, max_concurrent_runs=2))
        self.seed_state_rows([('loop:unrelated', '{}')])
        before = snapshot_tree(self.root)
        args = self.goal_args(
            objective='Ship fixture password=objective-secret-111',
            success_criteria='Pass checks token=criteria-secret-222',
            scope='Fixture only password=scope-secret-333',
            stop_conditions='Stop on failure password=stop-secret-444',
            constraints='No leaks token=constraint-secret-555',
            max_turns=4,
        )
        args.pop('dry_run', None)
        with mock.patch.object(
                b, '_api', side_effect=self._unexpected_live_call):
            result = b.create_bot_goal(**args)
        self.assertTrue(result['valid'])
        self.assertTrue(result['dry_run'])
        self.assertTrue(result['read_only'])
        self.assertFalse(result['applied'])
        self.assertTrue(result['policy_active'])
        self.assertEqual(result['bot'], 'alpha')
        self.assertEqual(result['owner'], 'alpha')
        self.assertEqual(result['owner_bot'], 'alpha')
        self.assertEqual(result['session_id'], 'session-1')
        self.assertEqual(set(result['contract']), set(g.CONTRACT_FIELDS))
        self.assertEqual(result['allowed_tools'], ['terminal'])
        self.assertEqual(result['native_goal'], {
            'status': 'active', 'max_turns': 4, 'turns_used': 0})
        self.assertIsNone(result['before_goal'])
        self.assert_hash(result['guard_revision'])
        self.assertEqual(result['guard_revision'], result['target_revision'])
        self.assertEqual(result['revision'], '')
        self.assertEqual(result['current_revision'], '')
        self.assertEqual(result['before_revision'], '')
        self.assertEqual(result['previous_revision'], '')
        self.assertFalse(result['revision_conflict'])
        self.assertEqual(result['budget']['max_turns'], 4)
        self.assertEqual(result['budget']['token_budget'], 1000)
        self.assertEqual(result['budget']['time_budget_seconds'], 120)
        self.assertEqual(result['budget']['effective_budget'], {
            'turn_limit': 5, 'token_limit': 1000, 'time_limit_seconds': 120})
        self.assertEqual(result['budget']['source'], {
            'turn_limit': 'default', 'token_limit': 'default',
            'time_limit_seconds': 'default'})
        self.assertIn(
            'token_budget inherited from bot run budget token_limit',
            result['warnings'])
        self.assertIn(
            'time_budget_seconds inherited from bot run budget time_limit_seconds',
            result['warnings'])
        self.assertTrue(result['limitations'])
        self.assertEqual(result['model_calls'], 0)
        self.assertIsInstance(result['observed_at'], str)
        self.assert_no_secrets(result)
        for field in g.CONTRACT_FIELDS:
            self.assertIn('[REDACTED]', result['contract'][field])
        self.assertIn('[REDACTED]', result['objective'])
        # No native goal subprocess, model/API/DB writes, guard store or audit.
        self.assertEqual(self.goal_native_calls, [])
        self.assertTrue(self.native_calls)
        for code, payload in self.native_calls:
            self.assertEqual(set(payload), {'content'})
            self.assertNotIn('GoalManager', code)
        self.assertFalse((b.BASE / g.STORE_NAME).exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assertEqual(snapshot_tree(self.root), before)

    def test_validation_required_text_lengths_control_and_surrogate_rejection(self):
        before = snapshot_tree(self.root)
        core = g.create_bot_goal
        base = self.goal_args()

        for field in ('objective', 'success_criteria', 'scope', 'stop_conditions'):
            for value in ('', '   ', None, 123, ['x'], b'bytes'):
                with self.subTest(field=field, value=value):
                    with self.assertRaisesRegex(b.BridgeError, f'Invalid {field}'):
                        core(**dict(base, **{field: value}))
            for value in ('bad\x00text', 'bad\x1btext', 'bad\x7ftext',
                          'bad\x85text', 'bad\u202etext', 'bad\u2028text',
                          'bad\ud800text'):
                with self.subTest(field=field, value=repr(value)):
                    with self.assertRaisesRegex(b.BridgeError, f'Invalid {field}'):
                        core(**dict(base, **{field: value}))

        with self.assertRaisesRegex(b.BridgeError, 'Invalid objective'):
            core(**dict(base, objective='a' * 4001))
        for field in ('success_criteria', 'scope', 'stop_conditions', 'constraints'):
            with self.subTest(field=field):
                with self.assertRaisesRegex(b.BridgeError, f'Invalid {field}'):
                    core(**dict(base, **{field: 'a' * 2001}))
        for value in ('bad\x00constraint', 'bad\x7fconstraint',
                      'bad\u2028constraint', 'bad\ud800constraint'):
            with self.subTest(constraints=repr(value)):
                with self.assertRaisesRegex(b.BridgeError, 'Invalid constraints'):
                    core(**dict(base, constraints=value))

        # Constraints are optional; surrounding whitespace is stripped.
        preview = core(**dict(
            base,
            constraints='',
            objective='  trimmed objective  ',
            success_criteria='  trimmed criteria  ',
            scope='  trimmed scope  ',
            stop_conditions='  trimmed stop  ',
        ))
        self.assertTrue(preview['valid'])
        self.assertEqual(preview['objective'], 'trimmed objective')
        self.assertEqual(preview['contract'], {
            'outcome': 'trimmed objective',
            'verification': 'trimmed criteria',
            'constraints': '',
            'boundaries': 'trimmed scope',
            'stop_when': 'trimmed stop',
        })
        # Exact documented maximums are accepted and newlines/tabs are permitted.
        boundary = core(**dict(
            base,
            objective='o' * 4000,
            success_criteria='s' * 2000,
            scope='b' * 2000,
            stop_conditions='t' * 2000,
            constraints='c' * 2000,
        ))
        self.assertTrue(boundary['valid'])
        multiline = core(**dict(base, objective='line one\nline two\tend'))
        self.assertTrue(multiline['valid'])
        self.assertEqual(multiline['objective'], 'line one line two end')

        self.assertEqual(snapshot_tree(self.root), before)
        self.assertEqual(self.goal_native_calls, [])
        self.assertFalse((b.BASE / g.STORE_NAME).exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

    def test_validation_session_tools_budgets_revision_dry_run_and_bounds(self):
        before = snapshot_tree(self.root)
        core = g.create_bot_goal
        base = self.goal_args()

        for session_id in ('', None, 123, True, 's' * 129, '.abc', '-abc',
                           '_abc', ':abc', 'has space', 'has/slash',
                           'has\nnewline', 'bad\ud800'):
            with self.subTest(session_id=repr(session_id)[:40]):
                with self.assertRaisesRegex(b.BridgeError, 'Invalid session ID'):
                    core(**dict(base, session_id=session_id))
        self.assertTrue(core(**dict(base, session_id='s' * 128))['valid'])
        self.assertTrue(core(**dict(
            base, session_id='A1._:-'))['valid'])

        for tools in (None, [], 'terminal', ['terminal', ''],
                      ['Terminal'], ['bad tool'], ['bad/tool'], [123],
                      [True], ['a' * 65], ['ok'] * 65,
                      ['terminal\n'], ['terminal\x00'], ['terminal\u202e'],
                      ['t\u0435rminal']):
            with self.subTest(tools=tools):
                with self.assertRaises(b.BridgeError):
                    core(**dict(base, allowed_tools=tools))
        deduped = core(**dict(
            base, allowed_tools=['terminal', 'file', 'terminal', 'file']))
        self.assertEqual(deduped['allowed_tools'], ['terminal', 'file'])
        with self.assertRaisesRegex(
                b.BridgeError,
                'Toolset is not a known Hermes toolset or explicitly enabled '
                'by the bot profile: mcp:vendor:tool'):
            core(**dict(base, allowed_tools=['mcp:vendor:tool']))

        for max_turns in (True, False, 0, 51, -1, 1.0, '2', None):
            with self.subTest(max_turns=max_turns):
                with self.assertRaisesRegex(
                        b.BridgeError, 'max_turns must be an integer from 1 to 50'):
                    core(**dict(base, max_turns=max_turns))
        for max_turns in (1, 50):
            self.assertEqual(
                core(**dict(base, max_turns=max_turns))['budget']['max_turns'],
                max_turns)

        for value in (True, False, 0, -1, 10 ** 12 + 1, 1.5, '5'):
            with self.subTest(token_budget=value):
                with self.assertRaisesRegex(b.BridgeError, 'Invalid token_budget'):
                    core(**dict(base, token_budget=value))
        for value in (True, False, 0, -1, 604801, 1.5, '5'):
            with self.subTest(time_budget=value):
                with self.assertRaisesRegex(
                        b.BridgeError, 'Invalid time_budget_seconds'):
                    core(**dict(base, time_budget_seconds=value))
        for kwargs in ({'token_budget': 1}, {'token_budget': 10 ** 12},
                       {'time_budget_seconds': 1},
                       {'time_budget_seconds': 604800}):
            result = core(**dict(base, **kwargs))
            self.assertEqual(result['budget']['token_budget'],
                             kwargs.get('token_budget'))
            self.assertEqual(result['budget']['time_budget_seconds'],
                             kwargs.get('time_budget_seconds'))

        for revision in (None, 123, True, 'r' * 257, 'bad\nrevision',
                         'bad\x7frevision', 'bad\u2028revision',
                         'bad\ud800revision'):
            with self.subTest(revision=repr(revision)[:40]):
                with self.assertRaisesRegex(
                        b.BridgeError, 'expected_revision must be'):
                    core(**dict(base, expected_revision=revision))
        long_rev = core(**dict(base, expected_revision='r' * 256))
        self.assertTrue(long_rev['valid'])
        self.assertTrue(long_rev['revision_conflict'])

        for dry_run in (1, 0, 'true', None):
            with self.subTest(dry_run=dry_run):
                with self.assertRaisesRegex(
                        b.BridgeError, 'dry_run must be a boolean'):
                    core(**dict(base, dry_run=dry_run))

        self.assertEqual(snapshot_tree(self.root), before)
        self.assertEqual(self.goal_native_calls, [])
        self.assertFalse((b.BASE / g.STORE_NAME).exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

    def test_budget_inheritance_and_limit_enforcement_without_writes(self):
        self.seed_run_budget(
            default=dict(token_limit=5000, turn_limit=10,
                         time_limit_seconds=600, max_concurrent_runs=2),
            bots={'alpha': dict(
                token_limit=1000, turn_limit=5,
                time_limit_seconds=120, max_concurrent_runs=1)},
        )
        before = snapshot_tree(self.root)
        core = g.create_bot_goal

        inherited = core(**self.goal_args(max_turns=4))
        self.assertEqual(inherited['budget']['max_turns'], 4)
        self.assertEqual(inherited['budget']['token_budget'], 1000)
        self.assertEqual(inherited['budget']['time_budget_seconds'], 120)
        self.assertEqual(inherited['budget']['effective_budget'], {
            'turn_limit': 5, 'token_limit': 1000, 'time_limit_seconds': 120})
        self.assertEqual(inherited['budget']['source'], {
            'turn_limit': 'bot_override', 'token_limit': 'bot_override',
            'time_limit_seconds': 'bot_override'})
        self.assertEqual(len(inherited['warnings']), 2)

        explicit = core(**self.goal_args(
            max_turns=5, token_budget=1000, time_budget_seconds=120))
        self.assertEqual(explicit['budget']['max_turns'], 5)
        self.assertEqual(explicit['budget']['token_budget'], 1000)
        self.assertEqual(explicit['budget']['time_budget_seconds'], 120)
        self.assertEqual(explicit['warnings'], [])

        partial = core(**self.goal_args(
            max_turns=3, token_budget=900))
        self.assertEqual(partial['budget']['token_budget'], 900)
        self.assertEqual(partial['budget']['time_budget_seconds'], 120)
        self.assertEqual(
            partial['warnings'],
            ['time_budget_seconds inherited from bot run budget time_limit_seconds'])

        beta_inherited = core(**self.goal_args(
            bot='beta', max_turns=10))
        self.assertEqual(beta_inherited['budget']['token_budget'], 5000)
        self.assertEqual(beta_inherited['budget']['time_budget_seconds'], 600)
        self.assertEqual(beta_inherited['budget']['source'], {
            'turn_limit': 'default', 'token_limit': 'default',
            'time_limit_seconds': 'default'})

        for kwargs, pattern in (
            ({'max_turns': 6},
             'max_turns 6 exceeds the bot run budget turn_limit 5'),
            ({'max_turns': 4, 'token_budget': 1001},
             'token_budget 1001 exceeds the bot run budget token_limit 1000'),
            ({'max_turns': 4, 'time_budget_seconds': 121},
             'time_budget_seconds exceeds the bot run budget '
             'time_limit_seconds 120'),
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaisesRegex(b.BridgeError, pattern):
                    core(**self.goal_args(**kwargs))

        # Exhausted active native goal is rejected and reported as exhausted.
        self.seed_goal('exhausted', {
            'goal': 'Old exhausted goal',
            'status': 'active',
            'turns_used': 2,
            'max_turns': 2,
            'contract': {field: '' for field in g.CONTRACT_FIELDS},
        })
        seeded_snapshot = snapshot_tree(self.root)
        exhausted = core(**self.goal_args(
            session_id='exhausted', max_turns=2, dry_run=False))
        self.assertEqual(exhausted['code'], 'goal_exists')
        self.assertFalse(exhausted['applied'])
        self.assertEqual(exhausted['existing_goal']['budget_remaining'], 0)
        self.assertEqual(exhausted['existing_goal']['turns_used'], 2)
        self.assertEqual(exhausted['existing_goal']['max_turns'], 2)
        read = b.get_bot_goal('alpha', 'exhausted')
        self.assertTrue(read['found'])
        self.assertTrue(read['budget_exhausted'])
        self.assertEqual(read['goal']['budget_remaining'], 0)

        self.assertEqual(snapshot_tree(self.root), seeded_snapshot)
        self.assertEqual(self.goal_native_calls, [])
        self.assertFalse((b.BASE / g.STORE_NAME).exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assertTrue(before)

    def test_profile_toolset_gating_disabled_alias_api_unknown_and_mcp(self):
        self.set_config({
            'enabled_toolsets': ['terminal', 'file', 'cron', 'skills'],
            'agent': {'disabled_toolsets': ['browser', 'skills']},
            'platform_toolsets': {
                'api_server': ['terminal', 'file', 'cron', 'skills'],
            },
            'mcp_servers': {'vendor': {'enabled': True}},
        })
        before = snapshot_tree(self.root)
        core = g.create_bot_goal

        self.assertTrue(core(**self.goal_args(
            allowed_tools=['terminal']))['valid'])
        deduped = core(**self.goal_args(
            allowed_tools=['terminal', 'terminal', 'file']))
        self.assertEqual(deduped['allowed_tools'], ['terminal', 'file'])
        # cronjob aliases cron in the shared capability gate.
        self.assertTrue(core(**self.goal_args(
            allowed_tools=['cronjob']))['valid'])

        rejections = (
            (['browser'], 'Toolset is not allowed by the bot profile: browser'),
            (['skills'], 'Toolset is not allowed by the bot profile: skills'),
            (['memory'], 'Toolset is not allowed by the bot profile: memory'),
            (['not_a_real_toolset'],
             'Toolset is not allowed by the bot profile: not_a_real_toolset'),
            (['mcp:vendor:tool'],
             'Toolset is not allowed by the bot profile: mcp:vendor:tool'),
        )
        for tools, pattern in rejections:
            with self.subTest(tools=tools):
                with self.assertRaisesRegex(b.BridgeError, pattern):
                    core(**self.goal_args(allowed_tools=tools))
        self.assertEqual(snapshot_tree(self.root), before)

        # A profile may explicitly allow an MCP identifier.
        self.set_config({
            'enabled_toolsets': ['mcp:vendor:tool'],
            'platform_toolsets': {'api_server': ['mcp:vendor:tool']},
        })
        before = snapshot_tree(self.root)
        self.assertTrue(core(**self.goal_args(
            allowed_tools=['mcp:vendor:tool']))['valid'])
        self.assertEqual(snapshot_tree(self.root), before)

        # Disabled takes precedence, including the cron/cronjob alias.
        self.set_config({
            'enabled_toolsets': ['cron'],
            'agent': {'disabled_toolsets': ['cron']},
            'platform_toolsets': {'api_server': ['cron']},
        })
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(
                b.BridgeError, 'Toolset is not allowed by the bot profile: cronjob'):
            core(**self.goal_args(allowed_tools=['cronjob']))
        self.assertEqual(snapshot_tree(self.root), before)

        # enabled_toolsets allowlist without platform list still gates.
        self.set_config({
            'enabled_toolsets': ['terminal'],
        })
        before = snapshot_tree(self.root)
        self.assertTrue(core(**self.goal_args(
            allowed_tools=['terminal']))['valid'])
        with self.assertRaisesRegex(
                b.BridgeError, 'Toolset is not allowed by the bot profile: file'):
            core(**self.goal_args(allowed_tools=['file']))
        self.assertEqual(snapshot_tree(self.root), before)

        # platform_toolsets api_server allowlist gates without enabled list.
        self.set_config({
            'platform_toolsets': {'api_server': ['terminal']},
        })
        before = snapshot_tree(self.root)
        self.assertTrue(core(**self.goal_args(
            allowed_tools=['terminal']))['valid'])
        with self.assertRaisesRegex(
                b.BridgeError,
                'Toolset is not allowed by the bot profile: cronjob'):
            core(**self.goal_args(allowed_tools=['cronjob']))
        with self.assertRaisesRegex(
                b.BridgeError, 'Toolset is not allowed by the bot profile: file'):
            core(**self.goal_args(allowed_tools=['file']))
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertEqual(self.goal_native_calls, [])
        self.assertFalse((b.BASE / g.STORE_NAME).exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

    # ------------------------------------------------------------------ policy

    def test_policy_operate_read_denied_invalid_and_no_existence_oracle(self):
        self.seed_goal('secret-session', {
            'goal': 'Secret goal password=goal-secret-123',
            'status': 'active',
            'turns_used': 0,
            'max_turns': 5,
            'contract': {field: '' for field in g.CONTRACT_FIELDS},
        })
        core = g.create_bot_goal
        base = self.goal_args(
            objective='Policy objective password=objective-secret-111')

        # Operate tier is required for create.
        self.policy(allowed_bots=['alpha'], allowed_tiers={'alpha': ['read']})
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(
                b.BridgeError, 'Policy denies the requested tier: operate'):
            core(**base)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / g.STORE_NAME).exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assertEqual(self.goal_native_calls, [])

        # Read tier is allowed for get/list; operate-only denies read clearly.
        self.assertTrue(b.get_bot_goal('alpha', 'secret-session')['found'])
        self.policy(allowed_bots=['alpha'], allowed_tiers={'alpha': ['operate']})
        before = snapshot_tree(self.root)
        for call in (lambda: b.get_bot_goal('alpha', 'secret-session'),
                     lambda: b.list_bot_goals('alpha')):
            with self.assertRaisesRegex(
                    b.BridgeError, 'Policy denies the requested tier: read') as raised:
                call()
            self.assertNotIn('Secret goal', str(raised.exception))
            self.assertNotIn('goal-secret-123', str(raised.exception))
        self.assertEqual(snapshot_tree(self.root), before)

        # Policy denies before profile lookup: existing beta and absent bot
        # produce the same safe error with no data disclosure.
        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'])
        before = snapshot_tree(self.root)
        errors = []
        for bot in ('beta', 'does-not-exist'):
            with self.subTest(bot=bot), self.assertRaises(b.BridgeError) as raised:
                core(**dict(base, bot=bot))
            errors.append(str(raised.exception))
            with self.assertRaises(b.BridgeError) as raised:
                b.get_bot_goal(bot, 'secret-session')
            errors.append(str(raised.exception))
        self.assertEqual(set(errors), {'Policy denies access to this bot'})
        self.assert_no_secrets(errors)
        self.assertEqual(snapshot_tree(self.root), before)

        # Invalid policy fails closed for create/get/list without writes.
        (b.BASE / 'policy.json').write_text('{}')
        invalid_before = snapshot_tree(self.root)
        for call in (lambda: core(**base),
                     lambda: b.get_bot_goal('alpha', 'secret-session'),
                     lambda: b.list_bot_goals('alpha')):
            with self.subTest(call=call):
                with self.assertRaisesRegex(
                        b.BridgeError, 'Invalid policy file; access denied'):
                    call()
        self.assertEqual(snapshot_tree(self.root), invalid_before)
        self.assertFalse((b.BASE / g.STORE_NAME).exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assertEqual(self.goal_native_calls, [])

    def test_governed_wrapper_policy_denied_only_redacted_error_audit(self):
        self.policy(allowed_bots=['alpha'], allowed_tiers={'alpha': ['read']})
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(
                b.BridgeError, 'Policy denies the requested tier: operate'):
            b.create_bot_goal(**self.goal_args(
                objective='Policy password=objective-secret-111'))
        self.assertEqual(self.goal_native_calls, [])
        self.assertFalse((b.BASE / g.STORE_NAME).exists())
        self.assertFalse((self.alpha / 'state.db').exists())
        rows = self.audit_rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['action'], 'create_bot_goal')
        self.assertEqual(rows[0]['tier'], 'operate')
        self.assertEqual(rows[0]['outcome'], 'error')
        self.assert_no_secrets(rows[0])
        self.assertNotEqual(snapshot_tree(self.root), before)  # error audit only

        # Denied read calls write nothing, including audit.
        self.policy(allowed_bots=['alpha'], allowed_tiers={'alpha': ['operate']})
        snapshot = snapshot_tree(self.root)
        audit_before = self.audit_bytes()
        for call in (lambda: b.get_bot_goal('alpha', 'session-1'),
                     lambda: b.list_bot_goals('alpha')):
            with self.assertRaisesRegex(
                    b.BridgeError, 'Policy denies the requested tier: read'):
                call()
        self.assertEqual(snapshot_tree(self.root), snapshot)
        self.assertEqual(self.audit_bytes(), audit_before)

    # ------------------------------------------------------------------ apply / guard / audit

    def test_apply_creates_native_goal_private_guard_and_redacted_audit(self):
        self.seed_run_budget(default=dict(
            token_limit=1000, turn_limit=5,
            time_limit_seconds=120, max_concurrent_runs=2))
        args = self.goal_args(
            objective='Ship fixture password=objective-secret-111',
            success_criteria='Checks pass token=criteria-secret-222',
            scope='Fixture scope password=scope-secret-333',
            stop_conditions='Stop now password=stop-secret-444',
            constraints='No leak token=constraint-secret-555',
            allowed_tools=['terminal', 'file', 'terminal'],
            max_turns=3,
            dry_run=False,
        )
        result = b.create_bot_goal(**args)
        rev = result['revision']
        self.assertTrue(result['applied'])
        self.assertFalse(result['dry_run'])
        self.assertFalse(result['read_only'])
        self.assertTrue(result['policy_active'])
        self.assertEqual(result['bot'], 'alpha')
        self.assertEqual(result['session_id'], 'session-1')
        self.assertEqual(result['owner'], 'alpha')
        self.assertEqual(result['owner_bot'], 'alpha')
        self.assertEqual(result['allowed_tools'], ['terminal', 'file'])
        self.assertEqual(result['budget']['max_turns'], 3)
        self.assertEqual(result['budget']['token_budget'], 1000)
        self.assertEqual(result['budget']['time_budget_seconds'], 120)
        self.assertEqual(result['warnings'], [
            'token_budget inherited from bot run budget token_limit',
            'time_budget_seconds inherited from bot run budget time_limit_seconds',
        ])
        self.assertEqual(result['goal']['status'], 'active')
        self.assertEqual(result['goal']['max_turns'], 3)
        self.assertEqual(result['goal']['turns_used'], 0)
        self.assertEqual(result['goal']['budget_remaining'], 3)
        self.assertTrue(result['goal']['objective'])
        self.assertIn('[REDACTED]', result['goal']['objective'])
        for field in g.CONTRACT_FIELDS:
            self.assertIn('[REDACTED]', result['contract'][field])
            self.assertIn('[REDACTED]', result['goal']['contract'][field])
        self.assertEqual(result['native_goal'], {
            'status': 'active', 'max_turns': 3,
            'turns_used': 0, 'created_at': 1700000000.0})
        self.assertEqual(result['guard']['allowed_tools'], ['terminal', 'file'])
        self.assertEqual(result['guard']['budget'], {
            'max_turns': 3, 'token_budget': 1000,
            'time_budget_seconds': 120})
        self.assert_hash(result['guard']['revision'])
        self.assert_hash(result['guard']['goal_digest'])
        self.assert_hash(result['guard']['contract_digest'])
        self.assertEqual(result['guard']['revision'], rev)
        self.assertEqual(result['guard_revision'], rev)
        self.assertEqual(result['target_revision'], rev)
        self.assertEqual(result['before_revision'], '')
        self.assertEqual(result['previous_revision'], '')
        self.assertEqual(result['current_revision'], '')
        self.assertIsNone(result['before_goal'])
        self.assertEqual(result['audit'], {
            'action': 'create_bot_goal',
            'outcome': 'success',
            'revision': rev,
            'before_hash': '',
            'after_hash': rev,
        })
        self.assertTrue(result['limitations'])
        self.assertEqual(result['model_calls'], 0)
        self.assert_no_secrets(result)

        # Native goal persisted with the mapped completion contract.
        raw = json.loads(self.read_state_goal('session-1'))
        self.assertEqual(raw['status'], 'active')
        self.assertEqual(raw['goal'], args['objective'])
        self.assertEqual(raw['max_turns'], 3)
        self.assertEqual(raw['turns_used'], 0)
        self.assertEqual(raw['contract'], {
            'outcome': args['objective'],
            'verification': args['success_criteria'],
            'constraints': args['constraints'],
            'boundaries': args['scope'],
            'stop_when': args['stop_conditions'],
        })
        self.assertEqual(len(self.goal_native_calls), 1)

        # Guard store: private 0600 file, digest-only row, no raw text/secrets.
        guard_path = b.BASE / g.STORE_NAME
        self.assertTrue(guard_path.is_file())
        self.assertFalse(guard_path.is_symlink())
        info = guard_path.lstat()
        self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
        self.assertEqual(info.st_uid, os.getuid())
        self.assertEqual(info.st_nlink, 1)
        self.assertEqual(stat.S_IMODE(b.BASE.stat().st_mode), 0o700)
        rows = self.guard_rows()
        self.assertEqual(len(rows), 1)
        row = rows[0]
        contract = raw['contract']
        contract_digest = hashlib.sha256(json.dumps(
            contract, sort_keys=True, separators=(',', ':'),
            ensure_ascii=True).encode('utf-8')).hexdigest()
        goal_digest = hashlib.sha256(json.dumps(dict(
            goal=args['objective'], status='active', max_turns=3,
            turns_used=0, contract=contract), sort_keys=True,
            separators=(',', ':'), ensure_ascii=True).encode('utf-8')).hexdigest()
        expected_rev = hashlib.sha256(json.dumps(dict(
            bot='alpha', session_id='session-1',
            allowed_tools=['terminal', 'file'], max_turns=3,
            token_budget=1000, time_budget_seconds=120,
            contract_digest=contract_digest, goal_digest=goal_digest,
        ), sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('utf-8')).hexdigest()
        self.assertEqual(row['bot'], 'alpha')
        self.assertEqual(row['session_id'], 'session-1')
        self.assertEqual(row['allowed_tools'], '["terminal","file"]')
        self.assertEqual(row['max_turns'], 3)
        self.assertEqual(row['token_budget'], 1000)
        self.assertEqual(row['time_budget_seconds'], 120)
        self.assertEqual(row['contract_digest'], contract_digest)
        self.assertEqual(row['goal_digest'], goal_digest)
        self.assertEqual(row['revision'], expected_rev)
        self.assertEqual(row['revision'], rev)
        self.assertEqual(row['native_created_at'], 1700000000.0)
        self.assertIsInstance(row['created_at'], str)
        self.assertIsInstance(row['updated_at'], str)
        blob = guard_path.read_bytes()
        for secret in SECRET_KEYS:
            self.assertNotIn(secret.encode(), blob)
        for marker in ('Ship fixture', 'Checks pass', 'Fixture scope', 'Stop now',
                       'No leak', 'outcome', 'verification'):
            self.assertNotIn(marker.encode(), blob)

        # Redacted audit receipt has metadata only.
        audit_file = b.BASE / 'audit.jsonl'
        self.assertEqual(stat.S_IMODE(audit_file.lstat().st_mode), 0o600)
        receipts = self.audit_rows()
        self.assertEqual(len(receipts), 1)
        receipt = receipts[0]
        self.assertEqual(set(receipt), {
            'ts', 'actor', 'bot', 'action', 'tier', 'revision',
            'before_hash', 'after_hash', 'outcome', 'error'})
        self.assertEqual(receipt['bot'], 'alpha')
        self.assertEqual(receipt['action'], 'create_bot_goal')
        self.assertEqual(receipt['tier'], 'operate')
        self.assertEqual(receipt['outcome'], 'success')
        self.assertEqual(receipt['revision'], rev)
        self.assertEqual(receipt['before_hash'], '')
        self.assertEqual(receipt['after_hash'], rev)
        audit_text = audit_file.read_text()
        self.assertNotIn('Ship fixture', audit_text)
        self.assertNotIn('allowed_tools', audit_text)
        self.assertNotIn(g.STORE_NAME, audit_text)
        self.assert_no_secrets(audit_text)

        # Read/list return the owner-scoped summary and joined guard.
        read = b.get_bot_goal('alpha', 'session-1')
        self.assertTrue(read['found'])
        self.assertNotIn('code', read)
        self.assertEqual(read['owner'], 'alpha')
        self.assertEqual(read['goal']['status'], 'active')
        self.assertEqual(read['goal']['objective'], result['goal']['objective'])
        self.assertEqual(read['goal']['max_turns'], 3)
        self.assertEqual(read['goal']['turns_used'], 0)
        self.assertEqual(read['goal']['budget_remaining'], 3)
        self.assertFalse(read['budget_exhausted'])
        self.assertEqual(read['guard']['allowed_tools'], ['terminal', 'file'])
        self.assertEqual(read['guard']['budget'], {
            'max_turns': 3, 'token_budget': 1000,
            'time_budget_seconds': 120})
        self.assertEqual(read['guard']['revision'], rev)
        self.assertEqual(read['guard']['goal_digest'], goal_digest)
        self.assertEqual(read['guard']['contract_digest'], contract_digest)
        self.assert_no_secrets(read)

        listing = b.list_bot_goals('alpha')
        self.assertEqual(listing['count'], 1)
        self.assertEqual(listing['total'], 1)
        self.assertFalse(listing['truncated'])
        self.assertEqual(listing['goals'][0]['session_id'], 'session-1')
        self.assertEqual(listing['goals'][0]['guard']['revision'], rev)
        self.assert_no_secrets(listing)

        # Exhausted native goal reports budget_exhausted and zero remaining.
        raw['turns_used'] = 3
        self.seed_goal('session-1', raw)
        exhausted = b.get_bot_goal('alpha', 'session-1')
        self.assertTrue(exhausted['budget_exhausted'])
        self.assertEqual(exhausted['goal']['budget_remaining'], 0)

    @contextmanager
    def failing_write_db(self, fail_insert=True):
        with self._real_write_db() as db:
            class Proxy:
                def execute(inner, sql, params=()):
                    if fail_insert and 'INSERT INTO bot_goals' in sql:
                        raise sqlite3.OperationalError('simulated guard failure')
                    return db.execute(sql, params)

                def commit(inner):
                    return db.commit()

                def rollback(inner):
                    return db.rollback()

            yield Proxy()

    def test_guard_write_failure_clears_new_goal_and_restores_terminal_goal(self):
        self._real_write_db = g._write_db
        self.addCleanup(lambda: setattr(g, '_write_db', self._real_write_db))

        # First case: no prior goal -> native goal is cleared, no guard row.
        before_apply = snapshot_tree(self.root)
        with mock.patch.object(g, '_write_db', new=self.failing_write_db):
            with self.assertRaisesRegex(
                    b.BridgeError,
                    'Cannot save bot goal guard record; native goal rollback attempted'):
                b.create_bot_goal(**self.goal_args(
                    session_id='rollback-new',
                    objective='New goal password=objective-secret-111',
                    dry_run=False))
        self.assertEqual(self.goal_native_calls and len(self.goal_native_calls), 1)
        self.assertEqual([kind for kind, _ in self.goal_rollback_calls], ['clear'])
        cleared = json.loads(self.read_state_goal('rollback-new'))
        self.assertEqual(cleared['status'], 'cleared')
        self.assertEqual(self.guard_rows(), [])
        rows = self.audit_rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['outcome'], 'error')
        self.assert_no_secrets(rows[0])
        self.assertNotEqual(snapshot_tree(self.root), before_apply)

        # Reset audit/rollback tracking before the replacement rollback case.
        (b.BASE / 'audit.jsonl').unlink()
        self.goal_native_calls.clear()
        self.goal_rollback_calls.clear()

        # Create a goal then turn it terminal; its guard row stays as before.
        old = b.create_bot_goal(**self.goal_args(
            session_id='rollback-prior',
            objective='Prior terminal goal password=goal-secret-123',
            allowed_tools=['terminal'], dry_run=False))
        self.assertTrue(old['applied'])
        old_rev = old['revision']
        old_raw = json.loads(self.read_state_goal('rollback-prior'))
        old_raw['status'] = 'done'
        old_raw['turns_used'] = 2
        old_raw_text = self.seed_goal('rollback-prior', old_raw)
        audit_before = self.audit_bytes()

        with mock.patch.object(g, '_write_db', new=self.failing_write_db):
            with self.assertRaisesRegex(
                    b.BridgeError,
                    'Cannot save bot goal guard record; native goal rollback attempted'):
                b.create_bot_goal(**self.goal_args(
                    session_id='rollback-prior',
                    objective='Replacement goal password=objective-secret-111',
                    allowed_tools=['file'], dry_run=False))
        self.assertEqual(self.read_state_goal('rollback-prior'), old_raw_text)
        guard_rows = self.guard_rows()
        self.assertEqual(len(guard_rows), 1)
        self.assertEqual(guard_rows[0]['revision'], old_rev)
        self.assertEqual(guard_rows[0]['allowed_tools'], '["terminal"]')
        kinds = [kind for kind, _ in self.goal_rollback_calls]
        self.assertIn('restore', kinds)
        new_audits = self.audit_rows()
        self.assertEqual(len(new_audits), 2)
        self.assertEqual(new_audits[-1]['outcome'], 'error')
        self.assertNotEqual(self.audit_bytes(), audit_before)
        success = [r for r in new_audits if r['outcome'] == 'success']
        self.assertEqual(len(success), 1)
        self.assert_no_secrets(new_audits)

    def test_apply_replaces_terminal_goal_and_reports_before_state(self):
        self.seed_goal('terminal-done', {
            'goal': 'Old done goal password=goal-secret-123',
            'status': 'done',
            'turns_used': 2,
            'max_turns': 4,
            'last_verdict': 'done',
            'last_reason': 'token=reason-secret-456',
            'contract': {'outcome': 'Old outcome', 'verification': '',
                         'constraints': '', 'boundaries': '', 'stop_when': ''},
        })
        before = snapshot_tree(self.root)
        result = b.create_bot_goal(**self.goal_args(
            session_id='terminal-done',
            objective='Fresh bounded goal token=criteria-secret-222',
            allowed_tools=['terminal'], max_turns=3, dry_run=False))
        self.assertTrue(result['applied'])
        self.assertEqual(result['before_goal']['status'], 'done')
        self.assertEqual(result['before_goal']['turns_used'], 2)
        self.assertEqual(result['before_goal']['max_turns'], 4)
        self.assertIn('[REDACTED]', result['before_goal']['objective'])
        self.assert_no_secrets(result)
        state = json.loads(self.read_state_goal('terminal-done'))
        self.assertEqual(state['status'], 'active')
        self.assertEqual(state['goal'], 'Fresh bounded goal token=criteria-secret-222')
        self.assertEqual(state['turns_used'], 0)
        self.assertEqual(len(self.guard_rows()), 1)
        self.assertNotEqual(snapshot_tree(self.root), before)

        # A cleared terminal goal is also replaceable.
        self.seed_goal('terminal-cleared', {
            'goal': 'Old cleared goal',
            'status': 'cleared',
            'turns_used': 1,
            'max_turns': 2,
        })
        cleared_apply = b.create_bot_goal(**self.goal_args(
            session_id='terminal-cleared', objective='New cleared replacement',
            dry_run=False))
        self.assertTrue(cleared_apply['applied'])
        self.assertEqual(cleared_apply['before_goal']['status'], 'cleared')
        self.assertEqual(
            json.loads(self.read_state_goal('terminal-cleared'))['goal'],
            'New cleared replacement')

    def test_existing_active_or_paused_goal_returns_goal_exists_without_writes(self):
        active_raw = self.seed_goal('active-one', {
            'goal': 'Active goal password=goal-secret-123',
            'status': 'active',
            'turns_used': 2,
            'max_turns': 5,
            'last_reason': 'token=reason-secret-456',
            'contract': {
                'outcome': 'Active outcome password=contract-secret-out',
                'verification': 'Verify token=contract-secret-ver',
                'constraints': '',
                'boundaries': 'Scope password=contract-secret-bnd',
                'stop_when': 'Stop token=contract-secret-stop',
            },
        })
        paused_raw = self.seed_goal('paused-one', {
            'goal': 'Paused goal password=goal-secret-123',
            'status': 'paused',
            'turns_used': 1,
            'max_turns': 4,
            'paused_reason': 'Bearer pause-secret-789',
        })
        before = snapshot_tree(self.root)
        for dry_run in (True, False):
            with self.subTest(dry_run=dry_run):
                result = b.create_bot_goal(**self.goal_args(
                    session_id='active-one', dry_run=dry_run,
                    objective='Replacement password=objective-secret-111'))
                self.assertEqual(result['code'], 'goal_exists')
                self.assertFalse(result['applied'])
                self.assertEqual(result['dry_run'], dry_run)
                self.assertEqual(result['bot'], 'alpha')
                self.assertEqual(result['owner'], 'alpha')
                self.assertEqual(result['owner_bot'], 'alpha')
                self.assertEqual(result['existing_goal']['status'], 'active')
                self.assertEqual(result['existing_goal']['turns_used'], 2)
                self.assertEqual(result['existing_goal']['budget_remaining'], 3)
                self.assert_no_secrets(result)
        paused = b.create_bot_goal(**self.goal_args(
            session_id='paused-one', dry_run=False,
            objective='Replacement password=objective-secret-111'))
        self.assertEqual(paused['code'], 'goal_exists')
        self.assertFalse(paused['applied'])
        self.assertEqual(paused['existing_goal']['status'], 'paused')
        self.assertEqual(paused['existing_goal']['paused_reason'],
                         'Bearer [REDACTED]')
        self.assert_no_secrets(paused)
        self.assertEqual(self.read_state_goal('active-one'), active_raw)
        self.assertEqual(self.read_state_goal('paused-one'), paused_raw)
        self.assertEqual(self.goal_native_calls, [])
        self.assertFalse((b.BASE / g.STORE_NAME).exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assertEqual(snapshot_tree(self.root), before)

    def test_native_failure_and_invalid_result_leave_no_guard_or_success_audit(self):
        self.goal_override = b.BridgeError(
            'raw native failure password=native-secret-777')
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(
                b.BridgeError,
                'Hermes goal write failed. Re-read the goal before retrying.') as raised:
            b.create_bot_goal(**self.goal_args(
                session_id='native-fail',
                objective='Goal password=objective-secret-111', dry_run=False))
        self.assertNotIn('native-secret-777', str(raised.exception))
        self.assertNotIn('objective-secret-111', str(raised.exception))
        self.assertEqual(self.goal_native_calls and len(self.goal_native_calls), 1)
        self.assertIsNone(self.read_state_goal('native-fail'))
        self.assertEqual(self.guard_rows(), [])
        rows = self.audit_rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['outcome'], 'error')
        self.assert_no_secrets(rows[0])
        self.assertNotEqual(snapshot_tree(self.root), before)

        # Native reports an invalid result after persisting: rollback clears it.
        (b.BASE / 'audit.jsonl').unlink()
        self.goal_native_calls.clear()
        self.goal_rollback_calls.clear()

        def invalid_result(payload):
            self._store_native_goal(payload)
            return dict(status='active', max_turns=payload['max_turns'] + 1,
                        turns_used=0, created_at=1700000000.0)

        self.goal_override = invalid_result
        with self.assertRaisesRegex(
                b.BridgeError,
                'Hermes goal write failed. Re-read the goal before retrying.'):
            b.create_bot_goal(**self.goal_args(
                session_id='native-invalid',
                objective='Goal password=objective-secret-111', dry_run=False))
        self.assertEqual(self.guard_rows(), [])
        cleared = json.loads(self.read_state_goal('native-invalid'))
        self.assertEqual(cleared['status'], 'cleared')
        self.assertEqual([kind for kind, _ in self.goal_rollback_calls], ['clear'])
        rows = self.audit_rows()
        self.assertEqual([r['outcome'] for r in rows], ['error'])
        self.assert_no_secrets(rows)

    def test_guard_store_security_symlink_mode_sidecar_base_and_tamper(self):
        created = b.create_bot_goal(**self.goal_args(
            session_id='guard-one', dry_run=False))
        self.assertTrue(created['applied'])
        guard_path = b.BASE / g.STORE_NAME
        self.assertEqual(stat.S_IMODE(guard_path.lstat().st_mode), 0o600)

        # Untrusted mode is refused for read, list and apply.
        os.chmod(guard_path, 0o644)
        for call in (lambda: b.get_bot_goal('alpha', 'guard-one'),
                     lambda: b.list_bot_goals('alpha'),
                     lambda: b.create_bot_goal(**self.goal_args(
                         session_id='guard-two', dry_run=False))):
            with self.subTest(mode='0644'), self.assertRaisesRegex(
                    b.BridgeError, 'Refusing bot goal store: untrusted file'):
                call()
        os.chmod(guard_path, 0o600)
        self.assertEqual(len(self.goal_native_calls), 1)

        # Symlink at the guard store path is refused without touching target.
        original = guard_path.read_bytes()
        target = self.root / 'guard-target.db'
        target.write_bytes(original)
        os.chmod(target, 0o600)
        guard_path.unlink()
        guard_path.symlink_to(target)
        for call in (lambda: b.get_bot_goal('alpha', 'guard-one'),
                     lambda: b.list_bot_goals('alpha'),
                     lambda: g.create_bot_goal(**self.goal_args(
                         session_id='guard-three', dry_run=False))):
            with self.subTest(mode='symlink'), self.assertRaisesRegex(
                    b.BridgeError, 'Refusing bot goal store: untrusted file'):
                call()
        self.assertEqual(target.read_bytes(), original)
        guard_path.unlink()
        target.unlink()

        # Sidecar when the store file is missing is refused.
        symlink_sidecar = Path(str(guard_path) + '-wal')
        sidecar_target = self.root / 'sidecar-target'
        sidecar_target.write_text('x')
        symlink_sidecar.symlink_to(sidecar_target)
        for call in (lambda: b.get_bot_goal('alpha', 'guard-one'),
                     lambda: b.list_bot_goals('alpha'),
                     lambda: g.create_bot_goal(**self.goal_args(
                         session_id='guard-four', dry_run=False))):
            with self.subTest(mode='sidecar'), self.assertRaisesRegex(
                    b.BridgeError, 'Refusing bot goal store: untrusted file'):
                call()
        symlink_sidecar.unlink()
        sidecar_target.unlink()

        # Restore the valid store, then test untrusted base permissions.
        guard_path.write_bytes(original)
        os.chmod(guard_path, 0o600)
        self.assertEqual(b.get_bot_goal('alpha', 'guard-one')['guard']['revision'],
                         created['revision'])
        os.chmod(b.BASE, 0o755)
        for call in (lambda: b.get_bot_goal('alpha', 'guard-one'),
                     lambda: b.list_bot_goals('alpha'),
                     lambda: g.create_bot_goal(**self.goal_args(
                         session_id='guard-five'))):
            with self.subTest(mode='base0755'), self.assertRaisesRegex(
                    b.BridgeError,
                    'Refusing private bot goal directory: untrusted directory'):
                call()
        os.chmod(b.BASE, 0o700)

        # Tampered revision fails closed with the safe store error.
        with closing(sqlite3.connect(str(guard_path))) as db, db:
            db.execute(
                "UPDATE bot_goals SET revision = ? WHERE session_id = 'guard-one'",
                ('0' * 64,))
        for call in (lambda: b.get_bot_goal('alpha', 'guard-one'),
                     lambda: b.list_bot_goals('alpha')):
            with self.subTest(mode='bad-revision'), self.assertRaisesRegex(
                    b.BridgeError, g.STORE_UNAVAILABLE):
                call()

        # Trigger on bot_goals makes the schema untrusted.
        guard_path.write_bytes(original)
        os.chmod(guard_path, 0o600)
        with closing(sqlite3.connect(str(guard_path))) as db, db:
            db.execute(
                'CREATE TRIGGER guard_trigger AFTER INSERT ON bot_goals '
                'BEGIN SELECT 1; END')
        for call in (lambda: b.get_bot_goal('alpha', 'guard-one'),
                     lambda: b.list_bot_goals('alpha')):
            with self.subTest(mode='trigger'), self.assertRaisesRegex(
                    b.BridgeError, g.STORE_UNAVAILABLE):
                call()

    def test_stale_revision_conflict_no_writes_preview_flag_and_governed_audit(self):
        before = snapshot_tree(self.root)
        core = g.create_bot_goal
        conflict = core(**self.goal_args(
            session_id='stale-fresh', expected_revision='stale-revision',
            dry_run=False))
        self.assertEqual(conflict['code'], 'revision_conflict')
        self.assertFalse(conflict['applied'])
        self.assertEqual(conflict['before_revision'], '')
        self.assertEqual(conflict['current_revision'], '')
        self.assertEqual(conflict['revision'], '')
        self.assertEqual(conflict['guard_revision'], '')
        self.assert_hash(conflict['target_revision'])
        self.assertIn('refresh the revision', conflict['error'])
        self.assertEqual(self.goal_native_calls, [])
        self.assertFalse((b.BASE / g.STORE_NAME).exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assertEqual(snapshot_tree(self.root), before)

        # Preview does not apply stale revision, but reports the conflict flag.
        preview = core(**self.goal_args(
            session_id='stale-fresh', expected_revision='stale-revision'))
        self.assertTrue(preview['valid'])
        self.assertTrue(preview['revision_conflict'])
        self.assertFalse(preview['applied'])
        self.assertEqual(snapshot_tree(self.root), before)

        # Existing terminal goal/guard with stale expected_revision conflicts.
        old = core(**self.goal_args(
            session_id='stale-existing', objective='Old goal',
            dry_run=False))
        self.assertTrue(old['applied'])
        old_raw = json.loads(self.read_state_goal('stale-existing'))
        old_raw['status'] = 'done'
        self.seed_goal('stale-existing', old_raw)
        state_before = snapshot_tree(self.root)
        stale = core(**self.goal_args(
            session_id='stale-existing', objective='New goal',
            expected_revision='wrong-revision', dry_run=False))
        self.assertEqual(stale['code'], 'revision_conflict')
        self.assertFalse(stale['applied'])
        self.assertEqual(stale['before_revision'], old['revision'])
        self.assertEqual(stale['current_revision'], old['revision'])
        self.assertEqual(stale['revision'], old['revision'])
        self.assertEqual(stale['guard_revision'], old['revision'])
        self.assertNotEqual(stale['target_revision'], old['revision'])
        self.assertEqual(snapshot_tree(self.root), state_before)
        self.assertEqual(len(self.goal_native_calls), 1)

        # Governed wrapper surfaces the same conflict and audits the outcome.
        audited = b.create_bot_goal(**self.goal_args(
            session_id='stale-existing', objective='New goal',
            expected_revision='wrong-revision', dry_run=False))
        self.assertEqual(audited['code'], 'revision_conflict')
        self.assertFalse(audited['applied'])
        self.assert_no_secrets(audited)
        rows = self.audit_rows()
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[-1]['action'], 'create_bot_goal')
        self.assertEqual(rows[-1]['outcome'], 'revision_conflict')
        self.assertEqual(rows[-1]['revision'], old['revision'])
        self.assertEqual(len(self.goal_native_calls), 1)

    def test_concurrent_create_lock_and_raced_goal_check(self):
        # Warm up the private guard store and schema in the disposable fixture
        # so the concurrent section exercises profile/transaction locking.
        warmup = g.create_bot_goal(**self.goal_args(
            session_id='warmup-session', dry_run=False))
        self.assertTrue(warmup['applied'])
        (b.BASE / 'audit.jsonl').unlink()
        self.goal_native_calls.clear()

        barrier = threading.Barrier(2)
        results = []
        errors = []

        def worker():
            try:
                barrier.wait(timeout=5)
                results.append(g.create_bot_goal(
                    **self.goal_args(session_id='race-session', dry_run=False)))
            except Exception as exc:  # pragma: no cover - assertion reports it
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=15)
            self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 2)
        applied = [result for result in results if result.get('applied')]
        exists = [result for result in results if result.get('code') == 'goal_exists']
        self.assertEqual(len(applied), 1)
        self.assertEqual(len(exists), 1)
        self.assertEqual(len(self.goal_native_calls), 1)
        sessions = [row['session_id'] for row in self.guard_rows()]
        self.assertEqual(sessions.count('race-session'), 1)
        self.assertEqual(sessions.count('warmup-session'), 1)
        success = [row for row in self.audit_rows() if row['outcome'] == 'success']
        self.assertEqual(len(success), 1)

        # Simulate a competing native write appearing just before goal creation
        # inside the guard transaction; no native goal write/guard/audit occurs.
        (b.BASE / 'audit.jsonl').unlink()
        self.goal_native_calls.clear()
        original_read = g._read_goal_record
        calls = {'count': 0}

        def raced(home, session_id):
            calls['count'] += 1
            if calls['count'] == 3:
                self.seed_goal('raced-session', {
                    'goal': 'Competing goal',
                    'status': 'active',
                    'turns_used': 0,
                    'max_turns': 3,
                })
            return original_read(home, session_id)

        with mock.patch.object(g, '_read_goal_record', side_effect=raced):
            result = g.create_bot_goal(**self.goal_args(
                session_id='raced-session', dry_run=False))
        self.assertEqual(calls['count'], 3)
        self.assertEqual(result['code'], 'goal_exists')
        self.assertFalse(result['applied'])
        self.assertEqual(self.goal_native_calls, [])
        sessions = [row['session_id'] for row in self.guard_rows()]
        self.assertNotIn('raced-session', sessions)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

    # ------------------------------------------------------------------ read / list

    def test_get_redacts_goal_contract_reasons_gates_and_reports_budget(self):
        state = {
            'goal': 'Ship fixture password=goal-secret-123 Bearer bearer-goal-secret',
            'status': 'paused',
            'turns_used': 2,
            'max_turns': 5,
            'created_at': 1700000000.0,
            'last_turn_at': 1700000010.0,
            'last_verdict': 'blocked',
            'last_reason': 'token=reason-secret-456',
            'paused_reason': 'Authorization: Bearer pause-secret-789',
            'contract': {
                'outcome': 'Outcome password=contract-secret-out',
                'verification': 'Verify token=contract-secret-ver',
                'constraints': '',
                'boundaries': 'Bounds password=contract-secret-bnd',
                'stop_when': 'Stop token=contract-secret-stop',
            },
            'subgoals': ['Extra password=subgoal-secret'],
            'gates': [{
                'command': 'curl -H "Authorization: Bearer gate-secret"',
                'timeout_seconds': 300,
                'max_retries': 3,
                'attempts': 1,
                'last_exit_code': 1,
            }],
        }
        self.seed_goal('read-one', state)
        before = snapshot_tree(self.root)
        result = b.get_bot_goal('alpha', 'read-one')
        self.assertTrue(result['found'])
        self.assertNotIn('code', result)
        self.assertEqual(result['bot'], 'alpha')
        self.assertEqual(result['owner'], 'alpha')
        self.assertEqual(result['owner_bot'], 'alpha')
        self.assertEqual(result['session_id'], 'read-one')
        summary = result['goal']
        self.assertEqual(summary['status'], 'paused')
        self.assertEqual(summary['max_turns'], 5)
        self.assertEqual(summary['turns_used'], 2)
        self.assertEqual(summary['budget_remaining'], 3)
        self.assertFalse(result['budget_exhausted'])
        self.assertIn('[REDACTED]', summary['objective'])
        self.assertIn('[REDACTED]', summary['last_reason'])
        self.assertIn('[REDACTED]', summary['paused_reason'])
        for field in g.CONTRACT_FIELDS:
            if field == 'constraints':
                self.assertEqual(summary['contract'][field], '')
            else:
                self.assertIn('[REDACTED]', summary['contract'][field])
        self.assertIn('[REDACTED]', summary['subgoals'][0])
        self.assertEqual(summary['gates'][0]['command'], '[REDACTED]')
        self.assertEqual(summary['gates_count'], 1)
        self.assertIsNone(result['guard'])
        self.assert_no_secrets(result)
        # get is read only: no native boundary, audit, guard store or profile writes.
        self.native_mock.assert_not_called()
        self.assertFalse((b.BASE / g.STORE_NAME).exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assertEqual(snapshot_tree(self.root), before)

        state['turns_used'] = 5
        self.seed_goal('read-one', state)
        exhausted = b.get_bot_goal('alpha', 'read-one')
        self.assertTrue(exhausted['budget_exhausted'])
        self.assertEqual(exhausted['goal']['budget_remaining'], 0)
        self.assert_no_secrets(exhausted)

        # Malformed / invalid goal states are handled safely.
        self.seed_state_rows([
            ('goal:malformed-json', '[broken'),
            ('goal:malformed-list', '[]'),
            ('goal:malformed-empty', '{"goal":"  ","status":"active"}'),
            ('goal:malformed-status', '{"goal":"x","status":"bogus"}'),
            ('goal:malformed-type', '{"goal":123,"status":"active"}'),
            ('goal:malformed-scalar', '123'),
        ])
        malformed_before = snapshot_tree(self.root)
        for session_id in ('malformed-json', 'malformed-list', 'malformed-empty',
                           'malformed-status', 'malformed-type',
                           'malformed-scalar'):
            with self.subTest(session_id=session_id):
                missing = b.get_bot_goal('alpha', session_id)
                self.assertEqual(missing['code'], 'goal_not_found')
                self.assertFalse(missing['found'])
                self.assertIsNone(missing['goal'])
                self.assertEqual(missing['owner'], 'alpha')
                self.assertFalse(missing['budget_exhausted'])
        self.assertEqual(snapshot_tree(self.root), malformed_before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

    def test_get_missing_state_and_untrusted_guard_degrade_or_fail_closed(self):
        before = snapshot_tree(self.root)
        missing = b.get_bot_goal('alpha', 'missing-session')
        self.assertEqual(missing['code'], 'goal_not_found')
        self.assertFalse(missing['found'])
        self.assertIsNone(missing['goal'])
        self.assertIsNone(missing['guard'])
        self.assertEqual(missing['bot'], 'alpha')
        self.assertEqual(missing['owner'], 'alpha')
        self.assertEqual(missing['owner_bot'], 'alpha')
        self.assertEqual(missing['session_id'], 'missing-session')
        self.assertFalse(missing['budget_exhausted'])
        self.assertIn('observed_at', missing)
        self.assertFalse((b.BASE / g.STORE_NAME).exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assertEqual(snapshot_tree(self.root), before)

        # state.db without state_meta table is handled safely.
        path = self.alpha / 'state.db'
        with closing(sqlite3.connect(str(path))) as db, db:
            db.execute('CREATE TABLE sessions (id TEXT)')
        self.assertEqual(b.get_bot_goal('alpha', 'missing-session')['code'],
                         'goal_not_found')
        self.assertEqual(b.list_bot_goals('alpha')['goals'], [])
        self.assertFalse((b.BASE / g.STORE_NAME).exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

        # A valid native goal with a missing guard store degrades safely.
        self.seed_goal('no-guard', {
            'goal': 'Goal without guard', 'status': 'active',
            'turns_used': 0, 'max_turns': 2})
        found = b.get_bot_goal('alpha', 'no-guard')
        self.assertTrue(found['found'])
        self.assertIsNone(found['guard'])
        listed = b.list_bot_goals('alpha')
        self.assertEqual(listed['count'], 1)
        self.assertIsNone(listed['goals'][0]['guard'])

        # BASE absent entirely degrades safely too.
        self.clear_policy()
        import shutil
        shutil.rmtree(b.BASE)
        snapshot_no_base = snapshot_tree(self.root)
        self.assertTrue(b.get_bot_goal('alpha', 'no-guard')['found'])
        self.assertEqual(b.list_bot_goals('alpha')['count'], 1)
        self.assertFalse(b.BASE.exists())
        self.assertEqual(snapshot_tree(self.root), snapshot_no_base)

    def test_list_goals_filtering_guard_owner_redaction_limit_and_truncation(self):
        applied = b.create_bot_goal(**self.goal_args(
            session_id='session-1', objective='Alpha applied goal',
            allowed_tools=['terminal', 'file'], max_turns=3, dry_run=False))
        self.assertTrue(applied['applied'])
        b.create_bot_goal(**self.goal_args(
            bot='beta', session_id='session-2',
            objective='Beta owned goal', max_turns=2, dry_run=False))
        self.seed_goal('session-2', {
            'goal': 'Alpha secret goal password=goal-secret-123',
            'status': 'done',
            'turns_used': 2,
            'max_turns': 2,
            'last_reason': 'token=reason-secret-456',
            'contract': {
                'outcome': 'Outcome password=contract-secret-out',
                'verification': 'Verify token=contract-secret-ver',
                'constraints': '',
                'boundaries': 'Bounds password=contract-secret-bnd',
                'stop_when': 'Stop token=contract-secret-stop',
            },
            'subgoals': ['Extra password=subgoal-secret'],
            'gates': [{'command': 'echo gate-secret'}],
        })
        self.seed_goal('session-3', {
            'goal': 'Paused secret goal Bearer bearer-goal-secret',
            'status': 'paused',
            'turns_used': 1,
            'max_turns': 4,
            'paused_reason': 'Bearer pause-secret-789',
        })
        self.seed_state_rows([
            ('goal:z-bad/id', json.dumps({'goal': 'bad session'})),
            ('goal:z-bad-json', '[broken'),
            ('goal:z-bad-status', json.dumps({'goal': 'x', 'status': 'bogus'})),
            ('goal:', json.dumps({'goal': 'empty session'})),
            ('loop:session-4', json.dumps({'prompt': 'loop'})),
        ])
        snapshot = snapshot_tree(self.root)
        audit_before = self.audit_bytes()
        calls_before = len(self.native_calls)

        listing = b.list_bot_goals('alpha')
        self.assertEqual(listing['bot'], 'alpha')
        self.assertEqual(listing['owner'], 'alpha')
        self.assertEqual(listing['owner_bot'], 'alpha')
        self.assertEqual(listing['count'], 3)
        self.assertEqual(listing['total'], 3)
        self.assertFalse(listing['truncated'])
        self.assertEqual(
            [row['session_id'] for row in listing['goals']],
            ['session-1', 'session-2', 'session-3'])
        first = listing['goals'][0]
        self.assertEqual(first['status'], 'active')
        self.assertEqual(first['guard']['revision'], applied['revision'])
        self.assertEqual(first['guard']['allowed_tools'], ['terminal', 'file'])
        # Beta's guard for the same session id is never joined to alpha's goal.
        self.assertIsNone(listing['goals'][1]['guard'])
        self.assertIsNone(listing['goals'][2]['guard'])
        self.assertEqual(listing['goals'][1]['budget_remaining'], 0)
        self.assertEqual(listing['goals'][1]['turns_used'],
                         listing['goals'][1]['max_turns'])
        self.assertTrue(listing['goals'][1]['budget_exhausted'])
        self.assertFalse(listing['goals'][0]['budget_exhausted'])
        self.assertFalse(listing['goals'][2]['budget_exhausted'])
        self.assert_no_secrets(listing)
        self.assertIn('[REDACTED]', listing['goals'][1]['objective'])
        self.assertIn('[REDACTED]', listing['goals'][1]['last_reason'])
        self.assertIn('[REDACTED]', listing['goals'][2]['paused_reason'])
        self.assertEqual(listing['goals'][1]['gates'][0]['command'], '[REDACTED]')

        for bad_limit in (0, -1, 101, True, False, '5', 1.5, None):
            with self.subTest(limit=bad_limit):
                with self.assertRaisesRegex(
                        b.BridgeError, 'limit must be an integer from 1 to 100'):
                    b.list_bot_goals('alpha', bad_limit)
        one = b.list_bot_goals('alpha', 1)
        self.assertEqual(one['count'], 1)
        self.assertEqual(one['total'], 3)
        self.assertTrue(one['truncated'])
        self.assertEqual([r['session_id'] for r in one['goals']], ['session-1'])
        two = b.list_bot_goals('alpha', 2)
        self.assertEqual(two['count'], 2)
        self.assertEqual(two['total'], 3)
        self.assertTrue(two['truncated'])
        full = b.list_bot_goals('alpha', 3)
        self.assertFalse(full['truncated'])
        hundred = b.list_bot_goals('alpha', 100)
        self.assertEqual(hundred['count'], 3)
        self.assertFalse(hundred['truncated'])

        self.assertEqual(snapshot_tree(self.root), snapshot)
        self.assertEqual(self.audit_bytes(), audit_before)
        self.assertEqual(len(self.native_calls), calls_before)

        # Scan truncation uses the bounded MAX_GOAL_ROWS query.
        with closing(sqlite3.connect(str(self.alpha / 'state.db'))) as db, db:
            db.execute("DELETE FROM state_meta WHERE key = 'goal:'")
        with mock.patch.object(g, 'MAX_GOAL_ROWS', 2):
            scanned = b.list_bot_goals('alpha')
        self.assertEqual(scanned['count'], 2)
        self.assertEqual(scanned['total'], 2)
        self.assertTrue(scanned['truncated'])
        self.assertEqual(
            [row['session_id'] for row in scanned['goals']],
            ['session-1', 'session-2'])

    def test_list_missing_state_policy_denied_and_invalid_policy_no_data(self):
        before = snapshot_tree(self.root)
        empty = b.list_bot_goals('alpha')
        self.assertEqual(empty['bot'], 'alpha')
        self.assertEqual(empty['goals'], [])
        self.assertEqual(empty['count'], 0)
        self.assertEqual(empty['total'], 0)
        self.assertFalse(empty['truncated'])
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.native_mock.assert_not_called()

        self.seed_goal('secret-1', {
            'goal': 'Secret list goal password=goal-secret-123',
            'status': 'active',
            'turns_used': 0,
            'max_turns': 2,
        })
        self.policy(allowed_bots=['alpha'], allowed_tiers={'alpha': ['operate']})
        snapshot = snapshot_tree(self.root)
        for call in (lambda: b.list_bot_goals('alpha'),
                     lambda: b.get_bot_goal('alpha', 'secret-1')):
            with self.assertRaisesRegex(
                    b.BridgeError, 'Policy denies the requested tier: read') as raised:
                call()
            self.assertNotIn('Secret list', str(raised.exception))
            self.assertNotIn('goal-secret-123', str(raised.exception))
        self.assertEqual(snapshot_tree(self.root), snapshot)
        self.assertEqual(self.audit_bytes(), b'')

        self.policy(allowed_bots=['beta'], allowed_tiers=['operate'])
        snapshot = snapshot_tree(self.root)
        with self.assertRaisesRegex(
                b.BridgeError, 'Policy denies access to this bot') as raised:
            b.list_bot_goals('alpha')
        self.assertNotIn('Secret list', str(raised.exception))
        self.assertEqual(snapshot_tree(self.root), snapshot)
        self.assertEqual(self.audit_bytes(), b'')

        (b.BASE / 'policy.json').write_text('{}')
        snapshot = snapshot_tree(self.root)
        for call in (lambda: b.list_bot_goals('alpha'),
                     lambda: b.get_bot_goal('alpha', 'secret-1')):
            with self.assertRaisesRegex(
                    b.BridgeError, 'Invalid policy file; access denied'):
                call()
        self.assertEqual(snapshot_tree(self.root), snapshot)
        self.assertEqual(self.audit_bytes(), b'')
        self.native_mock.assert_not_called()

    # ------------------------------------------------------------------ MCP catalog / tiers

    def test_mcp_catalog_schemas_and_goal_tiers_registered(self):
        tools = {tool.name: tool for tool in asyncio.run(b.mcp.list_tools())}
        self.assertEqual(len(tools), 127)
        for name in ('create_bot_goal', 'get_bot_goal', 'list_bot_goals'):
            self.assertIn(name, tools)
            self.assertTrue(callable(getattr(b, name)))
        create_schema = tools['create_bot_goal'].input_schema
        props = create_schema['properties']
        self.assertEqual(create_schema['required'], [
            'bot', 'session_id', 'objective', 'success_criteria',
            'scope', 'stop_conditions', 'allowed_tools'])
        for field in ('bot', 'session_id', 'objective', 'success_criteria',
                      'scope', 'stop_conditions', 'constraints',
                      'expected_revision'):
            self.assertEqual(props[field]['type'], 'string')
        self.assertEqual(props['allowed_tools']['type'], 'array')
        self.assertEqual(props['allowed_tools']['items']['type'], 'string')
        self.assertEqual(props['constraints']['default'], '')
        self.assertEqual(props['expected_revision']['default'], '')
        self.assertEqual(props['max_turns']['type'], 'integer')
        self.assertEqual(props['max_turns']['default'], 20)
        self.assertEqual(props['token_budget']['anyOf'], [
            {'type': 'integer'}, {'type': 'null'}])
        self.assertIsNone(props['token_budget']['default'])
        self.assertEqual(props['time_budget_seconds']['anyOf'], [
            {'type': 'integer'}, {'type': 'null'}])
        self.assertIsNone(props['time_budget_seconds']['default'])
        self.assertEqual(props['dry_run']['type'], 'boolean')
        self.assertIs(props['dry_run']['default'], True)

        get_schema = tools['get_bot_goal'].input_schema
        self.assertEqual(get_schema['required'], ['bot', 'session_id'])
        self.assertEqual(get_schema['properties']['bot']['type'], 'string')
        self.assertEqual(get_schema['properties']['session_id']['type'], 'string')
        list_schema = tools['list_bot_goals'].input_schema
        self.assertEqual(list_schema['required'], ['bot'])
        self.assertEqual(list_schema['properties']['bot']['type'], 'string')
        self.assertEqual(list_schema['properties']['limit']['type'], 'integer')
        self.assertEqual(list_schema['properties']['limit']['default'], 50)

        # Tier registration via the shared policy governance wrapper.
        self.policy(allowed_bots=['alpha'], allowed_tiers={'alpha': ['read']})
        with self.assertRaisesRegex(
                b.BridgeError, 'Policy denies the requested tier: operate'):
            b.create_bot_goal(**self.goal_args())
        self.assertEqual(
            b.get_bot_goal('alpha', 'session-1')['code'], 'goal_not_found')
        self.assertEqual(b.list_bot_goals('alpha')['goals'], [])
        self.policy(allowed_bots=['alpha'], allowed_tiers={'alpha': ['operate']})
        preview = b.create_bot_goal(**self.goal_args())
        self.assertTrue(preview['valid'])
        self.assertFalse(preview['applied'])
        self.assertTrue(preview['policy_active'])
        for call in (lambda: b.get_bot_goal('alpha', 'session-1'),
                     lambda: b.list_bot_goals('alpha')):
            with self.assertRaisesRegex(
                    b.BridgeError, 'Policy denies the requested tier: read'):
                call()

    # ------------------------------------------------------------------ security regressions

    def test_unconstrained_profile_catalog_wildcards_aliases_and_explicit_config(self):
        before = snapshot_tree(self.root)
        core = g.create_bot_goal

        # Unconstrained default profile accepts only known Hermes toolsets.
        for known in ('terminal', 'file', 'cronjob', 'cron', 'browser',
                      'skills', 'memory', 'hermes-cli'):
            with self.subTest(known=known):
                self.assertTrue(core(**self.goal_args(
                    allowed_tools=[known]))['valid'])
        for unknown in ('not_a_real_toolset', 'mcp:vendor:tool',
                        'mcp-hermes-bot-hub-ro', 'plugin_unknown'):
            with self.subTest(unknown=unknown):
                with self.assertRaisesRegex(
                        b.BridgeError,
                        'Toolset is not a known Hermes toolset or explicitly '
                        f'enabled by the bot profile: {unknown}'):
                    core(**self.goal_args(allowed_tools=[unknown]))
        self.assertEqual(snapshot_tree(self.root), before)

        # Explicit profile enablement permits a plugin/MCP-like identifier.
        self.set_config({
            'enabled_toolsets': ['terminal', 'mcp:vendor:tool', 'custom_plugin'],
            'platform_toolsets': {
                'api_server': ['terminal', 'mcp:vendor:tool', 'custom_plugin']},
        })
        before = snapshot_tree(self.root)
        for explicit in ('terminal', 'mcp:vendor:tool', 'custom_plugin'):
            with self.subTest(explicit=explicit):
                self.assertTrue(core(**self.goal_args(
                    allowed_tools=[explicit]))['valid'])
        with self.assertRaisesRegex(
                b.BridgeError,
                'Toolset is not allowed by the bot profile: browser'):
            core(**self.goal_args(allowed_tools=['browser']))

        # Symmetric cron/cronjob alias: enabling cronjob allows cron, and
        # disabling cronjob blocks cron as well as cronjob.
        self.set_config({'enabled_toolsets': ['cronjob']})
        alias_snapshot = snapshot_tree(self.root)
        self.assertTrue(core(**self.goal_args(
            allowed_tools=['cron']))['valid'])
        self.assertEqual(snapshot_tree(self.root), alias_snapshot)
        self.set_config({
            'enabled_toolsets': ['cronjob'],
            'disabled_toolsets': ['cronjob'],
        })
        disabled_snapshot = snapshot_tree(self.root)
        for alias in ('cron', 'cronjob'):
            with self.subTest(disabled='cronjob', alias=alias):
                with self.assertRaisesRegex(
                        b.BridgeError,
                        f'Toolset is not allowed by the bot profile: {alias}'):
                    core(**self.goal_args(allowed_tools=[alias]))
        self.assertEqual(snapshot_tree(self.root), disabled_snapshot)

        # Wildcard disabled_toolsets blocks every toolset even if enabled.
        for config in (
            {'enabled_toolsets': ['terminal'], 'disabled_toolsets': ['all']},
            {'enabled_toolsets': ['terminal'], 'agent': {'disabled_toolsets': ['all']}},
            {'enabled_toolsets': ['terminal'], 'disabled_toolsets': ['*']},
            {'enabled_toolsets': ['terminal'], 'agent': {'disabled_toolsets': ['*']}},
        ):
            with self.subTest(wildcard=config):
                self.set_config(config)
                snapshot = snapshot_tree(self.root)
                with self.assertRaisesRegex(
                        b.BridgeError,
                        'Toolset is not allowed by the bot profile: terminal'):
                    core(**self.goal_args(allowed_tools=['terminal']))
                self.assertEqual(snapshot_tree(self.root), snapshot)

        # Wildcard enabled_toolsets permits known catalog toolsets only.
        self.set_config({'enabled_toolsets': ['*']})
        wildcard_snapshot = snapshot_tree(self.root)
        self.assertTrue(core(**self.goal_args(
            allowed_tools=['terminal']))['valid'])
        with self.assertRaisesRegex(
                b.BridgeError,
                'Toolset is not a known Hermes toolset or explicitly enabled '
                'by the bot profile: unknown_plugin'):
            core(**self.goal_args(allowed_tools=['unknown_plugin']))
        self.assertEqual(snapshot_tree(self.root), wildcard_snapshot)

        # Scalar disabled_toolsets names are honored rather than ignored.
        self.set_config({'disabled_toolsets': 'terminal'})
        scalar_snapshot = snapshot_tree(self.root)
        with self.assertRaisesRegex(
                b.BridgeError,
                'Toolset is not allowed by the bot profile: terminal'):
            core(**self.goal_args(allowed_tools=['terminal']))
        self.assertEqual(snapshot_tree(self.root), scalar_snapshot)

        # Explicit empty enabled_toolsets enables zero tools (fail closed),
        # even when a platform list is present.
        for config in (
            {'enabled_toolsets': []},
            {'enabled_toolsets': [],
             'platform_toolsets': {'api_server': ['terminal']}},
            {'enabled_toolsets': ['bad tool']},
        ):
            with self.subTest(empty_enabled=config):
                self.set_config(config)
                snapshot = snapshot_tree(self.root)
                with self.assertRaisesRegex(
                        b.BridgeError,
                        'Toolset is not allowed by the bot profile: terminal'):
                    core(**self.goal_args(allowed_tools=['terminal']))
                self.assertEqual(snapshot_tree(self.root), snapshot)
        self.assertEqual(self.goal_native_calls, [])
        self.assertFalse((b.BASE / g.STORE_NAME).exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

    def test_concurrent_first_time_guard_store_initialization_is_safe(self):
        # No guard store exists yet. Block the first writer inside sqlite3.connect
        # after bot_goals.db has been created but before its schema executes; a
        # concurrent create_bot_goal pre-lock read must wait for initialization
        # instead of failing with "Bot goal store is unavailable".
        self.assertFalse((b.BASE / g.STORE_NAME).exists())
        original_connect = sqlite3.connect
        original_read_guard = g._read_guard_record
        connect_entered = threading.Event()
        release_connect = threading.Event()
        reader_entered = threading.Event()
        reader_finished = threading.Event()
        state = {'calls': 0}
        state_lock = threading.Lock()

        def connect_proxy(*args, **kwargs):
            with state_lock:
                call_index = state['calls']
                state['calls'] += 1
            if call_index == 0:
                connect_entered.set()
                release_connect.wait(timeout=5)
            return original_connect(*args, **kwargs)

        def read_guard_proxy(bot, session_id):
            if threading.current_thread().name == 'reader':
                reader_entered.set()
                try:
                    return original_read_guard(bot, session_id)
                finally:
                    reader_finished.set()
            return original_read_guard(bot, session_id)

        results = []
        errors = []

        def worker(label):
            try:
                result = g.create_bot_goal(**self.goal_args(
                    session_id='first-session', dry_run=False))
                with state_lock:
                    results.append((label, result))
            except Exception as exc:  # pragma: no cover - assertion reports it
                with state_lock:
                    errors.append((label, exc))

        with mock.patch.object(g.sqlite3, 'connect', side_effect=connect_proxy), \
                mock.patch.object(g, '_read_guard_record', side_effect=read_guard_proxy):
            writer = threading.Thread(target=worker, args=('writer',), name='writer')
            writer.start()
            self.assertTrue(connect_entered.wait(timeout=5))
            reader = threading.Thread(target=worker, args=('reader',), name='reader')
            reader.start()
            self.assertTrue(reader_entered.wait(timeout=5))
            # In the unguarded implementation the reader fails immediately against
            # the empty file; in the guarded implementation it blocks on the lock.
            reader_finished.wait(timeout=0.3)
            release_connect.set()
            worker_threads = [writer, reader]
            for thread in worker_threads:
                thread.join(timeout=15)
                self.assertFalse(thread.is_alive())

        self.assertEqual(errors, [])
        self.assertEqual(len(results), 2)
        applied = [result for _, result in results if result.get('applied')]
        exists = [result for _, result in results
                  if result.get('code') == 'goal_exists']
        self.assertEqual(len(applied), 1)
        self.assertEqual(len(exists), 1)
        self.assertEqual(len(self.goal_native_calls), 1)
        rows = self.guard_rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['session_id'], 'first-session')
        success = [row for row in self.audit_rows() if row['outcome'] == 'success']
        self.assertEqual(len(success), 1)

    def test_preview_redacts_url_credentials_jwt_aws_and_private_keys(self):
        secrets = (
            'url-password-secret-111',
            'url-query-secret-222',
            'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJqd3Qtc2VjcmV0LTMzMyJ9'
            '.c2lnbmF0dXJlLXNlY3JldC00NDQ',
            'AKIAIOSFODNN7EXAMPLE',
            'MIIEvQIBADANBgkqhkiG9w0BAQEFAASC-secret-555',
            'ssh-private-secret-666',
        )
        objective = (
            'Fetch https://user:url-password-secret-111@example.test/path'
            '?token=url-query-secret-222&mode=1 then send '
            + secrets[2] + ' and ' + secrets[3]
        )
        criteria = (
            '-----BEGIN PRIVATE KEY-----\n' + secrets[4]
            + '\n-----END PRIVATE KEY-----'
        )
        scope = (
            '-----BEGIN OPENSSH PRIVATE KEY-----\n' + secrets[5]
            + '\n-----END OPENSSH PRIVATE KEY-----'
        )
        stop = 'password=stop-secret-444'
        constraints = 'Authorization: Bearer bearer-secret-777'
        before = snapshot_tree(self.root)
        result = g.create_bot_goal(**self.goal_args(
            objective=objective,
            success_criteria=criteria,
            scope=scope,
            stop_conditions=stop,
            constraints=constraints,
            allowed_tools=['terminal']))
        self.assertTrue(result['valid'])
        self.assert_no_secrets(result, secrets)
        self.assertIn('[REDACTED]', result['objective'])
        self.assertIn('[REDACTED]', result['contract']['verification'])
        self.assertIn('[REDACTED]', result['contract']['boundaries'])
        self.assertNotIn('user:', result['objective'])
        self.assertNotIn('url-query-secret-222', result['objective'])
        json.dumps(result, ensure_ascii=True)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertEqual(self.goal_native_calls, [])

    def test_get_list_redact_patterns_controls_surrogates_and_bound_huge_state(self):
        secrets = (
            'get-url-password-111',
            'get-url-query-222',
            'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJnZXQtanMtc2VjcmV0LTMzMyJ9'
            '.c2lnbmF0dXJlLWdldC00NDQ',
            'AKIAIOSFODNN7EXAMPLE',
            'MIIEvQIBADANBgkqhkiG9w0BAQEFAASC-get-secret-555',
            'get-private-key-secret-666',
        )
        objective = (
            'bad\x00\x1b\u202e'
            + ' https://user:get-url-password-111@example.test/?token=get-url-query-222'
            + ' ' + secrets[2] + ' ' + secrets[3] + ' \ud800'
            + ' ' + 'o' * 1200
        )
        contract = {
            'outcome': objective,
            'verification': '-----BEGIN PRIVATE KEY-----\n' + secrets[4]
                            + '\n-----END PRIVATE KEY-----',
            'constraints': '',
            'boundaries': '-----BEGIN OPENSSH PRIVATE KEY-----\n' + secrets[5]
                          + '\n-----END OPENSSH PRIVATE KEY-----',
            'stop_when': 'Bearer bearer-get-secret-777',
        }
        state = {
            'goal': objective,
            'status': 'active',
            'turns_used': 0,
            'max_turns': 3,
            'last_reason': 'token=reason-get-secret-888\x00\ud800 ' + 'r' * 900,
            'contract': contract,
            'subgoals': ['subgoals password=subgoal-get-secret-999\ud800'],
            'gates': [{'command': 'curl https://user:gate-pass@example.test/?token=gate-secret'}],
        }
        self.seed_goal('redact-get', state)
        self.seed_state_rows([
            ('goal:huge', 'x' * (g.MAX_GOAL_RAW + 1)),
            ('goal:' + 'k' * 300, '{"goal":"huge key"}'),
        ])
        before = snapshot_tree(self.root)
        read = b.get_bot_goal('alpha', 'redact-get')
        listed = b.list_bot_goals('alpha')
        self.assertTrue(read['found'])
        self.assertEqual(listed['count'], 1)
        self.assertEqual(listed['goals'][0]['session_id'], 'redact-get')
        combined = json.dumps([read, listed], ensure_ascii=True)
        self.assert_no_secrets(combined, secrets + (
            'bearer-get-secret-777', 'reason-get-secret-888',
            'subgoal-get-secret-999', 'gate-pass', 'gate-secret'))
        for char in ('\x00', '\x1b', '\u202e', '\ud800'):
            self.assertNotIn(char, combined)
        self.assertLessEqual(len(read['goal']['objective']), g.MAX_TEXT)
        self.assertLessEqual(len(read['goal']['last_reason']), g.MAX_REASON)
        self.assertIn('[REDACTED]', read['goal']['objective'])
        self.assertIn('[REDACTED]', read['goal']['last_reason'])
        self.assertEqual(read['goal']['gates'][0]['command'], '[REDACTED]')
        # Oversized state_meta values/keys are excluded without loading/disclosure.
        huge = b.get_bot_goal('alpha', 'huge')
        self.assertEqual(huge['code'], 'goal_not_found')
        self.assertFalse(huge['found'])
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / g.STORE_NAME).exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

    def test_untrusted_state_db_symlink_and_hardlink_fail_closed_safely(self):
        secret_goal = {
            'goal': 'Trusted goal password=state-secret-123',
            'status': 'active',
            'turns_used': 0,
            'max_turns': 2,
            'contract': {field: '' for field in g.CONTRACT_FIELDS},
        }
        self.seed_goal('trusted-session', secret_goal)
        state_path = self.alpha / 'state.db'
        before_base = (b.BASE / g.STORE_NAME).exists()
        target = self.root / 'state-target.db'
        state_path.rename(target)
        state_path.symlink_to(target)
        snapshot = snapshot_tree(self.root)
        for call in (lambda: b.get_bot_goal('alpha', 'trusted-session'),
                     lambda: b.list_bot_goals('alpha')):
            with self.subTest(case='symlink'), self.assertRaises(b.BridgeError) as raised:
                call()
            self.assertNotIn('state-secret-123', str(raised.exception))
            self.assertNotIn(str(target), str(raised.exception))
        self.assertEqual(snapshot_tree(self.root), snapshot)
        self.assertFalse((b.BASE / g.STORE_NAME).exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assertEqual(before_base, (b.BASE / g.STORE_NAME).exists())

        state_path.unlink()
        target.rename(state_path)
        hardlink = self.root / 'state-hardlink.db'
        os.link(state_path, hardlink)
        snapshot = snapshot_tree(self.root)
        for call in (lambda: b.get_bot_goal('alpha', 'trusted-session'),
                     lambda: b.list_bot_goals('alpha')):
            with self.subTest(case='hardlink'), self.assertRaises(b.BridgeError) as raised:
                call()
            self.assertNotIn('state-secret-123', str(raised.exception))
        self.assertEqual(snapshot_tree(self.root), snapshot)
        self.assertFalse((b.BASE / g.STORE_NAME).exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

    def test_rollback_never_clears_newer_goal_with_same_objective(self):
        objective = 'Shared objective password=objective-secret-111'

        @contextmanager
        def competing_write_db():
            with self._real_write_db() as db:
                class Proxy:
                    def execute(inner, sql, params=()):
                        if 'INSERT INTO bot_goals' in sql:
                            # Another writer replaces the goal after our native
                            # write with the same text but a newer timestamp.
                            self.seed_goal('competing-newer', {
                                'goal': objective,
                                'status': 'active',
                                'turns_used': 0,
                                'max_turns': 3,
                                'created_at': 1700000001.0,
                                'contract': {field: '' for field in g.CONTRACT_FIELDS},
                            })
                            raise sqlite3.OperationalError('simulated guard failure')
                        return db.execute(sql, params)

                    def commit(inner):
                        return db.commit()

                    def rollback(inner):
                        return db.rollback()

                yield Proxy()

        self._real_write_db = g._write_db
        self.addCleanup(lambda: setattr(g, '_write_db', self._real_write_db))
        with mock.patch.object(g, '_write_db', new=competing_write_db):
            with self.assertRaisesRegex(
                    b.BridgeError,
                    'Cannot save bot goal guard record; native goal rollback attempted'):
                b.create_bot_goal(**self.goal_args(
                    session_id='competing-newer', objective=objective,
                    max_turns=3, dry_run=False))
        newer = json.loads(self.read_state_goal('competing-newer'))
        self.assertEqual(newer['status'], 'active')
        self.assertEqual(newer['goal'], objective)
        self.assertEqual(newer['created_at'], 1700000001.0)
        self.assertEqual(self.guard_rows(), [])
        rows = self.audit_rows()
        self.assertEqual([row['outcome'] for row in rows], ['error'])
        self.assert_no_secrets(rows)

    # ------------------------------------------------------------------ real Hermes reference runtime

    def runtime_available(self):
        return (
            b.HERMES_PYTHON.is_file()
            and (b.HERMES_AGENT / 'hermes_cli' / 'goals' / 'manager.py').is_file()
        )

    def test_real_native_goal_runtime_persists_state_meta_and_contract(self):
        if not self.runtime_available():
            self.skipTest('Local Hermes reference runtime unavailable')
        calls = []

        def native_wrapper(code, payload=None, timeout=30):
            calls.append((code, dict(payload) if isinstance(payload, dict) else payload))
            return self.real_native(code, payload, timeout)

        objective = 'Real fixture objective'
        criteria = 'Real fixture verification passes'
        scope = 'Only real fixture workspace files'
        stop = 'Stop when the real fixture verification passes'
        constraints = 'Do not contact live services'
        args = self.goal_args(
            bot='alpha', session_id='real-session', objective=objective,
            success_criteria=criteria, scope=scope, stop_conditions=stop,
            allowed_tools=['terminal'], constraints=constraints,
            max_turns=4, token_budget=500, time_budget_seconds=60,
            dry_run=True)
        env = mock.patch.dict(os.environ, {
            'HOME': str(self.root), 'PYTHONDONTWRITEBYTECODE': '1'}, clear=True)
        with (
            env,
            mock.patch.object(b, '_run_hermes', side_effect=native_wrapper),
            mock.patch.object(b, '_api', side_effect=self._unexpected_live_call),
        ):
            preview = b.create_bot_goal(**args)
            self.assertTrue(preview['valid'])
            self.assertFalse(preview['applied'])
            self.assertFalse((self.alpha / 'state.db').exists())
            self.assertNotIn(g.GOAL_NATIVE, [code for code, _ in calls])
            self.assertFalse((b.BASE / g.STORE_NAME).exists())
            self.assertFalse((b.BASE / 'audit.jsonl').exists())

            applied = b.create_bot_goal(**dict(args, dry_run=False))
            self.assertTrue(applied['applied'])
            self.assertEqual(applied['goal']['objective'], objective)
            self.assertEqual(applied['goal']['status'], 'active')
            self.assertEqual(applied['native_goal']['status'], 'active')
            self.assertEqual(applied['native_goal']['max_turns'], 4)
            self.assertEqual(applied['native_goal']['turns_used'], 0)
            self.assert_hash(applied['guard']['revision'])
            self.assertEqual(applied['guard']['revision'], applied['revision'])
            self.assertEqual(len([c for c, _ in calls if c == g.GOAL_NATIVE]), 1)

            raw_text = self.read_state_goal('real-session')
            self.assertIsNotNone(raw_text)
            raw = json.loads(raw_text)
            self.assertEqual(raw['status'], 'active')
            self.assertEqual(raw['goal'], objective)
            self.assertEqual(raw['max_turns'], 4)
            self.assertEqual(raw['turns_used'], 0)
            self.assertEqual(raw['contract'], {
                'outcome': objective,
                'verification': criteria,
                'constraints': constraints,
                'boundaries': scope,
                'stop_when': stop,
            })
            # Verify the exact native state_meta key.
            with b._read_sqlite(self.alpha / 'state.db', allow_closed_wal=True) as db:
                key = db.execute(
                    "SELECT key FROM state_meta WHERE key = 'goal:real-session'"
                ).fetchone()
            self.assertIsNotNone(key)

            guard_rows = self.guard_rows()
            self.assertEqual(len(guard_rows), 1)
            self.assertEqual(guard_rows[0]['bot'], 'alpha')
            self.assertEqual(guard_rows[0]['session_id'], 'real-session')
            self.assertEqual(guard_rows[0]['allowed_tools'], '["terminal"]')
            self.assertEqual(guard_rows[0]['max_turns'], 4)
            self.assertEqual(guard_rows[0]['token_budget'], 500)
            self.assertEqual(guard_rows[0]['time_budget_seconds'], 60)
            self.assertEqual(guard_rows[0]['revision'], applied['revision'])

            read = b.get_bot_goal('alpha', 'real-session')
            self.assertTrue(read['found'])
            self.assertEqual(read['goal']['status'], 'active')
            self.assertEqual(read['goal']['objective'], objective)
            self.assertEqual(read['goal']['max_turns'], 4)
            self.assertEqual(read['goal']['turns_used'], 0)
            self.assertEqual(read['goal']['budget_remaining'], 4)
            self.assertFalse(read['budget_exhausted'])
            self.assertEqual(read['goal']['contract'], raw['contract'])
            self.assertEqual(read['guard']['revision'], applied['revision'])

            listed = b.list_bot_goals('alpha')
            self.assertEqual([row['session_id'] for row in listed['goals']],
                             ['real-session'])
            self.assertEqual(listed['goals'][0]['guard']['revision'],
                             applied['revision'])

            state_before = raw_text
            calls_before = len(calls)
            existing = b.create_bot_goal(**dict(
                args, objective='Second real goal', dry_run=False))
            self.assertEqual(existing['code'], 'goal_exists')
            self.assertFalse(existing['applied'])
            self.assertEqual(len([c for c, _ in calls if c == g.GOAL_NATIVE]), 1)
            self.assertEqual(self.read_state_goal('real-session'), state_before)
            self.assertEqual(
                len([r for r in self.audit_rows() if r['outcome'] == 'success']), 1)
            self.assertGreaterEqual(len(calls), calls_before)


if __name__ == '__main__':
    unittest.main()
