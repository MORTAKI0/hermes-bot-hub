"""HBH-13 goal blocker and resumable checkpoint acceptance using disposable fixtures only."""
import asyncio
from contextlib import closing, contextmanager
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import tempfile
import time
import unittest
from unittest import mock

import bridge as b
import goal_blockers
import goals as g
import run_budgets as rb
import wave1 as w


RUN_STATE_SCHEMA = '''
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

OPS_SCHEMA = '''CREATE TABLE operations (
    bot TEXT, request_id TEXT, payload_hash TEXT, mode TEXT, session_id TEXT, run_id TEXT,
    requested_provider TEXT, requested_model TEXT, actual_provider TEXT, actual_model TEXT,
    model_lock TEXT, status TEXT, result TEXT, error TEXT, created_at TEXT, updated_at TEXT,
    PRIMARY KEY(bot, request_id));'''

JWT_SECRET = (
    'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJoYmgtMTMtc2VjcmV0In0'
    '.c2lnbmF0dXJlLXNlY3JldC1oYmgtMTM'
)
AWS_SECRET = 'AKIAIOSFODNN7EXAMPLE'
PEM_SECRET = 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASC-hbh13-private-key-secret'
PEM_BLOCK = (
    '-----BEGIN PRIVATE KEY-----\n' + PEM_SECRET
    + '\n-----END PRIVATE KEY-----'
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


def max_string_length(value):
    if isinstance(value, str):
        return len(value)
    if isinstance(value, dict):
        return max([max_string_length(k) for k in value] + [
            max_string_length(v) for v in value.values()] or [0])
    if isinstance(value, (list, tuple)):
        return max([max_string_length(v) for v in value] or [0])
    return 0


class GoalBlockerTests(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='bot-hub-hbh13-')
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
        patch = mock.patch.object(b, '_run_hermes', side_effect=self.fake_native)
        patch.start()
        self.addCleanup(patch.stop)

    # ------------------------------------------------------------------ fixtures

    def make_profile(self, name):
        home = b.PROFILES / name
        home.mkdir(mode=0o700)
        os.chmod(home, 0o700)
        data = {
            'model': {'provider': 'old', 'default': 'm0', 'base_url': 'https://old'},
            'other': 42,
        }
        (home / 'config.yaml').write_text(json.dumps(data))
        (home / 'profile.yaml').write_text('{}')
        (home / 'SOUL.md').write_text('Helpful')
        return home

    def policy(self, **kwargs):
        data = dict(
            allowed_bots=['alpha', 'beta'],
            allowed_tiers=['read', 'operate', 'admin'],
            allowed_models=['new/*', 'old/*'],
        )
        data.update(kwargs)
        b.BASE.mkdir(exist_ok=True, mode=0o700)
        os.chmod(b.BASE, 0o700)
        path = b.BASE / 'policy.json'
        path.write_text(json.dumps(data))
        return path

    def clear_policy(self):
        path = b.BASE / 'policy.json'
        if path.exists() or path.is_symlink():
            path.unlink()

    def fake_native(self, code, payload=None, timeout=30):
        self.native_calls.append((
            code, dict(payload) if isinstance(payload, dict) else payload))
        if payload and set(payload) == {'content'}:
            return json.loads(payload['content'] or '{}')
        if payload and set(payload) == {'data'}:
            return {'content': json.dumps(payload['data'])}
        if code == g.GOAL_NATIVE:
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
        raise AssertionError('Unexpected Hermes boundary: ' + repr(payload))

    def create_guard(self, bot='alpha', session_id='guard-session', **overrides):
        args = dict(
            bot=bot,
            session_id=session_id,
            objective='Guard fixture password=objective-secret-111',
            success_criteria='Fixture verification token=criteria-secret-222',
            scope='Disposable fixture password=scope-secret-333',
            stop_conditions='Stop after fixture token=stop-secret-444',
            constraints='No network password=constraint-secret-555',
            allowed_tools=['terminal'],
            max_turns=4,
            dry_run=False,
        )
        args.update(overrides)
        result = b.create_bot_goal(**args)
        self.assertTrue(result['applied'])
        self.native_calls.clear()
        return result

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

    def remove_path(self, path):
        if path.is_symlink() or path.is_file():
            path.unlink()
        elif path.is_dir():
            shutil.rmtree(path)

    def write_db(self, path, schemas, rows, mode=0o600):
        path.parent.mkdir(parents=True, exist_ok=True)
        for suffix in ('', '-wal', '-shm', '-journal'):
            sidecar = Path(str(path) + suffix)
            if sidecar.exists() or sidecar.is_symlink():
                self.remove_path(sidecar)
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
        os.chmod(path, mode)
        return path

    def run_state_row(self, **overrides):
        progress = {
            'session_id': 'session-1',
            'last_status': 'stopped',
            'last_completed_step': 'Completed fixture step',
            'turns': 2,
            'tokens': 40,
            'time_seconds': 1.5,
            'saved_progress': True,
            'updated_at': '2026-01-01T00:00:00+00:00',
        }
        row = dict(
            bot='alpha', request_id='req-1', run_id='run-1',
            session_id='session-1', budget_revision='rev-1',
            budget_json='{}', state='stopped', limit_kind='turn_limit',
            limit_value=5, observed_json='{}',
            progress_json=json.dumps(progress),
            created_at='2026-01-01T00:00:00+00:00',
            updated_at='2026-01-01T00:00:00+00:00',
        )
        row.update(overrides)
        return row

    def seed_run_states(self, rows, path=None, mode=0o600):
        return self.write_db(
            path or (b.BASE / rb.STATE_NAME),
            [RUN_STATE_SCHEMA],
            [('run_states', row) for row in rows],
            mode=mode,
        )

    def op_row(self, **overrides):
        row = dict(
            bot='alpha', request_id='req-op', payload_hash='HASH',
            mode='ask', session_id='session-op', run_id='run-op',
            requested_provider='', requested_model='',
            actual_provider='provider-one', actual_model='model-one',
            model_lock='', status='completed',
            result=json.dumps({'last_completed_step': 'Completed ops step'}),
            error='', created_at='2026-01-01T00:00:00+00:00',
            updated_at='2026-01-01T00:00:00+00:00',
        )
        row.update(overrides)
        return row

    def seed_operations(self, rows, path=None, mode=0o600):
        return self.write_db(
            path or (b.BASE / 'operations.db'),
            [OPS_SCHEMA],
            [('operations', row) for row in rows],
            mode=mode,
        )

    def audit_bytes(self):
        path = b.BASE / 'audit.jsonl'
        return path.read_bytes() if path.exists() else b''

    def audit_rows(self):
        return [json.loads(line) for line in
                self.audit_bytes().decode().splitlines() if line]

    def assert_no_secrets(self, value, secrets=()):
        text = value if isinstance(value, str) else json.dumps(value, default=str)
        for secret in secrets:
            self.assertNotIn(secret, text)

    @contextmanager
    def read_only_boundary(self):
        with mock.patch.object(
                b, '_run_hermes',
                side_effect=AssertionError('Hermes subprocess called during read'),
        ) as native, mock.patch.object(
                b.subprocess, 'run',
                side_effect=AssertionError('subprocess.run called during read'),
        ) as subprocess, mock.patch.object(
                b, '_api',
                side_effect=AssertionError('API called during read'),
        ) as api, mock.patch.object(
                b.httpx, 'AsyncClient',
                side_effect=AssertionError('HTTP client called during read'),
        ) as http, mock.patch.object(
                w, 'record_audit',
                side_effect=AssertionError('audit recorded during read'),
        ) as audit:
            yield
        native.assert_not_called()
        subprocess.assert_not_called()
        api.assert_not_called()
        http.assert_not_called()
        audit.assert_not_called()

    def assert_bounded(self, value):
        self.assertLessEqual(max_string_length(value), 1000)


class GoalBlockerGetTests(GoalBlockerTests):
    # ------------------------------------------------------------------ AC1 fixture

    def test_blocked_missing_dependency_read_only_redacted_checkpoint(self):
        created = self.create_guard(session_id='blocked-session')

        progress = {
            'session_id': 'blocked-session',
            'run_id': 'run-blocked',
            'last_completed_step': (
                'Implemented fixture stubs for missing dependency '
                'token=step-secret-123 Bearer step-bearer-secret '
                'https://user:url-pass-secret@example.test/?token=url-query-secret '
                + JWT_SECRET + ' ' + AWS_SECRET + ' ' + PEM_BLOCK
                + ' ' + 'x' * 600),
            'last_status': 'stopped',
            'stop_outcome': 'budget_limit',
            'stop_error': 'token=stop-error-secret-456',
            'turns': 2,
            'tokens': 321,
            'time_seconds': 12.5,
            'saved_progress': True,
            'progress_at': '2026-02-01T00:00:01+00:00',
            'updated_at': '2026-02-01T00:00:01+00:00',
            'hidden_note': 'hidden-progress-secret-789',
        }
        self.seed_run_states([self.run_state_row(
            bot='alpha', request_id='req-blocked', run_id='run-blocked',
            session_id='blocked-session', state='stopped',
            limit_kind='turn_limit', limit_value=5,
            progress_json=json.dumps(progress),
            created_at='2026-01-31T00:00:00+00:00',
            updated_at='2026-02-01T00:00:00+00:00',
        )])
        self.seed_goal('blocked-session', {
            'goal': 'Ship fixture password=goal-secret-123 Bearer bearer-goal-secret',
            'status': 'paused',
            'turns_used': 2,
            'max_turns': 4,
            'created_at': 1700000000.0,
            'last_turn_at': 1700000010.0,
            'last_verdict': 'blocked',
            'last_reason': 'missing dependency fixture-lib token=reason-secret-456',
            'paused_reason': (
                'needs_user: missing dependency fixture-lib '
                'Bearer pause-secret-789 '
                'https://user:pause-url-secret@example.test/?token=pause-query-secret '
                + JWT_SECRET),
            'waiting_on_pid': 4321,
            'waiting_on_session': 'wait-session-1',
            'waiting_until': 1900000000.0,
            'waiting_reason': 'waiting on missing dependency password=wait-secret',
            'blocker_checks': 2,
            'next_blocker_check_at': 1700005000.0,
            'contract': {
                'outcome': 'Outcome password=contract-secret-out',
                'verification': 'Verify token=contract-secret-ver',
                'constraints': '',
                'boundaries': 'Bounds password=contract-secret-bnd',
                'stop_when': 'Stop token=contract-secret-stop',
            },
            'subgoals': ['Extra password=subgoal-secret'],
            'gates': [{
                'command': 'curl -H "Authorization: Bearer gate-command-secret-xyz"',
                'timeout_seconds': 300,
                'max_retries': 3,
                'attempts': 1,
                'last_exit_code': 1,
            }],
            'prompt': 'prompt-secret-xyz',
        })
        secrets = (
            'goal-secret-123', 'bearer-goal-secret', 'reason-secret-456',
            'pause-secret-789', 'pause-url-secret', 'pause-query-secret',
            'wait-secret', 'contract-secret-out', 'contract-secret-ver',
            'contract-secret-bnd', 'contract-secret-stop', 'subgoal-secret',
            'gate-command-secret-xyz', 'prompt-secret-xyz', 'step-secret-123',
            'step-bearer-secret', 'url-pass-secret', 'url-query-secret',
            'stop-error-secret-456', 'hidden-progress-secret-789',
            JWT_SECRET, AWS_SECRET, PEM_SECRET,
        )
        before = snapshot_tree(self.root)
        audit_before = self.audit_bytes()
        with self.read_only_boundary():
            result = b.get_bot_goal_blocker('alpha', 'blocked-session')
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertEqual(self.audit_bytes(), audit_before)
        self.assertEqual(self.native_calls, [])

        self.assertTrue(result['found'])
        self.assertNotIn('code', result)
        self.assertEqual(result['bot'], 'alpha')
        self.assertEqual(result['owner'], 'alpha')
        self.assertEqual(result['owner_bot'], 'alpha')
        self.assertEqual(result['session_id'], 'blocked-session')
        self.assertEqual(result['status'], 'paused')
        self.assertTrue(result['blocked'])
        self.assertTrue(result['resume_required'])
        self.assertFalse(result['auto_resume'])
        self.assertFalse(result['resumed'])
        self.assertEqual(result['resume_actions_performed'], [])
        self.assertEqual(result['action_taken'], 'none')
        self.assertFalse(result['mutated'])
        self.assertTrue(result['read_only'])
        self.assertFalse(result['budget_exhausted'])
        self.assertEqual(result['sources_checked'], [
            'native_goal_state', 'goal_guard', 'run_budget_state', 'operations'])
        self.assertIn('observed_at', result)

        blocker = result['blocker']
        self.assertEqual(blocker['kind'], 'needs_user')
        self.assertLessEqual(len(blocker['reason']), goal_blockers.MAX_REASON)
        self.assertIn('missing dependency fixture-lib', blocker['reason'])
        self.assertIn('[REDACTED]', blocker['reason'])
        self.assertNotIn('needs_user', blocker['reason'])
        self.assertEqual(blocker['waiting_on_pid'], 4321)
        self.assertEqual(blocker['waiting_on_session'], 'wait-session-1')
        self.assertEqual(blocker['waiting_until'], 1900000000.0)
        self.assertEqual(blocker['blocker_checks'], 2)
        self.assertEqual(blocker['next_blocker_check_at'], 1700005000.0)
        self.assertEqual(blocker['last_verdict'], 'blocked')
        self.assertEqual(blocker['since'], 1700000000.0)
        self.assertEqual(blocker['last_turn_at'], 1700000010.0)
        self.assertEqual(blocker['resume_hint'], '/goal resume')

        self.assertIn('missing dependency fixture-lib', result['resume_condition'])
        self.assertIn('/goal resume', result['resume_condition'])
        self.assertIn('Resolve with the user', result['resume_condition'])

        checkpoint = result['checkpoint']
        self.assertTrue(checkpoint['available'])
        self.assertEqual(checkpoint['source'], 'run_budget_state')
        self.assertEqual(checkpoint['last_status'], 'stopped')
        self.assertEqual(checkpoint['status'], 'stopped')
        self.assertTrue(checkpoint['saved_progress'])
        self.assertEqual(checkpoint['stopped_reason'], 'turn_limit')
        self.assertEqual(checkpoint['limit_kind'], 'turn_limit')
        self.assertEqual(checkpoint['limit_value'], 5)
        self.assertEqual(checkpoint['run_id'], 'run-blocked')
        self.assertEqual(checkpoint['request_id'], 'req-blocked')
        self.assertEqual(checkpoint['updated_at'], '2026-02-01T00:00:00+00:00')
        self.assertEqual(checkpoint['created_at'], '2026-01-31T00:00:00+00:00')
        self.assertEqual(checkpoint['observed_at'], '2026-02-01T00:00:00+00:00')
        self.assertEqual(checkpoint['last_verdict'], 'blocked')
        self.assertEqual(checkpoint['turns_used'], 2)
        self.assertEqual(checkpoint['max_turns'], 4)
        self.assertEqual(checkpoint['budget_remaining'], 2)
        self.assertTrue(checkpoint['read_only'])
        self.assertFalse(checkpoint['fabricated'])
        self.assertIsNone(checkpoint['reason'])
        step = checkpoint['last_completed_step']
        self.assertIsNotNone(step)
        self.assertLessEqual(len(step), goal_blockers.MAX_STEP)
        self.assertIn('Implemented fixture stubs', step)
        self.assertIn('[REDACTED]', step)
        self.assertEqual(checkpoint['progress']['turns'], 2)
        self.assertEqual(checkpoint['progress']['tokens'], 321)
        self.assertEqual(checkpoint['progress']['time_seconds'], 12.5)
        self.assertEqual(checkpoint['progress']['stop_outcome'], 'budget_limit')
        self.assertIn('[REDACTED]', checkpoint['progress']['stop_error'])
        self.assertEqual(len(checkpoint['sources']), 1)
        source = checkpoint['sources'][0]
        self.assertEqual(source['name'], 'run_budget_state')
        self.assertEqual(source['kind'], 'hub-sqlite')
        self.assertEqual(source['locator'], 'run_budget_state.db:run_states')
        self.assertEqual(source['request_id'], 'req-blocked')
        self.assertEqual(source['run_id'], 'run-blocked')
        self.assertEqual(source['session_id'], 'blocked-session')

        summary = result['goal']
        self.assertEqual(summary['status'], 'paused')
        self.assertIn('[REDACTED]', summary['objective'])
        self.assertIn('[REDACTED]', summary['paused_reason'])
        self.assertIn('[REDACTED]', summary['last_reason'])
        self.assertIn('[REDACTED]', summary['last_reason'])
        for field in g.CONTRACT_FIELDS:
            if field == 'constraints':
                self.assertEqual(summary['contract'][field], '')
            else:
                self.assertIn('[REDACTED]', summary['contract'][field])
        self.assertIn('[REDACTED]', summary['subgoals'][0])
        self.assertEqual(summary['gates'][0]['command'], '[REDACTED]')
        self.assertEqual(summary['gates'][0]['last_exit_code'], 1)
        self.assertEqual(summary['gates_count'], 1)

        guard = result['guard']
        self.assertIsNotNone(guard)
        self.assertEqual(guard['revision'], created['revision'])
        self.assertEqual(guard['allowed_tools'], ['terminal'])
        self.assertEqual(guard['budget']['max_turns'], 4)
        self.assertTrue(result['policy_active'])
        self.assert_no_secrets(result, secrets)
        self.assert_no_secrets(self.audit_bytes().decode(), secrets)
        self.assert_bounded(result)
        self.assertEqual(self.audit_bytes(), audit_before)

    def test_extended_secret_formats_and_plain_gate_commands_redacted(self):
        github_secret = 'ghp_abcdefgh12345678'
        slack_secret = 'xoxb-123456-abcdef'
        discord_webhook = (
            'https://discord.com/api/webhooks/123456/discord-hook-secret')
        slack_webhook = (
            'https://hooks.slack.com/services/T000/B000/slack-hook-secret')
        generic_webhook = (
            'https://hooks.example.test/api/webhooks/42/generic-hook-secret')
        secrets = (
            github_secret, slack_secret, discord_webhook,
            'discord-hook-secret', slack_webhook, 'slack-hook-secret',
            generic_webhook, 'generic-hook-secret',
            'plain-gate-command-secret')
        self.seed_goal('sess-extended-redact', {
            'goal': (
                f'Extended redaction {github_secret} {slack_secret} '
                f'{discord_webhook} {slack_webhook} {generic_webhook}'),
            'status': 'paused',
            'turns_used': 1,
            'max_turns': 3,
            'paused_reason': (
                'quality gate failed: pytest --file plain-gate-command-secret'),
            'last_reason': f'Progress {github_secret} {generic_webhook}',
            'gates': [{
                'command': 'pytest plain-gate-command-secret',
                'attempts': 1,
                'last_exit_code': 1,
            }],
        })
        self.seed_run_states([self.run_state_row(
            request_id='req-extended', run_id='run-extended',
            session_id='sess-extended-redact',
            progress_json=json.dumps({
                'session_id': 'sess-extended-redact',
                'last_completed_step': (
                    f'Step {slack_secret} {slack_webhook} '
                    'token=extended-step-secret'),
                'saved_progress': True,
            }),
            updated_at='2026-02-01T00:00:00+00:00',
        )])
        secrets = secrets + ('extended-step-secret',)
        before = snapshot_tree(self.root)
        with self.read_only_boundary():
            result = b.get_bot_goal_blocker('alpha', 'sess-extended-redact')
            listing = b.list_bot_goal_blockers('alpha')
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertEqual(result['blocker']['kind'], 'quality_gate')
        self.assertIn('[REDACTED]', result['blocker']['reason'])
        self.assertNotIn('pytest', result['blocker']['reason'])
        self.assertNotIn('plain-gate-command-secret',
                         result['blocker']['reason'])
        self.assertEqual(result['goal']['gates'][0]['command'], '[REDACTED]')
        self.assertIn('[REDACTED]', result['checkpoint']['last_completed_step'])
        self.assert_no_secrets([result, listing], secrets)
        self.assert_bounded(result)

    # ------------------------------------------------------------------ blocker kinds

    def test_active_normal_done_and_cleared_have_no_blocker(self):
        active = {
            'goal': 'Active fresh goal',
            'status': 'active',
            'turns_used': 0,
            'max_turns': 3,
        }
        self.seed_goal('active-fresh', active)
        with self.read_only_boundary():
            result = b.get_bot_goal_blocker('alpha', 'active-fresh')
        self.assertTrue(result['found'])
        self.assertFalse(result['blocked'])
        self.assertIsNone(result['blocker'])
        self.assertIsNone(result['resume_condition'])
        self.assertFalse(result['resume_required'])
        self.assertFalse(result['auto_resume'])
        self.assertFalse(result['resumed'])
        self.assertEqual(result['action_taken'], 'none')
        self.assertFalse(result['mutated'])
        self.assertTrue(result['read_only'])
        checkpoint = result['checkpoint']
        self.assertFalse(checkpoint['available'])
        self.assertIsNone(checkpoint['source'])
        self.assertIsNone(checkpoint['last_completed_step'])
        self.assertEqual(checkpoint['reason'], goal_blockers.NO_CHECKPOINT_REASON)
        self.assertIn('nothing fabricated', checkpoint['reason'])
        self.assertFalse(checkpoint['fabricated'])
        self.assertEqual(checkpoint['sources'], [])

        for status in ('done', 'cleared'):
            state = {
                'goal': 'Terminal goal ' + status,
                'status': status,
                'turns_used': 1,
                'max_turns': 3,
                'last_reason': 'Finished token=terminal-secret',
            }
            self.seed_goal('terminal-' + status, state)
            with self.subTest(status=status):
                with self.read_only_boundary():
                    result = b.get_bot_goal_blocker('alpha', 'terminal-' + status)
                self.assertTrue(result['found'])
                self.assertEqual(result['status'], status)
                self.assertFalse(result['blocked'])
                self.assertIsNone(result['blocker'])
                self.assertIsNone(result['resume_condition'])
                self.assertFalse(result['resume_required'])
                self.assertFalse(result['auto_resume'])
                self.assertFalse(result['resumed'])
                self.assertEqual(result['action_taken'], 'none')
                self.assertFalse(result['mutated'])
                self.assertTrue(result['read_only'])
                self.assert_no_secrets(result, ('terminal-secret',))
                self.assertEqual(
                    result['checkpoint']['source'], 'native_goal_state')

    def test_wait_barrier_and_active_waiting_classification(self):
        future = time.time() + 3600
        self.seed_goal('paused-wait', {
            'goal': 'Paused wait barrier',
            'status': 'paused',
            'turns_used': 1,
            'max_turns': 4,
            'waiting_on_pid': 1234,
            'waiting_on_session': 'dep-session',
            'waiting_until': future,
            'waiting_reason': 'waiting for dependency token=wait-secret-111',
        })
        with self.read_only_boundary():
            result = b.get_bot_goal_blocker('alpha', 'paused-wait')
        self.assertTrue(result['blocked'])
        self.assertEqual(result['blocker']['kind'], 'wait_barrier')
        self.assertEqual(result['blocker']['waiting_on_pid'], 1234)
        self.assertEqual(result['blocker']['waiting_on_session'], 'dep-session')
        self.assertEqual(result['blocker']['waiting_until'], future)
        self.assertIn('waiting for dependency', result['blocker']['reason'])
        self.assertIn('process pid 1234', result['resume_condition'])
        self.assertIn('session dep-session', result['resume_condition'])
        self.assertIn('deadline ' + str(future), result['resume_condition'])
        self.assertIn('/goal resume', result['resume_condition'])
        self.assertIn('no automatic resume', result['resume_condition'])
        self.assertNotIn('wait-secret-111', json.dumps(result))

        self.seed_goal('active-pid-wait', {
            'goal': 'Active waiting on process',
            'status': 'active',
            'turns_used': 0,
            'max_turns': 4,
            'waiting_on_pid': 5678,
            'waiting_reason': 'waiting on pid token=active-wait-secret',
        })
        with self.read_only_boundary():
            active = b.get_bot_goal_blocker('alpha', 'active-pid-wait')
        self.assertTrue(active['blocked'])
        self.assertEqual(active['blocker']['kind'], 'active_waiting')
        self.assertEqual(active['blocker']['waiting_on_pid'], 5678)
        self.assertIn('process pid 5678', active['resume_condition'])
        self.assertIn('/goal resume', active['resume_condition'])
        self.assertNotIn('active-wait-secret', json.dumps(active))

        self.seed_goal('active-until-wait', {
            'goal': 'Active waiting until deadline',
            'status': 'active',
            'turns_used': 0,
            'max_turns': 4,
            'waiting_until': future,
        })
        with self.read_only_boundary():
            active_until = b.get_bot_goal_blocker('alpha', 'active-until-wait')
        self.assertTrue(active_until['blocked'])
        self.assertEqual(active_until['blocker']['kind'], 'active_waiting')
        self.assertIn('deadline ' + str(future), active_until['resume_condition'])

        # Waiting reason alone without a usable barrier is not a blocker.
        self.seed_goal('active-text-only', {
            'goal': 'Active with stray waiting text',
            'status': 'active',
            'turns_used': 0,
            'max_turns': 4,
            'waiting_reason': 'not actually waiting',
        })
        with self.read_only_boundary():
            text_only = b.get_bot_goal_blocker('alpha', 'active-text-only')
        self.assertFalse(text_only['blocked'])
        self.assertIsNone(text_only['blocker'])
        self.assertIsNone(text_only['resume_condition'])

        # Invalid waiting fields are ignored safely and not echoed.
        self.seed_state_rows([('goal:bad-wait-fields', json.dumps({
            'goal': 'Invalid waiting field types',
            'status': 'paused',
            'turns_used': 0,
            'max_turns': 4,
            'waiting_on_pid': True,
            'waiting_on_session': 'has space',
            'waiting_until': 'not-a-number',
            'waiting_reason': 'fallback waiting reason token=wait-field-secret',
        }))])
        with self.read_only_boundary():
            bad = b.get_bot_goal_blocker('alpha', 'bad-wait-fields')
        self.assertTrue(bad['blocked'])
        self.assertEqual(bad['blocker']['kind'], 'paused')
        self.assertIsNone(bad['blocker']['waiting_on_pid'])
        self.assertIsNone(bad['blocker']['waiting_on_session'])
        self.assertIsNone(bad['blocker']['waiting_until'])
        self.assertEqual(bad['blocker']['reason'], goal_blockers.NO_REASON)
        self.assertNotIn('fallback waiting reason',
                         bad['resume_condition'])
        self.assertNotIn('wait-field-secret', json.dumps(bad))

    def test_needs_user_paused_without_reason_and_generic_conditions(self):
        for index, (prefix, expected_reason) in enumerate((
            ('needs_user: missing dependency X', 'missing dependency X'),
            ('needs user - missing dependency Y', 'missing dependency Y'),
            ('waiting on you: missing dependency Z', 'missing dependency Z'),
        )):
            session = 'needs-' + str(index)
            self.seed_goal(session, {
                'goal': 'Needs user goal',
                'status': 'paused',
                'turns_used': 1,
                'max_turns': 4,
                'paused_reason': prefix,
            })
            with self.subTest(prefix=prefix):
                with self.read_only_boundary():
                    result = b.get_bot_goal_blocker('alpha', session)
                self.assertTrue(result['blocked'])
                self.assertEqual(result['blocker']['kind'], 'needs_user')
                self.assertEqual(result['blocker']['reason'], expected_reason)
                self.assertIn('Resolve with the user', result['resume_condition'])
                self.assertIn(expected_reason, result['resume_condition'])
                self.assertIn('/goal resume', result['resume_condition'])

        self.seed_goal('paused-no-reason', {
            'goal': 'Paused without reason',
            'status': 'paused',
            'turns_used': 0,
            'max_turns': 4,
        })
        with self.read_only_boundary():
            missing = b.get_bot_goal_blocker('alpha', 'paused-no-reason')
        self.assertTrue(missing['blocked'])
        self.assertEqual(missing['blocker']['kind'], 'paused')
        self.assertEqual(missing['blocker']['reason'], goal_blockers.NO_REASON)
        self.assertEqual(
            missing['blocker']['reason'], 'No pause reason recorded')
        self.assertEqual(
            missing['resume_condition'], goal_blockers.MISSING_REASON_RESUME)
        self.assertIn('inspect goal state', missing['resume_condition'])
        self.assertIn('/goal resume', missing['resume_condition'])
        self.assertTrue(missing['resume_required'])
        self.assertFalse(missing['auto_resume'])
        self.assertFalse(missing['resumed'])
        self.assertEqual(missing['action_taken'], 'none')
        self.assertFalse(missing['mutated'])
        self.assertTrue(missing['read_only'])

        self.seed_goal('paused-generic', {
            'goal': 'Paused generic',
            'status': 'paused',
            'turns_used': 1,
            'max_turns': 4,
            'paused_reason': 'Awaiting manual operator decision',
        })
        with self.read_only_boundary():
            generic = b.get_bot_goal_blocker('alpha', 'paused-generic')
        self.assertEqual(generic['blocker']['kind'], 'paused')
        self.assertEqual(
            generic['blocker']['reason'], 'Awaiting manual operator decision')
        self.assertIn('Awaiting manual operator decision',
                      generic['resume_condition'])
        self.assertIn('/goal resume', generic['resume_condition'])

        self.seed_goal('verdict-blocked', {
            'goal': 'Blocked verdict goal',
            'status': 'paused',
            'turns_used': 2,
            'max_turns': 4,
            'last_verdict': 'blocked',
            'paused_reason': 'cannot complete fixture dependency',
        })
        with self.read_only_boundary():
            blocked = b.get_bot_goal_blocker('alpha', 'verdict-blocked')
        self.assertTrue(blocked['blocked'])
        self.assertEqual(blocked['blocker']['kind'], 'blocked')
        self.assertEqual(blocked['blocker']['last_verdict'], 'blocked')
        self.assertIn('cannot complete fixture dependency',
                      blocked['resume_condition'])
        self.assertIn('/goal resume', blocked['resume_condition'])

        # Native status='blocked' is handled safely without resuming the goal.
        self.seed_goal('status-blocked', {
            'goal': 'Raw blocked status token=blocked-status-goal-secret',
            'status': 'blocked',
            'turns_used': 1,
            'max_turns': 2,
            'paused_reason': 'missing dependency status-blocked token=blocked-status-reason',
        })
        before = snapshot_tree(self.root)
        with self.read_only_boundary():
            blocked_status = b.get_bot_goal_blocker('alpha', 'status-blocked')
            blocked_list = b.list_bot_goal_blockers('alpha')
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertTrue(blocked_status['found'])
        self.assertEqual(blocked_status['status'], 'blocked')
        self.assertTrue(blocked_status['blocked'])
        self.assertEqual(blocked_status['blocker']['kind'], 'blocked')
        self.assertIn('missing dependency status-blocked',
                      blocked_status['blocker']['reason'])
        self.assertIn('/goal resume', blocked_status['resume_condition'])
        self.assertFalse(blocked_status['auto_resume'])
        self.assertFalse(blocked_status['resumed'])
        self.assertEqual(blocked_status['resume_actions_performed'], [])
        self.assertEqual(blocked_status['action_taken'], 'none')
        self.assertFalse(blocked_status['mutated'])
        self.assertTrue(blocked_status['read_only'])
        listed_blocked = [
            row for row in blocked_list['blockers']
            if row['session_id'] == 'status-blocked']
        self.assertEqual(len(listed_blocked), 1)
        self.assertEqual(listed_blocked[0]['status'], 'blocked')
        self.assertTrue(listed_blocked[0]['blocked'])
        self.assertEqual(listed_blocked[0]['blocker']['kind'], 'blocked')
        self.assert_no_secrets(
            [blocked_status, blocked_list],
            ('blocked-status-goal-secret', 'blocked-status-reason'))

        # The public summary classifier also handles a blocked status defensively.
        derived = goal_blockers._blocker_identity({
            'status': 'blocked',
            'paused_reason': 'blocked on missing dependency internal',
            'last_reason': None,
            'last_verdict': None,
            'turns_used': 0,
            'max_turns': 2,
        }, {}, time.time())
        self.assertTrue(derived['blocked'])
        self.assertEqual(derived['blocker']['kind'], 'blocked')
        self.assertIn('missing dependency internal',
                      derived['blocker']['reason'])
        self.assertIn('/goal resume', derived['resume_condition'])

    def test_budget_exhausted_variants_and_run_limit(self):
        self.seed_goal('budget-paused-reason', {
            'goal': 'Budget reason goal',
            'status': 'paused',
            'turns_used': 2,
            'max_turns': 2,
            'paused_reason': 'Budget exhausted: token limit reached',
        })
        with self.read_only_boundary():
            result = b.get_bot_goal_blocker('alpha', 'budget-paused-reason')
        self.assertTrue(result['blocked'])
        self.assertEqual(result['blocker']['kind'], 'budget_exhausted')
        self.assertTrue(result['budget_exhausted'])
        self.assertIn('Budget exhausted', result['blocker']['reason'])
        self.assertIn('Raise or reset the goal/run budget',
                      result['resume_condition'])
        self.assertIn('/goal resume', result['resume_condition'])

        self.seed_goal('budget-last-reason', {
            'goal': 'Budget last reason goal',
            'status': 'paused',
            'turns_used': 1,
            'max_turns': 4,
            'last_reason': 'Reached max_turns limit token=limit-secret',
        })
        with self.read_only_boundary():
            result = b.get_bot_goal_blocker('alpha', 'budget-last-reason')
        self.assertEqual(result['blocker']['kind'], 'budget_exhausted')
        self.assertIn('max_turns limit', result['blocker']['reason'])
        self.assertNotIn('limit-secret', json.dumps(result))

        self.seed_goal('budget-run-limit', {
            'goal': 'Run budget stopped goal',
            'status': 'paused',
            'turns_used': 1,
            'max_turns': 4,
            'paused_reason': 'Worker stopped before finishing',
        })
        self.seed_run_states([self.run_state_row(
            session_id='budget-run-limit', state='stopped',
            limit_kind='time_limit_seconds', limit_value=60,
            progress_json=json.dumps({
                'session_id': 'budget-run-limit',
                'last_completed_step': 'Saved progress before stop',
                'saved_progress': True,
            }),
            updated_at='2026-02-01T00:00:00+00:00',
        )])
        with self.read_only_boundary():
            result = b.get_bot_goal_blocker('alpha', 'budget-run-limit')
        self.assertEqual(result['blocker']['kind'], 'budget_exhausted')
        self.assertIn('Raise or reset the goal/run budget',
                      result['resume_condition'])
        self.assertTrue(result['checkpoint']['available'])
        self.assertEqual(result['checkpoint']['source'], 'run_budget_state')
        self.assertEqual(result['checkpoint']['stopped_reason'], 'time_limit_seconds')
        self.assertEqual(result['checkpoint']['last_completed_step'],
                         'Saved progress before stop')

    def test_quality_gate_variants_redact_gate_commands(self):
        self.seed_goal('gate-dollar-reason', {
            'goal': 'Gate dollar reason',
            'status': 'paused',
            'turns_used': 1,
            'max_turns': 4,
            'paused_reason': 'gate failed $ echo gate-dollar-secret',
            'gates': [{
                'command': 'echo gate-command-secret-one',
                'attempts': 1,
                'last_exit_code': 1,
            }],
        })
        with self.read_only_boundary():
            result = b.get_bot_goal_blocker('alpha', 'gate-dollar-reason')
        self.assertEqual(result['blocker']['kind'], 'quality_gate')
        self.assertEqual(result['blocker']['reason'], 'gate failed')
        self.assertIn('Fix the failing verification/quality gate',
                      result['resume_condition'])
        self.assertIn('/goal resume', result['resume_condition'])
        self.assertEqual(result['goal']['gates'][0]['command'], '[REDACTED]')
        combined = json.dumps(result)
        self.assertNotIn('gate-dollar-secret', combined)
        self.assertNotIn('gate-command-secret-one', combined)

        self.seed_goal('gate-command-field', {
            'goal': 'Gate command field',
            'status': 'paused',
            'turns_used': 1,
            'max_turns': 4,
            'paused_reason': (
                'quality gate failed command: pytest --token=gate-field-secret'),
            'gates': [{'command': 'pytest --token=gate-field-secret',
                       'attempts': 1, 'last_exit_code': 1}],
        })
        with self.read_only_boundary():
            field = b.get_bot_goal_blocker('alpha', 'gate-command-field')
        self.assertEqual(field['blocker']['kind'], 'quality_gate')
        self.assertIn('quality gate failed', field['blocker']['reason'])
        self.assertIn('[REDACTED]', field['blocker']['reason'])
        self.assertNotIn('gate-field-secret', json.dumps(field))
        self.assertNotIn('pytest --token', json.dumps(field))

        self.seed_goal('gate-exit-only', {
            'goal': 'Gate exit code only',
            'status': 'paused',
            'turns_used': 1,
            'max_turns': 4,
            'gates': [{
                'command': 'secret-gate-command-xyz',
                'attempts': 1,
                'last_exit_code': 2,
            }],
        })
        with self.read_only_boundary():
            exit_only = b.get_bot_goal_blocker('alpha', 'gate-exit-only')
        self.assertEqual(exit_only['blocker']['kind'], 'quality_gate')
        self.assertEqual(exit_only['blocker']['reason'],
                         'Quality gate verification failed')
        self.assertIn('Fix the failing verification/quality gate',
                      exit_only['resume_condition'])
        self.assertEqual(exit_only['goal']['gates'][0]['command'], '[REDACTED]')
        self.assertNotIn('secret-gate-command-xyz', json.dumps(exit_only))

        self.seed_goal('verification-failed-reason', {
            'goal': 'Verification failed reason',
            'status': 'paused',
            'turns_used': 1,
            'max_turns': 4,
            'last_reason': 'verification failed on fixture check',
        })
        with self.read_only_boundary():
            failed = b.get_bot_goal_blocker('alpha', 'verification-failed-reason')
        self.assertEqual(failed['blocker']['kind'], 'quality_gate')
        self.assertIn('verification failed', failed['blocker']['reason'])
        self.assertIn('/goal resume', failed['resume_condition'])

        # A prior secret redaction must not disable shell-command redaction.
        self.seed_goal('gate-secret-then-command', {
            'goal': 'Gate mixed redaction goal',
            'status': 'paused',
            'turns_used': 1,
            'max_turns': 4,
            'paused_reason': (
                'quality gate failed: password=combo-gate-secret '
                'pytest --flag combo-command-secret'),
            'gates': [{
                'command': 'pytest --flag combo-command-secret',
                'attempts': 1,
                'last_exit_code': 1,
            }],
        })
        with self.read_only_boundary():
            combo = b.get_bot_goal_blocker('alpha', 'gate-secret-then-command')
        self.assertEqual(combo['blocker']['kind'], 'quality_gate')
        self.assertIn('[REDACTED]', combo['blocker']['reason'])
        self.assertNotIn('pytest', combo['blocker']['reason'])
        self.assert_no_secrets(
            combo, ('combo-gate-secret', 'combo-command-secret'))
        self.assertNotIn('pytest', json.dumps(combo))

        # A gate that ran and exited 0 is not a failed quality gate.
        self.seed_goal('gate-passed', {
            'goal': 'Passed gate goal',
            'status': 'paused',
            'turns_used': 1,
            'max_turns': 4,
            'paused_reason': 'Awaiting manual operator decision',
            'gates': [{
                'command': 'passed-gate-command-secret',
                'attempts': 1,
                'last_exit_code': 0,
            }],
        })
        with self.read_only_boundary():
            passed_gate = b.get_bot_goal_blocker('alpha', 'gate-passed')
        self.assertEqual(passed_gate['blocker']['kind'], 'paused')
        self.assertEqual(passed_gate['blocker']['reason'],
                         'Awaiting manual operator decision')
        self.assertEqual(passed_gate['goal']['gates'][0]['command'], '[REDACTED]')
        self.assertNotIn('passed-gate-command-secret', json.dumps(passed_gate))
        self.assertNotIn('Quality gate verification failed',
                         json.dumps(passed_gate))

        # Gate failure evidence alone identifies a quality gate even when the
        # reason text does not contain a gate keyword; commands are still hidden.
        self.seed_goal('gate-state-command', {
            'goal': 'Gate state command goal',
            'status': 'paused',
            'turns_used': 1,
            'max_turns': 4,
            'paused_reason': (
                'Blocked while checking: pytest --hidden state-command-secret'),
            'gates': [{
                'command': 'pytest --hidden state-command-secret',
                'attempts': 1,
                'last_exit_code': 1,
            }],
        })
        with self.read_only_boundary():
            state_gate = b.get_bot_goal_blocker('alpha', 'gate-state-command')
        self.assertEqual(state_gate['blocker']['kind'], 'quality_gate')
        self.assertIn('Blocked while checking', state_gate['blocker']['reason'])
        self.assertIn('[REDACTED]', state_gate['blocker']['reason'])
        self.assertIn('[REDACTED]', state_gate['goal']['paused_reason'])
        self.assertNotIn('pytest', json.dumps(state_gate))
        self.assertNotIn('state-command-secret', json.dumps(state_gate))
        self.assertNotIn('state-command-secret',
                         json.dumps(b.list_bot_goal_blockers('alpha')))

    # ------------------------------------------------------------------ missing/malformed/validation

    def test_missing_and_malformed_goal_states_fail_closed_safely(self):
        before = snapshot_tree(self.root)
        missing = None
        with self.read_only_boundary():
            missing = b.get_bot_goal_blocker('alpha', 'missing-session')
        self.assertEqual(missing['code'], 'goal_not_found')
        self.assertFalse(missing['found'])
        self.assertIsNone(missing['status'])
        self.assertFalse(missing['blocked'])
        self.assertIsNone(missing['blocker'])
        self.assertIsNone(missing['resume_condition'])
        self.assertFalse(missing['resume_required'])
        self.assertFalse(missing['auto_resume'])
        self.assertFalse(missing['resumed'])
        self.assertEqual(missing['resume_actions_performed'], [])
        self.assertEqual(missing['action_taken'], 'none')
        self.assertFalse(missing['mutated'])
        self.assertTrue(missing['read_only'])
        self.assertFalse(missing['budget_exhausted'])
        self.assertIsNone(missing['goal'])
        self.assertIsNone(missing['guard'])
        self.assertEqual(missing['bot'], 'alpha')
        self.assertEqual(missing['owner'], 'alpha')
        self.assertEqual(missing['owner_bot'], 'alpha')
        self.assertEqual(missing['session_id'], 'missing-session')
        self.assertEqual(missing['sources_checked'], [
            'native_goal_state', 'goal_guard', 'run_budget_state', 'operations'])
        self.assertIn('observed_at', missing)
        checkpoint = missing['checkpoint']
        self.assertFalse(checkpoint['available'])
        self.assertIsNone(checkpoint['source'])
        self.assertIsNone(checkpoint['last_completed_step'])
        self.assertEqual(checkpoint['reason'], goal_blockers.NO_GOAL_CHECKPOINT_REASON)
        self.assertIn('nothing fabricated', checkpoint['reason'])
        self.assertFalse(checkpoint['fabricated'])
        self.assertEqual(checkpoint['sources'], [])
        self.assertEqual(snapshot_tree(self.root), before)

        # state.db without state_meta, or state_meta without the goal key.
        path = self.alpha / 'state.db'
        with closing(sqlite3.connect(str(path))) as db, db:
            db.execute('CREATE TABLE sessions (id TEXT)')
        with self.read_only_boundary():
            no_schema = b.get_bot_goal_blocker('alpha', 'missing-session')
        self.assertEqual(no_schema['code'], 'goal_not_found')
        self.assertFalse(no_schema['found'])

        self.seed_state_rows([('other:key', '{}')])
        with self.read_only_boundary():
            no_key = b.get_bot_goal_blocker('alpha', 'missing-session')
        self.assertEqual(no_key['code'], 'goal_not_found')

        malformed_cases = [
            ('json', '[broken token=malformed-secret'),
            ('list', '[]'),
            ('scalar', '123'),
            ('empty', json.dumps({'goal': '   ', 'status': 'active'})),
            ('no-goal', json.dumps({'status': 'active'})),
            ('goal-type', json.dumps({'goal': 123, 'status': 'active'})),
            ('bad-status', json.dumps({'goal': 'x', 'status': 'bogus'})),
            ('duplicate-key',
             '{"goal":"x","status":"active","status":"paused"}'),
            ('deep', '[' * 1500 + ']' * 1500),
            ('huge', 'x' * (g.MAX_GOAL_RAW + 1)),
            ('int-value', 12345),
            ('null-value', None),
        ]
        self.seed_state_rows([
            ('goal:' + name, value) for name, value in malformed_cases])
        snapshot = snapshot_tree(self.root)
        with self.read_only_boundary():
            for name, _value in malformed_cases:
                with self.subTest(case=name), self.assertRaises(
                        b.BridgeError) as raised:
                    b.get_bot_goal_blocker('alpha', name)
                self.assertEqual(
                    str(raised.exception), 'Goal state is malformed or unsafe')
                self.assertNotIn('malformed-secret', str(raised.exception))
        self.assertEqual(snapshot_tree(self.root), snapshot)
        self.assertEqual(self.native_calls, [])

        # Corrupt / unsupported database fails closed with a safe generic error.
        self.remove_path(self.alpha / 'state.db')
        (self.alpha / 'state.db').write_bytes(
            b'not a sqlite database token=corrupt-db-secret')
        os.chmod(self.alpha / 'state.db', 0o600)
        corrupt_before = snapshot_tree(self.root)
        with self.read_only_boundary():
            with self.assertRaises(b.BridgeError) as raised:
                b.get_bot_goal_blocker('alpha', 'missing-session')
        self.assertNotIn('corrupt-db-secret', str(raised.exception))
        self.assertNotIn(str(self.root), str(raised.exception))
        self.assertEqual(snapshot_tree(self.root), corrupt_before)

    def test_session_id_validation_safe(self):
        self.seed_goal('A1._:-', {
            'goal': 'Valid session grammar goal',
            'status': 'active',
            'turns_used': 0,
            'max_turns': 2,
        })
        before = snapshot_tree(self.root)
        with self.read_only_boundary():
            valid = b.get_bot_goal_blocker('alpha', 'A1._:-')
            self.assertTrue(valid['found'])
            self.assertEqual(valid['session_id'], 'A1._:-')
            for bad in ('', None, 123, True, 's' * 129, '.abc', '-abc',
                        '_abc', ':abc', 'has space', 'has/slash',
                        'has\nnewline', 'bad\ud800'):
                with self.subTest(session_id=repr(bad)[:40]):
                    with self.assertRaisesRegex(
                            b.BridgeError, 'Invalid session ID'):
                        b.get_bot_goal_blocker('alpha', bad)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertEqual(self.native_calls, [])

    def test_guard_store_missing_valid_and_untrusted_fail_closed(self):
        state = {
            'goal': 'Guard fixture paused token=goal-guard-secret',
            'status': 'paused',
            'turns_used': 1,
            'max_turns': 4,
            'paused_reason': 'needs_user: missing dependency guard',
        }
        self.seed_goal('guard-session', state)
        before = snapshot_tree(self.root)
        with self.read_only_boundary():
            no_guard = b.get_bot_goal_blocker('alpha', 'guard-session')
            listed_no_guard = b.list_bot_goal_blockers('alpha')
        self.assertIsNone(no_guard['guard'])
        self.assertEqual(no_guard['checkpoint']['source'], 'native_goal_state')
        self.assertEqual(listed_no_guard['count'], 1)
        self.assertIsNone(listed_no_guard['blockers'][0]['guard'])
        self.assertFalse((b.BASE / g.STORE_NAME).exists())
        self.assertEqual(snapshot_tree(self.root), before)
        self.assert_no_secrets(
            [no_guard, listed_no_guard], ('goal-guard-secret',))

        self.remove_path(self.alpha / 'state.db')
        created = self.create_guard(session_id='guard-session')
        self.seed_goal('guard-session', state)
        before = snapshot_tree(self.root)
        audit_before = self.audit_bytes()
        with self.read_only_boundary():
            with_guard = b.get_bot_goal_blocker('alpha', 'guard-session')
            listed = b.list_bot_goal_blockers('alpha')
        self.assertIsNotNone(with_guard['guard'])
        self.assertEqual(with_guard['guard']['revision'], created['revision'])
        self.assertEqual(with_guard['guard']['allowed_tools'], ['terminal'])
        self.assertEqual(listed['blockers'][0]['guard']['revision'],
                         created['revision'])
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertEqual(self.audit_bytes(), audit_before)
        self.assert_no_secrets([with_guard, listed], (
            'goal-guard-secret', 'objective-secret-111',
            'criteria-secret-222', 'scope-secret-333',
            'stop-secret-444', 'constraint-secret-555'))

        guard_path = b.BASE / g.STORE_NAME
        os.chmod(guard_path, 0o644)
        snapshot = snapshot_tree(self.root)
        with self.read_only_boundary():
            for call in (lambda: b.get_bot_goal_blocker('alpha', 'guard-session'),
                         lambda: b.list_bot_goal_blockers('alpha')):
                with self.subTest(mode='0644'), self.assertRaisesRegex(
                        b.BridgeError, 'Refusing bot goal store: untrusted file') as raised:
                    call()
                self.assertNotIn('goal-guard-secret', str(raised.exception))
        self.assertEqual(snapshot_tree(self.root), snapshot)
        os.chmod(guard_path, 0o600)

        with closing(sqlite3.connect(str(guard_path))) as db, db:
            db.execute(
                "UPDATE bot_goals SET revision = ? WHERE session_id = 'guard-session'",
                ('0' * 64,))
        snapshot = snapshot_tree(self.root)
        with self.read_only_boundary():
            for call in (lambda: b.get_bot_goal_blocker('alpha', 'guard-session'),
                         lambda: b.list_bot_goal_blockers('alpha')):
                with self.subTest(mode='tamper'), self.assertRaisesRegex(
                        b.BridgeError, g.STORE_UNAVAILABLE):
                    call()
        self.assertEqual(snapshot_tree(self.root), snapshot)

    # ------------------------------------------------------------------ policy / read-only

    def test_policy_tiers_bot_scope_invalid_and_no_existence_oracle(self):
        secret_state = {
            'goal': 'Secret policy goal password=goal-policy-secret',
            'status': 'paused',
            'turns_used': 1,
            'max_turns': 4,
            'paused_reason': 'needs_user: missing dependency password=pause-policy-secret',
        }
        self.seed_goal('secret-policy', secret_state)
        secrets = ('Secret policy goal', 'goal-policy-secret',
                   'pause-policy-secret', 'missing dependency')
        self.policy(allowed_bots=['alpha'], allowed_tiers={'alpha': ['read']})
        before = snapshot_tree(self.root)
        audit_before = self.audit_bytes()
        with self.read_only_boundary():
            allowed = b.get_bot_goal_blocker('alpha', 'secret-policy')
            listed = b.list_bot_goal_blockers('alpha')
        self.assertTrue(allowed['found'])
        self.assertTrue(allowed['policy_active'])
        self.assertEqual(listed['count'], 1)
        self.assertTrue(listed['policy_active'])
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertEqual(self.audit_bytes(), audit_before)

        # Operate-only denies read with a clear error and no data/writes/audit.
        self.policy(allowed_bots=['alpha', 'beta'],
                    allowed_tiers={'alpha': ['operate'], 'beta': ['operate']})
        before = snapshot_tree(self.root)
        audit_before = self.audit_bytes()
        with self.read_only_boundary():
            for call in (lambda: b.get_bot_goal_blocker('alpha', 'secret-policy'),
                         lambda: b.list_bot_goal_blockers('alpha')):
                with self.assertRaisesRegex(
                        b.BridgeError, 'Policy denies the requested tier: read') as raised:
                    call()
                self.assert_no_secrets(str(raised.exception), secrets)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertEqual(self.audit_bytes(), audit_before)
        self.assertEqual(self.native_calls, [])

        # Denied bots and absent bots share the same safe error, no oracle.
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        before = snapshot_tree(self.root)
        errors = []
        with self.read_only_boundary():
            for bot in ('beta', 'does-not-exist'):
                for call in (
                        lambda bot=bot: b.get_bot_goal_blocker(bot, 'secret-policy'),
                        lambda bot=bot: b.list_bot_goal_blockers(bot)):
                    with self.subTest(bot=bot), self.assertRaises(
                            b.BridgeError) as raised:
                        call()
                    errors.append(str(raised.exception))
                    self.assert_no_secrets(errors[-1], secrets)
        self.assertEqual(set(errors), {'Policy denies access to this bot'})
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertEqual(self.audit_bytes(), audit_before)

        # Invalid policy fails closed without writes or disclosure.
        (b.BASE / 'policy.json').write_text('{}')
        invalid_before = snapshot_tree(self.root)
        with self.read_only_boundary():
            for call in (lambda: b.get_bot_goal_blocker('alpha', 'secret-policy'),
                         lambda: b.list_bot_goal_blockers('alpha')):
                with self.assertRaisesRegex(
                        b.BridgeError, 'Invalid policy file; access denied') as raised:
                    call()
                self.assert_no_secrets(str(raised.exception), secrets)
        self.assertEqual(snapshot_tree(self.root), invalid_before)
        self.assertEqual(self.native_calls, [])

    def test_read_only_does_not_create_base_or_audit(self):
        self.seed_goal('no-base-session', {
            'goal': 'No base goal',
            'status': 'paused',
            'turns_used': 1,
            'max_turns': 3,
            'paused_reason': 'needs_user: missing dependency no-base',
        })
        self.clear_policy()
        shutil.rmtree(b.BASE)
        before = snapshot_tree(self.root)
        self.assertFalse(b.BASE.exists())
        with self.read_only_boundary():
            result = b.get_bot_goal_blocker('alpha', 'no-base-session')
            listed = b.list_bot_goal_blockers('alpha')
        self.assertTrue(result['found'])
        self.assertTrue(result['blocked'])
        self.assertFalse(result['policy_active'])
        self.assertEqual(listed['count'], 1)
        self.assertFalse(listed['policy_active'])
        self.assertFalse(b.BASE.exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertEqual(self.native_calls, [])

    def test_bot_and_source_scope_isolated(self):
        alpha_guard = self.create_guard(
            bot='alpha', session_id='shared-session')
        self.seed_goal('shared-session', {
            'goal': 'Alpha goal',
            'status': 'paused',
            'turns_used': 1,
            'max_turns': 4,
            'paused_reason': 'needs_user: alpha missing dependency token=alpha-goal-secret',
        }, home=self.alpha)
        self.seed_goal('shared-session', {
            'goal': 'Beta goal',
            'status': 'paused',
            'turns_used': 1,
            'max_turns': 4,
            'paused_reason': 'needs_user: beta missing dependency token=beta-goal-secret',
            'last_reason': 'Beta native progress token=beta-native-secret',
        }, home=self.beta)
        self.seed_run_states([self.run_state_row(
            bot='alpha', request_id='req-alpha', run_id='run-alpha',
            session_id='shared-session',
            progress_json=json.dumps({
                'session_id': 'shared-session',
                'last_completed_step': 'Alpha run step token=alpha-run-secret',
                'saved_progress': True,
            }),
            updated_at='2026-03-01T00:00:00+00:00',
        )])
        self.seed_operations([self.op_row(
            bot='alpha', request_id='req-alpha-op', run_id='run-alpha-op',
            session_id='shared-session',
            result=json.dumps({'last_completed_step': 'Alpha ops step token=alpha-ops-secret'}),
            updated_at='2026-03-02T00:00:00+00:00',
        )])
        beta_secrets = ('alpha-goal-secret', 'alpha-run-secret',
                        'alpha-ops-secret', 'token=alpha')
        with self.read_only_boundary():
            alpha = b.get_bot_goal_blocker('alpha', 'shared-session')
            beta = b.get_bot_goal_blocker('beta', 'shared-session')
            beta_list = b.list_bot_goal_blockers('beta')
        self.assertIn('alpha missing dependency', alpha['blocker']['reason'])
        self.assertEqual(alpha['checkpoint']['source'], 'run_budget_state')
        self.assertEqual(alpha['guard']['revision'], alpha_guard['revision'])
        self.assertIn('beta missing dependency', beta['blocker']['reason'])
        self.assertIsNone(beta['guard'])
        self.assertEqual(beta['checkpoint']['source'], 'native_goal_state')
        self.assertIn('Beta native progress', beta['checkpoint']['last_completed_step'])
        self.assert_no_secrets([beta, beta_list], beta_secrets)
        self.assertEqual(beta_list['count'], 1)
        self.assertEqual(beta_list['blockers'][0]['session_id'], 'shared-session')
        self.assertIsNone(beta_list['blockers'][0]['guard'])
        self.assertNotIn('alpha missing dependency', json.dumps(beta_list))


class GoalBlockerCheckpointTests(GoalBlockerTests):
    # ------------------------------------------------------------------ checkpoint sources

    def test_run_budget_checkpoint_prefers_latest_matching_row_and_redacts(self):
        self.seed_goal('sess-run', {
            'goal': 'Run checkpoint goal',
            'status': 'paused',
            'turns_used': 2,
            'max_turns': 5,
            'last_verdict': 'blocked',
            'last_reason': 'Waiting on missing dependency token=goal-last-secret',
            'paused_reason': 'needs_user: missing dependency run-fixture',
        })
        step = (
            'Completed fixture migration token=step-secret-123 '
            'Bearer step-bearer-secret '
            'https://user:url-pass-secret@example.test/?token=url-query-secret '
            'password=key-value-secret Authorization: Bearer auth-header-secret '
            + JWT_SECRET + ' ' + AWS_SECRET + ' ' + PEM_BLOCK + ' ' + 'x' * 700)
        progress = {
            'session_id': 'sess-run',
            'run_id': 'run-new',
            'last_completed_step': step,
            'last_status': 'stopped',
            'stop_outcome': 'budget_limit',
            'stop_error': 'token=stop-error-secret-456',
            'turns': 3,
            'tokens': 321,
            'time_seconds': 12.5,
            'saved_progress': True,
            'progress_at': '2026-02-01T00:00:01+00:00',
            'updated_at': '2026-02-01T00:00:01+00:00',
            'secret_note': 'hidden-progress-secret-789',
        }
        rows = [
            self.run_state_row(
                request_id='req-old', run_id='run-old', session_id='sess-run',
                state='stopped', limit_kind='token_limit', limit_value=100,
                progress_json=json.dumps({
                    'session_id': 'sess-run',
                    'last_completed_step': 'Old step token=old-secret',
                    'saved_progress': True,
                }),
                updated_at='2026-01-01T00:00:01+00:00'),
            self.run_state_row(
                request_id='req-new', run_id='run-new', session_id='sess-run',
                state='stopped', limit_kind='turn_limit', limit_value=5,
                progress_json=json.dumps(progress),
                created_at='2026-01-31T00:00:00+00:00',
                updated_at='2026-02-01T00:00:00+00:00'),
            self.run_state_row(
                request_id='req-other', run_id='run-other', session_id='other-session',
                progress_json=json.dumps({
                    'session_id': 'other-session',
                    'last_completed_step': 'Other session step token=other-secret',
                    'saved_progress': True,
                }),
                updated_at='2026-03-01T00:00:00+00:00'),
            self.run_state_row(
                bot='beta', request_id='req-beta', run_id='run-beta',
                session_id='sess-run',
                progress_json=json.dumps({
                    'session_id': 'sess-run',
                    'last_completed_step': 'Beta step token=beta-secret',
                    'saved_progress': True,
                }),
                updated_at='2026-04-01T00:00:00+00:00'),
        ]
        self.seed_run_states(rows)
        secrets = (
            'step-secret-123', 'step-bearer-secret', 'url-pass-secret',
            'url-query-secret', 'key-value-secret', 'auth-header-secret',
            JWT_SECRET, AWS_SECRET, PEM_SECRET, 'stop-error-secret-456',
            'hidden-progress-secret-789', 'goal-last-secret',
            'old-secret', 'other-secret', 'beta-secret',
        )
        before = snapshot_tree(self.root)
        with self.read_only_boundary():
            result = b.get_bot_goal_blocker('alpha', 'sess-run')
        self.assertEqual(snapshot_tree(self.root), before)
        checkpoint = result['checkpoint']
        self.assertTrue(checkpoint['available'])
        self.assertEqual(checkpoint['source'], 'run_budget_state')
        self.assertEqual(checkpoint['status'], 'stopped')
        self.assertEqual(checkpoint['last_status'], 'stopped')
        self.assertEqual(checkpoint['stopped_reason'], 'turn_limit')
        self.assertEqual(checkpoint['limit_kind'], 'turn_limit')
        self.assertEqual(checkpoint['limit_value'], 5)
        self.assertTrue(checkpoint['saved_progress'])
        self.assertEqual(checkpoint['request_id'], 'req-new')
        self.assertEqual(checkpoint['run_id'], 'run-new')
        self.assertEqual(checkpoint['updated_at'], '2026-02-01T00:00:00+00:00')
        self.assertEqual(checkpoint['created_at'], '2026-01-31T00:00:00+00:00')
        self.assertEqual(checkpoint['observed_at'], '2026-02-01T00:00:00+00:00')
        self.assertEqual(checkpoint['last_verdict'], 'blocked')
        self.assertTrue(checkpoint['last_reason'])
        self.assertIn('[REDACTED]', checkpoint['last_reason'])
        last_step = checkpoint['last_completed_step']
        self.assertIsNotNone(last_step)
        self.assertIn('Completed fixture migration', last_step)
        self.assertIn('[REDACTED]', last_step)
        self.assertLessEqual(len(last_step), goal_blockers.MAX_STEP)
        self.assertEqual(checkpoint['progress']['session_id'], 'sess-run')
        self.assertEqual(checkpoint['progress']['run_id'], 'run-new')
        self.assertEqual(checkpoint['progress']['turns'], 3)
        self.assertEqual(checkpoint['progress']['tokens'], 321)
        self.assertEqual(checkpoint['progress']['time_seconds'], 12.5)
        self.assertEqual(checkpoint['progress']['stop_outcome'], 'budget_limit')
        self.assertIn('[REDACTED]', checkpoint['progress']['stop_error'])
        self.assertEqual(checkpoint['progress']['updated_at'],
                         '2026-02-01T00:00:01+00:00')
        self.assertTrue(checkpoint['progress']['saved_progress'])
        self.assertEqual(checkpoint['sources'], [dict(
            name='run_budget_state',
            kind='hub-sqlite',
            locator='run_budget_state.db:run_states',
            request_id='req-new',
            run_id='run-new',
            session_id='sess-run',
        )])
        self.assertIsNone(checkpoint['reason'])
        self.assertTrue(checkpoint['read_only'])
        self.assertFalse(checkpoint['fabricated'])
        self.assertFalse(checkpoint['progress'].get('last_completed_step'))
        self.assertNoSecrets(result, secrets)
        self.assert_bounded(result)
        self.assert_checkpoint_serializable(result)

    def assertNoSecrets(self, result, secrets):
        self.assert_no_secrets(result, secrets)

    def assert_checkpoint_serializable(self, result):
        json.dumps(result, ensure_ascii=True)

    def test_run_budget_checkpoint_step_keys_and_priority(self):
        rows = []
        sessions = []
        for index, key in enumerate(goal_blockers.STEP_KEYS):
            session = 'step-key-' + key
            sessions.append((session, key))
            self.seed_goal(session, {
                'goal': 'Step key goal ' + key,
                'status': 'paused',
                'turns_used': 1,
                'max_turns': 4,
                'paused_reason': 'needs_user: missing dependency step-key',
            })
            rows.append(self.run_state_row(
                request_id='req-key-' + str(index),
                session_id=session,
                progress_json=json.dumps({
                    key: f'Fixture step via {key} token=step-key-secret',
                    'saved_progress': True,
                }),
                updated_at=f'2026-01-0{index + 1}T00:00:00+00:00',
            ))
        priority_session = 'step-key-priority'
        self.seed_goal(priority_session, {
            'goal': 'Step priority goal',
            'status': 'paused',
            'turns_used': 1,
            'max_turns': 4,
            'paused_reason': 'needs_user: missing dependency step-key',
        })
        rows.append(self.run_state_row(
            request_id='req-priority', session_id=priority_session,
            progress_json=json.dumps({
                'step': 'Third priority step',
                'completed_step': 'Second priority step',
                'last_completed_step': 'First priority step token=priority-secret',
                'summary': 'Summary priority step',
            }),
            updated_at='2026-01-20T00:00:00+00:00',
        ))
        self.seed_run_states(rows)
        with self.read_only_boundary():
            for session, key in sessions:
                with self.subTest(key=key):
                    result = b.get_bot_goal_blocker('alpha', session)
                    self.assertEqual(
                        result['checkpoint']['last_completed_step'],
                        f'Fixture step via {key} token=[REDACTED]')
                    self.assertNotIn('step-key-secret', json.dumps(result))
            priority = b.get_bot_goal_blocker('alpha', priority_session)
        self.assertEqual(priority['checkpoint']['last_completed_step'],
                         'First priority step token=[REDACTED]')
        self.assertNotIn('priority-secret', json.dumps(priority))

    def test_operations_checkpoint_fallback_latest_redaction_and_completed(self):
        self.seed_goal('sess-ops', {
            'goal': 'Operations fallback goal',
            'status': 'paused',
            'turns_used': 1,
            'max_turns': 4,
            'last_verdict': 'paused',
            'last_reason': 'Native reason token=ops-goal-reason-secret',
            'paused_reason': 'needs_user: missing dependency ops-fixture',
        })
        step = (
            'Finished ops fixture step token=ops-step-secret '
            'Bearer ops-bearer-secret ' + JWT_SECRET + ' ' + AWS_SECRET
            + ' ' + PEM_BLOCK)
        rows = [
            self.op_row(
                request_id='req-old', run_id='run-old', session_id='sess-ops',
                status='failed',
                result=json.dumps({'step': 'Old ops step token=old-ops-secret'}),
                updated_at='2026-01-01T00:00:00+00:00'),
            self.op_row(
                request_id='req-new', run_id='run-ops', session_id='sess-ops',
                mode='ask', actual_provider='provider-one',
                actual_model='model-one', status='completed',
                result=json.dumps({
                    'summary': step,
                    'transcript': 'raw-transcript-secret-xyz',
                    'output': 'raw-output-secret-xyz',
                    'tokens': 999999999,
                }),
                error='error-token-secret-xyz',
                created_at='2026-02-28T00:00:00+00:00',
                updated_at='2026-03-01T00:00:00+00:00'),
            self.op_row(
                request_id='req-other', run_id='run-other',
                session_id='other-session',
                result=json.dumps({'summary': 'Other session ops token=other-ops-secret'}),
                updated_at='2026-04-01T00:00:00+00:00'),
            self.op_row(
                bot='beta', request_id='req-beta', run_id='run-beta',
                session_id='sess-ops',
                result=json.dumps({'summary': 'Beta ops token=beta-ops-secret'}),
                updated_at='2026-05-01T00:00:00+00:00'),
        ]
        self.seed_operations(rows)

        self.seed_goal('sess-ops-completed', {
            'goal': 'Operations completed status goal',
            'status': 'paused',
            'turns_used': 1,
            'max_turns': 4,
            'paused_reason': 'needs_user: missing dependency completed-fixture',
        })
        rows.append(self.op_row(
            request_id='req-completed', run_id='run-completed',
            session_id='sess-ops-completed', status='completed',
            result=json.dumps({'transcript': 'completed-transcript-secret-xyz'}),
            updated_at='2026-03-05T00:00:00+00:00',
        ))
        self.seed_goal('sess-ops-step-key', {
            'goal': 'Operations step key goal',
            'status': 'paused',
            'turns_used': 1,
            'max_turns': 4,
            'paused_reason': 'needs_user: missing dependency step-key-fixture',
        })
        rows.append(self.op_row(
            request_id='req-step-key', run_id='run-step-key',
            session_id='sess-ops-step-key', status='completed',
            result=json.dumps({
                'step': 'Finished ops step via step token=ops-step-key-secret'}),
            updated_at='2026-03-06T00:00:00+00:00',
        ))
        self.seed_operations(rows)

        secrets = (
            'ops-step-secret', 'ops-bearer-secret', JWT_SECRET, AWS_SECRET,
            PEM_SECRET, 'ops-goal-reason-secret', 'raw-transcript-secret-xyz',
            'raw-output-secret-xyz', 'error-token-secret-xyz',
            'old-ops-secret', 'other-ops-secret', 'beta-ops-secret',
            'completed-transcript-secret-xyz', 'ops-step-key-secret',
        )
        before = snapshot_tree(self.root)
        with self.read_only_boundary():
            result = b.get_bot_goal_blocker('alpha', 'sess-ops')
            completed = b.get_bot_goal_blocker('alpha', 'sess-ops-completed')
            step_key = b.get_bot_goal_blocker('alpha', 'sess-ops-step-key')
        self.assertEqual(snapshot_tree(self.root), before)
        checkpoint = result['checkpoint']
        self.assertTrue(checkpoint['available'])
        self.assertEqual(checkpoint['source'], 'operations')
        self.assertEqual(checkpoint['status'], 'completed')
        self.assertEqual(checkpoint['last_status'], 'completed')
        self.assertEqual(checkpoint['request_id'], 'req-new')
        self.assertEqual(checkpoint['run_id'], 'run-ops')
        self.assertEqual(checkpoint['mode'], 'ask')
        self.assertEqual(checkpoint['actual_provider'], 'provider-one')
        self.assertEqual(checkpoint['actual_model'], 'model-one')
        self.assertEqual(checkpoint['model'], 'model-one')
        self.assertEqual(checkpoint['updated_at'], '2026-03-01T00:00:00+00:00')
        self.assertEqual(checkpoint['created_at'], '2026-02-28T00:00:00+00:00')
        self.assertEqual(checkpoint['observed_at'], '2026-03-01T00:00:00+00:00')
        self.assertEqual(checkpoint['last_verdict'], 'paused')
        self.assertIn('[REDACTED]', checkpoint['last_reason'])
        self.assertFalse(checkpoint['saved_progress'])
        self.assertEqual(checkpoint['progress'], {})
        self.assertEqual(checkpoint['sources'], [dict(
            name='operations',
            kind='hub-sqlite',
            locator='operations.db:operations',
            request_id='req-new',
            run_id='run-ops',
            session_id='sess-ops',
        )])
        self.assertIsNone(checkpoint['reason'])
        self.assertTrue(checkpoint['read_only'])
        self.assertFalse(checkpoint['fabricated'])
        last_step = checkpoint['last_completed_step']
        self.assertIsNotNone(last_step)
        self.assertIn('Finished ops fixture step', last_step)
        self.assertIn('[REDACTED]', last_step)
        self.assertLessEqual(len(last_step), goal_blockers.MAX_STEP)
        self.assert_no_secrets(result, secrets)
        self.assert_bounded(result)

        completed_checkpoint = completed['checkpoint']
        self.assertTrue(completed_checkpoint['available'])
        self.assertEqual(completed_checkpoint['source'], 'operations')
        self.assertEqual(completed_checkpoint['status'], 'completed')
        self.assertIsNone(completed_checkpoint['last_completed_step'])
        self.assertEqual(completed_checkpoint['request_id'], 'req-completed')
        self.assert_no_secrets(completed, secrets)
        self.assertEqual(
            step_key['checkpoint']['last_completed_step'],
            'Finished ops step via step token=[REDACTED]')
        self.assert_no_secrets(step_key, secrets)

    def test_native_checkpoint_fallback_and_fresh_unavailable(self):
        self.seed_goal('native-progress', {
            'goal': 'Native progress goal',
            'status': 'paused',
            'turns_used': 2,
            'max_turns': 5,
            'created_at': 1700000000.0,
            'last_turn_at': 1700000010.0,
            'last_verdict': 'blocked',
            'last_reason': (
                'Completed native step token=native-secret-123 ' + 'y' * 700),
            'paused_reason': 'needs_user: missing dependency native-fixture',
        })
        before = snapshot_tree(self.root)
        with self.read_only_boundary():
            result = b.get_bot_goal_blocker('alpha', 'native-progress')
        self.assertEqual(snapshot_tree(self.root), before)
        checkpoint = result['checkpoint']
        self.assertTrue(checkpoint['available'])
        self.assertEqual(checkpoint['source'], 'native_goal_state')
        self.assertEqual(checkpoint['status'], 'paused')
        self.assertEqual(checkpoint['last_status'], 'paused')
        self.assertEqual(checkpoint['last_verdict'], 'blocked')
        self.assertEqual(checkpoint['turns_used'], 2)
        self.assertEqual(checkpoint['max_turns'], 5)
        self.assertEqual(checkpoint['budget_remaining'], 3)
        self.assertEqual(checkpoint['created_at'], 1700000000.0)
        self.assertEqual(checkpoint['last_turn_at'], 1700000010.0)
        self.assertEqual(checkpoint['observed_at'], 1700000010.0)
        self.assertEqual(checkpoint['run_id'], None)
        self.assertEqual(checkpoint['request_id'], None)
        self.assertFalse(checkpoint['saved_progress'])
        self.assertEqual(checkpoint['progress'], {})
        self.assertEqual(checkpoint['sources'], [dict(
            name='native_goal_state',
            kind='profile-sqlite',
            locator='state.db:state_meta:goal:native-progress',
            session_id='native-progress',
        )])
        self.assertIsNone(checkpoint['reason'])
        self.assertTrue(checkpoint['read_only'])
        self.assertFalse(checkpoint['fabricated'])
        last_step = checkpoint['last_completed_step']
        self.assertIsNotNone(last_step)
        self.assertIn('Completed native step', last_step)
        self.assertIn('[REDACTED]', last_step)
        self.assertLessEqual(len(last_step), goal_blockers.MAX_STEP)
        self.assertLessEqual(len(checkpoint['last_reason']),
                             goal_blockers.MAX_REASON)
        self.assert_no_secrets(result, ('native-secret-123',))
        self.assert_bounded(result)

        # Meaningful last_verdict alone is evidence too.
        self.seed_goal('native-verdict-only', {
            'goal': 'Native verdict only goal',
            'status': 'active',
            'turns_used': 0,
            'max_turns': 3,
            'last_verdict': 'checkpointed',
        })
        with self.read_only_boundary():
            verdict = b.get_bot_goal_blocker('alpha', 'native-verdict-only')
        self.assertTrue(verdict['checkpoint']['available'])
        self.assertEqual(verdict['checkpoint']['source'], 'native_goal_state')
        self.assertEqual(verdict['checkpoint']['last_verdict'], 'checkpointed')
        self.assertIsNone(verdict['checkpoint']['last_completed_step'])

        # Fresh active/current state has no evidence and nothing is fabricated.
        self.seed_goal('fresh-no-evidence', {
            'goal': 'Fresh goal with no evidence',
            'status': 'active',
            'turns_used': 0,
            'max_turns': 3,
            'created_at': 1700000000.0,
            'last_turn_at': 0.0,
        })
        with self.read_only_boundary():
            fresh = b.get_bot_goal_blocker('alpha', 'fresh-no-evidence')
        checkpoint = fresh['checkpoint']
        self.assertFalse(fresh['blocked'])
        self.assertFalse(checkpoint['available'])
        self.assertIsNone(checkpoint['source'])
        self.assertIsNone(checkpoint['last_completed_step'])
        self.assertIsNone(checkpoint['last_status'])
        self.assertIsNone(checkpoint['status'])
        self.assertIsNone(checkpoint['last_verdict'])
        self.assertIsNone(checkpoint['last_reason'])
        self.assertIsNone(checkpoint['observed_at'])
        self.assertEqual(checkpoint['sources'], [])
        self.assertEqual(checkpoint['reason'], goal_blockers.NO_CHECKPOINT_REASON)
        self.assertIn('nothing fabricated', checkpoint['reason'])
        self.assertFalse(checkpoint['fabricated'])
        self.assertTrue(checkpoint['read_only'])

    def test_untrusted_and_malformed_stores_degrade_to_native_safely(self):
        self.seed_goal('sess-degrade', {
            'goal': 'Degrade fallback goal',
            'status': 'paused',
            'turns_used': 2,
            'max_turns': 5,
            'last_turn_at': 1700000010.0,
            'last_reason': 'Native fallback progress token=native-fallback-secret',
            'paused_reason': 'needs_user: missing dependency degrade-fixture',
        })
        external_run = self.root / 'external-run-state.db'
        external_ops = self.root / 'external-operations.db'
        self.seed_run_states([self.run_state_row(
            session_id='sess-degrade',
            progress_json=json.dumps({
                'session_id': 'sess-degrade',
                'last_completed_step': 'EXTERNAL_RUN_SECRET token=external-run-token',
                'saved_progress': True,
            }),
        )], path=external_run)
        self.seed_operations([self.op_row(
            session_id='sess-degrade',
            result=json.dumps({
                'last_completed_step': 'EXTERNAL_OPS_SECRET token=external-ops-token'}),
        )], path=external_ops)
        run_path = b.BASE / rb.STATE_NAME
        ops_path = b.BASE / 'operations.db'

        def assert_native_fallback(label):
            with self.subTest(case=label):
                before = snapshot_tree(self.root)
                with self.read_only_boundary():
                    result = b.get_bot_goal_blocker('alpha', 'sess-degrade')
                checkpoint = result['checkpoint']
                self.assertTrue(checkpoint['available'])
                self.assertEqual(checkpoint['source'], 'native_goal_state')
                self.assertIn('Native fallback progress',
                              checkpoint['last_completed_step'])
                self.assertNotIn('EXTERNAL_RUN_SECRET', json.dumps(result))
                self.assertNotIn('EXTERNAL_OPS_SECRET', json.dumps(result))
                self.assertNotIn('external-run-token', json.dumps(result))
                self.assertNotIn('external-ops-token', json.dumps(result))
                self.assertEqual(snapshot_tree(self.root), before)

        # run budget state untrusted symlink / hardlink / corrupt / bad schema.
        self.remove_path(run_path)
        run_path.symlink_to(external_run)
        assert_native_fallback('run-symlink')
        run_path.unlink()
        os.link(external_run, run_path)
        assert_native_fallback('run-hardlink')
        run_path.unlink()
        run_path.write_bytes(b'not sqlite EXTERNAL_RUN_SECRET corrupt token=external-run-token')
        os.chmod(run_path, 0o600)
        assert_native_fallback('run-corrupt-bytes')
        run_path.unlink()
        self.write_db(run_path, ['CREATE TABLE other (id INTEGER);'], [])
        assert_native_fallback('run-bad-schema')
        self.remove_path(run_path)
        mode_row = self.run_state_row(
            session_id='sess-degrade',
            progress_json=json.dumps({
                'session_id': 'sess-degrade',
                'last_completed_step': 'EXTERNAL_RUN_SECRET token=external-run-token',
                'saved_progress': True,
            }))
        self.seed_run_states([mode_row], path=run_path, mode=0o666)
        assert_native_fallback('run-world-writable')
        os.chmod(run_path, 0o660)
        assert_native_fallback('run-group-writable')
        os.chmod(run_path, 0o600)
        run_sidecar = Path(str(run_path) + '-wal')
        run_sidecar.write_text('run sidecar')
        os.chmod(run_sidecar, 0o666)
        assert_native_fallback('run-world-writable-sidecar')
        run_sidecar.unlink()
        self.remove_path(run_path)

        # operations store untrusted symlink / hardlink / sidecar / corrupt / bad schema.
        self.remove_path(ops_path)
        ops_path.symlink_to(external_ops)
        assert_native_fallback('ops-symlink')
        ops_path.unlink()
        os.link(external_ops, ops_path)
        assert_native_fallback('ops-hardlink')
        ops_path.unlink()
        self.seed_operations([self.op_row(
            session_id='sess-other',
            result=json.dumps({'last_completed_step': 'unrelated'}),
        )])
        sidecar = Path(str(ops_path) + '-wal')
        sidecar_external = self.root / 'sidecar-external'
        sidecar_external.write_text('EXTERNAL_SIDECAR_SECRET')
        sidecar.symlink_to(sidecar_external)
        assert_native_fallback('ops-symlink-sidecar')
        sidecar.unlink()
        sidecar_external.unlink()
        self.remove_path(ops_path)
        ops_path.write_bytes(b'not sqlite EXTERNAL_OPS_SECRET corrupt token=external-ops-token')
        os.chmod(ops_path, 0o600)
        assert_native_fallback('ops-corrupt-bytes')
        ops_path.unlink()
        self.write_db(ops_path, ['CREATE TABLE other (id INTEGER);'], [])
        assert_native_fallback('ops-bad-schema')
        self.remove_path(ops_path)
        mode_op = self.op_row(
            session_id='sess-degrade',
            result=json.dumps({
                'last_completed_step': 'EXTERNAL_OPS_SECRET token=external-ops-token'}))
        self.seed_operations([mode_op], path=ops_path, mode=0o666)
        assert_native_fallback('ops-world-writable')
        os.chmod(ops_path, 0o660)
        assert_native_fallback('ops-group-writable')
        os.chmod(ops_path, 0o600)
        ops_sidecar = Path(str(ops_path) + '-wal')
        ops_sidecar.write_text('ops sidecar')
        os.chmod(ops_sidecar, 0o666)
        assert_native_fallback('ops-world-writable-sidecar')
        ops_sidecar.unlink()
        self.remove_path(ops_path)

        # A world-writable store directory fails closed safely without disclosure.
        cache_secret = 'WORLD_WRITABLE_CACHE_SECRET token=world-cache-token'
        self.seed_goal('sess-world', {
            'goal': 'World writable base goal',
            'status': 'paused',
            'turns_used': 1,
            'max_turns': 3,
            'last_reason': 'Native world progress token=world-native-secret',
            'paused_reason': 'needs_user: missing dependency world-fixture',
        })
        self.seed_run_states([self.run_state_row(
            session_id='sess-world',
            progress_json=json.dumps({
                'session_id': 'sess-world',
                'last_completed_step': 'World cache step ' + cache_secret,
                'saved_progress': True,
            }),
        )])
        os.chmod(b.BASE, 0o777)
        snapshot = snapshot_tree(self.root)
        try:
            with self.read_only_boundary():
                for call in (
                        lambda: b.get_bot_goal_blocker('alpha', 'sess-world'),
                        lambda: b.list_bot_goal_blockers('alpha')):
                    with self.assertRaisesRegex(
                            b.BridgeError,
                            'Refusing private bot goal directory: untrusted directory') as raised:
                        call()
                    self.assertNotIn('world-cache-token', str(raised.exception))
                    self.assertNotIn('WORLD_WRITABLE_CACHE_SECRET',
                                     str(raised.exception))
            self.assertEqual(snapshot_tree(self.root), snapshot)
        finally:
            os.chmod(b.BASE, 0o700)

    def test_json_edge_cases_huge_values_and_corrupt_rows_bounded(self):
        self.seed_goal('sess-edge', {
            'goal': 'Edge goal',
            'status': 'paused',
            'turns_used': 1,
            'max_turns': 4,
            'last_reason': 'Native edge progress token=native-edge-secret',
            'paused_reason': 'needs_user: missing dependency edge-fixture',
        })
        run_path = b.BASE / rb.STATE_NAME
        huge_payload = json.dumps({
            'last_completed_step': 'huge-step',
            'padding': 'z' * (rb.MAX_STATE_JSON_BYTES + 100),
        })
        deep_payload = '[' * 1500 + ']' * 1500
        cases = [
            ('oversized', huge_payload, None),
            ('deep', deep_payload, None),
            ('nan', '{"last_completed_step":"nanstep","turns":NaN,"tokens":Infinity}', None),
            ('duplicate', '{"last_completed_step":"a","last_completed_step":"b"}', None),
            ('huge-metrics', json.dumps({
                'last_completed_step': 'bounded edge step token=edge-step-secret',
                'turns': 10 ** 30,
                'tokens': -5,
                'time_seconds': 1e40,
            }), 'bounded edge step token=[REDACTED]'),
            ('non-text', 12345, None),
        ]
        for label, raw, expected_step in cases:
            with self.subTest(case=label):
                self.seed_run_states([self.run_state_row(
                    session_id='sess-edge',
                    progress_json=raw,
                    limit_value=10 ** 18,
                    updated_at='2026-04-01T00:00:00+00:00',
                )])
                before = snapshot_tree(self.root)
                with self.read_only_boundary():
                    result = b.get_bot_goal_blocker('alpha', 'sess-edge')
                checkpoint = result['checkpoint']
                self.assertTrue(checkpoint['available'])
                self.assertEqual(checkpoint['source'], 'run_budget_state')
                self.assertEqual(checkpoint['last_completed_step'], expected_step)
                self.assertIsNone(checkpoint['limit_value'])
                if label == 'huge-metrics':
                    self.assertIsNone(checkpoint['progress']['turns'])
                    self.assertIsNone(checkpoint['progress']['tokens'])
                    self.assertIsNone(checkpoint['progress']['time_seconds'])
                self.assertNotIn('nanstep', json.dumps(result))
                self.assertNotIn('huge-step', json.dumps(result))
                self.assertNotIn('z' * 100, json.dumps(result))
                self.assert_no_secrets(result, (
                    'edge-step-secret', 'native-edge-secret'))
                self.assert_bounded(result)
                self.assertEqual(snapshot_tree(self.root), before)

        self.remove_path(run_path)

        # Huge numeric state fields are bounded/defaulted without errors.
        self.seed_goal('sess-edge-numbers', {
            'goal': 'Huge numeric fields goal',
            'status': 'paused',
            'turns_used': 10 ** 30,
            'max_turns': 10 ** 30,
            'created_at': 10 ** 30,
            'last_turn_at': float('nan'),
            'waiting_on_pid': 10 ** 30,
            'waiting_on_session': 'x' * 200,
            'waiting_until': 10 ** 30,
            'blocker_checks': 10 ** 30,
            'next_blocker_check_at': 10 ** 30,
            'last_verdict': 'v' * 500,
            'paused_reason': 'needs_user: missing dependency numeric-fixture',
            'gates': [{
                'command': 'secret-numeric-gate-cmd',
                'last_exit_code': 10 ** 30,
                'attempts': 10 ** 30,
            }],
        })
        with self.read_only_boundary():
            numeric = b.get_bot_goal_blocker('alpha', 'sess-edge-numbers')
        blocker = numeric['blocker']
        self.assertIsNone(blocker['waiting_on_pid'])
        self.assertIsNone(blocker['waiting_on_session'])
        self.assertIsNone(blocker['waiting_until'])
        self.assertEqual(blocker['blocker_checks'], 0)
        self.assertEqual(blocker['next_blocker_check_at'], 0.0)
        self.assertLessEqual(len(blocker['last_verdict']), 64)
        self.assertEqual(numeric['goal']['turns_used'], 0)
        self.assertEqual(numeric['goal']['max_turns'], 20)
        self.assertEqual(numeric['goal']['created_at'], 0.0)
        self.assertEqual(numeric['goal']['last_turn_at'], 0.0)
        self.assertIsNone(numeric['goal']['gates'][0]['last_exit_code'])
        self.assertEqual(numeric['goal']['gates'][0]['attempts'], 0)
        self.assertEqual(numeric['goal']['gates'][0]['command'], '[REDACTED]')
        self.assertNotIn('secret-numeric-gate-cmd', json.dumps(numeric))
        self.assert_bounded(numeric)

        # Operations result edge cases: oversized/deep/invalid/non-dict/non-text.
        ops_path = b.BASE / 'operations.db'
        op_cases = [
            ('oversized', json.dumps({
                'last_completed_step': 'ops-huge-step',
                'padding': 'q' * (goal_blockers.MAX_OPERATIONS_RESULT + 100),
            }), None),
            ('deep', '[' * 1500 + ']' * 1500, None),
            ('invalid-json', '{"last_completed_step": broken token=ops-corrupt-secret', None),
            ('non-dict', json.dumps(['not', 'a', 'dict']), None),
            ('duplicate', '{"last_completed_step":"a","last_completed_step":"b"}', None),
            ('nan-constant', '{"summary": NaN}', None),
            ('non-text', 12345, None),
        ]
        for label, raw, expected_step in op_cases:
            with self.subTest(case='ops-' + label):
                self.seed_operations([self.op_row(
                    session_id='sess-edge', result=raw,
                    updated_at='2026-04-02T00:00:00+00:00')])
                before = snapshot_tree(self.root)
                with self.read_only_boundary():
                    result = b.get_bot_goal_blocker('alpha', 'sess-edge')
                checkpoint = result['checkpoint']
                self.assertTrue(checkpoint['available'])
                self.assertEqual(checkpoint['source'], 'operations')
                self.assertEqual(checkpoint['last_completed_step'], expected_step)
                self.assertNotIn('ops-corrupt-secret', json.dumps(result))
                self.assertNotIn('q' * 100, json.dumps(result))
                self.assertNotIn('ops-huge-step', json.dumps(result))
                self.assert_bounded(result)
                self.assertEqual(snapshot_tree(self.root), before)

        # A valid long step from operations is bounded and redacted.
        self.seed_operations([self.op_row(
            session_id='sess-edge',
            result=json.dumps({
                'last_completed_step': 'Long ops step token=long-secret ' + 'l' * 900}),
            updated_at='2026-04-03T00:00:00+00:00')])
        with self.read_only_boundary():
            long_result = b.get_bot_goal_blocker('alpha', 'sess-edge')
        step = long_result['checkpoint']['last_completed_step']
        self.assertIsNotNone(step)
        self.assertLessEqual(len(step), goal_blockers.MAX_STEP)
        self.assertIn('[REDACTED]', step)
        self.assertNotIn('long-secret', json.dumps(long_result))

    def test_state_db_untrusted_symlink_and_hardlink_fail_closed(self):
        self.seed_goal('trusted-state', {
            'goal': 'Trusted state goal token=state-secret-123',
            'status': 'paused',
            'turns_used': 1,
            'max_turns': 3,
            'paused_reason': 'needs_user: missing dependency state-fixture',
        })
        state_path = self.alpha / 'state.db'
        target = self.root / 'state-target.db'
        state_path.rename(target)
        state_path.symlink_to(target)
        snapshot = snapshot_tree(self.root)
        with self.read_only_boundary():
            with self.assertRaises(b.BridgeError) as raised:
                b.get_bot_goal_blocker('alpha', 'trusted-state')
        self.assertNotIn('state-secret-123', str(raised.exception))
        self.assertNotIn(str(target), str(raised.exception))
        self.assertEqual(snapshot_tree(self.root), snapshot)
        state_path.unlink()
        target.rename(state_path)
        hardlink = self.root / 'state-hardlink.db'
        os.link(state_path, hardlink)
        snapshot = snapshot_tree(self.root)
        with self.read_only_boundary():
            with self.assertRaises(b.BridgeError) as raised:
                b.get_bot_goal_blocker('alpha', 'trusted-state')
        self.assertNotIn('state-secret-123', str(raised.exception))
        self.assertEqual(snapshot_tree(self.root), snapshot)


class GoalBlockerListTests(GoalBlockerTests):
    def seed_list_goals(self):
        alpha_guard = self.create_guard(
            bot='alpha', session_id='a-paused',
            objective='Alpha guard goal password=guard-alpha-secret',
            allowed_tools=['terminal', 'file'], max_turns=4)
        beta_guard = self.create_guard(
            bot='beta', session_id='a-paused',
            objective='Beta guard goal', allowed_tools=['terminal'], max_turns=2)
        self.assertNotEqual(alpha_guard['revision'], beta_guard['revision'])
        self.seed_run_states([self.run_state_row(
            bot='alpha', request_id='req-list', run_id='run-list',
            session_id='a-paused',
            progress_json=json.dumps({
                'session_id': 'a-paused',
                'last_completed_step': 'List fixture step token=list-step-secret',
                'turns': 1,
                'tokens': 12,
                'saved_progress': True,
            }),
            updated_at='2026-02-01T00:00:00+00:00',
        )])
        self.seed_state_rows([
            ('goal:a-paused', json.dumps({
                'goal': 'Paused secret goal password=goal-secret-123 Bearer bearer-goal-secret',
                'status': 'paused',
                'turns_used': 1,
                'max_turns': 3,
                'last_verdict': 'needs_user',
                'last_reason': 'token=reason-secret-456',
                'paused_reason': 'needs_user: missing dependency A Bearer pause-secret-789',
                'contract': {
                    'outcome': 'Outcome password=contract-secret-out',
                    'verification': 'Verify token=contract-secret-ver',
                    'constraints': '',
                    'boundaries': 'Bounds password=contract-secret-bnd',
                    'stop_when': 'Stop token=contract-secret-stop',
                },
                'subgoals': ['Extra password=subgoal-secret'],
                'gates': [{'command': 'echo gate-secret-command', 'attempts': 1,
                           'last_exit_code': 1}],
            })),
            ('goal:b-blocked', json.dumps({
                'goal': 'Blocked verdict goal Bearer blocked-goal-secret',
                'status': 'paused',
                'turns_used': 3,
                'max_turns': 3,
                'last_verdict': 'blocked',
                'last_reason': 'Progress before block token=blocked-last-secret',
                'paused_reason': 'cannot proceed token=blocked-pause-secret',
            })),
            ('goal:c-paused', json.dumps({
                'goal': 'Paused budget goal token=budget-goal-secret',
                'status': 'paused',
                'turns_used': 1,
                'max_turns': 2,
                'last_reason': 'Budget stopped progress token=budget-last-secret',
                'paused_reason': 'Budget exhausted: token limit reached',
            })),
            ('goal:d-active', json.dumps({
                'goal': 'Active goal excluded',
                'status': 'active',
                'turns_used': 0,
                'max_turns': 2,
            })),
            ('goal:e-done', json.dumps({
                'goal': 'Done goal excluded',
                'status': 'done',
                'turns_used': 2,
                'max_turns': 2,
                'last_reason': 'Done token=done-secret',
            })),
            ('goal:f-cleared', json.dumps({
                'goal': 'Cleared goal excluded',
                'status': 'cleared',
                'turns_used': 1,
                'max_turns': 2,
            })),
            ('goal:z-malformed', '[broken token=malformed-list-secret'),
            ('goal:bad/id', json.dumps({'goal': 'bad session id'})),
            ('loop:ignored', json.dumps({'prompt': 'ignore token=loop-secret'})),
        ])
        self.native_calls.clear()
        return alpha_guard, beta_guard

    def test_list_blockers_filters_sorts_guards_checkpoints_and_limits(self):
        alpha_guard, beta_guard = self.seed_list_goals()
        secrets = (
            'goal-secret-123', 'bearer-goal-secret', 'reason-secret-456',
            'pause-secret-789', 'contract-secret-out', 'contract-secret-ver',
            'contract-secret-bnd', 'contract-secret-stop', 'subgoal-secret',
            'gate-secret-command', 'list-step-secret', 'guard-alpha-secret',
            'blocked-goal-secret', 'blocked-last-secret', 'blocked-pause-secret',
            'budget-goal-secret', 'budget-last-secret', 'done-secret',
            'malformed-list-secret', 'loop-secret',
        )
        before = snapshot_tree(self.root)
        audit_before = self.audit_bytes()
        with self.read_only_boundary():
            listing = b.list_bot_goal_blockers('alpha')
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertEqual(self.audit_bytes(), audit_before)
        self.assertEqual(self.native_calls, [])
        self.assertEqual(listing['bot'], 'alpha')
        self.assertEqual(listing['owner'], 'alpha')
        self.assertEqual(listing['owner_bot'], 'alpha')
        self.assertEqual(listing['count'], 3)
        self.assertEqual(listing['total_blocked'], 3)
        self.assertEqual(listing['scanned'], 6)
        self.assertFalse(listing['truncated'])
        self.assertFalse(listing['auto_resume'])
        self.assertFalse(listing['resumed'])
        self.assertEqual(listing['resume_actions_performed'], [])
        self.assertEqual(listing['action_taken'], 'none')
        self.assertFalse(listing['mutated'])
        self.assertTrue(listing['read_only'])
        self.assertTrue(listing['policy_active'])
        self.assertIn('observed_at', listing)
        self.assertEqual(
            [row['session_id'] for row in listing['blockers']],
            ['a-paused', 'b-blocked', 'c-paused'])
        for row in listing['blockers']:
            self.assertTrue(row['blocked'])
            self.assertTrue(row['resume_required'])
            self.assertFalse(row['auto_resume'])
            self.assertFalse(row['resumed'])
            self.assertEqual(row['resume_actions_performed'], [])
            self.assertEqual(row['status'], 'paused')
            self.assertIsInstance(row['blocker'], dict)
            self.assertLessEqual(len(row['blocker']['reason']),
                                 goal_blockers.MAX_REASON)
            self.assertIn('/goal resume', row['resume_condition'])
            self.assertIsInstance(row['checkpoint'], dict)
            self.assertIsInstance(row['goal'], dict)
            self.assertIn('guard', row)
            self.assertIsInstance(row['budget_exhausted'], bool)

        first, second, third = listing['blockers']
        self.assertEqual(first['blocker']['kind'], 'needs_user')
        self.assertIn('missing dependency A', first['blocker']['reason'])
        self.assertEqual(first['guard']['revision'], alpha_guard['revision'])
        self.assertNotEqual(first['guard']['revision'], beta_guard['revision'])
        self.assertEqual(first['guard']['allowed_tools'], ['terminal', 'file'])
        self.assertFalse(first['budget_exhausted'])
        self.assertTrue(first['checkpoint']['available'])
        self.assertEqual(first['checkpoint']['source'], 'run_budget_state')
        self.assertIn('List fixture step', first['checkpoint']['last_completed_step'])
        self.assertIn('[REDACTED]', first['checkpoint']['last_completed_step'])
        self.assertEqual(first['goal']['gates'][0]['command'], '[REDACTED]')
        self.assertIn('[REDACTED]', first['goal']['objective'])
        self.assertIn('[REDACTED]', first['goal']['contract']['boundaries'])
        self.assertIn('[REDACTED]', first['goal']['subgoals'][0])

        self.assertEqual(second['blocker']['kind'], 'blocked')
        self.assertTrue(second['budget_exhausted'])
        self.assertIsNone(second['guard'])
        self.assertEqual(second['checkpoint']['source'], 'native_goal_state')
        self.assertIn('Progress before block',
                      second['checkpoint']['last_completed_step'])
        self.assertIn('[REDACTED]', second['checkpoint']['last_completed_step'])

        self.assertEqual(third['blocker']['kind'], 'budget_exhausted')
        self.assertFalse(third['budget_exhausted'])
        self.assertIsNone(third['guard'])
        self.assertEqual(third['checkpoint']['source'], 'native_goal_state')

        self.assert_no_secrets(listing, secrets)
        self.assert_bounded(listing)

        # Limit validation rejects booleans, non-ints and out-of-range values.
        snapshot = snapshot_tree(self.root)
        with self.read_only_boundary():
            for bad_limit in (0, -1, 101, True, False, '5', 1.5, None):
                with self.subTest(limit=bad_limit), self.assertRaisesRegex(
                        b.BridgeError, 'limit must be an integer from 1 to 100'):
                    b.list_bot_goal_blockers('alpha', bad_limit)
            one = b.list_bot_goal_blockers('alpha', 1)
            two = b.list_bot_goal_blockers('alpha', 2)
            three = b.list_bot_goal_blockers('alpha', 3)
            hundred = b.list_bot_goal_blockers('alpha', 100)
        self.assertEqual(snapshot_tree(self.root), snapshot)
        self.assertEqual(one['count'], 1)
        self.assertEqual(one['total_blocked'], 3)
        self.assertEqual(one['scanned'], 6)
        self.assertTrue(one['truncated'])
        self.assertEqual([r['session_id'] for r in one['blockers']], ['a-paused'])
        self.assertEqual(two['count'], 2)
        self.assertEqual(two['total_blocked'], 3)
        self.assertTrue(two['truncated'])
        self.assertEqual([r['session_id'] for r in two['blockers']],
                         ['a-paused', 'b-blocked'])
        self.assertEqual(three['count'], 3)
        self.assertFalse(three['truncated'])
        self.assertEqual(hundred['count'], 3)
        self.assertFalse(hundred['truncated'])

        # Scan truncation uses the bounded MAX_GOAL_ROWS query.
        with mock.patch.object(g, 'MAX_GOAL_ROWS', 2), \
                mock.patch.object(goal_blockers, 'MAX_GOAL_ROWS', 2):
            with self.read_only_boundary():
                scanned = b.list_bot_goal_blockers('alpha')
        self.assertEqual(scanned['count'], 2)
        self.assertEqual(scanned['total_blocked'], 2)
        self.assertEqual(scanned['scanned'], 2)
        self.assertTrue(scanned['truncated'])
        self.assertEqual([r['session_id'] for r in scanned['blockers']],
                         ['a-paused', 'b-blocked'])

    def test_list_no_goals_and_no_base_creation(self):
        before = snapshot_tree(self.root)
        with self.read_only_boundary():
            empty = b.list_bot_goal_blockers('alpha')
        self.assertEqual(empty['bot'], 'alpha')
        self.assertEqual(empty['blockers'], [])
        self.assertEqual(empty['count'], 0)
        self.assertEqual(empty['total_blocked'], 0)
        self.assertEqual(empty['scanned'], 0)
        self.assertFalse(empty['truncated'])
        self.assertFalse(empty['auto_resume'])
        self.assertFalse(empty['resumed'])
        self.assertEqual(empty['resume_actions_performed'], [])
        self.assertEqual(empty['action_taken'], 'none')
        self.assertFalse(empty['mutated'])
        self.assertTrue(empty['read_only'])
        self.assertIn('observed_at', empty)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assertEqual(self.native_calls, [])

        # BASE absent entirely: list still works and never creates BASE/audit.
        self.clear_policy()
        shutil.rmtree(b.BASE)
        before = snapshot_tree(self.root)
        with self.read_only_boundary():
            public = b.list_bot_goal_blockers('alpha')
        self.assertEqual(public['count'], 0)
        self.assertFalse(public['policy_active'])
        self.assertFalse(b.BASE.exists())
        self.assertEqual(snapshot_tree(self.root), before)

    def test_list_policy_denied_and_invalid_fail_without_disclosure(self):
        self.seed_goal('policy-list-secret', {
            'goal': 'Policy list secret password=goal-list-secret',
            'status': 'paused',
            'turns_used': 1,
            'max_turns': 3,
            'paused_reason': 'needs_user: missing dependency list-policy',
        })
        secrets = ('Policy list secret', 'goal-list-secret', 'list-policy')
        self.policy(allowed_bots=['alpha'], allowed_tiers={'alpha': ['operate']})
        before = snapshot_tree(self.root)
        audit_before = self.audit_bytes()
        with self.read_only_boundary():
            with self.assertRaisesRegex(
                    b.BridgeError, 'Policy denies the requested tier: read') as raised:
                b.list_bot_goal_blockers('alpha')
        self.assert_no_secrets(str(raised.exception), secrets)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertEqual(self.audit_bytes(), audit_before)

        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        before = snapshot_tree(self.root)
        with self.read_only_boundary():
            for bot in ('beta', 'missing-bot'):
                with self.assertRaisesRegex(
                        b.BridgeError, 'Policy denies access to this bot') as raised:
                    b.list_bot_goal_blockers(bot)
                self.assert_no_secrets(str(raised.exception), secrets)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertEqual(self.audit_bytes(), audit_before)

        (b.BASE / 'policy.json').write_text('{}')
        before = snapshot_tree(self.root)
        with self.read_only_boundary():
            with self.assertRaisesRegex(
                    b.BridgeError, 'Invalid policy file; access denied') as raised:
                b.list_bot_goal_blockers('alpha')
        self.assert_no_secrets(str(raised.exception), secrets)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertEqual(self.native_calls, [])


class GoalBlockerCatalogTests(GoalBlockerTests):
    def test_mcp_catalog_schemas_tiers_and_names_registered(self):
        tools = {tool.name: tool for tool in asyncio.run(b.mcp.list_tools())}
        self.assertEqual(len(tools), 122)
        for name in (
                'get_bot_goal_blocker', 'list_bot_goal_blockers',
                'get_bot_goal', 'list_bot_goals', 'create_bot_goal'):
            self.assertIn(name, tools)
            self.assertTrue(callable(getattr(b, name)))
        get_schema = tools['get_bot_goal_blocker'].input_schema
        self.assertEqual(get_schema['required'], ['bot', 'session_id'])
        self.assertEqual(get_schema['properties']['bot']['type'], 'string')
        self.assertEqual(get_schema['properties']['session_id']['type'], 'string')
        list_schema = tools['list_bot_goal_blockers'].input_schema
        self.assertEqual(list_schema['required'], ['bot'])
        self.assertEqual(list_schema['properties']['bot']['type'], 'string')
        self.assertEqual(list_schema['properties']['limit']['type'], 'integer')
        self.assertEqual(list_schema['properties']['limit']['default'], 50)

        # Both tools are registered at the read tier.
        self.seed_goal('catalog-session', {
            'goal': 'Catalog goal',
            'status': 'paused',
            'turns_used': 1,
            'max_turns': 2,
            'paused_reason': 'needs_user: missing dependency catalog',
        })
        self.policy(allowed_bots=['alpha'], allowed_tiers={'alpha': ['read']})
        with self.read_only_boundary():
            self.assertTrue(
                b.get_bot_goal_blocker('alpha', 'catalog-session')['found'])
            self.assertEqual(b.list_bot_goal_blockers('alpha')['count'], 1)
        self.policy(allowed_bots=['alpha'], allowed_tiers={'alpha': ['operate']})
        with self.read_only_boundary():
            for call in (
                    lambda: b.get_bot_goal_blocker('alpha', 'catalog-session'),
                    lambda: b.list_bot_goal_blockers('alpha')):
                with self.assertRaisesRegex(
                        b.BridgeError, 'Policy denies the requested tier: read'):
                    call()


if __name__ == '__main__':
    unittest.main()
