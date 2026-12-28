"""HBH-02 run timeline acceptance using disposable SQLite/JSON fixtures only."""
import asyncio
import json
import os
import sqlite3
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import bridge as b
import wave1 as w


OPS_SCHEMA = '''CREATE TABLE operations (
    bot TEXT, request_id TEXT, payload_hash TEXT, mode TEXT, session_id TEXT, run_id TEXT,
    requested_provider TEXT, requested_model TEXT, actual_provider TEXT, actual_model TEXT,
    model_lock TEXT, status TEXT, result TEXT, error TEXT, created_at TEXT, updated_at TEXT,
    PRIMARY KEY(bot, request_id));'''

MESSAGES_SCHEMA = '''CREATE TABLE messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT, role TEXT, content TEXT,
    tool_name TEXT, tool_calls TEXT, timestamp TEXT);'''

RETRIES_SCHEMA = '''CREATE TABLE delivery_retries (
    attempt_id TEXT PRIMARY KEY, bot TEXT, job_id TEXT, execution_id TEXT,
    destination TEXT, status TEXT, error TEXT, created_at TEXT);'''

EXEC_SCHEMA = '''CREATE TABLE executions (
    id TEXT PRIMARY KEY, job_id TEXT, source TEXT, status TEXT, claimed_at TEXT,
    started_at TEXT, finished_at TEXT, error TEXT, delivery_outcome TEXT,
    scheduled_instant TEXT, progress_at TEXT);'''

DELIVERIES_SCHEMA = '''
CREATE TABLE deliveries (
    execution_id TEXT, for_failure INTEGER, status TEXT, created_at TEXT,
    finished_at TEXT, error TEXT, destination TEXT, job_json TEXT, content TEXT);
CREATE TABLE delivery_tombstones (
    execution_id TEXT, terminal_status TEXT, finished_at TEXT);'''


class RunTimelineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='bot-hub-timeline-')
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

    def policy(self, **kwargs):
        b.BASE.mkdir(parents=True, exist_ok=True)
        data = dict(
            allowed_bots=['alpha'],
            allowed_tiers=['read', 'operate', 'admin'],
            allowed_models=['new/*', 'old/*'],
        )
        data.update(kwargs)
        (b.BASE / 'policy.json').write_text(json.dumps(data))

    def _write_db(self, path, schemas, rows):
        path.parent.mkdir(parents=True, exist_ok=True)
        for suffix in ('', '-wal', '-shm'):
            sidecar = Path(str(path) + suffix)
            if sidecar.exists() or sidecar.is_symlink():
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

    def ops(self, **kwargs):
        row = dict(
            bot='alpha', request_id='req-radar', payload_hash='PAYLOAD_HASH_SENTINEL',
            mode='runs', session_id='sess-radar', run_id='run-radar-1',
            requested_provider='new', requested_model='m1',
            actual_provider='new', actual_model='m1', model_lock='strict',
            status='completed', result='{}', error='',
            created_at='2026-12-01T10:00:00+00:00',
            updated_at='2026-12-01T10:05:00+00:00',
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

    def write_retries(self, rows):
        self._write_db(
            b.BASE / 'delivery_retries.db', [RETRIES_SCHEMA],
            [('delivery_retries', row) for row in rows],
        )

    def write_executions(self, home, rows):
        self._write_db(
            home / 'cron' / 'executions.db', [EXEC_SCHEMA],
            [('executions', row) for row in rows],
        )

    def write_deliveries(self, home, deliveries=(), tombstones=()):
        self._write_db(
            home / 'cron' / 'deliveries.db', [DELIVERIES_SCHEMA],
            [('deliveries', row) for row in deliveries]
            + [('delivery_tombstones', row) for row in tombstones],
        )

    def write_audit(self, lines):
        b.BASE.mkdir(parents=True, exist_ok=True)
        payload = '\n'.join(
            line if isinstance(line, str) else json.dumps(line) for line in lines
        )
        (b.BASE / 'audit.jsonl').write_text(payload + ('\n' if payload else ''))

    def write_usage_audit(self, home, lines):
        path = home / 'cron' / 'usage_audit.jsonl'
        payload = '\n'.join(
            line if isinstance(line, str) else json.dumps(line) for line in lines
        )
        path.write_text(payload + ('\n' if payload else ''))

    def seed_radar(self):
        self.write_operations([
            self.ops(
                result=json.dumps({
                    'transcript': 'RAW_TRANSCRIPT_SENTINEL',
                    'prompt': 'RAW_PROMPT_RESULT token=op-result-secret',
                    'answer': 'sk-op-answer-secret',
                }),
                error='Bearer ops-secret-radar token=ops-token-secret',
            ),
        ])
        self.write_messages(self.home, [
            dict(session_id='sess-radar', role='user',
                 content='RAW_PROMPT_SENTINEL_radar run the nightly radar',
                 timestamp='2026-12-01T10:00:05+00:00'),
            dict(session_id='sess-radar', role='tool',
                 content='sk-content-leak-radar RAW_TOOL_RESULT_SENTINEL',
                 tool_name='terminal', timestamp='2026-12-01T10:01:00+00:00'),
            dict(session_id='sess-radar', role='tool',
                 content='TOOL_RESULT_SENTINEL',
                 tool_name='web_search', timestamp='2026-12-01T10:02:00+00:00'),
            dict(session_id='sess-radar', role='tool',
                 content='FILE_CONTENT_SENTINEL',
                 tool_name='read_file', timestamp='2026-12-01T10:02:30+00:00'),
            dict(session_id='sess-radar', role='assistant',
                 content='assistant text',
                 tool_calls=json.dumps({'tool_calls': [{
                     'function': {
                         'name': 'hidden_tool',
                         'arguments': json.dumps({
                             'cmd': 'RAW_TOOL_ARG_SENTINEL token=token-arg-secret',
                         }),
                     },
                 }]}),
                 timestamp='2026-12-01T10:02:10+00:00'),
            dict(session_id='other-session', role='tool',
                 tool_name='other_session_tool', content='other session',
                 timestamp='2026-12-01T10:02:15+00:00'),
            dict(session_id='sess-radar', role='tool',
                 content='again', tool_name='terminal',
                 timestamp='2026-12-01T10:04:00+00:00'),
        ])
        self.write_audit([
            dict(ts='2026-12-01T10:02:30+00:00', bot='alpha',
                 action='approve_bot_run', outcome='success',
                 error='Bearer audit-secret-radar'),
            dict(ts='2026-12-01T10:02:45+00:00', bot='beta',
                 action='approve_bot_run', outcome='success',
                 error='token=beta-approval-secret'),
            dict(ts='2026-12-01T10:20:00+00:00', bot='alpha',
                 action='approve_bot_run', outcome='denied',
                 error='token=outside-window-secret'),
            '{"bot": "alpha", "action": "approve_bot_run"',
            'not json at all secret=malformed-audit-secret',
        ])
        self.write_retries([
            dict(attempt_id='attempt-radar-1', bot='alpha', job_id='radar-job',
                 execution_id='run-radar-1', destination='telegram:radar-dest',
                 status='delivered', error='Bearer retry-secret-radar',
                 created_at='2026-12-01T10:04:20+00:00'),
            dict(attempt_id='attempt-beta-1', bot='beta', job_id='radar-job',
                 execution_id='run-radar-1', destination='beta-destination-secret',
                 status='failed', error='token=beta-retry-secret',
                 created_at='2026-12-01T10:04:25+00:00'),
            dict(attempt_id='attempt-other-exec', bot='alpha', job_id='radar-job',
                 execution_id='run-other-1', destination='other-dest-secret',
                 status='failed', error='token=other-exec-retry-secret',
                 created_at='2026-12-01T10:04:26+00:00'),
        ])
        self.write_executions(self.home, [
            dict(id='run-radar-1', job_id='radar-job', source='cron',
                 status='completed',
                 claimed_at='2026-12-01T10:00:10+00:00',
                 started_at='2026-12-01T10:00:11+00:00',
                 progress_at='2026-12-01T10:03:00+00:00',
                 finished_at='2026-12-01T10:04:15+00:00',
                 error='token=exec-secret-radar', delivery_outcome='delivered',
                 scheduled_instant='2026-12-01T10:00:00+00:00'),
            dict(id='run-other-1', job_id='other-job', source='cron',
                 status='failed', error='token=other-exec-secret',
                 claimed_at='2026-12-01T10:00:00+00:00'),
        ])
        self.write_deliveries(
            self.home,
            deliveries=[
                dict(execution_id='run-radar-1', for_failure=0, status='failed',
                     created_at='2026-12-01T10:04:30+00:00',
                     finished_at='2026-12-01T10:04:35+00:00',
                     error='token=delivery-secret-radar',
                     destination='telegram:radar-dest',
                     job_json=json.dumps({
                         'job_id': 'radar-job',
                         'prompt': 'JOB_JSON_SENTINEL token=job-secret',
                     }),
                     content='DELIVERY_CONTENT_SENTINEL sk-saved-secret-radar'),
                dict(execution_id='run-other-1', for_failure=0, status='delivered',
                     created_at='2026-12-01T10:04:36+00:00',
                     finished_at='2026-12-01T10:04:37+00:00',
                     error='', destination='other-delivery-dest-secret',
                     job_json='OTHER_JOB_JSON_SENTINEL',
                     content='OTHER_DELIVERY_CONTENT_SENTINEL'),
            ],
        )

    def snapshot(self, root):
        entries = {}
        for path in sorted(root.rglob('*')):
            rel = str(path.relative_to(root))
            if path.is_symlink():
                entries[rel] = ('link', os.readlink(path))
            elif path.is_dir():
                entries[rel] = ('dir', stat.S_IMODE(path.stat().st_mode))
            else:
                entries[rel] = (
                    'file', path.read_bytes(), stat.S_IMODE(path.stat().st_mode),
                )
        return entries

    # ------------------------------------------------------------------
    # 1. Full T3 Nightly Radar fixture
    # ------------------------------------------------------------------
    def test_nightly_radar_end_to_end_redacted_timeline(self):
        self.seed_radar()
        result = b.get_bot_run_timeline('alpha', 'run-radar-1')

        self.assertTrue(result['found'])
        self.assertEqual(result['bot'], 'alpha')
        self.assertEqual(result['run_id'], 'run-radar-1')
        self.assertEqual(result['source'], 'local hub and profile records')
        self.assertFalse(result['policy_active'])
        self.assertEqual(result['bot_scope'], {
            'bot': 'alpha', 'source': 'local-profile', 'policy_active': False,
        })
        self.assertIn('Excludes transcripts', result['note'])
        self.assertEqual(result['missing_stages'], [])

        queue = result['stages']['queue']
        self.assertEqual(queue['status'], 'completed')
        self.assertTrue(queue['available'])
        self.assertIsNone(queue['reason'])
        self.assertEqual(queue['request_id'], 'req-radar')
        self.assertEqual(queue['session_id'], 'sess-radar')
        self.assertEqual(queue['mode'], 'runs')
        self.assertEqual(queue['queued_at'], '2026-12-01T10:00:00+00:00')
        self.assertEqual(queue['updated_at'], '2026-12-01T10:05:00+00:00')
        self.assertEqual(queue['error'], 'Bearer [REDACTED] token=[REDACTED]')
        self.assertEqual(queue['provenance'][0]['source'], 'operations.db')
        self.assertEqual(queue['provenance'][0]['table'], 'operations')
        self.assertEqual(queue['provenance'][0]['key'], 'bot+run_id')

        route = result['stages']['route']
        self.assertEqual(route['status'], 'confirmed')
        self.assertTrue(route['available'])
        self.assertIsNone(route['reason'])
        self.assertEqual(route['requested'], {'provider': 'new', 'model': 'm1'})
        self.assertEqual(route['actual'], {'provider': 'new', 'model': 'm1'})
        self.assertEqual(route['model_lock'], 'strict')
        self.assertEqual(route['provenance'][0]['source'], 'operations.db')

        tools = result['stages']['tools']
        self.assertEqual(tools['status'], 'observed')
        self.assertTrue(tools['available'])
        self.assertIsNone(tools['reason'])
        self.assertEqual(tools['tool_count'], 4)
        self.assertEqual(tools['unique_tool_count'], 3)
        self.assertEqual([item['name'] for item in tools['tools']],
                         ['read_file', 'terminal', 'web_search'])
        terminal = tools['tools'][1]
        self.assertEqual(terminal, {
            'name': 'terminal', 'count': 2,
            'first_at': '2026-12-01T10:01:00+00:00',
            'last_at': '2026-12-01T10:04:00+00:00',
        })
        self.assertIn('session_id=sess-radar', tools['provenance'][0]['filter'])

        approvals = result['stages']['approvals']
        self.assertEqual(approvals['status'], 'observed')
        self.assertTrue(approvals['available'])
        self.assertIsNone(approvals['reason'])
        self.assertEqual(approvals['count'], 1)
        self.assertEqual(approvals['approvals'], [{
            'ts': '2026-12-01T10:02:30+00:00',
            'action': 'approve_bot_run',
            'outcome': 'success',
            'error': 'Bearer [REDACTED]',
        }])
        self.assertIn('action=approve_bot_run', approvals['provenance'][0]['filter'])

        retries = result['stages']['retries']
        self.assertEqual(retries['status'], 'delivered')
        self.assertTrue(retries['available'])
        self.assertIsNone(retries['reason'])
        self.assertEqual(retries['count'], 1)
        self.assertEqual(retries['retries'], retries['attempts'])
        self.assertEqual(retries['retries'][0], {
            'attempt_id': 'attempt-radar-1',
            'job_id': 'radar-job',
            'execution_id': 'run-radar-1',
            'destination': 'telegram:radar-dest',
            'status': 'delivered',
            'error': 'Bearer [REDACTED]',
            'created_at': '2026-12-01T10:04:20+00:00',
        })

        delivery = result['stages']['delivery']
        self.assertEqual(delivery['status'], 'delivered')
        self.assertEqual(delivery['effective_status'], 'delivered')
        self.assertEqual(delivery['final_status'], 'delivered')
        self.assertTrue(delivery['available'])
        self.assertIsNone(delivery['reason'])
        self.assertEqual(delivery['destination'], 'telegram:radar-dest')
        self.assertEqual(delivery['execution'], {
            'id': 'run-radar-1', 'job_id': 'radar-job', 'source': 'cron',
            'status': 'completed',
            'claimed_at': '2026-12-01T10:00:10+00:00',
            'started_at': '2026-12-01T10:00:11+00:00',
            'finished_at': '2026-12-01T10:04:15+00:00',
            'error': 'token=[REDACTED]',
            'delivery_outcome': 'delivered',
            'scheduled_instant': '2026-12-01T10:00:00+00:00',
            'progress_at': '2026-12-01T10:03:00+00:00',
        })
        self.assertEqual(delivery['delivery'], {
            'execution_id': 'run-radar-1', 'for_failure': False,
            'status': 'failed',
            'created_at': '2026-12-01T10:04:30+00:00',
            'finished_at': '2026-12-01T10:04:35+00:00',
            'error': 'token=[REDACTED]',
            'destination': 'telegram:radar-dest',
        })
        self.assertIsNone(delivery['tombstone'])
        self.assertEqual(delivery['original'], delivery['original_delivery'])
        self.assertEqual(delivery['original'], {
            'status': 'failed', 'error': 'token=[REDACTED]',
            'created_at': '2026-12-01T10:04:30+00:00',
            'finished_at': '2026-12-01T10:04:35+00:00',
            'for_failure': False,
            'tombstone': False, 'tombstone_status': None,
            'tombstone_finished_at': None,
        })
        self.assertEqual(delivery['retries'], retries['retries'])
        self.assertEqual(
            [item['table'] for item in delivery['provenance']],
            ['executions', 'deliveries', 'delivery_tombstones', 'delivery_retries'],
        )

        sources = {item['name']: item for item in result['sources']}
        self.assertEqual(
            [item['name'] for item in result['sources']],
            ['operations.db', 'state.db', 'audit.jsonl', 'delivery_retries.db',
             'cron executions.db', 'cron deliveries.db'],
        )
        for name, matched, kind in [
            ('operations.db', 1, 'hub-sqlite'),
            ('state.db', 4, 'profile-sqlite'),
            ('audit.jsonl', 1, 'hub-jsonl'),
            ('delivery_retries.db', 1, 'hub-sqlite'),
            ('cron executions.db', 1, 'profile-cron-sqlite'),
            ('cron deliveries.db', 1, 'profile-cron-sqlite'),
        ]:
            self.assertEqual(sources[name]['kind'], kind)
            self.assertTrue(sources[name]['present'])
            self.assertEqual(sources[name]['matched'], matched)
            self.assertFalse(sources[name]['unavailable'])
            self.assertIsNone(sources[name]['reason'])

        events = result['events']
        self.assertEqual(len(events), 15)
        counts = {}
        for event in events:
            counts[event['stage']] = counts.get(event['stage'], 0) + 1
            self.assertEqual(set(event), {'at', 'stage', 'status', 'summary', 'provenance'})
            self.assertIsInstance(event['provenance'], dict)
            self.assertIn('source', event['provenance'])
            self.assertIn('table', event['provenance'])
            self.assertLessEqual(len(event['summary']), 300)
            self.assertLessEqual(len(event['status']), 100)
        self.assertEqual(counts, {
            'queue': 2, 'route': 1, 'tools': 3, 'approvals': 1,
            'retries': 1, 'delivery': 7,
        })
        epochs = [w.epoch(event['at']) for event in events]
        self.assertTrue(all(value is not None for value in epochs))
        self.assertEqual(epochs, sorted(epochs))
        self.assertIn('Tool observed: terminal (count 2)',
                      [event['summary'] for event in events])
        self.assertIn('Route confirmed: provider=new, model=m1',
                      [event['summary'] for event in events])
        self.assertIn('Delivery retry attempt-radar-1 status delivered',
                      [event['summary'] for event in events])
        self.assertIn('Approval receipt recorded: success',
                      [event['summary'] for event in events])

        serialized = json.dumps(result)
        for secret in (
            'RAW_PROMPT_SENTINEL_radar', 'RAW_PROMPT_RESULT', 'RAW_TRANSCRIPT_SENTINEL',
            'RAW_TOOL_RESULT_SENTINEL', 'sk-content-leak-radar', 'TOOL_RESULT_SENTINEL',
            'FILE_CONTENT_SENTINEL', 'RAW_TOOL_ARG_SENTINEL', 'token-arg-secret',
            'hidden_tool', 'other_session_tool', 'malformed-audit-secret',
            'ops-secret-radar', 'ops-token-secret', 'op-result-secret',
            'sk-op-answer-secret', 'audit-secret-radar', 'beta-approval-secret',
            'outside-window-secret', 'beta-destination-secret', 'beta-retry-secret',
            'other-exec-retry-secret', 'other-dest-secret', 'other-exec-secret',
            'exec-secret-radar', 'other-exec-retry-secret', 'delivery-secret-radar',
            'JOB_JSON_SENTINEL', 'job-secret', 'DELIVERY_CONTENT_SENTINEL',
            'sk-saved-secret-radar', 'OTHER_JOB_JSON_SENTINEL',
            'OTHER_DELIVERY_CONTENT_SENTINEL', 'other-delivery-dest-secret',
            'PAYLOAD_HASH_SENTINEL',
        ):
            self.assertNotIn(secret, serialized, secret)

    # ------------------------------------------------------------------
    # 2. Missing stages / unknown / delivery resolution edges
    # ------------------------------------------------------------------
    def test_operations_only_unknown_stages_provenance_and_missing_list(self):
        self.write_operations([self.ops(
            request_id='req-only', run_id='run-only-1', session_id='sess-none',
            status='running', requested_provider='new', requested_model='m1',
            actual_provider=None, actual_model=None, model_lock=None, error='',
            created_at='2026-12-01T10:00:00+00:00',
            updated_at='2026-12-01T10:01:00+00:00',
        )])
        result = b.get_bot_run_timeline('alpha', 'run-only-1')

        self.assertTrue(result['found'])
        self.assertEqual(result['stages']['queue']['status'], 'running')
        self.assertTrue(result['stages']['queue']['available'])
        route = result['stages']['route']
        self.assertEqual((route['status'], route['available']),
                         ('unknown', False))
        self.assertEqual(route['reason'],
                         'Actual provider/model not recorded in operations.db')
        self.assertEqual(route['requested'], {'provider': 'new', 'model': 'm1'})
        self.assertEqual(route['actual'], {'provider': None, 'model': None})
        self.assertIsNone(route['model_lock'])

        tools = result['stages']['tools']
        self.assertEqual(tools['status'], 'unknown')
        self.assertFalse(tools['available'])
        self.assertEqual(tools['reason'], 'No tool-name evidence for this run')
        self.assertEqual(tools['tools'], [])
        self.assertEqual(tools['provenance'][0]['source'], 'state.db')

        approvals = result['stages']['approvals']
        self.assertEqual(approvals['status'], 'unknown')
        self.assertFalse(approvals['available'])
        self.assertEqual(approvals['reason'], 'Audit store is unavailable or untrusted')
        self.assertEqual(approvals['provenance'][0]['source'], 'audit.jsonl')

        retries = result['stages']['retries']
        self.assertEqual(retries['status'], 'unknown')
        self.assertFalse(retries['available'])
        self.assertEqual(retries['reason'], 'No retry or delivery evidence for this run')
        self.assertEqual(retries['provenance'][0]['source'], 'delivery_retries.db')

        delivery = result['stages']['delivery']
        self.assertEqual(delivery['status'], 'unknown')
        self.assertFalse(delivery['available'])
        self.assertEqual(delivery['reason'],
                         'No execution or delivery evidence for this run')
        self.assertEqual(delivery['effective_status'], 'unknown')
        self.assertEqual(len(delivery['provenance']), 4)

        for name in ('route', 'tools', 'approvals', 'retries', 'delivery'):
            stage = result['stages'][name]
            self.assertTrue(stage['provenance'], name)
            for entry in stage['provenance']:
                self.assertIn('source', entry)
                self.assertIn('table', entry)
                self.assertIn('key', entry)
        self.assertEqual(result['missing_stages'],
                         ['approvals', 'delivery', 'retries', 'route', 'tools'])

        sources = {item['name']: item for item in result['sources']}
        self.assertEqual(sources['operations.db']['matched'], 1)
        self.assertFalse(sources['operations.db']['unavailable'])
        self.assertIsNone(sources['operations.db']['reason'])
        for name in ('state.db', 'audit.jsonl', 'delivery_retries.db',
                     'cron executions.db', 'cron deliveries.db'):
            self.assertEqual(sources[name]['matched'], 0)
            self.assertTrue(sources[name]['unavailable'])
            self.assertTrue(sources[name]['reason'])

    def test_no_matching_evidence_anywhere_found_false_all_unknown(self):
        result = b.get_bot_run_timeline('beta', 'run-none-1')
        self.assertFalse(result['found'])
        self.assertEqual(result['events'], [])
        self.assertEqual(result['missing_stages'], [
            'approvals', 'delivery', 'queue', 'retries', 'route', 'tools',
        ])
        for stage in result['stages'].values():
            self.assertEqual(stage['status'], 'unknown')
            self.assertFalse(stage['available'])
            self.assertTrue(stage['reason'])
            self.assertTrue(stage['provenance'])
        for source in result['sources']:
            self.assertEqual(source['matched'], 0)
            self.assertFalse(source['present'])
            self.assertTrue(source['unavailable'])
        self.assertFalse(b.BASE.exists())

    def test_no_timestamp_window_approvals_unknown_with_audit_present(self):
        self.write_operations([self.ops(
            request_id='req-nowin', run_id='run-nowin-1', session_id='sess-nowin',
            created_at=None, updated_at=None,
        )])
        self.write_audit([
            dict(ts='2026-12-01T10:02:30+00:00', bot='alpha',
                 action='approve_bot_run', outcome='success',
                 error='token=nowindow-secret'),
        ])
        result = b.get_bot_run_timeline('alpha', 'run-nowin-1')
        self.assertTrue(result['found'])
        self.assertEqual(len(result['events']), 1)
        self.assertEqual(result['events'][0]['stage'], 'route')
        self.assertIsNone(result['events'][0]['at'])
        approvals = result['stages']['approvals']
        self.assertEqual(approvals['status'], 'unknown')
        self.assertFalse(approvals['available'])
        self.assertEqual(approvals['reason'],
                         'No timestamp window for approval matching')
        self.assertEqual(approvals['count'], 0)
        source = {item['name']: item for item in result['sources']}['audit.jsonl']
        self.assertTrue(source['present'])
        self.assertFalse(source['unavailable'])
        self.assertEqual(source['matched'], 0)
        self.assertIn('approvals', result['missing_stages'])

    def test_execution_without_delivery_receipt_is_unverified(self):
        self.write_executions(self.home, [
            dict(id='run-verify-1', job_id='job-v', source='cron',
                 status='completed', claimed_at='2026-12-01T10:00:00+00:00',
                 started_at='2026-12-01T10:00:05+00:00',
                 finished_at='2026-12-01T10:01:00+00:00'),
        ])
        result = b.get_bot_run_timeline('alpha', 'run-verify-1')
        self.assertTrue(result['found'])
        delivery = result['stages']['delivery']
        self.assertEqual(delivery['status'], 'unverified')
        self.assertEqual(delivery['effective_status'], 'unverified')
        self.assertEqual(delivery['final_status'], 'unverified')
        self.assertTrue(delivery['available'])
        self.assertIsNone(delivery['reason'])
        self.assertEqual(delivery['execution']['id'], 'run-verify-1')
        self.assertIsNone(delivery['delivery'])
        self.assertIsNone(delivery['original'])
        self.assertIsNone(delivery['tombstone'])
        self.assertIsNone(delivery['destination'])
        self.assertEqual(result['stages']['retries']['status'], 'none')
        self.assertTrue(result['stages']['retries']['available'])
        self.assertNotIn('delivery', result['missing_stages'])
        self.assertNotIn('retries', result['missing_stages'])
        source = {item['name']: item for item in result['sources']}['cron executions.db']
        self.assertEqual(source['matched'], 1)

    def test_tombstone_delivered_resolution_with_and_without_delivery_row(self):
        self.write_deliveries(
            self.home,
            deliveries=[
                dict(execution_id='run-tomb-1', for_failure=1, status='failed',
                     created_at='2026-12-01T10:04:00+00:00',
                     finished_at='2026-12-01T10:04:30+00:00',
                     error='token=original-delivery-secret',
                     destination='telegram:tomb-dest',
                     job_json='{"prompt":"tomb-job-secret"}',
                     content='TOMB_DELIVERY_CONTENT_SECRET'),
            ],
            tombstones=[
                dict(execution_id='run-tomb-1', terminal_status='delivered',
                     finished_at='2026-12-01T10:06:00+00:00'),
                dict(execution_id='run-tomb-only', terminal_status='delivered',
                     finished_at='2026-12-01T10:07:00+00:00'),
            ],
        )
        result = b.get_bot_run_timeline('alpha', 'run-tomb-1')
        self.assertTrue(result['found'])
        delivery = result['stages']['delivery']
        self.assertEqual(delivery['status'], 'delivered')
        self.assertEqual(delivery['tombstone'], {
            'execution_id': 'run-tomb-1', 'terminal_status': 'delivered',
            'finished_at': '2026-12-01T10:06:00+00:00',
        })
        self.assertEqual(delivery['delivery']['status'], 'failed')
        self.assertEqual(delivery['original']['status'], 'delivered')
        self.assertTrue(delivery['original']['tombstone'])
        self.assertEqual(delivery['original']['tombstone_status'], 'delivered')
        self.assertEqual(delivery['original']['tombstone_finished_at'],
                         '2026-12-01T10:06:00+00:00')
        self.assertEqual(delivery['original']['finished_at'],
                         '2026-12-01T10:06:00+00:00')
        self.assertEqual(delivery['original']['error'], 'token=[REDACTED]')
        self.assertEqual(delivery['original']['for_failure'], True)
        self.assertEqual(delivery['destination'], 'telegram:tomb-dest')
        serialized = json.dumps(result)
        for secret in ('original-delivery-secret', 'tomb-job-secret',
                       'TOMB_DELIVERY_CONTENT_SECRET'):
            self.assertNotIn(secret, serialized)
        self.assertIn('Delivery tombstone recorded with status delivered',
                      [event['summary'] for event in result['events']])

        only = b.get_bot_run_timeline('alpha', 'run-tomb-only')
        self.assertTrue(only['found'])
        only_delivery = only['stages']['delivery']
        self.assertEqual(only_delivery['status'], 'delivered')
        self.assertIsNone(only_delivery['delivery'])
        self.assertEqual(only_delivery['tombstone']['terminal_status'], 'delivered')
        self.assertEqual(only_delivery['original']['status'], 'delivered')
        self.assertIsNone(only_delivery['original']['created_at'])
        self.assertEqual(only_delivery['original']['finished_at'],
                         '2026-12-01T10:07:00+00:00')
        self.assertEqual(only_delivery['original']['error'], '')
        self.assertIsNone(only_delivery['destination'])
        self.assertEqual(len(only['events']), 1)

    def test_retry_latest_delivered_overrides_failed_original(self):
        self.write_deliveries(self.home, deliveries=[
            dict(execution_id='run-retry-1', for_failure=0, status='failed',
                 created_at='2026-12-01T10:04:00+00:00',
                 finished_at='2026-12-01T10:04:30+00:00',
                 error='token=orig-fail-secret',
                 destination='telegram:retry-dest', job_json='{}', content='secret'),
        ])
        self.write_retries([
            dict(attempt_id='attempt-1', bot='alpha', job_id='job-r',
                 execution_id='run-retry-1', destination='telegram:retry-dest',
                 status='failed', error='token=retry-first-secret',
                 created_at='2026-12-01T10:04:40+00:00'),
            dict(attempt_id='attempt-2', bot='alpha', job_id='job-r',
                 execution_id='run-retry-1', destination='telegram:retry-dest',
                 status='delivered', error='token=retry-second-secret',
                 created_at='2026-12-01T10:05:10+00:00'),
        ])
        result = b.get_bot_run_timeline('alpha', 'run-retry-1')
        retries = result['stages']['retries']
        self.assertEqual(retries['status'], 'delivered')
        self.assertEqual(retries['count'], 2)
        self.assertEqual([item['attempt_id'] for item in retries['retries']],
                         ['attempt-1', 'attempt-2'])
        delivery = result['stages']['delivery']
        self.assertEqual(delivery['status'], 'delivered')
        self.assertEqual(delivery['delivery']['status'], 'failed')
        self.assertEqual(delivery['original']['status'], 'failed')
        self.assertEqual(delivery['original']['error'], 'token=[REDACTED]')
        self.assertEqual([item['status'] for item in delivery['retries']],
                         ['failed', 'delivered'])
        serialized = json.dumps(result)
        for secret in ('orig-fail-secret', 'retry-first-secret',
                       'retry-second-secret'):
            self.assertNotIn(secret, serialized)

    def test_malformed_missing_and_unknown_delivery_states(self):
        # Malformed deliveries.db bytes degrade safely.
        path = self.home / 'cron' / 'deliveries.db'
        path.write_bytes(b'not a sqlite database token=malformed-delivery-secret')
        result = b.get_bot_run_timeline('alpha', 'run-malformed-delivery-1')
        self.assertFalse(result['found'])
        delivery = result['stages']['delivery']
        self.assertEqual(delivery['status'], 'unknown')
        self.assertIn('delivery', result['missing_stages'])
        source = {item['name']: item for item in result['sources']}['cron deliveries.db']
        self.assertTrue(source['present'])
        self.assertTrue(source['unavailable'])
        self.assertEqual(source['reason'],
                         'cron deliveries.db is unavailable or untrusted')
        self.assertNotIn('malformed-delivery-secret', json.dumps(result))

        # Missing deliveries/tombstone tables degrade safely.
        self._write_db(
            path, ['CREATE TABLE unrelated (x TEXT);'],
            [('unrelated', {'x': 'token=unrelated-secret'})],
        )
        result = b.get_bot_run_timeline('alpha', 'run-missing-tables-1')
        source = {item['name']: item for item in result['sources']}['cron deliveries.db']
        self.assertTrue(source['present'])
        self.assertTrue(source['unavailable'])
        self.assertEqual(source['reason'],
                         'cron deliveries.db is unavailable or untrusted')
        self.assertEqual(result['stages']['delivery']['status'], 'unknown')
        self.assertNotIn('unrelated-secret', json.dumps(result))

        # Unrecognized original delivery status is unknown and listed missing.
        self.write_deliveries(self.home, deliveries=[
            dict(execution_id='run-unknown-delivery-1', for_failure=0,
                 status='bogus-xyz', created_at='2026-12-01T10:04:00+00:00',
                 finished_at='2026-12-01T10:04:10+00:00',
                 error='token=unknown-delivery-secret',
                 destination='local', job_json='{}', content='secret'),
        ])
        result = b.get_bot_run_timeline('alpha', 'run-unknown-delivery-1')
        delivery = result['stages']['delivery']
        self.assertEqual(delivery['status'], 'unknown')
        self.assertEqual(delivery['reason'], 'Original delivery status is unknown')
        self.assertFalse(delivery['available'])
        self.assertEqual(delivery['original']['status'], 'unknown')
        self.assertIn('delivery', result['missing_stages'])

        # Latest unrecognized retry status makes retries/delivery unknown.
        self.write_retries([
            dict(attempt_id='attempt-weird', bot='alpha', job_id='job-u',
                 execution_id='run-retry-unknown-1', destination='local',
                 status='weird-status', error='token=retry-unknown-secret',
                 created_at='2026-12-01T10:04:20+00:00'),
        ])
        result = b.get_bot_run_timeline('alpha', 'run-retry-unknown-1')
        self.assertEqual(result['stages']['retries']['status'], 'unknown')
        self.assertEqual(result['stages']['retries']['reason'],
                         'Latest delivery retry status is unknown')
        self.assertEqual(result['stages']['delivery']['status'], 'unknown')
        self.assertEqual(result['stages']['delivery']['reason'],
                         'Latest delivery retry status is unknown')
        self.assertIn('retries', result['missing_stages'])
        self.assertIn('delivery', result['missing_stages'])

        # Retry 'delivering' normalizes to pending and resolves delivery.
        self.write_retries([
            dict(attempt_id='attempt-delivering', bot='alpha', job_id='job-p',
                 execution_id='run-retry-pending-1', destination='local',
                 status='delivering', error='',
                 created_at='2026-12-01T10:04:20+00:00'),
        ])
        result = b.get_bot_run_timeline('alpha', 'run-retry-pending-1')
        self.assertEqual(result['stages']['retries']['status'], 'pending')
        self.assertEqual(result['stages']['delivery']['status'], 'pending')
        self.assertTrue(result['stages']['delivery']['available'])

        # Delivery row for another execution id is excluded.
        self.write_deliveries(self.home, deliveries=[
            dict(execution_id='run-different-1', for_failure=0, status='failed',
                 created_at='2026-12-01T10:04:00+00:00', finished_at=None,
                 error='token=wrong-execution-secret', destination='local',
                 job_json='{}', content='secret'),
        ])
        result = b.get_bot_run_timeline('alpha', 'run-wrong-execution-1')
        self.assertFalse(result['found'])
        self.assertEqual(result['stages']['delivery']['status'], 'unknown')
        self.assertNotIn('wrong-execution-secret', json.dumps(result))

    # ------------------------------------------------------------------
    # 3. Policy and scope enforcement
    # ------------------------------------------------------------------
    def test_policy_denies_disallowed_bot_and_tier_without_disclosure(self):
        self.write_operations([self.ops(
            bot='beta', request_id='req-beta', run_id='run-beta-secret',
            session_id='sess-beta', result='BETA_RESULT_SENTINEL',
            error='token=beta-op-secret',
        )])
        self.write_audit([
            dict(ts='2026-12-01T10:01:00+00:00', bot='beta',
                 action='approve_bot_run', outcome='success',
                 error='token=beta-audit-secret'),
        ])
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read', 'operate', 'admin'])
        before = self.snapshot(self.root)
        with self.assertRaisesRegex(b.BridgeError,
                                    'Policy denies access to this bot') as caught:
            b.get_bot_run_timeline('beta', 'run-beta-secret')
        message = str(caught.exception)
        for secret in ('BETA_RESULT_SENTINEL', 'beta-op-secret',
                       'beta-audit-secret', 'run-beta-secret'):
            self.assertNotIn(secret, message)
        self.assertEqual(before, self.snapshot(self.root))
        self.assertEqual(len((b.BASE / 'audit.jsonl').read_text().splitlines()), 1)

        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'])
        with self.assertRaisesRegex(b.BridgeError,
                                    'Policy denies the requested tier: read') as caught:
            b.get_bot_run_timeline('alpha', 'run-radar-1')
        self.assertNotIn('beta-op-secret', str(caught.exception))

    def test_invalid_policy_fails_closed(self):
        self.write_operations([self.ops(error='token=policy-secret-should-not-leak')])
        b.BASE.mkdir(parents=True, exist_ok=True)
        for bad in (
            '{}',
            '{not valid json',
            json.dumps({'allowed_bots': ['alpha'], 'allowed_tiers': ['root']}),
            json.dumps({'allowed_bots': ['../evil']}),
            json.dumps({'allowed_bots': ['alpha'], 'allowed_tiers': ['read'],
                        'bots': {'alpha': {'allowed_tiers': ['bogus']}}}),
        ):
            (b.BASE / 'policy.json').write_text(bad)
            with self.subTest(policy=bad):
                with self.assertRaisesRegex(b.BridgeError,
                                            'Invalid policy') as caught:
                    b.get_bot_run_timeline('alpha', 'run-radar-1')
                self.assertNotIn('policy-secret-should-not-leak',
                                 str(caught.exception))

    def test_policy_active_and_per_bot_read_tier(self):
        self.write_operations([self.ops(run_id='run-policy-1',
                                        request_id='req-policy')])
        result = b.get_bot_run_timeline('alpha', 'run-policy-1')
        self.assertFalse(result['policy_active'])
        self.assertFalse(result['bot_scope']['policy_active'])

        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        result = b.get_bot_run_timeline('alpha', 'run-policy-1')
        self.assertTrue(result['policy_active'])
        self.assertTrue(result['bot_scope']['policy_active'])
        self.assertTrue(result['found'])

        self.policy(
            allowed_bots=['alpha', 'beta'],
            allowed_tiers={'alpha': ['read'], 'beta': ['operate']},
        )
        self.assertTrue(b.get_bot_run_timeline('alpha', 'run-policy-1')['policy_active'])
        with self.assertRaisesRegex(b.BridgeError,
                                    'Policy denies the requested tier: read'):
            b.get_bot_run_timeline('beta', 'run-policy-1')

        self.policy(
            allowed_bots=['alpha', 'beta'],
            allowed_tiers=['operate'],
            bots={'alpha': {'allowed_tiers': ['read']}},
        )
        self.assertTrue(b.get_bot_run_timeline('alpha', 'run-policy-1')['found'])
        with self.assertRaisesRegex(b.BridgeError,
                                    'Policy denies the requested tier: read'):
            b.get_bot_run_timeline('beta', 'run-policy-1')

    # ------------------------------------------------------------------
    # 4. Invalid inputs and MCP catalog
    # ------------------------------------------------------------------
    def test_invalid_run_ids_and_bot_names_rejected(self):
        for run_id in (
            None, 42, 3.14, '', '   ', '\n\t', '../escape', 'a/b',
            'run with space', 'run\nid', '-leading', '.leading',
            'run?query', 'run\\id', 'a' * 129,
        ):
            with self.subTest(run_id=run_id):
                with self.assertRaisesRegex(b.BridgeError, 'Invalid run ID'):
                    b.get_bot_run_timeline('alpha', run_id)

        maximal = b.get_bot_run_timeline('alpha', 'a' * 128)
        self.assertFalse(maximal['found'])
        self.assertEqual(maximal['run_id'], 'a' * 128)
        unusual = b.get_bot_run_timeline('alpha', 'Run-2026.12:01_ok')
        self.assertFalse(unusual['found'])

        for bot in ('', '   ', 'bad name', 'bad/name', '../alpha',
                    'bad.name', '-alpha', 'a' * 65):
            with self.subTest(bot=bot):
                with self.assertRaisesRegex(b.BridgeError, 'Invalid bot name'):
                    b.get_bot_run_timeline(bot, 'run-1')
        for bot in (None, 42):
            with self.assertRaisesRegex(b.BridgeError, 'Bot name must be a string'):
                b.get_bot_run_timeline(bot, 'run-1')
        with self.assertRaisesRegex(b.BridgeError, 'not a bot'):
            b.get_bot_run_timeline('default', 'run-1')

        with self.assertRaisesRegex(b.BridgeError, 'profile not found'):
            b.get_bot_run_timeline('ghost', 'run-1')
        markerless = b.PROFILES / 'markerless'
        markerless.mkdir()
        with self.assertRaisesRegex(b.BridgeError, 'not a Hermes profile'):
            b.get_bot_run_timeline('markerless', 'run-1')
        linked = b.PROFILES / 'linked'
        linked.symlink_to(self.home, target_is_directory=True)
        with self.assertRaisesRegex(b.BridgeError, 'not a real directory'):
            b.get_bot_run_timeline('linked', 'run-1')

    def test_mcp_catalog_registration_and_input_schema(self):
        tools = {tool.name: tool for tool in asyncio.run(b.mcp.list_tools())}
        self.assertEqual(len(tools), 122)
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
        self.assertIn('get_bot_run_timeline', tools)
        self.assertIn('preview_bot_job_schedule', tools)
        self.assertIn('ingest_gateway_heartbeat_observation', tools)
        self.assertIn('get_external_heartbeat_status', tools)
        for name in ('add_kanban_dependency', 'remove_kanban_dependency', 'request_kanban_review',
                     'record_kanban_review_receipt', 'complete_kanban_card',
                     'get_kanban_card_review'):
            self.assertIn(name, tools)
        schema = tools['get_bot_run_timeline'].input_schema
        self.assertEqual(schema.get('type'), 'object')
        self.assertEqual(schema['properties']['bot']['type'], 'string')
        self.assertEqual(schema['properties']['run_id']['type'], 'string')
        self.assertIn('bot', schema.get('required', []))
        self.assertIn('run_id', schema.get('required', []))

    # ------------------------------------------------------------------
    # 5. Redaction, bounds, aggregation, timestamps, scoping edges
    # ------------------------------------------------------------------
    def test_untrusted_symlinks_and_malformed_stores_degrade_safely(self):
        external = self.root / 'external'
        external.mkdir()
        external_audit = external / 'audit.jsonl'
        external_audit.write_text(json.dumps({
            'ts': '2026-12-01T10:02:00+00:00', 'bot': 'alpha',
            'action': 'approve_bot_run', 'outcome': 'success',
            'error': 'token=external-audit-secret',
        }) + '\n')
        self._write_db(
            external / 'operations.db', [OPS_SCHEMA],
            [('operations', self.ops(
                request_id='req-sym', run_id='run-sym-1',
                error='token=external-op-secret',
                result='EXTERNAL_RESULT_SECRET',
            ))],
        )
        self._write_db(
            external / 'state.db', [MESSAGES_SCHEMA],
            [('messages', dict(
                session_id='sess-sym', role='tool', tool_name='external_tool',
                content='EXTERNAL_STATE_SECRET',
                timestamp='2026-12-01T10:02:00+00:00',
            ))],
        )
        self._write_db(
            external / 'retries.db', [RETRIES_SCHEMA],
            [('delivery_retries', dict(
                attempt_id='ext-attempt', bot='alpha', job_id='job',
                execution_id='run-sym-1', destination='external-dest-secret',
                status='delivered', error='token=external-retry-secret',
                created_at='2026-12-01T10:02:00+00:00',
            ))],
        )
        self._write_db(
            external / 'executions.db', [EXEC_SCHEMA],
            [('executions', dict(
                id='run-sym-1', job_id='job', status='completed',
                error='token=external-exec-secret',
                finished_at='2026-12-01T10:02:00+00:00',
            ))],
        )
        self._write_db(
            external / 'deliveries.db', [DELIVERIES_SCHEMA],
            [('deliveries', dict(
                execution_id='run-sym-1', status='failed',
                error='token=external-delivery-secret',
                destination='external-destination', created_at='2026-12-01T10:02:00+00:00',
            ))],
        )
        for name, target in [
            ('operations.db', external / 'operations.db'),
            ('state.db', external / 'state.db'),
            ('retrylink', external / 'retries.db'),
        ]:
            if name == 'retrylink':
                (b.BASE / 'delivery_retries.db').symlink_to(target)
            elif name == 'state.db':
                (self.home / name).symlink_to(target)
            else:
                b.BASE.mkdir(parents=True, exist_ok=True)
                (b.BASE / name).symlink_to(target)
        (self.home / 'cron' / 'executions.db').symlink_to(external / 'executions.db')
        (self.home / 'cron' / 'deliveries.db').symlink_to(external / 'deliveries.db')
        b.BASE.mkdir(parents=True, exist_ok=True)
        (b.BASE / 'audit.jsonl').symlink_to(external_audit)

        result = b.get_bot_run_timeline('alpha', 'run-sym-1')
        self.assertFalse(result['found'])
        for stage in result['stages'].values():
            self.assertEqual(stage['status'], 'unknown')
        sources = {item['name']: item for item in result['sources']}
        for name in ('operations.db', 'state.db', 'audit.jsonl',
                     'delivery_retries.db', 'cron executions.db',
                     'cron deliveries.db'):
            self.assertTrue(sources[name]['present'], name)
            self.assertTrue(sources[name]['unavailable'], name)
            self.assertEqual(sources[name]['matched'], 0, name)
            self.assertTrue(sources[name]['reason'], name)
        serialized = json.dumps(result)
        for secret in (
            'external-audit-secret', 'external-op-secret',
            'EXTERNAL_RESULT_SECRET', 'EXTERNAL_STATE_SECRET',
            'external-retry-secret', 'external-exec-secret',
            'external-delivery-secret', 'external-dest-secret',
            'external_tool', 'external-destination',
        ):
            self.assertNotIn(secret, serialized, secret)

        # Truncated/garbage local stores for another profile degrade safely too.
        gamma = self.profile('gamma')
        b.BASE.mkdir(parents=True, exist_ok=True)
        (b.BASE / 'operations.db').unlink()
        (b.BASE / 'delivery_retries.db').unlink()
        (b.BASE / 'audit.jsonl').unlink()
        (b.BASE / 'operations.db').write_bytes(b'SQLite format 3\x00' + b'truncated-secret')
        (b.BASE / 'delivery_retries.db').write_bytes(b'not-sqlite-secret')
        (b.BASE / 'audit.jsonl').write_text('{not json token=audit-truncated-secret\n')
        (gamma / 'state.db').write_bytes(b'SQLite format 3\x00short')
        (gamma / 'cron' / 'executions.db').write_bytes(b'garbage-exec-secret')
        (gamma / 'cron' / 'deliveries.db').write_bytes(b'garbage-delivery-secret')
        result = b.get_bot_run_timeline('gamma', 'run-bad-1')
        self.assertFalse(result['found'])
        for stage in result['stages'].values():
            self.assertEqual(stage['status'], 'unknown')
        serialized = json.dumps(result)
        for secret in ('truncated-secret', 'not-sqlite-secret',
                       'audit-truncated-secret', 'garbage-exec-secret',
                       'garbage-delivery-secret'):
            self.assertNotIn(secret, serialized, secret)

    def test_errors_redacted_long_values_bounded(self):
        long_tool = 'custom_tool_' + 'x' * 500
        self.write_operations([self.ops(
            run_id='run-redact-1', request_id='req-redact', session_id='sess-redact',
            status='failed',
            error='Bearer ops-bearer-secret token=ops-token-secret ' + 'E' * 500,
            result='sk-result-secret RAW_RESULT_SECRET',
        )])
        self.write_messages(self.home, [
            dict(session_id='sess-redact', role='tool', content='sk-state-secret',
                 tool_name=long_tool, timestamp='2026-12-01T10:01:00+00:00'),
        ])
        self.write_audit([
            dict(ts='2026-12-01T10:02:00+00:00', bot='alpha',
                 action='approve_bot_run', outcome='error',
                 error='sk-audit-secret-abcdef ' + 'A' * 500),
        ])
        self.write_executions(self.home, [
            dict(id='run-redact-1', job_id='radar-job', status='failed',
                 claimed_at='2026-12-01T10:00:00+00:00',
                 finished_at='2026-12-01T10:04:00+00:00',
                 error='token=exec-token-secret ' + 'X' * 500),
        ])
        self.write_deliveries(self.home, deliveries=[
            dict(execution_id='run-redact-1', for_failure=0, status='failed',
                 created_at='2026-12-01T10:04:10+00:00',
                 finished_at='2026-12-01T10:04:20+00:00',
                 error='Bearer delivery-bearer-secret ' + 'D' * 500,
                 destination='telegram:redact-dest',
                 job_json='{"prompt":"token=job-secret-123"}',
                 content='sk-saved-secret-123 SAVED_CONTENT_SECRET'),
        ])
        self.write_retries([
            dict(attempt_id='attempt-redact', bot='alpha', job_id='radar-job',
                 execution_id='run-redact-1', destination='telegram:redact-dest',
                 status='failed', error='sk-retry-secret-abcdef ' + 'R' * 500,
                 created_at='2026-12-01T10:04:30+00:00'),
        ])
        result = b.get_bot_run_timeline('alpha', 'run-redact-1')
        self.assertTrue(result['found'])
        queue_error = result['stages']['queue']['error']
        self.assertLessEqual(len(queue_error), 300)
        self.assertIn('[REDACTED]', queue_error)
        tool = result['stages']['tools']['tools'][0]
        self.assertEqual(len(tool['name']), 200)
        self.assertTrue(tool['name'].startswith('custom_tool_'))
        approval_error = result['stages']['approvals']['approvals'][0]['error']
        self.assertLessEqual(len(approval_error), 300)
        self.assertIn('[REDACTED]', approval_error)
        execution_error = result['stages']['delivery']['execution']['error']
        self.assertLessEqual(len(execution_error), 300)
        self.assertIn('[REDACTED]', execution_error)
        delivery_error = result['stages']['delivery']['delivery']['error']
        self.assertLessEqual(len(delivery_error), 300)
        self.assertIn('[REDACTED]', delivery_error)
        retry_error = result['stages']['retries']['retries'][0]['error']
        self.assertLessEqual(len(retry_error), 300)
        self.assertIn('[REDACTED]', retry_error)

        def all_strings(value):
            if isinstance(value, dict):
                for item in value.values():
                    yield from all_strings(item)
            elif isinstance(value, list):
                for item in value:
                    yield from all_strings(item)
            elif isinstance(value, str):
                yield value

        self.assertTrue(all(len(text) <= 1000 for text in all_strings(result)))
        serialized = json.dumps(result)
        for secret in (
            'ops-bearer-secret', 'ops-token-secret', 'sk-result-secret',
            'RAW_RESULT_SECRET', 'sk-state-secret', 'sk-audit-secret-abcdef',
            'exec-token-secret', 'delivery-bearer-secret', 'job-secret-123',
            'sk-saved-secret-123', 'SAVED_CONTENT_SECRET', 'sk-retry-secret-abcdef',
        ):
            self.assertNotIn(secret, serialized, secret)

    def test_duplicate_tool_grouping_and_assistant_tool_calls_fallback(self):
        self.write_operations([self.ops(
            run_id='run-tools-1', request_id='req-tools',
            session_id='sess-tools',
            created_at='2026-12-01T10:00:00+00:00',
            updated_at='2026-12-01T10:06:00+00:00',
        )])
        self.write_messages(self.home, [
            dict(session_id='sess-tools', role='tool', tool_name='web_search',
                 content='c1', timestamp='2026-12-01T10:05:00+00:00'),
            dict(session_id='sess-tools', role='tool', tool_name='web_search',
                 content='c2', timestamp='2026-12-01T10:01:00+00:00'),
            dict(session_id='sess-tools', role='tool', tool_name='web_search',
                 content='c3', timestamp='2026-12-01T10:03:00+00:00'),
            dict(session_id='sess-tools', role='tool', tool_name='terminal',
                 content='c4', timestamp='2026-12-01T10:02:00+00:00'),
            dict(session_id='sess-tools', role='tool', tool_name='terminal',
                 content='c5', timestamp='2026-12-01T10:02:00+00:00'),
            dict(session_id='wrong-session', role='tool', tool_name='wrong_tool',
                 content='c6', timestamp='2026-12-01T10:00:00+00:00'),
            dict(session_id='sess-tools', role='tool', tool_name='   ',
                 content='c7', timestamp='2026-12-01T10:00:00+00:00'),
            dict(session_id='sess-tools', role='assistant', tool_name='ignored_tool',
                 content='c8', timestamp='2026-12-01T10:00:00+00:00'),
        ])
        result = b.get_bot_run_timeline('alpha', 'run-tools-1')
        tools = result['stages']['tools']
        self.assertEqual([item['name'] for item in tools['tools']],
                         ['terminal', 'web_search'])
        self.assertEqual(tools['tools'][0]['count'], 2)
        self.assertEqual(tools['tools'][0]['first_at'], '2026-12-01T10:02:00+00:00')
        self.assertEqual(tools['tools'][0]['last_at'], '2026-12-01T10:02:00+00:00')
        self.assertEqual(tools['tools'][1]['count'], 3)
        self.assertEqual(tools['tools'][1]['first_at'], '2026-12-01T10:01:00+00:00')
        self.assertEqual(tools['tools'][1]['last_at'], '2026-12-01T10:05:00+00:00')
        self.assertNotIn('wrong_tool', json.dumps(result))
        self.assertNotIn('ignored_tool', json.dumps(result))

        # Assistant tool_calls are used only when no role='tool' names exist.
        calls_home = self.profile('calls')
        self.write_operations([self.ops(
            bot='calls', run_id='run-calls-1', request_id='req-calls',
            session_id='sess-calls',
        )])
        self.write_messages(calls_home, [
            dict(session_id='sess-calls', role='assistant',
                 tool_calls=json.dumps({'tool_calls': [
                     {'function': {'name': 'alpha_tool', 'arguments':
                                   json.dumps({'password': 'RAW_ARG_SENTINEL'})}},
                     {'name': 'beta_tool'},
                 ]}),
                 content='SECRET_ASSISTANT_CONTENT',
                 timestamp='2026-12-01T10:02:00+00:00'),
            dict(session_id='sess-calls', role='assistant',
                 tool_calls=json.dumps({'tool_calls': [{'tool': 'alpha_tool'}]}),
                 timestamp='2026-12-01T10:01:00+00:00'),
            dict(session_id='sess-calls', role='assistant',
                 tool_calls='{not valid json token=bad-tool-json',
                 timestamp='2026-12-01T10:03:00+00:00'),
            dict(session_id='sess-calls', role='assistant',
                 tool_calls=json.dumps({'not_tool_calls': []}),
                 timestamp='2026-12-01T10:04:00+00:00'),
            dict(session_id='sess-calls', role='assistant',
                 tool_calls=json.dumps(['not-a-dict']),
                 timestamp='2026-12-01T10:05:00+00:00'),
        ])
        result = b.get_bot_run_timeline('calls', 'run-calls-1')
        tools = result['stages']['tools']['tools']
        self.assertEqual(tools, [
            {'name': 'alpha_tool', 'count': 2,
             'first_at': '2026-12-01T10:01:00+00:00',
             'last_at': '2026-12-01T10:02:00+00:00'},
            {'name': 'beta_tool', 'count': 1,
             'first_at': '2026-12-01T10:02:00+00:00',
             'last_at': '2026-12-01T10:02:00+00:00'},
        ])
        serialized = json.dumps(result)
        for secret in ('RAW_ARG_SENTINEL', 'SECRET_ASSISTANT_CONTENT',
                       'bad-tool-json'):
            self.assertNotIn(secret, serialized)

    def test_iso_future_and_malformed_timestamps_deterministic(self):
        self.write_operations([self.ops(
            run_id='run-time-1', request_id='req-time', session_id='sess-time',
            created_at='2026-12-01T10:00:00Z', updated_at='2026-12-01T10:05:00Z',
        )])
        self.write_messages(self.home, [
            dict(session_id='sess-time', role='tool', tool_name='terminal',
                 content='a', timestamp='not-a-timestamp'),
            dict(session_id='sess-time', role='tool', tool_name='web_search',
                 content='b', timestamp='2999-01-01T00:00:00Z'),
            dict(session_id='sess-time', role='tool', tool_name='read_file',
                 content='c', timestamp='1700000000'),
        ])
        self.write_audit([
            dict(ts='2026-12-01T10:02:00Z', bot='alpha',
                 action='approve_bot_run', outcome='success', error=''),
            dict(ts='2999-01-02T00:00:00Z', bot='alpha',
                 action='approve_bot_run', outcome='denied',
                 error='token=future-outside-secret'),
        ])
        first = b.get_bot_run_timeline('alpha', 'run-time-1')
        second = b.get_bot_run_timeline('alpha', 'run-time-1')
        first.pop('observed_at')
        second.pop('observed_at')
        self.assertEqual(first, second)
        self.assertEqual(first['stages']['approvals']['count'], 1)
        self.assertEqual(first['stages']['approvals']['approvals'][0]['ts'],
                         '2026-12-01T10:02:00Z')
        tool_map = {item['name']: item for item in first['stages']['tools']['tools']}
        self.assertEqual(tool_map['terminal']['first_at'], 'not-a-timestamp')
        self.assertEqual(tool_map['terminal']['last_at'], 'not-a-timestamp')
        self.assertEqual(tool_map['read_file']['first_at'], '1700000000')
        self.assertEqual(tool_map['web_search']['last_at'], '2999-01-01T00:00:00Z')
        events = first['events']
        self.assertEqual(events[-1]['at'], 'not-a-timestamp')
        self.assertIsNone(w.epoch(events[-1]['at']))
        valid = [w.epoch(event['at']) for event in events[:-1]]
        self.assertTrue(all(value is not None for value in valid))
        self.assertEqual(valid, sorted(valid))
        self.assertNotIn('future-outside-secret', json.dumps(first))

        # Malformed operations timestamps give no window and stay deterministic.
        self.write_operations([self.ops(
            run_id='run-bad-time-1', request_id='req-bad-time',
            session_id='sess-bad-time',
            created_at='garbage-created', updated_at='garbage-updated',
        )])
        self.write_audit([
            dict(ts='2026-12-01T10:02:00+00:00', bot='alpha',
                 action='approve_bot_run', outcome='success', error=''),
        ])
        first = b.get_bot_run_timeline('alpha', 'run-bad-time-1')
        second = b.get_bot_run_timeline('alpha', 'run-bad-time-1')
        first.pop('observed_at')
        second.pop('observed_at')
        self.assertEqual(first, second)
        self.assertEqual(first['stages']['approvals']['status'], 'unknown')
        self.assertEqual(first['stages']['approvals']['reason'],
                         'No timestamp window for approval matching')
        self.assertEqual([event['at'] for event in first['events']],
                         ['garbage-created', 'garbage-updated', 'garbage-updated'])
        self.assertEqual([event['stage'] for event in first['events']],
                         ['queue', 'queue', 'route'])

    def test_wrong_bot_rows_excluded(self):
        self.write_operations([
            self.ops(
                bot='beta', request_id='req-beta', run_id='run-alpha-shared',
                session_id='sess-alpha-shared', result='BETA_RESULT_SENTINEL',
                error='token=beta-shared-secret',
            ),
            self.ops(
                bot='alpha', request_id='req-alpha', run_id='run-alpha-shared',
                session_id='sess-alpha-shared', result='ALPHA_RESULT_SENTINEL',
                error='token=alpha-shared-secret',
            ),
        ])
        self.write_audit([
            dict(ts='2026-12-01T10:02:00+00:00', bot='beta',
                 action='approve_bot_run', outcome='success',
                 error='token=beta-shared-audit-secret'),
            dict(ts='2026-12-01T10:02:10+00:00', bot='alpha',
                 action='approve_other', outcome='success', error=''),
        ])
        self.write_retries([
            dict(attempt_id='attempt-alpha', bot='alpha', job_id='job-a',
                 execution_id='run-alpha-shared', destination='telegram:alpha',
                 status='delivered', error='token=alpha-retry-secret',
                 created_at='2026-12-01T10:03:00+00:00'),
            dict(attempt_id='attempt-beta', bot='beta', job_id='job-b',
                 execution_id='run-alpha-shared', destination='beta-only-dest',
                 status='failed', error='token=beta-only-retry-secret',
                 created_at='2026-12-01T10:03:05+00:00'),
        ])
        result = b.get_bot_run_timeline('alpha', 'run-alpha-shared')
        self.assertTrue(result['found'])
        self.assertEqual(result['stages']['queue']['request_id'], 'req-alpha')
        self.assertEqual(result['stages']['queue']['error'], 'token=[REDACTED]')
        self.assertEqual(result['stages']['approvals']['count'], 0)
        self.assertEqual(result['stages']['approvals']['status'], 'none')
        self.assertEqual(result['stages']['retries']['count'], 1)
        self.assertEqual(result['stages']['retries']['retries'][0]['attempt_id'],
                         'attempt-alpha')
        sources = {item['name']: item for item in result['sources']}
        self.assertEqual(sources['operations.db']['matched'], 1)
        serialized = json.dumps(result)
        for secret in (
            'BETA_RESULT_SENTINEL', 'beta-shared-secret',
            'beta-shared-audit-secret', 'beta-only-dest',
            'beta-only-retry-secret', 'ALPHA_RESULT_SENTINEL',
            'alpha-shared-secret', 'alpha-retry-secret',
        ):
            self.assertNotIn(secret, serialized, secret)

        # A beta-only dispatch row is not matching evidence for alpha.
        self.write_operations([self.ops(
            bot='beta', request_id='req-beta-only', run_id='run-beta-only',
            result='BETA_ONLY_RESULT_SENTINEL', error='token=beta-only-op-secret',
        )])
        result = b.get_bot_run_timeline('alpha', 'run-beta-only')
        self.assertFalse(result['found'])
        self.assertEqual(result['stages']['queue']['status'], 'unknown')
        self.assertEqual(result['stages']['queue']['reason'],
                         'No dispatch record in operations.db')
        serialized = json.dumps(result)
        self.assertNotIn('BETA_ONLY_RESULT_SENTINEL', serialized)
        self.assertNotIn('beta-only-op-secret', serialized)

    # ------------------------------------------------------------------
    # 6. Read-only invariant
    # ------------------------------------------------------------------
    def test_read_only_invariant_no_network_probe_or_audit_write(self):
        self.seed_radar()
        before = self.snapshot(self.root)
        audit_before = (b.BASE / 'audit.jsonl').read_bytes()
        with (
            mock.patch.object(b, '_api', side_effect=AssertionError('live API call')),
            mock.patch.object(b.httpx, 'AsyncClient',
                              side_effect=AssertionError('network client')),
            mock.patch.object(b, '_run_hermes',
                              side_effect=AssertionError('hermes subprocess')),
            mock.patch.object(b, '_provision_key',
                              side_effect=AssertionError('key provisioning')),
            mock.patch.object(b.subprocess, 'run',
                              side_effect=AssertionError('subprocess call')),
            mock.patch.object(w, 'record_audit',
                              side_effect=AssertionError('audit write')),
        ):
            result = b.get_bot_run_timeline('alpha', 'run-radar-1')
        self.assertTrue(result['found'])
        self.assertEqual(before, self.snapshot(self.root))
        self.assertEqual(audit_before, (b.BASE / 'audit.jsonl').read_bytes())
        for suffix in ('-wal', '-shm'):
            self.assertFalse((self.home / ('state.db' + suffix)).exists())

    def test_read_missing_run_does_not_create_base_or_audit(self):
        before = self.snapshot(self.root)
        self.assertFalse(b.BASE.exists())
        with (
            mock.patch.object(b, '_api', side_effect=AssertionError('live API call')),
            mock.patch.object(b.httpx, 'AsyncClient',
                              side_effect=AssertionError('network client')),
            mock.patch.object(w, 'record_audit',
                              side_effect=AssertionError('audit write')),
        ):
            result = b.get_bot_run_timeline('beta', 'run-none-1')
        self.assertFalse(result['found'])
        self.assertFalse(b.BASE.exists())
        self.assertEqual(before, self.snapshot(self.root))


    def test_oversized_inputs_rows_and_audit_bounded_and_redacted(self):
        self.write_operations([self.ops(
            run_id='run-oversize-1', request_id='req-oversize',
            session_id='sess-oversize', status='failed',
            error='token=huge-ops-secret ' + 'O' * 200000,
            created_at='2026-12-01T10:00:00+00:00',
            updated_at='2026-12-01T12:00:00+00:00',
        )])
        retries = []
        for i in range(150):
            retries.append(dict(
                attempt_id='attempt-%03d' % i, bot='alpha', job_id='job-many',
                execution_id='run-oversize-1', destination='telegram:many-dest',
                status='delivered' if i == 149 else 'failed',
                error='token=many-retry-secret-%03d' % i,
                created_at='2026-12-01T10:%02d:%02d+00:00' % (i // 60, i % 60),
            ))
        self.write_retries(retries)
        audit_lines = []
        for i in range(150):
            audit_lines.append(dict(
                ts='2026-12-01T10:%02d:%02d+00:00' % (i // 60, i % 60),
                bot='alpha', action='approve_bot_run', outcome='success',
                error='token=many-approval-secret-%03d' % i,
            ))
        # A single oversized audit line is skipped without exposing its payload.
        audit_lines.append(dict(
            ts='2026-12-01T10:30:00+00:00', bot='alpha',
            action='approve_bot_run', outcome='denied',
            error='token=giant-audit-secret ' + 'A' * 20000,
        ))
        self.write_audit(audit_lines)
        many_names = json.dumps({
            'tool_calls': [{'name': 'tool_%03d' % i} for i in range(150)],
        })
        huge_calls = json.dumps({
            'tool_calls': [{
                'function': {
                    'name': 'oversized_tool',
                    'arguments': json.dumps({
                        'note': 'token=oversized-tool-secret ' + 'T' * 70000,
                    }),
                },
            }],
        })
        long_tool_name = 'sk-huge-tool-secret_' + 'x' * 6000
        self.write_messages(self.home, [
            dict(session_id='sess-oversize', role='assistant',
                 tool_calls=many_names, timestamp='2026-12-01T10:01:00+00:00'),
            dict(session_id='sess-huge-calls', role='assistant',
                 tool_calls=huge_calls, timestamp='2026-12-01T10:02:00+00:00'),
            dict(session_id='sess-long-tool', role='tool',
                 tool_name=long_tool_name, content='ignored',
                 timestamp='2026-12-01T10:02:30+00:00'),
        ])
        # Additional operations rows give sessions with only oversized fields.
        self.write_operations([
            self.ops(
                run_id='run-oversize-1', request_id='req-oversize',
                session_id='sess-oversize', status='failed',
                error='token=huge-ops-secret ' + 'O' * 200000,
                created_at='2026-12-01T10:00:00+00:00',
                updated_at='2026-12-01T12:00:00+00:00',
            ),
            self.ops(
                run_id='run-huge-calls', request_id='req-huge-calls',
                session_id='sess-huge-calls', status='completed',
                error='', created_at='2026-12-01T10:00:00+00:00',
                updated_at='2026-12-01T10:02:00+00:00',
            ),
            self.ops(
                run_id='run-long-tool', request_id='req-long-tool',
                session_id='sess-long-tool', status='completed',
                error='', created_at='2026-12-01T10:00:00+00:00',
                updated_at='2026-12-01T10:02:30+00:00',
            ),
        ])

        result = b.get_bot_run_timeline('alpha', 'run-oversize-1')
        queue_error = result['stages']['queue']['error']
        self.assertLessEqual(len(queue_error), 300)
        self.assertIn('[REDACTED]', queue_error)
        retries_stage = result['stages']['retries']
        self.assertLessEqual(retries_stage['count'], 100)
        self.assertEqual(retries_stage['status'], 'delivered')
        self.assertGreater(len(retries_stage['retries']), 0)
        self.assertEqual(retries_stage['retries'][-1]['attempt_id'],
                         'attempt-149')
        approvals = result['stages']['approvals']
        self.assertLessEqual(approvals['count'], 100)
        self.assertEqual(
            approvals['approvals'][-1]['ts'],
            '2026-12-01T10:02:29+00:00',
        )
        tools = result['stages']['tools']
        self.assertEqual(tools['unique_tool_count'], 100)
        self.assertEqual(tools['tool_count'], 100)
        self.assertEqual(tools['tools'][0]['name'], 'tool_000')

        huge = b.get_bot_run_timeline('alpha', 'run-huge-calls')
        self.assertEqual(huge['stages']['tools']['status'], 'unknown')
        self.assertEqual(huge['stages']['tools']['tools'], [])
        long_tool = b.get_bot_run_timeline('alpha', 'run-long-tool')
        long_name = long_tool['stages']['tools']['tools'][0]['name']
        self.assertLessEqual(len(long_name), 200)
        self.assertEqual(long_name, '[REDACTED]')
        serialized = json.dumps(result) + json.dumps(huge) + json.dumps(long_tool)
        for secret in (
            'huge-ops-secret', 'many-retry-secret-', 'many-approval-secret-',
            'giant-audit-secret', 'oversized-tool-secret', 'oversized_tool',
            'sk-huge-tool-secret',
        ):
            self.assertNotIn(secret, serialized, secret)

        # An oversized audit file degrades safely/fails closed.
        self.write_audit([
            dict(ts='2026-12-01T10:01:00+00:00', bot='alpha',
                 action='approve_bot_run', outcome='success',
                 error='token=audit-too-large-secret ' + 'L' * 4000),
        ])
        with mock.patch.object(b.run_timeline, 'MAX_AUDIT_BYTES', 512):
            limited = b.get_bot_run_timeline('alpha', 'run-oversize-1')
        self.assertEqual(limited['stages']['approvals']['status'], 'unknown')
        self.assertEqual(limited['stages']['approvals']['reason'],
                         'Audit store is unavailable or untrusted')
        self.assertNotIn('audit-too-large-secret', json.dumps(limited))

    def test_delivery_retries_without_bot_column_fails_closed(self):
        schema = '''CREATE TABLE delivery_retries (
            attempt_id TEXT PRIMARY KEY, job_id TEXT, execution_id TEXT,
            destination TEXT, status TEXT, error TEXT, created_at TEXT);'''
        self._write_db(
            b.BASE / 'delivery_retries.db', [schema],
            [('delivery_retries', dict(
                attempt_id='attempt-nobot', job_id='job-nobot',
                execution_id='run-nobot-1', destination='telegram:other-bot-dest',
                status='delivered', error='token=other-bot-retry-secret',
                created_at='2026-12-01T10:00:00+00:00',
            ))],
        )
        result = b.get_bot_run_timeline('alpha', 'run-nobot-1')
        self.assertFalse(result['found'])
        self.assertEqual(result['stages']['retries']['status'], 'unknown')
        self.assertEqual(result['stages']['retries']['retries'], [])
        source = {item['name']: item for item in result['sources']}['delivery_retries.db']
        self.assertTrue(source['present'])
        self.assertTrue(source['unavailable'])
        self.assertEqual(source['matched'], 0)
        serialized = json.dumps(result)
        for secret in ('other-bot-dest', 'other-bot-retry-secret',
                       'attempt-nobot'):
            self.assertNotIn(secret, serialized, secret)

    def test_bot_and_run_id_matching_redaction_pattern_preserved(self):
        self.profile('sk-alpha')
        self.write_operations([self.ops(
            bot='sk-alpha', request_id='req-sk', run_id='sk-run-1',
            session_id='sess-sk', status='failed',
            error='token=sk-op-secret',
        )])
        self.policy(allowed_bots=['sk-alpha'], allowed_tiers=['read'])
        result = b.get_bot_run_timeline('sk-alpha', 'sk-run-1')
        self.assertTrue(result['found'])
        self.assertEqual(result['bot'], 'sk-alpha')
        self.assertEqual(result['run_id'], 'sk-run-1')
        self.assertEqual(result['bot_scope'], {
            'bot': 'sk-alpha', 'source': 'local-profile',
            'policy_active': True,
        })
        self.assertEqual(result['stages']['queue']['error'], 'token=[REDACTED]')
        self.assertIn('bot=sk-alpha', result['stages']['queue']['provenance'][0]['filter'])
        self.assertIn('sk-run-1', result['stages']['queue']['provenance'][0]['filter'])
        self.assertNotIn('sk-op-secret', json.dumps(result))
        self.assertNotIn(
            'sk-alpha-secret',
            b.run_timeline._scrub('sk-alpha-secret', keep=('sk-alpha',)),
        )
        self.assertEqual(
            b.run_timeline._scrub('bot=sk-alpha;', keep=('sk-alpha',)),
            'bot=sk-alpha;',
        )

    def test_hardlinked_and_special_stores_degrade_without_blocking(self):
        external = self.root / 'external'
        external.mkdir()
        self._write_db(
            external / 'operations.db', [OPS_SCHEMA],
            [('operations', self.ops(
                run_id='run-hard-1', request_id='req-hard',
                result='HARDLINK_RESULT_SECRET',
                error='token=hardlink-op-secret',
            ))],
        )
        b.BASE.mkdir(parents=True, exist_ok=True)
        os.link(external / 'operations.db', b.BASE / 'operations.db')
        result = b.get_bot_run_timeline('alpha', 'run-hard-1')
        self.assertFalse(result['found'])
        source = {item['name']: item for item in result['sources']}['operations.db']
        self.assertTrue(source['present'])
        self.assertTrue(source['unavailable'])
        serialized = json.dumps(result)
        self.assertNotIn('hardlink-op-secret', serialized)
        self.assertNotIn('HARDLINK_RESULT_SECRET', serialized)

        (b.BASE / 'operations.db').unlink()
        os.mkfifo(b.BASE / 'audit.jsonl')
        (self.home / 'state.db').unlink(missing_ok=True)
        os.mkfifo(self.home / 'state.db')
        result = b.get_bot_run_timeline('alpha', 'run-fifo-1')
        self.assertFalse(result['found'])
        sources = {item['name']: item for item in result['sources']}
        for name in ('state.db', 'audit.jsonl'):
            self.assertTrue(sources[name]['present'], name)
            self.assertTrue(sources[name]['unavailable'], name)
            self.assertTrue(sources[name]['reason'], name)
        self.assertEqual(result['stages']['tools']['status'], 'unknown')
        self.assertEqual(result['stages']['approvals']['status'], 'unknown')

    def test_operations_run_id_precedence_and_request_id_fallback(self):
        self.write_operations([
            self.ops(
                bot='alpha', request_id='run-collide-1', run_id='other-run',
                session_id='sess-other', status='failed',
                error='token=collision-ops-secret',
                updated_at='2026-12-01T12:00:00+00:00',
            ),
            self.ops(
                bot='alpha', request_id='req-collide', run_id='run-collide-1',
                session_id='sess-collide', status='completed',
                error='', updated_at='2026-12-01T10:05:00+00:00',
            ),
        ])
        result = b.get_bot_run_timeline('alpha', 'run-collide-1')
        self.assertTrue(result['found'])
        queue = result['stages']['queue']
        self.assertEqual(queue['request_id'], 'req-collide')
        self.assertEqual(queue['status'], 'completed')
        self.assertEqual(queue['session_id'], 'sess-collide')
        self.assertNotIn('collision-ops-secret', json.dumps(result))

        # Request-id lookup remains available when no run-id row matches.
        fallback = b.get_bot_run_timeline('alpha', 'req-collide')
        self.assertTrue(fallback['found'])
        self.assertEqual(fallback['stages']['queue']['request_id'], 'req-collide')
        self.assertEqual(fallback['stages']['queue']['status'], 'completed')

    def test_untrusted_retries_store_not_reported_as_no_retries(self):
        self.write_executions(self.home, [
            dict(id='run-bad-retry-1', job_id='job-r', source='cron',
                 status='completed', claimed_at='2026-12-01T10:00:00+00:00',
                 finished_at='2026-12-01T10:01:00+00:00'),
        ])
        b.BASE.mkdir(parents=True, exist_ok=True)
        (b.BASE / 'delivery_retries.db').write_bytes(
            b'not-sqlite token=bad-retry-store-secret'
        )
        result = b.get_bot_run_timeline('alpha', 'run-bad-retry-1')
        self.assertTrue(result['found'])
        retries = result['stages']['retries']
        self.assertEqual(retries['status'], 'unknown')
        self.assertFalse(retries['available'])
        self.assertEqual(retries['reason'],
                         'delivery_retries.db is unavailable or untrusted')
        self.assertEqual(retries['retries'], [])
        self.assertIn('retries', result['missing_stages'])
        source = {item['name']: item for item in result['sources']}['delivery_retries.db']
        self.assertTrue(source['present'])
        self.assertTrue(source['unavailable'])
        self.assertNotIn('bad-retry-store-secret', json.dumps(result))

        # A malformed retry store without delivery evidence also reports why.
        result = b.get_bot_run_timeline('alpha', 'run-bad-retry-2')
        self.assertFalse(result['found'])
        self.assertEqual(result['stages']['retries']['status'], 'unknown')
        self.assertEqual(result['stages']['retries']['reason'],
                         'delivery_retries.db is unavailable or untrusted')

    def test_pending_retry_after_failed_original_and_missing_delivery_status(self):
        self.write_deliveries(self.home, deliveries=[
            dict(execution_id='run-pending-retry-1', for_failure=0,
                 status='failed', created_at='2026-12-01T10:04:00+00:00',
                 finished_at='2026-12-01T10:04:30+00:00',
                 error='token=original-failed-secret',
                 destination='telegram:pending-dest', job_json='{}', content='secret'),
        ])
        self.write_retries([
            dict(attempt_id='attempt-pending', bot='alpha', job_id='job-p',
                 execution_id='run-pending-retry-1',
                 destination='telegram:pending-dest', status='delivering',
                 error='', created_at='2026-12-01T10:04:40+00:00'),
        ])
        result = b.get_bot_run_timeline('alpha', 'run-pending-retry-1')
        self.assertEqual(result['stages']['retries']['status'], 'pending')
        delivery = result['stages']['delivery']
        self.assertEqual(delivery['status'], 'pending')
        self.assertEqual(delivery['effective_status'], 'pending')
        self.assertTrue(delivery['available'])
        self.assertIsNone(delivery['reason'])
        self.assertEqual(delivery['original']['status'], 'failed')
        self.assertNotIn('delivery', result['missing_stages'])

        # A delivery receipt with no usable status stays unknown, not unverified.
        self.write_deliveries(self.home, deliveries=[
            dict(execution_id='run-no-status-1', for_failure=0,
                 status=None, created_at='2026-12-01T10:04:00+00:00',
                 finished_at=None, error='', destination='local',
                 job_json='{}', content='secret'),
        ])
        result = b.get_bot_run_timeline('alpha', 'run-no-status-1')
        self.assertTrue(result['found'])
        delivery = result['stages']['delivery']
        self.assertEqual(delivery['status'], 'unknown')
        self.assertFalse(delivery['available'])
        self.assertEqual(delivery['reason'],
                         'Delivery status is unavailable or unrecognized')
        self.assertIn('delivery', result['missing_stages'])

    def test_delivery_tie_ordering_deterministic(self):
        self.write_deliveries(self.home, deliveries=[
            dict(execution_id='run-tie-1', for_failure=0, status='failed',
                 created_at='2026-12-01T10:04:00+00:00',
                 finished_at='2026-12-01T10:04:10+00:00',
                 error='token=tie-failed-secret', destination='local',
                 job_json='{}', content='secret'),
            dict(execution_id='run-tie-1', for_failure=0, status='delivered',
                 created_at='2026-12-01T10:04:00+00:00',
                 finished_at='2026-12-01T10:04:10+00:00',
                 error='', destination='local',
                 job_json='{}', content='secret'),
        ])
        first = b.get_bot_run_timeline('alpha', 'run-tie-1')
        second = b.get_bot_run_timeline('alpha', 'run-tie-1')
        first.pop('observed_at')
        second.pop('observed_at')
        self.assertEqual(first, second)
        self.assertEqual(first['stages']['delivery']['status'], 'failed')
        self.assertNotIn('tie-failed-secret', json.dumps(first))

    def test_trusted_read_text_max_bytes_backward_compatible(self):
        path = self.root / 'note.txt'
        path.write_text('hello')
        self.assertEqual(b._trusted_read_text(path), 'hello')
        self.assertEqual(b._trusted_read_text(path, allow_missing=False), 'hello')
        self.assertEqual(b._trusted_read_text(path, max_bytes=5), 'hello')
        with self.assertRaisesRegex(b.BridgeError, 'file is too large'):
            b._trusted_read_text(path, max_bytes=4)
        self.assertIsNone(b._trusted_read_text(self.root / 'absent.txt'))
        with self.assertRaises(b.BridgeError):
            b._trusted_read_text(self.root / 'absent.txt', allow_missing=False)

    # ------------------------------------------------------------------
    # 7. Cron usage fire_id fallback resolution (HBH-02)
    # ------------------------------------------------------------------
    def test_cron_usage_fire_id_host_shaped_example_resolves_delivered(self):
        bot_name = 't3-code-nighty-updates'
        home = self.profile(bot_name)
        fire_id = '379d771053dc4fa3b71c3909454631e4'
        job_id = '63e1a9341be7'
        execution_id = 'e5fdaa5e9f244d799b491b711ca54d9a'
        self.write_usage_audit(home, [
            dict(
                ts='2026-12-19T08:04:12.004Z', job_id=job_id, fire_id=fire_id,
                prompt_tokens=1688508, completion_tokens=26269,
                total_tokens=1714777, response_silent=False,
                deliver_target='push', model='deepseek-v4.1-flash',
                duration_ms=214939, error=None,
                prompt='RAW_USAGE_PROMPT', secret='token=usage-row-secret',
            ),
            dict(
                ts='2026-12-19T07:04:12.004Z', job_id='other-job',
                fire_id='other-fire-id', duration_ms=1000,
                secret='token=other-usage-secret',
            ),
        ])
        self.write_executions(home, [
            dict(
                id=execution_id, job_id=job_id, source='builtin',
                status='completed',
                claimed_at='2026-12-19T08:00:31.684817+00:00',
                started_at='2026-12-19T08:00:35.924152+00:00',
                finished_at='2026-12-19T08:04:14.026470+00:00',
                progress_at='2026-12-19T08:03:37.647298+00:00',
                error='token=exec-secret', delivery_outcome='delivered',
                scheduled_instant='2026-12-19T08:00:00+00:00',
            ),
            dict(
                id='stale-execution-id', job_id=job_id, source='builtin',
                status='failed',
                claimed_at='2026-12-19T06:00:00+00:00',
                started_at='2026-12-19T06:00:01+00:00',
                finished_at='2026-12-19T06:04:00+00:00',
                error='token=stale-exec-secret',
            ),
            dict(
                id='wrong-job-execution-id', job_id='wrong-job',
                source='builtin', status='completed',
                finished_at='2026-12-19T08:04:14.000000+00:00',
            ),
        ])
        self.write_deliveries(
            home,
            deliveries=[
                dict(
                    execution_id=execution_id, for_failure=0,
                    status='delivered',
                    created_at='2026-12-19T08:04:13.994359+00:00',
                    finished_at='2026-12-19T08:04:14.920967+00:00',
                    error=None, destination='telegram:nightly-dest',
                    job_json='{"prompt":"token=job-json-secret"}',
                    content='DELIVERY_CONTENT_SECRET sk-delivery-secret',
                ),
                dict(
                    execution_id='stale-execution-id', for_failure=0,
                    status='delivered',
                    created_at='2026-12-19T06:04:01+00:00',
                    finished_at='2026-12-19T06:04:02+00:00',
                    error='token=stale-delivery-secret',
                    destination='telegram:stale-dest', job_json='{}',
                    content='STALE_DELIVERY_SECRET',
                ),
            ],
        )
        self.write_retries([
            dict(
                attempt_id='attempt-resolved', bot=bot_name, job_id=job_id,
                execution_id=execution_id, destination='telegram:nightly-dest',
                status='delivered', error='token=retry-secret',
                created_at='2026-12-19T08:04:20+00:00',
            ),
            dict(
                attempt_id='attempt-by-fire-id', bot=bot_name, job_id=job_id,
                execution_id=fire_id, destination='telegram:wrong-dest',
                status='failed', error='token=retry-by-fire-secret',
                created_at='2026-12-19T08:04:21+00:00',
            ),
        ])
        before = self.snapshot(self.root)
        with (
            mock.patch.object(b, '_api', side_effect=AssertionError('live API call')),
            mock.patch.object(b.httpx, 'AsyncClient',
                              side_effect=AssertionError('network client')),
            mock.patch.object(b, '_run_hermes',
                              side_effect=AssertionError('hermes subprocess')),
            mock.patch.object(b.subprocess, 'run',
                              side_effect=AssertionError('subprocess call')),
            mock.patch.object(w, 'record_audit',
                              side_effect=AssertionError('audit write')),
        ):
            result = b.get_bot_run_timeline(bot_name, fire_id)
        self.assertEqual(before, self.snapshot(self.root))

        self.assertTrue(result['found'])
        self.assertEqual(result['bot'], bot_name)
        self.assertEqual(result['run_id'], fire_id)
        self.assertEqual(result['missing_stages'],
                         ['approvals', 'queue', 'route', 'tools'])

        usage = result['usage_evidence']
        self.assertEqual(usage['source'], 'cron/usage_audit.jsonl')
        self.assertEqual(usage['status'], 'matched')
        self.assertTrue(usage['available'])
        self.assertTrue(usage['matched'])
        self.assertTrue(usage['execution_matched'])
        self.assertIsNone(usage['reason'])
        self.assertEqual(usage['fire_id'], fire_id)
        self.assertEqual(usage['job_id'], job_id)
        self.assertEqual(usage['ts'], '2026-12-19T08:04:12.004Z')
        self.assertEqual(usage['duration_ms'], 214939)
        self.assertEqual(usage['model'], 'deepseek-v4.1-flash')
        self.assertEqual(usage['tokens'], {
            'prompt_tokens': 1688508, 'completion_tokens': 26269,
            'total_tokens': 1714777,
        })
        self.assertEqual(usage['execution_id'], execution_id)
        self.assertEqual(usage['provenance'][0]['source'], 'cron/usage_audit.jsonl')
        self.assertEqual(usage['provenance'][0]['table'], 'usage_audit.jsonl')
        self.assertIn('fire_id=' + fire_id, usage['provenance'][0]['filter'])
        self.assertIn('job_id=' + job_id, usage['provenance'][0]['filter'])
        self.assertIn('execution_id=' + execution_id, usage['provenance'][0]['filter'])

        sources = {item['name']: item for item in result['sources']}
        self.assertEqual(sources['cron/usage_audit.jsonl'], {
            'name': 'cron/usage_audit.jsonl', 'kind': 'profile-jsonl',
            'present': True, 'matched': 1, 'unavailable': False, 'reason': None,
        })
        self.assertEqual(sources['cron executions.db']['matched'], 1)
        self.assertEqual(sources['cron deliveries.db']['matched'], 1)

        delivery = result['stages']['delivery']
        self.assertEqual(delivery['status'], 'delivered')
        self.assertEqual(delivery['final_status'], 'delivered')
        self.assertTrue(delivery['available'])
        self.assertIsNone(delivery['reason'])
        self.assertEqual(delivery['destination'], 'telegram:nightly-dest')
        self.assertEqual(delivery['execution']['id'], execution_id)
        self.assertEqual(delivery['execution']['job_id'], job_id)
        self.assertEqual(delivery['execution']['status'], 'completed')
        self.assertEqual(delivery['execution']['delivery_outcome'], 'delivered')
        self.assertEqual(delivery['execution']['error'], 'token=[REDACTED]')
        self.assertEqual(delivery['delivery']['execution_id'], execution_id)
        self.assertEqual(delivery['delivery']['status'], 'delivered')

        retries = result['stages']['retries']
        self.assertEqual(retries['status'], 'delivered')
        self.assertEqual(retries['count'], 1)
        self.assertEqual(retries['retries'][0]['attempt_id'], 'attempt-resolved')
        self.assertEqual(retries['retries'][0]['execution_id'], execution_id)
        self.assertEqual(
            [item['table'] for item in delivery['provenance']],
            ['executions', 'deliveries', 'delivery_tombstones',
             'delivery_retries', 'usage_audit.jsonl'],
        )
        self.assertIn('execution_id=' + execution_id,
                      delivery['provenance'][0]['filter'])
        self.assertIn('fire_id=' + fire_id,
                      delivery['provenance'][0]['filter'])
        self.assertIn('execution_id=' + execution_id,
                      result['stages']['retries']['provenance'][0]['filter'])

        usage_events = [event for event in result['events']
                        if event['stage'] == 'usage']
        self.assertEqual(len(usage_events), 1)
        self.assertEqual(usage_events[0]['status'], 'matched')
        self.assertIn(fire_id, usage_events[0]['summary'])
        self.assertIn(execution_id, usage_events[0]['summary'])
        self.assertIn(job_id, usage_events[0]['summary'])
        self.assertEqual(usage_events[0]['provenance']['source'],
                         'cron/usage_audit.jsonl')
        self.assertIn('Execution finished for execution ' + execution_id,
                      [event['summary'] for event in result['events']])

        serialized = json.dumps(result)
        for secret in (
            'RAW_USAGE_PROMPT', 'usage-row-secret', 'other-usage-secret',
            'exec-secret', 'stale-exec-secret', 'job-json-secret',
            'DELIVERY_CONTENT_SECRET', 'delivery-secret', 'stale-delivery-secret',
            'STALE_DELIVERY_SECRET', 'retry-secret', 'retry-by-fire-secret',
            'stale-dest', 'wrong-dest', 'other-fire-id',
        ):
            self.assertNotIn(secret, serialized, secret)

    def test_cron_usage_fire_id_nearest_duration_tie_and_stale_matching(self):
        self.write_usage_audit(self.home, [
            dict(
                ts='2026-12-02T12:00:00Z', job_id='job-nearest',
                fire_id='fire-nearest-1', duration_ms=60000,
            ),
            dict(
                ts='2026-12-02T13:00:00Z', job_id='job-tie',
                fire_id='fire-tie-1',
            ),
            dict(
                ts='2026-12-02T14:00:00Z', job_id='job-duration',
                fire_id='fire-duration-1', duration_ms=120000,
            ),
            dict(
                ts='2026-12-02T15:00:00Z', job_id='job-stale',
                fire_id='fire-stale-1', duration_ms=5000,
            ),
        ])
        self.write_executions(self.home, [
            dict(
                id='exec-near', job_id='job-nearest', status='completed',
                claimed_at='2026-12-02T11:59:02Z',
                started_at='2026-12-02T11:59:03Z',
                finished_at='2026-12-02T12:00:02Z',
            ),
            dict(
                id='exec-farther', job_id='job-nearest', status='completed',
                started_at='2026-12-02T12:02:57Z',
                finished_at='2026-12-02T12:03:00Z',
            ),
            dict(
                id='exec-wrong-job', job_id='other-job', status='completed',
                finished_at='2026-12-02T12:00:01Z',
            ),
            dict(
                id='tie-a', job_id='job-tie', status='completed',
                finished_at='2026-12-02T13:00:02Z',
            ),
            dict(
                id='tie-b', job_id='job-tie', status='completed',
                finished_at='2026-12-02T13:00:02Z',
            ),
            dict(
                id='exec-duration', job_id='job-duration', status='completed',
                started_at='2026-12-02T13:58:00Z', finished_at=None,
            ),
            dict(
                id='exec-stale-wrong-job', job_id='job-other', status='completed',
                finished_at='2026-12-02T15:00:01Z',
            ),
            dict(
                id='exec-stale', job_id='job-stale', status='completed',
                claimed_at='2026-12-02T13:00:00Z',
                started_at='2026-12-02T13:00:01Z',
                finished_at='2026-12-02T13:05:00Z',
            ),
        ])
        self.write_deliveries(self.home, deliveries=[
            dict(
                execution_id='exec-near', for_failure=0, status='delivered',
                created_at='2026-12-02T12:00:03Z',
                finished_at='2026-12-02T12:00:04Z', error='',
                destination='telegram:near-dest', job_json='{}', content='ok',
            ),
            dict(
                execution_id='exec-stale', for_failure=0, status='delivered',
                created_at='2026-12-02T13:05:01Z',
                finished_at='2026-12-02T13:05:02Z',
                error='token=stale-delivery-secret',
                destination='telegram:stale-dest', job_json='{}', content='stale',
            ),
            dict(
                execution_id='fire-stale-1', for_failure=0, status='delivered',
                created_at='2026-12-02T15:00:02Z',
                finished_at='2026-12-02T15:00:03Z',
                error='token=fire-id-delivery-secret',
                destination='telegram:false-fire-dest', job_json='{}',
                content='FALSE_FIRE_CONTENT',
            ),
        ])
        self.write_retries([
            dict(
                attempt_id='retry-false-fire', bot='alpha', job_id='job-stale',
                execution_id='fire-stale-1', destination='telegram:false-retry-dest',
                status='delivered', error='token=false-fire-retry-secret',
                created_at='2026-12-02T15:00:04Z',
            ),
        ])

        nearest = b.get_bot_run_timeline('alpha', 'fire-nearest-1')
        self.assertTrue(nearest['found'])
        self.assertEqual(nearest['usage_evidence']['execution_id'], 'exec-near')
        self.assertEqual(nearest['stages']['delivery']['status'], 'delivered')
        self.assertEqual(
            nearest['stages']['delivery']['execution']['id'], 'exec-near')

        tie = b.get_bot_run_timeline('alpha', 'fire-tie-1')
        self.assertTrue(tie['found'])
        self.assertTrue(tie['usage_evidence']['matched'])
        self.assertFalse(tie['usage_evidence']['execution_matched'])
        self.assertEqual(tie['usage_evidence']['status'], 'ambiguous_execution')
        self.assertIn('Ambiguous', tie['usage_evidence']['reason'])
        self.assertIsNone(tie['stages']['delivery']['execution'])
        self.assertEqual(tie['stages']['delivery']['status'], 'unknown')
        self.assertEqual(tie['stages']['delivery']['reason'],
                         'No execution or delivery evidence for this run')

        duration = b.get_bot_run_timeline('alpha', 'fire-duration-1')
        self.assertTrue(duration['found'])
        self.assertEqual(duration['usage_evidence']['execution_id'], 'exec-duration')
        self.assertEqual(duration['stages']['delivery']['status'], 'unverified')

        stale = b.get_bot_run_timeline('alpha', 'fire-stale-1')
        self.assertTrue(stale['found'])
        self.assertTrue(stale['usage_evidence']['matched'])
        self.assertFalse(stale['usage_evidence']['execution_matched'])
        self.assertEqual(stale['usage_evidence']['status'], 'execution_unresolved')
        self.assertIn('No cron execution within time window',
                      stale['usage_evidence']['reason'])
        self.assertIsNone(stale['stages']['delivery']['execution'])
        self.assertIsNone(stale['stages']['delivery']['delivery'])
        self.assertEqual(stale['stages']['delivery']['status'], 'unknown')
        self.assertEqual(stale['stages']['retries']['count'], 0)
        self.assertEqual(stale['stages']['retries']['status'], 'unknown')
        self.assertIn('execution_id=unresolved',
                      stale['stages']['delivery']['provenance'][0]['filter'])
        self.assertNotIn('stale-delivery-secret', json.dumps(stale))
        self.assertNotIn('stale-dest', json.dumps(stale))
        for false_evidence in (
            'fire-id-delivery-secret', 'FALSE_FIRE_CONTENT',
            'false-fire-dest', 'false-fire-retry-secret', 'false-retry-dest',
        ):
            self.assertNotIn(false_evidence, json.dumps(stale))

    def test_cron_usage_fire_id_degraded_malformed_duplicate_and_untrusted(self):
        # Usage evidence with no execution database still reports the usage
        # match without inventing execution or delivery evidence.
        self.write_usage_audit(self.home, [
            dict(
                ts='2026-12-03T10:00:00Z', job_id='job-no-exec',
                fire_id='fire-no-exec', duration_ms=5000,
            ),
        ])
        missing_exec = b.get_bot_run_timeline('alpha', 'fire-no-exec')
        self.assertTrue(missing_exec['found'])
        self.assertTrue(missing_exec['usage_evidence']['matched'])
        self.assertFalse(missing_exec['usage_evidence']['execution_matched'])
        self.assertEqual(missing_exec['usage_evidence']['status'],
                         'execution_unresolved')
        self.assertIn('executions.db',
                      missing_exec['usage_evidence']['reason'])
        self.assertIsNone(missing_exec['stages']['delivery']['execution'])
        self.assertEqual(missing_exec['stages']['delivery']['status'], 'unknown')

        # Malformed matching usage rows degrade safely without exposing content.
        self.write_usage_audit(self.home, [
            'not json token=malformed-usage-secret',
            dict(
                fire_id='fire-malformed', job_id='job-mal', ts='not-a-timestamp',
                secret='token=malformed-row-secret',
            ),
            dict(
                fire_id='fire-malformed', job_id='', ts='2026-12-03T10:00:00Z',
            ),
        ])
        malformed = b.get_bot_run_timeline('alpha', 'fire-malformed')
        self.assertFalse(malformed['found'])
        self.assertFalse(malformed['usage_evidence']['matched'])
        self.assertEqual(malformed['usage_evidence']['status'], 'malformed_usage')
        self.assertEqual(malformed['usage_evidence']['reason'],
                         'Matching usage_audit.jsonl row is malformed')
        self.assertEqual(malformed['sources'][-1]['name'],
                         'cron/usage_audit.jsonl')
        self.assertTrue(malformed['sources'][-1]['present'])
        self.assertFalse(malformed['sources'][-1]['unavailable'])
        serialized = json.dumps(malformed)
        for secret in ('malformed-usage-secret', 'malformed-row-secret'):
            self.assertNotIn(secret, serialized, secret)

        # Duplicate identical usage rows resolve deterministically.
        dup_row = dict(
            ts='2026-12-03T11:00:00Z', job_id='job-dup',
            fire_id='fire-dup', duration_ms=1000,
        )
        self.write_usage_audit(self.home, [dup_row, dup_row])
        self.write_executions(self.home, [
            dict(
                id='exec-dup', job_id='job-dup', status='completed',
                started_at='2026-12-03T10:59:59Z',
                finished_at='2026-12-03T11:00:01Z',
            ),
        ])
        duplicate = b.get_bot_run_timeline('alpha', 'fire-dup')
        self.assertTrue(duplicate['usage_evidence']['matched'])
        self.assertEqual(duplicate['usage_evidence']['execution_id'], 'exec-dup')
        self.assertEqual(duplicate['stages']['delivery']['status'], 'unverified')

        # Conflicting duplicate rows for one fire_id are rejected as ambiguous.
        self.write_usage_audit(self.home, [
            dict(ts='2026-12-03T12:00:00Z', job_id='job-dup',
                 fire_id='fire-conflict'),
            dict(ts='2026-12-03T12:00:01Z', job_id='job-other',
                 fire_id='fire-conflict', secret='token=conflict-secret'),
        ])
        conflict = b.get_bot_run_timeline('alpha', 'fire-conflict')
        self.assertFalse(conflict['found'])
        self.assertEqual(conflict['usage_evidence']['status'], 'ambiguous_usage')
        self.assertNotIn('conflict-secret', json.dumps(conflict))

        # Same-job duplicate rows that disagree on timestamp/duration are also
        # rejected instead of selecting one arbitrarily as evidence.
        self.write_usage_audit(self.home, [
            dict(ts='2026-12-03T12:30:00Z', job_id='job-dup',
                 fire_id='fire-conflict-same-job', duration_ms=1000),
            dict(ts='2026-12-03T12:35:00Z', job_id='job-dup',
                 fire_id='fire-conflict-same-job', duration_ms=2000,
                 secret='token=same-job-conflict-secret'),
        ])
        self.write_executions(self.home, [
            dict(id='exec-conflict-same-job', job_id='job-dup',
                 status='completed', finished_at='2026-12-03T12:35:02Z'),
        ])
        same_job_conflict = b.get_bot_run_timeline(
            'alpha', 'fire-conflict-same-job')
        self.assertFalse(same_job_conflict['found'])
        self.assertFalse(same_job_conflict['usage_evidence']['matched'])
        self.assertEqual(same_job_conflict['usage_evidence']['status'],
                         'ambiguous_usage')
        self.assertIsNone(same_job_conflict['stages']['delivery']['execution'])
        self.assertEqual(same_job_conflict['stages']['delivery']['status'],
                         'unknown')
        self.assertNotIn('same-job-conflict-secret',
                         json.dumps(same_job_conflict))

        # Oversized or untrusted usage audit files degrade with fixed reasons.
        self.write_usage_audit(self.home, [
            dict(ts='2026-12-03T13:00:00Z', job_id='job-huge',
                 fire_id='fire-huge', secret='token=huge-usage-secret'),
        ])
        with mock.patch.object(b.run_timeline, 'MAX_USAGE_AUDIT_BYTES', 32):
            huge = b.get_bot_run_timeline('alpha', 'fire-huge')
        self.assertFalse(huge['found'])
        self.assertEqual(huge['usage_evidence']['status'], 'unavailable')
        self.assertEqual(huge['usage_evidence']['reason'],
                         'cron/usage_audit.jsonl is unavailable or untrusted')
        self.assertTrue(huge['sources'][-1]['unavailable'])
        self.assertNotIn('huge-usage-secret', json.dumps(huge))

        external = self.root / 'external'
        external.mkdir()
        external_usage = external / 'usage.jsonl'
        external_usage.write_text(json.dumps(dict(
            ts='2026-12-03T14:00:00Z', job_id='job-link',
            fire_id='fire-link', secret='token=external-usage-secret',
        )) + '\n')
        usage_path = self.home / 'cron' / 'usage_audit.jsonl'
        usage_path.unlink()
        usage_path.symlink_to(external_usage)
        before = self.snapshot(self.root)
        linked = b.get_bot_run_timeline('alpha', 'fire-link')
        self.assertEqual(before, self.snapshot(self.root))
        self.assertFalse(linked['found'])
        self.assertEqual(linked['usage_evidence']['status'], 'unavailable')
        self.assertTrue(linked['sources'][-1]['present'])
        self.assertTrue(linked['sources'][-1]['unavailable'])
        self.assertNotIn('external-usage-secret', json.dumps(linked))

        usage_path.unlink()
        missing = b.get_bot_run_timeline('alpha', 'fire-missing')
        self.assertFalse(missing['found'])
        self.assertEqual(missing['usage_evidence']['status'], 'not_present')
        self.assertEqual(missing['usage_evidence']['reason'],
                         'cron/usage_audit.jsonl is not present')

    def test_cron_usage_fire_id_precedence_policy_and_no_data_oracle(self):
        # Direct operations run_id/request_id match takes precedence.
        self.write_operations([
            self.ops(
                run_id='run-direct-1', request_id='req-direct-1',
                session_id='sess-direct', status='completed', error='',
            ),
        ])
        self.write_usage_audit(self.home, [
            dict(ts='2026-12-04T10:00:00Z', job_id='job-usage-other',
                 fire_id='run-direct-1', duration_ms=1000),
        ])
        self.write_executions(self.home, [
            dict(id='exec-usage-other', job_id='job-usage-other',
                 status='completed',
                 finished_at='2026-12-04T10:00:01Z'),
        ])
        direct_ops = b.get_bot_run_timeline('alpha', 'run-direct-1')
        self.assertTrue(direct_ops['found'])
        self.assertEqual(direct_ops['stages']['queue']['request_id'], 'req-direct-1')
        self.assertNotIn('usage_evidence', direct_ops)
        self.assertIsNone(direct_ops['stages']['delivery']['execution'])
        self.assertNotIn('cron/usage_audit.jsonl',
                         [item['name'] for item in direct_ops['sources']])

        # Missing usage audit must not break direct run_id timelines.
        self.write_operations([
            self.ops(
                run_id='run-direct-2', request_id='req-direct-2',
                session_id='sess-direct-2', status='completed', error='',
            ),
        ])
        (self.home / 'cron' / 'usage_audit.jsonl').unlink()
        direct_no_usage = b.get_bot_run_timeline('alpha', 'run-direct-2')
        self.assertTrue(direct_no_usage['found'])
        self.assertNotIn('usage_evidence', direct_no_usage)

        # Direct executions.id match takes precedence over usage fallback.
        self.write_usage_audit(self.home, [
            dict(ts='2026-12-04T11:00:00Z', job_id='job-usage-other',
                 fire_id='exec-direct-1', duration_ms=1000),
        ])
        self.write_executions(self.home, [
            dict(id='exec-direct-1', job_id='direct-job', status='completed',
                 claimed_at='2026-12-04T10:59:59Z',
                 finished_at='2026-12-04T11:00:05Z'),
            dict(id='exec-usage-other', job_id='job-usage-other',
                 status='completed',
                 finished_at='2026-12-04T11:00:01Z'),
        ])
        self.write_deliveries(self.home, deliveries=[
            dict(execution_id='exec-direct-1', for_failure=0, status='delivered',
                 created_at='2026-12-04T11:00:06Z',
                 finished_at='2026-12-04T11:00:07Z', error='',
                 destination='telegram:direct-dest', job_json='{}', content='ok'),
        ])
        direct_exec = b.get_bot_run_timeline('alpha', 'exec-direct-1')
        self.assertTrue(direct_exec['found'])
        self.assertEqual(direct_exec['stages']['delivery']['execution']['id'],
                         'exec-direct-1')
        self.assertEqual(direct_exec['stages']['delivery']['status'], 'delivered')
        self.assertNotIn('usage_evidence', direct_exec)

        # Policy denial happens before reading usage/execution/delivery data.
        beta = self.beta_home
        self.write_usage_audit(beta, [
            dict(ts='2026-12-04T12:00:00Z', job_id='job-beta',
                 fire_id='fire-beta', duration_ms=1000,
                 secret='token=beta-usage-secret'),
        ])
        self.write_executions(beta, [
            dict(id='exec-beta', job_id='job-beta', status='completed',
                 finished_at='2026-12-04T12:00:01Z',
                 error='token=beta-exec-secret'),
        ])
        self.write_deliveries(beta, deliveries=[
            dict(execution_id='exec-beta', for_failure=0, status='delivered',
                 created_at='2026-12-04T12:00:02Z',
                 finished_at='2026-12-04T12:00:03Z',
                 error='token=beta-delivery-secret',
                 destination='telegram:beta-secret-dest',
                 job_json='{}', content='BETA_SECRET_CONTENT'),
        ])
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        before = self.snapshot(self.root)
        with self.assertRaisesRegex(
                b.BridgeError, 'Policy denies access to this bot') as caught:
            b.get_bot_run_timeline('beta', 'fire-beta')
        message = str(caught.exception)
        for secret in ('beta-usage-secret', 'beta-exec-secret',
                       'beta-delivery-secret', 'beta-secret-dest',
                       'BETA_SECRET_CONTENT', 'fire-beta'):
            self.assertNotIn(secret, message)
        self.assertEqual(before, self.snapshot(self.root))

        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        alpha_home = self.home
        self.write_usage_audit(alpha_home, [
            dict(ts='2026-12-04T12:00:00Z', job_id='job-alpha',
                 fire_id='fire-alpha', duration_ms=1000),
        ])
        self.write_executions(alpha_home, [
            dict(id='exec-alpha', job_id='job-alpha', status='completed',
                 finished_at='2026-12-04T12:00:01Z'),
        ])
        allowed = b.get_bot_run_timeline('alpha', 'fire-alpha')
        self.assertTrue(allowed['found'])
        self.assertTrue(allowed['policy_active'])
        self.assertEqual(allowed['usage_evidence']['execution_id'], 'exec-alpha')

        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'])
        before = self.snapshot(self.root)
        with self.assertRaisesRegex(
                b.BridgeError, 'Policy denies the requested tier: read'):
            b.get_bot_run_timeline('alpha', 'fire-alpha')
        self.assertEqual(before, self.snapshot(self.root))


if __name__ == '__main__':
    unittest.main()
