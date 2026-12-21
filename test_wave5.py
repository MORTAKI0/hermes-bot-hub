"""Wave 5 acceptance using isolated profiles, stores and mocked transport."""
import asyncio
from datetime import datetime, timedelta, timezone
import json
import sqlite3
import unittest
from unittest import mock

import bridge as b
import test_wave1
import wave1 as w
import wave2


class Wave5Tests(unittest.TestCase):
    setUp = test_wave1.Wave1Tests.setUp
    profile = test_wave1.Wave1Tests.profile
    load = test_wave1.Wave1Tests.load
    native = test_wave1.Wave1Tests.native
    yaml_native = test_wave1.Wave1Tests.yaml_native
    policy = test_wave1.Wave1Tests.policy
    state = test_wave1.Wave1Tests.state

    def dispatch(self, **kwargs):
        (self.home / '.env').write_text('API_SERVER_KEY=synthetic-existing-key-0123456789\n')
        return asyncio.run(b.ask_bot('alpha', 'hello', request_id='one', **kwargs))

    def test_poll_completes_and_replays_across_wait_values(self):
        responses = [
            dict(run_id='run-1', status='started'),
            dict(status='running'),
            dict(status='completed', output='done', session_id='session-1',
                 runtime=dict(provider='old', model='m0')),
        ]
        with mock.patch.object(b, '_api', side_effect=responses) as api, \
                mock.patch.object(wave2, 'POLL_INTERVAL_SECONDS', 0):
            answer = self.dispatch(wait_seconds=5)
            replay = self.dispatch()
        self.assertEqual([call.args[1:] for call in api.call_args_list],
                         [('POST', '/v1/runs'), ('GET', '/v1/runs/run-1'), ('GET', '/v1/runs/run-1')])
        self.assertTrue(all(call.kwargs['existing_only'] for call in api.call_args_list))
        self.assertEqual((answer['status'], answer['result'], answer['session_id'],
                          answer['actual_provider'], answer['actual_model']),
                         ('completed', 'done', 'session-1', 'old', 'm0'))
        self.assertLess(answer['waited_seconds'], 5)
        self.assertTrue(replay['replayed'])
        self.assertEqual(replay['result'], 'done')

    def test_poll_deadline_cancels_slow_read_and_preserves_active_run(self):
        cancelled = []

        async def transport(bot, method, path, **kwargs):
            if method == 'POST':
                return dict(status='pending', run_id='run-1')
            try:
                await asyncio.sleep(60)
            finally:
                cancelled.append(True)

        with mock.patch.object(b, '_api', side_effect=transport) as api:
            result = self.dispatch(wait_seconds=1)
        self.assertEqual(api.await_count, 2)
        self.assertEqual(cancelled, [True])
        self.assertEqual(result['status'], 'running')
        self.assertEqual(result['run_id'], 'run-1')
        self.assertTrue(result['timed_out_waiting'])
        self.assertFalse(result['reconcile_required'])
        with mock.patch.object(b, '_api', return_value=dict(status='completed', output='late')) as api:
            replay = self.dispatch(wait_seconds=5)
        self.assertEqual(api.call_args.args[1], 'GET')
        self.assertEqual(replay['result'], 'late')
        self.assertTrue(replay['replayed'])

    def test_poll_ignores_transport_error_but_persists_terminal_failure(self):
        responses = [dict(status='running', run_id='run-1', session_id='session-1'),
                     dict(error='temporary'), dict(status='failed', error='Bearer synthetic-secret')]
        with mock.patch.object(b, '_api', side_effect=responses), \
                mock.patch.object(wave2, 'POLL_INTERVAL_SECONDS', 0):
            result = self.dispatch(wait_seconds=5)
        self.assertEqual(result['status'], 'failed')
        self.assertEqual(result['session_id'], 'session-1')
        self.assertEqual(result['error'], 'Bearer [REDACTED]')
        with b._read_sqlite(b.BASE / 'operations.db', allow_closed_wal=True) as db:
            self.assertEqual(tuple(db.execute('SELECT status, error FROM operations').fetchone()),
                             ('failed', 'Bearer [REDACTED]'))

    def test_invalid_wait_values(self):
        with mock.patch.object(b, '_api') as api:
            for value in (-1, 46, True, 1.0, '5'):
                with self.subTest(value=value), self.assertRaisesRegex(b.BridgeError, 'wait_seconds'):
                    self.dispatch(wait_seconds=value)
        api.assert_not_called()

    def test_fleet_counts_and_policy(self):
        self.profile('hidden')
        self.policy(allowed_bots=['alpha', 'beta', 'hidden'],
                    bots={'hidden': {'allowed_tiers': ['operate']}})
        self.state(served_profiles=['alpha', 'beta', 'hidden'], update_channel='stable')
        (self.home / '.env').write_text('API_SERVER_KEY=synthetic-existing-key-0123456789\n')
        cron = self.home / 'cron'
        (cron / 'jobs.json').write_text(json.dumps({'jobs': [
            dict(id='job1', next_run_at='2000-01-01T00:00:00Z', last_delivery_error='delivery failed')
        ]}))
        with sqlite3.connect(cron / 'executions.db') as db:
            db.execute('CREATE TABLE executions (id TEXT, job_id TEXT, status TEXT)')
            db.execute("INSERT INTO executions VALUES ('run1', 'job1', 'failed')")
        with wave2.database('incidents') as db:
            for name in ('alpha', 'beta', 'hidden'):
                wave2.transition(db, name, 'probe', name, False, threshold=1)
        with mock.patch.object(b, '_provision_key') as provision:
            fleet = b.get_fleet_overview()
        provision.assert_not_called()
        self.assertEqual(fleet['gateway']['status'], 'healthy')
        self.assertEqual(fleet['gateway']['update_channel'], 'stable')
        self.assertEqual([bot['bot'] for bot in fleet['bots']], ['alpha', 'beta'])
        self.assertEqual(fleet['bots'][0]['failed_jobs'], 1)
        self.assertEqual(fleet['summary'], dict(total_bots=2, healthy_bots=1, degraded_bots=1,
                                               unknown_bots=0, missing_api_keys=1, open_incidents=2,
                                               failed_deliveries=1, missed_jobs=1))
        self.assertFalse((b.PROFILES / 'beta' / '.env').exists())

    def test_fleet_without_incident_store_leaves_disk_unchanged(self):
        self.assertEqual(b.get_fleet_overview()['summary']['unknown_bots'], 2)
        self.assertFalse(b.BASE.exists())

    def test_provision_preview_apply_and_no_op(self):
        self.policy()
        env = self.home / '.env'
        preview = b.provision_bot_api_key('alpha')
        self.assertEqual(preview['status'], 'preview')
        self.assertTrue(preview['will_create_key'])
        self.assertFalse(env.exists())
        env.write_text('OTHER_SETTING=true\n')
        applied = b.provision_bot_api_key('alpha', dry_run=False)
        self.assertEqual(applied['status'], 'provisioned')
        self.assertTrue(applied['applied'])
        self.assertEqual(env.stat().st_mode & 0o777, 0o600)
        installed = env.read_text()
        key = b._existing_key(self.home)
        self.assertTrue(b._usable_key(key))
        self.assertTrue(installed.startswith('OTHER_SETTING=true\n'))
        self.assertIn('profile refresh', applied['gateway_reload_note'])
        inode = env.stat().st_ino
        repeated = b.provision_bot_api_key('alpha', dry_run=False)
        self.assertEqual(repeated['status'], 'already_configured')
        self.assertFalse(repeated['applied'])
        self.assertEqual(env.stat().st_ino, inode)
        self.assertEqual(env.read_text(), installed)
        audit = (b.BASE / 'audit.jsonl').read_text()
        self.assertIn('"outcome": "provisioned"', audit)
        self.assertNotIn(key, json.dumps([preview, applied, repeated]) + audit)

    def test_provision_refuses_existing_invalid_assignments_and_operate_tier(self):
        env = self.home / '.env'
        for key in ('weak-synthetic', ''):
            with self.subTest(key=key):
                original = f'API_SERVER_KEY={key}\n'
                env.write_text(original)
                with mock.patch.object(b, '_provision_key') as provision:
                    result = b.provision_bot_api_key('alpha', dry_run=False)
                provision.assert_not_called()
                self.assertEqual(result['code'], 'invalid_existing_key')
                self.assertEqual(env.read_text(), original)
                if key:
                    self.assertNotIn(key, json.dumps(result) + (b.BASE / 'audit.jsonl').read_text())
        self.policy(allowed_tiers=['operate'])
        with self.assertRaisesRegex(b.BridgeError, 'admin'):
            b.provision_bot_api_key('alpha', dry_run=False)

    def test_usage_aggregates_documented_fields_by_model_and_job(self):
        now = datetime.now(timezone.utc)
        self.policy()
        self.state()
        state = json.loads(b.GATEWAY_STATE.read_text())
        metrics = dict(day='2026-12-10', tokens=999, requests=5, messages=4, latency_p95_ms=100)
        state['platforms']['api_server']['metrics']['metrics_today'] = metrics
        b.GATEWAY_STATE.write_text(json.dumps(state))

        def audit(age, job, model, prompt, completion, duration, error=None):
            return dict(ts=(now - timedelta(days=age)).isoformat(), job_id=job,
                        model=model, prompt_tokens=prompt, completion_tokens=completion,
                        total_tokens=prompt + completion, duration_ms=duration,
                        error=error, deliver_target='private-routing-target')

        rows = [audit(0.1, 'job1', 'm0', 10, 4, 100),
                audit(1, 'job2', 'm1', 20, 6, 300, 'Bearer synthetic-secret'),
                audit(20, 'expired', 'm1', 500, 20, 500)]
        (self.home / 'cron' / 'usage_audit.jsonl').write_text(
            '\n'.join(map(json.dumps, rows)) + '\n{"incomplete"\n')
        beta = b.PROFILES / 'beta'
        (beta / 'cron' / 'usage_audit.jsonl').write_text(json.dumps(audit(1, 'hidden-job', 'm2', 99, 1, 100)))
        with sqlite3.connect(self.home / 'state.db') as db:
            db.execute('CREATE TABLE sessions (started_at REAL, model TEXT, input_tokens INT, output_tokens INT, total_tokens INT)')
            db.executemany('INSERT INTO sessions VALUES (?, ?, ?, ?, ?)',
                           [(now.timestamp(), 'm0', 8, 2, None),
                            (now.timestamp(), 'm0', 8, 2, 12),
                            ((now - timedelta(days=10)).timestamp(), 'm0', 500, 50, 550)])
        with mock.patch.object(b, '_provision_key') as provision:
            result = b.get_bot_usage(days=7)
        provision.assert_not_called()
        self.assertEqual([row['bot'] for row in result['bots']], ['alpha'])
        self.assertEqual(result['gateway_metrics_today'], metrics)
        totals = result['totals']
        self.assertEqual((totals['cron_runs'], totals['cron_errors'], totals['cron_total_tokens'],
                          totals['avg_duration_ms'], totals['session_count'], totals['session_total_tokens']),
                         (2, 1, 40, 200, 2, 22))
        self.assertEqual(result['by_model']['m0']['session_input_tokens'], 16)
        self.assertEqual(result['bots'][0]['by_job']['job2']['cron_completion_tokens'], 6)
        for private in ('synthetic-secret', 'private-routing-target', 'hidden-job', 'expired'):
            self.assertNotIn(private, json.dumps(result))
        with self.assertRaisesRegex(b.BridgeError, 'Policy'):
            b.get_bot_usage('beta')

    def test_usage_handles_absent_minimal_untrusted_and_closed_wal_databases(self):
        path = self.home / 'state.db'
        self.assertEqual(b.get_bot_usage('alpha')['totals']['session_count'], 0)
        with sqlite3.connect(path) as db:
            db.execute('CREATE TABLE sessions (id TEXT)')
        self.assertEqual(b.get_bot_usage('alpha')['totals']['session_count'], 0)
        path.unlink()
        path.symlink_to(self.root / 'untrusted.db')
        self.assertEqual(b.get_bot_usage('alpha')['totals']['session_count'], 0)
        path.unlink()
        db = sqlite3.connect(path)
        with db:
            db.execute('PRAGMA journal_mode=WAL')
            db.execute('CREATE TABLE sessions (started_at REAL, input_tokens INTEGER)')
            db.execute('INSERT INTO sessions VALUES (?, ?)', (datetime.now(timezone.utc).timestamp(), 10))
        db.close()
        result = b.get_bot_usage('alpha')['totals']
        self.assertEqual((result['session_count'], result['session_total_tokens']), (1, 10))
        self.assertFalse(path.with_name('state.db-wal').exists())
        for days in (0, 91, True, 3.5):
            with self.subTest(days=days), self.assertRaisesRegex(b.BridgeError, 'days'):
                b.get_bot_usage(days=days)

    def test_wave5_mcp_registration_and_wait_schema(self):
        tools = {tool.name: tool for tool in asyncio.run(b.mcp.list_tools())}
        self.assertTrue({'get_fleet_overview', 'get_bot_usage', 'provision_bot_api_key'} <= tools.keys())
        self.assertEqual(tools['ask_bot'].input_schema['properties']['wait_seconds']['default'], 0)
