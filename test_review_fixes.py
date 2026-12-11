"""Regression coverage for review findings using isolated profiles and transport."""
import asyncio
import json
import sqlite3
from pathlib import Path
from unittest import mock
import bridge as b
import wave1 as w
import wave2 as v
import wave3 as z
from test_wave1 import Wave1Tests
from test_wave4 import Wave4Tests


class ReviewFixTests(Wave1Tests):
    def setUp(self):
        super().setUp()
        (self.home / '.env').write_text('API_SERVER_KEY=existing-key-0123456789\n')

    def closed_wal(self, path, ddl):
        db = sqlite3.connect(path)
        db.execute('PRAGMA journal_mode=WAL')
        db.executescript(ddl)
        db.close()
        self.assertEqual(path.read_bytes()[18:20], b'\x02\x02')
        for suffix in ('-wal', '-shm'):
            self.assertFalse(Path(str(path) + suffix).exists())

    def test_closed_wal_job_ledgers_create_no_sidecars(self):
        (self.home / 'cron' / 'jobs.json').write_text(json.dumps([{'id': 'job'}]))
        self.closed_wal(self.home / 'cron' / 'executions.db',
                        "CREATE TABLE executions (id TEXT, job_id TEXT, claimed_at TEXT);"
                        "INSERT INTO executions VALUES ('execution', 'job', '2026-01-01');")
        self.closed_wal(self.home / 'cron' / 'deliveries.db',
                        "CREATE TABLE deliveries (execution_id TEXT, status TEXT);"
                        "INSERT INTO deliveries VALUES ('execution', 'delivered');"
                        "CREATE TABLE delivery_tombstones (execution_id TEXT, terminal_status TEXT);")
        before = {p.name: p.read_bytes() for p in (self.home / 'cron').iterdir()}
        self.assertEqual(b.list_bot_jobs('alpha')['jobs'][0]['delivery_status'], 'delivered')
        self.assertEqual(before, {p.name: p.read_bytes() for p in (self.home / 'cron').iterdir()})
        for filename in ('executions.db', 'deliveries.db'):
            for suffix in ('-wal', '-shm'):
                with self.subTest(filename=filename, suffix=suffix):
                    sidecar = self.home / 'cron' / (filename + suffix)
                    sidecar.touch()
                    try:
                        with self.assertRaises(b.BridgeError):
                            b.list_bot_jobs('alpha')
                    finally:
                        sidecar.unlink()

    def test_closed_wal_sidecar_appearing_during_open_fails_closed(self):
        path = self.home / 'cron' / 'executions.db'
        self.closed_wal(path, 'CREATE TABLE executions (id TEXT);')
        connect = sqlite3.connect
        def opening(*args, **kwargs):
            db = connect(*args, **kwargs)
            Path(str(path) + '-wal').touch()
            return db
        with mock.patch.object(b.sqlite3, 'connect', side_effect=opening):
            with self.assertRaises(b.BridgeError):
                with b._read_sqlite(path, allow_closed_wal=True):
                    self.fail('racing WAL accepted')

    def test_models_respect_tier_unavailability(self):
        for unavailable in (['locked'], {'locked': 'tier required'}):
            for authenticated in (True, False):
                with self.subTest(unavailable=unavailable, authenticated=authenticated):
                    options = {'providers': [{'provider': 'nous', 'authenticated': authenticated,
                                             'models': ['locked', 'allowed'], 'unavailable_models': unavailable}]}
                    with mock.patch.object(b, '_api', new_callable=mock.AsyncMock, return_value=options):
                        result = self.call(b.list_bot_models('alpha'))
                    availability = {row['model']: row['availability'] for row in result['models']}
                    self.assertEqual(availability['locked'], 'unavailable')
                    self.assertEqual(availability['allowed'], 'available' if authenticated else 'configured_only')

    def test_nested_session_and_extended_timeout_and_whitespace(self):
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock, side_effect=[
            {'object': 'hermes.session', 'session': {'id': 'api_nested'}},
            {'response': 'done'}]) as api:
            result = self.call(b.ask_bot('alpha', 'hello', session_id='   ', request_id='nested', provider='old', model='m0', strict_model_lock=True))
        self.assertEqual(result['session_id'], 'api_nested')
        self.assertEqual(result['status'], 'completed')
        self.assertEqual(api.call_args.args[2], '/api/sessions/api_nested/chat')
        self.assertGreaterEqual(api.call_args.kwargs['timeout'], 120)

    def test_reconcile_native_data_and_legacy_messages(self):
        for key in ('data', 'messages'):
            with self.subTest(key=key), mock.patch.object(b, '_api', new_callable=mock.AsyncMock, side_effect=[{'id': 's'}, TimeoutError('lost')]):
                self.call(b.ask_bot('alpha', 'hello', request_id=key, provider='old', model='m0', strict_model_lock=True))
            with mock.patch.object(b, '_api', new_callable=mock.AsyncMock, return_value={'object': 'list', key: [{'role': 'assistant', 'content': 'recovered'}]}):
                result = self.call(b.ask_bot('alpha', 'hello', request_id=key, provider='old', model='m0', strict_model_lock=True))
            self.assertEqual(result['status'], 'completed')
            self.assertEqual(result['result'], 'recovered')

    def test_parked_dictionary_marker_and_clock_jitter(self):
        self.state(age=-2, parked_profiles={'alpha': {'reason': 'paused'}})
        self.assertEqual(b.get_gateway_health()['parked_profiles'], ['alpha'])
        self.assertEqual(b.get_bot_status('alpha')['status'], 'degraded')
        self.state(parked_profiles={})
        (self.home / 'gateway.parked').touch()
        self.assertTrue(b.get_bot_status('alpha')['parked'])
        self.assertEqual(b.get_bot_status('alpha')['status'], 'degraded')
        for age in (-10, 121):
            self.state(age=age)
            self.assertEqual(b.get_gateway_health()['status'], 'unknown')

    def test_jobs_fallback_and_missed_alert(self):
        job = dict(id='missed', enabled=True, next_run_at='2000-01-01T00:00:00Z', last_delivery_error='token=private')
        for unverified, expected in ((False, 'failed'), (True, 'unverified')):
            job['last_delivery_unverified'] = unverified
            (self.home / 'cron' / 'jobs.json').write_text(json.dumps([job]))
            row = b.list_bot_jobs('alpha')['jobs'][0]
            self.assertEqual(row['delivery_status'], expected)
            self.assertEqual(row['missed_runs'], 1)
            self.assertNotIn('private', row['last_delivery_error'])
        with mock.patch.object(w, 'get_gateway_health', return_value={'status': 'healthy'}), mock.patch.object(w, 'get_bot_status', return_value={'status': 'healthy'}), mock.patch.object(w, 'list_bot_jobs', return_value={'jobs': [{'id': 'missed', 'missed': True, 'delivery_status': 'unknown'}]}):
            events = b.evaluate_alerts(['alpha'])['new_events']
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]['kind'], 'job_delivery')

    def test_template_admin_only_yaml_and_single_creation_audit(self):
        self.policy(allowed_bots=['draft'], allowed_tiers=['admin'],
                    bot_creation=dict(enabled=True, allowed_patterns=['draft'], auto_register=False))
        original = self.native
        def native(code, payload=None, **kwargs):
            if code == b.CREATE_PROFILE_CODE:
                self.profile(payload['name'])
                return {'ok': True}
            return original(code, payload, **kwargs)
        with mock.patch.object(b, '_run_hermes', side_effect=native):
            result = b.create_bot_from_template('mail-radar', 'draft', provider='new', model='m1', dry_run=False)
        self.assertTrue(result['applied'])
        content = (b.PROFILES / 'draft' / 'config.yaml').read_text()
        self.assertFalse(content.lstrip().startswith('{'))
        self.assertEqual(self.load(b.PROFILES / 'draft' / 'config.yaml')['enabled_toolsets'], [])
        receipts = [json.loads(line) for line in (b.BASE / 'audit.jsonl').read_text().splitlines()]
        self.assertNotIn('create_bot', [r['action'] for r in receipts])

    def test_archive_null_metadata_and_closed_operations(self):
        for meta in ({'ui_meta': None}, {'ui_meta': {'hermes-bots': None}}):
            (self.home / 'profile.yaml').write_text(json.dumps(meta))
            self.assertTrue(b.archive_bot('alpha', dry_run=False)['applied'])
            content = (self.home / 'profile.yaml').read_text()
            self.assertFalse(content.lstrip().startswith('{'))
            self.assertTrue(self.load(self.home / 'profile.yaml')['ui_meta']['hermes-bots']['archived'])
        with v.database('operations') as db:
            db.execute("INSERT INTO operations (bot,request_id,status) VALUES ('alpha','pending','running')")
        with mock.patch.object(b, '_read_sqlite', side_effect=b.BridgeError('WAL unavailable')):
            result = b.pause_bot('alpha', dry_run=False)
        self.assertTrue(result['applied'])
        self.assertEqual(result['in_flight'], [])
        self.assertIn('could not be verified', result['activity_note'])

    def test_global_admin_denied_and_global_read_audit_visible(self):
        self.policy(allowed_tiers=['read'], bots={'alpha': {'allowed_tiers': ['read', 'admin']}})
        with self.assertRaises(b.BridgeError):
            b.plan_hermes_upgrade()
        w.record_audit('', 'global-receipt', 'admin')
        self.assertIn('global-receipt', [r['action'] for r in b.get_audit_log()['receipts']])
        self.assertNotIn('global-receipt', [r['action'] for r in b.get_audit_log('alpha')['receipts']])
        self.policy(allowed_tiers=[], bots={'alpha': {'allowed_tiers': ['read']}})
        self.assertNotIn('global-receipt', [r['action'] for r in b.get_audit_log()['receipts']])

    def test_runs_started_status_and_terminal_sync(self):
        (self.home / '.env').write_text('API_SERVER_KEY=valid-key-0123456789\n')
        started = {'run_id': 'run_live_1', 'status': 'started'}
        completed = {
            'run_id': 'run_live_1',
            'session_id': 'run_live_1',
            'status': 'completed',
            'model': 'deepseek-v4.1-flash',
            'runtime': {'provider': '', 'model': ''},
            'output': 'CANARY_OK',
        }
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock, side_effect=[started, completed]) as api:
            first = asyncio.run(b.ask_bot('alpha', 'say ok', request_id='req-live-1', provider='opencode-go', model='deepseek-v4.1-flash'))
            self.assertEqual(first['status'], 'running')
            self.assertFalse(first['reconcile_required'])
            polled = asyncio.run(b.get_bot_run('alpha', 'run_live_1'))
            self.assertEqual(polled['status'], 'completed')
            replayed = asyncio.run(b.ask_bot('alpha', 'say ok', request_id='req-live-1', provider='opencode-go', model='deepseek-v4.1-flash'))
        self.assertEqual(api.await_count, 2)
        self.assertTrue(replayed['replayed'])
        self.assertEqual(replayed['status'], 'completed')
        self.assertEqual(replayed['session_id'], 'run_live_1')
        self.assertEqual(replayed['actual_model'], 'deepseek-v4.1-flash')
        self.assertEqual(replayed['result'], 'CANARY_OK')


class ConversationTimeoutTests(Wave4Tests):
    def test_extended_chat_timeout(self):
        self.session()
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock, return_value={'response': 'done'}) as api:
            self.send()
        self.assertGreaterEqual(api.call_args.kwargs['timeout'], 120)


# Reuse fixtures without collecting inherited acceptance cases again.
for _case, _base in ((ReviewFixTests, Wave1Tests), (ConversationTimeoutTests, Wave4Tests)):
    for _name in dir(_base):
        if _name.startswith('test_') and _name not in vars(_case):
            setattr(_case, _name, None)
del Wave1Tests, Wave4Tests, _case, _base
