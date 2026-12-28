"""Wave 4 boundaries: temporary stores and mocked transport/upgrade evidence only."""
import json
import sqlite3
from unittest import mock
from test_wave1 import Wave1Tests
import bridge as b
import wave1 as w
import wave2 as v
import wave4 as x


class Wave4Tests(Wave1Tests):
    def setUp(self):
        super().setUp()
        (self.home / '.env').write_text('API_SERVER_KEY=existing-key-0123456789\n')

    def session(self, **changes):
        path = self.home / 'state.db'
        with sqlite3.connect(path) as db:
            db.execute('CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, source TEXT, title TEXT, hidden INTEGER, archived INTEGER, model TEXT, model_config TEXT)')
            row = dict(id='owned', source='api_server', title='Task', hidden=0, archived=0, model='m0', model_config='{"provider":"old"}')
            row.update(changes)
            db.execute('INSERT OR REPLACE INTO sessions VALUES (?,?,?,?,?,?,?)', list(row.values()))

    def send(self, **kwargs):
        return self.call(b.send_to_conversation('alpha', 'owned', 'hello', request_id='reply-one', **kwargs))

    def test_ownership_zero_network(self):
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock) as api:
            self.assertEqual(self.send()['code'], 'unsafe_operation_blocked')
            for source in ('cli', 'tui', 'desktop', 'discord', 'telegram', 'slack', 'tool', 'unknown', None):
                self.session(source=source)
                self.assertEqual(self.send()['status'], 'blocked')
                self.assertEqual(self.call(b.ask_bot('alpha', 'hello', session_id='owned'))['code'], 'unsafe_operation_blocked')
            for changes in (dict(title='Bot Chat'), dict(hidden=1), dict(archived=1), dict(hidden=None)):
                self.session(**changes)
                self.assertEqual(self.send()['code'], 'unsafe_operation_blocked')
            self.session(id='other')
            self.assertEqual(self.call(b.send_to_conversation('alpha', 'missing', 'hello'))['code'], 'session_not_found')
        api.assert_not_called()

    def test_unverifiable_schema_and_key(self):
        with sqlite3.connect(self.home / 'state.db') as db:
            db.execute('CREATE TABLE sessions (id TEXT)')
            db.execute("INSERT INTO sessions VALUES ('owned')")
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock) as api:
            self.assertEqual(self.send()['code'], 'unsafe_operation_blocked')
            (self.home / 'state.db').unlink()
            self.session()
            (self.home / '.env').unlink()
            self.assertEqual(self.send()['code'], 'api_key_missing')
            self.assertEqual(self.call(b.set_session_model('alpha', 'owned', 'old', 'm0', False))['code'], 'api_key_missing')
        api.assert_not_called()
        self.assertFalse((self.home / '.env').exists())

    def test_reply_policy_replay_and_conflict(self):
        self.session()
        self.policy()
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock, return_value=dict(session_id='owned', response='done', runtime=dict(provider='old', model='m0', model_lock='confirmed'))) as api:
            self.assertEqual(self.send(provider='bad', model='bad')['code'], 'model_not_allowed')
            self.assertEqual(self.send(strict_model_lock=True)['code'], 'model_lock_requires_provider_and_model')
            first = self.send(provider='old', model='m0', strict_model_lock=True)
            second = self.send(provider='old', model='m0', strict_model_lock=True)
            conflict = self.call(b.send_to_conversation('alpha', 'owned', 'changed', request_id='reply-one'))
        self.assertEqual(api.call_count, 1)
        self.assertEqual(api.call_args.args, ('alpha', 'POST', '/api/sessions/owned/chat'))
        self.assertTrue(api.call_args.kwargs['existing_only'])
        self.assertEqual(api.call_args.kwargs['payload'], dict(message='hello', provider='old', model='m0', require_model_lock=True))
        self.assertEqual([first[k] for k in ('session_id', 'status', 'actual_provider', 'actual_model', 'model_lock', 'result')], ['owned', 'completed', 'old', 'm0', 'confirmed', 'done'])
        self.assertTrue(second['replayed'])
        self.assertEqual(conflict['code'], 'idempotency_key_conflict')
        self.assertEqual(first['audit']['action'], 'send_to_conversation')
        self.assertIn('send_to_conversation', (b.BASE / 'audit.jsonl').read_text())

    def test_ask_existing_owned_routes(self):
        self.session()
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock, return_value=dict(response='ok')) as api:
            result = self.call(b.ask_bot('alpha', 'hello', session_id='owned'))
        self.assertEqual(result['session_id'], 'owned')
        self.assertEqual(result['status'], 'completed')
        self.assertIn('/owned/chat', api.call_args.args[2])

    def test_retarget_and_transport_drop_never_resend(self):
        self.session()
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock, return_value=dict(session_id='foreign', response='bad')) as api:
            result = self.send()
            replay = self.send()
        self.assertEqual(api.call_count, 1)
        self.assertEqual(result['code'], 'target_retargeted')
        self.assertEqual(replay['code'], 'target_retargeted')
        self.assertEqual(result['session_id'], 'owned')
        self.assertEqual(result['status'], 'unknown')
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock, side_effect=TimeoutError('Bearer secret')) as api:
            first = self.call(b.send_to_conversation('alpha', 'owned', 'hello', 'drop'))
            second = self.call(b.send_to_conversation('alpha', 'owned', 'hello', 'drop'))
        self.assertEqual(api.call_count, 1)
        self.assertEqual(first['status'], 'unknown')
        self.assertTrue(second['reconcile_required'])
        self.assertNotIn('Bearer secret', json.dumps(first))
        with v.database('operations') as db:
            self.assertEqual(db.execute("SELECT status FROM operations WHERE request_id='drop'").fetchone()[0], 'unknown')

    def test_session_model_preview_apply_and_denials(self):
        self.session()
        self.policy()
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock, return_value=dict(session_id='owned', model='m1', provider='new')) as api:
            preview = self.call(b.set_session_model('alpha', 'owned', 'new', 'm1'))
            api.assert_not_called()
            self.assertEqual(preview['current']['model'], 'm0')
            self.assertEqual(preview['requested'], dict(provider='new', model='m1'))
            applied = self.call(b.set_session_model('alpha', 'owned', 'new', 'm1', False))
            self.assertEqual(applied['status'], 'applied')
            self.assertEqual(api.call_args.args[2], '/api/sessions/owned/model')
            self.assertEqual(api.call_args.kwargs['payload'], dict(provider='new', model='m1', require_model_lock=True))
            self.assertEqual(self.call(b.set_session_model('alpha', 'owned', 'bad', 'x'))['code'], 'model_not_allowed')
            self.session(source='desktop')
            self.assertEqual(self.call(b.set_session_model('alpha', 'owned', 'new', 'm1', False))['code'], 'unsafe_operation_blocked')
            self.assertEqual(api.call_count, 1)
        with sqlite3.connect(self.home / 'state.db') as db:
            self.assertEqual(db.execute('SELECT model FROM sessions').fetchone()[0], 'm0')

    def plan(self):
        self.state(update_channel='stable')
        with mock.patch.object(x, '_collect_upgrade_evidence', return_value=dict(candidate_sha='a' * 40, candidate_version='1.1', stable_changes=['fix Bearer private'], preview_changes=['sk-private'])):
            return b.plan_hermes_upgrade()

    def test_plan_persistence_redaction_and_validation(self):
        plan = self.plan()
        saved = json.loads((b.BASE / 'upgrade_plans' / (plan['plan_id'] + '.json')).read_text())
        self.assertEqual(saved['candidate_sha'], 'a' * 40)
        self.assertEqual(saved['installed_sha'], 'synthetic')
        self.assertEqual(saved['installed_channel'], 'stable')
        self.assertTrue(saved['requires_operator_approval'])
        self.assertFalse(saved['auto_upgrade_allowed'])
        self.assertEqual(saved['status'], 'pending_operator_approval')
        self.assertNotIn('private', json.dumps(saved))
        self.assertIn('plan_hermes_upgrade', (b.BASE / 'audit.jsonl').read_text())
        for kwargs in (dict(target_channel='evil'), dict(candidate_sha='--exec=bad')):
            with self.assertRaises(b.BridgeError):
                b.plan_hermes_upgrade(**kwargs)
        with self.assertRaises(b.BridgeError):
            b.verify_hermes_upgrade('../escape')

    def test_upgrade_probe_fixed_readonly_commands(self):
        with mock.patch.object(x.subprocess, 'run', return_value=mock.Mock(returncode=0, stdout='a' * 40)) as run:
            x._collect_upgrade_evidence('stable', '', True)
        for call in run.call_args_list:
            argv = call.args[0]
            self.assertEqual(argv[:3], ['git', '-C', str(b.HERMES_AGENT)])
            self.assertIn(argv[3], ('rev-parse', 'log'))
            self.assertEqual(call.kwargs['timeout'], 5)
            self.assertFalse(call.kwargs.get('shell', False))
        with mock.patch.object(x.subprocess, 'run', side_effect=OSError('unavailable')):
            self.assertEqual(x._collect_upgrade_evidence('main', '', False)['candidate_sha'], '')

    def test_verify_matching_stale_mismatch_and_canary(self):
        plan = self.plan()
        self.state(code_sha='a' * 40, code_version='1.1')
        with mock.patch.object(w, 'list_bot_jobs', return_value=dict(jobs=[dict(id='canary', last_run_at='2026', execution_status='completed', delivery_status='delivered')])):
            self.assertEqual(b.verify_hermes_upgrade(plan['plan_id'], 'alpha')['verdict'], 'VERIFIED')
            self.state(age=1000, code_sha='a' * 40)
            self.assertEqual(b.verify_hermes_upgrade(plan['plan_id'], 'alpha')['verdict'], 'UNKNOWN')
            self.state(code_sha='b' * 40)
            self.assertEqual(b.verify_hermes_upgrade(plan['plan_id'], 'alpha')['verdict'], 'DEGRADED')
            self.state(code_sha='a' * 40, code_version='1.1', served_profiles=['alpha'])
            self.assertEqual(b.verify_hermes_upgrade(plan['plan_id'], 'alpha')['verdict'], 'DEGRADED')
        self.state(code_sha='a' * 40, code_version='1.1')
        with mock.patch.object(w, 'list_bot_jobs', return_value=dict(jobs=[dict(delivery_status='failed')])):
            self.assertEqual(b.verify_hermes_upgrade(plan['plan_id'], 'alpha')['verdict'], 'DEGRADED')
        with mock.patch.object(w, 'list_bot_jobs', return_value=dict(jobs=[])):
            self.assertEqual(b.verify_hermes_upgrade(plan['plan_id'], 'alpha')['verdict'], 'PARTIAL')
        self.assertEqual(b.verify_hermes_upgrade()['verdict'], 'PARTIAL')
        self.policy(allowed_bots=['alpha', 'missing'])
        self.assertIn('missing', b.verify_hermes_upgrade()['checks']['served_profiles']['missing'])
        with mock.patch.object(w, 'list_bot_jobs', side_effect=b.BridgeError('unavailable')):
            self.assertEqual(b.verify_hermes_upgrade(plan['plan_id'], 'alpha')['checks']['canary']['status']['status'], 'unknown')

    def test_registration_tiers_and_cross_target_conflict(self):
        names = ('send_to_conversation', 'set_session_model', 'plan_hermes_upgrade',
                 'verify_hermes_upgrade', 'get_alert_delivery_readiness')
        registered = self.call(b.mcp.list_tools())
        self.assertTrue(set(names).issubset({tool.name for tool in registered}))
        self.policy(allowed_tiers=['read'])
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock) as api, mock.patch.object(x, '_collect_upgrade_evidence') as probe:
            with self.assertRaises(b.BridgeError):
                self.send()
            with self.assertRaises(b.BridgeError):
                self.call(b.set_session_model('alpha', 'owned', 'old', 'm0'))
            with self.assertRaises(b.BridgeError):
                b.plan_hermes_upgrade()
        api.assert_not_called()
        probe.assert_not_called()
        self.policy()
        self.session()
        self.session(id='other')
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock, return_value=dict(response='ok')) as api:
            self.send()
            result = self.call(b.send_to_conversation('alpha', 'other', 'hello', request_id='reply-one'))
        self.assertEqual(api.call_count, 1)
        self.assertEqual(result['code'], 'idempotency_key_conflict')

    def test_verify_is_readonly_and_readiness_corrupt_store_unknown(self):
        plan = self.plan()
        self.state(code_sha='a' * 40, code_version='1.1')
        before = {p: p.read_bytes() for p in self.root.rglob('*') if p.is_file()}
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock) as api:
            b.verify_hermes_upgrade(plan['plan_id'], 'alpha')
        api.assert_not_called()
        self.assertEqual(before, {p: p.read_bytes() for p in self.root.rglob('*') if p.is_file()})
        (b.BASE / 'incidents.db').write_text('not sqlite')
        ready = b.get_alert_delivery_readiness()
        self.assertIsNone(ready['open_incident_count'])
        self.assertIsNone(ready['latest_cursor'])
        self.assertEqual(ready['incident_store'], 'unavailable')

    def test_readiness_counts_cursor_policy_and_readonly(self):
        empty = b.get_alert_delivery_readiness()
        self.assertEqual(empty['latest_cursor'], 0)
        self.assertFalse((b.BASE / 'incidents.db').exists())
        with v.database('incidents') as db:
            v.transition(db, 'alpha', 'test', 'alpha:test', False, threshold=1)
            v.transition(db, 'beta', 'test', 'beta:test', False, threshold=1)
        path = b.BASE / 'incidents.db'
        before = path.read_bytes()
        ready = b.get_alert_delivery_readiness()
        self.assertEqual(ready['transport'], 'stdio')
        self.assertFalse(ready['unprompted_server_to_chat_push'])
        self.assertTrue(ready['external_heartbeat_observer_required'])
        self.assertEqual(ready['open_incident_count'], 2)
        self.assertEqual(ready['latest_cursor'], 2)
        self.assertEqual(before, path.read_bytes())
        self.policy()
        ready = b.get_alert_delivery_readiness()
        self.assertEqual(ready['open_incident_count'], 1)
        self.assertEqual(ready['latest_cursor'], 1)


    def test_create_conversation_success_and_validation(self):
        self.policy()
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock, return_value=dict(id='side-1', title='People Radar Thread')) as api:
            created = self.call(b.create_conversation('alpha', title='People Radar Thread', provider='old', model='m0'))
        self.assertEqual(created['status'], 'created')
        self.assertEqual(created['session_id'], 'side-1')
        self.assertEqual(created['title'], 'People Radar Thread')
        self.assertEqual(created['source'], 'api_server')
        self.assertEqual(api.call_args.args[1:3], ('POST', '/api/sessions'))
        with self.assertRaises(b.BridgeError):
            self.call(b.create_conversation('alpha', title='bad\nline'))
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock) as api:
            blocked = self.call(b.create_conversation('alpha', title='Bad Model', provider='bad', model='bad'))
            self.assertEqual(blocked['code'], 'model_not_allowed')
            (self.home / '.env').unlink()
            no_key = self.call(b.create_conversation('alpha', title='No Key'))
            self.assertEqual(no_key['code'], 'api_key_missing')
        api.assert_not_called()

    def test_target_main_resolves_gateway_authority_and_never_guesses_by_title(self):
        # Title-only 'Bot Chat' without canonical marker or ui_meta binding must be refused.
        title_only = dict(sessions=[dict(id='fake-main', title='Bot Chat', hidden=0, archived=0)])
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock, return_value=title_only) as api:
            res = self.call(b.send_to_conversation('alpha', '', 'ping main', request_id='main-1', target='main'))
        self.assertEqual(res['status'], 'blocked')
        self.assertEqual(res['code'], 'main_session_not_found')
        self.assertEqual(api.call_count, 1)

        # Multiple canonical candidates -> ambiguous_main_session
        ambiguous = dict(sessions=[
            dict(id='main-a', title='Bot Chat', is_bot_chat=True, hidden=0, archived=0),
            dict(id='main-b', title='Bot Chat', is_bot_chat=True, hidden=0, archived=0),
        ])
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock, return_value=ambiguous):
            res = self.call(b.ask_bot('alpha', 'ping main', request_id='main-2', target='main'))
        self.assertEqual(res['code'], 'ambiguous_main_session')

        # Policy opt-out blocks main chat with zero network calls
        self.policy(allow_bot_chat=False)
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock) as api:
            res = self.call(b.send_to_conversation('alpha', '', 'ping main', request_id='main-3', target='main'))
        self.assertEqual(res['code'], 'bot_chat_policy_denied')
        api.assert_not_called()

        # Gateway canonical marker succeeds + idempotent replay sends once
        self.policy(allow_bot_chat=True)
        calls = []
        async def fake_api(bot, method, path, **kwargs):
            calls.append((method, path, kwargs.get('payload')))
            if method == 'GET' and path == '/api/sessions':
                return dict(sessions=[dict(id='canon-main', title='Bot Chat', is_bot_chat=True, hidden=0, archived=0)])
            return dict(run_id='run-main-1', session_id='canon-main', status='queued', delivery='queued', message_id='msg-m1')

        with mock.patch.object(b, '_api', side_effect=fake_api):
            mismatch = self.call(b.send_to_conversation('alpha', 'wrong-id', 'hi', request_id='main-mm', target='main'))
            self.assertEqual(mismatch['code'], 'session_mismatch')
            first = self.call(b.ask_bot('alpha', 'hello main', request_id='main-ok', target='main', if_busy='queue'))
            second = self.call(b.ask_bot('alpha', 'hello main', request_id='main-ok', target='main', if_busy='queue'))
        self.assertEqual(first['session_id'], 'canon-main')
        self.assertEqual(first['run_id'], 'run-main-1')
        self.assertEqual(first['status'], 'queued')
        self.assertEqual(first['delivery'], 'queued')
        self.assertEqual(first['message_id'], 'msg-m1')
        self.assertEqual(first['target'], 'main')
        self.assertTrue(second['replayed'])
        self.assertEqual(sum(1 for m, p, _ in calls if m == 'POST' and p == '/v1/runs'), 1)

        # Profile ui_meta canonical binding matched against visible gateway session also works
        (self.home / 'profile.yaml').write_text(json.dumps({
            'ui_meta': {'hermes-bots': {'alpha': {'bot_chat_session_id': 'bound-main'}}},
        }))
        async def fake_api_bound(bot, method, path, **kwargs):
            if method == 'GET' and path == '/api/sessions':
                return dict(sessions=[dict(id='bound-main', title='Bot Chat', hidden=0, archived=0)])
            return dict(run_id='run-bound-1', session_id='bound-main', status='admitted', delivery='started', message_id='msg-b1')
        with mock.patch.object(b, '_api', side_effect=fake_api_bound):
            res = self.call(b.send_to_conversation('alpha', '', 'via ui_meta', request_id='main-bound', target='main'))
        self.assertEqual(res['session_id'], 'bound-main')
        self.assertEqual(res['status'], 'admitted')
        self.assertEqual(res['delivery'], 'started')

    def test_target_new_creates_named_session_and_is_idempotent(self):
        with self.assertRaises(b.BridgeError):
            self.call(b.ask_bot('alpha', 'hi', session_id='owned', target='new'))
        calls = []
        async def fake_api(bot, method, path, **kwargs):
            calls.append((method, path, kwargs.get('payload')))
            if method == 'POST' and path == '/api/sessions':
                return dict(id='new-side-1', title=kwargs['payload']['title'])
            return dict(run_id='run-new-1', session_id='new-side-1', status='running', delivery='started', message_id='msg-n1')
        with mock.patch.object(b, '_api', side_effect=fake_api):
            first = self.call(b.ask_bot('alpha', 'research topic', request_id='new-req-1', target='new', title='People Radar'))
            second = self.call(b.ask_bot('alpha', 'research topic', request_id='new-req-1', target='new', title='People Radar'))
            conflict = self.call(b.ask_bot('alpha', 'different message', request_id='new-req-1', target='new', title='People Radar'))
        self.assertEqual(first['target'], 'new')
        self.assertEqual(first['title'], 'People Radar')
        self.assertEqual(first['session_id'], 'new-side-1')
        self.assertEqual(first['run_id'], 'run-new-1')
        self.assertEqual(first['delivery'], 'started')
        self.assertEqual(first['message_id'], 'msg-n1')
        self.assertTrue(second['replayed'])
        self.assertEqual(conflict['http_status'], 409)
        self.assertEqual(len(calls), 2)

    def test_target_existing_if_busy_and_refusal(self):
        self.session()
        with self.assertRaises(b.BridgeError):
            self.call(b.ask_bot('alpha', 'hi', target='existing'))
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock, return_value=dict(
            run_id='run-busy-1', session_id='owned', status='running', delivery='steered', message_id='msg-s1'
        )) as api:
            res = self.call(b.ask_bot('alpha', 'pivot focus', request_id='busy-1', session_id='owned', target='existing', if_busy='steer'))
        self.assertEqual(res['run_id'], 'run-busy-1')
        self.assertEqual(res['delivery'], 'steered')
        self.assertEqual(res['message_id'], 'msg-s1')
        self.assertEqual(api.call_args.args[1:3], ('POST', '/v1/runs'))
        self.assertEqual(api.call_args.kwargs['payload']['if_busy'], 'steer')

# Reuse fixture methods without rerunning inherited Wave 1 cases in this module.
for _name in list(vars(Wave1Tests)):
    if _name.startswith('test_') and _name not in vars(Wave4Tests):
        setattr(Wave4Tests, _name, None)
del Wave1Tests
