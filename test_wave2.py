"""Wave 2 acceptance: synthetic profiles, transports and durable stores only."""
import asyncio
import json
import sqlite3
import unittest
from unittest import mock
from test_wave1 import Wave1Tests
import bridge as b
import wave1 as w
import wave2 as v


class Wave2Tests(Wave1Tests):
    # Reuse isolated fixtures, without inheriting the Wave 1 test cases below.
    def setUp(self):
        super().setUp()
        (self.home / '.env').write_text('API_SERVER_KEY=existing-key-0123456789\n')

    def dispatch(self, **kwargs):
        return self.call(b.ask_bot('alpha', 'hello', request_id='one', **kwargs))

    def test_runs_replay_conflict_and_reopen(self):
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock, return_value=dict(run_id='run_1', session_id='s1', status='completed', output='done')) as api:
            first = self.dispatch(provider='old', model='m0')
            second = self.dispatch(provider='old', model='m0')
            conflict = self.call(b.ask_bot('alpha', 'changed', request_id='one'))
        self.assertEqual(api.call_count, 1)
        self.assertTrue(api.call_args.kwargs['existing_only'])
        self.assertEqual(api.call_args.kwargs['request_id'], 'one')
        self.assertNotIn('session_id', api.call_args.kwargs['payload'])
        self.assertEqual(first['result'], 'done')
        self.assertTrue(second['replayed'])
        self.assertEqual(conflict['http_status'], 409)
        with v.database('operations') as db:
            self.assertEqual(db.execute('SELECT status FROM operations').fetchone()[0], 'completed')

    def test_policy_and_explicit_session_no_dispatch(self):
        self.policy()
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock) as api:
            self.assertEqual(self.dispatch(provider='bad', model='bad')['code'], 'model_not_allowed')
            self.assertEqual(self.dispatch(session_id='external')['code'], 'unsafe_operation_blocked')
            self.assertEqual(self.dispatch(strict_model_lock=True)['code'], 'model_lock_requires_provider_and_model')
        api.assert_not_called()

    def test_missing_key_is_readonly(self):
        (self.home / '.env').unlink()
        with mock.patch.object(b, 'api_key', side_effect=AssertionError('provision')), mock.patch.object(b.httpx, 'AsyncClient', side_effect=AssertionError('network')):
            self.assertEqual(self.dispatch()['code'], 'api_key_missing')
            for coro in (b.get_bot_run('alpha', 'run_1'), b.stop_bot_run('alpha', 'run_1'), b.approve_bot_run('alpha', 'run_1', 'a1', 'deny')):
                self.assertEqual(self.call(coro)['code'], 'api_key_missing')
        self.assertFalse((self.home / '.env').exists())

    def test_locked_runtime_and_persist_before_send(self):
        async def transport(bot, method, path, **kwargs):
            if path == '/api/sessions':
                return dict(session_id='owned')
            with v.database('operations') as db:
                self.assertEqual(db.execute('SELECT session_id FROM operations').fetchone()[0], 'owned')
            self.assertTrue(kwargs['payload']['require_model_lock'])
            return dict(status='completed', message=dict(role='assistant', content='locked answer'), runtime=dict(provider='old', model='m0', model_lock='confirmed'))
        with mock.patch.object(b, '_api', side_effect=transport):
            result = self.dispatch(provider='old', model='m0', strict_model_lock=True)
        self.assertEqual(result['actual_provider'], 'old')
        self.assertEqual(result['model_lock'], 'confirmed')
        self.assertEqual(result['status'], 'completed')

    def test_locked_timeout_reconciles_without_resend(self):
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock, side_effect=[dict(session_id='owned'), TimeoutError('Bearer secret')]) as api:
            result = self.dispatch(provider='old', model='m0', strict_model_lock=True)
        self.assertEqual(result['status'], 'unknown')
        self.assertNotIn('Bearer secret', result['error'])
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock, return_value=dict(messages=[])) as api:
            retry = self.dispatch(provider='old', model='m0', strict_model_lock=True)
            self.assertEqual(api.call_args.args[1], 'GET')
        self.assertTrue(retry['reconcile_required'])
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock, return_value=dict(messages=[dict(role='assistant', content='finished')])):
            self.assertEqual(self.dispatch(provider='old', model='m0', strict_model_lock=True)['result'], 'finished')

    def test_runs_running_reconcile_and_control(self):
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock, return_value=dict(run_id='run_1', status='running')):
            self.dispatch()
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock, return_value=dict(status='completed', output='answer')) as api:
            result = self.dispatch()
            self.assertEqual(api.call_args.args[1], 'GET')
        self.assertEqual(result['result'], 'answer')
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock, return_value=dict(status='cancelled')):
            self.call(b.stop_bot_run('alpha', 'run_1'))
        with v.database('operations') as db:
            self.assertEqual(db.execute('SELECT status FROM operations').fetchone()[0], 'cancelled')
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock, return_value=dict(status='failed', error='sk-private')):
            self.call(b.get_bot_run('alpha', 'run_1'))
        with v.database('operations') as db:
            self.assertNotIn('sk-private', db.execute('SELECT error FROM operations').fetchone()[0])

    def test_approval_contract_and_invalid_arguments(self):
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock, return_value=dict(accepted=True)) as api:
            for decision in ('once', 'session', 'always', 'deny'):
                self.call(b.approve_bot_run('alpha', 'run_1', 'approval-1', decision))
                self.assertEqual(api.call_args.kwargs['payload'], dict(request_id='approval-1', choice=decision))
            before = api.call_count
            for approval, decision in (('', 'once'), ('a', 'bad')):
                with self.assertRaises(b.BridgeError):
                    self.call(b.approve_bot_run('alpha', 'run_1', approval, decision))
            self.assertEqual(api.call_count, before)

    def test_health_transitions_cursor_and_durable_reopen(self):
        with mock.patch.object(w, 'get_gateway_health', return_value=dict(status='healthy')), mock.patch.object(w, 'get_bot_status', return_value=dict(status='failed', error='token=private sk-private')) as health, mock.patch.object(w, 'list_bot_jobs', return_value=dict(jobs=[])):
            self.assertEqual(b.evaluate_alerts(['alpha'])['new_events'], [])
            opened = b.evaluate_alerts(['alpha'])
            self.assertEqual(len(opened['new_events']), 1)
            self.assertNotIn('private', opened['new_events'][0]['error'])
            self.assertEqual(b.evaluate_alerts(['alpha'])['new_events'], [])
            self.assertEqual(b.list_incidents()['count'], 1)
            health.return_value = dict(status='healthy')
            recovery = b.evaluate_alerts(['alpha'])
            self.assertEqual([e['event_type'] for e in recovery['new_events']], ['recovery'])
            self.assertEqual(b.evaluate_alerts(['alpha'])['new_events'], [])
            self.assertEqual(len(b.list_incidents(state='all', since_cursor=opened['next_cursor'])['events']), 1)
            self.assertEqual(b.list_incidents()['count'], 0)
            page = b.list_incidents(state='all', limit=1)
            self.assertEqual(len(b.list_incidents(state='all', since_cursor=page['next_cursor'])['events']), 1)

    def test_delivery_distinct_immediate_and_recovery(self):
        job = dict(id='recap', execution_status='completed', delivery_status='failed', last_delivery_error='Bearer private', last_successful_execution_at='2026-01-01')
        with mock.patch.object(w, 'get_gateway_health', return_value=dict(status='healthy')), mock.patch.object(w, 'get_bot_status', return_value=dict(status='healthy')), mock.patch.object(w, 'list_bot_jobs', return_value=dict(jobs=[job])):
            opened = b.evaluate_alerts(['alpha'])['new_events']
            self.assertEqual([e['kind'] for e in opened], ['job_delivery'])
            self.assertEqual(opened[0]['last_good_at'], '2026-01-01')
            self.assertEqual(b.evaluate_alerts(['alpha'])['new_events'], [])
            job['delivery_status'] = 'delivered'
            self.assertEqual([e['event_type'] for e in b.evaluate_alerts(['alpha'])['new_events']], ['recovery'])
            self.assertEqual(b.evaluate_alerts(['alpha'])['new_events'], [])

    def test_incident_policy_filter(self):
        with v.database('incidents') as db:
            v.transition(db, 'beta', 'bot_health', 'beta', False, threshold=1)
        self.policy()
        self.assertEqual(b.list_incidents(state='all')['events'], [])

    def test_unknown_runs_without_id_never_resubmit(self):
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock, return_value=dict(error='timeout')) as api:
            self.assertTrue(self.dispatch()['reconcile_required'])
            self.assertTrue(self.dispatch()['reconcile_required'])
            self.assertEqual(api.call_count, 1)

    def test_terminal_failure_is_cached(self):
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock, return_value=dict(status='failed', error='sk-private')) as api:
            self.dispatch()
            retry = self.dispatch()
            self.assertEqual(api.call_count, 1)
            self.assertTrue(retry['replayed'])
            self.assertNotIn('sk-private', retry['error'])

    def test_native_delivery_incident_and_missed_runs(self):
        job = dict(id='recap', execution_status='completed', delivery_status='unknown')
        native = [dict(job_id='recap', state='open', failure_type='delivery_failed', error='token=private')]
        with mock.patch.object(w, 'get_gateway_health', return_value=dict(status='healthy')), mock.patch.object(w, 'get_bot_status', return_value=dict(status='healthy')), mock.patch.object(w, 'list_bot_jobs', return_value=dict(jobs=[job])), mock.patch.object(w, 'ledger', return_value=native):
            self.assertEqual(b.evaluate_alerts(['alpha'])['new_events'][0]['kind'], 'job_delivery')
            self.assertEqual(b.evaluate_alerts(['alpha'])['new_events'], [])
            job['delivery_status'] = 'delivered'
            self.assertEqual(b.evaluate_alerts(['alpha'])['new_events'][0]['event_type'], 'recovery')
            native.clear()
            job.update(delivery_status='unknown', missed_runs=1)
            self.assertEqual(b.evaluate_alerts(['alpha'])['new_events'][0]['kind'], 'job_delivery')

    def test_invalid_filters_and_request(self):
        for kwargs in (dict(state='bad'), dict(limit=0), dict(since_cursor=-1)):
            with self.assertRaises(b.BridgeError):
                b.list_incidents(**kwargs)
        with self.assertRaises(b.BridgeError):
            self.call(b.ask_bot('alpha', 'hello', request_id='invalid space'))
        with self.assertRaises(b.BridgeError):
            self.call(b.get_bot_run('alpha', '../bad'))


    def test_ask_bot_if_busy_and_distinct_run_states(self):
        for state, expected in (
            ('queued', 'queued'), ('admitted', 'admitted'), ('accepted', 'admitted'),
            ('running', 'running'), ('completed', 'completed'), ('failed', 'failed'),
            ('cancelled', 'cancelled'), ('mystery', 'unknown'),
        ):
            self.assertEqual(v.project({'status': state})['status'], expected)
        with self.assertRaises(b.BridgeError):
            self.call(b.ask_bot('alpha', 'hi', if_busy='explode'))
        with self.assertRaises(b.BridgeError):
            self.call(b.ask_bot('alpha', 'hi', target='invalid'))
        for policy_val, delivery_val in (('queue', 'queued'), ('steer', 'steered'), ('interrupt', 'interrupted')):
            with mock.patch.object(b, '_api', new_callable=mock.AsyncMock, return_value=dict(
                run_id='run_' + policy_val, session_id='sess_' + policy_val,
                status='queued' if policy_val == 'queue' else 'running',
                delivery=delivery_val, message_id='msg_' + policy_val,
            )) as api:
                res = self.call(b.ask_bot('alpha', 'busy msg', request_id='req-' + policy_val, if_busy=policy_val))
            self.assertEqual(res['delivery'], delivery_val)
            self.assertEqual(res['message_id'], 'msg_' + policy_val)
            self.assertEqual(api.call_args.kwargs['payload']['if_busy'], policy_val)

    def test_resolve_unknown_bot_run_fail_closed_and_reconcile(self):
        # Record an unknown operation with a run_id
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock, return_value=dict(run_id='run_u1', status='unknown')):
            unk = self.call(b.ask_bot('alpha', 'did it land?', request_id='req-unk-1'))
        self.assertEqual(unk['status'], 'unknown')
        self.assertTrue(unk['reconcile_required'])

        # Fail-closed when gateway errors
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock, return_value=dict(error='gateway timeout', http_status=504)):
            still_unk = self.call(b.resolve_unknown_bot_run('alpha', request_id='req-unk-1', resolution='reconcile'))
        self.assertEqual(still_unk['status'], 'unknown')
        self.assertFalse(still_unk['resolved'])
        self.assertTrue(still_unk['reconcile_required'])

        # Confirmed terminal resolution clears reconcile_required without resending
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock, return_value=dict(
            run_id='run_u1', status='completed', output='confirmed answer',
        )) as api:
            resolved = self.call(b.resolve_unknown_bot_run('alpha', request_id='req-unk-1', resolution='reconcile', reason='operator check'))
        self.assertEqual(resolved['status'], 'completed')
        self.assertTrue(resolved['resolved'])
        self.assertFalse(resolved['reconcile_required'])
        self.assertEqual(api.call_args.args[1:3], ('POST', '/v1/runs/run_u1/resolve-unknown'))

        # Missing run_id fails closed with run_id_unavailable
        with mock.patch.object(b, '_api', side_effect=RuntimeError('network drop')):
            no_rid = self.call(b.ask_bot('alpha', 'dropped', request_id='req-norid'))
        self.assertEqual(no_rid['status'], 'unknown')
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock) as api:
            unres = self.call(b.resolve_unknown_bot_run('alpha', request_id='req-norid'))
        self.assertEqual(unres['code'], 'run_id_unavailable')
        self.assertTrue(unres['reconcile_required'])
        api.assert_not_called()

    def test_clarify_bot_run_success_and_validation(self):
        with self.assertRaises(b.BridgeError):
            self.call(b.clarify_bot_run('alpha', 'run_1', '', 'yes'))
        with self.assertRaises(b.BridgeError):
            self.call(b.clarify_bot_run('alpha', 'run_1', 'clar-1', '   '))
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock, return_value=dict(
            accepted=True, status='running', run_id='run_1',
        )) as api:
            res = self.call(b.clarify_bot_run('alpha', 'run_1', 'clar-1', 'Use public sources only'))
        self.assertTrue(res['accepted'])
        self.assertEqual(api.call_args.args[1:3], ('POST', '/v1/runs/run_1/clarify'))
        self.assertEqual(api.call_args.kwargs['payload']['response'], 'Use public sources only')

# Fixture inheritance should not duplicate the Wave 1 suite.
for _name in list(vars(Wave1Tests)):
    if _name.startswith('test_') and _name not in Wave2Tests.__dict__:
        setattr(Wave2Tests, _name, None)
del Wave1Tests
