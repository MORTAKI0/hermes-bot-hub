"""Wave 7 tests using temporary profiles, boards and mocked HTTP."""
from contextlib import closing, redirect_stdout
from io import StringIO
import json
import os
import sqlite3
import unittest
from unittest import mock

import alert_pusher
import bridge as b
import test_wave1


class Wave7Tests(unittest.TestCase):
    load = test_wave1.Wave1Tests.load
    native = test_wave1.Wave1Tests.native
    yaml_native = test_wave1.Wave1Tests.yaml_native
    profile = test_wave1.Wave1Tests.profile
    policy = test_wave1.Wave1Tests.policy
    real_native = staticmethod(b._run_hermes)

    def setUp(self):
        test_wave1.Wave1Tests.setUp(self)
        patch = mock.patch.object(b, 'KANBAN_DB', self.root / 'kanban.db')
        patch.start()
        self.addCleanup(patch.stop)

    def test_skill_listing_never_runs_hermes(self):
        skill = self.home / 'skills' / 'check'
        skill.mkdir(parents=True)
        (skill / 'SKILL.md').write_text(
            '---\nname: "Check it"\ndescription: >-\n  Read this\n  before proceeding.\n---\n# Heading\n'
        )
        row, = b.list_bot_skills('alpha')['skills']
        self.assertEqual((row['name'], row['description']), ('Check it', 'Read this before proceeding.'))
        self.native_mock.assert_not_called()

    def seed_board(self):
        with closing(sqlite3.connect(b.KANBAN_DB)) as db, db:
            db.executescript("""
                CREATE TABLE tasks (id TEXT PRIMARY KEY, title TEXT, body TEXT, assignee TEXT,
                                    status TEXT, created_at INTEGER, result TEXT);
                CREATE TABLE task_comments (id INTEGER PRIMARY KEY, task_id TEXT, author TEXT,
                                            body TEXT, created_at INTEGER);
                CREATE TABLE task_runs (id INTEGER PRIMARY KEY, task_id TEXT, status TEXT,
                                        error TEXT, started_at INTEGER);
                INSERT INTO tasks VALUES ('alpha:1', 'Alpha', 'password=hunter2', 'alpha', 'ready', 1, '');
                INSERT INTO tasks VALUES ('beta:1', 'Beta', '', 'beta', 'ready', 2, '');
                INSERT INTO tasks VALUES ('global', 'Unassigned', '', NULL, 'todo', 3, '');
            """)
            db.execute("UPDATE tasks SET result=? WHERE id='alpha:1'", ('z' * 5000,))
            db.executemany("INSERT INTO task_comments VALUES (?, 'alpha:1', 'tester', 'Bearer secret-value', ?)",
                           [(i, i) for i in range(25)])
            db.executemany("INSERT INTO task_runs VALUES (?, 'alpha:1', 'failed', 'sk-dummy', ?)",
                           [(i, i) for i in range(15)])

    def test_card_list_and_history_use_scoped_read_and_redaction(self):
        self.assertFalse(b.list_kanban_cards()['kanban_db_present'])
        self.assertEqual(b.get_kanban_card('missing')['code'], 'card_not_found')
        self.seed_board()
        self.policy(allowed_tiers={'alpha': ['read']})
        original = b.KANBAN_DB.read_bytes()
        row, = b.list_kanban_cards(limit=1)['cards']
        self.assertEqual(row['id'], 'alpha:1')
        self.assertEqual(row['body'], 'password=[REDACTED]')
        self.assertEqual(len(row['result']), 4000)
        self.assertEqual(b.list_kanban_cards(' ALPHA ', 'todo')['count'], 0)
        result = b.get_kanban_card('alpha:1')
        self.assertEqual([x['id'] for x in result['comments']], list(range(24, 4, -1)))
        self.assertEqual([x['id'] for x in result['runs']], list(range(14, 4, -1)))
        self.assertNotIn('secret-value', json.dumps(result))
        self.assertNotIn('sk-dummy', json.dumps(result))
        self.assertEqual(b.KANBAN_DB.read_bytes(), original)
        for identifier in ('beta:1', 'global', '../invalid'):
            with self.subTest(identifier=identifier), self.assertRaises(b.BridgeError):
                b.get_kanban_card(identifier)
        with self.assertRaises(b.BridgeError):
            b.list_kanban_cards(limit=True)
        self.policy(allowed_tiers=['read'])
        self.assertEqual({x['id'] for x in b.list_kanban_cards()['cards']}, {'alpha:1', 'global'})

    def test_card_previews_and_operate_policy(self):
        self.policy(allowed_tiers={'alpha': ['operate']})
        result = b.create_kanban_card('New task', 'token=fake', 'alpha', provider='new', model='m1')
        self.assertEqual(result['card']['body'], 'token=[REDACTED]')
        self.assertFalse(result['applied'])
        self.assertFalse(b.KANBAN_DB.exists())
        for kwargs in ({}, {'assignee_bot': 'beta'},
                       {'assignee_bot': 'alpha', 'provider': 'denied', 'model': 'm1'},
                       {'assignee_bot': 'alpha', 'goal_max_turns': True}):
            with self.subTest(kwargs=kwargs), self.assertRaises(b.BridgeError):
                b.create_kanban_card('Title', 'Body', **kwargs)
        self.seed_board()
        diff = b.update_kanban_card('alpha:1', status='blocked', comment='password=fixture')
        self.assertEqual((diff['before']['status'], diff['after']['status']), ('ready', 'blocked'))
        self.assertEqual(diff['comment'], 'password=[REDACTED]')
        for kwargs in ({'assignee_bot': 'beta'}, {'assignee_bot': ''}, {'status': 'bogus'}):
            with self.subTest(kwargs=kwargs), self.assertRaises(b.BridgeError):
                b.update_kanban_card('alpha:1', **kwargs)
        with self.assertRaises(b.BridgeError):
            b.update_kanban_card('beta:1', assignee_bot='alpha')
        self.assertEqual(b.update_kanban_card('missing')['code'], 'card_not_found')
        self.native_mock.assert_not_called()

    def test_native_card_create_update_idempotency_and_audit(self):
        if not b.HERMES_PYTHON.is_file() or not (b.HERMES_AGENT / 'hermes_cli/kanban_db.py').is_file():
            self.skipTest('Local Hermes reference runtime unavailable')
        with mock.patch.dict(os.environ, {'HOME': str(self.root), 'PYTHONDONTWRITEBYTECODE': '1'},
                             clear=True), mock.patch.object(b, '_run_hermes', side_effect=self.real_native):
            self.policy(allowed_bots=['alpha', 'beta'], allowed_tiers={'alpha': ['operate', 'read'],
                                                                     'beta': ['operate', 'read']})
            first = b.create_kanban_card('Title', 'password=fixture', 'alpha',
                                         idempotency_key='retry', dry_run=False)
            card_id = first['card']['id']
            retry = b.create_kanban_card('Title', 'password=fixture', 'alpha',
                                         idempotency_key='retry', dry_run=False)
            self.assertEqual(retry['card']['id'], card_id)
            updated = b.update_kanban_card(card_id, 'beta', comment='token=fixture',
                                           status='blocked', dry_run=False)
            self.assertTrue(updated['applied'])
            self.assertEqual((updated['card']['status'], updated['card']['assignee']), ('blocked', 'beta'))
            self.assertEqual(b.get_kanban_card(card_id)['comments'][0]['body'], 'token=[REDACTED]')
            self.assertEqual(b.update_kanban_card(card_id, status='ready', dry_run=False)['card']['status'], 'ready')
            with self.assertRaises(b.BridgeError):
                b.create_kanban_card('Title', 'Body', 'alpha', idempotency_key='retry', dry_run=False)
            archived = b.update_kanban_card(card_id, status='archived', dry_run=False)
            self.assertEqual(archived['card']['status'], 'archived')
            receipt = (b.BASE / 'audit.jsonl').read_text()
            self.assertIn('"action": "update_kanban_card"', receipt)
            self.assertNotIn('token=fixture', receipt)
            self.assertNotIn('password=fixture', receipt)

    def test_loop_reads_preview_and_applies_using_native_boundary(self):
        self.assertEqual(b.list_bot_loops('alpha')['loops'], [])
        path = self.home / 'state.db'
        with closing(sqlite3.connect(path)) as db, db:
            db.execute('CREATE TABLE sessions (id TEXT)')
        self.assertEqual(b.list_bot_loops('alpha')['loops'], [])
        self.assertEqual(b.control_bot_loop('alpha', 'unknown', 'stop')['code'], 'loop_not_found')
        with closing(sqlite3.connect(path)) as db, db:
            db.execute('CREATE TABLE state_meta (key TEXT PRIMARY KEY, value TEXT)')
            db.executemany('INSERT INTO state_meta VALUES (?, ?)', [
                ('loop:session-1', json.dumps(dict(prompt='Bearer fixture', interval_seconds=30,
                                                  ticks_fired=2, times=4, next_due_at=42))),
                ('loop:invalid', '[broken'),
                ('goal:session-1', '{}'),
            ])
        loop, = b.list_bot_loops('alpha')['loops']
        self.assertEqual((loop['status'], loop['iteration'], loop['max_iterations']), ('active', 2, 4))
        self.assertEqual(loop['prompt_preview'], 'Bearer [REDACTED]')
        self.assertFalse(b.control_bot_loop('alpha', 'session-1', 'pause')['applied'])
        self.native_mock.assert_not_called()
        for action, status in [('pause', 'paused'), ('resume', 'active'), ('stop', 'cleared')]:
            self.native_mock.side_effect = None
            self.native_mock.return_value = {'status': status}
            result = b.control_bot_loop('alpha', 'session-1', action, 'fixture', dry_run=False)
            self.assertEqual(result['status'], status)
            code, payload = self.native_mock.call_args.args
            self.assertIn('LoopManager', code)
            self.assertEqual(payload, dict(home=str(self.home), session_id='session-1', action=action,
                                           reason='fixture'))
        self.assertEqual((b.BASE / 'audit.jsonl').read_text().count('"action": "control_bot_loop"'), 3)

    def test_loop_native_manager_persists_all_actions(self):
        if not b.HERMES_PYTHON.is_file() or not (b.HERMES_AGENT / 'hermes_cli/loops.py').is_file():
            self.skipTest('Local Hermes reference runtime unavailable')
        session = 'isolated-session'
        seed = """
import json, os, sys
p = json.load(sys.stdin)
os.environ['HERMES_HOME'] = p['home']
from hermes_cli.loops import LoopManager
manager = LoopManager(p['session_id'])
manager.set('Synthetic loop', interval_seconds=30)
manager.refresh()
print(json.dumps({'status': manager.state.status if manager.state else None}))
"""
        with mock.patch.dict(os.environ, {'HOME': str(self.root), 'PYTHONDONTWRITEBYTECODE': '1'},
                             clear=True), mock.patch.object(b, '_run_hermes', side_effect=self.real_native):
            self.assertEqual(self.real_native(seed, dict(home=str(self.home), session_id=session)),
                             {'status': 'active'})
            for action, expected in [('pause', 'paused'), ('resume', 'active'), ('stop', 'cleared')]:
                result = b.control_bot_loop('alpha', session, action, 'operator pause', dry_run=False)
                self.assertEqual(result['status'], expected)
                loop, = b.list_bot_loops('alpha')['loops']
                self.assertEqual(loop['status'], expected)
                if action == 'pause':
                    self.assertEqual(loop['paused_reason'], 'operator pause')

    def test_alert_dry_run_does_not_consume_incident_transition(self):
        with mock.patch.object(b.wave1, 'get_gateway_health', return_value={'status': 'unknown'}):
            self.assertEqual(b.evaluate_alerts(bots=[])['new_events'], [])
            preview = b.evaluate_alerts(bots=[], dry_run=True)['new_events']
            actual = b.evaluate_alerts(bots=[])['new_events']
        self.assertEqual([event['event_type'] for event in preview], ['opened'])
        self.assertEqual([event['event_type'] for event in actual], ['opened'])


class AlertPusherTests(unittest.TestCase):
    def setUp(self):
        self.webhook = 'https://discord.com/api/webhooks/synthetic/url-secret'
        self.deadman = 'https://monitor.invalid/another-secret'
        env = mock.patch.dict(os.environ, {'HERMES_ALERT_WEBHOOK_URL': self.webhook,
                                          'HERMES_DEADMAN_URL': self.deadman}, clear=True)
        env.start()
        self.addCleanup(env.stop)
        for attr, target in [('evaluate', mock.patch.object(b, 'evaluate_alerts')),
                             ('http', mock.patch.object(alert_pusher, 'request'))]:
            setattr(self, attr, target.start())
            self.addCleanup(target.stop)

    def events(self, *types):
        self.evaluate.return_value = dict(checked_at='now', new_events=[
            dict(bot='alpha', kind='bot_health', event_type=kind, last_good_at='yesterday',
                 error='password=fixture ' + self.webhook) for kind in types
        ])

    def test_healthy_sends_deadman_only(self):
        self.events()
        result = alert_pusher.run_once(90)
        self.evaluate.assert_called_once_with(stale_after_seconds=90)
        self.http.assert_called_once_with(self.deadman)
        self.assertEqual(result['webhook_sent'], 0)
        self.assertTrue(result['deadman_pinged'])

    def test_open_and_recovery_send_redacted_discord_posts(self):
        for kind in ('opened', 'recovery'):
            self.events(kind)
            self.http.reset_mock()
            result = alert_pusher.run_once()
            self.assertEqual(result['webhook_sent'], 1)
            post, ping = self.http.call_args_list
            url, payload = post.args
            self.assertEqual(url, self.webhook)
            self.assertIn(kind, payload['content'])
            self.assertNotIn('fixture', payload['content'])
            self.assertNotIn(self.webhook, payload['content'])
            self.assertEqual(ping, mock.call(self.deadman))

    def test_generic_and_failure_summary_hide_endpoints(self):
        os.environ['HERMES_ALERT_WEBHOOK_URL'] = 'https://generic.invalid/private'
        self.events('opened')
        self.http.side_effect = [OSError(self.webhook), None]
        result = alert_pusher.run_once()
        self.assertEqual(self.http.call_args_list[0].args[1]['event_type'], 'opened')
        self.assertEqual(result['error'], 'webhook_delivery_failed')
        self.assertTrue(result['deadman_pinged'])
        self.assertNotIn(self.webhook, json.dumps(result))

    def test_cli_dry_run_and_crash_do_not_call_http(self):
        self.events('opened')
        output = StringIO()
        with redirect_stdout(output):
            self.assertEqual(alert_pusher.main(['--once', '--dry-run']), 0)
        self.assertEqual(json.loads(output.getvalue())['new_events_count'], 1)
        self.assertNotIn(self.webhook, output.getvalue())
        self.evaluate.assert_called_once_with(stale_after_seconds=120, dry_run=True)
        self.evaluate.side_effect = RuntimeError(self.deadman)
        self.assertEqual(alert_pusher.run_once()['error'], 'alert_evaluation_failed')
        self.http.assert_not_called()
