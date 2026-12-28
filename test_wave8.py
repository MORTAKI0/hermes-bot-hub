"""Wave 8 acceptance using disposable profiles, native Kanban and mocked HTTP."""
import asyncio
from contextlib import closing
import json
import os
import sqlite3
import stat
import unittest
from unittest import mock

import bridge as b
import test_wave7
import wave6


class Wave8Tests(unittest.TestCase):
    setUp = test_wave7.Wave7Tests.setUp
    profile = test_wave7.Wave7Tests.profile
    load = test_wave7.Wave7Tests.load
    native = test_wave7.Wave7Tests.native
    yaml_native = test_wave7.Wave7Tests.yaml_native
    policy = test_wave7.Wave7Tests.policy
    real_native = staticmethod(test_wave7.Wave7Tests.real_native)

    def test_memory_rollback_restores_both_files_and_snapshots_current_state(self):
        empty = b.read_bot_memory('alpha')['memory_revision']
        initial = b.update_bot_memory('alpha', 'MEMORY.md', 'password=fixture', dry_run=False)
        current = b.update_bot_memory('alpha', 'USER.md', 'second', dry_run=False)['memory_revision']
        target = initial['memory_revision']
        preview = b.rollback_bot_memory('alpha')
        self.assertEqual(preview['target_revision'], target)
        self.assertEqual(preview['before']['USER.md'], 'second')
        self.assertEqual(preview['after'], {'MEMORY.md': 'password=[REDACTED]', 'USER.md': None})
        self.assertFalse(preview['applied'])
        self.assertEqual(b.rollback_bot_memory('alpha', target, empty, False)['code'], 'revision_conflict')
        applied = b.rollback_bot_memory('alpha', target, current, False)
        self.assertTrue(applied['applied'])
        self.assertEqual(applied['previous_revision'], current)
        self.assertEqual(b.read_bot_memory('alpha')['memory_revision'], target)
        self.assertFalse((self.home / 'memories/USER.md').exists())
        self.assertEqual(stat.S_IMODE((self.home / 'memories/MEMORY.md').stat().st_mode), 0o600)
        b.rollback_bot_memory('alpha', current, target, False)
        self.assertEqual(b.read_bot_memory('alpha')['user_md'], 'second')
        self.assertNotIn('password=fixture', (b.BASE / 'audit.jsonl').read_text())

    def test_memory_rollback_rejects_invalid_snapshot_and_recovers_from_failed_second_write(self):
        self.assertEqual(b.rollback_bot_memory('alpha')['code'], 'revision_not_found')
        for revision in ('../secret', 'G' * 64, None):
            with self.subTest(revision=revision), self.assertRaises(b.BridgeError):
                b.rollback_bot_memory('alpha', target_revision=revision)
        b.update_bot_memory('alpha', 'MEMORY.md', 'old memory', dry_run=False)
        target = b.update_bot_memory('alpha', 'USER.md', 'old user', dry_run=False)['memory_revision']
        b.update_bot_memory('alpha', 'MEMORY.md', 'new memory', dry_run=False)
        current = b.update_bot_memory('alpha', 'USER.md', 'new user', dry_run=False)['memory_revision']

        restore = wave6.restore_file

        def fail_second_file(parent, filename, content):
            if content == 'old user':
                raise OSError('simulated failure')
            restore(parent, filename, content)

        with mock.patch.object(wave6, 'restore_file', side_effect=fail_second_file), self.assertRaises(OSError):
            b.rollback_bot_memory('alpha', target, dry_run=False)
        self.assertEqual(b.read_bot_memory('alpha')['memory_revision'], current)
        path = b.BASE / 'memory_revisions' / 'alpha' / (target + '.json')
        saved = json.loads(path.read_text())
        saved['files']['USER.md'] = 'tampered'
        path.write_text(json.dumps(saved))
        with self.assertRaisesRegex(b.BridgeError, 'Invalid revision snapshot'):
            b.rollback_bot_memory('alpha', target)

    def test_skill_delete_preview_conflict_and_rollback(self):
        skill = 'group/demo'
        self.assertEqual(b.delete_bot_skill('alpha', skill)['code'], 'skill_not_found')
        created = b.upsert_bot_skill('alpha', skill, 'Résumé', dry_run=False)['revision']
        directory = self.home / 'skills' / skill
        (directory / 'helper.sh').write_text('fixture')
        preview = b.delete_bot_skill('alpha', skill, created)
        self.assertEqual(preview['size_bytes'], len('Résumé'.encode()))
        self.assertFalse(preview['applied'])
        self.assertEqual(b.delete_bot_skill('alpha', skill, 'stale', False)['code'], 'revision_conflict')
        self.assertTrue((directory / 'SKILL.md').exists())
        self.assertTrue(b.delete_bot_skill('alpha', skill, created, False)['applied'])
        self.assertFalse((directory / 'SKILL.md').exists())
        self.assertEqual((directory / 'helper.sh').read_text(), 'fixture')
        rollback = b.rollback_bot_skill('alpha', skill)
        self.assertEqual((rollback['before_length'], rollback['after_length']), (0, 6))
        self.assertEqual(rollback['target_revision'], created)
        self.assertEqual(b.rollback_bot_skill('alpha', skill, expected_revision='stale')['code'], 'revision_conflict')
        self.assertTrue(b.rollback_bot_skill('alpha', skill, dry_run=False)['applied'])
        self.assertEqual(b.read_bot_skill('alpha', skill)['content'], 'Résumé')
        self.assertEqual(stat.S_IMODE((directory / 'SKILL.md').stat().st_mode), 0o600)
        with self.assertRaises(b.BridgeError):
            b.delete_bot_skill('alpha', '../unsafe')
        with self.assertRaises(b.BridgeError):
            b.rollback_bot_skill('alpha', skill, dry_run=1)

    def test_skill_rollback_validates_snapshot_contents_and_path(self):
        b.upsert_bot_skill('alpha', 'demo', 'original', dry_run=False)
        revision = b.read_bot_skill('alpha', 'demo')['revision']
        b.upsert_bot_skill('alpha', 'demo', 'updated', dry_run=False)
        path = b.BASE / 'skill_revisions/alpha/demo' / (revision + '.json')
        for files in ({'SKILL.md': None}, {'SKILL.md': 'original', 'other': 'unexpected'}):
            path.write_text(json.dumps(dict(revision=revision, files=files)))
            with self.subTest(files=files), self.assertRaises(b.BridgeError):
                b.rollback_bot_skill('alpha', 'demo', revision, dry_run=False)
        path.unlink()
        path.symlink_to(self.home / 'SOUL.md')
        with self.assertRaises(b.BridgeError):
            b.rollback_bot_skill('alpha', 'demo', revision)
        self.assertEqual(b.read_bot_skill('alpha', 'demo')['content'], 'updated')

    def test_job_delete_preview_missing_apply_and_policy(self):
        job_id = 'abcdef012345'
        (self.home / 'cron/jobs.json').write_text(json.dumps(
            {'jobs': [{'id': job_id, 'deliver': 'local', 'prompt': 'token=fixture'}]}
        ))
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock, return_value={'ok': True}) as api:
            preview = asyncio.run(b.delete_bot_job('alpha', job_id))
            self.assertFalse(preview['applied'])
            self.assertEqual(preview['job']['prompt'], 'token=[REDACTED]')
            self.assertEqual(preview['destination'], 'local')
            for dry_run in (True, False):
                missing = asyncio.run(b.delete_bot_job('alpha', 'missing', dry_run))
                self.assertEqual(missing['code'], 'job_not_found')
            with self.assertRaises(b.BridgeError):
                asyncio.run(b.delete_bot_job('alpha', job_id, 0))
            api.assert_not_awaited()
            self.assertTrue(asyncio.run(b.delete_bot_job('alpha', job_id, False))['applied'])
            api.assert_awaited_once_with('alpha', 'DELETE', '/api/jobs/' + job_id, existing_only=True)
            api.reset_mock()
            self.policy(allowed_destinations=['other'])
            with self.assertRaisesRegex(b.BridgeError, 'Policy denies'):
                asyncio.run(b.delete_bot_job('alpha', job_id, False))
            api.assert_not_awaited()

    def test_job_delete_with_no_key_does_not_provision(self):
        (self.home / 'cron/jobs.json').write_text('{"jobs":[{"id":"abcdef012345"}]}')
        with mock.patch.object(b, 'api_key') as provision, mock.patch.object(b.httpx, 'AsyncClient') as client:
            result = asyncio.run(b.delete_bot_job('alpha', 'abcdef012345', False))
        self.assertFalse(result['applied'])
        self.assertEqual(result['code'], 'api_key_missing')
        self.assertEqual(result['audit']['outcome'], 'error')
        provision.assert_not_called()
        client.assert_not_called()
        self.assertFalse((self.home / '.env').exists())

    def test_steer_uses_existing_credentials_and_redacts_gateway_response(self):
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock,
                               return_value={'run_id': 'run-1', 'accepted': True, 'detail': 'Bearer fixture'}) as api:
            result = asyncio.run(b.steer_bot_run(' ALPHA ', 'run-1', '  decision  '))
            self.assertEqual(result['detail'], 'Bearer [REDACTED]')
            self.assertTrue(result['accepted'])
            api.assert_awaited_once_with('alpha', 'POST', '/v1/runs/run-1/steer',
                                         existing_only=True, payload={'message': 'decision'})
            api.reset_mock()
            for run_id, message in (('../run', 'valid'), ('run-1', ' '), ('run-1', 'm' * 4001), ('run-1', 22)):
                with self.subTest(run_id=run_id, size=len(str(message))), self.assertRaises(b.BridgeError):
                    asyncio.run(b.steer_bot_run('alpha', run_id, message))
            api.assert_not_awaited()
        with mock.patch.object(b, 'api_key') as provision, mock.patch.object(b.httpx, 'AsyncClient') as client:
            result = asyncio.run(b.steer_bot_run('alpha', 'run-1', 'secret=fixture'))
        self.assertEqual(result['code'], 'api_key_missing')
        provision.assert_not_called()
        client.assert_not_called()
        self.assertFalse((self.home / '.env').exists())
        self.assertNotIn('secret=fixture', (b.BASE / 'audit.jsonl').read_text())

    def test_context_is_read_only_and_skips_secret_files_links_and_special_files(self):
        (self.home / 'SOUL.md').write_text('api_key=fixture ' + 'x' * 350)
        (self.home / 'AGENTS.md').symlink_to(self.home / 'SOUL.md')
        hooks = self.home / 'hooks'
        hooks.mkdir()
        for filename, content in (
            ('note.yaml', 'secret: fixture'), ('hook.sh', 'script body'),
            ('auth.json', 'sensitive'), ('.env', 'sensitive'), ('.env.local', 'sensitive'),
        ):
            (hooks / filename).write_text(content)
        (hooks / 'linked.md').symlink_to(hooks / '.env')
        os.link(hooks / '.env', hooks / 'hardlink.md')
        os.mkfifo(hooks / 'fifo.txt')
        (self.home / 'plans').symlink_to(hooks)
        result = b.list_bot_context('alpha')
        soul, agents = result['files']
        self.assertEqual(len(soul['preview']), 300)
        self.assertIn('api_key=[REDACTED]', soul['preview'])
        self.assertFalse(agents['present'])
        self.assertEqual(result['hooks'], [
            {'name': 'hook.sh', 'size_bytes': 11},
            {'name': 'note.yaml', 'size_bytes': 15, 'preview': 'secret: [REDACTED]'},
        ])
        self.assertEqual(result['plans'], [])
        self.assertFalse(b.BASE.exists())
        self.native_mock.assert_not_called()

    def test_model_and_skill_filters_apply_before_limit(self):
        rows = [
            dict(provider='New', model='one', name='Large'),
            dict(provider='New', model='two', name='Larger'),
            dict(provider='New', model='three', name='Largest', unavailable=True),
            dict(provider='Newish', model='large-next'),
        ]
        with mock.patch.object(b, '_existing_key', return_value='fixture-key-1234567890'), \
             mock.patch.object(b, '_api', new_callable=mock.AsyncMock, return_value={'models': rows}):
            result = asyncio.run(b.list_bot_models('alpha', provider='nEW', query='LARGE', available_only=True, limit=1))
            self.assertEqual([row['model'] for row in result['models']], ['one'])
            self.assertEqual((result['total_matched'], result['truncated']), (2, True))
            self.assertEqual(asyncio.run(b.list_bot_models('alpha'))['total_matched'], 4)
        self.assertEqual(asyncio.run(b.list_bot_models('alpha'))['total_matched'], 0)
        for skill in ('demo', 'group/check', 'other'):
            content = '---\nname: Example\ndescription: Search term\n---\n' if skill != 'other' else '# Misc'
            b.upsert_bot_skill('alpha', skill, content, dry_run=False)
        result = b.list_bot_skills('alpha', query='SEARCH', limit=1)
        self.assertEqual([row['skill'] for row in result['skills']], ['demo'])
        self.assertEqual((result['total_matched'], result['truncated']), (2, True))
        for term in ('GROUP/', 'example'):
            self.assertGreater(b.list_bot_skills('alpha', query=term)['total_matched'], 0)
        for invalid in (True, -1, 501, 1.5):
            with self.subTest(invalid=invalid):
                with self.assertRaises(b.BridgeError):
                    b.list_bot_skills('alpha', limit=invalid)
                with self.assertRaises(b.BridgeError):
                    asyncio.run(b.list_bot_models('alpha', limit=invalid))
        for kwargs in (dict(available_only=1), dict(provider=None), dict(query=1)):
            with self.assertRaises(b.BridgeError):
                asyncio.run(b.list_bot_models('alpha', **kwargs))
        with self.assertRaises(b.BridgeError):
            b.list_bot_skills('alpha', query=None)

    def test_retry_missing_done_validation_and_model_policy(self):
        self.assertEqual(b.retry_kanban_card('missing')['code'], 'card_not_found')
        for status in ('done', 'blocked', 'scheduled'):
            card = dict(id='card', status=status, assignee='alpha', model_override='blocked', provider_override='bad')
            with mock.patch.object(b.wave7, 'read_card', return_value=card), \
                 mock.patch.object(b.wave7, 'apply_card') as apply:
                if status == 'done':
                    self.assertEqual(b.retry_kanban_card('card', dry_run=False)['code'], 'card_not_retryable')
                    apply.assert_not_called()
                    continue
                self.policy()
                with self.assertRaisesRegex(b.BridgeError, 'Policy denies'):
                    b.retry_kanban_card('card')
                card['provider_override'] = 'new'
                with self.assertRaises(b.BridgeError):
                    b.retry_kanban_card('card', comment='x' * 12001)
                self.assertEqual(b.retry_kanban_card('card')['before']['status'], status)
                apply.assert_not_called()

    def test_native_kanban_retry_records_comment_and_rejects_changed_status(self):
        if not b.HERMES_PYTHON.is_file() or not (b.HERMES_AGENT / 'hermes_cli/kanban_db.py').is_file():
            self.skipTest('Local Hermes reference runtime unavailable')
        with mock.patch.dict(os.environ, {'HOME': str(self.root), 'PYTHONDONTWRITEBYTECODE': '1'}, clear=True), \
             mock.patch.object(b, '_run_hermes', side_effect=self.real_native):
            card_id = b.create_kanban_card('Title', 'Body', 'alpha', dry_run=False)['card']['id']
            b.update_kanban_card(card_id, status='blocked', dry_run=False)
            preview = b.retry_kanban_card(card_id, comment='token=fixture')
            self.assertEqual(preview['action'], 'unblock_retry')
            self.assertEqual(preview['comment'], 'token=[REDACTED]')
            self.assertFalse(preview['applied'])
            self.assertEqual(b.get_kanban_card(card_id)['comments'], [])
            result = b.retry_kanban_card(card_id, comment='token=fixture', dry_run=False)
            self.assertTrue(result['applied'])
            self.assertEqual(result['card']['status'], 'ready')
            self.assertEqual(b.get_kanban_card(card_id)['comments'][0]['body'], 'token=[REDACTED]')
            self.assertEqual(b.retry_kanban_card(card_id, dry_run=False)['code'], 'card_not_retryable')
            stale = dict(result['card'], status='scheduled')
            with mock.patch.object(b.wave7, 'read_card', return_value=stale):
                with self.assertRaises(b.BridgeError):
                    b.retry_kanban_card(card_id, comment='should not appear', dry_run=False)
            self.assertEqual(len(b.get_kanban_card(card_id)['comments']), 1)
            with closing(sqlite3.connect(b.KANBAN_DB)) as db, db:
                db.execute("UPDATE tasks SET status='scheduled', scheduled_until=2000000000 WHERE id=?", (card_id,))
            scheduled = b.retry_kanban_card(card_id, dry_run=False)
            self.assertEqual(scheduled['card']['status'], 'ready')
            self.assertIn('retry_kanban_card', (b.BASE / 'audit.jsonl').read_text())
            self.assertNotIn('token=fixture', (b.BASE / 'audit.jsonl').read_text())

    def test_mcp_catalog_lists_all_wave8_tools(self):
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
        for name in ('rollback_bot_memory', 'rollback_bot_skill', 'delete_bot_skill', 'delete_bot_job',
                     'retry_kanban_card', 'steer_bot_run', 'list_bot_context',
                     'get_bot_capabilities', 'get_bot_run_timeline',
                     'get_bot_run_budget', 'set_bot_run_budget', 'get_bot_run_budget_state',
                     'preview_bot_job_schedule',
                     'send_delivery_canary', 'retry_delivery_canary', 'get_delivery_canary',
                     'ingest_gateway_heartbeat_observation', 'get_external_heartbeat_status',
                     'add_kanban_dependency', 'remove_kanban_dependency', 'request_kanban_review',
                     'record_kanban_review_receipt', 'complete_kanban_card',
                     'get_kanban_card_review'):
            self.assertIn(name, tools)
        self.assertEqual(tools['list_bot_models'].input_schema['properties']['limit']['default'], 0)
