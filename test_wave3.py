"""Synthetic Wave 3 acceptance; no live profiles or transports."""
import json
import sqlite3
from unittest import mock
from test_wave1 import Wave1Tests
import bridge as b
import wave1 as w
import wave3 as v


class Wave3Tests(Wave1Tests):
    def setUp(self):
        super().setUp()
        (self.home / '.env').write_text('API_SERVER_KEY=existing-key-0123456789\n')
        self.job = dict(id='one', name='Routine', schedule='0 9 * * *', prompt='Check releases', timezone='UTC', deliver='local', enabled=True)
        self.save_job()
        patch = mock.patch.object(v, 'resolve_schedule', return_value=dict(kind='cron', expr='0 9 * * *'))
        patch.start()
        self.addCleanup(patch.stop)

    def save_job(self):
        (self.home / 'cron' / 'jobs.json').write_text(json.dumps([self.job]))

    def test_crud_and_pin_inheritance(self):
        async def transport(bot, method, path, **kwargs):
            self.assertTrue(kwargs['existing_only'])
            self.job.update(kwargs.get('payload') or {})
            return dict(job=dict(self.job))
        with mock.patch.object(b, '_api', side_effect=transport) as api:
            preview = self.call(b.create_bot_job('alpha', 'Routine', '0 9 * * *', 'Check', provider='new', model='m1'))
            self.assertEqual(preview['model_source'], 'job_pin')
            api.assert_not_called()
            made = self.call(b.create_bot_job('alpha', 'Routine', '0 9 * * *', 'Check', provider='new', model='m1', dry_run=False))
            self.assertIn('audit', made)
            self.save_job()
            preview = self.call(b.update_bot_job('alpha', 'one', clear_model_pin=True))
            self.assertEqual(preview['model_source'], 'bot_default')
            self.assertIn('model', preview['diff'])
            self.call(b.update_bot_job('alpha', 'one', clear_model_pin=True, dry_run=False))
            self.assertEqual(api.call_args.args[1:3], ('PATCH', '/api/jobs/one'))
            for fn, route in ((b.pause_bot_job, 'pause'), (b.resume_bot_job, 'resume'), (b.run_bot_job, 'run')):
                self.call(fn('alpha', 'one'))
                self.call(fn('alpha', 'one', dry_run=False))
                self.assertEqual(api.call_args.args[2], '/api/jobs/one/' + route)

    def test_paused_run_never_calls_gateway(self):
        for flag in (dict(enabled=False), dict(state='paused'), dict(paused_at='today')):
            self.job.update(enabled=True, state='scheduled', paused_at=None)
            self.job.update(flag)
            self.save_job()
            with mock.patch.object(b, '_api', new_callable=mock.AsyncMock) as api:
                result = self.call(b.run_bot_job('alpha', 'one', dry_run=False))
                self.assertEqual(result['code'], 'job_paused')
                self.assertIn('resume_bot_job', result['hint'])
                api.assert_not_called()

    def test_destinations_and_model_policy(self):
        self.policy(allowed_destinations=['local'])
        for kwargs in (dict(deliver='discord:123'), dict(provider='bad', model='m'), dict(provider='new')):
            with self.assertRaises(b.BridgeError):
                self.call(b.create_bot_job('alpha', 'Routine', 'daily', 'Check', **kwargs))
        self.policy(allowed_destinations=['discord:123'], bots={'alpha': dict(allowed_destinations=['local'])})
        self.call(b.create_bot_job('alpha', 'Routine', 'daily', 'Check'))
        self.policy(allowed_destinations='malformed')
        with self.assertRaises(b.BridgeError):
            b.list_bot_templates()

    def test_missing_key_no_provision(self):
        (self.home / '.env').unlink()
        with mock.patch.object(b, 'api_key', side_effect=AssertionError('provision')), mock.patch.object(b.httpx, 'AsyncClient', side_effect=AssertionError('network')):
            self.assertEqual(self.call(b.create_bot_job('alpha', 'Routine', 'daily', 'Check', dry_run=False))['code'], 'api_key_missing')
            for fn in (b.pause_bot_job, b.resume_bot_job, b.run_bot_job):
                self.assertEqual(self.call(fn('alpha', 'one', dry_run=False))['code'], 'api_key_missing')
            self.assertEqual(self.call(b.update_bot_job('alpha', 'one', name='Changed', dry_run=False))['code'], 'api_key_missing')
        self.assertFalse((self.home / '.env').exists())

    def test_gateway_dropping_pin_reported(self):
        with mock.patch.object(b, '_api', new_callable=mock.AsyncMock, return_value=dict(job=self.job)):
            self.assertEqual(self.call(b.create_bot_job('alpha', 'Routine', 'daily', 'Check', provider='new', model='m', dry_run=False))['code'], 'model_pin_unconfirmed')

    def ledger(self, status='failed', content='Saved answer', tombstone=False):
        path = self.home / 'cron' / 'deliveries.db'
        with sqlite3.connect(path) as db:
            db.execute('CREATE TABLE IF NOT EXISTS deliveries (execution_id TEXT, job_json TEXT, content TEXT, status TEXT, created_at TEXT)')
            db.execute('DELETE FROM deliveries')
            db.execute('INSERT INTO deliveries VALUES (?,?,?,?,?)', ('exec1', json.dumps(self.job), content, status, 'today'))
            db.execute('CREATE TABLE IF NOT EXISTS delivery_tombstones (execution_id TEXT, terminal_status TEXT)')
            if tombstone:
                db.execute("INSERT INTO delivery_tombstones VALUES ('exec1','delivered')")

    def test_delivery_retry_saved_only_and_durable(self):
        self.ledger()
        with mock.patch.object(b, '_api', side_effect=AssertionError('No API execution')), mock.patch.object(v, '_deliver_saved_output', new_callable=mock.AsyncMock, return_value=dict(status='delivered')) as send:
            preview = self.call(b.retry_job_delivery('alpha', 'one'))
            self.assertFalse(preview['will_rerun_task'])
            send.assert_not_called()
            result = self.call(b.retry_job_delivery('alpha', 'one', dry_run=False))
            self.assertEqual(send.call_args.args[2], 'Saved answer')
            self.assertNotEqual(result['attempt_id'], 'exec1')
            self.assertNotEqual(result['attempt_id'], preview['attempt_id'])
            self.assertIn('audit', result)
            self.assertEqual(self.call(b.retry_job_delivery('alpha', 'one', dry_run=False))['code'], 'already_delivered')
            self.assertEqual(send.call_count, 1)
        with sqlite3.connect(b.BASE / 'delivery_retries.db') as db:
            self.assertEqual(db.execute('SELECT status FROM delivery_retries').fetchone()[0], 'delivered')
        self.assertNotIn('Saved answer', (b.BASE / 'audit.jsonl').read_text())

    def test_delivery_refusals(self):
        for status, content, code in (('delivered','answer','already_delivered'), ('delivering','answer','delivery_in_flight'), ('failed','','no_saved_output')):
            self.ledger(status, content)
            with mock.patch.object(v, '_deliver_saved_output', new_callable=mock.AsyncMock) as send:
                self.assertEqual(self.call(b.retry_job_delivery('alpha', 'one', 'exec1', dry_run=False))['code'], code)
                send.assert_not_called()
        self.ledger(tombstone=True)
        self.assertEqual(self.call(b.retry_job_delivery('alpha', 'one', 'exec1'))['code'], 'already_delivered')

    def test_retry_destination_and_uncertainty(self):
        self.job['deliver'] = 'discord:123'
        self.ledger()
        self.policy(allowed_destinations=['local'])
        with self.assertRaises(b.BridgeError):
            self.call(b.retry_job_delivery('alpha', 'one'))
        self.policy(allowed_destinations=['discord:123'])
        with mock.patch.object(v, '_deliver_saved_output', new_callable=mock.AsyncMock, side_effect=TimeoutError('uncertain')) as send:
            self.assertEqual(self.call(b.retry_job_delivery('alpha', 'one', dry_run=False))['status'], 'unknown')
            self.assertEqual(self.call(b.retry_job_delivery('alpha', 'one', dry_run=False))['code'], 'delivery_in_flight')
            self.assertEqual(send.call_count, 1)

    def test_templates_preview_and_apply(self):
        self.assertEqual(len(b.list_bot_templates()['templates']), 3)
        def create(name, title, description, soul):
            home = self.profile(name)
            (home / 'SOUL.md').write_text(soul)
            return dict(created=True)
        for name in v.TEMPLATES:
            preview = b.create_bot_from_template(name, name)
            self.assertFalse((b.PROFILES / name).exists())
            self.assertFalse(preview['clones_credentials'])
            self.assertFalse(preview['clones_sessions'])
            with mock.patch.object(b.create_bot, '__wrapped__', side_effect=create):
                result = b.create_bot_from_template(name, name, provider='new', model='m1', allowed_toolsets=['web'], schedule='daily', dry_run=False)
            home = b.PROFILES / name
            self.assertTrue(result['applied'])
            self.assertTrue((home / 'gateway.parked').exists())
            self.assertFalse((home / '.env').exists())
            self.assertFalse((home / 'auth.json').exists())
            self.assertFalse((home / 'state.db').exists())
            self.assertEqual(self.load(home / 'config.yaml')['enabled_toolsets'], ['web'])
            self.assertEqual(self.load(home / 'config.yaml')['other'], 42)
            self.assertEqual(w.route(home)['model'], 'm1')
            self.assertEqual(result['staged_schedule']['schedule'], 'daily')

    def test_template_validation(self):
        for template, bot, kwargs in [('bad','draft',{}), ('mail-radar','../bad',{}), ('mail-radar','draft',dict(provider='new')), ('mail-radar','draft',dict(allowed_toolsets='web'))]:
            with self.assertRaises(b.BridgeError):
                b.create_bot_from_template(template, bot, **kwargs)

    def test_profile_diff_and_lifecycle_preserves_data(self):
        (self.home / 'state.db').write_bytes(b'preserved')
        before = {p: (self.home / p).read_bytes() for p in ('state.db','SOUL.md','config.yaml')}
        preview = b.preview_bot_update('alpha', title='New', soul='Updated', provider='new', model='m1')
        self.assertEqual(preview['diff']['soul']['before'], 'Helpful')
        self.assertTrue(preview['revision'])
        import wave2
        with wave2.database('operations') as db:
            db.execute("INSERT INTO operations (bot, request_id, run_id, status) VALUES ('alpha','req','run1','running')")
        self.state()
        result = b.pause_bot('alpha')
        self.assertEqual(result['in_flight'][0]['run_id'], 'run1')
        self.assertEqual(result['enabled_jobs'], ['one'])
        self.assertFalse((self.home / 'gateway.parked').exists())
        b.pause_bot('alpha', reason='maintenance', dry_run=False)
        self.assertTrue((self.home / 'gateway.parked').exists())
        b.resume_bot('alpha', dry_run=False)
        self.assertFalse((self.home / 'gateway.parked').exists())
        b.archive_bot('alpha', reason='retired', dry_run=False)
        self.assertTrue((self.home / 'gateway.parked').exists())
        meta = self.load(self.home / 'profile.yaml')['ui_meta']['hermes-bots']
        self.assertTrue(meta['archived'])
        self.assertEqual(meta['archived_reason'], 'retired')
        self.assertFalse((self.home / '.deleted').exists())
        for path, content in before.items():
            self.assertEqual((self.home / path).read_bytes(), content)

    def test_previews_leave_files_unchanged_and_register_tools(self):
        before = {str(p.relative_to(self.root)): p.read_bytes() for p in self.root.rglob('*') if p.is_file()}
        self.call(b.create_bot_job('alpha', 'Routine', 'daily', 'Check'))
        self.call(b.update_bot_job('alpha', 'one', name='Renamed', provider='new', model='m1'))
        self.call(b.pause_bot_job('alpha', 'one'))
        self.call(b.resume_bot_job('alpha', 'one'))
        self.call(b.run_bot_job('alpha', 'one'))
        b.preview_bot_update('alpha', title='Preview')
        b.pause_bot('alpha')
        b.resume_bot('alpha')
        b.archive_bot('alpha')
        b.create_bot_from_template('mail-radar', 'draft')
        after = {str(p.relative_to(self.root)): p.read_bytes() for p in self.root.rglob('*') if p.is_file()}
        self.assertEqual(before, after)
        names = {tool.name for tool in self.call(b.mcp.list_tools())}
        self.assertTrue({'create_bot_job', 'update_bot_job', 'pause_bot_job', 'resume_bot_job', 'run_bot_job', 'retry_job_delivery', 'list_bot_templates', 'create_bot_from_template', 'preview_bot_update', 'pause_bot', 'resume_bot', 'archive_bot'} <= names)

    def test_failed_retry_can_use_fresh_attempt_and_reads_are_unchanged(self):
        self.ledger()
        source = (self.home / 'cron' / 'deliveries.db').read_bytes()
        with mock.patch.object(v, '_deliver_saved_output', new_callable=mock.AsyncMock, return_value=dict(status='failed', error='transport rejected')) as send:
            first = self.call(b.retry_job_delivery('alpha', 'one', dry_run=False))
            second = self.call(b.retry_job_delivery('alpha', 'one', dry_run=False))
            self.assertNotEqual(first['attempt_id'], second['attempt_id'])
            self.assertEqual(send.call_count, 2)
        self.assertEqual(source, (self.home / 'cron' / 'deliveries.db').read_bytes())

    def test_template_model_failure_leaves_parked_draft(self):
        def create(name, *args):
            self.profile(name)
            return dict(created=True)
        with mock.patch.object(b.create_bot, '__wrapped__', side_effect=create), mock.patch.object(w, 'set_bot_model', side_effect=b.BridgeError('validation failed')):
            with self.assertRaises(b.BridgeError):
                b.create_bot_from_template('mail-radar', 'draft', provider='new', model='m1', enabled=True, dry_run=False)
        self.assertTrue((b.PROFILES / 'draft' / 'gateway.parked').exists())

    def test_delivery_source_symlink_refused(self):
        self.ledger()
        source = self.home / 'cron' / 'deliveries.db'
        other = self.root / 'other.db'
        source.rename(other)
        source.symlink_to(other)
        with self.assertRaises(b.BridgeError):
            self.call(b.retry_job_delivery('alpha', 'one'))


# Reuse fixture methods, not inherited test cases.
for _name in list(vars(Wave1Tests)):
    if _name.startswith('test_') and _name not in Wave3Tests.__dict__:
        setattr(Wave3Tests, _name, None)
del Wave1Tests



import asyncio
from pathlib import Path
import tempfile
import unittest
import bridge
import wave1
import wave2
import wave3

class CronParityP02Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.profiles = self.root / 'profiles'
        self.profiles.mkdir(mode=0o700)
        self.base = self.root / 'bridge'
        self.base.mkdir(mode=0o700)
        self.home = self.profiles / 'radar'
        self.home.mkdir(mode=0o700)
        (self.home / 'SOUL.md').write_text('# Radar\n', encoding='utf-8')
        (self.home / 'cron').mkdir(mode=0o700)
        (self.home / 'cron' / 'jobs.json').write_text(
            json.dumps({'jobs': [
                {'id': 'job-1', 'name': 'Scan', 'schedule': '0 9 * * *', 'prompt': 'Check updates', 'deliver': 'local', 'timezone': 'UTC', 'enabled': True, 'next_run_at': '2026-12-29T09:00:00Z'},
            ]}),
            encoding='utf-8',
        )
        self.patches = [
            mock.patch.object(bridge, 'PROFILES', self.profiles),
            mock.patch.object(bridge, 'BASE', self.base),
            mock.patch.object(wave3, 'resolve_schedule', return_value={'kind': 'cron', 'expr': '0 9 * * *'}),
            mock.patch.object(wave1, 'route', return_value={'provider': 'openrouter', 'model': 'openai/gpt-4.1-mini', 'base_url': ''}),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        self.tmp.cleanup()

    def test_create_and_update_job_expose_native_fields_and_validate(self):
        preview = asyncio.run(wave3.create_bot_job(
            'radar', 'Digest', '0 9 * * *', 'Summarize',
            reasoning_effort='high', context_from=['job-1'], continuation={'mode': 'append'}, repeat=3, dry_run=True,
        ))
        self.assertFalse(preview['applied'])
        self.assertEqual(preview['job']['reasoning_effort'], 'high')
        self.assertEqual(preview['job']['context_from'], ['job-1'])
        self.assertEqual(preview['job']['continuation'], {'mode': 'append'})
        self.assertEqual(preview['job']['repeat'], 3)

        with self.assertRaises(bridge.BridgeError):
            asyncio.run(wave3.create_bot_job('radar', 'Bad', '0 9 * * *', 'Go', reasoning_effort='turbo', dry_run=True))
        with self.assertRaises(bridge.BridgeError):
            asyncio.run(wave3.update_bot_job('radar', 'job-1', context_from='job-1', dry_run=True))

        upd = asyncio.run(wave3.update_bot_job(
            'radar', 'job-1', reasoning_effort='low', context_from=['job-other'], continuation=True, repeat=2, dry_run=True,
        ))
        self.assertEqual(upd['after']['reasoning_effort'], 'low')
        self.assertEqual(upd['after']['context_from'], ['job-other'])
        self.assertIs(upd['after']['continuation'], True)
        self.assertEqual(upd['after']['repeat'], 2)

    def test_cancel_bot_job_run_preview_and_apply_retains_schedule(self):
        prev = asyncio.run(wave3.cancel_bot_job_run('radar', 'job-1', run_id='run-42', dry_run=True))
        self.assertFalse(prev['applied'])
        self.assertTrue(prev['retains_schedule'])
        self.assertEqual(prev['next_run'], '2026-12-29T09:00:00Z')

        # Gateway v1.1.1 has no /api/jobs/{id}/cancel route; a job with nothing in flight is a clean no-op.
        with mock.patch.object(wave2, 'api', new=mock.AsyncMock(side_effect=AssertionError('cancel must not call the gateway'))) as api_mock:
            res = asyncio.run(wave3.cancel_bot_job_run('radar', 'job-1', run_id='run-42', reason='operator stop', dry_run=False))
        self.assertFalse(res['applied'])
        self.assertEqual(res['status'], 'no_run_in_flight')
        self.assertTrue(res['retains_schedule'])
        api_mock.assert_not_awaited()

    def test_job_checkpoint_crud_concurrency_and_secret_rejection(self):
        empty = wave3.get_bot_job_checkpoint('radar', 'job-1')
        self.assertFalse(empty['exists'])
        self.assertEqual(empty['revision'], '')

        prev = wave3.set_bot_job_checkpoint('radar', 'job-1', last_seen_id='item-10', cursor='cur-1', run_id='run-1', state={'count': 2}, dry_run=True)
        self.assertFalse(prev['applied'])
        self.assertEqual(prev['after']['last_seen_id'], 'item-10')

        applied = wave3.set_bot_job_checkpoint('radar', 'job-1', last_seen_id='item-10', cursor='cur-1', run_id='run-1', state={'count': 2}, dry_run=False)
        self.assertTrue(applied['applied'])
        rev1 = applied['revision']
        self.assertEqual(len(rev1), 64)

        loaded = wave3.get_bot_job_checkpoint('radar', 'job-1')
        self.assertTrue(loaded['exists'])
        self.assertEqual(loaded['checkpoint']['last_seen_id'], 'item-10')
        self.assertEqual(loaded['revision'], rev1)

        conflict = wave3.set_bot_job_checkpoint('radar', 'job-1', last_seen_id='item-11', expected_revision='0' * 64, dry_run=False)
        self.assertEqual(conflict['code'], 'revision_conflict')
        self.assertFalse(conflict['applied'])

        with self.assertRaises(bridge.BridgeError):
            wave3.set_bot_job_checkpoint('radar', 'job-1', state={'api_key': 'nope'}, dry_run=False)
        with self.assertRaises(bridge.BridgeError):
            wave3.set_bot_job_checkpoint('radar', 'job-1', cursor='sk-1234567890abcdef', dry_run=False)

