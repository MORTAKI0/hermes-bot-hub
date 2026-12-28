"""Fast pure-Python unit tests for Hermes v1.1.2 Hub parity features."""
import asyncio
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest import mock
import yaml

import bot_inspector
import bridge
import wave1
import wave3
import wave6


class _TempHubMixin:
    def _setup_hub(self):
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.home = root / 'home'
        self.profiles = self.home / '.hermes' / 'profiles'
        self.base = self.home / '.local' / 'share' / 'hermes-mcp-bridge'
        self.gateway_state = self.home / '.hermes' / 'gateway_state.json'
        self.profiles.mkdir(parents=True, exist_ok=True)
        self.base.mkdir(parents=True, exist_ok=True)
        self._patches = [
            mock.patch.object(bridge, 'HOME', self.home),
            mock.patch.object(bridge, 'PROFILES', self.profiles),
            mock.patch.object(bridge, 'BASE', self.base),
            mock.patch.object(bridge, 'GATEWAY_STATE', self.gateway_state),
            mock.patch.object(bridge, 'POLICY_PATH', None),
            mock.patch.object(wave1, 'parse_config', side_effect=lambda c: yaml.safe_load(c or '{}') or {}),
            mock.patch.object(wave3, 'dump_yaml', side_effect=lambda d: yaml.safe_dump(d, sort_keys=False)),
            mock.patch.object(bridge, '_yaml_load', side_effect=lambda p: yaml.safe_load(Path(p).read_text(encoding='utf-8')) or {} if Path(p).is_file() else {}),
        ]
        for p in self._patches:
            p.start()

    def _teardown_hub(self):
        for p in reversed(self._patches):
            p.stop()
        self._tmp.cleanup()

    def _make_profile(self, bot_id='test-alpha', config_yaml='model:\n  provider: openai\n  default: gpt-4o\n'):
        prof = self.profiles / bot_id
        prof.mkdir(parents=True, exist_ok=True)
        (prof / 'config.yaml').write_text(config_yaml, encoding='utf-8')
        (prof / 'profile.yaml').write_text(f'name: {bot_id}\n', encoding='utf-8')
        (prof / '.env').write_text('API_SERVER_KEY=test-local-key-1234567890\n', encoding='utf-8')
        return prof


class V112CronParityTests(_TempHubMixin, unittest.TestCase):
    def setUp(self):
        self._setup_hub()
        self.prof = self._make_profile('test-cron')

    def tearDown(self):
        self._teardown_hub()

    def test_create_and_update_job_zero_llm_fields_and_dropped_reporting(self):
        with mock.patch.object(wave3, 'resolve_schedule', return_value={'kind': 'cron', 'expr': '0 9 * * *'}):
            preview = asyncio.run(wave3.create_bot_job(
                bot='test-cron',
                name='watcher',
                schedule='0 9 * * *',
                prompt='check updates',
                enabled_toolsets=['web', 'web', 'memory'],
                monitor=True,
                wake_agent=False,
                no_agent=True,
                continuity=True,
                dry_run=True,
            ))
        self.assertEqual(preview['job']['enabled_toolsets'], ['web', 'memory'])
        self.assertIs(preview['job']['monitor'], True)
        self.assertIs(preview['job']['wake_agent'], False)
        self.assertIs(preview['job']['no_agent'], True)
        self.assertIs(preview['job']['continuity'], True)

        # Validation rejects bad types / unsafe toolset names
        with self.assertRaises(bridge.BridgeError):
            asyncio.run(wave3.create_bot_job(
                bot='test-cron', name='bad', schedule='0 9 * * *', prompt='x',
                enabled_toolsets=['bad toolset!'], dry_run=True,
            ))
        with self.assertRaises(bridge.BridgeError):
            asyncio.run(wave3.create_bot_job(
                bot='test-cron', name='bad', schedule='0 9 * * *', prompt='x',
                monitor='yes', dry_run=True,
            ))

        # Gateway dropping fields is accurately reported under unconfirmed_fields + gateway_dropped_fields
        fake_gateway_resp = {'job': {'id': 'job-1', 'name': 'watcher', 'monitor': True}}
        verified = wave3.verify_pin(fake_gateway_resp, {
            'enabled_toolsets': ['web'],
            'monitor': True,
            'wake_agent': False,
            'no_agent': True,
            'continuity': True,
        })
        self.assertNotIn('monitor', verified.get('unconfirmed_fields', []))
        for field in ('enabled_toolsets', 'wake_agent', 'no_agent', 'continuity'):
            self.assertIn(field, verified['unconfirmed_fields'])
            self.assertIn(field, verified['gateway_dropped_fields'])

    def test_rearm_bot_job_dry_run_and_apply(self):
        fake_job = {'id': 'job-oneshot', 'name': 'once', 'deliver': 'local', 'timezone': 'UTC', 'enabled': False}
        with mock.patch.object(wave3, 'get_job', new=mock.AsyncMock(return_value=fake_job)),              mock.patch.object(wave3, 'resolve_schedule', return_value={'kind': 'once', 'run_at': '2030-01-01T00:00:00Z'}):
            preview = asyncio.run(wave3.rearm_bot_job('test-cron', 'job-oneshot', schedule='2030-01-01T00:00:00Z', dry_run=True))
            self.assertEqual(preview['status'], 'preview')
            self.assertFalse(preview['applied'])
            self.assertEqual(preview['patch']['schedule'], '2030-01-01T00:00:00Z')

        api_mock = mock.AsyncMock(return_value={'job': {'id': 'job-oneshot', 'enabled': True, 'paused': False}})
        with mock.patch.object(wave3, 'get_job', new=mock.AsyncMock(return_value=fake_job)),              mock.patch.object(wave3.v, 'api', new=api_mock):
            res = asyncio.run(wave3.rearm_bot_job('test-cron', 'job-oneshot', dry_run=False))
            self.assertTrue(res['applied'])
            self.assertEqual(res['status'], 'rearmed')
            api_mock.assert_awaited_once()


class V112SessionSearchAndPendingMemoryTests(_TempHubMixin, unittest.TestCase):
    def setUp(self):
        self._setup_hub()
        self.prof = self._make_profile('test-mem')

    def tearDown(self):
        self._teardown_hub()

    def _create_state_db(self, *, with_fts=True):
        db_path = self.prof / 'state.db'
        conn = sqlite3.connect(db_path)
        conn.execute('CREATE TABLE sessions (id TEXT PRIMARY KEY, archived INTEGER DEFAULT 0)')
        conn.execute('CREATE TABLE messages (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT, role TEXT, content TEXT, timestamp TEXT)')
        conn.execute("INSERT INTO sessions (id, archived) VALUES ('sess-active', 0), ('sess-arch', 1)")
        conn.execute(
            "INSERT INTO messages (session_id, role, content, timestamp) VALUES (?, ?, ?, ?)",
            ('sess-active', 'user', 'Deploy gymtrack with token sk-secretvalue1234567890abcdef', '2026-12-28T10:00:00Z'),
        )
        conn.execute(
            "INSERT INTO messages (session_id, role, content, timestamp) VALUES (?, ?, ?, ?)",
            ('sess-arch', 'assistant', 'Archived gymtrack notes', '2026-12-20T10:00:00Z'),
        )
        if with_fts:
            conn.execute("CREATE VIRTUAL TABLE messages_fts USING fts5(content, content='messages', content_rowid='id')")
            conn.execute("INSERT INTO messages_fts(rowid, content) SELECT id, content FROM messages")
        conn.commit()
        conn.close()

    def test_search_bot_sessions_fts5_redacts_and_filters_archived(self):
        self._create_state_db(with_fts=True)
        res = wave6.search_bot_sessions('test-mem', 'gymtrack', limit=10, include_archived=False)
        self.assertEqual(res['search_mode'], 'fts5')
        self.assertEqual(res['count'], 1)
        self.assertEqual(res['results'][0]['session_id'], 'sess-active')
        self.assertNotIn('sk-secretvalue1234567890abcdef', res['results'][0]['snippet'])

        res_all = wave6.search_bot_sessions('test-mem', 'gymtrack', limit=10, include_archived=True)
        self.assertEqual(res_all['count'], 2)

    def test_search_bot_sessions_like_fallback(self):
        self._create_state_db(with_fts=False)
        res = wave6.search_bot_sessions('test-mem', 'gymtrack', limit=10, include_archived=False)
        self.assertEqual(res['search_mode'], 'like')
        self.assertEqual(res['count'], 1)
        self.assertEqual(res['results'][0]['match_source'], 'like')

    def test_review_pending_memory_list_approve_reject(self):
        mem_dir = self.prof / 'memories'
        mem_dir.mkdir(parents=True, exist_ok=True)
        (mem_dir / 'MEMORY.md').write_text('# Existing\n', encoding='utf-8')
        pending_file = mem_dir / 'pending_memory.json'
        pending_file.write_text(json.dumps([
            {'id': 'pm-1', 'target': 'MEMORY.md', 'content': 'User prefers morning focus work.', 'reason': 'observed'},
            {'id': 'pm-2', 'target': 'USER.md', 'content': 'Stale rumor', 'reason': 'discard'},
        ]), encoding='utf-8')

        listed = wave6.review_pending_memory('test-mem', action='list')
        self.assertEqual(listed['count'], 2)

        preview = wave6.review_pending_memory('test-mem', action='approve', item_id='pm-1', dry_run=True)
        self.assertFalse(preview['applied'])
        self.assertEqual(preview['item']['id'], 'pm-1')

        approved = wave6.review_pending_memory('test-mem', action='approve', item_id='pm-1', dry_run=False)
        self.assertTrue(approved['applied'])
        self.assertIn('User prefers morning focus work.', (mem_dir / 'MEMORY.md').read_text(encoding='utf-8'))

        rejected = wave6.review_pending_memory('test-mem', action='reject', item_id='pm-2', dry_run=False)
        self.assertTrue(rejected['applied'])
        self.assertFalse(pending_file.exists())


class V112SubagentSkillsPluginsAndQATests(_TempHubMixin, unittest.TestCase):
    def setUp(self):
        self._setup_hub()
        self.prof = self._make_profile('test-qa-bot')

    def tearDown(self):
        self._teardown_hub()

    def test_subagent_config_and_routing_and_inspector_surface(self):
        with self.assertRaises(bridge.BridgeError):
            wave6.set_bot_subagent_config('test-qa-bot', max_concurrent=99, dry_run=True)
        with self.assertRaises(bridge.BridgeError):
            wave6.set_bot_subagent_config('test-qa-bot', max_turns=500, dry_run=True)

        applied = wave6.set_bot_subagent_config(
            'test-qa-bot',
            provider='openai',
            model='gpt-4o-mini',
            reasoning_effort='low',
            max_concurrent=4,
            max_turns=25,
            dry_run=False,
        )
        self.assertTrue(applied['applied'])
        self.assertEqual(applied['after']['max_concurrent'], 4)
        self.assertEqual(applied['after']['max_turns'], 25)

        routing = wave6.get_bot_model_routing('test-qa-bot')
        self.assertEqual(routing['subagent_routing']['provider'], 'openai')
        self.assertEqual(routing['subagent_routing']['model'], 'gpt-4o-mini')
        self.assertEqual(routing['subagent_routing']['max_concurrent'], 4)
        self.assertEqual(routing['subagent_routing']['max_turns'], 25)

        inspected = bot_inspector.inspect_bot('test-qa-bot', days=7)
        self.assertTrue(inspected['hub_sha'])
        self.assertEqual(inspected['identity']['hub_sha'], inspected['hub_sha'])
        self.assertEqual(inspected['model_routing']['subagent_routing']['max_concurrent'], 4)

    def test_skill_linter_and_reset_bot_skills(self):
        bad_skill = '#BrokenHeading\nUses sk-1234567890abcdefghijklmnop\n'
        preview = wave6.upsert_bot_skill('test-qa-bot', 'my-skill', bad_skill, dry_run=True)
        self.assertTrue(preview['lint_warnings'])
        self.assertTrue(any('frontmatter' in w.lower() for w in preview['lint_warnings']))
        self.assertTrue(any('api key' in w.lower() for w in preview['lint_warnings']))
        self.assertTrue(any('heading' in w.lower() for w in preview['lint_warnings']))

        good_skill = '---\nname: my-skill\ndescription: Clean skill\n---\n\n# Good Heading\nBody text.\n'
        clean = wave6.upsert_bot_skill('test-qa-bot', 'my-skill', good_skill, dry_run=True)
        self.assertEqual(clean['lint_warnings'], [])

        # Install & disable a skill, then reset
        wave6.upsert_bot_skill('test-qa-bot', 'stuck-skill', good_skill, dry_run=False)
        wave6.toggle_bot_skill('test-qa-bot', 'stuck-skill', enabled=False, dry_run=False)
        reset_prev = wave6.reset_bot_skills('test-qa-bot', dry_run=True)
        self.assertEqual(reset_prev['before_disabled'], ['stuck-skill'])
        self.assertEqual(reset_prev['after_disabled'], [])

        reset_done = wave6.reset_bot_skills('test-qa-bot', dry_run=False)
        self.assertTrue(reset_done['applied'])
        self.assertEqual(wave6._safe_disabled_skills(self.prof), [])

    def test_plugin_catalog_search_and_install(self):
        cat_dir = self.home / 'custom-catalog'
        plug = cat_dir / 'rss-digest'
        plug.mkdir(parents=True, exist_ok=True)
        (plug / 'plugin.json').write_text(json.dumps({
            'name': 'rss-digest',
            'category': 'feeds',
            'version': '1.0.0',
            'description': 'Digest RSS feeds cleanly',
            'tags': ['rss', 'news'],
        }), encoding='utf-8')
        (plug / 'README.md').write_text('# RSS Digest\n', encoding='utf-8')

        with mock.patch.dict(os.environ, {'HERMES_PLUGIN_CATALOG_DIR': str(cat_dir)}):
            found = wave6.search_plugin_catalog(query='rss', category='feeds')
            self.assertTrue(found['catalog_available'])
            self.assertEqual(found['count'], 1)
            self.assertEqual(found['plugins'][0]['id'], 'rss-digest')

            prev = wave6.install_bot_plugin('test-qa-bot', 'rss-digest', dry_run=True)
            self.assertFalse(prev['applied'])
            self.assertEqual(prev['file_count'], 2)

            inst = wave6.install_bot_plugin('test-qa-bot', 'rss-digest', dry_run=False)
            self.assertTrue(inst['applied'])
            self.assertTrue((self.prof / 'plugins' / 'rss-digest' / 'plugin.json').is_file())
            cfg = wave6.load_config(self.prof)
            self.assertIn('rss-digest', cfg['plugins']['enabled'])

    def test_hub_sha_and_purge_test_bot_guards(self):
        health = wave1.get_gateway_health()
        self.assertTrue(health['hub_sha'])

        # Non-test prefix hard refused
        self._make_profile('prod-bot')
        with self.assertRaises(bridge.BridgeError):
            wave3.purge_test_bot('prod-bot', confirm=True, dry_run=False)

        # Missing confirm refused
        no_confirm = wave3.purge_test_bot('test-qa-bot', confirm=False, dry_run=False)
        self.assertEqual(no_confirm['code'], 'confirmation_required')
        self.assertTrue(self.prof.exists())

        # Dry run succeeds without deleting
        dry = wave3.purge_test_bot('test-qa-bot', confirm=False, dry_run=True)
        self.assertTrue(dry['prefix_allowed'])
        self.assertFalse(dry['applied'])
        self.assertTrue(self.prof.exists())

        # Confirmed purge removes profile and unregisters policy entry
        policy_path = self.base / 'policy.json'
        policy_path.write_text(json.dumps({
            'allowed_bots': ['prod-bot', 'test-qa-bot'],
            'allowed_tiers': ['read', 'operate', 'admin'],
            'bots': {'test-qa-bot': {'allowed_tiers': ['read', 'operate', 'admin']}},
        }), encoding='utf-8')
        with mock.patch.object(bridge, 'POLICY_PATH', str(policy_path)):
            purged = wave3.purge_test_bot('test-qa-bot', confirm=True, dry_run=False)
            self.assertTrue(purged['applied'])
            self.assertTrue(purged['purged'])
            self.assertTrue(purged['unregistered'])
            self.assertFalse(self.prof.exists())
            updated_policy = json.loads(policy_path.read_text(encoding='utf-8'))
            self.assertNotIn('test-qa-bot', updated_policy['allowed_bots'])
            self.assertNotIn('test-qa-bot', updated_policy['bots'])

    def test_catalog_count_is_135(self):
        tools = asyncio.run(bridge.mcp.list_tools())
        self.assertEqual(len(tools), 135)



class V112DeepReviewRegressionTests(_TempHubMixin, unittest.TestCase):
    def setUp(self):
        self._setup_hub()
        self.prof = self._make_profile('test-rev-bot')

    def tearDown(self):
        self._teardown_hub()

    def test_purge_fails_closed_when_activity_unverifiable(self):
        with mock.patch.object(wave3, 'activity', return_value={
            'activity_note': 'In-flight operations could not be verified',
            'in_flight': [],
            'enabled_jobs': [],
        }):
            res = wave3.purge_test_bot('test-rev-bot', confirm=True, dry_run=False)
            self.assertFalse(res['applied'])
            self.assertEqual(res['code'], 'activity_unverifiable')
            self.assertTrue(self.prof.exists())

    def test_purge_accepts_uppercase_prefix_and_handles_symlink_policy(self):
        dry = wave3.purge_test_bot('TEST-REV-BOT', dry_run=True)
        self.assertTrue(dry['prefix_allowed'])
        self.assertEqual(dry['bot'], 'test-rev-bot')

        real_pol = self.home / 'outside-policy.json'
        real_pol.write_text('{"allowed_bots": ["test-rev-bot"]}', encoding='utf-8')
        sym_pol = self.base / 'policy.json'
        sym_pol.symlink_to(real_pol)
        with mock.patch.object(bridge, 'POLICY_PATH', str(sym_pol)):
            self.assertFalse(wave1.unregister_bot_from_policy('test-rev-bot'))

    def test_rearm_defaults_to_dry_run_and_reports_resume_failure(self):
        fake_job = {'id': 'job-1', 'deliver': 'local', 'timezone': 'UTC', 'enabled': False, 'paused': True}
        with mock.patch.object(wave3, 'get_job', new=mock.AsyncMock(return_value=fake_job)):
            default_res = asyncio.run(wave3.rearm_bot_job('test-rev-bot', 'job-1'))
            self.assertEqual(default_res['status'], 'preview')
            self.assertFalse(default_res['applied'])

        api_mock = mock.AsyncMock(side_effect=[
            {'job': {'id': 'job-1', 'enabled': False, 'paused': True}},
            {'error': 'resume failed'},
        ])
        with mock.patch.object(wave3, 'get_job', new=mock.AsyncMock(return_value=fake_job)), \
             mock.patch.object(wave3.v, 'api', new=api_mock):
            res = asyncio.run(wave3.rearm_bot_job('test-rev-bot', 'job-1', dry_run=False))
            self.assertFalse(res['applied'])
            self.assertEqual(res['code'], 'rearm_incomplete')
            self.assertEqual(res['status'], 'error')

    def test_field_confirmed_strict_bool_vs_int(self):
        self.assertFalse(wave3._field_confirmed('monitor', False, 0))
        self.assertFalse(wave3._field_confirmed('monitor', True, 1))
        self.assertTrue(wave3._field_confirmed('monitor', False, False))

    def test_search_bot_sessions_closed_wal_and_nul_rejected(self):
        db_path = self.prof / 'state.db'
        conn = sqlite3.connect(db_path)
        conn.execute('PRAGMA journal_mode=WAL')
        conn.execute('CREATE TABLE sessions (id TEXT PRIMARY KEY, archived INTEGER DEFAULT 0)')
        conn.execute('CREATE TABLE messages (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT, role TEXT, content TEXT, timestamp TEXT)')
        conn.execute("INSERT INTO sessions (id, archived) VALUES ('s1', 0)")
        conn.execute("INSERT INTO messages (session_id, role, content, timestamp) VALUES ('s1', 'user', 'closed wal search hit', '2026-12-28T10:00:00Z')")
        conn.execute("CREATE VIRTUAL TABLE messages_fts USING fts5(content, content='messages', content_rowid='id')")
        conn.execute("INSERT INTO messages_fts(rowid, content) SELECT id, content FROM messages")
        conn.commit()
        conn.close()
        # Ensure WAL sidecars are absent (closed WAL state)
        for suf in ('-wal', '-shm'):
            Path(str(db_path) + suf).unlink(missing_ok=True)

        res = wave6.search_bot_sessions('test-rev-bot', 'closed wal', limit=5)
        self.assertEqual(res['count'], 1)
        self.assertEqual(res['search_mode'], 'fts5')

        with self.assertRaises(bridge.BridgeError):
            wave6.search_bot_sessions('test-rev-bot', 'bad\x00query')

    def test_review_pending_memory_blocks_secret_on_approve(self):
        mem_dir = self.prof / 'memories'
        mem_dir.mkdir(parents=True, exist_ok=True)
        (mem_dir / 'pending_memory.json').write_text(json.dumps([
            {'id': 'sec-1', 'target': 'MEMORY.md', 'content': 'Use key sk-supersecretvalue1234567890abcdef'},
        ]), encoding='utf-8')
        res = wave6.review_pending_memory('test-rev-bot', action='approve', item_id='sec-1', dry_run=False)
        self.assertFalse(res['applied'])
        self.assertEqual(res['code'], 'secret_content_refused')
        self.assertFalse((mem_dir / 'MEMORY.md').exists())

    def test_reset_bot_skills_blocks_symlink_escape_and_detects_corrupted_disabled(self):
        outside = self.home / 'outside-skill'
        outside.mkdir(parents=True, exist_ok=True)
        outside_marker = outside / '.disabled'
        outside_marker.write_text('1', encoding='utf-8')
        skills_dir = self.prof / 'skills'
        skills_dir.mkdir(parents=True, exist_ok=True)
        (skills_dir / 'escaped').symlink_to(outside)

        res = wave6.reset_bot_skills('test-rev-bot', skill_name='escaped', dry_run=False)
        self.assertTrue(res['applied'])
        self.assertEqual(res['cleared_markers'], [])
        self.assertTrue(outside_marker.exists())

    def test_install_bot_plugin_refuses_symlink_target_dir(self):
        cat_dir = self.home / 'cat-sym'
        plug = cat_dir / 'demo-plug'
        plug.mkdir(parents=True, exist_ok=True)
        (plug / 'plugin.json').write_text(json.dumps({'name': 'demo-plug', 'version': '1.0.0'}), encoding='utf-8')
        outside = self.home / 'outside-target'
        outside.mkdir(parents=True, exist_ok=True)
        (self.prof / 'plugins').mkdir(parents=True, exist_ok=True)
        (self.prof / 'plugins' / 'demo-plug').symlink_to(outside)

        with mock.patch.dict(os.environ, {'HERMES_PLUGIN_CATALOG_DIR': str(cat_dir)}):
            with self.assertRaises(bridge.BridgeError):
                wave6.install_bot_plugin('test-rev-bot', 'demo-plug', dry_run=False)
        self.assertFalse((outside / 'plugin.json').exists())

    def test_hub_sha_fallback_hashes_all_core_modules(self):
        fake_root = self.home / 'fake-hub'
        fake_root.mkdir(parents=True, exist_ok=True)
        (fake_root / 'bridge.py').write_text('x = 1\n', encoding='utf-8')
        (fake_root / 'wave6.py').write_text('y = 1\n', encoding='utf-8')
        with mock.patch.object(wave1, '__file__', str(fake_root / 'wave1.py')):
            sha1 = wave1.hub_sha()
            self.assertTrue(sha1.startswith('file:'))
            (fake_root / 'wave6.py').write_text('y = 2\n', encoding='utf-8')
            sha2 = wave1.hub_sha()
            self.assertNotEqual(sha1, sha2)


if __name__ == '__main__':
    unittest.main()


class PurgeOrphanAndCronUnsupportedRegressionTests(_TempHubMixin, unittest.TestCase):
    def setUp(self):
        self._setup_hub()
        self.policy_path = self.base / 'policy.json'

    def tearDown(self):
        self._teardown_hub()

    def _write_policy(self, allowed, tiers=('read', 'operate', 'admin'), bots=None):
        data = {
            'allowed_bots': list(allowed),
            'allowed_tiers': list(tiers),
            'bot_creation': {
                'enabled': True,
                'auto_register': True,
                'allowed_patterns': ['ega-*', 'test-*', 'qa-*', 'mcp-verify-*'],
                'default_tiers': ['read', 'operate', 'admin'],
            },
        }
        if bots is not None:
            data['bots'] = bots
        self.policy_path.write_text(json.dumps(data), encoding='utf-8')

    @staticmethod
    def _fake_hermes_create(profiles):
        def fake_run(code, payload, timeout=120):
            home = profiles / payload['name']
            home.mkdir()
            (home / 'profile.yaml').write_text(f"name: {payload['name']}\n", encoding='utf-8')
            (home / 'config.yaml').write_text('{}\n', encoding='utf-8')
            return {'ok': True}
        return fake_run

    def test_create_purge_recreate_same_disposable_id(self):
        self._write_policy([])
        name = 'ega-test-mcp-qa'
        home = self.profiles / name
        with mock.patch.object(bridge, 'POLICY_PATH', str(self.policy_path)), \
                mock.patch.object(bridge, '_run_hermes', side_effect=self._fake_hermes_create(self.profiles)):
            created = bridge.create_bot(bot_id=name, title='QA', ui_meta={'hermes-bots': {'qa': True}})
            self.assertTrue(created['created'])
            self.assertTrue(home.is_dir())

            purged = bridge.purge_test_bot(name, confirm=True, dry_run=False)
            self.assertTrue(purged['purged'])
            self.assertTrue(purged['unregistered'])
            self.assertFalse(purged['profile_path_exists'])
            self.assertFalse(home.exists())
            self.assertFalse(home.is_symlink())
            self.assertEqual(sorted(p.name for p in self.profiles.iterdir()), [])

            preview = bridge.create_bot(bot_id=name, title='QA', dry_run=True)
            self.assertTrue(preview['dry_run'])
            recreated = bridge.create_bot(bot_id=name, title='QA')
            self.assertTrue(recreated['created'])
            self.assertTrue(home.is_dir())

            again = bridge.purge_test_bot(name, confirm=True, dry_run=False)
            self.assertTrue(again['purged'])
            self.assertFalse(home.exists())
            self.assertEqual(sorted(p.name for p in self.profiles.iterdir()), [])

    def test_purge_cleans_lock_only_leftover_and_tombstone(self):
        self._write_policy(['ega-test-lock'])
        home = self.profiles / 'ega-test-lock'
        home.mkdir()
        (home / '.bridge.lock').write_text('', encoding='utf-8')
        deleted = self.profiles / '.deleted'
        deleted.mkdir()
        (deleted / 'ega-test-lock').write_text('', encoding='utf-8')
        with mock.patch.object(bridge, 'POLICY_PATH', str(self.policy_path)):
            with self.assertRaisesRegex(bridge.BridgeError, 'already exists'):
                bridge.create_bot(bot_id='ega-test-lock', title='QA', dry_run=True)
            res = bridge.purge_test_bot('ega-test-lock', confirm=True, dry_run=False)
            self.assertTrue(res['purged'])
            self.assertFalse(home.exists())
            self.assertFalse((deleted / 'ega-test-lock').exists())
            preview = bridge.create_bot(bot_id='ega-test-lock', title='QA', dry_run=True)
            self.assertTrue(preview['dry_run'])

    def test_orphan_disposable_profile_can_be_purged_but_non_test_orphan_refused(self):
        self._write_policy([])
        orphan = self._make_profile('ega-test-mcp-qa')
        prod = self._make_profile('prod-bot')
        with mock.patch.object(bridge, 'POLICY_PATH', str(self.policy_path)):
            dry = bridge.purge_test_bot('ega-test-mcp-qa', dry_run=True)
            self.assertTrue(dry['orphan'])
            self.assertTrue(orphan.exists())
            refused = bridge.purge_test_bot('ega-test-mcp-qa', confirm=False, dry_run=False)
            self.assertEqual(refused['code'], 'confirmation_required')
            self.assertTrue(orphan.exists())

            res = bridge.purge_test_bot('ega-test-mcp-qa', confirm=True, dry_run=False)
            self.assertTrue(res['purged'])
            self.assertTrue(res['orphan_cleanup'])
            self.assertFalse(orphan.exists())

            with self.assertRaises(bridge.BridgeError):
                bridge.purge_test_bot('prod-bot', confirm=True, dry_run=False)
            self.assertTrue(prod.exists())

    def test_orphan_cleanup_requires_global_admin_and_registered_bot_requires_admin(self):
        self._write_policy([], tiers=('read', 'operate'))
        orphan = self._make_profile('qa-orphan')
        with mock.patch.object(bridge, 'POLICY_PATH', str(self.policy_path)):
            with self.assertRaisesRegex(bridge.BridgeError, 'Policy denies access'):
                bridge.purge_test_bot('qa-orphan', confirm=True, dry_run=False)
        self.assertTrue(orphan.exists())

        self._write_policy(['test-noadmin'], bots={'test-noadmin': {'allowed_tiers': ['read', 'operate']}})
        registered = self._make_profile('test-noadmin')
        with mock.patch.object(bridge, 'POLICY_PATH', str(self.policy_path)):
            with self.assertRaisesRegex(bridge.BridgeError, 'Policy denies the requested tier: admin'):
                bridge.purge_test_bot('test-noadmin', confirm=True, dry_run=False)
        self.assertTrue(registered.exists())

    def test_orphan_cleanup_refuses_active_jobs_and_symlinks(self):
        self._write_policy([])
        orphan = self._make_profile('test-active')
        (orphan / 'cron').mkdir()
        (orphan / 'cron' / 'jobs.json').write_text(json.dumps([{'id': 'j1', 'enabled': True}]), encoding='utf-8')
        outside = self.home / 'outside'
        outside.mkdir()
        (self.profiles / 'test-link').symlink_to(outside)
        with mock.patch.object(bridge, 'POLICY_PATH', str(self.policy_path)):
            res = bridge.purge_test_bot('test-active', confirm=True, dry_run=False)
            self.assertEqual(res['code'], 'active_bot_refused')
            self.assertTrue(orphan.exists())
            with self.assertRaises(bridge.BridgeError):
                bridge.purge_test_bot('test-link', confirm=True, dry_run=False)
        self.assertTrue(outside.exists())

    def test_update_bot_job_zero_llm_only_gateway_400_is_structured(self):
        self._make_profile('test-cron')
        fake_job = {'id': 'job-1', 'name': 'watcher', 'prompt': 'check', 'schedule': '0 9 * * *', 'deliver': 'local', 'timezone': 'UTC', 'paused': True}
        err = {'error': 'No valid fields to update', 'http_status': 400}
        api_mock = mock.AsyncMock(return_value=dict(err))
        with mock.patch.object(wave3, 'get_job', new=mock.AsyncMock(return_value=fake_job)), \
                mock.patch.object(wave3.v, 'api', new=api_mock):
            res = asyncio.run(wave3.update_bot_job(
                'test-cron', 'job-1', enabled_toolsets=['web'], monitor=True,
                wake_agent=False, no_agent=True, continuity=True, dry_run=False,
            ))
        api_mock.assert_awaited_once()
        self.assertEqual(api_mock.await_args.kwargs['payload'], {
            'enabled_toolsets': ['web'], 'monitor': True, 'wake_agent': False,
            'no_agent': True, 'continuity': True,
        })
        self.assertIs(res['applied'], False)
        self.assertEqual(res['code'], 'gateway_fields_unsupported')
        self.assertEqual(res['gateway_dropped_fields'], ['enabled_toolsets', 'monitor', 'wake_agent', 'no_agent', 'continuity'])
        self.assertEqual(
            res['gateway_note'],
            'Gateway /api/jobs update handler does not support these fields yet; no job fields were modified.',
        )

        # Mixed update with a gateway-supported field keeps the raw gateway error.
        with mock.patch.object(wave3, 'get_job', new=mock.AsyncMock(return_value=fake_job)), \
                mock.patch.object(wave3.v, 'api', new=mock.AsyncMock(return_value=dict(err))):
            mixed = asyncio.run(wave3.update_bot_job('test-cron', 'job-1', name='renamed', monitor=True, dry_run=False))
        self.assertNotEqual(mixed.get('code'), 'gateway_fields_unsupported')
        self.assertEqual(mixed.get('http_status'), 400)
