"""Wave 6 tests with isolated profiles and synthetic credentials."""
import asyncio
import hashlib
import json
import os
import stat
import unittest
from unittest import mock

import bridge as b
import test_wave1


class Wave6Tests(unittest.TestCase):
    setUp = test_wave1.Wave1Tests.setUp
    profile = test_wave1.Wave1Tests.profile
    load = test_wave1.Wave1Tests.load
    native = test_wave1.Wave1Tests.native
    yaml_native = test_wave1.Wave1Tests.yaml_native
    policy = test_wave1.Wave1Tests.policy

    def seed(self, **sections):
        config = self.load(self.home / 'config.yaml')
        config.update(sections)
        (self.home / 'config.yaml').write_text(json.dumps(config))
        return config

    def assert_private(self, path, mode=0o600):
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), mode)

    def test_memory_preview_apply_snapshot_and_combined_conflict(self):
        empty = b.read_bot_memory('alpha')
        self.assertIsNone(empty['memory_md'])
        self.assertIsNone(empty['user_md'])
        revision = empty['memory_revision']
        preview = b.update_bot_memory('alpha', 'MEMORY.md', 'first', revision)
        self.assertEqual((preview['before'], preview['after'], preview['applied']), (None, 'first', False))
        self.assertFalse((self.home / 'memories').exists())
        self.assertFalse(b.BASE.exists())
        self.assertFalse((self.home / '.bridge.lock').exists())

        applied = b.update_bot_memory('alpha', 'MEMORY.md', 'first', revision, False)
        self.assertTrue(applied['applied'])
        self.assertEqual(applied['previous_revision'], revision)
        parent = self.home / 'memories'
        self.assert_private(parent, 0o700)
        self.assert_private(parent / 'MEMORY.md')
        snap = b.BASE / 'memory_revisions' / 'alpha' / (revision + '.json')
        self.assert_private(snap)
        self.assertEqual(json.loads(snap.read_text())['files'], {'MEMORY.md': None, 'USER.md': None})
        self.assertEqual(b.read_bot_memory('alpha')['memory_md'], 'first')
        self.assertEqual(b.update_bot_memory('alpha', 'USER.md', 'user', revision, False)['code'],
                         'revision_conflict')
        current = b.update_bot_memory('alpha', 'USER.md', '', applied['memory_revision'], False)
        self.assertNotEqual(current['memory_revision'], applied['memory_revision'])
        self.assertEqual(b.read_bot_memory('alpha')['user_md'], '')

    def test_memory_rejects_invalid_input_and_untrusted_paths(self):
        for target, content, dry_run in (
            ('../USER.md', '', True), ('USER.md', None, True),
            ('USER.md', 'm' * 200001, True), ('USER.md', '', 1),
        ):
            with self.subTest(target=target, dry_run=dry_run), self.assertRaises(b.BridgeError):
                b.update_bot_memory('alpha', target, content, dry_run=dry_run)
        parent = self.home / 'memories'
        outside = self.root / 'outside'
        outside.mkdir()
        parent.symlink_to(outside, target_is_directory=True)
        with self.assertRaises(b.BridgeError):
            b.read_bot_memory('alpha')
        with self.assertRaises(b.BridgeError):
            b.update_bot_memory('alpha', 'USER.md', 'test', dry_run=False)
        self.assertEqual(list(outside.iterdir()), [])
        parent.unlink()
        parent.mkdir()
        (parent / 'USER.md').symlink_to(outside / 'absent')
        with self.assertRaises(b.BridgeError):
            b.read_bot_memory('alpha')

    def test_skill_listing_read_and_update(self):
        self.assertEqual(b.list_bot_skills('alpha')['skills'], [])
        self.assertEqual(b.read_bot_skill('alpha', 'absent')['code'], 'skill_not_found')
        content = '---\nname: Check\ndescription: Synthetic\n---\n# Practice\n'
        preview = b.upsert_bot_skill('alpha', 'category/check', content)
        self.assertTrue(preview['creating'])
        self.assertFalse(preview['applied'])
        self.assertFalse((self.home / 'skills').exists())
        applied = b.upsert_bot_skill('alpha', 'category/check', content, dry_run=False)
        revision = hashlib.sha256(content.encode()).hexdigest()
        self.assertEqual(applied['revision'], revision)
        self.assertEqual(b.read_bot_skill('alpha', 'category/check')['content'], content)
        b.upsert_bot_skill('alpha', 'flat', '# Flat', dry_run=False)
        root = self.home / 'skills'
        (root / '.hidden').mkdir()
        (root / '.hidden' / 'SKILL.md').write_text('hidden')
        (root / 'linked').symlink_to(root / 'flat', target_is_directory=True)
        (root / 'category' / 'SKILL.md').symlink_to(root / 'flat' / 'SKILL.md')
        (root / 'fifo').mkdir()
        os.mkfifo(root / 'fifo' / 'SKILL.md')
        rows = b.list_bot_skills('alpha')['skills']
        self.assertEqual([row['skill'] for row in rows], ['category/check', 'flat'])
        self.assertEqual(rows[0]['path'], 'skills/category/check/SKILL.md')
        self.assertEqual(rows[0]['name'], 'Check')
        self.assertEqual(rows[0]['description'], 'Synthetic')
        self.assertEqual(rows[0]['size_bytes'], len(content.encode()))
        self.assertEqual(rows[1]['name'], 'Flat')
        self.assertEqual(b.upsert_bot_skill('alpha', 'category/check', 'new', 'stale', False)['code'],
                         'revision_conflict')
        result = b.upsert_bot_skill('alpha', 'category/check', 'new', revision, False)
        self.assertTrue(result['updating'])
        self.assertTrue(result['applied'])
        self.assert_private(root / 'category' / 'check' / 'SKILL.md')
        snap = b.BASE / 'skill_revisions' / 'alpha' / 'category' / 'check' / (revision + '.json')
        self.assert_private(snap)
        self.assertEqual(json.loads(snap.read_text())['files']['SKILL.md'], content)

    def test_skill_path_and_content_validation(self):
        for skill in ('../escape', '/root', '.archive/foo', 'a/b/c', 'a//b', 'a/..', 'a\\b', 'A'):
            with self.subTest(skill=skill), self.assertRaises(b.BridgeError):
                b.read_bot_skill('alpha', skill)
        for content, dry_run in (('', True), ('a' * 200001, True), ('# Skill', 0)):
            with self.assertRaises(b.BridgeError):
                b.upsert_bot_skill('alpha', 'valid', content, dry_run=dry_run)
        root = self.home / 'skills'
        root.mkdir()
        (root / 'alias').symlink_to(self.root, target_is_directory=True)
        for operation in (lambda: b.read_bot_skill('alpha', 'alias'),
                          lambda: b.upsert_bot_skill('alpha', 'alias/check', '# Check', dry_run=False)):
            with self.assertRaises(b.BridgeError):
                operation()
        self.assertFalse((self.root / 'check').exists())

    def test_skill_copy_checks_both_bot_scopes_before_read_and_copies_only_markdown(self):
        source = self.home / 'skills' / 'sample'
        b.upsert_bot_skill('alpha', 'sample', '# Source', dry_run=False)
        (source / '.env').write_text('synthetic-sidecar')
        self.policy(allowed_bots=['alpha', 'beta'], allowed_tiers={'alpha': ['operate'], 'beta': ['operate']})
        with mock.patch.object(b, '_profile_home') as lookup, self.assertRaisesRegex(b.BridgeError, 'read'):
            b.copy_bot_skill('alpha', 'beta', 'sample')
        lookup.assert_not_called()
        self.policy(allowed_bots=['alpha', 'beta'], allowed_tiers={'alpha': ['read'], 'beta': ['read']})
        with self.assertRaisesRegex(b.BridgeError, 'operate'):
            b.copy_bot_skill('alpha', 'beta', 'sample', dry_run=False)
        self.policy(allowed_bots=['alpha', 'beta'], allowed_tiers={'alpha': ['read'], 'beta': ['operate']})
        self.assertEqual(b.copy_bot_skill('alpha', 'beta', 'missing')['code'], 'skill_not_found')
        preview = b.copy_bot_skill(' ALPHA ', ' BETA ', 'sample')
        self.assertFalse(preview['applied'])
        target = b.PROFILES / 'beta' / 'skills' / 'sample'
        self.assertFalse(target.exists())
        self.assertTrue(b.copy_bot_skill('alpha', 'beta', 'sample', dry_run=False)['applied'])
        self.assertEqual([item.name for item in target.iterdir()], ['SKILL.md'])
        self.assertEqual(b.copy_bot_skill('alpha', 'beta', 'sample', dry_run=False)['code'], 'skill_already_exists')
        (target / 'SKILL.md').write_text('target edit')
        self.assertTrue(b.copy_bot_skill('alpha', 'beta', 'sample', overwrite=True, dry_run=False)['applied'])
        self.assertEqual((target / 'SKILL.md').read_text(), '# Source')
        audit = (b.BASE / 'audit.jsonl').read_text()
        self.assertIn('copy_bot_skill', audit)
        self.assertNotIn('synthetic-sidecar', audit)

    def test_toolsets_and_mcp_toggle_preserve_config_and_redact(self):
        server = dict(url='https://username:synthetic-userinfo@example.test/p?token=synthetic-query',
                      auth={'scheme': 'synthetic-auth'}, oauth={'token': 'synthetic-oauth'},
                      env={'CREDENTIAL': 'synthetic-env'}, headers={'X-Auth': 'synthetic-header'})
        config = self.seed(toolsets=['default'], enabled_toolsets=['first'], mcp_servers={
            'http': server, 'stdio': dict(command='/opt/bin/worker', args=['synthetic-arg']),
        })
        path = self.home / 'config.yaml'
        original = path.read_bytes()
        summary = b.list_bot_toolsets('alpha')
        self.assertEqual(summary['toolsets'], ['default'])
        self.assertEqual(summary['enabled_toolsets'], ['first'])
        self.assertEqual(summary['mcp_servers']['http'],
                         dict(enabled=True, transport_type='http', url_host_or_command='example.test'))
        self.assertEqual(summary['mcp_servers']['stdio']['url_host_or_command'], 'worker')
        revision = summary['revision']
        self.assertFalse(b.set_bot_toolsets('alpha', ['mcp:stdio'], revision)['applied'])
        self.assertFalse(b.toggle_bot_mcp_server('alpha', 'http', False, revision)['applied'])
        self.assertEqual(path.read_bytes(), original)
        applied = b.set_bot_toolsets('alpha', ['mcp:stdio'], revision, False)
        self.assertTrue(applied['applied'])
        self.assertEqual(applied['previous_revision'], revision)
        self.assertEqual(b.toggle_bot_mcp_server('alpha', 'unknown', True)['code'], 'mcp_server_not_found')
        self.assertEqual(b.toggle_bot_mcp_server('alpha', 'http', False, revision, False)['code'], 'revision_conflict')
        result = b.toggle_bot_mcp_server('alpha', 'http', False, applied['revision'], False)
        self.assertTrue(result['applied'])
        config['enabled_toolsets'] = ['mcp:stdio']
        config['mcp_servers']['http']['enabled'] = False
        self.assertEqual(self.load(path), config)
        self.assertFalse(b.list_bot_toolsets('alpha')['mcp_servers']['http']['enabled'])
        self.assertNotIn('synthetic-', json.dumps([summary, applied, result]))
        self.assertNotIn('synthetic-', (b.BASE / 'audit.jsonl').read_text())
        for names in ('name', [''], ['illegal name'], [42]):
            with self.assertRaises(b.BridgeError):
                b.set_bot_toolsets('alpha', names)
        with self.assertRaises(b.BridgeError):
            b.toggle_bot_mcp_server('alpha', 'http', 1)

    def test_model_routing_preview_preservation_and_policy(self):
        config = self.seed(
            model=dict(provider='old', default='m0', base_url='https://old.test/?token=synthetic-primary'),
            fallback_model=dict(provider='old', model='legacy', api_key='synthetic-fallback'),
            auxiliary=dict(vision=dict(provider='old', model='model', api_key='synthetic-aux-key',
                                       base_url='https://user:synthetic-aux-url@old.test/', timeout=42, language='en')),
        )
        self.policy()
        route = b.get_bot_model_routing('alpha')
        self.assertEqual(route['primary']['model'], 'm0')
        self.assertEqual(route['fallback_providers'][0]['model'], 'legacy')
        self.assertEqual(route['auxiliary']['vision']['base_url'], '[REDACTED]')
        path = self.home / 'config.yaml'
        original = path.read_bytes()
        chain = [dict(provider='new', model='m1', base_url='https://new.test/v1'), dict(provider='old', model='m2')]
        revision = route['revision']
        with self.assertRaisesRegex(b.BridgeError, 'Policy'):
            b.set_bot_fallback_models('alpha', chain + [dict(provider='blocked', model='m3')])
        with self.assertRaisesRegex(b.BridgeError, 'Fallback entries'):
            b.set_bot_fallback_models('alpha', [dict(provider='old', model='m1', api_key='synthetic-rejected')])
        with self.assertRaisesRegex(b.BridgeError, 'Policy'):
            b.set_bot_auxiliary_model('alpha', 'vision', 'blocked', 'x')
        with self.assertRaisesRegex(b.BridgeError, 'base_url'):
            b.set_bot_auxiliary_model('alpha', 'vision', 'new', 'm1', 'https://new.test/?secret=synthetic-query')
        with self.assertRaisesRegex(b.BridgeError, 'Invalid auxiliary task'):
            b.set_bot_auxiliary_model('alpha', '../vision')
        preview = b.set_bot_fallback_models('alpha', chain, revision)
        self.assertFalse(preview['applied'])
        self.assertEqual(path.read_bytes(), original)
        applied = b.set_bot_fallback_models('alpha', chain, revision, False)
        self.assertEqual(applied['previous_revision'], revision)
        self.assertEqual(self.load(path)['fallback_providers'], chain)
        self.assertNotIn('fallback_model', self.load(path))
        self.assertEqual(b.set_bot_auxiliary_model('alpha', 'vision', expected_revision=revision,
                                                   dry_run=False)['code'], 'revision_conflict')
        aux = b.set_bot_auxiliary_model('alpha', 'vision', 'new', 'm3')
        self.assertFalse(aux['applied'])
        pinned = b.set_bot_auxiliary_model('alpha', 'vision', 'new', 'm3', dry_run=False)
        self.assertTrue(pinned['applied'])
        reset = b.set_bot_auxiliary_model('alpha', 'vision', expected_revision=pinned['revision'], dry_run=False)
        self.assertTrue(reset['applied'])
        config['auxiliary']['vision'].update(provider='auto', model='', base_url='')
        self.assertEqual(self.load(path)['auxiliary'], config['auxiliary'])
        self.assertTrue(b.set_bot_fallback_models('alpha', [], dry_run=False)['applied'])
        self.assertEqual(b.get_bot_model_routing('alpha')['fallback_providers'], [])
        self.assertNotIn('synthetic-', json.dumps([route, preview, applied, aux, pinned, reset]))
        self.assertNotIn('synthetic-', (b.BASE / 'audit.jsonl').read_text())

    def test_yaml_errors_do_not_echo_credentials(self):
        with mock.patch.object(b, '_run_hermes', side_effect=b.BridgeError('synthetic-parser-secret')):
            with self.assertRaisesRegex(b.BridgeError, '^Cannot read profile config$'):
                b.set_bot_toolsets('alpha', [], dry_run=False)
        self.assertNotIn('synthetic-parser-secret', (b.BASE / 'audit.jsonl').read_text())

    def test_mcp_registration_and_required_arguments(self):
        tools = {tool.name: tool for tool in asyncio.run(b.mcp.list_tools())}
        expected = {'read_bot_memory', 'update_bot_memory', 'list_bot_skills', 'read_bot_skill',
                    'upsert_bot_skill', 'copy_bot_skill', 'list_bot_toolsets', 'set_bot_toolsets',
                    'toggle_bot_mcp_server', 'get_bot_model_routing', 'set_bot_fallback_models',
                    'set_bot_auxiliary_model'}
        self.assertTrue(expected <= tools.keys())
        schema = tools['copy_bot_skill'].input_schema
        self.assertEqual(set(schema['required']), {'source_bot', 'target_bot', 'skill'})
        self.assertTrue(schema['properties']['dry_run']['default'])

    def test_mcp_disabled_override_survives_enabled_toggle(self):
        self.seed(mcp_servers={'server': dict(command='worker', enabled='off', disabled='yes')})
        result = b.toggle_bot_mcp_server('alpha', 'server', True, dry_run=False)
        self.assertFalse(result['before'])
        self.assertTrue(result['after'])
        self.assertFalse(result['effective_enabled'])
        self.assertFalse(b.list_bot_toolsets('alpha')['mcp_servers']['server']['enabled'])
        config = self.load(self.home / 'config.yaml')
        self.assertEqual(config['mcp_servers']['server']['disabled'], 'yes')



from pathlib import Path
import tempfile
import bridge
import wave3
import wave6

class SkillsCapabilitiesP02Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.profiles = self.root / 'profiles'
        self.profiles.mkdir(mode=0o700)
        self.base = self.root / 'bridge'
        self.base.mkdir(mode=0o700)
        self.src = self.profiles / 'alpha'
        self.dst = self.profiles / 'beta'
        self.src.mkdir(mode=0o700)
        self.dst.mkdir(mode=0o700)
        import yaml as _yaml
        self._yaml = _yaml
        (self.src / 'config.yaml').write_text(_yaml.safe_dump({
            'model': {'provider': 'openrouter', 'default': 'openai/gpt-4.1-mini', 'reasoning_effort': 'medium', 'service_tier': 'auto'},
            'enabled_toolsets': ['web'],
            'auxiliary': {'vision': {'provider': 'auto', 'model': ''}, 'summary': {'provider': 'openrouter', 'model': 'openai/gpt-4.1-nano'}},
        }), encoding='utf-8')
        (self.dst / 'config.yaml').write_text(_yaml.safe_dump({'enabled_toolsets': ['web']}), encoding='utf-8')
        sdir = self.src / 'skills' / 'radar-pack'
        (sdir / 'references').mkdir(parents=True, mode=0o700)
        (sdir / 'SKILL.md').write_text('---\nname: Radar Pack\n---\nInstructions\n', encoding='utf-8')
        (sdir / 'references' / 'guide.md').write_text('# Guide\nDetails\n', encoding='utf-8')

        self.patches = [
            mock.patch.object(bridge, 'PROFILES', self.profiles),
            mock.patch.object(bridge, 'BASE', self.base),
            mock.patch.object(bridge, '_yaml_load', side_effect=lambda p: _yaml.safe_load(p.read_text(encoding='utf-8')) or {} if p.exists() else {}),
            mock.patch.object(wave6.w, 'parse_config', side_effect=lambda raw: _yaml.safe_load(raw) or {}),
            mock.patch.object(wave3, 'dump_yaml', side_effect=lambda data: _yaml.safe_dump(data, sort_keys=False)),
            mock.patch.object(wave6, '_gateway_get_json_with_reason', return_value=(None, 'http_401')),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        self.tmp.cleanup()

    def test_toggle_bot_skill_disables_and_reenables_without_deleting(self):
        prev = wave6.toggle_bot_skill('alpha', 'radar-pack', enabled=False, dry_run=True)
        self.assertFalse(prev['applied'])
        self.assertTrue(prev['before_enabled'])
        self.assertFalse(prev['after_enabled'])

        dis = wave6.toggle_bot_skill('alpha', 'radar-pack', enabled=False, dry_run=False)
        self.assertTrue(dis['applied'])
        self.assertIn('radar-pack', dis['disabled_skills'])
        self.assertTrue((self.src / 'skills' / 'radar-pack' / 'SKILL.md').exists())

        listed = wave6.list_bot_skills('alpha')
        self.assertEqual(listed['skills'][0]['status'], 'disabled')
        self.assertFalse(listed['skills'][0]['enabled'])

        ena = wave6.toggle_bot_skill('alpha', 'radar-pack', enabled=True, dry_run=False)
        self.assertTrue(ena['applied'])
        self.assertNotIn('radar-pack', ena['disabled_skills'])

        missing = wave6.toggle_bot_skill('alpha', 'no-such-skill', enabled=False, dry_run=True)
        self.assertEqual(missing['code'], 'skill_not_found')

    def test_copy_bot_skill_include_resources_and_security(self):
        prev = wave6.copy_bot_skill('alpha', 'beta', 'radar-pack', include_resources=True, dry_run=True)
        self.assertFalse(prev['applied'])
        self.assertEqual(prev['resource_count'], 1)
        self.assertEqual(prev['resource_files'][0]['path'], 'references/guide.md')

        res = wave6.copy_bot_skill('alpha', 'beta', 'radar-pack', include_resources=True, dry_run=False)
        self.assertTrue(res['applied'])
        self.assertEqual(res['resources_copied'], 1)
        self.assertTrue((self.dst / 'skills' / 'radar-pack' / 'references' / 'guide.md').exists())

        # Secret-like resource filename must be refused
        (self.src / 'skills' / 'radar-pack' / 'secret_keys.txt').write_text('nope', encoding='utf-8')
        with self.assertRaises(bridge.BridgeError):
            wave6.copy_bot_skill('alpha', 'beta', 'radar-pack', overwrite=True, include_resources=True, dry_run=True)

    def test_gateway_discovery_and_model_routing_metadata(self):
        with mock.patch.object(wave6, '_gateway_get_json_with_reason', side_effect=lambda _n, _h, path: ({'toolsets': ['web', 'browser']} if 'toolsets' in path else {'skills': [{'name': 'native-a'}]}, '')):
            ts = wave6.list_bot_toolsets('alpha')
            sk = wave6.list_bot_skills('alpha')
        self.assertEqual(ts['discovery_source'], 'local+gateway')
        self.assertEqual(ts['available_toolsets'], ['web', 'browser'])
        self.assertEqual(sk['discovery_source'], 'local+gateway')
        self.assertEqual(sk['gateway_skills'], [{'name': 'native-a'}])

        routing = wave6.get_bot_model_routing('alpha')
        self.assertEqual(routing['primary_source'], 'pinned')
        self.assertEqual(routing['reasoning_effort'], 'medium')
        self.assertEqual(routing['service_tier'], 'auto')
        self.assertEqual(routing['auxiliary_sources']['vision'], 'auto')
        self.assertEqual(routing['auxiliary_sources']['summary'], 'pinned')

        inherited = wave6.get_bot_model_routing('beta')
        self.assertEqual(inherited['primary_source'], 'inherited')

