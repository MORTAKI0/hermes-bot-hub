"""HBH-18 acceptance tests for versioned bot config bundles.

All state lives in disposable temporary profiles. No live fleet, gateway,
network, credentials, or databases are touched.
"""
import asyncio
import copy
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import subprocess
import unittest
from unittest import mock

import bridge as b
import config_bundles
import test_wave1
import wave1 as w
import wave3
import wave6


SOUL_MARKER = 'SYNTHETIC-SOUL-PROMPT-MARKER-987654'
JOB_PROMPT_MARKER = 'SYNTHETIC-JOB-PROMPT-MARKER-456123'
SKILL_MARKER = 'SYNTHETIC-SKILL-BODY-MARKER-321'
PLANTED_KEY = 'planted-side-effect-key-0123456789'
PLANTED_AUTH = 'planted-auth-token-XYZ-987654'
PLANTED_ACCESS = 'planted-access-secret-ABC-123456'


class ConfigBundleTests(unittest.TestCase):
    profile = test_wave1.Wave1Tests.profile
    load = test_wave1.Wave1Tests.load
    native = test_wave1.Wave1Tests.native
    yaml_native = test_wave1.Wave1Tests.yaml_native
    policy = test_wave1.Wave1Tests.policy

    def setUp(self):
        test_wave1.Wave1Tests.setUp(self)
        self.resolve_patch = mock.patch.object(
            wave3, 'resolve_schedule',
            return_value=dict(kind='cron', expr='0 9 * * *'))
        self.resolve_mock = self.resolve_patch.start()
        self.addCleanup(self.resolve_patch.stop)
        # Match production: failed Hermes subprocesses surface as BridgeError.
        raw_native = self.native

        def native_safe(code, payload=None, **kwargs):
            try:
                return raw_native(code, payload, **kwargs)
            except subprocess.CalledProcessError:
                raise b.BridgeError('Hermes profile operation failed') from None

        self.native_mock.side_effect = native_safe
        # Useful default credentials and auth material that must never leak or change.
        (self.home / '.env').write_text('API_SERVER_KEY=' + PLANTED_KEY + '\n')
        (self.home / 'auth.json').write_text(json.dumps({
            'provider': 'new',
            'access_token': PLANTED_AUTH,
            'api_key': PLANTED_ACCESS,
        }))
        os.chmod(self.home / '.env', 0o600)
        os.chmod(self.home / 'auth.json', 0o600)

    # ------------------------------------------------------------------ helpers

    def valid_bundle(self):
        return {
            'description': 'Updated synthetic description',
            'soul': '# Soul\n' + SOUL_MARKER + '\nBe precise.',
            'skills': {'new-skill': '# New\n' + SKILL_MARKER + '\n'},
            'routes': {
                'primary': {
                    'provider': 'new', 'model': 'm1',
                    'base_url': 'https://api.example.test/v1',
                },
                'fallbacks': [
                    {'provider': 'new', 'model': 'm2',
                     'base_url': 'https://backup.example.test'},
                ],
                'auxiliary': {
                    'title': {'provider': 'new', 'model': 'm3'},
                    'vision': {'provider': 'auto', 'model': ''},
                },
            },
            'tools': {
                'enabled_toolsets': ['default', 'mcp:stdio'],
                'platform_toolsets': {
                    'api_server': ['default'],
                    'cli': ['default', 'mcp:stdio'],
                },
                'disabled_toolsets': ['web'],
            },
            'schedules': [{
                'id': 'bundle-job',
                'name': 'Bundle Routine',
                'schedule': '0 9 * * *',
                'prompt': 'Check releases ' + JOB_PROMPT_MARKER,
                'deliver': 'local',
                'timezone': 'UTC',
                'enabled': True,
                'repeat': 2,
            }],
        }

    def write_file(self, path, content, mode=0o600):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        for parent in (path.parent, path.parent.parent):
            if parent != self.home and self.home in parent.parents or parent == self.home:
                if parent != self.home:
                    try:
                        os.chmod(parent, 0o700)
                    except OSError:
                        pass
        os.chmod(path.parent, 0o700)
        path.write_text(content)
        os.chmod(path, mode)
        return path

    def seed_skill(self, skill, content):
        path = self.home / 'skills' / skill / 'SKILL.md'
        self.write_file(path, content)
        return path

    def seed_jobs(self, payload, wrapper=True):
        if wrapper:
            data = dict(jobs=payload, version=7, metadata={'keep': True})
        else:
            data = payload
        return self.write_file(self.home / 'cron' / 'jobs.json',
                               json.dumps(data), mode=0o600)

    def tree(self, root):
        root = Path(root)
        out = {}
        if not root.exists() and not root.is_symlink():
            return out
        if root.is_symlink():
            return {'.': ('link', os.readlink(root))}
        for current, dirs, files in os.walk(root):
            for name in sorted(dirs + files):
                path = Path(current) / name
                rel = str(path.relative_to(root))
                info = path.lstat()
                if stat.S_ISLNK(info.st_mode):
                    out[rel] = ('link', os.readlink(path))
                elif stat.S_ISDIR(info.st_mode):
                    out[rel] = ('dir', stat.S_IMODE(info.st_mode))
                else:
                    out[rel] = ('file', stat.S_IMODE(info.st_mode), path.read_bytes())
        return out

    def stable_tree(self, root):
        data = root if isinstance(root, dict) else self.tree(root)
        return {k: v for k, v in data.items() if k != '.bridge.lock'}

    def assert_private(self, path, mode=0o600):
        self.assertEqual(stat.S_IMODE(Path(path).stat().st_mode), mode)

    def no_network_patches(self):
        return (
            mock.patch.object(b, '_api', side_effect=AssertionError('network')),
            mock.patch.object(b.httpx, 'AsyncClient', side_effect=AssertionError('network')),
            mock.patch.object(b, '_provision_key', side_effect=AssertionError('provision')),
            mock.patch.object(wave3, 'archive_bot', side_effect=AssertionError('archive')),
        )

    # ------------------------------------------------- 1. preview / versioning

    def test_preview_full_bundle_writes_nothing_and_returns_safe_summary(self):
        self.seed_skill('old-skill', '# Old skill')
        self.seed_skill('update-me', '# Before update')
        self.seed_jobs([{'id': 'existing', 'name': 'Existing', 'schedule': '0 1 * * *',
                         'prompt': 'existing prompt'}])
        bundle = self.valid_bundle()
        bundle['skills']['update-me'] = '# Updated skill\n' + SKILL_MARKER
        bundle['skills_delete'] = ['old-skill', 'absent-skill']
        before_tree = self.tree(self.home)
        before_base = self.tree(b.BASE)

        patches = self.no_network_patches()
        with patches[0], patches[1], patches[2], patches[3]:
            preview = b.apply_bot_config_bundle('alpha', bundle)

        self.assertEqual(self.tree(self.home), before_tree)
        self.assertEqual(self.tree(b.BASE), before_base)
        self.assertFalse(b.BASE.exists())
        self.assertFalse((self.home / '.bridge.lock').exists())
        self.assertEqual(preview['bot'], 'alpha')
        self.assertEqual(preview['mode'], 'preview')
        self.assertFalse(preview['applied'])
        self.assertTrue(preview['dry_run'])
        self.assertEqual(preview['validation'], 'valid')
        self.assertFalse(preview['revision_conflict'] if 'revision_conflict' in preview else False)
        self.assertEqual(preview['revision'], preview['expected_revision'])
        self.assertEqual(preview['before_revision'], preview['revision'])
        self.assertNotEqual(preview['target_revision'], preview['revision'])
        self.assertNotEqual(preview['expected_revision'], preview['target_revision'])
        self.assertEqual(len(preview['preview_version']), 64)
        self.assertEqual(preview['bundle_version'], preview['preview_version'])
        self.assertEqual(len(preview['bundle_digest']), 64)
        for key in ('components', 'changes', 'changed_components', 'warnings',
                    'gateway_reload_note'):
            self.assertIn(key, preview)
        self.assertIn('routes', preview['changed_components'])
        self.assertIn('tools', preview['changed_components'])
        self.assertIn('schedules', preview['changed_components'])
        self.assertIn('skills', preview['changed_components'])
        self.assertIn('soul', preview['changed_components'])
        self.assertIn('description', preview['changed_components'])
        self.assertIn('reload', preview['gateway_reload_note'])
        self.assertIn({'code': 'missing_skill', 'skill': 'absent-skill'}, preview['warnings'])
        self.assertIn('new-skill', preview['changes']['skills']['added'])
        self.assertIn('update-me', preview['changes']['skills']['updated'])
        self.assertIn('old-skill', preview['changes']['skills']['removed'])
        self.assertEqual(preview['changes']['skills']['missing_delete'], ['absent-skill'])
        self.assertIn('new-skill', preview['components']['skills']['added'])
        self.assertTrue(preview['changes']['routes']['changed'])
        self.assertTrue(preview['changes']['tools']['changed'])
        self.assertTrue(preview['changes']['schedules']['changed'])
        self.assertEqual(preview['changes']['schedules']['removed_ids'], ['existing'])
        self.assertEqual(preview['changes']['schedules']['added_ids'], ['bundle-job'])
        self.assertEqual(preview['components']['cron/jobs.json']['before_count'], 1)
        self.assertEqual(preview['components']['cron/jobs.json']['after_count'], 1)
        # Summaries carry hashes/counts/identifiers, never raw soul or prompts.
        serialized = json.dumps(preview)
        for marker in (SOUL_MARKER, JOB_PROMPT_MARKER, SKILL_MARKER,
                       PLANTED_KEY, PLANTED_AUTH, PLANTED_ACCESS):
            self.assertNotIn(marker, serialized)

    def test_preview_without_routing_changes_reports_no_reload(self):
        preview = b.apply_bot_config_bundle('alpha', {'soul': 'Simple soul only'})
        self.assertFalse(preview['applied'])
        self.assertTrue(preview['dry_run'])
        self.assertIn('No gateway reload', preview['gateway_reload_note'])
        self.assertEqual(preview['changed_components'], ['soul'])
        self.assertFalse(b.BASE.exists())
        self.assertFalse((self.home / '.bridge.lock').exists())
        self.assertEqual((self.home / 'SOUL.md').read_text(), 'Helpful')

    def test_rejects_unknown_forbidden_and_credential_keys(self):
        bad_bundles = [
            {'unknown': 1},
            {'deploy': True},
            {'merge': True},
        ]
        for key in ('credential', 'credentials', 'secret', 'secrets', 'password',
                    'passwd', 'token', 'api_key', 'apikey', 'api-key', 'auth',
                    'authorization', 'env', '.env', 'dotenv', 'environment',
                    'archive', 'archive_bot', 'archived', 'archived_at',
                    'archive_reason', 'private_key', 'access_key', 'bearer'):
            bad_bundles.append({key: 'planted'})
        bad_bundles.extend([
            {'soul': {'secret': 'x'}},
            {'routes': {'primary': {'provider': 'new', 'model': 'm1', 'api_key': 'x'}}},
            {'routes': {'primary': {'provider': 'new', 'model': 'm1', 'token': 'x'}}},
            {'tools': {'enabled_toolsets': ['default'], 'credentials': {}}},
            {'schedules': [{'name': 'n', 'schedule': '0 9 * * *', 'prompt': 'p',
                            'api_key': 'planted'}]},
            {'schedules': [{'name': 'n', 'schedule': '0 9 * * *', 'prompt': 'p',
                            'env': {'SECRET': 'x'}}]},
            {'skills': {'valid': {'password': 'x'}}},
            {'profile.yaml': 'x'},
            {'SOUL.md': 'x'},
            {'schedules': {'jobs': [], 'archive': []}},
        ])
        before = self.tree(self.home)
        for bundle in bad_bundles:
            with self.subTest(bundle=bundle), self.assertRaises(b.BridgeError):
                b.apply_bot_config_bundle('alpha', bundle)
        self.assertEqual(self.tree(self.home), before)
        self.assertFalse((b.BASE / config_bundles.STORE_NAME).exists())
        self.assertFalse((b.BASE / config_bundles.SNAPSHOT_GROUP).exists())

    def test_rejects_oversize_deep_and_wrong_type_bundles(self):
        huge = {'skills': {f'skill{i}': 'x' * 190000 for i in range(25)}}
        deep = {}
        cursor = deep
        for _ in range(15):
            cursor['a'] = {}
            cursor = cursor['a']
        deep_bundle = {'soul': deep}
        bad = [
            [], 'text', None, 5,
            {'soul': 123}, {'description': 123}, {'description': 'x' * 4001},
            {'soul': 'x' * 200001}, {'soul': 'bad\x00soul'},
            {'skills': ['not-a-map']}, {'skills': {'valid': None}},
            {'skills': {'valid': 42}},
            {'routes': []}, {'routes': {'primary': 'new/m1'}},
            {'routes': {'primary': []}},
            {'routes': {'primary': {'provider': 'new', 'model': 'm1', 'extra': 1}}},
            {'tools': []}, {'tools': {'enabled_toolsets': 'default'}},
            {'tools': {'enabled_toolsets': ['bad tool']}},
            {'tools': {'platform_toolsets': 'api_server'}},
            {'tools': {'platform_toolsets': {'unknown': ['default']}}},
            {'tools': {'platform_toolsets': ['unknown']}},
            {'schedules': {}}, {'schedules': {'jobs': [], 'extra': []}},
            {'schedules': [{'name': 'n'}]},
            {'schedules': [{'name': 'n', 'schedule': '0 9 * * *', 'prompt': 'p',
                            'unknown': True}]},
            {'schedules': [{'id': 'bad id', 'name': 'n', 'schedule': '0 9 * * *',
                            'prompt': 'p'}]},
            {'schedules': [{'id': 'dup', 'name': 'n', 'schedule': '0 9 * * *', 'prompt': 'p'},
                           {'id': 'dup', 'name': 'n2', 'schedule': '0 9 * * *', 'prompt': 'p'}]},
            {'skills_delete': [{'path': 'x'}]},
            {'skills_delete': ['valid', 'valid']},
            {'skills': {'both': '# both'}, 'skills_delete': ['both']},
            huge, deep_bundle,
        ]
        before = self.tree(self.home)
        for bundle in bad:
            with self.subTest(bundle=str(bundle)[:80]), self.assertRaises(b.BridgeError):
                b.apply_bot_config_bundle('alpha', bundle)
        self.assertEqual(self.tree(self.home), before)
        self.assertFalse((b.BASE / config_bundles.STORE_NAME).exists())
        self.assertFalse((b.BASE / config_bundles.SNAPSHOT_GROUP).exists())

    def test_rejects_invalid_skills_traversal_content_and_symlinks(self):
        for path in ('../escape', '/root', '.hidden', 'A', 'a/b/c', 'a//b',
                     'a/..', 'a\\b', '-bad'):
            with self.subTest(path=path), self.assertRaises(b.BridgeError):
                b.apply_bot_config_bundle('alpha', {'skills': {path: '# Body'}})
            with self.subTest(delete=path), self.assertRaises(b.BridgeError):
                b.apply_bot_config_bundle('alpha', {'skills_delete': [path]})
        for content in ('', '   \n', 'x' * 200001, 123, None):
            with self.subTest(content=type(content).__name__), self.assertRaises(b.BridgeError):
                b.apply_bot_config_bundle('alpha', {'skills': {'valid': content}})
        outside = self.root / 'outside-skills'
        outside.mkdir()
        root = self.home / 'skills'
        root.mkdir(mode=0o700)
        (root / 'alias').symlink_to(outside, target_is_directory=True)
        with self.assertRaises(b.BridgeError):
            b.apply_bot_config_bundle('alpha', {'skills': {'alias/check': '# Check'}})
        with self.assertRaises(b.BridgeError):
            b.apply_bot_config_bundle('alpha', {'skills_delete': ['alias/check']})
        with self.assertRaises(b.BridgeError):
            b.get_bot_config_bundle_state('alpha')
        self.assertEqual(list(outside.iterdir()), [])
        self.assertFalse((b.BASE / config_bundles.STORE_NAME).exists())
        self.assertFalse((b.BASE / config_bundles.SNAPSHOT_GROUP).exists())

    def test_rejects_invalid_routes_base_url_and_native_validation(self):
        bad_routes = [
            {'primary': {'provider': 'new', 'model': 'm1',
                         'base_url': 'https://user:pass@example.test'}},
            {'primary': {'provider': 'new', 'model': 'm1',
                         'base_url': 'https://example.test/path?token=secret'}},
            {'primary': {'provider': 'new', 'model': 'm1',
                         'base_url': 'ftp://example.test'}},
            {'primary': {'provider': 'new', 'model': 'm1',
                         'base_url': 'https://example.test/#frag'}},
            {'primary': {'provider': 'new', 'model': 'm1', 'extra': 'x'}},
            {'primary': {'provider': '', 'model': 'm1'}},
            {'primary': {'provider': 'new', 'model': ''}},
            {'primary': {'provider': 'new\nX', 'model': 'm1'}},
            {'fallbacks': [{'provider': 'new'}]},
            {'auxiliary': {'Bad-Task': {'provider': 'new', 'model': 'm1'}}},
            {'auxiliary': {'title': {'provider': 'auto', 'model': 'm1'}}},
            {'auxiliary': {'title': {'provider': 'new', 'model': 'm1',
                                     'base_url': 'https://u:p@example.test'}}},
            {'auxiliary': []},
            {'fallbacks': 'not-list'},
        ]
        before = self.tree(self.home)
        for routes in bad_routes:
            with self.subTest(routes=routes), self.assertRaises(b.BridgeError):
                b.apply_bot_config_bundle('alpha', {'routes': routes})
        self.assertEqual(self.stable_tree(self.home), self.stable_tree(before))
        self.assertFalse((b.BASE / config_bundles.STORE_NAME).exists())
        self.assertFalse((b.BASE / config_bundles.SNAPSHOT_GROUP).exists())

        native_error = b.BridgeError('native rejected route')
        native_error.structured = {
            'code': 'model_rejected', 'error_type': 'ModelRejected',
            'provider': 'new', 'model': 'm1',
            'error': 'Bearer planted-native-secret sk-native-secret',
            'hint': 'token=planted-native-token',
        }
        with mock.patch.object(w, 'prepare_model', side_effect=native_error):
            with self.assertRaises(b.BridgeError) as cm:
                b.apply_bot_config_bundle('alpha', self.valid_bundle())
        self.assertEqual(getattr(cm.exception, 'code', None), 'native_validation_failed')
        message = str(cm.exception)
        self.assertNotIn('planted-native', message)
        self.assertNotIn('sk-native-secret', message)

        with mock.patch.object(w, 'prepare_model', side_effect=RuntimeError('boom')):
            with self.assertRaises(b.BridgeError) as cm:
                b.apply_bot_config_bundle('alpha', self.valid_bundle(), dry_run=False)
        self.assertEqual(getattr(cm.exception, 'code', None), 'native_validation_failed')
        self.assertEqual(self.stable_tree(self.home), self.stable_tree(before))
        self.assertFalse((b.BASE / config_bundles.STORE_NAME).exists())

        self.policy(allowed_models=['old/*'])
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies'):
            b.apply_bot_config_bundle('alpha', self.valid_bundle())
        self.policy(allowed_models=['new/*'])
        with mock.patch.object(w, 'prepare_model', return_value=json.dumps(
                {'model': {'provider': 'old', 'default': 'm0'}})):
            with self.assertRaises(b.BridgeError) as cm:
                b.apply_bot_config_bundle('alpha', self.valid_bundle())
        self.assertEqual(getattr(cm.exception, 'code', None), 'policy_denied')
        self.assertEqual(self.stable_tree(self.home), self.stable_tree(before))

    def test_rejects_invalid_tools_and_schedules(self):
        bad_tools = [
            {'unknown': []},
            {'enabled_toolsets': ['default', 'bad tool']},
            {'enabled_toolsets': ['']},
            {'enabled_toolsets': ['x'] * 201},
            {'disabled_toolsets': 'web'},
            {'disabled_toolsets': [1]},
            {'platform_toolsets': {'bogus': ['default']}},
            {'platform_toolsets': {'__proto__': ['default']}},
            {'platform_toolsets': [{'api_server': []}]},
            {'platform_toolsets': ['api_server', 'bogus']},
            {'platform_toolsets': {'api_server': ['bad tool']}},
            {'platform_toolsets': {'api_server': 'default'}},
        ]
        base_job = {'name': 'Routine', 'schedule': '0 9 * * *', 'prompt': 'Check'}
        bad_schedules = [
            {'not': 'list'},
            [{'name': 'Routine', 'prompt': 'x'}],
            [{'name': 'Routine', 'schedule': '0 9 * * *'}],
            [{'schedule': '0 9 * * *', 'prompt': 'x'}],
            [{'name': 'Routine', 'schedule': '', 'prompt': 'x'}],
            [{'name': 'Routine', 'schedule': [], 'prompt': 'x'}],
            [{'name': 'Routine', 'schedule': {}, 'prompt': 'x'}],
            [dict(base_job, id='bad id')],
            [dict(base_job, name='')],
            [dict(base_job, prompt='')],
            [dict(base_job, deliver='x' * 501)],
            [dict(base_job, timezone='Not/AZone')],
            [dict(base_job, enabled='yes')],
            [dict(base_job, paused=1)],
            [dict(base_job, repeat=0)],
            [dict(base_job, repeat=True)],
            [dict(base_job, reasoning_effort='')],
            [dict(base_job, context_from=5)],
            [dict(base_job, skills='not-list')],
            [dict(base_job, skills=[1])],
            [dict(base_job, provider='new', model='m1', base_url='https://u:p@x.test')],
            [dict(base_job, base_url='https://example.test')],
            [dict(base_job, skills='not-list')],
            [{'name': 'Routine', 'schedule': 'daily', 'prompt': 'x',
              'api_key': 'secret'}],
        ]
        before = self.tree(self.home)
        for tools in bad_tools:
            with self.subTest(tools=tools), self.assertRaises(b.BridgeError):
                b.apply_bot_config_bundle('alpha', {'tools': tools})
        for schedules in bad_schedules:
            with self.subTest(schedules=schedules), self.assertRaises(b.BridgeError):
                b.apply_bot_config_bundle('alpha', {'schedules': schedules})
        self.assertEqual(self.tree(self.home), before)
        self.assertFalse((b.BASE / config_bundles.STORE_NAME).exists())
        self.assertFalse((b.BASE / config_bundles.SNAPSHOT_GROUP).exists())

        self.resolve_mock.side_effect = b.BridgeError('native schedule failed')
        with self.assertRaises(b.BridgeError) as cm:
            b.apply_bot_config_bundle('alpha', {'schedules': [base_job]})
        self.assertEqual(getattr(cm.exception, 'code', None), 'schedule_validation_failed')
        self.resolve_mock.side_effect = RuntimeError('native failed')
        with self.assertRaises(b.BridgeError) as cm:
            b.apply_bot_config_bundle('alpha', {'schedules': [base_job]})
        self.assertEqual(getattr(cm.exception, 'code', None), 'schedule_validation_failed')
        self.assertEqual(self.tree(self.home), before)
        self.assertFalse((b.BASE / config_bundles.STORE_NAME).exists())

    def test_schedule_dict_shape_and_valid_job_fields(self):
        bundle = {'schedules': {'jobs': [{
            'id': 'dict-job',
            'name': 'Dict job',
            'schedule': {'expr': '0 9 * * *', 'display': 'daily'},
            'prompt': 'Prompt body',
            'deliver': 'local',
            'timezone': 'UTC',
            'provider': 'new',
            'model': 'm1',
            'base_url': 'https://api.example.test',
            'skills': ['new-skill'],
            'enabled': False,
            'paused': True,
            'repeat': 3,
            'reasoning_effort': 'high',
            'context_from': ['other'],
        }]}}
        preview = b.apply_bot_config_bundle('alpha', bundle)
        self.assertFalse(preview['applied'])
        self.assertEqual(preview['changes']['schedules']['added_ids'], ['dict-job'])
        self.resolve_mock.assert_called_once_with('0 9 * * *', 'UTC')

    # ------------------------------------------- 2. apply / readback / receipts

    def test_apply_writes_atomically_preserves_unrelated_and_verifies_readback(self):
        config = {
            'model': {'provider': 'old', 'default': 'm0', 'base_url': 'https://old'},
            'other': 42,
            'nested': {'keep': ['a', 'b']},
            'mcp_servers': {
                'stdio': {'command': '/opt/bin/worker', 'args': ['--flag']},
                'http': {'url': 'https://api.example.test/mcp',
                         'headers': {'X-Custom': 'keep'}},
            },
            'fallback_model': 'legacy',
        }
        self.write_file(self.home / 'config.yaml', json.dumps(config))
        profile_meta = {
            'ui_meta': {'hermes-bots': {'title': 'Keep Title'}},
            'description': 'Old description',
            'unrelated_key': {'keep': True},
        }
        self.write_file(self.home / 'profile.yaml', json.dumps(profile_meta))
        self.write_file(self.home / 'SOUL.md', 'Old soul')
        self.seed_skill('old-skill', '# Old skill to delete')
        self.seed_skill('update-me', '# Before update')
        self.seed_jobs([{
            'id': 'existing', 'name': 'Existing', 'schedule': '0 1 * * *',
            'prompt': 'existing prompt', 'deliver': 'local', 'timezone': 'UTC',
        }], wrapper=True)
        bundle = self.valid_bundle()
        bundle['skills']['update-me'] = '# Updated skill\nBody'
        bundle['skills_delete'] = ['old-skill']

        preview = b.apply_bot_config_bundle('alpha', bundle)
        self.assertEqual(preview['mode'], 'preview')

        patches = self.no_network_patches()
        with patches[0], patches[1], patches[2], patches[3]:
            applied = b.apply_bot_config_bundle(
                'alpha', bundle, expected_revision=preview['expected_revision'],
                dry_run=False, request_id='apply-full-1')

        self.assertTrue(applied['applied'])
        self.assertFalse(applied['dry_run'])
        self.assertTrue(applied['readback_verified'])
        self.assertEqual(applied['validation'], 'valid')
        self.assertEqual(applied['mode'], 'apply')
        self.assertEqual(applied['previous_revision'], preview['expected_revision'])
        self.assertEqual(applied['before_revision'], preview['expected_revision'])
        self.assertEqual(applied['expected_revision'], preview['expected_revision'])
        self.assertEqual(applied['target_revision'], preview['target_revision'])
        self.assertEqual(applied['revision'], applied['target_revision'])
        self.assertNotEqual(applied['revision'], applied['previous_revision'])
        self.assertEqual(applied['bundle_digest'], preview['bundle_digest'])
        self.assertEqual(applied['preview_version'], preview['preview_version'])
        self.assertEqual(applied['bundle_version'], preview['preview_version'])
        self.assertEqual(applied['request_id'], 'apply-full-1')
        self.assertIn('reload', applied['gateway_reload_note'])
        self.assertFalse(applied['replayed'])
        self.assertIn('config.yaml', applied['written_components'])
        self.assertIn('SOUL.md', applied['written_components'])
        self.assertIn('skills/new-skill', applied['written_components'])
        self.assertIn('skills_delete/old-skill', applied['written_components'])
        self.assertEqual(applied['warnings'], [])

        # Managed files written byte-for-byte with private modes.
        self.assertEqual((self.home / 'SOUL.md').read_text(), bundle['soul'])
        self.assertEqual((self.home / 'skills' / 'new-skill' / 'SKILL.md').read_text(),
                         bundle['skills']['new-skill'])
        self.assertEqual((self.home / 'skills' / 'update-me' / 'SKILL.md').read_text(),
                         '# Updated skill\nBody')
        self.assertFalse((self.home / 'skills' / 'old-skill' / 'SKILL.md').exists())
        for rel in ('profile.yaml', 'config.yaml', 'SOUL.md',
                    'skills/new-skill/SKILL.md', 'skills/update-me/SKILL.md',
                    'cron/jobs.json'):
            self.assert_private(self.home / rel)
        self.assert_private(self.home / 'cron', 0o700)
        self.assert_private(self.home / 'skills', 0o700)

        # Credentials and auth fixtures untouched.
        self.assertEqual((self.home / '.env').read_text(),
                         'API_SERVER_KEY=' + PLANTED_KEY + '\n')
        auth_before = json.loads((self.home / 'auth.json').read_text())
        self.assertEqual(auth_before['access_token'], PLANTED_AUTH)

        # Unrelated config keys and MCP servers preserved.
        new_config = self.load(self.home / 'config.yaml')
        self.assertEqual(new_config['other'], 42)
        self.assertEqual(new_config['nested'], {'keep': ['a', 'b']})
        self.assertEqual(new_config['mcp_servers'], config['mcp_servers'])
        self.assertEqual(new_config['model'], {
            'provider': 'new', 'default': 'm1',
            'base_url': 'https://api.example.test/v1'})
        self.assertEqual(new_config['fallback_providers'],
                         [{'provider': 'new', 'model': 'm2',
                           'base_url': 'https://backup.example.test'}])
        self.assertNotIn('fallback_model', new_config)
        self.assertEqual(new_config['auxiliary']['title'],
                         {'provider': 'new', 'model': 'm3', 'base_url': ''})
        self.assertEqual(new_config['auxiliary']['vision'],
                         {'provider': 'auto', 'model': '', 'base_url': ''})
        self.assertEqual(new_config['enabled_toolsets'], ['default', 'mcp:stdio'])
        self.assertEqual(new_config['platform_toolsets'],
                         {'api_server': ['default'],
                          'cli': ['default', 'mcp:stdio']})
        self.assertEqual(new_config['agent']['disabled_toolsets'], ['web'])

        # Unrelated profile metadata preserved, description updated.
        new_profile = self.load(self.home / 'profile.yaml')
        self.assertEqual(new_profile['ui_meta'], profile_meta['ui_meta'])
        self.assertEqual(new_profile['unrelated_key'], {'keep': True})
        self.assertEqual(new_profile['description'], bundle['description'])

        # Job wrapper shape preserved.
        raw_jobs = json.loads((self.home / 'cron' / 'jobs.json').read_text())
        self.assertEqual(raw_jobs['version'], 7)
        self.assertEqual(raw_jobs['metadata'], {'keep': True})
        self.assertEqual(raw_jobs['jobs'][0]['id'], 'bundle-job')
        self.assertTrue(raw_jobs['jobs'][0]['enabled'])
        self.assertEqual(raw_jobs['jobs'][0]['repeat'], 2)

        # Private snapshot + receipts store + audit.
        snapshot = (b.BASE / config_bundles.SNAPSHOT_GROUP / 'alpha' /
                    (preview['expected_revision'] + '.json'))
        self.assertTrue(snapshot.exists())
        self.assert_private(snapshot)
        self.assert_private(b.BASE, 0o700)
        self.assert_private(b.BASE / config_bundles.SNAPSHOT_GROUP, 0o700)
        self.assert_private(b.BASE / config_bundles.SNAPSHOT_GROUP / 'alpha', 0o700)
        snapshot_data = json.loads(snapshot.read_text())
        self.assertEqual(snapshot_data['revision'], preview['expected_revision'])
        self.assertEqual(snapshot_data['bundle_digest'], preview['bundle_digest'])
        self.assertEqual(snapshot_data['files']['SOUL.md'], 'Old soul')
        self.assertIn('old-skill', snapshot_data['skills'])
        self.assert_private(b.BASE / config_bundles.STORE_NAME)
        self.assert_private(b.BASE / config_bundles.LOCK_NAME)
        self.assert_private(b.BASE / 'audit.jsonl')
        with sqlite3.connect(b.BASE / config_bundles.STORE_NAME) as db:
            row = db.execute('SELECT outcome, applied, readback_verified, rolled_back,'
                             ' receipt_json, result_json FROM receipts').fetchone()
        self.assertEqual(row[:4], ('success', 1, 1, 0))
        audit = (b.BASE / 'audit.jsonl').read_text()
        self.assertIn('apply_bot_config_bundle', audit)
        self.assertIn('"outcome": "success"', audit)

        # Receipts, audit, result, and state carry no raw soul/prompt/secrets.
        state = b.get_bot_config_bundle_state('alpha')
        safe_payloads = [
            json.dumps(applied), audit, json.dumps(state),
            json.dumps(applied['receipt']),
            str(applied['changes']), str(applied['components']),
            row[4], row[5],
            json.dumps(snapshot_data),
        ]
        for marker in (SOUL_MARKER, JOB_PROMPT_MARKER, PLANTED_KEY,
                       PLANTED_AUTH, PLANTED_ACCESS):
            for payload in safe_payloads:
                self.assertNotIn(marker, payload)

        self.assertEqual(state['revision'], applied['revision'])
        self.assertTrue(state['components']['profile.yaml']['present'])
        self.assertTrue(state['components']['config.yaml']['present'])
        self.assertTrue(state['components']['SOUL.md']['present'])
        self.assertEqual(state['components']['skills']['count'], 2)
        self.assertEqual(state['components']['skills']['ids'], ['new-skill', 'update-me'])
        self.assertEqual(state['components']['cron/jobs.json']['count'], 1)
        self.assertEqual(state['components']['cron/jobs.json']['ids'], ['bundle-job'])
        self.assertEqual(state['components']['cron/jobs.json']['types'], ['cron'])
        self.assertEqual(state['components']['config.yaml']['primary'],
                         {'provider': 'new', 'model': 'm1',
                          'base_url': 'https://api.example.test/v1'})
        self.assertEqual(state['components']['config.yaml']['fallback_count'], 1)
        self.assertEqual(state['components']['config.yaml']['auxiliary_tasks'],
                         ['title', 'vision'])
        self.assertEqual(state['components']['config.yaml']['toolsets']['enabled_toolsets'],
                         ['default', 'mcp:stdio'])
        self.assertEqual(state['store_status'], 'ok')
        self.assertTrue(state['store']['available'])
        self.assertEqual(state['store']['recent_count'], 1)
        self.assertEqual(len(state['recent_receipts']), 1)
        self.assertEqual(state['recent_receipts'], state['receipts'])
        receipt = state['recent_receipts'][0]
        self.assertEqual(receipt['outcome'], 'success')
        self.assertTrue(receipt['success'])
        self.assertTrue(receipt['applied'])
        self.assertTrue(receipt['readback_verified'])
        self.assertFalse(receipt['rolled_back'])
        self.assertEqual(receipt['before_revision'], applied['previous_revision'])
        self.assertEqual(receipt['revision'], applied['revision'])
        self.assertEqual(receipt['request_id'], 'apply-full-1')
        # No temp files left behind.
        leftovers = [p.name for p in self.home.iterdir()
                     if p.name.startswith('.') and 'bundle-' in p.name]
        self.assertEqual(leftovers, [])

    def test_policy_enforcement_and_store_absent_degradation(self):
        # No store yet: state read degrades cleanly.
        before_base = self.tree(b.BASE)
        state = b.get_bot_config_bundle_state('alpha')
        self.assertEqual(self.tree(b.BASE), before_base)
        self.assertEqual(state['store_status'], 'not_present')
        self.assertEqual(state['recent_receipts'], [])
        self.assertFalse(state['store']['available'])
        self.assertIn('not present', state['store']['note'])
        self.assertNotIn(SOUL_MARKER, json.dumps(state))

        bundle = self.valid_bundle()
        # Read-only policy allows state but denies apply with no data writes.
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        self.assertEqual(b.get_bot_config_bundle_state('alpha')['bot'], 'alpha')
        before = self.tree(self.home)
        with self.assertRaisesRegex(b.BridgeError, 'operate'):
            b.apply_bot_config_bundle('alpha', bundle, dry_run=True)
        with self.assertRaisesRegex(b.BridgeError, 'operate'):
            b.apply_bot_config_bundle('alpha', bundle, dry_run=False)
        self.assertEqual(self.tree(self.home), before)
        self.assertFalse((b.BASE / config_bundles.STORE_NAME).exists())

        # Denied beta: clear error and no data leakage.
        self.policy(allowed_bots=['alpha'], allowed_tiers={'alpha': ['read', 'operate']})
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies'):
            b.apply_bot_config_bundle('beta', bundle)
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies'):
            b.get_bot_config_bundle_state('beta')
        self.assertFalse((b.BASE / config_bundles.STORE_NAME).exists())

        # Invalid policy fails closed for preview, apply, and state.
        policy_path = b.BASE / 'policy.json'
        for content in ('{}', 'not json', '{"allowed_bots": ["../bad"]}'):
            policy_path.write_text(content)
            with self.subTest(policy=content):
                with self.assertRaisesRegex(b.BridgeError, 'policy|Policy'):
                    b.apply_bot_config_bundle('alpha', bundle)
                with self.assertRaisesRegex(b.BridgeError, 'policy|Policy'):
                    b.apply_bot_config_bundle('alpha', bundle, dry_run=False)
                with self.assertRaisesRegex(b.BridgeError, 'policy|Policy'):
                    b.get_bot_config_bundle_state('alpha')
        self.assertEqual(self.tree(self.home), before)

    # ------------------------------------------ 3. revision / idempotency

    def test_stale_expected_revision_conflict_no_write_or_snapshot(self):
        preview = b.apply_bot_config_bundle('alpha', self.valid_bundle())
        stale = '0' * 64
        before_home = self.tree(self.home)
        conflict = b.apply_bot_config_bundle(
            'alpha', self.valid_bundle(), expected_revision=stale, dry_run=False)
        self.assertFalse(conflict['applied'])
        self.assertEqual(conflict['code'], 'revision_conflict')
        self.assertTrue(conflict['revision_conflict'])
        self.assertEqual(conflict['expected_revision'], stale)
        self.assertEqual(conflict['revision'], preview['revision'])
        self.assertEqual(conflict['bundle_digest'], preview['bundle_digest'])
        self.assertEqual(self.tree(self.home), before_home)
        self.assertFalse((b.BASE / config_bundles.STORE_NAME).exists())
        self.assertFalse((b.BASE / config_bundles.SNAPSHOT_GROUP).exists())
        # The standard governance wrapper may record only the conflict audit line.
        audit_path = b.BASE / 'audit.jsonl'
        if audit_path.exists():
            lines = [json.loads(line) for line in audit_path.read_text().splitlines() if line]
            self.assertTrue(all(line['outcome'] == 'revision_conflict' for line in lines))
            self.assertTrue(all(line['action'] == 'apply_bot_config_bundle' for line in lines))

        # Current expected revision is accepted.
        current = b.apply_bot_config_bundle(
            'alpha', self.valid_bundle(), expected_revision=preview['expected_revision'],
            dry_run=False)
        self.assertTrue(current['applied'])
        self.assertEqual(current['previous_revision'], preview['expected_revision'])

    def test_preview_revision_invalidated_by_each_component_change(self):
        self.seed_skill('existing', '# Existing')
        self.seed_jobs([{'id': 'existing', 'name': 'Existing',
                         'schedule': '0 1 * * *', 'prompt': 'existing'}])
        bundle = {'description': 'Change desc', 'soul': 'New soul'}
        mutations = [
            ('profile.yaml', lambda: (self.home / 'profile.yaml').write_text('{"x": 1}')),
            ('config.yaml', lambda: (self.home / 'config.yaml').write_text(
                json.dumps({'model': {'provider': 'old', 'default': 'm9'},
                            'other': 42, 'mutated': True}))),
            ('SOUL.md', lambda: (self.home / 'SOUL.md').write_text('Mutated soul')),
            ('skill', lambda: (self.home / 'skills' / 'existing' / 'SKILL.md').write_text('# Changed')),
            ('job', lambda: (self.home / 'cron' / 'jobs.json').write_text(json.dumps({'jobs': [
                {'id': 'existing', 'name': 'Changed', 'schedule': '0 1 * * *',
                 'prompt': 'changed'}]}))),
        ]
        for label, mutate in mutations:
            with self.subTest(component=label):
                preview = b.apply_bot_config_bundle('alpha', bundle)
                mutate()
                before = self.tree(self.home)
                result = b.apply_bot_config_bundle(
                    'alpha', bundle, expected_revision=preview['expected_revision'],
                    dry_run=False)
                self.assertEqual(result['code'], 'revision_conflict')
                self.assertFalse(result['applied'])
                self.assertEqual(self.tree(self.home), before)

    def test_request_id_replay_and_different_bundle_conflict(self):
        bundle = self.valid_bundle()
        first = b.apply_bot_config_bundle(
            'alpha', bundle, dry_run=False, request_id='request-1')
        self.assertTrue(first['applied'])
        self.assertFalse(first['replayed'])
        audit_before = (b.BASE / 'audit.jsonl').read_text()
        snapshots_before = self.tree(b.BASE / config_bundles.SNAPSHOT_GROUP)
        home_before = self.tree(self.home)

        replay = b.apply_bot_config_bundle(
            'alpha', bundle, dry_run=False, request_id='request-1')
        self.assertTrue(replay['replayed'])
        self.assertTrue(replay['applied'])
        self.assertEqual(replay['revision'], first['revision'])
        self.assertEqual(replay['bundle_digest'], first['bundle_digest'])
        self.assertEqual(replay['receipt']['entry_id'], first['receipt']['entry_id'])
        self.assertEqual((b.BASE / 'audit.jsonl').read_text(), audit_before)
        self.assertEqual(self.tree(b.BASE / config_bundles.SNAPSHOT_GROUP), snapshots_before)
        self.assertEqual(self.tree(self.home), home_before)

        other = copy.deepcopy(bundle)
        other['soul'] = 'Different soul for conflict'
        conflict = b.apply_bot_config_bundle(
            'alpha', other, dry_run=False, request_id='request-1')
        self.assertFalse(conflict['applied'])
        self.assertFalse(conflict['replayed'])
        self.assertEqual(conflict['code'], 'idempotency_key_conflict')
        self.assertEqual(conflict['http_status'], 409)
        self.assertEqual(conflict['status'], 'conflict')
        self.assertIn('different bundle', conflict['error'])
        self.assertEqual(self.tree(self.home), home_before)
        self.assertEqual((b.BASE / 'audit.jsonl').read_text(), audit_before)
        self.assertEqual(self.tree(b.BASE / config_bundles.SNAPSHOT_GROUP), snapshots_before)
        with sqlite3.connect(b.BASE / config_bundles.STORE_NAME) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM receipts').fetchone()[0], 1)

    def test_rejects_invalid_request_id_expected_revision_and_dry_run(self):
        cases = [
            dict(expected_revision=None),
            dict(expected_revision=123),
            dict(expected_revision='a' * 129),
            dict(dry_run=1),
            dict(dry_run='false'),
            dict(dry_run=None),
            dict(request_id=None),
            dict(request_id=123),
            dict(request_id='x' * 256),
            dict(request_id='has space'),
            dict(request_id='tab\there'),
            dict(request_id='unicode-\u00e9'),
            dict(request_id='newline\n'),
        ]
        before = self.tree(self.home)
        for extra in cases:
            with self.subTest(extra=extra), self.assertRaises(b.BridgeError):
                b.apply_bot_config_bundle('alpha', {'soul': 'x'}, **extra)
        self.assertEqual(self.tree(self.home), before)
        self.assertFalse((b.BASE / config_bundles.STORE_NAME).exists())

    def test_concurrent_change_race_inside_lock_returns_conflict(self):
        preview = b.apply_bot_config_bundle('alpha', {'soul': 'Raced soul'})
        original_lock = b._profile_write_lock

        @contextmanager
        def racing_lock(home):
            with original_lock(home):
                # Simulate another writer changing a managed file after the
                # pre-lock check but before the locked re-read.
                (home / 'SOUL.md').write_text('Concurrent writer')
                yield

        before = self.tree(self.home)
        with mock.patch.object(b, '_profile_write_lock', side_effect=racing_lock):
            result = b.apply_bot_config_bundle(
                'alpha', {'soul': 'Raced soul'},
                expected_revision=preview['expected_revision'], dry_run=False)
        self.assertEqual(result['code'], 'revision_conflict')
        self.assertTrue(result['revision_conflict'])
        self.assertFalse(result['applied'])
        self.assertFalse((b.BASE / config_bundles.STORE_NAME).exists())
        self.assertFalse((b.BASE / config_bundles.SNAPSHOT_GROUP).exists())
        # Only the simulated concurrent writer changed SOUL.md; bundle wrote nothing.
        after = self.tree(self.home)
        self.assertEqual(after['SOUL.md'][2], b'Concurrent writer')
        self.assertEqual(after['config.yaml'], before['config.yaml'])

    # --------------------------------------- 4. rollback / failure recovery

    def _seed_rollback_fixture(self):
        config = {
            'model': {'provider': 'old', 'default': 'm0', 'base_url': 'https://old'},
            'other': 42,
            'mcp_servers': {'stdio': {'command': '/opt/bin/worker'}},
        }
        self.write_file(self.home / 'config.yaml', json.dumps(config))
        self.write_file(self.home / 'profile.yaml', json.dumps({'keep': True}))
        self.write_file(self.home / 'SOUL.md', 'Before soul')
        self.seed_skill('old-skill', '# Old skill preserved')
        self.seed_skill('update-me', '# Update me preserved')
        self.seed_jobs([{
            'id': 'existing', 'name': 'Existing', 'schedule': '0 1 * * *',
            'prompt': 'existing prompt', 'deliver': 'local', 'timezone': 'UTC',
        }], wrapper=True)
        bundle = self.valid_bundle()
        bundle['skills']['update-me'] = '# Updated skill'
        bundle['skills']['new-skill'] = '# New nested skill body'
        bundle['skills_delete'] = ['old-skill']
        return bundle

    def test_partial_write_failure_rolls_back_all_components(self):
        bundle = self._seed_rollback_fixture()
        preview = b.apply_bot_config_bundle('alpha', bundle)
        before_home = self.tree(self.home)
        before_env = (self.home / '.env').read_bytes()
        before_auth = (self.home / 'auth.json').read_bytes()
        real_write = b._atomic_write_text

        def fail_on_jobs(path, content, mode=None, **kwargs):
            if Path(path).name == 'jobs.json':
                raise OSError('injected jobs write failure with ' + SOUL_MARKER)
            return real_write(path, content, mode, **kwargs)

        with mock.patch.object(b, '_atomic_write_text', side_effect=fail_on_jobs):
            result = b.apply_bot_config_bundle(
                'alpha', bundle, expected_revision=preview['expected_revision'],
                dry_run=False, request_id='rollback-partial-1')

        self.assertFalse(result['applied'])
        self.assertTrue(result['rolled_back'])
        self.assertEqual(result['code'], 'bundle_apply_failed')
        self.assertEqual(result['validation'], 'failed')
        self.assertEqual(result['revision'], preview['expected_revision'])
        self.assertEqual(result['previous_revision'], preview['expected_revision'])
        self.assertEqual(result['before_revision'], preview['expected_revision'])
        self.assertEqual(result['request_id'], 'rollback-partial-1')
        self.assertIn('prior configuration was restored', result['error'])
        self.assertNotIn(SOUL_MARKER, json.dumps(result))
        self.assertEqual(result['receipt']['outcome'], 'rolled_back')
        self.assertTrue(result['receipt']['rolled_back'])
        self.assertFalse(result['receipt']['applied'])
        self.assertFalse(result['receipt']['readback_verified'])
        self.assertEqual(result['receipt']['revision'], preview['expected_revision'])

        # Every managed file restored byte-for-byte and modes, new skills removed,
        # deleted skill restored, jobs wrapper restored.
        after_home = self.tree(self.home)
        for rel, value in before_home.items():
            if rel == '.bridge.lock':
                continue
            self.assertEqual(after_home.get(rel), value, rel)
        self.assertFalse((self.home / 'skills' / 'new-skill').exists())
        self.assertEqual((self.home / 'skills' / 'old-skill' / 'SKILL.md').read_text(),
                         '# Old skill preserved')
        self.assertEqual((self.home / 'skills' / 'update-me' / 'SKILL.md').read_text(),
                         '# Update me preserved')
        raw_jobs = json.loads((self.home / 'cron' / 'jobs.json').read_text())
        self.assertEqual(raw_jobs['version'], 7)
        self.assertEqual(raw_jobs['jobs'][0]['id'], 'existing')
        self.assertEqual((self.home / '.env').read_bytes(), before_env)
        self.assertEqual((self.home / 'auth.json').read_bytes(), before_auth)

        # Private receipt, redacted audit, and state visibility.
        self.assert_private(b.BASE / config_bundles.STORE_NAME)
        self.assert_private(b.BASE / 'audit.jsonl')
        audit = (b.BASE / 'audit.jsonl').read_text()
        self.assertIn('"outcome": "rolled_back"', audit)
        self.assertNotIn(SOUL_MARKER, audit)
        state = b.get_bot_config_bundle_state('alpha')
        self.assertEqual(state['revision'], preview['expected_revision'])
        self.assertEqual(state['recent_receipts'][0]['outcome'], 'rolled_back')
        self.assertTrue(state['recent_receipts'][0]['rolled_back'])
        self.assertEqual(state['recent_receipts'][0]['request_id'], 'rollback-partial-1')
        self.assertNotIn(SOUL_MARKER, json.dumps(state))
        self.assertNotIn(PLANTED_KEY, json.dumps(state))
        # Snapshot was saved privately for forensics.
        snapshots = list((b.BASE / config_bundles.SNAPSHOT_GROUP / 'alpha').iterdir())
        self.assertEqual(len(snapshots), 1)
        self.assert_private(snapshots[0])

    def test_rollback_restores_original_modes_and_snapshot_records_them(self):
        bundle = self._seed_rollback_fixture()
        expected_modes = {
            'profile.yaml': 0o644,
            'config.yaml': 0o640,
            'SOUL.md': 0o640,
            'cron/jobs.json': 0o640,
            'skills/old-skill/SKILL.md': 0o644,
            'skills/update-me/SKILL.md': 0o640,
        }
        for rel, mode in expected_modes.items():
            os.chmod(self.home / rel, mode)
        preview = b.apply_bot_config_bundle('alpha', bundle)
        real_write = b._atomic_write_text

        def fail_on_jobs(path, content, mode=None, **kwargs):
            if Path(path).name == 'jobs.json':
                raise OSError('injected jobs write failure')
            return real_write(path, content, mode, **kwargs)

        with mock.patch.object(b, '_atomic_write_text', side_effect=fail_on_jobs):
            result = b.apply_bot_config_bundle(
                'alpha', bundle, expected_revision=preview['expected_revision'],
                dry_run=False)
        self.assertFalse(result['applied'])
        self.assertTrue(result['rolled_back'])
        for rel, mode in expected_modes.items():
            self.assertEqual(stat.S_IMODE((self.home / rel).stat().st_mode), mode, rel)
        self.assertFalse((self.home / 'skills' / 'new-skill').exists())
        snapshot = (b.BASE / config_bundles.SNAPSHOT_GROUP / 'alpha' /
                    (preview['expected_revision'] + '.json'))
        saved = json.loads(snapshot.read_text())
        self.assertEqual(saved['modes']['files']['config.yaml'], 0o640)
        self.assertEqual(saved['modes']['files']['SOUL.md'], 0o640)
        self.assertEqual(saved['modes']['jobs'], 0o640)
        self.assertEqual(saved['modes']['skills']['old-skill'], 0o644)
        self.assertEqual(saved['modes']['skills']['update-me'], 0o640)

    def test_top_level_skills_symlink_fails_closed(self):
        outside = self.root / 'outside-top-skills'
        outside.mkdir()
        (self.home / 'skills').symlink_to(outside, target_is_directory=True)
        for call in (
            lambda: b.apply_bot_config_bundle('alpha', {'soul': 'x'}),
            lambda: b.apply_bot_config_bundle('alpha', {'soul': 'x'}, dry_run=False),
            lambda: b.get_bot_config_bundle_state('alpha'),
        ):
            with self.assertRaises(b.BridgeError):
                call()
        self.assertEqual(list(outside.iterdir()), [])
        self.assertFalse((b.BASE / config_bundles.STORE_NAME).exists())
        self.assertFalse((b.BASE / config_bundles.SNAPSHOT_GROUP).exists())

    def test_readback_mismatch_failure_rolls_back(self):
        bundle = self._seed_rollback_fixture()
        preview = b.apply_bot_config_bundle('alpha', bundle)
        before_home = self.tree(self.home)
        real_read = config_bundles._read_managed_state
        calls = {'count': 0}

        def misleading_read(home):
            state = real_read(home)
            calls['count'] += 1
            if calls['count'] == 3:
                state = copy.deepcopy(state)
                state['files']['SOUL.md'] = 'tampered readback view'
            return state

        with mock.patch.object(config_bundles, '_read_managed_state', side_effect=misleading_read):
            result = b.apply_bot_config_bundle(
                'alpha', bundle, expected_revision=preview['expected_revision'],
                dry_run=False)
        self.assertGreaterEqual(calls['count'], 4)
        self.assertFalse(result['applied'])
        self.assertTrue(result['rolled_back'])
        self.assertEqual(result['code'], 'bundle_apply_failed')
        self.assertEqual(result['revision'], preview['expected_revision'])
        self.assertEqual(result['receipt']['outcome'], 'rolled_back')
        after_home = self.tree(self.home)
        for rel, value in before_home.items():
            if rel == '.bridge.lock':
                continue
            self.assertEqual(after_home.get(rel), value, rel)
        state = b.get_bot_config_bundle_state('alpha')
        self.assertEqual(state['revision'], preview['expected_revision'])
        self.assertEqual(state['recent_receipts'][0]['outcome'], 'rolled_back')
        self.assertFalse((self.home / 'skills' / 'new-skill').exists())

    def test_native_schedule_and_yaml_failures_leave_no_partial_write(self):
        self._seed_rollback_fixture()
        before_home = self.tree(self.home)
        bundle = self.valid_bundle()

        self.resolve_mock.side_effect = b.BridgeError('native schedule rejected')
        with mock.patch.object(w, 'record_audit', wraps=w.record_audit):
            with self.assertRaises(b.BridgeError) as cm:
                b.apply_bot_config_bundle('alpha', bundle, dry_run=False)
        self.assertEqual(getattr(cm.exception, 'code', None), 'schedule_validation_failed')
        self.assertEqual(self.stable_tree(self.home), self.stable_tree(before_home))
        self.assertFalse((b.BASE / config_bundles.SNAPSHOT_GROUP).exists())
        self.assertFalse((b.BASE / config_bundles.STORE_NAME).exists())
        self.resolve_mock.side_effect = None

        with mock.patch.object(wave3, 'dump_yaml', side_effect=ValueError('yaml failure')):
            preview_error = None
            with self.assertRaises(b.BridgeError) as cm:
                b.apply_bot_config_bundle('alpha', bundle)
            preview_error = cm.exception
            self.assertEqual(getattr(preview_error, 'code', None), 'serialization_failed')
            result = b.apply_bot_config_bundle('alpha', bundle, dry_run=False)
        self.assertFalse(result['applied'])
        self.assertTrue(result['rolled_back'])
        self.assertEqual(result['code'], 'bundle_apply_failed')
        self.assertEqual(result['revision'], b.get_bot_config_bundle_state('alpha')['revision'])
        self.assertIn('serialization', result['error'])
        self.assertEqual(self.stable_tree(self.home), self.stable_tree(before_home))
        self.assertFalse((b.BASE / config_bundles.SNAPSHOT_GROUP).exists())
        audit = (b.BASE / 'audit.jsonl').read_text()
        self.assertIn('apply_bot_config_bundle', audit)
        self.assertNotIn(SOUL_MARKER, audit)

    def test_rollback_failure_reports_safely_and_records_audit(self):
        bundle = self._seed_rollback_fixture()
        preview = b.apply_bot_config_bundle('alpha', bundle)
        real_replace = config_bundles._atomic_replace_trusted
        real_write = b._atomic_write_text

        def fail_restore(path, content, mode=0o600):
            path = Path(path)
            try:
                path.relative_to(self.home)
            except ValueError:
                return real_replace(path, content, mode)
            raise OSError('injected rollback failure ' + SOUL_MARKER)

        def fail_soul(path, content, mode=None, **kwargs):
            if Path(path).name == 'SOUL.md':
                raise OSError('injected apply failure ' + JOB_PROMPT_MARKER)
            return real_write(path, content, mode, **kwargs)

        with mock.patch.object(config_bundles, '_atomic_replace_trusted', side_effect=fail_restore), \
                mock.patch.object(b, '_atomic_write_text', side_effect=fail_soul):
            result = b.apply_bot_config_bundle(
                'alpha', bundle, expected_revision=preview['expected_revision'],
                dry_run=False, request_id='rollback-failed-1')

        self.assertFalse(result['applied'])
        self.assertFalse(result['rolled_back'])
        self.assertEqual(result['code'], 'rollback_failed')
        self.assertEqual(result['validation'], 'failed')
        self.assertIn('rollback did not complete', result['error'])
        self.assertEqual(result['receipt']['outcome'], 'rollback_failed')
        self.assertFalse(result['receipt']['rolled_back'])
        self.assertFalse(result['receipt']['applied'])
        serialized = json.dumps(result)
        self.assertNotIn(SOUL_MARKER, serialized)
        self.assertNotIn(JOB_PROMPT_MARKER, serialized)
        audit = (b.BASE / 'audit.jsonl').read_text()
        self.assertIn('"outcome": "rollback_failed"', audit)
        self.assertNotIn(SOUL_MARKER, audit)
        self.assertNotIn(JOB_PROMPT_MARKER, audit)
        state = b.get_bot_config_bundle_state('alpha')
        self.assertEqual(state['recent_receipts'][0]['outcome'], 'rollback_failed')
        self.assertFalse(state['recent_receipts'][0]['rolled_back'])
        self.assertNotIn(SOUL_MARKER, json.dumps(state))
        # Credentials and auth files were never touched even on a failed rollback.
        self.assertEqual((self.home / '.env').read_text(),
                         'API_SERVER_KEY=' + PLANTED_KEY + '\n')
        self.assertEqual(json.loads((self.home / 'auth.json').read_text())['access_token'],
                         PLANTED_AUTH)

    # ------------------------------------------ 5. security / read-only invariants

    def test_readonly_preview_and_state_do_not_mutate_trees_or_call_network(self):
        applied = b.apply_bot_config_bundle(
            'alpha', self.valid_bundle(), dry_run=False, request_id='readonly-seed')
        self.assertTrue(applied['applied'])
        home_before = self.tree(self.home)
        base_before = self.tree(b.BASE)
        patches = self.no_network_patches()
        with patches[0], patches[1], patches[2], patches[3]:
            preview = b.apply_bot_config_bundle('alpha', {'soul': 'Preview only'})
            state = b.get_bot_config_bundle_state('alpha')
        self.assertFalse(preview['applied'])
        self.assertEqual(state['revision'], applied['revision'])
        self.assertEqual(self.tree(self.home), home_before)
        self.assertEqual(self.tree(b.BASE), base_before)
        # No snapshot filenames expose sensitive values or content.
        for path in (b.BASE).rglob('*'):
            name = str(path.relative_to(b.BASE))
            for marker in (SOUL_MARKER, JOB_PROMPT_MARKER, PLANTED_KEY,
                           PLANTED_AUTH, PLANTED_ACCESS):
                self.assertNotIn(marker, name)

    def test_managed_file_and_directory_untrusted_shapes_fail_closed(self):
        outside = self.root / 'outside-target'
        outside.write_text('outside untouched content')
        os.chmod(outside, 0o600)
        outside_snapshot = (stat.S_IMODE(outside.stat().st_mode), outside.read_bytes())

        # Symlinked config/soul/profile/jobs fail closed.
        cases = [
            ('config.yaml', 'symlink'), ('profile.yaml', 'symlink'),
            ('SOUL.md', 'symlink'), ('profile.yaml', 'hardlink'),
            ('SOUL.md', 'hardlink'),
        ]
        for filename, kind in cases:
            with self.subTest(file=filename, kind=kind):
                saved = self.home / (filename + '.saved')
                target = self.home / filename
                if target.exists() or target.is_symlink():
                    os.replace(target, saved)
                try:
                    if kind == 'symlink':
                        target.symlink_to(outside)
                    else:
                        os.link(outside, target)
                    before_home = {p.name: p.lstat().st_size
                                   for p in self.home.iterdir() if p.is_file()}
                    with self.assertRaises(b.BridgeError):
                        b.apply_bot_config_bundle('alpha', {'soul': 'x'})
                    with self.assertRaises(b.BridgeError):
                        b.apply_bot_config_bundle('alpha', {'soul': 'x'}, dry_run=False)
                    with self.assertRaises(b.BridgeError):
                        b.get_bot_config_bundle_state('alpha')
                    self.assertEqual(outside.read_text(), 'outside untouched content')
                finally:
                    if target.exists() or target.is_symlink():
                        target.unlink()
                    if saved.exists() or saved.is_symlink():
                        os.replace(saved, target)
        self.assertEqual(outside.read_text(), 'outside untouched content')

        # Symlinked cron dir and jobs file, symlinked/hardlinked jobs fail closed.
        cron = self.home / 'cron'
        jobs = cron / 'jobs.json'
        self.seed_jobs([{'id': 'j', 'name': 'J', 'schedule': 'daily', 'prompt': 'p'}])
        jobs_saved = jobs.read_bytes()
        jobs.unlink()
        jobs.symlink_to(outside)
        with self.assertRaises(b.BridgeError):
            b.apply_bot_config_bundle('alpha', {'soul': 'x'})
        with self.assertRaises(b.BridgeError):
            b.get_bot_config_bundle_state('alpha')
        jobs.unlink()
        jobs.write_bytes(jobs_saved)
        os.chmod(jobs, 0o600)
        os.link(jobs, self.root / 'jobs-hardlink')
        with self.assertRaises(b.BridgeError):
            b.apply_bot_config_bundle('alpha', {'soul': 'x'})
        with self.assertRaises(b.BridgeError):
            b.get_bot_config_bundle_state('alpha')
        (self.root / 'jobs-hardlink').unlink()
        os.replace(cron, self.root / 'cron-saved')
        cron.symlink_to(outside.parent, target_is_directory=True)
        with self.assertRaises(b.BridgeError):
            b.apply_bot_config_bundle('alpha', {'soul': 'x'})
        with self.assertRaises(b.BridgeError):
            b.get_bot_config_bundle_state('alpha')
        cron.unlink()
        os.replace(self.root / 'cron-saved', cron)

        # Symlinked and hardlinked skill SKILL.md files are never followed,
        # listed, overwritten, or deleted.
        skill_file = self.seed_skill('linked', '# Linked skill')
        skill_file.unlink()
        skill_file.symlink_to(outside)
        with self.assertRaises(b.BridgeError):
            b.get_bot_config_bundle_state('alpha')
        with self.assertRaises(b.BridgeError):
            b.apply_bot_config_bundle('alpha', {'skills': {'linked': '# Overwrite'}})
        with self.assertRaises(b.BridgeError):
            b.apply_bot_config_bundle('alpha', {'skills_delete': ['linked']})
        self.assertEqual(outside.read_text(), 'outside untouched content')
        skill_file.unlink()
        skill_file.write_text('# Linked skill')
        os.chmod(skill_file, 0o600)
        os.link(skill_file, self.root / 'skill-hardlink')
        with self.assertRaises(b.BridgeError):
            b.get_bot_config_bundle_state('alpha')
        with self.assertRaises(b.BridgeError):
            b.apply_bot_config_bundle('alpha', {'skills': {'linked': '# Overwrite'}})
        with self.assertRaises(b.BridgeError):
            b.apply_bot_config_bundle('alpha', {'skills_delete': ['linked']})
        (self.root / 'skill-hardlink').unlink()
        self.assertEqual(outside.read_text(), 'outside untouched content')

        # Malformed config/profile/jobs fail closed with no writes.
        self.write_file(self.home / 'config.yaml', '[not, a, mapping]')
        with self.assertRaises(b.BridgeError):
            b.apply_bot_config_bundle('alpha', {'soul': 'x'})
        state = b.get_bot_config_bundle_state('alpha')
        self.assertEqual(state['components']['config.yaml']['parse_error'], 'invalid')
        self.write_file(self.home / 'config.yaml',
                        json.dumps({'model': {'provider': 'old', 'default': 'm0'}}))
        self.write_file(self.home / 'profile.yaml', '[not, a, mapping]')
        with self.assertRaises(b.BridgeError):
            b.apply_bot_config_bundle('alpha', {'soul': 'x'})
        self.write_file(self.home / 'profile.yaml', '{}')
        self.write_file(self.home / 'cron' / 'jobs.json', 'not json')
        with self.assertRaises(b.BridgeError):
            b.apply_bot_config_bundle('alpha', {'soul': 'x'})
        state = b.get_bot_config_bundle_state('alpha')
        self.assertEqual(state['components']['cron/jobs.json']['count'], 0)
        self.assertEqual((stat.S_IMODE(outside.stat().st_mode), outside.read_bytes()),
                         outside_snapshot)

    def test_untrusted_store_fails_closed_and_state_degrades(self):
        b.BASE.mkdir(mode=0o700)
        outside = self.root / 'outside-store'
        outside.mkdir()
        outside_db = outside / 'db'
        outside_db.write_text('outside store untouched')
        os.chmod(outside_db, 0o600)
        outside_before = self.tree(outside)

        # Symlinked DB.
        db_link = b.BASE / config_bundles.STORE_NAME
        db_link.symlink_to(outside_db)
        before_home = self.tree(self.home)
        with self.assertRaises(b.BridgeError):
            b.apply_bot_config_bundle('alpha', {'soul': 'x'}, dry_run=False)
        state = b.get_bot_config_bundle_state('alpha')
        self.assertEqual(state['store_status'], 'unavailable')
        self.assertEqual(state['recent_receipts'], [])
        self.assertEqual(self.stable_tree(self.home), self.stable_tree(before_home))
        self.assertEqual(self.tree(outside), outside_before)
        db_link.unlink()

        # Hardlinked DB.
        os.link(outside_db, db_link)
        with self.assertRaises(b.BridgeError):
            b.apply_bot_config_bundle('alpha', {'soul': 'x'}, dry_run=False)
        state = b.get_bot_config_bundle_state('alpha')
        self.assertEqual(state['store_status'], 'unavailable')
        self.assertEqual(self.stable_tree(self.home), self.stable_tree(before_home))
        self.assertEqual(self.tree(outside), outside_before)
        db_link.unlink()

        # Symlinked BASE directory: store and audit refuse and never create files there.
        shutil.rmtree(b.BASE)
        b.BASE.symlink_to(outside, target_is_directory=True)
        with self.assertRaises(b.BridgeError):
            b.apply_bot_config_bundle('alpha', {'soul': 'x'}, dry_run=False)
        with self.assertRaises(b.BridgeError):
            w.record_audit('alpha', 'symlink-base-audit', 'operate')
        state = b.get_bot_config_bundle_state('alpha')
        self.assertEqual(state['store_status'], 'unavailable')
        self.assertEqual(self.stable_tree(self.home), self.stable_tree(before_home))
        self.assertEqual(outside_db.read_text(), 'outside store untouched')
        self.assertFalse((outside / config_bundles.STORE_NAME).exists())
        self.assertFalse((outside / config_bundles.SNAPSHOT_GROUP).exists())
        self.assertFalse((outside / 'audit.jsonl').exists())
        b.BASE.unlink()

        # Corrupt store file.
        b.BASE.mkdir(mode=0o700)
        self.write_file(db_link, 'not a sqlite database')
        with self.assertRaises(b.BridgeError):
            b.apply_bot_config_bundle('alpha', {'soul': 'x'}, dry_run=False)
        state = b.get_bot_config_bundle_state('alpha')
        self.assertEqual(state['store_status'], 'unavailable')
        self.assertEqual(self.stable_tree(self.home), self.stable_tree(before_home))

    def test_rejects_control_surrogate_ssrf_and_schedule_injection(self):
        base_job = {'name': 'Routine', 'schedule': '0 9 * * *', 'prompt': 'Check'}
        bad = [
            {'soul': 'bad\ud800'},
            {'soul': 'bad\x1b[31m'},
            {'description': 'bad\x07'},
            {'skills': {'valid': '# Body\x1b'}},
            {'\ud800': 'x'},
            {'routes': {'primary': {'provider': 'new\x07', 'model': 'm1'}}},
            {'routes': {'primary': {'provider': 'new', 'model': 'm1',
                                     'base_url': 'http://localhost/v1'}}},
            {'routes': {'primary': {'provider': 'new', 'model': 'm1',
                                     'base_url': 'http://127.0.0.1:8080/v1'}}},
            {'routes': {'primary': {'provider': 'new', 'model': 'm1',
                                     'base_url': 'http://169.254.169.254/latest'}}},
            {'routes': {'primary': {'provider': 'new', 'model': 'm1',
                                     'base_url': 'http://metadata.google.internal/x'}}},
            {'routes': {'primary': {'provider': 'new', 'model': 'm1',
                                     'base_url': 'http://[::1]/v1'}}},
            {'routes': {'primary': {'provider': 'new', 'model': 'm1',
                                     'base_url': 'http://10.0.0.5/v1'}}},
            {'routes': {'primary': {'provider': 'new', 'model': 'm1',
                                     'base_url': 'http://0x7f000001/v1'}}},
            {'routes': {'primary': {'provider': 'new', 'model': 'm1',
                                     'base_url': 'http://service.internal/v1'}}},
            {'routes': {'primary': {'provider': 'new', 'model': 'm1',
                                     'base_url': 'http://user:PLANTED_URL_SECRET@localhost'}}},
            {'tools': {'platform_toolsets': {' api_server': ['default']}}},
            {'tools': {'platform_toolsets': [' api_server']}},
            {'schedules': [dict(base_job, name='bad\x07name')]},
            {'schedules': [dict(base_job, prompt='bad\x1bprompt')]},
            {'schedules': [dict(base_job, timezone='UTC\n')]},
            {'schedules': [dict(base_job, skills=['../escape'])]},
            {'schedules': [dict(base_job, skills=['valid', 'valid'])]},
            {'schedules': [dict(base_job, schedule={'expr': '0 9 * * *', 'extra': 'x'})]},
            {'schedules': [dict(base_job, schedule={'expr': 'x' * 501})]},
            {'schedules': [dict(base_job, schedule={'kind': 'cron', 'display': 'daily'})]},
            {'schedules': [dict(base_job, schedule={'kind': 'interval', 'expr': '0 9 * * *'})]},
        ]
        before = self.tree(self.home)
        for bundle in bad:
            with self.subTest(bundle=str(bundle)[:100]):
                with self.assertRaises(b.BridgeError) as cm:
                    b.apply_bot_config_bundle('alpha', bundle)
                self.assertNotIn('PLANTED_URL_SECRET', str(cm.exception))
        self.assertEqual(self.tree(self.home), before)
        self.assertFalse((b.BASE / config_bundles.STORE_NAME).exists())
        self.assertFalse((b.BASE / config_bundles.SNAPSHOT_GROUP).exists())

    def test_store_sidecar_trigger_wal_and_malformed_rows_fail_safely(self):
        first = b.apply_bot_config_bundle(
            'alpha', {'soul': 'Seed soul'}, dry_run=False, request_id='row-1')
        self.assertTrue(first['applied'])
        db_path = b.BASE / config_bundles.STORE_NAME
        outside = self.root / 'outside-journal'
        outside.write_text('outside journal untouched')
        os.chmod(outside, 0o600)
        outside_before = (stat.S_IMODE(outside.stat().st_mode), outside.read_bytes())
        before_home = self.stable_tree(self.home)

        # Symlinked journal sidecar is refused without touching its target.
        journal = Path(str(db_path) + '-journal')
        journal.symlink_to(outside)
        with self.assertRaises(b.BridgeError):
            b.apply_bot_config_bundle('alpha', {'soul': 'Blocked'}, dry_run=False)
        journal.unlink()
        self.assertEqual((stat.S_IMODE(outside.stat().st_mode), outside.read_bytes()),
                         outside_before)
        self.assertEqual(self.stable_tree(self.home), before_home)

        # Malformed receipt rows degrade safely and cannot replay a forged result.
        with sqlite3.connect(db_path) as db:
            db.execute(
                "UPDATE receipts SET receipt_json=?, result_json=?, error=? WHERE request_id='row-1'",
                ('not json', '{"broken":', 'Bearer PLANTED_RECEIPT_SECRET'))
        state = b.get_bot_config_bundle_state('alpha')
        self.assertEqual(state['store_status'], 'ok')
        self.assertEqual(state['recent_receipts'][0]['summary'], {})
        self.assertNotIn('PLANTED_RECEIPT_SECRET', json.dumps(state))
        invalid = b.apply_bot_config_bundle(
            'alpha', {'soul': 'Seed soul'}, dry_run=False, request_id='row-1')
        self.assertEqual(invalid['code'], 'bundle_receipt_invalid')
        self.assertEqual(invalid['http_status'], 409)
        self.assertFalse(invalid['applied'])
        self.assertEqual(self.stable_tree(self.home), before_home)

        # Tampered WAL header is refused for reads and writes.
        original_header = db_path.read_bytes()
        tampered = bytearray(original_header)
        tampered[18] = 2
        tampered[19] = 2
        db_path.write_bytes(bytes(tampered))
        os.chmod(db_path, 0o600)
        state = b.get_bot_config_bundle_state('alpha')
        self.assertEqual(state['store_status'], 'unavailable')
        with self.assertRaises(b.BridgeError):
            b.apply_bot_config_bundle('alpha', {'soul': 'Blocked'}, dry_run=False)
        db_path.write_bytes(original_header)
        os.chmod(db_path, 0o600)
        self.assertEqual(self.stable_tree(self.home), before_home)

        # A trigger/view/tampered schema is refused rather than executed.
        with sqlite3.connect(db_path) as db:
            db.execute(
                'CREATE TRIGGER injected AFTER INSERT ON receipts BEGIN '
                "UPDATE receipts SET outcome='success'; END")
        state = b.get_bot_config_bundle_state('alpha')
        self.assertEqual(state['store_status'], 'unavailable')
        with self.assertRaises(b.BridgeError):
            b.apply_bot_config_bundle('alpha', {'soul': 'Blocked'}, dry_run=False)
        self.assertEqual(self.stable_tree(self.home), before_home)
        self.assertEqual(outside.read_text(), 'outside journal untouched')

    def test_base_permissions_dangling_symlink_and_snapshot_path_validation(self):
        b.BASE.mkdir(mode=0o700)
        db_path = b.BASE / config_bundles.STORE_NAME
        applied = b.apply_bot_config_bundle('alpha', {'soul': 'Base ok'}, dry_run=False)
        self.assertTrue(applied['applied'])
        self.assert_private(b.BASE, 0o700)

        # Group/world-writable BASE is refused for reads and tightened on writes.
        os.chmod(b.BASE, 0o777)
        state = b.get_bot_config_bundle_state('alpha')
        self.assertEqual(state['store_status'], 'unavailable')
        w.record_audit('alpha', 'tighten-audit', 'operate')
        self.assert_private(b.BASE, 0o700)
        self.assert_private(b.BASE / 'audit.jsonl')
        os.chmod(b.BASE, 0o777)
        applied2 = b.apply_bot_config_bundle('alpha', {'soul': 'Secured'}, dry_run=False)
        self.assertTrue(applied2['applied'])
        self.assert_private(b.BASE, 0o700)

        # Dangling symlinks are refused by atomic replacement, not replaced.
        dangling = self.home / 'dangling-target'
        link = self.root / 'dangling-link'
        link.symlink_to(dangling)
        with self.assertRaises(b.BridgeError):
            b._atomic_write_text(link, 'nope', 0o600)
        self.assertTrue(link.is_symlink())
        self.assertFalse(dangling.exists())

        with self.assertRaises(b.BridgeError):
            config_bundles._save_private_snapshot(
                b.BASE, '../escape', 'a' * 64, 'b' * 64,
                {'files': {}, 'skills': {}, 'jobs': None}, {})
        self.assertFalse((self.root / 'escape').exists())
        with self.assertRaises(b.BridgeError):
            config_bundles._save_private_snapshot(
                b.BASE, 'alpha', '../escape', 'b' * 64,
                {'files': {}, 'skills': {}, 'jobs': None}, {})
        self.assertTrue(db_path.exists())

    # ----------------------------------------------- 6. MCP catalog / schema

    def test_mcp_catalog_includes_bundle_tools_and_dry_run_default(self):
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
        for name in ('apply_bot_config_bundle', 'get_bot_config_bundle_state'):
            self.assertIn(name, tools)
            self.assertTrue(callable(getattr(b, name)))
        schema = tools['apply_bot_config_bundle'].input_schema
        props = schema['properties']
        self.assertEqual(props['bot']['type'], 'string')
        self.assertEqual(props['bundle']['type'], 'object')
        self.assertEqual(props['expected_revision']['type'], 'string')
        self.assertEqual(props['expected_revision']['default'], '')
        self.assertEqual(props['request_id']['type'], 'string')
        self.assertEqual(props['request_id']['default'], '')
        self.assertEqual(props['dry_run']['type'], 'boolean')
        self.assertIs(props['dry_run']['default'], True)
        self.assertEqual(schema['required'], ['bot', 'bundle'])
        state_schema = tools['get_bot_config_bundle_state'].input_schema
        self.assertEqual(state_schema['required'], ['bot'])
        self.assertEqual(state_schema['properties']['bot']['type'], 'string')


    def test_expanded_bundle_builder_composition_preview_apply_readback_and_rollback(self):
        self.policy()
        bundle = self.valid_bundle()
        bundle['title'] = 'People Radar Bot'
        bundle['avatar'] = {'style': 'geometric', 'color': '#2563EB', 'accent': '#10B981', 'seed': 'radar'}
        bundle['routes']['primary']['reasoning_effort'] = 'high'
        bundle['routes']['primary']['service_tier'] = 'fast'
        bundle['mcp_connectors'] = {
            'notion_public': {
                'transport': 'http',
                'url': 'https://mcp.notion.example/v1',
                'header_refs': {'X-Notion-Key': '${NOTION_API_KEY}'},
                'env_refs': {'NOTION_SPACE': '${NOTION_SPACE_ID}'},
                'enabled': True,
                'tools_include': ['notion_search', 'notion_create_page'],
                'tools_exclude': ['notion_delete_*'],
                'platforms': ['api_server'],
            },
        }
        # Preview writes nothing and reports all expanded components
        preview = b.apply_bot_config_bundle('alpha', bundle, dry_run=True)
        self.assertTrue(preview['dry_run'])
        self.assertFalse(preview['applied'])
        for comp in ('title', 'avatar', 'description', 'soul', 'skills', 'routes', 'tools', 'mcp_connectors', 'schedules'):
            self.assertIn(comp, preview['changed_components'])
        self.assertEqual(preview['changes']['routes']['after']['primary']['reasoning_effort'], 'high')
        self.assertEqual(preview['changes']['routes']['after']['primary']['service_tier'], 'fast')
        self.assertTrue(preview['changes']['mcp_connectors']['changed'])
        self.assertNotIn(PLANTED_KEY, json.dumps(preview))
        self.assertNotIn(PLANTED_AUTH, json.dumps(preview))

        # Apply with expected_revision + request_id and verify readback
        rev = preview['before_revision']
        applied = b.apply_bot_config_bundle(
            'alpha', bundle, expected_revision=rev, dry_run=False, request_id='builder-apply-1',
        )
        self.assertTrue(applied['applied'])
        self.assertTrue(applied['readback_verified'])
        self.assertNotIn(PLANTED_KEY, json.dumps(applied))
        self.assertNotIn(PLANTED_AUTH, json.dumps(applied))

        # Idempotent replay
        replayed = b.apply_bot_config_bundle(
            'alpha', bundle, expected_revision=rev, dry_run=False, request_id='builder-apply-1',
        )
        self.assertTrue(replayed['replayed'])

        # Stale revision conflict
        conflict = b.apply_bot_config_bundle(
            'alpha', {'title': 'Another Title'}, expected_revision=rev, dry_run=False, request_id='builder-stale',
        )
        self.assertEqual(conflict['code'], 'revision_conflict')

        # Readback via get_bot_profile confirms title, avatar, reasoning_effort, service_tier
        profile = b.get_bot_profile('alpha')
        self.assertEqual(profile['title'], 'People Radar Bot')
        self.assertEqual(profile['avatar'], bundle['avatar'])
        self.assertEqual(profile['reasoning_effort'], 'high')
        self.assertEqual(profile['service_tier'], 'fast')

        # Reject unscoped enabled MCP connector and invalid avatar
        bad_mcp = copy.deepcopy(bundle)
        bad_mcp['mcp_connectors']['notion_public']['tools_include'] = ['*']
        with self.assertRaises(b.BridgeError):
            b.apply_bot_config_bundle('alpha', bad_mcp, dry_run=True)
        with self.assertRaises(b.BridgeError):
            b.apply_bot_config_bundle('alpha', {'avatar': {'style': 'invalid'}}, dry_run=True)

if __name__ == '__main__':
    unittest.main()
