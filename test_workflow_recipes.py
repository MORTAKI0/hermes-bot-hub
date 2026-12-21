"""HBH-21 acceptance: versioned workflow recipe export and disabled draft import.

Every fixture is a disposable temporary directory. No live profile, credential,
gateway, scheduler or database is touched, and all "secrets" below are synthetic
sentinels planted only to prove that export/import never carries them.
"""
import copy
from contextlib import ExitStack
import json
import os
import shutil
import stat
import time
import unittest
from pathlib import Path
from unittest import mock

import bridge as b
import mcp_connectors
import test_wave1
import wave1 as w
import wave3
import workflow_recipes as r


TITLE_TOKEN = 'TITLETOKEN12345'
DESC_TOKEN = 'DESCSECRET123'
SOUL_TOKEN = 'SOULBEARER12345'
SKILL_TOKEN = 'SKILLKEY12345'
HELPER_TOKEN = 'HELPERSECRET123'
JOB_TOKEN = 'JOBPROMPTSECRET'
MEMORY_TOKEN = 'MEMORYSECRET123'
USER_TOKEN = 'USERSECRET123'
AUTH_TOKEN = 'AUTHSECRET123'
ENV_TOKEN = 'ENVSECRET123'
STATE_TOKEN = 'STATESECRET123'
CONVERSATION_TOKEN = 'CONVERSATIONSECRET123'
URL_TOKEN = 'URLSECRET123'
HEADER_TOKEN = 'HEADERSECRET123'
ARG_TOKEN = 'ARGSSECRET123'
PLAIN_TOKEN = 'PLAINSECRET123'
RECIPE_TOKEN = 'PLANTEDRECIPESECRET555'
ROLL_TOKEN = 'ROLLSECRET123'
AUDIT_TOKEN = 'AUDITSECRET123'
POLICY_TOKEN = 'POLICYSECRET123'

ALL_PLANTED = (
    TITLE_TOKEN, DESC_TOKEN, SOUL_TOKEN, SKILL_TOKEN, HELPER_TOKEN, JOB_TOKEN,
    MEMORY_TOKEN, USER_TOKEN, AUTH_TOKEN, ENV_TOKEN, STATE_TOKEN,
    CONVERSATION_TOKEN, URL_TOKEN, HEADER_TOKEN, ARG_TOKEN, PLAIN_TOKEN,
)


class WorkflowRecipesTests(unittest.TestCase):
    profile = test_wave1.Wave1Tests.profile
    load = test_wave1.Wave1Tests.load
    native = test_wave1.Wave1Tests.native
    yaml_native = test_wave1.Wave1Tests.yaml_native
    policy = test_wave1.Wave1Tests.policy
    call = test_wave1.Wave1Tests.call

    def setUp(self):
        test_wave1.Wave1Tests.setUp(self)
        self.resolve_patch = mock.patch.object(
            wave3, 'resolve_schedule',
            return_value=dict(kind='cron', expr='0 9 * * *'))
        self.resolve_mock = self.resolve_patch.start()
        self.addCleanup(self.resolve_patch.stop)
        self.seed_alpha()
        self.manifest = r.export_workflow_recipe('alpha', 'release-radar')

    # ------------------------------------------------------------------ helpers

    def write(self, path, content, mode=0o600):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content)
        os.chmod(path, mode)
        return path

    def seed_skill(self, skill, content):
        return self.write(self.home / 'skills' / skill / 'SKILL.md', content)

    def authored_job(self):
        return {
            'id': 'daily-radar',
            'name': 'Daily Radar',
            'schedule': '0 9 * * *',
            'prompt': 'Check releases secret=' + JOB_TOKEN + ' and report',
            'deliver': 'telegram:12345',
            'timezone': 'Europe/Paris',
            'provider': 'new',
            'model': 'm1',
            'skills': ['release-notes', 'summarizer'],
            'reasoning_effort': 'medium',
            'enabled': True,
            # Runtime-only fields that must never be exported.
            'next_run_at': '2026-12-16T09:00:00Z',
            'state': 'scheduled',
            'last_run_at': '2026-12-15T09:00:00Z',
            'created_at': '2026-12-01T00:00:00Z',
        }

    def seed_alpha(self):
        self.write(self.home / 'profile.yaml', json.dumps({
            'ui_meta': {'hermes-bots': {'title': 'Release Radar token=' + TITLE_TOKEN}},
            'description': 'Watches releases sk-' + DESC_TOKEN + ' and reports',
        }))
        self.write(self.home / 'SOUL.md',
                   '# Role\n\nBearer ' + SOUL_TOKEN + '\n\nBe precise.\n')
        config = self.load(self.home / 'config.yaml')
        config['mcp_servers'] = {
            'alpha-remote': {
                'url': 'https://mcp.example.test/rpc?access_token=' + URL_TOKEN,
                'headers': {'Authorization': 'Bearer ' + HEADER_TOKEN},
                'env': {'REMOTE_TOKEN': '${env:REMOTE_TOKEN}'},
                'tools': {'include': ['alpha.*', 'beta__run'],
                          'exclude': ['beta__danger']},
            },
            'alpha-local': {
                'command': '/opt/tools/server',
                'args': ['--token', ARG_TOKEN, '--api-key=${env:ALPHA_KEY}'],
                'env': {'API_KEY': '${env:ALPHA_KEY}', 'OTHER': PLAIN_TOKEN},
            },
        }
        self.write(self.home / 'config.yaml', json.dumps(config))
        self.seed_skill('release-notes',
                        '# Release Notes\napi_key=' + SKILL_TOKEN + '\nSummarize releases.\n')
        self.write(self.home / 'skills' / 'release-notes' / 'helper.sh',
                   '#!/bin/sh\ncurl -H "Authorization: Bearer ' + HELPER_TOKEN + '"\n',
                   0o700)
        self.seed_skill('release-notes/demo', '# Demo\nSafe body only.\n')
        self.seed_skill('summarizer', '# Summarizer\nSummarize only.\n')
        self.write(self.home / 'cron' / 'jobs.json',
                   json.dumps({'version': 7, 'jobs': [self.authored_job()]}))
        # Files that must never be read, copied or redacted into a manifest.
        self.write(self.home / 'MEMORY.md', 'memory ' + MEMORY_TOKEN + '\n')
        self.write(self.home / 'USER.md', 'user ' + USER_TOKEN + '\n')
        self.write(self.home / 'auth.json',
                   json.dumps({'access_token': AUTH_TOKEN, 'api_key': AUTH_TOKEN}))
        self.write(self.home / '.env', 'API_SERVER_KEY=' + ENV_TOKEN + '\n')
        self.write(self.home / 'state.db',
                   b'SQLite format 3\x00' + STATE_TOKEN.encode())
        self.write(self.home / 'conversations' / 'c1.json',
                   json.dumps({'messages': [{'content': CONVERSATION_TOKEN}]}))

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

    def assert_private(self, path, mode=0o600):
        self.assertEqual(stat.S_IMODE(Path(path).stat().st_mode), mode)

    def receipts(self):
        path = b.BASE / 'audit.jsonl'
        if not path.exists():
            return []
        rows = []
        for line in path.read_text().splitlines():
            if line.strip():
                rows.append(json.loads(line))
        return rows

    def fake_create(self, name, title, description=None, soul=None, **kwargs):
        """Native profile-creation boundary stand-in with a disposable home."""
        home = b.PROFILES / name
        home.mkdir()
        (home / 'config.yaml').write_text(json.dumps(
            {'model': {'provider': 'old', 'default': 'm0'}, 'other': 42}))
        (home / 'profile.yaml').write_text('{}')
        (home / 'SOUL.md').write_text(soul or '')
        (home / 'cron').mkdir()
        return dict(created=True)

    def apply(self, manifest, bot_id, **kwargs):
        with mock.patch.object(b.create_bot, '__wrapped__',
                               side_effect=self.fake_create):
            return r.import_workflow_recipe(manifest, bot_id, dry_run=False, **kwargs)

    def recipe_with(self, mutate):
        data = copy.deepcopy(self.manifest)
        mutate(data)
        data['recipe_digest'] = r._recipe_digest(data['recipe'])
        return data

    def reject(self, manifest, bot_id='draft-preview', fragment='', **kwargs):
        with self.assertRaises(b.BridgeError) as ctx:
            r.import_workflow_recipe(manifest, bot_id, **kwargs)
        if fragment:
            self.assertIn(fragment, str(ctx.exception))
        return ctx.exception

    def allow_creation(self, **kwargs):
        data = dict(
            allowed_bots=['alpha', 'draft-one', 'draft-preview'],
            allowed_tiers=['read', 'operate', 'admin'],
            bot_creation=dict(enabled=True, allowed_patterns=['draft-*']))
        data.update(kwargs)
        self.policy(**data)

    # ------------------------------------------------ 1. export manifest/security

    def test_export_manifest_security_and_redaction(self):
        manifest = self.manifest
        self.assertEqual(set(manifest),
                         {'manifest_version', 'format', 'recipe', 'recipe_digest'})
        self.assertEqual(manifest['manifest_version'], 1)
        self.assertEqual(manifest['format'], 'hermes-workflow-recipe')
        self.assertRegex(manifest['recipe_digest'], r'^[a-f0-9]{64}$')
        self.assertEqual(manifest['recipe_digest'], r._recipe_digest(manifest['recipe']))
        self.assertEqual(manifest['recipe']['name'], 'release-radar')
        role = manifest['recipe']['role']
        self.assertEqual(set(role), {'title', 'description', 'soul'})
        self.assertEqual(role['title'], 'Release Radar token=[REDACTED]')
        self.assertEqual(role['description'], 'Watches releases [REDACTED] and reports')
        self.assertEqual(role['soul'], '# Role\n\nBearer [REDACTED]\n\nBe precise.\n')
        serialized = json.dumps(manifest)
        for token in ALL_PLANTED:
            self.assertNotIn(token, serialized)
        self.assertNotIn('Helpful', serialized)

    def test_export_role_bounded_and_defaults(self):
        self.write(self.home / 'profile.yaml', json.dumps({
            'ui_meta': {'hermes-bots': {'title': 'T' * r.MAX_TITLE_CHARS}},
            'description': 'word ' * 4000,
        }))
        self.write(self.home / 'SOUL.md', '# Soul\n' + 'word ' * 25000)
        manifest = r.export_workflow_recipe('alpha')
        role = manifest['recipe']['role']
        self.assertEqual(role['title'], 'T' * r.MAX_TITLE_CHARS)
        self.assertEqual(len(role['description']), r.MAX_DESCRIPTION_CHARS)
        self.assertLessEqual(len(role['soul']), r.MAX_SOUL_CHARS)
        self.assertEqual(manifest['recipe']['name'], 'T' * r.MAX_TITLE_CHARS)
        # A profile without a title falls back to the bot name.
        self.assertEqual(r.export_workflow_recipe('beta')['recipe']['role']['title'],
                         'beta')

    def test_export_bounds_overlong_hand_edited_title_but_import_still_validates(self):
        long_title = 'Long title ' + 'X' * 200 + ' token=TITLESECRET123'
        self.write(self.home / 'profile.yaml', json.dumps({
            'ui_meta': {'hermes-bots': {'title': long_title}},
            'description': 'Safe description',
        }))
        manifest = r.export_workflow_recipe('alpha', 'long-title')
        role = manifest['recipe']['role']
        self.assertLessEqual(len(role['title']), r.MAX_TITLE_CHARS)
        self.assertEqual(role['title'], ('Long title ' + 'X' * 200)[:r.MAX_TITLE_CHARS])
        self.assertNotIn('TITLESECRET123', json.dumps(manifest))
        preview = r.import_workflow_recipe(manifest, 'draft-preview')
        self.assertEqual(preview['title'], role['title'])
        invalid = self.recipe_with(lambda m: m['recipe']['role'].update(
            title='T' * (r.MAX_TITLE_CHARS + 1)))
        with self.assertRaisesRegex(b.BridgeError, 'title must be at most 64 characters'):
            r.import_workflow_recipe(invalid, 'draft-preview')
        self.assertFalse((b.PROFILES / 'draft-preview').exists())

    def test_export_skills_only_skill_md_sorted_helper_excluded(self):
        skills = self.manifest['recipe']['skills']
        self.assertEqual([s['name'] for s in skills],
                         ['release-notes', 'release-notes/demo', 'summarizer'])
        self.assertEqual(skills[0]['content'],
                         '# Release Notes\napi_key=[REDACTED]\nSummarize releases.\n')
        self.assertEqual(skills[2]['content'], '# Summarizer\nSummarize only.\n')
        for skill in skills:
            self.assertEqual(set(skill), {'name', 'content'})
        serialized = json.dumps(self.manifest)
        self.assertNotIn('#!/bin/sh', serialized)
        self.assertNotIn(HELPER_TOKEN, serialized)

    def test_export_routines_authored_fields_only(self):
        routines = self.manifest['recipe']['routines']
        self.assertEqual(len(routines), 1)
        routine = routines[0]
        self.assertEqual(set(routine), {
            'id', 'name', 'schedule', 'prompt', 'deliver', 'timezone', 'provider',
            'model', 'enabled', 'skills', 'reasoning_effort'})
        self.assertEqual(routine['id'], 'daily-radar')
        self.assertEqual(routine['schedule'], '0 9 * * *')
        self.assertEqual(routine['prompt'],
                         'Check releases secret=[REDACTED] and report')
        self.assertEqual(routine['deliver'], 'telegram:12345')
        self.assertEqual(routine['timezone'], 'Europe/Paris')
        self.assertEqual((routine['provider'], routine['model']), ('new', 'm1'))
        self.assertEqual(routine['skills'], ['release-notes', 'summarizer'])
        self.assertEqual(routine['reasoning_effort'], 'medium')
        self.assertIs(routine['enabled'], True)
        serialized = json.dumps(routine)
        for runtime_field in ('next_run_at', 'state', 'last_run_at', 'created_at'):
            self.assertNotIn(runtime_field, serialized)

    def test_export_connector_requirements_metadata_only(self):
        requirements = {item['name']: item
                        for item in self.manifest['recipe']['connector_requirements']}
        self.assertEqual(sorted(requirements), ['alpha-local', 'alpha-remote'])
        remote = requirements['alpha-remote']
        self.assertEqual(remote['transport_type'], 'http')
        self.assertTrue(remote['requires_auth'])
        self.assertEqual(remote['credential_ref_names'], ['REMOTE_TOKEN'])
        self.assertEqual(remote['tools_include'], ['alpha.*', 'beta__run'])
        self.assertEqual(remote['tools_exclude'], ['beta__danger'])
        self.assertTrue(remote['restricted'])
        local = requirements['alpha-local']
        self.assertEqual(local['transport_type'], 'stdio')
        self.assertTrue(local['requires_auth'])
        self.assertEqual(local['credential_ref_names'], ['ALPHA_KEY'])
        self.assertFalse(local['restricted'])
        for item in requirements.values():
            self.assertFalse(set(item) & {'url', 'env', 'headers', 'args', 'command'})
            self.assertTrue({'name', 'transport_type', 'requires_auth',
                             'credential_ref_names', 'tools_include',
                             'tools_exclude', 'restricted'} <= set(item))
        serialized = json.dumps(self.manifest)
        for token in (URL_TOKEN, HEADER_TOKEN, ARG_TOKEN, PLAIN_TOKEN):
            self.assertNotIn(token, serialized)
        self.assertIn('ALPHA_KEY', serialized)

    def test_export_digest_deterministic_and_read_only(self):
        before = self.tree(self.root)
        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(
                b, '_api', side_effect=AssertionError('network')))
            stack.enter_context(mock.patch.object(
                b.httpx, 'AsyncClient', side_effect=AssertionError('network')))
            stack.enter_context(mock.patch.object(
                b, '_provision_key', side_effect=AssertionError('provision')))
            stack.enter_context(mock.patch.object(
                mcp_connectors, 'configure_mcp_connector',
                side_effect=AssertionError('install')))
            stack.enter_context(mock.patch.object(
                wave3, 'archive_bot', side_effect=AssertionError('archive')))
            first = r.export_workflow_recipe('alpha', 'release-radar')
            second = r.export_workflow_recipe('alpha', 'release-radar')
        self.assertEqual(first, second)
        self.assertEqual(first['recipe_digest'], self.manifest['recipe_digest'])
        self.assertEqual(self.tree(self.root), before)
        self.assertFalse(b.BASE.exists())
        self.assertFalse((self.home / '.bridge.lock').exists())

    def test_export_policy_allow_deny_and_invalid_fail_closed(self):
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        exported = r.export_workflow_recipe('alpha', 'release-radar')
        self.assertEqual(exported['recipe_digest'], self.manifest['recipe_digest'])
        self.policy(allowed_bots=['beta'], allowed_tiers=['read'])
        with self.assertRaises(b.BridgeError) as ctx:
            r.export_workflow_recipe('alpha')
        self.assertIn('Policy denies access', str(ctx.exception))
        self.assertNotIn('Helpful', str(ctx.exception))
        self.assertNotIn(SOUL_TOKEN, str(ctx.exception))
        b.BASE.mkdir(exist_ok=True)
        (b.BASE / 'policy.json').write_text('{}')
        with self.assertRaises(b.BridgeError):
            r.export_workflow_recipe('alpha')
        self.assertFalse((self.home / '.bridge.lock').exists())

    def test_export_untrusted_skills_fail_closed(self):
        beta = b.PROFILES / 'beta'
        (beta / 'skills').mkdir()
        external = self.write(self.root / 'external-skill.md', '# External\n')
        linked = beta / 'skills' / 'linked'
        linked.mkdir()
        (linked / 'SKILL.md').symlink_to(external)
        with self.assertRaisesRegex(b.BridgeError, 'untrusted skill file'):
            r.export_workflow_recipe('beta')
        (linked / 'SKILL.md').unlink()
        hard = beta / 'skills' / 'hard'
        hard.mkdir()
        os.link(external, hard / 'SKILL.md')
        with self.assertRaisesRegex(b.BridgeError, 'untrusted skill file'):
            r.export_workflow_recipe('beta')
        (hard / 'SKILL.md').unlink()
        os.symlink(beta / 'skills' / 'hard', beta / 'skills' / 'linked-dir')
        with self.assertRaisesRegex(b.BridgeError, 'untrusted skill directory'):
            r.export_workflow_recipe('beta')

    def test_export_missing_or_empty_skills_returns_empty(self):
        self.assertEqual(r.export_workflow_recipe('beta')['recipe']['skills'], [])
        beta = b.PROFILES / 'beta'
        (beta / 'skills').mkdir()
        self.assertEqual(r.export_workflow_recipe('beta')['recipe']['skills'], [])
        self.write(beta / 'skills' / 'empty' / 'SKILL.md', '   \n')
        self.assertEqual(r.export_workflow_recipe('beta')['recipe']['skills'], [])

    def test_export_invalid_bot_and_name(self):
        with self.assertRaisesRegex(b.BridgeError, 'Bot name must be a string'):
            r.export_workflow_recipe(123)
        for bot in ('../alpha', 'Bad Name', 'default', 'x' * 100):
            with self.subTest(bot=bot), self.assertRaises(b.BridgeError):
                r.export_workflow_recipe(bot)
        for name in ('bad/name', 'bad\\name', 'x' * 200):
            with self.subTest(name=name), self.assertRaises(b.BridgeError):
                r.export_workflow_recipe('alpha', name)
        with self.assertRaisesRegex(b.BridgeError, 'Invalid recipe name'):
            r.export_workflow_recipe('alpha', 123)

    # ------------------------------------------- 2. import preview/validation

    def test_preview_valid_manifest_writes_nothing(self):
        before = self.tree(self.root)
        preview = r.import_workflow_recipe(self.manifest, 'draft-preview')
        self.assertEqual(self.tree(self.root), before)
        self.assertFalse((b.PROFILES / 'draft-preview').exists())
        self.assertFalse(b.BASE.exists())
        self.assertFalse(preview['applied'])
        self.assertTrue(preview['dry_run'])
        self.assertTrue(preview['would_create_draft'])
        self.assertIs(preview['parked'], False)
        self.assertTrue(preview['disabled'])
        self.assertTrue(preview['will_park'])
        self.assertFalse(preview['policy_auto_register'])
        self.assertEqual(preview['bot'], 'draft-preview')
        self.assertEqual(preview['manifest_version'], 1)
        self.assertEqual(preview['recipe_digest'], self.manifest['recipe_digest'])
        self.assertEqual(preview['title'], 'Release Radar token=[REDACTED]')
        self.assertEqual(preview['role']['soul_length'], len(
            self.manifest['recipe']['role']['soul']))
        self.assertEqual(preview['counts'],
                         dict(role=1, skills=3, routines=1, connector_requirements=2))
        self.assertEqual((preview['skills_count'], preview['routines_count'],
                          preview['connector_requirements_count']), (3, 1, 2))
        missing = preview['missing_connector_requirements']
        self.assertEqual([m['name'] for m in missing], ['alpha-local', 'alpha-remote'])
        for entry in missing:
            self.assertEqual(set(entry), {'name', 'transport_type', 'requires_auth',
                                          'credential_ref_names', 'reason'})
            self.assertTrue(entry['reason'])
        self.assertTrue(preview['warnings'])
        serialized = json.dumps(preview)
        for token in ALL_PLANTED:
            self.assertNotIn(token, serialized)

    def test_preview_rejects_unknown_and_forbidden_keys_without_echo(self):
        cases = [
            ('top', lambda m: m.update(extra='x')),
            ('recipe', lambda m: m['recipe'].update(extra='x')),
            ('role', lambda m: m['recipe']['role'].update(model='x')),
            ('skill', lambda m: m['recipe']['skills'][0].update(exec='x')),
            ('routine', lambda m: m['recipe']['routines'][0].update(base_url='https://x')),
            ('connector', lambda m: m['recipe']['connector_requirements'][0].update(
                url='https://x')),
        ]
        forbidden = ('credential', 'credentials', 'secret', 'secrets', 'password',
                     'token', 'api_key', 'apikey', 'auth', 'authorization', 'env',
                     '.env', 'environment', 'memory', 'history', 'conversation',
                     'conversations', 'chat_history', 'state', 'private_key',
                     'access_key', 'bearer', 'x_api_key', 'auth_token')
        for key in forbidden:
            cases.append((key, lambda m, key=key: m['recipe']['role'].update(
                {key: RECIPE_TOKEN})))
        before = self.tree(self.root)
        for label, mutate in cases:
            manifest = self.recipe_with(mutate)
            with self.subTest(case=label), self.assertRaises(b.BridgeError) as ctx:
                r.import_workflow_recipe(manifest, 'draft-preview')
            self.assertNotIn(RECIPE_TOKEN, str(ctx.exception))
        self.assertEqual(self.tree(self.root), before)

    def test_preview_rejects_version_format_and_tampered_digest(self):
        bad_versions = [True, 2, '1', 1.0, None]
        for version in bad_versions:
            manifest = self.recipe_with(
                lambda m, v=version: m.update(manifest_version=v))
            with self.subTest(version=version), self.assertRaisesRegex(
                    b.BridgeError, 'manifest version'):
                r.import_workflow_recipe(manifest, 'draft-preview')
        missing = copy.deepcopy(self.manifest)
        missing.pop('manifest_version')
        with self.assertRaises(b.BridgeError):
            r.import_workflow_recipe(missing, 'draft-preview')
        for fmt in ('other', None, 1):
            manifest = self.recipe_with(lambda m, f=fmt: m.update(format=f))
            with self.subTest(format=fmt), self.assertRaisesRegex(
                    b.BridgeError, 'format'):
                r.import_workflow_recipe(manifest, 'draft-preview')
        tampered = copy.deepcopy(self.manifest)
        tampered['recipe']['role']['title'] = 'Tampered title'
        with self.assertRaisesRegex(b.BridgeError, 'digest mismatch'):
            r.import_workflow_recipe(tampered, 'draft-preview')
        for digest in ('not-hex', 123, 'A' * 64):
            manifest = copy.deepcopy(self.manifest)
            manifest['recipe_digest'] = digest
            with self.subTest(digest=digest), self.assertRaises(b.BridgeError):
                r.import_workflow_recipe(manifest, 'draft-preview')
        for bad in ([], 'text', None, 5):
            with self.subTest(manifest=bad), self.assertRaisesRegex(
                    b.BridgeError, 'recipe must be an object'):
                r.import_workflow_recipe(bad, 'draft-preview')

    def test_preview_rejects_oversize_deep_nonutf8_control_and_nan(self):
        with mock.patch.object(r, 'MAX_RECIPE_BYTES', 512):
            with self.assertRaisesRegex(b.BridgeError, 'too large'):
                r.import_workflow_recipe(self.manifest, 'draft-preview')
        deep = self.recipe_with(
            lambda m: m['recipe'].update(role={}))
        cursor = deep['recipe']['role']
        for _ in range(16):
            cursor['nested'] = {}
            cursor = cursor['nested']
        deep['recipe_digest'] = r._recipe_digest(deep['recipe'])
        with self.assertRaisesRegex(b.BridgeError, 'nesting is too deep'):
            r.import_workflow_recipe(deep, 'draft-preview')
        surrogate = self.recipe_with(
            lambda m: m['recipe']['role'].update(soul='bad \ud800 soul'))
        with self.assertRaisesRegex(b.BridgeError, 'JSON-serializable'):
            r.import_workflow_recipe(surrogate, 'draft-preview')
        control = self.recipe_with(
            lambda m: m['recipe']['role'].update(title='bad\x00title'))
        with self.assertRaisesRegex(b.BridgeError, 'control characters'):
            r.import_workflow_recipe(control, 'draft-preview')
        nan = self.recipe_with(
            lambda m: m['recipe']['role'].update(description=float('nan')))
        with self.assertRaisesRegex(b.BridgeError, 'JSON-serializable'):
            r.import_workflow_recipe(nan, 'draft-preview')
        self.assertFalse((b.PROFILES / 'draft-preview').exists())

    def test_preview_rejects_invalid_skills(self):
        def skills(entries):
            return self.recipe_with(
                lambda m: m['recipe'].update(skills=entries))
        cases = [
            ([{'name': '../escape', 'content': '# x'}], 'Invalid skill path'),
            ([{'name': 'Release Notes', 'content': '# x'}], 'Invalid skill path'),
            ([{'name': '/abs', 'content': '# x'}], 'Invalid skill path'),
            ([{'name': 'a/b/c', 'content': '# x'}], 'Invalid skill path'),
            ([{'name': 'ok'}, ], 'require name and content'),
            ([{'name': 'ok', 'content': '# x', 'path': 'x'}], 'unsupported fields'),
            ([{'name': 'ok', 'content': ''}], 'Invalid content'),
            ([{'name': 'ok', 'content': '   '}], 'Invalid content'),
            ([{'name': 'ok', 'content': 'x' * 200001}], 'Invalid content'),
            ([{'name': 'dup', 'content': '# a'},
              {'name': 'dup', 'content': '# b'}], 'Duplicate skill path'),
            ('not-a-list', 'at most 100'),
        ]
        for entries, fragment in cases:
            with self.subTest(entries=str(entries)[:40]), self.assertRaises(
                    b.BridgeError) as ctx:
                r.import_workflow_recipe(skills(entries), 'draft-preview')
            self.assertIn(fragment, str(ctx.exception))

    def test_preview_rejects_invalid_routines(self):
        def routines(job):
            return self.recipe_with(
                lambda m: m['recipe'].update(routines=[job]))

        def job(**overrides):
            base = dict(self.manifest['recipe']['routines'][0])
            base.update(overrides)
            return base

        missing_prompt = job()
        missing_prompt.pop('prompt')
        cases = [
            (missing_prompt, 'prompt'),
            (job(prompt='  '), 'prompt'),
            (job(name=''), 'name'),
            (job(schedule=''), 'Schedule'),
            (job(schedule={'kind': 'cron'}), 'schedule'),
            (job(schedule='0 9 * * *', timezone='Not/AZone'), 'timezone or schedule'),
            (job(deliver=''), 'deliver'),
            (job(base_url='https://x'), 'supported job fields'),
            (job(id='bad id'), 'Invalid routine id'),
        ]
        for payload, fragment in cases:
            with self.subTest(fragment=fragment), self.assertRaises(
                    b.BridgeError) as ctx:
                r.import_workflow_recipe(routines(payload), 'draft-preview')
            self.assertIn(fragment.lower(), str(ctx.exception).lower())
        with mock.patch.object(
                wave3, 'resolve_schedule',
                side_effect=RuntimeError('native secret=ROUTINESECRET')):
            with self.assertRaises(b.BridgeError) as ctx:
                r.import_workflow_recipe(
                    routines(job(prompt='valid prompt')), 'draft-preview')
        self.assertEqual(getattr(ctx.exception, 'code', ''), 'schedule_validation_failed')
        self.assertNotIn('ROUTINESECRET', str(ctx.exception))
        self.assertFalse((b.PROFILES / 'draft-preview').exists())

    def test_preview_rejects_routine_model_and_destination_policy(self):
        self.allow_creation(allowed_models=[])
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies this provider/model'):
            r.import_workflow_recipe(self.manifest, 'draft-one')
        self.allow_creation(allowed_destinations=['local'])
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies this destination'):
            r.import_workflow_recipe(self.manifest, 'draft-one')
        self.assertFalse((b.PROFILES / 'draft-one').exists())

    def test_preview_rejects_invalid_connector_requirements(self):
        def connectors(entries):
            return self.recipe_with(
                lambda m: m['recipe'].update(connector_requirements=entries))

        base = dict(name='ok', transport_type='http', requires_auth=False)
        cases = [
            ([{**base, 'name': '../evil'}], 'Invalid connector requirement name'),
            ([{**base, 'name': 'bad name'}], 'Invalid connector requirement name'),
            ([{**base, 'name': ''}], 'Invalid connector requirement name'),
            ([{**base, 'transport_type': 'smtp'}],
             'Invalid connector transport_type'),
            ([{**base, 'requires_auth': 'yes'}], 'requires_auth'),
            ([{**base, 'credential_ref_names': ['bad-name']}],
             'credential reference variable name'),
            ([{**base, 'credential_ref_names': 'ALPHA_KEY'}],
             'bounded list of variable names'),
            ([{**base, 'tools_include': 'alpha.*'}], 'tools_include'),
            ([{**base, 'tools_include': ['bad pattern!']}],
             'Invalid tool pattern'),
            ([{**base, 'headers': {'X': 'y'}}], 'unsupported fields'),
            ([{**base, 'env': {'X': 'y'}}], 'credential, secret'),
            (['not-an-object'], 'must be an object'),
            ([{**base, 'name': 'dup'}, {**base, 'name': 'dup'}], 'Duplicate'),
        ]
        for entries, fragment in cases:
            with self.subTest(fragment=fragment), self.assertRaises(
                    b.BridgeError) as ctx:
                r.import_workflow_recipe(connectors(entries), 'draft-preview')
            self.assertIn(fragment.lower(), str(ctx.exception).lower())
        too_many = [{**base, 'name': f'conn-{i:03d}'} for i in range(101)]
        with self.assertRaisesRegex(b.BridgeError, 'at most 100'):
            r.import_workflow_recipe(connectors(too_many), 'draft-preview')
        # requires_auth / credential_ref_names are the only security-shaped keys.
        allowed = connectors([{**base, 'credential_ref_names': ['ALPHA_KEY']}])
        preview = r.import_workflow_recipe(allowed, 'draft-preview')
        self.assertEqual(preview['connector_requirements'][0]['credential_ref_names'],
                         ['ALPHA_KEY'])

    def test_preview_refuses_existing_profile_and_tombstone(self):
        before = self.tree(self.home)
        with self.assertRaisesRegex(b.BridgeError, 'already exists'):
            r.import_workflow_recipe(self.manifest, 'alpha')
        empty = self.recipe_with(lambda m: m['recipe'].update(
            skills=[], routines=[], connector_requirements=[]))
        with mock.patch.object(b.create_bot, '__wrapped__',
                               side_effect=AssertionError('created')):
            with self.assertRaisesRegex(b.BridgeError, 'already exists'):
                r.import_workflow_recipe(empty, 'alpha', dry_run=False)
        self.assertEqual(self.tree(self.home), before)
        tombstone = b.PROFILES / '.deleted' / 'draft-gone'
        tombstone.parent.mkdir(parents=True, exist_ok=True)
        tombstone.touch()
        with self.assertRaisesRegex(b.BridgeError, 'was deleted'):
            r.import_workflow_recipe(self.manifest, 'draft-gone')
        with self.assertRaisesRegex(b.BridgeError, 'was deleted'):
            r.import_workflow_recipe(self.manifest, 'draft-gone', dry_run=False)
        self.assertEqual(sorted(p.name for p in b.PROFILES.iterdir()
                                if p.name != '.deleted'), ['alpha', 'beta'])

    def test_preview_rejects_invalid_request_id_and_dry_run(self):
        for request_id in ('has space', 'x' * 256, 123, 'caf\u00e9'):
            with self.subTest(request_id=str(request_id)[:12]), self.assertRaisesRegex(
                    b.BridgeError, 'request_id'):
                r.import_workflow_recipe(self.manifest, 'draft-preview',
                                         request_id=request_id)
        for dry_run in (1, 0, 'true', None):
            with self.subTest(dry_run=dry_run), self.assertRaisesRegex(
                    b.BridgeError, 'dry_run must be a boolean'):
                r.import_workflow_recipe(self.manifest, 'draft-preview',
                                         dry_run=dry_run)
        self.assertFalse((b.PROFILES / 'draft-preview').exists())

    def test_import_policy_enforced_before_parsing(self):
        poison = copy.deepcopy(self.manifest)
        poison['recipe']['role']['title'] = RECIPE_TOKEN
        for tiers in (['read'], ['read', 'operate'], []):
            self.policy(allowed_bots=['alpha', 'draft-one'], allowed_tiers=tiers)
            with mock.patch.object(r, '_validate_manifest',
                                   side_effect=AssertionError('parsed')):
                with self.assertRaises(b.BridgeError) as ctx:
                    b.import_workflow_recipe(recipe=poison, bot_id='draft-one')
            self.assertIn('Policy denies', str(ctx.exception))
            self.assertNotIn(RECIPE_TOKEN, str(ctx.exception))
            self.assertFalse((b.PROFILES / 'draft-one').exists())
        self.policy(allowed_tiers=['read', 'operate', 'admin'],
                    bot_creation=dict(enabled=False))
        with self.assertRaisesRegex(b.BridgeError, 'bot_creation is not enabled'):
            b.import_workflow_recipe(recipe=poison, bot_id='draft-one')
        self.policy(allowed_tiers=['read', 'operate', 'admin'],
                    bot_creation=dict(enabled=True, allowed_patterns=['allowed-*']))
        with self.assertRaisesRegex(b.BridgeError, 'allowed_patterns'):
            b.import_workflow_recipe(recipe=poison, bot_id='draft-one')
        raw = (b.BASE / 'audit.jsonl').read_text()
        self.assertNotIn(RECIPE_TOKEN, raw)
        rows = [row for row in self.receipts()
                if row['action'] == 'import_workflow_recipe']
        self.assertTrue(rows)
        self.assertTrue(all(row['outcome'] == 'error' for row in rows))
        self.assertTrue(all('Policy denies' in row['error'] for row in rows))
        self.assertFalse((b.PROFILES / 'draft-one').exists())

    def test_import_policy_absent_is_consistent_with_create_bot(self):
        preview = b.import_workflow_recipe(recipe=self.manifest, bot_id='draft-one')
        self.assertFalse(preview['applied'])
        self.assertTrue(preview['dry_run'])
        self.assertFalse(preview['policy_auto_register'])
        self.assertFalse(b.BASE.exists())
        self.assertFalse((b.PROFILES / 'draft-one').exists())

    def test_import_host_allowed_patterns_dry_run_succeeds_and_invalid_denied(self):
        host_patterns = ['ega-*', 't3-*', 'mail-*', 'release-*']
        self.policy(
            allowed_bots=['alpha'],
            allowed_tiers=['read', 'operate', 'admin'],
            allowed_models=['old/*', 'new/*'],
            bot_creation=dict(
                enabled=True,
                allowed_patterns=host_patterns,
                auto_register=False,
            ),
        )
        before = self.tree(self.root)
        for bot_id in (
            'ega-retest-recipe-20261219',
            'release-retest-recipe-20261219',
            't3-retest-recipe-20261219',
            'mail-retest-recipe-20261219',
        ):
            with self.subTest(bot_id=bot_id):
                preview = b.import_workflow_recipe(
                    recipe=self.manifest, bot_id=bot_id, dry_run=True)
                self.assertFalse(preview['applied'])
                self.assertTrue(preview['dry_run'])
                self.assertTrue(preview['would_create_draft'])
                self.assertFalse(preview['parked'])
                self.assertTrue(preview['disabled'])
                self.assertEqual(preview['bot'], bot_id)
                self.assertEqual(preview['bot_id'], bot_id)
                self.assertEqual(preview['title'],
                                 self.manifest['recipe']['role']['title'])
                self.assertEqual(preview['recipe_digest'],
                                 self.manifest['recipe_digest'])
                self.assertEqual(preview['skills_count'],
                                 len(self.manifest['recipe']['skills']))
                self.assertFalse((b.PROFILES / bot_id).exists())
        self.assertEqual(before, self.tree(self.root))

        # Disallowed IDs are denied before manifest parsing and write nothing
        # on the core dry-run path.
        poison = copy.deepcopy(self.manifest)
        poison['recipe']['role']['title'] = RECIPE_TOKEN
        for invalid in (
            'retest-recipe-20261219',
            'draft-retest-recipe-20261219',
            'canary-recipe-20261219',
        ):
            with self.subTest(invalid=invalid):
                before_invalid = self.tree(self.root)
                with mock.patch.object(
                        r, '_validate_manifest',
                        side_effect=AssertionError('parsed')):
                    with self.assertRaisesRegex(
                            b.BridgeError, 'allowed_patterns') as raised:
                        r.import_workflow_recipe(poison, invalid, dry_run=True)
                self.assertNotIn(RECIPE_TOKEN, str(raised.exception))
                self.assertEqual(before_invalid, self.tree(self.root))
                self.assertFalse((b.PROFILES / invalid).exists())
        self.assertEqual(
            sorted(p.name for p in b.PROFILES.iterdir() if p.name != '.deleted'),
            ['alpha', 'beta'])

        # The governed public tool denies the same invalid ID and never
        # parses recipe data or creates the profile.
        with mock.patch.object(
                r, '_validate_manifest', side_effect=AssertionError('parsed')):
            with self.assertRaisesRegex(
                    b.BridgeError, 'allowed_patterns') as raised:
                b.import_workflow_recipe(
                    recipe=poison, bot_id='retest-recipe-public', dry_run=True)
        self.assertNotIn(RECIPE_TOKEN, str(raised.exception))
        self.assertFalse((b.PROFILES / 'retest-recipe-public').exists())
        self.assertNotIn(RECIPE_TOKEN, json.dumps(self.receipts()))

    # ----------------------------------------------------- 3. import apply

    def test_apply_creates_parked_disabled_draft_without_secrets(self):
        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(
                b, '_api', side_effect=AssertionError('network')))
            stack.enter_context(mock.patch.object(
                b.httpx, 'AsyncClient', side_effect=AssertionError('network')))
            stack.enter_context(mock.patch.object(
                b, '_provision_key', side_effect=AssertionError('provision')))
            stack.enter_context(mock.patch.object(
                wave3, 'archive_bot', side_effect=AssertionError('archive')))
            stack.enter_context(mock.patch.object(
                mcp_connectors, 'configure_mcp_connector',
                side_effect=AssertionError('install')))
            stack.enter_context(mock.patch.object(
                mcp_connectors, 'discover_mcp_connector',
                side_effect=AssertionError('discover')))
            result = self.apply(self.manifest, 'draft-one', request_id='req-apply-1')
        home = b.PROFILES / 'draft-one'
        self.assertTrue(result['applied'])
        self.assertFalse(result['dry_run'])
        self.assertTrue(result['created'])
        self.assertTrue(result['draft'])
        self.assertTrue(result['parked'])
        self.assertTrue(result['disabled'])
        self.assertFalse(result['replayed'])
        self.assertEqual(result['skills_imported'], 3)
        self.assertEqual(result['routines_imported'], 1)
        self.assertEqual(result['skill_names'],
                         ['release-notes', 'release-notes/demo', 'summarizer'])
        self.assertEqual(result['routine_ids'], ['daily-radar'])
        self.assertFalse(result['policy_registered'])
        self.assertEqual(result['request_id'], 'req-apply-1')
        self.assertIn('No gateway reload', result['gateway_reload_note'])
        self.assertEqual(result['audit']['action'], 'import_workflow_recipe')
        self.assertEqual(result['audit']['tier'], 'admin')
        self.assertEqual(result['audit']['outcome'], 'success')
        self.assertRegex(result['revision'], r'^[a-f0-9]{64}$')
        serialized = json.dumps(result)
        for token in ALL_PLANTED:
            self.assertNotIn(token, serialized)

        # Role metadata and soul.
        meta = self.load(home / 'profile.yaml')
        self.assertEqual(meta['ui_meta']['hermes-bots']['title'],
                         'Release Radar token=[REDACTED]')
        self.assertEqual(meta['description'],
                         'Watches releases [REDACTED] and reports')
        self.assertEqual((home / 'SOUL.md').read_text(),
                         self.manifest['recipe']['role']['soul'])
        self.assert_private(home / 'profile.yaml')
        self.assert_private(home / 'SOUL.md')

        # Parked draft marker.
        self.assertTrue((home / 'gateway.parked').exists())
        self.assert_private(home / 'gateway.parked')
        self.assertIn('Imported workflow recipe draft',
                      (home / 'gateway.parked').read_text())

        # Skills: only SKILL.md, private, helper scripts never copied.
        for skill in self.manifest['recipe']['skills']:
            path = home / 'skills' / skill['name'] / 'SKILL.md'
            self.assertTrue(path.exists())
            self.assert_private(path)
            self.assertEqual(path.read_text(), skill['content'])
        self.assertFalse((home / 'skills' / 'release-notes' / 'helper.sh').exists())
        self.assertFalse((home / 'skills' / 'release-notes' / 'scripts').exists())

        # Routines: authored fields kept, always disabled and paused.
        jobs = json.loads((home / 'cron' / 'jobs.json').read_text())['jobs']
        self.assertEqual(len(jobs), 1)
        job = jobs[0]
        self.assertEqual(job['id'], 'daily-radar')
        self.assertIs(job['enabled'], False)
        self.assertIs(job['paused'], True)
        self.assertEqual(job['state'], 'paused')
        self.assertIsNone(job['next_run_at'])
        self.assertEqual(job['paused_reason'], 'imported draft')
        self.assertEqual(job['prompt'], 'Check releases secret=[REDACTED] and report')
        self.assert_private(home / 'cron' / 'jobs.json')
        self.assertEqual(stat.S_IMODE((home / 'cron').stat().st_mode), 0o700)

        # Recipe metadata: private, redacted, bounded to metadata.
        self.assert_private(home / 'workflow_recipe.json')
        metadata = json.loads((home / 'workflow_recipe.json').read_text())
        self.assertEqual(metadata['manifest_version'], 1)
        self.assertEqual(metadata['format'], 'hermes-workflow-recipe')
        self.assertEqual(metadata['recipe_digest'], self.manifest['recipe_digest'])
        self.assertEqual(metadata['recipe_name'], 'release-radar')
        self.assertEqual(metadata['request_id'], 'req-apply-1')
        self.assertEqual(metadata['connector_requirements'],
                         self.manifest['recipe']['connector_requirements'])
        self.assertNotIn('soul', metadata)
        metadata_text = json.dumps(metadata)
        for token in ALL_PLANTED:
            self.assertNotIn(token, metadata_text)

        # Credentials, memory, state, conversations, history never copied.
        for name in ('.env', 'auth.json', 'state.db', 'MEMORY.md', 'USER.md',
                     'conversations', 'history.json', 'deliveries.db'):
            self.assertFalse((home / name).exists(), name)

        # Redacted admin audit receipt without prompt or secret content.
        receipts = [row for row in self.receipts()
                    if row['action'] == 'import_workflow_recipe'
                    and row['bot'] == 'draft-one']
        self.assertEqual(len(receipts), 1)
        self.assertEqual(receipts[0]['tier'], 'admin')
        self.assertEqual(receipts[0]['outcome'], 'success')
        self.assertTrue(result['receipt']['redacted'])
        audit_text = (b.BASE / 'audit.jsonl').read_text()
        for token in ALL_PLANTED:
            self.assertNotIn(token, audit_text)
        self.assertNotIn('Check releases', audit_text)

    def test_apply_round_trip_and_metadata(self):
        self.apply(self.manifest, 'draft-one', request_id='req-rt')
        reexport = r.export_workflow_recipe('draft-one', 'release-radar')
        self.assertEqual(reexport['manifest_version'], 1)
        self.assertEqual(reexport['format'], 'hermes-workflow-recipe')
        self.assertEqual(reexport['recipe_digest'],
                         r._recipe_digest(reexport['recipe']))
        self.assertEqual(reexport['recipe']['role'],
                         self.manifest['recipe']['role'])
        self.assertEqual(reexport['recipe']['skills'],
                         self.manifest['recipe']['skills'])
        expected_routine = copy.deepcopy(self.manifest['recipe']['routines'][0])
        expected_routine['enabled'] = False
        self.assertEqual(reexport['recipe']['routines'], [expected_routine])
        routine = reexport['recipe']['routines'][0]
        self.assertNotIn('state', routine)
        self.assertNotIn('paused', routine)
        self.assertNotIn('next_run_at', routine)
        self.assertEqual(reexport['recipe']['connector_requirements'],
                         self.manifest['recipe']['connector_requirements'])
        self.assertEqual(reexport, r.export_workflow_recipe(
            'draft-one', 'release-radar'))
        serialized = json.dumps(reexport)
        for token in ALL_PLANTED:
            self.assertNotIn(token, serialized)

    def test_apply_auto_registers_policy_when_enabled(self):
        self.policy(
            allowed_bots=['alpha'],
            allowed_tiers=['read', 'operate', 'admin'],
            bot_creation=dict(enabled=True, allowed_patterns=['draft-*'],
                              auto_register=True, default_tiers=['read']))
        result = self.apply(self.manifest, 'draft-auto')
        self.assertTrue(result['policy_registered'])
        data = json.loads((b.BASE / 'policy.json').read_text())
        self.assertIn('draft-auto', data['allowed_bots'])
        self.assertEqual(data['bots']['draft-auto']['allowed_tiers'], ['read'])
        metadata = json.loads((b.PROFILES / 'draft-auto' /
                               'workflow_recipe.json').read_text())
        self.assertTrue(metadata['policy_registered'])
        actions = [row['action'] for row in self.receipts()]
        self.assertIn('register_bot_in_policy', actions)
        self.assertIn('import_workflow_recipe', actions)

    # ----------------------------------- 4. idempotency/rollback/edge cases

    def test_replay_same_request_id_returns_receipt_without_duplicate(self):
        first = self.apply(self.manifest, 'draft-replay', request_id='req-1')
        home = b.PROFILES / 'draft-replay'
        before = self.tree(home)
        audit_before = len(self.receipts())
        second = self.apply(self.manifest, 'draft-replay', request_id='req-1')
        self.assertTrue(second['replayed'])
        self.assertTrue(second['applied'])
        self.assertFalse(second['dry_run'])
        self.assertEqual(second['recipe_digest'], first['recipe_digest'])
        self.assertEqual(second['request_id'], 'req-1')
        self.assertEqual(second['bot'], 'draft-replay')
        self.assertEqual(self.tree(home), before)
        self.assertEqual(len(self.receipts()), audit_before)
        self.assertEqual(sorted(p.name for p in b.PROFILES.iterdir()
                                if p.name != '.deleted'),
                         ['alpha', 'beta', 'draft-replay'])

    def test_conflicting_request_id_returns_409_without_overwrite(self):
        first = self.apply(self.manifest, 'draft-replay', request_id='req-1')
        home = b.PROFILES / 'draft-replay'
        before = self.tree(home)
        audit_before = len(self.receipts())
        other = copy.deepcopy(self.manifest)
        other['recipe']['role']['title'] = 'Different title'
        other['recipe_digest'] = r._recipe_digest(other['recipe'])
        with mock.patch.object(b.create_bot, '__wrapped__',
                               side_effect=AssertionError('created')):
            conflict = r.import_workflow_recipe(
                other, 'draft-replay', dry_run=False, request_id='req-1')
        self.assertFalse(conflict['applied'])
        self.assertEqual(conflict['status'], 'conflict')
        self.assertEqual(conflict['code'], 'idempotency_key_conflict')
        self.assertEqual(conflict['http_status'], 409)
        self.assertNotEqual(conflict['recipe_digest'], first['recipe_digest'])
        self.assertEqual(self.tree(home), before)
        self.assertEqual(len(self.receipts()), audit_before)
        # A different request_id must not overwrite the existing draft either.
        with mock.patch.object(b.create_bot, '__wrapped__',
                               side_effect=AssertionError('created')):
            with self.assertRaisesRegex(b.BridgeError, 'already exists'):
                r.import_workflow_recipe(other, 'draft-replay',
                                         dry_run=False, request_id='req-2')
        self.assertEqual(self.tree(home), before)

    def test_replay_after_draft_deleted_is_safe_and_tombstone_refused(self):
        self.apply(self.manifest, 'draft-replay', request_id='req-1')
        home = b.PROFILES / 'draft-replay'
        shutil.rmtree(home)
        replay = self.apply(self.manifest, 'draft-replay', request_id='req-1')
        self.assertTrue(replay['applied'])
        self.assertTrue(home.exists())
        self.assertTrue((home / 'gateway.parked').exists())
        self.assertEqual([p.name for p in b.PROFILES.iterdir()
                          if p.name not in ('.deleted',)].count('draft-replay'), 1)
        shutil.rmtree(home)
        tombstone = b.PROFILES / '.deleted' / 'draft-replay'
        tombstone.parent.mkdir(parents=True, exist_ok=True)
        tombstone.touch()
        with self.assertRaisesRegex(b.BridgeError, 'was deleted'):
            self.apply(self.manifest, 'draft-replay', request_id='req-1')
        self.assertFalse(home.exists())

    def test_apply_failure_rolls_back_and_audits_redacted(self):
        targets = ('_write_skills', '_write_routines', '_write_metadata')
        for target in targets:
            bot_id = 'draft-fail-' + target.strip('_').replace('_', '-')
            with mock.patch.object(b.create_bot, '__wrapped__',
                                   side_effect=self.fake_create), \
                    mock.patch.object(r, target,
                                      side_effect=b.BridgeError(
                                          'boom secret=' + ROLL_TOKEN)):
                with self.subTest(target=target):
                    result = r.import_workflow_recipe(
                        self.manifest, bot_id, dry_run=False)
                    home = b.PROFILES / bot_id
                    self.assertFalse(result['applied'])
                    self.assertTrue(result['rolled_back'])
                    self.assertEqual(result['code'], 'workflow_recipe_import_failed')
                    self.assertEqual(result['error'], 'boom secret=[REDACTED]')
                    self.assertFalse(result['created'])
                    self.assertFalse(result['parked'])
                    self.assertFalse(home.exists())
                    self.assertFalse((b.PROFILES / '.deleted' / bot_id).exists())
                    audit_text = (b.BASE / 'audit.jsonl').read_text()
                    self.assertNotIn(ROLL_TOKEN, audit_text)
                    rows = [row for row in self.receipts()
                            if row['bot'] == bot_id
                            and row['action'] == 'import_workflow_recipe']
                    self.assertEqual(rows[-1]['outcome'], 'rolled_back')
                    self.assertIn('[REDACTED]', rows[-1]['error'])
                    self.assertEqual(rows[-1]['tier'], 'admin')

    def test_apply_creation_failure_or_uncertain_is_safe(self):
        cases = [
            (lambda *a, **k: dict(created=False), 'creation_uncertain'),
            (lambda *a, **k: dict(ok=False), 'creation_uncertain'),
            (lambda *a, **k: None, 'creation_failed'),
        ]
        for side_effect, code in cases:
            bot_id = 'draft-create-' + code.replace('_', '-')
            with mock.patch.object(b.create_bot, '__wrapped__',
                                   side_effect=side_effect):
                with self.subTest(code=code):
                    result = r.import_workflow_recipe(
                        self.manifest, bot_id, dry_run=False)
                    self.assertFalse(result['applied'])
                    self.assertEqual(result['code'], code)
                    self.assertTrue(result['rolled_back'])
                    self.assertFalse((b.PROFILES / bot_id).exists())
        # The native boundary may create files and still report failure.
        def partial(name, *args, **kwargs):
            self.fake_create(name, *args, **kwargs)
            return dict(created=False)

        with mock.patch.object(b.create_bot, '__wrapped__', side_effect=partial):
            result = r.import_workflow_recipe(
                self.manifest, 'draft-half-live', dry_run=False)
        self.assertFalse(result['applied'])
        self.assertEqual(result['code'], 'creation_uncertain')
        self.assertTrue(result['rolled_back'])
        self.assertFalse((b.PROFILES / 'draft-half-live').exists())
        with mock.patch.object(b.create_bot, '__wrapped__',
                               side_effect=RuntimeError('kaboom')):
            result = r.import_workflow_recipe(
                self.manifest, 'draft-raised', dry_run=False)
        self.assertFalse(result['applied'])
        self.assertEqual(result['code'], 'workflow_recipe_import_failed')
        self.assertEqual(result['error'],
                         'Workflow recipe import failed (RuntimeError)')
        self.assertFalse((b.PROFILES / 'draft-raised').exists())

    def test_apply_audit_and_policy_failure_redacted(self):
        with mock.patch.object(b.create_bot, '__wrapped__',
                               side_effect=self.fake_create), \
                mock.patch.object(w, 'record_audit',
                                  side_effect=RuntimeError(
                                      'audit secret=' + AUDIT_TOKEN)):
            result = r.import_workflow_recipe(
                self.manifest, 'draft-audit-fail', dry_run=False)
        self.assertFalse(result['applied'])
        self.assertTrue(result['rolled_back'])
        self.assertNotIn(AUDIT_TOKEN, json.dumps(result))
        self.assertFalse((b.PROFILES / 'draft-audit-fail').exists())

        def create(name, title, description=None, soul=None, **kwargs):
            home = b.PROFILES / name
            home.mkdir()
            (home / 'config.yaml').write_text(json.dumps({'other': 1}))
            (home / 'profile.yaml').write_text('{}')
            (home / 'SOUL.md').write_text(soul or '')
            return dict(created=True)

        with mock.patch.object(b.create_bot, '__wrapped__', side_effect=create), \
                mock.patch.object(w, 'register_bot_in_policy',
                                  side_effect=b.BridgeError(
                                      'policy secret=' + POLICY_TOKEN)):
            result = r.import_workflow_recipe(
                self.manifest, 'draft-policy-fail', dry_run=False)
        self.assertFalse(result['applied'])
        self.assertTrue(result['rolled_back'])
        self.assertIn('[REDACTED]', result['error'])
        self.assertNotIn(POLICY_TOKEN, json.dumps(result))
        self.assert_not_in_audit(POLICY_TOKEN)
        self.assertFalse((b.PROFILES / 'draft-policy-fail').exists())

    def assert_not_in_audit(self, token):
        path = b.BASE / 'audit.jsonl'
        if path.exists():
            self.assertNotIn(token, path.read_text())

    def test_malformed_metadata_on_reexport_and_import_safe(self):
        self.write(self.home / 'workflow_recipe.json',
                   '{"broken": token=' + JOB_TOKEN)
        with self.assertRaisesRegex(b.BridgeError,
                                    'Invalid workflow recipe metadata'):
            r.export_workflow_recipe('alpha')
        external = self.write(self.root / 'external-metadata.json', '{}')
        (self.home / 'workflow_recipe.json').unlink()
        (self.home / 'workflow_recipe.json').symlink_to(external)
        with self.assertRaisesRegex(b.BridgeError,
                                    'Refusing untrusted workflow recipe metadata'):
            r.export_workflow_recipe('alpha')
        with mock.patch.object(b.create_bot, '__wrapped__',
                               side_effect=AssertionError('created')):
            with self.assertRaisesRegex(b.BridgeError, 'already exists'):
                r.import_workflow_recipe(self.manifest, 'alpha',
                                         dry_run=False, request_id='req-md')
        (self.home / 'workflow_recipe.json').unlink()
        self.write(self.home / 'workflow_recipe.json', '{"version": 3}')
        with mock.patch.object(r, 'MAX_METADATA_BYTES', 8):
            with self.assertRaisesRegex(b.BridgeError, 'too large'):
                r.export_workflow_recipe('alpha')

    def test_bounds_and_large_preview(self):
        def big(skills=100, routines=100, connectors=100):
            manifest = copy.deepcopy(self.manifest)
            manifest['recipe']['skills'] = [
                {'name': f'skill-{i:03d}', 'content': f'# Skill {i}\n'}
                for i in range(skills)]
            manifest['recipe']['routines'] = [
                dict(id=f'routine-{i:03d}', name=f'Routine {i}',
                     schedule='0 9 * * *', prompt='p', deliver='local',
                     timezone='UTC', enabled=False)
                for i in range(routines)]
            manifest['recipe']['connector_requirements'] = [
                dict(name=f'conn-{i:03d}', transport_type='http',
                     requires_auth=False)
                for i in range(connectors)]
            manifest['recipe_digest'] = r._recipe_digest(manifest['recipe'])
            return manifest

        preview = r.import_workflow_recipe(big(), 'draft-big')
        self.assertEqual(preview['counts'],
                         dict(role=1, skills=100, routines=100,
                              connector_requirements=100))
        self.assertFalse((b.PROFILES / 'draft-big').exists())
        for kwargs in (dict(skills=101), dict(routines=101), dict(connectors=101)):
            with self.subTest(**kwargs), self.assertRaises(b.BridgeError):
                r.import_workflow_recipe(big(**kwargs), 'draft-big')

    # ------------------------------------------------------- 5. MCP catalog

    def test_mcp_catalog_registers_recipe_tools_and_schema(self):
        tools = {tool.name: tool for tool in self.call(b.mcp.list_tools())}
        self.assertEqual(len(tools), 119)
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
        for name in ('export_workflow_recipe', 'import_workflow_recipe'):
            self.assertIn(name, tools)
            self.assertTrue(callable(getattr(b, name)))
        export_schema = tools['export_workflow_recipe'].input_schema
        self.assertEqual(export_schema['required'], ['bot'])
        self.assertEqual(export_schema['properties']['bot']['type'], 'string')
        self.assertEqual(export_schema['properties']['name']['default'], '')
        import_schema = tools['import_workflow_recipe'].input_schema
        self.assertEqual(import_schema['required'], ['recipe', 'bot_id'])
        self.assertEqual(import_schema['properties']['recipe']['type'], 'object')
        props = import_schema['properties']
        self.assertEqual(props['dry_run']['type'], 'boolean')
        self.assertIs(props['dry_run']['default'], True)
        self.assertEqual(props['request_id']['default'], '')

    def test_governed_tiers_read_export_admin_import(self):
        self.policy(allowed_bots=['alpha', 'draft-one'],
                    allowed_tiers=['read'])
        exported = b.export_workflow_recipe('alpha', 'release-radar')
        self.assertTrue(exported['policy_active'])
        self.assertEqual(exported['recipe_digest'],
                         self.manifest['recipe_digest'])
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies bot creation'):
            b.import_workflow_recipe(recipe=self.manifest, bot_id='draft-one')
        self.assertFalse((b.PROFILES / 'draft-one').exists())

    # ------------------------------------------- 6. security review regressions

    def test_redaction_is_linear_for_long_unbroken_input(self):
        samples = (
            'a' * 20000,
            'token' * 4000,
            '?' * 20000,
            'http://' + ('a' * 20000),
            'key' + ('a' * 20000),
        )
        started = time.perf_counter()
        for sample in samples:
            with self.subTest(sample=sample[:12]):
                self.assertIsInstance(w.redact(sample), str)
        self.assertLess(time.perf_counter() - started, 2.0)
        self.assertEqual(
            w.redact('Bearer abc123 sk-xyz token=secret auth=value password="a b"'),
            'Bearer [REDACTED] [REDACTED] token=[REDACTED] auth=[REDACTED] '
            'password="[REDACTED]"')
        self.assertEqual(
            w.redact({
                'credential': 'x', 'passwd': 'y', 'auth': 'z',
                'credential_ref_names': ['ALPHA_KEY'], 'requires_auth': True,
                'author': 'keep',
            }),
            {
                'credential': '[REDACTED]', 'passwd': '[REDACTED]',
                'auth': '[REDACTED]', 'credential_ref_names': ['ALPHA_KEY'],
                'requires_auth': True, 'author': 'keep',
            })

    def test_manifest_requires_digest_and_valid_policy_active(self):
        missing = copy.deepcopy(self.manifest)
        missing.pop('recipe_digest')
        with self.assertRaisesRegex(b.BridgeError, 'recipe_digest'):
            r.import_workflow_recipe(missing, 'draft-preview')
        bad_policy = copy.deepcopy(self.manifest)
        bad_policy['policy_active'] = 'yes'
        with self.assertRaisesRegex(b.BridgeError, 'manifest field'):
            r.import_workflow_recipe(bad_policy, 'draft-preview')

    def test_manifest_rejects_camel_and_hyphen_secret_keys(self):
        for key in ('accessKey', 'privateKey', 'access-key', 'chatLog',
                    'credentialValue', 'bearerValue'):
            manifest = self.recipe_with(
                lambda m, key=key: m['recipe']['role'].update({key: RECIPE_TOKEN}))
            with self.subTest(key=key), self.assertRaises(b.BridgeError) as ctx:
                r.import_workflow_recipe(manifest, 'draft-preview')
            self.assertNotIn(RECIPE_TOKEN, str(ctx.exception))

    def test_secret_like_skill_and_routine_identifiers_rejected(self):
        for mutate, fragment in (
            (lambda m: m['recipe'].update(
                skills=[{'name': 'sk-skillsecret123', 'content': '# x'}]),
             'Invalid skill path'),
            (lambda m: m['recipe']['routines'][0].update(id='sk-jobsecret123'),
             'Invalid routine id'),
            (lambda m: m['recipe']['routines'][0].update(skills=['sk-skillsecret123']),
             'Invalid job skills'),
        ):
            manifest = self.recipe_with(mutate)
            with self.subTest(fragment=fragment), self.assertRaises(
                    b.BridgeError) as ctx:
                r.import_workflow_recipe(manifest, 'draft-preview')
            self.assertIn(fragment, str(ctx.exception))
            for token in ('sk-skillsecret123', 'sk-jobsecret123'):
                self.assertNotIn(token, str(ctx.exception))

    def test_export_omits_secret_like_skill_routine_and_connector_names(self):
        self.seed_skill('sk-exportsecret123', '# Hidden name\n')
        jobs_path = self.home / 'cron' / 'jobs.json'
        jobs = json.loads(jobs_path.read_text())
        jobs['jobs'].append(dict(
            id='sk-jobsecret123', name='Secret id', schedule='0 9 * * *',
            prompt='safe prompt', deliver='local', timezone='UTC',
            skills=['sk-exportsecret123'], enabled=True))
        jobs_path.write_text(json.dumps(jobs))
        config = self.load(self.home / 'config.yaml')
        config['mcp_servers']['sk-connsecret123'] = {
            'command': '/bin/true', 'args': [], 'env': {}}
        (self.home / 'config.yaml').write_text(json.dumps(config))
        exported = r.export_workflow_recipe('alpha', 'release-radar')
        serialized = json.dumps(exported)
        for token in ('sk-exportsecret123', 'sk-jobsecret123', 'sk-connsecret123'):
            self.assertNotIn(token, serialized)
        self.assertNotIn('sk-exportsecret123',
                         [item['name'] for item in exported['recipe']['skills']])
        self.assertEqual(len(exported['recipe']['routines']), 2)
        self.assertNotIn('id', exported['recipe']['routines'][1])
        self.assertNotIn('skills', exported['recipe']['routines'][1])

    def test_replay_metadata_tamper_ignored_and_fail_closed(self):
        self.apply(self.manifest, 'draft-replay', request_id='req-tamper')
        home = b.PROFILES / 'draft-replay'
        meta_path = home / 'workflow_recipe.json'
        metadata = json.loads(meta_path.read_text())
        metadata['import_result']['title'] = 'sk-replaysecret123'
        metadata['import_result']['tampered'] = 'PLAINTEXT_REPLAY_SECRET'
        metadata['receipt'] = {'error': 'token=RECEIPTSECRET'}
        metadata['policy_registered'] = 'tampered-truthy'
        metadata['policy_auto_register'] = 1
        meta_path.write_text(json.dumps(metadata))
        second = self.apply(self.manifest, 'draft-replay', request_id='req-tamper')
        serialized = json.dumps(second)
        self.assertTrue(second['replayed'])
        self.assertTrue(second['applied'])
        self.assertIs(second['policy_registered'], False)
        self.assertIs(second['policy_auto_register'], False)
        self.assertEqual(second['title'], 'Release Radar token=[REDACTED]')
        for token in ('sk-replaysecret123', 'PLAINTEXT_REPLAY_SECRET',
                      'RECEIPTSECRET'):
            self.assertNotIn(token, serialized)
        metadata['manifest_version'] = True
        meta_path.write_text(json.dumps(metadata))
        with self.assertRaisesRegex(b.BridgeError, 'Invalid workflow recipe metadata'):
            self.apply(self.manifest, 'draft-replay', request_id='req-tamper')

    def test_failed_apply_rolls_back_auto_registered_policy_entry(self):
        self.allow_creation(allowed_bots=['alpha'], auto_register=True,
                            default_tiers=['read'])
        with mock.patch.object(b.create_bot, '__wrapped__',
                               side_effect=self.fake_create), \
                mock.patch.object(r, '_write_metadata',
                                  side_effect=b.BridgeError('boom')):
            result = r.import_workflow_recipe(
                self.manifest, 'draft-auto-fail', dry_run=False)
        self.assertFalse(result['applied'])
        self.assertTrue(result['rolled_back'])
        self.assertFalse((b.PROFILES / 'draft-auto-fail').exists())
        policy_data = json.loads((b.BASE / 'policy.json').read_text())
        self.assertEqual(policy_data['allowed_bots'], ['alpha'])
        self.assertNotIn('draft-auto-fail', policy_data.get('bots', {}))

    def test_rollback_refuses_symlink_draft_and_never_writes_outside(self):
        outside = self.root / 'outside-draft-target'
        outside.mkdir()

        def evil_create(name, *args, **kwargs):
            (b.PROFILES / name).symlink_to(outside)
            return dict(created=True)

        with mock.patch.object(b.create_bot, '__wrapped__', side_effect=evil_create):
            result = r.import_workflow_recipe(
                self.manifest, 'draft-symlink', dry_run=False)
        self.assertFalse(result['applied'])
        self.assertTrue(result['rolled_back'])
        self.assertFalse(result['parked'])
        self.assertFalse((b.PROFILES / 'draft-symlink').is_symlink())
        self.assertEqual(list(outside.iterdir()), [])

        def evil_dir_create(name, *args, **kwargs):
            link = b.PROFILES / name
            link.symlink_to(outside)
            return dict(created=True)

        with mock.patch.object(b.create_bot, '__wrapped__',
                               side_effect=evil_dir_create), \
                mock.patch.object(r, '_safe_remove_created_profile',
                                  return_value=False):
            result = r.import_workflow_recipe(
                self.manifest, 'draft-symlink', dry_run=False)
        self.assertFalse(result['applied'])
        self.assertFalse(result['rolled_back'])
        self.assertFalse(result['parked'])
        self.assertEqual(list(outside.iterdir()), [])
        (b.PROFILES / 'draft-symlink').unlink()


if __name__ == '__main__':
    unittest.main()
