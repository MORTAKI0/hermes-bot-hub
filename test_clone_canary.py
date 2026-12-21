"""HBH-15 isolated canary clone acceptance using disposable fixtures only."""
import asyncio
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import threading
import unittest
from unittest import mock

from test_wave1 import Wave1Tests
import bridge as b
import clone_canary as cc
import wave1 as w


def snapshot_tree(root):
    entries = {}
    root = Path(root)
    if not root.exists():
        return entries
    for path in sorted(root.rglob('*')):
        relative = str(path.relative_to(root))
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode):
            entries[relative] = ('link', os.readlink(path))
        elif stat.S_ISDIR(info.st_mode):
            entries[relative] = ('dir', stat.S_IMODE(info.st_mode))
        elif stat.S_ISREG(info.st_mode):
            entries[relative] = ('file', stat.S_IMODE(info.st_mode), path.read_bytes())
        else:
            entries[relative] = ('other', stat.S_IMODE(info.st_mode))
    return entries


SOURCE_SECRETS = (
    'source-env-secret-111',
    'source-auth-secret-222',
    'source-state-secret-333',
    'source-session-secret-444',
    'source-job-secret-555',
    'source-destination-secret-666',
    'source-skill-secret-777',
    'source-memory-secret-888',
    'source-plugin-secret-999',
    'source-mcp-secret-bbb',
    'source-base-url-secret-aaa',
    'native-env-secret-ddd',
    'native-auth-secret-eee',
    'native-state-secret-fff',
    'native-session-secret-ggg',
    'native-mcp-secret-hhh',
    'native-base-url-secret-iii',
)


class CloneCanaryTests(Wave1Tests):
    def setUp(self):
        super().setUp()
        self.create_calls = []
        self.native_extra_jobs = True
        self.create_hook = None

    # ------------------------------------------------------------------ fixtures
    def native(self, code, payload=None, **kwargs):
        if code == b.CREATE_PROFILE_CODE:
            self.create_calls.append(dict(payload or {}))
            if self.create_hook is not None:
                result = self.create_hook(payload)
                if result is not None:
                    return result
            return self._native_create(payload)
        return super().native(code, payload, **kwargs)

    def _native_create(self, payload):
        name = payload['name']
        home = b.PROFILES / name
        if home.exists() or home.is_symlink() or b._tombstone(home).exists():
            return {'ok': False, 'error': f'Hermes profile already exists: {name}',
                    'duplicate': True}
        home.mkdir()
        (home / 'cron').mkdir()
        meta = {}
        if payload.get('title'):
            meta['ui_meta'] = {'hermes-bots': {'title': payload['title']}}
        if payload.get('description') is not None:
            meta['description'] = payload['description']
        (home / 'profile.yaml').write_text(json.dumps(meta))
        config = {
            'other': 42,
            'mcp_servers': {
                'native-server': {'command': 'native-cmd native-mcp-secret-hhh'}},
            'model': {
                'provider': 'native-provider', 'default': 'native-seed',
                'base_url': 'https://native.invalid?token=native-base-url-secret-iii'},
        }
        (home / 'config.yaml').write_text(json.dumps(config))
        (home / 'SOUL.md').write_text(payload.get('soul') or 'native placeholder soul')
        (home / '.env').write_text(
            'API_SERVER_KEY=sk-native-env-secret-ddd\n')
        (home / 'auth.json').write_text(
            json.dumps({'token': 'native-auth-secret-eee'}))
        (home / 'state.db').write_bytes(b'native-state-secret-fff')
        (home / 'sessions').mkdir()
        (home / 'sessions' / 'placeholder.json').write_text(
            '{"content":"native-session-secret-ggg"}')
        if self.native_extra_jobs:
            (home / 'cron' / 'jobs.json').write_text(json.dumps({'jobs': [dict(
                id='native-placeholder', name='Native placeholder',
                schedule='0 1 * * *', prompt='native placeholder routine',
                deliver='local', enabled=True, paused=False)]}))
        return {'ok': True}

    def seed_source(self, home=None, *, title='Alpha Source',
                    description='Source description', soul='Source soul',
                    config=None, with_jobs=True):
        home = home or self.home
        meta = {}
        if title is not None:
            meta['ui_meta'] = {'hermes-bots': {'title': title}}
        if description is not None:
            meta['description'] = description
        (home / 'profile.yaml').write_text(json.dumps(meta))
        cfg = config if config is not None else {
            'model': {
                'provider': 'old', 'default': 'm0',
                'base_url': 'https://old.invalid?token=source-base-url-secret-aaa'},
            'enabled_toolsets': ['web', 'terminal'],
            'platform_toolsets': {'api_server': ['web'], 'discord': ['web']},
            'disabled_toolsets': ['dangerous'],
            'agent': {'other': 1, 'disabled_toolsets': ['agent-danger']},
            'mcp_servers': {
                'source-server': {
                    'url': 'https://source.invalid?token=source-mcp-secret-bbb'}},
            'other': 42,
        }
        (home / 'config.yaml').write_text(json.dumps(cfg))
        (home / 'SOUL.md').write_text(soul)
        (home / '.env').write_text(
            'API_SERVER_KEY=sk-source-env-secret-111\n')
        (home / 'auth.json').write_text(
            json.dumps({'token': 'source-auth-secret-222'}))
        (home / 'state.db').write_bytes(b'SQLite format 3\x00source-state-secret-333')
        (home / 'sessions').mkdir(exist_ok=True)
        (home / 'sessions' / 'session.json').write_text(
            '{"message":"source-session-secret-444"}')
        for directory, filename, marker in (
            ('skills', 'skill.md', 'source-skill-secret-777'),
            ('memories', 'memory.md', 'source-memory-secret-888'),
            ('plugins', 'plugin.txt', 'source-plugin-secret-999'),
        ):
            folder = home / directory
            folder.mkdir(exist_ok=True)
            (folder / filename).write_text(marker)
        if with_jobs:
            (home / 'cron' / 'jobs.json').write_text(json.dumps({'jobs': [dict(
                id='source-job', name='Source routine', schedule='0 9 * * *',
                prompt='source-job-secret-555',
                deliver='discord:source-destination-secret-666',
                enabled=True, paused=False)]}))
        return home

    def policy(self, **kwargs):
        data = dict(
            allowed_bots=['alpha'],
            allowed_tiers=['read', 'operate', 'admin'],
            allowed_models=['old/*', 'new/*'],
        )
        data.update(kwargs)
        b.BASE.mkdir(exist_ok=True)
        os.chmod(b.BASE, 0o700)
        (b.BASE / 'policy.json').write_text(json.dumps(data))

    def clone_policy(self, **kwargs):
        creation = dict(
            enabled=True, allowed_patterns=['canary-*'], auto_register=True,
            default_tiers=['read', 'operate', 'admin'])
        if 'bot_creation' in kwargs:
            creation = kwargs.pop('bot_creation')
        data = dict(
            allowed_bots=['alpha'],
            allowed_tiers=['read', 'operate', 'admin'],
            allowed_models=['old/*', 'new/*'],
            bot_creation=creation,
        )
        data.update(kwargs)
        b.BASE.mkdir(exist_ok=True)
        os.chmod(b.BASE, 0o700)
        (b.BASE / 'policy.json').write_text(json.dumps(data))

    def audit_rows(self):
        path = b.BASE / 'audit.jsonl'
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]

    def assert_no_secrets(self, value, markers=SOURCE_SECRETS):
        text = value if isinstance(value, str) else json.dumps(value, sort_keys=True)
        for marker in markers:
            self.assertNotIn(marker, text)

    def store_rows(self):
        path = b.BASE / cc.STORE_NAME
        if not path.exists():
            return []
        db = sqlite3.connect(str(path))
        db.row_factory = sqlite3.Row
        try:
            return [dict(row) for row in db.execute(
                'SELECT * FROM canary_clones ORDER BY canary_id').fetchall()]
        finally:
            db.close()

    def apply_clone(self, canary_id='canary-one', **kwargs):
        kwargs.setdefault('dry_run', False)
        return b.clone_bot_to_canary('alpha', canary_id, **kwargs)

    # ------------------------------------------------------------------ preview
    def test_preview_default_writes_nothing_and_safe_contract(self):
        self.seed_source()
        source_before = snapshot_tree(self.home)
        root_before = snapshot_tree(self.root)
        self.assertFalse(b.BASE.exists())
        with mock.patch.object(b.create_bot, '__wrapped__',
                              side_effect=AssertionError('create called')) as create, \
                mock.patch.object(b, '_api',
                                  side_effect=AssertionError('api called')):
            result = b.clone_bot_to_canary('alpha', 'canary-one')
        create.assert_not_called()
        self.assertIs(result['applied'], False)
        self.assertIs(result['dry_run'], True)
        self.assertIs(result['read_only'], True)
        self.assertEqual(result['validation'], 'valid')
        self.assertIs(result['valid'], True)
        self.assertEqual(result['source_bot'], 'alpha')
        self.assertEqual(result['canary_id'], 'canary-one')
        self.assertEqual(result['source_revision'], w.profile_revision(self.home))
        self.assertEqual(result['selected_fields'], list(cc.APPROVED_FIELDS))
        self.assertEqual(result['excluded'], cc.EXCLUDED)
        self.assertTrue(all(value is False for value in result['excluded'].values()))
        self.assertEqual(result['clone_plan'], {
            'parked': True, 'all_routines_disabled': True, 'isolated': True})
        self.assertIs(result['will_auto_register'], False)
        self.assertEqual(result['model_calls'], 0)
        self.assertEqual(result['warnings'], [])
        self.assertNotIn('audit', result)
        preview = result['preview']
        self.assertEqual(preview['title'], 'Alpha Source')
        self.assertEqual(preview['description'], 'Source description')
        self.assertEqual(preview['soul']['chars'], len('Source soul'))
        self.assertEqual(
            preview['soul']['sha256'], hashlib.sha256(b'Source soul').hexdigest())
        self.assertEqual(preview['soul']['digest'], preview['soul']['sha256'])
        self.assertEqual(preview['soul']['preview'], 'Source soul')
        self.assertEqual(preview['model'], 'm0')
        self.assertEqual(preview['provider'], 'old')
        self.assertEqual(preview['toolsets']['enabled_toolsets'], ['web', 'terminal'])
        self.assertEqual(
            preview['toolsets']['platform_toolsets'],
            {'api_server': ['web'], 'discord': ['web']})
        self.assertEqual(preview['toolsets']['disabled_toolsets'], ['dangerous'])
        self.assertEqual(
            preview['toolsets']['agent_disabled_toolsets'], ['agent-danger'])
        self.assertNotIn('base_url', preview)
        self.assertNotIn('base_url', json.dumps(preview))
        self.assert_no_secrets(result)
        self.assertFalse((b.PROFILES / 'canary-one').exists())
        self.assertFalse(b.BASE.exists())
        self.assertEqual(self.create_calls, [])
        # Only read-only YAML parsing crossed the Hermes Python boundary.
        for call in self.native_mock.call_args_list:
            payload = call.args[1] if len(call.args) > 1 else call.kwargs.get('payload')
            self.assertEqual(set(payload), {'content'})
        self.assertEqual(snapshot_tree(self.home), source_before)
        self.assertEqual(snapshot_tree(self.root), root_before)

    def test_preview_fields_default_subset_and_rejected_names(self):
        self.seed_source()
        before = snapshot_tree(self.root)
        core = cc.clone_bot_to_canary
        default = core('alpha', 'canary-one')
        self.assertEqual(default['selected_fields'], list(cc.APPROVED_FIELDS))
        subset = core('alpha', 'canary-one', fields=['title', 'description'])
        self.assertEqual(subset['selected_fields'], ['title', 'description'])
        self.assertEqual(subset['preview']['title'], 'Alpha Source')
        self.assertEqual(subset['preview']['description'], 'Source description')
        self.assertIsNone(subset['preview']['soul'])
        self.assertIsNone(subset['preview']['model'])
        self.assertEqual(subset['preview']['provider'], '')
        self.assertEqual(subset['preview']['toolsets'], {
            'enabled_toolsets': [], 'platform_toolsets': {},
            'disabled_toolsets': [], 'agent_disabled_toolsets': []})
        for fields in (
                'title', ['title', 'title'], ['unknown'], [123], [],
                ['secrets'], ['.env'], ['auth.json'], ['state.db'],
                ['sessions'], ['jobs'], ['schedule'], ['destination'],
                ['mcp_servers'], ['credentials'], ['title', 'secrets']):
            with self.subTest(fields=fields):
                with self.assertRaises(b.BridgeError):
                    core('alpha', 'canary-one', fields=fields)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.PROFILES / 'canary-one').exists())
        self.assertFalse(b.BASE.exists())

    def test_preview_canary_id_source_and_title_validation(self):
        self.seed_source()
        (b.PROFILES / '.deleted').mkdir()
        (b.PROFILES / '.deleted' / 'canary-deleted').write_text('retired')
        (b.PROFILES / 'markerless').mkdir()
        before = snapshot_tree(self.root)
        core = cc.clone_bot_to_canary
        for canary_id in ('', '../escape', 'a' * 65,
                          'default', 'hermes', 'test', 'tmp', 'root', 'sudo',
                          'alpha', ' beta '):
            with self.subTest(canary_id=canary_id):
                with self.assertRaises(b.BridgeError):
                    core('alpha', canary_id)
        self.assertEqual(
            core('alpha', ' Canary-One ')['canary_id'], 'canary-one')
        with self.assertRaises(b.BridgeError):
            core('alpha', 123)
        with self.assertRaises(b.BridgeError):
            core('alpha', 'canary-deleted')
        self.assertFalse((b.PROFILES / 'canary-deleted').exists())

        for bot in ('missing-bot', '../bad', 'default', 'markerless', 123):
            with self.subTest(bot=bot):
                with self.assertRaises(b.BridgeError):
                    core(bot, 'canary-one')

        self.assertEqual(core('alpha', 'canary-one', title='  New Title  ')['preview']['title'],
                         'New Title')
        self.assertEqual(core('alpha', 'canary-one', title='   ')['preview']['title'],
                         'Alpha Source')
        for title in ('t' * 65, 123, ['title']):
            with self.subTest(title=title):
                with self.assertRaises(b.BridgeError):
                    core('alpha', 'canary-one', title=title)
        for dry_run in (1, 0, 'true', 'false', None, []):
            with self.subTest(dry_run=dry_run):
                with self.assertRaisesRegex(b.BridgeError, 'dry_run must be a boolean'):
                    core('alpha', 'canary-one', dry_run=dry_run)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse(b.BASE.exists())

    def test_preview_redacts_secret_fields_bounds_soul_and_sanitizes_toolsets(self):
        soul = ('SOULSTART Bearer soul-bearer-secret sk-soulsk-secret '
                'password=soul-pass-secret ') + ('s' * 900)
        config = {
            'model': {
                'provider': 'old', 'default': 'm0',
                'base_url': 'https://user:url-pass-secret@old.invalid/path?token=url-token-secret'},
            'enabled_toolsets': [
                'web', 'web', 'sk-ts-secret', 'bad item token=ts-secret',
                'x' * 200],
            'platform_toolsets': {
                'api_server': ['web', 'bad token=platform-secret'],
                'not-a-platform': ['web'],
            },
            'disabled_toolsets': ['danger', 'danger'],
            'agent': {'disabled_toolsets': ['agent-disabled']},
        }
        self.seed_source(
            title='Alpha Bearer title-secret',
            description='Desc token=desc-secret sk-desc-secret',
            soul=soul, config=config)
        result = cc.clone_bot_to_canary('alpha', 'canary-one')
        preview = result['preview']
        dump = json.dumps(result)
        for secret in (
                'title-secret', 'soul-bearer-secret', 'soulsk-secret',
                'soul-pass-secret', 'url-pass-secret', 'url-token-secret',
                'ts-secret', 'platform-secret', 'desc-secret', 'desc-tok') + SOURCE_SECRETS:
            # Tokenized redaction removes the sensitive value; avoid asserting on
            # ordinary words such as 'desc' in non-secret fields.
            if secret == 'desc-tok':
                continue
            self.assertNotIn(secret, dump)
        self.assertIn('[REDACTED]', preview['title'])
        self.assertIn('[REDACTED]', preview['description'])
        self.assertEqual(preview['soul']['chars'], len(soul))
        self.assertLessEqual(len(preview['soul']['preview']), cc.MAX_PREVIEW_CHARS)
        self.assertIn('[REDACTED]', preview['soul']['preview'])
        self.assertEqual(
            preview['soul']['digest'], hashlib.sha256(soul.encode()).hexdigest())
        self.assertNotIn('base_url', json.dumps(preview))
        self.assertNotIn('https://old.invalid', dump)
        self.assertEqual(preview['toolsets']['enabled_toolsets'], ['web'])
        self.assertEqual(
            preview['toolsets']['platform_toolsets'], {'api_server': ['web']})
        self.assertEqual(preview['toolsets']['disabled_toolsets'], ['danger'])
        self.assertEqual(
            preview['toolsets']['agent_disabled_toolsets'], ['agent-disabled'])
        self.assertTrue(any('enabled_toolsets' in note for note in result['warnings']))
        self.assertTrue(any('platform_toolsets' in note for note in result['warnings']))
        self.assertEqual(result['model_calls'], 0)
        self.assertFalse(b.BASE.exists())
        self.assertFalse((b.PROFILES / 'canary-one').exists())

        # Malformed toolset shapes and source config fail closed without writes.
        for bad_config in (
                {'enabled_toolsets': 'web'},
                {'platform_toolsets': ['web']},
                {'disabled_toolsets': {'a': 1}},
                {'model': {'provider': 'old', 'default': 'm0'},
                 'platform_toolsets': {'api_server': 'web'}}):
            self.seed_source(config=bad_config)
            before = snapshot_tree(self.root)
            with self.subTest(bad_config=bad_config):
                with self.assertRaises(b.BridgeError):
                    cc.clone_bot_to_canary('alpha', 'canary-one')
            self.assertEqual(snapshot_tree(self.root), before)
        (self.home / 'config.yaml').write_text('[]')
        with self.assertRaisesRegex(b.BridgeError, 'Cannot read source profile configuration'):
            cc.clone_bot_to_canary('alpha', 'canary-one')

    def test_preview_policy_tiers_creation_scope_and_model_fail_closed(self):
        self.seed_source()
        core = cc.clone_bot_to_canary
        self.clone_policy()
        before = snapshot_tree(self.root)
        preview = core('alpha', 'canary-one')
        self.assertIs(preview['applied'], False)
        self.assertIs(preview['will_auto_register'], True)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        # Source admin tier is required even when global admin exists.
        self.policy(allowed_tiers=['admin'], bots={'alpha': {'allowed_tiers': ['read', 'operate']}},
                    bot_creation=dict(enabled=True, allowed_patterns=['canary-*'], auto_register=True))
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: admin') as raised:
            core('alpha', 'canary-one')
        self.assert_no_secrets(str(raised.exception))
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.PROFILES / 'canary-one').exists())
        self.assertEqual(self.create_calls, [])

        # Bot creation requires global admin, enabled config and matching pattern.
        for creation, extra in (
                (dict(enabled=False, allowed_patterns=['canary-*']),
                 dict(allowed_tiers=['read', 'operate', 'admin'])),
                (dict(enabled=True, allowed_patterns=['other-*']),
                 dict(allowed_tiers=['read', 'operate', 'admin'])),
                (dict(enabled=True),
                 dict(allowed_tiers=['read', 'operate', 'admin'])),
                (dict(enabled=True, allowed_patterns=['canary-*']),
                 dict(allowed_tiers=['read', 'operate'])),
                ('malformed',
                 dict(allowed_tiers=['read', 'operate', 'admin']))):
            self.policy(bot_creation=creation, **extra)
            before = snapshot_tree(self.root)
            with self.subTest(creation=creation), self.assertRaises(b.BridgeError) as raised:
                core('alpha', 'canary-one')
            self.assert_no_secrets(str(raised.exception))
            self.assertEqual(snapshot_tree(self.root), before)
            self.assertFalse((b.PROFILES / 'canary-one').exists())
            self.assertEqual(self.create_calls, [])
            self.assertFalse((b.BASE / 'audit.jsonl').exists())

        # Model policy is evaluated for the target canary, not the source.
        self.policy(
            allowed_bots=['alpha'], allowed_tiers=['read', 'operate', 'admin'],
            allowed_models={'alpha': ['old/*'], 'canary-one': []},
            bot_creation=dict(enabled=True, allowed_patterns=['canary-*'],
                              auto_register=True))
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies this provider/model') as raised:
            core('alpha', 'canary-one')
        self.assert_no_secrets(str(raised.exception))
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.PROFILES / 'canary-one').exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

        # Invalid policy fails closed without writes on core calls.
        (b.BASE / 'policy.json').write_text('{}')
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(b.BridgeError, 'Invalid policy file; access denied'):
            core('alpha', 'canary-one')
        with self.assertRaisesRegex(b.BridgeError, 'Invalid policy file; access denied'):
            b.get_bot_canary_clone('alpha', 'canary-one')
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertEqual(self.create_calls, [])
        self.assertFalse((b.PROFILES / 'canary-one').exists())

    def test_preview_host_allowed_patterns_succeeds_and_invalid_id_denied(self):
        self.seed_source()
        host_patterns = ['ega-*', 't3-*', 'mail-*', 'release-*']
        self.clone_policy(bot_creation=dict(
            enabled=True,
            allowed_patterns=host_patterns,
            auto_register=False,
            default_tiers=['read', 'operate', 'admin'],
        ))
        before = snapshot_tree(self.root)
        for canary_id in (
            'ega-retest-canary-20261219',
            'release-retest-canary-20261219',
            't3-retest-canary-20261219',
            'mail-retest-canary-20261219',
        ):
            with self.subTest(canary_id=canary_id):
                result = b.clone_bot_to_canary(
                    'alpha', canary_id, dry_run=True)
                self.assertIs(result['applied'], False)
                self.assertIs(result['dry_run'], True)
                self.assertIs(result['read_only'], True)
                self.assertEqual(result['canary_id'], canary_id)
                self.assertEqual(result['source_bot'], 'alpha')
                self.assertEqual(result['validation'], 'valid')
                self.assertTrue(result['valid'])
                self.assertEqual(result['preview']['title'], 'Alpha Source')
                self.assertFalse((b.PROFILES / canary_id).exists())
        self.assertEqual(before, snapshot_tree(self.root))
        self.assertEqual(self.create_calls, [])

        # Disallowed IDs are denied without creating profiles, manifests,
        # audits or any other filesystem changes on the core dry-run path.
        for invalid in (
            'retest-canary-20261219',
            'canary-20261219',
            'draft-retest-20261219',
        ):
            with self.subTest(invalid=invalid):
                before_invalid = snapshot_tree(self.root)
                with self.assertRaisesRegex(
                        b.BridgeError, 'allowed_patterns') as raised:
                    cc.clone_bot_to_canary('alpha', invalid)
                self.assert_no_secrets(str(raised.exception))
                self.assertEqual(before_invalid, snapshot_tree(self.root))
                self.assertFalse((b.PROFILES / invalid).exists())
                self.assertFalse((b.BASE / cc.STORE_NAME).exists())
        self.assertEqual(
            sorted(p.name for p in b.PROFILES.iterdir() if p.name != '.deleted'),
            ['alpha', 'beta'])

        # The governed public preview denies the same invalid ID before the
        # core preview runs and never creates the profile.
        with self.assertRaisesRegex(b.BridgeError, 'allowed_patterns'):
            b.clone_bot_to_canary('alpha', 'retest-canary-public')
        self.assertFalse((b.PROFILES / 'retest-canary-public').exists())
        self.assertEqual(self.create_calls, [])
        self.assert_no_secrets(json.dumps(self.audit_rows()))

    def test_governed_wrapper_denials_clear_and_only_redacted_error_audit(self):
        self.seed_source()
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read', 'operate'],
                    bot_creation=dict(enabled=True, allowed_patterns=['canary-*'],
                                      auto_register=True))
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: admin') as raised:
            b.clone_bot_to_canary('alpha', 'canary-one',
                                  title='title Bearer wrapper-title-secret')
        self.assertNotIn('wrapper-title-secret', str(raised.exception))
        self.assertFalse((b.PROFILES / 'canary-one').exists())
        self.assertEqual(self.create_calls, [])
        rows = self.audit_rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['action'], 'clone_bot_to_canary')
        self.assertEqual(rows[0]['tier'], 'admin')
        self.assertEqual(rows[0]['outcome'], 'error')
        self.assertNotIn('wrapper-title-secret', json.dumps(rows[0]))

        # Denied read calls write no audit at all.
        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'])
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: read'):
            b.get_bot_canary_clone('alpha', 'canary-one')
        self.assertEqual(snapshot_tree(self.root), before)

        # Unknown bot and existing beta produce the same non-disclosing denial.
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'],
                    allowed_models={'alpha': ['old/m0'], 'canary-one': ['old/m0']})
        errors = []
        for bot in ('beta', 'does-not-exist'):
            with self.assertRaises(b.BridgeError) as raised:
                b.get_bot_canary_clone(bot, 'canary-one')
            errors.append(str(raised.exception))
        self.assertEqual(set(errors), {'Policy denies access to this bot'})
        self.assert_no_secrets(errors)

    # ------------------------------------------------------------------ apply
    def test_apply_creates_isolated_parked_clone_and_preserves_source(self):
        self.seed_source(soul='Source soul secret=soul-secret-zzz')
        source_tree = snapshot_tree(self.home)
        source_rev = w.profile_revision(self.home)
        result = self.apply_clone()
        clone_home = b.PROFILES / 'canary-one'
        self.assertTrue(clone_home.is_dir())
        self.assertFalse(clone_home.is_symlink())
        self.assertTrue(result['applied'])
        self.assertIs(result['dry_run'], False)
        self.assertEqual(result['source_bot'], 'alpha')
        self.assertEqual(result['canary_id'], 'canary-one')
        self.assertEqual(result['selected_fields'], list(cc.APPROVED_FIELDS))
        self.assertEqual(result['source_revision'], source_rev)
        self.assertTrue(result['source_unchanged'])
        clone_rev = w.profile_revision(clone_home)
        self.assertEqual(result['clone_revision'], clone_rev)
        self.assertTrue(result['isolated'])
        self.assertTrue(result['parked'])
        self.assertEqual(result['jobs'], {'total': 1, 'enabled': 0, 'disabled': 1})
        self.assertEqual(result['jobs_disabled_count'], 1)
        for key in ('credentials_copied', 'secrets_copied', 'sessions_copied',
                    'jobs_copied', 'destinations_copied', 'schedules_copied',
                    'mcp_servers_copied', 'base_url_copied'):
            self.assertIs(result[key], False, key)
        self.assertIs(result['policy_registered'], False)
        self.assertIs(result['will_auto_register'], False)
        self.assertEqual(result['audit'], {
            'action': 'clone_bot_to_canary',
            'outcome': 'success',
            'revision': clone_rev,
            'before_hash': source_rev,
            'after_hash': clone_rev,
        })
        self.assertEqual(result['manifest']['canary_id'], 'canary-one')
        self.assertEqual(result['manifest']['source_bot'], 'alpha')
        self.assertEqual(result['manifest']['selected_fields'], list(cc.APPROVED_FIELDS))
        self.assertEqual(result['manifest']['source_revision'], source_rev)
        self.assertEqual(result['manifest']['clone_revision'], clone_rev)
        self.assertEqual(result['manifest_revision'], 1)
        self.assertNotIn('soul', result['manifest'])
        self.assert_no_secrets(result)

        marker = clone_home / 'gateway.parked'
        self.assertTrue(marker.is_file())
        self.assertEqual(stat.S_IMODE(marker.lstat().st_mode), 0o600)
        for forbidden in ('.env', 'auth.json', 'state.db', 'state.db-wal',
                          'state.db-shm', 'hermes_state.db', 'sessions',
                          'skills', 'memories', 'plugins'):
            self.assertFalse((clone_home / forbidden).exists()
                             or (clone_home / forbidden).is_symlink(), forbidden)
        clone_jobs = json.loads((clone_home / 'cron' / 'jobs.json').read_text())['jobs']
        self.assertEqual(len(clone_jobs), 1)
        self.assertTrue(all(job['enabled'] is False and job['paused'] is True
                            for job in clone_jobs))
        self.assertEqual([j['id'] for j in clone_jobs], ['native-placeholder'])
        clone_config = self.load(clone_home / 'config.yaml')
        self.assertEqual(clone_config['model'], {
            'provider': 'old', 'default': 'm0'})
        self.assertNotIn('base_url', clone_config['model'])
        self.assertEqual(clone_config['enabled_toolsets'], ['web', 'terminal'])
        self.assertEqual(clone_config['platform_toolsets'], {
            'api_server': ['web'], 'discord': ['web']})
        self.assertEqual(clone_config['disabled_toolsets'], ['dangerous'])
        self.assertEqual(clone_config['agent']['disabled_toolsets'], ['agent-danger'])
        self.assertNotIn('mcp_servers', clone_config)
        self.assertNotIn('mcp', clone_config)
        clone_meta = self.load(clone_home / 'profile.yaml')
        self.assertEqual(clone_meta['description'], 'Source description')
        self.assertEqual(
            clone_meta['ui_meta']['hermes-bots']['title'], 'Alpha Source')
        self.assertEqual(
            (clone_home / 'SOUL.md').read_text(), 'Source soul secret=soul-secret-zzz')
        clone_dump = snapshot_tree(clone_home)
        for marker_value in SOURCE_SECRETS:
            self.assertNotIn(marker_value, json.dumps(
                {k: (v[2].decode('utf-8', 'replace') if v[0] == 'file' else str(v))
                 for k, v in clone_dump.items()}))
        self.assertNotIn('soul-secret-zzz', json.dumps(result))

        self.assertEqual(snapshot_tree(self.home), source_tree)
        self.assertEqual(w.profile_revision(self.home), source_rev)

        base_mode = stat.S_IMODE(b.BASE.lstat().st_mode)
        self.assertEqual(base_mode & 0o022, 0)
        store = b.BASE / cc.STORE_NAME
        self.assertTrue(store.is_file())
        self.assertEqual(stat.S_IMODE(store.lstat().st_mode), 0o600)
        rows = self.store_rows()
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row['canary_id'], 'canary-one')
        self.assertEqual(row['source_bot'], 'alpha')
        self.assertEqual(json.loads(row['selected_fields']), list(cc.APPROVED_FIELDS))
        self.assertRegex(row['toolsets_digest'], r'^[0-9a-f]{64}$')
        self.assertEqual(row['source_revision'], source_rev)
        self.assertEqual(row['clone_revision'], clone_rev)
        self.assertEqual(row['revision'], 1)
        self.assertNotIn('soul-secret-zzz', store.read_bytes().decode('utf-8', 'replace'))

        audit_path = b.BASE / 'audit.jsonl'
        self.assertEqual(stat.S_IMODE(audit_path.lstat().st_mode), 0o600)
        rows = self.audit_rows()
        self.assertEqual(len(rows), 1)
        receipt = rows[0]
        self.assertEqual(receipt['action'], 'clone_bot_to_canary')
        self.assertEqual(receipt['tier'], 'admin')
        self.assertEqual(receipt['bot'], 'canary-one')
        self.assertEqual(receipt['outcome'], 'success')
        self.assertEqual(receipt['revision'], clone_rev)
        self.assertEqual(receipt['before_hash'], source_rev)
        self.assertEqual(receipt['after_hash'], clone_rev)
        self.assertEqual(receipt['error'], '')
        audit_text = audit_path.read_text()
        self.assert_no_secrets(audit_text)
        self.assertNotIn('soul-secret-zzz', audit_text)

    def test_apply_subset_fields_copy_only_selected(self):
        self.seed_source()
        result = self.apply_clone('canary-title', fields=['title'])
        self.assertTrue(result['applied'])
        self.assertEqual(result['selected_fields'], ['title'])
        home = b.PROFILES / 'canary-title'
        title, description, soul, model = b._profile_fields(home)
        self.assertEqual(title, 'Alpha Source')
        self.assertIsNone(description)
        self.assertIsNone(soul)
        self.assertFalse((home / 'SOUL.md').exists())
        self.assertIsNone(model)
        config = self.load(home / 'config.yaml')
        for key in ('enabled_toolsets', 'platform_toolsets', 'disabled_toolsets',
                    'mcp_servers', 'mcp'):
            self.assertNotIn(key, config)
        self.assertNotIn('disabled_toolsets', config.get('agent', {}))
        self.assertEqual(config['other'], 42)
        for forbidden in ('.env', 'auth.json', 'state.db', 'sessions'):
            self.assertFalse((home / forbidden).exists())
        self.assertEqual(
            json.loads(self.store_rows()[0]['selected_fields']), ['title'])

        result = self.apply_clone('canary-route', fields=['model', 'provider'])
        self.assertTrue(result['applied'])
        home = b.PROFILES / 'canary-route'
        title, description, soul, model = b._profile_fields(home)
        self.assertIsNone(title)
        self.assertIsNone(description)
        self.assertIsNone(soul)
        self.assertEqual(model, 'm0')
        config = self.load(home / 'config.yaml')
        self.assertEqual(config['model'], {'provider': 'old', 'default': 'm0'})
        self.assertNotIn('base_url', config['model'])
        self.assertFalse((home / '.env').exists())

        result = self.apply_clone(
            'canary-desc', fields=['description', 'soul'], title='Override')
        self.assertTrue(result['applied'])
        home = b.PROFILES / 'canary-desc'
        title, description, soul, model = b._profile_fields(home)
        self.assertEqual(title, 'Override')
        self.assertEqual(description, 'Source description')
        self.assertEqual(soul, 'Source soul')
        self.assertIsNone(model)
        config = self.load(home / 'config.yaml')
        self.assertNotIn('model', config)
        self.assertFalse((home / '.env').exists())

        result = self.apply_clone('canary-model-only', fields=['model'])
        self.assertTrue(result['applied'])
        home = b.PROFILES / 'canary-model-only'
        config = self.load(home / 'config.yaml')
        self.assertEqual(config['model'], 'm0')
        self.assertNotIn('base_url', json.dumps(config))
        self.assertTrue(any('Provider was not selected' in note
                            for note in result['warnings']))
        self.assertFalse((home / 'SOUL.md').exists())

    def test_apply_policy_registration_policy_checks_and_audit(self):
        self.seed_source()
        self.clone_policy(allowed_models=['old/*'])
        source_before = snapshot_tree(self.home)
        result = self.apply_clone()
        self.assertTrue(result['applied'])
        self.assertIs(result['policy_registered'], True)
        self.assertIs(result['will_auto_register'], True)
        data = json.loads((b.BASE / 'policy.json').read_text())
        self.assertIn('canary-one', data['allowed_bots'])
        self.assertEqual(data['bots']['canary-one']['allowed_tiers'],
                         ['read', 'operate', 'admin'])
        self.assertEqual(stat.S_IMODE((b.BASE / 'policy.json').stat().st_mode), 0o600)
        rows = self.audit_rows()
        actions = [r['action'] for r in rows]
        self.assertIn('clone_bot_to_canary', actions)
        self.assertIn('register_bot_in_policy', actions)
        self.assertEqual([r for r in rows if r['action'] == 'clone_bot_to_canary'][0]
                         ['outcome'], 'success')
        self.assertEqual(snapshot_tree(self.home), source_before)
        self.assertEqual(self.load(b.PROFILES / 'canary-one' / 'config.yaml')['model'],
                         {'provider': 'old', 'default': 'm0'})

        # Apply denied by source admin policy only leaves a redacted error audit.
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read', 'operate'],
                    bot_creation=dict(enabled=True, allowed_patterns=['canary-*']))
        before_profiles = snapshot_tree(b.PROFILES)
        cwd_before = (b.BASE / 'audit.jsonl').read_text()
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: admin'):
            self.apply_clone('canary-denied')
        self.assertFalse((b.PROFILES / 'canary-denied').exists())
        self.assertEqual(snapshot_tree(b.PROFILES), before_profiles)
        new_rows = self.audit_rows()
        self.assertEqual(new_rows[-1]['action'], 'clone_bot_to_canary')
        self.assertEqual(new_rows[-1]['outcome'], 'error')
        self.assertEqual(new_rows[-1]['tier'], 'admin')
        self.assertTrue((b.BASE / 'audit.jsonl').read_text().startswith(cwd_before))

        # Registration fallback is called when create_bot response omits the flag.
        self.clone_policy()
        def fake_create(name, title, description, soul):
            home = b.PROFILES / name
            home.mkdir()
            (home / 'cron').mkdir()
            (home / 'profile.yaml').write_text(json.dumps({}))
            (home / 'config.yaml').write_text(json.dumps({'other': 42}))
            (home / 'SOUL.md').write_text('x')
            return {'created': True}
        with mock.patch.object(b.create_bot, '__wrapped__', side_effect=fake_create), \
                mock.patch.object(w, 'register_bot_in_policy', return_value=True) as register:
            result = self.apply_clone('canary-fallback')
        self.assertTrue(result['applied'])
        self.assertIs(result['policy_registered'], True)
        register.assert_called_once_with('canary-fallback')

        # Registration failure yields a parked partial failure and no manifest row.
        def failing_register(*args, **kwargs):
            raise b.BridgeError('registration failed sk-register-secret')
        with mock.patch.object(b.create_bot, '__wrapped__', side_effect=fake_create), \
                mock.patch.object(w, 'register_bot_in_policy', side_effect=failing_register):
            result = self.apply_clone('canary-regfail')
        self.assertFalse(result['applied'])
        self.assertEqual(result['code'], 'clone_partial_failure')
        self.assertTrue(result['clone_parked'])
        self.assertTrue((b.PROFILES / 'canary-regfail' / 'gateway.parked').is_file())
        self.assertNotIn('canary-regfail',
                         [row['canary_id'] for row in self.store_rows()])
        self.assertNotIn('sk-register-secret', json.dumps(result))

    def test_apply_rechecks_policy_and_source_revision_before_create(self):
        self.seed_source()
        self.clone_policy()
        ctx = cc._collect('alpha', 'canary-one', None, '')
        # Policy revocation after preview/collect is rejected in _apply.
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'],
                    bot_creation=dict(enabled=True, allowed_patterns=['canary-*']))
        before = snapshot_tree(self.root)
        with self.assertRaises(b.BridgeError):
            cc._apply(ctx)
        self.assertFalse((b.PROFILES / 'canary-one').exists())
        self.assertEqual(self.create_calls, [])
        self.assertEqual(snapshot_tree(self.root), before)

        # Source change after collect returns revision_conflict without creation.
        self.clone_policy()
        ctx = cc._collect('alpha', 'canary-one', None, '')
        (self.home / 'SOUL.md').write_text('Changed after preview')
        before_source = snapshot_tree(self.home)
        result = cc._apply(ctx)
        self.assertFalse(result['applied'])
        self.assertEqual(result['code'], 'revision_conflict')
        self.assertIn('changed', result['error'].lower())
        self.assertEqual(result['source_revision'], w.profile_revision(self.home))
        self.assertEqual(result['source_bot'], 'alpha')
        self.assertEqual(result['canary_id'], 'canary-one')
        self.assertFalse((b.PROFILES / 'canary-one').exists())
        self.assertEqual(self.create_calls, [])
        self.assertFalse((b.BASE / cc.STORE_NAME).exists())
        self.assertEqual(snapshot_tree(self.home), before_source)

        # Source change during native creation produces parked partial failure.
        self.seed_source()
        self.clone_policy()
        def change_during_create(payload):
            result = self._native_create(payload)
            (self.home / 'SOUL.md').write_text('Changed during create')
            return result
        self.create_hook = change_during_create
        result = self.apply_clone('canary-race-source')
        self.assertFalse(result['applied'])
        self.assertEqual(result['code'], 'clone_partial_failure')
        self.assertTrue(result['clone_parked'])
        self.assertTrue(
            (b.PROFILES / 'canary-race-source' / 'gateway.parked').is_file())
        self.assertFalse(result['source_unchanged'])
        self.assertNotIn(
            'canary-race-source',
            [row['canary_id'] for row in self.store_rows()])
        self.assertEqual(
            [r for r in self.audit_rows()
             if r['action'] == 'clone_bot_to_canary'
             and r['bot'] == 'canary-race-source'
             and r['outcome'] == 'success'], [])

    def test_apply_create_failure_is_safe_and_leaves_no_manifest_or_success_audit(self):
        self.seed_source()
        source_before = snapshot_tree(self.home)
        with mock.patch.object(
                b.create_bot, '__wrapped__',
                side_effect=RuntimeError('failed with sk-create-secret')):
            with self.assertRaises(b.BridgeError) as raised:
                self.apply_clone('canary-fail')
        self.assertEqual(str(raised.exception), 'Hermes profile creation failed')
        self.assertNotIn('sk-create-secret', str(raised.exception))
        self.assertFalse((b.PROFILES / 'canary-fail').exists())
        self.assertFalse((b.BASE / cc.STORE_NAME).exists())
        rows = self.audit_rows()
        self.assertTrue(all(r['outcome'] != 'success' for r in rows))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['action'], 'clone_bot_to_canary')
        self.assertEqual(rows[0]['outcome'], 'error')
        self.assertNotIn('sk-create-secret', json.dumps(rows))
        self.assertEqual(snapshot_tree(self.home), source_before)

        # A failure after the directory exists parks the partial clone safely.
        def create_then_fail(name, title, description, soul):
            home = b.PROFILES / name
            home.mkdir()
            (home / 'profile.yaml').write_text(json.dumps({}))
            (home / 'config.yaml').write_text(json.dumps({'other': 42}))
            (home / 'SOUL.md').write_text('partial')
            (home / 'cron').mkdir()
            (home / 'cron' / 'jobs.json').write_text(json.dumps({'jobs': [dict(
                id='partial-job', enabled=True, paused=False)]}))
            raise RuntimeError('partial secret sk-partial-create-secret')
        with mock.patch.object(b.create_bot, '__wrapped__', side_effect=create_then_fail):
            result = self.apply_clone('canary-partial')
        self.assertFalse(result['applied'])
        self.assertEqual(result['code'], 'clone_partial_failure')
        self.assertTrue(result['clone_parked'])
        self.assertTrue(result['parked'])
        self.assertNotIn('sk-partial-create-secret', json.dumps(result))
        home = b.PROFILES / 'canary-partial'
        self.assertTrue((home / 'gateway.parked').is_file())
        jobs = json.loads((home / 'cron' / 'jobs.json').read_text())['jobs']
        self.assertTrue(all(j['enabled'] is False and j['paused'] is True for j in jobs))
        self.assertNotIn('canary-partial',
                         [row['canary_id'] for row in self.store_rows()])
        self.assertEqual(
            [r for r in self.audit_rows()
             if r['action'] == 'clone_bot_to_canary'
             and r['bot'] == 'canary-partial'
             and r['outcome'] == 'success'], [])
        self.assertEqual(snapshot_tree(self.home), source_before)

    def test_apply_post_create_failure_parks_clone_and_cleans_manifest(self):
        self.seed_source()
        source_before = snapshot_tree(self.home)
        with mock.patch.object(cc, '_apply_config',
                               side_effect=RuntimeError('config failed sk-post-secret')):
            result = self.apply_clone('canary-postfail')
        self.assertFalse(result['applied'])
        self.assertEqual(result['code'], 'clone_partial_failure')
        self.assertTrue(result['clone_parked'])
        self.assertTrue(result['parked'])
        self.assertTrue(result['source_unchanged'])
        self.assertNotIn('sk-post-secret', json.dumps(result))
        home = b.PROFILES / 'canary-postfail'
        self.assertTrue((home / 'gateway.parked').is_file())
        self.assertFalse((home / '.env').exists())
        self.assertFalse((home / 'auth.json').exists())
        self.assertFalse((home / 'state.db').exists())
        self.assertFalse((home / 'sessions').exists())
        jobs = json.loads((home / 'cron' / 'jobs.json').read_text())['jobs']
        self.assertTrue(all(j['enabled'] is False and j['paused'] is True for j in jobs))
        self.assertNotIn('canary-postfail',
                         [row['canary_id'] for row in self.store_rows()])
        self.assertEqual(
            [r for r in self.audit_rows()
             if r['action'] == 'clone_bot_to_canary'
             and r['bot'] == 'canary-postfail'
             and r['outcome'] == 'success'], [])
        self.assertEqual(snapshot_tree(self.home), source_before)

        # Audit failure after manifest write removes the manifest row and parks.
        audit_path = b.BASE / 'audit.jsonl'
        audit_before = audit_path.read_bytes() if audit_path.exists() else None
        with mock.patch.object(w, 'record_audit',
                               side_effect=RuntimeError('audit secret sk-audit-secret')):
            result = self.apply_clone('canary-auditfail')
        self.assertFalse(result['applied'])
        self.assertEqual(result['code'], 'clone_partial_failure')
        self.assertTrue(result['clone_parked'])
        self.assertIsNone(result['audit'])
        self.assertNotIn('sk-audit-secret', json.dumps(result))
        self.assertTrue((b.PROFILES / 'canary-auditfail' / 'gateway.parked').is_file())
        self.assertNotIn('canary-auditfail',
                         [row['canary_id'] for row in self.store_rows()])
        self.assertEqual(audit_path.read_bytes() if audit_path.exists() else None,
                         audit_before)
        self.assertEqual(snapshot_tree(self.home), source_before)

    def test_apply_existing_profile_tombstone_no_overwrite_and_concurrent_target_safe(self):
        self.seed_source()
        beta_before = snapshot_tree(b.PROFILES / 'beta')
        with self.assertRaisesRegex(b.BridgeError, 'already exists'):
            cc.clone_bot_to_canary('alpha', 'beta', dry_run=False)
        self.assertEqual(snapshot_tree(b.PROFILES / 'beta'), beta_before)
        self.assertEqual(self.create_calls, [])

        (b.PROFILES / '.deleted').mkdir()
        (b.PROFILES / '.deleted' / 'canary-gone').write_text('gone')
        with self.assertRaisesRegex(b.BridgeError, 'profile was deleted'):
            cc.clone_bot_to_canary('alpha', 'canary-gone', dry_run=False)
        self.assertFalse((b.PROFILES / 'canary-gone').exists())
        self.assertEqual(self.create_calls, [])

        source_before = snapshot_tree(self.home)
        barrier = threading.Barrier(2)
        outcomes = []
        errors = []
        lock = threading.Lock()

        def worker():
            barrier.wait()
            try:
                result = b.clone_bot_to_canary('alpha', 'canary-race', dry_run=False)
            except Exception as exc:
                with lock:
                    errors.append(exc)
            else:
                with lock:
                    outcomes.append(result)

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(len(outcomes), 1)
        self.assertEqual(len(errors), 1)
        self.assertTrue(outcomes[0]['applied'])
        self.assertIsInstance(errors[0], b.BridgeError)
        self.assertEqual(len(self.create_calls), 1)
        home = b.PROFILES / 'canary-race'
        self.assertTrue((home / 'gateway.parked').is_file())
        self.assertFalse((home / '.env').exists())
        rows = [row for row in self.store_rows() if row['canary_id'] == 'canary-race']
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['revision'], 1)
        self.assertEqual(snapshot_tree(self.home), source_before)
        self.assertEqual(
            len([r for r in self.audit_rows()
                 if r['action'] == 'clone_bot_to_canary'
                 and r['bot'] == 'canary-race'
                 and r['outcome'] == 'success']), 1)

    # ------------------------------------------------------------------ get clone
    def test_get_clone_after_apply_safe_summary_and_readonly(self):
        soul = 'Inspect soul Bearer get-soul-secret sk-get-soul'
        self.seed_source(
            title='Get Bearer get-title-secret',
            description='Desc token=get-desc-secret',
            soul=soul)
        applied = self.apply_clone()
        clone_home = b.PROFILES / 'canary-one'
        clone_before = snapshot_tree(clone_home)
        root_before = snapshot_tree(self.root)
        calls_before = len(self.native_mock.call_args_list)
        creates_before = len(self.create_calls)
        result = b.get_bot_canary_clone('alpha', 'canary-one')
        self.assertTrue(result['found'])
        self.assertNotIn('code', result)
        self.assertEqual(result['source_bot'], 'alpha')
        self.assertEqual(result['canary_id'], 'canary-one')
        self.assertIs(result['isolated'], True)
        self.assertIs(result['parked'], True)
        self.assertEqual(result['jobs'], {'total': 1, 'enabled': 0, 'disabled': 1})
        self.assertIs(result['sessions_present'], False)
        self.assertEqual(result['secret_files_present'], {
            'env': False, 'auth_json': False, 'state_db': False})
        self.assertEqual(result['revision'], applied['clone_revision'])
        self.assertEqual(result['manifest'], applied['manifest'])
        self.assertEqual(result['manifest_status'], 'ok')
        self.assertIs(result['source_revision_matches'], True)
        self.assertIsInstance(result['observed_at'], str)
        summary = result['config']
        self.assertIn('[REDACTED]', summary['title'])
        self.assertIn('[REDACTED]', summary['description'])
        self.assertEqual(summary['model'], 'm0')
        self.assertEqual(summary['provider'], 'old')
        self.assertNotIn('base_url', json.dumps(summary))
        self.assertEqual(summary['soul']['chars'], len(soul))
        self.assertEqual(
            summary['soul']['digest'], hashlib.sha256(soul.encode()).hexdigest())
        self.assertIn('[REDACTED]', summary['soul']['preview'])
        self.assertEqual(summary['soul_chars'], len(soul))
        self.assertEqual(summary['soul_digest'], summary['soul']['digest'])
        self.assertIn('[REDACTED]', summary['soul_preview'])
        self.assertEqual(summary['toolsets']['enabled_toolsets'], ['web', 'terminal'])
        self.assertEqual(summary['toolsets']['platform_toolsets'], {
            'api_server': ['web'], 'discord': ['web']})
        self.assertEqual(summary['toolsets']['agent_disabled_toolsets'],
                         ['agent-danger'])
        self.assertEqual(summary['revision'], applied['clone_revision'])
        self.assert_no_secrets(result)
        for marker in ('get-soul-secret', 'sk-get-soul',
                       'get-title-secret', 'get-desc-secret'):
            self.assertNotIn(marker, json.dumps(result))
        self.assertNotIn('soul', result['manifest'])
        # Read-only: no file changes, audit growth, store/DB creation, or create call.
        self.assertEqual(snapshot_tree(clone_home), clone_before)
        self.assertEqual(snapshot_tree(self.root), root_before)
        self.assertEqual(len(self.create_calls), creates_before)
        for call in self.native_mock.call_args_list[calls_before:]:
            payload = call.args[1] if len(call.args) > 1 else call.kwargs.get('payload')
            self.assertEqual(set(payload), {'content'})

        # Read without policy creates no audit growth or new store.
        self.assertEqual(snapshot_tree(self.root), root_before)

    def test_get_missing_tombstoned_and_invalid_arguments(self):
        self.assertFalse(b.BASE.exists())
        before = snapshot_tree(self.root)
        missing = b.get_bot_canary_clone('alpha', 'canary-missing')
        self.assertIs(missing['found'], False)
        self.assertEqual(missing['code'], 'canary_not_found')
        self.assertEqual(missing['error'], 'Canary clone profile not found')
        self.assertIs(missing['isolated'], False)
        self.assertIs(missing['parked'], False)
        self.assertEqual(missing['source_bot'], 'alpha')
        self.assertEqual(missing['canary_id'], 'canary-missing')
        self.assertIsInstance(missing['observed_at'], str)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse(b.BASE.exists())

        (b.PROFILES / '.deleted').mkdir()
        (b.PROFILES / '.deleted' / 'canary-gone').write_text('gone')
        (b.PROFILES / 'canary-bogus').mkdir()
        before = snapshot_tree(self.root)
        for canary in ('canary-gone', 'canary-bogus'):
            with self.subTest(canary=canary):
                result = b.get_bot_canary_clone('alpha', canary)
                self.assertIs(result['found'], False)
                self.assertEqual(result['code'], 'canary_not_found')
        self.assertEqual(snapshot_tree(self.root), before)

        for bot, canary in (
                (123, 'canary-one'), ('../bad', 'canary-one'),
                ('default', 'canary-one'), ('alpha', '../bad'),
                ('alpha', 'default'), ('alpha', 'hermes'), ('alpha', 'alpha'),
                ('alpha', 123)):
            with self.subTest(bot=bot, canary=canary):
                with self.assertRaises(b.BridgeError):
                    b.get_bot_canary_clone(bot, canary)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / cc.STORE_NAME).exists())

    def test_get_policy_source_canary_scope_and_read_allowed(self):
        self.seed_source()
        self.apply_clone()
        # Canary not allowed: clear denial, no data disclosure, no writes.
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        before = snapshot_tree(self.root)
        with self.assertRaises(b.BridgeError) as raised:
            b.get_bot_canary_clone('alpha', 'canary-one')
        self.assertEqual(str(raised.exception), 'Policy denies access to this bot')
        self.assert_no_secrets(str(raised.exception))
        self.assertEqual(snapshot_tree(self.root), before)

        # Canary allowed but lacking read tier: clear tier denial.
        self.policy(allowed_bots=['alpha', 'canary-one'],
                    allowed_tiers={'alpha': ['read'], 'canary-one': ['operate']})
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: read') as raised:
            b.get_bot_canary_clone('alpha', 'canary-one')
        self.assert_no_secrets(str(raised.exception))
        self.assertEqual(snapshot_tree(self.root), before)

        # Source denied even if canary allowed: no data and no writes.
        self.policy(allowed_bots=['canary-one'], allowed_tiers=['read'])
        before = snapshot_tree(self.root)
        with self.assertRaises(b.BridgeError) as raised:
            b.get_bot_canary_clone('alpha', 'canary-one')
        self.assertIn('Policy denies', str(raised.exception))
        self.assertNotIn('Alpha Source', str(raised.exception))
        self.assertEqual(snapshot_tree(self.root), before)

        # Allowed read succeeds and reports policy_active via governed wrapper.
        self.policy(allowed_bots=['alpha', 'canary-one'], allowed_tiers=['read'])
        before = snapshot_tree(self.root)
        result = b.get_bot_canary_clone('alpha', 'canary-one')
        self.assertTrue(result['found'])
        self.assertTrue(result['isolated'])
        self.assertTrue(result['policy_active'])
        self.assertEqual(snapshot_tree(self.root), before)

        # Invalid policy fails closed for read with no writes/audit.
        (b.BASE / 'policy.json').write_text('{}')
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(b.BridgeError, 'Invalid policy file; access denied'):
            b.get_bot_canary_clone('alpha', 'canary-one')
        self.assertEqual(snapshot_tree(self.root), before)

    def test_get_detects_tampered_clone_jobs_secrets_sessions_and_source_change(self):
        self.seed_source()
        self.apply_clone()
        home = b.PROFILES / 'canary-one'
        baseline = b.get_bot_canary_clone('alpha', 'canary-one')
        self.assertTrue(baseline['found'])
        self.assertTrue(baseline['isolated'])
        self.assertTrue(baseline['source_revision_matches'])

        # Remove parked marker.
        marker = home / 'gateway.parked'
        marker_bytes = marker.read_bytes()
        marker.unlink()
        got = b.get_bot_canary_clone('alpha', 'canary-one')
        self.assertTrue(got['found'])
        self.assertIs(got['parked'], False)
        self.assertIs(got['isolated'], False)
        marker.write_bytes(marker_bytes)
        os.chmod(marker, 0o600)

        # Enable a routine.
        jobs_path = home / 'cron' / 'jobs.json'
        jobs_bytes = jobs_path.read_bytes()
        jobs = json.loads(jobs_bytes)
        jobs['jobs'][0].update(enabled=True, paused=False)
        jobs_path.write_text(json.dumps(jobs))
        got = b.get_bot_canary_clone('alpha', 'canary-one')
        self.assertEqual(got['jobs']['enabled'], 1)
        self.assertIs(got['isolated'], False)
        jobs_path.write_bytes(jobs_bytes)

        # Disabled routine with a copied destination is not isolated.
        jobs = json.loads(jobs_bytes)
        jobs['jobs'][0]['deliver'] = 'discord:get-dest-secret'
        jobs_path.write_text(json.dumps(jobs))
        got = b.get_bot_canary_clone('alpha', 'canary-one')
        self.assertIs(got['isolated'], False)
        self.assertNotIn('get-dest-secret', json.dumps(got))
        jobs_path.write_bytes(jobs_bytes)
        self.assertTrue(b.get_bot_canary_clone('alpha', 'canary-one')['isolated'])

        # Credential/state files.
        for filename, key in (('.env', 'env'), ('auth.json', 'auth_json'),
                              ('state.db', 'state_db')):
            path = home / filename
            path.write_bytes(b'tampered')
            got = b.get_bot_canary_clone('alpha', 'canary-one')
            self.assertIs(got['secret_files_present'][key], True)
            self.assertIs(got['isolated'], False)
            path.unlink()
        got = b.get_bot_canary_clone('alpha', 'canary-one')
        self.assertTrue(got['isolated'])

        # Nonempty sessions directory.
        sessions = home / 'sessions'
        sessions.mkdir()
        (sessions / 's.json').write_text('{}')
        got = b.get_bot_canary_clone('alpha', 'canary-one')
        self.assertIs(got['sessions_present'], True)
        self.assertIs(got['isolated'], False)
        (sessions / 's.json').unlink()
        sessions.rmdir()

        # Clone content changed after manifest: manifest relation no longer holds.
        soul_path = home / 'SOUL.md'
        soul_bytes = soul_path.read_bytes()
        soul_path.write_text('tampered clone soul')
        got = b.get_bot_canary_clone('alpha', 'canary-one')
        self.assertIs(got['isolated'], False)
        self.assertTrue(got['source_revision_matches'])
        soul_path.write_bytes(soul_bytes)
        self.assertTrue(b.get_bot_canary_clone('alpha', 'canary-one')['isolated'])

        # Source changed after clone: source revision no longer matches.
        source_soul = self.home / 'SOUL.md'
        original = source_soul.read_bytes()
        source_soul.write_text('Source changed later')
        got = b.get_bot_canary_clone('alpha', 'canary-one')
        self.assertTrue(got['found'])
        self.assertIs(got['source_revision_matches'], False)
        self.assertTrue(got['isolated'])
        source_soul.write_bytes(original)
        self.assertTrue(b.get_bot_canary_clone('alpha', 'canary-one')
                        ['source_revision_matches'])

    def test_get_untrusted_missing_and_corrupt_manifest_degrades_fail_closed(self):
        self.seed_source()
        self.apply_clone()
        store = b.BASE / cc.STORE_NAME
        original_bytes = store.read_bytes()
        original_mode = stat.S_IMODE(store.lstat().st_mode)
        # Missing store file is reported safely and is not recreated.
        store.unlink()
        before = snapshot_tree(self.root)
        got = b.get_bot_canary_clone('alpha', 'canary-one')
        self.assertTrue(got['found'])
        self.assertIs(got['isolated'], False)
        self.assertIsNone(got['manifest'])
        self.assertEqual(got['manifest_status'], 'not_present')
        self.assertFalse(store.exists())
        self.assertEqual(snapshot_tree(self.root), before)
        store.write_bytes(original_bytes)
        os.chmod(store, original_mode)

        # Missing row in existing store.
        db = sqlite3.connect(str(store))
        try:
            db.execute("DELETE FROM canary_clones WHERE canary_id='canary-one'")
            db.commit()
        finally:
            db.close()
        got = b.get_bot_canary_clone('alpha', 'canary-one')
        self.assertIs(got['isolated'], False)
        self.assertEqual(got['manifest_status'], 'missing')
        store.write_bytes(original_bytes)
        os.chmod(store, original_mode)

        # Untrusted permissions degrade safely without changing the store.
        os.chmod(store, 0o644)
        before = snapshot_tree(self.root)
        got = b.get_bot_canary_clone('alpha', 'canary-one')
        self.assertTrue(got['found'])
        self.assertIs(got['isolated'], False)
        self.assertIsNone(got['manifest'])
        self.assertEqual(got['manifest_status'], 'unavailable')
        self.assertEqual(snapshot_tree(self.root), before)
        os.chmod(store, original_mode)

        # Corrupt database bytes degrade safely.
        store.write_bytes(b'not a sqlite database')
        before = snapshot_tree(self.root)
        got = b.get_bot_canary_clone('alpha', 'canary-one')
        self.assertIs(got['isolated'], False)
        self.assertIsNone(got['manifest'])
        self.assertEqual(got['manifest_status'], 'unavailable')
        self.assertEqual(snapshot_tree(self.root), before)
        store.write_bytes(original_bytes)
        os.chmod(store, original_mode)

        # Malformed trusted row fields fail closed.
        db = sqlite3.connect(str(store))
        try:
            db.execute("UPDATE canary_clones SET selected_fields='[\"secrets\"]' "
                       "WHERE canary_id='canary-one'")
            db.commit()
        finally:
            db.close()
        before = snapshot_tree(self.root)
        with self.assertRaises(b.BridgeError) as raised:
            cc._read_manifest('canary-one')
        self.assertIn('unavailable', str(raised.exception))
        got = b.get_bot_canary_clone('alpha', 'canary-one')
        self.assertIs(got['isolated'], False)
        self.assertIsNone(got['manifest'])
        self.assertEqual(got['manifest_status'], 'unavailable')
        self.assertEqual(snapshot_tree(self.root), before)
        store.write_bytes(original_bytes)
        os.chmod(store, original_mode)

        # Symlinked store is not followed and leaves the target untouched.
        outside = self.root / 'outside-store.db'
        outside.write_bytes(original_bytes)
        store.unlink()
        store.symlink_to(outside)
        before = snapshot_tree(self.root)
        got = b.get_bot_canary_clone('alpha', 'canary-one')
        self.assertIs(got['isolated'], False)
        self.assertIsNone(got['manifest'])
        self.assertEqual(got['manifest_status'], 'unavailable')
        self.assertEqual(outside.read_bytes(), original_bytes)
        self.assertEqual(snapshot_tree(self.root), before)
        store.unlink()
        store.write_bytes(original_bytes)
        os.chmod(store, original_mode)

        # Untrusted BASE permissions also degrade the manifest read safely.
        os.chmod(b.BASE, 0o777)
        before = snapshot_tree(b.BASE)
        got = b.get_bot_canary_clone('alpha', 'canary-one')
        self.assertIs(got['isolated'], False)
        self.assertIsNone(got['manifest'])
        self.assertEqual(got['manifest_status'], 'unavailable')
        self.assertEqual(snapshot_tree(b.BASE), before)
        os.chmod(b.BASE, 0o700)

    def test_rollback_partial_failure_removes_native_secrets_and_state(self):
        self.seed_source()
        source_before = snapshot_tree(self.home)
        # Simulate a native create that published full placeholder/credential state
        # before failing, including a state symlink and an enabled routine.
        outside = self.root / 'outside-secret'
        outside.write_text('outside-secret-value')
        def create_then_fail(name, title, description, soul):
            home = self.root / 'profiles' / name
            self._native_create(dict(
                name=name, title=title, description=description, soul=soul))
            (home / 'jobs-extra').mkdir()
            cron = home / 'cron'
            (cron / 'jobs.json').write_text(json.dumps({'jobs': [dict(
                id='partial-enabled', enabled=True, paused=False,
                deliver='discord:secret-destination')]}))
            (home / 'memories').mkdir()
            (home / 'memories' / 'm.md').write_text('source-memory-secret-888')
            (home / 'skills').mkdir()
            (home / 'skills' / 's.md').write_text('source-skill-secret-777')
            (home / 'plugins').mkdir()
            (home / 'plugins' / 'p.txt').write_text('source-plugin-secret-999')
            (home / 'gateway_state.json').write_text('{"served_profiles":["x"]}')
            (home / 'state.db-wal').write_text('native-state-secret-fff')
            (home / '.env').unlink()
            (home / '.env').symlink_to(outside)
            raise RuntimeError('partial create sk-partial-rollback-secret')
        with mock.patch.object(b.create_bot, '__wrapped__', side_effect=create_then_fail):
            result = self.apply_clone('canary-rollback')
        self.assertFalse(result['applied'])
        self.assertEqual(result['code'], 'clone_partial_failure')
        self.assertTrue(result['clone_parked'])
        self.assertNotIn('sk-partial-rollback-secret', json.dumps(result))
        home = b.PROFILES / 'canary-rollback'
        marker = home / 'gateway.parked'
        self.assertTrue(marker.is_file())
        self.assertEqual(stat.S_IMODE(marker.lstat().st_mode), 0o600)
        for name in ('.env', 'auth.json', 'state.db', 'state.db-wal',
                     'sessions', 'skills', 'memories', 'plugins',
                     'gateway_state.json'):
            self.assertFalse((home / name).exists() or (home / name).is_symlink(), name)
        self.assertEqual(outside.read_text(), 'outside-secret-value')
        jobs = json.loads((home / 'cron' / 'jobs.json').read_text())['jobs']
        self.assertTrue(all(j['enabled'] is False and j['paused'] is True for j in jobs))
        self.assertFalse(
            [r for r in self.audit_rows()
             if r['action'] == 'clone_bot_to_canary'
             and r['bot'] == 'canary-rollback' and r['outcome'] == 'success'])
        self.assertEqual(snapshot_tree(self.home), source_before)

    def test_success_removes_native_state_dirs_and_scrubs_inherited_config_secrets(self):
        self.seed_source()
        def create_with_defaults(payload):
            result = self._native_create(payload)
            home = b.PROFILES / payload['name']
            cfg = json.loads((home / 'config.yaml').read_text())
            cfg.update({
                'credentials': {'token': 'native-credential-secret'},
                'providers': {'old': {'base_url': 'https://x.invalid?token=u'}},
                'custom_endpoint': 'https://x.invalid?token=e',
                'platforms': {'telegram': {'token': 'native-channel-secret'}},
                'harmless': {'nested': 1},
            })
            (home / 'config.yaml').write_text(json.dumps(cfg))
            for directory in ('skills', 'memories', 'plugins'):
                folder = home / directory
                folder.mkdir(exist_ok=True)
                (folder / 'secret.txt').write_text('source-skill-secret-777')
            (home / 'gateway_state.json').write_text('{"served_profiles":["x"]}')
            return result
        self.create_hook = create_with_defaults
        result = self.apply_clone('canary-scrub')
        self.assertTrue(result['applied'])
        home = b.PROFILES / 'canary-scrub'
        for name in ('skills', 'memories', 'plugins', 'sessions',
                     'gateway_state.json', '.env', 'auth.json', 'state.db'):
            self.assertFalse((home / name).exists() or (home / name).is_symlink(), name)
        config = self.load(home / 'config.yaml')
        self.assertEqual(config.get('harmless'), {'nested': 1})
        self.assertEqual(config.get('other'), 42)
        for key in ('credentials', 'providers', 'custom_endpoint', 'platforms',
                    'mcp_servers', 'mcp', 'base_url'):
            self.assertNotIn(key, config)
        dump = json.dumps(result) + json.dumps(config)
        for secret in ('native-credential-secret', 'native-channel-secret',
                       'native-base-url-secret-iii'):
            self.assertNotIn(secret, dump)
        self.assert_no_secrets(result)

    def test_copy_rejects_control_surrogate_and_unicode_unsafe_values(self):
        self.seed_source()
        core = cc.clone_bot_to_canary
        before = snapshot_tree(self.root)
        for title in ('bad\x00title', 'bad\x1ftitle', 'bad\ud800title', 'bad\ntitle'):
            with self.subTest(title=title):
                with self.assertRaises(b.BridgeError):
                    core('alpha', 'canary-one', title=title)
        self.assertEqual(snapshot_tree(self.root), before)
        invalid_sources = (
            dict(title='bad\x00title'),
            dict(description='bad\x01description'),
            dict(config={'model': {'provider': 'old', 'default': 'bad\rmodel'}}),
            dict(config={'model': {'provider': 'old', 'default': 'bad\ud800model'}}),
        )
        for kwargs in invalid_sources:
            with self.subTest(kwargs=kwargs):
                self.seed_source(**kwargs)
                before = snapshot_tree(self.root)
                with self.assertRaises(b.BridgeError):
                    core('alpha', 'canary-one')
                self.assertEqual(snapshot_tree(self.root), before)
                self.assertFalse(b.BASE.exists())
                self.assertFalse((b.PROFILES / 'canary-one').exists())
        # Invalid UTF-8 in SOUL is decoded with surrogateescape and must fail closed.
        self.seed_source()
        (self.home / 'SOUL.md').write_bytes(b'bad \xff soul')
        before = snapshot_tree(self.root)
        with self.assertRaises(b.BridgeError):
            core('alpha', 'canary-one')
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse(b.BASE.exists())
        self.assertFalse((b.PROFILES / 'canary-one').exists())
        # Valid Unicode remains accepted and round-trips safely.
        self.seed_source(title='Ünicode 😀', description='desc line1\nline2')
        preview = core('alpha', 'canary-one')
        self.assertEqual(preview['preview']['title'], 'Ünicode 😀')
        self.assertFalse(b.BASE.exists())

    def test_model_policy_checks_source_and_canary_and_tombstone_race_is_safe(self):
        self.seed_source()
        self.clone_policy(allowed_models={'alpha': [], 'canary-one': ['old/*']})
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies this provider/model'):
            cc.clone_bot_to_canary('alpha', 'canary-one')
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        # A concurrent duplicate error must not park or modify another profile.
        self.policy()
        self.clone_policy(allowed_models=['old/*'])
        def create_other_then_duplicate(name, title, description, soul):
            other = b.PROFILES / name
            other.mkdir()
            (other / 'profile.yaml').write_text('{}')
            (other / 'config.yaml').write_text(json.dumps({'other': 7}))
            (other / 'SOUL.md').write_text('other soul')
            raise b.BridgeError(f'Hermes profile already exists: {name}')
        with mock.patch.object(b.create_bot, '__wrapped__',
                               side_effect=create_other_then_duplicate):
            with self.assertRaisesRegex(b.BridgeError, 'already exists'):
                self.apply_clone('canary-race-dup')
        other = b.PROFILES / 'canary-race-dup'
        self.assertFalse((other / 'gateway.parked').exists())
        self.assertEqual(self.load(other / 'config.yaml'), {'other': 7})
        self.assertEqual((other / 'SOUL.md').read_text(), 'other soul')

    def test_parked_marker_permissions_and_jobs_degrade_get_safely(self):
        self.seed_source()
        self.apply_clone()
        home = b.PROFILES / 'canary-one'
        marker = home / 'gateway.parked'
        os.chmod(marker, 0o644)
        got = b.get_bot_canary_clone('alpha', 'canary-one')
        self.assertIs(got['parked'], False)
        self.assertIs(got['isolated'], False)
        os.chmod(marker, 0o600)
        self.assertTrue(b.get_bot_canary_clone('alpha', 'canary-one')['isolated'])
        # Malformed jobs degrade to isolated False without raising or leaking secrets.
        jobs_path = home / 'cron' / 'jobs.json'
        jobs_path.write_text('{not-json')
        before = snapshot_tree(self.root)
        got = b.get_bot_canary_clone('alpha', 'canary-one')
        self.assertTrue(got['found'])
        self.assertIs(got['isolated'], False)
        self.assertIs(got['jobs'].get('unavailable'), True)
        self.assertEqual(snapshot_tree(self.root), before)

    def test_partial_failure_scrubs_config_jobs_and_records_redacted_receipt(self):
        self.seed_source()
        def create_with_state(payload):
            result = self._native_create(payload)
            home = b.PROFILES / payload['name']
            cfg = json.loads((home / 'config.yaml').read_text())
            cfg.update({
                'credentials': {'token': 'rollback-cred-secret'},
                'mcpServers': {'x': {'url': 'https://x.invalid?token=rollback-mcp-secret'}},
                'customEndpoint': 'https://x.invalid?token=rollback-endpoint-secret',
                'baseUrl': 'https://x.invalid/rollback-base-secret',
            })
            (home / 'config.yaml').write_text(json.dumps(cfg))
            (home / 'cron' / 'jobs.json').write_text(json.dumps({'jobs': [dict(
                id='partial', enabled=True, paused=False,
                deliver='discord:rollback-dest-secret',
                failure_deliver='telegram:rollback-fail-secret',
                webhook_url='https://hook.invalid/rollback-hook-secret',
                prompt='partial prompt')]}))
            (home / 'cron' / 'deliveries.db').write_text('rollback-delivery-db-secret')
            (home / 'cron' / 'executions.db').write_text('rollback-exec-db-secret')
            return result
        self.create_hook = create_with_state
        source_before = snapshot_tree(self.home)
        with mock.patch.object(cc, '_apply_config',
                               side_effect=RuntimeError('config failed rollback-fail-secret')):
            result = self.apply_clone('canary-partial-scrub')
        self.assertFalse(result['applied'])
        self.assertTrue(result['clone_parked'])
        self.assertEqual(result['audit']['outcome'], 'partial_failure')
        self.assertNotIn('rollback-fail-secret', json.dumps(result))
        home = b.PROFILES / 'canary-partial-scrub'
        for path in home.rglob('*'):
            if path.is_file():
                text = path.read_bytes().decode('utf-8', 'replace')
                for secret in (
                        'rollback-cred-secret', 'rollback-mcp-secret',
                        'rollback-endpoint-secret', 'rollback-base-secret',
                        'rollback-dest-secret', 'rollback-fail-secret',
                        'rollback-hook-secret', 'rollback-delivery-db-secret',
                        'rollback-exec-db-secret') + SOURCE_SECRETS:
                    self.assertNotIn(secret, text, str(path))
        config = self.load(home / 'config.yaml')
        for key in ('model', 'credentials', 'mcpServers', 'customEndpoint', 'baseUrl',
                    'mcp_servers', 'mcp'):
            self.assertNotIn(key, config)
        jobs = json.loads((home / 'cron' / 'jobs.json').read_text())['jobs']
        self.assertTrue(all(j['enabled'] is False and j['paused'] is True for j in jobs))
        self.assertEqual(jobs[0].get('deliver'), 'local')
        self.assertNotIn('failure_deliver', jobs[0])
        self.assertNotIn('webhook_url', jobs[0])
        for name in ('deliveries.db', 'executions.db'):
            self.assertFalse((home / 'cron' / name).exists())
        rows = [r for r in self.audit_rows()
                if r['action'] == 'clone_bot_to_canary'
                and r['bot'] == 'canary-partial-scrub'
                and r['outcome'] == 'partial_failure']
        self.assertEqual(len(rows), 1)
        self.assertNotIn('rollback-fail-secret', json.dumps(rows))
        self.assertEqual(snapshot_tree(self.home), source_before)

    def test_success_scrubs_camel_case_config_and_cron_ledgers_and_job_destinations(self):
        self.seed_source()
        def create_with_defaults(payload):
            result = self._native_create(payload)
            home = b.PROFILES / payload['name']
            cfg = json.loads((home / 'config.yaml').read_text())
            cfg.update({
                'mcpServers': {'x': {'url': 'https://mcp.invalid?token=camel-mcp-secret'}},
                'customEndpoint': 'https://e.invalid?token=camel-endpoint-secret',
                'baseUrl': 'https://b.invalid/camel-base-secret',
                'apiKey': 'camel-api-secret',
                'harmlessCamel': {'nested': 1},
            })
            (home / 'config.yaml').write_text(json.dumps(cfg))
            (home / 'cron' / 'jobs.json').write_text(json.dumps({'jobs': [dict(
                id='native-placeholder', name='Native placeholder',
                enabled=True, paused=False, deliver='discord:camel-dest-secret',
                failure_deliver='telegram:camel-fail-secret',
                webhook_url='https://hook.invalid/camel-hook-secret')]}))
            (home / 'cron' / 'deliveries.db').write_text('camel-deliveries-db-secret')
            return result
        self.create_hook = create_with_defaults
        result = self.apply_clone('canary-camel')
        self.assertTrue(result['applied'])
        home = b.PROFILES / 'canary-camel'
        config = self.load(home / 'config.yaml')
        self.assertEqual(config.get('harmlessCamel'), {'nested': 1})
        for key in ('mcpServers', 'customEndpoint', 'baseUrl', 'apiKey'):
            self.assertNotIn(key, config)
        jobs = json.loads((home / 'cron' / 'jobs.json').read_text())['jobs']
        self.assertTrue(all(j['enabled'] is False and j['paused'] is True for j in jobs))
        self.assertEqual(jobs[0].get('deliver'), 'local')
        self.assertNotIn('failure_deliver', jobs[0])
        self.assertNotIn('webhook_url', jobs[0])
        self.assertFalse((home / 'cron' / 'deliveries.db').exists())
        dump = json.dumps(result)
        for secret in ('camel-mcp-secret', 'camel-endpoint-secret', 'camel-base-secret',
                       'camel-api-secret', 'camel-dest-secret', 'camel-fail-secret',
                       'camel-hook-secret', 'camel-deliveries-db-secret'):
            self.assertNotIn(secret, dump)
            for path in home.rglob('*'):
                if path.is_file():
                    self.assertNotIn(secret, path.read_bytes().decode('utf-8', 'replace'))

    def test_get_malformed_clone_config_degrades_safe_and_marks_not_isolated(self):
        self.seed_source()
        self.apply_clone()
        home = b.PROFILES / 'canary-one'
        config = self.load(home / 'config.yaml')
        config['platform_toolsets'] = ['not', 'a', 'map']
        config['model'] = ['not-a-route']
        (home / 'config.yaml').write_text(json.dumps(config))
        before = snapshot_tree(self.root)
        got = b.get_bot_canary_clone('alpha', 'canary-one')
        self.assertTrue(got['found'])
        self.assertIs(got['isolated'], False)
        self.assertIs(got['config_valid'], False)
        self.assertEqual(got['config']['toolsets'], {
            'enabled_toolsets': [], 'platform_toolsets': {},
            'disabled_toolsets': [], 'agent_disabled_toolsets': []})
        self.assertIsNone(got['config']['model'])
        self.assertEqual(got['config']['provider'], '')
        self.assertEqual(snapshot_tree(self.root), before)

    def test_core_denied_source_does_not_disclose_creation_policy(self):
        self.seed_source()
        self.policy(allowed_bots=['other'], allowed_tiers=['read'],
                    bot_creation=dict(enabled=False))
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies access to this bot'):
            cc.clone_bot_to_canary('alpha', 'canary-one')
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertEqual(self.create_calls, [])
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

    def test_manifest_poisoned_timestamp_degrades_fail_closed(self):
        self.seed_source()
        self.apply_clone()
        store = b.BASE / cc.STORE_NAME
        db = sqlite3.connect(str(store))
        try:
            db.execute("UPDATE canary_clones SET cloned_at=? WHERE canary_id='canary-one'",
                       ('sk-poisoned-timestamp-secret',))
            db.commit()
        finally:
            db.close()
        before = snapshot_tree(self.root)
        got = b.get_bot_canary_clone('alpha', 'canary-one')
        self.assertTrue(got['found'])
        self.assertIs(got['isolated'], False)
        self.assertIsNone(got['manifest'])
        self.assertEqual(got['manifest_status'], 'unavailable')
        self.assertNotIn('sk-poisoned-timestamp-secret', json.dumps(got))
        self.assertEqual(snapshot_tree(self.root), before)

    # ------------------------------------------------------------------ catalog
    def test_mcp_catalog_includes_clone_tools_schemas_and_tiers(self):
        tools = {tool.name: tool for tool in asyncio.run(b.mcp.list_tools())}
        self.assertEqual(len(tools), 119)
        for name in ('clone_bot_to_canary', 'get_bot_canary_clone'):
            self.assertIn(name, tools)
            self.assertTrue(callable(getattr(b, name)))
        clone_schema = tools['clone_bot_to_canary'].input_schema
        self.assertEqual(clone_schema['type'], 'object')
        clone_props = clone_schema['properties']
        self.assertEqual(clone_props['bot']['type'], 'string')
        self.assertEqual(clone_props['canary_id']['type'], 'string')
        self.assertEqual(clone_props['title']['type'], 'string')
        self.assertEqual(clone_props['title']['default'], '')
        self.assertEqual(clone_props['dry_run']['type'], 'boolean')
        self.assertIs(clone_props['dry_run']['default'], True)
        self.assertIn('anyOf', clone_props['fields'])
        self.assertIsNone(clone_props['fields']['default'])
        self.assertEqual(clone_schema['required'], ['bot', 'canary_id'])
        get_schema = tools['get_bot_canary_clone'].input_schema
        self.assertEqual(get_schema['type'], 'object')
        self.assertEqual(get_schema['properties']['bot']['type'], 'string')
        self.assertEqual(get_schema['properties']['canary_id']['type'], 'string')
        self.assertEqual(get_schema['required'], ['bot', 'canary_id'])

        # Tier governance: clone requires admin, get requires read.
        self.seed_source()
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read', 'operate'])
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: admin'):
            b.clone_bot_to_canary('alpha', 'canary-one')
        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'])
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: read'):
            b.get_bot_canary_clone('alpha', 'canary-one')


# Reuse fixtures only, not inherited test cases.
for _name in list(vars(Wave1Tests)):
    if _name.startswith('test_') and _name not in CloneCanaryTests.__dict__:
        setattr(CloneCanaryTests, _name, None)
del Wave1Tests


if __name__ == '__main__':
    unittest.main()
