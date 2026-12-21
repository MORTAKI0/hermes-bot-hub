"""HBH-17 plugin inventory, update preview, and pin acceptance using disposable fixtures."""
import asyncio
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import unittest
from unittest import mock

import bridge as b
import plugin_updates as pu
import test_wave1


SECRETS = (
    'desc-secret-111',
    'desc-secret-222',
    'env-secret-111',
    'schema-default-secret-111',
    'url-secret-111',
    'query-secret-111',
    'src-secret-111',
    'src-query-secret-111',
    'cand-desc-secret-111',
    'cand-desc-secret-222',
    'cand-url-secret-111',
    'cand-query-secret-111',
    'reason-secret-111',
    'reason-secret-222',
    'revision-secret-111',
)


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


class PluginUpdateTests(unittest.TestCase):
    setUp = test_wave1.Wave1Tests.setUp
    profile = test_wave1.Wave1Tests.profile
    load = test_wave1.Wave1Tests.load
    native = test_wave1.Wave1Tests.native
    yaml_native = test_wave1.Wave1Tests.yaml_native
    policy = test_wave1.Wave1Tests.policy

    def call(self, coro):
        return asyncio.run(coro)

    # ------------------------------------------------------------------ fixtures
    def manifest(self, **overrides):
        data = {
            'name': 'alpha-plugin',
            'version': '1.0.0',
            'description': 'Synthetic plugin description',
            'kind': 'standalone',
            'capabilities': ['llm.session_fork'],
            'requires_env': ['ALPHA_ENV'],
            'provides_tools': ['alpha_tool'],
            'provides_hooks': ['alpha_hook'],
            'config_schema': {'alpha.base': {'type': 'string'}},
            'config_keys': ['alpha.key'],
            'requires_hermes': '>=1.0.0',
            'update_url': 'https://example.test/alpha/repo.git',
        }
        data.update(overrides)
        return data

    def row(self, key='alpha-plugin', **overrides):
        data = {
            'pinned': False,
            'revision': 'rev-0001',
            'source': 'https://example.test/org/alpha.git',
            'update_url': 'https://example.test/alpha/repo.git',
        }
        data.update(overrides)
        return data

    def plugins_dir(self, home=None, create=True):
        root = (home or self.home) / 'plugins'
        if create:
            root.mkdir(mode=0o700, exist_ok=True)
        return root

    def seed_plugin(self, key='alpha-plugin', manifest=None, *, home=None,
                    filename='plugin.json', git=True, mcp_servers=None):
        root = self.plugins_dir(home)
        child = root / key
        child.mkdir(mode=0o700, parents=True, exist_ok=True)
        data = self.manifest(name=key)
        if manifest:
            data.update(manifest)
        if filename == 'plugin.json':
            text = data if isinstance(data, str) else json.dumps(data)
        else:
            text = data if isinstance(data, str) else json.dumps(data)
        (child / filename).write_text(text)
        if mcp_servers is not None:
            if isinstance(mcp_servers, str):
                (child / 'mcp.json').write_text(mcp_servers)
            else:
                (child / 'mcp.json').write_text(json.dumps({'mcpServers': mcp_servers}))
        if git:
            (child / '.git').mkdir()
        return child

    def write_sidecar(self, rows, home=None):
        root = self.plugins_dir(home)
        text = json.dumps(rows, indent=2, sort_keys=True) + '\n'
        (root / '.install-metadata.json').write_text(text)
        return text.encode()

    def write_catalog(self, data, home=None, *, raw=None):
        cache = (home or self.home) / 'cache'
        cache.mkdir(mode=0o700, exist_ok=True)
        text = raw if raw is not None else json.dumps(data)
        (cache / 'plugin-catalog.json').write_text(text)
        return cache / 'plugin-catalog.json'

    def seed_config_plugins(self, plugins_cfg, home=None):
        home = home or self.home
        config = self.load(home / 'config.yaml')
        config['plugins'] = plugins_cfg
        (home / 'config.yaml').write_text(json.dumps(config))
        return config

    def audit_rows(self):
        path = b.BASE / 'audit.jsonl'
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text().splitlines() if line]

    def assert_no_secrets(self, text):
        if not isinstance(text, str):
            text = json.dumps(text)
        for secret in SECRETS:
            self.assertNotIn(secret, text)

    # ------------------------------------------------------------------ list inventory
    def test_list_missing_and_empty_plugins_dir(self):
        before = snapshot_tree(self.root)
        missing = b.list_bot_plugins('alpha')
        self.assertEqual(missing['bot'], 'alpha')
        self.assertEqual(missing['plugins'], [])
        self.assertEqual(missing['count'], 0)
        self.assertIs(missing['plugins_dir_present'], False)
        self.assertIs(missing['catalog_cache_present'], False)
        self.assertIs(missing['policy_active'], False)
        self.assertEqual(missing['warnings'], [])
        self.assertIn('observed_at', missing)
        self.assertFalse(missing['policy_active'])
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

        self.plugins_dir()
        empty = b.list_bot_plugins('alpha')
        self.assertEqual(empty['plugins'], [])
        self.assertEqual(empty['count'], 0)
        self.assertIs(empty['plugins_dir_present'], True)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

    def test_list_inventory_full_fields_plugin_yaml_and_json(self):
        yaml_manifest = {
            'name': 'alpha-plugin',
            'version': '2.1.0',
            'description': 'Synthetic plugin Bearer desc-secret-111 token=desc-secret-222',
            'kind': 'backend',
            'capabilities': ['tools.override', 'llm.session_fork', 'unknown.cap'],
            'requires_env': [
                {'name': 'ALPHA_KEY', 'value': 'env-secret-111'},
                'ALPHA_OTHER', {'name': 'bad-name'},
            ],
            'provides_tools': ['alpha_tool'],
            'provides_hooks': ['alpha_hook'],
            'config_schema': {
                'alpha.option': {'type': 'string', 'default': 'schema-default-secret-111'},
                'bad/wrong': {'type': 'string'},
            },
            'config_keys': ['alpha.plain', 'invalid key'],
            'requires_hermes': '>=1.2.0',
            'update_url': ('https://user:url-secret-111@example.test/org/alpha.git'
                           '?token=query-secret-111#sub/dir'),
        }
        self.seed_plugin('alpha-plugin', yaml_manifest, filename='plugin.yaml')
        self.seed_plugin('json-plugin', {
            'name': 'json-plugin', 'version': '1.4.0', 'capabilities': ['conversation.cards'],
        }, filename='plugin.json')
        sidecar = self.write_sidecar({
            'alpha-plugin': self.row(
                'alpha-plugin',
                pinned=True,
                revision='rev-0001',
                source=('https://user:src-secret-111@example.test/org/alpha.git'
                        '?token=src-query-secret-111'),
                update_url=yaml_manifest['update_url'],
                catalog={'name': 'alpha-plugin'},
                preserved='keep-me',
            ),
        })
        self.seed_config_plugins({
            'enabled': ['alpha-plugin'],
            'disabled': [],
            'entries': {
                'alpha-plugin': {
                    'granted_capabilities': ['tools.override'],
                    'llm': {'allow_task_override': True},
                    'allow_platform_actions': False,
                },
            },
        })
        before_sidecar = sidecar
        before = snapshot_tree(self.root)
        result = b.list_bot_plugins('alpha')
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assertEqual((self.home / 'plugins' / '.install-metadata.json').read_bytes(),
                         before_sidecar)
        self.assertEqual(result['bot'], 'alpha')
        self.assertEqual(result['count'], 2)
        self.assertIs(result['plugins_dir_present'], True)
        self.assertIs(result['catalog_cache_present'], False)
        self.assert_no_secrets(result)
        by_key = {row['key']: row for row in result['plugins']}
        plugin = by_key['alpha-plugin']
        self.assertEqual(plugin['name'], 'alpha-plugin')
        self.assertEqual(plugin['version'], '2.1.0')
        self.assertIn('Synthetic plugin', plugin['description'])
        self.assertNotIn('desc-secret', plugin['description'])
        self.assertEqual(plugin['kind'], 'backend')
        self.assertIs(plugin['enabled'], True)
        self.assertIs(plugin['disabled'], False)
        self.assertIs(plugin['enabled_explicit'], True)
        self.assertIs(plugin['enabled_allowlist_present'], True)
        self.assertEqual(plugin['declared_capabilities'],
                         ['tools.override', 'llm.session_fork'])
        self.assertEqual(plugin['granted_capabilities'],
                         ['tools.override', 'llm.task_override'])
        self.assertEqual(plugin['legacy_granted_capabilities'], ['llm.task_override'])
        self.assertEqual(plugin['effective_capabilities'], ['tools.override'])
        self.assertEqual(plugin['pending_capabilities'], ['llm.session_fork'])
        self.assertEqual(set(plugin['capability_descriptions']),
                         {'tools.override', 'llm.session_fork', 'llm.task_override'})
        self.assertIn('Replace built-in tools', plugin['capability_descriptions']['tools.override'])
        self.assertEqual(plugin['requires_env'], ['ALPHA_KEY', 'ALPHA_OTHER'])
        self.assertEqual(plugin['provides_tools'], ['alpha_tool'])
        self.assertEqual(plugin['provides_hooks'], ['alpha_hook'])
        self.assertEqual(plugin['mcp_servers'], [])
        self.assertEqual(plugin['config_schema_keys'], ['alpha.option'])
        self.assertEqual(plugin['config_schema_types'], {'alpha.option': 'string'})
        self.assertEqual(plugin['config_keys'], ['alpha.plain'])
        self.assertEqual(plugin['requires_hermes'], '>=1.2.0')
        self.assertEqual(plugin['update_url'],
                         'https://example.test/org/alpha.git#sub/dir')
        self.assertIs(plugin['update_url_mismatch'], False)
        self.assertIsNone(plugin['needs_fixing'])
        self.assertEqual(plugin['pin'], {
            'pinned': True,
            'pin_revision': 'rev-0001',
            'revision': 'rev-0001',
            'source_redacted': 'https://example.test/org/alpha.git',
            'update_url': 'https://example.test/org/alpha.git#sub/dir',
        })
        self.assertEqual(plugin['provenance'], 'git')
        self.assertEqual(plugin['holds'], ['pinned'])
        self.assertIsNone(plugin['available'])
        self.assertIsNone(plugin['update_available'])
        self.assertIs(plugin['permissions_change_unknown'], False)
        self.assertIs(plugin['permissions_expansion_unknown'], False)

        json_plugin = by_key['json-plugin']
        self.assertEqual(json_plugin['name'], 'json-plugin')
        self.assertEqual(json_plugin['version'], '1.4.0')
        self.assertEqual(json_plugin['declared_capabilities'], ['conversation.cards'])
        self.assertEqual(json_plugin['provenance'], 'self-cloned')
        self.assertIs(json_plugin['enabled'], False)
        self.assertIs(json_plugin['enabled_allowlist_present'], True)
        self.assertEqual(json_plugin['pin'], {
            'pinned': False, 'pin_revision': None, 'revision': '',
            'source_redacted': '', 'update_url': '',
        })

    def test_list_manifest_and_sidecar_redaction_values_omitted(self):
        manifest = self.manifest(
            description='Plug Bearer desc-secret-111 token=desc-secret-222',
            requires_env=[{'name': 'API_KEY', 'value': 'env-secret-111'}, 'PLAIN_ENV'],
            config_schema={'api.key': {'type': 'string', 'default': 'schema-default-secret-111',
                                       'description': 'Bearer hidden'}},
            update_url='https://user:url-secret-111@example.test/org/repo.git?token=query-secret-111',
        )
        self.seed_plugin('alpha-plugin', manifest, filename='plugin.yaml')
        self.write_sidecar({'alpha-plugin': self.row(
            'alpha-plugin',
            source='https://user:src-secret-111@example.test/org/repo.git?token=src-query-secret-111',
            revision='token=revision-secret-111',
        )})
        snapshot = snapshot_tree(self.root)
        result = b.list_bot_plugins('alpha')
        self.assertEqual(snapshot_tree(self.root), snapshot)
        self.assert_no_secrets(result)
        plugin = result['plugins'][0]
        self.assertEqual(plugin['requires_env'], ['API_KEY', 'PLAIN_ENV'])
        self.assertEqual(plugin['config_schema_keys'], ['api.key'])
        self.assertEqual(plugin['config_schema_types'], {'api.key': 'string'})
        self.assertNotIn('default', json.dumps(plugin['config_schema_types']))
        self.assertEqual(plugin['pin']['source_redacted'],
                         'https://example.test/org/repo.git')
        self.assertEqual(plugin['update_url'], 'https://example.test/org/repo.git')
        self.assertEqual(plugin['pin']['revision'], 'token=[REDACTED]')

    def test_list_config_enabled_disabled_and_legacy_explicit_grants(self):
        self.seed_plugin('alpha-plugin')
        self.seed_config_plugins({
            'enabled': ['alpha-plugin'],
            'disabled': ['alpha-plugin'],
            'entries': {
                'alpha-plugin': {
                    'granted_capabilities': ['llm.session_fork', 'unknown.cap', 42],
                    'allow_tool_override': True,
                    'llm': {'allow_provider_override': False, 'allow_model_override': True},
                },
            },
        })
        row = b.list_bot_plugins('alpha')['plugins'][0]
        self.assertIs(row['enabled'], False)
        self.assertIs(row['disabled'], True)
        self.assertIs(row['enabled_explicit'], True)
        self.assertEqual(row['granted_capabilities'],
                         ['tools.override', 'llm.model_override', 'llm.session_fork'])
        self.assertEqual(row['legacy_granted_capabilities'],
                         ['tools.override', 'llm.model_override'])
        self.assertEqual(row['effective_capabilities'], ['llm.session_fork'])
        self.assertEqual(row['pending_capabilities'], [])

        # Enable allowlist keyed by manifest name when directory key differs.
        home = self.profile('gamma')
        self.seed_plugin('dir-key', {'name': 'manifest_name'}, home=home)
        self.seed_config_plugins({
            'enabled': ['manifest_name'],
            'entries': {'manifest_name': {'granted_capabilities': ['llm.session_fork']}},
        }, home=home)
        listed = pu.list_bot_plugins('gamma')['plugins'][0]
        self.assertEqual(listed['key'], 'dir-key')
        self.assertEqual(listed['name'], 'manifest_name')
        self.assertIs(listed['enabled'], True)
        self.assertIs(listed['disabled'], False)
        self.assertEqual(listed['effective_capabilities'], ['llm.session_fork'])

    def test_list_provenance_pin_holds_and_update_url_mismatch(self):
        self.seed_plugin('with-git', {'update_url': 'https://example.test/a.git'})
        self.seed_plugin('no-git', {'update_url': 'https://example.test/a.git'}, git=False)
        self.seed_plugin('self-git', {'update_url': ''})
        self.seed_plugin('manual', {'update_url': ''}, git=False)
        self.seed_plugin('missing-saved', {'update_url': 'https://example.test/a.git'})
        self.seed_plugin('different-saved', {'update_url': 'https://example.test/a.git'})
        self.seed_plugin('same-saved', {'update_url': 'https://example.test/a.git'})
        self.write_sidecar({
            'with-git': self.row('with-git', pinned=True,
                                 update_url='https://example.test/a.git'),
            'no-git': self.row('no-git', update_url='https://example.test/a.git'),
            'missing-saved': {'pinned': False, 'revision': 'rev-1',
                              'source': 'https://example.test/org/a.git'},
            'different-saved': self.row('different-saved',
                                        update_url='https://example.test/b.git'),
            'same-saved': self.row('same-saved', update_url='https://example.test/a.git'),
        })
        result = b.list_bot_plugins('alpha')
        rows = {row['key']: row for row in result['plugins']}
        self.assertEqual(rows['with-git']['provenance'], 'git')
        self.assertEqual(rows['with-git']['holds'], ['pinned'])
        self.assertIs(rows['with-git']['update_url_mismatch'], False)
        self.assertEqual(rows['no-git']['provenance'], 'drift')
        self.assertEqual(rows['no-git']['holds'], ['provenance_drift'])
        self.assertEqual(rows['self-git']['provenance'], 'self-cloned')
        self.assertEqual(rows['self-git']['holds'], [])
        self.assertEqual(rows['manual']['provenance'], 'manual')
        self.assertEqual(rows['manual']['holds'], [])
        self.assertIs(rows['missing-saved']['update_url_mismatch'], True)
        self.assertEqual(rows['missing-saved']['needs_fixing'],
                         'manifest update_url was not saved at install')
        self.assertIn('needs_fixing_update_url', rows['missing-saved']['holds'])
        self.assertIs(rows['different-saved']['update_url_mismatch'], True)
        self.assertEqual(rows['different-saved']['needs_fixing'],
                         'saved and manifest update_url differ')
        self.assertIn('needs_fixing_update_url', rows['different-saved']['holds'])
        self.assertIs(rows['same-saved']['update_url_mismatch'], False)
        self.assertIsNone(rows['same-saved']['needs_fixing'])

    def test_list_catalog_cache_dict_list_match_forms_and_update_available(self):
        sha = 'a' * 40
        same_sha = 'b' * 40
        for key, manifest in (
            ('by-key', {}),
            ('by-name-dir', {'name': 'by-name'}),
            ('cat-key', {'name': 'cat_manifest'}),
            ('repo-key', {}),
        ):
            self.seed_plugin(key, manifest)
        self.write_sidecar({
            'by-key': self.row('by-key', revision='rev-0001'),
            'by-name-dir': self.row('by-name-dir', revision=same_sha),
            'cat-key': self.row('cat-key', catalog={'name': 'catalog-alias'}),
            'repo-key': self.row('repo-key', source=(
                'https://user:src-secret-111@example.test/org/repo.git'
                '?token=src-query-secret-111')),
        })
        self.write_catalog({'entries': [
            {'name': 'by-key', 'version': '2.0.0', 'sha': sha,
             'requires_hermes': '>=1.0.0'},
            {'name': 'by-name', 'version': '1.0.0', 'sha': same_sha},
            {'name': 'catalog-alias', 'version': '3.0.0', 'sha': 'c' * 40},
            {'name': 'different-entry', 'repo': 'git@example.test:org/repo.git',
             'version': '4.0.0', 'sha': 'd' * 40},
        ]})
        before = snapshot_tree(self.root)
        result = b.list_bot_plugins('alpha')
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertIs(result['catalog_cache_present'], True)
        self.assert_no_secrets(result)
        rows = {row['key']: row for row in result['plugins']}
        by_key = rows['by-key']
        self.assertEqual(by_key['available'], {
            'version': '2.0.0', 'revision': sha,
            'source': 'local_catalog_cache', 'requires_hermes': '>=1.0.0',
        })
        self.assertIs(by_key['update_available'], True)
        self.assertIn('requires_hermes', by_key['holds'])
        self.assertIs(by_key['permissions_change_unknown'], True)
        self.assertIs(by_key['permissions_expansion_unknown'], True)
        by_name = rows['by-name-dir']
        self.assertEqual(by_name['available']['version'], '1.0.0')
        self.assertIs(by_name['update_available'], False)
        cat = rows['cat-key']
        self.assertEqual(cat['available']['version'], '3.0.0')
        self.assertIs(cat['update_available'], True)
        repo = rows['repo-key']
        self.assertEqual(repo['available']['version'], '4.0.0')
        self.assertEqual(repo['available']['revision'], 'd' * 40)

        # List-form catalog cache and shared-version different-sha detection.
        home = self.profile('delta')
        self.seed_plugin('delta-plugin', {'name': 'delta-plugin', 'version': '1.0.0'},
                         home=home)
        self.write_sidecar({'delta-plugin': self.row('delta-plugin', revision='rev-old')},
                           home=home)
        self.write_catalog([
            {'name': 'delta-plugin', 'version': '1.0.0', 'sha': 'e' * 40},
        ], home=home)
        listed = pu.list_bot_plugins('delta')
        self.assertIs(listed['catalog_cache_present'], True)
        plugin = listed['plugins'][0]
        self.assertEqual(plugin['available']['revision'], 'e' * 40)
        self.assertIs(plugin['update_available'], True)

        # Missing cache leaves availability empty and safe.
        self.assertFalse((self.profile('epsilon') / 'plugins').exists())
        self.assertIs(pu.list_bot_plugins('epsilon')['catalog_cache_present'], False)

    def test_list_catalog_bounds_malformed_and_untrusted(self):
        self.seed_plugin('alpha-plugin', {'requires_hermes': ''})
        self.write_sidecar({'alpha-plugin': self.row('alpha-plugin')})
        self.write_catalog(None, raw='{"entries": [ broken-cache-secret')
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(b.BridgeError, 'Invalid plugin catalog cache') as raised:
            b.list_bot_plugins('alpha')
        self.assertNotIn('broken-cache-secret', str(raised.exception))
        self.assertEqual(snapshot_tree(self.root), before)

        for raw in ('{"entries": [], "entries": []}', '42', '{"entries": "nope"}',
                    '{"entries": [1, {"name": "bad name"}]}'):
            with self.subTest(raw=raw):
                self.write_catalog(None, raw=raw)
                if raw.startswith('{"entries": [1'):
                    skipped = b.list_bot_plugins('alpha')
                    self.assertEqual(skipped['plugins'][0]['key'], 'alpha-plugin')
                    self.assertIsNone(skipped['plugins'][0]['available'])
                else:
                    with self.assertRaisesRegex(b.BridgeError, 'Invalid plugin catalog cache'):
                        b.list_bot_plugins('alpha')

        self.write_catalog({'entries': [
            None, {'name': 'bad name'},
            {'name': 'alpha-plugin', 'version': 'bad/version', 'sha': 'notsha',
             'requires_hermes': 'x' * 200},
        ]})
        sanitized = b.list_bot_plugins('alpha')['plugins'][0]
        self.assertEqual(sanitized['available']['version'], '')
        self.assertEqual(sanitized['available']['revision'], '')
        self.assertEqual(sanitized['available']['requires_hermes'], '')
        self.assertIsNone(sanitized['update_available'])

        with mock.patch.object(pu, 'MAX_CATALOG_ENTRIES', 2):
            self.write_catalog({'entries': [
                {'name': 'one', 'version': '1.0.0'},
                {'name': 'two', 'version': '1.0.0'},
                {'name': 'alpha-plugin', 'version': '9.0.0'},
            ]})
            truncated = b.list_bot_plugins('alpha')
        self.assertIn('catalog_cache_truncated', truncated['warnings'])
        self.assertIsNone(truncated['plugins'][0]['available'])

        with mock.patch.object(pu, 'MAX_CATALOG_BYTES', 10):
            self.write_catalog({'entries': []})
            with self.assertRaisesRegex(b.BridgeError, 'plugin catalog cache is too large'):
                b.list_bot_plugins('alpha')

        # Symlinked cache file is refused.
        cache_path = self.write_catalog({'entries': []})
        outside = self.root / 'outside-catalog.json'
        outside.write_text(json.dumps({'entries': []}))
        cache_path.unlink()
        cache_path.symlink_to(outside)
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(b.BridgeError, 'Refusing untrusted plugin catalog cache'):
            b.list_bot_plugins('alpha')
        self.assertEqual(snapshot_tree(self.root), before)

    def test_list_missing_plugins_dir_reports_catalog_and_no_duplicate_warnings(self):
        self.assertFalse((self.home / 'plugins').exists())
        self.write_catalog({'entries': []})
        before = snapshot_tree(self.root)
        listed = b.list_bot_plugins('alpha')
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertEqual(listed['plugins'], [])
        self.assertIs(listed['plugins_dir_present'], False)
        self.assertIs(listed['catalog_cache_present'], True)
        self.assertEqual(listed['warnings'], [])

        with mock.patch.object(pu, 'MAX_CATALOG_ENTRIES', 2):
            self.write_catalog({'entries': [
                {'name': 'one', 'version': '1.0.0'},
                {'name': 'two', 'version': '1.0.0'},
                {'name': 'three', 'version': '1.0.0'},
            ]})
            truncated = b.list_bot_plugins('alpha')
        self.assertEqual(truncated['warnings'].count('catalog_cache_truncated'), 1)

        self.write_catalog(None, raw='{"entries": [ broken-secret')
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(b.BridgeError, 'Invalid plugin catalog cache') as raised:
            b.list_bot_plugins('alpha')
        self.assertNotIn('broken-secret', str(raised.exception))
        self.assertEqual(snapshot_tree(self.root), before)

    def test_list_config_key_validation_rejects_empty_path_segments(self):
        self.seed_plugin('alpha-plugin', {
            'config_schema': {
                'ok.key': {'type': 'string'},
                'trailing.': {'type': 'string'},
                'a..b': {'type': 'string'},
            },
            'config_keys': ['ok.key', 'trailing.', 'a..b', '.leading'],
        })
        self.seed_plugin('under_score', {'name': None})
        rows = {row['key']: row for row in b.list_bot_plugins('alpha')['plugins']}
        plugin = rows['alpha-plugin']
        self.assertEqual(plugin['config_schema_keys'], ['ok.key'])
        self.assertEqual(plugin['config_keys'], ['ok.key'])
        self.assertEqual(rows['under_score']['name'], 'under_score')

    def test_list_manifest_validation_bounds_and_no_echo(self):
        child = self.seed_plugin('alpha-plugin', filename='plugin.yaml')
        (child / 'plugin.yaml').write_text('[1, 2]')
        with self.assertRaisesRegex(b.BridgeError, 'Invalid plugin manifest'):
            b.list_bot_plugins('alpha')

        (child / 'plugin.yaml').write_text('broken YAML secret-manifest-secret')
        with mock.patch.object(pu.wave6, 'load_config', return_value={}), \
                mock.patch.object(b, '_run_hermes', side_effect=ValueError('secret-manifest-secret')):
            with self.assertRaisesRegex(b.BridgeError, 'Invalid plugin manifest') as raised:
                b.list_bot_plugins('alpha')
        self.assertNotIn('secret-manifest-secret', str(raised.exception))

        child2 = self.seed_plugin('json-plugin', filename='plugin.json')
        (child2 / 'plugin.json').write_text('{"name": "x", "name": "dup-secret"}')
        with self.assertRaisesRegex(b.BridgeError, 'Invalid plugin manifest'):
            b.list_bot_plugins('alpha')
        (child2 / 'plugin.json').write_text('{"name": "x", "version": NaN}')
        with self.assertRaisesRegex(b.BridgeError, 'Invalid plugin manifest'):
            b.list_bot_plugins('alpha')
        (child2 / 'plugin.json').write_text('[1, 2, 3]')
        with self.assertRaisesRegex(b.BridgeError, 'Invalid plugin manifest'):
            b.list_bot_plugins('alpha')
        (child2 / 'plugin.json').write_text('[]')
        with self.assertRaisesRegex(b.BridgeError, 'Invalid plugin manifest'):
            b.list_bot_plugins('alpha')

        shutil.rmtree(child)
        shutil.rmtree(child2)
        self.seed_plugin('big-plugin', {'padding': 'x' * 2000})
        with mock.patch.object(pu, 'MAX_MANIFEST_BYTES', 64):
            with self.assertRaisesRegex(b.BridgeError, 'plugin manifest is too large'):
                b.list_bot_plugins('alpha')
        shutil.rmtree(self.plugins_dir() / 'big-plugin')

        # Invalid field values are sanitized instead of trusted.
        self.seed_plugin('sanitized', {
            'name': 'bad name', 'version': 'bad/version', 'kind': 'bogus',
            'capabilities': ['unknown.cap', 42, 'llm.session_fork'],
            'requires_env': ['bad name', {'name': 'GOOD_ENV'}, 7],
            'provides_tools': ['bad name', 'good_tool'],
            'provides_hooks': 'not-a-list',
            'config_schema': {'bad/key': {'type': 'string'}, 'ok.key': {'type': 'int'}},
            'config_keys': ['no_dot', 'ok.key', 5],
            'requires_hermes': 'x' * 300,
            'update_url': 'ftp://user:secret-host@example.test/file',
        })
        listed = {row['key']: row for row in b.list_bot_plugins('alpha')['plugins']}
        sanitized = listed['sanitized']
        self.assertEqual(sanitized['name'], 'sanitized')
        self.assertEqual(sanitized['version'], '')
        self.assertEqual(sanitized['kind'], 'standalone')
        self.assertEqual(sanitized['declared_capabilities'], ['llm.session_fork'])
        self.assertEqual(sanitized['requires_env'], ['GOOD_ENV'])
        self.assertEqual(sanitized['provides_tools'], ['good_tool'])
        self.assertEqual(sanitized['provides_hooks'], [])
        self.assertEqual(sanitized['config_schema_keys'], ['ok.key'])
        self.assertEqual(sanitized['config_schema_types'], {'ok.key': 'int'})
        self.assertEqual(sanitized['config_keys'], ['ok.key'])
        self.assertEqual(sanitized['requires_hermes'], '')
        self.assertEqual(sanitized['update_url'], '[REDACTED]')

        # Control characters and surrogates are bounded/sanitized without crashing.
        self.seed_plugin('control-plugin', {
            'name': 'bad\x00name', 'version': '1.0\x00', 'description': 'bad\ud800',
            'requires_hermes': 'bad\x00', 'update_url': 'https://example.test/a\x00',
        })
        control = {row['key']: row for row in b.list_bot_plugins('alpha')['plugins']}
        bounded = control['control-plugin']
        self.assertEqual(bounded['name'], 'control-plugin')
        self.assertEqual(bounded['version'], '')
        self.assertEqual(bounded['description'], '')
        self.assertEqual(bounded['requires_hermes'], '')
        self.assertEqual(bounded['update_url'], '[REDACTED]')
        shutil.rmtree(self.plugins_dir() / 'control-plugin')

    def test_list_sidecar_validation_untrusted_and_bounds(self):
        child = self.seed_plugin('alpha-plugin')
        sidecar = self.plugins_dir() / '.install-metadata.json'
        for raw in ('{"alpha-plugin": {"pinned": true}, broken-secret',
                    '{"alpha-plugin": {"pinned": true}, "alpha-plugin": {}}',
                    '[]', '{"alpha-plugin": "not-a-dict"}',
                    '{"": {"pinned": true}}',
                    '{"' + 'k' * 129 + '": {}}'):
            with self.subTest(raw=raw):
                sidecar.write_text(raw)
                with self.assertRaisesRegex(b.BridgeError, 'Invalid plugin install metadata') as raised:
                    b.list_bot_plugins('alpha')
                self.assertNotIn('broken-secret', str(raised.exception))

        sidecar.write_text(json.dumps({'alpha-plugin': {}}))
        with mock.patch.object(pu, 'MAX_SIDECAR_BYTES', 10):
            with self.assertRaisesRegex(b.BridgeError, 'plugin install metadata is too large'):
                b.list_bot_plugins('alpha')

        sidecar.write_bytes(b'\xff\xfe')
        with self.assertRaisesRegex(b.BridgeError, 'Invalid plugin install metadata'):
            b.list_bot_plugins('alpha')

        outside = self.root / 'outside-sidecar.json'
        outside.write_text(json.dumps({'alpha-plugin': {'pinned': True}}))
        sidecar.unlink()
        sidecar.symlink_to(outside)
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(b.BridgeError, 'Refusing untrusted plugin install metadata'):
            b.list_bot_plugins('alpha')
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertEqual(outside.read_text(), json.dumps({'alpha-plugin': {'pinned': True}}))

        sidecar.unlink()
        os.link(outside, sidecar)
        with self.assertRaisesRegex(b.BridgeError, 'Refusing untrusted plugin install metadata'):
            b.list_bot_plugins('alpha')
        sidecar.unlink()
        self.assertTrue(child.exists())

    def test_list_skips_symlink_hidden_nondirs_and_missing_manifest(self):
        self.seed_plugin('good-plugin')
        root = self.plugins_dir()
        outside = self.root / 'outside-plugin'
        outside.mkdir()
        (outside / 'plugin.json').write_text(json.dumps(self.manifest(name='outside')))
        (root / 'linked-plugin').symlink_to(outside, target_is_directory=True)
        (root / '.hidden-plugin').mkdir()
        (root / 'empty-dir').mkdir()
        (root / 'bad name').mkdir()
        (root / 'regular-file').write_text('not a dir')
        os.mkfifo(root / 'fifo-entry')
        before = snapshot_tree(self.root)
        result = b.list_bot_plugins('alpha')
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertEqual([row['key'] for row in result['plugins']], ['good-plugin'])
        self.assertIn('skipped_symlink_plugin_dir', result['warnings'])
        self.assertIn('skipped_dir_without_manifest', result['warnings'])

    def test_list_plugin_limit_500_bound(self):
        root = self.plugins_dir()
        self.seed_plugin('p000')
        for index in range(1, 501):
            (root / f'p{index:03d}').mkdir()
        result = b.list_bot_plugins('alpha')
        self.assertIn('plugin_limit_reached', result['warnings'])
        self.assertEqual([row['key'] for row in result['plugins']], ['p000'])
        self.assertNotIn('p500', [row['key'] for row in result['plugins']])

    def test_list_policy_read_allowed_denied_bot_tier_and_invalid(self):
        self.seed_plugin('alpha-plugin', {
            'description': 'Bearer desc-secret-111 token=desc-secret-222',
        }, filename='plugin.yaml')
        self.write_sidecar({'alpha-plugin': self.row(
            'alpha-plugin', source='https://user:src-secret-111@example.test/a.git')})
        self.seed_config_plugins({'enabled': ['alpha-plugin']})

        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        before = snapshot_tree(self.root)
        allowed = b.list_bot_plugins('alpha')
        self.assertIs(allowed['policy_active'], True)
        self.assertEqual(allowed['count'], 1)
        self.assert_no_secrets(allowed)
        self.assertEqual(snapshot_tree(self.root), before)

        self.policy(allowed_bots=['beta'], allowed_tiers=['read', 'operate'])
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(
                b.BridgeError, 'Policy denies access to this bot') as raised:
            b.list_bot_plugins('alpha')
        self.assert_no_secrets(str(raised.exception))
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

        self.policy(allowed_bots=['alpha'], allowed_tiers={'alpha': ['operate']})
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(
                b.BridgeError, 'Policy denies the requested tier: read') as raised:
            b.list_bot_plugins('alpha')
        self.assert_no_secrets(str(raised.exception))
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

        for bot in ('beta', 'does-not-exist'):
            with self.subTest(bot=bot):
                before = snapshot_tree(self.root)
                with self.assertRaisesRegex(
                        b.BridgeError, 'Policy denies access to this bot'):
                    b.list_bot_plugins(bot)
                self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

        (b.BASE / 'policy.json').write_text('{}')
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(
                b.BridgeError, 'Invalid policy file; access denied'):
            b.list_bot_plugins('alpha')
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

    def test_list_readonly_no_writes_audit_network_or_subprocess(self):
        self.seed_plugin('alpha-plugin', filename='plugin.json', git=True)
        self.write_sidecar({'alpha-plugin': self.row('alpha-plugin')})
        self.write_catalog({'entries': [
            {'name': 'alpha-plugin', 'version': '2.0.0', 'sha': 'a' * 40},
        ]})
        before = snapshot_tree(self.root)
        audit_before = (b.BASE / 'audit.jsonl').exists()
        with mock.patch.object(pu.wave6, 'load_config', return_value={'plugins': {}}), \
                mock.patch.object(b, '_run_hermes', side_effect=AssertionError('hermes run')), \
                mock.patch.object(b, '_api', new=mock.AsyncMock(side_effect=AssertionError('network'))), \
                mock.patch('subprocess.run', side_effect=AssertionError('subprocess')):
            result = b.list_bot_plugins('alpha')
        self.assertEqual(result['count'], 1)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertEqual((b.BASE / 'audit.jsonl').exists(), audit_before)
        self.assertFalse((self.home / '.bridge.lock').exists())

    # ------------------------------------------------------------------ preview
    def test_preview_missing_dir_plugin_and_no_catalog_safe(self):
        before = snapshot_tree(self.root)
        missing = b.preview_plugin_update('alpha', 'alpha-plugin')
        self.assertEqual(missing['bot'], 'alpha')
        self.assertEqual(missing['plugin'], 'alpha-plugin')
        self.assertIs(missing['found'], False)
        self.assertEqual(missing['code'], 'plugin_not_found')
        self.assertIs(missing['applied'], False)
        self.assertIs(missing['would_apply'], False)
        self.assertIs(missing['read_only'], True)
        self.assertIs(missing['writes_performed'], False)
        self.assertIs(missing['approval_required'], True)
        self.assertEqual(missing['model_calls'], 0)
        self.assertEqual(missing['network_calls'], 0)
        self.assertEqual(missing['warnings'], [])
        self.assertIs(missing['policy_active'], False)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

        self.seed_plugin('alpha-plugin', {'requires_hermes': ''})
        self.write_sidecar({'alpha-plugin': self.row('alpha-plugin')})
        before = snapshot_tree(self.root)
        result = b.preview_plugin_update('alpha', 'alpha-plugin')
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assertIs(result['found'], True)
        self.assertEqual(result['plugin'], 'alpha-plugin')
        self.assertEqual(result['plugin_key'], 'alpha-plugin')
        self.assertEqual(result['plugin_name'], 'alpha-plugin')
        self.assertEqual(result['current_version'], '1.0.0')
        self.assertIsNone(result['available_version'])
        self.assertIsNone(result['available'])
        self.assertEqual(result['available_revision'], '')
        self.assertIsNone(result['candidate_source'])
        self.assertEqual(result['current_revision'], 'rev-0001')
        self.assertEqual(result['revision'], 'rev-0001')
        self.assertEqual(result['pin'], result['pin_before'])
        self.assertEqual(result['pin_before'], result['pin_after'])
        self.assertIs(result['pin_preserved'], True)
        self.assertEqual(result['provenance'], 'git')
        self.assertEqual(result['holds'], [])
        self.assertIs(result['would_block_update'], False)
        self.assertIsNone(result['update_available'])
        self.assertIs(result['permissions_change_unknown'], True)
        self.assertIn('candidate_capabilities_unknown', result['warnings'])
        self.assertIn('permission_expansion_unknown', result['warnings'])
        self.assertIs(result['permission_expansion'], False)
        self.assertEqual(result['expanded_permissions'], [])
        self.assertEqual(result['pending_grants'], [])
        self.assertEqual(result['permission_diff'], {
            'added': [], 'removed': [], 'unchanged': ['llm.session_fork'],
            'newly_required_grants': [],
        })
        self.assertIs(result['application']['supported'], False)
        self.assertIs(result['application']['requires_explicit_approval'], True)
        self.assertIs(result['application']['downloads_performed'], False)
        self.assertIs(result['application']['restart_performed'], False)
        self.assertIs(result['approval_required'], True)
        self.assertIs(result['would_apply'], False)
        self.assertIs(result['applied'], False)
        self.assertIs(result['update_applied'], False)
        self.assertIs(result['dry_run'], True)
        self.assertIs(result['read_only'], True)
        self.assertIs(result['writes_performed'], False)
        self.assertEqual(result['model_calls'], 0)
        self.assertEqual(result['network_calls'], 0)
        self.assertIs(result['downloads_performed'], False)
        self.assertIs(result['restart_performed'], False)
        self.assertIs(result['reload_requirements']['live_restart_performed'], False)
        self.assertIs(result['config_impact']['existing_config_preserved'], True)
        self.assertIs(result['config_impact']['writes_performed'], False)

        # Existing directory without a manifest is still not found.
        (self.plugins_dir() / 'empty_plugin').mkdir()
        snap = snapshot_tree(self.root)
        self.assertEqual(pu.preview_plugin_update('alpha', 'empty_plugin')['code'],
                         'plugin_not_found')
        self.assertEqual(snapshot_tree(self.root), snap)

    def test_preview_catalog_cache_unknown_permissions_and_pin_preserved(self):
        self.seed_plugin('alpha-plugin')
        self.write_sidecar({'alpha-plugin': self.row('alpha-plugin', pinned=True)})
        self.write_catalog({'entries': [
            {'name': 'alpha-plugin', 'version': '2.0.0', 'sha': 'f' * 40,
             'requires_hermes': '>=1.0.0'},
        ]})
        before = snapshot_tree(self.root)
        result = b.preview_plugin_update('alpha', 'alpha-plugin')
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assertEqual(result['candidate_source'], 'local_catalog_cache')
        self.assertEqual(result['available'], {
            'version': '2.0.0', 'revision': 'f' * 40,
            'source': 'local_catalog_cache', 'requires_hermes': '>=1.0.0',
        })
        self.assertEqual(result['available_version'], '2.0.0')
        self.assertEqual(result['available_revision'], 'f' * 40)
        self.assertIs(result['update_available'], True)
        self.assertEqual(result['pin_before'], result['pin_after'])
        self.assertIs(result['pin_before']['pinned'], True)
        self.assertIs(result['pin_preserved'], True)
        self.assertEqual(result['pin']['pin_revision'], 'rev-0001')
        self.assertIn('pinned', result['holds'])
        self.assertIn('requires_hermes', result['holds'])
        self.assertIs(result['would_block_update'], True)
        self.assertIs(result['permissions_change_unknown'], True)
        self.assertIs(result['permission_expansion'], False)
        self.assertEqual(result['expanded_permissions'], [])
        self.assertEqual(result['pending_grants'], [])
        self.assertIn('candidate_capabilities_unknown', result['warnings'])
        self.assertIn('permission_expansion_unknown', result['warnings'])
        self.assertIs(result['writes_performed'], False)
        self.assertIs(result['applied'], False)
        self.assertIs(result['update_applied'], False)
        self.assertIs(result['would_apply'], False)

    def test_preview_candidate_expanded_permissions_pending_grants_and_diff(self):
        self.seed_plugin('alpha-plugin', {
            'requires_hermes': '',
            'capabilities': ['llm.session_fork', 'gateway.platform_actions'],
        })
        self.seed_config_plugins({'entries': {
            'alpha-plugin': {'granted_capabilities': ['llm.session_fork']},
        }})
        self.write_sidecar({'alpha-plugin': self.row('alpha-plugin', pinned=False)})
        candidate = {
            'version': '2.0.0',
            'revision': 'a' * 40,
            'capabilities': ['llm.session_fork', 'tools.override'],
            'description': 'Expanded candidate',
        }
        before = snapshot_tree(self.root)
        result = b.preview_plugin_update('alpha', 'alpha-plugin', candidate)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assertEqual(result['current_version'], '1.0.0')
        self.assertEqual(result['available_version'], '2.0.0')
        self.assertEqual(result['available_revision'], 'a' * 40)
        self.assertEqual(result['candidate_source'], 'caller_candidate')
        self.assertEqual(result['available'], {
            'version': '2.0.0', 'revision': 'a' * 40,
            'source': 'caller_candidate', 'requires_hermes': '',
        })
        self.assertIs(result['update_available'], True)
        self.assertEqual(result['pin_before'], result['pin_after'])
        self.assertIs(result['pin_before']['pinned'], False)
        self.assertEqual(result['holds'], [])
        self.assertIs(result['would_block_update'], False)
        self.assertIs(result['permissions_change_unknown'], False)
        self.assertIs(result['permission_expansion'], True)
        self.assertEqual(result['expanded_permissions'], ['tools.override'])
        self.assertEqual(result['pending_grants'], ['tools.override'])
        self.assertEqual(result['permission_diff'], {
            'added': ['tools.override'],
            'removed': ['gateway.platform_actions'],
            'unchanged': ['llm.session_fork'],
            'newly_required_grants': ['tools.override'],
        })
        self.assertIn('capability_descriptions', result)
        self.assertIn('tools.override', result['capability_descriptions'])
        self.assertIn('Replace built-in tools',
                      result['capability_descriptions']['tools.override'])
        self.assertEqual(set(result['capability_descriptions']),
                         {'tools.override', 'llm.session_fork',
                          'gateway.platform_actions'})
        self.assertEqual(result['warnings'], [])
        self.assertIs(result['application']['supported'], False)
        self.assertIs(result['approval_required'], True)
        self.assertIs(result['applied'], False)
        self.assertIs(result['update_applied'], False)
        self.assertIs(result['writes_performed'], False)
        self.assertIs(result['downloads_performed'], False)
        self.assertIs(result['restart_performed'], False)
        self.assertEqual(result['model_calls'], 0)
        self.assertEqual(result['network_calls'], 0)

        # A candidate's Hermes version requirement is surfaced as a hold.
        held = b.preview_plugin_update('alpha', 'alpha-plugin', dict(
            candidate, requires_hermes='>=2.0.0'))
        self.assertEqual(held['requires_hermes'], '>=2.0.0')
        self.assertIn('requires_hermes', held['holds'])
        self.assertIs(held['would_block_update'], True)
        self.assertEqual(snapshot_tree(self.root), before)

    def test_preview_older_candidate_version_is_not_reported_as_update(self):
        self.seed_plugin('alpha-plugin', {'requires_hermes': ''})
        self.write_sidecar({'alpha-plugin': self.row('alpha-plugin', revision='rev-0001')})
        self.write_catalog({'entries': [{
            'name': 'alpha-plugin', 'version': '0.9.0', 'sha': 'd' * 40,
        }]})
        before = snapshot_tree(self.root)
        catalog = b.preview_plugin_update('alpha', 'alpha-plugin')
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertEqual(catalog['available_version'], '0.9.0')
        self.assertIs(catalog['update_available'], False)

        candidate = b.preview_plugin_update('alpha', 'alpha-plugin', {
            'version': '0.9.0', 'revision': 'e' * 40,
        })
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertEqual(candidate['available_version'], '0.9.0')
        self.assertIs(candidate['update_available'], False)
        self.assertIs(candidate['applied'], False)
        self.assertIs(candidate['writes_performed'], False)

    def test_preview_candidate_removed_permissions_and_unknown_caps_warning(self):
        self.seed_plugin('alpha-plugin', {
            'capabilities': ['llm.session_fork', 'conversation.cards'],
        })
        self.write_sidecar({'alpha-plugin': self.row('alpha-plugin')})
        before = snapshot_tree(self.root)
        removed = b.preview_plugin_update('alpha', 'alpha-plugin', {
            'version': '2.0.0',
            'capabilities': ['llm.session_fork'],
        })
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertIs(removed['permissions_change_unknown'], False)
        self.assertIs(removed['permission_expansion'], False)
        self.assertEqual(removed['expanded_permissions'], [])
        self.assertEqual(removed['pending_grants'], ['llm.session_fork'])
        self.assertEqual(removed['permission_diff']['removed'], ['conversation.cards'])
        self.assertEqual(removed['permission_diff']['added'], [])
        self.assertEqual(removed['permission_diff']['newly_required_grants'], [])

        unknown = b.preview_plugin_update('alpha', 'alpha-plugin', {'version': '2.0.0'})
        self.assertIs(unknown['permissions_change_unknown'], True)
        self.assertIs(unknown['permission_expansion'], False)
        self.assertIn('candidate_capabilities_unknown', unknown['warnings'])
        self.assertIn('permission_expansion_unknown', unknown['warnings'])

    def test_preview_candidate_config_env_schema_impact_warnings(self):
        self.seed_plugin('alpha-plugin', {
            'requires_env': ['OLD_ENV'],
            'config_schema': {'old.key': {'type': 'string'}},
            'config_keys': ['old.plain'],
            'provides_tools': [], 'provides_hooks': [], 'requires_hermes': '',
        })
        self.write_sidecar({'alpha-plugin': self.row('alpha-plugin')})
        candidate = {
            'version': '1.0.0',
            'capabilities': ['llm.session_fork'],
            'requires_env': ['NEW_ENV'],
            'config_schema_keys': ['new.key'],
            'config_keys': ['new.plain'],
        }
        before = snapshot_tree(self.root)
        result = b.preview_plugin_update('alpha', 'alpha-plugin', candidate)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertIs(result['permission_expansion'], True)
        self.assertEqual(result['config_impact'], {
            'config_keys_added': ['new.plain'],
            'config_keys_removed': ['old.plain'],
            'requires_env_added': ['NEW_ENV'],
            'requires_env_removed': ['OLD_ENV'],
            'config_schema_keys_added': ['new.key'],
            'config_schema_keys_removed': ['old.key'],
            'existing_config_preserved': True,
            'writes_performed': False,
            'note': 'Preview only; existing pin, plugin files, and configuration are preserved.',
        })
        self.assertIs(result['writes_performed'], False)
        self.assertIs(result['applied'], False)
        self.assertIs(result['reload_requirements']['live_restart_performed'], False)

    def test_preview_env_only_change_reports_config_reload_requirement(self):
        self.seed_plugin('alpha-plugin', {
            'kind': 'standalone', 'capabilities': [], 'requires_env': [],
            'provides_tools': [], 'provides_hooks': [], 'config_schema': {},
            'config_keys': [], 'requires_hermes': '',
        })
        self.write_sidecar({'alpha-plugin': self.row('alpha-plugin')})
        before = snapshot_tree(self.root)
        result = b.preview_plugin_update('alpha', 'alpha-plugin', {
            'requires_env': ['NEW_ENV'],
        })
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertEqual(result['config_impact']['requires_env_added'], ['NEW_ENV'])
        reload_req = result['reload_requirements']
        self.assertIs(reload_req['gateway_reload_recommended'], True)
        self.assertIs(reload_req['restart_required'], False)
        self.assertTrue(any('configuration changes' in reason
                            for reason in reload_req['reasons']))

    def test_preview_reload_requirements_kinds_tools_hooks_mcp_config(self):
        base = {
            'kind': 'standalone', 'capabilities': [], 'requires_env': [],
            'provides_tools': [], 'provides_hooks': [], 'config_schema': {},
            'config_keys': [], 'requires_hermes': '',
        }
        cases = [
            ('p-backend', dict(base),
             {'kind': 'backend', 'capabilities': []},
             {'restart_required': True, 'gateway_reload_recommended': False,
              'next_session_required': False, 'mcp_reload_required': False,
              'reason_includes': 'gateway restart', 'exact_reasons': True}),
            ('p-platform', dict(base, kind='platform'),
             {'capabilities': []},
             {'restart_required': True, 'gateway_reload_recommended': False,
              'next_session_required': False, 'mcp_reload_required': False,
              'reason_includes': 'gateway restart', 'exact_reasons': True}),
            ('p-model', dict(base, kind='model-provider'),
             {'capabilities': []},
             {'restart_required': True, 'gateway_reload_recommended': False,
              'next_session_required': False, 'mcp_reload_required': False,
              'reason_includes': 'gateway restart', 'exact_reasons': True}),
            ('p-tools', dict(base, provides_tools=['alpha_tool']),
             {'capabilities': []},
             {'restart_required': False, 'gateway_reload_recommended': False,
              'next_session_required': True, 'mcp_reload_required': False,
              'reason_includes': 'tools', 'exact_reasons': True}),
            ('p-hooks', dict(base, provides_hooks=['alpha_hook']),
             {'capabilities': []},
             {'restart_required': False, 'gateway_reload_recommended': True,
              'next_session_required': False, 'mcp_reload_required': False,
              'reason_includes': 'hooks', 'exact_reasons': True}),
            ('p-mcp', dict(base),
             {'capabilities': []},
             {'restart_required': False, 'gateway_reload_recommended': False,
              'next_session_required': False, 'mcp_reload_required': True,
              'reason_includes': 'MCP', 'exact_reasons': True}),
            ('p-config', dict(base),
             {'capabilities': [], 'config_keys': ['new.plain']},
             {'restart_required': False, 'gateway_reload_recommended': True,
              'next_session_required': True, 'mcp_reload_required': False,
              'reason_includes': 'configuration changes', 'exact_reasons': False}),
            ('p-plain', dict(base),
             {'capabilities': []},
             {'restart_required': False, 'gateway_reload_recommended': False,
              'next_session_required': True, 'mcp_reload_required': False,
              'reason_includes': 'new session', 'exact_reasons': True}),
        ]
        for key, manifest, candidate, expected in cases:
            with self.subTest(key=key):
                if key == 'p-mcp':
                    self.seed_plugin(key, manifest, mcp_servers={'srv': {'command': 'x'}})
                else:
                    self.seed_plugin(key, manifest)
                result = pu.preview_plugin_update('alpha', key, candidate)
                reload_req = result['reload_requirements']
                for flag in ('restart_required', 'gateway_reload_recommended',
                             'next_session_required', 'mcp_reload_required'):
                    self.assertIs(reload_req[flag], expected[flag], (key, flag))
                self.assertIs(reload_req['live_restart_performed'], False)
                self.assertIs(result['application']['restart_performed'], False)
                self.assertIs(result['restart_performed'], False)
                reasons = reload_req['reasons']
                self.assertTrue(any(expected['reason_includes'] in reason for reason in reasons),
                                (key, reasons))
                self.assertLessEqual(len(reasons), 20)
        before = snapshot_tree(self.root)
        pu.preview_plugin_update('alpha', 'p-plain', {'capabilities': []})
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

    def test_preview_candidate_validation_rejects_bad_values_and_sizes(self):
        self.seed_plugin('alpha-plugin')
        before = snapshot_tree(self.root)
        long_name = 'a' * 120
        oversized = {
            'provides_tools': [f't{index:03d}-{long_name}' for index in range(200)],
            'provides_hooks': [f'h{index:03d}-{long_name}' for index in range(200)],
            'requires_env': [f'E{index:03d}_{"A" * 112}' for index in range(200)],
        }
        invalid = [
            ('bad-top', 'x', 'mapping or null'),
            ('bad-list', [], 'mapping or null'),
            ('bad-int', 7, 'mapping or null'),
            ('unknown-key', {'extra': 1}, 'unsupported field'),
            ('bad-version-empty', {'version': ''}, 'Invalid candidate version'),
            ('bad-version', {'version': 'bad/1'}, 'Invalid candidate version'),
            ('bad-version-type', {'version': 1}, 'Invalid candidate version'),
            ('bad-revision', {'revision': 'short'}, 'Invalid candidate revision'),
            ('bad-sha', {'sha': 'z' * 40}, 'Invalid candidate revision'),
            ('bad-revision-type', {'revision': 1}, 'Invalid candidate revision'),
            ('disagree', {'revision': 'a' * 40, 'sha': 'b' * 40},
             'Candidate revision and sha disagree'),
            ('caps-type', {'capabilities': 'x'}, 'Invalid candidate capabilities'),
            ('caps-item', {'capabilities': [1]}, 'Invalid candidate capabilities'),
            ('caps-unknown', {'capabilities': ['unknown.cap']}, 'Unknown capability id'),
            ('caps-control', {'capabilities': ['llm.session_fork\x00']},
             'Invalid candidate capabilities'),
            ('caps-many', {'capabilities': ['llm.session_fork'] * 101},
             'Invalid candidate capabilities'),
            ('env-bad', {'requires_env': ['bad name']}, 'Invalid candidate requires_env'),
            ('env-type', {'requires_env': 'x'}, 'Invalid candidate requires_env'),
            ('tools-bad', {'provides_tools': ['bad name']}, 'Invalid candidate provides_tools'),
            ('hooks-bad', {'provides_hooks': ['bad name']}, 'Invalid candidate provides_hooks'),
            ('kind-bad', {'kind': 'bogus'}, 'Invalid candidate kind'),
            ('schema-bad', {'config_schema_keys': ['bad key']},
             'Invalid candidate config_schema_keys'),
            ('schema-dotdot', {'config_schema_keys': ['a..b']},
             'Invalid candidate config_schema_keys'),
            ('schema-trailing-dot', {'config_schema_keys': ['a.']},
             'Invalid candidate config_schema_keys'),
            ('keys-bad', {'config_keys': ['bad key']}, 'Invalid candidate config_keys'),
            ('keys-dotdot', {'config_keys': ['a..b']}, 'Invalid candidate config_keys'),
            ('keys-nodot', {'config_keys': ['nodot']}, 'Invalid candidate config_keys'),
            ('keys-trailing-dot', {'config_keys': ['a.']}, 'Invalid candidate config_keys'),
            ('schema-many', {'config_schema_keys': ['k'] * 201},
             'Invalid candidate config_schema_keys'),
            ('hermes-long', {'requires_hermes': 'x' * 129},
             'Invalid candidate requires_hermes'),
            ('hermes-control', {'requires_hermes': 'bad\x00'},
             'Invalid candidate requires_hermes'),
            ('url-long', {'update_url': 'https://x.test/' + 'a' * 2050},
             'Invalid candidate update_url'),
            ('url-control', {'update_url': 'https://x.test/\x00'},
             'Invalid candidate update_url'),
            ('url-scheme', {'update_url': 'ftp://example.test/feed'},
             'Invalid candidate update_url'),
            ('url-relative', {'update_url': 'example.test/feed'},
             'Invalid candidate update_url'),
            ('url-no-host', {'update_url': 'https:///feed'},
             'Invalid candidate update_url'),
            ('url-backslash', {'update_url': 'https://example.test\\evil/feed'},
             'Invalid candidate update_url'),
            ('url-bad-port', {'update_url': 'https://example.test:bad/feed'},
             'Invalid candidate update_url'),
            ('mcp-type', {'mcp_servers': 'x'}, 'Invalid candidate mcp_servers'),
            ('mcp-bad', {'mcp_servers': ['bad name']}, 'Invalid candidate mcp_servers'),
            ('desc-long', {'description': 'x' * 1001}, 'Invalid candidate description'),
            ('desc-control', {'description': 'bad\x00'}, 'Invalid candidate description'),
            ('desc-surrogate', {'description': '\ud800'}, 'Invalid candidate description'),
            ('desc-type', {'description': 1}, 'Invalid candidate description'),
            ('oversized', oversized, 'Candidate metadata is too large'),
        ]
        for label, candidate, message in invalid:
            with self.subTest(label=label):
                with self.assertRaisesRegex(b.BridgeError, message) as raised:
                    pu.preview_plugin_update('alpha', 'alpha-plugin', candidate)
                self.assert_no_secrets(str(raised.exception))
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

    def test_preview_candidate_redacts_and_update_url_never_fetched(self):
        self.seed_plugin('alpha-plugin', {
            'description': 'Installed Bearer desc-secret-111 token=desc-secret-222',
            'requires_hermes': '',
        }, filename='plugin.json')
        self.write_sidecar({'alpha-plugin': self.row(
            'alpha-plugin',
            source='https://user:src-secret-111@example.test/org/repo.git?token=src-query-secret-111',
        )})
        candidate = {
            'capabilities': ['llm.session_fork'],
            'description': ('Updated Bearer cand-desc-secret-111 token=cand-desc-secret-222'),
            'update_url': ('https://user:cand-url-secret-111@example.test/changed.git'
                           '?token=cand-query-secret-111'),
        }
        before = snapshot_tree(self.root)
        with mock.patch.object(pu.wave6, 'load_config', return_value={'plugins': {}}), \
                mock.patch.object(b, '_run_hermes', side_effect=AssertionError('subprocess')), \
                mock.patch.object(b, '_api', new=mock.AsyncMock(side_effect=AssertionError('network'))), \
                mock.patch('subprocess.run', side_effect=AssertionError('subprocess')):
            result = b.preview_plugin_update('alpha', 'alpha-plugin', candidate)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assert_no_secrets(result)
        self.assertIs(result['update_url_mismatch'], True)
        self.assertEqual(result['needs_fixing'], 'saved and manifest update_url differ')
        self.assertIn('needs_fixing_update_url', result['holds'])
        self.assertIs(result['would_block_update'], True)
        self.assertEqual(result['pin']['source_redacted'], 'https://example.test/org/repo.git')
        self.assertEqual(result['writes_performed'], False)
        self.assertEqual(result['network_calls'], 0)

    def test_preview_invalid_plugin_ids_and_ambiguous_name_lookup(self):
        self.seed_plugin('dir-key', {'name': 'display-name'})
        before = snapshot_tree(self.root)
        result = b.preview_plugin_update('alpha', 'display-name')
        self.assertIs(result['found'], True)
        self.assertEqual(result['plugin'], 'dir-key')
        self.assertEqual(result['plugin_key'], 'dir-key')
        self.assertEqual(result['plugin_name'], 'display-name')
        self.assertEqual(snapshot_tree(self.root), before)

        self.seed_plugin('dup-one', {'name': 'dupe'})
        self.seed_plugin('dup-two', {'name': 'dupe'})
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(b.BridgeError, 'Ambiguous plugin identifier'):
            b.preview_plugin_update('alpha', 'dupe')
        self.assertEqual(snapshot_tree(self.root), before)

        for plugin in ('', '../escape', '/root', 'a/../b', 'a\\\\b', 'a//b', '.hidden',
                       'a/b/', 'a/./b', None, 123, 'x' * 129):
            with self.subTest(plugin=plugin):
                with self.assertRaises(b.BridgeError):
                    pu.preview_plugin_update('alpha', plugin)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertEqual(pu.preview_plugin_update('alpha', 'missing/plugin')['code'],
                         'plugin_not_found')
        self.assertEqual(snapshot_tree(self.root), before)

    def test_preview_policy_success_denied_bot_tier_invalid_no_writes(self):
        self.seed_plugin('alpha-plugin', {
            'description': 'Bearer desc-secret-111 token=desc-secret-222',
        }, filename='plugin.yaml')
        self.write_sidecar({'alpha-plugin': self.row(
            'alpha-plugin',
            source='https://user:src-secret-111@example.test/a.git',
        )})

        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        before = snapshot_tree(self.root)
        allowed = b.preview_plugin_update('alpha', 'alpha-plugin')
        self.assertIs(allowed['policy_active'], True)
        self.assertIs(allowed['found'], True)
        self.assert_no_secrets(allowed)
        self.assertEqual(snapshot_tree(self.root), before)

        self.policy(allowed_bots=['beta'], allowed_tiers=['read', 'operate'])
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(
                b.BridgeError, 'Policy denies access to this bot') as raised:
            b.preview_plugin_update('alpha', 'alpha-plugin')
        self.assert_no_secrets(str(raised.exception))
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

        self.policy(allowed_bots=['alpha'], allowed_tiers={'alpha': ['operate']})
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(
                b.BridgeError, 'Policy denies the requested tier: read') as raised:
            b.preview_plugin_update('alpha', 'alpha-plugin')
        self.assert_no_secrets(str(raised.exception))
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

        for bot in ('default', '../alpha', 'alpha/../beta', 123):
            with self.subTest(bot=bot):
                with self.assertRaises(b.BridgeError):
                    pu.preview_plugin_update(bot, 'alpha-plugin')

        (b.BASE / 'policy.json').write_text('{}')
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(
                b.BridgeError, 'Invalid policy file; access denied'):
            b.preview_plugin_update('alpha', 'alpha-plugin')
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

    def test_preview_untrusted_plugins_sidecar_manifest_catalog_fail_closed(self):
        root = self.plugins_dir()
        outside = self.root / 'outside'
        outside.mkdir()
        (outside / 'plugin.json').write_text(json.dumps(self.manifest(name='outside')))
        link_plugin = root / 'linked-plugin'
        link_plugin.symlink_to(outside, target_is_directory=True)
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(b.BridgeError, 'Refusing untrusted plugin directory'):
            pu.preview_plugin_update('alpha', 'linked-plugin')
        self.assertEqual(snapshot_tree(self.root), before)

        child = self.seed_plugin('alpha-plugin')
        self.write_sidecar({'alpha-plugin': self.row('alpha-plugin')})
        manifest_path = child / 'plugin.json'
        original_manifest = manifest_path.read_bytes()
        manifest_path.unlink()
        outside_manifest = self.root / 'outside-manifest.json'
        outside_manifest.write_bytes(original_manifest)
        manifest_path.symlink_to(outside_manifest)
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(b.BridgeError, 'Refusing untrusted plugin manifest'):
            pu.preview_plugin_update('alpha', 'alpha-plugin')
        self.assertEqual(snapshot_tree(self.root), before)
        manifest_path.unlink()
        os.link(outside_manifest, manifest_path)
        with self.assertRaisesRegex(b.BridgeError, 'Refusing untrusted plugin manifest'):
            pu.preview_plugin_update('alpha', 'alpha-plugin')
        manifest_path.unlink()
        os.mkfifo(manifest_path)
        with self.assertRaisesRegex(b.BridgeError, 'Refusing untrusted plugin manifest'):
            pu.preview_plugin_update('alpha', 'alpha-plugin')
        manifest_path.unlink()
        manifest_path.write_bytes(original_manifest)

        sidecar = root / '.install-metadata.json'
        sidecar.unlink()
        outside_sidecar = self.root / 'outside-sidecar.json'
        outside_sidecar.write_text(json.dumps({'alpha-plugin': self.row('alpha-plugin')}))
        sidecar.symlink_to(outside_sidecar)
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(b.BridgeError, 'Refusing untrusted plugin install metadata'):
            pu.preview_plugin_update('alpha', 'alpha-plugin')
        self.assertEqual(snapshot_tree(self.root), before)
        sidecar.unlink()
        sidecar.write_text(json.dumps({'alpha-plugin': self.row('alpha-plugin')}))

        cache = self.write_catalog({'entries': []})
        cache.unlink()
        outside_catalog = self.root / 'outside-catalog.json'
        outside_catalog.write_text('{"entries": []}')
        cache.symlink_to(outside_catalog)
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(b.BridgeError, 'Refusing untrusted plugin catalog cache'):
            pu.preview_plugin_update('alpha', 'alpha-plugin')
        self.assertEqual(snapshot_tree(self.root), before)

        # Symlinked plugins directory itself is refused for all entry points.
        cache.unlink()
        plugins = self.home / 'plugins'
        external_plugins = self.root / 'external-plugins'
        external_plugins.mkdir()
        plugins.rename(self.root / 'saved-plugins')
        plugins.symlink_to(external_plugins, target_is_directory=True)
        before = snapshot_tree(self.root)
        for operation in (
            lambda: pu.list_bot_plugins('alpha'),
            lambda: pu.preview_plugin_update('alpha', 'alpha-plugin'),
            lambda: pu.set_plugin_update_pin('alpha', 'alpha-plugin'),
        ):
            with self.assertRaises(b.BridgeError):
                operation()
        self.assertEqual(list(external_plugins.iterdir()), [])
        self.assertEqual(snapshot_tree(self.root), before)

    # ------------------------------------------------------------------ set pin preview
    def test_set_pin_preview_dry_run_no_writes_audit_sidecar_lock(self):
        self.seed_plugin('alpha-plugin')
        sidecar = self.write_sidecar({
            'alpha-plugin': self.row(
                'alpha-plugin', pinned=False, revision='rev-0001',
                source='https://user:src-secret-111@example.test/org/repo.git?token=src-query-secret-111',
                preserved='keep',
            ),
            'other-plugin': {'pinned': True, 'revision': 'rev-other',
                             'source': 'https://example.test/other.git'},
        })
        before = snapshot_tree(self.root)
        result = b.set_plugin_update_pin(
            'alpha', 'alpha-plugin', pinned=True,
            reason='pin for review reason-secret-111', dry_run=True)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assertFalse((self.home / '.bridge.lock').exists())
        self.assertEqual((self.home / 'plugins' / '.install-metadata.json').read_bytes(), sidecar)
        self.assert_no_secrets(result)
        self.assertIs(result['found'], True)
        self.assertEqual(result['plugin'], 'alpha-plugin')
        self.assertEqual(result['plugin_key'], 'alpha-plugin')
        self.assertIs(result['current_pinned'], False)
        self.assertIs(result['proposed_pinned'], True)
        self.assertIs(result['pinned_before'], False)
        self.assertIs(result['pinned_after'], True)
        self.assertEqual(result['current_revision'], 'rev-0001')
        self.assertIsNone(result['pin_revision'])
        self.assertEqual(result['source_redacted'], 'https://example.test/org/repo.git')
        self.assertIs(result['pin_before']['pinned'], False)
        self.assertIs(result['pin_after']['pinned'], True)
        self.assertEqual(result['pin_after']['pin_revision'], 'rev-0001')
        self.assertIs(result['pin_preserved'], True)
        before_rev = hashlib.sha256(sidecar).hexdigest()
        self.assertEqual(result['sidecar_revision'], before_rev)
        self.assertEqual(result['sidecar_revision_before'], before_rev)
        self.assertEqual(result['sidecar_revision_after'], before_rev)
        self.assertEqual(result['sidecar_revision_current'], before_rev)
        self.assertNotEqual(result['sidecar_revision_proposed'], before_rev)
        self.assertEqual(result['previous_revision'], before_rev)
        self.assertEqual(result['revision'], before_rev)
        self.assertIs(result['revision_conflict'], False)
        self.assertIs(result['validation']['expected_revision_matches'], True)
        self.assertIs(result['would_change'], True)
        self.assertIs(result['applied'], False)
        self.assertIs(result['dry_run'], True)
        self.assertIs(result['writes_performed'], False)
        self.assertIs(result['approval_required'], False)
        self.assertIs(result['update_applied'], False)
        self.assertIs(result['capability_grants_changed'], False)
        self.assertIs(result['downloads_performed'], False)
        self.assertIs(result['restart_performed'], False)
        self.assertEqual(result['network_calls'], 0)
        self.assertIs(result['policy_active'], False)

    def test_set_pin_preview_pinned_to_unpinned_preserves_pin(self):
        self.seed_plugin('alpha-plugin')
        sidecar = self.write_sidecar({
            'alpha-plugin': self.row('alpha-plugin', pinned=True, revision='rev-0001'),
        })
        before = snapshot_tree(self.root)
        result = b.set_plugin_update_pin('alpha', 'alpha-plugin', pinned=False, dry_run=True)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertEqual((self.home / 'plugins' / '.install-metadata.json').read_bytes(), sidecar)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assertIs(result['pinned_before'], True)
        self.assertIs(result['pinned_after'], False)
        self.assertIs(result['pin_before']['pinned'], True)
        self.assertEqual(result['pin_before']['pin_revision'], 'rev-0001')
        self.assertIs(result['pin_after']['pinned'], False)
        self.assertIsNone(result['pin_after']['pin_revision'])
        self.assertEqual(result['pin_revision'], 'rev-0001')
        self.assertIs(result['pin_preserved'], True)
        self.assertIs(result['would_change'], True)
        self.assertIs(result['applied'], False)
        self.assertIs(result['writes_performed'], False)
        self.assertEqual(result['sidecar_revision_after'],
                         hashlib.sha256(sidecar).hexdigest())
        self.assertNotEqual(result['sidecar_revision_proposed'],
                            hashlib.sha256(sidecar).hexdigest())

    # ------------------------------------------------------------------ set pin apply
    def test_set_pin_apply_unpinned_to_pinned_atomic_and_audit(self):
        self.seed_plugin('alpha-plugin')
        config = self.seed_config_plugins({
            'enabled': ['alpha-plugin'],
            'entries': {'alpha-plugin': {'granted_capabilities': ['llm.session_fork']}},
        })
        sidecar_rows = {
            'alpha-plugin': self.row(
                'alpha-plugin', pinned=False, revision='rev-0001',
                source='https://example.test/org/repo.git',
                update_url='https://example.test/alpha/repo.git',
                catalog={'name': 'alpha-plugin', 'repo': 'https://example.test/org/repo.git'},
                preserved='keep-me',
                extra={'nested': [1, 2, 3]},
            ),
            'other-plugin': {
                'pinned': True, 'revision': 'rev-other',
                'source': 'https://example.test/org/other.git',
                'update_url': 'https://example.test/other.git',
                'preserved': True,
            },
        }
        sidecar = self.write_sidecar(sidecar_rows)
        old_hash = hashlib.sha256(sidecar).hexdigest()
        manifest_before = (self.home / 'plugins' / 'alpha-plugin' / 'plugin.json').read_bytes()
        config_before = (self.home / 'config.yaml').read_bytes()
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read', 'operate'])
        result = b.set_plugin_update_pin(
            'alpha', 'alpha-plugin', pinned=True,
            reason='pin for review Bearer reason-secret-111 token=reason-secret-222',
            expected_revision=old_hash, dry_run=False)
        self.assert_no_secrets(result)
        self.assertIs(result['policy_active'], True)
        self.assertIs(result['applied'], True)
        self.assertIs(result['writes_performed'], True)
        self.assertIs(result['dry_run'], False)
        self.assertIs(result['would_change'], True)
        self.assertIs(result['pinned_before'], False)
        self.assertIs(result['pinned_after'], True)
        self.assertIs(result['proposed_pinned'], True)
        self.assertEqual(result['pin_revision'], 'rev-0001')
        self.assertIs(result['pin_after']['pinned'], True)
        self.assertEqual(result['pin_after']['pin_revision'], 'rev-0001')
        self.assertIs(result['pin_preserved'], True)
        self.assertEqual(result['previous_revision'], old_hash)
        self.assertEqual(result['sidecar_revision_before'], old_hash)
        new_hash = hashlib.sha256(
            (self.home / 'plugins' / '.install-metadata.json').read_bytes()).hexdigest()
        self.assertEqual(result['revision'], new_hash)
        self.assertEqual(result['sidecar_revision_after'], new_hash)
        self.assertEqual(result['sidecar_revision_proposed'], new_hash)
        self.assertEqual(result['sidecar_revision_current'], old_hash)
        self.assertNotEqual(new_hash, old_hash)
        self.assertIs(result['revision_conflict'], False)
        self.assertIs(result['validation']['expected_revision_matches'], True)
        self.assertIs(result['update_applied'], False)
        self.assertIs(result['capability_grants_changed'], False)
        self.assertIs(result['downloads_performed'], False)
        self.assertIs(result['restart_performed'], False)
        self.assertEqual(result['network_calls'], 0)
        self.assertEqual(result['audit'], {
            'action': 'set_plugin_update_pin',
            'outcome': 'success',
            'revision': new_hash,
            'before_hash': old_hash,
            'after_hash': new_hash,
        })
        sidecar_path = self.home / 'plugins' / '.install-metadata.json'
        self.assertEqual(stat.S_IMODE(sidecar_path.stat().st_mode), 0o600)
        expected_rows = copy.deepcopy(sidecar_rows)
        expected_rows['alpha-plugin']['pinned'] = True
        self.assertEqual(json.loads(sidecar_path.read_text()), expected_rows)
        self.assertEqual(sidecar_path.read_text(),
                         json.dumps(expected_rows, indent=2, sort_keys=True) + '\n')
        self.assertEqual((self.home / 'config.yaml').read_bytes(), config_before)
        self.assertEqual(
            (self.home / 'plugins' / 'alpha-plugin' / 'plugin.json').read_bytes(),
            manifest_before)
        rows = self.audit_rows()
        self.assertEqual(len(rows), 1)
        receipt = rows[0]
        self.assertEqual(receipt['action'], 'set_plugin_update_pin')
        self.assertEqual(receipt['tier'], 'operate')
        self.assertEqual(receipt['bot'], 'alpha')
        self.assertEqual(receipt['outcome'], 'success')
        self.assertEqual(receipt['revision'], new_hash)
        self.assertEqual(receipt['before_hash'], old_hash)
        self.assertEqual(receipt['after_hash'], new_hash)
        self.assertNotIn('reason-secret', json.dumps(receipt))
        self.assertNotIn('src-secret', json.dumps(receipt))

        after = b.list_bot_plugins('alpha')
        self.assertIs(after['policy_active'], True)
        plugin = after['plugins'][0]
        self.assertIs(plugin['pin']['pinned'], True)
        self.assertEqual(plugin['pin']['pin_revision'], 'rev-0001')
        self.assertIn('pinned', plugin['holds'])
        self.assertIs(plugin['enabled'], True)
        self.assertEqual(plugin['granted_capabilities'], ['llm.session_fork'])
        self.assertEqual(config['plugins']['entries']['alpha-plugin']
                         ['granted_capabilities'], ['llm.session_fork'])

    def test_set_pin_apply_pinned_to_unpinned_explicit_false(self):
        self.seed_plugin('alpha-plugin')
        rows = {
            'alpha-plugin': self.row('alpha-plugin', pinned=True, revision='rev-0001'),
            'other-plugin': {'pinned': True, 'revision': 'rev-other',
                             'source': 'https://example.test/other.git'},
        }
        self.write_sidecar(rows)
        old_hash = hashlib.sha256(
            (self.home / 'plugins' / '.install-metadata.json').read_bytes()).hexdigest()
        result = pu.set_plugin_update_pin(
            'alpha', 'alpha-plugin', pinned=False, reason='explicit unpin',
            expected_revision=old_hash, dry_run=False)
        self.assertIs(result['applied'], True)
        self.assertIs(result['pinned_before'], True)
        self.assertIs(result['pinned_after'], False)
        self.assertIs(result['proposed_pinned'], False)
        self.assertIsNone(result['pin_revision'])
        self.assertIsNone(result['pin_after']['pin_revision'])
        self.assertEqual(result['sidecar_revision_after'], result['revision'])
        self.assertEqual(result['sidecar_revision_before'], old_hash)
        on_disk = json.loads(
            (self.home / 'plugins' / '.install-metadata.json').read_text())
        self.assertIs(on_disk['alpha-plugin']['pinned'], False)
        self.assertIs(on_disk['other-plugin']['pinned'], True)
        self.assertEqual(on_disk['other-plugin'], rows['other-plugin'])
        audit = self.audit_rows()
        self.assertEqual(len(audit), 1)
        self.assertEqual(audit[0]['action'], 'set_plugin_update_pin')
        self.assertEqual(audit[0]['outcome'], 'success')

    def test_set_pin_apply_already_same_unchanged_no_write_no_audit(self):
        self.seed_plugin('alpha-plugin')
        for key, pinned in (('alpha-plugin', True),):
            self.write_sidecar({key: self.row(key, pinned=pinned)})
        before = snapshot_tree(self.root)
        result = b.set_plugin_update_pin(
            'alpha', 'alpha-plugin', pinned=True, reason='same', dry_run=False)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assertEqual(result['code'], 'unchanged')
        self.assertIs(result['applied'], False)
        self.assertIs(result['would_change'], False)
        self.assertIs(result['writes_performed'], False)
        self.assertIs(result['dry_run'], False)
        self.assertIs(result['pinned_before'], True)
        self.assertIs(result['pinned_after'], True)
        self.assertEqual(result['sidecar_revision_before'],
                         result['sidecar_revision_after'])
        self.assertIs(result['revision_conflict'], False)
        self.assertIs(result['validation']['expected_revision_matches'], True)

        self.write_sidecar({'alpha-plugin': self.row('alpha-plugin', pinned=False)})
        before = snapshot_tree(self.root)
        unchanged_unpin = b.set_plugin_update_pin(
            'alpha', 'alpha-plugin', pinned=False, dry_run=False)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertEqual(unchanged_unpin['code'], 'unchanged')
        self.assertIs(unchanged_unpin['applied'], False)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

    def test_set_pin_manual_untracked_and_incomplete_rows_not_pinnable(self):
        self.seed_plugin('alpha-plugin')
        before = snapshot_tree(self.root)
        for dry_run in (True, False):
            with self.subTest(dry_run=dry_run):
                result = pu.set_plugin_update_pin(
                    'alpha', 'alpha-plugin', pinned=True, dry_run=dry_run)
                self.assertIs(result['found'], True)
                self.assertEqual(result['code'], 'plugin_not_pinnable')
                self.assertEqual(result['evidence'], 'no_tracked_install_metadata_row')
                self.assertIs(result['applied'], False)
                self.assertIs(result['would_change'], False)
                self.assertIs(result['writes_performed'], False)
                self.assertIs(result['validation']['tracked_row_present'], False)
                self.assertEqual(result['warnings'], ['no_tracked_install_metadata_row'])
                self.assertEqual(result['sidecar_revision'], '')
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

        self.write_sidecar({'other-plugin': self.row('other-plugin')})
        before = snapshot_tree(self.root)
        listed_other = pu.set_plugin_update_pin(
            'alpha', 'alpha-plugin', pinned=True, dry_run=False)
        self.assertEqual(listed_other['code'], 'plugin_not_pinnable')
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

        for bad_row in (
            {'pinned': False, 'revision': '', 'source': 'https://example.test/x.git'},
            {'pinned': False, 'revision': 'rev-1', 'source': 'not a url with spaces'},
            {'pinned': False, 'revision': 'bad revision', 'source': 'https://example.test/x.git'},
            {'pinned': False, 'revision': 'rev-1'},
        ):
            with self.subTest(bad_row=bad_row):
                self.write_sidecar({'alpha-plugin': bad_row})
                before = snapshot_tree(self.root)
                for dry_run in (True, False):
                    result = pu.set_plugin_update_pin(
                        'alpha', 'alpha-plugin', pinned=True, dry_run=dry_run)
                    self.assertEqual(result['code'], 'plugin_not_pinnable')
                    self.assertEqual(result['evidence'],
                                     'tracked_install_metadata_incomplete')
                    self.assertIs(result['applied'], False)
                    self.assertIs(result['writes_performed'], False)
                self.assertEqual(snapshot_tree(self.root), before)
                self.assertFalse((b.BASE / 'audit.jsonl').exists())

    def test_set_pin_missing_plugin_and_dir_not_found(self):
        before = snapshot_tree(self.root)
        for dry_run in (True, False):
            with self.subTest(dry_run=dry_run):
                result = pu.set_plugin_update_pin(
                    'alpha', 'alpha-plugin', pinned=True, dry_run=dry_run)
                self.assertIs(result['found'], False)
                self.assertEqual(result['code'], 'plugin_not_found')
                self.assertEqual(result['plugin'], 'alpha-plugin')
                self.assertIs(result['applied'], False)
                self.assertIs(result['would_change'], False)
                self.assertIs(result['writes_performed'], False)
                self.assertIs(result['dry_run'], dry_run)
                self.assertIs(result['approval_required'], False)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

        self.plugins_dir()
        before = snapshot_tree(self.root)
        result = pu.set_plugin_update_pin('alpha', 'missing-plugin', dry_run=False)
        self.assertEqual(result['code'], 'plugin_not_found')
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

    def test_set_pin_expected_revision_conflict_preview_and_apply(self):
        self.seed_plugin('alpha-plugin')
        sidecar = self.write_sidecar({
            'alpha-plugin': self.row('alpha-plugin', pinned=False, revision='rev-0001'),
        })
        sidecar_hash = hashlib.sha256(sidecar).hexdigest()

        before = snapshot_tree(self.root)
        preview = pu.set_plugin_update_pin(
            'alpha', 'alpha-plugin', pinned=True, expected_revision='stale', dry_run=True)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assertIs(preview['revision_conflict'], True)
        self.assertIs(preview['validation']['expected_revision_matches'], False)
        self.assertIs(preview['would_change'], False)
        self.assertIs(preview['applied'], False)
        self.assertIs(preview['pinned_before'], False)
        self.assertIs(preview['pinned_after'], False)
        self.assertIs(preview['pin_after']['pinned'], False)
        self.assertIs(preview['writes_performed'], False)

        direct = pu.set_plugin_update_pin(
            'alpha', 'alpha-plugin', pinned=True, expected_revision='stale', dry_run=False)
        self.assertEqual(direct['code'], 'revision_conflict')
        self.assertIs(direct['revision_conflict'], True)
        self.assertIs(direct['applied'], False)
        self.assertIs(direct['writes_performed'], False)
        self.assertEqual((self.home / 'plugins' / '.install-metadata.json').read_bytes(),
                         sidecar)

        # Governed wrapper records the documented redacted conflict receipt.
        result = b.set_plugin_update_pin(
            'alpha', 'alpha-plugin', pinned=True, expected_revision='stale', dry_run=False)
        self.assertEqual(result['code'], 'revision_conflict')
        self.assertIs(result['applied'], False)
        self.assertIs(result['would_change'], False)
        self.assertIs(result['revision_conflict'], True)
        self.assertIs(result['pinned_before'], False)
        self.assertIs(result['pinned_after'], False)
        self.assertIs(result['current_pinned'], False)
        self.assertIs(result['proposed_pinned'], True)
        self.assertEqual(result['before'], result['pin_before'])
        self.assertEqual(result['after'], result['before'])
        self.assertEqual(result['pin_after'], result['pin_before'])
        self.assertIs(result['pin_preserved'], True)
        self.assertEqual(result['revision'], sidecar_hash)
        self.assertIs(result['writes_performed'], False)
        self.assertIs(result['update_applied'], False)
        self.assertIs(result['capability_grants_changed'], False)
        self.assertEqual(result['network_calls'], 0)
        self.assertEqual(result['warnings'], [])
        self.assertIs(result['policy_active'], False)
        self.assertEqual((self.home / 'plugins' / '.install-metadata.json').read_bytes(),
                         sidecar)
        rows = self.audit_rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['action'], 'set_plugin_update_pin')
        self.assertEqual(rows[0]['tier'], 'operate')
        self.assertEqual(rows[0]['outcome'], 'revision_conflict')
        self.assertEqual(rows[0]['revision'], sidecar_hash)
        self.assertNotIn('reason-secret', json.dumps(rows[0]))

    def test_set_pin_expected_revision_accepts_sidecar_or_row_revision(self):
        self.seed_plugin('alpha-plugin')
        sidecar = self.write_sidecar({
            'alpha-plugin': self.row('alpha-plugin', pinned=False, revision='rev-0001'),
        })
        sidecar_hash = hashlib.sha256(sidecar).hexdigest()
        result = pu.set_plugin_update_pin(
            'alpha', 'alpha-plugin', pinned=True,
            expected_revision='rev-0001', dry_run=False)
        self.assertIs(result['applied'], True)
        self.assertIs(result['validation']['expected_revision_matches'], True)
        self.assertEqual(result['previous_revision'], sidecar_hash)
        self.assertNotEqual(result['revision'], sidecar_hash)

        self.write_sidecar({
            'alpha-plugin': self.row('alpha-plugin', pinned=True, revision='rev-0001'),
        })
        new_hash = hashlib.sha256(
            (self.home / 'plugins' / '.install-metadata.json').read_bytes()).hexdigest()
        second = pu.set_plugin_update_pin(
            'alpha', 'alpha-plugin', pinned=False,
            expected_revision=new_hash, dry_run=False)
        self.assertIs(second['applied'], True)
        self.assertIs(second['pinned_after'], False)

    def test_set_pin_invalid_inputs_rejected_no_writes(self):
        self.seed_plugin('alpha-plugin')
        self.write_sidecar({'alpha-plugin': self.row('alpha-plugin')})
        before = snapshot_tree(self.root)
        base = dict(bot='alpha', plugin='alpha-plugin', pinned=True, reason='',
                    expected_revision='', dry_run=True)
        cases = [
            ({'bot': ''}, 'Invalid bot name'),
            ({'bot': 'default'}, 'Invalid bot name'),
            ({'bot': '../alpha'}, 'Invalid bot name'),
            ({'bot': 123}, 'Bot name must be a string'),
            ({'plugin': ''}, 'Invalid plugin identifier'),
            ({'plugin': '../escape'}, 'Invalid plugin identifier'),
            ({'plugin': 'a\\b'}, 'Invalid plugin identifier'),
            ({'plugin': 'a//b'}, 'Invalid plugin identifier'),
            ({'plugin': None}, 'Invalid plugin identifier'),
            ({'pinned': 1}, 'pinned must be a boolean'),
            ({'pinned': 0}, 'pinned must be a boolean'),
            ({'pinned': 'true'}, 'pinned must be a boolean'),
            ({'pinned': None}, 'pinned must be a boolean'),
            ({'reason': None}, 'reason must be a string'),
            ({'reason': 123}, 'reason must be a string'),
            ({'reason': 'x' * 501}, 'reason must be a string'),
            ({'reason': 'bad\x00control'}, 'reason must be a string'),
            ({'reason': '\ud800'}, 'reason must be a string'),
            ({'expected_revision': None}, 'expected_revision must be a string'),
            ({'expected_revision': 1}, 'expected_revision must be a string'),
            ({'expected_revision': 'x' * 257}, 'expected_revision must be a string'),
            ({'expected_revision': 'bad\x00'}, 'expected_revision must be a string'),
            ({'expected_revision': '\ud800'}, 'expected_revision must be a string'),
            ({'dry_run': 1}, 'dry_run must be a boolean'),
            ({'dry_run': 'false'}, 'dry_run must be a boolean'),
            ({'dry_run': None}, 'dry_run must be a boolean'),
        ]
        for overrides, message in cases:
            args = dict(base)
            args.update(overrides)
            with self.subTest(overrides=overrides):
                with self.assertRaisesRegex(b.BridgeError, message):
                    pu.set_plugin_update_pin(**args)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

    def test_set_pin_policy_operate_tier_bot_and_invalid_no_data_no_writes(self):
        self.seed_plugin('alpha-plugin', {
            'description': 'Bearer desc-secret-111 token=desc-secret-222',
        }, filename='plugin.yaml')
        self.write_sidecar({'alpha-plugin': self.row(
            'alpha-plugin',
            source='https://user:src-secret-111@example.test/a.git')})
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(
                b.BridgeError, 'Policy denies the requested tier: operate') as raised:
            pu.set_plugin_update_pin('alpha', 'alpha-plugin', pinned=True, dry_run=False)
        self.assert_no_secrets(str(raised.exception))
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

        self.policy(allowed_bots=['beta'], allowed_tiers=['read', 'operate'])
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(
                b.BridgeError, 'Policy denies access to this bot') as raised:
            pu.set_plugin_update_pin('alpha', 'alpha-plugin', pinned=True, dry_run=False)
        self.assert_no_secrets(str(raised.exception))
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

        (b.BASE / 'policy.json').write_text('{}')
        before = snapshot_tree(self.root)
        for dry_run in (True, False):
            with self.subTest(dry_run=dry_run):
                with self.assertRaisesRegex(
                        b.BridgeError, 'Invalid policy file; access denied'):
                    pu.set_plugin_update_pin(
                        'alpha', 'alpha-plugin', pinned=True, dry_run=dry_run)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

    def test_set_pin_untrusted_paths_sidecar_and_manifest_fail_closed(self):
        child = self.seed_plugin('alpha-plugin')
        root = self.plugins_dir()
        self.write_sidecar({'alpha-plugin': self.row('alpha-plugin')})

        sidecar = root / '.install-metadata.json'
        original = sidecar.read_bytes()
        outside = self.root / 'outside-sidecar.json'
        outside.write_bytes(original)
        sidecar.unlink()
        sidecar.symlink_to(outside)
        before = snapshot_tree(self.root)
        for dry_run in (True, False):
            with self.subTest(kind='sidecar-symlink', dry_run=dry_run):
                with self.assertRaisesRegex(
                        b.BridgeError, 'Refusing untrusted plugin install metadata'):
                    pu.set_plugin_update_pin(
                        'alpha', 'alpha-plugin', pinned=True, dry_run=dry_run)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertEqual(outside.read_bytes(), original)
        sidecar.unlink()
        os.link(outside, sidecar)
        with self.assertRaisesRegex(
                b.BridgeError, 'Refusing untrusted plugin install metadata'):
            pu.set_plugin_update_pin('alpha', 'alpha-plugin', pinned=True, dry_run=True)
        sidecar.unlink()
        sidecar.write_bytes(original)
        with mock.patch.object(pu, 'MAX_SIDECAR_BYTES', 10):
            for dry_run in (True, False):
                with self.subTest(kind='sidecar-large', dry_run=dry_run):
                    with self.assertRaisesRegex(
                            b.BridgeError, 'plugin install metadata is too large'):
                        pu.set_plugin_update_pin(
                            'alpha', 'alpha-plugin', pinned=True, dry_run=dry_run)
        self.assertEqual(sidecar.read_bytes(), original)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

        # Symlinked manifest fails before reading metadata or writing.
        manifest = child / 'plugin.json'
        manifest_original = manifest.read_bytes()
        manifest.unlink()
        outside_manifest = self.root / 'outside-manifest.json'
        outside_manifest.write_bytes(manifest_original)
        manifest.symlink_to(outside_manifest)
        before = snapshot_tree(self.root)
        for dry_run in (True, False):
            with self.subTest(kind='manifest-symlink', dry_run=dry_run):
                with self.assertRaisesRegex(
                        b.BridgeError, 'Refusing untrusted plugin manifest'):
                    pu.set_plugin_update_pin(
                        'alpha', 'alpha-plugin', pinned=True, dry_run=dry_run)
        self.assertEqual(snapshot_tree(self.root), before)

        # Symlinked plugin directory fails closed.
        manifest.unlink()
        manifest.write_bytes(manifest_original)
        plugins = self.home / 'plugins'
        external_plugins = self.root / 'external-plugins'
        external_plugins.mkdir()
        plugins.rename(self.root / 'saved-plugins')
        plugins.symlink_to(external_plugins, target_is_directory=True)
        before = snapshot_tree(self.root)
        for dry_run in (True, False):
            with self.subTest(kind='plugins-symlink', dry_run=dry_run):
                with self.assertRaises(b.BridgeError):
                    pu.set_plugin_update_pin(
                        'alpha', 'alpha-plugin', pinned=True, dry_run=dry_run)
        self.assertEqual(list(external_plugins.iterdir()), [])
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

    def test_set_pin_atomic_write_failure_leaves_original_sidecar_and_no_audit(self):
        self.seed_plugin('alpha-plugin')
        sidecar = self.write_sidecar({
            'alpha-plugin': self.row('alpha-plugin', pinned=False),
        })
        before_plugins = snapshot_tree(self.plugins_dir())
        with mock.patch.object(b, '_atomic_write_text', side_effect=OSError('disk full')):
            with self.assertRaisesRegex(
                    b.BridgeError, 'Cannot update plugin install metadata'):
                pu.set_plugin_update_pin(
                    'alpha', 'alpha-plugin', pinned=True, dry_run=False)
        self.assertEqual((self.home / 'plugins' / '.install-metadata.json').read_bytes(),
                         sidecar)
        self.assertEqual(snapshot_tree(self.plugins_dir()), before_plugins)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

        # Real atomic write failure after temp creation cleans up and preserves original.
        with mock.patch.object(os, 'replace', side_effect=OSError('replace failed')):
            with self.assertRaisesRegex(
                    b.BridgeError, 'Cannot update plugin install metadata'):
                pu.set_plugin_update_pin(
                    'alpha', 'alpha-plugin', pinned=True, dry_run=False)
        self.assertEqual((self.home / 'plugins' / '.install-metadata.json').read_bytes(),
                         sidecar)
        leftovers = [p.name for p in self.plugins_dir().iterdir()
                     if p.name.startswith('.install-metadata.json.bridge-')]
        self.assertEqual(leftovers, [])
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

    def test_set_pin_sidecar_growth_over_bound_fails_before_lock_or_write(self):
        self.seed_plugin('alpha-plugin')
        sidecar = self.write_sidecar({
            'alpha-plugin': self.row('alpha-plugin', pinned=True, pad='x' * 200),
        })
        before = snapshot_tree(self.root)
        with mock.patch.object(pu, 'MAX_SIDECAR_BYTES', len(sidecar)):
            for dry_run in (True, False):
                with self.subTest(dry_run=dry_run):
                    with self.assertRaisesRegex(
                            b.BridgeError, 'plugin install metadata is too large'):
                        pu.set_plugin_update_pin(
                            'alpha', 'alpha-plugin', pinned=False, dry_run=dry_run)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((self.home / '.bridge.lock').exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

    def test_end_to_end_pinned_plugin_remains_pinned_widened_permission_shown(self):
        self.seed_plugin('alpha-plugin', {
            'capabilities': ['llm.session_fork'],
            'requires_hermes': '',
        })
        self.seed_config_plugins({
            'enabled': ['alpha-plugin'],
            'entries': {'alpha-plugin': {'granted_capabilities': ['llm.session_fork']}},
        })
        sidecar = self.write_sidecar({
            'alpha-plugin': self.row('alpha-plugin', pinned=True, revision='rev-0001'),
        })
        before = snapshot_tree(self.root)
        listed = b.list_bot_plugins('alpha')
        plugin = listed['plugins'][0]
        self.assertIs(plugin['pin']['pinned'], True)
        self.assertIn('pinned', plugin['holds'])
        self.assertEqual(plugin['effective_capabilities'], ['llm.session_fork'])
        self.assertIs(plugin['permissions_expansion_unknown'], False)

        preview = b.preview_plugin_update('alpha', 'alpha-plugin', {
            'version': '2.0.0',
            'revision': 'b' * 40,
            'capabilities': ['llm.session_fork', 'tools.override'],
        })
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assertEqual((self.home / 'plugins' / '.install-metadata.json').read_bytes(),
                         sidecar)
        self.assertIs(preview['pin_before']['pinned'], True)
        self.assertIs(preview['pin_after']['pinned'], True)
        self.assertIs(preview['pin_preserved'], True)
        self.assertIn('pinned', preview['holds'])
        self.assertIs(preview['would_block_update'], True)
        self.assertIs(preview['permission_expansion'], True)
        self.assertEqual(preview['expanded_permissions'], ['tools.override'])
        self.assertIn('tools.override', preview['pending_grants'])
        self.assertTrue(preview['permission_diff']['added'] == ['tools.override'])
        self.assertIn('Replace built-in tools',
                      preview['capability_descriptions']['tools.override'])
        self.assertIs(preview['applied'], False)
        self.assertIs(preview['update_applied'], False)
        self.assertIs(preview['would_apply'], False)
        self.assertIs(preview['approval_required'], True)
        self.assertIs(preview['application']['supported'], False)
        self.assertIs(preview['writes_performed'], False)
        self.assertIs(preview['downloads_performed'], False)
        self.assertIs(preview['restart_performed'], False)
        self.assertEqual(preview['model_calls'], 0)
        self.assertEqual(preview['network_calls'], 0)

        after_list = b.list_bot_plugins('alpha')
        self.assertIs(after_list['plugins'][0]['pin']['pinned'], True)
        self.assertEqual((self.home / 'plugins' / '.install-metadata.json').read_bytes(),
                         sidecar)
        self.assertEqual(snapshot_tree(self.root), before)

    def test_set_pin_sidecar_revision_chain_and_audit_redaction_only(self):
        self.seed_plugin('alpha-plugin')
        source_secret = 'https://user:src-secret-111@example.test/org/repo.git?token=src-query-secret-111'
        self.seed_config_plugins({'entries': {
            'alpha-plugin': {'granted_capabilities': ['llm.session_fork']},
        }})
        self.write_sidecar({'alpha-plugin': self.row(
            'alpha-plugin', pinned=False, source=source_secret,
            update_url='https://example.test/alpha/repo.git?token=url-secret-111')})
        old_config = (self.home / 'config.yaml').read_bytes()
        result = pu.set_plugin_update_pin(
            'alpha', 'alpha-plugin', pinned=True,
            reason='pin Bearer reason-secret-111 token=reason-secret-222', dry_run=False)
        self.assert_no_secrets(result)
        audit_text = (b.BASE / 'audit.jsonl').read_text()
        self.assert_no_secrets(audit_text)
        self.assertNotIn('src-secret-111', audit_text)
        self.assertNotIn('url-secret-111', audit_text)
        self.assertEqual((self.home / 'config.yaml').read_bytes(), old_config)
        rows = self.audit_rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['action'], 'set_plugin_update_pin')
        self.assertIs(result['capability_grants_changed'], False)
        self.assertEqual(result['source_redacted'], 'https://example.test/org/repo.git')
        # Disk sidecar preserves original source/update fields, only pin flag changed.
        on_disk = json.loads(
            (self.home / 'plugins' / '.install-metadata.json').read_text())
        self.assertEqual(on_disk['alpha-plugin']['source'], source_secret)
        self.assertIs(on_disk['alpha-plugin']['pinned'], True)

    def test_redaction_covers_jwt_aws_private_keys_in_manifest_catalog_pin(self):
        jwt = ('eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJqd3Qtc2VjcmV0LTMzMyJ9'
               '.c2lnbmF0dXJlLXNlY3JldC00NDQ')
        aws = 'AKIAIOSFODNN7EXAMPLE'
        private = ('-----BEGIN PRIVATE KEY-----\n'
                   'MIIEvQIBADANBgkqhkiG9w0BAQEFAASC-privkey-secret-555\n'
                   '-----END PRIVATE KEY-----')
        secrets = (jwt, aws, 'privkey-secret-555', 'source-query-secret',
                   'manifest-query-secret', 'reason-private-secret')
        self.seed_plugin('alpha-plugin', self.manifest(
            description='Useful plugin ' + jwt + ' ' + aws + ' ' + private,
            requires_hermes='>=1.0 ' + jwt,
            update_url='https://example.test/' + jwt + '?token=manifest-query-secret',
            config_schema={'api.key': {'type': 'string'}, jwt: {'type': 'string'}},
            config_keys=['api.key'],
        ))
        self.write_sidecar({'alpha-plugin': self.row(
            'alpha-plugin', pinned=True, revision=jwt,
            source='https://example.test/' + aws + '?token=source-query-secret')})
        self.write_catalog({'entries': [{
            'name': 'alpha-plugin', 'version': '2.0.0', 'sha': 'a' * 40,
            'requires_hermes': aws,
        }]})
        before = snapshot_tree(self.root)
        listed = b.list_bot_plugins('alpha')
        preview = b.preview_plugin_update('alpha', 'alpha-plugin')
        dry = pu.set_plugin_update_pin(
            'alpha', 'alpha-plugin', pinned=False, reason=private, dry_run=True)
        applied = b.set_plugin_update_pin(
            'alpha', 'alpha-plugin', pinned=False,
            reason='reason ' + jwt + ' ' + aws + ' token=reason-private-secret',
            dry_run=False)
        for label, value in (('list', listed), ('preview', preview),
                             ('dry', dry), ('apply', applied)):
            with self.subTest(label=label):
                text = json.dumps(value, ensure_ascii=False)
                for secret in secrets:
                    self.assertNotIn(secret, text)
        self.assertEqual(listed['plugins'][0]['pin']['revision'], '[REDACTED]')
        self.assertNotIn(jwt, json.dumps(listed['plugins'][0]['config_schema_types']))
        self.assertEqual(preview['pin']['revision'], '[REDACTED]')
        self.assertEqual(preview['pending_grants'], [])
        self.assertEqual(dry['current_revision'], '[REDACTED]')
        self.assertEqual(dry['pin_revision'], '[REDACTED]')
        self.assertEqual(applied['current_revision'], '[REDACTED]')
        self.assertIsNone(applied['pin_revision'])
        audit_text = (b.BASE / 'audit.jsonl').read_text()
        for secret in secrets:
            self.assertNotIn(secret, audit_text)
        # Pin writes preserve raw tracked fields on disk; only the flag changes.
        on_disk = json.loads(
            (self.home / 'plugins' / '.install-metadata.json').read_text())
        self.assertEqual(on_disk['alpha-plugin']['revision'], jwt)
        self.assertEqual(on_disk['alpha-plugin']['source'],
                         'https://example.test/' + aws + '?token=source-query-secret')
        self.assertIs(on_disk['alpha-plugin']['pinned'], False)
        self.assertEqual(
            (self.home / 'plugins' / 'alpha-plugin' / 'plugin.json').read_bytes(),
            before[next(k for k in before if k.endswith('plugin.json'))][2])
        self.assertFalse((self.home / '.bridge.lock').is_symlink())

    def test_candidate_redaction_covers_secret_markers_and_valid_unicode(self):
        self.seed_plugin('alpha-plugin', {'requires_hermes': ''})
        self.write_sidecar({'alpha-plugin': self.row('alpha-plugin')})
        jwt = ('eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJjYW5kaWRhdGUtc2VjcmV0LTMzMyJ9'
               '.c2lnbmF0dXJlLXNlY3JldC00NDQ')
        aws = 'AKIAIOSFODNN7EXAMPLE'
        private = ('-----BEGIN OPENSSH PRIVATE KEY----- '
                   'b3BlbnNzaC1rZXktc2VjcmV0-666 '
                   '-----END OPENSSH PRIVATE KEY-----')
        candidate = {
            'version': '2.0.0',
            'capabilities': ['llm.session_fork'],
            'requires_hermes': aws,
            'description': 'Supported Café 插件 ' + jwt + ' ' + aws + ' ' + private,
            'update_url': 'https://example.test/' + jwt + '?token=candidate-query-777',
            'config_schema_keys': ['new.key', jwt],
            'config_keys': ['new.plain', 'api.key'],
            'requires_env': ['API_KEY', aws],
            'provides_tools': ['plain_tool', jwt],
        }
        before = snapshot_tree(self.root)
        result = b.preview_plugin_update('alpha', 'alpha-plugin', candidate)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        text = json.dumps(result, ensure_ascii=False)
        for secret in (jwt, aws, 'openssh-private-secret', 'openssh-key-secret-666',
                       'candidate-query-777'):
            self.assertNotIn(secret, text)
        self.assertEqual(result['requires_hermes'], '[REDACTED]')
        self.assertEqual(result['available']['requires_hermes'], '[REDACTED]')
        self.assertIn('new.key', result['config_impact']['config_schema_keys_added'])
        self.assertIn('[REDACTED]', result['config_impact']['config_schema_keys_added'])
        self.assertIs(result['permission_expansion'], True)
        self.assertIs(result['applied'], False)

        valid = b.preview_plugin_update('alpha', 'alpha-plugin', {
            'version': '2.0.0', 'description': 'Café 插件 说明',
            'requires_hermes': '>=1.0.0,<2.0.0'})
        self.assertEqual(valid['available_version'], '2.0.0')
        self.assertEqual(valid['requires_hermes'], '>=1.0.0,<2.0.0')
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

    def test_untrusted_world_writable_modes_fail_closed(self):
        child = self.seed_plugin('alpha-plugin', {'requires_hermes': ''},
                                 mcp_servers={'srv': {'command': 'x'}})
        sidecar_path = self.plugins_dir() / '.install-metadata.json'
        sidecar = self.write_sidecar({'alpha-plugin': self.row('alpha-plugin')})
        cache = self.write_catalog({'entries': []})
        cache_dir = cache.parent
        plugins_dir = self.plugins_dir()
        original_modes = {path: stat.S_IMODE(path.stat().st_mode)
                          for path in (sidecar_path, child / 'plugin.json',
                                       child / 'mcp.json', cache, cache_dir,
                                       child, plugins_dir)}
        before_files = snapshot_tree(self.root)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

        def expect_refused(paths, mode, message, operations):
            for path in paths:
                os.chmod(path, mode)
            try:
                for operation in operations:
                    with self.subTest(paths=[str(p) for p in paths],
                                      mode=oct(mode), operation=operation):
                        with self.assertRaisesRegex(b.BridgeError, message):
                            operation()
            finally:
                for path in paths:
                    os.chmod(path, original_modes[path])

        expect_refused(
            [sidecar_path], 0o666, 'Refusing untrusted plugin install metadata',
            (lambda: pu.list_bot_plugins('alpha'),
             lambda: pu.preview_plugin_update('alpha', 'alpha-plugin'),
             lambda: pu.set_plugin_update_pin('alpha', 'alpha-plugin', pinned=True, dry_run=True),
             lambda: pu.set_plugin_update_pin('alpha', 'alpha-plugin', pinned=True, dry_run=False)))
        expect_refused(
            [child / 'plugin.json'], 0o666, 'Refusing untrusted plugin manifest',
            (lambda: pu.list_bot_plugins('alpha'),
             lambda: pu.preview_plugin_update('alpha', 'alpha-plugin'),
             lambda: pu.set_plugin_update_pin('alpha', 'alpha-plugin', pinned=True, dry_run=False)))
        expect_refused(
            [child / 'mcp.json'], 0o666, 'Refusing untrusted plugin MCP manifest',
            (lambda: pu.list_bot_plugins('alpha'),
             lambda: pu.preview_plugin_update('alpha', 'alpha-plugin')))
        expect_refused(
            [cache], 0o666, 'Refusing untrusted plugin catalog cache',
            (lambda: pu.list_bot_plugins('alpha'),
             lambda: pu.preview_plugin_update('alpha', 'alpha-plugin')))
        expect_refused(
            [cache_dir], 0o777, 'Refusing untrusted plugin catalog cache',
            (lambda: pu.list_bot_plugins('alpha'),
             lambda: pu.preview_plugin_update('alpha', 'alpha-plugin')))
        expect_refused(
            [plugins_dir], 0o777, 'Refusing untrusted plugin directory',
            (lambda: pu.list_bot_plugins('alpha'),
             lambda: pu.preview_plugin_update('alpha', 'alpha-plugin'),
             lambda: pu.set_plugin_update_pin('alpha', 'alpha-plugin', pinned=True, dry_run=False)))

        os.chmod(child, 0o777)
        try:
            listed = pu.list_bot_plugins('alpha')
            self.assertEqual(listed['plugins'], [])
            self.assertIn('skipped_untrusted_plugin_dir', listed['warnings'])
            with self.assertRaisesRegex(
                    b.BridgeError, 'Refusing untrusted plugin directory'):
                pu.preview_plugin_update('alpha', 'alpha-plugin')
            with self.assertRaisesRegex(
                    b.BridgeError, 'Refusing untrusted plugin directory'):
                pu.set_plugin_update_pin('alpha', 'alpha-plugin', pinned=True, dry_run=False)
        finally:
            os.chmod(child, original_modes[child])
        home_mode = stat.S_IMODE(self.home.stat().st_mode)
        os.chmod(self.home, 0o777)
        try:
            for operation in (
                    lambda: pu.list_bot_plugins('alpha'),
                    lambda: pu.preview_plugin_update('alpha', 'alpha-plugin'),
                    lambda: pu.set_plugin_update_pin(
                        'alpha', 'alpha-plugin', pinned=True, dry_run=False)):
                with self.assertRaisesRegex(
                        b.BridgeError, 'Refusing untrusted profile directory'):
                    operation()
        finally:
            os.chmod(self.home, home_mode)
        self.assertEqual(sidecar_path.read_bytes(), sidecar)
        self.assertEqual(snapshot_tree(self.root), before_files)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assertFalse((self.home / '.bridge.lock').exists())

    def test_control_unicode_and_deep_json_fail_closed_or_sanitize(self):
        child = self.seed_plugin('alpha-plugin', self.manifest(
            name='alpha-plugin', description='Café 插件',
            requires_hermes='>=1.0 \u202e', update_url='https://example.test/a\u0085'))
        self.write_sidecar({'alpha-plugin': self.row('alpha-plugin', revision='rev\u202e1')})
        listed = b.list_bot_plugins('alpha')
        plugin = listed['plugins'][0]
        self.assertEqual(plugin['description'], 'Café 插件')
        self.assertEqual(plugin['requires_hermes'], '')
        self.assertEqual(plugin['update_url'], '[REDACTED]')
        self.assertEqual(plugin['name'], 'alpha-plugin')
        control = 'ok\x00bad\u202e'
        self.seed_plugin('control-plugin', {'name': 'control-plugin',
                                           'description': control})
        rows = {row['key']: row for row in b.list_bot_plugins('alpha')['plugins']}
        self.assertEqual(rows['control-plugin']['description'], '')
        self.assertNotIn('\x00', json.dumps(rows, ensure_ascii=False))

        before = snapshot_tree(self.root)
        for field, value, message in (
                ('description', 'ok\u202e', 'Invalid candidate description'),
                ('description', 'ok\u0085', 'Invalid candidate description'),
                ('requires_hermes', 'ok\x85', 'Invalid candidate requires_hermes'),
                ('version', '1.0\u202e', 'Invalid candidate version')):
            with self.subTest(field=field):
                with self.assertRaisesRegex(b.BridgeError, message):
                    pu.preview_plugin_update(
                        'alpha', 'alpha-plugin', {field: value})
        for overrides in ({'reason': 'pin\u202e'},
                          {'expected_revision': 'rev\u0085'}):
            with self.subTest(overrides=overrides):
                with self.assertRaises(b.BridgeError):
                    pu.set_plugin_update_pin(
                        'alpha', 'alpha-plugin', pinned=True, dry_run=True, **overrides)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

        deep = '[' * 1500 + ']' * 1500
        sidecar_path = self.plugins_dir() / '.install-metadata.json'
        original = sidecar_path.read_text()
        sidecar_path.write_text('{"alpha-plugin": {"nested": ' + deep + '}}')
        with self.assertRaisesRegex(b.BridgeError, 'Invalid plugin install metadata'):
            pu.list_bot_plugins('alpha')
        sidecar_path.write_text(original)

        manifest_path = child / 'plugin.json'
        original_manifest = manifest_path.read_text()
        manifest_path.write_text('{"name": "alpha-plugin", "nested": ' + deep + '}')
        with self.assertRaisesRegex(b.BridgeError, 'Invalid plugin manifest'):
            pu.list_bot_plugins('alpha')
        manifest_path.write_text(original_manifest)

        cache = self.write_catalog(None, raw='{' + '"entries": ' + deep + '}')
        with self.assertRaisesRegex(b.BridgeError, 'Invalid plugin catalog cache'):
            pu.preview_plugin_update('alpha', 'alpha-plugin')
        cache.unlink()
        # Deep nested candidate values are rejected by the size/recursion guard.
        nested = []
        current = nested
        for _ in range(1500):
            nxt = []
            current.append(nxt)
            current = nxt
        with self.assertRaisesRegex(b.BridgeError, 'Invalid candidate metadata'):
            pu.preview_plugin_update(
                'alpha', 'alpha-plugin', {'mcp_servers': {'srv': nested}})

    # ------------------------------------------------------------------ MCP catalog
    def test_mcp_catalog_plugin_tools_schemas_and_tiers(self):
        tools = {tool.name: tool for tool in self.call(b.mcp.list_tools())}
        self.assertEqual(len(tools), 119)
        for name in ('list_bot_plugins', 'preview_plugin_update',
                     'set_plugin_update_pin'):
            self.assertIn(name, tools)
            self.assertTrue(callable(getattr(b, name)))

        list_schema = tools['list_bot_plugins'].input_schema
        self.assertEqual(list_schema['type'], 'object')
        self.assertEqual(list_schema['required'], ['bot'])
        self.assertEqual(list_schema['properties']['bot']['type'], 'string')

        preview_schema = tools['preview_plugin_update'].input_schema
        self.assertEqual(preview_schema['type'], 'object')
        self.assertEqual(preview_schema['required'], ['bot', 'plugin'])
        self.assertEqual(preview_schema['properties']['bot']['type'], 'string')
        self.assertEqual(preview_schema['properties']['plugin']['type'], 'string')
        self.assertIsNone(preview_schema['properties']['candidate']['default'])
        self.assertEqual(
            [item['type'] for item in preview_schema['properties']['candidate']['anyOf']],
            ['object', 'null'])

        pin_schema = tools['set_plugin_update_pin'].input_schema
        self.assertEqual(pin_schema['type'], 'object')
        self.assertEqual(pin_schema['required'], ['bot', 'plugin'])
        props = pin_schema['properties']
        self.assertEqual(props['bot']['type'], 'string')
        self.assertEqual(props['plugin']['type'], 'string')
        self.assertIs(props['pinned']['default'], True)
        self.assertEqual(props['pinned']['type'], 'boolean')
        self.assertEqual(props['reason']['default'], '')
        self.assertEqual(props['reason']['type'], 'string')
        self.assertEqual(props['expected_revision']['default'], '')
        self.assertEqual(props['expected_revision']['type'], 'string')
        self.assertIs(props['dry_run']['default'], True)
        self.assertEqual(props['dry_run']['type'], 'boolean')

        # Read tools require read; pin requires operate.
        self.seed_plugin('alpha-plugin')
        self.write_sidecar({'alpha-plugin': self.row('alpha-plugin')})
        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'])
        before = snapshot_tree(self.root)
        for name in ('list_bot_plugins', 'preview_plugin_update'):
            with self.subTest(name=name):
                with self.assertRaisesRegex(
                        b.BridgeError, 'Policy denies the requested tier: read'):
                    getattr(b, name)('alpha', *(['alpha-plugin'] if name != 'list_bot_plugins' else []))
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(
                b.BridgeError, 'Policy denies the requested tier: operate'):
            pu.set_plugin_update_pin('alpha', 'alpha-plugin', pinned=True)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())


if __name__ == '__main__':
    unittest.main()
