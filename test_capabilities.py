"""HBH-01 effective bot capabilities acceptance tests with disposable fixtures."""
import asyncio
from datetime import datetime
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import bridge as b
import capabilities


class CapabilityTests(unittest.TestCase):
    SHA = '0123456789abcdef0123456789abcdef01234567'
    STATUSES = ('enabled', 'disabled', 'denied', 'unsupported')

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='bot-hub-hbh01-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for attr, value in [
            ('PROFILES', self.root / 'profiles'),
            ('BASE', self.root / 'bridge'),
            ('GATEWAY_STATE', self.root / 'gateway_state.json'),
            ('HOME', self.root),
            ('POLICY_PATH', None),
        ]:
            patch = mock.patch.object(b, attr, value)
            patch.start()
            self.addCleanup(patch.stop)
        self.env = mock.patch.dict(os.environ, {}, clear=False)
        self.env.start()
        self.addCleanup(self.env.stop)
        os.environ.pop('HERMES_BRIDGE_POLICY', None)
        b.PROFILES.mkdir()
        self.home = self.profile('alpha')
        self.beta = self.profile('beta')
        patch = mock.patch.object(b, '_run_hermes', side_effect=self.native)
        self.native_mock = patch.start()
        self.addCleanup(patch.stop)

    def profile(self, name, config=None):
        home = b.PROFILES / name
        home.mkdir()
        (home / 'config.yaml').write_text(json.dumps(config if config is not None else {}))
        (home / 'profile.yaml').write_text('{}')
        (home / 'SOUL.md').write_text('Helpful')
        (home / 'cron').mkdir()
        return home

    def set_config(self, home, config):
        (home / 'config.yaml').write_text(json.dumps(config))

    def native(self, code, payload=None, **kwargs):
        if payload and set(payload) == {'content'}:
            content = payload.get('content') or '{}'
            data = json.loads(content)
            if data is None:
                data = {}
            if not isinstance(data, dict):
                raise b.BridgeError('Invalid profile config')
            return data
        raise AssertionError('Unexpected Hermes boundary call')

    def policy(self, **kwargs):
        b.BASE.mkdir(exist_ok=True)
        data = dict(allowed_bots=['alpha'], allowed_tiers=['read', 'operate', 'admin'])
        data.update(kwargs)
        (b.BASE / 'policy.json').write_text(json.dumps(data))

    def state(self, omit=(), **kwargs):
        data = dict(
            code_version='1.0.2',
            code_sha=self.SHA,
            served_profiles=['alpha'],
            parked_profiles=[],
        )
        data.update(kwargs)
        for key in omit:
            data.pop(key, None)
        b.GATEWAY_STATE.write_text(json.dumps(data))
        return data

    def remove_gateway(self):
        path = b.GATEWAY_STATE
        try:
            if path.is_dir() and not path.is_symlink():
                path.rmdir()
            elif path.exists() or path.is_symlink():
                path.unlink()
        except FileNotFoundError:
            pass

    def get(self, bot='alpha'):
        return b.get_bot_capabilities(bot)

    def features(self, result):
        return {feature['id']: feature for feature in result['features']}

    def assert_consistent(self, result):
        features = result['features']
        counts = {status: 0 for status in self.STATUSES}
        seen = set()
        for feature in features:
            self.assertNotIn(feature['id'], seen)
            seen.add(feature['id'])
            self.assertIn(feature['status'], counts)
            counts[feature['status']] += 1
            for key in ('id', 'description', 'required_tier', 'minimum_gateway_version',
                        'supported', 'profile_enabled', 'policy_blocked', 'enabled',
                        'status', 'reason', 'reasons', 'source'):
                self.assertIn(key, feature)
            self.assertIsInstance(feature['supported'], bool)
            self.assertIsInstance(feature['profile_enabled'], bool)
            self.assertIsInstance(feature['policy_blocked'], bool)
            self.assertIsInstance(feature['enabled'], bool)
            self.assertEqual(
                feature['enabled'],
                feature['supported'] and feature['profile_enabled'] and not feature['policy_blocked'])
            self.assertEqual(feature['enabled'], feature['status'] == 'enabled')
            if feature['status'] == 'unsupported':
                self.assertFalse(feature['supported'])
            if feature['status'] == 'denied':
                self.assertTrue(feature['policy_blocked'])
            if feature['status'] == 'disabled':
                self.assertFalse(feature['profile_enabled'])
            self.assertEqual(feature['source'], capabilities.FEATURE_SOURCE)
            self.assertIsInstance(feature['reasons'], list)
            if feature['enabled']:
                self.assertIsNone(feature['reason'])
            else:
                self.assertIsInstance(feature['reason'], str)
                self.assertTrue(feature['reason'])
                self.assertTrue(feature['reasons'])
                self.assertEqual(feature['reason'], feature['reasons'][0])
        summary = result['summary']
        self.assertEqual(summary['total'], len(features))
        self.assertEqual(sum(summary[status] for status in self.STATUSES), len(features))
        for status, count in counts.items():
            self.assertEqual(summary[status], count)
        observed = datetime.fromisoformat(result['observed_at'])
        self.assertIsNotNone(observed.tzinfo)

    def assert_all_unsupported(self, result, reason):
        self.assert_consistent(result)
        for feature in result['features']:
            self.assertEqual(feature['status'], 'unsupported')
            self.assertFalse(feature['supported'])
            self.assertFalse(feature['enabled'])
            self.assertEqual(feature['reason'], reason)
        self.assertEqual(result['summary']['unsupported'], result['summary']['total'])
        self.assertEqual(result['summary']['total'], len(result['features']))

    def snapshot_tree(self, root):
        snapshot = {}
        for path in sorted(root.rglob('*')):
            rel = path.relative_to(root).as_posix()
            info = path.lstat()
            if path.is_symlink():
                snapshot[rel] = ('symlink', os.readlink(path))
            elif path.is_dir():
                snapshot[rel] = ('dir',)
            elif path.is_file():
                snapshot[rel] = ('file', info.st_mode, path.read_bytes())
            else:
                snapshot[rel] = ('other', info.st_mode)
        return snapshot

    def test_mixed_version_supported_gateway_enables_baseline_and_new_features(self):
        self.state()
        result = self.get()
        self.assert_consistent(result)
        self.assertEqual(result['gateway_revision'], self.SHA)
        self.assertEqual(result['gateway']['version'], '1.0.2')
        self.assertEqual(result['gateway']['revision_available'], True)
        features = self.features(result)
        for feature_id in (
            'conversation_read', 'run_control', 'job_management', 'job_model_pinning',
            'model_routing', 'memory_management', 'skill_management', 'toolset_controls',
            'mcp_connectors', 'usage_reporting', 'fleet_audit', 'kanban_control',
            'loop_control', 'bot_profile_management', 'run_wait', 'session_reply',
            'session_model_lock', 'provider_auth',
        ):
            feature = features[feature_id]
            self.assertTrue(feature['supported'], feature_id)
            self.assertTrue(feature['profile_enabled'], feature_id)
            self.assertFalse(feature['policy_blocked'], feature_id)
            self.assertTrue(feature['enabled'], feature_id)
            self.assertEqual(feature['status'], 'enabled', feature_id)
            self.assertIsNone(feature['reason'], feature_id)
        self.assertEqual(result['summary']['enabled'], len(capabilities.FEATURE_CATALOG))
        self.assertEqual(result['summary']['disabled'], 0)
        self.assertEqual(result['summary']['denied'], 0)
        self.assertEqual(result['summary']['unsupported'], 0)

    def test_mixed_version_older_gateway_marks_newer_unsupported_but_baseline_enabled(self):
        self.state(code_version='0.9.0')
        result = self.get()
        self.assert_consistent(result)
        features = self.features(result)
        baseline = (
            'conversation_read', 'run_control', 'job_management', 'model_routing',
            'memory_management', 'skill_management', 'kanban_control', 'loop_control',
            'bot_profile_management',
        )
        for feature_id in baseline:
            feature = features[feature_id]
            self.assertTrue(feature['supported'], feature_id)
            self.assertTrue(feature['enabled'], feature_id)
            self.assertEqual(feature['status'], 'enabled', feature_id)
            self.assertIsNone(feature['reason'], feature_id)
        newer = {
            'run_wait': '1.0.0', 'session_reply': '1.0.0', 'session_model_lock': '1.0.0',
            'provider_auth': '1.0.0', 'mcp_connectors': '1.0.0', 'usage_reporting': '1.0.0',
            'fleet_audit': '1.0.0', 'job_model_pinning': '1.0.1', 'toolset_controls': '1.0.2',
        }
        for feature_id, required_version in newer.items():
            feature = features[feature_id]
            self.assertFalse(feature['supported'], feature_id)
            self.assertFalse(feature['enabled'], feature_id)
            self.assertEqual(feature['status'], 'unsupported', feature_id)
            self.assertIn('0.9.0', feature['reason'])
            self.assertIn(required_version, feature['reason'])
            self.assertIn('below required', feature['reason'])
        self.assertEqual(result['summary']['enabled'], len(baseline))
        self.assertEqual(result['summary']['unsupported'], len(newer))
        self.assertEqual(result['gateway']['version'], '0.9.0')

        self.state(code_version='1.0')
        result = self.get()
        self.assert_consistent(result)
        features = self.features(result)
        self.assertTrue(features['session_reply']['enabled'])
        self.assertEqual(features['job_model_pinning']['status'], 'unsupported')
        self.assertEqual(features['toolset_controls']['status'], 'unsupported')

    def test_one_fixture_distinguishes_enabled_disabled_denied_and_unsupported(self):
        self.set_config(self.home, {'disabled_toolsets': ['memory']})
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read', 'operate'])
        self.state(code_version='0.9.0')
        result = self.get()
        self.assert_consistent(result)
        features = self.features(result)
        self.assertEqual({feature['status'] for feature in result['features']},
                         {'enabled', 'disabled', 'denied', 'unsupported'})
        self.assertEqual(features['conversation_read']['status'], 'enabled')
        self.assertEqual(features['job_management']['status'], 'enabled')

        disabled = features['memory_management']
        self.assertTrue(disabled['supported'])
        self.assertFalse(disabled['profile_enabled'])
        self.assertFalse(disabled['policy_blocked'])
        self.assertFalse(disabled['enabled'])
        self.assertEqual(disabled['status'], 'disabled')
        self.assertIn('Toolset disabled by profile: memory', disabled['reason'])

        denied = features['bot_profile_management']
        self.assertTrue(denied['supported'])
        self.assertTrue(denied['profile_enabled'])
        self.assertTrue(denied['policy_blocked'])
        self.assertFalse(denied['enabled'])
        self.assertEqual(denied['status'], 'denied')
        self.assertEqual(denied['reason'], 'Policy denies required tier: admin')

        unsupported = features['session_reply']
        self.assertFalse(unsupported['supported'])
        self.assertFalse(unsupported['enabled'])
        self.assertEqual(unsupported['status'], 'unsupported')
        self.assertIn('below required 1.0.0', unsupported['reason'])
        for status in self.STATUSES:
            self.assertGreater(result['summary'][status], 0, status)

    def test_required_response_structure_gateway_revision_and_bot_scope(self):
        self.state(served_profiles=['alpha', 'beta', 'gamma'],
                   parked_profiles=['beta', 'gamma'],
                   extra_secret='SECRET-GATEWAY-VALUE')
        result = self.get()
        self.assert_consistent(result)
        required = {
            'bot', 'bot_scope', 'source', 'sources', 'gateway_revision', 'gateway',
            'profile', 'features', 'summary', 'observed_at',
        }
        self.assertTrue(required <= set(result))
        self.assertEqual(result['bot'], 'alpha')
        self.assertEqual(result['bot_scope']['bot'], 'alpha')
        self.assertEqual(result['bot_scope']['source'], 'local-profile')
        self.assertTrue(result['bot_scope']['served'])
        self.assertFalse(result['bot_scope']['parked'])
        self.assertFalse(result['bot_scope']['policy_active'])
        self.assertEqual(result['bot_scope']['allowed_tiers'], ['read', 'operate', 'admin'])
        self.assertIn('local-profile', result['source'])
        self.assertIn('gateway_state.json', result['source'])
        self.assertIn('policy.json', result['source'])
        self.assertEqual(result['gateway_revision'], self.SHA)
        self.assertEqual(result['gateway'], {
            'revision': self.SHA,
            'sha': self.SHA,
            'version': '1.0.2',
            'state_present': True,
            'revision_available': True,
            'source': 'gateway_state.json',
        })
        sources = {item['name']: item for item in result['sources']}
        self.assertEqual(set(sources), {'gateway_state.json', 'config.yaml', 'policy.json'})
        self.assertEqual(sources['gateway_state.json']['kind'], 'gateway')
        self.assertTrue(sources['gateway_state.json']['present'])
        self.assertEqual(sources['gateway_state.json']['revision'], self.SHA)
        self.assertEqual(sources['gateway_state.json']['version'], '1.0.2')
        self.assertEqual(sources['config.yaml']['kind'], 'profile')
        self.assertTrue(sources['config.yaml']['present'])
        self.assertEqual(sources['policy.json']['kind'], 'policy')
        self.assertFalse(sources['policy.json']['active'])
        self.assertEqual(result['profile'], {
            'enabled_toolsets': [],
            'disabled_toolsets': [],
            'platform_toolsets': {},
            'mcp_servers': {},
        })
        payload = json.dumps(result)
        self.assertNotIn('beta', payload)
        self.assertNotIn('gamma', payload)
        self.assertNotIn('SECRET-GATEWAY-VALUE', payload)

        (self.home / 'gateway.parked').write_text('parked')
        self.assertTrue(self.get()['bot_scope']['parked'])
        (self.home / 'gateway.parked').unlink()
        self.state(served_profiles=['alpha'], parked_profiles={'alpha': 'maintenance'})
        self.assertTrue(self.get()['bot_scope']['parked'])
        self.state(served_profiles=['alpha'], parked_profiles=['beta'])
        self.assertFalse(self.get()['bot_scope']['parked'])

    def test_gateway_parked_marker_requires_owned_regular_file(self):
        self.state()
        marker = self.home / 'gateway.parked'
        target = self.root / 'marker-target'
        target.write_text('parked')
        marker.symlink_to(target)
        self.assertFalse(self.get()['bot_scope']['parked'])
        marker.unlink()
        source = self.root / 'marker-source'
        source.write_text('parked')
        os.link(source, marker)
        self.assertFalse(self.get()['bot_scope']['parked'])
        marker.unlink()
        marker.mkdir()
        self.assertFalse(self.get()['bot_scope']['parked'])
        marker.rmdir()
        marker.write_text('parked')
        self.assertTrue(self.get()['bot_scope']['parked'])

    def test_bot_id_matching_redaction_pattern_preserves_scope_and_policy(self):
        home = self.profile('sk-alpha')
        self.set_config(home, {})
        self.state(served_profiles=['sk-alpha'], parked_profiles=['beta'])
        self.policy(allowed_bots=['sk-alpha'], allowed_tiers=['read', 'operate', 'admin'],
                    bots={'sk-alpha': {'allowed_tiers': ['read']}})
        result = self.get('sk-alpha')
        self.assert_consistent(result)
        self.assertEqual(result['bot'], 'sk-alpha')
        self.assertEqual(result['bot_scope']['bot'], 'sk-alpha')
        self.assertTrue(result['bot_scope']['served'])
        self.assertFalse(result['bot_scope']['parked'])
        self.assertEqual(result['bot_scope']['allowed_tiers'], ['read'])
        features = self.features(result)
        self.assertEqual(features['conversation_read']['status'], 'enabled')
        self.assertEqual(features['run_control']['status'], 'denied')
        self.assertEqual(features['provider_auth']['status'], 'denied')

    def test_untrusted_or_missing_config_handled_safely(self):
        self.state()
        (self.home / 'config.yaml').unlink()
        result = self.get()
        self.assert_consistent(result)
        sources = {item['name']: item for item in result['sources']}
        self.assertFalse(sources['config.yaml']['present'])

        secret = 'SECRET-CONFIG-TARGET'
        target = self.root / 'config-target.yaml'
        target.write_text(json.dumps({'mcp_servers': {'docs': {'env': {'TOKEN': secret}}}}))
        config = self.home / 'config.yaml'
        config.symlink_to(target)
        with self.assertRaisesRegex(b.BridgeError, 'Cannot read profile config') as caught:
            self.get()
        self.assertNotIn(secret, str(caught.exception))
        self.assertNotIn('config-target', str(caught.exception))
        config.unlink()

        os.link(target, config)
        with self.assertRaisesRegex(b.BridgeError, 'Cannot read profile config') as caught:
            self.get()
        self.assertNotIn(secret, str(caught.exception))
        self.assertNotIn('config-target', str(caught.exception))

    def test_credentials_and_mcp_secrets_are_never_disclosed(self):
        api_secret = 'SECRET-API-KEY-0123456789'
        auth_secret = 'SECRET-AUTH-TOKEN-0123456789'
        beta_secret = 'SECRET-BETA-TOKEN-0123456789'
        url_password = 'SECRET-URL-PASSWORD'
        url_path = 'SECRET-URL-PATH'
        url_query = 'SECRET-URL-QUERY'
        url_fragment = 'SECRET-URL-FRAGMENT'
        env_secret = 'SECRET-MCP-ENV'
        arg_secret = 'SECRET-MCP-ARG'
        header_secret = 'SECRET-MCP-HEADER'
        auth_config_secret = 'SECRET-MCP-AUTH'
        oauth_secret = 'SECRET-MCP-OAUTH'
        local_env_secret = 'SECRET-LOCAL-ENV'
        local_arg_secret = 'SECRET-LOCAL-ARG'
        gateway_secret = 'SECRET-GATEWAY-TOKEN'
        secrets = [
            api_secret, auth_secret, beta_secret, url_password, url_path, url_query,
            url_fragment, env_secret, arg_secret, header_secret, auth_config_secret,
            oauth_secret, local_env_secret, local_arg_secret, gateway_secret,
        ]
        (self.home / '.env').write_text('API_SERVER_KEY=' + api_secret + '\n')
        (self.home / 'auth.json').write_text(json.dumps({
            'token': auth_secret,
            'providers': {'example': {'api_key': auth_secret}},
        }))
        (self.beta / '.env').write_text('API_SERVER_KEY=' + beta_secret + '\n')
        (self.beta / 'auth.json').write_text(json.dumps({'token': beta_secret}))
        self.set_config(self.home, {
            'model': {'provider': 'example', 'api_key': api_secret},
            'mcp_servers': {
                'docs': {
                    'enabled': True,
                    'url': (f'https://user:{url_password}@mcp.example.test:8443/'
                            f'{url_path}?token={url_query}#{url_fragment}'),
                    'env': {'MCP_API_KEY': env_secret},
                    'args': ['--token', arg_secret],
                    'headers': {'Authorization': 'Bearer ' + header_secret},
                    'auth': {'token': auth_config_secret},
                    'oauth': {'client_secret': oauth_secret},
                },
                'local': {
                    'enabled': True,
                    'command': '/opt/bin/mcp-worker',
                    'args': ['--key', local_arg_secret],
                    'env': {'LOCAL_SECRET': local_env_secret},
                },
            },
        })
        self.state(served_profiles=['alpha', 'beta'], parked_profiles=['beta'],
                   api_key=gateway_secret, notes=gateway_secret)
        result = self.get()
        self.assert_consistent(result)
        payload = json.dumps(result)
        for secret in secrets:
            self.assertNotIn(secret, payload)
        self.assertNotIn('beta', payload)
        self.assertEqual(result['bot'], 'alpha')
        self.assertEqual(result['bot_scope']['bot'], 'alpha')
        self.assertEqual(result['bot_scope']['source'], 'local-profile')
        self.assertEqual(result['profile']['mcp_servers'], {
            'docs': {
                'enabled': True,
                'transport_type': 'http',
                'url_host_or_command': 'mcp.example.test',
            },
            'local': {
                'enabled': True,
                'transport_type': 'stdio',
                'url_host_or_command': 'mcp-worker',
            },
        })
        features = self.features(result)
        self.assertEqual(features['mcp:docs']['transport_type'], 'http')
        self.assertEqual(features['mcp:docs']['url_host_or_command'], 'mcp.example.test')
        self.assertTrue(features['mcp:docs']['connector_enabled'])
        self.assertTrue(features['mcp:docs']['enabled'])
        self.assertEqual(features['mcp:local']['transport_type'], 'stdio')
        self.assertEqual(features['mcp:local']['url_host_or_command'], 'mcp-worker')
        docs_entry = dict(features['mcp:docs'])
        docs_entry.pop('id')
        docs_entry.pop('description')
        self.assertNotIn('env', docs_entry)
        self.assertNotIn('args', docs_entry)
        self.assertNotIn('url', docs_entry)
        self.assertNotIn('headers', docs_entry)

    def test_policy_excluded_bot_denied_without_disclosure(self):
        secret = 'SECRET-BETA-PROFILE-VALUE'
        (self.beta / '.env').write_text('API_SERVER_KEY=' + secret + '\n')
        (self.beta / 'auth.json').write_text(json.dumps({'token': secret}))
        self.state(served_profiles=['alpha', 'beta'], parked_profiles=['beta'],
                   token=secret)
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        with self.assertRaises(b.BridgeError) as caught:
            self.get('beta')
        message = str(caught.exception)
        self.assertIn('Policy denies access to this bot', message)
        for value in (secret, self.SHA, 'alpha', 'config.yaml', '1.0.2'):
            self.assertNotIn(value, message)

    def test_policy_read_tier_required_and_policy_active_flag(self):
        self.state()
        baseline = self.get()
        self.assertFalse(baseline['policy_active'])
        self.assertFalse(baseline['bot_scope']['policy_active'])
        self.assertFalse(baseline['sources'][2]['active'])

        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        result = self.get()
        self.assertTrue(result['policy_active'])
        self.assertTrue(result['bot_scope']['policy_active'])
        self.assertTrue(result['sources'][2]['active'])

        for tiers in (['operate'], ['admin'], []):
            with self.subTest(tiers=tiers):
                self.policy(allowed_bots=['alpha'], allowed_tiers=tiers)
                with self.assertRaisesRegex(b.BridgeError, 'read'):
                    self.get()
        self.policy(allowed_bots=['alpha'], allowed_tiers={'alpha': ['operate']})
        with self.assertRaisesRegex(b.BridgeError, 'read'):
            self.get()

    def test_policy_read_only_denies_operate_and_admin_features(self):
        self.state()
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        result = self.get()
        self.assert_consistent(result)
        self.assertEqual(result['bot_scope']['allowed_tiers'], ['read'])
        features = self.features(result)
        for item in capabilities.FEATURE_CATALOG:
            feature = features[item['id']]
            if item['required_tier'] == 'read':
                self.assertTrue(feature['enabled'], item['id'])
                self.assertEqual(feature['status'], 'enabled', item['id'])
                self.assertFalse(feature['policy_blocked'], item['id'])
                self.assertIsNone(feature['reason'], item['id'])
            else:
                self.assertFalse(feature['enabled'], item['id'])
                self.assertTrue(feature['supported'], item['id'])
                self.assertTrue(feature['profile_enabled'], item['id'])
                self.assertTrue(feature['policy_blocked'], item['id'])
                self.assertEqual(feature['status'], 'denied', item['id'])
                self.assertEqual(
                    feature['reason'],
                    f"Policy denies required tier: {item['required_tier']}")
        self.assertGreater(result['summary']['enabled'], 0)
        self.assertGreater(result['summary']['denied'], 0)
        self.assertEqual(result['summary']['disabled'], 0)
        self.assertEqual(result['summary']['unsupported'], 0)

    def test_policy_per_bot_allowed_tiers_mapping(self):
        self.state()
        self.policy(allowed_bots=['alpha', 'beta'],
                    allowed_tiers={'alpha': ['read'], 'beta': ['read', 'operate']})
        alpha = self.get('alpha')
        beta = self.get('beta')
        self.assert_consistent(alpha)
        self.assert_consistent(beta)
        alpha_features = self.features(alpha)
        beta_features = self.features(beta)
        self.assertEqual(alpha['bot_scope']['allowed_tiers'], ['read'])
        self.assertEqual(beta['bot_scope']['allowed_tiers'], ['read', 'operate'])
        self.assertEqual(alpha_features['conversation_read']['status'], 'enabled')
        self.assertEqual(alpha_features['run_control']['status'], 'denied')
        self.assertEqual(beta_features['conversation_read']['status'], 'enabled')
        self.assertEqual(beta_features['run_control']['status'], 'enabled')
        self.assertEqual(beta_features['provider_auth']['status'], 'denied')
        self.assertEqual(beta_features['bot_profile_management']['status'], 'denied')

        self.policy(allowed_bots=['alpha', 'beta'],
                    allowed_tiers=['read', 'operate', 'admin'],
                    bots={'alpha': {'allowed_tiers': ['read']}})
        alpha = self.get('alpha')
        beta = self.get('beta')
        self.assertEqual(alpha['bot_scope']['allowed_tiers'], ['read'])
        self.assertEqual(beta['bot_scope']['allowed_tiers'], ['read', 'operate', 'admin'])
        self.assertEqual(self.features(alpha)['run_control']['status'], 'denied')
        self.assertEqual(self.features(beta)['run_control']['status'], 'enabled')
        self.assertEqual(self.features(beta)['provider_auth']['status'], 'enabled')

    def test_policy_invalid_fails_closed(self):
        self.state()
        invalid_policies = (
            '{}',
            '[]',
            '{broken SECRET-POLICY-VALUE',
            json.dumps({'allowed_bots': 'alpha'}),
            json.dumps({'allowed_bots': ['alpha'], 'allowed_tiers': ['root']}),
            json.dumps({'allowed_bots': ['alpha'], 'allowed_tiers': ['read'],
                        'bots': {'alpha': {'allowed_tiers': 'read'}}}),
            json.dumps({'allowed_bots': ['Bad Name'], 'allowed_tiers': ['read']}),
        )
        b.BASE.mkdir(exist_ok=True)
        for raw in invalid_policies:
            with self.subTest(policy=raw), self.assertRaises(b.BridgeError) as caught:
                (b.BASE / 'policy.json').write_text(raw)
                self.get()
            self.assertIn('Invalid policy', str(caught.exception))
            self.assertNotIn('SECRET-POLICY-VALUE', str(caught.exception))

    def test_profile_disabled_toolsets_including_cron_alias(self):
        self.state()
        for config in (
            {'disabled_toolsets': ['cron']},
            {'agent': {'disabled_toolsets': ['cron']}},
            {'disabled_toolsets': ['cronjob']},
        ):
            with self.subTest(config=config):
                self.set_config(self.home, config)
                result = self.get()
                self.assert_consistent(result)
                features = self.features(result)
                for feature_id in ('job_management', 'job_model_pinning'):
                    feature = features[feature_id]
                    self.assertEqual(feature['status'], 'disabled', feature_id)
                    self.assertFalse(feature['profile_enabled'], feature_id)
                    self.assertFalse(feature['enabled'], feature_id)
                    self.assertTrue(feature['supported'], feature_id)
                    self.assertEqual(feature['reason'],
                                     'Toolset disabled by profile: cronjob')
                self.assertEqual(features['memory_management']['status'], 'enabled')
                self.assertEqual(features['skill_management']['status'], 'enabled')
                self.assertEqual(features['conversation_read']['status'], 'enabled')

        self.set_config(self.home, {'disabled_toolsets': ['memory', 'skills']})
        result = self.get()
        self.assert_consistent(result)
        features = self.features(result)
        self.assertEqual(features['memory_management']['reason'],
                         'Toolset disabled by profile: memory')
        self.assertEqual(features['skill_management']['reason'],
                         'Toolset disabled by profile: skills')
        self.assertEqual(features['job_management']['status'], 'enabled')

    def test_profile_nonempty_enabled_toolsets_omits_toolset(self):
        self.state()
        self.set_config(self.home, {'enabled_toolsets': ['memory']})
        result = self.get()
        self.assert_consistent(result)
        features = self.features(result)
        self.assertEqual(features['memory_management']['status'], 'enabled')
        for feature_id, toolset in (('job_management', 'cronjob'),
                                    ('job_model_pinning', 'cronjob'),
                                    ('skill_management', 'skills')):
            feature = features[feature_id]
            self.assertEqual(feature['status'], 'disabled', feature_id)
            self.assertFalse(feature['profile_enabled'], feature_id)
            self.assertEqual(feature['reason'],
                             f'Toolset not enabled by profile: {toolset}')
        for feature_id in ('conversation_read', 'run_control', 'session_reply',
                           'toolset_controls', 'provider_auth'):
            self.assertEqual(features[feature_id]['status'], 'enabled', feature_id)

        self.set_config(self.home, {'enabled_toolsets': ['cron', 'memory', 'skills']})
        features = self.features(self.get())
        self.assertEqual(features['job_management']['status'], 'enabled')
        self.assertEqual(features['job_model_pinning']['status'], 'enabled')
        self.assertEqual(features['memory_management']['status'], 'enabled')
        self.assertEqual(features['skill_management']['status'], 'enabled')

    def test_profile_wildcard_and_scalar_toolset_configuration(self):
        self.state()
        for config in (
            {'disabled_toolsets': ['*']},
            {'disabled_toolsets': ['all']},
            {'agent': {'disabled_toolsets': ['*']}},
            {'disabled_toolsets': '*'},
        ):
            with self.subTest(config=config):
                self.set_config(self.home, config)
                result = self.get()
                self.assert_consistent(result)
                features = self.features(result)
                for feature_id in ('memory_management', 'skill_management',
                                   'job_management'):
                    self.assertEqual(features[feature_id]['status'], 'disabled',
                                     feature_id)
                    self.assertFalse(features[feature_id]['profile_enabled'],
                                     feature_id)

        self.set_config(self.home, {
            'enabled_toolsets': '*',
            'platform_toolsets': {'api_server': ['*']},
        })
        features = self.features(self.get())
        for feature_id in ('memory_management', 'skill_management',
                           'job_management'):
            self.assertEqual(features[feature_id]['status'], 'enabled', feature_id)

        self.set_config(self.home, {'disabled_toolsets': 'memory'})
        features = self.features(self.get())
        self.assertEqual(features['memory_management']['status'], 'disabled')
        self.assertEqual(features['skill_management']['status'], 'enabled')

    def test_profile_platform_toolsets_api_server_gating(self):
        self.state()
        self.set_config(self.home, {'platform_toolsets': {'api_server': ['memory']}})
        result = self.get()
        self.assert_consistent(result)
        features = self.features(result)
        self.assertEqual(features['memory_management']['status'], 'enabled')
        for feature_id, toolset in (('job_management', 'cronjob'),
                                    ('job_model_pinning', 'cronjob'),
                                    ('skill_management', 'skills')):
            feature = features[feature_id]
            self.assertEqual(feature['status'], 'disabled', feature_id)
            self.assertEqual(feature['reason'],
                             f'Toolset not enabled for api_server: {toolset}')
        self.assertEqual(features['conversation_read']['status'], 'enabled')

        self.set_config(self.home, {'platform_toolsets': {'api_server': ['cron']}})
        features = self.features(self.get())
        self.assertEqual(features['job_management']['status'], 'enabled')
        self.assertEqual(features['job_model_pinning']['status'], 'enabled')
        self.assertEqual(features['memory_management']['status'], 'disabled')
        self.assertEqual(features['skill_management']['status'], 'disabled')

        self.set_config(self.home, {'platform_toolsets': {'api_server': []}})
        features = self.features(self.get())
        for feature_id in ('job_management', 'job_model_pinning',
                           'memory_management', 'skill_management'):
            self.assertEqual(features[feature_id]['status'], 'disabled', feature_id)
        self.assertEqual(features['conversation_read']['status'], 'enabled')

    def test_profile_mcp_server_gating_disabled_and_platform_listed(self):
        self.state()
        self.set_config(self.home, {
            'mcp_servers': {
                'docs': {'enabled': False, 'url': 'https://docs.example.test/mcp'},
                'search': {'enabled': True, 'url': 'https://search.example.test/mcp'},
                'local': {'disabled': True, 'command': '/opt/bin/worker'},
            },
            'platform_toolsets': {'api_server': ['docs', 'search']},
        })
        result = self.get()
        self.assert_consistent(result)
        self.assertEqual(result['summary']['total'], len(capabilities.FEATURE_CATALOG) + 3)
        features = self.features(result)
        docs = features['mcp:docs']
        self.assertTrue(docs['supported'])
        self.assertFalse(docs['profile_enabled'])
        self.assertFalse(docs['connector_enabled'])
        self.assertFalse(docs['enabled'])
        self.assertEqual(docs['status'], 'disabled')
        self.assertEqual(docs['reason'], 'MCP connector disabled by profile: docs')
        self.assertEqual(docs['transport_type'], 'http')
        self.assertEqual(docs['url_host_or_command'], 'docs.example.test')
        local = features['mcp:local']
        self.assertEqual(local['status'], 'disabled')
        self.assertEqual(local['reason'], 'MCP connector disabled by profile: local')
        self.assertEqual(local['transport_type'], 'stdio')
        self.assertEqual(local['url_host_or_command'], 'worker')
        search = features['mcp:search']
        self.assertTrue(search['supported'])
        self.assertTrue(search['profile_enabled'])
        self.assertTrue(search['connector_enabled'])
        self.assertTrue(search['enabled'])
        self.assertEqual(search['status'], 'enabled')
        self.assertEqual(search['transport_type'], 'http')
        self.assertEqual(search['url_host_or_command'], 'search.example.test')

        self.set_config(self.home, {
            'mcp_servers': {'docs': {'enabled': True, 'url': 'https://docs.example.test/mcp'}},
            'platform_toolsets': {'api_server': ['memory']},
        })
        result = self.get()
        self.assert_consistent(result)
        docs = self.features(result)['mcp:docs']
        self.assertTrue(docs['connector_enabled'])
        self.assertFalse(docs['profile_enabled'])
        self.assertEqual(docs['status'], 'disabled')
        self.assertEqual(docs['reason'],
                         'MCP connector not enabled in platform_toolsets: docs')

    def test_profile_mcp_gating_uses_api_server_scope(self):
        self.state()
        self.set_config(self.home, {
            'mcp_servers': {'docs': {'enabled': True, 'url': 'https://docs.example.test/mcp'}},
            'platform_toolsets': {'telegram': ['memory']},
        })
        result = self.get()
        self.assert_consistent(result)
        docs = self.features(result)['mcp:docs']
        self.assertTrue(docs['profile_enabled'])
        self.assertTrue(docs['enabled'])
        self.assertEqual(docs['status'], 'enabled')

        self.set_config(self.home, {
            'mcp_servers': {'docs': {'enabled': True, 'url': 'https://docs.example.test/mcp'}},
            'platform_toolsets': {'api_server': ['memory'], 'telegram': ['docs']},
        })
        result = self.get()
        self.assert_consistent(result)
        docs = self.features(result)['mcp:docs']
        self.assertFalse(docs['profile_enabled'])
        self.assertEqual(docs['status'], 'disabled')
        self.assertEqual(docs['reason'],
                         'MCP connector not enabled in platform_toolsets: docs')

    def test_toolset_gates_do_not_affect_features_without_toolset(self):
        self.state()
        self.set_config(self.home, {
            'disabled_toolsets': ['cron', 'memory', 'skills'],
            'platform_toolsets': {'api_server': []},
            'mcp_servers': {'docs': {'enabled': False, 'url': 'https://docs.example.test'}},
        })
        result = self.get()
        self.assert_consistent(result)
        features = self.features(result)
        for item in capabilities.FEATURE_CATALOG:
            feature = features[item['id']]
            if item['toolset'] is None:
                self.assertTrue(feature['supported'], item['id'])
                self.assertTrue(feature['profile_enabled'], item['id'])
                self.assertTrue(feature['enabled'], item['id'])
                self.assertEqual(feature['status'], 'enabled', item['id'])
            else:
                self.assertFalse(feature['profile_enabled'], item['id'])
                self.assertEqual(feature['status'], 'disabled', item['id'])
        self.assertEqual(features['mcp:docs']['status'], 'disabled')

    def test_gateway_missing_state_all_unsupported_with_revision_unavailable(self):
        self.assertFalse(b.GATEWAY_STATE.exists())
        result = self.get()
        self.assertEqual(result['gateway'], {
            'revision': None,
            'sha': None,
            'version': None,
            'state_present': False,
            'revision_available': False,
            'source': 'gateway_state.json',
        })
        self.assertIsNone(result['gateway_revision'])
        source = result['sources'][0]
        self.assertEqual(source['name'], 'gateway_state.json')
        self.assertFalse(source['present'])
        self.assertIsNone(source['revision'])
        self.assertIsNone(source['version'])
        self.assert_all_unsupported(result, 'Gateway revision unavailable')

    def test_gateway_missing_or_invalid_sha_unsupported_even_with_valid_version(self):
        base = {'code_version': '1.0.2', 'served_profiles': ['alpha'], 'parked_profiles': []}
        cases = [
            ('missing', dict(base)),
            ('none', dict(base, code_sha=None)),
            ('empty', dict(base, code_sha='')),
            ('word', dict(base, code_sha='synthetic')),
            ('short', dict(base, code_sha='abc123')),
            ('too_long', dict(base, code_sha='a' * 65)),
            ('non_hex', dict(base, code_sha='g' * 40)),
            ('padded', dict(base, code_sha=' ' + self.SHA)),
            ('number', dict(base, code_sha=12345)),
            ('boolean', dict(base, code_sha=True)),
            ('list', dict(base, code_sha=[self.SHA])),
        ]
        for label, payload in cases:
            with self.subTest(case=label):
                self.remove_gateway()
                b.GATEWAY_STATE.write_text(json.dumps(payload))
                result = self.get()
                self.assertTrue(result['gateway']['state_present'])
                self.assertEqual(result['gateway']['version'], '1.0.2')
                self.assertIsNone(result['gateway_revision'])
                self.assertIsNone(result['gateway']['revision'])
                self.assertIsNone(result['gateway']['sha'])
                self.assertFalse(result['gateway']['revision_available'])
                self.assertIsNone(result['sources'][0]['revision'])
                self.assert_all_unsupported(result, 'Gateway revision unavailable')

    def test_gateway_missing_or_unparseable_version_unsupported_with_valid_sha(self):
        base = {'code_sha': self.SHA, 'served_profiles': ['alpha'], 'parked_profiles': []}
        cases = [
            ('missing', dict(base)),
            ('none', dict(base, code_version=None)),
            ('empty', dict(base, code_version='')),
            ('prefix', dict(base, code_version='v1.0.2')),
            ('major_only', dict(base, code_version='1')),
            ('four_parts', dict(base, code_version='1.2.3.4')),
            ('non_numeric', dict(base, code_version='1.0.x')),
            ('padded', dict(base, code_version=' 1.0.2')),
            ('suffix', dict(base, code_version='1.0.2-beta')),
            ('number', dict(base, code_version=102)),
            ('list', dict(base, code_version=['1.0.2'])),
            ('huge_digits', dict(base, code_version='9' * 5000)),
            ('overlong', dict(base, code_version='1.' + '0' * 40)),
        ]
        for label, payload in cases:
            with self.subTest(case=label):
                self.remove_gateway()
                b.GATEWAY_STATE.write_text(json.dumps(payload))
                result = self.get()
                self.assertTrue(result['gateway']['state_present'])
                self.assertTrue(result['gateway']['revision_available'])
                self.assertEqual(result['gateway_revision'], self.SHA)
                self.assertEqual(result['gateway']['sha'], self.SHA)
                self.assertIsNone(result['gateway']['version'])
                self.assertIsNone(result['sources'][0]['version'])
                self.assert_all_unsupported(result, 'Gateway version/revision unverifiable')

    def test_gateway_uppercase_and_alternate_valid_hex_accepted(self):
        for sha in (
            'ABCDEF0123456789ABCDEF0123456789ABCDEF01',
            'aBcDeF0123456789abcdef0123456789ABCDEF01',
            'abcdef0',
            'a' * 64,
        ):
            with self.subTest(sha=sha):
                self.state(code_sha=sha)
                result = self.get()
                self.assert_consistent(result)
                self.assertEqual(result['gateway_revision'], sha)
                self.assertEqual(result['gateway']['revision'], sha)
                self.assertEqual(result['gateway']['sha'], sha)
                self.assertTrue(result['gateway']['revision_available'])
                self.assertEqual(result['sources'][0]['revision'], sha)
                self.assertTrue(self.features(result)['conversation_read']['enabled'])
                self.assertEqual(result['summary']['enabled'],
                                 len(capabilities.FEATURE_CATALOG))

    def test_gateway_malformed_untrusted_and_symlink_state_handled_safely(self):
        secret = 'SECRET-GATEWAY-FILE-VALUE'
        valid = {
            'code_sha': self.SHA,
            'code_version': '1.0.2',
            'served_profiles': ['alpha'],
            'parked_profiles': [],
        }
        self.remove_gateway()
        b.GATEWAY_STATE.write_text('{"secret": "' + secret + '", broken')
        result = self.get()
        self.assertFalse(result['gateway']['state_present'])
        self.assertNotIn(secret, json.dumps(result))
        self.assert_all_unsupported(result, 'Gateway revision unavailable')

        self.remove_gateway()
        b.GATEWAY_STATE.write_text(json.dumps([secret]))
        result = self.get()
        self.assertFalse(result['gateway']['state_present'])
        self.assertNotIn(secret, json.dumps(result))
        self.assert_all_unsupported(result, 'Gateway revision unavailable')

        target = self.root / 'gateway-target.json'
        target.write_text(json.dumps(dict(valid, secret=secret)))
        self.remove_gateway()
        b.GATEWAY_STATE.symlink_to(target)
        result = self.get()
        self.assertFalse(result['gateway']['state_present'])
        self.assertNotIn(secret, json.dumps(result))
        self.assertEqual(target.read_text(), json.dumps(dict(valid, secret=secret)))
        self.assert_all_unsupported(result, 'Gateway revision unavailable')

        self.remove_gateway()
        b.GATEWAY_STATE.symlink_to(self.root / 'missing-target.json')
        result = self.get()
        self.assertFalse(result['gateway']['state_present'])
        self.assert_all_unsupported(result, 'Gateway revision unavailable')

        source = self.root / 'gateway-hardlink-source.json'
        source.write_text(json.dumps(dict(valid, secret=secret)))
        self.remove_gateway()
        os.link(source, b.GATEWAY_STATE)
        result = self.get()
        self.assertFalse(result['gateway']['state_present'])
        self.assertNotIn(secret, json.dumps(result))
        self.assert_all_unsupported(result, 'Gateway revision unavailable')

        self.remove_gateway()
        b.GATEWAY_STATE.mkdir()
        result = self.get()
        self.assertFalse(result['gateway']['state_present'])
        self.assert_all_unsupported(result, 'Gateway revision unavailable')

        self.remove_gateway()
        b.GATEWAY_STATE.write_text(json.dumps(dict(valid, secret=secret)))
        result = self.get()
        self.assertTrue(result['gateway']['state_present'])
        self.assertEqual(result['gateway_revision'], self.SHA)
        self.assertNotIn(secret, json.dumps(result))
        self.assert_consistent(result)

    def test_invalid_bot_ids_missing_profiles_and_symlink_profile(self):
        self.state()
        for bot in (None, 123, '', '   ', '../alpha', 'alpha/beta', '.hidden',
                    'Alpha Space', 'x' * 65, 'default'):
            with self.subTest(bot=bot), self.assertRaises(b.BridgeError):
                self.get(bot)
        with self.assertRaisesRegex(b.BridgeError, 'not found'):
            self.get('ghost')
        linked = b.PROFILES / 'linked'
        linked.symlink_to(self.home, target_is_directory=True)
        with self.assertRaisesRegex(b.BridgeError, 'not a real directory'):
            self.get('linked')
        empty = b.PROFILES / 'empty'
        empty.mkdir()
        with self.assertRaisesRegex(b.BridgeError, 'not a Hermes profile'):
            self.get('empty')
        self.assertEqual(self.get(' ALPHA ')['bot'], 'alpha')

    def test_read_only_no_mutation_no_live_calls(self):
        self.set_config(self.home, {
            'enabled_toolsets': ['memory', 'skills'],
            'mcp_servers': {
                'docs': {
                    'enabled': True,
                    'url': 'https://docs.example.test/mcp',
                    'env': {'MCP_TOKEN': 'SECRET-READONLY'},
                },
            },
        })
        (self.home / '.env').write_text('API_SERVER_KEY=SECRET-READONLY-KEY-0123456789\n')
        (self.home / 'auth.json').write_text(json.dumps({'token': 'SECRET-READONLY-AUTH'}))
        (self.home / 'cron' / 'jobs.json').write_text(json.dumps({'jobs': []}))
        self.state()
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        before_profiles = self.snapshot_tree(b.PROFILES)
        before_gateway = b.GATEWAY_STATE.read_bytes()
        before_policy = (b.BASE / 'policy.json').read_bytes()
        before_base = self.snapshot_tree(b.BASE)
        self.native_mock.reset_mock()
        with (
            mock.patch.object(b, '_api', side_effect=AssertionError('live API call')),
            mock.patch.object(b, 'api_key', side_effect=AssertionError('key access')),
            mock.patch.object(b, '_provision_key', side_effect=AssertionError('key provisioning')),
            mock.patch.object(b.httpx, 'AsyncClient',
                              side_effect=AssertionError('network client')),
        ):
            result = self.get()
        self.assert_consistent(result)
        self.assertTrue(result['policy_active'])
        self.assertEqual(self.snapshot_tree(b.PROFILES), before_profiles)
        self.assertEqual(b.GATEWAY_STATE.read_bytes(), before_gateway)
        self.assertEqual((b.BASE / 'policy.json').read_bytes(), before_policy)
        self.assertEqual(self.snapshot_tree(b.BASE), before_base)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assertGreater(self.native_mock.call_count, 0)
        for call in self.native_mock.call_args_list:
            payload = call.args[1] if len(call.args) > 1 else call.kwargs.get('payload')
            self.assertEqual(set(payload), {'content'})

    def test_mcp_tool_catalog_registration_and_read_governance(self):
        tools = {tool.name: tool for tool in asyncio.run(b.mcp.list_tools())}
        self.assertIn('get_bot_capabilities', tools)
        schema = tools['get_bot_capabilities'].input_schema
        self.assertIn('bot', schema['properties'])
        self.assertEqual(schema['properties']['bot']['type'], 'string')
        self.assertIn('bot', schema.get('required', []))
        self.state()
        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'])
        with self.assertRaisesRegex(b.BridgeError, 'read'):
            self.get()
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        result = self.get()
        self.assertTrue(result['policy_active'])



import bridge
import wave6

class CapabilitiesGatewayDiscoveryP02Tests(unittest.TestCase):
    def test_capabilities_surfaces_gateway_discovery_and_fallback(self):
        import yaml as _yaml
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            profiles = root / 'profiles'
            profiles.mkdir(mode=0o700)
            bot_home = profiles / 'alpha'
            bot_home.mkdir(mode=0o700)
            (bot_home / 'config.yaml').write_text(_yaml.safe_dump({
                'enabled_toolsets': ['web'],
                'skills': {'disabled': ['old-skill']},
            }), encoding='utf-8')
            gw_state = root / 'gateway_state.json'
            gw_state.write_text(json.dumps({'code_version': '1.2.0', 'code_sha': 'abc1234', 'served_profiles': ['alpha']}), encoding='utf-8')
            with mock.patch.object(bridge, 'PROFILES', profiles), \
                 mock.patch.object(bridge, 'GATEWAY_STATE', gw_state), \
                 mock.patch.object(bridge, '_yaml_load', side_effect=lambda p: _yaml.safe_load(p.read_text(encoding='utf-8')) or {} if p.exists() else {}), \
                 mock.patch.object(wave6.w, 'parse_config', side_effect=lambda raw: _yaml.safe_load(raw) or {}), \
                 mock.patch.object(wave6, '_gateway_get_json_with_reason', side_effect=lambda _n, _h, path: ({'toolsets': ['web', 'cron']} if 'toolsets' in path else {'skills': ['s1']}, '')):
                res = capabilities.get_bot_capabilities('alpha')
            self.assertTrue(res['gateway_discovery']['reachable'])
            self.assertEqual(res['gateway_discovery']['available_toolsets'], ['web', 'cron'])
            self.assertEqual(res['gateway_discovery']['available_skills'], ['s1'])
            self.assertEqual(res['disabled_skills'], ['old-skill'])


if __name__ == '__main__':
    unittest.main()
