"""Regression tests for the live deploy + live MCP QA fixes (Dec 28)."""
import asyncio
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

import bridge
import bot_inspector
import capabilities
import wave1
import wave2
import wave3
import wave5
import wave6


class _ProfileFixture(unittest.TestCase):
    bot = 'radar'

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.profiles = self.root / 'profiles'
        self.profiles.mkdir(mode=0o700)
        self.base = self.root / 'bridge'
        self.base.mkdir(mode=0o700)
        self.home = self.profiles / self.bot
        self.home.mkdir(mode=0o700)
        (self.home / 'SOUL.md').write_text('# Radar\n', encoding='utf-8')
        (self.home / 'profile.yaml').write_text('description: radar\n', encoding='utf-8')
        (self.home / 'config.yaml').write_text(yaml.safe_dump({
            'model': {'provider': 'opencode-go', 'default': 'glm-5', 'reasoning_effort': 'medium', 'service_tier': 'auto'},
        }), encoding='utf-8')
        (self.home / '.env').write_text('API_SERVER_KEY=0123456789abcdef0123\nOPENCODE_GO_API_KEY=sk-live-abcdefghijklmnop\n', encoding='utf-8')
        os.chmod(self.home / '.env', 0o600)
        (self.home / 'cron').mkdir(mode=0o700)
        (self.home / 'cron' / 'jobs.json').write_text(json.dumps({'jobs': [
            {'id': 'job-1', 'name': 'Scan', 'schedule': '0 9 * * *', 'prompt': 'Check', 'deliver': 'local',
             'timezone': 'UTC', 'enabled': False, 'state': 'paused', 'next_run_at': '2099-01-01T00:00:00Z'},
        ]}), encoding='utf-8')
        self.gw_state = self.root / 'gateway_state.json'
        self.gw_state.write_text(json.dumps({'code_version': '1.1.1', 'code_sha': 'abc', 'served_profiles': [self.bot], 'parked_profiles': []}), encoding='utf-8')
        load = lambda p: yaml.safe_load(p.read_text(encoding='utf-8')) or {} if p.exists() else {}
        self.patches = [
            mock.patch.object(bridge, 'PROFILES', self.profiles),
            mock.patch.object(bridge, 'BASE', self.base),
            mock.patch.object(bridge, 'GATEWAY_STATE', self.gw_state),
            mock.patch.object(bridge, '_yaml_load', side_effect=load),
            mock.patch.object(bridge, '_yaml_dump', side_effect=lambda d: yaml.safe_dump(d, sort_keys=False)),
            mock.patch.object(wave1, 'parse_config', side_effect=lambda raw: yaml.safe_load(raw) or {}),
            mock.patch.object(wave3, 'dump_yaml', side_effect=lambda d: yaml.safe_dump(d, sort_keys=False)),
            mock.patch.object(wave3, 'resolve_schedule', return_value={'kind': 'cron', 'expr': '0 9 * * *'}),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        self.tmp.cleanup()


class InspectorAuthTests(_ProfileFixture):
    def test_authenticated_opencode_go_is_not_reported_missing(self):
        status = wave5.get_bot_provider_auth_status(self.bot)
        self.assertTrue(status['configured_provider_authenticated'])
        with mock.patch.object(wave6, '_gateway_get_json_with_reason', return_value=(None, 'http_404')):
            res = bot_inspector.inspect_bot(self.bot)
        readiness = res['model_routing']['auth_readiness']
        self.assertTrue(readiness['ready'])
        self.assertEqual(readiness['source'], 'get_bot_provider_auth_status')
        self.assertIn('opencode-go', readiness['configured_providers'])
        self.assertFalse(any('credentials are not configured' in b for b in res['health']['blockers']))
        self.assertNotIn('sk-live-abcdefghijklmnop', json.dumps(res))

    def test_missing_provider_credentials_still_block(self):
        (self.home / '.env').write_text('API_SERVER_KEY=0123456789abcdef0123\n', encoding='utf-8')
        with mock.patch.object(wave6, '_gateway_get_json_with_reason', return_value=(None, 'http_404')):
            res = bot_inspector.inspect_bot(self.bot)
        self.assertFalse(res['model_routing']['auth_readiness']['ready'])
        self.assertTrue(any('opencode-go credentials are not configured' in b for b in res['health']['blockers']))

    def test_real_provider_rows_shape_counts_authenticated(self):
        rows = wave5.profile_provider_auth(self.home)['providers']
        self.assertTrue(rows['opencode-go']['authenticated'])
        self.assertNotIn('configured', rows['opencode-go'])


class GatewayDiscoveryAuthTests(_ProfileFixture):
    def _client(self, status=200, payload=None, calls=None):
        calls = calls if calls is not None else []

        class Resp:
            status_code = status

            def json(self_inner):
                return payload if payload is not None else {'toolsets': ['web']}

        class Client:
            def __init__(self_inner, *a, **k):
                pass

            def __enter__(self_inner):
                return self_inner

            def __exit__(self_inner, *a):
                return False

            def get(self_inner, url, headers=None):
                calls.append((url, dict(headers or {})))
                return Resp()

        return Client, calls

    def test_discovery_uses_profile_scoped_authenticated_path(self):
        Client, calls = self._client()
        with mock.patch.object(wave6.httpx, 'Client', Client):
            data, reason = wave6._gateway_get_json_with_reason(self.bot, self.home, '/v1/toolsets')
        self.assertEqual(reason, '')
        self.assertEqual(data, {'toolsets': ['web']})
        url, headers = calls[0]
        self.assertEqual(url, bridge.API.rstrip('/') + '/p/radar/v1/toolsets')
        self.assertEqual(headers['Authorization'], 'Bearer 0123456789abcdef0123')
        self.assertNotIn('X-Hermes-Profile', headers)

    def test_fallback_reason_is_redacted_http_status(self):
        Client, _ = self._client(status=401)
        with mock.patch.object(wave6.httpx, 'Client', Client):
            ts = wave6.list_bot_toolsets(self.bot)
            sk = wave6.list_bot_skills(self.bot)
            caps = capabilities.get_bot_capabilities(self.bot)
        self.assertEqual(ts['discovery_source'], 'local')
        self.assertEqual(ts['fallback_reason'], 'http_401')
        self.assertEqual(sk['fallback_reason'], 'http_401')
        self.assertEqual(caps['gateway_discovery']['fallback_reason'], 'http_401')
        self.assertNotIn('0123456789abcdef0123', json.dumps([ts, sk, caps]))

    def test_success_has_no_fallback_reason(self):
        Client, calls = self._client(payload={'skills': [{'name': 'a'}]})
        with mock.patch.object(wave6.httpx, 'Client', Client):
            sk = wave6.list_bot_skills(self.bot)
        self.assertEqual(sk['discovery_source'], 'local+gateway')
        self.assertNotIn('fallback_reason', sk)
        self.assertTrue(calls[0][0].endswith('/p/radar/v1/skills'))

    def test_missing_key_reason(self):
        (self.home / '.env').write_text('', encoding='utf-8')
        data, reason = wave6._gateway_get_json_with_reason(self.bot, self.home, '/v1/skills')
        self.assertIsNone(data)
        self.assertEqual(reason, 'api_key_missing')


class ModelRoutingTests(_ProfileFixture):
    def test_gateway_supported_present(self):
        routing = wave6.get_bot_model_routing(self.bot)
        self.assertEqual(routing['gateway_supported']['reasoning_effort'], 'config_persisted')
        self.assertEqual(routing['gateway_supported']['service_tier'], 'config_persisted')


class CronParityFixTests(_ProfileFixture):
    def test_repeat_dict_matches_requested_integer(self):
        job = {'id': 'j', 'repeat': {'times': 2, 'completed': 0}}
        res = wave3.verify_pin({'job': job}, {'repeat': 2, 'reasoning_effort': 'low'})
        self.assertEqual(res['unconfirmed_fields'], ['reasoning_effort'])
        self.assertEqual(res['gateway_dropped_fields'], ['reasoning_effort'])
        ok = wave3.verify_pin({'job': {'repeat': {'times': 2, 'completed': 0}}}, {'repeat': 2})
        self.assertNotIn('unconfirmed_fields', ok)
        mismatch = wave3.verify_pin({'job': {'repeat': {'times': 3, 'completed': 0}}}, {'repeat': 2})
        self.assertEqual(mismatch['unconfirmed_fields'], ['repeat'])
        self.assertNotIn('gateway_dropped_fields', mismatch)
        dropped = wave3.verify_pin({'job': {'repeat': None}}, {'repeat': 2})
        self.assertEqual(dropped['gateway_dropped_fields'], ['repeat'])

    def test_context_from_string_vs_list(self):
        res = wave3.verify_pin({'job': {'context_from': ['job-1']}}, {'context_from': 'job-1'})
        self.assertNotIn('unconfirmed_fields', res)

    def test_model_pin_unconfirmed_still_reports_other_fields(self):
        res = wave3.verify_pin({'job': {'provider': None, 'model': None}}, {'provider': 'openrouter', 'model': 'm', 'repeat': 2})
        self.assertEqual(res['code'], 'model_pin_unconfirmed')
        self.assertEqual(res['unconfirmed_fields'], ['repeat'])
        self.assertEqual(res['gateway_dropped_fields'], ['provider', 'model', 'repeat'])

    def _executions(self, rows):
        db = sqlite3.connect(self.home / 'cron' / 'executions.db')
        db.execute('CREATE TABLE executions (id TEXT, job_id TEXT, status TEXT, pid INTEGER, claimed_at TEXT, run_id TEXT)')
        db.executemany('INSERT INTO executions VALUES (?, ?, ?, ?, ?, ?)', rows)
        db.commit()
        db.close()

    def test_cancel_paused_job_without_live_run_is_clean_noop(self):
        with mock.patch.object(wave2, 'api', new=mock.AsyncMock(side_effect=AssertionError('gateway must not be called'))) as api:
            res = asyncio.run(wave3.cancel_bot_job_run(self.bot, 'job-1', dry_run=False))
        api.assert_not_awaited()
        self.assertFalse(res['applied'])
        self.assertFalse(res['cancelled'])
        self.assertEqual(res['status'], 'no_run_in_flight')
        self.assertTrue(res['retains_schedule'])
        self.assertNotIn('error', res)
        self.assertTrue((self.home / 'cron' / 'jobs.json').exists())

    def test_cancel_live_run_writes_native_marker(self):
        self._executions([('exec-1', 'job-1', 'running', os.getpid(), '2026-12-28T10:00:00Z', None),
                          ('exec-old', 'job-1', 'running', 2 ** 22 + 12345, '2026-12-28T09:00:00Z', None)])
        prev = asyncio.run(wave3.cancel_bot_job_run(self.bot, 'job-1', dry_run=True))
        self.assertTrue(prev['in_flight'])
        self.assertEqual(prev['execution_id'], 'exec-1')
        self.assertFalse((self.home / 'cron' / 'cancels').exists())
        res = asyncio.run(wave3.cancel_bot_job_run(self.bot, 'job-1', reason='operator stop', dry_run=False))
        self.assertTrue(res['applied'])
        self.assertEqual(res['execution_id'], 'exec-1')
        marker = self.home / 'cron' / 'cancels' / 'exec-1.cancel'
        self.assertEqual(marker.read_text(encoding='utf-8'), 'operator stop')
        again = asyncio.run(wave3.cancel_bot_job_run(self.bot, 'job-1', dry_run=False))
        self.assertTrue(again['already_requested'])

    def test_cancel_unknown_job_reports_not_found(self):
        res = asyncio.run(wave3.cancel_bot_job_run(self.bot, 'missing-job', dry_run=False))
        self.assertFalse(res['applied'])

    def test_checkpoint_clear_preview_apply_and_validation(self):
        wave3.set_bot_job_checkpoint(self.bot, 'job-1', cursor='c1', dry_run=False)
        self.assertTrue(wave3.get_bot_job_checkpoint(self.bot, 'job-1')['exists'])
        prev = wave3.set_bot_job_checkpoint(self.bot, 'job-1', clear=True, dry_run=True)
        self.assertFalse(prev['applied'])
        self.assertIsNone(prev['after'])
        self.assertTrue(wave3.get_bot_job_checkpoint(self.bot, 'job-1')['exists'])
        with self.assertRaises(bridge.BridgeError):
            wave3.set_bot_job_checkpoint(self.bot, 'job-1', cursor='x', clear=True)
        with self.assertRaises(bridge.BridgeError):
            wave3.set_bot_job_checkpoint(self.bot, 'job-1', clear='yes')
        cleared = wave3.set_bot_job_checkpoint(self.bot, 'job-1', clear=True, dry_run=False)
        self.assertTrue(cleared['applied'])
        self.assertFalse(wave3.get_bot_job_checkpoint(self.bot, 'job-1')['exists'])
        again = wave3.set_bot_job_checkpoint(self.bot, 'job-1', clear=True, dry_run=False)
        self.assertFalse(again['applied'])


class YamlFallbackTests(_ProfileFixture):
    def test_bridge_imports_and_reads_disabled_skills_without_pyyaml(self):
        (self.home / 'config.yaml').write_text(
            'skills:\n  disabled:\n    - web-search\n    - "code"\ndisabled_skills: [top]\n', encoding='utf-8')
        with mock.patch.object(wave6, '_pyyaml', None):
            self.assertEqual(sorted(wave6._safe_disabled_skills(self.home)), ['code', 'top', 'web-search'])

    def test_fallback_matches_pyyaml(self):
        raw = 'skills:\n  disabled:\n    - a\n  x: 1\nother:\n  disabled:\n    - nope\n'
        self.assertEqual(
            wave6._disabled_skills_from_config(yaml.safe_load(raw)),
            wave6._disabled_skills_from_config(wave6._fallback_disabled_skills_config(raw)),
        )


class UiMetaBuilderTests(_ProfileFixture):
    def test_schema_exposes_ui_meta_and_clear(self):
        tools = {t.name: t for t in asyncio.run(bridge.mcp.list_tools())}
        self.assertEqual(len(tools), 127)
        self.assertIn('ui_meta', tools['create_bot'].input_schema['properties'])
        self.assertIn('ui_meta', tools['update_bot'].input_schema['properties'])
        self.assertIn('clear', tools['set_bot_job_checkpoint'].input_schema['properties'])

    def test_ui_meta_validation(self):
        self.assertEqual(bridge._validate_ui_meta_arg({'color': 'blue', 'tags': ['a']}), {'color': 'blue', 'tags': ['a']})
        for bad in (['x'], {'api_key': 'x'}, {'note': 'sk-abcdefghijklmnop'}, {'n': object()}):
            with self.assertRaises(bridge.BridgeError):
                bridge._validate_ui_meta_arg(bad)

    def test_update_bot_merges_ui_meta(self):
        (self.home / 'profile.yaml').write_text(yaml.safe_dump({'ui_meta': {'hermes-bots': {'title': 'Radar'}, 'keep': 1}}), encoding='utf-8')
        with mock.patch.object(bridge, '_run_hermes', return_value={'ok': True, 'applied': []}), \
             mock.patch.object(wave1, 'snapshot', return_value='snap'), \
             mock.patch.object(wave1, 'route', return_value={'provider': 'opencode-go', 'model': 'glm-5', 'base_url': ''}):
            res = bridge.update_bot(self.bot, ui_meta={'theme': 'dark', 'hermes-bots': {'color': 'blue'}})
        self.assertIn('ui_meta', res['applied'])
        meta = yaml.safe_load((self.home / 'profile.yaml').read_text(encoding='utf-8'))
        self.assertEqual(meta['ui_meta']['theme'], 'dark')
        self.assertEqual(meta['ui_meta']['keep'], 1)
        self.assertEqual(meta['ui_meta']['hermes-bots'], {'title': 'Radar', 'color': 'blue'})
        self.assertEqual(res['ui_meta']['theme'], 'dark')

    def test_create_bot_dry_run_previews_ui_meta(self):
        with mock.patch.object(wave1, 'authorize_bot_creation', return_value={}):
            res = bridge.create_bot('ega-ui-meta-tmp', 'Tmp', dry_run=True, ui_meta={'theme': 'dark'})
        self.assertEqual(res['ui_meta'], {'theme': 'dark'})
        self.assertFalse((self.profiles / 'ega-ui-meta-tmp').exists())


if __name__ == '__main__':
    unittest.main()
