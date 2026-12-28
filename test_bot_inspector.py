import asyncio
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

import bridge
import bot_inspector
import wave1
import wave2
import wave5
import wave6


class BotInspectorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.profiles = self.root / 'profiles'
        self.profiles.mkdir(mode=0o700)
        self.base = self.root / 'bridge'
        self.base.mkdir(mode=0o700)
        self.bot_home = self.profiles / 'radar'
        self.bot_home.mkdir(mode=0o700)
        (self.bot_home / 'SOUL.md').write_text('# People Radar\nPublic sources only.\n', encoding='utf-8')
        (self.bot_home / 'profile.yaml').write_text(
            yaml.safe_dump({
                'title': 'People Radar',
                'description': 'Tracks public updates',
                'ui_meta': {'hermes-bots': {'radar': {'avatar': {'emoji': '📡'}}}},
            }),
            encoding='utf-8',
        )
        (self.bot_home / 'config.yaml').write_text(
            yaml.safe_dump({
                'model': {
                    'provider': 'openrouter',
                    'default': 'openai/gpt-4.1-mini',
                    'reasoning_effort': 'medium',
                    'service_tier': 'auto',
                },
                'enabled_toolsets': ['web', 'notion'],
                'skills': {'disabled': ['legacy-skill']},
                'mcp_servers': {'notion': {'command': 'npx', 'enabled': True}},
            }),
            encoding='utf-8',
        )
        skill_dir = self.bot_home / 'skills' / 'public-radar'
        skill_dir.mkdir(parents=True, mode=0o700)
        (skill_dir / 'SKILL.md').write_text('---\nname: Public Radar\n---\nBody\n', encoding='utf-8')
        (self.bot_home / 'cron').mkdir(mode=0o700)
        (self.bot_home / 'cron' / 'jobs.json').write_text(
            json.dumps({'jobs': [
                {'id': 'job-1', 'name': 'Daily scan', 'enabled': True, 'next_run_at': '2026-12-29T08:00:00Z', 'last_run_at': '2026-12-28T08:00:00Z'},
                {'id': 'job-2', 'name': 'Paused scan', 'enabled': False},
            ]}),
            encoding='utf-8',
        )
        self.gw_state = self.root / 'gateway_state.json'
        self.gw_state.write_text(
            json.dumps({
                'code_version': '1.2.0',
                'code_sha': 'abc1234',
                'served_profiles': ['radar'],
                'parked_profiles': [],
                'updated_at': '2026-12-28T13:00:00Z',
            }),
            encoding='utf-8',
        )

        self.patches = [
            mock.patch.object(bridge, 'PROFILES', self.profiles),
            mock.patch.object(bridge, 'BASE', self.base),
            mock.patch.object(bridge, 'GATEWAY_STATE', self.gw_state),
            mock.patch.object(bridge, '_yaml_load', side_effect=lambda p: yaml.safe_load(p.read_text(encoding='utf-8')) or {} if p.exists() else {}),
            mock.patch.object(wave1, 'parse_config', side_effect=lambda raw: yaml.safe_load(raw) or {}),
            mock.patch.object(wave6, '_gateway_get_json_with_reason', return_value=(None, 'http_401')),
            mock.patch.object(wave5, 'get_bot_provider_auth_status', return_value={
                'bot': 'radar',
                'providers': {'openrouter': {'configured': True, 'ready': True}},
            }),
            mock.patch.object(wave5, 'get_bot_usage', return_value={
                'bot': 'radar',
                'days': 7,
                'totals': {'total_tokens': 1250, 'input_tokens': 800, 'output_tokens': 450, 'runs': 3},
                'models': ['openai/gpt-4.1-mini'],
            }),
            mock.patch.object(bridge, 'list_conversations', new=lambda _b, _l=10: {
                'bot': 'radar',
                'conversations': [
                    {'id': 'sess-main', 'title': 'Bot Chat', 'is_canonical': True, 'source': 'api', 'updated_at': '2026-12-28T12:00:00Z'},
                ],
            }),
            mock.patch.object(bridge, 'get_bot_profile', return_value={
                'bot': 'radar',
                'title': 'People Radar',
                'description': 'Tracks public updates',
                'avatar': {'emoji': '📡'},
            }),
            mock.patch.object(wave1, 'get_bot_status', return_value={
                'bot': 'radar',
                'code_version': '1.2.0',
                'code_sha': 'abc1234',
                'healthy': True,
            }),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        self.tmp.cleanup()

    def test_mcp_catalog_includes_inspect_bot(self):
        tools = asyncio.run(bridge.mcp.list_tools())
        self.assertEqual(len(tools), 135)
        names = {t.name for t in tools}
        self.assertIn('inspect_bot', names)

    def test_inspect_bot_healthy_overview(self):
        res = bot_inspector.inspect_bot('radar', days=7)
        self.assertEqual(res['bot'], 'radar')
        self.assertEqual(res['health']['state'], 'healthy')
        self.assertEqual(res['identity']['title'], 'People Radar')
        self.assertIsNotNone(res['identity']['soul_revision'])
        self.assertEqual(res['capabilities']['skills']['total'], 1)
        self.assertEqual(res['model_routing']['primary_source'], 'pinned')
        self.assertTrue(res['model_routing']['auth_readiness']['ready'])
        self.assertEqual(res['conversations']['canonical_session_id'], 'sess-main')
        self.assertEqual(res['automation']['total_jobs'], 2)
        self.assertEqual(res['automation']['paused_jobs'], 1)
        self.assertTrue(res['usage']['measured_only'])
        self.assertFalse(res['usage']['billing_estimated'])
        self.assertEqual(res['usage']['total_tokens'], 1250)

    def test_inspect_bot_parked_state(self):
        self.gw_state.write_text(
            json.dumps({
                'code_version': '1.2.0',
                'code_sha': 'abc1234',
                'served_profiles': [],
                'parked_profiles': ['radar'],
            }),
            encoding='utf-8',
        )
        res = bot_inspector.inspect_bot('radar')
        self.assertEqual(res['health']['state'], 'parked')
        self.assertEqual(res['identity']['profile_status'], 'parked')
        self.assertTrue(any('resume_bot' in a for a in res['health']['suggested_actions']))

    def test_inspect_bot_degraded_on_delivery_failure(self):
        db_path = self.bot_home / 'cron' / 'deliveries.db'
        conn = sqlite3.connect(db_path)
        conn.execute('CREATE TABLE deliveries (job_id TEXT, execution_id TEXT, status TEXT, created_at TEXT)')
        conn.execute("INSERT INTO deliveries VALUES ('job-1', 'exec-9', 'failed', '2026-12-28T10:00:00Z')")
        conn.commit()
        conn.close()
        res = bot_inspector.inspect_bot('radar')
        self.assertEqual(res['health']['state'], 'degraded')
        self.assertEqual(res['automation']['delivery_failures_count'], 1)
        self.assertIn('job-1', res['health']['drill_down']['failed_job_ids'])

    def test_inspect_bot_missing_evidence_without_gateway_state(self):
        self.gw_state.unlink()
        res = bot_inspector.inspect_bot('radar')
        self.assertEqual(res['health']['state'], 'missing_evidence')

    def test_inspect_bot_rejects_invalid_days(self):
        with self.assertRaises(bridge.BridgeError):
            bot_inspector.inspect_bot('radar', days=0)
        with self.assertRaises(bridge.BridgeError):
            bot_inspector.inspect_bot('radar', days=91)
        with self.assertRaises(bridge.BridgeError):
            bot_inspector.inspect_bot('radar', days=True)


if __name__ == '__main__':
    unittest.main()
