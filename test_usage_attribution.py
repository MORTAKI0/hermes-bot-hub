"""HBH-03 token usage attribution acceptance using disposable fixtures only."""
import asyncio
from datetime import datetime, timedelta, timezone
import json
import os
import sqlite3
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import bridge as b
import usage_attribution as ua


OPS_SCHEMA = '''CREATE TABLE operations (
    bot TEXT, request_id TEXT, payload_hash TEXT, mode TEXT, session_id TEXT, run_id TEXT,
    requested_provider TEXT, requested_model TEXT, actual_provider TEXT, actual_model TEXT,
    model_lock TEXT, status TEXT, result TEXT, error TEXT, created_at TEXT, updated_at TEXT,
    prompt TEXT, PRIMARY KEY(bot, request_id));'''

SESSIONS_SCHEMA = '''CREATE TABLE sessions (
    id TEXT, started_at REAL, ended_at REAL, model TEXT, source TEXT, parent_session_id TEXT,
    message_count INTEGER, input_tokens INTEGER, output_tokens INTEGER, total_tokens INTEGER,
    cache_read_tokens INTEGER, cache_write_tokens INTEGER, reasoning_tokens INTEGER,
    prompt TEXT, result TEXT, error TEXT, secret TEXT);'''

SMU_SCHEMA = '''CREATE TABLE session_model_usage (
    session_id TEXT, model TEXT, task TEXT, api_call_count INTEGER,
    input_tokens INTEGER, output_tokens INTEGER,
    cache_read_tokens INTEGER, cache_write_tokens INTEGER, reasoning_tokens INTEGER,
    first_seen REAL, last_seen REAL, transcript TEXT);'''

COUNTERS = (
    'cron_runs', 'cron_prompt_tokens', 'cron_completion_tokens', 'cron_total_tokens',
    'cron_errors', 'session_count', 'session_input_tokens', 'session_output_tokens',
    'session_total_tokens',
)
USAGE_FIELDS = ('input_tokens', 'output_tokens', 'total_tokens')
CACHE_FIELDS = ('cache_read_tokens', 'cache_write_tokens', 'reasoning_tokens')
STATUSES = {'measured', 'estimated', 'unavailable'}


class UsageAttributionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='bot-hub-usage-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for attr, value in [
            ('PROFILES', self.root / 'profiles'),
            ('BASE', self.root / 'bridge'),
            ('GATEWAY_STATE', self.root / 'gateway.json'),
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
        self.alpha = self.profile('alpha')
        self.beta = self.profile('beta')
        patch = mock.patch.object(
            b, '_run_hermes', side_effect=AssertionError('Unexpected Hermes subprocess')
        )
        patch.start()
        self.addCleanup(patch.stop)

    def profile(self, name):
        home = b.PROFILES / name
        home.mkdir()
        (home / 'config.yaml').write_text(json.dumps(
            {'model': {'provider': 'old', 'default': 'm0', 'base_url': 'https://old'}}
        ))
        (home / 'profile.yaml').write_text('{}')
        (home / 'SOUL.md').write_text('Helpful')
        (home / 'cron').mkdir()
        return home

    def policy(self, **kwargs):
        b.BASE.mkdir(parents=True, exist_ok=True)
        data = dict(
            allowed_bots=['alpha'],
            allowed_tiers=['read', 'operate', 'admin'],
            allowed_models=['new/*', 'old/*'],
        )
        data.update(kwargs)
        (b.BASE / 'policy.json').write_text(json.dumps(data))

    def state(self, **kwargs):
        state = dict(
            pid=os.getpid(), served_profiles=['alpha', 'beta'], parked_profiles=[],
            code_version='1.0', code_sha='synthetic',
            platforms={'api_server': {'metrics': {'last_heartbeat': datetime.now(timezone.utc).isoformat()}}},
        )
        state.update(kwargs)
        b.GATEWAY_STATE.write_text(json.dumps(state))

    def _write_db(self, path, schema, rows):
        path.parent.mkdir(parents=True, exist_ok=True)
        for suffix in ('', '-wal', '-shm'):
            sidecar = Path(str(path) + suffix)
            if sidecar.exists() or sidecar.is_symlink():
                sidecar.unlink()
        conn = sqlite3.connect(str(path))
        try:
            conn.executescript(schema)
            for table, row in rows:
                keys = list(row)
                conn.execute(
                    'INSERT INTO ' + table + ' (' + ', '.join(keys) + ') VALUES ('
                    + ', '.join('?' * len(keys)) + ')',
                    [row[key] for key in keys],
                )
            conn.commit()
        finally:
            conn.close()

    def write_operations(self, rows):
        self._write_db(
            b.BASE / 'operations.db', OPS_SCHEMA,
            [('operations', row) for row in rows],
        )

    def write_state(self, home, sessions=(), smu=(), smu_schema=SMU_SCHEMA,
                    sessions_schema=SESSIONS_SCHEMA):
        rows = [('sessions', row) for row in sessions]
        if smu_schema:
            rows += [('session_model_usage', row) for row in smu]
        schema = sessions_schema + ('\n' + smu_schema if smu_schema else '')
        self._write_db(home / 'state.db', schema, rows)

    def op(self, **kwargs):
        row = dict(
            bot='alpha', request_id='req-alpha', payload_hash='PAYLOAD_HASH_SENTINEL',
            mode='runs', session_id='sess-1', run_id='run-alpha-1',
            requested_provider='prov', requested_model='model-a',
            actual_provider='prov', actual_model='model-a', model_lock='strict',
            status='completed', result='RAW_RESULT_SENTINEL sk-op-result-secret',
            error='Bearer op-error-secret token=op-token-secret',
            created_at=(datetime.now(timezone.utc) - timedelta(minutes=49)).isoformat(),
            updated_at=(datetime.now(timezone.utc) - timedelta(minutes=40)).isoformat(),
            prompt='RAW_OPS_PROMPT_SECRET',
        )
        row.update(kwargs)
        return row

    def session(self, **kwargs):
        now = datetime.now(timezone.utc)
        row = dict(
            id='sess-1',
            started_at=(now - timedelta(minutes=50)).timestamp(),
            ended_at=(now - timedelta(minutes=30)).timestamp(),
            model='model-a', source='cli', parent_session_id=None, message_count=3,
            input_tokens=60, output_tokens=20, total_tokens=80,
            cache_read_tokens=12, cache_write_tokens=4, reasoning_tokens=7,
            prompt='RAW_SESSION_PROMPT_SENTINEL token=session-prompt-secret',
            result='RAW_SESSION_RESULT_SENTINEL sk-session-result-secret',
            error='Bearer session-error-secret',
            secret='SESSION_EXTRA_SECRET_SENTINEL',
        )
        row.update(kwargs)
        return row

    def smu(self, **kwargs):
        now = datetime.now(timezone.utc)
        row = dict(
            session_id='sess-1', model='model-a', task='', api_call_count=4,
            input_tokens=50, output_tokens=15,
            cache_read_tokens=10, cache_write_tokens=3, reasoning_tokens=5,
            first_seen=(now - timedelta(minutes=50)).timestamp(),
            last_seen=(now - timedelta(minutes=31)).timestamp(),
            transcript='RAW_SMU_TRANSCRIPT_SENTINEL token=smu-transcript-secret',
        )
        row.update(kwargs)
        return row

    def cron(self, **kwargs):
        now = datetime.now(timezone.utc)
        row = dict(
            fire_id='fire-1', ts=(now - timedelta(hours=1)).isoformat(),
            job_id='job-alpha', model='model-a',
            prompt_tokens=100, completion_tokens=40, total_tokens=140,
            cache_read_tokens=30, cache_write_tokens=10, reasoning_tokens=5,
            duration_ms=200, error=None,
            deliver_target='private-routing-target',
            prompt='RAW_CRON_PROMPT_SENTINEL token=cron-prompt-secret',
            response='RAW_CRON_RESPONSE_SENTINEL sk-cron-response-secret',
        )
        row.update(kwargs)
        return row

    def write_audit(self, home, lines):
        payload = '\n'.join(
            line if isinstance(line, str) else json.dumps(line) for line in lines
        )
        (home / 'cron' / 'usage_audit.jsonl').write_text(
            payload + ('\n' if payload else '')
        )

    def seed_full(self):
        now = datetime.now(timezone.utc)
        self.write_audit(self.alpha, [
            self.cron(),
            self.cron(
                ts=(now - timedelta(minutes=50)).isoformat(),
                # Retry of the same fire_id: must not double-count.
            ),
            self.cron(
                fire_id='fire-2', ts=(now - timedelta(minutes=40)).isoformat(),
                job_id='job-alpha', model='model-a',
                prompt_tokens=20, completion_tokens=8, total_tokens=28,
                duration_ms=100, error='Bearer cron-error-secret',
            ),
            self.cron(
                fire_id='fire-expired', ts=(now - timedelta(days=20)).isoformat(),
                job_id='expired-job', model='expired-model',
                prompt_tokens=500, completion_tokens=50, total_tokens=550,
            ),
            '{"broken": "malformed token=malformed-audit-secret"',
        ])
        # Remove cache fields from fire-2 so unknown cache stays unavailable.
        audit_path = self.alpha / 'cron' / 'usage_audit.jsonl'
        lines = audit_path.read_text().splitlines()
        row2 = json.loads(lines[2])
        for field in CACHE_FIELDS:
            row2.pop(field, None)
        lines[2] = json.dumps(row2)
        audit_path.write_text('\n'.join(lines) + '\n')

        self.write_state(
            self.alpha,
            sessions=[
                self.session(),
                self.session(
                    id='sess-expired',
                    started_at=(now - timedelta(days=20)).timestamp(),
                    ended_at=(now - timedelta(days=20)).timestamp(),
                    model='expired-session-model',
                    input_tokens=500, output_tokens=50, total_tokens=550,
                    cache_read_tokens=100, cache_write_tokens=50, reasoning_tokens=10,
                ),
            ],
            smu=[
                self.smu(),
                self.smu(
                    session_id='sess-1', model='model-aux', task='compression',
                    api_call_count=2, input_tokens=10, output_tokens=5,
                    cache_read_tokens=2, cache_write_tokens=1, reasoning_tokens=2,
                ),
                self.smu(
                    session_id='sess-expired', model='expired-smu-model',
                    task='compression', api_call_count=9,
                    input_tokens=900, output_tokens=99,
                    cache_read_tokens=9, cache_write_tokens=9, reasoning_tokens=9,
                ),
            ],
        )
        self.write_operations([self.op()])

        self.write_audit(self.beta, [
            self.cron(
                fire_id='fire-beta', ts=(now - timedelta(minutes=35)).isoformat(),
                job_id='job-beta', model='model-b',
                prompt_tokens=10, completion_tokens=5, total_tokens=15,
                cache_read_tokens=2, cache_write_tokens=1, reasoning_tokens=1,
                duration_ms=50,
            ),
        ])
        self.write_state(
            self.beta,
            sessions=[self.session(
                id='sess-beta', model='model-b',
                input_tokens=4, output_tokens=6, total_tokens=10,
                cache_read_tokens=1, cache_write_tokens=1, reasoning_tokens=1,
                prompt='RAW_BETA_PROMPT_SECRET', result='RAW_BETA_RESULT_SECRET',
            )],
            smu=[self.smu(
                session_id='sess-beta', model='model-b', task='',
                api_call_count=2, input_tokens=4, output_tokens=6,
                cache_read_tokens=1, cache_write_tokens=1, reasoning_tokens=1,
            )],
        )

    def snapshot(self, root):
        entries = {}
        for path in sorted(root.rglob('*')):
            rel = str(path.relative_to(root))
            if path.is_symlink():
                entries[rel] = ('link', os.readlink(path))
            elif path.is_dir():
                entries[rel] = ('dir', stat.S_IMODE(path.stat().st_mode))
            else:
                entries[rel] = (
                    'file', path.read_bytes(), stat.S_IMODE(path.stat().st_mode),
                )
        return entries

    # ------------------------------------------------------------------
    # Assertion helpers
    # ------------------------------------------------------------------
    def assert_usage_block(self, block, label):
        self.assertIsInstance(block, dict, label)
        for field in USAGE_FIELDS:
            self.assertIn(field, block, f'{label}.{field}')
            metric = block[field]
            self.assertIsInstance(metric, dict, f'{label}.{field}')
            self.assertIn(metric.get('status'), STATUSES, f'{label}.{field}')
            if metric['status'] == 'unavailable':
                self.assertIsNone(metric.get('value'), f'{label}.{field}')
                self.assertTrue(metric.get('reason'), f'{label}.{field}')
            elif metric['status'] == 'measured':
                self.assertIs(type(metric.get('value')), int, f'{label}.{field}')
                self.assertGreaterEqual(metric['value'], 0)
        billed = block.get('billed_cost_usd')
        self.assertIsInstance(billed, dict, f'{label}.billed_cost_usd')
        self.assertEqual(billed.get('status'), 'unavailable')
        self.assertIsNone(billed.get('value'))
        self.assertIn('out of scope', billed.get('reason', '').lower())

    def assert_cache_block(self, block, label):
        self.assertIsInstance(block, dict, label)
        for field in CACHE_FIELDS:
            self.assertIn(field, block, f'{label}.{field}')
            metric = block[field]
            self.assertIsInstance(metric, dict, f'{label}.{field}')
            self.assertIn(metric.get('status'), STATUSES, f'{label}.{field}')
            if metric['status'] == 'unavailable':
                self.assertIsNone(metric.get('value'), f'{label}.{field}')
                self.assertTrue(metric.get('reason'), f'{label}.{field}')
            elif metric['status'] == 'measured':
                self.assertIs(type(metric.get('value')), int, f'{label}.{field}')

    def assert_metric_tree(self, value, path='root'):
        if isinstance(value, dict):
            if 'status' in value or 'value' in value:
                self.assertIn(value.get('status'), STATUSES, path)
                self.assertIn('value', value, path)
                if value.get('status') == 'unavailable':
                    self.assertIsNone(value.get('value'), path)
                elif value.get('status') == 'measured':
                    self.assertIs(type(value.get('value')), int, path)
                    self.assertGreaterEqual(value['value'], 0, path)
            for key, item in value.items():
                self.assertNotIn(
                    key, {'estimated_cost_usd', 'billed_cost', 'cost_usd'},
                    f'Unexpected cost field {path}.{key}',
                )
                if key == 'billed_cost_usd' and isinstance(item, dict):
                    self.assertEqual(item.get('status'), 'unavailable',
                                     f'{path}.{key}')
                    self.assertIsNone(item.get('value'), f'{path}.{key}')
                    self.assertIn('out of scope', item.get('reason', '').lower())
                self.assert_metric_tree(item, f'{path}.{key}')
        elif isinstance(value, list):
            for index, item in enumerate(value):
                self.assert_metric_tree(item, f'{path}[{index}]')

    def assert_provenance_descriptor(self, item, label):
        self.assertIsInstance(item, dict, label)
        for key in ('name', 'kind', 'present', 'available', 'measurement',
                    'records', 'matched'):
            self.assertIn(key, item, f'{label}.{key}')
        self.assertIn(item['measurement'], STATUSES | {'mixed'}, label)
        self.assertIs(type(item['present']), bool, label)
        self.assertIs(type(item['available']), bool, label)
        self.assertIs(type(item['records']), int, label)
        self.assertIs(type(item['matched']), int, label)
        if not item['available']:
            self.assertTrue(item.get('reason'), label)

    def assert_compat_fields(self, result):
        for key in ('days', 'bots', 'totals', 'by_model', 'gateway_metrics_today',
                    'observed_at', 'by_run', 'by_run_truncated', 'by_run_total',
                    'by_context', 'by_source', 'cache', 'provenance',
                    'reconciliation', 'measurement_policy', 'notes'):
            self.assertIn(key, result)
        for bot in result['bots']:
            for key in ('bot', 'errors', 'by_model', 'by_job', 'avg_duration_ms'):
                self.assertIn(key, bot)
            for key in COUNTERS:
                self.assertIn(key, bot)
                self.assertIs(type(bot[key]), int)
            for key in COUNTERS:
                self.assertIn(key, result['totals'])
                self.assertIs(type(result['totals'][key]), int)
                self.assertIn(key, bot)

    # ------------------------------------------------------------------
    # 1. Complete fixture: dedupe, attribution, cache, provenance, fleet
    # ------------------------------------------------------------------
    def test_full_attribution_cron_dedupe_session_mapping_and_fleet_aggregation(self):
        self.seed_full()
        result = b.get_bot_usage(days=7)
        self.assert_compat_fields(result)
        self.assertFalse(result['policy_active'])
        self.assertEqual(result['days'], 7)
        self.assertEqual([bot['bot'] for bot in result['bots']], ['alpha', 'beta'])
        datetime.fromisoformat(result['observed_at'])
        self.assert_metric_tree(result)

        alpha, beta = result['bots']
        # Legacy totals/counters dedupe duplicate fire_id rows and exclude expired rows.
        self.assertEqual(
            {key: alpha[key] for key in COUNTERS},
            dict(cron_runs=2, cron_prompt_tokens=120, cron_completion_tokens=48,
                 cron_total_tokens=168, cron_errors=1, session_count=1,
                 session_input_tokens=60, session_output_tokens=20,
                 session_total_tokens=80),
        )
        self.assertEqual(alpha['avg_duration_ms'], 150.0)
        self.assertEqual(alpha['errors'], {})

        # Cron duplicate fire_id is deduped, malformed/expired excluded; cache stays unknown.
        fire1 = alpha['by_run']['fire-1']
        self.assertEqual(fire1['source'], 'cron_usage_audit')
        self.assertEqual(fire1['job_id'], 'job-alpha')
        self.assertEqual(fire1['models'], ['model-a'])
        self.assertIsNone(fire1['session_id'])
        self.assertEqual(fire1['provenance'], [ua.CRON_SOURCE])
        self.assertEqual(fire1['notes'], [])
        self.assert_usage_block(fire1['usage'], 'alpha fire-1 usage')
        self.assertEqual(fire1['usage']['input_tokens']['value'], 100)
        self.assertEqual(fire1['usage']['output_tokens']['value'], 40)
        self.assertEqual(fire1['usage']['total_tokens']['value'], 140)
        self.assert_cache_block(fire1['cache'], 'alpha fire-1 cache')
        self.assertEqual(fire1['cache']['cache_read_tokens']['value'], 30)
        self.assertEqual(fire1['cache']['cache_write_tokens']['value'], 10)
        self.assertEqual(fire1['cache']['reasoning_tokens']['value'], 5)

        fire2 = alpha['by_run']['fire-2']
        self.assertEqual(fire2['source'], 'cron_usage_audit')
        self.assertEqual(fire2['notes'], ['Audit row reported an error'])
        self.assertEqual(fire2['usage']['total_tokens']['value'], 28)
        for field in CACHE_FIELDS:
            self.assertEqual(fire2['cache'][field]['status'], 'unavailable')
            self.assertIsNone(fire2['cache'][field]['value'])
            self.assertTrue(fire2['cache'][field]['reason'])
        self.assertNotIn('fire-expired', alpha['by_run'])
        self.assertNotIn('expired-job', alpha['by_job'])

        # Session usage maps to dispatch run id; cache is separate, total excludes cache.
        run = alpha['by_run']['run-alpha-1']
        self.assertEqual(run['source'], 'session_store')
        self.assertEqual(run['session_id'], 'sess-1')
        self.assertIsNone(run['job_id'])
        self.assertEqual(run['models'], ['model-a', 'model-aux'])
        self.assertEqual(run['provenance'], [ua.SESSION_SOURCE, ua.OPS_SOURCE])
        self.assertEqual(run['notes'], [])
        self.assert_usage_block(run['usage'], 'alpha session run usage')
        self.assert_cache_block(run['cache'], 'alpha session run cache')
        self.assertEqual(
            {field: run['usage'][field]['value'] for field in USAGE_FIELDS},
            {'input_tokens': 60, 'output_tokens': 20, 'total_tokens': 80},
        )
        self.assertNotEqual(run['usage']['total_tokens']['value'],
                            60 + 20 + 12 + 4 + 7)
        self.assertEqual(
            {field: run['cache'][field]['value'] for field in CACHE_FIELDS},
            {'cache_read_tokens': 12, 'cache_write_tokens': 4,
             'reasoning_tokens': 7},
        )
        for field in CACHE_FIELDS:
            self.assertEqual(run['cache'][field]['status'], 'measured')
            self.assertEqual(run['usage']['total_tokens']['status'], 'measured')

        self.assertEqual(alpha['by_run_total'], 3)
        self.assertFalse(alpha['by_run_truncated'])
        self.assertEqual(set(alpha['by_run']), {'fire-1', 'fire-2', 'run-alpha-1'})

        # Job attribution stays cron-only and preserves deduped counters.
        job = alpha['by_job']['job-alpha']
        self.assertEqual(
            {key: job[key] for key in (
                'cron_runs', 'cron_prompt_tokens', 'cron_completion_tokens',
                'cron_total_tokens', 'cron_errors', 'avg_duration_ms')},
            dict(cron_runs=2, cron_prompt_tokens=120, cron_completion_tokens=48,
                 cron_total_tokens=168, cron_errors=1, avg_duration_ms=150.0),
        )
        self.assertEqual(job['models'], ['model-a'])
        self.assertEqual(job['provenance'], [ua.CRON_SOURCE])
        self.assert_usage_block(job['usage'], 'alpha job usage')
        self.assertEqual(job['usage']['total_tokens']['value'], 168)
        self.assert_cache_block(job['cache'], 'alpha job cache')
        for field in CACHE_FIELDS:
            self.assertEqual(job['cache'][field]['status'], 'unavailable')
            self.assertIsNone(job['cache'][field]['value'])

        # Model attribution combines cron and session sources while preserving legacy counts.
        model = alpha['by_model']['model-a']
        self.assertEqual(
            (model['cron_runs'], model['cron_total_tokens'], model['session_count'],
             model['session_total_tokens'], model['avg_duration_ms']),
            (2, 168, 1, 80, 150.0),
        )
        self.assertEqual(model['provenance'], [ua.CRON_SOURCE, ua.SESSION_SOURCE])
        self.assert_usage_block(model['usage'], 'alpha model usage')
        self.assert_cache_block(model['cache'], 'alpha model cache')
        self.assertEqual(
            {field: model['usage'][field]['value'] for field in USAGE_FIELDS},
            {'input_tokens': 180, 'output_tokens': 68, 'total_tokens': 248},
        )
        for field in CACHE_FIELDS:
            self.assertEqual(model['cache'][field]['status'], 'unavailable')
            self.assertIsNone(model['cache'][field]['value'])

        # Context attribution keeps main and auxiliary categories distinct.
        self.assertEqual(set(alpha['by_context']), {'main', 'aux:compression'})
        main_ctx = alpha['by_context']['main']
        self.assert_usage_block(main_ctx['usage'], 'alpha main context usage')
        self.assert_cache_block(main_ctx['cache'], 'alpha main context cache')
        self.assertEqual(
            {field: main_ctx['usage'][field]['value'] for field in USAGE_FIELDS},
            {'input_tokens': 50, 'output_tokens': 15, 'total_tokens': 65},
        )
        self.assertEqual(main_ctx['api_calls']['value'], 4)
        self.assertEqual(main_ctx['api_calls']['status'], 'measured')
        self.assertEqual(main_ctx['models'], ['model-a'])
        self.assertEqual(main_ctx['provenance'], [ua.SMU_SOURCE])
        aux_ctx = alpha['by_context']['aux:compression']
        self.assertEqual(aux_ctx['usage']['total_tokens']['value'], 15)
        self.assertEqual(aux_ctx['api_calls']['value'], 2)
        self.assertEqual(aux_ctx['models'], ['model-aux'])
        self.assertEqual(aux_ctx['cache']['cache_read_tokens']['value'], 2)
        self.assertEqual(aux_ctx['cache']['cache_write_tokens']['value'], 1)
        self.assertEqual(aux_ctx['cache']['reasoning_tokens']['value'], 2)
        # Expired session and its SMU row are excluded.
        self.assertNotIn('expired-smu-model', json.dumps(result))

        # Sources remain separate and exact for session; cron cache is unavailable not 0.
        source_cron = alpha['by_source']['cron_usage_audit']
        source_session = alpha['by_source']['session_store']
        self.assertEqual(source_cron['source'], 'cron_usage_audit')
        self.assertEqual(source_session['source'], 'session_store')
        self.assertEqual(source_cron['note'], ua.SEPARATE_SOURCE_NOTE)
        self.assertEqual(source_session['note'], ua.SEPARATE_SOURCE_NOTE)
        self.assertNotEqual(source_cron['provenance'], source_session['provenance'])
        self.assert_usage_block(source_cron['usage'], 'alpha by_source cron usage')
        self.assert_cache_block(source_cron['cache'], 'alpha by_source cron cache')
        self.assert_usage_block(source_session['usage'], 'alpha by_source session usage')
        self.assert_cache_block(source_session['cache'], 'alpha by_source session cache')
        self.assertEqual(source_cron['usage']['total_tokens']['value'], 168)
        self.assertEqual(source_cron['records']['value'], 2)
        self.assertEqual(source_cron['records']['status'], 'measured')
        self.assertEqual(source_session['usage']['total_tokens']['value'], 80)
        self.assertEqual(source_session['records']['value'], 1)
        for field in CACHE_FIELDS:
            self.assertEqual(source_cron['cache'][field]['status'], 'unavailable')
            self.assertIsNone(source_cron['cache'][field]['value'])
            self.assertTrue(source_cron['cache'][field]['reason'])
            self.assertEqual(source_session['cache'][field]['status'], 'measured')
        self.assertEqual(
            {field: source_session['cache'][field]['value'] for field in CACHE_FIELDS},
            {'cache_read_tokens': 12, 'cache_write_tokens': 4,
             'reasoning_tokens': 7},
        )

        # Bot cache block preserves per-metric statuses; missing cron cache is never zero.
        alpha_cache = alpha['cache']
        self.assert_cache_block(alpha_cache, 'alpha cache block')
        self.assertEqual(alpha_cache['provenance'],
                         [ua.CRON_SOURCE, ua.SESSION_SOURCE])
        for field in CACHE_FIELDS:
            self.assertEqual(alpha_cache[field]['status'], 'unavailable')
            self.assertIsNone(alpha_cache[field]['value'])
            self.assertIn('lacks measured', alpha_cache[field]['reason'])

        # Provenance source descriptors.
        prov = {item['name']: item for item in alpha['provenance']}
        self.assertEqual(set(prov), {
            ua.CRON_SOURCE, ua.SESSION_SOURCE, ua.SMU_SOURCE, ua.OPS_SOURCE,
        })
        for name, item in prov.items():
            self.assert_provenance_descriptor(item, f'alpha provenance {name}')
        self.assertEqual(
            (prov[ua.CRON_SOURCE]['kind'], prov[ua.CRON_SOURCE]['present'],
             prov[ua.CRON_SOURCE]['available'], prov[ua.CRON_SOURCE]['measurement'],
             prov[ua.CRON_SOURCE]['records'], prov[ua.CRON_SOURCE]['matched']),
            ('profile-jsonl', True, True, 'measured', 3, 2),
        )
        self.assertEqual(
            (prov[ua.SESSION_SOURCE]['kind'], prov[ua.SESSION_SOURCE]['records'],
             prov[ua.SESSION_SOURCE]['matched'],
             prov[ua.SESSION_SOURCE]['measurement']),
            ('profile-sqlite', 1, 1, 'measured'),
        )
        self.assertEqual(
            (prov[ua.SMU_SOURCE]['kind'], prov[ua.SMU_SOURCE]['records'],
             prov[ua.SMU_SOURCE]['matched'],
             prov[ua.SMU_SOURCE]['measurement']),
            ('profile-sqlite', 2, 2, 'measured'),
        )
        self.assertEqual(prov[ua.OPS_SOURCE]['kind'], 'hub-sqlite')
        self.assertEqual(prov[ua.OPS_SOURCE]['measurement'], 'unavailable')
        self.assertEqual(prov[ua.OPS_SOURCE]['records'], 1)
        self.assertEqual(prov[ua.OPS_SOURCE]['matched'], 1)
        self.assertIn('Dispatch metadata only', prov[ua.OPS_SOURCE]['reason'])

        # Reconciliation exact where evidence exists; cache never included; sources separate.
        recon = alpha['reconciliation']
        self.assertEqual(recon['cron']['totals_tokens'], 168)
        self.assertEqual(recon['cron']['attributed_tokens'], 168)
        self.assertIs(recon['cron']['reconciled'], True)
        self.assertIn('matches existing wave5 cron_total_tokens', recon['cron']['note'])
        self.assertEqual(recon['session']['totals_tokens'], 80)
        self.assertEqual(recon['session']['attributed_tokens'], 80)
        self.assertIs(recon['session']['reconciled'], True)
        self.assertIn('matches existing wave5 session_total_tokens', recon['session']['note'])
        self.assertIs(recon['cache']['included_in_total_tokens'], False)
        self.assertIsNone(recon['cache']['reconciled'])
        self.assertEqual(recon['cache']['note'], ua.CACHE_NOTE)
        self.assertIs(recon['sources_separate'], True)
        self.assertEqual(recon['note'], ua.SEPARATE_NOTE)

        policy = result['measurement_policy']
        self.assertEqual(policy['statuses'], ['measured', 'estimated', 'unavailable'])
        self.assertIn('out of scope', policy['billed_cost_usd'].lower())
        self.assertIn('never added', policy['cache_policy'].lower())
        self.assertTrue(any('fire_id' in note for note in result['notes']))

        # Beta: complete data, missing operations mapping falls back to session-scoped run.
        self.assertEqual(
            (beta['cron_runs'], beta['cron_total_tokens'], beta['session_count'],
             beta['session_total_tokens'], beta['avg_duration_ms']),
            (1, 15, 1, 10, 50.0),
        )
        self.assertEqual(set(beta['by_run']), {'fire-beta', 'session:sess-beta'})
        beta_run = beta['by_run']['session:sess-beta']
        self.assertEqual(beta_run['source'], 'session_store')
        self.assertEqual(beta_run['provenance'], [ua.SESSION_SOURCE])
        self.assertTrue(any('No dispatch operation mapped' in note
                            for note in beta_run['notes']))
        self.assertEqual(beta_run['usage']['total_tokens']['value'], 10)
        self.assert_usage_block(beta_run['usage'], 'beta session run usage')
        self.assert_cache_block(beta_run['cache'], 'beta session run cache')
        self.assert_cache_block(beta['cache'], 'beta cache block')
        for field in CACHE_FIELDS:
            self.assertEqual(beta['cache'][field]['status'], 'measured')
        self.assertEqual(beta['cache']['cache_read_tokens']['value'], 3)
        self.assertEqual(beta['cache']['cache_write_tokens']['value'], 2)
        self.assertEqual(beta['cache']['reasoning_tokens']['value'], 2)
        self.assert_usage_block(beta['by_context']['main']['usage'],
                                'beta main context usage')
        self.assertIs(beta['reconciliation']['session']['reconciled'], True)

        # Root fleet aggregation across visible bots.
        self.assertEqual(
            {key: result['totals'][key] for key in COUNTERS},
            dict(cron_runs=3, cron_prompt_tokens=130, cron_completion_tokens=53,
                 cron_total_tokens=183, cron_errors=1, session_count=2,
                 session_input_tokens=64, session_output_tokens=26,
                 session_total_tokens=90),
        )
        self.assertEqual(result['totals']['avg_duration_ms'], 116.67)
        self.assertEqual(set(result['by_model']), {'model-a', 'model-b'})
        self.assertEqual(result['by_model']['model-a']['usage']['total_tokens']['value'], 248)
        self.assertEqual(result['by_model']['model-b']['usage']['total_tokens']['value'], 25)
        self.assert_usage_block(result['by_model']['model-b']['usage'], 'root model-b usage')
        self.assert_cache_block(result['by_model']['model-b']['cache'], 'root model-b cache')
        self.assert_usage_block(result['by_model']['model-a']['usage'], 'root model-a usage')
        self.assert_cache_block(result['by_model']['model-a']['cache'], 'root model-a cache')
        for field in CACHE_FIELDS:
            self.assertEqual(result['by_model']['model-a']['cache'][field]['status'],
                             'unavailable')

        self.assertFalse(result['by_run_truncated'])
        self.assertEqual(result['by_run_total'], 5)
        self.assertEqual(len(result['by_run']), 5)
        root_runs = {(entry['bot'], entry['run_id']): entry
                     for entry in result['by_run']}
        self.assertEqual(set(root_runs), {
            ('alpha', 'run-alpha-1'), ('alpha', 'fire-1'), ('alpha', 'fire-2'),
            ('beta', 'fire-beta'), ('beta', 'session:sess-beta'),
        })
        for entry in root_runs.values():
            self.assert_usage_block(entry['usage'], f"root run {entry['run_id']} usage")
            self.assert_cache_block(entry['cache'], f"root run {entry['run_id']} cache")

        self.assertEqual(set(result['by_context']), {'aux:compression', 'main'})
        root_main = result['by_context']['main']
        root_aux = result['by_context']['aux:compression']
        self.assertEqual(root_main['bots'], ['alpha', 'beta'])
        self.assertEqual(root_main['models'], ['model-a', 'model-b'])
        self.assertEqual(
            {field: root_main['usage'][field]['value'] for field in USAGE_FIELDS},
            {'input_tokens': 54, 'output_tokens': 21, 'total_tokens': 75},
        )
        self.assertEqual(root_main['api_calls']['value'], 6)
        self.assertEqual(root_main['api_calls']['status'], 'measured')
        self.assertEqual(
            {field: root_main['cache'][field]['value'] for field in CACHE_FIELDS},
            {'cache_read_tokens': 11, 'cache_write_tokens': 4,
             'reasoning_tokens': 6},
        )
        self.assertEqual(root_aux['bots'], ['alpha'])
        self.assertEqual(root_aux['models'], ['model-aux'])
        self.assertEqual(root_aux['usage']['total_tokens']['value'], 15)
        self.assertEqual(root_aux['api_calls']['value'], 2)
        self.assert_usage_block(root_main['usage'], 'root main usage')
        self.assert_cache_block(root_main['cache'], 'root main cache')
        self.assert_usage_block(root_aux['usage'], 'root aux usage')
        self.assert_cache_block(root_aux['cache'], 'root aux cache')

        root_cron = result['by_source']['cron_usage_audit']
        root_session = result['by_source']['session_store']
        self.assertEqual(root_cron['source'], 'cron_usage_audit')
        self.assertEqual(root_session['source'], 'session_store')
        self.assertEqual(root_cron['provenance'], [ua.CRON_SOURCE])
        self.assertEqual(root_session['provenance'], [ua.SESSION_SOURCE])
        self.assert_usage_block(root_cron['usage'], 'root cron usage')
        self.assert_cache_block(root_cron['cache'], 'root cron cache')
        self.assert_usage_block(root_session['usage'], 'root session usage')
        self.assert_cache_block(root_session['cache'], 'root session cache')
        self.assertEqual(
            {field: root_cron['usage'][field]['value'] for field in USAGE_FIELDS},
            {'input_tokens': 130, 'output_tokens': 53, 'total_tokens': 183},
        )
        self.assertEqual(
            {field: root_session['usage'][field]['value'] for field in USAGE_FIELDS},
            {'input_tokens': 64, 'output_tokens': 26, 'total_tokens': 90},
        )
        self.assertEqual(root_cron['records']['value'], 3)
        self.assertEqual(root_cron['records']['status'], 'measured')
        self.assertEqual(root_session['records']['value'], 2)
        self.assertEqual(root_session['records']['status'], 'measured')
        for field in CACHE_FIELDS:
            self.assertEqual(root_cron['cache'][field]['status'], 'unavailable')
            self.assertIsNone(root_cron['cache'][field]['value'])
        self.assertEqual(
            {field: root_session['cache'][field]['value'] for field in CACHE_FIELDS},
            {'cache_read_tokens': 13, 'cache_write_tokens': 5,
             'reasoning_tokens': 8},
        )

        self.assert_cache_block(result['cache'], 'root cache block')
        for field in CACHE_FIELDS:
            self.assertEqual(result['cache'][field]['status'], 'unavailable')
            self.assertIsNone(result['cache'][field]['value'])
        self.assertEqual(result['cache']['provenance'],
                         [ua.CRON_SOURCE, ua.SESSION_SOURCE])

        root_prov = result['provenance']
        self.assertEqual(len(root_prov), 8)
        self.assertEqual([(item['bot'], item['name']) for item in root_prov], sorted(
            (item['bot'], item['name']) for item in root_prov
        ))
        self.assertEqual({item['bot'] for item in root_prov}, {'alpha', 'beta'})
        for item in root_prov:
            self.assert_provenance_descriptor(item, f"root provenance {item['name']}")

        root_recon = result['reconciliation']
        self.assertEqual(root_recon['cron']['totals_tokens'], 183)
        self.assertEqual(root_recon['cron']['attributed_tokens'], 183)
        self.assertIs(root_recon['cron']['reconciled'], True)
        self.assertIn('(3 record(s))', root_recon['cron']['note'])
        self.assertEqual(root_recon['session']['totals_tokens'], 90)
        self.assertEqual(root_recon['session']['attributed_tokens'], 90)
        self.assertIs(root_recon['session']['reconciled'], True)
        self.assertIn('(2 record(s))', root_recon['session']['note'])
        self.assertIs(root_recon['cache']['included_in_total_tokens'], False)
        self.assertIs(root_recon['sources_separate'], True)
        self.assertEqual(root_recon['note'], ua.SEPARATE_NOTE)
        self.assertTrue(any('Fleet totals aggregate' in note
                            for note in result['notes']))

        serialized = json.dumps(result)
        for secret in (
            'private-routing-target', 'cron-error-secret', 'malformed-audit-secret',
            'RAW_SESSION_PROMPT_SENTINEL', 'session-prompt-secret',
            'RAW_SESSION_RESULT_SENTINEL', 'sk-session-result-secret',
            'session-error-secret', 'SESSION_EXTRA_SECRET_SENTINEL',
            'RAW_SMU_TRANSCRIPT_SENTINEL', 'smu-transcript-secret',
            'cron-prompt-secret', 'RAW_CRON_PROMPT_SENTINEL',
            'sk-cron-response-secret', 'RAW_CRON_RESPONSE_SENTINEL',
            'PAYLOAD_HASH_SENTINEL', 'RAW_RESULT_SENTINEL', 'sk-op-result-secret',
            'op-error-secret', 'op-token-secret', 'RAW_OPS_PROMPT_SECRET',
            'RAW_BETA_PROMPT_SECRET', 'RAW_BETA_RESULT_SECRET',
        ):
            self.assertNotIn(secret, serialized, secret)

    # ------------------------------------------------------------------
    # 2. Missing/corrupt sources, unavailable context, operations edges
    # ------------------------------------------------------------------
    def test_missing_and_corrupt_sources_unavailable_not_fake_zero(self):
        now = datetime.now(timezone.utc)
        self.write_state(
            self.alpha,
            sessions=[self.session(
                id='sess-1', model='model-a', input_tokens=10, output_tokens=5,
                total_tokens=15, cache_read_tokens=3, cache_write_tokens=2,
                reasoning_tokens=1,
            )],
            smu=[self.smu(
                session_id='sess-1', model='model-a', task='',
                api_call_count=2, input_tokens=10, output_tokens=5,
                cache_read_tokens=3, cache_write_tokens=2, reasoning_tokens=1,
            )],
        )
        result = b.get_bot_usage('alpha', days=7)
        self.assert_metric_tree(result)
        alpha = result['bots'][0]

        # Absent usage_audit: provenance and metrics unavailable with value None.
        prov = {item['name']: item for item in alpha['provenance']}
        cron_prov = prov[ua.CRON_SOURCE]
        self.assert_provenance_descriptor(cron_prov, 'absent cron provenance')
        self.assertIs(cron_prov['present'], False)
        self.assertIs(cron_prov['available'], False)
        self.assertEqual(cron_prov['measurement'], 'unavailable')
        self.assertEqual(cron_prov['records'], 0)
        self.assertEqual(cron_prov['matched'], 0)
        self.assertIn('not present', cron_prov['reason'])

        cron_source = alpha['by_source']['cron_usage_audit']
        self.assert_usage_block(cron_source['usage'], 'absent cron source usage')
        self.assert_cache_block(cron_source['cache'], 'absent cron source cache')
        for field in USAGE_FIELDS:
            self.assertEqual(cron_source['usage'][field]['status'], 'unavailable')
            self.assertIsNone(cron_source['usage'][field]['value'])
        for field in CACHE_FIELDS:
            self.assertEqual(cron_source['cache'][field]['status'], 'unavailable')
            self.assertIsNone(cron_source['cache'][field]['value'])
        self.assertEqual(cron_source['records']['status'], 'unavailable')
        self.assertIsNone(cron_source['records']['value'])

        # Session source still measured and reconciled exactly.
        session_source = alpha['by_source']['session_store']
        self.assert_usage_block(session_source['usage'], 'session source usage')
        self.assert_cache_block(session_source['cache'], 'session source cache')
        self.assertEqual(
            {field: session_source['usage'][field]['value'] for field in USAGE_FIELDS},
            {'input_tokens': 10, 'output_tokens': 5, 'total_tokens': 15},
        )
        self.assertEqual(session_source['records']['value'], 1)
        self.assertEqual(session_source['records']['status'], 'measured')
        self.assertEqual(
            {field: session_source['cache'][field]['value'] for field in CACHE_FIELDS},
            {'cache_read_tokens': 3, 'cache_write_tokens': 2,
             'reasoning_tokens': 1},
        )
        self.assertIs(alpha['reconciliation']['session']['reconciled'], True)
        self.assertEqual(alpha['reconciliation']['session']['attributed_tokens'], 15)
        self.assertEqual(alpha['reconciliation']['session']['totals_tokens'], 15)
        self.assertIsNone(alpha['reconciliation']['cron']['reconciled'])
        self.assertIsNone(alpha['reconciliation']['cron']['attributed_tokens'])
        self.assertIn('unavailable', alpha['reconciliation']['cron']['note'])

        # Only session contributes to bot cache, so cache is measured (not zero-filled).
        self.assert_cache_block(alpha['cache'], 'session-only cache')
        for field in CACHE_FIELDS:
            self.assertEqual(alpha['cache'][field]['status'], 'measured')
            self.assertEqual(alpha['cache'][field]['source'], ua.SESSION_SOURCE)
        self.assertEqual(alpha['cache']['provenance'], [ua.SESSION_SOURCE])
        self.assertEqual(alpha['by_context']['main']['usage']['total_tokens']['value'], 15)
        self.assertEqual(alpha['by_context']['main']['usage']['total_tokens']['status'],
                         'measured')
        self.assertEqual(alpha['by_context']['main']['api_calls']['value'], 2)
        self.assertEqual(alpha['by_context']['main']['api_calls']['status'], 'measured')

        # Untrusted symlink usage_audit + missing session_model_usage table.
        external = self.root / 'external-audit.jsonl'
        external.write_text(json.dumps(self.cron(
            fire_id='external-fire', job_id='EXTERNAL_JOB_SECRET',
            model='EXTERNAL_MODEL_SECRET', prompt_tokens=900, completion_tokens=90,
            total_tokens=990, error='Bearer EXTERNAL_ERROR_SECRET',
        )) + '\n')
        audit_path = self.alpha / 'cron' / 'usage_audit.jsonl'
        audit_path.symlink_to(external)
        self.write_state(
            self.alpha,
            sessions=[self.session(
                id='sess-1', model='model-a', input_tokens=10, output_tokens=5,
                total_tokens=15, cache_read_tokens=3, cache_write_tokens=2,
                reasoning_tokens=1,
            )],
            smu_schema=None,
        )
        result = b.get_bot_usage('alpha', days=7)
        self.assert_metric_tree(result)
        alpha = result['bots'][0]
        prov = {item['name']: item for item in alpha['provenance']}

        cron_prov = prov[ua.CRON_SOURCE]
        self.assertIs(cron_prov['present'], True)
        self.assertIs(cron_prov['available'], False)
        self.assertEqual(cron_prov['measurement'], 'unavailable')
        self.assertTrue(cron_prov['reason'])
        cron_source = alpha['by_source']['cron_usage_audit']
        for field in USAGE_FIELDS:
            self.assertEqual(cron_source['usage'][field]['status'], 'unavailable')
            self.assertIsNone(cron_source['usage'][field]['value'])
            self.assertTrue(cron_source['usage'][field]['reason'])
        self.assertEqual(cron_source['records']['status'], 'unavailable')
        self.assertIsNone(cron_source['records']['value'])

        # Session source remains measured and reconciled.
        session_source = alpha['by_source']['session_store']
        self.assertEqual(session_source['usage']['total_tokens']['value'], 15)
        self.assertEqual(session_source['usage']['total_tokens']['status'], 'measured')
        self.assertIs(alpha['reconciliation']['session']['reconciled'], True)

        # Missing session_model_usage table: unknown context stays unavailable with reason.
        smu_prov = prov[ua.SMU_SOURCE]
        self.assert_provenance_descriptor(smu_prov, 'missing smu provenance')
        self.assertIs(smu_prov['present'], False)
        self.assertIs(smu_prov['available'], False)
        self.assertEqual(smu_prov['measurement'], 'unavailable')
        self.assertTrue(smu_prov['reason'])
        unknown = alpha['by_context']['unknown']
        self.assertEqual(set(alpha['by_context']), {'unknown'})
        self.assertEqual(unknown['category'], 'unknown')
        self.assert_usage_block(unknown['usage'], 'unknown context usage')
        self.assert_cache_block(unknown['cache'], 'unknown context cache')
        for field in USAGE_FIELDS:
            self.assertEqual(unknown['usage'][field]['status'], 'unavailable')
            self.assertIsNone(unknown['usage'][field]['value'])
            self.assertIn('session_model_usage', unknown['usage'][field]['reason'])
        for field in CACHE_FIELDS:
            self.assertEqual(unknown['cache'][field]['status'], 'unavailable')
            self.assertIsNone(unknown['cache'][field]['value'])
        self.assertEqual(unknown['api_calls']['status'], 'unavailable')
        self.assertIsNone(unknown['api_calls']['value'])
        self.assertEqual(unknown['models'], [])
        self.assertEqual(unknown['provenance'], [ua.SMU_SOURCE])
        self.assertTrue(unknown['reason'])
        self.assertIn('session_model_usage', unknown['reason'])
        serialized = json.dumps(result)
        for secret in ('EXTERNAL_JOB_SECRET', 'EXTERNAL_MODEL_SECRET',
                       'EXTERNAL_ERROR_SECRET', 'external-fire'):
            self.assertNotIn(secret, serialized)

        # Omitted SMU token/cache columns: metrics unavailable, never fake zero.
        self.write_state(
            self.alpha,
            sessions=[self.session(
                id='sess-1', model='model-a', input_tokens=10, output_tokens=5,
                total_tokens=15, cache_read_tokens=3, cache_write_tokens=2,
                reasoning_tokens=1,
            )],
            smu=[
                dict(session_id='sess-1', model='model-a', task=''),
                dict(session_id='sess-1', model='model-aux', task='compression'),
            ],
            smu_schema='''CREATE TABLE session_model_usage (
                session_id TEXT, model TEXT, task TEXT);''',
        )
        result = b.get_bot_usage('alpha', days=7)
        self.assert_metric_tree(result)
        alpha = result['bots'][0]
        smu_prov = {item['name']: item for item in alpha['provenance']}[ua.SMU_SOURCE]
        self.assert_provenance_descriptor(smu_prov, 'columnless smu provenance')
        self.assertIs(smu_prov['present'], True)
        self.assertIs(smu_prov['available'], True)
        self.assertEqual(smu_prov['measurement'], 'unavailable')
        self.assertTrue(smu_prov['reason'])
        self.assertEqual(set(alpha['by_context']), {'main', 'aux:compression'})
        for category in ('main', 'aux:compression'):
            ctx = alpha['by_context'][category]
            self.assert_usage_block(ctx['usage'], f'{category} columnless usage')
            self.assert_cache_block(ctx['cache'], f'{category} columnless cache')
            for field in USAGE_FIELDS:
                self.assertEqual(ctx['usage'][field]['status'], 'unavailable')
                self.assertIsNone(ctx['usage'][field]['value'])
                self.assertTrue(ctx['usage'][field]['reason'])
            for field in CACHE_FIELDS:
                self.assertEqual(ctx['cache'][field]['status'], 'unavailable')
                self.assertIsNone(ctx['cache'][field]['value'])
            self.assertEqual(ctx['api_calls']['status'], 'unavailable')
            self.assertIsNone(ctx['api_calls']['value'])

    def test_operations_orphan_ambiguous_fallback_and_window_filter(self):
        now = datetime.now(timezone.utc)
        expired = (now - timedelta(days=20)).isoformat()
        recent = (now - timedelta(minutes=25)).isoformat()
        self.write_state(
            self.alpha,
            sessions=[
                self.session(id='sess-one', input_tokens=10, output_tokens=5,
                             total_tokens=15, cache_read_tokens=1,
                             cache_write_tokens=1, reasoning_tokens=1),
                self.session(id='sess-dup', input_tokens=30, output_tokens=10,
                             total_tokens=40, cache_read_tokens=2,
                             cache_write_tokens=2, reasoning_tokens=2),
                self.session(id='sess-none', input_tokens=7, output_tokens=3,
                             total_tokens=10, cache_read_tokens=0,
                             cache_write_tokens=0, reasoning_tokens=0),
                self.session(
                    id='sess-expired',
                    started_at=(now - timedelta(days=20)).timestamp(),
                    ended_at=(now - timedelta(days=20)).timestamp(),
                    model='EXPIRED_SESSION_MODEL_SECRET',
                    input_tokens=999, output_tokens=99, total_tokens=1098,
                ),
            ],
            smu_schema=None,
        )
        self.write_operations([
            self.op(request_id='req-one', session_id='sess-one',
                    run_id='run-one', created_at=recent, updated_at=recent),
            self.op(request_id='req-dup-1', session_id='sess-dup',
                    run_id='run-dup-1', created_at=recent, updated_at=recent),
            self.op(request_id='req-dup-2', session_id='sess-dup',
                    run_id='run-dup-2', created_at=recent, updated_at=recent),
            self.op(request_id='req-orphan', session_id='sess-missing',
                    run_id='run-orphan', requested_model='model-orphan',
                    actual_model='model-orphan', created_at=recent,
                    updated_at=recent),
            self.op(request_id='req-expired', session_id='sess-one',
                    run_id='run-expired', requested_model='EXPIRED_OP_MODEL_SECRET',
                    actual_model='EXPIRED_OP_MODEL_SECRET',
                    created_at=expired, updated_at=expired),
        ])
        result = b.get_bot_usage('alpha', days=7)
        self.assert_metric_tree(result)
        alpha = result['bots'][0]
        self.assertEqual(alpha['by_run_total'], 4)
        self.assertFalse(alpha['by_run_truncated'])
        self.assertEqual(set(alpha['by_run']), {
            'run-one', 'session:sess-dup', 'session:sess-none', 'run-orphan',
        })

        one = alpha['by_run']['run-one']
        self.assertEqual(one['source'], 'session_store')
        self.assertEqual(one['provenance'], [ua.SESSION_SOURCE, ua.OPS_SOURCE])
        self.assertEqual(one['usage']['total_tokens']['value'], 15)
        self.assertEqual(one['usage']['total_tokens']['status'], 'measured')
        self.assert_usage_block(one['usage'], 'run-one usage')
        self.assert_cache_block(one['cache'], 'run-one cache')

        # Multiple operations mapping one session -> one session-scoped entry, no double count.
        ambiguous = alpha['by_run']['session:sess-dup']
        self.assertEqual(ambiguous['source'], 'session_ambiguous')
        self.assertEqual(ambiguous['provenance'], [ua.SESSION_SOURCE, ua.OPS_SOURCE])
        self.assertEqual(ambiguous['usage']['total_tokens']['value'], 40)
        self.assertEqual(ambiguous['usage']['input_tokens']['value'], 30)
        self.assertEqual(ambiguous['usage']['output_tokens']['value'], 10)
        self.assertEqual(ambiguous['usage']['total_tokens']['status'], 'measured')
        self.assertTrue(any('2 dispatch operations map to this session' in note
                            for note in ambiguous['notes']))
        self.assertTrue(any('avoid double counting' in note
                            for note in ambiguous['notes']))
        self.assertNotIn('run-dup-1', alpha['by_run'])
        self.assertNotIn('run-dup-2', alpha['by_run'])

        # Missing operations mapping -> session-scoped fallback.
        fallback = alpha['by_run']['session:sess-none']
        self.assertEqual(fallback['source'], 'session_store')
        self.assertEqual(fallback['provenance'], [ua.SESSION_SOURCE])
        self.assertEqual(fallback['usage']['total_tokens']['value'], 10)
        self.assertTrue(any('No dispatch operation mapped to this session' in note
                            for note in fallback['notes']))

        # Operations run without session row -> unavailable metrics and reason.
        orphan = alpha['by_run']['run-orphan']
        self.assertEqual(orphan['source'], 'dispatch_only')
        self.assertEqual(orphan['session_id'], 'sess-missing')
        self.assertEqual(orphan['models'], ['model-orphan'])
        self.assertEqual(orphan['provenance'], [ua.OPS_SOURCE])
        self.assert_usage_block(orphan['usage'], 'orphan run usage')
        self.assert_cache_block(orphan['cache'], 'orphan run cache')
        for field in USAGE_FIELDS:
            self.assertEqual(orphan['usage'][field]['status'], 'unavailable')
            self.assertIsNone(orphan['usage'][field]['value'])
            self.assertIn('No matching session usage row', orphan['usage'][field]['reason'])
        for field in CACHE_FIELDS:
            self.assertEqual(orphan['cache'][field]['status'], 'unavailable')
            self.assertIsNone(orphan['cache'][field]['value'])
            self.assertIn('No matching session usage row', orphan['cache'][field]['reason'])
        self.assertTrue(any('no matching session usage row' in note.lower()
                            for note in orphan['notes']))

        # Expired session/op excluded; ambiguous session counted once in totals.
        totals = alpha
        self.assertEqual(totals['session_count'], 3)
        self.assertEqual(totals['session_total_tokens'], 65)
        prov = {item['name']: item for item in alpha['provenance']}
        ops_prov = prov[ua.OPS_SOURCE]
        self.assert_provenance_descriptor(ops_prov, 'ops provenance')
        self.assertIs(ops_prov['available'], True)
        self.assertEqual(ops_prov['records'], 4)
        self.assertEqual(ops_prov['matched'], 4)
        self.assertEqual(ops_prov['measurement'], 'unavailable')
        self.assertIn('Dispatch metadata only', ops_prov['reason'])
        serialized = json.dumps(result)
        for secret in ('EXPIRED_SESSION_MODEL_SECRET', 'EXPIRED_OP_MODEL_SECRET',
                       'run-expired'):
            self.assertNotIn(secret, serialized)

    def test_degraded_databases_preserve_compat_fields(self):
        # Absent stores.
        result = b.get_bot_usage('alpha', days=7)
        self.assert_compat_fields(result)
        self.assert_metric_tree(result)
        alpha = result['bots'][0]
        self.assertEqual(alpha['session_count'], 0)
        self.assertEqual(alpha['session_total_tokens'], 0)
        self.assertEqual(alpha['cron_runs'], 0)
        self.assertIsNone(alpha['avg_duration_ms'])
        prov = {item['name']: item for item in alpha['provenance']}
        for name in (ua.CRON_SOURCE, ua.SESSION_SOURCE, ua.SMU_SOURCE, ua.OPS_SOURCE):
            self.assert_provenance_descriptor(prov[name], f'absent {name}')
            self.assertIs(prov[name]['present'], False)
            self.assertIs(prov[name]['available'], False)
            self.assertEqual(prov[name]['measurement'], 'unavailable')
        self.assertEqual(alpha['by_context']['unknown']['usage']['total_tokens']['status'],
                         'unavailable')

        # Minimal sessions schema without started_at.
        self._write_db(
            self.alpha / 'state.db',
            'CREATE TABLE sessions (id TEXT);',
            [('sessions', {'id': 'sess-minimal'})],
        )
        result = b.get_bot_usage('alpha', days=7)
        self.assert_compat_fields(result)
        alpha = result['bots'][0]
        self.assertEqual(alpha['session_count'], 0)
        prov = {item['name']: item for item in alpha['provenance']}
        self.assertIs(prov[ua.SESSION_SOURCE]['present'], True)
        self.assertIs(prov[ua.SESSION_SOURCE]['available'], False)
        self.assertEqual(prov[ua.SESSION_SOURCE]['measurement'], 'unavailable')
        self.assertIn('started_at', prov[ua.SESSION_SOURCE]['reason'])
        self.assertEqual(alpha['by_source']['session_store']['usage']['total_tokens']['status'],
                         'unavailable')
        self.assertIsNone(
            alpha['by_source']['session_store']['usage']['total_tokens']['value']
        )

        # Malformed state.db bytes degrade safely without leaking raw content.
        path = self.alpha / 'state.db'
        for suffix in ('', '-wal', '-shm'):
            sidecar = Path(str(path) + suffix)
            if sidecar.exists() or sidecar.is_symlink():
                sidecar.unlink()
        path.write_bytes(b'not a sqlite database token=malformed-db-secret')
        result = b.get_bot_usage('alpha', days=7)
        self.assert_compat_fields(result)
        alpha = result['bots'][0]
        self.assertEqual(alpha['session_count'], 0)
        prov = {item['name']: item for item in alpha['provenance']}
        self.assertIs(prov[ua.SESSION_SOURCE]['present'], True)
        self.assertIs(prov[ua.SESSION_SOURCE]['available'], False)
        self.assertEqual(prov[ua.SESSION_SOURCE]['measurement'], 'unavailable')
        self.assertTrue(prov[ua.SESSION_SOURCE]['reason'])
        self.assertNotIn('malformed-db-secret', json.dumps(result))

        # Untrusted symlink state.db pointing to an external valid store.
        external = self.root / 'external-state.db'
        now = datetime.now(timezone.utc)
        self._write_db(
            external,
            SESSIONS_SCHEMA,
            [('sessions', self.session(
                id='external-session', model='EXTERNAL_STATE_MODEL_SECRET',
                started_at=(now - timedelta(minutes=10)).timestamp(),
                input_tokens=999, output_tokens=99, total_tokens=1098,
            ))],
        )
        path.unlink()
        path.symlink_to(external)
        result = b.get_bot_usage('alpha', days=7)
        self.assert_compat_fields(result)
        alpha = result['bots'][0]
        self.assertEqual(alpha['session_count'], 0)
        prov = {item['name']: item for item in alpha['provenance']}
        self.assertIs(prov[ua.SESSION_SOURCE]['present'], True)
        self.assertIs(prov[ua.SESSION_SOURCE]['available'], False)
        self.assertEqual(prov[ua.SESSION_SOURCE]['measurement'], 'unavailable')
        self.assertTrue(prov[ua.SESSION_SOURCE]['reason'])
        self.assertNotIn('EXTERNAL_STATE_MODEL_SECRET', json.dumps(result))
        self.assertNotIn('external-session', json.dumps(result))

        # Closed-WAL database remains readable immutably.
        path.unlink()
        db = sqlite3.connect(path)
        try:
            with db:
                db.execute('PRAGMA journal_mode=WAL')
                db.executescript(SESSIONS_SCHEMA)
                row = self.session(
                    id='sess-wal', model='model-wal', input_tokens=10,
                    output_tokens=5, total_tokens=15, cache_read_tokens=1,
                    cache_write_tokens=1, reasoning_tokens=1,
                )
                keys = list(row)
                db.execute(
                    'INSERT INTO sessions (' + ', '.join(keys) + ') VALUES ('
                    + ', '.join('?' * len(keys)) + ')',
                    [row[key] for key in keys],
                )
        finally:
            db.close()
        result = b.get_bot_usage('alpha', days=7)
        self.assert_compat_fields(result)
        alpha = result['bots'][0]
        self.assertEqual((alpha['session_count'], alpha['session_total_tokens']), (1, 15))
        self.assertEqual(alpha['by_source']['session_store']['usage']['total_tokens']['value'],
                         15)
        self.assertEqual(alpha['by_source']['session_store']['usage']['total_tokens']['status'],
                         'measured')
        self.assertEqual(alpha['by_run']['session:sess-wal']['usage']['total_tokens']['value'],
                         15)
        self.assertEqual(alpha['by_run']['session:sess-wal']['cache']['cache_read_tokens']['value'],
                         1)
        self.assertFalse(path.with_name('state.db-wal').exists())
        self.assertFalse(path.with_name('state.db-shm').exists())

        # Malformed operations.db degrades safely while session attribution stays measured.
        b.BASE.mkdir(parents=True, exist_ok=True)
        (b.BASE / 'operations.db').write_bytes(b'not a sqlite db token=ops-malformed-secret')
        result = b.get_bot_usage('alpha', days=7)
        self.assert_compat_fields(result)
        alpha = result['bots'][0]
        prov = {item['name']: item for item in alpha['provenance']}
        self.assertIs(prov[ua.OPS_SOURCE]['present'], True)
        self.assertIs(prov[ua.OPS_SOURCE]['available'], False)
        self.assertEqual(prov[ua.OPS_SOURCE]['measurement'], 'unavailable')
        self.assertTrue(prov[ua.OPS_SOURCE]['reason'])
        self.assertEqual(alpha['by_source']['session_store']['usage']['total_tokens']['value'],
                         15)
        self.assertEqual(alpha['by_run']['session:sess-wal']['source'], 'session_store')
        self.assertNotIn('ops-malformed-secret', json.dumps(result))

    # ------------------------------------------------------------------
    # 3. Policy, governance, redaction and bounds
    # ------------------------------------------------------------------
    def test_policy_scope_governance_and_no_disclosure(self):
        self.seed_full()
        # No policy: policy_active False via _govern.
        baseline = b.get_bot_usage('alpha')
        self.assertIs(baseline['policy_active'], False)

        # Policy allowed_bots=['alpha']: beta denied with clear message and no disclosure.
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        snapshot_before = self.snapshot(self.root)
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies access to this bot') as caught:
            b.get_bot_usage('beta')
        message = str(caught.exception)
        for secret in ('model-b', 'job-beta', 'fire-beta', 'sess-beta',
                       'RAW_BETA_PROMPT_SECRET', 'RAW_BETA_RESULT_SECRET'):
            self.assertNotIn(secret, message)
        self.assertEqual(snapshot_before, self.snapshot(self.root))
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

        fleet = b.get_bot_usage()
        self.assertIs(fleet['policy_active'], True)
        self.assertEqual([bot['bot'] for bot in fleet['bots']], ['alpha'])
        self.assertEqual(fleet['totals']['cron_total_tokens'], 168)
        self.assertEqual(fleet['totals']['session_total_tokens'], 80)
        serialized = json.dumps(fleet)
        for secret in ('model-b', 'job-beta', 'fire-beta', 'sess-beta',
                       'RAW_BETA_PROMPT_SECRET', 'RAW_BETA_RESULT_SECRET'):
            self.assertNotIn(secret, serialized)

        # Policy lacking read tier denies read-governed usage.
        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'])
        for call in (lambda: b.get_bot_usage('alpha'), lambda: b.get_bot_usage()):
            with self.assertRaisesRegex(b.BridgeError,
                                        'Policy denies the requested tier: read'):
                call()

        # Per-bot read tier.
        self.policy(
            allowed_bots=['alpha', 'beta'],
            allowed_tiers=['operate'],
            bots={'alpha': {'allowed_tiers': ['read']}},
        )
        allowed = b.get_bot_usage('alpha')
        self.assertIs(allowed['policy_active'], True)
        self.assertEqual(allowed['bots'][0]['bot'], 'alpha')
        with self.assertRaisesRegex(b.BridgeError,
                                    'Policy denies the requested tier: read'):
            b.get_bot_usage('beta')

        # Invalid policy fails closed without leaking fixture content.
        for bad in (
            '{}',
            '{not valid json',
            json.dumps({'allowed_bots': ['alpha'], 'allowed_tiers': ['root']}),
            json.dumps({'allowed_bots': ['../evil']}),
            json.dumps({'allowed_bots': ['alpha'], 'allowed_tiers': ['read'],
                        'bots': {'alpha': {'allowed_tiers': ['bogus']}}}),
        ):
            (b.BASE / 'policy.json').write_text(bad)
            with self.subTest(policy=bad):
                with self.assertRaisesRegex(b.BridgeError, 'Invalid policy') as caught:
                    b.get_bot_usage('alpha')
                self.assertNotIn('model-a', str(caught.exception))
                self.assertNotIn('job-alpha', str(caught.exception))
                self.assertNotIn('PAYLOAD_HASH_SENTINEL', str(caught.exception))

    def test_redaction_of_secrets_and_bounded_redacted_ids(self):
        now = datetime.now(timezone.utc)
        (self.alpha / '.env').write_text(
            'API_SERVER_KEY=sk-env-secret-value-0123456789\n'
            'OPENROUTER_API_KEY=sk-provider-secret-value\n'
        )
        (self.alpha / 'auth.json').write_text(json.dumps({
            'token': 'sk-auth-secret-value-0123456789',
            'refresh_token': 'sk-refresh-secret-value',
        }))
        recent = (now - timedelta(minutes=20)).isoformat()
        self.write_audit(self.alpha, [
            self.cron(
                fire_id='sk-fire-secret-abc',
                job_id='token=job-id-secret-abc',
                model='sk-model-secret-abc',
                prompt_tokens=10, completion_tokens=5, total_tokens=15,
                cache_read_tokens=1, cache_write_tokens=1, reasoning_tokens=1,
                duration_ms=10, error='Bearer error-secret-abc',
                deliver_target='telegram:deliver-target-secret',
                prompt='RAW_PROMPT_SECRET', response='RAW_RESPONSE_SECRET',
            ),
            self.cron(
                fire_id='f' * 300, job_id='j' * 300, model='m' * 300,
                ts=recent, prompt_tokens=1, completion_tokens=1, total_tokens=2,
                cache_read_tokens=1, cache_write_tokens=1, reasoning_tokens=1,
                duration_ms=10,
            ),
        ])
        self.write_state(
            self.alpha,
            sessions=[
                self.session(
                    id='token=session-id-secret-abc',
                    model='Bearer session-model-secret',
                    input_tokens=10, output_tokens=5, total_tokens=15,
                    cache_read_tokens=1, cache_write_tokens=1, reasoning_tokens=1,
                    prompt='RAW_SESSION_PROMPT_SECRET',
                    result='sk-session-result-secret',
                    error='Bearer session-error-secret',
                    secret='session-extra-secret',
                ),
                self.session(
                    id='s' * 300, model='n' * 300,
                    started_at=(now - timedelta(minutes=15)).timestamp(),
                    ended_at=(now - timedelta(minutes=10)).timestamp(),
                    input_tokens=1, output_tokens=1, total_tokens=2,
                    cache_read_tokens=1, cache_write_tokens=1, reasoning_tokens=1,
                    prompt='RAW_SECOND_PROMPT_SECRET',
                ),
                self.session(
                    id='sess-context', model='model-context',
                    started_at=(now - timedelta(minutes=12)).timestamp(),
                    ended_at=(now - timedelta(minutes=5)).timestamp(),
                    input_tokens=10, output_tokens=5, total_tokens=15,
                    cache_read_tokens=1, cache_write_tokens=1, reasoning_tokens=1,
                    prompt='RAW_CONTEXT_PROMPT_SECRET',
                ),
            ],
            smu=[
                self.smu(
                    session_id='sess-context',
                    model='Bearer smu-model-secret',
                    task='token=task-secret-abc',
                    api_call_count=1, input_tokens=10, output_tokens=5,
                    cache_read_tokens=1, cache_write_tokens=1, reasoning_tokens=1,
                    transcript='RAW_SMU_TRANSCRIPT_SECRET sk-smu-transcript-secret',
                ),
            ],
        )
        self.write_operations([
            self.op(
                request_id='req-secret',
                session_id='token=session-id-secret-abc',
                run_id='Bearer run-id-secret-abc',
                payload_hash='PAYLOAD_HASH_SECRET_SENTINEL',
                result='RAW_OPS_RESULT_SECRET sk-op-result-secret',
                error='Bearer ops-error-secret token=ops-token-secret',
                requested_model='sk-requested-model-secret',
                actual_model='sk-actual-model-secret',
                prompt='RAW_OPS_PROMPT_SECRET',
                created_at=recent, updated_at=recent,
            ),
            self.op(
                request_id='req-long',
                session_id='s' * 300,
                run_id='r' * 300,
                requested_model='o' * 300,
                actual_model='o' * 300,
                created_at=recent, updated_at=recent,
            ),
        ])
        result = b.get_bot_usage('alpha', days=7)
        self.assert_metric_tree(result)
        alpha = result['bots'][0]
        serialized = json.dumps(result)
        for secret in (
            'sk-env-secret-value', 'sk-provider-secret-value',
            'sk-auth-secret-value', 'sk-refresh-secret-value',
            'deliver-target-secret', 'error-secret-abc',
            'RAW_PROMPT_SECRET', 'RAW_RESPONSE_SECRET',
            'job-id-secret-abc', 'model-secret-abc', 'fire-secret-abc',
            'RAW_SESSION_PROMPT_SECRET', 'sk-session-result-secret',
            'session-error-secret', 'session-extra-secret',
            'session-model-secret', 'session-id-secret-abc',
            'RAW_SECOND_PROMPT_SECRET', 'RAW_CONTEXT_PROMPT_SECRET',
            'smu-model-secret',
            'task-secret-abc', 'RAW_SMU_TRANSCRIPT_SECRET',
            'sk-smu-transcript-secret',
            'run-id-secret-abc', 'PAYLOAD_HASH_SECRET_SENTINEL',
            'RAW_OPS_RESULT_SECRET', 'sk-op-result-secret',
            'ops-error-secret', 'ops-token-secret',
            'sk-requested-model-secret', 'sk-actual-model-secret',
            'RAW_OPS_PROMPT_SECRET',
        ):
            self.assertNotIn(secret, serialized, secret)
        self.assertNotIn('secret=', serialized.lower().replace('[redacted]', ''))
        # Redaction markers are present for secret-bearing IDs.
        self.assertIn('[REDACTED]', serialized)

        # IDs and grouping keys are bounded.
        for run_id, entry in alpha['by_run'].items():
            self.assertLessEqual(len(run_id), ua.MAX_ID_CHARS + 4, run_id)
            if entry.get('session_id'):
                self.assertLessEqual(len(entry['session_id']), ua.MAX_ID_CHARS)
            if entry.get('job_id'):
                self.assertLessEqual(len(entry['job_id']), ua.MAX_TEXT)
            for model in entry.get('models', []):
                self.assertLessEqual(len(model), ua.MAX_TEXT)
        for job_id in alpha['by_job']:
            self.assertLessEqual(len(job_id), ua.MAX_TEXT)
        # Attribution model/context metadata is redacted and bounded.
        for model in alpha['by_model']:
            self.assertNotIn('secret', model.lower())
        for name in alpha['by_context']:
            self.assertLessEqual(len(name), ua.MAX_TASK_CHARS + 4)
            self.assertTrue(name == 'main' or name.startswith('aux:'))
        self.assertTrue(any('[REDACTED]' in name for name in alpha['by_context']))
        self.assertTrue(alpha['by_model'])
        self.assertTrue(any(len(run_id) <= ua.MAX_ID_CHARS for run_id in alpha['by_run']))

    def test_redacted_session_join_and_legacy_model_keys_bounded(self):
        now = datetime.now(timezone.utc)
        recent = (now - timedelta(minutes=20)).isoformat()
        raw_id_a = 'token=session-join-secret-a'
        raw_id_b = 'token=session-join-secret-b'
        long_model = 'm' * 5000
        self.write_state(
            self.alpha,
            sessions=[
                self.session(
                    id=raw_id_a, model=long_model,
                    started_at=(now - timedelta(minutes=50)).timestamp(),
                    ended_at=(now - timedelta(minutes=35)).timestamp(),
                    input_tokens=10, output_tokens=5, total_tokens=15,
                    cache_read_tokens=1, cache_write_tokens=1, reasoning_tokens=1,
                ),
                self.session(
                    id=raw_id_b, model=long_model,
                    started_at=(now - timedelta(minutes=40)).timestamp(),
                    ended_at=(now - timedelta(minutes=25)).timestamp(),
                    input_tokens=20, output_tokens=10, total_tokens=30,
                    cache_read_tokens=2, cache_write_tokens=2, reasoning_tokens=2,
                ),
            ],
            smu=[
                self.smu(
                    session_id=raw_id_a, model='aux-join-a', task='compression',
                    api_call_count=2, input_tokens=3, output_tokens=2,
                    cache_read_tokens=1, cache_write_tokens=1, reasoning_tokens=1,
                ),
                self.smu(
                    session_id=raw_id_b, model='aux-join-b', task='summary',
                    api_call_count=1, input_tokens=4, output_tokens=1,
                    cache_read_tokens=1, cache_write_tokens=1, reasoning_tokens=1,
                ),
            ],
        )
        self.write_operations([
            self.op(
                request_id='req-join-a', session_id=raw_id_a, run_id='run-join-a',
                requested_model='op-model-a', actual_model='op-model-a',
                created_at=recent, updated_at=recent,
            ),
            self.op(
                request_id='req-join-b', session_id=raw_id_b, run_id='run-join-b',
                requested_model='op-model-b', actual_model='op-model-b',
                created_at=recent, updated_at=recent,
            ),
        ])
        result = b.get_bot_usage('alpha', days=7)
        self.assert_metric_tree(result)
        alpha = result['bots'][0]

        # Raw session identifiers are used for joins, while outputs stay redacted.
        self.assertEqual(set(alpha['by_run']), {'run-join-a', 'run-join-b'})
        run_a = alpha['by_run']['run-join-a']
        run_b = alpha['by_run']['run-join-b']
        self.assertEqual(run_a['session_id'], 'token=[REDACTED]')
        self.assertEqual(run_b['session_id'], 'token=[REDACTED]#1')
        self.assertEqual(
            set(run_a['models']), {long_model[:ua.MAX_TEXT], 'aux-join-a', 'op-model-a'}
        )
        self.assertEqual(
            set(run_b['models']), {long_model[:ua.MAX_TEXT], 'aux-join-b', 'op-model-b'}
        )
        self.assertNotIn('aux-join-b', run_a['models'])
        self.assertNotIn('aux-join-a', run_b['models'])
        self.assertEqual(alpha['by_context']['aux:compression']['usage']['total_tokens']['value'], 5)
        self.assertEqual(alpha['by_context']['aux:summary']['usage']['total_tokens']['value'], 5)
        self.assertNotIn('unknown', alpha['by_context'])

        # Legacy model grouping keys are bounded and align with attribution keys.
        self.assertEqual(set(alpha['by_model']), {long_model[:ua.MAX_TEXT]})
        self.assertEqual(set(result['by_model']), {long_model[:ua.MAX_TEXT]})
        for key in list(alpha['by_model']) + list(result['by_model']):
            self.assertLessEqual(len(key), ua.MAX_TEXT)
        serialized = json.dumps(result)
        for secret in (raw_id_a, raw_id_b, 'session-join-secret-a', 'session-join-secret-b'):
            self.assertNotIn(secret, serialized)

    def test_dangling_symlink_audit_and_malformed_numeric_rows_degrade_safely(self):
        audit_path = self.alpha / 'cron' / 'usage_audit.jsonl'
        audit_path.symlink_to(self.root / 'missing-audit.jsonl')
        result = b.get_bot_usage('alpha', days=7)
        self.assert_metric_tree(result)
        alpha = result['bots'][0]
        prov = {item['name']: item for item in alpha['provenance']}[ua.CRON_SOURCE]
        self.assertIs(prov['present'], True)
        self.assertIs(prov['available'], False)
        self.assertEqual(prov['measurement'], 'unavailable')
        self.assertTrue(prov['reason'])
        self.assertEqual(alpha['by_source']['cron_usage_audit']['usage']['total_tokens']['status'],
                         'unavailable')
        self.assertIsNone(alpha['by_source']['cron_usage_audit']['usage']['total_tokens']['value'])

        audit_path.unlink()
        self.write_state(self.alpha)
        now = datetime.now(timezone.utc)
        self.write_audit(self.alpha, [
            self.cron(
                fire_id='fire-valid', ts=(now - timedelta(hours=1)).isoformat(),
                job_id='job-valid', model='model-valid',
                prompt_tokens=10, completion_tokens=5, total_tokens=15, duration_ms=200,
            ),
            self.cron(
                fire_id='fire-huge-ts', ts=10 ** 400,
                job_id='job-valid', model='model-valid',
                prompt_tokens=900, completion_tokens=90, total_tokens=990,
            ),
            self.cron(
                fire_id='fire-bad-types', ts=(now - timedelta(minutes=30)).isoformat(),
                prompt_tokens=True, completion_tokens=-9, total_tokens=1.5,
                cache_read_tokens=True, cache_write_tokens=-1, reasoning_tokens=2.5,
                duration_ms=True,
            ),
            self.cron(
                fire_id='fire-huge-count', ts=(now - timedelta(minutes=20)).isoformat(),
                prompt_tokens=2 ** 100, completion_tokens=1, total_tokens=2 ** 100 + 1,
                cache_read_tokens=2 ** 100, cache_write_tokens=0, reasoning_tokens=0,
                duration_ms=10,
            ),
        ])
        result = b.get_bot_usage('alpha', days=7)
        self.assert_metric_tree(result)
        alpha = result['bots'][0]
        self.assertEqual(alpha['errors'], {})
        self.assertEqual(
            (alpha['cron_runs'], alpha['cron_prompt_tokens'], alpha['cron_completion_tokens'],
             alpha['cron_total_tokens'], alpha['avg_duration_ms']),
            (3, 10, 6, 15, 105.0),
        )
        self.assertNotIn('fire-huge-ts', alpha['by_run'])
        self.assertIn('fire-valid', alpha['by_run'])
        self.assertEqual(
            alpha['by_run']['fire-valid']['usage']['total_tokens']['value'], 15
        )
        bad = alpha['by_run']['fire-bad-types']
        for field in USAGE_FIELDS:
            self.assertEqual(bad['usage'][field]['status'], 'unavailable')
            self.assertIsNone(bad['usage'][field]['value'])
            self.assertTrue(bad['usage'][field]['reason'])
        for field in CACHE_FIELDS:
            self.assertEqual(bad['cache'][field]['status'], 'unavailable')
            self.assertIsNone(bad['cache'][field]['value'])
        huge = alpha['by_run']['fire-huge-count']
        self.assertEqual(huge['usage']['input_tokens']['status'], 'unavailable')
        self.assertIsNone(huge['usage']['input_tokens']['value'])
        self.assertEqual(huge['usage']['output_tokens']['value'], 1)
        self.assertEqual(huge['usage']['total_tokens']['status'], 'unavailable')
        self.assertEqual(huge['cache']['cache_read_tokens']['status'], 'unavailable')
        serialized = json.dumps(result)
        self.assertNotIn(str(2 ** 100), serialized)
        self.assertNotIn(str(10 ** 400), serialized)
        self.assertNotIn('fire-huge-ts', serialized)

    def test_source_errors_and_fallback_reasons_are_redacted_and_bounded(self):
        long_error = 'Bearer ' + 'x' * 5000 + ' detail ' + 'y' * 5000
        with mock.patch.object(b, '_trusted_read_text', side_effect=b.BridgeError(long_error)):
            result = b.get_bot_usage('alpha', days=7)
        self.assert_metric_tree(result)
        alpha = result['bots'][0]
        prov = {item['name']: item for item in alpha['provenance']}[ua.CRON_SOURCE]
        self.assertTrue(prov['reason'])
        self.assertLessEqual(len(prov['reason']), 300)
        serialized = json.dumps(result)
        self.assertNotIn('x' * 100, serialized)
        self.assertNotIn('y' * 100, serialized)

        with mock.patch.object(ua, 'cron_usage_rows', side_effect=RuntimeError(long_error)):
            result = b.get_bot_usage('alpha', days=7)
        self.assert_metric_tree(result)
        alpha = result['bots'][0]
        self.assertIn('cron', alpha['errors'])
        self.assertLessEqual(len(alpha['errors']['cron']), 300)
        serialized = json.dumps(result)
        self.assertNotIn('x' * 100, serialized)
        self.assertNotIn('y' * 100, serialized)

        with mock.patch.object(
            ua, 'attribute_bot',
            side_effect=RuntimeError('Bearer ' + 'z' * 5000 + ' detail ' + 'w' * 5000),
        ):
            result = b.get_bot_usage('alpha', days=7)
        self.assert_metric_tree(result)
        alpha = result['bots'][0]
        self.assertIn('attribution', alpha['errors'])
        self.assertLessEqual(len(alpha['errors']['attribution']), 300)
        serialized = json.dumps(result)
        self.assertNotIn('z' * 100, serialized)
        self.assertNotIn('w' * 100, serialized)

    # ------------------------------------------------------------------
    # 4. Backward compatibility and MCP catalog/governance
    # ------------------------------------------------------------------
    def test_backward_compatibility_fields_and_mcp_catalog_governance(self):
        now = datetime.now(timezone.utc)
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        self.state()
        state = json.loads(b.GATEWAY_STATE.read_text())
        metrics = dict(day='2026-12-10', tokens=999, requests=5, messages=4,
                       latency_p95_ms=100, ignored_secret='secret-value')
        state['platforms']['api_server']['metrics']['metrics_today'] = metrics
        b.GATEWAY_STATE.write_text(json.dumps(state))
        self.write_audit(self.alpha, [
            self.cron(
                fire_id='fire-compat', ts=(now - timedelta(hours=1)).isoformat(),
                job_id='job-compat', model='model-compat',
                prompt_tokens=10, completion_tokens=5, total_tokens=15,
                duration_ms=100,
            ),
        ])
        self.write_state(
            self.alpha,
            sessions=[self.session(
                id='sess-compat', model='model-compat',
                input_tokens=4, output_tokens=6, total_tokens=10,
            )],
            smu_schema=None,
        )
        result = b.get_bot_usage(days=7)
        self.assert_compat_fields(result)
        self.assert_metric_tree(result)
        self.assertEqual(result['days'], 7)
        datetime.fromisoformat(result['observed_at'])
        self.assertEqual(result['gateway_metrics_today'], dict(
            day='2026-12-10', tokens=999, requests=5, messages=4,
            latency_p95_ms=100,
        ))
        self.assertEqual(
            {key: result['totals'][key] for key in COUNTERS},
            dict(cron_runs=1, cron_prompt_tokens=10, cron_completion_tokens=5,
                 cron_total_tokens=15, cron_errors=0, session_count=1,
                 session_input_tokens=4, session_output_tokens=6,
                 session_total_tokens=10),
        )
        self.assertEqual(result['totals']['avg_duration_ms'], 100.0)
        alpha = result['bots'][0]
        self.assertEqual(alpha['bot'], 'alpha')
        self.assertEqual(alpha['errors'], {})
        self.assertEqual(
            {key: alpha['by_model']['model-compat'][key]
             for key in ('cron_runs', 'cron_total_tokens', 'session_count',
                         'session_total_tokens', 'avg_duration_ms')},
            dict(cron_runs=1, cron_total_tokens=15, session_count=1,
                 session_total_tokens=10, avg_duration_ms=100.0),
        )
        self.assertEqual(
            {key: alpha['by_job']['job-compat'][key]
             for key in ('cron_runs', 'cron_prompt_tokens', 'cron_completion_tokens',
                         'cron_total_tokens', 'cron_errors', 'avg_duration_ms')},
            dict(cron_runs=1, cron_prompt_tokens=10, cron_completion_tokens=5,
                 cron_total_tokens=15, cron_errors=0, avg_duration_ms=100.0),
        )
        for days in (0, 91, True, 3.5, '7', None):
            with self.subTest(days=days), self.assertRaisesRegex(b.BridgeError, 'days'):
                b.get_bot_usage(days=days)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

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
        for _bundle_tool in ('apply_bot_config_bundle', 'get_bot_config_bundle_state'):
            self.assertIn(_bundle_tool, tools)
            self.assertTrue(callable(getattr(b, _bundle_tool)))
        for name in ('list_mcp_connectors', 'configure_mcp_connector',
                     'discover_mcp_connector'):
            self.assertIn(name, tools)
        self.assertIn('get_bot_usage', tools)
        self.assertIn('preview_bot_job_schedule', tools)
        self.assertIn('ingest_gateway_heartbeat_observation', tools)
        self.assertIn('get_external_heartbeat_status', tools)
        for name in ('add_kanban_dependency', 'remove_kanban_dependency', 'request_kanban_review',
                     'record_kanban_review_receipt', 'complete_kanban_card',
                     'get_kanban_card_review'):
            self.assertIn(name, tools)
        schema = tools['get_bot_usage'].input_schema
        self.assertIn('bot', schema['properties'])
        self.assertIn('days', schema['properties'])
        self.assertEqual(schema['properties']['bot']['type'], 'string')
        self.assertEqual(schema['properties']['days']['type'], 'integer')
        self.assertEqual(schema['properties']['days'].get('default'), 7)

        # get_bot_usage remains read-governed through the MCP wrapper.
        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'])
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: read'):
            b.get_bot_usage('alpha')

    # ------------------------------------------------------------------
    # 4b. Edge-case regressions: empty evidence, taskless SMU, operations time,
    # raw fire_id dedupe and root truncation totals
    # ------------------------------------------------------------------
    def test_empty_available_sources_are_unavailable_and_reconcile_zero(self):
        # Absent stores still reconcile supplied legacy zero totals.
        result = b.get_bot_usage('alpha', days=7)
        alpha = result['bots'][0]
        self.assertEqual(alpha['reconciliation']['cron']['totals_tokens'], 0)
        self.assertIsNone(alpha['reconciliation']['cron']['attributed_tokens'])
        self.assertIsNone(alpha['reconciliation']['cron']['reconciled'])
        self.assertIn('unavailable', alpha['reconciliation']['cron']['note'])
        self.assertNotIn('not provided', alpha['reconciliation']['cron']['note'])
        self.assertEqual(alpha['reconciliation']['session']['totals_tokens'], 0)
        self.assertIsNone(alpha['reconciliation']['session']['attributed_tokens'])
        self.assertIn('unavailable', alpha['reconciliation']['session']['note'])
        self.assertEqual(result['reconciliation']['cron']['totals_tokens'], 0)
        self.assertIn('unavailable', result['reconciliation']['cron']['note'])

        # Present but empty sources are available with no measured records.
        self.write_audit(self.alpha, [])
        self.write_state(self.alpha, sessions=[], smu=[])
        result = b.get_bot_usage('alpha', days=7)
        self.assert_metric_tree(result)
        alpha = result['bots'][0]
        prov = {item['name']: item for item in alpha['provenance']}
        for name in (ua.CRON_SOURCE, ua.SESSION_SOURCE, ua.SMU_SOURCE):
            self.assertIs(prov[name]['present'], True, name)
            self.assertIs(prov[name]['available'], True, name)
            self.assertEqual(prov[name]['measurement'], 'unavailable', name)
            self.assertIn('no usage records', prov[name]['reason'], name)
        for key in ('cron_usage_audit', 'session_store'):
            source = alpha['by_source'][key]
            self.assertEqual(source['usage']['total_tokens']['status'], 'unavailable')
            self.assertIsNone(source['usage']['total_tokens']['value'])
            self.assertEqual(source['records']['status'], 'measured')
            self.assertEqual(source['records']['value'], 0)
        self.assertEqual(alpha['reconciliation']['cron']['totals_tokens'], 0)
        self.assertIsNone(alpha['reconciliation']['cron']['attributed_tokens'])
        self.assertIn('unavailable', alpha['reconciliation']['cron']['note'])
        self.assertEqual(alpha['by_context']['unknown']['usage']['total_tokens']['status'],
                         'unavailable')
        self.assertIsNone(alpha['by_context']['unknown']['usage']['total_tokens']['value'])

    def test_smu_without_task_column_keeps_measured_unknown_context(self):
        now = datetime.now(timezone.utc)
        self.write_state(
            self.alpha,
            sessions=[self.session(
                id='sess-taskless', model='model-a',
                started_at=(now - timedelta(minutes=20)).timestamp(),
                ended_at=(now - timedelta(minutes=5)).timestamp(),
                input_tokens=10, output_tokens=5, total_tokens=15,
                cache_read_tokens=2, cache_write_tokens=1, reasoning_tokens=1,
            )],
            smu=[dict(
                session_id='sess-taskless', model='model-a', api_call_count=3,
                input_tokens=7, output_tokens=3,
                cache_read_tokens=1, cache_write_tokens=1, reasoning_tokens=1,
            )],
            smu_schema='''CREATE TABLE session_model_usage (
                session_id TEXT, model TEXT, api_call_count INTEGER,
                input_tokens INTEGER, output_tokens INTEGER,
                cache_read_tokens INTEGER, cache_write_tokens INTEGER,
                reasoning_tokens INTEGER);''',
        )
        result = b.get_bot_usage('alpha', days=7)
        self.assert_metric_tree(result)
        alpha = result['bots'][0]
        self.assertEqual(set(alpha['by_context']), {'unknown'})
        ctx = alpha['by_context']['unknown']
        self.assertEqual(ctx['category'], 'unknown')
        self.assert_usage_block(ctx['usage'], 'taskless unknown context usage')
        self.assert_cache_block(ctx['cache'], 'taskless unknown context cache')
        self.assertEqual(
            {field: ctx['usage'][field]['value'] for field in USAGE_FIELDS},
            {'input_tokens': 7, 'output_tokens': 3, 'total_tokens': 10},
        )
        self.assertEqual(ctx['api_calls']['value'], 3)
        self.assertEqual(ctx['api_calls']['status'], 'measured')
        self.assertEqual(ctx['models'], ['model-a'])
        self.assertEqual(ctx['provenance'], [ua.SMU_SOURCE])
        smu_prov = {item['name']: item for item in alpha['provenance']}[ua.SMU_SOURCE]
        self.assertEqual(smu_prov['measurement'], 'measured')
        root_ctx = result['by_context']['unknown']
        self.assertEqual(root_ctx['usage']['total_tokens']['value'], 10)
        self.assertEqual(root_ctx['usage']['total_tokens']['status'], 'measured')
        self.assertEqual(root_ctx['bots'], ['alpha'])

    def test_operations_invalid_created_timestamp_and_missing_ids(self):
        now = datetime.now(timezone.utc)
        recent = (now - timedelta(minutes=20)).isoformat()
        self.write_state(
            self.alpha,
            sessions=[
                self.session(id='sess-one', input_tokens=10, output_tokens=5,
                             total_tokens=15, cache_read_tokens=1,
                             cache_write_tokens=1, reasoning_tokens=1),
                self.session(id='sess-no-ids', input_tokens=4, output_tokens=6,
                             total_tokens=10, cache_read_tokens=1,
                             cache_write_tokens=1, reasoning_tokens=1),
            ],
            smu_schema=None,
        )
        self.write_operations([
            self.op(
                request_id='req-bad-created', session_id='sess-one',
                run_id='run-valid-updated',
                created_at='Bearer malformed-created-secret',
                updated_at=recent,
            ),
            self.op(
                request_id='', session_id='sess-no-ids', run_id=None,
                created_at=recent, updated_at=recent,
            ),
            self.op(
                request_id='req-orphan-bad-created', session_id='sess-missing',
                run_id='run-orphan-updated',
                created_at='Bearer malformed-created-secret',
                updated_at=recent,
            ),
        ])
        result = b.get_bot_usage('alpha', days=7)
        self.assert_metric_tree(result)
        alpha = result['bots'][0]
        run = alpha['by_run']['run-valid-updated']
        self.assertEqual(run['source'], 'session_store')
        self.assertEqual(run['usage']['total_tokens']['value'], 15)
        orphan = alpha['by_run']['run-orphan-updated']
        self.assertEqual(orphan['source'], 'dispatch_only')
        self.assertEqual(orphan['started_at'], None)
        self.assertEqual(orphan['ended_at'], recent)
        self.assertEqual(orphan['ts'], recent)
        self.assertEqual(orphan['usage']['total_tokens']['status'], 'unavailable')
        self.assertIsNone(orphan['usage']['total_tokens']['value'])
        fallback = alpha['by_run']['session:sess-no-ids']
        self.assertEqual(fallback['source'], 'session_store')
        self.assertTrue(any(
            'Run ID and dispatch request_id unavailable' in note
            for note in fallback['notes']
        ))
        self.assertEqual(fallback['usage']['total_tokens']['value'], 10)
        serialized = json.dumps(result)
        self.assertNotIn('malformed-created-secret', serialized)

    def test_raw_fire_id_distinct_and_root_by_run_total_after_truncation(self):
        now = datetime.now(timezone.utc)
        self.write_audit(self.alpha, [
            self.cron(
                fire_id='token=fire-raw-secret-a',
                ts=(now - timedelta(minutes=30)).isoformat(),
                prompt_tokens=10, completion_tokens=1, total_tokens=11,
            ),
            self.cron(
                fire_id='token=fire-raw-secret-b',
                ts=(now - timedelta(minutes=20)).isoformat(),
                prompt_tokens=20, completion_tokens=2, total_tokens=22,
            ),
        ])
        result = b.get_bot_usage('alpha', days=7)
        alpha = result['bots'][0]
        self.assertEqual(alpha['cron_runs'], 2)
        self.assertEqual(alpha['cron_total_tokens'], 33)
        self.assertEqual(set(alpha['by_run']), {'token=[REDACTED]', 'token=[REDACTED]#1'})
        serialized = json.dumps(result)
        self.assertNotIn('fire-raw-secret-a', serialized)
        self.assertNotIn('fire-raw-secret-b', serialized)

        total_runs = ua.MAX_RUNS + 5
        self.write_audit(self.alpha, [
            self.cron(
                fire_id=f'fire-{index:03d}',
                ts=(now - timedelta(minutes=index + 1)).isoformat(),
                prompt_tokens=1, completion_tokens=1, total_tokens=2,
            )
            for index in range(total_runs)
        ])
        result = b.get_bot_usage('alpha', days=7)
        alpha = result['bots'][0]
        self.assertTrue(alpha['by_run_truncated'])
        self.assertEqual(alpha['by_run_total'], total_runs)
        self.assertEqual(len(alpha['by_run']), ua.MAX_RUNS)
        self.assertTrue(any('truncated' in note for note in alpha['notes']))
        self.assertTrue(result['by_run_truncated'])
        self.assertEqual(result['by_run_total'], total_runs)
        self.assertEqual(len(result['by_run']), ua.MAX_RUNS)
        self.assertTrue(any('bounded' in note for note in result['notes']))

    # ------------------------------------------------------------------
    # 5. Read-only invariant: no live/network/subprocess/audit writes
    # ------------------------------------------------------------------
    def test_read_only_invariant_no_network_subprocess_or_audit_write(self):
        self.seed_full()
        self.policy(allowed_bots=['alpha', 'beta'], allowed_tiers=['read'])
        self.state()
        before = self.snapshot(self.root)
        with mock.patch.object(
            b, '_api', side_effect=AssertionError('Unexpected live API call')
        ) as api, mock.patch.object(
            b.httpx, 'AsyncClient', side_effect=AssertionError('Unexpected HTTP client')
        ) as client, mock.patch.object(
            b.subprocess, 'run', side_effect=AssertionError('Unexpected subprocess')
        ) as run:
            result = b.get_bot_usage(days=7)
        api.assert_not_called()
        client.assert_not_called()
        run.assert_not_called()
        self.assertIs(result['policy_active'], True)
        self.assertEqual([bot['bot'] for bot in result['bots']], ['alpha', 'beta'])
        self.assertEqual(before, self.snapshot(self.root))
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assert_metric_tree(result)


if __name__ == '__main__':
    unittest.main()
