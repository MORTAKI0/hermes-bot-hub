"""HBH-20 read-only fleet audit report acceptance using disposable fixtures only."""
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
import fleet_audit as fa
import mcp_connectors
import usage_attribution
import wave1 as w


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

EXECUTIONS_SCHEMA = '''CREATE TABLE executions (
    id TEXT, job_id TEXT, status TEXT, claimed_at TEXT, finished_at TEXT, error TEXT);'''

DELIVERIES_SCHEMA = '''CREATE TABLE deliveries (
    execution_id TEXT, status TEXT, terminal_status TEXT, error TEXT);'''

SECRET_SENTINELS = (
    'PASSWORD_NAME_SECRET', 'JOB_DEST_SECRET', 'JOB_DEST_TOKEN_SECRET',
    'LAST_DELIVERY_SECRET', 'RAW_JOB_PROMPT_SECRET', 'SESSION_PROMPT_SECRET',
    'SESSION_ERROR_SECRET', 'SESSION_EXTRA_SECRET', 'RAW_SESSION_PROMPT_SENTINEL',
    'SESSION_TASK_SECRET', 'RAW_SMU_TRANSCRIPT_SECRET', 'CRON_ERROR_SECRET',
    'CRON_TOKEN_SECRET', 'CRON_DEST_PASS', 'CRON_QUERY_SECRET',
    'RAW_CRON_PROMPT_SENTINEL', 'sk-cron-response-secret',
    'AUDIT_ERROR_SECRET', 'DELIVERY_AUDIT_SECRET', 'SOUL_SECRET_SENTINEL',
    'CONNECTOR_URL_PASS', 'CONNECTOR_QUERY_SECRET', 'CONNECTOR_HEADER_SECRET',
    'CONNECTOR_ENV_SECRET', 'CONNECTOR_CONFIG_SECRET', 'CONNECTOR_ARG_SECRET',
)


class FleetAuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='bot-hub-fleet-audit-')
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
        patch = mock.patch.object(b, '_yaml_load', side_effect=self._yaml_load)
        patch.start()
        self.addCleanup(patch.stop)
        patch = mock.patch.object(b, '_run_hermes', side_effect=self._hermes)
        patch.start()
        self.addCleanup(patch.stop)
        patch = mock.patch.object(mcp_connectors.httpx, 'Client',
                                  side_effect=AssertionError('unexpected network'))
        patch.start()
        self.addCleanup(patch.stop)
        patch = mock.patch.object(mcp_connectors, '_run_stdio_discovery',
                                  side_effect=AssertionError('unexpected subprocess'))
        patch.start()
        self.addCleanup(patch.stop)

    # ------------------------------------------------------------------
    # Fixture helpers
    # ------------------------------------------------------------------
    def profile(self, name):
        home = b.PROFILES / name
        home.mkdir()
        (home / 'config.yaml').write_text(json.dumps({
            'model': {'provider': 'old', 'default': 'm0', 'base_url': 'https://old'},
        }))
        (home / 'profile.yaml').write_text('{}')
        (home / 'SOUL.md').write_text('Helpful')
        (home / 'cron').mkdir()
        return home

    def _yaml_load(self, path):
        if not path.exists():
            return {}
        content = b._trusted_read_text(path, allow_missing=False)
        try:
            return json.loads(content or '{}')
        except ValueError:
            raise b.BridgeError(f'Cannot read {path.name}: invalid profile config') from None

    def _hermes(self, code, payload=None, **kwargs):
        # Read-only config parsing only; any profile/model/credential write is forbidden.
        if isinstance(payload, dict) and set(payload) == {'content'}:
            return json.loads(payload['content'] or '{}')
        raise AssertionError('Unexpected Hermes subprocess boundary')

    def policy(self, **kwargs):
        b.BASE.mkdir(parents=True, exist_ok=True)
        data = dict(
            allowed_bots=['alpha'],
            allowed_tiers=['read', 'operate', 'admin'],
            allowed_models=['new/*', 'old/*'],
        )
        data.update(kwargs)
        (b.BASE / 'policy.json').write_text(json.dumps(data))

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

    def write_jobs(self, home, jobs):
        (home / 'cron' / 'jobs.json').write_text(json.dumps({'jobs': jobs}))

    def write_executions(self, home, rows):
        self._write_db(home / 'cron' / 'executions.db', EXECUTIONS_SCHEMA,
                       [('executions', row) for row in rows])

    def write_deliveries(self, home, rows):
        self._write_db(home / 'cron' / 'deliveries.db', DELIVERIES_SCHEMA,
                       [('deliveries', row) for row in rows])

    def write_state(self, home, sessions=(), smu=(), include_smu=True):
        rows = [('sessions', row) for row in sessions]
        schema = SESSIONS_SCHEMA
        if include_smu:
            schema += '\n' + SMU_SCHEMA
            rows += [('session_model_usage', row) for row in smu]
        self._write_db(home / 'state.db', schema, rows)

    def write_cron_audit(self, home, lines):
        payload = '\n'.join(
            line if isinstance(line, str) else json.dumps(line) for line in lines
        )
        (home / 'cron' / 'usage_audit.jsonl').write_text(
            payload + ('\n' if payload else '')
        )

    def write_config(self, home, **sections):
        path = home / 'config.yaml'
        if path.exists() and not path.is_symlink():
            config = json.loads(path.read_text())
        else:
            config = {
                'model': {'provider': 'old', 'default': 'm0',
                          'base_url': 'https://old'},
            }
        config.update(sections)
        path.write_text(json.dumps(config))
        return config

    def receipt(self, **kwargs):
        row = dict(
            ts=datetime.now(timezone.utc).isoformat(), actor='uid:1001', bot='alpha',
            action='test', tier='read', revision='', before_hash='', after_hash='',
            outcome='success', error='',
        )
        row.update(kwargs)
        return row

    def write_audit(self, rows):
        b.BASE.mkdir(parents=True, exist_ok=True)
        lines = [row if isinstance(row, str) else json.dumps(row) for row in rows]
        (b.BASE / 'audit.jsonl').write_text(
            '\n'.join(lines) + ('\n' if lines else '')
        )

    def session(self, now, **kwargs):
        row = dict(
            id='sess-high',
            started_at=(now - timedelta(hours=1)).timestamp(),
            ended_at=(now - timedelta(minutes=30)).timestamp(),
            model='model-a', source='cli', parent_session_id=None, message_count=3,
            input_tokens=100000, output_tokens=50000, total_tokens=150000,
            cache_read_tokens=900000, cache_write_tokens=1, reasoning_tokens=1,
            prompt='RAW_SESSION_PROMPT_SENTINEL token=SESSION_PROMPT_SECRET',
            result='sk-session-result-secret',
            error='Bearer SESSION_ERROR_SECRET',
            secret='SESSION_EXTRA_SECRET',
        )
        row.update(kwargs)
        return row

    def smu(self, now, **kwargs):
        row = dict(
            session_id='sess-high', model='model-a',
            task='task token=SESSION_TASK_SECRET', api_call_count=2,
            input_tokens=10, output_tokens=5,
            cache_read_tokens=1, cache_write_tokens=1, reasoning_tokens=1,
            first_seen=(now - timedelta(hours=1)).timestamp(),
            last_seen=(now - timedelta(minutes=40)).timestamp(),
            transcript='RAW_SMU_TRANSCRIPT_SECRET',
        )
        row.update(kwargs)
        return row

    def cron_row(self, now, **kwargs):
        row = dict(
            fire_id='fire-high', ts=(now - timedelta(minutes=40)).isoformat(),
            job_id='job-x', model='model-a',
            prompt_tokens=70000, completion_tokens=60000, total_tokens=130000,
            cache_read_tokens=800000, cache_write_tokens=2, reasoning_tokens=1,
            duration_ms=100,
            error='Bearer CRON_ERROR_SECRET token=CRON_TOKEN_SECRET',
            deliver_target='https://user:CRON_DEST_PASS@dest.example.test/path?token=CRON_QUERY_SECRET',
            prompt='RAW_CRON_PROMPT_SENTINEL',
            response='sk-cron-response-secret',
        )
        row.update(kwargs)
        return row

    def seed_full(self):
        now = datetime.now(timezone.utc)
        (self.alpha / 'SOUL.md').write_text('SOUL_SECRET_SENTINEL Helpful')
        self.write_jobs(self.alpha, [
            dict(
                id='stale-1', name='Stale enabled', enabled=True, state='scheduled',
                next_run_at=(now - timedelta(hours=2)).isoformat(),
                last_run_at=(now - timedelta(hours=3)).isoformat(),
                schedule_display='every 1h',
            ),
            dict(
                id='paused-1', name='Paused job password=PASSWORD_NAME_SECRET',
                enabled=False, state='paused',
                next_run_at=(now - timedelta(hours=2)).isoformat(),
                last_run_at=(now - timedelta(hours=3)).isoformat(),
                deliver='telegram:JOB_DEST_SECRET?token=JOB_DEST_TOKEN_SECRET',
            ),
            dict(
                id='delivery-1', name='Missing receipt job', enabled=True,
                state='scheduled',
                next_run_at=(now + timedelta(hours=1)).isoformat(),
                last_run_at=(now - timedelta(minutes=5)).isoformat(),
                last_delivery_error='Bearer LAST_DELIVERY_SECRET',
                last_delivery_unverified=True,
                prompt='RAW_JOB_PROMPT_SECRET',
            ),
        ])
        self.write_executions(self.alpha, [
            dict(id='exec-stale', job_id='stale-1', status='completed',
                 claimed_at=(now - timedelta(hours=3)).isoformat(),
                 finished_at=(now - timedelta(hours=3) + timedelta(seconds=2)).isoformat(),
                 error=''),
            dict(id='exec-deliv', job_id='delivery-1', status='completed',
                 claimed_at=(now - timedelta(minutes=5)).isoformat(),
                 finished_at=(now - timedelta(minutes=5) + timedelta(seconds=2)).isoformat(),
                 error=''),
        ])
        self.write_deliveries(self.alpha, [
            dict(execution_id='exec-stale', status='delivered', terminal_status='delivered',
                 error=''),
        ])
        self.write_config(
            self.alpha,
            mcp_servers={
                'broad-http': {
                    'url': ('https://synthetic-user:CONNECTOR_URL_PASS@api.example.test:8443/'
                            'mcp/path?token=CONNECTOR_QUERY_SECRET#frag'),
                    'headers': {'Authorization': 'Bearer CONNECTOR_HEADER_SECRET'},
                    'env': {'API_KEY': 'CONNECTOR_ENV_SECRET'},
                    'enabled': True,
                    'api_key': 'CONNECTOR_CONFIG_SECRET',
                },
                'over-scoped': {
                    'command': '/bin/scoped',
                    'args': ['--token', 'CONNECTOR_ARG_SECRET'],
                    'env': {'API_KEY': 'CONNECTOR_ENV_SECRET'},
                    'enabled': True,
                    'tools': {'include': ['tool_a', 'tool_b', 'tool_c']},
                },
            },
        )
        self.write_state(
            self.alpha,
            sessions=[
                self.session(now),
                self.session(
                    now, id='sess-low', input_tokens=4000, output_tokens=1000,
                    total_tokens=5000, cache_read_tokens=999999,
                    prompt='RAW_SESSION_LOW_PROMPT',
                ),
            ],
            smu=[self.smu(now)],
        )
        self.write_cron_audit(self.alpha, [self.cron_row(now)])
        self.write_audit([
            self.receipt(action='review_stale_job', error='Bearer AUDIT_ERROR_SECRET'),
            self.receipt(action='review_paused_job'),
            self.receipt(action='review_delivery_receipt', error='token=DELIVERY_AUDIT_SECRET'),
            self.receipt(action='mcp_connector_review'),
            self.receipt(action='review_run_tokens'),
            self.receipt(bot='beta', action='review_stale_job',
                         error='Bearer BETA_AUDIT_SECRET'),
        ])

    def snapshot_tree(self, root):
        snapshot = {}
        for path in sorted(root.rglob('*')):
            rel = path.relative_to(root).as_posix()
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode):
                snapshot[rel] = ('symlink', os.readlink(path))
            elif stat.S_ISDIR(info.st_mode):
                snapshot[rel] = ('dir', stat.S_IMODE(info.st_mode))
            elif stat.S_ISREG(info.st_mode):
                snapshot[rel] = ('file', stat.S_IMODE(info.st_mode), path.read_bytes())
            else:
                snapshot[rel] = ('other', info.st_mode)
        return snapshot

    def assert_consistent_counts(self, report):
        findings = report['findings']
        summary = report['summary']
        self.assertEqual(summary['total_findings'], report['total_findings'])
        self.assertEqual(summary['returned_findings'], len(findings))
        self.assertEqual(report['returned_findings'], len(findings))
        self.assertEqual(summary['truncated'], report['truncated'])
        self.assertEqual(report['truncated'], report['findings_truncated'])
        self.assertEqual(summary['by_category'],
                         {cat: sum(f['category'] == cat for f in findings)
                          for cat in fa.CATEGORIES})
        self.assertEqual(summary['by_severity'],
                         {sev: sum(f['severity'] == sev for f in findings)
                          for sev in fa.SEVERITIES})
        self.assertEqual(summary['by_confidence'],
                         {conf: sum(f['confidence'] == conf for f in findings)
                          for conf in fa.CONFIDENCES})
        self.assertEqual(len(report['recommendations']), len(findings))
        for finding, rec in zip(findings, report['recommendations']):
            self.assertEqual(rec['finding_id'], finding['finding_id'])
            self.assertEqual(rec['bot'], finding['bot'])
            self.assertEqual(rec['category'], finding['category'])
            self.assertEqual(rec['text'], finding['recommendation']['text'])
            self.assertEqual(rec['action'], finding['recommendation']['action'])
            self.assertEqual(rec['sources'], finding['sources'])
            self.assertEqual(rec['linked_receipts'], finding['linked_receipts'])
            self.assertEqual(rec['confidence'], finding['confidence'])
            self.assertIs(rec['auto_applied'], False)
            self.assertIs(rec['requires_approval'], True)
        for bot in report['bots']:
            counts = {cat: 0 for cat in fa.CATEGORIES}
            for finding in bot['findings']:
                counts[finding['category']] += 1
            self.assertEqual(bot['counts'], counts)
            self.assertEqual(bot['returned_findings'], len(bot['findings']))
            self.assertIs(bot['truncated'],
                          bot['returned_findings'] < bot['total_findings'])

    def assert_finding_shape(self, finding):
        self.assertEqual(len(finding['finding_id']), 16)
        self.assertTrue(all(ch in '0123456789abcdef' for ch in finding['finding_id']))
        self.assertIn(finding['category'], fa.CATEGORIES)
        self.assertIn(finding['severity'], fa.SEVERITIES)
        self.assertIn(finding['confidence'], fa.CONFIDENCES)
        self.assertIsInstance(finding['evidence'], dict)
        self.assertIsInstance(finding['sources'], list)
        self.assertTrue(finding['sources'])
        for source in finding['sources']:
            self.assertIsInstance(source, dict)
            self.assertIn('name', source)
            self.assertIn('kind', source)
            self.assertEqual(source['bot'], finding['bot'])
        self.assertIsInstance(finding['linked_receipts'], list)
        self.assertLessEqual(len(finding['linked_receipts']), 10)
        rec = finding['recommendation']
        self.assertIsInstance(rec['text'], str)
        self.assertTrue(rec['text'].strip())
        self.assertTrue(rec['action'])
        self.assertIs(rec['auto_applied'], False)
        self.assertIs(rec['requires_approval'], True)
        self.assertLessEqual(len(finding['title']), 160)
        self.assertLessEqual(len(finding['summary']), 300)

    # ------------------------------------------------------------------
    # 1. Full report categories, findings, summaries and privacy
    # ------------------------------------------------------------------
    def test_full_report_has_all_five_categories_and_consistent_summary(self):
        self.seed_full()
        report = fa.generate_fleet_audit_report(
            'alpha', max_connector_tools=2, high_token_threshold=100000)
        self.assertEqual(report['report_version'], '1.0')
        self.assertEqual(report['mode'], 'bot')
        self.assertEqual(report['scope']['bots'], ['alpha'])
        self.assertEqual(report['scope']['max_connector_tools'], 2)
        self.assertEqual([bot['bot'] for bot in report['bots']], ['alpha'])
        self.assertIs(report['read_only'], True)
        self.assertIs(report['summary']['read_only'], True)
        for flag in ('applied', 'fixes_applied', 'recommendations_applied'):
            self.assertIs(report[flag], False)
        for flag in ('fixes_applied', 'recommendations_applied'):
            self.assertIs(report['summary'][flag], False)
        self.assertIs(report['policy_enforced'], True)
        self.assertIn('high', report['confidence_policy'])
        self.assertTrue(report['notes'])
        self.assertEqual(report['observed_at'], report['generated_at'])
        datetime.fromisoformat(report['generated_at'])
        self.assertIsInstance(report['sources'], list)
        self.assertTrue(all(source.get('read_only') is True for source in report['sources']))

        findings = report['findings']
        categories = {finding['category'] for finding in findings}
        self.assertEqual(categories, set(fa.CATEGORIES))
        for finding in findings:
            self.assert_finding_shape(finding)
        self.assert_consistent_counts(report)
        self.assertIs(report['summary']['truncated'], False)
        self.assertGreaterEqual(report['summary']['by_category']['broad_connector_scope'], 2)
        self.assertEqual(report['summary']['by_category']['high_token_run'], 2)

        stale = next(f for f in findings if f['category'] == 'stale_job')
        self.assertEqual(stale['evidence']['job_id'], 'stale-1')
        self.assertEqual(stale['severity'], 'warning')
        self.assertEqual(stale['confidence'], 'high')
        self.assertIn('missed', stale['evidence']['reasons'])
        self.assertIn('overdue_next_run', stale['evidence']['reasons'])
        self.assertIn('last_run_older_than_threshold', stale['evidence']['reasons'])
        self.assertTrue(any(s['name'] == 'cron/jobs.json' for s in stale['sources']))
        self.assertTrue(any(s.get('execution_id') == 'exec-stale' for s in stale['sources']))
        self.assertTrue(stale['linked_receipts'])

        paused = next(f for f in findings if f['category'] == 'paused_job')
        self.assertEqual(paused['evidence']['job_id'], 'paused-1')
        self.assertIs(paused['evidence']['enabled'], False)
        self.assertEqual(paused['evidence']['state'], 'paused')
        self.assertEqual(paused['severity'], 'info')
        self.assertEqual(paused['confidence'], 'high')
        self.assertFalse(any(
            f['category'] == 'stale_job' and f['evidence'].get('job_id') == 'paused-1'
            for f in findings))

        missing = next(f for f in findings if f['category'] == 'missing_delivery_receipt')
        self.assertEqual(missing['evidence']['job_id'], 'delivery-1')
        self.assertEqual(missing['evidence']['execution_id'], 'exec-deliv')
        self.assertEqual(missing['evidence']['delivery_status'], 'unverified')
        self.assertEqual(missing['severity'], 'warning')
        self.assertEqual(missing['confidence'], 'high')
        self.assertTrue(any(s['name'] == 'cron/executions.db' for s in missing['sources']))
        self.assertTrue(any(s['name'] == 'cron/deliveries.db' for s in missing['sources']))
        self.assertIn('[REDACTED]', missing['evidence']['last_delivery_error'])
        self.assertTrue(missing['linked_receipts'])

        connector_findings = {
            f['evidence']['server_name']: f for f in findings
            if f['category'] == 'broad_connector_scope'
        }
        broad = connector_findings['broad-http']
        self.assertEqual(broad['confidence'], 'high')
        self.assertEqual(broad['severity'], 'high')
        self.assertIn('empty_include', broad['evidence']['reasons'])
        self.assertIn('exposure_unrestricted_or_unverified', broad['evidence']['reasons'])
        self.assertFalse(broad['evidence']['restricted'])
        scoped = connector_findings['over-scoped']
        self.assertEqual(scoped['confidence'], 'medium')
        self.assertEqual(scoped['severity'], 'warning')
        self.assertEqual(scoped['evidence']['enumerated_tool_count'], 3)
        self.assertIn('enumerated_tools_over_threshold', scoped['evidence']['reasons'])
        self.assertTrue(broad['linked_receipts'])
        self.assertTrue(scoped['linked_receipts'])

        token_findings = [f for f in findings if f['category'] == 'high_token_run']
        by_source = {f['evidence']['source']: f for f in token_findings}
        self.assertIn('cron_usage_audit', by_source)
        self.assertIn('session_store', by_source)
        cron_high = by_source['cron_usage_audit']
        self.assertEqual(cron_high['evidence']['total_tokens'], 130000)
        self.assertEqual(cron_high['evidence']['threshold'], 100000)
        self.assertEqual(cron_high['confidence'], 'high')
        self.assertEqual(cron_high['severity'], 'warning')
        session_high = by_source['session_store']
        self.assertEqual(session_high['evidence']['total_tokens'], 150000)
        self.assertIn('cache_separate', session_high['evidence'])
        self.assertIn('not added', session_high['evidence']['cache_note'])
        self.assertEqual(len(session_high['evidence']['evidence_digest']), 64)
        self.assertTrue(cron_high['linked_receipts'])
        self.assertTrue(session_high['linked_receipts'])
        for finding in findings:
            for receipt in finding['linked_receipts']:
                self.assertEqual(receipt['bot'], 'alpha')
                self.assertLessEqual(
                    set(receipt),
                    {'ts', 'actor', 'bot', 'action', 'tier', 'revision',
                     'before_hash', 'after_hash', 'outcome', 'error'})

        names = {source['name'] for source in report['sources']}
        self.assertIn('audit.jsonl', names)
        self.assertIn('cron/jobs.json', names)
        self.assertIn('config.yaml:mcp_servers', names)
        self.assertIn('cron/usage_audit.jsonl', names)
        self.assertIn('state.db:sessions', names)

        blob = json.dumps(report)
        for sentinel in SECRET_SENTINELS:
            self.assertNotIn(sentinel, blob, sentinel)

    # ------------------------------------------------------------------
    # 2. Read-only, determinism, truncation and validation
    # ------------------------------------------------------------------
    def test_read_only_zero_side_effects_and_no_base_creation(self):
        # BASE absent: report must not create it or any audit/database/lock.
        report = b.generate_fleet_audit_report('alpha')
        self.assertIs(report['read_only'], True)
        self.assertIs(report['policy_active'], False)
        self.assertEqual(report['findings'], [])
        self.assertFalse(b.BASE.exists())
        self.assertFalse(any(p.name in ('.bridge.lock', 'audit.jsonl', 'operations.db')
                             for p in self.root.rglob('*')))

        self.seed_full()
        before = self.snapshot_tree(self.root)
        audit_before = (b.BASE / 'audit.jsonl').read_bytes()
        with (
            mock.patch.object(w, 'record_audit', side_effect=AssertionError('audit write')),
            mock.patch.object(b, '_provision_key', side_effect=AssertionError('provision')),
            mock.patch.object(b, '_api', side_effect=AssertionError('network')),
            mock.patch.object(b, '_atomic_write_text', side_effect=AssertionError('write')),
            mock.patch.object(w, 'snapshot', side_effect=AssertionError('snapshot')),
        ):
            first = b.generate_fleet_audit_report('alpha', max_connector_tools=2)
            second = b.generate_fleet_audit_report('alpha', max_connector_tools=2)
        self.assertEqual(before, self.snapshot_tree(self.root))
        self.assertEqual((b.BASE / 'audit.jsonl').read_bytes(), audit_before)
        def stable_view(report):
            rows = []
            for finding in report['findings']:
                item = json.loads(json.dumps(finding))
                item['evidence'].pop('last_run_age_seconds', None)
                rows.append(item)
            return rows
        self.assertEqual(stable_view(first), stable_view(second))
        self.assertEqual(first['recommendations'], second['recommendations'])
        self.assertEqual(first['summary'], second['summary'])
        self.assertEqual([f['finding_id'] for f in first['findings']],
                         [f['finding_id'] for f in second['findings']])
        self.assertEqual(first['findings'],
                         sorted(first['findings'],
                                key=lambda f: (f['bot'], f['category'], f['finding_id'])))

    def test_max_findings_truncation_accounting(self):
        self.seed_full()
        full = fa.generate_fleet_audit_report(
            'alpha', max_connector_tools=2, max_findings=1000)
        total = full['total_findings']
        self.assertGreater(total, 2)
        self.assertIs(full['truncated'], False)
        self.assertEqual(full['returned_findings'], total)
        truncated = fa.generate_fleet_audit_report(
            'alpha', max_connector_tools=2, max_findings=2)
        self.assertIs(truncated['findings_truncated'], True)
        self.assertIs(truncated['truncated'], True)
        self.assertEqual(truncated['total_findings'], total)
        self.assertEqual(truncated['returned_findings'], 2)
        self.assertEqual(len(truncated['findings']), 2)
        self.assertEqual(len(truncated['recommendations']), 2)
        self.assertEqual(truncated['findings'], full['findings'][:2])
        self.assertIs(truncated['summary']['truncated'], True)
        self.assertEqual(truncated['summary']['total_findings'], total)
        self.assertEqual(truncated['summary']['returned_findings'], 2)
        self.assert_consistent_counts(truncated)
        bot = truncated['bots'][0]
        self.assertEqual(bot['total_findings'], total)
        self.assertEqual(bot['returned_findings'], 2)
        self.assertIs(bot['truncated'], True)
        one = fa.generate_fleet_audit_report(
            'alpha', max_connector_tools=2, max_findings=1)
        self.assertEqual(one['returned_findings'], 1)
        self.assertIs(one['truncated'], True)
        self.assertEqual(one['findings'], full['findings'][:1])

    def test_input_validation_bot_names_and_bounds(self):
        for value in (None, True, 5, 1.2, ['alpha'], {'bot': 'alpha'}):
            with self.subTest(bot=value), self.assertRaisesRegex(
                    b.BridgeError, 'bot must be a string'):
                fa.generate_fleet_audit_report(value)
        for value in ('Bad Bot', 'a/b', '../alpha', 'x' * 65, 'bad!', 'a b',
                      '   ', '\t', '\n'):
            with self.subTest(bot=value), self.assertRaisesRegex(
                    b.BridgeError, 'Invalid bot name'):
                fa.generate_fleet_audit_report(value)
        with self.assertRaisesRegex(b.BridgeError, 'default profile is not a bot'):
            fa.generate_fleet_audit_report('default')
        with self.assertRaisesRegex(b.BridgeError, 'Hermes profile not found'):
            fa.generate_fleet_audit_report('ghost')
        self.assertFalse(b.BASE.exists())

        invalid = {
            'days': [0, -1, 91, True, False, 1.0, '7', None],
            'stale_after_seconds': [0, -5, 604801, True, 1.0, '3600', None],
            'high_token_threshold': [0, -1, 1000000001, True, 1.0, '100', None],
            'max_connector_tools': [0, -1, 1001, True, 1.0, '25', None],
            'max_findings': [0, -1, 1001, True, 1.0, '200', None],
        }
        for field, values in invalid.items():
            for value in values:
                with self.subTest(field=field, value=value), self.assertRaisesRegex(
                        b.BridgeError, field):
                    fa.generate_fleet_audit_report('alpha', **{field: value})
        self.assertFalse(b.BASE.exists())

        low = fa.generate_fleet_audit_report(
            'alpha', days=1, stale_after_seconds=1, high_token_threshold=1,
            max_connector_tools=1, max_findings=1)
        self.assertEqual(low['scope']['days'], 1)
        self.assertFalse(b.BASE.exists())
        high = fa.generate_fleet_audit_report(
            'alpha', days=90, stale_after_seconds=604800,
            high_token_threshold=1000000000, max_connector_tools=1000,
            max_findings=1000)
        self.assertEqual(high['scope']['days'], 90)
        self.assertFalse(b.BASE.exists())

    # ------------------------------------------------------------------
    # 3. Policy modes, tiers, denied bots and fail-closed policy
    # ------------------------------------------------------------------
    def test_policy_modes_sorted_visibility_denials_and_no_oracle(self):
        now = datetime.now(timezone.utc)
        self.profile('hidden')
        self.write_jobs(self.beta, [dict(
            id='beta-stale-1', name='Beta secret token=BETA_JOB_SECRET',
            enabled=True, state='scheduled',
            next_run_at=(now - timedelta(hours=2)).isoformat())])
        self.write_jobs(b.PROFILES / 'hidden', [dict(
            id='hidden-stale-1', name='Hidden stale', enabled=True,
            state='scheduled',
            next_run_at=(now - timedelta(hours=2)).isoformat())])
        self.policy(allowed_bots=['beta', 'alpha', 'hidden'],
                    allowed_tiers={'alpha': ['read'], 'beta': ['read'],
                                   'hidden': ['operate']})

        bot_report = b.generate_fleet_audit_report('alpha')
        self.assertEqual(bot_report['mode'], 'bot')
        self.assertEqual(bot_report['scope']['bots'], ['alpha'])
        self.assertEqual([bot['bot'] for bot in bot_report['bots']], ['alpha'])
        self.assertTrue(all(f['bot'] == 'alpha' for f in bot_report['findings']))
        self.assertIs(bot_report['policy_active'], True)

        fleet = b.generate_fleet_audit_report()
        self.assertEqual(fleet['mode'], 'fleet')
        self.assertEqual([bot['bot'] for bot in fleet['bots']], ['alpha', 'beta'])
        self.assertEqual(fleet['scope']['bots'], ['alpha', 'beta'])
        self.assertEqual([f['bot'] for f in fleet['findings']],
                         sorted(f['bot'] for f in fleet['findings']))
        self.assertTrue(all(f['bot'] in ('alpha', 'beta') for f in fleet['findings']))
        self.assertNotIn('hidden', json.dumps(fleet))
        beta_stale = next(f for f in fleet['findings'] if f['bot'] == 'beta')
        self.assertEqual(beta_stale['category'], 'stale_job')
        self.assertNotIn('BETA_JOB_SECRET', json.dumps(fleet))

        # Per-bot operate-only hides beta from fleet and denies beta read.
        self.policy(allowed_bots=['alpha', 'beta'],
                    allowed_tiers={'alpha': ['read'], 'beta': ['operate']})
        fleet_operate = fa.generate_fleet_audit_report()
        self.assertEqual(fleet_operate['scope']['bots'], ['alpha'])
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: read'):
            fa.generate_fleet_audit_report('beta')

        # Denied bot gets the same explicit error whether or not it exists.
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        before = self.snapshot_tree(self.root)
        for denied in ('beta', 'ghost'):
            with self.assertRaises(b.BridgeError) as caught:
                fa.generate_fleet_audit_report(denied)
            message = str(caught.exception)
            self.assertIn('Policy denies access to this bot', message)
            self.assertNotIn('not found', message)
            self.assertNotIn('BETA_JOB_SECRET', message)
            for key in ('findings', 'bots', 'summary'):
                self.assertNotIn(key, message)
        self.assertEqual(before, self.snapshot_tree(self.root))

        # Global read-tier denial is clear and leaks no data.
        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'])
        before = self.snapshot_tree(self.root)
        for call in (lambda: fa.generate_fleet_audit_report('alpha'),
                     lambda: fa.generate_fleet_audit_report()):
            with self.assertRaisesRegex(b.BridgeError,
                                        'Policy denies the requested tier: read') as caught:
                call()
            self.assertNotIn('alpha', str(caught.exception).replace(
                'Policy denies the requested tier: read', ''))
        self.assertEqual(before, self.snapshot_tree(self.root))

        # Policy-allowed read-only tier works for bot and fleet modes.
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        self.assertEqual(fa.generate_fleet_audit_report('alpha')['mode'], 'bot')
        self.assertEqual(fa.generate_fleet_audit_report()['scope']['bots'], ['alpha'])

        # Invalid policy fails closed with no data and no writes.
        (b.BASE / 'policy.json').write_text('{"allowed_bots": "not-a-list"}')
        before = self.snapshot_tree(self.root)
        for call in (lambda: fa.generate_fleet_audit_report('alpha'),
                     lambda: fa.generate_fleet_audit_report()):
            with self.assertRaisesRegex(b.BridgeError, 'Invalid policy file; access denied'):
                call()
        self.assertEqual(before, self.snapshot_tree(self.root))

    # ------------------------------------------------------------------
    # 4. Job semantics and clean profile
    # ------------------------------------------------------------------
    def test_job_semantics_paused_stale_and_missing_receipt_edges(self):
        now = datetime.now(timezone.utc)
        self.write_jobs(self.alpha, [
            dict(id='paused-disabled', name='Paused disabled', enabled=False,
                 state='paused',
                 next_run_at=(now - timedelta(hours=5)).isoformat(),
                 last_run_at=(now - timedelta(days=2)).isoformat()),
            dict(id='paused-state', name='Paused explicit state', enabled=True,
                 state='paused',
                 next_run_at=(now - timedelta(hours=5)).isoformat(),
                 last_run_at=(now - timedelta(days=2)).isoformat()),
            dict(id='stale-overdue', name='Stale overdue enabled', enabled=True,
                 state='scheduled',
                 next_run_at=(now - timedelta(hours=2)).isoformat()),
            dict(id='fresh-never-run', name='Fresh never run', enabled=True,
                 state='scheduled',
                 next_run_at=(now + timedelta(hours=2)).isoformat()),
        ])
        fl = fa.generate_fleet_audit_report('alpha')
        findings = fl['findings']
        self.assertEqual({f['category'] for f in findings},
                         {'paused_job', 'stale_job'})
        paused_ids = {f['evidence']['job_id'] for f in findings
                      if f['category'] == 'paused_job'}
        self.assertEqual(paused_ids, {'paused-disabled', 'paused-state'})
        stale_ids = {f['evidence']['job_id'] for f in findings
                     if f['category'] == 'stale_job'}
        self.assertEqual(stale_ids, {'stale-overdue'})
        self.assertFalse(any(f['category'] == 'missing_delivery_receipt'
                             for f in findings))
        for finding in findings:
            self.assert_finding_shape(finding)
        self.assert_consistent_counts(fl)

        # Old last_run_at only: medium confidence stale finding, delivered receipt.
        self.write_jobs(self.alpha, [
            dict(id='stale-old', name='Old last run', enabled=True,
                 state='scheduled',
                 next_run_at=(now + timedelta(hours=2)).isoformat(),
                 last_run_at=(now - timedelta(hours=4)).isoformat()),
        ])
        self.write_executions(self.alpha, [
            dict(id='exec-old', job_id='stale-old', status='completed',
                 claimed_at=(now - timedelta(hours=4)).isoformat(),
                 finished_at=(now - timedelta(hours=4) + timedelta(seconds=1)).isoformat(),
                 error=''),
        ])
        self.write_deliveries(self.alpha, [
            dict(execution_id='exec-old', status='delivered',
                 terminal_status='delivered', error=''),
        ])
        medium_report = fa.generate_fleet_audit_report('alpha')
        self.assertEqual(len(medium_report['findings']), 1)
        finding = medium_report['findings'][0]
        self.assertEqual(finding['category'], 'stale_job')
        self.assertEqual(finding['confidence'], 'medium')
        self.assertEqual(finding['evidence']['reasons'], ['last_run_older_than_threshold'])

        # Clean profile produces zero findings and an ok status.
        clean = self.profile('clean')
        self.assertEqual(b.list_bot_jobs('clean')['jobs'], [])
        clean_report = fa.generate_fleet_audit_report('beta')
        self.assertEqual(clean_report['findings'], [])
        self.assertEqual(clean_report['recommendations'], [])
        self.assertEqual(clean_report['bots'][0]['status'], 'ok')
        self.assertEqual(clean_report['bots'][0]['source_errors'], [])
        self.assertEqual(clean_report['bots'][0]['warnings'], [])
        self.assertEqual(clean_report['summary']['total_findings'], 0)
        self.assertEqual(clean_report['summary']['returned_findings'], 0)
        self.assertEqual(clean_report['summary']['by_category'],
                         {cat: 0 for cat in fa.CATEGORIES})
        self.assertEqual(clean_report['summary']['by_severity'],
                         {sev: 0 for sev in fa.SEVERITIES})
        self.assertEqual(clean_report['summary']['by_confidence'],
                         {conf: 0 for conf in fa.CONFIDENCES})
        self.assertFalse(b.BASE.exists())
        self.assertTrue(clean.is_dir())

    # ------------------------------------------------------------------
    # 5. Connector scope semantics
    # ------------------------------------------------------------------
    def test_connector_wildcard_exposure_and_threshold_semantics(self):
        self.write_config(
            self.alpha,
            mcp_servers={
                'unrestricted': {'command': '/bin/u', 'enabled': True},
                'star': {'command': '/bin/s', 'enabled': True,
                         'tools': {'include': ['*']}},
                'wild': {'command': '/bin/w', 'enabled': True,
                         'tools': {'include': ['read_*']}},
                'many': {'command': '/bin/m', 'enabled': True,
                         'tools': {'include': ['t1', 't2', 't3']}},
                'excluded-clean': {'command': '/bin/e', 'enabled': True,
                                   'tools': {'include': ['t1', 't2', 't3'],
                                             'exclude': ['t3']}},
                'clean': {'command': '/bin/c', 'enabled': True,
                          'tools': {'include': ['t1', 't2']}},
                'off': {'command': '/bin/o', 'enabled': False},
            },
        )
        report = fa.generate_fleet_audit_report('alpha', max_connector_tools=2)
        findings = {
            f['evidence']['server_name']: f for f in report['findings']
        }
        self.assertEqual(set(findings), {'unrestricted', 'star', 'wild', 'many'})
        for finding in findings.values():
            self.assertEqual(finding['category'], 'broad_connector_scope')
            self.assert_finding_shape(finding)
        self.assertEqual(findings['unrestricted']['confidence'], 'high')
        self.assertEqual(findings['unrestricted']['severity'], 'high')
        self.assertIn('empty_include', findings['unrestricted']['evidence']['reasons'])
        self.assertIn('not_restricted', findings['unrestricted']['evidence']['reasons'])
        self.assertEqual(findings['star']['confidence'], 'high')
        self.assertEqual(findings['star']['severity'], 'high')
        self.assertIn('universal_include', findings['star']['evidence']['reasons'])
        self.assertIn('wildcard_include', findings['star']['evidence']['reasons'])
        self.assertEqual(findings['wild']['confidence'], 'medium')
        self.assertEqual(findings['wild']['severity'], 'warning')
        self.assertEqual(findings['wild']['evidence']['reasons'],
                         ['wildcard_include', 'tool_surface_unverified'])
        self.assertTrue(findings['wild']['evidence']['restricted'])
        self.assertEqual(findings['wild']['evidence']['exposure'], 'scoped')
        self.assertEqual(findings['many']['confidence'], 'medium')
        self.assertEqual(findings['many']['severity'], 'warning')
        self.assertEqual(findings['many']['evidence']['reasons'],
                         ['enumerated_tools_over_threshold'])
        self.assertEqual(findings['many']['evidence']['enumerated_tools'],
                         ['t1', 't2', 't3'])
        self.assert_consistent_counts(report)

    # ------------------------------------------------------------------
    # 6. High-token measured-only and malformed/large token values
    # ------------------------------------------------------------------
    def test_high_token_requires_measured_counter_and_bounds_values(self):
        attr = {'by_run': {
            'run-eq': {'run_id': 'run-eq', 'source': 'cron_usage_audit',
                       'usage': {'total_tokens': {'status': 'measured', 'value': 1000}}},
            'run-over': {'run_id': 'run-over', 'source': 'cron_usage_audit',
                         'usage': {'total_tokens': {'status': 'measured', 'value': 1001}},
                         'cache': {'cache_read_tokens': {'status': 'measured', 'value': 9999999}}},
            'run-under': {'run_id': 'run-under', 'source': 'cron_usage_audit',
                          'usage': {'total_tokens': {'status': 'measured', 'value': 999}},
                          'cache': {'cache_read_tokens': {'status': 'measured', 'value': 9999999}}},
            'run-estimated': {'run_id': 'run-estimated', 'source': 'cron_usage_audit',
                              'usage': {'total_tokens': {'status': 'estimated', 'value': 99999}}},
            'run-unavailable': {'run_id': 'run-unavailable', 'source': 'cron_usage_audit',
                                'usage': {'total_tokens': {'status': 'unavailable', 'value': None}}},
            'run-bool-metric': {'run_id': 'run-bool-metric', 'source': 'cron_usage_audit',
                                'usage': {'total_tokens': True}},
            'run-float-metric': {'run_id': 'run-float-metric', 'source': 'cron_usage_audit',
                                 'usage': {'total_tokens': 1000.0}},
            'run-bool-value': {'run_id': 'run-bool-value', 'source': 'cron_usage_audit',
                               'usage': {'total_tokens': {'status': 'measured', 'value': True}}},
            'run-negative': {'run_id': 'run-negative', 'source': 'cron_usage_audit',
                             'usage': {'total_tokens': {'status': 'measured', 'value': -5}}},
        }}
        findings = fa._high_token_findings('alpha', attr, 1000, [])
        self.assertEqual({f['evidence']['run_id'] for f in findings},
                         {'run-eq', 'run-over'})
        for finding in findings:
            self.assert_finding_shape(finding)
            self.assertIs(type(finding['evidence']['total_tokens']), int)
            self.assertGreaterEqual(finding['evidence']['total_tokens'], 0)
            self.assertLessEqual(finding['evidence']['total_tokens'], 2 ** 63 - 1)
        over = next(f for f in findings if f['evidence']['run_id'] == 'run-over')
        self.assertEqual(over['evidence']['total_tokens'], 1001)
        self.assertIn('cache_separate', over['evidence'])

        now = datetime.now(timezone.utc)
        self.write_state(
            self.alpha,
            sessions=[
                self.session(now, id='sess-unavailable',
                             input_tokens=None, output_tokens=None, total_tokens=None,
                             cache_read_tokens=10 ** 12),
                self.session(now, id='sess-huge',
                             input_tokens=None, output_tokens=None,
                             total_tokens='999999999999999999999999'),
                self.session(now, id='sess-negative',
                             input_tokens=-1, output_tokens=-2, total_tokens=-3),
                self.session(now, id='sess-below-cache-high',
                             input_tokens=4000, output_tokens=1000, total_tokens=5000,
                             cache_read_tokens=10 ** 12),
            ],
            smu=[],
        )
        self.write_cron_audit(self.alpha, [
            self.cron_row(now, fire_id='cron-huge', prompt_tokens=10 ** 30,
                          completion_tokens=None, total_tokens=10 ** 30),
            self.cron_row(now, fire_id='cron-unavailable', prompt_tokens=None,
                          completion_tokens=None, total_tokens=None),
            '{"broken": "malformed token=CRON_MALFORMED_SECRET"',
            ['not', 'a', 'dict'],
        ])
        report = fa.generate_fleet_audit_report('alpha', high_token_threshold=100000)
        self.assertEqual(report['findings'], [])
        self.assertEqual(report['summary']['by_category']['high_token_run'], 0)
        self.assertNotIn('CRON_MALFORMED_SECRET', json.dumps(report))
        for source in report['bots'][0]['sources_checked']:
            if source.get('name') in ('cron/usage_audit.jsonl', 'state.db:sessions'):
                self.assertIs(source['available'], True)

    # ------------------------------------------------------------------
    # 7. Source failures, malformed values and redacted source errors
    # ------------------------------------------------------------------
    def test_corrupt_and_unreadable_jobs_continue_other_categories(self):
        self.seed_full()
        jobs_path = self.alpha / 'cron' / 'jobs.json'
        jobs_path.write_text('{broken token=JOBS_FILE_SECRET')
        report = fa.generate_fleet_audit_report('alpha', max_connector_tools=2)
        record = report['bots'][0]
        self.assertEqual(record['status'], 'partial')
        self.assertTrue(any(err['source'] == 'cron/jobs.json'
                            for err in record['source_errors']))
        self.assertNotIn('JOBS_FILE_SECRET', json.dumps(report))
        categories = {f['category'] for f in report['findings']}
        self.assertNotIn('stale_job', categories)
        self.assertNotIn('paused_job', categories)
        self.assertNotIn('missing_delivery_receipt', categories)
        self.assertIn('broad_connector_scope', categories)
        self.assertIn('high_token_run', categories)
        jobs_check = next(c for c in record['sources_checked']
                          if c['name'] == 'cron/jobs.json' and 'error' in c)
        self.assertIs(jobs_check['available'], False)
        self.assertNotIn('JOBS_FILE_SECRET', jobs_check['error'])

        # Unreadable jobs file fails safely too.
        jobs_path.write_text(json.dumps({'jobs': []}))
        jobs_path.chmod(0)
        self.addCleanup(lambda: jobs_path.exists() and jobs_path.chmod(0o600))
        unreadable = fa.generate_fleet_audit_report('alpha', max_connector_tools=2)
        record = unreadable['bots'][0]
        self.assertEqual(record['status'], 'partial')
        self.assertTrue(any(err['source'] == 'cron/jobs.json'
                            for err in record['source_errors']))
        self.assertTrue(any(f['category'] == 'high_token_run'
                            for f in unreadable['findings']))

    def test_symlink_sources_rejected_without_leaks(self):
        self.seed_full()
        external = self.root / 'external-secret.txt'
        external.write_text('EXTERNAL_FILE_SECRET token=EXTERNAL_TOKEN_SECRET')

        jobs_path = self.alpha / 'cron' / 'jobs.json'
        jobs_path.unlink()
        jobs_path.symlink_to(external)
        report = fa.generate_fleet_audit_report('alpha', max_connector_tools=2)
        record = report['bots'][0]
        self.assertEqual(record['status'], 'partial')
        error = next(err for err in record['source_errors']
                     if err['source'] == 'cron/jobs.json')
        self.assertIn('untrusted file', error['error'])
        self.assertNotIn('EXTERNAL_FILE_SECRET', json.dumps(report))
        self.assertNotIn('EXTERNAL_TOKEN_SECRET', json.dumps(report))
        self.assertIn('high_token_run', {f['category'] for f in report['findings']})

        # Ledger symlink is refused and jobs group reports a safe error.
        jobs_path.unlink()
        self.write_jobs(self.alpha, [dict(
            id='stale-1', name='Stale', enabled=True,
            next_run_at='2000-01-01T00:00:00Z')])
        exec_path = self.alpha / 'cron' / 'executions.db'
        exec_path.unlink()
        exec_path.symlink_to(external)
        report = fa.generate_fleet_audit_report('alpha', max_connector_tools=2)
        record = report['bots'][0]
        self.assertEqual(record['status'], 'partial')
        self.assertTrue(any(err['source'] == 'cron/jobs.json'
                            for err in record['source_errors']))
        self.assertNotIn('EXTERNAL_FILE_SECRET', json.dumps(report))
        self.assertIn('high_token_run', {f['category'] for f in report['findings']})

        # Config symlink is refused; jobs and usage still evaluate.
        exec_path.unlink()
        config_path = self.alpha / 'config.yaml'
        config_path.unlink()
        config_path.symlink_to(external)
        report = fa.generate_fleet_audit_report('alpha', max_connector_tools=2)
        record = report['bots'][0]
        self.assertEqual(record['status'], 'partial')
        self.assertTrue(any(err['source'] == 'config.yaml:mcp_servers'
                            for err in record['source_errors']))
        self.assertNotIn('EXTERNAL_FILE_SECRET', json.dumps(report))
        categories = {f['category'] for f in report['findings']}
        self.assertIn('high_token_run', categories)

        # State.db symlink is refused safely; other categories still report.
        config_path.unlink()
        self.write_config(self.alpha)
        state_path = self.alpha / 'state.db'
        state_path.unlink()
        state_path.symlink_to(external)
        report = fa.generate_fleet_audit_report('alpha', max_connector_tools=2)
        record = report['bots'][0]
        self.assertEqual(record['status'], 'partial')
        self.assertTrue(any(err['source'].startswith('state.db')
                            for err in record['source_errors']))
        self.assertNotIn('EXTERNAL_FILE_SECRET', json.dumps(report))
        categories = {f['category'] for f in report['findings']}
        self.assertIn('stale_job', categories)
        self.assertIn('high_token_run', categories)

    def test_malformed_config_audit_records_and_exception_redaction(self):
        self.seed_full()
        self.write_config(self.alpha, mcp_servers=['bad', 'token=CONFIG_BAD_SECRET'])
        report = fa.generate_fleet_audit_report('alpha', max_connector_tools=2)
        record = report['bots'][0]
        self.assertEqual(record['status'], 'partial')
        self.assertTrue(any(err['source'] == 'config.yaml:mcp_servers'
                            for err in record['source_errors']))
        self.assertNotIn('CONFIG_BAD_SECRET', json.dumps(report))
        self.assertIn('stale_job', {f['category'] for f in report['findings']})
        self.assertIn('high_token_run', {f['category'] for f in report['findings']})

        # Malformed audit lines are skipped; valid receipts still link.
        self.write_config(self.alpha, mcp_servers={})
        audit_path = b.BASE / 'audit.jsonl'
        audit_path.write_text(
            '{"broken": "token=AUDIT_MALFORMED_SECRET"\n'
            + json.dumps(self.receipt(action='review_stale_job')) + '\n')
        report = fa.generate_fleet_audit_report('alpha')
        self.assertNotIn('AUDIT_MALFORMED_SECRET', json.dumps(report))
        stale = next(f for f in report['findings'] if f['category'] == 'stale_job')
        self.assertTrue(stale['linked_receipts'])
        self.assertTrue(all(r['bot'] == 'alpha' for r in stale['linked_receipts']))

        # Unavailable audit source is reported safely and reporting continues.
        audit_path.unlink()
        external_audit = self.root / 'external-audit.txt'
        external_audit.write_text('AUDIT_SYMLINK_SECRET')
        audit_path.symlink_to(external_audit)
        report = fa.generate_fleet_audit_report('alpha')
        record = report['bots'][0]
        self.assertTrue(any(err['source'] == 'audit.jsonl'
                            for err in record['source_errors']))
        self.assertIn('stale_job', {f['category'] for f in report['findings']})
        self.assertNotIn('AUDIT_SYMLINK_SECRET', json.dumps(report))

        # Exception messages are redacted and bounded.
        audit_path.unlink()
        with mock.patch.object(
                w, 'get_audit_log',
                side_effect=b.BridgeError('Bearer AUDIT_SOURCE_SECRET')), \
             mock.patch.object(
                w, 'list_bot_jobs',
                side_effect=b.BridgeError('jobs token=JOB_SOURCE_SECRET')), \
             mock.patch.object(
                mcp_connectors, 'list_mcp_connectors',
                side_effect=b.BridgeError('config password=CONFIG_SOURCE_SECRET')), \
             mock.patch.object(
                usage_attribution, 'attribute_bot',
                side_effect=b.BridgeError('usage sk-USAGESOURCESECRET')):
            report = fa.generate_fleet_audit_report('alpha')
        record = report['bots'][0]
        self.assertEqual(record['findings'], [])
        self.assertEqual(record['status'], 'unavailable')
        blob = json.dumps(report)
        for secret in ('AUDIT_SOURCE_SECRET', 'JOB_SOURCE_SECRET',
                       'CONFIG_SOURCE_SECRET', 'sk-USAGESOURCESECRET'):
            self.assertNotIn(secret, blob)
        sources = {err['source'] for err in record['source_errors']}
        self.assertEqual(sources, {'audit.jsonl', 'cron/jobs.json',
                                   'config.yaml:mcp_servers', 'usage_attribution'})
        for err in record['source_errors']:
            self.assertLessEqual(len(err['error']), 300)

    def test_fleet_continues_when_one_bot_source_unavailable(self):
        now = datetime.now(timezone.utc)
        self.write_jobs(self.alpha, [dict(
            id='alpha-stale', name='Alpha stale', enabled=True,
            next_run_at=(now - timedelta(hours=2)).isoformat())])
        self.write_jobs(self.beta, [dict(
            id='beta-stale', name='Beta stale', enabled=True,
            next_run_at=(now - timedelta(hours=2)).isoformat())])
        original_jobs = w.list_bot_jobs

        def jobs_for(bot):
            if bot == 'alpha':
                raise b.BridgeError('alpha source down token=ALPHA_DOWN_SECRET')
            return original_jobs(bot)

        with mock.patch.object(w, 'list_bot_jobs', side_effect=jobs_for):
            report = fa.generate_fleet_audit_report()
        records = {record['bot']: record for record in report['bots']}
        self.assertEqual(records['alpha']['status'], 'partial')
        self.assertEqual(records['beta']['status'], 'ok')
        self.assertTrue(any(f['bot'] == 'beta' and f['category'] == 'stale_job'
                            for f in report['findings']))
        self.assertFalse(any(f['bot'] == 'alpha' for f in report['findings']))
        self.assertNotIn('ALPHA_DOWN_SECRET', json.dumps(report))
        self.assert_consistent_counts(report)

    def test_malformed_evidence_values_and_bounded_helpers(self):
        now = datetime.now(timezone.utc).timestamp()
        jobs = [
            None, 'not a dict', 42,
            {
                'id': ['weird', {'token': 'NESTED_ID_SECRET'}],
                'name': {'token': 'NESTED_NAME_SECRET'},
                'enabled': True, 'state': ['scheduled'],
                'missed': True, 'next_run_at': {'bad': 'shape'},
                'last_run_at': None,
            },
            {
                'name': 'X' * 2000, 'enabled': True, 'state': 'scheduled',
                'next_run_at': now - 100000, 'last_run_at': float('nan'),
            },
        ]
        findings = fa._job_findings(
            'alpha', self.alpha, jobs, 3600, now, [])
        self.assertTrue(findings)
        for finding in findings:
            self.assert_finding_shape(finding)
        blob = json.dumps(findings)
        self.assertNotIn('NESTED_ID_SECRET', blob)
        self.assertNotIn('NESTED_NAME_SECRET', blob)

        circular = {}
        circular['self'] = circular
        circular['number'] = float('nan')
        bounded = fa._bounded(circular)
        self.assertEqual(bounded['number'], None)
        self.assertEqual(fa._bounded('x' * 5000), 'x' * 300)
        self.assertEqual(fa._bounded(list(range(60)))[-1], '[TRUNCATED]')
        self.assertEqual(fa._bounded({str(i): i for i in range(60)})['truncated'], True)

    # ------------------------------------------------------------------
    # 8. Linked receipt scope, bounding and redaction
    # ------------------------------------------------------------------
    def test_linked_receipts_are_bot_scoped_bounded_and_redacted(self):
        now = datetime.now(timezone.utc)
        for home, bot, prefix in ((self.alpha, 'alpha', 'alpha'),
                                  (self.beta, 'beta', 'beta')):
            self.write_jobs(home, [dict(
                id=f'{prefix}-stale', name=f'{prefix.title()} stale',
                enabled=True, state='scheduled',
                next_run_at=(now - timedelta(hours=2)).isoformat())])
        receipts = [
            self.receipt(bot='alpha', action='review_stale_job',
                         revision=f'r{i}', error='Bearer RECEIPT_ALPHA_SECRET')
            for i in range(15)
        ] + [
            self.receipt(bot='beta', action='review_stale_job',
                         revision='beta-r', error='token=RECEIPT_BETA_SECRET'),
            self.receipt(bot='hidden', action='review_stale_job',
                         revision='hidden-r', error='Bearer RECEIPT_HIDDEN_SECRET'),
        ]
        self.write_audit(receipts)
        self.policy(allowed_bots=['alpha', 'beta'],
                    allowed_tiers=['read'])
        report = fa.generate_fleet_audit_report()
        blob = json.dumps(report)
        for secret in ('RECEIPT_ALPHA_SECRET', 'RECEIPT_BETA_SECRET',
                       'RECEIPT_HIDDEN_SECRET'):
            self.assertNotIn(secret, blob)
        findings = {f['bot']: f for f in report['findings']}
        self.assertIn('alpha', findings)
        self.assertIn('beta', findings)
        alpha_receipts = findings['alpha']['linked_receipts']
        self.assertEqual(len(alpha_receipts), 10)
        self.assertTrue(all(r['bot'] == 'alpha' for r in alpha_receipts))
        self.assertEqual([r['revision'] for r in alpha_receipts],
                         [f'r{i}' for i in range(5, 15)])
        beta_receipts = findings['beta']['linked_receipts']
        self.assertEqual(len(beta_receipts), 1)
        self.assertEqual(beta_receipts[0]['bot'], 'beta')
        self.assertEqual(beta_receipts[0]['revision'], 'beta-r')
        self.assertNotIn('hidden', json.dumps(report))
        for finding in report['findings']:
            self.assert_finding_shape(finding)

    def test_linked_receipts_bound_malformed_numbers_and_strict_json(self):
        now = datetime.now(timezone.utc)
        self.write_jobs(self.alpha, [dict(
            id='numeric-stale', name='Numeric stale', enabled=True, state='scheduled',
            next_run_at=(now - timedelta(hours=2)).isoformat())])
        self.write_audit([self.receipt(
            action='review_stale_job', revision=10 ** 30,
            before_hash=float('nan'), after_hash=float('inf'),
            error='Bearer RECEIPT_NUMERIC_SECRET')])
        report = fa.generate_fleet_audit_report('alpha')
        json.dumps(report, allow_nan=False)
        stale = next(f for f in report['findings'] if f['category'] == 'stale_job')
        receipt = stale['linked_receipts'][0]
        self.assertEqual(receipt['revision'], '[TRUNCATED]')
        self.assertIsNone(receipt['before_hash'])
        self.assertIsNone(receipt['after_hash'])
        self.assertIn('[REDACTED]', receipt['error'])
        self.assertNotIn('RECEIPT_NUMERIC_SECRET', json.dumps(report))

    # ------------------------------------------------------------------
    # 8b. Extended secret-format redaction, dangling audit symlink, bounds
    # ------------------------------------------------------------------
    def test_extended_secret_formats_redacted_across_output_surfaces(self):
        now = datetime.now(timezone.utc)
        planted = {
            'github': 'ghp_abcdefgh12345678',
            'slack': 'xoxb-123456-abcdef',
            'aws': 'AKIAABCDEFGHIJKLMNOP',
            'jwt': 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart',
            'private': 'secretkeymaterial',
            'base_pass': 'basepassvalue',
            'base_key': 'basekeyvalue',
            'discord_webhook': 'discordtoken-secret',
            'slack_webhook': 'slacktoken-secret',
        }
        long_name = (
            f"Routine {planted['github']} {planted['slack']} {planted['aws']} {planted['jwt']} "
            f"-----BEGIN PRIVATE KEY----- {planted['private']} -----END PRIVATE KEY----- "
            f"https://hooks.slack.com/services/T000/B000/{planted['slack_webhook']} "
            f"https://discord.com/api/webhooks/123456/{planted['discord_webhook']}"
        )
        self.write_jobs(self.alpha, [
            dict(id='secret-stale', name=long_name, enabled=True, state='scheduled',
                 next_run_at=(now - timedelta(hours=2)).isoformat()),
            dict(id='secret-delivery', name='Delivery secret', enabled=True,
                 state='scheduled',
                 next_run_at=(now + timedelta(hours=1)).isoformat(),
                 last_run_at=(now - timedelta(minutes=5)).isoformat(),
                 last_delivery_unverified=True,
                 last_delivery_error=(
                     f"Bearer bearer-secret https://user:{planted['base_pass']}@host.invalid/"
                     f"?token={planted['base_key']} {planted['jwt']} {planted['aws']}")),
        ])
        self.write_config(
            self.alpha,
            mcp_servers={
                planted['jwt']: {
                    'command': '/bin/scoped', 'enabled': True,
                    'tools': {'include': ['t1', planted['aws'], planted['github']]},
                },
            },
        )
        self.write_state(
            self.alpha,
            sessions=[self.session(
                now, id='sess-' + planted['aws'], model='model ' + planted['jwt'],
                prompt='RAW_PROMPT_SECRET')],
            smu=[],
        )
        self.write_audit([
            self.receipt(
                action='review_stale_job',
                error=(f"{planted['jwt']} {planted['aws']} "
                       f"https://discord.com/api/webhooks/123456/{planted['discord_webhook']}")),
        ])
        report = fa.generate_fleet_audit_report('alpha', max_connector_tools=2)
        blob = json.dumps(report)
        for label, secret in planted.items():
            with self.subTest(secret=label):
                self.assertNotIn(secret, blob)
        self.assertNotIn('RAW_PROMPT_SECRET', blob)
        self.assertIn('[REDACTED]', blob)
        stale = next(f for f in report['findings'] if f['category'] == 'stale_job')
        self.assertTrue(stale['linked_receipts'])
        self.assertIn('[REDACTED]', next(
            f for f in report['findings'] if f['category'] == 'missing_delivery_receipt'
        )['evidence']['last_delivery_error'])
        self.assert_consistent_counts(report)

    def test_malformed_source_responses_connector_shapes_and_base_symlink(self):
        with mock.patch.object(w, 'get_audit_log', return_value=[]), \
             mock.patch.object(w, 'list_bot_jobs',
                               return_value={'jobs': 'not-a-list'}), \
             mock.patch.object(mcp_connectors, 'list_mcp_connectors',
                               return_value={'connectors': 'not-a-list'}), \
             mock.patch.object(usage_attribution, 'attribute_bot', return_value=[]):
            report = fa.generate_fleet_audit_report('alpha')
        record = report['bots'][0]
        self.assertEqual(record['status'], 'unavailable')
        self.assertEqual(record['findings'], [])
        self.assertEqual(
            {err['source'] for err in record['source_errors']},
            {'audit.jsonl', 'cron/jobs.json', 'config.yaml:mcp_servers',
             'usage_attribution'})

        findings = fa._connector_findings('alpha', {'connectors': [{
            'server_name': 'malformed', 'enabled': True,
            'tools_filter': {'include': 'not-a-list', 'exclude': 42},
            'platform_membership': 7, 'credential_ref_names': {'bad': 'shape'},
            'declared_surface': {'platform_membership': 9,
                                 'credential_ref_names': None},
        }]}, 25, [])
        self.assertEqual(len(findings), 1)
        self.assert_finding_shape(findings[0])
        self.assertEqual(findings[0]['evidence']['include_patterns'], [])
        self.assertEqual(findings[0]['evidence']['platform_membership'], [])
        self.assertEqual(findings[0]['evidence']['credential_ref_names'], [])

        target = self.root / 'external-base'
        target.mkdir()
        b.BASE.symlink_to(target, target_is_directory=True)
        before = self.snapshot_tree(self.root)
        report = fa.generate_fleet_audit_report('beta')
        self.assertEqual(before, self.snapshot_tree(self.root))
        record = report['bots'][0]
        self.assertEqual(record['status'], 'partial')
        error = next(err for err in record['source_errors']
                     if err['source'] == 'audit.jsonl')
        self.assertIn('untrusted file', error['error'])
        self.assertEqual(list(target.iterdir()), [])

    def test_dangling_audit_symlink_is_reported_as_safe_source_error(self):
        (b.BASE).mkdir(parents=True, exist_ok=True)
        missing = self.root / 'missing-audit-target'
        (b.BASE / 'audit.jsonl').symlink_to(missing)
        before = self.snapshot_tree(self.root)
        report = fa.generate_fleet_audit_report('alpha')
        record = report['bots'][0]
        self.assertEqual(record['status'], 'partial')
        error = next(err for err in record['source_errors']
                     if err['source'] == 'audit.jsonl')
        self.assertIn('untrusted file', error['error'])
        self.assertLessEqual(len(error['error']), 300)
        self.assertFalse(missing.exists())
        self.assertEqual(before, self.snapshot_tree(self.root))

    def test_deep_malformed_errors_bounds_and_provenance_redaction(self):
        now = datetime.now(timezone.utc)
        deep = {'leaf': 'DEEP_LEAF_SECRET'}
        for _ in range(2000):
            deep = {'nested': deep}
        jobs = [dict(
            id='deep-delivery', name='Deep delivery', enabled=True, state='scheduled',
            next_run_at=(now + timedelta(hours=1)).isoformat(),
            last_run_at=(now - timedelta(minutes=5)).isoformat(),
            execution_status='completed', delivery_status='unverified',
            last_delivery_error=deep,
        )]
        findings = fa._job_findings(
            'alpha', self.alpha, jobs, 3600, now.timestamp(), [])
        missing = next(f for f in findings
                       if f['category'] == 'missing_delivery_receipt')
        self.assert_finding_shape(missing)
        self.assertNotIn('DEEP_LEAF_SECRET', json.dumps(missing))

        attr = {'by_run': {
            'run-huge': {
                'run_id': 'run-huge', 'source': 'cron_usage_audit',
                'usage': {'total_tokens': {'status': 'measured', 'value': 10 ** 30}},
                'cache': {'cache_read_tokens': {'status': 'measured', 'value': 10 ** 30}},
            },
            'run-ok': {
                'run_id': 'run-ok', 'source': 'cron_usage_audit',
                'usage': {'total_tokens': {'status': 'measured', 'value': 1001}},
                'provenance': [{
                    'name': 'custom-source',
                    'kind': 'password=PROV_KIND_SECRET token=PROV_TOKEN_SECRET',
                }],
            },
        }}
        findings = fa._high_token_findings('alpha', attr, 1000, [])
        self.assertEqual([f['evidence']['run_id'] for f in findings], ['run-ok'])
        blob = json.dumps(findings)
        self.assertNotIn('PROV_KIND_SECRET', blob)
        self.assertNotIn('PROV_TOKEN_SECRET', blob)
        for finding in findings:
            self.assert_finding_shape(finding)
        self.assertEqual(fa._bounded(10 ** 30), '[TRUNCATED]')

    # ------------------------------------------------------------------
    # 9. MCP catalog registration, schema and read tier
    # ------------------------------------------------------------------
    def test_mcp_catalog_registration_schema_and_read_tier(self):
        tools = {tool.name: tool for tool in asyncio.run(b.mcp.list_tools())}
        self.assertEqual(len(tools), 119)
        self.assertIn('generate_fleet_audit_report', tools)
        self.assertTrue(callable(getattr(b, 'generate_fleet_audit_report')))
        schema = tools['generate_fleet_audit_report'].input_schema
        self.assertEqual(schema['type'], 'object')
        props = schema['properties']
        for name in ('bot', 'days', 'stale_after_seconds', 'high_token_threshold',
                     'max_connector_tools', 'max_findings'):
            self.assertIn(name, props)
        self.assertEqual(props['bot']['type'], 'string')
        self.assertEqual(props['bot']['default'], '')
        for name, default in (('days', 7), ('stale_after_seconds', 3600),
                              ('high_token_threshold', 100000),
                              ('max_connector_tools', 25), ('max_findings', 200)):
            self.assertEqual(props[name]['type'], 'integer')
            self.assertEqual(props[name]['default'], default)
        self.assertEqual(schema.get('required', []), [])

        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'])
        with self.assertRaisesRegex(b.BridgeError, 'read'):
            b.generate_fleet_audit_report('alpha')
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        result = b.generate_fleet_audit_report('alpha')
        self.assertIs(result['read_only'], True)
        self.assertIs(result['policy_active'], True)

    # ------------------------------------------------------------------
    # 10. Acceptance verification: one finding each category, read-only
    # ------------------------------------------------------------------
    def test_acceptance_architect_generates_linked_recommendations_read_only(self):
        self.seed_full()
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        before = self.snapshot_tree(self.root)
        report = b.generate_fleet_audit_report(
            'alpha', max_connector_tools=2, high_token_threshold=100000)
        self.assertEqual(before, self.snapshot_tree(self.root))
        self.assertIs(report['read_only'], True)
        self.assertIs(report['applied'], False)
        self.assertIs(report['fixes_applied'], False)
        self.assertIs(report['recommendations_applied'], False)
        self.assertIs(report['policy_enforced'], True)
        by_category = {cat: [f for f in report['findings'] if f['category'] == cat]
                       for cat in fa.CATEGORIES}
        for category in fa.CATEGORIES:
            self.assertTrue(by_category[category], category)
            for finding in by_category[category]:
                self.assert_finding_shape(finding)
                self.assertIn(finding['confidence'], fa.CONFIDENCES)
                self.assertTrue(finding['sources'])
                self.assertTrue(finding['linked_receipts'])
                self.assertTrue(finding['recommendation']['text'])
                self.assertIs(finding['recommendation']['auto_applied'], False)
                self.assertIs(finding['recommendation']['requires_approval'], True)
        self.assert_consistent_counts(report)
        self.assertTrue(report['recommendations'])
        self.assertTrue(all(rec['auto_applied'] is False
                            and rec['requires_approval'] is True
                            for rec in report['recommendations']))
        for sentinel in SECRET_SENTINELS:
            self.assertNotIn(sentinel, json.dumps(report), sentinel)


if __name__ == '__main__':
    unittest.main()
