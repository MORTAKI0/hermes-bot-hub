"""Wave 1 acceptance using temporary profiles, synthetic ledgers and mocked boundaries."""
import asyncio
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from datetime import datetime, timezone, timedelta

import bridge as b
import wave1 as w


class Wave1Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='bot-hub-wave1-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for attr, value in [('PROFILES', self.root / 'profiles'), ('BASE', self.root / 'bridge'),
                            ('GATEWAY_STATE', self.root / 'gateway.json'), ('HOME', self.root), ('POLICY_PATH', None)]:
            patch = mock.patch.object(b, attr, value)
            patch.start()
            self.addCleanup(patch.stop)
        self.env = mock.patch.dict(os.environ, {}, clear=False)
        self.env.start()
        self.addCleanup(self.env.stop)
        os.environ.pop('HERMES_BRIDGE_POLICY', None)
        b.PROFILES.mkdir()
        self.home = self.profile('alpha')
        self.profile('beta')
        patch = mock.patch.object(b, '_yaml_load', side_effect=self.load)
        patch.start()
        self.addCleanup(patch.stop)
        patch = mock.patch.object(b, '_run_hermes', side_effect=self.native)
        self.native_mock = patch.start()
        self.addCleanup(patch.stop)

    def profile(self, name):
        home = b.PROFILES / name
        home.mkdir()
        (home / 'config.yaml').write_text(json.dumps({'model': {'provider': 'old', 'default': 'm0', 'base_url': 'https://old'}, 'other': 42}))
        (home / 'profile.yaml').write_text('{}')
        (home / 'SOUL.md').write_text('Helpful')
        (home / 'cron').mkdir()
        return home

    def load(self, path):
        if not path.exists():
            return {}
        try:
            return json.loads(path.read_text())
        except ValueError:
            return self.yaml_native({'content': path.read_text()})

    def yaml_native(self, payload):
        code = "import json,sys; import hermes_yaml as y; p=json.load(sys.stdin); print(json.dumps({'content': y.safe_dump(p['data'], sort_keys=False)} if 'data' in p else y.safe_load(p['content'])))"
        return json.loads(subprocess.check_output([str(b.HERMES_PYTHON), '-B', '-c', code], input=json.dumps(payload).encode(), cwd=b.HERMES_AGENT))

    def native(self, code, payload=None, **kwargs):
        if payload and set(payload) == {'data'}:
            return self.yaml_native(payload)
        if code == w.MODEL_CODE:
            cfg = self.yaml_native({'content': payload['content']})
            cfg['model'] = dict(provider=payload['provider'], default=payload['model'], base_url=payload['base_url'])
            return self.yaml_native({'data': cfg})
        if payload and set(payload) == {'content'}:
            return self.yaml_native({'content': payload['content']})
        if code == b.UPDATE_PROFILE_CODE:
            home = Path(payload['profile_path'])
            if payload.get('soul') is not None:
                (home / 'SOUL.md').write_text(payload['soul'])
            return {'ok': True, 'applied': ['soul'], 'model': w.route(home)['model']}
        raise AssertionError('Unexpected Hermes boundary')

    def policy(self, **kwargs):
        b.BASE.mkdir(exist_ok=True)
        data = dict(allowed_bots=['alpha'], allowed_tiers=['read', 'operate', 'admin'], allowed_models=['new/*', 'old/*'])
        data.update(kwargs)
        (b.BASE / 'policy.json').write_text(json.dumps(data))

    def call(self, coro):
        return asyncio.run(coro)

    def jobs(self):
        (self.home / 'cron' / 'jobs.json').write_text(json.dumps({'jobs': [
            dict(id='inherit', name='Default', enabled=True, next_run_at='2000-01-01T00:00:00Z', deliver='telegram:123'),
            dict(id='pinned', name='Pinned', enabled=False, model='job-model')]}))

    def state(self, age=0, **kwargs):
        state = dict(pid=os.getpid(), served_profiles=['alpha', 'beta'], parked_profiles=[], code_version='1.0', code_sha='synthetic',
                     platforms={'api_server': {'metrics': {'last_heartbeat': (datetime.now(timezone.utc) - timedelta(seconds=age)).isoformat()}}})
        state.update(kwargs)
        b.GATEWAY_STATE.write_text(json.dumps(state))

    def test_no_policy_legacy_report(self):
        self.assertFalse(b.list_bots()['policy_active'])
        self.assertEqual(b.list_bots()['count'], 2)

    def test_policy_filters_and_denies_reads_writes(self):
        self.policy()
        self.assertEqual([r['name'] for r in b.list_bots()['bots']], ['alpha'])
        for operation in [lambda: b.get_bot_profile('beta'), lambda: b.update_bot('beta', soul='x'),
                          lambda: self.call(b.list_bot_models('beta')), lambda: b.list_bot_jobs('beta')]:
            with self.assertRaises(b.BridgeError):
                operation()

    def test_per_bot_tiers(self):
        self.policy(allowed_tiers={'alpha': ['read']})
        self.assertEqual(b.list_bots()['count'], 1)
        with self.assertRaises(b.BridgeError):
            b.set_bot_model('alpha', 'new', 'm1')
        with self.assertRaises(b.BridgeError):
            b.create_bot('alpha', 'Denied')

    def test_policy_override_and_invalid_fail_closed(self):
        path = self.root / 'policy.json'
        path.write_text('{}')
        with mock.patch.object(b, 'POLICY_PATH', path):
            with self.assertRaises(b.BridgeError):
                b.list_bots()
        os.environ['HERMES_BRIDGE_POLICY'] = str(path)
        with self.assertRaises(b.BridgeError):
            b.get_bot_status('alpha')

    def test_models_policy_global_and_per_bot(self):
        self.policy(allowed_models={'alpha': ['new/m1']})
        with self.assertRaises(b.BridgeError):
            b.set_bot_model('alpha', 'new', 'other')
        self.assertFalse(b.set_bot_model('alpha', 'new', 'm1')['applied'])

    def test_audit_append_redaction_and_scope(self):
        w.record_audit('alpha', 'test', error='Bearer abc123 sk-abcdef api_key=secret token=unsafe')
        w.record_audit('beta', 'test', error={'password': 'secret'})
        raw = (b.BASE / 'audit.jsonl').read_text()
        for secret in ('abc123', 'sk-abcdef', '=secret', '=unsafe', '"password": "secret"'):
            self.assertNotIn(secret, raw)
        self.policy()
        result = b.get_audit_log()
        self.assertEqual(len(result['receipts']), 1)
        self.assertEqual(set(result['receipts'][0]), {'ts','actor','bot','action','tier','revision','before_hash','after_hash','outcome','error'})
        with self.assertRaises(b.BridgeError):
            b.get_audit_log(limit=0)

    def test_missing_invalid_credentials_never_provision(self):
        for value in (None, 'short', 'placeholder-key-123456789'):
            if value:
                (self.home / '.env').write_text('API_SERVER_KEY=' + value)
            before = {p.name: p.read_bytes() for p in self.home.iterdir() if p.is_file()}
            with mock.patch.object(b, '_provision_key', side_effect=AssertionError('provisioned')), mock.patch.object(b, '_api', side_effect=AssertionError('network')):
                result = self.call(b.list_bot_models('alpha'))
                b.get_bot_status('alpha')
            self.assertEqual(result['availability'], 'unknown')
            self.assertEqual(result['models'], [])
            self.assertEqual(before, {p.name: p.read_bytes() for p in self.home.iterdir() if p.is_file()})

    def test_model_catalog_native_shape_and_policy(self):
        self.policy(allowed_models=['new/m1'])
        (self.home / '.env').write_text('API_SERVER_KEY=synthetic-valid-0123456789')
        payload = {'providers': [{'provider': 'new', 'authenticated': True, 'models': ['m1', 'm2'], 'pricing': {'m1': {'input': 1}}}]}
        with mock.patch.object(b, '_api', new=mock.AsyncMock(return_value=payload)) as api:
            result = self.call(b.list_bot_models('alpha', refresh=True))
        self.assertEqual([r['model'] for r in result['models']], ['m1'])
        self.assertEqual(result['models'][0]['pricing'], {'input': 1})
        self.assertEqual(result['availability'], 'available')
        self.assertIn('revision', result)
        self.assertEqual(api.call_args.kwargs['params'], {'refresh': 'true'})

    def test_model_catalog_error_and_unconfigured(self):
        (self.home / '.env').write_text('API_SERVER_KEY=synthetic-valid-0123456789')
        for payload, status in [({'error': 'offline'}, 'unknown'), ({'providers': [{'provider': 'new', 'authenticated': False, 'models': ['m1']}]}, 'configured_only')]:
            with mock.patch.object(b, '_api', new=mock.AsyncMock(return_value=payload)):
                self.assertEqual(self.call(b.list_bot_models('alpha'))['availability'], status)

    def test_api_get_without_key_never_provisions(self):
        with mock.patch.object(b, '_provision_key', side_effect=AssertionError('provisioned')):
            result = self.call(b._api('alpha', 'GET', '/api/model/options'))
        self.assertEqual(result['code'], 'credential_unavailable')
        self.assertFalse((self.home / '.env').exists())

    def test_model_dry_run_diff_affected_and_no_writes(self):
        self.jobs()
        before = {str(p.relative_to(self.home)): p.read_bytes() for p in self.home.rglob('*') if p.is_file()}
        result = b.set_bot_model('alpha', 'new', 'm1', 'https://new')
        self.assertFalse(result['applied'])
        self.assertEqual(result['before']['provider'], 'old')
        self.assertEqual(result['after']['base_url'], 'https://new')
        self.assertEqual([j['id'] for j in result['affected_jobs']], ['inherit'])
        self.assertEqual(before, {str(p.relative_to(self.home)): p.read_bytes() for p in self.home.rglob('*') if p.is_file()})
        self.assertFalse(b.BASE.exists())
        self.native_mock.assert_not_called()

    def test_model_apply_revision_and_rollback(self):
        original = w.contents(self.home)
        previous = b._profile_revision(self.home)
        result = b.set_bot_model('alpha', 'new', 'm1', 'https://new', previous, False)
        self.assertTrue(result['applied'])
        self.assertEqual(w.route(self.home), {'provider':'new', 'model':'m1', 'base_url':'https://new'})
        self.assertEqual(result['previous_revision'], previous)
        self.assertNotEqual(result['revision'], previous)
        self.assertEqual(self.load(self.home / 'config.yaml')['other'], 42)
        preview = b.rollback_bot_profile('alpha', previous)
        self.assertFalse(preview['applied'])
        rollback = b.rollback_bot_profile('alpha', previous, result['revision'], False)
        self.assertTrue(rollback['applied'])
        self.assertEqual(w.contents(self.home), original)
        self.assertEqual(len(b.get_audit_log('alpha')['receipts']), 2)

    def test_revision_conflict_and_locked_race(self):
        self.assertEqual(b.set_bot_model('alpha', 'new', 'm1', expected_revision='wrong', dry_run=False)['code'], 'revision_conflict')
        rev = b._profile_revision(self.home)
        original = self.native
        def raced(*args, **kwargs):
            result = original(*args, **kwargs)
            (self.home / 'SOUL.md').write_text('concurrent')
            return result
        with mock.patch.object(b, '_run_hermes', side_effect=raced):
            result = b.set_bot_model('alpha', 'new', 'm1', expected_revision=rev, dry_run=False)
        self.assertEqual(result['code'], 'revision_conflict')
        self.assertEqual(w.route(self.home)['provider'], 'old')

    def test_validation_rejection_does_not_write(self):
        before = b._profile_revision(self.home)
        with mock.patch.object(b, '_run_hermes', side_effect=b.BridgeError('invalid route')):
            with self.assertRaises(b.BridgeError):
                b.set_bot_model('alpha', 'new', 'm1', dry_run=False)
        self.assertEqual(b._profile_revision(self.home), before)
        self.assertEqual(b.get_audit_log()['receipts'][-1]['outcome'], 'error')

    def test_rollback_missing_invalid_conflict_and_latest(self):
        with self.assertRaises(b.BridgeError):
            b.rollback_bot_profile('alpha')
        with self.assertRaises(b.BridgeError):
            b.rollback_bot_profile('alpha', '../escape')
        b.set_bot_model('alpha', 'new', 'm1', dry_run=False)
        self.assertEqual(b.rollback_bot_profile('alpha', expected_revision='bad')['code'], 'revision_conflict')
        self.assertTrue(b.rollback_bot_profile('alpha', dry_run=False)['applied'])

    def test_update_requires_provider_conflict_snapshot_receipt(self):
        with self.assertRaises(b.BridgeError):
            b.update_bot('alpha', model='m1')
        self.assertEqual(b.update_bot('alpha', soul='Changed', expected_revision='wrong')['code'], 'revision_conflict')
        rev = b._profile_revision(self.home)
        result = b.update_bot('alpha', soul='Changed', model='m1', provider='new', expected_revision=rev)
        self.assertEqual(w.route(self.home)['provider'], 'new')
        self.assertEqual(result['previous_revision'], rev)
        self.assertNotEqual(result['revision'], rev)
        self.assertEqual(b.get_audit_log('alpha')['receipts'][-1]['action'], 'update_bot')

    def test_revision_hash_tracks_all_three_files(self):
        rev = b._profile_revision(self.home)
        for filename in w.FILES:
            path = self.home / filename
            old = path.read_text()
            path.write_text(old + ' ')
            self.assertNotEqual(b._profile_revision(self.home), rev)
            path.write_text(old)
        self.assertEqual(b._profile_revision(self.home), rev)

    def test_health_stale_missing_dead_unknown(self):
        self.assertEqual(b.get_gateway_health()['status'], 'unknown')
        for age, overrides in [(1000, {}), (0, {'pid': 999999999}), (0, {'platforms': {}}), (0, {'platforms': []})]:
            self.state(age, **overrides)
            self.assertEqual(b.get_gateway_health()['status'], 'unknown')
            self.assertEqual(b.get_bot_status('alpha')['status'], 'unknown')
        b.GATEWAY_STATE.write_text('broken')
        self.assertEqual(b.get_gateway_health()['status'], 'unknown')

    def test_health_fresh_served_parked_credentials(self):
        self.state()
        (self.home / '.env').write_text('API_SERVER_KEY=synthetic-valid-0123456789')
        self.assertEqual(b.get_bot_status('alpha')['status'], 'healthy')
        self.state(parked_profiles=['alpha'])
        result = b.get_bot_status('alpha')
        self.assertTrue(result['parked'])
        self.assertEqual(result['status'], 'degraded')
        self.assertTrue(result['heartbeat_fresh'])
        self.assertEqual(result['provider'], 'old')
        self.policy()
        self.assertEqual(b.get_gateway_health()['served_profiles'], ['alpha'])

    def make_ledgers(self):
        path = self.home / 'cron'
        with sqlite3.connect(path / 'executions.db') as db:
            db.execute('CREATE TABLE executions (id TEXT, job_id TEXT, status TEXT, claimed_at TEXT, finished_at TEXT)')
            db.execute("INSERT INTO executions VALUES ('e1', 'inherit', 'completed', '2026-12-01', '2026-12-02')")
        with sqlite3.connect(path / 'deliveries.db') as db:
            db.execute('CREATE TABLE deliveries (execution_id TEXT, status TEXT, error TEXT)')
            db.execute("INSERT INTO deliveries VALUES ('e1', 'failed', 'Bearer abc123 sk-danger')")
            db.execute('CREATE TABLE delivery_tombstones (execution_id TEXT, terminal_status TEXT)')

    def test_execution_delivery_separate_and_files_unchanged(self):
        self.jobs()
        self.make_ledgers()
        (self.home / 'cron' / 'ticker_heartbeat').write_text('123456 123')
        before = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (self.home / 'cron').iterdir()}
        result = b.list_bot_jobs('alpha')
        row = result['jobs'][0]
        self.assertEqual(row['execution_status'], 'completed')
        self.assertEqual(row['delivery_status'], 'failed')
        self.assertTrue(row['missed'])
        self.assertEqual(row['last_successful_execution_at'], '2026-12-02')
        self.assertNotIn('abc123', row['last_delivery_error'])
        self.assertEqual(row['model_source'], 'bot_default')
        self.assertEqual(result['jobs'][1]['model_source'], 'job_pin')
        self.assertEqual(b.get_job_delivery('alpha', 'inherit')['job']['delivery_status'], 'failed')
        self.assertEqual(b.get_job_delivery('alpha', 'absent')['code'], 'job_not_found')
        after = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (self.home / 'cron').iterdir()}
        self.assertEqual(before, after)

    def test_delivery_tombstone_and_unverified(self):
        self.jobs()
        self.make_ledgers()
        dbpath = self.home / 'cron' / 'deliveries.db'
        with sqlite3.connect(dbpath) as db:
            db.execute('DELETE FROM deliveries')
            db.execute("INSERT INTO delivery_tombstones VALUES ('e1', 'delivered')")
        self.assertEqual(b.list_bot_jobs('alpha')['jobs'][0]['delivery_status'], 'delivered')
        with sqlite3.connect(dbpath) as db:
            db.execute('DELETE FROM delivery_tombstones')
        self.assertEqual(b.list_bot_jobs('alpha')['jobs'][0]['delivery_status'], 'unverified')

    def test_ledger_symlink_and_half_present_wal_fail_closed(self):
        self.jobs()
        self.make_ledgers()
        dbpath = self.home / 'cron' / 'executions.db'
        other = self.root / 'other.db'
        dbpath.rename(other)
        dbpath.symlink_to(other)
        with self.assertRaises(b.BridgeError):
            b.list_bot_jobs('alpha')
        dbpath.unlink()
        other.rename(dbpath)
        with sqlite3.connect(dbpath) as db:
            db.execute('PRAGMA journal_mode=WAL')
        db.close()
        Path(str(dbpath) + '-wal').touch()
        with self.assertRaises(b.BridgeError):
            b.list_bot_jobs('alpha')

    def test_jobs_raw_compatibility_and_untrusted_forms(self):
        path = self.home / 'cron' / 'jobs.json'
        self.assertEqual(w.jobs_raw(self.home), [])
        path.write_text('')
        self.assertEqual(w.jobs_raw(self.home), [])
        path.write_text(json.dumps({'jobs': [{'id': 'one'}]}))
        self.assertEqual(w.jobs_raw(self.home), [{'id': 'one'}])
        path.write_text(json.dumps([{'id': 'list'}]))
        self.assertEqual(w.jobs_raw(self.home), [{'id': 'list'}])
        for raw in ('{"jobs": [ broken token=jobs-secret', json.dumps({'jobs': 'bad'}),
                    json.dumps({'jobs': [123]}), 'null'):
            with self.subTest(raw=raw[:30]):
                path.write_text(raw)
                with self.assertRaises(b.BridgeError) as caught:
                    w.jobs_raw(self.home)
                self.assertNotIn('jobs-secret', str(caught.exception))
                self.assertIn('jobs', str(caught.exception).lower())
                with self.assertRaises(b.BridgeError):
                    b.list_bot_jobs('alpha')
        path.write_text(json.dumps({'jobs': [{'id': 'ok'}]}))
        external = self.root / 'external-jobs.json'
        external.write_text(json.dumps({'jobs': [{'id': 'external'}]}))
        path.unlink()
        path.symlink_to(external)
        with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
            w.jobs_raw(self.home)
        path.unlink()
        path.symlink_to(self.root / 'dangling-jobs.json')
        with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
            w.jobs_raw(self.home)
        path.unlink()
        os.link(external, path)
        with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
            w.jobs_raw(self.home)
        path.unlink()
        path.write_text(json.dumps({'jobs': [{'id': 'x' * 200}]}))
        with mock.patch.object(w, 'MAX_JOBS_FILE_BYTES', 32):
            with self.assertRaisesRegex(b.BridgeError, 'too large'):
                w.jobs_raw(self.home)

    def test_ledger_bounded_limit_preserves_default_and_symlink_refusal(self):
        self.assertEqual(w.ledger(self.home, 'executions.db', 'executions'), [])
        path = self.home / 'cron' / 'executions.db'
        db = sqlite3.connect(path)
        try:
            db.execute('CREATE TABLE executions (id TEXT)')
            db.executemany('INSERT INTO executions VALUES (?)', [(str(i),) for i in range(5)])
            db.commit()
        finally:
            db.close()
        self.assertEqual(len(w.ledger(self.home, 'executions.db', 'executions')), 5)
        self.assertEqual(w.ledger(self.home, 'executions.db', 'executions', max_rows=2),
                         [{'id': '0'}, {'id': '1'}])
        for bad in (0, -1, True, '1', 1.5):
            with self.subTest(max_rows=bad), self.assertRaisesRegex(b.BridgeError, 'row limit'):
                w.ledger(self.home, 'executions.db', 'executions', max_rows=bad)
        path.unlink()
        path.symlink_to(self.root / 'dangling-ledger.db')
        with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
            w.ledger(self.home, 'executions.db', 'executions')

    def test_rollback_respects_current_model_policy(self):
        b.set_bot_model('alpha', 'new', 'm1', dry_run=False)
        self.policy(allowed_models=['new/*'])
        with self.assertRaises(b.BridgeError):
            b.rollback_bot_profile('alpha', dry_run=False)
        self.assertEqual(w.route(self.home)['provider'], 'new')

    def test_policy_dangling_symlink_and_bad_per_bot_types(self):
        b.BASE.mkdir()
        (b.BASE / 'policy.json').symlink_to(self.root / 'absent-policy')
        with self.assertRaises(b.BridgeError):
            b.list_bots()
        (b.BASE / 'policy.json').unlink()
        self.policy(bots={'alpha': {'allowed_tiers': 'read'}})
        with self.assertRaises(b.BridgeError):
            b.get_bot_profile('alpha')

    def test_future_heartbeat_is_unknown(self):
        self.state(-1000)
        self.assertEqual(b.get_gateway_health()['status'], 'unknown')

    def test_native_assignment_script_uses_profile_and_helpers(self):
        stub = self.root / 'stub'
        package = stub / 'hermes_cli'
        package.mkdir(parents=True)
        (package / '__init__.py').write_text('')
        (stub / 'hermes_yaml.py').write_text('import json\nsafe_load = json.loads\ndef safe_dump(data, **kwargs): return json.dumps(data)\n')
        (package / 'model_assignment.py').write_text(
            "import os\n"
            "def validated_main_model_selection(cfg, provider, model, base_url):\n"
            "    assert os.environ['HERMES_HOME'].endswith('/alpha')\n"
            "    assert cfg['other'] == 42\n"
            "    return dict(provider=provider, default=model, base_url=base_url)\n"
            "def apply_main_model_assignment(before, selection):\n"
            "    assert before['provider'] == 'old'\n"
            "    return selection\n")
        payload = dict(home=str(self.home), content=(self.home / 'config.yaml').read_text(),
                       provider='new', model='m1', base_url='https://new')
        env = dict(os.environ, PYTHONPATH=str(stub), PYTHONDONTWRITEBYTECODE='1')
        result = subprocess.run([sys.executable, '-c', w.MODEL_CODE], input=json.dumps(payload),
                                env=env, cwd=stub, capture_output=True, text=True, timeout=5, check=True)
        config = json.loads(json.loads(result.stdout)['content'])
        self.assertEqual(config['model'], {'provider': 'new', 'default': 'm1', 'base_url': 'https://new'})
        self.assertEqual(config['other'], 42)
        self.assertEqual(w.route(self.home)['provider'], 'old')

    def test_update_channel_per_install_record(self):
        root = b.HOME / '.hermes'
        root.mkdir()
        install_id = hashlib.sha256(str(b.HERMES_AGENT.resolve()).encode()).hexdigest()[:16]
        (root / 'config.yaml').write_text(json.dumps({'update': {'installs': {install_id: {'channel': 'canary'}}}}))
        self.assertEqual(b.get_gateway_health()['update_channel'], 'canary')

    def test_cron_directory_cannot_escape_profile(self):
        (self.home / 'cron').rmdir()
        (self.home / 'cron').symlink_to(b.PROFILES / 'beta' / 'cron', target_is_directory=True)
        with self.assertRaises(b.BridgeError):
            b.list_bot_jobs('alpha')
        with self.assertRaises(b.BridgeError):
            b.set_bot_model('alpha', 'new', 'm1')

    def test_latest_snapshot_tracks_repeated_content(self):
        original = b._profile_revision(self.home)
        b.set_bot_model('alpha', 'new', 'm1', dry_run=False)
        b.rollback_bot_profile('alpha', original, dry_run=False)
        b.set_bot_model('alpha', 'new', 'm2', dry_run=False)
        preview = b.rollback_bot_profile('alpha')
        self.assertEqual(preview['target_revision'], original)

    def test_registered_tools_present(self):
        tools = self.call(b.mcp.list_tools())
        names = {t.name for t in tools}
        self.assertTrue({'list_bot_models','set_bot_model','rollback_bot_profile','get_gateway_health','get_bot_status','list_bot_jobs','get_job_delivery','get_audit_log'} <= names)



import bridge
import wave1
import wave2

class ModelManagerP1Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.profiles = self.root / 'profiles'
        self.profiles.mkdir(mode=0o700)
        self.base = self.root / 'bridge'
        self.base.mkdir(mode=0o700)
        self.home = self.profiles / 'alpha'
        self.home.mkdir(mode=0o700)
        import yaml as _yaml
        self._yaml = _yaml
        (self.home / 'config.yaml').write_text(_yaml.safe_dump({'model': {'provider': 'openrouter', 'default': 'openai/gpt-4.1-mini'}}), encoding='utf-8')
        self.patches = [
            mock.patch.object(bridge, 'PROFILES', self.profiles),
            mock.patch.object(bridge, 'BASE', self.base),
            mock.patch.object(bridge, '_yaml_load', side_effect=lambda p: _yaml.safe_load(p.read_text(encoding='utf-8')) or {} if p.exists() else {}),
            mock.patch.object(bridge, '_yaml_dump', side_effect=lambda data: _yaml.safe_dump(data, sort_keys=False)),
            mock.patch.object(wave1, 'parse_config', side_effect=lambda raw: _yaml.safe_load(raw) or {}),
            mock.patch.object(wave1, 'prepare_model', side_effect=lambda _h, prov, mod, bu: _yaml.safe_dump({'model': {'provider': prov, 'default': mod, 'base_url': bu}})),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        self.tmp.cleanup()

    def test_set_bot_model_reasoning_effort_and_service_tier(self):
        prev = wave1.set_bot_model('alpha', 'openrouter', 'openai/gpt-4.1', reasoning_effort='high', service_tier='priority', dry_run=True)
        self.assertFalse(prev['applied'])
        self.assertEqual(prev['requested_model'], 'openai/gpt-4.1')
        self.assertEqual(prev['requested_reasoning_effort'], 'high')
        self.assertEqual(prev['requested_service_tier'], 'priority')

        applied = wave1.set_bot_model('alpha', 'openrouter', 'openai/gpt-4.1', reasoning_effort='high', service_tier='priority', dry_run=False)
        self.assertTrue(applied['applied'])
        self.assertEqual(applied['actual_model'], 'openai/gpt-4.1')
        self.assertEqual(applied['effective_reasoning_effort'], 'high')
        self.assertEqual(applied['effective_service_tier'], 'priority')

        with self.assertRaises(bridge.BridgeError):
            wave1.set_bot_model('alpha', 'openrouter', 'openai/gpt-4.1', reasoning_effort='ultra', dry_run=True)
        with self.assertRaises(bridge.BridgeError):
            wave1.set_bot_model('alpha', 'openrouter', 'openai/gpt-4.1', service_tier='gold', dry_run=True)

    def test_set_session_model_reasoning_effort_and_gateway_confirmation(self):
        import wave4
        row = {'id': 'sess-1', 'model': 'openai/gpt-4.1-mini', 'model_config': {}}
        with mock.patch.object(wave4, 'ownership', return_value=(row, None)), \
             mock.patch.object(wave4, 'model_gate', return_value=None), \
             mock.patch.object(bridge, '_existing_key', return_value='hermes-test-key-1234567890'), \
             mock.patch.object(bridge, '_usable_key', return_value=True), \
             mock.patch.object(wave2, 'api', new=mock.AsyncMock(return_value={'session_id': 'sess-1', 'model': 'openai/gpt-4.1', 'reasoning_effort': 'high'})):
            res = asyncio.run(wave4.set_session_model('alpha', 'sess-1', 'openrouter', 'openai/gpt-4.1', dry_run=False, reasoning_effort='high', service_tier='flex'))
        self.assertEqual(res['status'], 'applied')
        self.assertEqual(res['requested_model'], 'openai/gpt-4.1')
        self.assertEqual(res['actual_model'], 'openai/gpt-4.1')
        self.assertEqual(res['gateway_supported']['reasoning_effort'], 'confirmed')
        self.assertEqual(res['gateway_supported']['service_tier'], 'unconfirmed')


if __name__ == '__main__':
    unittest.main()
