"""HBH-11 external heartbeat observation acceptance with disposable fixtures only."""
import asyncio
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import sqlite3
import stat
import unittest
from unittest import mock

from test_wave1 import Wave1Tests
import bridge as b
import external_heartbeat as eh
import wave1 as w
import wave2 as v


class ExternalHeartbeatTests(Wave1Tests):
    SECRET = 'SYNTHETIC_HEARTBEAT_SECRET_0001'
    OTHER_SECRET = 'SYNTHETIC_HEARTBEAT_SECRET_OTHER_9999'

    def setUp(self):
        super().setUp()
        for key in list(os.environ):
            if key.startswith('HERMES_HEARTBEAT_'):
                os.environ.pop(key, None)
        os.environ['HERMES_HEARTBEAT_SECRET_GW'] = self.SECRET

    @contextmanager
    def no_live(self):
        with (
            mock.patch.object(b, '_api', side_effect=AssertionError('live API call')) as api,
            mock.patch.object(b.httpx, 'AsyncClient', side_effect=AssertionError('network client')) as client,
            mock.patch.object(b.subprocess, 'run', side_effect=AssertionError('subprocess')) as run,
            mock.patch.object(b.subprocess, 'Popen', side_effect=AssertionError('subprocess')) as popen,
            mock.patch.object(b, '_run_hermes', side_effect=AssertionError('hermes boundary')) as hermes,
        ):
            yield dict(api=api, client=client, run=run, popen=popen, hermes=hermes)

    def snapshot(self, root=None):
        root = Path(root or self.root)
        result = {}
        for path in sorted(root.rglob('*')):
            rel = str(path.relative_to(root))
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode):
                result[rel] = ('link', os.readlink(path))
            elif stat.S_ISDIR(info.st_mode):
                result[rel] = ('dir', stat.S_IMODE(info.st_mode))
            else:
                result[rel] = ('file', path.read_bytes(), stat.S_IMODE(info.st_mode))
        return result

    def audit_rows(self):
        path = b.BASE / 'audit.jsonl'
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]

    def signed(self, observer='gw', state='healthy', observed_at=None, sequence=1,
               observation_id='', source='', secret=None):
        if observed_at is None:
            observed_at = w.now()
        if secret is None:
            secret = self.SECRET
        signature = eh.signature_for(
            secret, observer, state, observed_at, sequence, observation_id, source)
        return dict(observer=observer, state=state, observed_at=observed_at,
                    signature=signature, sequence=sequence,
                    observation_id=observation_id, source=source)

    def ingest(self, dry_run=False, **kwargs):
        args = self.signed(**kwargs)
        args['dry_run'] = dry_run
        return b.ingest_gateway_heartbeat_observation(**args)

    def raw_ingest(self, **kwargs):
        defaults = dict(observer='gw', state='healthy', observed_at=w.now(),
                        signature='0' * 64, sequence=1, observation_id='', source='',
                        dry_run=False)
        defaults.update(kwargs)
        return eh.ingest_gateway_heartbeat_observation(**defaults)

    def db_state(self):
        path = b.BASE / 'incidents.db'
        if not path.exists():
            return dict(observations=[], incidents=[], events=[], states=[])
        with sqlite3.connect(path) as db:
            db.row_factory = sqlite3.Row
            def rows(table):
                try:
                    return [dict(row) for row in db.execute('SELECT * FROM ' + table)]
                except sqlite3.Error:
                    return []
            return dict(
                observations=rows('external_heartbeats'),
                incidents=rows('incidents'),
                events=rows('incident_events'),
                states=rows('check_state'),
            )

    def db_dump(self):
        path = b.BASE / 'incidents.db'
        if not path.exists():
            return ''
        with sqlite3.connect('file:' + str(path) + '?mode=ro', uri=True) as db:
            tables = [row[0] for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
            data = {}
            for table in tables:
                data[table] = [list(row) for row in db.execute('SELECT * FROM "' + table + '"')]
        return json.dumps(data, default=str)

    def write_observers_file(self, data, mode=0o600):
        b.BASE.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = b.BASE / eh.OBSERVERS_FILE
        if path.is_symlink() or path.is_file():
            path.unlink()
        elif path.is_dir():
            path.rmdir()
        path.write_text(data if isinstance(data, str) else json.dumps(data))
        os.chmod(path, mode)
        return path

    def drop_env_secrets(self):
        for key in list(os.environ):
            if key.startswith('HERMES_HEARTBEAT_'):
                os.environ.pop(key, None)

    def make_store(self, path, rows=(), mode=0o600):
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        db = sqlite3.connect(path)
        try:
            db.executescript(eh.SCHEMA)
            now = w.now()
            epoch = datetime.fromisoformat(now).timestamp()
            for row in rows:
                values = dict(
                    observation_key='k-' + str(row.get('observer', 'x')),
                    observer='gw', source='', state='healthy', healthy=1,
                    observed_at=now, observed_epoch=epoch, sequence=1,
                    observation_id='obs-1', received_at=now, transition='',
                    incident_id=None)
                values.update(row)
                db.execute(
                    'INSERT INTO external_heartbeats (observation_key, observer, source, '
                    'state, healthy, observed_at, observed_epoch, sequence, observation_id, '
                    'received_at, transition, incident_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                    (values['observation_key'], values['observer'], values['source'],
                     values['state'], values['healthy'], values['observed_at'],
                     values['observed_epoch'], values['sequence'], values['observation_id'],
                     values['received_at'], values['transition'], values['incident_id']))
            db.commit()
        finally:
            db.close()
        os.chmod(path, mode)
        return path

    # ------------------------------------------------------------------
    # 1. Authentication and signing
    # ------------------------------------------------------------------
    def test_canonical_payload_and_signature_helper_contract(self):
        payload = eh.canonical_observation(
            ' gw ', ' Healthy ', ' 2026-12-15T00:00:00Z ', 7, ' obs-1 ', ' edge ')
        self.assertEqual(
            payload,
            '{"observation_id":"obs-1","observed_at":"2026-12-15T00:00:00Z",'
            '"observer":"gw","sequence":7,"source":"edge","state":"healthy"}')
        self.assertEqual(
            eh.canonical_observation('gw', 'OK', ' 2026-12-15T00:00:00Z '),
            '{"observation_id":"","observed_at":"2026-12-15T00:00:00Z",'
            '"observer":"gw","sequence":0,"source":"","state":"ok"}')
        expected = hmac.new(
            self.SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
        self.assertEqual(
            eh.signature_for(self.SECRET, ' gw ', ' Healthy ',
                             ' 2026-12-15T00:00:00Z ', 7, ' obs-1 ', ' edge '),
            expected)
        self.assertEqual(len(eh.signature_for(self.SECRET, 'gw', 'healthy', w.now())), 64)
        # Exactly sixteen characters is the minimum usable secret length.
        sixteen = 's' * 16
        self.assertEqual(
            eh.signature_for(sixteen, 'gw', 'healthy', '2026-12-15T00:00:00Z'),
            hmac.new(
                sixteen.encode(),
                eh.canonical_observation(
                    'gw', 'healthy', '2026-12-15T00:00:00Z').encode(),
                hashlib.sha256).hexdigest())
        for weak in (None, '', 'short', 's' * 15, 12345):
            with self.subTest(weak=weak):
                with self.assertRaisesRegex(b.BridgeError, 'missing or too weak'):
                    eh.signature_for(weak, 'gw', 'healthy', '2026-12-15T00:00:00Z')

    def test_env_secret_lookup_per_observer_shared_and_file_shapes(self):
        args = self.signed(observer='edge.gw-01')
        self.drop_env_secrets()
        os.environ['HERMES_HEARTBEAT_SECRET_EDGE_GW_01'] = self.SECRET
        result = b.ingest_gateway_heartbeat_observation(**args)
        self.assertTrue(result['accepted'])
        self.assertEqual(result['observer'], 'edge.gw-01')

        self.drop_env_secrets()
        os.environ['HERMES_HEARTBEAT_OBSERVER_SECRET'] = self.SECRET
        result = b.ingest_gateway_heartbeat_observation(**args)
        self.assertTrue(result['accepted'])

        # A configured but weak per-observer environment value fails closed and
        # must not silently fall back to the shared or file secret.
        os.environ['HERMES_HEARTBEAT_SECRET_EDGE_GW_01'] = 'too-short'
        for dry_run in (True, False):
            with self.subTest(weak_per_observer_dry_run=dry_run):
                with self.assertRaisesRegex(b.BridgeError, '^Observer authentication failed$'):
                    eh.ingest_gateway_heartbeat_observation(**dict(args, dry_run=dry_run))
        os.environ.pop('HERMES_HEARTBEAT_SECRET_EDGE_GW_01')
        os.environ['HERMES_HEARTBEAT_OBSERVER_SECRET'] = ''
        with self.assertRaisesRegex(b.BridgeError, '^Observer authentication failed$'):
            eh.ingest_gateway_heartbeat_observation(**dict(args, dry_run=False))
        os.environ.pop('HERMES_HEARTBEAT_OBSERVER_SECRET')

        # An unusable shared environment value also fails closed even when a
        # private observers file has a valid secret for this observer.
        self.write_observers_file({'observers': {'edge.gw-01': self.SECRET}})
        os.environ['HERMES_HEARTBEAT_OBSERVER_SECRET'] = 'too-short'
        with self.assertRaisesRegex(b.BridgeError, '^Observer authentication failed$'):
            eh.ingest_gateway_heartbeat_observation(**dict(args, dry_run=False))
        os.environ.pop('HERMES_HEARTBEAT_OBSERVER_SECRET')

        self.drop_env_secrets()
        self.write_observers_file({'observers': {'edge.gw-01': self.SECRET}})
        self.assertTrue(b.ingest_gateway_heartbeat_observation(**args)['accepted'])
        self.write_observers_file({'edge.gw-01': self.SECRET})
        self.assertTrue(b.ingest_gateway_heartbeat_observation(**args)['accepted'])
        self.assertFalse((b.BASE / 'incidents.db').exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

    def test_wrong_missing_weak_secret_and_wrong_signature_fail_closed(self):
        args = self.signed(observer='gw')
        # Missing secret.
        self.drop_env_secrets()
        with self.assertRaisesRegex(b.BridgeError, '^Observer authentication failed$'):
            eh.ingest_gateway_heartbeat_observation(**dict(args, dry_run=False))
        self.assertFalse(b.BASE.exists())
        # Weak secret (< 16 chars).
        os.environ['HERMES_HEARTBEAT_SECRET_GW'] = 'weak-secret'
        with self.assertRaisesRegex(b.BridgeError, '^Observer authentication failed$'):
            eh.ingest_gateway_heartbeat_observation(**dict(args, dry_run=True))
        self.assertFalse(b.BASE.exists())
        # Wrong secret.
        os.environ['HERMES_HEARTBEAT_SECRET_GW'] = self.OTHER_SECRET
        with self.assertRaisesRegex(b.BridgeError, '^Observer authentication failed$'):
            eh.ingest_gateway_heartbeat_observation(**dict(args, dry_run=False))
        self.assertFalse(b.BASE.exists())
        # Correct secret but wrong signatures / malformed signature values.
        os.environ['HERMES_HEARTBEAT_SECRET_GW'] = self.SECRET
        wrong = '0' * 64
        malformed = ['', 'abc', 'g' * 64, '0x' + 'a' * 62, 'a' * 65,
                     None, 123, ['a' * 64], {'sig': '0' * 64}]
        for signature in [wrong] + malformed:
            with self.subTest(signature=signature):
                with self.assertRaisesRegex(b.BridgeError, '^Observer authentication failed$'):
                    eh.ingest_gateway_heartbeat_observation(
                        **dict(args, signature=signature, dry_run=False))
        self.assertFalse(b.BASE.exists())
        # Preview and apply both require a signature.
        for dry_run in (True, False):
            with self.subTest(dry_run=dry_run):
                with self.assertRaisesRegex(b.BridgeError, '^Observer authentication failed$'):
                    eh.ingest_gateway_heartbeat_observation(
                        **dict(args, signature=wrong, dry_run=dry_run))
        self.assertFalse(b.BASE.exists())

    def test_tampered_fields_and_auth_fail_before_store_access(self):
        # Use a shared secret so both observer names resolve, proving the
        # observer field itself is bound by the HMAC.
        self.drop_env_secrets()
        os.environ['HERMES_HEARTBEAT_OBSERVER_SECRET'] = self.SECRET
        stamp = datetime.now(timezone.utc) - timedelta(hours=1)
        base = self.signed(observer='gw', state='healthy',
                           observed_at=stamp.isoformat(), sequence=5,
                           observation_id='obs-5', source='edge')
        mutations = dict(
            observer='gw-other',
            state='ok',
            observed_at=(stamp + timedelta(seconds=1)).isoformat(),
            sequence=6,
            observation_id='obs-6',
            source='other-edge',
        )
        with (
            mock.patch.object(eh.v, 'database', side_effect=AssertionError('database read/write')),
            mock.patch.object(eh, '_preview_store', side_effect=AssertionError('store read')),
        ):
            for field, value in mutations.items():
                for dry_run in (True, False):
                    with self.subTest(field=field, dry_run=dry_run):
                        tampered = dict(base)
                        tampered[field] = value
                        tampered['dry_run'] = dry_run
                        with self.assertRaisesRegex(
                                b.BridgeError, '^Observer authentication failed$'):
                            eh.ingest_gateway_heartbeat_observation(**tampered)
        # Signature with a mutated hex character fails too.
        bad = dict(base)
        bad['signature'] = ('f' if base['signature'][0] != 'f' else '0') + base['signature'][1:]
        bad['dry_run'] = False
        with self.assertRaisesRegex(b.BridgeError, '^Observer authentication failed$'):
            eh.ingest_gateway_heartbeat_observation(**bad)
        self.assertFalse(b.BASE.exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        # Wrapper raises the clear error and writes no heartbeat store; the
        # govern decorator only records a generic redacted error audit receipt.
        with self.assertRaisesRegex(b.BridgeError, '^Observer authentication failed$'):
            b.ingest_gateway_heartbeat_observation(
                **dict(base, signature='0' * 64, dry_run=False))
        self.assertFalse((b.BASE / 'incidents.db').exists())
        rows = self.audit_rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['action'], 'ingest_gateway_heartbeat_observation')
        self.assertEqual(rows[0]['outcome'], 'error')
        self.assertEqual(rows[0]['error'], 'Observer authentication failed')
        self.assertNotIn(self.SECRET, json.dumps(rows[0]))

    def test_observer_secret_file_permissions_symlink_hardlink_malformed_and_large(self):
        self.drop_env_secrets()
        args = self.signed(observer='gw')
        path = self.write_observers_file({'gw': self.SECRET})
        self.assertTrue(b.ingest_gateway_heartbeat_observation(**args)['accepted'])

        for mode in (0o640, 0o644, 0o604, 0o666):
            with self.subTest(mode=oct(mode)):
                os.chmod(path, mode)
                with self.assertRaisesRegex(
                        b.BridgeError, '^Observer authentication failed$'):
                    eh.ingest_gateway_heartbeat_observation(**dict(args, dry_run=False))
                self.assertFalse((b.BASE / 'incidents.db').exists())
                self.assertFalse((b.BASE / 'audit.jsonl').exists())
        os.chmod(path, 0o600)

        # Symlink to a private file is rejected via lstat.
        target = self.root / 'secret-target.json'
        target.write_text(json.dumps({'gw': self.SECRET}))
        os.chmod(target, 0o600)
        path.unlink()
        os.symlink(target, path)
        with self.assertRaisesRegex(b.BridgeError, '^Observer authentication failed$'):
            eh.ingest_gateway_heartbeat_observation(**dict(args, dry_run=False))
        self.assertFalse((b.BASE / 'incidents.db').exists())
        path.unlink()

        # Hard-linked file is rejected via nlink != 1.
        path.write_text(json.dumps({'gw': self.SECRET}))
        os.chmod(path, 0o600)
        link = self.root / 'observers-hardlink.json'
        os.link(path, link)
        with self.assertRaisesRegex(b.BridgeError, '^Observer authentication failed$'):
            eh.ingest_gateway_heartbeat_observation(**dict(args, dry_run=False))
        link.unlink()
        self.assertFalse((b.BASE / 'incidents.db').exists())

        # Non-regular path, oversized file, malformed JSON and non-object JSON.
        for kind, content in (
                ('directory', None),
                ('oversize', json.dumps({'gw': self.SECRET, 'pad': 'a' * 70000})),
                ('malformed', '{not json'),
                ('array', '[]')):
            with self.subTest(kind=kind):
                if path.is_dir():
                    path.rmdir()
                elif path.exists() or path.is_symlink():
                    path.unlink()
                if kind == 'directory':
                    path.mkdir()
                else:
                    path.write_text(content)
                    os.chmod(path, 0o600)
                with self.assertRaisesRegex(
                        b.BridgeError, '^Observer authentication failed$'):
                    eh.ingest_gateway_heartbeat_observation(**dict(args, dry_run=False))
                self.assertFalse((b.BASE / 'incidents.db').exists())
        if path.is_dir():
            path.rmdir()
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

    # ------------------------------------------------------------------
    # 2. Outage, dedupe and recovery flow
    # ------------------------------------------------------------------
    def test_outage_repeated_misses_dedupe_conflict_and_single_recovery(self):
        base = datetime.now(timezone.utc) - timedelta(seconds=60)
        def at(seq):
            return (base + timedelta(seconds=seq)).isoformat()

        healthy = self.ingest(state='healthy', observed_at=at(1), sequence=1,
                              observation_id='obs-1', source='edge')
        self.assertTrue(healthy['applied'])
        self.assertFalse(healthy['duplicate'])
        self.assertIsNone(healthy['transition']['event_type'])
        self.assertEqual(healthy['transition']['failure_count'], 0)
        self.assertEqual(healthy['transition']['state'], 'healthy')
        self.assertEqual(len(self.db_state()['observations']), 1)
        self.assertEqual(self.db_state()['events'], [])

        miss1 = self.ingest(state='missed', observed_at=at(2), sequence=2,
                            observation_id='obs-2', source='edge')
        self.assertTrue(miss1['applied'])
        self.assertIsNone(miss1['transition']['event_type'])
        self.assertEqual(miss1['transition']['failure_count'], 1)
        self.assertEqual(miss1['transition']['state'], 'degraded')
        self.assertEqual(self.db_state()['incidents'], [])
        self.assertEqual(self.db_state()['events'], [])

        miss2_args = self.signed(state='missed', observed_at=at(3), sequence=3,
                                 observation_id='obs-3', source='edge')
        miss2 = self.ingest(state='missed', observed_at=at(3), sequence=3,
                            observation_id='obs-3', source='edge')
        self.assertTrue(miss2['applied'])
        incident_id = miss2['transition']['incident_id']
        self.assertTrue(incident_id)
        self.assertEqual(miss2['transition']['event_type'], 'opened')
        self.assertEqual(miss2['transition']['failure_count'], 2)
        self.assertEqual(miss2['transition']['state'], 'open')
        self.assertEqual(miss2['incident']['id'], incident_id)
        self.assertEqual(miss2['incident']['state'], 'open')
        self.assertEqual(miss2['incident']['failure_count'], 2)
        state = self.db_state()
        self.assertEqual(len(state['incidents']), 1)
        self.assertEqual(state['incidents'][0]['id'], incident_id)
        self.assertEqual(state['incidents'][0]['state'], 'open')
        self.assertEqual(state['incidents'][0]['kind'], eh.KIND)
        self.assertEqual(len(state['events']), 1)
        self.assertEqual(state['events'][0]['event_type'], 'opened')
        self.assertEqual(state['events'][0]['incident_id'], incident_id)
        self.assertEqual(state['events'][0]['kind'], eh.KIND)
        self.assertEqual(state['events'][0]['bot'], '')
        subject = state['states'][0]
        self.assertEqual(subject['subject_key'], eh.SUBJECT_PREFIX + 'gw')
        self.assertEqual(subject['consecutive_failures'], 2)
        self.assertEqual(subject['open_incident_id'], incident_id)

        miss3 = self.ingest(state='missed', observed_at=at(4), sequence=4,
                            observation_id='obs-4', source='edge')
        self.assertTrue(miss3['applied'])
        self.assertIsNone(miss3['transition']['event_type'])
        self.assertEqual(miss3['transition']['failure_count'], 3)
        self.assertEqual(miss3['transition']['state'], 'open')
        self.assertEqual(miss3['incident']['id'], incident_id)
        self.assertEqual(miss3['incident']['failure_count'], 3)
        state = self.db_state()
        self.assertEqual(len(state['incidents']), 1)
        self.assertEqual(state['incidents'][0]['failure_count'], 3)
        self.assertEqual(len(state['events']), 1)

        # Exact duplicate replay is a no-op receipt with no audit/state change.
        before_replay = self.db_state()
        audit_before_replay = (b.BASE / 'audit.jsonl').read_bytes()
        replay = b.ingest_gateway_heartbeat_observation(**dict(miss2_args, dry_run=False))
        self.assertTrue(replay['duplicate'])
        self.assertFalse(replay['applied'])
        self.assertFalse(replay['would_record'])
        self.assertNotIn('audit', replay)
        self.assertEqual(replay['observation_key'], miss2['observation_key'])
        self.assertEqual(replay['transition']['event_type'], 'opened')
        self.assertEqual(replay['transition']['incident_id'], incident_id)
        self.assertEqual(self.db_state(), before_replay)
        self.assertEqual((b.BASE / 'audit.jsonl').read_bytes(), audit_before_replay)

        # Same observation_id with a different payload is a 409 conflict no-op.
        conflict_args = self.signed(state='healthy', observed_at=at(30), sequence=5,
                                    observation_id='obs-3', source='edge')
        conflict = b.ingest_gateway_heartbeat_observation(**conflict_args)
        self.assertEqual(conflict['code'], 'observation_conflict')
        self.assertEqual(conflict['http_status'], 409)
        self.assertFalse(conflict['applied'])
        self.assertFalse(conflict['accepted'])
        self.assertFalse(conflict['duplicate'])
        self.assertNotIn('audit', conflict)
        self.assertEqual(self.db_state(), before_replay)
        self.assertEqual((b.BASE / 'audit.jsonl').read_bytes(), audit_before_replay)

        # Recovery resolves the same incident exactly once.
        recovered = self.ingest(state='healthy', observed_at=at(5), sequence=6,
                                observation_id='obs-5', source='edge')
        self.assertTrue(recovered['applied'])
        self.assertEqual(recovered['transition']['event_type'], 'recovery')
        self.assertEqual(recovered['transition']['incident_id'], incident_id)
        self.assertEqual(recovered['transition']['failure_count'], 0)
        self.assertEqual(recovered['transition']['state'], 'resolved')
        self.assertEqual(recovered['incident']['id'], incident_id)
        self.assertEqual(recovered['incident']['state'], 'resolved')
        state = self.db_state()
        self.assertEqual(len(state['incidents']), 1)
        self.assertEqual(state['incidents'][0]['state'], 'resolved')
        self.assertEqual(len(state['events']), 2)
        self.assertEqual([event['event_type'] for event in state['events']],
                         ['opened', 'recovery'])
        self.assertEqual({event['incident_id'] for event in state['events']}, {incident_id})
        self.assertEqual(state['states'][0]['consecutive_failures'], 0)
        self.assertIsNone(state['states'][0]['open_incident_id'])

        healthy_again = self.ingest(state='healthy', observed_at=at(6), sequence=7,
                                    observation_id='obs-6', source='edge')
        self.assertTrue(healthy_again['applied'])
        self.assertIsNone(healthy_again['transition']['event_type'])
        self.assertEqual(healthy_again['transition']['failure_count'], 0)
        self.assertEqual(healthy_again['transition']['state'], 'healthy')
        state = self.db_state()
        self.assertEqual(len(state['observations']), 6)
        self.assertEqual(len(state['incidents']), 1)
        self.assertEqual([event['event_type'] for event in state['events']],
                         ['opened', 'recovery'])

        # Replaying the original opened observation after recovery is still a
        # no-op duplicate and keeps its historical incident reference/state.
        before_old_replay = self.db_state()
        audit_before_old_replay = (b.BASE / 'audit.jsonl').read_bytes()
        old_replay = b.ingest_gateway_heartbeat_observation(
            **dict(miss2_args, dry_run=False))
        self.assertTrue(old_replay['duplicate'])
        self.assertFalse(old_replay['applied'])
        self.assertEqual(old_replay['transition']['event_type'], 'opened')
        self.assertEqual(old_replay['transition']['state'], 'open')
        self.assertEqual(old_replay['transition']['incident_id'], incident_id)
        self.assertEqual(old_replay['incident']['id'], incident_id)
        self.assertEqual(old_replay['incident']['state'], 'resolved')
        self.assertEqual(self.db_state(), before_old_replay)
        self.assertEqual((b.BASE / 'audit.jsonl').read_bytes(),
                         audit_before_old_replay)

        listing = b.list_incidents(state='all')
        self.assertEqual(listing['count'], 1)
        self.assertEqual(len(listing['events']), 2)
        self.assertEqual([event['event_type'] for event in listing['events']],
                         ['opened', 'recovery'])
        self.assertEqual(b.list_incidents()['count'], 0)

        rows = self.audit_rows()
        self.assertEqual(len(rows), 6)
        self.assertEqual([row['outcome'] for row in rows],
                         ['healthy', 'missed', 'opened', 'missed', 'recovery', 'healthy'])
        self.assertTrue(all(row['action'] == 'ingest_gateway_heartbeat_observation'
                            for row in rows))
        self.assertTrue(all(row['tier'] == 'operate' for row in rows))
        for row in rows:
            self.assertNotIn(self.SECRET, json.dumps(row))
            self.assertNotIn('edge', row['error'])

    def test_second_outage_after_recovery_opens_new_incident_once(self):
        base = datetime.now(timezone.utc) - timedelta(seconds=120)
        def at(offset):
            return (base + timedelta(seconds=offset)).isoformat()

        first_open = self.ingest(state='missed', observed_at=at(1), sequence=1,
                                 observation_id='cycle1-miss-1', source='edge')
        self.assertIsNone(first_open['transition']['event_type'])
        self.assertEqual(first_open['transition']['state'], 'degraded')
        opened1 = self.ingest(state='missed', observed_at=at(2), sequence=2,
                              observation_id='cycle1-miss-2', source='edge')
        incident1 = opened1['transition']['incident_id']
        self.assertEqual(opened1['transition']['event_type'], 'opened')
        self.assertEqual(opened1['transition']['state'], 'open')
        self.assertTrue(incident1)

        recovered1 = self.ingest(state='healthy', observed_at=at(3), sequence=3,
                                 observation_id='cycle1-recovery', source='edge')
        self.assertEqual(recovered1['transition']['event_type'], 'recovery')
        self.assertEqual(recovered1['transition']['incident_id'], incident1)
        self.assertEqual(recovered1['transition']['state'], 'resolved')
        health_after1 = self.ingest(state='ok', observed_at=at(4), sequence=4,
                                    observation_id='cycle1-healthy', source='edge')
        self.assertIsNone(health_after1['transition']['event_type'])
        self.assertEqual(health_after1['transition']['state'], 'healthy')

        second_miss = self.ingest(state='down', observed_at=at(5), sequence=5,
                                  observation_id='cycle2-miss-1', source='edge')
        self.assertIsNone(second_miss['transition']['event_type'])
        self.assertEqual(second_miss['transition']['failure_count'], 1)
        opened2 = self.ingest(state='down', observed_at=at(6), sequence=6,
                              observation_id='cycle2-miss-2', source='edge')
        incident2 = opened2['transition']['incident_id']
        self.assertEqual(opened2['transition']['event_type'], 'opened')
        self.assertEqual(opened2['transition']['state'], 'open')
        self.assertTrue(incident2)
        self.assertNotEqual(incident2, incident1)
        further_miss = self.ingest(state='timeout', observed_at=at(7), sequence=7,
                                   observation_id='cycle2-miss-3', source='edge')
        self.assertIsNone(further_miss['transition']['event_type'])
        self.assertEqual(further_miss['transition']['failure_count'], 3)
        self.assertEqual(further_miss['transition']['state'], 'open')
        recovered2 = self.ingest(state='healthy', observed_at=at(8), sequence=8,
                                 observation_id='cycle2-recovery', source='edge')
        self.assertEqual(recovered2['transition']['event_type'], 'recovery')
        self.assertEqual(recovered2['transition']['incident_id'], incident2)
        self.assertEqual(recovered2['transition']['state'], 'resolved')

        state = self.db_state()
        self.assertEqual(len(state['incidents']), 2)
        self.assertEqual({row['state'] for row in state['incidents']}, {'resolved'})
        self.assertEqual([event['event_type'] for event in state['events']],
                         ['opened', 'recovery', 'opened', 'recovery'])
        self.assertEqual([event['incident_id'] for event in state['events']],
                         [incident1, incident1, incident2, incident2])
        self.assertEqual(len(self.audit_rows()), 8)

    def test_state_aliases_normalization_and_invalid_state_rejection(self):
        before = self.snapshot()
        for alias in ('healthy', 'up', 'ok', 'available', ' Healthy '):
            with self.subTest(healthy_alias=alias):
                result = self.ingest(state=alias, dry_run=True)
                self.assertTrue(result['healthy'])
                self.assertEqual(result['state'], 'healthy' if alias.strip().lower() == 'healthy' else alias.strip().lower())
        self.assertFalse(b.BASE.exists())
        self.assertEqual(self.snapshot(), before)
        for alias in ('unreachable', 'down', 'failed', 'unhealthy', 'missed',
                      'timeout', 'stale', ' DOWN '):
            with self.subTest(unhealthy_alias=alias):
                result = self.ingest(state=alias, dry_run=True)
                self.assertFalse(result['healthy'])
                self.assertEqual(result['state'], alias.strip().lower())
                self.assertEqual(result['transition']['failure_count'], 1)
                self.assertIsNone(result['transition']['event_type'])
        self.assertFalse(b.BASE.exists())
        for invalid in ('', 'unknown', 'up2', 'healthy unhealthy', 'a' * 33,
                        None, 123, ['healthy']):
            with self.subTest(invalid_state=invalid):
                with self.assertRaises(b.BridgeError):
                    self.raw_ingest(state=invalid, dry_run=True)
        self.assertFalse(b.BASE.exists())

        # Apply aliases and verify stored normalized values and transition.
        t = datetime.now(timezone.utc) - timedelta(seconds=20)
        args = self.signed(state='available', observed_at=t.isoformat(), sequence=1,
                           observation_id='alias-1')
        first = b.ingest_gateway_heartbeat_observation(**dict(args, dry_run=False))
        self.assertEqual(first['state'], 'available')
        self.assertTrue(first['healthy'])
        row = self.db_state()['observations'][0]
        self.assertEqual(row['state'], 'available')
        self.assertEqual(row['healthy'], 1)

        self.ingest(state='timeout', observed_at=(t + timedelta(seconds=1)).isoformat(),
                    sequence=2, observation_id='alias-2')
        opened = self.ingest(state='timeout', observed_at=(t + timedelta(seconds=2)).isoformat(),
                             sequence=3, observation_id='alias-3')
        self.assertEqual(opened['transition']['event_type'], 'opened')
        state = self.db_state()
        self.assertEqual([row['state'] for row in state['observations']],
                         ['available', 'timeout', 'timeout'])
        self.assertEqual([row['healthy'] for row in state['observations']], [1, 0, 0])
        self.assertEqual(state['incidents'][0]['state'], 'open')
        status = b.get_external_heartbeat_status('gw')
        self.assertEqual(status['observers'][0]['status'], 'unhealthy')
        self.assertEqual(status['observers'][0]['last_reported_state'], 'timeout')

    # ------------------------------------------------------------------
    # 3. Preview / apply / validation / audit
    # ------------------------------------------------------------------
    def test_default_preview_writes_nothing_and_predicts_next_transition(self):
        self.assertFalse(b.BASE.exists())
        before = self.snapshot()
        args = self.signed(state='healthy')
        preview = b.ingest_gateway_heartbeat_observation(**args)
        self.assertIs(preview['dry_run'], True)
        self.assertIs(preview['applied'], False)
        self.assertIs(preview['accepted'], True)
        self.assertIs(preview['would_record'], True)
        self.assertIs(preview['duplicate'], False)
        self.assertIsNone(preview['predicted_transition'])
        self.assertIsNone(preview['transition']['event_type'])
        self.assertEqual(preview['transition']['failure_count'], 0)
        self.assertEqual(preview['transition']['state'], 'healthy')
        self.assertEqual(preview['predicted_transition'], None)
        self.assertNotIn('audit', preview)
        self.assertFalse(b.BASE.exists())
        self.assertEqual(self.snapshot(), before)

        base = datetime.now(timezone.utc) - timedelta(seconds=30)
        self.ingest(state='healthy', observed_at=(base + timedelta(seconds=1)).isoformat(),
                    sequence=1, observation_id='p-1')
        store_before = self.snapshot()
        audit_before = (b.BASE / 'audit.jsonl').read_bytes()

        miss_preview = self.ingest(state='missed', observed_at=(base + timedelta(seconds=2)).isoformat(),
                                   sequence=2, observation_id='p-2', dry_run=True)
        self.assertIs(miss_preview['applied'], False)
        self.assertIs(miss_preview['would_record'], True)
        self.assertIsNone(miss_preview['predicted_transition'])
        self.assertEqual(miss_preview['transition']['failure_count'], 1)
        self.assertEqual(miss_preview['transition']['state'], 'degraded')
        self.assertEqual(self.snapshot(), store_before)
        self.assertEqual((b.BASE / 'audit.jsonl').read_bytes(), audit_before)

        self.ingest(state='missed', observed_at=(base + timedelta(seconds=2)).isoformat(),
                    sequence=2, observation_id='p-2')
        store_before = self.snapshot()
        audit_before = (b.BASE / 'audit.jsonl').read_bytes()
        second_preview = self.ingest(state='missed', observed_at=(base + timedelta(seconds=3)).isoformat(),
                                     sequence=3, observation_id='p-3', dry_run=True)
        self.assertIs(second_preview['applied'], False)
        self.assertIs(second_preview['would_record'], True)
        self.assertEqual(second_preview['predicted_transition'], 'opened')
        self.assertEqual(second_preview['transition']['event_type'], 'opened')
        self.assertEqual(second_preview['transition']['failure_count'], 2)
        self.assertEqual(second_preview['transition']['state'], 'open')
        self.assertIsNone(second_preview['transition']['incident_id'])
        self.assertEqual(self.snapshot(), store_before)
        self.assertEqual((b.BASE / 'audit.jsonl').read_bytes(), audit_before)

        opened = self.ingest(state='missed', observed_at=(base + timedelta(seconds=3)).isoformat(),
                             sequence=3, observation_id='p-3')
        incident_id = opened['transition']['incident_id']
        store_before = self.snapshot()
        audit_before = (b.BASE / 'audit.jsonl').read_bytes()
        recovery_preview = self.ingest(
            state='healthy', observed_at=(base + timedelta(seconds=4)).isoformat(),
            sequence=4, observation_id='p-4', dry_run=True)
        self.assertIs(recovery_preview['applied'], False)
        self.assertIs(recovery_preview['would_record'], True)
        self.assertEqual(recovery_preview['predicted_transition'], 'recovery')
        self.assertEqual(recovery_preview['transition']['event_type'], 'recovery')
        self.assertEqual(recovery_preview['transition']['incident_id'], incident_id)
        self.assertEqual(recovery_preview['transition']['failure_count'], 0)
        self.assertEqual(recovery_preview['transition']['state'], 'resolved')
        self.assertEqual(self.snapshot(), store_before)
        self.assertEqual((b.BASE / 'audit.jsonl').read_bytes(), audit_before)

        # Preview duplicate and preview conflict also write nothing.
        replay_args = self.signed(state='missed', observed_at=(base + timedelta(seconds=3)).isoformat(),
                                  sequence=3, observation_id='p-3')
        dup_preview = b.ingest_gateway_heartbeat_observation(**dict(replay_args, dry_run=True))
        self.assertIs(dup_preview['duplicate'], True)
        self.assertIs(dup_preview['applied'], False)
        self.assertIs(dup_preview['would_record'], False)
        self.assertEqual(dup_preview['transition']['event_type'], 'opened')
        self.assertEqual(dup_preview['transition']['state'], 'open')
        self.assertEqual(dup_preview['transition']['incident_id'], incident_id)
        self.assertEqual(dup_preview['incident']['id'], incident_id)
        self.assertEqual(dup_preview['incident']['state'], 'open')
        self.assertEqual(self.snapshot(), store_before)
        self.assertEqual((b.BASE / 'audit.jsonl').read_bytes(), audit_before)
        conflict_preview = b.ingest_gateway_heartbeat_observation(
            **dict(self.signed(state='healthy', observed_at=(base + timedelta(seconds=9)).isoformat(),
                               sequence=9, observation_id='p-3'), dry_run=True))
        self.assertEqual(conflict_preview['code'], 'observation_conflict')
        self.assertEqual(conflict_preview['http_status'], 409)
        self.assertIs(conflict_preview['applied'], False)
        self.assertIs(conflict_preview['accepted'], False)
        self.assertEqual(self.snapshot(), store_before)

    def test_apply_writes_observation_row_and_audit_receipt(self):
        observed_at = datetime.now(timezone.utc).isoformat()
        args = self.signed(state='healthy', observed_at=observed_at, sequence=12,
                           observation_id='obs-12', source='edge')
        result = b.ingest_gateway_heartbeat_observation(**dict(args, dry_run=False))
        self.assertIs(result['applied'], True)
        self.assertIs(result['dry_run'], False)
        self.assertIs(result['duplicate'], False)
        self.assertEqual(result['observation_key'],
                         hashlib.sha256(eh.canonical_observation(
                             'gw', 'healthy', observed_at, 12, 'obs-12', 'edge').encode()).hexdigest())
        self.assertEqual(result['audit'], dict(
            action='ingest_gateway_heartbeat_observation', tier='operate', outcome='healthy'))
        state = self.db_state()
        self.assertEqual(len(state['observations']), 1)
        row = state['observations'][0]
        self.assertEqual(row['observation_key'], result['observation_key'])
        self.assertEqual(row['observer'], 'gw')
        self.assertEqual(row['source'], 'edge')
        self.assertEqual(row['state'], 'healthy')
        self.assertEqual(row['healthy'], 1)
        self.assertEqual(row['observed_at'], observed_at)
        self.assertAlmostEqual(row['observed_epoch'],
                               datetime.fromisoformat(observed_at).timestamp(), places=6)
        self.assertEqual(row['sequence'], 12)
        self.assertEqual(row['observation_id'], 'obs-12')
        self.assertTrue(row['received_at'])
        self.assertEqual(row['transition'], '')
        self.assertIsNone(row['incident_id'])
        self.assertEqual(stat.S_IMODE((b.BASE / 'incidents.db').stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((b.BASE / 'audit.jsonl').stat().st_mode), 0o600)
        rows = self.audit_rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['action'], 'ingest_gateway_heartbeat_observation')
        self.assertEqual(rows[0]['tier'], 'operate')
        self.assertEqual(rows[0]['outcome'], 'healthy')
        self.assertEqual(rows[0]['error'], 'External observer gw reported healthy')
        self.assertNotIn(self.SECRET, json.dumps(result))
        self.assertNotIn(self.SECRET, self.db_dump())
        self.assertNotIn(self.SECRET, (b.BASE / 'audit.jsonl').read_text())

    def test_sequence_observed_at_source_observer_and_observation_id_validation(self):
        before = self.snapshot()
        # Sequence bounds and types.
        for bad_seq in (True, False, -1, 2 ** 63, 1.0, '1', None):
            with self.subTest(sequence=bad_seq):
                args = self.signed(sequence=bad_seq)
                with self.assertRaises(b.BridgeError):
                    self.raw_ingest(**args)
        for good_seq in (0, 2 ** 63 - 1):
            with self.subTest(valid_sequence=good_seq):
                self.assertTrue(self.raw_ingest(**self.signed(sequence=good_seq), dry_run=True)['accepted'])
        # Observed_at format, bounds and future skew.
        future = (datetime.now(timezone.utc) + timedelta(seconds=400)).isoformat()
        near_future = (datetime.now(timezone.utc) + timedelta(seconds=200)).isoformat()
        for bad_at in (None, 123, '', 'not-a-date', '2026-13-45T99:99:99Z',
                       'x' * 65, future):
            with self.subTest(observed_at=bad_at):
                args = self.signed()
                args['observed_at'] = bad_at
                with self.assertRaises(b.BridgeError):
                    self.raw_ingest(**args)
        with self.assertRaisesRegex(b.BridgeError, 'too far in the future'):
            self.raw_ingest(**self.signed(observed_at=future))
        self.assertTrue(
            self.raw_ingest(**self.signed(observed_at=near_future), dry_run=True)['accepted'])
        # Source bounds, types, controls and trimming.
        for bad_source in (123, ['edge'], 'a' * 129, 'edge\x00', 'edge\nnewline',
                           'edge\x7f', 'edge\u0085more', 'edge\u2028line',
                           'edge\u2029para', 'edge\u202eoverride', 'edge\ufeffbom',
                           'edge\ud800surrogate'):
            with self.subTest(source=bad_source):
                args = self.signed(source=bad_source)
                with self.assertRaises(b.BridgeError):
                    self.raw_ingest(**args)
        self.assertEqual(
            self.raw_ingest(**self.signed(source=None), dry_run=True)['source'], '')
        self.assertEqual(
            self.raw_ingest(**self.signed(source='  edge  '), dry_run=True)['source'], 'edge')
        # Observation id types, controls and lengths.
        for bad_id in (123, ['o'], 'bad id', '../escape', 'a' * 129, 'bad\nid'):
            with self.subTest(observation_id=bad_id):
                args = self.signed(observation_id=bad_id)
                with self.assertRaises(b.BridgeError):
                    self.raw_ingest(**args)
        self.assertTrue(
            self.raw_ingest(**self.signed(observation_id='obs-A_1:2.3'), dry_run=True)['accepted'])
        self.assertTrue(
            self.raw_ingest(**self.signed(observation_id=None), dry_run=True)['accepted'])
        # Observer format and bounds.
        for bad_observer in (None, 123, '', '-bad', 'bad observer', 'a' * 65,
                             'bad/name', 'bad\nname'):
            with self.subTest(observer=bad_observer):
                args = self.signed(observer=bad_observer)
                with self.assertRaises(b.BridgeError):
                    self.raw_ingest(**args)
        # dry_run must be a real boolean.
        for bad_dry in (1, 0, 'true', None):
            with self.subTest(dry_run=bad_dry):
                args = self.signed()
                with self.assertRaisesRegex(b.BridgeError, 'dry_run must be a boolean'):
                    self.raw_ingest(**dict(args, dry_run=bad_dry))
        # All rejected validation paths failed before touching the store.
        self.assertFalse(b.BASE.exists())
        self.assertEqual(self.snapshot(), before)

    def test_observed_at_naive_as_utc_and_offset_normalization(self):
        naive = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0) - timedelta(seconds=5)
        naive_text = naive.isoformat()
        args = self.signed(observer='gw', state='healthy', observed_at=naive_text,
                           sequence=1, observation_id='naive-1')
        first = b.ingest_gateway_heartbeat_observation(**dict(args, dry_run=False))
        expected = naive.replace(tzinfo=timezone.utc).isoformat()
        self.assertEqual(first['observed_at'], expected)
        row = self.db_state()['observations'][0]
        self.assertEqual(row['observed_at'], expected)
        status = b.get_external_heartbeat_status('gw')
        self.assertEqual(status['observers'][0]['last_observation_at'], expected)

        aware = (datetime.now(timezone.utc) - timedelta(seconds=2)).astimezone(
            timezone(timedelta(hours=2))).replace(microsecond=0)
        offset_text = aware.isoformat()
        second = self.ingest(observer='gw', state='healthy', observed_at=offset_text,
                             sequence=2, observation_id='offset-1')
        expected_utc = aware.astimezone(timezone.utc).isoformat()
        self.assertEqual(second['observed_at'], expected_utc)
        rows = self.db_state()['observations']
        self.assertEqual(rows[1]['observed_at'], expected_utc)

    def test_audit_only_on_apply_and_redaction_no_secret_or_raw_source(self):
        planted = ('edge Bearer srcbearer123 sk-srcsecret456 token=srctoken789 '
                   'password=srcpw123')
        tokens = ('srcbearer123', 'sk-srcsecret456', 'srctoken789', 'srcpw123')
        result = self.ingest(state='healthy', source=planted, observation_id='red-1')
        self.assertIn('[REDACTED]', result['source'])
        for token in tokens + (self.SECRET,):
            self.assertNotIn(token, json.dumps(result))
            self.assertNotIn(token, self.db_dump())
            self.assertNotIn(token, (b.BASE / 'audit.jsonl').read_text())
        row = self.db_state()['observations'][0]
        self.assertIn('[REDACTED]', row['source'])
        for token in tokens + (self.SECRET,):
            self.assertNotIn(token, row['source'])
        self.assertEqual(len(self.audit_rows()), 1)
        audit_text = (b.BASE / 'audit.jsonl').read_text()
        self.assertNotIn('edge', self.audit_rows()[0]['error'])

        # Preview of a new observation writes no audit receipt.
        audit_before = (b.BASE / 'audit.jsonl').read_bytes()
        preview = self.ingest(state='missed', source='edge planted token=previewtoken',
                              observation_id='red-2', dry_run=True)
        self.assertNotIn('audit', preview)
        self.assertEqual((b.BASE / 'audit.jsonl').read_bytes(), audit_before)

        # Duplicate replay writes no additional audit receipt.
        replay_args = self.signed(state='missed', source='edge planted token=previewtoken',
                                  observation_id='red-2')
        b.ingest_gateway_heartbeat_observation(**dict(replay_args, dry_run=False))
        audit_before = (b.BASE / 'audit.jsonl').read_bytes()
        replay = b.ingest_gateway_heartbeat_observation(**dict(replay_args, dry_run=False))
        self.assertTrue(replay['duplicate'])
        self.assertNotIn('audit', replay)
        self.assertEqual((b.BASE / 'audit.jsonl').read_bytes(), audit_before)

        # A rejected signature does not append an external audit receipt.
        bad = self.signed(state='healthy', observed_at=w.now(), observation_id='red-3')
        with self.assertRaisesRegex(b.BridgeError, '^Observer authentication failed$'):
            eh.ingest_gateway_heartbeat_observation(
                **dict(bad, signature='f' * 64, dry_run=False))
        self.assertEqual((b.BASE / 'audit.jsonl').read_bytes(), audit_before)

        # Status and stored state never leak the planted source tokens or secret.
        status = b.get_external_heartbeat_status('gw')
        self.assertIn('[REDACTED]', status['observers'][0]['source'])
        status_text = json.dumps(status)
        for token in tokens + (self.SECRET,):
            self.assertNotIn(token, status_text)
            self.assertNotIn(token, self.db_dump())

        # Secret loaded from the private observers file never leaks to DB/audit/output.
        self.write_observers_file({'observers': {'file-gw': self.SECRET}})
        file_result = self.ingest(observer='file-gw', state='healthy',
                                  observation_id='file-1', secret=self.SECRET)
        self.assertNotIn(self.SECRET, json.dumps(file_result))
        self.assertNotIn(self.SECRET, self.db_dump())
        self.assertNotIn(self.SECRET, (b.BASE / 'audit.jsonl').read_text())
        self.assertNotIn(self.SECRET, json.dumps(b.get_external_heartbeat_status()))
        for path in b.BASE.rglob('*'):
            if path.is_file() and path.name != eh.OBSERVERS_FILE:
                self.assertNotIn(self.SECRET, path.read_text(errors='replace'))

    # ------------------------------------------------------------------
    # 4. Staleness and silence status
    # ------------------------------------------------------------------
    def test_status_no_observations_missing_observer_and_no_writes(self):
        before = self.snapshot()
        with self.no_live():
            result = b.get_external_heartbeat_status()
            missing = b.get_external_heartbeat_status('ghost-gw')
        self.assertFalse(b.BASE.exists())
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(result['observers'], [])
        self.assertEqual(result['count'], 0)
        self.assertTrue(result['store_available'])
        self.assertEqual(result['stale_after_seconds'], 300)
        self.assertIn('Silence is never reported as healthy', result['note'])
        self.assertEqual(missing['count'], 1)
        entry = missing['observers'][0]
        self.assertEqual(entry['observer'], 'ghost-gw')
        self.assertFalse(entry['found'])
        self.assertEqual(entry['status'], 'unknown')
        self.assertIsNone(entry['healthy'])
        self.assertTrue(entry['stale'])
        self.assertEqual(entry['last_reported_state'], 'unknown')
        self.assertIsNone(entry['last_observation_at'])
        self.assertIsNone(entry['age_seconds'])
        self.assertEqual(entry['failure_count'], 0)
        self.assertIsNone(entry['last_good_at'])
        self.assertIsNone(entry['open_incident'])
        self.assertIn('silence is not reported as healthy', entry['reason'])
        self.assertTrue(entry['provenance']['store_available'])
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

    def test_status_fresh_unhealthy_old_silence_and_observer_filters(self):
        os.environ['HERMES_HEARTBEAT_OBSERVER_SECRET'] = self.SECRET
        # Fresh healthy alias.
        now = datetime.now(timezone.utc)
        self.ingest(observer='gw', state='ok', observed_at=now.isoformat(),
                    sequence=1, observation_id='fresh-1', source='edge')
        fresh = b.get_external_heartbeat_status('gw')['observers'][0]
        self.assertTrue(fresh['found'])
        self.assertEqual(fresh['status'], 'healthy')
        self.assertIs(fresh['healthy'], True)
        self.assertIs(fresh['stale'], False)
        self.assertEqual(fresh['last_reported_state'], 'ok')
        self.assertEqual(fresh['failure_count'], 0)
        self.assertIsNotNone(fresh['last_good_at'])
        self.assertEqual(fresh['reason'], '')

        # Fresh unhealthy.
        self.ingest(observer='gw-down', state='timeout', observed_at=now.isoformat(),
                    sequence=1, observation_id='down-1', secret=self.SECRET)
        down = b.get_external_heartbeat_status('gw-down')['observers'][0]
        self.assertEqual(down['status'], 'unhealthy')
        self.assertIs(down['healthy'], False)
        self.assertIs(down['stale'], False)
        self.assertEqual(down['last_reported_state'], 'timeout')
        self.assertEqual(down['failure_count'], 1)
        self.assertIsNone(down['open_incident'])

        # Old healthy observation beyond stale threshold becomes unknown silence.
        old = (now - timedelta(seconds=400)).isoformat()
        self.ingest(observer='gw-old', state='available', observed_at=old,
                    sequence=1, observation_id='old-1', secret=self.SECRET)
        stale = b.get_external_heartbeat_status('gw-old')['observers'][0]
        self.assertTrue(stale['found'])
        self.assertEqual(stale['status'], 'unknown')
        self.assertIsNone(stale['healthy'])
        self.assertIs(stale['stale'], True)
        self.assertEqual(stale['last_reported_state'], 'available')
        self.assertEqual(stale['last_observation_at'], old)
        self.assertGreaterEqual(stale['age_seconds'], 400)
        self.assertIn('silence is not reported as healthy', stale['reason'])
        self.assertNotIn('healthy', stale['reason'].replace(
            'silence is not reported as healthy', ''))
        allowed_longer = b.get_external_heartbeat_status(
            'gw-old', stale_after_seconds=600)['observers'][0]
        self.assertEqual(allowed_longer['status'], 'healthy')
        self.assertIs(allowed_longer['healthy'], True)
        self.assertIs(allowed_longer['stale'], False)

        # Old unhealthy is never reported healthy.
        self.ingest(observer='gw-old-down', state='missed', observed_at=old,
                    sequence=1, observation_id='old-down-1', secret=self.SECRET)
        old_down = b.get_external_heartbeat_status('gw-old-down')['observers'][0]
        self.assertEqual(old_down['status'], 'unknown')
        self.assertIsNone(old_down['healthy'])
        self.assertIs(old_down['stale'], True)
        self.assertEqual(old_down['last_reported_state'], 'missed')
        self.assertIn('silence is not reported as healthy', old_down['reason'])

        # All observers, sorted; filtering returns only requested observer.
        status = b.get_external_heartbeat_status()
        self.assertEqual([entry['observer'] for entry in status['observers']],
                         ['gw', 'gw-down', 'gw-old', 'gw-old-down'])
        self.assertEqual(status['count'], 4)
        filtered = b.get_external_heartbeat_status('gw-down')
        self.assertEqual([entry['observer'] for entry in filtered['observers']], ['gw-down'])
        self.assertEqual(filtered['count'], 1)
        unknown = b.get_external_heartbeat_status('missing-gw')
        self.assertEqual(unknown['count'], 1)
        self.assertFalse(unknown['observers'][0]['found'])
        self.assertEqual(unknown['observers'][0]['status'], 'unknown')

    def test_status_stale_threshold_edge_and_invalid_parameters(self):
        observed_dt = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=10)
        self.ingest(observer='gw', state='healthy', observed_at=observed_dt.isoformat(),
                    sequence=1, observation_id='edge-1')
        real_datetime = datetime
        def fixed_status(fixed):
            class FixedDatetime(real_datetime):
                @classmethod
                def now(cls, tz=None):
                    return fixed.astimezone(tz) if tz is not None else fixed.replace(tzinfo=None)
            with mock.patch.object(eh, 'datetime', FixedDatetime):
                return b.get_external_heartbeat_status('gw', stale_after_seconds=300)

        at_threshold = fixed_status(observed_dt + timedelta(seconds=300))
        entry = at_threshold['observers'][0]
        self.assertEqual(entry['age_seconds'], 300.0)
        self.assertEqual(entry['status'], 'healthy')
        self.assertIs(entry['healthy'], True)
        self.assertIs(entry['stale'], False)
        just_over = fixed_status(observed_dt + timedelta(seconds=300, milliseconds=1))
        entry = just_over['observers'][0]
        self.assertEqual(entry['age_seconds'], 300.001)
        self.assertEqual(entry['status'], 'unknown')
        self.assertIsNone(entry['healthy'])
        self.assertIs(entry['stale'], True)
        self.assertEqual(entry['last_reported_state'], 'healthy')
        self.assertIn('silence is not reported as healthy', entry['reason'])

        # Invalid stale_after_seconds and observer values fail closed read-only.
        before = self.snapshot()
        audit_before = (b.BASE / 'audit.jsonl').read_bytes()
        for bad in (0, -1, True, 300.0, '300', None, eh.MAX_STATUS_AGE_SECONDS + 1):
            with self.subTest(stale_after_seconds=bad):
                with self.assertRaisesRegex(b.BridgeError, 'stale_after_seconds'):
                    b.get_external_heartbeat_status(stale_after_seconds=bad)
        for bad_observer in (None, 123, 'bad observer', 'a' * 65, '../bad', '-bad'):
            with self.subTest(observer=bad_observer):
                with self.assertRaisesRegex(b.BridgeError, 'Invalid observer id'):
                    b.get_external_heartbeat_status(bad_observer)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual((b.BASE / 'audit.jsonl').read_bytes(), audit_before)

    def test_status_observer_list_bounded_and_read_only(self):
        b.BASE.mkdir(parents=True, exist_ok=True, mode=0o700)
        with v.database('incidents') as db:
            db.executescript(eh.SCHEMA)
            stamp = w.now()
            epoch = datetime.fromisoformat(stamp).timestamp()
            for index in range(205):
                db.execute(
                    'INSERT INTO external_heartbeats (observation_key, observer, source, '
                    'state, healthy, observed_at, observed_epoch, sequence, observation_id, '
                    'received_at, transition, incident_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                    ('key-%d' % index, 'obs-%03d' % index, '', 'healthy', 1,
                     stamp, epoch, index, 'obs-%d' % index, stamp, '', None))
        before = self.snapshot()
        assert not (b.BASE / 'audit.jsonl').exists()
        with self.no_live():
            result = b.get_external_heartbeat_status()
            single = b.get_external_heartbeat_status('obs-100')
            absent = b.get_external_heartbeat_status('obs-999')
        self.assertEqual(result['count'], eh.MAX_OBSERVERS)
        self.assertEqual(len(result['observers']), eh.MAX_OBSERVERS)
        names = [entry['observer'] for entry in result['observers']]
        self.assertEqual(names, sorted(names))
        self.assertEqual(len(set(names)), eh.MAX_OBSERVERS)
        self.assertTrue(all(entry['status'] == 'healthy' for entry in result['observers']))
        self.assertEqual(single['count'], 1)
        self.assertEqual(single['observers'][0]['observer'], 'obs-100')
        self.assertTrue(single['observers'][0]['found'])
        self.assertEqual(absent['count'], 1)
        self.assertFalse(absent['observers'][0]['found'])
        self.assertEqual(absent['observers'][0]['status'], 'unknown')
        self.assertEqual(self.snapshot(), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

    def test_status_read_only_preview_and_get_preserve_store(self):
        self.ingest(observer='gw', state='healthy', observation_id='ro-1')
        path = b.BASE / 'incidents.db'
        before = self.snapshot()
        audit_before = (b.BASE / 'audit.jsonl').read_bytes()
        with self.no_live():
            status = b.get_external_heartbeat_status()
            preview = self.ingest(observer='gw', state='missed',
                                  observation_id='ro-2', dry_run=True)
        self.assertTrue(status['observers'][0]['healthy'])
        self.assertFalse(preview['applied'])
        self.assertEqual(self.snapshot(), before)
        self.assertEqual((b.BASE / 'audit.jsonl').read_bytes(), audit_before)

        # Read-only database permissions still allow status/preview and never write.
        os.chmod(path, 0o400)
        self.addCleanup(lambda: path.chmod(0o600) if path.exists() else None)
        before = self.snapshot()
        audit_before = (b.BASE / 'audit.jsonl').read_bytes()
        with self.no_live():
            status = b.get_external_heartbeat_status('gw')
            preview = self.ingest(observer='gw', state='missed',
                                  observation_id='ro-3', dry_run=True)
        self.assertTrue(status['store_available'])
        self.assertTrue(status['observers'][0]['healthy'])
        self.assertFalse(preview['applied'])
        self.assertEqual(self.snapshot(), before)
        self.assertEqual((b.BASE / 'audit.jsonl').read_bytes(), audit_before)

    def test_status_malformed_untrusted_and_symlink_store_degrades_without_leak(self):
        planted = 'Bearer planted-leak-token'
        row = dict(observer='gw', source=planted, state='healthy', healthy=1)
        for case in ('malformed', 'symlink', 'world-readable', 'hardlink'):
            with self.subTest(case=case):
                case_dir = self.root / ('case-' + case)
                case_dir.mkdir(mode=0o700)
                store = case_dir / 'incidents.db'
                if case == 'malformed':
                    store.write_bytes(b'not a sqlite database')
                    os.chmod(store, 0o600)
                elif case == 'symlink':
                    target = self.root / 'outside-target.db'
                    self.make_store(target, [row], mode=0o600)
                    os.symlink(target, store)
                elif case == 'world-readable':
                    self.make_store(store, [row], mode=0o644)
                else:
                    self.make_store(store, [row], mode=0o600)
                    os.link(store, self.root / 'outside-hardlink.db')
                before = self.snapshot(case_dir)
                with mock.patch.object(b, 'BASE', case_dir):
                    with self.no_live():
                        result = b.get_external_heartbeat_status('gw')
                        everything = b.get_external_heartbeat_status()
                self.assertFalse(result['store_available'])
                self.assertEqual(result['count'], 1)
                entry = result['observers'][0]
                self.assertEqual(entry['status'], 'unknown')
                self.assertIsNone(entry['healthy'])
                self.assertIs(entry['stale'], True)
                self.assertFalse(entry['found'])
                self.assertIn('unavailable', entry['reason'].lower())
                self.assertFalse(entry['provenance']['store_available'])
                self.assertFalse(everything['store_available'])
                self.assertEqual(everything['observers'], [])
                self.assertEqual(everything['count'], 0)
                self.assertIn('unavailable', everything['store_note'].lower())
                text = json.dumps(result) + json.dumps(everything)
                self.assertNotIn(planted, text)
                self.assertNotIn('planted-leak-token', text)
                self.assertEqual(self.snapshot(case_dir), before)
                self.assertFalse((case_dir / 'audit.jsonl').exists())

    def test_status_corrupt_rows_types_and_future_timestamps_never_healthy(self):
        now = datetime.now(timezone.utc)
        stamp = now.isoformat()
        epoch = now.timestamp()
        old_dt = now - timedelta(seconds=900)
        future_dt = now + timedelta(seconds=3600)
        planted = 'Bearer planted-row-token'
        rows = [
            dict(observer='bad-at', observation_key='k-bad-at',
                 observed_at='not-a-date', observed_epoch=epoch, healthy=1),
            dict(observer='bad-type', observation_key='k-bad-type',
                 observed_at=stamp, observed_epoch='not-a-number', healthy=1),
            dict(observer='mismatch', observation_key='k-mismatch',
                 observed_at=old_dt.isoformat(), observed_epoch=epoch, healthy=1),
            dict(observer='future', observation_key='k-future',
                 observed_at=future_dt.isoformat(),
                 observed_epoch=future_dt.timestamp(), healthy=1),
            dict(observer='huge', observation_key='k-huge',
                 source=('a' * 5000) + ' ' + planted,
                 state=planted, observed_at=stamp, observed_epoch=epoch, healthy=1),
        ]
        self.make_store(b.BASE / 'incidents.db', rows, mode=0o600)
        before = self.snapshot()
        result = b.get_external_heartbeat_status()
        self.assertTrue(result['store_available'])
        by_name = {entry['observer']: entry for entry in result['observers']}
        self.assertEqual(set(by_name), {'bad-at', 'bad-type', 'mismatch', 'future', 'huge'})
        for name in ('bad-at', 'bad-type', 'mismatch'):
            with self.subTest(name=name):
                entry = by_name[name]
                self.assertEqual(entry['status'], 'unknown')
                self.assertIsNone(entry['healthy'])
                self.assertTrue(entry['stale'])
                self.assertEqual(entry['reason'], eh.UNREADABLE_REASON)
                self.assertIsNone(entry['age_seconds'])
        future = by_name['future']
        self.assertEqual(future['status'], 'unknown')
        self.assertIsNone(future['healthy'])
        self.assertTrue(future['stale'])
        self.assertEqual(future['reason'], eh.FUTURE_REASON)
        huge = by_name['huge']
        self.assertEqual(huge['source'], '')
        self.assertNotIn('planted-row-token', huge['last_reported_state'])
        self.assertEqual(huge['status'], 'healthy')
        self.assertNotIn('planted-row-token', json.dumps(result))
        self.assertEqual(self.snapshot(), before)

    def test_corrupt_schema_and_store_states_fail_closed_read_preview_apply(self):
        cases = []
        b.BASE.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = b.BASE / 'incidents.db'
        # Malicious/incomplete external table schema.
        db = sqlite3.connect(path)
        try:
            db.execute('CREATE TABLE external_heartbeats (observation_key TEXT PRIMARY KEY)')
            db.commit()
        finally:
            db.close()
        os.chmod(path, 0o600)
        cases.append(('incomplete-schema', b.BASE))
        # Valid tables but a trigger that could tamper with incident state.
        trig_dir = self.root / 'case-trigger'
        trig_dir.mkdir(mode=0o700)
        trig_path = trig_dir / 'incidents.db'
        with mock.patch.object(b, 'BASE', trig_dir):
            with v.database('incidents') as db:
                db.executescript(eh.SCHEMA)
                db.execute(
                    'CREATE TRIGGER evil_heartbeat AFTER INSERT ON external_heartbeats '
                    'BEGIN UPDATE check_state SET consecutive_failures=0; END')
        os.chmod(trig_path, 0o600)
        cases.append(('trigger', trig_dir))
        args = self.signed(observer='gw', state='healthy', observation_id='corrupt-1')
        for name, case_dir in cases:
            with self.subTest(case=name):
                with mock.patch.object(b, 'BASE', case_dir):
                    before = self.snapshot(case_dir)
                    status = b.get_external_heartbeat_status()
                    self.assertFalse(status['store_available'])
                    self.assertIn('unavailable', status['store_note'].lower())
                    with self.assertRaisesRegex(
                            b.BridgeError, '^External heartbeat store is unavailable$'):
                        eh.ingest_gateway_heartbeat_observation(
                            **dict(args, dry_run=True))
                    with self.assertRaisesRegex(
                            b.BridgeError, '^External heartbeat store is unavailable$'):
                        eh.ingest_gateway_heartbeat_observation(
                            **dict(args, dry_run=False))
                    self.assertEqual(self.snapshot(case_dir), before)
                    self.assertFalse((case_dir / 'audit.jsonl').exists())

        # Corrupt check_state field types fail closed on apply and degrade on read.
        bad_dir = self.root / 'case-bad-state'
        bad_dir.mkdir(mode=0o700)
        bad_path = bad_dir / 'incidents.db'
        with mock.patch.object(b, 'BASE', bad_dir):
            with v.database('incidents') as db:
                db.executescript(eh.SCHEMA)
                stamp = w.now()
                db.execute(
                    'INSERT INTO check_state VALUES (?,?,?,?,?,?,?)',
                    (eh.SUBJECT_PREFIX + 'gw', '', eh.KIND, 'not-an-int', stamp, stamp, None))
                db.execute(
                    'INSERT INTO external_heartbeats (observation_key, observer, source, '
                    'state, healthy, observed_at, observed_epoch, sequence, observation_id, '
                    'received_at, transition, incident_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                    ('manual-key', 'gw', '', 'healthy', 1, stamp,
                     datetime.fromisoformat(stamp).timestamp(), 1, 'manual-1', stamp, '', None))
        os.chmod(bad_path, 0o600)
        with mock.patch.object(b, 'BASE', bad_dir):
            status = b.get_external_heartbeat_status('gw')
            self.assertTrue(status['store_available'])
            self.assertEqual(status['observers'][0]['failure_count'], 0)
            before = self.snapshot(bad_dir)
            with self.assertRaisesRegex(
                    b.BridgeError, '^External heartbeat store is unavailable$'):
                eh.ingest_gateway_heartbeat_observation(
                    **dict(args, dry_run=False))
            self.assertEqual(self.snapshot(bad_dir), before)
            self.assertFalse((bad_dir / 'audit.jsonl').exists())

    # ------------------------------------------------------------------
    # 5. Policy, tiers, scope and security
    # ------------------------------------------------------------------
    def test_ingest_requires_operate_tier_and_denies_without_disclosure(self):
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'],
                    allowed_models=['new/*', 'old/*'])
        args = self.signed(observer='gw', state='healthy',
                           source='Bearer tier-secret-token')
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: operate'):
            b.ingest_gateway_heartbeat_observation(**dict(args, dry_run=False))
        self.assertFalse((b.BASE / 'incidents.db').exists())
        self.assertFalse(b.BASE.joinpath('external_heartbeats').exists())
        # The govern decorator records the denied operate call as a generic
        # error audit receipt; external_heartbeat wrote no observation store/audit.
        rows = self.audit_rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['action'], 'ingest_gateway_heartbeat_observation')
        self.assertEqual(rows[0]['tier'], 'operate')
        self.assertEqual(rows[0]['outcome'], 'error')
        self.assertNotIn('tier-secret-token', json.dumps(rows))
        self.assertNotIn(self.SECRET, json.dumps(rows))
        # Read tier is still allowed for status.
        status = b.get_external_heartbeat_status()
        self.assertTrue(status['policy_active'])
        self.assertEqual(status['count'], 0)
        self.assertEqual(status['observers'], [])

        # With operate allowed, ingest applies and policy_active is reported.
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read', 'operate', 'admin'],
                    allowed_models=['new/*', 'old/*'])
        allowed = b.ingest_gateway_heartbeat_observation(**dict(args, dry_run=False))
        self.assertTrue(allowed['applied'])
        self.assertTrue(allowed['policy_active'])
        self.assertTrue((b.BASE / 'incidents.db').exists())

    def test_get_requires_read_tier(self):
        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'],
                    allowed_models=['new/*', 'old/*'])
        before = self.snapshot()
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: read'):
            b.get_external_heartbeat_status()
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: read'):
            b.get_external_heartbeat_status('gw')
        self.assertEqual(self.snapshot(), before)
        self.assertFalse((b.BASE / 'incidents.db').exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'],
                    allowed_models=['new/*', 'old/*'])
        result = b.get_external_heartbeat_status()
        self.assertTrue(result['policy_active'])
        self.assertEqual(result['count'], 0)
        self.assertTrue(result['store_available'])
        self.assertFalse((b.BASE / 'incidents.db').exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

    def test_policy_observer_allowlist_union_and_denied_no_leak(self):
        self.drop_env_secrets()
        os.environ['HERMES_HEARTBEAT_OBSERVER_SECRET'] = self.SECRET
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read', 'operate', 'admin'],
                    allowed_models=['new/*', 'old/*'], allowed_observers=['obs-a'])
        a_result = self.ingest(observer='obs-a', state='healthy', observation_id='a-1')
        self.assertTrue(a_result['applied'])
        self.assertTrue(a_result['policy_active'])
        denied = self.signed(observer='obs-b', state='healthy', source='Bearer denied-token')
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies access to this observer'):
            b.ingest_gateway_heartbeat_observation(**dict(denied, dry_run=True))
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies access to this observer'):
            b.ingest_gateway_heartbeat_observation(**dict(denied, dry_run=False))
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies access to this observer'):
            b.get_external_heartbeat_status('obs-b')
        self.assertNotIn('denied-token', json.dumps(self.audit_rows()))
        self.assertEqual(self.db_state()['observations'][0]['observer'], 'obs-a')
        status = b.get_external_heartbeat_status()
        self.assertEqual([entry['observer'] for entry in status['observers']], ['obs-a'])
        self.assertEqual(status['policy_scope'], 'observer_allowlist')
        # The denied observer never appears in the list.
        self.assertEqual(json.dumps(status).count('obs-b'), 0)

        # allowed_sources and heartbeat_observers are unioned with allowed_observers.
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read', 'operate', 'admin'],
                    allowed_models=['new/*', 'old/*'], allowed_observers=['obs-a'],
                    heartbeat_observers=['obs-c'])
        self.assertTrue(self.ingest(observer='obs-c', state='healthy',
                                    observation_id='c-1')['applied'])
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies access to this observer'):
            self.ingest(observer='obs-b', state='healthy', observation_id='b-1')
        status = b.get_external_heartbeat_status()
        self.assertEqual([entry['observer'] for entry in status['observers']],
                         ['obs-a', 'obs-c'])

        self.policy(allowed_bots=['alpha'], allowed_tiers=['read', 'operate', 'admin'],
                    allowed_models=['new/*', 'old/*'], allowed_observers=['obs-a'],
                    heartbeat_observers=['obs-c'], allowed_sources=['obs-b'])
        self.assertTrue(self.ingest(observer='obs-b', state='healthy',
                                    observation_id='b-2')['applied'])
        status = b.get_external_heartbeat_status()
        self.assertEqual([entry['observer'] for entry in status['observers']],
                         ['obs-a', 'obs-b', 'obs-c'])
        self.assertEqual(b.get_external_heartbeat_status('obs-b')['count'], 1)

        # Empty list is a valid closed scope.
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read', 'operate', 'admin'],
                    allowed_models=['new/*', 'old/*'], allowed_observers=[])
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies access to this observer'):
            self.ingest(observer='obs-a', state='healthy', observation_id='a-2')
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies access to this observer'):
            b.get_external_heartbeat_status('obs-a')
        self.assertEqual(b.get_external_heartbeat_status()['observers'], [])

    def test_policy_malformed_observer_lists_fail_closed(self):
        bad_policies = (
            {'allowed_observers': 'obs-a'},
            {'allowed_observers': ['bad observer']},
            {'allowed_observers': [123]},
            {'heartbeat_observers': {'obs-a': True}},
            {'allowed_sources': ['ok', 'bad/name']},
            {'allowed_observers': None},
            {'allowed_observers': ['obs-%d' % i for i in range(501)]},
        )
        args = self.signed(observer='gw', state='healthy', source='Bearer hidden-token')
        for bad in bad_policies:
            with self.subTest(policy=bad):
                self.policy(allowed_bots=['alpha'], allowed_tiers=['read', 'operate', 'admin'],
                            allowed_models=['new/*', 'old/*'], **bad)
                before = self.snapshot()
                with self.assertRaisesRegex(b.BridgeError, 'Invalid policy file; access denied'):
                    eh.ingest_gateway_heartbeat_observation(**dict(args, dry_run=True))
                with self.assertRaisesRegex(b.BridgeError, 'Invalid policy file; access denied'):
                    eh.ingest_gateway_heartbeat_observation(**dict(args, dry_run=False))
                with self.assertRaisesRegex(b.BridgeError, 'Invalid policy file; access denied'):
                    b.get_external_heartbeat_status('gw')
                with self.assertRaisesRegex(b.BridgeError, 'Invalid policy file; access denied'):
                    b.get_external_heartbeat_status()
                self.assertEqual(self.snapshot(), before)
                self.assertFalse((b.BASE / 'incidents.db').exists())
                self.assertFalse((b.BASE / 'audit.jsonl').exists())

    def test_policy_absent_still_requires_hmac(self):
        self.assertFalse((b.BASE / 'policy.json').exists())
        args = self.signed(observer='gw', state='healthy', source='edge')
        for signature in ('0' * 64, '', None, 123):
            with self.subTest(signature=signature):
                with self.assertRaisesRegex(b.BridgeError, 'Observer authentication failed'):
                    eh.ingest_gateway_heartbeat_observation(
                        **dict(args, signature=signature, dry_run=False))
        self.assertFalse(b.BASE.exists())
        preview = b.ingest_gateway_heartbeat_observation(**args)
        self.assertTrue(preview['accepted'])
        self.assertFalse(preview['policy_active'])
        with self.no_live():
            status = b.get_external_heartbeat_status()
        self.assertFalse(status['policy_active'])
        self.assertFalse(b.BASE.exists())

    def test_no_live_network_or_subprocess_calls(self):
        live_args = self.signed(observer='gw', state='healthy', observation_id='live-1')
        with self.no_live() as mocks:
            preview = self.ingest(observer='gw', state='healthy', dry_run=True)
            applied = b.ingest_gateway_heartbeat_observation(**dict(live_args, dry_run=False))
            replay = b.ingest_gateway_heartbeat_observation(**dict(live_args, dry_run=False))
            status = b.get_external_heartbeat_status()
        self.assertTrue(preview['accepted'])
        self.assertTrue(applied['applied'])
        self.assertTrue(replay['duplicate'])
        self.assertEqual(status['count'], 1)
        for name, mock_obj in mocks.items():
            self.assertEqual(mock_obj.call_count, 0, name)
        self.assertEqual(self.native_mock.call_count, 0)

    def test_input_bounds_and_large_secret_file_fail_closed(self):
        before = self.snapshot()
        # Huge or corrupt inputs are rejected before any store access.
        huge_source = 'a' * 129
        huge_id = 'a' * 129
        oversized_policy = {'allowed_observers': ['o%d' % i for i in range(501)]}
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read', 'operate', 'admin'],
                    allowed_models=['new/*', 'old/*'], **oversized_policy)
        with self.assertRaisesRegex(b.BridgeError, 'Invalid policy file; access denied'):
            eh.ingest_gateway_heartbeat_observation(
                **dict(self.signed(), dry_run=True))
        # Reset to a clean fixture for direct input-bound checks.
        (b.BASE / 'policy.json').unlink()
        before = self.snapshot()
        for kwargs in (
                dict(observer='a' * 65, signature='0' * 64),
                dict(source=huge_source, signature='0' * 64),
                dict(observation_id=huge_id, signature='0' * 64),
                dict(observed_at='x' * 65, signature='0' * 64),
                dict(signature='a' * 4096),
                dict(state='unknown'),
                dict(sequence=2 ** 63)):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(b.BridgeError):
                    self.raw_ingest(**kwargs)
        self.assertEqual(self.snapshot(), before)

        # Oversized observer secret file also fails closed before store creation.
        self.drop_env_secrets()
        self.write_observers_file({'gw': self.SECRET, 'pad': 'a' * 70000})
        with self.assertRaisesRegex(b.BridgeError, '^Observer authentication failed$'):
            eh.ingest_gateway_heartbeat_observation(
                **dict(self.signed(), dry_run=False))
        self.assertFalse((b.BASE / 'incidents.db').exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

    # ------------------------------------------------------------------
    # 6. MCP catalog and schemas
    # ------------------------------------------------------------------
    def test_mcp_catalog_and_heartbeat_schemas(self):
        tools = {tool.name: tool for tool in asyncio.run(b.mcp.list_tools())}
        self.assertEqual(len(tools), 135)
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
        for name in ('ingest_gateway_heartbeat_observation',
                     'get_external_heartbeat_status', 'add_kanban_dependency',
                     'remove_kanban_dependency', 'request_kanban_review',
                     'record_kanban_review_receipt', 'complete_kanban_card',
                     'get_kanban_card_review'):
            self.assertIn(name, tools)
            self.assertTrue(callable(getattr(b, name)))
        ingest_schema = tools['ingest_gateway_heartbeat_observation'].input_schema
        self.assertEqual(ingest_schema['type'], 'object')
        props = ingest_schema['properties']
        for field in ('observer', 'state', 'observed_at', 'signature'):
            self.assertEqual(props[field]['type'], 'string')
        self.assertEqual(props['sequence']['type'], 'integer')
        self.assertEqual(props['sequence']['default'], 0)
        self.assertEqual(props['observation_id']['type'], 'string')
        self.assertEqual(props['observation_id']['default'], '')
        self.assertEqual(props['source']['type'], 'string')
        self.assertEqual(props['source']['default'], '')
        self.assertEqual(props['dry_run']['type'], 'boolean')
        self.assertIs(props['dry_run']['default'], True)
        self.assertEqual(ingest_schema['required'],
                         ['observer', 'state', 'observed_at', 'signature'])
        status_schema = tools['get_external_heartbeat_status'].input_schema
        self.assertEqual(status_schema['type'], 'object')
        status_props = status_schema['properties']
        self.assertEqual(status_props['observer']['type'], 'string')
        self.assertEqual(status_props['observer']['default'], '')
        self.assertEqual(status_props['stale_after_seconds']['type'], 'integer')
        self.assertEqual(status_props['stale_after_seconds']['default'], 300)


# Reuse fixture methods, not inherited test cases.
for _name in list(vars(Wave1Tests)):
    if _name.startswith('test_') and _name not in ExternalHeartbeatTests.__dict__:
        setattr(ExternalHeartbeatTests, _name, None)
del Wave1Tests


if __name__ == '__main__':
    unittest.main()
