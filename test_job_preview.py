"""HBH-07 read-only job schedule preview acceptance using disposable fixtures only."""
import asyncio
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import tempfile
import unittest
from unittest import mock
from zoneinfo import ZoneInfo

import bridge as b
import job_preview as jp
import wave1 as w
import wave3 as v


class JobPreviewTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='bot-hub-job-preview-')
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
        self.home = self.profile('alpha')
        self.beta_home = self.profile('beta')

        self.real_run_hermes = b._run_hermes
        self.hermes_codes = []
        self.hermes_payloads = []

        def fake_hermes(code, payload=None, **kwargs):
            self.hermes_codes.append(code)
            self.hermes_payloads.append(payload)
            if code != jp.SCHEDULE_CODE:
                raise AssertionError('Unexpected Hermes boundary call')
            results = []
            for req in (payload or {}).get('requests', []):
                results.append(self.compute_schedule(req))
            return {'results': results}

        patch = mock.patch.object(b, '_run_hermes', side_effect=fake_hermes)
        self.hermes_mock = patch.start()
        self.addCleanup(patch.stop)
        patch = mock.patch.object(b, '_yaml_load', side_effect=self.load)
        patch.start()
        self.addCleanup(patch.stop)
        patch = mock.patch.object(
            b, '_api', new_callable=mock.AsyncMock,
            side_effect=AssertionError('Unexpected gateway API call'),
        )
        self.api_mock = patch.start()
        self.addCleanup(patch.stop)
        patch = mock.patch.object(
            b.httpx, 'AsyncClient',
            side_effect=AssertionError('Unexpected network client'),
        )
        self.http_client = patch.start()
        self.addCleanup(patch.stop)

    # ------------------------------------------------------------------
    # Disposable fixture and deterministic schedule boundary helpers
    # ------------------------------------------------------------------
    def profile(self, name):
        home = b.PROFILES / name
        home.mkdir()
        (home / 'config.yaml').write_text(json.dumps({
            'model': {'provider': 'old', 'default': 'm0'},
        }))
        (home / 'profile.yaml').write_text('{}')
        (home / 'SOUL.md').write_text('Helpful')
        (home / 'cron').mkdir()
        (home / 'cron' / 'jobs.json').write_text(json.dumps({'jobs': []}))
        return home

    def load(self, path):
        raw = b._trusted_read_text(path)
        if raw is None or raw.strip() == '':
            return {}
        return json.loads(raw)

    def write_jobs(self, *jobs, home=None):
        target = (home or self.home) / 'cron' / 'jobs.json'
        if target.is_symlink():
            target.unlink()
        target.write_text(json.dumps({'jobs': list(jobs)}))

    def write_config(self, data, home=None):
        target = (home or self.home) / 'config.yaml'
        if target.is_symlink():
            target.unlink()
        target.write_text(json.dumps(data))

    def policy(self, **kwargs):
        b.BASE.mkdir(parents=True, exist_ok=True, mode=0o700)
        data = dict(
            allowed_bots=['alpha', 'beta'],
            allowed_tiers=['read', 'operate', 'admin'],
            allowed_models=['old/*', 'new/*'],
        )
        data.update(kwargs)
        (b.BASE / 'policy.json').write_text(json.dumps(data))

    def write_db(self, path, schemas, rows=()):
        if path.exists() or path.is_symlink():
            path.unlink()
        path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(path))
        try:
            for schema in schemas:
                conn.execute(schema)
            for statement, params in rows:
                conn.execute(statement, params)
            conn.commit()
        finally:
            conn.close()

    def write_ledgers(self, executions=(), deliveries=(), tombstones=(), home=None):
        base = home or self.home
        self.write_db(
            base / 'cron' / 'executions.db',
            ['''CREATE TABLE executions (
                id TEXT, job_id TEXT, status TEXT, claimed_at TEXT,
                scheduled_instant TEXT, finished_at TEXT)'''],
            [('INSERT INTO executions (id, job_id, status, claimed_at, scheduled_instant, finished_at) '
              'VALUES (?,?,?,?,?,?)', row) for row in executions],
        )
        self.write_db(
            base / 'cron' / 'deliveries.db',
            ['''CREATE TABLE deliveries (
                execution_id TEXT, job_id TEXT, status TEXT, content TEXT,
                created_at TEXT, finished_at TEXT)''',
             'CREATE TABLE delivery_tombstones (execution_id TEXT, terminal_status TEXT)'],
            [('INSERT INTO deliveries (execution_id, job_id, status, content, created_at, finished_at) '
              'VALUES (?,?,?,?,?,?)', row) for row in deliveries]
            + [('INSERT INTO delivery_tombstones (execution_id, terminal_status) VALUES (?,?)', row)
               for row in tombstones],
        )

    def snapshot(self, root):
        if not root.exists():
            return {}
        entries = {}
        for path in sorted(root.rglob('*')):
            rel = str(path.relative_to(root))
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode):
                entries[rel] = ('link', os.readlink(path))
            elif stat.S_ISDIR(info.st_mode):
                entries[rel] = ('dir', stat.S_IMODE(info.st_mode))
            else:
                entries[rel] = ('file', path.read_bytes(), stat.S_IMODE(info.st_mode))
        return entries

    @staticmethod
    def render_occurrence(dt, zone):
        local = dt.astimezone(zone)
        utc = local.astimezone(timezone.utc)
        utc_text = utc.strftime('%Y-%m-%dT%H:%M:%S')
        if utc.microsecond:
            utc_text += '.%06d' % utc.microsecond
        utc_text += 'Z'
        timestamp = int(utc.timestamp()) if not utc.microsecond else utc.timestamp()
        return {
            'at': local.isoformat(),
            'local': local.strftime('%Y-%m-%d %H:%M') + ' ' + zone.key,
            'utc': utc_text,
            'timestamp': timestamp,
        }

    def parse_fake_schedule(self, schedule, tzname):
        zone = ZoneInfo(tzname)
        text = schedule.strip()
        if not text:
            raise ValueError('empty schedule')
        if any(word in text.lower() for word in ('invalid', 'not-a-schedule', 'bogus', 'nonsense')):
            raise ValueError('invalid schedule')
        interval = re.fullmatch(r'(?:every\s+)?(\d+)\s*([mh])', text, re.I)
        if interval:
            minutes = int(interval.group(1)) * (60 if interval.group(2).lower() == 'h' else 1)
            if minutes <= 0:
                raise ValueError('invalid interval')
            return {'kind': 'interval', 'minutes': minutes, 'display': f'every {minutes}m'}
        if 'T' in text or re.match(r'^\d{4}-\d{2}-\d{2}', text):
            try:
                dt = datetime.fromisoformat(text)
            except ValueError as exc:
                raise ValueError('invalid timestamp') from exc
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=zone)
            return {
                'kind': 'once',
                'run_at': dt.isoformat(),
                'display': 'once at ' + dt.strftime('%Y-%m-%d %H:%M'),
            }
        fields = text.split()
        if len(fields) == 5 and all(re.fullmatch(r'(\*|\d+)', field) for field in fields):
            ranges = [(0, 59), (0, 23), (1, 31), (1, 12), (0, 7)]
            for field, (low, high) in zip(fields, ranges):
                if field == '*':
                    continue
                if not low <= int(field) <= high:
                    raise ValueError('cron field out of range')
            return {'kind': 'cron', 'expr': text, 'display': text}
        raise ValueError('invalid schedule')

    @staticmethod
    def field_matches(field, value, low, high):
        if field == '*':
            return True
        return int(field) == value

    def compute_schedule(self, req):
        try:
            tzname = req.get('timezone') or 'UTC'
            zone = ZoneInfo(tzname)
            after_raw = req.get('after')
            if after_raw:
                normalized = after_raw[:-1] + '+00:00' if after_raw.endswith(('Z', 'z')) else after_raw
                anchor = datetime.fromisoformat(normalized)
            else:
                anchor = datetime.now(timezone.utc)
            if anchor.tzinfo is None:
                anchor = anchor.replace(tzinfo=zone)
            anchor = anchor.astimezone(timezone.utc)
            schedule_text = req.get('schedule')
            if not isinstance(schedule_text, str) or not schedule_text.strip():
                return {'ok': False, 'error': 'invalid_schedule'}
            try:
                count = int(req.get('count', 5))
            except (TypeError, ValueError):
                count = 5
            count = max(1, min(count, 20))
            resolved = self.parse_fake_schedule(schedule_text, tzname)
            kind = resolved.get('kind')
            occurrences = []
            seen = set()
            last_utc = None
            if kind == 'once':
                dt = datetime.fromisoformat(str(resolved['run_at']))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=zone)
                dt_utc = dt.astimezone(timezone.utc)
                if dt_utc > anchor:
                    occurrences.append(dt.astimezone(zone))
            elif kind == 'interval':
                utc_cursor = anchor
                for _ in range(count):
                    utc_cursor = utc_cursor + timedelta(minutes=resolved['minutes'])
                    dt = utc_cursor.astimezone(zone)
                    dt_utc = dt.astimezone(timezone.utc)
                    if dt_utc <= anchor or (last_utc is not None and dt_utc <= last_utc):
                        break
                    key = dt_utc.isoformat()
                    if key in seen:
                        break
                    seen.add(key)
                    last_utc = dt_utc
                    occurrences.append(dt)
            elif kind == 'cron':
                fields = resolved['expr'].split()
                wall = anchor.astimezone(zone).replace(tzinfo=None, second=0, microsecond=0)
                wall += timedelta(minutes=1)
                max_loops = 300000
                for _ in range(max_loops):
                    if len(occurrences) >= count:
                        break
                    month_ok = self.field_matches(fields[3], wall.month, 1, 12)
                    dom_ok = self.field_matches(fields[2], wall.day, 1, 31)
                    cron_dow = (wall.weekday() + 1) % 7
                    dow_ok = fields[4] == '*' or int(fields[4]) % 7 == cron_dow
                    if (month_ok and dom_ok and dow_ok
                            and self.field_matches(fields[1], wall.hour, 0, 23)
                            and self.field_matches(fields[0], wall.minute, 0, 59)):
                        dt = wall.replace(tzinfo=zone)
                        dt_utc = dt.astimezone(timezone.utc)
                        if dt_utc > anchor and (last_utc is None or dt_utc > last_utc):
                            key = dt_utc.isoformat()
                            if key not in seen:
                                seen.add(key)
                                last_utc = dt_utc
                                occurrences.append(dt)
                    wall += timedelta(minutes=1)
            else:
                return {'ok': False, 'error': 'invalid_schedule'}
            return {
                'ok': True,
                'resolved': resolved,
                'occurrences': [self.render_occurrence(dt, zone) for dt in occurrences[:count]],
            }
        except Exception:
            return {'ok': False, 'error': 'invalid_schedule'}

    @staticmethod
    def codes(entries):
        return [entry['code'] for entry in entries]

    def base_call(self, **kwargs):
        params = dict(
            bot='alpha', schedule='0 9 * * *', timezone='UTC',
            after='2026-01-01T00:00:00Z', occurrences=2,
        )
        params.update(kwargs)
        return b.preview_bot_job_schedule(**params)

    # ------------------------------------------------------------------
    # 1. Schedule occurrences, timezone rendering, bounds and validation
    # ------------------------------------------------------------------
    def test_real_hermes_casablanca_occurrences_match_zoneinfo(self):
        if not b.HERMES_PYTHON.is_file() or not (b.HERMES_AGENT / 'cron' / 'jobs.py').is_file():
            self.skipTest('Real Hermes runtime is unavailable')
        zone = ZoneInfo('Africa/Casablanca')
        with mock.patch.object(b, '_run_hermes', side_effect=self.real_run_hermes):
            result = b.preview_bot_job_schedule(
                'alpha', schedule='0 9 * * *', timezone='Africa/Casablanca',
                after='2026-06-14T00:00:00Z', occurrences=3,
            )
        self.assertEqual(result['schedule']['timezone'], 'Africa/Casablanca')
        self.assertEqual(result['schedule']['count'], 3)
        self.assertEqual(len(result['schedule']['occurrences']), 3)
        for index, occurrence in enumerate(result['schedule']['occurrences']):
            expected_local = datetime(2026, 6, 14 + index, 9, 0, tzinfo=zone)
            expected_utc = expected_local.astimezone(timezone.utc)
            parsed = datetime.fromisoformat(occurrence['at'])
            self.assertEqual(parsed.isoformat(), expected_local.isoformat())
            self.assertEqual(parsed.utcoffset(), expected_local.utcoffset())
            self.assertEqual(parsed.astimezone(timezone.utc), expected_utc)
            self.assertEqual(occurrence['local'], expected_local.strftime('%Y-%m-%d %H:%M') + ' Africa/Casablanca')
            self.assertEqual(occurrence['utc'], expected_utc.strftime('%Y-%m-%dT%H:%M:%SZ'))
            self.assertEqual(occurrence['timestamp'], int(expected_local.timestamp()))
            self.assertGreater(occurrence['timestamp'], int(datetime(2026, 6, 14, tzinfo=timezone.utc).timestamp()))
        # Strictly after the anchor: the exact 09:00 local instant is not repeated.
        with mock.patch.object(b, '_run_hermes', side_effect=self.real_run_hermes):
            exact = b.preview_bot_job_schedule(
                'alpha', schedule='0 9 * * *', timezone='Africa/Casablanca',
                after='2026-06-14T08:00:00Z', occurrences=2,
            )
        first = datetime.fromisoformat(exact['schedule']['occurrences'][0]['at'])
        self.assertEqual(first, datetime(2026, 6, 15, 9, 0, tzinfo=zone))

    def test_real_hermes_casablanca_dst_offsets_match_zoneinfo(self):
        if not b.HERMES_PYTHON.is_file() or not (b.HERMES_AGENT / 'cron' / 'jobs.py').is_file():
            self.skipTest('Real Hermes runtime is unavailable')
        zone = ZoneInfo('Africa/Casablanca')
        cases = [
            ('2026-02-14T00:00:00Z', [datetime(2026, 2, 14, 9, 0, tzinfo=zone),
                                       datetime(2026, 2, 15, 9, 0, tzinfo=zone)]),
            ('2026-03-21T00:00:00Z', [datetime(2026, 3, 21, 9, 0, tzinfo=zone),
                                       datetime(2026, 3, 22, 9, 0, tzinfo=zone)]),
            ('2026-09-19T00:00:00Z', [datetime(2026, 9, 19, 9, 0, tzinfo=zone),
                                       datetime(2026, 9, 20, 9, 0, tzinfo=zone)]),
        ]
        with mock.patch.object(b, '_run_hermes', side_effect=self.real_run_hermes):
            for after, expected in cases:
                with self.subTest(after=after):
                    result = b.preview_bot_job_schedule(
                        'alpha', schedule='0 9 * * *', timezone='Africa/Casablanca',
                        after=after, occurrences=2,
                    )
                    self.assertEqual([item['at'] for item in result['schedule']['occurrences']],
                                     [item.isoformat() for item in expected])
                    self.assertEqual(
                        [item['utc'] for item in result['schedule']['occurrences']],
                        [item.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
                         for item in expected])
                    self.assertEqual(
                        [item['timestamp'] for item in result['schedule']['occurrences']],
                        [int(item.timestamp()) for item in expected])
        # Offset transitions actually flip between +01:00 and +00:00 in both directions.
        self.assertEqual(datetime(2026, 2, 14, 9, 0, tzinfo=zone).utcoffset(), timedelta(hours=1))
        self.assertEqual(datetime(2026, 2, 15, 9, 0, tzinfo=zone).utcoffset(), timedelta(0))
        self.assertEqual(datetime(2026, 3, 21, 9, 0, tzinfo=zone).utcoffset(), timedelta(0))
        self.assertEqual(datetime(2026, 3, 22, 9, 0, tzinfo=zone).utcoffset(), timedelta(hours=1))

    def test_interval_once_and_strict_after_anchor_without_duplicates(self):
        interval = self.base_call(schedule='30m', after='2026-01-01T09:00:00Z', occurrences=3)
        self.assertEqual(interval['schedule']['resolved']['kind'], 'interval')
        self.assertEqual(interval['schedule']['resolved']['minutes'], 30)
        self.assertEqual([item['utc'] for item in interval['schedule']['occurrences']], [
            '2026-01-01T09:30:00Z', '2026-01-01T10:00:00Z', '2026-01-01T10:30:00Z'])
        stamps = [item['timestamp'] for item in interval['schedule']['occurrences']]
        self.assertTrue(all(left < right for left, right in zip(stamps, stamps[1:])))

        cron = self.base_call(schedule='0 9 * * *', after='2026-01-01T09:00:00Z', occurrences=2)
        self.assertEqual([item['utc'] for item in cron['schedule']['occurrences']], [
            '2026-01-02T09:00:00Z', '2026-01-03T09:00:00Z'])

        naive_anchor = self.base_call(
            schedule='0 9 * * *', timezone='Africa/Casablanca',
            after='2026-06-15T09:00:00', occurrences=1,
        )
        self.assertEqual(naive_anchor['schedule']['after'], '2026-06-15T08:00:00+00:00')
        self.assertEqual(naive_anchor['schedule']['occurrences'][0]['at'], '2026-06-16T09:00:00+01:00')

        future_once = self.base_call(
            schedule='2026-06-15T09:00:00', timezone='Africa/Casablanca',
            after='2026-06-15T07:59:59Z', occurrences=3,
        )
        self.assertEqual(future_once['schedule']['resolved']['kind'], 'once')
        self.assertEqual(future_once['schedule']['count'], 1)
        self.assertEqual(future_once['schedule']['occurrences'][0]['utc'], '2026-06-15T08:00:00Z')
        self.assertEqual(future_once['schedule']['occurrences'][0]['at'], '2026-06-15T09:00:00+01:00')

        exact_once = self.base_call(
            schedule='2026-06-15T09:00:00', timezone='Africa/Casablanca',
            after='2026-06-15T08:00:00Z', occurrences=2,
        )
        self.assertEqual(exact_once['schedule']['occurrences'], [])
        self.assertEqual(exact_once['schedule']['count'], 0)
        self.assertIn('schedule_no_upcoming_occurrences', self.codes(exact_once['warnings']))
        self.assertIn('schedule_unverified', self.codes(exact_once['unverified']))
        self.assertTrue(exact_once['valid'])
        self.assertEqual(exact_once['status'], 'unverified')

    def test_occurrence_bounds_truncation_and_malformed_boundary_entries(self):
        for count in (1, 20):
            result = self.base_call(occurrences=count)
            self.assertEqual(result['schedule']['count'], count)
            self.assertEqual(len(result['schedule']['occurrences']), count)
        for bad in (0, 21, -1, 1.5, '5', True, False, None):
            with self.subTest(occurrences=bad):
                with self.assertRaisesRegex(b.BridgeError, 'occurrences must be an integer between 1 and 20'):
                    self.base_call(occurrences=bad)

        valid_one = self.render_occurrence(
            datetime(2026, 1, 2, 9, 0, tzinfo=timezone.utc), ZoneInfo('UTC'))
        valid_two = self.render_occurrence(
            datetime(2026, 1, 3, 9, 0, tzinfo=timezone.utc), ZoneInfo('UTC'))
        malformed = [
            'not-a-dict',
            {'at': '', 'local': 'x', 'utc': 'y'},
            {'at': valid_one['at'], 'local': '', 'utc': valid_one['utc']},
            dict(valid_one, timestamp=True),
            dict(valid_one),
            dict(valid_one, at='bad-time', timestamp='not-a-number'),
            valid_two,
            self.render_occurrence(datetime(2026, 1, 4, 9, 0, tzinfo=timezone.utc), ZoneInfo('UTC')),
        ]
        payload = {'ok': True, 'resolved': {'kind': 'cron'}, 'occurrences': malformed}
        with mock.patch.object(jp, '_run_schedules', return_value=[payload]):
            result = self.base_call(occurrences=2)
        self.assertEqual(result['schedule']['count'], 2)
        self.assertEqual(len(result['schedule']['occurrences']), 2)
        self.assertEqual(result['schedule']['occurrences'][0]['utc'], valid_one['utc'])
        self.assertEqual(result['schedule']['occurrences'][1]['utc'], valid_two['utc'])

        # Boundary entries at/before the anchor or moving backwards are discarded defensively.
        before_anchor = self.render_occurrence(
            datetime(2025, 12, 31, 23, 0, tzinfo=timezone.utc), ZoneInfo('UTC'))
        exact_anchor = self.render_occurrence(
            datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc), ZoneInfo('UTC'))
        backwards = self.render_occurrence(
            datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc), ZoneInfo('UTC'))
        payload = {
            'ok': True,
            'resolved': {'kind': 'cron'},
            'occurrences': [before_anchor, exact_anchor, valid_one, backwards, valid_two],
        }
        with mock.patch.object(jp, '_run_schedules', return_value=[payload]):
            strict = self.base_call(
                schedule='0 9 * * *', after='2026-01-01T00:00:00Z', occurrences=2)
        self.assertEqual([item['utc'] for item in strict['schedule']['occurrences']],
                         [valid_one['utc'], valid_two['utc']])

    def test_schedule_validation_timezone_after_types_and_boundary_failures(self):
        for kwargs, pattern in [
            (dict(schedule=123), 'schedule must be a string'),
            (dict(timezone=123), 'timezone must be a string'),
            (dict(deliver=123), 'deliver must be a string'),
            (dict(provider=123), 'provider must be a string'),
            (dict(model=123), 'model must be a string'),
            (dict(reasoning_effort=123), 'reasoning_effort must be a string, false, or null'),
            (dict(context_from=123), 'context_from must be a string or list of strings'),
            (dict(context_from=['ok', 5]), 'context_from must be a string or list of strings'),
            (dict(job_id=123), 'job_id must be a string'),
            (dict(job_id='../escape'), 'Invalid job_id'),
            (dict(job_id='bad id'), 'Invalid job_id'),
            (dict(job_id='a' * 129), 'Invalid job_id'),
            (dict(after=123), 'after must be an ISO datetime string'),
            (dict(after='not-a-date'), 'after must be a valid ISO datetime'),
            (dict(after='2026-99-99T00:00:00Z'), 'after must be a valid ISO datetime'),
            (dict(after='9999-12-31T23:59:59-23:59'), 'after must be a valid ISO datetime'),
        ]:
            with self.subTest(kwargs=kwargs):
                with self.assertRaisesRegex(b.BridgeError, pattern):
                    self.base_call(**kwargs)
        with self.assertRaisesRegex(b.BridgeError, 'schedule is required'):
            b.preview_bot_job_schedule('alpha')
        with self.assertRaisesRegex(b.BridgeError, 'schedule is required'):
            b.preview_bot_job_schedule('alpha', schedule='   ')

        before = len(self.hermes_payloads)
        invalid_tz = self.base_call(timezone='Mars/Olympus', schedule='0 9 * * *')
        self.assertEqual(len(self.hermes_payloads), before)
        self.assertFalse(invalid_tz['valid'])
        self.assertEqual(invalid_tz['status'], 'blocked')
        self.assertIn('timezone_invalid', self.codes(invalid_tz['blockers']))
        self.assertEqual(invalid_tz['blockers'][0]['field'], 'timezone')
        self.assertIn('schedule_unverified', self.codes(invalid_tz['unverified']))
        self.assertEqual(invalid_tz['schedule']['occurrences'], [])
        self.assertEqual(invalid_tz['schedule']['count'], 0)

        invalid_schedule = self.base_call(schedule='not-a-schedule')
        self.assertFalse(invalid_schedule['valid'])
        self.assertEqual(invalid_schedule['status'], 'blocked')
        self.assertIn('schedule_invalid', self.codes(invalid_schedule['blockers']))
        self.assertIn('schedule_unverified', self.codes(invalid_schedule['unverified']))

        with mock.patch.object(b, '_run_hermes', side_effect=RuntimeError('boundary failed token=hidden')):
            runtime_failed = self.base_call(schedule='0 9 * * *')
        self.assertFalse(runtime_failed['valid'])
        self.assertEqual(runtime_failed['status'], 'blocked')
        self.assertIn('schedule_invalid', self.codes(runtime_failed['blockers']))
        self.assertNotIn('boundary failed', json.dumps(runtime_failed))
        self.assertNotIn('token=hidden', json.dumps(runtime_failed))

        with mock.patch.object(b, '_run_hermes', return_value={'results': []}):
            short_results = self.base_call(schedule='0 9 * * *')
        self.assertIn('schedule_invalid', self.codes(short_results['blockers']))

    def test_existing_job_lookup_overlays_and_job_not_found(self):
        jobs = [
            dict(
                id='one', name='Routine', schedule='0 9 * * *', timezone='UTC',
                deliver='local', provider='old', model='m0', reasoning_effort='low',
                prompt='secret prompt token=prompt-secret-value', enabled=True,
            ),
            dict(
                id='dict-jobs', name='Dict schedule', schedule={'kind': 'interval', 'minutes': 45},
                timezone='UTC', enabled=True,
            ),
        ]
        self.write_jobs(*jobs)
        preview = b.preview_bot_job_schedule('alpha', job_id='one')
        self.assertEqual(preview['mode'], 'existing')
        self.assertEqual(preview['job_id'], 'one')
        self.assertEqual(preview['schedule']['input'], '0 9 * * *')
        self.assertEqual(preview['schedule']['timezone'], 'UTC')
        self.assertEqual(preview['model']['source'], 'job_pin')
        self.assertEqual(preview['model']['effective'], {'provider': 'old', 'model': 'm0'})
        self.assertEqual(preview['reasoning']['source'], 'job_pin')
        self.assertEqual(preview['reasoning']['effective'], {'enabled': True, 'effort': 'low'})
        self.assertEqual(preview['destination']['source'], 'job')
        self.assertFalse(preview['side_effects'])
        self.assertFalse(preview['applied'])
        self.assertNotIn('prompt-secret-value', json.dumps(preview))

        self.policy(allowed_destinations=['local', 'discord:123'])
        overridden = b.preview_bot_job_schedule(
            'alpha', job_id='one', schedule='30m', timezone='Africa/Casablanca',
            deliver='discord:123', provider='new', model='m1',
            reasoning_effort='high', context_from=[], after='2026-01-01T00:00:00Z', occurrences=2,
        )
        self.assertEqual(overridden['mode'], 'existing_with_overrides')
        self.assertEqual(overridden['schedule']['input'], '30m')
        self.assertEqual(overridden['schedule']['timezone'], 'Africa/Casablanca')
        self.assertEqual(overridden['model']['effective'], {'provider': 'new', 'model': 'm1'})
        self.assertEqual(overridden['reasoning']['effective'], {'enabled': True, 'effort': 'high'})
        self.assertEqual(overridden['destination']['value'], 'discord:123')
        self.assertEqual(overridden['destination']['source'], 'argument')
        self.assertEqual(overridden['prerequisites'], [])

        unchanged = b.preview_bot_job_schedule(
            'alpha', job_id='one', schedule='', timezone='', deliver='', provider='', model='',
            reasoning_effort='', context_from=None, after='2026-01-01T00:00:00Z', occurrences=1,
        )
        self.assertEqual(unchanged['mode'], 'existing')
        self.assertEqual(unchanged['schedule']['input'], '0 9 * * *')
        self.assertEqual(unchanged['model']['effective'], {'provider': 'old', 'model': 'm0'})

        dict_job = b.preview_bot_job_schedule(
            'alpha', job_id='dict-jobs', after='2026-01-01T00:00:00Z', occurrences=1)
        self.assertEqual(dict_job['schedule']['input'], '45m')
        self.assertEqual(dict_job['schedule']['resolved']['kind'], 'interval')

        calls_before = len(self.hermes_codes)
        missing = b.preview_bot_job_schedule(
            'alpha', job_id='ghost-job', schedule='0 9 * * *', timezone='UTC',
            deliver='local', provider='new', model='m1', after='2026-01-01T00:00:00Z', occurrences=2)
        self.assertEqual(len(self.hermes_codes), calls_before)
        self.assertEqual(missing['code'], 'job_not_found')
        self.assertEqual(missing['status'], 'blocked')
        self.assertFalse(missing['valid'])
        self.assertEqual(missing['mode'], 'existing')
        self.assertEqual(missing['error'], 'Job not found in local profile')
        self.assertIn('job_not_found', self.codes(missing['blockers']))
        self.assertIn('job_not_found', self.codes(missing['unverified']))
        self.assertEqual(missing['blockers'][0]['field'], 'job_id')
        self.assertFalse(missing['side_effects'])
        self.assertFalse(missing['applied'])
        self.api_mock.assert_not_called()
        self.http_client.assert_not_called()

    # ------------------------------------------------------------------
    # 2. Model route and reasoning effort resolution
    # ------------------------------------------------------------------
    def test_model_pin_policy_incomplete_and_default_inheritance(self):
        pinned = self.base_call(provider='new', model='m1')
        self.assertEqual(pinned['model']['requested'], {'provider': 'new', 'model': 'm1'})
        self.assertEqual(pinned['model']['effective'], {'provider': 'new', 'model': 'm1'})
        self.assertEqual(pinned['model']['source'], 'job_pin')
        self.assertTrue(pinned['model']['policy_allowed'])
        self.assertTrue(pinned['model']['pin_uncertain'])
        self.assertTrue(pinned['model']['model_pin_uncertain'])
        self.assertEqual(pinned['model']['verification'], 'unverified')
        self.assertIn('Hermes cron gateway may discard', pinned['model']['reason'])
        self.assertIn('after apply', pinned['model']['reason'])
        self.assertIn('model_pin_unverified', self.codes(pinned['unverified']))
        self.assertTrue(pinned['valid'])
        self.assertEqual(pinned['status'], 'unverified')
        self.assertFalse(pinned['reasoning']['verified'])
        self.assertEqual(pinned['reasoning']['verification'], 'unverified')
        self.assertIn('reasoning_capability_unverified', self.codes(pinned['unverified']))

        self.policy(allowed_models=['old/*', 'new/*'])
        allowed = self.base_call(provider='new', model='m1')
        self.assertTrue(allowed['model']['policy_allowed'])
        self.assertNotIn('model_policy_denied', self.codes(allowed['blockers']))

        self.policy(allowed_models=['old/*'])
        denied = self.base_call(provider='new', model='m1')
        self.assertFalse(denied['model']['policy_allowed'])
        self.assertFalse(denied['valid'])
        self.assertEqual(denied['status'], 'blocked')
        self.assertIn('model_policy_denied', self.codes(denied['blockers']))
        self.assertEqual(denied['blockers'][0]['field'], 'model')

        for kwargs in (dict(provider='new', model=''), dict(provider='', model='m1')):
            with self.subTest(kwargs=kwargs):
                incomplete = self.base_call(**kwargs)
                self.assertFalse(incomplete['model']['policy_allowed'])
                self.assertFalse(incomplete['valid'])
                self.assertEqual(incomplete['status'], 'blocked')
                self.assertIn('incomplete_model_pin', self.codes(incomplete['blockers']))
                self.assertIn('model_pin_unverified', self.codes(incomplete['unverified']))
                self.assertIn('both provider and model', incomplete['model']['reason'])

        inherited = self.base_call()
        self.assertEqual(inherited['model']['requested'], {'provider': '', 'model': ''})
        self.assertEqual(inherited['model']['effective'], {'provider': 'old', 'model': 'm0'})
        self.assertEqual(inherited['model']['source'], 'bot_default')
        self.assertFalse(inherited['model']['pin_uncertain'])
        self.assertFalse(inherited['model']['model_pin_uncertain'])
        self.assertEqual(inherited['model']['verification'], 'configured')
        self.assertNotIn('model_pin_unverified', self.codes(inherited['unverified']))

        self.write_config({})
        unconfigured = self.base_call()
        self.assertEqual(unconfigured['model']['effective'], {'provider': '', 'model': ''})
        self.assertEqual(unconfigured['model']['verification'], 'unverified')
        self.assertIn('model_route_unconfigured', self.codes(unconfigured['warnings']))
        self.assertIn('model_route_unconfigured', self.codes(unconfigured['unverified']))
        self.assertTrue(unconfigured['valid'])
        self.assertEqual(unconfigured['status'], 'unverified')
        self.write_config({'model': {'provider': 'old', 'default': 'm0'}})

        self.policy(allowed_models=['other/*'])
        inherited_denied = self.base_call()
        self.assertFalse(inherited_denied['model']['policy_allowed'])
        self.assertIn('model_policy_denied', self.codes(inherited_denied['blockers']))
        self.assertIn('inherited', inherited_denied['model']['reason'])
        self.api_mock.assert_not_called()
        self.http_client.assert_not_called()

    def test_reasoning_levels_disabled_job_pin_and_invalid_typos(self):
        for level in jp.LEVELS:
            with self.subTest(level=level):
                result = self.base_call(reasoning_effort=level.upper())
                self.assertEqual(result['reasoning']['source'], 'job_pin')
                self.assertEqual(result['reasoning']['configured'], level.upper())
                self.assertEqual(result['reasoning']['effective'], {'enabled': True, 'effort': level})
                self.assertTrue(result['reasoning']['supported'])
                self.assertFalse(result['reasoning']['verified'])
                self.assertEqual(result['reasoning']['verification'], 'unverified')
        for token in ('none', 'false', 'disabled', ' DISABLED '):
            with self.subTest(token=token):
                result = self.base_call(reasoning_effort=token)
                self.assertEqual(result['reasoning']['source'], 'job_pin')
                self.assertEqual(result['reasoning']['effective'], {'enabled': False, 'effort': None})
                self.assertEqual(result['reasoning']['configured'], token.strip())
                self.assertFalse(result['reasoning']['verified'])
        false_arg = self.base_call(reasoning_effort=False)
        self.assertEqual(false_arg['reasoning']['source'], 'job_pin')
        self.assertEqual(false_arg['reasoning']['effective'], {'enabled': False, 'effort': None})
        self.assertIs(false_arg['reasoning']['configured'], False)

        self.write_jobs(dict(
            id='job-reasoning', name='Reasoning', schedule='0 9 * * *', timezone='UTC',
            reasoning_effort='xhigh', enabled=True,
        ))
        from_job = b.preview_bot_job_schedule(
            'alpha', job_id='job-reasoning', after='2026-01-01T00:00:00Z', occurrences=1)
        self.assertEqual(from_job['reasoning']['source'], 'job_pin')
        self.assertEqual(from_job['reasoning']['effective'], {'enabled': True, 'effort': 'xhigh'})
        self.write_jobs(dict(
            id='job-reasoning-false', name='Reasoning off', schedule='0 9 * * *', timezone='UTC',
            reasoning_effort=False, enabled=True,
        ))
        from_job_false = b.preview_bot_job_schedule(
            'alpha', job_id='job-reasoning-false', after='2026-01-01T00:00:00Z', occurrences=1)
        self.assertEqual(from_job_false['reasoning']['source'], 'job_pin')
        self.assertEqual(from_job_false['reasoning']['effective'], {'enabled': False, 'effort': None})

        for bad in ('typo', 'higgh', 'medium-high'):
            with self.subTest(bad=bad):
                invalid = self.base_call(reasoning_effort=bad)
                self.assertFalse(invalid['reasoning']['supported'])
                self.assertIsNone(invalid['reasoning']['effective'])
                self.assertFalse(invalid['valid'])
                self.assertEqual(invalid['status'], 'blocked')
                self.assertIn('unsupported_reasoning_effort', self.codes(invalid['blockers']))
                self.assertIn('unsupported_reasoning_effort', self.codes(invalid['unsupported']))
                self.assertIn('typo', invalid['reasoning']['reason'])
                self.assertIn('Invalid reasoning_effort pin', invalid['reasoning']['reason'])
        self.write_jobs(dict(
            id='job-bad-reasoning', name='Bad reasoning', schedule='0 9 * * *', timezone='UTC',
            reasoning_effort='nonee', enabled=True,
        ))
        job_typo = b.preview_bot_job_schedule(
            'alpha', job_id='job-bad-reasoning', after='2026-01-01T00:00:00Z', occurrences=1)
        self.assertFalse(job_typo['reasoning']['supported'])
        self.assertIn('unsupported_reasoning_effort', self.codes(job_typo['blockers']))
        self.api_mock.assert_not_called()
        self.http_client.assert_not_called()

    def test_reasoning_config_overrides_profile_default_and_invalid_values(self):
        self.write_config({
            'model': {'provider': 'old', 'default': 'deepseek-v4.1-flash'},
            'agent': {
                'reasoning_effort': 'low',
                'reasoning_overrides': {
                    'deepseek-v4-1-flash': 'high',
                },
            },
        })
        override = self.base_call()
        self.assertEqual(override['model']['effective']['model'], 'deepseek-v4.1-flash')
        self.assertEqual(override['reasoning']['source'], 'model_override')
        self.assertEqual(override['reasoning']['configured'], 'high')
        self.assertEqual(override['reasoning']['effective'], {'enabled': True, 'effort': 'high'})
        self.assertTrue(override['reasoning']['supported'])

        self.write_config({
            'model': {'provider': 'old', 'default': 'other-model'},
            'agent': {'reasoning_effort': 'low', 'reasoning_overrides': {'deepseek-v4-1-flash': 'high'}},
        })
        profile_default = self.base_call()
        self.assertEqual(profile_default['reasoning']['source'], 'profile_default')
        self.assertEqual(profile_default['reasoning']['configured'], 'low')
        self.assertEqual(profile_default['reasoning']['effective'], {'enabled': True, 'effort': 'low'})

        pinned_precedence = self.base_call(reasoning_effort='minimal')
        self.assertEqual(pinned_precedence['reasoning']['source'], 'job_pin')
        self.assertEqual(pinned_precedence['reasoning']['effective'], {'enabled': True, 'effort': 'minimal'})

        self.write_config({
            'model': {'provider': 'old', 'default': 'm0'},
            'agent': {'reasoning_effort': False},
        })
        disabled_profile = self.base_call()
        self.assertEqual(disabled_profile['reasoning']['source'], 'profile_default')
        self.assertEqual(disabled_profile['reasoning']['effective'], {'enabled': False, 'effort': None})

        self.write_config({'model': {'provider': 'old', 'default': 'm0'}})
        unset = self.base_call()
        self.assertEqual(unset['reasoning']['source'], 'default')
        self.assertIsNone(unset['reasoning']['configured'])
        self.assertIsNone(unset['reasoning']['effective'])
        self.assertIn('unset', unset['reasoning']['reason'])

        self.write_config({
            'model': {'provider': 'old', 'default': 'm0'},
            'agent': {'reasoning_effort': 'low', 'reasoning_overrides': {'m0': 'hig'}},
        })
        invalid_override = self.base_call()
        self.assertFalse(invalid_override['reasoning']['supported'])
        self.assertEqual(invalid_override['reasoning']['source'], 'profile_default')
        self.assertEqual(invalid_override['reasoning']['effective'], {'enabled': True, 'effort': 'low'})
        self.assertIn('unsupported_reasoning_effort', self.codes(invalid_override['warnings']))
        self.assertIn('unsupported_reasoning_effort', self.codes(invalid_override['unsupported']))
        self.assertIn('typo', invalid_override['reasoning']['reason'])
        self.assertTrue(invalid_override['valid'])
        self.assertEqual(invalid_override['status'], 'unverified')

        self.write_config({
            'model': {'provider': 'old', 'default': 'm0'},
            'agent': {'reasoning_effort': 'bogus'},
        })
        invalid_profile = self.base_call()
        self.assertFalse(invalid_profile['reasoning']['supported'])
        self.assertEqual(invalid_profile['reasoning']['source'], 'default')
        self.assertIsNone(invalid_profile['reasoning']['effective'])
        self.assertIn('unsupported_reasoning_effort', self.codes(invalid_profile['warnings']))
        self.assertIn('typo', invalid_profile['reasoning']['reason'])
        self.api_mock.assert_not_called()
        self.http_client.assert_not_called()

    def test_reasoning_dict_custom_effort_and_valid_override_fallback(self):
        # Hermes accepts dict-form efforts verbatim for provider-specific tiers.
        self.write_config({
            'model': {'provider': 'old', 'default': 'm0'},
            'agent': {'reasoning_effort': {'enabled': True, 'effort': 'CustomTier'}},
        })
        profile_dict = self.base_call()
        self.assertEqual(profile_dict['reasoning']['source'], 'profile_default')
        self.assertEqual(profile_dict['reasoning']['effective'],
                         {'enabled': True, 'effort': 'CustomTier'})
        self.assertTrue(profile_dict['reasoning']['supported'])
        self.assertNotIn('unsupported_reasoning_effort', self.codes(profile_dict['warnings']))

        self.write_config({
            'model': {'provider': 'old', 'default': 'm0'},
            'agent': {'reasoning_overrides': {'m0': 'hig', 'old/m0': 'high'}},
        })
        fallback = self.base_call()
        self.assertEqual(fallback['reasoning']['source'], 'model_override')
        self.assertEqual(fallback['reasoning']['configured'], 'high')
        self.assertEqual(fallback['reasoning']['effective'], {'enabled': True, 'effort': 'high'})
        self.assertTrue(fallback['reasoning']['supported'])
        self.assertNotIn('unsupported_reasoning_effort', self.codes(fallback['warnings']))
        self.assertNotIn('unsupported_reasoning_effort', self.codes(fallback['unsupported']))

        self.write_jobs(dict(
            id='dict-reasoning', name='Dict reasoning', schedule='0 9 * * *', timezone='UTC',
            reasoning_effort={'enabled': True, 'effort': 'fast'}, enabled=True,
        ))
        from_job = b.preview_bot_job_schedule(
            'alpha', job_id='dict-reasoning', after='2026-01-01T00:00:00Z', occurrences=1)
        self.assertEqual(from_job['reasoning']['source'], 'job_pin')
        self.assertEqual(from_job['reasoning']['effective'], {'enabled': True, 'effort': 'fast'})
        self.assertTrue(from_job['reasoning']['supported'])
        self.assertNotIn('unsupported_reasoning_effort', self.codes(from_job['warnings']))

    # ------------------------------------------------------------------
    # 3. Destination permissions, prerequisites and dependency cycles
    # ------------------------------------------------------------------
    def test_destination_allowed_and_policy_denied_returns_blocker(self):
        allowed = self.base_call(deliver='discord:123')
        self.assertTrue(allowed['destination']['allowed'])
        self.assertEqual(allowed['destination']['value'], 'discord:123')
        self.assertEqual(allowed['destination']['source'], 'argument')

        self.policy(allowed_destinations=['local'])
        denied = self.base_call(deliver='discord:123')
        self.assertFalse(denied['destination']['allowed'])
        self.assertEqual(denied['destination']['reason'], 'Policy denies this destination')
        self.assertFalse(denied['valid'])
        self.assertEqual(denied['status'], 'blocked')
        self.assertIn('destination_denied', self.codes(denied['blockers']))
        denied_entry = next(e for e in denied['blockers'] if e['code'] == 'destination_denied')
        self.assertEqual(denied_entry['field'], 'deliver')
        local = self.base_call(deliver='local')
        self.assertTrue(local['destination']['allowed'])
        self.assertTrue(local['valid'])

        self.policy(
            allowed_destinations=['discord:999'],
            bots={'alpha': {'allowed_destinations': ['local']}},
        )
        per_bot_denied = self.base_call(deliver='discord:999')
        self.assertFalse(per_bot_denied['destination']['allowed'])
        self.assertIn('destination_denied', self.codes(per_bot_denied['blockers']))
        per_bot_allowed = self.base_call(deliver='local')
        self.assertTrue(per_bot_allowed['destination']['allowed'])

        self.policy(allowed_destinations=[])
        empty_denied = self.base_call(deliver='local')
        self.assertFalse(empty_denied['destination']['allowed'])
        self.assertIn('destination_denied', self.codes(empty_denied['blockers']))

        self.write_jobs(dict(
            id='one', name='Routine', schedule='0 9 * * *', timezone='UTC',
            deliver='discord:123', enabled=True,
        ))
        deny_job = b.preview_bot_job_schedule(
            'alpha', job_id='one', after='2026-01-01T00:00:00Z', occurrences=1)
        self.assertEqual(deny_job['destination']['source'], 'job')
        self.assertFalse(deny_job['destination']['allowed'])
        self.assertIn('destination_denied', self.codes(deny_job['blockers']))
        self.api_mock.assert_not_called()
        self.http_client.assert_not_called()

    def test_context_from_prerequisites_ledger_evidence_and_blockers(self):
        jobs = [
            dict(id='dep-ok', name='Dependency OK', enabled=True, schedule='0 3 * * *', timezone='UTC'),
            dict(id='dep-pending', name='Dependency Pending', enabled=True, schedule='0 3 * * *', timezone='UTC'),
            dict(id='dep-latest', name='Latest evidence', enabled=True, schedule='0 3 * * *', timezone='UTC'),
            dict(id='dep-failed', name='Failed dependency', enabled=True, schedule='0 3 * * *', timezone='UTC'),
            dict(id='dep-noexec', name='No execution', enabled=True, schedule='0 3 * * *', timezone='UTC'),
            dict(id='dep-disabled', name='Disabled dependency', enabled=False, schedule='0 3 * * *', timezone='UTC'),
            dict(id='dep-paused', name='Paused dependency', state='paused', schedule='0 3 * * *', timezone='UTC'),
            dict(id='dep-paused-at', name='Paused at', paused_at='2026-01-01T00:00:00Z', schedule='0 3 * * *', timezone='UTC'),
        ]
        self.write_jobs(*jobs)
        self.write_ledgers(
            executions=[
                ('ex-old', 'dep-latest', 'failed', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', '2026-01-01T00:01:00Z'),
                ('ex-new', 'dep-latest', 'completed', '2026-01-02T00:00:00Z', '2026-01-02T00:00:00Z', '2026-01-02T00:01:00Z'),
                ('ex-ok', 'dep-ok', 'completed', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', '2026-01-01T00:01:00Z'),
                ('ex-pending', 'dep-pending', 'completed', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', '2026-01-01T00:01:00Z'),
                ('ex-failed', 'dep-failed', 'failed', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', '2026-01-01T00:01:00Z'),
            ],
            deliveries=[
                ('ex-ok', 'dep-ok', 'failed', 'planted-result-secret', '2026-01-01T00:02:00Z', '2026-01-01T00:02:00Z'),
                ('ex-pending', 'dep-pending', 'delivering', 'planted-result-secret', '2026-01-01T00:02:00Z', ''),
                ('ex-new', 'dep-latest', 'delivered', 'planted-result-secret', '2026-01-02T00:02:00Z', '2026-01-02T00:02:00Z'),
                ('ex-old', 'dep-latest', 'failed', 'planted-result-secret', '2026-01-01T00:02:00Z', '2026-01-01T00:02:00Z'),
                ('ex-failed', 'dep-failed', 'failed', 'planted-result-secret', '2026-01-01T00:02:00Z', '2026-01-01T00:02:00Z'),
            ],
            tombstones=[
                ('ex-ok', 'delivered'),
            ],
        )
        verified_result = self.base_call(context_from='dep-ok')
        self.assertEqual(len(verified_result['prerequisites']), 1)
        dep = verified_result['prerequisites'][0]
        self.assertEqual(dep['job_id'], 'dep-ok')
        self.assertTrue(dep['exists'])
        self.assertTrue(dep['enabled'])
        self.assertEqual(dep['state'], 'scheduled')
        self.assertEqual(dep['last_execution_status'], 'completed')
        self.assertEqual(dep['delivery_status'], 'delivered')
        self.assertTrue(dep['verified'])
        self.assertIsNone(dep['reason'])
        self.assertTrue(verified_result['valid'])
        self.assertEqual(verified_result['blockers'], [])

        mixed = self.base_call(
            context_from=['dep-ok', 'dep-ok', 'dep-pending', 'dep-latest', 'dep-failed',
                          'dep-noexec', 'dep-disabled', 'dep-paused', 'dep-paused-at', 'missing-dep'],
        )
        self.assertEqual([dep['job_id'] for dep in mixed['prerequisites']], [
            'dep-ok', 'dep-pending', 'dep-latest', 'dep-failed', 'dep-noexec',
            'dep-disabled', 'dep-paused', 'dep-paused-at', 'missing-dep',
        ])
        by_id = {dep['job_id']: dep for dep in mixed['prerequisites']}
        self.assertEqual(by_id['dep-pending']['delivery_status'], 'pending')
        self.assertTrue(by_id['dep-pending']['verified'])
        self.assertEqual(by_id['dep-latest']['last_execution_status'], 'completed')
        self.assertEqual(by_id['dep-latest']['delivery_status'], 'delivered')
        self.assertTrue(by_id['dep-latest']['verified'])
        self.assertFalse(by_id['dep-failed']['verified'])
        self.assertEqual(by_id['dep-failed']['last_execution_status'], 'failed')
        self.assertEqual(by_id['dep-failed']['delivery_status'], 'failed')
        self.assertIn('failed', by_id['dep-failed']['reason'])
        self.assertFalse(by_id['dep-noexec']['verified'])
        self.assertEqual(by_id['dep-noexec']['reason'], 'Prerequisite has no execution evidence')
        self.assertFalse(by_id['dep-disabled']['enabled'])
        self.assertFalse(by_id['dep-disabled']['verified'])
        self.assertIn('disabled or paused', by_id['dep-disabled']['reason'])
        self.assertFalse(by_id['dep-paused']['enabled'])
        self.assertEqual(by_id['dep-paused']['state'], 'paused')
        self.assertFalse(by_id['dep-paused-at']['enabled'])
        self.assertFalse(by_id['missing-dep']['exists'])
        self.assertEqual(by_id['missing-dep']['state'], 'missing')
        self.assertIsNone(by_id['missing-dep']['name'])
        self.assertFalse(by_id['missing-dep']['verified'])
        blocker_codes = self.codes(mixed['blockers'])
        self.assertIn('prerequisite_disabled', blocker_codes)
        self.assertIn('prerequisite_missing', blocker_codes)
        self.assertEqual(blocker_codes.count('prerequisite_disabled'), 3)
        unverified_codes = self.codes(mixed['unverified'])
        self.assertIn('prerequisite_unverified', unverified_codes)
        self.assertIn('prerequisite_missing', unverified_codes)
        self.assertIn('prerequisite_disabled', unverified_codes)
        self.assertNotIn('context_from_truncated', self.codes(mixed['warnings']))
        self.assertFalse(mixed['valid'])
        self.assertEqual(mixed['status'], 'blocked')
        self.assertNotIn('planted-result-secret', json.dumps(verified_result))
        self.assertNotIn('planted-result-secret', json.dumps(mixed))

        too_many = self.base_call(context_from=[f'ghost-{i}' for i in range(25)])
        self.assertEqual(len(too_many['prerequisites']), jp.MAX_CONTEXT_ITEMS)
        self.assertIn('context_from_truncated', self.codes(too_many['warnings']))
        self.assertTrue(all(dep['job_id'].startswith('ghost-') for dep in too_many['prerequisites']))
        self.assertFalse(too_many['valid'])

    def test_context_from_cycles_self_and_transitive(self):
        self.write_jobs(
            dict(id='self', name='Self', enabled=True, schedule='0 3 * * *', timezone='UTC',
                 context_from=['self']),
            dict(id='a', name='A', enabled=True, schedule='0 3 * * *', timezone='UTC', context_from=['b']),
            dict(id='b', name='B', enabled=True, schedule='0 3 * * *', timezone='UTC', context_from=['c']),
            dict(id='c', name='C', enabled=True, schedule='0 3 * * *', timezone='UTC', context_from=['a']),
        )
        self_cycle = b.preview_bot_job_schedule(
            'alpha', job_id='self', after='2026-01-01T00:00:00Z', occurrences=1)
        self.assertFalse(self_cycle['valid'])
        self.assertIn('prerequisite_cycle', self.codes(self_cycle['blockers']))
        cycle_entry = next(e for e in self_cycle['blockers'] if e['code'] == 'prerequisite_cycle')
        self.assertEqual(cycle_entry['field'], 'context_from')
        self.assertIn('self -> self', cycle_entry['message'])

        transitive = b.preview_bot_job_schedule(
            'alpha', job_id='a', after='2026-01-01T00:00:00Z', occurrences=1)
        self.assertIn('prerequisite_cycle', self.codes(transitive['blockers']))
        trans_entry = next(e for e in transitive['blockers'] if e['code'] == 'prerequisite_cycle')
        self.assertIn('a -> b -> c -> a', trans_entry['message'])

        proposed = self.base_call(context_from=['a'], schedule='0 9 * * *')
        self.assertIn('prerequisite_cycle', self.codes(proposed['blockers']))
        self.assertFalse(proposed['valid'])
        self.assertEqual(proposed['status'], 'blocked')

    def test_names_ids_destinations_and_prompt_bounds_redaction(self):
        long_name = 'Routine api_key=name-secret ' + ('N' * 400)
        long_prompt = 'Prompt API_SERVER_KEY=prompt-secret Bearer promptbearer ' + ('P' * 1000)
        long_dest = 'https://example.invalid/hook?token=dest-secret&x=' + ('D' * 500)
        self.write_jobs(
            dict(id='one', name=long_name, enabled=True, schedule='0 9 * * *', timezone='UTC',
                 prompt=long_prompt, deliver=long_dest, provider='new', model='m1',
                 base_url='https://user:basepass@host.invalid/v1?api_key=base-secret',
                 context_from=['dep-' + ('X' * 300)]),
            dict(id='dep-' + ('X' * 300), name='Dependency sk-dependencykey123 ' + ('Y' * 500),
                 enabled=True, schedule='0 3 * * *', timezone='UTC'),
        )
        result = b.preview_bot_job_schedule(
            'alpha', job_id='one', after='2026-01-01T00:00:00Z', occurrences=1)
        serialized = json.dumps(result)
        for secret in ('name-secret', 'prompt-secret', 'promptbearer', 'dest-secret',
                       'basepass', 'base-secret', 'sk-dependencykey123'):
            self.assertNotIn(secret, serialized)
        self.assertLessEqual(len(result['destination']['value']), jp.MAX_DEST_CHARS)
        self.assertLessEqual(len(result['model']['effective']['base_url']), jp.MAX_TEXT)
        self.assertIn('[REDACTED]', result['destination']['value'])
        self.assertIn('[REDACTED]', result['model']['effective']['base_url'])
        self.assertEqual(len(result['prerequisites']), 1)
        dep = result['prerequisites'][0]
        self.assertLessEqual(len(dep['job_id']), 128)
        self.assertLessEqual(len(dep['name']), 120)
        self.assertIn('[REDACTED]', dep['name'])
        self.assertNotIn('sk-dependencykey123', dep['name'])
        self.assertLessEqual(len(json.dumps(result)), 20000)

    # ------------------------------------------------------------------
    # 4. Conflict detection window, ordering, bounds and malformed jobs
    # ------------------------------------------------------------------
    def test_conflicts_overlap_window_counts_and_disabled_exclusions(self):
        self.write_jobs(
            dict(id='same', name='Same', enabled=True, schedule='0 9 * * *', timezone='UTC'),
            dict(id='plus60', name='Plus minute', enabled=True, schedule='1 9 * * *', timezone='UTC'),
            dict(id='plus120', name='Plus two minutes', enabled=True, schedule='2 9 * * *', timezone='UTC'),
            dict(id='disabled', name='Disabled', enabled=False, schedule='0 9 * * *', timezone='UTC'),
            dict(id='paused', name='Paused', state='paused', schedule='0 9 * * *', timezone='UTC'),
            dict(id='paused-at', name='Paused at', paused_at='2026-01-01T00:00:00Z',
                 schedule='0 9 * * *', timezone='UTC'),
        )
        result = self.base_call(schedule='0 9 * * *', after='2026-01-01T00:00:00Z', occurrences=2)
        self.assertEqual(len(result['conflicts']), 4)
        self.assertEqual(result['conflict_count'], 4)
        self.assertEqual(result['conflicts_count'], 4)
        self.assertEqual(len(result['conflicts']), result['conflict_count'])
        self.assertEqual({c['other_job_id'] for c in result['conflicts']}, {'same', 'plus60'})
        for conflict in result['conflicts']:
            self.assertEqual(conflict['kind'], 'schedule_overlap')
            self.assertEqual(conflict['window_seconds'], 60)
            self.assertIn(conflict['other_job_id'], ('same', 'plus60'))
            self.assertEqual(conflict['other_timezone'], 'UTC')
            self.assertTrue(conflict['other_job_name'])
            p_at = datetime.fromisoformat(conflict['proposed_at'])
            o_at = datetime.fromisoformat(conflict['other_at'])
            self.assertLessEqual(abs((p_at - o_at).total_seconds()), 60)
        self.assertIn('schedule_overlap', self.codes(result['warnings']))
        self.assertTrue(result['valid'])
        self.assertEqual(result['status'], 'unverified')

        # Exact 60 second boundary is included; 61 seconds outside is excluded.
        self.write_jobs(
            dict(id='edge60', name='Edge 60', enabled=True, schedule='2026-01-01T09:01:00', timezone='UTC'),
            dict(id='edge61', name='Edge 61', enabled=True, schedule='2026-01-01T09:04:01', timezone='UTC'),
        )
        edge = self.base_call(schedule='1m', after='2026-01-01T09:00:00Z', occurrences=3)
        self.assertEqual({c['other_job_id'] for c in edge['conflicts']}, {'edge60'})
        self.assertEqual(edge['conflict_count'], 2)
        for conflict in edge['conflicts']:
            if conflict['other_job_id'] == 'edge60':
                p_ts = datetime.fromisoformat(conflict['proposed_at']).timestamp()
                o_ts = datetime.fromisoformat(conflict['other_at']).timestamp()
                self.assertIn(abs(p_ts - o_ts), (0, 60))

        self.write_jobs(
            dict(id='far', name='Far', enabled=True, schedule='0 10 * * *', timezone='UTC'),
        )
        no_conflict = self.base_call(schedule='0 9 * * *', after='2026-01-01T00:00:00Z', occurrences=2)
        self.assertEqual(no_conflict['conflicts'], [])
        self.assertEqual(no_conflict['conflict_count'], 0)
        self.assertEqual(no_conflict['conflicts_count'], 0)
        self.assertEqual(no_conflict['status'], 'ready')

        # Updating the same job excludes itself from conflicts.
        self.write_jobs(
            dict(id='one', name='One', enabled=True, schedule='0 9 * * *', timezone='UTC'),
            dict(id='other', name='Other', enabled=True, schedule='0 9 * * *', timezone='UTC'),
        )
        self_update = b.preview_bot_job_schedule(
            'alpha', job_id='one', schedule='0 9 * * *', after='2026-01-01T00:00:00Z', occurrences=2)
        self.assertEqual({c['other_job_id'] for c in self_update['conflicts']}, {'other'})
        self.assertEqual(self_update['conflict_count'], 2)

    def test_conflict_ordering_dedupe_bounds_and_malformed_schedules(self):
        jobs = [
            dict(id='zeta', name='Zeta', enabled=True, schedule='2026-01-01T09:02:00', timezone='UTC'),
            dict(id='alpha', name='Alpha', enabled=True, schedule='2026-01-01T09:01:00', timezone='UTC'),
            dict(id='alpha', name='Alpha duplicate', enabled=True, schedule='2026-01-01T09:01:00', timezone='UTC'),
        ]
        self.write_jobs(*jobs)
        first = self.base_call(schedule='1m', after='2026-01-01T09:00:00Z', occurrences=3)
        second = self.base_call(schedule='1m', after='2026-01-01T09:00:00Z', occurrences=3)
        self.assertEqual(first['conflicts'], second['conflicts'])
        keys = [(c['other_job_id'], c['proposed_at'], c['other_at']) for c in first['conflicts']]
        self.assertEqual(len(keys), len(set(keys)))
        ordering = [(
            datetime.fromisoformat(c['proposed_at']).timestamp(),
            c['other_job_id'],
            datetime.fromisoformat(c['other_at']).timestamp(),
        ) for c in first['conflicts']]
        self.assertEqual(ordering, sorted(ordering))
        self.assertEqual(first['conflict_count'], len(first['conflicts']))
        self.assertEqual(first['conflicts_count'], len(first['conflicts']))

        malformed = [
            dict(id='good', name='Good', enabled=True, schedule='0 9 * * *', timezone='UTC'),
            dict(id='bad-text', name='Bad', enabled=True, schedule='not-a-schedule', timezone='UTC'),
            dict(id='bad-number', name='Bad number', enabled=True, schedule=123, timezone='UTC'),
            dict(id='bad-dict', name='Bad dict', enabled=True, schedule={'kind': 'cron'}, timezone='UTC'),
            dict(id='bad-tz', name='Bad tz', enabled=True, schedule='0 9 * * *', timezone='Not/AZone'),
            dict(id='none-schedule', name='None', enabled=True, schedule=None, timezone='UTC'),
        ]
        self.write_jobs(*malformed)
        resilient = self.base_call(schedule='0 9 * * *', after='2026-01-01T00:00:00Z', occurrences=1)
        self.assertEqual([c['other_job_id'] for c in resilient['conflicts']], ['good'])
        self.assertEqual(resilient['conflict_count'], 1)
        self.assertTrue(resilient['valid'])

        bounded_jobs = [
            dict(id=f'job-{index:03d}', name=f'Job {index:03d}', enabled=True,
                 schedule='0 9 * * *', timezone='UTC')
            for index in range(jp.MAX_CONFLICT_JOBS + 5)
        ]
        self.write_jobs(*bounded_jobs)
        bounded = self.base_call(schedule='0 9 * * *', after='2026-01-01T00:00:00Z', occurrences=1)
        self.assertIn('conflict_jobs_truncated', self.codes(bounded['warnings']))
        self.assertEqual(bounded['conflict_count'], jp.MAX_CONFLICT_JOBS)
        self.assertEqual(len(bounded['conflicts']), jp.MAX_CONFLICT_JOBS)
        self.assertEqual(len(self.hermes_payloads[-1]['requests']), 1 + jp.MAX_CONFLICT_JOBS)
        self.assertEqual(
            {c['other_job_id'] for c in bounded['conflicts']},
            {f'job-{index:03d}' for index in range(jp.MAX_CONFLICT_JOBS)},
        )

    # ------------------------------------------------------------------
    # 5. Read-only preflight side-effect invariants
    # ------------------------------------------------------------------
    def test_preflight_side_effect_invariants_snapshot_audit_and_mocks(self):
        self.policy(allowed_destinations=['local'])
        (self.home / '.env').write_text('API_SERVER_KEY=planted-side-effect-key-0123456789\n')
        (self.home / 'auth.json').write_text(json.dumps({'token': 'planted-side-effect-auth'}))
        self.write_jobs(
            dict(id='one', name='Routine', enabled=True, schedule='0 9 * * *', timezone='UTC',
                 deliver='local', provider='new', model='m1', reasoning_effort='high',
                 prompt='Side effect prompt planted-side-effect-prompt'),
            dict(id='dep', name='Dependency', enabled=True, schedule='0 3 * * *', timezone='UTC'),
        )
        self.write_ledgers(
            executions=[('ex1', 'dep', 'completed', '2026-01-01T00:00:00Z',
                         '2026-01-01T00:00:00Z', '2026-01-01T00:01:00Z')],
            deliveries=[('ex1', 'dep', 'delivered', 'secret', '2026-01-01T00:02:00Z',
                         '2026-01-01T00:02:00Z')],
        )
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        before = self.snapshot(self.root)
        result = b.preview_bot_job_schedule(
            'alpha', job_id='one', context_from=['dep'], after='2026-01-01T00:00:00Z', occurrences=2)
        self.assertEqual(before, self.snapshot(self.root))
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assertFalse(result['side_effects'])
        self.assertFalse(result['applied'])
        self.assertTrue(result['policy_active'])
        self.assertEqual(result['prerequisites'][0]['delivery_status'], 'delivered')
        self.api_mock.assert_not_called()
        self.http_client.assert_not_called()
        self.assertTrue(all(code == jp.SCHEDULE_CODE for code in self.hermes_codes))
        self.assertTrue(all(payload.get('home') == str(self.home) for payload in self.hermes_payloads))

        # A pre-existing audit receipt is neither appended nor changed.
        b.BASE.mkdir(parents=True, exist_ok=True, mode=0o700)
        (b.BASE / 'audit.jsonl').write_text(json.dumps({'action': 'seed'}) + '\n')
        before_audit = self.snapshot(self.root)
        with mock.patch.object(
            v, '_deliver_saved_output', new_callable=mock.AsyncMock,
            side_effect=AssertionError('Unexpected delivery'),
        ) as deliver_mock:
            again = b.preview_bot_job_schedule(
                'alpha', job_id='one', context_from=['dep'],
                after='2026-01-01T00:00:00Z', occurrences=1)
            deliver_mock.assert_not_called()
        self.assertEqual(before_audit, self.snapshot(self.root))
        self.assertEqual((b.BASE / 'audit.jsonl').read_text(), json.dumps({'action': 'seed'}) + '\n')
        self.assertFalse(again['side_effects'])
        self.assertFalse(again['applied'])
        self.api_mock.assert_not_called()
        self.http_client.assert_not_called()

    # ------------------------------------------------------------------
    # 6. Policy scope, invalid policy, secret redaction and untrusted stores
    # ------------------------------------------------------------------
    def test_policy_scope_read_tier_and_invalid_policy_fail_closed(self):
        (self.beta_home / '.env').write_text('API_SERVER_KEY=beta-planted-secret-0123456789\n')
        (self.beta_home / 'auth.json').write_text(json.dumps({'token': 'beta-auth-secret'}))
        self.write_jobs(
            dict(id='beta-secret-job', name='Beta secret name',
                 prompt='beta-prompt-secret', enabled=True,
                 schedule='0 9 * * *', timezone='UTC'),
            home=self.beta_home,
        )
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'], allowed_models=['old/*'])
        for kwargs in (dict(schedule='0 9 * * *'), dict(job_id='beta-secret-job')):
            with self.subTest(kwargs=kwargs):
                with self.assertRaisesRegex(b.BridgeError, 'Policy denies access to this bot') as caught:
                    b.preview_bot_job_schedule('beta', after='2026-01-01T00:00:00Z', **kwargs)
                message = str(caught.exception)
                for secret in ('beta-planted-secret', 'beta-auth-secret', 'beta-prompt-secret',
                               'Beta secret name', 'beta-secret-job'):
                    self.assertNotIn(secret, message)
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies access to this bot'):
            jp.preview_bot_job_schedule('beta', schedule='0 9 * * *', after='2026-01-01T00:00:00Z')
        self.assertEqual(self.hermes_codes, [])
        self.api_mock.assert_not_called()
        self.http_client.assert_not_called()
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

        self.policy(allowed_bots=['alpha', 'beta'], allowed_tiers=['operate', 'admin'],
                    allowed_models=['old/*'])
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: read'):
            b.preview_bot_job_schedule('alpha')
        self.policy(allowed_bots=['alpha'], allowed_tiers={'alpha': ['operate']},
                    allowed_models=['old/*'])
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: read'):
            b.preview_bot_job_schedule('alpha')
        self.assertEqual(self.hermes_codes, [])

        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'], allowed_models=['old/*'])
        allowed = self.base_call()
        self.assertTrue(allowed['policy_active'])
        self.assertTrue(allowed['valid'])
        self.assertEqual(allowed['status'], 'ready')

        invalid_payloads = [
            '{broken json token=policy-secret',
            '{}',
            '[]',
            json.dumps({'allowed_bots': 'alpha'}),
            json.dumps({'allowed_bots': ['../beta']}),
            json.dumps({'allowed_bots': ['alpha'], 'allowed_tiers': 'read'}),
            json.dumps({'allowed_bots': ['alpha'], 'allowed_tiers': ['owner']}),
            json.dumps({'allowed_bots': ['alpha'], 'allowed_models': {'alpha': 'old/*'}}),
            json.dumps({'allowed_bots': ['alpha'], 'allowed_destinations': 'local'}),
            json.dumps({'allowed_bots': ['alpha'], 'bots': []}),
            json.dumps({'allowed_bots': ['alpha'], 'bots': {'alpha': {'allowed_tiers': ['owner']}}}),
        ]
        calls_before = len(self.hermes_codes)
        for payload in invalid_payloads:
            with self.subTest(payload=payload[:60]):
                (b.BASE / 'policy.json').write_text(payload)
                with self.assertRaises(b.BridgeError) as caught:
                    b.preview_bot_job_schedule('alpha')
                self.assertEqual(str(caught.exception), 'Invalid policy file; access denied')
                self.assertNotIn('policy-secret', str(caught.exception))
        self.assertEqual(len(self.hermes_codes), calls_before)
        self.api_mock.assert_not_called()
        self.http_client.assert_not_called()
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

        policy_path = b.BASE / 'policy.json'
        policy_path.unlink()
        external = self.root / 'external-policy.json'
        external.write_text(json.dumps({'allowed_bots': ['alpha']}))
        policy_path.symlink_to(external)
        with self.assertRaises(b.BridgeError) as caught:
            b.preview_bot_job_schedule('alpha')
        self.assertNotIn('external-policy', str(caught.exception))
        self.assertEqual(len(self.hermes_codes), calls_before)

    def test_planted_secrets_never_appear_in_preview_output(self):
        secrets = {
            'api': 'planted-api-key-value-0123456789',
            'provider': 'planted-opencode-secret-value',
            'auth': 'planted-auth-json-secret',
            'prompt': 'planted-prompt-secret-value',
            'result': 'planted-ledger-result-secret',
            'base_url': 'planted-base-url-key-value',
            'base_pass': 'planted-base-pass-value',
            'dest': 'planted-destination-token-value',
            'dep_name': 'planted-dep-name-key-value',
        }
        (self.home / '.env').write_text(
            f'API_SERVER_KEY={secrets["api"]}\n'
            f'OPENCODE_GO_API_KEY={secrets["provider"]}\n'
        )
        (self.home / 'auth.json').write_text(json.dumps({
            'access_token': secrets['auth'],
            'refresh_token': 'planted-refresh-secret',
        }))
        self.write_jobs(
            dict(
                id='one', name='Routine api_key=name-secret-value', enabled=True,
                schedule='0 9 * * *', timezone='UTC',
                prompt=f'Prompt {secrets["prompt"]} API_SERVER_KEY={secrets["api"]}',
                deliver=f'https://example.invalid/hook?token={secrets["dest"]}',
                provider='new', model='m1',
                base_url=(f'https://user:{secrets["base_pass"]}@host.invalid/v1'
                          f'?api_key={secrets["base_url"]}'),
                context_from=['dep'],
            ),
            dict(
                id='dep',
                name=f'Dependency api_key={secrets["dep_name"]} sk-dependencykey123 ' + ('X' * 400),
                enabled=True, schedule='0 3 * * *', timezone='UTC',
            ),
        )
        self.write_ledgers(
            executions=[('ex1', 'dep', 'completed', '2026-01-01T00:00:00Z',
                         '2026-01-01T00:00:00Z', '2026-01-01T00:01:00Z')],
            deliveries=[('ex1', 'dep', 'delivered', secrets['result'],
                         '2026-01-01T00:02:00Z', '2026-01-01T00:02:00Z')],
        )
        result = b.preview_bot_job_schedule(
            'alpha', job_id='one', after='2026-01-01T00:00:00Z', occurrences=2)
        serialized = json.dumps(result)
        for label, secret in secrets.items():
            with self.subTest(secret=label):
                self.assertNotIn(secret, serialized)
        for secret in ('name-secret-value', 'planted-refresh-secret', 'sk-dependencykey123'):
            self.assertNotIn(secret, serialized)
        self.assertIn('[REDACTED]', result['model']['effective']['base_url'])
        self.assertIn('[REDACTED]', result['destination']['value'])
        self.assertIn('[REDACTED]', result['prerequisites'][0]['name'])
        self.assertLessEqual(len(result['prerequisites'][0]['name']), 120)
        self.assertLessEqual(len(result['destination']['value']), jp.MAX_DEST_CHARS)

    def test_malformed_and_untrusted_jobs_or_config_and_ledgers_degrade_safely(self):
        self.write_jobs(dict(
            id='dep', name='Dependency', enabled=True, schedule='0 3 * * *', timezone='UTC'))

        # Malformed jobs.json fails closed as a safe BridgeError without echoing content.
        jobs_path = self.home / 'cron' / 'jobs.json'
        jobs_path.write_text('{"jobs": [ broken token=jobs-secret-value')
        with self.assertRaises(b.BridgeError) as caught:
            self.base_call()
        self.assertEqual(str(caught.exception), 'Invalid jobs file')
        self.assertNotIn('jobs-secret-value', str(caught.exception))
        self.assertNotIn('Expecting', str(caught.exception))

        # Untrusted symlinked jobs.json is refused safely.
        external_jobs = self.root / 'external-jobs.json'
        external_jobs.write_text(json.dumps({'jobs': [dict(
            id='external', name='External token=external-jobs-secret', enabled=True,
            schedule='0 9 * * *', prompt='external prompt secret')]}))
        jobs_path.unlink()
        jobs_path.symlink_to(external_jobs)
        with self.assertRaises(b.BridgeError) as caught:
            self.base_call()
        self.assertNotIn('external-jobs-secret', str(caught.exception))
        jobs_path.unlink()
        # Dangling symlinked jobs.json also fails closed instead of looking empty.
        jobs_path.symlink_to(self.root / 'missing-jobs.json')
        with self.assertRaises(b.BridgeError) as caught:
            self.base_call()
        self.assertEqual(str(caught.exception), 'Refusing jobs.json: untrusted file')
        jobs_path.unlink()
        # Hardlinked jobs.json is untrusted too.
        os.link(external_jobs, jobs_path)
        with self.assertRaises(b.BridgeError) as caught:
            self.base_call()
        self.assertNotIn('external-jobs-secret', str(caught.exception))
        jobs_path.unlink()
        self.write_jobs(dict(
            id='dep', name='Dependency', enabled=True, schedule='0 3 * * *', timezone='UTC'))

        # Untrusted symlinked cron directory is refused safely.
        shutil.rmtree(self.home / 'cron')
        external_cron = self.root / 'external-cron'
        external_cron.mkdir()
        (external_cron / 'jobs.json').write_text(json.dumps({'jobs': []}))
        (self.home / 'cron').symlink_to(external_cron, target_is_directory=True)
        with self.assertRaises(b.BridgeError) as caught:
            self.base_call()
        self.assertNotIn('external-cron', str(caught.exception))
        (self.home / 'cron').unlink()
        (self.home / 'cron').mkdir()
        self.write_jobs(dict(
            id='dep', name='Dependency', enabled=True, schedule='0 3 * * *', timezone='UTC'))

        # Malformed config degrades to a warning and never leaks its content.
        config_path = self.home / 'config.yaml'
        config_path.write_text('{"model": broken token=config-secret-value')
        degraded = self.base_call(context_from=['dep'])
        serialized = json.dumps(degraded)
        self.assertNotIn('config-secret-value', serialized)
        self.assertIn('config_unavailable', self.codes(degraded['warnings']))
        self.assertIn('model_route_unconfigured', self.codes(degraded['warnings']))
        self.assertEqual(degraded['model']['effective'], {'provider': '', 'model': ''})
        self.assertTrue(degraded['valid'])
        self.assertEqual(degraded['status'], 'unverified')

        # Untrusted config symlink degrades the same way.
        external_config = self.root / 'external-config.json'
        external_config.write_text(json.dumps({
            'model': {'provider': 'old', 'default': 'm0'},
            'agent': {'reasoning_effort': 'token=config-symlink-secret'},
        }))
        config_path.unlink()
        config_path.symlink_to(external_config)
        symlinked_config = self.base_call(context_from=['dep'])
        serialized_config = json.dumps(symlinked_config)
        self.assertNotIn('config-symlink-secret', serialized_config)
        self.assertIn('config_unavailable', self.codes(symlinked_config['warnings']))
        config_path.unlink()
        config_path.symlink_to(self.root / 'missing-config.yaml')
        dangling_config = self.base_call(context_from=['dep'])
        self.assertIn('config_unavailable', self.codes(dangling_config['warnings']))
        self.assertEqual(dangling_config['model']['effective'], {'provider': '', 'model': ''})
        config_path.unlink()
        self.write_config({'model': {'provider': 'old', 'default': 'm0'}})

        # Malformed SQLite ledger degrades to an unverified prerequisite warning.
        self.write_db(
            self.home / 'cron' / 'executions.db',
            ['CREATE TABLE executions (id TEXT)'],
            [],
        )
        (self.home / 'cron' / 'executions.db').write_bytes(b'not sqlite token=ledger-secret-value')
        malformed_ledger = self.base_call(context_from=['dep'])
        serialized_ledger = json.dumps(malformed_ledger)
        self.assertNotIn('ledger-secret-value', serialized_ledger)
        self.assertIn('ledger_unavailable', self.codes(malformed_ledger['warnings']))
        self.assertTrue(malformed_ledger['valid'])
        self.assertFalse(malformed_ledger['prerequisites'][0]['verified'])
        self.assertEqual(malformed_ledger['status'], 'unverified')

        # Symlinked ledger is refused rather than read from outside the profile.
        external_ledger = self.root / 'external-executions.db'
        self.write_db(
            external_ledger,
            ['''CREATE TABLE executions (
                id TEXT, job_id TEXT, status TEXT, claimed_at TEXT)'''],
            [("INSERT INTO executions VALUES ('x','dep','completed','token=external-ledger-secret')", ())],
        )
        ledger_path = self.home / 'cron' / 'executions.db'
        ledger_path.unlink()
        ledger_path.symlink_to(external_ledger)
        symlink_ledger = self.base_call(context_from=['dep'])
        serialized_symlink = json.dumps(symlink_ledger)
        self.assertNotIn('external-ledger-secret', serialized_symlink)
        self.assertIn('ledger_unavailable', self.codes(symlink_ledger['warnings']))
        self.assertFalse(symlink_ledger['prerequisites'][0]['verified'])
        self.assertEqual(symlink_ledger['status'], 'unverified')

        # Dangling ledger symlink is also refused rather than treated as absent.
        ledger_path.unlink()
        ledger_path.symlink_to(self.root / 'missing-executions.db')
        dangling_ledger = self.base_call(context_from=['dep'])
        self.assertIn('ledger_unavailable', self.codes(dangling_ledger['warnings']))
        self.assertFalse(dangling_ledger['prerequisites'][0]['verified'])
        ledger_path.unlink()

        # Malformed ledger rows (non-dict values and bad status types) never crash.
        def malformed_rows(home, filename, table):
            if table == 'executions':
                return [{
                    'id': 'ex1', 'job_id': 'dep', 'status': 'completed',
                    'claimed_at': '2026-01-01T00:00:00Z', 'scheduled_instant': '',
                    'finished_at': '2026-01-01T00:01:00Z',
                }]
            if table == 'deliveries':
                return [None, 'bad', {
                    'execution_id': 'ex1', 'job_id': 'dep', 'status': 123,
                    'content': 'token=row-secret', 'created_at': None, 'finished_at': None,
                }]
            return [None, 'bad', {'execution_id': 'ex1', 'terminal_status': {'x': 1}}]

        with mock.patch.object(jp.w, 'ledger', side_effect=malformed_rows):
            malformed_rows_result = self.base_call(context_from=['dep'])
        serialized_rows = json.dumps(malformed_rows_result)
        self.assertNotIn('row-secret', serialized_rows)
        self.assertIn('ledger_unavailable', self.codes(malformed_rows_result['warnings']))
        dep = malformed_rows_result['prerequisites'][0]
        self.assertEqual(dep['last_execution_status'], 'completed')
        self.assertEqual(dep['delivery_status'], 'unverified')
        self.assertTrue(dep['verified'])

        # Oversized ledger results are capped and reported; the caller requests a bounded query.
        warnings = []
        failed = [False]
        with mock.patch.object(jp.w, 'ledger', return_value=[{'id': str(i)} for i in range(jp.MAX_LEDGER_ROWS + 5)]) as ledger_mock:
            rows = jp._safe_ledger(self.home, 'executions.db', 'executions', warnings, failed)
        self.assertEqual(len(rows), jp.MAX_LEDGER_ROWS)
        self.assertIn('ledger_truncated', self.codes(warnings))
        ledger_mock.assert_called_once_with(
            self.home, 'executions.db', 'executions', max_rows=jp.MAX_LEDGER_ROWS + 1)

        # Real ledgers honor the bounded query without changing the legacy full-read default.
        self.write_db(
            self.home / 'cron' / 'executions.db',
            ['''CREATE TABLE executions (
                id TEXT, job_id TEXT, status TEXT, claimed_at TEXT,
                scheduled_instant TEXT, finished_at TEXT)'''],
            [('INSERT INTO executions VALUES (?,?,?,?,?,?)',
              (f'ex{i}', 'dep', 'completed', '2026-01-01T00:00:00Z', '', ''))
             for i in range(jp.MAX_LEDGER_ROWS + 5)],
        )
        self.assertEqual(len(w.ledger(self.home, 'executions.db', 'executions')), jp.MAX_LEDGER_ROWS + 5)
        warnings = []
        failed = [False]
        rows = jp._safe_ledger(self.home, 'executions.db', 'executions', warnings, failed)
        self.assertEqual(len(rows), jp.MAX_LEDGER_ROWS)
        self.assertIn('ledger_truncated', self.codes(warnings))

    def test_secret_redaction_common_token_formats_and_url_userinfo(self):
        planted = {
            'github': 'ghp_abcdefgh12345678',
            'slack': 'xoxb-123456-abcdef',
            'aws': 'AKIAABCDEFGHIJKLMNOP',
            'jwt': 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart',
            'private': 'secretkeymaterial',
            'base_pass': 'basepassvalue',
            'base_key': 'basekeyvalue',
            'dest_pass': 'destpassvalue',
            'dest_token': 'desttokenvalue',
            'dest_sig': 'destsigvalue',
        }
        long_name = (
            f"Routine {planted['github']} {planted['slack']} {planted['aws']} {planted['jwt']} "
            f"-----BEGIN PRIVATE KEY----- {planted['private']} -----END PRIVATE KEY-----"
        )
        self.write_jobs(dict(
            id='secret-formats', name=long_name, enabled=True,
            schedule='0 9 * * *', timezone='UTC',
            provider='new', model='m1',
            base_url=(f"https://user:{planted['base_pass']}@host.invalid/v1"
                      f"?api_key={planted['base_key']}"),
            deliver=(f"https://user:{planted['dest_pass']}@hooks.invalid/hook"
                     f"?access_token={planted['dest_token']}&sig={planted['dest_sig']}"),
        ))
        result = b.preview_bot_job_schedule(
            'alpha', job_id='secret-formats', after='2026-01-01T00:00:00Z', occurrences=1)
        serialized = json.dumps(result)
        for label, secret in planted.items():
            with self.subTest(secret=label):
                self.assertNotIn(secret, serialized)
        self.assertIn('[REDACTED]', result['destination']['value'])
        self.assertIn('[REDACTED]', result['model']['effective']['base_url'])

        arg_result = self.base_call(deliver='https://user:argsecretpass@hooks.invalid/a?token=argsecret')
        arg_serialized = json.dumps(arg_result)
        self.assertNotIn('argsecretpass', arg_serialized)
        self.assertNotIn('argsecret', arg_serialized)
        self.assertIn('[REDACTED]', arg_result['destination']['value'])

    def test_bounded_inputs_jobs_conflicts_and_malformed_boundary(self):
        calls_before = len(self.hermes_codes)
        with self.assertRaisesRegex(b.BridgeError, 'schedule is too long'):
            self.base_call(schedule='0 9 * * * ' + 'x' * 600)
        with self.assertRaisesRegex(b.BridgeError, 'after must be a valid ISO datetime'):
            self.base_call(after='2026-01-01T00:00:00Z' + '0' * 200)
        long_tz = self.base_call(timezone='A' * 200)
        self.assertIn('timezone_invalid', self.codes(long_tz['blockers']))
        self.assertEqual(long_tz['schedule']['occurrences'], [])
        self.assertEqual(len(self.hermes_codes), calls_before)

        self.write_jobs(dict(
            id='long-schedule', name='Long', enabled=True,
            schedule='0 9 * * * ' + 'x' * 600, timezone='UTC'))
        long_job = b.preview_bot_job_schedule(
            'alpha', job_id='long-schedule', after='2026-01-01T00:00:00Z', occurrences=1)
        self.assertIn('schedule_invalid', self.codes(long_job['blockers']))
        self.assertEqual(long_job['schedule']['occurrences'], [])
        self.assertEqual(len(self.hermes_codes), calls_before)
        self.assertLess(len(json.dumps(long_job)), 20000)

        self.write_jobs()
        huge_ctx = self.base_call(context_from=[f'ghost-{i}' for i in range(1500)])
        self.assertEqual(len(huge_ctx['prerequisites']), jp.MAX_CONTEXT_ITEMS)
        self.assertIn('context_from_truncated', self.codes(huge_ctx['warnings']))
        self.assertLess(len(json.dumps(huge_ctx)), 40000)

        self.write_jobs(*[
            dict(id=f'job-{i:03d}', name=f'Job {i:03d}', enabled=True,
                 schedule='1m', timezone='UTC')
            for i in range(jp.MAX_CONFLICT_JOBS)
        ])
        bounded = self.base_call(
            schedule='1m', after='2026-01-01T09:00:00Z', occurrences=20)
        self.assertIn('conflicts_truncated', self.codes(bounded['warnings']))
        self.assertEqual(len(bounded['conflicts']), jp.MAX_CONFLICTS)
        self.assertEqual(bounded['conflict_count'], jp.MAX_CONFLICTS)
        self.assertEqual(bounded['conflicts_count'], jp.MAX_CONFLICTS)
        self.assertEqual(len(self.hermes_payloads[-1]['requests']), 1 + jp.MAX_CONFLICT_JOBS)
        self.assertLess(len(json.dumps(bounded)), 200000)

        self.write_jobs(*[
            dict(id=f'j-{i:03d}', name=f'J {i:03d}', enabled=True,
                 schedule='1h', timezone='UTC')
            for i in range(jp.MAX_JOBS + 5)
        ])
        capped = self.base_call(
            schedule='1h', after='2026-01-01T09:00:00Z', occurrences=1)
        self.assertIn('jobs_truncated', self.codes(capped['warnings']))
        self.assertLessEqual(len(self.hermes_payloads[-1]['requests']), 1 + jp.MAX_CONFLICT_JOBS)
        self.assertLessEqual(len(capped['conflicts']), jp.MAX_CONFLICTS)
        self.assertLess(len(json.dumps(capped)), 200000)

        self.write_jobs()
        valid_occ = self.render_occurrence(
            datetime(2026, 1, 2, 9, 0, tzinfo=timezone.utc), ZoneInfo('UTC'))
        deep = 'leaf'
        for _ in range(100):
            deep = {'a': deep}
        payload = {
            'ok': True,
            'resolved': {
                'kind': 'cron', 'huge': 10 ** 400, 'bad': float('nan'),
                'items': list(range(2000)), 'deep': deep,
            },
            'occurrences': [
                valid_occ,
                dict(valid_occ, timestamp=float('nan')),
                dict(valid_occ, timestamp=float('inf')),
                dict(valid_occ, timestamp=10 ** 400),
                dict(valid_occ, at='bad-time', timestamp='bad'),
            ],
        }
        with mock.patch.object(jp, '_run_schedules', return_value=[payload]):
            result = self.base_call(
                schedule='0 9 * * *', after='2026-01-01T00:00:00Z', occurrences=2)
        json.dumps(result)
        self.assertEqual(result['schedule']['count'], 1)
        self.assertEqual(result['schedule']['occurrences'][0]['timestamp'], valid_occ['timestamp'])
        self.assertEqual(result['schedule']['resolved']['huge'], '[TRUNCATED]')
        self.assertEqual(result['schedule']['resolved']['bad'], '[TRUNCATED]')

    # ------------------------------------------------------------------
    # 7. MCP catalog count and read-governed schema registration
    # ------------------------------------------------------------------
    def test_mcp_catalog_count_and_preview_schema(self):
        tools = {tool.name: tool for tool in asyncio.run(b.mcp.list_tools())}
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
        for _bundle_tool in ('apply_bot_config_bundle', 'get_bot_config_bundle_state'):
            self.assertIn(_bundle_tool, tools)
            self.assertTrue(callable(getattr(b, _bundle_tool)))
        for name in ('list_mcp_connectors', 'configure_mcp_connector',
                     'discover_mcp_connector'):
            self.assertIn(name, tools)
        self.assertIn('preview_bot_job_schedule', tools)
        self.assertIn('ingest_gateway_heartbeat_observation', tools)
        self.assertIn('get_external_heartbeat_status', tools)
        for name in ('add_kanban_dependency', 'remove_kanban_dependency', 'request_kanban_review',
                     'record_kanban_review_receipt', 'complete_kanban_card',
                     'get_kanban_card_review'):
            self.assertIn(name, tools)
        schema = tools['preview_bot_job_schedule'].input_schema
        self.assertEqual(schema.get('type'), 'object')
        props = schema['properties']
        self.assertEqual(props['bot']['type'], 'string')
        for field in ('job_id', 'schedule', 'timezone', 'deliver', 'provider', 'model',
                      'reasoning_effort', 'after'):
            self.assertEqual(props[field]['type'], 'string')
            self.assertEqual(props[field]['default'], '')
        self.assertEqual(props['occurrences']['type'], 'integer')
        self.assertEqual(props['occurrences']['default'], 5)
        self.assertEqual(props['context_from']['default'], None)
        variants = props['context_from']['anyOf']
        self.assertIn({'type': 'string'}, variants)
        self.assertIn({'type': 'null'}, variants)
        self.assertTrue(any(item.get('type') == 'array' for item in variants))
        self.assertEqual(schema.get('required'), ['bot'])

        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'], allowed_models=['old/*'])
        result = self.base_call()
        self.assertTrue(result['policy_active'])
        self.assertTrue(result['valid'])
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: operate'):
            b.set_bot_model('alpha', 'new', 'm1')


if __name__ == '__main__':
    unittest.main()
