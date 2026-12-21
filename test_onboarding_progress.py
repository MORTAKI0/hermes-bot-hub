"""HBH-27 aggregate onboarding progress acceptance using disposable fixtures only."""
import asyncio
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile
import unittest
from unittest import mock

import bridge as b
import onboarding_progress as op
import wave1 as w


PII_SENTINELS = (
    'CUSTOMER_PII_SECRET',
    'customer@example.com',
    '+15551234567',
    '123 Customer Secret Street',
    'sk-live-customer-secret-value',
    'password=customer-secret',
    'RAW_TRANSCRIPT_SECRET',
    'OWNER_NAME_SECRET',
)


def snapshot_tree(root):
    entries = {}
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


class OnboardingProgressTests(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='bot-hub-hbh27-')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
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
        env = mock.patch.dict(os.environ, {}, clear=False)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop('HERMES_BRIDGE_POLICY', None)
        b.PROFILES.mkdir(mode=0o700)
        os.chmod(b.PROFILES, 0o700)
        self.alpha = self.make_profile('alpha')
        self.beta = self.make_profile('beta')

    # ------------------------------------------------------------------ fixtures

    def make_profile(self, name):
        home = b.PROFILES / name
        home.mkdir(mode=0o700)
        os.chmod(home, 0o700)
        (home / 'config.yaml').write_text(json.dumps({
            'model': {'provider': 'old', 'default': 'm0', 'base_url': 'https://old'},
        }))
        (home / 'profile.yaml').write_text('{}')
        (home / 'SOUL.md').write_text('Helpful')
        return home

    def policy(self, **kwargs):
        b.BASE.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(b.BASE, 0o700)
        data = {
            'allowed_bots': ['alpha', 'beta'],
            'allowed_tiers': ['read', 'operate', 'admin'],
            'allowed_models': ['new/*', 'old/*'],
        }
        data.update(kwargs)
        (b.BASE / 'policy.json').write_text(json.dumps(data))

    def source_path(self, home, source):
        return home / 'onboarding' / Path(op.SOURCE_DEFS[source]['path']).name

    def write_source(self, home, source, lines=None, *, rows=None, mode=0o600):
        directory = home / 'onboarding'
        directory.mkdir(mode=0o700, exist_ok=True)
        os.chmod(directory, 0o700)
        path = self.source_path(home, source)
        if path.exists() or path.is_symlink():
            path.unlink()
        if rows is not None:
            lines = [json.dumps(row) for row in rows]
        payload = '\n'.join(lines or [])
        path.write_text(payload + ('\n' if payload else ''))
        os.chmod(path, mode)
        return path

    def step_rows(self, cohort, step, entered, completed, dropped):
        return [
            {'cohort': cohort, 'step': step, 'event': 'entered', 'count': entered},
            {'cohort': cohort, 'step': step, 'event': 'completed', 'count': completed},
            {'cohort': cohort, 'step': step, 'event': 'dropped', 'count': dropped},
        ]

    def seed_full_funnel(self, home, cohort='test-cohort-a', *, append=False):
        provisioning = []
        for step, values in (
            ('requested', (12, 10, 2)),
            ('approved', (9, 8, 1)),
            ('workspace_created', (8, 6, 2)),
        ):
            provisioning.extend(self.step_rows(cohort, step, *values))
        activation = []
        for step, values in (
            ('bot_created', (6, 6, 0)),
            ('first_message', (6, 5, 1)),
            ('setup_complete', (5, 4, 1)),
        ):
            activation.extend(self.step_rows(cohort, step, *values))
        if append:
            for source, new_rows in (
                ('provisioning', provisioning),
                ('activation', activation),
            ):
                path = self.source_path(home, source)
                existing = []
                if path.exists() and path.is_file():
                    existing = [json.loads(line) for line in
                                path.read_text().splitlines() if line.strip()]
                self.write_source(home, source, rows=existing + new_rows)
            return
        self.write_source(home, 'provisioning', rows=provisioning)
        self.write_source(home, 'activation', rows=activation)

    def seed_provisioning_only(self, home, cohort='test-cohort-a'):
        rows = []
        for step, values in (
            ('requested', (12, 10, 2)),
            ('approved', (9, 8, 1)),
            ('workspace_created', (8, 6, 2)),
        ):
            rows.extend(self.step_rows(cohort, step, *values))
        self.write_source(home, 'provisioning', rows=rows)

    def assert_no_sentinels(self, value):
        blob = json.dumps(value, sort_keys=True)
        for sentinel in PII_SENTINELS:
            self.assertNotIn(sentinel, blob)

    # ------------------------------------------------------------------ 1. acceptance funnel

    def test_staged_funnel_completion_dropoff_and_missing_separately(self):
        self.seed_full_funnel(self.alpha)
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        before = snapshot_tree(self.root)
        with mock.patch.object(b, '_run_hermes', side_effect=AssertionError('unexpected')):
            report = b.generate_onboarding_progress_report(
                'alpha', cohort='test-cohort-a')
        self.assertEqual(before, snapshot_tree(self.root))
        self.assertIs(report['read_only'], True)
        self.assertIs(report['applied'], False)
        self.assertIs(report['mutated'], False)
        self.assertIs(report['writes_performed'], False)
        self.assertIs(report['audit_performed'], False)
        self.assertIs(report['outreach_sent'], False)
        self.assertIs(report['customer_contact'], False)
        self.assertIs(report['policy_enforced'], True)
        self.assertIs(report['policy_active'], True)
        self.assertEqual(report['bot'], 'alpha')
        self.assertEqual(report['cohort_count'], 1)
        self.assertEqual(report['scope']['selected_sources'],
                         ['provisioning', 'activation'])
        self.assertEqual([source['status'] for source in report['sources']],
                         ['ok', 'ok'])
        self.assertIs(report['missing_data']['has_missing_data'], False)
        self.assertEqual(report['missing_data']['missing_sources'], [])
        entry = report['cohorts'][0]
        self.assertEqual(entry['cohort'], 'test-cohort-a')
        steps = {step['step']: step for step in entry['steps']}
        self.assertEqual(steps['requested']['entered'], 12)
        self.assertEqual(steps['requested']['completed'], 10)
        self.assertEqual(steps['requested']['dropped'], 2)
        self.assertEqual(steps['requested']['completion_rate'], round(10 / 12, 6))
        self.assertEqual(steps['requested']['drop_off_rate'], round(2 / 12, 6))
        self.assertEqual(steps['requested']['in_progress'], 0)
        self.assertEqual(steps['approved']['drop_off_rate'], round(1 / 9, 6))
        self.assertEqual(steps['workspace_created']['dropped'], 2)
        self.assertEqual(steps['setup_complete']['completion_rate'], 0.8)
        self.assertEqual(steps['setup_complete']['in_progress'], 0)
        for step in entry['steps']:
            self.assertEqual(step['status'], 'observed')
            self.assertEqual(step['quality'], 'ok')
            self.assertIsNone(step['reason_code'])
        conversions = {item['to']: item for item in entry['conversions']}
        self.assertEqual(conversions['approved']['from_completed'], 10)
        self.assertEqual(conversions['approved']['to_entered'], 9)
        self.assertEqual(conversions['approved']['drop_off'], 1)
        self.assertEqual(conversions['approved']['conversion_rate'], 0.9)
        self.assertEqual(conversions['workspace_created']['drop_off'], 0)
        self.assertEqual(conversions['approved']['status'], 'observed')
        overall = entry['overall']
        self.assertEqual(overall['status'], 'observed')
        self.assertEqual(overall['setup_completed'], 4)
        self.assertEqual(overall['setup_completion_rate'], 0.8)
        self.assertEqual(overall['drop_off_total'], 7)
        self.assertEqual(overall['observed_drop_off_total'], 7)
        self.assertEqual(overall['unknown_steps'], [])
        self.assert_no_sentinels(report)

    def test_missing_event_source_stays_unknown_not_zero(self):
        self.seed_provisioning_only(self.alpha)
        report = op.generate_onboarding_progress_report(
            'alpha', cohort='test-cohort-a')
        self.assertEqual([source['status'] for source in report['sources']],
                         ['ok', 'missing'])
        missing_activation = report['sources'][1]
        self.assertEqual(missing_activation['name'], 'activation')
        self.assertIn('missing', missing_activation['error'])
        self.assertIs(report['missing_data']['has_missing_data'], True)
        self.assertEqual(report['missing_data']['missing_source_names'], ['activation'])
        self.assertEqual(
            report['missing_data']['unknown_step_names'],
            ['bot_created', 'first_message', 'setup_complete'])
        self.assertEqual(report['summary']['sources_ok'], 1)
        self.assertEqual(report['summary']['sources_missing'], 1)
        self.assertEqual(report['summary']['sources_unavailable'], 0)
        entry = report['cohorts'][0]
        steps = {step['step']: step for step in entry['steps']}
        self.assertEqual(steps['requested']['status'], 'observed')
        self.assertEqual(steps['workspace_created']['status'], 'observed')
        for name in ('bot_created', 'first_message', 'setup_complete'):
            step = steps[name]
            self.assertEqual(step['status'], 'unknown')
            self.assertEqual(step['reason_code'], 'missing_source')
            self.assertIsNone(step['entered'])
            self.assertIsNone(step['completed'])
            self.assertIsNone(step['dropped'])
            self.assertIsNone(step['completion_rate'])
            self.assertIsNone(step['drop_off_rate'])
            self.assertIsNone(step['in_progress'])
        transitions = {item['to']: item for item in entry['conversions']}
        self.assertEqual(transitions['bot_created']['status'], 'unknown')
        self.assertIsNone(transitions['bot_created']['converted'])
        self.assertIsNone(transitions['bot_created']['drop_off'])
        overall = entry['overall']
        self.assertEqual(overall['status'], 'partial')
        self.assertIsNone(overall['setup_completed'])
        self.assertIsNone(overall['setup_completion_rate'])
        self.assertIsNone(overall['drop_off_total'])
        self.assertEqual(overall['observed_drop_off_total'], 5)
        self.assertEqual(
            overall['unknown_steps'],
            ['bot_created', 'first_message', 'setup_complete'])
        self.assert_no_sentinels(report)

    # ------------------------------------------------------------------ 2. schema, PII, malformed data

    def test_strict_aggregate_schema_rejects_identifiers_and_malformed_rows(self):
        valid = self.step_rows('test-cohort-a', 'requested', 4, 3, 1)
        raw_lines = [json.dumps(row) for row in valid]
        raw_lines.extend([
            '',
            '   ',
            '{not json customer@example.com CUSTOMER_PII_SECRET',
            json.dumps({
                'cohort': 'test-cohort-a', 'step': 'approved', 'event': 'entered',
                'count': 2, 'customer_email': 'customer@example.com',
                'name': 'CUSTOMER_PII_SECRET', 'phone': '+15551234567',
            }),
            json.dumps({
                'cohort': 'test-cohort-a', 'step': 'approved', 'event': 'entered',
                'count': 2, 'transcript': 'RAW_TRANSCRIPT_SECRET',
            }),
            json.dumps({
                'cohort': 'customer@example.com', 'step': 'approved',
                'event': 'entered', 'count': 2,
            }),
            json.dumps({
                'cohort': 'test-cohort-a', 'step': 'bot_created',
                'event': 'entered', 'count': 2,
            }),
            json.dumps({
                'cohort': 'test-cohort-a', 'step': 'approved',
                'event': 'contacted', 'count': 2,
            }),
            json.dumps({
                'cohort': 'test-cohort-a', 'step': 'approved',
                'event': 'entered', 'count': True,
            }),
            json.dumps({
                'cohort': 'test-cohort-a', 'step': 'approved',
                'event': 'entered', 'count': 1.0,
            }),
            json.dumps({
                'cohort': 'test-cohort-a', 'step': 'approved',
                'event': 'entered', 'count': -1,
            }),
            json.dumps({
                'cohort': 'test-cohort-a', 'step': 'approved',
                'event': 'entered', 'count': 10 ** 9 + 1,
            }),
            json.dumps({
                'cohort': 'test-cohort-a', 'step': 'approved',
                'event': 'entered', 'count': '2',
            }),
            json.dumps(['CUSTOMER_PII_SECRET']),
            json.dumps('customer@example.com'),
            'null',
            '[' * 1500 + ']' * 1500,
        ])
        self.write_source(self.alpha, 'provisioning', raw_lines)
        report = b.generate_onboarding_progress_report(
            'alpha', cohort='test-cohort-a')
        self.assert_no_sentinels(report)
        # Invalid identifiers and extra-key rows are never echoed anywhere.
        for sentinel in PII_SENTINELS:
            self.assertNotIn(sentinel, json.dumps(report))
        provisioning = report['sources'][0]
        self.assertEqual(provisioning['status'], 'ok')
        self.assertEqual(provisioning['valid_records'], 3)
        self.assertEqual(provisioning['records_read'], 18)
        self.assertEqual(provisioning['invalid_records'], 15)
        self.assertEqual(provisioning['records_used'], 3)
        steps = {step['step']: step for step in report['cohorts'][0]['steps']}
        self.assertEqual(steps['requested']['status'], 'observed')
        self.assertEqual(steps['requested']['entered'], 4)
        self.assertEqual(steps['requested']['completed'], 3)
        self.assertEqual(steps['requested']['dropped'], 1)
        self.assertEqual(steps['approved']['status'], 'unknown')
        self.assertEqual(steps['approved']['reason_code'], 'no_events')
        self.assertIsInstance(report['generated_at'], str)
        self.assertLess(len(json.dumps(report)), 100000)

    def test_rejects_untrusted_sources_without_content_or_write(self):
        path = self.source_path(self.alpha, 'activation')
        target = self.alpha / 'outside.jsonl'
        target.write_text(json.dumps(
            {'cohort': 'test-cohort-a', 'step': 'bot_created',
             'event': 'entered', 'count': 9}))
        os.chmod(target, 0o600)
        directory = self.alpha / 'onboarding'

        def reset():
            if directory.is_symlink() or directory.is_file():
                directory.unlink()
            elif directory.exists():
                shutil.rmtree(directory)
            self.seed_full_funnel(self.alpha)

        def symlink_file():
            path.unlink()
            path.symlink_to(target)

        def broad_mode():
            os.chmod(path, 0o644)

        def hardlink_file():
            link = self.alpha / 'hardlink.jsonl'
            if link.exists():
                link.unlink()
            link.write_text(path.read_text())
            os.chmod(link, 0o600)
            path.unlink()
            os.link(link, path)

        def invalid_utf8():
            path.write_bytes(b'\xff\xfe\x00RAW_TRANSCRIPT_SECRET')
            os.chmod(path, 0o600)

        def symlink_dir():
            shutil.rmtree(directory)
            directory.symlink_to(self.beta / 'onboarding')

        def writable_dir():
            os.chmod(directory, 0o777)

        cases = [
            ('symlink_file', 'activation', 'untrusted', symlink_file),
            ('broad_mode', 'activation', 'permissions', broad_mode),
            ('hardlink', 'activation', 'untrusted', hardlink_file),
            ('invalid_utf8', 'activation', 'UTF-8', invalid_utf8),
            ('symlink_dir', 'provisioning', 'directory', symlink_dir),
            ('writable_dir', 'provisioning', 'directory', writable_dir),
        ]
        for label, source, expected, mutate in cases:
            with self.subTest(label=label):
                reset()
                mutate()
                report = b.generate_onboarding_progress_report(
                    'alpha', cohort='test-cohort-a')
                descriptor = next(
                    item for item in report['sources'] if item['name'] == source)
                self.assertEqual(descriptor['status'], 'unavailable')
                self.assertIn(expected, descriptor['error'])
                self.assert_no_sentinels(report)
                entry = report['cohorts'][0]
                steps = {step['step']: step for step in entry['steps']}
                source_steps = op.SOURCE_DEFS[source]['steps']
                for step_name in source_steps:
                    self.assertEqual(steps[step_name]['status'], 'unknown')
                    self.assertEqual(
                        steps[step_name]['reason_code'], 'unavailable_source')
                    self.assertIsNone(steps[step_name]['entered'])
                self.assertIs(report['missing_data']['has_missing_data'], True)
        reset()

    def test_source_size_and_record_limits_fail_safe(self):
        self.seed_full_funnel(self.alpha)
        with mock.patch.object(op, 'MAX_SOURCE_BYTES', 50):
            report = b.generate_onboarding_progress_report(
                'alpha', cohort='test-cohort-a')
            descriptor = next(
                item for item in report['sources'] if item['name'] == 'provisioning')
            self.assertEqual(descriptor['status'], 'unavailable')
            self.assertIn('size limit', descriptor['error'])
            steps = {step['step']: step for step in report['cohorts'][0]['steps']}
            self.assertIsNone(steps['requested']['entered'])
        self.seed_full_funnel(self.alpha)
        with mock.patch.object(op, 'MAX_RECORDS', 2):
            report = b.generate_onboarding_progress_report(
                'alpha', cohort='test-cohort-a')
            descriptor = next(
                item for item in report['sources'] if item['name'] == 'provisioning')
            self.assertEqual(descriptor['status'], 'unavailable')
            self.assertIn('too many records', descriptor['error'])
            steps = {step['step']: step for step in report['cohorts'][0]['steps']}
            self.assertEqual(steps['requested']['status'], 'unknown')
            self.assertEqual(steps['requested']['reason_code'], 'unavailable_source')

    def test_missing_event_types_inconsistent_and_zero_counts_stay_truthful(self):
        self.write_source(self.alpha, 'activation', rows=[])
        # Only entered is recorded: rates stay unknown, not zero.
        self.write_source(self.alpha, 'provisioning', rows=[
            {'cohort': 'test-cohort-a', 'step': 'requested',
             'event': 'entered', 'count': 5},
        ])
        report = b.generate_onboarding_progress_report(
            'alpha', cohort='test-cohort-a')
        steps = {step['step']: step for step in report['cohorts'][0]['steps']}
        requested = steps['requested']
        self.assertEqual(requested['status'], 'unknown')
        self.assertEqual(requested['reason_code'], 'incomplete_events')
        self.assertIsNone(requested['entered'])
        self.assertIsNone(requested['completed'])
        self.assertIsNone(requested['dropped'])
        self.assertIsNone(requested['completion_rate'])
        self.assertIsNone(requested['drop_off_rate'])
        self.assertIsNone(requested['in_progress'])
        self.assertEqual(steps['approved']['status'], 'unknown')
        self.assertEqual(steps['approved']['reason_code'], 'no_events')
        overall = report['cohorts'][0]['overall']
        self.assertEqual(overall['status'], 'unknown')
        self.assertIsNone(overall['observed_drop_off_total'])
        self.assertIs(report['missing_data']['has_missing_data'], True)
        self.assertIn('requested', report['missing_data']['unknown_step_names'])
        self.assertEqual(report['sources'][0]['status'], 'ok')
        self.assertEqual(report['sources'][0]['valid_records'], 1)
        self.assertEqual(report['sources'][1]['status'], 'ok')

        # Contradictory counts do not fabricate rates.
        self.seed_full_funnel(self.alpha)
        rows = self.step_rows('test-cohort-a', 'setup_complete', 5, 4, 1)
        rows[1]['count'] = 6
        rows_file = self.alpha / 'onboarding' / 'activation_events.jsonl'
        all_rows = [json.loads(line) for line in rows_file.read_text().splitlines()]
        all_rows = [row for row in all_rows if row['step'] != 'setup_complete']
        all_rows.extend(rows)
        self.write_source(self.alpha, 'activation', rows=all_rows)
        report = b.generate_onboarding_progress_report(
            'alpha', cohort='test-cohort-a')
        steps = {step['step']: step for step in report['cohorts'][0]['steps']}
        final = steps['setup_complete']
        self.assertEqual(final['status'], 'observed')
        self.assertEqual(final['quality'], 'inconsistent')
        self.assertIsNone(final['completion_rate'])
        self.assertIsNone(final['drop_off_rate'])
        self.assertIsNone(final['in_progress'])
        self.assertIsNone(report['cohorts'][0]['overall']['setup_completion_rate'])

        # Explicit zero counts are observed zeros, with an undefined rate.
        zero_rows = []
        for step in op.STEPS:
            zero_rows.extend(self.step_rows('test-cohort-a', step, 0, 0, 0))
        prov = [row for row in zero_rows if row['step'] in
                op.SOURCE_DEFS['provisioning']['steps']]
        act = [row for row in zero_rows if row['step'] in
               op.SOURCE_DEFS['activation']['steps']]
        self.write_source(self.alpha, 'provisioning', rows=prov)
        self.write_source(self.alpha, 'activation', rows=act)
        report = b.generate_onboarding_progress_report(
            'alpha', cohort='test-cohort-a')
        steps = {step['step']: step for step in report['cohorts'][0]['steps']}
        for step in steps.values():
            self.assertEqual(step['status'], 'observed')
            self.assertEqual(step['entered'], 0)
            self.assertEqual(step['completed'], 0)
            self.assertEqual(step['dropped'], 0)
            self.assertIsNone(step['completion_rate'])
            self.assertIsNone(step['drop_off_rate'])
        overall = report['cohorts'][0]['overall']
        self.assertEqual(overall['status'], 'observed')
        self.assertEqual(overall['setup_completed'], 0)
        self.assertIsNone(overall['setup_completion_rate'])
        self.assertEqual(overall['drop_off_total'], 0)

    # ------------------------------------------------------------------ 3. policy, bot/source/cohort scope

    def test_policy_tier_bot_source_and_cohort_scope_denials_no_disclosure(self):
        self.seed_full_funnel(self.alpha)
        self.seed_full_funnel(self.beta)
        self.seed_full_funnel(self.alpha, cohort='test-denied-cohort', append=True)
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        before = snapshot_tree(self.root)

        # Denied bot and unknown bot get the same clear error, no existence oracle.
        messages = []
        for name in ('beta', 'ghost'):
            with self.subTest(name=name), self.assertRaises(b.BridgeError) as raised:
                b.generate_onboarding_progress_report(name, cohort='test-cohort-a')
            messages.append(str(raised.exception))
            self.assert_no_sentinels(str(raised.exception))
        self.assertEqual(messages, ['Policy denies access to this bot'] * 2)

        # Tier denial.
        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'])
        with self.assertRaises(b.BridgeError) as raised:
            b.generate_onboarding_progress_report('alpha', cohort='test-cohort-a')
        self.assertIn('read', str(raised.exception))
        self.assert_no_sentinels(str(raised.exception))

        # Source policy global, explicit denial, and 'all' narrowing.
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'],
                    allowed_sources=['provisioning'])
        with self.assertRaises(b.BridgeError) as raised:
            b.generate_onboarding_progress_report(
                'alpha', cohort='test-cohort-a', source='activation')
        self.assertEqual(str(raised.exception), op.DENIED_SOURCE)
        narrowed = b.generate_onboarding_progress_report(
            'alpha', cohort='test-cohort-a', source='all')
        self.assertEqual(narrowed['scope']['selected_sources'], ['provisioning'])
        self.assertEqual([item['name'] for item in narrowed['sources']],
                         ['provisioning'])
        steps = {step['step']: step for step in narrowed['cohorts'][0]['steps']}
        self.assertEqual(steps['requested']['status'], 'observed')
        for step_name in op.SOURCE_DEFS['activation']['steps']:
            self.assertEqual(steps[step_name]['status'], 'unknown')
            self.assertEqual(steps[step_name]['reason_code'], 'source_not_in_scope')
            self.assertIsNone(steps[step_name]['entered'])
        self.assertIs(narrowed['missing_data']['has_missing_data'], True)

        # Global/per-bot restrictions intersect; dict mapping and empty list deny.
        self.policy(
            allowed_bots=['alpha'], allowed_tiers=['read'],
            allowed_sources=['provisioning', 'activation'],
            bots={'alpha': {'allowed_sources': ['activation']}})
        with self.assertRaises(b.BridgeError) as raised:
            b.generate_onboarding_progress_report(
                'alpha', cohort='test-cohort-a', source='provisioning')
        self.assertEqual(str(raised.exception), op.DENIED_SOURCE)
        mapped = b.generate_onboarding_progress_report(
            'alpha', cohort='test-cohort-a')
        self.assertEqual(mapped['scope']['selected_sources'], ['activation'])
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'],
                    allowed_sources={'alpha': ['provisioning']})
        mapped = b.generate_onboarding_progress_report(
            'alpha', cohort='test-cohort-a')
        self.assertEqual(mapped['scope']['selected_sources'], ['provisioning'])
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'],
                    allowed_sources=[])
        with self.assertRaises(b.BridgeError) as raised:
            b.generate_onboarding_progress_report('alpha', cohort='test-cohort-a')
        self.assertEqual(str(raised.exception), op.DENIED_SOURCE)

        # Default cohort approval requires the test- prefix; explicit policy list
        # approves named cohorts with the same denial for existing/absent IDs.
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        with self.assertRaises(b.BridgeError) as raised:
            b.generate_onboarding_progress_report('alpha', cohort='customer-one')
        self.assertEqual(str(raised.exception), op.DENIED_COHORT)
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'],
                    approved_test_cohorts=['test-cohort-a'])
        denied_messages = []
        for cohort in ('test-denied-cohort', 'test-absent-cohort'):
            with self.assertRaises(b.BridgeError) as raised:
                b.generate_onboarding_progress_report('alpha', cohort=cohort)
            denied_messages.append(str(raised.exception))
            self.assert_no_sentinels(str(raised.exception))
        self.assertEqual(denied_messages, [op.DENIED_COHORT] * 2)
        allowed = b.generate_onboarding_progress_report(
            'alpha', cohort='test-cohort-a')
        self.assertEqual(allowed['cohorts'][0]['cohort'], 'test-cohort-a')
        self.assertNotIn('test-denied-cohort', json.dumps(allowed))
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'],
                    approved_cohorts=['gym-pilot'])
        self.write_source(
            self.alpha, 'activation', rows=[])
        self.assertEqual(
            b.generate_onboarding_progress_report(
                'alpha', cohort='gym-pilot')['cohorts'][0]['cohort'],
            'gym-pilot')
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'],
                    approved_test_cohorts=[])
        with self.assertRaises(b.BridgeError) as raised:
            b.generate_onboarding_progress_report('alpha', cohort='test-cohort-a')
        self.assertEqual(str(raised.exception), op.DENIED_COHORT)

        # Invalid cohort/source/policy inputs fail closed before reads.
        for kwargs in (
            dict(allowed_sources=['github']),
            dict(allowed_sources='provisioning'),
            dict(allowed_sources=['provisioning'], bots={'alpha': {'allowed_sources': 'bad'}}),
            dict(approved_test_cohorts=['Bad Cohort!']),
            dict(approved_test_cohorts={'alpha': ['not valid!']}),
        ):
            self.policy(allowed_bots=['alpha'], allowed_tiers=['read'], **kwargs)
            with self.subTest(kwargs=kwargs), self.assertRaises(b.BridgeError) as raised:
                b.generate_onboarding_progress_report('alpha', cohort='test-cohort-a')
            self.assertEqual(str(raised.exception), op.INVALID_POLICY)
        (b.BASE / 'policy.json').write_text('{}')
        with self.assertRaises(b.BridgeError) as raised:
            b.generate_onboarding_progress_report('alpha', cohort='test-cohort-a')
        self.assertIn('Invalid policy file; access denied', str(raised.exception))
        with self.assertRaises(b.BridgeError):
            b.generate_onboarding_progress_report('alpha', cohort='Bad Cohort!')
        with self.assertRaises(b.BridgeError):
            b.generate_onboarding_progress_report('alpha', cohort='test-cohort-a',
                                                  source='unknown')
        self.assertEqual(snapshot_tree(self.root).get('bridge/audit.jsonl'),
                         before.get('bridge/audit.jsonl'))

    # ------------------------------------------------------------------ 4. cohort discovery and bounds

    def test_cohort_discovery_filters_unapproved_orders_and_truncates(self):
        provisioning_rows = []
        activation_rows = []
        for cohort in ('test-beta', 'test-alpha', 'customer-cohort'):
            for step in op.SOURCE_DEFS['provisioning']['steps']:
                provisioning_rows.extend(self.step_rows(cohort, step, 2, 1, 1))
            for step in op.SOURCE_DEFS['activation']['steps']:
                activation_rows.extend(self.step_rows(cohort, step, 2, 1, 1))
        self.write_source(self.alpha, 'provisioning', rows=provisioning_rows)
        self.write_source(self.alpha, 'activation', rows=activation_rows)
        report = b.generate_onboarding_progress_report('alpha')
        cohort_names = [entry['cohort'] for entry in report['cohorts']]
        self.assertEqual(cohort_names, ['test-alpha', 'test-beta'])
        self.assertNotIn('customer-cohort', json.dumps(report))
        self.assertEqual(report['cohort_count'], 2)
        self.assertIs(report['cohorts_truncated'], False)
        self.assertEqual(report['cohorts'][0]['overall']['status'], 'observed')

        with mock.patch.object(op, 'MAX_COHORTS', 1):
            report = b.generate_onboarding_progress_report('alpha')
            self.assertEqual(report['cohort_count'], 1)
            self.assertEqual([entry['cohort'] for entry in report['cohorts']],
                             ['test-alpha'])
            self.assertIs(report['cohorts_truncated'], True)
            self.assertIs(report['summary']['cohorts_truncated'], True)
            self.assertEqual(report['summary']['cohorts_reported'], 1)

        # Requested approved cohort with no rows remains unknown, not an error.
        report = b.generate_onboarding_progress_report(
            'alpha', cohort='test-absent-cohort')
        self.assertEqual(report['cohort_count'], 1)
        entry = report['cohorts'][0]
        self.assertEqual(entry['overall']['status'], 'unknown')
        self.assertIsNone(entry['overall']['setup_completed'])
        self.assertIsNone(entry['overall']['setup_completion_rate'])
        self.assertIsNone(entry['overall']['drop_off_total'])
        self.assertIsNone(entry['overall']['observed_drop_off_total'])
        for step in entry['steps']:
            self.assertEqual(step['status'], 'unknown')
            self.assertEqual(step['reason_code'], 'no_events')
            self.assertIsNone(step['entered'])
        self.assertIs(report['missing_data']['has_missing_data'], True)

    # ------------------------------------------------------------------ 5. zero side effects / catalog

    def test_read_only_zero_writes_audit_locks_network_or_base_creation(self):
        self.seed_full_funnel(self.alpha)
        if b.BASE.exists():
            shutil.rmtree(b.BASE)
        before = snapshot_tree(self.root)
        with (
            mock.patch.object(b, '_run_hermes',
                              side_effect=AssertionError('subprocess')),
            mock.patch.object(b, '_atomic_write_text',
                              side_effect=AssertionError('write')),
            mock.patch.object(b.httpx, 'Client',
                              side_effect=AssertionError('network')),
            mock.patch.object(w, 'record_audit',
                              side_effect=AssertionError('audit')),
        ):
            report = b.generate_onboarding_progress_report(
                'alpha', cohort='test-cohort-a')
        self.assertFalse(b.BASE.exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertIs(report['policy_active'], False)
        self.assertIs(report['read_only'], True)
        self.assertIs(report['applied'], False)
        self.assertIs(report['outreach_sent'], False)
        self.assertIs(report['customer_contact'], False)
        self.assertNotIn('audit.jsonl', json.dumps(report))

    def test_mcp_catalog_registration_schema_and_read_tier(self):
        tools = {tool.name: tool for tool in asyncio.run(b.mcp.list_tools())}
        self.assertEqual(len(tools), 119)
        self.assertIn('generate_onboarding_progress_report', tools)
        self.assertTrue(callable(getattr(b, 'generate_onboarding_progress_report')))
        schema = tools['generate_onboarding_progress_report'].input_schema
        self.assertEqual(schema['type'], 'object')
        props = schema['properties']
        for name in ('bot', 'cohort', 'source'):
            self.assertIn(name, props)
            self.assertEqual(props[name]['type'], 'string')
        self.assertEqual(props['cohort']['default'], '')
        self.assertEqual(props['source']['default'], 'all')
        self.assertEqual(schema.get('required'), ['bot'])

        self.seed_full_funnel(self.alpha)
        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'])
        with self.assertRaisesRegex(b.BridgeError, 'read'):
            b.generate_onboarding_progress_report('alpha', cohort='test-cohort-a')
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        result = b.generate_onboarding_progress_report(
            'alpha', cohort='test-cohort-a')
        self.assertIs(result['read_only'], True)
        self.assertIs(result['policy_enforced'], True)
        self.assertIs(result['policy_active'], True)


if __name__ == '__main__':
    unittest.main()
