"""HBH-22 acceptance tests for reviewable skill drafts from sanitized runs.

Every fixture is a disposable temporary directory with synthetic secrets only.
No live profile, fleet, gateway, database, routine, or network is touched, and
every applied draft is verified to remain an inactive draft.
"""
import asyncio
import json
import os
from pathlib import Path
import stat
import unittest
from unittest import mock

import bridge as b
import skill_drafts as sd
import test_wave1


SECRETS = (
    'Bearer token-secret-111',
    'api_key=key-secret-222',
    'sk-fixture-secret-333',
    'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzZWNyZXQ0NDQifQ.signature555',
    'AKIA1234567890ABCDEF',
    'ghp_1234567890abcdefghijklmnop',
    'xoxb-1234567890-secret666',
    'https://discord.com/api/webhooks/123456/secret777',
    'password=pass-secret-888',
    '-----BEGIN PRIVATE KEY-----\nsecret-private-key-999\n-----END PRIVATE KEY-----',
)


def snapshot_tree(root):
    entries = {}
    root = Path(root)
    if not root.exists() and not root.is_symlink():
        return entries
    if root.is_symlink():
        return {'.': ('link', os.readlink(root))}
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


class SkillDraftsTests(unittest.TestCase):
    setUp = test_wave1.Wave1Tests.setUp
    profile = test_wave1.Wave1Tests.profile
    load = test_wave1.Wave1Tests.load
    native = test_wave1.Wave1Tests.native
    yaml_native = test_wave1.Wave1Tests.yaml_native
    policy = test_wave1.Wave1Tests.policy

    def call(self, coro):
        return asyncio.run(coro)

    def policy(self, **kwargs):
        test_wave1.Wave1Tests.policy(self, **kwargs)
        os.chmod(b.BASE, 0o700)

    # ------------------------------------------------------------------ helpers

    def receipt(self, **overrides):
        data = {
            'receipt_id': 'run-2026-12-19-alpha',
            'source': 'cron',
            'source_bot': 'alpha',
            'status': 'success',
            'inputs': 'Summarize the release notes for the beta package.',
            'output': 'Release notes summarized with three action items.',
            'steps': [
                'Read the supplied release notes and identify breaking changes.',
                'Summarize the changes and list three follow-up action items.',
            ],
            'approval_points': [
                'Approve any external posting of the release summary.',
            ],
        }
        data.update(overrides)
        return data

    def audit_rows(self):
        path = b.BASE / 'audit.jsonl'
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text().splitlines() if line]

    def assert_no_secrets(self, value):
        text = value if isinstance(value, str) else json.dumps(value, default=str)
        for secret in SECRETS + (
                'secret-private-key-999', 'secret777', 'secret666',
                'key-secret-222', 'token-secret-111', 'pass-secret-888'):
            self.assertNotIn(secret, text)

    def draft_file(self, bot, draft_id):
        return b.BASE / sd.STORE_GROUP / bot / (draft_id + sd.DRAFT_FILE_SUFFIX)

    # ------------------------------------------------------ preview / apply

    def test_preview_successful_fixture_no_writes_no_activation(self):
        before = snapshot_tree(self.root)
        self.assertFalse(b.BASE.exists())
        result = sd.draft_skill_from_run(
            'alpha', self.receipt(), name='release-notes-draft', dry_run=True)
        self.assertFalse(result['applied'])
        self.assertTrue(result['dry_run'])
        self.assertTrue(result['read_only'])
        self.assertFalse(result['writes_performed'])
        self.assertTrue(result['would_create_draft'])
        self.assertFalse(result['created'])
        self.assertEqual(result['status'], 'draft')
        self.assertTrue(result['draft'])
        self.assertFalse(result['active'])
        self.assertFalse(result['activated'])
        self.assertFalse(result['auto_activated'])
        self.assertTrue(result['requires_approval'])
        self.assertTrue(result['approval_required'])
        self.assertFalse(result['skill_installed'])
        self.assertFalse(result['routine_created'])
        self.assertFalse(result['profile_written'])
        self.assertEqual(result['name'], 'release-notes-draft')
        self.assertIn('release notes', result['inputs'].lower())
        self.assertIn('three action items', result['output'])
        self.assertEqual(result['expected_output'], result['output'])
        self.assertEqual(result['steps'], [
            'Read the supplied release notes and identify breaking changes.',
            'Summarize the changes and list three follow-up action items.',
        ])
        self.assertTrue(result['approval_points'])
        self.assertGreaterEqual(len(result['approval_points']), 4)
        self.assertIn('Approve any external posting of the release summary.',
                      result['approval_points'])
        markdown = result['skill_markdown']
        self.assertIn('status: draft', markdown)
        self.assertIn('draft: true', markdown)
        self.assertIn('## Inputs', markdown)
        self.assertIn('## Expected output', markdown)
        self.assertIn('## Workflow instructions', markdown)
        self.assertIn('## Approval boundaries', markdown)
        self.assertIn('not installed, enabled, activated, or scheduled', markdown)
        self.assertEqual(result['skill']['status'], 'draft')
        self.assertFalse(result['skill']['active'])
        self.assertEqual(result['receipt']['redactions_applied'], 0)
        self.assertEqual(result['audit']['recorded'], False)
        self.assertEqual(len(result['draft_id']), 64)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse(b.BASE.exists())
        self.assertFalse((self.home / 'skills').exists())
        self.assertFalse((self.home / '.bridge.lock').exists())

    def test_public_preview_failure_creates_no_base_or_audit(self):
        before = snapshot_tree(self.root)
        with self.assertRaises(b.BridgeError):
            b.draft_skill_from_run(
                'alpha', self.receipt(status='failed'), dry_run=True)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse(b.BASE.exists())
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        before_denied = snapshot_tree(self.root)
        with self.assertRaises(b.BridgeError):
            b.draft_skill_from_run('alpha', self.receipt(), dry_run=True)
        self.assertEqual(snapshot_tree(self.root), before_denied)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

    def test_apply_successful_fixture_creates_private_draft_and_audit(self):
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read', 'operate'])
        home_before = snapshot_tree(self.home)
        result = b.draft_skill_from_run(
            bot='alpha',
            receipt=self.receipt(),
            name='release-notes-draft',
            dry_run=False,
        )
        self.assertTrue(result['policy_active'])
        self.assertTrue(result['applied'])
        self.assertFalse(result['dry_run'])
        self.assertFalse(result['read_only'])
        self.assertTrue(result['writes_performed'])
        self.assertTrue(result['created'])
        self.assertFalse(result['replayed'])
        self.assertEqual(result['status'], 'draft')
        self.assertTrue(result['draft'])
        self.assertFalse(result['active'])
        self.assertFalse(result['activated'])
        self.assertTrue(result['requires_approval'])
        self.assertEqual(result['audit']['outcome'], 'success')
        self.assertTrue(result['audit']['recorded'])
        self.assertTrue(result['audit']['redacted'])
        self.assertEqual(result['audit']['action'], 'draft_skill_from_run')
        self.assertEqual(result['audit']['tier'], 'operate')
        self.assertEqual(result['audit']['revision'], result['draft_id'])
        self.assertEqual(snapshot_tree(self.home), home_before)
        self.assertFalse((self.home / 'skills').exists())
        self.assertFalse((self.home / 'cron' / 'jobs.json').exists())

        path = self.draft_file('alpha', result['draft_id'])
        self.assertTrue(path.is_file())
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((b.BASE / sd.STORE_GROUP).stat().st_mode), 0o700)
        lock = b.BASE / sd.LOCK_NAME
        self.assertEqual(stat.S_IMODE(lock.stat().st_mode), 0o600)
        stored = json.loads(path.read_text())
        self.assertEqual(stored['status'], 'draft')
        self.assertIs(stored['active'], False)
        self.assertIs(stored['activated'], False)
        rows = self.audit_rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['action'], 'draft_skill_from_run')
        self.assertEqual(rows[0]['tier'], 'operate')
        self.assertEqual(rows[0]['outcome'], 'success')
        self.assertEqual(rows[0]['bot'], 'alpha')
        self.assertEqual(rows[0]['revision'], result['draft_id'])

        before_read = snapshot_tree(self.root)
        detail = b.get_skill_draft('alpha', result['draft_id'])
        self.assertTrue(detail['found'])
        self.assertTrue(detail['read_only'])
        self.assertFalse(detail['writes_performed'])
        self.assertEqual(detail['status'], 'draft')
        self.assertFalse(detail['active'])
        self.assertEqual(detail['skill_markdown'], result['skill_markdown'])
        listing = b.get_skill_draft('alpha')
        self.assertEqual(listing['count'], 1)
        self.assertEqual(listing['drafts'][0]['draft_id'], result['draft_id'])
        self.assertEqual(listing['drafts'][0]['status'], 'draft')
        self.assertFalse(listing['drafts'][0]['active'])
        self.assertEqual(snapshot_tree(self.root), before_read)
        self.assertEqual(len(self.audit_rows()), 1)

    def test_replay_apply_is_idempotent_without_extra_write_or_audit(self):
        first = sd.draft_skill_from_run(
            'alpha', self.receipt(), name='release-notes-draft', dry_run=False)
        self.assertTrue(first['applied'])
        before = snapshot_tree(self.root)
        rows_before = self.audit_rows()
        second = sd.draft_skill_from_run(
            'alpha', self.receipt(), name='release-notes-draft', dry_run=False)
        self.assertFalse(second['applied'])
        self.assertTrue(second['replayed'])
        self.assertFalse(second['created'])
        self.assertFalse(second['writes_performed'])
        self.assertFalse(second['audit']['recorded'])
        self.assertEqual(second['draft_id'], first['draft_id'])
        self.assertEqual(second['created_at'], first['created_at'])
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertEqual(self.audit_rows(), rows_before)

    def test_get_draft_missing_and_list_read_only_no_base_creation(self):
        before = snapshot_tree(self.root)
        missing = b.get_skill_draft('alpha', 'a' * 64)
        self.assertFalse(missing['found'])
        self.assertEqual(missing['code'], 'skill_draft_not_found')
        self.assertTrue(missing['read_only'])
        self.assertFalse(missing['writes_performed'])
        self.assertFalse(missing['policy_active'])
        listing = b.get_skill_draft('alpha')
        self.assertEqual(listing['count'], 0)
        self.assertEqual(listing['drafts'], [])
        self.assertFalse(listing['policy_active'])
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse(b.BASE.exists())

    # ---------------------------------------------------------- policy scope

    def test_policy_tiers_bot_scope_and_invalid_policy_no_data(self):
        poison = self.receipt(
            source_bot='alpha',
            inputs='secret input ' + SECRETS[0],
            output='secret output ' + SECRETS[2],
        )
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        before = snapshot_tree(self.root)
        for dry_run in (True, False):
            with self.subTest(dry_run=dry_run):
                with self.assertRaisesRegex(
                        b.BridgeError, 'Policy denies the requested tier: operate') as raised:
                    sd.draft_skill_from_run(
                        'alpha', poison, name='release-notes-draft', dry_run=dry_run)
                self.assert_no_secrets(str(raised.exception))
                self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assertFalse((b.BASE / sd.STORE_GROUP).exists())
        # Public governed tool denies with the same clear error and redacted audit.
        with self.assertRaisesRegex(
                b.BridgeError, 'Policy denies the requested tier: operate') as raised:
            b.draft_skill_from_run(
                'alpha', poison, name='release-notes-draft', dry_run=True)
        self.assert_no_secrets(str(raised.exception))
        self.assertFalse((b.BASE / sd.STORE_GROUP).exists())
        self.assertFalse((b.PROFILES / 'alpha' / 'skills').exists())
        self.assert_no_secrets(self.audit_rows())

        # Denied bot and nonexistent bot yield the same clear denial (no oracle).
        self.policy(allowed_bots=['beta'], allowed_tiers=['read', 'operate'])
        for bot in ('alpha', 'ghost'):
            with self.subTest(bot=bot):
                before = snapshot_tree(self.root)
                with self.assertRaisesRegex(
                        b.BridgeError, 'Policy denies access to this bot') as raised:
                    sd.draft_skill_from_run(bot, poison, dry_run=True)
                self.assert_no_secrets(str(raised.exception))
                self.assertEqual(snapshot_tree(self.root), before)
                with self.assertRaisesRegex(
                        b.BridgeError, 'Policy denies access to this bot'):
                    sd.get_skill_draft(bot)

        # Read tier allowed for get, operate required for draft.
        self.policy(allowed_bots=['alpha'], allowed_tiers={'alpha': ['operate']})
        preview = b.draft_skill_from_run(
            'alpha', self.receipt(), name='release-notes-draft', dry_run=True)
        self.assertTrue(preview['policy_active'])
        self.assertTrue(preview['dry_run'])
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(
                b.BridgeError, 'Policy denies the requested tier: read') as raised:
            b.get_skill_draft('alpha')
        self.assert_no_secrets(str(raised.exception))
        self.assertEqual(snapshot_tree(self.root), before)

        # Invalid policy fails closed everywhere without disclosure or writes.
        (b.BASE / 'policy.json').write_text('{broken token=policy-secret-000')
        before = snapshot_tree(self.root)
        for action in (
            lambda: sd.draft_skill_from_run('alpha', poison, dry_run=True),
            lambda: sd.draft_skill_from_run('alpha', poison, dry_run=False),
            lambda: sd.get_skill_draft('alpha'),
            lambda: sd.get_skill_draft('alpha', 'a' * 64),
        ):
            with self.assertRaisesRegex(
                    b.BridgeError, 'Invalid policy file; access denied') as raised:
                action()
            self.assertNotIn('policy-secret-000', str(raised.exception))
            self.assert_no_secrets(str(raised.exception))
        self.assertEqual(snapshot_tree(self.root), before)

    def test_source_policy_global_map_per_bot_invalid_and_cross_bot(self):
        self.policy(
            allowed_bots=['alpha', 'beta'],
            allowed_tiers=['read', 'operate'],
            allowed_skill_draft_sources=['cron'],
        )
        before = snapshot_tree(self.root)
        allowed = sd.draft_skill_from_run(
            'alpha', self.receipt(source='cron'), dry_run=True)
        self.assertEqual(allowed['receipt']['source'], 'cron')
        with self.assertRaisesRegex(
                b.BridgeError, 'Policy denies this skill draft source') as raised:
            sd.draft_skill_from_run(
                'alpha', self.receipt(source='session', inputs=SECRETS[1]), dry_run=True)
        self.assertNotIn('key-secret-222', str(raised.exception))
        self.assertEqual(snapshot_tree(self.root), before)

        self.policy(
            allowed_bots=['alpha', 'beta'],
            allowed_tiers=['read', 'operate'],
            allowed_skill_draft_sources={'*': ['cron', 'session'], 'alpha': ['cron']},
        )
        self.assertTrue(sd.draft_skill_from_run('alpha', self.receipt(source='cron')))
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies this skill draft source'):
            sd.draft_skill_from_run('alpha', self.receipt(source='session'))
        self.assertTrue(sd.draft_skill_from_run(
            'beta', self.receipt(source='session', source_bot='beta')))

        self.policy(
            allowed_bots=['alpha', 'beta'],
            allowed_tiers=['read', 'operate'],
            skill_draft_sources=['cron', 'session'],
            bots={'alpha': {'skill_draft_sources': ['session']}},
        )
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies this skill draft source'):
            sd.draft_skill_from_run('alpha', self.receipt(source='cron'))
        self.assertTrue(sd.draft_skill_from_run(
            'alpha', self.receipt(source='session')))
        self.assertTrue(sd.draft_skill_from_run(
            'beta', self.receipt(source='cron', source_bot='beta')))

        for invalid in (
            {'allowed_skill_draft_sources': 'cron'},
            {'allowed_skill_draft_sources': ['bad/source']},
            {'allowed_skill_draft_sources': {'not a bot': ['cron']}},
            {'bots': {'alpha': {'skill_draft_sources': ['bad/source']}}},
        ):
            with self.subTest(invalid=invalid):
                self.policy(
                    allowed_bots=['alpha'],
                    allowed_tiers=['read', 'operate'],
                    **invalid,
                )
                before = snapshot_tree(self.root)
                with self.assertRaisesRegex(
                        b.BridgeError, 'Invalid policy file; access denied'):
                    sd.draft_skill_from_run('alpha', self.receipt())
                self.assertEqual(snapshot_tree(self.root), before)

        # Cross-bot receipt source is denied without revealing profile existence.
        self.policy(allowed_bots=['alpha', 'beta'], allowed_tiers=['read', 'operate'])
        for source_bot, fragment in (
                ('beta', 'cross-bot receipt source'),
                ('ghost', 'cross-bot receipt source'),
                ('../alpha', 'Invalid receipt source_bot'),
                ('', 'Invalid receipt source_bot')):
            with self.subTest(source_bot=source_bot):
                with self.assertRaisesRegex(b.BridgeError, fragment) as raised:
                    sd.draft_skill_from_run(
                        'alpha', self.receipt(source_bot=source_bot))
                self.assert_no_secrets(str(raised.exception))

    def test_read_path_enforces_source_scope_without_disclosure(self):
        self.policy(
            allowed_bots=['alpha'],
            allowed_tiers=['read', 'operate'],
            allowed_skill_draft_sources=['cron'],
        )
        applied = sd.draft_skill_from_run(
            'alpha', self.receipt(source='cron'), dry_run=False)
        self.policy(
            allowed_bots=['alpha'],
            allowed_tiers=['read', 'operate'],
            allowed_skill_draft_sources=['session'],
        )
        before = snapshot_tree(self.root)
        listing = b.get_skill_draft('alpha')
        self.assertEqual(listing['count'], 0)
        self.assertEqual(listing['drafts'], [])
        self.assertNotIn(applied['receipt']['receipt_id'], json.dumps(listing))
        # The stored source is re-checked before detail disclosure.
        with self.assertRaisesRegex(
                b.BridgeError, 'Policy denies this skill draft source'):
            b.get_skill_draft('alpha', applied['draft_id'])
        with self.assertRaisesRegex(
                b.BridgeError, 'Policy denies this skill draft source'):
            sd.get_skill_draft('alpha', applied['draft_id'])
        self.assertEqual(snapshot_tree(self.root), before)

    def test_read_path_invalid_policy_with_missing_store_fails_closed(self):
        self.policy(
            allowed_bots=['alpha'], allowed_tiers=['read', 'operate'],
            allowed_skill_draft_sources='cron')
        before = snapshot_tree(self.root)
        for draft_id in ('', 'a' * 64):
            with self.assertRaisesRegex(
                    b.BridgeError, 'Invalid policy file; access denied'):
                b.get_skill_draft('alpha', draft_id)
        self.assertEqual(snapshot_tree(self.root), before)

    def test_apply_audit_failure_rolls_back_draft_and_retries(self):
        receipt = self.receipt()
        preview = sd.draft_skill_from_run('alpha', receipt, dry_run=True)
        draft_id = preview['draft_id']
        path = self.draft_file('alpha', draft_id)
        with mock.patch.object(
                sd.w, 'record_audit',
                side_effect=b.BridgeError('simulated audit failure')):
            with self.assertRaisesRegex(b.BridgeError, 'simulated audit failure'):
                sd.draft_skill_from_run('alpha', receipt, dry_run=False)
        self.assertFalse(path.exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        applied = sd.draft_skill_from_run('alpha', receipt, dry_run=False)
        self.assertTrue(applied['applied'])
        self.assertTrue(path.is_file())
        self.assertEqual(len(self.audit_rows()), 1)

    # ------------------------------------------------- receipt validation

    def test_receipt_validation_edges_no_writes_and_bounded_errors(self):
        poison = 'POISONSECRET-123456'
        cases = [
            ('not-object', ['not', 'a', 'receipt'], 'Receipt must be an object'),
            ('missing-id', self.receipt(receipt_id=None), 'Invalid receipt_id'),
            ('bad-id', self.receipt(receipt_id='../escape'), 'Invalid receipt_id'),
            ('missing-source', self.receipt(source=None), 'Invalid receipt source'),
            ('bad-source', self.receipt(source='Bad/Source'), 'Invalid receipt source'),
            ('failed-status', self.receipt(status='error'), 'successful'),
            ('missing-inputs', {k: v for k, v in self.receipt().items() if k != 'inputs'},
             'inputs are required'),
            ('empty-inputs', self.receipt(inputs='   '), 'Invalid receipt inputs'),
            ('long-inputs', self.receipt(inputs='x' * (sd.MAX_RECEIPT_TEXT + 1)),
             'too long'),
            ('missing-output', {k: v for k, v in self.receipt().items() if k != 'output'},
             'output is required'),
            ('extra-key', self.receipt(transcript=poison), 'unsupported fields'),
            ('forbidden-nested', self.receipt(inputs={'secret': poison}),
             'forbidden'),
            ('bad-steps', self.receipt(steps='one step'), 'steps must contain'),
            ('empty-step', self.receipt(steps=['  ']), 'Invalid receipt step'),
            ('too-many-steps', self.receipt(steps=['step'] * (sd.MAX_STEPS + 1)),
             'steps must contain'),
            ('bad-approvals', self.receipt(approval_points='approve'),
             'approval_points'),
            ('bad-name', self.receipt(), 'Invalid skill name', 'Bad Name'),
            ('bad-float', self.receipt(inputs={'value': float('nan')}), 'finite'),
            ('bad-control', self.receipt(inputs='hello\x00world'),
             'control characters'),
            ('bad-utf8', self.receipt(inputs='\ud800'), 'valid UTF-8'),
        ]
        before = snapshot_tree(self.root)
        for case in cases:
            label, receipt = case[0], case[1]
            fragment = case[2]
            name = case[3] if len(case) > 3 else 'release-notes-draft'
            with self.subTest(case=label):
                with self.assertRaises(b.BridgeError) as raised:
                    sd.draft_skill_from_run(
                        'alpha', receipt, name=name, dry_run=True)
                self.assertIn(fragment, str(raised.exception))
                self.assertNotIn(poison, str(raised.exception))
                self.assertLessEqual(len(str(raised.exception)), 500)
                self.assertEqual(snapshot_tree(self.root), before)
        for bad_dry in (1, 'true', None):
            with self.subTest(dry_run=bad_dry):
                with self.assertRaisesRegex(b.BridgeError, 'dry_run must be a boolean'):
                    sd.draft_skill_from_run('alpha', self.receipt(), dry_run=bad_dry)
        for bad_bot in ('default', '../alpha', 'alpha/../beta', 123):
            with self.subTest(bot=bad_bot):
                with self.assertRaises(b.BridgeError):
                    sd.draft_skill_from_run(bad_bot, self.receipt())
        with self.assertRaisesRegex(b.BridgeError, 'Invalid draft_id'):
            sd.get_skill_draft('alpha', '../escape')
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse(b.BASE.exists())

    def test_redaction_secrets_in_inputs_output_steps_approval_and_audit(self):
        private_key = SECRETS[-1]
        receipt = self.receipt(
            inputs={
                'query': 'Summarize with ' + SECRETS[0] + ' and ' + SECRETS[1],
                'note': 'key ' + SECRETS[2],
            },
            output=('Result with JWT ' + SECRETS[3] + ' and AWS ' + SECRETS[4]
                    + ' plus GitHub ' + SECRETS[5] + ' Slack ' + SECRETS[6]),
            steps=[
                'Fetch webhook ' + SECRETS[7] + ' safely.',
                'Never store ' + SECRETS[8] + ' in notes.',
            ],
            approval_points=[
                'Approve handling private key material ' + private_key,
            ],
        )
        result = sd.draft_skill_from_run(
            'alpha', receipt, name='redacted-draft', dry_run=False)
        self.assertGreater(result['receipt']['redactions_applied'], 0)
        self.assertGreaterEqual(
            result['skill_markdown'].count('[REDACTED]'), 1)
        self.assertIn('Summarize', result['inputs'])
        self.assertIn('Result with JWT', result['output'])
        self.assert_no_secrets(result)
        self.assert_no_secrets(result['skill_markdown'])
        self.assert_no_secrets(self.audit_rows())
        path = self.draft_file('alpha', result['draft_id'])
        self.assert_no_secrets(path.read_text())
        self.assert_no_secrets(b.get_skill_draft('alpha', result['draft_id']))
        self.assert_no_secrets(b.get_skill_draft('alpha'))
        self.assertFalse((self.home / 'skills').exists())

    # ------------------------------------------------- trusted file handling

    def test_untrusted_storage_paths_files_modes_fail_closed(self):
        outside = self.root / 'outside'
        outside.mkdir(mode=0o700)
        (outside / 'secret.json').write_text('{"secret": "' + SECRETS[2] + '"}')

        # Symlinked BASE.
        b.BASE.symlink_to(outside, target_is_directory=True)
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(b.BridgeError, 'untrusted directory'):
            sd.draft_skill_from_run('alpha', self.receipt(), dry_run=False)
        with self.assertRaisesRegex(b.BridgeError, 'untrusted directory'):
            sd.get_skill_draft('alpha')
        self.assertEqual(snapshot_tree(self.root), before)
        b.BASE.unlink()

        # A group/world-writable BASE with no draft group entry can safely
        # report empty without reading under it; once a draft entry exists it
        # is refused for read paths without writes.
        b.BASE.mkdir(mode=0o777)
        os.chmod(b.BASE, 0o777)
        before = snapshot_tree(self.root)
        self.assertEqual(sd.get_skill_draft('alpha')['count'], 0)
        self.assertEqual(snapshot_tree(self.root), before)
        (b.BASE / sd.STORE_GROUP).mkdir(mode=0o700)
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(b.BridgeError, 'untrusted directory'):
            sd.get_skill_draft('alpha')
        self.assertEqual(snapshot_tree(self.root), before)
        (b.BASE / sd.STORE_GROUP).rmdir()
        os.chmod(b.BASE, 0o700)
        os.rmdir(b.BASE)

        # A non-directory BASE is refused for both apply and read.
        b.BASE.write_text('not a directory')
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(b.BridgeError, 'untrusted directory'):
            sd.draft_skill_from_run('alpha', self.receipt(), dry_run=False)
        with self.assertRaisesRegex(b.BridgeError, 'untrusted directory'):
            sd.get_skill_draft('alpha')
        self.assertEqual(snapshot_tree(self.root), before)
        b.BASE.unlink()

        # Symlinked group directory.
        b.BASE.mkdir(mode=0o700)
        (b.BASE / sd.STORE_GROUP).symlink_to(outside, target_is_directory=True)
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(b.BridgeError, 'untrusted skill draft directory'):
            sd.draft_skill_from_run('alpha', self.receipt(), dry_run=False)
        with self.assertRaisesRegex(b.BridgeError, 'untrusted skill draft directory'):
            sd.get_skill_draft('alpha')
        self.assertEqual(snapshot_tree(self.root), before)
        (b.BASE / sd.STORE_GROUP).unlink()

        # Symlinked bot directory.
        (b.BASE / sd.STORE_GROUP).mkdir(mode=0o700)
        (b.BASE / sd.STORE_GROUP / 'alpha').symlink_to(
            outside, target_is_directory=True)
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(b.BridgeError, 'untrusted skill draft directory'):
            sd.draft_skill_from_run('alpha', self.receipt(), dry_run=False)
        with self.assertRaisesRegex(b.BridgeError, 'untrusted skill draft directory'):
            sd.get_skill_draft('alpha')
        self.assertEqual(snapshot_tree(self.root), before)
        (b.BASE / sd.STORE_GROUP / 'alpha').unlink()
        (b.BASE / sd.STORE_GROUP).rmdir()

        # Fresh valid apply, then test file symlink, hardlink, and mode.
        preview = sd.draft_skill_from_run(
            'alpha', self.receipt(), name='release-notes-draft', dry_run=True)
        draft_id = preview['draft_id']
        applied = sd.draft_skill_from_run(
            'alpha', self.receipt(), name='release-notes-draft', dry_run=False)
        self.assertEqual(applied['draft_id'], draft_id)
        path = self.draft_file('alpha', draft_id)
        original = path.read_bytes()

        path.unlink()
        path.symlink_to(outside / 'secret.json')
        before_outside = snapshot_tree(outside)
        with self.assertRaisesRegex(b.BridgeError, 'untrusted skill draft file'):
            sd.get_skill_draft('alpha', draft_id)
        with self.assertRaisesRegex(b.BridgeError, 'untrusted skill draft file'):
            sd.draft_skill_from_run(
                'alpha', self.receipt(), name='release-notes-draft', dry_run=False)
        self.assertEqual(snapshot_tree(outside), before_outside)
        path.unlink()

        outside_link = outside / 'hardlink.json'
        outside_link.write_bytes(original)
        os.chmod(outside_link, 0o600)
        os.link(outside_link, path)
        with self.assertRaisesRegex(b.BridgeError, 'untrusted skill draft file'):
            sd.get_skill_draft('alpha', draft_id)
        with self.assertRaisesRegex(b.BridgeError, 'untrusted skill draft file'):
            sd.draft_skill_from_run(
                'alpha', self.receipt(), name='release-notes-draft', dry_run=False)
        path.unlink()
        outside_link.unlink()

        path.write_bytes(original)
        os.chmod(path, 0o644)
        with self.assertRaisesRegex(b.BridgeError, 'untrusted skill draft file'):
            sd.get_skill_draft('alpha', draft_id)
        with self.assertRaisesRegex(b.BridgeError, 'untrusted skill draft file'):
            sd.draft_skill_from_run(
                'alpha', self.receipt(), name='release-notes-draft', dry_run=False)
        os.chmod(path, 0o600)
        self.assertEqual(sd.get_skill_draft('alpha', draft_id)['found'], True)
        self.assert_no_secrets(str(outside))

    def test_corrupt_stored_draft_and_tampering_fail_closed(self):
        applied = sd.draft_skill_from_run(
            'alpha', self.receipt(), name='release-notes-draft', dry_run=False)
        draft_id = applied['draft_id']
        path = self.draft_file('alpha', draft_id)
        original = path.read_text()

        for label, payload in (
            ('invalid-json', '{broken'),
            ('duplicate-keys', '{"a": 1, "a": 2}'),
            ('wrong-shape', json.dumps({'bot': 'alpha', 'status': 'draft'})),
            ('active-tamper', json.dumps({**json.loads(original), 'active': True})),
            ('bot-tamper', json.dumps({**json.loads(original), 'bot': 'beta'})),
            ('name-secret-tamper', json.dumps({
                **json.loads(original), 'name': 'sk-storedsecret123'})),
            ('receipt-secret-tamper', json.dumps({
                **json.loads(original),
                'receipt': {**json.loads(original)['receipt'],
                            'receipt_id': 'sk-storedsecret123'}})),
            ('source-secret-tamper', json.dumps({
                **json.loads(original),
                'receipt': {**json.loads(original)['receipt'],
                            'source': 'sk-storedsecret123'}})),
            ('created-secret-tamper', json.dumps({
                **json.loads(original), 'created_at': 'Bearer storedsecret123'})),
            ('inputs-tamper', json.dumps({
                **json.loads(original), 'inputs': 'Tampered benign input'})),
            ('steps-tamper', json.dumps({
                **json.loads(original),
                'steps': ['Tampered benign step']})),
            ('markdown-tamper', json.dumps({
                **json.loads(original),
                'skill_markdown': json.loads(original)['skill_markdown'] + '\nTampered'})),
        ):
            with self.subTest(case=label):
                path.write_text(payload)
                os.chmod(path, 0o600)
                with self.assertRaises(b.BridgeError) as raised:
                    sd.get_skill_draft('alpha', draft_id)
                self.assertNotIn(SECRETS[2], str(raised.exception))
        # Oversized draft file is refused before reading.
        path.write_text('{' + ('a' * (sd.MAX_DRAFT_BYTES + 100)) + '}')
        os.chmod(path, 0o600)
        with self.assertRaisesRegex(b.BridgeError, 'too large'):
            sd.get_skill_draft('alpha', draft_id)

    # ---------------------------------------------------------- verification

    def test_acceptance_converts_successful_fixture_and_remains_draft(self):
        self.policy(
            allowed_bots=['alpha'],
            allowed_tiers=['read', 'operate'],
            allowed_skill_draft_sources=['fixture'],
        )
        fixture = self.receipt(
            receipt_id='fixture-success-001',
            source='fixture',
            source_bot='alpha',
            status='success',
            inputs='Sanitized fixture input: triage two sample support tickets.',
            output='Two tickets classified with owners and next steps.',
            steps=[
                'Read both sanitized support tickets.',
                'Classify each ticket, assign an owner, and list next steps.',
            ],
            approval_points=['Approve routing the classified tickets to owners.'],
        )
        home_before = snapshot_tree(self.home)
        preview = b.draft_skill_from_run(
            'alpha', fixture, name='ticket-triage', dry_run=True)
        self.assertTrue(preview['dry_run'])
        self.assertFalse(preview['applied'])
        self.assertFalse(preview['writes_performed'])
        self.assertFalse(preview['active'])
        self.assertEqual(preview['status'], 'draft')
        self.assertFalse((b.BASE / sd.STORE_GROUP).exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

        applied = b.draft_skill_from_run(
            'alpha', fixture, name='ticket-triage', dry_run=False)
        self.assertTrue(applied['applied'])
        self.assertEqual(applied['status'], 'draft')
        self.assertTrue(applied['draft'])
        self.assertFalse(applied['active'])
        self.assertFalse(applied['activated'])
        self.assertTrue(applied['requires_approval'])
        self.assertFalse(applied['skill_installed'])
        self.assertFalse(applied['routine_created'])
        self.assertIn('## Inputs', applied['skill_markdown'])
        self.assertIn('## Expected output', applied['skill_markdown'])
        self.assertIn('## Approval boundaries', applied['skill_markdown'])
        self.assertEqual(snapshot_tree(self.home), home_before)
        self.assertFalse((self.home / 'skills').exists())
        self.assertFalse((self.home / 'cron' / 'jobs.json').exists())

        stored = b.get_skill_draft('alpha', applied['draft_id'])
        self.assertTrue(stored['found'])
        self.assertEqual(stored['status'], 'draft')
        self.assertFalse(stored['active'])
        self.assertFalse(stored['activated'])
        self.assertEqual(stored['skill_markdown'], applied['skill_markdown'])
        self.assertEqual(len(self.audit_rows()), 1)
        self.assertEqual(self.audit_rows()[0]['action'], 'draft_skill_from_run')
        self.assert_no_secrets(self.audit_rows())

    # ------------------------------------------------------- MCP catalog / schema

    def test_mcp_catalog_registration_schema_and_tiers(self):
        tools = {tool.name: tool for tool in self.call(b.mcp.list_tools())}
        self.assertEqual(len(tools), 135)
        for name in ('draft_skill_from_run', 'get_skill_draft'):
            self.assertIn(name, tools)
            self.assertTrue(callable(getattr(b, name)))
        draft_schema = tools['draft_skill_from_run'].input_schema
        self.assertEqual(draft_schema.get('required'), ['bot', 'receipt'])
        props = draft_schema['properties']
        self.assertEqual(props['bot']['type'], 'string')
        self.assertEqual(props['receipt']['type'], 'object')
        self.assertEqual(props['name']['type'], 'string')
        self.assertEqual(props['name']['default'], '')
        self.assertEqual(props['dry_run']['type'], 'boolean')
        self.assertIs(props['dry_run']['default'], True)
        get_schema = tools['get_skill_draft'].input_schema
        self.assertEqual(get_schema.get('required'), ['bot'])
        get_props = get_schema['properties']
        self.assertEqual(get_props['bot']['type'], 'string')
        self.assertEqual(get_props['draft_id']['type'], 'string')
        self.assertEqual(get_props['draft_id']['default'], '')

        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        with self.assertRaisesRegex(
                b.BridgeError, 'Policy denies the requested tier: operate'):
            b.draft_skill_from_run('alpha', self.receipt(), dry_run=True)
        listing = b.get_skill_draft('alpha')
        self.assertTrue(listing['policy_active'])
        self.assertTrue(listing['read_only'])
        self.assertFalse((b.BASE / sd.STORE_GROUP).exists())

        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'])
        preview = b.draft_skill_from_run('alpha', self.receipt(), dry_run=True)
        self.assertTrue(preview['policy_active'])
        self.assertFalse(preview['applied'])
        with self.assertRaisesRegex(
                b.BridgeError, 'Policy denies the requested tier: read'):
            b.get_skill_draft('alpha')


if __name__ == '__main__':
    unittest.main()
