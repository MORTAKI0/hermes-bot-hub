"""HBH-24 meeting commitment reconciliation acceptance using disposable fixtures only."""
import asyncio
import json
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
import unittest
from unittest import mock

import bridge as b
import commitments as cm


TASKS_SCHEMA = '''
CREATE TABLE tasks (
    id TEXT PRIMARY KEY,
    title TEXT,
    body TEXT,
    assignee TEXT,
    status TEXT,
    priority INTEGER,
    created_at TEXT,
    completed_at TEXT
);
'''

SYNTHETIC_SECRETS = (
    'SYNTHETIC_COMMITMENT_TOKEN_1234567890',
    'SYNTHETIC_OWNER_SECRET_1234567890',
    'SYNTHETIC_TASK_SECRET_1234567890',
    'SYNTHETIC_HIDDEN_SECRET_1234567890',
    'SYNTHETIC_UNTRUSTED_SECRET_1234567890',
    'SYNTHETIC_UNAPPROVED_SECRET_1234567890',
    'SYNTHETIC_POLICY_SECRET_1234567890',
    'sk-syntheticcommitmentsecret1234567890',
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


def max_string_length(value):
    if isinstance(value, str):
        return len(value)
    if isinstance(value, dict):
        return max([max_string_length(k) for k in value] + [
            max_string_length(v) for v in value.values()] or [0])
    if isinstance(value, (list, tuple)):
        return max([max_string_length(v) for v in value] or [0])
    return 0


class CommitmentTests(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='bot-hub-hbh24-')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for attr, value in [
            ('PROFILES', self.root / 'profiles'),
            ('BASE', self.root / 'bridge'),
            ('GATEWAY_STATE', self.root / 'gateway.json'),
            ('HOME', self.root),
            ('POLICY_PATH', None),
            ('KANBAN_DB', self.root / 'kanban.db'),
        ]:
            patch = mock.patch.object(b, attr, value)
            patch.start()
            self.addCleanup(patch.stop)
        self.env = mock.patch.dict(os.environ, {}, clear=False)
        self.env.start()
        self.addCleanup(self.env.stop)
        os.environ.pop('HERMES_BRIDGE_POLICY', None)
        b.PROFILES.mkdir(mode=0o700)
        b.BASE.mkdir(mode=0o700)
        os.chmod(b.BASE, 0o700)
        self.alpha = self.make_profile('alpha')
        self.beta = self.make_profile('beta')
        patch = mock.patch.object(b, '_run_hermes',
                                  side_effect=AssertionError('unexpected Hermes subprocess'))
        patch.start()
        self.addCleanup(patch.stop)
        patch = mock.patch.object(b.httpx, 'AsyncClient',
                                  side_effect=AssertionError('unexpected network client'))
        patch.start()
        self.addCleanup(patch.stop)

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
        meetings = home / 'meetings'
        meetings.mkdir(mode=0o700)
        os.chmod(meetings, 0o700)
        return home

    def policy(self, **kwargs):
        data = dict(
            allowed_bots=['alpha', 'beta'],
            allowed_tiers=['read', 'operate', 'admin'],
            allowed_models=['new/*', 'old/*'],
        )
        data.update(kwargs)
        b.BASE.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(b.BASE, 0o700)
        path = b.BASE / 'policy.json'
        path.write_text(json.dumps(data))
        return path

    def clear_policy(self):
        path = b.BASE / 'policy.json'
        if path.exists() or path.is_symlink():
            path.unlink()

    def write_note(self, home, filename, body, *, frontmatter=None, approved=True):
        if frontmatter is None:
            frontmatter = 'approved: true' if approved else 'approved: false'
        content = f'---\n{frontmatter}\n---\n{body}'
        path = home / 'meetings' / filename
        path.write_text(content)
        os.chmod(path, 0o644)
        return path

    def write_tasks(self, rows):
        path = b.KANBAN_DB
        if path.exists() or path.is_symlink():
            path.unlink()
        if not rows:
            return
        conn = sqlite3.connect(str(path))
        try:
            conn.executescript(TASKS_SCHEMA)
            for row in rows:
                keys = list(row)
                conn.execute(
                    'INSERT INTO tasks (' + ', '.join(keys) + ') VALUES ('
                    + ', '.join('?' * len(keys)) + ')',
                    [row[key] for key in keys],
                )
            conn.commit()
        finally:
            conn.close()

    def assert_read_only(self, before, audit_before=False):
        self.assertEqual(snapshot_tree(self.root), before)
        if audit_before:
            self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assertFalse((b.BASE / 'kanban_reviews.db').exists())
        self.assertFalse(any(name.endswith('.lock') for name in os.listdir(b.BASE)))

    # ------------------------------------------------------------------ acceptance

    def test_acceptance_repeated_promise_and_vague_suggestion(self):
        home = self.alpha
        self.write_note(
            home, 'weekly-sync.md',
            '- Alice will send the onboarding report by 2026-01-15. Owner: Alice\n')
        self.write_note(
            home, 'sync-copy.md',
            'Alice will send the onboarding report by 2026-01-15. Owner: Alice\n',
            frontmatter='status: approved')
        self.write_note(
            home, 'backlog.md',
            '- Maybe someone should look into improving onboarding docs someday.\n')
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        before = snapshot_tree(self.root)
        result = b.reconcile_meeting_commitments('alpha')
        self.assert_read_only(before, audit_before=True)

        self.assertEqual(result['tool'], 'reconcile_meeting_commitments')
        self.assertIs(result['read_only'], True)
        self.assertIs(result['applied'], False)
        self.assertIs(result['auto_created'], False)
        self.assertIs(result['tasks_created'], False)
        self.assertIs(result['outreach_performed'], False)
        self.assertIs(result['participants_contacted'], False)
        self.assertIs(result['policy_enforced'], True)
        self.assertIs(result['policy_active'], True)
        self.assertEqual(result['counts']['tasks_created'], 0)
        self.assertEqual(result['counts']['outreach_attempts'], 0)
        self.assertFalse(b.KANBAN_DB.exists())

        explicit = [item for item in result['commitments'] if item['basis'] == 'explicit']
        inferred = [item for item in result['commitments'] if item['basis'] == 'inferred']
        self.assertEqual(len(explicit), 1)
        self.assertEqual(len(inferred), 1)
        promise = explicit[0]
        self.assertIs(promise['uncertain'], False)
        self.assertEqual(promise['confidence'], 'high')
        self.assertEqual(promise['owner'], 'Alice')
        self.assertEqual(promise['due_date'], '2026-01-15')
        self.assertEqual(promise['source_count'], 2)
        self.assertEqual(len(promise['sources']), 2)
        self.assertEqual(sorted(source['source'] for source in promise['sources']),
                         ['sync-copy.md', 'weekly-sync.md'])
        self.assertEqual(promise['status'], 'missing_task')
        self.assertEqual(promise['matched_task_id'], None)

        vague = inferred[0]
        self.assertIs(vague['uncertain'], True)
        self.assertEqual(vague['confidence'], 'low')
        self.assertEqual(vague['uncertainty'], 'inferred')
        self.assertTrue(vague['needs_confirmation'])
        self.assertIsNone(vague['owner'])
        self.assertIsNone(vague['due_date'])
        self.assertEqual(vague['source'], 'backlog.md')

        self.assertEqual(len(result['suggestions']), 2)
        promise_suggestion = next(item for item in result['suggestions']
                                  if item['basis'] == 'explicit')
        self.assertIn(promise_suggestion['source'], ('sync-copy.md', 'weekly-sync.md'))
        self.assertEqual(promise_suggestion['action'], 'draft_task_suggestion')
        self.assertIs(promise_suggestion['auto_created'], False)
        self.assertIs(promise_suggestion['created'], False)
        self.assertIs(promise_suggestion['review_only'], True)
        self.assertIs(promise_suggestion['requires_approval'], True)
        self.assertEqual(promise_suggestion['draft_task']['due_date'], '2026-01-15')
        self.assertEqual(promise_suggestion['draft_task']['owner'], 'Alice')
        vague_suggestion = next(item for item in result['suggestions']
                                if item['basis'] == 'inferred')
        self.assertEqual(vague_suggestion['source'], 'backlog.md')
        self.assertIs(vague_suggestion['uncertain'], True)
        self.assertIsNone(vague_suggestion['draft_task']['due_date'])
        self.assertIsNone(vague_suggestion['draft_task']['owner'])
        # Repeated promise resolved to one suggestion/candidate.
        self.assertEqual(result['counts']['total_commitments'], 2)
        self.assertEqual(result['counts']['explicit_commitments'], 1)
        self.assertEqual(result['counts']['inferred_commitments'], 1)
        self.assertEqual(result['counts']['returned_suggestions'], 2)
        self.assertEqual(result['note_scan']['approved_notes_read'], 3)
        self.assertFalse(result['note_scan']['kanban_db_present'])

    def test_no_invented_deadline_or_owner(self):
        home = self.alpha
        self.write_note(
            home, 'notes.md',
            '- Alice will send the onboarding report by 2026-02-30.\n'
            '- We will review the vendor list next week.\n'
            '- Bob will prepare the demo.\n')
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        result = b.reconcile_meeting_commitments('alpha')
        by_text = {item['summary']: item for item in result['commitments']}
        report = next(item for item in result['commitments']
                      if 'onboarding report' in item['summary'])
        self.assertIsNone(report['due_date'])
        self.assertEqual(report['owner'], 'Alice')
        vendor = next(item for item in result['commitments']
                      if 'vendor list' in item['summary'])
        self.assertIsNone(vendor['due_date'])
        self.assertIsNone(vendor['owner'])
        demo = next(item for item in result['commitments'] if 'demo' in item['summary'])
        self.assertEqual(demo['owner'], 'Bob')
        self.assertIsNone(demo['due_date'])
        self.assertTrue(by_text)
        for suggestion in result['suggestions']:
            if suggestion['owner'] is None:
                self.assertIsNone(suggestion['draft_task']['owner'])
            if suggestion['due_date'] is None:
                self.assertIsNone(suggestion['draft_task']['due_date'])

    def test_owner_and_due_metadata_when_explicitly_stated_forms(self):
        home = self.alpha
        self.write_note(
            home, 'forms.md',
            '- Owner: Carol | due: 2026-03-05 | write the release notes.\n'
            '- @dave will schedule the audit.\n'
            '- Eve will update the runbook by 2026-03-07.\n')
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        result = b.reconcile_meeting_commitments('alpha')
        items = {item['owner']: item for item in result['commitments']}
        self.assertEqual(items['Carol']['due_date'], '2026-03-05')
        self.assertEqual(items['@dave']['due_date'], None)
        self.assertEqual(items['Eve']['due_date'], '2026-03-07')

    # ------------------------------------------------------------------ existing work matching

    def test_existing_task_match_and_no_duplicate_suggestion(self):
        self.write_tasks([{
            'id': 'card-1', 'title': 'Send onboarding report',
            'body': 'Existing work item', 'assignee': 'alpha',
            'status': 'ready', 'priority': 0,
            'created_at': '2026-01-01T00:00:00+00:00', 'completed_at': None,
        }])
        self.write_note(
            self.alpha, 'notes.md',
            '- We will send the onboarding report by 2026-01-15.\n')
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        before = snapshot_tree(self.root)
        result = b.reconcile_meeting_commitments('alpha')
        self.assert_read_only(before, audit_before=True)
        self.assertEqual(result['counts']['matched_existing'], 1)
        self.assertEqual(result['counts']['total_suggestions'], 0)
        self.assertEqual(result['suggestions'], [])
        item = result['commitments'][0]
        self.assertIs(item['matched_existing'], True)
        self.assertEqual(item['status'], 'matched_existing')
        self.assertEqual(item['matched_task_id'], 'card-1')
        self.assertEqual(item['existing_task']['task_id'], 'card-1')
        self.assertEqual(item['existing_task']['title'], 'Send onboarding report')
        self.assertEqual(item['existing_task']['status'], 'ready')
        self.assertIs(item['existing_task']['read_only'], True)
        self.assertGreaterEqual(item['match_score'], 0.45)

    def test_hidden_policy_task_is_not_matched_or_disclosed(self):
        self.write_tasks([{
            'id': 'hidden-card-id', 'title': 'Send hiddenplan report',
            'body': 'SYNTHETIC_HIDDEN_SECRET_1234567890', 'assignee': 'beta',
            'status': 'ready', 'priority': 0,
            'created_at': '2026-01-01T00:00:00+00:00', 'completed_at': None,
        }])
        self.write_note(
            self.alpha, 'notes.md',
            '- Alice will send the hiddenplan report.\n')
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        result = b.reconcile_meeting_commitments('alpha')
        blob = json.dumps(result, sort_keys=True)
        self.assertEqual(result['counts']['matched_existing'], 0)
        self.assertEqual(result['counts']['returned_suggestions'], 1)
        self.assertIs(result['commitments'][0]['matched_existing'], False)
        self.assertIsNone(result['commitments'][0]['matched_task_id'])
        self.assertNotIn('hidden-card-id', blob)
        self.assertNotIn('SYNTHETIC_HIDDEN_SECRET_1234567890', blob)

    def test_existing_task_takes_priority_even_when_body_matches(self):
        self.write_tasks([{
            'id': 'card-2', 'title': 'Prepare the weekly demo',
            'body': 'Demo preparation owner: alpha', 'assignee': 'alpha',
            'status': 'todo', 'priority': 0,
            'created_at': '2026-01-01T00:00:00+00:00', 'completed_at': None,
        }])
        self.write_note(
            self.alpha, 'notes.md',
            'Bob will prepare the weekly demo.\n')
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        result = b.reconcile_meeting_commitments('alpha')
        self.assertTrue(result['commitments'][0]['matched_existing'])
        self.assertEqual(result['commitments'][0]['matched_task_id'], 'card-2')
        self.assertEqual(result['suggestions'], [])

    # ------------------------------------------------------------------ policy / scope

    def test_policy_read_tier_and_bot_scope_denial_no_leak_or_oracle(self):
        self.write_note(
            self.alpha, 'secret.md',
            '- Alice will send the SYNTHETIC_COMMITMENT_TOKEN_1234567890 report.\n')
        self.policy(allowed_bots=['alpha'], allowed_tiers={'alpha': ['operate']})
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: read'):
            b.reconcile_meeting_commitments('alpha')
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        before = snapshot_tree(self.root)
        messages = []
        for bot in ('beta', 'ghost'):
            with self.assertRaises(b.BridgeError) as caught:
                b.reconcile_meeting_commitments(bot)
            messages.append(str(caught.exception))
            self.assertNotIn('SYNTHETIC', str(caught.exception))
            self.assertEqual(snapshot_tree(self.root), before)
        self.assertEqual(messages[0], messages[1])
        self.assertIn('Policy denies access to this bot', messages[0])

        for invalid_policy in (
            '{broken token=SYNTHETIC_POLICY_SECRET_1234567890',
            json.dumps({'allowed_bots': ['alpha'], 'allowed_tiers': ['read'],
                        'allowed_sources': 'secret.md'}),
            json.dumps({'allowed_bots': ['alpha'], 'allowed_tiers': ['read'],
                        'allowed_sources': ['../secret.md']}),
            json.dumps({'allowed_bots': ['alpha'], 'allowed_tiers': ['read'],
                        'allowed_sources': {'../alpha': ['secret.md']}}),
        ):
            (b.BASE / 'policy.json').write_text(invalid_policy)
            with self.subTest(policy=invalid_policy[:50]):
                before = snapshot_tree(self.root)
                with self.assertRaises(b.BridgeError) as caught:
                    b.reconcile_meeting_commitments('alpha')
                self.assertEqual(str(caught.exception), 'Invalid policy file; access denied')
                self.assertNotIn('SYNTHETIC', str(caught.exception))
                self.assertEqual(snapshot_tree(self.root), before)

    def test_source_scope_denies_without_disclosure_and_filters_scan(self):
        self.write_note(
            self.alpha, 'note-a.md',
            '- Alice will send the alpha report by 2026-01-15.\n')
        self.write_note(
            self.alpha, 'note-b.md',
            '- Bob will send the beta report token=SYNTHETIC_COMMITMENT_TOKEN_1234567890.\n')
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'],
                    allowed_sources=['note-a.md'])
        before = snapshot_tree(self.root)
        for source in ('note-b.md', 'missing.md'):
            with self.assertRaisesRegex(
                    b.BridgeError, 'Policy denies this commitment source'):
                b.reconcile_meeting_commitments('alpha', source=source)
            self.assertEqual(snapshot_tree(self.root), before)

        result = b.reconcile_meeting_commitments('alpha')
        blob = json.dumps(result, sort_keys=True)
        self.assertEqual(result['counts']['returned_commitments'], 1)
        self.assertEqual(result['sources'][0]['source'], 'note-a.md')
        self.assertEqual(result['note_scan']['denied_sources_skipped'], 1)
        self.assertNotIn('note-b.md', blob)
        self.assertNotIn('SYNTHETIC_COMMITMENT_TOKEN_1234567890', blob)
        self.assertEqual(snapshot_tree(self.root), before)

        filtered = b.reconcile_meeting_commitments('alpha', source='note-a.md')
        self.assertEqual(filtered['counts']['returned_commitments'], 1)
        self.assertEqual(filtered['scope']['source_filter'], 'note-a.md')
        self.assertEqual(filtered['note_scan']['denied_sources_skipped'], 0)

        # Every supported source-policy key behaves the same.
        for key in ('allowed_commitment_sources', 'commitment_sources', 'allowed_sources'):
            with self.subTest(key=key):
                self.policy(allowed_bots=['alpha'], allowed_tiers=['read'],
                            **{key: ['note-a.md']})
                before = snapshot_tree(self.root)
                with self.assertRaisesRegex(
                        b.BridgeError, 'Policy denies this commitment source'):
                    b.reconcile_meeting_commitments('alpha', source='note-b.md')
                self.assertEqual(
                    b.reconcile_meeting_commitments('alpha')['counts']['returned_commitments'],
                    1)
                self.assertEqual(snapshot_tree(self.root), before)

        # Per-bot and global source allowlists intersect (deny wins).
        self.policy(
            allowed_bots=['alpha'], allowed_tiers=['read'],
            allowed_commitment_sources=['note-a.md'],
            bots={'alpha': {'allowed_commitment_sources': ['note-b.md']}})
        before = snapshot_tree(self.root)
        for source in ('note-a.md', 'note-b.md'):
            with self.assertRaisesRegex(
                    b.BridgeError, 'Policy denies this commitment source'):
                b.reconcile_meeting_commitments('alpha', source=source)
        self.assertEqual(snapshot_tree(self.root), before)

        # Per-bot entry cannot widen a global allowlist.
        self.policy(
            allowed_bots=['alpha'], allowed_tiers=['read'],
            allowed_commitment_sources=['note-a.md'],
            bots={'alpha': {'allowed_commitment_sources': ['note-a.md', 'note-b.md']}})
        before = snapshot_tree(self.root)
        self.assertEqual(
            b.reconcile_meeting_commitments('alpha', source='note-a.md')
            ['counts']['returned_commitments'], 1)
        with self.assertRaisesRegex(
                b.BridgeError, 'Policy denies this commitment source'):
            b.reconcile_meeting_commitments('alpha', source='note-b.md')
        self.assertEqual(snapshot_tree(self.root), before)

        # Empty allowlist denies scanning and explicit sources clearly.
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'],
                    allowed_sources=[])
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(
                b.BridgeError, 'Policy denies this commitment source'):
            b.reconcile_meeting_commitments('alpha')
        self.assertEqual(snapshot_tree(self.root), before)

    def test_per_bot_source_scope_only_and_mapping_key(self):
        self.write_note(
            self.alpha, 'note-a.md',
            '- Alice will send the alpha report.\n')
        self.write_note(
            self.alpha, 'note-b.md',
            '- Bob will send the beta report.\n')
        self.policy(
            allowed_bots=['alpha'], allowed_tiers=['read'],
            bots={'alpha': {'allowed_sources': ['note-b.md']}})
        result = b.reconcile_meeting_commitments('alpha')
        self.assertEqual(result['sources'][0]['source'], 'note-b.md')
        with self.assertRaisesRegex(
                b.BridgeError, 'Policy denies this commitment source'):
            b.reconcile_meeting_commitments('alpha', source='note-a.md')
        self.policy(
            allowed_bots=['alpha'], allowed_tiers=['read'],
            allowed_sources={'alpha': ['note-a.md'], '*': ['note-b.md']})
        result = b.reconcile_meeting_commitments('alpha')
        self.assertEqual(result['sources'][0]['source'], 'note-a.md')

    # ------------------------------------------------------------------ trusted files / approval

    def test_trusted_file_handling_rejects_symlink_mode_size_and_ignores_unapproved(self):
        outside = self.root / 'outside-secret.md'
        outside.write_text(
            '---\napproved: true\n---\nAlice will send SYNTHETIC_UNTRUSTED_SECRET_1234567890.\n')
        os.chmod(outside, 0o600)
        link = self.alpha / 'meetings' / 'linked.md'
        link.symlink_to(outside)
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        with self.assertRaisesRegex(b.BridgeError, 'Refusing untrusted meeting note'):
            b.reconcile_meeting_commitments('alpha')
        link.unlink()

        bad_mode = self.write_note(
            self.alpha, 'bad-mode.md', 'Alice will send the alpha report.\n')
        for mode in (0o666, 0o660):
            os.chmod(bad_mode, mode)
            with self.assertRaisesRegex(b.BridgeError, 'Refusing untrusted meeting note'):
                b.reconcile_meeting_commitments('alpha')
        bad_mode.unlink()

        too_big = self.alpha / 'meetings' / 'big.md'
        too_big.write_text('---\napproved: true\n---\n' + ('x' * (cm.MAX_NOTE_BYTES + 10)))
        os.chmod(too_big, 0o644)
        with self.assertRaisesRegex(b.BridgeError, 'Meeting note is too large'):
            b.reconcile_meeting_commitments('alpha')
        too_big.unlink()

        self.write_note(
            self.alpha, 'draft.md',
            'Alice will send SYNTHETIC_UNAPPROVED_SECRET_1234567890.\n',
            approved=False)
        result = b.reconcile_meeting_commitments('alpha')
        self.assertEqual(result['counts']['total_commitments'], 0)
        self.assertEqual(result['sources'], [])
        self.assertEqual(result['note_scan']['unapproved_notes_skipped'], 1)
        self.assertEqual(result['note_scan']['approved_notes_read'], 0)
        blob = json.dumps(result, sort_keys=True)
        self.assertNotIn('SYNTHETIC_UNAPPROVED_SECRET_1234567890', blob)
        self.assertNotIn('draft.md', blob)

        os.chmod(self.alpha / 'meetings', 0o777)
        with self.assertRaisesRegex(
                b.BridgeError, 'Refusing untrusted meeting notes directory'):
            b.reconcile_meeting_commitments('alpha')

    def test_missing_meetings_dir_creates_nothing(self):
        home = self.alpha
        (home / 'meetings').rmdir()
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        before = snapshot_tree(self.root)
        result = b.reconcile_meeting_commitments('alpha')
        self.assertEqual(result['counts']['total_commitments'], 0)
        self.assertEqual(result['suggestions'], [])
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((home / 'meetings').exists())

    def test_approved_status_variants_and_notes_outside_approved_frontmatter(self):
        self.write_note(
            self.alpha, 'yes.md',
            '- Alice will send report one.\n',
            frontmatter='approved: yes')
        self.write_note(
            self.alpha, 'accepted.md',
            '- Bob will send report two.\n',
            frontmatter='status: accepted')
        self.write_note(
            self.alpha, 'none.md',
            '- Carol will send report three.\n',
            frontmatter='title: meeting')
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        result = b.reconcile_meeting_commitments('alpha')
        self.assertEqual(result['counts']['total_commitments'], 2)
        self.assertEqual(result['note_scan']['approved_notes_read'], 2)
        self.assertEqual(result['note_scan']['unapproved_notes_skipped'], 1)

    # ------------------------------------------------------------------ redaction / bounds / validation

    def test_output_redaction_and_bounds(self):
        self.write_note(
            self.alpha, 'notes.md',
            '- Alice will send the report using token=SYNTHETIC_COMMITMENT_TOKEN_1234567890 '
            'and sk-syntheticcommitmentsecret1234567890 by 2026-01-15.\n'
            '- Owner: SYNTHETIC_OWNER_SECRET_1234567890 send the follow-up report.\n')
        self.write_tasks([{
            'id': 'card-redact', 'title': 'Send report token=SYNTHETIC_TASK_SECRET_1234567890',
            'body': 'password=SYNTHETIC_HIDDEN_SECRET_1234567890', 'assignee': 'alpha',
            'status': 'ready', 'priority': 0,
            'created_at': '2026-01-01T00:00:00+00:00', 'completed_at': None,
        }])
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        result = b.reconcile_meeting_commitments('alpha')
        blob = json.dumps(result, sort_keys=True)
        for secret in SYNTHETIC_SECRETS:
            self.assertNotIn(secret, blob)
        self.assertLessEqual(max_string_length(result), 4096)
        self.assertTrue(result['commitments'])
        self.assertTrue(all(isinstance(item['summary'], str) and
                            len(item['summary']) <= cm.MAX_COMMITMENT_CHARS
                            for item in result['commitments']))
        self.assertTrue(all(len(item['existing_task']['title']) <= cm.MAX_TASK_TITLE_CHARS
                            for item in result['commitments'] if item['existing_task']))

    def test_validation_and_limits(self):
        self.write_note(
            self.alpha, 'notes.md',
            '- Alice will send report one.\n- Bob will send report two.\n')
        self.clear_policy()
        for bad_bot in (None, 5, ['alpha']):
            with self.assertRaisesRegex(b.BridgeError, 'Bot name must be a string'):
                b.reconcile_meeting_commitments(bad_bot)
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        for bad_source in (None, 5, '../notes.md', 'a/b.md', 'x' * 129):
            with self.assertRaises(b.BridgeError):
                b.reconcile_meeting_commitments('alpha', source=bad_source)
        for bad_limit in (0, -1, 201, True, '5', 1.5):
            with self.assertRaisesRegex(b.BridgeError, 'max_suggestions'):
                b.reconcile_meeting_commitments('alpha', max_suggestions=bad_limit)
        self.assertEqual(
            len(b.reconcile_meeting_commitments('alpha', max_suggestions=1)['suggestions']),
            1)
        self.assertTrue(
            b.reconcile_meeting_commitments('alpha', max_suggestions=1)['truncated'])
        missing = b.reconcile_meeting_commitments('alpha', source='missing.md')
        self.assertEqual(missing['suggestions'], [])
        self.assertFalse(missing['note_scan']['requested_source_present'])
        self.assertEqual(missing['scope']['source_filter'], 'missing.md')

    def test_unreadable_kanban_db_fails_closed(self):
        b.KANBAN_DB.write_text('not a sqlite database')
        self.write_note(self.alpha, 'notes.md', 'Alice will send the report.\n')
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        before = snapshot_tree(self.root)
        with self.assertRaises(b.BridgeError):
            b.reconcile_meeting_commitments('alpha')
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

    # ------------------------------------------------------------------ catalog / governance

    def test_review_hardening_redaction_owner_parsing_and_dates(self):
        jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJoYmgtMjQifQ.c2lnbmF0dXJl'
        for raw, marker in (
            ('ghp_' + 'A' * 36, 'ghp_'),
            ('AKIA' + 'B' * 16, 'AKIA'),
            (jwt, 'eyJ'),
            ('-----BEGIN PRIVATE KEY-----\nMIIEsecretsecret', 'BEGIN PRIVATE KEY'),
            ('password hunter2supersecret', 'hunter2supersecret'),
        ):
            with self.subTest(shape=marker):
                cleaned = cm._clean_text(raw, 500)
                self.assertNotIn(marker, cleaned)
                self.assertIn('[REDACTED]', cleaned)

        self.write_note(
            self.alpha, 'owner-line.md',
            '- Owner: Alice send the onboarding report.\n')
        self.write_note(
            self.alpha, 'owner-to.md',
            '- Owner: Alice send the report to Bob.\n')
        self.write_note(
            self.alpha, 'owner-secret.md',
            '- Owner: SYNTHETIC_OWNER_SECRET_1234567890 send the follow-up report.\n')
        self.write_note(
            self.alpha, 'meeting-date.md',
            '- On 2026-01-15 we met. Alice will send the report.\n')
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        result = b.reconcile_meeting_commitments('alpha')
        items = result['commitments']
        by_fragment = {frag: item for item in items for frag in (
            'onboarding report', 'to Bob', 'follow-up', 'we met') if frag in item['summary']}
        self.assertEqual(len(items), 4)
        self.assertEqual(by_fragment['onboarding report']['owner'], 'Alice')
        self.assertEqual(by_fragment['to Bob']['owner'], 'Alice')
        self.assertIsNone(by_fragment['follow-up']['owner'])
        self.assertEqual(by_fragment['we met']['owner'], 'Alice')
        self.assertIsNone(by_fragment['we met']['due_date'])
        self.assertNotIn('SYNTHETIC_OWNER_SECRET_1234567890', json.dumps(result))

    def test_review_hardening_dedupe_variant_and_bounds(self):
        self.write_note(
            self.alpha, 'dedupe-a.md',
            'Alice will send the onboarding report by 2026-02-01.\n')
        self.write_note(
            self.alpha, 'dedupe-b.md',
            'send the onboarding report by 2026-02-01 Owner: Alice\n')
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        result = b.reconcile_meeting_commitments('alpha')
        self.assertEqual(len(result['commitments']), 1)
        item = result['commitments'][0]
        self.assertEqual(item['source_count'], 2)
        self.assertEqual(len(item['sources']), 2)
        self.assertEqual(item['owner'], 'Alice')
        self.assertEqual(item['due_date'], '2026-02-01')

        lines = '\n'.join(
            f'- Alice will send report item {suffix}.'
            for suffix in ('alpha', 'beta', 'gamma', 'delta', 'epsilon'))
        self.write_note(self.beta, 'many.md', lines + '\n')
        self.policy(allowed_bots=['beta'], allowed_tiers=['read'])
        with mock.patch.object(cm, 'MAX_OCCURRENCES', 2):
            limited = b.reconcile_meeting_commitments('beta')
        self.assertIs(limited['truncated'], True)
        self.assertIs(limited['note_scan']['occurrences_truncated'], True)
        self.assertEqual(limited['note_scan']['max_occurrences'], 2)
        self.assertLessEqual(limited['counts']['total_commitments'], 2)

        self.write_note(
            self.beta, 'many.md',
            '- Alice will send the report by 2026-01-01.\n'
            '- Bob will send the report by 2026-01-02.\n'
            '- Carol will send the report by 2026-01-03.\n')
        with (
            mock.patch.object(cm, 'MAX_OWNERS_PER_CANDIDATE', 2),
            mock.patch.object(cm, 'MAX_DUE_DATES_PER_CANDIDATE', 2),
            mock.patch.object(cm, 'MAX_SOURCES_PER_CANDIDATE', 2),
        ):
            capped = b.reconcile_meeting_commitments('beta')
        self.assertIs(capped['truncated'], True)
        self.assertEqual(len(capped['commitments']), 1)
        record = capped['commitments'][0]
        self.assertEqual(len(record['owners']), 2)
        self.assertEqual(len(record['due_dates']), 2)
        self.assertEqual(len(record['sources']), 2)
        self.assertIs(record['owners_truncated'], True)
        self.assertIs(record['due_dates_truncated'], True)
        self.assertIs(record['sources_truncated'], True)

    def test_mcp_catalog_registration_schema_and_read_tier(self):
        tools = {tool.name: tool for tool in asyncio.run(b.mcp.list_tools())}
        self.assertEqual(len(tools), 127)
        self.assertIn('reconcile_meeting_commitments', tools)
        self.assertTrue(callable(getattr(b, 'reconcile_meeting_commitments')))
        schema = tools['reconcile_meeting_commitments'].input_schema
        self.assertEqual(schema['type'], 'object')
        self.assertEqual(schema['required'], ['bot'])
        props = schema['properties']
        self.assertEqual(props['bot']['type'], 'string')
        self.assertEqual(props['source']['type'], 'string')
        self.assertEqual(props['source']['default'], '')
        self.assertEqual(props['max_suggestions']['type'], 'integer')
        self.assertEqual(props['max_suggestions']['default'], 50)

        self.write_note(self.alpha, 'notes.md', 'Alice will send the report.\n')
        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'])
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: read'):
            b.reconcile_meeting_commitments('alpha')
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        result = b.reconcile_meeting_commitments('alpha')
        self.assertIs(result['read_only'], True)
        self.assertIs(result['policy_active'], True)


if __name__ == '__main__':
    unittest.main()
