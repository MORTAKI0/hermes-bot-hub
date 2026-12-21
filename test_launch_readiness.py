"""HBH-23 GymTrack launch-readiness brief acceptance using disposable fixtures only."""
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
import launch_readiness as lr
import wave1 as w


DATA_MARKERS = (
    'PRIVATE_LAUNCH_TITLE',
    'PRIVATE_OWNER_MARKER',
    'notion-data-marker',
    'house-data-marker',
    'blocker-data-marker',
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


class LaunchReadinessFixture(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='bot-hub-hbh23-')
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
        self.env = mock.patch.dict(os.environ, {}, clear=False)
        self.env.start()
        self.addCleanup(self.env.stop)
        os.environ.pop('HERMES_BRIDGE_POLICY', None)
        b.PROFILES.mkdir()
        self.alpha = self.make_profile('alpha')
        self.beta = self.make_profile('beta')
        self.make_base()
        patch = mock.patch.object(
            w, 'record_audit', side_effect=AssertionError('unexpected audit write'))
        patch.start()
        self.addCleanup(patch.stop)
        patch = mock.patch.object(
            b, '_run_hermes', side_effect=AssertionError('unexpected subprocess'))
        patch.start()
        self.addCleanup(patch.stop)

    # ------------------------------------------------------------------ fixtures

    def make_profile(self, name):
        home = b.PROFILES / name
        home.mkdir(mode=0o700)
        (home / 'config.yaml').write_text('{}')
        (home / 'profile.yaml').write_text('{}')
        return home

    def make_base(self):
        path = b.BASE
        if path.is_symlink() or path.is_file():
            path.unlink()
        elif path.exists():
            shutil.rmtree(path)
        path.mkdir(mode=0o700)
        os.chmod(path, 0o700)
        return path

    def write_store(self, data, mode=0o600):
        path = b.BASE / lr.STORE_NAME
        if path.is_symlink() or path.exists():
            if path.is_dir() and not path.is_symlink():
                shutil.rmtree(path)
            else:
                path.unlink()
        if isinstance(data, bytes):
            path.write_bytes(data)
        else:
            path.write_text(json.dumps(data) if not isinstance(data, str) else data)
        os.chmod(path, mode)
        return path

    def policy(self, **kwargs):
        data = dict(
            allowed_bots=['alpha'],
            allowed_tiers=['read', 'operate', 'admin'],
        )
        data.update(kwargs)
        path = b.BASE / 'policy.json'
        path.write_text(json.dumps(data))
        os.chmod(path, 0o600)
        return path

    def merge_record(self, item_id='gymtrack-101', **overrides):
        record = {
            'item_id': item_id,
            'project': 'gymtrack',
            'source': 'gitlab',
            'kind': 'merge_request',
            'reference': 'gymtrack/app!101',
            'title': 'GymTrack checkout launch',
            'state': 'merged',
            'merged_at': '2026-12-01T10:00:00Z',
            'merge_commit_sha': 'a' * 40,
            'owner': 'alice',
            'blocker': 'Awaiting DEV deployment',
            'updated_at': '2026-12-01T10:00:00Z',
        }
        record.update(overrides)
        return record

    def seed_launch_fixture(self):
        self.write_store({'version': 1, 'references': [
            self.merge_record(
                'gymtrack-101', title='PRIVATE_LAUNCH_TITLE',
                owner='PRIVATE_OWNER_MARKER', blocker='blocker-data-marker'),
            {
                'item_id': 'gymtrack-101', 'project': 'gymtrack',
                'source': 'notion', 'kind': 'reference',
                'reference': 'notion://GymTrack/launch',
                'title': 'notion-data-marker',
                'blocker': 'notion-data-marker',
            },
            {
                'item_id': 'gymtrack-202', 'project': 'gymtrack',
                'source': 'ega_house', 'kind': 'dev_acceptance',
                'reference': 'house://gymtrack/acceptance-202',
                'title': 'house-data-marker', 'status': 'accepted',
                'environment': 'dev', 'accepted_by': 'house-data-marker',
                'owner': 'house-owner',
            },
        ]})

    def assert_no_markers(self, value, markers=DATA_MARKERS):
        blob = value if isinstance(value, str) else json.dumps(value, sort_keys=True)
        for marker in markers:
            self.assertNotIn(marker, blob, marker)


class LaunchReadinessTests(LaunchReadinessFixture):
    # ------------------------------------------------------------------ stages

    def test_merged_but_not_accepted_combines_sources_and_reports_blocker_owner(self):
        self.write_store({'version': 1, 'references': [
            self.merge_record('gymtrack-101', blocker=''),
            {
                'item_id': 'gymtrack-101', 'project': 'gymtrack',
                'source': 'notion', 'kind': 'reference',
                'reference': 'notion://GymTrack/launch-checklist',
                'title': 'GymTrack launch checklist',
                'owner': 'release-manager',
                'blocker': {
                    'description': 'Waiting for DEV deploy sign-off',
                    'owner': 'dev-lead', 'kind': 'deployment',
                },
                'updated_at': '2026-12-02T09:00:00Z',
            },
            {
                'item_id': 'gymtrack-101', 'project': 'gymtrack',
                'source': 'ega_house', 'kind': 'reference',
                'reference': 'house://gymtrack/launch-101',
                'owner': 'house-pm',
            },
        ]})
        before = snapshot_tree(self.root)
        report = b.generate_gymtrack_launch_brief('alpha')
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertIs(report['read_only'], True)
        self.assertIs(report['applied'], False)
        self.assertIs(report['actions_applied'], False)
        self.assertIs(report['recommendations_applied'], False)
        self.assertIs(report['policy_enforced'], True)
        self.assertIs(report['policy_active'], False)
        self.assertEqual(report['status'], 'ok')
        self.assertEqual(report['scope']['sources'], list(lr.APPROVED_SOURCES))
        self.assertEqual([source['name'] for source in report['sources']],
                         list(lr.APPROVED_SOURCES))
        self.assertTrue(all(source['available'] is True
                            for source in report['sources']))
        self.assertEqual(len(report['items']), 1)
        item = report['items'][0]
        self.assertEqual(item['item_id'], 'gymtrack-101')
        self.assertEqual(item['sources'], list(lr.APPROVED_SOURCES))
        self.assertIs(item['merged'], True)
        self.assertIs(item['deployed'], False)
        self.assertIs(item['dev_accepted'], False)
        self.assertIs(item['accepted'], False)
        self.assertIs(item['ready'], False)
        self.assertEqual(item['status'], 'merged_not_dev_accepted')
        self.assertEqual(item['stages']['merged']['status'], 'confirmed')
        self.assertEqual(item['stages']['deployed']['status'], 'unknown')
        self.assertEqual(item['stages']['dev_accepted']['status'], 'unknown')
        self.assertEqual(item['stages']['deployed']['evidence'], [])
        self.assertEqual(item['stages']['dev_accepted']['evidence'], [])
        merged_evidence = item['stages']['merged']['evidence']
        self.assertEqual(len(merged_evidence), 1)
        self.assertEqual(merged_evidence[0]['stage'], 'merged')
        self.assertEqual(merged_evidence[0]['source'], 'gitlab')
        self.assertEqual(merged_evidence[0]['reference'], 'gymtrack/app!101')
        self.assertIn('merge evidence confirmed', merged_evidence[0]['detail'])
        self.assertIn('commit=' + 'a' * 40, merged_evidence[0]['detail'])
        self.assertEqual(item['owner'], 'alice')
        self.assertEqual(item['owners'], ['alice', 'release-manager', 'house-pm'])
        self.assertEqual(item['blocker'], 'Waiting for DEV deploy sign-off')
        self.assertEqual(item['next_blocker']['description'],
                         'Waiting for DEV deploy sign-off')
        self.assertEqual(item['next_blocker']['owner'], 'dev-lead')
        self.assertEqual(item['next_blocker']['source'], 'notion')
        self.assertIs(item['next_blocker']['derived'], False)
        self.assertIs(item['blocked'], True)
        self.assertIs(item['recommendation']['auto_applied'], False)
        self.assertIs(item['recommendation']['requires_approval'], True)
        self.assertEqual(report['summary']['merged_not_accepted'], 1)
        self.assertEqual(report['summary']['deployed_not_accepted'], 0)
        self.assertEqual(report['summary']['ready'], 0)
        self.assertEqual(report['summary']['by_stage'],
                         {'merged': 1, 'deployed': 0, 'dev_accepted': 0})
        self.assertTrue(all(rec['auto_applied'] is False
                            and rec['requires_approval'] is True
                            for rec in report['recommendations']))
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

    def test_deployed_not_accepted_dev_accepted_and_missing_evidence_unknown(self):
        self.write_store({'version': 1, 'references': [
            self.merge_record('gymtrack-201', blocker=''),
            {
                'item_id': 'gymtrack-201', 'project': 'gymtrack',
                'source': 'notion', 'kind': 'deployment',
                'reference': 'notion://GymTrack/deploy-201',
                'status': 'deployed', 'environment': 'dev',
                'deployed_at': '2026-12-03T12:00:00Z',
                'owner': 'deploy-owner',
                'blocker': {'description': 'Awaiting QA sign-off', 'owner': 'qa-lead'},
            },
            self.merge_record('gymtrack-202', reference='gymtrack/app!202', blocker=''),
            {
                'item_id': 'gymtrack-202', 'project': 'gymtrack',
                'source': 'notion', 'kind': 'deployment',
                'reference': 'notion://GymTrack/deploy-202',
                'deployment_status': 'completed', 'environment': 'gymtrack-dev',
            },
            {
                'item_id': 'gymtrack-202', 'project': 'gymtrack',
                'source': 'ega_house', 'kind': 'dev_acceptance',
                'reference': 'house://gymtrack/acceptance-202',
                'status': 'accepted', 'environment': 'gymtrack-dev',
                'accepted_at': '2026-12-04T16:00:00Z',
                'accepted_by': 'house-reviewer',
                'owner': 'house-pm',
            },
            {
                'item_id': 'gymtrack-203', 'project': 'gymtrack',
                'source': 'notion', 'kind': 'reference',
                'reference': 'notion://GymTrack/notes-203',
                'title': 'GymTrack notes without launch evidence',
            },
        ]})
        report = b.generate_gymtrack_launch_brief('alpha')
        items = {item['item_id']: item for item in report['items']}
        deployed = items['gymtrack-201']
        self.assertIs(deployed['merged'], True)
        self.assertIs(deployed['deployed'], True)
        self.assertIs(deployed['dev_accepted'], False)
        self.assertEqual(deployed['status'], 'deployed_not_dev_accepted')
        self.assertEqual(deployed['stages']['deployed']['status'], 'confirmed')
        self.assertEqual(deployed['stages']['deployed']['evidence'][0]['source'], 'notion')
        self.assertIn('environment=dev', deployed['stages']['deployed']['evidence'][0]['detail'])
        self.assertEqual(deployed['stages']['dev_accepted']['status'], 'unknown')
        self.assertEqual(deployed['next_blocker']['description'], 'Awaiting QA sign-off')
        self.assertEqual(deployed['next_blocker']['owner'], 'qa-lead')

        accepted = items['gymtrack-202']
        self.assertIs(accepted['merged'], True)
        self.assertIs(accepted['deployed'], True)
        self.assertIs(accepted['dev_accepted'], True)
        self.assertIs(accepted['accepted'], True)
        self.assertIs(accepted['ready'], True)
        self.assertEqual(accepted['status'], 'dev_accepted')
        self.assertEqual(accepted['stages']['dev_accepted']['status'], 'confirmed')
        acceptance_evidence = accepted['stages']['dev_accepted']['evidence'][0]
        self.assertEqual(acceptance_evidence['source'], 'ega_house')
        self.assertIn('environment=gymtrack-dev', acceptance_evidence['detail'])
        self.assertIn('accepted_by=house-reviewer', acceptance_evidence['detail'])
        self.assertIsNone(accepted['next_blocker'])
        self.assertIs(accepted['blocked'], False)

        unknown = items['gymtrack-203']
        self.assertIs(unknown['merged'], False)
        self.assertIs(unknown['deployed'], False)
        self.assertIs(unknown['dev_accepted'], False)
        self.assertIs(unknown['accepted'], False)
        self.assertEqual(unknown['status'], 'unknown')
        for stage in lr.STAGES:
            self.assertEqual(unknown['stages'][stage]['status'], 'unknown')
            self.assertEqual(unknown['stages'][stage]['evidence'], [])
        self.assertEqual(unknown['next_blocker']['kind'], 'missing_merge_evidence')
        self.assertIs(unknown['next_blocker']['derived'], True)
        self.assertIsNone(unknown['next_blocker']['owner'])
        self.assertEqual(report['summary']['by_stage'],
                         {'merged': 2, 'deployed': 2, 'dev_accepted': 1})
        self.assertEqual(report['summary']['merged_not_accepted'], 1)
        self.assertEqual(report['summary']['deployed_not_accepted'], 1)
        self.assertEqual(report['summary']['ready'], 1)
        self.assertEqual(report['summary']['unknown'], 1)

    def test_ci_alone_failed_and_non_dev_acceptance_never_confirm(self):
        self.write_store({'version': 1, 'references': [
            {
                'item_id': 'ci-item', 'project': 'gymtrack',
                'source': 'gitlab', 'kind': 'pipeline',
                'reference': 'gymtrack/app/-/pipelines/77',
                'status': 'success', 'state': 'success',
                'environment': 'dev',
                'stages': {
                    'merged': {'status': 'confirmed', 'environment': 'dev'},
                    'deployed': {'status': 'confirmed', 'environment': 'dev'},
                    'dev_accepted': {'status': 'confirmed', 'environment': 'dev'},
                },
            },
            {
                'item_id': 'failed-deploy', 'project': 'gymtrack',
                'source': 'notion', 'kind': 'deployment',
                'reference': 'notion://deploy/failed',
                'status': 'failed', 'environment': 'dev',
                'deployed_at': '2026-12-03T12:00:00Z',
            },
            {
                'item_id': 'ci-only-acceptance', 'project': 'gymtrack',
                'source': 'ega_house', 'kind': 'dev_acceptance',
                'reference': 'house://acceptance/ci-only',
                'status': 'accepted', 'environment': 'dev', 'ci_only': True,
            },
            {
                'item_id': 'prod-acceptance', 'project': 'gymtrack',
                'source': 'ega_house', 'kind': 'dev_acceptance',
                'reference': 'house://acceptance/prod',
                'status': 'accepted', 'environment': 'production',
            },
            {
                'item_id': 'passed-status', 'project': 'gymtrack',
                'source': 'ega_house', 'kind': 'dev_acceptance',
                'reference': 'house://acceptance/passed',
                'status': 'passed', 'environment': 'dev',
            },
            {
                'item_id': 'explicit-ok', 'project': 'gymtrack',
                'source': 'gitlab', 'kind': 'reference',
                'reference': 'gymtrack/app/-/merge_requests/88',
                'merged_at': '2026-12-01T10:00:00Z',
                'evidence': [
                    {'stage': 'merged', 'source': 'gitlab', 'status': 'confirmed',
                     'reference': 'gymtrack/app/-/merge_requests/88'},
                    {'stage': 'merged', 'source': 'notion', 'status': 'confirmed',
                     'reference': 'notion://not-a-merge'},
                ],
                'stages': {
                    'dev_accepted': {
                        'status': 'accepted', 'source': 'ega_house',
                        'environment': 'dev', 'reference': 'house://acceptance/ok',
                    },
                },
            },
        ]})
        report = b.generate_gymtrack_launch_brief('alpha')
        items = {item['item_id']: item for item in report['items']}
        ci_item = items['ci-item']
        for stage in lr.STAGES:
            self.assertEqual(ci_item['stages'][stage]['status'], 'unknown')
            self.assertEqual(ci_item['stages'][stage]['evidence'], [])
        self.assertIs(ci_item['dev_accepted'], False)
        self.assertEqual(ci_item['status'], 'unknown')

        self.assertIn('failed-deploy', items)
        self.assertEqual(items['failed-deploy']['stages']['deployed']['status'], 'unknown')
        for item_id in ('ci-only-acceptance', 'prod-acceptance', 'passed-status'):
            self.assertEqual(items[item_id]['stages']['dev_accepted']['status'], 'unknown')
            self.assertIs(items[item_id]['dev_accepted'], False)

        ok = items['explicit-ok']
        self.assertIs(ok['merged'], True)
        self.assertEqual(len(ok['stages']['merged']['evidence']), 1)
        self.assertEqual(ok['stages']['merged']['evidence'][0]['source'], 'gitlab')
        self.assertIs(ok['dev_accepted'], True)
        self.assertEqual(ok['stages']['dev_accepted']['evidence'][0]['source'], 'ega_house')

    def test_owner_and_blocker_extraction_forms_and_derived_next_blocker(self):
        self.write_store({'version': 1, 'references': [
            {
                'item_id': 'owners-1', 'project': 'gymtrack',
                'source': 'gitlab', 'kind': 'merge_request',
                'reference': 'gymtrack/app!1', 'state': 'merged',
                'title': 'Owner extraction',
                'owner': {'name': 'Lead Alice'},
                'owners': ['Lead Alice', 'Reviewer Bob'],
                'blockers': [
                    {
                        'description': 'Needs DEV validation',
                        'owner': {'login': 'qa-carol'},
                        'kind': 'validation',
                        'reference': 'notion://blocker/1',
                    },
                    'Second blocker',
                ],
            },
            {
                'item_id': 'owners-2', 'project': 'gymtrack',
                'source': 'gitlab', 'kind': 'merge_request',
                'reference': 'gymtrack/app!2', 'state': 'merged',
                'owner': 'only-owner',
            },
        ]})
        items = {item['item_id']: item
                 for item in b.generate_gymtrack_launch_brief('alpha')['items']}
        first = items['owners-1']
        self.assertEqual(first['owner'], 'Lead Alice')
        self.assertEqual(first['owners'], ['Lead Alice', 'Reviewer Bob'])
        self.assertEqual(len(first['blockers']), 2)
        self.assertEqual(first['next_blocker']['description'], 'Needs DEV validation')
        self.assertEqual(first['next_blocker']['owner'], 'qa-carol')
        self.assertEqual(first['next_blocker']['kind'], 'validation')
        self.assertEqual(first['next_blocker']['reference'], 'notion://blocker/1')
        self.assertEqual(first['blockers'][1]['description'], 'Second blocker')
        self.assertEqual(first['blockers'][1]['owner'], 'Lead Alice')
        second = items['owners-2']
        self.assertEqual(second['owner'], 'only-owner')
        self.assertEqual(second['next_blocker']['kind'], 'missing_deployment_evidence')
        self.assertIs(second['next_blocker']['derived'], True)
        self.assertIsNone(second['next_blocker']['owner'])

    def test_unapproved_sources_project_filter_and_bounds(self):
        self.write_store({'version': 1, 'references': [
            self.merge_record('approved-item', title='APPROVED_VISIBLE'),
            self.merge_record('other-project', project='other',
                              title='OTHER_PROJECT_MARKER'),
            {
                'item_id': 'unapproved-item', 'project': 'gymtrack',
                'source': 'github', 'kind': 'merge_request',
                'title': 'UNAPPROVED_SOURCE_MARKER', 'state': 'merged',
            },
            {
                'item_id': 'missing-source-item', 'project': 'gymtrack',
                'kind': 'reference', 'title': 'MISSING_SOURCE_MARKER',
            },
        ]})
        report = b.generate_gymtrack_launch_brief('alpha')
        self.assertEqual([item['item_id'] for item in report['items']],
                         ['approved-item'])
        blob = json.dumps(report)
        for marker in ('OTHER_PROJECT_MARKER', 'UNAPPROVED_SOURCE_MARKER',
                       'MISSING_SOURCE_MARKER'):
            self.assertNotIn(marker, blob)

        other = b.generate_gymtrack_launch_brief('alpha', project='other')
        self.assertEqual([item['item_id'] for item in other['items']],
                         ['other-project'])
        self.assertNotIn('APPROVED_VISIBLE', json.dumps(other))
        with self.assertRaisesRegex(b.BridgeError, 'Invalid project name'):
            b.generate_gymtrack_launch_brief('alpha', project='../escape')
        with self.assertRaisesRegex(b.BridgeError, 'Invalid bot name'):
            b.generate_gymtrack_launch_brief('Bad Bot')
        with self.assertRaisesRegex(b.BridgeError, 'source must be one of'):
            b.generate_gymtrack_launch_brief('alpha', source='github')
        with self.assertRaisesRegex(b.BridgeError, 'source must be a string'):
            b.generate_gymtrack_launch_brief('alpha', source=None)

        # Output bounds: per-stage evidence, blockers, and item truncation.
        many_blockers = [{'description': f'blocker-{index}'} for index in range(30)]
        many_evidence = [
            {
                'item_id': 'bounded-item', 'project': 'gymtrack',
                'source': 'gitlab', 'kind': 'reference',
                'reference': 'gymtrack/app!bounded',
                'blockers': many_blockers,
                'owner': 'o' * 500,
                'title': 't' * 5000,
                'evidence': [
                    {
                        'stage': 'deployed', 'source': 'notion',
                        'status': 'deployed', 'environment': 'dev',
                        'reference': f'notion://deploy/{index}',
                        'detail': f'deployed {index} ' + 'z' * 2000,
                    }
                    for index in range(30)
                ],
            },
        ]
        self.write_store({'version': 1, 'references': many_evidence})
        bounded = b.generate_gymtrack_launch_brief('alpha')['items'][0]
        self.assertEqual(len(bounded['blockers']), lr.MAX_BLOCKERS)
        self.assertEqual(len(bounded['stages']['deployed']['evidence']),
                         lr.MAX_EVIDENCE_PER_STAGE)
        self.assertLessEqual(len(bounded['title']), lr.MAX_TITLE)
        self.assertLessEqual(len(bounded['owner']), lr.MAX_OWNER)
        self.assertLessEqual(
            len(bounded['stages']['deployed']['evidence'][0]['detail']), lr.MAX_TEXT)
        self.assertEqual(bounded['stages']['deployed']['status'], 'confirmed')

        self.write_store({'version': 1, 'references': [
            self.merge_record(f'item-{index}') for index in range(3)
        ]})
        with mock.patch.object(lr, 'MAX_ITEMS', 2):
            truncated = b.generate_gymtrack_launch_brief('alpha')
        self.assertEqual(len(truncated['items']), 2)
        self.assertEqual(truncated['summary']['items_total'], 3)
        self.assertIs(truncated['summary']['truncated'], True)

    # ------------------------------------------------------------------ security

    def test_redaction_and_no_raw_untrusted_fields_leak(self):
        jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJoYmgtMjMtc2VjcmV0In0.c2lnbmF0dXJl'
        sentinels = (
            'TITLESECRET123', 'PASSWORDSECRET456', 'OWNERSECRET123456',
            'OWNERSECRET789', 'SUMMARYSECRET123', 'SLACKSECRET789',
            'passwordvalue', 'REFTOKEN123456', 'ACCESSSECRET789',
            'GHPSECRET1234567890', 'AKIAIOSFODNN7EXAMPLE', 'JWTLAUNCHSECRET',
            'RAW_CONTENT_SECRET', 'RAW_PROMPT_SECRET', 'RAW_TRANSCRIPT_SECRET',
            'FIELD_TOKEN_SECRET', 'FIELD_SECRET', 'NESTED_SECRET',
        )
        self.write_store({'version': 1, 'references': [{
            'item_id': 'gymtrack-secret-1', 'project': 'gymtrack',
            'source': 'gitlab', 'kind': 'merge_request',
            'reference': (
                'https://gitlab.example/gymtrack/app/-/merge_requests/1'
                '?private_token=REFTOKEN123456&access_token=ACCESSSECRET789'
            ),
            'title': (
                'GymTrack token=TITLESECRET123 password=PASSWORDSECRET456 '
                + 'x' * 1500
            ),
            'owner': 'Bearer OWNERSECRET123456',
            'state': 'merged',
            'merged_at': '2026-12-01T10:00:00Z',
            'merge_commit_sha': 'abc123',
            'blocker': {
                'description': (
                    'Blocked ghp_GHPSECRET1234567890 AKIAIOSFODNN7EXAMPLE '
                    + jwt[:-1] + 'JWTLAUNCHSECRET ' + 'y' * 1500
                ),
                'owner': 'owner password=OWNERSECRET789',
            },
            'summary': (
                'Merged sk-SUMMARYSECRET123 and webhook '
                'https://hooks.slack.com/services/T123/B456/SLACKSECRET789 '
                'password=passwordvalue ' + 'z' * 1500
            ),
            'content': 'RAW_CONTENT_SECRET',
            'prompt': 'RAW_PROMPT_SECRET',
            'transcript': 'RAW_TRANSCRIPT_SECRET',
            'token': 'FIELD_TOKEN_SECRET',
            'secret': 'FIELD_SECRET',
            'details': {'nested': 'NESTED_SECRET'},
        }]})
        before = snapshot_tree(self.root)
        report = b.generate_gymtrack_launch_brief('alpha')
        self.assertEqual(snapshot_tree(self.root), before)
        blob = json.dumps(report, sort_keys=True)
        self.assertNotIn(jwt[:-1], blob)
        for sentinel in sentinels:
            self.assertNotIn(sentinel, blob, sentinel)
        self.assertIn('[REDACTED]', blob)
        item = report['items'][0]
        self.assertLessEqual(len(item['title']), lr.MAX_TITLE)
        self.assertLessEqual(len(item['owner']), lr.MAX_OWNER)
        self.assertLessEqual(len(item['next_blocker']['description']), lr.MAX_TEXT)
        self.assertLessEqual(len(item['next_blocker']['owner']), lr.MAX_OWNER)
        evidence = item['stages']['merged']['evidence'][0]
        self.assertLessEqual(len(evidence['detail']), lr.MAX_TEXT)
        self.assertLessEqual(len(evidence['reference']), lr.MAX_REFERENCE)
        self.assertLessEqual(len(item['item_id']), 128)

    def test_trusted_store_rejections_fail_closed_without_writes_or_leaks(self):
        marker = 'UNTRUSTED_STORE_SECRET'
        cases = ('symlink', 'dangling', 'hardlink', 'writable', 'directory',
                 'base-symlink')
        for case in cases:
            with self.subTest(case=case):
                self.make_base()
                store = self.write_store({'version': 1, 'references': [
                    self.merge_record('safe-item', title=marker),
                ]})
                target = self.root / 'external-target.json'
                if target.exists() or target.is_symlink():
                    target.unlink()
                if case == 'symlink':
                    target.write_text(json.dumps({'version': 1, 'references': []}))
                    os.chmod(target, 0o600)
                    store.unlink()
                    store.symlink_to(target)
                elif case == 'dangling':
                    store.unlink()
                    store.symlink_to(self.root / 'missing-target.json')
                elif case == 'hardlink':
                    os.link(store, self.root / 'hardlink-copy.json')
                elif case == 'writable':
                    os.chmod(store, 0o620)
                elif case == 'directory':
                    store.unlink()
                    store.mkdir(mode=0o700)
                elif case == 'base-symlink':
                    external = self.root / 'external-base'
                    if external.exists():
                        shutil.rmtree(external)
                    external.mkdir(mode=0o700)
                    external_store = external / lr.STORE_NAME
                    external_store.write_text(json.dumps({
                        'version': 1, 'references': [self.merge_record('x', title=marker)],
                    }))
                    os.chmod(external_store, 0o600)
                    shutil.rmtree(b.BASE)
                    b.BASE.symlink_to(external, target_is_directory=True)
                before = snapshot_tree(self.root)
                with self.assertRaises(b.BridgeError) as raised:
                    b.generate_gymtrack_launch_brief('alpha')
                self.assertRegex(str(raised.exception),
                                 'Refusing launch readiness store: untrusted (file|directory)')
                self.assertNotIn(marker, str(raised.exception))
                self.assertEqual(snapshot_tree(self.root), before)
                self.assertFalse((self.root / 'missing-target.json').exists())

    def test_missing_malformed_oversized_and_deep_store_handling(self):
        # Missing store and missing BASE are unavailable, not created.
        before = snapshot_tree(self.root)
        missing = b.generate_gymtrack_launch_brief('alpha')
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertEqual(missing['status'], 'unavailable')
        self.assertEqual(missing['items'], [])
        self.assertIs(missing['store']['available'], False)
        self.assertIs(missing['read_only'], True)
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

        shutil.rmtree(b.BASE)
        before = snapshot_tree(self.root)
        no_base = b.generate_gymtrack_launch_brief('alpha')
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse(b.BASE.exists())
        self.assertIs(no_base['policy_active'], False)
        self.assertEqual(no_base['status'], 'unavailable')
        self.assertTrue(all(source['available'] is False
                            for source in no_base['sources']))

        self.make_base()
        marker = 'MALFORMED_STORE_SECRET'
        self.write_store('{not json ' + marker)
        before = snapshot_tree(self.root)
        with self.assertRaises(b.BridgeError) as raised:
            b.generate_gymtrack_launch_brief('alpha')
        self.assertIn('malformed', str(raised.exception))
        self.assertNotIn(marker, str(raised.exception))
        self.assertEqual(snapshot_tree(self.root), before)

        for payload in (
            json.dumps([{'item_id': 'wrong-top-level'}]),
            json.dumps({'version': 1, 'references': 'not-a-list'}),
            b'\xff\xfe' + marker.encode(),
            '[' * 2500 + ']' * 2500,
        ):
            self.write_store(payload, mode=0o600)
            before = snapshot_tree(self.root)
            with self.assertRaisesRegex(b.BridgeError, 'malformed'):
                b.generate_gymtrack_launch_brief('alpha')
            self.assertEqual(snapshot_tree(self.root), before)

        with mock.patch.object(lr, 'MAX_STORE_BYTES', 128):
            self.write_store({'version': 1, 'references': [{
                'item_id': 'large', 'project': 'gymtrack', 'source': 'gitlab',
                'title': marker + 'x' * 400,
            }]})
            before = snapshot_tree(self.root)
            with self.assertRaises(b.BridgeError) as raised:
                b.generate_gymtrack_launch_brief('alpha')
            self.assertIn('too large', str(raised.exception))
            self.assertNotIn(marker, str(raised.exception))
            self.assertEqual(snapshot_tree(self.root), before)

    def test_policy_tier_bot_and_invalid_policy_denial_without_disclosure(self):
        self.seed_launch_fixture()
        # Read tier denial from the standard wrapper and direct module call.
        self.policy(allowed_bots=['alpha'], allowed_tiers={'alpha': ['operate']})
        before = snapshot_tree(self.root)
        for call in (
            lambda: b.generate_gymtrack_launch_brief('alpha'),
            lambda: lr.generate_gymtrack_launch_brief('alpha'),
        ):
            with self.assertRaisesRegex(
                    b.BridgeError, 'Policy denies the requested tier: read') as raised:
                call()
            self.assert_no_markers(str(raised.exception))
            self.assertEqual(snapshot_tree(self.root), before)

        # Bot denial gives the same clear error for existing and missing bots.
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        before = snapshot_tree(self.root)
        errors = []
        for bot_name in ('beta', 'missing-bot'):
            with self.assertRaisesRegex(
                    b.BridgeError, 'Policy denies access to this bot') as raised:
                b.generate_gymtrack_launch_brief(bot_name)
            errors.append(str(raised.exception))
            self.assert_no_markers(str(raised.exception))
            self.assertEqual(snapshot_tree(self.root), before)
        self.assertEqual(errors[0], errors[1])
        allowed = b.generate_gymtrack_launch_brief('alpha')
        self.assertIs(allowed['policy_active'], True)
        self.assertIs(allowed['read_only'], True)

        # Invalid policy shapes and malformed JSON fail closed without data.
        invalid_policies = (
            '{}',
            json.dumps({'allowed_bots': ['alpha'], 'allowed_tiers': ['read'],
                        'allowed_launch_sources': 'gitlab'}),
            json.dumps({'allowed_bots': ['alpha'], 'allowed_tiers': ['read'],
                        'allowed_sources': ['not-approved']}),
            json.dumps({'allowed_bots': ['alpha'], 'allowed_tiers': ['read'],
                        'bots': {'alpha': {'allowed_sources': 'gitlab'}}}),
            '{broken ' + 'POLICY_SECRET_MARKER',
        )
        for raw in invalid_policies:
            with self.subTest(policy=raw[:40]):
                (b.BASE / 'policy.json').write_text(raw)
                os.chmod(b.BASE / 'policy.json', 0o600)
                before = snapshot_tree(self.root)
                with self.assertRaisesRegex(
                        b.BridgeError, 'Invalid policy file; access denied') as raised:
                    b.generate_gymtrack_launch_brief('alpha')
                self.assert_no_markers(str(raised.exception))
                self.assertNotIn('POLICY_SECRET_MARKER', str(raised.exception))
                self.assertEqual(snapshot_tree(self.root), before)

    def test_source_scope_policy_denial_and_filtering_without_data_disclosure(self):
        self.write_store({'version': 1, 'references': [
            self.merge_record(
                'gitlab-item', title='GitLab VISIBLE_GITLAB',
                reference='gitlab-visible-ref'),
            {
                'item_id': 'notion-item', 'project': 'gymtrack',
                'source': 'notion', 'kind': 'reference',
                'reference': 'notion://hidden',
                'title': 'NOTION_HIDDEN_MARKER',
                'owner': 'NOTION_OWNER_MARKER',
                'blocker': 'NOTION_BLOCKER_MARKER',
            },
            {
                'item_id': 'house-item', 'project': 'gymtrack',
                'source': 'ega_house', 'kind': 'dev_acceptance',
                'reference': 'house://hidden',
                'title': 'HOUSE_HIDDEN_MARKER',
                'status': 'accepted', 'environment': 'dev',
                'accepted_by': 'HOUSE_OWNER_MARKER',
            },
        ]})
        hidden = ('NOTION_HIDDEN_MARKER', 'NOTION_OWNER_MARKER',
                  'NOTION_BLOCKER_MARKER', 'HOUSE_HIDDEN_MARKER',
                  'HOUSE_OWNER_MARKER', 'notion://hidden', 'house://hidden')
        self.policy(allowed_bots=['alpha', 'beta'], allowed_tiers=['read'],
                    allowed_sources=['gitlab'])
        before = snapshot_tree(self.root)
        report = b.generate_gymtrack_launch_brief('alpha')
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertEqual([item['item_id'] for item in report['items']],
                         ['gitlab-item'])
        self.assertEqual(report['scope']['sources'], ['gitlab'])
        self.assertEqual([source['name'] for source in report['sources']],
                         ['gitlab'])
        self.assert_no_markers(report, hidden)
        explicit = b.generate_gymtrack_launch_brief('alpha', source='gitlab')
        self.assertEqual(explicit['scope']['source'], 'gitlab')
        self.assertEqual([item['item_id'] for item in explicit['items']],
                         ['gitlab-item'])

        for source_name in ('notion', 'ega_house'):
            before = snapshot_tree(self.root)
            with self.assertRaisesRegex(
                    b.BridgeError, 'Policy denies this reference source') as raised:
                b.generate_gymtrack_launch_brief('alpha', source=source_name)
            self.assert_no_markers(str(raised.exception), hidden)
            self.assertEqual(snapshot_tree(self.root), before)

        # Per-bot intersection: global gitlab AND alpha ega_house denies all.
        self.policy(
            allowed_bots=['alpha'], allowed_tiers=['read'],
            allowed_sources=['gitlab'],
            bots={'alpha': {'allowed_sources': ['ega_house']}})
        before = snapshot_tree(self.root)
        for source_name in ('', 'gitlab', 'ega_house'):
            with self.assertRaisesRegex(
                    b.BridgeError, 'Policy denies (?:this )?reference source') as raised:
                b.generate_gymtrack_launch_brief('alpha', source=source_name)
            self.assert_no_markers(str(raised.exception), hidden)
            self.assertEqual(snapshot_tree(self.root), before)

        # Wildcard map scopes each bot and missing map bot denies all.
        self.policy(
            allowed_bots=['alpha', 'beta'], allowed_tiers=['read'],
            allowed_sources={'*': ['gitlab'], 'beta': ['notion']})
        alpha_report = b.generate_gymtrack_launch_brief('alpha')
        self.assertEqual([item['item_id'] for item in alpha_report['items']],
                         ['gitlab-item'])
        self.assert_no_markers(alpha_report, hidden)
        beta_report = b.generate_gymtrack_launch_brief('beta')
        self.assertEqual([item['item_id'] for item in beta_report['items']],
                         ['notion-item'])
        self.assertNotIn('VISIBLE_GITLAB', json.dumps(beta_report))
        beta_empty = b.generate_gymtrack_launch_brief(
            'beta', project='empty-project', source='notion')
        self.assertEqual(beta_empty['status'], 'empty')
        self.assertEqual(beta_empty['items'], [])
        self.assert_no_markers(beta_empty, hidden)
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies this reference source'):
            b.generate_gymtrack_launch_brief('beta', source='gitlab')
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies this reference source'):
            b.generate_gymtrack_launch_brief('beta', source='ega_house')

        # Dedicated key, empty list denial, and alias source argument.
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'],
                    allowed_launch_sources=['ega_house'])
        house_report = b.generate_gymtrack_launch_brief('alpha', source='ega-house')
        self.assertEqual([item['item_id'] for item in house_report['items']],
                         ['house-item'])
        self.assertNotIn('VISIBLE_GITLAB', json.dumps(house_report))
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'],
                    allowed_sources=[])
        before = snapshot_tree(self.root)
        with self.assertRaisesRegex(
                b.BridgeError, 'Policy denies reference source access') as raised:
            b.generate_gymtrack_launch_brief('alpha')
        self.assert_no_markers(str(raised.exception), hidden)
        self.assertEqual(snapshot_tree(self.root), before)


    def test_contradictory_stages_untagged_records_owner_pii_and_boundary_redaction(self):
        self.write_store({'version': 1, 'references': [
            self.merge_record('opened-mr', state='opened'),
            self.merge_record('closed-mr', state='closed'),
            self.merge_record('merged-false', state='merged', merged=False),
            {
                'item_id': 'ci-only-merged', 'project': 'gymtrack',
                'source': 'gitlab', 'kind': 'reference',
                'reference': 'gymtrack/app!ci-merged', 'ci_only': True,
                'stages': {'merged': {'status': 'confirmed'}},
            },
            {
                'item_id': 'no-project-item', 'source': 'gitlab',
                'kind': 'merge_request', 'reference': 'gymtrack/app!missing-project',
                'state': 'merged', 'project': None,
            },
            self.merge_record(
                'email-owner',
                owner={'email': 'alice@example.com', 'login': 'alice-login'},
            ),
            self.merge_record(
                'email-only-owner', owner={'email': 'only@example.com'},
            ),
            self.merge_record(
                'email-string-owner', owner='bob@example.com',
                title='a' * 4090 + ' ghp_' + 'Z' * 36,
            ),
        ]})
        report = b.generate_gymtrack_launch_brief('alpha')
        items = {item['item_id']: item for item in report['items']}
        for item_id in ('opened-mr', 'closed-mr', 'merged-false',
                        'ci-only-merged'):
            self.assertIn(item_id, items)
            self.assertIs(items[item_id]['merged'], False)
            self.assertEqual(items[item_id]['status'], 'unknown')
            self.assertEqual(items[item_id]['stages']['merged'],
                             {'status': 'unknown', 'evidence': []})
        self.assertNotIn('no-project-item', items)
        self.assertEqual(items['email-owner']['owner'], 'alice-login')
        self.assertIsNone(items['email-only-owner']['owner'])
        self.assertIsNone(items['email-string-owner']['owner'])
        blob = json.dumps(report, sort_keys=True)
        self.assertNotIn('alice@example.com', blob)
        self.assertNotIn('only@example.com', blob)
        self.assertNotIn('bob@example.com', blob)
        self.assertNotIn('@example.com', blob)
        other = b.generate_gymtrack_launch_brief('alpha', project='other')
        self.assertNotIn('no-project-item',
                         json.dumps([item['item_id'] for item in other['items']]))
        # Redaction happens before truncation even for long text.
        cleaned = lr._clean('x' * 4090 + ' ghp_' + 'Z' * 36, 5000)
        self.assertNotIn('ghp_', cleaned)
        self.assertIn('[REDACTED]', cleaned)


class LaunchReadinessCatalogTests(LaunchReadinessFixture):
    def test_mcp_catalog_registration_schema_and_read_tier(self):
        tools = {tool.name: tool for tool in asyncio.run(b.mcp.list_tools())}
        self.assertEqual(len(tools), 119)
        self.assertIn('generate_gymtrack_launch_brief', tools)
        self.assertTrue(callable(getattr(b, 'generate_gymtrack_launch_brief')))
        schema = tools['generate_gymtrack_launch_brief'].input_schema
        self.assertEqual(schema['type'], 'object')
        props = schema['properties']
        self.assertEqual(schema['required'], ['bot'])
        self.assertEqual(props['bot']['type'], 'string')
        self.assertEqual(props['project']['type'], 'string')
        self.assertEqual(props['project']['default'], 'gymtrack')
        self.assertEqual(props['source']['type'], 'string')
        self.assertEqual(props['source']['default'], '')

        self.write_store({'version': 1, 'references': [self.merge_record()]})
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        result = b.generate_gymtrack_launch_brief('alpha')
        self.assertIs(result['read_only'], True)
        self.assertIs(result['policy_active'], True)
        self.assertEqual(result['items'][0]['item_id'], 'gymtrack-101')
        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'])
        with self.assertRaisesRegex(b.BridgeError, 'read'):
            b.generate_gymtrack_launch_brief('alpha')


if __name__ == '__main__':
    unittest.main()
