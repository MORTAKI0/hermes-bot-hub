"""HBH-19 approved canary upgrades, verification and rollback using disposable fixtures only."""
import asyncio
from contextlib import contextmanager
import json
import os
from pathlib import Path
import sqlite3
import stat
import unittest
from unittest import mock
import uuid

from test_clone_canary import CloneCanaryTests, snapshot_tree, SOURCE_SECRETS
from test_wave1 import Wave1Tests
import bridge as b
import canary_upgrades as cu
import clone_canary as cc
import delivery_canary as dc
import wave1 as w
import wave3
import wave4
import wave5


HEALTHY_ENV = (
    'API_SERVER_KEY=synthetic-valid-canary-key-0123456789\n'
    'OPENAI_API_KEY=synthetic-openai-key-0123456789\n'
)
HEALTHY_CONFIG = {
    'model': {'provider': 'openai', 'default': 'gpt-synthetic'},
    'other': 7,
}

SECRET_MARKERS = (
    'plan-bearer-secret', 'plan-sk-secret', 'plan-evidence-secret',
    'installed-sha-secret', 'channel-secret',
    'canary-url-secret', 'canary-token-secret', 'canary-mcp-secret',
    'canary-config-token-secret', 'canary-openai-secret', 'canary-env-secret',
    'infer-bearer-secret', 'infer-sk-secret', 'infer-token-secret',
    'infer-raw-secret', 'infer-transcript-secret', 'infer-provider-secret',
    'receipt-dest-secret', 'receipt-error-secret', 'receipt-sk-secret',
    'receipt-token-secret', 'receipt-content-secret',
    'reason-bearer-secret', 'reason-sk-secret', 'reason-token-secret',
    'audit-bot-secret', 'store-symlink-secret',
    'prior-marker-secret',
)


class CanaryUpgradeTests(CloneCanaryTests):
    def setUp(self):
        super().setUp()
        self._plan_seq = 0

    # ------------------------------------------------------------------ fixtures
    def upgrade_policy(self, **kwargs):
        data = dict(
            allowed_bots=['alpha', 'canary-one'],
            allowed_tiers=['read', 'operate', 'admin'],
            allowed_models=['old/*', 'new/*', 'openai/*'],
        )
        data.update(kwargs)
        self.policy(**data)

    def seed_plan(self, candidate_sha='b' * 40, plan_id=None, **overrides):
        if plan_id is None:
            self._plan_seq += 1
            plan_id = f'{self._plan_seq:032x}'
        plan = {
            'plan_id': plan_id,
            'created_at': '2026-01-01T00:00:00Z',
            'status': 'pending_operator_approval',
            'requires_operator_approval': True,
            'auto_upgrade_allowed': False,
            'candidate_pinned': bool(candidate_sha),
            'installed_version': '1.0.0',
            'installed_sha': '1' * 40,
            'installed_channel': 'stable',
            'target_channel': 'stable',
            'candidate_sha': candidate_sha,
            'stable_changes': [],
            'preview_changes': [],
            'evidence': {},
            'backup_steps': ['Operator: back up configuration before upgrading.'],
            'post_upgrade_checks': ['Verify candidate SHA and canary receipt.'],
        }
        plan.update(overrides)
        if not b.BASE.exists():
            b.BASE.mkdir(mode=0o700)
        os.chmod(b.BASE, 0o700)
        directory = b.BASE / 'upgrade_plans'
        directory.mkdir(parents=True, exist_ok=True)
        os.chmod(directory, 0o700)
        path = directory / (plan_id + '.json')
        path.write_text(json.dumps(plan))
        os.chmod(path, 0o600)
        return plan_id

    def seed_canary(self, canary_id='canary-one', *, parked=True, jobs=None,
                    config=None, env=HEALTHY_ENV, existing_marker=None,
                    marker_mode=0o600):
        home = b.PROFILES / canary_id
        if not home.exists():
            home.mkdir()
            (home / 'cron').mkdir()
            (home / 'profile.yaml').write_text(json.dumps({}))
            (home / 'SOUL.md').write_text('Canary soul')
        (home / 'config.yaml').write_text(json.dumps(
            HEALTHY_CONFIG if config is None else config))
        if env is None:
            env = HEALTHY_ENV
        if env:
            (home / '.env').write_text(env)
            os.chmod(home / '.env', 0o600)
        (home / 'cron' / 'jobs.json').write_text(json.dumps(
            {'jobs': list(jobs or [])}))
        os.chmod(home / 'cron' / 'jobs.json', 0o600)
        if parked:
            marker = home / 'gateway.parked'
            marker.write_text('Canary parked\n')
            os.chmod(marker, 0o600)
        if existing_marker is not None:
            path = home / cu.MARKER_NAME
            if isinstance(existing_marker, bytes):
                path.write_bytes(existing_marker)
            else:
                path.write_text(existing_marker)
            os.chmod(path, marker_mode)
        return home

    def setup_rollout(self, *, canary_id='canary-one', env=HEALTHY_ENV,
                      config=None, plan_kwargs=None, policy=True):
        self.seed_source()
        self.seed_canary(canary_id, env=env, config=config)
        plan_id = self.seed_plan(**(plan_kwargs or {}))
        if policy:
            self.upgrade_policy(allowed_bots=['alpha', canary_id])
        return plan_id, canary_id

    def stage(self, plan_id, canary_id='canary-one', **kwargs):
        kwargs.setdefault('approved', True)
        kwargs.setdefault('dry_run', False)
        return b.stage_canary_upgrade(plan_id, 'alpha', canary_id, **kwargs)

    def upgrade_rows(self, canary_id='canary-one'):
        path = b.BASE / cu.STORE_NAME
        if not path.exists():
            return []
        db = sqlite3.connect(str(path))
        db.row_factory = sqlite3.Row
        try:
            return [dict(row) for row in db.execute(
                'SELECT * FROM rollouts WHERE canary_id=? ORDER BY plan_id',
                (canary_id,)).fetchall()]
        finally:
            db.close()

    def marker_path(self, canary_id='canary-one'):
        return b.PROFILES / canary_id / cu.MARKER_NAME

    def marker_file(self, canary_id='canary-one'):
        path = self.marker_path(canary_id)
        return json.loads(path.read_text())

    def seed_delivery_receipt(self, canary_id='canary-one', receipt_canary_id=None,
                              *, status='delivered', reconciled=1, error='',
                              destination='discord:receipt-destination',
                              content='Synthetic canary content',
                              execution_status='completed'):
        receipt_canary = receipt_canary_id or canary_id
        if not b.BASE.exists():
            b.BASE.mkdir(mode=0o700)
        os.chmod(b.BASE, 0o700)
        path = b.BASE / dc.STORE_NAME
        attempt_id = 'attempt-' + uuid.uuid4().hex
        receipt_id = 'receipt-' + uuid.uuid4().hex
        stamp = '2026-01-01T00:00:00Z'
        with sqlite3.connect(str(path)) as db:
            db.executescript(dc.SCHEMA)
            db.execute(
                'INSERT OR REPLACE INTO canary_executions '
                '(canary_id, bot, request_id, destination, content, execution_status, '
                'created_at, updated_at, payload_digest) VALUES (?,?,?,?,?,?,?,?,?)',
                (receipt_canary, canary_id, '', destination, content,
                 execution_status, stamp, stamp, '0' * 64))
            db.execute(
                'INSERT OR REPLACE INTO canary_delivery_attempts '
                '(attempt_id, canary_id, bot, kind, status, error, created_at, '
                'finished_at) VALUES (?,?,?,?,?,?,?,?)',
                (attempt_id, receipt_canary, canary_id, 'initial', status,
                 error, stamp, stamp))
            db.execute(
                'INSERT OR REPLACE INTO canary_delivery_receipts '
                '(receipt_id, canary_id, attempt_id, bot, destination, status, error, '
                'reconciled, created_at, finished_at) VALUES (?,?,?,?,?,?,?,?,?,?)',
                (receipt_id, receipt_canary, attempt_id, canary_id, destination,
                 status, error, int(bool(reconciled)), stamp, stamp))
            db.commit()
        os.chmod(path, 0o600)
        return dict(receipt_id=receipt_id, attempt_id=attempt_id,
                    canary_id=receipt_canary)

    def inference_result(self, **overrides):
        result = dict(
            ready=True,
            provider='openai',
            model='gpt-synthetic',
            latency_ms=12.5,
            observed_at='2026-01-01T00:00:00Z',
            api_credential_state='configured',
            provider_authenticated=True,
            error='',
        )
        result.update(overrides)
        return result

    def inference_patch(self, result=None, **kwargs):
        payload = self.inference_result() if result is None else result
        return mock.patch.object(
            wave5, 'test_bot_inference', new_callable=mock.AsyncMock,
            return_value=payload, **kwargs)

    @contextmanager
    def no_live(self):
        patches = (
            mock.patch.object(b, '_api', side_effect=AssertionError('live API call')),
            mock.patch.object(b.httpx, 'AsyncClient',
                              side_effect=AssertionError('network client')),
            mock.patch.object(b.subprocess, 'run',
                              side_effect=AssertionError('subprocess')),
            mock.patch.object(b.subprocess, 'Popen',
                              side_effect=AssertionError('subprocess')),
            mock.patch.object(os, 'system', side_effect=AssertionError('shell')),
            mock.patch.object(wave3, '_deliver_saved_output',
                              new_callable=mock.AsyncMock,
                              side_effect=AssertionError('delivery send')),
            mock.patch.object(dc, 'send_delivery_canary',
                              side_effect=AssertionError('delivery send')),
            mock.patch.object(dc, 'retry_delivery_canary',
                              side_effect=AssertionError('delivery retry')),
        )
        with mock.patch.object(b, '_run_hermes',
                               side_effect=AssertionError('hermes boundary')):
            for patch in patches:
                patch.start()
            try:
                yield
            finally:
                for patch in reversed(patches):
                    patch.stop()

    def assert_no_markers(self, value, markers=SECRET_MARKERS):
        text = value if isinstance(value, str) else json.dumps(value, sort_keys=True, default=str)
        for marker in markers:
            self.assertNotIn(marker, text)

    def assert_mode(self, path, mode=0o600):
        self.assertEqual(stat.S_IMODE(Path(path).lstat().st_mode), mode)

    # ------------------------------------------------------------------ stage preview/apply
    def test_stage_preview_default_writes_nothing_and_contract(self):
        plan_id, canary_id = self.setup_rollout()
        before_root = snapshot_tree(self.root)
        before_source = snapshot_tree(self.home)
        before_canary = snapshot_tree(b.PROFILES / canary_id)
        self.assertFalse((b.BASE / cu.STORE_NAME).exists())
        self.assertFalse(self.marker_path().exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        with self.no_live(), \
                mock.patch.object(wave5, 'test_bot_inference',
                                  side_effect=AssertionError('inference called')) as probe:
            result = b.stage_canary_upgrade(plan_id, 'alpha', canary_id)
        probe.assert_not_called()
        self.native_mock.assert_not_called()
        self.assertIs(result['applied'], False)
        self.assertIs(result['would_apply'], True)
        self.assertIs(result['dry_run'], True)
        self.assertIs(result['approved'], False)
        self.assertIs(result['approval_required'], True)
        self.assertEqual(result['validation'], 'valid')
        self.assertIs(result['valid'], True)
        self.assertEqual(result['bot'], 'alpha')
        self.assertEqual(result['source_bot'], 'alpha')
        self.assertEqual(result['canary_id'], canary_id)
        self.assertEqual(result['plan_id'], plan_id)
        self.assertEqual(result['rollout_id'], f'alpha:{canary_id}:{plan_id}')
        self.assertIs(result['candidate_pinned'], True)
        self.assertEqual(result['candidate_sha'], 'b' * 40)
        self.assertEqual(result['plan']['plan_id'], plan_id)
        self.assertEqual(result['plan_summary'], result['plan'])
        self.assertEqual(result['plan']['candidate_sha'], 'b' * 40)
        self.assertEqual(result['plan']['installed_sha'], '1' * 40)
        self.assertEqual(result['plan']['target_channel'], 'stable')
        self.assertTrue(result['plan']['requires_operator_approval'])
        self.assertIs(result['plan']['auto_upgrade_allowed'], False)
        self.assertIs(result['canary_isolation']['parked'], True)
        self.assertEqual(result['canary_isolation']['enabled_jobs'], 0)
        self.assertIs(result['canary_isolation']['isolated'], True)
        self.assertEqual(result['canary_isolation']['manifest_status'], 'not_present')
        self.assertEqual(result['canary_isolation_summary'], result['canary_isolation'])
        change = result['proposed_change']
        self.assertEqual(change['candidate_sha'], 'b' * 40)
        self.assertEqual(change['marker_filename'], cu.MARKER_NAME)
        self.assertIs(change['previous_marker_absent'], True)
        self.assertEqual(change['previous_marker_digest'], '')
        self.assertEqual(change['canary_baseline_revision'], w.profile_revision(b.PROFILES / canary_id))
        rollback_plan = result['rollback_plan']
        self.assertIs(rollback_plan['available'], True)
        self.assertEqual(rollback_plan['backup_kind'], 'marker_baseline_only')
        self.assertIs(rollback_plan['production_backup_required'], True)
        self.assertIs(rollback_plan['secrets_copied'], False)
        self.assertIs(result['production_restart_required'], False)
        self.assertIs(result['production_restart_performed'], False)
        self.assertIs(result['broad_rollout_allowed'], False)
        self.assertIs(result['fleet_rollout_performed'], False)
        self.assertIs(result['automatic_rollout_supported'], False)
        self.assertIs(result['auto_upgrade_allowed'], False)
        self.assertIs(result['policy_active'], True)
        self.assertEqual(result['source_revision'], w.profile_revision(self.home))
        self.assertEqual(result['canary_revision'], w.profile_revision(b.PROFILES / canary_id))
        self.assertTrue(any('source_bot_verified' in note for note in result['warnings']))
        self.assertGreaterEqual(len(result['limitations']), 3)
        self.assertNotIn('audit', result)
        self.assert_no_markers(result)
        self.assertEqual(snapshot_tree(self.root), before_root)
        self.assertEqual(snapshot_tree(self.home), before_source)
        self.assertEqual(snapshot_tree(b.PROFILES / canary_id), before_canary)
        self.assertEqual(self.audit_rows(), [])
        self.assertFalse((b.PROFILES / canary_id / '.bridge.lock').exists())

        # Preview remains a no-write preview even when approved=True is supplied.
        with self.no_live():
            approved_preview = b.stage_canary_upgrade(
                plan_id, 'alpha', canary_id, approved=True, dry_run=True)
        self.assertIs(approved_preview['applied'], False)
        self.assertIs(approved_preview['would_apply'], True)
        self.assertIs(approved_preview['approved'], True)
        self.assertEqual(snapshot_tree(self.root), before_root)

    def test_stage_apply_requires_explicit_approval_without_writes(self):
        plan_id, canary_id = self.setup_rollout()
        before_root = snapshot_tree(self.root)
        before_source = snapshot_tree(self.home)
        before_canary = snapshot_tree(b.PROFILES / canary_id)
        with self.no_live():
            result = b.stage_canary_upgrade(
                plan_id, 'alpha', canary_id, approved=False, dry_run=False)
        self.assertEqual(result['code'], 'approval_required')
        self.assertEqual(result['error'], 'Explicit operator approval is required to stage a canary upgrade')
        self.assertIs(result['applied'], False)
        self.assertIs(result['would_apply'], False)
        self.assertIs(result['dry_run'], False)
        self.assertIs(result['approved'], False)
        self.assertIs(result['approval_required'], True)
        self.assertIs(result['broad_rollout_allowed'], False)
        self.assertIs(result['production_restart_required'], False)
        self.assertIs(result['production_restart_performed'], False)
        self.assertIs(result['fleet_rollout_performed'], False)
        self.assertEqual(self.audit_rows(), [])
        self.assertFalse((b.BASE / cu.STORE_NAME).exists())
        self.assertFalse(self.marker_path().exists())
        self.assertEqual(snapshot_tree(self.root), before_root)
        self.assertEqual(snapshot_tree(self.home), before_source)
        self.assertEqual(snapshot_tree(b.PROFILES / canary_id), before_canary)
        self.native_mock.assert_not_called()

    def test_stage_apply_creates_marker_private_store_and_redacted_audit(self):
        plan_id, canary_id = self.setup_rollout()
        canary_home = b.PROFILES / canary_id
        source_revision = w.profile_revision(self.home)
        source_tree = snapshot_tree(self.home)
        canary_config_before = (canary_home / 'config.yaml').read_bytes()
        canary_jobs_before = (canary_home / 'cron' / 'jobs.json').read_bytes()
        with self.no_live():
            result = self.stage(plan_id)
        self.native_mock.assert_not_called()
        self.assertIs(result['applied'], True)
        self.assertIs(result['dry_run'], False)
        self.assertIs(result['approved'], True)
        self.assertIs(result['approval_required'], True)
        self.assertIs(result['would_apply'], True)
        self.assertEqual(result['state'], 'staged')
        self.assertIsNone(result['healthy'])
        self.assertEqual(result['revision'], 1)
        self.assertEqual(result['previous_revision'], '')
        self.assertEqual(result['before_revision'], '')
        self.assertEqual(result['rollout_id'], f'alpha:{canary_id}:{plan_id}')
        self.assertIs(result['source_unchanged'], True)
        self.assertIs(result['source_revision_unchanged'], True)
        self.assertEqual(result['source_revision'], source_revision)
        self.assertIs(result['rollback_available'], True)
        self.assertIs(result['broad_rollout_allowed'], False)
        self.assertIs(result['production_restart_required'], False)
        self.assertIs(result['production_restart_performed'], False)
        self.assertIs(result['fleet_rollout_performed'], False)
        self.assertIs(result['automatic_rollout_supported'], False)
        self.assertEqual(result['audit']['action'], 'stage_canary_upgrade')
        self.assertEqual(result['audit']['tier'], 'admin')
        self.assertEqual(result['audit']['outcome'], 'success')
        self.assertEqual(result['audit']['revision'], 1)
        self.assertEqual(result['audit']['before_hash'], '')
        self.assertEqual(result['audit']['after_hash'], 1)
        self.assertEqual(result['marker']['filename'], cu.MARKER_NAME)
        self.assertEqual(result['marker']['state'], 'staged')
        self.assertEqual(result['marker']['plan_id'], plan_id)
        self.assertEqual(result['marker']['candidate_sha'], 'b' * 40)
        self.assertEqual(result['marker_digest'], result['canary_marker_digest'])
        self.assertEqual(result['marker']['digest'], result['marker_digest'])
        self.assertEqual(result['rollout']['state'], 'staged')
        self.assertIs(result['rollout']['broad_rollout_allowed'], False)
        self.assertEqual(result['rollout']['broad_rollout_block_reason'], 'verification_required')
        self.assertIs(result['rollout']['production_restart_performed'], False)
        self.assertIs(result['rollout']['fleet_rollout_performed'], False)
        self.assertIs(result['rollout']['automatic_rollout_supported'], False)
        self.assert_no_markers(result)

        marker_path = self.marker_path()
        self.assertTrue(marker_path.is_file())
        self.assertEqual(stat.S_IMODE(marker_path.lstat().st_mode), 0o600)
        marker = json.loads(marker_path.read_text())
        self.assertEqual(marker['schema'], 'canary_upgrade_marker_v1')
        self.assertEqual(marker['plan_id'], plan_id)
        self.assertEqual(marker['candidate_sha'], 'b' * 40)
        self.assertEqual(marker['installed_sha'], '1' * 40)
        self.assertEqual(marker['target_channel'], 'stable')
        self.assertEqual(marker['state'], 'staged')
        self.assertEqual(marker['rollout_revision'], 1)
        self.assert_no_markers(marker_path.read_text())

        base_mode = stat.S_IMODE(b.BASE.lstat().st_mode)
        self.assertEqual(base_mode & 0o022, 0)
        store = b.BASE / cu.STORE_NAME
        self.assertTrue(store.is_file())
        self.assertEqual(stat.S_IMODE(store.lstat().st_mode), 0o600)
        rows = self.upgrade_rows(canary_id)
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row['bot'], 'alpha')
        self.assertEqual(row['canary_id'], canary_id)
        self.assertEqual(row['plan_id'], plan_id)
        self.assertEqual(row['candidate_sha'], 'b' * 40)
        self.assertEqual(row['state'], 'staged')
        self.assertEqual(row['revision'], 1)
        self.assertEqual(row['prior_marker_digest'], '')
        self.assertIsNone(row['prior_marker_json'])
        self.assertEqual(row['marker_digest'], result['marker_digest'])
        self.assertEqual(row['blocked_reasons_json'], '[]')
        self.assertIsNone(row['healthy'])

        audit_path = b.BASE / 'audit.jsonl'
        self.assertTrue(audit_path.is_file())
        self.assertEqual(stat.S_IMODE(audit_path.lstat().st_mode), 0o600)
        audit = self.audit_rows()
        self.assertEqual(len(audit), 1)
        receipt = audit[0]
        self.assertEqual(receipt['action'], 'stage_canary_upgrade')
        self.assertEqual(receipt['tier'], 'admin')
        self.assertEqual(receipt['bot'], 'alpha')
        self.assertEqual(receipt['outcome'], 'success')
        self.assertEqual(receipt['revision'], 1)
        self.assertEqual(receipt['before_hash'], '')
        self.assertEqual(receipt['after_hash'], 1)
        self.assertEqual(receipt['error'], '')
        self.assert_no_markers(audit_path.read_text())
        self.assert_no_markers(store.read_bytes().decode('utf-8', 'replace'))
        self.assertEqual(snapshot_tree(self.home), source_tree)
        self.assertEqual(w.profile_revision(self.home), source_revision)
        self.assertEqual((canary_home / 'config.yaml').read_bytes(), canary_config_before)
        self.assertEqual((canary_home / 'cron' / 'jobs.json').read_bytes(), canary_jobs_before)
        self.assertIn('synthetic-openai-key', (canary_home / '.env').read_text())

    def test_stage_idempotent_conflict_and_expected_revision(self):
        plan_id, canary_id = self.setup_rollout()
        first = self.stage(plan_id)
        self.assertIs(first['applied'], True)
        after_stage = snapshot_tree(self.root)
        audit_after_stage = len(self.audit_rows())
        marker_before = self.marker_path().read_bytes()

        with self.no_live():
            repeat = self.stage(plan_id)
        self.assertIs(repeat['already_staged'], True)
        self.assertIs(repeat['unchanged'], True)
        self.assertIs(repeat['applied'], False)
        self.assertIs(repeat['would_apply'], False)
        self.assertEqual(repeat['state'], 'staged')
        self.assertEqual(repeat['revision'], 1)
        self.assertEqual(repeat['previous_revision'], 1)
        self.assertEqual(repeat['before_revision'], 1)
        self.assertEqual(repeat['rollout']['state'], 'staged')
        self.assertEqual(repeat['rollout']['revision'], 1)
        self.assertIs(repeat['broad_rollout_allowed'], False)
        self.assertEqual(repeat['candidate_sha'], 'b' * 40)
        self.assertEqual(repeat['warnings'], [])
        self.assertEqual(snapshot_tree(self.root), after_stage)
        self.assertEqual(len(self.audit_rows()), audit_after_stage)
        self.assertEqual(self.marker_path().read_bytes(), marker_before)

        # Matching expected_revision keeps idempotency; stale revision conflicts without writes.
        repeat_expected = self.stage(plan_id, expected_revision='1')
        self.assertIs(repeat_expected['already_staged'], True)
        self.assertIs(repeat_expected['applied'], False)
        self.assertEqual(snapshot_tree(self.root), after_stage)
        stale = self.stage(plan_id, expected_revision='99')
        self.assertIs(stale['revision_conflict'], True)
        self.assertIs(stale['applied'], False)
        self.assertIs(stale['would_apply'], False)
        self.assertEqual(stale['revision'], 1)
        self.assertIs(stale['candidate_pinned'], True)
        self.assertIs(stale['broad_rollout_allowed'], False)
        self.assertEqual(stale['plan_id'], plan_id)
        self.assertEqual(snapshot_tree(self.root), after_stage)
        self.assertEqual(len(self.audit_rows()), audit_after_stage)

        # Another active plan conflicts on the same canary.
        other_plan = self.seed_plan(candidate_sha='c' * 40)
        before_other = snapshot_tree(self.root)
        conflict = self.stage(other_plan)
        self.assertEqual(conflict['code'], 'rollout_conflict')
        self.assertIs(conflict['applied'], False)
        self.assertIs(conflict['would_apply'], False)
        self.assertEqual(conflict['active_plan_id'], plan_id)
        self.assertIs(conflict['broad_rollout_allowed'], False)
        self.assertEqual(snapshot_tree(self.root), before_other)
        self.assertEqual(len(self.audit_rows()), audit_after_stage)

        # Reusing the same plan_id with a different candidate conflicts.
        self.seed_plan(plan_id=plan_id, candidate_sha='d' * 40)
        before_changed_plan = snapshot_tree(self.root)
        changed = self.stage(plan_id)
        self.assertEqual(changed['code'], 'rollout_conflict')
        self.assertIs(changed['applied'], False)
        self.assertEqual(changed['active_plan_id'], plan_id)
        self.assertEqual(snapshot_tree(self.root), before_changed_plan)
        self.assertEqual(self.marker_path().read_bytes(), marker_before)

        # Fresh canary with a non-empty expected revision conflicts before any write.
        self.seed_canary('canary-two')
        self.upgrade_policy(allowed_bots=['alpha', canary_id, 'canary-two'])
        fresh_plan = self.seed_plan(candidate_sha='e' * 40)
        before_fresh = snapshot_tree(self.root)
        fresh_stale = b.stage_canary_upgrade(
            fresh_plan, 'alpha', 'canary-two', approved=True,
            expected_revision='1', dry_run=False)
        self.assertIs(fresh_stale['revision_conflict'], True)
        self.assertIs(fresh_stale['applied'], False)
        self.assertEqual(fresh_stale['revision'], '')
        self.assertEqual(snapshot_tree(self.root), before_fresh)
        self.assertFalse((b.PROFILES / 'canary-two' / cu.MARKER_NAME).exists())

    def test_stage_rejects_unpinned_missing_and_invalid_plans(self):
        plan_id, canary_id = self.setup_rollout()
        before = snapshot_tree(self.root)
        for candidate in ('', None, 'abc', '--exec=bad', 'z' * 12, 123, ['b' * 40]):
            with self.subTest(candidate=candidate):
                unpinned_id = self.seed_plan(candidate_sha=candidate)
                before_unpinned = snapshot_tree(self.root)
                result = b.stage_canary_upgrade(unpinned_id, 'alpha', canary_id)
                self.assertEqual(result['code'], 'candidate_unpinned')
                self.assertIs(result['applied'], False)
                self.assertIs(result['would_apply'], False)
                self.assertEqual(result['validation'], 'invalid')
                self.assertIs(result['valid'], False)
                self.assertIs(result['approval_required'], True)
                self.assertIs(result['candidate_pinned'], False)
                self.assertIs(result['broad_rollout_allowed'], False)
                self.assertIs(result['production_restart_required'], False)
                self.assertEqual(result['error'], 'Upgrade plan does not pin a valid candidate SHA; replan before staging')
                self.assertEqual(snapshot_tree(self.root), before_unpinned)
                self.assertFalse((b.BASE / cu.STORE_NAME).exists())
                self.assertFalse(self.marker_path().exists())
                self.assertEqual(self.audit_rows(), [])

        # Invalid plan shape/auto-upgrade or storage paths reject without state writes.
        for label, mutate in (
                ('auto_upgrade', {'auto_upgrade_allowed': True}),
                ('non_dict', None)):
            with self.subTest(label=label):
                if label == 'non_dict':
                    bad_id = 'f' * 32
                    directory = b.BASE / 'upgrade_plans'
                    path = directory / (bad_id + '.json')
                    path.write_text(json.dumps(['not', 'a', 'plan']))
                    os.chmod(path, 0o600)
                else:
                    bad_id = self.seed_plan(**mutate)
                audit_before = len(self.audit_rows())
                with self.assertRaisesRegex(b.BridgeError, 'Upgrade plan is invalid'):
                    b.stage_canary_upgrade(bad_id, 'alpha', canary_id)
                self.assertFalse((b.BASE / cu.STORE_NAME).exists())
                self.assertFalse(self.marker_path().exists())
                self.assertEqual(len(self.audit_rows()), audit_before + 1)
                row = self.audit_rows()[-1]
                self.assertEqual(row['action'], 'stage_canary_upgrade')
                self.assertEqual(row['tier'], 'admin')
                self.assertEqual(row['outcome'], 'error')
                self.assert_no_markers(row)

        missing_id = '9' * 32
        audit_before = len(self.audit_rows())
        with self.assertRaisesRegex(b.BridgeError, 'Upgrade plan unavailable'):
            b.stage_canary_upgrade(missing_id, 'alpha', canary_id)
        self.assertFalse((b.BASE / cu.STORE_NAME).exists())
        self.assertFalse(self.marker_path().exists())
        self.assertEqual(len(self.audit_rows()), audit_before + 1)
        self.assertEqual(self.audit_rows()[-1]['outcome'], 'error')

        malformed_id = '8' * 32
        path = b.BASE / 'upgrade_plans' / (malformed_id + '.json')
        path.write_text('{not-json')
        os.chmod(path, 0o600)
        audit_before = len(self.audit_rows())
        with self.assertRaisesRegex(b.BridgeError, 'Upgrade plan unavailable'):
            b.stage_canary_upgrade(malformed_id, 'alpha', canary_id)
        self.assertFalse(self.marker_path().exists())
        self.assertEqual(len(self.audit_rows()), audit_before + 1)

        audit_before = len(self.audit_rows())
        for invalid_plan_id in ('../escape', '', 'A' * 32, 'a' * 31, None, 123):
            with self.subTest(plan_id=invalid_plan_id):
                with self.assertRaisesRegex(b.BridgeError, 'Invalid plan_id'):
                    b.stage_canary_upgrade(invalid_plan_id, 'alpha', canary_id)
                audit_before += 1
                self.assertEqual(len(self.audit_rows()), audit_before)
        self.assertFalse((b.BASE / cu.STORE_NAME).exists())
        self.assertFalse(self.marker_path().exists())
        self.assertEqual(self.upgrade_rows(canary_id), [])

    def test_stage_rejects_bad_canary_identity_and_missing_profiles(self):
        plan_id, canary_id = self.setup_rollout()
        self.seed_canary('canary-two')
        self.upgrade_policy(allowed_bots=['alpha', canary_id, 'canary-two'])
        self.assertFalse((b.BASE / cu.STORE_NAME).exists())

        for bad_canary in ('alpha', ' ALPHA '):
            with self.subTest(canary=bad_canary):
                with self.assertRaisesRegex(b.BridgeError, 'Canary profile must differ from source bot'):
                    b.stage_canary_upgrade(plan_id, 'alpha', bad_canary)
        for reserved in ('default', 'hermes', 'test', 'tmp', 'root', 'sudo',
                         '', '../escape', 'a' * 65, ' beta ', 123):
            with self.subTest(canary=reserved):
                with self.assertRaises(b.BridgeError):
                    b.stage_canary_upgrade(plan_id, 'alpha', reserved)
        self.assertFalse((b.BASE / cu.STORE_NAME).exists())
        self.assertFalse(self.marker_path().exists())

        # Missing source and missing canary both fail closed without creating files.
        self.upgrade_policy(allowed_bots=['alpha', canary_id, 'canary-two', 'missing-source'])
        audit_before = len(self.audit_rows())
        with self.assertRaisesRegex(b.BridgeError, 'Hermes profile not found: missing-source'):
            b.stage_canary_upgrade(plan_id, 'missing-source', canary_id)
        self.upgrade_policy(allowed_bots=['alpha', canary_id, 'canary-two', 'missing-canary'])
        with self.assertRaisesRegex(b.BridgeError, 'Canary profile not found or not trusted'):
            b.stage_canary_upgrade(plan_id, 'alpha', 'missing-canary')
        self.assertFalse((b.BASE / cu.STORE_NAME).exists())
        self.assertFalse(self.marker_path().exists())
        self.assertFalse((b.PROFILES / 'missing-canary').exists())
        self.assertEqual(len(self.audit_rows()), audit_before + 2)
        for row in self.audit_rows():
            self.assertEqual(row['outcome'], 'error')
            self.assert_no_markers(row)

    def test_stage_rejects_unparked_enabled_jobs_served_and_bad_marker(self):
        plan_id, canary_id = self.setup_rollout()
        canary_home = b.PROFILES / canary_id
        parked = canary_home / 'gateway.parked'
        self.assertFalse((b.BASE / cu.STORE_NAME).exists())

        def assert_rejected(message, source_tree=None, canary_tree=None,
                            marker_absent=True):
            before_base = snapshot_tree(b.BASE)
            with self.assertRaisesRegex(b.BridgeError, message):
                b.stage_canary_upgrade(plan_id, 'alpha', canary_id)
            self.assertFalse((b.BASE / cu.STORE_NAME).exists())
            if marker_absent:
                self.assertFalse(self.marker_path().exists())
            self.assertEqual(
                {k: v for k, v in snapshot_tree(b.BASE).items()
                 if k not in ('audit.jsonl',)},
                {k: v for k, v in before_base.items()
                 if k not in ('audit.jsonl',)})
            if source_tree is not None:
                self.assertEqual(snapshot_tree(self.home), source_tree)
            if canary_tree is not None:
                self.assertEqual(snapshot_tree(canary_home), canary_tree)

        # Missing, wrong mode, non-regular parked marker.
        source_tree = snapshot_tree(self.home)
        parked.unlink()
        canary_tree = snapshot_tree(canary_home)
        assert_rejected('Canary profile must be parked and isolated', source_tree, canary_tree)
        parked.write_text('parked\n')
        os.chmod(parked, 0o644)
        canary_tree = snapshot_tree(canary_home)
        assert_rejected('Canary profile must be parked and isolated', source_tree, canary_tree)
        parked.unlink()
        parked.symlink_to(self.root / 'other-parked')
        (self.root / 'other-parked').write_text('parked\n')
        canary_tree = snapshot_tree(canary_home)
        assert_rejected('Canary profile must be parked and isolated', source_tree, canary_tree)
        parked.unlink()
        parked.write_text('Canary parked\n')
        os.chmod(parked, 0o600)

        # Enabled job blocks isolation.
        jobs_path = canary_home / 'cron' / 'jobs.json'
        jobs_path.write_text(json.dumps({'jobs': [{
            'id': 'enabled-job', 'name': 'Enabled', 'schedule': '0 1 * * *',
            'prompt': 'synthetic', 'deliver': 'local', 'enabled': True,
            'paused': False}]}))
        os.chmod(jobs_path, 0o600)
        canary_tree = snapshot_tree(canary_home)
        assert_rejected('Canary profile has enabled jobs', source_tree, canary_tree)
        jobs_path.write_text(json.dumps({'jobs': []}))
        os.chmod(jobs_path, 0o600)

        # Actively served canary blocks isolation.
        self.state(served_profiles=['alpha', canary_id])
        assert_rejected('Canary profile is actively served', source_tree)
        self.state(served_profiles=['alpha'])

        # Existing marker bad permissions, symlink, invalid JSON, non-dict, oversized.
        marker = self.marker_path()
        marker.write_text('{"state":"prior"}')
        os.chmod(marker, 0o644)
        canary_tree = snapshot_tree(canary_home)
        assert_rejected('Refusing canary upgrade marker: untrusted file', source_tree, canary_tree,
                        marker_absent=False)
        marker.unlink()
        marker.symlink_to(self.root / 'other-marker')
        (self.root / 'other-marker').write_text('{"state":"prior"}')
        canary_tree = snapshot_tree(canary_home)
        assert_rejected('Refusing canary upgrade marker: untrusted file', source_tree, canary_tree,
                        marker_absent=False)
        marker.unlink()
        marker.write_text('{broken')
        os.chmod(marker, 0o600)
        canary_tree = snapshot_tree(canary_home)
        assert_rejected('Existing canary upgrade marker is invalid', source_tree, canary_tree,
                        marker_absent=False)
        marker.write_text('[]')
        os.chmod(marker, 0o600)
        canary_tree = snapshot_tree(canary_home)
        assert_rejected('Existing canary upgrade marker is invalid', source_tree, canary_tree,
                        marker_absent=False)
        marker.write_text('{"padding":"' + ('x' * 70000) + '"}')
        os.chmod(marker, 0o600)
        canary_tree = snapshot_tree(canary_home)
        assert_rejected('Existing canary upgrade marker is invalid', source_tree, canary_tree,
                        marker_absent=False)
        for row in self.audit_rows():
            self.assertEqual(row['action'], 'stage_canary_upgrade')
            self.assertEqual(row['outcome'], 'error')
            self.assert_no_markers(row)

    def test_stage_rejects_untrusted_or_mismatched_clone_manifest(self):
        # Build a real clone + manifest fixture using the HBH-15 clone path.
        self.seed_source()
        self.seed_canary('canary-two')
        cloned = self.apply_clone('canary-one')
        self.assertIs(cloned['applied'], True)
        before_clone = snapshot_tree(b.PROFILES / 'canary-one')
        self.assertFalse((b.BASE / cu.STORE_NAME).exists())

        plan_id = self.seed_plan(candidate_sha='b' * 40)
        self.upgrade_policy(allowed_bots=['alpha', 'beta', 'canary-one', 'canary-two'])

        # Manifest source mismatch (source beta vs cloned from alpha).
        with self.assertRaisesRegex(
                b.BridgeError, 'Canary clone manifest does not match the source bot'):
            b.stage_canary_upgrade(plan_id, 'beta', 'canary-one')
        self.assertFalse((b.BASE / cu.STORE_NAME).exists())
        self.assertFalse(self.marker_path('canary-one').exists())

        # Manifest changed after clone.
        (b.PROFILES / 'canary-one' / 'SOUL.md').write_text('Tampered after clone')
        with self.assertRaisesRegex(b.BridgeError, 'Canary profile changed after clone'):
            b.stage_canary_upgrade(plan_id, 'alpha', 'canary-one')
        self.assertFalse((b.BASE / cu.STORE_NAME).exists())
        self.assertFalse(self.marker_path('canary-one').exists())
        self.assertNotEqual(snapshot_tree(b.PROFILES / 'canary-one'), before_clone)

        # Verified clone manifest allows staging after restoring the clone content.
        (b.PROFILES / 'canary-one' / 'SOUL.md').write_text('Source soul')
        with self.no_live():
            applied = self.stage(plan_id, 'canary-one')
        self.assertIs(applied['applied'], True)
        self.assertIs(applied['canary_isolation']['source_bot_verified'], True)
        self.assertEqual(applied['canary_isolation']['manifest_status'], 'ok')

        # Untrusted clone store fails closed before writes.
        clone_store = b.BASE / cc.STORE_NAME
        clone_store.unlink()
        clone_store.symlink_to(self.root / 'clone-target')
        (self.root / 'clone-target').write_text('secret clone target')
        self.seed_canary('canary-three')
        self.upgrade_policy(allowed_bots=['alpha', 'canary-one', 'canary-two', 'canary-three'])
        plan_two = self.seed_plan(candidate_sha='d' * 40)
        with self.assertRaisesRegex(b.BridgeError, 'Canary clone manifest is unavailable'):
            b.stage_canary_upgrade(plan_two, 'alpha', 'canary-three')
        self.assertFalse(self.marker_path('canary-three').exists())
        self.assertEqual(self.upgrade_rows('canary-three'), [])

    def test_stage_policy_tiers_source_canary_scope_and_invalid_policy(self):
        plan_id, canary_id = self.setup_rollout()
        self.assertFalse((b.BASE / cu.STORE_NAME).exists())

        # Admin tier is required on the source bot.
        self.upgrade_policy(allowed_bots=['alpha', canary_id],
                            allowed_tiers=['read', 'operate'])
        before_source = snapshot_tree(self.home)
        before_canary = snapshot_tree(b.PROFILES / canary_id)
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: admin') as raised:
            b.stage_canary_upgrade(plan_id, 'alpha', canary_id, approved=True, dry_run=False)
        self.assertNotIn('secret', str(raised.exception))
        self.assertEqual(snapshot_tree(self.home), before_source)
        self.assertEqual(snapshot_tree(b.PROFILES / canary_id), before_canary)
        self.assertFalse((b.BASE / cu.STORE_NAME).exists())
        self.assertFalse(self.marker_path().exists())
        rows = self.audit_rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['action'], 'stage_canary_upgrade')
        self.assertEqual(rows[0]['tier'], 'admin')
        self.assertEqual(rows[0]['outcome'], 'error')
        self.assert_no_markers(rows[0])

        # Canary read scope is checked; existing and missing profiles produce same non-disclosure error.
        self.upgrade_policy(allowed_bots=['alpha'], allowed_tiers=['read', 'operate', 'admin'])
        errors = []
        for target in (canary_id, 'missing-canary'):
            with self.subTest(target=target):
                with self.assertRaises(b.BridgeError) as denied:
                    b.stage_canary_upgrade(plan_id, 'alpha', target)
                errors.append(str(denied.exception))
                self.assertNotIn(target, str(denied.exception))
        self.assertEqual(set(errors), {'Policy denies access to this bot'})
        self.assertFalse((b.BASE / cu.STORE_NAME).exists())
        self.assertFalse(self.marker_path().exists())
        self.assert_no_markers(self.audit_rows())

        # Invalid policy fails closed and performs no canary/store write.
        (b.BASE / 'policy.json').write_text('{}')
        os.chmod(b.BASE / 'policy.json', 0o600)
        before_invalid = snapshot_tree(self.root)
        with self.assertRaisesRegex(b.BridgeError, 'Invalid policy file; access denied'):
            cu.stage_canary_upgrade(plan_id, 'alpha', canary_id)
        self.assertEqual(snapshot_tree(self.root), before_invalid)
        self.assertFalse((b.BASE / cu.STORE_NAME).exists())
        self.assertFalse(self.marker_path().exists())
        with self.assertRaisesRegex(b.BridgeError, 'Invalid policy file; access denied'):
            b.get_canary_upgrade_status('alpha', canary_id)
        self.assertEqual(snapshot_tree(self.root), before_invalid)
        self.assertFalse(self.marker_path().exists())

    def test_stage_invalid_inputs_and_source_changed_race(self):
        plan_id, canary_id = self.setup_rollout()
        before = snapshot_tree(self.root)
        for dry_run in (1, 0, 'true', 'false', None, []):
            with self.subTest(dry_run=dry_run):
                with self.assertRaisesRegex(b.BridgeError, 'dry_run must be a boolean'):
                    cu.stage_canary_upgrade(
                        plan_id, 'alpha', canary_id, approved=True, dry_run=dry_run)
        for approved in (1, 0, 'true', 'false', None, []):
            with self.subTest(approved=approved):
                with self.assertRaisesRegex(b.BridgeError, 'approved must be a boolean'):
                    cu.stage_canary_upgrade(
                        plan_id, 'alpha', canary_id, approved=approved, dry_run=False)
        for expected in (123, None, [], 'x' * 257, 'line\nbreak', '\t', '\x00', chr(0xD800)):
            with self.subTest(expected=expected):
                with self.assertRaisesRegex(
                        b.BridgeError, 'expected_revision must be a string of at most 256 characters'):
                    cu.stage_canary_upgrade(
                        plan_id, 'alpha', canary_id, approved=True,
                        expected_revision=expected, dry_run=False)
        for message, kwargs in (
                ('Bot name must be a string', dict(bot=123, canary_id=canary_id)),
                ('dry_run', dict(bot='alpha', canary_id=canary_id, dry_run='yes'))):
            with self.subTest(message=message):
                with self.assertRaisesRegex(b.BridgeError, message):
                    cu.stage_canary_upgrade(plan_id, **kwargs)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertFalse((b.BASE / cu.STORE_NAME).exists())
        self.assertFalse(self.marker_path().exists())

        # Concurrent source revision change is detected before any write.
        before_source = snapshot_tree(self.home)
        with mock.patch.object(cu, '_source_revision', side_effect=['rev-a', 'rev-b']):
            changed = cu.stage_canary_upgrade(
                plan_id, 'alpha', canary_id, approved=True, dry_run=False)
        self.assertEqual(changed['code'], 'source_changed')
        self.assertIs(changed['applied'], False)
        self.assertIs(changed['would_apply'], False)
        self.assertIs(changed['source_unchanged'], False)
        self.assertIs(changed['broad_rollout_allowed'], False)
        self.assertIs(changed['production_restart_required'], False)
        self.assertFalse((b.BASE / cu.STORE_NAME).exists())
        self.assertFalse(self.marker_path().exists())
        self.assertEqual(self.audit_rows(), [])
        self.assertEqual(snapshot_tree(self.home), before_source)

    # ------------------------------------------------------------------ verify
    def test_verify_preview_no_writes_no_inference_and_static_precheck(self):
        plan_id, canary_id = self.setup_rollout()
        staged = self.stage(plan_id)
        self.assertIs(staged['applied'], True)
        receipt = self.seed_delivery_receipt(canary_id)
        before_root = snapshot_tree(self.root)
        before_source = snapshot_tree(self.home)
        before_canary = snapshot_tree(b.PROFILES / canary_id)
        before_marker = self.marker_path().read_bytes()
        before_audit = len(self.audit_rows())
        before_rows = self.upgrade_rows(canary_id)
        with self.no_live(), \
                mock.patch.object(wave5, 'test_bot_inference',
                                  side_effect=AssertionError('inference called')) as probe:
            result = b.verify_canary_upgrade(plan_id, 'alpha', canary_id)
        probe.assert_not_called()
        self.native_mock.assert_not_called()
        self.assertIs(result['dry_run'], True)
        self.assertIs(result['applied'], False)
        self.assertIs(result['valid'], True)
        self.assertEqual(result['validation'], 'valid')
        self.assertEqual(result['state'], 'staged')
        self.assertIsNone(result['healthy'])
        self.assertEqual(result['revision'], 1)
        self.assertEqual(result['previous_revision'], 1)
        self.assertEqual(result['rollout_id'], f'alpha:{canary_id}:{plan_id}')
        self.assertIs(result['canary_still_isolated'], True)
        self.assertIs(result['source_unchanged'], True)
        self.assertEqual(result['source_revision'], w.profile_revision(self.home))
        self.assertIs(result['would_run_inference'], True)
        self.assertIs(result['broad_rollout_allowed'], False)
        self.assertIs(result['production_restart_required'], False)
        self.assertIs(result['production_restart_performed'], False)
        self.assertIs(result['fleet_rollout_performed'], False)
        self.assertIs(result['automatic_rollout_supported'], False)
        self.assertIs(result['auto_upgrade_allowed'], False)
        precheck = result['precheck']
        self.assertEqual(precheck['api_credential_state'], 'configured')
        self.assertIs(precheck['provider_authenticated'], True)
        self.assertEqual(precheck['configured_provider'], 'openai')
        self.assertEqual(precheck['configured_model'],
                         {'provider': 'openai', 'model': 'gpt-synthetic'})
        self.assertIs(precheck['static_inference_ready'], True)
        self.assertEqual(result['latest_receipt']['receipt_id'], receipt['receipt_id'])
        self.assertEqual(result['receipt'], result['latest_receipt'])
        self.assertEqual(result['latest_receipt']['status'], 'delivered')
        self.assertIs(result['latest_receipt']['verified'], True)
        self.assertEqual(result['receipt_error'], '')
        self.assertEqual(result['receipt_error_message'], '')
        self.assertEqual(result['rollout']['state'], 'staged')
        self.assertIs(result['rollout']['broad_rollout_allowed'], False)
        self.assertNotIn('audit', result)
        self.assertEqual(snapshot_tree(self.root), before_root)
        self.assertEqual(snapshot_tree(self.home), before_source)
        self.assertEqual(snapshot_tree(b.PROFILES / canary_id), before_canary)
        self.assertEqual(self.marker_path().read_bytes(), before_marker)
        self.assertEqual(len(self.audit_rows()), before_audit)
        self.assertEqual(self.upgrade_rows(canary_id), before_rows)

        # Preview with no receipt stays read-only and reports missing receipt evidence.
        (b.BASE / dc.STORE_NAME).unlink()
        before_missing = snapshot_tree(self.root)
        with self.no_live():
            preview_missing = b.verify_canary_upgrade(plan_id, 'alpha', canary_id)
        self.assertIs(preview_missing['applied'], False)
        self.assertIsNone(preview_missing['latest_receipt'])
        self.assertEqual(preview_missing['receipt_error'], 'missing_receipt')
        self.assertEqual(preview_missing['broad_rollout_allowed'], False)
        self.assertEqual(snapshot_tree(self.root), before_missing)
        self.assertEqual(len(self.audit_rows()), before_audit)

    def test_verify_apply_healthy_canary_allows_broad_rollout_and_audits(self):
        plan_id, canary_id = self.setup_rollout()
        self.stage(plan_id)
        receipt = self.seed_delivery_receipt(canary_id)
        source_revision = w.profile_revision(self.home)
        source_tree = snapshot_tree(self.home)
        marker_before = self.marker_path().read_bytes()
        canary_config_before = (b.PROFILES / canary_id / 'config.yaml').read_bytes()
        canary_jobs_before = (b.PROFILES / canary_id / 'cron' / 'jobs.json').read_bytes()
        with self.no_live(), self.inference_patch() as probe:
            result = b.verify_canary_upgrade(plan_id, 'alpha', canary_id, dry_run=False)
        probe.assert_awaited_once_with(
            canary_id, prompt='Reply with OK.', max_tokens=16,
            timeout_seconds=20)
        self.native_mock.assert_not_called()
        self.assertEqual(result['state'], 'verified_healthy')
        self.assertIs(result['healthy'], True)
        self.assertIs(result['applied'], True)
        self.assertIs(result['dry_run'], False)
        self.assertIs(result['valid'], True)
        self.assertEqual(result['revision'], 2)
        self.assertEqual(result['previous_revision'], 1)
        self.assertEqual(result['before_revision'], 1)
        self.assertIs(result['broad_rollout_allowed'], True)
        self.assertEqual(result['broad_rollout_block_reason'], '')
        self.assertEqual(result['blocked_reasons'], [])
        self.assertEqual(result['blocked_reason_codes'], [])
        self.assertIs(result['canary_still_isolated'], True)
        self.assertIs(result['source_unchanged'], True)
        self.assertEqual(result['source_revision'], source_revision)
        self.assertIs(result['production_restart_required'], False)
        self.assertIs(result['production_restart_performed'], False)
        self.assertIs(result['fleet_rollout_performed'], False)
        self.assertIs(result['automatic_rollout_supported'], False)
        self.assertIs(result['auto_upgrade_allowed'], False)
        self.assertIs(result['automatic_rollback_performed'], False)
        self.assertEqual(result['audit']['action'], 'verify_canary_upgrade')
        self.assertEqual(result['audit']['tier'], 'operate')
        self.assertEqual(result['audit']['outcome'], 'success')
        self.assertEqual(result['audit']['revision'], 2)
        self.assertEqual(result['audit']['before_hash'], 1)
        self.assertEqual(result['audit']['after_hash'], 2)
        verification = result['verification']
        self.assertEqual(verification['inference'], result['inference'])
        self.assertEqual(verification['receipt'], result['receipt'])
        inference = result['inference']
        self.assertTrue(inference['executed'])
        self.assertIs(inference['ready'], True)
        self.assertEqual(inference['code'], '')
        self.assertEqual(inference['provider'], 'openai')
        self.assertEqual(inference['model'], 'gpt-synthetic')
        self.assertEqual(inference['latency_ms'], 12.5)
        self.assertIs(inference['provider_authenticated'], True)
        receipt_summary = result['receipt']
        self.assertEqual(receipt_summary['source'], 'delivery_canary')
        self.assertEqual(receipt_summary['canary_id'], canary_id)
        self.assertEqual(receipt_summary['receipt_id'], receipt['receipt_id'])
        self.assertEqual(receipt_summary['status'], 'delivered')
        self.assertEqual(receipt_summary['execution_status'], 'completed')
        self.assertIs(receipt_summary['execution_success'], True)
        self.assertIs(receipt_summary['delivered'], True)
        self.assertIs(receipt_summary['reconciled'], True)
        self.assertIs(receipt_summary['delivery_verified'], True)
        self.assertIs(receipt_summary['verified'], True)
        self.assertEqual(receipt_summary['reconciled_receipt_count'], 1)
        self.assertEqual(receipt_summary['receipt_count'], 1)
        rollout = result['rollout']
        self.assertEqual(rollout['state'], 'verified_healthy')
        self.assertIs(rollout['healthy'], True)
        self.assertIs(rollout['broad_rollout_allowed'], True)
        self.assertEqual(rollout['broad_rollout_block_reason'], '')
        self.assertEqual(rollout['revision'], 2)
        self.assertIs(rollout['production_restart_performed'], False)
        self.assertIs(rollout['fleet_rollout_performed'], False)
        self.assertIs(rollout['automatic_rollout_supported'], False)
        self.assertEqual(rollout['inference'], inference)
        self.assertEqual(rollout['receipt'], receipt_summary)
        rows = self.upgrade_rows(canary_id)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['state'], 'verified_healthy')
        self.assertEqual(rows[0]['revision'], 2)
        self.assertEqual(rows[0]['healthy'], 1)
        self.assertTrue(rows[0]['verified_at'])
        self.assertEqual(json.loads(rows[0]['inference_json']), inference)
        self.assertEqual(json.loads(rows[0]['receipt_json']), receipt_summary)
        self.assertEqual(json.loads(rows[0]['blocked_reasons_json']), [])
        audit = self.audit_rows()
        self.assertEqual(len(audit), 2)
        self.assertEqual(audit[-1]['action'], 'verify_canary_upgrade')
        self.assertEqual(audit[-1]['tier'], 'operate')
        self.assertEqual(audit[-1]['outcome'], 'success')
        self.assertEqual(audit[-1]['revision'], 2)
        self.assertEqual(audit[-1]['before_hash'], 1)
        self.assertEqual(audit[-1]['after_hash'], 2)
        self.assertEqual(audit[-1]['error'], '')
        self.assert_no_markers(result)
        self.assert_no_markers(audit[-1])
        self.assertEqual(self.marker_path().read_bytes(), marker_before)
        self.assertEqual(snapshot_tree(self.home), source_tree)
        self.assertEqual(w.profile_revision(self.home), source_revision)
        self.assertEqual((b.PROFILES / canary_id / 'config.yaml').read_bytes(), canary_config_before)
        self.assertEqual((b.PROFILES / canary_id / 'cron' / 'jobs.json').read_bytes(), canary_jobs_before)

    def test_verify_apply_unhealthy_inference_blocks_broad_rollout(self):
        plan_id, canary_id = self.setup_rollout()
        self.stage(plan_id)
        self.seed_delivery_receipt(canary_id)
        source_tree = snapshot_tree(self.home)
        cases = (
            ('provider_not_authenticated', 'Provider rejected credentials'),
            ('api_key_missing', 'API key missing'),
            ('inference_failed', 'Inference failed'),
        )
        for index, (code, message) in enumerate(cases):
            with self.subTest(code=code):
                target = canary_id if index == 0 else f'canary-{code.replace("_", "-")}'
                if target != canary_id:
                    self.seed_canary(target)
                    self.upgrade_policy(allowed_bots=['alpha', canary_id, target])
                    # Use a fresh plan per canary to keep isolated active rollouts.
                    fresh_plan = self.seed_plan(candidate_sha='c' * 40)
                    staged = self.stage(fresh_plan, target)
                    self.assertIs(staged['applied'], True)
                    self.seed_delivery_receipt(target)
                    active_plan = fresh_plan
                else:
                    active_plan = plan_id
                unhealthy = self.inference_result(
                    ready=False, code=code,
                    error=f'Bearer infer-bearer-secret {message}')
                marker_before = self.marker_path(target).read_bytes()
                with self.no_live(), self.inference_patch(unhealthy) as probe:
                    result = b.verify_canary_upgrade(
                        active_plan, 'alpha', target, dry_run=False)
                probe.assert_awaited_once()
                self.assertEqual(result['state'], 'blocked_unhealthy')
                self.assertIs(result['healthy'], False)
                self.assertIs(result['applied'], True)
                self.assertIs(result['broad_rollout_allowed'], False)
                self.assertEqual(result['broad_rollout_block_reason'], code)
                self.assertEqual(result['blocked_reason_codes'], [code])
                self.assertEqual(result['blocked_reasons'][0]['code'], code)
                self.assertIn('infer-bearer-secret', json.dumps(
                    unhealthy, default=str))  # fixture marker only
                self.assertNotIn('infer-bearer-secret', json.dumps(result))
                self.assertNotIn('infer-bearer-secret', json.dumps(self.audit_rows()))
                self.assertEqual(result['rollout']['state'], 'blocked_unhealthy')
                self.assertIs(result['rollout']['healthy'], False)
                self.assertIs(result['rollout']['broad_rollout_allowed'], False)
                self.assertEqual(result['rollout']['broad_rollout_block_reason'], code)
                self.assertIs(result['production_restart_performed'], False)
                self.assertIs(result['fleet_rollout_performed'], False)
                self.assertIs(result['automatic_rollback_performed'], False)
                self.assertIs(result['inference']['ready'], False)
                self.assertEqual(result['inference']['code'], code)
                self.assertIn('[REDACTED]', result['inference']['error'])
                self.assertIs(result['receipt']['verified'], True)
                audit = self.audit_rows()[-1]
                self.assertEqual(audit['action'], 'verify_canary_upgrade')
                self.assertEqual(audit['outcome'], code)
                self.assertEqual(audit['error'], code)
                self.assert_no_markers(audit)
                row = self.upgrade_rows(target)[0]
                self.assertEqual(row['state'], 'blocked_unhealthy')
                self.assertEqual(row['healthy'], 0)
                self.assertNotIn('infer-bearer-secret',
                                 row['inference_json'] + result['rollout']['inference']['error'])
                self.assertEqual(self.marker_path(target).read_bytes(), marker_before)
        self.assertEqual(snapshot_tree(self.home), source_tree)

    def test_verify_static_readiness_failure_blocks_even_if_inference_ready(self):
        plan_id, canary_id = self.setup_rollout()
        self.stage(plan_id)
        self.seed_delivery_receipt(canary_id)
        # Remove provider credential while keeping the API key configured.
        (b.PROFILES / canary_id / '.env').write_text(
            'API_SERVER_KEY=synthetic-valid-canary-key-0123456789\n')
        os.chmod(b.PROFILES / canary_id / '.env', 0o600)
        with self.no_live(), self.inference_patch() as probe:
            result = b.verify_canary_upgrade(plan_id, 'alpha', canary_id, dry_run=False)
        probe.assert_awaited_once()
        self.assertEqual(result['state'], 'blocked_unhealthy')
        self.assertIs(result['healthy'], False)
        self.assertIs(result['broad_rollout_allowed'], False)
        self.assertEqual(result['blocked_reason_codes'], ['static_readiness_unhealthy'])
        self.assertEqual(result['broad_rollout_block_reason'], 'static_readiness_unhealthy')
        self.assertEqual(result['precheck']['api_credential_state'], 'configured')
        self.assertIs(result['precheck']['provider_authenticated'], False)
        self.assertIs(result['precheck']['static_inference_ready'], False)
        self.assertIs(result['inference']['ready'], True)
        self.assertEqual(self.audit_rows()[-1]['outcome'], 'static_readiness_unhealthy')

        # Missing API key also fails static precheck even with mocked ready inference.
        target = 'canary-two'
        self.seed_canary(target, env='')
        self.upgrade_policy(allowed_bots=['alpha', canary_id, target])
        plan_two = self.seed_plan(candidate_sha='e' * 40)
        self.stage(plan_two, target)
        self.seed_delivery_receipt(target)
        with self.no_live(), self.inference_patch():
            missing_key = b.verify_canary_upgrade(plan_two, 'alpha', target, dry_run=False)
        self.assertIs(missing_key['healthy'], False)
        self.assertEqual(missing_key['precheck']['api_credential_state'], 'missing')
        self.assertEqual(missing_key['blocked_reason_codes'], ['static_readiness_unhealthy'])
        self.assertEqual(missing_key['state'], 'blocked_unhealthy')

    def test_verify_missing_failed_pending_unreconciled_and_missing_receipt_id_block(self):
        plan_id, canary_id = self.setup_rollout()
        self.stage(plan_id)
        marker_before = self.marker_path().read_bytes()

        # No receipt at all -> blocked_missing_receipt.
        with self.no_live(), self.inference_patch():
            missing = b.verify_canary_upgrade(plan_id, 'alpha', canary_id, dry_run=False)
        self.assertEqual(missing['state'], 'blocked_missing_receipt')
        self.assertIs(missing['healthy'], False)
        self.assertIs(missing['broad_rollout_allowed'], False)
        self.assertEqual(missing['blocked_reason_codes'], ['missing_receipt'])
        self.assertEqual(missing['broad_rollout_block_reason'], 'missing_receipt')
        self.assertIsNone(missing['receipt'])
        self.assertEqual(missing['rollout']['broad_rollout_block_reason'], 'missing_receipt')
        self.assertEqual(self.audit_rows()[-1]['outcome'], 'missing_receipt')

        for index, (status, reconciled, execution_status, expected_code, expected_state) in enumerate((
                ('failed', 0, 'failed', 'receipt_failed', 'blocked_unhealthy'),
                ('pending', 0, 'running', 'receipt_pending', 'blocked_unhealthy'),
                ('delivered', 0, 'completed', 'receipt_unverified', 'blocked_unhealthy'))):
            with self.subTest(status=status, reconciled=reconciled):
                target = canary_id if index == 0 else f'canary-receipt-{index}'
                if target != canary_id:
                    self.seed_canary(target)
                    self.upgrade_policy(allowed_bots=['alpha', canary_id, target])
                    plan = self.seed_plan(candidate_sha='f' * 40)
                    self.stage(plan, target)
                else:
                    plan = plan_id
                self.seed_delivery_receipt(
                    target, status=status, reconciled=reconciled,
                    execution_status=execution_status,
                    error='Bearer receipt-error-secret')
                with self.no_live(), self.inference_patch():
                    result = b.verify_canary_upgrade(plan, 'alpha', target, dry_run=False)
                self.assertEqual(result['state'], expected_state)
                self.assertIs(result['healthy'], False)
                self.assertIs(result['broad_rollout_allowed'], False)
                self.assertEqual(result['blocked_reason_codes'], [expected_code])
                self.assertEqual(result['broad_rollout_block_reason'], expected_code)
                self.assertEqual(result['receipt']['status'], status)
                self.assertIs(result['receipt']['verified'], False)
                self.assertEqual(self.audit_rows()[-1]['outcome'], expected_code)
                self.assert_no_markers(result)
                self.assertNotIn('receipt-error-secret', json.dumps(self.audit_rows()))

        # Explicit receipt_canary_id that does not exist.
        target = 'canary-missing-receipt-id'
        self.seed_canary(target)
        self.upgrade_policy(allowed_bots=['alpha', canary_id, target])
        plan = self.seed_plan(candidate_sha='a' * 40)
        self.stage(plan, target)
        self.seed_delivery_receipt(target)
        with self.no_live(), self.inference_patch():
            not_found = b.verify_canary_upgrade(
                plan, 'alpha', target, receipt_canary_id='missing-receipt',
                dry_run=False)
        self.assertEqual(not_found['state'], 'blocked_missing_receipt')
        self.assertEqual(not_found['blocked_reason_codes'], ['receipt_canary_not_found'])
        self.assertIs(not_found['broad_rollout_allowed'], False)
        self.assertEqual(not_found['receipt']['status'], 'not_found')
        self.assertEqual(self.audit_rows()[-1]['outcome'], 'receipt_canary_not_found')
        self.assertEqual(self.marker_path(canary_id).read_bytes(), marker_before)

    def test_verify_job_delivery_receipt_healthy_and_unhealthy(self):
        plan_id, canary_id = self.setup_rollout()
        self.stage(plan_id)
        healthy_jobs = {
            'bot': canary_id,
            'jobs': [{
                'id': 'canary-job',
                'last_run_at': '2026-01-02T00:00:00Z',
                'last_successful_execution_at': '2026-01-02T00:00:00Z',
                'execution_status': 'completed',
                'delivery_status': 'delivered',
            }],
            'observed_at': '2026-01-02T00:00:00Z',
        }
        with self.no_live(), self.inference_patch(), \
                mock.patch.object(w, 'list_bot_jobs', return_value=healthy_jobs) as jobs:
            result = b.verify_canary_upgrade(plan_id, 'alpha', canary_id, dry_run=False)
        jobs.assert_called_with(canary_id)
        self.assertGreaterEqual(jobs.call_count, 1)
        self.assertEqual(result['state'], 'verified_healthy')
        self.assertIs(result['healthy'], True)
        self.assertIs(result['broad_rollout_allowed'], True)
        receipt = result['receipt']
        self.assertEqual(receipt['source'], 'job_delivery')
        self.assertEqual(receipt['job_id'], 'canary-job')
        self.assertEqual(receipt['canary_id'], canary_id)
        self.assertEqual(receipt['execution_status'], 'completed')
        self.assertEqual(receipt['delivery_status'] if 'delivery_status' in receipt else receipt['status'],
                         'delivered')
        self.assertIs(receipt['execution_success'], True)
        self.assertIs(receipt['delivered'], True)
        self.assertIs(receipt['completed'], True)
        self.assertIs(receipt['delivery_verified'], True)
        self.assertIs(receipt['verified'], True)

        # Failed job delivery blocks progression.
        target = 'canary-two'
        self.seed_canary(target)
        self.upgrade_policy(allowed_bots=['alpha', canary_id, target])
        plan_two = self.seed_plan(candidate_sha='d' * 40)
        self.stage(plan_two, target)
        failed_jobs = {
            'bot': target,
            'jobs': [{
                'id': 'canary-job',
                'last_run_at': '2026-01-02T00:00:00Z',
                'execution_status': 'failed',
                'delivery_status': 'failed',
            }],
            'observed_at': '2026-01-02T00:00:00Z',
        }
        with self.no_live(), self.inference_patch(), \
                mock.patch.object(w, 'list_bot_jobs', return_value=failed_jobs):
            blocked = b.verify_canary_upgrade(plan_two, 'alpha', target, dry_run=False)
        self.assertEqual(blocked['state'], 'blocked_unhealthy')
        self.assertIs(blocked['healthy'], False)
        self.assertIs(blocked['broad_rollout_allowed'], False)
        self.assertEqual(blocked['blocked_reason_codes'], ['receipt_failed'])
        self.assertEqual(blocked['receipt']['source'], 'job_delivery')
        self.assertIs(blocked['receipt']['verified'], False)

    def test_verify_canary_becomes_unparked_or_enabled_job_blocks(self):
        plan_id, canary_id = self.setup_rollout()
        self.stage(plan_id)
        self.seed_delivery_receipt(canary_id)
        marker_before = self.marker_path().read_bytes()
        source_tree = snapshot_tree(self.home)
        parked = b.PROFILES / canary_id / 'gateway.parked'

        # Unparked canary becomes unhealthy without running inference or allowing rollout.
        parked.unlink()
        with self.no_live(), \
                mock.patch.object(wave5, 'test_bot_inference',
                                  side_effect=AssertionError('inference called')) as probe:
            unparked = b.verify_canary_upgrade(plan_id, 'alpha', canary_id, dry_run=False)
        probe.assert_not_called()
        self.assertEqual(unparked['state'], 'blocked_unhealthy')
        self.assertIs(unparked['healthy'], False)
        self.assertIs(unparked['applied'], True)
        self.assertIs(unparked['broad_rollout_allowed'], False)
        self.assertEqual(unparked['blocked_reason_codes'], ['canary_not_parked'])
        self.assertIs(unparked['canary_still_isolated'], False)
        self.assertIs(unparked['inference']['executed'], False)
        self.assertEqual(unparked['inference']['code'], 'not_run_canary_not_isolated')
        self.assertEqual(self.marker_path().read_bytes(), marker_before)
        self.assertEqual(self.audit_rows()[-1]['outcome'], 'canary_not_parked')

        # Restore parking; enabled job blocks even with healthy inference and receipt.
        parked.write_text('Canary parked\n')
        os.chmod(parked, 0o600)
        jobs_path = b.PROFILES / canary_id / 'cron' / 'jobs.json'
        jobs_path.write_text(json.dumps({'jobs': [{
            'id': 'turned-on', 'name': 'On', 'schedule': '0 1 * * *',
            'prompt': 'synthetic', 'deliver': 'local', 'enabled': True,
            'paused': False}]}))
        os.chmod(jobs_path, 0o600)
        with self.no_live(), self.inference_patch() as probe:
            enabled = b.verify_canary_upgrade(plan_id, 'alpha', canary_id, dry_run=False)
        probe.assert_not_called()
        self.assertEqual(enabled['state'], 'blocked_unhealthy')
        self.assertIs(enabled['healthy'], False)
        self.assertIs(enabled['broad_rollout_allowed'], False)
        self.assertEqual(enabled['blocked_reason_codes'], ['canary_enabled_jobs'])
        self.assertEqual(self.audit_rows()[-1]['outcome'], 'canary_enabled_jobs')
        self.assertEqual(snapshot_tree(self.home), source_tree)

    def test_verify_marker_mismatch_missing_rolled_back_and_policy_denials(self):
        plan_id, canary_id = self.setup_rollout()
        # Missing rollout: no marker and no store writes.
        before_missing = snapshot_tree(self.root)
        with self.no_live():
            missing = b.verify_canary_upgrade(plan_id, 'alpha', canary_id, dry_run=False)
        self.assertEqual(missing['code'], 'rollout_not_found')
        self.assertIs(missing['applied'], False)
        self.assertIs(missing['healthy'], False)
        self.assertIs(missing['broad_rollout_allowed'], False)
        self.assertNotIn('rollout', missing)
        self.assertEqual(snapshot_tree(self.root), before_missing)
        self.assertEqual(self.audit_rows(), [])

        self.stage(plan_id)
        self.seed_delivery_receipt(canary_id)
        row_before = self.upgrade_rows(canary_id)

        # Marker mismatch (valid but altered) fails closed before inference/writes/audit.
        marker = self.marker_path()
        original_marker = marker.read_bytes()
        altered = json.loads(original_marker)
        altered['state'] = 'tampered'
        marker.write_text(json.dumps(altered))
        os.chmod(marker, 0o600)
        before_mismatch = snapshot_tree(self.root)
        with self.no_live(), \
                mock.patch.object(wave5, 'test_bot_inference',
                                  side_effect=AssertionError('inference called')) as probe:
            mismatch = b.verify_canary_upgrade(plan_id, 'alpha', canary_id, dry_run=False)
        probe.assert_not_called()
        self.assertEqual(mismatch['code'], 'marker_mismatch')
        self.assertIs(mismatch['applied'], False)
        self.assertIs(mismatch['healthy'], False)
        self.assertIs(mismatch['broad_rollout_allowed'], False)
        self.assertEqual(snapshot_tree(self.root), before_mismatch)
        self.assertEqual(self.upgrade_rows(canary_id), row_before)
        self.assertEqual(len(self.audit_rows()), 1)

        # Untrusted marker permissions also fail closed with marker_mismatch.
        os.chmod(marker, 0o644)
        before_perm = snapshot_tree(self.root)
        with self.no_live():
            perm = b.verify_canary_upgrade(plan_id, 'alpha', canary_id, dry_run=False)
        self.assertEqual(perm['code'], 'marker_mismatch')
        self.assertIs(perm['applied'], False)
        self.assertIs(perm['broad_rollout_allowed'], False)
        self.assertEqual(snapshot_tree(self.root), before_perm)
        self.assertEqual(self.upgrade_rows(canary_id), row_before)

        # Restore marker, roll back, then verify reports rolled_back without writes/audit.
        marker.write_bytes(original_marker)
        os.chmod(marker, 0o600)
        with self.no_live():
            rolled = b.rollback_canary_upgrade(
                'alpha', canary_id, plan_id, reason='test rollback', dry_run=False)
        self.assertIs(rolled['applied'], True)
        before_rolled_verify = snapshot_tree(self.root)
        audit_before = len(self.audit_rows())
        with self.no_live(), \
                mock.patch.object(wave5, 'test_bot_inference',
                                  side_effect=AssertionError('inference called')):
            after_rollback = b.verify_canary_upgrade(
                plan_id, 'alpha', canary_id, dry_run=False)
        self.assertEqual(after_rollback['code'], 'rollout_rolled_back')
        self.assertIs(after_rollback['applied'], False)
        self.assertIs(after_rollback['healthy'], False)
        self.assertIs(after_rollback['broad_rollout_allowed'], False)
        self.assertEqual(snapshot_tree(self.root), before_rolled_verify)
        self.assertEqual(len(self.audit_rows()), audit_before)

        # Policy: operate required; read-only policy denies verify and rollback clearly.
        self.upgrade_policy(allowed_bots=['alpha', canary_id], allowed_tiers=['read'])
        for call in (
                lambda: b.verify_canary_upgrade(plan_id, 'alpha', canary_id),
                lambda: b.rollback_canary_upgrade('alpha', canary_id, plan_id)):
            with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: operate') as denied:
                call()
            self.assertNotIn('secret', str(denied.exception))
        self.assert_no_markers(self.audit_rows())

        # Source operate allowed but canary read scope denied; no oracle on existence.
        self.upgrade_policy(allowed_bots=['alpha'], allowed_tiers=['read', 'operate', 'admin'])
        errors = []
        for target in (canary_id, 'missing-canary'):
            with self.subTest(target=target):
                with self.assertRaises(b.BridgeError) as denied:
                    cu.verify_canary_upgrade(plan_id, 'alpha', target)
                errors.append(str(denied.exception))
        self.assertEqual(set(errors), {'Policy denies access to this bot'})

        # Invalid receipt_canary_id / dry_run validation on core path without writes.
        self.upgrade_policy(allowed_bots=['alpha', canary_id], allowed_tiers=['read', 'operate', 'admin'])
        before_invalid = snapshot_tree(self.root)
        for receipt_id in ('../escape', 'a' * 256, 'bad id', 123, []):
            with self.subTest(receipt_id=receipt_id):
                with self.assertRaisesRegex(b.BridgeError, 'Invalid receipt_canary_id'):
                    cu.verify_canary_upgrade(
                        plan_id, 'alpha', canary_id, receipt_canary_id=receipt_id)
        for dry_run in (1, 0, 'true', None, []):
            with self.subTest(dry_run=dry_run):
                with self.assertRaisesRegex(b.BridgeError, 'dry_run must be a boolean'):
                    cu.verify_canary_upgrade(
                        plan_id, 'alpha', canary_id, dry_run=dry_run)
        self.assertEqual(snapshot_tree(self.root), before_invalid)

        # Source changed concurrently during verify apply returns source_changed without writes.
        self.seed_canary('canary-two')
        self.upgrade_policy(allowed_bots=['alpha', canary_id, 'canary-two'])
        plan_two = self.seed_plan(candidate_sha='c' * 40)
        self.stage(plan_two, 'canary-two')
        self.seed_delivery_receipt('canary-two')
        before_race = snapshot_tree(self.root)
        with self.no_live(), self.inference_patch(), \
                mock.patch.object(cu, '_source_revision', side_effect=['rev-a', 'rev-b']):
            raced = b.verify_canary_upgrade(
                plan_two, 'alpha', 'canary-two', dry_run=False)
        self.assertEqual(raced['code'], 'source_changed')
        self.assertIs(raced['applied'], False)
        self.assertIs(raced['healthy'], False)
        self.assertIs(raced['source_unchanged'], False)
        self.assertIs(raced['broad_rollout_allowed'], False)
        self.assertEqual(snapshot_tree(self.root), before_race)

    # ------------------------------------------------------------------ rollback
    def test_rollback_preview_and_apply_restores_absent_baseline_after_verify(self):
        plan_id, canary_id = self.setup_rollout()
        self.stage(plan_id)
        self.seed_delivery_receipt(canary_id)
        with self.no_live(), self.inference_patch():
            verified = b.verify_canary_upgrade(
                plan_id, 'alpha', canary_id, dry_run=False)
        self.assertIs(verified['healthy'], True)
        canary_home = b.PROFILES / canary_id
        source_revision = w.profile_revision(self.home)
        source_tree = snapshot_tree(self.home)
        marker_before = self.marker_path().read_bytes()
        before_rows = self.upgrade_rows(canary_id)
        before_preview = snapshot_tree(self.root)
        audit_before = len(self.audit_rows())

        with self.no_live():
            preview = b.rollback_canary_upgrade('alpha', canary_id, plan_id)
        self.assertIs(preview['dry_run'], True)
        self.assertIs(preview['applied'], False)
        self.assertIs(preview['would_apply'], True)
        self.assertEqual(preview['state'], 'verified_healthy')
        self.assertIs(preview['healthy'], True)
        self.assertIs(preview['broad_rollout_allowed'], True)
        self.assertEqual(preview['before_state'], 'verified_healthy')
        self.assertEqual(preview['revision'], 2)
        self.assertEqual(preview['previous_revision'], 2)
        self.assertEqual(preview['rollout_id'], f'alpha:{canary_id}:{plan_id}')
        self.assertIs(preview['canary_marker_present'], True)
        self.assertEqual(preview['canary_marker_digest'], preview['marker']['digest'])
        self.assertEqual(preview['marker']['state'], 'staged')
        self.assertIs(preview['marker']['trusted'], True)
        self.assertIs(preview['canary_isolated'], True)
        plan_summary = preview['rollback_plan']
        self.assertIs(plan_summary['baseline_available'], True)
        self.assertIs(plan_summary['prior_marker_absent'], True)
        self.assertEqual(plan_summary['prior_marker_digest'], '')
        self.assertEqual(plan_summary['backup_kind'], 'marker_baseline_only')
        self.assertIs(plan_summary['secrets_copied'], False)
        self.assertIs(plan_summary['production_backup_required'], True)
        self.assertGreaterEqual(len(plan_summary['actions']), 4)
        self.assertIs(preview['production_restart_required'], False)
        self.assertIs(preview['production_restart_performed'], False)
        self.assertIs(preview['fleet_rollout_performed'], False)
        self.assertIs(preview['automatic_rollout_supported'], False)
        self.assertNotIn('audit', preview)
        self.assertEqual(snapshot_tree(self.root), before_preview)
        self.assertEqual(self.marker_path().read_bytes(), marker_before)
        self.assertEqual(self.upgrade_rows(canary_id), before_rows)
        self.assertEqual(len(self.audit_rows()), audit_before)

        with self.no_live():
            applied = b.rollback_canary_upgrade(
                'alpha', canary_id, plan_id, reason='synthetic rollback', dry_run=False)
        self.native_mock.assert_not_called()
        self.assertIs(applied['applied'], True)
        self.assertIs(applied['dry_run'], False)
        self.assertEqual(applied['state'], 'rolled_back')
        self.assertIs(applied['healthy'], False)
        self.assertIs(applied['broad_rollout_allowed'], False)
        self.assertEqual(applied['broad_rollout_block_reason'], 'rolled_back')
        self.assertEqual(applied['revision'], 3)
        self.assertEqual(applied['previous_revision'], 2)
        self.assertEqual(applied['before_revision'], 2)
        self.assertEqual(applied['before_state'], 'verified_healthy')
        self.assertEqual(applied['validation'], 'valid')
        self.assertIs(applied['valid'], True)
        self.assertEqual(applied['rollout']['state'], 'rolled_back')
        self.assertIs(applied['rollout']['healthy'], False)
        self.assertIs(applied['rollout']['broad_rollout_allowed'], False)
        self.assertEqual(applied['rollout']['broad_rollout_block_reason'], 'rolled_back')
        self.assertIs(applied['rollout']['rollback_available'], False)
        self.assertTrue(applied['rollout']['rolled_back_at'])
        self.assertEqual(applied['rollout']['rollback_reason'], 'synthetic rollback')
        rollback = applied['rollback']
        self.assertIs(rollback['marker_restored'], False)
        self.assertIs(rollback['prior_absent_marker_removed'], True)
        self.assertEqual(rollback['prior_marker_digest'], '')
        self.assertIs(rollback['marker_present_after'], False)
        self.assertEqual(rollback['marker_digest_after'], '')
        self.assertIs(rollback['secrets_copied'], False)
        marker_after = applied['marker_after']
        self.assertEqual(marker_after['filename'], cu.MARKER_NAME)
        self.assertIs(marker_after['present'], False)
        self.assertIs(marker_after['trusted'], True)
        self.assertEqual(marker_after['state'], 'absent')
        self.assertEqual(marker_after['digest'], '')
        self.assertIs(applied['canary_isolated'], True)
        self.assertIs(applied['source_unchanged'], True)
        self.assertEqual(applied['source_revision'], source_revision)
        self.assertIs(applied['production_restart_required'], False)
        self.assertIs(applied['production_restart_performed'], False)
        self.assertIs(applied['fleet_rollout_performed'], False)
        self.assertIs(applied['automatic_rollout_supported'], False)
        self.assertIs(applied['automatic_rollback_performed'], False)
        self.assertEqual(applied['audit']['action'], 'rollback_canary_upgrade')
        self.assertEqual(applied['audit']['tier'], 'operate')
        self.assertEqual(applied['audit']['outcome'], 'success')
        self.assertEqual(applied['audit']['revision'], 3)
        self.assertEqual(applied['audit']['before_hash'], 2)
        self.assertEqual(applied['audit']['after_hash'], 3)
        self.assert_no_markers(applied)
        self.assertFalse(self.marker_path().exists())

        rows = self.upgrade_rows(canary_id)
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row['state'], 'rolled_back')
        self.assertEqual(row['revision'], 3)
        self.assertEqual(row['healthy'], 0)
        self.assertTrue(row['rolled_back_at'])
        self.assertEqual(row['rollback_reason'], 'synthetic rollback')
        self.assertEqual(json.loads(row['blocked_reasons_json']), [])
        audit = self.audit_rows()
        self.assertEqual(len(audit), audit_before + 1)
        self.assertEqual(audit[-1]['action'], 'rollback_canary_upgrade')
        self.assertEqual(audit[-1]['tier'], 'operate')
        self.assertEqual(audit[-1]['outcome'], 'success')
        self.assertEqual(audit[-1]['revision'], 3)
        self.assertEqual(audit[-1]['before_hash'], 2)
        self.assertEqual(audit[-1]['after_hash'], 3)
        self.assertEqual(audit[-1]['error'], '')
        self.assert_no_markers(audit[-1])
        self.assertEqual(snapshot_tree(self.home), source_tree)
        self.assertEqual(w.profile_revision(self.home), source_revision)

    def test_rollback_restores_prior_marker_content_and_redacts_reason(self):
        prior_raw = '{"state":"baseline","note":"prior marker"}'
        plan_id, canary_id = self.setup_rollout()
        b.PROFILES.joinpath(canary_id, cu.MARKER_NAME).write_text(prior_raw)
        os.chmod(self.marker_path(), 0o600)
        preview = b.stage_canary_upgrade(plan_id, 'alpha', canary_id)
        self.assertIs(preview['applied'], False)
        self.assertIs(preview['proposed_change']['previous_marker_absent'], False)
        self.assertEqual(preview['proposed_change']['previous_marker_digest'],
                         cu._sha256_text(prior_raw))
        self.assertTrue(any('Existing canary upgrade marker' in note for note in preview['warnings']))
        applied = self.stage(plan_id)
        self.assertIs(applied['applied'], True)
        self.assertTrue(any('Existing canary upgrade marker' in note for note in applied['warnings']))
        row = self.upgrade_rows(canary_id)[0]
        self.assertEqual(row['prior_marker_json'], prior_raw)
        self.assertEqual(row['prior_marker_digest'], cu._sha256_text(prior_raw))
        self.assertEqual(self.marker_file()['plan_id'], plan_id)

        reason = ('rollback Bearer reason-bearer-secret sk-reason-secret '
                  'token=reason-token-secret ' + ('r' * 350))
        self.assertLessEqual(len(reason), 500)
        with self.no_live():
            rolled = b.rollback_canary_upgrade(
                'alpha', canary_id, plan_id, reason=reason, dry_run=False)
        self.assertIs(rolled['applied'], True)
        self.assertIs(rolled['healthy'], False)
        self.assertIs(rolled['broad_rollout_allowed'], False)
        self.assertEqual(rolled['rollout']['state'], 'rolled_back')
        self.assertEqual(rolled['rollout']['rollback_reason'],
                         rolled['rollout']['rollback_reason'][:500])
        self.assertLessEqual(len(rolled['rollout']['rollback_reason']), 500)
        self.assertIn('[REDACTED]', rolled['rollout']['rollback_reason'])
        self.assert_no_markers(rolled)
        self.assert_no_markers(self.audit_rows())
        self.assert_no_markers((b.BASE / cu.STORE_NAME).read_bytes().decode('utf-8', 'replace'))
        rollback = rolled['rollback']
        self.assertIs(rollback['marker_restored'], True)
        self.assertIs(rollback['prior_absent_marker_removed'], False)
        self.assertEqual(rollback['prior_marker_digest'], cu._sha256_text(prior_raw))
        self.assertIs(rollback['marker_present_after'], True)
        self.assertEqual(rollback['marker_digest_after'], cu._sha256_text(prior_raw))
        self.assertEqual(self.marker_path().read_text(), prior_raw)
        self.assert_mode(self.marker_path(), 0o600)
        marker_after = rolled['marker_after']
        self.assertIs(marker_after['present'], True)
        self.assertIs(marker_after['trusted'], True)
        self.assertEqual(marker_after['state'], 'baseline')
        self.assertEqual(marker_after['digest'], cu._sha256_text(prior_raw))
        stored_row = self.upgrade_rows(canary_id)[0]
        self.assertEqual(stored_row['rollback_reason'],
                         cu._safe_text(reason, cu.MAX_REASON))
        self.assertEqual(rolled['rollout']['rollback_reason'],
                         stored_row['rollback_reason'])
        self.assert_no_markers(stored_row['rollback_reason'])
        self.assertEqual(self.audit_rows()[-1]['action'], 'rollback_canary_upgrade')
        self.assertEqual(self.audit_rows()[-1]['outcome'], 'success')

    def test_rollback_missing_invalid_inputs_and_untrusted_marker_fail_closed(self):
        plan_id, canary_id = self.setup_rollout()
        before_missing = snapshot_tree(self.root)
        for plan_arg in ('', plan_id, 'a' * 32):
            with self.subTest(plan_id=plan_arg):
                missing = b.rollback_canary_upgrade(
                    'alpha', canary_id, plan_arg, dry_run=False)
                self.assertEqual(missing['code'], 'rollout_not_found')
                self.assertIs(missing['applied'], False)
                self.assertEqual(missing['state'], '')
                self.assertIs(missing['production_restart_required'], False)
        self.assertEqual(snapshot_tree(self.root), before_missing)
        self.assertEqual(self.audit_rows(), [])

        self.stage(plan_id)
        row_before = self.upgrade_rows(canary_id)
        marker_before = self.marker_path().read_bytes()
        before_invalid = snapshot_tree(self.root)
        for kwargs in (
                dict(dry_run=1), dict(dry_run=0), dict(dry_run='true'),
                dict(dry_run=None)):
            with self.subTest(**kwargs):
                with self.assertRaisesRegex(b.BridgeError, 'dry_run must be a boolean'):
                    cu.rollback_canary_upgrade('alpha', canary_id, plan_id, **kwargs)
        for reason in (123, None, [], 'r' * 501, chr(0xD800)):
            with self.subTest(reason=type(reason).__name__):
                with self.assertRaisesRegex(
                        b.BridgeError, 'reason must be a string of at most 500 characters'):
                    cu.rollback_canary_upgrade(
                        'alpha', canary_id, plan_id, reason=reason)
        for bad_plan in ('../escape', 'A' * 32, 'a' * 31, 123, None):
            with self.subTest(bad_plan=bad_plan):
                with self.assertRaisesRegex(b.BridgeError, 'Invalid plan_id'):
                    cu.rollback_canary_upgrade(
                        'alpha', canary_id, bad_plan, dry_run=False)
        self.assertEqual(snapshot_tree(self.root), before_invalid)
        self.assertEqual(self.upgrade_rows(canary_id), row_before)

        # Untrusted marker permissions and symlink fail closed without partial DB change.
        marker = self.marker_path()
        os.chmod(marker, 0o644)
        with self.assertRaisesRegex(
                b.BridgeError, 'Canary upgrade marker is unavailable or invalid'):
            b.rollback_canary_upgrade('alpha', canary_id, plan_id, dry_run=False)
        self.assertEqual(self.upgrade_rows(canary_id), row_before)
        self.assertEqual(len(self.audit_rows()), 2)
        self.assertEqual(self.audit_rows()[-1]['action'], 'rollback_canary_upgrade')
        self.assertEqual(self.audit_rows()[-1]['outcome'], 'error')
        self.assert_no_markers(self.audit_rows()[-1])
        os.chmod(marker, 0o600)
        marker.unlink()
        marker.symlink_to(self.root / 'other-upgrade-marker')
        (self.root / 'other-upgrade-marker').write_text(json.dumps({'state': 'bad'}))
        with self.assertRaisesRegex(
                b.BridgeError, 'Canary upgrade marker is unavailable or invalid'):
            b.rollback_canary_upgrade('alpha', canary_id, plan_id, dry_run=False)
        self.assertEqual(self.upgrade_rows(canary_id), row_before)
        self.assertTrue(marker.is_symlink())
        self.assertNotIn('{"state": "bad"}', json.dumps(self.upgrade_rows(canary_id)))
        marker.unlink()
        marker.write_bytes(marker_before)
        os.chmod(marker, 0o600)

        # Marker mismatch (valid file, wrong digest/content) also fails closed.
        marker.write_text(json.dumps({'state': 'different'}))
        os.chmod(marker, 0o600)
        with self.assertRaisesRegex(
                b.BridgeError, 'Canary upgrade marker does not match the rollout'):
            b.rollback_canary_upgrade('alpha', canary_id, plan_id, dry_run=False)
        self.assertEqual(self.upgrade_rows(canary_id), row_before)
        self.assertEqual(self.audit_rows()[-1]['action'], 'rollback_canary_upgrade')
        self.assertEqual(self.audit_rows()[-1]['outcome'], 'error')

        # Restore marker and test source_changed race during apply returns without writes.
        marker.write_bytes(marker_before)
        os.chmod(marker, 0o600)
        before_race = snapshot_tree(self.root)
        with mock.patch.object(cu, '_source_revision', side_effect=['rev-a', 'rev-b']):
            raced = b.rollback_canary_upgrade(
                'alpha', canary_id, plan_id, reason='race', dry_run=False)
        self.assertEqual(raced['code'], 'source_changed')
        self.assertIs(raced['applied'], False)
        self.assertIs(raced['source_unchanged'], False)
        self.assertIs(raced['broad_rollout_allowed'], False)
        self.assertIs(raced['production_restart_required'], False)
        self.assertEqual(self.marker_path().read_bytes(), marker_before)
        self.assertEqual(self.upgrade_rows(canary_id), row_before)
        self.assertEqual(snapshot_tree(self.root), before_race)

    def test_rollback_idempotent_and_restage_after_rollback(self):
        plan_id, canary_id = self.setup_rollout()
        self.stage(plan_id)
        self.seed_delivery_receipt(canary_id)
        with self.no_live(), self.inference_patch():
            self.assertIs(b.verify_canary_upgrade(
                plan_id, 'alpha', canary_id, dry_run=False)['healthy'], True)
        with self.no_live():
            first = b.rollback_canary_upgrade(
                'alpha', canary_id, plan_id, reason='first rollback', dry_run=False)
        self.assertIs(first['applied'], True)
        self.assertEqual(first['state'], 'rolled_back')
        after_rollback = snapshot_tree(self.root)
        audit_count = len(self.audit_rows())
        rows_after = self.upgrade_rows(canary_id)

        for dry_run in (True, False):
            with self.subTest(dry_run=dry_run):
                with self.no_live():
                    repeat = b.rollback_canary_upgrade(
                        'alpha', canary_id, plan_id,
                        reason='second Bearer reason-bearer-secret',
                        dry_run=dry_run)
                self.assertIs(repeat['already_rolled_back'], True)
                self.assertIs(repeat['applied'], False)
                self.assertIs(repeat['would_apply'], False)
                self.assertIs(repeat['dry_run'], dry_run)
                self.assertEqual(repeat['state'], 'rolled_back')
                self.assertIs(repeat['healthy'], False)
                self.assertIs(repeat['broad_rollout_allowed'], False)
                self.assertEqual(repeat['plan_id'], plan_id)
                self.assertEqual(repeat['revision'], first['revision'])
                self.assertEqual(repeat['rollout']['state'], 'rolled_back')
                self.assert_no_markers(repeat)
                self.assertEqual(snapshot_tree(self.root), after_rollback)
                self.assertEqual(len(self.audit_rows()), audit_count)
                self.assertEqual(self.upgrade_rows(canary_id), rows_after)

        # After rollback broad rollout remains blocked, and re-staging the same plan is allowed.
        with self.no_live():
            status = b.get_canary_upgrade_status('alpha', canary_id)
            verify_blocked = b.verify_canary_upgrade(
                plan_id, 'alpha', canary_id, dry_run=True)
        self.assertIs(status['found'], True)
        self.assertEqual(status['rollout']['state'], 'rolled_back')
        self.assertIs(status['rollout']['broad_rollout_allowed'], False)
        self.assertEqual(status['rollout']['broad_rollout_block_reason'], 'rolled_back')
        self.assertEqual(verify_blocked['code'], 'rollout_rolled_back')
        self.assertIs(verify_blocked['applied'], False)
        self.assertIs(verify_blocked['broad_rollout_allowed'], False)

        with self.no_live():
            restaged = self.stage(plan_id, canary_id)
        self.assertIs(restaged['applied'], True)
        self.assertEqual(restaged['state'], 'staged')
        self.assertEqual(restaged['revision'], first['revision'] + 1)
        self.assertEqual(restaged['previous_revision'], first['revision'])
        self.assertEqual(self.marker_file()['plan_id'], plan_id)
        self.assertEqual(self.marker_file()['rollout_revision'], restaged['revision'])
        self.assertEqual(self.audit_rows()[-1]['action'], 'stage_canary_upgrade')
        self.assertEqual(self.audit_rows()[-1]['outcome'], 'success')
        self.assertEqual(self.upgrade_rows(canary_id)[0]['state'], 'staged')
        self.assertEqual(self.upgrade_rows(canary_id)[0]['revision'], restaged['revision'])

    # ------------------------------------------------------------------ status
    def test_status_read_only_summaries_missing_and_untrusted_store(self):
        plan_id, canary_id = self.setup_rollout()
        self.stage(plan_id)
        marker_digest = cu._sha256_text(self.marker_path().read_text())
        before_root = snapshot_tree(self.root)
        before_audit = len(self.audit_rows())
        with self.no_live(), \
                mock.patch.object(wave5, 'test_bot_inference',
                                  side_effect=AssertionError('inference called')) as probe:
            status = b.get_canary_upgrade_status('alpha', canary_id)
        probe.assert_not_called()
        self.native_mock.assert_not_called()
        self.assertIs(status['found'], True)
        self.assertIs(status['read_only'], True)
        self.assertIs(status['writes_performed'], False)
        self.assertIs(status['policy_active'], True)
        self.assertEqual(status['store'], 'ok')
        self.assertEqual(status['bot'], 'alpha')
        self.assertEqual(status['source_bot'], 'alpha')
        self.assertEqual(status['canary_id'], canary_id)
        self.assertIs(status['canary_isolated'], True)
        self.assertIs(status['canary_isolation']['isolated'], True)
        self.assertIs(status['canary_isolation']['parked'], True)
        self.assertEqual(status['canary_isolation']['enabled_jobs'], 0)
        self.assertIs(status['source_unchanged'], True)
        self.assertEqual(status['source_revision'], w.profile_revision(self.home))
        self.assertIs(status['production_restart_performed'], False)
        self.assertIs(status['fleet_rollout_performed'], False)
        self.assertIs(status['automatic_rollout_supported'], False)
        self.assertIs(status['auto_upgrade_allowed'], False)
        marker = status['marker']
        self.assertEqual(marker, status['marker_summary'])
        self.assertEqual(marker['filename'], cu.MARKER_NAME)
        self.assertIs(marker['present'], True)
        self.assertIs(marker['trusted'], True)
        self.assertEqual(marker['state'], 'staged')
        self.assertEqual(marker['digest'], marker_digest)
        self.assertEqual(marker['plan_id'], plan_id)
        self.assertEqual(marker['candidate_sha'], 'b' * 40)
        self.assertEqual(marker['rollout_revision'], 1)
        rollout = status['rollout']
        self.assertEqual(rollout['rollout_id'], f'alpha:{canary_id}:{plan_id}')
        self.assertEqual(rollout['state'], 'staged')
        self.assertEqual(rollout['revision'], 1)
        self.assertIsNone(rollout['healthy'])
        self.assertIs(rollout['broad_rollout_allowed'], False)
        self.assertEqual(rollout['broad_rollout_block_reason'], 'verification_required')
        self.assertIs(rollout['production_restart_performed'], False)
        self.assertIs(rollout['fleet_rollout_performed'], False)
        self.assertIs(rollout['automatic_rollout_supported'], False)
        self.assertIsNone(rollout['inference'])
        self.assertIsNone(rollout['receipt'])
        self.assertEqual(rollout['blocked_reasons'], [])
        self.assert_no_markers(status)
        self.assertEqual(snapshot_tree(self.root), before_root)
        self.assertEqual(len(self.audit_rows()), before_audit)

        # After healthy verification, status reports health and broad rollout allowed.
        self.seed_delivery_receipt(canary_id)
        with self.no_live(), self.inference_patch():
            verified = b.verify_canary_upgrade(
                plan_id, 'alpha', canary_id, dry_run=False)
        self.assertIs(verified['healthy'], True)
        before_healthy_status = snapshot_tree(self.root)
        with self.no_live(), \
                mock.patch.object(wave5, 'test_bot_inference',
                                  side_effect=AssertionError('inference called')):
            healthy_status = b.get_canary_upgrade_status('alpha', canary_id)
        rollout = healthy_status['rollout']
        self.assertEqual(rollout['state'], 'verified_healthy')
        self.assertIs(rollout['healthy'], True)
        self.assertIs(rollout['broad_rollout_allowed'], True)
        self.assertEqual(rollout['broad_rollout_block_reason'], '')
        self.assertIs(rollout['inference']['ready'], True)
        self.assertIs(rollout['receipt']['verified'], True)
        self.assertEqual(rollout['revision'], 2)
        self.assertIs(healthy_status['canary_isolated'], True)
        self.assertIs(healthy_status['source_unchanged'], True)
        self.assertEqual(healthy_status['marker']['state'], 'staged')
        self.assertEqual(snapshot_tree(self.root), before_healthy_status)
        self.assertEqual(len(self.audit_rows()), before_audit + 1)

        # Missing rollout is read-only and reports rollout_not_found.
        target = 'canary-missing-rollout'
        self.seed_canary(target)
        self.upgrade_policy(allowed_bots=['alpha', canary_id, target])
        before_no_rollout = snapshot_tree(self.root)
        with self.no_live():
            no_rollout = b.get_canary_upgrade_status('alpha', target)
        self.assertIs(no_rollout['found'], False)
        self.assertEqual(no_rollout['code'], 'rollout_not_found')
        self.assertEqual(no_rollout['error'], 'Canary upgrade rollout not found')
        self.assertIsNone(no_rollout['rollout'])
        self.assertEqual(no_rollout['store'], 'ok')
        self.assertIs(no_rollout['marker']['present'], False)
        self.assertEqual(no_rollout['marker']['state'], 'absent')
        self.assertIs(no_rollout['canary_isolated'], True)
        self.assertEqual(snapshot_tree(self.root), before_no_rollout)

        # Corrupt/untrusted store degrades safely to store_unavailable without leaking content.
        store = b.BASE / cu.STORE_NAME
        store.unlink()
        store.write_text('store-symlink-secret not sqlite')
        os.chmod(store, 0o600)
        before_corrupt = snapshot_tree(self.root)
        with self.no_live():
            corrupt = b.get_canary_upgrade_status('alpha', canary_id)
        self.assertIs(corrupt['found'], False)
        self.assertEqual(corrupt['code'], 'store_unavailable')
        self.assertEqual(corrupt['error'], 'Canary upgrade store is unavailable')
        self.assertEqual(corrupt['store'], 'unavailable')
        self.assertIsNone(corrupt['rollout'])
        self.assertNotIn('store-symlink-secret', json.dumps(corrupt))
        self.assertEqual(snapshot_tree(self.root), before_corrupt)

        store.unlink()
        target_file = self.root / 'secret-store-target'
        target_file.write_text('store-symlink-secret')
        store.symlink_to(target_file)
        before_link = snapshot_tree(self.root)
        with self.no_live():
            linked = b.get_canary_upgrade_status('alpha', canary_id)
        self.assertEqual(linked['code'], 'store_unavailable')
        self.assertNotIn('store-symlink-secret', json.dumps(linked))
        self.assertEqual(snapshot_tree(self.root), before_link)

    def test_status_blocks_broad_when_canary_or_marker_changes_and_policy_denial(self):
        plan_id, canary_id = self.setup_rollout()
        self.stage(plan_id)
        self.seed_delivery_receipt(canary_id)
        with self.no_live(), self.inference_patch():
            self.assertIs(b.verify_canary_upgrade(
                plan_id, 'alpha', canary_id, dry_run=False)['healthy'], True)
        parked = b.PROFILES / canary_id / 'gateway.parked'

        parked.unlink()
        with self.no_live():
            unparked = b.get_canary_upgrade_status('alpha', canary_id)
        self.assertIs(unparked['canary_isolated'], False)
        self.assertIs(unparked['rollout']['healthy'], True)
        self.assertIs(unparked['rollout']['broad_rollout_allowed'], False)
        self.assertEqual(unparked['rollout']['broad_rollout_block_reason'], 'canary_not_parked')
        parked.write_text('Canary parked\n')
        os.chmod(parked, 0o600)

        marker = self.marker_path()
        original = marker.read_bytes()
        altered = json.loads(original)
        altered['state'] = 'tampered'
        marker.write_text(json.dumps(altered))
        os.chmod(marker, 0o600)
        with self.no_live():
            mismatched = b.get_canary_upgrade_status('alpha', canary_id)
        self.assertIs(mismatched['canary_isolated'], True)
        self.assertIs(mismatched['rollout']['broad_rollout_allowed'], False)
        self.assertEqual(mismatched['rollout']['broad_rollout_block_reason'], 'marker_mismatch')
        self.assertEqual(mismatched['marker']['digest'], cu._sha256_text(marker.read_text()))

        os.chmod(marker, 0o644)
        with self.no_live():
            untrusted = b.get_canary_upgrade_status('alpha', canary_id)
        self.assertIs(untrusted['marker']['trusted'], False)
        self.assertEqual(untrusted['marker']['state'], 'unavailable')
        self.assertEqual(untrusted['marker']['digest'], '')
        self.assertIs(untrusted['rollout']['broad_rollout_allowed'], False)
        self.assertEqual(untrusted['rollout']['broad_rollout_block_reason'], 'marker_mismatch')

        # Restore marker; policy read denial is clear, non-disclosing, read-only.
        marker.write_bytes(original)
        os.chmod(marker, 0o600)
        self.upgrade_policy(allowed_bots=['alpha', canary_id], allowed_tiers=['operate'])
        before_denied = snapshot_tree(self.root)
        audit_count = len(self.audit_rows())
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: read') as denied:
            b.get_canary_upgrade_status('alpha', canary_id)
        self.assertNotIn('secret', str(denied.exception))
        self.assertEqual(snapshot_tree(self.root), before_denied)
        self.assertEqual(len(self.audit_rows()), audit_count)

        # Canary scope denial does not disclose whether the canary exists.
        self.upgrade_policy(allowed_bots=['alpha'], allowed_tiers=['read', 'operate', 'admin'])
        errors = []
        for target in (canary_id, 'missing-canary'):
            with self.subTest(target=target):
                with self.assertRaises(b.BridgeError) as raised:
                    b.get_canary_upgrade_status('alpha', target)
                errors.append(str(raised.exception))
                self.assertNotIn(target, str(raised.exception))
        self.assertEqual(set(errors), {'Policy denies access to this bot'})
        self.assertEqual(len(self.audit_rows()), audit_count)

        # Invalid policy fails closed without writes or audit.
        (b.BASE / 'policy.json').write_text('{}')
        os.chmod(b.BASE / 'policy.json', 0o600)
        before_invalid = snapshot_tree(self.root)
        with self.assertRaisesRegex(b.BridgeError, 'Invalid policy file; access denied'):
            b.get_canary_upgrade_status('alpha', canary_id)
        self.assertEqual(snapshot_tree(self.root), before_invalid)
        self.assertEqual(len(self.audit_rows()), audit_count)

    # ------------------------------------------------------------------ redaction / read-only
    def test_redaction_bounded_no_raw_bodies_and_no_live_side_effects(self):
        plan_id, canary_id = self.setup_rollout(
            plan_kwargs=dict(
                installed_sha='Bearer installed-sha-secret',
                target_channel='Bearer channel-secret',
                stable_changes=['fix Bearer plan-bearer-secret sk-plan-sk-secret'],
                preview_changes=['sk-plan-sk-secret'],
                evidence={
                    'candidate_version': '1.2.3 token=plan-evidence-secret',
                    'note': 'Bearer plan-bearer-secret',
                },
                acceptance=['token=plan-evidence-secret'],
            ),
            config={
                'model': {
                    'provider': 'openai',
                    'default': 'gpt-synthetic',
                    'base_url': 'https://user:canary-url-secret@host.invalid?token=canary-token-secret',
                },
                'mcp_servers': {'srv': {'command': 'cmd token=canary-mcp-secret'}},
                'api_token': 'canary-config-token-secret',
                'other': 7,
            },
            env=(
                'API_SERVER_KEY=synthetic-valid-canary-key-0123456789\n'
                'OPENAI_API_KEY=sk-canary-openai-secret\n'
                'EXTRA=token=canary-env-secret\n'
            ),
        )
        self.assert_no_markers(plan_id)
        source_tree = snapshot_tree(self.home)
        source_revision = w.profile_revision(self.home)
        canary_home = b.PROFILES / canary_id
        with self.no_live():
            preview = b.stage_canary_upgrade(
                plan_id, 'alpha', canary_id, dry_run=True)
        self.assert_no_markers(preview)
        self.assertIn('[REDACTED]', preview['plan']['installed_sha'])
        self.assertIn('[REDACTED]', preview['plan']['target_channel'])
        self.assertFalse(self.marker_path().exists())
        with self.no_live():
            staged = self.stage(plan_id)
        self.assert_no_markers(staged)
        self.assert_no_markers(self.marker_path().read_text())
        self.assert_no_markers((b.BASE / cu.STORE_NAME).read_bytes().decode('utf-8', 'replace'))
        self.assert_no_markers(self.audit_rows())
        self.assertNotIn('canary-config-token-secret', json.dumps(
            self.upgrade_rows(canary_id), default=str))
        self.assertNotIn('sk-canary-openai-secret', json.dumps(
            self.upgrade_rows(canary_id), default=str))
        self.assertIn('[REDACTED]', self.marker_file()['installed_sha'])
        self.assertIn('[REDACTED]', self.marker_file()['target_channel'])

        # Failed verify with secret-bearing inference response, raw fields, receipt error/dest/content.
        receipt_info = self.seed_delivery_receipt(
            canary_id, status='failed', reconciled=0, execution_status='failed',
            destination='https://user:receipt-dest-secret@host.invalid?token=receipt-token-secret',
            error='Bearer receipt-error-secret sk-receipt-sk-secret token=receipt-token-secret',
            content='raw prompt transcript receipt-content-secret')
        self.assertTrue(receipt_info['receipt_id'])
        inference_payload = self.inference_result(
            ready=False,
            code='inference_failed',
            error=('Bearer infer-bearer-secret sk-infer-sk-secret '
                   'token=infer-token-secret ' + ('e' * 600)),
            provider='sk-infer-provider-secret',
            model='model token=infer-token-secret',
            response_preview='raw result infer-raw-secret',
            raw_body='raw body infer-raw-secret',
            prompt='prompt infer-raw-secret',
            transcript='transcript infer-transcript-secret',
            messages=[{'role': 'user', 'content': 'infer-raw-secret'}],
            choices=[{'message': {'content': 'infer-transcript-secret'}}],
        )
        with self.no_live(), self.inference_patch(inference_payload) as probe:
            blocked = b.verify_canary_upgrade(
                plan_id, 'alpha', canary_id, dry_run=False)
        probe.assert_awaited_once()
        self.assertEqual(blocked['state'], 'blocked_unhealthy')
        self.assertIs(blocked['healthy'], False)
        self.assertIs(blocked['broad_rollout_allowed'], False)
        self.assertEqual(blocked['blocked_reason_codes'], ['inference_failed', 'receipt_failed'])
        self.assertLessEqual(len(blocked['inference']['error']), 300)
        self.assertIn('[REDACTED]', blocked['inference']['error'])
        self.assertNotIn('response_preview', blocked['inference'])
        self.assertNotIn('raw_body', blocked['inference'])
        self.assertNotIn('prompt', blocked['inference'])
        self.assertNotIn('transcript', blocked['inference'])
        self.assertNotIn('choices', blocked['inference'])
        self.assertNotIn('messages', blocked['inference'])
        for marker in ('infer-bearer-secret', 'infer-sk-secret', 'infer-token-secret',
                       'infer-raw-secret', 'infer-transcript-secret',
                       'infer-provider-secret', 'receipt-dest-secret',
                       'receipt-error-secret', 'receipt-sk-secret',
                       'receipt-token-secret', 'receipt-content-secret'):
            self.assertNotIn(marker, json.dumps(blocked, default=str))
            self.assertNotIn(marker, (b.BASE / cu.STORE_NAME).read_bytes().decode('utf-8', 'replace'))
            self.assertNotIn(marker, self.audit_rows()[-1]['error'])
        self.assertIn('[REDACTED]', blocked['inference']['provider'])
        self.assertEqual(blocked['rollout']['inference']['error'],
                         blocked['inference']['error'])
        self.assertEqual(self.audit_rows()[-1]['action'], 'verify_canary_upgrade')
        self.assertEqual(self.audit_rows()[-1]['outcome'], 'inference_failed')
        self.assertNotIn('prompt', json.dumps(blocked, default=str).lower())

        # Inference exception with secret is sanitized to a fixed error.
        with self.no_live(), \
                mock.patch.object(wave5, 'test_bot_inference',
                                  new_callable=mock.AsyncMock,
                                  side_effect=RuntimeError(
                                      'Bearer infer-bearer-secret sk-infer-sk-secret')) as probe:
            exception_result = b.verify_canary_upgrade(
                plan_id, 'alpha', canary_id, dry_run=False)
        probe.assert_awaited_once()
        self.assertEqual(exception_result['inference']['code'], 'inference_probe_failed')
        self.assertEqual(exception_result['inference']['error'], 'Inference probe failed')
        self.assert_no_markers(exception_result)

        # Rollback reason with secrets is redacted and bounded in result/store/audit.
        reason = ('rollback Bearer reason-bearer-secret sk-reason-secret '
                  'token=reason-token-secret ' + ('r' * 600))
        self.assertGreater(len(reason), 500)
        with self.assertRaisesRegex(b.BridgeError, 'reason must be a string of at most 500 characters'):
            cu.rollback_canary_upgrade('alpha', canary_id, plan_id, reason=reason)
        safe_reason = ('rollback Bearer reason-bearer-secret sk-reason-secret '
                       'token=reason-token-secret ' + ('r' * 400))
        self.assertLessEqual(len(safe_reason), 500)
        with self.no_live():
            rolled = b.rollback_canary_upgrade(
                'alpha', canary_id, plan_id, reason=safe_reason, dry_run=False)
        self.assertIs(rolled['applied'], True)
        self.assertLessEqual(len(rolled['rollout']['rollback_reason']), 500)
        self.assertIn('[REDACTED]', rolled['rollout']['rollback_reason'])
        self.assert_no_markers(rolled)
        self.assert_no_markers(self.marker_path().exists() and self.marker_path().read_text() or '')
        self.assert_no_markers((b.BASE / cu.STORE_NAME).read_bytes().decode('utf-8', 'replace'))
        self.assert_no_markers(self.audit_rows())
        self.assertTrue(all(len(str(row.get('error', ''))) <= 500 for row in self.audit_rows()))

        # Status is read-only and does not leak secrets/raw fields.
        before_status = snapshot_tree(self.root)
        with self.no_live():
            status = b.get_canary_upgrade_status('alpha', canary_id)
        self.assert_no_markers(status)
        self.assertIs(status['read_only'], True)
        self.assertIs(status['writes_performed'], False)
        self.assertEqual(status['rollout']['state'], 'rolled_back')
        self.assertIs(status['rollout']['broad_rollout_allowed'], False)
        self.assertEqual(snapshot_tree(self.root), before_status)

        # Audit error redaction through governed wrapper denial with secret-like bot argument.
        self.upgrade_policy(allowed_bots=['alpha', canary_id], allowed_tiers=['read', 'operate', 'admin'])
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies access to this bot'):
            b.verify_canary_upgrade(plan_id, 'Bearer audit-bot-secret', canary_id)
        self.assert_no_markers(self.audit_rows())
        self.assertEqual(self.audit_rows()[-1]['action'], 'verify_canary_upgrade')
        self.assertEqual(self.audit_rows()[-1]['outcome'], 'error')

        # No production restart/fleet/delivery/source writes across the lifecycle.
        self.assertEqual(snapshot_tree(self.home), source_tree)
        self.assertEqual(w.profile_revision(self.home), source_revision)
        self.assert_no_markers(self.audit_rows())
        self.assert_no_markers(SOURCE_SECRETS)

    # ------------------------------------------------------------------ security review regressions
    def test_policy_reserved_source_and_per_bot_canary_tier(self):
        plan_id, canary_id = self.setup_rollout()
        for reserved in ('default', 'hermes', 'test', 'tmp', 'root', 'sudo'):
            with self.subTest(reserved=reserved):
                self.upgrade_policy(allowed_bots=[reserved, canary_id])
                with self.assertRaisesRegex(b.BridgeError, 'Invalid bot name'):
                    cu.stage_canary_upgrade(plan_id, reserved, canary_id)
        self.assertFalse((b.BASE / cu.STORE_NAME).exists())
        self.assertFalse(self.marker_path().exists())
        self.assertEqual(self.audit_rows(), [])
        self.upgrade_policy(allowed_bots=['alpha', canary_id])

        staged = self.stage(plan_id)
        self.assertIs(staged['applied'], True)
        self.seed_delivery_receipt(canary_id)
        # Per-bot policy allowing only read on the canary denies stage/verify/rollback
        # at their requested tier while read-only status remains allowed.
        self.upgrade_policy(
            allowed_bots=['alpha', canary_id],
            allowed_tiers=['read', 'operate', 'admin'],
            bots={canary_id: {'allowed_tiers': ['read']}})
        before_denied = snapshot_tree(self.root)
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: admin'):
            b.stage_canary_upgrade(plan_id, 'alpha', canary_id, approved=True, dry_run=False)
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: operate'):
            b.verify_canary_upgrade(plan_id, 'alpha', canary_id, dry_run=False)
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: operate'):
            b.rollback_canary_upgrade('alpha', canary_id, plan_id, dry_run=False)
        with self.no_live():
            allowed_status = b.get_canary_upgrade_status('alpha', canary_id)
        self.assertIs(allowed_status['found'], True)
        self.assertIs(allowed_status['read_only'], True)
        rows = self.upgrade_rows(canary_id)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['state'], 'staged')
        self.assertEqual(rows[0]['revision'], 1)
        self.assertEqual(self.audit_rows()[-3]['action'], 'stage_canary_upgrade')
        self.assertEqual(self.audit_rows()[-2]['action'], 'verify_canary_upgrade')
        self.assertEqual(self.audit_rows()[-1]['action'], 'rollback_canary_upgrade')
        for row in self.audit_rows()[-3:]:
            self.assertEqual(row['outcome'], 'error')
            self.assert_no_markers(row)
        # Only the governed denial audit rows were added; state and marker are unchanged.
        self.assertEqual(snapshot_tree(self.root)['profiles'], before_denied['profiles'])

    def test_stage_marker_mismatch_no_writes_audit(self):
        plan_id, canary_id = self.setup_rollout()
        staged = self.stage(plan_id)
        self.assertIs(staged['applied'], True)
        marker = self.marker_path()
        altered = json.loads(marker.read_bytes())
        altered['state'] = 'tampered'
        marker.write_text(json.dumps(altered))
        os.chmod(marker, 0o600)
        before = snapshot_tree(self.root)
        audit_before = len(self.audit_rows())
        with self.no_live():
            mismatch = self.stage(plan_id)
        self.assertEqual(mismatch['code'], 'marker_mismatch')
        self.assertIs(mismatch['applied'], False)
        self.assertIs(mismatch['would_apply'], False)
        self.assertIs(mismatch['broad_rollout_allowed'], False)
        self.assertEqual(snapshot_tree(self.root), before)
        self.assertEqual(len(self.audit_rows()), audit_before)

    def test_verify_preview_rechecks_current_static_and_receipt_health(self):
        plan_id, canary_id = self.setup_rollout()
        self.stage(plan_id)
        self.seed_delivery_receipt(canary_id)
        with self.no_live(), self.inference_patch():
            healthy = b.verify_canary_upgrade(plan_id, 'alpha', canary_id, dry_run=False)
        self.assertIs(healthy['healthy'], True)
        with self.no_live():
            preview_healthy = b.verify_canary_upgrade(plan_id, 'alpha', canary_id)
        self.assertIs(preview_healthy['broad_rollout_allowed'], True)
        self.assertIs(preview_healthy['applied'], False)

        canary_home = b.PROFILES / canary_id
        env_path = canary_home / '.env'
        original_env = env_path.read_bytes()
        env_path.write_text('API_SERVER_KEY=synthetic-valid-canary-key-0123456789\n')
        os.chmod(env_path, 0o600)
        before_static = snapshot_tree(self.root)
        with self.no_live(), \
                mock.patch.object(wave5, 'test_bot_inference',
                                  side_effect=AssertionError('inference called')):
            degraded = b.verify_canary_upgrade(plan_id, 'alpha', canary_id)
        self.assertIs(degraded['broad_rollout_allowed'], False)
        self.assertIs(degraded['applied'], False)
        self.assertIs(degraded['precheck']['static_inference_ready'], False)
        self.assertEqual(snapshot_tree(self.root), before_static)
        env_path.write_bytes(original_env)
        os.chmod(env_path, 0o600)

        (b.BASE / dc.STORE_NAME).unlink()
        before_receipt = snapshot_tree(self.root)
        with self.no_live(), \
                mock.patch.object(wave5, 'test_bot_inference',
                                  side_effect=AssertionError('inference called')):
            missing = b.verify_canary_upgrade(plan_id, 'alpha', canary_id)
        self.assertIs(missing['broad_rollout_allowed'], False)
        self.assertIs(missing['applied'], False)
        self.assertEqual(missing['receipt_error'], 'missing_receipt')
        self.assertEqual(snapshot_tree(self.root), before_receipt)

    def test_verify_marker_tamper_during_probe_fails_closed_no_writes_audit(self):
        plan_id, canary_id = self.setup_rollout()
        self.stage(plan_id)
        self.seed_delivery_receipt(canary_id)
        rows_before = self.upgrade_rows(canary_id)
        audit_before = len(self.audit_rows())
        marker = self.marker_path()

        async def mutate_marker(*args, **kwargs):
            altered = json.loads(marker.read_bytes())
            altered['state'] = 'tampered'
            marker.write_text(json.dumps(altered))
            os.chmod(marker, 0o600)
            return self.inference_result()

        with self.no_live(), \
                mock.patch.object(wave5, 'test_bot_inference',
                                  new=mock.AsyncMock(side_effect=mutate_marker)) as probe:
            result = b.verify_canary_upgrade(plan_id, 'alpha', canary_id, dry_run=False)
        probe.assert_awaited_once()
        self.assertEqual(result['code'], 'marker_mismatch')
        self.assertIs(result['applied'], False)
        self.assertIs(result['dry_run'], False)
        self.assertIs(result['healthy'], False)
        self.assertIs(result['broad_rollout_allowed'], False)
        self.assertEqual(self.upgrade_rows(canary_id), rows_before)
        self.assertEqual(len(self.audit_rows()), audit_before)
        self.assertEqual(self.audit_rows()[-1]['action'], 'stage_canary_upgrade')

    def test_tampered_store_rows_fail_closed_and_redact_sensitive_keys(self):
        plan_id, canary_id = self.setup_rollout()
        self.stage(plan_id)
        self.seed_delivery_receipt(canary_id)
        with self.no_live(), self.inference_patch():
            verified = b.verify_canary_upgrade(plan_id, 'alpha', canary_id, dry_run=False)
        self.assertIs(verified['healthy'], True)

        store = b.BASE / cu.STORE_NAME
        def update_row(**fields):
            db = sqlite3.connect(str(store))
            try:
                sets = ', '.join(f'{key}=?' for key in fields)
                db.execute(
                    f'UPDATE rollouts SET {sets} WHERE bot=? AND canary_id=? AND plan_id=?',
                    (*fields.values(), 'alpha', canary_id, plan_id))
                db.commit()
            finally:
                db.close()
            os.chmod(store, 0o600)

        # Valid evidence with sensitive-looking keys is redacted in status output.
        update_row(
            state='verified_healthy', healthy=1, verified_at='2026-01-01T00:00:00Z',
            inference_json=json.dumps({
                'executed': True, 'ready': True, 'api_credential_state': 'configured',
                'api_key': 'tamper-super-secret-value',
            }),
            receipt_json=json.dumps({
                'verified': True, 'secret_token': 'tamper-super-secret-value',
            }),
            blocked_reasons_json='[]')
        before_status = snapshot_tree(self.root)
        with self.no_live():
            status = b.get_canary_upgrade_status('alpha', canary_id)
        self.assertIs(status['found'], True)
        self.assertIs(status['read_only'], True)
        self.assertNotIn('tamper-super-secret-value', json.dumps(status))
        self.assertEqual(status['rollout']['inference']['api_key'], '[REDACTED]')
        self.assertEqual(status['rollout']['receipt']['secret_token'], '[REDACTED]')
        self.assertEqual(status['rollout']['inference']['api_credential_state'], 'configured')
        self.assertEqual(snapshot_tree(self.root), before_status)

        # Tampered verified_healthy rows without receipt/inference evidence fail closed.
        for label, fields in (
                ('missing_evidence', dict(
                    state='verified_healthy', healthy=1, verified_at='',
                    inference_json='', receipt_json='', blocked_reasons_json='[]')),
                ('empty_evidence', dict(
                    state='verified_healthy', healthy=1, verified_at='2026-01-01T00:00:00Z',
                    inference_json='{}', receipt_json='{}', blocked_reasons_json='[]')),
                ('blocked_without_reason', dict(
                    state='blocked_unhealthy', healthy=0, verified_at='2026-01-01T00:00:00Z',
                    inference_json='', receipt_json='', blocked_reasons_json='[]'))):
            with self.subTest(case=label):
                # Directly write the tampered row.
                db = sqlite3.connect(str(store))
                try:
                    db.execute(
                        'UPDATE rollouts SET state=?, healthy=?, verified_at=?, '
                        'inference_json=?, receipt_json=?, blocked_reasons_json=? '
                        'WHERE bot=? AND canary_id=? AND plan_id=?',
                        (fields['state'], fields['healthy'], fields['verified_at'],
                         fields['inference_json'], fields['receipt_json'],
                         fields['blocked_reasons_json'], 'alpha', canary_id, plan_id))
                    db.commit()
                finally:
                    db.close()
                os.chmod(store, 0o600)
                before_tamper = snapshot_tree(self.root)
                with self.no_live():
                    degraded = b.get_canary_upgrade_status('alpha', canary_id)
                self.assertIs(degraded['found'], False)
                self.assertEqual(degraded['code'], 'store_unavailable')
                self.assertIsNone(degraded['rollout'])
                with self.assertRaisesRegex(
                        b.BridgeError, 'Canary upgrade store is unavailable'):
                    cu.verify_canary_upgrade(plan_id, 'alpha', canary_id)
                self.assertEqual(snapshot_tree(self.root), before_tamper)

    def test_untrusted_store_file_metrics_sidecar_and_base_rejected(self):
        plan_id, canary_id = self.setup_rollout()
        self.stage(plan_id)
        store = b.BASE / cu.STORE_NAME

        os.chmod(store, 0o644)
        before_mode = snapshot_tree(self.root)
        with self.no_live():
            bad_mode = b.get_canary_upgrade_status('alpha', canary_id)
        self.assertEqual(bad_mode['code'], 'store_unavailable')
        with self.assertRaisesRegex(
                b.BridgeError, 'Refusing canary upgrade store: untrusted file'):
            cu.verify_canary_upgrade(plan_id, 'alpha', canary_id)
        self.assertEqual(snapshot_tree(self.root), before_mode)
        os.chmod(store, 0o600)

        extra_link = self.root / 'store-hardlink'
        os.link(store, extra_link)
        before_link = snapshot_tree(self.root)
        with self.no_live():
            linked = b.get_canary_upgrade_status('alpha', canary_id)
        self.assertEqual(linked['code'], 'store_unavailable')
        with self.assertRaisesRegex(
                b.BridgeError, 'Refusing canary upgrade store: untrusted file'):
            cu.stage_canary_upgrade(plan_id, 'alpha', canary_id)
        self.assertEqual(snapshot_tree(self.root), before_link)
        extra_link.unlink()

        sidecar = Path(str(store) + '-wal')
        target = self.root / 'wal-secret-target'
        target.write_text('sidecar-secret-value')
        sidecar.symlink_to(target)
        before_sidecar = snapshot_tree(self.root)
        with self.no_live():
            bad_sidecar = b.get_canary_upgrade_status('alpha', canary_id)
        self.assertEqual(bad_sidecar['code'], 'store_unavailable')
        self.assertNotIn('sidecar-secret-value', json.dumps(bad_sidecar))
        with self.assertRaisesRegex(
                b.BridgeError, 'Refusing canary upgrade store: untrusted file'):
            cu.verify_canary_upgrade(plan_id, 'alpha', canary_id)
        self.assertEqual(snapshot_tree(self.root), before_sidecar)
        sidecar.unlink()

        os.chmod(b.BASE, 0o770)
        before_base = snapshot_tree(self.root)
        with self.no_live():
            bad_base = b.get_canary_upgrade_status('alpha', canary_id)
        self.assertEqual(bad_base['code'], 'store_unavailable')
        with self.assertRaises(b.BridgeError):
            cu.stage_canary_upgrade(plan_id, 'alpha', canary_id)
        self.assertEqual(snapshot_tree(self.root), before_base)
        os.chmod(b.BASE, 0o700)

    def test_receipt_canary_id_mismatch_blocks_broad_rollout(self):
        plan_id, canary_id = self.setup_rollout()
        self.stage(plan_id)
        self.seed_delivery_receipt(canary_id)
        real = dc.get_delivery_canary(canary_id, canary_id)
        mismatched = dict(
            real, found=True, canary_id='other-canary',
            receipts=[dict(item, canary_id='other-canary')
                      for item in real.get('receipts', [])],
            reconciled_receipt=(
                dict(real['reconciled_receipt'], canary_id='other-canary')
                if isinstance(real.get('reconciled_receipt'), dict) else None))
        with self.no_live(), self.inference_patch(), \
                mock.patch.object(dc, 'get_delivery_canary', return_value=mismatched):
            result = b.verify_canary_upgrade(
                plan_id, 'alpha', canary_id, receipt_canary_id=canary_id,
                dry_run=False)
        self.assertEqual(result['state'], 'blocked_unhealthy')
        self.assertIs(result['healthy'], False)
        self.assertIs(result['broad_rollout_allowed'], False)
        self.assertEqual(result['blocked_reason_codes'], ['receipt_canary_mismatch'])
        self.assertEqual(result['broad_rollout_block_reason'], 'receipt_canary_mismatch')
        self.assertIs(result['receipt']['verified'], False)
        self.assertEqual(self.audit_rows()[-1]['outcome'], 'receipt_canary_mismatch')
        self.assertEqual(
            json.loads(self.upgrade_rows(canary_id)[0]['blocked_reasons_json'])[0]['code'],
            'receipt_canary_mismatch')

    def test_rollback_preview_blocks_broad_when_canary_drifts(self):
        plan_id, canary_id = self.setup_rollout()
        self.stage(plan_id)
        self.seed_delivery_receipt(canary_id)
        with self.no_live(), self.inference_patch():
            self.assertIs(b.verify_canary_upgrade(
                plan_id, 'alpha', canary_id, dry_run=False)['healthy'], True)
        parked = b.PROFILES / canary_id / 'gateway.parked'
        parked.unlink()
        before = snapshot_tree(self.root)
        with self.no_live():
            preview = b.rollback_canary_upgrade('alpha', canary_id, plan_id)
        self.assertIs(preview['dry_run'], True)
        self.assertIs(preview['applied'], False)
        self.assertIs(preview['canary_isolated'], False)
        self.assertIs(preview['broad_rollout_allowed'], False)
        self.assertEqual(preview['state'], 'verified_healthy')
        self.assertEqual(snapshot_tree(self.root), before)

    # ------------------------------------------------------------------ MCP catalog
    def test_mcp_catalog_includes_canary_upgrade_tools_schemas_and_tiers(self):
        tools = {tool.name: tool for tool in asyncio.run(b.mcp.list_tools())}
        self.assertEqual(len(tools), 118)
        names = (
            'stage_canary_upgrade', 'verify_canary_upgrade',
            'rollback_canary_upgrade', 'get_canary_upgrade_status',
        )
        for name in names:
            self.assertIn(name, tools)
            self.assertTrue(callable(getattr(b, name)))

        stage_schema = tools['stage_canary_upgrade'].inputSchema
        self.assertEqual(stage_schema['type'], 'object')
        stage_props = stage_schema['properties']
        self.assertEqual(stage_props['plan_id']['type'], 'string')
        self.assertEqual(stage_props['bot']['type'], 'string')
        self.assertEqual(stage_props['canary_id']['type'], 'string')
        self.assertEqual(stage_props['approved']['type'], 'boolean')
        self.assertIs(stage_props['approved']['default'], False)
        self.assertEqual(stage_props['expected_revision']['type'], 'string')
        self.assertEqual(stage_props['expected_revision']['default'], '')
        self.assertEqual(stage_props['dry_run']['type'], 'boolean')
        self.assertIs(stage_props['dry_run']['default'], True)
        self.assertEqual(stage_schema['required'], ['plan_id', 'bot', 'canary_id'])

        verify_schema = tools['verify_canary_upgrade'].inputSchema
        self.assertEqual(verify_schema['type'], 'object')
        verify_props = verify_schema['properties']
        self.assertEqual(verify_props['plan_id']['type'], 'string')
        self.assertEqual(verify_props['bot']['type'], 'string')
        self.assertEqual(verify_props['canary_id']['type'], 'string')
        self.assertEqual(verify_props['receipt_canary_id']['type'], 'string')
        self.assertEqual(verify_props['receipt_canary_id']['default'], '')
        self.assertEqual(verify_props['dry_run']['type'], 'boolean')
        self.assertIs(verify_props['dry_run']['default'], True)
        self.assertEqual(verify_schema['required'], ['plan_id', 'bot', 'canary_id'])

        rollback_schema = tools['rollback_canary_upgrade'].inputSchema
        self.assertEqual(rollback_schema['type'], 'object')
        rollback_props = rollback_schema['properties']
        self.assertEqual(rollback_props['bot']['type'], 'string')
        self.assertEqual(rollback_props['canary_id']['type'], 'string')
        self.assertEqual(rollback_props['plan_id']['type'], 'string')
        self.assertEqual(rollback_props['plan_id']['default'], '')
        self.assertEqual(rollback_props['reason']['type'], 'string')
        self.assertEqual(rollback_props['reason']['default'], '')
        self.assertEqual(rollback_props['dry_run']['type'], 'boolean')
        self.assertIs(rollback_props['dry_run']['default'], True)
        self.assertEqual(rollback_schema['required'], ['bot', 'canary_id'])

        status_schema = tools['get_canary_upgrade_status'].inputSchema
        self.assertEqual(status_schema['type'], 'object')
        status_props = status_schema['properties']
        self.assertEqual(status_props['bot']['type'], 'string')
        self.assertEqual(status_props['canary_id']['type'], 'string')
        self.assertEqual(status_schema['required'], ['bot', 'canary_id'])

        # Tier governance: stage=admin, verify/rollback=operate, status=read.
        plan_id, canary_id = self.setup_rollout()
        self.upgrade_policy(allowed_bots=['alpha', canary_id],
                            allowed_tiers=['read', 'operate'])
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: admin'):
            b.stage_canary_upgrade(plan_id, 'alpha', canary_id)
        self.upgrade_policy(allowed_bots=['alpha', canary_id], allowed_tiers=['read'])
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: operate'):
            b.verify_canary_upgrade(plan_id, 'alpha', canary_id)
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: operate'):
            b.rollback_canary_upgrade('alpha', canary_id, plan_id)
        allowed_status = b.get_canary_upgrade_status('alpha', canary_id)
        self.assertIs(allowed_status['policy_active'], True)
        self.assertIs(allowed_status['found'], False)
        self.upgrade_policy(allowed_bots=['alpha', canary_id], allowed_tiers=['operate'])
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: read'):
            b.get_canary_upgrade_status('alpha', canary_id)


# Reuse fixtures only, not inherited test cases.
for _base in (CloneCanaryTests, Wave1Tests):
    for _name in list(vars(_base)):
        if _name.startswith('test_') and _name not in CanaryUpgradeTests.__dict__:
            setattr(CanaryUpgradeTests, _name, None)
del CloneCanaryTests, Wave1Tests, _base


if __name__ == '__main__':
    unittest.main()
