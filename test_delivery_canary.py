"""HBH-10 delivery canary acceptance with disposable fixtures only."""
import asyncio
from contextlib import contextmanager
import json
import os
from pathlib import Path
import sqlite3
import stat
import unittest
from unittest import mock

from test_wave1 import Wave1Tests
import bridge as b
import delivery_canary as dc
import wave3


class DeliveryCanaryTests(Wave1Tests):
    @contextmanager
    def no_live(self):
        with (
            mock.patch.object(b, '_api', side_effect=AssertionError('live API call')),
            mock.patch.object(b.httpx, 'AsyncClient', side_effect=AssertionError('network client')),
            mock.patch.object(b.subprocess, 'run', side_effect=AssertionError('subprocess')),
            mock.patch.object(b.subprocess, 'Popen', side_effect=AssertionError('subprocess')),
            mock.patch.object(b, '_run_hermes', side_effect=AssertionError('hermes boundary')),
        ):
            yield

    def policy(self, **kwargs):
        super().policy(**kwargs)
        os.chmod(b.BASE, 0o700)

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

    def send_mock(self, **kwargs):
        return mock.patch.object(
            wave3, '_deliver_saved_output', new_callable=mock.AsyncMock, **kwargs)

    # ------------------------------------------------------------------
    # 1. Preview / apply send flow
    # ------------------------------------------------------------------
    def test_send_preview_default_writes_nothing(self):
        self.assertFalse(b.BASE.exists())
        before = self.snapshot()
        with self.send_mock(side_effect=AssertionError('send called')) as send, self.no_live():
            result = self.call(b.send_delivery_canary('alpha', 'local'))
        self.assertNotIn('audit', result)
        self.assertFalse(result['applied'])
        self.assertFalse(result['replayed'])
        self.assertEqual(result['execution_status'], 'planned')
        self.assertEqual(result['delivery_status'], 'not_sent')
        self.assertEqual(result['delivery']['status'], 'not_sent')
        self.assertFalse(result['delivery']['reconciled'])
        self.assertFalse(result['delivery']['delivery_verified'])
        self.assertEqual(result['delivery']['receipt_count'], 0)
        self.assertEqual(result['delivery']['reconciled_receipt_count'], 0)
        self.assertNotIn('receipt_id', result)
        self.assertIs(result['will_rerun_task'], False)
        self.assertIs(result['dry_run'], True)
        self.assertIs(result['would_send'], True)
        self.assertEqual(result['destination'], '[REDACTED]')
        self.assertEqual(result['content_length'], len(dc.DEFAULT_MESSAGE))
        self.assertTrue(result['canary_id'].startswith('canary-'))
        self.assertTrue(result['attempt_id'].startswith('attempt-'))
        self.assertEqual(result['execution']['execution_id'], result['canary_id'])
        self.assertEqual(result['execution']['execution_status'], 'planned')
        self.assertEqual(result['planned_attempt']['attempt_id'], result['attempt_id'])
        self.assertEqual(result['planned_attempt']['receipt_id'], result['delivery']['receipt_id'])
        self.assertEqual(result['planned_attempt']['kind'], 'initial')
        self.assertEqual(result['planned_attempt']['status'], 'pending')
        send.assert_not_called()
        self.assertFalse(b.BASE.exists())
        self.assertEqual(self.snapshot(), before)

    def test_send_preview_with_policy_unchanged_and_redacted(self):
        self.policy(allowed_destinations=['local'])
        before = self.snapshot()
        with self.send_mock(side_effect=AssertionError('send called')) as send, self.no_live():
            result = self.call(dc.send_delivery_canary(
                'alpha', 'local', message='secret Bearer abc123 sk-xyz token=tok'))
        self.assertEqual(result['execution_status'], 'planned')
        self.assertEqual(result['delivery_status'], 'not_sent')
        self.assertFalse(result['applied'])
        self.assertIs(result['will_rerun_task'], False)
        self.assertNotIn('abc123', json.dumps(result))
        self.assertNotIn('sk-xyz', json.dumps(result))
        self.assertNotIn('tok', json.dumps(result))
        send.assert_not_called()
        self.assertEqual(self.snapshot(), before)
        self.assertFalse((b.BASE / dc.STORE_NAME).exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

    def test_send_apply_creates_private_store_and_verified_receipt(self):
        self.policy(allowed_destinations=['discord:123'])
        with self.send_mock(return_value=dict(status='delivered')) as send, self.no_live():
            result = self.call(b.send_delivery_canary(
                'alpha', 'discord:123', message='  Hello canary  ', dry_run=False))
        self.assertEqual(send.call_count, 1)
        home, job, content, attempt_id = send.call_args.args
        self.assertEqual(home, self.home)
        self.assertEqual(content, 'Hello canary')
        self.assertEqual(job, dict(
            id=result['canary_id'], deliver='discord:123',
            execution_id=result['delivery']['attempt_id']))
        self.assertEqual(attempt_id, result['delivery']['attempt_id'])
        self.assertTrue(result['applied'])
        self.assertFalse(result['replayed'])
        self.assertEqual(result['execution_status'], 'completed')
        self.assertTrue(result['execution_success'])
        self.assertEqual(result['delivery_status'], 'delivered')
        self.assertTrue(result['delivery_verified'])
        self.assertEqual(result['receipt_count'], 1)
        self.assertEqual(result['reconciled_receipt_count'], 1)
        self.assertEqual(result['reconciled_receipt_id'], result['delivery']['receipt_id'])
        self.assertEqual(result['delivery']['status'], 'delivered')
        self.assertTrue(result['delivery']['reconciled'])
        self.assertEqual(result['delivery']['destination'], 'discord:[REDACTED]')
        self.assertIs(result['will_rerun_task'], False)
        self.assertEqual(result['audit']['action'], 'send_delivery_canary')
        self.assertEqual(result['audit']['outcome'], 'delivered')
        self.assertEqual(set(result['audit']), {'action', 'outcome', 'recorded_at'})
        self.assertNotIn('Hello canary', json.dumps(result))

        store = b.BASE / dc.STORE_NAME
        self.assertTrue(store.exists())
        self.assertEqual(stat.S_IMODE(store.lstat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(b.BASE.lstat().st_mode) & 0o022, 0)
        rows = self.audit_rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['action'], 'send_delivery_canary')
        self.assertEqual(rows[0]['tier'], 'operate')
        self.assertEqual(rows[0]['outcome'], 'delivered')
        self.assertEqual(rows[0]['error'], '')

        got = b.get_delivery_canary('alpha', result['canary_id'])
        self.assertTrue(got['found'])
        self.assertTrue(got['policy_active'])
        self.assertEqual(got['canary_id'], result['canary_id'])
        self.assertEqual(got['execution']['execution_id'], result['canary_id'])
        self.assertEqual(got['execution_status'], 'completed')
        self.assertTrue(got['execution_success'])
        self.assertEqual(got['delivery_status'], 'delivered')
        self.assertTrue(got['delivery_verified'])
        self.assertEqual(len(got['attempts']), 1)
        self.assertEqual(len(got['receipts']), 1)
        self.assertEqual(got['attempts'][0]['status'], 'delivered')
        self.assertEqual(got['receipts'][0]['status'], 'delivered')
        self.assertTrue(got['receipts'][0]['reconciled'])
        self.assertEqual(got['receipt_count'], 1)
        self.assertEqual(got['reconciled_receipt_count'], 1)
        self.assertEqual(got['reconciled_receipt_id'], got['receipts'][0]['receipt_id'])
        self.assertEqual(
            sum(1 for r in got['receipts'] if r['status'] == 'delivered' and r['reconciled']), 1)
        self.assertIs(got['will_rerun_task'], False)
        self.assertNotIn('content', got)
        self.assertNotIn('Hello canary', json.dumps(got))

        listing = b.get_delivery_canary('alpha')
        self.assertEqual(listing['count'], 1)
        self.assertEqual(listing['canaries'][0]['canary_id'], result['canary_id'])
        self.assertIs(listing['will_rerun_task'], False)

    def test_default_message_custom_redaction_and_bounds(self):
        self.assertEqual(dc.DEFAULT_MESSAGE, 'Hermes Bot Hub delivery canary')
        with self.send_mock(return_value=dict(status='delivered')) as send, self.no_live():
            blank = self.call(b.send_delivery_canary('alpha', 'local', message='   ', dry_run=False))
            self.assertEqual(send.call_args.args[2], dc.DEFAULT_MESSAGE)
            self.assertEqual(
                send.call_args.args[1]['deliver'], 'local')
            custom = self.call(b.send_delivery_canary(
                'alpha', 'local',
                message='custom Bearer abc123 sk-secret token=topsecret password=pw',
                dry_run=False))
            sent = send.call_args.args[2]
            self.assertEqual(send.call_count, 2)
        self.assertIn('[REDACTED]', sent)
        for secret in ('abc123', 'sk-secret', 'topsecret', 'pw'):
            self.assertNotIn(secret, sent)
            self.assertNotIn(secret, json.dumps(custom))
            self.assertNotIn(secret, json.dumps(b.get_delivery_canary('alpha')))
        audit_text = (b.BASE / 'audit.jsonl').read_text()
        for secret in ('abc123', 'sk-secret', 'topsecret', 'pw'):
            self.assertNotIn(secret, audit_text)
        with sqlite3.connect(b.BASE / dc.STORE_NAME) as db:
            content = db.execute(
                'SELECT content FROM canary_executions WHERE canary_id=?',
                (custom['canary_id'],)).fetchone()[0]
        self.assertIn('[REDACTED]', content)
        for secret in ('abc123', 'sk-secret', 'topsecret', 'pw'):
            self.assertNotIn(secret, content)
        preview = self.call(b.send_delivery_canary('alpha', 'local', message='a' * 1000))
        self.assertEqual(preview['content_length'], 1000)
        with self.assertRaisesRegex(b.BridgeError, 'at most 1000'):
            self.call(dc.send_delivery_canary('alpha', 'local', message='a' * 1001, dry_run=False))

    # ------------------------------------------------------------------
    # 2. Verification scenario, retries and in-flight refusals
    # ------------------------------------------------------------------
    def test_failed_send_then_verified_retry_preserves_execution(self):
        planted = 'retry-error Bearer abc123 sk-plantedsecret token=plantedtoken'
        with self.send_mock(side_effect=[
                dict(status='failed', error=planted),
                dict(status='delivered')]) as send, self.no_live():
            first = self.call(b.send_delivery_canary(
                'alpha', 'discord:123', message='saved canary content', dry_run=False))
            self.assertEqual(send.call_count, 1)
            self.assertEqual(first['execution_status'], 'completed')
            self.assertTrue(first['execution_success'])
            self.assertEqual(first['delivery_status'], 'failed')
            self.assertFalse(first['delivery_verified'])
            self.assertEqual(first['receipt_count'], 1)
            self.assertEqual(first['reconciled_receipt_count'], 0)
            self.assertIsNone(first['reconciled_receipt_id'])
            self.assertFalse(first['delivery']['reconciled'])
            self.assertEqual(first['audit']['outcome'], 'failed')
            self.assertFalse(first['will_rerun_task'])
            canary_id = first['canary_id']
            initial_attempt_id = first['delivery']['attempt_id']
            initial_receipt_id = first['delivery']['receipt_id']
            initial_execution = first['execution']
            for secret in ('abc123', 'sk-plantedsecret', 'plantedtoken'):
                self.assertNotIn(secret, json.dumps(first))
                self.assertNotIn(secret, (b.BASE / 'audit.jsonl').read_text())
            first_view = b.get_delivery_canary('alpha', canary_id)
            self.assertTrue(first_view['found'])
            self.assertTrue(first_view['execution_success'])
            self.assertFalse(first_view['delivery_verified'])
            self.assertEqual(len(first_view['attempts']), 1)
            self.assertEqual(len(first_view['receipts']), 1)
            self.assertEqual(first_view['attempts'][0]['status'], 'failed')
            self.assertEqual(first_view['receipts'][0]['status'], 'failed')
            self.assertFalse(first_view['receipts'][0]['reconciled'])
            store = b.BASE / dc.STORE_NAME
            with sqlite3.connect(store) as db:
                db.row_factory = sqlite3.Row
                execution_row_before = dict(db.execute(
                    'SELECT * FROM canary_executions WHERE canary_id=?',
                    (canary_id,)).fetchone())
            # The execution row records the canary message, not delivery state.
            self.assertEqual(
                execution_row_before['updated_at'], initial_execution['created_at'])
            store_before_preview = store.read_bytes()
            audit_before_preview = (b.BASE / 'audit.jsonl').read_bytes()

            preview = self.call(b.retry_delivery_canary('alpha', canary_id))
            self.assertEqual(send.call_count, 1)
            self.assertFalse(preview['applied'])
            self.assertFalse(preview['replayed'])
            self.assertIs(preview['will_rerun_task'], False)
            self.assertEqual(preview['prior_status'], 'failed')
            self.assertTrue(preview['dry_run'])
            self.assertTrue(preview['would_send'])
            self.assertEqual(preview['canary_id'], canary_id)
            self.assertEqual(preview['execution_id'], canary_id)
            self.assertNotEqual(preview['attempt_id'], initial_attempt_id)
            self.assertEqual(preview['planned_attempt']['kind'], 'retry')
            self.assertEqual(preview['planned_attempt']['status'], 'pending')
            self.assertEqual(preview['delivery']['status'], 'not_sent')
            self.assertFalse(preview['delivery']['delivery_verified'])
            self.assertFalse(preview['delivery']['reconciled'])
            self.assertEqual(preview['delivery']['reconciled_receipt_count'], 0)
            self.assertEqual(preview['execution'], initial_execution)
            self.assertNotIn('audit', preview)
            self.assertEqual(store.read_bytes(), store_before_preview)
            self.assertEqual(
                (b.BASE / 'audit.jsonl').read_bytes(), audit_before_preview)

            retried = self.call(b.retry_delivery_canary('alpha', canary_id, dry_run=False))
            self.assertEqual(send.call_count, 2)
            home, job, content, retry_attempt_id = send.call_args.args
            self.assertEqual(home, self.home)
            self.assertEqual(job, dict(
                id=canary_id, deliver='discord:123', execution_id=retry_attempt_id))
            self.assertEqual(content, 'saved canary content')
            self.assertNotEqual(retry_attempt_id, initial_attempt_id)
            self.assertTrue(retried['applied'])
            self.assertFalse(retried['replayed'])
            self.assertIs(retried['will_rerun_task'], False)
            self.assertEqual(retried['prior_status'], 'failed')
            self.assertEqual(retried['status'], 'delivered')
            self.assertEqual(retried['delivery_status'], 'delivered')
            self.assertTrue(retried['delivery_verified'])
            self.assertEqual(retried['execution_status'], 'completed')
            self.assertTrue(retried['execution_success'])
            self.assertEqual(retried['receipt_count'], 2)
            self.assertEqual(retried['reconciled_receipt_count'], 1)
            self.assertNotEqual(retried['reconciled_receipt_id'], initial_receipt_id)
            self.assertEqual(retried['delivery']['status'], 'delivered')
            self.assertTrue(retried['delivery']['reconciled'])
            self.assertEqual(retried['audit']['action'], 'retry_delivery_canary')
            self.assertEqual(retried['audit']['outcome'], 'delivered')
            self.assertEqual(retried['before'], dict(
                status='failed', delivery_status='failed', delivery_verified=False,
                receipt_count=1, reconciled_receipt_count=0, reconciled=False))
            self.assertEqual(retried['after'], dict(
                status='delivered', delivery_status='delivered', delivery_verified=True,
                receipt_count=2, reconciled_receipt_count=1, reconciled=True, error=''))
            self.assertEqual(retried['execution']['execution_id'], canary_id)
            self.assertEqual(retried['execution']['execution_status'], 'completed')
            self.assertEqual(retried['execution'], initial_execution)

            after_view = b.get_delivery_canary('alpha', canary_id)
            self.assertTrue(after_view['execution_success'])
            self.assertTrue(after_view['delivery_verified'])
            self.assertEqual(len(after_view['attempts']), 2)
            self.assertEqual(len(after_view['receipts']), 2)
            self.assertEqual(
                [a['status'] for a in after_view['attempts']], ['failed', 'delivered'])
            self.assertEqual(
                [r['status'] for r in after_view['receipts']], ['failed', 'delivered'])
            self.assertEqual(after_view['attempts'][0], first_view['attempts'][0])
            self.assertEqual(after_view['receipts'][0], first_view['receipts'][0])
            self.assertEqual(after_view['receipt_count'], 2)
            self.assertEqual(after_view['reconciled_receipt_count'], 1)
            self.assertEqual(
                after_view['reconciled_receipt_id'],
                after_view['receipts'][1]['receipt_id'])
            self.assertEqual(
                sum(1 for r in after_view['receipts']
                    if r['status'] == 'delivered' and r['reconciled']), 1)

            with sqlite3.connect(store) as db:
                db.row_factory = sqlite3.Row
                self.assertEqual(db.execute(
                    'SELECT COUNT(*) FROM canary_executions WHERE canary_id=?',
                    (canary_id,)).fetchone()[0], 1)
                execution_row_after = dict(db.execute(
                    'SELECT * FROM canary_executions WHERE canary_id=?',
                    (canary_id,)).fetchone())
                self.assertEqual(execution_row_after, execution_row_before)
                self.assertEqual(db.execute(
                    'SELECT COUNT(*) FROM canary_delivery_attempts WHERE canary_id=?',
                    (canary_id,)).fetchone()[0], 2)
                self.assertEqual(db.execute(
                    'SELECT COUNT(*) FROM canary_delivery_receipts WHERE canary_id=?',
                    (canary_id,)).fetchone()[0], 2)
                self.assertEqual(db.execute(
                    "SELECT COUNT(*) FROM canary_delivery_receipts "
                    "WHERE canary_id=? AND status='delivered' AND reconciled=1",
                    (canary_id,)).fetchone()[0], 1)
                initial = db.execute(
                    "SELECT status, reconciled FROM canary_delivery_receipts "
                    "WHERE receipt_id=?", (initial_receipt_id,)).fetchone()
                self.assertEqual(tuple(initial), ('failed', 0))

            store_before_repeat = store.read_bytes()
            audit_before_repeat = (b.BASE / 'audit.jsonl').read_bytes()
            repeated = self.call(b.retry_delivery_canary('alpha', canary_id, dry_run=False))
            self.assertEqual(repeated['code'], 'already_delivered')
            self.assertFalse(repeated['applied'])
            self.assertFalse(repeated['replayed'])
            self.assertIs(repeated['will_rerun_task'], False)
            self.assertTrue(repeated['delivery_verified'])
            self.assertEqual(repeated['reconciled_receipt_count'], 1)
            self.assertEqual(repeated['reconciled_receipt_id'], after_view['reconciled_receipt_id'])
            self.assertNotIn('audit', repeated)
            self.assertEqual(send.call_count, 2)
            self.assertEqual(store.read_bytes(), store_before_repeat)
            self.assertEqual((b.BASE / 'audit.jsonl').read_bytes(), audit_before_repeat)

    def test_unknown_exception_in_flight_and_missing_canary(self):
        with self.send_mock(side_effect=TimeoutError('uncertain Bearer abc123')) as send, self.no_live():
            sent = self.call(b.send_delivery_canary('alpha', 'local', dry_run=False))
            self.assertEqual(send.call_count, 1)
            self.assertEqual(sent['execution_status'], 'completed')
            self.assertTrue(sent['execution_success'])
            self.assertEqual(sent['delivery_status'], 'unknown')
            self.assertFalse(sent['delivery_verified'])
            self.assertEqual(sent['receipt_count'], 1)
            self.assertEqual(sent['reconciled_receipt_count'], 0)
            self.assertIsNone(sent['reconciled_receipt_id'])
            self.assertFalse(sent['delivery']['reconciled'])
            self.assertEqual(sent['audit']['outcome'], 'unknown')
            self.assertNotIn('abc123', json.dumps(sent))
            self.assertNotIn('abc123', (b.BASE / 'audit.jsonl').read_text())
            canary_id = sent['canary_id']
            store = b.BASE / dc.STORE_NAME
            store_before = store.read_bytes()
            audit_before = (b.BASE / 'audit.jsonl').read_bytes()
            for dry_run in (True, False):
                with self.subTest(phase='unknown', dry_run=dry_run):
                    blocked = self.call(
                        b.retry_delivery_canary('alpha', canary_id, dry_run=dry_run))
                    self.assertEqual(blocked['code'], 'delivery_in_flight')
                    self.assertIn('Reconcile', blocked['hint'])
                    self.assertFalse(blocked['applied'])
                    self.assertFalse(blocked['delivery_verified'])
                    self.assertIs(blocked['will_rerun_task'], False)
                    self.assertNotIn('audit', blocked)
            self.assertEqual(send.call_count, 1)
            self.assertEqual(store.read_bytes(), store_before)
            self.assertEqual((b.BASE / 'audit.jsonl').read_bytes(), audit_before)

        for status in ('pending', 'delivering'):
            with sqlite3.connect(store) as db:
                db.execute('UPDATE canary_delivery_attempts SET status=?', (status,))
                db.execute('UPDATE canary_delivery_receipts SET status=?', (status,))
            with self.send_mock(side_effect=AssertionError('send called')) as send2, self.no_live():
                for dry_run in (True, False):
                    with self.subTest(phase=status, dry_run=dry_run):
                        blocked = self.call(
                            b.retry_delivery_canary('alpha', canary_id, dry_run=dry_run))
                        self.assertEqual(blocked['code'], 'delivery_in_flight')
                        self.assertFalse(blocked['applied'])
                        self.assertIs(blocked['will_rerun_task'], False)
                send2.assert_not_called()
            with sqlite3.connect(store) as db:
                self.assertEqual(db.execute(
                    'SELECT COUNT(*) FROM canary_delivery_attempts WHERE canary_id=?',
                    (canary_id,)).fetchone()[0], 1)
                self.assertEqual(db.execute(
                    'SELECT COUNT(*) FROM canary_delivery_receipts WHERE canary_id=?',
                    (canary_id,)).fetchone()[0], 1)

        audit_before_missing = (b.BASE / 'audit.jsonl').read_bytes()
        with self.send_mock(side_effect=AssertionError('send called')) as send3, self.no_live():
            for dry_run in (True, False):
                with self.subTest(phase='missing', dry_run=dry_run):
                    missing = self.call(
                        b.retry_delivery_canary('alpha', 'canary-missing', dry_run=dry_run))
                    self.assertEqual(missing['code'], 'canary_not_found')
                    self.assertEqual(missing['error'], 'Canary not found')
                    self.assertFalse(missing['applied'])
                    self.assertIs(missing['will_rerun_task'], False)
                    self.assertNotIn('audit', missing)
            send3.assert_not_called()
        self.assertEqual((b.BASE / 'audit.jsonl').read_bytes(), audit_before_missing)

    def test_destination_policy_denied_on_send_and_retry(self):
        self.policy(allowed_destinations=['local'])
        before = self.snapshot()
        with self.send_mock(side_effect=AssertionError('send called')) as send, self.no_live():
            for dry_run in (True, False):
                with self.subTest(phase='send', dry_run=dry_run):
                    with self.assertRaisesRegex(b.BridgeError, 'Policy denies this destination'):
                        self.call(dc.send_delivery_canary(
                            'alpha', 'discord:123', dry_run=dry_run))
        send.assert_not_called()
        self.assertEqual(self.snapshot(), before)
        self.assertFalse((b.BASE / dc.STORE_NAME).exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

        self.policy(allowed_destinations=['discord:123'])
        with self.send_mock(return_value=dict(status='failed', error='rejected')) as send4:
            made = self.call(b.send_delivery_canary('alpha', 'discord:123', dry_run=False))
        canary_id = made['canary_id']
        self.policy(allowed_destinations=['local'])
        store = b.BASE / dc.STORE_NAME
        store_before = store.read_bytes()
        audit_before = (b.BASE / 'audit.jsonl').read_bytes()
        with self.send_mock(side_effect=AssertionError('send called')) as send5, self.no_live():
            for dry_run in (True, False):
                with self.subTest(phase='retry', dry_run=dry_run):
                    with self.assertRaisesRegex(b.BridgeError, 'Policy denies this destination'):
                        self.call(dc.retry_delivery_canary('alpha', canary_id, dry_run=dry_run))
            send5.assert_not_called()
        self.assertEqual(store.read_bytes(), store_before)
        self.assertEqual((b.BASE / 'audit.jsonl').read_bytes(), audit_before)

    def test_destination_policy_per_bot_send_and_retry(self):
        self.policy(
            allowed_bots=['alpha', 'beta'],
            allowed_destinations=['local'],
            bots={'alpha': {'allowed_destinations': ['discord:123']}})
        with self.send_mock(side_effect=AssertionError('send called')) as send, self.no_live():
            allowed = self.call(b.send_delivery_canary('alpha', 'discord:123'))
            self.assertEqual(allowed['execution_status'], 'planned')
            allowed_beta = self.call(b.send_delivery_canary('beta', 'local'))
            self.assertEqual(allowed_beta['execution_status'], 'planned')
            with self.assertRaisesRegex(b.BridgeError, 'Policy denies this destination'):
                self.call(dc.send_delivery_canary('alpha', 'local'))
            with self.assertRaisesRegex(b.BridgeError, 'Policy denies this destination'):
                self.call(dc.send_delivery_canary('beta', 'discord:123'))
        send.assert_not_called()
        with self.send_mock(return_value=dict(status='failed', error='rejected')) as send2:
            made = self.call(b.send_delivery_canary('alpha', 'discord:123', dry_run=False))
        canary_id = made['canary_id']
        self.policy(
            allowed_bots=['alpha', 'beta'],
            allowed_destinations=['local'],
            bots={'alpha': {'allowed_destinations': ['local']}})
        store = b.BASE / dc.STORE_NAME
        store_before = store.read_bytes()
        audit_before = (b.BASE / 'audit.jsonl').read_bytes()
        with self.send_mock(side_effect=AssertionError('send called')) as send3, self.no_live():
            for dry_run in (True, False):
                with self.assertRaisesRegex(b.BridgeError, 'Policy denies this destination'):
                    self.call(dc.retry_delivery_canary('alpha', canary_id, dry_run=dry_run))
            send3.assert_not_called()
        self.assertEqual(store.read_bytes(), store_before)
        self.assertEqual((b.BASE / 'audit.jsonl').read_bytes(), audit_before)

    # ------------------------------------------------------------------
    # 3. Idempotency
    # ------------------------------------------------------------------
    def test_request_id_replay_conflict_and_distinct(self):
        self.policy(allowed_destinations=['local', 'discord:123'])
        with self.send_mock(return_value=dict(status='delivered')) as send, self.no_live():
            first = self.call(b.send_delivery_canary(
                'alpha', 'local', message='same msg', request_id='req-1', dry_run=False))
            self.assertEqual(send.call_count, 1)
            self.assertTrue(first['applied'])
            self.assertFalse(first['replayed'])
            store = b.BASE / dc.STORE_NAME
            store_before_replay = store.read_bytes()
            audit_before_replay = (b.BASE / 'audit.jsonl').read_bytes()
            replay = self.call(b.send_delivery_canary(
                'alpha', 'local', message='same msg', request_id='req-1', dry_run=False))
            self.assertTrue(replay['applied'])
            self.assertTrue(replay['replayed'])
            self.assertEqual(replay['canary_id'], first['canary_id'])
            self.assertEqual(replay['delivery']['receipt_id'], first['delivery']['receipt_id'])
            self.assertTrue(replay['delivery_verified'])
            self.assertNotIn('audit', replay)
            self.assertEqual(send.call_count, 1)
            self.assertEqual(store.read_bytes(), store_before_replay)
            self.assertEqual((b.BASE / 'audit.jsonl').read_bytes(), audit_before_replay)
            for kwargs in (
                    dict(destination='local', message='different'),
                    dict(destination='discord:123', message='same msg')):
                with self.subTest(conflict=kwargs):
                    conflict = self.call(b.send_delivery_canary(
                        'alpha', kwargs['destination'], message=kwargs['message'],
                        request_id='req-1', dry_run=False))
                    self.assertEqual(conflict['status'], 'conflict')
                    self.assertEqual(conflict['code'], 'idempotency_key_conflict')
                    self.assertEqual(conflict['http_status'], 409)
                    self.assertFalse(conflict['applied'])
                    self.assertFalse(conflict['replayed'])
                    self.assertIs(conflict['will_rerun_task'], False)
                    self.assertNotIn('audit', conflict)
                    self.assertEqual(send.call_count, 1)
                    self.assertEqual(store.read_bytes(), store_before_replay)
                    self.assertEqual((b.BASE / 'audit.jsonl').read_bytes(), audit_before_replay)
                    with sqlite3.connect(store) as db:
                        rows = db.execute(
                            'SELECT canary_id, content, destination FROM canary_executions '
                            'WHERE bot=? AND request_id=?', ('alpha', 'req-1')).fetchall()
                    self.assertEqual(rows, [(first['canary_id'], 'same msg', 'local')])
            second = self.call(b.send_delivery_canary(
                'alpha', 'local', message='same msg', dry_run=False))
            third = self.call(b.send_delivery_canary(
                'alpha', 'local', message='same msg', dry_run=False))
            self.assertEqual(send.call_count, 3)
            self.assertNotEqual(second['canary_id'], third['canary_id'])
            self.assertNotEqual(second['canary_id'], first['canary_id'])
            self.assertNotEqual(second['delivery']['attempt_id'], first['delivery']['attempt_id'])
            self.assertNotEqual(second['delivery']['receipt_id'], first['delivery']['receipt_id'])
            with sqlite3.connect(store) as db:
                self.assertEqual(db.execute(
                    'SELECT COUNT(*) FROM canary_executions').fetchone()[0], 3)
            preview = self.call(b.send_delivery_canary(
                'alpha', 'local', request_id='a' * 255))
            self.assertEqual(preview['execution_status'], 'planned')
            self.assertEqual(preview['request_id'], 'a' * 255)

    # ------------------------------------------------------------------
    # 4. Policy / scope / security and input bounds
    # ------------------------------------------------------------------
    def test_operate_tier_required_and_read_allowed(self):
        with self.send_mock(return_value=dict(status='delivered')) as send, self.no_live():
            made = self.call(b.send_delivery_canary('alpha', 'local', dry_run=False))
        self.assertEqual(send.call_count, 1)
        canary_id = made['canary_id']
        store = b.BASE / dc.STORE_NAME
        store_before = store.read_bytes()
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        with self.send_mock(side_effect=AssertionError('send called')) as send2, self.no_live():
            with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: operate'):
                self.call(b.send_delivery_canary('alpha', 'local', dry_run=False))
            with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: operate'):
                self.call(b.retry_delivery_canary('alpha', canary_id, dry_run=False))
            send2.assert_not_called()
        self.assertEqual(store.read_bytes(), store_before)
        with sqlite3.connect(store) as db:
            self.assertEqual(db.execute(
                'SELECT COUNT(*) FROM canary_delivery_attempts').fetchone()[0], 1)
            self.assertEqual(db.execute(
                'SELECT COUNT(*) FROM canary_delivery_receipts').fetchone()[0], 1)
        rows = self.audit_rows()
        # The govern decorator records denied operate attempts as error audit rows;
        # delivery_canary itself wrote no canary store/send/success receipt.
        self.assertEqual(
            [r['action'] for r in rows[-2:]], ['send_delivery_canary', 'retry_delivery_canary'])
        self.assertTrue(all(r['outcome'] == 'error' for r in rows[-2:]))
        self.assertNotIn('local', json.dumps(rows[-2:]))
        audit_before_read = (b.BASE / 'audit.jsonl').read_bytes()
        with self.send_mock(side_effect=AssertionError('send called')) as send3, self.no_live():
            got = b.get_delivery_canary('alpha', canary_id)
            listing = b.get_delivery_canary('alpha')
            send3.assert_not_called()
        self.assertTrue(got['found'])
        self.assertTrue(got['policy_active'])
        self.assertTrue(got['execution_success'])
        self.assertTrue(got['delivery_verified'])
        self.assertEqual(listing['count'], 1)
        self.assertEqual(listing['canaries'][0]['canary_id'], canary_id)
        self.assertEqual((b.BASE / 'audit.jsonl').read_bytes(), audit_before_read)
        self.assertEqual(store.read_bytes(), store_before)

    def test_hidden_bot_cross_bot_and_invalid_policy(self):
        with self.send_mock(return_value=dict(status='delivered')) as send, self.no_live():
            beta_made = self.call(b.send_delivery_canary('beta', 'local', dry_run=False))
            alpha_made = self.call(b.send_delivery_canary('alpha', 'local', dry_run=False))
        self.assertEqual(send.call_count, 2)
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read', 'operate', 'admin'])
        self.assertEqual([r['name'] for r in b.list_bots()['bots']], ['alpha'])
        for canary_id in ('', beta_made['canary_id']):
            with self.subTest(canary_id=canary_id):
                with self.assertRaisesRegex(b.BridgeError, 'Policy denies access to this bot'):
                    b.get_delivery_canary('beta', canary_id)
        cross = b.get_delivery_canary('alpha', beta_made['canary_id'])
        self.assertFalse(cross['found'])
        self.assertEqual(cross['code'], 'canary_not_found')
        self.assertNotIn('delivery', cross)
        alpha_list = b.get_delivery_canary('alpha')
        self.assertEqual(alpha_list['count'], 1)
        self.assertEqual(alpha_list['canaries'][0]['canary_id'], alpha_made['canary_id'])
        with self.send_mock(side_effect=AssertionError('send called')) as send2, self.no_live():
            with self.assertRaisesRegex(b.BridgeError, 'Policy denies access to this bot'):
                self.call(b.send_delivery_canary('beta', 'local', dry_run=False))
            with self.assertRaisesRegex(b.BridgeError, 'Policy denies access to this bot'):
                self.call(b.retry_delivery_canary('beta', beta_made['canary_id'], dry_run=False))
            send2.assert_not_called()

        store = b.BASE / dc.STORE_NAME
        store_before = store.read_bytes()
        audit_before = (b.BASE / 'audit.jsonl').read_bytes()
        invalid_policies = [
            'not json',
            json.dumps({'allowed_bots': 'alpha'}),
            json.dumps({'allowed_bots': ['alpha'], 'allowed_tiers': 'read'}),
            json.dumps({'allowed_bots': ['alpha'], 'allowed_tiers': ['superuser']}),
            json.dumps({'allowed_bots': ['Bad Name']}),
            json.dumps({'allowed_bots': ['alpha'], 'allowed_destinations': 'local'}),
        ]
        with self.send_mock(side_effect=AssertionError('send called')) as send3, self.no_live():
            for raw in invalid_policies:
                (b.BASE / 'policy.json').write_text(raw)
                with self.subTest(invalid_policy=raw[:30]):
                    with self.assertRaisesRegex(
                            b.BridgeError, 'Invalid policy file; access denied'):
                        self.call(dc.send_delivery_canary('alpha', 'local', dry_run=False))
                    with self.assertRaisesRegex(
                            b.BridgeError, 'Invalid policy file; access denied'):
                        self.call(dc.retry_delivery_canary(
                            'alpha', alpha_made['canary_id'], dry_run=False))
                    with self.assertRaisesRegex(
                            b.BridgeError, 'Invalid policy file; access denied'):
                        dc.get_delivery_canary('alpha', alpha_made['canary_id'])
                    with self.assertRaisesRegex(
                            b.BridgeError, 'Invalid policy file; access denied'):
                        b.get_delivery_canary('alpha')
            send3.assert_not_called()
        self.assertEqual(store.read_bytes(), store_before)
        self.assertEqual((b.BASE / 'audit.jsonl').read_bytes(), audit_before)

    def test_secret_redaction_outputs_store_and_audit(self):
        env_secret = 'APIKEY-SECRET-0123456789'
        auth_secret = 'AUTHSECRET-auth-json-xyz'
        env_text = f'API_SERVER_KEY={env_secret}\n'
        auth_text = json.dumps({'token': auth_secret, 'password': 'authpw-secret'})
        (self.home / '.env').write_text(env_text)
        (self.home / 'auth.json').write_text(auth_text)
        message = ('Prompt result marker PLAINMARKER123 Bearer bearer-secret '
                   'sk-sksecret token=msgtok password=msgpw')
        destination = 'https://user:urlpass@example.com/hook?token=urltoken&api_key=urlkey'
        error = (f'failed API_SERVER_KEY={env_secret} token={auth_secret} '
                 'Bearer errsecret sk-errsecret token=errtok password=errpw')
        self.policy(allowed_destinations=[destination])
        with self.send_mock(side_effect=[
                dict(status='failed', error=error),
                dict(status='delivered')]) as send, self.no_live():
            first = self.call(b.send_delivery_canary(
                'alpha', destination, message=message, dry_run=False))
            self.assertEqual(send.call_count, 1)
            sent_content = send.call_args.args[2]
            self.assertEqual(send.call_args.args[1]['deliver'], destination)
            self.assertIn('[REDACTED]', sent_content)
            self.assertIn('PLAINMARKER123', sent_content)
            self.assertEqual(first['delivery']['destination'],
                             'https://[REDACTED]@example.com/[REDACTED]')
            got = b.get_delivery_canary('alpha', first['canary_id'])
            listing = b.get_delivery_canary('alpha')
            audit_text = (b.BASE / 'audit.jsonl').read_text()
            secrets = (
                env_secret, auth_secret, 'authpw-secret', 'urlpass', 'urltoken', 'urlkey',
                'bearer-secret', 'sk-sksecret', 'msgtok', 'msgpw', 'errsecret',
                'sk-errsecret', 'errtok', 'errpw',
            )
            output_secrets = secrets + ('PLAINMARKER123',)
            for secret in secrets:
                self.assertNotIn(secret, sent_content)
            for blob in (json.dumps(first), json.dumps(got), json.dumps(listing), audit_text):
                for secret in output_secrets:
                    self.assertNotIn(secret, blob)
            self.assertEqual(got['receipts'][0]['destination'],
                             'https://[REDACTED]@example.com/[REDACTED]')

            with sqlite3.connect(b.BASE / dc.STORE_NAME) as db:
                db.row_factory = sqlite3.Row
                execution = dict(db.execute(
                    'SELECT * FROM canary_executions WHERE canary_id=?',
                    (first['canary_id'],)).fetchone())
                attempt = dict(db.execute(
                    'SELECT * FROM canary_delivery_attempts WHERE canary_id=?',
                    (first['canary_id'],)).fetchone())
                receipt = dict(db.execute(
                    'SELECT * FROM canary_delivery_receipts WHERE canary_id=?',
                    (first['canary_id'],)).fetchone())
            # Raw destination stays only in the private 0600 store for retries.
            self.assertEqual(execution['destination'], destination)
            self.assertEqual(receipt['destination'], destination)
            for blob in (execution['content'], attempt['error'], receipt['error']):
                for secret in secrets:
                    self.assertNotIn(secret, blob)

            retried = self.call(b.retry_delivery_canary(
                'alpha', first['canary_id'], dry_run=False))
            self.assertEqual(send.call_count, 2)
            self.assertEqual(send.call_args.args[1]['deliver'], destination)
            self.assertEqual(send.call_args.args[2], sent_content)
            self.assertTrue(retried['delivery_verified'])
            self.assertEqual(retried['delivery']['destination'],
                             'https://[REDACTED]@example.com/[REDACTED]')
            got_after = b.get_delivery_canary('alpha', first['canary_id'])
            audit_after = (b.BASE / 'audit.jsonl').read_text()
            for blob in (json.dumps(retried), json.dumps(got_after), audit_after):
                for secret in output_secrets:
                    self.assertNotIn(secret, blob)
        self.assertEqual((self.home / '.env').read_text(), env_text)
        self.assertEqual((self.home / 'auth.json').read_text(), auth_text)

    def test_error_redacts_embedded_destination_userinfo(self):
        destination = 'https://user:urlpass@example.com/hook'
        error = f'failed POST {destination} Authorization: Bearer abc123'
        with self.send_mock(return_value=dict(status='failed', error=error)) as send, self.no_live():
            result = self.call(b.send_delivery_canary('alpha', destination, dry_run=False))
        self.assertEqual(send.call_count, 1)
        self.assertEqual(result['delivery']['status'], 'failed')
        self.assertNotIn('urlpass', json.dumps(result))
        self.assertNotIn('abc123', json.dumps(result))
        self.assertNotIn('urlpass', (b.BASE / 'audit.jsonl').read_text())
        self.assertNotIn('abc123', (b.BASE / 'audit.jsonl').read_text())
        got = b.get_delivery_canary('alpha', result['canary_id'])
        self.assertNotIn('urlpass', json.dumps(got))
        self.assertNotIn('urlpass', got['receipts'][0]['error'])
        with sqlite3.connect(b.BASE / dc.STORE_NAME) as db:
            error_row = db.execute(
                'SELECT error FROM canary_delivery_receipts WHERE canary_id=?',
                (result['canary_id'],)).fetchone()[0]
        self.assertNotIn('urlpass', error_row)

    def test_error_redacts_destination_with_userinfo_and_query_tokens(self):
        destination = (
            'https://user:urlpass@example.com/hook?token=urltoken&api_key=urlkey')
        error = f'failed POST {destination} Authorization: Bearer abc123 token=errtok'
        self.policy(allowed_destinations=[destination])
        with self.send_mock(return_value=dict(status='failed', error=error)) as send, self.no_live():
            result = self.call(b.send_delivery_canary('alpha', destination, dry_run=False))
        self.assertEqual(send.call_count, 1)
        secrets = ('urlpass', 'urltoken', 'urlkey', 'abc123', 'errtok', 'user')
        for secret in secrets:
            self.assertNotIn(secret, json.dumps(result))
            self.assertNotIn(secret, (b.BASE / 'audit.jsonl').read_text())
        got = b.get_delivery_canary('alpha', result['canary_id'])
        for blob in (json.dumps(got), got['attempts'][0]['error'], got['receipts'][0]['error']):
            for secret in secrets:
                self.assertNotIn(secret, blob)
        with sqlite3.connect(b.BASE / dc.STORE_NAME) as db:
            for table in ('canary_delivery_attempts', 'canary_delivery_receipts'):
                stored = db.execute(
                    f'SELECT error FROM {table} WHERE canary_id=?',
                    (result['canary_id'],)).fetchone()[0]
                for secret in secrets:
                    self.assertNotIn(secret, stored)

        # Stored/legacy error rows are redacted again on read.
        raw_error = f'legacy failure {destination} Bearer rawerrsecret'
        with sqlite3.connect(b.BASE / dc.STORE_NAME) as db:
            db.execute(
                'UPDATE canary_delivery_attempts SET error=? WHERE canary_id=?',
                (raw_error, result['canary_id']))
            db.execute(
                'UPDATE canary_delivery_receipts SET error=? WHERE canary_id=?',
                (raw_error, result['canary_id']))
        reread = b.get_delivery_canary('alpha', result['canary_id'])
        for blob in (
                json.dumps(reread), reread['attempts'][0]['error'],
                reread['receipts'][0]['error']):
            for secret in secrets + ('rawerrsecret',):
                self.assertNotIn(secret, blob)

    def test_webhook_destination_display_redaction(self):
        for destination, secret in (
            ('https://hooks.slack.com/services/T000/B000/slacktoken-secret', 'slacktoken-secret'),
            ('https://discord.com/api/webhooks/123456/discordtoken-secret', 'discordtoken-secret'),
        ):
            display = dc._display_destination(destination)
            self.assertNotIn(secret, display)
            with self.send_mock(side_effect=AssertionError('send called')), self.no_live():
                preview = self.call(b.send_delivery_canary('alpha', destination))
            self.assertNotIn(secret, json.dumps(preview))
            self.assertEqual(preview['destination'], display)

    def test_input_validation_bounds_types_and_bools(self):
        self.assertFalse(b.BASE.exists())
        before = self.snapshot()
        with self.send_mock(side_effect=AssertionError('send called')) as send, self.no_live():
            for bad in (0, 1, 'true', None, []):
                with self.subTest(dry_run=bad):
                    with self.assertRaisesRegex(b.BridgeError, 'dry_run must be a boolean'):
                        self.call(dc.send_delivery_canary('alpha', 'local', dry_run=bad))
            for bad in (123, None, True, 'a' * 256, 'a b', 'a\nb', 'cafe\u00e9', 'x\x7f'):
                with self.subTest(request_id=bad):
                    with self.assertRaisesRegex(b.BridgeError, 'request_id'):
                        self.call(dc.send_delivery_canary(
                            'alpha', 'local', request_id=bad, dry_run=False))
            for bad in (None, 123, [], {}, True):
                with self.subTest(message=bad):
                    with self.assertRaisesRegex(b.BridgeError, 'message'):
                        self.call(dc.send_delivery_canary(
                            'alpha', 'local', message=bad, dry_run=False))
            with self.assertRaisesRegex(b.BridgeError, 'at most 1000'):
                self.call(dc.send_delivery_canary(
                    'alpha', 'local', message='a' * 1001, dry_run=False))
            for bad in (None, 123, [], True, '', '   ', 'x' * 513):
                with self.subTest(destination=bad):
                    with self.assertRaisesRegex(b.BridgeError, 'destination'):
                        self.call(dc.send_delivery_canary(
                            'alpha', bad, dry_run=False))
            for bad in (None, 123, '', 'default', 'bad bot', '../alpha', 'ghost'):
                with self.subTest(bot=bad):
                    with self.assertRaises(b.BridgeError):
                        self.call(dc.send_delivery_canary(bad, 'local'))
            bad_ids = [None, True, 123, '-bad', '.bad', 'a/b', 'a b', 'cafe\u00e9', 'a' * 256]
            for bad in bad_ids:
                with self.subTest(canary_id=bad):
                    with self.assertRaisesRegex(b.BridgeError, 'Invalid canary_id'):
                        dc.get_delivery_canary('alpha', bad)
                    with self.assertRaisesRegex(b.BridgeError, 'Invalid canary_id'):
                        self.call(dc.retry_delivery_canary('alpha', bad))
            with self.assertRaisesRegex(b.BridgeError, 'Invalid canary_id'):
                self.call(dc.retry_delivery_canary('alpha', ''))
            with self.assertRaisesRegex(b.BridgeError, 'dry_run must be a boolean'):
                self.call(dc.retry_delivery_canary('alpha', 'canary-valid', dry_run=0))
            send.assert_not_called()
        self.assertFalse(b.BASE.exists())
        self.assertEqual(self.snapshot(), before)

    # ------------------------------------------------------------------
    # 5. Store trust
    # ------------------------------------------------------------------
    def test_store_symlink_hardlink_malformed_and_schema_fail_closed(self):
        with self.send_mock(return_value=dict(status='delivered')) as send, self.no_live():
            made = self.call(dc.send_delivery_canary('alpha', 'local', dry_run=False))
        self.assertEqual(send.call_count, 1)
        canary_id = made['canary_id']
        store = b.BASE / dc.STORE_NAME
        original = store.read_bytes()
        external = self.root / 'external-canary.db'
        external.write_bytes(original)

        store.unlink()
        store.symlink_to(external)
        with self.send_mock(side_effect=AssertionError('send called')) as send2, self.no_live():
            with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
                dc.get_delivery_canary('alpha')
            with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
                dc.get_delivery_canary('alpha', canary_id)
            with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
                self.call(dc.send_delivery_canary('alpha', 'local', dry_run=False))
            with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
                self.call(dc.send_delivery_canary(
                    'alpha', 'local', request_id='req', dry_run=True))
            with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
                self.call(dc.retry_delivery_canary('alpha', canary_id, dry_run=False))
            send2.assert_not_called()
        store.unlink()

        hardlink = self.root / 'hardlink-canary.db'
        hardlink.write_bytes(original)
        os.link(hardlink, store)
        with self.send_mock(side_effect=AssertionError('send called')) as send3, self.no_live():
            with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
                dc.get_delivery_canary('alpha')
            with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
                self.call(dc.send_delivery_canary('alpha', 'local', dry_run=False))
            with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
                self.call(dc.retry_delivery_canary('alpha', canary_id, dry_run=False))
            send3.assert_not_called()
        store.unlink()
        hardlink.unlink()

        malformed = b'not a sqlite database'
        store.write_bytes(malformed)
        os.chmod(store, 0o600)
        with self.send_mock(side_effect=AssertionError('send called')) as send4, self.no_live():
            with self.assertRaisesRegex(b.BridgeError, 'SQLite|store|schema'):
                dc.get_delivery_canary('alpha')
            with self.assertRaisesRegex(b.BridgeError, 'SQLite|store|schema'):
                self.call(dc.send_delivery_canary('alpha', 'local', dry_run=False))
            with self.assertRaisesRegex(b.BridgeError, 'SQLite|store|schema'):
                self.call(dc.retry_delivery_canary('alpha', canary_id, dry_run=False))
            send4.assert_not_called()
        self.assertEqual(store.read_bytes(), malformed)

        store.unlink()
        with sqlite3.connect(store) as db:
            db.execute('CREATE TABLE other (value TEXT)')
        os.chmod(store, 0o600)
        with self.assertRaisesRegex(b.BridgeError, 'schema'):
            dc.get_delivery_canary('alpha')

        store.unlink()
        store.write_bytes(original)
        os.chmod(store, 0o600)
        sidecar = Path(str(store) + '-wal')
        sidecar.symlink_to(self.root / 'dangling-wal')
        with self.send_mock(side_effect=AssertionError('send called')) as send5, self.no_live():
            with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
                dc.get_delivery_canary('alpha')
            with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
                self.call(dc.send_delivery_canary('alpha', 'local', dry_run=False))
            send5.assert_not_called()
        sidecar.unlink()

    def test_untrusted_base_directory_refused(self):
        external = self.root / 'external-base'
        external.mkdir()
        b.BASE.symlink_to(external, target_is_directory=True)
        with self.send_mock(side_effect=AssertionError('send called')) as send, self.no_live():
            with self.assertRaisesRegex(b.BridgeError, 'untrusted directory'):
                self.call(dc.send_delivery_canary('alpha', 'local', dry_run=False))
            with self.assertRaisesRegex(b.BridgeError, 'untrusted directory'):
                dc.get_delivery_canary('alpha')
            send.assert_not_called()
        self.assertEqual(list(external.iterdir()), [])
        b.BASE.unlink()

        b.BASE.mkdir()
        os.chmod(b.BASE, 0o777)
        with self.send_mock(side_effect=AssertionError('send called')) as send2, self.no_live():
            with self.assertRaisesRegex(b.BridgeError, 'untrusted directory'):
                self.call(dc.send_delivery_canary('alpha', 'local', dry_run=False))
            with self.assertRaisesRegex(b.BridgeError, 'untrusted directory'):
                dc.get_delivery_canary('alpha')
            send2.assert_not_called()
        os.chmod(b.BASE, 0o700)
        self.assertFalse((b.BASE / dc.STORE_NAME).exists())
        b.BASE.rmdir()
        b.BASE.write_text('not a directory')
        with self.send_mock(side_effect=AssertionError('send called')) as send3, self.no_live():
            with self.assertRaisesRegex(b.BridgeError, 'untrusted directory'):
                self.call(dc.send_delivery_canary('alpha', 'local', dry_run=False))
            with self.assertRaisesRegex(b.BridgeError, 'untrusted directory'):
                dc.get_delivery_canary('alpha')
            send3.assert_not_called()
        b.BASE.unlink()

    def test_store_permissions_sidecar_and_fchmod_fail_closed(self):
        self.policy(allowed_destinations=['local'])
        with self.send_mock(return_value=dict(status='failed', error='failed')) as send, self.no_live():
            made = self.call(b.send_delivery_canary('alpha', 'local', dry_run=False))
        self.assertEqual(send.call_count, 1)
        canary_id = made['canary_id']
        store = b.BASE / dc.STORE_NAME
        original = store.read_bytes()

        os.chmod(b.BASE, 0o755)
        try:
            with self.send_mock(side_effect=AssertionError('send called')) as send2, self.no_live():
                with self.assertRaisesRegex(b.BridgeError, 'untrusted directory'):
                    dc.get_delivery_canary('alpha')
                with self.assertRaisesRegex(b.BridgeError, 'untrusted directory'):
                    self.call(dc.send_delivery_canary('alpha', 'local', dry_run=False))
                with self.assertRaisesRegex(b.BridgeError, 'untrusted directory'):
                    self.call(dc.retry_delivery_canary('alpha', canary_id, dry_run=False))
                send2.assert_not_called()
        finally:
            os.chmod(b.BASE, 0o700)

        os.chmod(store, 0o640)
        try:
            with self.send_mock(side_effect=AssertionError('send called')) as send3, self.no_live():
                with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
                    dc.get_delivery_canary('alpha')
                with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
                    self.call(dc.send_delivery_canary('alpha', 'local', dry_run=False))
                with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
                    self.call(dc.retry_delivery_canary('alpha', canary_id, dry_run=False))
                send3.assert_not_called()
        finally:
            os.chmod(store, 0o600)

        store.unlink()
        sidecar = Path(str(store) + '-wal')
        sidecar.symlink_to(self.root / 'missing-wal')
        try:
            with self.send_mock(side_effect=AssertionError('send called')) as send4, self.no_live():
                with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
                    self.call(dc.send_delivery_canary('alpha', 'local', dry_run=False))
                send4.assert_not_called()
        finally:
            sidecar.unlink()
            store.write_bytes(original)
            os.chmod(store, 0o600)

        with mock.patch.object(dc.os, 'fchmod', side_effect=OSError('denied')):
            with self.send_mock(side_effect=AssertionError('send called')) as send5, self.no_live():
                with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
                    self.call(dc.send_delivery_canary('alpha', 'local', dry_run=False))
                send5.assert_not_called()
        self.assertEqual(store.read_bytes(), original)

    def test_retry_tampered_payload_bounded_and_redacted(self):
        self.policy(allowed_destinations=['local'])
        with self.send_mock(return_value=dict(status='failed', error='failed')) as send, self.no_live():
            one = self.call(b.send_delivery_canary('alpha', 'local', message='one', dry_run=False))
            two = self.call(b.send_delivery_canary('alpha', 'local', message='two', dry_run=False))
        self.assertEqual(send.call_count, 2)
        store = b.BASE / dc.STORE_NAME
        tampered = 'tampered Bearer storetok sk-storesecret token=storetoken'
        huge_error = 'Bearer ' + 'B' * 10000
        with sqlite3.connect(store) as db:
            db.execute(
                'UPDATE canary_executions SET content=? WHERE canary_id=?',
                (tampered, one['canary_id']))
            db.execute(
                'UPDATE canary_delivery_attempts SET error=? WHERE canary_id=?',
                (huge_error, one['canary_id']))
            db.execute(
                'UPDATE canary_delivery_receipts SET error=? WHERE canary_id=?',
                (huge_error, one['canary_id']))
            db.execute(
                'UPDATE canary_executions SET destination=?, content=? WHERE canary_id=?',
                ('x' * 10000, 'y' * 10000, two['canary_id']))
            db.execute(
                'UPDATE canary_delivery_receipts SET destination=? WHERE canary_id=?',
                ('x' * 10000, two['canary_id']))
        got_one = b.get_delivery_canary('alpha', one['canary_id'])
        self.assertLessEqual(len(got_one['attempts'][0]['error']), 300)
        self.assertLessEqual(len(got_one['receipts'][0]['error']), 300)
        self.assertNotIn('BBBBBBBB', json.dumps(got_one))
        self.assertNotIn('storetok', json.dumps(got_one))

        with self.send_mock(return_value=dict(status='delivered')) as send2, self.no_live():
            retried = self.call(b.retry_delivery_canary(
                'alpha', one['canary_id'], dry_run=False))
            self.assertEqual(send2.call_count, 1)
            sent_content = send2.call_args.args[2]
            for secret in ('storetok', 'sk-storesecret', 'storetoken'):
                self.assertNotIn(secret, sent_content)
                self.assertNotIn(secret, json.dumps(retried))
            self.assertIn('[REDACTED]', sent_content)
        self.assertTrue(retried['delivery_verified'])

        got_two = b.get_delivery_canary('alpha', two['canary_id'])
        self.assertLessEqual(len(json.dumps(got_two)), 4000)
        self.assertLessEqual(len(got_two['receipts'][0]['destination']), 200)
        with self.send_mock(side_effect=AssertionError('send called')) as send3, self.no_live():
            for dry_run in (True, False):
                with self.assertRaisesRegex(b.BridgeError, 'Canary destination is unavailable'):
                    self.call(dc.retry_delivery_canary(
                        'alpha', two['canary_id'], dry_run=dry_run))
            with sqlite3.connect(store) as db:
                db.execute(
                    'UPDATE canary_executions SET destination=? WHERE canary_id=?',
                    ('local', two['canary_id']))
                db.execute(
                    'UPDATE canary_executions SET content=? WHERE canary_id=?',
                    ('z' * 1001, two['canary_id']))
            for dry_run in (True, False):
                with self.assertRaisesRegex(b.BridgeError, 'Canary content is unavailable'):
                    self.call(dc.retry_delivery_canary(
                        'alpha', two['canary_id'], dry_run=dry_run))
            send3.assert_not_called()

    def test_event_history_bounded_and_reconciled_receipt_preserved(self):
        with self.send_mock(return_value=dict(status='delivered')) as send, self.no_live():
            made = self.call(b.send_delivery_canary('alpha', 'local', dry_run=False))
        self.assertEqual(send.call_count, 1)
        canary_id = made['canary_id']
        with sqlite3.connect(b.BASE / dc.STORE_NAME) as db:
            for index in range(dc.MAX_EVENTS + 5):
                db.execute(
                    'INSERT INTO canary_delivery_attempts '
                    '(attempt_id, canary_id, bot, kind, status, error, created_at, finished_at) '
                    'VALUES (?,?,?,?,?,?,?,?)',
                    (f'extra-attempt-{index}', canary_id, 'alpha', 'retry', 'failed', '',
                     '2026-01-01T00:00:00Z', ''))
                db.execute(
                    'INSERT INTO canary_delivery_receipts '
                    '(receipt_id, canary_id, attempt_id, bot, destination, status, error, '
                    'reconciled, created_at, finished_at) VALUES (?,?,?,?,?,?,?,?,?,?)',
                    (f'extra-receipt-{index}', canary_id, f'extra-attempt-{index}', 'alpha',
                     'local', 'failed', '', 0, '2026-01-01T00:00:00Z', ''))
        got = b.get_delivery_canary('alpha', canary_id)
        self.assertLessEqual(len(got['attempts']), dc.MAX_EVENTS)
        self.assertLessEqual(len(got['receipts']), dc.MAX_EVENTS)
        self.assertTrue(got['delivery_verified'])
        self.assertEqual(got['reconciled_receipt_count'], 1)
        self.assertIsNotNone(got['reconciled_receipt'])
        with self.send_mock(side_effect=AssertionError('send called')) as send2, self.no_live():
            blocked = self.call(dc.retry_delivery_canary('alpha', canary_id, dry_run=False))
            self.assertEqual(blocked['code'], 'already_delivered')
            send2.assert_not_called()

    def test_concurrent_retry_and_idempotency_send_once(self):
        with self.send_mock(return_value=dict(status='failed', error='failed')) as send, self.no_live():
            made = self.call(b.send_delivery_canary('alpha', 'local', dry_run=False))
        self.assertEqual(send.call_count, 1)
        calls = []

        async def slow_deliver(home, job, content, attempt_id):
            calls.append((job, content, attempt_id))
            await asyncio.sleep(0.05)
            return dict(status='delivered')

        async def retry_both():
            return await asyncio.gather(
                b.retry_delivery_canary('alpha', made['canary_id'], dry_run=False),
                b.retry_delivery_canary('alpha', made['canary_id'], dry_run=False),
            )
        with mock.patch.object(wave3, '_deliver_saved_output', new=slow_deliver), self.no_live():
            results = self.call(retry_both())
        self.assertEqual(len(calls), 1)
        self.assertEqual(
            sorted([bool(r.get('applied')) for r in results]), [False, True])
        self.assertIn(
            'delivery_in_flight', [r.get('code') for r in results])
        with sqlite3.connect(b.BASE / dc.STORE_NAME) as db:
            self.assertEqual(db.execute(
                'SELECT COUNT(*) FROM canary_delivery_receipts WHERE canary_id=?',
                (made['canary_id'],)).fetchone()[0], 2)
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM canary_delivery_receipts "
                "WHERE canary_id=? AND status='delivered' AND reconciled=1",
                (made['canary_id'],)).fetchone()[0], 1)

        send_calls = []

        async def slow_send(home, job, content, attempt_id):
            send_calls.append((job, content, attempt_id))
            await asyncio.sleep(0.05)
            return dict(status='delivered')

        async def send_both():
            return await asyncio.gather(
                b.send_delivery_canary(
                    'alpha', 'local', message='same', request_id='concurrent-req',
                    dry_run=False),
                b.send_delivery_canary(
                    'alpha', 'local', message='same', request_id='concurrent-req',
                    dry_run=False),
            )
        with mock.patch.object(wave3, '_deliver_saved_output', new=slow_send), self.no_live():
            sent = self.call(send_both())
        self.assertEqual(len(send_calls), 1)
        self.assertEqual(sent[0]['canary_id'], sent[1]['canary_id'])
        self.assertEqual(sorted([bool(r.get('replayed')) for r in sent]), [False, True])
        with sqlite3.connect(b.BASE / dc.STORE_NAME) as db:
            self.assertEqual(db.execute(
                'SELECT COUNT(*) FROM canary_executions WHERE bot=? AND request_id=?',
                ('alpha', 'concurrent-req')).fetchone()[0], 1)

    # ------------------------------------------------------------------
    # 6. Read-only invariants, bounded list and MCP catalog
    # ------------------------------------------------------------------
    def test_preview_and_get_no_mutation_no_live_calls(self):
        before = self.snapshot()
        with self.send_mock(side_effect=AssertionError('send called')) as send, self.no_live():
            preview = self.call(b.send_delivery_canary('alpha', 'local', message='preview'))
            listing = b.get_delivery_canary('alpha')
            missing = b.get_delivery_canary('alpha', 'canary-missing')
            retry_missing = self.call(b.retry_delivery_canary('alpha', 'canary-missing'))
            send.assert_not_called()
        self.assertEqual(preview['execution_status'], 'planned')
        self.assertEqual(preview['delivery_status'], 'not_sent')
        self.assertFalse(preview['applied'])
        self.assertIs(preview['will_rerun_task'], False)
        self.assertTrue(listing['policy_active'] is False)
        self.assertEqual(listing['count'], 0)
        self.assertEqual(listing['canaries'], [])
        self.assertIs(listing['will_rerun_task'], False)
        self.assertFalse(missing['found'])
        self.assertEqual(missing['code'], 'canary_not_found')
        self.assertEqual(retry_missing['code'], 'canary_not_found')
        self.assertIs(retry_missing['will_rerun_task'], False)
        self.assertFalse(b.BASE.exists())
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.native_mock.call_count, 0)

        self.policy(allowed_destinations=['local'])
        policy_before = self.snapshot()
        with self.send_mock(side_effect=AssertionError('send called')) as send2, self.no_live():
            preview2 = self.call(b.send_delivery_canary('alpha', 'local'))
            listing2 = b.get_delivery_canary('alpha')
            send2.assert_not_called()
        self.assertTrue(preview2['policy_active'])
        self.assertEqual(preview2['execution_status'], 'planned')
        self.assertTrue(listing2['policy_active'])
        self.assertEqual(listing2['count'], 0)
        self.assertEqual(self.snapshot(), policy_before)
        self.assertFalse((b.BASE / dc.STORE_NAME).exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

    def test_get_list_bounded_and_read_only(self):
        self.assertEqual(dc.MAX_LIST, 50)
        with self.send_mock(return_value=dict(status='delivered')) as send, self.no_live():
            made = []
            for index in range(51):
                result = self.call(b.send_delivery_canary(
                    'alpha', 'local', message=f'canary {index}', dry_run=False))
                made.append(result['canary_id'])
            self.assertEqual(send.call_count, 51)
        store = b.BASE / dc.STORE_NAME
        snapshot_before = self.snapshot()
        audit_before = (b.BASE / 'audit.jsonl').read_bytes()
        with self.send_mock(side_effect=AssertionError('send called')) as send2, self.no_live():
            listing = b.get_delivery_canary('alpha')
            specific = b.get_delivery_canary('alpha', made[-1])
            missing = b.get_delivery_canary('alpha', 'canary-doesnotexist')
            beta_listing = b.get_delivery_canary('beta')
            send2.assert_not_called()
        self.assertEqual(listing['count'], 50)
        self.assertEqual(len(listing['canaries']), 50)
        ids = [item['canary_id'] for item in listing['canaries']]
        self.assertEqual(len(set(ids)), 50)
        self.assertIn(made[-1], ids)
        self.assertNotIn(made[0], ids)
        self.assertIs(listing['will_rerun_task'], False)
        for item in listing['canaries']:
            self.assertTrue(item['execution_success'])
            self.assertTrue(item['delivery_verified'])
            self.assertEqual(item['reconciled_receipt_count'], 1)
            self.assertNotIn('content', item)
        self.assertTrue(specific['found'])
        self.assertEqual(specific['canary_id'], made[-1])
        self.assertTrue(specific['execution_success'])
        self.assertTrue(specific['delivery_verified'])
        self.assertEqual(specific['reconciled_receipt_count'], 1)
        self.assertEqual(
            specific['reconciled_receipt_id'], specific['receipts'][0]['receipt_id'])
        self.assertFalse(missing['found'])
        self.assertEqual(missing['code'], 'canary_not_found')
        self.assertEqual(beta_listing['count'], 0)
        self.assertEqual(self.snapshot(), snapshot_before)
        self.assertEqual((b.BASE / 'audit.jsonl').read_bytes(), audit_before)
        self.assertTrue(store.exists())

    def test_mcp_catalog_and_canary_schemas(self):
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
        for name in ('send_delivery_canary', 'retry_delivery_canary', 'get_delivery_canary',
                     'ingest_gateway_heartbeat_observation', 'get_external_heartbeat_status',
                     'add_kanban_dependency', 'remove_kanban_dependency', 'request_kanban_review',
                     'record_kanban_review_receipt', 'complete_kanban_card',
                     'get_kanban_card_review'):
            self.assertIn(name, tools)
            self.assertTrue(callable(getattr(b, name)))
        send_schema = tools['send_delivery_canary'].input_schema
        self.assertEqual(send_schema['type'], 'object')
        send_props = send_schema['properties']
        self.assertEqual(send_props['bot']['type'], 'string')
        self.assertEqual(send_props['destination']['type'], 'string')
        self.assertEqual(send_props['message']['type'], 'string')
        self.assertEqual(send_props['message']['default'], '')
        self.assertEqual(send_props['request_id']['type'], 'string')
        self.assertEqual(send_props['request_id']['default'], '')
        self.assertEqual(send_props['dry_run']['type'], 'boolean')
        self.assertIs(send_props['dry_run']['default'], True)
        self.assertEqual(send_schema['required'], ['bot', 'destination'])

        retry_schema = tools['retry_delivery_canary'].input_schema
        retry_props = retry_schema['properties']
        self.assertEqual(retry_props['bot']['type'], 'string')
        self.assertEqual(retry_props['canary_id']['type'], 'string')
        self.assertEqual(retry_props['dry_run']['type'], 'boolean')
        self.assertIs(retry_props['dry_run']['default'], True)
        self.assertEqual(retry_schema['required'], ['bot', 'canary_id'])

        get_schema = tools['get_delivery_canary'].input_schema
        get_props = get_schema['properties']
        self.assertEqual(get_props['bot']['type'], 'string')
        self.assertEqual(get_props['canary_id']['type'], 'string')
        self.assertEqual(get_props['canary_id']['default'], '')
        self.assertEqual(get_schema['required'], ['bot'])

        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: operate'):
            self.call(b.send_delivery_canary('alpha', 'local'))
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: operate'):
            self.call(b.retry_delivery_canary('alpha', 'canary-missing'))
        allowed = b.get_delivery_canary('alpha')
        self.assertTrue(allowed['policy_active'])
        self.assertEqual(allowed['count'], 0)


# Reuse fixture methods, not inherited test cases.
for _name in list(vars(Wave1Tests)):
    if _name.startswith('test_') and _name not in DeliveryCanaryTests.__dict__:
        setattr(DeliveryCanaryTests, _name, None)
del Wave1Tests


if __name__ == '__main__':
    unittest.main()
