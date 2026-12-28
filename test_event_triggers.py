"""HBH-09 acceptance: approved signed event trigger configuration and simulation.

All tests use disposable temporary profiles, synthetic secrets and mocked or
local-only runtime boundaries. They never touch live fleet profiles, gateways,
credentials or databases.
"""
import asyncio
import hashlib
import hmac
import json
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
import unittest
from unittest import mock

import bridge as b
import event_triggers as et
import wave1 as w
import wave3 as v


MISSING = object()


class EventTriggerTests(unittest.TestCase):
    SECRET = 'SYNTHETIC_WEBHOOK_SECRET_0001'
    OTHER_SECRET = 'SYNTHETIC_WEBHOOK_SECRET_9999'
    PROFILE_SECRET = 'SYNTHETIC_PROFILE_WEBHOOK_SECRET_0002'
    SIXTEEN_SECRET = 'SIXTEEN_CHARS_16'

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='bot-hub-event-triggers-')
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
        for key in (
            'WEBHOOK_SECRET', 'OTHER_WEBHOOK_SECRET',
            'PROFILE_WEBHOOK_SECRET', 'BETA_WEBHOOK_SECRET',
        ):
            os.environ.pop(key, None)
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
        for name in ('run', 'Popen', 'check_output'):
            patch = mock.patch.object(
                b.subprocess, name,
                side_effect=AssertionError('Unexpected subprocess call'),
            )
            mock_obj = patch.start()
            setattr(self, 'subprocess_' + name, mock_obj)
            self.addCleanup(patch.stop)
        patch = mock.patch.object(
            b, '_run_hermes',
            side_effect=AssertionError('Unexpected Hermes boundary call'),
        )
        self.hermes_mock = patch.start()
        self.addCleanup(patch.stop)
        self.real_run_bot_job = v.run_bot_job
        patch = mock.patch.object(
            v, 'run_bot_job', new_callable=mock.AsyncMock,
            side_effect=AssertionError('Unexpected job dispatch'),
        )
        self.run_mock = patch.start()
        self.addCleanup(patch.stop)
        self.seed_jobs()

    # ------------------------------------------------------------------
    # Fixture helpers
    # ------------------------------------------------------------------
    def profile(self, name):
        home = b.PROFILES / name
        home.mkdir()
        (home / 'config.yaml').write_text(json.dumps({
            'model': {'provider': 'old', 'default': 'm0', 'base_url': ''},
            'other': 42,
        }))
        (home / 'profile.yaml').write_text('{}')
        (home / 'SOUL.md').write_text('Helpful')
        (home / 'cron').mkdir()
        return home

    def seed_jobs(self, jobs=None, home=None):
        home = home or self.home
        if jobs is None:
            jobs = [
                dict(id='job1', name='Release Watcher', prompt='Check releases',
                     schedule={'kind': 'cron', 'expr': '0 9 * * *'},
                     timezone='UTC', deliver='local', enabled=True),
                dict(id='job2', name='Second Job', prompt='Second check',
                     schedule={'kind': 'cron', 'expr': '0 10 * * *'},
                     timezone='UTC', deliver='local', enabled=True),
                dict(id='job3', name='Third Job', prompt='Third check',
                     schedule={'kind': 'cron', 'expr': '0 11 * * *'},
                     timezone='UTC', deliver='local', enabled=True),
                dict(id='pausedjob', name='Paused Job', prompt='Paused check',
                     schedule={'kind': 'cron', 'expr': '0 12 * * *'},
                     timezone='UTC', deliver='local', enabled=False),
            ]
        cron = home / 'cron'
        cron.mkdir(exist_ok=True)
        (cron / 'jobs.json').write_text(json.dumps({'jobs': jobs}))

    def policy(self, **kwargs):
        b.BASE.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(b.BASE, 0o700)
        data = dict(
            allowed_bots=['alpha', 'beta'],
            allowed_tiers=['read', 'operate', 'admin'],
            allowed_models=['old/*', 'new/*'],
        )
        data.update(kwargs)
        (b.BASE / 'policy.json').write_text(json.dumps(data))

    def write_env(self, text, home=None):
        path = (home or self.home) / '.env'
        if path.is_symlink() or path.exists():
            path.unlink()
        path.write_text(text)
        return path

    def snapshot(self, root=None):
        root = Path(root or self.root)
        result = {}
        if not root.exists():
            return result
        for path in sorted(root.rglob('*')):
            rel = str(path.relative_to(root))
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode):
                result[rel] = ('link', os.readlink(path))
            elif stat.S_ISDIR(info.st_mode):
                result[rel] = ('dir', stat.S_IMODE(info.st_mode))
            else:
                result[rel] = ('file', stat.S_IMODE(info.st_mode), path.read_bytes())
        return result

    def audit_rows(self):
        path = b.BASE / 'audit.jsonl'
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]

    def audit_bytes(self):
        path = b.BASE / 'audit.jsonl'
        return path.read_bytes() if path.exists() else b''

    def db_rows(self, table):
        path = b.BASE / et.STORE_NAME
        if not path.exists():
            return []
        try:
            with sqlite3.connect('file:' + str(path) + '?mode=ro', uri=True) as db:
                db.row_factory = sqlite3.Row
                return [dict(row) for row in db.execute('SELECT * FROM ' + table)]
        except sqlite3.Error:
            return []

    def github_payload(self, repository='acme/widgets', action='opened', **extra):
        payload = {
            'action': action,
            'repository': {'full_name': repository, 'id': 42},
            'sender': {'login': 'synthetic-user'},
        }
        payload.update(extra)
        return payload

    def gitlab_payload(self, repository='group/proj', action='push', **extra):
        payload = {
            'object_kind': action,
            'project': {'path_with_namespace': repository, 'id': 77},
            'user_name': 'synthetic-user',
        }
        payload.update(extra)
        return payload

    def canonical_bytes(self, payload):
        canonical = json.dumps(
            payload, sort_keys=True, separators=(',', ':'), ensure_ascii=False,
            allow_nan=False,
        )
        return canonical.encode('utf-8')

    def sign(self, payload, secret=None, source='github', raw=False):
        secret = self.SECRET if secret is None else secret
        if raw:
            return secret.strip()
        digest = hmac.new(
            secret.strip().encode('utf-8'), self.canonical_bytes(payload),
            hashlib.sha256,
        ).hexdigest()
        return 'sha256=' + digest

    def fingerprint(self, payload, delivery_id='', source='github',
                    job_id='job1', bot='alpha'):
        encoded = self.canonical_bytes(payload)
        if delivery_id:
            material = ['delivery_id', bot, job_id, source, delivery_id]
        else:
            material = [
                'payload', bot, job_id, source,
                hashlib.sha256(encoded).hexdigest(),
            ]
        raw_key = json.dumps(material, separators=(',', ':'), ensure_ascii=True)
        key_hash = hashlib.sha256(raw_key.encode('utf-8')).hexdigest()
        return key_hash[:16], key_hash

    def default_payload(self, source='github'):
        return self.github_payload() if source == 'github' else self.gitlab_payload()

    def configure(self, **kwargs):
        params = dict(
            bot='alpha', job_id='job1', source='github',
            secret_ref='env:WEBHOOK_SECRET',
            allowed_repositories=['acme/widgets'],
            allowed_actions=['opened'], enabled=True,
            expected_revision='', dry_run=False,
        )
        params.update(kwargs)
        return et.configure_event_trigger(**params)

    def simulate(self, payload=MISSING, signature=MISSING, source='github',
                 secret=None, job_id='job1', bot='alpha', event_type='',
                 delivery_id='', via_b=False):
        if payload is MISSING:
            payload = self.default_payload(source)
        if signature is MISSING:
            signature = self.sign(payload, secret, source)
        fn = b.simulate_event_trigger if via_b else et.simulate_event_trigger
        return fn(
            bot=bot, job_id=job_id, source=source, payload=payload,
            signature=signature, event_type=event_type, delivery_id=delivery_id,
        )

    def ingest(self, payload=MISSING, signature=MISSING, source='github',
               secret=None, job_id='job1', bot='alpha', event_type='',
               delivery_id='', dry_run=False, via_b=True):
        if payload is MISSING:
            payload = self.default_payload(source)
        if signature is MISSING:
            signature = self.sign(payload, secret, source)
        fn = b.ingest_event_trigger if via_b else et.ingest_event_trigger
        return asyncio.run(fn(
            bot=bot, job_id=job_id, source=source, payload=payload,
            signature=signature, event_type=event_type, delivery_id=delivery_id,
            dry_run=dry_run,
        ))

    def assert_no_live_calls(self):
        self.api_mock.assert_not_called()
        self.http_client.assert_not_called()
        self.hermes_mock.assert_not_called()
        self.run_mock.assert_not_called()
        self.subprocess_run.assert_not_called()
        self.subprocess_Popen.assert_not_called()
        self.subprocess_check_output.assert_not_called()

    # ------------------------------------------------------------------
    # 1. Configuration preview, validation, policy, apply and trust
    # ------------------------------------------------------------------
    def test_configure_preview_default_writes_nothing_and_returns_contract(self):
        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'])
        os.environ['WEBHOOK_SECRET'] = self.SECRET
        before = self.snapshot()
        result = b.configure_event_trigger(
            'alpha', 'job1', 'github', 'env:WEBHOOK_SECRET',
            ['Acme/Widgets', 'acme/widgets'], ['Opened', 'opened'],
        )
        self.assertEqual(result['bot'], 'alpha')
        self.assertEqual(result['job_id'], 'job1')
        self.assertEqual(result['job'], dict(id='job1', name='Release Watcher'))
        self.assertEqual(result['source'], 'github')
        self.assertEqual(result['secret_ref'], 'env:WEBHOOK_SECRET')
        self.assertEqual(result['allowed_repositories'], ['Acme/Widgets'])
        self.assertEqual(result['allowed_actions'], ['opened'])
        self.assertTrue(result['enabled'])
        self.assertFalse(result['applied'])
        self.assertTrue(result['dry_run'])
        self.assertIsNone(result['before'])
        self.assertEqual(result['previous_revision'], '')
        self.assertEqual(result['before_revision'], '')
        self.assertEqual(result['revision'], '')
        self.assertEqual(len(result['target_revision']), 64)
        self.assertEqual(result['after']['revision'], result['target_revision'])
        self.assertEqual(result['trigger'], {'before': None, 'after': result['after']})
        self.assertFalse(result['revision_conflict'])
        self.assertIn('github', result['signature_scheme'])
        self.assertIn('HMAC-SHA256', result['signature_scheme'])
        self.assertEqual(result['filter_summary']['repository_count'], 1)
        self.assertEqual(result['filter_summary']['action_count'], 1)
        self.assertEqual(result['warnings'], [])
        self.assertTrue(result['policy_active'])
        self.assertIn('observed_at', result)
        self.assertNotIn(self.SECRET, json.dumps(result))
        self.assertEqual(self.snapshot(), before)
        self.assertFalse((b.BASE / et.STORE_NAME).exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assert_no_live_calls()

    def test_configure_validation_rejections_job_missing_and_no_writes(self):
        os.environ['WEBHOOK_SECRET'] = self.SECRET
        before = self.snapshot()
        base = dict(
            bot='alpha', job_id='job1', source='github',
            secret_ref='env:WEBHOOK_SECRET',
            allowed_repositories=['acme/widgets'],
            allowed_actions=['opened'], enabled=True,
            expected_revision='', dry_run=True,
        )
        cases = []
        for bot in (123, '../alpha', 'ghost'):
            cases.append((dict(bot=bot), None))
        for value in (1, 0, 'true', None):
            cases.append((dict(dry_run=value), 'dry_run must be a boolean'))
            cases.append((dict(enabled=value), 'enabled must be a boolean'))
        for value in ('', '../job', 123, 'j' * 129):
            cases.append((dict(job_id=value), 'Invalid job_id'))
        for value in ('bitbucket', 123, ''):
            cases.append((dict(source=value), None))
        for value in (
            self.SECRET, 'WEBHOOK_SECRET', 'env:', 'env:webhook_secret',
            'env:A', 'profile_env:', 'vault:WEBHOOK_SECRET', 123,
            'env:' + 'A' * 65, 'env:WEBHOOK-SECRET',
        ):
            cases.append((dict(secret_ref=value), 'Invalid secret_ref'))
        for value in (
            [], None, 'acme/widgets', [''], ['acme'], ['/widgets'],
            ['acme/'], ['acme/..'], ['../x'], ['a/b/c'],
            ['acme/widget space'], ['acme/' + 'x' * 101], [123],
            ['acme/widgets'] * 101,
        ):
            cases.append((dict(allowed_repositories=value), None))
        for value in (
            [], None, 'opened', [''], [None], ['opened/closed'],
            ['opened closed'], ['x' * 65], [123], ['opened'] * 101,
            ['OPENED UP'],
        ):
            cases.append((dict(allowed_actions=value), None))
        for value in (123, 'x' * 129, '\x00', '\ud800', ['x']):
            cases.append((dict(expected_revision=value), None))

        messages = []
        for overrides, pattern in cases:
            params = dict(base)
            params.update(overrides)
            with self.subTest(overrides=overrides):
                with self.assertRaises(b.BridgeError) as caught:
                    et.configure_event_trigger(**params)
                message = str(caught.exception)
                messages.append(message)
                self.assertTrue(message)
                self.assertLess(len(message), 400)
                if pattern is not None:
                    self.assertIn(pattern, message)
                self.assertNotIn(self.SECRET, message)
                self.assertNotIn('\ud800', message)
        self.assertEqual(self.snapshot(), before)
        self.assertFalse((b.BASE / et.STORE_NAME).exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

        # A 128 character expected_revision is accepted for preview, but it is a
        # stale revision for a new trigger and must not write.
        conflict = et.configure_event_trigger(**dict(base, expected_revision='a' * 128))
        self.assertTrue(conflict['revision_conflict'])
        self.assertFalse(conflict['applied'])
        self.assertIn('error', conflict)
        self.assertEqual(self.snapshot(), before)

        # profile_env references are accepted as references only.
        profile_preview = et.configure_event_trigger(
            **dict(base, secret_ref='profile_env:WEBHOOK_SECRET'))
        self.assertFalse(profile_preview['applied'])
        self.assertEqual(profile_preview['secret_ref'], 'profile_env:WEBHOOK_SECRET')
        self.assertEqual(self.snapshot(), before)

        for dry_run in (True, False):
            missing = et.configure_event_trigger(
                **dict(base, job_id='missing', dry_run=dry_run))
            self.assertEqual(missing['bot'], 'alpha')
            self.assertEqual(missing['job_id'], 'missing')
            self.assertEqual(missing['code'], 'job_not_found')
            self.assertEqual(missing['error'], 'Job not found')
            self.assertFalse(missing['applied'])
            self.assertEqual(missing['dry_run'], dry_run)
            self.assertIn('observed_at', missing)
            self.assertNotIn('audit', missing)
        self.assertEqual(self.snapshot(), before)
        self.assertFalse((b.BASE / et.STORE_NAME).exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assert_no_live_calls()

    def test_configure_policy_tier_required_denied_and_invalid_fail_closed(self):
        base = dict(
            bot='alpha', job_id='job1', source='github',
            secret_ref='env:WEBHOOK_SECRET',
            allowed_repositories=['acme/widgets'],
            allowed_actions=['opened'], dry_run=True,
        )
        self.policy(allowed_bots=['alpha', 'beta'], allowed_tiers=['read'])
        before = self.snapshot()
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: operate'):
            et.configure_event_trigger(**base)
        self.assertEqual(self.snapshot(), before)
        self.assertFalse((b.BASE / et.STORE_NAME).exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

        # The governed MCP wrapper still fails closed; only its generic redacted
        # error audit receipt is allowed and no trigger store is created.
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: operate'):
            b.configure_event_trigger(
                'alpha', 'job1', 'github', 'env:WEBHOOK_SECRET',
                ['acme/widgets'], ['opened'])
        self.assertFalse((b.BASE / et.STORE_NAME).exists())
        rows = self.audit_rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['action'], 'configure_event_trigger')
        self.assertEqual(rows[0]['outcome'], 'error')
        self.assertNotIn(self.SECRET, json.dumps(rows[0]))

        # Operate tier still cannot configure a bot outside the allowlist.
        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'])
        before = self.snapshot()
        audit_before = self.audit_bytes()
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies access to this bot'):
            et.configure_event_trigger(**dict(base, bot='beta'))
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.audit_bytes(), audit_before)
        self.assertFalse((b.BASE / et.STORE_NAME).exists())

        for invalid_policy in (
            '{broken token=policy-secret',
            '{}',
            json.dumps({'allowed_bots': ['alpha'], 'allowed_tiers': 'operate'}),
            json.dumps({'allowed_bots': ['../alpha'], 'allowed_tiers': ['operate']}),
        ):
            (b.BASE / 'policy.json').write_text(invalid_policy)
            with self.subTest(policy=invalid_policy[:40]):
                before = self.snapshot()
                audit_before = self.audit_bytes()
                with self.assertRaises(b.BridgeError) as caught:
                    et.configure_event_trigger(**base)
                self.assertEqual(str(caught.exception), 'Invalid policy file; access denied')
                self.assertNotIn('policy-secret', str(caught.exception))
                self.assertEqual(self.snapshot(), before)
                self.assertEqual(self.audit_bytes(), audit_before)
                self.assertFalse((b.BASE / et.STORE_NAME).exists())
        self.assert_no_live_calls()

    def test_configure_source_policy_allow_deny_union_per_bot_and_invalid(self):
        github = dict(
            bot='alpha', job_id='job1', source='github',
            secret_ref='env:WEBHOOK_SECRET',
            allowed_repositories=['acme/widgets'],
            allowed_actions=['opened'], dry_run=True,
        )
        gitlab = dict(
            bot='alpha', job_id='job1', source='gitlab',
            secret_ref='env:WEBHOOK_SECRET',
            allowed_repositories=['group/proj'],
            allowed_actions=['push'], dry_run=True,
        )
        for key in ('allowed_event_sources', 'event_sources', 'allowed_sources'):
            with self.subTest(key=key):
                self.policy(
                    allowed_bots=['alpha'], allowed_tiers=['operate'],
                    **{key: ['github']})
                before = self.snapshot()
                self.assertFalse(et.configure_event_trigger(**github)['applied'])
                with self.assertRaisesRegex(b.BridgeError, 'Policy denies this event source'):
                    et.configure_event_trigger(**gitlab)
                self.assertEqual(self.snapshot(), before)
                self.assertFalse((b.BASE / et.STORE_NAME).exists())
                self.assertFalse((b.BASE / 'audit.jsonl').exists())

        # Conflicting global/per-bot allowlists deny rather than widen.
        self.policy(
            allowed_bots=['alpha'], allowed_tiers=['operate'],
            allowed_event_sources=['github'],
            bots={'alpha': {'allowed_event_sources': ['gitlab']}})
        before = self.snapshot()
        for params in (github, gitlab):
            with self.assertRaisesRegex(b.BridgeError, 'Policy denies this event source'):
                et.configure_event_trigger(**params)
        self.assertEqual(self.snapshot(), before)

        # Per-bot entries narrow a global allowlist but never widen it.
        self.policy(
            allowed_bots=['alpha'], allowed_tiers=['operate'],
            allowed_event_sources=['github', 'gitlab'],
            bots={'alpha': {'allowed_event_sources': ['github']}})
        before = self.snapshot()
        self.assertFalse(et.configure_event_trigger(**github)['applied'])
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies this event source'):
            et.configure_event_trigger(**gitlab)
        self.policy(
            allowed_bots=['alpha'], allowed_tiers=['operate'],
            allowed_event_sources=['github'],
            bots={'alpha': {'allowed_event_sources': ['github', 'gitlab']}})
        before = self.snapshot()
        self.assertFalse(et.configure_event_trigger(**github)['applied'])
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies this event source'):
            et.configure_event_trigger(**gitlab)
        self.assertEqual(self.snapshot(), before)

        # Multiple configured allowlists intersect (deny wins).
        self.policy(
            allowed_bots=['alpha'], allowed_tiers=['operate'],
            allowed_event_sources=['github'], allowed_sources=['gitlab'])
        before = self.snapshot()
        for params in (github, gitlab):
            with self.assertRaisesRegex(b.BridgeError, 'Policy denies this event source'):
                et.configure_event_trigger(**params)
        self.assertEqual(self.snapshot(), before)

        self.policy(
            allowed_bots=['alpha'], allowed_tiers=['operate'],
            allowed_event_sources=['github'],
            bots={'alpha': {'allowed_sources': ['gitlab']}})
        before = self.snapshot()
        for params in (github, gitlab):
            with self.assertRaisesRegex(b.BridgeError, 'Policy denies this event source'):
                et.configure_event_trigger(**params)
        self.assertEqual(self.snapshot(), before)

        self.policy(
            allowed_bots=['alpha'], allowed_tiers=['operate'],
            allowed_event_sources=[])
        before = self.snapshot()
        for params in (github, gitlab):
            with self.assertRaisesRegex(b.BridgeError, 'Policy denies this event source'):
                et.configure_event_trigger(**params)
        self.assertEqual(self.snapshot(), before)

        for bad in (
            'github', [123], ['bitbucket'], ['github'] * 17,
            {'alpha': 'github'},
        ):
            self.policy(
                allowed_bots=['alpha'], allowed_tiers=['operate'],
                allowed_event_sources=bad)
            before = self.snapshot()
            with self.subTest(bad=bad):
                with self.assertRaises(b.BridgeError) as caught:
                    et.configure_event_trigger(**github)
                self.assertEqual(str(caught.exception), 'Invalid policy file; access denied')
                self.assertEqual(self.snapshot(), before)
                self.assertFalse((b.BASE / et.STORE_NAME).exists())
                self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assert_no_live_calls()

    def test_source_policy_per_bot_only_keys_and_invalid_fail_closed(self):
        github = dict(
            bot='alpha', job_id='job1', source='github',
            secret_ref='env:WEBHOOK_SECRET',
            allowed_repositories=['acme/widgets'],
            allowed_actions=['opened'], dry_run=True,
        )
        gitlab = dict(
            bot='alpha', job_id='job1', source='gitlab',
            secret_ref='env:WEBHOOK_SECRET',
            allowed_repositories=['group/proj'],
            allowed_actions=['push'], dry_run=True,
        )
        for key in ('allowed_event_sources', 'event_sources', 'allowed_sources'):
            with self.subTest(key=key):
                self.policy(
                    allowed_bots=['alpha'], allowed_tiers=['operate'],
                    bots={'alpha': {key: ['github']}})
                before = self.snapshot()
                self.assertFalse(et.configure_event_trigger(**github)['applied'])
                with self.assertRaisesRegex(
                        b.BridgeError, 'Policy denies this event source'):
                    et.configure_event_trigger(**gitlab)
                self.assertEqual(self.snapshot(), before)
                self.assertFalse((b.BASE / et.STORE_NAME).exists())
                self.assertFalse((b.BASE / 'audit.jsonl').exists())

        # Per-bot-only allowlists apply to simulation and ingestion too.
        self.policy(
            allowed_bots=['alpha'], allowed_tiers=['read', 'operate'],
            bots={'alpha': {'allowed_sources': ['github']}})
        os.environ['WEBHOOK_SECRET'] = self.SECRET
        et.configure_event_trigger(
            'alpha', 'job1', 'github', 'env:WEBHOOK_SECRET',
            ['acme/widgets'], ['opened'], dry_run=False)
        gh_payload = self.github_payload()
        gl_payload = self.gitlab_payload(repository='acme/widgets', action='opened')
        self.assertTrue(self.simulate(payload=gh_payload)['matched'])
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies this event source'):
            et.simulate_event_trigger(
                'alpha', 'job1', 'gitlab', gl_payload,
                self.sign(gl_payload, self.SECRET, source='gitlab'))

        for key in ('allowed_event_sources', 'event_sources', 'allowed_sources'):
            for bad in ('github', [123], ['bitbucket'], ['github'] * 17,
                        None, {'alpha': ['gitlab'], 'beta': 'bad'}):
                self.policy(
                    allowed_bots=['alpha'], allowed_tiers=['operate'],
                    bots={'alpha': {key: bad}})
                before = self.snapshot()
                with self.subTest(key=key, bad=bad):
                    with self.assertRaises(b.BridgeError) as caught:
                        et.configure_event_trigger(**github)
                    self.assertEqual(
                        str(caught.exception), 'Invalid policy file; access denied')
                    self.assertEqual(self.snapshot(), before)
        self.assert_no_live_calls()

    def test_configure_apply_writes_private_store_revisions_audit_and_update(self):
        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'])
        os.environ['WEBHOOK_SECRET'] = self.SECRET
        result = et.configure_event_trigger(
            'alpha', 'job1', 'github', 'env:WEBHOOK_SECRET',
            ['Acme/Widgets', 'acme/widgets'], ['Opened', 'opened'],
            dry_run=False)
        self.assertTrue(result['applied'])
        self.assertFalse(result['dry_run'])
        self.assertEqual(result['bot'], 'alpha')
        self.assertEqual(result['job_id'], 'job1')
        self.assertEqual(result['job'], dict(id='job1', name='Release Watcher'))
        self.assertEqual(result['allowed_repositories'], ['Acme/Widgets'])
        self.assertEqual(result['allowed_actions'], ['opened'])
        self.assertIsNone(result['before'])
        self.assertEqual(result['previous_revision'], '')
        self.assertEqual(result['revision'], result['target_revision'])
        self.assertEqual(len(result['revision']), 64)
        self.assertEqual(result['after']['revision'], result['revision'])
        self.assertFalse(result['revision_conflict'])
        audit = result['audit']
        self.assertEqual(audit['action'], 'configure_event_trigger')
        self.assertEqual(audit['tier'], 'operate')
        self.assertEqual(audit['outcome'], 'success')
        self.assertEqual(audit['revision'], result['revision'])
        self.assertEqual(audit['before_hash'], '')
        self.assertEqual(audit['after_hash'], result['revision'])
        self.assertTrue(audit['recorded'])
        self.assertIn('recorded_at', audit)
        self.assertNotIn(self.SECRET, json.dumps(result))

        base_info = (b.BASE).lstat()
        self.assertEqual(stat.S_IMODE(base_info.st_mode), 0o700)
        db_path = b.BASE / et.STORE_NAME
        info = db_path.lstat()
        self.assertTrue(stat.S_ISREG(info.st_mode))
        self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
        self.assertEqual(info.st_nlink, 1)
        self.assertEqual(info.st_uid, os.getuid())
        rows = self.db_rows('triggers')
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row['bot'], 'alpha')
        self.assertEqual(row['job_id'], 'job1')
        self.assertEqual(row['source'], 'github')
        self.assertEqual(row['secret_ref'], 'env:WEBHOOK_SECRET')
        self.assertEqual(json.loads(row['allowed_repositories']), ['Acme/Widgets'])
        self.assertEqual(json.loads(row['allowed_actions']), ['opened'])
        self.assertEqual(row['enabled'], 1)
        self.assertEqual(row['revision'], result['revision'])
        self.assertTrue(row['created_at'])
        self.assertTrue(row['updated_at'])
        self.assertEqual(self.db_rows('event_deliveries'), [])
        self.assertNotIn(self.SECRET.encode(), db_path.read_bytes())

        audit_path = b.BASE / 'audit.jsonl'
        self.assertEqual(stat.S_IMODE(audit_path.stat().st_mode), 0o600)
        rows = self.audit_rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['bot'], 'alpha')
        self.assertEqual(rows[0]['action'], 'configure_event_trigger')
        self.assertEqual(rows[0]['tier'], 'operate')
        self.assertEqual(rows[0]['outcome'], 'success')
        self.assertEqual(rows[0]['revision'], result['revision'])
        self.assertNotIn(self.SECRET, audit_path.read_text())

        # Preview of an update is read-only and shows before/after revisions.
        self.write_env('PROFILE_WEBHOOK_SECRET=' + self.PROFILE_SECRET)
        rev1 = result['revision']
        created_at = row['created_at']
        preview = et.configure_event_trigger(
            'alpha', 'job1', 'github', 'profile_env:PROFILE_WEBHOOK_SECRET',
            ['Acme/Widgets', 'acme/api'], ['opened', 'push'],
            expected_revision=rev1, dry_run=True)
        self.assertFalse(preview['applied'])
        self.assertTrue(preview['dry_run'])
        self.assertEqual(preview['before']['revision'], rev1)
        self.assertEqual(preview['after']['revision'], preview['target_revision'])
        self.assertEqual(preview['revision'], rev1)
        self.assertEqual(preview['previous_revision'], rev1)
        self.assertEqual(preview['before_revision'], rev1)
        self.assertEqual(preview['after']['secret_ref'],
                         'profile_env:PROFILE_WEBHOOK_SECRET')
        self.assertNotEqual(preview['target_revision'], rev1)
        self.assertFalse(preview['revision_conflict'])
        self.assertEqual(self.db_rows('triggers')[0]['revision'], rev1)
        self.assertEqual(len(self.audit_rows()), 1)

        updated = et.configure_event_trigger(
            'alpha', 'job1', 'github', 'profile_env:PROFILE_WEBHOOK_SECRET',
            ['Acme/Widgets', 'acme/api'], ['opened', 'push'],
            expected_revision=rev1, dry_run=False)
        self.assertTrue(updated['applied'])
        rev2 = updated['revision']
        self.assertNotEqual(rev2, rev1)
        self.assertEqual(updated['previous_revision'], rev1)
        self.assertEqual(updated['before_revision'], rev1)
        self.assertEqual(updated['before']['revision'], rev1)
        self.assertEqual(updated['after']['revision'], rev2)
        self.assertEqual(updated['after']['secret_ref'],
                         'profile_env:PROFILE_WEBHOOK_SECRET')
        self.assertEqual(updated['audit']['revision'], rev2)
        self.assertEqual(updated['audit']['before_hash'], rev1)
        self.assertEqual(updated['audit']['after_hash'], rev2)
        self.assertTrue(updated['audit']['recorded'])
        rows = self.db_rows('triggers')
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['revision'], rev2)
        self.assertEqual(rows[0]['secret_ref'], 'profile_env:PROFILE_WEBHOOK_SECRET')
        self.assertEqual(json.loads(rows[0]['allowed_repositories']),
                         ['Acme/Widgets', 'acme/api'])
        self.assertEqual(json.loads(rows[0]['allowed_actions']), ['opened', 'push'])
        self.assertEqual(rows[0]['created_at'], created_at)
        self.assertTrue(rows[0]['updated_at'])
        self.assertEqual(len(self.audit_rows()), 2)
        self.assertNotIn(self.PROFILE_SECRET, audit_path.read_text())
        self.assertNotIn(self.PROFILE_SECRET.encode(), db_path.read_bytes())
        self.assertNotIn(self.SECRET, json.dumps(updated))

        # Stale expected_revision: preview flags conflict read-only; apply
        # returns revision_conflict without changing store or appending audit.
        store_before = self.db_rows('triggers')
        audit_before = self.audit_bytes()
        snapshot_before = self.snapshot()
        stale_preview = et.configure_event_trigger(
            'alpha', 'job1', 'github', 'env:WEBHOOK_SECRET',
            ['acme/widgets'], ['opened'],
            expected_revision=rev1, dry_run=True)
        self.assertTrue(stale_preview['revision_conflict'])
        self.assertFalse(stale_preview['applied'])
        self.assertIn('error', stale_preview)
        self.assertEqual(self.snapshot(), snapshot_before)
        stale_apply = et.configure_event_trigger(
            'alpha', 'job1', 'github', 'env:WEBHOOK_SECRET',
            ['acme/widgets'], ['opened'],
            expected_revision=rev1, dry_run=False)
        self.assertEqual(stale_apply['code'], 'revision_conflict')
        self.assertTrue(stale_apply['revision_conflict'])
        self.assertFalse(stale_apply['applied'])
        self.assertEqual(stale_apply['before_revision'], rev2)
        self.assertEqual(stale_apply['revision'], rev2)
        self.assertNotIn('audit', stale_apply)
        self.assertEqual(self.db_rows('triggers'), store_before)
        self.assertEqual(self.audit_bytes(), audit_before)
        self.assertEqual(self.snapshot(), snapshot_before)

        # A new trigger with a nonmatching expected_revision conflicts too.
        snapshot_before = self.snapshot()
        fresh_conflict = et.configure_event_trigger(
            'alpha', 'job2', 'github', 'env:WEBHOOK_SECRET',
            ['acme/widgets'], ['opened'],
            expected_revision='not-the-current-revision', dry_run=False)
        self.assertEqual(fresh_conflict['code'], 'revision_conflict')
        self.assertFalse(fresh_conflict['applied'])
        self.assertEqual(len(self.db_rows('triggers')), 1)
        self.assertEqual(len(self.audit_rows()), 2)
        self.assertEqual(self.snapshot(), snapshot_before)
        self.assert_no_live_calls()

    def test_store_trust_symlink_hardlink_modes_and_schema_fail_closed(self):
        github = self.github_payload()
        params = dict(
            bot='alpha', job_id='job1', source='github',
            secret_ref='env:WEBHOOK_SECRET',
            allowed_repositories=['acme/widgets'],
            allowed_actions=['opened'],
        )

        # Base directory symlink fails closed for read and write paths.
        target = self.root / 'base-target'
        target.mkdir(mode=0o700)
        target.chmod(0o700)
        link = self.root / 'base-link'
        link.symlink_to(target, target_is_directory=True)
        with mock.patch.object(b, 'BASE', link):
            with self.assertRaisesRegex(b.BridgeError, 'untrusted directory'):
                et.configure_event_trigger(**dict(params, dry_run=True))
            with self.assertRaisesRegex(b.BridgeError, 'untrusted directory'):
                et.configure_event_trigger(**dict(params, dry_run=False))
            with self.assertRaisesRegex(b.BridgeError, 'untrusted directory'):
                self.simulate(payload=github)
            listed = et.get_event_trigger('alpha')
            self.assertFalse(listed['store_available'])
            specific = et.get_event_trigger('alpha', 'job1')
            self.assertFalse(specific['store_available'])
            self.assertEqual(specific['code'], 'event_trigger_store_unavailable')
        self.assertEqual(list(target.iterdir()), [])

        for mode in (0o755, 0o770):
            base = self.root / ('bad-mode-base-' + oct(mode))
            base.mkdir(mode=0o700)
            base.chmod(mode)
            with mock.patch.object(b, 'BASE', base):
                with self.subTest(base_mode=oct(mode)):
                    before = self.snapshot(base)
                    with self.assertRaisesRegex(b.BridgeError, 'untrusted directory'):
                        et.configure_event_trigger(**dict(params, dry_run=False))
                    self.assertFalse(et.get_event_trigger('alpha')['store_available'])
                    self.assertEqual(self.snapshot(base), before)
                    self.assertFalse((base / 'audit.jsonl').exists())
                    self.assertFalse((base / et.STORE_NAME).exists())

        # Store symlink is rejected and its target is never read as a store.
        base = self.root / 'db-symlink-base'
        base.mkdir(mode=0o700)
        base.chmod(0o700)
        target_file = self.root / 'external-store-target.db'
        target_file.write_bytes(b'LEAK_MARKER_EXTERNAL_STORE')
        (base / et.STORE_NAME).symlink_to(target_file)
        with mock.patch.object(b, 'BASE', base):
            before = self.snapshot(self.root)
            with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
                et.configure_event_trigger(**dict(params, dry_run=True))
            with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
                et.configure_event_trigger(**dict(params, dry_run=False))
            with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
                self.simulate(payload=github)
            with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
                self.ingest(payload=github, dry_run=True, via_b=False)
            listed = et.get_event_trigger('alpha')
            self.assertFalse(listed['store_available'])
            self.assertNotIn('LEAK_MARKER', json.dumps(listed))
            specific = et.get_event_trigger('alpha', 'job1')
            self.assertFalse(specific['store_available'])
            self.assertEqual(specific['code'], 'event_trigger_store_unavailable')
            self.assertEqual(self.snapshot(self.root), before)
            self.assertEqual(target_file.read_bytes(), b'LEAK_MARKER_EXTERNAL_STORE')
            self.assertFalse((base / 'audit.jsonl').exists())

        # Valid disposable store, then untrusted mode/hardlink/sidecar/tamper.
        base = self.root / 'valid-store-base'
        base.mkdir(mode=0o700)
        base.chmod(0o700)
        with mock.patch.object(b, 'BASE', base):
            first = et.configure_event_trigger(**dict(params, dry_run=False))
            self.assertTrue(first['applied'])
            db_path = base / et.STORE_NAME
            audit_path = base / 'audit.jsonl'
            audit_before = audit_path.read_bytes()

            for mode in (0o644, 0o640, 0o666):
                os.chmod(db_path, mode)
                snapshot_before = self.snapshot(self.root)
                with self.subTest(store_mode=oct(mode)):
                    with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
                        et.configure_event_trigger(**dict(params, dry_run=True))
                    with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
                        et.configure_event_trigger(**dict(params, dry_run=False))
                    with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
                        self.simulate(payload=github)
                    with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
                        self.ingest(payload=github, dry_run=False, via_b=False)
                    listed = et.get_event_trigger('alpha')
                    self.assertFalse(listed['store_available'])
                    specific = et.get_event_trigger('alpha', 'job1')
                    self.assertFalse(specific['store_available'])
                    self.assertEqual(self.snapshot(self.root), snapshot_before)
                    self.assertEqual(audit_path.read_bytes(), audit_before)
            os.chmod(db_path, 0o600)

            # Hardlink is rejected through st_nlink != 1.
            hardlink = self.root / 'hardlink-store.db'
            os.link(db_path, hardlink)
            snapshot_before = self.snapshot(self.root)
            with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
                et.configure_event_trigger(**dict(params, dry_run=True))
            with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
                self.simulate(payload=github)
            self.assertFalse(et.get_event_trigger('alpha')['store_available'])
            self.assertEqual(self.snapshot(self.root), snapshot_before)
            self.assertEqual(audit_path.read_bytes(), audit_before)
            hardlink.unlink()

            # Untrusted sidecars are rejected.
            sidecar_target = self.root / 'sidecar-target'
            sidecar_target.write_text('sidecar')
            wal = Path(str(db_path) + '-wal')
            wal.symlink_to(sidecar_target)
            snapshot_before = self.snapshot(self.root)
            with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
                et.configure_event_trigger(**dict(params, dry_run=True))
            self.assertFalse(et.get_event_trigger('alpha')['store_available'])
            self.assertEqual(self.snapshot(self.root), snapshot_before)
            wal.unlink()
            wal.write_text('wal-data')
            os.chmod(wal, 0o644)
            snapshot_before = self.snapshot(self.root)
            with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
                et.configure_event_trigger(**dict(params, dry_run=True))
            self.assertFalse(et.get_event_trigger('alpha')['store_available'])
            self.assertEqual(self.snapshot(self.root), snapshot_before)
            wal.unlink()

            # Tampered stored row fails closed on read and simulation.
            with sqlite3.connect(db_path) as db:
                db.execute("UPDATE triggers SET revision=? WHERE bot='alpha' AND job_id='job1'",
                           ('0' * 64,))
            snapshot_before = self.snapshot(self.root)
            specific = et.get_event_trigger('alpha', 'job1')
            self.assertFalse(specific['store_available'])
            self.assertEqual(specific['code'], 'event_trigger_store_unavailable')
            self.assertEqual(specific['error'], et.STORE_UNAVAILABLE)
            with self.assertRaises(b.BridgeError):
                et.configure_event_trigger(**dict(params, dry_run=True))
            with self.assertRaises(b.BridgeError):
                self.simulate(payload=github)
            self.assertEqual(self.snapshot(self.root), snapshot_before)
            self.assertEqual(audit_path.read_bytes(), audit_before)

        # Orphan sidecar without a store file is rejected rather than ignored.
        orphan = self.root / 'orphan-sidecar-base'
        orphan.mkdir(mode=0o700)
        orphan.chmod(0o700)
        sidecar = orphan / (et.STORE_NAME + '-shm')
        sidecar.write_text('orphan')
        os.chmod(sidecar, 0o600)
        with mock.patch.object(b, 'BASE', orphan):
            before = self.snapshot(orphan)
            with self.assertRaisesRegex(b.BridgeError, 'untrusted file'):
                et.configure_event_trigger(**dict(params, dry_run=True))
            self.assertFalse(et.get_event_trigger('alpha')['store_available'])
            self.assertEqual(self.snapshot(orphan), before)
            self.assertFalse((orphan / et.STORE_NAME).exists())

        # Malformed schema and a malicious write-conflict trigger fail closed.
        corrupt = self.root / 'corrupt-schema-base'
        corrupt.mkdir(mode=0o700)
        corrupt.chmod(0o700)
        corrupt_db = corrupt / et.STORE_NAME
        with sqlite3.connect(corrupt_db) as db:
            db.execute('CREATE TABLE triggers (bot TEXT)')
        os.chmod(corrupt_db, 0o600)
        with mock.patch.object(b, 'BASE', corrupt):
            before = self.snapshot(corrupt)
            with self.assertRaisesRegex(b.BridgeError, et.STORE_UNAVAILABLE):
                et.configure_event_trigger(**dict(params, dry_run=True))
            with self.assertRaisesRegex(b.BridgeError, et.STORE_UNAVAILABLE):
                et.configure_event_trigger(**dict(params, dry_run=False))
            self.assertFalse(et.get_event_trigger('alpha')['store_available'])
            self.assertFalse(et.get_event_trigger('alpha', 'job1')['store_available'])
            self.assertEqual(self.snapshot(corrupt), before)

        conflict_base = self.root / 'conflict-base'
        conflict_base.mkdir(mode=0o700)
        conflict_base.chmod(0o700)
        with mock.patch.object(b, 'BASE', conflict_base):
            et.configure_event_trigger(**dict(params, dry_run=False))
            conflict_db = conflict_base / et.STORE_NAME
            with sqlite3.connect(conflict_db) as db:
                db.execute(
                    'CREATE TRIGGER no_update BEFORE UPDATE ON triggers '
                    'BEGIN SELECT 1; END')
            os.chmod(conflict_db, 0o600)
            audit_before = (conflict_base / 'audit.jsonl').read_bytes()
            with self.assertRaisesRegex(b.BridgeError, et.STORE_UNAVAILABLE):
                et.configure_event_trigger(**dict(params, dry_run=False))
            self.assertFalse(et.get_event_trigger('alpha')['store_available'])
            self.assertEqual((conflict_base / 'audit.jsonl').read_bytes(), audit_before)
        self.assert_no_live_calls()

    # ------------------------------------------------------------------
    # 2. Signed simulation
    # ------------------------------------------------------------------
    def test_simulate_signed_github_and_gitlab_hmac_and_raw_token_contracts(self):
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read', 'operate'])
        os.environ['WEBHOOK_SECRET'] = self.SECRET
        self.write_env('PROFILE_WEBHOOK_SECRET=' + self.PROFILE_SECRET)
        gh_trigger = et.configure_event_trigger(
            'alpha', 'job1', 'github', 'env:WEBHOOK_SECRET',
            ['Acme/Widgets'], ['opened'], dry_run=False)
        gl_trigger = et.configure_event_trigger(
            'alpha', 'job2', 'gitlab', 'profile_env:PROFILE_WEBHOOK_SECRET',
            ['Group/Proj'], ['push'], dry_run=False)
        self.assertTrue(gh_trigger['applied'])
        self.assertTrue(gl_trigger['applied'])
        for secret in (self.SECRET, self.PROFILE_SECRET):
            self.assertNotIn(secret, (b.BASE / 'audit.jsonl').read_text())
            self.assertNotIn(secret.encode(), (b.BASE / et.STORE_NAME).read_bytes())

        payload = self.github_payload(
            repository='acme/widgets', action='opened',
            marker='PAYLOAD_ONLY_MARKER_GH')
        signature = self.sign(payload, self.SECRET)
        expected_fp, _ = self.fingerprint(payload)
        before = self.snapshot()
        audit_before = self.audit_bytes()
        result = b.simulate_event_trigger(
            'alpha', 'job1', 'github', payload, signature)
        self.assertEqual(result['bot'], 'alpha')
        self.assertEqual(result['job_id'], 'job1')
        self.assertEqual(result['source'], 'github')
        self.assertTrue(result['signature_valid'])
        self.assertTrue(result['accepted'])
        self.assertTrue(result['matched'])
        self.assertFalse(result['duplicate'])
        self.assertTrue(result['would_dispatch'])
        self.assertTrue(result['enabled'])
        self.assertEqual(result['repository'], 'acme/widgets')
        self.assertEqual(result['event_type'], 'opened')
        self.assertEqual(result['idempotency_key_fingerprint'], expected_fp)
        self.assertEqual(result['reason'], 'matched')
        self.assertEqual(result['status'], 'planned')
        self.assertFalse(result['delivery_attempted'])
        self.assertFalse(result['dispatch_attempted'])
        self.assertTrue(result['read_only'])
        self.assertTrue(result['policy_active'])
        self.assertIn('observed_at', result)
        serialized = json.dumps(result)
        self.assertNotIn(self.SECRET, serialized)
        self.assertNotIn(signature, serialized)
        self.assertNotIn('PAYLOAD_ONLY_MARKER_GH', serialized)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.audit_bytes(), audit_before)
        self.assert_no_live_calls()

        # GitLab HMAC over canonical JSON, including uppercase hex digits.
        gl_payload = self.gitlab_payload(
            repository='group/proj', action='push',
            marker='PAYLOAD_ONLY_MARKER_GL')
        gl_sig = self.sign(gl_payload, self.PROFILE_SECRET)
        gl_fp, _ = self.fingerprint(gl_payload, source='gitlab', job_id='job2')
        gl_result = b.simulate_event_trigger(
            'alpha', 'job2', 'gitlab', gl_payload, gl_sig)
        self.assertTrue(gl_result['signature_valid'])
        self.assertTrue(gl_result['accepted'])
        self.assertTrue(gl_result['matched'])
        self.assertFalse(gl_result['duplicate'])
        self.assertTrue(gl_result['would_dispatch'])
        self.assertTrue(gl_result['enabled'])
        self.assertEqual(gl_result['repository'], 'group/proj')
        self.assertEqual(gl_result['event_type'], 'push')
        self.assertEqual(gl_result['idempotency_key_fingerprint'], gl_fp)
        self.assertFalse(gl_result['delivery_attempted'])
        self.assertFalse(gl_result['dispatch_attempted'])
        self.assertTrue(gl_result['read_only'])
        upper = 'sha256=' + gl_sig[7:].upper()
        gl_upper = b.simulate_event_trigger(
            'alpha', 'job2', 'gitlab', gl_payload, upper)
        self.assertTrue(gl_upper['signature_valid'])
        self.assertTrue(gl_upper['matched'])

        # GitLab raw X-Gitlab-Token form.
        raw_result = b.simulate_event_trigger(
            'alpha', 'job2', 'gitlab', gl_payload,
            self.sign(gl_payload, self.PROFILE_SECRET, raw=True))
        self.assertTrue(raw_result['signature_valid'])
        self.assertTrue(raw_result['accepted'])
        self.assertTrue(raw_result['matched'])
        self.assertFalse(raw_result['duplicate'])
        self.assertTrue(raw_result['would_dispatch'])
        self.assertEqual(raw_result['idempotency_key_fingerprint'], gl_fp)
        raw_wrong = b.simulate_event_trigger(
            'alpha', 'job2', 'gitlab', gl_payload, self.OTHER_SECRET)
        self.assertFalse(raw_wrong['signature_valid'])
        self.assertFalse(raw_wrong['matched'])
        self.assertEqual(raw_wrong['reason'], 'invalid_signature')
        self.assertEqual(raw_wrong['repository'], '')
        self.assertEqual(raw_wrong['event_type'], '')
        self.assertEqual(raw_wrong['idempotency_key_fingerprint'], '')
        for serialized in (
            json.dumps(gl_result), json.dumps(raw_result), json.dumps(raw_wrong),
        ):
            for secret in (self.PROFILE_SECRET, self.SECRET):
                self.assertNotIn(secret, serialized)
            self.assertNotIn('PAYLOAD_ONLY_MARKER_GL', serialized)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.audit_bytes(), audit_before)
        self.assert_no_live_calls()

    def test_simulate_repository_and_action_filters_casefold_and_no_side_effects(self):
        os.environ['WEBHOOK_SECRET'] = self.SECRET
        apply_result = et.configure_event_trigger(
            'alpha', 'job1', 'github', 'env:WEBHOOK_SECRET',
            ['Acme/Widgets', 'acme/api'], ['Opened', 'Push'], dry_run=False)
        self.assertTrue(apply_result['applied'])
        self.assertEqual(apply_result['allowed_repositories'],
                         ['Acme/Widgets', 'acme/api'])
        self.assertEqual(apply_result['allowed_actions'], ['opened', 'push'])
        before = self.snapshot()
        audit_before = self.audit_bytes()

        payload = self.github_payload(repository='ACME/widgets', action='Opened')
        result = self.simulate(payload=payload)
        fp, _ = self.fingerprint(payload)
        self.assertTrue(result['signature_valid'])
        self.assertTrue(result['accepted'])
        self.assertTrue(result['matched'])
        self.assertFalse(result['duplicate'])
        self.assertTrue(result['would_dispatch'])
        self.assertTrue(result['enabled'])
        self.assertEqual(result['repository'], 'ACME/widgets')
        self.assertEqual(result['event_type'], 'Opened')
        self.assertEqual(result['idempotency_key_fingerprint'], fp)
        self.assertEqual(result['reason'], 'matched')
        self.assertEqual(result['status'], 'planned')

        second = self.github_payload(repository='ACME/API', action='PUSH')
        second_result = self.simulate(payload=second)
        self.assertTrue(second_result['matched'])
        self.assertTrue(second_result['would_dispatch'])
        self.assertEqual(second_result['repository'], 'ACME/API')
        self.assertEqual(second_result['event_type'], 'PUSH')

        repo_denied = self.simulate(
            payload=self.github_payload(repository='other/repo', action='opened'))
        self.assertTrue(repo_denied['signature_valid'])
        self.assertTrue(repo_denied['accepted'])
        self.assertFalse(repo_denied['matched'])
        self.assertFalse(repo_denied['duplicate'])
        self.assertFalse(repo_denied['would_dispatch'])
        self.assertTrue(repo_denied['enabled'])
        self.assertEqual(repo_denied['repository'], 'other/repo')
        self.assertEqual(repo_denied['event_type'], 'opened')
        self.assertEqual(repo_denied['reason'], 'repository_not_allowed')
        self.assertEqual(repo_denied['status'], 'filtered_out')
        self.assertEqual(repo_denied['idempotency_key_fingerprint'], '')
        self.assertFalse(repo_denied['delivery_attempted'])
        self.assertFalse(repo_denied['dispatch_attempted'])

        missing_repo = self.simulate(
            payload={'action': 'opened'},
            signature=self.sign({'action': 'opened'}, self.SECRET))
        self.assertFalse(missing_repo['matched'])
        self.assertEqual(missing_repo['repository'], '')
        self.assertEqual(missing_repo['reason'], 'repository_not_allowed')

        action_denied = self.simulate(
            payload=self.github_payload(repository='acme/widgets', action='closed'))
        self.assertTrue(action_denied['signature_valid'])
        self.assertTrue(action_denied['accepted'])
        self.assertFalse(action_denied['matched'])
        self.assertFalse(action_denied['duplicate'])
        self.assertFalse(action_denied['would_dispatch'])
        self.assertTrue(action_denied['enabled'])
        self.assertEqual(action_denied['repository'], 'acme/widgets')
        self.assertEqual(action_denied['event_type'], 'closed')
        self.assertEqual(action_denied['reason'], 'action_not_allowed')
        self.assertEqual(action_denied['status'], 'filtered_out')
        self.assertEqual(action_denied['idempotency_key_fingerprint'], '')

        missing_action_payload = {'repository': {'full_name': 'acme/widgets'}}
        missing_action = self.simulate(
            payload=missing_action_payload,
            signature=self.sign(missing_action_payload, self.SECRET))
        self.assertFalse(missing_action['matched'])
        self.assertEqual(missing_action['event_type'], '')
        self.assertEqual(missing_action['reason'], 'action_not_allowed')
        self.assertFalse(missing_action['duplicate'])
        self.assertFalse(missing_action['would_dispatch'])
        self.assertEqual(missing_action['idempotency_key_fingerprint'], '')

        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.audit_bytes(), audit_before)
        self.assert_no_live_calls()

    def test_simulate_rejects_unicode_casefold_repository_and_action_spoofs(self):
        os.environ['WEBHOOK_SECRET'] = self.SECRET
        et.configure_event_trigger(
            'alpha', 'job1', 'github', 'env:WEBHOOK_SECRET',
            ['acme/widgets'], ['push'], dry_run=False)
        before = self.snapshot()
        audit_before = self.audit_bytes()

        # U+017F (long s) casefolds to ASCII 's' but is not the allowlisted token.
        repo_spoof = self.github_payload(
            repository='acme/widget\u017f', action='push')
        repo_result = self.simulate(payload=repo_spoof)
        self.assertTrue(repo_result['signature_valid'])
        self.assertTrue(repo_result['accepted'])
        self.assertFalse(repo_result['matched'])
        self.assertFalse(repo_result['would_dispatch'])
        self.assertEqual(repo_result['reason'], 'repository_not_allowed')
        self.assertEqual(repo_result['status'], 'filtered_out')
        self.assertEqual(repo_result['idempotency_key_fingerprint'], '')

        action_spoof = self.github_payload(
            repository='acme/widgets', action='pu\u017fh')
        action_result = self.simulate(payload=action_spoof)
        self.assertTrue(action_result['signature_valid'])
        self.assertTrue(action_result['accepted'])
        self.assertFalse(action_result['matched'])
        self.assertFalse(action_result['would_dispatch'])
        self.assertEqual(action_result['reason'], 'action_not_allowed')
        self.assertEqual(action_result['status'], 'filtered_out')
        self.assertEqual(action_result['idempotency_key_fingerprint'], '')
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.audit_bytes(), audit_before)
        self.assert_no_live_calls()

    def test_idempotency_keys_domain_separated_and_scoped(self):
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read', 'operate'])
        os.environ['WEBHOOK_SECRET'] = self.SECRET
        et.configure_event_trigger(
            'alpha', 'job1', 'github', 'env:WEBHOOK_SECRET',
            ['acme/widgets'], ['opened'], dry_run=False)
        et.configure_event_trigger(
            'alpha', 'job2', 'github', 'env:WEBHOOK_SECRET',
            ['acme/widgets'], ['opened'], dry_run=False)
        et.configure_event_trigger(
            'alpha', 'job3', 'gitlab', 'env:WEBHOOK_SECRET',
            ['group/proj'], ['push'], dry_run=False)
        first = self.github_payload(marker='domain-a', seq=1)
        second = self.github_payload(marker='domain-b', seq=2)
        digest_hex = hashlib.sha256(self.canonical_bytes(first)).hexdigest()
        self.assertRegex(digest_hex, '^[0-9a-f]{64}$')
        fp_payload, _ = self.fingerprint(first)
        fp_delivery_collision, _ = self.fingerprint(second, digest_hex)
        fp_job2, _ = self.fingerprint(
            second, 'shared-delivery-001', job_id='job2')
        gl_payload = self.gitlab_payload(marker='domain-gl')
        fp_gl, _ = self.fingerprint(
            gl_payload, 'shared-delivery-001', source='gitlab', job_id='job3')

        with mock.patch.object(
                v, 'run_bot_job', new_callable=mock.AsyncMock,
                return_value={'ok': True}) as run:
            dispatched_first = self.ingest(payload=first, dry_run=False)
            self.assertTrue(dispatched_first['dispatched'])
            self.assertEqual(
                dispatched_first['idempotency_key_fingerprint'], fp_payload)

            # A delivery_id equal to another payload's digest is a different
            # idempotency domain and must not collide with the payload key.
            collided = self.ingest(
                payload=second, delivery_id=digest_hex, dry_run=False)
            self.assertTrue(collided['dispatched'])
            self.assertFalse(collided['duplicate'])
            self.assertEqual(
                collided['idempotency_key_fingerprint'], fp_delivery_collision)

            # Same delivery_id is scoped per job and source.
            job1_shared = self.ingest(
                payload=second, delivery_id='shared-delivery-001', dry_run=False)
            job2_shared = self.ingest(
                payload=second, delivery_id='shared-delivery-001',
                job_id='job2', dry_run=False)
            job3_shared = self.ingest(
                payload=gl_payload,
                signature=self.sign(gl_payload, self.SECRET, source='gitlab'),
                source='gitlab', delivery_id='shared-delivery-001',
                job_id='job3', dry_run=False)
            for result in (job1_shared, job2_shared, job3_shared):
                self.assertTrue(result['dispatched'])
                self.assertFalse(result['duplicate'])
            self.assertEqual(
                job1_shared['idempotency_key_fingerprint'],
                self.fingerprint(second, 'shared-delivery-001')[0])
            self.assertEqual(
                job2_shared['idempotency_key_fingerprint'], fp_job2)
            self.assertEqual(job3_shared['idempotency_key_fingerprint'], fp_gl)
            self.assertEqual(len({
                dispatched_first['idempotency_key_fingerprint'],
                collided['idempotency_key_fingerprint'],
                job1_shared['idempotency_key_fingerprint'],
                job2_shared['idempotency_key_fingerprint'],
                job3_shared['idempotency_key_fingerprint'],
            }), 5)
            self.assertEqual(run.await_count, 5)

            replay = self.ingest(
                payload=second, delivery_id='shared-delivery-001', dry_run=False)
            self.assertTrue(replay['duplicate'])
            self.assertFalse(replay['dispatched'])
            self.assertFalse(replay['applied'])
            self.assertEqual(run.await_count, 5)
        self.assert_no_live_calls()

    def test_simulate_invalid_signatures_source_mismatch_and_disabled(self):
        os.environ['WEBHOOK_SECRET'] = self.SECRET
        et.configure_event_trigger(
            'alpha', 'job1', 'github', 'env:WEBHOOK_SECRET',
            ['acme/widgets'], ['opened'], dry_run=False)
        et.configure_event_trigger(
            'alpha', 'job2', 'github', 'env:WEBHOOK_SECRET',
            ['acme/widgets'], ['opened'], enabled=False, dry_run=False)
        before = self.snapshot()
        audit_before = self.audit_bytes()
        payload = self.github_payload(marker='PAYLOAD_MARKER_SIGNATURE')
        good = self.sign(payload, self.SECRET)
        cases = [
            '', None, '   ', 123, b'sha256=' + b'0' * 64,
            'sha256=' + '0' * 64,
            self.sign(payload, self.OTHER_SECRET),
            self.SECRET,
            'sha1=' + '0' * 64,
            'sha256=' + 'g' * 64,
            'sha256=' + 'A' * 63,
            'a' * 600,
            '\ud800',
        ]
        for signature in cases:
            with self.subTest(signature=repr(signature)[:40]):
                result = self.simulate(payload=payload, signature=signature)
                self.assertFalse(result['signature_valid'])
                self.assertFalse(result['accepted'])
                self.assertFalse(result['matched'])
                self.assertFalse(result['duplicate'])
                self.assertFalse(result['would_dispatch'])
                self.assertFalse(result['enabled'])
                self.assertEqual(result['repository'], '')
                self.assertEqual(result['event_type'], '')
                self.assertEqual(result['idempotency_key_fingerprint'], '')
                self.assertEqual(result['reason'], 'invalid_signature')
                self.assertEqual(result['status'], 'rejected')
                self.assertFalse(result['delivery_attempted'])
                self.assertFalse(result['dispatch_attempted'])
                self.assertTrue(result['read_only'])
                serialized = json.dumps(result)
                self.assertNotIn(self.SECRET, serialized)
                self.assertNotIn(good, serialized)
                self.assertNotIn('PAYLOAD_MARKER_SIGNATURE', serialized)

        # Source mismatch is detected before secret resolution/filter details.
        os.environ.pop('WEBHOOK_SECRET', None)
        gl_payload = self.gitlab_payload(repository='acme/widgets', action='opened')
        mismatch = et.simulate_event_trigger(
            'alpha', 'job1', 'gitlab', gl_payload,
            self.sign(gl_payload, self.SECRET))
        self.assertFalse(mismatch['signature_valid'])
        self.assertFalse(mismatch['accepted'])
        self.assertFalse(mismatch['matched'])
        self.assertFalse(mismatch['duplicate'])
        self.assertFalse(mismatch['would_dispatch'])
        self.assertFalse(mismatch['enabled'])
        self.assertEqual(mismatch['reason'], 'source_mismatch')
        self.assertEqual(mismatch['code'], 'source_mismatch')
        self.assertEqual(mismatch['repository'], '')
        self.assertEqual(mismatch['event_type'], '')
        self.assertEqual(mismatch['idempotency_key_fingerprint'], '')
        os.environ['WEBHOOK_SECRET'] = self.SECRET

        # Disabled trigger accepts a matching signed event but never dispatches.
        disabled = self.simulate(
            payload=payload, signature=good, job_id='job2')
        fp, _ = self.fingerprint(payload, job_id='job2')
        self.assertTrue(disabled['signature_valid'])
        self.assertTrue(disabled['accepted'])
        self.assertTrue(disabled['matched'])
        self.assertFalse(disabled['duplicate'])
        self.assertFalse(disabled['would_dispatch'])
        self.assertFalse(disabled['enabled'])
        self.assertEqual(disabled['repository'], 'acme/widgets')
        self.assertEqual(disabled['event_type'], 'opened')
        self.assertEqual(disabled['idempotency_key_fingerprint'], fp)
        self.assertEqual(disabled['reason'], 'trigger_disabled')
        self.assertEqual(disabled['status'], 'disabled')
        self.assertFalse(disabled['delivery_attempted'])
        self.assertFalse(disabled['dispatch_attempted'])
        self.assertTrue(disabled['read_only'])
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.audit_bytes(), audit_before)
        self.assert_no_live_calls()

    def test_simulate_profile_env_and_env_secret_missing_short_and_safe(self):
        self.configure(secret_ref='profile_env:PROFILE_WEBHOOK_SECRET')
        self.configure(job_id='job2', secret_ref='env:WEBHOOK_SECRET')
        payload = self.github_payload(marker='PAYLOAD_SECRET_TEST')
        short = 'S' * 15
        valid_sig = self.sign(payload, self.PROFILE_SECRET)
        before = self.snapshot()
        audit_before = self.audit_bytes()

        # Missing .env -> unavailable secret reference, never a traceback/leak.
        result = self.simulate(payload=payload, signature=valid_sig)
        self.assertFalse(result['signature_valid'])
        self.assertFalse(result['accepted'])
        self.assertFalse(result['matched'])
        self.assertFalse(result['would_dispatch'])
        self.assertEqual(result['reason'], 'signature_secret_unavailable')
        self.assertEqual(result['repository'], '')
        self.assertEqual(result['event_type'], '')
        self.assertEqual(result['idempotency_key_fingerprint'], '')
        self.assertNotIn(self.PROFILE_SECRET, json.dumps(result))
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.audit_bytes(), audit_before)

        # Short/empty profile_env secret values are unusable and never echoed.
        for value in (short, '', '   ', 'Q' * 10):
            self.write_env('PROFILE_WEBHOOK_SECRET=' + value + '\n')
            case_before = self.snapshot()
            case_result = self.simulate(
                payload=payload,
                signature=self.sign(payload, value if value.strip() else self.PROFILE_SECRET))
            self.assertFalse(case_result['signature_valid'])
            self.assertEqual(case_result['reason'], 'signature_secret_unavailable')
            if value.strip():
                self.assertNotIn(value.strip(), json.dumps(case_result))
            self.assertNotIn(self.PROFILE_SECRET, json.dumps(case_result))
            self.assertEqual(self.snapshot(), case_before)
            self.assertEqual(self.audit_bytes(), audit_before)

        # Exactly sixteen characters is sufficient.
        self.write_env('PROFILE_WEBHOOK_SECRET=' + self.SIXTEEN_SECRET + '\n')
        case_before = self.snapshot()
        sixteen = self.simulate(
            payload=payload,
            signature=self.sign(payload, self.SIXTEEN_SECRET))
        self.assertTrue(sixteen['signature_valid'])
        self.assertTrue(sixteen['accepted'])
        self.assertTrue(sixteen['matched'])
        self.assertTrue(sixteen['would_dispatch'])
        self.assertNotIn(self.SIXTEEN_SECRET, json.dumps(sixteen))
        self.assertEqual(self.snapshot(), case_before)
        self.assertEqual(self.audit_bytes(), audit_before)

        # Symlinked .env is refused and degrades to unavailable, not leaked.
        external = self.root / 'external-env-file'
        external.write_text('PROFILE_WEBHOOK_SECRET=' + self.PROFILE_SECRET + '\n')
        env_path = self.home / '.env'
        env_path.unlink()
        env_path.symlink_to(external)
        case_before = self.snapshot()
        symlink_result = self.simulate(payload=payload, signature=valid_sig)
        self.assertFalse(symlink_result['signature_valid'])
        self.assertEqual(symlink_result['reason'], 'signature_secret_unavailable')
        self.assertNotIn(self.PROFILE_SECRET, json.dumps(symlink_result))
        self.assertEqual(self.snapshot(), case_before)
        self.assertEqual(self.audit_bytes(), audit_before)

        # Environment reference: missing, short, valid, whitespace-padded valid.
        self.assertNotIn('WEBHOOK_SECRET', os.environ)
        env_missing = self.simulate(payload=payload, signature=valid_sig, job_id='job2')
        self.assertFalse(env_missing['signature_valid'])
        self.assertEqual(env_missing['reason'], 'signature_secret_unavailable')
        self.assertEqual(self.snapshot(), case_before)
        os.environ['WEBHOOK_SECRET'] = short
        env_short = self.simulate(payload=payload, signature=valid_sig, job_id='job2')
        self.assertFalse(env_short['signature_valid'])
        self.assertEqual(env_short['reason'], 'signature_secret_unavailable')
        self.assertNotIn(short, json.dumps(env_short))
        os.environ['WEBHOOK_SECRET'] = self.SECRET
        env_valid = self.simulate(
            payload=payload, signature=self.sign(payload, self.SECRET), job_id='job2')
        self.assertTrue(env_valid['signature_valid'])
        self.assertTrue(env_valid['matched'])
        self.assertNotIn(self.SECRET, json.dumps(env_valid))
        os.environ['WEBHOOK_SECRET'] = '  ' + self.SECRET + '  '
        padded = self.simulate(
            payload=payload, signature=self.sign(payload, self.SECRET), job_id='job2')
        self.assertTrue(padded['signature_valid'])
        self.assertTrue(padded['matched'])
        self.assertNotIn(self.SECRET, json.dumps(padded))
        self.assertEqual(self.audit_bytes(), audit_before)
        self.assertEqual(self.snapshot(), case_before)
        self.assert_no_live_calls()

    def test_simulate_duplicate_delivery_and_delivery_id_key_determinism(self):
        os.environ['WEBHOOK_SECRET'] = self.SECRET
        et.configure_event_trigger(
            'alpha', 'job1', 'github', 'env:WEBHOOK_SECRET',
            ['acme/widgets'], ['opened'], dry_run=False)
        payload = self.github_payload(marker='one')
        reordered = {
            'marker': 'one',
            'repository': {'id': 42, 'full_name': 'acme/widgets'},
            'sender': {'login': 'synthetic-user'},
            'action': 'opened',
        }
        fp, key_hash = self.fingerprint(payload)
        before = self.snapshot()
        audit_before = self.audit_bytes()
        first = self.simulate(payload=payload)
        second = self.simulate(payload=reordered)
        self.assertFalse(first['duplicate'])
        self.assertTrue(first['would_dispatch'])
        self.assertEqual(first['idempotency_key_fingerprint'], fp)
        self.assertEqual(second['idempotency_key_fingerprint'], fp)
        self.assertFalse(second['duplicate'])
        self.assertTrue(second['would_dispatch'])

        different = self.github_payload(marker='two')
        diff_fp, _ = self.fingerprint(different)
        self.assertNotEqual(diff_fp, fp)
        self.assertEqual(
            self.simulate(payload=different)['idempotency_key_fingerprint'], diff_fp)

        delivery_fp, _ = self.fingerprint(payload, 'delivery-001')
        self.assertNotEqual(delivery_fp, fp)
        with_id_1 = self.simulate(payload=payload, delivery_id='delivery-001')
        with_id_2 = self.simulate(payload=different, delivery_id='delivery-001')
        self.assertEqual(with_id_1['idempotency_key_fingerprint'], delivery_fp)
        self.assertEqual(with_id_2['idempotency_key_fingerprint'], delivery_fp)
        self.assertFalse(with_id_1['duplicate'])
        self.assertFalse(with_id_2['duplicate'])
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.audit_bytes(), audit_before)

        with mock.patch.object(
                v, 'run_bot_job', new_callable=mock.AsyncMock,
                return_value={'ok': True}) as run:
            applied = self.ingest(payload=payload, dry_run=False, via_b=False)
            self.assertTrue(applied['dispatched'])
            self.assertFalse(applied['duplicate'])
            self.assertEqual(run.await_count, 1)
            rows = self.db_rows('event_deliveries')
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]['idempotency_key_hash'], key_hash)
            self.assertEqual(rows[0]['status'], 'dispatched')

            after_apply = self.snapshot()
            audit_after_apply = self.audit_bytes()
            duplicate = self.simulate(payload=payload)
            self.assertTrue(duplicate['signature_valid'])
            self.assertTrue(duplicate['accepted'])
            self.assertTrue(duplicate['matched'])
            self.assertTrue(duplicate['duplicate'])
            self.assertFalse(duplicate['would_dispatch'])
            self.assertTrue(duplicate['enabled'])
            self.assertEqual(duplicate['repository'], 'acme/widgets')
            self.assertEqual(duplicate['event_type'], 'opened')
            self.assertEqual(duplicate['idempotency_key_fingerprint'], fp)
            self.assertEqual(duplicate['reason'], 'duplicate_event')
            self.assertEqual(duplicate['status'], 'duplicate')
            self.assertFalse(duplicate['delivery_attempted'])
            self.assertFalse(duplicate['dispatch_attempted'])
            self.assertTrue(duplicate['read_only'])
            self.assertEqual(self.snapshot(), after_apply)
            self.assertEqual(self.audit_bytes(), audit_after_apply)
            self.assertEqual(run.await_count, 1)

            reordered_dup = self.simulate(payload=reordered)
            self.assertTrue(reordered_dup['duplicate'])
            self.assertFalse(reordered_dup['would_dispatch'])
            self.assertEqual(reordered_dup['idempotency_key_fingerprint'], fp)

            different_again = self.simulate(payload=different)
            self.assertFalse(different_again['duplicate'])
            self.assertTrue(different_again['would_dispatch'])
            self.assertEqual(different_again['idempotency_key_fingerprint'], diff_fp)

            # delivery_id overrides the payload digest for deduplication.
            id_applied = self.ingest(
                payload=payload, delivery_id='delivery-001', dry_run=False, via_b=False)
            self.assertTrue(id_applied['dispatched'])
            self.assertFalse(id_applied['duplicate'])
            self.assertEqual(run.await_count, 2)
            rows = self.db_rows('event_deliveries')
            self.assertEqual(len(rows), 2)
            self.assertIn(delivery_fp, [r['idempotency_key_hash'][:16] for r in rows])

            after_id = self.snapshot()
            audit_after_id = self.audit_bytes()
            same_id_dup = self.simulate(payload=different, delivery_id='delivery-001')
            self.assertTrue(same_id_dup['duplicate'])
            self.assertTrue(same_id_dup['matched'])
            self.assertFalse(same_id_dup['would_dispatch'])
            self.assertEqual(same_id_dup['idempotency_key_fingerprint'], delivery_fp)
            other_id = self.simulate(payload=different, delivery_id='delivery-002')
            self.assertFalse(other_id['duplicate'])
            self.assertTrue(other_id['would_dispatch'])
            self.assertEqual(
                other_id['idempotency_key_fingerprint'],
                self.fingerprint(different, 'delivery-002')[0])
            self.assertEqual(self.snapshot(), after_id)
            self.assertEqual(self.audit_bytes(), audit_after_id)
            self.assertEqual(run.await_count, 2)
        self.assert_no_live_calls()

    def test_simulate_payload_event_type_delivery_and_identifier_bounds(self):
        before = self.snapshot()
        deep = {}
        cursor = deep
        for _ in range(40):
            cursor['a'] = {}
            cursor = cursor['a']
        huge_string = 'a' * (et.MAX_PAYLOAD_BYTES + 1)
        huge_object = {'k%04d' % i: 'v' * 100 for i in range(1024)}
        payload_cases = [
            ([], 'payload must be a JSON object'),
            ('text', 'payload must be a JSON object'),
            (None, 'payload must be a JSON object'),
            (123, 'payload must be a JSON object'),
            (True, 'payload must be a JSON object'),
            ({'x': object()}, 'must contain only JSON values'),
            ({'x': {1, 2}}, 'must contain only JSON values'),
            ({'x': b'bytes'}, 'must contain only JSON values'),
            ({'x': complex(1, 2)}, 'must contain only JSON values'),
            ({'x': float('nan')}, 'non-finite number'),
            ({'x': float('inf')}, 'non-finite number'),
            ({'x': float('-inf')}, 'non-finite number'),
            ({1: 'x'}, 'keys must be strings'),
            ({'a' * 1025: 'x'}, 'unsafe key'),
            ({'bad\x00key': 'x'}, 'unsafe key'),
            ({'bad\u2028key': 'x'}, 'unsafe key'),
            ({'\ud800': 'x'}, 'unsafe key'),
            ({'x': huge_string}, 'Invalid payload'),
            ({'x': 'bad\x00value'}, 'Invalid payload'),
            ({'x': 'bad\x1bvalue'}, 'Invalid payload'),
            ({'x': 'bad\x7fvalue'}, 'Invalid payload'),
            ({'x': 'bad\u2028value'}, 'Invalid payload'),
            ({'x': 'bad\ud800value'}, 'Invalid payload'),
            (deep, 'nesting is too deep'),
            (huge_object, 'exceeds 64 KiB'),
        ]
        for payload, pattern in payload_cases:
            with self.subTest(payload_type=type(payload).__name__, pattern=pattern):
                with self.assertRaises(b.BridgeError) as caught:
                    et.simulate_event_trigger(
                        'alpha', 'job1', 'github', payload,
                        'sha256=' + '0' * 64)
                message = str(caught.exception)
                self.assertIn(pattern, message)
                self.assertLess(len(message), 300)
                self.assertNotIn(self.SECRET, message)
                self.assertNotIn('bad\x00value', message)
                self.assertNotIn('a' * 100, message)
        self.assertEqual(self.snapshot(), before)
        self.assertFalse((b.BASE / et.STORE_NAME).exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())

        payload = self.github_payload()
        signature = self.sign(payload, self.SECRET)
        for event_type in (123, 'x' * 129, 'bad\x00event', '\ud800'):
            with self.subTest(event_type=repr(event_type)[:30]):
                with self.assertRaisesRegex(
                        b.BridgeError,
                        'event_type must be a safe string of at most 128 characters'):
                    et.simulate_event_trigger(
                        'alpha', 'job1', 'github', payload, signature,
                        event_type=event_type)
        for delivery_id in (123, 'bad id', 'bad/id', 'bad\nid', 'd' * 257):
            with self.subTest(delivery_id=repr(delivery_id)[:30]):
                with self.assertRaisesRegex(b.BridgeError, 'Invalid delivery_id'):
                    et.simulate_event_trigger(
                        'alpha', 'job1', 'github', payload, signature,
                        delivery_id=delivery_id)
        for source in (123, 'bitbucket', ''):
            with self.subTest(source=source):
                with self.assertRaises(b.BridgeError) as caught:
                    et.simulate_event_trigger(
                        'alpha', 'job1', source, payload, signature)
                self.assertTrue(str(caught.exception))
        for job_id in ('', '../job', 123, 'j' * 129):
            with self.subTest(job_id=repr(job_id)[:20]):
                with self.assertRaisesRegex(b.BridgeError, 'Invalid job_id'):
                    et.simulate_event_trigger(
                        'alpha', job_id, 'github', payload, signature)
        self.assertEqual(self.snapshot(), before)
        self.assertFalse((b.BASE / et.STORE_NAME).exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assert_no_live_calls()

    def test_simulate_policy_read_denied_source_and_invalid_policy_no_data(self):
        self.seed_jobs(jobs=[dict(
            id='jobb', name='Beta Secret Job', prompt='beta secret prompt',
            schedule={'kind': 'cron', 'expr': '0 9 * * *'},
            timezone='UTC', deliver='local', enabled=True)], home=self.beta_home)
        os.environ['WEBHOOK_SECRET'] = self.SECRET
        os.environ['BETA_WEBHOOK_SECRET'] = self.OTHER_SECRET
        et.configure_event_trigger(
            'alpha', 'job1', 'github', 'env:WEBHOOK_SECRET',
            ['acme/widgets'], ['opened'], dry_run=False)
        et.configure_event_trigger(
            'beta', 'jobb', 'github', 'env:BETA_WEBHOOK_SECRET',
            ['beta/secret-repo'], ['opened'], dry_run=False)
        beta_payload = self.github_payload(
            repository='beta/secret-repo', action='opened',
            marker='BETA_PAYLOAD_SECRET')
        beta_sig = self.sign(beta_payload, self.OTHER_SECRET)
        alpha_payload = self.github_payload(marker='ALPHA_PAYLOAD_SECRET')
        alpha_sig = self.sign(alpha_payload, self.SECRET)

        self.policy(allowed_bots=['alpha'], allowed_tiers=['read', 'operate'])
        before = self.snapshot()
        audit_before = self.audit_bytes()
        for fn in (
            lambda: b.simulate_event_trigger(
                'beta', 'jobb', 'github', beta_payload, beta_sig),
            lambda: et.simulate_event_trigger(
                'beta', 'jobb', 'github', beta_payload, beta_sig),
        ):
            with self.assertRaises(b.BridgeError) as caught:
                fn()
            message = str(caught.exception)
            self.assertIn('Policy denies access to this bot', message)
            for secret in (
                'beta/secret-repo', 'Beta Secret Job', 'BETA_PAYLOAD_SECRET',
                self.OTHER_SECRET, 'BETA_WEBHOOK_SECRET',
            ):
                self.assertNotIn(secret, message)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.audit_bytes(), audit_before)

        # The read tool works when read is allowed.
        allowed = b.simulate_event_trigger(
            'alpha', 'job1', 'github', alpha_payload, alpha_sig)
        self.assertTrue(allowed['accepted'])
        self.assertTrue(allowed['matched'])
        self.assertTrue(allowed['policy_active'])
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.audit_bytes(), audit_before)

        # Operate-only tier still denies the read simulation tool.
        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'])
        before = self.snapshot()
        audit_before = self.audit_bytes()
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: read'):
            b.simulate_event_trigger(
                'alpha', 'job1', 'github', alpha_payload, alpha_sig)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.audit_bytes(), audit_before)

        # Source policy applies to simulation after configuration.
        self.policy(
            allowed_bots=['alpha'], allowed_tiers=['read'],
            allowed_sources=['gitlab'])
        before = self.snapshot()
        audit_before = self.audit_bytes()
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies this event source'):
            b.simulate_event_trigger(
                'alpha', 'job1', 'github', alpha_payload, alpha_sig)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.audit_bytes(), audit_before)

        # Invalid policy fails closed without payload/secret disclosure.
        for invalid_policy in (
            '{broken token=policy-secret',
            '{}',
            json.dumps({'allowed_bots': ['alpha'], 'allowed_tiers': ['root']}),
        ):
            (b.BASE / 'policy.json').write_text(invalid_policy)
            before = self.snapshot()
            audit_before = self.audit_bytes()
            with self.subTest(policy=invalid_policy[:40]):
                with self.assertRaises(b.BridgeError) as caught:
                    b.simulate_event_trigger(
                        'alpha', 'job1', 'github', alpha_payload, alpha_sig)
                self.assertEqual(str(caught.exception), 'Invalid policy file; access denied')
                self.assertNotIn('policy-secret', str(caught.exception))
                self.assertNotIn('ALPHA_PAYLOAD_SECRET', str(caught.exception))
                self.assertEqual(self.snapshot(), before)
                self.assertEqual(self.audit_bytes(), audit_before)
        self.assert_no_live_calls()

    # ------------------------------------------------------------------
    # 3. Ingestion preview, apply, dedupe and dispatch failures
    # ------------------------------------------------------------------
    def test_ingest_preview_dry_run_writes_nothing_and_matches_simulate(self):
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read', 'operate'])
        os.environ['WEBHOOK_SECRET'] = self.SECRET
        et.configure_event_trigger(
            'alpha', 'job1', 'github', 'env:WEBHOOK_SECRET',
            ['acme/widgets'], ['opened'], dry_run=False)
        payload = self.github_payload(marker='PREVIEW_PAYLOAD')
        signature = self.sign(payload, self.SECRET)
        before = self.snapshot()
        audit_before = self.audit_bytes()
        preview = asyncio.run(b.ingest_event_trigger(
            'alpha', 'job1', 'github', payload, signature))
        self.assertTrue(preview['dry_run'])
        self.assertFalse(preview['applied'])
        self.assertFalse(preview['dispatched'])
        self.assertFalse(preview['dispatch_attempted'])
        self.assertFalse(preview['delivery_attempted'])
        self.assertTrue(preview['would_dispatch'])
        self.assertTrue(preview['read_only'])
        self.assertTrue(preview['signature_valid'])
        self.assertTrue(preview['accepted'])
        self.assertTrue(preview['matched'])
        self.assertFalse(preview['duplicate'])
        self.assertTrue(preview['enabled'])
        self.assertEqual(preview['repository'], 'acme/widgets')
        self.assertEqual(preview['event_type'], 'opened')
        self.assertEqual(preview['reason'], 'matched')
        self.assertEqual(preview['status'], 'planned')
        self.assertEqual(preview['idempotency_key_fingerprint'],
                         self.fingerprint(payload)[0])
        self.assertTrue(preview['policy_active'])
        self.assertNotIn('audit', preview)
        self.assertNotIn(self.SECRET, json.dumps(preview))
        self.assertNotIn('PREVIEW_PAYLOAD', json.dumps(preview))
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.audit_bytes(), audit_before)
        self.assertEqual(self.db_rows('event_deliveries'), [])

        simulated = b.simulate_event_trigger(
            'alpha', 'job1', 'github', payload, signature)
        for field in (
            'bot', 'job_id', 'source', 'signature_valid', 'accepted',
            'matched', 'duplicate', 'would_dispatch', 'enabled',
            'repository', 'event_type', 'idempotency_key_fingerprint',
            'reason', 'status', 'delivery_attempted', 'dispatch_attempted',
        ):
            self.assertEqual(preview[field], simulated[field])
        self.assertTrue(simulated['read_only'])
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.audit_bytes(), audit_before)
        self.assert_no_live_calls()

    def test_ingest_apply_dispatches_once_audits_and_replay_is_duplicate(self):
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read', 'operate'])
        os.environ['WEBHOOK_SECRET'] = self.SECRET
        trigger = et.configure_event_trigger(
            'alpha', 'job1', 'github', 'env:WEBHOOK_SECRET',
            ['acme/widgets'], ['opened'], dry_run=False)
        payload = self.github_payload(
            marker='PAYLOAD_ONLY_MARKER_INGEST', sequence=1)
        signature = self.sign(payload, self.SECRET)
        fp, key_hash = self.fingerprint(payload)
        audit_before = b.BASE / 'audit.jsonl'
        self.assertEqual(len(self.audit_rows()), 1)
        with mock.patch.object(
                v, 'run_bot_job', new_callable=mock.AsyncMock,
                return_value={'ok': True, 'applied': True}) as run:
            result = asyncio.run(b.ingest_event_trigger(
                'alpha', 'job1', 'github', payload, signature, dry_run=False))
            run.assert_awaited_once_with('alpha', 'job1', dry_run=False)
            self.assertTrue(result['signature_valid'])
            self.assertTrue(result['accepted'])
            self.assertTrue(result['matched'])
            self.assertFalse(result['duplicate'])
            self.assertFalse(result['would_dispatch'])
            self.assertTrue(result['enabled'])
            self.assertTrue(result['dispatched'])
            self.assertTrue(result['applied'])
            self.assertFalse(result['dry_run'])
            self.assertTrue(result['dispatch_attempted'])
            self.assertFalse(result['delivery_attempted'])
            self.assertFalse(result['read_only'])
            self.assertEqual(result['status'], 'dispatched')
            self.assertEqual(result['reason'], 'dispatched')
            self.assertEqual(result['error'], '')
            self.assertEqual(result['repository'], 'acme/widgets')
            self.assertEqual(result['event_type'], 'opened')
            self.assertEqual(result['idempotency_key_fingerprint'], fp)
            self.assertTrue(result['policy_active'])
            audit = result['audit']
            self.assertEqual(audit['action'], 'ingest_event_trigger')
            self.assertEqual(audit['tier'], 'operate')
            self.assertEqual(audit['outcome'], 'dispatched')
            self.assertEqual(audit['revision'], trigger['revision'])
            self.assertEqual(audit['error'], '')
            self.assertTrue(audit['recorded'])
            self.assertIn('recorded_at', audit)
            serialized = json.dumps(result)
            self.assertNotIn(self.SECRET, serialized)
            self.assertNotIn(signature, serialized)
            self.assertNotIn('PAYLOAD_ONLY_MARKER_INGEST', serialized)
            self.assertNotIn('PAYLOAD_ONLY_MARKER_INGEST',
                             (b.BASE / 'audit.jsonl').read_text())
            self.assertNotIn(self.SECRET, (b.BASE / 'audit.jsonl').read_text())
            self.assertNotIn(self.SECRET.encode(),
                             (b.BASE / et.STORE_NAME).read_bytes())
            self.assertNotIn(b'PAYLOAD_ONLY_MARKER_INGEST',
                             (b.BASE / et.STORE_NAME).read_bytes())

            rows = self.db_rows('event_deliveries')
            self.assertEqual(len(rows), 1)
            row = rows[0]
            self.assertEqual(row['bot'], 'alpha')
            self.assertEqual(row['job_id'], 'job1')
            self.assertEqual(row['source'], 'github')
            self.assertEqual(row['idempotency_key_hash'], key_hash)
            self.assertEqual(row['event_type'], 'opened')
            self.assertEqual(row['repository'], 'acme/widgets')
            self.assertEqual(row['status'], 'dispatched')
            self.assertTrue(row['received_at'])
            self.assertTrue(row['dispatched_at'])
            self.assertEqual(row['error'], '')
            receipts = [r for r in self.audit_rows()
                        if r['action'] == 'ingest_event_trigger']
            self.assertEqual(len(receipts), 1)
            self.assertEqual(receipts[0]['tier'], 'operate')
            self.assertEqual(receipts[0]['outcome'], 'dispatched')
            self.assertEqual(receipts[0]['revision'], trigger['revision'])
            self.assertEqual(receipts[0]['error'], '')
            self.assertEqual(stat.S_IMODE(audit_before.stat().st_mode), 0o600)
            self.assertEqual(run.await_count, 1)

            snapshot_after = self.snapshot()
            audit_after = b.BASE / 'audit.jsonl'
            audit_bytes_after = audit_after.read_bytes()
            replay = asyncio.run(b.ingest_event_trigger(
                'alpha', 'job1', 'github', payload, signature, dry_run=False))
            self.assertTrue(replay['signature_valid'])
            self.assertTrue(replay['accepted'])
            self.assertTrue(replay['matched'])
            self.assertTrue(replay['duplicate'])
            self.assertFalse(replay['would_dispatch'])
            self.assertFalse(replay['dispatched'])
            self.assertFalse(replay['applied'])
            self.assertFalse(replay['dispatch_attempted'])
            self.assertFalse(replay['delivery_attempted'])
            self.assertFalse(replay['read_only'])
            self.assertEqual(replay['status'], 'duplicate')
            self.assertEqual(replay['reason'], 'duplicate_event')
            self.assertEqual(replay['idempotency_key_fingerprint'], fp)
            self.assertNotIn('audit', replay)
            self.assertNotIn(self.SECRET, json.dumps(replay))
            self.assertEqual(run.await_count, 1)
            self.assertEqual(self.snapshot(), snapshot_after)
            self.assertEqual(audit_after.read_bytes(), audit_bytes_after)
            self.assertEqual(len(self.db_rows('event_deliveries')), 1)
            self.assertEqual(self.db_rows('event_deliveries')[0]['status'], 'dispatched')

            # A different signed event dispatches again with its own key.
            other_payload = self.github_payload(
                marker='PAYLOAD_ONLY_MARKER_INGEST', sequence=2)
            other_sig = self.sign(other_payload, self.SECRET)
            other_fp, other_key = self.fingerprint(other_payload)
            other = asyncio.run(b.ingest_event_trigger(
                'alpha', 'job1', 'github', other_payload, other_sig,
                dry_run=False))
            self.assertTrue(other['dispatched'])
            self.assertTrue(other['applied'])
            self.assertFalse(other['duplicate'])
            self.assertEqual(other['idempotency_key_fingerprint'], other_fp)
            self.assertEqual(run.await_count, 2)
            rows = self.db_rows('event_deliveries')
            self.assertEqual(len(rows), 2)
            self.assertEqual({r['idempotency_key_hash'] for r in rows},
                             {key_hash, other_key})
            self.assertEqual([r['status'] for r in rows], ['dispatched', 'dispatched'])
            receipts = [r for r in self.audit_rows()
                        if r['action'] == 'ingest_event_trigger']
            self.assertEqual(len(receipts), 2)
            replay_other = asyncio.run(b.ingest_event_trigger(
                'alpha', 'job1', 'github', other_payload, other_sig,
                dry_run=False))
            self.assertTrue(replay_other['duplicate'])
            self.assertFalse(replay_other['dispatched'])
            self.assertFalse(replay_other['applied'])
            self.assertEqual(run.await_count, 2)
        self.assert_no_live_calls()

    def test_ingest_rejections_do_not_write_dispatch_or_consume_key(self):
        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'])
        os.environ['WEBHOOK_SECRET'] = self.SECRET
        trigger = et.configure_event_trigger(
            'alpha', 'job1', 'github', 'env:WEBHOOK_SECRET',
            ['acme/widgets'], ['opened'], dry_run=False)
        payload = self.github_payload(marker='REJECT_PAYLOAD')
        signature = self.sign(payload, self.SECRET)
        other_payload = self.github_payload(repository='other/repo', action='opened')
        other_sig = self.sign(other_payload, self.SECRET)
        closed_payload = self.github_payload(repository='acme/widgets', action='closed')
        closed_sig = self.sign(closed_payload, self.SECRET)
        gitlab_payload = self.gitlab_payload(repository='acme/widgets', action='opened')
        gitlab_sig = self.sign(gitlab_payload, self.SECRET)
        before = self.snapshot()
        audit_before = self.audit_bytes()
        self.assertEqual(self.db_rows('event_deliveries'), [])

        rejected_cases = [
            (dict(payload=payload, signature='sha256=' + '0' * 64),
             'invalid_signature', False, 'rejected'),
            (dict(payload=other_payload, signature=other_sig),
             'repository_not_allowed', False, 'filtered_out'),
            (dict(payload=closed_payload, signature=closed_sig),
             'action_not_allowed', False, 'filtered_out'),
            (dict(payload=gitlab_payload, source='gitlab',
                  signature=gitlab_sig),
             'source_mismatch', False, 'rejected'),
        ]
        for params, reason, matched, status in rejected_cases:
            with self.subTest(reason=reason):
                result = self.ingest(dry_run=False, via_b=True, **params)
                self.assertFalse(result['applied'])
                self.assertFalse(result['dispatched'])
                self.assertFalse(result['dispatch_attempted'])
                self.assertFalse(result['delivery_attempted'])
                self.assertFalse(result['would_dispatch'])
                self.assertEqual(result['matched'], matched)
                self.assertFalse(result['duplicate'])
                self.assertEqual(result['reason'], reason)
                self.assertEqual(result['status'], status)
                self.assertNotIn('audit', result)
                self.assertEqual(len(self.db_rows('event_deliveries')), 0)
                self.assertEqual(self.snapshot(), before)
                self.assertEqual(self.audit_bytes(), audit_before)
                self.run_mock.assert_not_called()

        # The earlier invalid signature did not consume the payload digest key.
        with mock.patch.object(
                v, 'run_bot_job', new_callable=mock.AsyncMock,
                return_value={'ok': True}) as run:
            valid = self.ingest(payload=payload, signature=signature, dry_run=False)
            self.assertTrue(valid['dispatched'])
            self.assertFalse(valid['duplicate'])
            self.assertEqual(valid['reason'], 'dispatched')
            self.assertTrue((b.BASE / et.STORE_NAME).exists())
            self.assertEqual(len(self.db_rows('event_deliveries')), 1)
            self.assertEqual(run.await_count, 1)

            # Filtered repository/action events did not consume their keys either.
            updated = et.configure_event_trigger(
                'alpha', 'job1', 'github', 'env:WEBHOOK_SECRET',
                ['acme/widgets', 'other/repo'], ['opened', 'closed'],
                expected_revision=trigger['revision'], dry_run=False)
            self.assertTrue(updated['applied'])
            dispatched_other = self.ingest(
                payload=other_payload, signature=other_sig, dry_run=False)
            self.assertTrue(dispatched_other['dispatched'])
            self.assertFalse(dispatched_other['duplicate'])
            dispatched_closed = self.ingest(
                payload=closed_payload, signature=closed_sig, dry_run=False)
            self.assertTrue(dispatched_closed['dispatched'])
            self.assertFalse(dispatched_closed['duplicate'])
            self.assertEqual(run.await_count, 3)

            # Source mismatch did not consume the GitLab payload digest key.
            switched = et.configure_event_trigger(
                'alpha', 'job1', 'gitlab', 'env:WEBHOOK_SECRET',
                ['acme/widgets'], ['opened'],
                expected_revision=updated['revision'], dry_run=False)
            self.assertTrue(switched['applied'])
            dispatched_source = self.ingest(
                payload=gitlab_payload, signature=gitlab_sig, source='gitlab',
                dry_run=False)
            self.assertTrue(dispatched_source['dispatched'])
            self.assertFalse(dispatched_source['duplicate'])
            self.assertEqual(run.await_count, 4)
            self.assertEqual(len(self.db_rows('event_deliveries')), 4)
        self.assert_no_live_calls()

    def test_ingest_disabled_trigger_no_write_then_enabled_dispatches(self):
        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'])
        os.environ['WEBHOOK_SECRET'] = self.SECRET
        trigger = et.configure_event_trigger(
            'alpha', 'job2', 'github', 'env:WEBHOOK_SECRET',
            ['acme/widgets'], ['opened'], enabled=False, dry_run=False)
        self.assertTrue(trigger['applied'])
        payload = self.github_payload(marker='DISABLED_PAYLOAD')
        signature = self.sign(payload, self.SECRET)
        before = self.snapshot()
        audit_before = self.audit_bytes()
        disabled = self.ingest(
            payload=payload, signature=signature, job_id='job2', dry_run=False)
        self.assertTrue(disabled['signature_valid'])
        self.assertTrue(disabled['accepted'])
        self.assertTrue(disabled['matched'])
        self.assertFalse(disabled['duplicate'])
        self.assertFalse(disabled['would_dispatch'])
        self.assertFalse(disabled['enabled'])
        self.assertFalse(disabled['applied'])
        self.assertFalse(disabled['dispatched'])
        self.assertFalse(disabled['dispatch_attempted'])
        self.assertFalse(disabled['delivery_attempted'])
        self.assertEqual(disabled['reason'], 'trigger_disabled')
        self.assertEqual(disabled['status'], 'disabled')
        self.assertEqual(len(self.db_rows('event_deliveries')), 0)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.audit_bytes(), audit_before)
        self.run_mock.assert_not_called()

        et.configure_event_trigger(
            'alpha', 'job2', 'github', 'env:WEBHOOK_SECRET',
            ['acme/widgets'], ['opened'], enabled=True,
            expected_revision=trigger['revision'], dry_run=False)
        with mock.patch.object(
                v, 'run_bot_job', new_callable=mock.AsyncMock,
                return_value={'ok': True}) as run:
            valid = self.ingest(
                payload=payload, signature=signature, job_id='job2', dry_run=False)
            self.assertTrue(valid['dispatched'])
            self.assertTrue(valid['applied'])
            self.assertFalse(valid['duplicate'])
            self.assertEqual(valid['reason'], 'dispatched')
            self.assertEqual(len(self.db_rows('event_deliveries')), 1)
            self.assertEqual(run.await_count, 1)
        self.assert_no_live_calls()

    def test_ingest_dispatch_failures_consume_key_redact_and_never_retry(self):
        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'])
        os.environ['WEBHOOK_SECRET'] = self.SECRET
        trigger = et.configure_event_trigger(
            'alpha', 'job1', 'github', 'env:WEBHOOK_SECRET',
            ['acme/widgets'], ['opened'], dry_run=False)
        self.assertEqual(len(self.audit_rows()), 1)

        def check_row(payload, expected_error_secret):
            fp, key_hash = self.fingerprint(payload)
            rows = [r for r in self.db_rows('event_deliveries')
                    if r['idempotency_key_hash'] == key_hash]
            self.assertEqual(len(rows), 1)
            row = rows[0]
            self.assertEqual(row['status'], 'dispatch_failed')
            self.assertEqual(row['dispatched_at'], '')
            self.assertTrue(row['error'])
            self.assertEqual(row['idempotency_key_hash'], key_hash)
            for secret in expected_error_secret:
                self.assertNotIn(secret, row['error'])
                self.assertNotIn(secret, (b.BASE / et.STORE_NAME).read_bytes().decode(
                    'utf-8', 'ignore'))
            return fp

        # wave3 paused response -> dispatch_failed, key consumed, replay duplicate.
        paused_payload = self.github_payload(marker='paused', seq=1)
        paused_sig = self.sign(paused_payload, self.SECRET)
        with mock.patch.object(
                v, 'run_bot_job', new_callable=mock.AsyncMock,
                return_value={'code': 'job_paused', 'error': 'Job is paused',
                              'hint': 'resume first'}) as run:
            paused = self.ingest(
                payload=paused_payload, signature=paused_sig, dry_run=False)
            self.assertFalse(paused['dispatched'])
            self.assertTrue(paused['applied'])
            self.assertTrue(paused['dispatch_attempted'])
            self.assertFalse(paused['delivery_attempted'])
            self.assertFalse(paused['duplicate'])
            self.assertEqual(paused['status'], 'dispatch_failed')
            self.assertEqual(paused['reason'], 'job_paused')
            self.assertEqual(paused['error'], 'Job is paused')
            self.assertEqual(paused['audit']['outcome'], 'dispatch_failed')
            self.assertEqual(paused['audit']['error'], 'Job is paused')
            self.assertEqual(paused['audit']['action'], 'ingest_event_trigger')
            self.assertEqual(paused['audit']['tier'], 'operate')
            self.assertEqual(paused['audit']['revision'], trigger['revision'])
            check_row(paused_payload, ())
            snapshot_after = self.snapshot()
            audit_after = self.audit_bytes()
            replay = self.ingest(
                payload=paused_payload, signature=paused_sig, dry_run=False)
            self.assertTrue(replay['duplicate'])
            self.assertFalse(replay['dispatched'])
            self.assertFalse(replay['applied'])
            self.assertEqual(replay['status'], 'duplicate')
            self.assertEqual(run.await_count, 1)
            self.assertEqual(self.snapshot(), snapshot_after)
            self.assertEqual(self.audit_bytes(), audit_after)

        # Error result with raw secret material is redacted in result/audit/store.
        error_payload = self.github_payload(marker='error', seq=2)
        error_sig = self.sign(error_payload, self.SECRET)
        raw_error = ('gateway failed Bearer ' + self.SECRET +
                     ' token=errortokensecret123 api_key=rawkey123')
        with mock.patch.object(
                v, 'run_bot_job', new_callable=mock.AsyncMock,
                return_value={'code': 'gateway_error', 'error': raw_error}) as run:
            failed = self.ingest(
                payload=error_payload, signature=error_sig, dry_run=False)
            self.assertFalse(failed['dispatched'])
            self.assertTrue(failed['applied'])
            self.assertEqual(failed['status'], 'dispatch_failed')
            self.assertEqual(failed['reason'], 'gateway_error')
            self.assertTrue(failed['error'])
            for secret in (self.SECRET, 'errortokensecret123', 'rawkey123'):
                self.assertNotIn(secret, json.dumps(failed))
                self.assertNotIn(secret, (b.BASE / 'audit.jsonl').read_text())
            self.assertEqual(failed['audit']['outcome'], 'dispatch_failed')
            self.assertEqual(failed['audit']['error'], failed['error'])
            check_row(error_payload, (self.SECRET, 'errortokensecret123'))
            snapshot_after = self.snapshot()
            audit_after = self.audit_bytes()
            replay = self.ingest(
                payload=error_payload, signature=error_sig, dry_run=False)
            self.assertTrue(replay['duplicate'])
            self.assertFalse(replay['dispatched'])
            self.assertFalse(replay['applied'])
            self.assertEqual(run.await_count, 1)
            self.assertEqual(self.snapshot(), snapshot_after)
            self.assertEqual(self.audit_bytes(), audit_after)

        # Exception from run_bot_job is caught and safely redacted.
        exc_payload = self.github_payload(marker='exception', seq=3)
        exc_sig = self.sign(exc_payload, self.SECRET)
        with mock.patch.object(
                v, 'run_bot_job', new_callable=mock.AsyncMock,
                side_effect=RuntimeError(
                    'dispatch failed Bearer ' + self.SECRET +
                    ' api_key=exceptionsecret123')) as run:
            raised = self.ingest(
                payload=exc_payload, signature=exc_sig, dry_run=False)
            self.assertFalse(raised['dispatched'])
            self.assertTrue(raised['applied'])
            self.assertEqual(raised['status'], 'dispatch_failed')
            self.assertEqual(raised['reason'], 'dispatch_failed')
            self.assertTrue(raised['error'])
            for secret in (self.SECRET, 'exceptionsecret123'):
                self.assertNotIn(secret, json.dumps(raised))
                self.assertNotIn(secret, (b.BASE / 'audit.jsonl').read_text())
            self.assertEqual(raised['audit']['outcome'], 'dispatch_failed')
            check_row(exc_payload, (self.SECRET, 'exceptionsecret123'))
            snapshot_after = self.snapshot()
            audit_after = self.audit_bytes()
            replay = self.ingest(
                payload=exc_payload, signature=exc_sig, dry_run=False)
            self.assertTrue(replay['duplicate'])
            self.assertFalse(replay['dispatched'])
            self.assertFalse(replay['applied'])
            self.assertEqual(run.await_count, 1)
            self.assertEqual(self.snapshot(), snapshot_after)
            self.assertEqual(self.audit_bytes(), audit_after)

        # Unexpected non-dict dispatch response becomes a safe failure.
        bad_payload = self.github_payload(marker='badresponse', seq=4)
        bad_sig = self.sign(bad_payload, self.SECRET)
        with mock.patch.object(
                v, 'run_bot_job', new_callable=mock.AsyncMock,
                return_value='not-a-dict') as run:
            bad = self.ingest(
                payload=bad_payload, signature=bad_sig, dry_run=False)
            self.assertFalse(bad['dispatched'])
            self.assertTrue(bad['applied'])
            self.assertEqual(bad['status'], 'dispatch_failed')
            self.assertIn('unexpected', bad['error'])
            self.assertEqual(bad['audit']['outcome'], 'dispatch_failed')
            check_row(bad_payload, ('not-a-dict',))
            duplicate = self.ingest(
                payload=bad_payload, signature=bad_sig, dry_run=False)
            self.assertTrue(duplicate['duplicate'])
            self.assertEqual(run.await_count, 1)

        audit_rows = [r for r in self.audit_rows()
                      if r['action'] == 'ingest_event_trigger']
        self.assertEqual(len(audit_rows), 4)
        self.assertTrue(all(r['tier'] == 'operate' for r in audit_rows))
        self.assertTrue(all(r['outcome'] == 'dispatch_failed' for r in audit_rows))
        audit_text = (b.BASE / 'audit.jsonl').read_text()
        for secret in (self.SECRET, 'errortokensecret123', 'rawkey123',
                       'exceptionsecret123', 'REJECT', 'PAYLOAD'):
            self.assertNotIn(secret, audit_text)
        self.assert_no_live_calls()

    def test_ingest_bare_secret_error_scrub_and_trigger_change_race_fail_closed(self):
        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'])
        os.environ['WEBHOOK_SECRET'] = self.SECRET
        et.configure_event_trigger(
            'alpha', 'job1', 'github', 'env:WEBHOOK_SECRET',
            ['acme/widgets'], ['opened'], dry_run=False)
        payload = self.github_payload(marker='bare-secret-error')
        signature = self.sign(payload, self.SECRET)
        with mock.patch.object(
                v, 'run_bot_job', new_callable=mock.AsyncMock,
                return_value={'code': 'gateway_error',
                              'error': self.SECRET + ' ' + signature}) as run:
            failed = self.ingest(
                payload=payload, signature=signature, dry_run=False)
            self.assertFalse(failed['dispatched'])
            self.assertEqual(failed['status'], 'dispatch_failed')
            self.assertTrue(failed['error'])
            for forbidden in (self.SECRET, signature):
                self.assertNotIn(forbidden, json.dumps(failed))
                self.assertNotIn(forbidden, (b.BASE / 'audit.jsonl').read_text())
                self.assertNotIn(forbidden.encode(),
                                 (b.BASE / et.STORE_NAME).read_bytes())
            self.assertEqual(run.await_count, 1)

        et.configure_event_trigger(
            'alpha', 'job2', 'github', 'env:WEBHOOK_SECRET',
            ['acme/widgets'], ['opened'], dry_run=False)
        race_payload = self.github_payload(marker='trigger-change-race')
        race_sig = self.sign(race_payload, self.SECRET)
        real_resolve = et._resolve_secret

        def mutate_then_resolve(home, secret_ref):
            secret = real_resolve(home, secret_ref)
            et.configure_event_trigger(
                'alpha', 'job2', 'github', 'env:WEBHOOK_SECRET',
                ['other/repo'], ['opened'], dry_run=False)
            return secret

        with mock.patch.object(et, '_resolve_secret', side_effect=mutate_then_resolve), \
                mock.patch.object(
                    v, 'run_bot_job', new_callable=mock.AsyncMock,
                    return_value={'ok': True}) as run:
            raced = self.ingest(
                payload=race_payload, signature=race_sig,
                job_id='job2', dry_run=False)
            self.assertFalse(raced['dispatched'])
            self.assertFalse(raced['applied'])
            self.assertFalse(raced['matched'])
            self.assertEqual(raced['status'], 'rejected')
            self.assertEqual(raced['reason'], 'trigger_changed')
            self.assertEqual(raced['code'], 'trigger_changed')
            self.assertEqual(run.await_count, 0)
        self.assertEqual(
            [r for r in self.db_rows('event_deliveries') if r['job_id'] == 'job2'],
            [])
        self.assertEqual(len([r for r in self.audit_rows()
                              if r['action'] == 'ingest_event_trigger']), 1)
        self.assert_no_live_calls()

    def test_ingest_paused_job_through_real_wave3_path_records_dispatch_failed(self):
        # End-to-end with the real wave3.run_bot_job and a locally paused job:
        # wave3 refuses the run without calling the gateway.
        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'])
        os.environ['WEBHOOK_SECRET'] = self.SECRET
        et.configure_event_trigger(
            'alpha', 'pausedjob', 'github', 'env:WEBHOOK_SECRET',
            ['acme/widgets'], ['opened'], dry_run=False)
        payload = self.github_payload(marker='real-paused')
        signature = self.sign(payload, self.SECRET)
        with mock.patch.object(v, 'run_bot_job', self.real_run_bot_job):
            result = self.ingest(
                payload=payload, signature=signature, job_id='pausedjob',
                dry_run=False)
            replay = self.ingest(
                payload=payload, signature=signature, job_id='pausedjob',
                dry_run=False)
        self.assertFalse(result['dispatched'])
        self.assertTrue(result['applied'])
        self.assertEqual(result['status'], 'dispatch_failed')
        self.assertEqual(result['reason'], 'job_paused')
        self.assertEqual(result['error'], 'Job is paused')
        self.assertEqual(result['audit']['outcome'], 'dispatch_failed')
        self.assertTrue(replay['duplicate'])
        self.assertFalse(replay['dispatched'])
        self.assertFalse(replay['applied'])
        rows = self.db_rows('event_deliveries')
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['status'], 'dispatch_failed')
        self.assertNotIn(self.SECRET, json.dumps(result))
        self.assert_no_live_calls()

    def test_ingest_concurrent_race_and_forced_write_race_no_double_dispatch(self):
        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'])
        os.environ['WEBHOOK_SECRET'] = self.SECRET
        et.configure_event_trigger(
            'alpha', 'job1', 'github', 'env:WEBHOOK_SECRET',
            ['acme/widgets'], ['opened'], dry_run=False)
        payload = self.github_payload(marker='race', seq=1)
        signature = self.sign(payload, self.SECRET)
        started = asyncio.Event()
        release = asyncio.Event()

        async def fake_run(bot, job_id, dry_run=True):
            self.assertEqual((bot, job_id, dry_run), ('alpha', 'job1', False))
            started.set()
            await release.wait()
            return {'ok': True}

        async def scenario():
            first_task = asyncio.create_task(b.ingest_event_trigger(
                'alpha', 'job1', 'github', payload, signature, dry_run=False))
            await started.wait()
            second = await b.ingest_event_trigger(
                'alpha', 'job1', 'github', payload, signature, dry_run=False)
            release.set()
            first = await first_task
            return first, second

        with mock.patch.object(v, 'run_bot_job', side_effect=fake_run) as run:
            first, second = asyncio.run(scenario())
            self.assertEqual(run.await_count, 1)
            self.assertTrue(first['dispatched'])
            self.assertTrue(first['applied'])
            self.assertFalse(first['duplicate'])
            self.assertTrue(second['duplicate'])
            self.assertFalse(second['dispatched'])
            self.assertFalse(second['applied'])
            self.assertFalse(second['would_dispatch'])
            self.assertEqual(second['status'], 'duplicate')
            self.assertEqual(second['reason'], 'duplicate_event')
            rows = self.db_rows('event_deliveries')
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]['status'], 'dispatched')
            receipts = [r for r in self.audit_rows()
                        if r['action'] == 'ingest_event_trigger']
            self.assertEqual(len(receipts), 1)

        # Force the DB conflict branch by bypassing the pre-read duplicate check.
        other_payload = self.github_payload(marker='race', seq=2)
        other_sig = self.sign(other_payload, self.SECRET)
        with mock.patch.object(et, '_read_duplicate', return_value=False), \
                mock.patch.object(
                    v, 'run_bot_job', new_callable=mock.AsyncMock,
                    return_value={'ok': True}) as run:
            async def both():
                return await asyncio.gather(
                    b.ingest_event_trigger(
                        'alpha', 'job1', 'github', other_payload, other_sig,
                        dry_run=False),
                    b.ingest_event_trigger(
                        'alpha', 'job1', 'github', other_payload, other_sig,
                        dry_run=False),
                )
            results = asyncio.run(both())
            self.assertEqual(run.await_count, 1)
            statuses = sorted(r['status'] for r in results)
            self.assertEqual(statuses, ['dispatched', 'duplicate'])
            self.assertEqual(sum(1 for r in results if r['dispatched']), 1)
            self.assertEqual(sum(1 for r in results if r['duplicate']), 1)
            rows = self.db_rows('event_deliveries')
            self.assertEqual(len(rows), 2)
            self.assertEqual(sorted(r['status'] for r in rows),
                             ['dispatched', 'dispatched'])
            self.assertEqual(len([r for r in self.audit_rows()
                                  if r['action'] == 'ingest_event_trigger']), 2)
        self.assert_no_live_calls()

    def test_ingest_policy_operate_required_denied_no_data_or_write(self):
        self.seed_jobs(jobs=[dict(
            id='jobb', name='Beta Secret Job', prompt='beta secret prompt',
            schedule={'kind': 'cron', 'expr': '0 9 * * *'},
            timezone='UTC', deliver='local', enabled=True)], home=self.beta_home)
        os.environ['WEBHOOK_SECRET'] = self.SECRET
        os.environ['BETA_WEBHOOK_SECRET'] = self.OTHER_SECRET
        et.configure_event_trigger(
            'alpha', 'job1', 'github', 'env:WEBHOOK_SECRET',
            ['acme/widgets'], ['opened'], dry_run=False)
        et.configure_event_trigger(
            'beta', 'jobb', 'github', 'env:BETA_WEBHOOK_SECRET',
            ['beta/secret-repo'], ['opened'], dry_run=False)
        alpha_payload = self.github_payload(marker='ALPHA_INGEST_SECRET')
        alpha_sig = self.sign(alpha_payload, self.SECRET)
        beta_payload = self.github_payload(
            repository='beta/secret-repo', action='opened',
            marker='BETA_INGEST_SECRET')
        beta_sig = self.sign(beta_payload, self.OTHER_SECRET)

        # Read tier cannot preview or apply ingestion through the core path.
        self.policy(allowed_bots=['alpha', 'beta'], allowed_tiers=['read'])
        before = self.snapshot()
        audit_before = self.audit_bytes()
        for dry_run in (True, False):
            with self.subTest(dry_run=dry_run):
                with self.assertRaisesRegex(
                        b.BridgeError, 'Policy denies the requested tier: operate'):
                    self.ingest(payload=alpha_payload, signature=alpha_sig,
                                dry_run=dry_run, via_b=False)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.audit_bytes(), audit_before)
        self.run_mock.assert_not_called()

        # Governed wrapper raises clearly, writes no delivery, only an error audit.
        with self.assertRaisesRegex(
                b.BridgeError, 'Policy denies the requested tier: operate'):
            self.ingest(payload=alpha_payload, signature=alpha_sig,
                        dry_run=False, via_b=True)
        rows = [r for r in self.audit_rows()
                if r['action'] == 'ingest_event_trigger']
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['outcome'], 'error')
        self.assertNotIn(self.SECRET, json.dumps(rows[0]))
        self.assertNotIn('ALPHA_INGEST_SECRET', json.dumps(rows[0]))
        self.assertEqual(len(self.db_rows('event_deliveries')), 0)
        self.run_mock.assert_not_called()

        # Operate tier but bot outside allowlist exposes no trigger data.
        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'])
        before = self.snapshot()
        audit_before = self.audit_bytes()
        with self.assertRaises(b.BridgeError) as caught:
            self.ingest(payload=beta_payload, signature=beta_sig,
                        bot='beta', job_id='jobb', dry_run=False, via_b=True)
        message = str(caught.exception)
        self.assertIn('Policy denies access to this bot', message)
        for secret in (
            'beta/secret-repo', 'Beta Secret Job', 'BETA_INGEST_SECRET',
            self.OTHER_SECRET, 'BETA_WEBHOOK_SECRET',
        ):
            self.assertNotIn(secret, message)
        # Direct core denial leaves audit untouched.
        audit_before = self.audit_bytes()
        with self.assertRaisesRegex(
                b.BridgeError, 'Policy denies access to this bot'):
            self.ingest(payload=beta_payload, signature=beta_sig,
                        bot='beta', job_id='jobb', dry_run=False, via_b=False)
        self.assertEqual(self.audit_bytes(), audit_before)
        self.assertEqual(len(self.db_rows('event_deliveries')), 0)
        self.run_mock.assert_not_called()

        # Invalid policy fails closed before any payload/store work.
        for invalid_policy in (
            '{broken token=policy-secret',
            '{}',
            json.dumps({'allowed_bots': ['alpha'], 'allowed_tiers': 'operate'}),
        ):
            (b.BASE / 'policy.json').write_text(invalid_policy)
            with self.subTest(policy=invalid_policy[:40]):
                before = self.snapshot()
                audit_before = self.audit_bytes()
                with self.assertRaises(b.BridgeError) as caught:
                    self.ingest(payload=alpha_payload, signature=alpha_sig,
                                dry_run=False, via_b=False)
                self.assertEqual(str(caught.exception), 'Invalid policy file; access denied')
                self.assertNotIn('policy-secret', str(caught.exception))
                self.assertNotIn('ALPHA_INGEST_SECRET', str(caught.exception))
                self.assertEqual(self.snapshot(), before)
                self.assertEqual(self.audit_bytes(), audit_before)
        self.assert_no_live_calls()

    # ------------------------------------------------------------------
    # 4. Read-only configuration and delivery inspection
    # ------------------------------------------------------------------
    def test_get_event_trigger_specific_safe_config_deliveries_and_redaction(self):
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read', 'operate'])
        os.environ['WEBHOOK_SECRET'] = self.SECRET
        trigger = et.configure_event_trigger(
            'alpha', 'job1', 'github', 'env:WEBHOOK_SECRET',
            ['acme/widgets'], ['opened'], dry_run=False)
        payload1 = self.github_payload(marker='PAYLOAD_MARKER_ONE', seq=1)
        sig1 = self.sign(payload1, self.SECRET)
        payload2 = self.github_payload(marker='PAYLOAD_MARKER_TWO', seq=2)
        sig2 = self.sign(payload2, self.SECRET)
        with mock.patch.object(
                v, 'run_bot_job', new_callable=mock.AsyncMock,
                return_value={'ok': True}) as run:
            first = self.ingest(
                payload=payload1, signature=sig1, dry_run=False)
            self.assertTrue(first['dispatched'])
        with mock.patch.object(
                v, 'run_bot_job', new_callable=mock.AsyncMock,
                return_value={'code': 'gateway_error',
                              'error': 'Bearer ' + self.SECRET +
                                       ' token=deliverytokensecret123'}) as run:
            second = self.ingest(
                payload=payload2, signature=sig2, dry_run=False)
            self.assertEqual(second['status'], 'dispatch_failed')
        self.assertNotIn(self.SECRET, (b.BASE / 'audit.jsonl').read_text())

        before = self.snapshot()
        audit_before = self.audit_bytes()
        result = b.get_event_trigger('alpha', 'job1')
        self.assertEqual(result['bot'], 'alpha')
        self.assertEqual(result['job_id'], 'job1')
        self.assertTrue(result['policy_active'])
        self.assertTrue(result['store_available'])
        self.assertIn('observed_at', result)
        trigger_public = result['trigger']
        self.assertEqual(set(trigger_public), {
            'bot', 'job_id', 'source', 'secret_ref', 'allowed_repositories',
            'allowed_actions', 'enabled', 'revision', 'created_at', 'updated_at',
        })
        self.assertEqual(trigger_public['bot'], 'alpha')
        self.assertEqual(trigger_public['job_id'], 'job1')
        self.assertEqual(trigger_public['source'], 'github')
        self.assertEqual(trigger_public['secret_ref'], 'env:WEBHOOK_SECRET')
        self.assertEqual(trigger_public['allowed_repositories'], ['acme/widgets'])
        self.assertEqual(trigger_public['allowed_actions'], ['opened'])
        self.assertTrue(trigger_public['enabled'])
        self.assertEqual(trigger_public['revision'], trigger['revision'])
        self.assertEqual(result['job'], dict(id='job1', name='Release Watcher'))
        deliveries = result['recent_deliveries']
        self.assertEqual(len(deliveries), 2)
        expected_keys = {
            'idempotency_key_fingerprint', 'source', 'event_type',
            'repository', 'status', 'received_at', 'dispatched_at', 'error',
        }
        for entry in deliveries:
            self.assertEqual(set(entry), expected_keys)
            self.assertEqual(len(entry['idempotency_key_fingerprint']), 16)
            self.assertRegex(entry['idempotency_key_fingerprint'], '^[0-9a-f]{16}$')
            self.assertEqual(entry['source'], 'github')
            self.assertEqual(entry['event_type'], 'opened')
            self.assertEqual(entry['repository'], 'acme/widgets')
            self.assertTrue(entry['received_at'])
        by_fp = {e['idempotency_key_fingerprint']: e for e in deliveries}
        fp1, _ = self.fingerprint(payload1)
        fp2, _ = self.fingerprint(payload2)
        self.assertIn(fp1, by_fp)
        self.assertIn(fp2, by_fp)
        self.assertEqual(by_fp[fp1]['status'], 'dispatched')
        self.assertEqual(by_fp[fp1]['error'], '')
        self.assertTrue(by_fp[fp1]['dispatched_at'])
        self.assertEqual(by_fp[fp2]['status'], 'dispatch_failed')
        self.assertEqual(by_fp[fp2]['dispatched_at'], '')
        self.assertTrue(by_fp[fp2]['error'])
        self.assertNotIn(self.SECRET, by_fp[fp2]['error'])
        self.assertNotIn('deliverytokensecret123', by_fp[fp2]['error'])
        serialized = json.dumps(result)
        for forbidden in (
            self.SECRET, 'PAYLOAD_MARKER_ONE', 'PAYLOAD_MARKER_TWO',
            sig1, sig2, 'deliverytokensecret123',
        ):
            self.assertNotIn(forbidden, serialized)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.audit_bytes(), audit_before)

        # Even a raw DB error string is redacted on the read projection.
        with sqlite3.connect(b.BASE / et.STORE_NAME) as db:
            db.execute(
                'UPDATE event_deliveries SET error=? WHERE status=?',
                ('Bearer ' + self.SECRET + ' token=rawdbsecret123', 'dispatched'))
        before = self.snapshot()
        audit_before = self.audit_bytes()
        redacted = b.get_event_trigger('alpha', 'job1')
        dispatched_entry = next(
            e for e in redacted['recent_deliveries']
            if e['idempotency_key_fingerprint'] == fp1)
        self.assertNotIn(self.SECRET, dispatched_entry['error'])
        self.assertNotIn('rawdbsecret123', dispatched_entry['error'])
        self.assertTrue(dispatched_entry['error'])
        self.assertNotIn(self.SECRET, json.dumps(redacted))
        self.assertNotIn('rawdbsecret123', json.dumps(redacted))
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.audit_bytes(), audit_before)
        self.assert_no_live_calls()

    def test_get_event_trigger_not_found_list_bounds_sorting_and_isolation(self):
        self.seed_jobs(jobs=[dict(
            id='jobb', name='Beta Job', prompt='beta prompt',
            schedule={'kind': 'cron', 'expr': '0 9 * * *'},
            timezone='UTC', deliver='local', enabled=True)], home=self.beta_home)
        os.environ['WEBHOOK_SECRET'] = self.SECRET
        et.configure_event_trigger(
            'beta', 'jobb', 'github', 'env:WEBHOOK_SECRET',
            ['acme/widgets'], ['opened'], dry_run=False)
        for job_id in ('job1', 'job2', 'job3'):
            et.configure_event_trigger(
                'alpha', job_id, 'github', 'env:WEBHOOK_SECRET',
                ['acme/widgets'], ['opened'], dry_run=False)
        with sqlite3.connect(b.BASE / et.STORE_NAME) as db:
            for job_id, stamp in (
                ('job1', '2026-01-01T00:00:01+00:00'),
                ('job2', '2026-01-01T00:00:02+00:00'),
                ('job3', '2026-01-01T00:00:03+00:00'),
            ):
                db.execute(
                    'UPDATE triggers SET updated_at=? WHERE bot=? AND job_id=?',
                    (stamp, 'alpha', job_id))
        self.policy(allowed_bots=['alpha', 'beta'], allowed_tiers=['read', 'operate'])
        before = self.snapshot()
        audit_before = self.audit_bytes()

        with mock.patch.object(et, 'MAX_TRIGGERS', 2):
            listed = b.get_event_trigger('alpha')
        self.assertEqual(listed['bot'], 'alpha')
        self.assertEqual(listed['count'], 2)
        self.assertEqual(len(listed['triggers']), 2)
        self.assertEqual(listed['limit'], 2)
        self.assertTrue(listed['has_more'])
        self.assertTrue(listed['store_available'])
        self.assertTrue(listed['policy_active'])
        self.assertEqual([t['job_id'] for t in listed['triggers']], ['job3', 'job2'])
        self.assertTrue(all(t['bot'] == 'alpha' for t in listed['triggers']))
        self.assertNotIn('jobb', json.dumps(listed))
        self.assertNotIn(self.SECRET, json.dumps(listed))

        full = b.get_event_trigger('alpha')
        self.assertEqual(full['count'], 3)
        self.assertEqual(full['limit'], et.MAX_TRIGGERS)
        self.assertFalse(full['has_more'])
        self.assertEqual({t['job_id'] for t in full['triggers']},
                         {'job1', 'job2', 'job3'})

        missing = b.get_event_trigger('alpha', 'missing-job')
        self.assertEqual(missing['bot'], 'alpha')
        self.assertEqual(missing['job_id'], 'missing-job')
        self.assertIsNone(missing['trigger'])
        self.assertIsNone(missing['job'])
        self.assertEqual(missing['recent_deliveries'], [])
        self.assertTrue(missing['store_available'])
        self.assertEqual(missing['code'], 'event_trigger_not_found')
        self.assertEqual(missing['error'], 'Event trigger not found')
        self.assertIn('observed_at', missing)
        self.assertNotIn(self.SECRET, json.dumps(missing))
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.audit_bytes(), audit_before)

        payloads = []
        with mock.patch.object(
                v, 'run_bot_job', new_callable=mock.AsyncMock,
                return_value={'ok': True}) as run:
            for seq in (1, 2, 3):
                payload = self.github_payload(marker='bound-%d' % seq, seq=seq)
                payloads.append(payload)
                result = self.ingest(
                    payload=payload, signature=self.sign(payload, self.SECRET),
                    dry_run=False)
                self.assertTrue(result['dispatched'])
            self.assertEqual(run.await_count, 3)
        self.assertEqual(len(self.db_rows('event_deliveries')), 3)
        before_read = self.snapshot()
        audit_before_read = self.audit_bytes()
        with mock.patch.object(et, 'MAX_DELIVERIES', 2):
            bounded = b.get_event_trigger('alpha', 'job1')
        self.assertEqual(len(bounded['recent_deliveries']), 2)
        for entry in bounded['recent_deliveries']:
            self.assertEqual(len(entry['idempotency_key_fingerprint']), 16)
        expected_fps = {self.fingerprint(p)[0] for p in payloads}
        observed_fps = {e['idempotency_key_fingerprint']
                        for e in bounded['recent_deliveries']}
        self.assertTrue(observed_fps <= expected_fps)
        self.assertEqual(self.snapshot(), before_read)
        self.assertEqual(self.audit_bytes(), audit_before_read)
        self.assert_no_live_calls()

    def test_get_event_trigger_missing_and_untrusted_store_degrades_safe(self):
        self.assertFalse(b.BASE.exists())
        before = self.snapshot()
        listed = b.get_event_trigger('alpha')
        self.assertEqual(listed['triggers'], [])
        self.assertEqual(listed['count'], 0)
        self.assertEqual(listed['limit'], et.MAX_TRIGGERS)
        self.assertFalse(listed['has_more'])
        self.assertTrue(listed['store_available'])
        self.assertFalse(listed['policy_active'])
        specific = b.get_event_trigger('alpha', 'job1')
        self.assertIsNone(specific['trigger'])
        self.assertEqual(specific['recent_deliveries'], [])
        self.assertEqual(specific['code'], 'event_trigger_not_found')
        self.assertTrue(specific['store_available'])
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(b.BASE.exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assert_no_live_calls()

        # Base symlink.
        target = self.root / 'untrusted-base-target'
        target.mkdir(mode=0o700)
        target.chmod(0o700)
        base_link = self.root / 'untrusted-base-link'
        base_link.symlink_to(target, target_is_directory=True)
        before = self.snapshot(self.root)
        with mock.patch.object(b, 'BASE', base_link):
            listed = b.get_event_trigger('alpha')
            self.assertFalse(listed['store_available'])
            self.assertEqual(listed['triggers'], [])
            self.assertEqual(listed['count'], 0)
            self.assertEqual(listed['note'], et.STORE_UNAVAILABLE)
            specific = b.get_event_trigger('alpha', 'job1')
            self.assertFalse(specific['store_available'])
            self.assertEqual(specific['code'], 'event_trigger_store_unavailable')
            self.assertEqual(specific['error'], et.STORE_UNAVAILABLE)
            self.assertIsNone(specific['trigger'])
            self.assertEqual(specific['recent_deliveries'], [])
        self.assertEqual(self.snapshot(self.root), before)
        self.assertEqual(list(target.iterdir()), [])

        def make_base(name, mode=0o700):
            base = self.root / name
            base.mkdir(mode=0o700)
            base.chmod(mode)
            return base

        def make_db(path, mode=0o600, schema=True, conflict=False):
            with sqlite3.connect(path) as db:
                if schema:
                    db.executescript(et.SCHEMA)
                    if conflict:
                        db.execute(
                            'CREATE TRIGGER no_update BEFORE UPDATE ON triggers '
                            'BEGIN SELECT 1; END')
            os.chmod(path, mode)

        scenarios = []
        base = make_base('bad-mode-read')
        os.chmod(base, 0o755)
        scenarios.append(('bad-mode', base))
        base = make_base('db-symlink-read')
        target_db = self.root / 'read-target.db'
        target_db.write_bytes(b'LEAK_MARKER_READ_TARGET')
        (base / et.STORE_NAME).symlink_to(target_db)
        scenarios.append(('db-symlink', base))
        base = make_base('db-mode-read')
        make_db(base / et.STORE_NAME, mode=0o644)
        scenarios.append(('db-mode', base))
        base = make_base('db-hardlink-read')
        make_db(base / et.STORE_NAME, mode=0o600)
        outside = self.root / 'read-hardlink.db'
        os.link(base / et.STORE_NAME, outside)
        scenarios.append(('db-hardlink', base))
        base = make_base('corrupt-read')
        with sqlite3.connect(base / et.STORE_NAME) as db:
            db.execute('CREATE TABLE triggers (bot TEXT)')
        os.chmod(base / et.STORE_NAME, 0o600)
        scenarios.append(('corrupt-schema', base))
        base = make_base('conflict-read')
        make_db(base / et.STORE_NAME, mode=0o600, conflict=True)
        scenarios.append(('write-conflict', base))

        for name, base in scenarios:
            with self.subTest(scenario=name):
                before = self.snapshot(self.root)
                with mock.patch.object(b, 'BASE', base):
                    listed = b.get_event_trigger('alpha')
                    self.assertFalse(listed['store_available'])
                    self.assertEqual(listed['triggers'], [])
                    self.assertEqual(listed['count'], 0)
                    self.assertEqual(listed['limit'], et.MAX_TRIGGERS)
                    self.assertFalse(listed['has_more'])
                    self.assertEqual(listed['note'], et.STORE_UNAVAILABLE)
                    self.assertNotIn('LEAK_MARKER', json.dumps(listed))
                    specific = b.get_event_trigger('alpha', 'job1')
                    self.assertFalse(specific['store_available'])
                    self.assertIsNone(specific['trigger'])
                    self.assertEqual(specific['recent_deliveries'], [])
                    self.assertEqual(specific['code'], 'event_trigger_store_unavailable')
                    self.assertEqual(specific['error'], et.STORE_UNAVAILABLE)
                    self.assertNotIn('LEAK_MARKER', json.dumps(specific))
                self.assertEqual(self.snapshot(self.root), before)
                self.assertFalse((base / 'audit.jsonl').exists())
        self.assert_no_live_calls()

    def test_get_event_trigger_policy_read_denied_invalid_and_no_writes(self):
        os.environ['WEBHOOK_SECRET'] = self.SECRET
        et.configure_event_trigger(
            'alpha', 'job1', 'github', 'env:WEBHOOK_SECRET',
            ['acme/widgets'], ['opened'], dry_run=False)
        audit_before = self.audit_bytes()
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        before = self.snapshot()
        listed = b.get_event_trigger('alpha')
        self.assertEqual(listed['count'], 1)
        self.assertTrue(listed['policy_active'])
        self.assertEqual(listed['triggers'][0]['secret_ref'], 'env:WEBHOOK_SECRET')
        self.assertNotIn(self.SECRET, json.dumps(listed))
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.audit_bytes(), audit_before)

        # Bot outside allowlist is denied without trigger data.
        self.policy(allowed_bots=['beta'], allowed_tiers=['read'])
        for wanted in ('', 'job1'):
            with self.subTest(job_id=wanted):
                before = self.snapshot()
                audit_before = self.audit_bytes()
                with self.assertRaises(b.BridgeError) as caught:
                    b.get_event_trigger('alpha', wanted)
                message = str(caught.exception)
                self.assertIn('Policy denies access to this bot', message)
                for forbidden in ('WEBHOOK_SECRET', 'acme/widgets',
                                  'Release Watcher', self.SECRET, 'job1'):
                    if wanted == 'job1' and forbidden == 'job1':
                        continue
                    self.assertNotIn(forbidden, message)
                self.assertEqual(self.snapshot(), before)
                self.assertEqual(self.audit_bytes(), audit_before)

        # Read tier is required for the read tool.
        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'])
        before = self.snapshot()
        audit_before = self.audit_bytes()
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: read'):
            b.get_event_trigger('alpha')
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.audit_bytes(), audit_before)

        for invalid_policy in (
            '{broken token=policy-secret',
            '{}',
            json.dumps({'allowed_bots': ['alpha'], 'allowed_tiers': 'read'}),
        ):
            (b.BASE / 'policy.json').write_text(invalid_policy)
            before = self.snapshot()
            audit_before = self.audit_bytes()
            with self.subTest(policy=invalid_policy[:40]):
                with self.assertRaises(b.BridgeError) as caught:
                    b.get_event_trigger('alpha')
                self.assertEqual(str(caught.exception), 'Invalid policy file; access denied')
                self.assertNotIn('policy-secret', str(caught.exception))
                self.assertNotIn('WEBHOOK_SECRET', str(caught.exception))
                self.assertEqual(self.snapshot(), before)
                self.assertEqual(self.audit_bytes(), audit_before)
        self.assert_no_live_calls()

    # ------------------------------------------------------------------
    # 5. MCP catalog, schemas and governance tiers
    # ------------------------------------------------------------------
    def test_mcp_catalog_event_tool_schemas_and_tiers(self):
        tools = {tool.name: tool for tool in asyncio.run(b.mcp.list_tools())}
        self.assertEqual(len(tools), 127)
        for _goal_tool in ('create_bot_goal', 'get_bot_goal', 'list_bot_goals'):
            self.assertIn(_goal_tool, tools)
        for name in (
            'configure_event_trigger', 'simulate_event_trigger',
            'ingest_event_trigger', 'get_event_trigger',
        ):
            self.assertIn(name, tools)
            self.assertTrue(callable(getattr(b, name)))

        configure_schema = tools['configure_event_trigger'].input_schema
        self.assertEqual(configure_schema['type'], 'object')
        self.assertEqual(
            configure_schema['required'],
            ['bot', 'job_id', 'source', 'secret_ref',
             'allowed_repositories', 'allowed_actions'])
        props = configure_schema['properties']
        for field in ('bot', 'job_id', 'source', 'secret_ref',
                      'expected_revision'):
            self.assertEqual(props[field]['type'], 'string')
        for field in ('allowed_repositories', 'allowed_actions'):
            self.assertEqual(props[field]['type'], 'array')
            self.assertEqual(props[field]['items']['type'], 'string')
        self.assertEqual(props['enabled']['type'], 'boolean')
        self.assertIs(props['enabled']['default'], True)
        self.assertEqual(props['expected_revision']['default'], '')
        self.assertEqual(props['dry_run']['type'], 'boolean')
        self.assertIs(props['dry_run']['default'], True)

        simulate_schema = tools['simulate_event_trigger'].input_schema
        self.assertEqual(
            simulate_schema['required'],
            ['bot', 'job_id', 'source', 'payload', 'signature'])
        props = simulate_schema['properties']
        self.assertEqual(props['payload']['type'], 'object')
        self.assertTrue(props['payload'].get('additionalProperties'))
        self.assertEqual(props['signature']['type'], 'string')
        self.assertEqual(props['event_type']['type'], 'string')
        self.assertEqual(props['event_type']['default'], '')
        self.assertEqual(props['delivery_id']['type'], 'string')
        self.assertEqual(props['delivery_id']['default'], '')

        ingest_schema = tools['ingest_event_trigger'].input_schema
        self.assertEqual(
            ingest_schema['required'],
            ['bot', 'job_id', 'source', 'payload', 'signature'])
        props = ingest_schema['properties']
        self.assertEqual(props['payload']['type'], 'object')
        self.assertEqual(props['dry_run']['type'], 'boolean')
        self.assertIs(props['dry_run']['default'], True)
        self.assertEqual(props['event_type']['default'], '')
        self.assertEqual(props['delivery_id']['default'], '')

        get_schema = tools['get_event_trigger'].input_schema
        self.assertEqual(get_schema['required'], ['bot'])
        props = get_schema['properties']
        self.assertEqual(props['bot']['type'], 'string')
        self.assertEqual(props['job_id']['type'], 'string')
        self.assertEqual(props['job_id']['default'], '')

        # Read tools work at read tier; operate tools are denied at read tier.
        os.environ['WEBHOOK_SECRET'] = self.SECRET
        et.configure_event_trigger(
            'alpha', 'job1', 'github', 'env:WEBHOOK_SECRET',
            ['acme/widgets'], ['opened'], dry_run=False)
        payload = self.github_payload()
        signature = self.sign(payload, self.SECRET)
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        simulated = b.simulate_event_trigger(
            'alpha', 'job1', 'github', payload, signature)
        self.assertTrue(simulated['accepted'])
        self.assertTrue(simulated['matched'])
        self.assertTrue(simulated['policy_active'])
        fetched = b.get_event_trigger('alpha', 'job1')
        self.assertTrue(fetched['store_available'])
        self.assertTrue(fetched['policy_active'])
        self.assertEqual(fetched['trigger']['job_id'], 'job1')
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: operate'):
            b.configure_event_trigger(
                'alpha', 'job1', 'github', 'env:WEBHOOK_SECRET',
                ['acme/widgets'], ['opened'], dry_run=True)
        with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: operate'):
            asyncio.run(b.ingest_event_trigger(
                'alpha', 'job1', 'github', payload, signature, dry_run=False))
        self.assertEqual(self.db_rows('event_deliveries'), [])
        audit_text = (b.BASE / 'audit.jsonl').read_text()
        self.assertNotIn(self.SECRET, audit_text)
        self.assertNotIn(signature, audit_text)
        self.run_mock.assert_not_called()
        self.assert_no_live_calls()


    def test_event_type_metadata_cannot_override_signed_action_filter(self):
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read', 'operate'])
        os.environ['WEBHOOK_SECRET'] = self.SECRET
        trigger = et.configure_event_trigger(
            'alpha', 'job1', 'github', 'env:WEBHOOK_SECRET',
            ['acme/widgets'], ['opened'], dry_run=False)
        before = self.snapshot()
        audit_before = self.audit_bytes()

        # Unsigned event_type metadata must not satisfy the action allowlist for
        # a signed payload whose action is different.
        closed = self.github_payload(action='closed')
        closed_sig = self.sign(closed, self.SECRET)
        spoof = self.simulate(
            payload=closed, signature=closed_sig, event_type='opened')
        self.assertTrue(spoof['signature_valid'])
        self.assertFalse(spoof['matched'])
        self.assertFalse(spoof['would_dispatch'])
        self.assertEqual(spoof['reason'], 'action_not_allowed')
        self.assertEqual(spoof['status'], 'filtered_out')
        self.assertEqual(spoof['idempotency_key_fingerprint'], '')
        self.assertEqual(spoof['event_type'], 'opened')
        blocked = self.ingest(
            payload=closed, signature=closed_sig, event_type='opened',
            dry_run=False)
        self.assertFalse(blocked['dispatched'])
        self.assertFalse(blocked['applied'])
        self.assertEqual(blocked['reason'], 'action_not_allowed')
        self.assertEqual(self.db_rows('event_deliveries'), [])
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.audit_bytes(), audit_before)

        # Realistic header event_type is preserved as metadata while filtering
        # still uses the signed payload action.
        opened = self.github_payload(action='opened')
        opened_sig = self.sign(opened, self.SECRET)
        actual = self.simulate(
            payload=opened, signature=opened_sig, event_type='pull_request')
        self.assertTrue(actual['matched'])
        self.assertTrue(actual['would_dispatch'])
        self.assertEqual(actual['event_type'], 'pull_request')
        self.assertEqual(actual['repository'], 'acme/widgets')
        self.assertEqual(
            actual['idempotency_key_fingerprint'],
            self.fingerprint(opened)[0])

        # event_type is a fallback when the signed payload has no action token
        # (for example a ping-style event).
        et.configure_event_trigger(
            'alpha', 'job1', 'github', 'env:WEBHOOK_SECRET',
            ['acme/widgets'], ['opened', 'ping'],
            expected_revision=trigger['revision'], dry_run=False)
        ping = {'repository': {'full_name': 'acme/widgets'}, 'zen': 'hello'}
        ping_sig = self.sign(ping, self.SECRET)
        fallback = self.simulate(
            payload=ping, signature=ping_sig, event_type='ping')
        self.assertTrue(fallback['matched'])
        self.assertTrue(fallback['would_dispatch'])
        self.assertEqual(fallback['event_type'], 'ping')
        self.assert_no_live_calls()

    def test_dispatch_error_code_secret_redacted_in_reason_store_and_audit(self):
        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'])
        os.environ['WEBHOOK_SECRET'] = self.SECRET
        et.configure_event_trigger(
            'alpha', 'job1', 'github', 'env:WEBHOOK_SECRET',
            ['acme/widgets'], ['opened'], dry_run=False)
        payload = self.github_payload(marker='code-secret', seq=1)
        signature = self.sign(payload, self.SECRET)
        with mock.patch.object(
                v, 'run_bot_job', new_callable=mock.AsyncMock,
                return_value={'code': self.SECRET, 'error': ''}) as run:
            result = self.ingest(
                payload=payload, signature=signature, dry_run=False)
            self.assertEqual(run.await_count, 1)
        self.assertFalse(result['dispatched'])
        self.assertEqual(result['status'], 'dispatch_failed')
        self.assertEqual(result['error'], '[REDACTED]')
        self.assertEqual(result['reason'], '[REDACTED]')
        self.assertEqual(result['audit']['outcome'], 'dispatch_failed')
        serialized = json.dumps(result)
        self.assertNotIn(self.SECRET, serialized)
        self.assertNotIn(self.SECRET, (b.BASE / 'audit.jsonl').read_text())
        self.assertNotIn(self.SECRET.encode(),
                         (b.BASE / et.STORE_NAME).read_bytes())
        rows = self.db_rows('event_deliveries')
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['status'], 'dispatch_failed')
        self.assertEqual(rows[0]['error'], '[REDACTED]')
        replay = self.ingest(
            payload=payload, signature=signature, dry_run=False)
        self.assertTrue(replay['duplicate'])
        self.assertFalse(replay['dispatched'])
        self.assert_no_live_calls()

    def test_partial_store_schema_fails_closed_for_all_paths(self):
        params = dict(
            bot='alpha', job_id='job1', source='github',
            secret_ref='env:WEBHOOK_SECRET',
            allowed_repositories=['acme/widgets'],
            allowed_actions=['opened'], dry_run=True)
        github = self.github_payload()
        for dropped in ('triggers', 'event_deliveries'):
            base = self.root / ('partial-schema-' + dropped)
            base.mkdir(mode=0o700)
            base.chmod(0o700)
            db_path = base / et.STORE_NAME
            with sqlite3.connect(db_path) as db:
                db.executescript(et.SCHEMA)
                db.execute('DROP TABLE ' + dropped)
            os.chmod(db_path, 0o600)
            with mock.patch.object(b, 'BASE', base):
                before = self.snapshot(base)
                with self.subTest(dropped=dropped):
                    with self.assertRaisesRegex(b.BridgeError, et.STORE_UNAVAILABLE):
                        et.configure_event_trigger(**params)
                    with self.assertRaisesRegex(b.BridgeError, et.STORE_UNAVAILABLE):
                        et.configure_event_trigger(**dict(params, dry_run=False))
                    with self.assertRaisesRegex(b.BridgeError, et.STORE_UNAVAILABLE):
                        self.simulate(payload=github)
                    with self.assertRaisesRegex(b.BridgeError, et.STORE_UNAVAILABLE):
                        self.ingest(payload=github, dry_run=True, via_b=False)
                    listed = et.get_event_trigger('alpha')
                    self.assertFalse(listed['store_available'])
                    self.assertEqual(listed['note'], et.STORE_UNAVAILABLE)
                    specific = et.get_event_trigger('alpha', 'job1')
                    self.assertFalse(specific['store_available'])
                    self.assertEqual(specific['code'],
                                     'event_trigger_store_unavailable')
                    self.assertEqual(self.snapshot(base), before)
                    self.assertFalse((base / 'audit.jsonl').exists())
        self.assert_no_live_calls()

    def test_source_policy_map_missing_bot_denies_and_wildcard_scopes(self):
        github = dict(
            bot='alpha', job_id='job1', source='github',
            secret_ref='env:WEBHOOK_SECRET',
            allowed_repositories=['acme/widgets'],
            allowed_actions=['opened'], dry_run=True)
        gitlab = dict(
            bot='alpha', job_id='job1', source='gitlab',
            secret_ref='env:WEBHOOK_SECRET',
            allowed_repositories=['group/proj'],
            allowed_actions=['push'], dry_run=True)
        self.policy(
            allowed_bots=['alpha'], allowed_tiers=['operate'],
            allowed_event_sources={'beta': ['github']})
        before = self.snapshot()
        for params in (github, gitlab):
            with self.assertRaisesRegex(
                    b.BridgeError, 'Policy denies this event source'):
                et.configure_event_trigger(**params)
        self.assertEqual(self.snapshot(), before)

        self.policy(
            allowed_bots=['alpha'], allowed_tiers=['operate'],
            allowed_event_sources={'*': ['github']})
        self.assertFalse(et.configure_event_trigger(**github)['applied'])
        with self.assertRaisesRegex(
                b.BridgeError, 'Policy denies this event source'):
            et.configure_event_trigger(**gitlab)

        self.policy(
            allowed_bots=['alpha'], allowed_tiers=['operate'],
            allowed_event_sources={
                'alpha': ['gitlab'], '*': ['github', 'gitlab']})
        self.assertFalse(et.configure_event_trigger(**gitlab)['applied'])
        with self.assertRaisesRegex(
                b.BridgeError, 'Policy denies this event source'):
            et.configure_event_trigger(**github)

        for bad in (
            {'alpha': ['github'], 'beta': 'bad'},
            {'../alpha': ['github']},
            {'alpha': ['bitbucket']},
        ):
            self.policy(
                allowed_bots=['alpha'], allowed_tiers=['operate'],
                allowed_event_sources=bad)
            before = self.snapshot()
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(
                        b.BridgeError, 'Invalid policy file; access denied'):
                    et.configure_event_trigger(**github)
                self.assertEqual(self.snapshot(), before)
        self.assertFalse((b.BASE / et.STORE_NAME).exists())
        self.assertFalse((b.BASE / 'audit.jsonl').exists())
        self.assert_no_live_calls()

    def test_get_existing_job_without_trigger_returns_job_summary(self):
        os.environ['WEBHOOK_SECRET'] = self.SECRET
        et.configure_event_trigger(
            'alpha', 'job1', 'github', 'env:WEBHOOK_SECRET',
            ['acme/widgets'], ['opened'], dry_run=False)
        before = self.snapshot()
        audit_before = self.audit_bytes()
        result = b.get_event_trigger('alpha', 'job2')
        self.assertIsNone(result['trigger'])
        self.assertEqual(result['job'], {'id': 'job2', 'name': 'Second Job'})
        self.assertEqual(result['recent_deliveries'], [])
        self.assertTrue(result['store_available'])
        self.assertEqual(result['code'], 'event_trigger_not_found')
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.audit_bytes(), audit_before)
        self.assert_no_live_calls()


if __name__ == '__main__':
    unittest.main()
