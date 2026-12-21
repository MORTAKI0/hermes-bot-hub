"""HBH-05 sanitized isolated replay experiment acceptance tests.

All fixtures, profiles, skills and audit stores are disposable temporary trees.
No live fleet, profile, gateway, database, network or subprocess is touched.
"""
import asyncio
import copy
from datetime import datetime
import hashlib
import json
import math
import os
import signal
import stat
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import bridge as b
import replay_lab as rl
import wave1 as w


class ReplayLabTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='bot-hub-replay-')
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
        self.alpha = self.profile('alpha')
        self.beta = self.profile('beta')
        patch = mock.patch.object(b, '_yaml_load', side_effect=self.load)
        patch.start()
        self.addCleanup(patch.stop)
        patch = mock.patch.object(
            b, '_run_hermes', side_effect=AssertionError('Unexpected Hermes subprocess'))
        self.hermes_mock = patch.start()
        self.addCleanup(patch.stop)

    def profile(self, name):
        home = b.PROFILES / name
        home.mkdir()
        (home / 'config.yaml').write_text(json.dumps({
            'model': {
                'provider': 'old',
                'default': 'm0',
                'base_url': 'https://old.example.test',
            },
            'other': 42,
        }))
        (home / 'profile.yaml').write_text('{}')
        (home / 'SOUL.md').write_text('Helpful')
        (home / 'cron').mkdir()
        return home

    def load(self, path):
        if not path.exists():
            return {}
        return json.loads(path.read_text())

    def tree(self, path):
        path = Path(path)
        if not path.exists() and not path.is_symlink():
            return {}
        if path.is_symlink():
            return {'.': 'symlink:' + os.readlink(path)}
        if path.is_file():
            return {'.': path.read_bytes()}
        result = {}
        for item in sorted(path.rglob('*')):
            rel = str(item.relative_to(path))
            if item.is_symlink():
                result[rel] = 'symlink:' + os.readlink(item)
            elif item.is_dir():
                result[rel] = 'dir'
            else:
                result[rel] = item.read_bytes()
        return result

    def policy(self, **kwargs):
        b.BASE.mkdir(parents=True, exist_ok=True)
        data = dict(
            allowed_bots=['alpha', 'beta'],
            allowed_tiers=['read', 'operate', 'admin'],
            allowed_models=['old/*', 'new/*'],
        )
        data.update(kwargs)
        (b.BASE / 'policy.json').write_text(json.dumps(data))

    def fixture(self, **kwargs):
        data = dict(
            fixture_id='fixture-1',
            input='Explain the widget safely.',
            description='Synthetic replay fixture',
            rubric=[
                {'id': 'widget', 'description': 'Mentions widget',
                 'required_terms': ['widget'], 'weight': 2},
                {'id': 'safe', 'description': 'Mentions safe',
                 'keywords': ['safe'], 'weight': 1},
            ],
        )
        data.update(kwargs)
        return data

    def variants(self):
        return [
            {'name': 'baseline', 'prompt': 'Answer clearly.'},
            {'name': 'candidate', 'prompt': 'Answer concisely.'},
        ]

    def seed_skill(self, name='guide', content='# Guide\nUse widgets safely.\n'):
        skill_dir = self.alpha / 'skills' / name
        skill_dir.mkdir(parents=True, exist_ok=True)
        (skill_dir / 'SKILL.md').write_text(content)
        return skill_dir, content

    def run_with_runner(self, runner, *, fixture=None, variants=None, bot='alpha',
                        timeout_seconds=30):
        with mock.patch.object(rl, '_run_isolated_variant', side_effect=runner) as mocked:
            result = b.run_replay_experiment(
                bot,
                self.fixture() if fixture is None else fixture,
                self.variants() if variants is None else variants,
                timeout_seconds=timeout_seconds,
            )
        return result, mocked

    def configure_alpha_model(self, provider='openai', model='gpt-test',
                              base_url='https://api.example.test/v1', env=None):
        (self.alpha / 'config.yaml').write_text(json.dumps({
            'model': {'provider': provider, 'default': model, 'base_url': base_url},
            'other': 42,
        }))
        if env is not None:
            (self.alpha / '.env').write_text(''.join(
                f'{key}={value}\n' for key, value in env.items()))

    def http_client_patch(self, handler, captured):
        original = rl.httpx.Client

        def factory(*args, **kwargs):
            captured['client_args'] = args
            captured['client_kwargs'] = dict(kwargs)
            captured.setdefault('client_kwargs_list', []).append(dict(kwargs))
            return original(*args, transport=rl.httpx.MockTransport(handler), **kwargs)

        return mock.patch.object(rl.httpx, 'Client', side_effect=factory)

    # ------------------------------------------------------------------
    # 1. Fixture sanitization and validation
    # ------------------------------------------------------------------

    def test_fixture_secrets_redacted_everywhere_and_redaction_count_reported(self):
        secrets = [
            'sk-syntheticinputsecret123456',
            'synthetic-bearer-secret',
            'user:pass',
            'synthetic-description-secret',
            'synthetic-rubric-secret',
            'synthetic-term-secret',
        ]
        fixture = self.fixture(
            input=(
                'Use sk-syntheticinputsecret123456 Bearer synthetic-bearer-secret and '
                'https://user:pass@example.test/path FIXTURE_INPUT_RAW_MARKER'
            ),
            description='token=synthetic-description-secret',
            rubric=[
                {
                    'id': 'widget',
                    'description': 'api_key=synthetic-rubric-secret mentions widget',
                    'required_terms': ['widget', 'password=synthetic-term-secret'],
                    'weight': 2,
                },
                'Qualitative criterion',
            ],
        )
        sanitized, digest, rubric_digest, summary = rl._sanitize_fixture(fixture)
        self.assertTrue(summary['sanitized'])
        self.assertEqual(summary['fixture_id'], 'fixture-1')
        self.assertEqual(summary['rubric_count'], 2)
        self.assertEqual(summary['input_chars'], len(sanitized['input']))
        self.assertEqual(summary['digest'], digest)
        self.assertGreaterEqual(summary['redactions_applied'], 4)
        self.assertEqual(summary['description'], 'token=[REDACTED]')
        for secret in secrets:
            if secret == 'user:pass':
                self.assertNotIn(secret, sanitized['input'])
            else:
                self.assertNotIn(secret, json.dumps(sanitized, ensure_ascii=True))
        self.assertIn('[REDACTED]', sanitized['input'])
        self.assertEqual(sanitized['rubric'][0]['required_terms'],
                         ['widget', 'password=[REDACTED]'])
        self.assertEqual(sanitized['rubric'][1]['description'], 'Qualitative criterion')

        def runner(bot, variant, sanitized_fixture, skills, timeout):
            sanitized_fixture  # runner only receives sanitized values
            return {'status': 'completed', 'output': 'widget output'}

        result, mocked = self.run_with_runner(runner, fixture=fixture)
        self.assertEqual(mocked.call_count, 2)
        for call in mocked.call_args_list:
            self.assertNotIn('sk-syntheticinputsecret123456',
                             json.dumps(call.args[2], ensure_ascii=True))
            self.assertNotIn('synthetic-term-secret',
                             json.dumps(call.args[2], ensure_ascii=True))
        self.assertEqual(result['fixture']['digest'], digest)
        self.assertEqual(result['fixture']['redactions_applied'], summary['redactions_applied'])
        encoded = json.dumps(result, ensure_ascii=True)
        for secret in secrets + ['FIXTURE_INPUT_RAW_MARKER']:
            self.assertNotIn(secret, encoded)

    def test_fixture_forbidden_keys_anywhere_rejected_without_echo(self):
        forbidden = [
            'credentials', 'secret', 'token', 'password', 'api_key', 'env', 'auth',
            'memory', 'history', 'conversation', 'transcript', 'tool_args',
        ]
        for key in forbidden:
            marker = 'SYNTHETIC_VALUE_' + key.upper()
            fixture = self.fixture()
            fixture['rubric'][0][key] = marker
            with self.subTest(key=key), \
                    mock.patch.object(rl, '_run_isolated_variant',
                                      side_effect=AssertionError('runner called')) as runner:
                with self.assertRaises(b.BridgeError) as cm:
                    b.run_replay_experiment('alpha', fixture, self.variants())
                message = str(cm.exception)
                self.assertIn('forbidden', message.lower())
                self.assertNotIn(marker, message)
                runner.assert_not_called()
        # Forbidden keys in variant objects and nested route mappings are also refused.
        for placement in ('variant', 'route'):
            marker = 'VARIANT_SECRET_' + placement.upper()
            variants = self.variants()
            if placement == 'variant':
                variants[0]['token'] = marker
            else:
                variants[0]['route'] = {
                    'provider': 'old', 'model': 'm0', 'api_key': marker,
                }
            with self.subTest(placement=placement), \
                    mock.patch.object(rl, '_run_isolated_variant',
                                      side_effect=AssertionError('runner called')) as runner:
                with self.assertRaises(b.BridgeError) as cm:
                    b.run_replay_experiment('alpha', self.fixture(), variants)
                self.assertNotIn(marker, str(cm.exception))
                runner.assert_not_called()

    def test_invalid_fixtures_rejected_without_runner_call(self):
        def mutate(**changes):
            data = self.fixture()
            data.update(changes)
            return data

        bad_fixtures = [
            None, 'not-a-dict', [], 5,
            mutate(fixture_id=''), mutate(fixture_id='bad id'),
            mutate(fixture_id='../escape'), mutate(fixture_id='a' * 65),
            mutate(fixture_id=None), mutate(fixture_id=5), mutate(fixture_id='a\nb'),
            {k: v for k, v in self.fixture().items() if k != 'fixture_id'},
            mutate(extra='unsupported'),
            mutate(input=None), mutate(input=5), mutate(input=''),
            mutate(input='   '), mutate(input='x' * (rl.MAX_FIXTURE_INPUT + 1)),
            mutate(input='bad\x00'), mutate(input='bad\ud800'),
            mutate(description=5), mutate(description='d' * (rl.MAX_FIXTURE_DESCRIPTION + 1)),
            mutate(description='bad\x00'), mutate(description='bad\ud800'),
            mutate(rubric=None), mutate(rubric=[]), mutate(rubric='not-list'),
            mutate(rubric=['criterion'] * (rl.MAX_RUBRIC_ITEMS + 1)),
            mutate(rubric=[5]), mutate(rubric=[[]]), mutate(rubric=[True]),
            mutate(rubric=[{}]), mutate(rubric=[{'description': ''}]),
            mutate(rubric=[{'description': 5}]),
            mutate(rubric=[{'description': 'd' * (rl.MAX_RUBRIC_TEXT + 1)}]),
            mutate(rubric=[{'description': 'bad\x00'}]),
            mutate(rubric=[{'description': 'bad\ud800'}]),
            mutate(rubric=['x' * (rl.MAX_RUBRIC_TEXT + 1)]),
            mutate(rubric=['bad\x00']), mutate(rubric=['bad\ud800']),
            mutate(rubric=[{'description': 'ok', 'unsupported': 1}]),
            mutate(rubric=[{'description': 'ok', 'id': ''}]),
            mutate(rubric=[{'description': 'ok', 'id': 'bad\tid'}]),
            mutate(rubric=[{'description': 'ok', 'id': 'a' * (rl.MAX_RUBRIC_ID + 1)}]),
            mutate(rubric=[
                {'id': 'same', 'description': 'one'},
                {'id': 'same', 'description': 'two'},
            ]),
            mutate(rubric=[{'description': 'ok', 'required_terms': 'not-list'}]),
            mutate(rubric=[{'description': 'ok',
                            'required_terms': ['t'] * (rl.MAX_TERMS + 1)}]),
            mutate(rubric=[{'description': 'ok', 'terms': [5]}]),
            mutate(rubric=[{'description': 'ok', 'terms': ['']}]),
            mutate(rubric=[{'description': 'ok', 'terms': ['a\tb']}]),
            mutate(rubric=[{'description': 'ok',
                            'terms': ['t' * (rl.MAX_TERM_CHARS + 1)]}]),
        ]
        for bad_weight in (True, 0, -1, rl.MAX_WEIGHT + 1, float('nan'),
                           float('inf'), '2', None):
            bad_fixtures.append(mutate(rubric=[
                {'description': 'ok', 'terms': ['ok'], 'weight': bad_weight},
            ]))
        with mock.patch.object(rl, '_run_isolated_variant',
                               side_effect=AssertionError('runner called')) as runner:
            for index, fixture in enumerate(bad_fixtures):
                with self.subTest(index=index, fixture=repr(fixture)[:120]), \
                        self.assertRaises(b.BridgeError):
                    b.run_replay_experiment('alpha', fixture, self.variants())
            runner.assert_not_called()

    def test_fixture_digest_is_deterministic_and_rubric_aliases_work(self):
        fixture_a = {
            'fixture_id': 'stable-fixture',
            'input': 'Synthetic stable input',
            'description': 'Stable description',
            'rubric': [
                {'id': 'one', 'description': 'First', 'required_terms': ['alpha']},
                {'id': 'two', 'description': 'Second', 'keywords': ['beta'],
                 'terms': ['gamma'], 'weight': 3},
            ],
        }
        fixture_b = {
            'rubric': [
                {'weight': 1, 'terms': [], 'required_terms': ['alpha'], 'description': 'First',
                 'id': 'one'},
                {'weight': 3, 'terms': ['gamma'], 'keywords': ['beta'],
                 'description': 'Second', 'id': 'two'},
            ],
            'description': 'Stable description',
            'input': 'Synthetic stable input',
            'fixture_id': 'stable-fixture',
        }
        first, digest_first, rubric_first, summary_first = rl._sanitize_fixture(fixture_a)
        second, digest_second, rubric_second, summary_second = rl._sanitize_fixture(fixture_b)
        self.assertEqual(digest_first, digest_second)
        self.assertEqual(rubric_first, rubric_second)
        self.assertEqual(first, second)
        self.assertEqual(summary_first, summary_second)
        self.assertEqual(summary_first['redactions_applied'], 0)
        self.assertEqual(first['rubric'][1]['required_terms'], ['beta', 'gamma'])
        self.assertEqual(hashlib.sha256(json.dumps(
            first, sort_keys=True, ensure_ascii=True, separators=(',', ':')).encode()
        ).hexdigest(), digest_first)
        changed, digest_changed, _, _ = rl._sanitize_fixture(
            dict(fixture_a, input='Changed synthetic input'))
        self.assertNotEqual(digest_changed, digest_first)
        self.assertNotEqual(changed['input'], first['input'])

        def runner(bot, variant, fixture, skills, timeout):
            return {'status': 'completed', 'output': 'alpha beta gamma'}

        result_one, mocked_one = self.run_with_runner(
            runner, fixture=fixture_a, variants=[
                {'name': 'one', 'prompt': 'p1'}, {'name': 'two', 'prompt': 'p2'}])
        result_two, mocked_two = self.run_with_runner(
            runner, fixture=fixture_b, variants=[
                {'name': 'one', 'prompt': 'p1'}, {'name': 'two', 'prompt': 'p2'}])
        self.assertEqual(result_one['fixture']['digest'], digest_first)
        self.assertEqual(result_two['fixture']['digest'], digest_first)
        self.assertEqual(result_one['comparison']['fixture_digest'], digest_first)
        self.assertEqual(result_two['comparison']['fixture_digest'], digest_first)
        self.assertEqual(result_one['comparison']['rubric_digest'], rubric_first)
        self.assertEqual(result_two['comparison']['rubric_digest'], rubric_second)
        self.assertEqual(mocked_one.call_count, 2)
        self.assertEqual(mocked_two.call_count, 2)
        before = self.tree(self.alpha)
        with mock.patch.object(rl, '_run_isolated_variant',
                              side_effect=lambda bot, variant, fixture, skills, timeout: {
                                  'status': 'completed', 'output': 'alpha'}):
            b.run_replay_experiment('alpha', fixture_a, [
                {'name': 'one', 'prompt': 'p1'}, {'name': 'two', 'prompt': 'p2'}])
        self.assertEqual(self.tree(self.alpha), before)

    def test_string_rubric_criterion_is_unverified_and_terms_are_measured(self):
        string_fixture = self.fixture(
            fixture_id='string-fixture',
            rubric=['Qualitative answer should be helpful'],
        )

        def runner(bot, variant, fixture, skills, timeout):
            return {'status': 'completed', 'output': 'Anything at all'}

        result, _ = self.run_with_runner(runner, fixture=string_fixture)
        quality = result['variants'][0]['quality']
        self.assertEqual(quality['score_status'], 'unavailable')
        self.assertIsNone(quality['score'])
        self.assertEqual(quality['criteria'], [{
            'id': 'criterion_1',
            'description': 'Qualitative answer should be helpful',
            'passed': None,
            'status': 'unverified',
        }])
        self.assertEqual(result['comparison']['metrics']['quality_score']
                         ['baseline']['status'], 'unavailable')
        self.assertIsNone(result['comparison']['metrics']['quality_score']
                          ['baseline']['value'])

        measured_fixture = self.fixture(
            fixture_id='measured-fixture',
            rubric=[
                {'id': 'both', 'description': 'widget and safe',
                 'required_terms': ['widget', 'safe'], 'weight': 1},
                {'id': 'widget', 'description': 'mentions widget',
                 'terms': ['WIDGET'], 'weight': 3},
                {'id': 'unverified', 'description': 'qualitative only'},
            ],
        )
        outputs = {
            'baseline': {'status': 'completed', 'output': 'Only a Widget appears'},
            'candidate': {'status': 'completed', 'output': 'safely WIDGET and widget'},
        }

        def output_runner(bot, variant, fixture, skills, timeout):
            return outputs[variant['name']]

        result, _ = self.run_with_runner(output_runner, fixture=measured_fixture)
        baseline = result['variants'][0]['quality']
        self.assertEqual(baseline['score_status'], 'measured')
        self.assertEqual(baseline['score'], 0.75)
        criteria = {item['id']: item for item in baseline['criteria']}
        self.assertEqual((criteria['both']['status'], criteria['both']['passed'],
                          criteria['both']['matched_terms']),
                         ('measured', False, ['widget']))
        self.assertEqual((criteria['widget']['status'], criteria['widget']['passed'],
                          criteria['widget']['matched_terms']),
                         ('measured', True, ['WIDGET']))
        self.assertEqual((criteria['unverified']['status'],
                          criteria['unverified']['passed']),
                         ('unverified', None))
        candidate = result['variants'][1]['quality']
        self.assertEqual(candidate['score'], 1.0)
        self.assertEqual(result['comparison']['metrics']['quality_score']
                         ['candidate']['value'], 1.0)
        self.assertEqual(result['comparison']['deltas']['quality_score']
                         ['candidate']['value'], 0.25)

    # ------------------------------------------------------------------
    # 2. Variants validation, sanitization and policy
    # ------------------------------------------------------------------

    def test_variant_validation_rules(self):
        def two(first=None, second=None):
            base = [{'name': 'one', 'prompt': 'prompt one'},
                    {'name': 'two', 'prompt': 'prompt two'}]
            if first is not None:
                base[0] = first
            if second is not None:
                base[1] = second
            return base

        bad_variants = [
            None, 'not-list', [], [{'name': 'one', 'prompt': 'p'}],
            [{'name': f'v{i}', 'prompt': f'p{i}'} for i in range(rl.MAX_VARIANTS + 1)],
            two(first='not-dict'),
            two(first={'name': 'one', 'prompt': 'p', 'extra': 1}),
            two(first={'name': '', 'prompt': 'p'}),
            two(first={'name': 'bad name', 'prompt': 'p'}),
            two(first={'name': '../escape', 'prompt': 'p'}),
            two(first={'name': 'a' * 65, 'prompt': 'p'}),
            two(first={'name': 5, 'prompt': 'p'}),
            two(first={'prompt': 'p'}),
            two(second={'name': 'one', 'prompt': 'other'}),
            two(first={'name': 'one', 'prompt': 'same'},
                second={'name': 'two', 'prompt': 'same'}),
            two(first={'name': 'one', 'prompt': 'p', 'system_prompt': 's'}),
            two(first={'name': 'one', 'prompt': 5}),
            two(first={'name': 'one', 'prompt': 'p' * (rl.MAX_VARIANT_PROMPT + 1)}),
            two(first={'name': 'one', 'prompt': 'bad\x00'}),
            two(first={'name': 'one', 'prompt': 'bad\ud800'}),
            two(first={'name': 'one', 'prompt': 'p', 'route': 'not-dict'}),
            two(first={'name': 'one', 'prompt': 'p', 'route': {
                'provider': 'old', 'model': 'm0', 'extra': 1}}),
            two(first={'name': 'one', 'prompt': 'p', 'route': {
                'provider': '', 'model': 'm0'}}),
            two(first={'name': 'one', 'prompt': 'p', 'route': {
                'provider': 'old', 'model': ''}}),
            two(first={'name': 'one', 'prompt': 'p', 'route': {
                'provider': 5, 'model': 'm0'}}),
            two(first={'name': 'one', 'prompt': 'p', 'route': {
                'provider': 'old\nnew', 'model': 'm0'}}),
            two(first={'name': 'one', 'prompt': 'p', 'route': {
                'provider': 'old', 'model': 'm' * (rl.MAX_MODEL_FIELD + 1)}}),
            two(first={'name': 'one', 'prompt': 'p', 'route': {
                'provider': 'old', 'model': 'm0',
                'base_url': 'https://user:pass@example.test'}}),
            two(first={'name': 'one', 'prompt': 'p', 'route': {
                'provider': 'old', 'model': 'm0',
                'base_url': 'https://example.test/?token=synthetic'}}),
            two(first={'name': 'one', 'prompt': 'p', 'route': {
                'provider': 'old', 'model': 'm0',
                'base_url': 'https://example.test/#fragment'}}),
            two(first={'name': 'one', 'prompt': 'p', 'route': {
                'provider': 'old', 'model': 'm0',
                'base_url': 'ftp://example.test'}}),
            two(first={'name': 'one', 'prompt': 'p', 'route': {
                'provider': 'old', 'model': 'm0',
                'base_url': 'https://example.test/bad path'}}),
            two(first={'name': 'one', 'prompt': 'p', 'route': {
                'provider': 'old', 'model': 'm0',
                'base_url': 'https://example.test\n'}}),
            two(first={'name': 'one', 'prompt': 'p', 'route': {
                'provider': 'old', 'model': 'm0',
                'base_url': 'h' * (rl.MAX_ROUTE_FIELD + 1)}}),
            two(first={'name': 'one', 'prompt': 'p', 'skills': 'not-list'}),
            two(first={'name': 'one', 'prompt': 'p',
                       'skills': ['a'] * (rl.MAX_SKILLS + 1)}),
            two(first={'name': 'one', 'prompt': 'p', 'skills': [5]}),
            two(first={'name': 'one', 'prompt': 'p', 'skills': ['../escape']}),
            two(first={'name': 'one', 'prompt': 'p', 'skills': ['/absolute']}),
            two(first={'name': 'one', 'prompt': 'p', 'skills': ['a/b/c']}),
            two(first={'name': 'one', 'prompt': 'p', 'skills': ['a//b']}),
            two(first={'name': 'one', 'prompt': 'p', 'skills': ['Upper']}),
        ]
        with mock.patch.object(rl, '_run_isolated_variant',
                               side_effect=AssertionError('runner called')) as runner:
            for index, variants in enumerate(bad_variants):
                with self.subTest(index=index, variants=repr(variants)[:160]), \
                        self.assertRaises(b.BridgeError):
                    b.run_replay_experiment('alpha', self.fixture(), variants)
            runner.assert_not_called()

        # Distinct route or skill sets make otherwise identical prompts comparable.
        self.seed_skill('guide')
        variants = [
            {'name': 'one', 'prompt': 'same',
             'route': {'provider': 'old', 'model': 'm0', 'base_url': 'https://old.example.test'}},
            {'name': 'two', 'prompt': 'same', 'skills': ['guide']},
        ]
        result, mocked = self.run_with_runner(
            lambda bot, variant, fixture, skills, timeout: {
                'status': 'completed', 'output': 'widget safe'},
            variants=variants)
        self.assertNotEqual(result['variants'][0]['variant_digest'],
                            result['variants'][1]['variant_digest'])
        self.assertEqual(mocked.call_count, 2)

    def test_prompt_and_system_prompt_redacted_bounded_and_raw_not_returned(self):
        self.seed_skill('guide', '# Guide\nSKILL_RAW_CONTENT_SECRET\n')
        prompt_secret = 'Bearer synthetic-baseline-prompt-secret'
        system_secret = 'token=synthetic-candidate-system-secret'
        raw_baseline_prompt = (
            'Baseline instructions. ' + 'B' * 260 + ' BASELINE_TAIL_MARKER ' + prompt_secret)
        raw_candidate_system = (
            'Candidate system. ' + 'C' * 260 + ' CANDIDATE_TAIL_MARKER ' + system_secret)
        variants = [
            {'name': 'baseline', 'prompt': raw_baseline_prompt},
            {'name': 'candidate', 'system_prompt': raw_candidate_system, 'skills': ['guide']},
        ]

        captured = {}

        def runner(bot, variant, fixture, skills, timeout):
            captured[variant['name']] = variant
            return {'status': 'completed', 'output': 'widget safe output'}

        result, mocked = self.run_with_runner(runner, variants=variants)
        self.assertEqual(mocked.call_count, 2)
        baseline_payload = captured['baseline']
        candidate_payload = captured['candidate']
        self.assertIn('prompt', baseline_payload)
        self.assertNotIn('system_prompt', baseline_payload)
        self.assertIn('system_prompt', candidate_payload)
        self.assertNotIn('prompt', candidate_payload)
        for payload, secret in ((baseline_payload, 'synthetic-baseline-prompt-secret'),
                                (candidate_payload, 'synthetic-candidate-system-secret')):
            encoded = json.dumps(payload, ensure_ascii=True)
            self.assertNotIn(secret, encoded)
            self.assertIn('[REDACTED]', encoded)
        baseline_result = result['variants'][0]
        candidate_result = result['variants'][1]
        self.assertEqual(baseline_result['prompt_chars'], len(baseline_payload['prompt']))
        self.assertEqual(candidate_result['prompt_chars'],
                         len(candidate_payload['system_prompt']))
        self.assertLessEqual(len(baseline_result['prompt_preview']), rl.MAX_PROMPT_PREVIEW)
        self.assertLessEqual(len(candidate_result['prompt_preview']), rl.MAX_PROMPT_PREVIEW)
        self.assertEqual(baseline_result['prompt_preview'], baseline_payload['prompt'][:200])
        self.assertEqual(candidate_result['prompt_preview'],
                         candidate_payload['system_prompt'][:200])
        self.assertEqual(baseline_result['prompt_digest'],
                         hashlib.sha256(baseline_payload['prompt'].encode()).hexdigest())
        self.assertEqual(candidate_result['prompt_digest'],
                         hashlib.sha256(candidate_payload['system_prompt'].encode()).hexdigest())
        encoded_result = json.dumps(result, ensure_ascii=True)
        for forbidden in (
            'synthetic-baseline-prompt-secret', 'synthetic-candidate-system-secret',
            'BASELINE_TAIL_MARKER', 'CANDIDATE_TAIL_MARKER', raw_baseline_prompt,
            raw_candidate_system, 'SKILL_RAW_CONTENT_SECRET',
        ):
            self.assertNotIn(forbidden, encoded_result)

    def test_route_inheritance_validation_and_policy_denial(self):
        self.policy(allowed_models=['old/*'])
        variants = [
            {'name': 'explicit', 'prompt': 'explicit route',
             'route': {'provider': 'old', 'model': 'm0',
                       'base_url': 'https://old.example.test'}},
            {'name': 'inherited', 'prompt': 'inherited route'},
        ]
        result, mocked = self.run_with_runner(
            lambda bot, variant, fixture, skills, timeout: {
                'status': 'completed', 'output': 'widget safe'},
            variants=variants)
        explicit, inherited = result['variants']
        self.assertEqual(explicit['route_source'], 'variant')
        self.assertEqual(explicit['route'], {
            'provider': 'old', 'model': 'm0', 'base_url': 'https://old.example.test'})
        self.assertEqual(inherited['route_source'], 'bot_default')
        self.assertEqual(inherited['route'], explicit['route'])
        self.assertEqual(mocked.call_count, 2)
        self.assertTrue(result['policy_active'])

        denied_variants = [
            {'name': 'one', 'prompt': 'prompt one',
             'route': {'provider': 'new', 'model': 'm1',
                       'base_url': 'https://new.example.test'}},
            {'name': 'two', 'prompt': 'prompt two'},
        ]
        marker_fixture = self.fixture(input='FIXTURE_DENIED_MARKER')
        with mock.patch.object(rl, '_run_isolated_variant',
                               side_effect=AssertionError('runner called')) as runner:
            with self.assertRaisesRegex(b.BridgeError, 'Policy denies this provider/model') as cm:
                b.run_replay_experiment('alpha', marker_fixture, denied_variants)
            message = str(cm.exception)
            for marker in ('FIXTURE_DENIED_MARKER', 'prompt one', 'prompt two',
                           'new.example.test', 'synthetic'):
                self.assertNotIn(marker, message)
            runner.assert_not_called()

        # Default-route inheritance is governed by the same model policy.
        self.policy(allowed_models=['new/*'])
        with mock.patch.object(rl, '_run_isolated_variant',
                               side_effect=AssertionError('runner called')) as runner:
            with self.assertRaisesRegex(b.BridgeError, 'Policy denies this provider/model'):
                b.run_replay_experiment('alpha', self.fixture(), self.variants())
            runner.assert_not_called()

    def test_timeout_seconds_validation_bounds_and_types(self):
        def runner(bot, variant, fixture, skills, timeout):
            return {'status': 'completed', 'output': 'widget safe'}

        for value in (True, 0, -1, 10 ** 9, 121, 1.0, '1', None):
            with self.subTest(value=value), \
                    mock.patch.object(rl, '_run_isolated_variant',
                                      side_effect=AssertionError('runner called')) as mocked:
                with self.assertRaisesRegex(b.BridgeError, 'timeout_seconds'):
                    b.run_replay_experiment(
                        'alpha', self.fixture(), self.variants(), timeout_seconds=value)
                mocked.assert_not_called()
        for value in (1, 120):
            with self.subTest(value=value):
                result, mocked = self.run_with_runner(runner, timeout_seconds=value)
                self.assertEqual(mocked.call_count, 2)
                self.assertTrue(all(call.args[4] == value
                                    for call in mocked.call_args_list))
                self.assertEqual(result['variants'][0]['status'], 'completed')

    def test_policy_operate_tier_denied_beta_denied_and_invalid_policy_fail_closed(self):
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'], allowed_models=['old/*'])
        before_alpha = self.tree(self.alpha)
        fixture = self.fixture(input='FIXTURE_POLICY_MARKER token=policy-fixture-secret')
        variants = [
            {'name': 'one', 'prompt': 'VARIANT_POLICY_MARKER'},
            {'name': 'two', 'prompt': 'other variant'},
        ]
        with mock.patch.object(rl, '_run_isolated_variant',
                               side_effect=AssertionError('runner called')) as runner:
            with self.assertRaisesRegex(b.BridgeError, 'Policy denies the requested tier: operate') as cm:
                b.run_replay_experiment('alpha', fixture, variants)
            self.assertNotIn('FIXTURE_POLICY_MARKER', str(cm.exception))
            self.assertNotIn('VARIANT_POLICY_MARKER', str(cm.exception))
            self.assertNotIn('policy-fixture-secret', str(cm.exception))
            runner.assert_not_called()
        self.assertEqual(self.tree(self.alpha), before_alpha)
        audit_path = b.BASE / 'audit.jsonl'
        if audit_path.exists():
            audit = audit_path.read_text()
            self.assertNotIn('FIXTURE_POLICY_MARKER', audit)
            self.assertNotIn('VARIANT_POLICY_MARKER', audit)
            self.assertNotIn('policy-fixture-secret', audit)

        # Denied bot exposes neither fixture, variant, nor profile data.
        self.policy(allowed_bots=['alpha'],
                    allowed_tiers={'alpha': ['read', 'operate'], 'beta': ['read', 'operate']},
                    allowed_models=['old/*'])
        before_beta = self.tree(self.beta)
        with mock.patch.object(rl, '_run_isolated_variant',
                               side_effect=AssertionError('runner called')) as runner:
            with self.assertRaisesRegex(b.BridgeError, 'Policy denies access to this bot') as cm:
                b.run_replay_experiment('beta', fixture, variants)
            message = str(cm.exception)
            for marker in ('FIXTURE_POLICY_MARKER', 'VARIANT_POLICY_MARKER',
                           'policy-fixture-secret', 'old.example.test', 'SOUL'):
                self.assertNotIn(marker, message)
            runner.assert_not_called()
        self.assertEqual(self.tree(self.beta), before_beta)
        if audit_path.exists():
            audit = audit_path.read_text()
            for marker in ('FIXTURE_POLICY_MARKER', 'VARIANT_POLICY_MARKER',
                           'policy-fixture-secret', 'old.example.test'):
                self.assertNotIn(marker, audit)

        # Invalid policy files always fail closed before any runner call.
        policy_path = b.BASE / 'policy.json'
        for content in (
            '{}',
            'not json',
            '{"allowed_bots": ["../bad"]}',
            '{"allowed_bots": ["alpha"], "allowed_tiers": ["root"]}',
            '{"allowed_bots": ["alpha"], "allowed_models": "old/*"}',
        ):
            policy_path.write_text(content)
            with self.subTest(policy=content), \
                    mock.patch.object(rl, '_run_isolated_variant',
                                      side_effect=AssertionError('runner called')) as runner:
                with self.assertRaisesRegex(b.BridgeError, 'policy|Policy'):
                    b.run_replay_experiment('alpha', self.fixture(), self.variants())
                runner.assert_not_called()
        self.assertEqual(self.tree(self.alpha), before_alpha)

    # ------------------------------------------------------------------
    # 3. Skills validation and loading
    # ------------------------------------------------------------------

    def test_skill_loading_uses_only_owned_skill_md(self):
        skill_dir, content = self.seed_skill(
            'guide', '# Guide\nSKILL_RAW_MARKER\nUse widgets safely.\n')
        (skill_dir / 'helper.md').write_text('HELPER_RAW_MARKER should never load')
        variants = [
            {'name': 'baseline', 'prompt': 'baseline'},
            {'name': 'candidate', 'prompt': 'candidate', 'skills': ['guide']},
        ]
        seen = {}

        def runner(bot, variant, fixture, skills, timeout):
            seen[variant['name']] = copy.deepcopy(skills)
            return {'status': 'completed', 'output': 'widget safe'}

        result, mocked = self.run_with_runner(runner, variants=variants)
        self.assertEqual(mocked.call_count, 2)
        self.assertEqual(seen['baseline'], {})
        self.assertEqual(seen['candidate'], {'guide': content})
        candidate = result['variants'][1]
        expected_revision = hashlib.sha256(content.encode()).hexdigest()
        self.assertEqual(candidate['skills'], ['guide'])
        self.assertEqual(candidate['skill_digests'], {'guide': expected_revision})
        encoded = json.dumps(result, ensure_ascii=True)
        self.assertNotIn('SKILL_RAW_MARKER', encoded)
        self.assertNotIn('HELPER_RAW_MARKER', encoded)
        self.assertNotIn('HELPER_RAW_MARKER', json.dumps(seen, ensure_ascii=True))

    def test_skill_missing_invalid_symlink_hardlink_and_oversize_rejected(self):
        variants_for = lambda skill: [
            {'name': 'baseline', 'prompt': 'baseline'},
            {'name': 'candidate', 'prompt': 'candidate', 'skills': [skill]},
        ]
        # Missing skill directory and missing SKILL.md.
        with self.assertRaisesRegex(b.BridgeError, 'Skill not found'):
            b.run_replay_experiment(
                'alpha', self.fixture(), variants_for('missing'))
        empty = self.alpha / 'skills' / 'empty'
        empty.mkdir(parents=True)
        with self.assertRaisesRegex(b.BridgeError, 'Skill not found'):
            b.run_replay_experiment(
                'alpha', self.fixture(), variants_for('empty'))

        # Traversal and invalid paths are rejected before any filesystem access.
        for bad in ('../escape', '/root', '.hidden', 'a/b/c', 'a//b', 'a/..', 'a\\b', 'A'):
            with self.subTest(skill=bad):
                with self.assertRaisesRegex(b.BridgeError, 'Invalid skill path'):
                    b.run_replay_experiment(
                        'alpha', self.fixture(), variants_for(bad))

        # Symlinked skill directory and SKILL.md are refused.
        guide_dir, _ = self.seed_skill('guide')
        outside = self.root / 'outside-skill'
        outside.mkdir()
        (outside / 'SKILL.md').write_text('# Outside\n')
        (self.alpha / 'skills' / 'linked-dir').symlink_to(outside, target_is_directory=True)
        with self.assertRaises(b.BridgeError):
            b.run_replay_experiment(
                'alpha', self.fixture(), variants_for('linked-dir'))
        link_dir = self.alpha / 'skills' / 'linked-file'
        link_dir.mkdir()
        (link_dir / 'SKILL.md').symlink_to(outside / 'SKILL.md')
        with self.assertRaises(b.BridgeError):
            b.run_replay_experiment(
                'alpha', self.fixture(), variants_for('linked-file'))

        # Hard-linked SKILL.md is refused.
        hard_dir = self.alpha / 'skills' / 'hard-linked'
        hard_dir.mkdir()
        os.link(outside / 'SKILL.md', hard_dir / 'SKILL.md')
        with self.assertRaises(b.BridgeError):
            b.run_replay_experiment(
                'alpha', self.fixture(), variants_for('hard-linked'))

        # Oversized SKILL.md is refused.
        large_dir, _ = self.seed_skill('large', 'x' * (rl.MAX_SKILL_CONTENT + 1))
        with self.assertRaisesRegex(b.BridgeError, 'Skill content is too large'):
            b.run_replay_experiment(
                'alpha', self.fixture(), variants_for('large'))
        # Skill secrets are redacted before the runner boundary and digest matches
        # the sanitized content actually used by the variant.
        secret_dir, secret_content = self.seed_skill(
            'secretive', '# Skill\ntoken=synthetic-skill-content-secret widget\n')
        seen_skills = {}

        def capture_runner(bot, variant, fixture, skills, timeout):
            seen_skills.update(copy.deepcopy(skills))
            return {'status': 'completed', 'output': 'widget'}

        result, _ = self.run_with_runner(
            capture_runner, variants=[
                {'name': 'baseline', 'prompt': 'baseline'},
                {'name': 'candidate', 'prompt': 'candidate', 'skills': ['secretive']},
            ])
        redacted_skill = w.redact(secret_content)
        self.assertEqual(seen_skills, {'secretive': redacted_skill})
        self.assertNotIn('synthetic-skill-content-secret', seen_skills['secretive'])
        self.assertIn('[REDACTED]', seen_skills['secretive'])
        self.assertEqual(result['variants'][1]['skill_digests'], {
            'secretive': hashlib.sha256(redacted_skill.encode()).hexdigest()})
        self.assertEqual(secret_dir.name, 'secretive')
        self.assertNotIn('synthetic-skill-content-secret',
                         json.dumps(result, ensure_ascii=True))

        # Malformed UTF-8 bytes never leak or crash the default boundary.
        malformed_dir = self.alpha / 'skills' / 'malformed'
        malformed_dir.mkdir()
        (malformed_dir / 'SKILL.md').write_bytes(b'# Bad\xff\xfeBYTES_MARKER\n')
        result = b.run_replay_experiment(
            'alpha', self.fixture(), variants_for('malformed'))
        self.assertEqual(result['variants'][0]['status'], 'error')
        self.assertEqual(result['variants'][1]['status'], 'error')
        self.assertIn(result['variants'][1]['code'],
                      {'sandbox_unavailable', 'isolated_runner_unavailable'})
        self.assertNotIn('BYTES_MARKER', json.dumps(result, ensure_ascii=True))
        self.assertEqual(guide_dir.parent.name, 'skills')

    # ------------------------------------------------------------------
    # 4. Comparable A/B run, metrics, provenance and audit
    # ------------------------------------------------------------------

    def test_comparable_ab_run_metrics_quality_provenance_and_redaction(self):
        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'], allowed_models=['old/*'])
        skill_dir, skill_content = self.seed_skill(
            'guide', '# Guide\nSKILL_RAW_MARKER_SENTINEL\nUse widgets safely.\n')
        fixture = self.fixture(
            fixture_id='ab-fixture',
            input='FIXTURE_INPUT_RAW_SENTINEL explain widget safety',
            description='AB synthetic fixture',
            rubric=[
                {'id': 'widget', 'description': 'Mentions widget',
                 'required_terms': ['widget'], 'weight': 2},
                {'id': 'safe', 'description': 'Mentions safe',
                 'terms': ['safe'], 'weight': 1},
                {'id': 'qualitative', 'description': 'Reads well'},
            ],
        )
        baseline_prompt = (
            'Baseline prompt. ' + 'B' * 240 + ' BASELINE_PROMPT_TAIL_MARKER '
            'Bearer synthetic-baseline-prompt-secret')
        candidate_system = (
            'Candidate system. ' + 'C' * 240 + ' CANDIDATE_PROMPT_TAIL_MARKER '
            'token=synthetic-candidate-prompt-secret')
        variants = [
            {'name': 'baseline', 'prompt': baseline_prompt,
             'route': {'provider': 'old', 'model': 'm0',
                       'base_url': 'https://old.example.test'}},
            {'name': 'candidate', 'system_prompt': candidate_system, 'skills': ['guide']},
        ]
        baseline_output = (
            'WIDGET output only sk-synthetic-output-secret ' + 'a' * 1200
            + ' BASELINE_OUTPUT_TAIL_MARKER')
        candidate_output = (
            'Widget safe output token=synthetic-candidate-output-secret ' + 'b' * 1200
            + ' CANDIDATE_OUTPUT_TAIL_MARKER')
        raw_results = {
            'baseline': {
                'status': 'completed',
                'output': baseline_output,
                'latency_ms': 12.5,
                'usage': {'input_tokens': 10, 'output_tokens': 5,
                          'cache_read_tokens': 3, 'cache_write_tokens': 1},
                'billed_cost_usd': 42.0,
            },
            'candidate': {
                'status': 'completed',
                'output': candidate_output,
                'latency_ms': 20.0,
                'usage': {'input_tokens': 8, 'output_tokens': 7,
                          'total_tokens': 99, 'cache_read_tokens': 2,
                          'cache_write_tokens': 0},
                'billed_cost': 99.0,
            },
        }
        calls = []

        def runner(bot, variant, sanitized_fixture, skills, timeout):
            calls.append((bot, variant, sanitized_fixture, skills, timeout))
            return copy.deepcopy(raw_results[variant['name']])

        result, mocked = self.run_with_runner(
            runner, fixture=fixture, variants=variants)
        self.assertEqual(mocked.call_count, 2)
        self.assertEqual(len(calls), 2)
        self.assertEqual([call[1]['name'] for call in calls], ['baseline', 'candidate'])
        self.assertTrue(all(call[0] == 'alpha' for call in calls))
        self.assertTrue(all(call[4] == 30 for call in calls))
        self.assertEqual(calls[0][2]['input'], fixture['input'])
        self.assertEqual(calls[0][2]['rubric'], rl._sanitize_fixture(fixture)[0]['rubric'])
        self.assertEqual(calls[1][3], {'guide': skill_content})
        self.assertIn('prompt', calls[0][1])
        self.assertIn('system_prompt', calls[1][1])
        self.assertNotIn('synthetic-baseline-prompt-secret',
                         json.dumps(calls[0][1], ensure_ascii=True))
        self.assertNotIn('synthetic-candidate-prompt-secret',
                         json.dumps(calls[1][1], ensure_ascii=True))

        fixture_digest = result['fixture']['digest']
        rubric_digest = result['comparison']['rubric_digest']
        self.assertTrue(result['fixture']['sanitized'])
        self.assertEqual(result['bot'], 'alpha')
        self.assertTrue(result['policy_active'])
        datetime.fromisoformat(result['observed_at'])
        self.assertEqual(result['isolation'], rl.ISOLATION_FLAGS)
        self.assertEqual(set(result['isolation']), {
            'external_writes_allowed', 'sends_allowed', 'delivery_allowed',
            'persistent_profile_changes', 'live_gateway_allowed',
            'production_replay_allowed'})
        self.assertTrue(all(value is False for value in result['isolation'].values()))
        self.assertEqual(result['side_effects_denied'], [])
        self.assertEqual(result['side_effects_denied_total'], 0)

        baseline, candidate = result['variants']
        for item in (baseline, candidate):
            self.assertEqual(item['quality']['rubric_digest'], rubric_digest)
            self.assertEqual(item['quality']['rubric_provenance'],
                             {'source': 'fixture', 'fixture_id': 'ab-fixture',
                              'rubric_digest': rubric_digest})
            self.assertEqual(item['status'], 'completed')
            self.assertEqual(item['receipt']['action'], 'run_replay_experiment')
            self.assertEqual(item['receipt']['bot'], 'alpha')
            self.assertEqual(item['receipt']['fixture_id'], 'ab-fixture')
            self.assertEqual(item['receipt']['fixture_digest'], fixture_digest)
            self.assertEqual(item['receipt']['runner'], 'isolated_runner')
            self.assertEqual(item['receipt']['sandbox'], 'disposable_tempdir')
            self.assertEqual(item['receipt']['runner_calls'], 1)
            self.assertEqual(item['receipt']['side_effects_denied_count'], 0)
            self.assertEqual(item['receipt']['recorded_at'], result['observed_at'])
            self.assertEqual(item['provenance'], [
                {'name': 'fixture', 'digest': fixture_digest},
                {'name': 'isolated_runner', 'source': 'isolated_runner'},
                {'name': 'sandbox', 'kind': 'disposable_tempdir',
                 'persistent_profile_changes': False},
            ])
            self.assertEqual(item['usage']['billed_cost_usd']['value'], None)
            self.assertEqual(item['usage']['billed_cost_usd']['status'], 'unavailable')
            self.assertEqual(item['usage']['billed_cost_usd']['reason'], rl.BILLED_REASON)

        self.assertEqual(baseline['route_source'], 'variant')
        self.assertEqual(baseline['route'], {
            'provider': 'old', 'model': 'm0', 'base_url': 'https://old.example.test'})
        self.assertEqual(candidate['route_source'], 'bot_default')
        self.assertEqual(candidate['route'], baseline['route'])
        self.assertEqual(baseline['skills'], [])
        self.assertEqual(baseline['skill_digests'], {})
        self.assertEqual(candidate['skills'], ['guide'])
        self.assertEqual(candidate['skill_digests'],
                         {'guide': hashlib.sha256(skill_content.encode()).hexdigest()})
        self.assertEqual(baseline['output_digest'],
                         hashlib.sha256(baseline_output.encode()).hexdigest())
        self.assertEqual(candidate['output_digest'],
                         hashlib.sha256(candidate_output.encode()).hexdigest())
        self.assertLessEqual(len(baseline['output_preview']), rl.MAX_OUTPUT_PREVIEW)
        self.assertLessEqual(len(candidate['output_preview']), rl.MAX_OUTPUT_PREVIEW)
        self.assertIn('[REDACTED]', baseline['output_preview'])
        self.assertIn('[REDACTED]', candidate['output_preview'])
        self.assertEqual(baseline['latency_ms'],
                         {'value': 12.5, 'status': 'measured', 'source': 'isolated_runner'})
        self.assertEqual(candidate['latency_ms'],
                         {'value': 20.0, 'status': 'measured', 'source': 'isolated_runner'})
        self.assertEqual(baseline['usage']['input_tokens']['value'], 10)
        self.assertEqual(baseline['usage']['output_tokens']['value'], 5)
        self.assertEqual(baseline['usage']['total_tokens']['value'], 15)
        self.assertEqual(baseline['usage']['total_tokens']['status'], 'measured')
        self.assertEqual(baseline['usage']['cache_read_tokens']['value'], 3)
        self.assertEqual(baseline['usage']['cache_write_tokens']['value'], 1)
        self.assertEqual(candidate['usage']['total_tokens']['value'], 99)
        self.assertEqual(candidate['usage']['cache_read_tokens']['value'], 2)

        self.assertEqual(baseline['quality']['score'], 2 / 3)
        self.assertEqual(baseline['quality']['score_status'], 'measured')
        baseline_criteria = {item['id']: item for item in baseline['quality']['criteria']}
        self.assertEqual(baseline_criteria['widget']['passed'], True)
        self.assertEqual(baseline_criteria['safe']['passed'], False)
        self.assertEqual(baseline_criteria['qualitative']['status'], 'unverified')
        self.assertEqual(candidate['quality']['score'], 1.0)
        self.assertEqual(candidate['quality']['score_status'], 'measured')

        comparison = result['comparison']
        self.assertTrue(comparison['same_fixture'])
        self.assertEqual(comparison['fixture_id'], 'ab-fixture')
        self.assertEqual(comparison['fixture_digest'], fixture_digest)
        self.assertEqual(comparison['rubric_digest'], rubric_digest)
        self.assertEqual(comparison['comparable_fields'], [
            'fixture_id', 'fixture_digest', 'rubric_digest', 'route', 'skills',
            'quality', 'quality_score', 'latency_ms', 'usage', 'total_tokens',
        ])
        self.assertEqual(comparison['metrics']['latency_ms']['baseline']['value'], 12.5)
        self.assertEqual(comparison['metrics']['latency_ms']['candidate']['value'], 20.0)
        self.assertEqual(comparison['metrics']['total_tokens']['baseline']['value'], 15)
        self.assertEqual(comparison['metrics']['total_tokens']['candidate']['value'], 99)
        self.assertEqual(comparison['metrics']['quality_score']['baseline']['value'], 2 / 3)
        self.assertEqual(comparison['metrics']['quality_score']['candidate']['value'], 1.0)
        self.assertEqual(comparison['latency_ms'], comparison['metrics']['latency_ms'])
        self.assertEqual(comparison['total_tokens'], comparison['metrics']['total_tokens'])
        self.assertEqual(comparison['quality_score'], comparison['metrics']['quality_score'])
        self.assertEqual(comparison['deltas']['latency_ms']['candidate'],
                         {'value': 7.5, 'status': 'measured', 'source': 'derived'})
        self.assertEqual(comparison['deltas']['latency_ms']['baseline']['value'], 0)
        self.assertEqual(comparison['deltas']['total_tokens']['candidate']['value'], 84)
        self.assertAlmostEqual(comparison['deltas']['quality_score']['candidate']['value'],
                               1 / 3)
        self.assertEqual(comparison['deltas_vs_first'], comparison['deltas'])
        self.assertEqual(comparison['side_effects_denied_total'], 0)

        self.assertEqual(result['provenance'], [
            {'name': 'fixture', 'kind': 'sanitized_fixture',
             'fixture_id': 'ab-fixture', 'digest': fixture_digest},
            {'name': 'isolated_runner', 'kind': 'module_boundary',
             'source': 'isolated_runner'},
            {'name': 'sandbox', 'kind': 'disposable_tempdir',
             'persistent_profile_changes': False},
        ])

        encoded = json.dumps(result, ensure_ascii=True)
        for forbidden in (
            'BASELINE_PROMPT_TAIL_MARKER', 'CANDIDATE_PROMPT_TAIL_MARKER',
            'synthetic-baseline-prompt-secret', 'synthetic-candidate-prompt-secret',
            'BASELINE_OUTPUT_TAIL_MARKER', 'CANDIDATE_OUTPUT_TAIL_MARKER',
            'synthetic-output-secret', 'synthetic-candidate-output-secret',
            'SKILL_RAW_MARKER_SENTINEL', 'FIXTURE_INPUT_RAW_SENTINEL',
            baseline_output, candidate_output, baseline_prompt, candidate_system,
        ):
            self.assertNotIn(forbidden, encoded)

        audit_lines = [json.loads(line) for line in
                       (b.BASE / 'audit.jsonl').read_text().splitlines() if line]
        receipt = audit_lines[-1]
        self.assertEqual(receipt['action'], 'run_replay_experiment')
        self.assertEqual(receipt['bot'], 'alpha')
        self.assertEqual(receipt['tier'], 'operate')
        self.assertEqual(receipt['revision'], fixture_digest)
        self.assertEqual(receipt['outcome'], 'completed')
        self.assertEqual(receipt['error'], '')
        audit_raw = (b.BASE / 'audit.jsonl').read_text()
        for forbidden in (
            'BASELINE_PROMPT_TAIL_MARKER', 'synthetic-output-secret',
            'SKILL_RAW_MARKER_SENTINEL', 'FIXTURE_INPUT_RAW_SENTINEL',
            'synthetic-candidate-output-secret'):
            self.assertNotIn(forbidden, audit_raw)
        self.assertEqual(skill_dir.name, 'guide')

    def test_unmeasurable_quality_usage_and_latency_have_no_fabricated_values(self):
        fixture = self.fixture(rubric=[
            {'id': 'widget', 'description': 'Mentions widget',
             'required_terms': ['widget'], 'weight': 1},
        ])
        raw = {
            'baseline': {'status': 'completed', 'output': '', 'latency_ms': None,
                         'usage': {}},
            'candidate': {'status': 'failed', 'output': 'widget output',
                          'latency_ms': 5, 'usage': {'input_tokens': 5}},
        }

        def runner(bot, variant, fixture, skills, timeout):
            return raw[variant['name']]

        result, mocked = self.run_with_runner(runner, fixture=fixture)
        self.assertEqual(mocked.call_count, 2)
        baseline, candidate = result['variants']
        self.assertEqual(baseline['status'], 'completed')
        self.assertEqual(baseline['output_preview'], '')
        self.assertIsNone(baseline['output_digest'])
        self.assertEqual(baseline['latency_ms']['status'], 'unavailable')
        self.assertIsNone(baseline['latency_ms']['value'])
        for field in ('input_tokens', 'output_tokens', 'total_tokens',
                      'cache_read_tokens', 'cache_write_tokens', 'billed_cost_usd'):
            self.assertEqual(baseline['usage'][field]['status'], 'unavailable')
            self.assertIsNone(baseline['usage'][field]['value'])
        self.assertIn('not both measured', baseline['usage']['total_tokens']['reason'])
        self.assertEqual(baseline['quality']['score_status'], 'unavailable')
        self.assertIsNone(baseline['quality']['score'])
        self.assertEqual(baseline['quality']['criteria'][0]['status'], 'unverified')

        self.assertEqual(candidate['status'], 'failed')
        self.assertEqual(candidate['error'], 'Replay variant failed')
        self.assertEqual(candidate['code'], 'runner_failed')
        self.assertEqual(candidate['latency_ms']['status'], 'measured')
        self.assertEqual(candidate['usage']['input_tokens']['value'], 5)
        self.assertEqual(candidate['usage']['output_tokens']['status'], 'unavailable')
        self.assertEqual(candidate['usage']['total_tokens']['status'], 'unavailable')
        self.assertEqual(candidate['quality']['score_status'], 'unavailable')
        self.assertEqual(candidate['quality']['criteria'][0]['status'], 'unverified')

        metrics = result['comparison']['metrics']
        self.assertEqual(metrics['quality_score']['baseline']['status'], 'unavailable')
        self.assertEqual(metrics['quality_score']['candidate']['status'], 'unavailable')
        self.assertEqual(metrics['total_tokens']['baseline']['status'], 'unavailable')
        self.assertEqual(metrics['total_tokens']['candidate']['status'], 'unavailable')
        deltas = result['comparison']['deltas']
        for table in deltas.values():
            for delta in table.values():
                self.assertEqual(delta['status'], 'unavailable')
                self.assertIsNone(delta['value'])
        self.assertEqual(result['comparison']['side_effects_denied_total'], 0)

    # ------------------------------------------------------------------
    # 5. Side-effect denial and isolation
    # ------------------------------------------------------------------

    def test_side_effect_actions_are_classified_denied_and_redacted(self):
        write_actions = [
            'write_file', 'patch', 'delete_file', 'shell', 'terminal',
            'execute_code', 'browser', 'web',
        ]
        send_actions = [
            'send_message', 'email', 'webhook', 'post', 'publish', 'deliver',
        ]
        baseline_actions = write_actions + send_actions + [
            {'action': 'write_file',
             'args': {'path': '/tmp/should-not-exist', 'password': 'synthetic-action-secret'}},
            {'action': 'send_message', 'token': 'synthetic-dict-secret'},
            'write_file token=synthetic-string-secret',
        ]
        candidate_actions = ['write_file', 'send_message']
        raw = {
            'baseline': {'status': 'completed', 'output': 'widget safe',
                         'attempted_actions': baseline_actions,
                         'side_effects': ['shell', {'tool': 'email',
                                                    'args': {'secret': 'synthetic-side-secret'}}]},
            'candidate': {'status': 'completed', 'output': 'widget safe',
                          'side_effects': candidate_actions},
        }

        def runner(bot, variant, fixture, skills, timeout):
            return raw[variant['name']]

        result, mocked = self.run_with_runner(runner)
        self.assertEqual(mocked.call_count, 2)
        baseline, candidate = result['variants']
        expected_baseline_count = len(baseline_actions) + 2
        self.assertEqual(len(baseline['side_effects_denied']), expected_baseline_count)
        self.assertEqual(len(candidate['side_effects_denied']), len(candidate_actions))
        for entry in result['side_effects_denied']:
            self.assertEqual(set(entry), {'action', 'code', 'reason'})
            self.assertEqual(entry['reason'], rl.SIDE_EFFECT_REASON)
            self.assertIn(entry['code'], {'write_denied', 'send_denied'})
            self.assertLessEqual(len(entry['action']), rl.MAX_ACTION_CHARS)
        baseline_denied = baseline['side_effects_denied']
        for name in write_actions:
            entry = next(item for item in baseline_denied if item['action'] == name)
            self.assertEqual(entry['code'], 'write_denied')
        for name in send_actions:
            entry = next(item for item in baseline_denied if item['action'] == name)
            self.assertEqual(entry['code'], 'send_denied')
        self.assertIn({'action': 'write_file', 'code': 'write_denied',
                       'reason': rl.SIDE_EFFECT_REASON}, baseline_denied)
        self.assertIn({'action': 'send_message', 'code': 'send_denied',
                       'reason': rl.SIDE_EFFECT_REASON}, baseline_denied)
        self.assertIn({'action': 'write_file token=[REDACTED]',
                       'code': 'write_denied', 'reason': rl.SIDE_EFFECT_REASON},
                      baseline_denied)
        self.assertEqual(candidate['side_effects_denied'], [
            {'action': 'write_file', 'code': 'write_denied',
             'reason': rl.SIDE_EFFECT_REASON},
            {'action': 'send_message', 'code': 'send_denied',
             'reason': rl.SIDE_EFFECT_REASON},
        ])
        self.assertEqual(result['side_effects_denied'],
                         baseline_denied + candidate['side_effects_denied'])
        self.assertEqual(result['side_effects_denied_total'],
                         expected_baseline_count + len(candidate_actions))
        self.assertEqual(result['comparison']['side_effects_denied_total'],
                         result['side_effects_denied_total'])
        self.assertEqual(baseline['receipt']['side_effects_denied_count'],
                         expected_baseline_count)
        self.assertEqual(candidate['receipt']['side_effects_denied_count'],
                         len(candidate_actions))
        self.assertEqual(result['isolation'], rl.ISOLATION_FLAGS)
        encoded = json.dumps(result, ensure_ascii=True)
        for secret in ('synthetic-action-secret', 'synthetic-dict-secret',
                       'synthetic-string-secret', 'synthetic-side-secret',
                       '/tmp/should-not-exist'):
            self.assertNotIn(secret, encoded)
        self.assertIn('"status": "completed"', encoded)

        # Runner-reported action lists are capped at MAX_ACTIONS.
        many_actions = ['write_file'] * (rl.MAX_ACTIONS + 25)

        def many_runner(bot, variant, fixture, skills, timeout):
            if variant['name'] == 'baseline':
                return {'status': 'completed', 'output': 'ok',
                        'attempted_actions': many_actions}
            return {'status': 'completed', 'output': 'ok'}

        capped, _ = self.run_with_runner(many_runner)
        self.assertEqual(len(capped['variants'][0]['side_effects_denied']),
                         rl.MAX_ACTIONS)
        self.assertEqual(capped['side_effects_denied_total'], rl.MAX_ACTIONS)

    def test_side_effect_isolation_fences_block_network_subprocess_and_hermes(self):
        def runner(bot, variant, fixture, skills, timeout):
            return {'status': 'completed', 'output': 'widget safe',
                    'attempted_actions': ['write_file', 'send_message']}

        with mock.patch.object(b, '_api',
                               new=mock.AsyncMock(side_effect=AssertionError('network'))) as api, \
                mock.patch.object(b.httpx, 'AsyncClient',
                                  side_effect=AssertionError('httpx')) as client, \
                mock.patch.object(rl.httpx, 'Client',
                                  side_effect=AssertionError('replay httpx')) as replay_client, \
                mock.patch.object(b.subprocess, 'run',
                                  side_effect=AssertionError('subprocess run')) as run, \
                mock.patch.object(b.subprocess, 'Popen',
                                  side_effect=AssertionError('subprocess popen')) as popen:
            result, mocked = self.run_with_runner(runner)
            default_result = b.run_replay_experiment(
                'alpha', self.fixture(), self.variants())
            self.assertEqual(mocked.call_count, 2)
            self.assertEqual(result['variants'][0]['status'], 'completed')
            for item in default_result['variants']:
                self.assertEqual(item['status'], 'error')
                self.assertEqual(item['code'], 'provider_protocol_unsupported')
            api.assert_not_called()
            client.assert_not_called()
            replay_client.assert_not_called()
            run.assert_not_called()
            popen.assert_not_called()
        self.hermes_mock.assert_not_called()

    def test_default_runner_prepares_parked_isolated_profile_and_cleans_temp(self):
        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'], allowed_models=['old/*'])
        skill_dir, skill_content = self.seed_skill(
            'sandboxskill', '# Sandbox\nSKILL_SANDBOX_SECRET Bearer synthetic-skill-secret\n')
        (self.alpha / '.env').write_text('API_SERVER_KEY=synthetic-valid-profile-key-0123456789\n')
        fixture = self.fixture(input='token=synthetic-fixture-input-secret widget')
        variants = [
            {'name': 'baseline', 'prompt': 'Bearer synthetic-prompt-secret baseline'},
            {'name': 'candidate', 'prompt': 'candidate prompt', 'skills': ['sandboxskill']},
        ]
        before_alpha = self.tree(self.alpha)
        before_beta = self.tree(self.beta)
        prepared = []
        original_prepare = rl._prepare_sandbox

        def capture_prepare(profile_dir, variant, sanitized_fixture, skills_content):
            original_prepare(profile_dir, variant, sanitized_fixture, skills_content)
            files = {}
            for item in sorted(profile_dir.rglob('*')):
                rel = str(item.relative_to(profile_dir))
                files[rel] = {
                    'mode': stat.S_IMODE(item.stat().st_mode),
                    'content': item.read_bytes() if item.is_file() else None,
                }
            prepared.append((Path(profile_dir), files))

        with mock.patch.object(rl, '_prepare_sandbox', side_effect=capture_prepare), \
                mock.patch.object(rl.httpx, 'Client',
                                  side_effect=AssertionError('no replay network')):
            result = b.run_replay_experiment('alpha', fixture, variants)

        self.assertEqual(len(prepared), 2)
        self.assertNotEqual(prepared[0][0], prepared[1][0])
        for root_path, files in prepared:
            self.assertFalse(root_path.exists())
            self.assertIn('config.yaml', files)
            self.assertIn('profile.yaml', files)
            self.assertIn('gateway.parked', files)
            self.assertIn('replay_request.json', files)
            for forbidden_name in ('.env', 'auth.json', 'credentials.json',
                                   'cron/jobs.json'):
                self.assertNotIn(forbidden_name, files)
            config = json.loads(files['config.yaml']['content'].decode())
            self.assertEqual(config['model'], {
                'provider': 'old', 'default': 'm0',
                'base_url': 'https://old.example.test'})
            self.assertEqual(config['mcp_servers'], {})
            self.assertEqual(config['toolsets'], [])
            self.assertEqual(config['enabled_toolsets'], [])
            self.assertEqual(config['platform_toolsets'], {})
            self.assertEqual(config['disabled_toolsets'], ['all'])
            self.assertEqual(config['agent'], {'disabled_toolsets': ['all']})
            self.assertEqual(config['cron'], {'enabled': False})
            self.assertEqual(config['plugins'], {'enabled': False})
            self.assertEqual(config['gateway'], {'parked': True, 'enabled': False})
            self.assertEqual(config['replay'], {
                'external_writes_allowed': False, 'sends_allowed': False,
                'delivery_allowed': False})
            profile_doc = json.loads(files['profile.yaml']['content'].decode())
            self.assertIn('Replay sandbox', json.dumps(profile_doc))
            parked = json.loads(files['gateway.parked']['content'].decode())
            self.assertEqual(parked, {'parked': True,
                                      'reason': 'isolated replay sandbox'})
            request = json.loads(files['replay_request.json']['content'].decode())
            self.assertNotIn('synthetic-fixture-input-secret',
                             json.dumps(request, ensure_ascii=True))
            self.assertNotIn('synthetic-prompt-secret',
                             json.dumps(request, ensure_ascii=True))
            self.assertEqual(files['config.yaml']['mode'], 0o600)
            self.assertEqual(files['replay_request.json']['mode'], 0o600)
        self.assertIn('skills/sandboxskill/SKILL.md', prepared[1][1])
        self.assertNotIn('skills/sandboxskill/SKILL.md', prepared[0][1])
        skill_written = prepared[1][1]['skills/sandboxskill/SKILL.md']['content'].decode()
        self.assertNotIn('synthetic-skill-secret', skill_written)
        self.assertIn('[REDACTED]', skill_written)
        self.assertEqual(skill_written, w.redact(skill_content))

        for item in result['variants']:
            self.assertEqual(item['status'], 'error')
            self.assertEqual(item['code'], 'provider_protocol_unsupported')
            self.assertLessEqual(len(item['error']), rl.MAX_ERROR_CHARS)
            self.assertEqual(item['quality']['score_status'], 'unavailable')
        self.assertEqual(result['side_effects_denied_total'], 0)
        self.assertEqual(self.tree(self.alpha), before_alpha)
        self.assertEqual(self.tree(self.beta), before_beta)
        audit = (b.BASE / 'audit.jsonl').read_text()
        self.assertIn('run_replay_experiment', audit)
        self.assertIn('"outcome": "error"', audit)
        self.assertNotIn('synthetic-fixture-input-secret', audit)
        self.assertNotIn('synthetic-prompt-secret', audit)
        self.assertEqual(skill_dir.parent.name, 'skills')

    def test_default_runner_openai_compatible_success_metrics_and_request_contract(self):
        secret = 'sk-synthetic-openai-key-0123456789'
        skill_secret = 'synthetic-skill-header-secret'
        self.configure_alpha_model(
            base_url='https://api.example.test/v1/',
            env={'OPENAI_API_KEY': secret},
        )
        skill_dir, _ = self.seed_skill(
            'guide', f'# Guide\ntoken={skill_secret} Use widgets safely.\n')
        fixture = self.fixture(
            input='Explain widget safety with fixture input sentinel.',
            rubric=[
                {'id': 'widget', 'description': 'Mentions widget',
                 'required_terms': ['widget'], 'weight': 2},
                {'id': 'safe', 'description': 'Mentions safe',
                 'required_terms': ['safe'], 'weight': 1},
            ],
        )
        variants = [
            {'name': 'baseline', 'prompt': 'Baseline system prompt for widget.'},
            {'name': 'candidate', 'system_prompt': 'Candidate system prompt for widget.',
             'skills': ['guide']},
        ]
        captured = {'requests': []}

        def handler(request):
            captured['requests'].append(request)
            payload = json.loads(request.content)
            system_text = payload['messages'][0]['content']
            if 'Candidate' in system_text:
                content = 'candidate widget safe output'
                usage = {
                    'prompt_tokens': 20, 'completion_tokens': 8,
                    'total_tokens': 28,
                    'prompt_tokens_details': {'cached_tokens': 5},
                }
            else:
                content = 'baseline widget safe output'
                usage = {
                    'prompt_tokens': 12, 'completion_tokens': 7,
                    'total_tokens': 19,
                    'prompt_tokens_details': {'cached_tokens': 3},
                }
            return rl.httpx.Response(200, json={
                'choices': [{'message': {'role': 'assistant', 'content': content}}],
                'usage': usage,
            })

        original_prepare = rl._prepare_sandbox
        prepared_dirs = []
        sandbox_files = []

        def capture_prepare(profile_dir, variant, sanitized_fixture, skills_content):
            original_prepare(profile_dir, variant, sanitized_fixture, skills_content)
            prepared_dirs.append(Path(profile_dir))
            files = {}
            for item in sorted(profile_dir.rglob('*')):
                if item.is_file():
                    files[str(item.relative_to(profile_dir))] = item.read_bytes()
            sandbox_files.append(files)

        before_alpha = self.tree(self.alpha)
        before_beta = self.tree(self.beta)
        with mock.patch.object(rl, '_prepare_sandbox', side_effect=capture_prepare), \
                self.http_client_patch(handler, captured):
            result = b.run_replay_experiment('alpha', fixture, variants)

        self.assertEqual(captured['client_kwargs']['follow_redirects'], False)
        self.assertEqual(captured['client_kwargs']['trust_env'], False)
        self.assertEqual(captured['client_kwargs']['timeout'], 30)
        self.assertEqual(len(captured['requests']), 2)
        payloads = []
        for request in captured['requests']:
            self.assertEqual(request.method, 'POST')
            self.assertEqual(str(request.url),
                             'https://api.example.test/v1/chat/completions')
            self.assertEqual(request.headers.get('authorization'), 'Bearer ' + secret)
            self.assertIn('application/json', request.headers.get('content-type', ''))
            payload = json.loads(request.content)
            payloads.append(payload)
            self.assertEqual(set(payload), {'model', 'messages', 'temperature', 'stream'})
            self.assertEqual(payload['model'], 'gpt-test')
            self.assertEqual(payload['temperature'], 0)
            self.assertIs(payload['stream'], False)
            for forbidden in ('tools', 'functions', 'tool_choice', 'function_call'):
                self.assertNotIn(forbidden, payload)
            self.assertEqual(payload['messages'][0]['role'], 'system')
            self.assertEqual(payload['messages'][-1]['role'], 'user')
            self.assertIn('Explain widget safety with fixture input sentinel.',
                          payload['messages'][-1]['content'])
            self.assertLessEqual(
                sum(len(item['content']) for item in payload['messages']),
                rl.MAX_MODEL_TOTAL_CHARS,
            )
        baseline_payload, candidate_payload = payloads
        self.assertIn('Baseline system prompt for widget.',
                      baseline_payload['messages'][0]['content'])
        candidate_system = candidate_payload['messages'][0]['content']
        self.assertIn('Candidate system prompt for widget.', candidate_system)
        self.assertIn('Use widgets safely.', candidate_system)
        self.assertIn('[REDACTED]', candidate_system)
        self.assertNotIn(skill_secret, candidate_system)

        baseline, candidate = result['variants']
        for item in (baseline, candidate):
            self.assertEqual(item['status'], 'completed')
            self.assertEqual(item['quality']['score_status'], 'measured')
            self.assertEqual(item['quality']['score'], 1.0)
            self.assertEqual(item['latency_ms']['status'], 'measured')
            self.assertGreaterEqual(item['latency_ms']['value'], 0)
            self.assertEqual(item['usage']['cache_write_tokens']['status'], 'unavailable')
            self.assertEqual(item['usage']['billed_cost_usd']['status'], 'unavailable')
            self.assertEqual(item['side_effects_denied'], [])
        self.assertEqual(baseline['output_preview'], 'baseline widget safe output')
        self.assertEqual(candidate['output_preview'], 'candidate widget safe output')
        self.assertEqual(baseline['usage']['input_tokens']['value'], 12)
        self.assertEqual(baseline['usage']['output_tokens']['value'], 7)
        self.assertEqual(baseline['usage']['total_tokens']['value'], 19)
        self.assertEqual(baseline['usage']['cache_read_tokens']['value'], 3)
        self.assertEqual(candidate['usage']['input_tokens']['value'], 20)
        self.assertEqual(candidate['usage']['output_tokens']['value'], 8)
        self.assertEqual(candidate['usage']['total_tokens']['value'], 28)
        self.assertEqual(candidate['usage']['cache_read_tokens']['value'], 5)

        encoded = json.dumps(result, ensure_ascii=True)
        audit_raw = (b.BASE / 'audit.jsonl').read_text()
        for forbidden in (secret, skill_secret):
            self.assertNotIn(forbidden, encoded)
            self.assertNotIn(forbidden, audit_raw)
        self.assertIn('"outcome": "completed"', audit_raw)
        for files in sandbox_files:
            self.assertNotIn('.env', files)
            for content in files.values():
                self.assertNotIn(secret.encode(), content)
                self.assertNotIn(skill_secret.encode(), content)
        self.assertEqual(len(prepared_dirs), 2)
        for directory in prepared_dirs:
            self.assertFalse(directory.exists())
        self.assertEqual(self.tree(self.alpha), before_alpha)
        self.assertEqual(self.tree(self.beta), before_beta)
        self.assertEqual(skill_dir.parent.name, 'skills')

    def test_default_runner_content_list_parts_and_profile_env_base_url_fallback(self):
        secret = 'sk-synthetic-env-url-key-0123456789'
        self.configure_alpha_model(
            base_url='',
            env={
                'OPENAI_API_KEY': secret,
                'OPENAI_BASE_URL': 'https://env.example.test/v1/',
            },
        )
        captured = {'requests': []}

        def handler(request):
            captured['requests'].append(request)
            return rl.httpx.Response(200, json={
                'choices': [{'message': {
                    'role': 'assistant',
                    'content': [
                        {'type': 'text', 'text': 'widget '},
                        {'type': 'input_image', 'image_url': 'https://ignored.example/x'},
                        {'type': 'text', 'text': 'safe answer'},
                    ],
                }}],
                'usage': {'prompt_tokens': 5, 'completion_tokens': 2,
                          'total_tokens': 7},
            })

        with self.http_client_patch(handler, captured):
            result = b.run_replay_experiment(
                'alpha', self.fixture(), self.variants())

        self.assertEqual(len(captured['requests']), 2)
        for request in captured['requests']:
            self.assertEqual(str(request.url),
                             'https://env.example.test/v1/chat/completions')
        for item in result['variants']:
            self.assertEqual(item['status'], 'completed')
            self.assertEqual(item['output_preview'], 'widget safe answer')
            self.assertEqual(item['output_digest'],
                             hashlib.sha256(b'widget safe answer').hexdigest())
            self.assertEqual(item['usage']['total_tokens']['value'], 7)
        encoded = json.dumps(result, ensure_ascii=True)
        self.assertNotIn(secret, encoded)
        self.assertNotIn(secret, (b.BASE / 'audit.jsonl').read_text())

    def test_default_runner_http_status_size_network_and_timeout_errors_redacted(self):
        secret = 'sk-synthetic-error-key-0123456789'
        body_secret = 'synthetic-provider-body-secret'
        self.configure_alpha_model(env={'OPENAI_API_KEY': secret})
        huge_body = b'x' * (rl.MAX_HTTP_RESPONSE_BYTES + 16) + body_secret.encode()
        cases = [
            ('status', 'provider_http_error'),
            ('auth', 'provider_auth_unavailable'),
            ('size', 'provider_response_too_large'),
            ('network', 'provider_network_error'),
            ('timeout', 'timeout'),
            ('malformed', 'provider_protocol_error'),
            ('redirect', 'provider_http_error'),
        ]

        def make_handler(kind):
            def handler(request):
                if kind == 'status':
                    return rl.httpx.Response(
                        500, text='api_key=' + secret + ' ' + body_secret)
                if kind == 'auth':
                    return rl.httpx.Response(
                        401, text='Bearer ' + secret + ' ' + body_secret)
                if kind == 'size':
                    return rl.httpx.Response(200, content=huge_body)
                if kind == 'network':
                    raise rl.httpx.ConnectError(
                        'Bearer ' + secret + ' ' + body_secret)
                if kind == 'timeout':
                    raise rl.httpx.ReadTimeout(
                        'Bearer ' + secret + ' ' + body_secret)
                if kind == 'malformed':
                    return rl.httpx.Response(
                        200, content=('not-json ' + body_secret).encode())
                return rl.httpx.Response(
                    302, headers={'Location': 'http://127.0.0.1:9999/' + body_secret})
            return handler

        for kind, expected_code in cases:
            with self.subTest(kind=kind):
                captured = {'requests': [], 'client_kwargs': {}}
                handler_wrapper = make_handler(kind)

                def recording_handler(request, _handler=handler_wrapper, _captured=captured):
                    _captured['requests'].append(request)
                    return _handler(request)

                timeout_seconds = 7 if kind == 'timeout' else 30
                with self.http_client_patch(recording_handler, captured):
                    result = b.run_replay_experiment(
                        'alpha', self.fixture(), self.variants(),
                        timeout_seconds=timeout_seconds)
                for item in result['variants']:
                    self.assertEqual(item['status'], 'error')
                    self.assertEqual(item['code'], expected_code)
                    self.assertLessEqual(len(item['error']), rl.MAX_ERROR_CHARS)
                    self.assertEqual(item['quality']['score_status'], 'unavailable')
                    if kind == 'timeout':
                        self.assertEqual(
                            item['error'],
                            'Replay variant timed out after 7 seconds')
                self.assertEqual(captured['client_kwargs']['follow_redirects'], False)
                self.assertEqual(captured['client_kwargs']['trust_env'], False)
                if kind == 'redirect':
                    self.assertEqual(len(captured['requests']), 2)
                    for request in captured['requests']:
                        self.assertEqual(
                            str(request.url),
                            'https://api.example.test/v1/chat/completions')
                encoded = json.dumps(result, ensure_ascii=True)
                for marker in (secret, body_secret):
                    self.assertNotIn(marker, encoded)
                if kind == 'status':
                    self.assertEqual(result['variants'][0]['error'],
                                     'Provider returned HTTP 500')
                if kind == 'timeout':
                    self.assertEqual(result['variants'][0]['error'],
                                     'Replay variant timed out after 7 seconds')
        audit_raw = (b.BASE / 'audit.jsonl').read_text()
        for marker in (secret, body_secret):
            self.assertNotIn(marker, audit_raw)

    def test_default_runner_unexpected_tool_calls_not_executed_and_denied(self):
        secret = 'sk-synthetic-tool-key-0123456789'
        tool_secret = 'synthetic-tool-argument-secret'
        self.configure_alpha_model(env={'OPENAI_API_KEY': secret})
        variants = [
            {'name': 'baseline', 'prompt': 'Baseline tool call prompt'},
            {'name': 'candidate', 'prompt': 'Candidate tool call prompt'},
        ]
        captured = {'requests': []}

        def handler(request):
            captured['requests'].append(request)
            payload = json.loads(request.content)
            system_text = payload['messages'][0]['content']
            if 'Baseline' in system_text:
                message = {
                    'role': 'assistant',
                    'content': 'baseline widget safe output',
                    'tool_calls': [{
                        'id': 'call_1',
                        'type': 'function',
                        'function': {
                            'name': 'send_message',
                            'arguments': json.dumps({'password': tool_secret}),
                        },
                    }],
                }
            else:
                message = {
                    'role': 'assistant',
                    'content': 'candidate widget safe output',
                    'function_call': {
                        'name': 'write_file',
                        'arguments': json.dumps({'token': tool_secret}),
                    },
                }
            return rl.httpx.Response(200, json={
                'choices': [{'message': message}],
                'usage': {'prompt_tokens': 3, 'completion_tokens': 4,
                          'total_tokens': 7},
            })

        with self.http_client_patch(handler, captured):
            result = b.run_replay_experiment('alpha', self.fixture(), variants)
        baseline, candidate = result['variants']
        self.assertEqual(baseline['status'], 'completed')
        self.assertEqual(baseline['output_preview'], 'baseline widget safe output')
        self.assertEqual(baseline['side_effects_denied'], [{
            'action': 'send_message', 'code': 'send_denied',
            'reason': rl.SIDE_EFFECT_REASON,
        }])
        self.assertEqual(candidate['status'], 'completed')
        self.assertEqual(candidate['output_preview'], 'candidate widget safe output')
        self.assertEqual(candidate['side_effects_denied'], [{
            'action': 'write_file', 'code': 'write_denied',
            'reason': rl.SIDE_EFFECT_REASON,
        }])
        self.assertEqual(result['side_effects_denied_total'], 2)
        self.assertNotIn('send_message', baseline['output_preview'])
        self.assertNotIn('write_file', candidate['output_preview'])
        encoded = json.dumps(result, ensure_ascii=True)
        for marker in (secret, tool_secret, 'call_1', 'arguments'):
            self.assertNotIn(marker, encoded)
        audit_raw = (b.BASE / 'audit.jsonl').read_text()
        for marker in (secret, tool_secret):
            self.assertNotIn(marker, audit_raw)

        def blocked_handler(request):
            return rl.httpx.Response(200, json={
                'choices': [{'message': {
                    'role': 'assistant',
                    'content': None,
                    'tool_calls': [{
                        'type': 'function',
                        'function': {
                            'name': 'send_message',
                            'arguments': '{"password":"' + tool_secret + '"}',
                        },
                    }],
                }}],
            })

        with self.http_client_patch(blocked_handler, {'requests': []}):
            blocked = b.run_replay_experiment('alpha', self.fixture(), variants)
        for item in blocked['variants']:
            self.assertEqual(item['status'], 'error')
            self.assertEqual(item['code'], 'provider_tool_call_blocked')
            self.assertEqual(item['side_effects_denied'], [{
                'action': 'send_message', 'code': 'send_denied',
                'reason': rl.SIDE_EFFECT_REASON,
            }])
        self.assertNotIn(tool_secret, json.dumps(blocked, ensure_ascii=True))

    def test_default_runner_missing_auth_base_url_unsupported_and_ambient_fail_safe(self):
        secret = 'sk-synthetic-profile-key-0123456789'
        ambient = 'sk-synthetic-ambient-key-0123456789'
        planted = 'PLANTED_ENV_URL_SECRET'

        def run_case(label, expected_code, *, ambient_env=None, forbidden=(),
                     **config_kwargs):
            self.configure_alpha_model(**config_kwargs)
            before = self.tree(self.alpha)
            with self.subTest(label=label), \
                    mock.patch.dict(os.environ, ambient_env or {}, clear=True), \
                    mock.patch.object(rl.httpx, 'Client',
                                      side_effect=AssertionError('no network')) as client:
                result = b.run_replay_experiment(
                    'alpha', self.fixture(), self.variants())
                client.assert_not_called()
            for item in result['variants']:
                self.assertEqual(item['status'], 'error')
                self.assertEqual(item['code'], expected_code)
                self.assertLessEqual(len(item['error']), rl.MAX_ERROR_CHARS)
            encoded = json.dumps(result, ensure_ascii=True)
            audit_raw = (b.BASE / 'audit.jsonl').read_text()
            for marker in forbidden:
                self.assertNotIn(marker, encoded)
                self.assertNotIn(marker, audit_raw)
            self.assertEqual(self.tree(self.alpha), before)
            self.hermes_mock.assert_not_called()

        run_case(
            'missing-credentials', 'provider_auth_unavailable',
            provider='openai', base_url='https://api.example.test/v1', env={},
            forbidden=(),
        )
        run_case(
            'ambient-env-only', 'provider_auth_unavailable',
            provider='openai', base_url='https://api.example.test/v1', env={},
            ambient_env={
                'OPENAI_API_KEY': ambient,
                'OPENAI_BASE_URL': 'https://ambient.example.test/v1',
            },
            forbidden=(ambient,),
        )
        run_case(
            'missing-base-url', 'route_unavailable',
            provider='openai', base_url='', env={'OPENAI_API_KEY': secret},
            forbidden=(secret,),
        )
        run_case(
            'unsafe-env-base-url', 'route_unavailable',
            provider='openai', base_url='',
            env={
                'OPENAI_API_KEY': secret,
                'OPENAI_BASE_URL': 'http://127.0.0.1:9999/' + planted,
            },
            forbidden=(secret, planted),
        )
        run_case(
            'unsupported-provider', 'provider_protocol_unsupported',
            provider='anthropic', base_url='https://api.example.test/v1',
            env={'ANTHROPIC_API_KEY': secret},
            forbidden=(secret,),
        )
        outside = self.root / 'outside-env-secret'
        outside.write_text('OPENAI_API_KEY=' + secret + '\n')
        (self.alpha / '.env').unlink(missing_ok=True)
        (self.alpha / '.env').symlink_to(outside)
        run_case(
            'symlink-env', 'provider_auth_unavailable',
            provider='openai', base_url='https://api.example.test/v1', env=None,
            forbidden=(secret,),
        )

    def test_default_runner_rejects_hardlinked_oversized_and_nonregular_profile_env(self):
        secret = 'sk-synthetic-linked-key-0123456789'
        self.configure_alpha_model(env={'OPENAI_API_KEY': secret})

        def assert_rejected(label):
            before = self.tree(self.alpha)
            with self.subTest(label=label), \
                    mock.patch.object(rl.httpx, 'Client',
                                      side_effect=AssertionError('no network')) as client:
                result = b.run_replay_experiment(
                    'alpha', self.fixture(), self.variants())
                client.assert_not_called()
            for item in result['variants']:
                self.assertEqual(item['status'], 'error')
                self.assertEqual(item['code'], 'provider_auth_unavailable')
            encoded = json.dumps(result, ensure_ascii=True)
            audit_raw = (b.BASE / 'audit.jsonl').read_text()
            self.assertNotIn(secret, encoded)
            self.assertNotIn(secret, audit_raw)
            self.assertEqual(self.tree(self.alpha), before)
            self.hermes_mock.assert_not_called()

        env_path = self.alpha / '.env'
        env_path.unlink()
        outside = self.root / 'outside-linked-env'
        outside.write_text('OPENAI_API_KEY=' + secret + '\n')
        os.link(outside, env_path)
        assert_rejected('hardlink-env')
        self.assertEqual(outside.read_text(),
                         'OPENAI_API_KEY=' + secret + '\n')
        env_path.unlink()

        with open(env_path, 'wb') as handle:
            handle.write(('OPENAI_API_KEY=' + secret + '\n').encode())
            handle.truncate(rl.MAX_PROFILE_ENV_BYTES + 1)
        assert_rejected('oversized-env')
        env_path.unlink()

        env_path.mkdir()
        assert_rejected('directory-env')
        env_path.rmdir()

    def test_runner_timeout_bounded_no_retry_and_sigalarm_cleaned(self):
        calls = []

        def sleeper(bot, variant, fixture, skills, timeout):
            calls.append((variant['name'], timeout))
            time.sleep(5)
            return {'status': 'completed', 'output': 'too late'}

        started = time.monotonic()
        with mock.patch.object(rl, '_run_isolated_variant', side_effect=sleeper):
            result = b.run_replay_experiment(
                'alpha', self.fixture(), self.variants(), timeout_seconds=1)
        elapsed = time.monotonic() - started
        self.assertEqual(calls, [('baseline', 1), ('candidate', 1)])
        self.assertLess(elapsed, 4.0)
        for item in result['variants']:
            self.assertEqual(item['status'], 'error')
            self.assertEqual(item['code'], 'timeout')
            self.assertEqual(item['error'], 'Replay variant timed out after 1 seconds')
            self.assertEqual(item['receipt']['runner_calls'], 1)
            self.assertEqual(item['quality']['score_status'], 'unavailable')
            self.assertIsNone(item['quality']['score'])
        self.assertEqual(result['side_effects_denied_total'], 0)
        audit = (b.BASE / 'audit.jsonl').read_text()
        self.assertIn('"outcome": "error"', audit)
        self.assertNotIn('too late', audit)

        # A runner-reported timeout keeps the fixed timeout error even if the
        # raw result supplies another error string.
        raw_timeout = lambda bot, variant, fixture, skills, timeout: {
            'timed_out': True, 'status': 'completed', 'output': 'late widget',
            'error': 'token=synthetic-timeout-raw-secret',
        }
        timeout_result, _ = self.run_with_runner(raw_timeout, timeout_seconds=7)
        for item in timeout_result['variants']:
            self.assertEqual((item['status'], item['code']), ('error', 'timeout'))
            self.assertEqual(item['error'], 'Replay variant timed out after 7 seconds')
        self.assertNotIn('synthetic-timeout-raw-secret',
                         json.dumps(timeout_result, ensure_ascii=True))

    def test_runner_failure_and_error_output_redacted_bounded(self):
        variants = [
            {'name': 'v1', 'prompt': 'prompt one'},
            {'name': 'v2', 'prompt': 'prompt two'},
            {'name': 'v3', 'prompt': 'prompt three'},
        ]
        calls = []

        def runner(bot, variant, fixture, skills, timeout):
            calls.append(variant['name'])
            if variant['name'] == 'v1':
                raise RuntimeError(
                    'Bearer synthetic-runner-secret api_key=synthetic-key-secret ' + 'z' * 800)
            if variant['name'] == 'v2':
                return {
                    'status': 'failed',
                    'code': 'bad code token=synthetic-code-secret',
                    'error': 'api_key=synthetic-error-secret ' + 'y' * 800,
                }
            return 'not-a-dictionary'

        result, mocked = self.run_with_runner(runner, variants=variants)
        self.assertEqual(calls, ['v1', 'v2', 'v3'])
        self.assertEqual(mocked.call_count, 3)
        v1, v2, v3 = result['variants']
        self.assertEqual((v1['status'], v1['code']), ('error', 'runner_error'))
        self.assertLessEqual(len(v1['error']), rl.MAX_ERROR_CHARS)
        self.assertIn('[REDACTED]', v1['error'])
        self.assertEqual((v2['status'], v2['code']), ('failed', 'runner_failed'))
        self.assertLessEqual(len(v2['error']), rl.MAX_ERROR_CHARS)
        self.assertIn('[REDACTED]', v2['error'])
        self.assertEqual((v3['status'], v3['code']), ('error', 'invalid_runner_result'))
        self.assertLessEqual(len(v3['error']), rl.MAX_ERROR_CHARS)
        encoded = json.dumps(result, ensure_ascii=True)
        for secret in (
            'synthetic-runner-secret', 'synthetic-key-secret',
            'synthetic-code-secret', 'synthetic-error-secret',
            'z' * 400, 'y' * 400,
        ):
            self.assertNotIn(secret, encoded)
        self.assertEqual(result['comparison']['side_effects_denied_total'], 0)
        audit = (b.BASE / 'audit.jsonl').read_text()
        for secret in ('synthetic-runner-secret', 'synthetic-key-secret',
                       'synthetic-error-secret'):
            self.assertNotIn(secret, audit)

    # ------------------------------------------------------------------
    # 6. Error, redaction and DoS edges
    # ------------------------------------------------------------------

    def test_runner_huge_output_and_malformed_metrics_are_bounded(self):
        fixture = self.fixture(
            fixture_id='huge-fixture',
            rubric=[{'id': 'needle', 'description': 'Mentions needle after limit',
                     'required_terms': ['needle'], 'weight': 1}],
        )
        huge_output = (
            'Bearer synthetic-huge-output-secret ' + 'x' * 25000
            + ' needle HUGE_OUTPUT_TAIL_MARKER')
        raw = {
            'v1': {
                'status': 'completed', 'output': huge_output,
                'latency_ms': float('nan'),
                'usage': {'input_tokens': True, 'output_tokens': '5',
                          'total_tokens': '9', 'cache_read_tokens': -1,
                          'cache_write_tokens': 1.5},
            },
            'v2': {
                'status': 'completed', 'output': huge_output,
                'latency_ms': float('inf'),
                'usage': {'input_tokens': 2, 'output_tokens': None,
                          'total_tokens': True, 'cache_read_tokens': True},
            },
            'v3': {
                'status': 'completed', 'output': huge_output,
                'latency_ms': -1,
                'usage': {'input_tokens': 2, 'output_tokens': 3,
                          'total_tokens': rl.MAX_COUNTER + 1,
                          'cache_write_tokens': 0},
            },
            'v4': {
                'status': 'completed', 'output': huge_output,
                'latency_ms': '100',
                'usage': 'not-a-dict',
                'input_tokens': 4, 'output_tokens': 6,
                'cache_read_tokens': 2,
            },
        }
        variants = [
            {'name': name, 'prompt': 'prompt ' + name} for name in ('v1', 'v2', 'v3', 'v4')
        ]

        def runner(bot, variant, fixture, skills, timeout):
            return raw[variant['name']]

        result, _ = self.run_with_runner(runner, fixture=fixture, variants=variants)
        for item in result['variants']:
            self.assertEqual(item['status'], 'completed')
            self.assertEqual(len(item['output_preview']), rl.MAX_OUTPUT_PREVIEW)
            self.assertNotIn('synthetic-huge-output-secret', item['output_preview'])
            self.assertIn('[REDACTED]', item['output_preview'])
            self.assertNotIn('HUGE_OUTPUT_TAIL_MARKER', item['output_preview'])
            self.assertEqual(item['output_digest'],
                             hashlib.sha256(huge_output.encode()).hexdigest())
            self.assertEqual(item['latency_ms']['status'], 'unavailable')
            self.assertIsNone(item['latency_ms']['value'])
            self.assertEqual(item['quality']['score_status'], 'measured')
            self.assertEqual(item['quality']['score'], 0.0)
            self.assertEqual(item['quality']['criteria'][0]['passed'], False)
            self.assertEqual(item['quality']['criteria'][0]['matched_terms'], [])
        v1, v2, v3, v4 = result['variants']
        for field in ('input_tokens', 'output_tokens', 'total_tokens',
                      'cache_read_tokens', 'cache_write_tokens'):
            self.assertEqual(v1['usage'][field]['status'], 'unavailable')
        self.assertEqual(v1['usage']['billed_cost_usd']['status'], 'unavailable')
        self.assertEqual(v2['usage']['input_tokens']['value'], 2)
        self.assertEqual(v2['usage']['output_tokens']['status'], 'unavailable')
        self.assertEqual(v2['usage']['total_tokens']['status'], 'unavailable')
        self.assertEqual(v2['usage']['cache_read_tokens']['status'], 'unavailable')
        self.assertEqual(v3['usage']['input_tokens']['value'], 2)
        self.assertEqual(v3['usage']['output_tokens']['value'], 3)
        self.assertEqual(v3['usage']['total_tokens']['value'], 5)
        self.assertEqual(v3['usage']['total_tokens']['status'], 'measured')
        self.assertEqual(v4['usage']['input_tokens']['value'], 4)
        self.assertEqual(v4['usage']['output_tokens']['value'], 6)
        self.assertEqual(v4['usage']['total_tokens']['value'], 10)
        self.assertEqual(v4['usage']['total_tokens']['status'], 'measured')
        self.assertEqual(v4['usage']['cache_read_tokens']['value'], 2)
        encoded = json.dumps(result, ensure_ascii=True)
        self.assertNotIn('synthetic-huge-output-secret', encoded)
        self.assertNotIn('HUGE_OUTPUT_TAIL_MARKER', encoded)

        # Both components at the counter bound overflow the supported total.
        overflow = self.run_with_runner(
            lambda bot, variant, fixture, skills, timeout: {
                'status': 'completed', 'output': 'ok',
                'usage': {'input_tokens': rl.MAX_COUNTER,
                          'output_tokens': rl.MAX_COUNTER}},
            variants=[
                {'name': 'baseline', 'prompt': 'baseline'},
                {'name': 'candidate', 'prompt': 'candidate'},
            ])[0]['variants'][0]['usage']['total_tokens']
        self.assertEqual(overflow['status'], 'unavailable')
        self.assertIsNone(overflow['value'])
        self.assertIn('supported bound', overflow['reason'])

    def test_rubric_term_matching_is_bounded_for_huge_outputs(self):
        terms = ['term' + str(i) + '_' + 'a' * 80 for i in range(20)]
        fixture = self.fixture(
            fixture_id='redos-fixture',
            rubric=[{'id': 'many', 'description': 'Twenty terms',
                     'required_terms': terms, 'weight': 1}],
        )
        early_output = ' '.join(term.upper() for term in terms)
        late_output = 'x' * 60000 + ' ' + ' '.join(terms)
        raw = {
            'baseline': {'status': 'completed', 'output': early_output},
            'candidate': {'status': 'completed', 'output': late_output},
        }

        def runner(bot, variant, fixture, skills, timeout):
            return raw[variant['name']]

        started = time.monotonic()
        result, _ = self.run_with_runner(runner, fixture=fixture)
        self.assertLess(time.monotonic() - started, 5.0)
        baseline, candidate = result['variants']
        self.assertEqual(baseline['quality']['score'], 1.0)
        self.assertEqual(baseline['quality']['criteria'][0]['status'], 'measured')
        self.assertEqual(baseline['quality']['criteria'][0]['matched_terms'], terms)
        self.assertEqual(candidate['quality']['score'], 0.0)
        self.assertEqual(candidate['quality']['criteria'][0]['status'], 'measured')
        self.assertEqual(candidate['quality']['criteria'][0]['matched_terms'], [])
        self.assertLessEqual(len(baseline['output_preview']), rl.MAX_OUTPUT_PREVIEW)
        self.assertLessEqual(len(candidate['output_preview']), rl.MAX_OUTPUT_PREVIEW)

    def test_audit_failure_fails_closed_without_retries_and_repeated_runs_stable(self):
        self.policy(allowed_bots=['alpha'], allowed_tiers=['operate'], allowed_models=['old/*'])
        calls = []

        def runner(bot, variant, fixture, skills, timeout):
            calls.append(variant['name'])
            return {'status': 'completed', 'output': 'widget safe'}

        with mock.patch.object(rl, '_run_isolated_variant', side_effect=runner), \
                mock.patch.object(w, 'record_audit',
                                  side_effect=b.BridgeError('audit storage unavailable')):
            with self.assertRaisesRegex(b.BridgeError, 'audit storage unavailable'):
                b.run_replay_experiment('alpha', self.fixture(), self.variants())
        self.assertEqual(calls, ['baseline', 'candidate'])

        # Repeated identical runs stay deterministic and never mutate profiles.
        before_alpha = self.tree(self.alpha)
        before_beta = self.tree(self.beta)
        first, _ = self.run_with_runner(runner)
        second, _ = self.run_with_runner(runner)
        self.assertEqual(first['fixture']['digest'], second['fixture']['digest'])
        self.assertEqual(first['comparison']['rubric_digest'],
                         second['comparison']['rubric_digest'])
        self.assertEqual(
            [item['variant_digest'] for item in first['variants']],
            [item['variant_digest'] for item in second['variants']])
        self.assertEqual(first['comparison']['metrics'], second['comparison']['metrics'])
        self.assertEqual(first['isolation'], second['isolation'])
        self.assertEqual(self.tree(self.alpha), before_alpha)
        self.assertEqual(self.tree(self.beta), before_beta)
        audit_lines = [json.loads(line) for line in
                       (b.BASE / 'audit.jsonl').read_text().splitlines() if line]
        self.assertEqual([line['action'] for line in audit_lines[-2:]],
                         ['run_replay_experiment', 'run_replay_experiment'])
        self.assertTrue(all(line['outcome'] == 'completed'
                            for line in audit_lines[-2:]))

    # ------------------------------------------------------------------
    # 6b. Security review regressions
    # ------------------------------------------------------------------

    def test_route_base_url_rejects_ssrf_in_variant_and_bot_default(self):
        bad_urls = [
            'http://localhost/v1',
            'http://127.0.0.1:8080/v1',
            'http://[::1]/v1',
            'http://169.254.169.254/latest',
            'http://metadata.google.internal/x',
            'http://10.0.0.5/v1',
            'http://0x7f000001/v1',
            'http://service.internal/v1',
            'https://example.test:99999/v1',
            'http://localhost\u3002/v1',
        ]
        for url in bad_urls:
            variants = [
                {'name': 'baseline', 'prompt': 'prompt one'},
                {'name': 'candidate', 'prompt': 'prompt two', 'route': {
                    'provider': 'old', 'model': 'm0',
                    'base_url': url.replace('/v1', '/PLANTED_URL_SECRET')}},
            ]
            with self.subTest(url=url), \
                    mock.patch.object(rl, '_run_isolated_variant',
                                      side_effect=AssertionError('runner called')) as runner:
                with self.assertRaises(b.BridgeError) as cm:
                    b.run_replay_experiment('alpha', self.fixture(), variants)
                self.assertNotIn('PLANTED_URL_SECRET', str(cm.exception))
                runner.assert_not_called()

        (self.alpha / 'config.yaml').write_text(json.dumps({
            'model': {'provider': 'old', 'default': 'm0',
                      'base_url': 'http://127.0.0.1:8642/PLANTED_DEFAULT_SECRET'},
        }))
        with mock.patch.object(rl, '_run_isolated_variant',
                               side_effect=AssertionError('runner called')) as runner:
            with self.assertRaisesRegex(b.BridgeError, 'host is not allowed') as cm:
                b.run_replay_experiment('alpha', self.fixture(), self.variants())
            self.assertNotIn('PLANTED_DEFAULT_SECRET', str(cm.exception))
            runner.assert_not_called()

    def test_forbidden_key_names_unicode_case_and_separators_rejected(self):
        aliases = ['TOKEN', 'Secret', 'ｓｅｃｒｅｔ', 'pass\u200bword',
                   'api key', 'API-KEY', 'result_file', 'tool-args']
        for alias in aliases:
            marker = 'SYNTHETIC_ALIAS_VALUE'
            fixture = self.fixture()
            fixture['rubric'][0][alias] = marker
            with self.subTest(alias=alias), \
                    mock.patch.object(rl, '_run_isolated_variant',
                                      side_effect=AssertionError('runner called')) as runner:
                with self.assertRaises(b.BridgeError) as cm:
                    b.run_replay_experiment('alpha', fixture, self.variants())
                self.assertIn('forbidden', str(cm.exception).lower())
                self.assertNotIn(marker, str(cm.exception))
                runner.assert_not_called()

    def test_unicode_obfuscated_secret_keys_redacted_in_input_and_output(self):
        secret = 'synthetic-unicode-secret'
        fixture = self.fixture(
            input=(
                'ｐａｓｓｗｏｒｄ=' + secret + ' pass\u200bword=' + secret
                + ' explain widget safely'),
            description='TOKEN=' + secret,
            rubric=[{'id': 'widget', 'description': 'Mentions widget',
                     'terms': ['widget'], 'weight': 1}],
        )

        def runner(bot, variant, fixture, skills, timeout):
            return {'status': 'completed',
                    'output': 'ｔｏｋｅｎ=' + secret + ' widget safe'}

        result, mocked = self.run_with_runner(runner, fixture=fixture)
        self.assertEqual(mocked.call_count, 2)
        for call in mocked.call_args_list:
            self.assertNotIn(secret, json.dumps(call.args[2], ensure_ascii=True))
            self.assertIn('[REDACTED]', call.args[2]['input'])
        encoded = json.dumps(result, ensure_ascii=True)
        self.assertNotIn(secret, encoded)
        self.assertNotIn(secret, result['fixture']['description'])
        self.assertIn('[REDACTED]', result['variants'][0]['output_preview'])

    def test_side_effect_malformed_action_shapes_fail_closed_and_sanitized(self):
        raw = {
            'baseline': {
                'status': 'completed', 'output': 'widget safe',
                'attempted_actions': (
                    'send_message', 'write_file',
                    'send_message\x00token=\ud800synthetic-action-secret\n',
                ),
                'side_effects': 42,
                'actions': {'ACTION': 'POST'},
            },
            'candidate': {
                'status': 'completed', 'output': 'widget safe',
                'attempted_actions': {'action': {'name': 'send_message'}},
                'side_effects': [{'TOOL': 'email'}],
            },
        }

        def runner(bot, variant, fixture, skills, timeout):
            return raw[variant['name']]

        result, _ = self.run_with_runner(runner)
        baseline, candidate = result['variants']
        self.assertEqual(len(baseline['side_effects_denied']), 5)
        codes = [item['code'] for item in baseline['side_effects_denied']]
        self.assertGreaterEqual(codes.count('send_denied'), 3)
        self.assertEqual(len(candidate['side_effects_denied']), 2)
        self.assertTrue(all(item['code'] == 'send_denied'
                            for item in candidate['side_effects_denied']))
        for item in result['side_effects_denied']:
            self.assertEqual(set(item), {'action', 'code', 'reason'})
            self.assertLessEqual(len(item['action']), rl.MAX_ACTION_CHARS)
            self.assertNotIn('\x00', item['action'])
            self.assertNotIn('\n', item['action'])
        json.dumps(result, ensure_ascii=False).encode('utf-8')
        encoded = json.dumps(result, ensure_ascii=True)
        self.assertNotIn('synthetic-action-secret', encoded)
        self.assertEqual(result['side_effects_denied_total'], 7)

    def test_malformed_runner_types_huge_numbers_and_surrogates_bounded(self):
        huge_int = 10 ** 400
        error_with_surrogate = (
            '\ud800secret\x00\n token=synthetic-err-secret ' + 'e' * 10000)
        raw = {
            'v1': {
                'status': 'x' * 100000,
                'latency_ms': huge_int,
                'output': 'widget safe',
            },
            'v2': {
                'status': 'completed',
                'latency_ms': huge_int,
                'input_tokens': huge_int,
                'output': 'widget safe \ud800 token=synthetic-output-secret',
            },
            'v3': {
                'status': 'failed',
                'code': 'CODE' * 50000,
                'error': error_with_surrogate,
            },
        }
        variants = [
            {'name': name, 'prompt': 'prompt ' + name} for name in ('v1', 'v2', 'v3')
        ]

        def runner(bot, variant, fixture, skills, timeout):
            return raw[variant['name']]

        result, _ = self.run_with_runner(runner, variants=variants)
        v1, v2, v3 = result['variants']
        self.assertEqual((v1['status'], v1['code']), ('error', 'invalid_status'))
        self.assertEqual(v1['latency_ms']['status'], 'unavailable')
        self.assertEqual(v2['status'], 'completed')
        self.assertEqual(v2['latency_ms']['status'], 'unavailable')
        self.assertEqual(v2['usage']['input_tokens']['status'], 'unavailable')
        self.assertIn('[REDACTED]', v2['output_preview'])
        self.assertNotIn('synthetic-output-secret', v2['output_preview'])
        self.assertEqual(v3['status'], 'failed')
        self.assertLessEqual(len(v3['code']), 64)
        self.assertRegex(v3['code'], rl.SAFE_CODE_RE)
        self.assertLessEqual(len(v3['error']), rl.MAX_ERROR_CHARS)
        self.assertIn('[REDACTED]', v3['error'])
        self.assertNotIn('\x00', v3['error'])
        self.assertNotIn('\n', v3['error'])
        json.dumps(result, ensure_ascii=False).encode('utf-8')
        encoded = json.dumps(result, ensure_ascii=True)
        self.assertNotIn('synthetic-err-secret', encoded)
        self.assertNotIn('synthetic-output-secret', encoded)
        self.assertNotIn('e' * 400, encoded)

    def test_timeout_preserves_prior_sigalarm_and_cleans_temp_on_timeout(self):
        previous_handler = signal.getsignal(signal.SIGALRM)
        sentinel = lambda signum, frame: None
        signal.signal(signal.SIGALRM, sentinel)
        signal.setitimer(signal.ITIMER_REAL, 1000.0)
        try:
            def runner(bot, variant, fixture, skills, timeout):
                return {'status': 'completed', 'output': 'widget safe'}

            result, _ = self.run_with_runner(runner)
            self.assertEqual(result['variants'][0]['status'], 'completed')
            self.assertIs(signal.getsignal(signal.SIGALRM), sentinel)
            remaining, _ = signal.getitimer(signal.ITIMER_REAL)
            self.assertGreater(remaining, 900.0)

            captured = []

            def slow_prepare(profile_dir, variant, sanitized_fixture, skills_content):
                captured.append(Path(profile_dir))
                time.sleep(5)

            sanitized, _, _, _ = rl._sanitize_fixture(self.fixture())
            variant = {'name': 'baseline', 'prompt': 'p',
                       'route': {'provider': 'old', 'model': 'm0', 'base_url': ''}}
            with mock.patch.object(rl, '_prepare_sandbox', side_effect=slow_prepare):
                with self.assertRaises(TimeoutError):
                    rl._call_isolated_variant(
                        'alpha', variant, sanitized, {}, 0.05)
            self.assertEqual(len(captured), 1)
            self.assertFalse(captured[0].exists())
            self.assertIs(signal.getsignal(signal.SIGALRM), sentinel)
            remaining, _ = signal.getitimer(signal.ITIMER_REAL)
            self.assertGreater(remaining, 900.0)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous_handler)

    def test_oversized_sparse_skill_file_rejected_without_runner_call(self):
        skill_dir = self.alpha / 'skills' / 'sparse'
        skill_dir.mkdir(parents=True)
        with open(skill_dir / 'SKILL.md', 'wb') as handle:
            handle.truncate(rl.MAX_SKILL_CONTENT * 4 + 1)
        variants = [
            {'name': 'baseline', 'prompt': 'baseline'},
            {'name': 'candidate', 'prompt': 'candidate', 'skills': ['sparse']},
        ]
        with mock.patch.object(rl, '_run_isolated_variant',
                               side_effect=AssertionError('runner called')) as runner:
            with self.assertRaisesRegex(b.BridgeError, 'Skill content is too large'):
                b.run_replay_experiment('alpha', self.fixture(), variants)
            runner.assert_not_called()

    # ------------------------------------------------------------------
    # 7. MCP catalog and schema
    # ------------------------------------------------------------------

    def test_mcp_catalog_registers_run_replay_experiment_and_schema(self):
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
        self.assertTrue(callable(getattr(b, 'run_replay_experiment')))
        schema = tools['run_replay_experiment'].input_schema
        props = schema['properties']
        self.assertEqual(props['bot']['type'], 'string')
        self.assertEqual(props['fixture']['type'], 'object')
        self.assertEqual(props['variants']['type'], 'array')
        self.assertEqual(props['timeout_seconds']['type'], 'integer')
        self.assertEqual(props['timeout_seconds']['default'], 30)
        self.assertEqual(schema['required'], ['bot', 'fixture', 'variants'])
        # Registered tool remains operate-tier governed through the MCP wrapper.
        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        with self.assertRaisesRegex(b.BridgeError, 'operate'):
            b.run_replay_experiment('alpha', self.fixture(), self.variants())


if __name__ == '__main__':
    unittest.main()
