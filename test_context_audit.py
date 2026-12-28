"""HBH-06 acceptance tests for the review-only context and skill audit.

All fixtures are disposable temporary profiles. No live fleet, profiles,
gateways, or databases are touched, and every secret below is synthetic.
"""
import asyncio
import hashlib
import json
import math
import os
import re
import shutil
import stat
import unittest
from pathlib import Path
from unittest import mock

import bridge as b
import context_audit
import test_wave1


class ContextAuditTests(unittest.TestCase):
    setUp = test_wave1.Wave1Tests.setUp
    profile = test_wave1.Wave1Tests.profile
    load = test_wave1.Wave1Tests.load
    native = test_wave1.Wave1Tests.native
    yaml_native = test_wave1.Wave1Tests.yaml_native
    policy = test_wave1.Wave1Tests.policy

    # ------------------------------------------------------------------ helpers

    def write(self, relative, content):
        path = self.home / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        return path

    def set_config(self, data):
        (self.home / 'config.yaml').write_text(json.dumps(data))
        return data

    def config(self, **sections):
        data = self.load(self.home / 'config.yaml')
        data.update(sections)
        return self.set_config(data)

    def skill(self, name, frontmatter='', body='', extras=None):
        text = ''
        if frontmatter is not None:
            text = '---\n' + frontmatter.strip('\n') + '\n---\n'
        text += body
        path = self.home / 'skills' / name / 'SKILL.md'
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        for filename, content in (extras or {}).items():
            (path.parent / filename).write_text(content)
        return path

    def audit(self, task='', **kwargs):
        return b.audit_bot_context('alpha', task, **kwargs)

    def blob(self, result):
        return json.dumps(result, sort_keys=True, default=str)

    def snapshot(self):
        rows = {}
        for path in sorted(self.home.rglob('*')):
            info = path.lstat()
            relative = str(path.relative_to(self.home))
            if stat.S_ISLNK(info.st_mode):
                rows[relative] = ('link', os.readlink(path))
            elif stat.S_ISREG(info.st_mode):
                rows[relative] = (stat.S_IMODE(info.st_mode), path.read_bytes())
            else:
                rows[relative] = ('other', stat.S_IFMT(info.st_mode))
        return rows

    def reset_context(self):
        for name in ('SOUL.md', 'AGENTS.md'):
            path = self.home / name
            if path.is_symlink() or path.exists():
                path.unlink()
        for name in ('hooks', 'plans', 'skills'):
            path = self.home / name
            if path.is_symlink():
                path.unlink()
            elif path.exists():
                shutil.rmtree(path)

    def clear_policy(self):
        path = b.BASE / 'policy.json'
        if path.exists():
            path.unlink()

    def row(self, result, source_id):
        return next(row for row in result['context_sources'] if row['id'] == source_id)

    def skill_row(self, result, name):
        return next(row for row in result['skills'] if row['skill'] == name)

    # ------------------------------------------- 1. context source reporting

    def test_context_sources_are_measured_and_never_leak_content(self):
        soul = ('You are calm and precise.\n'
                'API_KEY=sk-fixture-SOULSECRET-0123456789\n'
                'Unicode h\u00e9llo \u2713 line.\n')
        agents = 'AGENTSECRET-0123456789 guidance for reviewers.\n'
        hooks = 'HOOKSECRET-0123456789 hook note.\n'
        plans = 'PLANSECRET-0123456789 plan note.\n'
        self.write('SOUL.md', soul)
        self.write('AGENTS.md', agents)
        self.write('hooks/notes.md', hooks)
        self.write('plans/plan.md', plans)
        self.write('hooks/auth.json', '{"token": "AUTHSECRET-0123456789"}')
        self.write('hooks/.env', 'PLATFORMSECRET=ENVSECRET-0123456789\n')
        self.write('skills/helper/SKILL.md', '---\nname: Helper\ndescription: helper\n---\n')
        self.write('skills/helper/helper.py', 'HELPERSECRET-0123456789')

        result = self.audit(task='Investigate AGENTSECRET token')

        soul_row = self.row(result, 'SOUL.md')
        self.assertEqual(soul_row['name'], 'SOUL.md')
        self.assertEqual(soul_row['kind'], 'identity')
        self.assertTrue(soul_row['present'])
        self.assertTrue(soul_row['loaded'])
        self.assertEqual(soul_row['selection_reasons'], ['identity_prompt_loaded'])
        self.assertEqual(soul_row['size_bytes'], len(soul.encode('utf-8')))
        self.assertEqual(soul_row['estimated_tokens'], math.ceil(len(soul) / 4))
        self.assertEqual(soul_row['digest'], hashlib.sha256(soul.encode('utf-8')).hexdigest())
        self.assertEqual(soul_row['provenance'], {
            'size_bytes': 'measured',
            'estimated_tokens': 'estimated',
            'token_estimate_method': 'chars/4',
        })

        agents_row = self.row(result, 'AGENTS.md')
        self.assertEqual(agents_row['kind'], 'context')
        self.assertTrue(agents_row['loaded'])
        self.assertEqual(agents_row['selection_reasons'], ['context_file_loaded'])
        self.assertEqual(agents_row['size_bytes'], len(agents.encode('utf-8')))
        self.assertEqual(agents_row['digest'], hashlib.sha256(agents.encode('utf-8')).hexdigest())

        aux = {row['id']: row for row in result['context_sources'] if row['kind'] == 'auxiliary'}
        self.assertEqual(set(aux), {'hooks/notes.md', 'plans/plan.md'})
        for source_id, group, content in (
            ('hooks/notes.md', 'hooks', hooks), ('plans/plan.md', 'plans', plans)
        ):
            row = aux[source_id]
            self.assertEqual(row['name'], source_id.split('/', 1)[1])
            self.assertEqual(row['group'], group)
            self.assertFalse(row['loaded'])
            self.assertTrue(row['present'])
            self.assertEqual(row['selection_reasons'], ['auxiliary_context_file'])
            self.assertEqual(row['size_bytes'], len(content.encode('utf-8')))
            self.assertEqual(row['estimated_tokens'], math.ceil(len(content) / 4))
            self.assertEqual(row['digest'], hashlib.sha256(content.encode('utf-8')).hexdigest())

        sources = {row['name']: row for row in result['sources']}
        for name in ('SOUL.md', 'AGENTS.md', 'config.yaml', 'skills', 'hooks', 'plans'):
            self.assertIn(name, sources)
        self.assertTrue(sources['hooks']['present'])
        self.assertTrue(sources['plans']['present'])
        self.assertTrue(sources['skills']['present'])

        blob = self.blob(result)
        for secret in ('SOULSECRET', 'AGENTSECRET', 'HOOKSECRET', 'PLANSECRET',
                       'AUTHSECRET', 'ENVSECRET', 'HELPERSECRET',
                       'API_KEY=', 'You are calm'):
            self.assertNotIn(secret, blob)

    def test_missing_context_sources_are_reported_absent(self):
        (self.home / 'SOUL.md').unlink()
        for name in ('AGENTS.md',):
            path = self.home / name
            if path.exists():
                path.unlink()
        result = self.audit()
        for source_id in ('SOUL.md', 'AGENTS.md'):
            row = self.row(result, source_id)
            self.assertFalse(row['present'])
            self.assertFalse(row['loaded'])
            self.assertEqual(row['selection_reasons'], [])
            self.assertEqual(row['size_bytes'], 0)
            self.assertEqual(row['estimated_tokens'], 0)
            self.assertIsNone(row['digest'])
        sources = {row['name']: row for row in result['sources']}
        self.assertFalse(sources['SOUL.md']['present'])
        self.assertFalse(sources['AGENTS.md']['present'])
        self.assertEqual(result['summary']['context_files_loaded'], 0)
        self.assertEqual(result['summary']['context_files_measured_bytes'], 0)

    def test_untrusted_context_paths_fail_closed_without_leaking(self):
        outside = self.root / 'outside'
        outside.mkdir()
        (outside / 'secret.md').write_text('OUTSIDESECRET-0123456789')
        (outside / 'SKILL.md').write_text('---\nname: Outside\ndescription: outside\n---\n')

        def expect_refusal():
            with self.assertRaises(b.BridgeError) as caught:
                self.audit()
            message = str(caught.exception)
            self.assertNotIn('OUTSIDESECRET', message)
            self.assertNotIn('friendly hello', message)

        # SOUL.md symlink.
        self.reset_context()
        self.write('AGENTS.md', 'context')
        (self.home / 'SOUL.md').symlink_to(outside / 'secret.md')
        expect_refusal()

        # AGENTS.md hardlink.
        self.reset_context()
        self.write('SOUL.md', 'Helpful')
        os.link(outside / 'secret.md', self.home / 'AGENTS.md')
        expect_refusal()

        # hooks directory symlink.
        self.reset_context()
        self.write('SOUL.md', 'Helpful')
        (self.home / 'hooks').symlink_to(outside, target_is_directory=True)
        expect_refusal()

        # hooks file symlink.
        self.reset_context()
        self.write('SOUL.md', 'Helpful')
        (self.home / 'hooks').mkdir()
        (self.home / 'hooks' / 'notes.md').symlink_to(outside / 'secret.md')
        expect_refusal()

        # plans file hardlink.
        self.reset_context()
        self.write('SOUL.md', 'Helpful')
        (self.home / 'plans').mkdir()
        os.link(outside / 'secret.md', self.home / 'plans' / 'plan.md')
        expect_refusal()

    def test_oversized_context_skill_and_auxiliary_files_fail_safe(self):
        self.write('SOUL.md', 's' * 17)
        with mock.patch.object(context_audit, 'MAX_CONTEXT_FILE_BYTES', 16):
            with self.assertRaises(b.BridgeError):
                self.audit()

        self.write('SOUL.md', 'Helpful')
        self.write('hooks/notes.md', 'h' * 17)
        with mock.patch.object(context_audit, 'MAX_AUX_FILE_BYTES', 16):
            with self.assertRaises(b.BridgeError):
                self.audit()

        shutil.rmtree(self.home / 'hooks')
        self.skill('flat', 'name: Flat', 'body')
        with mock.patch.object(context_audit, 'MAX_SKILL_FILE_BYTES', 16):
            with self.assertRaises(b.BridgeError):
                self.audit()

        self.assertEqual(context_audit.MAX_CONTEXT_FILE_BYTES, 2 * 1024 * 1024)
        self.assertEqual(context_audit.MAX_AUX_FILE_BYTES, 2 * 1024 * 1024)
        self.assertEqual(context_audit.MAX_SKILL_FILE_BYTES, 2 * 1024 * 1024)

    # --------------------------------------------- 2. skill discovery/selection

    def test_skill_discovery_metadata_and_helper_isolation(self):
        description = 'UniqueDescriptionPhrase for security operations'
        body = ('Always verify the security boundary before release.\n'
                'Greet every reviewer with a friendly hello.\n'
                'short\n')
        self.skill(
            'flat',
            'name: Flat Skill\n'
            f'description: {description}\n'
            'version: 2.1.0\n'
            'keywords: [alpha, beta]\n'
            'tags: [gamma]\n'
            'always_load: false\n'
            'api_key: sk-fixture-LEAKKEY-0123456789\n'
            'token: fixturetoken0123456789',
            body,
            extras={'notes.md': 'HELPERFILESSECRET-0123456789',
                    'helper.py': 'HELPERFILESSECRET-0123456789'},
        )
        self.skill('cat/check', 'name: Checker\ndescription: TwoLevelDescription security', '\n')
        self.skill('heading', None, '# Heading Fallback\nAlways check the tests carefully.\n')
        self.skill('noversion', 'name: No Version\nversion: bad version', '\n')
        # Ignored shapes: uppercase, dot-prefixed, and three levels deep.
        self.skill('Bad', 'name: Bad', '\n')
        self.skill('.hidden', 'name: Hidden', '\n')
        self.skill('a/b/c', 'name: Deep', '\n')

        result = self.audit()
        self.assertEqual([row['skill'] for row in result['skills']],
                         ['cat/check', 'flat', 'heading', 'noversion'])
        flat = self.skill_row(result, 'flat')
        content = (self.home / 'skills' / 'flat' / 'SKILL.md').read_text()
        self.assertEqual(flat['path'], 'skills/flat/SKILL.md')
        self.assertEqual(flat['name'], 'Flat Skill')
        self.assertEqual(flat['version'], '2.1.0')
        self.assertEqual(flat['version_source'], 'frontmatter')
        self.assertEqual(flat['revision'], hashlib.sha256(content.encode('utf-8')).hexdigest())
        self.assertEqual(flat['content_digest'], flat['revision'])
        self.assertEqual(flat['size_bytes'], len(content.encode('utf-8')))
        self.assertEqual(flat['estimated_tokens'], math.ceil(len(content) / 4))
        self.assertTrue(flat['available'])
        self.assertTrue(flat['indexed'])
        self.assertFalse(flat['content_loaded'])
        self.assertTrue(flat['loaded'])
        self.assertFalse(flat['disabled'])
        self.assertEqual(flat['selection_reasons'], ['skills_index_available'])
        self.assertEqual(flat['relevance_score'], 0)
        self.assertEqual(flat['frontmatter_keys'], [
            'always_load', 'description', 'keywords', 'name', 'tags', 'version'])
        self.assertEqual(flat['required_guidance_count'], 1)

        self.assertEqual(self.skill_row(result, 'heading')['name'], 'Heading Fallback')
        self.assertEqual(self.skill_row(result, 'noversion')['version'], 'unknown')
        self.assertEqual(self.skill_row(result, 'noversion')['version_source'], 'unavailable')

        blob = self.blob(result)
        for secret in ('UniqueDescriptionPhrase', 'TwoLevelDescription',
                       'security boundary before release', 'friendly hello',
                       'LEAKKEY', 'HELPERFILESSECRET', 'fixturetoken'):
            self.assertNotIn(secret, blob)
        self.assertNotIn('helper.py', blob)
        self.assertNotIn('a/b/c', blob)

    def test_disabled_skills_match_global_and_platform_config(self):
        self.skill('cat/check', 'name: Checker', '\n')
        self.skill('flat', 'name: Flattened', '\n')
        self.config(skills={'disabled': ['cat/check'],
                            'platform_disabled': ['Flattened']})
        result = self.audit()
        self.assertEqual(len(result['skills']), 2)
        for row in result['skills']:
            self.assertFalse(row['available'])
            self.assertTrue(row['disabled'])
            self.assertFalse(row['indexed'])
            self.assertFalse(row['loaded'])
            self.assertFalse(row['content_loaded'])
            self.assertEqual(row['selection_reasons'], ['disabled_in_profile'])
        self.assertEqual(result['summary']['skills_disabled'], 2)
        self.assertEqual(result['summary']['skills_available'], 0)

    def test_skills_toolset_gate_variants(self):
        self.skill('flat', 'name: Flat', '\n')
        model = {'provider': 'old'}

        def reasons(config):
            self.set_config(config)
            return self.audit()['skills'][0]

        row = reasons({'model': model, 'enabled_toolsets': ['memory']})
        self.assertEqual(row['selection_reasons'], ['skills_toolset_disabled'])
        self.assertFalse(row['indexed'])
        self.assertFalse(row['loaded'])
        self.assertFalse(row['content_loaded'])
        self.assertTrue(row['available'])

        row = reasons({'model': model, 'enabled_toolsets': ['skills']})
        self.assertIn('skills_index_available', row['selection_reasons'])
        self.assertTrue(row['indexed'])

        row = reasons({'model': model, 'enabled_toolsets': []})
        self.assertTrue(row['indexed'])

        row = reasons({'model': model, 'disabled_toolsets': ['skills']})
        self.assertEqual(row['selection_reasons'], ['skills_toolset_disabled'])

        row = reasons({'model': model, 'agent': {'disabled_toolsets': ['skills']}})
        self.assertEqual(row['selection_reasons'], ['skills_toolset_disabled'])

        row = reasons({'model': model,
                       'platform_toolsets': {'api_server': ['memory']}})
        self.assertEqual(row['selection_reasons'], ['skills_toolset_disabled'])

        row = reasons({'model': model,
                       'platform_toolsets': {'api_server': ['skills']}})
        self.assertTrue(row['indexed'])

    def test_toolset_disabled_guidance_is_not_analyzed(self):
        line = 'Always run the tests before commit.'
        self.skill('alpha/one', 'name: One', line + '\n')
        self.skill('beta/two', 'name: Two', line + '\n')
        self.config(enabled_toolsets=['memory'])
        result = self.audit()
        for row in result['skills']:
            self.assertEqual(row['selection_reasons'], ['skills_toolset_disabled'])
        self.assertEqual(result['duplicates'], [])
        self.assertEqual(result['conflicts'], [])
        self.assertEqual(result['trimming_suggestions'], [])

    def test_auto_load_and_always_load_metadata(self):
        self.skill('auto-one', 'name: AutoOne\ndescription: autoload me', '\n')
        self.skill('always-two', 'name: AlwaysTwo\nalways_load: true  # inline note', '\n')
        self.skill('plain', 'name: Plain', '\n')
        self.config(skills={'auto_load': ['auto-one']})
        result = self.audit(task='autoone')
        auto = self.skill_row(result, 'auto-one')
        self.assertTrue(auto['indexed'])
        self.assertTrue(auto['content_loaded'])
        self.assertTrue(auto['loaded'])
        self.assertEqual(auto['selection_reasons'], ['auto_load_configured'])
        self.assertEqual(auto['relevance_score'], 1)
        always = self.skill_row(result, 'always-two')
        self.assertTrue(always['content_loaded'])
        self.assertEqual(always['selection_reasons'], ['always_load_metadata'])
        plain = self.skill_row(result, 'plain')
        self.assertFalse(plain['content_loaded'])
        self.assertEqual(plain['selection_reasons'],
                         ['skills_index_available', 'no_task_match'])
        self.assertEqual(result['summary']['skills_content_loaded'], 2)

    def test_task_keyword_selection_and_task_metadata(self):
        self.skill('cat/check', 'name: Checker\ndescription: security audit checklist',
                   'Always check the boundary.\n')
        task = 'security audit'
        result = self.audit(task=task)
        self.assertEqual(result['task'], {
            'provided': True,
            'chars': len(task),
            'digest': hashlib.sha256(task.encode('utf-8')).hexdigest(),
            'terms_count': 2,
        })
        row = self.skill_row(result, 'cat/check')
        self.assertEqual(row['relevance_score'], 2)
        self.assertEqual(row['selection_reasons'],
                         ['skills_index_available', 'task_keyword_match'])

        result = self.audit(task='gardening secrets taskphrase')
        row = self.skill_row(result, 'cat/check')
        self.assertEqual(row['relevance_score'], 0)
        self.assertIn('no_task_match', row['selection_reasons'])
        self.assertNotIn('gardening', self.blob(result))
        self.assertNotIn('taskphrase', self.blob(result))

        result = self.audit()
        self.assertEqual(result['task']['provided'], False)
        self.assertEqual(result['task']['chars'], 0)
        self.assertEqual(result['task']['digest'], hashlib.sha256(b'').hexdigest())
        self.assertEqual(result['task']['terms_count'], 0)
        self.assertEqual(self.skill_row(result, 'cat/check')['selection_reasons'],
                         ['skills_index_available'])

    def test_index_description_limit_clamps_and_affects_estimate(self):
        name = 'Latitude'
        description = 'd' * 2000
        self.skill('flat', f'name: {name}\ndescription: {description}', '\n')
        for raw, expected in (
            (None, 200), (60, 60), (200, 200), (1024, 1024), (5, 60),
            (5000, 1024), ('120', 120), ('abc', 200), (True, 200),
        ):
            with self.subTest(limit=raw):
                self.config(skills={'index_desc_limit': raw})
                result = self.audit()
                row = result['skills'][0]
                self.assertEqual(row['index_description_limit'], expected)
                expected_chars = len(name) + min(len(description), expected)
                self.assertEqual(row['index_estimated_chars'], expected_chars)
                self.assertEqual(row['index_estimated_bytes'], expected_chars)
                self.assertEqual(row['index_estimated_tokens'], math.ceil(expected_chars / 4))
                self.assertEqual(result['summary']['index_description_limit'], expected)

    def test_max_skills_cap_truncation_and_totals(self):
        for skill in ('a', 'b', 'c'):
            self.skill(skill, f'name: {skill.upper()}', '\n')
        result = self.audit(max_skills=2)
        self.assertEqual([row['skill'] for row in result['skills']], ['a', 'b'])
        self.assertTrue(result['skills_truncated'])
        self.assertTrue(result['truncated'])
        self.assertEqual(result['total_skills'], 3)
        self.assertEqual(result['skills_total'], 3)
        self.assertEqual(result['summary']['skills_total'], 3)
        self.assertEqual(result['summary']['skills_returned'], 2)
        self.assertTrue(result['summary']['skills_truncated'])

        self.assertEqual(len(self.audit(max_skills=1)['skills']), 1)
        full = self.audit(max_skills=200)
        self.assertEqual(len(full['skills']), 3)
        self.assertFalse(full['skills_truncated'])
        self.assertFalse(full['summary']['skills_truncated'])

    def test_missing_skills_dir_and_malformed_frontmatter(self):
        result = self.audit()
        self.assertEqual(result['skills'], [])
        sources = {row['name']: row for row in result['sources']}
        self.assertFalse(sources['skills']['present'])
        self.assertEqual(result['summary']['skills_total'], 0)

        self.skill('broken', None,
                   '---\nname: Broken\n\n# Heading Fallback\n'
                   'Always check the tests carefully.\n')
        result = self.audit()
        row = result['skills'][0]
        self.assertEqual(row['name'], 'Heading Fallback')
        self.assertEqual(row['version'], 'unknown')
        self.assertEqual(row['version_source'], 'unavailable')
        self.assertEqual(row['frontmatter_keys'], [])
        self.assertEqual(row['required_guidance_count'], 1)
        self.assertTrue(row['available'])

        many = 'name: Many\n' + '\n'.join(f'k{index}: value' for index in range(6))
        self.skill('many', many, '\n')
        with mock.patch.object(context_audit, 'MAX_FRONTMATTER_FIELDS', 2):
            result = self.audit()
        self.assertLessEqual(len(self.skill_row(result, 'many')['frontmatter_keys']), 2)

    def test_inline_list_values_are_bounded_and_quoted_commas_preserved(self):
        content = ('---\nname: Many\nkeywords: [' +
                   ','.join(f'k{index}' for index in range(100)) + ']\n---\n')
        with mock.patch.object(context_audit, 'MAX_LIST_ITEMS', 3):
            meta = context_audit._parse_skill_metadata(content)
        self.assertEqual(meta['keywords'], ['k0', 'k1', 'k2'])
        self.assertEqual(
            context_audit._parse_list_field(['[a, "b, c", d]']),
            ['a', 'b, c', 'd'])

    def test_skill_symlink_and_hardlink_paths_fail_closed(self):
        outside = self.root / 'outside-skills'
        outside.mkdir()
        (outside / 'SKILL.md').write_text('---\nname: Outside\n---\n')
        (outside / 'standalone.md').write_text('OUTSIDESKILLSECRET-0123456789')

        # Symlinked skill directory.
        (self.home / 'skills').mkdir()
        (self.home / 'skills' / 'alias').symlink_to(outside, target_is_directory=True)
        with self.assertRaises(b.BridgeError) as caught:
            self.audit()
        self.assertNotIn('OUTSIDESKILLSECRET', str(caught.exception))

        # Symlinked SKILL.md file.
        shutil.rmtree(self.home / 'skills')
        self.skill('flat', 'name: Flat', '\n')
        (self.home / 'skills' / 'flat' / 'SKILL.md').unlink()
        (self.home / 'skills' / 'flat' / 'SKILL.md').symlink_to(outside / 'standalone.md')
        with self.assertRaises(b.BridgeError):
            self.audit()

        # Hardlinked SKILL.md file.
        shutil.rmtree(self.home / 'skills')
        self.skill('flat', 'name: Flat', '\n')
        (self.home / 'skills' / 'flat' / 'SKILL.md').unlink()
        os.link(outside / 'standalone.md', self.home / 'skills' / 'flat' / 'SKILL.md')
        with self.assertRaises(b.BridgeError):
            self.audit()

    # -------------------------------- 3. duplicates, conflicts, trimming bounds

    def test_duplicate_required_and_optional_guidance_is_review_only(self):
        required = 'Always verify the security boundary before release.'
        optional = 'Greet every reviewer with a friendly hello.'
        self.skill('alpha/one', 'name: One', required + '\n' + optional + '\n')
        self.skill('beta/two', 'name: Two', required + '\n' + optional + '\n')
        before = self.snapshot()
        result = self.audit()
        after = self.snapshot()
        self.assertEqual(before, after)

        self.assertEqual(len(result['duplicates']), 2)
        by_required = {group['required']: group for group in result['duplicates']}
        self.assertEqual(set(by_required), {True, False})
        required_group = by_required[True]
        optional_group = by_required[False]
        expected_sources = ['skills/alpha/one/SKILL.md', 'skills/beta/two/SKILL.md']
        for group, action in ((required_group, 'keep_all_required'),
                              (optional_group, 'deduplicate_optional')):
            self.assertEqual(group['kind'], 'duplicate_guidance')
            self.assertEqual(group['sources'], expected_sources)
            self.assertEqual(group['occurrences'], 2)
            self.assertRegex(group['line_hash'], r'^[0-9a-f]{16}$')
            self.assertEqual(group['id'], 'duplicate-' + group['line_hash'][:12])
            self.assertEqual(group['recommended_action'], action)
            self.assertTrue(group['required_preserved'])

        normalized = context_audit._normalize_guidance(optional)
        self.assertEqual(optional_group['line_hash'],
                         context_audit._opaque_short(normalized))
        self.assertNotEqual(optional_group['line_hash'],
                            hashlib.sha256(normalized.encode()).hexdigest()[:16])

        retained = result['retained_required']
        self.assertEqual(len(retained), 1)
        entry = retained[0]
        self.assertEqual(entry['kind'], 'duplicate_guidance')
        self.assertEqual(entry['line_hash'], required_group['line_hash'])
        self.assertEqual(entry['line_hashes'], [required_group['line_hash']])
        self.assertEqual(entry['sources'], expected_sources)
        self.assertTrue(entry['required'])
        self.assertTrue(entry['required_preserved'])
        self.assertEqual(entry['reason'], 'required guidance retained')

        suggestions = result['trimming_suggestions']
        self.assertEqual(len(suggestions), 1)
        suggestion = suggestions[0]
        self.assertEqual(suggestion['action'], 'deduplicate_optional_guidance')
        self.assertEqual(suggestion['sources_to_review'], expected_sources)
        self.assertEqual(suggestion['line_hashes'], [optional_group['line_hash']])
        self.assertTrue(suggestion['required_preserved'])
        self.assertTrue(suggestion['review_only'])
        self.assertFalse(suggestion['applied'])
        self.assertEqual(suggestion['estimated_saved_bytes'], len(optional.encode('utf-8')))
        self.assertEqual(suggestion['estimated_saved_tokens'], math.ceil(len(optional) / 4))
        self.assertNotIn(required_group['line_hash'], suggestion['line_hashes'])
        for suggestion in suggestions:
            self.assertNotIn(required_group['line_hash'], suggestion['line_hashes'])
            self.assertIn('required guidance is preserved', suggestion['reason'])

        self.assertEqual(result['summary']['duplicates_count'], 2)
        self.assertEqual(result['summary']['conflicts_count'], 0)
        self.assertEqual(result['summary']['retained_required_count'], 1)
        self.assertEqual(result['summary']['trimming_suggestions_count'], 1)
        blob = self.blob(result)
        for raw in ('security boundary', 'friendly hello', required, optional):
            self.assertNotIn(raw, blob)

    def test_task_with_two_overlapping_skills_retains_required_guidance(self):
        required = 'Always verify the security boundary before release.'
        optional = 'Greet the reviewer with a friendly hello.'
        self.skill(
            'alpha/review',
            'name: Review One\ndescription: security review checklist',
            '- ' + required + '\n' + optional + '\n')
        self.skill(
            'beta/review',
            'name: Review Two\ndescription: security review helper',
            '- always verify the `security` boundary before release!\n'
            '- greet the reviewer with a friendly hello!\n')
        before = self.snapshot()

        result = self.audit(task='security review')

        self.assertEqual(self.snapshot(), before)
        rows = {row['skill']: row for row in result['skills']}
        self.assertEqual(set(rows), {'alpha/review', 'beta/review'})
        for row in rows.values():
            self.assertTrue(row['indexed'])
            self.assertTrue(row['loaded'])
            self.assertIn('task_keyword_match', row['selection_reasons'])
            self.assertGreater(row['relevance_score'], 0)

        self.assertEqual(len(result['duplicates']), 2)
        by_required = {group['required']: group for group in result['duplicates']}
        self.assertEqual(set(by_required), {True, False})
        required_hash = by_required[True]['line_hash']
        optional_hash = by_required[False]['line_hash']
        self.assertEqual(by_required[True]['recommended_action'], 'keep_all_required')
        self.assertEqual(by_required[False]['recommended_action'], 'deduplicate_optional')
        self.assertEqual(len(result['retained_required']), 1)
        self.assertEqual(result['retained_required'][0]['line_hash'], required_hash)

        self.assertEqual(len(result['trimming_suggestions']), 1)
        suggestion = result['trimming_suggestions'][0]
        self.assertEqual(suggestion['line_hashes'], [optional_hash])
        self.assertNotIn(required_hash, suggestion['line_hashes'])
        self.assertTrue(suggestion['required_preserved'])
        self.assertTrue(suggestion['review_only'])
        self.assertFalse(suggestion['applied'])
        self.assertTrue(result['review_only'])
        self.assertFalse(result['applied'])
        blob = self.blob(result)
        for raw in (required, optional, 'security boundary', 'friendly hello'):
            self.assertNotIn(raw, blob)

    def test_conflicting_polarity_guidance_is_flagged_for_review(self):
        self.skill('alpha/one', 'name: One', 'Always run the tests before commit.\n')
        self.skill('beta/two', 'name: Two', 'Never run the tests before commit.\n')
        result = self.audit()
        self.assertEqual(len(result['conflicts']), 1)
        group = result['conflicts'][0]
        self.assertEqual(group['kind'], 'conflict_guidance')
        self.assertEqual(group['sources'],
                         ['skills/alpha/one/SKILL.md', 'skills/beta/two/SKILL.md'])
        self.assertEqual(group['polarities'], ['negative', 'positive'])
        self.assertEqual(len(group['line_hashes']), 2)
        self.assertEqual(len(set(group['line_hashes'])), 2)
        for line_hash in group['line_hashes']:
            self.assertRegex(line_hash, r'^[0-9a-f]{16}$')
        self.assertTrue(group['required'])
        self.assertTrue(group['required_preserved'])
        self.assertEqual(group['recommended_action'], 'review_conflict')
        self.assertTrue(group['review_only'])
        self.assertFalse(group['applied'])
        self.assertRegex(group['id'], r'^conflict-[0-9a-f]{12}$')
        normalized = context_audit._normalize_guidance('Always run the tests before commit.')
        core = context_audit._polarity_and_core(normalized)[1]
        self.assertNotEqual(group['id'],
                            'conflict-' + hashlib.sha256(core.encode()).hexdigest()[:12])

        retained = [entry for entry in result['retained_required']
                    if entry['kind'] == 'conflict_guidance']
        self.assertEqual(len(retained), 1)
        self.assertEqual(retained[0]['line_hashes'], group['line_hashes'])
        self.assertEqual(retained[0]['sources'], group['sources'])
        self.assertEqual(retained[0]['reason'], 'required guidance retained')
        self.assertEqual(result['trimming_suggestions'], [])
        self.assertEqual(result['summary']['conflicts_count'], 1)
        self.assertNotIn('run the tests', self.blob(result))

    def test_repeated_duplicate_lines_aggregate(self):
        optional = 'Greet every reviewer with a friendly hello.'
        self.write('SOUL.md', '\n'.join([optional] * 3) + '\n')
        self.skill('flat', 'name: Flat', '\n'.join([optional] * 2) + '\n')
        result = self.audit()
        self.assertEqual(len(result['duplicates']), 1)
        group = result['duplicates'][0]
        self.assertEqual(group['sources'],
                         ['SOUL.md', 'skills/flat/SKILL.md'])
        self.assertEqual(group['occurrences'], 5)
        self.assertFalse(group['required'])
        suggestion = result['trimming_suggestions'][0]
        self.assertEqual(suggestion['line_hashes'], [group['line_hash']])
        self.assertEqual(suggestion['estimated_saved_bytes'],
                         len(optional.encode('utf-8')) * 4)
        self.assertEqual(suggestion['estimated_saved_tokens'], len(optional))

    def test_instruction_line_limits_are_applied(self):
        lines = ['Greet reviewer one with a friendly hello.',
                 'Greet reviewer two with a friendly hello.']
        self.write('SOUL.md', '\n'.join(lines) + '\n')
        self.skill('flat', 'name: Flat', '\n'.join(lines) + '\n')
        with mock.patch.object(context_audit, 'MAX_LINES_PER_SOURCE', 1):
            result = self.audit()
        self.assertEqual(len(result['duplicates']), 1)
        with mock.patch.object(context_audit, 'MAX_LINES_TOTAL', 1):
            result = self.audit()
        self.assertEqual(result['duplicates'], [])

    def test_duplicate_analysis_is_deterministic_and_bounded(self):
        lines = [f'Greet reviewer number {index:02d} with a friendly hello today.'
                 for index in range(21)]
        self.write('SOUL.md', '\n'.join(lines) + '\n')
        for index in range(21):
            self.skill(f's{index:02d}', f'name: Skill {index}', lines[index] + '\n')
        first = self.audit()
        second = self.audit()
        for key in ('duplicates', 'conflicts', 'retained_required', 'trimming_suggestions'):
            self.assertEqual(json.dumps(first[key], sort_keys=True),
                             json.dumps(second[key], sort_keys=True))
        self.assertEqual(len(first['duplicates']), context_audit.MAX_ITEMS)
        self.assertLessEqual(len(first['duplicates']), 20)
        self.assertEqual(len(first['trimming_suggestions']), context_audit.MAX_ITEMS)
        self.assertLessEqual(len(first['trimming_suggestions']), 20)
        self.assertEqual(first['summary']['duplicates_count'], len(first['duplicates']))
        self.assertEqual(first['summary']['trimming_suggestions_count'],
                         len(first['trimming_suggestions']))
        for group in first['duplicates']:
            self.assertEqual(len(group['sources']), 2)
            self.assertEqual(group['occurrences'], 2)
        for suggestion in first['trimming_suggestions']:
            self.assertEqual(len(suggestion['sources_to_review']), 2)
            self.assertEqual(len(suggestion['line_hashes']), 1)
            self.assertFalse(suggestion['applied'])
            self.assertTrue(suggestion['review_only'])

    # ------------------------------------- 4. read-only, policy and task safety

    def test_audit_is_read_only_and_avoids_external_boundaries(self):
        self.write('SOUL.md', 'Identity guidance is private.\n')
        self.write('AGENTS.md', 'Always check the tests before release.\n')
        self.write('hooks/notes.md', 'private hook note\n')
        self.write('plans/plan.md', 'private plan note\n')
        self.skill('flat', 'name: Flat\ndescription: ordinary skill', 'Check the boundary.\n')
        before = self.snapshot()

        def fake_hermes(code, payload=None, **kwargs):
            if payload and set(payload) == {'content'}:
                return json.loads(payload['content'])
            raise AssertionError('unexpected Hermes boundary')

        with mock.patch.object(b, '_run_hermes', side_effect=fake_hermes), \
                mock.patch.object(b, '_api', side_effect=AssertionError('network')), \
                mock.patch.object(b.httpx, 'AsyncClient',
                                  side_effect=AssertionError('network')), \
                mock.patch('subprocess.run', side_effect=AssertionError('subprocess')), \
                mock.patch('subprocess.Popen', side_effect=AssertionError('subprocess')), \
                mock.patch('subprocess.check_output',
                           side_effect=AssertionError('subprocess')):
            result = self.audit(task='ordinary task text')

        self.assertEqual(self.snapshot(), before)
        self.assertFalse(b.BASE.exists())
        self.assertTrue(result['review_only'])
        self.assertFalse(result['applied'])
        self.assertFalse(result['changes_applied'])
        self.assertTrue(result['provenance']['review_only'])
        self.assertFalse(result['provenance']['applied'])
        self.assertFalse(result['provenance']['changes_applied'])
        self.assertFalse(result['policy_active'])

    def test_policy_denials_and_invalid_policy_fail_closed(self):
        secret = 'POLICYSECRET-0123456789'
        self.write('SOUL.md', f'Private identity {secret}.\n')
        self.skill('flat', 'name: Flat\ndescription: policy skill marker phrase', '\n')

        self.policy(allowed_bots=['beta'])
        with self.assertRaises(b.BridgeError) as caught:
            self.audit()
        self.assertNotIn(secret, str(caught.exception))
        self.assertNotIn('policy skill marker', str(caught.exception))

        self.policy(allowed_bots=['alpha'], allowed_tiers={'alpha': ['operate']})
        with self.assertRaises(b.BridgeError):
            self.audit()

        self.clear_policy()
        (b.BASE / 'policy.json').write_text('{}')
        with self.assertRaises(b.BridgeError) as caught:
            self.audit()
        self.assertIn('Invalid policy', str(caught.exception))
        self.assertNotIn(secret, str(caught.exception))

        self.policy(allowed_bots=['alpha'], allowed_tiers=['read'])
        result = self.audit()
        self.assertTrue(result['policy_active'])
        self.assertEqual(result['bot'], 'alpha')

    def test_parameter_validation_rejects_invalid_values(self):
        for bot in (None, 123, True, '', 'default', '../escape', 'a/b'):
            with self.subTest(bot=bot), self.assertRaises(b.BridgeError):
                b.audit_bot_context(bot)
        for task in (None, 1, 1.0, [], {}, True):
            with self.subTest(task=task), self.assertRaises(b.BridgeError):
                self.audit(task=task)
        with self.assertRaises(b.BridgeError):
            self.audit(task='a' * (context_audit.MAX_TASK_CHARS + 1))
        for max_skills in (True, False, 0, 201, -1, '5', 5.0, None):
            with self.subTest(max_skills=max_skills), self.assertRaises(b.BridgeError):
                self.audit(max_skills=max_skills)
        self.assertEqual(self.audit(task='a' * context_audit.MAX_TASK_CHARS)['task']['chars'],
                         context_audit.MAX_TASK_CHARS)
        self.assertEqual(len(self.audit(max_skills=1)['skills']), 0)
        self.assertEqual(self.audit(max_skills=200)['bot'], 'alpha')

    def test_secret_material_outside_audited_context_is_not_returned(self):
        secrets = {
            'root_env': 'ROOTENVSECRET-0123456789',
            'auth': 'AUTHFILESECRET-0123456789',
            'memory': 'MEMORYSECRET-0123456789',
            'user': 'USERSECRET-0123456789',
            'helper': 'HELPERSECRET-0123456789',
        }
        self.write('.env', 'API_SERVER_KEY=' + secrets['root_env'] + '\n')
        self.write('auth.json', json.dumps({'token': secrets['auth']}))
        self.write('MEMORY.md', secrets['memory'])
        self.write('USER.md', secrets['user'])
        self.skill('flat', 'name: Flat', 'ordinary guidance\n',
                   extras={'helper.py': secrets['helper']})
        result = self.audit()
        blob = self.blob(result)
        for secret in secrets.values():
            self.assertNotIn(secret, blob)
        self.assertEqual([row['skill'] for row in result['skills']], ['flat'])

    def test_summary_metrics_are_coherent_with_records(self):
        self.write('SOUL.md', 'Private identity text.\n')
        self.write('AGENTS.md', 'Always check the context boundary.\n')
        self.write('hooks/notes.md', 'auxiliary note\n')
        self.skill('auto', 'name: Auto\nalways_load: true', 'Always check the tests.\n')
        self.skill('plain', 'name: Plain\ndescription: ordinary', '\n')
        result = self.audit()
        summary = result['summary']
        context_rows = [row for row in result['context_sources']
                        if row['loaded'] and row['kind'] in ('identity', 'context')]
        context_bytes = sum(row['size_bytes'] for row in context_rows)
        context_tokens = sum(row['estimated_tokens'] for row in context_rows)
        indexed = [row for row in result['skills'] if row['indexed']]
        loaded = [row for row in result['skills'] if row['content_loaded']]
        index_bytes = sum(row['index_estimated_bytes'] for row in indexed)
        index_tokens = sum(row['index_estimated_tokens'] for row in indexed)
        index_file_bytes = sum(row['size_bytes'] for row in indexed)
        loaded_bytes = sum(row['size_bytes'] for row in loaded)
        loaded_tokens = sum(row['estimated_tokens'] for row in loaded)

        self.assertEqual(summary['status'], 'complete')
        self.assertEqual(summary['context_files_loaded'], len(context_rows))
        self.assertEqual(summary['skills_total'], len(result['skills']))
        self.assertEqual(summary['skills_returned'], len(result['skills']))
        self.assertEqual(summary['skills_indexed'], len(indexed))
        self.assertEqual(summary['skills_content_loaded'], len(loaded))
        self.assertEqual(summary['skills_disabled'], 0)
        self.assertEqual(summary['measured_bytes']['context_files'], context_bytes)
        self.assertEqual(summary['measured_bytes']['indexed_skills'], index_file_bytes)
        self.assertEqual(summary['measured_bytes']['indexed_skills_index_estimate'],
                         index_bytes)
        self.assertEqual(summary['measured_bytes']['content_loaded'], loaded_bytes)
        self.assertEqual(summary['measured_bytes']['total'], context_bytes + loaded_bytes)
        self.assertEqual(summary['measured_bytes']['total_context'],
                         context_bytes + index_bytes + loaded_bytes)
        self.assertEqual(summary['estimated_tokens']['context_files'], context_tokens)
        self.assertEqual(summary['estimated_tokens']['indexed_skills'], index_tokens)
        self.assertEqual(summary['estimated_tokens']['content_loaded'], loaded_tokens)
        self.assertEqual(summary['estimated_tokens']['total'],
                         context_tokens + index_tokens + loaded_tokens)
        self.assertEqual(summary['duplicates_count'], len(result['duplicates']))
        self.assertEqual(summary['conflicts_count'], len(result['conflicts']))
        self.assertEqual(summary['retained_required_count'],
                         len(result['retained_required']))
        self.assertEqual(summary['trimming_suggestions_count'],
                         len(result['trimming_suggestions']))
        self.assertEqual(result['total_skills'], result['skills_total'])

    def test_malformed_or_untrusted_config_fails_safely(self):
        (self.home / 'config.yaml').write_text('[1, 2]')
        with self.assertRaises(b.BridgeError):
            self.audit()

        for raw in ('"just a string"', '[]', 'false', '0', '""'):
            with self.subTest(config=raw):
                (self.home / 'config.yaml').write_text(raw)
                with self.assertRaises(b.BridgeError):
                    self.audit()

        outside = self.root / 'outside-config.yaml'
        outside.write_text(json.dumps({'model': {'provider': 'old'}}))
        (self.home / 'config.yaml').unlink()
        (self.home / 'config.yaml').symlink_to(outside)
        with self.assertRaises(b.BridgeError):
            self.audit()

    def test_config_is_bounded_and_errors_are_opaque(self):
        secret = 'CONFIGYAMLSECRET-0123456789'
        self.write('config.yaml', 'x' * 17)
        with mock.patch.object(context_audit, 'MAX_CONFIG_FILE_BYTES', 16):
            with self.assertRaises(b.BridgeError) as caught:
                self.audit()
        self.assertNotIn(secret, str(caught.exception))

        self.write('config.yaml', 'model:\n  provider: old\n')
        with mock.patch.object(
                b, '_run_hermes',
                side_effect=b.BridgeError('Hermes profile operation failed: ' + secret)):
            with self.assertRaises(b.BridgeError) as caught:
                self.audit()
        self.assertNotIn(secret, str(caught.exception))

        (self.home / 'config.yaml').unlink()
        result = self.audit()
        sources = {row['name']: row for row in result['sources']}
        self.assertFalse(sources['config.yaml']['present'])

    def test_world_writable_profile_files_and_directories_are_refused(self):
        self.write('SOUL.md', 'Helpful identity text.\n')
        os.chmod(self.home / 'SOUL.md', 0o666)
        with self.assertRaises(b.BridgeError):
            self.audit()

        os.chmod(self.home / 'SOUL.md', 0o644)
        self.skill('flat', 'name: Flat', '\n')
        os.chmod(self.home / 'skills', 0o777)
        with self.assertRaises(b.BridgeError):
            self.audit()

    def test_skill_auxiliary_and_task_inputs_are_bounded(self):
        self.skill('one', 'name: One', '\n')
        self.skill('two', 'name: Two', '\n')
        with mock.patch.object(context_audit, 'MAX_SKILLS_WALK', 1):
            with self.assertRaises(b.BridgeError):
                self.audit()
        with mock.patch.object(context_audit, 'MAX_SKILLS_TOTAL_BYTES', 1):
            with self.assertRaises(b.BridgeError):
                self.audit()

        self.write('hooks/one.md', 'one\n')
        self.write('hooks/two.md', 'two\n')
        with mock.patch.object(context_audit, 'MAX_AUX_ENTRIES', 1):
            with self.assertRaises(b.BridgeError):
                self.audit()

        for task in ('\ud800', '\udc80', 'ok\ud800ok'):
            with self.subTest(task=task):
                result = self.audit(task=task)
                self.assertEqual(result['task']['chars'], len(task))
                self.assertRegex(result['task']['digest'], r'^[0-9a-f]{64}$')
                self.assertNotIn(task, self.blob(result))

    # --------------------------------------------------- 5. MCP catalog contract

    def test_mcp_catalog_registers_read_tier_review_only_tool(self):
        tools = {tool.name: tool for tool in asyncio.run(b.mcp.list_tools())}
        self.assertEqual(len(tools), 127)
        for _goal_tool in ('create_bot_goal', 'get_bot_goal', 'list_bot_goals'):
            self.assertIn(_goal_tool, tools)
        for _event_tool in ('configure_event_trigger', 'simulate_event_trigger',
                            'ingest_event_trigger', 'get_event_trigger'):
            self.assertIn(_event_tool, tools)
            self.assertTrue(callable(getattr(b, _event_tool)))
        for _collector_tool in ('list_job_collectors', 'run_approved_collector',
                                'create_collector_job', 'get_collector_job'):
            self.assertIn(_collector_tool, tools)
        self.assertIn('audit_bot_context', tools)
        self.assertTrue(callable(getattr(b, 'audit_bot_context')))
        schema = tools['audit_bot_context'].input_schema
        props = schema['properties']
        self.assertEqual(schema['required'], ['bot'])
        self.assertEqual(props['bot']['type'], 'string')
        self.assertEqual(props['task']['type'], 'string')
        self.assertEqual(props['task']['default'], '')
        self.assertEqual(props['max_skills']['type'], 'integer')
        self.assertEqual(props['max_skills']['default'], 100)

        self.skill('flat', 'name: Flat', '\n')
        self.policy(allowed_bots=['alpha'], allowed_tiers={'alpha': ['operate']})
        with self.assertRaises(b.BridgeError):
            self.audit()
        self.policy(allowed_bots=['alpha'], allowed_tiers={'alpha': ['read']})
        result = self.audit()
        self.assertTrue(result['policy_active'])
        self.assertTrue(result['review_only'])
        self.assertFalse(result['applied'])


if __name__ == '__main__':
    unittest.main()
