"""Governed profile memory, skills, toolsets, and model routing."""
from contextlib import contextmanager, nullcontext
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from urllib.parse import urlsplit

import httpx
try:
    import yaml as _pyyaml
except ImportError:  # PyYAML missing from the bridge venv: use the bounded fallback parser.
    _pyyaml = None

import wave1 as w
import wave3

b = None
SKILL_PATH_RE = re.compile(r'[a-z0-9][a-z0-9_-]{0,63}(?:/[a-z0-9][a-z0-9_-]{0,63})?')
IDENTIFIER = re.compile(r'[A-Za-z0-9._:-]+')
MEMORY_FILES = ('MEMORY.md', 'USER.md')

MAX_SKILL_RESOURCE_FILES = 25
MAX_SKILL_RESOURCE_FILE_BYTES = 64 * 1024
MAX_SKILL_RESOURCE_TOTAL_BYTES = 512 * 1024
MAX_SKILL_RESOURCE_DEPTH = 3
SAFE_RESOURCE_PART_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$')
FORBIDDEN_RESOURCE_NAME_RE = re.compile(r'(\.env|\.pem|\.key|\.p12|\.pfx|secret|credential|password|token)', re.IGNORECASE)


def _gateway_get_json(name, home, path, timeout=3.0):
    """Best-effort read-only native gateway discovery. Returns parsed JSON or None."""
    data, _reason = _gateway_get_json_with_reason(name, home, path, timeout)
    return data


def _gateway_get_json_with_reason(name, home, path, timeout=3.0):
    """Same authenticated, profile-scoped request path as bridge._api (/p/<profile>/...).

    Returns (data, '') on success, or (None, reason) with a short redacted reason such as
    'http_401', 'api_key_missing', 'gateway_unreachable', or 'timeout'. Never includes credentials.
    """
    from urllib.parse import quote
    try:
        key = b._existing_key(home)
        if not b._usable_key(key):
            return None, 'api_key_missing'
        base = getattr(b, 'API', '')
        if not isinstance(base, str) or not base.startswith(('http://', 'https://')):
            return None, 'gateway_url_unconfigured'
        url = base.rstrip('/') + '/p/' + quote(str(name), safe='') + path
        headers = {'Authorization': f'Bearer {key}'}
        with httpx.Client(timeout=timeout, trust_env=False, follow_redirects=False) as client:
            resp = client.get(url, headers=headers)
        if resp.status_code != 200:
            return None, f'http_{int(resp.status_code)}'
        try:
            data = resp.json()
        except ValueError:
            return None, 'invalid_json'
        if not isinstance(data, (dict, list)):
            return None, 'unexpected_payload'
        return w.redact(data), ''
    except httpx.TimeoutException:
        return None, 'timeout'
    except httpx.RequestError:
        return None, 'gateway_unreachable'
    except Exception as exc:
        return None, 'error_' + type(exc).__name__


def _disabled_skills_from_config(config):
    disabled = []
    if not isinstance(config, dict):
        return disabled
    skills_cfg = config.get('skills')
    if isinstance(skills_cfg, dict) and isinstance(skills_cfg.get('disabled'), list):
        for item in skills_cfg['disabled']:
            if isinstance(item, str) and SKILL_PATH_RE.fullmatch(item.strip()) and item.strip() not in disabled:
                disabled.append(item.strip())
    if isinstance(config.get('disabled_skills'), list):
        for item in config['disabled_skills']:
            if isinstance(item, str) and SKILL_PATH_RE.fullmatch(item.strip()) and item.strip() not in disabled:
                disabled.append(item.strip())
    return disabled


def _strip_yaml_comment(line):
    out = []
    quote = ''
    for i, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = ''
        elif ch in ('"', "'") and (i == 0 or line[i - 1] in ' \t[,:'):
            quote = ch
        elif ch == '#' and (i == 0 or line[i - 1] in ' \t'):
            break
        out.append(ch)
    return ''.join(out).rstrip()


def _yaml_scalar(text):
    text = text.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ('"', "'"):
        return text[1:-1]
    return text


def _yaml_flow_list(text):
    inner = text.strip()[1:-1].strip()
    if not inner:
        return []
    return [_yaml_scalar(part) for part in inner.split(',') if part.strip()]


def _fallback_disabled_skills_config(raw):
    """Minimal, dependency-free reader for skills.disabled / disabled_skills lists in config.yaml."""
    lines = [_strip_yaml_comment(line) for line in raw.splitlines()]
    result = {}

    def block_list(start, indent):
        items = []
        i = start
        while i < len(lines):
            line = lines[i]
            if not line.strip():
                i += 1
                continue
            cur = len(line) - len(line.lstrip(' '))
            stripped = line.strip()
            if cur < indent or not (stripped == '-' or stripped.startswith('- ')):
                break
            if cur == indent or cur > indent:
                items.append(_yaml_scalar(stripped[1:]))
            i += 1
        return items, i

    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        indent = len(line) - len(line.lstrip(' '))
        if indent == 0 and stripped.startswith('disabled_skills:'):
            rest = stripped[len('disabled_skills:'):].strip()
            if rest.startswith('['):
                result['disabled_skills'] = _yaml_flow_list(rest)
                i += 1
            else:
                result['disabled_skills'], i = block_list(i + 1, 0 if not rest else 1)
                if not result['disabled_skills'] and not rest:
                    pass
            continue
        if indent == 0 and (stripped == 'skills:' or stripped.startswith('skills:')):
            j = i + 1
            while j < len(lines):
                sub = lines[j]
                if not sub.strip():
                    j += 1
                    continue
                sub_indent = len(sub) - len(sub.lstrip(' '))
                if sub_indent == 0:
                    break
                sub_stripped = sub.strip()
                if sub_stripped.startswith('disabled:'):
                    rest = sub_stripped[len('disabled:'):].strip()
                    skills_cfg = result.setdefault('skills', {})
                    if rest.startswith('['):
                        skills_cfg['disabled'] = _yaml_flow_list(rest)
                        j += 1
                    else:
                        skills_cfg['disabled'], j = block_list(j + 1, sub_indent)
                    continue
                j += 1
            i = j
            continue
        i += 1
    return result


def _safe_disabled_skills(home):
    try:
        raw = read_text(home, 'config.yaml')
        if not raw:
            return []
        if _pyyaml is not None:
            parsed = _pyyaml.safe_load(raw)
        else:
            parsed = _fallback_disabled_skills_config(raw)
        return _disabled_skills_from_config(parsed if isinstance(parsed, dict) else {})
    except Exception:
        return []


def _collect_skill_resources(source_home, parts):
    """Collect bounded, non-symlink, text-only resource files inside a skill package."""
    resources = []
    total_bytes = 0

    def walk(rel_parts, depth):
        nonlocal total_bytes
        if depth > MAX_SKILL_RESOURCE_DEPTH:
            raise b.BridgeError('Skill resource directory nesting exceeds limit')
        with directory(source_home, *parts, *rel_parts) as parent:
            if parent is None:
                return
            for entry in sorted(os.listdir(parent)):
                if not SAFE_RESOURCE_PART_RE.fullmatch(entry):
                    continue
                if depth == 0 and entry == 'SKILL.md':
                    continue
                if FORBIDDEN_RESOURCE_NAME_RE.search(entry):
                    raise b.BridgeError(f'Refusing secret-like skill resource: {entry}')
                child_path = parent / entry
                try:
                    info = child_path.lstat()
                except OSError:
                    continue
                if stat.S_ISLNK(info.st_mode) or info.st_uid != os.getuid():
                    raise b.BridgeError(f'Refusing untrusted skill resource: {entry}')
                if stat.S_ISDIR(info.st_mode):
                    walk([*rel_parts, entry], depth + 1)
                elif stat.S_ISREG(info.st_mode):
                    if len(resources) >= MAX_SKILL_RESOURCE_FILES:
                        raise b.BridgeError('Skill resource file count exceeds limit (25)')
                    if info.st_size > MAX_SKILL_RESOURCE_FILE_BYTES:
                        raise b.BridgeError(f'Skill resource exceeds max file size (64 KB): {entry}')
                    raw_text = read_text(parent, entry)
                    if raw_text is None:
                        continue
                    if '\x00' in raw_text:
                        raise b.BridgeError(f'Refusing binary skill resource: {entry}')
                    size = len(raw_text.encode('utf-8', 'surrogateescape'))
                    if size > MAX_SKILL_RESOURCE_FILE_BYTES:
                        raise b.BridgeError(f'Skill resource exceeds max file size (64 KB): {entry}')
                    total_bytes += size
                    if total_bytes > MAX_SKILL_RESOURCE_TOTAL_BYTES:
                        raise b.BridgeError('Skill resources exceed total size limit (512 KB)')
                    resources.append(dict(
                        rel_parts=[*rel_parts, entry],
                        path='/'.join([*rel_parts, entry]),
                        size_bytes=size,
                        content=raw_text,
                    ))

    walk([], 0)
    return resources


@contextmanager
def directory(root, *parts, create=False):
    """Pin each owned directory so replacing a path cannot redirect I/O."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.dup(root) if isinstance(root, int) else os.open(root, flags)
    try:
        for part in parts:
            if os.fstat(fd).st_uid != os.getuid():
                raise b.BridgeError('Untrusted directory')
            if create:
                try:
                    os.mkdir(part, mode=0o700, dir_fd=fd)
                except FileExistsError:
                    pass
            try:
                child = os.open(part, flags, dir_fd=fd)
            except FileNotFoundError:
                yield None
                return
            except OSError:
                raise b.BridgeError('Cannot open trusted directory') from None
            os.close(fd)
            fd = child
        if os.fstat(fd).st_uid != os.getuid():
            raise b.BridgeError('Untrusted directory')
        yield Path('/proc/self/fd') / str(fd)
    finally:
        os.close(fd)


def read_text(parent, filename):
    if parent is None:
        return None
    try:
        fd = os.open(parent / filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError:
        raise b.BridgeError('Cannot open trusted file') from None
    with os.fdopen(fd, 'rb') as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
            raise b.BridgeError('Expected an owned regular file')
        return handle.read().decode('utf-8', 'surrogateescape')


def validate_edit(expected_revision, dry_run):
    if not isinstance(expected_revision, str) or type(dry_run) is not bool:
        raise b.BridgeError('expected_revision must be a string and dry_run must be a boolean')


def validate_content(content, *, allow_empty=False):
    if not isinstance(content, str) or len(content) > 200000 or (not allow_empty and not content.strip()):
        raise b.BridgeError('Invalid content')
    try:
        content.encode('utf-8')
    except UnicodeEncodeError:
        raise b.BridgeError('Content must be valid UTF-8') from None


def private_snapshot(group, scope, revision, files):
    b.BASE.mkdir(mode=0o700, parents=True, exist_ok=True)
    with directory(b.BASE, group, *scope, create=True) as parent:
        payload = json.dumps(dict(revision=revision, saved_at=w.now(), files=files))
        b._atomic_write_text(parent / (revision + '.json'), payload, 0o600)


def audit(bot, action, before, after):
    w.record_audit(bot, action, 'operate', revision=after, before_hash=before or '', after_hash=after)


def memory_files(parent):
    return {filename: read_text(parent, filename) for filename in MEMORY_FILES}


def read_bot_memory(bot: str) -> dict:
    """Read the two profile memory documents and their combined revision."""
    name, home = b._profile_home(bot)
    with directory(home, 'memories') as parent:
        files = memory_files(parent)
    return dict(bot=name, memory_md=w.redact(files['MEMORY.md']), user_md=w.redact(files['USER.md']),
                memory_revision=w.revision_for(files), observed_at=w.now())


def update_bot_memory(bot: str, target: str, content: str, expected_revision: str = '', dry_run: bool = True) -> dict:
    """Preview or replace a profile memory document."""
    validate_edit(expected_revision, dry_run)
    validate_content(content, allow_empty=True)
    if target not in MEMORY_FILES:
        raise b.BridgeError('Invalid memory target')
    name, home = b._profile_home(bot)
    with nullcontext() if dry_run else b._profile_write_lock(home):
        with directory(home, 'memories') as parent:
            files = memory_files(parent)
            previous = w.revision_for(files)
            if expected_revision and expected_revision != previous:
                return dict(code='revision_conflict', memory_revision=previous, revision=previous, applied=False)
            if dry_run:
                return dict(bot=name, target=target, before=w.redact(files[target]), after=w.redact(content),
                            memory_revision=previous, applied=False)
            private_snapshot('memory_revisions', (name,), previous, files)
            if parent is None:
                with directory(home, 'memories', create=True) as new_parent:
                    b._atomic_write_text(new_parent / target, content, 0o600)
            else:
                os.chmod(parent, 0o700)
                b._atomic_write_text(parent / target, content, 0o600)
        files[target] = content
        revision = w.revision_for(files)
        audit(name, 'update_bot_memory', previous, revision)
        return dict(bot=name, target=target, applied=True, previous_revision=previous, memory_revision=revision)


def saved_snapshot(group, scope, target_revision, filenames, hash_files):
    if not isinstance(target_revision, str) or (target_revision and not re.fullmatch(r'[a-f0-9]{64}', target_revision)):
        raise b.BridgeError('Invalid target_revision')
    if not b.BASE.exists():
        return None
    with directory(b.BASE, group, *scope) as parent:
        if parent is None:
            return None
        if not target_revision:
            candidates = []
            for entry in os.scandir(parent):
                if re.fullmatch(r'[a-f0-9]{64}\.json', entry.name) and entry.is_file(follow_symlinks=False):
                    candidates.append((entry.stat(follow_symlinks=False).st_mtime_ns, entry.name[:-5]))
            if not candidates:
                return None
            _, target_revision = max(candidates)
        raw = read_text(parent, target_revision + '.json')
    if raw is None:
        return None
    try:
        saved = json.loads(raw)
        files = saved['files']
        if (isinstance(files, dict) and set(files) == set(filenames)
                and all(value is None or isinstance(value, str) for value in files.values())
                and saved['revision'] == target_revision == hash_files(files)):
            return target_revision, files
    except (ValueError, TypeError, KeyError):
        pass
    raise b.BridgeError('Invalid revision snapshot')


def restore_file(parent, filename, content):
    path = parent / filename
    if content is None:
        path.unlink(missing_ok=True)
    else:
        b._atomic_write_text(path, content, 0o600, errors='surrogateescape')


def rollback_bot_memory(bot: str, target_revision: str = '', expected_revision: str = '',
                        dry_run: bool = True) -> dict:
    """Preview or restore both profile memory files from a saved revision."""
    validate_edit(expected_revision, dry_run)
    name, home = b._profile_home(bot)
    with nullcontext() if dry_run else b._profile_write_lock(home):
        target = saved_snapshot('memory_revisions', (name,), target_revision, MEMORY_FILES, w.revision_for)
        if target is None:
            return dict(bot=name, code='revision_not_found', applied=False)
        revision, after = target
        with directory(home, 'memories') as parent:
            before = memory_files(parent)
            previous = w.revision_for(before)
            if expected_revision and expected_revision != previous:
                return dict(code='revision_conflict', memory_revision=previous, revision=previous, applied=False)
            if dry_run:
                return dict(bot=name, before=w.redact(before), after=w.redact(after),
                            target_revision=revision, memory_revision=previous, applied=False)
            private_snapshot('memory_revisions', (name,), previous, before)
            destination = nullcontext(parent) if parent is not None else directory(home, 'memories', create=True)
            with destination as pinned:
                # Keep the profile lock through recovery if a replacement fails.
                attempted = []
                try:
                    for filename in MEMORY_FILES:
                        attempted.append(filename)
                        restore_file(pinned, filename, after[filename])
                except (OSError, ValueError):
                    for filename in reversed(attempted):
                        if read_text(pinned, filename) != before[filename]:
                            restore_file(pinned, filename, before[filename])
                    raise
        audit(name, 'rollback_bot_memory', previous, revision)
        return dict(bot=name, target_revision=revision, applied=True,
                    previous_revision=previous, memory_revision=revision)


def skill_parts(skill):
    if not isinstance(skill, str) or not SKILL_PATH_RE.fullmatch(skill):
        raise b.BridgeError('Invalid skill path')
    return ('skills', *skill.split('/'))


def skill_revision(content):
    return None if content is None else hashlib.sha256(content.encode('utf-8', 'surrogateescape')).hexdigest()


def skill_metadata(content):
    metadata = {}
    lines = content.splitlines()
    if lines and lines[0] == '---' and '---' in lines[1:]:
        end = lines.index('---', 1)
        field = None
        fields = {}
        for line in lines[1:end]:
            match = re.fullmatch(r'(name|description):[ \t]*(.*)', line)
            if match:
                field, value = match.groups()
                fields[field] = [] if re.fullmatch(r'[|>][+-]?', value.strip()) else [value]
            elif field and line.startswith((' ', '\t')):
                fields[field].append(line.strip())
            elif line.strip():
                field = None
        for field, parts in fields.items():
            value = ' '.join(' '.join(parts).split())
            if len(value) >= 2 and value[0] in ('"', "'") and value[-1] == value[0]:
                value = value[1:-1].strip()
            metadata[field] = w.redact(value)
        lines = lines[end + 1:]
    heading = next((line.lstrip('# ').strip() for line in lines if re.match(r'^#{1,6}\s', line)), None)
    if heading and 'name' not in metadata:
        metadata['name'] = w.redact(heading)
    return metadata


def list_bot_skills(bot: str, query: str = '', limit: int = 0) -> dict:
    """List and filter readable skill documents at one or two directory levels."""
    if not isinstance(query, str):
        raise b.BridgeError('query must be a string')
    if type(limit) is not int or not 0 <= limit <= 500:
        raise b.BridgeError('limit must be an integer from 0 to 500')
    query = query.casefold()
    name, home = b._profile_home(bot)
    rows = []

    def visit(root, prefix=''):
        for entry in sorted(os.listdir(root)):
            skill = prefix + entry
            if not SKILL_PATH_RE.fullmatch(skill):
                continue
            try:
                with directory(home, *skill_parts(skill)) as parent:
                    try:
                        content = read_text(parent, 'SKILL.md')
                    except (ValueError, OSError):
                        content = None
                    if content is not None:
                        rows.append(dict(skill=skill, path=f'skills/{skill}/SKILL.md',
                                         size_bytes=len(content.encode('utf-8', 'surrogateescape')),
                                         **skill_metadata(content)))
                    if parent is not None and not prefix:
                        visit(parent, skill + '/')
            except (ValueError, OSError):
                continue

    disabled_set = set(_safe_disabled_skills(home))
    with directory(home, 'skills') as root:
        if root is not None:
            visit(root)
    for row in rows:
        is_disabled = row['skill'] in disabled_set
        row['disabled'] = is_disabled
        row['enabled'] = not is_disabled
        row['status'] = 'disabled' if is_disabled else 'enabled'
    matched = [row for row in rows if not query or any(
        query in row.get(field, '').casefold() for field in ('skill', 'name', 'description'))]
    skills = matched[:limit] if limit else matched
    result = dict(bot=name, skills=skills, disabled_skills=sorted(disabled_set),
                  total_matched=len(matched), truncated=len(matched) > len(skills),
                  discovery_source='local', observed_at=w.now())
    gw, reason = _gateway_get_json_with_reason(name, home, '/v1/skills')
    if gw is not None:
        raw_gw = gw.get('skills', gw.get('data', [])) if isinstance(gw, dict) else gw
        if isinstance(raw_gw, list):
            result['gateway_skills'] = raw_gw[:200]
            result['discovery_source'] = 'local+gateway'
        else:
            reason = 'unexpected_payload'
    if result['discovery_source'] == 'local':
        result['fallback_reason'] = reason or 'unexpected_payload'
    return result


def read_bot_skill(bot: str, skill: str) -> dict:
    """Read one profile skill and its content revision."""
    name, home = b._profile_home(bot)
    with directory(home, *skill_parts(skill)) as parent:
        content = read_text(parent, 'SKILL.md')
    if content is None:
        return dict(bot=name, skill=skill, code='skill_not_found')
    return dict(bot=name, skill=skill, content=w.redact(content), revision=skill_revision(content))


def edit_skill(name, home, skill, content, expected_revision, dry_run, *, source=None, overwrite=False):
    parts = skill_parts(skill)
    validate_content(content, allow_empty=source is not None)
    action = 'upsert_bot_skill' if source is None else 'copy_bot_skill'
    with nullcontext() if dry_run else b._profile_write_lock(home):
        with directory(home, *parts) as parent:
            before = read_text(parent, 'SKILL.md')
            previous = skill_revision(before)
            result = dict(bot=name, skill=skill, creating=before is None, updating=before is not None,
                          before_length=len(before or ''), after_length=len(content), revision=previous, applied=False)
            if source is not None:
                result.update(source_bot=source, target_bot=name)
                if before is not None and not overwrite:
                    return dict(result, code='skill_already_exists')
            if expected_revision and expected_revision != previous:
                return dict(result, code='revision_conflict')
            if dry_run:
                return result
            if previous is not None:
                private_snapshot('skill_revisions', (name, *parts[1:]), previous, {'SKILL.md': before})
            if parent is None:
                with directory(home, *parts, create=True) as new_parent:
                    b._atomic_write_text(new_parent / 'SKILL.md', content, 0o600)
            else:
                b._atomic_write_text(parent / 'SKILL.md', content, 0o600)
        revision = skill_revision(content)
        audit(name, action, previous, revision)
        return dict(result, applied=True, revision=revision)


def lint_skill_markdown(content: str) -> list[str]:
    """Advisory SKILL.md linter: frontmatter, name/description, size, secret patterns, headings."""
    if not isinstance(content, str):
        return []
    warnings = []
    stripped = content.lstrip()
    if len(content) > 32_000:
        warnings.append(f'SKILL.md is large ({len(content)} chars > 32000 recommended); consider splitting into resources')
    fm_block = None
    if stripped.startswith('---\n') or stripped.startswith('---\r\n'):
        lines = stripped.splitlines()
        end_idx = None
        for idx in range(1, min(len(lines), 120)):
            if lines[idx].strip() == '---':
                end_idx = idx
                break
        if end_idx is None:
            warnings.append('YAML frontmatter opening "---" has no closing "---"')
        else:
            fm_block = '\n'.join(lines[1:end_idx])
    else:
        warnings.append('Missing YAML frontmatter ("---" header with name and description)')
    if fm_block is not None:
        has_name = bool(re.search(r'^name\s*:\s*\S+', fm_block, re.MULTILINE))
        has_desc = bool(re.search(r'^description\s*:\s*\S+', fm_block, re.MULTILINE))
        if not has_name:
            warnings.append('Frontmatter is missing required "name" field')
        if not has_desc:
            warnings.append('Frontmatter is missing recommended "description" field')
    secret_patterns = (
        (r'\bsk-[A-Za-z0-9_-]{16,}\b', 'Suspicious API key pattern (sk-...) detected in SKILL.md'),
        (r'\bghp_[A-Za-z0-9]{20,}\b', 'Suspicious GitHub token pattern (ghp_...) detected in SKILL.md'),
        (r'\bAKIA[0-9A-Z]{16}\b', 'Suspicious AWS access key pattern detected in SKILL.md'),
        (r'-----BEGIN [A-Z ]*PRIVATE KEY-----', 'Private key header detected in SKILL.md'),
        (r'\bBearer\s+[A-Za-z0-9._-]{20,}', 'Suspicious Bearer token detected in SKILL.md'),
    )
    for pattern, msg in secret_patterns:
        if re.search(pattern, content):
            warnings.append(msg)
    in_fence = False
    broken_headings = 0
    for line in content.splitlines():
        s = line.strip()
        if s.startswith('```') or s.startswith('~~~'):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if re.match(r'^#{1,6}[^#\s]', line):
            broken_headings += 1
        elif re.match(r'^#{1,6}\s*$', line):
            broken_headings += 1
    if broken_headings:
        warnings.append(f'Found {broken_headings} malformed markdown heading(s) (missing space or empty heading)')
    return warnings[:15]


def upsert_bot_skill(bot: str, skill: str, content: str, expected_revision: str = '', dry_run: bool = True) -> dict:
    """Preview or write one skill document, including advisory SKILL.md lint warnings."""
    validate_edit(expected_revision, dry_run)
    name, home = b._profile_home(bot)
    result = edit_skill(name, home, skill, content, expected_revision, dry_run)
    return dict(result, lint_warnings=lint_skill_markdown(content))


def copy_bot_skill(source_bot: str, target_bot: str, skill: str, overwrite: bool = False, dry_run: bool = True, include_resources: bool = False) -> dict:
    """Copy SKILL.md (and optionally bounded package resources) between authorized profiles."""
    validate_edit('', dry_run)
    if type(overwrite) is not bool:
        raise b.BridgeError('overwrite must be a boolean')
    if type(include_resources) is not bool:
        raise b.BridgeError('include_resources must be a boolean')
    # Check both scopes before profile discovery, including direct calls to this function.
    for bot, tier in ((source_bot, 'read'), (target_bot, 'operate')):
        if not isinstance(bot, str) or not b.PROFILE_ID.fullmatch(bot.strip().lower()):
            raise b.BridgeError('Invalid bot name')
        w.authorize(bot.strip().lower(), tier)
    source, source_home = b._profile_home(source_bot)
    target, target_home = b._profile_home(target_bot)
    parts = skill_parts(skill)
    with directory(source_home, *parts) as parent:
        content = read_text(parent, 'SKILL.md')
    if content is None:
        return dict(source_bot=source, target_bot=target, skill=skill, code='skill_not_found', applied=False)
    resources = _collect_skill_resources(source_home, parts) if include_resources else []
    result = edit_skill(target, target_home, skill, content, '', dry_run, source=source, overwrite=overwrite)
    if not include_resources:
        return result
    resource_summary = [dict(path=item['path'], size_bytes=item['size_bytes']) for item in resources]
    result['include_resources'] = True
    result['resource_files'] = resource_summary
    result['resource_count'] = len(resource_summary)
    if dry_run or not result.get('applied'):
        result['resources_copied'] = 0
        return result
    with b._profile_write_lock(target_home):
        for item in resources:
            sub_dirs = item['rel_parts'][:-1]
            filename = item['rel_parts'][-1]
            with directory(target_home, *parts, *sub_dirs, create=True) as dest_parent:
                b._atomic_write_text(dest_parent / filename, item['content'], 0o600)
    result['resources_copied'] = len(resources)
    return result


def toggle_bot_skill(bot: str, skill_name: str, enabled: bool, expected_revision: str = '', dry_run: bool = True) -> dict:
    """Enable or disable an installed skill in config without deleting skill files."""
    if type(enabled) is not bool:
        raise b.BridgeError('enabled must be a boolean')
    parts = skill_parts(skill_name)
    name, home = b._profile_home(bot)
    with directory(home, *parts) as parent:
        content = read_text(parent, 'SKILL.md')
    if content is None:
        return dict(bot=name, skill=skill_name, code='skill_not_found', applied=False)

    def update(_name, config):
        before_disabled = _disabled_skills_from_config(config)
        before_enabled = skill_name not in before_disabled
        after_disabled = [item for item in before_disabled if item != skill_name]
        if not enabled:
            after_disabled.append(skill_name)
            after_disabled.sort()
        skills_cfg = config.get('skills')
        if not isinstance(skills_cfg, dict):
            skills_cfg = {}
            config['skills'] = skills_cfg
        skills_cfg['disabled'] = after_disabled
        if isinstance(config.get('disabled_skills'), list):
            config['disabled_skills'] = list(after_disabled)
        return dict(
            skill=skill_name,
            before_enabled=before_enabled,
            after_enabled=enabled,
            disabled_skills=after_disabled,
        )

    return edit_config(bot, expected_revision, dry_run, 'toggle_bot_skill', update)


def delete_bot_skill(bot: str, skill: str, expected_revision: str = '', dry_run: bool = True) -> dict:
    """Preview or delete SKILL.md after saving a restorable copy."""
    validate_edit(expected_revision, dry_run)
    name, home = b._profile_home(bot)
    parts = skill_parts(skill)
    result = dict(bot=name, skill=skill, applied=False)
    with nullcontext() if dry_run else b._profile_write_lock(home):
        with directory(home, *parts) as parent:
            content = read_text(parent, 'SKILL.md')
            if content is None:
                return dict(result, code='skill_not_found')
            revision = skill_revision(content)
            if expected_revision and expected_revision != revision:
                return dict(result, code='revision_conflict', revision=revision)
            if dry_run:
                return dict(result, revision=revision, size_bytes=len(content.encode('utf-8', 'surrogateescape')))
            private_snapshot('skill_revisions', (name, *parts[1:]), revision, {'SKILL.md': content})
            restore_file(parent, 'SKILL.md', None)
        audit(name, 'delete_bot_skill', revision, '')
        return dict(result, applied=True, previous_revision=revision)


def rollback_bot_skill(bot: str, skill: str, target_revision: str = '', expected_revision: str = '',
                       dry_run: bool = True) -> dict:
    """Preview or restore SKILL.md from a saved profile skill revision."""
    validate_edit(expected_revision, dry_run)
    name, home = b._profile_home(bot)
    parts = skill_parts(skill)
    scope = (name, *parts[1:])
    result = dict(bot=name, skill=skill, applied=False)
    with nullcontext() if dry_run else b._profile_write_lock(home):
        target = saved_snapshot('skill_revisions', scope, target_revision, ('SKILL.md',),
                                lambda files: skill_revision(files['SKILL.md']))
        if target is None:
            return dict(result, code='revision_not_found')
        revision, files = target
        content = files['SKILL.md']
        with directory(home, *parts) as parent:
            before = read_text(parent, 'SKILL.md')
            previous = skill_revision(before)
            if expected_revision and expected_revision != previous:
                return dict(result, code='revision_conflict', revision=previous)
            if dry_run:
                return dict(result, before_length=len(before or ''), after_length=len(content),
                            target_revision=revision, revision=previous)
            if previous is not None:
                private_snapshot('skill_revisions', scope, previous, {'SKILL.md': before})
            if parent is not None:
                restore_file(parent, 'SKILL.md', content)
            else:
                with directory(home, *parts, create=True) as parent:
                    restore_file(parent, 'SKILL.md', content)
        audit(name, 'rollback_bot_skill', previous, revision)
        return dict(result, applied=True, target_revision=revision, previous_revision=previous, revision=revision)


def context_file(parent, filename, preview):
    if filename.lower() == 'auth.json' or filename.lower().startswith('.env'):
        return None
    try:
        info = (parent / filename).lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
            return None
        row = dict(name=filename, size_bytes=info.st_size)
        if preview:
            fd = os.open(parent / filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, 'rb') as handle:
                opened = os.fstat(handle.fileno())
                if not os.path.samestat(info, opened) or opened.st_uid != os.getuid() or opened.st_nlink != 1:
                    return None
                row['preview'] = w.redact(handle.read(4096).decode('utf-8', 'replace'))[:300]
        return row
    except OSError:
        return None


def list_bot_context(bot: str) -> dict:
    """Inspect curated profile context and list safe hook and plan files."""
    name, home = b._profile_home(bot)
    result = dict(bot=name, files=[], hooks=[], plans=[])
    with directory(home) as root:
        for filename in ('SOUL.md', 'AGENTS.md'):
            row = context_file(root, filename, preview=True)
            result['files'].append(dict(row, present=True) if row else dict(name=filename, present=False))
        for group in ('hooks', 'plans'):
            try:
                with directory(int(root.name), group) as parent:
                    if parent is None:
                        continue
                    for filename in sorted(os.listdir(parent)):
                        preview = Path(filename).suffix.lower() in {'.md', '.txt', '.yaml', '.json'}
                        row = context_file(parent, filename, preview)
                        if row is not None:
                            result[group].append(row)
            except (ValueError, OSError):
                continue
    return result


def load_config(home):
    try:
        # Read explicitly so dangling links are refused as well.
        config = w.parse_config(read_text(home, 'config.yaml'))
    except (ValueError, OSError):
        raise b.BridgeError('Cannot read profile config') from None
    if not isinstance(config, dict):
        raise b.BridgeError('Invalid profile config')
    return config


def identifier(value):
    return isinstance(value, str) and bool(IDENTIFIER.fullmatch(value))


def toolset_names(value):
    return [w.redact(item) for item in value if identifier(item)] if isinstance(value, list) else []


def mapping(value):
    return value if isinstance(value, dict) else {}


def safe_url(value, *, host_only=False):
    if not isinstance(value, str) or not value:
        return ''
    if any(char.isspace() or ord(char) < 32 for char in value) or any(char in value for char in '\\${}'):
        return '[REDACTED]'
    try:
        url = urlsplit(value)
        if url.scheme not in ('http', 'https') or not url.hostname:
            return '[REDACTED]'
        if host_only:
            return w.redact(url.hostname)
        if url.username is not None or url.password is not None or url.query or url.fragment or '?' in value or '#' in value:
            return '[REDACTED]'
        return w.redact(value)
    except ValueError:
        return '[REDACTED]'


def boolish(value, default):
    if isinstance(value, (bool, int, float)):
        return bool(value)
    if isinstance(value, str):
        value = value.strip().lower()
        if value in ('true', '1', 'yes', 'on'):
            return True
        if value in ('false', '0', 'no', 'off'):
            return False
    return default


def server_summary(server):
    http = bool(server.get('url'))
    command = server.get('command')
    executable = Path(command).name if isinstance(command, str) else ''
    enabled = boolish(server.get('enabled'), True) and not boolish(server.get('disabled'), False)
    return dict(enabled=enabled, transport_type='http' if http else 'stdio',
                url_host_or_command=safe_url(server.get('url'), host_only=True) if http
                else w.redact(executable) if identifier(executable) else '[REDACTED]')


TOOLSET_PLATFORMS = (
    'api_server', 'cron', 'cli', 'desktop', 'acp',
    'telegram', 'discord', 'slack', 'whatsapp', 'signal', 'matrix', 'email',
)
DEFAULT_RUNTIME_PLATFORMS = ('api_server', 'cron', 'cli')


def platform_toolsets_summary(config):
    raw = mapping(config.get('platform_toolsets'))
    return {plat: toolset_names(items) for plat, items in raw.items() if isinstance(plat, str)}


def disabled_toolsets_summary(config):
    agent_cfg = mapping(config.get('agent'))
    merged = toolset_names(agent_cfg.get('disabled_toolsets'))
    for item in toolset_names(config.get('disabled_toolsets')):
        if item not in merged:
            merged.append(item)
    return merged


def list_bot_toolsets(bot: str) -> dict:
    """Read saved toolsets, platform_toolsets, disabled_toolsets, MCP summaries, and gateway discovery."""
    name, home = b._profile_home(bot)
    config = load_config(home)
    servers = {w.redact(key): server_summary(server)
               for key, server in mapping(config.get('mcp_servers')).items()
               if isinstance(key, str) and isinstance(server, dict)}
    result = dict(bot=name, toolsets=toolset_names(config.get('toolsets')),
                  enabled_toolsets=toolset_names(config.get('enabled_toolsets')),
                  platform_toolsets=platform_toolsets_summary(config),
                  disabled_toolsets=disabled_toolsets_summary(config),
                  mcp_servers=servers,
                  discovery_source='local',
                  revision=w.profile_revision(home), observed_at=w.now())
    gw, reason = _gateway_get_json_with_reason(name, home, '/v1/toolsets')
    if gw is not None:
        raw_gw = gw.get('toolsets', gw.get('data', [])) if isinstance(gw, dict) else gw
        if isinstance(raw_gw, (list, dict)):
            result['available_toolsets'] = raw_gw[:200] if isinstance(raw_gw, list) else raw_gw
            result['discovery_source'] = 'local+gateway'
        else:
            reason = 'unexpected_payload'
    if result['discovery_source'] == 'local':
        result['fallback_reason'] = reason or 'unexpected_payload'
    return result


def edit_config(bot, expected_revision, dry_run, action, update):
    validate_edit(expected_revision, dry_run)
    name, home = b._profile_home(bot)
    with nullcontext() if dry_run else b._profile_write_lock(home):
        stale = w.conflict(home, expected_revision)
        if stale:
            return stale
        config = load_config(home)
        result = dict(bot=name, applied=False, revision=w.profile_revision(home), **update(name, config))
        if dry_run or 'code' in result:
            return result
        try:
            yaml = wave3.dump_yaml(config)
        except (ValueError, OSError, KeyError):
            raise b.BridgeError('Cannot serialize profile config') from None
        previous = w.snapshot(home)
        b._atomic_write_text(home / 'config.yaml', yaml, 0o600)
        revision = w.profile_revision(home)
        audit(name, action, previous, revision)
        return dict(result, applied=True, previous_revision=previous, revision=revision)


def set_bot_toolsets(
    bot: str,
    enabled_toolsets: list[str],
    expected_revision: str = '',
    dry_run: bool = True,
    platforms: list[str] | None = None,
    disabled_toolsets: list[str] | None = None,
) -> dict:
    """Preview or replace saved enabled_toolsets, optional platform_toolsets, and agent.disabled_toolsets."""
    if not isinstance(enabled_toolsets, list) or not all(map(identifier, enabled_toolsets)):
        raise b.BridgeError('Invalid enabled_toolsets list')
    resolved_platforms = None
    if platforms is not None:
        if not isinstance(platforms, list) or not platforms or not all(isinstance(p, str) and p.strip() for p in platforms):
            raise b.BridgeError('platforms must be a non-empty list of platform names')
        resolved_platforms = []
        for raw_plat in platforms:
            plat = raw_plat.strip().lower()
            if plat == 'default':
                for item in DEFAULT_RUNTIME_PLATFORMS:
                    if item not in resolved_platforms:
                        resolved_platforms.append(item)
            elif plat in TOOLSET_PLATFORMS:
                if plat not in resolved_platforms:
                    resolved_platforms.append(plat)
            else:
                raise b.BridgeError(f'Unsupported toolset platform: {plat}')
    if disabled_toolsets is not None:
        if not isinstance(disabled_toolsets, list) or not all(map(identifier, disabled_toolsets)):
            raise b.BridgeError('Invalid disabled_toolsets list')

    def update(name, config):
        before = toolset_names(config.get('enabled_toolsets'))
        before_platforms = platform_toolsets_summary(config)
        before_disabled = disabled_toolsets_summary(config)
        config['enabled_toolsets'] = list(enabled_toolsets)
        if resolved_platforms is not None:
            plat_map = config.get('platform_toolsets')
            if not isinstance(plat_map, dict):
                plat_map = {}
                config['platform_toolsets'] = plat_map
            for plat in resolved_platforms:
                plat_map[plat] = list(enabled_toolsets)
        if disabled_toolsets is not None:
            agent_cfg = config.get('agent')
            if not isinstance(agent_cfg, dict):
                agent_cfg = {}
                config['agent'] = agent_cfg
            agent_cfg['disabled_toolsets'] = list(disabled_toolsets)
        out = dict(
            before=before,
            after=toolset_names(enabled_toolsets),
            before_platform_toolsets=before_platforms,
            after_platform_toolsets=platform_toolsets_summary(config),
            before_disabled_toolsets=before_disabled,
            after_disabled_toolsets=disabled_toolsets_summary(config),
        )
        if not dry_run and (resolved_platforms is not None or disabled_toolsets is not None):
            out['gateway_reload_note'] = (
                'Hermes gateway may require reload/profile refresh for updated platform_toolsets '
                'or agent.disabled_toolsets to take effect in new sessions.'
            )
        return out

    return edit_config(bot, expected_revision, dry_run, 'set_bot_toolsets', update)


def attach_readonly_fleet_mcp(
    bot: str,
    allowed_bots: list[str] | None = None,
    server_name: str = 'hermes-bot-hub-ro',
    expected_revision: str = '',
    dry_run: bool = True,
) -> dict:
    """Attach a strictly read-only Hermes Bot Hub MCP server to a bot profile.

    Writes a dedicated policy file granting ONLY tier='read' for the specified fleet bots
    (never operate/admin/bot_creation/provider_credentials) and registers it under mcp_servers.
    """
    if not isinstance(server_name, str) or not identifier(server_name):
        raise b.BridgeError('Invalid MCP server_name')
    if allowed_bots is not None:
        if not isinstance(allowed_bots, list) or not allowed_bots or not all(isinstance(x, str) and b.PROFILE_ID.fullmatch(x.strip().lower()) for x in allowed_bots):
            raise b.BridgeError('allowed_bots must be a non-empty list of valid profile IDs')
        scoped_bots = sorted({x.strip().lower() for x in allowed_bots})
        for member in scoped_bots:
            w.authorize(member, 'read')
    else:
        scoped_bots = sorted(b.wave5.visible_bots())
        if not scoped_bots:
            raise b.BridgeError('No readable bots available to include in read-only fleet policy')

    name, _ = b._profile_home(bot)
    ro_policy_path = b.BASE / f'policy-{name}-ro.json'
    ro_policy = dict(allowed_bots=scoped_bots, allowed_tiers=['read'])
    bridge_script = str(Path(b.__file__).resolve())
    python_exec = str(Path(b.sys.executable).resolve())

    def update(profile_name, config):
        servers = config.get('mcp_servers')
        if not isinstance(servers, dict):
            servers = {}
            config['mcp_servers'] = servers
        existed = server_name in servers
        servers[server_name] = dict(
            command=python_exec,
            args=[bridge_script],
            env=dict(HERMES_BRIDGE_POLICY=str(ro_policy_path)),
            enabled=True,
        )
        if not dry_run:
            b.BASE.mkdir(parents=True, exist_ok=True, mode=0o700)
            b._atomic_write_text(ro_policy_path, json.dumps(ro_policy, indent=2) + '\n', 0o600)
        out = dict(
            server_name=server_name,
            toolset_name=f'mcp-{server_name}',
            already_present=existed,
            readonly_policy_path=str(ro_policy_path),
            allowed_bots=scoped_bots,
            allowed_tiers=['read'],
        )
        if not dry_run:
            out['gateway_reload_note'] = (
                'Restart or reload hermes-gateway so the profile loads the new read-only MCP server.'
            )
        return out

    return edit_config(bot, expected_revision, dry_run, 'attach_readonly_fleet_mcp', update)


def toggle_bot_mcp_server(bot: str, server_name: str, enabled: bool, expected_revision: str = '',
                          dry_run: bool = True) -> dict:
    """Preview or toggle an existing MCP server's enabled flag."""
    if not isinstance(server_name, str) or not server_name.strip() or type(enabled) is not bool:
        raise b.BridgeError('Invalid server name or enabled flag')

    def update(name, config):
        server = mapping(config.get('mcp_servers')).get(server_name)
        if not isinstance(server, dict):
            return dict(code='mcp_server_not_found')
        before = boolish(server.get('enabled'), True)
        server['enabled'] = enabled
        return dict(server_name=w.redact(server_name), before=before, after=enabled,
                    effective_enabled=server_summary(server)['enabled'])

    return edit_config(bot, expected_revision, dry_run, 'toggle_bot_mcp_server', update)


def route_summary(route):
    return {key: w.redact(route[key]) if isinstance(route.get(key), str) else ''
            for key in ('provider', 'model')} | {'base_url': safe_url(route.get('base_url'))}


def fallbacks(config):
    routes = []
    for key in ('fallback_providers', 'fallback_model'):
        value = config.get(key)
        if isinstance(value, dict):
            value = [value]
        if isinstance(value, list):
            routes.extend(route_summary(entry) for entry in value if isinstance(entry, dict))
    return routes


def get_bot_model_routing(bot: str) -> dict:
    """Read the primary, fallback, and auxiliary routes without credentials."""
    name, home = b._profile_home(bot)
    config = load_config(home)
    # config_route is also the projection used by wave1.route.
    try:
        primary = route_summary(w.config_route(config))
    except AttributeError:
        raise b.BridgeError('Invalid primary model route') from None
    auxiliary = {task: route_summary(route) for task, route in mapping(config.get('auxiliary')).items()
                 if isinstance(task, str) and re.fullmatch(r'[a-z0-9_]{1,64}', task) and isinstance(route, dict)}
    if primary.get('provider') and primary.get('model'):
        primary_source = 'pinned'
    elif not primary.get('provider') and not primary.get('model'):
        primary_source = 'inherited'
    else:
        primary_source = 'partial'
    auxiliary_sources = {
        task: ('auto' if route.get('provider', '') in ('', 'auto') and not route.get('model') else 'pinned')
        for task, route in auxiliary.items()
    }
    raw_model = config.get('model') if isinstance(config.get('model'), dict) else {}
    reasoning_effort = raw_model.get('reasoning_effort') or config.get('reasoning_effort') or ''
    service_tier = raw_model.get('service_tier') or config.get('service_tier') or ''
    if not isinstance(reasoning_effort, str):
        reasoning_effort = ''
    if not isinstance(service_tier, str):
        service_tier = ''
    return dict(
        bot=name,
        primary=primary,
        primary_source=primary_source,
        requested_model=primary.get('model') or None,
        actual_model=primary.get('model') or None,
        reasoning_effort=w.redact(reasoning_effort),
        service_tier=w.redact(service_tier),
        fallback_providers=fallbacks(config),
        auxiliary=auxiliary,
        auxiliary_sources=auxiliary_sources,
        subagent_routing=subagent_summary(config),
        revision=w.profile_revision(home),
        gateway_supported=dict(
            reasoning_effort='config_persisted' if reasoning_effort else 'unset',
            service_tier='config_persisted' if service_tier else 'unset',
            source='profile_config',
        ),
    )


def validate_pin(bot, provider, model, base_url):
    w.validate_route(provider, model, base_url)
    if base_url and safe_url(base_url) != base_url:
        raise b.BridgeError('base_url must be an HTTP(S) URL without credentials, query, or fragment')
    if not w.model_allowed(bot, provider, model):
        raise b.BridgeError('Policy denies this provider/model')


def set_bot_fallback_models(bot: str, fallback_providers: list[dict], expected_revision: str = '',
                            dry_run: bool = True) -> dict:
    """Preview or replace the ordered fallback model list."""
    if not isinstance(fallback_providers, list):
        raise b.BridgeError('fallback_providers must be a list')

    def update(name, config):
        for entry in fallback_providers:
            if not isinstance(entry, dict) or set(entry) - {'provider', 'model', 'base_url'}:
                raise b.BridgeError('Fallback entries accept only provider, model, and base_url')
            validate_pin(name, entry.get('provider'), entry.get('model'), entry.get('base_url', ''))
        before = fallbacks(config)
        config['fallback_providers'] = fallback_providers
        # Hermes merges the legacy entries into the active chain.
        config.pop('fallback_model', None)
        return dict(before=before, after=fallbacks(config))

    return edit_config(bot, expected_revision, dry_run, 'set_bot_fallback_models', update)


def set_bot_auxiliary_model(bot: str, task: str, provider: str = 'auto', model: str = '', base_url: str = '',
                            expected_revision: str = '', dry_run: bool = True) -> dict:
    """Preview or apply an auxiliary model pin, or reset the task to auto."""
    if not isinstance(task, str) or not re.fullmatch(r'[a-z0-9_]{1,64}', task):
        raise b.BridgeError('Invalid auxiliary task')

    def update(name, config):
        if (provider, model) == ('auto', ''):
            if base_url != '':
                raise b.BridgeError('Auto routing requires an empty base_url')
        else:
            if isinstance(provider, str) and provider.strip().lower() == 'auto':
                raise b.BridgeError('A pinned route requires a specific provider')
            validate_pin(name, provider, model, base_url)
        tasks = config.get('auxiliary')
        if tasks is None:
            tasks = config['auxiliary'] = {}
        if not isinstance(tasks, dict) or not isinstance(tasks.get(task, {}), dict):
            raise b.BridgeError('Invalid auxiliary config')
        route = tasks.setdefault(task, {})
        before = route_summary(route)
        route.update(provider=provider, model=model, base_url=base_url)
        return dict(task=task, before=before, after=route_summary(route))

    return edit_config(bot, expected_revision, dry_run, 'set_bot_auxiliary_model', update)


# --- Hermes v1.1.2 Hub parity: subagent routing, session search, pending memory, skill reset, plugin catalog ---

SAFE_PLUGIN_NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')
MAX_SESSION_SNIPPET_CHARS = 300
MAX_SESSION_TOTAL_CHARS = 8000
MAX_PLUGIN_INSTALL_FILES = 50
MAX_PLUGIN_FILE_BYTES = 1024 * 1024
MAX_PLUGIN_TOTAL_BYTES = 4 * 1024 * 1024
MAX_PLUGIN_WALK_DEPTH = 5
MAX_PENDING_MEMORY_FILES = 50
MAX_PENDING_MEMORY_FILE_BYTES = 256 * 1024
PENDING_SECRET_PATTERNS = (
    re.compile(r'\bsk-[A-Za-z0-9_-]{16,}\b'),
    re.compile(r'\bghp_[A-Za-z0-9]{20,}\b'),
    re.compile(r'\bAKIA[0-9A-Z]{16}\b'),
    re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----'),
    re.compile(r'\bBearer\s+[A-Za-z0-9._-]{20,}'),
)


def _content_has_secret(text: str) -> bool:
    if not isinstance(text, str):
        return False
    return any(pat.search(text) for pat in PENDING_SECRET_PATTERNS)


def _is_safe_path_within(root: Path, candidate: Path) -> bool:
    """Return True iff candidate has no symlink components under root and resolves inside root."""
    try:
        resolved_root = root.resolve()
        rel = candidate.relative_to(root)
    except (OSError, ValueError):
        return False
    cur = root
    if cur.is_symlink():
        return False
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            return False
    try:
        resolved = candidate.resolve()
    except OSError:
        return False
    return resolved == resolved_root or resolved_root in resolved.parents


def subagent_summary(config):
    sub = mapping(config.get('subagents')) if isinstance(config, dict) else {}
    max_c = sub.get('max_concurrent')
    max_t = sub.get('max_turns')
    return dict(
        provider=w.redact(sub.get('provider') or ''),
        model=w.redact(sub.get('model') or ''),
        reasoning_effort=w.redact(sub.get('reasoning_effort') or ''),
        max_concurrent=max_c if type(max_c) is int else None,
        max_turns=max_t if type(max_t) is int else None,
    )


def set_bot_subagent_config(
    bot: str,
    provider: str | None = None,
    model: str | None = None,
    reasoning_effort: str | None = None,
    max_concurrent: int | None = None,
    max_turns: int | None = None,
    expected_revision: str = '',
    dry_run: bool = True,
) -> dict:
    """Preview or update subagent routing and concurrency/turn limits in config.yaml."""
    if all(v is None for v in (provider, model, reasoning_effort, max_concurrent, max_turns)):
        raise b.BridgeError('At least one subagent setting must be provided')
    if provider is not None and not isinstance(provider, str):
        raise b.BridgeError('provider must be a string')
    if model is not None and not isinstance(model, str):
        raise b.BridgeError('model must be a string')
    clean_provider = provider.strip() if provider is not None else None
    clean_model = model.strip() if model is not None else None
    if max_concurrent is not None and (type(max_concurrent) is not int or not (1 <= max_concurrent <= 16)):
        raise b.BridgeError('max_concurrent must be an integer between 1 and 16')
    if max_turns is not None and (type(max_turns) is not int or not (1 <= max_turns <= 200)):
        raise b.BridgeError('max_turns must be an integer between 1 and 200')
    validated_effort = None
    if reasoning_effort is not None:
        validated_effort = b._validate_reasoning_effort(reasoning_effort)

    def update(name, config):
        sub = config.get('subagents')
        if sub is None:
            sub = config['subagents'] = {}
        if not isinstance(sub, dict):
            raise b.BridgeError('Invalid subagents config')
        before = subagent_summary(config)
        eff_provider = clean_provider if clean_provider is not None else (sub.get('provider') or '')
        eff_model = clean_model if clean_model is not None else (sub.get('model') or '')
        if (clean_provider is not None or clean_model is not None) and (eff_provider or eff_model):
            if eff_provider and eff_model:
                validate_pin(name, eff_provider, eff_model, '')
            else:
                w.validate_route(eff_provider, eff_model, '')
        if clean_provider is not None:
            if clean_provider == '':
                sub.pop('provider', None)
            else:
                sub['provider'] = clean_provider
        if clean_model is not None:
            if clean_model == '':
                sub.pop('model', None)
            else:
                sub['model'] = clean_model
        if validated_effort is not None:
            if validated_effort == '':
                sub.pop('reasoning_effort', None)
            else:
                sub['reasoning_effort'] = validated_effort
        if max_concurrent is not None:
            sub['max_concurrent'] = max_concurrent
        if max_turns is not None:
            sub['max_turns'] = max_turns
        return dict(before=before, after=subagent_summary(config))

    return edit_config(bot, expected_revision, dry_run, 'set_bot_subagent_config', update)


def _fts5_safe_query(query: str) -> str:
    tokens = [tok.replace('"', '""') for tok in re.findall(r'\S+', query.strip())[:12]]
    if not tokens:
        return ''
    return ' '.join(f'"{t}"' for t in tokens)


def _clip_snippet(text: str, query: str) -> str:
    if not isinstance(text, str):
        return ''
    if len(text) > 16_000:
        qlow = query.strip().lower()
        idx_raw = text.lower().find(qlow) if qlow else -1
        if idx_raw >= 0:
            wstart = max(0, idx_raw - 400)
            text = text[wstart:wstart + 2000]
        else:
            text = text[:2000]
    cleaned = ' '.join(text.split())
    if len(cleaned) <= MAX_SESSION_SNIPPET_CHARS:
        return cleaned
    idx = cleaned.lower().find(query.strip().lower())
    if idx < 0:
        return cleaned[:MAX_SESSION_SNIPPET_CHARS - 3] + '...'
    start = max(0, idx - 80)
    end = min(len(cleaned), start + MAX_SESSION_SNIPPET_CHARS - 6)
    prefix = '...' if start > 0 else ''
    suffix = '...' if end < len(cleaned) else ''
    return prefix + cleaned[start:end] + suffix


def search_bot_sessions(bot: str, query: str, limit: int = 10, include_archived: bool = False) -> dict:
    """Read-only FTS5 cross-session search across state.db with LIKE fallback."""
    if not isinstance(query, str) or not query.strip() or len(query) > 500 or '\x00' in query:
        raise b.BridgeError('query must be a non-empty string up to 500 characters')
    if type(limit) is not int or not (1 <= limit <= 50):
        raise b.BridgeError('limit must be an integer between 1 and 50')
    if type(include_archived) is not bool:
        raise b.BridgeError('include_archived must be a boolean')
    name, home = b._profile_home(bot)
    db_path = home / 'state.db'
    if not db_path.is_file():
        return dict(
            bot=name,
            query=w.redact(query),
            results=[],
            count=0,
            limit=limit,
            include_archived=include_archived,
            search_mode='none',
            truncated=False,
            observed_at=w.now(),
        )
    rows = []
    search_mode = 'like'
    truncated = False
    with b._read_sqlite(db_path, allow_closed_wal=True) as db:
        tables = {
            r[0]: (r[1] or '')
            for r in db.execute("SELECT name, sql FROM sqlite_master WHERE type IN ('table', 'view')").fetchall()
        }
        if 'messages' not in tables:
            return dict(
                bot=name,
                query=w.redact(query),
                results=[],
                count=0,
                limit=limit,
                include_archived=include_archived,
                search_mode='none',
                truncated=False,
                observed_at=w.now(),
            )
        msg_cols = {r[1] for r in db.execute('PRAGMA table_info(messages)').fetchall()}
        id_col = 'm.id' if 'id' in msg_cols else 'm.rowid'
        ts_expr = 'm.timestamp' if 'timestamp' in msg_cols else ('m.created_at' if 'created_at' in msg_cols else "''")
        role_expr = 'm.role' if 'role' in msg_cols else "''"
        archive_join = ''
        archive_where = ''
        if not include_archived and 'sessions' in tables:
            sess_cols = {r[1] for r in db.execute('PRAGMA table_info(sessions)').fetchall()}
            if 'archived' in sess_cols:
                archive_join = ' LEFT JOIN sessions s ON s.id = m.session_id '
                archive_where = ' AND COALESCE(s.archived, 0) = 0 '
            elif 'status' in sess_cols:
                archive_join = ' LEFT JOIN sessions s ON s.id = m.session_id '
                archive_where = " AND COALESCE(lower(s.status), 'active') != 'archived' "

        fts_table = None
        for tname in ('messages_fts', 'sessions_fts'):
            if tname in tables and 'fts5' in tables[tname].lower():
                fts_table = tname
                break
        if fts_table is None:
            for tname, tsql in tables.items():
                if 'fts5' in tsql.lower() and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', tname):
                    fts_table = tname
                    break

        fts_ok = False
        if fts_table is not None:
            fts_q = _fts5_safe_query(query)
            if fts_q:
                try:
                    fts_cols = {r[1] for r in db.execute(f'PRAGMA table_info({fts_table})').fetchall()}
                    if fts_table == 'messages_fts' or 'content' in fts_cols:
                        sql = (
                            f"SELECT m.session_id, {role_expr} AS role, {ts_expr} AS ts, m.content "
                            f"FROM {fts_table} "
                            f"JOIN messages m ON {id_col} = {fts_table}.rowid "
                            f"{archive_join} "
                            f"WHERE {fts_table} MATCH ? {archive_where} "
                            f"ORDER BY bm25({fts_table}), {id_col} DESC LIMIT ?"
                        )
                        rows = db.execute(sql, (fts_q, limit + 1)).fetchall()
                        search_mode = 'fts5'
                        fts_ok = True
                except Exception:
                    fts_ok = False

        if not fts_ok:
            escaped = query.strip().replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')
            sql = (
                f"SELECT m.session_id, {role_expr} AS role, {ts_expr} AS ts, m.content "
                f"FROM messages m {archive_join} "
                f"WHERE m.content LIKE ? ESCAPE '\\' {archive_where} "
                f"ORDER BY {id_col} DESC LIMIT ?"
            )
            rows = db.execute(sql, (f'%{escaped}%', limit + 1)).fetchall()
            search_mode = 'like'

    if len(rows) > limit:
        truncated = True
        rows = rows[:limit]
    results = []
    budget = MAX_SESSION_TOTAL_CHARS
    for r in rows:
        sid = w.redact(str(r[0] or ''))
        role = w.redact(str(r[1] or ''))
        ts = w.redact(str(r[2] or '')) if r[2] is not None else ''
        snippet = w.redact(_clip_snippet(str(r[3] or ''), query))
        if len(snippet) > budget:
            truncated = True
            break
        budget -= len(snippet)
        results.append(dict(
            session_id=sid,
            role=role,
            timestamp=ts,
            snippet=snippet,
            match_source=search_mode,
        ))
    return dict(
        bot=name,
        query=w.redact(query),
        results=results,
        count=len(results),
        limit=limit,
        include_archived=include_archived,
        search_mode=search_mode,
        truncated=truncated,
        observed_at=w.now(),
    )


def _pending_memory_files(home):
    found = []
    for folder_name in ('memories', 'memory'):
        folder = home / folder_name
        if not folder.is_dir() or folder.is_symlink():
            continue
        for entry in sorted(folder.iterdir()):
            if entry.is_symlink() or not entry.is_file():
                continue
            if entry.name == 'pending_memory.json' or (entry.name.startswith('pending') and entry.name.endswith('.json')):
                try:
                    if entry.stat().st_size > MAX_PENDING_MEMORY_FILE_BYTES:
                        continue
                except OSError:
                    continue
                found.append(entry)
                if len(found) >= MAX_PENDING_MEMORY_FILES:
                    return found
    return found


def _load_pending_memory_items(home):
    items = []
    for path in _pending_memory_files(home):
        try:
            raw = path.read_text(encoding='utf-8')
            data = json.loads(raw)
        except (OSError, ValueError):
            continue
        if isinstance(data, list):
            raw_list = data
            container = 'list'
            wrapper_key = None
        elif isinstance(data, dict):
            if isinstance(data.get('items'), list):
                raw_list = data['items']
                container = 'dict'
                wrapper_key = 'items'
            elif isinstance(data.get('pending'), list):
                raw_list = data['pending']
                container = 'dict'
                wrapper_key = 'pending'
            elif data.get('content') is not None:
                raw_list = [data]
                container = 'single'
                wrapper_key = None
            else:
                continue
        else:
            continue
        for idx, entry in enumerate(raw_list):
            if not isinstance(entry, dict):
                continue
            item_id = str(entry.get('id') or entry.get('item_id') or f'{path.stem}-{idx}')
            target = entry.get('target') or 'MEMORY.md'
            if target not in MEMORY_FILES:
                target = 'MEMORY.md'
            content = str(entry.get('content') or entry.get('text') or '')
            items.append(dict(
                id=item_id,
                target=target,
                content=content,
                reason=str(entry.get('reason') or ''),
                created_at=str(entry.get('created_at') or ''),
                source_file=path.name,
                _path=path,
                _container=container,
                _wrapper_key=wrapper_key,
                _raw_data=data,
                _raw_index=idx,
            ))
    return items


def _remove_pending_item(match):
    path = match['_path']
    if path.is_symlink():
        raise b.BridgeError('Refusing symlink pending memory file')
    container = match['_container']
    raw_data = match['_raw_data']
    idx = match['_raw_index']
    if container == 'single':
        path.unlink(missing_ok=True)
        return
    if container == 'list':
        remaining = [item for i, item in enumerate(raw_data) if i != idx]
        if not remaining:
            path.unlink(missing_ok=True)
        else:
            b._atomic_write_text(path, json.dumps(remaining, indent=2) + '\n', 0o600)
        return
    key = match['_wrapper_key']
    updated = dict(raw_data)
    updated[key] = [item for i, item in enumerate(raw_data[key]) if i != idx]
    if not updated[key]:
        path.unlink(missing_ok=True)
    else:
        b._atomic_write_text(path, json.dumps(updated, indent=2) + '\n', 0o600)


def review_pending_memory(bot: str, action: str = 'list', item_id: str | None = None, dry_run: bool = True) -> dict:
    """List, approve, or reject queued pending memory entries safely."""
    if action not in ('list', 'approve', 'reject'):
        raise b.BridgeError("action must be 'list', 'approve', or 'reject'")
    if type(dry_run) is not bool:
        raise b.BridgeError('dry_run must be a boolean')
    if action in ('approve', 'reject'):
        if not isinstance(item_id, str) or not item_id.strip() or len(item_id) > 128 or any(ord(c) < 32 for c in item_id):
            raise b.BridgeError('item_id is required for approve/reject')
        item_id = item_id.strip()
    name, home = b._profile_home(bot)

    def _public_item(it):
        return dict(
            id=w.redact(it['id']),
            target=it['target'],
            content=w.redact(it['content'][:2000]),
            reason=w.redact(it['reason'][:300]),
            created_at=w.redact(it['created_at']),
            source_file=it['source_file'],
        )

    if action == 'list':
        all_items = _load_pending_memory_items(home)
        shown = [_public_item(it) for it in all_items[:50]]
        return dict(
            bot=name,
            action='list',
            items=shown,
            count=len(shown),
            total=len(all_items),
            truncated=len(all_items) > 50,
            observed_at=w.now(),
        )

    with nullcontext() if dry_run else b._profile_write_lock(home):
        all_items = _load_pending_memory_items(home)
        match = next((it for it in all_items if it['id'] == item_id), None)
        if match is None:
            return dict(
                bot=name,
                action=action,
                item_id=item_id,
                code='pending_item_not_found',
                error='Pending memory item not found',
                applied=False,
            )
        if dry_run:
            return dict(
                bot=name,
                action=action,
                item_id=item_id,
                target=match['target'],
                item=_public_item(match),
                applied=False,
            )
        if action == 'reject':
            _remove_pending_item(match)
            w.record_audit(name, 'review_pending_memory:reject', 'operate', outcome='success')
            return dict(bot=name, action='reject', item_id=item_id, target=match['target'], applied=True)
        # approve
        validate_content(match['content'], allow_empty=False)
        if _content_has_secret(match['content']):
            return dict(
                bot=name,
                action='approve',
                item_id=item_id,
                target=match['target'],
                code='secret_content_refused',
                error='Refusing to approve pending memory entry containing a secret/token pattern',
                applied=False,
            )
        target = match['target']
        with directory(home, 'memories') as parent:
            files = memory_files(parent)
            previous = w.revision_for(files)
            private_snapshot('memory_revisions', (name,), previous, files)
            existing = files.get(target) or ''
            if not existing or existing.endswith('\n\n'):
                sep = ''
            elif existing.endswith('\n'):
                sep = '\n'
            else:
                sep = '\n\n'
            new_content = existing + sep + match['content'].strip() + '\n'
            if parent is None:
                with directory(home, 'memories', create=True) as new_parent:
                    b._atomic_write_text(new_parent / target, new_content, 0o600)
            else:
                os.chmod(parent, 0o700)
                b._atomic_write_text(parent / target, new_content, 0o600)
            files[target] = new_content
            after_rev = w.revision_for(files)
        _remove_pending_item(match)
        audit(name, 'review_pending_memory:approve', previous, after_rev)
        return dict(
            bot=name,
            action='approve',
            item_id=item_id,
            target=target,
            applied=True,
            previous_revision=previous,
            memory_revision=after_rev,
        )


def reset_bot_skills(bot: str, skill_name: str | None = None, dry_run: bool = True) -> dict:
    """Preview or reset stuck bundled skills and corrupted disabled_skills overrides."""
    if type(dry_run) is not bool:
        raise b.BridgeError('dry_run must be a boolean')
    target_skill = None
    if skill_name is not None:
        if not isinstance(skill_name, str) or not skill_name.strip():
            raise b.BridgeError('Invalid skill_name')
        skill_parts(skill_name.strip())
        target_skill = skill_name.strip()
    name, home = b._profile_home(bot)
    with nullcontext() if dry_run else b._profile_write_lock(home):
        config = load_config(home)
        before_disabled = _disabled_skills_from_config(config)
        skills_cfg = config.get('skills')
        corrupted = (
            (skills_cfg is not None and not isinstance(skills_cfg, dict))
            or (isinstance(skills_cfg, dict) and 'disabled' in skills_cfg and not isinstance(skills_cfg.get('disabled'), list))
            or (isinstance(skills_cfg, dict) and 'disabled_skills' in skills_cfg and not isinstance(skills_cfg.get('disabled_skills'), list))
            or ('disabled_skills' in config and not isinstance(config.get('disabled_skills'), list))
        )
        if target_skill is not None:
            after_disabled = [s for s in before_disabled if s != target_skill]
            cleared = [s for s in before_disabled if s == target_skill]
        else:
            after_disabled = []
            cleared = list(before_disabled)

        marker_paths = []
        skills_dir = home / 'skills'
        if skills_dir.is_dir() and not skills_dir.is_symlink():
            if target_skill is not None:
                cand = skills_dir / target_skill / '.disabled'
                if _is_safe_path_within(skills_dir, cand) and cand.is_file():
                    marker_paths.append(cand)
            else:
                for p in skills_dir.rglob('.disabled'):
                    if _is_safe_path_within(skills_dir, p) and p.is_file():
                        marker_paths.append(p)

        result = dict(
            bot=name,
            skill_name=target_skill,
            before_disabled=before_disabled,
            after_disabled=after_disabled,
            cleared_skills=cleared,
            corrupted_override_repaired=corrupted,
            cleared_markers=[str(p.relative_to(home)) for p in marker_paths],
            revision=w.profile_revision(home),
            applied=False,
        )
        if dry_run:
            return result
        previous = w.snapshot(home)
        if not isinstance(config.get('skills'), dict):
            config['skills'] = {}
        config['skills']['disabled'] = list(after_disabled)
        if 'disabled_skills' in config['skills']:
            config['skills']['disabled_skills'] = list(after_disabled)
        config.pop('disabled_skills', None)
        b._atomic_write_text(home / 'config.yaml', wave3.dump_yaml(config), 0o600)
        for mp in marker_paths:
            mp.unlink(missing_ok=True)
        revision = w.profile_revision(home)
        audit(name, 'reset_bot_skills', previous, revision)
        return dict(result, applied=True, previous_revision=previous, revision=revision)


def _plugin_catalog_roots():
    roots = []
    env_dir = os.environ.get('HERMES_PLUGIN_CATALOG_DIR')
    if env_dir:
        roots.append(Path(env_dir))
    roots.extend([
        b.HERMES_AGENT / 'plugin-catalog',
        b.HOME / '.hermes' / 'plugin-catalog',
        Path(__file__).resolve().parent / 'plugin-catalog',
    ])
    seen = set()
    existing = []
    for r in roots:
        try:
            resolved = r.resolve()
        except OSError:
            continue
        if resolved in seen or not resolved.is_dir():
            continue
        seen.add(resolved)
        existing.append(resolved)
    return existing


def _parse_plugin_manifest(plugin_dir: Path):
    name = plugin_dir.name
    meta = dict(name=name, category='general', description='', version='', tags=[])
    for fname in ('plugin.json', 'manifest.json'):
        fpath = plugin_dir / fname
        if fpath.is_file() and not fpath.is_symlink() and fpath.stat().st_size <= 64 * 1024:
            try:
                data = json.loads(fpath.read_text(encoding='utf-8'))
                if isinstance(data, dict):
                    meta['name'] = str(data.get('name') or name)
                    meta['category'] = str(data.get('category') or 'general')
                    meta['description'] = str(data.get('description') or '')
                    meta['version'] = str(data.get('version') or '')
                    if isinstance(data.get('tags'), list):
                        meta['tags'] = [str(t) for t in data['tags'][:10]]
                    return meta
            except (OSError, ValueError):
                pass
    for fname in ('plugin.yaml', 'plugin.yml'):
        fpath = plugin_dir / fname
        if fpath.is_file() and not fpath.is_symlink() and fpath.stat().st_size <= 64 * 1024:
            try:
                raw = fpath.read_text(encoding='utf-8')
                if _pyyaml is not None:
                    data = _pyyaml.safe_load(raw)
                else:
                    data = {}
                    for line in raw.splitlines():
                        if ':' in line and not line.lstrip().startswith('#'):
                            k, v = line.split(':', 1)
                            data[k.strip()] = _yaml_scalar(v)
                if isinstance(data, dict):
                    meta['name'] = str(data.get('name') or name)
                    meta['category'] = str(data.get('category') or 'general')
                    meta['description'] = str(data.get('description') or '')
                    meta['version'] = str(data.get('version') or '')
                    return meta
            except Exception:
                pass
    readme = plugin_dir / 'README.md'
    if readme.is_file() and not readme.is_symlink() and readme.stat().st_size <= 64 * 1024:
        try:
            for line in readme.read_text(encoding='utf-8').splitlines():
                s = line.strip().lstrip('#').strip()
                if s:
                    meta['description'] = s[:200]
                    break
        except OSError:
            pass
    return meta


def _scan_plugin_catalog():
    roots = _plugin_catalog_roots()
    if not roots:
        return [], False
    entries = []
    seen_names = set()
    for root in roots:
        for child in sorted(root.iterdir()):
            if child.is_symlink() or not child.is_dir() or child.name.startswith('.'):
                continue
            if not SAFE_PLUGIN_NAME_RE.fullmatch(child.name):
                continue
            if child.name in seen_names:
                continue
            seen_names.add(child.name)
            meta = _parse_plugin_manifest(child)
            meta['id'] = child.name
            meta['source'] = str(root)
            meta['_dir'] = child
            entries.append(meta)
    return entries, True


def search_plugin_catalog(query: str = '', category: str | None = None, limit: int = 20) -> dict:
    """Search the local Hermes plugin-catalog/ directory (read-only)."""
    if not isinstance(query, str) or len(query) > 200:
        raise b.BridgeError('query must be a string up to 200 characters')
    if category is not None and (not isinstance(category, str) or len(category) > 64):
        raise b.BridgeError('category must be a string up to 64 characters')
    if type(limit) is not int or not (1 <= limit <= 100):
        raise b.BridgeError('limit must be an integer between 1 and 100')
    entries, available = _scan_plugin_catalog()
    if not available:
        return dict(
            catalog_available=False,
            query=w.redact(query),
            category=category,
            plugins=[],
            count=0,
            total=0,
            note='No local plugin-catalog/ directory found on this host',
            observed_at=w.now(),
        )
    q = query.strip().lower()
    cat = category.strip().lower() if category else None
    matched = []
    for e in entries:
        if cat and e['category'].lower() != cat:
            continue
        haystack = ' '.join([e['id'], e['name'], e['description'], e['category'], ' '.join(e.get('tags', []))]).lower()
        if q and q not in haystack:
            continue
        matched.append(dict(
            id=e['id'],
            name=w.redact(e['name']),
            category=w.redact(e['category']),
            description=w.redact(e['description'][:300]),
            version=w.redact(e['version']),
            tags=w.redact(e.get('tags', [])),
        ))
    return dict(
        catalog_available=True,
        query=w.redact(query),
        category=category,
        plugins=matched[:limit],
        count=min(len(matched), limit),
        total=len(matched),
        truncated=len(matched) > limit,
        observed_at=w.now(),
    )


def _collect_safe_plugin_files(source_dir: Path):
    files = []
    total_bytes = 0
    resolved_src = source_dir.resolve()
    for root, dirs, filenames in os.walk(source_dir, followlinks=False):
        rel_root = Path(root).relative_to(source_dir)
        depth = len(rel_root.parts)
        if depth >= MAX_PLUGIN_WALK_DEPTH:
            dirs[:] = []
        else:
            dirs[:] = sorted(
                d for d in dirs
                if not d.startswith('.')
                and not FORBIDDEN_RESOURCE_NAME_RE.search(d)
                and not (Path(root) / d).is_symlink()
            )
        for fname in sorted(filenames):
            if fname.startswith('.'):
                continue
            fpath = Path(root) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            if FORBIDDEN_RESOURCE_NAME_RE.search(fname):
                continue
            if not _is_safe_path_within(source_dir, fpath) or resolved_src not in fpath.resolve().parents:
                continue
            if len(files) >= MAX_PLUGIN_INSTALL_FILES:
                raise b.BridgeError('Plugin package exceeds file count limit')
            size = fpath.stat().st_size
            if size > MAX_PLUGIN_FILE_BYTES:
                raise b.BridgeError(f'Plugin file exceeds size limit: {fname}')
            total_bytes += size
            if total_bytes > MAX_PLUGIN_TOTAL_BYTES:
                raise b.BridgeError('Plugin package exceeds total size limit')
            rel = fpath.relative_to(source_dir)
            files.append((rel, fpath.read_bytes()))
    return files


def install_bot_plugin(bot: str, plugin_name: str, dry_run: bool = True) -> dict:
    """Safely preview or install a static plugin from the local plugin catalog without executing code."""
    if type(dry_run) is not bool:
        raise b.BridgeError('dry_run must be a boolean')
    if not isinstance(plugin_name, str) or not SAFE_PLUGIN_NAME_RE.fullmatch(plugin_name.strip()):
        raise b.BridgeError('Invalid plugin_name')
    pid = plugin_name.strip()
    name, home = b._profile_home(bot)
    entries, available = _scan_plugin_catalog()
    if not available:
        return dict(
            bot=name,
            plugin_name=pid,
            code='catalog_unavailable',
            error='No local plugin-catalog/ directory found on this host',
            applied=False,
        )
    match = next((e for e in entries if e['id'] == pid or e['name'] == pid), None)
    if match is None:
        return dict(
            bot=name,
            plugin_name=pid,
            code='plugin_not_found',
            error=f'Plugin {pid!r} not found in local plugin catalog',
            applied=False,
        )
    files = _collect_safe_plugin_files(match['_dir'])
    target_dir = home / 'plugins' / match['id']
    manifest_summary = dict(
        id=match['id'],
        name=w.redact(match['name']),
        category=w.redact(match['category']),
        version=w.redact(match['version']),
        description=w.redact(match['description'][:300]),
    )
    if dry_run:
        return dict(
            bot=name,
            plugin_name=match['id'],
            manifest=manifest_summary,
            file_count=len(files),
            files=[str(rel) for rel, _ in files[:25]],
            target_dir=str(target_dir),
            will_register_in_config=True,
            applied=False,
        )
    with b._profile_write_lock(home):
        plugins_root = home / 'plugins'
        if plugins_root.is_symlink() or (plugins_root.exists() and not plugins_root.is_dir()):
            raise b.BridgeError('Refusing untrusted plugins directory')
        plugins_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not _is_safe_path_within(plugins_root, target_dir):
            raise b.BridgeError('Refusing symlinked plugin target directory')
        previous = w.snapshot(home)
        target_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        for rel, data in files:
            dest = target_dir / rel
            if not _is_safe_path_within(target_dir, dest):
                raise b.BridgeError(f'Refusing unsafe plugin destination path: {rel}')
            dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            tmp_path = dest.parent / f'.{dest.name}.{os.getpid()}.tmp'
            fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_NOFOLLOW', 0), 0o600)
            try:
                os.write(fd, data)
            finally:
                os.close(fd)
            os.replace(tmp_path, dest)
        config = load_config(home)
        plugins_cfg = config.get('plugins')
        if not isinstance(plugins_cfg, dict):
            plugins_cfg = config['plugins'] = {}
        enabled = plugins_cfg.get('enabled')
        if not isinstance(enabled, list):
            enabled = []
        if match['id'] not in enabled:
            enabled.append(match['id'])
        plugins_cfg['enabled'] = enabled
        disabled = plugins_cfg.get('disabled')
        if isinstance(disabled, list) and match['id'] in disabled:
            plugins_cfg['disabled'] = [d for d in disabled if d != match['id']]
        b._atomic_write_text(home / 'config.yaml', wave3.dump_yaml(config), 0o600)
        revision = w.profile_revision(home)
        audit(name, 'install_bot_plugin', previous, revision)
    return dict(
        bot=name,
        plugin_name=match['id'],
        manifest=manifest_summary,
        file_count=len(files),
        installed_dir=str(target_dir),
        applied=True,
        previous_revision=previous,
        revision=revision,
    )
