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


def upsert_bot_skill(bot: str, skill: str, content: str, expected_revision: str = '', dry_run: bool = True) -> dict:
    """Preview or write one skill document."""
    validate_edit(expected_revision, dry_run)
    name, home = b._profile_home(bot)
    return edit_skill(name, home, skill, content, expected_revision, dry_run)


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
