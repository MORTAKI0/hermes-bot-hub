"""Governed profile memory, skills, toolsets, and model routing."""
from contextlib import contextmanager, nullcontext
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from urllib.parse import urlsplit

import wave1 as w
import wave3

b = None
SKILL_PATH_RE = re.compile(r'[a-z0-9][a-z0-9_-]{0,63}(?:/[a-z0-9][a-z0-9_-]{0,63})?')
IDENTIFIER = re.compile(r'[A-Za-z0-9._:-]+')
MEMORY_FILES = ('MEMORY.md', 'USER.md')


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

    with directory(home, 'skills') as root:
        if root is not None:
            visit(root)
    matched = [row for row in rows if not query or any(
        query in row.get(field, '').casefold() for field in ('skill', 'name', 'description'))]
    skills = matched[:limit] if limit else matched
    return dict(bot=name, skills=skills, total_matched=len(matched),
                truncated=len(matched) > len(skills), observed_at=w.now())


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


def copy_bot_skill(source_bot: str, target_bot: str, skill: str, overwrite: bool = False, dry_run: bool = True) -> dict:
    """Copy only SKILL.md from an authorized source to an authorized destination."""
    validate_edit('', dry_run)
    if type(overwrite) is not bool:
        raise b.BridgeError('overwrite must be a boolean')
    # Check both scopes before profile discovery, including direct calls to this function.
    for bot, tier in ((source_bot, 'read'), (target_bot, 'operate')):
        if not isinstance(bot, str) or not b.PROFILE_ID.fullmatch(bot.strip().lower()):
            raise b.BridgeError('Invalid bot name')
        w.authorize(bot.strip().lower(), tier)
    source, source_home = b._profile_home(source_bot)
    target, target_home = b._profile_home(target_bot)
    with directory(source_home, *skill_parts(skill)) as parent:
        content = read_text(parent, 'SKILL.md')
    if content is None:
        return dict(source_bot=source, target_bot=target, skill=skill, code='skill_not_found', applied=False)
    return edit_skill(target, target_home, skill, content, '', dry_run, source=source, overwrite=overwrite)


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


def list_bot_toolsets(bot: str) -> dict:
    """Read saved toolsets and credential-free MCP server summaries."""
    name, home = b._profile_home(bot)
    config = load_config(home)
    servers = {w.redact(key): server_summary(server)
               for key, server in mapping(config.get('mcp_servers')).items()
               if isinstance(key, str) and isinstance(server, dict)}
    return dict(bot=name, toolsets=toolset_names(config.get('toolsets')),
                enabled_toolsets=toolset_names(config.get('enabled_toolsets')), mcp_servers=servers,
                revision=w.profile_revision(home), observed_at=w.now())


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


def set_bot_toolsets(bot: str, enabled_toolsets: list[str], expected_revision: str = '', dry_run: bool = True) -> dict:
    """Preview or replace the saved enabled_toolsets list."""
    if not isinstance(enabled_toolsets, list) or not all(map(identifier, enabled_toolsets)):
        raise b.BridgeError('Invalid enabled_toolsets list')

    def update(name, config):
        before = toolset_names(config.get('enabled_toolsets'))
        config['enabled_toolsets'] = enabled_toolsets
        return dict(before=before, after=toolset_names(enabled_toolsets))

    return edit_config(bot, expected_revision, dry_run, 'set_bot_toolsets', update)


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
    return dict(bot=name, primary=primary, fallback_providers=fallbacks(config), auxiliary=auxiliary,
                revision=w.profile_revision(home))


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
