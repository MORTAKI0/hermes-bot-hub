"""Portable, versioned workflow recipe manifests and disabled-draft imports.

A workflow recipe packages only the authored role, SKILL.md documents, routine
definitions, and connector requirement metadata. Credentials, provider auth,
memory, state databases, conversations, and chat history are never read or
written by this module. Export is read-only; import preview is no-write and
apply creates an isolated, parked, disabled draft profile.
"""
from __future__ import annotations

from pathlib import Path
import hashlib
import json
import os
import re
import stat
import tempfile

import config_bundles
import mcp_connectors
import wave1 as w
import wave3
import wave6

b = None

MANIFEST_VERSION = 1
FORMAT = 'hermes-workflow-recipe'

MAX_TITLE_CHARS = 64
MAX_DESCRIPTION_CHARS = 10000
MAX_SOUL_CHARS = 200000
MAX_RECIPE_NAME_CHARS = 100
MAX_SKILLS = 100
MAX_ROUTINES = 100
MAX_CONNECTORS = 100
MAX_SKILL_CONTENT = 200000
MAX_ROUTINE_PROMPT = 12000
MAX_SKILL_FILE_BYTES = 1024 * 1024
MAX_METADATA_BYTES = 1024 * 1024
MAX_METADATA_NODES = 100000
MAX_METADATA_DEPTH = 20
MAX_RECIPE_BYTES = 4 * 1024 * 1024
MAX_NODES = 12000
MAX_DEPTH = 12
MAX_STRING = 300000
MAX_SKILL_WALK = 2000
MAX_PATTERNS = 200
MAX_REFS = 200
MAX_REF_NAME_CHARS = 64
MAX_PATTERN_CHARS = 128
MAX_RECENT_WARNINGS = 20

TOP_KEYS = frozenset({'manifest_version', 'format', 'recipe', 'recipe_digest', 'policy_active'})
RECIPE_KEYS = frozenset({'name', 'role', 'skills', 'routines', 'connector_requirements'})
ROLE_KEYS = frozenset({'title', 'description', 'soul'})
SKILL_KEYS = frozenset({'name', 'content'})
ROUTINE_KEYS = frozenset({
    'id', 'name', 'schedule', 'prompt', 'deliver', 'timezone', 'provider', 'model',
    'enabled', 'paused', 'skills', 'reasoning_effort', 'context_from', 'repeat',
})
CONNECTOR_KEYS = frozenset({
    'name', 'transport_type', 'requires_auth', 'credential_ref_names',
    'tools_include', 'tools_exclude', 'restricted', 'output_surface',
})
CONNECTOR_NAME_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z')
REF_NAME_RE = re.compile(r'[A-Za-z_][A-Za-z0-9_]{0,63}\Z')
JOB_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z')
HEX_DIGEST_RE = re.compile(r'[a-f0-9]{64}\Z')

ALLOWED_SECURITY_KEY_NAMES = frozenset({'credential_ref_names', 'requires_auth'})
FORBIDDEN_EXACT = frozenset({
    'credential', 'credentials', 'secret', 'secrets', 'password', 'passwd', 'token',
    'api_key', 'apikey', 'api-key', 'auth', 'authorization', 'env', '.env', 'dotenv',
    'environment', 'private_key', 'access_key', 'bearer', 'key', 'keys',
    'memory', 'memories', 'user_memory', 'history', 'conversation', 'conversations',
    'messages', 'message', 'chat', 'chats', 'chat_history', 'state',
    'archive', 'archive_bot', 'archived', 'archived_at', 'archive_reason',
    'deploy', 'deployment', 'install', 'publish',
})
FORBIDDEN_PARTS = (
    'secret', 'password', 'passwd', 'credential', 'token', 'api_key', 'apikey',
    'api-key', 'authorization', 'private_key', 'access_key', 'bearer',
    'memory', 'history', 'conversation', 'message', 'chat_history',
)
GATEWAY_RELOAD_NOTE = (
    'No gateway reload, restart, publication, delivery, or connector installation '
    'was performed; the imported profile is parked and disabled.'
)


class _ImportFailure(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


# --------------------------------------------------------------------------------------
# Basic validation / canonical helpers
# --------------------------------------------------------------------------------------

def _canonical_json(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(',', ':'))


def _recipe_digest(recipe):
    return hashlib.sha256(_canonical_json(recipe).encode('utf-8')).hexdigest()


def _valid_utf8(value):
    try:
        value.encode('utf-8')
    except UnicodeEncodeError:
        return False
    return True


def _has_control(value, *, allow_whitespace=False):
    for char in value:
        code = ord(char)
        if code < 32:
            if allow_whitespace and char in '\n\r\t':
                continue
            return True
        if 0x7f <= code <= 0x9f:
            return True
    return False


def _forbidden_key(key):
    lowered = key.strip().lower()
    if lowered in ALLOWED_SECURITY_KEY_NAMES:
        return False
    if lowered in FORBIDDEN_EXACT:
        return True
    normalized = lowered.replace('-', '_')
    if any(part in normalized for part in FORBIDDEN_PARTS):
        return True
    compact = re.sub(r'[^a-z0-9]', '', normalized)
    if any(part in compact for part in (
            'secret', 'password', 'passwd', 'credential', 'token', 'apikey',
            'privatekey', 'accesskey', 'authorization', 'bearer', 'memory',
            'history', 'conversation', 'message', 'chathistory', 'chat', 'state')):
        return True
    if lowered.startswith('.env') or lowered.startswith('env_'):
        return True
    if lowered.startswith('auth_') or lowered.endswith('_auth'):
        return True
    return False


def _validate_json_tree(value, depth=0, counter=None, *,
                        max_nodes=MAX_NODES, max_depth=MAX_DEPTH):
    if counter is None:
        counter = [0]
    counter[0] += 1
    if counter[0] > max_nodes:
        raise b.BridgeError('Workflow recipe is too large')
    if depth > max_depth:
        raise b.BridgeError('Workflow recipe nesting is too deep')
    if isinstance(value, dict):
        if len(value) > 2000:
            raise b.BridgeError('Workflow recipe mapping is too large')
        for key, item in value.items():
            if not isinstance(key, str):
                raise b.BridgeError('Workflow recipe keys must be bounded strings')
            if not key or len(key) > 256 or not _valid_utf8(key) or _has_control(key):
                raise b.BridgeError('Workflow recipe keys must be bounded strings')
            if _forbidden_key(key):
                raise b.BridgeError(
                    'Workflow recipe cannot include credential, secret, environment, '
                    'memory, history, or conversation fields')
            _validate_json_tree(item, depth + 1, counter,
                                max_nodes=max_nodes, max_depth=max_depth)
    elif isinstance(value, list):
        if len(value) > 2000:
            raise b.BridgeError('Workflow recipe list is too large')
        for item in value:
            _validate_json_tree(item, depth + 1, counter,
                                max_nodes=max_nodes, max_depth=max_depth)
    elif isinstance(value, str):
        if len(value) > MAX_STRING:
            raise b.BridgeError('Workflow recipe string is too large')
        if not _valid_utf8(value):
            raise b.BridgeError('Workflow recipe strings must be valid UTF-8')
        if _has_control(value, allow_whitespace=True):
            raise b.BridgeError('Workflow recipe strings cannot contain control characters')
    elif isinstance(value, bool) or isinstance(value, int):
        return
    elif isinstance(value, float):
        if value != value or value in (float('inf'), float('-inf')):
            raise b.BridgeError('Workflow recipe numbers must be finite')
    elif value is None:
        return
    else:
        raise b.BridgeError('Workflow recipe must contain only JSON values')


def _redact_bound(value, limit):
    if not isinstance(value, str):
        return value
    cleaned = w.redact(value)
    if len(cleaned) > limit:
        cleaned = cleaned[:limit]
    return cleaned


def _clean_single_line(value, *, label, max_len, required=True, bound=False):
    if not isinstance(value, str) or not _valid_utf8(value):
        raise b.BridgeError(f'Invalid {label}')
    limit = MAX_STRING if bound else max_len
    if len(value) > limit:
        raise b.BridgeError(f'Invalid {label}')
    if _has_control(value):
        raise b.BridgeError(f'Invalid {label}')
    cleaned = _redact_bound(value, max_len)
    if required and not cleaned.strip():
        raise b.BridgeError(f'Invalid {label}')
    return cleaned


def _clean_text(value, *, label, max_len, required=True):
    if not isinstance(value, str) or len(value) > MAX_STRING or not _valid_utf8(value):
        raise b.BridgeError(f'Invalid {label}')
    if _has_control(value, allow_whitespace=True):
        raise b.BridgeError(f'Invalid {label}')
    cleaned = _redact_bound(value, max_len)
    if required and not cleaned.strip():
        raise b.BridgeError(f'Invalid {label}')
    return cleaned


def _validate_recipe_name(name, *, required=True):
    if name is None and not required:
        return None
    if not isinstance(name, str) or len(name) > MAX_RECIPE_NAME_CHARS or not _valid_utf8(name):
        raise b.BridgeError('Invalid recipe name')
    if _has_control(name) or '/' in name or '\\' in name:
        raise b.BridgeError('Invalid recipe name')
    cleaned = _redact_bound(name.strip(), MAX_RECIPE_NAME_CHARS).strip()
    if not cleaned:
        if required:
            raise b.BridgeError('Invalid recipe name')
        return None
    return cleaned


def _sanitize_default_name(value, fallback=''):
    if not isinstance(value, str) or not _valid_utf8(value):
        return fallback
    cleaned = ''.join(
        char for char in value
        if not (ord(char) < 32 or 0x7f <= ord(char) <= 0x9f)
    )
    cleaned = ' '.join(cleaned.split())
    cleaned = cleaned.replace('/', '-').replace('\\', '-')
    cleaned = _redact_bound(cleaned, MAX_RECIPE_NAME_CHARS).strip()
    if not cleaned:
        return fallback
    return cleaned


def _valid_tool_pattern(pattern):
    if not isinstance(pattern, str) or not pattern or len(pattern) > MAX_PATTERN_CHARS:
        return False
    if _has_control(pattern):
        return False
    universal = '**' in pattern and all(char in '*/' for char in pattern)
    if not universal and not mcp_connectors.PATTERN_RE.fullmatch(pattern):
        return False
    return True


def _normalize_patterns(values, *, field):
    if values is None:
        return []
    if not isinstance(values, list) or len(values) > MAX_PATTERNS:
        raise b.BridgeError(f'{field} must be a list of at most {MAX_PATTERNS} tool name patterns')
    out = []
    seen = set()
    for pattern in values:
        if not _valid_tool_pattern(pattern):
            raise b.BridgeError(f'Invalid tool pattern in {field}')
        cleaned = _redact_bound(pattern, MAX_PATTERN_CHARS)
        if not _valid_tool_pattern(cleaned):
            raise b.BridgeError(f'Invalid tool pattern in {field}')
        if cleaned not in seen:
            seen.add(cleaned)
            out.append(cleaned)
    return out


def _normalize_connector_requirements(value):
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > MAX_CONNECTORS:
        raise b.BridgeError(f'connector_requirements must be a list of at most {MAX_CONNECTORS} entries')
    normalized = []
    seen_names = set()
    for entry in value:
        if not isinstance(entry, dict):
            raise b.BridgeError('Each connector requirement must be an object')
        if set(entry) - CONNECTOR_KEYS:
            raise b.BridgeError('Connector requirement contains unsupported fields')
        name = entry.get('name')
        if not isinstance(name, str) or not CONNECTOR_NAME_RE.fullmatch(name):
            raise b.BridgeError('Invalid connector requirement name')
        name = w.redact(name)
        if not CONNECTOR_NAME_RE.fullmatch(name):
            raise b.BridgeError('Invalid connector requirement name')
        if name in seen_names:
            raise b.BridgeError('Duplicate connector requirement name')
        seen_names.add(name)
        transport = entry.get('transport_type')
        if not isinstance(transport, str) or transport not in ('http', 'stdio'):
            raise b.BridgeError('Invalid connector transport_type')
        requires_auth = entry.get('requires_auth')
        if type(requires_auth) is not bool:
            raise b.BridgeError('Invalid connector requires_auth flag')
        refs_raw = entry.get('credential_ref_names', [])
        if not isinstance(refs_raw, list) or len(refs_raw) > MAX_REFS:
            raise b.BridgeError('credential_ref_names must be a bounded list of variable names')
        refs = []
        seen_refs = set()
        for ref in refs_raw:
            if not isinstance(ref, str) or not REF_NAME_RE.fullmatch(ref):
                raise b.BridgeError('Invalid credential reference variable name')
            cleaned = w.redact(ref)
            if not REF_NAME_RE.fullmatch(cleaned):
                raise b.BridgeError('Invalid credential reference variable name')
            if cleaned not in seen_refs:
                seen_refs.add(cleaned)
                refs.append(cleaned)
        include = _normalize_patterns(entry.get('tools_include', []), field='tools_include')
        exclude = _normalize_patterns(entry.get('tools_exclude', []), field='tools_exclude')
        computed_restricted = bool(include) and not any(
            mcp_connectors._is_universal_pattern(pattern) for pattern in include)
        if 'restricted' in entry:
            if type(entry['restricted']) is not bool:
                raise b.BridgeError('Invalid connector restricted flag')
            restricted = entry['restricted']
        else:
            restricted = computed_restricted
        out = dict(
            name=name,
            transport_type=transport,
            requires_auth=requires_auth,
            credential_ref_names=refs,
            tools_include=include,
            tools_exclude=exclude,
            restricted=bool(restricted),
        )
        if 'output_surface' in entry:
            surface = entry['output_surface']
            if isinstance(surface, str):
                if len(surface) > 64 or not _valid_utf8(surface) or _has_control(surface):
                    raise b.BridgeError('Invalid connector output_surface')
                out['output_surface'] = w.redact(surface)[:64]
            elif isinstance(surface, dict):
                if set(surface) - {'tool_surface', 'exposure'}:
                    raise b.BridgeError('Invalid connector output_surface')
                clean_surface = {}
                for key in ('tool_surface', 'exposure'):
                    if key in surface:
                        item = surface[key]
                        if not isinstance(item, str) or not item or len(item) > 64:
                            raise b.BridgeError('Invalid connector output_surface')
                        if not _valid_utf8(item) or _has_control(item):
                            raise b.BridgeError('Invalid connector output_surface')
                        clean_surface[key] = w.redact(item)[:64]
                if not clean_surface:
                    raise b.BridgeError('Invalid connector output_surface')
                out['output_surface'] = clean_surface
            else:
                raise b.BridgeError('Invalid connector output_surface')
        normalized.append(out)
    normalized.sort(key=lambda item: item['name'])
    return normalized


# --------------------------------------------------------------------------------------
# Trusted bounded reads
# --------------------------------------------------------------------------------------

def _read_trusted_bounded_file(path, filename, max_bytes, *, error_label=None):
    label = error_label or filename
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
                     | getattr(os, 'O_NONBLOCK', 0))
    except FileNotFoundError:
        return None
    except OSError:
        raise b.BridgeError(f'Refusing untrusted {label}') from None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1):
            raise b.BridgeError(f'Refusing untrusted {label}')
        chunks = []
        total = 0
        while True:
            data = os.read(fd, 65536)
            if not data:
                break
            total += len(data)
            if total > max_bytes:
                raise b.BridgeError(f'Refusing {label}: file is too large')
            chunks.append(data)
    finally:
        os.close(fd)
    try:
        return b''.join(chunks).decode('utf-8')
    except UnicodeDecodeError:
        raise b.BridgeError(f'Refusing {label}: invalid UTF-8') from None


def _read_skill_file(parent):
    try:
        fd = os.open(parent / 'SKILL.md', os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
                     | getattr(os, 'O_NONBLOCK', 0))
    except FileNotFoundError:
        return None
    except OSError:
        raise b.BridgeError('Refusing untrusted skill file') from None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1):
            raise b.BridgeError('Refusing untrusted skill file')
        chunks = []
        total = 0
        while True:
            data = os.read(fd, 65536)
            if not data:
                break
            total += len(data)
            if total > MAX_SKILL_FILE_BYTES:
                raise b.BridgeError('Refusing skill file: file is too large')
            chunks.append(data)
    finally:
        os.close(fd)
    try:
        return b''.join(chunks).decode('utf-8')
    except UnicodeDecodeError:
        raise b.BridgeError('Refusing skill file: invalid UTF-8') from None


def _read_recipe_metadata(home):
    raw = _read_trusted_bounded_file(
        home / 'workflow_recipe.json', 'workflow_recipe.json', MAX_METADATA_BYTES,
        error_label='workflow recipe metadata')
    if raw is None:
        return None
    try:
        data = json.loads(raw)
    except (ValueError, TypeError, RecursionError, OverflowError):
        raise b.BridgeError('Invalid workflow recipe metadata') from None
    try:
        _validate_json_tree(
            data, max_nodes=MAX_METADATA_NODES, max_depth=MAX_METADATA_DEPTH)
    except b.BridgeError:
        raise b.BridgeError('Invalid workflow recipe metadata') from None
    if not isinstance(data, dict):
        raise b.BridgeError('Invalid workflow recipe metadata')
    return data


# --------------------------------------------------------------------------------------
# Export: read-only portable manifest
# --------------------------------------------------------------------------------------

def _skill_entry_is_dir(root, entry):
    try:
        info = os.lstat(root / entry)
    except FileNotFoundError:
        return False
    except OSError:
        raise b.BridgeError('Cannot inspect profile skills') from None
    if stat.S_ISLNK(info.st_mode):
        raise b.BridgeError('Refusing untrusted skill directory')
    if not stat.S_ISDIR(info.st_mode):
        return False
    if info.st_uid != os.getuid():
        raise b.BridgeError('Refusing untrusted skill directory')
    return True


def _export_skills(home):
    rows = []
    seen = set()
    counter = [0]

    def add_skill(parent, name):
        if name in seen or w.redact(name) != name:
            return
        content = _read_skill_file(parent)
        if content is None:
            return
        if not content.strip():
            return
        cleaned = _redact_bound(content, MAX_SKILL_CONTENT)
        if not cleaned.strip():
            return
        seen.add(name)
        rows.append(dict(name=name, content=cleaned))

    try:
        with wave6.directory(home, 'skills') as root:
            if root is None:
                return []
            for entry in sorted(os.listdir(root)):
                if len(rows) >= MAX_SKILLS or counter[0] >= MAX_SKILL_WALK:
                    break
                counter[0] += 1
                if not wave6.SKILL_PATH_RE.fullmatch(entry):
                    continue
                if w.redact(entry) != entry:
                    continue
                if not _skill_entry_is_dir(root, entry):
                    continue
                with wave6.directory(home, *wave6.skill_parts(entry)) as parent:
                    if parent is None:
                        continue
                    add_skill(parent, entry)
                    if len(rows) >= MAX_SKILLS or counter[0] >= MAX_SKILL_WALK:
                        break
                    for child in sorted(os.listdir(parent)):
                        if len(rows) >= MAX_SKILLS or counter[0] >= MAX_SKILL_WALK:
                            break
                        counter[0] += 1
                        skill = entry + '/' + child
                        if not wave6.SKILL_PATH_RE.fullmatch(skill):
                            continue
                        if w.redact(skill) != skill:
                            continue
                        if not _skill_entry_is_dir(parent, child):
                            continue
                        with wave6.directory(home, *wave6.skill_parts(skill)) as child_parent:
                            if child_parent is not None:
                                add_skill(child_parent, skill)
    except b.BridgeError:
        raise
    except OSError:
        raise b.BridgeError('Cannot inspect profile skills') from None
    rows.sort(key=lambda item: item['name'])
    return rows[:MAX_SKILLS]


def _export_routine(job):
    if not isinstance(job, dict):
        return None
    out = {}
    job_id = job.get('id')
    if (isinstance(job_id, str) and JOB_ID_RE.fullmatch(job_id)
            and w.redact(job_id) == job_id):
        out['id'] = job_id
    try:
        out['name'] = _clean_single_line(job.get('name'), label='routine name', max_len=200)
    except b.BridgeError:
        return None
    schedule_raw = job.get('schedule')
    try:
        if isinstance(schedule_raw, dict):
            clean_schedule = {
                key: value for key, value in schedule_raw.items()
                if key in config_bundles.SCHEDULE_DICT_KEYS
            }
            schedule = config_bundles._normalize_schedule_value(clean_schedule)
            if isinstance(schedule, dict):
                schedule = {
                    key: _redact_bound(value, 500)
                    for key, value in schedule.items()
                }
                schedule = config_bundles._normalize_schedule_value(schedule)
            out['schedule'] = schedule
        elif isinstance(schedule_raw, str):
            schedule = config_bundles._normalize_schedule_value(schedule_raw)
            out['schedule'] = _redact_bound(schedule, 500)
        else:
            return None
    except b.BridgeError:
        return None
    try:
        out['prompt'] = _clean_text(
            job.get('prompt'), label='routine prompt', max_len=MAX_ROUTINE_PROMPT)
        deliver_raw = job.get('deliver', 'local')
        out['deliver'] = _clean_single_line(
            deliver_raw if deliver_raw is not None else 'local',
            label='routine deliver', max_len=500)
        timezone_raw = job.get('timezone', 'UTC')
        out['timezone'] = _clean_single_line(
            timezone_raw if timezone_raw is not None else 'UTC',
            label='routine timezone', max_len=100)
    except b.BridgeError:
        return None
    provider = job.get('provider')
    model = job.get('model')
    if (isinstance(provider, str) and provider.strip()
            and isinstance(model, str) and model.strip()):
        try:
            out['provider'] = _clean_single_line(
                provider, label='routine provider', max_len=200)
            out['model'] = _clean_single_line(
                model, label='routine model', max_len=200)
        except b.BridgeError:
            return None
    enabled = job.get('enabled', True)
    out['enabled'] = enabled if type(enabled) is bool else True
    skills = job.get('skills')
    if isinstance(skills, list) and len(skills) <= MAX_SKILLS:
        norm_skills = []
        valid_skills = True
        for skill in skills:
            if not isinstance(skill, str):
                valid_skills = False
                break
            try:
                wave6.skill_parts(skill)
            except b.BridgeError:
                valid_skills = False
                break
            if w.redact(skill) != skill:
                valid_skills = False
                break
            if skill not in norm_skills:
                norm_skills.append(skill)
        if valid_skills:
            out['skills'] = norm_skills
    if 'reasoning_effort' in job:
        try:
            out['reasoning_effort'] = _clean_single_line(
                job.get('reasoning_effort'), label='routine reasoning_effort', max_len=64)
        except b.BridgeError:
            pass
    if 'context_from' in job:
        context = job.get('context_from')
        if isinstance(context, str):
            try:
                out['context_from'] = _clean_single_line(
                    context, label='routine context_from', max_len=128)
            except b.BridgeError:
                pass
        elif isinstance(context, list) and len(context) <= 100:
            clean_context = []
            ok = True
            for item in context:
                try:
                    clean_context.append(_clean_single_line(
                        item, label='routine context_from', max_len=128))
                except b.BridgeError:
                    ok = False
                    break
            if ok:
                out['context_from'] = clean_context
    if 'repeat' in job:
        repeat = job.get('repeat')
        if type(repeat) is int and 1 <= repeat <= 1000000:
            out['repeat'] = repeat
    return out


def _export_routines(home):
    raw_jobs = w.jobs_raw(home)
    routines = []
    for job in raw_jobs:
        if len(routines) >= MAX_ROUTINES:
            break
        normalized = _export_routine(job)
        if normalized is not None:
            routines.append(normalized)
    return routines


def _export_connectors_from_config(home):
    config = wave6.load_config(home)
    servers = config.get('mcp_servers')
    if servers is None:
        servers = {}
    if not isinstance(servers, dict):
        raise b.BridgeError('Invalid mcp_servers configuration')
    requirements = []
    for server_name, server in sorted(servers.items(), key=lambda item: str(item[0])):
        if len(requirements) >= MAX_CONNECTORS:
            break
        if not isinstance(server_name, str) or not isinstance(server, dict):
            raise b.BridgeError('Invalid mcp_servers configuration')
        if not CONNECTOR_NAME_RE.fullmatch(server_name):
            continue
        cleaned_name = w.redact(server_name)
        if not CONNECTOR_NAME_RE.fullmatch(cleaned_name):
            continue
        surface = mcp_connectors._connector_surface(server, config, server_name)
        summary = wave6.server_summary(server)
        refs = []
        for ref in mcp_connectors._credential_ref_names(server):
            if not isinstance(ref, str) or not REF_NAME_RE.fullmatch(ref):
                continue
            cleaned = w.redact(ref)
            if REF_NAME_RE.fullmatch(cleaned) and cleaned not in refs:
                refs.append(cleaned)
        refs = refs[:MAX_REFS]
        raw_filter = mcp_connectors._tools_filter_summary(server)
        include = []
        exclude = []
        for pattern in raw_filter.get('include', []):
            if _valid_tool_pattern(pattern):
                cleaned = _redact_bound(pattern, MAX_PATTERN_CHARS)
                if _valid_tool_pattern(cleaned) and cleaned not in include:
                    include.append(cleaned)
        for pattern in raw_filter.get('exclude', []):
            if _valid_tool_pattern(pattern):
                cleaned = _redact_bound(pattern, MAX_PATTERN_CHARS)
                if _valid_tool_pattern(cleaned) and cleaned not in exclude:
                    exclude.append(cleaned)
        include.sort()
        exclude.sort()
        restricted = bool(include) and not any(
            mcp_connectors._is_universal_pattern(pattern) for pattern in include)
        declared = surface.get('declared_surface', {})
        output_surface = {
            'tool_surface': w.redact(str(declared.get('tool_surface') or 'unverified'))[:64],
            'exposure': w.redact(str(declared.get('exposure') or (
                'scoped' if restricted else 'unrestricted_or_unverified')))[:64],
        }
        has_auth_material = bool(refs)
        for field in ('headers', 'env'):
            value = server.get(field)
            if isinstance(value, dict) and value:
                has_auth_material = True
        url_value = server.get('url')
        if isinstance(url_value, str) and url_value:
            if w.redact(url_value) != url_value:
                has_auth_material = True
            elif '?' in url_value or '#' in url_value:
                has_auth_material = True
            else:
                try:
                    from urllib.parse import urlsplit
                    parsed = urlsplit(url_value)
                    if parsed.username is not None or parsed.password is not None:
                        has_auth_material = True
                except ValueError:
                    has_auth_material = True
        args_value = server.get('args')
        if isinstance(args_value, list):
            for item in args_value[:200]:
                if (isinstance(item, str)
                        and (w.redact(item) != item
                             or mcp_connectors._looks_like_secret(item))):
                    has_auth_material = True
                    break
        requirements.append(dict(
            name=cleaned_name,
            transport_type=summary['transport_type'],
            requires_auth=bool(has_auth_material),
            credential_ref_names=sorted(refs),
            tools_include=include,
            tools_exclude=exclude,
            restricted=bool(restricted),
            output_surface=output_surface,
        ))
    requirements.sort(key=lambda item: item['name'])
    return requirements[:MAX_CONNECTORS]


def export_workflow_recipe(bot: str, name: str = '') -> dict:
    """Export a read-only portable workflow recipe manifest for one bot.

    Reads only role fields, SKILL.md files, authored routine fields, and safe
    connector requirement metadata. Never reads credentials, memory, state
    databases, or conversations, and performs no writes or audit logging.
    """
    if not isinstance(bot, str):
        raise b.BridgeError('Bot name must be a string')
    candidate = bot.strip().lower()
    if b.PROFILE_ID.fullmatch(candidate) and candidate != 'default':
        w.authorize(candidate, 'read')
    bot_name, home = b._profile_home(bot)
    w.authorize(bot_name, 'read')
    supplied_name = None
    if name not in (None, ''):
        supplied_name = _validate_recipe_name(name, required=True)
    elif name is not None and not isinstance(name, str):
        raise b.BridgeError('Invalid recipe name')

    metadata = _read_recipe_metadata(home)
    title, description, soul, _model = b._profile_fields(home)
    if supplied_name:
        recipe_name = supplied_name
    else:
        recipe_name = None
        if isinstance(metadata, dict):
            candidate_name = _sanitize_default_name(metadata.get('recipe_name'))
            if candidate_name:
                recipe_name = candidate_name
        if not recipe_name:
            recipe_name = _sanitize_default_name(title) or _sanitize_default_name(bot_name)
        recipe_name = _validate_recipe_name(recipe_name, required=True)

    fallback_title = (
        _redact_bound(recipe_name, MAX_TITLE_CHARS).strip()
        or recipe_name[:MAX_TITLE_CHARS])
    if isinstance(title, str) and title.strip():
        # Hand-edited profiles may carry an overlong title; bound it like the
        # description and soul instead of failing an otherwise exportable bot.
        role_title = (
            _clean_single_line(
                title.strip(), label='role title', max_len=MAX_TITLE_CHARS,
                required=False, bound=True).strip()
            or fallback_title)
    else:
        role_title = fallback_title
    if isinstance(description, str):
        role_description = _clean_text(
            description.strip(), label='role description', max_len=MAX_DESCRIPTION_CHARS,
            required=False)
    else:
        role_description = None
    if isinstance(soul, str):
        role_soul = _clean_text(
            soul, label='role soul', max_len=MAX_SOUL_CHARS, required=False)
    else:
        role_soul = None

    skills = _export_skills(home)
    routines = _export_routines(home)
    connector_requirements = _export_connectors_from_config(home)
    if isinstance(metadata, dict):
        meta_connectors = _normalize_connector_requirements(
            metadata.get('connector_requirements', []))
        if not connector_requirements:
            connector_requirements = meta_connectors
        elif meta_connectors:
            merged = {item['name']: item for item in meta_connectors}
            merged.update({item['name']: item for item in connector_requirements})
            connector_requirements = sorted(merged.values(), key=lambda item: item['name'])
    connector_requirements = _normalize_connector_requirements(connector_requirements)

    recipe = {
        'name': recipe_name,
        'role': {
            'title': role_title,
            'description': role_description,
            'soul': role_soul,
        },
        'skills': skills,
        'routines': routines,
        'connector_requirements': connector_requirements,
    }
    digest = _recipe_digest(recipe)
    return {
        'manifest_version': MANIFEST_VERSION,
        'format': FORMAT,
        'recipe': recipe,
        'recipe_digest': digest,
    }


# --------------------------------------------------------------------------------------
# Import validation / normalization
# --------------------------------------------------------------------------------------

def _normalize_role(role):
    if not isinstance(role, dict):
        raise b.BridgeError('Recipe role must be an object')
    if set(role) - ROLE_KEYS:
        raise b.BridgeError('Recipe role contains unsupported fields')
    title = role.get('title')
    description = role.get('description')
    soul = role.get('soul')
    if not isinstance(title, str) or not title.strip():
        raise b.BridgeError('role title is required')
    if _has_control(title):
        raise b.BridgeError('Invalid role title')
    if description is not None:
        if not isinstance(description, str):
            raise b.BridgeError('role description must be a string')
    if soul is not None:
        if not isinstance(soul, str):
            raise b.BridgeError('role soul must be a string')
    b._validate_profile_fields(title, description, soul, None, title_required=True)
    clean_title = _redact_bound(title.strip(), MAX_TITLE_CHARS).strip()
    if not clean_title:
        raise b.BridgeError('Invalid role title')
    clean_description = None
    if isinstance(description, str):
        stripped = description.strip()
        clean_description = _redact_bound(stripped, MAX_DESCRIPTION_CHARS)
    clean_soul = None
    if isinstance(soul, str):
        clean_soul = _redact_bound(soul, MAX_SOUL_CHARS)
    return dict(title=clean_title, description=clean_description, soul=clean_soul)


def _normalize_skills(skills):
    if skills is None:
        return []
    if not isinstance(skills, list) or len(skills) > MAX_SKILLS:
        raise b.BridgeError(f'skills must be a list of at most {MAX_SKILLS} entries')
    normalized = []
    seen = set()
    for entry in skills:
        if not isinstance(entry, dict):
            raise b.BridgeError('Each skill must be an object')
        if set(entry) - SKILL_KEYS:
            raise b.BridgeError('Skill entries contain unsupported fields')
        if 'name' not in entry or 'content' not in entry:
            raise b.BridgeError('Skill entries require name and content')
        skill_name = entry['name']
        if not isinstance(skill_name, str):
            raise b.BridgeError('Invalid skill path')
        wave6.skill_parts(skill_name)
        if w.redact(skill_name) != skill_name:
            raise b.BridgeError('Invalid skill path')
        if skill_name in seen:
            raise b.BridgeError('Duplicate skill path')
        seen.add(skill_name)
        content = entry['content']
        if not isinstance(content, str):
            raise b.BridgeError('Invalid content')
        wave6.validate_content(content)
        clean_content = _redact_bound(content, MAX_SKILL_CONTENT)
        if not clean_content.strip():
            raise b.BridgeError('Invalid content')
        normalized.append(dict(name=skill_name, content=clean_content))
    normalized.sort(key=lambda item: item['name'])
    return normalized


def _generated_routine_id(seed, seen):
    base = 'recipe-' + hashlib.sha256(seed.encode('utf-8')).hexdigest()[:16]
    candidate = base
    suffix = 1
    while candidate in seen:
        candidate = f'{base}-{suffix}'
        suffix += 1
    return candidate


def _normalize_routines(bot_id, routines, recipe_digest):
    if routines is None:
        return []
    if not isinstance(routines, list) or len(routines) > MAX_ROUTINES:
        raise b.BridgeError(f'routines must be a list of at most {MAX_ROUTINES} entries')
    normalized = []
    seen_ids = set()
    for index, raw_job in enumerate(routines):
        if not isinstance(raw_job, dict):
            raise b.BridgeError('Each routine must be an object')
        if set(raw_job) - ROUTINE_KEYS:
            raise b.BridgeError('Routine entries accept only supported job fields')
        raw_id = raw_job.get('id')
        if 'id' in raw_job:
            if (not isinstance(raw_id, str) or not JOB_ID_RE.fullmatch(raw_id)
                    or w.redact(raw_id) != raw_id):
                raise b.BridgeError('Invalid routine id')
        job_without_id = {key: value for key, value in raw_job.items() if key != 'id'}
        normalized_job = config_bundles._normalize_job(job_without_id)
        # Redact before validation and storage so secrets cannot enter the draft.
        clean_job = {}
        clean_job['name'] = _clean_single_line(
            normalized_job['name'], label='routine name', max_len=200)
        schedule = normalized_job['schedule']
        if isinstance(schedule, str):
            clean_schedule = _redact_bound(schedule, 500)
            config_bundles._normalize_schedule_value(clean_schedule)
        else:
            clean_schedule = {
                key: _redact_bound(value, 500) for key, value in schedule.items()
            }
            config_bundles._normalize_schedule_value(clean_schedule)
        clean_job['schedule'] = clean_schedule
        clean_job['prompt'] = _clean_text(
            normalized_job['prompt'], label='routine prompt', max_len=MAX_ROUTINE_PROMPT)
        clean_job['deliver'] = _clean_single_line(
            normalized_job['deliver'], label='routine deliver', max_len=500)
        clean_job['timezone'] = _clean_single_line(
            normalized_job['timezone'], label='routine timezone', max_len=100)
        for field in ('provider', 'model'):
            if field in normalized_job:
                clean_job[field] = _clean_single_line(
                    normalized_job[field], label='routine ' + field, max_len=200,
                    required=False)
        if 'skills' in normalized_job:
            for skill in normalized_job['skills']:
                if w.redact(skill) != skill:
                    raise b.BridgeError('Invalid job skills')
            clean_job['skills'] = list(normalized_job['skills'])
        if 'repeat' in normalized_job:
            clean_job['repeat'] = normalized_job['repeat']
        if 'reasoning_effort' in normalized_job:
            clean_job['reasoning_effort'] = _clean_single_line(
                normalized_job['reasoning_effort'], label='routine reasoning_effort',
                max_len=64)
        if 'context_from' in normalized_job:
            context = normalized_job['context_from']
            if isinstance(context, str):
                clean_job['context_from'] = _clean_single_line(
                    context, label='routine context_from', max_len=128)
            else:
                clean_context = []
                for item in context:
                    clean_context.append(_clean_single_line(
                        item, label='routine context_from', max_len=128))
                clean_job['context_from'] = clean_context
        # Preserve a safe unique id or assign a deterministic recipe id.
        if isinstance(raw_id, str) and JOB_ID_RE.fullmatch(raw_id) and raw_id not in seen_ids:
            routine_id = raw_id
        else:
            routine_id = _generated_routine_id(
                f'{recipe_digest}:{index}:{clean_job["name"]}', seen_ids)
        seen_ids.add(routine_id)
        clean_job = dict(id=routine_id, **clean_job)
        # Validate authored fields and native schedule parsing before any write.
        try:
            wave3.validate_job(bot_id, clean_job)
        except b.BridgeError:
            raise
        except Exception:
            raise b.BridgeError('Invalid routine timezone or schedule') from None
        schedule_value = clean_job['schedule']
        if isinstance(schedule_value, dict):
            schedule_value = (
                schedule_value.get('expr') or schedule_value.get('run_at')
                or schedule_value.get('value') or schedule_value.get('display')
            )
        try:
            wave3.resolve_schedule(schedule_value, clean_job.get('timezone') or 'UTC')
        except Exception:
            err = b.BridgeError('Native schedule validation rejected a routine')
            err.code = 'schedule_validation_failed'
            raise err from None
        normalized.append(clean_job)
    return normalized


def _validate_manifest(manifest, bot_id):
    if not isinstance(manifest, dict):
        raise b.BridgeError('recipe must be an object')
    version = manifest.get('manifest_version')
    if type(version) is not int or version != MANIFEST_VERSION:
        raise b.BridgeError('Unsupported workflow recipe manifest version')
    if manifest.get('format') != FORMAT:
        raise b.BridgeError('Unsupported workflow recipe format')
    try:
        encoded = json.dumps(manifest, allow_nan=False, ensure_ascii=False)
        encoded_bytes = encoded.encode('utf-8')
    except (TypeError, ValueError, RecursionError, OverflowError, UnicodeEncodeError):
        raise b.BridgeError('Workflow recipe must be bounded JSON-serializable data') from None
    if len(encoded_bytes) > MAX_RECIPE_BYTES:
        raise b.BridgeError('Workflow recipe is too large')
    _validate_json_tree(manifest)
    if set(manifest) - TOP_KEYS:
        raise b.BridgeError('Workflow recipe manifest contains unsupported fields')
    if 'policy_active' in manifest and type(manifest['policy_active']) is not bool:
        raise b.BridgeError('Invalid workflow recipe manifest field')
    recipe = manifest.get('recipe')
    if not isinstance(recipe, dict):
        raise b.BridgeError('recipe must be an object')
    if set(recipe) - RECIPE_KEYS:
        raise b.BridgeError('Workflow recipe contains unsupported fields')
    recipe_name = _validate_recipe_name(recipe.get('name'), required=True)
    raw_digest = _recipe_digest(recipe)
    if 'recipe_digest' not in manifest:
        raise b.BridgeError('Invalid recipe_digest')
    supplied_digest = manifest.get('recipe_digest')
    if not isinstance(supplied_digest, str) or not HEX_DIGEST_RE.fullmatch(supplied_digest):
        raise b.BridgeError('Invalid recipe_digest')
    if supplied_digest != raw_digest:
        raise b.BridgeError('Workflow recipe digest mismatch; recipe may be tampered')
    role = _normalize_role(recipe.get('role'))
    skills = _normalize_skills(recipe.get('skills', []))
    routines = _normalize_routines(bot_id, recipe.get('routines', []), raw_digest)
    connectors = _normalize_connector_requirements(
        recipe.get('connector_requirements', []))
    normalized = dict(
        name=recipe_name,
        role=role,
        skills=skills,
        routines=routines,
        connector_requirements=connectors,
    )
    return normalized, raw_digest


def _missing_connector_requirements(connector_requirements):
    reason = (
        'Connector requirement is not installed automatically; configure separately '
        'using credential references before enabling routines.')
    missing = []
    for req in connector_requirements:
        missing.append(dict(
            name=req['name'],
            transport_type=req['transport_type'],
            requires_auth=req['requires_auth'],
            credential_ref_names=list(req['credential_ref_names']),
            reason=reason,
        ))
    return missing


def _preview_warnings(recipe):
    warnings = []
    if recipe['routines']:
        warnings.append(
            'Routines are imported disabled and paused; no delivery, publication, or '
            'gateway activation is performed.')
    if recipe['connector_requirements']:
        warnings.append(
            'Connector requirements are metadata only; connectors and credentials are '
            'not installed automatically.')
    return warnings[:MAX_RECENT_WARNINGS]


def _preview_summary(recipe, digest):
    role = recipe['role']
    title = _redact_bound(role['title'], 200)
    description = role['description']
    if isinstance(description, str):
        description = _redact_bound(description, 500)
    connectors = recipe['connector_requirements']
    missing = _missing_connector_requirements(connectors)
    role_summary = dict(
        title=title,
        description=description,
        soul_length=len(role['soul']) if isinstance(role['soul'], str) else 0,
    )
    return dict(
        manifest_version=MANIFEST_VERSION,
        recipe_digest=digest,
        title=title,
        description=description,
        role=role_summary,
        role_summary=role_summary,
        role_count=1,
        skills_count=len(recipe['skills']),
        routines_count=len(recipe['routines']),
        connector_requirements_count=len(connectors),
        counts=dict(
            role=1,
            skills=len(recipe['skills']),
            routines=len(recipe['routines']),
            connector_requirements=len(connectors),
        ),
        routines_disabled=True,
        connector_requirements=connectors,
        missing_connector_requirements=missing,
        connectors_required=len(connectors),
        connectors_missing=len(missing),
        will_park=True,
        warnings=_preview_warnings(recipe),
    )


# --------------------------------------------------------------------------------------
# Apply helpers
# --------------------------------------------------------------------------------------

def _home_exists(home):
    try:
        home.lstat()
        return True
    except FileNotFoundError:
        return False
    except OSError:
        raise b.BridgeError('Cannot inspect Hermes profile path') from None


def _tombstone_present(home):
    tombstone = b._tombstone(home)
    try:
        tombstone.lstat()
        return True
    except FileNotFoundError:
        return False
    except OSError:
        return True


def _safe_remove_created_profile(home):
    """Best-effort removal of a draft profile created by this apply attempt."""
    try:
        info = home.lstat()
    except FileNotFoundError:
        return True
    except OSError:
        return False
    if home.parent != b.PROFILES:
        return False
    if stat.S_ISLNK(info.st_mode):
        try:
            home.unlink()
            return True
        except OSError:
            return False
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
        return False
    try:
        for current, dirs, files in os.walk(home, topdown=False, followlinks=False):
            current_path = Path(current)
            for name in files:
                target = current_path / name
                try:
                    target.unlink(missing_ok=True)
                except OSError:
                    return False
            for name in dirs:
                target = current_path / name
                try:
                    if target.is_symlink():
                        target.unlink(missing_ok=True)
                    else:
                        os.rmdir(target)
                except OSError:
                    return False
        os.rmdir(home)
        return True
    except OSError:
        return False


def _validate_draft_home(home):
    try:
        info = home.lstat()
    except FileNotFoundError:
        raise b.BridgeError('Hermes profile draft path is missing') from None
    except OSError:
        raise b.BridgeError('Cannot inspect Hermes profile draft path') from None
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid() or home.parent != b.PROFILES):
        raise b.BridgeError('Refusing untrusted Hermes profile draft path')


def _home_exists_safe(home):
    try:
        return _home_exists(home)
    except b.BridgeError:
        return False


def _ensure_parked(home):
    try:
        info = home.lstat()
    except (FileNotFoundError, OSError):
        return False
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid() or home.parent != b.PROFILES):
        return False
    marker = home / 'gateway.parked'
    try:
        with b._profile_write_lock(home):
            _validate_draft_home(home)
            b._atomic_write_text(
                marker,
                json.dumps(dict(reason='Imported workflow recipe draft', at=w.now())) + '\n',
                0o600)
        return True
    except Exception:
        return False


def _rollback_policy_registration(name, *, remove_allowed, remove_bot_entry):
    """Best-effort removal of an auto-registered name after a failed draft apply."""
    try:
        policy_path = Path(
            b.POLICY_PATH or os.environ.get('HERMES_BRIDGE_POLICY')
            or b.BASE / 'policy.json')
        if not policy_path.exists() or policy_path.is_symlink():
            return False
        lock_path = policy_path.parent / '.policy.lock'
        fd = os.open(
            lock_path, os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0),
            0o600)
        try:
            b.fcntl.flock(fd, b.fcntl.LOCK_EX)
            data = w.policy()
            if not isinstance(data, dict):
                return False
            changed = False
            allowed = data.get('allowed_bots')
            if remove_allowed and isinstance(allowed, list) and name in allowed:
                data['allowed_bots'] = [item for item in allowed if item != name]
                changed = True
            if remove_bot_entry:
                bots = data.get('bots')
                if isinstance(bots, dict) and name in bots:
                    del bots[name]
                    changed = True
            if changed:
                b._atomic_write_text(
                    policy_path, json.dumps(data, indent=2) + '\n', 0o600)
            return changed
        finally:
            try:
                b.fcntl.flock(fd, b.fcntl.LOCK_UN)
            finally:
                os.close(fd)
    except Exception:
        return False


def _apply_role(home, role):
    meta = b._yaml_load(home / 'profile.yaml')
    if not isinstance(meta, dict):
        raise b.BridgeError('Invalid profile metadata')
    ui_meta = meta.get('ui_meta')
    if not isinstance(ui_meta, dict):
        ui_meta = {}
        meta['ui_meta'] = ui_meta
    bots = ui_meta.get('hermes-bots')
    if not isinstance(bots, dict):
        bots = {}
        ui_meta['hermes-bots'] = bots
    bots['title'] = role['title']
    if role.get('description') is not None:
        meta['description'] = role['description']
    else:
        meta.pop('description', None)
    b._atomic_write_text(
        home / 'profile.yaml',
        json.dumps(meta, ensure_ascii=True, sort_keys=False) + '\n',
        0o600)
    soul = home / 'SOUL.md'
    if role.get('soul') is not None:
        b._atomic_write_text(soul, role['soul'], 0o600)
    else:
        try:
            info = soul.lstat()
        except FileNotFoundError:
            return
        if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid() or info.st_nlink != 1):
            raise b.BridgeError('Refusing untrusted SOUL.md')
        soul.unlink(missing_ok=True)


def _write_skills(home, skills):
    for skill in skills:
        with wave6.directory(home, *wave6.skill_parts(skill['name']), create=True) as parent:
            if parent is None:
                raise b.BridgeError('Cannot create trusted skill directory')
            b._atomic_write_text(parent / 'SKILL.md', skill['content'], 0o600)


def _write_routines(home, routines):
    jobs = []
    for routine in routines:
        job = dict(routine)
        job.update(
            enabled=False,
            paused=True,
            state='paused',
            paused_reason='imported draft',
            next_run_at=None,
        )
        jobs.append(job)
    with wave6.directory(home, 'cron', create=True) as parent:
        if parent is None:
            raise b.BridgeError('Cannot create trusted cron directory')
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass
        b._atomic_write_text(
            parent / 'jobs.json',
            json.dumps({'jobs': jobs}, ensure_ascii=True),
            0o600)


def _write_metadata(home, metadata):
    b._atomic_write_text(
        home / 'workflow_recipe.json',
        json.dumps(metadata, ensure_ascii=True, sort_keys=True) + '\n',
        0o600)


def _build_import_receipt(bot_id, outcome, revision='', error=''):
    return w.redact(dict(
        ts=w.now(),
        actor='uid:' + str(os.getuid()),
        bot=bot_id,
        action='import_workflow_recipe',
        tier='admin',
        revision=revision,
        before_hash='',
        after_hash='',
        outcome=outcome,
        error=w.redact(str(error or ''))[:1000],
        redacted=True,
    ))


def _record_import_audit(bot_id, outcome, revision='', error=''):
    receipt = _build_import_receipt(bot_id, outcome, revision, error)
    w.record_audit(
        bot_id, 'import_workflow_recipe', 'admin', revision=revision,
        outcome=outcome, error=receipt['error'])
    return receipt


def _replay_bounded_names(value, *, pattern, limit):
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > limit:
        raise b.BridgeError('Invalid workflow recipe metadata')
    out = []
    for item in value:
        if (not isinstance(item, str) or not pattern.fullmatch(item)
                or w.redact(item) != item):
            raise b.BridgeError('Invalid workflow recipe metadata')
        out.append(item)
    return out


def _replay_result(metadata, name, digest):
    if (type(metadata.get('manifest_version')) is not int
            or metadata.get('manifest_version') != MANIFEST_VERSION):
        raise b.BridgeError('Invalid workflow recipe metadata')
    if metadata.get('format') != FORMAT:
        raise b.BridgeError('Invalid workflow recipe metadata')
    request_id = metadata.get('request_id', '')
    if (not isinstance(request_id, str) or len(request_id) > 255
            or any(ord(char) < 33 or ord(char) > 126 for char in request_id)):
        raise b.BridgeError('Invalid workflow recipe metadata')
    skill_names = _replay_bounded_names(
        metadata.get('skill_names', []), pattern=wave6.SKILL_PATH_RE,
        limit=MAX_SKILLS)
    routine_ids = _replay_bounded_names(
        metadata.get('routine_ids', []), pattern=JOB_ID_RE,
        limit=MAX_ROUTINES)
    connectors = _normalize_connector_requirements(
        metadata.get('connector_requirements', []))
    missing = _missing_connector_requirements(connectors)
    role_raw = metadata.get('role_summary', {})
    if role_raw is None:
        role_raw = {}
    if not isinstance(role_raw, dict):
        raise b.BridgeError('Invalid workflow recipe metadata')
    title_raw = role_raw.get('title')
    if title_raw is not None and not isinstance(title_raw, str):
        raise b.BridgeError('Invalid workflow recipe metadata')
    description_raw = role_raw.get('description')
    if description_raw is not None and not isinstance(description_raw, str):
        raise b.BridgeError('Invalid workflow recipe metadata')
    title = _redact_bound(title_raw, 200) if isinstance(title_raw, str) else None
    description = (
        _redact_bound(description_raw, 500)
        if isinstance(description_raw, str) else None)
    soul_length = role_raw.get('soul_length', 0)
    if type(soul_length) is not int or not 0 <= soul_length <= MAX_SOUL_CHARS:
        soul_length = 0
    revision = metadata.get('revision', '')
    if (not isinstance(revision, str) or not revision
            or not HEX_DIGEST_RE.fullmatch(revision)):
        saved = metadata.get('import_result')
        saved_revision = saved.get('revision') if isinstance(saved, dict) else ''
        if (isinstance(saved_revision, str)
                and HEX_DIGEST_RE.fullmatch(saved_revision)):
            revision = saved_revision
        else:
            revision = ''
    warnings = []
    if routine_ids:
        warnings.append(
            'Routines are imported disabled and paused; no delivery, publication, or '
            'gateway activation is performed.')
    if connectors:
        warnings.append(
            'Connector requirements are metadata only; connectors and credentials are '
            'not installed automatically.')
    role_summary = dict(
        title=title,
        description=description,
        soul_length=soul_length,
    )
    counts = dict(
        role=1,
        skills=len(skill_names),
        routines=len(routine_ids),
        connector_requirements=len(connectors),
    )
    receipt = _build_import_receipt(name, 'success', revision=revision)
    policy_registered = metadata.get('policy_registered') is True
    policy_auto_register = metadata.get('policy_auto_register') is True
    return dict(
        manifest_version=MANIFEST_VERSION,
        recipe_digest=digest,
        title=title,
        description=description,
        role=role_summary,
        role_summary=role_summary,
        role_count=1,
        skills_count=len(skill_names),
        routines_count=len(routine_ids),
        connector_requirements_count=len(connectors),
        counts=counts,
        routines_disabled=True,
        connector_requirements=connectors,
        missing_connector_requirements=missing,
        connectors_required=len(connectors),
        connectors_missing=len(missing),
        will_park=True,
        warnings=warnings[:MAX_RECENT_WARNINGS],
        bot=name,
        bot_id=name,
        applied=True,
        dry_run=False,
        created=True,
        draft=True,
        parked=True,
        disabled=True,
        replayed=True,
        skills_imported=len(skill_names),
        routines_imported=len(routine_ids),
        skill_names=skill_names,
        routine_ids=routine_ids,
        policy_registered=policy_registered,
        policy_auto_register=policy_auto_register,
        request_id=request_id,
        receipt=receipt,
        audit=dict(
            action='import_workflow_recipe',
            tier='admin',
            outcome='success',
            recorded_at=receipt['ts'],
        ),
        gateway_reload_note=GATEWAY_RELOAD_NOTE,
        revision=revision,
        observed_at=w.now(),
    )


# --------------------------------------------------------------------------------------
# Import: preview or apply disabled draft
# --------------------------------------------------------------------------------------

def import_workflow_recipe(
    recipe: dict,
    bot_id: str,
    dry_run: bool = True,
    request_id: str = '',
) -> dict:
    """Preview or import a versioned workflow recipe as a disabled parked draft.

    Policy/scoped authorization is enforced before any recipe data is parsed.
    Preview performs no writes. Apply creates an isolated draft profile with
    role, skills, disabled routines, connector requirement metadata, and a
    redacted admin audit receipt. No connectors, credentials, memory, history,
    or conversations are imported.
    """
    if type(dry_run) is not bool:
        raise b.BridgeError('dry_run must be a boolean')
    if (not isinstance(request_id, str) or len(request_id) > 255
            or any(ord(char) < 33 or ord(char) > 126 for char in request_id)):
        raise b.BridgeError('request_id must be 1-255 visible ASCII characters')
    name = b._new_profile_id(bot_id)
    # Authorization happens before validating or returning any manifest data.
    creation_cfg = w.authorize_bot_creation(name)
    policy_auto_register = bool((creation_cfg or {}).get('auto_register'))

    normalized, digest = _validate_manifest(recipe, name)
    missing = _missing_connector_requirements(normalized['connector_requirements'])
    warnings = _preview_warnings(normalized)
    preview = _preview_summary(normalized, digest)
    home = b.PROFILES / name

    if dry_run:
        if _home_exists(home) or home.is_symlink():
            raise b.BridgeError(f'Hermes profile already exists: {name}')
        if _tombstone_present(home):
            raise b.BridgeError(f'Refusing {name}: the profile was deleted')
        return dict(
            preview,
            bot=name,
            bot_id=name,
            applied=False,
            dry_run=True,
            would_create_draft=True,
            parked=False,
            disabled=True,
            will_park=True,
            policy_auto_register=policy_auto_register,
            observed_at=w.now(),
        )

    # Idempotent replay/conflict is handled before refusing an existing draft.
    if _home_exists(home) or home.is_symlink():
        metadata = None
        try:
            info = home.lstat()
        except OSError:
            info = None
        if (info is not None and stat.S_ISDIR(info.st_mode)
                and not stat.S_ISLNK(info.st_mode) and info.st_uid == os.getuid()
                and request_id):
            try:
                metadata = _read_recipe_metadata(home)
            except b.BridgeError:
                metadata = None
        if isinstance(metadata, dict) and metadata.get('request_id') == request_id:
            if metadata.get('recipe_digest') != digest:
                return dict(
                    bot=name, bot_id=name, applied=False, dry_run=False,
                    replayed=False, status='conflict',
                    code='idempotency_key_conflict', http_status=409,
                    error=('That request_id was already used with a different workflow '
                           'recipe. Use a new request_id.'),
                    recipe_digest=digest, observed_at=w.now(),
                )
            return _replay_result(metadata, name, digest)
        raise b.BridgeError(f'Hermes profile already exists: {name}')
    if _tombstone_present(home):
        raise b.BridgeError(f'Refusing {name}: the profile was deleted')

    pre_allowed = None
    pre_bot_entry = None
    if policy_auto_register:
        try:
            pre_policy = w.policy()
        except b.BridgeError:
            pre_policy = None
        if isinstance(pre_policy, dict):
            allowed_before = pre_policy.get('allowed_bots')
            pre_allowed = isinstance(allowed_before, list) and name in allowed_before
            bots_before = pre_policy.get('bots')
            pre_bot_entry = isinstance(bots_before, dict) and name in bots_before
    created_profile = False
    parked = False
    try:
        role = normalized['role']
        created = b.create_bot.__wrapped__(
            name, role['title'], role.get('description'), role.get('soul'))
        if not isinstance(created, dict) or not created.get('created'):
            code = 'creation_uncertain' if isinstance(created, dict) else 'creation_failed'
            raise _ImportFailure(code, 'Workflow recipe draft creation failed')
        created_profile = True
        _validate_draft_home(home)
        # Immediately park before any further configuration; failures leave no live draft.
        with b._profile_write_lock(home):
            b._atomic_write_text(
                home / 'gateway.parked',
                json.dumps(dict(reason='Imported workflow recipe draft', at=w.now())) + '\n',
                0o600)
            parked = True
            _apply_role(home, role)
            _write_skills(home, normalized['skills'])
            _write_routines(home, normalized['routines'])
            if 'policy_registered' in created:
                policy_registered = bool(created.get('policy_registered'))
            else:
                policy_registered = bool(w.register_bot_in_policy(name))
            revision = w.profile_revision(home)
            receipt = _build_import_receipt(name, 'success', revision=revision)
            result = dict(
                preview,
                bot=name,
                bot_id=name,
                applied=True,
                dry_run=False,
                created=True,
                draft=True,
                parked=True,
                disabled=True,
                replayed=False,
                skills_imported=len(normalized['skills']),
                routines_imported=len(normalized['routines']),
                skill_names=[item['name'] for item in normalized['skills']],
                routine_ids=[item['id'] for item in normalized['routines']],
                policy_registered=bool(policy_registered),
                policy_auto_register=policy_auto_register,
                request_id=request_id,
                receipt=receipt,
                audit=dict(
                    action='import_workflow_recipe',
                    tier='admin',
                    outcome='success',
                    recorded_at=receipt['ts'],
                ),
                gateway_reload_note=GATEWAY_RELOAD_NOTE,
                revision=revision,
                observed_at=w.now(),
            )
            metadata = dict(
                manifest_version=MANIFEST_VERSION,
                format=FORMAT,
                recipe_name=normalized['name'],
                recipe_digest=digest,
                role_summary=dict(
                    title=role['title'],
                    description=role.get('description'),
                    soul_length=(
                        len(role['soul']) if isinstance(role.get('soul'), str) else 0),
                ),
                skill_names=[item['name'] for item in normalized['skills']],
                routine_ids=[item['id'] for item in normalized['routines']],
                connector_requirements=normalized['connector_requirements'],
                imported_at=w.now(),
                request_id=request_id,
                revision=revision,
                policy_registered=bool(policy_registered),
                policy_auto_register=policy_auto_register,
                receipt=receipt,
                import_result=w.redact(dict(result)),
            )
            _write_metadata(home, metadata)
            w.record_audit(
                name, 'import_workflow_recipe', 'admin', revision=revision,
                outcome='success')
            return result
    except BaseException as exc:
        if isinstance(exc, _ImportFailure):
            code = exc.code
            raw_error = exc.message
        elif isinstance(exc, b.BridgeError):
            code = 'workflow_recipe_import_failed'
            raw_error = str(exc)
        else:
            code = 'workflow_recipe_import_failed'
            raw_error = f'Workflow recipe import failed ({type(exc).__name__})'
        error_message = w.redact(str(raw_error or ''))[:1000]
        cleaned_up = True
        parked_after_rollback = False
        if created_profile or _home_exists_safe(home):
            cleaned_up = _safe_remove_created_profile(home)
            if not cleaned_up and _home_exists_safe(home):
                parked_after_rollback = _ensure_parked(home)
        rolled_back = bool(cleaned_up)
        if (cleaned_up and policy_auto_register and pre_allowed is not None
                and (pre_allowed is False or pre_bot_entry is False)):
            _rollback_policy_registration(
                name, remove_allowed=pre_allowed is False,
                remove_bot_entry=not bool(pre_bot_entry))
        revision = ''
        if created_profile and not cleaned_up:
            try:
                revision = w.profile_revision(home)
            except Exception:
                revision = ''
        try:
            receipt = _record_import_audit(
                name, 'rolled_back', revision=revision, error=error_message)
        except Exception:
            receipt = w.redact(dict(
                ts=w.now(), bot=name, action='import_workflow_recipe', tier='admin',
                outcome='rolled_back', error=error_message,
            ))
        return dict(
            preview,
            bot=name,
            bot_id=name,
            applied=False,
            dry_run=False,
            created=False,
            draft=False,
            parked=parked_after_rollback,
            disabled=True,
            rolled_back=rolled_back,
            code=code,
            error=error_message,
            policy_registered=False,
            policy_auto_register=policy_auto_register,
            request_id=request_id,
            receipt=receipt,
            audit=dict(
                action='import_workflow_recipe',
                tier='admin',
                outcome='rolled_back',
                recorded_at=receipt.get('ts', ''),
            ),
            gateway_reload_note=GATEWAY_RELOAD_NOTE,
            observed_at=w.now(),
        )
