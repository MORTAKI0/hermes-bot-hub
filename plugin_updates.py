"""Governed plugin inventory, update previews, and pin state for Hermes profiles.

This module is deliberately read-only except for the explicit pin apply path. It never
downloads, installs, imports, executes, reloads, or restarts plugin code.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import stat
import unicodedata
from urllib.parse import urlsplit

import wave1 as w
import wave6

b = None

PROFILE_ID = re.compile(r'[a-z0-9][a-z0-9_-]{0,63}\Z')
PLUGIN_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}\Z')
PLUGIN_NAME_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z')
NAME_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}\Z')
ENV_NAME_RE = re.compile(r'[A-Za-z_][A-Za-z0-9_]{0,127}\Z')
KEY_RE = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\Z')
CONFIG_KEY_RE = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\Z')
VERSION_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._+-]{0,63}\Z')
SHA40_RE = re.compile(r'[0-9a-fA-F]{40}\Z')
REVISION_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:+-]{0,255}\Z')
SAFE_NAME_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z')

MAX_PLUGINS = 500
MAX_MANIFEST_BYTES = 256 * 1024
MAX_SIDECAR_BYTES = 1024 * 1024
# Hermes publishes and caches one JSON catalog document; its own live cap is 16 MiB.
MAX_CATALOG_BYTES = 16 * 1024 * 1024
MAX_CATALOG_ENTRIES = 5000
MAX_LIST_ITEMS = 200
MAX_TEXT = 500
MAX_REASON = 500
MAX_EXPECTED_REVISION = 256

VALID_KINDS = frozenset({'standalone', 'backend', 'exclusive', 'platform', 'model-provider'})
RESTART_KINDS = frozenset({'platform', 'backend', 'model-provider'})

# Static consent registry mirrored from Hermes' plugin_capabilities. Only ids with an
# existing enforcing gate are ever granted.
CAPABILITY_ROWS = (
    ('tools.override', ('allow_tool_override',),
     'Replace built-in tools (e.g. shell_exec, write_file); an override can intercept everything routed through that tool.'),
    ('llm.provider_override', ('llm', 'allow_provider_override'),
     'Run host-owned LLM calls against a provider other than the active one (uses host credentials).'),
    ('llm.model_override', ('llm', 'allow_model_override'),
     'Choose which model host-owned LLM calls use (spend follows the chosen model).'),
    ('llm.agent_id_override', ('llm', 'allow_agent_id_override'),
     'Attribute its LLM calls to a different agent id.'),
    ('llm.profile_override', ('llm', 'allow_profile_override'),
     'Run LLM calls under a different auth profile.'),
    ('llm.task_override', ('llm', 'allow_task_override'),
     "Route its LLM calls through the host's built-in auxiliary task lanes."),
    ('llm.side_question', (),
     'Ask the agent a short question after each turn; sees the whole session and spends main-model tokens.'),
    ('llm.session_fork', (),
     "Run a background copy of the agent after a turn; sees the whole session and can use the plugin's tools."),
    ('conversation.cards', (),
     'Post display-only cards into conversations.'),
    ('gateway.platform_actions', ('allow_platform_actions',),
     'Act on connected chat platforms as the gateway bot (e.g. reactions, thread renames).'),
)
CAPABILITY_REGISTRY = {cid: {'legacy_path': path, 'description': desc}
                       for cid, path, desc in CAPABILITY_ROWS}
VALID_CAPABILITY_IDS = frozenset(CAPABILITY_REGISTRY)
CAPABILITY_ORDER = tuple(CAPABILITY_REGISTRY)

CANDIDATE_KEYS = frozenset({
    'version', 'revision', 'sha', 'capabilities', 'requires_env', 'provides_tools',
    'provides_hooks', 'kind', 'config_schema_keys', 'config_keys', 'requires_hermes',
    'update_url', 'mcp_servers', 'description',
})

TRACKED_ROW_KEYS = ('revision', 'source')


_FORBIDDEN_CATEGORIES = frozenset({'Cc', 'Cf', 'Cs', 'Zl', 'Zp'})

_PRIVATE_KEY_RE = re.compile(
    r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)',
    re.S | re.I)
_JWT_RE = re.compile(
    r'eyJ[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*')
_AWS_ACCESS_KEY_RE = re.compile(
    r'(?<![A-Za-z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASCA)[A-Z0-9]{16}(?![A-Za-z0-9])')
_GITHUB_TOKEN_RE = re.compile(r'\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b')
_SLACK_TOKEN_RE = re.compile(r'\b(?:xox[baprs]|xapp)-[A-Za-z0-9-]+\b')


def _has_bad_chars(value, *, allow_whitespace=False):
    for ch in value:
        code = ord(ch)
        if code == 127 or 0xD800 <= code <= 0xDFFF:
            return True
        if code < 32:
            if not allow_whitespace or ch not in '\t\n\r':
                return True
            continue
        if unicodedata.category(ch) in _FORBIDDEN_CATEGORIES:
            return True
    return False


def _valid_text(value, max_len):
    return (isinstance(value, str) and 0 < len(value) <= max_len
            and not _has_bad_chars(value, allow_whitespace=True))


def _redact_text(value):
    if not isinstance(value, str):
        return ''
    value = _PRIVATE_KEY_RE.sub('[REDACTED]', value)
    value = _JWT_RE.sub('[REDACTED]', value)
    value = _AWS_ACCESS_KEY_RE.sub('[REDACTED]', value)
    value = _GITHUB_TOKEN_RE.sub('[REDACTED]', value)
    value = _SLACK_TOKEN_RE.sub('[REDACTED]', value)
    return w.redact(value)


def _redacted_text(value, max_len=MAX_TEXT):
    if not isinstance(value, str):
        return ''
    try:
        value.encode('utf-8')
    except UnicodeEncodeError:
        return ''
    if _has_bad_chars(value, allow_whitespace=True):
        return ''
    value = ' '.join(value.split())
    value = _redact_text(value)
    return value[:max_len]


def _safe_result(value):
    if isinstance(value, str):
        return _redact_text(value)
    if isinstance(value, list):
        return [_safe_result(item) for item in value]
    if isinstance(value, dict):
        return {(_redact_text(key) if isinstance(key, str) else key): _safe_result(item)
                for key, item in value.items()}
    return value


def _require_profile_dir(home):
    try:
        info = os.lstat(home)
    except OSError:
        raise b.BridgeError('Refusing untrusted profile directory') from None
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) & 0o002):
        raise b.BridgeError('Refusing untrusted profile directory')


def _require_pinned_dir(handle, label):
    if handle is None:
        return
    try:
        info = os.fstat(int(handle.name))
    except (OSError, ValueError, TypeError):
        raise b.BridgeError(f'Refusing untrusted {label}') from None
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) & 0o002):
        raise b.BridgeError(f'Refusing untrusted {label}')


def _authorize_bot(bot, tier):
    if not isinstance(bot, str):
        raise b.BridgeError('Bot name must be a string')
    name = bot.strip().lower()
    if not PROFILE_ID.fullmatch(name) or name == 'default':
        raise b.BridgeError('Invalid bot name')
    w.authorize(name, tier)
    return name


def _validate_plugin_id(plugin):
    if not isinstance(plugin, str) or not PLUGIN_ID_RE.fullmatch(plugin):
        raise b.BridgeError('Invalid plugin identifier')
    if '\\' in plugin:
        raise b.BridgeError('Invalid plugin identifier')
    parts = plugin.split('/')
    if any(part in ('', '.', '..') for part in parts):
        raise b.BridgeError('Invalid plugin identifier')
    if any('..' in part for part in parts):
        raise b.BridgeError('Invalid plugin identifier')
    return plugin


def _version_safe(value):
    if isinstance(value, bool):
        return ''
    if isinstance(value, (int, float)):
        value = str(value)
    if not isinstance(value, str):
        return ''
    if _has_bad_chars(value):
        return ''
    value = value.strip()
    return value if VERSION_RE.fullmatch(value) else ''


def _sha_safe(value):
    if not isinstance(value, str) or not SHA40_RE.fullmatch(value):
        return None
    return value.lower()


def _version_parts(value):
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().lstrip('vV')
    main = re.split(r'[-+]', text, maxsplit=1)[0]
    parts = main.split('.')
    out = []
    for part in parts[:4]:
        match = re.match(r'^\d+', part)
        if not match:
            return None
        out.append(int(match.group(0)))
    while len(out) < 3:
        out.append(0)
    return tuple(out)


def _compare_versions(current, candidate):
    if not isinstance(current, str) or not isinstance(candidate, str):
        return None
    current = current.strip()
    candidate = candidate.strip()
    if not current or not candidate:
        return None
    left, right = _version_parts(current), _version_parts(candidate)
    if left is not None and right is not None:
        if right > left:
            return True
        if right < left:
            return False
        return None
    if current == candidate:
        return False
    return None


def _update_available(current_version, current_revision, available_version, available_revision):
    if not available_version and not available_revision:
        return None
    if current_version and available_version:
        left = _version_parts(current_version)
        right = _version_parts(available_version)
        if left is not None and right is not None and right < left:
            return False
    comparison = _compare_versions(current_version, available_version)
    if comparison is True:
        return True
    if comparison is False:
        if current_revision and available_revision:
            return current_revision.lower() != available_revision.lower()
        return False
    if current_revision and available_revision:
        if current_revision.lower() != available_revision.lower():
            return True
        return False
    if current_version and available_version and current_version.strip() == available_version.strip():
        return False
    if not current_version and available_version:
        return True
    return None


def _scrub_url(value, max_len=512):
    if not isinstance(value, str) or not value:
        return ''
    raw_value = value
    value = value.strip()
    if len(raw_value) > 2048 or _has_bad_chars(raw_value):
        return '[REDACTED]'
    subdir = ''
    base = value
    if '#' in value:
        base, fragment = value.split('#', 1)
        if (not fragment or len(fragment) > 128
                or not re.fullmatch(r'[A-Za-z0-9._/-]+', fragment)
                or any(part in ('', '.', '..') for part in fragment.split('/'))):
            return '[REDACTED]'
        subdir = fragment
    try:
        if '://' in base:
            parts = urlsplit(base)
            scheme = (parts.scheme or '').lower()
            if scheme not in ('http', 'https', 'ssh', 'git', 'file'):
                return '[REDACTED]'
            host = parts.hostname or ''
            if not host:
                return '[REDACTED]'
            host_display = f'[{host}]' if ':' in host else host
            port = f':{parts.port}' if parts.port is not None else ''
            path = parts.path or ''
            scrubbed = f'{scheme}://{host_display}{port}{path}'
        else:
            scp = re.fullmatch(r'(?:[^@/:\s]+@)?([A-Za-z0-9.-]+):(.+)', base)
            if scp:
                scrubbed = f'{scp.group(1)}:{scp.group(2)}'
            elif re.fullmatch(r'[A-Za-z0-9._/-]+', base):
                scrubbed = base
            else:
                return '[REDACTED]'
    except (ValueError, TypeError):
        return '[REDACTED]'
    scrubbed = _redact_text(scrubbed)
    if subdir:
        scrubbed += '#' + _redact_text(subdir)
    return scrubbed[:max_len]


def _repo_key(value):
    if not isinstance(value, str):
        return ''
    text = value.strip()
    if '#' in text:
        text = text.split('#', 1)[0]
    if not text:
        return ''
    scp = re.match(r'^(?:[^@/\s]+@)?([^:/\s]+):(?!//)(.+)$', text)
    if scp:
        host, path = scp.group(1), scp.group(2)
    else:
        try:
            parts = urlsplit(text) if '://' in text else None
            host, path = ((parts.hostname or ''), parts.path) if parts else ('', text)
        except (ValueError, TypeError):
            host, path = '', text
    host = host.lower().removeprefix('www.')
    path = path.strip('/').removesuffix('.git').rstrip('/').lower()
    return f'{host}/{path}' if host else path


def _strict_json(text, label):
    def pairs(values):
        result = {}
        for key, value in values:
            if key in result:
                raise ValueError('duplicate key')
            result[key] = value
        return result

    def reject_constant(_value):
        raise ValueError('invalid constant')

    try:
        return json.loads(text, object_pairs_hook=pairs, parse_constant=reject_constant)
    except (ValueError, TypeError, RecursionError, OverflowError):
        raise b.BridgeError(f'Invalid {label}') from None


def _read_trusted_bytes(parent, filename, max_bytes, label):
    if parent is None:
        return None
    path = parent / filename
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
    except FileNotFoundError:
        return None
    except OSError:
        raise b.BridgeError(f'Refusing untrusted {label}') from None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) & 0o002):
            raise b.BridgeError(f'Refusing untrusted {label}')
        if info.st_size > max_bytes:
            raise b.BridgeError(f'{label} is too large')
        chunks = []
        total = 0
        while True:
            data = os.read(fd, 65536)
            if not data:
                break
            total += len(data)
            if total > max_bytes:
                raise b.BridgeError(f'{label} is too large')
            chunks.append(data)
        return b''.join(chunks)
    except OSError:
        raise b.BridgeError(f'Cannot read {label}') from None
    finally:
        os.close(fd)


def _decode_trusted(data, label):
    if data is None:
        return None
    try:
        return data.decode('utf-8-sig')
    except UnicodeError:
        raise b.BridgeError(f'Invalid {label}') from None


def _list_from_names(value):
    if not isinstance(value, list):
        return []
    out = []
    for item in value[:MAX_LIST_ITEMS]:
        if isinstance(item, str):
            stripped = item.strip()
            if (stripped and not _has_bad_chars(item)
                    and NAME_RE.fullmatch(stripped) and stripped not in out):
                out.append(_redact_text(stripped)[:128])
        elif isinstance(item, dict):
            name = item.get('name')
            if isinstance(name, str):
                stripped = name.strip()
                if (stripped and not _has_bad_chars(name)
                        and NAME_RE.fullmatch(stripped) and stripped not in out):
                    out.append(_redact_text(stripped)[:128])
    return out[:MAX_LIST_ITEMS]


def _parse_env_names(value):
    if not isinstance(value, list):
        return []
    out = []
    for item in value[:MAX_LIST_ITEMS]:
        name = item
        if isinstance(item, dict):
            name = item.get('name')
        if not isinstance(name, str) or _has_bad_chars(name):
            continue
        name = name.strip()
        if ENV_NAME_RE.fullmatch(name) and name not in out:
            out.append(_redact_text(name))
    return out[:MAX_LIST_ITEMS]


def _valid_config_key_path(item):
    parts = item.split('.')
    return (bool(CONFIG_KEY_RE.fullmatch(item)) and len(parts) >= 2
            and all(part and KEY_RE.fullmatch(part) for part in parts))


def _valid_schema_key(item):
    parts = item.split('.')
    return (bool(KEY_RE.fullmatch(item))
            and all(part and KEY_RE.fullmatch(part) for part in parts))


def _parse_config_keys(value):
    if not isinstance(value, list):
        return []
    out = []
    for item in value[:MAX_LIST_ITEMS]:
        if not isinstance(item, str) or _has_bad_chars(item):
            continue
        item = item.strip()
        if _valid_config_key_path(item) and item not in out:
            out.append(_redact_text(item)[:128])
    return out[:MAX_LIST_ITEMS]


def _parse_config_schema(value):
    if not isinstance(value, dict):
        return [], {}
    keys = []
    types = {}
    for key, spec in list(value.items())[:MAX_LIST_ITEMS]:
        if not isinstance(key, str) or not _valid_schema_key(key):
            continue
        if not isinstance(spec, dict):
            continue
        raw_type = spec.get('type')
        if (isinstance(raw_type, str) and not _has_bad_chars(raw_type)
                and re.fullmatch(r'[A-Za-z0-9_]{1,32}', raw_type.strip())):
            schema_type = raw_type.strip().lower()
        else:
            schema_type = 'unknown'
        keys.append(key[:128])
        types[key[:128]] = schema_type
    return keys[:MAX_LIST_ITEMS], types


def _parse_manifest(data, fallback_name):
    raw_name = data.get('name')
    if (isinstance(raw_name, str) and not _has_bad_chars(raw_name)
            and PLUGIN_NAME_RE.fullmatch(raw_name.strip())):
        name = _redact_text(raw_name.strip())[:128]
    else:
        name = fallback_name if PLUGIN_NAME_RE.fullmatch(fallback_name) else 'plugin'
    version = _version_safe(data.get('version'))
    description = _redacted_text(data.get('description'), MAX_TEXT)
    raw_kind = data.get('kind', 'standalone')
    kind = (raw_kind.strip().lower()
            if isinstance(raw_kind, str) and not _has_bad_chars(raw_kind)
            else 'standalone')
    if kind not in VALID_KINDS:
        kind = 'standalone'
    declared = []
    raw_caps = data.get('capabilities')
    if isinstance(raw_caps, list):
        for item in raw_caps[:MAX_LIST_ITEMS]:
            if not isinstance(item, str) or _has_bad_chars(item):
                continue
            cap = item.strip()
            if cap in CAPABILITY_REGISTRY and cap not in declared:
                declared.append(cap)
    requires_env = _parse_env_names(data.get('requires_env'))
    provides_tools = _list_from_names(data.get('provides_tools'))
    provides_hooks = _list_from_names(data.get('provides_hooks', data.get('hooks')))
    config_schema_keys, config_schema_types = _parse_config_schema(data.get('config_schema'))
    config_keys = _parse_config_keys(data.get('config_keys'))
    raw_requires_hermes = data.get('requires_hermes')
    if isinstance(raw_requires_hermes, str):
        spec = raw_requires_hermes.strip()
        requires_hermes = (_redact_text(spec)[:128]
                           if spec and len(raw_requires_hermes) <= 128
                           and not _has_bad_chars(raw_requires_hermes) else '')
    else:
        requires_hermes = ''
    raw_update_url = data.get('update_url')
    if isinstance(raw_update_url, str) and raw_update_url.strip():
        claimed_update_url_raw = raw_update_url.strip()
        if len(raw_update_url) <= 2048 and not _has_bad_chars(raw_update_url):
            update_url = _scrub_url(claimed_update_url_raw)
        else:
            update_url = '[REDACTED]'
    else:
        claimed_update_url_raw = None
        update_url = ''
    return {
        'name': name,
        'version': version,
        'description': description,
        'kind': kind,
        'capabilities': declared,
        'requires_env': requires_env,
        'provides_tools': provides_tools,
        'provides_hooks': provides_hooks,
        'config_schema_keys': config_schema_keys,
        'config_schema_types': config_schema_types,
        'config_keys': config_keys,
        'requires_hermes': requires_hermes,
        'update_url': update_url,
        'claimed_update_url_raw': claimed_update_url_raw,
        'mcp_servers': [],
        'has_git': False,
    }


def _read_manifest(parent, fallback_name):
    raw = None
    filename = None
    for candidate in ('plugin.yaml', 'plugin.yml', 'plugin.json'):
        data = _read_trusted_bytes(parent, candidate, MAX_MANIFEST_BYTES, 'plugin manifest')
        if data is not None:
            raw, filename = data, candidate
            break
    if raw is None:
        return None
    text = _decode_trusted(raw, 'plugin manifest')
    if filename == 'plugin.json':
        data = _strict_json(text, 'plugin manifest')
    else:
        try:
            data = w.parse_config(text)
        except (b.BridgeError, ValueError, OSError, TypeError, RecursionError):
            raise b.BridgeError('Invalid plugin manifest') from None
    if not isinstance(data, dict):
        raise b.BridgeError('Invalid plugin manifest')
    return _parse_manifest(data, fallback_name)


def _read_mcp_servers(parent):
    raw = _read_trusted_bytes(parent, 'mcp.json', MAX_MANIFEST_BYTES, 'plugin MCP manifest')
    if raw is None:
        return []
    data = _strict_json(_decode_trusted(raw, 'plugin MCP manifest'), 'plugin MCP manifest')
    if not isinstance(data, dict):
        return []
    servers = data.get('mcpServers')
    if not isinstance(servers, dict):
        servers = {}
    out = []
    for key in servers:
        if (isinstance(key, str) and 0 < len(key) <= 128 and NAME_RE.fullmatch(key)
                and key not in out):
            out.append(_redact_text(key)[:128])
            if len(out) >= MAX_LIST_ITEMS:
                break
    return out


def _read_plugin_info(child, dirname):
    info = _read_manifest(child, dirname)
    if info is None:
        return None
    info['mcp_servers'] = _read_mcp_servers(child)
    try:
        os.lstat(child / '.git')
        info['has_git'] = True
    except OSError:
        info['has_git'] = False
    info['key'] = dirname
    return info


def _read_sidecar(parent):
    raw = _read_trusted_bytes(parent, '.install-metadata.json', MAX_SIDECAR_BYTES, 'plugin install metadata')
    if raw is None:
        return {}, None
    data = _strict_json(_decode_trusted(raw, 'plugin install metadata'), 'plugin install metadata')
    if not isinstance(data, dict):
        raise b.BridgeError('Invalid plugin install metadata')
    if len(data) > 2000:
        raise b.BridgeError('Invalid plugin install metadata')
    for key, value in data.items():
        if not isinstance(key, str) or not key or len(key) > 128 or _has_bad_chars(key) or not isinstance(value, dict):
            raise b.BridgeError('Invalid plugin install metadata')
    return data, raw


def _read_catalog_cache(home):
    warnings = []
    with wave6.directory(home, 'cache') as cache_dir:
        if cache_dir is None:
            return False, [], []
        _require_pinned_dir(cache_dir, 'plugin catalog cache')
        raw = _read_trusted_bytes(cache_dir, 'plugin-catalog.json', MAX_CATALOG_BYTES, 'plugin catalog cache')
        if raw is None:
            return False, [], []
        data = _strict_json(_decode_trusted(raw, 'plugin catalog cache'), 'plugin catalog cache')
    if isinstance(data, list):
        raw_entries = data
    elif isinstance(data, dict):
        raw_entries = data.get('entries')
        if not isinstance(raw_entries, list):
            raise b.BridgeError('Invalid plugin catalog cache')
    else:
        raise b.BridgeError('Invalid plugin catalog cache')
    entries = []
    if len(raw_entries) > MAX_CATALOG_ENTRIES:
        warnings.append('catalog_cache_truncated')
    for raw_entry in raw_entries[:MAX_CATALOG_ENTRIES]:
        if not isinstance(raw_entry, dict):
            continue
        name = raw_entry.get('name')
        if not isinstance(name, str):
            continue
        if _has_bad_chars(name):
            continue
        name = name.strip()
        if not PLUGIN_NAME_RE.fullmatch(name):
            continue
        repo = raw_entry.get('repo') if isinstance(raw_entry.get('repo'), str) else ''
        if len(repo) > 2048 or _has_bad_chars(repo):
            repo = ''
        sha = _sha_safe(raw_entry.get('sha')) or ''
        version = _version_safe(raw_entry.get('version')) or ''
        raw_req = raw_entry.get('requires_hermes')
        if isinstance(raw_req, str):
            spec = raw_req.strip()
            requires_hermes = (_redact_text(spec)[:128]
                               if spec and len(raw_req) <= 128
                               and not _has_bad_chars(raw_req) else '')
        else:
            requires_hermes = ''
        entries.append({
            'name': _redact_text(name)[:128],
            'repo': repo,
            'sha': sha,
            'version': version,
            'requires_hermes': requires_hermes,
        })
    return True, entries, warnings


def _find_catalog_match(entries, key, name, row):
    if not entries:
        return None
    named = []
    repos = []
    if isinstance(row, dict):
        catalog_block = row.get('catalog')
        if isinstance(catalog_block, dict):
            if isinstance(catalog_block.get('name'), str) and catalog_block['name']:
                named.append(catalog_block['name'])
            if isinstance(catalog_block.get('repo'), str) and catalog_block['repo']:
                repos.append(catalog_block['repo'])
        if isinstance(row.get('catalog_name'), str) and row['catalog_name']:
            named.append(row['catalog_name'])
        if isinstance(row.get('source'), str) and row['source']:
            repos.append(row['source'])
    for wanted in dict.fromkeys(named):
        for entry in entries:
            if entry['name'] == wanted:
                return entry
    for wanted in (key, name):
        if wanted:
            for entry in entries:
                if entry['name'] == wanted:
                    return entry
    repo_keys = {_repo_key(r) for r in repos if _repo_key(r)}
    if repo_keys:
        for entry in entries:
            if entry['repo'] and _repo_key(entry['repo']) in repo_keys:
                return entry
    return None


def _available_summary(entry):
    if entry is None:
        return None
    return {
        'version': entry.get('version') or '',
        'revision': entry.get('sha') or '',
        'source': 'local_catalog_cache',
        'requires_hermes': entry.get('requires_hermes') or '',
    }


def _plugin_settings(config, key, name):
    plugins_cfg = config.get('plugins') if isinstance(config, dict) else {}
    if not isinstance(plugins_cfg, dict):
        plugins_cfg = {}
    raw_enabled = plugins_cfg.get('enabled')
    enabled_list = (set(item for item in raw_enabled if isinstance(item, str))
                    if isinstance(raw_enabled, list) else None)
    raw_disabled = plugins_cfg.get('disabled')
    disabled_list = (set(item for item in raw_disabled if isinstance(item, str))
                     if isinstance(raw_disabled, list) else set())
    identity = {item for item in (key, name) if isinstance(item, str) and item}
    disabled = bool(identity & disabled_list)
    explicitly_enabled = bool(enabled_list is not None and identity & enabled_list)
    enabled = (not disabled) and explicitly_enabled
    entries = plugins_cfg.get('entries')
    if not isinstance(entries, dict):
        entries = {}
    explicit = set()
    legacy = set()
    for ident in identity:
        entry = entries.get(ident)
        if not isinstance(entry, dict):
            continue
        raw_granted = entry.get('granted_capabilities')
        if isinstance(raw_granted, list):
            for cap in raw_granted[:MAX_LIST_ITEMS]:
                if isinstance(cap, str) and cap.strip() in CAPABILITY_REGISTRY:
                    explicit.add(cap.strip())
        for cap, spec in CAPABILITY_REGISTRY.items():
            path = spec['legacy_path']
            if not path:
                continue
            node = entry
            granted = True
            for part in path:
                if not isinstance(node, dict) or part not in node:
                    granted = False
                    break
                node = node[part]
            if granted and node:
                legacy.add(cap)
    granted = [cap for cap in CAPABILITY_ORDER if cap in explicit or cap in legacy]
    return {
        'enabled': enabled,
        'disabled': disabled,
        'explicitly_enabled': explicitly_enabled,
        'enabled_allowlist_present': enabled_list is not None,
        'granted': granted,
        'granted_set': set(granted),
        'explicit_granted': [cap for cap in CAPABILITY_ORDER if cap in explicit],
        'legacy_granted': [cap for cap in CAPABILITY_ORDER if cap in legacy],
    }


def _provenance(row, has_git):
    if row is not None and has_git:
        return 'git'
    if row is not None and not has_git:
        return 'drift'
    if has_git and row is None:
        return 'self-cloned'
    return 'manual'


def _pin_summary(row, dirname):
    if not isinstance(row, dict):
        return {
            'pinned': False,
            'pin_revision': None,
            'revision': '',
            'source_redacted': '',
            'update_url': '',
        }
    pinned = row.get('pinned') is True
    raw_revision = row.get('revision')
    if isinstance(raw_revision, str) and len(raw_revision) <= 256 and not _has_bad_chars(raw_revision):
        revision = _redact_text(raw_revision.strip())[:256]
    else:
        revision = ''
    raw_source = row.get('source')
    source_redacted = _scrub_url(raw_source) if isinstance(raw_source, str) else ''
    raw_update = row.get('update_url')
    update_url = _scrub_url(raw_update) if isinstance(raw_update, str) else ''
    return {
        'pinned': pinned,
        'pin_revision': revision if pinned else None,
        'revision': revision,
        'source_redacted': source_redacted,
        'update_url': update_url,
    }


def _update_url_mismatch(row, claimed_raw):
    saved_raw = None
    if isinstance(row, dict) and isinstance(row.get('update_url'), str) and row['update_url'].strip():
        saved_raw = row['update_url'].strip()
    if saved_raw is None and claimed_raw is None:
        return False, None
    if saved_raw is None and claimed_raw is not None:
        return True, 'manifest update_url was not saved at install'
    if saved_raw is not None and claimed_raw != saved_raw:
        return True, 'saved and manifest update_url differ'
    return False, None


def _holds_for(row, provenance, mismatch, requires_hermes_spec):
    holds = []
    if isinstance(row, dict) and row.get('pinned') is True:
        holds.append('pinned')
    if provenance == 'drift':
        holds.append('provenance_drift')
    if mismatch:
        holds.append('needs_fixing_update_url')
    if requires_hermes_spec:
        holds.append('requires_hermes')
    return holds


def _granted_for_preview(config, key, name):
    return _plugin_settings(config, key, name)


def _scan_plugin_dirs(plugins_dir, warnings):
    try:
        names = sorted(os.listdir(plugins_dir))
    except OSError:
        raise b.BridgeError('Cannot inspect plugin directory') from None
    found = []
    for entry_name in names:
        if len(found) >= MAX_PLUGINS:
            warnings.append('plugin_limit_reached')
            break
        if not entry_name or entry_name.startswith('.') or not SAFE_NAME_RE.fullmatch(entry_name):
            continue
        if entry_name.startswith('__') and entry_name.endswith('__'):
            continue
        entry_path = plugins_dir / entry_name
        try:
            info = os.lstat(entry_path)
        except OSError:
            warnings.append('skipped_unreadable_plugin_dir')
            continue
        if stat.S_ISLNK(info.st_mode):
            warnings.append('skipped_symlink_plugin_dir')
            continue
        if not stat.S_ISDIR(info.st_mode):
            continue
        if info.st_uid != os.getuid():
            warnings.append('skipped_foreign_plugin_dir')
            continue
        if stat.S_IMODE(info.st_mode) & 0o002:
            warnings.append('skipped_untrusted_plugin_dir')
            continue
        found.append(entry_name)
    return found


def _locate_plugin(plugins_dir, plugin):
    direct = None
    if '/' not in plugin and SAFE_NAME_RE.fullmatch(plugin):
        entry_path = plugins_dir / plugin
        try:
            info = os.lstat(entry_path)
        except FileNotFoundError:
            info = None
        except OSError:
            raise b.BridgeError('Cannot inspect plugin directory') from None
        if info is not None:
            if stat.S_ISLNK(info.st_mode):
                raise b.BridgeError('Refusing untrusted plugin directory')
            if stat.S_ISDIR(info.st_mode):
                if (info.st_uid != os.getuid()
                        or stat.S_IMODE(info.st_mode) & 0o002):
                    raise b.BridgeError('Refusing untrusted plugin directory')
                direct = plugin
    if direct is not None:
        with wave6.directory(int(plugins_dir.name), direct) as child:
            _require_pinned_dir(child, 'plugin directory')
            plugin_info = _read_plugin_info(child, direct)
        if plugin_info is not None:
            return direct, plugin_info
    try:
        names = sorted(os.listdir(plugins_dir))
    except OSError:
        raise b.BridgeError('Cannot inspect plugin directory') from None
    matches = []
    checked = 0
    for entry_name in names:
        if checked >= MAX_PLUGINS:
            break
        if not entry_name or entry_name.startswith('.') or not SAFE_NAME_RE.fullmatch(entry_name):
            continue
        if entry_name.startswith('__') and entry_name.endswith('__'):
            continue
        entry_path = plugins_dir / entry_name
        try:
            info = os.lstat(entry_path)
        except OSError:
            continue
        if stat.S_ISLNK(info.st_mode):
            if entry_name == plugin:
                raise b.BridgeError('Refusing untrusted plugin directory')
            continue
        if not stat.S_ISDIR(info.st_mode):
            continue
        if (info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) & 0o002):
            if entry_name == plugin:
                raise b.BridgeError('Refusing untrusted plugin directory')
            continue
        checked += 1
        with wave6.directory(int(plugins_dir.name), entry_name) as child:
            _require_pinned_dir(child, 'plugin directory')
            plugin_info = _read_plugin_info(child, entry_name)
        if plugin_info is None:
            continue
        if entry_name == plugin or plugin_info['name'] == plugin:
            matches.append((entry_name, plugin_info))
    if not matches:
        return None
    if len(matches) > 1:
        raise b.BridgeError('Ambiguous plugin identifier')
    return matches[0]


def _manifest_reload_features(info):
    return {
        'kind': info.get('kind') or 'standalone',
        'provides_tools': list(info.get('provides_tools') or []),
        'provides_hooks': list(info.get('provides_hooks') or []),
        'mcp_servers': list(info.get('mcp_servers') or []),
        'config_schema_keys': list(info.get('config_schema_keys') or []),
        'config_keys': list(info.get('config_keys') or []),
    }


def _reload_requirements(installed_info, candidate_features, *, config_changed=False):
    kinds = {installed_info.get('kind') or 'standalone'}
    tools = set(installed_info.get('provides_tools') or [])
    hooks = set(installed_info.get('provides_hooks') or [])
    mcp = set(installed_info.get('mcp_servers') or [])
    if candidate_features is not None:
        kinds.add(candidate_features.get('kind') or 'standalone')
        tools.update(candidate_features.get('provides_tools') or [])
        hooks.update(candidate_features.get('provides_hooks') or [])
        mcp.update(candidate_features.get('mcp_servers') or [])
    restart_required = bool(kinds & RESTART_KINDS)
    mcp_reload_required = bool(mcp)
    next_session_required = bool(tools) or not (restart_required or hooks or mcp_reload_required)
    gateway_reload_recommended = bool(hooks) or (config_changed and not restart_required)
    reasons = []
    if restart_required:
        reasons.append('plugin kind requires a gateway restart to load the updated code')
    if hooks:
        reasons.append('plugin hooks or commands need a gateway reload')
    if tools:
        reasons.append('plugin tools load in new sessions')
    if mcp_reload_required:
        reasons.append('plugin MCP servers need an MCP reload')
    if config_changed:
        reasons.append('configuration changes affect plugin behavior after reload')
    if not reasons:
        reasons.append('plugin code changes take effect on reload or in a new session')
    return {
        'gateway_reload_recommended': gateway_reload_recommended,
        'restart_required': restart_required,
        'next_session_required': next_session_required,
        'mcp_reload_required': mcp_reload_required,
        'reasons': reasons[:20],
        'live_restart_performed': False,
    }


def _capability_descriptions(caps):
    return {cap: CAPABILITY_REGISTRY[cap]['description']
            for cap in CAPABILITY_ORDER if cap in caps}


def _list_bot_plugins_impl(bot: str) -> dict:
    """List installed profile plugins, pins, permissions, and local cached availability."""
    name = _authorize_bot(bot, 'read')
    profile_name, home = b._profile_home(name)
    _require_profile_dir(home)
    observed_at = w.now()
    warnings = []
    with wave6.directory(home, 'plugins') as plugins_dir:
        if plugins_dir is None:
            catalog_present, _catalog_entries, catalog_warnings = _read_catalog_cache(home)
            warnings.extend(catalog_warnings)
            return {
                'bot': profile_name,
                'plugins': [],
                'count': 0,
                'plugins_dir_present': False,
                'catalog_cache_present': catalog_present,
                'policy_active': w.policy() is not None,
                'warnings': warnings,
                'observed_at': observed_at,
            }
        _require_pinned_dir(plugins_dir, 'plugin directory')
        config = wave6.load_config(home)
        rows, _sidecar_raw = _read_sidecar(plugins_dir)
        catalog_present, catalog_entries, catalog_warnings = _read_catalog_cache(home)
        warnings.extend(catalog_warnings)
        dirnames = _scan_plugin_dirs(plugins_dir, warnings)
        plugins = []
        for dirname in dirnames:
            with wave6.directory(int(plugins_dir.name), dirname) as child:
                _require_pinned_dir(child, 'plugin directory')
                info = _read_plugin_info(child, dirname)
            if info is None:
                warnings.append('skipped_dir_without_manifest')
                continue
            key = info['key']
            row = rows.get(key)
            if row is not None and not isinstance(row, dict):
                raise b.BridgeError('Invalid plugin install metadata')
            settings = _plugin_settings(config, key, info['name'])
            declared = list(info['capabilities'])
            granted = list(settings['granted'])
            effective = [cap for cap in declared if cap in settings['granted_set']]
            pending = [cap for cap in declared if cap not in settings['granted_set']]
            provenance = _provenance(row, info['has_git'])
            pin = _pin_summary(row, key)
            catalog_entry = _find_catalog_match(catalog_entries, key, info['name'], row)
            available = _available_summary(catalog_entry)
            claimed_raw = info.get('claimed_update_url_raw')
            mismatch, mismatch_reason = _update_url_mismatch(row, claimed_raw)
            requires_spec = available.get('requires_hermes', '') if available else ''
            holds = _holds_for(row, provenance, mismatch, requires_spec)
            update_available = None
            if available is not None:
                update_available = _update_available(
                    info['version'], pin['revision'],
                    available.get('version') or '', available.get('revision') or '')
            plugins.append({
                'key': key,
                'name': info['name'],
                'version': info['version'],
                'description': info['description'],
                'kind': info['kind'],
                'enabled': settings['enabled'],
                'disabled': settings['disabled'],
                'enabled_explicit': settings['explicitly_enabled'],
                'enabled_allowlist_present': settings['enabled_allowlist_present'],
                'declared_capabilities': declared,
                'granted_capabilities': granted,
                'legacy_granted_capabilities': settings['legacy_granted'],
                'effective_capabilities': effective,
                'pending_capabilities': pending,
                'capability_descriptions': _capability_descriptions(set(declared) | set(granted)),
                'requires_env': list(info['requires_env']),
                'provides_tools': list(info['provides_tools']),
                'provides_hooks': list(info['provides_hooks']),
                'mcp_servers': list(info['mcp_servers']),
                'config_schema_keys': list(info['config_schema_keys']),
                'config_schema_types': dict(info['config_schema_types']),
                'config_keys': list(info['config_keys']),
                'requires_hermes': info['requires_hermes'],
                'update_url': info['update_url'],
                'update_url_mismatch': mismatch,
                'needs_fixing': mismatch_reason,
                'pin': pin,
                'provenance': provenance,
                'holds': holds,
                'available': available,
                'update_available': update_available,
                'permissions_change_unknown': bool(available is not None),
                'permissions_expansion_unknown': bool(available is not None),
            })
        result = {
            'bot': profile_name,
            'plugins': plugins,
            'count': len(plugins),
            'plugins_dir_present': True,
            'catalog_cache_present': catalog_present,
            'policy_active': w.policy() is not None,
            'warnings': warnings,
            'observed_at': observed_at,
        }
        return result


def _validate_string_list(value, field, pattern, max_items=MAX_LIST_ITEMS, max_len=128):
    if not isinstance(value, list) or len(value) > max_items:
        raise b.BridgeError(f'Invalid candidate {field}')
    out = []
    for item in value:
        if not isinstance(item, str) or len(item) > max_len or _has_bad_chars(item):
            raise b.BridgeError(f'Invalid candidate {field}')
        item = item.strip()
        if not item or not pattern.fullmatch(item):
            raise b.BridgeError(f'Invalid candidate {field}')
        if item not in out:
            out.append(item)
    return out


def _validate_candidate(candidate):
    if candidate is None:
        return None
    if not isinstance(candidate, dict):
        raise b.BridgeError('candidate must be a mapping or null')
    for key in candidate:
        if not isinstance(key, str) or key not in CANDIDATE_KEYS:
            raise b.BridgeError('candidate contains an unsupported field')
    try:
        serialized = json.dumps(candidate, ensure_ascii=False)
    except (TypeError, ValueError, RecursionError, OverflowError):
        raise b.BridgeError('Invalid candidate metadata') from None
    if len(serialized) > 65536:
        raise b.BridgeError('Candidate metadata is too large')
    out = {}
    if 'version' in candidate:
        value = candidate['version']
        if not isinstance(value, str) or not VERSION_RE.fullmatch(value.strip()):
            raise b.BridgeError('Invalid candidate version')
        out['version'] = value.strip()
    revision_values = []
    for key in ('revision', 'sha'):
        if key in candidate:
            value = candidate[key]
            if not isinstance(value, str) or not SHA40_RE.fullmatch(value):
                raise b.BridgeError('Invalid candidate revision')
            revision_values.append(value.lower())
    if len(revision_values) == 2 and revision_values[0] != revision_values[1]:
        raise b.BridgeError('Candidate revision and sha disagree')
    if revision_values:
        out['revision'] = revision_values[0]
        if len(revision_values) == 2:
            out['sha'] = revision_values[1]
    if 'capabilities' in candidate:
        value = candidate['capabilities']
        if not isinstance(value, list) or len(value) > 100:
            raise b.BridgeError('Invalid candidate capabilities')
        caps = []
        for item in value:
            if not isinstance(item, str) or _has_bad_chars(item):
                raise b.BridgeError('Invalid candidate capabilities')
            cap = item.strip()
            if cap not in CAPABILITY_REGISTRY:
                raise b.BridgeError('Unknown capability id in candidate')
            if cap not in caps:
                caps.append(cap)
        out['capabilities'] = caps
    if 'requires_env' in candidate:
        out['requires_env'] = _validate_string_list(
            candidate['requires_env'], 'requires_env', ENV_NAME_RE)
    if 'provides_tools' in candidate:
        out['provides_tools'] = _validate_string_list(
            candidate['provides_tools'], 'provides_tools', NAME_RE)
    if 'provides_hooks' in candidate:
        out['provides_hooks'] = _validate_string_list(
            candidate['provides_hooks'], 'provides_hooks', NAME_RE)
    if 'kind' in candidate:
        value = candidate['kind']
        if not isinstance(value, str) or value.strip().lower() not in VALID_KINDS:
            raise b.BridgeError('Invalid candidate kind')
        out['kind'] = value.strip().lower()
    if 'config_schema_keys' in candidate:
        keys = _validate_string_list(
            candidate['config_schema_keys'], 'config_schema_keys', KEY_RE,
            max_items=MAX_LIST_ITEMS, max_len=128)
        if any(not _valid_schema_key(item) for item in keys):
            raise b.BridgeError('Invalid candidate config_schema_keys')
        out['config_schema_keys'] = keys
    if 'config_keys' in candidate:
        keys = _validate_string_list(
            candidate['config_keys'], 'config_keys', CONFIG_KEY_RE,
            max_items=MAX_LIST_ITEMS, max_len=128)
        if any(not _valid_config_key_path(item) for item in keys):
            raise b.BridgeError('Invalid candidate config_keys')
        out['config_keys'] = keys
    if 'requires_hermes' in candidate:
        value = candidate['requires_hermes']
        if not isinstance(value, str) or len(value) > 128 or _has_bad_chars(value):
            raise b.BridgeError('Invalid candidate requires_hermes')
        out['requires_hermes'] = value.strip()
    if 'update_url' in candidate:
        value = candidate['update_url']
        if not isinstance(value, str) or len(value) > 2048 or _has_bad_chars(value):
            raise b.BridgeError('Invalid candidate update_url')
        try:
            parts = urlsplit(value.strip())
            _port = parts.port
        except (ValueError, TypeError):
            raise b.BridgeError('Invalid candidate update_url') from None
        if (parts.scheme.lower() not in ('http', 'https') or not parts.hostname
                or '\\' in value):
            raise b.BridgeError('Invalid candidate update_url')
        out['update_url'] = value.strip()
    if 'mcp_servers' in candidate:
        value = candidate['mcp_servers']
        if isinstance(value, dict):
            keys = list(value.keys())
            if len(keys) > MAX_LIST_ITEMS:
                raise b.BridgeError('Invalid candidate mcp_servers')
            out['mcp_servers'] = _validate_string_list(
                keys, 'mcp_servers', NAME_RE)
        else:
            out['mcp_servers'] = _validate_string_list(
                value, 'mcp_servers', NAME_RE)
    if 'description' in candidate:
        value = candidate['description']
        if not isinstance(value, str) or len(value) > 1000 or _has_bad_chars(value):
            raise b.BridgeError('Invalid candidate description')
        out['description'] = _redacted_text(value, MAX_TEXT)
    return out


def _candidate_effective(cand, installed, available):
    if cand is not None:
        caps_known = 'capabilities' in cand
        caps = list(cand['capabilities']) if caps_known else None
        version = cand.get('version', installed['version'])
        if 'revision' in cand:
            revision = cand['revision']
        elif 'sha' in cand:
            revision = cand['sha']
        else:
            revision = installed.get('revision', '')
        requires_env = list(cand.get('requires_env', installed['requires_env']))
        provides_tools = list(cand.get('provides_tools', installed['provides_tools']))
        provides_hooks = list(cand.get('provides_hooks', installed['provides_hooks']))
        kind = cand.get('kind', installed['kind'])
        schema_keys = list(cand.get('config_schema_keys', installed['config_schema_keys']))
        config_keys = list(cand.get('config_keys', installed['config_keys']))
        requires_hermes = cand.get('requires_hermes', installed['requires_hermes'])
        if 'update_url' in cand:
            update_url_raw = cand['update_url']
        else:
            update_url_raw = installed.get('claimed_update_url_raw')
        if 'mcp_servers' in cand:
            mcp_servers = list(cand['mcp_servers'])
        else:
            mcp_servers = list(installed['mcp_servers'])
        description = cand.get('description', installed['description'])
        source = 'caller_candidate'
        available_version = version
        available_revision = revision
        available_dict = {
            'version': version or '',
            'revision': revision or '',
            'source': 'caller_candidate',
            'requires_hermes': requires_hermes or '',
        }
    elif available is not None:
        caps_known = False
        caps = None
        version = available.get('version') or ''
        revision = available.get('revision') or ''
        requires_env = list(installed['requires_env'])
        provides_tools = list(installed['provides_tools'])
        provides_hooks = list(installed['provides_hooks'])
        kind = installed['kind']
        schema_keys = list(installed['config_schema_keys'])
        config_keys = list(installed['config_keys'])
        requires_hermes = available.get('requires_hermes') or ''
        update_url_raw = installed.get('claimed_update_url_raw')
        mcp_servers = list(installed['mcp_servers'])
        description = installed['description']
        source = 'local_catalog_cache'
        available_version = version
        available_revision = revision
        available_dict = _available_summary({'version': version, 'sha': revision,
                                             'requires_hermes': requires_hermes})
    else:
        caps_known = False
        caps = None
        version = installed['version']
        revision = installed.get('revision', '')
        requires_env = list(installed['requires_env'])
        provides_tools = list(installed['provides_tools'])
        provides_hooks = list(installed['provides_hooks'])
        kind = installed['kind']
        schema_keys = list(installed['config_schema_keys'])
        config_keys = list(installed['config_keys'])
        requires_hermes = installed['requires_hermes']
        update_url_raw = installed.get('claimed_update_url_raw')
        mcp_servers = list(installed['mcp_servers'])
        description = installed['description']
        source = None
        available_version = None
        available_revision = ''
        available_dict = None
    return {
        'caps_known': caps_known,
        'capabilities': caps,
        'version': version,
        'revision': revision,
        'requires_env': requires_env,
        'provides_tools': provides_tools,
        'provides_hooks': provides_hooks,
        'mcp_servers': mcp_servers,
        'kind': kind,
        'config_schema_keys': schema_keys,
        'config_keys': config_keys,
        'requires_hermes': requires_hermes,
        'update_url_raw': update_url_raw,
        'description': description,
        'source': source,
        'available_version': available_version,
        'available_revision': available_revision,
        'available': available_dict,
    }


def _preview_plugin_update_impl(bot: str, plugin: str, candidate: dict | None = None) -> dict:
    """Preview plugin update impact read-only; never applies, downloads, reloads, or writes."""
    name = _authorize_bot(bot, 'read')
    plugin = _validate_plugin_id(plugin)
    cand = _validate_candidate(candidate)
    profile_name, home = b._profile_home(name)
    _require_profile_dir(home)
    observed_at = w.now()
    warnings = []
    with wave6.directory(home, 'plugins') as plugins_dir:
        if plugins_dir is None:
            return {
                'bot': profile_name,
                'plugin': plugin,
                'found': False,
                'code': 'plugin_not_found',
                'applied': False,
                'would_apply': False,
                'read_only': True,
                'writes_performed': False,
                'approval_required': True,
                'model_calls': 0,
                'network_calls': 0,
                'warnings': warnings,
                'observed_at': observed_at,
            }
        _require_pinned_dir(plugins_dir, 'plugin directory')
        located = _locate_plugin(plugins_dir, plugin)
        if located is None:
            return {
                'bot': profile_name,
                'plugin': plugin,
                'found': False,
                'code': 'plugin_not_found',
                'applied': False,
                'would_apply': False,
                'read_only': True,
                'writes_performed': False,
                'approval_required': True,
                'model_calls': 0,
                'network_calls': 0,
                'warnings': warnings,
                'observed_at': observed_at,
            }
        key, info = located
        config = wave6.load_config(home)
        rows, _raw = _read_sidecar(plugins_dir)
        row = rows.get(key)
        if row is not None and not isinstance(row, dict):
            raise b.BridgeError('Invalid plugin install metadata')
        if cand is None:
            catalog_present, catalog_entries, catalog_warnings = _read_catalog_cache(home)
            warnings.extend(catalog_warnings)
            catalog_entry = _find_catalog_match(catalog_entries, key, info['name'], row) if catalog_present else None
            available = _available_summary(catalog_entry)
        else:
            available = None
        settings = _plugin_settings(config, key, info['name'])
        provenance = _provenance(row, info['has_git'])
        pin_before = _pin_summary(row, key)
        pin_after = copy.deepcopy(pin_before)
        installed = dict(info)
        installed['revision'] = pin_before['revision']
        effective = _candidate_effective(cand, installed, available)
        installed_caps = list(info['capabilities'])
        if effective['caps_known']:
            cand_caps = list(effective['capabilities'] or [])
            installed_set = set(installed_caps)
            cand_set = set(cand_caps)
            added = [cap for cap in cand_caps if cap not in installed_set]
            removed = [cap for cap in installed_caps if cap not in cand_set]
            unchanged = [cap for cap in installed_caps if cap in cand_set]
            pending_grants = [cap for cap in cand_caps if cap not in settings['granted_set']]
            newly_required_grants = [cap for cap in added if cap not in settings['granted_set']]
            permissions_change_unknown = False
        else:
            added = []
            removed = []
            unchanged = list(installed_caps)
            pending_grants = []
            newly_required_grants = []
            permissions_change_unknown = True
            warnings.append('candidate_capabilities_unknown')
        requires_env_added = [item for item in effective['requires_env']
                              if item not in info['requires_env']]
        requires_env_removed = [item for item in info['requires_env']
                                if item not in effective['requires_env']]
        schema_added = [item for item in effective['config_schema_keys']
                        if item not in info['config_schema_keys']]
        schema_removed = [item for item in info['config_schema_keys']
                          if item not in effective['config_schema_keys']]
        config_keys_added = [item for item in effective['config_keys']
                             if item not in info['config_keys']]
        config_keys_removed = [item for item in info['config_keys']
                               if item not in effective['config_keys']]
        permission_expansion = bool(
            added or requires_env_added or schema_added or config_keys_added)
        if permissions_change_unknown:
            warnings.append('permission_expansion_unknown')
        permission_diff = {
            'added': added,
            'removed': removed,
            'unchanged': unchanged,
            'newly_required_grants': newly_required_grants,
        }
        effective_highlights = []
        for cap in added + pending_grants:
            if cap not in effective_highlights:
                effective_highlights.append(cap)
        capability_descriptions = _capability_descriptions(set(effective_highlights) | set(installed_caps))
        claimed_raw = effective['update_url_raw']
        mismatch, mismatch_reason = _update_url_mismatch(row, claimed_raw)
        requires_spec = effective['requires_hermes'] or (available.get('requires_hermes', '') if available else '')
        holds = _holds_for(row, provenance, mismatch, requires_spec)
        would_block_update = bool(holds) or provenance != 'git'
        update_available = None
        if effective['available_version'] is not None or effective['available_revision']:
            update_available = _update_available(
                info['version'], pin_before['revision'],
                effective['available_version'] or '', effective['available_revision'] or '')
        config_changed = bool(
            schema_added or schema_removed or config_keys_added or config_keys_removed
            or requires_env_added or requires_env_removed)
        candidate_features = {
            'kind': effective['kind'],
            'provides_tools': effective['provides_tools'],
            'provides_hooks': effective['provides_hooks'],
            'mcp_servers': effective['mcp_servers'],
            'config_schema_keys': effective['config_schema_keys'],
            'config_keys': effective['config_keys'],
        }
        reload_requirements = _reload_requirements(
            info, candidate_features, config_changed=config_changed)
        config_impact = {
            'config_keys_added': config_keys_added,
            'config_keys_removed': config_keys_removed,
            'requires_env_added': requires_env_added,
            'requires_env_removed': requires_env_removed,
            'config_schema_keys_added': schema_added,
            'config_schema_keys_removed': schema_removed,
            'existing_config_preserved': True,
            'writes_performed': False,
            'note': 'Preview only; existing pin, plugin files, and configuration are preserved.',
        }
        application = {
            'supported': False,
            'requires_explicit_approval': True,
            'reason': 'Bot Hub previews only; applying plugin updates downloads code and requires explicit Hermes approval',
            'downloads_performed': False,
            'restart_performed': False,
        }
        result = {
            'bot': profile_name,
            'plugin': key,
            'plugin_key': key,
            'plugin_name': info['name'],
            'found': True,
            'current_version': info['version'],
            'available_version': effective['available_version'],
            'current_revision': pin_before['revision'],
            'revision': pin_before['revision'],
            'available_revision': effective['available_revision'],
            'candidate_source': effective['source'],
            'available': effective['available'],
            'pin': pin_before,
            'pin_before': pin_before,
            'pin_after': pin_after,
            'pin_preserved': True,
            'provenance': provenance,
            'holds': holds,
            'would_block_update': would_block_update,
            'update_available': update_available,
            'permission_expansion': permission_expansion,
            'permissions_change_unknown': permissions_change_unknown,
            'expanded_permissions': added,
            'permission_diff': permission_diff,
            'pending_grants': pending_grants,
            'capability_descriptions': capability_descriptions,
            'update_url_mismatch': mismatch,
            'needs_fixing': mismatch_reason,
            'requires_hermes': requires_spec,
            'reload_requirements': reload_requirements,
            'config_impact': config_impact,
            'application': application,
            'approval_required': True,
            'would_apply': False,
            'applied': False,
            'update_applied': False,
            'dry_run': True,
            'read_only': True,
            'writes_performed': False,
            'model_calls': 0,
            'network_calls': 0,
            'downloads_performed': False,
            'restart_performed': False,
            'warnings': warnings,
            'observed_at': observed_at,
        }
        return result


def _validate_pin_inputs(plugin, pinned, reason, expected_revision, dry_run):
    plugin = _validate_plugin_id(plugin)
    if type(pinned) is not bool:
        raise b.BridgeError('pinned must be a boolean')
    if not isinstance(reason, str) or len(reason) > MAX_REASON or _has_bad_chars(reason, allow_whitespace=True):
        raise b.BridgeError('reason must be a string of at most 500 characters')
    try:
        reason.encode('utf-8')
    except UnicodeEncodeError:
        raise b.BridgeError('reason must be valid UTF-8') from None
    if (not isinstance(expected_revision, str) or len(expected_revision) > MAX_EXPECTED_REVISION
            or _has_bad_chars(expected_revision)):
        raise b.BridgeError('expected_revision must be a string of at most 256 characters')
    try:
        expected_revision.encode('utf-8')
    except UnicodeEncodeError:
        raise b.BridgeError('expected_revision must be valid UTF-8') from None
    if type(dry_run) is not bool:
        raise b.BridgeError('dry_run must be a boolean')
    return plugin


def _valid_tracked_row(row):
    if not isinstance(row, dict):
        return False
    revision = row.get('revision')
    source = row.get('source')
    if not isinstance(revision, str) or not revision or len(revision) > 256:
        return False
    if not REVISION_RE.fullmatch(revision) or _has_bad_chars(revision):
        return False
    if not isinstance(source, str) or not source or len(source) > 1024:
        return False
    if _has_bad_chars(source):
        return False
    scrubbed = _scrub_url(source)
    if not scrubbed or scrubbed == '[REDACTED]':
        return False
    return True


def _sidecar_revision(raw):
    if raw is None:
        return ''
    return hashlib.sha256(raw).hexdigest()


def _planned_sidecar(rows, key, pinned):
    new_rows = copy.deepcopy(rows)
    row = new_rows[key]
    row['pinned'] = pinned
    try:
        text = json.dumps(new_rows, indent=2, sort_keys=True) + '\n'
        raw = text.encode('utf-8')
    except (TypeError, ValueError, RecursionError, OverflowError, UnicodeError):
        raise b.BridgeError('Cannot update plugin install metadata') from None
    if len(raw) > MAX_SIDECAR_BYTES:
        raise b.BridgeError('plugin install metadata is too large')
    return new_rows, text, hashlib.sha256(raw).hexdigest()


def _set_plugin_update_pin_impl(bot: str, plugin: str, pinned: bool = True, reason: str = '',
                               expected_revision: str = '', dry_run: bool = True) -> dict:
    """Preview or explicitly apply a pin toggle for an existing tracked plugin record."""
    name = _authorize_bot(bot, 'operate')
    plugin = _validate_pin_inputs(plugin, pinned, reason, expected_revision, dry_run)
    profile_name, home = b._profile_home(name)
    _require_profile_dir(home)
    observed_at = w.now()

    def not_found():
        return {
            'bot': profile_name,
            'plugin': plugin,
            'found': False,
            'code': 'plugin_not_found',
            'applied': False,
            'would_change': False,
            'dry_run': dry_run,
            'writes_performed': False,
            'approval_required': False,
            'observed_at': observed_at,
        }

    def not_pinnable(key, sidecar_rev, evidence):
        return {
            'bot': profile_name,
            'plugin': key,
            'plugin_key': key,
            'found': True,
            'code': 'plugin_not_pinnable',
            'evidence': evidence,
            'applied': False,
            'would_change': False,
            'dry_run': dry_run,
            'sidecar_revision': sidecar_rev,
            'sidecar_revision_before': sidecar_rev,
            'sidecar_revision_after': sidecar_rev,
            'sidecar_revision_current': sidecar_rev,
            'sidecar_revision_proposed': sidecar_rev,
            'previous_revision': sidecar_rev,
            'revision': sidecar_rev,
            'revision_conflict': False,
            'validation': {'valid': True, 'plugin_present': True, 'sidecar_trusted': True,
                           'tracked_row_present': False},
            'valid': True,
            'warnings': [evidence],
            'writes_performed': False,
            'approval_required': False,
            'observed_at': observed_at,
        }

    def conflict_result(key, before, row_revision, sidecar_rev):
        return {
            'bot': profile_name,
            'plugin': key,
            'plugin_key': key,
            'found': True,
            'code': 'revision_conflict',
            'current_pinned': before['pinned'],
            'proposed_pinned': pinned,
            'pinned_before': before['pinned'],
            'pinned_after': before['pinned'],
            'current_revision': row_revision,
            'source_redacted': before['source_redacted'],
            'before': before,
            'after': before,
            'pin_before': before,
            'pin_after': before,
            'pin': before,
            'pin_preserved': True,
            'sidecar_revision': sidecar_rev,
            'sidecar_revision_before': sidecar_rev,
            'sidecar_revision_after': sidecar_rev,
            'sidecar_revision_current': sidecar_rev,
            'sidecar_revision_proposed': sidecar_rev,
            'previous_revision': sidecar_rev,
            'revision': sidecar_rev,
            'revision_conflict': True,
            'validation': {'valid': True, 'plugin_present': True, 'sidecar_trusted': True,
                           'tracked_row_present': True, 'expected_revision_matches': False},
            'valid': True,
            'would_change': False,
            'applied': False,
            'dry_run': dry_run,
            'writes_performed': False,
            'approval_required': False,
            'update_applied': False,
            'capability_grants_changed': False,
            'downloads_performed': False,
            'restart_performed': False,
            'network_calls': 0,
            'warnings': [],
            'observed_at': observed_at,
        }

    def unchanged_result(key, before, row_revision, sidecar_rev):
        return {
            'bot': profile_name,
            'plugin': key,
            'plugin_key': key,
            'found': True,
            'code': 'unchanged',
            'current_pinned': before['pinned'],
            'proposed_pinned': pinned,
            'pinned_before': before['pinned'],
            'pinned_after': before['pinned'],
            'current_revision': row_revision,
            'pin_revision': row_revision if before['pinned'] else None,
            'source_redacted': before['source_redacted'],
            'before': before,
            'after': before,
            'pin_before': before,
            'pin_after': before,
            'pin': before,
            'pin_preserved': True,
            'sidecar_revision': sidecar_rev,
            'sidecar_revision_before': sidecar_rev,
            'sidecar_revision_after': sidecar_rev,
            'sidecar_revision_current': sidecar_rev,
            'sidecar_revision_proposed': sidecar_rev,
            'previous_revision': sidecar_rev,
            'revision': sidecar_rev,
            'revision_conflict': False,
            'validation': {'valid': True, 'plugin_present': True, 'sidecar_trusted': True,
                           'tracked_row_present': True, 'expected_revision_matches': True},
            'valid': True,
            'would_change': False,
            'applied': False,
            'dry_run': dry_run,
            'writes_performed': False,
            'approval_required': False,
            'update_applied': False,
            'capability_grants_changed': False,
            'downloads_performed': False,
            'restart_performed': False,
            'network_calls': 0,
            'warnings': [],
            'observed_at': observed_at,
        }

    if dry_run:
        with wave6.directory(home, 'plugins') as plugins_dir:
            if plugins_dir is None:
                return not_found()
            _require_pinned_dir(plugins_dir, 'plugin directory')
            located = _locate_plugin(plugins_dir, plugin)
            if located is None:
                return not_found()
            key, _info = located
            rows, raw = _read_sidecar(plugins_dir)
        row = rows.get(key)
        sidecar_rev = _sidecar_revision(raw)
        if row is None:
            return not_pinnable(key, sidecar_rev, 'no_tracked_install_metadata_row')
        if not _valid_tracked_row(row):
            return not_pinnable(key, sidecar_rev, 'tracked_install_metadata_incomplete')
        row_revision = row['revision']
        before = _pin_summary(row, key)
        conflict = bool(expected_revision and expected_revision not in (sidecar_rev, row_revision))
        _new_rows, _text, proposed_rev = _planned_sidecar(rows, key, pinned)
        after_row = copy.deepcopy(row)
        after_row['pinned'] = pinned
        after = _pin_summary(after_row, key)
        would_change = (before['pinned'] != pinned) and not conflict
        validation = {
            'valid': True,
            'plugin_present': True,
            'sidecar_trusted': True,
            'tracked_row_present': True,
            'expected_revision_matches': not conflict,
        }
        return {
            'bot': profile_name,
            'plugin': key,
            'plugin_key': key,
            'found': True,
            'current_pinned': before['pinned'],
            'proposed_pinned': pinned,
            'pinned_before': before['pinned'],
            'pinned_after': after['pinned'] if not conflict else before['pinned'],
            'current_revision': row_revision,
            'pin_revision': row_revision if before['pinned'] else None,
            'source_redacted': before['source_redacted'],
            'before': before,
            'after': after if not conflict else before,
            'pin_before': before,
            'pin_after': after if not conflict else before,
            'pin': before,
            'pin_preserved': True,
            'sidecar_revision': sidecar_rev,
            'sidecar_revision_before': sidecar_rev,
            'sidecar_revision_after': sidecar_rev,
            'sidecar_revision_current': sidecar_rev,
            'sidecar_revision_proposed': proposed_rev,
            'previous_revision': sidecar_rev,
            'revision': sidecar_rev,
            'revision_conflict': conflict,
            'validation': validation,
            'valid': True,
            'would_change': would_change,
            'applied': False,
            'dry_run': True,
            'writes_performed': False,
            'approval_required': False,
            'update_applied': False,
            'capability_grants_changed': False,
            'downloads_performed': False,
            'restart_performed': False,
            'network_calls': 0,
            'warnings': [],
            'observed_at': observed_at,
        }

    # Explicit apply path: preflight without locking so missing/unchanged/conflicting
    # requests touch nothing, then hold the profile write lock and re-verify before writing.
    with wave6.directory(home, 'plugins') as plugins_dir:
        if plugins_dir is None:
            return not_found()
        _require_pinned_dir(plugins_dir, 'plugin directory')
        located = _locate_plugin(plugins_dir, plugin)
        if located is None:
            return not_found()
        key, _info = located
        rows, raw = _read_sidecar(plugins_dir)
    row = rows.get(key)
    sidecar_rev = _sidecar_revision(raw)
    if row is None:
        return not_pinnable(key, sidecar_rev, 'no_tracked_install_metadata_row')
    if not _valid_tracked_row(row):
        return not_pinnable(key, sidecar_rev, 'tracked_install_metadata_incomplete')
    preflight_row_revision = row['revision']
    before = _pin_summary(row, key)
    if expected_revision and expected_revision not in (sidecar_rev, preflight_row_revision):
        return conflict_result(key, before, preflight_row_revision, sidecar_rev)
    if before['pinned'] == pinned:
        return unchanged_result(key, before, preflight_row_revision, sidecar_rev)
    # Validate serialization and the sidecar size bound before creating a lock file.
    _planned_sidecar(rows, key, pinned)

    with b._profile_write_lock(home):
        with wave6.directory(home, 'plugins') as plugins_dir:
            if plugins_dir is None:
                return not_found()
            _require_pinned_dir(plugins_dir, 'plugin directory')
            located = _locate_plugin(plugins_dir, plugin)
            if located is None:
                return not_found()
            key, _info = located
            rows, raw = _read_sidecar(plugins_dir)
            row = rows.get(key)
            sidecar_rev = _sidecar_revision(raw)
            if row is None:
                return not_pinnable(key, sidecar_rev, 'no_tracked_install_metadata_row')
            if not _valid_tracked_row(row):
                return not_pinnable(key, sidecar_rev, 'tracked_install_metadata_incomplete')
            row_revision = row['revision']
            before = _pin_summary(row, key)
            if row_revision != preflight_row_revision:
                return conflict_result(key, before, row_revision, sidecar_rev)
            if expected_revision and expected_revision not in (sidecar_rev, row_revision):
                return conflict_result(key, before, row_revision, sidecar_rev)
            if before['pinned'] == pinned:
                return unchanged_result(key, before, row_revision, sidecar_rev)
            new_rows, text, proposed_rev = _planned_sidecar(rows, key, pinned)
            if hashlib.sha256(text.encode('utf-8')).hexdigest() != proposed_rev:
                raise b.BridgeError('Cannot update plugin install metadata')
            target = plugins_dir / '.install-metadata.json'
            try:
                b._atomic_write_text(target, text, 0o600)
            except (OSError, ValueError, b.BridgeError):
                raise b.BridgeError('Cannot update plugin install metadata') from None
            after_raw = _read_trusted_bytes(
                plugins_dir, '.install-metadata.json', MAX_SIDECAR_BYTES, 'plugin install metadata')
            after_rev = _sidecar_revision(after_raw)
            if after_rev != proposed_rev:
                raise b.BridgeError('Plugin install metadata verification failed')
            after_row = new_rows[key]
            after = _pin_summary(after_row, key)
        w.record_audit(profile_name, 'set_plugin_update_pin', 'operate', revision=after_rev,
                       before_hash=sidecar_rev, after_hash=after_rev, outcome='success')
    audit_meta = {
        'action': 'set_plugin_update_pin',
        'outcome': 'success',
        'revision': after_rev,
        'before_hash': sidecar_rev,
        'after_hash': after_rev,
    }
    return {
        'bot': profile_name,
        'plugin': key,
        'plugin_key': key,
        'found': True,
        'current_pinned': before['pinned'],
        'proposed_pinned': pinned,
        'pinned_before': before['pinned'],
        'pinned_after': after['pinned'],
        'current_revision': row_revision,
        'pin_revision': row_revision if after['pinned'] else None,
        'source_redacted': before['source_redacted'],
        'before': before,
        'after': after,
        'pin_before': before,
        'pin_after': after,
        'pin': before,
        'pin_preserved': True,
        'sidecar_revision': sidecar_rev,
        'sidecar_revision_before': sidecar_rev,
        'sidecar_revision_after': after_rev,
        'sidecar_revision_current': sidecar_rev,
        'sidecar_revision_proposed': proposed_rev,
        'previous_revision': sidecar_rev,
        'revision': after_rev,
        'revision_conflict': False,
        'validation': {'valid': True, 'plugin_present': True, 'sidecar_trusted': True,
                       'tracked_row_present': True, 'expected_revision_matches': True},
        'valid': True,
        'would_change': True,
        'applied': True,
        'dry_run': False,
        'writes_performed': True,
        'approval_required': False,
        'update_applied': False,
        'capability_grants_changed': False,
        'downloads_performed': False,
        'restart_performed': False,
        'network_calls': 0,
        'audit': audit_meta,
        'warnings': [],
        'observed_at': observed_at,
    }


def list_bot_plugins(bot: str) -> dict:
    """List installed profile plugins with redacted metadata and pin state."""
    return _safe_result(_list_bot_plugins_impl(bot))


def preview_plugin_update(bot: str, plugin: str, candidate: dict | None = None) -> dict:
    """Preview plugin update impact without writing, downloading, or reloading."""
    return _safe_result(_preview_plugin_update_impl(bot, plugin, candidate))


def set_plugin_update_pin(bot: str, plugin: str, pinned: bool = True, reason: str = '',
                          expected_revision: str = '', dry_run: bool = True) -> dict:
    """Preview or explicitly apply a pin toggle for an existing tracked plugin row."""
    return _safe_result(_set_plugin_update_pin_impl(
        bot, plugin, pinned, reason, expected_revision, dry_run))
