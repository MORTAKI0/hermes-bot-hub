"""Governed MCP connector configuration, permission previews, discovery and health."""
from __future__ import annotations

import fnmatch
import ipaddress
import json
import math
import os
import re
import select
import signal
import subprocess
import time
from urllib.parse import urlsplit

import httpx

import wave1 as w
import wave6

b = None

SERVER_NAME_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z')
ENV_NAME_RE = re.compile(r'[A-Z][A-Z0-9_]{1,63}\Z')
REF_VAR_RE = re.compile(r'[A-Z][A-Z0-9_]{0,63}\Z')
HEADER_NAME_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,128}\Z")
PATTERN_RE = re.compile(r'[A-Za-z0-9._:*-]{1,128}\Z')

REFERENCE_RE = re.compile(
    r'\$\{env:([A-Za-z_][A-Za-z0-9_]*)\}|\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$env:([A-Za-z_][A-Za-z0-9_]*)')
LEFTOVER_REF_RE = re.compile(r'\$\{[^}]*\}|\$env:[A-Za-z_][A-Za-z0-9_]*')
STRICT_REF_TOKEN = (
    r'(?:\$\{env:[A-Z][A-Z0-9_]{0,63}\}|\$\{[A-Z][A-Z0-9_]{0,63}\}|\$env:[A-Z][A-Z0-9_]{0,63})')
SINGLE_REF_RE = re.compile(rf'^({STRICT_REF_TOKEN})\Z')
HEADER_REF_VALUE_RE = re.compile(
    rf'^(?:(?:[A-Za-z][A-Za-z0-9._-]{{0,31}})[ \t]+)?'
    rf'{STRICT_REF_TOKEN}(?:(?:[ \t]+|:[ \t]*){STRICT_REF_TOKEN})*\Z')
ARG_FLAG_RE = re.compile(r'--?[A-Za-z0-9][A-Za-z0-9._-]*\Z')
ARG_FLAG_ASSIGN_RE = re.compile(r'(--?[A-Za-z0-9][A-Za-z0-9._-]*)=(.*)\Z', re.S)
ARG_SCHEME_PREFIX_RE = re.compile(r'(?i)(?:bearer|basic|token)\s*\Z')

MAX_ARGS = 100
MAX_ARG_LEN = 1000
MAX_COMMAND_LEN = 1024
MAX_URL_LEN = 2048
MAX_REFS = 50
MAX_ENV_NAMES = 200
MAX_HEADER_NAMES = 200
MAX_PATTERNS = 200
MAX_PATTERN_LEN = 128
MAX_ENV_VALUE_LEN = 256
MAX_HEADER_VALUE_LEN = 512
MAX_OUTPUT_BYTES = 1024 * 1024
MAX_TOOLS = 500
MAX_TOOL_NAME_LEN = 256
MAX_STDERR_BYTES = 64 * 1024
MAX_SSE_EVENTS = 2000
MAX_LISTED_NAMES = 200

BASE_ENV_KEYS = ('PATH', 'HOME', 'USER', 'LANG', 'LC_ALL', 'TERM', 'SHELL', 'TMPDIR')
SAFE_LITERAL_RE = re.compile(r'[A-Za-z0-9._/:-]{1,256}\Z')
SECRET_ENV_RE = re.compile(r'(?i)(key|token|secret|password|auth|credential)')
FORBIDDEN_HEADER_NAMES = frozenset({
    'host', 'content-length', 'transfer-encoding', 'connection', 'keep-alive',
    'proxy-authenticate', 'proxy-authorization', 'te', 'trailer', 'upgrade',
    'expect',
})
BLOCKED_HOSTNAMES = frozenset({
    'localhost', 'localhost.localdomain', 'metadata', 'metadata.google.internal',
    'instance-data', 'instance-data.ec2.internal',
})


def _has_control(value):
    return any(ord(char) < 32 or ord(char) == 127 for char in value)


def _validate_bot_name(bot):
    return b._profile_home(bot)


def _validate_server_name(server_name):
    if not isinstance(server_name, str) or not SERVER_NAME_RE.fullmatch(server_name):
        raise b.BridgeError('Invalid MCP server_name')


def _validate_edit_inputs(expected_revision, dry_run):
    if not isinstance(expected_revision, str) or type(dry_run) is not bool:
        raise b.BridgeError('expected_revision must be a string and dry_run must be a boolean')


def _reference_names(value):
    names = set()
    budget = [500]

    def walk(item, depth):
        if depth > 16 or budget[0] <= 0 or len(names) >= MAX_LISTED_NAMES:
            return
        budget[0] -= 1
        if isinstance(item, str):
            for match in REFERENCE_RE.finditer(item):
                name = match.group(1) or match.group(2) or match.group(3)
                if name:
                    names.add(name)
        elif isinstance(item, dict):
            for child in item.values():
                walk(child, depth + 1)
                if budget[0] <= 0 or len(names) >= MAX_LISTED_NAMES:
                    return
        elif isinstance(item, list):
            for child in item:
                walk(child, depth + 1)
                if budget[0] <= 0 or len(names) >= MAX_LISTED_NAMES:
                    return

    walk(value, 0)
    return names


def _validate_reference_vars(value):
    for match in REFERENCE_RE.finditer(value):
        name = match.group(1) or match.group(2) or match.group(3)
        if not name or not REF_VAR_RE.fullmatch(name):
            raise b.BridgeError('Invalid credential reference variable name')
    remainder = REFERENCE_RE.sub('', value)
    if '$' in remainder or '{' in remainder or '}' in remainder:
        raise b.BridgeError('Invalid credential reference syntax')


def _is_single_reference(value):
    match = SINGLE_REF_RE.fullmatch(value)
    if not match:
        return False
    _validate_reference_vars(value)
    return True


def _looks_like_secret(value):
    lowered = value.lower()
    if any(token in lowered for token in (
            'sk-', 'ghp_', 'gho_', 'ghs_', 'github_pat_', 'xoxb-', 'xoxp-', 'xoxa-',
            'akia', 'aiza', '-----begin', 'bearer ', 'basic ',
            'secret', 'password', 'passwd', 'token', 'credential', 'authorization')):
        return True
    if re.search(r'(?i)(api[_-]?key)\s*=', value):
        return True
    if re.search(r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}', value):
        return True
    return False


def _validate_env_refs(env_refs):
    if env_refs is None:
        return {}
    if not isinstance(env_refs, dict) or len(env_refs) > MAX_REFS:
        raise b.BridgeError('env_refs must be a mapping with at most 50 entries')
    out = {}
    for key, value in env_refs.items():
        if not isinstance(key, str) or not ENV_NAME_RE.fullmatch(key):
            raise b.BridgeError('Invalid environment variable name in env_refs')
        if not isinstance(value, str) or not value or len(value) > MAX_HEADER_VALUE_LEN:
            raise b.BridgeError('Invalid environment reference value')
        if _has_control(value):
            raise b.BridgeError('Invalid environment reference value')
        try:
            value.encode('utf-8')
        except UnicodeEncodeError:
            raise b.BridgeError('Invalid environment reference value') from None
        if SECRET_ENV_RE.search(key):
            if not _is_single_reference(value):
                raise b.BridgeError('Secret-like env_refs values must be ${VAR} or ${env:VAR} references')
        else:
            if '$' in value or '{' in value or '}' in value:
                if len(value) > MAX_HEADER_VALUE_LEN:
                    raise b.BridgeError('Invalid environment value')
                _validate_reference_vars(value)
                literals = REFERENCE_RE.sub('', value)
                if literals and not re.fullmatch(r'[A-Za-z0-9._/:-]*', literals):
                    raise b.BridgeError('Invalid environment literal value')
                if _looks_like_secret(literals):
                    raise b.BridgeError('Raw secret values are not allowed in env_refs')
            else:
                if not SAFE_LITERAL_RE.fullmatch(value) or _looks_like_secret(value):
                    raise b.BridgeError('Invalid environment literal value')
        out[key] = value
    return out


def _validate_header_refs(header_refs, transport):
    if header_refs is None:
        return {}
    if not isinstance(header_refs, dict) or len(header_refs) > MAX_REFS:
        raise b.BridgeError('header_refs must be a mapping with at most 50 entries')
    if header_refs and transport != 'http':
        raise b.BridgeError('header_refs require http transport')
    out = {}
    seen = set()
    for key, value in header_refs.items():
        if not isinstance(key, str) or not HEADER_NAME_RE.fullmatch(key):
            raise b.BridgeError('Invalid HTTP header name in header_refs')
        if key.lower() in seen:
            raise b.BridgeError('Duplicate HTTP header name in header_refs')
        if key.lower() in FORBIDDEN_HEADER_NAMES:
            raise b.BridgeError('Unsupported HTTP header name in header_refs')
        seen.add(key.lower())
        if (not isinstance(value, str) or not value or len(value) > MAX_HEADER_VALUE_LEN
                or _has_control(value) or value != value.strip()):
            raise b.BridgeError('Invalid HTTP header reference value')
        try:
            value.encode('utf-8')
        except UnicodeEncodeError:
            raise b.BridgeError('Invalid HTTP header reference value') from None
        if not HEADER_REF_VALUE_RE.fullmatch(value):
            raise b.BridgeError('Header reference values must contain an optional auth scheme and ${VAR} references only')
        _validate_reference_vars(value)
        out[key] = value
    return out


def _validate_transport(transport, command, url):
    if not isinstance(transport, str) or not isinstance(command, str) or not isinstance(url, str):
        raise b.BridgeError('transport, command, and url must be strings')
    chosen = transport.strip().lower()
    if chosen not in ('', 'http', 'stdio'):
        raise b.BridgeError('Unsupported MCP transport')
    if chosen == '':
        if bool(url) == bool(command):
            raise b.BridgeError('Specify exactly one of command or url')
        chosen = 'http' if url else 'stdio'
    if chosen == 'http':
        if not url or command:
            raise b.BridgeError('http transport requires url and no command')
    else:
        if not command or url:
            raise b.BridgeError('stdio transport requires command and no url')
    return chosen


def _unsafe_url_host(hostname):
    host = hostname.rstrip('.').lower()
    if not host or '%' in host:
        return True
    if host in BLOCKED_HOSTNAMES:
        return True
    if host.endswith(('.localhost', '.local', '.internal', '.localdomain')):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        labels = host.split('.')
        if labels and all(re.fullmatch(r'(?:0x[0-9a-f]+|[0-9]+)', label) for label in labels):
            return True
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return not address.is_global or bool(
        address.is_private or address.is_loopback or address.is_link_local
        or address.is_multicast or address.is_reserved or address.is_unspecified)


def _validate_url(url):
    if not isinstance(url, str) or not url or len(url) > MAX_URL_LEN:
        raise b.BridgeError('Invalid MCP URL')
    if any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in url):
        raise b.BridgeError('Invalid MCP URL')
    clean = wave6.safe_url(url)
    if not clean or clean == '[REDACTED]' or clean != url:
        raise b.BridgeError('Invalid MCP URL: use http(s) without credentials, query, or fragment')
    try:
        url.encode('utf-8')
        parsed = urlsplit(url)
        hostname = parsed.hostname
        port = parsed.port
    except (UnicodeEncodeError, ValueError):
        raise b.BridgeError('Invalid MCP URL') from None
    if not hostname or (port is not None and not 1 <= port <= 65535) or _unsafe_url_host(hostname):
        raise b.BridgeError('Invalid MCP URL: host is not allowed')
    return url


def _validate_command(command):
    if not isinstance(command, str) or not command or len(command) > MAX_COMMAND_LEN:
        raise b.BridgeError('Invalid stdio command')
    if command != command.strip() or _has_control(command):
        raise b.BridgeError('Invalid stdio command')
    if '$' in command or '{' in command or '}' in command:
        raise b.BridgeError('stdio command must not contain references')
    try:
        command.encode('utf-8')
    except UnicodeEncodeError:
        raise b.BridgeError('Invalid stdio command') from None
    return command


def _looks_like_secret_arg(value):
    if ARG_FLAG_RE.fullmatch(value):
        return False
    match = ARG_FLAG_ASSIGN_RE.fullmatch(value)
    if match:
        rhs = match.group(2)
        remainder = REFERENCE_RE.sub('', rhs)
        if not remainder:
            return False
        return _looks_like_secret(value)
    remainder = REFERENCE_RE.sub('', value)
    if not remainder or ARG_SCHEME_PREFIX_RE.fullmatch(remainder):
        return False
    return _looks_like_secret(remainder)


def _validate_args(args, *, reject_raw_secrets=True):
    if args is None:
        return []
    if not isinstance(args, list) or len(args) > MAX_ARGS:
        raise b.BridgeError('args must be a list of at most 100 strings')
    out = []
    for value in args:
        if not isinstance(value, str) or len(value) > MAX_ARG_LEN or _has_control(value):
            raise b.BridgeError('Invalid stdio argument')
        try:
            value.encode('utf-8')
        except UnicodeEncodeError:
            raise b.BridgeError('Invalid stdio argument') from None
        if reject_raw_secrets and _looks_like_secret_arg(value):
            raise b.BridgeError('Raw secret values are not allowed in args; use ${VAR} references')
        out.append(value)
    return out


def _is_universal_pattern(pattern):
    return (isinstance(pattern, str) and '*' in pattern
            and bool(pattern) and all(char in '*/' for char in pattern))


def _validate_patterns(values, field):
    if values is None:
        return []
    if not isinstance(values, list) or len(values) > MAX_PATTERNS:
        raise b.BridgeError(f'{field} must be a list of at most 200 tool name patterns')
    out = []
    seen = set()
    for pattern in values:
        if not isinstance(pattern, str) or not pattern or len(pattern) > MAX_PATTERN_LEN:
            raise b.BridgeError(f'Invalid tool pattern in {field}')
        universal = _is_universal_pattern(pattern)
        if not PATTERN_RE.fullmatch(pattern) and not universal:
            raise b.BridgeError(f'Invalid tool pattern in {field}')
        if _has_control(pattern):
            raise b.BridgeError(f'Invalid tool pattern in {field}')
        if pattern not in seen:
            seen.add(pattern)
            out.append(pattern)
    return out


def _validate_platforms(platforms):
    if platforms is None:
        return None
    if not isinstance(platforms, list) or len(platforms) > MAX_PATTERNS:
        raise b.BridgeError('platforms must be a list with at most 200 entries')
    out = []
    for platform in platforms:
        if not isinstance(platform, str) or platform not in wave6.TOOLSET_PLATFORMS:
            raise b.BridgeError('Unsupported platform in platforms')
        if platform not in out:
            out.append(platform)
    return out


def _safe_name(value, limit=64):
    if not isinstance(value, str):
        return ''
    cleaned = w.redact(value)
    cleaned = ''.join(char for char in cleaned if ord(char) >= 32 and ord(char) != 127)
    return cleaned[:limit]


def _bounded_names(mapping, limit=MAX_LISTED_NAMES):
    if not isinstance(mapping, dict):
        return []
    names = set()
    for index, key in enumerate(mapping):
        if index >= limit * 20:
            break
        if isinstance(key, str) and key:
            cleaned = _safe_name(key, 64)
            if cleaned:
                names.add(cleaned)
    return sorted(names)[:limit]


def _raw_filter_values(raw):
    if isinstance(raw, str):
        return [raw]
    if isinstance(raw, list):
        return raw[:MAX_PATTERNS]
    return []


def _tools_filter_summary(server):
    raw = server.get('tools')
    if not isinstance(raw, dict):
        raw = server.get('tools_filter') if isinstance(server.get('tools_filter'), dict) else {}
    result = {}
    for field in ('include', 'exclude'):
        values = []
        seen = set()
        for item in _raw_filter_values(raw.get(field)):
            if not isinstance(item, str) or not item:
                continue
            cleaned = _safe_name(item, MAX_PATTERN_LEN)
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                values.append(cleaned)
        result[field] = values[:MAX_PATTERNS]
    return result


def _is_restricted(include):
    return bool(include) and not any(_is_universal_pattern(pattern) for pattern in include)


def _enumerated_tools(include, exclude):
    if not include:
        return None
    if any(any(mark in pattern for mark in ('*', '?', '[')) for pattern in include):
        return None
    result = []
    for name in include:
        if any(fnmatch.fnmatchcase(name, pattern) for pattern in exclude):
            continue
        if name not in result:
            result.append(name)
    return sorted(result)


def _credential_ref_names(server):
    refs = set()
    for field in ('env', 'headers'):
        value = server.get(field)
        if isinstance(value, dict):
            for index, item in enumerate(value.values()):
                if index >= MAX_REFS * 4 or len(refs) >= MAX_LISTED_NAMES:
                    break
                refs.update(_reference_names(item))
    if isinstance(server.get('url'), str):
        refs.update(_reference_names(server['url']))
    args = server.get('args')
    if isinstance(args, list):
        for item in args[:MAX_ARGS]:
            if isinstance(item, str) and len(refs) < MAX_LISTED_NAMES:
                refs.update(_reference_names(item))
    return sorted(refs)[:MAX_LISTED_NAMES]


def _platform_membership(config, server_name):
    plat_map = config.get('platform_toolsets')
    if not isinstance(plat_map, dict):
        return []
    names = {server_name, f'mcp-{server_name}'}
    platforms = set()
    for index, (platform, items) in enumerate(plat_map.items()):
        if index >= MAX_LISTED_NAMES * 10:
            break
        if not isinstance(platform, str) or not isinstance(items, list):
            continue
        if any(isinstance(item, str) and item in names for item in items[:MAX_LISTED_NAMES]):
            platforms.add(w.redact(platform))
    return sorted(platforms)[:MAX_LISTED_NAMES]


def _declared_surface(enabled, transport_type, tools_filter, restricted,
                      platforms, credential_ref_names, enumerated_tools):
    return dict(
        configured=True,
        enabled=bool(enabled),
        transport_type=transport_type,
        tools_filter=dict(include=list(tools_filter['include']), exclude=list(tools_filter['exclude'])),
        restricted=bool(restricted),
        platform_membership=list(platforms),
        credential_ref_names=list(credential_ref_names),
        tool_surface='enumerated' if enumerated_tools is not None else 'unverified',
        exposure='scoped' if restricted else 'unrestricted_or_unverified',
    )


def _connector_surface(server, config, server_name, *, exists=True):
    if not exists or not isinstance(server, dict):
        return dict(
            exists=False,
            enabled=False,
            transport_type='',
            url_host_or_command='',
            args_count=0,
            env_var_names=[],
            header_names=[],
            credential_ref_names=[],
            tools_filter={'include': [], 'exclude': []},
            restricted=False,
            platforms=[],
            platform_membership=[],
            enumerated_tools=None,
            declared_surface=dict(
                configured=False, enabled=False, transport_type='',
                tools_filter={'include': [], 'exclude': []}, restricted=False,
                platform_membership=[], credential_ref_names=[],
                tool_surface='unverified', exposure='unconfigured',
            ),
        )
    summary = wave6.server_summary(server)
    tools_filter = _tools_filter_summary(server)
    restricted = _is_restricted(tools_filter['include'])
    refs = _credential_ref_names(server)
    platforms = _platform_membership(config, server_name)
    enumerated = _enumerated_tools(tools_filter['include'], tools_filter['exclude'])
    args = server.get('args')
    return dict(
        exists=True,
        enabled=bool(summary['enabled']),
        transport_type=summary['transport_type'],
        url_host_or_command=summary['url_host_or_command'],
        args_count=len(args) if isinstance(args, list) else 0,
        env_var_names=_bounded_names(server.get('env')),
        header_names=_bounded_names(server.get('headers')),
        credential_ref_names=refs,
        tools_filter=tools_filter,
        restricted=restricted,
        platforms=platforms,
        platform_membership=platforms,
        enumerated_tools=enumerated,
        declared_surface=_declared_surface(
            summary['enabled'], summary['transport_type'], tools_filter, restricted,
            platforms, refs, enumerated),
    )


def _summary_changes(before, after):
    before_inc = set(before['tools_filter']['include'])
    after_inc = set(after['tools_filter']['include'])
    before_exc = set(before['tools_filter']['exclude'])
    after_exc = set(after['tools_filter']['exclude'])
    added_tool_patterns = sorted(after_inc - before_inc)
    removed_tool_patterns = sorted(before_inc - after_inc)
    added_exclude = sorted(after_exc - before_exc)
    removed_exclude = sorted(before_exc - after_exc)

    if after.get('enumerated_tools') is None:
        added_tools = []
        removed_tools = []
    elif before['exists'] and before.get('enumerated_tools') is None:
        added_tools = []
        removed_tools = []
    else:
        before_tools = set(before.get('enumerated_tools') or []) if before['exists'] else set()
        after_tools = set(after.get('enumerated_tools') or [])
        added_tools = sorted(after_tools - before_tools)
        removed_tools = sorted(before_tools - after_tools)

    before_refs = set(before['credential_ref_names'])
    after_refs = set(after['credential_ref_names'])
    before_platforms = set(before['platform_membership'])
    after_platforms = set(after['platform_membership'])
    added_platforms = sorted(after_platforms - before_platforms)
    removed_platforms = sorted(before_platforms - after_platforms)

    enabled_changed = before['enabled'] != after['enabled']
    transport_changed = before['transport_type'] != after['transport_type']
    permission_changes = []
    permission_changes.extend(f'allow_pattern_added: {item}' for item in added_tool_patterns)
    permission_changes.extend(f'allow_pattern_removed: {item}' for item in removed_tool_patterns)
    permission_changes.extend(f'deny_pattern_added: {item}' for item in added_exclude)
    permission_changes.extend(f'deny_pattern_removed: {item}' for item in removed_exclude)
    permission_changes.extend(f'platform_access_added: {item}' for item in added_platforms)
    permission_changes.extend(f'platform_access_removed: {item}' for item in removed_platforms)
    if enabled_changed:
        permission_changes.append(
            f"enabled_changed: {str(before['enabled']).lower()} -> {str(after['enabled']).lower()}")
    if transport_changed:
        permission_changes.append(
            f"transport_changed: {before['transport_type'] or 'none'} -> {after['transport_type'] or 'none'}")

    return dict(
        added_tool_patterns=added_tool_patterns,
        removed_tool_patterns=removed_tool_patterns,
        added_exclude_patterns=added_exclude,
        removed_exclude_patterns=removed_exclude,
        added_tools=added_tools,
        removed_tools=removed_tools,
        added_credential_refs=sorted(after_refs - before_refs),
        removed_credential_refs=sorted(before_refs - after_refs),
        added_platforms=added_platforms,
        removed_platforms=removed_platforms,
        permission_changes=permission_changes,
        enabled_changed=enabled_changed,
        transport_changed=transport_changed,
    )


def list_mcp_connectors(bot: str) -> dict:
    """Return credential-free summaries for every configured MCP connector."""
    name, home = _validate_bot_name(bot)
    w.authorize(name, 'read')
    config = wave6.load_config(home)
    servers = config.get('mcp_servers')
    if servers is None:
        servers = {}
    if not isinstance(servers, dict):
        raise b.BridgeError('Invalid mcp_servers configuration')
    revision = w.profile_revision(home)
    observed_at = w.now()
    connectors = []
    for server_name, server in sorted(servers.items(), key=lambda item: str(item[0])):
        if not isinstance(server_name, str) or not isinstance(server, dict):
            raise b.BridgeError('Invalid mcp_servers configuration')
        surface = _connector_surface(server, config, server_name)
        summary = wave6.server_summary(server)
        connectors.append(dict(
            server_name=_safe_name(server_name, 64),
            transport_type=surface['transport_type'],
            enabled=surface['enabled'],
            url_host_or_command=summary['url_host_or_command'],
            args_count=surface['args_count'],
            env_var_names=surface['env_var_names'],
            header_names=surface['header_names'],
            credential_ref_names=surface['credential_ref_names'],
            tools_filter=surface['tools_filter'],
            restricted=surface['restricted'],
            platform_membership=surface['platform_membership'],
            platforms=surface['platforms'],
            declared_surface=surface['declared_surface'],
            config_revision=revision,
            observed_at=observed_at,
        ))
    return dict(bot=name, connectors=connectors, count=len(connectors),
                config_revision=revision, revision=revision, observed_at=observed_at)


def _apply_platform_membership(config, server_name, platforms):
    plat_map = config.get('platform_toolsets')
    if plat_map is None:
        plat_map = {}
        config['platform_toolsets'] = plat_map
    if not isinstance(plat_map, dict):
        raise b.BridgeError('Invalid platform_toolsets configuration')
    desired = set(platforms)
    names = {server_name, f'mcp-{server_name}'}
    keys = list(plat_map.keys())
    for platform in platforms:
        if platform not in keys:
            keys.append(platform)
    for platform in keys:
        if not isinstance(platform, str):
            continue
        if platform in plat_map:
            items = plat_map[platform]
            if not isinstance(items, list):
                raise b.BridgeError('Invalid platform_toolsets configuration')
            cleaned = [item for item in items if not (isinstance(item, str) and item in names)]
            if platform in desired:
                cleaned.append(server_name)
            if cleaned != items:
                plat_map[platform] = cleaned
        elif platform in desired:
            plat_map[platform] = [server_name]


def configure_mcp_connector(
    bot: str,
    server_name: str,
    transport: str = '',
    command: str = '',
    args: list[str] | None = None,
    url: str = '',
    env_refs: dict | None = None,
    header_refs: dict | None = None,
    enabled: bool | None = None,
    tools_include: list[str] | None = None,
    tools_exclude: list[str] | None = None,
    platforms: list[str] | None = None,
    expected_revision: str = '',
    dry_run: bool = True,
) -> dict:
    """Preview or apply a scoped MCP connector using credential references only."""
    name, _home = _validate_bot_name(bot)
    w.authorize(name, 'operate')
    _validate_server_name(server_name)
    _validate_edit_inputs(expected_revision, dry_run)
    if enabled is not None and type(enabled) is not bool:
        raise b.BridgeError('enabled must be null or a boolean')

    chosen = _validate_transport(transport, command, url)
    if chosen == 'http':
        validated_url = _validate_url(url)
        validated_command = ''
        validated_args = []
    else:
        validated_command = _validate_command(command)
        validated_args = _validate_args(args)
        validated_url = ''
    validated_env = _validate_env_refs(env_refs)
    validated_headers = _validate_header_refs(header_refs, chosen)
    include = _validate_patterns(tools_include, 'tools_include')
    exclude = _validate_patterns(tools_exclude, 'tools_exclude')
    resolved_platforms = _validate_platforms(platforms)

    def update(profile_name, config):
        servers = config.get('mcp_servers')
        if servers is None:
            servers = {}
            config['mcp_servers'] = servers
        if not isinstance(servers, dict):
            raise b.BridgeError('Invalid mcp_servers configuration')
        if server_name in servers and not isinstance(servers[server_name], dict):
            raise b.BridgeError('Invalid mcp_servers configuration')
        existed = server_name in servers
        mode = 'update' if existed else 'create'
        before = _connector_surface(servers.get(server_name), config, server_name, exists=existed)
        if enabled is None:
            after_enabled = before['enabled'] if existed else False
        else:
            after_enabled = enabled

        if resolved_platforms is not None:
            _apply_platform_membership(config, server_name, resolved_platforms)

        entry = dict(enabled=after_enabled)
        if chosen == 'http':
            entry['url'] = validated_url
            entry['headers'] = dict(validated_headers)
            entry['env'] = dict(validated_env)
        else:
            entry['command'] = validated_command
            entry['args'] = list(validated_args)
            entry['env'] = dict(validated_env)
        entry['tools'] = {'include': list(include), 'exclude': list(exclude)}
        servers[server_name] = entry

        after = _connector_surface(entry, config, server_name, exists=True)
        changes = _summary_changes(before, after)
        would_enable = after['enabled']
        scope_ok = after['restricted']
        warnings = []
        unverified = []
        blockers = []
        if after['enumerated_tools'] is None:
            if not after['tools_filter']['include']:
                if not would_enable:
                    warnings.append('connector_draft_unrestricted: configure a non-empty scoped tools_include before enabling')
                unverified.append('tool_surface_unverified_without_include_filter; run discovery to enumerate tools')
            else:
                unverified.append('tool_surface_unverified_with_glob_patterns; run discovery to enumerate tools')
        if would_enable and not scope_ok:
            message = ('Enabled MCP connectors require a non-empty scoped tools_include filter '
                       'without universal wildcard patterns')
            blockers.append('connector_scope_too_broad: ' + message)
            return dict(
                server_name=_safe_name(server_name, 64),
                mode=mode,
                before=before,
                after=after,
                changes=changes,
                would_enable=would_enable,
                scope_ok=False,
                blockers=blockers,
                warnings=warnings,
                unverified=unverified,
                code='connector_scope_too_broad',
                error=message,
                observed_at=w.now(),
            )
        if not would_enable and not scope_ok and not any('connector_draft_unrestricted' in item for item in warnings):
            warnings.append('connector_draft_unrestricted: configure a non-empty scoped tools_include before enabling')
        out = dict(
            server_name=_safe_name(server_name, 64),
            mode=mode,
            before=before,
            after=after,
            changes=changes,
            would_enable=would_enable,
            scope_ok=scope_ok,
            blockers=blockers,
            warnings=warnings,
            unverified=unverified,
            observed_at=w.now(),
        )
        if not dry_run and (would_enable or changes['enabled_changed']):
            out['gateway_reload_note'] = (
                'Hermes gateway may require reload/profile refresh for MCP connector changes to take effect.'
            )
        return out

    return wave6.edit_config(bot, expected_revision, dry_run, 'configure_mcp_connector', update)


# ---------------------------------------------------------------------------
# Read-only runtime discovery helpers
# ---------------------------------------------------------------------------

def _resolve_runtime_value(value, env_map):
    missing = set()

    def replace(match):
        name = match.group(1) or match.group(2) or match.group(3)
        resolved = env_map.get(name)
        if not isinstance(resolved, str) or resolved == '':
            missing.add(name)
            return ''
        return resolved

    resolved_value = REFERENCE_RE.sub(replace, value)
    if LEFTOVER_REF_RE.search(resolved_value):
        missing.add('unresolved_reference')
    return resolved_value, missing


def _sanitize_text(value, secrets=(), limit=200, strict_secrets=()):
    if not isinstance(value, str):
        value = '' if value is None else str(value)
    candidates = {item for item in secrets if isinstance(item, str) and len(item) >= 4}
    candidates.update(item for item in strict_secrets if isinstance(item, str) and item)
    for secret in sorted(candidates, key=len, reverse=True):
        if secret in value:
            value = value.replace(secret, '[REDACTED]')
    cleaned = w.redact(value)
    cleaned = ''.join(char for char in cleaned if char == '\n' or (ord(char) >= 32 and ord(char) != 127))
    return cleaned[:limit]


def _collect_secret_values(env_values, header_values, extra_values=()):
    secrets = set()

    def add(value):
        if not isinstance(value, str) or not value:
            return
        secrets.add(value)
        pieces = [value]
        parts = value.split(' ', 1)
        if len(parts) == 2 and parts[1]:
            pieces.append(parts[1])
        for piece in pieces:
            for part in re.split(r'[/\\:=,;?#&\s]+', piece):
                if len(part) >= 4:
                    secrets.add(part)

    for value in list(env_values.values()) + list(header_values.values()) + list(extra_values):
        add(value)
    return secrets


def _extract_tool_names(raw_tools):
    names = []
    if not isinstance(raw_tools, list):
        return None
    limit = MAX_TOOLS * 4 + 1
    for item in raw_tools:
        if not isinstance(item, dict):
            continue
        name = item.get('name')
        if not isinstance(name, str) or not name.strip() or _has_control(name):
            continue
        cleaned = _safe_name(name.strip(), MAX_TOOL_NAME_LEN)
        if cleaned:
            names.append(cleaned)
            if len(names) >= limit:
                break
    return names


def _finalize_tool_names(names, secrets, strict_secrets=()):
    cleaned = []
    seen = set()
    for name in names:
        safe = _sanitize_text(name, secrets, MAX_TOOL_NAME_LEN, strict_secrets)
        if safe and safe not in seen:
            seen.add(safe)
            cleaned.append(safe)
    cleaned.sort()
    truncated = len(cleaned) > MAX_TOOLS
    if truncated:
        cleaned = cleaned[:MAX_TOOLS]
    return cleaned, truncated


def _apply_tools_filter(tools, include, exclude):
    effective = []
    for name in tools:
        if include and not any(fnmatch.fnmatchcase(name, pattern) for pattern in include):
            continue
        if exclude and any(fnmatch.fnmatchcase(name, pattern) for pattern in exclude):
            continue
        effective.append(name)
    return sorted(effective)


def _rpc_id_matches(obj, expected_id):
    if not isinstance(obj, dict):
        return False
    value = obj.get('id')
    return type(value) is type(expected_id) and value == expected_id


def _parse_sse_rpc(text, expected_id):
    data_lines = []
    events = []
    for line in text.splitlines():
        if line.startswith('data:'):
            data_lines.append(line[5:].lstrip())
        elif line.strip() == '' and data_lines:
            events.append('\n'.join(data_lines))
            data_lines = []
        if len(events) > MAX_SSE_EVENTS:
            break
    if data_lines:
        events.append('\n'.join(data_lines))
    for event in events[:MAX_SSE_EVENTS]:
        event = event.strip()
        if not event:
            continue
        try:
            obj = json.loads(event)
        except (ValueError, TypeError, RecursionError):
            continue
        if _rpc_id_matches(obj, expected_id):
            return obj
    return None


def _parse_http_rpc_response(body, content_type, expected_id):
    text = body.decode('utf-8', 'replace')
    lowered = (content_type or '').lower()
    obj = None
    if 'text/event-stream' in lowered or text.lstrip().startswith(('event:', 'data:')):
        obj = _parse_sse_rpc(text, expected_id)
        if obj is None:
            try:
                obj = json.loads(text)
            except (ValueError, TypeError, RecursionError):
                obj = None
    else:
        try:
            obj = json.loads(text)
        except (ValueError, TypeError, RecursionError):
            return None
    if isinstance(obj, list):
        for item in obj:
            if _rpc_id_matches(item, expected_id):
                return item
        return None
    if isinstance(obj, dict) and _rpc_id_matches(obj, expected_id):
        return obj
    return None


class _ResponseTooLarge(Exception):
    pass


def _http_post_rpc(client, url, payload, headers):
    stream_method = getattr(client, 'stream', None)
    if callable(stream_method):
        with stream_method('POST', url, json=payload, headers=headers) as response:
            status = response.status_code
            content_type = ''
            if getattr(response, 'headers', None) is not None:
                content_type = response.headers.get('content-type', '') or ''
            chunks = []
            total = 0
            for chunk in response.iter_bytes():
                total += len(chunk)
                if total > MAX_OUTPUT_BYTES:
                    raise _ResponseTooLarge()
                chunks.append(chunk)
            return status, b''.join(chunks), content_type
    response = client.post(url, json=payload, headers=headers)
    body = response.content if isinstance(response.content, (bytes, bytearray)) else b''
    if len(body) > MAX_OUTPUT_BYTES:
        raise _ResponseTooLarge()
    content_type = ''
    if getattr(response, 'headers', None) is not None:
        content_type = response.headers.get('content-type', '') or ''
    return response.status_code, bytes(body), content_type


def _run_http_discovery(url, configured_headers, timeout, secrets, strict_secrets=()):
    result = dict(protocol_version='', server_info={'name': '', 'version': ''}, tools=[])
    headers = {}
    for key, value in configured_headers.items():
        headers[key] = value
    lowered = {key.lower() for key in headers}
    if 'content-type' not in lowered:
        headers['Content-Type'] = 'application/json'
    if 'accept' not in lowered:
        headers['Accept'] = 'application/json, text/event-stream'
    else:
        for key in list(headers):
            if key.lower() == 'accept':
                headers[key] = 'application/json, text/event-stream'
    init_payload = {
        'jsonrpc': '2.0',
        'id': 1,
        'method': 'initialize',
        'params': {
            'protocolVersion': '2025-06-18',
            'capabilities': {},
            'clientInfo': {'name': 'hermes-bot-hub', 'version': '1.0'},
        },
    }
    try:
        with httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False) as client:
            try:
                status, body, content_type = _http_post_rpc(client, url, init_payload, headers)
            except _ResponseTooLarge:
                return _http_error('response_too_large', 'Connector response exceeded the size limit')
            except httpx.TimeoutException:
                return _http_error('timeout', 'Connector discovery timed out', status='unreachable')
            except httpx.HTTPError:
                return _http_error('unreachable', 'Connector is unreachable', status='unreachable')
            except OSError:
                return _http_error('unreachable', 'Connector is unreachable', status='unreachable')
            if not 200 <= status < 300:
                code = 'auth_failed' if status in (401, 403) else 'http_error'
                return _http_error(code, f'Connector returned HTTP {status}')
            obj = _parse_http_rpc_response(body, content_type, 1)
            if obj is None:
                return _http_error('protocol_error', 'Connector returned an invalid MCP response')
            if isinstance(obj.get('error'), dict):
                return _http_error('jsonrpc_error', 'Connector returned a JSON-RPC error')
            init_result = obj.get('result')
            if not isinstance(init_result, dict):
                return _http_error('protocol_error', 'Connector returned an invalid initialize result')
            protocol_version = init_result.get('protocolVersion')
            if isinstance(protocol_version, str):
                result['protocol_version'] = _sanitize_text(
                    protocol_version, secrets, 64, strict_secrets)
            server_info = init_result.get('serverInfo')
            if isinstance(server_info, dict):
                result['server_info'] = {
                    'name': _sanitize_text(server_info.get('name', ''), secrets, 128,
                                           strict_secrets)
                    if isinstance(server_info.get('name'), str) else '',
                    'version': _sanitize_text(server_info.get('version', ''), secrets, 128,
                                              strict_secrets)
                    if isinstance(server_info.get('version'), str) else '',
                }

            notification = {'jsonrpc': '2.0', 'method': 'notifications/initialized', 'params': {}}
            try:
                status, body, content_type = _http_post_rpc(client, url, notification, headers)
            except _ResponseTooLarge:
                return _http_error('response_too_large', 'Connector response exceeded the size limit')
            except httpx.TimeoutException:
                return _http_error('timeout', 'Connector discovery timed out', status='unreachable')
            except httpx.HTTPError:
                return _http_error('unreachable', 'Connector is unreachable', status='unreachable')
            except OSError:
                return _http_error('unreachable', 'Connector is unreachable', status='unreachable')
            if not 200 <= status < 300:
                code = 'auth_failed' if status in (401, 403) else 'http_error'
                return _http_error(code, f'Connector returned HTTP {status}')

            all_names = []
            request_id = 2
            cursor = None
            pagination_truncated = False
            for page_index in range(5):
                params = {}
                if cursor:
                    params['cursor'] = cursor
                payload = {'jsonrpc': '2.0', 'id': request_id, 'method': 'tools/list', 'params': params}
                try:
                    status, body, content_type = _http_post_rpc(client, url, payload, headers)
                except _ResponseTooLarge:
                    return _http_error('response_too_large', 'Connector response exceeded the size limit')
                except httpx.TimeoutException:
                    return _http_error('timeout', 'Connector discovery timed out', status='unreachable')
                except httpx.HTTPError:
                    return _http_error('unreachable', 'Connector is unreachable', status='unreachable')
                except OSError:
                    return _http_error('unreachable', 'Connector is unreachable', status='unreachable')
                if not 200 <= status < 300:
                    code = 'auth_failed' if status in (401, 403) else 'http_error'
                    return _http_error(code, f'Connector returned HTTP {status}')
                obj = _parse_http_rpc_response(body, content_type, request_id)
                if obj is None:
                    return _http_error('protocol_error', 'Connector returned an invalid MCP response')
                if isinstance(obj.get('error'), dict):
                    return _http_error('jsonrpc_error', 'Connector returned a JSON-RPC error')
                tools_result = obj.get('result')
                if not isinstance(tools_result, dict):
                    return _http_error('protocol_error', 'Connector returned an invalid tools/list result')
                names = _extract_tool_names(tools_result.get('tools'))
                if names is None:
                    return _http_error('protocol_error', 'Connector returned an invalid tools list')
                all_names.extend(names)
                if len(all_names) > MAX_TOOLS * 4:
                    pagination_truncated = True
                    break
                next_cursor = tools_result.get('nextCursor')
                if not isinstance(next_cursor, str) or not next_cursor:
                    break
                if page_index == 4:
                    pagination_truncated = True
                    break
                cursor = next_cursor[:512]
                request_id += 1
            result['tools'] = all_names
            return dict(ok=True, pagination_truncated=pagination_truncated, **result)
    except httpx.TimeoutException:
        return _http_error('timeout', 'Connector discovery timed out', status='unreachable')
    except httpx.HTTPError:
        return _http_error('unreachable', 'Connector is unreachable', status='unreachable')
    except Exception:
        return _http_error('error', 'Connector discovery failed')


def _http_error(code, message, status='error'):
    return dict(ok=False, status=status, code=code, error=message)


def _kill_process_group(proc, pgid=None):
    try:
        os.killpg(pgid or proc.pid, signal.SIGKILL)
    except (OSError, ProcessLookupError):
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=1)
    except (subprocess.SubprocessError, OSError):
        pass
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        try:
            if stream is not None:
                stream.close()
        except OSError:
            pass


def _write_stdio_message(proc, payload):
    data = (json.dumps(payload, separators=(',', ':')) + '\n').encode('utf-8')
    try:
        proc.stdin.write(data)
        proc.stdin.flush()
    except (BrokenPipeError, OSError, ValueError):
        raise _ProtocolClosed() from None


class _ProtocolClosed(Exception):
    pass


def _stdio_read_response(proc, expected_id, deadline, state, secrets):
    while True:
        while b'\n' in state['buffer']:
            raw_line, state['buffer'] = state['buffer'].split(b'\n', 1)
            line = raw_line.strip()
            if not line:
                continue
            state['lines'] += 1
            if state['lines'] > 5000:
                return dict(ok=False, code='protocol_error', error='Connector returned too many response lines')
            try:
                obj = json.loads(line.decode('utf-8', 'replace'))
            except (ValueError, TypeError, RecursionError):
                continue
            if _rpc_id_matches(obj, expected_id):
                return dict(ok=True, response=obj)
        if state['stdout_eof']:
            trailing = state['buffer'].strip()
            if trailing:
                state['buffer'] = b''
                try:
                    obj = json.loads(trailing.decode('utf-8', 'replace'))
                except (ValueError, TypeError, RecursionError):
                    obj = None
                if _rpc_id_matches(obj, expected_id):
                    return dict(ok=True, response=obj)
            return dict(ok=False, code='protocol_error', error='Connector closed stdout before responding')
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return dict(ok=False, code='timeout', error='Connector discovery timed out')
        read_fds = []
        if not state['stdout_eof'] and proc.stdout is not None:
            read_fds.append(proc.stdout)
        if not state['stderr_eof'] and proc.stderr is not None:
            read_fds.append(proc.stderr)
        if not read_fds:
            return dict(ok=False, code='protocol_error', error='Connector closed stdout before responding')
        try:
            ready, _, _ = select.select(read_fds, [], [], min(remaining, 0.25))
        except (OSError, ValueError):
            return dict(ok=False, code='protocol_error', error='Connector read failed')
        if not ready:
            if proc.poll() is not None and not state['stdout_eof']:
                # Drain any final bytes then detect EOF on the next iteration.
                continue
            continue
        for stream in ready:
            try:
                chunk = os.read(stream.fileno(), 65536)
            except BlockingIOError:
                continue
            except (OSError, ValueError):
                if stream is proc.stdout:
                    state['stdout_eof'] = True
                else:
                    state['stderr_eof'] = True
                continue
            if not chunk:
                if stream is proc.stdout:
                    state['stdout_eof'] = True
                else:
                    state['stderr_eof'] = True
                continue
            if stream is proc.stdout:
                state['total_out'] += len(chunk)
                if state['total_out'] > MAX_OUTPUT_BYTES:
                    return dict(ok=False, code='response_too_large',
                                error='Connector response exceeded the size limit')
                state['buffer'] += chunk
            else:
                state['total_err'] += len(chunk)
                if state['total_err'] > MAX_STDERR_BYTES:
                    return dict(ok=False, code='response_too_large',
                                error='Connector stderr exceeded the size limit')
                state['stderr'] = (state['stderr'] + chunk)[-2048:]


def _parse_rpc_error(response, secrets):
    if isinstance(response.get('error'), dict):
        return dict(code='jsonrpc_error', error='Connector returned a JSON-RPC error')
    return None


def _run_stdio_discovery(command, args, child_env, cwd, timeout, secrets, strict_secrets=()):
    result = dict(protocol_version='', server_info={'name': '', 'version': ''}, tools=[])
    try:
        proc = subprocess.Popen(
            [command, *args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=cwd,
            env=child_env,
            shell=False,
            start_new_session=True,
            close_fds=True,
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        return dict(ok=False, status='unreachable', code='spawn_failed', error='Connector process could not start')
    deadline = time.monotonic() + timeout
    pgid = proc.pid
    state = dict(buffer=b'', stderr=b'', total_out=0, total_err=0, lines=0,
                 stdout_eof=False, stderr_eof=False)
    try:
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    os.set_blocking(stream.fileno(), False)
                except OSError:
                    pass
        init_payload = {
            'jsonrpc': '2.0',
            'id': 1,
            'method': 'initialize',
            'params': {
                'protocolVersion': '2025-06-18',
                'capabilities': {},
                'clientInfo': {'name': 'hermes-bot-hub', 'version': '1.0'},
            },
        }
        try:
            _write_stdio_message(proc, init_payload)
        except _ProtocolClosed:
            return dict(ok=False, code='protocol_error', error='Connector closed stdin before initialize')
        init = _stdio_read_response(proc, 1, deadline, state, secrets)
        if not init.get('ok'):
            return dict(ok=False, status='error', code=init['code'], error=init['error'])
        response = init['response']
        error = _parse_rpc_error(response, secrets)
        if error:
            return dict(ok=False, status='error', **error)
        init_result = response.get('result')
        if not isinstance(init_result, dict):
            return dict(ok=False, status='error', code='protocol_error',
                        error='Connector returned an invalid initialize result')
        protocol_version = init_result.get('protocolVersion')
        if isinstance(protocol_version, str):
            result['protocol_version'] = _sanitize_text(
                protocol_version, secrets, 64, strict_secrets)
        server_info = init_result.get('serverInfo')
        if isinstance(server_info, dict):
            result['server_info'] = {
                'name': _sanitize_text(server_info.get('name', ''), secrets, 128,
                                       strict_secrets)
                if isinstance(server_info.get('name'), str) else '',
                'version': _sanitize_text(server_info.get('version', ''), secrets, 128,
                                          strict_secrets)
                if isinstance(server_info.get('version'), str) else '',
            }
        try:
            _write_stdio_message(proc, {'jsonrpc': '2.0', 'method': 'notifications/initialized',
                                        'params': {}})
        except _ProtocolClosed:
            return dict(ok=False, status='error', code='protocol_error',
                        error='Connector closed stdin before initialization completed')
        all_names = []
        request_id = 2
        cursor = None
        pagination_truncated = False
        for page_index in range(5):
            params = {}
            if cursor:
                params['cursor'] = cursor
            payload = {'jsonrpc': '2.0', 'id': request_id, 'method': 'tools/list', 'params': params}
            try:
                _write_stdio_message(proc, payload)
            except _ProtocolClosed:
                return dict(ok=False, status='error', code='protocol_error',
                            error='Connector closed stdin before tools/list')
            tools_response = _stdio_read_response(proc, request_id, deadline, state, secrets)
            if not tools_response.get('ok'):
                return dict(ok=False, status='error', code=tools_response['code'],
                            error=tools_response['error'])
            response = tools_response['response']
            error = _parse_rpc_error(response, secrets)
            if error:
                return dict(ok=False, status='error', **error)
            tools_result = response.get('result')
            if not isinstance(tools_result, dict):
                return dict(ok=False, status='error', code='protocol_error',
                            error='Connector returned an invalid tools/list result')
            names = _extract_tool_names(tools_result.get('tools'))
            if names is None:
                return dict(ok=False, status='error', code='protocol_error',
                            error='Connector returned an invalid tools list')
            all_names.extend(names)
            if len(all_names) > MAX_TOOLS * 4:
                pagination_truncated = True
                break
            next_cursor = tools_result.get('nextCursor')
            if not isinstance(next_cursor, str) or not next_cursor:
                break
            if page_index == 4:
                pagination_truncated = True
                break
            cursor = next_cursor[:512]
            request_id += 1
        result['tools'] = all_names
        return dict(ok=True, pagination_truncated=pagination_truncated, **result)
    except Exception:
        return dict(ok=False, status='error', code='error', error='Connector discovery failed')
    finally:
        try:
            if proc.stdin is not None:
                proc.stdin.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=0.05)
        except (subprocess.SubprocessError, OSError):
            pass
        # Always terminate the connector's process group, including any
        # descendants that outlived a leader which exited on its own.
        _kill_process_group(proc, pgid)


def _validate_existing_entry(entry):
    url = entry.get('url')
    command = entry.get('command')
    has_url = bool(url)
    has_command = bool(command)
    if has_url == has_command:
        return None, 'Connector configuration is invalid'
    if has_url:
        transport = 'http'
        if not isinstance(url, str):
            return None, 'Connector configuration is invalid'
    else:
        transport = 'stdio'
        if not isinstance(command, str):
            return None, 'Connector configuration is invalid'
    env = entry.get('env')
    if env is not None and (not isinstance(env, dict) or len(env) > MAX_REFS):
        return None, 'Connector configuration is invalid'
    env = env or {}
    for key, value in env.items():
        if not isinstance(key, str) or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,63}', key):
            return None, 'Connector configuration is invalid'
        if (not isinstance(value, str) or len(value) > MAX_HEADER_VALUE_LEN
                or _has_control(value)):
            return None, 'Connector configuration is invalid'
    headers = entry.get('headers')
    if headers is not None and (not isinstance(headers, dict) or len(headers) > MAX_REFS):
        return None, 'Connector configuration is invalid'
    headers = headers or {}
    seen_headers = set()
    for key, value in headers.items():
        if (not isinstance(key, str) or not HEADER_NAME_RE.fullmatch(key)
                or not isinstance(value, str) or len(value) > MAX_HEADER_VALUE_LEN
                or _has_control(value)
                or key.lower() in FORBIDDEN_HEADER_NAMES
                or key.lower() in seen_headers):
            return None, 'Connector configuration is invalid'
        seen_headers.add(key.lower())
    args = entry.get('args')
    if args is not None and (not isinstance(args, list) or len(args) > MAX_ARGS):
        return None, 'Connector configuration is invalid'
    args = args or []
    for value in args:
        if not isinstance(value, str) or len(value) > MAX_ARG_LEN:
            return None, 'Connector configuration is invalid'
    tools = entry.get('tools')
    if tools is not None and not isinstance(tools, dict):
        return None, 'Connector configuration is invalid'
    return dict(transport=transport, url=url if transport == 'http' else '',
                command=command if transport == 'stdio' else '',
                env=env, headers=headers if transport == 'http' else {},
                args=args if transport == 'stdio' else []), ''


def discover_mcp_connector(bot: str, server_name: str, timeout_seconds: float = 10) -> dict:
    """Run a read-only MCP handshake and tools/list against a configured connector."""
    name, home = _validate_bot_name(bot)
    w.authorize(name, 'operate')
    _validate_server_name(server_name)
    if (isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds) or not 1 <= timeout_seconds <= 30):
        raise b.BridgeError('timeout_seconds must be a number from 1 to 30')
    timeout = float(timeout_seconds)
    observed_at = w.now()
    config = wave6.load_config(home)
    servers = config.get('mcp_servers')
    if servers is None:
        servers = {}
    if not isinstance(servers, dict):
        raise b.BridgeError('Invalid mcp_servers configuration')
    entry = servers.get(server_name)
    if not isinstance(entry, dict):
        return dict(bot=name, server_name=_safe_name(server_name, 64),
                    code='connector_not_found', error='MCP connector is not configured',
                    observed_at=observed_at)
    surface = _connector_surface(entry, config, server_name)
    refs = surface['credential_ref_names']
    tools_filter = surface['tools_filter']
    restricted = surface['restricted']
    enabled = surface['enabled']
    platforms = surface['platform_membership']
    permission_summary = dict(
        enabled=enabled,
        restricted=restricted,
        tools_filter={'include': list(tools_filter['include']), 'exclude': list(tools_filter['exclude'])},
        tools_include=list(tools_filter['include']),
        tools_exclude=list(tools_filter['exclude']),
        platforms=list(platforms),
        platform_membership=list(platforms),
        credential_ref_names=list(refs),
        declared_surface=surface['declared_surface'],
    )

    def base_result():
        return dict(
            bot=name,
            server_name=_safe_name(server_name, 64),
            transport=surface['transport_type'],
            enabled=enabled,
            credential_ref_names=list(refs),
            tools_filter={'include': list(tools_filter['include']),
                          'exclude': list(tools_filter['exclude'])},
            restricted=restricted,
            permission_summary=permission_summary,
            platforms=list(platforms),
            platform_membership=list(platforms),
            tools=[],
            effective_tools=[],
            tool_count=0,
            effective_count=0,
            status='error',
            healthy=False,
            latency_ms=0,
            observed_at=observed_at,
        )

    validated, error_message = _validate_existing_entry(entry)
    if validated is None:
        out = base_result()
        out.update(code='invalid_connector_config', error=error_message, message=error_message)
        return out

    profile_env = b._read_env_vars(home)
    if not isinstance(profile_env, dict):
        profile_env = {}
    runtime_env = dict(os.environ)
    runtime_env.update({key: value for key, value in profile_env.items()
                        if isinstance(key, str) and isinstance(value, str)})

    resolved_env = {}
    resolved_headers = {}
    resolved_args = []
    missing = set()
    for key, value in validated['env'].items():
        resolved, absent = _resolve_runtime_value(value, runtime_env)
        missing.update(absent)
        resolved_env[key] = resolved
    for key, value in validated['headers'].items():
        resolved, absent = _resolve_runtime_value(value, runtime_env)
        missing.update(absent)
        resolved_headers[key] = resolved
    resolved_url, absent = _resolve_runtime_value(validated['url'], runtime_env) if validated['url'] else ('', set())
    missing.update(absent)
    for value in validated['args']:
        resolved, absent = _resolve_runtime_value(value, runtime_env)
        missing.update(absent)
        resolved_args.append(resolved)

    if missing:
        out = base_result()
        out.update(code='missing_credentials', error='Unresolved credential reference',
                   message='Unresolved credential reference',
                   missing_refs=sorted(str(item) for item in missing)[:50])
        return out

    for key, value in resolved_headers.items():
        if _has_control(value) or len(value) > 4096:
            out = base_result()
            out.update(code='invalid_connector_config', error='Connector configuration is invalid',
                       message='Connector configuration is invalid')
            return out
    for key, value in resolved_env.items():
        if '\x00' in value or len(value) > 8192:
            out = base_result()
            out.update(code='invalid_connector_config', error='Connector configuration is invalid',
                       message='Connector configuration is invalid')
            return out
    extra_secrets = list(resolved_args)
    if resolved_url:
        extra_secrets.append(resolved_url)
    strict_secrets = set()
    for ref_name in _reference_names(validated):
        ref_value = runtime_env.get(ref_name)
        if isinstance(ref_value, str) and ref_value:
            extra_secrets.append(ref_value)
            strict_secrets.add(ref_value)
    for value in resolved_headers.values():
        if isinstance(value, str) and value:
            strict_secrets.add(value)
            parts = value.split(' ', 1)
            if len(parts) == 2 and parts[1]:
                strict_secrets.add(parts[1])
    for key, raw_value in validated['env'].items():
        resolved_value = resolved_env.get(key)
        if not isinstance(resolved_value, str) or not resolved_value:
            continue
        if (isinstance(raw_value, str) and REFERENCE_RE.search(raw_value)) or SECRET_ENV_RE.search(key):
            strict_secrets.add(resolved_value)
    secrets = _collect_secret_values(resolved_env, resolved_headers, extra_secrets)
    start = time.monotonic()

    if validated['transport'] == 'http':
        try:
            safe_url = _validate_url(resolved_url)
        except b.BridgeError:
            out = base_result()
            out.update(code='invalid_url', error='Connector URL is invalid',
                       message='Connector URL is invalid')
            return out
        outcome = _run_http_discovery(safe_url, resolved_headers, timeout, secrets, strict_secrets)
    else:
        try:
            command = _validate_command(validated['command'])
            args = _validate_args(resolved_args, reject_raw_secrets=False)
        except b.BridgeError:
            out = base_result()
            out.update(code='invalid_connector_config', error='Connector configuration is invalid',
                       message='Connector configuration is invalid')
            return out
        child_env = {key: value for key, value in os.environ.items()
                     if key in BASE_ENV_KEYS or key.startswith('XDG_')}
        child_env.update(resolved_env)
        outcome = _run_stdio_discovery(command, args, child_env, str(home), timeout, secrets,
                                       strict_secrets)

    latency_ms = int(round((time.monotonic() - start) * 1000))
    out = base_result()
    out['latency_ms'] = latency_ms
    if not outcome.get('ok'):
        out.update(
            status=outcome.get('status', 'error'),
            healthy=False,
            code=outcome.get('code', 'error'),
            error=_sanitize_text(outcome.get('error', 'Connector discovery failed'), secrets, 200,
                                 strict_secrets),
        )
        out['message'] = out['error']
        return out

    tools, truncated = _finalize_tool_names(outcome.get('tools', []), secrets, strict_secrets)
    effective = _apply_tools_filter(tools, tools_filter['include'], tools_filter['exclude'])
    pagination_truncated = bool(outcome.get('pagination_truncated'))
    out.update(
        status='healthy',
        healthy=True,
        protocol_version=outcome.get('protocol_version', ''),
        server_info=outcome.get('server_info', {'name': '', 'version': ''}),
        tools=tools,
        effective_tools=effective,
        tool_count=len(tools),
        effective_count=len(effective),
        truncated=bool(truncated or pagination_truncated),
        pagination_truncated=pagination_truncated,
    )
    return out
