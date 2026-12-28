"""Versioned bot configuration bundles with revision checks, readback, and rollback."""
from contextlib import contextmanager
import copy
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import tempfile
from urllib.parse import urlsplit

import mcp_connectors
import wave1 as w
import wave3
import wave6

b = None

MAX_SOUL_CHARS = 200000
MAX_DESCRIPTION_CHARS = 4000
MAX_SKILLS = 100
MAX_SKILLS_DELETE = 100
MAX_SKILLS_WALK = 2000
MAX_FALLBACKS = 50
MAX_AUX_TASKS = 100
MAX_TOOLSETS = 200
MAX_JOBS = 100
MAX_BUNDLE_BYTES = 4 * 1024 * 1024
MAX_NODES = 12000
MAX_DEPTH = 12
MAX_STRING = 300000
MAX_FILE_BYTES = 4 * 1024 * 1024
MAX_SKILL_FILE_BYTES = 1024 * 1024
MAX_SKILLS_TOTAL_BYTES = 16 * 1024 * 1024
MAX_RECENT_RECEIPTS = 10
STORE_NAME = 'config_bundles.db'
SNAPSHOT_GROUP = 'config_bundle_snapshots'
LOCK_NAME = 'config_bundles.lock'

MAX_MCP_CONNECTORS = 32
ALLOWED_BUNDLE_KEYS = frozenset({
    'title', 'avatar', 'soul', 'description', 'skills', 'skills_delete',
    'routes', 'tools', 'mcp_connectors', 'schedules',
})
ROUTE_KEYS = frozenset({'provider', 'model', 'base_url'})
PRIMARY_ROUTE_KEYS = frozenset({'provider', 'model', 'base_url', 'reasoning_effort', 'service_tier'})
MCP_CONNECTOR_KEYS = frozenset({
    'transport', 'command', 'args', 'url', 'env_refs', 'header_refs',
    'enabled', 'tools_include', 'tools_exclude', 'platforms',
})
ROUTE_TOP_KEYS = frozenset({'primary', 'fallbacks', 'auxiliary'})
TOOL_KEYS = frozenset({'enabled_toolsets', 'platform_toolsets', 'disabled_toolsets'})
JOB_FIELDS = frozenset({
    'id', 'name', 'schedule', 'prompt', 'deliver', 'timezone', 'provider', 'model',
    'base_url', 'skills', 'enabled', 'paused', 'repeat', 'reasoning_effort', 'context_from',
})
JOB_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z')
AUX_TASK_RE = re.compile(r'[a-z0-9_]{1,64}\Z')
FORBIDDEN_EXACT = frozenset({
    'credential', 'credentials', 'secret', 'secrets', 'password', 'passwd', 'token',
    'api_key', 'apikey', 'api-key', 'auth', 'authorization', 'env', '.env', 'dotenv',
    'environment', 'archive', 'archive_bot', 'archived', 'archived_at', 'archive_reason',
    'deploy', 'deployment', 'private_key', 'access_key', 'bearer',
})
FORBIDDEN_PARTS = (
    'secret', 'password', 'passwd', 'credential', 'token', 'api_key', 'apikey',
    'api-key', 'authorization', 'private_key', 'archive',
)

STORE_SCHEMA = '''
CREATE TABLE IF NOT EXISTS bundle_snapshots (
    bot TEXT NOT NULL,
    revision TEXT NOT NULL,
    bundle_digest TEXT NOT NULL,
    path TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (bot, revision, bundle_digest)
);
CREATE TABLE IF NOT EXISTS receipts (
    entry_id INTEGER PRIMARY KEY AUTOINCREMENT,
    bot TEXT NOT NULL,
    request_id TEXT NOT NULL DEFAULT '',
    bundle_digest TEXT NOT NULL,
    bundle_version TEXT NOT NULL,
    preview_version TEXT NOT NULL,
    before_revision TEXT NOT NULL,
    revision TEXT NOT NULL,
    outcome TEXT NOT NULL,
    applied INTEGER NOT NULL DEFAULT 0,
    readback_verified INTEGER NOT NULL DEFAULT 0,
    rolled_back INTEGER NOT NULL DEFAULT 0,
    error TEXT NOT NULL DEFAULT '',
    receipt_json TEXT NOT NULL DEFAULT '{}',
    result_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS bundle_receipts_request
    ON receipts(bot, request_id) WHERE request_id <> '';
CREATE INDEX IF NOT EXISTS bundle_receipts_bot_updated
    ON receipts(bot, updated_at DESC, entry_id DESC);
'''

GATEWAY_RELOAD_NOTE = (
    'Hermes gateway may require reload/profile refresh for updated routes, tools, or '
    'schedules to take effect in new sessions; no restart was performed.'
)
NO_RELOAD_NOTE = 'No gateway reload is required for the requested bundle changes.'


# --------------------------------------------------------------------------------------
# Validation and canonical helpers
# --------------------------------------------------------------------------------------

def _error(message, code='invalid_bundle'):
    exc = b.BridgeError(message)
    exc.code = code
    raise exc


def _canonical_json(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(',', ':'))


def _sha256_text(value):
    if value is None:
        return None
    return hashlib.sha256(value.encode('utf-8', 'surrogateescape')).hexdigest()


def _forbidden_key(key):
    lowered = key.strip().lower()
    if lowered in FORBIDDEN_EXACT:
        return True
    if any(part in lowered for part in FORBIDDEN_PARTS):
        return True
    if lowered == 'env_refs':
        return False
    if lowered.startswith('.env') or lowered.startswith('env_') or lowered == 'env':
        return True
    if lowered.startswith('auth_') or lowered.endswith('_auth'):
        return True
    return False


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


def _valid_utf8(value):
    try:
        value.encode('utf-8')
    except UnicodeEncodeError:
        return False
    return True


def _validate_single_line(value, *, label, max_len):
    if not isinstance(value, str) or len(value) > max_len or not _valid_utf8(value):
        _error(f'Invalid {label}')
    if _has_control(value):
        _error(f'Invalid {label}')


def _validate_base_url(value, *, label='base_url'):
    if not isinstance(value, str) or len(value) > 2048 or not _valid_utf8(value):
        _error(f'Invalid {label}')
    if not value:
        return ''
    if _has_control(value) or any(char.isspace() for char in value):
        _error(f'Invalid {label}')
    if wave6.safe_url(value) != value or value == '[REDACTED]':
        _error(f'{label} must be an HTTP(S) URL without credentials, query, or fragment')
    if any(char in value for char in '\\${}'):
        _error(f'Invalid {label}')
    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        _error(f'Invalid {label}')
    if (not hostname or (port is not None and not 1 <= port <= 65535)
            or mcp_connectors._unsafe_url_host(hostname)):
        _error(f'{label} host is not allowed')
    return value


def _validate_json_tree(value, depth=0, counter=None):
    if counter is None:
        counter = [0]
    counter[0] += 1
    if counter[0] > MAX_NODES:
        _error('Bundle is too large')
    if depth > MAX_DEPTH:
        _error('Bundle nesting is too deep')
    if isinstance(value, dict):
        if len(value) > 2000:
            _error('Bundle mapping is too large')
        for key, item in value.items():
            if not isinstance(key, str):
                _error('Bundle keys must be bounded strings')
            if (not key or len(key) > 256 or not _valid_utf8(key)
                    or _has_control(key)):
                _error('Bundle keys must be bounded strings')
            if _forbidden_key(key):
                _error('Bundle cannot include credential, secret, environment, or archive fields')
            _validate_json_tree(item, depth + 1, counter)
    elif isinstance(value, list):
        if len(value) > 2000:
            _error('Bundle list is too large')
        for item in value:
            _validate_json_tree(item, depth + 1, counter)
    elif isinstance(value, str):
        if len(value) > MAX_STRING:
            _error('Bundle string is too large')
        if not _valid_utf8(value):
            _error('Bundle strings must be valid UTF-8')
        if _has_control(value, allow_whitespace=True):
            _error('Bundle strings cannot contain control characters')
    elif isinstance(value, bool) or isinstance(value, int):
        return
    elif isinstance(value, float):
        if value != value or value in (float('inf'), float('-inf')):
            _error('Bundle numbers must be finite')
    elif value is None:
        return
    else:
        _error('Bundle must contain only JSON values')


def _normalize_toolset_list(value, field):
    if not isinstance(value, list) or len(value) > MAX_TOOLSETS:
        _error(f'Invalid {field} list')
    out = []
    for item in value:
        if (not isinstance(item, str) or not item or len(item) > 128
                or not wave6.identifier(item)):
            _error(f'Invalid {field} list')
        out.append(item)
    return out


def _normalize_route_entry(entry, *, allow_auto=False, allow_options=False):
    if not isinstance(entry, dict):
        _error('Route entries must be objects')
    allowed_keys = PRIMARY_ROUTE_KEYS if allow_options else ROUTE_KEYS
    if set(entry) - allowed_keys:
        _error('Route entries accept only provider, model, and base_url'
               + (' (plus reasoning_effort, service_tier on primary)' if allow_options else ''))
    provider = entry.get('provider')
    model = entry.get('model')
    base_url = entry.get('base_url', '')
    if not isinstance(provider, str) or not isinstance(model, str) or not isinstance(base_url, str):
        _error('Route provider, model, and base_url must be strings')
    _validate_single_line(provider, label='route provider', max_len=200)
    _validate_single_line(model, label='route model', max_len=200)
    base_url = _validate_base_url(base_url)
    if allow_auto and provider.strip().lower() == 'auto':
        if model != '' or base_url != '':
            _error('Auto routing requires an empty model and base_url')
    else:
        if not provider.strip() or not model.strip():
            _error('provider and model are required')
    out = dict(provider=provider, model=model)
    if 'base_url' in entry:
        out['base_url'] = base_url
    if allow_options and 'reasoning_effort' in entry:
        try:
            out['reasoning_effort'] = b._validate_reasoning_effort(entry['reasoning_effort'])
        except b.BridgeError as exc:
            _error(str(exc))
    if allow_options and 'service_tier' in entry:
        try:
            out['service_tier'] = b._validate_service_tier(entry['service_tier'])
        except b.BridgeError as exc:
            _error(str(exc))
    return out


def _normalize_mcp_connector(server_name, spec):
    if not isinstance(server_name, str):
        _error('Invalid mcp_connectors server name')
    try:
        mcp_connectors._validate_server_name(server_name)
    except b.BridgeError as exc:
        _error(str(exc))
    if not isinstance(spec, dict):
        _error('mcp_connectors entries must be objects')
    if set(spec) - MCP_CONNECTOR_KEYS:
        _error('mcp_connectors entry contains unsupported fields')
    enabled = spec.get('enabled', False)
    if type(enabled) is not bool:
        _error('mcp_connectors enabled must be a boolean')
    try:
        chosen = mcp_connectors._validate_transport(
            spec.get('transport', ''), spec.get('command', ''), spec.get('url', ''),
        )
        if chosen == 'http':
            validated_url = mcp_connectors._validate_url(spec.get('url', ''))
            validated_command = ''
            validated_args = []
        else:
            validated_command = mcp_connectors._validate_command(spec.get('command', ''))
            validated_args = mcp_connectors._validate_args(spec.get('args'))
            validated_url = ''
        validated_env = mcp_connectors._validate_env_refs(spec.get('env_refs'))
        validated_headers = mcp_connectors._validate_header_refs(spec.get('header_refs'), chosen)
        include = mcp_connectors._validate_patterns(spec.get('tools_include'), 'tools_include')
        exclude = mcp_connectors._validate_patterns(spec.get('tools_exclude'), 'tools_exclude')
        platforms = mcp_connectors._validate_platforms(spec.get('platforms'))
    except b.BridgeError as exc:
        _error(str(exc))
    if enabled and not mcp_connectors._is_restricted(include):
        _error('Enabled MCP connectors require a non-empty scoped tools_include filter without universal wildcards')
    out = dict(
        transport=chosen,
        enabled=enabled,
        env_refs=validated_env,
        tools_include=include,
        tools_exclude=exclude,
    )
    if chosen == 'http':
        out['url'] = validated_url
        out['header_refs'] = validated_headers
    else:
        out['command'] = validated_command
        out['args'] = validated_args
    if platforms is not None:
        out['platforms'] = platforms
    return out


SCHEDULE_DICT_KEYS = frozenset({'kind', 'type', 'expr', 'run_at', 'value', 'display'})


def _normalize_schedule_value(schedule):
    if not isinstance(schedule, (str, dict)) or not schedule:
        _error('Schedule is required')
    if isinstance(schedule, str):
        if not schedule.strip() or len(schedule) > 500 or not _valid_utf8(schedule) or _has_control(schedule):
            _error('Invalid schedule')
        return schedule
    if set(schedule) - SCHEDULE_DICT_KEYS:
        _error('Schedule objects accept only bounded schedule fields')
    if not any(key in schedule for key in ('expr', 'run_at', 'value', 'display')):
        _error('Invalid schedule')
    out = {}
    text_fields = 0
    for key, value in schedule.items():
        if not isinstance(value, str) or len(value) > 500 or not _valid_utf8(value) or _has_control(value):
            _error('Invalid schedule')
        if key in ('kind', 'type') and value.strip().lower() not in ('cron', 'once', 'interval', 'structured'):
            _error('Invalid schedule')
        if key in ('expr', 'run_at', 'value', 'display') and value.strip():
            text_fields += 1
        out[key] = value
    if not text_fields:
        _error('Invalid schedule')
    raw_kind = out.get('kind') or out.get('type')
    if isinstance(raw_kind, str):
        kind = raw_kind.strip().lower()
        if kind == 'cron' and not out.get('expr', '').strip():
            _error('Invalid schedule')
        if kind == 'once' and not (out.get('run_at', '').strip() or out.get('value', '').strip()):
            _error('Invalid schedule')
        if kind == 'interval' and out.get('expr', '').strip():
            _error('Invalid schedule')
    return out


def _normalize_job(job):
    if not isinstance(job, dict):
        _error('Each scheduled job must be an object')
    unknown = set(job) - JOB_FIELDS
    if unknown:
        _error('Job entries accept only supported schedule fields')
    for required in ('name', 'schedule', 'prompt'):
        if required not in job:
            _error('Job is missing required field: ' + required)
    normalized = {}
    if 'id' in job:
        job_id = job['id']
        if not isinstance(job_id, str) or not JOB_ID_RE.fullmatch(job_id):
            _error('Invalid job id')
        normalized['id'] = job_id
    name = job['name']
    if not isinstance(name, str) or not name.strip() or len(name) > 200:
        _error('Invalid job name')
    _validate_single_line(name, label='job name', max_len=200)
    prompt = job['prompt']
    if (not isinstance(prompt, str) or not prompt.strip() or len(prompt) > 12000
            or not _valid_utf8(prompt) or _has_control(prompt, allow_whitespace=True)):
        _error('Invalid job prompt')
    schedule = _normalize_schedule_value(job['schedule'])
    deliver = job.get('deliver', 'local')
    if not isinstance(deliver, str) or not deliver.strip() or len(deliver) > 500:
        _error('Invalid job deliver')
    _validate_single_line(deliver, label='job deliver', max_len=500)
    timezone = job.get('timezone', 'UTC')
    if not isinstance(timezone, str) or not timezone.strip() or len(timezone) > 100:
        _error('Invalid job timezone')
    _validate_single_line(timezone, label='job timezone', max_len=100)
    normalized.update(name=name, schedule=schedule, prompt=prompt,
                      deliver=deliver, timezone=timezone)
    for field in ('provider', 'model'):
        if field in job:
            value = job[field]
            if not isinstance(value, str) or len(value) > 200:
                _error('Invalid job ' + field)
            _validate_single_line(value, label='job ' + field, max_len=200)
            normalized[field] = value
    if 'base_url' in job:
        base_url = _validate_base_url(job['base_url'], label='job base_url')
        if not (job.get('provider') or '') or not (job.get('model') or ''):
            _error('Job base_url requires provider and model')
        normalized['base_url'] = base_url
    if 'skills' in job:
        skills = job['skills']
        if not isinstance(skills, list) or len(skills) > 100:
            _error('Invalid job skills')
        norm_skills = []
        seen_skills = set()
        for item in skills:
            if not isinstance(item, str) or not item or len(item) > 128:
                _error('Invalid job skills')
            try:
                wave6.skill_parts(item)
            except b.BridgeError:
                _error('Invalid job skills')
            if item in seen_skills:
                _error('Invalid job skills')
            seen_skills.add(item)
            norm_skills.append(item)
        normalized['skills'] = norm_skills
    for flag in ('enabled', 'paused'):
        if flag in job:
            if type(job[flag]) is not bool:
                _error('Invalid job ' + flag)
            normalized[flag] = job[flag]
    if 'repeat' in job:
        repeat = job['repeat']
        if type(repeat) is not int or repeat < 1 or repeat > 1000000:
            _error('Invalid job repeat')
        normalized['repeat'] = repeat
    if 'reasoning_effort' in job:
        effort = job['reasoning_effort']
        if not isinstance(effort, str) or not effort.strip() or len(effort) > 64:
            _error('Invalid job reasoning_effort')
        _validate_single_line(effort, label='job reasoning_effort', max_len=64)
        normalized['reasoning_effort'] = effort
    if 'context_from' in job:
        context = job['context_from']
        if isinstance(context, str):
            if not context or len(context) > 128:
                _error('Invalid job context_from')
            _validate_single_line(context, label='job context_from', max_len=128)
            normalized['context_from'] = context
        elif isinstance(context, list) and len(context) <= 100:
            norm_context = []
            for item in context:
                if not isinstance(item, str) or not item or len(item) > 128:
                    _error('Invalid job context_from')
                _validate_single_line(item, label='job context_from', max_len=128)
                norm_context.append(item)
            normalized['context_from'] = norm_context
        else:
            _error('Invalid job context_from')
    return normalized


def _normalize_bundle(bundle):
    if not isinstance(bundle, dict):
        _error('bundle must be an object')
    try:
        encoded = json.dumps(bundle, allow_nan=False, ensure_ascii=False)
        encoded_bytes = encoded.encode('utf-8')
    except (TypeError, ValueError, RecursionError, OverflowError, UnicodeEncodeError):
        _error('Bundle must be bounded JSON-serializable data')
    if len(encoded_bytes) > MAX_BUNDLE_BYTES:
        _error('Bundle is too large')
    _validate_json_tree(bundle)
    if set(bundle) - ALLOWED_BUNDLE_KEYS:
        _error('Bundle contains unsupported fields; allowed: avatar, description, '
               'mcp_connectors, routes, schedules, skills, skills_delete, soul, title, tools')
    normalized = {}
    if 'title' in bundle:
        if not isinstance(bundle['title'], str) or not bundle['title'].strip():
            _error('title must be a non-empty string')
        if len(bundle['title'].strip()) > b.MAX_TITLE_CHARS or '\n' in bundle['title']:
            _error(f'title must be a single-line string of at most {b.MAX_TITLE_CHARS} characters')
        normalized['title'] = bundle['title'].strip()
    if 'avatar' in bundle:
        try:
            normalized['avatar'] = b._validate_avatar(bundle['avatar'])
        except b.BridgeError as exc:
            _error(str(exc))
    if 'soul' in bundle:
        if not isinstance(bundle['soul'], str):
            _error('soul must be a string')
        if len(bundle['soul']) > MAX_SOUL_CHARS:
            _error(f'soul must be at most {MAX_SOUL_CHARS} characters')
        normalized['soul'] = bundle['soul']
    if 'description' in bundle:
        if not isinstance(bundle['description'], str):
            _error('description must be a string')
        if len(bundle['description']) > MAX_DESCRIPTION_CHARS:
            _error(f'description must be at most {MAX_DESCRIPTION_CHARS} characters')
        normalized['description'] = bundle['description']
    if 'skills' in bundle:
        skills = bundle['skills']
        if not isinstance(skills, dict) or len(skills) > MAX_SKILLS:
            _error(f'skills must be an object without credential keys')
        norm_skills = {}
        for skill, content in skills.items():
            if not isinstance(skill, str):
                _error('Invalid skill path')
            wave6.skill_parts(skill)
            if content is None:
                _error('skills values must be strings; use skills_delete to remove a skill')
            if not isinstance(content, str):
                _error('skills values must be strings')
            wave6.validate_content(content)
            norm_skills[skill] = content
        normalized['skills'] = norm_skills
    if 'skills_delete' in bundle:
        deletes = bundle['skills_delete']
        if not isinstance(deletes, list) or len(deletes) > MAX_SKILLS_DELETE:
            _error('skills_delete must be a bounded list of skill paths')
        seen = set()
        norm_deletes = []
        for skill in deletes:
            if not isinstance(skill, str):
                _error('Invalid skill path')
            wave6.skill_parts(skill)
            if skill in seen:
                _error('Duplicate skill path in skills_delete')
            seen.add(skill)
            norm_deletes.append(skill)
        if seen & set(normalized.get('skills', {})):
            _error('A skill cannot be both updated and deleted in one bundle')
        normalized['skills_delete'] = norm_deletes
    if 'routes' in bundle:
        routes = bundle['routes']
        if not isinstance(routes, dict):
            _error('routes must be an object')
        if set(routes) - ROUTE_TOP_KEYS:
            _error('Routes accept only primary, fallbacks, and auxiliary')
        norm_routes = {}
        if 'primary' in routes:
            norm_routes['primary'] = _normalize_route_entry(routes['primary'], allow_options=True)
        if 'fallbacks' in routes:
            fallbacks = routes['fallbacks']
            if not isinstance(fallbacks, list) or len(fallbacks) > MAX_FALLBACKS:
                _error(f'fallbacks must be a list of at most {MAX_FALLBACKS} routes')
            norm_routes['fallbacks'] = [_normalize_route_entry(entry) for entry in fallbacks]
        if 'auxiliary' in routes:
            auxiliary = routes['auxiliary']
            if not isinstance(auxiliary, dict) or len(auxiliary) > MAX_AUX_TASKS:
                _error('auxiliary must be a bounded mapping of task routes')
            norm_aux = {}
            for task, entry in auxiliary.items():
                if not isinstance(task, str) or not AUX_TASK_RE.fullmatch(task):
                    _error('Invalid auxiliary task')
                norm_aux[task] = _normalize_route_entry(entry, allow_auto=True)
            norm_routes['auxiliary'] = norm_aux
        normalized['routes'] = norm_routes
    if 'tools' in bundle:
        tools = bundle['tools']
        if not isinstance(tools, dict):
            _error('tools must be an object')
        if set(tools) - TOOL_KEYS:
            _error('Tools accept only enabled_toolsets, platform_toolsets, and disabled_toolsets')
        norm_tools = {}
        for field in ('enabled_toolsets', 'disabled_toolsets'):
            if field in tools:
                norm_tools[field] = _normalize_toolset_list(tools[field], field)
        if 'platform_toolsets' in tools:
            platforms = tools['platform_toolsets']
            if isinstance(platforms, dict):
                if len(platforms) > len(wave6.TOOLSET_PLATFORMS) + 16:
                    _error('platform_toolsets is too large')
                norm_platforms = {}
                for platform, items in platforms.items():
                    if (not isinstance(platform, str)
                            or platform != platform.strip()
                            or platform not in wave6.TOOLSET_PLATFORMS):
                        _error('Unsupported toolset platform')
                    norm_platforms[platform] = _normalize_toolset_list(items, 'platform_toolsets')
                norm_tools['platform_toolsets'] = norm_platforms
            elif isinstance(platforms, list):
                if len(platforms) > len(wave6.TOOLSET_PLATFORMS) + 16:
                    _error('platform_toolsets is too large')
                seen = set()
                norm_platforms = []
                for platform in platforms:
                    if not isinstance(platform, str):
                        _error('Unsupported toolset platform')
                    if platform != platform.strip() or platform not in wave6.TOOLSET_PLATFORMS:
                        _error('Unsupported toolset platform')
                    if platform not in seen:
                        seen.add(platform)
                        norm_platforms.append(platform)
                norm_tools['platform_toolsets'] = norm_platforms
            else:
                _error('platform_toolsets must be a mapping or list of platform names')
        normalized['tools'] = norm_tools
    if 'schedules' in bundle:
        schedules = bundle['schedules']
        if isinstance(schedules, dict):
            if set(schedules) != {'jobs'}:
                _error('schedules must be a list of jobs or an object with only jobs')
            schedules = schedules['jobs']
        if not isinstance(schedules, list) or len(schedules) > MAX_JOBS:
            _error(f'schedules must be a list of at most {MAX_JOBS} jobs')
        seen_ids = set()
        norm_jobs = []
        for job in schedules:
            item = _normalize_job(job)
            if 'id' in item:
                if item['id'] in seen_ids:
                    _error('Duplicate job id')
                seen_ids.add(item['id'])
            norm_jobs.append(item)
        normalized['schedules'] = norm_jobs
    if 'mcp_connectors' in bundle:
        connectors = bundle['mcp_connectors']
        if not isinstance(connectors, dict) or len(connectors) > MAX_MCP_CONNECTORS:
            _error(f'mcp_connectors must be an object of at most {MAX_MCP_CONNECTORS} servers')
        norm_connectors = {}
        for srv_name, spec in connectors.items():
            norm_connectors[srv_name] = _normalize_mcp_connector(srv_name, spec)
        normalized['mcp_connectors'] = norm_connectors
    return normalized


def _validate_bundle_for_bot(name, home, normalized):
    if 'soul' in normalized or 'description' in normalized:
        b._validate_profile_fields(
            None,
            normalized['description'] if 'description' in normalized else None,
            normalized['soul'] if 'soul' in normalized else None,
            None,
        )
    info = {'prepared_config': None}
    routes = normalized.get('routes', {})
    if 'primary' in routes:
        entry = routes['primary']
        wave6.validate_pin(name, entry['provider'], entry['model'], entry.get('base_url', ''))
        try:
            prepared = w.prepare_model(home, entry['provider'], entry['model'],
                                       entry.get('base_url', ''))
        except b.BridgeError as exc:
            details = getattr(exc, 'structured', None)
            if isinstance(details, dict):
                safe = w.redact({
                    'code': details.get('code') if isinstance(details.get('code'), str) else 'model_rejected',
                    'error_type': details.get('error_type') if isinstance(details.get('error_type'), str) else 'ModelValidationRejected',
                    'provider': details.get('provider') if isinstance(details.get('provider'), str) else '',
                    'model': details.get('model') if isinstance(details.get('model'), str) else '',
                    'error': 'Native route validation failed',
                    'hint': 'Check the provider, model identifier, and base_url for this profile.',
                })
                err = b.BridgeError(
                    f"{safe.get('error_type') or 'ModelValidationRejected'}: "
                    f"{safe.get('error') or 'Native route validation failed'}")
                err.structured = safe
            else:
                err = b.BridgeError('Native model validation rejected the primary route')
            err.code = 'native_validation_failed'
            raise err from None
        except Exception:
            err = b.BridgeError('Native model validation rejected the primary route')
            err.code = 'native_validation_failed'
            raise err from None
        try:
            parsed = w.parse_config(prepared)
        except Exception:
            _error('Native model validation returned invalid config', 'native_validation_failed')
        if not isinstance(parsed, dict):
            _error('Native model validation returned invalid config', 'native_validation_failed')
        effective = w.config_route(parsed)
        if not w.model_allowed(name, effective['provider'], effective['model']):
            _error('Policy denies the validated provider/model', 'policy_denied')
        info['prepared_config'] = parsed
    for entry in routes.get('fallbacks', []):
        wave6.validate_pin(name, entry['provider'], entry['model'], entry.get('base_url', ''))
    for entry in routes.get('auxiliary', {}).values():
        if entry['provider'].strip().lower() == 'auto':
            continue
        wave6.validate_pin(name, entry['provider'], entry['model'], entry.get('base_url', ''))
    for job in normalized.get('schedules', []):
        try:
            wave3.validate_job(name, job)
        except b.BridgeError:
            raise
        except Exception:
            _error('Invalid job timezone or schedule', 'validation_failed')
        if job.get('base_url'):
            wave6.validate_pin(name, job.get('provider', ''), job.get('model', ''),
                               job.get('base_url', ''))
        schedule = job['schedule']
        if isinstance(schedule, dict):
            schedule = (schedule.get('expr') or schedule.get('run_at')
                        or schedule.get('value') or schedule.get('display'))
        try:
            wave3.resolve_schedule(schedule, job.get('timezone') or 'UTC')
        except b.BridgeError:
            err = b.BridgeError('Native schedule validation rejected a job')
            err.code = 'schedule_validation_failed'
            raise err from None
        except Exception:
            err = b.BridgeError('Native schedule validation rejected a job')
            err.code = 'schedule_validation_failed'
            raise err from None
    return info


# --------------------------------------------------------------------------------------
# Trusted state reads and independent fallback readers/writers
# --------------------------------------------------------------------------------------

def _read_managed_file(path, max_bytes=MAX_FILE_BYTES):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    except OSError:
        raise b.BridgeError('Cannot inspect managed profile file') from None
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid() or info.st_nlink != 1):
        raise b.BridgeError('Refusing untrusted managed profile file')
    return b._trusted_read_text(path, allow_missing=False, max_bytes=max_bytes)


def _read_skill_text(parent, max_bytes):
    if parent is None:
        return None
    try:
        fd = os.open(parent / 'SKILL.md',
                     os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
                     | getattr(os, 'O_NONBLOCK', 0))
    except FileNotFoundError:
        return None
    except OSError:
        raise b.BridgeError('Cannot open trusted file') from None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1):
            raise b.BridgeError('Expected an owned regular file')
        chunks = []
        total = 0
        while True:
            data = os.read(fd, 65536)
            if not data:
                break
            total += len(data)
            if total > max_bytes:
                raise b.BridgeError('Profile skill file is too large')
            chunks.append(data)
        return b''.join(chunks).decode('utf-8', 'surrogateescape')
    finally:
        os.close(fd)


def _read_skills(home):
    rows = {}
    seen = [0]
    used = [0]

    def visit(root, prefix=''):
        try:
            entries = sorted(os.listdir(root))
        except OSError:
            raise b.BridgeError('Cannot inspect profile skills') from None
        for entry in entries:
            skill = prefix + entry
            if not wave6.SKILL_PATH_RE.fullmatch(skill):
                continue
            seen[0] += 1
            if seen[0] > MAX_SKILLS_WALK:
                raise b.BridgeError('Too many profile skills to inspect safely')
            try:
                with wave6.directory(home, *wave6.skill_parts(skill)) as parent:
                    remaining = MAX_SKILLS_TOTAL_BYTES - used[0]
                    if remaining <= 0:
                        raise b.BridgeError('Profile skills are too large to inspect safely')
                    content = _read_skill_text(parent, min(MAX_SKILL_FILE_BYTES, remaining))
                    if content is not None:
                        used[0] += len(content.encode('utf-8', 'surrogateescape'))
                        rows[skill] = content
                    if parent is not None and not prefix:
                        visit(parent, skill + '/')
            except b.BridgeError:
                raise
            except (ValueError, OSError):
                raise b.BridgeError('Cannot inspect profile skill') from None

    try:
        with wave6.directory(home, 'skills') as root:
            if root is not None:
                visit(root)
    except b.BridgeError:
        raise
    except (ValueError, OSError):
        raise b.BridgeError('Cannot inspect profile skills') from None
    return rows


def _safe_file_mode(value, default=0o600):
    if type(value) is not int or value < 0 or value > 0o777:
        return default
    return value


def _managed_modes(home, state):
    modes = {'files': {}, 'skills': {}}
    for filename in ('profile.yaml', 'config.yaml', 'SOUL.md'):
        if state['files'].get(filename) is None:
            continue
        try:
            info = (home / filename).lstat()
        except OSError:
            continue
        if (stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and info.st_nlink == 1):
            modes['files'][filename] = _safe_file_mode(stat.S_IMODE(info.st_mode) & 0o777)
    if state['jobs'] is not None:
        try:
            info = (w.cron_home(home) / 'jobs.json').lstat()
        except (OSError, b.BridgeError):
            info = None
        if (info is not None and stat.S_ISREG(info.st_mode)
                and info.st_uid == os.getuid() and info.st_nlink == 1):
            modes['jobs'] = _safe_file_mode(stat.S_IMODE(info.st_mode) & 0o777)
    for skill in state['skills']:
        try:
            info = home.joinpath('skills', *skill.split('/'), 'SKILL.md').lstat()
        except OSError:
            continue
        if (stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and info.st_nlink == 1):
            modes['skills'][skill] = _safe_file_mode(stat.S_IMODE(info.st_mode) & 0o777)
    return modes


def _read_managed_state(home):
    files = {
        name: _read_managed_file(home / name)
        for name in ('profile.yaml', 'config.yaml', 'SOUL.md')
    }
    skills = _read_skills(home)
    cron = w.cron_home(home)
    jobs_path = cron / 'jobs.json'
    try:
        info = jobs_path.lstat()
    except FileNotFoundError:
        jobs = None
    except OSError:
        raise b.BridgeError('Cannot inspect jobs.json') from None
    else:
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
            raise b.BridgeError('Refusing jobs.json: untrusted file')
        jobs = b._trusted_read_text(jobs_path, allow_missing=False,
                                    max_bytes=w.MAX_JOBS_FILE_BYTES)
    return {'files': files, 'skills': skills, 'jobs': jobs}


def _state_revision(state):
    payload = {
        'profile.yaml': state['files']['profile.yaml'],
        'config.yaml': state['files']['config.yaml'],
        'SOUL.md': state['files']['SOUL.md'],
        'skills': state['skills'],
        'cron/jobs.json': state['jobs'],
    }
    return hashlib.sha256(_canonical_json(payload).encode('utf-8')).hexdigest()


def _raw_read_file(path, max_bytes=MAX_FILE_BYTES):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    except OSError:
        raise b.BridgeError('Cannot inspect managed file') from None
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid() or info.st_nlink != 1):
        raise b.BridgeError('Refusing untrusted managed file')
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
                     | getattr(os, 'O_NONBLOCK', 0))
    except OSError:
        raise b.BridgeError('Cannot read managed file') from None
    try:
        opened = os.fstat(fd)
        if (not stat.S_ISREG(opened.st_mode) or opened.st_uid != os.getuid()
                or opened.st_nlink != 1):
            raise b.BridgeError('Refusing untrusted managed file')
        chunks = []
        total = 0
        while True:
            data = os.read(fd, 65536)
            if not data:
                break
            total += len(data)
            if total > max_bytes:
                raise b.BridgeError('Managed file is too large')
            chunks.append(data)
    finally:
        os.close(fd)
    return b''.join(chunks).decode('utf-8', 'surrogateescape')


def _scan_skills_independent(home):
    rows = {}
    seen = [0]
    used = [0]
    root = home / 'skills'
    try:
        root_info = root.lstat()
    except FileNotFoundError:
        return rows
    if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode) or root_info.st_uid != os.getuid():
        raise b.BridgeError('Refusing untrusted skills directory')

    def visit(directory, prefix=''):
        try:
            entries = sorted(os.listdir(directory))
        except OSError:
            raise b.BridgeError('Cannot inspect profile skills') from None
        for entry in entries:
            skill = prefix + entry
            if not wave6.SKILL_PATH_RE.fullmatch(skill):
                continue
            seen[0] += 1
            if seen[0] > MAX_SKILLS_WALK:
                raise b.BridgeError('Too many profile skills to inspect safely')
            child = directory / entry
            try:
                info = child.lstat()
            except OSError:
                raise b.BridgeError('Cannot inspect profile skill') from None
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
                raise b.BridgeError('Refusing untrusted skill directory')
            skill_file = child / 'SKILL.md'
            try:
                file_info = skill_file.lstat()
            except FileNotFoundError:
                file_info = None
            except OSError:
                raise b.BridgeError('Cannot inspect skill file') from None
            if file_info is not None:
                if (stat.S_ISLNK(file_info.st_mode) or not stat.S_ISREG(file_info.st_mode)
                        or file_info.st_uid != os.getuid() or file_info.st_nlink != 1):
                    raise b.BridgeError('Refusing untrusted skill file')
                remaining = MAX_SKILLS_TOTAL_BYTES - used[0]
                if remaining <= 0:
                    raise b.BridgeError('Profile skills are too large to inspect safely')
                content = _raw_read_file(
                    skill_file, max_bytes=min(MAX_SKILL_FILE_BYTES, remaining))
                if content is not None:
                    used[0] += len(content.encode('utf-8', 'surrogateescape'))
                    rows[skill] = content
            if not prefix:
                visit(child, skill + '/')

    visit(root)
    return rows


def _read_managed_state_independent(home):
    files = {
        name: _raw_read_file(home / name)
        for name in ('profile.yaml', 'config.yaml', 'SOUL.md')
    }
    skills = _scan_skills_independent(home)
    cron = home / 'cron'
    try:
        cron_info = cron.lstat()
    except FileNotFoundError:
        jobs = None
    else:
        if stat.S_ISLNK(cron_info.st_mode) or not stat.S_ISDIR(cron_info.st_mode) or cron_info.st_uid != os.getuid():
            raise b.BridgeError('Refusing untrusted cron directory')
        jobs = _raw_read_file(cron / 'jobs.json', max_bytes=w.MAX_JOBS_FILE_BYTES)
    return {'files': files, 'skills': skills, 'jobs': jobs}


def _atomic_replace_trusted(path, content, mode=0o600):
    path = Path(path)
    parent = path.parent
    try:
        parent_info = parent.lstat()
    except OSError:
        raise b.BridgeError('Cannot inspect managed directory') from None
    if (stat.S_ISLNK(parent_info.st_mode) or not stat.S_ISDIR(parent_info.st_mode)
            or parent_info.st_uid != os.getuid()):
        raise b.BridgeError('Refusing untrusted managed directory')
    try:
        if path.exists() or path.is_symlink():
            info = path.lstat()
            if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
                    or info.st_uid != os.getuid() or info.st_nlink != 1):
                raise b.BridgeError('Refusing untrusted managed file')
    except OSError:
        raise b.BridgeError('Cannot inspect managed file') from None
    fd, tmp_name = tempfile.mkstemp(prefix=f'.{path.name}.bundle-', dir=str(parent))
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, 'wb', closefd=True) as handle:
            handle.write(content.encode('utf-8', 'surrogateescape'))
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
        dir_fd = os.open(parent, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0)
                         | getattr(os, 'O_NOFOLLOW', 0))
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def _unlink_trusted_file(path):
    path = Path(path)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid() or info.st_nlink != 1):
        raise b.BridgeError('Refusing untrusted managed file')
    path.unlink(missing_ok=True)
    return True


def _ensure_private_dir(base, *parts):
    cur = base
    for part in parts:
        if not isinstance(part, str) or not part or part in ('.', '..') or '/' in part:
            raise b.BridgeError('Invalid private store path')
        cur = cur / part
        try:
            info = cur.lstat()
        except FileNotFoundError:
            try:
                os.mkdir(cur, 0o700)
            except FileExistsError:
                pass
            info = cur.lstat()
        except OSError:
            raise b.BridgeError('Cannot inspect private store directory') from None
        if (stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode)
                or info.st_uid != os.getuid()):
            raise b.BridgeError('Refusing private store directory: untrusted directory')
        if stat.S_IMODE(info.st_mode) & 0o022:
            raise b.BridgeError('Refusing private store directory: insecure permissions')
        try:
            os.chmod(cur, 0o700)
        except OSError:
            raise b.BridgeError('Cannot secure private store directory') from None
    return cur


def _ensure_home_dir_chain(home, parts):
    try:
        info = home.lstat()
    except OSError:
        raise b.BridgeError('Cannot inspect profile directory') from None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
        raise b.BridgeError('Refusing untrusted profile directory')
    cur = home
    for part in parts:
        if not isinstance(part, str) or not part or part in ('.', '..') or '/' in part:
            raise b.BridgeError('Invalid profile path')
        cur = cur / part
        try:
            info = cur.lstat()
        except FileNotFoundError:
            try:
                os.mkdir(cur, 0o700)
            except FileExistsError:
                pass
            info = cur.lstat()
            try:
                os.chmod(cur, 0o700)
            except OSError:
                pass
        except OSError:
            raise b.BridgeError('Cannot inspect profile directory') from None
        if (stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode)
                or info.st_uid != os.getuid()):
            raise b.BridgeError('Refusing untrusted profile directory')
    return cur


# --------------------------------------------------------------------------------------
# Plan construction
# --------------------------------------------------------------------------------------

def _serialize_yaml(data, label):
    try:
        return wave3.dump_yaml(data)
    except Exception:
        err = b.BridgeError(f'Cannot serialize {label}')
        err.code = 'serialization_failed'
        err.stage = 'serialize'
        raise err from None


def _parse_jobs_raw(raw):
    if raw is None:
        return []
    try:
        data = json.loads(raw) if raw else []
    except (ValueError, TypeError, RecursionError, OverflowError):
        raise b.BridgeError('Invalid jobs file') from None
    rows = data.get('jobs', []) if isinstance(data, dict) else data
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise b.BridgeError('Invalid jobs file')
    return rows


def _parse_config_text(raw):
    try:
        config = w.parse_config(raw)
    except Exception:
        raise b.BridgeError('Cannot read profile config') from None
    if not isinstance(config, dict):
        raise b.BridgeError('Invalid profile config')
    return config


def _jobs_wrapper(raw, jobs):
    if raw:
        try:
            data = json.loads(raw)
        except (ValueError, TypeError, RecursionError, OverflowError):
            raise b.BridgeError('Invalid jobs file') from None
        if isinstance(data, dict):
            out = dict(data)
            out['jobs'] = jobs
            return out
        if isinstance(data, list):
            return jobs
    return {'jobs': jobs}


def _safe_text(value, limit=200):
    if not isinstance(value, str):
        return ''
    return w.redact(value[:max(limit * 4, limit)])[:limit]


def _safe_id(value, limit=128):
    if not isinstance(value, str) or not value:
        return None
    return w.redact(value)[:limit]


def _safe_route_summary(route):
    try:
        summary = wave6.route_summary(route)
    except Exception:
        summary = {'provider': '', 'model': '', 'base_url': ''}
    return {
        'provider': _safe_text(summary.get('provider'), 200),
        'model': _safe_text(summary.get('model'), 200),
        'base_url': _safe_text(summary.get('base_url'), 2048),
    }


def _mcp_connectors_summary(config):
    servers = config.get('mcp_servers') if isinstance(config, dict) else None
    if not isinstance(servers, dict):
        return {}
    out = {}
    for srv_name, entry in servers.items():
        if len(out) >= MAX_MCP_CONNECTORS:
            break
        if not isinstance(srv_name, str) or not isinstance(entry, dict):
            continue
        surface = mcp_connectors._connector_surface(entry, config, srv_name, exists=True)
        out[mcp_connectors._safe_name(srv_name, 64)] = {
            'enabled': bool(surface.get('enabled')),
            'transport': surface.get('transport'),
            'restricted': bool(surface.get('restricted')),
            'tools_filter': surface.get('tools_filter'),
            'credential_refs': surface.get('credential_refs', []),
        }
    return out


def _route_summary(config):
    try:
        primary = _safe_route_summary(w.config_route(config))
    except Exception:
        primary = {'provider': '', 'model': '', 'base_url': ''}
    raw_model = config.get('model') if isinstance(config, dict) else None
    if isinstance(raw_model, dict):
        re_val = raw_model.get('reasoning_effort')
        if isinstance(re_val, str) and re_val.strip():
            primary['reasoning_effort'] = _safe_text(re_val.strip().lower(), 32)
        st_val = raw_model.get('service_tier')
        if isinstance(st_val, str) and st_val.strip():
            primary['service_tier'] = _safe_text(st_val.strip().lower(), 32)
    fallbacks = []
    try:
        for key in ('fallback_providers', 'fallback_model'):
            value = config.get(key)
            if isinstance(value, dict):
                value = [value]
            if isinstance(value, list):
                for entry in value:
                    if len(fallbacks) >= MAX_FALLBACKS:
                        break
                    if isinstance(entry, dict):
                        fallbacks.append(_safe_route_summary(entry))
                if len(fallbacks) >= MAX_FALLBACKS:
                    break
    except Exception:
        fallbacks = []
    auxiliary = {}
    try:
        for task, route in wave6.mapping(config.get('auxiliary')).items():
            if len(auxiliary) >= MAX_AUX_TASKS:
                break
            if isinstance(task, str) and AUX_TASK_RE.fullmatch(task) and isinstance(route, dict):
                auxiliary[task] = _safe_route_summary(route)
    except Exception:
        auxiliary = {}
    return {'primary': primary, 'fallbacks': fallbacks, 'auxiliary': auxiliary}


def _bounded_toolset_names(value):
    if not isinstance(value, list):
        return []
    out = []
    for item in value:
        if len(out) >= MAX_TOOLSETS:
            break
        if isinstance(item, str) and len(item) <= 128 and wave6.identifier(item):
            out.append(w.redact(item))
    return out


def _tools_summary(config):
    platforms = {}
    try:
        raw_platforms = config.get('platform_toolsets')
        if isinstance(raw_platforms, dict):
            for plat, items in raw_platforms.items():
                if len(platforms) >= len(wave6.TOOLSET_PLATFORMS) + 16:
                    break
                if isinstance(plat, str) and plat in wave6.TOOLSET_PLATFORMS:
                    platforms[plat] = _bounded_toolset_names(items)
    except Exception:
        platforms = {}
    disabled = []
    try:
        seen = set()
        sources = (
            wave6.mapping(config.get('agent')).get('disabled_toolsets'),
            config.get('disabled_toolsets'),
        )
        for source in sources:
            if not isinstance(source, list):
                continue
            for item in source:
                if len(disabled) >= MAX_TOOLSETS:
                    break
                if isinstance(item, str) and len(item) <= 128 and wave6.identifier(item):
                    safe = w.redact(item)
                    if safe not in seen:
                        seen.add(safe)
                        disabled.append(safe)
            if len(disabled) >= MAX_TOOLSETS:
                break
    except Exception:
        disabled = []
    return {
        'enabled_toolsets': _bounded_toolset_names(config.get('enabled_toolsets')),
        'platform_toolsets': platforms,
        'disabled_toolsets': disabled,
    }


def _schedule_summary(schedule):
    if isinstance(schedule, str):
        return w.redact(schedule)[:200]
    if isinstance(schedule, dict):
        out = {}
        for key in ('kind', 'type', 'expr', 'run_at', 'value', 'display'):
            value = schedule.get(key)
            if isinstance(value, str):
                out[key] = w.redact(value)[:200]
        return out or 'structured'
    return ''


def _job_summary(job):
    out = {
        'id': _safe_id(job.get('id'), 128),
        'name': _safe_text(job.get('name'), 200),
        'schedule': _schedule_summary(job.get('schedule')),
        'deliver': _safe_text(job.get('deliver'), 500),
        'timezone': _safe_text(job.get('timezone'), 100),
        'provider': _safe_text(job.get('provider'), 200),
        'model': _safe_text(job.get('model'), 200),
    }
    if isinstance(job.get('base_url'), str) and job.get('base_url'):
        out['base_url'] = _safe_text(wave6.safe_url(job.get('base_url')), 2048)
    return out


def _job_key(job, seen):
    job_id = job.get('id')
    if isinstance(job_id, str) and job_id:
        base = 'id:' + str(_safe_id(job_id, 128) or '')
    else:
        base = 'name:' + _safe_text(job.get('name') or '', 200)
    key = base
    index = 1
    while key in seen:
        index += 1
        key = f'{base}#{index}'
    seen.add(key)
    return key


def _schedule_change(before_jobs, after_jobs):
    seen_before = set()
    old = {}
    old_order = []
    for job in before_jobs:
        key = _job_key(job, seen_before)
        old[key] = _job_summary(job)
        old_order.append(key)
    seen_after = set()
    new = {}
    new_order = []
    for job in after_jobs:
        key = _job_key(job, seen_after)
        new[key] = _job_summary(job)
        new_order.append(key)
    added = [new[key] for key in new_order if key not in old][:MAX_JOBS]
    removed = [old[key] for key in old_order if key not in new][:MAX_JOBS]
    updated = []
    for key in new_order:
        if len(updated) >= MAX_JOBS:
            break
        if key in old and old[key] != new[key]:
            changed_fields = sorted(
                f for f in set(old[key]) | set(new[key]) if old[key].get(f) != new[key].get(f))
            updated.append({
                'key': key,
                'id': new[key].get('id'),
                'name': new[key].get('name'),
                'changed_fields': changed_fields,
                'before': old[key],
                'after': new[key],
            })
    before_ids = [
        item for item in (
            _safe_id(job.get('id'), 128)
            for job in before_jobs[:MAX_JOBS] if isinstance(job.get('id'), str)
        ) if item is not None
    ]
    after_ids = [
        item for item in (
            _safe_id(job.get('id'), 128)
            for job in after_jobs[:MAX_JOBS] if isinstance(job.get('id'), str)
        ) if item is not None
    ]
    return {
        'before_ids': before_ids,
        'after_ids': after_ids,
        'added': added,
        'removed': removed,
        'updated': updated,
        'added_ids': [item.get('id') for item in added if item.get('id')],
        'removed_ids': [item.get('id') for item in removed if item.get('id')],
        'updated_ids': [item.get('id') for item in updated if item.get('id')],
    }


def _text_change(before, after):
    return {
        'changed': before != after,
        'before_length': len(before) if isinstance(before, str) else 0,
        'after_length': len(after) if isinstance(after, str) else 0,
        'before_sha256': _sha256_text(before),
        'after_sha256': _sha256_text(after),
    }


def _build_plan(name, home, normalized, before_state=None):
    if before_state is None:
        before_state = _read_managed_state(home)
    before_rev = _state_revision(before_state)
    flags = {
        'skills_existed': (home / 'skills').exists(),
        'cron_existed': (home / 'cron').exists(),
    }
    modes = _managed_modes(home, before_state)
    info = _validate_bundle_for_bot(name, home, normalized)
    config_before = _parse_config_text(before_state['files']['config.yaml'])
    try:
        meta_before = b._yaml_load(home / 'profile.yaml')
    except Exception:
        raise b.BridgeError('Cannot read profile metadata') from None
    if not isinstance(meta_before, dict):
        raise b.BridgeError('Invalid profile metadata')
    config_after = copy.deepcopy(info['prepared_config']) if info['prepared_config'] is not None else copy.deepcopy(config_before)
    meta_after = copy.deepcopy(meta_before)
    target_files = dict(before_state['files'])
    target_skills = dict(before_state['skills'])
    warnings = []

    if 'description' in normalized:
        meta_after['description'] = normalized['description'].strip()
    if 'title' in normalized:
        meta_after['display_name'] = normalized['title']
        ui_meta = meta_after.get('ui_meta')
        if not isinstance(ui_meta, dict):
            ui_meta = {}
        bots_meta = ui_meta.get('hermes-bots')
        if not isinstance(bots_meta, dict):
            bots_meta = {}
        bots_meta['title'] = normalized['title']
        ui_meta['hermes-bots'] = bots_meta
        meta_after['ui_meta'] = ui_meta
    if 'avatar' in normalized:
        ui_meta = meta_after.get('ui_meta')
        if not isinstance(ui_meta, dict):
            ui_meta = {}
        bots_meta = ui_meta.get('hermes-bots')
        if not isinstance(bots_meta, dict):
            bots_meta = {}
        per_bot = bots_meta.get(name)
        if not isinstance(per_bot, dict):
            per_bot = {}
        av = normalized['avatar']
        if av:
            bots_meta['avatar'] = dict(av)
            per_bot['avatar'] = dict(av)
            bots_meta[name] = per_bot
        else:
            bots_meta.pop('avatar', None)
            per_bot.pop('avatar', None)
            if per_bot:
                bots_meta[name] = per_bot
            else:
                bots_meta.pop(name, None)
        ui_meta['hermes-bots'] = bots_meta
        meta_after['ui_meta'] = ui_meta
    if meta_after != meta_before:
        target_files['profile.yaml'] = _serialize_yaml(meta_after, 'profile metadata')
    if 'soul' in normalized:
        if normalized['soul'] != before_state['files']['SOUL.md']:
            target_files['SOUL.md'] = normalized['soul']

    added_skills = []
    updated_skills = []
    unchanged_skills = []
    for skill in sorted(normalized.get('skills', {})):
        content = normalized['skills'][skill]
        with wave6.directory(home, *wave6.skill_parts(skill)) as parent:
            existing = _read_skill_text(parent, MAX_SKILL_FILE_BYTES)
        if existing is None:
            added_skills.append(skill)
        elif existing == content:
            unchanged_skills.append(skill)
        else:
            updated_skills.append(skill)
        target_skills[skill] = content
    removed_skills = []
    missing_skills = []
    for skill in sorted(normalized.get('skills_delete', [])):
        with wave6.directory(home, *wave6.skill_parts(skill)) as parent:
            existing = _read_skill_text(parent, MAX_SKILL_FILE_BYTES)
        if existing is None:
            missing_skills.append(skill)
            warnings.append({'code': 'missing_skill', 'skill': skill})
        else:
            if skill in target_skills:
                target_skills.pop(skill)
            removed_skills.append(skill)

    routes = normalized.get('routes', {})
    if 'primary' in routes:
        primary_spec = routes['primary']
        if 'reasoning_effort' in primary_spec or 'service_tier' in primary_spec:
            raw_m = config_after.get('model')
            if isinstance(raw_m, str):
                config_after['model'] = {'default': raw_m}
            elif not isinstance(raw_m, dict):
                config_after['model'] = {}
            if 'reasoning_effort' in primary_spec:
                re_val = primary_spec['reasoning_effort']
                if re_val:
                    config_after['model']['reasoning_effort'] = re_val
                else:
                    config_after['model'].pop('reasoning_effort', None)
            if 'service_tier' in primary_spec:
                st_val = primary_spec['service_tier']
                if st_val:
                    config_after['model']['service_tier'] = st_val
                else:
                    config_after['model'].pop('service_tier', None)
    if 'fallbacks' in routes:
        config_after['fallback_providers'] = copy.deepcopy(routes['fallbacks'])
        config_after.pop('fallback_model', None)
    if 'auxiliary' in routes:
        tasks = config_after.get('auxiliary')
        if tasks is None:
            tasks = {}
            config_after['auxiliary'] = tasks
        if not isinstance(tasks, dict):
            raise b.BridgeError('Invalid auxiliary config')
        for task, entry in routes['auxiliary'].items():
            current = tasks.get(task)
            if current is None:
                current = {}
            if not isinstance(current, dict):
                raise b.BridgeError('Invalid auxiliary config')
            route = copy.deepcopy(current)
            if entry['provider'].strip().lower() == 'auto':
                route.update(provider='auto', model='', base_url='')
            else:
                route.update(provider=entry['provider'], model=entry['model'],
                             base_url=entry.get('base_url', ''))
            tasks[task] = route
    tools = normalized.get('tools', {})
    if 'enabled_toolsets' in tools:
        config_after['enabled_toolsets'] = list(tools['enabled_toolsets'])
    if 'platform_toolsets' in tools:
        platforms = tools['platform_toolsets']
        if isinstance(platforms, dict):
            config_after['platform_toolsets'] = {
                platform: list(items) for platform, items in platforms.items()
            }
        else:
            plat_map = config_after.get('platform_toolsets')
            if not isinstance(plat_map, dict):
                plat_map = {}
                config_after['platform_toolsets'] = plat_map
            if 'enabled_toolsets' in tools:
                toolset_list = list(tools['enabled_toolsets'])
            else:
                existing_toolsets = config_after.get('enabled_toolsets')
                if isinstance(existing_toolsets, list) and all(isinstance(x, str) for x in existing_toolsets):
                    toolset_list = list(existing_toolsets)
                else:
                    toolset_list = []
            for platform in platforms:
                plat_map[platform] = list(toolset_list)
    if 'disabled_toolsets' in tools:
        agent_cfg = config_after.get('agent')
        if agent_cfg is None:
            agent_cfg = {}
            config_after['agent'] = agent_cfg
        if not isinstance(agent_cfg, dict):
            raise b.BridgeError('Invalid agent config')
        agent_cfg['disabled_toolsets'] = list(tools['disabled_toolsets'])
    connectors_spec = normalized.get('mcp_connectors', {})
    if connectors_spec:
        servers = config_after.get('mcp_servers')
        if servers is None:
            servers = {}
            config_after['mcp_servers'] = servers
        if not isinstance(servers, dict):
            raise b.BridgeError('Invalid mcp_servers configuration')
        for srv_name, spec in connectors_spec.items():
            if 'platforms' in spec:
                mcp_connectors._apply_platform_membership(config_after, srv_name, spec['platforms'])
            entry = dict(enabled=spec['enabled'])
            if spec['transport'] == 'http':
                entry['url'] = spec['url']
                entry['headers'] = dict(spec.get('header_refs', {}))
                entry['env'] = dict(spec.get('env_refs', {}))
            else:
                entry['command'] = spec['command']
                entry['args'] = list(spec.get('args', []))
                entry['env'] = dict(spec.get('env_refs', {}))
            entry['tools'] = {'include': list(spec['tools_include']), 'exclude': list(spec['tools_exclude'])}
            servers[srv_name] = entry
    if config_after != config_before:
        target_files['config.yaml'] = _serialize_yaml(config_after, 'profile config')

    old_jobs = _parse_jobs_raw(before_state['jobs'])
    new_jobs = copy.deepcopy(normalized['schedules']) if 'schedules' in normalized else copy.deepcopy(old_jobs)
    target_jobs = before_state['jobs']
    if 'schedules' in normalized and new_jobs != old_jobs:
        wrapper = _jobs_wrapper(before_state['jobs'], new_jobs)
        try:
            target_jobs = json.dumps(wrapper, ensure_ascii=True, indent=2,
                                     sort_keys=False, allow_nan=False) + '\n'
        except (TypeError, ValueError, RecursionError, OverflowError):
            raise b.BridgeError('Cannot serialize jobs file') from None

    target_state = {'files': target_files, 'skills': target_skills, 'jobs': target_jobs}
    target_revision = _state_revision(target_state)

    routes_before = _route_summary(config_before)
    routes_after = _route_summary(config_after)
    tools_before = _tools_summary(config_before)
    tools_after = _tools_summary(config_after)
    mcp_before = _mcp_connectors_summary(config_before)
    mcp_after = _mcp_connectors_summary(config_after)
    def _meta_title(m):
        u = m.get('ui_meta') if isinstance(m, dict) else None
        hb = u.get('hermes-bots') if isinstance(u, dict) else None
        t = hb.get('title') if isinstance(hb, dict) else None
        if isinstance(t, str) and t.strip(): return t.strip()
        dn = m.get('display_name') if isinstance(m, dict) else None
        return dn.strip() if isinstance(dn, str) and dn.strip() else None
    def _meta_avatar(m):
        u = m.get('ui_meta') if isinstance(m, dict) else None
        hb = u.get('hermes-bots') if isinstance(u, dict) else None
        if not isinstance(hb, dict): return None
        pb = hb.get(name) if isinstance(hb.get(name), dict) else {}
        av = pb.get('avatar') if isinstance(pb.get('avatar'), dict) else hb.get('avatar')
        return dict(av) if isinstance(av, dict) and av else None
    title_before, title_after = _meta_title(meta_before), _meta_title(meta_after)
    avatar_before, avatar_after = _meta_avatar(meta_before), _meta_avatar(meta_after)
    changed_route_keys = [key for key in ('primary', 'fallbacks', 'auxiliary')
                          if routes_before[key] != routes_after[key]]
    changed_tool_fields = [key for key in ('enabled_toolsets', 'platform_toolsets', 'disabled_toolsets')
                           if tools_before[key] != tools_after[key]]
    schedule_diff = _schedule_change(old_jobs, new_jobs)
    schedules_changed = target_state['jobs'] != before_state['jobs']
    schedule_diff['changed'] = schedules_changed
    schedule_diff['before_count'] = len(old_jobs)
    schedule_diff['after_count'] = len(new_jobs)

    changes = {
        'title': _text_change(title_before, title_after),
        'avatar': {'changed': avatar_before != avatar_after, 'before': avatar_before, 'after': avatar_after},
        'description': _text_change(
            meta_before.get('description') if isinstance(meta_before.get('description'), str) else None,
            meta_after.get('description') if isinstance(meta_after.get('description'), str) else None),
        'soul': _text_change(before_state['files']['SOUL.md'], target_files['SOUL.md']),
        'skills': {
            'changed': bool(added_skills or updated_skills or removed_skills),
            'added': added_skills,
            'updated': updated_skills,
            'removed': removed_skills,
            'unchanged': unchanged_skills,
            'missing_delete': missing_skills,
        },
        'routes': {
            'changed': bool(changed_route_keys),
            'changed_fields': changed_route_keys,
            'before': routes_before,
            'after': routes_after,
        },
        'tools': {
            'changed': bool(changed_tool_fields),
            'changed_fields': changed_tool_fields,
            'before': tools_before,
            'after': tools_after,
        },
        'mcp_connectors': {
            'changed': mcp_before != mcp_after,
            'before': mcp_before,
            'after': mcp_after,
        },
        'schedules': schedule_diff,
    }
    components = {
        'profile.yaml': _text_change(before_state['files']['profile.yaml'],
                                     target_files['profile.yaml']),
        'config.yaml': _text_change(before_state['files']['config.yaml'],
                                    target_files['config.yaml']),
        'SOUL.md': _text_change(before_state['files']['SOUL.md'], target_files['SOUL.md']),
        'skills': {
            'changed': changes['skills']['changed'],
            'before_count': len(before_state['skills']),
            'after_count': len(target_skills),
            'added': added_skills,
            'updated': updated_skills,
            'removed': removed_skills,
        },
        'cron/jobs.json': {
            'changed': schedules_changed,
            'before_count': len(old_jobs),
            'after_count': len(new_jobs),
            'added_ids': schedule_diff['added_ids'],
            'removed_ids': schedule_diff['removed_ids'],
            'updated_ids': schedule_diff['updated_ids'],
        },
    }
    changed_components = []
    if changes['title']['changed']:
        changed_components.append('title')
    if changes['avatar']['changed']:
        changed_components.append('avatar')
    if changes['description']['changed']:
        changed_components.append('description')
    if changes['soul']['changed']:
        changed_components.append('soul')
    if changes['skills']['changed']:
        changed_components.append('skills')
    if changes['routes']['changed']:
        changed_components.append('routes')
    if changes['tools']['changed']:
        changed_components.append('tools')
    if changes['mcp_connectors']['changed']:
        changed_components.append('mcp_connectors')
    if changes['schedules']['changed']:
        changed_components.append('schedules')
    reload_components = {'routes', 'tools', 'mcp_connectors', 'schedules'} & set(changed_components)
    gateway_note = GATEWAY_RELOAD_NOTE if reload_components else NO_RELOAD_NOTE
    return {
        'before_state': before_state,
        'target_state': target_state,
        'before_revision': before_rev,
        'target_revision': target_revision,
        'flags': flags,
        'modes': modes,
        'changes': changes,
        'components': components,
        'changed_components': changed_components,
        'warnings': warnings,
        'gateway_reload_note': gateway_note,
        'config_before': config_before,
        'config_after': config_after,
        'old_jobs': old_jobs,
        'new_jobs': new_jobs,
    }


# --------------------------------------------------------------------------------------
# Private snapshot/receipt store
# --------------------------------------------------------------------------------------

STORE_TABLE_COLUMNS = {
    'bundle_snapshots': ('bot', 'revision', 'bundle_digest', 'path', 'created_at'),
    'receipts': (
        'entry_id', 'bot', 'request_id', 'bundle_digest', 'bundle_version',
        'preview_version', 'before_revision', 'revision', 'outcome', 'applied',
        'readback_verified', 'rolled_back', 'error', 'receipt_json', 'result_json',
        'created_at', 'updated_at',
    ),
}


def _validate_store_schema(db, *, require_tables=True):
    try:
        objects = db.execute(
            "SELECT type,name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").fetchall()
    except sqlite3.Error:
        raise b.BridgeError('Configuration bundle store schema is unavailable') from None
    tables = set()
    for row in objects:
        obj_type = row[0]
        name = row[1]
        if obj_type not in ('table', 'index'):
            raise b.BridgeError('Refusing configuration bundle store: tampered schema')
        if obj_type == 'table':
            if name not in STORE_TABLE_COLUMNS:
                raise b.BridgeError('Refusing configuration bundle store: tampered schema')
            tables.add(name)
    if require_tables and tables != set(STORE_TABLE_COLUMNS):
        raise b.BridgeError('Configuration bundle store schema is unavailable')
    for table in tables:
        try:
            info = db.execute(f'PRAGMA table_info({table})').fetchall()
        except sqlite3.Error:
            raise b.BridgeError('Configuration bundle store schema is unavailable') from None
        columns = tuple(row[1] for row in info)
        if columns != STORE_TABLE_COLUMNS[table]:
            raise b.BridgeError('Refusing configuration bundle store: tampered schema')


def _check_store_sidecars(path):
    for suffix in ('-wal', '-shm', '-journal'):
        sidecar = str(path) + suffix
        try:
            side_info = os.lstat(sidecar)
        except FileNotFoundError:
            continue
        except OSError:
            raise b.BridgeError('Refusing configuration bundle store: untrusted file') from None
        if (stat.S_ISLNK(side_info.st_mode) or not stat.S_ISREG(side_info.st_mode)
                or side_info.st_uid != os.getuid() or side_info.st_nlink != 1
                or stat.S_IMODE(side_info.st_mode) & 0o022):
            raise b.BridgeError('Refusing configuration bundle store: untrusted file')


def _validate_readable_store_file(path):
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
                     | getattr(os, 'O_NONBLOCK', 0))
    except OSError:
        raise b.BridgeError('Refusing configuration bundle store: untrusted file') from None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1):
            raise b.BridgeError('Refusing configuration bundle store: untrusted file')
        try:
            header = os.pread(fd, 100, 0)
        except OSError:
            raise b.BridgeError('Configuration bundle store is unavailable') from None
    finally:
        os.close(fd)
    if (len(header) < 100 or not header.startswith(b'SQLite format 3\x00')
            or header[18] != 1 or header[19] != 1):
        raise b.BridgeError('Configuration bundle store is unavailable')
    _check_store_sidecars(path)


def _trusted_base(create=False):
    base = b.BASE
    try:
        info = base.lstat()
    except FileNotFoundError:
        if not create:
            return None
        try:
            base.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(base, 0o700)
            info = base.lstat()
        except OSError:
            raise b.BridgeError('Cannot create private bridge state directory') from None
    except OSError:
        raise b.BridgeError('Cannot inspect private bridge state directory') from None
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid()):
        raise b.BridgeError('Refusing private bridge state directory: untrusted directory')
    if stat.S_IMODE(info.st_mode) & 0o022:
        if not create:
            raise b.BridgeError('Refusing private bridge state directory: insecure permissions')
        try:
            os.chmod(base, 0o700)
            info = base.lstat()
        except OSError:
            raise b.BridgeError('Cannot secure private bridge state directory') from None
        if (stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode)
                or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o022):
            raise b.BridgeError('Refusing private bridge state directory: untrusted directory')
    elif create and stat.S_IMODE(info.st_mode) != 0o700:
        try:
            os.chmod(base, 0o700)
        except OSError:
            raise b.BridgeError('Cannot secure private bridge state directory') from None
    return base


@contextmanager
def _store_lock():
    base = _trusted_base(create=True)
    lock_path = base / LOCK_NAME
    try:
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    except OSError:
        raise b.BridgeError('Cannot open configuration bundle store lock') from None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1):
            raise b.BridgeError('Refusing configuration bundle store lock: untrusted file')
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield base
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


@contextmanager
def _write_db(base):
    path = base / STORE_NAME
    try:
        fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    except OSError:
        raise b.BridgeError('Cannot open configuration bundle store') from None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1):
            raise b.BridgeError('Refusing configuration bundle store: untrusted file')
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        try:
            header = os.pread(fd, 100, 0)
        except OSError:
            raise b.BridgeError('Cannot read configuration bundle store') from None
    finally:
        os.close(fd)
    if header:
        if len(header) < 100 or not header.startswith(b'SQLite format 3\x00'):
            raise b.BridgeError('Configuration bundle store is unavailable')
        if header[18] != 1 or header[19] != 1:
            raise b.BridgeError('Refusing configuration bundle store journal mode')
    _check_store_sidecars(path)
    try:
        db = sqlite3.connect(str(path), timeout=10)
    except sqlite3.Error:
        raise b.BridgeError('Configuration bundle store is unavailable') from None
    try:
        after = path.lstat()
        if ((after.st_dev, after.st_ino) != (info.st_dev, info.st_ino)
                or not stat.S_ISREG(after.st_mode)
                or after.st_uid != os.getuid() or after.st_nlink != 1):
            raise b.BridgeError('Refusing configuration bundle store: untrusted file')
    except OSError:
        db.close()
        raise b.BridgeError('Refusing configuration bundle store: untrusted file') from None
    except BaseException:
        db.close()
        raise
    db.row_factory = sqlite3.Row
    try:
        try:
            _validate_store_schema(db, require_tables=False)
        except sqlite3.Error:
            raise b.BridgeError('Configuration bundle store schema is unavailable') from None
        try:
            db.executescript(STORE_SCHEMA)
        except sqlite3.Error:
            raise b.BridgeError('Configuration bundle store schema is unavailable') from None
        try:
            _validate_store_schema(db, require_tables=True)
        except sqlite3.Error:
            raise b.BridgeError('Configuration bundle store schema is unavailable') from None
        _check_store_sidecars(path)
        try:
            yield db
        except sqlite3.Error:
            raise b.BridgeError('Configuration bundle store is unavailable') from None
    finally:
        db.close()


def _save_private_snapshot(base, name, before_rev, bundle_digest, before_state, flags, modes=None):
    if not isinstance(name, str) or not b.PROFILE_ID.fullmatch(name):
        raise b.BridgeError('Invalid snapshot bot')
    if not isinstance(before_rev, str) or not re.fullmatch(r'[a-f0-9]{64}\Z', before_rev):
        raise b.BridgeError('Invalid snapshot revision')
    if not isinstance(bundle_digest, str) or not re.fullmatch(r'[a-f0-9]{64}\Z', bundle_digest):
        raise b.BridgeError('Invalid snapshot digest')
    directory = _ensure_private_dir(base, SNAPSHOT_GROUP, name)
    path = directory / (before_rev + '.json')
    payload = json.dumps({
        'bot': name,
        'revision': before_rev,
        'bundle_digest': bundle_digest,
        'saved_at': w.now(),
        'files': before_state['files'],
        'skills': before_state['skills'],
        'jobs': before_state['jobs'],
        'modes': modes if isinstance(modes, dict) else {},
        'cron_existed': bool(flags.get('cron_existed')),
        'skills_existed': bool(flags.get('skills_existed')),
    }, ensure_ascii=True, sort_keys=True)
    _atomic_replace_trusted(path, payload, 0o600)
    return path


def _lookup_receipt_readonly(bot, request_id):
    if not request_id:
        return None
    base = _trusted_base(False)
    if base is None:
        return None
    path = base / STORE_NAME
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    except OSError:
        return None
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid() or info.st_nlink != 1):
        return None
    try:
        _validate_readable_store_file(path)
        with b._read_sqlite(path, allow_closed_wal=False) as db:
            _validate_store_schema(db, require_tables=True)
            row = db.execute(
                'SELECT entry_id,bundle_digest,outcome,result_json FROM receipts '
                'WHERE bot=? AND request_id=? LIMIT 1', (bot, request_id)).fetchone()
            return dict(row) if row is not None else None
    except Exception:
        return None


def _read_receipts_readonly(bot):
    try:
        base = _trusted_base(False)
    except b.BridgeError:
        return [], 'unavailable', 'Configuration bundle store is unavailable or untrusted'
    if base is None:
        return [], 'not_present', 'Configuration bundle store is not present'
    path = base / STORE_NAME
    try:
        info = path.lstat()
    except FileNotFoundError:
        return [], 'not_present', 'Configuration bundle store is not present'
    except OSError:
        return [], 'unavailable', 'Configuration bundle store is unavailable or untrusted'
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid() or info.st_nlink != 1):
        return [], 'unavailable', 'Configuration bundle store is unavailable or untrusted'
    try:
        _validate_readable_store_file(path)
        with b._read_sqlite(path, allow_closed_wal=False) as db:
            _validate_store_schema(db, require_tables=True)
            rows = db.execute(
                'SELECT entry_id,bot,request_id,bundle_digest,bundle_version,preview_version,'
                'before_revision,revision,outcome,applied,readback_verified,rolled_back,error,'
                'receipt_json,created_at,updated_at FROM receipts WHERE bot=? '
                'ORDER BY entry_id DESC LIMIT ?', (bot, MAX_RECENT_RECEIPTS)).fetchall()
            return [_public_receipt_row(dict(row)) for row in rows], 'ok', None
    except Exception:
        return [], 'unavailable', 'Configuration bundle store is unavailable or untrusted'


def _bounded_metadata(value, depth=0, counter=None):
    if counter is None:
        counter = [0]
    counter[0] += 1
    if depth > 8 or counter[0] > 4000:
        return '[TRUNCATED]'
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str):
        return w.redact(value)[:2000]
    if isinstance(value, int):
        return value if -(10 ** 18) <= value <= 10 ** 18 else 0
    if isinstance(value, float):
        return value if value == value and value not in (float('inf'), float('-inf')) else None
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if len(out) >= 100:
                break
            safe_key = w.redact(str(key))[:128]
            out[safe_key] = _bounded_metadata(item, depth + 1, counter)
        return out
    if isinstance(value, list):
        return [_bounded_metadata(item, depth + 1, counter) for item in value[:100]]
    return w.redact(str(value))[:200]


def _public_receipt_row(row):
    raw_receipt = row.get('receipt_json')
    if not isinstance(raw_receipt, str) or len(raw_receipt) > 2 * 1024 * 1024:
        raw_receipt = '{}'
    try:
        parsed = json.loads(raw_receipt or '{}')
    except (ValueError, TypeError, RecursionError, OverflowError):
        parsed = {}
    if not isinstance(parsed, dict):
        parsed = {}
    entry_id = row.get('entry_id') if type(row.get('entry_id')) is int else None
    summary = parsed.get('summary') if isinstance(parsed.get('summary'), dict) else {}
    return w.redact({
        'entry_id': entry_id,
        'receipt_id': entry_id,
        'bot': _safe_text(row.get('bot'), 64),
        'request_id': _safe_text(row.get('request_id'), 255),
        'bundle_digest': _safe_text(row.get('bundle_digest'), 128),
        'bundle_version': _safe_text(row.get('bundle_version'), 128),
        'preview_version': _safe_text(row.get('preview_version'), 128),
        'before_revision': _safe_text(row.get('before_revision'), 128),
        'revision': _safe_text(row.get('revision'), 128),
        'outcome': _safe_text(row.get('outcome'), 64),
        'success': row.get('outcome') == 'success',
        'applied': row.get('applied') in (1, True),
        'readback_verified': row.get('readback_verified') in (1, True),
        'rolled_back': row.get('rolled_back') in (1, True),
        'error': _safe_text(row.get('error'), 1000),
        'summary': _bounded_metadata(summary),
        'created_at': _safe_text(row.get('created_at'), 64),
        'updated_at': _safe_text(row.get('updated_at'), 64),
    })


def _receipt_summary(changes):
    schedules = changes.get('schedules', {})
    routes = changes.get('routes', {})
    tools = changes.get('tools', {})
    skills = changes.get('skills', {})
    return w.redact({
        'description': changes.get('description', {}),
        'soul': changes.get('soul', {}),
        'skills': {
            'added': list(skills.get('added', [])),
            'updated': list(skills.get('updated', [])),
            'removed': list(skills.get('removed', [])),
        },
        'routes_changed': list(routes.get('changed_fields', [])),
        'tools_changed': list(tools.get('changed_fields', [])),
        'schedules': {
            'changed': bool(schedules.get('changed')),
            'before_ids': list(schedules.get('before_ids', [])),
            'after_ids': list(schedules.get('after_ids', [])),
            'added_ids': list(schedules.get('added_ids', [])),
            'removed_ids': list(schedules.get('removed_ids', [])),
            'updated_ids': list(schedules.get('updated_ids', [])),
        },
    })


def _create_receipt(bot, request_id, bundle_digest, preview_version, bundle_version,
                    before_rev, revision, outcome, applied, readback_verified, rolled_back,
                    error, changes, entry_id, created_at, updated_at):
    return w.redact({
        'receipt_id': entry_id,
        'entry_id': entry_id,
        'bot': bot,
        'request_id': request_id,
        'bundle_digest': bundle_digest,
        'bundle_version': bundle_version,
        'preview_version': preview_version,
        'before_revision': before_rev,
        'revision': revision,
        'success': outcome == 'success',
        'outcome': outcome,
        'applied': bool(applied),
        'readback_verified': bool(readback_verified),
        'rolled_back': bool(rolled_back),
        'error': error,
        'summary': _receipt_summary(changes or {}),
        'created_at': created_at,
        'updated_at': updated_at,
    })


def _replay_result(row):
    raw = row.get('result_json')
    if not isinstance(raw, str) or len(raw) > 2 * 1024 * 1024:
        return None
    try:
        saved = json.loads(raw or '{}')
    except (ValueError, TypeError, RecursionError, OverflowError):
        saved = {}
    if isinstance(saved, dict) and saved:
        saved = w.redact(dict(saved))
        saved['replayed'] = True
        return saved
    return None


# --------------------------------------------------------------------------------------
# Apply write/rollback helpers
# --------------------------------------------------------------------------------------

def _component_write(path, content):
    path = Path(path)
    parent = path.parent
    if not (str(parent).startswith('/proc/self/fd/') and parent.name.isdigit()):
        try:
            info = parent.lstat()
        except OSError:
            raise b.BridgeError('Cannot inspect managed directory') from None
        if (stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode)
                or info.st_uid != os.getuid()):
            raise b.BridgeError('Refusing untrusted managed directory')
    b._atomic_write_text(path, content, 0o600)


def _write_skill_component(home, skill, content):
    with wave6.directory(home, *wave6.skill_parts(skill), create=True) as parent:
        _component_write(parent / 'SKILL.md', content)


def _delete_skill_component(home, skill):
    with wave6.directory(home, *wave6.skill_parts(skill)) as parent:
        if parent is not None:
            restore_file(parent, 'SKILL.md', None)


def restore_file(parent, filename, content):
    path = parent / filename
    if content is None:
        try:
            info = path.lstat()
        except FileNotFoundError:
            return
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
            raise b.BridgeError('Refusing untrusted skill file')
        path.unlink(missing_ok=True)
    else:
        b._atomic_write_text(path, content, 0o600, errors='surrogateescape')


def _write_jobs_component(home, content):
    cron = w.cron_home(home)
    try:
        info = cron.lstat()
    except FileNotFoundError:
        info = None
    if info is not None:
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
            raise b.BridgeError('Untrusted cron directory')
        try:
            os.chmod(cron, 0o700)
        except OSError:
            raise b.BridgeError('Cannot secure cron directory') from None
    with wave6.directory(home, 'cron', create=True) as parent:
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass
        _component_write(parent / 'jobs.json', content)


def _restore_skill_file_independent(home, skill, content, mode=0o600):
    parts = wave6.skill_parts(skill)
    _ensure_home_dir_chain(home, parts)
    path = home.joinpath('skills', *skill.split('/')) / 'SKILL.md'
    _atomic_replace_trusted(path, content, _safe_file_mode(mode))


def _remove_skill_independent(home, skill, cleanup_root=False):
    parts = wave6.skill_parts(skill)
    cur = home
    for part in parts:
        cur = cur / part
        try:
            info = cur.lstat()
        except FileNotFoundError:
            return False
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
            raise b.BridgeError('Refusing untrusted skill directory')
    skill_file = cur / 'SKILL.md'
    removed = _unlink_trusted_file(skill_file)
    # Remove only empty directories left by a newly created skill bundle.
    try:
        os.rmdir(cur)
    except OSError:
        pass
    if len(parts) > 2:
        try:
            os.rmdir(cur.parent)
        except OSError:
            pass
    if cleanup_root:
        try:
            os.rmdir(home / 'skills')
        except OSError:
            pass
    return removed


def _restore_before_state(home, before_state, target_state, flags, modes=None):
    errors = []
    modes = modes if isinstance(modes, dict) else {}
    file_modes = modes.get('files') if isinstance(modes.get('files'), dict) else {}
    skill_modes = modes.get('skills') if isinstance(modes.get('skills'), dict) else {}
    for filename in ('profile.yaml', 'config.yaml', 'SOUL.md'):
        try:
            content = before_state['files'].get(filename)
            path = home / filename
            if content is None:
                _unlink_trusted_file(path)
            else:
                _atomic_replace_trusted(
                    path, content, _safe_file_mode(file_modes.get(filename, 0o600)))
        except BaseException as exc:
            errors.append(type(exc).__name__)
    before_skills = before_state['skills']
    target_skills = target_state['skills'] if isinstance(target_state, dict) else {}
    try:
        current_skills = _scan_skills_independent(home)
    except BaseException as exc:
        errors.append(type(exc).__name__)
        current_skills = {}
    remove_candidates = (set(current_skills) | set(target_skills)) - set(before_skills)
    for skill in sorted(remove_candidates):
        try:
            _remove_skill_independent(
                home, skill,
                cleanup_root=not flags.get('skills_existed', False))
        except BaseException as exc:
            errors.append(type(exc).__name__)
    for skill, content in sorted(before_skills.items()):
        try:
            _restore_skill_file_independent(
                home, skill, content, _safe_file_mode(skill_modes.get(skill, 0o600)))
        except BaseException as exc:
            errors.append(type(exc).__name__)
    try:
        before_jobs = before_state.get('jobs')
        if before_jobs is None:
            _unlink_trusted_file(home / 'cron' / 'jobs.json')
            if not flags.get('cron_existed', False):
                try:
                    os.rmdir(home / 'cron')
                except OSError:
                    pass
        else:
            cron = _ensure_home_dir_chain(home, ('cron',))
            try:
                os.chmod(cron, 0o700)
            except OSError:
                pass
            _atomic_replace_trusted(
                home / 'cron' / 'jobs.json', before_jobs,
                _safe_file_mode(modes.get('jobs', 0o600)))
    except BaseException as exc:
        errors.append(type(exc).__name__)
    return errors


def _verify_rollback_revision(home, before_rev):
    try:
        state = _read_managed_state(home)
        revision = _state_revision(state)
    except BaseException:
        try:
            state = _read_managed_state_independent(home)
            revision = _state_revision(state)
        except BaseException:
            return '', False
    return revision, revision == before_rev


def _update_receipt(db, entry_id, *, bundle_digest, bundle_version, preview_version,
                    before_rev, revision, outcome, applied, readback_verified,
                    rolled_back, error, changes, created_at, result):
    stamp = w.now()
    receipt = _create_receipt(
        result.get('bot', ''), result.get('request_id', ''),
        bundle_digest, preview_version, bundle_version, before_rev, revision,
        outcome, applied, readback_verified, rolled_back, error, changes,
        entry_id, created_at, stamp)
    payload = dict(result)
    payload['receipt'] = receipt
    db.execute(
        'UPDATE receipts SET revision=?, outcome=?, applied=?, readback_verified=?, '
        'rolled_back=?, error=?, receipt_json=?, result_json=?, updated_at=? '
        'WHERE entry_id=?',
        (revision or '', outcome, 1 if applied else 0, 1 if readback_verified else 0,
         1 if rolled_back else 0, error, json.dumps(receipt, ensure_ascii=True),
         json.dumps(payload, ensure_ascii=True), stamp, entry_id))
    return receipt, payload


def _record_prewrite_failure(name, request_id, bundle_digest, preview_version, bundle_version,
                             before_rev, changes, error_message, outcome_code):
    stamp = w.now()
    receipt = None
    try:
        with _store_lock() as base:
            with _write_db(base) as db:
                cur = db.execute(
                    'INSERT INTO receipts (bot,request_id,bundle_digest,bundle_version,'
                    'preview_version,before_revision,revision,outcome,applied,'
                    'readback_verified,rolled_back,error,receipt_json,result_json,'
                    'created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                    (name, request_id, bundle_digest, bundle_version, preview_version,
                     before_rev, before_rev, 'rolled_back', 0, 0, 1, error_message,
                     '{}', '{}', stamp, stamp))
                entry_id = cur.lastrowid
                result = {
                    'bot': name,
                    'mode': 'apply',
                    'applied': False,
                    'dry_run': False,
                    'validation': 'failed',
                    'code': 'bundle_apply_failed',
                    'error': error_message,
                    'rolled_back': True,
                    'revision': before_rev,
                    'previous_revision': before_rev,
                    'before_revision': before_rev,
                    'bundle_digest': bundle_digest,
                    'bundle_version': bundle_version,
                    'preview_version': preview_version,
                    'request_id': request_id,
                    'observed_at': w.now(),
                }
                receipt, result = _update_receipt(
                    db, entry_id, bundle_digest=bundle_digest,
                    bundle_version=bundle_version, preview_version=preview_version,
                    before_rev=before_rev, revision=before_rev, outcome='rolled_back',
                    applied=False, readback_verified=False, rolled_back=True,
                    error=error_message, changes=changes, created_at=stamp,
                    result=result)
                db.commit()
    except BaseException:
        receipt = None
    if receipt is None:
        receipt = _create_receipt(
            name, request_id, bundle_digest, preview_version, bundle_version,
            before_rev, before_rev, 'rolled_back', False, False, True,
            error_message, changes or {}, None, stamp, stamp)
    try:
        w.record_audit(name, 'apply_bot_config_bundle', 'operate',
                       revision=before_rev, before_hash=before_rev, after_hash=before_rev,
                       outcome='rolled_back', error=error_message)
    except Exception:
        pass
    return {
        'bot': name,
        'mode': 'apply',
        'applied': False,
        'dry_run': False,
        'validation': 'failed',
        'code': outcome_code,
        'error': error_message,
        'rolled_back': True,
        'revision': before_rev,
        'previous_revision': before_rev,
        'before_revision': before_rev,
        'bundle_digest': bundle_digest,
        'bundle_version': bundle_version,
        'preview_version': preview_version,
        'request_id': request_id,
        'receipt': receipt,
        'changes': changes or {},
        'observed_at': w.now(),
    }


# --------------------------------------------------------------------------------------
# Public MCP functions
# --------------------------------------------------------------------------------------

def _validate_edit(expected_revision, dry_run, request_id):
    if (not isinstance(expected_revision, str) or len(expected_revision) > 128
            or not _valid_utf8(expected_revision) or _has_control(expected_revision)):
        raise b.BridgeError('expected_revision must be a string of at most 128 characters')
    if type(dry_run) is not bool:
        raise b.BridgeError('dry_run must be a boolean')
    if not isinstance(request_id, str) or len(request_id) > 255:
        raise b.BridgeError('request_id must be at most 255 visible ASCII characters')
    if request_id and any(ord(char) < 33 or ord(char) > 126 for char in request_id):
        raise b.BridgeError('request_id must be 1-255 visible ASCII characters')


def _preview_result(name, mode, plan, bundle_digest, preview_version, **extra):
    result = {
        'bot': name,
        'mode': mode,
        'applied': False,
        'dry_run': True,
        'validation': 'valid',
        'revision': plan['before_revision'],
        'before_revision': plan['before_revision'],
        'expected_revision': plan['before_revision'],
        'target_revision': plan['target_revision'],
        'preview_version': preview_version,
        'bundle_version': preview_version,
        'bundle_digest': bundle_digest,
        'components': plan['components'],
        'changes': plan['changes'],
        'changed_components': plan['changed_components'],
        'warnings': plan['warnings'],
        'gateway_reload_note': plan['gateway_reload_note'],
        'observed_at': w.now(),
    }
    result.update(extra)
    return result


def apply_bot_config_bundle(bot: str, bundle: dict, expected_revision: str = '',
                            dry_run: bool = True, request_id: str = '') -> dict:
    """Preview or atomically apply a versioned bot configuration bundle.

    Supports soul, description, skills, routes, toolsets, and schedules with
    revision checks, native validation, readback, private snapshots, and rollback.
    """
    _validate_edit(expected_revision, dry_run, request_id)
    if isinstance(bot, str):
        w.authorize(bot.strip().lower(), 'operate')
    name, home = b._profile_home(bot)
    normalized = _normalize_bundle(bundle)
    bundle_digest = hashlib.sha256(_canonical_json(normalized).encode('utf-8')).hexdigest()

    if dry_run:
        try:
            plan = _build_plan(name, home, normalized)
        except b.BridgeError:
            raise
        except Exception:
            raise b.BridgeError('Cannot prepare configuration bundle preview') from None
        preview_version = hashlib.sha256(_canonical_json({
            'revision': plan['before_revision'],
            'bundle_digest': bundle_digest,
        }).encode('utf-8')).hexdigest()
        return _preview_result(name, 'preview', plan, bundle_digest, preview_version)

    # Idempotent replay/conflict is resolved without touching profile files.
    if request_id:
        existing = _lookup_receipt_readonly(name, request_id)
        if existing is not None:
            if existing['bundle_digest'] != bundle_digest:
                return {
                    'bot': name,
                    'mode': 'apply',
                    'dry_run': False,
                    'applied': False,
                    'code': 'idempotency_key_conflict',
                    'http_status': 409,
                    'status': 'conflict',
                    'error': 'That request_id was already used with a different bundle. Use a new request_id.',
                    'bundle_digest': bundle_digest,
                    'replayed': False,
                    'observed_at': w.now(),
                }
            if existing.get('outcome') == 'applying':
                return {
                    'bot': name,
                    'mode': 'apply',
                    'dry_run': False,
                    'applied': False,
                    'code': 'bundle_apply_in_progress',
                    'http_status': 409,
                    'status': 'conflict',
                    'error': 'A bundle apply with that request_id is already in progress',
                    'bundle_digest': bundle_digest,
                    'replayed': False,
                    'observed_at': w.now(),
                }
            replayed = _replay_result(existing)
            if replayed is not None:
                return replayed
            return {
                'bot': name,
                'mode': 'apply',
                'dry_run': False,
                'applied': False,
                'code': 'bundle_receipt_invalid',
                'http_status': 409,
                'status': 'conflict',
                'error': 'That request_id has an unreadable receipt; use a new request_id.',
                'bundle_digest': bundle_digest,
                'replayed': False,
                'observed_at': w.now(),
            }

    try:
        current_state = _read_managed_state(home)
        current_rev = _state_revision(current_state)
    except b.BridgeError:
        raise
    except Exception:
        raise b.BridgeError('Cannot read managed profile state') from None
    current_preview_version = hashlib.sha256(_canonical_json({
        'revision': current_rev,
        'bundle_digest': bundle_digest,
    }).encode('utf-8')).hexdigest()
    if expected_revision and expected_revision != current_rev:
        return {
            'bot': name,
            'mode': 'apply',
            'dry_run': False,
            'applied': False,
            'code': 'revision_conflict',
            'revision_conflict': True,
            'error': 'Bundle changed; refresh revision before retrying',
            'revision': current_rev,
            'expected_revision': expected_revision,
            'bundle_digest': bundle_digest,
            'preview_version': current_preview_version,
            'bundle_version': current_preview_version,
            'observed_at': w.now(),
        }

    with b._profile_write_lock(home):
        try:
            locked_state = _read_managed_state(home)
            locked_rev = _state_revision(locked_state)
        except b.BridgeError:
            raise
        except Exception:
            raise b.BridgeError('Cannot read managed profile state') from None
        locked_preview_version = hashlib.sha256(_canonical_json({
            'revision': locked_rev,
            'bundle_digest': bundle_digest,
        }).encode('utf-8')).hexdigest()
        if expected_revision and expected_revision != locked_rev:
            return {
                'bot': name,
                'mode': 'apply',
                'dry_run': False,
                'applied': False,
                'code': 'revision_conflict',
                'revision_conflict': True,
                'error': 'Bundle changed; refresh revision before retrying',
                'revision': locked_rev,
                'expected_revision': expected_revision,
                'bundle_digest': bundle_digest,
                'preview_version': locked_preview_version,
                'bundle_version': locked_preview_version,
                'observed_at': w.now(),
            }
        try:
            plan = _build_plan(name, home, normalized, before_state=locked_state)
        except b.BridgeError as exc:
            if getattr(exc, 'stage', None) == 'serialize':
                return _record_prewrite_failure(
                    name, request_id, bundle_digest, locked_preview_version,
                    locked_preview_version, locked_rev, {},
                    'Bundle apply failed during serialization; prior configuration was preserved',
                    'bundle_apply_failed')
            raise
        except Exception:
            return _record_prewrite_failure(
                name, request_id, bundle_digest, locked_preview_version,
                locked_preview_version, locked_rev, {},
                'Bundle apply failed before writing; prior configuration was preserved',
                'bundle_apply_failed')
        before_rev = plan['before_revision']
        preview_version = hashlib.sha256(_canonical_json({
            'revision': before_rev,
            'bundle_digest': bundle_digest,
        }).encode('utf-8')).hexdigest()
        bundle_version = preview_version
        target_rev = plan['target_revision']
        changes = plan['changes']

        with _store_lock() as base:
            with _write_db(base) as db:
                if request_id:
                    existing = db.execute(
                        'SELECT entry_id,bundle_digest,outcome,result_json,created_at '
                        'FROM receipts WHERE bot=? AND request_id=? LIMIT 1',
                        (name, request_id)).fetchone()
                    if existing is not None:
                        if existing['bundle_digest'] != bundle_digest:
                            return {
                                'bot': name, 'mode': 'apply', 'dry_run': False,
                                'applied': False, 'code': 'idempotency_key_conflict',
                                'http_status': 409, 'status': 'conflict',
                                'error': 'That request_id was already used with a different bundle. Use a new request_id.',
                                'bundle_digest': bundle_digest, 'replayed': False,
                                'observed_at': w.now(),
                            }
                        if existing['outcome'] == 'applying':
                            return {
                                'bot': name, 'mode': 'apply', 'dry_run': False,
                                'applied': False, 'code': 'bundle_apply_in_progress',
                                'http_status': 409, 'status': 'conflict',
                                'error': 'A bundle apply with that request_id is already in progress',
                                'bundle_digest': bundle_digest, 'replayed': False,
                                'observed_at': w.now(),
                            }
                        replayed = _replay_result(dict(existing))
                        if replayed is not None:
                            return replayed
                        return {
                            'bot': name, 'mode': 'apply', 'dry_run': False,
                            'applied': False, 'code': 'bundle_receipt_invalid',
                            'http_status': 409, 'status': 'conflict',
                            'error': 'That request_id has an unreadable receipt; use a new request_id.',
                            'bundle_digest': bundle_digest, 'replayed': False,
                            'observed_at': w.now(),
                        }

                stamp = w.now()
                cur = db.execute(
                    'INSERT INTO receipts (bot,request_id,bundle_digest,bundle_version,'
                    'preview_version,before_revision,revision,outcome,applied,'
                    'readback_verified,rolled_back,error,receipt_json,result_json,'
                    'created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                    (name, request_id, bundle_digest, bundle_version, preview_version,
                     before_rev, before_rev, 'applying', 0, 0, 0, 'Bundle apply in progress', '{}', '{}', stamp, stamp))
                entry_id = cur.lastrowid
                db.commit()
                try:
                    snapshot_path = _save_private_snapshot(
                        base, name, before_rev, bundle_digest, plan['before_state'],
                        plan['flags'], plan.get('modes'))
                    db.execute(
                        'INSERT OR REPLACE INTO bundle_snapshots '
                        '(bot,revision,bundle_digest,path,created_at) VALUES (?,?,?,?,?)',
                        (name, before_rev, bundle_digest, str(snapshot_path), stamp))
                    db.commit()

                    before_state = plan['before_state']
                    target_state = plan['target_state']
                    written = []
                    for filename in ('profile.yaml', 'config.yaml', 'SOUL.md'):
                        if target_state['files'][filename] != before_state['files'][filename]:
                            content = target_state['files'][filename]
                            if content is None:
                                _unlink_trusted_file(home / filename)
                            else:
                                _component_write(home / filename, content)
                            written.append(filename)
                    for skill in sorted(
                            key for key in target_state['skills']
                            if before_state['skills'].get(key) != target_state['skills'][key]):
                        _write_skill_component(home, skill, target_state['skills'][skill])
                        written.append('skills/' + skill)
                    for skill in sorted(
                            key for key in before_state['skills']
                            if key not in target_state['skills']):
                        _delete_skill_component(home, skill)
                        written.append('skills_delete/' + skill)
                    if target_state['jobs'] != before_state['jobs']:
                        content = target_state['jobs']
                        if content is None:
                            _unlink_trusted_file(home / 'cron' / 'jobs.json')
                        else:
                            _write_jobs_component(home, content)
                        written.append('cron/jobs.json')

                    actual_state = _read_managed_state(home)
                    actual_rev = _state_revision(actual_state)
                    if actual_rev != target_rev or actual_state != target_state:
                        raise b.BridgeError('Bundle readback verification failed')
                    if hashlib.sha256(_canonical_json(normalized).encode('utf-8')).hexdigest() != bundle_digest:
                        raise b.BridgeError('Bundle digest readback verification failed')

                    success_result = {
                        'bot': name,
                        'mode': 'apply',
                        'applied': True,
                        'dry_run': False,
                        'validation': 'valid',
                        'replayed': False,
                        'previous_revision': before_rev,
                        'before_revision': before_rev,
                        'expected_revision': before_rev,
                        'revision': actual_rev,
                        'target_revision': target_rev,
                        'preview_version': preview_version,
                        'bundle_version': bundle_version,
                        'bundle_digest': bundle_digest,
                        'readback_verified': True,
                        'components_applied': list(plan['changed_components']),
                        'written_components': written,
                        'components': plan['components'],
                        'changes': changes,
                        'warnings': plan['warnings'],
                        'gateway_reload_note': plan['gateway_reload_note'],
                        'request_id': request_id,
                        'observed_at': w.now(),
                    }
                    receipt, payload = _update_receipt(
                        db, entry_id, bundle_digest=bundle_digest,
                        bundle_version=bundle_version, preview_version=preview_version,
                        before_rev=before_rev, revision=actual_rev, outcome='success',
                        applied=True, readback_verified=True, rolled_back=False,
                        error='', changes=changes, created_at=stamp,
                        result=success_result)
                    db.commit()
                    w.record_audit(name, 'apply_bot_config_bundle', 'operate',
                                   revision=actual_rev, before_hash=before_rev,
                                   after_hash=actual_rev, outcome='success')
                    return payload
                except BaseException as exc:
                    error_type = type(exc).__name__
                    rollback_errors = _restore_before_state(
                        home, plan['before_state'], plan['target_state'], plan['flags'],
                        plan.get('modes'))
                    rollback_rev, verified = _verify_rollback_revision(home, before_rev)
                    rolled_back = not rollback_errors and verified
                    if rolled_back:
                        error_message = (
                            'Bundle apply failed; prior configuration was restored '
                            f'({error_type})')
                        outcome = 'rolled_back'
                        code = 'bundle_apply_failed'
                    else:
                        error_message = (
                            'Bundle apply failed and rollback did not complete; '
                            'inspect the private snapshot')
                        outcome = 'rollback_failed'
                        code = 'rollback_failed'
                    error_message = w.redact(error_message)
                    failure_result = {
                        'bot': name,
                        'mode': 'apply',
                        'applied': False,
                        'dry_run': False,
                        'validation': 'failed',
                        'code': code,
                        'error': error_message,
                        'rolled_back': rolled_back,
                        'revision': rollback_rev or before_rev,
                        'previous_revision': before_rev,
                        'before_revision': before_rev,
                        'expected_revision': before_rev,
                        'bundle_digest': bundle_digest,
                        'bundle_version': bundle_version,
                        'preview_version': preview_version,
                        'request_id': request_id,
                        'changes': changes,
                        'warnings': plan['warnings'],
                        'observed_at': w.now(),
                    }
                    try:
                        receipt, payload = _update_receipt(
                            db, entry_id, bundle_digest=bundle_digest,
                            bundle_version=bundle_version, preview_version=preview_version,
                            before_rev=before_rev, revision=rollback_rev or before_rev,
                            outcome=outcome, applied=False, readback_verified=False,
                            rolled_back=rolled_back, error=error_message,
                            changes=changes, created_at=stamp,
                            result=failure_result)
                        db.commit()
                    except BaseException:
                        receipt = _create_receipt(
                            name, request_id, bundle_digest, preview_version,
                            bundle_version, before_rev, rollback_rev or before_rev,
                            outcome, False, False, rolled_back, error_message,
                            changes, entry_id, stamp, w.now())
                        payload = dict(failure_result, receipt=receipt)
                    try:
                        w.record_audit(
                            name, 'apply_bot_config_bundle', 'operate',
                            revision=rollback_rev or before_rev,
                            before_hash=before_rev,
                            after_hash=rollback_rev or before_rev,
                            outcome=outcome, error=error_message)
                    except Exception:
                        pass
                    return payload


def get_bot_config_bundle_state(bot: str) -> dict:
    """Read managed bundle revision, safe component summary, and private receipts."""
    if isinstance(bot, str):
        w.authorize(bot.strip().lower(), 'read')
    name, home = b._profile_home(bot)
    state = _read_managed_state(home)
    revision = _state_revision(state)
    try:
        config = _parse_config_text(state['files']['config.yaml'])
    except b.BridgeError:
        config = None
    if config is not None:
        config_summary = {
            'present': state['files']['config.yaml'] is not None,
            'length': len(state['files']['config.yaml'] or ''),
            'sha256': _sha256_text(state['files']['config.yaml']),
            'primary': _route_summary(config)['primary'],
            'fallback_count': len(wave6.fallbacks(config)),
            'auxiliary_tasks': sorted(
                task for task in wave6.mapping(config.get('auxiliary'))
                if isinstance(task, str) and AUX_TASK_RE.fullmatch(task))[:MAX_AUX_TASKS],
            'toolsets': _tools_summary(config),
        }
    else:
        config_summary = {
            'present': state['files']['config.yaml'] is not None,
            'length': len(state['files']['config.yaml'] or ''),
            'sha256': _sha256_text(state['files']['config.yaml']),
            'parse_error': 'invalid',
        }
    jobs = []
    try:
        jobs = _parse_jobs_raw(state['jobs'])
    except b.BridgeError:
        jobs = []
    schedule_ids = []
    schedule_types = []
    schedule_items = []
    for job in jobs[:MAX_JOBS]:
        job_id = _safe_id(job.get('id'), 128)
        schedule = job.get('schedule')
        if isinstance(schedule, str):
            schedule_type = 'cron'
        elif isinstance(schedule, dict):
            raw_type = schedule.get('kind') or schedule.get('type')
            if isinstance(raw_type, str) and wave6.identifier(raw_type):
                schedule_type = w.redact(raw_type)[:32]
            elif 'run_at' in schedule:
                schedule_type = 'once'
            elif 'expr' in schedule:
                schedule_type = 'cron'
            else:
                schedule_type = 'structured'
        else:
            schedule_type = 'unknown'
        schedule_ids.append(job_id)
        schedule_types.append(schedule_type)
        schedule_items.append({'id': job_id, 'type': schedule_type})
    components = {
        'profile.yaml': {
            'present': state['files']['profile.yaml'] is not None,
            'length': len(state['files']['profile.yaml'] or ''),
            'sha256': _sha256_text(state['files']['profile.yaml']),
        },
        'config.yaml': config_summary,
        'SOUL.md': {
            'present': state['files']['SOUL.md'] is not None,
            'length': len(state['files']['SOUL.md'] or ''),
            'sha256': _sha256_text(state['files']['SOUL.md']),
        },
        'skills': {
            'count': len(state['skills']),
            'ids': sorted(state['skills']),
        },
        'cron/jobs.json': {
            'present': state['jobs'] is not None,
            'count': len(jobs),
            'ids': schedule_ids,
            'types': schedule_types,
            'items': schedule_items,
            'sha256': _sha256_text(state['jobs']),
        },
    }
    receipts, store_status, store_note = _read_receipts_readonly(name)
    store = {
        'status': store_status,
        'available': store_status == 'ok',
        'recent_count': len(receipts),
    }
    if store_note:
        store['note'] = store_note
    return {
        'bot': name,
        'revision': revision,
        'components': components,
        'recent_receipts': receipts,
        'receipts': receipts,
        'store_status': store_status,
        'store': store,
        'observed_at': w.now(),
    }
