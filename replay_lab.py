"""Sanitized, isolated replay experiments for prompt, route, and skill A/B evaluation.

The experiment never replays production traffic, never invokes a live gateway or
delivery surface, and never mutates a Hermes profile.  It validates one explicitly
selected sanitized fixture, resolves comparable variant configurations (prompt,
route, and selected skill documents), and invokes an isolated runner boundary once
per variant.  The default runner prepares a disposable parked profile with every
toolset disabled and no credentials, but does not attempt production or network
execution; it reports that an isolated local runner is unavailable.  Tests and
future integrations can replace ``_run_isolated_variant`` with a local isolated
executor that does not have external write, send, delivery, or network access.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import signal
import stat
import tempfile
import threading
import time
import unicodedata
from pathlib import Path
from urllib.parse import urlsplit

import mcp_connectors
import wave1 as w
import wave6

b = None

FIXTURE_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z')
VARIANT_NAME_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z')
SAFE_CODE_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z')

MAX_FIXTURE_INPUT = 12000
MAX_FIXTURE_DESCRIPTION = 1000
MAX_RUBRIC_ITEMS = 20
MAX_RUBRIC_TEXT = 500
MAX_RUBRIC_ID = 64
MAX_TERMS = 20
MAX_TERM_CHARS = 100
MAX_WEIGHT = 100
MAX_VARIANTS = 4
MAX_VARIANT_PROMPT = 8000
MAX_SKILLS = 20
MAX_SKILL_CONTENT = 200000
MAX_ROUTE_FIELD = 2048
MAX_MODEL_FIELD = 200
MAX_OUTPUT_PREVIEW = 1000
MAX_OUTPUT_SEARCH = 20000
MAX_PROMPT_PREVIEW = 200
MAX_ERROR_CHARS = 300
MAX_ACTION_CHARS = 100
MAX_ACTIONS = 200
MAX_COUNTER = 10 ** 12
MAX_LATENCY_MS = 86_400_000.0
MAX_SCAN_NODES = 2000
MAX_SCAN_DEPTH = 8
MAX_SCAN_STRING = 20000
MAX_SCAN_CONTAINER = 256

FIXTURE_KEYS = frozenset({'fixture_id', 'input', 'rubric', 'description'})
RUBRIC_KEYS = frozenset({
    'id', 'description', 'required_terms', 'keywords', 'terms', 'weight',
})
VARIANT_KEYS = frozenset({'name', 'prompt', 'system_prompt', 'route', 'skills'})
ROUTE_KEYS = frozenset({'provider', 'model', 'base_url'})

FORBIDDEN_EXACT = frozenset({
    'credential', 'credentials', 'secret', 'secrets', 'password', 'passwd', 'token',
    'tokens', 'api_key', 'apikey', 'api-key', 'auth', 'authorization', 'env', '.env',
    'dotenv', 'environment', 'memory', 'memories', 'history', 'conversation',
    'conversations', 'message', 'messages', 'transcript', 'transcripts', 'tool_args',
    'toolargs', 'result', 'results', 'key', 'keys', 'private_key', 'access_key',
    'bearer', 'session', 'sessions', 'state', 'cookie', 'cookies',
})
FORBIDDEN_PARTS = (
    'secret', 'password', 'passwd', 'credential', 'token', 'apikey', 'api_key',
    'api-key', 'authorization', 'private_key', 'access_key', 'bearer', 'memory',
    'history', 'conversation', 'message', 'transcript', 'tool_args', 'result',
)
_FORBIDDEN_PACKED_EXACT = frozenset(
    re.sub(r'[^a-z0-9]+', '', item.casefold()) for item in FORBIDDEN_EXACT
)
_FORBIDDEN_PACKED_PARTS = tuple(
    re.sub(r'[^a-z0-9]+', '', item.casefold()) for item in FORBIDDEN_PARTS
)

SEND_MARKERS = (
    'send', 'deliver', 'message', 'email', 'webhook', 'post', 'publish', 'notify',
    'broadcast', 'reply', 'sms', 'slack', 'discord', 'telegram', 'whatsapp',
    'signal', 'matrix', 'mail',
)
WRITE_MARKERS = (
    'write', 'patch', 'delete', 'remove', 'shell', 'terminal', 'exec', 'execute',
    'browser', 'web', 'http', 'https', 'fetch', 'network', 'request', 'curl',
    'wget', 'upload', 'download', 'file', 'save', 'create', 'mkdir', 'chmod',
    'plugin', 'install', 'cron', 'job', 'gateway', 'api', 'rm', 'mv', 'cp',
)

ISOLATION_FLAGS = dict(
    external_writes_allowed=False,
    sends_allowed=False,
    delivery_allowed=False,
    persistent_profile_changes=False,
    live_gateway_allowed=False,
    production_replay_allowed=False,
)

SIDE_EFFECT_REASON = 'Side effects are disabled during replay'
BILLED_REASON = 'Billed cost is out of scope for isolated replay'
RUNNER_SOURCE = 'isolated_runner'


# --------------------------------------------------------------------------------------
# Validation, canonicalization and sanitization
# --------------------------------------------------------------------------------------

def _canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(',', ':'))


def _sha256(value):
    if isinstance(value, str):
        value = value.encode('utf-8', 'replace')
    return hashlib.sha256(value).hexdigest()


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
    normalized_text = unicodedata.normalize('NFKC', key)
    normalized_text = ''.join(
        char for char in normalized_text
        if unicodedata.category(char) not in ('Cf', 'Cc', 'Cs'))
    folded = normalized_text.strip().casefold()
    lowered = re.sub(r'[^a-z0-9]+', '_', folded).strip('_')
    packed = re.sub(r'[^a-z0-9]+', '', folded)
    if lowered in FORBIDDEN_EXACT or packed in _FORBIDDEN_PACKED_EXACT:
        return True
    if any(part in lowered for part in FORBIDDEN_PARTS):
        return True
    if any(part in packed for part in _FORBIDDEN_PACKED_PARTS):
        return True
    if folded.startswith('.env') or folded.startswith('env_') or folded.endswith('_env'):
        return True
    if folded.startswith('auth_') or folded.endswith('_auth'):
        return True
    return False


def _scan_tree(value, label, depth=0, counter=None):
    if counter is None:
        counter = [0]
    counter[0] += 1
    if counter[0] > MAX_SCAN_NODES:
        raise b.BridgeError(f'{label} is too large')
    if depth > MAX_SCAN_DEPTH:
        raise b.BridgeError(f'{label} nesting is too deep')
    if isinstance(value, dict):
        if len(value) > MAX_SCAN_CONTAINER:
            raise b.BridgeError(f'{label} mapping is too large')
        for key, item in value.items():
            if (not isinstance(key, str) or not key or len(key) > 128
                    or not _valid_utf8(key) or _has_control(key)):
                raise b.BridgeError(f'{label} contains an invalid field name')
            if _forbidden_key(key):
                raise b.BridgeError(
                    f'{label} contains forbidden credential, secret, or private fields')
            _scan_tree(item, label, depth + 1, counter)
    elif isinstance(value, list):
        if len(value) > 500:
            raise b.BridgeError(f'{label} list is too large')
        for item in value:
            _scan_tree(item, label, depth + 1, counter)
    elif isinstance(value, str):
        if len(value) > MAX_SCAN_STRING:
            raise b.BridgeError(f'{label} string is too large')
        if not _valid_utf8(value):
            raise b.BridgeError(f'{label} strings must be valid UTF-8')
    elif isinstance(value, bool) or isinstance(value, int) or value is None:
        return
    elif isinstance(value, float):
        if not math.isfinite(value):
            raise b.BridgeError(f'{label} numbers must be finite')
    else:
        raise b.BridgeError(f'{label} must contain only JSON values')


def _require_text(value, label, max_len, *, allow_whitespace=True,
                  required=False, single_line=False):
    if not isinstance(value, str):
        raise b.BridgeError(f'Invalid {label}')
    if len(value) > max_len:
        raise b.BridgeError(f'Invalid {label}: too long')
    if not _valid_utf8(value):
        raise b.BridgeError(f'Invalid {label}: must be valid UTF-8')
    if _has_control(value, allow_whitespace=allow_whitespace and not single_line):
        raise b.BridgeError(f'Invalid {label}: control characters are not allowed')
    if required and not value.strip():
        raise b.BridgeError(f'Invalid {label}: must be nonempty')
    return value


def _redact(value):
    if not isinstance(value, str):
        return w.redact(value)
    normalized = unicodedata.normalize('NFKC', value)
    normalized = ''.join(
        char for char in normalized
        if unicodedata.category(char) != 'Cf')
    if normalized != value:
        candidate = w.redact(normalized)
        if candidate != normalized:
            return candidate
    return w.redact(value)


def _clean_text(value, limit):
    if isinstance(value, str):
        text = value[:limit]
    elif isinstance(value, float):
        if not math.isfinite(value):
            return ''
        text = repr(value)
    elif isinstance(value, int) and not isinstance(value, bool):
        if value.bit_length() > 128:
            return ''
        text = str(value)
    else:
        return ''
    text = text.encode('utf-8', 'replace').decode('utf-8')
    cleaned = []
    for char in text:
        code = ord(char)
        if (code < 32 or 0x7f <= code <= 0x9f
                or char in ('\u2028', '\u2029')
                or unicodedata.category(char) == 'Cf'):
            cleaned.append(' ')
        else:
            cleaned.append(char)
    return ''.join(cleaned)


def _redact_counted(value):
    cleaned = _redact(value)
    return cleaned, cleaned != value


def _normalize_rubric(raw_rubric, redactions):
    if not isinstance(raw_rubric, list) or not 1 <= len(raw_rubric) <= MAX_RUBRIC_ITEMS:
        raise b.BridgeError('Fixture rubric must contain 1-20 criteria')
    criteria = []
    seen_ids = set()
    for index, item in enumerate(raw_rubric, 1):
        if isinstance(item, str):
            _require_text(item, 'rubric criterion', MAX_RUBRIC_TEXT, required=True)
            description, changed = _redact_counted(item)
            redactions[0] += int(changed)
            criterion_id = f'criterion_{index}'
            terms = []
            weight = 1
        elif isinstance(item, dict):
            if set(item) - RUBRIC_KEYS:
                raise b.BridgeError('Rubric criterion contains unsupported fields')
            description_raw = item.get('description')
            _require_text(description_raw, 'rubric description', MAX_RUBRIC_TEXT,
                          required=True)
            description, changed = _redact_counted(description_raw)
            redactions[0] += int(changed)
            if 'id' in item:
                criterion_id_raw = item['id']
                _require_text(criterion_id_raw, 'rubric criterion id', MAX_RUBRIC_ID,
                              allow_whitespace=False, single_line=True, required=True)
                criterion_id, changed = _redact_counted(criterion_id_raw)
                redactions[0] += int(changed)
                _require_text(criterion_id, 'rubric criterion id', MAX_RUBRIC_ID,
                              allow_whitespace=False, single_line=True, required=True)
            else:
                criterion_id = f'criterion_{index}'
            terms = []
            for alias in ('required_terms', 'keywords', 'terms'):
                if alias not in item:
                    continue
                raw_terms = item[alias]
                if not isinstance(raw_terms, list) or len(raw_terms) > MAX_TERMS:
                    raise b.BridgeError('Rubric criteria terms must be a list of at most 20 terms')
                for term in raw_terms:
                    _require_text(term, 'rubric term', MAX_TERM_CHARS,
                                  allow_whitespace=False, required=True)
                    cleaned_term, changed = _redact_counted(term.strip())
                    redactions[0] += int(changed)
                    if not cleaned_term or len(cleaned_term) > MAX_TERM_CHARS:
                        raise b.BridgeError('Invalid rubric term')
                    if cleaned_term not in terms:
                        terms.append(cleaned_term)
            weight = item.get('weight', 1)
            if type(weight) is bool or not isinstance(weight, (int, float)):
                raise b.BridgeError('Rubric weight must be a positive finite number')
            if not math.isfinite(weight) or not 0 < weight <= MAX_WEIGHT:
                raise b.BridgeError('Rubric weight must be a positive number no greater than 100')
        else:
            raise b.BridgeError('Each rubric criterion must be a string or an object')
        if criterion_id in seen_ids:
            raise b.BridgeError('Rubric criterion ids must be unique')
        seen_ids.add(criterion_id)
        criteria.append(dict(
            id=criterion_id,
            description=description,
            required_terms=terms,
            weight=weight,
        ))
    return criteria


def _sanitize_fixture(fixture):
    if not isinstance(fixture, dict):
        raise b.BridgeError('fixture must be an object')
    _scan_tree(fixture, 'Fixture')
    if set(fixture) - FIXTURE_KEYS:
        raise b.BridgeError('Fixture contains unsupported fields')
    fixture_id = fixture.get('fixture_id')
    if (not isinstance(fixture_id, str) or not FIXTURE_ID_RE.fullmatch(fixture_id)
            or not _valid_utf8(fixture_id) or _has_control(fixture_id)):
        raise b.BridgeError('fixture_id is required and must be a safe identifier')
    redactions = [0]
    fixture_id, changed = _redact_counted(fixture_id)
    redactions[0] += int(changed)
    if not FIXTURE_ID_RE.fullmatch(fixture_id):
        raise b.BridgeError('Invalid fixture_id')
    raw_input = fixture.get('input')
    _require_text(raw_input, 'fixture input', MAX_FIXTURE_INPUT, required=True)
    input_text, changed = _redact_counted(raw_input)
    redactions[0] += int(changed)
    if 'description' in fixture:
        raw_description = fixture['description']
        _require_text(raw_description, 'fixture description', MAX_FIXTURE_DESCRIPTION,
                      required=False)
        description, changed = _redact_counted(raw_description)
        redactions[0] += int(changed)
    else:
        description = ''
    rubric = _normalize_rubric(fixture.get('rubric'), redactions)
    sanitized = dict(
        fixture_id=fixture_id,
        input=input_text,
        rubric=rubric,
        description=description,
    )
    digest = _sha256(_canonical(sanitized))
    rubric_digest = _sha256(_canonical(rubric))
    summary = dict(
        fixture_id=fixture_id,
        digest=digest,
        sanitized=True,
        redactions_applied=redactions[0],
        input_chars=len(input_text),
        description=description,
        rubric_count=len(rubric),
    )
    return sanitized, digest, rubric_digest, summary


def _validate_route(bot_name, provider, model, base_url):
    if not isinstance(provider, str) or not isinstance(model, str) or not isinstance(base_url, str):
        raise b.BridgeError('Invalid variant route')
    _require_text(provider, 'route provider', MAX_MODEL_FIELD, allow_whitespace=False,
                  single_line=True, required=True)
    _require_text(model, 'route model', MAX_MODEL_FIELD, allow_whitespace=False,
                  single_line=True, required=True)
    if base_url:
        _require_text(base_url, 'route base_url', MAX_ROUTE_FIELD, allow_whitespace=False,
                      single_line=True, required=False)
        if any(char.isspace() for char in base_url):
            raise b.BridgeError('Invalid route base_url')
        if wave6.safe_url(base_url) != base_url or base_url == '[REDACTED]':
            raise b.BridgeError(
                'base_url must be an HTTP(S) URL without credentials, query, or fragment')
        if any(char in base_url for char in '\\${}'):
            raise b.BridgeError('Invalid route base_url')
        try:
            parsed = urlsplit(base_url)
            hostname = parsed.hostname
            port = parsed.port
        except ValueError:
            raise b.BridgeError('Invalid route base_url') from None
        normalized_host = unicodedata.normalize('NFKC', hostname or '')
        normalized_host = (normalized_host.replace('\u3002', '.')
                           .replace('\uff0e', '.').replace('\uff61', '.'))
        if (not hostname or (port is not None and not 1 <= port <= 65535)
                or mcp_connectors._unsafe_url_host(normalized_host)):
            raise b.BridgeError('base_url host is not allowed')
    w.validate_route(provider, model, base_url)
    if not w.model_allowed(bot_name, provider, model):
        raise b.BridgeError('Policy denies this provider/model')
    return dict(
        provider=_redact(provider),
        model=_redact(model),
        base_url=_redact(base_url) if base_url else '',
    )


def _read_bounded_text(parent, filename, max_chars):
    if parent is None:
        return None
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    try:
        fd = os.open(parent / filename, flags)
    except FileNotFoundError:
        return None
    except OSError:
        raise b.BridgeError('Cannot open trusted file') from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
            raise b.BridgeError('Expected an owned regular file')
        if info.st_size > max_chars * 4:
            raise b.BridgeError('Skill content is too large')
        chunks = []
        total = 0
        while True:
            data = os.read(fd, 65536)
            if not data:
                break
            total += len(data)
            if total > max_chars * 4:
                raise b.BridgeError('Skill content is too large')
            chunks.append(data)
    finally:
        os.close(fd)
    text = b''.join(chunks).decode('utf-8', 'surrogateescape')
    if len(text) > max_chars:
        raise b.BridgeError('Skill content is too large')
    return text


def _prepare_variants(bot_name, home, raw_variants):
    if not isinstance(raw_variants, list) or not 2 <= len(raw_variants) <= MAX_VARIANTS:
        raise b.BridgeError('variants must be a list of 2 to 4 comparable variants')
    parsed = []
    names = set()
    for raw in raw_variants:
        if not isinstance(raw, dict):
            raise b.BridgeError('Each variant must be an object')
        _scan_tree(raw, 'Variant')
        if set(raw) - VARIANT_KEYS:
            raise b.BridgeError('Variant contains unsupported fields')
        name = raw.get('name')
        if (not isinstance(name, str) or not VARIANT_NAME_RE.fullmatch(name)
                or not _valid_utf8(name) or _has_control(name)):
            raise b.BridgeError('Variant name is required and must be a safe identifier')
        name = _redact(name)
        if not VARIANT_NAME_RE.fullmatch(name):
            raise b.BridgeError('Invalid variant name')
        if name in names:
            raise b.BridgeError('Variant names must be unique')
        names.add(name)
        has_prompt = 'prompt' in raw
        has_system = 'system_prompt' in raw
        if has_prompt and has_system:
            raise b.BridgeError('Variant accepts either prompt or system_prompt, not both')
        prompt_field = 'system_prompt' if has_system else 'prompt'
        raw_prompt = raw.get(prompt_field, '')
        _require_text(raw_prompt, 'variant prompt', MAX_VARIANT_PROMPT,
                      required=False)
        prompt = _redact(raw_prompt)
        if len(prompt) > MAX_VARIANT_PROMPT:
            raise b.BridgeError('Variant prompt is too long after sanitization')
        route_given = 'route' in raw
        route = None
        if route_given:
            raw_route = raw['route']
            if not isinstance(raw_route, dict):
                raise b.BridgeError('Variant route must be an object')
            if set(raw_route) - ROUTE_KEYS:
                raise b.BridgeError('Variant route contains unsupported fields')
            provider = raw_route.get('provider')
            model = raw_route.get('model')
            base_url = raw_route.get('base_url', '')
            route = _validate_route(bot_name, provider, model, base_url)
        raw_skills = raw.get('skills', [])
        if not isinstance(raw_skills, list) or len(raw_skills) > MAX_SKILLS:
            raise b.BridgeError('Variant skills must be a list of at most 20 skill paths')
        skills = []
        for skill in raw_skills:
            wave6.skill_parts(skill)
            cleaned = _redact(skill)
            if cleaned != skill:
                wave6.skill_parts(cleaned)
            if cleaned not in skills:
                skills.append(cleaned)
        parsed.append(dict(
            name=name,
            prompt_field=prompt_field,
            prompt=prompt,
            prompt_chars=len(prompt),
            prompt_digest=_sha256(prompt),
            prompt_preview=prompt[:MAX_PROMPT_PREVIEW],
            route_given=route_given,
            route=route,
            skills=skills,
        ))

    default_route = None
    if any(not item['route_given'] for item in parsed):
        try:
            configured = w.route(home)
        except Exception:
            raise b.BridgeError('Invalid bot default route') from None
        if not isinstance(configured, dict):
            raise b.BridgeError('Invalid bot default route')
        default_route = _validate_route(
            bot_name,
            configured.get('provider', ''),
            configured.get('model', ''),
            configured.get('base_url') or '',
        )

    skill_content = {}
    skill_digests = {}
    for item in parsed:
        for skill in item['skills']:
            if skill in skill_content:
                continue
            with wave6.directory(home, *wave6.skill_parts(skill)) as parent:
                content = _read_bounded_text(parent, 'SKILL.md', MAX_SKILL_CONTENT)
            if content is None:
                raise b.BridgeError('Skill not found')
            content = _redact(content)
            if len(content) > MAX_SKILL_CONTENT:
                raise b.BridgeError('Skill content is too large')
            skill_content[skill] = content
            skill_digests[skill] = wave6.skill_revision(content)

    prepared = []
    seen_digests = {}
    for item in parsed:
        route = item['route'] if item['route_given'] else default_route
        route_source = 'variant' if item['route_given'] else 'bot_default'
        digests = {skill: skill_digests[skill] for skill in item['skills']}
        comparable = dict(
            prompt_role='system' if item['prompt_field'] == 'system_prompt' else 'prompt',
            prompt=item['prompt'],
            route=route,
            skills=[[skill, digests[skill]] for skill in sorted(item['skills'])],
        )
        variant_digest = _sha256(_canonical(comparable))
        if variant_digest in seen_digests:
            raise b.BridgeError('Variants must differ')
        seen_digests[variant_digest] = item['name']
        payload = dict(
            name=item['name'],
            route=dict(route),
            route_source=route_source,
            skills=list(item['skills']),
            skill_digests=dict(digests),
            variant_digest=variant_digest,
        )
        payload[item['prompt_field']] = item['prompt']
        prepared.append(dict(
            name=item['name'],
            variant_digest=variant_digest,
            payload=payload,
            route=dict(route),
            route_source=route_source,
            skills=list(item['skills']),
            skill_digests=dict(digests),
            skills_content={skill: skill_content[skill] for skill in item['skills']},
            prompt_chars=item['prompt_chars'],
            prompt_digest=item['prompt_digest'],
            prompt_preview=item['prompt_preview'],
        ))
    return prepared


# --------------------------------------------------------------------------------------
# Isolated sandbox boundary and side-effect denial
# --------------------------------------------------------------------------------------

def _write_private(path, content):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as handle:
        handle.write(content)


def _prepare_sandbox(profile_dir, variant, sanitized_fixture, skills_content):
    """Create a disposable parked profile without credentials, MCP, jobs or plugins."""
    route = variant.get('route') or {}
    config = {
        'model': {
            'provider': route.get('provider', ''),
            'default': route.get('model', ''),
            'base_url': route.get('base_url', ''),
        },
        'mcp_servers': {},
        'toolsets': [],
        'enabled_toolsets': [],
        'platform_toolsets': {},
        'disabled_toolsets': ['all'],
        'agent': {'disabled_toolsets': ['all']},
        'cron': {'enabled': False},
        'plugins': {'enabled': False},
        'gateway': {'parked': True, 'enabled': False},
        'replay': {
            'external_writes_allowed': False,
            'sends_allowed': False,
            'delivery_allowed': False,
        },
    }
    _write_private(profile_dir / 'config.yaml',
                   json.dumps(config, ensure_ascii=True, sort_keys=True) + '\n')
    _write_private(profile_dir / 'profile.yaml',
                   json.dumps({'ui_meta': {'hermes-bots': {'title': 'Replay sandbox ' + variant['name']}}},
                              ensure_ascii=True, sort_keys=True) + '\n')
    _write_private(profile_dir / 'gateway.parked',
                   json.dumps({'parked': True, 'reason': 'isolated replay sandbox'}) + '\n')
    for skill, content in (skills_content or {}).items():
        parts = wave6.skill_parts(skill)
        directory = profile_dir
        for part in parts:
            directory = directory / part
            directory.mkdir(mode=0o700, exist_ok=True)
        _write_private(directory / 'SKILL.md', _redact(content))
    _write_private(
        profile_dir / 'replay_request.json',
        json.dumps({
            'fixture': sanitized_fixture,
            'variant': variant,
        }, ensure_ascii=True, sort_keys=True) + '\n',
    )


def _run_isolated_variant(bot, variant, sanitized_fixture, skills_content, timeout_seconds):
    """Execute one variant in a disposable, side-effect-free sandbox.

    This boundary is intentionally mockable for deterministic tests.  The default
    implementation has no live production runner: it prepares an isolated parked
    profile under a temporary directory with no credentials, no MCP servers, no
    cron jobs, no plugins, and all toolsets disabled, then reports that no local
    isolated Hermes runner is available.  It never calls a live gateway, API,
    delivery surface, or persistent bot profile.
    """
    try:
        with tempfile.TemporaryDirectory(prefix='hermes-replay-') as temp_dir:
            root = Path(temp_dir)
            info = root.lstat()
            if (stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode)
                    or info.st_uid != os.getuid()):
                return {
                    'status': 'error',
                    'code': 'sandbox_unavailable',
                    'error': 'Isolated replay sandbox could not be prepared',
                }
            _prepare_sandbox(root, variant, sanitized_fixture, skills_content)
    except TimeoutError:
        raise
    except Exception:
        return {
            'status': 'error',
            'code': 'sandbox_unavailable',
            'error': 'Isolated replay sandbox could not be prepared',
        }
    return {
        'status': 'error',
        'code': 'isolated_runner_unavailable',
        'error': 'No isolated local Hermes runner is available; production replay is disabled',
    }


def _call_isolated_variant(bot, variant, sanitized_fixture, skills_content, timeout_seconds):
    if not (hasattr(signal, 'SIGALRM') and hasattr(signal, 'setitimer')
            and threading.current_thread() is threading.main_thread()):
        return _run_isolated_variant(bot, variant, sanitized_fixture, skills_content, timeout_seconds)

    def _timeout(signum, frame):
        raise TimeoutError('isolated replay timeout')

    previous = signal.getsignal(signal.SIGALRM)
    previous_timer = signal.getitimer(signal.ITIMER_REAL) if hasattr(signal, 'getitimer') else (0.0, 0.0)
    started = time.monotonic()
    signal.signal(signal.SIGALRM, _timeout)
    try:
        signal.setitimer(signal.ITIMER_REAL, float(timeout_seconds))
        return _run_isolated_variant(bot, variant, sanitized_fixture, skills_content, timeout_seconds)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
        previous_remaining, previous_interval = previous_timer
        if previous_remaining > 0 or previous_interval > 0:
            elapsed = time.monotonic() - started
            remaining = previous_remaining
            if remaining > 0:
                remaining = max(1e-6, remaining - elapsed)
            try:
                signal.setitimer(signal.ITIMER_REAL, remaining, previous_interval)
            except (OSError, ValueError):
                pass


def _action_candidate(value, depth=0):
    if isinstance(value, str):
        return value if value.strip() else None
    if not isinstance(value, dict) or depth > 3 or len(value) > 32:
        return None
    for target in ('action', 'tool', 'name', 'type', 'kind'):
        for key, item in value.items():
            if not isinstance(key, str) or key.strip().casefold() != target:
                continue
            if isinstance(item, str):
                if item.strip():
                    return item
            elif isinstance(item, dict):
                nested = _action_candidate(item, depth + 1)
                if nested is not None:
                    return nested
            break
    return None


def _safe_action(value):
    candidate = _action_candidate(value)
    raw = candidate if candidate is not None else 'unknown'
    text = _clean_text(raw, 1000).strip()
    try:
        text = _clean_text(_redact(text), 1000).strip()
    except (TypeError, ValueError, RecursionError):
        text = 'unknown'
    return (text or 'unknown')[:MAX_ACTION_CHARS]


def deny_side_effect(action):
    """Return a safe denial receipt for any runner-reported external action."""
    action_name = _safe_action(action)
    folded = unicodedata.normalize('NFKC', action_name).casefold()
    normalized = re.sub(r'[^a-z0-9]+', '_', folded)
    if any(marker in normalized for marker in SEND_MARKERS):
        code = 'send_denied'
    else:
        code = 'write_denied'
    return dict(action=action_name, code=code, reason=SIDE_EFFECT_REASON)


def _denied_actions(raw_result):
    denied = []
    if not isinstance(raw_result, dict):
        return denied
    for field in ('attempted_actions', 'side_effects', 'actions'):
        if field not in raw_result:
            continue
        value = raw_result.get(field)
        if value is None:
            continue
        if isinstance(value, (list, tuple)):
            items = value[:MAX_ACTIONS]
        else:
            items = [value]
        for item in items:
            if len(denied) >= MAX_ACTIONS:
                break
            denied.append(deny_side_effect(item))
        if len(denied) >= MAX_ACTIONS:
            break
    return denied


# --------------------------------------------------------------------------------------
# Result normalization, quality rubric and comparison
# --------------------------------------------------------------------------------------

def _metric_unavailable(source, reason):
    return dict(value=None, status='unavailable', source=source,
                reason=_safe_error(reason, 'Metric is unavailable'))


def _int_metric(value, present, field):
    if not present:
        return _metric_unavailable(RUNNER_SOURCE, f'{field} is unavailable')
    if type(value) is int and 0 <= value <= MAX_COUNTER:
        return dict(value=value, status='measured', source=RUNNER_SOURCE)
    return _metric_unavailable(
        RUNNER_SOURCE, f'{field} is not a measured non-negative integer')


def _usage_metrics(raw_result):
    nested = raw_result.get('usage') if isinstance(raw_result, dict) else None
    if not isinstance(nested, dict):
        nested = {}
    cache = raw_result.get('cache') if isinstance(raw_result, dict) else None
    if not isinstance(cache, dict):
        cache = {}

    def pick(field):
        if field in nested:
            return True, nested[field]
        if isinstance(raw_result, dict) and field in raw_result:
            return True, raw_result[field]
        if field in cache:
            return True, cache[field]
        return False, None

    present, value = pick('input_tokens')
    input_metric = _int_metric(value, present, 'input_tokens')
    present, value = pick('output_tokens')
    output_metric = _int_metric(value, present, 'output_tokens')
    present, value = pick('total_tokens')
    if type(value) is int and 0 <= value <= MAX_COUNTER:
        total_metric = dict(value=value, status='measured', source=RUNNER_SOURCE)
    elif (input_metric['status'] == 'measured'
          and output_metric['status'] == 'measured'):
        combined = input_metric['value'] + output_metric['value']
        if combined <= MAX_COUNTER:
            total_metric = dict(value=combined, status='measured',
                                source=RUNNER_SOURCE)
        else:
            total_metric = _metric_unavailable(
                RUNNER_SOURCE, 'total_tokens exceeds the supported bound')
    elif present:
        total_metric = _metric_unavailable(
            RUNNER_SOURCE, 'total_tokens is not a measured non-negative integer')
    else:
        total_metric = _metric_unavailable(
            RUNNER_SOURCE,
            'total_tokens is unavailable because input_tokens and output_tokens were not both measured')
    present, value = pick('cache_read_tokens')
    cache_read = _int_metric(value, present, 'cache_read_tokens')
    present, value = pick('cache_write_tokens')
    cache_write = _int_metric(value, present, 'cache_write_tokens')
    billed = _metric_unavailable(RUNNER_SOURCE, BILLED_REASON)
    return dict(
        input_tokens=input_metric,
        output_tokens=output_metric,
        total_tokens=total_metric,
        cache_read_tokens=cache_read,
        cache_write_tokens=cache_write,
        billed_cost_usd=billed,
    )


def _latency_metric(value):
    if type(value) is bool or not isinstance(value, (int, float)):
        return _metric_unavailable(RUNNER_SOURCE, 'latency_ms was not measured')
    if isinstance(value, int):
        if value < 0 or value > MAX_LATENCY_MS:
            return _metric_unavailable(RUNNER_SOURCE, 'latency_ms is invalid or out of range')
        return dict(value=value, status='measured', source=RUNNER_SOURCE)
    number = float(value)
    if not math.isfinite(number) or number < 0 or number > MAX_LATENCY_MS:
        return _metric_unavailable(RUNNER_SOURCE, 'latency_ms is invalid or out of range')
    return dict(value=value, status='measured', source=RUNNER_SOURCE)


def _safe_error(value, fallback):
    text = _clean_text(value, 10000).strip()
    if not text:
        return fallback[:MAX_ERROR_CHARS]
    try:
        text = _redact(text).strip()
    except (TypeError, ValueError, RecursionError):
        return fallback[:MAX_ERROR_CHARS]
    text = _clean_text(text, 10000).strip()
    return (text or fallback)[:MAX_ERROR_CHARS]


def _safe_code(value, fallback):
    if not isinstance(value, str):
        return fallback
    text = _clean_text(value, 1024).strip()
    try:
        text = _redact(text)[:64]
    except (TypeError, ValueError, RecursionError):
        return fallback
    if not text or not SAFE_CODE_RE.fullmatch(text):
        return fallback
    return text


def _normalize_result(prepared, raw_result, timeout_seconds):
    denied = _denied_actions(raw_result)
    if not isinstance(raw_result, dict):
        raw_result = {
            'status': 'error',
            'code': 'invalid_runner_result',
            'error': 'Isolated runner returned an invalid result',
        }
    raw_output = raw_result.get('output')
    output_text = raw_output if isinstance(raw_output, str) else ''
    output_present = isinstance(raw_output, str) and raw_output != ''
    raw_status = raw_result.get('status')
    status = ''
    code = None
    error_text = ''
    if raw_result.get('timed_out') is True:
        status = 'error'
        code = 'timeout'
        error_text = f'Replay variant timed out after {timeout_seconds} seconds'
    elif isinstance(raw_status, str):
        if len(raw_status) > 32:
            status = 'error'
            code = 'invalid_status'
            error_text = 'Isolated runner returned an unsupported status'
        else:
            normalized_status = raw_status.strip().lower()
            if normalized_status in ('completed', 'failed', 'error'):
                status = normalized_status
            elif normalized_status in ('timeout', 'timed_out', 'timedout'):
                status = 'error'
                code = 'timeout'
                error_text = f'Replay variant timed out after {timeout_seconds} seconds'
            elif normalized_status:
                status = 'error'
                code = 'invalid_status'
                error_text = 'Isolated runner returned an unsupported status'
            else:
                status = ''
    elif raw_status is not None:
        status = 'error'
        code = 'invalid_status'
        error_text = 'Isolated runner returned an unsupported status'
    if not status:
        if output_present:
            status = 'completed'
        else:
            status = 'error'
            code = _safe_code(raw_result.get('code'), 'missing_output')
            error_text = _safe_error(
                raw_result.get('error'), 'Replay variant produced no output')
    if status in ('failed', 'error'):
        if code != 'timeout':
            error_text = _safe_error(
                raw_result.get('error'),
                error_text or ('Replay variant failed' if status == 'failed' else 'Replay variant errored'))
        if code is None:
            code = _safe_code(raw_result.get('code'), 'runner_failed' if status == 'failed' else 'runner_error')
    if status == 'completed':
        code = None
        error_text = ''

    if output_present:
        output_digest = _sha256(output_text)
        try:
            output_preview = _clean_text(
                _redact(output_text[:MAX_OUTPUT_SEARCH]), MAX_OUTPUT_SEARCH
            )[:MAX_OUTPUT_PREVIEW]
        except (TypeError, ValueError, RecursionError):
            output_preview = '[REDACTED]'
    else:
        output_digest = None
        output_preview = ''

    usable_output = output_present and status == 'completed'
    quality = _apply_rubric(prepared['rubric'], prepared['rubric_digest'],
                            prepared['fixture_id'], output_text if usable_output else '')
    result = dict(
        name=prepared['name'],
        variant_digest=prepared['variant_digest'],
        route=dict(prepared['route']),
        route_source=prepared['route_source'],
        skills=list(prepared['skills']),
        skill_digests=dict(prepared['skill_digests']),
        prompt_chars=prepared['prompt_chars'],
        prompt_digest=prepared['prompt_digest'],
        prompt_preview=prepared['prompt_preview'],
        status=status,
        output_preview=output_preview,
        output_digest=output_digest,
        latency_ms=_latency_metric(raw_result.get('latency_ms')),
        usage=_usage_metrics(raw_result),
        quality=quality,
        side_effects_denied=denied,
    )
    if code is not None or error_text:
        if code is not None:
            result['code'] = code
        if error_text:
            result['error'] = error_text
    return result


def _apply_rubric(rubric, rubric_digest, fixture_id, output_text):
    searchable = output_text[:MAX_OUTPUT_SEARCH].casefold() if output_text else ''
    criteria = []
    measured_weight = 0.0
    passed_weight = 0.0
    for criterion in rubric:
        terms = criterion['required_terms']
        entry = dict(
            id=criterion['id'],
            description=criterion['description'],
        )
        if not terms:
            entry.update(passed=None, status='unverified')
        elif not searchable:
            entry.update(passed=None, status='unverified', matched_terms=[])
        else:
            matched = [term for term in terms if term.casefold() in searchable]
            passed = len(matched) == len(terms)
            entry.update(passed=passed, status='measured', matched_terms=matched)
            weight = float(criterion['weight'])
            measured_weight += weight
            if passed:
                passed_weight += weight
        criteria.append(entry)
    if measured_weight > 0:
        score = passed_weight / measured_weight
        score_status = 'measured'
    else:
        score = None
        score_status = 'unavailable'
    return dict(
        rubric_digest=rubric_digest,
        criteria=criteria,
        score=score,
        score_status=score_status,
        rubric_provenance=dict(
            source='fixture',
            fixture_id=fixture_id,
            rubric_digest=rubric_digest,
        ),
    )


def _quality_metric(quality):
    if quality['score_status'] == 'measured' and isinstance(quality['score'], (int, float)):
        return dict(value=quality['score'], status='measured', source='fixture_rubric')
    return _metric_unavailable(
        'fixture_rubric',
        'Quality score is unavailable because there are no measured criteria or no completed output',
    )


def _delta_metric(baseline, current):
    if (baseline.get('status') == 'measured' and current.get('status') == 'measured'
            and isinstance(baseline.get('value'), (int, float))
            and isinstance(current.get('value'), (int, float))
            and not isinstance(baseline.get('value'), bool)
            and not isinstance(current.get('value'), bool)):
        delta = current['value'] - baseline['value']
        if math.isfinite(delta):
            return dict(value=delta, status='measured', source='derived')
    return _metric_unavailable(
        'derived', 'Both baseline and variant metrics must be measured')


def _comparison(variants, fixture_id, fixture_digest, rubric_digest,
                denied_total):
    first_name = variants[0]['name']
    latency = {item['name']: item['latency_ms'] for item in variants}
    total_tokens = {item['name']: item['usage']['total_tokens'] for item in variants}
    quality_score = {item['name']: _quality_metric(item['quality']) for item in variants}
    metrics = {
        'latency_ms': latency,
        'total_tokens': total_tokens,
        'quality_score': quality_score,
    }
    deltas = {}
    for name, table in metrics.items():
        baseline = table[first_name]
        deltas[name] = {
            variant_name: _delta_metric(baseline, metric)
            for variant_name, metric in table.items()
        }
    return dict(
        same_fixture=True,
        fixture_id=fixture_id,
        fixture_digest=fixture_digest,
        rubric_digest=rubric_digest,
        comparable_fields=[
            'fixture_id', 'fixture_digest', 'rubric_digest', 'route', 'skills',
            'quality', 'quality_score', 'latency_ms', 'usage', 'total_tokens',
        ],
        metrics=metrics,
        latency_ms=latency,
        total_tokens=total_tokens,
        quality_score=quality_score,
        deltas=deltas,
        deltas_vs_first=deltas,
        side_effects_denied_total=denied_total,
    )


# --------------------------------------------------------------------------------------
# MCP tool
# --------------------------------------------------------------------------------------

def run_replay_experiment(
    bot: str,
    fixture: dict,
    variants: list[dict],
    timeout_seconds: int = 30,
) -> dict:
    """Compare 2-4 prompt/route/skill variants on one sanitized fixture in isolation.

    External writes and sends are denied, no production replay occurs, and no
    persistent profile or gateway state is changed.  Returned results include
    only sanitized previews, digests, comparable metrics, and redacted errors.
    """
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 120:
        raise b.BridgeError('timeout_seconds must be an integer between 1 and 120')
    sanitized_fixture, fixture_digest, rubric_digest, fixture_summary = _sanitize_fixture(fixture)
    name, home = b._profile_home(bot)
    prepared = _prepare_variants(name, home, variants)
    observed_at = w.now()
    variant_results = []
    all_denied = []
    for item in prepared:
        prepared_run = dict(item)
        prepared_run['rubric'] = sanitized_fixture['rubric']
        prepared_run['rubric_digest'] = rubric_digest
        prepared_run['fixture_id'] = sanitized_fixture['fixture_id']
        try:
            raw_result = _call_isolated_variant(
                name,
                item['payload'],
                sanitized_fixture,
                item['skills_content'],
                timeout_seconds,
            )
        except TimeoutError:
            raw_result = {
                'status': 'error',
                'code': 'timeout',
                'error': f'Replay variant timed out after {timeout_seconds} seconds',
            }
        except Exception as exc:
            raw_result = {
                'status': 'error',
                'code': 'runner_error',
                'error': _safe_error(str(exc), 'Isolated runner failed'),
            }
        normalized = _normalize_result(prepared_run, raw_result, timeout_seconds)
        denied = normalized['side_effects_denied']
        all_denied.extend(denied)
        normalized['receipt'] = dict(
            action='run_replay_experiment',
            bot=name,
            fixture_id=sanitized_fixture['fixture_id'],
            fixture_digest=fixture_digest,
            variant=item['name'],
            variant_digest=item['variant_digest'],
            runner='isolated_runner',
            sandbox='disposable_tempdir',
            runner_calls=1,
            side_effects_denied_count=len(denied),
            status=normalized['status'],
            recorded_at=observed_at,
        )
        normalized['provenance'] = [
            dict(name='fixture', digest=fixture_digest),
            dict(name='isolated_runner', source='isolated_runner'),
            dict(name='sandbox', kind='disposable_tempdir',
                 persistent_profile_changes=False),
        ]
        variant_results.append(normalized)

    denied_total = len(all_denied)
    comparison = _comparison(
        variant_results,
        sanitized_fixture['fixture_id'],
        fixture_digest,
        rubric_digest,
        denied_total,
    )
    result = dict(
        bot=name,
        fixture=fixture_summary,
        variants=variant_results,
        comparison=comparison,
        isolation=dict(ISOLATION_FLAGS),
        side_effects_denied=all_denied,
        side_effects_denied_total=denied_total,
        provenance=[
            dict(name='fixture', kind='sanitized_fixture',
                 fixture_id=sanitized_fixture['fixture_id'],
                 digest=fixture_digest),
            dict(name='isolated_runner', kind='module_boundary',
                 source='isolated_runner'),
            dict(name='sandbox', kind='disposable_tempdir',
                 persistent_profile_changes=False),
        ],
        observed_at=observed_at,
    )
    audit_outcome = 'completed' if all(
        item['status'] == 'completed' for item in variant_results) else 'error'
    w.record_audit(
        name,
        'run_replay_experiment',
        'operate',
        revision=fixture_digest,
        outcome=audit_outcome,
        error='' if audit_outcome == 'completed' else 'One or more replay variants did not complete',
    )
    return result
