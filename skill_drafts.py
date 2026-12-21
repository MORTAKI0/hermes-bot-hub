"""Reviewable skill draft extraction from explicitly selected sanitized runs.

This module turns one caller-supplied, sanitized run receipt into a reviewable
SKILL.md draft stored in a private Hub draft directory. It never reads
transcripts, conversation databases, credentials, or profile files beyond the
target profile identity check, and it never installs, activates, or schedules a
skill or routine.

Preview is the default and performs no writes, locks, or audit logging. Explicit
apply writes one 0600 draft record under BASE/skill_drafts/<bot>/ and records a
redacted audit receipt. Existing Hub policy tiers and optional skill-draft source
scope are enforced before receipt data is parsed. Returned content, errors, and
audit fields are bounded and redacted.
"""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
import hashlib
import json
import math
import os
import re
import stat
import unicodedata
from pathlib import Path

import wave1 as w

b = None

SCHEMA_VERSION = 1
STORE_GROUP = 'skill_drafts'
LOCK_NAME = '.skill_drafts.lock'
DRAFT_STATUS = 'draft'
DRAFT_FILE_SUFFIX = '.json'

SOURCE_RE = re.compile(r'[a-z0-9][a-z0-9._-]{0,31}\Z')
RECEIPT_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z')
SKILL_NAME_RE = re.compile(r'[a-z0-9][a-z0-9_-]{0,63}\Z')
HEX64_RE = re.compile(r'[a-f0-9]{64}\Z')

SOURCE_POLICY_KEYS = (
    'allowed_skill_draft_sources', 'skill_draft_sources', 'allowed_skill_sources',
)

RECEIPT_KEYS = frozenset({
    'receipt_id', 'source', 'source_bot', 'status', 'inputs', 'output',
    'steps', 'approval_points',
})

MAX_RECEIPT_NODES = 2000
MAX_RECEIPT_DEPTH = 8
MAX_RECEIPT_CONTAINER = 200
MAX_RECEIPT_TEXT = 8000
MAX_STEPS = 20
MAX_STEP_CHARS = 500
MAX_APPROVAL_POINTS = 20
MAX_APPROVAL_CHARS = 300
MAX_RECEIPT_ID_CHARS = 128
MAX_SOURCE_CHARS = 32
MAX_SKILL_NAME_CHARS = 64
MAX_DRAFT_BYTES = 256 * 1024
MAX_DRAFT_ENTRIES = 200
MAX_STORED_TEXT = 60000
MAX_MARKDOWN_CHARS = 60000
MAX_AUDIT_TEXT = 300

DEFAULT_STEPS = (
    'Review the sanitized inputs and confirm they are sufficient for the task.',
    'Execute the workflow using only approved tools, policy-scoped bots and sources, '
    'and the expected output below.',
    'Validate the result against the expected output and record any deviations for review.',
    'Stop and request explicit human approval at each approval boundary before any '
    'side-effecting action.',
)

BASE_APPROVAL_BOUNDARIES = (
    'Human review and explicit approval are required before installing or activating '
    'this skill in any profile.',
    'Human review and explicit approval are required before creating, enabling, or '
    'scheduling any routine, job, or trigger from this draft.',
    'Explicit approval is required before any external send, write, deletion, '
    'credential use, network call, or policy change.',
)

FORBIDDEN_EXACT = frozenset({
    'credential', 'credentials', 'secret', 'secrets', 'password', 'passwd',
    'token', 'tokens', 'api_key', 'apikey', 'api-key', 'auth', 'authorization',
    'env', '.env', 'dotenv', 'environment', 'memory', 'memories', 'history',
    'conversation', 'conversations', 'message', 'messages', 'transcript',
    'transcripts', 'tool_args', 'toolargs', 'result', 'results', 'key', 'keys',
    'private_key', 'access_key', 'bearer', 'session', 'sessions', 'state',
    'cookie', 'cookies', 'prompt', 'prompts', 'chat', 'chats', 'chat_history',
})
FORBIDDEN_PARTS = (
    'secret', 'password', 'passwd', 'credential', 'token', 'apikey', 'api_key',
    'api-key', 'authorization', 'private_key', 'access_key', 'bearer', 'memory',
    'history', 'conversation', 'message', 'transcript', 'tool_args', 'prompt',
)
_FORBIDDEN_PACKED_EXACT = frozenset(
    re.sub(r'[^a-z0-9]+', '', item.casefold()) for item in FORBIDDEN_EXACT
)
_FORBIDDEN_PACKED_PARTS = tuple(
    re.sub(r'[^a-z0-9]+', '', item.casefold()) for item in FORBIDDEN_PARTS
)

_PRIVATE_KEY_RE = re.compile(
    r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?'
    r'(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)', re.S | re.I)
_JWT_RE = re.compile(
    r'eyJ[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*')
_AWS_ACCESS_KEY_RE = re.compile(
    r'(?<![A-Za-z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASCA)'
    r'[A-Z0-9]{16}(?![A-Za-z0-9])')
_GITHUB_TOKEN_RE = re.compile(r'\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b')
_SLACK_TOKEN_RE = re.compile(r'\b(?:xox[baprs]|xapp)-[A-Za-z0-9-]+\b')
_DISCORD_WEBHOOK_RE = re.compile(
    r'(?i)(https?://(?:[a-z0-9-]+\.)?discord(?:app)?\.com/api/webhooks/\d+/)[^\s]+')
_SLACK_WEBHOOK_RE = re.compile(
    r'(?i)(https?://hooks\.slack\.com/services/)[^\s]+')
_TELEGRAM_BOT_RE = re.compile(
    r'(?i)(https?://api\.telegram\.org/bot)[A-Za-z0-9:_-]+')
_WEBHOOK_PATH_RE = re.compile(
    r'(?i)(https?://[^\s?/#@]+/(?:[^\s?#]*/)?webhooks?/)[^\s?#]+')

SECURITY_PATTERNS = (
    (_PRIVATE_KEY_RE, '[REDACTED]'),
    (_JWT_RE, '[REDACTED]'),
    (_AWS_ACCESS_KEY_RE, '[REDACTED]'),
    (_GITHUB_TOKEN_RE, '[REDACTED]'),
    (_SLACK_TOKEN_RE, '[REDACTED]'),
    (_DISCORD_WEBHOOK_RE, r'\1[REDACTED]'),
    (_SLACK_WEBHOOK_RE, r'\1[REDACTED]'),
    (_TELEGRAM_BOT_RE, r'\1[REDACTED]'),
    (_WEBHOOK_PATH_RE, r'\1[REDACTED]'),
)


# --------------------------------------------------------------------------------------
# Validation, redaction and sanitization
# --------------------------------------------------------------------------------------

def _canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(',', ':'))


def _sha256(value):
    if isinstance(value, str):
        value = value.encode('utf-8', 'surrogateescape')
    return hashlib.sha256(value).hexdigest()


def _valid_utf8(value):
    try:
        value.encode('utf-8')
    except UnicodeEncodeError:
        return False
    return True


def _has_bad_chars(value, *, allow_whitespace=False):
    for char in value:
        code = ord(char)
        if char in ('\u2028', '\u2029'):
            return True
        if code < 32:
            if allow_whitespace and char in '\n\r\t':
                continue
            return True
        if 0x7f <= code <= 0x9f:
            return True
        if unicodedata.category(char) in ('Cs', 'Cf'):
            return True
    return False


def _redact_text(value):
    if not isinstance(value, str):
        return ''
    try:
        value = value[:MAX_DRAFT_BYTES]
        text = w.redact(value)
    except Exception:
        return ''
    if not isinstance(text, str):
        return ''
    for pattern, replacement in SECURITY_PATTERNS:
        try:
            text = pattern.sub(replacement, text)
        except (TypeError, ValueError, RecursionError):
            return ''
    return text


def _redact_counted(value):
    cleaned = _redact_text(value)
    return cleaned, cleaned != value


def _clean_public_text(value, limit=MAX_AUDIT_TEXT):
    if not isinstance(value, str):
        return ''
    if len(value) > max(limit * 8, 4096):
        value = value[:max(limit * 8, 4096)]
    cleaned = _redact_text(value)
    out = []
    for char in cleaned:
        code = ord(char)
        if char in '\n\r\t':
            out.append(' ')
        elif code < 32 or 0x7f <= code <= 0x9f:
            continue
        elif unicodedata.category(char) in ('Cs', 'Cf', 'Zl', 'Zp'):
            continue
        else:
            out.append(char)
    return ' '.join(''.join(out).split())[:limit]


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
    if counter[0] > MAX_RECEIPT_NODES:
        raise b.BridgeError(f'{label} is too large')
    if depth > MAX_RECEIPT_DEPTH:
        raise b.BridgeError(f'{label} nesting is too deep')
    if isinstance(value, dict):
        if len(value) > MAX_RECEIPT_CONTAINER:
            raise b.BridgeError(f'{label} mapping is too large')
        for key, item in value.items():
            if (not isinstance(key, str) or not key or len(key) > 128
                    or not _valid_utf8(key) or _has_bad_chars(key)):
                raise b.BridgeError(f'{label} contains an invalid field name')
            if _forbidden_key(key):
                raise b.BridgeError(
                    f'{label} contains forbidden credential, secret, transcript, '
                    'or private fields')
            _scan_tree(item, label, depth + 1, counter)
    elif isinstance(value, list):
        if len(value) > MAX_RECEIPT_CONTAINER:
            raise b.BridgeError(f'{label} list is too large')
        for item in value:
            _scan_tree(item, label, depth + 1, counter)
    elif isinstance(value, str):
        if len(value) > MAX_RECEIPT_TEXT:
            raise b.BridgeError(f'{label} string is too large')
        if not _valid_utf8(value):
            raise b.BridgeError(f'{label} strings must be valid UTF-8')
        if _has_bad_chars(value, allow_whitespace=True):
            raise b.BridgeError(f'{label} strings cannot contain control characters')
    elif isinstance(value, bool) or isinstance(value, int) or value is None:
        return
    elif isinstance(value, float):
        if not math.isfinite(value):
            raise b.BridgeError(f'{label} numbers must be finite')
    else:
        raise b.BridgeError(f'{label} must contain only JSON values')


def _normalize_value(value, label):
    if isinstance(value, str):
        if len(value) > MAX_RECEIPT_TEXT:
            raise b.BridgeError(f'Invalid receipt {label}: too long')
        if not _valid_utf8(value):
            raise b.BridgeError(f'Invalid receipt {label}: must be valid UTF-8')
        if _has_bad_chars(value, allow_whitespace=True):
            raise b.BridgeError(f'Invalid receipt {label}: control characters are not allowed')
        cleaned, changed = _redact_counted(value)
        cleaned = cleaned.replace('\r\n', '\n').replace('\r', '\n').strip()
        if not cleaned:
            raise b.BridgeError(f'Invalid receipt {label}: must be nonempty')
        if len(cleaned) > MAX_RECEIPT_TEXT:
            raise b.BridgeError(f'Invalid receipt {label}: too long')
        return cleaned, int(changed)
    if not isinstance(value, (dict, list, int, float, bool)):
        raise b.BridgeError(f'Invalid receipt {label}')
    _scan_tree(value, f'Receipt {label}')
    try:
        rendered = json.dumps(value, ensure_ascii=True, sort_keys=True, indent=2)
    except (TypeError, ValueError, RecursionError):
        raise b.BridgeError(f'Invalid receipt {label}') from None
    if len(rendered) > MAX_RECEIPT_TEXT:
        raise b.BridgeError(f'Invalid receipt {label}: too large')
    cleaned, changed = _redact_counted(rendered)
    if not cleaned.strip():
        raise b.BridgeError(f'Invalid receipt {label}: must be nonempty')
    return cleaned, int(changed)


def _normalize_steps(raw):
    if raw is None:
        return list(DEFAULT_STEPS), 0
    if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_STEPS:
        raise b.BridgeError('Receipt steps must contain 1-20 entries')
    steps = []
    redactions = 0
    for item in raw:
        if not isinstance(item, str):
            raise b.BridgeError('Invalid receipt step')
        if len(item) > MAX_STEP_CHARS:
            raise b.BridgeError('Invalid receipt step: too long')
        if not _valid_utf8(item) or _has_bad_chars(item, allow_whitespace=True):
            raise b.BridgeError('Invalid receipt step')
        cleaned, changed = _redact_counted(item)
        redactions += int(changed)
        cleaned = ' '.join(cleaned.split())
        if not cleaned:
            raise b.BridgeError('Invalid receipt step: must be nonempty')
        if len(cleaned) > MAX_STEP_CHARS:
            raise b.BridgeError('Invalid receipt step: too long')
        steps.append(cleaned)
    return steps, redactions


def _normalize_approval_points(raw):
    if raw is None:
        return [], 0
    if not isinstance(raw, list) or len(raw) > MAX_APPROVAL_POINTS:
        raise b.BridgeError('Receipt approval_points must contain at most 20 entries')
    points = []
    redactions = 0
    for item in raw:
        if not isinstance(item, str):
            raise b.BridgeError('Invalid receipt approval point')
        if len(item) > MAX_APPROVAL_CHARS:
            raise b.BridgeError('Invalid receipt approval point: too long')
        if not _valid_utf8(item) or _has_bad_chars(item, allow_whitespace=True):
            raise b.BridgeError('Invalid receipt approval point')
        cleaned, changed = _redact_counted(item)
        redactions += int(changed)
        cleaned = ' '.join(cleaned.split())
        if not cleaned:
            raise b.BridgeError('Invalid receipt approval point: must be nonempty')
        if len(cleaned) > MAX_APPROVAL_CHARS:
            raise b.BridgeError('Invalid receipt approval point: too long')
        if cleaned not in points:
            points.append(cleaned)
    return points, redactions


def _validate_source(value):
    if not isinstance(value, str):
        raise b.BridgeError('Invalid receipt source')
    source = value.strip().lower()
    if (not source or len(source) > MAX_SOURCE_CHARS
            or not SOURCE_RE.fullmatch(source) or w.redact(source) != source):
        raise b.BridgeError('Invalid receipt source')
    return source


def _validate_draft_name(name, receipt_id):
    if name in (None, ''):
        derived = re.sub(r'[^a-z0-9]+', '-', receipt_id.lower()).strip('-')
        derived = derived[:MAX_SKILL_NAME_CHARS].strip('-')
        return derived if SKILL_NAME_RE.fullmatch(derived) else 'run-skill-draft'
    if not isinstance(name, str):
        raise b.BridgeError('Invalid skill name')
    candidate = name.strip()
    if (not candidate or len(candidate) > MAX_SKILL_NAME_CHARS
            or not SKILL_NAME_RE.fullmatch(candidate)
            or w.redact(candidate) != candidate):
        raise b.BridgeError(
            'Invalid skill name: use lowercase letters, digits, "-" or "_" (1-64 characters)')
    return candidate


def _sanitize_receipt(bot, receipt, *, source, source_bot, draft_name):
    if not isinstance(receipt, dict):
        raise b.BridgeError('Receipt must be an object')
    if set(receipt) - RECEIPT_KEYS:
        raise b.BridgeError('Receipt contains unsupported fields')
    raw_id = receipt.get('receipt_id')
    if (not isinstance(raw_id, str) or not raw_id or len(raw_id) > MAX_RECEIPT_ID_CHARS
            or not RECEIPT_ID_RE.fullmatch(raw_id) or not _valid_utf8(raw_id)
            or _has_bad_chars(raw_id)):
        raise b.BridgeError('Invalid receipt_id')
    receipt_id, id_redacted = _redact_counted(raw_id)
    if id_redacted or not RECEIPT_ID_RE.fullmatch(receipt_id):
        raise b.BridgeError('Invalid receipt_id')
    status = receipt.get('status')
    if status != 'success':
        raise b.BridgeError('Only successful sanitized receipts can be drafted into a skill')

    redactions = int(id_redacted)
    raw_inputs = receipt.get('inputs')
    if raw_inputs is None:
        raise b.BridgeError('Receipt inputs are required')
    if not isinstance(raw_inputs, str):
        _scan_tree(raw_inputs, 'Receipt inputs')
    inputs, changed = _normalize_value(raw_inputs, 'inputs')
    redactions += changed

    raw_output = receipt.get('output')
    if raw_output is None:
        raise b.BridgeError('Receipt output is required')
    if not isinstance(raw_output, str):
        _scan_tree(raw_output, 'Receipt output')
    output, changed = _normalize_value(raw_output, 'output')
    redactions += changed

    steps_supplied = 'steps' in receipt and receipt.get('steps') is not None
    steps, changed = _normalize_steps(receipt.get('steps'))
    redactions += changed
    approval_points, changed = _normalize_approval_points(receipt.get('approval_points'))
    redactions += changed

    skill_name = _validate_draft_name(draft_name, receipt_id)

    boundaries = list(BASE_APPROVAL_BOUNDARIES)
    for point in approval_points:
        if point not in boundaries:
            boundaries.append(point)
    max_boundaries = MAX_APPROVAL_POINTS + len(BASE_APPROVAL_BOUNDARIES)
    boundaries = boundaries[:max_boundaries]

    receipt_digest = _sha256(_canonical({
        'receipt_id': receipt_id,
        'source': source,
        'source_bot': source_bot,
        'status': 'success',
        'inputs': inputs,
        'output': output,
        'steps': steps,
        'steps_supplied': steps_supplied,
        'approval_points': boundaries,
    }))

    markdown = _build_skill_markdown(
        skill_name=skill_name,
        receipt_id=receipt_id,
        source=source,
        inputs=inputs,
        output=output,
        steps=steps,
        approval_points=boundaries,
        receipt_digest=receipt_digest,
    )
    if len(markdown) > MAX_MARKDOWN_CHARS:
        raise b.BridgeError('Generated skill draft is too large')

    draft_id = _sha256(_canonical({
        'bot': bot,
        'receipt_id': receipt_id,
        'source': source,
        'skill_name': skill_name,
        'receipt_digest': receipt_digest,
        'skill_markdown_digest': _sha256(markdown),
    }))
    return {
        'schema_version': SCHEMA_VERSION,
        'draft_id': draft_id,
        'bot': bot,
        'name': skill_name,
        'title': skill_name,
        'status': DRAFT_STATUS,
        'draft': True,
        'active': False,
        'activated': False,
        'auto_activated': False,
        'requires_approval': True,
        'approval_required': True,
        'skill_installed': False,
        'routine_created': False,
        'profile_written': False,
        'steps_supplied': steps_supplied,
        'inputs': inputs,
        'output': output,
        'expected_output': output,
        'steps': steps,
        'workflow_instructions': steps,
        'approval_points': boundaries,
        'approval_boundaries': boundaries,
        'skill_markdown': markdown,
        'skill': {
            'name': skill_name,
            'content': markdown,
            'status': DRAFT_STATUS,
            'draft': True,
            'active': False,
            'activated': False,
            'requires_approval': True,
        },
        'receipt': {
            'receipt_id': receipt_id,
            'source': source,
            'source_bot': source_bot,
            'status': 'success',
            'digest': receipt_digest,
            'sanitized': True,
            'redactions_applied': redactions,
        },
        'provenance': [
            {
                'name': 'sanitized_receipt',
                'kind': 'explicit_receipt',
                'receipt_id': receipt_id,
                'source': source,
                'digest': receipt_digest,
            },
            {
                'name': 'skill_draft',
                'kind': 'private_draft_store',
                'group': STORE_GROUP,
                'active': False,
            },
        ],
        'created_at': w.now(),
    }


def _build_skill_markdown(*, skill_name, receipt_id, source, inputs, output, steps,
                          approval_points, receipt_digest):
    lines = [
        '---',
        f'name: {skill_name}',
        f'description: {json.dumps("Draft workflow skill from sanitized receipt " + receipt_id + "; not active.")}',
        'status: draft',
        'draft: true',
        '---',
        '',
        f'# {skill_name}',
        '',
        f'> Draft only. Extracted from explicitly selected sanitized receipt `{receipt_id}` '
        f'(source: `{source}`).',
        '> This draft is not installed, enabled, activated, or scheduled. Human review and '
        'explicit approval are required before any use.',
        '',
        '## Inputs',
        '',
        _quote_block(inputs),
        '',
        '## Expected output',
        '',
        _quote_block(output),
        '',
        '## Workflow instructions',
        '',
    ]
    for index, step in enumerate(steps, 1):
        lines.append(f'{index}. {step}')
    lines.extend([
        '',
        '## Approval boundaries',
        '',
    ])
    for point in approval_points:
        lines.append(f'- {point}')
    lines.extend([
        '',
        '## Draft metadata',
        '',
        '- Status: draft',
        '- Activated: false',
        '- Skill installed: false',
        '- Routine created: false',
        f'- Source: {source}',
        f'- Receipt digest: {receipt_digest}',
        '- Receipt content is sanitized evidence and must be reviewed before use.',
        '',
    ])
    return '\n'.join(lines)


def _quote_block(text):
    lines = text.splitlines() or ['']
    return '\n'.join(('> ' + line) if line else '>' for line in lines)


# --------------------------------------------------------------------------------------
# Policy tier and source scope
# --------------------------------------------------------------------------------------

def _validate_source_list(values):
    if (not isinstance(values, list) or len(values) > 64
            or not all(isinstance(item, str) and SOURCE_RE.fullmatch(item)
                       for item in values)):
        raise b.BridgeError('Invalid policy file; access denied')
    return set(values)


def _resolve_source_policy_value(bot, value):
    if isinstance(value, dict):
        for map_bot, mapped in value.items():
            if (not isinstance(map_bot, str)
                    or (map_bot != '*' and not b.PROFILE_ID.fullmatch(map_bot))):
                raise b.BridgeError('Invalid policy file; access denied')
            _validate_source_list(mapped)
        if bot in value:
            value = value[bot]
        elif '*' in value:
            value = value['*']
        else:
            return set()
    return _validate_source_list(value)


def _allowed_draft_sources(bot):
    policy = w.policy()
    if policy is None:
        return None
    bots = policy.get('bots', {})
    if not isinstance(bots, dict):
        raise b.BridgeError('Invalid policy file; access denied')
    entry = bots.get(bot, {})
    if not isinstance(entry, dict):
        raise b.BridgeError('Invalid policy file; access denied')
    restrictions = []
    for key in SOURCE_POLICY_KEYS:
        if key in policy:
            restrictions.append(_resolve_source_policy_value(bot, policy[key]))
        if key in entry:
            restrictions.append(_validate_source_list(entry[key]))
    if not restrictions:
        return None
    allowed = set(restrictions[0])
    for restriction in restrictions[1:]:
        allowed &= restriction
    return allowed


def _enforce_source_policy(bot, source):
    allowed = _allowed_draft_sources(bot)
    if allowed is not None and source not in allowed:
        raise b.BridgeError('Policy denies this skill draft source')


# --------------------------------------------------------------------------------------
# Trusted private draft storage
# --------------------------------------------------------------------------------------

def _trusted_base(*, create=False):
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
            raise b.BridgeError('Cannot create private skill draft directory') from None
    except OSError:
        raise b.BridgeError('Cannot inspect private skill draft directory') from None
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid()):
        raise b.BridgeError('Refusing private skill draft directory: untrusted directory')
    if stat.S_IMODE(info.st_mode) & 0o022:
        if not create:
            raise b.BridgeError('Refusing private skill draft directory: untrusted directory')
        try:
            os.chmod(base, 0o700)
            info = base.lstat()
        except OSError:
            raise b.BridgeError('Cannot secure private skill draft directory') from None
        if (stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode)
                or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) & 0o022):
            raise b.BridgeError('Refusing private skill draft directory: untrusted directory')
    if create and stat.S_IMODE(info.st_mode) != 0o700:
        try:
            os.chmod(base, 0o700)
        except OSError:
            raise b.BridgeError('Cannot secure private skill draft directory') from None
    return base


def _read_only_base():
    """Return the private BASE for reads, or None when no draft store exists.

    A group/world-writable BASE is untrusted. If the draft group entry itself
    does not exist, reporting an empty/not-found result is safe without reading
    anything below the untrusted directory; otherwise fail closed.
    """
    base = b.BASE
    try:
        info = base.lstat()
    except FileNotFoundError:
        return None
    except OSError:
        raise b.BridgeError('Cannot inspect private skill draft directory') from None
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid()):
        raise b.BridgeError('Refusing private skill draft directory: untrusted directory')
    if stat.S_IMODE(info.st_mode) & 0o022:
        try:
            os.lstat(os.path.join(str(base), STORE_GROUP))
        except FileNotFoundError:
            return None
        except OSError:
            pass
        raise b.BridgeError('Refusing private skill draft directory: untrusted directory')
    return base


@contextmanager
def _trusted_subdir(base, *parts, create=False):
    flags = (os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0)
             | getattr(os, 'O_NOFOLLOW', 0))
    try:
        fd = os.open(base, flags)
    except OSError:
        raise b.BridgeError('Refusing untrusted skill draft directory') from None
    try:
        for part in parts:
            info = os.fstat(fd)
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
                    or stat.S_IMODE(info.st_mode) & 0o022):
                raise b.BridgeError('Refusing untrusted skill draft directory')
            if create:
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                except OSError:
                    raise b.BridgeError('Cannot create private skill draft directory') from None
            try:
                child = os.open(part, flags, dir_fd=fd)
            except FileNotFoundError:
                yield None
                return
            except OSError:
                raise b.BridgeError('Refusing untrusted skill draft directory') from None
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
                    or stat.S_IMODE(info.st_mode) & 0o022):
                raise b.BridgeError('Refusing untrusted skill draft directory')
            if create:
                try:
                    os.fchmod(fd, 0o700)
                except OSError:
                    pass
        yield os.path.join('/proc/self/fd', str(fd))
    finally:
        os.close(fd)


@contextmanager
def _draft_lock(base):
    lock_path = os.path.join(str(base), LOCK_NAME)
    try:
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    except OSError:
        raise b.BridgeError('Cannot open skill draft lock') from None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1):
            raise b.BridgeError('Refusing untrusted skill draft lock')
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate key')
        result[key] = value
    return result


def _reject_constant(_value):
    raise ValueError('invalid constant')


def _read_trusted_draft(parent, filename, bot, draft_id):
    path = os.path.join(parent, filename)
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError:
        raise b.BridgeError('Refusing untrusted skill draft file') from None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) & 0o077):
            raise b.BridgeError('Refusing untrusted skill draft file')
        if info.st_size > MAX_DRAFT_BYTES:
            raise b.BridgeError('Skill draft file is too large')
        chunks = []
        total = 0
        while True:
            data = os.read(fd, 65536)
            if not data:
                break
            total += len(data)
            if total > MAX_DRAFT_BYTES:
                raise b.BridgeError('Skill draft file is too large')
            chunks.append(data)
    finally:
        os.close(fd)
    try:
        raw = b''.join(chunks).decode('utf-8')
    except UnicodeDecodeError:
        raise b.BridgeError('Invalid skill draft metadata') from None
    try:
        record = json.loads(
            raw, object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant)
    except (ValueError, TypeError, RecursionError):
        raise b.BridgeError('Invalid skill draft metadata') from None
    return _validate_stored_record(record, bot, draft_id)


def _validate_stored_record(record, bot, draft_id):
    if not isinstance(record, dict):
        raise b.BridgeError('Invalid skill draft metadata')
    if (type(record.get('schema_version')) is not int
            or record.get('schema_version') != SCHEMA_VERSION):
        raise b.BridgeError('Invalid skill draft metadata')
    if record.get('bot') != bot or record.get('draft_id') != draft_id:
        raise b.BridgeError('Invalid skill draft metadata')
    name = record.get('name')
    if (not isinstance(name, str) or not SKILL_NAME_RE.fullmatch(name)
            or _redact_text(name) != name):
        raise b.BridgeError('Invalid skill draft metadata')
    if (record.get('status') != DRAFT_STATUS or record.get('draft') is not True
            or record.get('active') is not False
            or record.get('activated') is not False
            or record.get('requires_approval') is not True):
        raise b.BridgeError('Invalid skill draft metadata')

    def safe_text(value, limit):
        if not isinstance(value, str) or len(value) > limit * 4:
            raise b.BridgeError('Invalid skill draft metadata')
        try:
            value.encode('utf-8')
        except UnicodeEncodeError:
            raise b.BridgeError('Invalid skill draft metadata') from None
        if _has_bad_chars(value, allow_whitespace=True):
            raise b.BridgeError('Invalid skill draft metadata')
        cleaned = _redact_text(value)
        if not cleaned.strip():
            raise b.BridgeError('Invalid skill draft metadata')
        return cleaned[:limit]

    inputs = safe_text(record.get('inputs'), MAX_RECEIPT_TEXT)
    output = safe_text(record.get('output'), MAX_RECEIPT_TEXT)
    expected = safe_text(record.get('expected_output'), MAX_RECEIPT_TEXT)
    markdown = safe_text(record.get('skill_markdown'), MAX_MARKDOWN_CHARS)
    steps_raw = record.get('steps')
    if (not isinstance(steps_raw, list) or not 1 <= len(steps_raw) <= MAX_STEPS):
        raise b.BridgeError('Invalid skill draft metadata')
    steps = [safe_text(item, MAX_STEP_CHARS) for item in steps_raw]
    points_raw = record.get('approval_points')
    if (not isinstance(points_raw, list)
            or not 1 <= len(points_raw) <= MAX_APPROVAL_POINTS + len(BASE_APPROVAL_BOUNDARIES)):
        raise b.BridgeError('Invalid skill draft metadata')
    points = [safe_text(item, MAX_APPROVAL_CHARS) for item in points_raw]
    receipt = record.get('receipt')
    if not isinstance(receipt, dict):
        raise b.BridgeError('Invalid skill draft metadata')
    receipt_id = receipt.get('receipt_id')
    source = receipt.get('source')
    source_bot = receipt.get('source_bot')
    digest = receipt.get('digest')
    steps_supplied = record.get('steps_supplied')
    if (type(steps_supplied) is not bool
            or not isinstance(receipt_id, str) or not RECEIPT_ID_RE.fullmatch(receipt_id)
            or _redact_text(receipt_id) != receipt_id
            or not isinstance(source, str) or not SOURCE_RE.fullmatch(source)
            or _redact_text(source) != source
            or source_bot != bot
            or receipt.get('status') != 'success'
            or not isinstance(digest, str) or not HEX64_RE.fullmatch(digest)
            or type(receipt.get('redactions_applied')) is not int
            or not 0 <= receipt.get('redactions_applied') <= 10 ** 9):
        raise b.BridgeError('Invalid skill draft metadata')
    if expected != output:
        raise b.BridgeError('Invalid skill draft metadata')
    expected_digest = _sha256(_canonical({
        'receipt_id': receipt_id,
        'source': source,
        'source_bot': source_bot,
        'status': 'success',
        'inputs': inputs,
        'output': output,
        'steps': steps,
        'steps_supplied': steps_supplied,
        'approval_points': points,
    }))
    if expected_digest != digest:
        raise b.BridgeError('Invalid skill draft metadata')
    expected_markdown = _build_skill_markdown(
        skill_name=name,
        receipt_id=receipt_id,
        source=source,
        inputs=inputs,
        output=output,
        steps=steps,
        approval_points=points,
        receipt_digest=digest,
    )
    if markdown != expected_markdown:
        raise b.BridgeError('Invalid skill draft metadata')
    expected_draft_id = _sha256(_canonical({
        'bot': bot,
        'receipt_id': receipt_id,
        'source': source,
        'skill_name': name,
        'receipt_digest': digest,
        'skill_markdown_digest': _sha256(markdown),
    }))
    if expected_draft_id != draft_id:
        raise b.BridgeError('Invalid skill draft metadata')
    created_at = record.get('created_at')
    if (not isinstance(created_at, str) or len(created_at) > 64
            or _has_bad_chars(created_at) or _redact_text(created_at) != created_at):
        raise b.BridgeError('Invalid skill draft metadata')
    public = {
        'schema_version': SCHEMA_VERSION,
        'draft_id': draft_id,
        'bot': bot,
        'name': name,
        'title': name,
        'status': DRAFT_STATUS,
        'draft': True,
        'active': False,
        'activated': False,
        'auto_activated': False,
        'requires_approval': True,
        'approval_required': True,
        'skill_installed': False,
        'routine_created': False,
        'profile_written': False,
        'steps_supplied': steps_supplied,
        'inputs': inputs,
        'output': output,
        'expected_output': expected,
        'steps': steps,
        'workflow_instructions': steps,
        'approval_points': points,
        'approval_boundaries': points,
        'skill_markdown': markdown,
        'skill': {
            'name': name,
            'content': markdown,
            'status': DRAFT_STATUS,
            'draft': True,
            'active': False,
            'activated': False,
            'requires_approval': True,
        },
        'receipt': {
            'receipt_id': receipt_id,
            'source': source,
            'source_bot': source_bot,
            'status': 'success',
            'digest': digest,
            'sanitized': True,
            'redactions_applied': receipt.get('redactions_applied'),
        },
        'provenance': [
            {
                'name': 'sanitized_receipt',
                'kind': 'explicit_receipt',
                'receipt_id': receipt_id,
                'source': source,
                'digest': digest,
            },
            {
                'name': 'skill_draft',
                'kind': 'private_draft_store',
                'group': STORE_GROUP,
                'active': False,
            },
        ],
        'created_at': created_at,
    }
    return public


def _stored_record(prepared):
    record = dict(prepared)
    record.pop('skill', None)
    return record


def _audit_meta(draft_id, *, recorded, outcome='success', recorded_at=''):
    return {
        'action': 'draft_skill_from_run',
        'tier': 'operate',
        'outcome': outcome,
        'revision': draft_id,
        'recorded': bool(recorded),
        'recorded_at': recorded_at,
        'redacted': True,
    }


def _preview_result(prepared):
    result = dict(prepared)
    result.update(
        applied=False,
        dry_run=True,
        read_only=True,
        writes_performed=False,
        would_create_draft=True,
        created=False,
        replayed=False,
        observed_at=w.now(),
        audit=_audit_meta(prepared['draft_id'], recorded=False, outcome='preview'),
    )
    return result


def _apply_result(prepared, *, applied, replayed, created, writes_performed, recorded,
                  observed_at=''):
    result = dict(prepared)
    result.update(
        applied=bool(applied),
        dry_run=False,
        read_only=False,
        writes_performed=bool(writes_performed),
        would_create_draft=False,
        created=bool(created),
        replayed=bool(replayed),
        observed_at=observed_at or w.now(),
        audit=_audit_meta(
            prepared['draft_id'], recorded=recorded,
            outcome='success' if applied else 'replayed',
            recorded_at=w.now() if recorded else ''),
    )
    return result


# --------------------------------------------------------------------------------------
# Public MCP tools
# --------------------------------------------------------------------------------------

def draft_skill_from_run(
    bot: str,
    receipt: dict,
    name: str = '',
    dry_run: bool = True,
) -> dict:
    """Preview or apply a reviewable skill draft from one sanitized run receipt.

    Policy tier and optional source scope are enforced before receipt data is
    parsed. Preview performs no writes, locks, or audit logging. Apply stores one
    private 0600 draft record and records a redacted audit receipt. The generated
    skill is always a draft: it is never installed, enabled, activated, or added
    to a routine.
    """
    if type(dry_run) is not bool:
        raise b.BridgeError('dry_run must be a boolean')
    if not isinstance(bot, str):
        raise b.BridgeError('Bot name must be a string')
    bot_name = bot.strip().lower()
    if not b.PROFILE_ID.fullmatch(bot_name) or bot_name == 'default':
        raise b.BridgeError('Invalid bot name')
    w.authorize(bot_name, 'operate')
    if not isinstance(receipt, dict):
        raise b.BridgeError('Receipt must be an object')
    source = _validate_source(receipt.get('source'))
    _enforce_source_policy(bot_name, source)
    raw_source_bot = receipt.get('source_bot', bot_name)
    if not isinstance(raw_source_bot, str):
        raise b.BridgeError('Invalid receipt source_bot')
    source_bot = raw_source_bot.strip().lower()
    if not b.PROFILE_ID.fullmatch(source_bot) or source_bot == 'default':
        raise b.BridgeError('Invalid receipt source_bot')
    if source_bot != bot_name:
        raise b.BridgeError('Policy denies cross-bot receipt source')

    bot_name, _home = b._profile_home(bot_name)
    prepared = _sanitize_receipt(
        bot_name, receipt, source=source, source_bot=source_bot,
        draft_name=name)
    if dry_run:
        return _preview_result(prepared)

    base = _trusted_base(create=True)
    # Preflight existing draft directories before creating a lock file so an
    # untrusted symlinked directory fails closed without any write.
    with _trusted_subdir(base, STORE_GROUP, bot_name, create=False):
        pass
    with _draft_lock(base):
        w.authorize(bot_name, 'operate')
        _enforce_source_policy(bot_name, source)
        with _trusted_subdir(base, STORE_GROUP, bot_name, create=True) as parent:
            if parent is None:
                raise b.BridgeError('Cannot create private skill draft directory')
            filename = prepared['draft_id'] + DRAFT_FILE_SUFFIX
            existing = _read_trusted_draft(parent, filename, bot_name, prepared['draft_id'])
            if existing is not None:
                if (existing.get('skill_markdown') == prepared['skill_markdown']
                        and existing.get('receipt', {}).get('digest') == prepared['receipt']['digest']):
                    return _apply_result(
                        existing, applied=False, replayed=True, created=False,
                        writes_performed=False, recorded=False,
                        observed_at=w.now())
                raise b.BridgeError('A different skill draft already exists for this identifier')
            payload = json.dumps(
                _stored_record(prepared), ensure_ascii=True, sort_keys=True) + '\n'
            if len(payload.encode('utf-8')) > MAX_DRAFT_BYTES:
                raise b.BridgeError('Skill draft is too large')
            path = Path(parent) / filename
            b._atomic_write_text(path, payload, 0o600)
            observed_at = w.now()
            try:
                w.record_audit(
                    bot_name, 'draft_skill_from_run', 'operate',
                    revision=prepared['draft_id'], outcome='success')
            except BaseException:
                try:
                    os.unlink(path)
                except OSError:
                    pass
                raise
            return _apply_result(
                prepared, applied=True, replayed=False, created=True,
                writes_performed=True, recorded=True, observed_at=observed_at)


def get_skill_draft(bot: str, draft_id: str = '') -> dict:
    """Read saved skill draft metadata or list drafts without any writes.

    Listing and reading are bot-scoped and never create the private draft
    directory, lock files, databases, or audit receipts.
    """
    if not isinstance(bot, str):
        raise b.BridgeError('Bot name must be a string')
    bot_name = bot.strip().lower()
    if not b.PROFILE_ID.fullmatch(bot_name) or bot_name == 'default':
        raise b.BridgeError('Invalid bot name')
    w.authorize(bot_name, 'read')
    # Validate malformed source policy even when the store/bot/draft is absent.
    allowed_sources = _allowed_draft_sources(bot_name)
    if not isinstance(draft_id, str):
        raise b.BridgeError('Invalid draft_id')
    if draft_id:
        if not HEX64_RE.fullmatch(draft_id):
            raise b.BridgeError('Invalid draft_id')
    bot_name, _home = b._profile_home(bot_name)
    base = _read_only_base()
    if base is None:
        if draft_id:
            return {
                'bot': bot_name,
                'draft_id': draft_id,
                'found': False,
                'code': 'skill_draft_not_found',
                'read_only': True,
                'writes_performed': False,
                'policy_active': w.policy() is not None,
                'observed_at': w.now(),
            }
        return {
            'bot': bot_name,
            'drafts': [],
            'count': 0,
            'truncated': False,
            'read_only': True,
            'writes_performed': False,
            'policy_active': w.policy() is not None,
            'observed_at': w.now(),
        }
    with _trusted_subdir(base, STORE_GROUP, bot_name, create=False) as parent:
        if parent is None:
            if draft_id:
                return {
                    'bot': bot_name,
                    'draft_id': draft_id,
                    'found': False,
                    'code': 'skill_draft_not_found',
                    'read_only': True,
                    'writes_performed': False,
                    'policy_active': w.policy() is not None,
                    'observed_at': w.now(),
                }
            return {
                'bot': bot_name,
                'drafts': [],
                'count': 0,
                'truncated': False,
                'read_only': True,
                'writes_performed': False,
                'policy_active': w.policy() is not None,
                'observed_at': w.now(),
            }
        if draft_id:
            record = _read_trusted_draft(
                parent, draft_id + DRAFT_FILE_SUFFIX, bot_name, draft_id)
            if record is None:
                return {
                    'bot': bot_name,
                    'draft_id': draft_id,
                    'found': False,
                    'code': 'skill_draft_not_found',
                    'read_only': True,
                    'writes_performed': False,
                    'policy_active': w.policy() is not None,
                    'observed_at': w.now(),
                }
            if (allowed_sources is not None
                    and record['receipt']['source'] not in allowed_sources):
                raise b.BridgeError('Policy denies this skill draft source')
            result = dict(record)
            result.update(
                found=True,
                read_only=True,
                writes_performed=False,
                policy_active=w.policy() is not None,
                observed_at=w.now(),
            )
            return result

        try:
            names = sorted(os.listdir(parent))
        except OSError:
            raise b.BridgeError('Cannot inspect skill drafts') from None
        records = []
        truncated = False
        for filename in names:
            if not filename.endswith(DRAFT_FILE_SUFFIX):
                continue
            draft_id_candidate = filename[:-len(DRAFT_FILE_SUFFIX)]
            if not HEX64_RE.fullmatch(draft_id_candidate):
                continue
            record = _read_trusted_draft(
                parent, filename, bot_name, draft_id_candidate)
            if record is None:
                continue
            if (allowed_sources is not None
                    and record['receipt']['source'] not in allowed_sources):
                continue
            records.append(record)
            if len(records) > MAX_DRAFT_ENTRIES:
                truncated = True
                records = records[:MAX_DRAFT_ENTRIES]
                break
        records.sort(key=lambda item: (item.get('created_at', ''), item['draft_id']),
                     reverse=True)
        summaries = [{
            'draft_id': record['draft_id'],
            'bot': record['bot'],
            'name': record['name'],
            'status': DRAFT_STATUS,
            'draft': True,
            'active': False,
            'activated': False,
            'requires_approval': True,
            'source': record['receipt']['source'],
            'receipt_id': record['receipt']['receipt_id'],
            'receipt_digest': record['receipt']['digest'],
            'created_at': record['created_at'],
        } for record in records]
        return {
            'bot': bot_name,
            'drafts': summaries,
            'count': len(summaries),
            'truncated': truncated,
            'status': DRAFT_STATUS,
            'read_only': True,
            'writes_performed': False,
            'policy_active': w.policy() is not None,
            'observed_at': w.now(),
        }
