"""Read-only GymTrack launch-readiness brief for Hermes Bot Hub.

Combines references from approved local GitLab, Notion, and EGA House fixtures
to distinguish merged, deployed, and DEV-accepted work. Each stage is reported
separately with bounded redacted evidence; missing evidence remains ``unknown``
and a merge or deployment is never treated as DEV acceptance. CI status alone
is never accepted as acceptance evidence.

This module only reads a trusted local JSON store under ``BASE``. It never
writes profiles, stores, audit records, locks, databases, or policy files, and
never calls network, model, subprocess, or deployment helpers.
"""
import json
import os
import re
import stat
import unicodedata

import wave1 as w

b = None

REPORT_VERSION = '1.0'
STORE_NAME = 'launch_readiness.json'
APPROVED_SOURCES = ('gitlab', 'notion', 'ega_house')
STAGES = ('merged', 'deployed', 'dev_accepted')
PROJECT_RE = re.compile(r'[a-z0-9][a-z0-9._-]{0,63}\Z')

MAX_STORE_BYTES = 1024 * 1024
MAX_RECORDS = 1000
MAX_ITEMS = 200
MAX_EVIDENCE_PER_STAGE = 20
MAX_BLOCKERS = 20
MAX_OWNERS = 10
MAX_TEXT = 300
MAX_TITLE = 200
MAX_OWNER = 120
MAX_REFERENCE = 200
MAX_TIMESTAMP = 64
MAX_TOKEN = 64

POLICY_SOURCE_KEYS = ('allowed_launch_sources', 'allowed_sources')
SOURCE_ALIASES = {
    'gitlab': 'gitlab',
    'notion': 'notion',
    'ega_house': 'ega_house',
    'ega-house': 'ega_house',
    'ega house': 'ega_house',
    'egahouse': 'ega_house',
}
MERGE_KINDS = ('merge_request', 'merge_request_merged', 'mr', 'pull_request', 'merge')
DEPLOY_KINDS = ('deployment', 'deploy', 'release', 'release_deployment')
ACCEPT_KINDS = ('dev_acceptance', 'acceptance', 'dev_accept', 'dev_signoff', 'signoff')
CI_KINDS = (
    'ci', 'ci_result', 'ci_pipeline', 'pipeline', 'job', 'test', 'tests',
    'check', 'checks', 'build', 'status_check', 'pipeline_job',
)
MERGED_STATES = ('merged',)
DEPLOY_CONFIRMED_STATUSES = ('confirmed', 'deployed', 'completed', 'success', 'succeeded')
ACCEPT_CONFIRMED_STATUSES = ('accepted', 'confirmed', 'verified', 'approved')
FAILED_STATUSES = ('failed', 'failure', 'error', 'cancelled', 'canceled', 'pending', 'running')
SECRET_TEXT_LIMIT = 4096

_SECRET_PATTERNS = (
    (re.compile(
        r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?'
        r'(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)', re.S | re.I), r'[REDACTED]'),
    (re.compile(
        r'eyJ[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*'), r'[REDACTED]'),
    (re.compile(
        r'(?<![A-Za-z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASCA)'
        r'[A-Z0-9]{16}(?![A-Za-z0-9])'), r'[REDACTED]'),
    (re.compile(r'\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b'), r'[REDACTED]'),
    (re.compile(r'\b(?:xox[baprs]|xapp)-[A-Za-z0-9-]+\b'), r'[REDACTED]'),
    (re.compile(
        r'(?i)(https?://(?:[a-z0-9-]+\.)?discord(?:app)?\.com/api/webhooks/\d+/)[^\s]+'),
     r'\1[REDACTED]'),
    (re.compile(r'(?i)(https?://hooks\.slack\.com/services/)[^\s]+'),
     r'\1[REDACTED]'),
    (re.compile(r'(?i)(https?://api\.telegram\.org/bot)[A-Za-z0-9:_-]+'),
     r'\1[REDACTED]'),
    (re.compile(
        r'(?i)(https?://[^\s?/#@]+/(?:[^\s?#]*/)?webhooks?/)[^\s?#]+'),
     r'\1[REDACTED]'),
    (re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b'),
     r'[REDACTED]'),
)

NOTES = [
    'Read-only brief from an approved local reference store; no issue edits, deployment, profile writes, '
    'audit writes, database creation, locks, network calls, model invocations, or recommendation application '
    'occurred.',
    'Only approved sources (gitlab, notion, ega_house) filtered by Hub bot, tier, and source policy are read; '
    'packed evidence is bounded, redacted, and treated as untrusted data.',
    'Stage evidence is independent: merged requires GitLab merge evidence, deployed requires explicit deployment '
    'evidence, and dev_accepted requires explicit DEV acceptance evidence from an approved source. Missing '
    'evidence remains unknown, and CI success alone never establishes merged, deployed, or accepted status.',
    'Recommendations are advisory only and are returned separately from actions; nothing is applied.',
]


# --------------------------------------------------------------------------------------
# Safe text / bounded helpers
# --------------------------------------------------------------------------------------

def _redact_text(value):
    try:
        text = w.redact(value)
    except (TypeError, ValueError, RecursionError):
        text = ''
    if not isinstance(text, str):
        return ''
    for pattern, replacement in _SECRET_PATTERNS:
        try:
            text = pattern.sub(replacement, text)
        except (TypeError, ValueError, RecursionError):
            return ''
    return text


def _clean(value, limit=MAX_TEXT):
    """Redacted, printable, whitespace-normalized, bounded text."""
    if value is None:
        return ''
    if isinstance(value, bool):
        value = 'true' if value else 'false'
    elif not isinstance(value, str):
        if isinstance(value, (int, float)):
            try:
                value = str(value)
            except (TypeError, ValueError, RecursionError):
                value = ''
        else:
            return ''
    # Redact the full store-bounded value before truncating so a secret
    # straddling the output boundary cannot leak as a partial token.
    text = _redact_text(value)
    out = []
    for ch in text:
        if ch in '\n\r\t':
            out.append(' ')
        elif ord(ch) < 32 or 127 <= ord(ch) <= 159:
            continue
        elif unicodedata.category(ch) in ('Cs', 'Cf', 'Zl', 'Zp'):
            continue
        else:
            out.append(ch)
    return ' '.join(''.join(out).split())[:limit]


def _opt_text(value, limit=MAX_TEXT):
    text = _clean(value, limit)
    return text or None


def _norm_token(value, limit=MAX_TOKEN):
    if not isinstance(value, str):
        return ''
    text = value.strip().lower()
    text = re.sub(r'[\s-]+', '_', text)
    if len(text) > limit or not re.fullmatch(r'[a-z0-9_]+', text):
        return ''
    return text


def _norm_source(value):
    if not isinstance(value, str):
        return None
    return SOURCE_ALIASES.get(value.strip().lower())


def _is_dev_environment(value):
    if not isinstance(value, str):
        return False
    raw = value.strip().lower()
    if not raw or len(raw) > 64:
        return False
    tokens = [token for token in re.split(r'[^a-z0-9]+', raw) if token]
    return 'dev' in tokens or 'development' in tokens


def _id_value(value):
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (dict, list, tuple, set)):
        return None
    return _opt_text(value, 128)


def _timestamp(record, *keys):
    sources = (record,)
    for source in sources:
        if not isinstance(source, dict):
            continue
        for key in keys:
            value = source.get(key)
            if isinstance(value, bool) or isinstance(value, (dict, list)):
                continue
            if isinstance(value, (str, int, float)):
                cleaned = _clean(value, MAX_TIMESTAMP)
                if cleaned:
                    return cleaned
    return None


# --------------------------------------------------------------------------------------
# Policy and bot/source scope
# --------------------------------------------------------------------------------------

def _validate_policy_source_list(values):
    if (not isinstance(values, list) or len(values) > 16
            or not all(isinstance(item, str) and item.strip().lower() in APPROVED_SOURCES
                       for item in values)):
        raise b.BridgeError('Invalid policy file; access denied')
    return {item.strip().lower() for item in values}


def _resolve_source_policy_map(bot, value):
    if isinstance(value, dict):
        for map_bot, mapped in value.items():
            if (not isinstance(map_bot, str)
                    or (map_bot != '*' and not b.PROFILE_ID.fullmatch(map_bot))):
                raise b.BridgeError('Invalid policy file; access denied')
            _validate_policy_source_list(mapped)
        if bot in value:
            return _validate_policy_source_list(value[bot])
        if '*' in value:
            return _validate_policy_source_list(value['*'])
        return set()
    return _validate_policy_source_list(value)


def _allowed_sources_for(bot, requested_source):
    policy = w.policy()
    if policy is None:
        allowed = set(APPROVED_SOURCES)
    else:
        bots = policy.get('bots', {})
        if not isinstance(bots, dict):
            raise b.BridgeError('Invalid policy file; access denied')
        entry = bots.get(bot, {})
        if not isinstance(entry, dict):
            raise b.BridgeError('Invalid policy file; access denied')
        restrictions = []
        for key in POLICY_SOURCE_KEYS:
            if key in policy:
                restrictions.append(_resolve_source_policy_map(bot, policy[key]))
            if key in entry:
                restrictions.append(_validate_policy_source_list(entry[key]))
        if not restrictions:
            allowed = set(APPROVED_SOURCES)
        else:
            allowed = set(restrictions[0])
            for restriction in restrictions[1:]:
                allowed &= restriction
    if requested_source:
        if requested_source not in allowed:
            raise b.BridgeError('Policy denies this reference source')
        return [requested_source]
    selected = [source for source in APPROVED_SOURCES if source in allowed]
    if not selected:
        raise b.BridgeError('Policy denies reference source access')
    return selected


def _validate_bot(bot):
    if not isinstance(bot, str):
        raise b.BridgeError('bot must be a string')
    name = bot.strip().lower()
    if not name:
        raise b.BridgeError('bot is required')
    if not b.PROFILE_ID.fullmatch(name):
        raise b.BridgeError(
            "Invalid bot name. Use a Hermes profile id: lowercase letters, digits, "
            "'-' or '_' (1-64 characters).")
    return name


def _validate_project(project):
    if not isinstance(project, str):
        raise b.BridgeError('project must be a string')
    name = project.strip().lower()
    if not PROJECT_RE.fullmatch(name):
        raise b.BridgeError('Invalid project name')
    return name


def _validate_source_argument(source):
    if not isinstance(source, str):
        raise b.BridgeError('source must be a string')
    if source == '':
        return ''
    normalized = SOURCE_ALIASES.get(source.strip().lower())
    if normalized is None:
        raise b.BridgeError('source must be one of: gitlab, notion, ega_house')
    return normalized


# --------------------------------------------------------------------------------------
# Trusted read-only store access
# --------------------------------------------------------------------------------------

def _load_store():
    """Return ``(references, metadata)`` from the trusted local store, or ``(None, meta)``."""
    base = b.BASE
    try:
        base_info = base.lstat()
    except FileNotFoundError:
        return None, {
            'name': STORE_NAME, 'available': False, 'read_only': True,
            'reason': 'Launch readiness store is unavailable',
        }
    except OSError:
        raise b.BridgeError('Refusing launch readiness store: untrusted directory') from None
    if (stat.S_ISLNK(base_info.st_mode) or not stat.S_ISDIR(base_info.st_mode)
            or base_info.st_uid != os.getuid()
            or stat.S_IMODE(base_info.st_mode) & 0o022):
        raise b.BridgeError('Refusing launch readiness store: untrusted directory')

    path = base / STORE_NAME
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None, {
            'name': STORE_NAME, 'available': False, 'read_only': True,
            'reason': 'Launch readiness store is unavailable',
        }
    except OSError:
        raise b.BridgeError('Refusing launch readiness store: untrusted file') from None
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid() or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) & 0o022):
        raise b.BridgeError('Refusing launch readiness store: untrusted file')
    try:
        fd = os.open(
            path,
            os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
            | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_CLOEXEC', 0),
        )
    except OSError:
        raise b.BridgeError('Refusing launch readiness store: untrusted file') from None
    try:
        opened = os.fstat(fd)
        if (not stat.S_ISREG(opened.st_mode) or opened.st_uid != os.getuid()
                or opened.st_nlink != 1
                or stat.S_IMODE(opened.st_mode) & 0o022
                or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)):
            raise b.BridgeError('Refusing launch readiness store: untrusted file')
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_STORE_BYTES:
                raise b.BridgeError('Refusing launch readiness store: file is too large')
            chunks.append(chunk)
    except OSError:
        raise b.BridgeError('Launch readiness store is unavailable') from None
    finally:
        os.close(fd)
    try:
        text = b''.join(chunks).decode('utf-8')
        data = json.loads(text)
    except (UnicodeError, ValueError, TypeError, RecursionError):
        raise b.BridgeError('Launch readiness store is malformed') from None
    if not isinstance(data, dict) or not isinstance(data.get('references'), list):
        raise b.BridgeError('Launch readiness store is malformed')
    references = data['references']
    truncated = len(references) > MAX_RECORDS
    if truncated:
        references = references[:MAX_RECORDS]
    return references, {
        'name': STORE_NAME, 'available': True, 'read_only': True,
        'truncated': truncated, 'references_read': len(references),
    }


# --------------------------------------------------------------------------------------
# Reference normalization and evidence extraction
# --------------------------------------------------------------------------------------

def _extract_owners(record):
    owners = []
    raw_items = []
    for key in ('owner', 'assignee', 'responsible'):
        if key in record:
            raw_items.append(record.get(key))
    for key in ('owners', 'assignees'):
        value = record.get(key)
        if isinstance(value, list):
            raw_items.extend(value[:MAX_OWNERS * 4])
    for item in raw_items:
        candidates = []
        if isinstance(item, str):
            candidates.append(item)
        elif isinstance(item, dict):
            for key in ('name', 'id', 'login', 'handle', 'display_name'):
                value = item.get(key)
                if isinstance(value, str):
                    candidates.append(value)
                    break
        for candidate in candidates:
            cleaned = _clean(candidate, MAX_OWNER)
            if cleaned and cleaned != '[REDACTED]' and cleaned not in owners:
                owners.append(cleaned)
                if len(owners) >= MAX_OWNERS:
                    return owners
    return owners


def _owner_from_value(value):
    if isinstance(value, str):
        candidate = _opt_text(value, MAX_OWNER)
        return None if candidate == '[REDACTED]' else candidate
    if isinstance(value, dict):
        for key in ('name', 'id', 'login', 'handle', 'display_name'):
            candidate = _opt_text(value.get(key), MAX_OWNER)
            if candidate and candidate != '[REDACTED]':
                return candidate
    return None


def _reference_from(record, entry=None):
    for source in (entry or {}, record):
        if not isinstance(source, dict):
            continue
        for key in (
            'reference', 'ref', 'locator', 'url', 'link', 'merge_request',
            'mr', 'deployment_ref', 'issue', 'page', 'record',
        ):
            value = source.get(key)
            if isinstance(value, (dict, list, bool)):
                continue
            cleaned = _clean(value, MAX_REFERENCE)
            if cleaned:
                return cleaned
    return None


def _evidence_detail(entry, record, default):
    for source in (entry, record):
        if not isinstance(source, dict):
            continue
        for key in ('detail', 'summary', 'note', 'message', 'description', 'text'):
            value = source.get(key)
            if isinstance(value, str):
                cleaned = _clean(value, MAX_TEXT)
                if cleaned:
                    return cleaned
    return _clean(default, MAX_TEXT)


def _default_evidence(stage, source, env, record):
    if stage == 'merged':
        commit = _clean(
            record.get('merge_commit_sha') or record.get('merge_commit')
            or record.get('merge_sha') or record.get('sha'), 80)
        at = _clean(record.get('merged_at'), MAX_TIMESTAMP)
        parts = ['GitLab merge evidence confirmed']
        if at:
            parts.append('merged_at=' + at)
        if commit:
            parts.append('commit=' + commit)
        return ' '.join(parts)
    if stage == 'deployed':
        environment = _clean(env, 64) if env else ''
        at = _clean(
            record.get('deployed_at') or record.get('deployment_at')
            or record.get('updated_at'), MAX_TIMESTAMP)
        parts = [f'{source} deployment evidence confirmed']
        if environment:
            parts.append('environment=' + environment)
        if at:
            parts.append('deployed_at=' + at)
        return ' '.join(parts)
    environment = _clean(env, 64) if env else ''
    by = _clean(
        record.get('accepted_by') or record.get('verified_by')
        or record.get('acceptance_owner'), MAX_OWNER)
    at = _clean(
        record.get('accepted_at') or record.get('acceptance_at')
        or record.get('updated_at'), MAX_TIMESTAMP)
    parts = [f'{source} DEV acceptance evidence recorded']
    if environment:
        parts.append('environment=' + environment)
    if by:
        parts.append('accepted_by=' + by)
    if at:
        parts.append('accepted_at=' + at)
    return ' '.join(parts)


def _build_evidence(stage, source, record, entry, default, timestamp_keys=()):
    env = None
    for holder in (entry, record):
        if isinstance(holder, dict) and holder.get('environment') is not None:
            env = _clean(holder.get('environment'), 64)
            break
    reference = _reference_from(record, entry)
    if not reference:
        item_id = _id_value(
            record.get('item_id') or record.get('work_id')
            or record.get('key') or record.get('id'))
        reference = item_id
    if not reference:
        return None
    detail = _evidence_detail(entry, record, default)
    if not detail:
        return None
    observed_at = None
    for holder in (entry, record):
        if not isinstance(holder, dict):
            continue
        observed_at = _timestamp(
            holder, 'observed_at', 'at', 'timestamp', *timestamp_keys,
            'accepted_at', 'deployed_at', 'merged_at', 'updated_at', 'created_at')
        if observed_at:
            break
    return {
        'stage': stage,
        'source': source,
        'reference': reference,
        'detail': detail,
        'observed_at': observed_at,
    }


def _explicit_stage_evidence(stage, entry, record, record_source, allowed_sources):
    if not isinstance(entry, dict):
        return None
    source = _norm_source(entry.get('source')) or record_source
    if source not in APPROVED_SOURCES or source not in allowed_sources:
        return None
    kind = _norm_token(entry.get('kind') or entry.get('type')) or _norm_token(
        record.get('kind') or record.get('type'))
    status = _norm_token(
        entry.get('status') or entry.get('state') or entry.get('result'))
    env = entry.get('environment')
    if env is None:
        env = record.get('environment')
    if entry.get('ci_only') is True or record.get('ci_only') is True:
        return None

    if stage == 'merged':
        if source != 'gitlab' or status not in ('confirmed', 'merged', 'verified'):
            return None
        record_state = _norm_token(record.get('state'))
        if ((record_state and record_state not in MERGED_STATES)
                or record.get('merged') is False):
            return None
        if kind in CI_KINDS and kind not in MERGE_KINDS:
            return None
        default = _default_evidence('merged', source, env, record)
        return _build_evidence(
            stage, source, record, entry, default, ('merged_at',))
    if stage == 'deployed':
        if status not in DEPLOY_CONFIRMED_STATUSES:
            return None
        if kind in CI_KINDS:
            return None
        default = _default_evidence('deployed', source, env, record)
        return _build_evidence(
            stage, source, record, entry, default, ('deployed_at', 'deployment_at'))
    if stage == 'dev_accepted':
        if status not in ACCEPT_CONFIRMED_STATUSES:
            return None
        if kind in CI_KINDS or entry.get('ci_only') is True or record.get('ci_only') is True:
            return None
        if not _is_dev_environment(env):
            return None
        default = _default_evidence('dev_accepted', source, env, record)
        return _build_evidence(
            stage, source, record, entry, default, ('accepted_at', 'acceptance_at'))
    return None


def _record_stage_evidence(record, source, allowed_sources):
    evidence = []
    kind = _norm_token(record.get('kind') or record.get('type'))

    stages = record.get('stages')
    if isinstance(stages, dict):
        for raw_stage, value in stages.items():
            stage = _norm_token(raw_stage)
            if stage not in STAGES:
                continue
            entries = value if isinstance(value, list) else [value]
            for entry in entries[:MAX_EVIDENCE_PER_STAGE]:
                built = _explicit_stage_evidence(
                    stage, entry, record, source, allowed_sources)
                if built is not None:
                    evidence.append(built)

    raw_evidence = record.get('evidence')
    if isinstance(raw_evidence, list):
        for entry in raw_evidence[:MAX_EVIDENCE_PER_STAGE]:
            if not isinstance(entry, dict):
                continue
            stage = _norm_token(entry.get('stage'))
            if stage not in STAGES:
                entry_kind = _norm_token(entry.get('kind') or entry.get('type'))
                if entry_kind in MERGE_KINDS:
                    stage = 'merged'
                elif entry_kind in DEPLOY_KINDS:
                    stage = 'deployed'
                elif entry_kind in ACCEPT_KINDS:
                    stage = 'dev_accepted'
                else:
                    continue
            built = _explicit_stage_evidence(
                stage, entry, record, source, allowed_sources)
            if built is not None:
                evidence.append(built)

    # Typed single-record forms.
    state = _norm_token(record.get('state'))
    status = _norm_token(record.get('status'))
    deploy_status = _norm_token(
        record.get('deployment_status') or record.get('deploy_status'))
    accept_status = _norm_token(
        record.get('acceptance_status') or record.get('acceptance_state'))
    merged_flag = record.get('merged') is True
    merged_at = _opt_text(record.get('merged_at'), MAX_TIMESTAMP)
    merge_commit = _opt_text(
        record.get('merge_commit_sha') or record.get('merge_commit')
        or record.get('merge_sha') or record.get('sha'), 80)

    explicit_non_merged = (
        (bool(state) and state not in MERGED_STATES)
        or record.get('merged') is False
    )
    typed_merge_confirmed = (
        state in MERGED_STATES
        or (not state and (
            merged_flag
            or (kind in MERGE_KINDS and bool(merged_at or merge_commit))))
    )
    if (source == 'gitlab' and kind not in CI_KINDS
            and not explicit_non_merged
            and (kind in MERGE_KINDS or state in MERGED_STATES or merged_flag)
            and typed_merge_confirmed):
        default = _default_evidence('merged', source, record.get('environment'), record)
        built = _build_evidence(
            'merged', source, record, None, default, ('merged_at',))
        if built is not None:
            evidence.append(built)

    if kind in DEPLOY_KINDS and kind not in CI_KINDS:
        effective_status = deploy_status or status or state
        if (effective_status not in FAILED_STATUSES
                and (effective_status in DEPLOY_CONFIRMED_STATUSES
                     or record.get('deployed') is True)):
            default = _default_evidence('deployed', source, record.get('environment'), record)
            built = _build_evidence(
                'deployed', source, record, None, default,
                ('deployed_at', 'deployment_at'))
            if built is not None:
                evidence.append(built)

    if kind in ACCEPT_KINDS and kind not in CI_KINDS:
        effective_status = accept_status or status or state
        if (effective_status in ACCEPT_CONFIRMED_STATUSES
                and not record.get('ci_only')
                and _is_dev_environment(record.get('environment'))):
            default = _default_evidence(
                'dev_accepted', source, record.get('environment'), record)
            built = _build_evidence(
                'dev_accepted', source, record, None, default,
                ('accepted_at', 'acceptance_at'))
            if built is not None:
                evidence.append(built)

    # Deduplicate deterministic evidence per stage/source/reference.
    deduped = []
    seen = set()
    for item in evidence:
        marker = (item.get('stage'), item.get('source'), item.get('reference'))
        if marker in seen:
            continue
        seen.add(marker)
        deduped.append(item)
        if len(deduped) >= MAX_EVIDENCE_PER_STAGE * len(STAGES):
            break
    return deduped


def _extract_blockers(record, source, owners, reference):
    blockers = []
    raw_values = []
    for key in ('blocker', 'next_blocker'):
        if key in record:
            raw_values.append(record.get(key))
    if isinstance(record.get('blockers'), list):
        raw_values.extend(record.get('blockers')[:MAX_BLOCKERS])
    record_owner = owners[0] if owners else None
    for raw in raw_values[:MAX_BLOCKERS]:
        description = None
        owner = None
        kind = None
        ref = reference
        if isinstance(raw, str):
            description = _opt_text(raw, MAX_TEXT)
        elif isinstance(raw, dict):
            for key in ('description', 'text', 'summary', 'reason', 'message'):
                description = _opt_text(raw.get(key), MAX_TEXT)
                if description:
                    break
            owner = _owner_from_value(raw.get('owner'))
            if owner is None:
                owner = _owner_from_value(raw.get('assignee'))
            kind = _norm_token(raw.get('kind') or raw.get('type'))
            ref = _reference_from(record, raw) or reference
        if not description:
            continue
        if owner is None:
            owner = _owner_from_value(record.get('blocker_owner')) or record_owner
        entry = {
            'description': description,
            'owner': owner,
            'source': source,
            'reference': ref,
            'kind': kind or 'explicit',
            'derived': False,
        }
        blockers.append(entry)
        if len(blockers) >= MAX_BLOCKERS:
            break
    return blockers


def _derived_blocker(stages_confirmed):
    if stages_confirmed.get('dev_accepted'):
        return None
    if not stages_confirmed.get('merged'):
        return {
            'description': 'No merged evidence from an approved GitLab reference; verify merge status.',
            'owner': None, 'source': 'derived', 'reference': None,
            'kind': 'missing_merge_evidence', 'derived': True,
        }
    if not stages_confirmed.get('deployed'):
        return {
            'description': 'Merged work has no deployment evidence; verify deployment before DEV acceptance.',
            'owner': None, 'source': 'derived', 'reference': None,
            'kind': 'missing_deployment_evidence', 'derived': True,
        }
    return {
        'description': (
            'No DEV acceptance evidence from an approved source; merged/deployed status '
            'and CI alone do not establish acceptance.'
        ),
        'owner': None, 'source': 'derived', 'reference': None,
        'kind': 'missing_dev_acceptance_evidence', 'derived': True,
    }


def _item_status(stages_confirmed):
    if stages_confirmed.get('dev_accepted'):
        return 'dev_accepted'
    if stages_confirmed.get('deployed'):
        return 'deployed_not_dev_accepted'
    if stages_confirmed.get('merged'):
        return 'merged_not_dev_accepted'
    return 'unknown'


def _recommendation_text(item_id, stages_confirmed):
    if stages_confirmed.get('dev_accepted'):
        return (
            f'{item_id}: DEV acceptance evidence is recorded; review the cited evidence before launch '
            'and keep recommendations separate from any deployment action.'
        )
    if stages_confirmed.get('deployed'):
        return (
            f'{item_id}: Deployment is evidenced but DEV acceptance is not; obtain explicit DEV acceptance '
            'evidence from an approved source. CI or deployment success alone is not acceptance.'
        )
    if stages_confirmed.get('merged'):
        return (
            f'{item_id}: Work is merged but DEV acceptance is not evidenced; verify deployment and obtain '
            'explicit DEV acceptance evidence before launch.'
        )
    return (
        f'{item_id}: No launch stage is evidenced yet; verify merged, deployed, and DEV acceptance evidence '
        'separately from approved sources.'
    )


def _build_item(item_id, project, records):
    title = None
    owners = []
    sources = set()
    explicit_blockers = []
    evidence_by_stage = {stage: [] for stage in STAGES}
    seen_evidence = {stage: set() for stage in STAGES}

    for record, source, allowed_sources in records:
        sources.add(source)
        if title is None:
            for key in ('title', 'name', 'summary'):
                candidate = _opt_text(record.get(key), MAX_TITLE)
                if candidate:
                    title = candidate
                    break
        record_owners = _extract_owners(record)
        for owner in record_owners:
            if owner not in owners:
                owners.append(owner)
                if len(owners) >= MAX_OWNERS:
                    break
        reference = _reference_from(record)
        explicit_blockers.extend(
            _extract_blockers(record, source, record_owners, reference))
        for item in _record_stage_evidence(record, source, allowed_sources):
            stage = item['stage']
            marker = (item.get('source'), item.get('reference'))
            if marker in seen_evidence.get(stage, set()):
                continue
            if len(evidence_by_stage[stage]) >= MAX_EVIDENCE_PER_STAGE:
                continue
            seen_evidence[stage].add(marker)
            evidence_by_stage[stage].append(item)

    stages_confirmed = {
        stage: bool(evidence_by_stage[stage]) for stage in STAGES
    }
    stages = {
        stage: {
            'status': 'confirmed' if stages_confirmed[stage] else 'unknown',
            'evidence': evidence_by_stage[stage],
        }
        for stage in STAGES
    }
    explicit_blockers = explicit_blockers[:MAX_BLOCKERS]
    next_blocker = explicit_blockers[0] if explicit_blockers else _derived_blocker(
        stages_confirmed)
    blocked = next_blocker is not None
    recommendation_text = _recommendation_text(item_id, stages_confirmed)
    ordered_sources = [source for source in APPROVED_SOURCES if source in sources]
    return {
        'item_id': item_id,
        'project': project,
        'title': title or item_id,
        'owner': owners[0] if owners else None,
        'owners': owners,
        'sources': ordered_sources,
        'merged': stages_confirmed['merged'],
        'deployed': stages_confirmed['deployed'],
        'dev_accepted': stages_confirmed['dev_accepted'],
        'accepted': stages_confirmed['dev_accepted'],
        'ready': stages_confirmed['dev_accepted'],
        'status': _item_status(stages_confirmed),
        'stages': stages,
        'blocker': next_blocker['description'] if next_blocker else None,
        'blockers': explicit_blockers,
        'next_blocker': next_blocker,
        'blocked': blocked,
        'recommendation': {
            'text': recommendation_text,
            'auto_applied': False,
            'requires_approval': True,
        },
        'evidence_count': sum(len(evidence_by_stage[stage]) for stage in STAGES),
    }


# --------------------------------------------------------------------------------------
# Public tool
# --------------------------------------------------------------------------------------

def generate_gymtrack_launch_brief(
    bot: str,
    project: str = 'gymtrack',
    source: str = '',
) -> dict:
    """Generate a read-only GymTrack launch-readiness brief from approved references.

    Enforces existing Hub bot/tier/source policy before reading any store, accepts
    references only from approved GitLab, Notion, and EGA House sources, keeps
    merged/deployed/DEV-accepted evidence separate, and never mutates or deploys.
    """
    name = _validate_bot(bot)
    # Policy is checked before profile existence to avoid an existence oracle.
    w.authorize(name, 'read')
    project_name = _validate_project(project)
    requested_source = _validate_source_argument(source)
    allowed_sources = _allowed_sources_for(name, requested_source)
    profile_name, _home = b._profile_home(name)
    allowed_set = set(allowed_sources)

    references, store_meta = _load_store()
    generated_at = w.now()
    items = []
    truncated_items = False
    total_items = 0
    source_usage = {source_name: 0 for source_name in allowed_sources}

    if references is None:
        sources = [
            {
                'name': source_name,
                'kind': 'approved-reference-source',
                'approved': True,
                'read_only': True,
                'available': False,
                'references_used': 0,
            }
            for source_name in allowed_sources
        ]
    else:
        groups = {}
        order = []
        for raw in references:
            if not isinstance(raw, dict):
                continue
            source_name = _norm_source(raw.get('source'))
            if source_name is None or source_name not in allowed_set:
                continue
            raw_project = raw.get('project')
            if (not isinstance(raw_project, str)
                    or raw_project.strip().lower() != project_name):
                continue
            item_id = _id_value(
                raw.get('item_id') or raw.get('work_id')
                or raw.get('key') or raw.get('id'))
            if not item_id:
                continue
            if item_id not in groups:
                groups[item_id] = []
                order.append(item_id)
            groups[item_id].append((raw, source_name, allowed_set))
            source_usage[source_name] = source_usage.get(source_name, 0) + 1

        total_items = len(order)
        if total_items > MAX_ITEMS:
            truncated_items = True
        for item_id in sorted(order)[:MAX_ITEMS]:
            items.append(_build_item(item_id, project_name, groups[item_id]))

        sources = [
            {
                'name': source_name,
                'kind': 'approved-reference-source',
                'approved': True,
                'read_only': True,
                'available': True,
                'references_used': source_usage.get(source_name, 0),
            }
            for source_name in allowed_sources
        ]

    summary_by_stage = {
        stage: sum(1 for item in items if item[stage])
        for stage in STAGES
    }
    summary = {
        'items_total': total_items,
        'items_returned': len(items),
        'truncated': bool(truncated_items or store_meta.get('truncated')),
        'by_stage': summary_by_stage,
        'merged_not_accepted': sum(
            1 for item in items if item['merged'] and not item['dev_accepted']),
        'deployed_not_accepted': sum(
            1 for item in items if item['deployed'] and not item['dev_accepted']),
        'ready': sum(1 for item in items if item['ready']),
        'unknown': sum(1 for item in items if item['status'] == 'unknown'),
        'read_only': True,
        'actions_applied': 0,
    }
    recommendations = [
        {
            'item_id': item['item_id'],
            'text': item['recommendation']['text'],
            'auto_applied': False,
            'requires_approval': True,
            'sources': list(item['sources']),
        }
        for item in items
    ]
    if references is None:
        status = 'unavailable'
    elif not items:
        status = 'empty'
    else:
        status = 'ok'
    notes = list(NOTES)
    store_public = {
        'name': store_meta.get('name', STORE_NAME),
        'available': bool(store_meta.get('available')),
        'read_only': True,
    }
    if not store_meta.get('available'):
        reason = _clean(store_meta.get('reason'), MAX_TEXT)
        if reason:
            store_public['reason'] = reason
    return {
        'report_version': REPORT_VERSION,
        'generated_at': generated_at,
        'observed_at': generated_at,
        'read_only': True,
        'applied': False,
        'actions_applied': False,
        'recommendations_applied': False,
        'policy_enforced': True,
        'mode': 'gymtrack_launch_readiness',
        'status': status,
        'bot': profile_name,
        'scope': {
            'bot': profile_name,
            'project': project_name,
            'source': requested_source or 'all_allowed',
            'sources': list(allowed_sources),
        },
        'store': store_public,
        'items': items,
        'summary': summary,
        'recommendations': recommendations,
        'sources': sources,
        'notes': notes,
    }
