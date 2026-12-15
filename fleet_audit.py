"""Read-only fleet audit report for Hermes Bot Hub.

Aggregates stale and paused jobs, missing delivery receipts, broad MCP connector
scope, and high-token runs for policy-visible bots. Every finding includes
bounded redacted evidence, linked read-only source descriptors, confidence, and
a recommendation that is explicitly not applied. This module never writes
profiles, audit records, databases, sidecars, locks, or policy files, and never
calls network, model, or mutating helpers.
"""
from datetime import datetime, timezone
import fnmatch
import hashlib
import json
import math
import re

import wave1 as w
import wave5
import mcp_connectors
import usage_attribution

b = None

REPORT_VERSION = '1.0'
CATEGORIES = (
    'stale_job',
    'paused_job',
    'missing_delivery_receipt',
    'broad_connector_scope',
    'high_token_run',
)
SEVERITIES = ('info', 'warning', 'high')
CONFIDENCES = ('high', 'medium', 'low')

CRON_SOURCE = getattr(usage_attribution, 'CRON_SOURCE', 'cron/usage_audit.jsonl')
SESSION_SOURCE = getattr(usage_attribution, 'SESSION_SOURCE', 'state.db:sessions')
SMU_SOURCE = getattr(usage_attribution, 'SMU_SOURCE', 'state.db:session_model_usage')
OPS_SOURCE = getattr(usage_attribution, 'OPS_SOURCE', 'operations.db:operations')

SOURCE_DEFS = {
    CRON_SOURCE: {
        'name': CRON_SOURCE, 'kind': 'profile-jsonl', 'path': 'cron/usage_audit.jsonl',
    },
    SESSION_SOURCE: {
        'name': SESSION_SOURCE, 'kind': 'profile-sqlite', 'path': 'state.db',
        'table': 'sessions',
    },
    SMU_SOURCE: {
        'name': SMU_SOURCE, 'kind': 'profile-sqlite', 'path': 'state.db',
        'table': 'session_model_usage',
    },
    OPS_SOURCE: {
        'name': OPS_SOURCE, 'kind': 'hub-sqlite', 'path': 'operations.db',
        'table': 'operations',
    },
}

ACTION_HINTS = {
    'stale_job': ('job', 'cron', 'deliver', 'schedule', 'ticker'),
    'paused_job': ('job', 'cron', 'deliver', 'schedule', 'ticker'),
    'missing_delivery_receipt': ('job', 'cron', 'deliver', 'schedule', 'ticker'),
    'broad_connector_scope': ('mcp', 'connector'),
    'high_token_run': ('run', 'budget', 'usage', 'context', 'goal'),
}

MAX_TOKEN_COUNTER = 2 ** 63 - 1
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
)

CONFIDENCE_POLICY = {
    'high': 'Direct explicit evidence from a readable source (missed/due flag, explicit delivery status, '
            'unrestricted enabled connector, or measured token counter).',
    'medium': 'Inferred from threshold or partial evidence (old last_run_at only, wildcard or over-threshold '
              'connector scope, or last_run_at without an execution ledger row).',
    'low': 'Reserved for weak indirect evidence; supported findings do not use low confidence.',
}

NOTES = [
    'Read-only report from existing local profile files and read-only SQLite stores; no profile writes, '
    'audit writes, database creation, network calls, model invocations, policy changes, or recommendation '
    'application occurred.',
    'Stale jobs are enabled jobs flagged missed, with next_run_at in the past, or with last_run_at older than '
    'stale_after_seconds. Paused jobs (enabled false or state paused) are reported separately, never as stale.',
    'High-token findings require a measured total_tokens counter at or above high_token_threshold; token '
    'values are never estimated or fabricated. Cache counters are reported separately and not added to total.',
    'Broad connector findings cover enabled MCP connectors with unrestricted/unverified scope, empty or '
    'wildcard include patterns, unverified tool surface, or enumerated tools above max_connector_tools.',
    'Linked receipts are redacted audit records matched by evidence identifiers or category action names, '
    'bounded to 10 per finding; sources are read-only locators with record identifiers.',
]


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


def _clean(value, limit=300):
    """Redacted, printable, whitespace-normalized, bounded text."""
    if value is None:
        return ''
    if not isinstance(value, str):
        if isinstance(value, (dict, list, tuple, set)):
            try:
                value = json.dumps(w.redact(value), ensure_ascii=True, sort_keys=True, default=str)
            except (TypeError, ValueError, RecursionError):
                value = ''
        else:
            try:
                value = str(value)
            except (TypeError, ValueError, RecursionError):
                value = ''
    cap = max(limit * 4, 1024)
    if len(value) > cap:
        value = value[:cap]
    text = _redact_text(value)
    text = ''.join(ch if ch.isprintable() else ' ' for ch in text)
    text = ' '.join(text.split())
    return text[:limit]


def _bounded(value, depth=0, limit=300, max_items=50):
    if depth > 4:
        return '[TRUNCATED]'
    if isinstance(value, dict):
        out = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= max_items:
                out['truncated'] = True
                break
            clean_key = _clean(key, 64) or f'key_{index}'
            if clean_key in out:
                continue
            out[clean_key] = _bounded(item, depth + 1, limit, max_items)
        return out
    if isinstance(value, (list, tuple, set)):
        values = list(value)
        out = [_bounded(item, depth + 1, limit, max_items) for item in values[:max_items]]
        if len(values) > max_items:
            out.append('[TRUNCATED]')
        return out
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value if abs(value) <= MAX_TOKEN_COUNTER else '[TRUNCATED]'
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    return _clean(value, limit)


def _safe_error(exc):
    try:
        message = str(exc)
    except (TypeError, ValueError, RecursionError):
        message = ''
    return _clean(message, 300) or type(exc).__name__


def _id_value(value):
    if value is None:
        return None
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        cleaned = _clean(value, 128)
        return cleaned or None
    if isinstance(value, (dict, list, tuple, set)):
        return _clean(value, 128) or None
    return _clean(str(value), 128) or None


def _timestamp_value(value):
    if value is None:
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, int) or (isinstance(value, float) and math.isfinite(value)):
        return value
    if isinstance(value, str):
        return _clean(value, 64) or None
    return _clean(value, 64) or None


def _finding_id(category, bot, key):
    raw = '|'.join((category, bot, str(key)))
    return hashlib.sha256(raw.encode('utf-8', 'surrogateescape')).hexdigest()[:16]


def _source_descriptor(name, kind, bot, **fields):
    entry = {
        'name': _clean(name, 128),
        'kind': _clean(kind, 64),
        'bot': _clean(bot, 128),
    }
    for key, value in fields.items():
        if value is None:
            continue
        if isinstance(value, str):
            value = _clean(value, 128)
        entry[key] = value
    return entry


def _job_source(bot, job_id, job_name, execution_id=None):
    fields = {
        'path': 'cron/jobs.json',
        'job_id': job_id,
        'job_name': job_name or None,
        'record': f'job_id={job_id}' if job_id else (f'job_name={job_name}' if job_name else None),
    }
    return _source_descriptor('cron/jobs.json', 'profile-jsonl', bot, **fields)


def _ledger_source(bot, kind_name, filename, table, job_id, job_name, execution_id=None):
    fields = {
        'path': filename,
        'table': table,
        'job_id': job_id,
        'job_name': job_name or None,
        'execution_id': execution_id,
        'record': (
            f'execution_id={execution_id}' if execution_id
            else (f'job_id={job_id}' if job_id else (f'job_name={job_name}' if job_name else None))
        ),
    }
    return _source_descriptor(kind_name, 'profile-sqlite', bot, **fields)


def _safe_receipt(row):
    if not isinstance(row, dict):
        return None
    try:
        redacted = w.redact(row)
    except (TypeError, ValueError, RecursionError):
        redacted = {}
    out = {}
    for key in (
        'ts', 'actor', 'bot', 'action', 'tier', 'revision',
        'before_hash', 'after_hash', 'outcome', 'error',
    ):
        if key not in redacted:
            continue
        value = redacted[key]
        out[key] = _bounded(value, limit=300 if key == 'error' else 128)
    return out


def _match_receipts(raw_receipts, identifiers, category):
    if not raw_receipts:
        return []
    idents = []
    for value in identifiers:
        if value is None:
            continue
        text = str(value).strip().lower()
        if len(text) >= 2:
            idents.append(text)
    hints = ACTION_HINTS.get(category, ())
    matched = []
    for row in raw_receipts:
        if not isinstance(row, dict):
            continue
        try:
            blob = json.dumps(row, ensure_ascii=True, sort_keys=True, default=str).lower()
        except (TypeError, ValueError, RecursionError):
            blob = ''
        action = str(row.get('action') or '').lower()
        if any(ident in blob for ident in idents) or any(hint in action for hint in hints):
            safe = _safe_receipt(row)
            if safe:
                matched.append(safe)
    return matched[-10:]


def _is_paused(job):
    return job.get('enabled', True) is False or job.get('state') == 'paused'


def _job_key(job, index):
    jid = _id_value(job.get('id'))
    if jid:
        return jid
    name = _clean(job.get('name'), 128)
    if name:
        return 'name:' + name
    return f'index:{index}'


def _latest_execution_ids(home):
    """Best-effort read-only locator map of latest execution_id per job_id."""
    try:
        rows = w.ledger(home, 'executions.db', 'executions')
    except Exception:
        return {}
    grouped = {}
    for row in rows:
        if not isinstance(row, dict) or row.get('job_id') is None:
            continue
        grouped.setdefault(str(row.get('job_id')), []).append(row)
    latest = {}
    for job_key, history in grouped.items():
        history.sort(key=lambda item: str(item.get('claimed_at', '')))
        latest[job_key] = history[-1]
    return latest


def _job_findings(bot, home, jobs, stale_after_seconds, now_ts, raw_receipts):
    findings = []
    latest_executions = None

    def execution_row(job):
        nonlocal latest_executions
        jid = job.get('id')
        if jid is None:
            return {}
        if latest_executions is None:
            latest_executions = _latest_execution_ids(home)
        return latest_executions.get(str(jid)) or {}

    for index, job in enumerate(jobs):
        if not isinstance(job, dict):
            continue
        job_id = _id_value(job.get('id'))
        job_name = _clean(job.get('name'), 128) or None
        job_key = _job_key(job, index)
        state = _clean(job.get('state'), 64) or 'unknown'
        execution_status = _clean(job.get('execution_status'), 64) or 'unknown'
        delivery_status = _clean(job.get('delivery_status'), 64) or 'unknown'
        missed = bool(job.get('missed'))
        next_run_at = _timestamp_value(job.get('next_run_at'))
        last_run_at = _timestamp_value(job.get('last_run_at'))
        paused = _is_paused(job)

        if paused:
            evidence = {
                'job_id': job_id,
                'name': job_name,
                'job_name': job_name,
                'state': state,
                'enabled': False if job.get('enabled') is False else bool(job.get('enabled', True)),
                'last_run_at': last_run_at,
                'next_run_at': next_run_at,
                'execution_status': execution_status,
            }
            sources = [_job_source(bot, job_id, job_name)]
            linked = _match_receipts(raw_receipts, (job_id, job_name), 'paused_job')
            findings.append({
                'finding_id': _finding_id('paused_job', bot, job_key),
                'bot': bot,
                'category': 'paused_job',
                'severity': 'info',
                'confidence': 'high',
                'confidence_reason': 'Paused state is explicit in cron/jobs.json.',
                'title': _clean(
                    f"Paused job: {job_name or job_id or job_key}", 160),
                'summary': _clean(
                    f"Job {job_id or job_name or job_key} is paused (enabled={evidence['enabled']}, "
                    f"state={state}); last_run_at={last_run_at or 'unknown'}.",
                    300),
                'evidence': _bounded(evidence),
                'sources': sources,
                'linked_receipts': linked,
                'recommendation': {
                    'text': 'Confirm whether this pause is intentional; resume the job or archive it through '
                            'a separately approved operate workflow. No change was applied.',
                    'action': 'review_paused_job',
                    'auto_applied': False,
                    'requires_approval': True,
                },
            })
            continue

        next_epoch = w.epoch(job.get('next_run_at'))
        last_epoch = w.epoch(job.get('last_run_at'))
        overdue = next_epoch is not None and next_epoch < now_ts
        old_run = last_epoch is not None and (now_ts - last_epoch) > stale_after_seconds
        if missed or overdue or old_run:
            reasons = []
            if missed:
                reasons.append('missed')
            if overdue:
                reasons.append('overdue_next_run')
            if old_run:
                reasons.append('last_run_older_than_threshold')
            confidence = 'high' if (missed or overdue) else 'medium'
            confidence_reason = (
                'Scheduler marks the enabled job missed or its next_run_at is in the past.'
                if confidence == 'high' else
                'Enabled job last_run_at is older than stale_after_seconds without a missed/due flag.'
            )
            evidence = {
                'job_id': job_id,
                'name': job_name,
                'job_name': job_name,
                'state': state,
                'enabled': True,
                'missed': missed,
                'next_run_at': next_run_at,
                'last_run_at': last_run_at,
                'execution_status': execution_status,
                'stale_after_seconds': stale_after_seconds,
                'reasons': reasons,
            }
            if last_epoch is not None:
                evidence['last_run_age_seconds'] = round(now_ts - last_epoch, 2)
            sources = [
                _job_source(bot, job_id, job_name),
                _ledger_source(bot, 'cron/executions.db', 'cron/executions.db', 'executions',
                               job_id, job_name, _id_value(execution_row(job).get('id'))),
            ]
            linked = _match_receipts(raw_receipts, (job_id, job_name), 'stale_job')
            reason_text = ', '.join(reasons)
            findings.append({
                'finding_id': _finding_id('stale_job', bot, job_key),
                'bot': bot,
                'category': 'stale_job',
                'severity': 'warning',
                'confidence': confidence,
                'confidence_reason': confidence_reason,
                'title': _clean(f"Stale enabled job: {job_name or job_id or job_key}", 160),
                'summary': _clean(
                    f"Enabled job {job_id or job_name or job_key} is stale ({reason_text}); "
                    f"execution_status={execution_status}, next_run_at={next_run_at or 'unknown'}, "
                    f"last_run_at={last_run_at or 'unknown'}.",
                    300),
                'evidence': _bounded(evidence),
                'sources': sources,
                'linked_receipts': linked,
                'recommendation': {
                    'text': 'Review the job schedule, ticker heartbeat, and recent execution receipts before '
                            'resuming or re-running it. No change was applied.',
                    'action': 'review_stale_job',
                    'auto_applied': False,
                    'requires_approval': True,
                },
            })

        if delivery_status in ('unverified', 'unknown', 'pending'):
            exec_known = execution_status not in ('unknown', '', 'none')
            had_run = bool(job.get('last_run_at')) or bool(job.get('last_successful_execution_at'))
            if exec_known or had_run:
                exec_row = execution_row(job)
                execution_id = _id_value(exec_row.get('id'))
                raw_error = job.get('last_delivery_error')
                if isinstance(raw_error, str):
                    last_error = _clean(raw_error, 300) or None
                elif raw_error:
                    last_error = _bounded(raw_error, limit=300)
                else:
                    last_error = None
                confidence = 'high' if exec_known else 'medium'
                confidence_reason = (
                    'Execution evidence exists and delivery status is explicitly missing/unverified/pending.'
                    if confidence == 'high' else
                    'Job has last_run evidence but no readable execution ledger row; delivery receipt is absent.'
                )
                evidence = {
                    'job_id': job_id,
                    'name': job_name,
                    'job_name': job_name,
                    'execution_status': execution_status,
                    'delivery_status': delivery_status,
                    'execution_id': execution_id,
                    'last_delivery_error': last_error,
                    'last_run_at': last_run_at,
                }
                sources = [
                    _job_source(bot, job_id, job_name, execution_id),
                    _ledger_source(bot, 'cron/executions.db', 'cron/executions.db', 'executions',
                                   job_id, job_name, execution_id),
                    _ledger_source(bot, 'cron/deliveries.db', 'cron/deliveries.db', 'deliveries',
                                   job_id, job_name, execution_id),
                ]
                linked = _match_receipts(
                    raw_receipts, (job_id, job_name, execution_id), 'missing_delivery_receipt')
                findings.append({
                    'finding_id': _finding_id('missing_delivery_receipt', bot, job_key),
                    'bot': bot,
                    'category': 'missing_delivery_receipt',
                    'severity': 'warning',
                    'confidence': confidence,
                    'confidence_reason': confidence_reason,
                    'title': _clean(
                        f"Missing delivery receipt: {job_name or job_id or job_key}", 160),
                    'summary': _clean(
                        f"Job {job_id or job_name or job_key} has execution_status={execution_status} "
                        f"and delivery_status={delivery_status}; no verified delivery receipt was found.",
                        300),
                    'evidence': _bounded(evidence),
                    'sources': sources,
                    'linked_receipts': linked,
                    'recommendation': {
                        'text': 'Inspect the delivery ledger, reconcile with a delivery canary, and retry the '
                                'delivery through a separately approved operate workflow if needed. No change '
                                'was applied.',
                        'action': 'review_delivery_receipt',
                        'auto_applied': False,
                        'requires_approval': True,
                    },
                })
    return findings


def _is_universal_pattern(pattern):
    return (isinstance(pattern, str) and '*' in pattern
            and bool(pattern) and all(char in '*/' for char in pattern))


def _has_wildcard(pattern):
    return isinstance(pattern, str) and any(mark in pattern for mark in ('*', '?', '['))


def _enumerated_tools(include, exclude):
    if not include:
        return None
    if any(_has_wildcard(pattern) for pattern in include):
        return None
    names = []
    for name in include:
        if any(fnmatch.fnmatchcase(name, pattern) for pattern in exclude):
            continue
        if name not in names:
            names.append(name)
    return sorted(names)


def _string_list(value, limit=None):
    if not isinstance(value, list):
        return []
    items = value if limit is None else value[:limit]
    return [item for item in items if isinstance(item, str)]


def _connector_findings(bot, connector_result, max_connector_tools, raw_receipts):
    findings = []
    if not isinstance(connector_result, dict):
        return findings
    connectors = connector_result.get('connectors')
    if not isinstance(connectors, list):
        connectors = []
    revision_default = connector_result.get('config_revision') or connector_result.get('revision') or ''
    for index, conn in enumerate(connectors):
        if not isinstance(conn, dict):
            continue
        declared = conn.get('declared_surface') if isinstance(conn.get('declared_surface'), dict) else {}
        enabled = conn.get('enabled', declared.get('enabled', False))
        if not bool(enabled):
            continue
        tools_filter = conn.get('tools_filter') if isinstance(conn.get('tools_filter'), dict) else None
        if tools_filter is None:
            tools_filter = declared.get('tools_filter') if isinstance(declared.get('tools_filter'), dict) else {}
        include = _string_list(tools_filter.get('include'))
        exclude = _string_list(tools_filter.get('exclude'))
        restricted = conn.get('restricted')
        if not isinstance(restricted, bool):
            restricted = declared.get('restricted')
        if not isinstance(restricted, bool):
            restricted = bool(include) and not any(_is_universal_pattern(item) for item in include)
        exposure = declared.get('exposure') or ('scoped' if restricted else 'unrestricted_or_unverified')
        enumerated = _enumerated_tools(include, exclude)
        raw_enumerated = conn.get('enumerated_tools')
        if isinstance(raw_enumerated, list):
            enumerated = sorted({item for item in raw_enumerated if isinstance(item, str)})
        enum_count = len(enumerated) if enumerated is not None else None
        tool_surface = declared.get('tool_surface') or (
            'enumerated' if enum_count is not None else 'unverified')

        reasons = []
        if exposure == 'unrestricted_or_unverified':
            reasons.append('exposure_unrestricted_or_unverified')
        if restricted is False:
            reasons.append('not_restricted')
        if not include:
            reasons.append('empty_include')
        if any(_is_universal_pattern(item) for item in include):
            reasons.append('universal_include')
        if any(_has_wildcard(item) for item in include):
            reasons.append('wildcard_include')
        if tool_surface == 'unverified':
            reasons.append('tool_surface_unverified')
        if enum_count is not None and enum_count > max_connector_tools:
            reasons.append('enumerated_tools_over_threshold')
        reasons = list(dict.fromkeys(reasons))
        if not reasons:
            continue

        unrestricted = (
            not include
            or restricted is False
            or exposure == 'unrestricted_or_unverified'
            or any(_is_universal_pattern(item) for item in include)
        )
        confidence = 'high' if unrestricted else 'medium'
        confidence_reason = (
            'Enabled connector lacks a scoped tools.include allowlist or reports unrestricted/unverified exposure.'
            if confidence == 'high' else
            'Connector has a wildcard/unverified tool surface or enumerated tools above max_connector_tools.'
        )
        severity = 'high' if unrestricted else 'warning'
        server_name = _clean(conn.get('server_name') or f'connector_{index}', 64)
        config_revision = _clean(
            str(conn.get('config_revision') or revision_default), 128) or None
        raw_platforms = conn.get('platform_membership') or declared.get('platform_membership') or []
        platform_membership = [
            _clean(item, 64) for item in _string_list(raw_platforms, 50)
        ]
        raw_credentials = conn.get('credential_ref_names') or declared.get('credential_ref_names') or []
        credential_ref_names = [
            _clean(item, 64) for item in _string_list(raw_credentials, 50)
        ]
        include_safe = [_clean(item, 128) for item in include[:50]]
        exclude_safe = [_clean(item, 128) for item in exclude[:50]]
        evidence = {
            'server_name': server_name,
            'transport_type': _clean(
                conn.get('transport_type') or declared.get('transport_type') or '', 32),
            'enabled': True,
            'restricted': restricted,
            'exposure': _clean(exposure, 64),
            'include_patterns': include_safe,
            'exclude_patterns': exclude_safe,
            'include_count': len(include),
            'exclude_count': len(exclude),
            'tools_filter': {'include': include_safe, 'exclude': exclude_safe},
            'tool_surface': _clean(tool_surface, 32),
            'enumerated_tool_count': enum_count,
            'enumerated_tools': (
                [_clean(item, 128) for item in (enumerated or [])[:50]]
                if enumerated is not None else None
            ),
            'platform_membership': platform_membership,
            'credential_ref_names': credential_ref_names,
            'config_revision': config_revision,
            'max_connector_tools': max_connector_tools,
            'reasons': reasons,
        }
        sources = [
            _source_descriptor(
                'config.yaml:mcp_servers', 'profile-config', bot,
                path='config.yaml', table='mcp_servers', connector=server_name,
                server_name=server_name, config_revision=config_revision,
                record=f'connector={server_name}'),
        ]
        linked = _match_receipts(
            raw_receipts, (server_name, config_revision), 'broad_connector_scope')
        reason_text = ', '.join(reasons)
        findings.append({
            'finding_id': _finding_id('broad_connector_scope', bot, server_name),
            'bot': bot,
            'category': 'broad_connector_scope',
            'severity': severity,
            'confidence': confidence,
            'confidence_reason': confidence_reason,
            'title': _clean(f"Broad MCP connector scope: {server_name}", 160),
            'summary': _clean(
                f"Enabled MCP connector {server_name} has broad tool scope ({reason_text}); "
                f"tool_surface={tool_surface}, enumerated_tool_count={enum_count}.",
                300),
            'evidence': _bounded(evidence),
            'sources': sources,
            'linked_receipts': linked,
            'recommendation': {
                'text': 'Scope tools.include to an explicit allowlist and trim platform membership/tools, then '
                        'preview and apply the change through a separately approved operate workflow. No change '
                        'was applied.',
                'action': 'scope_connector_tools',
                'auto_applied': False,
                'requires_approval': True,
            },
        })
    return findings


def _measured_cache(raw_cache):
    if not isinstance(raw_cache, dict):
        return None
    out = {}
    for field in ('cache_read_tokens', 'cache_write_tokens', 'reasoning_tokens'):
        metric = raw_cache.get(field)
        if isinstance(metric, dict):
            value = metric.get('value')
            if (metric.get('status') == 'measured' and type(value) is int
                    and not isinstance(value, bool)
                    and 0 <= value <= MAX_TOKEN_COUNTER):
                out[field] = {'status': 'measured', 'value': value}
        elif (type(metric) is int and not isinstance(metric, bool)
              and 0 <= metric <= MAX_TOKEN_COUNTER):
            out[field] = {'status': 'measured', 'value': metric}
    return out or None


def _usage_source_descriptors(bot, entry, run_id, session_id, job_id):
    provenance = entry.get('provenance')
    names = []
    kinds = {}
    if isinstance(provenance, list):
        for item in provenance:
            if isinstance(item, str) and item.strip():
                names.append(item.strip())
            elif isinstance(item, dict):
                name = item.get('name') or item.get('source')
                if isinstance(name, str) and name.strip():
                    names.append(name.strip())
                    if isinstance(item.get('kind'), str):
                        kinds[name.strip()] = item['kind']
    elif isinstance(provenance, str) and provenance.strip():
        names.append(provenance.strip())
    if not names:
        source = entry.get('source')
        if isinstance(source, str) and (source in SOURCE_DEFS or source.endswith(('.jsonl', '.db'))):
            names.append(source)
        elif source == 'cron_usage_audit':
            names.append(CRON_SOURCE)
        elif source in ('session_store', 'session_ambiguous'):
            names.append(SESSION_SOURCE)
        elif source == 'dispatch_only':
            names.append(OPS_SOURCE)
        else:
            names.append('usage_attribution')

    descriptors = []
    seen = set()
    for raw_name in names:
        name = _clean(raw_name, 128)
        if not name or name in seen:
            continue
        seen.add(name)
        definition = SOURCE_DEFS.get(raw_name) or SOURCE_DEFS.get(name)
        if definition:
            kind = definition['kind']
            fields = {
                'run_id': run_id or None,
                'session_id': session_id or None,
                'job_id': job_id or None,
                'record': f'run_id={run_id}' if run_id else (
                    f'session_id={session_id}' if session_id else (
                        f'job_id={job_id}' if job_id else None)),
            }
            if definition.get('path'):
                fields['path'] = definition['path']
            if definition.get('table'):
                fields['table'] = definition['table']
            descriptors.append(_source_descriptor(name, kind, bot, **fields))
        else:
            kind = kinds.get(raw_name) or (
                'profile-jsonl' if name.endswith('.jsonl')
                else 'profile-sqlite' if name.endswith('.db')
                else 'profile-usage'
            )
            fields = {
                'path': name if name.endswith(('.jsonl', '.db')) else None,
                'run_id': run_id or None,
                'session_id': session_id or None,
                'job_id': job_id or None,
                'record': f'run_id={run_id}' if run_id else None,
            }
            descriptors.append(_source_descriptor(name, kind, bot, **fields))
    if not descriptors:
        descriptors.append(_source_descriptor(
            'usage_attribution', 'profile-usage', bot,
            run_id=run_id or None, session_id=session_id or None, job_id=job_id or None,
            record=f'run_id={run_id}' if run_id else None))
    return descriptors


def _high_token_findings(bot, attr, high_token_threshold, raw_receipts):
    findings = []
    if not isinstance(attr, dict):
        return findings
    by_run = attr.get('by_run')
    entries = []
    if isinstance(by_run, dict):
        for key, entry in by_run.items():
            if isinstance(entry, dict):
                entries.append((key, entry))
    elif isinstance(by_run, list):
        for entry in by_run:
            if isinstance(entry, dict):
                entries.append((entry.get('run_id'), entry))
    else:
        return findings
    entries.sort(key=lambda item: (
        str(item[1].get('run_id') or item[0] or ''),
        str(item[1].get('ts') or ''),
    ))
    for index, (key, entry) in enumerate(entries):
        usage = entry.get('usage')
        if not isinstance(usage, dict):
            continue
        metric = usage.get('total_tokens')
        status = None
        value = None
        if isinstance(metric, dict):
            status = metric.get('status')
            value = metric.get('value')
        elif type(metric) is int and not isinstance(metric, bool):
            status = 'measured'
            value = metric
        if (status != 'measured' or type(value) is not int
                or isinstance(value, bool) or value < 0
                or value > MAX_TOKEN_COUNTER):
            continue
        if value < high_token_threshold:
            continue
        run_id = _id_value(entry.get('run_id') or key)
        session_id = _id_value(entry.get('session_id'))
        job_id = _id_value(entry.get('job_id'))
        source = _clean(entry.get('source'), 64) or 'unknown'
        raw_models = entry.get('models')
        models = []
        if isinstance(raw_models, list):
            for item in raw_models[:20]:
                if isinstance(item, str) and item:
                    models.append(_clean(item, 128))
        elif isinstance(raw_models, str) and raw_models:
            models = [_clean(raw_models, 128)]
        cache = _measured_cache(entry.get('cache'))
        started_at = _timestamp_value(entry.get('started_at'))
        ended_at = _timestamp_value(entry.get('ended_at'))
        provenance = _bounded(entry.get('provenance'))
        evidence = {
            'run_id': run_id,
            'source': source,
            'job_id': job_id,
            'session_id': session_id,
            'models': models,
            'usage_status': 'measured',
            'total_tokens': value,
            'threshold': high_token_threshold,
            'high_token_threshold': high_token_threshold,
            'started_at': started_at,
            'ended_at': ended_at,
            'cache': cache,
            'cache_note': 'Cache counters are separate and not added to total_tokens.',
            'provenance': provenance,
        }
        if cache is not None:
            evidence['cache_separate'] = True
        try:
            digest_source = json.dumps(evidence, sort_keys=True, ensure_ascii=True, default=str)
        except (TypeError, ValueError, RecursionError):
            digest_source = str(evidence)
        evidence['evidence_digest'] = hashlib.sha256(
            digest_source.encode('utf-8', 'surrogateescape')).hexdigest()
        finding_key = run_id or (
            f"{source}:{session_id or job_id or index}")
        sources = _usage_source_descriptors(bot, entry, run_id, session_id, job_id)
        linked = _match_receipts(
            raw_receipts, (run_id, session_id, job_id), 'high_token_run')
        label = run_id or session_id or job_id or source or f'run_{index}'
        findings.append({
            'finding_id': _finding_id('high_token_run', bot, finding_key),
            'bot': bot,
            'category': 'high_token_run',
            'severity': 'warning',
            'confidence': 'high',
            'confidence_reason': 'total_tokens is a measured counter from usage attribution.',
            'title': _clean(f"High-token run: {label}", 160),
            'summary': _clean(
                f"Measured run {label} used {value} tokens, at or above the configured threshold "
                f"{high_token_threshold}.",
                300),
            'evidence': _bounded(evidence),
            'sources': sources,
            'linked_receipts': linked,
            'recommendation': {
                'text': 'Review the run context, model route, and prompts; audit loaded context and consider '
                        'a run budget or goal bounds before rerunning. No budget or configuration change was '
                        'applied.',
                'action': 'review_run_tokens',
                'auto_applied': False,
                'requires_approval': True,
            },
        })
    return findings


def _append_usage_source_checks(attr, checks, source_errors):
    provenance = attr.get('provenance') if isinstance(attr, dict) else None
    added = False
    if isinstance(provenance, list):
        for item in provenance:
            if not isinstance(item, dict):
                continue
            raw_name = item.get('name')
            if not isinstance(raw_name, str) or not raw_name.strip():
                continue
            name = _clean(raw_name, 128)
            if not name:
                continue
            definition = SOURCE_DEFS.get(raw_name) or SOURCE_DEFS.get(name)
            kind = _clean(item.get('kind') or (definition or {}).get('kind') or 'profile', 64)
            entry = {'name': name, 'kind': kind or 'profile'}
            if definition:
                if definition.get('path'):
                    entry['path'] = definition['path']
                if definition.get('table'):
                    entry['table'] = definition['table']
            available = item.get('available')
            present = item.get('present')
            if isinstance(available, bool):
                entry['available'] = available
            else:
                entry['available'] = bool(present) if isinstance(present, bool) else False
            reason = item.get('reason')
            if not entry['available'] and isinstance(reason, str) and reason.strip():
                safe_reason = _clean(reason, 300)
                entry['error'] = safe_reason
            checks.append(entry)
            added = True
            if present is True and entry['available'] is False:
                source_errors.append({
                    'source': name,
                    'error': _clean(item.get('reason') or 'Usage source unavailable', 300),
                })
    if not added:
        checks.append({
            'name': 'usage_attribution', 'kind': 'profile-usage', 'available': True,
        })


def _audit_bot(name, home, *, days, stale_after_seconds, high_token_threshold,
               max_connector_tools, now_ts):
    checks = []
    source_errors = []
    warnings = []
    findings = []
    groups_ok = {}
    raw_receipts = []

    try:
        if b.BASE.is_symlink() or (b.BASE / 'audit.jsonl').is_symlink():
            raise b.BridgeError('Refusing audit.jsonl: untrusted file')
        audit_result = w.get_audit_log(name, limit=100)
        if not isinstance(audit_result, dict) or not isinstance(audit_result.get('receipts'), list):
            raise ValueError('Unexpected audit log response')
        raw_receipts = audit_result.get('receipts') or []
        checks.append({
            'name': 'audit.jsonl', 'kind': 'hub-jsonl', 'path': 'audit.jsonl',
            'available': True,
        })
        groups_ok['audit'] = True
    except Exception as exc:
        error = _safe_error(exc)
        source_errors.append({'source': 'audit.jsonl', 'error': error})
        checks.append({
            'name': 'audit.jsonl', 'kind': 'hub-jsonl', 'path': 'audit.jsonl',
            'available': False, 'error': error,
        })
        groups_ok['audit'] = False

    try:
        jobs_result = w.list_bot_jobs(name)
        if not isinstance(jobs_result, dict):
            raise ValueError('Unexpected job listing response')
        jobs = jobs_result.get('jobs')
        if not isinstance(jobs, list):
            raise ValueError('Unexpected job listing response')
        checks.extend([
            {'name': 'cron/jobs.json', 'kind': 'profile-jsonl',
             'path': 'cron/jobs.json', 'available': True},
            {'name': 'cron/executions.db', 'kind': 'profile-sqlite',
             'path': 'cron/executions.db', 'table': 'executions', 'available': True},
            {'name': 'cron/deliveries.db', 'kind': 'profile-sqlite',
             'path': 'cron/deliveries.db', 'table': 'deliveries', 'available': True},
        ])
        groups_ok['jobs'] = True
        try:
            findings.extend(_job_findings(
                name, home, jobs, stale_after_seconds, now_ts, raw_receipts))
        except Exception as exc:
            error = _safe_error(exc)
            source_errors.append({'source': 'cron/jobs.json', 'error': error})
            warnings.append('Job evidence could not be evaluated completely.')
            groups_ok['jobs'] = False
    except Exception as exc:
        error = _safe_error(exc)
        source_errors.append({'source': 'cron/jobs.json', 'error': error})
        checks.append({
            'name': 'cron/jobs.json', 'kind': 'profile-jsonl',
            'path': 'cron/jobs.json', 'available': False, 'error': error,
        })
        groups_ok['jobs'] = False

    try:
        connector_result = mcp_connectors.list_mcp_connectors(name)
        if not isinstance(connector_result, dict) or not isinstance(
                connector_result.get('connectors'), list):
            raise ValueError('Unexpected connector listing response')
        checks.append({
            'name': 'config.yaml:mcp_servers', 'kind': 'profile-config',
            'path': 'config.yaml', 'table': 'mcp_servers', 'available': True,
        })
        groups_ok['connectors'] = True
        try:
            findings.extend(_connector_findings(
                name, connector_result, max_connector_tools, raw_receipts))
        except Exception as exc:
            error = _safe_error(exc)
            source_errors.append({'source': 'config.yaml:mcp_servers', 'error': error})
            warnings.append('Connector scope evidence could not be evaluated completely.')
            groups_ok['connectors'] = False
    except Exception as exc:
        error = _safe_error(exc)
        source_errors.append({'source': 'config.yaml:mcp_servers', 'error': error})
        checks.append({
            'name': 'config.yaml:mcp_servers', 'kind': 'profile-config',
            'path': 'config.yaml', 'table': 'mcp_servers',
            'available': False, 'error': error,
        })
        groups_ok['connectors'] = False

    try:
        usage_attribution.b = b
        start = now_ts - days * 86400
        attr = usage_attribution.attribute_bot(name, home, start, now_ts)
        if not isinstance(attr, dict):
            raise ValueError('Unexpected usage attribution response')
        _append_usage_source_checks(attr, checks, source_errors)
        groups_ok['usage'] = True
        try:
            findings.extend(_high_token_findings(
                name, attr, high_token_threshold, raw_receipts))
        except Exception as exc:
            error = _safe_error(exc)
            source_errors.append({'source': 'usage_attribution', 'error': error})
            warnings.append('High-token run evidence could not be evaluated completely.')
            groups_ok['usage'] = False
    except Exception as exc:
        error = _safe_error(exc)
        source_errors.append({'source': 'usage_attribution', 'error': error})
        checks.append({
            'name': 'usage_attribution', 'kind': 'profile-usage',
            'available': False, 'error': error,
        })
        groups_ok['usage'] = False

    # Deduplicate source errors deterministically while preserving order.
    seen_errors = set()
    bounded_errors = []
    for item in source_errors:
        marker = (item.get('source'), item.get('error'))
        if marker in seen_errors:
            continue
        seen_errors.add(marker)
        bounded_errors.append({
            'source': _clean(item.get('source'), 128),
            'error': _clean(item.get('error'), 300),
        })
        if len(bounded_errors) >= 20:
            break

    if not bounded_errors:
        status = 'ok'
    elif any(groups_ok.values()):
        status = 'partial'
    else:
        status = 'unavailable'

    findings.sort(key=lambda item: (item['category'], item['finding_id']))
    return {
        'bot': name,
        'status': status,
        'findings': findings,
        'sources_checked': checks[:50],
        'source_errors': bounded_errors,
        'warnings': warnings[:20],
    }


def generate_fleet_audit_report(
    bot: str = '',
    days: int = 7,
    stale_after_seconds: int = 3600,
    high_token_threshold: int = 100000,
    max_connector_tools: int = 25,
    max_findings: int = 200,
) -> dict:
    """Generate a read-only fleet audit report with per-bot evidence and recommendations.

    Review-only: reads existing local profile files, read-only SQLite ledgers,
    and redacted audit receipts. It never applies recommendations, changes
    policy, writes profiles or audit state, creates databases, or calls network,
    model, or scheduler APIs.
    """
    if not isinstance(bot, str):
        raise b.BridgeError('bot must be a string')
    bot_name = bot.strip().lower()
    if bot_name:
        if not b.PROFILE_ID.fullmatch(bot_name):
            raise b.BridgeError(
                "Invalid bot name. Use a Hermes profile id: lowercase letters, digits, "
                "'-' or '_' (1-64 characters).")
        w.authorize(bot_name, 'read')
    elif bot != '':
        raise b.BridgeError(
            "Invalid bot name. Use a Hermes profile id: lowercase letters, digits, "
            "'-' or '_' (1-64 characters).")
    else:
        w.authorize('', 'read')

    if type(days) is not int or not 1 <= days <= 90:
        raise b.BridgeError('days must be an integer between 1 and 90')
    if type(stale_after_seconds) is not int or not 1 <= stale_after_seconds <= 604800:
        raise b.BridgeError('stale_after_seconds must be an integer between 1 and 604800')
    if type(high_token_threshold) is not int or not 1 <= high_token_threshold <= 1_000_000_000:
        raise b.BridgeError('high_token_threshold must be an integer between 1 and 1000000000')
    if type(max_connector_tools) is not int or not 1 <= max_connector_tools <= 1000:
        raise b.BridgeError('max_connector_tools must be an integer between 1 and 1000')
    if type(max_findings) is not int or not 1 <= max_findings <= 1000:
        raise b.BridgeError('max_findings must be an integer between 1 and 1000')

    observed_dt = datetime.now(timezone.utc)
    now_ts = observed_dt.timestamp()
    generated_at = w.now()

    if bot_name:
        name, home = b._profile_home(bot_name)
        mode = 'bot'
        targets = [(name, home)]
    else:
        mode = 'fleet'
        names = sorted({
            item for item in wave5.visible_bots()
            if isinstance(item, str) and item
        })
        targets = []
        for name in names:
            try:
                w.authorize(name, 'read')
            except b.BridgeError:
                continue
            try:
                target_name, home = b._profile_home(name)
            except b.BridgeError:
                continue
            targets.append((target_name, home))

    bots = []
    all_findings = []
    for name, home in targets:
        record = _audit_bot(
            name, home,
            days=days,
            stale_after_seconds=stale_after_seconds,
            high_token_threshold=high_token_threshold,
            max_connector_tools=max_connector_tools,
            now_ts=now_ts,
        )
        bots.append(record)
        all_findings.extend(record.pop('findings'))

    all_findings.sort(key=lambda item: (item['bot'], item['category'], item['finding_id']))
    total_findings = len(all_findings)
    selected_findings = all_findings[:max_findings]
    findings_truncated = total_findings > len(selected_findings)
    selected_by_bot = {}
    for finding in selected_findings:
        selected_by_bot.setdefault(finding['bot'], []).append(finding)

    by_category = {category: 0 for category in CATEGORIES}
    by_severity = {severity: 0 for severity in SEVERITIES}
    by_confidence = {confidence: 0 for confidence in CONFIDENCES}
    for finding in selected_findings:
        if finding['category'] in by_category:
            by_category[finding['category']] += 1
        if finding['severity'] in by_severity:
            by_severity[finding['severity']] += 1
        if finding['confidence'] in by_confidence:
            by_confidence[finding['confidence']] += 1

    all_per_bot = {}
    for finding in all_findings:
        all_per_bot.setdefault(finding['bot'], []).append(finding)
    for record in bots:
        name = record['bot']
        selected = selected_by_bot.get(name, [])
        all_bot = all_per_bot.get(name, [])
        counts = {category: 0 for category in CATEGORIES}
        for finding in selected:
            counts[finding['category']] += 1
        record['counts'] = counts
        record['findings'] = selected
        record['total_findings'] = len(all_bot)
        record['returned_findings'] = len(selected)
        record['truncated'] = len(selected) < len(all_bot)

    recommendations = []
    for finding in selected_findings:
        recommendation = finding['recommendation']
        recommendations.append({
            'finding_id': finding['finding_id'],
            'bot': finding['bot'],
            'category': finding['category'],
            'text': recommendation['text'],
            'action': recommendation['action'],
            'sources': list(finding['sources']),
            'linked_receipts': list(finding['linked_receipts']),
            'confidence': finding['confidence'],
            'auto_applied': False,
            'requires_approval': True,
        })

    # Aggregate top-level source descriptors from per-bot checked sources.
    source_map = {}
    for record in bots:
        for check in record.get('sources_checked', []):
            if not isinstance(check, dict):
                continue
            name = check.get('name')
            if not isinstance(name, str) or not name:
                continue
            entry = source_map.get(name)
            if entry is None:
                entry = {
                    'name': _clean(name, 128),
                    'kind': _clean(check.get('kind') or 'profile', 64),
                    'bots': [],
                    'read_only': True,
                }
                if check.get('path'):
                    entry['path'] = _clean(check.get('path'), 128)
                if check.get('table'):
                    entry['table'] = _clean(check.get('table'), 128)
                source_map[name] = entry
            if record['bot'] not in entry['bots']:
                entry['bots'].append(record['bot'])
    sources = []
    for name in sorted(source_map):
        entry = source_map[name]
        entry['bots'] = sorted(entry['bots'])
        sources.append(entry)

    summary = {
        'bots_audited': len(bots),
        'total_findings': total_findings,
        'returned_findings': len(selected_findings),
        'by_category': by_category,
        'by_severity': by_severity,
        'by_confidence': by_confidence,
        'truncated': findings_truncated,
        'read_only': True,
        'fixes_applied': False,
        'recommendations_applied': False,
    }
    return {
        'report_version': REPORT_VERSION,
        'generated_at': generated_at,
        'observed_at': generated_at,
        'read_only': True,
        'applied': False,
        'fixes_applied': False,
        'recommendations_applied': False,
        'policy_enforced': True,
        'mode': mode,
        'scope': {
            'bots': [record['bot'] for record in bots],
            'days': days,
            'stale_after_seconds': stale_after_seconds,
            'high_token_threshold': high_token_threshold,
            'max_connector_tools': max_connector_tools,
            'max_findings': max_findings,
        },
        'bots': bots,
        'findings': selected_findings,
        'recommendations': recommendations,
        'summary': summary,
        'total_findings': total_findings,
        'returned_findings': len(selected_findings),
        'findings_truncated': findings_truncated,
        'truncated': findings_truncated,
        'sources': sources,
        'confidence_policy': CONFIDENCE_POLICY,
        'notes': list(NOTES),
    }
