"""Read-only preflight preview for bot job schedules, model routes and dependencies.

This module never writes profile files, ledgers, audit receipts or scheduler state. The only
subprocess boundary computes Hermes schedule occurrences with bytecode writes disabled.
"""
import math
import os
import re
import stat
from datetime import datetime, timezone as utc_timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import wave1 as w

b = None

SOURCE = 'local profile jobs/config/ledgers + policy'
JOB_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
MAX_TEXT = 300
MAX_SCHEDULE_CHARS = 500
MAX_DEST_CHARS = 200
MAX_CONTEXT_ITEMS = 20
MAX_CONTEXT_SCAN = 1000
MAX_GRAPH_NODES = 200
MAX_CONFLICT_JOBS = 100
MAX_CONFLICTS = 200
MAX_JOBS = 500
MAX_DEPTH = 50
MAX_OCCURRENCE_SCAN = 200
MAX_CONFIG_BYTES = 1024 * 1024
MAX_AFTER_CHARS = 100
MAX_LEDGER_ROWS = 5000
MAX_TIMESTAMP = 10 ** 12
WINDOW_SECONDS = 60
LEVELS = ('minimal', 'low', 'medium', 'high', 'xhigh', 'max', 'ultra')
DISABLED_TOKENS = frozenset({'none', 'false', 'disabled'})


SCHEDULE_CODE = r'''
import os
import sys
sys.dont_write_bytecode = True
import json

payload = json.load(sys.stdin)
home = payload.get('home')
if isinstance(home, str) and home:
    os.environ['HERMES_HOME'] = home

from datetime import datetime, timezone
from zoneinfo import ZoneInfo
from cron.jobs import parse_schedule, compute_next_run


def _render(dt, zone):
    local = dt.astimezone(zone)
    utc = local.astimezone(timezone.utc)
    utc_text = utc.strftime('%Y-%m-%dT%H:%M:%S')
    if utc.microsecond:
        utc_text += '.%06d' % utc.microsecond
    utc_text += 'Z'
    timestamp = int(utc.timestamp()) if not utc.microsecond else utc.timestamp()
    return {
        'at': local.isoformat(),
        'local': local.strftime('%Y-%m-%d %H:%M') + ' ' + zone.key,
        'utc': utc_text,
        'timestamp': timestamp,
    }


def _compute(req):
    tzname = req.get('timezone') or 'UTC'
    zone = ZoneInfo(tzname)
    after_raw = req.get('after')
    if after_raw:
        anchor = datetime.fromisoformat(after_raw.replace('Z', '+00:00'))
    else:
        anchor = datetime.now(timezone.utc)
    if anchor.tzinfo is None:
        anchor = anchor.replace(tzinfo=zone)
    anchor = anchor.astimezone(timezone.utc)
    schedule_text = req.get('schedule')
    if not isinstance(schedule_text, str) or not schedule_text.strip():
        return {'ok': False, 'error': 'invalid_schedule'}
    try:
        count = int(req.get('count', 5))
    except (TypeError, ValueError):
        count = 5
    count = max(1, min(count, 20))
    try:
        resolved = parse_schedule(schedule_text, timezone=tzname)
    except Exception:
        return {'ok': False, 'error': 'invalid_schedule'}
    if not isinstance(resolved, dict):
        return {'ok': False, 'error': 'invalid_schedule'}
    kind = resolved.get('kind')
    occurrences = []
    seen = set()
    last_utc = None
    try:
        if kind == 'once':
            raw = resolved.get('run_at')
            dt = datetime.fromisoformat(str(raw))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=zone)
            if dt.astimezone(timezone.utc) > anchor:
                occurrences.append(dt.astimezone(zone))
        elif kind in ('cron', 'interval'):
            cursor = anchor.astimezone(zone)
            for _ in range(count):
                nxt = compute_next_run(resolved, last_run_at=cursor.isoformat(), timezone=tzname)
                if not nxt:
                    break
                dt = datetime.fromisoformat(nxt)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=zone)
                dt_utc = dt.astimezone(timezone.utc)
                if dt_utc <= anchor or (last_utc is not None and dt_utc <= last_utc):
                    break
                key = dt_utc.isoformat()
                if key in seen:
                    break
                seen.add(key)
                last_utc = dt_utc
                occurrences.append(dt.astimezone(zone))
                cursor = dt
        else:
            return {'ok': False, 'error': 'invalid_schedule'}
    except Exception:
        return {'ok': False, 'error': 'resolution_failed'}
    return {'ok': True, 'resolved': resolved,
            'occurrences': [_render(dt, zone) for dt in occurrences[:count]]}


results = []
for request in payload.get('requests', []):
    try:
        results.append(_compute(request))
    except Exception:
        results.append({'ok': False, 'error': 'resolution_failed'})
print(json.dumps({'results': results}))
'''


SECRET_PATTERNS = (
    re.compile(r'(?i)(authorization\s*[:=]\s*)(?:(?:basic|bearer|token)\s+)?[^\s,;"\']+'),
    re.compile(r'(?i)((?:[a-z0-9_-]*(?:key|token|secret|password))["\']?\s*[=:]\s*["\']?)[^\s,;"\']+'),
    re.compile(r'(?i)\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]+'),
    re.compile(r'(?i)\b(?:xox[baprs]|xapp)-[A-Za-z0-9-]+'),
    re.compile(r'\bAKIA[0-9A-Z]+'),
    re.compile(r'\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+'),
    re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)', re.S),
)


def _redact_text(text):
    text = w.redact(text)
    for pattern in SECRET_PATTERNS:
        if pattern.groups:
            text = pattern.sub(r'\1[REDACTED]', text)
        else:
            text = pattern.sub('[REDACTED]', text)
    return text


def _clean(value, limit=MAX_TEXT):
    if value is None:
        return ''
    try:
        text = value if isinstance(value, str) else str(value)
        cap = max(limit * 4, 1024)
        if len(text) > cap:
            text = text[:cap]
        return _redact_text(text).strip()[:limit]
    except (TypeError, ValueError, RecursionError, OverflowError):
        return ''


def _opt(value, limit=MAX_TEXT):
    text = _clean(value, limit)
    return text if text else None


def _entry(code, field, message):
    return dict(code=str(code), field=str(field), message=_clean(message, 500))


def _add(items, entry):
    key = (entry.get('code'), entry.get('field'), entry.get('message'))
    if not any((item.get('code'), item.get('field'), item.get('message')) == key for item in items):
        items.append(entry)


def _scrub(value, limit=1000, depth=0):
    if depth > 12:
        return '[TRUNCATED]'
    if isinstance(value, dict):
        items = list(value.items())
        result = {_clean(str(k), 100): _scrub(v, limit, depth + 1) for k, v in items[:500]}
        if len(items) > 500:
            result['...'] = '[TRUNCATED]'
        return result
    if isinstance(value, list):
        result = [_scrub(item, limit, depth + 1) for item in value[:500]]
        if len(value) > 500:
            result.append('[TRUNCATED]')
        return result
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, int):
        if abs(value) > 10 ** 18:
            return '[TRUNCATED]'
        return value
    if isinstance(value, float):
        if not math.isfinite(value) or abs(value) > 10 ** 18:
            return '[TRUNCATED]'
        return value
    return _clean(value, limit)


def _safe_url(value):
    if not isinstance(value, str):
        return value
    text = value.strip()
    text = re.sub(r'(?i)([a-z][a-z0-9+.-]*://)[^/@\s]+@', r'\1[REDACTED]@', text)
    text = re.sub(
        r'(?i)([?&](?:api[_-]?key|key|token|secret|password|access[_-]?token|auth[_-]?token|sig|signature)=)[^&\s]+',
        r'\1[REDACTED]', text)
    text = re.sub(
        r'(?i)(https?://[^/\s]*hooks\.slack\.com/services/)[^\s]+', r'\1[REDACTED]', text)
    text = re.sub(
        r'(?i)(https?://(?:[a-z0-9-]+\.)?discord(?:app)?\.com/api/webhooks/\d+/)[^\s]+',
        r'\1[REDACTED]', text)
    return text


def _safe_base_url(value):
    if not isinstance(value, str) or not value.strip():
        return None
    cleaned = _clean(_safe_url(value), MAX_TEXT)
    return cleaned or None


def _validate_job_id(job_id):
    if not isinstance(job_id, str):
        raise b.BridgeError('job_id must be a string')
    if job_id == '':
        return ''
    if not JOB_ID.fullmatch(job_id):
        raise b.BridgeError('Invalid job_id')
    return job_id


def _reasoning_arg_present(value):
    if value is None:
        return False
    if isinstance(value, bool):
        return value is False
    if isinstance(value, str):
        return bool(value.strip())
    raise b.BridgeError('reasoning_effort must be a string, false, or null')


def _parse_effort(value):
    """Return (state, effective, display) with state unset/disabled/enabled/invalid."""
    if value is None or value is True:
        return ('unset', None, None)
    if value is False:
        return ('disabled', {'enabled': False, 'effort': None}, value)
    if isinstance(value, dict):
        if value.get('enabled', True) is False:
            return ('disabled', {'enabled': False, 'effort': None}, value)
        # Hermes passes dict-form efforts through verbatim so custom provider tiers remain usable.
        level = value.get('effort') or ''
        text = str(level).strip()
        if not text:
            return ('unset', None, None)
        return ('enabled', {'enabled': True, 'effort': text}, text)
    text = str(value).strip().lower() if not isinstance(value, str) else value.strip().lower()
    if text == '':
        return ('unset', None, None)
    if text in DISABLED_TOKENS:
        return ('disabled', {'enabled': False, 'effort': None}, text)
    if text in LEVELS:
        return ('enabled', {'enabled': True, 'effort': text}, text)
    return ('invalid', None, value)


def _configured_value(value):
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return _clean(value, 100)
    if isinstance(value, dict):
        return _scrub({k: value.get(k) for k in ('enabled', 'effort') if k in value})
    return _clean(value, 100)


def _model_variants(model):
    if not isinstance(model, str) or not model.strip():
        return []
    model = model.strip().lower()
    variants = []
    seen = set()

    def add(*values):
        for value in values:
            if value and value not in seen:
                seen.add(value)
                variants.append(value)

    def add_with_derivatives(text):
        if not text:
            return
        dashed = text.replace('.', '-')
        dotted = text.replace('-', '.')
        dash_to_dot = re.sub(r'(\d)-(\d)', r'\1.\2', text)
        dot_to_dash = re.sub(r'(\d)\.(\d)', r'\1-\2', text)
        add(text, dashed, dotted, dash_to_dot, dot_to_dash,
            re.sub(r'(\d)-(\d)', r'\1.\2', dashed),
            re.sub(r'(\d)\.(\d)', r'\1-\2', dotted))

    add_with_derivatives(model)
    parts = model.split('/')
    if len(parts) >= 2:
        add_with_derivatives(parts[-1])
    if len(parts) >= 3:
        add_with_derivatives('/'.join(parts[1:]))
    known_providers = (
        'anthropic', 'openai', 'google', 'openrouter', 'groq', 'mistral',
        'xai', 'cohere', 'perplexity', 'together', 'fireworks', 'deepseek',
    )
    for value in [item for item in variants if '/' not in item]:
        add(*(f'{provider}/{value}' for provider in known_providers))
    known_aggregators = ('openrouter', 'opencode', 'fireworks', 'groq', 'together')
    for value in [item for item in variants if item.count('/') == 1]:
        add(*(f'{aggregator}/{value}' for aggregator in known_aggregators))
    return variants


def _match_reasoning_override(model, overrides):
    if not isinstance(overrides, dict) or not overrides:
        return None, None
    target = _model_variants(model)
    if not target:
        return None, None
    variant_set = set(target)
    first_invalid = [None, None]

    def consider(key, raw):
        state, _, _ = _parse_effort(raw)
        if state in ('enabled', 'disabled'):
            return key, raw
        if state == 'invalid' and first_invalid[0] is None:
            first_invalid[0], first_invalid[1] = key, raw
        return None

    lower_keys = {}
    for key, raw in overrides.items():
        if isinstance(key, str):
            lower_keys.setdefault(key.strip().lower(), []).append((key, raw))
    # Hermes checks canonical model spelling variants first (including numeric dot/dash forms).
    for variant in target:
        if variant in overrides:
            matched = consider(variant, overrides[variant])
            if matched:
                return matched
        for key, raw in lower_keys.get(variant, ()):
            if key == variant:
                continue
            matched = consider(key, raw)
            if matched:
                return matched
    # Reverse lookup for provider/aggregator-qualified override keys.
    for key, raw in overrides.items():
        if not isinstance(key, str) or '/' not in key:
            continue
        parts = key.strip().lower().split('/')
        if not parts[-1]:
            continue
        key_forms = _model_variants(parts[-1])
        if len(parts) >= 3:
            key_forms += _model_variants('/'.join(parts[1:]))
        if any(form in variant_set for form in key_forms):
            matched = consider(key, raw)
            if matched:
                return matched
    return tuple(first_invalid)


def _schedule_input_from_job(job):
    raw = job.get('schedule') if isinstance(job, dict) else None
    if isinstance(raw, str):
        return raw.strip()
    if isinstance(raw, dict):
        kind = raw.get('kind')
        if kind == 'cron' or raw.get('expr'):
            return str(raw.get('expr') or raw.get('display') or '').strip()
        if kind == 'once' or raw.get('run_at'):
            return str(raw.get('run_at') or raw.get('display') or '').strip()
        if kind == 'interval' or raw.get('minutes') is not None:
            minutes = raw.get('minutes')
            if isinstance(minutes, int) and not isinstance(minutes, bool):
                return f'{minutes}m'
            return str(raw.get('display') or '').strip()
        return str(raw.get('display') or raw.get('expr') or raw.get('run_at') or '').strip()
    if raw is None:
        return ''
    return str(raw).strip()


def _job_enabled(job):
    if not isinstance(job, dict):
        return False
    if job.get('enabled', True) is False:
        return False
    if job.get('paused_at'):
        return False
    if str(job.get('state') or '').lower() == 'paused':
        return False
    return True


def _normalize_context(value):
    raw_items = []
    truncated = False
    if isinstance(value, str):
        text = value.strip()
        if text:
            raw_items = [text]
    elif isinstance(value, (list, tuple)):
        for item in value:
            if len(raw_items) >= MAX_CONTEXT_SCAN:
                truncated = True
                break
            text = str(item).strip() if item is not None else ''
            if text:
                raw_items.append(text)
    elif value is not None:
        text = str(value).strip()
        if text:
            raw_items = [text]
    result = []
    seen = set()
    for item in raw_items:
        if item in seen:
            continue
        if len(result) >= MAX_CONTEXT_ITEMS:
            truncated = True
            break
        seen.add(item)
        result.append(item)
    return result, truncated


def _safe_ledger(home, filename, table, warnings, ledger_failed):
    def warn_unavailable():
        if not ledger_failed[0]:
            ledger_failed[0] = True
            _add(warnings, _entry(
                'ledger_unavailable', 'ledgers',
                'Execution or delivery ledger evidence is unavailable or untrusted'))

    try:
        try:
            rows = w.ledger(home, filename, table, max_rows=MAX_LEDGER_ROWS + 1)
        except TypeError:
            # Backward compatibility for tests/callers patching the legacy three-argument helper.
            rows = w.ledger(home, filename, table)
    except Exception:
        warn_unavailable()
        return []
    if not isinstance(rows, list):
        warn_unavailable()
        return []
    dict_rows = [row for row in rows if isinstance(row, dict)]
    if len(dict_rows) != len(rows):
        warn_unavailable()
    if len(dict_rows) > MAX_LEDGER_ROWS:
        dict_rows = dict_rows[:MAX_LEDGER_ROWS]
        _add(warnings, _entry(
            'ledger_truncated', 'ledgers',
            f'Ledger evidence was capped at {MAX_LEDGER_ROWS} rows'))
    return dict_rows


def _row_sort_value(value):
    if isinstance(value, str):
        return value[:200]
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if isinstance(value, float) and not math.isfinite(value):
            return ''
        if abs(value) > 10 ** 12:
            return ''
        return str(value)
    return ''


def _status_value(value):
    if isinstance(value, str):
        return _clean(value, 64) or 'unknown'
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if isinstance(value, float) and not math.isfinite(value):
            return 'unknown'
        return _clean(value, 64) or 'unknown'
    return 'unknown'


def _latest_execution(job_id, executions):
    rows = [
        row for row in executions
        if isinstance(row, dict) and row.get('job_id') == job_id
    ]
    if not rows:
        return None
    return max(rows, key=lambda row: (
        _row_sort_value(row.get('claimed_at')),
        _row_sort_value(row.get('scheduled_instant')),
        _row_sort_value(row.get('finished_at')),
        _row_sort_value(row.get('id')),
    ))


def _normalize_delivery_status(value):
    if not isinstance(value, str):
        return ''
    status = value[:64].strip().lower()
    if status == 'delivering':
        return 'pending'
    if status in ('delivered', 'failed', 'unverified', 'pending', 'unknown'):
        return status
    return ''


def _delivery_status(job, latest, deliveries, tombstones):
    exec_id = latest.get('id') if isinstance(latest, dict) else None
    if exec_id:
        tomb = [row for row in tombstones if isinstance(row, dict)
                and row.get('execution_id') == exec_id]
        for row in tomb:
            status = _normalize_delivery_status(row.get('terminal_status'))
            if status == 'delivered':
                return 'delivered'
        rows = [row for row in deliveries if isinstance(row, dict) and row.get('execution_id') == exec_id]
        if rows:
            row = max(rows, key=lambda item: (
                _row_sort_value(item.get('created_at')),
                _row_sort_value(item.get('finished_at'))))
            status = _normalize_delivery_status(row.get('status'))
            if status:
                return status
        for row in tomb:
            status = _normalize_delivery_status(row.get('terminal_status'))
            if status:
                return status
        return 'unverified'
    if isinstance(job, dict) and job.get('last_delivery_error'):
        return 'unverified' if job.get('last_delivery_unverified') else 'failed'
    return 'unknown'


def _find_cycle(start, graph, max_nodes=MAX_GRAPH_NODES, max_depth=MAX_DEPTH):
    state = {}
    stack = []
    visited_count = [0]

    def walk(node, depth):
        if depth > max_depth or visited_count[0] >= max_nodes:
            return None
        visited_count[0] += 1
        state[node] = 1
        stack.append(node)
        for dep in graph.get(node, []):
            if dep not in graph:
                continue
            dep_state = state.get(dep, 0)
            if dep_state == 1:
                index = stack.index(dep)
                return stack[index:] + [dep]
            if dep_state == 0:
                found = walk(dep, depth + 1)
                if found:
                    return found
        stack.pop()
        state[node] = 2
        return None

    return walk(start, 0)


def _sanitize_occurrences(value, count, after_timestamp=None):
    if not isinstance(value, list):
        return []
    result = []
    seen = set()
    last_timestamp = None
    for index, item in enumerate(value):
        if index >= MAX_OCCURRENCE_SCAN:
            break
        if not isinstance(item, dict):
            continue
        at = _clean(item.get('at'), 80)
        local = _clean(item.get('local'), 120)
        utc = _clean(item.get('utc'), 80)
        timestamp = item.get('timestamp')
        if not at or not local or not utc:
            continue
        if not isinstance(timestamp, (int, float)) or isinstance(timestamp, bool):
            try:
                timestamp = int(datetime.fromisoformat(at).timestamp())
            except (TypeError, ValueError, OverflowError, OSError):
                continue
        if not isinstance(timestamp, (int, float)) or isinstance(timestamp, bool):
            continue
        if isinstance(timestamp, int):
            if abs(timestamp) > MAX_TIMESTAMP:
                continue
        elif not math.isfinite(timestamp) or abs(timestamp) > MAX_TIMESTAMP:
            continue
        if after_timestamp is not None and timestamp <= after_timestamp:
            continue
        if last_timestamp is not None and timestamp <= last_timestamp:
            continue
        if timestamp in seen:
            continue
        seen.add(timestamp)
        last_timestamp = timestamp
        result.append(dict(at=at, local=local, utc=utc, timestamp=timestamp))
        if len(result) >= count:
            break
    return result


def _run_schedules(requests, home=''):
    if not requests:
        return []
    payload = {'requests': requests}
    if home:
        payload['home'] = str(home)
    try:
        data = b._run_hermes(SCHEDULE_CODE, payload)
    except Exception:
        return [{'ok': False, 'error': 'resolution_failed'} for _ in requests]
    if not isinstance(data, dict) or not isinstance(data.get('results'), list):
        return [{'ok': False, 'error': 'resolution_failed'} for _ in requests]
    results = list(data.get('results'))
    if len(results) != len(requests):
        return [{'ok': False, 'error': 'resolution_failed'} for _ in requests]
    return results


def _load_jobs(home):
    try:
        return w.jobs_raw(home)
    except b.BridgeError:
        raise
    except Exception:
        raise b.BridgeError('Invalid jobs file') from None


def _load_config(home):
    path = home / 'config.yaml'
    if path.is_symlink():
        raise b.BridgeError('Refusing config.yaml: untrusted file')
    try:
        info = path.lstat()
    except FileNotFoundError:
        return {}
    except OSError:
        raise b.BridgeError('Cannot inspect config.yaml') from None
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
        raise b.BridgeError('Refusing config.yaml: untrusted file')
    if info.st_size > MAX_CONFIG_BYTES:
        raise b.BridgeError('Refusing config.yaml: file is too large')
    loaded = b._yaml_load(path)
    if not isinstance(loaded, dict):
        raise b.BridgeError('Invalid config.yaml')
    return loaded


def _empty_response(name, job_id, code, message, *, schedule='', timezone_name='UTC',
                    deliver='', provider='', model=''):
    blockers = [_entry(code, 'job_id', message)]
    unverified = [_entry(code, 'job_id', message)]
    return _scrub({
        'bot': name,
        'job_id': job_id,
        'mode': 'existing',
        'valid': False,
        'status': 'blocked',
        'code': code,
        'error': _clean(message, 500),
        'schedule': {
            'input': _clean(schedule, MAX_SCHEDULE_CHARS),
            'timezone': _clean(timezone_name, 100) or 'UTC',
            'resolved': None,
            'occurrences': [],
            'count': 0,
            'after': None,
        },
        'model': {
            'requested': {'provider': _clean(provider, 200), 'model': _clean(model, 200)},
            'effective': None,
            'source': None,
            'policy_allowed': False,
            'pin_uncertain': False,
            'model_pin_uncertain': False,
            'verification': 'unverified',
            'reason': 'Job was not resolved; model route was not evaluated',
            'provider_authenticated': 'unknown',
        },
        'reasoning': {
            'configured': None,
            'effective': None,
            'source': None,
            'supported': False,
            'verified': False,
            'verification': 'unverified',
            'reason': 'Job was not resolved; reasoning effort was not evaluated',
        },
        'destination': {
            'value': _clean(_safe_url(deliver or 'local'), MAX_DEST_CHARS) or 'local',
            'allowed': False,
            'reason': 'Job was not resolved; destination was not evaluated',
            'source': 'unresolved',
        },
        'prerequisites': [],
        'conflicts': [],
        'conflict_count': 0,
        'conflicts_count': 0,
        'blockers': blockers,
        'warnings': [],
        'unsupported': [],
        'unverified': unverified,
        'source': SOURCE,
        'side_effects': False,
        'applied': False,
        'observed_at': w.now(),
    })


def preview_bot_job_schedule(bot: str, job_id: str = '', schedule: str = '', timezone: str = '',
                             deliver: str = '', provider: str = '', model: str = '',
                             reasoning_effort: str = '', context_from: str | list[str] | None = None,
                             occurrences: int = 5, after: str = '') -> dict:
    """Preview upcoming runs in a selected timezone, model reasoning, prerequisites and conflicts.

    Read-only: no schedule is created, no gateway is restarted, no delivery or audit write occurs,
    and no network/API call is made. Existing job fields are overlaid by non-empty arguments.
    """
    if not isinstance(bot, str):
        raise b.BridgeError('Bot name must be a string')
    w.authorize(bot.strip().lower(), 'read')
    name, home = b._profile_home(bot)
    job_id = _validate_job_id(job_id)
    if type(occurrences) is not int or not 1 <= occurrences <= 20:
        raise b.BridgeError('occurrences must be an integer between 1 and 20')

    if not isinstance(schedule, str):
        raise b.BridgeError('schedule must be a string')
    if len(schedule) > MAX_SCHEDULE_CHARS:
        raise b.BridgeError('schedule is too long')
    if not isinstance(timezone, str):
        raise b.BridgeError('timezone must be a string')
    if not isinstance(deliver, str):
        raise b.BridgeError('deliver must be a string')
    if not isinstance(provider, str):
        raise b.BridgeError('provider must be a string')
    if not isinstance(model, str):
        raise b.BridgeError('model must be a string')
    if reasoning_effort is not None and not isinstance(reasoning_effort, (str, bool)):
        raise b.BridgeError('reasoning_effort must be a string, false, or null')
    if context_from is not None:
        if isinstance(context_from, str):
            pass
        elif isinstance(context_from, list) and all(isinstance(item, str) for item in context_from):
            pass
        else:
            raise b.BridgeError('context_from must be a string or list of strings')

    after_dt = None
    if after not in (None, ''):
        if not isinstance(after, str):
            raise b.BridgeError('after must be an ISO datetime string')
        after_text = after.strip()
        if after_text:
            if len(after_text) > MAX_AFTER_CHARS:
                raise b.BridgeError('after must be a valid ISO datetime')
            try:
                normalized_after = after_text[:-1] + '+00:00' if after_text.endswith(('Z', 'z')) else after_text
                after_dt = datetime.fromisoformat(normalized_after)
            except (ValueError, OverflowError):
                raise b.BridgeError('after must be a valid ISO datetime') from None

    warnings = []
    unsupported = []
    unverified = []
    blockers = []
    warnings_out = warnings
    material_unverified = [False]

    jobs = _load_jobs(home)
    if len(jobs) > MAX_JOBS:
        jobs = jobs[:MAX_JOBS]
        _add(warnings, _entry(
            'jobs_truncated', 'jobs', f'Job scan capped at {MAX_JOBS} jobs'))
    existing = None
    if job_id:
        existing = next((job for job in jobs if job.get('id') == job_id), None)
        if existing is None:
            timezone_hint = timezone.strip() if isinstance(timezone, str) and timezone.strip() else 'UTC'
            return _empty_response(
                name, job_id, 'job_not_found', 'Job not found in local profile',
                schedule=schedule, timezone_name=timezone_hint, deliver=deliver,
                provider=provider, model=model)

    effective_job = dict(existing) if isinstance(existing, dict) else {}
    overrides = False

    schedule_override = schedule.strip()
    if schedule_override:
        overrides = True
        schedule_input = schedule_override
    else:
        schedule_input = _schedule_input_from_job(effective_job)
    if not job_id and not schedule_input:
        raise b.BridgeError('schedule is required')
    schedule_too_long = len(schedule_input) > MAX_SCHEDULE_CHARS

    timezone_override = timezone.strip()
    if timezone_override:
        overrides = True
        timezone_raw = timezone_override
        timezone_source = 'argument'
    else:
        job_timezone = effective_job.get('timezone')
        if job_timezone is not None and not isinstance(job_timezone, str):
            timezone_raw = str(job_timezone)
            timezone_source = 'job'
        elif isinstance(job_timezone, str) and job_timezone.strip():
            timezone_raw = job_timezone.strip()
            timezone_source = 'job'
        else:
            timezone_raw = 'UTC'
            timezone_source = 'default'

    timezone_valid = False
    timezone_zone = None
    try:
        if not timezone_raw or len(timezone_raw) > 100:
            raise ValueError
        timezone_zone = ZoneInfo(timezone_raw)
        timezone_valid = True
    except (ZoneInfoNotFoundError, ValueError, OSError):
        _add(blockers, _entry('timezone_invalid', 'timezone', 'Invalid IANA timezone'))
    timezone_name = timezone_zone.key if timezone_valid else (_clean(timezone_raw, 100) or 'UTC')

    try:
        if after_dt is None:
            anchor_utc = datetime.now(utc_timezone.utc).replace(microsecond=0)
        elif after_dt.tzinfo is None:
            anchor_utc = after_dt.replace(tzinfo=timezone_zone or utc_timezone.utc).astimezone(utc_timezone.utc)
        else:
            anchor_utc = after_dt.astimezone(utc_timezone.utc)
    except (OverflowError, ValueError, OSError):
        raise b.BridgeError('after must be a valid ISO datetime') from None
    anchor_timestamp = anchor_utc.timestamp()

    # Model route resolution.
    config = {}
    try:
        config = _load_config(home)
    except Exception:
        config = {}
        _add(warnings, _entry('config_unavailable', 'config', 'Profile config could not be read safely'))
    try:
        route = w.config_route(config) if config else {}
        if not isinstance(route, dict):
            route = {}
    except Exception:
        route = {}
        _add(warnings, _entry('config_unavailable', 'config', 'Profile model route could not be read safely'))

    provider_override = provider.strip()
    model_override = model.strip()
    if provider_override or model_override:
        overrides = True
    pin_provider = provider_override or (
        str(effective_job.get('provider')).strip() if effective_job.get('provider') is not None else '')
    pin_model = model_override or (
        str(effective_job.get('model')).strip() if effective_job.get('model') is not None else '')
    pin_present = bool(pin_provider or pin_model)
    job_base_url = effective_job.get('base_url') if isinstance(effective_job.get('base_url'), str) else ''
    route_provider = str(route.get('provider') or '').strip()
    route_model = str(route.get('model') or '').strip()

    model_block = {}
    if pin_present:
        effective_route = {'provider': _clean(pin_provider, 200), 'model': _clean(pin_model, 200)}
        base_url = _safe_base_url(job_base_url)
        if base_url:
            effective_route['base_url'] = base_url
        if not pin_provider or not pin_model:
            policy_allowed = False
            _add(blockers, _entry(
                'incomplete_model_pin', 'model',
                'Model pin requires both provider and model'))
            reason = (
                'Model pin is incomplete; both provider and model are required. Hermes cron may '
                'discard a pin on apply, so inspect the stored job after apply.')
        else:
            policy_allowed = bool(w.model_allowed(name, pin_provider, pin_model))
            if not policy_allowed:
                _add(blockers, _entry(
                    'model_policy_denied', 'model',
                    'Policy denies this provider/model'))
            reason = (
                'Model pin comes from the job definition. Hermes cron gateway may discard the '
                'model pin on apply; inspect and verify the stored job after apply '
                '(model_pin_unconfirmed semantics).')
        model_block = {
            'requested': {
                'provider': _clean(pin_provider, 200),
                'model': _clean(pin_model, 200),
            },
            'effective': effective_route,
            'source': 'job_pin',
            'policy_allowed': policy_allowed,
            'pin_uncertain': True,
            'model_pin_uncertain': True,
            'verification': 'unverified',
            'reason': reason,
        }
        _add(unverified, _entry('model_pin_unverified', 'model', reason))
        material_unverified[0] = True
    else:
        effective_route = {
            'provider': _clean(route_provider, 200),
            'model': _clean(route_model, 200),
        }
        base_url = _safe_base_url(route.get('base_url'))
        if base_url:
            effective_route['base_url'] = base_url
        policy_allowed = True
        if route_provider or route_model:
            policy_allowed = bool(w.model_allowed(name, route_provider, route_model))
            if not policy_allowed:
                _add(blockers, _entry(
                    'model_policy_denied', 'model',
                    'Policy denies the inherited provider/model'))
            model_verification = 'configured'
            model_reason = (
                'Model route is inherited from the profile configuration; provider capability '
                'and authentication are not exercised by this read-only preflight.')
        else:
            model_verification = 'unverified'
            model_reason = (
                'No model route is configured in the profile and no job/argument pin was '
                'provided; the effective model is unresolved.')
            _add(warnings, _entry(
                'model_route_unconfigured', 'model',
                'No effective model route is configured for this job'))
            _add(unverified, _entry(
                'model_route_unconfigured', 'model',
                'No effective model route is configured for this job'))
        model_block = {
            'requested': {'provider': '', 'model': ''},
            'effective': effective_route,
            'source': 'bot_default',
            'policy_allowed': policy_allowed,
            'pin_uncertain': False,
            'model_pin_uncertain': False,
            'verification': model_verification,
            'reason': model_reason,
        }
    try:
        auth = b.wave5.profile_provider_auth(home)
        model_block['provider_authenticated'] = b.wave5.provider_authenticated_in_profile(
            effective_route.get('provider') or '', auth)
    except Exception:
        model_block['provider_authenticated'] = 'unknown'

    # Reasoning effort resolution.
    explicit_reasoning = _reasoning_arg_present(reasoning_effort)
    job_reasoning_present = (
        'reasoning_effort' in effective_job
        and effective_job.get('reasoning_effort') is not None
        and not (isinstance(effective_job.get('reasoning_effort'), str)
                 and effective_job.get('reasoning_effort').strip() == '')
    )
    agent_cfg = config.get('agent') if isinstance(config.get('agent'), dict) else {}
    reasoning_configured = None
    reasoning_effective = None
    reasoning_source = 'default'
    reasoning_supported = True
    reasoning_problems = []
    reasoning_material = False

    # Resolution order mirrors Hermes: valid per-job pin, per-model override, profile default.
    pin_state = 'unset'
    pin_effective = None
    pin_value = None
    if explicit_reasoning or job_reasoning_present:
        if explicit_reasoning:
            overrides = True
            pin_value = reasoning_effort
        else:
            pin_value = effective_job.get('reasoning_effort')
        pin_state, pin_effective, _ = _parse_effort(pin_value)
    if pin_state in ('enabled', 'disabled'):
        reasoning_source = 'job_pin'
        reasoning_configured = _configured_value(pin_value)
        reasoning_effective = pin_effective
        reasoning_material = True
    else:
        if pin_state == 'invalid':
            reasoning_supported = False
            reasoning_problems.append(
                'Invalid reasoning_effort pin; Hermes cron would reject it rather than silently '
                'accepting the typo. Supported levels are none, minimal, low, medium, high, '
                'xhigh, max, ultra (or false/disabled).')
            _add(blockers, _entry(
                'unsupported_reasoning_effort', 'reasoning_effort', reasoning_problems[-1]))
            _add(unsupported, _entry(
                'unsupported_reasoning_effort', 'reasoning_effort', reasoning_problems[-1]))
            reasoning_material = True

        model_name = effective_route.get('model') or ''
        overrides_cfg = agent_cfg.get('reasoning_overrides') if isinstance(agent_cfg, dict) else {}
        matched_key, matched_value = _match_reasoning_override(model_name, overrides_cfg)
        override_state = 'unset'
        override_effective = None
        if matched_key is not None:
            override_state, override_effective, _ = _parse_effort(matched_value)
        if override_state in ('enabled', 'disabled'):
            reasoning_source = 'model_override'
            reasoning_configured = _configured_value(matched_value)
            reasoning_effective = override_effective
            reasoning_material = True
        else:
            if override_state == 'invalid':
                reasoning_supported = False
                reasoning_problems.append(
                    'Unrecognized agent.reasoning_overrides value for the effective model; '
                    'Hermes ignores it and falls back to agent.reasoning_effort / default. '
                    'The typo is reported rather than silently accepted.')
                _add(warnings, _entry(
                    'unsupported_reasoning_effort', 'reasoning_effort', reasoning_problems[-1]))
                _add(unsupported, _entry(
                    'unsupported_reasoning_effort', 'reasoning_effort', reasoning_problems[-1]))
                reasoning_material = True
            profile_value = agent_cfg.get('reasoning_effort', '') if isinstance(agent_cfg, dict) else ''
            profile_state, profile_effective, _ = _parse_effort(profile_value)
            if profile_state in ('enabled', 'disabled'):
                reasoning_source = 'profile_default'
                reasoning_configured = _configured_value(profile_value)
                reasoning_effective = profile_effective
                reasoning_material = True
            else:
                if profile_state == 'invalid':
                    reasoning_supported = False
                    reasoning_problems.append(
                        'Unrecognized agent.reasoning_effort value; Hermes ignores it and falls '
                        'back to the default (medium). The typo is reported rather than silently '
                        'accepted; model/provider reasoning capability remains unverified.')
                    _add(warnings, _entry(
                        'unsupported_reasoning_effort', 'reasoning_effort', reasoning_problems[-1]))
                    _add(unsupported, _entry(
                        'unsupported_reasoning_effort', 'reasoning_effort', reasoning_problems[-1]))
                    reasoning_material = True
                reasoning_source = 'default'
                reasoning_configured = _configured_value(profile_value) if profile_state == 'invalid' else None
                reasoning_effective = None

    base_reason = (
        'Hermes cron store validates reasoning-effort spelling only; model/provider capability '
        'is not validated and the provider may clamp or ignore the requested effort.')
    if reasoning_problems:
        reasoning_reason = ' '.join(reasoning_problems + [base_reason])
    elif reasoning_effective is None:
        reasoning_reason = (
            'Reasoning effort is unset; model/provider reasoning capability is not exercised by '
            'this preflight. ' + base_reason)
    else:
        reasoning_reason = base_reason
    _add(unverified, _entry(
        'reasoning_capability_unverified', 'reasoning_effort', reasoning_reason))
    reasoning_block = {
        'configured': reasoning_configured,
        'effective': reasoning_effective,
        'source': reasoning_source,
        'supported': reasoning_supported,
        'verified': False,
        'verification': 'unverified',
        'reason': reasoning_reason,
    }

    # Destination permissions (same scope rules as wave3.destination_allowed, no raise on denial).
    deliver_override = deliver.strip()
    if deliver_override:
        overrides = True
        destination_raw = deliver_override
        destination_source = 'argument'
    else:
        job_deliver = effective_job.get('deliver')
        if isinstance(job_deliver, str) and job_deliver.strip():
            destination_raw = job_deliver.strip()
            destination_source = 'job'
        elif job_deliver is not None and str(job_deliver).strip():
            destination_raw = str(job_deliver).strip()
            destination_source = 'job'
        else:
            destination_raw = 'local'
            destination_source = 'default'
    destination_value = _clean(_safe_url(destination_raw), MAX_DEST_CHARS) or 'local'
    destination_allowed = True
    destination_reason = None
    policy_data = w.policy()
    allowed_destinations = w.scope(policy_data, 'allowed_destinations', name, None) if policy_data else None
    if allowed_destinations is not None and destination_raw not in allowed_destinations:
        destination_allowed = False
        destination_reason = 'Policy denies this destination'
        _add(blockers, _entry('destination_denied', 'deliver', destination_reason))
    destination_block = {
        'value': destination_value,
        'allowed': destination_allowed,
        'reason': destination_reason,
        'source': destination_source,
    }

    # Prerequisites and context_from dependency graph.
    explicit_context = (
        context_from is not None
        and not (isinstance(context_from, str) and not context_from.strip())
    )
    if explicit_context:
        overrides = True
        context_value = context_from
    else:
        context_value = effective_job.get('context_from')
    dependencies, truncated = _normalize_context(context_value)
    if truncated:
        _add(warnings, _entry(
            'context_from_truncated', 'context_from',
            f'Context dependencies were capped at {MAX_CONTEXT_ITEMS} entries'))

    job_map = {}
    for job in jobs:
        if isinstance(job, dict) and isinstance(job.get('id'), str):
            job_map.setdefault(job['id'], job)
    graph = {}
    for jid, job in list(job_map.items())[:MAX_GRAPH_NODES]:
        deps, _ = _normalize_context(job.get('context_from'))
        graph[jid] = deps
    graph_key = job_id if job_id else '__proposed__'
    graph[graph_key] = list(dependencies)
    cycle = _find_cycle(graph_key, graph)
    if cycle:
        display_cycle = ' -> '.join(_clean(item, 128) for item in cycle[:MAX_DEPTH])
        message = f'Cycle detected in context_from graph: {display_cycle}'
        _add(blockers, _entry('prerequisite_cycle', 'context_from', message))
        material_unverified[0] = True

    ledger_failed = [False]
    executions = _safe_ledger(home, 'executions.db', 'executions', warnings, ledger_failed)
    deliveries = _safe_ledger(home, 'deliveries.db', 'deliveries', warnings, ledger_failed)
    tombstones = _safe_ledger(home, 'deliveries.db', 'delivery_tombstones', warnings, ledger_failed)
    prerequisites = []
    for dep in dependencies:
        dep_job = job_map.get(dep)
        display_id = _clean(dep, 128)
        if dep_job is None:
            reason = 'Prerequisite job not found in local profile'
            prerequisites.append({
                'job_id': display_id,
                'exists': False,
                'name': None,
                'enabled': False,
                'state': 'missing',
                'last_run_at': None,
                'last_execution_status': 'unknown',
                'delivery_status': 'unknown',
                'verified': False,
                'reason': reason,
            })
            message = f'Missing prerequisite job: {display_id}'
            _add(blockers, _entry('prerequisite_missing', 'context_from', message))
            _add(unverified, _entry('prerequisite_missing', 'context_from', message))
            material_unverified[0] = True
            continue
        enabled_flag = _job_enabled(dep_job)
        state = _clean(dep_job.get('state') or ('scheduled' if enabled_flag else 'paused'), 64)
        latest = _latest_execution(dep, executions)
        last_exec = _status_value(latest.get('status')) if latest else 'unknown'
        delivery_status = _delivery_status(dep_job, latest, deliveries, tombstones)
        dep_name = _opt(dep_job.get('name'), 120)
        last_run = _opt(dep_job.get('last_run_at'), 64)
        if not enabled_flag:
            verified = False
            reason = 'Prerequisite job is disabled or paused'
            message = f'Prerequisite job is disabled or paused: {display_id}'
            _add(blockers, _entry('prerequisite_disabled', 'context_from', message))
            _add(unverified, _entry('prerequisite_disabled', 'context_from', message))
            material_unverified[0] = True
        elif latest is None:
            verified = False
            reason = 'Prerequisite has no execution evidence'
            message = f'Prerequisite has no execution evidence: {display_id}'
            _add(unverified, _entry('prerequisite_unverified', 'context_from', message))
            material_unverified[0] = True
        elif last_exec.lower() not in ('completed', 'success', 'ok'):
            verified = False
            reason = f'Latest prerequisite execution status is {last_exec}'
            message = f'Latest prerequisite execution status is {last_exec}: {display_id}'
            _add(unverified, _entry('prerequisite_unverified', 'context_from', message))
            material_unverified[0] = True
        else:
            verified = True
            reason = None
        prerequisites.append({
            'job_id': display_id,
            'exists': True,
            'name': dep_name,
            'enabled': enabled_flag,
            'state': state,
            'last_run_at': last_run,
            'last_execution_status': last_exec,
            'delivery_status': delivery_status,
            'verified': verified,
            'reason': reason,
        })

    # Schedule occurrences and conflict detection.
    proposed_request_needed = bool(schedule_input) and timezone_valid and not schedule_too_long
    if schedule_too_long:
        _add(blockers, _entry(
            'schedule_invalid', 'schedule', 'Schedule exceeds the maximum supported length'))
        _add(unverified, _entry(
            'schedule_unverified', 'schedule', 'No verified schedule occurrence evidence'))
        material_unverified[0] = True
    elif not schedule_input:
        _add(blockers, _entry('schedule_invalid', 'schedule', 'Schedule is missing'))
        _add(unverified, _entry(
            'schedule_unverified', 'schedule', 'No schedule evidence is available'))
        material_unverified[0] = True
    elif not timezone_valid:
        _add(unverified, _entry(
            'schedule_unverified', 'schedule', 'Schedule occurrences could not be resolved in an invalid timezone'))
        material_unverified[0] = True

    other_entries = []
    requests = []
    proposed_index = None
    if proposed_request_needed:
        proposed_index = 0
        requests.append({
            'schedule': schedule_input,
            'timezone': timezone_raw,
            'after': anchor_utc.isoformat(),
            'count': occurrences,
        })
        candidates = []
        for job in jobs:
            if not isinstance(job, dict):
                continue
            other_id = job.get('id')
            if job_id and other_id == job_id:
                continue
            if not isinstance(other_id, str) or not other_id:
                continue
            if not _job_enabled(job):
                continue
            other_schedule = _schedule_input_from_job(job)
            if not other_schedule or len(other_schedule) > MAX_SCHEDULE_CHARS:
                continue
            other_tz = job.get('timezone')
            if not isinstance(other_tz, str) or not other_tz.strip():
                other_tz = 'UTC'
            else:
                other_tz = other_tz.strip()
            if len(other_tz) > 100:
                continue
            try:
                ZoneInfo(other_tz)
            except (ZoneInfoNotFoundError, ValueError, OSError):
                continue
            candidates.append((
                other_id,
                _opt(job.get('name'), 120),
                other_schedule,
                other_tz,
            ))
        candidates.sort(key=lambda item: (item[0], item[1] or ''))
        if len(candidates) > MAX_CONFLICT_JOBS:
            _add(warnings, _entry(
                'conflict_jobs_truncated', 'conflicts',
                f'Conflict scan capped at {MAX_CONFLICT_JOBS} other enabled jobs'))
            candidates = candidates[:MAX_CONFLICT_JOBS]
        for other_id, other_name, other_schedule, other_tz in candidates:
            index = len(requests)
            requests.append({
                'schedule': other_schedule,
                'timezone': other_tz,
                'after': anchor_utc.isoformat(),
                'count': occurrences,
            })
            other_entries.append((index, other_id, other_name, other_tz))

    results = _run_schedules(requests, home=home)
    schedule_occurrences = []
    resolved_schedule = None
    schedule_invalid = False
    if proposed_request_needed and proposed_index is not None and proposed_index < len(results):
        proposed_result = results[proposed_index]
        if not isinstance(proposed_result, dict) or not proposed_result.get('ok'):
            schedule_invalid = True
            _add(blockers, _entry('schedule_invalid', 'schedule', 'Schedule is invalid or unparseable'))
            _add(unverified, _entry(
                'schedule_unverified', 'schedule', 'No verified schedule occurrence evidence'))
            material_unverified[0] = True
        else:
            resolved_schedule = proposed_result.get('resolved')
            schedule_occurrences = _sanitize_occurrences(
                proposed_result.get('occurrences'), occurrences, anchor_timestamp)
            if not schedule_occurrences:
                _add(warnings, _entry(
                    'schedule_no_upcoming_occurrences', 'schedule',
                    'No upcoming occurrences were found at or after the anchor'))
                _add(unverified, _entry(
                    'schedule_unverified', 'schedule', 'No upcoming occurrence evidence'))
                material_unverified[0] = True

    conflicts = []
    if schedule_occurrences:
        seen_conflicts = set()
        internal = []
        for index, other_id, other_name, other_tz in other_entries:
            if index >= len(results):
                continue
            other_result = results[index]
            if not isinstance(other_result, dict) or not other_result.get('ok'):
                continue
            other_occurrences = _sanitize_occurrences(
                other_result.get('occurrences'), occurrences, anchor_timestamp)
            for proposed_occ in schedule_occurrences:
                p_ts = proposed_occ['timestamp']
                for other_occ in other_occurrences:
                    o_ts = other_occ['timestamp']
                    if abs(p_ts - o_ts) > WINDOW_SECONDS:
                        continue
                    dedupe_key = (other_id, p_ts, o_ts)
                    if dedupe_key in seen_conflicts:
                        continue
                    seen_conflicts.add(dedupe_key)
                    conflict = {
                        'kind': 'schedule_overlap',
                        'other_job_id': _clean(other_id, 128),
                        'other_job_name': other_name,
                        'other_at': other_occ['at'],
                        'proposed_at': proposed_occ['at'],
                        'window_seconds': WINDOW_SECONDS,
                        'other_timezone': _clean(other_tz, 100),
                    }
                    internal.append((p_ts, o_ts, other_id, conflict))
        internal.sort(key=lambda item: (item[0], item[2], item[1]))
        if len(internal) > MAX_CONFLICTS:
            _add(warnings, _entry(
                'conflicts_truncated', 'conflicts',
                f'Conflict output capped at {MAX_CONFLICTS} entries'))
            internal = internal[:MAX_CONFLICTS]
        conflicts = [item[3] for item in internal]
        for conflict in conflicts:
            message = (
                f"Overlaps job {conflict['other_job_id']} within "
                f"{WINDOW_SECONDS}s at {conflict['other_at']} (proposed {conflict['proposed_at']})")
            _add(warnings, _entry('schedule_overlap', 'schedule', message))
        if conflicts:
            material_unverified[0] = True

    valid = not blockers
    if blockers:
        status = 'blocked'
    elif warnings or unsupported or material_unverified[0]:
        status = 'unverified'
    else:
        status = 'ready'
    if job_id:
        mode = 'existing_with_overrides' if overrides else 'existing'
    else:
        mode = 'proposed'

    response = {
        'bot': name,
        'job_id': job_id,
        'mode': mode,
        'valid': valid,
        'status': status,
        'schedule': {
            'input': _clean(schedule_input, MAX_SCHEDULE_CHARS),
            'timezone': timezone_name,
            'resolved': _scrub(resolved_schedule) if resolved_schedule is not None else None,
            'occurrences': schedule_occurrences,
            'count': len(schedule_occurrences),
            'after': anchor_utc.isoformat(),
        },
        'model': model_block,
        'reasoning': reasoning_block,
        'destination': destination_block,
        'prerequisites': prerequisites,
        'conflicts': conflicts,
        'conflict_count': len(conflicts),
        'conflicts_count': len(conflicts),
        'blockers': blockers,
        'warnings': warnings,
        'unsupported': unsupported,
        'unverified': unverified,
        'source': SOURCE,
        'side_effects': False,
        'applied': False,
        'observed_at': w.now(),
    }
    return _scrub(response)
