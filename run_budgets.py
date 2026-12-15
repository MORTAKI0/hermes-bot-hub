"""Per-bot run budgets: config, safe run state, and boundary evaluation.

Budget limits are either enforced atomically at admission (concurrency) or
evaluated synchronously at observed run boundaries (tokens, turns, time).
No hard mid-run preemption is claimed. Run state is stored in a private SQLite
database and never contains prompts, results, transcripts, or credentials.
"""
from contextlib import contextmanager
import fcntl
import hashlib
from itertools import islice
import json
import math
import os
import re
import sqlite3
import stat
from typing import Optional

import wave1 as w

b = None

CONFIG_NAME = 'run_budgets.json'
LOCK_NAME = '.run_budgets.lock'
STATE_NAME = 'run_budget_state.db'
MAX_CONFIG_BYTES = 1024 * 1024
MAX_CONFIG_BOTS = 4096
MAX_STATE_JSON_BYTES = 256 * 1024
MAX_STATES = 50
MAX_TEXT = 500
MAX_OBSERVED_COUNT = 10 ** 15
MAX_EPOCH = 10_000_000_000
MAX_OBSERVED_TIME = 10_000_000_000
SENSITIVE_KEY = re.compile(r'(?i)(key|token|secret|authorization|password|credential)')
SAFE_STATE_KEYS = frozenset({
    'bot', 'request_id', 'run_id', 'session_id', 'budget_revision', 'budget_json',
    'state', 'limit_kind', 'limit_value', 'observed_json', 'progress_json',
    'created_at', 'updated_at', 'started_at', 'progress_at', 'progress_ts',
    'stopped_at', 'stopped_reason', 'saved_progress', 'stop_requested',
    'stop_requested_at', 'stop_outcome', 'stop_error', 'stop_completed_at',
    'tokens', 'turns', 'time_seconds', 'token', 'turn', 'time', 'observed',
    'progress', 'route', 'provider', 'model', 'last_status', 'unavailable_limits',
    'unavailable_evidence', 'observed_at', 'token_limit', 'turn_limit',
    'time_limit_seconds', 'max_concurrent_runs', 'available', 'value', 'source',
    'reason', 'status', 'code', 'error',
})

LIMIT_FIELDS = ('token_limit', 'turn_limit', 'time_limit_seconds', 'max_concurrent_runs')
RUN_LIMIT_FIELDS = ('token_limit', 'turn_limit', 'time_limit_seconds')
BOUNDS = {
    'token_limit': (1, 10 ** 12),
    'turn_limit': (1, 10000),
    'time_limit_seconds': (1, 604800),
    'max_concurrent_runs': (1, 1000),
}
MAX_LIMIT_VALUE = max(high for _, high in BOUNDS.values())
TERMINAL_RUN_STATUSES = frozenset({'completed', 'failed', 'cancelled', 'interrupted', 'stopped'})
VERIFIED_LIMIT_KINDS = LIMIT_FIELDS

STATE_SCHEMA = '''
CREATE TABLE IF NOT EXISTS run_states (
    bot TEXT NOT NULL,
    request_id TEXT NOT NULL,
    run_id TEXT,
    session_id TEXT,
    budget_revision TEXT,
    budget_json TEXT,
    state TEXT NOT NULL,
    limit_kind TEXT,
    limit_value INTEGER,
    observed_json TEXT,
    progress_json TEXT,
    created_at TEXT,
    updated_at TEXT,
    PRIMARY KEY(bot, request_id)
);
'''


def _empty_limits():
    return {field: None for field in LIMIT_FIELDS}


def _empty_store():
    return {'version': 1, 'default': _empty_limits(), 'bots': {}}


def _unique_object(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError('duplicate key')
        out[key] = value
    return out


def _reject_constant(_value):
    raise ValueError('invalid constant')


def _loads_strict(raw):
    return json.loads(
        raw, object_pairs_hook=_unique_object, parse_constant=_reject_constant,
    )


def _validate_limit_value(field, value):
    if value is None:
        return None
    low, high = BOUNDS[field]
    if type(value) is not int or not low <= value <= high:
        raise b.BridgeError(f'{field} must be an integer between {low} and {high}, or null')
    return value


def _normalize_limits(value, *, input_value=False):
    if not isinstance(value, dict):
        if input_value:
            raise b.BridgeError('Invalid run budget limits')
        raise b.BridgeError('Invalid run budget configuration')
    if set(value) - set(LIMIT_FIELDS):
        if input_value:
            raise b.BridgeError('Invalid run budget limit field')
        raise b.BridgeError('Invalid run budget configuration')
    out = {}
    for field in LIMIT_FIELDS:
        try:
            out[field] = _validate_limit_value(field, value.get(field))
        except b.BridgeError:
            if input_value:
                raise
            raise b.BridgeError('Invalid run budget configuration') from None
    return out


def _normalize_store(data):
    if not isinstance(data, dict) or set(data) != {'version', 'default', 'bots'}:
        raise b.BridgeError('Invalid run budget configuration')
    if type(data.get('version')) is not int or data.get('version') != 1:
        raise b.BridgeError('Invalid run budget configuration')
    default_raw = data.get('default')
    if not isinstance(default_raw, dict):
        raise b.BridgeError('Invalid run budget configuration')
    default = _normalize_limits(default_raw)
    bots_raw = data.get('bots')
    if not isinstance(bots_raw, dict) or len(bots_raw) > MAX_CONFIG_BOTS:
        raise b.BridgeError('Invalid run budget configuration')
    bots = {}
    for name, limits in bots_raw.items():
        if (not isinstance(name, str) or name == 'default'
                or not b.PROFILE_ID.fullmatch(name)
                or not isinstance(limits, dict)):
            raise b.BridgeError('Invalid run budget configuration')
        bots[name] = _normalize_limits(limits)
    return {'version': 1, 'default': default, 'bots': bots}


def _canonical_revision(store):
    payload = json.dumps(store, sort_keys=True, ensure_ascii=True)
    return hashlib.sha256(payload.encode('utf-8')).hexdigest()


def _store_path():
    return b.BASE / CONFIG_NAME


def _state_path():
    return b.BASE / STATE_NAME


def _trusted_base(create=False):
    base = b.BASE
    try:
        info = base.lstat()
    except FileNotFoundError:
        if not create:
            return None
        try:
            base.mkdir(parents=True, exist_ok=True, mode=0o700)
            info = base.lstat()
        except OSError:
            raise b.BridgeError('Cannot create private bridge state directory') from None
    except OSError:
        raise b.BridgeError('Cannot inspect private bridge state directory') from None
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) & (0o077 if create else 0o022)):
        raise b.BridgeError('Refusing private bridge state directory: untrusted directory')
    return base


def _load_store():
    base = _trusted_base(False)
    if base is None:
        store = _empty_store()
        return store, _canonical_revision(store)
    path = _store_path()
    try:
        info = path.lstat()
    except FileNotFoundError:
        store = _empty_store()
        return store, _canonical_revision(store)
    except OSError:
        raise b.BridgeError('Cannot inspect run budget configuration') from None
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid() or info.st_nlink != 1):
        raise b.BridgeError('Refusing run budget configuration: untrusted file')
    try:
        raw = b._trusted_read_text(path, allow_missing=True, max_bytes=MAX_CONFIG_BYTES)
    except (b.BridgeError, OSError):
        raise b.BridgeError('Refusing run budget configuration: untrusted file') from None
    if raw is None:
        raise b.BridgeError('Run budget configuration is unavailable')
    try:
        data = _loads_strict(raw)
    except (TypeError, ValueError, RecursionError):
        raise b.BridgeError('Invalid run budget configuration') from None
    store = _normalize_store(data)
    return store, _canonical_revision(store)


def _ensure_base():
    return _trusted_base(True)


@contextmanager
def _config_lock():
    base = _ensure_base()
    lock_path = base / LOCK_NAME
    try:
        fd = os.open(
            lock_path,
            os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0),
            0o600,
        )
    except OSError:
        raise b.BridgeError('Cannot open run budget lock') from None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1):
            raise b.BridgeError('Refusing run budget lock: untrusted file')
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


def _resolve_from_store(name, store, revision):
    default = store['default']
    bot_limits = store['bots'].get(name, _empty_limits())
    effective = {}
    values = {}
    for field in LIMIT_FIELDS:
        override = bot_limits.get(field)
        if override is not None:
            effective[field] = {'value': override, 'source': 'bot_override'}
            values[field] = override
        else:
            value = default.get(field)
            effective[field] = {'value': value, 'source': 'default'}
            values[field] = value
    return dict(
        bot=name,
        effective=effective,
        limits=effective,
        effective_values=values,
        override={field: bot_limits.get(field) for field in LIMIT_FIELDS},
        defaults={field: default.get(field) for field in LIMIT_FIELDS},
        configured=any(value is not None for value in values.values()),
        revision=revision,
    )


def resolve_budget(bot):
    name, _ = b._profile_home(bot)
    store, revision = _load_store()
    return _resolve_from_store(name, store, revision)


def _enforcement():
    return {
        'token_limit': dict(
            mode='run_boundary',
            boundary='run_poll_status_and_reconcile',
            hard=False,
            hard_at_admission=False,
            hard_mid_run_preemption=False,
            mid_run_preemption=False,
            supported=True,
            requires_evidence=True,
            evidence='run data total_tokens or input_tokens+output_tokens (cache tokens ignored)',
            description=(
                'Evaluates observed run token usage at run boundaries and stops the run '
                'with state=stopped when observed >= limit. Hard mid-run preemption is not claimed.'
            ),
        ),
        'turn_limit': dict(
            mode='run_boundary',
            boundary='run_poll_status_and_reconcile',
            hard=False,
            hard_at_admission=False,
            hard_mid_run_preemption=False,
            mid_run_preemption=False,
            supported=True,
            requires_evidence=True,
            evidence='run data turn_count/turns/iterations/api_calls, or profile state.db assistant/tool messages',
            description=(
                'Evaluates observed turns at run boundaries and stops the run when '
                'observed >= limit. Hard mid-run preemption is not claimed.'
            ),
        ),
        'time_limit_seconds': dict(
            mode='run_boundary',
            boundary='run_poll_status_and_reconcile',
            hard=False,
            hard_at_admission=False,
            hard_mid_run_preemption=False,
            mid_run_preemption=False,
            supported=True,
            requires_evidence=True,
            evidence='current UTC time minus run started_at/created_at from budget state or operations',
            description=(
                'Evaluates elapsed wall-clock run time at run boundaries and stops the run '
                'when observed >= limit. Hard mid-run preemption is not claimed.'
            ),
        ),
        'max_concurrent_runs': dict(
            mode='admission',
            boundary='atomic_operation_admission',
            hard=True,
            hard_at_admission=True,
            hard_mid_run_preemption=False,
            mid_run_preemption=False,
            supported=True,
            requires_evidence=False,
            evidence='active non-terminal operations for the bot counted in the admission transaction',
            description=(
                'Hard admission limit: blocks new runs inside the existing BEGIN IMMEDIATE '
                'operations transaction with no operation insert and no dispatch.'
            ),
        ),
    }


def _unsupported_cases():
    return [
        'Hard mid-run preemption between run boundaries is not supported or claimed.',
        'Provider billing/cost limits, per-model budgets, and per-session budgets are not supported.',
        'Token and turn limits depend on gateway run usage or profile state.db message evidence; '
        'when evidence is unavailable, the limit is reported unavailable and no false stop occurs.',
        'Explicit-session (session_lock) chat calls have no run ID for token/turn/time boundaries; '
        'concurrency admission still counts active bot operations.',
        'Run budgets never increase themselves, restart a stopped run, or retry a stopped request.',
    ]


def _notes():
    return [
        'Configuration is stored privately at run_budgets.json (mode 0600) with optimistic revision checks.',
        'Preview writes nothing; apply requires explicit dry_run=False and records a redacted audit receipt.',
        'Per-bot overrides replace the full override object; null clears a field back to the default layer/unlimited.',
        'Stopped runs record the limit kind, limit value, observed evidence, and saved progress in run_budget_state.db.',
        'Token/turn/time limits are evaluated synchronously and the gateway stop API is called at most once.',
    ]


def get_bot_run_budget(bot: str) -> dict:
    """Return resolved per-bot limits, provenance, and enforcement limitations."""
    name, _ = b._profile_home(bot)
    resolved = resolve_budget(name)
    return dict(
        bot=name,
        effective=resolved['effective'],
        limits=resolved['effective'],
        resolved=resolved['effective'],
        override=resolved['override'],
        defaults=resolved['defaults'],
        configured=resolved['configured'],
        revision=resolved['revision'],
        enforcement=_enforcement(),
        enforcement_capabilities=_enforcement(),
        unsupported_cases=_unsupported_cases(),
        notes=_notes(),
        observed_at=w.now(),
    )


def _proposal(name, store, revision, limits):
    after_store = {
        'version': 1,
        'default': dict(store['default']),
        'bots': {bot: dict(values) for bot, values in store['bots'].items()},
    }
    after_store['bots'][name] = dict(limits)
    after_revision = _canonical_revision(after_store)
    return after_store, after_revision


def _set_result(name, before, after, current_revision, after_revision, *,
                dry_run, conflict):
    result = dict(
        bot=name,
        dry_run=dry_run,
        applied=False,
        before=before['effective'],
        after=after['effective'],
        before_resolved=before['effective'],
        after_resolved=after['effective'],
        before_effective=before['effective'],
        after_effective=after['effective'],
        before_override=before['override'],
        after_override=after['override'],
        override=after['override'],
        defaults=after['defaults'],
        effective=after['effective'],
        before_defaults=before['defaults'],
        after_defaults=after['defaults'],
        before_configured=before['configured'],
        after_configured=after['configured'],
        configured=after['configured'],
        previous_revision=current_revision,
        current_revision=current_revision,
        revision=current_revision,
        proposed_revision=after_revision,
        revision_conflict=bool(conflict),
        unsupported_cases=_unsupported_cases(),
        notes=_notes(),
        observed_at=w.now(),
    )
    if conflict:
        result['status'] = 'revision_conflict'
        result['error'] = 'Run budget configuration changed; refresh the revision before retrying'
        if not dry_run:
            result['code'] = 'revision_conflict'
    elif not dry_run:
        result['applied'] = True
        result['revision'] = after_revision
    else:
        result['revision'] = current_revision
        result['after_revision'] = after_revision
    return result


def set_bot_run_budget(bot: str, token_limit: Optional[int] = None,
                       turn_limit: Optional[int] = None,
                       time_limit_seconds: Optional[int] = None,
                       max_concurrent_runs: Optional[int] = None,
                       expected_revision: str = '', dry_run: bool = True) -> dict:
    """Preview or atomically replace one bot's run budget overrides."""
    name, _ = b._profile_home(bot)
    if type(dry_run) is not bool:
        raise b.BridgeError('dry_run must be a boolean')
    if not isinstance(expected_revision, str):
        raise b.BridgeError('expected_revision must be a string')
    if len(expected_revision) > 256:
        raise b.BridgeError('expected_revision must be at most 256 characters')
    limits = _normalize_limits(dict(
        token_limit=token_limit,
        turn_limit=turn_limit,
        time_limit_seconds=time_limit_seconds,
        max_concurrent_runs=max_concurrent_runs,
    ), input_value=True)
    if dry_run:
        store, revision = _load_store()
        before = _resolve_from_store(name, store, revision)
        after_store, after_revision = _proposal(name, store, revision, limits)
        after = _resolve_from_store(name, after_store, after_revision)
        conflict = bool(expected_revision and expected_revision != revision)
        result = _set_result(name, before, after, revision, after_revision,
                             dry_run=True, conflict=conflict)
        # Preview must not write audit; leave revision_conflict as a field, not govern's code trigger.
        result.pop('code', None)
        return result
    with _config_lock() as base:
        store, revision = _load_store()
        before = _resolve_from_store(name, store, revision)
        after_store, after_revision = _proposal(name, store, revision, limits)
        after = _resolve_from_store(name, after_store, after_revision)
        if expected_revision and expected_revision != revision:
            return _set_result(name, before, after, revision, after_revision,
                               dry_run=False, conflict=True)
        content = json.dumps(after_store, indent=2, sort_keys=True) + '\n'
        b._atomic_write_text(base / CONFIG_NAME, content, 0o600)
        w.record_audit(
            name, 'set_bot_run_budget', 'operate',
            revision=after_revision, before_hash=revision, after_hash=after_revision,
        )
        result = _set_result(name, before, after, revision, after_revision,
                             dry_run=False, conflict=False)
        result['audit'] = dict(
            action='set_bot_run_budget',
            outcome='success',
            revision=after_revision,
            before_hash=revision,
            after_hash=after_revision,
        )
        return result


# --------------------------------------------------------------------------------------
# Private run budget state store
# --------------------------------------------------------------------------------------

def _safe_text(value, limit=MAX_TEXT):
    if value is None:
        return ''
    if isinstance(value, str):
        text = value
    elif value is True or value is False:
        text = str(value)
    elif type(value) in (int, float):
        text = str(value)
    else:
        return ''
    raw_limit = max(limit * 4, 2000)
    if len(text) > raw_limit:
        text = text[:raw_limit]
    try:
        text = w.redact(text)
    except Exception:
        text = ''
    return text.strip()[:limit]


def _sanitize(value, depth=0, allow_sensitive_strings=False):
    if depth > 6:
        return None
    if value is None or type(value) is bool:
        return value
    if type(value) is int:
        return value if abs(value) <= MAX_OBSERVED_COUNT else None
    if isinstance(value, float):
        if not math.isfinite(value) or abs(value) > MAX_OBSERVED_COUNT:
            return None
        return round(value, 3)
    if isinstance(value, str):
        return _safe_text(value, MAX_TEXT)
    if isinstance(value, dict):
        out = {}
        for key, item in islice(value.items(), 50):
            raw_key = str(key)
            name = _safe_text(raw_key, 64) or '[REDACTED]'
            sensitive = bool(SENSITIVE_KEY.search(raw_key) or SENSITIVE_KEY.search(name))
            lowered = raw_key.strip().lower()
            if sensitive and lowered not in SAFE_STATE_KEYS:
                out[name] = '[REDACTED]'
            elif sensitive and isinstance(item, str) and not allow_sensitive_strings:
                out[name] = '[REDACTED]'
            else:
                out[name] = _sanitize(
                    item, depth + 1,
                    allow_sensitive_strings or lowered == 'unavailable_evidence',
                )
        return out
    if isinstance(value, (list, tuple)):
        return [_sanitize(item, depth + 1, allow_sensitive_strings)
                for item in islice(value, 100)]
    return None


def _parse_json(raw, default):
    if not isinstance(raw, str) or not raw or len(raw) > MAX_STATE_JSON_BYTES:
        return default
    try:
        value = _loads_strict(raw)
    except (TypeError, ValueError, RecursionError):
        return default
    return _sanitize(value)


def _ensure_base_write():
    return _ensure_base()


@contextmanager
def _state_db():
    base = _ensure_base_write()
    path = base / STATE_NAME
    try:
        fd = os.open(
            path,
            os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0),
            0o600,
        )
    except OSError:
        raise b.BridgeError('Cannot open run budget state store') from None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1):
            raise b.BridgeError('Refusing run budget state store: untrusted file')
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
    finally:
        os.close(fd)
    for suffix in ('-wal', '-shm'):
        sidecar = str(path) + suffix
        try:
            side_info = os.lstat(sidecar)
        except FileNotFoundError:
            continue
        except OSError:
            raise b.BridgeError('Refusing run budget state store: untrusted file') from None
        if (stat.S_ISLNK(side_info.st_mode) or not stat.S_ISREG(side_info.st_mode)
                or side_info.st_uid != os.getuid() or side_info.st_nlink != 1):
            raise b.BridgeError('Refusing run budget state store: untrusted file')
    try:
        db = sqlite3.connect(str(path), timeout=10)
    except sqlite3.Error:
        raise b.BridgeError('Run budget state store is unavailable') from None
    try:
        after = path.lstat()
        if ((after.st_dev, after.st_ino) != (info.st_dev, info.st_ino)
                or not stat.S_ISREG(after.st_mode)
                or after.st_uid != os.getuid() or after.st_nlink != 1):
            raise b.BridgeError('Refusing run budget state store: untrusted file')
    except OSError:
        db.close()
        raise b.BridgeError('Refusing run budget state store: untrusted file') from None
    except BaseException:
        db.close()
        raise
    db.row_factory = sqlite3.Row
    try:
        try:
            db.executescript(STATE_SCHEMA)
        except sqlite3.Error:
            raise b.BridgeError('Run budget state store schema is unavailable') from None
        try:
            with db:
                yield db
        except sqlite3.Error:
            raise b.BridgeError('Run budget state store is unavailable') from None
    finally:
        db.close()


def _read_state_rows(bot, request_id='', run_id='', limit=MAX_STATES):
    try:
        base = _trusted_base(False)
    except b.BridgeError:
        return [], False, 'Run budget state store is unavailable or untrusted'
    if base is None:
        return [], False, 'Run budget state store is not present'
    path = _state_path()
    try:
        info = path.lstat()
    except FileNotFoundError:
        return [], False, 'Run budget state store is not present'
    except OSError:
        return [], False, 'Run budget state store is unavailable or untrusted'
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid() or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) & 0o022):
        return [], False, 'Run budget state store is unavailable or untrusted'
    for suffix in ('-wal', '-shm'):
        sidecar = str(path) + suffix
        try:
            side_info = os.lstat(sidecar)
        except FileNotFoundError:
            continue
        except OSError:
            return [], False, 'Run budget state store is unavailable or untrusted'
        if (stat.S_ISLNK(side_info.st_mode) or not stat.S_ISREG(side_info.st_mode)
                or side_info.st_uid != os.getuid() or side_info.st_nlink != 1
                or stat.S_IMODE(side_info.st_mode) & 0o022):
            return [], False, 'Run budget state store is unavailable or untrusted'
    wanted = (
        'bot', 'request_id', 'run_id', 'session_id', 'budget_revision',
        'budget_json', 'state', 'limit_kind', 'limit_value', 'observed_json',
        'progress_json', 'created_at', 'updated_at',
    )
    try:
        with b._read_sqlite(path, allow_closed_wal=True) as db:
            cols = {str(row[1]) for row in db.execute('PRAGMA table_info(run_states)').fetchall()}
            if not {'bot', 'request_id', 'state'} <= cols:
                return [], False, 'Run budget state store schema is unavailable'
            selected = [col for col in wanted if col in cols]
            params = []
            expressions = []
            for col in selected:
                if col in ('budget_json', 'observed_json', 'progress_json'):
                    expressions.append(
                        f"CASE WHEN typeof({col})='text' AND length({col}) <= ? THEN {col} ELSE NULL END AS {col}"
                    )
                    params.append(MAX_STATE_JSON_BYTES)
                elif col != 'limit_value':
                    expressions.append(
                        f"CASE WHEN typeof({col})='text' THEN substr({col},1,4096) ELSE {col} END AS {col}"
                    )
                else:
                    expressions.append(col)
            sql = 'SELECT ' + ', '.join(expressions) + ' FROM run_states WHERE bot=?'
            params.append(bot)
            if request_id:
                if 'request_id' not in cols:
                    return [], True, None
                sql += ' AND request_id=?'
                params.append(request_id)
            if run_id:
                if 'run_id' not in cols:
                    return [], True, None
                sql += ' AND run_id=?'
                params.append(run_id)
            if 'updated_at' in cols and 'created_at' in cols:
                sql += ' ORDER BY updated_at DESC, created_at DESC, request_id DESC'
            elif 'updated_at' in cols:
                sql += ' ORDER BY updated_at DESC, request_id DESC'
            else:
                sql += ' ORDER BY request_id DESC'
            sql += ' LIMIT ?'
            params.append(max(1, min(int(limit), MAX_STATES)))
            rows = [dict(row) for row in db.execute(sql, params).fetchall()]
            return rows, True, None
    except (b.BridgeError, sqlite3.Error, OSError, ValueError, TypeError):
        return [], False, 'Run budget state store is unavailable or untrusted'


def _public_state(row):
    observed = _parse_json(row.get('observed_json'), {})
    progress = _parse_json(row.get('progress_json'), {})
    budget = _parse_json(row.get('budget_json'), {})
    if not isinstance(observed, dict):
        observed = {}
    if not isinstance(progress, dict):
        progress = {}
    if not isinstance(budget, dict):
        budget = {}
    state = 'stopped' if row.get('state') == 'stopped' else 'active'
    limit_kind = _safe_text(row.get('limit_kind'), 64) or None
    limit_value = row.get('limit_value')
    if type(limit_value) is not int or not 0 <= limit_value <= MAX_LIMIT_VALUE:
        limit_value = None
    unavailable_limits = observed.get('unavailable_limits')
    if not isinstance(unavailable_limits, list):
        unavailable_limits = progress.get('unavailable_limits')
    if not isinstance(unavailable_limits, list):
        unavailable_limits = []
    unavailable_limits = [item for item in unavailable_limits if isinstance(item, str)][:20]
    unavailable_evidence = observed.get('unavailable_evidence')
    if not isinstance(unavailable_evidence, dict):
        unavailable_evidence = progress.get('unavailable_evidence')
    if not isinstance(unavailable_evidence, dict):
        unavailable_evidence = {}
    created_at = _safe_text(row.get('created_at'), 64) or None
    updated_at = _safe_text(row.get('updated_at'), 64) or None
    stopped = state == 'stopped'
    return dict(
        bot=_safe_text(row.get('bot'), 64),
        request_id=_safe_text(row.get('request_id'), 255),
        run_id=_safe_text(row.get('run_id'), 128) or '',
        session_id=_safe_text(row.get('session_id'), 128) or '',
        budget_revision=_safe_text(row.get('budget_revision'), 128) or '',
        budget=budget,
        state=state,
        stopped_reason=limit_kind if stopped else None,
        limit_kind=limit_kind if stopped else None,
        limit_value=limit_value if stopped else None,
        observed=observed,
        progress=progress,
        unavailable_limits=unavailable_limits,
        unavailable_evidence=unavailable_evidence,
        unsupported_limits=list(unavailable_limits),
        created_at=created_at,
        updated_at=updated_at,
        started_at=created_at,
    )


def get_bot_run_budget_state(bot: str, run_id: str = '', request_id: str = '') -> dict:
    """Read redacted run budget state rows for one policy-visible bot."""
    name, _ = b._profile_home(bot)
    if not isinstance(run_id, str):
        raise b.BridgeError('Invalid run ID')
    rid = run_id.strip()
    if run_id and not rid:
        raise b.BridgeError('Invalid run ID')
    if rid and not b.RUN_ID.fullmatch(rid):
        raise b.BridgeError('Invalid run ID')
    if not isinstance(request_id, str):
        raise b.BridgeError('Invalid request_id')
    if request_id and (len(request_id) > 255
                       or any(ord(ch) < 33 or ord(ch) > 126 for ch in request_id)):
        raise b.BridgeError('request_id must be 1-255 visible ASCII characters')
    rows, available, reason = _read_state_rows(name, request_id=request_id, run_id=rid)
    states = [_public_state(row) for row in rows]
    result = dict(
        bot=name,
        states=states,
        count=len(states),
        observed_at=w.now(),
    )
    if request_id:
        result['request_id'] = request_id
    if rid:
        result['run_id'] = rid
    if available:
        result['store_available'] = True
        result['unavailable_reason'] = None
    else:
        result['store_available'] = False
        result['unavailable_reason'] = reason
    return result


def get_state(bot, request_id):
    """Internal safe read for one request state; returns None when unavailable."""
    name = bot.strip().lower() if isinstance(bot, str) else bot
    if not isinstance(name, str) or not isinstance(request_id, str):
        return None
    rows, _, _ = _read_state_rows(name, request_id=request_id, limit=1)
    return _public_state(rows[0]) if rows else None


def states_for_run(bot, run_id):
    name = bot.strip().lower() if isinstance(bot, str) else bot
    if not isinstance(name, str) or not isinstance(run_id, str):
        return []
    rows, _, _ = _read_state_rows(name, run_id=run_id, limit=MAX_STATES)
    return [_public_state(row) for row in rows]


def _get_row(db, bot, request_id):
    row = db.execute('SELECT * FROM run_states WHERE bot=? AND request_id=?',
                     (bot, request_id)).fetchone()
    return dict(row) if row else None


def create_run_state(bot, request_id, budget=None, run_id='', session_id='', started_at=None):
    """Create the initial active state snapshot before dispatch when budgets are configured."""
    if not isinstance(bot, str) or not isinstance(request_id, str):
        raise b.BridgeError('Invalid run budget state identifier')
    name = bot.strip().lower()
    if (not name or not request_id or len(request_id) > 255
            or any(ord(ch) < 33 or ord(ch) > 126 for ch in request_id)):
        raise b.BridgeError('Invalid run budget state identifier')
    if budget is None:
        budget = resolve_budget(name)
    if not budget.get('configured'):
        return None
    stamp = _safe_text(started_at if started_at is not None else w.now(), 64) or _safe_text(w.now(), 64)
    values = {field: budget['effective_values'].get(field) for field in LIMIT_FIELDS}
    observed = {
        'tokens': None,
        'turns': None,
        'time_seconds': None,
        'unavailable_limits': [],
        'unavailable_evidence': {},
    }
    progress = dict(
        request_id=_safe_text(request_id, 255),
        run_id=_safe_text(run_id, 128),
        session_id=_safe_text(session_id, 128),
        started_at=stamp,
        progress_at=stamp,
        progress_ts=stamp,
    )
    with _state_db() as db:
        db.execute('BEGIN IMMEDIATE')
        existing = _get_row(db, name, request_id)
        if existing:
            return _public_state(existing)
        try:
            db.execute(
                'INSERT INTO run_states (bot, request_id, run_id, session_id, budget_revision, '
                'budget_json, state, limit_kind, limit_value, observed_json, progress_json, '
                'created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',
                (
                    name, request_id, _safe_text(run_id, 128), _safe_text(session_id, 128),
                    _safe_text(budget.get('revision'), 128),
                    json.dumps(_sanitize(values), sort_keys=True),
                    'active', None, None,
                    json.dumps(_sanitize(observed), sort_keys=True),
                    json.dumps(_sanitize(progress), sort_keys=True),
                    stamp, stamp,
                ),
            )
        except sqlite3.IntegrityError:
            existing = _get_row(db, name, request_id)
            if existing:
                return _public_state(existing)
            raise
        row = _get_row(db, name, request_id)
    return _public_state(row)


def _nonneg_int(value):
    if type(value) is not int or not 0 <= value <= MAX_OBSERVED_COUNT:
        return None
    return value


def _valid_epoch(value):
    if value is True or value is False:
        return None
    try:
        raw = w.epoch(value)
    except (TypeError, ValueError, OverflowError, OSError):
        return None
    if raw is None or not math.isfinite(raw) or abs(raw) > MAX_EPOCH:
        return None
    return raw


def _extract_token_usage(data):
    if not isinstance(data, dict):
        return None, None, 'Run data is unavailable'
    candidates = []
    for key in ('usage', 'metrics'):
        item = data.get(key)
        if isinstance(item, dict):
            candidates.append((key, item))
    candidates.append(('run_data', data))
    for label, source in candidates:
        value = _nonneg_int(source.get('total_tokens'))
        if value is not None:
            return value, f'{label}.total_tokens', None
    for label, source in candidates:
        inp = _nonneg_int(source.get('input_tokens'))
        out = _nonneg_int(source.get('output_tokens'))
        if inp is not None and out is not None:
            total = inp + out
            if total <= MAX_OBSERVED_COUNT:
                return total, f'{label}.input_tokens+output_tokens', None
    return None, None, 'Run data has no valid token usage evidence (cache tokens ignored)'


def _extract_turn_usage(data):
    if not isinstance(data, dict):
        return None, None, 'Run data is unavailable'
    candidates = []
    for key in ('usage', 'metrics'):
        item = data.get(key)
        if isinstance(item, dict):
            candidates.append((key, item))
    candidates.append(('run_data', data))
    for label, source in candidates:
        for field in ('turn_count', 'turns', 'iterations', 'api_calls'):
            value = _nonneg_int(source.get(field))
            if value is not None:
                return value, f'{label}.{field}', None
    return None, None, 'Run data has no valid turn count evidence'


def _count_profile_turns(bot, session_id, start_epoch):
    if not isinstance(session_id, str) or not session_id:
        return None, 'Turn count unavailable: run has no session_id for message evidence'
    try:
        with b._read_store(bot) as (_, db):
            cols = {str(row[1]) for row in db.execute('PRAGMA table_info(messages)').fetchall()}
            if not {'session_id', 'role'} <= cols:
                return None, 'Profile state.db messages table is unavailable or lacks required columns'
            ts_col = next((col for col in ('timestamp', 'created_at', 'ts') if col in cols), None)
            if ts_col is None:
                return None, 'Profile state.db messages table has no timestamp column; turn count evidence unavailable'
            rows = db.execute(
                'SELECT lower(role) AS role, ' + ts_col + ' AS ts FROM messages '
                "WHERE session_id=? AND lower(role) IN ('assistant','tool') LIMIT 50000",
                (session_id,),
            ).fetchall()
            if not rows:
                return 0, 'profile_state_messages (assistant/tool messages since run start)'
            count = 0
            for row in rows:
                epoch = _valid_epoch(row['ts']) if row['ts'] is not None else None
                if epoch is None:
                    return None, 'Message timestamps in profile state.db are unavailable or unparseable'
                if start_epoch is None or epoch >= start_epoch:
                    count += 1
            return count, 'profile_state_messages (assistant/tool messages since run start)'
    except (b.BridgeError, sqlite3.Error, OSError, ValueError, TypeError):
        return None, 'Profile state.db message evidence is unavailable or untrusted'


def _route_from_data(data):
    if not isinstance(data, dict):
        return None
    runtime = data.get('runtime') if isinstance(data.get('runtime'), dict) else {}
    provider = runtime.get('provider') or data.get('provider')
    model = runtime.get('model') or data.get('model')
    if provider is None and model is None:
        return None
    route = {}
    if provider is not None:
        route['provider'] = _safe_text(provider, 100)
    if model is not None:
        route['model'] = _safe_text(model, 100)
    return route


def _observed_record(value, available, source, reason=None):
    record = dict(
        value=value,
        available=bool(available),
        source=_safe_text(source, 160),
    )
    if reason:
        record['reason'] = _safe_text(reason, 300)
    return record


def _decision_from_stopped_row(row):
    public = _public_state(row)
    progress = public['progress'] if isinstance(public['progress'], dict) else {}
    observed = public['observed'] if isinstance(public['observed'], dict) else {}
    stop_requested = bool(progress.get('stop_requested'))
    run_id = public.get('run_id') or ''
    return dict(
        configured=True,
        bot=public['bot'],
        request_id=public['request_id'],
        run_id=run_id,
        session_id=public.get('session_id') or '',
        state='stopped',
        decision='stop',
        should_stop=False,
        already_stopped=True,
        stopped_reason=public.get('limit_kind'),
        limit_kind=public.get('limit_kind'),
        limit_value=public.get('limit_value'),
        observed=observed,
        progress=progress,
        budget_revision=public.get('budget_revision') or '',
        budget=public.get('budget') if isinstance(public.get('budget'), dict) else {},
        unavailable_limits=public.get('unavailable_limits') or [],
        unavailable_evidence=public.get('unavailable_evidence') or {},
        unsupported_limits=public.get('unsupported_limits') or [],
        stop_requested=stop_requested,
        stop_pending=bool(run_id and not stop_requested),
    )


def evaluate_run(bot, request_id, data=None, run_id='', session_id='',
                 started_at='', budget=None, now_iso=None):
    """Evaluate configured token/turn/time limits synchronously.

    Returns a decision dict and persists observed evidence/progress/stopped state.
    The caller (wave2) performs the async gateway stop call exactly once.
    """
    if not isinstance(bot, str) or not isinstance(request_id, str):
        return dict(configured=False, decision='allow', state='active')
    name = bot.strip().lower()
    existing_row = None
    state_present = _state_path().exists() or _state_path().is_symlink()
    if state_present:
        rows, available, reason = _read_state_rows(name, request_id=request_id, limit=1)
        if not available and reason and reason != 'Run budget state store is not present':
            return dict(
                configured=False,
                available=False,
                decision='unavailable',
                state='unknown',
                error='Run budget state store is unavailable or untrusted',
                unavailable_evidence={'state_store': reason},
            )
        if rows:
            existing_row = rows[0]
    if existing_row is not None:
        stored_budget = _parse_json(existing_row.get('budget_json'), None)
        if not isinstance(stored_budget, dict) or any(
                field not in stored_budget for field in LIMIT_FIELDS):
            return dict(
                configured=False,
                available=False,
                decision='unavailable',
                state='unknown',
                error='Run budget state snapshot is malformed',
                unavailable_evidence={'state_store': 'Stored budget snapshot is malformed'},
            )
        budget_values = {}
        budget_revision = _safe_text(existing_row.get('budget_revision'), 128)
        # Validate stored values did not smuggle malformed types or out-of-range limits.
        for field in LIMIT_FIELDS:
            raw_value = stored_budget.get(field)
            low, high = BOUNDS[field]
            if raw_value is not None and (type(raw_value) is not int or not low <= raw_value <= high):
                return dict(
                    configured=False,
                    available=False,
                    decision='unavailable',
                    state='unknown',
                    error='Run budget state snapshot is malformed',
                    unavailable_evidence={'state_store': 'Stored budget snapshot is malformed'},
                )
            budget_values[field] = raw_value
        if existing_row.get('state') == 'stopped':
            return _decision_from_stopped_row(existing_row)
    else:
        if budget is None:
            budget = resolve_budget(name)
        if not budget.get('configured'):
            return dict(configured=False, decision='allow', state='active',
                        bot=name, request_id=request_id)
        budget_values = {field: budget['effective_values'].get(field) for field in LIMIT_FIELDS}
        budget_revision = budget.get('revision', '')
    configured_run_limits = [field for field in RUN_LIMIT_FIELDS
                             if budget_values.get(field) is not None]
    if not configured_run_limits and existing_row is not None:
        # Only concurrency is configured; nothing to evaluate at run boundaries,
        # but keep run/session identifiers current for state lookups.
        progress = _parse_json(existing_row.get('progress_json'), {})
        observed = _parse_json(existing_row.get('observed_json'), {})
        if not isinstance(progress, dict):
            progress = {}
        if not isinstance(observed, dict):
            observed = {}
        new_run_id = _safe_text(run_id, 128) or (
            _safe_text(data.get('run_id'), 128) if isinstance(data, dict) else ''
        ) or _safe_text(existing_row.get('run_id'), 128)
        new_session_id = _safe_text(session_id, 128) or (
            _safe_text(data.get('session_id'), 128) if isinstance(data, dict) else ''
        ) or _safe_text(existing_row.get('session_id'), 128)
        if (new_run_id != _safe_text(existing_row.get('run_id'), 128)
                or new_session_id != _safe_text(existing_row.get('session_id'), 128)):
            stamp = _safe_text(now_iso or w.now(), 64)
            progress.update(
                request_id=_safe_text(request_id, 255), run_id=new_run_id,
                session_id=new_session_id, progress_at=stamp, progress_ts=stamp,
            )
            try:
                with _state_db() as db:
                    db.execute('BEGIN IMMEDIATE')
                    row = _get_row(db, name, request_id)
                    if row is not None and row.get('state') != 'stopped':
                        db.execute(
                            'UPDATE run_states SET run_id=?, session_id=?, progress_json=?, '
                            'updated_at=? WHERE bot=? AND request_id=?',
                            (
                                new_run_id, new_session_id,
                                json.dumps(_sanitize(progress), sort_keys=True),
                                stamp, name, request_id,
                            ),
                        )
            except b.BridgeError:
                pass
        return dict(
            configured=True, bot=name, request_id=request_id,
            run_id=new_run_id,
            session_id=new_session_id,
            state='active', decision='allow', should_stop=False, already_stopped=False,
            stopped_reason=None, limit_kind=None, limit_value=None,
            observed=observed, progress=progress, budget_revision=budget_revision,
            budget=budget_values, unavailable_limits=[], unavailable_evidence={},
            unsupported_limits=[], stop_requested=bool(progress.get('stop_requested')),
            stop_pending=False,
        )

    now_value = _safe_text(now_iso or w.now(), 64)
    now_epoch = _valid_epoch(now_value)
    if now_epoch is None:
        now_epoch = _valid_epoch(w.now())
    created_at = _safe_text(
        (existing_row.get('created_at') if existing_row else None) or started_at or None,
        64,
    ) or None
    if not created_at and isinstance(data, dict):
        created_at = _safe_text(data.get('started_at') or data.get('created_at'), 64) or None
    if not created_at:
        created_at = now_value
    start_epoch = _valid_epoch(created_at) if created_at else None
    if start_epoch is None and started_at:
        start_epoch = _valid_epoch(_safe_text(started_at, 64))

    existing_progress = _parse_json(existing_row.get('progress_json'), {}) if existing_row else {}
    if not isinstance(existing_progress, dict):
        existing_progress = {}
    existing_observed = _parse_json(existing_row.get('observed_json'), {}) if existing_row else {}
    if not isinstance(existing_observed, dict):
        existing_observed = {}

    resolved_run_id = _safe_text(run_id, 128) or (
        _safe_text(data.get('run_id'), 128) if isinstance(data, dict) else ''
    ) or (
        _safe_text(existing_row.get('run_id'), 128) if existing_row else ''
    )
    resolved_session_id = _safe_text(session_id, 128) or (
        _safe_text(data.get('session_id'), 128) if isinstance(data, dict) else ''
    ) or (
        _safe_text(existing_row.get('session_id'), 128) if existing_row else ''
    )

    token_value, token_source, token_reason = _extract_token_usage(data)
    token_available = token_value is not None
    if not token_available:
        previous_tokens = _nonneg_int(existing_observed.get('tokens'))
        if previous_tokens is not None:
            token_value = previous_tokens
            token_available = True
            token_source = 'previous_observed_run_usage'
            token_reason = None

    turn_value, turn_source, turn_reason = _extract_turn_usage(data)
    if turn_value is None:
        if resolved_session_id and start_epoch is not None:
            turn_value, detail = _count_profile_turns(name, resolved_session_id, start_epoch)
            if turn_value is not None:
                turn_source = detail
            else:
                turn_reason = detail
        elif not resolved_session_id:
            turn_reason = 'Run has no turn counter and no session_id for profile message evidence'
        else:
            turn_reason = 'Run start time unavailable for profile message turn counting'
    turn_available = turn_value is not None
    if not turn_available:
        previous_turns = _nonneg_int(existing_observed.get('turns'))
        if previous_turns is not None:
            turn_value = previous_turns
            turn_available = True
            turn_source = 'previous_observed_run_usage'
            turn_reason = None

    time_value = None
    time_reason = 'Run started_at/created_at time evidence is unavailable'
    terminal_status = ''
    if isinstance(data, dict) and isinstance(data.get('status'), str):
        terminal_status = data.get('status').strip().lower()
    if terminal_status in TERMINAL_RUN_STATUSES:
        time_reason = 'Run is terminal; elapsed wall-clock time is not run duration evidence'
    elif start_epoch is not None and now_epoch is not None:
        elapsed = now_epoch - start_epoch
        if not math.isfinite(elapsed) or elapsed > MAX_OBSERVED_TIME:
            time_reason = 'Run started_at/created_at time evidence is out of range'
        else:
            time_value = round(max(0.0, elapsed), 3)
            time_reason = None
    time_available = time_value is not None

    unavailable_limits = []
    unavailable_evidence = {}
    stop_kind = None
    stop_limit = None
    stop_observed = None
    checks = (
        ('token_limit', 'tokens', token_available, token_value, token_reason),
        ('turn_limit', 'turns', turn_available, turn_value, turn_reason),
        ('time_limit_seconds', 'time_seconds', time_available, time_value, time_reason),
    )
    for field, _, available, observed_value, reason in checks:
        limit = budget_values.get(field)
        if limit is None:
            continue
        if not available:
            unavailable_limits.append(field)
            unavailable_evidence[field] = reason or 'Observed evidence is unavailable'
            continue
        if observed_value >= limit:
            stop_kind = field
            stop_limit = limit
            stop_observed = observed_value
            break

    observed = _sanitize(dict(
        tokens=token_value,
        turns=turn_value,
        time_seconds=time_value,
        token=_observed_record(token_value, token_available, token_source or 'unavailable', token_reason),
        turn=_observed_record(turn_value, turn_available, turn_source or 'unavailable', turn_reason),
        time=_observed_record(time_value, time_available, 'run_started_at' if time_available else 'unavailable', time_reason),
        unavailable_limits=list(unavailable_limits),
        unavailable_evidence=dict(unavailable_evidence),
        observed_at=now_value,
    ))
    if not isinstance(observed, dict):
        observed = {}
    progress = dict(existing_progress)
    progress.update(
        request_id=_safe_text(request_id, 255),
        run_id=resolved_run_id,
        session_id=resolved_session_id,
        tokens=token_value,
        turns=turn_value,
        time_seconds=time_value,
        token=token_value,
        turn=turn_value,
        time=time_value,
        observed=observed,
        progress_at=now_value,
        progress_ts=now_value,
        updated_at=now_value,
        unavailable_limits=list(unavailable_limits),
        unavailable_evidence=dict(unavailable_evidence),
    )
    route = _route_from_data(data)
    if route:
        progress['route'] = route
    if isinstance(data, dict) and data.get('status') is not None:
        progress['last_status'] = _safe_text(data.get('status'), 64)

    state_value = 'stopped' if stop_kind else 'active'
    limit_kind_value = stop_kind
    limit_value_value = stop_limit
    if stop_kind:
        progress['stopped_at'] = now_value
        progress['stopped_reason'] = stop_kind
        progress['limit_kind'] = stop_kind
        progress['limit_value'] = stop_limit
        progress['saved_progress'] = True

    budget_json = json.dumps(_sanitize({field: budget_values.get(field) for field in LIMIT_FIELDS}), sort_keys=True)
    observed_json = json.dumps(_sanitize(observed), sort_keys=True)
    progress_json = json.dumps(_sanitize(progress), sort_keys=True)
    try:
        with _state_db() as db:
            db.execute('BEGIN IMMEDIATE')
            row = _get_row(db, name, request_id)
            if row is not None and row.get('state') == 'stopped':
                return _decision_from_stopped_row(row)
            stamp = now_value
            if row is None:
                db.execute(
                    'INSERT INTO run_states (bot, request_id, run_id, session_id, budget_revision, '
                    'budget_json, state, limit_kind, limit_value, observed_json, progress_json, '
                    'created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',
                    (
                        name, request_id, resolved_run_id, resolved_session_id,
                        _safe_text(budget_revision, 128), budget_json, state_value,
                        limit_kind_value, limit_value_value, observed_json,
                        progress_json, created_at if isinstance(created_at, str) else stamp, stamp,
                    ),
                )
            else:
                db.execute(
                    'UPDATE run_states SET run_id=?, session_id=?, budget_revision=?, '
                    'budget_json=?, state=?, limit_kind=?, limit_value=?, observed_json=?, '
                    'progress_json=?, updated_at=? WHERE bot=? AND request_id=?',
                    (
                        resolved_run_id, resolved_session_id,
                        _safe_text(budget_revision, 128), budget_json, state_value,
                        limit_kind_value, limit_value_value, observed_json,
                        progress_json, stamp, name, request_id,
                    ),
                )
    except b.BridgeError:
        return dict(
            configured=False, available=False, decision='unavailable', state='unknown',
            error='Run budget state store is unavailable or untrusted',
            unavailable_evidence={'state_store': 'Run budget state store is unavailable or untrusted'},
        )
    stop_requested = bool(progress.get('stop_requested'))
    return dict(
        configured=True,
        bot=name,
        request_id=request_id,
        run_id=resolved_run_id,
        session_id=resolved_session_id,
        state=state_value,
        decision='stop' if stop_kind else 'allow',
        should_stop=bool(stop_kind),
        already_stopped=False,
        stopped_reason=stop_kind,
        limit_kind=limit_kind_value,
        limit_value=limit_value_value,
        observed=observed,
        progress=_parse_json(progress_json, {}),
        budget_revision=_safe_text(budget_revision, 128),
        budget={field: budget_values.get(field) for field in LIMIT_FIELDS},
        unavailable_limits=list(unavailable_limits),
        unavailable_evidence=dict(unavailable_evidence),
        unsupported_limits=list(unavailable_limits),
        stop_requested=stop_requested,
        stop_pending=bool(stop_kind and resolved_run_id and not stop_requested),
    )


def claim_stop(bot, request_id):
    """Atomically claim the single gateway stop attempt for a stopped run state."""
    name = bot.strip().lower()
    with _state_db() as db:
        db.execute('BEGIN IMMEDIATE')
        row = _get_row(db, name, request_id)
        if row is None or row.get('state') != 'stopped':
            return False
        progress = _parse_json(row.get('progress_json'), {})
        if not isinstance(progress, dict):
            progress = {}
        if progress.get('stop_requested'):
            return False
        stamp = w.now()
        progress['stop_requested'] = True
        progress['stop_requested_at'] = stamp
        db.execute(
            'UPDATE run_states SET progress_json=?, updated_at=? WHERE bot=? AND request_id=?',
            (json.dumps(_sanitize(progress), sort_keys=True), stamp, name, request_id),
        )
        return True


def mark_stop_result(bot, request_id, outcome, error=''):
    """Record the redacted outcome of the one stop attempt without changing state."""
    name = bot.strip().lower()
    stamp = w.now()
    with _state_db() as db:
        db.execute('BEGIN IMMEDIATE')
        row = _get_row(db, name, request_id)
        if row is None:
            return False
        progress = _parse_json(row.get('progress_json'), {})
        if not isinstance(progress, dict):
            progress = {}
        progress['stop_outcome'] = _safe_text(outcome, 64)
        progress['stop_error'] = _safe_text(error, 300) if error else ''
        progress['stop_completed_at'] = stamp
        db.execute(
            'UPDATE run_states SET progress_json=?, updated_at=? WHERE bot=? AND request_id=?',
            (json.dumps(_sanitize(progress), sort_keys=True), stamp, name, request_id),
        )
        return True
