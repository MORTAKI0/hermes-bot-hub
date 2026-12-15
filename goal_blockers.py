"""Read-only goal blocker and resumable checkpoint inspection.

Exposes why a bounded Hermes goal paused, what would unblock it, and the latest
usable progress checkpoint already recorded in Hub or native state. This module
never resumes, clears, or mutates a goal, never writes to any store, and never
fabricates checkpoint evidence. All returned text is redacted and bounded.
"""
import json
import os
import re
import sqlite3
import stat
import time

import goals
import run_budgets
import wave1 as w

b = None

MAX_REASON = 500
MAX_STEP = 300
MAX_GOAL_ROWS = 1000
MAX_OPERATIONS_RESULT = 65536
MAX_OPERATIONS_COLUMN = 4096
MAX_WAITING_PID = 10 ** 9
MAX_BLOCKER_CHECKS = 10 ** 6
MAX_METRIC = 10 ** 15
RESUME_HINT = '/goal resume'
NO_REASON = 'No pause reason recorded'
NO_CHECKPOINT_REASON = (
    'No run checkpoint evidence available for this goal session; nothing fabricated'
)
NO_GOAL_CHECKPOINT_REASON = (
    'No goal record found for this session; no checkpoint evidence available; '
    'nothing fabricated'
)
MISSING_REASON_RESUME = (
    'No blocker detail recorded; inspect goal state and receipts before '
    'explicitly running /goal resume'
)

STEP_KEYS = (
    'last_completed_step', 'completed_step', 'last_step', 'step', 'summary',
)
PROGRESS_TEXT_KEYS = (
    ('session_id', 128),
    ('run_id', 128),
    ('request_id', 255),
    ('last_status', 64),
    ('stop_outcome', 64),
    ('stop_error', 300),
    ('progress_at', 64),
    ('updated_at', 64),
)
PROGRESS_METRIC_KEYS = ('turns', 'tokens', 'time_seconds')
OPERATIONS_COLUMNS = (
    'bot', 'request_id', 'mode', 'session_id', 'run_id', 'actual_provider',
    'actual_model', 'model', 'status', 'result', 'error', 'updated_at',
    'created_at',
)

NEEDS_USER_PREFIX_RE = re.compile(
    r'^(?:needs[_ ]user\b\s*[:\-]?\s*|waiting on you\b\s*[:\-]?\s*|'
    r'judged unachievable\b\s*[:\-]?\s*)', re.I)
QUALITY_GATE_RE = re.compile(
    r'\bgate(?:s)?\b|verification\s+(?:fail(?:ed|ure|ing)?)|'
    r'verif(?:y|ied)\s+(?:fail(?:ed|ure|ing)?)', re.I)
SESSIONISH_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:@/+-]{0,127}\Z')
COMMAND_MARKER_RE = re.compile(r'\s*\$\s*')
COMMAND_FIELD_RE = re.compile(r'\b(command|cmd)\s*[:=]\s*.*\Z', re.I)
SHELL_COMMAND_RE = re.compile(
    r'\b(?:bash|sh|zsh|fish|curl|wget|python[0-9.]*|node|npm|npx|pytest|'
    r'make|go|git|rg|grep|sed|awk|cat|echo|printf|rm|cp|mv|chmod|chown|'
    r'sudo|docker|kubectl|helm|terraform|ansible|ssh|scp)\b[^\n\r]*\Z',
    re.I)
BUDGET_WORDS = (
    'budget', 'exhaust', 'limit', 'max_turns', 'out of turns', 'turns used',
    'turn limit', 'turn_limit', 'token limit', 'token_limit', 'time limit',
    'time_limit',
)


# --------------------------------------------------------------------------------------
# Safe text / numeric helpers
# --------------------------------------------------------------------------------------

def _safe_text(value, limit=MAX_REASON):
    return goals._safe_text(value, limit)


def _opt_safe(value, limit=MAX_REASON):
    text = _safe_text(value, limit)
    return text if text else None


def _safe_sessionish(value):
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw or len(raw) > 128 or not SESSIONISH_RE.fullmatch(raw):
        return None
    return _opt_safe(raw, 128)


def _safe_positive_int(value, high=MAX_WAITING_PID):
    if type(value) is not int or isinstance(value, bool):
        return None
    if 1 <= value <= high:
        return value
    return None


def _safe_bounded_int(value, low, high, default=0):
    if type(value) is not int or isinstance(value, bool):
        return default
    if low <= value <= high:
        return value
    return default


def _safe_metric(value):
    if type(value) is int and not isinstance(value, bool):
        return value if 0 <= value <= MAX_METRIC else None
    if type(value) is float:
        if goals._finite_number(value) is None:
            return None
        return value
    return None


def _safe_number(value):
    if value is None:
        return None
    number = goals._finite_number(value)
    if number is None:
        return None
    return number


def _strip_reason_prefix(text):
    current = text or ''
    for _ in range(3):
        updated = NEEDS_USER_PREFIX_RE.sub('', current, count=1).strip()
        if updated == current:
            break
        current = updated
    return current


def _waiting_fields(state):
    if not isinstance(state, dict):
        state = {}
    pid = _safe_positive_int(state.get('waiting_on_pid'))
    session = _safe_sessionish(state.get('waiting_on_session'))
    until = _safe_number(state.get('waiting_until'))
    if until is None or until <= 0:
        until = None
    return dict(
        waiting_on_pid=pid,
        waiting_on_session=session,
        waiting_until=until,
        waiting_reason=_safe_text(state.get('waiting_reason'), MAX_REASON),
    )


def _native_gate_failed(summary):
    if not isinstance(summary, dict):
        return False
    gates = summary.get('gates')
    if not isinstance(gates, list):
        return False
    for gate in gates[:goals.MAX_GATES]:
        if not isinstance(gate, dict):
            continue
        code = gate.get('last_exit_code')
        attempts = gate.get('attempts')
        if type(code) is int and not isinstance(code, bool):
            if code != 0:
                return True
            continue
        if type(attempts) is int and not isinstance(attempts, bool) and attempts > 0:
            return True
    return False


def _budget_signal(text):
    lowered = (text or '').lower()
    return any(word in lowered for word in BUDGET_WORDS)


def _run_budget_stopped(run_state):
    if not isinstance(run_state, dict):
        return False
    return bool(_opt_safe(run_state.get('stopped_reason'), 64))


def _sanitize_quality_reason(raw, summary):
    text = raw or ''
    text = COMMAND_MARKER_RE.split(text, maxsplit=1)[0]
    text = COMMAND_FIELD_RE.sub(r'\1 [REDACTED]', text).strip()
    text = SHELL_COMMAND_RE.sub('[REDACTED]', text).strip()
    text = text.rstrip(':; ').strip()
    text = _strip_reason_prefix(text)
    if not text and _native_gate_failed(summary):
        text = 'Quality gate verification failed'
    return _safe_text(text, MAX_REASON)


def _public_summary(summary, *, quality_gate=False):
    """Copy the public goal summary, removing raw shell commands from gate reasons."""
    if not isinstance(summary, dict):
        return summary
    public = dict(summary)
    for key in ('paused_reason', 'last_reason'):
        value = public.get(key)
        if not isinstance(value, str):
            continue
        if (QUALITY_GATE_RE.search(value)
                or (quality_gate and (
                    key == 'paused_reason'
                    or (key == 'last_reason' and not summary.get('paused_reason'))))):
            public[key] = _sanitize_quality_reason(value, summary)
    return public


def _blocker_identity(summary, state, now_ts, run_state=None):
    """Classify whether a goal is blocked and derive a concise blocker summary."""
    if not isinstance(summary, dict):
        raise b.BridgeError('Goal state is unavailable or malformed')
    if not isinstance(state, dict):
        state = {}
    status = summary.get('status')
    if status not in goals.GOAL_STATUSES and status != 'blocked':
        raise b.BridgeError('Goal state is unavailable or malformed')

    waiting = _waiting_fields(state)
    paused_reason = summary.get('paused_reason') or ''
    last_reason = summary.get('last_reason') or ''
    last_verdict = summary.get('last_verdict')
    verdict_lower = (last_verdict or '').strip().lower()
    waiting_reason = waiting['waiting_reason']
    paused_nonempty = bool(paused_reason)
    barrier_present = bool(
        waiting['waiting_on_pid'] is not None
        or waiting['waiting_on_session'] is not None
        or waiting['waiting_until'] is not None
    )
    active_wait = bool(
        waiting['waiting_on_pid'] is not None
        or waiting['waiting_on_session'] is not None
        or (waiting['waiting_until'] is not None
            and waiting['waiting_until'] > now_ts)
    )

    if status in ('done', 'cleared'):
        return dict(blocked=False, blocker=None, resume_condition=None,
                    resume_required=False, run_state=run_state)
    if status in ('paused', 'blocked'):
        blocked = True
    else:
        blocked = bool(active_wait or paused_nonempty)
    if not blocked:
        return dict(blocked=False, blocker=None, resume_condition=None,
                    resume_required=False, run_state=run_state)

    paused_lower = paused_reason.lower()
    combined = ' '.join(
        part for part in (paused_reason, last_reason,
                          last_verdict or '', waiting_reason or '')
        if part
    )

    needs_user = (
        paused_lower.startswith(('needs_user', 'needs user', 'waiting on you'))
        or verdict_lower == 'needs_user'
    )
    quality_gate = (
        verdict_lower == 'gate_failed'
        or bool(QUALITY_GATE_RE.search(combined))
        or _native_gate_failed(summary)
    )
    budget_exhausted = (
        _budget_signal(combined)
        or _run_budget_stopped(run_state)
        or (not combined
            and summary.get('max_turns', 0) > 0
            and summary.get('turns_used', 0) >= summary.get('max_turns', 0))
    )

    if needs_user:
        kind = 'needs_user'
    elif status == 'active' and active_wait:
        kind = 'active_waiting'
    elif barrier_present:
        kind = 'wait_barrier'
    elif quality_gate:
        kind = 'quality_gate'
    elif budget_exhausted:
        kind = 'budget_exhausted'
    elif (verdict_lower == 'blocked' or status == 'blocked'
          or paused_lower.startswith('judged unachievable')):
        kind = 'blocked'
    elif status == 'paused' or paused_nonempty:
        kind = 'paused'
    elif active_wait:
        kind = 'active_waiting'
    elif barrier_present:
        kind = 'wait_barrier'
    else:
        kind = 'paused'

    if paused_reason:
        raw_reason = paused_reason
    elif waiting_reason and barrier_present:
        raw_reason = waiting_reason
    elif last_reason:
        raw_reason = last_reason
    else:
        raw_reason = ''
    if kind == 'quality_gate':
        reason = _sanitize_quality_reason(raw_reason, summary)
    else:
        reason = _safe_text(_strip_reason_prefix(raw_reason), MAX_REASON)
    display_reason = reason or NO_REASON
    if not reason:
        resume_reason = ''
    else:
        resume_reason = reason

    if kind in ('wait_barrier', 'active_waiting'):
        targets = []
        if waiting['waiting_on_pid'] is not None:
            targets.append(f"process pid {waiting['waiting_on_pid']}")
        if waiting['waiting_on_session'] is not None:
            targets.append(f"session {waiting['waiting_on_session']}")
        if waiting['waiting_until'] is not None:
            targets.append(f"deadline {waiting['waiting_until']}")
        if targets:
            resume_condition = (
                'Wait for ' + ', '.join(targets)
                + ' to finish, then explicitly run /goal resume '
                '(no automatic resume)'
            )
        elif resume_reason:
            resume_condition = (
                f'Resolve the reported blocker: {resume_reason}, '
                'then explicitly run /goal resume'
            )
        else:
            resume_condition = MISSING_REASON_RESUME
    elif kind == 'needs_user':
        if resume_reason:
            resume_condition = (
                f'Resolve with the user: {resume_reason}; then reply that it '
                'is done or explicitly run /goal resume (no automatic resume)'
            )
        else:
            resume_condition = MISSING_REASON_RESUME
    elif kind == 'budget_exhausted':
        resume_condition = (
            'Raise or reset the goal/run budget explicitly, then run /goal resume'
        )
    elif kind == 'quality_gate':
        resume_condition = (
            'Fix the failing verification/quality gate, re-run verification, '
            'then explicitly run /goal resume'
        )
    else:
        if resume_reason:
            resume_condition = (
                f'Resolve the reported blocker: {resume_reason}, '
                'then explicitly run /goal resume'
            )
        else:
            resume_condition = MISSING_REASON_RESUME

    created_at = _safe_number(state.get('created_at')) or 0.0
    last_turn_at = _safe_number(state.get('last_turn_at')) or 0.0
    next_check = _safe_number(state.get('next_blocker_check_at')) or 0.0
    blocker = dict(
        kind=kind,
        reason=display_reason[:MAX_REASON],
        waiting_on_pid=waiting['waiting_on_pid'],
        waiting_on_session=waiting['waiting_on_session'],
        waiting_until=waiting['waiting_until'],
        blocker_checks=_safe_bounded_int(
            state.get('blocker_checks'), 0, MAX_BLOCKER_CHECKS, 0),
        next_blocker_check_at=next_check,
        last_verdict=_opt_safe(last_verdict, 64),
        since=created_at,
        last_turn_at=last_turn_at,
        resume_hint=RESUME_HINT,
    )
    return dict(
        blocked=True,
        blocker=blocker,
        resume_condition=resume_condition,
        resume_required=True,
        run_state=run_state,
    )


# --------------------------------------------------------------------------------------
# Native goal state (strict read-only)
# --------------------------------------------------------------------------------------

def _unique_object(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError('duplicate key')
        out[key] = value
    return out


def _parse_goal_state_safe(raw):
    """Parse bounded native goal state, allowing Hermes status 'blocked'."""
    if not isinstance(raw, str) or len(raw) > goals.MAX_GOAL_RAW:
        return None
    try:
        data = json.loads(raw, object_pairs_hook=_unique_object)
    except (TypeError, ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    goal = data.get('goal')
    if not isinstance(goal, str) or not goal.strip():
        return None
    status = data.get('status', 'active')
    if status not in goals.GOAL_STATUSES and status != 'blocked':
        return None
    return data


def _public_goal_summary(state):
    summary = goals._public_goal_summary(state)
    if summary is None:
        return None
    if isinstance(state, dict) and state.get('status') == 'blocked':
        summary['status'] = 'blocked'
    return summary


def _read_goal_record_strict(home, session_id):
    """Read a native goal record, distinguishing missing from malformed/unsafe."""
    path = home / 'state.db'
    if not goals._present(path):
        return None
    with b._read_sqlite(path, allow_closed_wal=True) as db:
        if not {'key', 'value'} <= goals._state_meta_columns(db):
            return None
        try:
            row = db.execute(
                "SELECT value FROM state_meta WHERE key = ? "
                "AND typeof(value) = 'text' AND length(value) <= ? LIMIT 1",
                ('goal:' + session_id, goals.MAX_GOAL_RAW)).fetchone()
            if row is None:
                present = db.execute(
                    'SELECT 1 FROM state_meta WHERE key = ? LIMIT 1',
                    ('goal:' + session_id,)).fetchone()
                if present is None:
                    return None
                raise b.BridgeError('Goal state is malformed or unsafe')
        except sqlite3.Error:
            raise b.BridgeError(
                'Profile database is unavailable or has an unsupported schema'
            ) from None
    raw = row['value']
    state = _parse_goal_state_safe(raw)
    if state is None:
        raise b.BridgeError('Goal state is malformed or unsafe')
    return dict(state=state, raw=raw, status=state.get('status', 'active'))


def _read_goal_records_safe(home):
    path = home / 'state.db'
    if not goals._present(path):
        return [], False
    with b._read_sqlite(path, allow_closed_wal=True) as db:
        if not {'key', 'value'} <= goals._state_meta_columns(db):
            return [], False
        try:
            rows = db.execute(
                "SELECT key, value FROM state_meta WHERE key GLOB 'goal:*' "
                "AND typeof(key) = 'text' AND length(key) <= ? "
                "AND typeof(value) = 'text' AND length(value) <= ? "
                'ORDER BY key LIMIT ?',
                (goals.MAX_GOAL_KEY_CHARS, goals.MAX_GOAL_RAW,
                 MAX_GOAL_ROWS + 1)).fetchall()
        except sqlite3.Error:
            raise b.BridgeError(
                'Profile database is unavailable or has an unsupported schema'
            ) from None
    truncated = len(rows) > MAX_GOAL_ROWS
    records = []
    for row in rows[:MAX_GOAL_ROWS]:
        key = row['key']
        if not isinstance(key, str) or not key.startswith('goal:'):
            continue
        session_id = key[5:]
        if not b.SESSION_ID.fullmatch(session_id):
            continue
        state = _parse_goal_state_safe(row['value'])
        if state is None:
            continue
        records.append(dict(
            session_id=session_id,
            state=state,
            raw=row['value'],
            status=state.get('status', 'active'),
        ))
    return records, truncated


# --------------------------------------------------------------------------------------
# Hub run budget state (read-only)
# --------------------------------------------------------------------------------------

def _load_run_states(name):
    try:
        rows, available, _reason = run_budgets._read_state_rows(
            name, limit=run_budgets.MAX_STATES)
    except Exception:
        return []
    if not available or not rows:
        return []
    states = []
    for row in rows[:run_budgets.MAX_STATES]:
        try:
            state = run_budgets._public_state(row)
        except Exception:
            continue
        if isinstance(state, dict):
            states.append(state)
    return states


def _match_run_state(states, session_id):
    for state in states:
        if not isinstance(state, dict):
            continue
        if state.get('session_id') == session_id:
            return state
        progress = state.get('progress')
        if isinstance(progress, dict) and progress.get('session_id') == session_id:
            return state
    return None


def _extract_step(mapping):
    if not isinstance(mapping, dict):
        return None
    for key in STEP_KEYS:
        value = mapping.get(key)
        if isinstance(value, str):
            text = _safe_text(value, MAX_STEP)
            if text:
                return text
    return None


def _safe_progress_summary(progress):
    if not isinstance(progress, dict):
        progress = {}
    out = {}
    for key in PROGRESS_METRIC_KEYS:
        out[key] = _safe_metric(progress.get(key))
    for key, limit in PROGRESS_TEXT_KEYS:
        out[key] = _opt_safe(progress.get(key), limit)
    saved = progress.get('saved_progress')
    out['saved_progress'] = saved if type(saved) is bool else False
    return out


def _base_checkpoint(summary):
    turns_used = summary.get('turns_used') if isinstance(summary, dict) else None
    max_turns = summary.get('max_turns') if isinstance(summary, dict) else None
    budget_remaining = (
        summary.get('budget_remaining') if isinstance(summary, dict) else None)
    return dict(
        available=False,
        source=None,
        last_completed_step=None,
        last_status=None,
        status=None,
        last_verdict=None,
        last_reason=None,
        turns_used=turns_used,
        max_turns=max_turns,
        budget_remaining=budget_remaining,
        run_id=None,
        request_id=None,
        saved_progress=False,
        stopped_reason=None,
        limit_kind=None,
        limit_value=None,
        mode=None,
        actual_provider=None,
        actual_model=None,
        model=None,
        updated_at=None,
        created_at=None,
        progress={},
        observed_at=None,
        sources=[],
        reason=None,
        read_only=True,
        fabricated=False,
    )


def _unavailable_checkpoint(summary, *, no_goal=False):
    checkpoint = _base_checkpoint(summary)
    checkpoint.update(
        available=False,
        source=None,
        last_completed_step=None,
        last_status=None,
        status=None,
        last_verdict=None,
        last_reason=None,
        saved_progress=False,
        sources=[],
        reason=NO_GOAL_CHECKPOINT_REASON if no_goal else NO_CHECKPOINT_REASON,
    )
    return checkpoint


def _run_budget_checkpoint(summary, state):
    checkpoint = _base_checkpoint(summary)
    progress = state.get('progress') if isinstance(state.get('progress'), dict) else {}
    request_id = _opt_safe(state.get('request_id'), 255)
    run_id = _opt_safe(state.get('run_id'), 128)
    session_id = _opt_safe(state.get('session_id'), 128) or _opt_safe(
        progress.get('session_id'), 128)
    stopped_reason = _opt_safe(state.get('stopped_reason'), 64) or _opt_safe(
        progress.get('stopped_reason'), 64)
    limit_kind = _opt_safe(state.get('limit_kind'), 64) or _opt_safe(
        progress.get('limit_kind'), 64)
    limit_value = state.get('limit_value')
    if (type(limit_value) is not int or isinstance(limit_value, bool)
            or not 0 <= limit_value <= run_budgets.MAX_LIMIT_VALUE):
        limit_value = None
    updated_at = _opt_safe(state.get('updated_at'), 64)
    created_at = _opt_safe(state.get('created_at'), 64)
    observed_at = (
        updated_at
        or created_at
        or _opt_safe(progress.get('updated_at'), 64)
        or _opt_safe(progress.get('progress_at'), 64)
    )
    last_status = (
        _opt_safe(progress.get('last_status'), 64)
        or _opt_safe(state.get('state'), 64)
    )
    saved_progress = progress.get('saved_progress')
    checkpoint.update(
        available=True,
        source='run_budget_state',
        last_completed_step=_extract_step(progress),
        last_status=last_status,
        status=_opt_safe(state.get('state'), 64),
        last_verdict=_opt_safe(summary.get('last_verdict'), 64) if summary else None,
        last_reason=_opt_safe(summary.get('last_reason'), MAX_REASON) if summary else None,
        run_id=run_id,
        request_id=request_id,
        saved_progress=saved_progress if type(saved_progress) is bool else False,
        stopped_reason=stopped_reason,
        limit_kind=limit_kind,
        limit_value=limit_value,
        updated_at=updated_at,
        created_at=created_at,
        progress=_safe_progress_summary(progress),
        observed_at=observed_at,
        sources=[dict(
            name='run_budget_state',
            kind='hub-sqlite',
            locator='run_budget_state.db:run_states',
            request_id=request_id,
            run_id=run_id,
            session_id=session_id,
        )],
        reason=None,
    )
    return checkpoint


# --------------------------------------------------------------------------------------
# Hub operations.db fallback checkpoint (read-only)
# --------------------------------------------------------------------------------------

def _trusted_sidecars(path):
    for suffix in ('-wal', '-shm', '-journal'):
        sidecar = str(path) + suffix
        try:
            info = os.lstat(sidecar)
        except FileNotFoundError:
            continue
        except OSError:
            return False
        if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid() or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) & 0o022):
            return False
    return True


def _load_operations_row(name, session_id):
    base = b.BASE
    try:
        base_info = base.lstat()
    except (FileNotFoundError, OSError):
        return None
    if (stat.S_ISLNK(base_info.st_mode) or not stat.S_ISDIR(base_info.st_mode)
            or base_info.st_uid != os.getuid()
            or stat.S_IMODE(base_info.st_mode) & 0o022):
        return None
    path = base / 'operations.db'
    try:
        info = path.lstat()
    except (FileNotFoundError, OSError):
        return None
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid() or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) & 0o022):
        return None
    if not _trusted_sidecars(path):
        return None
    try:
        with b._read_sqlite(path, allow_closed_wal=True) as db:
            try:
                cols = {str(row[1]) for row in db.execute(
                    'PRAGMA table_info(operations)').fetchall()}
            except sqlite3.Error:
                return None
            if not {'bot', 'session_id'} <= cols:
                return None
            selected = []
            for col in OPERATIONS_COLUMNS:
                if col not in cols:
                    continue
                if col == 'result':
                    selected.append(
                        "CASE WHEN typeof(result)='text' AND length(result) <= ? "
                        'THEN result ELSE NULL END AS result')
                else:
                    selected.append(
                        f"CASE WHEN typeof({col})='text' THEN "
                        f"substr({col},1,{MAX_OPERATIONS_COLUMN}) ELSE {col} END AS {col}")
            if not selected:
                return None
            order = [col for col in ('updated_at', 'created_at', 'request_id')
                     if col in cols]
            sql = ('SELECT ' + ', '.join(selected)
                   + ' FROM operations WHERE bot=? AND session_id=?')
            if order:
                sql += ' ORDER BY ' + ', '.join(col + ' DESC' for col in order)
            sql += ' LIMIT 1'
            params = [name, session_id]
            if 'result' in cols:
                # The result length bound is the only placeholder in the SELECT list.
                params = [MAX_OPERATIONS_RESULT] + params
            try:
                row = db.execute(sql, params).fetchone()
            except sqlite3.Error:
                return None
            if row is None:
                return None
            return dict(row)
    except (b.BridgeError, sqlite3.Error, OSError, ValueError, TypeError):
        return None


def _operations_result_step(raw):
    if not isinstance(raw, str) or not raw or len(raw) > MAX_OPERATIONS_RESULT:
        return None
    try:
        data = run_budgets._loads_strict(raw)
    except (TypeError, ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    return _extract_step(data)


def _operations_checkpoint(summary, name, session_id):
    row = _load_operations_row(name, session_id)
    if row is None:
        return None
    checkpoint = _base_checkpoint(summary)
    request_id = _opt_safe(row.get('request_id'), 255)
    run_id = _opt_safe(row.get('run_id'), 128)
    status = _opt_safe(row.get('status'), 64)
    actual_provider = _opt_safe(row.get('actual_provider'), 100)
    actual_model = (
        _opt_safe(row.get('actual_model'), 100)
        or _opt_safe(row.get('model'), 100)
    )
    updated_at = _opt_safe(row.get('updated_at'), 64)
    created_at = _opt_safe(row.get('created_at'), 64)
    checkpoint.update(
        available=True,
        source='operations',
        last_completed_step=_operations_result_step(row.get('result')),
        last_status=status,
        status=status,
        last_verdict=_opt_safe(summary.get('last_verdict'), 64) if summary else None,
        last_reason=_opt_safe(summary.get('last_reason'), MAX_REASON) if summary else None,
        run_id=run_id,
        request_id=request_id,
        saved_progress=False,
        mode=_opt_safe(row.get('mode'), 64),
        actual_provider=actual_provider,
        actual_model=actual_model,
        model=actual_model,
        updated_at=updated_at,
        created_at=created_at,
        observed_at=updated_at or created_at,
        sources=[dict(
            name='operations',
            kind='hub-sqlite',
            locator='operations.db:operations',
            request_id=request_id,
            run_id=run_id,
            session_id=_opt_safe(session_id, 128),
        )],
        reason=None,
    )
    return checkpoint


def _native_checkpoint(summary, session_id):
    meaningful = bool(
        summary.get('turns_used', 0) > 0
        or (goals._finite_number(summary.get('last_turn_at')) or 0.0) > 0
        or _opt_safe(summary.get('last_verdict'), 64)
        or _opt_safe(summary.get('last_reason'), MAX_REASON)
    )
    if not meaningful:
        return _unavailable_checkpoint(summary)
    checkpoint = _base_checkpoint(summary)
    created_at = _safe_number(summary.get('created_at')) or 0.0
    last_turn_at = _safe_number(summary.get('last_turn_at')) or 0.0
    observed_at = last_turn_at if last_turn_at > 0 else (
        created_at if created_at > 0 else None)
    last_reason = _opt_safe(summary.get('last_reason'), MAX_REASON)
    checkpoint.update(
        available=True,
        source='native_goal_state',
        last_completed_step=_opt_safe(last_reason, MAX_STEP),
        last_status=_opt_safe(summary.get('status'), 32),
        status=_opt_safe(summary.get('status'), 32),
        last_verdict=_opt_safe(summary.get('last_verdict'), 64),
        last_reason=last_reason,
        saved_progress=False,
        observed_at=observed_at,
        created_at=created_at,
        last_turn_at=last_turn_at,
        sources=[dict(
            name='native_goal_state',
            kind='profile-sqlite',
            locator=f'state.db:state_meta:goal:{session_id}',
            session_id=_opt_safe(session_id, 128),
        )],
        reason=None,
    )
    return checkpoint


def _build_checkpoint(name, session_id, summary, run_states):
    matched = _match_run_state(run_states, session_id)
    if matched is not None:
        return _run_budget_checkpoint(summary, matched), matched
    operations = _operations_checkpoint(summary, name, session_id)
    if operations is not None:
        return operations, matched
    return _native_checkpoint(summary, session_id), matched


# --------------------------------------------------------------------------------------
# Public tools
# --------------------------------------------------------------------------------------

def get_bot_goal_blocker(bot: str, session_id: str) -> dict:
    """Read one goal's blocker, resume condition, and latest checkpoint without resuming."""
    name, home = goals._authorize_bot(bot, 'read')
    session_id = goals._validate_session_id(session_id)
    record = _read_goal_record_strict(home, session_id)
    guard = goals._read_guard_record(name, session_id)
    guard_public = goals._guard_public(guard)
    observed_at = w.now()
    if record is None:
        return dict(
            code='goal_not_found',
            found=False,
            bot=name,
            owner=name,
            owner_bot=name,
            session_id=session_id,
            status=None,
            blocked=False,
            blocker=None,
            resume_condition=None,
            resume_required=False,
            auto_resume=False,
            resumed=False,
            resume_actions_performed=[],
            checkpoint=_unavailable_checkpoint(None, no_goal=True),
            goal=None,
            guard=guard_public,
            budget_exhausted=False,
            sources_checked=[
                'native_goal_state', 'goal_guard',
                'run_budget_state', 'operations',
            ],
            action_taken='none',
            mutated=False,
            read_only=True,
            observed_at=observed_at,
        )

    state = record['state']
    summary = _public_goal_summary(state)
    if summary is None:
        raise b.BridgeError('Goal state is malformed or unsafe')
    run_states = _load_run_states(name)
    now_ts = time.time()
    matched_run_state = _match_run_state(run_states, session_id)
    derived = _blocker_identity(summary, state, now_ts, matched_run_state)
    kind = (derived.get('blocker') or {}).get('kind')
    public_summary = _public_summary(summary, quality_gate=kind == 'quality_gate')
    checkpoint, _matched = _build_checkpoint(
        name, session_id, public_summary, run_states)
    blocked = bool(derived['blocked'])
    return dict(
        found=True,
        bot=name,
        owner=name,
        owner_bot=name,
        session_id=session_id,
        status=summary.get('status'),
        blocked=blocked,
        blocker=derived['blocker'],
        resume_condition=derived['resume_condition'],
        resume_required=bool(derived['resume_required']),
        auto_resume=False,
        resumed=False,
        resume_actions_performed=[],
        checkpoint=checkpoint,
        goal=public_summary,
        guard=guard_public,
        budget_exhausted=summary['turns_used'] >= summary['max_turns'],
        sources_checked=[
            'native_goal_state', 'goal_guard',
            'run_budget_state', 'operations',
        ],
        action_taken='none',
        mutated=False,
        read_only=True,
        observed_at=observed_at,
    )


def list_bot_goal_blockers(bot: str, limit: int = 50) -> dict:
    """List owner-scoped blocked or paused goals with derived blockers and checkpoints."""
    name, home = goals._authorize_bot(bot, 'read')
    if type(limit) is not int or isinstance(limit, bool) or not 1 <= limit <= 100:
        raise b.BridgeError('limit must be an integer from 1 to 100')
    records, scan_truncated = _read_goal_records_safe(home)
    guards = goals._read_guard_records(name)
    run_states = _load_run_states(name)
    now_ts = time.time()
    observed_at = w.now()
    blockers = []
    total_blocked = 0
    for record in records[:MAX_GOAL_ROWS]:
        session_id = record['session_id']
        state = record['state']
        summary = _public_goal_summary(state)
        if summary is None:
            continue
        matched = _match_run_state(run_states, session_id)
        identity = _blocker_identity(summary, state, now_ts, matched)
        if not identity['blocked']:
            continue
        total_blocked += 1
        if len(blockers) >= limit:
            continue
        kind = (identity.get('blocker') or {}).get('kind')
        public_summary = _public_summary(
            summary, quality_gate=kind == 'quality_gate')
        checkpoint, _matched = _build_checkpoint(
            name, session_id, public_summary, run_states)
        blockers.append(dict(
            session_id=session_id,
            status=summary.get('status'),
            blocked=True,
            blocker=identity['blocker'],
            resume_condition=identity['resume_condition'],
            resume_required=True,
            auto_resume=False,
            resumed=False,
            resume_actions_performed=[],
            checkpoint=checkpoint,
            goal=public_summary,
            guard=goals._guard_public(guards.get(session_id)),
            budget_exhausted=summary['turns_used'] >= summary['max_turns'],
        ))
    return dict(
        bot=name,
        owner=name,
        owner_bot=name,
        blockers=blockers,
        count=len(blockers),
        total_blocked=total_blocked,
        scanned=len(records[:MAX_GOAL_ROWS]),
        truncated=bool(scan_truncated or total_blocked > limit),
        auto_resume=False,
        resumed=False,
        resume_actions_performed=[],
        action_taken='none',
        mutated=False,
        read_only=True,
        observed_at=observed_at,
    )
