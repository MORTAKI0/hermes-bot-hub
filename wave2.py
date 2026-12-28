"""Durable fresh task dispatch, run controls and incident transitions."""
import asyncio
from contextlib import contextmanager
import hashlib
import json
import os
import sqlite3
import stat
import uuid
from urllib.parse import quote
import wave1 as w
import run_budgets

b = None
TERMINAL = {'completed', 'failed', 'cancelled'}
ACTIVE_RUN_STATES = {'queued', 'admitted', 'pending', 'running'}
BUSY_POLICIES = frozenset({'', 'queue', 'steer', 'interrupt'})
DELIVERY_STATES = frozenset({'started', 'queued', 'steered', 'interrupted'})
TARGETS = frozenset({'', 'main', 'new', 'existing'})
RESOLUTIONS = frozenset({'', 'completed', 'failed', 'cancelled', 'reconcile'})
POLL_INTERVAL_SECONDS = 0.5


@contextmanager
def database(name):
    b.BASE.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = b.BASE / (name + '.db')
    fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    info = os.fstat(fd)
    os.close(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
        raise b.BridgeError('Untrusted durable store')
    db = sqlite3.connect(path, timeout=10)
    db.row_factory = sqlite3.Row
    if name == 'operations':
        db.execute('''CREATE TABLE IF NOT EXISTS operations (
            bot TEXT, request_id TEXT, payload_hash TEXT, mode TEXT, session_id TEXT, run_id TEXT,
            requested_provider TEXT, requested_model TEXT, actual_provider TEXT, actual_model TEXT,
            model_lock TEXT, status TEXT, result TEXT, error TEXT, created_at TEXT, updated_at TEXT,
            PRIMARY KEY(bot, request_id))''')
    elif name == 'delivery_retries':
        db.execute('''CREATE TABLE IF NOT EXISTS delivery_retries (attempt_id TEXT PRIMARY KEY, bot TEXT, job_id TEXT, execution_id TEXT, destination TEXT, status TEXT, error TEXT, created_at TEXT)''')
    else:
        db.executescript('''
        CREATE TABLE IF NOT EXISTS check_state (subject_key TEXT PRIMARY KEY, bot TEXT, kind TEXT,
          consecutive_failures INTEGER, last_good_at TEXT, last_checked_at TEXT, open_incident_id TEXT);
        CREATE TABLE IF NOT EXISTS incidents (id TEXT PRIMARY KEY, subject_key TEXT, bot TEXT, kind TEXT,
          state TEXT, last_good_at TEXT, error TEXT, opened_at TEXT, resolved_at TEXT, failure_count INTEGER);
        CREATE TABLE IF NOT EXISTS incident_events (cursor INTEGER PRIMARY KEY AUTOINCREMENT,
          incident_id TEXT, bot TEXT, kind TEXT, event_type TEXT, last_good_at TEXT, error TEXT, created_at TEXT);
        ''')
    try:
        with db:
            yield db
    finally:
        db.close()


def short(error):
    return w.redact(str(error or ''))[:300]


def receipt(row):
    result = dict(row)
    for key in ('payload_hash',):
        result.pop(key, None)
    result['result'] = json.loads(result['result']) if result.get('result') else None
    result['audit'] = dict(action='ask_bot', outcome=result['status'], request_id=result['request_id'])
    result['reconcile_required'] = result['status'] == 'unknown'
    return result


def save(bot, request_id, **fields):
    fields['updated_at'] = w.now()
    with database('operations') as db:
        db.execute('UPDATE operations SET ' + ','.join(k + '=?' for k in fields) + ' WHERE bot=? AND request_id=?',
                   [*fields.values(), bot, request_id])
        return receipt(db.execute('SELECT * FROM operations WHERE bot=? AND request_id=?', (bot, request_id)).fetchone())


async def api(bot, method, path, **kwargs):
    return await b._api(bot, method, path, existing_only=True, **kwargs)


def extract_delivery_meta(data):
    if not isinstance(data, dict):
        return {}
    meta = {}
    delivery = data.get('delivery') or data.get('delivery_status')
    if isinstance(delivery, str) and delivery.strip().lower() in DELIVERY_STATES:
        meta['delivery'] = delivery.strip().lower()
    message_id = data.get('message_id') or (data.get('message') or {}).get('id')
    if isinstance(message_id, str) and message_id.strip():
        meta['message_id'] = message_id.strip()[:256]
    return meta


def project(data):
    runtime = data.get('runtime') or {}
    raw_status = data.get('status', 'unknown')
    status = raw_status.strip().lower() if isinstance(raw_status, str) else 'unknown'
    if status == 'accepted':
        status = 'admitted'
    elif status in ('started', 'stopping', 'waiting_approval'):
        status = 'running'
    elif status not in TERMINAL | ACTIVE_RUN_STATES | {'unknown'}:
        status = 'unknown'
    out = dict(
        status=status,
        actual_provider=runtime.get('provider') or data.get('provider') or None,
        actual_model=runtime.get('model') or data.get('model') or None,
        model_lock=runtime.get('model_lock') or data.get('model_lock') or None,
        result=json.dumps(w.redact(data.get('result', data.get('output', data.get('response', (data.get('message') or {}).get('content')))))),
        error=short(data.get('error')),
    )
    if data.get('session_id'):
        out['session_id'] = data['session_id']
    return out


def _operation_row(bot, request_id):
    with database('operations') as db:
        row = db.execute('SELECT * FROM operations WHERE bot=? AND request_id=?',
                         (bot, request_id)).fetchone()
    return dict(row) if row else None


def _operation_rows_for_run(bot, run_id):
    path = b.BASE / 'operations.db'
    try:
        info = path.lstat()
    except OSError:
        return []
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid() or info.st_nlink != 1):
        return []
    try:
        with b._read_sqlite(path, allow_closed_wal=True) as db:
            cols = {str(row[1]) for row in db.execute('PRAGMA table_info(operations)').fetchall()}
            if not {'bot', 'request_id'} <= cols:
                return []
            rows = db.execute(
                'SELECT * FROM operations WHERE bot=? AND run_id=? LIMIT 200', (bot, run_id)
            ).fetchall()
            return [dict(row) for row in rows]
    except (b.BridgeError, sqlite3.Error, OSError, ValueError, TypeError):
        return []


def _budget_kind(decision, default=None):
    raw = decision.get('limit_kind') or decision.get('stopped_reason')
    if raw is None:
        return default
    kind = run_budgets._safe_text(raw, 64)
    return kind or default


def _budget_limit_value(decision):
    value = decision.get('limit_value')
    if type(value) is not int or not 0 <= value <= run_budgets.MAX_LIMIT_VALUE:
        return None
    return value


def _budget_list(values):
    if not isinstance(values, list):
        return []
    return [
        run_budgets._safe_text(item, 64)
        for item in values[:20] if isinstance(item, str)
    ]


def _budget_mapping(value):
    if not isinstance(value, dict):
        return {}
    cleaned = run_budgets._sanitize(value)
    return cleaned if isinstance(cleaned, dict) else {}


def _stop_outcome(decision):
    if not isinstance(decision, dict):
        return ''
    raw = decision.get('stop_outcome')
    if raw is None:
        progress = decision.get('progress')
        if isinstance(progress, dict):
            raw = progress.get('stop_outcome')
    if not isinstance(raw, str):
        return ''
    return run_budgets._safe_text(raw, 64).strip().lower()


def _budget_stop_failed(decision):
    if not isinstance(decision, dict):
        return False
    if decision.get('stop_failed') is True:
        return True
    outcome = _stop_outcome(decision)
    return outcome in ('error', 'invalid_run_id', 'unconfirmed')


def _record_budget_cancelled(bot, request_id, decision):
    if not decision or decision.get('state') != 'stopped':
        return
    failed = _budget_stop_failed(decision)
    outcome = _stop_outcome(decision)
    if failed:
        status = 'unknown'
    elif outcome:
        status = 'cancelled'
    else:
        # A stop that has not been resolved yet must not free the concurrency slot.
        return
    kind = _budget_kind(decision, 'unknown')
    error = ('budget_stopped: ' + kind)[:300]
    stamp = w.now()
    with database('operations') as db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('SELECT * FROM operations WHERE bot=? AND request_id=?',
                         (bot, request_id)).fetchone()
        if not row:
            return
        if failed:
            if row['status'] in TERMINAL:
                return
            if row['status'] == status and (row['error'] or '') == error:
                return
            db.execute(
                "UPDATE operations SET status=?, error=?, updated_at=? "
                "WHERE bot=? AND request_id=?",
                (status, error, stamp, bot, request_id),
            )
        elif row['status'] != 'cancelled' or (row['error'] or '') != error:
            db.execute(
                "UPDATE operations SET status='cancelled', error=?, updated_at=? "
                "WHERE bot=? AND request_id=?",
                (error, stamp, bot, request_id),
            )


def _budget_fields(decision):
    kind = _budget_kind(decision)
    observed = _budget_mapping(decision.get('observed'))
    progress = _budget_mapping(decision.get('progress'))
    limit_value = _budget_limit_value(decision)
    budget_revision = run_budgets._safe_text(decision.get('budget_revision'), 128)
    unavailable_limits = _budget_list(decision.get('unavailable_limits'))
    unavailable_evidence = _budget_mapping(decision.get('unavailable_evidence'))
    summary = dict(
        code='budget_exceeded',
        state='stopped',
        stopped_reason=kind,
        limit_kind=kind,
        limit_value=limit_value,
        observed=observed,
        progress=progress,
        budget_revision=budget_revision,
        unavailable_limits=unavailable_limits,
        unavailable_evidence=unavailable_evidence,
        retry_restart_allowed=False,
        auto_retry=False,
    )
    return dict(
        code='budget_exceeded',
        state='stopped',
        stopped_reason=kind,
        limit_kind=kind,
        limit_value=limit_value,
        observed=observed,
        progress=progress,
        budget_revision=budget_revision,
        unavailable_limits=unavailable_limits,
        unavailable_evidence=unavailable_evidence,
        retry_restart_allowed=False,
        auto_retry=False,
        budget_stopped=summary,
    )


def _budget_receipt(bot, request_id, decision):
    _record_budget_cancelled(bot, request_id, decision)
    row = _operation_row(bot, request_id)
    if row:
        base = receipt(row)
    else:
        kind = _budget_kind(decision, 'unknown')
        base = dict(
            bot=bot, request_id=request_id, status='cancelled',
            error='budget_stopped: ' + kind, mode='runs',
            run_id=run_budgets._safe_text(decision.get('run_id'), 128),
            session_id=run_budgets._safe_text(decision.get('session_id'), 128),
            result=None, reconcile_required=False,
            audit=dict(action='ask_bot', outcome='cancelled', request_id=request_id),
        )
    base.update(_budget_fields(decision))
    if _budget_stop_failed(decision):
        kind = _budget_kind(decision, 'unknown')
        base['status'] = 'unknown'
        base['reconcile_required'] = True
        base['error'] = 'budget_stopped: ' + kind
        base['audit'] = dict(
            action=(base.get('audit') or {}).get('action', 'ask_bot'),
            outcome='unknown', request_id=request_id,
        )
    return base


def _record_budget_stop_audit(bot, decision, outcome, error=''):
    try:
        w.record_audit(
            bot, 'budget_stop', 'operate',
            revision=run_budgets._safe_text(decision.get('budget_revision'), 128),
            outcome=run_budgets._safe_text(outcome, 64) or 'unknown',
            error=short(error) if error else '',
        )
    except (b.BridgeError, OSError):
        pass


async def _ensure_budget_stop(bot, request_id, decision, data=None):
    if not decision or decision.get('state') != 'stopped':
        return decision
    raw_rid = decision.get('run_id')
    rid = raw_rid.strip() if isinstance(raw_rid, str) else ''
    if not rid or not b.RUN_ID.fullmatch(rid):
        return dict(
            decision, stop_pending=False, stop_outcome='invalid_run_id',
            stop_error='Invalid run ID; gateway stop not attempted', stop_failed=True,
        )
    status = ''
    if isinstance(data, dict) and isinstance(data.get('status'), str):
        status = data.get('status').strip().lower()
    terminal_or_stopped = status in (TERMINAL | {'stopped', 'interrupted'})
    try:
        claimed = run_budgets.claim_stop(bot, request_id)
    except b.BridgeError:
        return dict(
            decision, stop_pending=True, stop_outcome='error',
            stop_error='Run budget state store is unavailable', stop_failed=True,
        )
    if not claimed:
        if not _stop_outcome(decision):
            return dict(
                decision, stop_pending=False, stop_outcome='unconfirmed',
                stop_error='Stop request outcome is unconfirmed', stop_failed=True,
            )
        return decision
    if terminal_or_stopped:
        outcome = 'already_stopped' if status in ('cancelled', 'stopped', 'interrupted') else 'already_terminal'
        try:
            run_budgets.mark_stop_result(bot, request_id, outcome, '')
        except b.BridgeError:
            pass
        _record_budget_stop_audit(bot, decision, outcome)
        return dict(
            decision, stop_requested=True, stop_pending=False,
            stop_outcome=outcome, stop_error='', stop_failed=False,
        )
    err = ''
    try:
        stop_data = await api(bot, 'POST', '/v1/runs/' + quote(rid, safe='') + '/stop')
        if not isinstance(stop_data, dict):
            outcome = 'error'
            err = 'Invalid stop response'
        elif stop_data.get('error'):
            outcome = 'error'
            err = short(stop_data.get('error'))
        elif stop_data.get('accepted') is False:
            outcome = 'error'
            err = short(stop_data.get('reason') or stop_data.get('message') or 'Stop was not accepted')
        elif isinstance(stop_data.get('status'), str) and stop_data.get('status').strip():
            outcome = stop_data.get('status').strip()
        else:
            outcome = 'requested'
    except Exception as exc:
        outcome = 'error'
        err = short(exc)
    outcome = run_budgets._safe_text(outcome, 64) or 'error'
    failed = outcome.strip().lower() == 'error'
    try:
        run_budgets.mark_stop_result(bot, request_id, outcome, err)
    except b.BridgeError:
        pass
    _record_budget_stop_audit(bot, decision, outcome, err if failed else '')
    return dict(
        decision, stop_requested=True, stop_pending=False,
        stop_outcome=outcome, stop_error=err if failed else '',
        stop_failed=failed,
    )


async def _apply_budget_boundary(bot, request_id, data, run_id='', session_id='',
                                 started_at='', perform_stop=True):
    try:
        decision = run_budgets.evaluate_run(
            bot, request_id, data=data, run_id=run_id, session_id=session_id,
            started_at=started_at,
        )
    except b.BridgeError:
        return None
    if not decision or not decision.get('configured'):
        return decision
    if decision.get('state') == 'stopped':
        if perform_stop:
            decision = await _ensure_budget_stop(bot, request_id, decision, data)
        _record_budget_cancelled(bot, request_id, decision)
    return decision


def _sync_budget_decisions(bot, run_id, data):
    if not isinstance(bot, str) or not isinstance(run_id, str):
        return []
    name = bot.strip().lower()
    rid = run_id.strip()
    if not rid:
        return []
    decisions = []
    seen = set()
    states = run_budgets.states_for_run(name, rid)
    state_by_request = {
        state.get('request_id'): state for state in states if state.get('request_id')
    }
    for op in _operation_rows_for_run(name, rid):
        request_id = op.get('request_id')
        if not isinstance(request_id, str) or not request_id:
            continue
        seen.add(request_id)
        if op.get('status') in TERMINAL and request_id not in state_by_request:
            continue
        try:
            decision = run_budgets.evaluate_run(
                name, request_id, data=data, run_id=rid,
                session_id=op.get('session_id') or '',
                started_at=op.get('created_at') or '',
            )
        except b.BridgeError:
            continue
        if decision and decision.get('configured') and decision.get('state') == 'stopped':
            decisions.append(decision)
    for request_id, state in state_by_request.items():
        if request_id in seen:
            continue
        try:
            decision = run_budgets.evaluate_run(
                name, request_id, data=data, run_id=rid,
                session_id=state.get('session_id') or '',
                started_at=state.get('created_at') or '',
            )
        except b.BridgeError:
            continue
        if decision and decision.get('configured') and decision.get('state') == 'stopped':
            decisions.append(decision)
    return decisions


def _budget_state_decision(state):
    return dict(
        state='stopped',
        configured=True,
        request_id=state.get('request_id') or '',
        run_id=state.get('run_id') or '',
        session_id=state.get('session_id') or '',
        limit_kind=state.get('limit_kind'),
        limit_value=state.get('limit_value'),
        stopped_reason=state.get('stopped_reason') or state.get('limit_kind'),
        observed=state.get('observed') if isinstance(state.get('observed'), dict) else {},
        progress=state.get('progress') if isinstance(state.get('progress'), dict) else {},
        budget_revision=state.get('budget_revision') or '',
        unavailable_limits=state.get('unavailable_limits') or [],
        unavailable_evidence=state.get('unavailable_evidence') or {},
    )


def _budget_stopped_replay(bot, request_id, row):
    try:
        state = run_budgets.get_state(bot, request_id)
    except b.BridgeError:
        state = None
    if state and state.get('state') == 'stopped':
        return _budget_receipt(bot, request_id, _budget_state_decision(state))
    if (row is not None and row['status'] == 'cancelled'
            and str(row['error'] or '').startswith('budget_stopped:')):
        raw_kind = str(row['error'] or '').split(':', 1)[1].strip()
        kind = run_budgets._safe_text(raw_kind, 64) or 'unknown'
        observed = state.get('observed') if state and isinstance(state.get('observed'), dict) else {}
        progress = state.get('progress') if state and isinstance(state.get('progress'), dict) else {}
        decision = dict(
            state='stopped', configured=True, request_id=request_id,
            run_id=(state or {}).get('run_id') or (row['run_id'] or ''),
            session_id=(state or {}).get('session_id') or (row['session_id'] or ''),
            limit_kind=kind, limit_value=(state or {}).get('limit_value'),
            stopped_reason=kind, observed=observed, progress=progress,
            budget_revision=(state or {}).get('budget_revision') or '',
            unavailable_limits=(state or {}).get('unavailable_limits') or [],
            unavailable_evidence=(state or {}).get('unavailable_evidence') or {},
            stop_outcome='already_stopped', stop_requested=True,
            stop_pending=False, stop_failed=False,
        )
        return _budget_receipt(bot, request_id, decision)
    return None


async def reconcile(row):
    bot = row['bot']
    if row['mode'] == 'runs' and row['run_id']:
        data = await api(bot, 'GET', '/v1/runs/' + quote(row['run_id'], safe=''))
        if not data.get('error') and data.get('status'):
            decision = await _apply_budget_boundary(
                bot, row['request_id'], data, run_id=row['run_id'],
                session_id=row['session_id'] or '', started_at=row['created_at'] or '',
            )
            if decision and decision.get('configured') and decision.get('state') == 'stopped':
                return _budget_receipt(bot, row['request_id'], decision)
            return save(bot, row['request_id'], **project(data))
    elif row['mode'] == 'session_lock' and row['session_id']:
        data = await api(bot, 'GET', '/api/sessions/' + quote(row['session_id'], safe='') + '/messages')
        messages = data.get('data') if isinstance(data.get('data'), list) else data.get('messages', [])
        # Only a persisted assistant turn proves completion; an empty transcript is ambiguous.
        final = next((m for m in reversed(messages) if m.get('role') == 'assistant' and m.get('content')), None)
        if final and not data.get('error'):
            return save(bot, row['request_id'], **project(dict(status='completed', response=final['content'], runtime=final.get('runtime', {}))))
    return save(bot, row['request_id'], status='unknown')


async def wait_for_run(result, wait_seconds):
    loop = asyncio.get_running_loop()
    start = loop.time()
    deadline = start + wait_seconds
    bot, request_id = result['bot'], result['request_id']
    path = '/v1/runs/' + quote(result['run_id'], safe='')
    while (remaining := deadline - loop.time()) > 0:
        try:
            data = await asyncio.wait_for(api(bot, 'GET', path, timeout=remaining), timeout=remaining)
        except asyncio.TimeoutError:
            break
        except (b.BridgeError, OSError):
            # Read failures leave the last confirmed run state intact.
            data = {}
        if result.get('mode') == 'runs' and result.get('run_id'):
            decision = await _apply_budget_boundary(
                bot, request_id, data, run_id=result['run_id'],
                session_id=result.get('session_id') or '',
                started_at=result.get('created_at') or '',
            )
            if decision and decision.get('configured') and decision.get('state') == 'stopped':
                return dict(
                    _budget_receipt(bot, request_id, decision),
                    waited_seconds=round(loop.time() - start, 3),
                )
        fields = project(data)
        if fields['status'] in TERMINAL | ACTIVE_RUN_STATES:
            for field in ('actual_provider', 'actual_model', 'model_lock'):
                if not fields[field]:
                    fields.pop(field)
            if fields['status'] in TERMINAL:
                result = save(bot, request_id, **fields)
                return dict(result, waited_seconds=round(loop.time() - start, 3))
            fields['result'] = json.loads(fields['result'])
            result = dict(result, **fields)
        await asyncio.sleep(max(0, min(POLL_INTERVAL_SECONDS, deadline - loop.time())))

    # Another tool may have reconciled or stopped this run while we were polling.
    with database('operations') as db:
        row = db.execute('SELECT * FROM operations WHERE bot=? AND request_id=?', (bot, request_id)).fetchone()
    waited = dict(waited_seconds=round(loop.time() - start, 3))
    if row['status'] in TERMINAL:
        return dict(receipt(row), **waited)
    return dict(result, status='running', timed_out_waiting=True, reconcile_required=False, **waited)


def can_wait(result, seconds):
    return (seconds and result['mode'] == 'runs' and result['run_id']
            and result['status'] in ACTIVE_RUN_STATES)


async def ask_bot(bot: str, message: str, request_id: str = '', session_id: str = '',
                  provider: str = '', model: str = '', strict_model_lock: bool = False,
                  wait_seconds: int = 0, target: str = '', title: str = '',
                  if_busy: str = '') -> dict:
    """Start a task or route to main/new/existing conversation, optionally waiting up to 45s."""
    if type(wait_seconds) is not int or not 0 <= wait_seconds <= 45:
        raise b.BridgeError('wait_seconds must be an integer between 0 and 45')
    if not isinstance(target, str) or target.strip().lower() not in TARGETS:
        raise b.BridgeError("target must be 'main', 'new', or 'existing'")
    target = target.strip().lower()
    if not isinstance(if_busy, str) or if_busy.strip().lower() not in BUSY_POLICIES:
        raise b.BridgeError("if_busy must be 'queue', 'steer', or 'interrupt'")
    if_busy = if_busy.strip().lower()
    if not isinstance(title, str) or len(title) > 200 or any(ord(c) < 32 or ord(c) == 127 for c in title):
        raise b.BridgeError('title must be a single-line string of at most 200 characters')
    title = title.strip()
    bot, home = b._profile_home(bot)
    if not isinstance(message, str) or not message.strip() or len(message) > 12000:
        raise b.BridgeError('Message must contain 1-12000 characters')
    if not isinstance(session_id, str):
        raise b.BridgeError('Invalid session_id')
    session_id = session_id.strip()
    if target == 'main':
        result = await b.wave4.send_to_conversation(
            bot, session_id, message, request_id, provider, model, strict_model_lock,
            target='main', if_busy=if_busy,
        )
        if can_wait(result, wait_seconds):
            result = await wait_for_run(result, wait_seconds)
        return result
    if target == 'new' or (target == '' and not session_id and title):
        if session_id:
            raise b.BridgeError('session_id cannot be set when target is new')
        result = await b.wave4.send_to_conversation(
            bot, '', message, request_id, provider, model, strict_model_lock,
            target='new', title=title, if_busy=if_busy,
        )
        if can_wait(result, wait_seconds):
            result = await wait_for_run(result, wait_seconds)
        return result
    if target == 'existing':
        if not session_id:
            raise b.BridgeError('session_id is required when target is existing')
        result = await b.wave4.send_to_conversation(
            bot, session_id, message, request_id, provider, model, strict_model_lock,
            target='existing', if_busy=if_busy,
        )
        if can_wait(result, wait_seconds):
            result = await wait_for_run(result, wait_seconds)
        return result
    if session_id:
        return await b.wave4.send_to_conversation(
            bot, session_id, message, request_id, provider, model, strict_model_lock,
            target='existing', if_busy=if_busy,
        )
    if request_id and (not isinstance(request_id, str) or len(request_id) > 255 or any(ord(c) < 33 or ord(c) > 126 for c in request_id)):
        raise b.BridgeError('request_id must be 1-255 visible ASCII characters')
    request_id = request_id or 'hermes-bridge-' + uuid.uuid4().hex
    if (provider or model) and not w.model_allowed(bot, provider, model):
        return dict(status='blocked', code='model_not_allowed')
    if strict_model_lock and not (provider and model):
        return dict(status='blocked', code='model_lock_requires_provider_and_model')
    digest_items = [message, provider, model, strict_model_lock]
    if if_busy:
        digest_items.append(if_busy)
    digest = hashlib.sha256(json.dumps(digest_items).encode()).hexdigest()
    with database('operations') as db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('SELECT * FROM operations WHERE bot=? AND request_id=?', (bot, request_id)).fetchone()
        if row:
            if row['payload_hash'] != digest:
                return dict(status='conflict', code='idempotency_key_conflict', http_status=409)
        else:
            if not b._usable_key(b._existing_key(home)):
                return dict(status='blocked', code='api_key_missing', error='Configure an API_SERVER_KEY in the bot profile before dispatch')
            budget = run_budgets.resolve_budget(bot)
            if budget.get('configured'):
                max_runs = budget['effective_values'].get('max_concurrent_runs')
                if max_runs is not None:
                    active = db.execute(
                        "SELECT COUNT(*) FROM operations WHERE bot=? "
                        "AND status IN ('queued','admitted','pending','running','unknown')",
                        (bot,),
                    ).fetchone()[0]
                    if active >= max_runs:
                        w.record_audit(
                            bot, 'ask_bot', 'operate', outcome='blocked',
                            error='budget_exceeded: max_concurrent_runs',
                        )
                        return dict(
                            status='blocked', code='budget_exceeded',
                            limit_kind='max_concurrent_runs', limit_value=max_runs,
                            active_runs=active, applied=False, retry_restart_allowed=False,
                        )
            stamp = w.now()
            db.execute('INSERT INTO operations VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                       (bot, request_id, digest, 'session_lock' if strict_model_lock else 'runs', '', '', provider, model,
                        '', '', '', 'pending', None, '', stamp, stamp))
            if budget.get('configured'):
                run_budgets.create_run_state(
                    bot, request_id, budget=budget, started_at=stamp,
                )
    if row:
        stopped = _budget_stopped_replay(bot, request_id, row)
        if stopped is not None:
            try:
                state = run_budgets.get_state(bot, request_id)
            except b.BridgeError:
                state = None
            if state and state.get('state') == 'stopped':
                decision = await _ensure_budget_stop(
                    bot, request_id, _budget_state_decision(state), None,
                )
                stopped = _budget_receipt(bot, request_id, decision)
            return dict(stopped, replayed=True)
        if can_wait(row, wait_seconds):
            return dict(await wait_for_run(receipt(row), wait_seconds), replayed=True)
        result = receipt(row) if row['status'] in TERMINAL else await reconcile(row)
        return dict(result, replayed=True)
    try:
        if strict_model_lock:
            created = await api(bot, 'POST', '/api/sessions', payload=dict(title='Bridge task ' + request_id[:64], source='api_server'))
            sid = created.get('session_id') or created.get('id') or (created.get('session') or {}).get('id')
            if not sid:
                w.record_audit(bot, 'ask_bot', 'operate', outcome='unknown', error=short(created.get('error')))
                return save(bot, request_id, status='unknown', error=short(created.get('error', 'Session creation unconfirmed')))
            save(bot, request_id, session_id=sid, status='running')
            data = await api(bot, 'POST', '/api/sessions/' + quote(sid, safe='') + '/chat',
                             payload=dict(message=message, provider=provider, model=model, require_model_lock=True), timeout=b.CHAT_TIMEOUT_SECONDS)
            if not data.get('error') and ('response' in data or 'result' in data or 'message' in data):
                data = dict(data, status='completed')
        else:
            payload = dict(input=message)
            payload.update({k: v for k, v in dict(provider=provider, model=model, if_busy=if_busy).items() if v})
            data = await api(bot, 'POST', '/v1/runs', payload=payload, request_id=request_id)
        delivery_meta = extract_delivery_meta(data)
        fields = project(data)
        if strict_model_lock:
            fields.pop('session_id', None)
        for field in ('run_id', 'session_id'):
            if data.get(field) and not (strict_model_lock and field == 'session_id'):
                fields[field] = data[field]
        result = save(bot, request_id, **fields)
        if delivery_meta:
            result.update(delivery_meta)
        decision = await _apply_budget_boundary(
            bot, request_id, data,
            run_id=result.get('run_id') or data.get('run_id') or '',
            session_id=result.get('session_id') or data.get('session_id') or '',
            started_at=result.get('created_at') or '',
        )
        if decision and decision.get('configured') and decision.get('state') == 'stopped':
            result = _budget_receipt(bot, request_id, decision)
    except Exception as exc:
        result = save(bot, request_id, status='unknown', error=short(exc))
    if can_wait(result, wait_seconds):
        result = await wait_for_run(result, wait_seconds)
    w.record_audit(bot, 'ask_bot', 'operate', outcome=result['status'], error=result.get('error', ''))
    result['audit'] = dict(action='ask_bot', outcome=result['status'], request_id=request_id)
    return result


def run_id_checked(run_id):
    if not isinstance(run_id, str) or not b.RUN_ID.fullmatch(run_id.strip()):
        raise b.BridgeError('Invalid run ID')
    return quote(run_id.strip(), safe='')


def sync(bot, run_id, data):
    if data.get('status') in TERMINAL:
        with database('operations') as db:
            rows = db.execute('SELECT request_id FROM operations WHERE bot=? AND run_id=?', (bot, run_id)).fetchall()
        for row in rows:
            save(bot, row['request_id'], **project(data))
    return _sync_budget_decisions(bot, run_id, data)


async def get_bot_run(bot: str, run_id: str) -> dict:
    """Read an existing run without provisioning credentials."""
    data = await api(bot, 'GET', '/v1/runs/' + run_id_checked(run_id))
    name = bot.strip().lower()
    rid = run_id.strip()
    decisions = sync(name, rid, data)
    stopped_decision = None
    for decision in decisions or []:
        if (isinstance(decision, dict) and decision.get('configured')
                and decision.get('state') == 'stopped'):
            request_id = decision.get('request_id')
            decision = await _ensure_budget_stop(name, request_id, decision, data)
            _record_budget_cancelled(name, request_id, decision)
            if stopped_decision is None:
                stopped_decision = decision
    result = b._run_hint(data)
    if stopped_decision is not None:
        fields = _budget_fields(stopped_decision)
        result = dict(result if isinstance(result, dict) else {}, **fields)
        gateway_status = ''
        if isinstance(data, dict) and isinstance(data.get('status'), str):
            gateway_status = data.get('status').strip().lower()
        if _budget_stop_failed(stopped_decision):
            if gateway_status in (TERMINAL | {'stopped', 'interrupted'}):
                result['status'] = (
                    'cancelled'
                    if gateway_status in ('cancelled', 'stopped', 'interrupted')
                    else gateway_status
                )
                result['reconcile_required'] = False
            else:
                result['status'] = 'unknown'
                result['reconcile_required'] = True
        else:
            result['status'] = 'cancelled'
            result['reconcile_required'] = False
        result['error'] = 'budget_stopped: ' + str(fields.get('limit_kind') or 'unknown')
    return result


async def stop_bot_run(bot: str, run_id: str) -> dict:
    """Request cancellation of a run using existing credentials."""
    data = await api(bot, 'POST', '/v1/runs/' + run_id_checked(run_id) + '/stop')
    name = bot.strip().lower()
    rid = run_id.strip()
    decisions = sync(name, rid, data)
    stop_failed = (
        not isinstance(data, dict) or bool(data.get('error'))
        or data.get('accepted') is False
        or (isinstance(data.get('status'), str)
            and data.get('status').strip().lower() in ('error', 'invalid'))
    )
    for decision in decisions or []:
        if not (isinstance(decision, dict) and decision.get('state') == 'stopped'):
            continue
        request_id = decision.get('request_id')
        if not isinstance(request_id, str) or not request_id:
            continue
        try:
            if run_budgets.claim_stop(name, request_id):
                run_budgets.mark_stop_result(
                    name, request_id, 'error' if stop_failed else 'requested',
                    short(data.get('error') if isinstance(data, dict) else 'Stop response failed')
                    if stop_failed else 'Explicit stop_bot_run requested stop',
                )
        except b.BridgeError:
            pass
        _record_budget_cancelled(name, request_id, dict(
            decision, stop_requested=True, stop_pending=False,
            stop_outcome='error' if stop_failed else 'requested',
            stop_failed=stop_failed,
        ))
    w.record_audit(bot, 'stop_bot_run', 'operate', outcome=data.get('status', 'unknown'), error=short(data.get('error')))
    return w.redact(data)


async def steer_bot_run(bot: str, run_id: str, message: str) -> dict:
    """Send a message to an existing live run using its profile credentials."""
    bot, _ = b._profile_home(bot)
    path = '/v1/runs/' + run_id_checked(run_id) + '/steer'
    if not isinstance(message, str) or not message.strip() or len(message) > 4000:
        raise b.BridgeError('Invalid steering message')
    try:
        message.encode('utf-8')
    except UnicodeEncodeError:
        raise b.BridgeError('Invalid steering message') from None
    data = await api(bot, 'POST', path, payload={'message': message.strip()})
    w.record_audit(bot, 'steer_bot_run', 'operate',
                   outcome='error' if data.get('error') or data.get('accepted') is False else 'success',
                   error=short(data.get('error')))
    return w.redact(data)


async def approve_bot_run(bot: str, run_id: str, approval_id: str, decision: str) -> dict:
    """Resolve one exact pending approval."""
    path = '/v1/runs/' + run_id_checked(run_id) + '/approval'
    if decision not in ('once', 'session', 'always', 'deny') or not isinstance(approval_id, str) or not approval_id.strip() or len(approval_id) > 256:
        raise b.BridgeError('Invalid decision or approval_id')
    data = await api(bot, 'POST', path, payload=dict(request_id=approval_id, choice=decision))
    w.record_audit(bot, 'approve_bot_run', 'operate', outcome='error' if data.get('error') else 'success', error=short(data.get('error')))
    return w.redact(data)


async def resolve_unknown_bot_run(
    bot: str,
    run_id: str = '',
    request_id: str = '',
    resolution: str = '',
    reason: str = '',
) -> dict:
    """Reconcile or resolve an unknown run outcome fail-closed without resending."""
    name, home = b._profile_home(bot)
    if not isinstance(run_id, str) or not isinstance(request_id, str):
        raise b.BridgeError('run_id and request_id must be strings')
    rid = run_id.strip()
    req_id = request_id.strip()
    if not rid and not req_id:
        raise b.BridgeError('run_id or request_id is required')
    if rid:
        run_id_checked(rid)
    if req_id and (len(req_id) > 255 or any(ord(c) < 33 or ord(c) > 126 for c in req_id)):
        raise b.BridgeError('request_id must be 1-255 visible ASCII characters')
    if not isinstance(resolution, str) or resolution.strip().lower() not in RESOLUTIONS:
        raise b.BridgeError("resolution must be 'completed', 'failed', 'cancelled', or 'reconcile'")
    res_choice = resolution.strip().lower()
    if not isinstance(reason, str) or len(reason) > 500:
        raise b.BridgeError('reason must be a string of at most 500 characters')
    try:
        reason.encode('utf-8')
    except UnicodeEncodeError:
        raise b.BridgeError('Invalid reason') from None

    op_row = None
    with database('operations') as db:
        if req_id:
            op_row = db.execute(
                'SELECT * FROM operations WHERE bot=? AND request_id=?', (name, req_id),
            ).fetchone()
            if op_row and not rid and op_row['run_id']:
                rid = op_row['run_id']
        elif rid:
            op_row = db.execute(
                'SELECT * FROM operations WHERE bot=? AND run_id=? ORDER BY updated_at DESC LIMIT 1',
                (name, rid),
            ).fetchone()
            if op_row:
                req_id = op_row['request_id']

    if not rid:
        out = dict(
            bot=name, request_id=req_id, run_id='', status='unknown',
            resolved=False, reconcile_required=True, code='run_id_unavailable',
            error='No gateway run_id recorded; refusing to resend message',
        )
        w.record_audit(name, 'resolve_unknown_bot_run', 'operate', outcome='unknown', error='run_id_unavailable')
        return w.redact(out)

    if not b._usable_key(b._existing_key(home)):
        out = dict(bot=name, run_id=rid, request_id=req_id, status='blocked', code='api_key_missing',
                   resolved=False, reconcile_required=True)
        w.record_audit(name, 'resolve_unknown_bot_run', 'operate', outcome='blocked', error='api_key_missing')
        return w.redact(out)

    payload = {}
    if res_choice:
        payload['resolution'] = res_choice
    if reason.strip():
        payload['reason'] = reason.strip()
    if req_id:
        payload['request_id'] = req_id
    path = '/v1/runs/' + run_id_checked(rid) + '/resolve-unknown'
    try:
        data = await api(name, 'POST', path, payload=payload)
    except Exception as exc:
        out = dict(
            bot=name, run_id=rid, request_id=req_id, status='unknown',
            resolved=False, reconcile_required=True, error=short(exc),
        )
        w.record_audit(name, 'resolve_unknown_bot_run', 'operate', outcome='unknown', error=short(exc))
        return w.redact(out)

    if not isinstance(data, dict) or data.get('error'):
        err_text = short(data.get('error') if isinstance(data, dict) else 'Invalid gateway response')
        out = dict(
            bot=name, run_id=rid, request_id=req_id, status='unknown',
            resolved=False, reconcile_required=True, error=err_text,
        )
        if isinstance(data, dict) and data.get('http_status'):
            out['http_status'] = data['http_status']
        w.record_audit(name, 'resolve_unknown_bot_run', 'operate', outcome='unknown', error=err_text)
        return w.redact(out)

    fields = project(data)
    if fields['status'] == 'unknown':
        out = dict(
            bot=name, run_id=rid, request_id=req_id, status='unknown',
            resolved=False, reconcile_required=True,
            error=fields.get('error') or 'Run outcome remains unknown',
        )
        w.record_audit(name, 'resolve_unknown_bot_run', 'operate', outcome='unknown', error=out['error'])
        return w.redact(out)

    if op_row is not None:
        saved = save(name, op_row['request_id'], **fields)
        out = dict(saved, resolved=fields['status'] in TERMINAL)
        out.update(extract_delivery_meta(data))
    else:
        sync(name, rid, data)
        out = dict(
            bot=name, run_id=rid, request_id=req_id,
            status=fields['status'], resolved=fields['status'] in TERMINAL,
            reconcile_required=False,
            result=json.loads(fields['result']) if fields.get('result') else None,
            error=fields.get('error', ''),
        )
        out.update(extract_delivery_meta(data))
    out['audit'] = dict(action='resolve_unknown_bot_run', outcome=out['status'], request_id=req_id)
    w.record_audit(name, 'resolve_unknown_bot_run', 'operate', outcome=out['status'], error=out.get('error', ''))
    return w.redact(out)


async def clarify_bot_run(bot: str, run_id: str, clarification_id: str, response: str) -> dict:
    """Answer a pending clarification request on a live run."""
    name, _ = b._profile_home(bot)
    rid = run_id.strip() if isinstance(run_id, str) else ''
    path = '/v1/runs/' + run_id_checked(run_id) + '/clarify'
    if not isinstance(clarification_id, str) or not clarification_id.strip() or len(clarification_id.strip()) > 256:
        raise b.BridgeError('Invalid clarification_id')
    if not isinstance(response, str) or not response.strip() or len(response) > 4000:
        raise b.BridgeError('Invalid clarification response')
    try:
        response.encode('utf-8')
    except UnicodeEncodeError:
        raise b.BridgeError('Invalid clarification response') from None
    cid = clarification_id.strip()
    data = await api(name, 'POST', path, payload=dict(
        request_id=cid, clarification_id=cid, response=response.strip(),
    ))
    if isinstance(data, dict):
        sync(name, rid, data)
    outcome = 'error' if (not isinstance(data, dict) or data.get('error') or data.get('accepted') is False) else 'success'
    w.record_audit(name, 'clarify_bot_run', 'operate', outcome=outcome,
                   error=short(data.get('error') if isinstance(data, dict) else 'Invalid gateway response'))
    return w.redact(data)


def transition(db, bot, kind, subject, healthy, error='', threshold=2, last_good_at=None):
    stamp = w.now()
    old = db.execute('SELECT * FROM check_state WHERE subject_key=?', (subject,)).fetchone()
    streak = (old['consecutive_failures'] if old else 0) + 1 if not healthy else 0
    good = stamp if healthy else (old['last_good_at'] if old else last_good_at)
    opened = old['open_incident_id'] if old else None
    event = None
    error = short(error)
    if healthy and opened:
        db.execute("UPDATE incidents SET state='resolved',resolved_at=? WHERE id=?", (stamp, opened))
        event = (opened, bot, kind, 'recovery', good, '', stamp)
        opened = None
    elif not healthy and not opened and streak >= threshold:
        opened = uuid.uuid4().hex
        db.execute('INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?,?,?)',
                   (opened, subject, bot, kind, 'open', good, error, stamp, None, streak))
        event = (opened, bot, kind, 'opened', good, error, stamp)
    elif opened:
        db.execute('UPDATE incidents SET failure_count=?,error=? WHERE id=?', (streak, error, opened))
    db.execute('INSERT OR REPLACE INTO check_state VALUES (?,?,?,?,?,?,?)', (subject, bot, kind, streak, good, stamp, opened))
    if event:
        db.execute('INSERT INTO incident_events (incident_id,bot,kind,event_type,last_good_at,error,created_at) VALUES (?,?,?,?,?,?,?)', event)


def allowed(bot):
    try:
        w.authorize(bot, 'read')
        return True
    except b.BridgeError:
        return False


def list_incidents(bot: str = '', state: str = 'open', since_cursor: int = 0, limit: int = 50) -> dict:
    """Read policy-visible incidents and incremental transition events."""
    if state not in ('open', 'resolved', 'all') or since_cursor < 0 or not 1 <= limit <= 500:
        raise b.BridgeError('Invalid incident filter or pagination')
    if bot:
        w.authorize(bot, 'read')
    with database('incidents') as db:
        visible = lambda row: (not bot or row['bot'] == bot) and allowed(row['bot'])
        incidents = [dict(r) for r in db.execute('SELECT * FROM incidents ORDER BY opened_at,id')
                     if visible(r) and (state == 'all' or r['state'] == state)][:limit]
        events = [dict(r) for r in db.execute('SELECT * FROM incident_events WHERE cursor>? ORDER BY cursor', (since_cursor,)) if visible(r)][:limit]
    return dict(incidents=incidents, events=events, next_cursor=events[-1]['cursor'] if events else since_cursor, count=len(incidents))


def evaluate_alerts(bots: list[str] | None = None, stale_after_seconds: int = 120, dry_run: bool = False) -> dict:
    """Evaluate health and job transitions. Preview without advancing incident state."""
    if type(dry_run) is not bool:
        raise b.BridgeError('dry_run must be a boolean')
    if stale_after_seconds < 1:
        raise b.BridgeError('stale_after_seconds must be positive')
    names = bots if bots is not None else b._discovered_names()
    names = list(dict.fromkeys(n for n in names if allowed(n)))
    with database('incidents') as db:
        db.execute('BEGIN IMMEDIATE')
        before = db.execute('SELECT COALESCE(MAX(cursor),0) FROM incident_events').fetchone()[0]
        def check(bot, kind, subject, function):
            try:
                data = function()
            except Exception as exc:
                data = dict(status='unknown', error=short(exc))
            transition(db, bot, kind, subject, data.get('status') == 'healthy', data.get('error', data.get('status')))
        check('', 'gateway_health', 'gateway', lambda: w.get_gateway_health(stale_after_seconds))
        for bot in names:
            check(bot, 'bot_health', bot + ':health', lambda: w.get_bot_status(bot, stale_after_seconds))
            try:
                jobs = w.list_bot_jobs(bot)['jobs']
                _, home = b._profile_home(bot)
                native = w.ledger(home, 'executions.db', 'cron_incidents')
            except Exception:
                continue
            for job in jobs:
                jid = str(job['id'])
                markers = [r for r in native if str(r.get('job_id')) == jid and r.get('state') != 'resolved']
                delivery_markers = [r for r in markers if 'delivery' in r.get('failure_type', '') or 'missed' in r.get('failure_type', '')]
                delivery = job.get('delivery_status')
                failed = delivery == 'failed' or bool(job.get('missed')) or job.get('missed_runs', 0) > 0 or bool(delivery_markers)
                if delivery == 'delivered' or failed:
                    transition(db, bot, 'job_delivery', bot + ':delivery:' + jid, delivery == 'delivered',
                               job.get('last_delivery_error') or (delivery_markers[0].get('error') if delivery_markers else 'Missed or failed delivery'),
                               1, job.get('last_successful_execution_at'))
                execution = job.get('execution_status')
                execution_markers = [r for r in markers if r not in delivery_markers]
                if execution in ('completed', 'failed', 'cancelled') or execution_markers:
                    transition(db, bot, 'job_execution', bot + ':execution:' + jid, execution == 'completed',
                               execution_markers[0].get('error') if execution_markers else execution, 1, job.get('last_successful_execution_at'))
        events = [dict(r) for r in db.execute('SELECT * FROM incident_events WHERE cursor>? ORDER BY cursor', (before,)) if allowed(r['bot'])]
        count = sum(1 for r in db.execute("SELECT bot FROM incidents WHERE state='open'") if allowed(r['bot']))
        cursor = db.execute('SELECT COALESCE(MAX(cursor),0) FROM incident_events').fetchone()[0]
        if dry_run:
            db.rollback()
    return dict(new_events=events, open_count=count, next_cursor=cursor, checked_at=w.now())
