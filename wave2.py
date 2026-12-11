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

b = None
TERMINAL = {'completed', 'failed', 'cancelled'}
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


def project(data):
    runtime = data.get('runtime') or {}
    status = data.get('status', 'unknown')
    if status not in TERMINAL | {'pending', 'running', 'unknown'}:
        status = 'running' if status in ('started', 'accepted', 'queued', 'stopping', 'waiting_approval') else 'unknown'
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


async def reconcile(row):
    bot = row['bot']
    if row['mode'] == 'runs' and row['run_id']:
        data = await api(bot, 'GET', '/v1/runs/' + quote(row['run_id'], safe=''))
        if not data.get('error') and data.get('status'):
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
        fields = project(data)
        if fields['status'] in TERMINAL | {'pending', 'running'}:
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
            and result['status'] in ('pending', 'running'))


async def ask_bot(bot: str, message: str, request_id: str = '', session_id: str = '',
                  provider: str = '', model: str = '', strict_model_lock: bool = False,
                  wait_seconds: int = 0) -> dict:
    """Start a fresh task, optionally waiting up to 45 seconds for its run result."""
    if type(wait_seconds) is not int or not 0 <= wait_seconds <= 45:
        raise b.BridgeError('wait_seconds must be an integer between 0 and 45')
    bot, home = b._profile_home(bot)
    if not isinstance(message, str) or not message.strip() or len(message) > 12000:
        raise b.BridgeError('Message must contain 1-12000 characters')
    if not isinstance(session_id, str):
        raise b.BridgeError('Invalid session_id')
    session_id = session_id.strip()
    if session_id:
        return await b.wave4.send_to_conversation(bot, session_id, message, request_id, provider, model, strict_model_lock)
    if request_id and (not isinstance(request_id, str) or len(request_id) > 255 or any(ord(c) < 33 or ord(c) > 126 for c in request_id)):
        raise b.BridgeError('request_id must be 1-255 visible ASCII characters')
    request_id = request_id or 'hermes-bridge-' + uuid.uuid4().hex
    if (provider or model) and not w.model_allowed(bot, provider, model):
        return dict(status='blocked', code='model_not_allowed')
    if strict_model_lock and not (provider and model):
        return dict(status='blocked', code='model_lock_requires_provider_and_model')
    digest = hashlib.sha256(json.dumps([message, provider, model, strict_model_lock]).encode()).hexdigest()
    with database('operations') as db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('SELECT * FROM operations WHERE bot=? AND request_id=?', (bot, request_id)).fetchone()
        if row:
            if row['payload_hash'] != digest:
                return dict(status='conflict', code='idempotency_key_conflict', http_status=409)
        else:
            if not b._usable_key(b._existing_key(home)):
                return dict(status='blocked', code='api_key_missing', error='Configure an API_SERVER_KEY in the bot profile before dispatch')
            stamp = w.now()
            db.execute('INSERT INTO operations VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                       (bot, request_id, digest, 'session_lock' if strict_model_lock else 'runs', '', '', provider, model,
                        '', '', '', 'pending', None, '', stamp, stamp))
    if row:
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
            payload.update({k: v for k, v in dict(provider=provider, model=model).items() if v})
            data = await api(bot, 'POST', '/v1/runs', payload=payload, request_id=request_id)
        fields = project(data)
        if strict_model_lock:
            fields.pop('session_id', None)
        for field in ('run_id', 'session_id'):
            if data.get(field) and not (strict_model_lock and field == 'session_id'):
                fields[field] = data[field]
        result = save(bot, request_id, **fields)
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


async def get_bot_run(bot: str, run_id: str) -> dict:
    """Read an existing run without provisioning credentials."""
    data = await api(bot, 'GET', '/v1/runs/' + run_id_checked(run_id))
    sync(bot.strip().lower(), run_id.strip(), data)
    return b._run_hint(data)


async def stop_bot_run(bot: str, run_id: str) -> dict:
    """Request cancellation of a run using existing credentials."""
    data = await api(bot, 'POST', '/v1/runs/' + run_id_checked(run_id) + '/stop')
    sync(bot.strip().lower(), run_id.strip(), data)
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
