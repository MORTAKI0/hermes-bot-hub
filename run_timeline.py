"""Read-only, redacted run timeline assembled from local hub and profile records."""
import json
import math
import sqlite3

import wave1 as w

b = None

STAGES = ('queue', 'route', 'tools', 'approvals', 'retries', 'delivery')
OPS_COLUMNS = (
    'bot', 'request_id', 'mode', 'session_id', 'run_id',
    'requested_provider', 'requested_model', 'actual_provider', 'actual_model',
    'model_lock', 'status', 'error', 'created_at', 'updated_at',
)
EXEC_COLUMNS = (
    'id', 'job_id', 'source', 'status', 'claimed_at', 'started_at', 'finished_at',
    'error', 'delivery_outcome', 'scheduled_instant', 'progress_at',
)
DELIVERY_COLUMNS = (
    'execution_id', 'for_failure', 'status', 'created_at', 'finished_at', 'error',
    'destination',
)
TOMBSTONE_COLUMNS = ('execution_id', 'terminal_status', 'finished_at')
RETRY_COLUMNS = (
    'attempt_id', 'job_id', 'execution_id', 'destination', 'status', 'error', 'created_at',
)
NOTE = (
    'Read-only local timeline assembled from hub and profile records. Excludes transcripts, '
    'raw prompts, tool arguments, result content, and secrets.'
)
MAX_ROWS = 100
MAX_REDACT_INPUT = 4096
MAX_TOOL_CALLS_CHARS = 65536
MAX_TOOL_NAMES = 100
MAX_AUDIT_BYTES = 4 * 1024 * 1024
MAX_AUDIT_LINE_CHARS = 16384
MAX_APPROVALS = 100
MAX_USAGE_AUDIT_BYTES = 4 * 1024 * 1024
MAX_USAGE_AUDIT_LINES = 50000
MAX_USAGE_AUDIT_LINE_CHARS = 16384
MAX_USAGE_DURATION_MS = 7 * 24 * 60 * 60 * 1000
MAX_CRON_MATCH_SECONDS = 300.0
MAX_COUNTER = 2 ** 63 - 1


def _clean(value, limit=300):
    if value is None:
        return ''
    try:
        text = value if isinstance(value, str) else str(value)
        cap = max(limit * 4, MAX_REDACT_INPUT)
        if len(text) > cap:
            text = text[:cap]
        return w.redact(text).strip()[:limit]
    except (TypeError, ValueError, RecursionError):
        return ''


def _opt(value, limit=200):
    text = _clean(value, limit)
    return text if text else None


def _ts(value):
    if value is None:
        return None
    text = _clean(value, 64)
    return text if text else None


def _present(path):
    try:
        path.lstat()
        return True
    except OSError:
        return False


def _prov(source, table, key, flt=None):
    item = dict(source=source, table=table, key=key)
    if flt:
        item['filter'] = flt
    return item


def _table_columns(db, table):
    try:
        return {str(row[1]) for row in db.execute('PRAGMA table_info(' + table + ')').fetchall()}
    except sqlite3.Error:
        return set()


def _text_expr(column):
    return (
        "CASE WHEN typeof(" + column + ") IN ('text', 'blob') "
        "THEN substr(" + column + ", 1, " + str(MAX_REDACT_INPUT) + ") "
        "ELSE " + column + " END AS " + column
    )


def _read_db(path, label, fn):
    try:
        with b._read_sqlite(path, allow_closed_wal=True) as db:
            result = fn(db)
    except (b.BridgeError, sqlite3.Error, OSError, ValueError):
        return None, label + ' is unavailable or untrusted'
    if result is None:
        return None, label + ' is unavailable or untrusted'
    return result, None


def _select_rows(db, table, wanted, where_column, value, order_by=None):
    cols = _table_columns(db, table)
    if not cols or where_column not in cols:
        return None
    selected = [_text_expr(col) for col in wanted if col in cols]
    if not selected:
        return None
    sql = (
        'SELECT ' + ', '.join(selected) + ' FROM ' + table
        + ' WHERE ' + where_column + '=?'
    )
    if order_by and order_by in cols:
        sql += ' ORDER BY ' + order_by + ' DESC'
    sql += ' LIMIT ?'
    try:
        rows = db.execute(sql, (value, MAX_ROWS)).fetchall()
    except sqlite3.Error:
        return None
    return [dict(row) for row in rows]


def _safe_epoch(value):
    if value is None or isinstance(value, bool):
        return None
    if type(value) in (int, float):
        if type(value) is float and not math.isfinite(value):
            return None
    elif isinstance(value, str):
        if len(value) > 128:
            return None
    else:
        return None
    try:
        stamp = w.epoch(value)
    except (TypeError, ValueError, OverflowError, OSError):
        return None
    if not isinstance(stamp, (int, float)) or isinstance(stamp, bool):
        return None
    if not math.isfinite(stamp):
        return None
    return float(stamp)


def _usage_job_id(value):
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or len(text) > 128:
        return None
    if any(ord(char) < 32 or ord(char) == 127 for char in text):
        return None
    return text


def _usage_duration_ms(row):
    value = row.get('duration_ms')
    if type(value) is int and 0 <= value <= MAX_USAGE_DURATION_MS:
        return value
    return None


def _usage_tokens(row):
    tokens = {}
    for field in ('prompt_tokens', 'completion_tokens', 'total_tokens'):
        value = row.get(field)
        if type(value) is int and 0 <= value <= MAX_COUNTER:
            tokens[field] = value
    return tokens


def _match_usage_fire(cron_dir, rid):
    if cron_dir is None:
        return dict(
            present=False, readable=False, matched=False, status='unavailable',
            reason='Profile cron directory is unavailable or untrusted', row=None,
        )
    path = cron_dir / 'usage_audit.jsonl'
    present = _present(path)
    if not present:
        return dict(
            present=False, readable=False, matched=False, status='not_present',
            reason='cron/usage_audit.jsonl is not present', row=None,
        )
    try:
        raw = b._trusted_read_text(
            path, allow_missing=False, max_bytes=MAX_USAGE_AUDIT_BYTES
        )
    except (b.BridgeError, OSError, ValueError, TypeError):
        raw = None
    if not isinstance(raw, str):
        return dict(
            present=True, readable=False, matched=False, status='unavailable',
            reason='cron/usage_audit.jsonl is unavailable or untrusted', row=None,
        )
    matches = []
    malformed_match = False
    for index, line in enumerate(raw.splitlines()):
        if index >= MAX_USAGE_AUDIT_LINES:
            break
        if not line.strip() or len(line) > MAX_USAGE_AUDIT_LINE_CHARS:
            continue
        try:
            row = json.loads(line)
        except (ValueError, RecursionError, TypeError):
            continue
        if not isinstance(row, dict):
            continue
        raw_fire = row.get('fire_id')
        if not isinstance(raw_fire, str) or raw_fire.strip() != rid:
            continue
        job_id = _usage_job_id(row.get('job_id'))
        stamp = _safe_epoch(row.get('ts'))
        if job_id is None or stamp is None:
            malformed_match = True
            continue
        matches.append(dict(
            index=index,
            job_id=job_id,
            ts=row.get('ts'),
            stamp=stamp,
            duration_ms=_usage_duration_ms(row),
            model=row.get('model'),
            tokens=_usage_tokens(row),
        ))
    if not matches:
        if malformed_match:
            return dict(
                present=True, readable=True, matched=False, status='malformed_usage',
                reason='Matching usage_audit.jsonl row is malformed', row=None,
            )
        return dict(
            present=True, readable=True, matched=False, status='no_match',
            reason='No matching fire_id in cron/usage_audit.jsonl', row=None,
        )
    if len({
        (item['job_id'], item['stamp'], item['duration_ms'])
        for item in matches
    }) > 1:
        return dict(
            present=True, readable=True, matched=False, status='ambiguous_usage',
            reason='Conflicting cron/usage_audit.jsonl rows for fire_id', row=None,
        )
    selected = max(matches, key=lambda item: (item['stamp'], item['index']))
    return dict(
        present=True, readable=True, matched=True, status='matched',
        reason=None, row=selected,
    )


def _match_execution_for_usage(rows, stamp, duration_ms):
    tolerance = MAX_CRON_MATCH_SECONDS
    duration = duration_ms / 1000.0 if duration_ms is not None else None
    scored = []
    for row in rows or []:
        execution_id = row.get('id')
        if not isinstance(execution_id, str) or not execution_id.strip():
            continue
        if len(execution_id) > 200 or any(
                ord(char) < 32 or ord(char) == 127 for char in execution_id):
            continue
        finished = _safe_epoch(row.get('finished_at'))
        started = _safe_epoch(row.get('started_at'))
        claimed = _safe_epoch(row.get('claimed_at'))
        if finished is not None and finished > stamp + tolerance:
            continue
        if started is not None and started > stamp + tolerance:
            continue
        if claimed is not None and claimed > stamp + tolerance:
            continue
        diffs = []
        if finished is not None:
            delta = abs(stamp - finished)
            if delta <= tolerance:
                diffs.append(delta)
        if duration is not None:
            if started is not None:
                delta = abs(stamp - (started + duration))
                if delta <= tolerance:
                    diffs.append(delta)
            if claimed is not None:
                delta = abs(stamp - (claimed + duration))
                if delta <= tolerance:
                    diffs.append(delta)
        elif finished is None and started is not None:
            delta = abs(stamp - started)
            if delta <= tolerance:
                diffs.append(delta)
        if not diffs:
            continue
        scored.append((min(diffs), execution_id.strip(), row))
    if not scored:
        return None, 'No cron execution within time window for matched job_id'
    scored.sort(key=lambda item: (item[0], item[1]))
    if len(scored) > 1 and abs(scored[0][0] - scored[1][0]) <= 1e-6:
        return None, 'Ambiguous cron execution match for matched job_id'
    return scored[0][2], None


def _query_operations(db, name, rid):
    cols = _table_columns(db, 'operations')
    if not cols or 'bot' not in cols:
        return None
    id_cols = [col for col in ('run_id', 'request_id') if col in cols]
    if not id_cols:
        return None
    selected = [_text_expr(col) for col in OPS_COLUMNS if col in cols]
    order_cols = [col for col in ('updated_at', 'created_at', 'request_id') if col in cols]
    # Prefer exact run-id matches; fall back to request-id only when no run row matches.
    for id_col in ('run_id', 'request_id'):
        if id_col not in cols:
            continue
        sql = (
            'SELECT ' + ', '.join(selected) + ' FROM operations WHERE bot=? AND '
            + id_col + '=?'
        )
        if order_cols:
            sql += ' ORDER BY ' + ', '.join(col + ' DESC' for col in order_cols)
        sql += ' LIMIT ?'
        try:
            rows = db.execute(sql, (name, rid, MAX_ROWS)).fetchall()
        except sqlite3.Error:
            return None
        if rows:
            return [dict(row) for row in rows]
    return []


def _query_messages(db, session_id):
    cols = _table_columns(db, 'messages')
    if not cols or not {'id', 'session_id', 'role'} <= cols:
        return None
    if not session_id:
        return []
    timestamp_sql = _text_expr('timestamp') if 'timestamp' in cols else 'NULL AS timestamp'
    entries = []
    if 'tool_name' in cols:
        try:
            rows = db.execute(
                'SELECT id, ' + _text_expr('tool_name') + ', ' + timestamp_sql
                + ' FROM messages '
                "WHERE session_id=? AND role='tool' AND tool_name IS NOT NULL "
                "AND trim(CAST(tool_name AS TEXT)) != '' ORDER BY id LIMIT ?",
                (session_id, MAX_ROWS),
            ).fetchall()
        except sqlite3.Error:
            rows = []
        for row in rows:
            entries.append((row['tool_name'], row['timestamp']))
    if not entries and 'tool_calls' in cols:
        try:
            rows = db.execute(
                'SELECT id, tool_calls, ' + timestamp_sql + ' FROM messages '
                "WHERE session_id=? AND role='assistant' AND tool_calls IS NOT NULL "
                "AND typeof(tool_calls) IN ('text', 'blob') "
                "AND length(tool_calls) BETWEEN 1 AND ? ORDER BY id LIMIT ?",
                (session_id, MAX_TOOL_CALLS_CHARS, MAX_ROWS),
            ).fetchall()
        except sqlite3.Error:
            rows = []
        for row in rows:
            for tool_name in _extract_tool_names(row['tool_calls']):
                entries.append((tool_name, row['timestamp']))
                if len(entries) >= MAX_ROWS:
                    break
            if len(entries) >= MAX_ROWS:
                break
    return entries[:MAX_ROWS]


def _extract_tool_names(raw, limit=MAX_TOOL_NAMES):
    if isinstance(raw, (str, bytes, bytearray)):
        if len(raw) > MAX_TOOL_CALLS_CHARS:
            return []
    else:
        return []
    try:
        data = json.loads(raw)
    except (TypeError, ValueError, RecursionError):
        return []
    if isinstance(data, dict):
        data = data.get('tool_calls')
    if not isinstance(data, list):
        return []
    names = []
    for item in data:
        if not isinstance(item, dict):
            continue
        name = None
        function = item.get('function')
        if isinstance(function, dict) and isinstance(function.get('name'), str):
            name = function['name']
        elif isinstance(item.get('name'), str):
            name = item['name']
        elif isinstance(item.get('tool'), str):
            name = item['tool']
        if isinstance(name, str) and name.strip():
            names.append(name)
            if len(names) >= limit:
                break
    return names


def _earlier(epoch, stamp, current_epoch, current_stamp):
    if stamp is None:
        return False
    if current_stamp is None:
        return True
    if epoch is not None and current_epoch is not None:
        return epoch < current_epoch
    return stamp < current_stamp


def _later(epoch, stamp, current_epoch, current_stamp):
    if stamp is None:
        return False
    if current_stamp is None:
        return True
    if epoch is not None and current_epoch is not None:
        return epoch > current_epoch
    return stamp > current_stamp


def _group_tools(entries):
    groups = {}
    for raw_name, raw_ts in entries:
        if not isinstance(raw_name, str):
            continue
        stamp = _ts(raw_ts)
        if not _clean(raw_name, 200):
            continue
        name = _clean(raw_name, 200)
        epoch = w.epoch(raw_ts) if raw_ts is not None else None
        group = groups.get(name)
        if group is None:
            group = {
                'name': name, 'count': 0, 'first_at': None, 'last_at': None,
                '_first_epoch': None, '_last_epoch': None,
            }
            groups[name] = group
        group['count'] += 1
        if _earlier(epoch, stamp, group['_first_epoch'], group['first_at']):
            group['first_at'], group['_first_epoch'] = stamp, epoch
        if _later(epoch, stamp, group['_last_epoch'], group['last_at']):
            group['last_at'], group['_last_epoch'] = stamp, epoch
    return [
        dict(
            name=groups[name]['name'],
            count=groups[name]['count'],
            first_at=groups[name]['first_at'],
            last_at=groups[name]['last_at'],
        )
        for name in sorted(groups)
    ]


def _norm_queue_status(value):
    text = _clean(value, 64).lower()
    if not text:
        return 'unknown'
    if text in ('pending', 'running', 'completed', 'failed', 'cancelled'):
        return text
    if text in ('started', 'accepted', 'queued', 'stopping', 'waiting_approval'):
        return 'running'
    if text == 'interrupted':
        return 'cancelled'
    return 'unknown'


def _norm_delivery(value):
    text = _clean(value, 64).lower()
    if not text:
        return None
    if text == 'delivering':
        return 'pending'
    if text in ('delivered', 'failed', 'pending', 'unverified', 'unknown'):
        return text
    return 'unknown'


def _sort_time(row, field, tie_fields=()):
    raw = row.get(field)
    epoch = w.epoch(raw) if raw is not None else None
    return (
        epoch is not None,
        epoch if epoch is not None else float('-inf'),
        str(raw or ''),
        *[str(row.get(field_name) or '') for field_name in tie_fields],
    )


def _event(at, stage, status, summary, provenance):
    return dict(
        at=_ts(at),
        stage=stage,
        status=_clean(status, 100) or 'unknown',
        summary=_clean(summary, 300),
        provenance=provenance,
    )


def _replace_identifier(text, token, marker):
    if not token:
        return text, False
    parts = []
    pos = 0
    replaced = False
    while True:
        index = text.find(token, pos)
        if index < 0:
            parts.append(text[pos:])
            break
        before = text[index - 1] if index > 0 else ''
        end = index + len(token)
        after = text[end] if end < len(text) else ''
        if (not before or before in ' \t=;') and (not after or after in ' \t=;'):
            parts.append(text[pos:index])
            parts.append(marker)
            replaced = True
        else:
            parts.append(text[pos:end])
        pos = end
    return ''.join(parts), replaced


def _scrub(value, keep=()):
    if isinstance(value, dict):
        return {key: _scrub(item, keep) for key, item in value.items()}
    if isinstance(value, list):
        return [_scrub(item, keep) for item in value]
    if isinstance(value, str):
        text = value
        saved = []
        for index, token in enumerate(keep):
            if not token or token not in text:
                continue
            marker = '\x00KEEP' + str(index) + '\x00'
            text, replaced = _replace_identifier(text, token, marker)
            if replaced:
                saved.append((marker, token))
        text = w.redact(text)[:1000]
        for marker, token in saved:
            text = text.replace(marker, token)
        return text
    return value


def get_bot_run_timeline(bot: str, run_id: str) -> dict:
    """Reconstruct one redacted run timeline from local hub and profile records."""
    name, home = b._profile_home(bot)
    if not isinstance(run_id, str):
        raise b.BridgeError('Invalid run ID')
    rid = run_id.strip()
    if not rid or not b.RUN_ID.fullmatch(rid):
        raise b.BridgeError('Invalid run ID')

    timestamps = []

    def note_ts(value):
        if value is None:
            return
        epoch = w.epoch(value)
        if epoch is not None:
            timestamps.append(epoch)

    # operations.db
    ops_path = b.BASE / 'operations.db'
    ops_present = _present(ops_path)
    ops_rows, ops_error = _read_db(
        ops_path, 'operations.db', lambda db: _query_operations(db, name, rid)
    )
    if ops_error is not None:
        ops_unavailable = True
        ops_reason = ops_error
        ops_rows = []
    elif not ops_rows:
        ops_unavailable = False if ops_present else True
        ops_reason = None if ops_present else 'operations.db is unavailable or untrusted'
    else:
        ops_unavailable = False
        ops_reason = None
    ops_row = None
    if ops_rows:
        ops_row = max(
            ops_rows,
            key=lambda row: _sort_time(row, 'updated_at', ('created_at', 'request_id')),
        )
    ops_matched = len(ops_rows)

    session_id = _clean(ops_row.get('session_id'), 200) if ops_row else ''
    if ops_row:
        note_ts(ops_row.get('created_at'))
        note_ts(ops_row.get('updated_at'))

    # profile state.db messages (tool names only)
    state_path = home / 'state.db'
    state_present = _present(state_path)
    tool_entries = []
    state_unavailable = False
    state_reason = None
    if not state_present:
        state_unavailable = True
        state_reason = 'Profile state.db is unavailable'
    else:
        entries = None
        opened = False
        try:
            with b._read_store(name) as (_, db):
                opened = True
                entries = _query_messages(db, session_id)
        except (b.BridgeError, sqlite3.Error, OSError, ValueError):
            opened = False
        if entries is None:
            state_unavailable = True
            state_reason = (
                'Profile state.db messages table is unavailable'
                if opened else 'Profile state.db is unavailable or untrusted'
            )
        else:
            tool_entries = entries
    for _, raw_ts in tool_entries:
        note_ts(raw_ts)
    tools = _group_tools(tool_entries)
    tool_count = sum(item['count'] for item in tools)

    # profile cron executions.db and deliveries.db
    try:
        cron_dir = w.cron_home(home)
    except (b.BridgeError, OSError):
        cron_dir = None

    exec_path = cron_dir / 'executions.db' if cron_dir is not None else None
    exec_present = _present(exec_path) if exec_path is not None else False
    exec_rows = []
    exec_unavailable = True
    exec_reason = 'Profile cron directory is unavailable or untrusted'
    if exec_path is not None:
        def query_executions(db):
            return _select_rows(
                db, 'executions', EXEC_COLUMNS, 'id', rid, order_by='finished_at'
            )

        result, error = _read_db(exec_path, 'cron executions.db', query_executions)
        if error is not None or result is None:
            exec_unavailable = True
            exec_reason = error or 'cron executions.db is unavailable or untrusted'
        else:
            exec_rows = result
            exec_unavailable = not exec_present
            exec_reason = None if exec_present else 'cron executions.db is unavailable or untrusted'

    # Safe fallback: usage audit fire_id -> job_id -> deterministic execution.
    # Direct operations.db and executions.db id matches always take precedence.
    usage_attempted = not bool(ops_rows or exec_rows)
    usage_evidence = None
    usage_source = None
    provenance_usage = None
    resolved_execution_id = None
    if usage_attempted:
        usage_res = _match_usage_fire(cron_dir, rid)
        usage_status = usage_res['status']
        usage_reason = usage_res['reason']
        usage_matched = bool(usage_res['matched'])
        execution_matched = False
        usage_row = usage_res.get('row')
        display_job = (
            _clean(usage_row.get('job_id'), 128) or None
            if usage_row is not None else None
        )
        display_exec = None
        if usage_matched:
            if cron_dir is None or exec_path is None or not exec_present:
                usage_status = 'execution_unresolved'
                usage_reason = 'cron executions.db is unavailable or untrusted'
            else:
                def query_job_executions(db):
                    return _select_rows(
                        db, 'executions', EXEC_COLUMNS, 'job_id',
                        usage_row['job_id'], order_by='finished_at',
                    )

                job_rows, job_error = _read_db(
                    exec_path, 'cron executions.db', query_job_executions
                )
                if job_error is not None or job_rows is None:
                    usage_status = 'execution_unresolved'
                    usage_reason = 'cron executions.db is unavailable or untrusted'
                else:
                    matched_exec, match_reason = _match_execution_for_usage(
                        job_rows, usage_row['stamp'], usage_row['duration_ms']
                    )
                    if matched_exec is None:
                        usage_status = (
                            'ambiguous_execution'
                            if match_reason and 'Ambiguous' in match_reason
                            else 'execution_unresolved'
                        )
                        usage_reason = match_reason
                    else:
                        resolved_execution_id = matched_exec.get('id').strip()
                        exec_rows = [matched_exec]
                        execution_matched = True
                        usage_status = 'matched'
                        usage_reason = None
                        display_exec = (
                            _clean(resolved_execution_id, 200) or None
                        )
        evidence = dict(
            source='cron/usage_audit.jsonl',
            status=usage_status,
            available=usage_matched,
            matched=usage_matched,
            execution_matched=execution_matched,
            reason=_clean(usage_reason, 300) if usage_reason else None,
            fire_id=rid,
            provenance=[],
        )
        if display_job:
            evidence['job_id'] = display_job
        if usage_row is not None:
            ts_out = _ts(usage_row.get('ts'))
            if ts_out:
                evidence['ts'] = ts_out
            if usage_row.get('duration_ms') is not None:
                evidence['duration_ms'] = usage_row['duration_ms']
            model = _opt(usage_row.get('model'), 200)
            if model:
                evidence['model'] = model
            if usage_row.get('tokens'):
                evidence['tokens'] = dict(usage_row['tokens'])
        if display_exec:
            evidence['execution_id'] = display_exec
        if usage_matched:
            usage_filter = 'fire_id=' + rid
            if display_job:
                usage_filter += '; job_id=' + display_job
            if display_exec:
                usage_filter += '; execution_id=' + display_exec
            provenance_usage = _prov(
                'cron/usage_audit.jsonl', 'usage_audit.jsonl', 'fire_id',
                usage_filter,
            )
            evidence['provenance'] = [provenance_usage]
        usage_evidence = evidence
        source_reason = None
        if not usage_res['readable']:
            source_reason = _clean(
                usage_res['reason']
                or 'cron/usage_audit.jsonl is unavailable or untrusted', 300
            )
        elif not usage_matched and usage_res.get('reason'):
            source_reason = _clean(usage_res['reason'], 300)
        usage_source = dict(
            name='cron/usage_audit.jsonl', kind='profile-jsonl',
            present=bool(usage_res['present']),
            matched=1 if usage_matched else 0,
            unavailable=not bool(usage_res['readable']),
            reason=source_reason,
        )
    for row in exec_rows:
        for field in (
            'claimed_at', 'started_at', 'finished_at', 'scheduled_instant', 'progress_at',
        ):
            note_ts(row.get(field))

    usage_unresolved = bool(
        usage_evidence is not None and usage_evidence.get('matched')
        and resolved_execution_id is None
    )
    if resolved_execution_id:
        effective_execution_id = resolved_execution_id
    elif usage_unresolved:
        # A matched usage fire_id is not an execution ID. Do not fall back to
        # querying delivery/retry records by fire_id when no unique execution
        # could be resolved, to avoid attaching unrelated evidence.
        effective_execution_id = None
    else:
        effective_execution_id = rid

    # delivery_retries.db
    retries_path = b.BASE / 'delivery_retries.db'
    retries_present = _present(retries_path)

    def query_retries(db):
        cols = _table_columns(db, 'delivery_retries')
        if not cols or not {'execution_id', 'bot'} <= cols:
            return None
        selected = [_text_expr(col) for col in RETRY_COLUMNS if col in cols]
        if not selected:
            return None
        if effective_execution_id is None:
            return []
        sql = (
            'SELECT ' + ', '.join(selected)
            + ' FROM delivery_retries WHERE bot=? AND execution_id=?'
        )
        order_cols = [col for col in ('created_at', 'attempt_id') if col in cols]
        if order_cols:
            sql += ' ORDER BY ' + ', '.join(col + ' DESC' for col in order_cols)
        sql += ' LIMIT ?'
        try:
            rows = db.execute(
                sql, (name, effective_execution_id, MAX_ROWS)
            ).fetchall()
        except sqlite3.Error:
            return None
        return [dict(row) for row in rows]

    retry_rows, retries_error = _read_db(
        retries_path, 'delivery_retries.db', query_retries
    )
    if retries_error is not None:
        retries_unavailable = True
        retries_reason = retries_error
        retry_rows = []
    else:
        retry_rows = retry_rows or []
        retries_unavailable = not retries_present
        retries_reason = None if retries_present else 'delivery_retries.db is unavailable or untrusted'
    retry_rows = sorted(
        retry_rows, key=lambda row: _sort_time(row, 'created_at', ('attempt_id',))
    )
    retry_items = []
    for row in retry_rows:
        note_ts(row.get('created_at'))
        status = _norm_delivery(row.get('status')) or 'unknown'
        retry_items.append(dict(
            attempt_id=_opt(row.get('attempt_id'), 200),
            job_id=_opt(row.get('job_id'), 200),
            execution_id=_opt(row.get('execution_id'), 200),
            destination=_opt(row.get('destination'), 200),
            status=status,
            error=_clean(row.get('error'), 300),
            created_at=_ts(row.get('created_at')),
        ))

    deliveries_path = cron_dir / 'deliveries.db' if cron_dir is not None else None
    deliveries_present = _present(deliveries_path) if deliveries_path is not None else False
    delivery_rows = []
    tombstone_rows = []
    deliveries_unavailable = True
    deliveries_reason = 'Profile cron directory is unavailable or untrusted'
    if deliveries_path is not None:
        def query_deliveries(db):
            tables = {}
            for table, wanted in (
                ('deliveries', DELIVERY_COLUMNS),
                ('delivery_tombstones', TOMBSTONE_COLUMNS),
            ):
                cols = _table_columns(db, table)
                if not cols or 'execution_id' not in cols:
                    tables[table] = None
                    continue
                selected = [_text_expr(col) for col in wanted if col in cols]
                if not selected:
                    tables[table] = None
                    continue
                if effective_execution_id is None:
                    tables[table] = []
                    continue
                sql = (
                    'SELECT ' + ', '.join(selected) + ' FROM ' + table
                    + ' WHERE execution_id=?'
                )
                order_cols = [
                    col for col in ('created_at', 'finished_at') if col in cols
                ]
                if order_cols:
                    sql += ' ORDER BY ' + ', '.join(col + ' DESC' for col in order_cols)
                sql += ' LIMIT ?'
                try:
                    rows = db.execute(
                        sql, (effective_execution_id, MAX_ROWS)
                    ).fetchall()
                except sqlite3.Error:
                    tables[table] = None
                    continue
                tables[table] = [dict(row) for row in rows]
            return tables

        result, error = _read_db(deliveries_path, 'cron deliveries.db', query_deliveries)
        if error is not None or not isinstance(result, dict):
            deliveries_unavailable = True
            deliveries_reason = error or 'cron deliveries.db is unavailable or untrusted'
        else:
            deliveries_raw = result.get('deliveries')
            tombstones_raw = result.get('delivery_tombstones')
            if deliveries_raw is None and tombstones_raw is None:
                deliveries_unavailable = True
                deliveries_reason = 'cron deliveries.db is unavailable or untrusted'
            else:
                delivery_rows = deliveries_raw or []
                tombstone_rows = tombstones_raw or []
                deliveries_unavailable = not deliveries_present
                deliveries_reason = (
                    None if deliveries_present else 'cron deliveries.db is unavailable or untrusted'
                )
    for row in delivery_rows:
        note_ts(row.get('created_at'))
        note_ts(row.get('finished_at'))
    for row in tombstone_rows:
        note_ts(row.get('finished_at'))

    # audit.jsonl approval receipts within the run evidence timestamp window
    audit_path = b.BASE / 'audit.jsonl'
    audit_present = _present(audit_path)
    audit_readable = False
    audit_raw = None
    try:
        audit_raw = b._trusted_read_text(
            audit_path, True, max_bytes=MAX_AUDIT_BYTES
        )
        if audit_raw is not None:
            audit_readable = True
    except (b.BridgeError, OSError):
        audit_raw = None
    audit_unavailable = not audit_readable
    audit_reason = None if audit_readable else 'Audit store is unavailable or untrusted'

    earliest = min(timestamps) if timestamps else None
    latest = max(timestamps) if timestamps else None
    window_exists = earliest is not None and latest is not None
    def approval_sort_key(item):
        epoch = w.epoch(item.get('ts'))
        return (
            epoch is None,
            epoch if epoch is not None else 0.0,
            str(item.get('ts') or ''),
            str(item.get('outcome') or ''),
            str(item.get('error') or ''),
        )

    approvals = []
    if audit_readable and window_exists and audit_raw:
        for line in audit_raw.splitlines():
            if not line.strip() or len(line) > MAX_AUDIT_LINE_CHARS:
                continue
            try:
                row = json.loads(line)
            except (ValueError, RecursionError):
                continue
            if not isinstance(row, dict):
                continue
            if row.get('bot') != name or row.get('action') != 'approve_bot_run':
                continue
            stamp = w.epoch(row.get('ts'))
            if stamp is None or stamp < earliest or stamp > latest:
                continue
            approvals.append(dict(
                ts=_ts(row.get('ts')),
                action='approve_bot_run',
                outcome=_clean(row.get('outcome'), 100),
                error=_clean(row.get('error'), 300),
            ))
            if len(approvals) >= MAX_APPROVALS * 2:
                approvals.sort(key=approval_sort_key)
                del approvals[:-MAX_APPROVALS]
    approvals.sort(key=approval_sort_key)
    if len(approvals) > MAX_APPROVALS:
        approvals = approvals[-MAX_APPROVALS:]

    # ---------------- stages ----------------
    provenance_ops = _prov(
        'operations.db', 'operations', 'bot+run_id',
        'bot=' + name + '; run_id/request_id=' + rid,
    )

    queue_status = _norm_queue_status(ops_row.get('status')) if ops_row else 'unknown'
    if ops_row is None:
        queue_reason = 'No dispatch record in operations.db'
    elif queue_status == 'unknown':
        queue_reason = 'Operations status is unavailable or unrecognized'
    else:
        queue_reason = None
    queue_stage = dict(
        status=queue_status,
        available=queue_status != 'unknown',
        reason=queue_reason,
        provenance=[provenance_ops],
        request_id=_opt(ops_row.get('request_id'), 200) if ops_row else None,
        queued_at=_ts(ops_row.get('created_at')) if ops_row else None,
        updated_at=_ts(ops_row.get('updated_at')) if ops_row else None,
        mode=_opt(ops_row.get('mode'), 100) if ops_row else None,
        error=_clean(ops_row.get('error'), 300) if ops_row else '',
    )
    if session_id:
        queue_stage['session_id'] = session_id

    requested_provider = _opt(ops_row.get('requested_provider'), 200) if ops_row else None
    requested_model = _opt(ops_row.get('requested_model'), 200) if ops_row else None
    actual_provider = _opt(ops_row.get('actual_provider'), 200) if ops_row else None
    actual_model = _opt(ops_row.get('actual_model'), 200) if ops_row else None
    model_lock = _opt(ops_row.get('model_lock'), 200) if ops_row else None
    route_confirmed = bool(actual_provider or actual_model)
    if route_confirmed:
        route_status, route_reason = 'confirmed', None
    else:
        route_status = 'unknown'
        route_reason = (
            'Actual provider/model not recorded in operations.db'
            if ops_row else 'No dispatch record in operations.db'
        )
    route_stage = dict(
        status=route_status,
        available=route_status != 'unknown',
        reason=route_reason,
        provenance=[provenance_ops],
        requested=dict(provider=requested_provider, model=requested_model),
        actual=dict(provider=actual_provider, model=actual_model),
        model_lock=model_lock,
    )

    tools_safe_session = _clean(session_id, 200) if session_id else 'unknown'
    provenance_tools = _prov(
        'state.db', 'messages', 'session_id',
        'session_id=' + tools_safe_session + '; role=tool/tool_calls',
    )
    if tools:
        tools_status, tools_reason = 'observed', None
    else:
        tools_status = 'unknown'
        tools_reason = 'No tool-name evidence for this run'
    tools_stage = dict(
        status=tools_status,
        available=tools_status != 'unknown',
        reason=tools_reason,
        provenance=[provenance_tools],
        tools=tools,
        tool_count=tool_count,
        unique_tool_count=len(tools),
    )

    window_text = (
        str(earliest) + '..' + str(latest) if window_exists else 'unavailable'
    )
    provenance_approvals = _prov(
        'audit.jsonl', 'audit.jsonl', 'bot+action+ts',
        'action=approve_bot_run; window=' + window_text,
    )
    if approvals:
        approvals_status, approvals_reason = 'observed', None
    elif not window_exists:
        approvals_status = 'unknown'
        approvals_reason = 'No timestamp window for approval matching'
    elif not audit_readable:
        approvals_status = 'unknown'
        approvals_reason = 'Audit store is unavailable or untrusted'
    else:
        approvals_status, approvals_reason = 'none', None
    approvals_stage = dict(
        status=approvals_status,
        available=approvals_status != 'unknown',
        reason=approvals_reason,
        provenance=[provenance_approvals],
        approvals=approvals,
        count=len(approvals),
    )

    if resolved_execution_id:
        effective_exec_display = _clean(resolved_execution_id, 200)
    elif usage_unresolved:
        effective_exec_display = 'unresolved'
    else:
        effective_exec_display = rid
    provenance_retries = _prov(
        'delivery_retries.db', 'delivery_retries', 'bot+execution_id',
        'bot=' + name + '; execution_id=' + effective_exec_display,
    )
    has_delivery_evidence = bool(exec_rows or delivery_rows or tombstone_rows)
    if retry_items:
        retries_status = retry_items[-1]['status']
        retries_reason = (
            'Latest delivery retry status is unknown' if retries_status == 'unknown' else None
        )
    elif retries_present and retries_unavailable:
        retries_status = 'unknown'
        retries_reason = retries_reason or 'delivery_retries.db is unavailable or untrusted'
    elif has_delivery_evidence:
        retries_status, retries_reason = 'none', None
    else:
        retries_status = 'unknown'
        retries_reason = 'No retry or delivery evidence for this run'
    retries_stage = dict(
        status=retries_status,
        available=retries_status != 'unknown',
        reason=retries_reason,
        provenance=[provenance_retries],
        retries=retry_items,
        attempts=retry_items,
        count=len(retry_items),
    )

    execution_row = exec_rows[0] if exec_rows else None
    execution_info = None
    if execution_row is not None:
        execution_info = dict(
            id=_opt(execution_row.get('id'), 200),
            job_id=_opt(execution_row.get('job_id'), 200),
            source=_opt(execution_row.get('source'), 100),
            status=_opt(execution_row.get('status'), 64),
            claimed_at=_ts(execution_row.get('claimed_at')),
            started_at=_ts(execution_row.get('started_at')),
            finished_at=_ts(execution_row.get('finished_at')),
            error=_clean(execution_row.get('error'), 300),
            delivery_outcome=_opt(execution_row.get('delivery_outcome'), 100),
            scheduled_instant=_ts(execution_row.get('scheduled_instant')),
            progress_at=_ts(execution_row.get('progress_at')),
        )

    delivery_rows_sorted = sorted(
        delivery_rows,
        key=lambda row: _sort_time(
            row, 'created_at', ('finished_at', 'status', 'error', 'destination', 'for_failure')
        ),
    )
    delivery_row = delivery_rows_sorted[-1] if delivery_rows_sorted else None
    tombstone_rows_sorted = sorted(
        tombstone_rows,
        key=lambda row: _sort_time(row, 'finished_at', ('execution_id', 'terminal_status')),
    )
    tombstone_row = tombstone_rows_sorted[-1] if tombstone_rows_sorted else None

    delivery_info = None
    if delivery_row is not None:
        delivery_info = dict(
            execution_id=_opt(delivery_row.get('execution_id'), 200),
            for_failure=(
                bool(delivery_row.get('for_failure'))
                if delivery_row.get('for_failure') is not None else None
            ),
            status=_opt(delivery_row.get('status'), 64),
            created_at=_ts(delivery_row.get('created_at')),
            finished_at=_ts(delivery_row.get('finished_at')),
            error=_clean(delivery_row.get('error'), 300),
        )
        if 'destination' in delivery_row:
            delivery_info['destination'] = _opt(delivery_row.get('destination'), 200)
    tombstone_info = None
    if tombstone_row is not None:
        tombstone_info = dict(
            execution_id=_opt(tombstone_row.get('execution_id'), 200),
            terminal_status=_opt(tombstone_row.get('terminal_status'), 64),
            finished_at=_ts(tombstone_row.get('finished_at')),
        )

    destination = None
    if delivery_info is not None and delivery_info.get('destination'):
        destination = delivery_info['destination']
    if not destination:
        for row in reversed(retry_rows):
            candidate = _opt(row.get('destination'), 200)
            if candidate:
                destination = candidate
                break

    raw_original_status = None
    if tombstone_row is not None and _clean(tombstone_row.get('terminal_status'), 64):
        raw_original_status = tombstone_row.get('terminal_status')
    elif delivery_row is not None:
        raw_original_status = delivery_row.get('status')
    original_norm = _norm_delivery(raw_original_status)
    original_error = _clean(delivery_row.get('error'), 300) if delivery_row is not None else ''

    original_info = None
    if delivery_row is not None or tombstone_row is not None:
        original_info = dict(
            status=original_norm,
            error=original_error,
            created_at=_ts(delivery_row.get('created_at')) if delivery_row else None,
            finished_at=(
                _ts(tombstone_row.get('finished_at'))
                if tombstone_row is not None and tombstone_row.get('finished_at') is not None
                else (_ts(delivery_row.get('finished_at')) if delivery_row else None)
            ),
            for_failure=(
                bool(delivery_row.get('for_failure'))
                if delivery_row is not None and delivery_row.get('for_failure') is not None else None
            ),
            tombstone=tombstone_info is not None,
            tombstone_status=tombstone_info.get('terminal_status') if tombstone_info else None,
            tombstone_finished_at=tombstone_info.get('finished_at') if tombstone_info else None,
        )

    latest_retry_status = retry_items[-1]['status'] if retry_items else None
    if latest_retry_status is not None:
        final_status = latest_retry_status
        delivery_reason = (
            'Latest delivery retry status is unknown' if final_status == 'unknown' else None
        )
    elif original_norm is not None:
        final_status = original_norm
        delivery_reason = (
            'Original delivery status is unknown' if final_status == 'unknown' else None
        )
    elif original_info is not None:
        final_status = 'unknown'
        delivery_reason = 'Delivery status is unavailable or unrecognized'
    elif execution_info is not None:
        final_status = 'unverified'
        delivery_reason = None
    else:
        final_status = 'unknown'
        delivery_reason = 'No execution or delivery evidence for this run'

    if resolved_execution_id:
        usage_job_display = (
            _clean(usage_evidence.get('job_id'), 128) if usage_evidence else ''
        )
        exec_filter = (
            'fire_id=' + rid + '; job_id=' + usage_job_display
            + '; execution_id=' + effective_exec_display
        )
        provenance_delivery = [
            _prov(
                'cron executions.db', 'executions', 'job_id+execution_id',
                exec_filter,
            ),
            _prov(
                'cron deliveries.db', 'deliveries', 'execution_id',
                'execution_id=' + effective_exec_display + '; fire_id=' + rid,
            ),
            _prov(
                'cron deliveries.db', 'delivery_tombstones', 'execution_id',
                'execution_id=' + effective_exec_display + '; fire_id=' + rid,
            ),
            _prov(
                'delivery_retries.db', 'delivery_retries', 'bot+execution_id',
                'bot=' + name + '; execution_id=' + effective_exec_display
                + '; fire_id=' + rid,
            ),
        ]
    elif usage_unresolved:
        usage_job_display = (
            _clean(usage_evidence.get('job_id'), 128) if usage_evidence else ''
        )
        unresolved_filter = (
            'fire_id=' + rid + '; job_id=' + usage_job_display
            + '; execution_id=unresolved'
        )
        provenance_delivery = [
            _prov(
                'cron executions.db', 'executions', 'job_id',
                unresolved_filter,
            ),
            _prov(
                'cron deliveries.db', 'deliveries', 'execution_id',
                'execution_id=unresolved; fire_id=' + rid,
            ),
            _prov(
                'cron deliveries.db', 'delivery_tombstones', 'execution_id',
                'execution_id=unresolved; fire_id=' + rid,
            ),
            _prov(
                'delivery_retries.db', 'delivery_retries', 'bot+execution_id',
                'bot=' + name + '; execution_id=unresolved; fire_id=' + rid,
            ),
        ]
    else:
        provenance_delivery = [
            _prov(
                'cron executions.db', 'executions', 'id=run_id',
                'execution id=' + rid,
            ),
            _prov(
                'cron deliveries.db', 'deliveries', 'execution_id=run_id',
                'execution_id=' + rid,
            ),
            _prov(
                'cron deliveries.db', 'delivery_tombstones', 'execution_id=run_id',
                'execution_id=' + rid,
            ),
            _prov(
                'delivery_retries.db', 'delivery_retries', 'bot+execution_id',
                'bot=' + name + '; execution_id=' + rid,
            ),
        ]
    if provenance_usage is not None:
        provenance_delivery.append(provenance_usage)
    delivery_stage = dict(
        status=final_status,
        available=final_status != 'unknown',
        reason=delivery_reason,
        provenance=provenance_delivery,
        execution=execution_info,
        destination=destination,
        delivery=delivery_info,
        tombstone=tombstone_info,
        original=original_info,
        original_delivery=original_info,
        retries=retry_items,
        attempts=retry_items,
        effective_status=final_status,
        final_status=final_status,
    )

    stages = dict(
        queue=queue_stage,
        route=route_stage,
        tools=tools_stage,
        approvals=approvals_stage,
        retries=retries_stage,
        delivery=delivery_stage,
    )

    # ---------------- events ----------------
    events = []
    if ops_row is not None:
        created_at = ops_row.get('created_at')
        updated_at = ops_row.get('updated_at')
        if created_at is not None:
            events.append(_event(
                created_at, 'queue', queue_status,
                'Dispatch recorded for run ' + rid + ' (status ' + queue_status + ')',
                provenance_ops,
            ))
        if updated_at is not None and (
            created_at is None
            or str(updated_at) != str(created_at)
            or w.epoch(updated_at) != w.epoch(created_at)
        ):
            events.append(_event(
                updated_at, 'queue', queue_status,
                'Operations status updated to ' + queue_status,
                provenance_ops,
            ))
        if route_confirmed:
            route_at = updated_at if updated_at is not None else created_at
            events.append(_event(
                route_at, 'route', 'confirmed',
                'Route confirmed: provider=' + (actual_provider or 'unknown')
                + ', model=' + (actual_model or 'unknown'),
                provenance_ops,
            ))

    for tool in tools:
        events.append(_event(
            tool.get('first_at') if tool.get('first_at') is not None else tool.get('last_at'),
            'tools', 'observed',
            'Tool observed: ' + tool['name'] + ' (count ' + str(tool['count']) + ')',
            provenance_tools,
        ))

    for approval in approvals:
        outcome = approval.get('outcome') or 'unknown'
        events.append(_event(
            approval.get('ts'), 'approvals', outcome,
            'Approval receipt recorded: ' + outcome,
            provenance_approvals,
        ))

    for retry in retry_items:
        events.append(_event(
            retry.get('created_at'), 'retries', retry.get('status') or 'unknown',
            'Delivery retry ' + (retry.get('attempt_id') or 'attempt')
            + ' status ' + (retry.get('status') or 'unknown'),
            provenance_retries,
        ))

    if usage_evidence is not None and usage_evidence.get('matched'):
        job_display = usage_evidence.get('job_id') or 'unknown'
        if usage_evidence.get('execution_matched') and usage_evidence.get('execution_id'):
            usage_summary = (
                'Usage audit fire_id ' + rid + ' matched execution '
                + usage_evidence['execution_id'] + ' for job ' + job_display
            )
            usage_event_status = 'matched'
        else:
            usage_summary = (
                'Usage audit fire_id ' + rid + ' matched job ' + job_display
                + ' without a unique execution match'
            )
            usage_event_status = usage_evidence.get('status') or 'unresolved'
        events.append(_event(
            usage_evidence.get('ts'), 'usage', usage_event_status,
            usage_summary, provenance_usage,
        ))

    if execution_info is not None:
        exec_status = execution_info.get('status') or 'recorded'
        exec_label = execution_info.get('id') or rid
        for field, label in (
            ('scheduled_instant', 'Execution scheduled'),
            ('claimed_at', 'Execution claimed'),
            ('started_at', 'Execution started'),
            ('progress_at', 'Execution progress updated'),
            ('finished_at', 'Execution finished'),
        ):
            if execution_info.get(field) is not None:
                events.append(_event(
                    execution_row.get(field), 'delivery', exec_status,
                    label + ' for execution ' + exec_label,
                    provenance_delivery[0],
                ))

    if delivery_info is not None:
        delivery_event_status = _norm_delivery(delivery_row.get('status')) or 'unknown'
        for field, label in (
            ('created_at', 'Delivery recorded'),
            ('finished_at', 'Delivery finished'),
        ):
            if delivery_info.get(field) is not None:
                events.append(_event(
                    delivery_row.get(field), 'delivery', delivery_event_status,
                    label + ' with status ' + delivery_event_status,
                    provenance_delivery[1],
                ))
    if tombstone_info is not None:
        tomb_status = _norm_delivery(tombstone_row.get('terminal_status')) or 'unknown'
        if tombstone_info.get('finished_at') is not None:
            events.append(_event(
                tombstone_row.get('finished_at'), 'delivery', tomb_status,
                'Delivery tombstone recorded with status ' + tomb_status,
                provenance_delivery[2],
            ))

    events.sort(key=lambda item: (
        w.epoch(item.get('at')) is None,
        w.epoch(item.get('at')) if w.epoch(item.get('at')) is not None else 0.0,
    ))

    sources = [
        dict(
            name='operations.db', kind='hub-sqlite', present=ops_present,
            matched=ops_matched, unavailable=ops_unavailable, reason=ops_reason,
        ),
        dict(
            name='state.db', kind='profile-sqlite', present=state_present,
            matched=len(tool_entries), unavailable=state_unavailable, reason=state_reason,
        ),
        dict(
            name='audit.jsonl', kind='hub-jsonl', present=audit_present,
            matched=len(approvals), unavailable=audit_unavailable, reason=audit_reason,
        ),
        dict(
            name='delivery_retries.db', kind='hub-sqlite', present=retries_present,
            matched=len(retry_items), unavailable=retries_unavailable,
            reason=retries_reason,
        ),
        dict(
            name='cron executions.db', kind='profile-cron-sqlite', present=exec_present,
            matched=len(exec_rows), unavailable=exec_unavailable, reason=exec_reason,
        ),
        dict(
            name='cron deliveries.db', kind='profile-cron-sqlite',
            present=deliveries_present, matched=len(delivery_rows) + len(tombstone_rows),
            unavailable=deliveries_unavailable, reason=deliveries_reason,
        ),
    ]
    if usage_source is not None:
        sources.append(usage_source)

    evidence_found = bool(
        ops_row is not None or tools or approvals or retry_items
        or exec_rows or delivery_rows or tombstone_rows
        or (usage_evidence is not None and usage_evidence.get('matched'))
    )
    policy = w.policy()
    policy_active = policy is not None
    result = dict(
        bot=name,
        run_id=rid,
        found=evidence_found,
        source='local hub and profile records',
        bot_scope=dict(bot=name, source='local-profile', policy_active=policy_active),
        sources=sources,
        stages=stages,
        events=events,
        missing_stages=sorted(
            key for key, stage in stages.items() if stage.get('status') == 'unknown'
        ),
        observed_at=w.now(),
        note=NOTE,
    )
    if usage_evidence is not None:
        result['usage_evidence'] = usage_evidence
    return _scrub(result, keep=(name, rid))
