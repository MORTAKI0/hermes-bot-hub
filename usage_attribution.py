"""Read-only token usage attribution by run, job, model and context source.

All readers are bounded and use the bridge's trusted file/SQLite openers. Only
allowlisted, redacted metadata and token counters are emitted; secrets, raw
results, prompts, transcripts and provider charges are never exposed.
"""
from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import json
import math
import sqlite3

import wave1 as w

b = None

CRON_SOURCE = 'cron/usage_audit.jsonl'
SESSION_SOURCE = 'state.db:sessions'
SMU_SOURCE = 'state.db:session_model_usage'
OPS_SOURCE = 'operations.db:operations'

BILLED_REASON = 'Provider charges are out of scope; token usage only'
SEPARATE_NOTE = (
    'Cron and session totals are separate sources and are not interchangeable; '
    'provider charges are not estimated.'
)
SEPARATE_SOURCE_NOTE = 'Separate usage source; not interchangeable with other usage sources.'
CACHE_NOTE = 'Cache counters are reported separately and are never added into total_tokens.'

MAX_AUDIT_BYTES = 4 * 1024 * 1024
MAX_AUDIT_LINES = 50000
MAX_AUDIT_LINE_CHARS = 16384
MAX_CRON_ROWS = 5000
MAX_SESSION_ROWS = 5000
MAX_SMU_ROWS = 5000
MAX_OPERATION_FETCH = 5000
MAX_OPERATION_ROWS = 2000
MAX_RUNS = 200
MAX_TEXT = 200
MAX_ID_CHARS = 128
MAX_TASK_CHARS = 64
MAX_COUNTER = 2 ** 63 - 1

COUNTERS = ('cron_runs', 'cron_prompt_tokens', 'cron_completion_tokens', 'cron_total_tokens',
            'cron_errors', 'session_count', 'session_input_tokens', 'session_output_tokens',
            'session_total_tokens')
DURATION = ('duration_sum', 'duration_count')

USAGE_FIELDS = ('input_tokens', 'output_tokens', 'total_tokens')
CACHE_FIELDS = ('cache_read_tokens', 'cache_write_tokens', 'reasoning_tokens')
SESSION_WANTED = (
    'id', 'started_at', 'ended_at', 'model', 'source', 'parent_session_id',
    'message_count', 'input_tokens', 'output_tokens', 'total_tokens',
    'cache_read_tokens', 'cache_write_tokens', 'reasoning_tokens',
)
SMU_WANTED = (
    'session_id', 'model', 'task', 'api_call_count', 'input_tokens', 'output_tokens',
    'cache_read_tokens', 'cache_write_tokens', 'reasoning_tokens', 'first_seen', 'last_seen',
)
OPS_COLUMNS = (
    'bot', 'request_id', 'session_id', 'run_id', 'requested_provider', 'requested_model',
    'actual_provider', 'actual_model', 'status', 'created_at', 'updated_at',
)


def _present(path):
    try:
        path.lstat()
        return True
    except OSError:
        return False


def _redact(value, limit=MAX_TEXT):
    if value is None:
        return ''
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode('utf-8', 'replace')
    elif not isinstance(value, str):
        try:
            value = str(value)
        except (TypeError, ValueError, RecursionError):
            return ''
    cap = max(limit * 4, 1024)
    if len(value) > cap:
        value = value[:cap]
    try:
        text = w.redact(value)
    except (TypeError, ValueError, RecursionError):
        return ''
    return text.strip()[:limit]


def _bucket(value, limit=MAX_TEXT):
    if isinstance(value, str) and value:
        cap = max(limit * 4, 1024)
        if len(value) > cap:
            value = value[:cap]
        try:
            text = w.redact(value)
        except (TypeError, ValueError, RecursionError):
            return 'unknown'
        text = text[:limit]
        return text if text else 'unknown'
    return 'unknown'


def _safe_id(value):
    if value is None:
        return ''
    if isinstance(value, str):
        return _redact(value, MAX_ID_CHARS)
    if not isinstance(value, (str, bytes, bytearray)):
        text = _redact(value, MAX_ID_CHARS)
        return text if text else ''
    return ''


def _safe_task(value):
    if value is None:
        return ''
    return _redact(value, MAX_TASK_CHARS)


def _ts_out(value):
    if value is None or isinstance(value, bool):
        return None
    if type(value) in (int, float):
        if not math.isfinite(value):
            return None
        try:
            return datetime.fromtimestamp(value, timezone.utc).isoformat()
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(value, str):
        text = _redact(value, 64)
        return text or None
    return None


def _epoch(value):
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
    if stamp is None or not math.isfinite(stamp):
        return None
    return stamp


def _raw_key(value):
    if value is None or isinstance(value, bool):
        return None
    if type(value) in (int, float):
        if type(value) is float and not math.isfinite(value):
            return None
        return ('num', value)
    if isinstance(value, str):
        return ('text', value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return ('blob', bytes(value))
    return None


def _fire_key(value):
    if value is None:
        return None
    if isinstance(value, str):
        key = value.strip()
        return ('text', key) if key else None
    if isinstance(value, bool):
        return ('bool', value)
    if type(value) in (int, float):
        if type(value) is float and math.isnan(value):
            return ('float-nan',)
        if type(value) is float and not math.isfinite(value):
            return ('text', str(value))
        return ('num', value)
    try:
        return (
            'json',
            json.dumps(value, sort_keys=True, separators=(',', ':'),
                       ensure_ascii=True, default=str),
        )
    except (TypeError, ValueError, RecursionError):
        return ('text', _redact(value, MAX_TEXT))


def _valid_int(value):
    return type(value) is int and 0 <= value <= MAX_COUNTER


def _measured(value, source):
    return {'value': int(value), 'status': 'measured', 'source': source}


def _unavailable(source, reason):
    return {'value': None, 'status': 'unavailable', 'source': source,
            'reason': _redact(reason, 300) or 'Usage is unavailable'}


def _billed():
    return {'value': None, 'status': 'unavailable', 'source': 'usage_attribution',
            'reason': BILLED_REASON}


def _metric_from_value(value, source, field, present=True):
    if not present:
        return _unavailable(source, f'{source} lacks column or field {field}')
    if _valid_int(value):
        return _measured(value, source)
    return _unavailable(source, f'{source} has no measured non-negative integer {field}')


def _copy_metric(metric):
    if not isinstance(metric, dict):
        return _unavailable('usage_attribution', 'Metric is unavailable')
    return dict(metric)


def _aggregate_metrics(metrics, source, field):
    if not metrics:
        return _unavailable(source, f'No usage records in {source} for {field}')
    bad = sum(
        1 for metric in metrics
        if not isinstance(metric, dict) or metric.get('status') != 'measured'
        or type(metric.get('value')) is not int
    )
    if bad:
        return _unavailable(
            source, f'{source} lacks measured {field} for {bad} of {len(metrics)} record(s)'
        )
    return _measured(sum(metric['value'] for metric in metrics), source)


def _combine_metrics(pairs, field):
    pairs = [(name, metric) for name, metric in pairs if name]
    if not pairs:
        return _unavailable('usage_attribution', f'No contributing source records {field}')
    if len(pairs) == 1:
        source, metric = pairs[0]
        metric = _copy_metric(metric)
        if metric.get('status') == 'measured' and type(metric.get('value')) is int:
            return metric
        reason = metric.get('reason') or f'{source} lacks measured {field}'
        if source not in reason:
            reason = f'{source} lacks measured {field}: {reason}'
        return _unavailable(source, reason)
    missing = []
    for source, metric in pairs:
        if (not isinstance(metric, dict) or metric.get('status') != 'measured'
                or type(metric.get('value')) is not int):
            missing.append(source)
    names = list(dict.fromkeys(source for source, _ in pairs))
    combined_source = '+'.join(names) if len(names) > 1 else names[0]
    if missing:
        missing_names = ', '.join(sorted(set(missing)))
        return _unavailable(combined_source, f'{missing_names} lacks measured {field}')
    return _measured(sum(metric['value'] for _, metric in pairs), combined_source)


def _unavailable_usage_block(source, reason):
    return {
        **{field: _unavailable(source, reason) for field in USAGE_FIELDS},
        'billed_cost_usd': _billed(),
    }


def _unavailable_cache_block(source, reason):
    return {field: _unavailable(source, reason) for field in CACHE_FIELDS}


def _usage_block_from_metrics(metrics_by_field, source):
    return {
        **{field: _aggregate_metrics(metrics_by_field.get(field, []), source, field)
           for field in USAGE_FIELDS},
        'billed_cost_usd': _billed(),
    }


def _cache_block_from_metrics(metrics_by_field, source):
    return {field: _aggregate_metrics(metrics_by_field.get(field, []), source, field)
            for field in CACHE_FIELDS}


def _usage_block_from_rows(rows, source, key='usage'):
    if not rows:
        return _unavailable_usage_block(source, f'No usage records in {source}')
    return _usage_block_from_metrics(
        {field: [row[key][field] for row in rows] for field in USAGE_FIELDS}, source
    )


def _cache_block_from_rows(rows, source, key='cache'):
    if not rows:
        return _unavailable_cache_block(source, f'No usage records in {source}')
    return _cache_block_from_metrics(
        {field: [row[key][field] for row in rows] for field in CACHE_FIELDS}, source
    )


def _combine_blocks(blocks, block_keys, fields):
    result = {}
    for field in fields:
        pairs = []
        for source, block in blocks:
            pairs.append((source, block.get(field, _unavailable(source, f'{source} lacks {field}'))))
        result[field] = _combine_metrics(pairs, field)
    return result


def _combine_usage_blocks(blocks):
    combined = _combine_blocks(blocks, USAGE_FIELDS, USAGE_FIELDS)
    combined['billed_cost_usd'] = _billed()
    return combined


def _combine_cache_blocks(blocks):
    return _combine_blocks(blocks, CACHE_FIELDS, CACHE_FIELDS)


def _table_columns(db, table):
    try:
        return {str(row[1]) for row in db.execute('PRAGMA table_info(' + table + ')').fetchall()}
    except sqlite3.Error:
        return set()


def _legacy_counter(value):
    return value if type(value) is int and 0 <= value <= MAX_COUNTER else 0


def _legacy_sql_int(value):
    if value is None or isinstance(value, bool):
        return 0
    if type(value) is int:
        number = value
    elif type(value) is float and math.isfinite(value):
        number = int(value)
    elif isinstance(value, str):
        try:
            number = int(value)
        except ValueError:
            try:
                number = int(float(value))
            except (ValueError, OverflowError):
                return 0
    else:
        return 0
    return number if 0 <= number <= MAX_COUNTER else 0


def _public_usage(counts):
    return {
        **{key: counts.get(key, 0) for key in COUNTERS},
        'avg_duration_ms': round(counts.get('duration_sum', 0) / counts.get('duration_count', 0), 2)
        if counts.get('duration_count', 0) else None,
    }


def _field_metric(row, key, field, source):
    if key not in row:
        return _unavailable(source, f'{source} lacks column or field {key} for {field}')
    value = row.get(key)
    if _valid_int(value):
        return _measured(value, source)
    return _unavailable(source, f'{source} has no measured {field} ({key})')


def _row_usage_block(row, input_key, output_key, source):
    input_m = _field_metric(row, input_key, 'input_tokens', source)
    output_m = _field_metric(row, output_key, 'output_tokens', source)
    total_raw = row.get('total_tokens') if 'total_tokens' in row else None
    if _valid_int(total_raw):
        total_m = _measured(total_raw, source)
    elif input_m['status'] == 'measured' and output_m['status'] == 'measured':
        total_m = _measured(input_m['value'] + output_m['value'], source)
    else:
        total_m = _unavailable(
            source,
            f'{source} lacks measured total_tokens and measured input/output components',
        )
    return {
        'input_tokens': input_m,
        'output_tokens': output_m,
        'total_tokens': total_m,
        'billed_cost_usd': _billed(),
    }


def _row_cache_block(row, source):
    fields = {}
    for field in CACHE_FIELDS:
        if field in row and _valid_int(row.get(field)):
            fields[field] = _measured(row.get(field), source)
        elif field in row:
            fields[field] = _unavailable(source, f'{source} has no measured {field}')
        else:
            fields[field] = _unavailable(source, f'{source} lacks {field}')
    return fields


def _provenance_measurement(available, rows, blocks, source):
    if not available:
        return 'unavailable', None
    if not rows:
        return 'unavailable', f'{source} has no usage records in the requested window'
    statuses = []
    for row in rows:
        block = row.get('usage') or row.get('cache') or {}
        for field in USAGE_FIELDS:
            metric = block.get(field)
            if isinstance(metric, dict):
                statuses.append(metric.get('status'))
    if not statuses:
        return 'unavailable', f'{source} has no token usage counters'
    if all(status == 'measured' for status in statuses):
        return 'measured', None
    if any(status == 'measured' for status in statuses):
        return 'mixed', None
    return 'unavailable', f'{source} has no measured token usage counters'


def _dedup_source_provenance(name, kind, present, available, rows, matched, reason=None,
                             total_rows=None):
    measurement, measure_reason = _provenance_measurement(available, rows, None, name)
    item = {
        'name': name,
        'kind': kind,
        'present': bool(present),
        'available': bool(available),
        'measurement': measurement,
        'records': int(total_rows if total_rows is not None else len(rows or [])),
        'matched': int(matched if matched is not None else len(rows or [])),
    }
    final_reason = None if available else (reason or f'{name} is unavailable')
    if final_reason is None and measure_reason:
        final_reason = measure_reason
    if final_reason:
        item['reason'] = _redact(final_reason, 300)
    return item


def _parse_cron_audit(home, start, end):
    path = w.cron_home(home) / 'usage_audit.jsonl'
    present = _present(path)
    if not present:
        prov = _dedup_source_provenance(
            CRON_SOURCE, 'profile-jsonl', False, False, [], 0,
            reason='cron/usage_audit.jsonl is not present',
        )
        return {'rows': [], 'available': False, 'provenance': prov}
    try:
        raw = b._trusted_read_text(path, allow_missing=False, max_bytes=MAX_AUDIT_BYTES)
    except (b.BridgeError, OSError, ValueError) as exc:
        reason = _redact(str(exc), 300) or 'cron/usage_audit.jsonl is unavailable'
        prov = _dedup_source_provenance(
            CRON_SOURCE, 'profile-jsonl', True, False, [], 0, reason=reason
        )
        return {'rows': [], 'available': False, 'provenance': prov}
    raw = raw or ''
    candidates = []
    total_in_window = 0
    for index, line in enumerate(raw.splitlines()):
        if index >= MAX_AUDIT_LINES:
            break
        if not line.strip() or len(line) > MAX_AUDIT_LINE_CHARS:
            continue
        try:
            row = json.loads(line)
        except (ValueError, RecursionError, TypeError):
            continue
        if not isinstance(row, dict):
            continue
        stamp = _epoch(row.get('ts'))
        if stamp is None or not start <= stamp <= end:
            continue
        total_in_window += 1
        usage = _row_usage_block(row, 'prompt_tokens', 'completion_tokens', CRON_SOURCE)
        cache = _row_cache_block(row, CRON_SOURCE)
        prompt_l = _legacy_counter(row.get('prompt_tokens'))
        completion_l = _legacy_counter(row.get('completion_tokens'))
        total_raw = row.get('total_tokens')
        total_l = _legacy_counter(total_raw) if total_raw is not None else prompt_l + completion_l
        counts = {
            'cron_runs': 1,
            'cron_prompt_tokens': prompt_l,
            'cron_completion_tokens': completion_l,
            'cron_total_tokens': total_l,
            'cron_errors': int(bool(row.get('error'))),
        }
        duration = row.get('duration_ms')
        if type(duration) is int and 0 <= duration <= MAX_COUNTER:
            counts.update(duration_sum=duration, duration_count=1)
        raw_fire = row.get('fire_id')
        fire_id = _safe_id(raw_fire) if raw_fire is not None else ''
        fire_key = _fire_key(raw_fire) if fire_id else None
        candidates.append({
            'index': index,
            'stamp': stamp,
            'ts': _ts_out(row.get('ts')),
            'fire_id': fire_id or None,
            'fire_key': fire_key,
            'job_id': _bucket(row.get('job_id')),
            'model': _bucket(row.get('model')),
            'usage': usage,
            'cache': cache,
            'counts': counts,
            'error': bool(row.get('error')),
        })

    by_fire = {}
    without_fire = []
    for rec in candidates:
        fire_key = rec['fire_key']
        if fire_key is None:
            without_fire.append(rec)
            continue
        previous = by_fire.get(fire_key)
        if previous is None or (rec['stamp'], rec['index']) >= (previous['stamp'], previous['index']):
            by_fire[fire_key] = rec
    kept = list(by_fire.values()) + without_fire
    kept.sort(key=lambda rec: (rec['stamp'], rec['index']))
    truncated = len(kept) > MAX_CRON_ROWS
    rows = kept[:MAX_CRON_ROWS]
    measurement, measure_reason = _provenance_measurement(True, rows, None, CRON_SOURCE)
    prov = {
        'name': CRON_SOURCE,
        'kind': 'profile-jsonl',
        'present': True,
        'available': True,
        'measurement': measurement,
        'records': total_in_window,
        'matched': len(kept),
    }
    if truncated:
        prov['truncated'] = True
    if measure_reason:
        prov['reason'] = _redact(measure_reason, 300)
    return {'rows': rows, 'available': True, 'provenance': prov,
            'truncated': truncated, 'rows_before_bound': len(kept)}


def cron_usage_rows(home, start, end):
    """Return deduplicated bounded cron audit rows for legacy and attributed usage."""
    return _parse_cron_audit(home, start, end)['rows']


def _session_metric(row, columns, field, source):
    if field not in columns:
        return _unavailable(source, f'{source} lacks column {field}')
    value = row.get(field)
    if _valid_int(value):
        return _measured(value, source)
    return _unavailable(source, f'{source} has no measured {field}')


def _session_usage_block(row, columns, source):
    input_m = _session_metric(row, columns, 'input_tokens', source)
    output_m = _session_metric(row, columns, 'output_tokens', source)
    total_raw = row.get('total_tokens') if 'total_tokens' in columns else None
    if _valid_int(total_raw):
        total_m = _measured(total_raw, source)
    elif input_m['status'] == 'measured' and output_m['status'] == 'measured':
        total_m = _measured(input_m['value'] + output_m['value'], source)
    else:
        missing = []
        if input_m['status'] != 'measured':
            missing.append('input_tokens')
        if output_m['status'] != 'measured':
            missing.append('output_tokens')
        total_m = _unavailable(
            source,
            f'{source} lacks measured total_tokens and measured '
            + ' and '.join(missing or ['input/output components']),
        )
    return {
        'input_tokens': input_m,
        'output_tokens': output_m,
        'total_tokens': total_m,
        'billed_cost_usd': _billed(),
    }


def _session_cache_block(row, columns, source):
    return {field: _session_metric(row, columns, field, source) for field in CACHE_FIELDS}


def _read_state(home, start, end):
    path = home / 'state.db'
    state_present = _present(path)
    sess_reason = None
    smu_reason = None
    sessions = []
    smu_rows = []
    sess_cols = set()
    smu_cols = set()
    sess_truncated = False
    smu_truncated = False
    sess_records = 0
    smu_records = 0
    join_bindings = []
    if not state_present:
        reason = 'state.db is not present'
        sess_prov = _dedup_source_provenance(
            SESSION_SOURCE, 'profile-sqlite', False, False, [], 0, reason=reason
        )
        smu_prov = _dedup_source_provenance(
            SMU_SOURCE, 'profile-sqlite', False, False, [], 0, reason=reason
        )
        return {'sessions': [], 'smu': [], 'sessions_available': False,
                'smu_available': False, 'sessions_provenance': sess_prov,
                'smu_provenance': smu_prov, 'session_models': {}}

    try:
        with b._read_sqlite(path, allow_closed_wal=True) as db:
            sess_cols = _table_columns(db, 'sessions')
            smu_cols = _table_columns(db, 'session_model_usage')
            if not sess_cols:
                sess_reason = 'sessions table is unavailable'
            elif 'started_at' not in sess_cols:
                sess_reason = 'sessions table has no started_at column; cannot establish window'
            else:
                selected = [col for col in SESSION_WANTED if col in sess_cols]
                sql = (
                    'SELECT ' + ', '.join(selected) + ' FROM sessions '
                    'WHERE started_at BETWEEN ? AND ? ORDER BY started_at LIMIT ?'
                )
                try:
                    raw_rows = db.execute(sql, (start, end, MAX_SESSION_ROWS + 1)).fetchall()
                except sqlite3.Error:
                    sess_reason = 'sessions table could not be read'
                    raw_rows = []
                if sess_reason is None:
                    if len(raw_rows) > MAX_SESSION_ROWS:
                        sess_truncated = True
                        raw_rows = raw_rows[:MAX_SESSION_ROWS]
                    sess_records = len(raw_rows)
                    seen = set()
                    seen_raw = set()
                    for index, row in enumerate(raw_rows):
                        data = dict(row)
                        raw_id = data.get('id') if 'id' in sess_cols else None
                        base_id = _safe_id(raw_id)
                        raw_key = _raw_key(raw_id)
                        base_or_synthetic = base_id or f'unknown-session-{index}'
                        session_id = base_or_synthetic
                        if session_id in seen:
                            suffix_index = index
                            while True:
                                suffix = f'#{suffix_index}'
                                candidate = (
                                    base_or_synthetic[:max(0, MAX_ID_CHARS - len(suffix))]
                                    + suffix
                                )
                                if candidate not in seen:
                                    session_id = candidate
                                    break
                                suffix_index += 1
                        seen.add(session_id)
                        if base_id and raw_key is not None and raw_key not in seen_raw:
                            seen_raw.add(raw_key)
                            join_bindings.append((raw_key, raw_id, session_id))
                        model = _bucket(data.get('model')) if 'model' in sess_cols else 'unknown'
                        usage = _session_usage_block(data, sess_cols, SESSION_SOURCE)
                        cache = _session_cache_block(data, sess_cols, SESSION_SOURCE)
                        input_l = _legacy_sql_int(data.get('input_tokens')) if 'input_tokens' in sess_cols else 0
                        output_l = _legacy_sql_int(data.get('output_tokens')) if 'output_tokens' in sess_cols else 0
                        total_l = (
                            _legacy_sql_int(data.get('total_tokens'))
                            if 'total_tokens' in sess_cols and data.get('total_tokens') is not None
                            else input_l + output_l
                        )
                        counts = {
                            'session_count': 1,
                            'session_input_tokens': input_l,
                            'session_output_tokens': output_l,
                            'session_total_tokens': total_l,
                        }
                        started_raw = data.get('started_at')
                        sessions.append({
                            'session_id': session_id,
                            '_session_key': raw_key if base_id else None,
                            'model': model,
                            'started_at': _ts_out(started_raw),
                            'ended_at': _ts_out(data.get('ended_at')) if 'ended_at' in sess_cols else None,
                            'ts': _ts_out(started_raw),
                            'usage': usage,
                            'cache': cache,
                            'counts': counts,
                            'started_epoch': _epoch(started_raw),
                        })

            if not smu_cols:
                smu_reason = 'session_model_usage table is unavailable'
            elif 'session_id' not in smu_cols:
                smu_reason = 'session_model_usage table lacks required session_id column'
            elif sess_reason is not None:
                smu_reason = 'session_model_usage cannot be joined without sessions window'
            else:
                selected_smu = [col for col in SMU_WANTED if col in smu_cols]
                ids = [raw_value for _, raw_value, _ in join_bindings]
                raw_lookup = {}
                safe_lookup = {}
                for raw_key, raw_value, safe_id in join_bindings:
                    raw_lookup.setdefault(raw_key, safe_id)
                    base_safe = _safe_id(raw_value)
                    if base_safe:
                        safe_lookup.setdefault(base_safe, safe_id)
                try:
                    fetched = []
                    # Keep SQLite parameter counts well below common limits.
                    for offset in range(0, len(ids), 400):
                        chunk = ids[offset:offset + 400]
                        if not chunk:
                            continue
                        remaining = MAX_SMU_ROWS + 1 - len(fetched)
                        if remaining <= 0:
                            break
                        placeholders = ','.join('?' for _ in chunk)
                        sql = (
                            'SELECT ' + ', '.join(selected_smu) + ' FROM session_model_usage '
                            'WHERE session_id IN (' + placeholders + ') LIMIT ?'
                        )
                        fetched.extend(db.execute(sql, (*chunk, remaining)).fetchall())
                except sqlite3.Error:
                    smu_reason = 'session_model_usage table could not be read'
                    fetched = []
                if smu_reason is None:
                    if len(fetched) > MAX_SMU_ROWS:
                        smu_truncated = True
                        fetched = fetched[:MAX_SMU_ROWS]
                    smu_records = len(fetched)
                    for row in fetched:
                        data = dict(row)
                        if 'task' not in smu_cols:
                            category = 'unknown'
                        else:
                            task = data.get('task')
                            if task is None or (isinstance(task, str) and not task.strip()):
                                category = 'main'
                            elif isinstance(task, str):
                                cleaned = _safe_task(task)
                                category = 'aux:' + cleaned if cleaned else 'unknown'
                            else:
                                category = 'unknown'
                        model = _bucket(data.get('model')) if 'model' in smu_cols else 'unknown'
                        input_m = _session_metric(data, smu_cols, 'input_tokens', SMU_SOURCE)
                        output_m = _session_metric(data, smu_cols, 'output_tokens', SMU_SOURCE)
                        if input_m['status'] == 'measured' and output_m['status'] == 'measured':
                            total_m = _measured(input_m['value'] + output_m['value'], SMU_SOURCE)
                        else:
                            missing = []
                            if input_m['status'] != 'measured':
                                missing.append('input_tokens')
                            if output_m['status'] != 'measured':
                                missing.append('output_tokens')
                            total_m = _unavailable(
                                SMU_SOURCE,
                                f'{SMU_SOURCE} lacks measured total_tokens and measured '
                                + ' and '.join(missing or ['input/output components']),
                            )
                        usage = {
                            'input_tokens': input_m,
                            'output_tokens': output_m,
                            'total_tokens': total_m,
                            'billed_cost_usd': _billed(),
                        }
                        cache = _session_cache_block(data, smu_cols, SMU_SOURCE)
                        api_calls = _session_metric(data, smu_cols, 'api_call_count', SMU_SOURCE)
                        raw_smu_id = data.get('session_id')
                        mapped_session_id = raw_lookup.get(_raw_key(raw_smu_id))
                        if mapped_session_id is None:
                            safe_smu_id = _safe_id(raw_smu_id)
                            mapped_session_id = safe_lookup.get(safe_smu_id)
                            if mapped_session_id is None:
                                mapped_session_id = safe_smu_id or 'unknown'
                        smu_rows.append({
                            'session_id': mapped_session_id,
                            'category': category,
                            'model': model,
                            'usage': usage,
                            'cache': cache,
                            'api_calls': api_calls,
                        })
    except (b.BridgeError, sqlite3.Error, OSError, ValueError, TypeError, OverflowError,
            RecursionError) as exc:
        reason = _redact(str(exc), 300) or 'state.db is unavailable or untrusted'
        sess_prov = _dedup_source_provenance(
            SESSION_SOURCE, 'profile-sqlite', True, False, [], 0, reason=reason
        )
        smu_prov = _dedup_source_provenance(
            SMU_SOURCE, 'profile-sqlite', bool(smu_cols), False, [], 0, reason=reason
        )
        return {'sessions': [], 'smu': [], 'sessions_available': False,
                'smu_available': False, 'sessions_provenance': sess_prov,
                'smu_provenance': smu_prov, 'session_models': {}}

    if sess_reason is not None:
        sess_prov = _dedup_source_provenance(
            SESSION_SOURCE, 'profile-sqlite', True, False, [], 0, reason=sess_reason
        )
    else:
        measurement, measure_reason = _provenance_measurement(
            True, sessions, None, SESSION_SOURCE
        )
        sess_prov = {
            'name': SESSION_SOURCE,
            'kind': 'profile-sqlite',
            'present': True,
            'available': True,
            'measurement': measurement,
            'records': sess_records,
            'matched': len(sessions),
        }
        if sess_truncated:
            sess_prov['truncated'] = True
        if measure_reason:
            sess_prov['reason'] = _redact(measure_reason, 300)

    if smu_reason is not None:
        smu_present = bool(smu_cols)
        smu_prov = _dedup_source_provenance(
            SMU_SOURCE, 'profile-sqlite', smu_present, False, [], 0, reason=smu_reason
        )
    else:
        measurement, measure_reason = _provenance_measurement(True, smu_rows, None, SMU_SOURCE)
        smu_prov = {
            'name': SMU_SOURCE,
            'kind': 'profile-sqlite',
            'present': bool(smu_cols),
            'available': True,
            'measurement': measurement,
            'records': smu_records,
            'matched': len(smu_rows),
        }
        if smu_truncated:
            smu_prov['truncated'] = True
        if measure_reason:
            smu_prov['reason'] = _redact(measure_reason, 300)

    session_models = {rec['session_id']: rec['model'] for rec in sessions}
    return {
        'sessions': sessions,
        'smu': smu_rows,
        'sessions_available': sess_reason is None,
        'smu_available': smu_reason is None,
        'sessions_provenance': sess_prov,
        'smu_provenance': smu_prov,
        'session_models': session_models,
    }


def _read_operations(bot_name, start, end):
    path = b.BASE / 'operations.db'
    present = _present(path)
    if not present:
        prov = _dedup_source_provenance(
            OPS_SOURCE, 'hub-sqlite', False, False, [], 0,
            reason='operations.db is not present',
        )
        prov['measurement'] = 'unavailable'
        return {'rows': [], 'available': False, 'provenance': prov}
    try:
        with b._read_sqlite(path, allow_closed_wal=True) as db:
            cols = _table_columns(db, 'operations')
            if not cols or 'bot' not in cols:
                prov = _dedup_source_provenance(
                    OPS_SOURCE, 'hub-sqlite', True, False, [], 0,
                    reason='operations table is unavailable or lacks bot column',
                )
                return {'rows': [], 'available': False, 'provenance': prov}
            selected = [col for col in OPS_COLUMNS if col in cols]
            order = [col for col in ('updated_at', 'created_at', 'request_id') if col in cols]
            sql = 'SELECT ' + ', '.join(selected) + ' FROM operations WHERE bot=?'
            if order:
                sql += ' ORDER BY ' + ', '.join(col + ' DESC' for col in order)
            sql += ' LIMIT ?'
            raw_rows = db.execute(sql, (bot_name, MAX_OPERATION_FETCH)).fetchall()
    except (b.BridgeError, sqlite3.Error, OSError, ValueError, TypeError) as exc:
        reason = _redact(str(exc), 300) or 'operations.db is unavailable or untrusted'
        prov = _dedup_source_provenance(
            OPS_SOURCE, 'hub-sqlite', True, False, [], 0, reason=reason
        )
        prov['measurement'] = 'unavailable'
        return {'rows': [], 'available': False, 'provenance': prov}

    rows = []
    for row in raw_rows:
        data = dict(row)
        created = data.get('created_at')
        updated = data.get('updated_at')
        ce = _epoch(created)
        ue = _epoch(updated)
        in_window = ((ce is not None and start <= ce <= end)
                     or (ue is not None and start <= ue <= end))
        if not in_window:
            continue
        models = []
        for key in ('actual_model', 'requested_model'):
            if key in cols:
                value = data.get(key)
                if isinstance(value, str) and value:
                    models.append(_bucket(value))
        models = sorted(set(models))
        request_id = _safe_id(data.get('request_id'))
        run_id = _safe_id(data.get('run_id'))
        session_id = _safe_id(data.get('session_id'))
        created_out = _ts_out(created) if ce is not None else None
        updated_out = _ts_out(updated) if ue is not None else None
        rows.append({
            'request_id': request_id or None,
            'run_id': run_id or None,
            'session_id': session_id or None,
            '_session_key': _raw_key(data.get('session_id')),
            'models': models,
            'created_at': created_out,
            'updated_at': updated_out,
            'ts': created_out or updated_out,
            'created_epoch': ce,
            'updated_epoch': ue,
        })
    truncated = len(rows) > MAX_OPERATION_ROWS
    if truncated:
        rows = rows[:MAX_OPERATION_ROWS]
    prov = {
        'name': OPS_SOURCE,
        'kind': 'hub-sqlite',
        'present': True,
        'available': True,
        'measurement': 'unavailable',
        'records': len(rows),
        'matched': len(rows),
        'reason': 'Dispatch metadata only; no token usage counters',
    }
    if truncated:
        prov['truncated'] = True
    return {'rows': rows, 'available': True, 'provenance': prov, 'truncated': truncated}


def _insert_run(runs, key, entry):
    candidate = key or 'unknown'
    if candidate not in runs:
        entry['run_id'] = candidate
        runs[candidate] = entry
        return candidate
    index = 1
    while f'{candidate}#{index}' in runs:
        index += 1
    unique = f'{candidate}#{index}'
    entry['run_id'] = unique
    if isinstance(entry.get('notes'), list):
        entry['notes'].append('Run key collided with another record; disambiguated deterministically')
    runs[unique] = entry
    return unique


def _build_by_run(cron_rows, sessions, smu_rows, operations):
    runs = {}
    session_by_key = {}
    for rec in sessions:
        key = rec.get('_session_key')
        if key is not None:
            session_by_key.setdefault(key, rec)
    smu_by_session = defaultdict(list)
    for row in smu_rows:
        smu_by_session[row['session_id']].append(row)
    ops_by_session = defaultdict(list)
    for op in operations:
        rec = session_by_key.get(op.get('_session_key'))
        if rec is not None:
            ops_by_session[rec['session_id']].append(op)

    for rec in sessions:
        sid = rec['session_id']
        ops = ops_by_session.get(sid, [])
        models = set()
        if rec['model'] and rec['model'] != 'unknown':
            models.add(rec['model'])
        for smu in smu_by_session.get(sid, []):
            if smu['model'] and smu['model'] != 'unknown':
                models.add(smu['model'])
        if len(ops) == 1:
            op = ops[0]
            models.update(op['models'])
            key = op['run_id'] or op['request_id'] or f'session:{sid}'
            entry_run_id = key
            notes = []
            if not op['run_id']:
                if op['request_id']:
                    notes.append('Run ID unavailable; keyed by dispatch request_id')
                else:
                    notes.append('Run ID and dispatch request_id unavailable; keyed by session')
            entry = {
                'run_id': entry_run_id,
                'source': 'session_store',
                'job_id': None,
                'session_id': sid,
                'models': sorted(models),
                'started_at': rec['started_at'],
                'ended_at': rec['ended_at'],
                'ts': rec['ts'] or op['ts'],
                'usage': rec['usage'],
                'cache': rec['cache'],
                'provenance': [SESSION_SOURCE, OPS_SOURCE],
                'notes': notes,
            }
            _insert_run(runs, key, entry)
        elif not ops:
            key = f'session:{sid}'
            entry = {
                'run_id': key,
                'source': 'session_store',
                'job_id': None,
                'session_id': sid,
                'models': sorted(models),
                'started_at': rec['started_at'],
                'ended_at': rec['ended_at'],
                'ts': rec['ts'],
                'usage': rec['usage'],
                'cache': rec['cache'],
                'provenance': [SESSION_SOURCE],
                'notes': [
                    'No dispatch operation mapped to this session; session-aggregate usage '
                    'recorded once under session-scoped run'
                ],
            }
            _insert_run(runs, key, entry)
        else:
            for op in ops:
                models.update(op['models'])
            key = f'session:{sid}'
            entry = {
                'run_id': key,
                'source': 'session_ambiguous',
                'job_id': None,
                'session_id': sid,
                'models': sorted(models),
                'started_at': rec['started_at'],
                'ended_at': rec['ended_at'],
                'ts': rec['ts'],
                'usage': rec['usage'],
                'cache': rec['cache'],
                'provenance': [SESSION_SOURCE, OPS_SOURCE],
                'notes': [
                    f'{len(ops)} dispatch operations map to this session; session-aggregate '
                    'usage recorded once under session-scoped run to avoid double counting'
                ],
            }
            _insert_run(runs, key, entry)

    for op in operations:
        if op.get('_session_key') in session_by_key:
            continue
        reason = 'No matching session usage row in state.db:sessions; token usage unavailable'
        key = op['run_id'] or op['request_id']
        if not key:
            seed = '|'.join(str(op.get(k) or '') for k in (
                'request_id', 'session_id', 'created_at', 'updated_at', 'models'))
            key = 'dispatch:' + hashlib.sha256(seed.encode()).hexdigest()[:16]
        usage = _unavailable_usage_block(OPS_SOURCE, reason)
        cache = _unavailable_cache_block(OPS_SOURCE, reason)
        entry = {
            'run_id': key,
            'source': 'dispatch_only',
            'job_id': None,
            'session_id': op['session_id'],
            'models': list(op['models']),
            'started_at': op['created_at'],
            'ended_at': op['updated_at'],
            'ts': op['ts'],
            'usage': usage,
            'cache': cache,
            'provenance': [OPS_SOURCE],
            'notes': [
                'Operations record has no matching session usage row; usage is unavailable'
            ],
        }
        _insert_run(runs, key, entry)

    for rec in cron_rows:
        key = rec['fire_id']
        if not key:
            seed = (
                f"{rec['job_id']}|{rec['model']}|{rec['stamp']:.6f}|{rec['index']}"
            )
            key = 'cron:' + hashlib.sha256(seed.encode()).hexdigest()[:16]
        notes = ['Audit row reported an error'] if rec['error'] else []
        entry = {
            'run_id': key,
            'source': 'cron_usage_audit',
            'job_id': rec['job_id'],
            'session_id': None,
            'models': [rec['model']],
            'started_at': rec['ts'],
            'ended_at': rec['ts'],
            'ts': rec['ts'],
            'usage': rec['usage'],
            'cache': rec['cache'],
            'provenance': [CRON_SOURCE],
            'notes': notes,
        }
        _insert_run(runs, key, entry)

    ordered = sorted(
        runs.values(),
        key=lambda entry: (entry.get('ts') or '', entry.get('run_id') or ''),
    )
    truncated = len(ordered) > MAX_RUNS
    bounded = ordered[:MAX_RUNS]
    return ({entry['run_id']: entry for entry in bounded}, truncated, len(ordered))


def _build_job_extra(cron_rows):
    grouped = defaultdict(list)
    for rec in cron_rows:
        grouped[rec['job_id']].append(rec)
    extra = {}
    for job_id in sorted(grouped):
        records = grouped[job_id]
        counts = defaultdict(int)
        for rec in records:
            for key, value in rec['counts'].items():
                counts[key] += value
        entry = _public_usage(counts)
        entry.update({
            'usage': _usage_block_from_rows(records, CRON_SOURCE),
            'cache': _cache_block_from_rows(records, CRON_SOURCE),
            'provenance': [CRON_SOURCE],
            'models': sorted({rec['model'] for rec in records}),
        })
        extra[job_id] = entry
    return extra


def _build_model_extra(cron_rows, sessions):
    cron_by_model = defaultdict(list)
    session_by_model = defaultdict(list)
    for rec in cron_rows:
        cron_by_model[rec['model']].append(rec)
    for rec in sessions:
        session_by_model[rec['model']].append(rec)
    extra = {}
    for model in sorted(set(cron_by_model) | set(session_by_model)):
        counts = defaultdict(int)
        blocks = []
        if model in cron_by_model:
            cron_records = cron_by_model[model]
            for rec in cron_records:
                for key, value in rec['counts'].items():
                    counts[key] += value
            blocks.append((
                CRON_SOURCE,
                _usage_block_from_rows(cron_records, CRON_SOURCE),
                _cache_block_from_rows(cron_records, CRON_SOURCE),
            ))
        if model in session_by_model:
            session_records = session_by_model[model]
            for rec in session_records:
                for key, value in rec['counts'].items():
                    counts[key] += value
            blocks.append((
                SESSION_SOURCE,
                _usage_block_from_rows(session_records, SESSION_SOURCE),
                _cache_block_from_rows(session_records, SESSION_SOURCE),
            ))
        entry = _public_usage(counts)
        entry.update({
            'usage': _combine_usage_blocks([(source, usage) for source, usage, _ in blocks]),
            'cache': _combine_cache_blocks([(source, cache) for source, _, cache in blocks]),
            'provenance': [source for source, _, _ in blocks],
        })
        extra[model] = entry
    return extra


def _build_context(smu_rows, smu_prov):
    if not smu_rows:
        reason = (
            smu_prov.get('reason')
            if not smu_prov.get('available')
            else 'No session_model_usage rows for sessions in the requested window'
        )
        reason = reason or 'session_model_usage usage is unavailable'
        return {
            'unknown': {
                'category': 'unknown',
                'usage': _unavailable_usage_block(SMU_SOURCE, reason),
                'cache': _unavailable_cache_block(SMU_SOURCE, reason),
                'api_calls': _unavailable(SMU_SOURCE, reason),
                'models': [],
                'provenance': [SMU_SOURCE],
                'reason': _redact(reason, 300),
            }
        }
    grouped = defaultdict(list)
    for row in smu_rows:
        grouped[row['category']].append(row)
    result = {}
    for category in sorted(grouped):
        records = grouped[category]
        input_m = _aggregate_metrics(
            [rec['usage']['input_tokens'] for rec in records], SMU_SOURCE, 'input_tokens'
        )
        output_m = _aggregate_metrics(
            [rec['usage']['output_tokens'] for rec in records], SMU_SOURCE, 'output_tokens'
        )
        if input_m['status'] == 'measured' and output_m['status'] == 'measured':
            total_m = _measured(input_m['value'] + output_m['value'], SMU_SOURCE)
        else:
            missing = []
            if input_m['status'] != 'measured':
                missing.append('input_tokens')
            if output_m['status'] != 'measured':
                missing.append('output_tokens')
            total_m = _unavailable(
                SMU_SOURCE,
                f'{SMU_SOURCE} lacks measured '
                + ' and '.join(missing or ['input/output components']) + ' for total_tokens',
            )
        usage = {
            'input_tokens': input_m,
            'output_tokens': output_m,
            'total_tokens': total_m,
            'billed_cost_usd': _billed(),
        }
        cache = _cache_block_from_metrics(
            {field: [rec['cache'][field] for rec in records] for field in CACHE_FIELDS},
            SMU_SOURCE,
        )
        api_calls = _aggregate_metrics(
            [rec['api_calls'] for rec in records], SMU_SOURCE, 'api_calls'
        )
        result[category] = {
            'category': category,
            'usage': usage,
            'cache': cache,
            'api_calls': api_calls,
            'models': sorted({rec['model'] for rec in records}),
            'provenance': [SMU_SOURCE],
        }
    return result


def _build_by_source(cron_res, state_res):
    cron_rows = cron_res['rows']
    cron_prov = cron_res['provenance']
    if cron_res['available']:
        cron_usage = _usage_block_from_rows(cron_rows, CRON_SOURCE)
        cron_cache = _cache_block_from_rows(cron_rows, CRON_SOURCE)
        cron_records = _measured(cron_res['provenance'].get('matched', len(cron_rows)), CRON_SOURCE)
    else:
        reason = cron_prov.get('reason') or f'{CRON_SOURCE} is unavailable'
        cron_usage = _unavailable_usage_block(CRON_SOURCE, reason)
        cron_cache = _unavailable_cache_block(CRON_SOURCE, reason)
        cron_records = _unavailable(CRON_SOURCE, reason)

    sessions = state_res['sessions']
    sess_prov = state_res['sessions_provenance']
    if state_res['sessions_available']:
        session_usage = _usage_block_from_rows(sessions, SESSION_SOURCE)
        session_cache = _cache_block_from_rows(sessions, SESSION_SOURCE)
        session_records = _measured(
            sess_prov.get('matched', len(sessions)), SESSION_SOURCE
        )
    else:
        reason = sess_prov.get('reason') or f'{SESSION_SOURCE} is unavailable'
        session_usage = _unavailable_usage_block(SESSION_SOURCE, reason)
        session_cache = _unavailable_cache_block(SESSION_SOURCE, reason)
        session_records = _unavailable(SESSION_SOURCE, reason)

    return {
        'cron_usage_audit': {
            'source': 'cron_usage_audit',
            'usage': cron_usage,
            'cache': cron_cache,
            'records': cron_records,
            'provenance': [CRON_SOURCE],
            'note': SEPARATE_SOURCE_NOTE,
        },
        'session_store': {
            'source': 'session_store',
            'usage': session_usage,
            'cache': session_cache,
            'records': session_records,
            'provenance': [SESSION_SOURCE],
            'note': SEPARATE_SOURCE_NOTE,
        },
    }


def _build_bot_cache(cron_res, state_res):
    contributing = []
    if cron_res['available'] and cron_res['rows']:
        contributing.append((
            CRON_SOURCE,
            _cache_block_from_rows(cron_res['rows'], CRON_SOURCE),
        ))
    if state_res['sessions_available'] and state_res['sessions']:
        contributing.append((
            SESSION_SOURCE,
            _cache_block_from_rows(state_res['sessions'], SESSION_SOURCE),
        ))
    if contributing:
        cache = _combine_cache_blocks(contributing)
        provenance = [source for source, _ in contributing]
    else:
        reason = 'No measured cache counters available from cron or session sources'
        cache = _unavailable_cache_block('usage_attribution', reason)
        provenance = []
    cache['provenance'] = provenance
    return cache


def _existing_total(existing_totals, key):
    if not isinstance(existing_totals, dict):
        return None
    value = existing_totals.get(key)
    if type(value) is int:
        return value
    totals = existing_totals.get('totals')
    if isinstance(totals, dict) and type(totals.get(key)) is int:
        return totals.get(key)
    return None


def _reconcile_side(label, total_key, metric, existing_totals, records_count):
    existing = _existing_total(existing_totals, total_key)
    if metric.get('status') == 'measured' and type(metric.get('value')) is int:
        attributed = metric['value']
    else:
        attributed = None
    note = ''
    if existing is None:
        reconciled = None
        note = f'Existing wave5 {total_key} was not provided for reconciliation.'
    elif attributed is None:
        reconciled = None
        note = (
            f'Attributed {label} total is unavailable: '
            f"{metric.get('reason') or 'no measured token evidence'}"
        )
    else:
        reconciled = existing == attributed
        if reconciled:
            note = (
                f'Attributed {label} total matches existing wave5 {total_key} '
                f'({records_count} record(s)).'
            )
        else:
            note = (
                f'Attributed {label} total ({attributed}) differs from existing wave5 '
                f'{total_key} ({existing}); evidence is incomplete or uses different counters.'
            )
    return {
        'totals_tokens': existing,
        'attributed_tokens': attributed,
        'reconciled': reconciled,
        'note': note,
    }


def _reconciliation(by_source, existing_totals, cron_count, session_count):
    cron_total_metric = by_source['cron_usage_audit']['usage']['total_tokens']
    session_total_metric = by_source['session_store']['usage']['total_tokens']
    return {
        'cron': _reconcile_side(
            'cron', 'cron_total_tokens', cron_total_metric, existing_totals, cron_count
        ),
        'session': _reconcile_side(
            'session', 'session_total_tokens', session_total_metric, existing_totals,
            session_count
        ),
        'cache': {
            'included_in_total_tokens': False,
            'reconciled': None,
            'note': CACHE_NOTE,
        },
        'sources_separate': True,
        'note': SEPARATE_NOTE,
    }


def _measurement_policy():
    return {
        'statuses': ['measured', 'estimated', 'unavailable'],
        'measured': 'Observed local token counter; summed only from measured values.',
        'estimated': 'Not used for provider charges; missing counters are not estimated.',
        'unavailable': 'Reported as value None with reason; unknown counters are never replaced with 0.',
        'billed_cost_usd': BILLED_REASON,
        'cache_policy': CACHE_NOTE,
    }


def _attribution_notes():
    return [
        'Every attribution count is labeled measured, estimated, or unavailable; missing counters are never reported as zero.',
        'Cron usage_audit.jsonl and session state.db totals are separate sources and are not interchangeable.',
        'Duplicate cron fire_id rows are deduplicated by keeping the latest row by timestamp/index; rows without fire_id remain distinct.',
        'Session-aggregate usage is counted once per session run entry; ambiguous dispatch mappings stay session-scoped.',
        'Cache counters are reported separately and are never added into total_tokens.',
        'Provider charges are out of scope; billed_cost_usd is unavailable and no charges are estimated.',
    ]


def unavailable_attribution(name, existing_totals=None, reason='Usage attribution is unavailable'):
    reason = _redact(reason, 300) or 'Usage attribution is unavailable'
    provenance = []
    for source, kind in (
        (CRON_SOURCE, 'profile-jsonl'),
        (SESSION_SOURCE, 'profile-sqlite'),
        (SMU_SOURCE, 'profile-sqlite'),
        (OPS_SOURCE, 'hub-sqlite'),
    ):
        provenance.append({
            'name': source,
            'kind': kind,
            'present': False,
            'available': False,
            'measurement': 'unavailable',
            'records': 0,
            'matched': 0,
            'reason': reason,
        })
    by_source = {
        'cron_usage_audit': {
            'source': 'cron_usage_audit',
            'usage': _unavailable_usage_block(CRON_SOURCE, reason),
            'cache': _unavailable_cache_block(CRON_SOURCE, reason),
            'records': _unavailable(CRON_SOURCE, reason),
            'provenance': [CRON_SOURCE],
            'note': SEPARATE_SOURCE_NOTE,
        },
        'session_store': {
            'source': 'session_store',
            'usage': _unavailable_usage_block(SESSION_SOURCE, reason),
            'cache': _unavailable_cache_block(SESSION_SOURCE, reason),
            'records': _unavailable(SESSION_SOURCE, reason),
            'provenance': [SESSION_SOURCE],
            'note': SEPARATE_SOURCE_NOTE,
        },
    }
    by_context = {
        'unknown': {
            'category': 'unknown',
            'usage': _unavailable_usage_block(SMU_SOURCE, reason),
            'cache': _unavailable_cache_block(SMU_SOURCE, reason),
            'api_calls': _unavailable(SMU_SOURCE, reason),
            'models': [],
            'provenance': [SMU_SOURCE],
            'reason': reason,
        }
    }
    cache = _unavailable_cache_block('usage_attribution', reason)
    cache['provenance'] = []
    return {
        'bot': name,
        'by_run': {},
        'by_run_truncated': False,
        'by_run_total': 0,
        'by_context': by_context,
        'by_source': by_source,
        'model_extra': {},
        'job_extra': {},
        'by_model': {},
        'by_job': {},
        'cache': cache,
        'provenance': provenance,
        'reconciliation': _reconciliation(by_source, existing_totals, 0, 0),
        'measurement_policy': _measurement_policy(),
        'notes': _attribution_notes(),
    }


def attribute_bot(name, home, start, end, existing_totals=None):
    """Attribute a bot's usage by run, job, model, context and source."""
    if b is None:
        raise RuntimeError('bridge module is not configured for usage attribution')
    try:
        cron_res = _parse_cron_audit(home, start, end)
    except (b.BridgeError, OSError, ValueError, TypeError, RecursionError) as exc:
        reason = _redact(str(exc), 300) or 'cron/usage_audit.jsonl is unavailable'
        cron_res = {
            'rows': [],
            'available': False,
            'provenance': _dedup_source_provenance(
                CRON_SOURCE, 'profile-jsonl', _present(w.cron_home(home) / 'usage_audit.jsonl'),
                False, [], 0, reason=reason
            ),
        }
    try:
        state_res = _read_state(home, start, end)
    except (b.BridgeError, sqlite3.Error, OSError, ValueError, TypeError, RecursionError) as exc:
        reason = _redact(str(exc), 300) or 'state.db is unavailable or untrusted'
        state_res = {
            'sessions': [],
            'smu': [],
            'sessions_available': False,
            'smu_available': False,
            'sessions_provenance': _dedup_source_provenance(
                SESSION_SOURCE, 'profile-sqlite', _present(home / 'state.db'), False,
                [], 0, reason=reason
            ),
            'smu_provenance': _dedup_source_provenance(
                SMU_SOURCE, 'profile-sqlite', False, False, [], 0, reason=reason
            ),
            'session_models': {},
        }
    try:
        ops_res = _read_operations(name, start, end)
    except (b.BridgeError, sqlite3.Error, OSError, ValueError, TypeError, RecursionError) as exc:
        reason = _redact(str(exc), 300) or 'operations.db is unavailable or untrusted'
        ops_res = {
            'rows': [],
            'available': False,
            'provenance': _dedup_source_provenance(
                OPS_SOURCE, 'hub-sqlite', _present(b.BASE / 'operations.db'), False,
                [], 0, reason=reason
            ),
        }

    cron_rows = cron_res['rows']
    sessions = state_res['sessions']
    smu_rows = state_res['smu']
    operations = ops_res['rows']

    by_run, by_run_truncated, by_run_total = _build_by_run(
        cron_rows, sessions, smu_rows, operations
    )
    job_extra = _build_job_extra(cron_rows)
    model_extra = _build_model_extra(cron_rows, sessions)
    by_context = _build_context(smu_rows, state_res['smu_provenance'])
    by_source = _build_by_source(cron_res, state_res)
    cache = _build_bot_cache(cron_res, state_res)
    provenance = [
        cron_res['provenance'],
        state_res['sessions_provenance'],
        state_res['smu_provenance'],
        ops_res['provenance'],
    ]
    reconciliation = _reconciliation(
        by_source, existing_totals, len(cron_rows), len(sessions)
    )
    notes = _attribution_notes()
    if by_run_truncated:
        notes.append(f'by_run was truncated to the first {MAX_RUNS} runs deterministically.')
    return {
        'bot': name,
        'by_run': by_run,
        'by_run_truncated': by_run_truncated,
        'by_run_total': by_run_total,
        'by_context': by_context,
        'by_source': by_source,
        'model_extra': model_extra,
        'job_extra': job_extra,
        'by_model': model_extra,
        'by_job': job_extra,
        'cache': cache,
        'provenance': provenance,
        'reconciliation': reconciliation,
        'measurement_policy': _measurement_policy(),
        'notes': notes,
    }


def _aggregate_category_entries(category, entries):
    blocks = []
    cache_blocks = []
    for bot_name, entry in entries:
        blocks.append((SMU_SOURCE, entry.get('usage', _unavailable_usage_block(
            SMU_SOURCE, f'{SMU_SOURCE} unavailable for {bot_name}'))))
        cache_blocks.append((SMU_SOURCE, entry.get('cache', _unavailable_cache_block(
            SMU_SOURCE, f'{SMU_SOURCE} unavailable for {bot_name}'))))
    api_pairs = []
    for bot_name, entry in entries:
        api = entry.get('api_calls')
        if not isinstance(api, dict):
            api = _unavailable(SMU_SOURCE, f'{SMU_SOURCE} lacks api_calls for {bot_name}')
        api_pairs.append((SMU_SOURCE, api))
    models = sorted({model for _, entry in entries for model in entry.get('models', [])})
    provenance = []
    for _, entry in entries:
        for item in entry.get('provenance', []):
            if item not in provenance:
                provenance.append(item)
    result = {
        'category': category,
        'usage': _combine_usage_blocks(blocks),
        'cache': _combine_cache_blocks(cache_blocks),
        'api_calls': _combine_metrics(api_pairs, 'api_calls'),
        'models': models,
        'provenance': provenance,
        'bots': sorted({bot_name for bot_name, _ in entries}),
    }
    reasons = [entry.get('reason') for _, entry in entries if entry.get('reason')]
    if reasons and len(reasons) == len(entries):
        result['reason'] = _redact(reasons[0], 300)
    return result


def _aggregate_source_entries(key, entries, canonical_source):
    blocks = []
    cache_blocks = []
    record_pairs = []
    provenance = []
    for bot_name, entry in entries:
        if not isinstance(entry, dict):
            entry = {}
        blocks.append((
            canonical_source,
            entry.get('usage', _unavailable_usage_block(
                canonical_source, f'{canonical_source} unavailable for {bot_name}')),
        ))
        cache_blocks.append((
            canonical_source,
            entry.get('cache', _unavailable_cache_block(
                canonical_source, f'{canonical_source} unavailable for {bot_name}')),
        ))
        record = entry.get('records')
        if not isinstance(record, dict):
            record = _unavailable(canonical_source, f'{canonical_source} records unavailable')
        record_pairs.append((canonical_source, record))
        for item in entry.get('provenance', []):
            if item not in provenance:
                provenance.append(item)
    return {
        'source': key,
        'usage': _combine_usage_blocks(blocks),
        'cache': _combine_cache_blocks(cache_blocks),
        'records': _combine_metrics(record_pairs, 'records'),
        'provenance': provenance or [canonical_source],
        'note': SEPARATE_SOURCE_NOTE,
    }


def _aggregate_model_extra(entries):
    models = {}
    for entry in entries:
        bot_name = entry.get('bot') or 'unknown'
        model_extra = entry.get('model_extra')
        if not isinstance(model_extra, dict):
            continue
        for model, extra in model_extra.items():
            if isinstance(extra, dict):
                models.setdefault(model, []).append((bot_name, extra))
    result = {}
    for model in sorted(models):
        group = models[model]
        counts = defaultdict(int)
        for _, extra in group:
            for key in COUNTERS + DURATION:
                value = extra.get(key)
                if type(value) is int:
                    counts[key] += value
        usage_blocks = []
        cache_blocks = []
        provenance = []
        for bot_name, extra in group:
            extra_provenance = extra.get('provenance')
            if not isinstance(extra_provenance, list):
                extra_provenance = []
            source_label = '+'.join(extra_provenance) or 'usage_attribution'
            usage_blocks.append((
                source_label,
                extra.get('usage', _unavailable_usage_block(
                    'usage_attribution', f'Usage unavailable for {bot_name}')),
            ))
            cache_blocks.append((
                source_label,
                extra.get('cache', _unavailable_cache_block(
                    'usage_attribution', f'Cache unavailable for {bot_name}')),
            ))
            for item in extra_provenance:
                if item not in provenance:
                    provenance.append(item)
        entry = _public_usage(counts)
        entry.update({
            'usage': _combine_usage_blocks(usage_blocks),
            'cache': _combine_cache_blocks(cache_blocks),
            'provenance': provenance,
        })
        result[model] = entry
    return result


def aggregate_fleet(entries, existing_totals=None):
    """Aggregate per-bot attribution blocks into root-level fields."""
    entries = [entry for entry in entries if isinstance(entry, dict) and entry.get('bot')]
    by_run_items = []
    by_run_total = 0
    any_truncated = False
    for entry in entries:
        bot_name = entry['bot']
        if entry.get('by_run_truncated'):
            any_truncated = True
        bot_runs = entry.get('by_run')
        count = len(bot_runs) if isinstance(bot_runs, dict) else 0
        declared_total = entry.get('by_run_total')
        if type(declared_total) is int and declared_total >= count:
            by_run_total += declared_total
        else:
            by_run_total += count
        if isinstance(bot_runs, dict):
            for run in bot_runs.values():
                if isinstance(run, dict):
                    item = dict(run)
                    item['bot'] = bot_name
                    by_run_items.append(item)
    by_run_items.sort(
        key=lambda item: (item.get('ts') or '', item.get('bot') or '', item.get('run_id') or '')
    )
    by_run = by_run_items[:MAX_RUNS]
    if len(by_run_items) > MAX_RUNS or by_run_total > len(by_run_items):
        any_truncated = True

    categories = defaultdict(list)
    for entry in entries:
        bot_context = entry.get('by_context')
        if isinstance(bot_context, dict):
            for category, cat_entry in bot_context.items():
                if isinstance(cat_entry, dict):
                    categories[category].append((entry['bot'], cat_entry))
    by_context = {
        category: _aggregate_category_entries(category, group)
        for category, group in sorted(categories.items())
    }

    source_entries = []
    for entry in entries:
        bot_sources = entry.get('by_source')
        if not isinstance(bot_sources, dict):
            bot_sources = {}
        source_entries.append((entry['bot'], bot_sources))
    by_source = {
        'cron_usage_audit': _aggregate_source_entries(
            'cron_usage_audit',
            [(bot_name, sources.get('cron_usage_audit', {}))
             for bot_name, sources in source_entries],
            CRON_SOURCE,
        ),
        'session_store': _aggregate_source_entries(
            'session_store',
            [(bot_name, sources.get('session_store', {}))
             for bot_name, sources in source_entries],
            SESSION_SOURCE,
        ),
    }

    cache_pairs = {field: [] for field in CACHE_FIELDS}
    cache_provenance = []
    for entry in entries:
        bot_cache = entry.get('cache')
        if not isinstance(bot_cache, dict):
            bot_cache = _unavailable_cache_block(
                'usage_attribution', f"Cache unavailable for {entry['bot']}"
            )
        for field in CACHE_FIELDS:
            metric = bot_cache.get(field)
            if not isinstance(metric, dict):
                metric = _unavailable(
                    'usage_attribution', f"Cache {field} unavailable for {entry['bot']}"
                )
            source = metric.get('source') or 'usage_attribution'
            cache_pairs[field].append((source, metric))
        for item in bot_cache.get('provenance', []):
            if item not in cache_provenance:
                cache_provenance.append(item)
    cache = {field: _combine_metrics(cache_pairs[field], field) for field in CACHE_FIELDS}
    cache['provenance'] = cache_provenance

    provenance = []
    for entry in entries:
        bot_name = entry['bot']
        for item in entry.get('provenance', []):
            if isinstance(item, dict):
                descriptor = dict(item)
                descriptor['bot'] = bot_name
                provenance.append(descriptor)
    provenance.sort(key=lambda item: (item.get('bot') or '', item.get('name') or ''))

    reconciliation = _reconciliation(
        by_source,
        existing_totals,
        int(by_source['cron_usage_audit']['records'].get('value') or 0)
        if by_source['cron_usage_audit']['records'].get('status') == 'measured' else 0,
        int(by_source['session_store']['records'].get('value') or 0)
        if by_source['session_store']['records'].get('status') == 'measured' else 0,
    )
    notes = _attribution_notes()
    notes.append('Fleet totals aggregate per-bot attribution blocks while preserving source separation.')
    if any_truncated:
        notes.append(f'Root by_run was bounded to {MAX_RUNS} runs deterministically.')
    return {
        'by_run': by_run,
        'by_run_truncated': any_truncated,
        'by_run_total': by_run_total,
        'by_context': by_context,
        'by_source': by_source,
        'model_extra': _aggregate_model_extra(entries),
        'cache': cache,
        'provenance': provenance,
        'reconciliation': reconciliation,
        'measurement_policy': _measurement_policy(),
        'notes': notes,
    }
