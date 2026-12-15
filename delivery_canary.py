"""One-shot delivery canary: a separate execution and verified delivery receipt.

The canary stores its private content and destination in a local 0600 SQLite store
and reuses the saved-output delivery queue. It never invokes the gateway API or a
job run endpoint, and delivery-only retries never rerun an agent task.
"""
import hashlib
import json
import os
import re
import sqlite3
import stat
import uuid
from contextlib import contextmanager

import wave1 as w
import wave2 as v
import wave3

b = None

STORE_NAME = 'delivery_canaries.db'
DEFAULT_MESSAGE = 'Hermes Bot Hub delivery canary'
MAX_MESSAGE_CHARS = 1000
MAX_DESTINATION_CHARS = 512
MAX_DESTINATION_DISPLAY = 200
MAX_REQUEST_ID = 255
MAX_CANARY_ID = 255
MAX_LIST = 50
MAX_EVENTS = 200
MAX_ERROR_STORE_CHARS = 4096
CANARY_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,254}\Z')

SCHEMA = '''
CREATE TABLE IF NOT EXISTS canary_executions (
    canary_id TEXT PRIMARY KEY,
    bot TEXT NOT NULL,
    request_id TEXT NOT NULL DEFAULT '',
    destination TEXT NOT NULL,
    content TEXT NOT NULL,
    execution_status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    payload_digest TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS canary_delivery_attempts (
    attempt_id TEXT PRIMARY KEY,
    canary_id TEXT NOT NULL,
    bot TEXT NOT NULL,
    kind TEXT NOT NULL,
    status TEXT NOT NULL,
    error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    finished_at TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS canary_delivery_receipts (
    receipt_id TEXT PRIMARY KEY,
    canary_id TEXT NOT NULL,
    attempt_id TEXT NOT NULL UNIQUE,
    bot TEXT NOT NULL,
    destination TEXT NOT NULL,
    status TEXT NOT NULL,
    error TEXT NOT NULL DEFAULT '',
    reconciled INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    finished_at TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS canary_executions_request_unique
    ON canary_executions(bot, request_id) WHERE request_id <> '';
CREATE UNIQUE INDEX IF NOT EXISTS canary_receipts_one_reconciled_delivered
    ON canary_delivery_receipts(canary_id)
    WHERE reconciled = 1 AND status = 'delivered';
CREATE INDEX IF NOT EXISTS canary_executions_bot_created
    ON canary_executions(bot, created_at);
CREATE INDEX IF NOT EXISTS canary_attempts_canary
    ON canary_delivery_attempts(canary_id);
CREATE INDEX IF NOT EXISTS canary_receipts_canary
    ON canary_delivery_receipts(canary_id);
'''


def _bounded_text(value, cap):
    if value is None:
        return ''
    try:
        if isinstance(value, str):
            return value[:cap]
        if isinstance(value, (bytes, bytearray, memoryview)):
            raw = value[:cap]
            if not isinstance(raw, bytes):
                raw = bytes(raw)
            return raw.decode('utf-8', 'replace')
        if isinstance(value, bool):
            return 'true' if value else 'false'
        if isinstance(value, (int, float)):
            return str(value)[:cap]
    except Exception:
        return ''
    return ''


def _safe_text(value, limit):
    try:
        cap = max(limit * 4, 1024)
        text = _bounded_text(value, cap)
        return w.redact(text).strip()[:limit]
    except Exception:
        return ''


def _redact_url_text(text):
    text = re.sub(r'(?i)([a-z][a-z0-9+.-]*://)[^/\s]*@', r'\1[REDACTED]@', text)
    text = re.sub(
        r'(?i)([?&#][^=&#\s]*(?:key|token|secret|password|passwd|sig|signature|auth)[^=&#\s]*=)[^&#\s]+',
        r'\1[REDACTED]', text)
    text = re.sub(
        r'(?i)(https?://[^/\s]*hooks\.slack\.com/services/)[^\s]+', r'\1[REDACTED]', text)
    text = re.sub(
        r'(?i)(https?://(?:[a-z0-9-]+\.)?discord(?:app)?\.com/api/webhooks/\d+/)[^\s]+',
        r'\1[REDACTED]', text)
    return text


def _safe_url(value):
    if not isinstance(value, str):
        return ''
    cap = max(MAX_DESTINATION_DISPLAY * 4, 1024)
    text = value[:cap].strip()
    return _redact_url_text(text)


def _display_destination(value):
    if not isinstance(value, str):
        return ''
    cap = max(MAX_DESTINATION_DISPLAY * 4, 1024)
    text = value[:cap].strip()
    if not text:
        return ''
    safe = _safe_text(_safe_url(text), MAX_DESTINATION_DISPLAY)
    if not safe:
        return ''
    if '://' in safe:
        scheme, rest = safe.split('://', 1)
        host = rest.split('/', 1)[0].split('?', 1)[0]
        if scheme and host:
            return _safe_text(scheme + '://' + host + '/[REDACTED]', MAX_DESTINATION_DISPLAY)
        return '[REDACTED]'
    if ':' in safe:
        prefix, rest = safe.split(':', 1)
        if prefix and re.fullmatch(r'[A-Za-z][A-Za-z0-9+._-]*', prefix):
            return (prefix + ':[REDACTED]')[:MAX_DESTINATION_DISPLAY]
    return '[REDACTED]'


def _redact_error(error, destination=''):
    cap = MAX_ERROR_STORE_CHARS
    try:
        text = _bounded_text(error, cap)
    except Exception:
        text = ''
    if destination and isinstance(destination, str):
        try:
            dest = destination[:cap]
            if dest and dest in text:
                text = text.replace(dest, _display_destination(dest))
        except Exception:
            pass
    try:
        text = _redact_url_text(text)
        text = w.redact(text)
    except Exception:
        text = _redact_url_text(text)
    return text.strip()[:300]


def _status(value):
    text = _safe_text(value, 64).lower()
    return text or 'unknown'


def _reconciled(value):
    if value in (1, True, '1'):
        return True
    return False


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
            raise b.BridgeError('Cannot create private delivery canary directory') from None
    except OSError:
        raise b.BridgeError('Cannot inspect private delivery canary directory') from None
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid()):
        raise b.BridgeError('Refusing private delivery canary directory: untrusted directory')
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise b.BridgeError('Refusing private delivery canary directory: untrusted directory')
    return base


def _check_sidecars(path):
    for suffix in ('-wal', '-shm', '-journal'):
        sidecar = str(path) + suffix
        try:
            side_info = os.lstat(sidecar)
        except FileNotFoundError:
            continue
        except OSError:
            raise b.BridgeError('Refusing delivery canary store: untrusted file') from None
        if (stat.S_ISLNK(side_info.st_mode) or not stat.S_ISREG(side_info.st_mode)
                or side_info.st_uid != os.getuid() or side_info.st_nlink != 1
                or stat.S_IMODE(side_info.st_mode) & 0o077):
            raise b.BridgeError('Refusing delivery canary store: untrusted file')


def _trusted_store_path(base, create=False):
    path = base / STORE_NAME
    try:
        info = path.lstat()
    except FileNotFoundError:
        for suffix in ('-wal', '-shm', '-journal'):
            try:
                os.lstat(str(path) + suffix)
            except FileNotFoundError:
                continue
            except OSError:
                raise b.BridgeError(
                    'Refusing delivery canary store: untrusted file') from None
            raise b.BridgeError('Refusing delivery canary store: untrusted file')
        return path, None
    except OSError:
        raise b.BridgeError('Cannot inspect delivery canary store') from None
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid() or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) & 0o077):
        raise b.BridgeError('Refusing delivery canary store: untrusted file')
    _check_sidecars(path)
    return path, info


@contextmanager
def _write_db():
    base = _trusted_base(True)
    path, existing = _trusted_store_path(base, create=True)
    try:
        fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    except OSError:
        raise b.BridgeError('Cannot open delivery canary store') from None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1):
            raise b.BridgeError('Refusing delivery canary store: untrusted file')
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            raise b.BridgeError('Refusing delivery canary store: untrusted file') from None
        info = os.fstat(fd)
        if stat.S_IMODE(info.st_mode) & 0o077:
            raise b.BridgeError('Refusing delivery canary store: untrusted file')
    finally:
        os.close(fd)
    try:
        db = sqlite3.connect(str(path), timeout=10)
    except sqlite3.Error:
        raise b.BridgeError('Delivery canary store is unavailable') from None
    try:
        after = path.lstat()
        if ((after.st_dev, after.st_ino) != (info.st_dev, info.st_ino)
                or not stat.S_ISREG(after.st_mode)
                or after.st_uid != os.getuid() or after.st_nlink != 1):
            raise b.BridgeError('Refusing delivery canary store: untrusted file')
    except OSError:
        db.close()
        raise b.BridgeError('Refusing delivery canary store: untrusted file') from None
    except BaseException:
        db.close()
        raise
    db.row_factory = sqlite3.Row
    try:
        try:
            db.executescript(SCHEMA)
        except sqlite3.Error:
            raise b.BridgeError('Delivery canary store schema is unavailable') from None
        try:
            with db:
                yield db
        except sqlite3.Error:
            raise b.BridgeError('Delivery canary store is unavailable') from None
    finally:
        db.close()


def _col(name, cap, alias=None):
    alias = alias or name
    return f'substr({name},1,{cap}) AS {alias}'


def _read_canaries_raw(bot, canary_id='', request_id='', limit=MAX_LIST):
    base = _trusted_base(False)
    if base is None:
        return []
    path, info = _trusted_store_path(base, create=False)
    if info is None:
        return []
    try:
        with b._read_sqlite(path, allow_closed_wal=True) as db:
            required_schema = {
                'canary_executions': {
                    'canary_id', 'bot', 'request_id', 'destination', 'content',
                    'execution_status', 'created_at', 'updated_at', 'payload_digest',
                },
                'canary_delivery_attempts': {
                    'attempt_id', 'canary_id', 'bot', 'kind', 'status', 'error',
                    'created_at', 'finished_at',
                },
                'canary_delivery_receipts': {
                    'receipt_id', 'canary_id', 'attempt_id', 'bot', 'destination',
                    'status', 'error', 'reconciled', 'created_at', 'finished_at',
                },
            }
            for table, required in required_schema.items():
                cols = {
                    str(row[1]) for row in
                    db.execute(f'PRAGMA table_info({table})').fetchall()
                }
                if not required <= cols:
                    raise b.BridgeError('Delivery canary store schema is unavailable')
            exec_fields = ', '.join((
                _col('canary_id', 256), _col('bot', 65), _col('request_id', 256),
                _col('destination', MAX_DESTINATION_CHARS + 1),
                _col('content', MAX_MESSAGE_CHARS + 1),
                _col('execution_status', 65), _col('created_at', 65),
                _col('updated_at', 65), _col('payload_digest', 129),
            ))
            sql = f'SELECT {exec_fields} FROM canary_executions WHERE bot=?'
            params = [bot]
            if canary_id:
                sql += ' AND canary_id=?'
                params.append(canary_id)
            if request_id:
                sql += ' AND request_id=?'
                params.append(request_id)
            sql += ' ORDER BY created_at DESC, rowid DESC LIMIT ?'
            params.append(
                1 if (canary_id or request_id) else max(1, min(int(limit), MAX_LIST)))
            executions = [dict(r) for r in db.execute(sql, params).fetchall()]
            attempt_fields = ', '.join((
                _col('attempt_id', 256), _col('canary_id', 256), _col('bot', 65),
                _col('kind', 33), _col('status', 65),
                _col('error', MAX_ERROR_STORE_CHARS), _col('created_at', 65),
                _col('finished_at', 65),
            ))
            receipt_fields = ', '.join((
                _col('receipt_id', 256), _col('canary_id', 256),
                _col('attempt_id', 256), _col('bot', 65),
                _col('destination', MAX_DESTINATION_CHARS + 1),
                _col('status', 65), _col('error', MAX_ERROR_STORE_CHARS),
                'substr(CAST(reconciled AS TEXT),1,16) AS reconciled',
                _col('created_at', 65), _col('finished_at', 65),
            ))
            rows = []
            for execution in executions:
                attempt_rows = db.execute(
                    f'SELECT rowid AS _rowid, {attempt_fields} '
                    'FROM canary_delivery_attempts WHERE canary_id=? AND bot=? '
                    'ORDER BY rowid DESC LIMIT ?',
                    (execution['canary_id'], bot, MAX_EVENTS),
                ).fetchall()
                attempts = []
                for row in reversed(attempt_rows):
                    item = dict(row)
                    item.pop('_rowid', None)
                    attempts.append(item)
                receipt_rows = db.execute(
                    f'SELECT rowid AS _rowid, {receipt_fields} '
                    'FROM canary_delivery_receipts WHERE canary_id=? AND bot=? '
                    'ORDER BY rowid DESC LIMIT ?',
                    (execution['canary_id'], bot, max(1, MAX_EVENTS - 2)),
                ).fetchall()
                by_rowid = {row['_rowid']: dict(row) for row in receipt_rows}
                has_delivered = any(
                    item.get('status') == 'delivered' for item in by_rowid.values())
                has_reconciled = any(
                    item.get('status') == 'delivered'
                    and _reconciled(item.get('reconciled'))
                    for item in by_rowid.values())
                extra_queries = []
                if not has_reconciled:
                    extra_queries.append(
                        f'SELECT rowid AS _rowid, {receipt_fields} '
                        'FROM canary_delivery_receipts WHERE canary_id=? AND bot=? '
                        'AND status=? AND reconciled=1 ORDER BY rowid DESC LIMIT 1')
                if not has_delivered:
                    extra_queries.append(
                        f'SELECT rowid AS _rowid, {receipt_fields} '
                        'FROM canary_delivery_receipts WHERE canary_id=? AND bot=? '
                        'AND status=? ORDER BY rowid DESC LIMIT 1')
                for query in extra_queries:
                    status = 'delivered'
                    extra = db.execute(
                        query, (execution['canary_id'], bot, status)).fetchone()
                    if extra is not None:
                        by_rowid[extra['_rowid']] = dict(extra)
                receipts = []
                for key in sorted(by_rowid):
                    item = by_rowid[key]
                    item.pop('_rowid', None)
                    receipts.append(item)
                rows.append((execution, attempts, receipts))
            return rows
    except b.BridgeError:
        raise
    except (sqlite3.Error, OSError, ValueError, TypeError, OverflowError):
        raise b.BridgeError('Delivery canary store is unavailable or has an unsupported schema') from None


def _attempt_view(attempt, destination=''):
    return dict(
        attempt_id=_safe_text(attempt.get('attempt_id'), 255),
        canary_id=_safe_text(attempt.get('canary_id'), 255),
        bot=_safe_text(attempt.get('bot'), 64),
        kind=_safe_text(attempt.get('kind'), 32),
        status=_status(attempt.get('status')),
        error=_redact_error(attempt.get('error'), destination),
        created_at=_safe_text(attempt.get('created_at'), 64),
        finished_at=_safe_text(attempt.get('finished_at'), 64),
    )


def _receipt_view(receipt, destination=''):
    return dict(
        receipt_id=_safe_text(receipt.get('receipt_id'), 255),
        canary_id=_safe_text(receipt.get('canary_id'), 255),
        attempt_id=_safe_text(receipt.get('attempt_id'), 255),
        bot=_safe_text(receipt.get('bot'), 64),
        destination=_display_destination(receipt.get('destination')),
        status=_status(receipt.get('status')),
        error=_redact_error(receipt.get('error'), destination or receipt.get('destination')),
        reconciled=_reconciled(receipt.get('reconciled')),
        created_at=_safe_text(receipt.get('created_at'), 64),
        finished_at=_safe_text(receipt.get('finished_at'), 64),
    )


def _execution_view(execution):
    return dict(
        execution_id=_safe_text(execution.get('canary_id'), 255),
        execution_status=_safe_text(execution.get('execution_status'), 64) or 'unknown',
        created_at=_safe_text(execution.get('created_at'), 64),
        updated_at=_safe_text(execution.get('updated_at'), 64),
    )


def _canary_view(execution, attempts, receipts):
    execution_status = _safe_text(execution.get('execution_status'), 64) or 'unknown'
    destination = execution.get('destination')
    attempt_views = [_attempt_view(a, destination) for a in attempts]
    receipt_views = [
        _receipt_view(r, r.get('destination') or destination) for r in receipts
    ]
    reconciled_delivered = [
        r for r in receipt_views if r['status'] == 'delivered' and r['reconciled']
    ]
    latest_receipt = receipt_views[-1] if receipt_views else None
    latest_attempt = attempt_views[-1] if attempt_views else None
    if latest_receipt is not None:
        delivery_status = latest_receipt['status']
    elif latest_attempt is not None:
        delivery_status = latest_attempt['status']
    else:
        delivery_status = 'not_sent'
    delivery_verified = len(reconciled_delivered) == 1
    reconciled_receipt = reconciled_delivered[0] if len(reconciled_delivered) == 1 else None
    return dict(
        canary_id=_safe_text(execution.get('canary_id'), 255),
        bot=_safe_text(execution.get('bot'), 64),
        request_id=_safe_text(execution.get('request_id'), 255),
        status=delivery_status,
        execution_status=execution_status,
        execution_success=execution_status == 'completed',
        delivery_status=delivery_status,
        delivery_verified=delivery_verified,
        execution=_execution_view(execution),
        attempts=attempt_views,
        receipts=receipt_views,
        receipt_count=len(receipt_views),
        reconciled_receipt_count=len(reconciled_delivered),
        reconciled_receipt=reconciled_receipt,
        reconciled_receipt_id=reconciled_receipt['receipt_id'] if reconciled_receipt else None,
        will_rerun_task=False,
    )


def _delivery_view(canary_view):
    receipts = canary_view['receipts']
    attempts = canary_view['attempts']
    receipt = receipts[-1] if receipts else None
    attempt = attempts[-1] if attempts else None
    if receipt is not None:
        return dict(
            receipt_id=receipt['receipt_id'],
            attempt_id=receipt['attempt_id'],
            status=receipt['status'],
            destination=receipt['destination'],
            error=receipt['error'],
            reconciled=receipt['reconciled'],
            delivery_verified=canary_view['delivery_verified'],
            receipt_count=canary_view['receipt_count'],
            reconciled_receipt_count=canary_view['reconciled_receipt_count'],
            created_at=receipt['created_at'],
            finished_at=receipt['finished_at'],
        )
    return dict(
        receipt_id=None,
        attempt_id=attempt['attempt_id'] if attempt else None,
        status='not_sent',
        destination='',
        error='',
        reconciled=False,
        delivery_verified=False,
        receipt_count=canary_view['receipt_count'],
        reconciled_receipt_count=canary_view['reconciled_receipt_count'],
        created_at='',
        finished_at='',
    )


def _send_view(bot, execution, attempts, receipts, *, applied, replayed, audit=None):
    view = _canary_view(execution, attempts, receipts)
    delivery = _delivery_view(view)
    result = dict(
        bot=bot,
        canary_id=view['canary_id'],
        request_id=view['request_id'],
        applied=applied,
        replayed=replayed,
        execution=view['execution'],
        execution_status=view['execution_status'],
        execution_success=view['execution_success'],
        delivery=delivery,
        delivery_status=delivery['status'],
        delivery_verified=view['delivery_verified'],
        receipt_count=view['receipt_count'],
        reconciled_receipt_count=view['reconciled_receipt_count'],
        reconciled_receipt=view['reconciled_receipt'],
        reconciled_receipt_id=view['reconciled_receipt_id'],
        will_rerun_task=False,
    )
    if audit is not None:
        result['audit'] = audit
    return result


def _destination_has_controls(destination):
    return any(ord(c) < 32 or ord(c) == 127 for c in destination)


def _validate_bot_and_destination(bot, destination):
    name, home = b._profile_home(bot)
    if not isinstance(destination, str):
        raise b.BridgeError('destination must be a nonempty string')
    if (not destination.strip() or len(destination) > MAX_DESTINATION_CHARS
            or _destination_has_controls(destination)):
        raise b.BridgeError(
            f'destination must be a nonempty string up to {MAX_DESTINATION_CHARS} characters')
    wave3.destination_allowed(name, destination)
    return name, home


def _validate_dry_run(dry_run):
    if type(dry_run) is not bool:
        raise b.BridgeError('dry_run must be a boolean')


def _validate_request_id(request_id):
    if not isinstance(request_id, str):
        raise b.BridgeError('request_id must be a string')
    if (len(request_id) > MAX_REQUEST_ID
            or any(ord(c) < 33 or ord(c) > 126 for c in request_id)):
        raise b.BridgeError('request_id must be 1-255 visible ASCII characters')
    return request_id


def _validate_canary_id(canary_id, allow_empty=False):
    if not isinstance(canary_id, str):
        raise b.BridgeError('Invalid canary_id')
    if canary_id == '':
        if allow_empty:
            return ''
        raise b.BridgeError('Invalid canary_id')
    if len(canary_id) > MAX_CANARY_ID or not CANARY_ID_RE.fullmatch(canary_id):
        raise b.BridgeError('Invalid canary_id')
    return canary_id


def _prepare_content(message):
    if not isinstance(message, str):
        raise b.BridgeError('message must be a string')
    if len(message) > MAX_MESSAGE_CHARS:
        raise b.BridgeError(f'message must be at most {MAX_MESSAGE_CHARS} characters')
    content = w.redact(message).strip()
    if not content:
        content = DEFAULT_MESSAGE
    return content[:MAX_MESSAGE_CHARS]


def _stored_payload(destination, content):
    if (not isinstance(destination, str) or not destination.strip()
            or len(destination) > MAX_DESTINATION_CHARS
            or _destination_has_controls(destination)):
        raise b.BridgeError('Canary destination is unavailable')
    if (not isinstance(content, str) or not content.strip()
            or len(content) > MAX_MESSAGE_CHARS):
        raise b.BridgeError('Canary content is unavailable')
    prepared = w.redact(content).strip()[:MAX_MESSAGE_CHARS]
    if not prepared:
        raise b.BridgeError('Canary content is unavailable')
    return destination, prepared


def _digest(destination, content):
    raw = json.dumps(
        {'destination': destination, 'content': content},
        sort_keys=True, separators=(',', ':'), ensure_ascii=True,
    )
    return hashlib.sha256(raw.encode('utf-8')).hexdigest()


def _refusal(bot, canary_id, code, error, *, hint='', applied=False, rows=None):
    result = dict(
        bot=bot,
        canary_id=_safe_text(canary_id, MAX_CANARY_ID),
        code=code,
        error=error,
        applied=applied,
        replayed=False,
        will_rerun_task=False,
    )
    if hint:
        result['hint'] = hint
    if rows:
        execution, attempts, receipts = rows[0]
        view = _canary_view(execution, attempts, receipts)
        result.update(
            request_id=view['request_id'],
            execution=view['execution'],
            execution_status=view['execution_status'],
            execution_success=view['execution_success'],
            delivery=_delivery_view(view),
            delivery_status=view['delivery_status'],
            delivery_verified=view['delivery_verified'],
            receipt_count=view['receipt_count'],
            reconciled_receipt_count=view['reconciled_receipt_count'],
            reconciled_receipt=view['reconciled_receipt'],
            reconciled_receipt_id=view['reconciled_receipt_id'],
        )
    return result


async def send_delivery_canary(bot: str, destination: str, message: str = '', request_id: str = '',
                              dry_run: bool = True) -> dict:
    """Preview or send one private canary through the saved-output delivery queue."""
    _validate_dry_run(dry_run)
    request_id = _validate_request_id(request_id)
    content = _prepare_content(message)
    name, home = _validate_bot_and_destination(bot, destination)
    digest = _digest(destination, content)

    if request_id:
        existing = _read_canaries_raw(name, request_id=request_id)
        if existing:
            execution, attempts, receipts = existing[0]
            if execution.get('payload_digest') != digest:
                return dict(
                    bot=name, request_id=_safe_text(request_id, MAX_REQUEST_ID),
                    status='conflict',
                    code='idempotency_key_conflict', http_status=409,
                    error='request_id already used with a different payload',
                    applied=False, replayed=False, will_rerun_task=False,
                )
            return _send_view(
                name, execution, attempts, receipts, applied=True, replayed=True)

    if dry_run:
        canary_id = 'canary-' + uuid.uuid4().hex
        attempt_id = 'attempt-' + uuid.uuid4().hex
        receipt_id = 'receipt-' + uuid.uuid4().hex
        displayed = _display_destination(destination)
        return dict(
            bot=name,
            canary_id=canary_id,
            request_id=_safe_text(request_id, MAX_REQUEST_ID),
            destination=displayed,
            content_length=len(content),
            would_send=True,
            execution_status='planned',
            delivery_status='not_sent',
            applied=False,
            replayed=False,
            will_rerun_task=False,
            attempt_id=attempt_id,
            planned_attempt=dict(
                attempt_id=attempt_id, receipt_id=receipt_id, canary_id=canary_id,
                kind='initial', status='pending',
            ),
            execution=dict(
                execution_id=canary_id, execution_status='planned',
                created_at='', updated_at='',
            ),
            delivery=dict(
                receipt_id=receipt_id, attempt_id=attempt_id, status='not_sent',
                destination=displayed, error='', reconciled=False,
                delivery_verified=False, receipt_count=0,
                reconciled_receipt_count=0, created_at='', finished_at='',
            ),
            dry_run=True,
        )

    canary_id = 'canary-' + uuid.uuid4().hex
    attempt_id = 'attempt-' + uuid.uuid4().hex
    receipt_id = 'receipt-' + uuid.uuid4().hex
    stamp = w.now()
    conflict = False
    replay_id = None
    with _write_db() as db:
        db.execute('BEGIN IMMEDIATE')
        if request_id:
            row = db.execute(
                'SELECT canary_id, payload_digest FROM canary_executions '
                'WHERE bot=? AND request_id=? LIMIT 1', (name, request_id),
            ).fetchone()
            if row is not None:
                if row['payload_digest'] != digest:
                    conflict = True
                else:
                    replay_id = row['canary_id']
        if not conflict and replay_id is None:
            db.execute(
                'INSERT INTO canary_executions '
                '(canary_id, bot, request_id, destination, content, execution_status, '
                'created_at, updated_at, payload_digest) VALUES (?,?,?,?,?,?,?,?,?)',
                (canary_id, name, request_id, destination, content, 'completed',
                 stamp, stamp, digest),
            )
            db.execute(
                'INSERT INTO canary_delivery_attempts '
                '(attempt_id, canary_id, bot, kind, status, error, created_at, finished_at) '
                'VALUES (?,?,?,?,?,?,?,?)',
                (attempt_id, canary_id, name, 'initial', 'pending', '', stamp, ''),
            )
            db.execute(
                'INSERT INTO canary_delivery_receipts '
                '(receipt_id, canary_id, attempt_id, bot, destination, status, error, '
                'reconciled, created_at, finished_at) VALUES (?,?,?,?,?,?,?,?,?,?)',
                (receipt_id, canary_id, attempt_id, name, destination, 'pending', '',
                 0, stamp, ''),
            )
        else:
            db.rollback()
    if conflict:
        return dict(
            bot=name, request_id=_safe_text(request_id, MAX_REQUEST_ID),
            status='conflict',
            code='idempotency_key_conflict', http_status=409,
            error='request_id already used with a different payload',
            applied=False, replayed=False, will_rerun_task=False,
        )
    if replay_id is not None:
        rows = _read_canaries_raw(name, canary_id=replay_id)
        if rows:
            execution, attempts, receipts = rows[0]
            return _send_view(
                name, execution, attempts, receipts, applied=True, replayed=True)
        return _refusal(name, replay_id, 'canary_not_found', 'Canary not found')

    job_payload = dict(id=canary_id, deliver=destination, execution_id=attempt_id)
    try:
        sent = await wave3._deliver_saved_output(home, job_payload, content, attempt_id)
        sent_error = sent.get('error') if isinstance(sent, dict) else ''
        raw_status = sent.get('status', 'unknown') if isinstance(sent, dict) else 'unknown'
        delivery_status = raw_status if raw_status in ('delivered', 'failed', 'unknown') else 'unknown'
        error = _redact_error(sent_error, destination)
    except Exception as exc:
        delivery_status = 'unknown'
        error = _redact_error(exc, destination)
    finished = w.now()
    reconciled = 1 if delivery_status == 'delivered' else 0
    with _write_db() as db:
        db.execute('BEGIN IMMEDIATE')
        db.execute(
            'UPDATE canary_delivery_attempts SET status=?, error=?, finished_at=? '
            'WHERE attempt_id=? AND bot=?',
            (delivery_status, error, finished, attempt_id, name),
        )
        db.execute(
            'UPDATE canary_delivery_receipts SET status=?, error=?, reconciled=?, finished_at=? '
            'WHERE receipt_id=? AND bot=?',
            (delivery_status, error, reconciled, finished, receipt_id, name),
        )
        db.execute(
            'UPDATE canary_executions SET updated_at=? WHERE canary_id=? AND bot=?',
            (finished, canary_id, name),
        )
    w.record_audit(name, 'send_delivery_canary', 'operate', outcome=delivery_status, error=error)
    rows = _read_canaries_raw(name, canary_id=canary_id)
    if rows:
        execution, attempts, receipts = rows[0]
    else:
        execution = dict(
            canary_id=canary_id, bot=name, request_id=request_id,
            execution_status='completed', created_at=stamp, updated_at=finished,
        )
        attempts = [dict(
            attempt_id=attempt_id, canary_id=canary_id, bot=name, kind='initial',
            status=delivery_status, error=error, created_at=stamp, finished_at=finished,
        )]
        receipts = [dict(
            receipt_id=receipt_id, canary_id=canary_id, attempt_id=attempt_id, bot=name,
            destination=destination, status=delivery_status, error=error,
            reconciled=reconciled, created_at=stamp, finished_at=finished,
        )]
    audit = dict(
        action='send_delivery_canary', outcome=delivery_status, recorded_at=w.now(),
    )
    return _send_view(
        name, execution, attempts, receipts, applied=True, replayed=False, audit=audit)


async def retry_delivery_canary(bot: str, canary_id: str, dry_run: bool = True) -> dict:
    """Preview or retry a canary delivery without rerunning any task."""
    _validate_dry_run(dry_run)
    canary_id = _validate_canary_id(canary_id)
    name, home = b._profile_home(bot)
    rows = _read_canaries_raw(name, canary_id=canary_id)
    if not rows:
        return _refusal(name, canary_id, 'canary_not_found', 'Canary not found')
    execution, attempts, receipts = rows[0]
    destination, content = _stored_payload(
        execution.get('destination'), execution.get('content'))
    wave3.destination_allowed(name, destination)

    view = _canary_view(execution, attempts, receipts)
    if view['reconciled_receipt_count'] >= 1 or any(
            r.get('status') == 'delivered' for r in receipts):
        return _refusal(
            name, canary_id, 'already_delivered', 'Delivery already verified',
            rows=rows,
        )
    latest_attempt = attempts[-1] if attempts else None
    latest_receipt = receipts[-1] if receipts else None
    prior_status = _status(latest_attempt.get('status')) if latest_attempt else (
        _status(latest_receipt.get('status')) if latest_receipt else 'unknown')
    latest_receipt_status = _status(latest_receipt.get('status')) if latest_receipt else prior_status
    blocked = ('pending', 'delivering', 'unknown')
    if (prior_status in blocked or latest_receipt_status in blocked
            or prior_status not in ('failed', 'unverified')):
        return _refusal(
            name, canary_id, 'delivery_in_flight',
            'Delivery is still in flight or unverified; reconcile it first',
            hint='Reconcile the prior delivery attempt first', rows=rows,
        )

    displayed = _display_destination(destination)
    if dry_run:
        attempt_id = 'attempt-' + uuid.uuid4().hex
        receipt_id = 'receipt-' + uuid.uuid4().hex
        return dict(
            bot=name,
            canary_id=canary_id,
            execution_id=canary_id,
            destination=displayed,
            content_length=len(content),
            prior_status=prior_status,
            will_rerun_task=False,
            applied=False,
            replayed=False,
            dry_run=True,
            would_send=True,
            attempt_id=attempt_id,
            planned_attempt=dict(
                attempt_id=attempt_id, receipt_id=receipt_id, canary_id=canary_id,
                kind='retry', status='pending',
            ),
            execution=view['execution'],
            delivery=dict(
                status='not_sent', attempt_id=attempt_id, destination=displayed,
                reconciled=False,
                delivery_verified=False, receipt_count=view['receipt_count'],
                reconciled_receipt_count=view['reconciled_receipt_count'],
            ),
        )

    before = dict(
        status=prior_status,
        delivery_status=view['delivery_status'],
        delivery_verified=view['delivery_verified'],
        receipt_count=view['receipt_count'],
        reconciled_receipt_count=view['reconciled_receipt_count'],
        reconciled=bool(view['reconciled_receipt_count']),
    )
    attempt_id = 'attempt-' + uuid.uuid4().hex
    receipt_id = 'receipt-' + uuid.uuid4().hex
    stamp = w.now()
    refusal = None
    locked_destination, locked_content = destination, content
    with _write_db() as db:
        db.execute('BEGIN IMMEDIATE')
        current = db.execute(
            'SELECT substr(destination,1,?) AS destination, '
            'substr(content,1,?) AS content FROM canary_executions '
            'WHERE bot=? AND canary_id=? LIMIT 1',
            (MAX_DESTINATION_CHARS + 1, MAX_MESSAGE_CHARS + 1, name, canary_id),
        ).fetchone()
        if current is None:
            refusal = 'canary_not_found'
            db.rollback()
        else:
            locked_destination, locked_content = _stored_payload(
                current['destination'], current['content'])
            wave3.destination_allowed(name, locked_destination)
            delivered_receipt = db.execute(
                "SELECT receipt_id FROM canary_delivery_receipts "
                "WHERE bot=? AND canary_id=? AND status='delivered' AND reconciled=1 LIMIT 1",
                (name, canary_id),
            ).fetchone()
            any_delivered = db.execute(
                "SELECT receipt_id FROM canary_delivery_receipts "
                "WHERE bot=? AND canary_id=? AND status='delivered' LIMIT 1",
                (name, canary_id),
            ).fetchone()
            last_attempt = db.execute(
                'SELECT substr(status,1,65) AS status FROM canary_delivery_attempts '
                'WHERE bot=? AND canary_id=? ORDER BY rowid DESC LIMIT 1',
                (name, canary_id),
            ).fetchone()
            last_receipt = db.execute(
                'SELECT substr(status,1,65) AS status FROM canary_delivery_receipts '
                'WHERE bot=? AND canary_id=? ORDER BY rowid DESC LIMIT 1',
                (name, canary_id),
            ).fetchone()
            current_status = _status(last_attempt[0]) if last_attempt else 'unknown'
            current_receipt_status = _status(last_receipt[0]) if last_receipt else current_status
            if delivered_receipt is not None or any_delivered is not None:
                refusal = 'already_delivered'
                db.rollback()
            elif (current_status in blocked or current_receipt_status in blocked
                  or current_status not in ('failed', 'unverified')):
                refusal = 'delivery_in_flight'
                db.rollback()
            else:
                db.execute(
                    'INSERT INTO canary_delivery_attempts '
                    '(attempt_id, canary_id, bot, kind, status, error, created_at, finished_at) '
                    'VALUES (?,?,?,?,?,?,?,?)',
                    (attempt_id, canary_id, name, 'retry', 'pending', '', stamp, ''),
                )
                db.execute(
                    'INSERT INTO canary_delivery_receipts '
                    '(receipt_id, canary_id, attempt_id, bot, destination, status, error, '
                    'reconciled, created_at, finished_at) VALUES (?,?,?,?,?,?,?,?,?,?)',
                    (receipt_id, canary_id, attempt_id, name, locked_destination, 'pending',
                     '', 0, stamp, ''),
                )
                db.execute(
                    'UPDATE canary_executions SET updated_at=? WHERE canary_id=? AND bot=?',
                    (stamp, canary_id, name),
                )
    if refusal is not None:
        latest_rows = _read_canaries_raw(name, canary_id=canary_id)
        if refusal == 'canary_not_found':
            return _refusal(name, canary_id, 'canary_not_found', 'Canary not found')
        if refusal == 'already_delivered':
            return _refusal(
                name, canary_id, 'already_delivered', 'Delivery already verified',
                rows=latest_rows,
            )
        return _refusal(
            name, canary_id, 'delivery_in_flight',
            'Delivery is still in flight or unverified; reconcile it first',
            hint='Reconcile the prior delivery attempt first', rows=latest_rows,
        )

    destination, content = locked_destination, locked_content
    job_payload = dict(id=canary_id, deliver=destination, execution_id=attempt_id)
    try:
        sent = await wave3._deliver_saved_output(home, job_payload, content, attempt_id)
        sent_error = sent.get('error') if isinstance(sent, dict) else ''
        raw_status = sent.get('status', 'unknown') if isinstance(sent, dict) else 'unknown'
        delivery_status = raw_status if raw_status in ('delivered', 'failed', 'unknown') else 'unknown'
        error = _redact_error(sent_error, destination)
    except Exception as exc:
        delivery_status = 'unknown'
        error = _redact_error(exc, destination)
    finished = w.now()
    reconciled = 1 if delivery_status == 'delivered' else 0
    with _write_db() as db:
        db.execute('BEGIN IMMEDIATE')
        if reconciled:
            other = db.execute(
                "SELECT receipt_id FROM canary_delivery_receipts "
                "WHERE bot=? AND canary_id=? AND status='delivered' AND reconciled=1 "
                "AND receipt_id<>? LIMIT 1", (name, canary_id, receipt_id),
            ).fetchone()
            if other is not None:
                reconciled = 0
        db.execute(
            'UPDATE canary_delivery_attempts SET status=?, error=?, finished_at=? '
            'WHERE attempt_id=? AND bot=?',
            (delivery_status, error, finished, attempt_id, name),
        )
        db.execute(
            'UPDATE canary_delivery_receipts SET status=?, error=?, reconciled=?, finished_at=? '
            'WHERE receipt_id=? AND bot=?',
            (delivery_status, error, reconciled, finished, receipt_id, name),
        )
        db.execute(
            'UPDATE canary_executions SET updated_at=? WHERE canary_id=? AND bot=?',
            (finished, canary_id, name),
        )
    w.record_audit(name, 'retry_delivery_canary', 'operate', outcome=delivery_status, error=error)
    latest_rows = _read_canaries_raw(name, canary_id=canary_id)
    if latest_rows:
        execution, attempts, receipts = latest_rows[0]
    else:
        execution, attempts, receipts = rows[0][0], rows[0][1], rows[0][2]
    view_after = _canary_view(execution, attempts, receipts)
    delivery = _delivery_view(view_after)
    audit = dict(
        action='retry_delivery_canary', outcome=delivery_status, recorded_at=w.now(),
    )
    after = dict(
        status=delivery_status,
        delivery_status=view_after['delivery_status'],
        delivery_verified=view_after['delivery_verified'],
        receipt_count=view_after['receipt_count'],
        reconciled_receipt_count=view_after['reconciled_receipt_count'],
        reconciled=bool(view_after['reconciled_receipt_count']),
        error=error,
    )
    return dict(
        bot=name,
        canary_id=canary_id,
        request_id=view_after['request_id'],
        applied=True,
        replayed=False,
        will_rerun_task=False,
        prior_status=prior_status,
        status=delivery_status,
        before=before,
        after=after,
        execution=view_after['execution'],
        execution_status=view_after['execution_status'],
        execution_success=view_after['execution_success'],
        delivery=delivery,
        delivery_status=delivery['status'],
        delivery_verified=view_after['delivery_verified'],
        receipt_count=view_after['receipt_count'],
        reconciled_receipt_count=view_after['reconciled_receipt_count'],
        reconciled_receipt=view_after['reconciled_receipt'],
        reconciled_receipt_id=view_after['reconciled_receipt_id'],
        audit=audit,
    )


def get_delivery_canary(bot: str, canary_id: str = '') -> dict:
    """Read bot-scoped canary executions, attempts and redacted receipts."""
    canary_id = _validate_canary_id(canary_id, allow_empty=True)
    name, _ = b._profile_home(bot)
    rows = _read_canaries_raw(name, canary_id=canary_id, limit=MAX_LIST)
    if canary_id:
        if not rows:
            return dict(
                bot=name, canary_id=_safe_text(canary_id, MAX_CANARY_ID), found=False,
                code='canary_not_found', error='Canary not found',
            )
        view = _canary_view(*rows[0])
        return dict(view, bot=name, found=True, policy_active=w.policy() is not None)
    canaries = [_canary_view(*row) for row in rows]
    return dict(
        bot=name,
        canaries=canaries,
        count=len(canaries),
        will_rerun_task=False,
    )
