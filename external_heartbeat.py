"""Authenticated external gateway heartbeat observations.

A checker hosted outside the Hermes VM signs one observation per heartbeat with a
shared secret. The Hub verifies the HMAC before it reads or writes incident state,
stores only bounded redacted values, and reuses the wave2 check_state/incidents
transition machinery so a full outage opens exactly one incident and recovery
resolves it exactly once. Silence is never reported as healthy.

Signing contract (also available as ``canonical_observation`` / ``signature_for``):

    canonical = json.dumps({
        'observer': observer.strip(),
        'state': state.strip().lower(),
        'observed_at': observed_at.strip(),
        'sequence': sequence,
        'observation_id': observation_id.strip(),
        'source': source.strip(),
    }, sort_keys=True, separators=(',', ':'))
    signature = hmac.new(secret.encode('utf-8'), canonical.encode('utf-8'),
                         hashlib.sha256).hexdigest()

The canonical payload binds the observation exactly as it was passed. Strings are
whitespace-stripped and the state alias is lowercased before signing, so clients
should sign the normalized values they send. ``observed_at`` is used verbatim in
the payload (no reformatting); the stored value is normalized to UTC ISO 8601.
"""
import hashlib
import hmac
import json
import math
import os
import re
import sqlite3
import stat
from datetime import datetime, timezone

import wave1 as w
import wave2 as v

b = None

KIND = 'external_gateway_heartbeat'
SUBJECT_PREFIX = 'external_heartbeat:'
STORE_NAME = 'incidents.db'
OBSERVERS_FILE = 'heartbeat_observers.json'
SECRET_ENV_PREFIX = 'HERMES_HEARTBEAT_SECRET_'
SECRET_ENV_SHARED = 'HERMES_HEARTBEAT_OBSERVER_SECRET'
MIN_SECRET_LENGTH = 16
MAX_OBSERVERS_FILE_BYTES = 64 * 1024
MAX_FUTURE_SECONDS = 300
FAILURE_THRESHOLD = 2
MAX_SOURCE_CHARS = 128
MAX_OBSERVERS = 200
MAX_STORE_ROWS = 2000
MAX_INCIDENT_ROWS = 1000
MAX_STATUS_AGE_SECONDS = 2592000
DEFAULT_STALE_AFTER_SECONDS = 300

OBSERVER_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z')
OBSERVATION_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z')
SIGNATURE_RE = re.compile(r'[0-9a-fA-F]{64}\Z')

HEALTHY_STATES = {'healthy', 'available', 'up', 'ok'}
UNHEALTHY_STATES = {'unreachable', 'down', 'failed', 'unhealthy', 'missed', 'timeout', 'stale'}

OBSERVATION_COLUMNS = {
    'observation_key', 'observer', 'source', 'state', 'healthy', 'observed_at',
    'observed_epoch', 'sequence', 'observation_id', 'received_at', 'transition',
    'incident_id',
}

SCHEMA = '''
CREATE TABLE IF NOT EXISTS external_heartbeats (
    observation_key TEXT PRIMARY KEY,
    observer TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL,
    healthy INTEGER NOT NULL,
    observed_at TEXT NOT NULL,
    observed_epoch REAL,
    sequence INTEGER NOT NULL DEFAULT 0,
    observation_id TEXT NOT NULL DEFAULT '',
    received_at TEXT NOT NULL,
    transition TEXT NOT NULL DEFAULT '',
    incident_id TEXT
);
'''

AUTH_FAILED = 'Observer authentication failed'
STORE_UNAVAILABLE = 'External heartbeat store is unavailable'
NO_OBSERVATION_REASON = 'No external heartbeat observation; silence is not reported as healthy'
STALE_REASON = 'External heartbeat is stale; silence is not reported as healthy'
UNREADABLE_REASON = 'External heartbeat timestamp is unreadable; silence is not reported as healthy'


# --------------------------------------------------------------------------------------
# Signing helpers (documentation and test support; not MCP tools)
# --------------------------------------------------------------------------------------

def _canonical_text(value):
    return value.strip() if isinstance(value, str) else ''


def _canonical_sequence(sequence):
    if isinstance(sequence, bool):
        return 0
    if isinstance(sequence, int):
        return sequence
    try:
        return int(sequence)
    except (TypeError, ValueError):
        return 0


def canonical_observation(observer, state, observed_at, sequence=0, observation_id='', source=''):
    """Return the exact UTF-8 canonical payload an observer must sign."""
    payload = dict(
        observer=_canonical_text(observer),
        state=_canonical_text(state).lower(),
        observed_at=_canonical_text(observed_at),
        sequence=_canonical_sequence(sequence),
        observation_id=_canonical_text(observation_id),
        source=_canonical_text(source),
    )
    return json.dumps(payload, sort_keys=True, separators=(',', ':'))


def signature_for(secret, observer, state, observed_at, sequence=0, observation_id='', source=''):
    """Return the lowercase HMAC-SHA256 hex digest for one observation."""
    if not isinstance(secret, str) or len(secret.strip()) < MIN_SECRET_LENGTH:
        raise b.BridgeError('Observer secret is missing or too weak')
    canonical = canonical_observation(observer, state, observed_at, sequence, observation_id, source)
    return hmac.new(secret.strip().encode('utf-8'), canonical.encode('utf-8'),
                    hashlib.sha256).hexdigest()


# --------------------------------------------------------------------------------------
# Input validation and redaction
# --------------------------------------------------------------------------------------

def _clean(value, limit=128):
    if not isinstance(value, str):
        return ''
    try:
        return w.redact(value).strip()[:limit]
    except Exception:
        return ''


def _has_controls(text):
    return any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in text)


def _validate_observer(observer):
    if not isinstance(observer, str):
        raise b.BridgeError('Invalid observer id')
    text = observer.strip()
    if not OBSERVER_RE.fullmatch(text):
        raise b.BridgeError('Invalid observer id')
    return text


def _stored_observer(value):
    if not isinstance(value, str):
        return ''
    text = value.strip()
    return text if OBSERVER_RE.fullmatch(text) else ''


def _validate_state(state):
    if not isinstance(state, str):
        raise b.BridgeError('Invalid state')
    text = state.strip().lower()
    if len(text) > 32:
        raise b.BridgeError('Invalid state')
    if text in HEALTHY_STATES:
        return text, True
    if text in UNHEALTHY_STATES:
        return text, False
    raise b.BridgeError('Invalid state: expected a healthy or unhealthy alias')


def _parse_observed_at(observed_at):
    if not isinstance(observed_at, str):
        raise b.BridgeError('observed_at must be an ISO 8601 timestamp')
    text = observed_at.strip()
    if not text or len(text) > 64:
        raise b.BridgeError('Invalid observed_at')
    stamp = text[:-1] + '+00:00' if text[-1:] in ('Z', 'z') else text
    try:
        parsed = datetime.fromisoformat(stamp)
    except (ValueError, TypeError, OverflowError):
        raise b.BridgeError('Invalid observed_at') from None
    if parsed.tzinfo is None:
        # Naive timestamps are interpreted as UTC so the observer contract is stable.
        parsed = parsed.replace(tzinfo=timezone.utc)
    try:
        parsed = parsed.astimezone(timezone.utc)
        epoch = parsed.timestamp()
    except (ValueError, OverflowError, OSError):
        raise b.BridgeError('Invalid observed_at') from None
    if not math.isfinite(epoch) or abs(epoch) > 1e12:
        raise b.BridgeError('Invalid observed_at')
    if epoch - datetime.now(timezone.utc).timestamp() > MAX_FUTURE_SECONDS:
        raise b.BridgeError('observed_at is too far in the future')
    return parsed.isoformat(), epoch


def _validate_sequence(sequence):
    if type(sequence) is not int or not 0 <= sequence <= 2 ** 63 - 1:
        raise b.BridgeError('sequence must be an integer between 0 and 2**63-1')
    return sequence


def _validate_observation_id(observation_id):
    if observation_id is None:
        return ''
    if not isinstance(observation_id, str):
        raise b.BridgeError('Invalid observation_id')
    text = observation_id.strip()
    if not text:
        return ''
    if not OBSERVATION_ID_RE.fullmatch(text):
        raise b.BridgeError('Invalid observation_id')
    return text


def _validate_source(source):
    if source is None:
        return ''
    if not isinstance(source, str):
        raise b.BridgeError('Invalid source')
    text = source.strip()
    if len(text) > MAX_SOURCE_CHARS or _has_controls(text):
        raise b.BridgeError('Invalid source')
    return text


def _validate_dry_run(dry_run):
    if type(dry_run) is not bool:
        raise b.BridgeError('dry_run must be a boolean')
    return dry_run


def _validate_signature(signature):
    if not isinstance(signature, str):
        raise b.BridgeError(AUTH_FAILED)
    text = signature.strip()
    if not SIGNATURE_RE.fullmatch(text):
        raise b.BridgeError(AUTH_FAILED)
    return text.lower()


def _validate_stale_after(stale_after_seconds):
    if type(stale_after_seconds) is not int or not 1 <= stale_after_seconds <= MAX_STATUS_AGE_SECONDS:
        raise b.BridgeError(
            'stale_after_seconds must be an integer between 1 and ' + str(MAX_STATUS_AGE_SECONDS))
    return stale_after_seconds


# --------------------------------------------------------------------------------------
# Shared-secret lookup (secret is never logged, returned, stored or audited)
# --------------------------------------------------------------------------------------

def _usable_secret(value):
    if not isinstance(value, str):
        return None
    text = value.strip()
    return text if len(text) >= MIN_SECRET_LENGTH else None


def _observers_file_secret(observer):
    path = b.BASE / OBSERVERS_FILE
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    except OSError:
        raise b.BridgeError(AUTH_FAILED) from None
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid() or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) & 0o077):
        raise b.BridgeError(AUTH_FAILED)
    try:
        raw = b._trusted_read_text(path, False, max_bytes=MAX_OBSERVERS_FILE_BYTES)
    except (b.BridgeError, OSError, UnicodeError):
        raise b.BridgeError(AUTH_FAILED) from None
    try:
        data = json.loads(raw or '')
    except (ValueError, TypeError, RecursionError):
        raise b.BridgeError(AUTH_FAILED) from None
    if not isinstance(data, dict):
        raise b.BridgeError(AUTH_FAILED)
    table = data.get('observers') if isinstance(data.get('observers'), dict) else data
    return _usable_secret(table.get(observer))


def _observer_secret(observer):
    env_name = SECRET_ENV_PREFIX + re.sub(r'[^A-Z0-9]', '_', observer.upper())
    for source in (os.environ.get(env_name), os.environ.get(SECRET_ENV_SHARED)):
        secret = _usable_secret(source)
        if secret:
            return secret
    secret = _observers_file_secret(observer)
    if secret:
        return secret
    raise b.BridgeError(AUTH_FAILED)


# --------------------------------------------------------------------------------------
# Policy observer/source scope
# --------------------------------------------------------------------------------------

POLICY_OBSERVER_KEYS = ('allowed_observers', 'allowed_sources', 'heartbeat_observers')


def _policy_observers():
    """Return the policy observer allowlist, or None when no scope is configured."""
    policy = w.policy()
    if policy is None:
        return None
    allowed = None
    for key in POLICY_OBSERVER_KEYS:
        if key not in policy:
            continue
        values = policy.get(key)
        if (not isinstance(values, list) or len(values) > 500
                or not all(isinstance(item, str) and OBSERVER_RE.fullmatch(item.strip())
                           for item in values)):
            raise b.BridgeError('Invalid policy file; access denied')
        cleaned = {item.strip() for item in values}
        allowed = cleaned if allowed is None else (allowed | cleaned)
    return allowed


# --------------------------------------------------------------------------------------
# Safe read-only access to the shared incidents store
# --------------------------------------------------------------------------------------

def _store_path():
    """Return ``(path, info)`` for a trusted incidents store, or ``(None, None)``."""
    base = b.BASE
    try:
        base_info = base.lstat()
    except FileNotFoundError:
        return None, None
    except OSError:
        raise b.BridgeError(STORE_UNAVAILABLE) from None
    if (stat.S_ISLNK(base_info.st_mode) or not stat.S_ISDIR(base_info.st_mode)
            or base_info.st_uid != os.getuid()):
        raise b.BridgeError(STORE_UNAVAILABLE)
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
                raise b.BridgeError(STORE_UNAVAILABLE) from None
            raise b.BridgeError(STORE_UNAVAILABLE)
        return None, None
    except OSError:
        raise b.BridgeError(STORE_UNAVAILABLE) from None
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid() or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) & 0o077):
        raise b.BridgeError(STORE_UNAVAILABLE)
    for suffix in ('-wal', '-shm', '-journal'):
        try:
            side = os.lstat(str(path) + suffix)
        except FileNotFoundError:
            continue
        except OSError:
            raise b.BridgeError(STORE_UNAVAILABLE) from None
        if (stat.S_ISLNK(side.st_mode) or not stat.S_ISREG(side.st_mode)
                or side.st_uid != os.getuid() or side.st_nlink != 1
                or stat.S_IMODE(side.st_mode) & 0o077):
            raise b.BridgeError(STORE_UNAVAILABLE)
    return path, info


def _columns(db, table):
    try:
        return {str(row[1]) for row in db.execute('PRAGMA table_info(' + table + ')').fetchall()}
    except sqlite3.Error:
        return set()


def _stored_epoch(row):
    value = row.get('observed_epoch') if isinstance(row, dict) else None
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        number = float(value)
        if math.isfinite(number) and abs(number) < 1e12:
            return number
        return None
    return w.epoch(row.get('observed_at')) if isinstance(row, dict) else None


def _preview_store(observer, observation_key, observation_id):
    """Read the current state for a dry run without creating or modifying anything."""
    view = dict(available=True, duplicate=None, conflict=False, state=None, incident=None,
                note='')
    try:
        path, _ = _store_path()
    except b.BridgeError:
        view.update(available=False, note=STORE_UNAVAILABLE)
        return view
    if path is None:
        view['note'] = 'No external heartbeat observations recorded'
        return view
    try:
        with b._read_sqlite(path, allow_closed_wal=True) as db:
            if not OBSERVATION_COLUMNS <= _columns(db, 'external_heartbeats'):
                view['note'] = 'No external heartbeat observations recorded'
                return view
            row = db.execute('SELECT * FROM external_heartbeats WHERE observation_key=? LIMIT 1',
                             (observation_key,)).fetchone()
            if row:
                view['duplicate'] = dict(row)
            if observation_id:
                other = db.execute(
                    'SELECT observation_key FROM external_heartbeats '
                    'WHERE observer=? AND observation_id=? LIMIT 1',
                    (observer, observation_id)).fetchone()
                if other and str(other['observation_key']) != observation_key:
                    view['conflict'] = True
            if {'subject_key', 'consecutive_failures', 'last_good_at', 'open_incident_id'} <= _columns(db, 'check_state'):
                state = db.execute(
                    'SELECT * FROM check_state WHERE subject_key=?',
                    (SUBJECT_PREFIX + observer,)).fetchone()
                if state:
                    view['state'] = dict(state)
                    open_id = state['open_incident_id']
                    if open_id and {'id', 'state', 'opened_at', 'error', 'failure_count', 'last_good_at'} <= _columns(db, 'incidents'):
                        incident = db.execute('SELECT * FROM incidents WHERE id=? LIMIT 1',
                                              (open_id,)).fetchone()
                        if incident:
                            view['incident'] = dict(incident)
    except (b.BridgeError, sqlite3.Error, ValueError, TypeError, KeyError):
        view.update(available=False, duplicate=None, conflict=False, state=None,
                    incident=None, note=STORE_UNAVAILABLE)
    return view


def _status_store(wanted=''):
    """Read latest observations and incident state without creating or writing anything."""
    view = dict(available=True, observations=[], states={}, incidents={}, note='')
    try:
        path, _ = _store_path()
    except b.BridgeError:
        view.update(available=False, note=STORE_UNAVAILABLE)
        return view
    if path is None:
        view['note'] = 'No external heartbeat observations recorded'
        return view
    try:
        with b._read_sqlite(path, allow_closed_wal=True) as db:
            columns = _columns(db, 'external_heartbeats')
            if not OBSERVATION_COLUMNS <= columns:
                view['note'] = 'No external heartbeat observations recorded'
                return view
            rows = db.execute(
                'SELECT observer, source, state, healthy, observed_at, observed_epoch, '
                'sequence, observation_id, received_at, transition, incident_id '
                'FROM external_heartbeats ORDER BY observed_epoch DESC, received_at DESC '
                'LIMIT ' + str(MAX_STORE_ROWS)).fetchall()
            seen = set()
            for row in rows:
                name = _stored_observer(row['observer'])
                if not name or name in seen or (wanted and name != wanted):
                    continue
                seen.add(name)
                view['observations'].append(dict(row))
                if len(view['observations']) >= MAX_OBSERVERS:
                    break
            if {'subject_key', 'consecutive_failures', 'last_good_at', 'open_incident_id'} <= _columns(db, 'check_state'):
                for row in db.execute(
                        'SELECT subject_key, consecutive_failures, last_good_at, open_incident_id '
                        'FROM check_state LIMIT ' + str(MAX_STORE_ROWS)).fetchall():
                    key = str(row['subject_key'] or '')
                    if key.startswith(SUBJECT_PREFIX):
                        view['states'][key[len(SUBJECT_PREFIX):]] = dict(row)
            incident_columns = {'id', 'state', 'opened_at', 'resolved_at', 'error', 'failure_count'}
            if incident_columns <= _columns(db, 'incidents'):
                for row in db.execute(
                        'SELECT id, state, opened_at, resolved_at, error, failure_count '
                        'FROM incidents ORDER BY opened_at DESC LIMIT ' + str(MAX_INCIDENT_ROWS)).fetchall():
                    view['incidents'][str(row['id'])] = dict(row)
    except (b.BridgeError, sqlite3.Error, ValueError, TypeError, KeyError):
        view.update(available=False, observations=[], states={}, incidents={},
                    note=STORE_UNAVAILABLE)
    return view


# --------------------------------------------------------------------------------------
# Result builders
# --------------------------------------------------------------------------------------

def _predicted_event(state_row, healthy):
    opened = bool(state_row and state_row.get('open_incident_id'))
    streak = state_row.get('consecutive_failures') if isinstance(state_row, dict) else 0
    if type(streak) is not int or streak < 0:
        streak = 0
    if healthy:
        return ('recovery' if opened else None), 0
    if not opened and streak + 1 >= FAILURE_THRESHOLD:
        return 'opened', streak + 1
    return None, streak + 1


def _transition_state(event_type, healthy, open_incident_id):
    if open_incident_id:
        return 'open'
    if event_type == 'recovery':
        return 'resolved'
    return 'healthy' if healthy else 'degraded'


def _incident_view(row):
    if not isinstance(row, dict):
        return None
    return dict(
        id=_clean(row.get('id'), 64),
        state=_clean(row.get('state'), 32),
        opened_at=_clean(row.get('opened_at'), 64),
        resolved_at=_clean(row.get('resolved_at'), 64) or None,
        failure_count=row.get('failure_count') if type(row.get('failure_count')) is int else None,
        last_good_at=_clean(row.get('last_good_at'), 64) or None,
        error=_clean(row.get('error'), 300),
    )


def _observation_transition(row, state_row=None):
    """Describe a stored observation's transition using current check_state evidence."""
    if not isinstance(row, dict):
        return dict(event_type=None, incident_id=None, failure_count=None,
                    last_good_at=None, state='unknown')
    healthy = bool(row.get('healthy') in (1, True, '1'))
    state_row = state_row if isinstance(state_row, dict) else {}
    open_id = _clean(state_row.get('open_incident_id'), 64)
    streak = state_row.get('consecutive_failures')
    event = _clean(row.get('transition'), 32) or None
    return dict(
        event_type=event,
        incident_id=_clean(row.get('incident_id'), 64) or open_id or None,
        failure_count=streak if type(streak) is int else 0,
        last_good_at=_clean(state_row.get('last_good_at'), 64) or None,
        state=_transition_state(event, healthy, open_id),
    )


def _provenance(available=True):
    return dict(
        observation_table='external_heartbeats',
        state_table='check_state',
        incident_table='incidents',
        reported_by='independent external observer',
        store='incidents.db',
        store_available=available,
    )


def _ingest_result(observer, source, state, healthy, observed_at, received_at, observation_key,
                   transition, incident=None, dry_run=False, applied=True, duplicate=False,
                   would_record=False):
    return dict(
        observer=observer,
        source=_clean(source, MAX_SOURCE_CHARS),
        state=state,
        healthy=healthy,
        observed_at=observed_at,
        received_at=received_at,
        dry_run=dry_run,
        duplicate=duplicate,
        applied=applied,
        accepted=True,
        would_record=would_record,
        observation_key=observation_key,
        transition=transition,
        incident=_incident_view(incident),
        threshold=FAILURE_THRESHOLD,
        provenance=_provenance(),
        note='Silence is never reported as healthy',
    )


# --------------------------------------------------------------------------------------
# MCP tools
# --------------------------------------------------------------------------------------

def ingest_gateway_heartbeat_observation(observer: str, state: str, observed_at: str,
                                        signature: str, sequence: int = 0,
                                        observation_id: str = '', source: str = '',
                                        dry_run: bool = True) -> dict:
    """Verify one signed external gateway observation and deduplicate its transition.

    The observer must authenticate with HMAC-SHA256 over the canonical payload. A
    denied, malformed or tampered observation fails closed before any state is read
    or written. ``dry_run=True`` previews the transition without writes or audits.
    """
    observer = _validate_observer(observer)
    normalized_state, healthy = _validate_state(state)
    normalized_at, epoch_at = _parse_observed_at(observed_at)
    sequence = _validate_sequence(sequence)
    observation_id = _validate_observation_id(observation_id)
    source = _validate_source(source)
    dry_run = _validate_dry_run(dry_run)
    signature = _validate_signature(signature)
    secret = _observer_secret(observer)
    canonical = canonical_observation(observer, state, observed_at, sequence,
                                      observation_id, source)
    expected = hmac.new(secret.encode('utf-8'), canonical.encode('utf-8'),
                        hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature):
        raise b.BridgeError(AUTH_FAILED)
    allowed = _policy_observers()
    if allowed is not None and observer not in allowed:
        raise b.BridgeError('Policy denies access to this observer')
    observation_key = hashlib.sha256(canonical.encode('utf-8')).hexdigest()
    received_at = w.now()
    safe_source = _clean(source, MAX_SOURCE_CHARS)
    error = v.short('External observer ' + observer + ' reported ' + normalized_state)
    subject = SUBJECT_PREFIX + observer

    if dry_run:
        view = _preview_store(observer, observation_key, observation_id)
        if view['conflict']:
            return dict(code='observation_conflict', http_status=409, applied=False,
                        accepted=False, dry_run=True, would_record=False,
                        duplicate=False, observer=observer,
                        observation_key=observation_key,
                        error='observation_id was already used for a different observation')
        if view['duplicate']:
            row = view['duplicate']
            return _ingest_result(
                observer, row.get('source', safe_source), _clean(row.get('state'), 32) or normalized_state,
                bool(row.get('healthy') in (1, True, '1')),
                _clean(row.get('observed_at'), 64) or normalized_at,
                _clean(row.get('received_at'), 64) or received_at, observation_key,
                _observation_transition(row, view['state']), view['incident'],
                dry_run=True, applied=False, duplicate=True, would_record=False)
        event, failure_count = _predicted_event(view['state'], healthy)
        open_id = _clean((view['state'] or {}).get('open_incident_id'), 64)
        transition = dict(
            event_type=event,
            incident_id=open_id or None,
            failure_count=failure_count,
            last_good_at=_clean((view['state'] or {}).get('last_good_at'), 64) or None,
            state=_transition_state(event, healthy, open_id),
        )
        result = _ingest_result(
            observer, safe_source, normalized_state, healthy, normalized_at, received_at,
            observation_key, transition, view['incident'], dry_run=True, applied=False,
            duplicate=False, would_record=True)
        result['predicted_transition'] = event
        return result

    result = None
    try:
        with v.database('incidents') as db:
            db.executescript(SCHEMA)
            db.execute('BEGIN IMMEDIATE')
            existing = db.execute(
                'SELECT * FROM external_heartbeats WHERE observation_key=? LIMIT 1',
                (observation_key,)).fetchone()
            if existing:
                open_id = ''
                state_row = db.execute('SELECT * FROM check_state WHERE subject_key=?',
                                       (subject,)).fetchone()
                if state_row:
                    open_id = state_row['open_incident_id'] or ''
                incident = db.execute('SELECT * FROM incidents WHERE id=?', (open_id,)).fetchone() if open_id else None
                result = _ingest_result(
                    observer, existing['source'], _clean(existing['state'], 32) or normalized_state,
                    bool(existing['healthy'] in (1, True, '1')),
                    _clean(existing['observed_at'], 64) or normalized_at,
                    _clean(existing['received_at'], 64) or received_at, observation_key,
                    _observation_transition(dict(existing), dict(state_row) if state_row else None),
                    dict(incident) if incident else None,
                    dry_run=False, applied=False, duplicate=True, would_record=False)
            else:
                if observation_id:
                    other = db.execute(
                        'SELECT observation_key FROM external_heartbeats '
                        'WHERE observer=? AND observation_id=? LIMIT 1',
                        (observer, observation_id)).fetchone()
                    if other and str(other['observation_key']) != observation_key:
                        result = dict(
                            code='observation_conflict', http_status=409, applied=False,
                            accepted=False, dry_run=False, would_record=False,
                            duplicate=False, observer=observer,
                            observation_key=observation_key,
                            error='observation_id was already used for a different observation')
                if result is None:
                    state_row = db.execute('SELECT * FROM check_state WHERE subject_key=?',
                                           (subject,)).fetchone()
                    previous_good = state_row['last_good_at'] if state_row else None
                    if not previous_good:
                        previous = db.execute(
                            "SELECT observed_at FROM external_heartbeats "
                            "WHERE observer=? AND healthy=1 ORDER BY observed_epoch DESC LIMIT 1",
                            (observer,)).fetchone()
                        previous_good = previous['observed_at'] if previous else None
                    before_cursor = db.execute(
                        'SELECT COALESCE(MAX(cursor),0) FROM incident_events').fetchone()[0]
                    db.execute(
                        'INSERT INTO external_heartbeats (observation_key, observer, source, '
                        'state, healthy, observed_at, observed_epoch, sequence, observation_id, '
                        'received_at, transition, incident_id) '
                        'VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                        (observation_key, observer, safe_source, normalized_state,
                         1 if healthy else 0, normalized_at, epoch_at, sequence,
                         observation_id, received_at, '', None))
                    v.transition(db, '', KIND, subject, healthy, error=error,
                                 threshold=FAILURE_THRESHOLD, last_good_at=previous_good)
                    events = db.execute(
                        'SELECT * FROM incident_events WHERE cursor>? ORDER BY cursor',
                        (before_cursor,)).fetchall()
                    event = next((dict(row) for row in events
                                  if str(row['kind']) == KIND), None)
                    event_type = _clean((event or {}).get('event_type'), 32) or None
                    incident_id = _clean((event or {}).get('incident_id'), 64) or None
                    if event_type or incident_id:
                        db.execute(
                            'UPDATE external_heartbeats SET transition=?, incident_id=? '
                            'WHERE observation_key=?',
                            (event_type or '', incident_id, observation_key))
                    state_row = db.execute('SELECT * FROM check_state WHERE subject_key=?',
                                           (subject,)).fetchone()
                    open_id = (state_row['open_incident_id'] or '') if state_row else ''
                    incident_row = None
                    if open_id:
                        incident_row = db.execute('SELECT * FROM incidents WHERE id=?',
                                                  (open_id,)).fetchone()
                    elif event_type == 'recovery' and incident_id:
                        incident_row = db.execute('SELECT * FROM incidents WHERE id=?',
                                                  (incident_id,)).fetchone()
                    transition = dict(
                        event_type=event_type,
                        incident_id=incident_id,
                        failure_count=(state_row['consecutive_failures'] if state_row else 0),
                        last_good_at=_clean((state_row['last_good_at'] if state_row else None), 64) or None,
                        state=_transition_state(event_type, healthy, open_id),
                    )
                    result = _ingest_result(
                        observer, safe_source, normalized_state, healthy, normalized_at,
                        received_at, observation_key, transition,
                        dict(incident_row) if incident_row else None,
                        dry_run=False, applied=True, duplicate=False, would_record=False)
                    result['audit'] = dict(
                        action='ingest_gateway_heartbeat_observation', tier='operate',
                        outcome=event_type or normalized_state)
    except sqlite3.Error:
        raise b.BridgeError(STORE_UNAVAILABLE) from None
    if result is not None and result.get('applied'):
        try:
            w.record_audit('', 'ingest_gateway_heartbeat_observation', 'operate',
                           outcome=_clean(result['transition'].get('event_type'), 32)
                           or normalized_state, error=error)
        except (b.BridgeError, OSError):
            pass
    return result


def get_external_heartbeat_status(observer: str = '',
                                  stale_after_seconds: int = DEFAULT_STALE_AFTER_SECONDS) -> dict:
    """Report external heartbeat freshness, never treating silence as healthy."""
    stale_after_seconds = _validate_stale_after(stale_after_seconds)
    if not isinstance(observer, str):
        raise b.BridgeError('Invalid observer id')
    wanted = observer.strip()
    if wanted and not OBSERVER_RE.fullmatch(wanted):
        raise b.BridgeError('Invalid observer id')
    allowed = _policy_observers()
    if wanted and allowed is not None and wanted not in allowed:
        raise b.BridgeError('Policy denies access to this observer')
    view = _status_store(wanted)
    now_epoch = datetime.now(timezone.utc).timestamp()
    observers = []
    for row in view['observations']:
        name = _stored_observer(row.get('observer'))
        if not name:
            continue
        if allowed is not None and name not in allowed:
            continue
        state_row = view['states'].get(name) or {}
        failure_count = state_row.get('consecutive_failures')
        if type(failure_count) is not int or failure_count < 0:
            failure_count = 0
        last_good_at = _clean(state_row.get('last_good_at'), 64) or None
        open_id = _clean(state_row.get('open_incident_id'), 64)
        incident = view['incidents'].get(open_id) if open_id else None
        open_incident = _incident_view(incident) if incident and incident.get('state') == 'open' else None
        epoch = _stored_epoch(row)
        age = round(now_epoch - epoch, 3) if epoch is not None else None
        reported = _clean(row.get('state'), 32) or 'unknown'
        if epoch is None:
            status, healthy, stale, reason = 'unknown', None, True, UNREADABLE_REASON
        elif age > stale_after_seconds:
            status, healthy, stale, reason = 'unknown', None, True, STALE_REASON
        elif row.get('healthy') in (1, True, '1'):
            status, healthy, stale, reason = 'healthy', True, False, ''
        else:
            status, healthy, stale, reason = 'unhealthy', False, False, ''
        entry = dict(
            observer=name,
            source=_clean(row.get('source'), MAX_SOURCE_CHARS),
            status=status,
            healthy=healthy,
            last_reported_state=reported,
            last_observation_at=_clean(row.get('observed_at'), 64) or None,
            age_seconds=age,
            stale_after_seconds=stale_after_seconds,
            stale=stale,
            failure_count=failure_count,
            last_good_at=last_good_at,
            open_incident=open_incident,
            found=True,
            reason=reason,
            provenance=_provenance(view['available']),
        )
        if status == 'healthy' and not last_good_at:
            entry['last_good_at'] = entry['last_observation_at']
        observers.append(entry)
    if wanted and not any(entry['observer'] == wanted for entry in observers):
        observers.append(dict(
            observer=wanted,
            source='',
            status='unknown',
            healthy=None,
            last_reported_state='unknown',
            last_observation_at=None,
            age_seconds=None,
            stale_after_seconds=stale_after_seconds,
            stale=True,
            failure_count=0,
            last_good_at=None,
            open_incident=None,
            found=False,
            reason=NO_OBSERVATION_REASON if view['available'] else STORE_UNAVAILABLE,
            provenance=_provenance(view['available']),
        ))
    observers.sort(key=lambda entry: entry['observer'])
    result = dict(
        observers=observers,
        count=len(observers),
        observed_at=w.now(),
        stale_after_seconds=stale_after_seconds,
        store_available=view['available'],
        note='Silence is never reported as healthy',
    )
    if view['note']:
        result['store_note'] = view['note']
    if allowed is not None:
        result['policy_scope'] = 'observer_allowlist'
    return result
