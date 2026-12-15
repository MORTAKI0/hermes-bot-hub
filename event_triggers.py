"""Approved signed GitHub/GitLab event triggers for existing local jobs.

Event triggers bind one signed event source, an allowlisted repository/action
filter and a credential reference to an existing profile-scoped job. Configuration
defaults to a read-only preview. Simulation and ingestion previews never write,
audit, dispatch or deliver anything. Applying an ingestion atomically reserves the
event idempotency key before invoking the existing job-run path, so a replay never
dispatches twice. Raw payloads, signatures and secret values are never stored or
returned; the private SQLite store contains only references, hashes and bounded
redacted metadata.
"""
from contextlib import contextmanager
import hashlib
import hmac
import json
import math
import os
import re
import sqlite3
import stat
import unicodedata

import wave1 as w
import wave3

b = None

STORE_NAME = 'event_triggers.db'
SOURCES = ('github', 'gitlab')
SECRET_REF_RE = re.compile(r'(?:env|profile_env):([A-Z][A-Z0-9_]{1,63})\Z')
REPO_RE = re.compile(r'[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}\Z')
ACTION_RE = re.compile(r'[a-z0-9_.:-]{1,64}\Z')
JOB_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z')
DELIVERY_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,255}\Z')
HEX64_RE = re.compile(r'[0-9a-f]{64}\Z')
SIGNATURE_HEX_RE = re.compile(r'[0-9a-fA-F]{64}\Z')
REVISION_RE = re.compile(r'[0-9a-f]{64}\Z')

MAX_REPOSITORIES = 100
MAX_ACTIONS = 100
MAX_PAYLOAD_BYTES = 64 * 1024
MAX_JSON_DEPTH = 32
MAX_EVENT_TYPE_CHARS = 128
MAX_REVISION_CHARS = 128
MAX_TEXT = 200
MAX_ERROR_CHARS = 300
MAX_DELIVERIES = 50
MAX_TRIGGERS = 100
MIN_SECRET_LENGTH = 16

STORE_UNAVAILABLE = 'Event trigger store is unavailable'

TRIGGER_COLUMNS = frozenset({
    'bot', 'job_id', 'source', 'secret_ref', 'allowed_repositories',
    'allowed_actions', 'enabled', 'revision', 'created_at', 'updated_at',
})
DELIVERY_COLUMNS = frozenset({
    'bot', 'job_id', 'source', 'idempotency_key_hash', 'event_type',
    'repository', 'status', 'received_at', 'dispatched_at', 'error',
})

SCHEMA = '''
CREATE TABLE IF NOT EXISTS triggers (
    bot TEXT NOT NULL,
    job_id TEXT NOT NULL,
    source TEXT NOT NULL,
    secret_ref TEXT NOT NULL,
    allowed_repositories TEXT NOT NULL,
    allowed_actions TEXT NOT NULL,
    enabled INTEGER NOT NULL,
    revision TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (bot, job_id)
);
CREATE TABLE IF NOT EXISTS event_deliveries (
    bot TEXT NOT NULL,
    job_id TEXT NOT NULL,
    source TEXT NOT NULL,
    idempotency_key_hash TEXT NOT NULL,
    event_type TEXT NOT NULL DEFAULT '',
    repository TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    received_at TEXT NOT NULL,
    dispatched_at TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (bot, job_id, source, idempotency_key_hash)
);
CREATE INDEX IF NOT EXISTS event_deliveries_bot_received
    ON event_deliveries(bot, received_at);
'''


# --------------------------------------------------------------------------------------
# Input validation and safe text helpers
# --------------------------------------------------------------------------------------

def _has_forbidden_text(text):
    for char in text:
        if char in '\n\r\t':
            continue
        code = ord(char)
        if code < 32 or 127 <= code <= 159:
            return True
        if unicodedata.category(char) in ('Cs', 'Cf', 'Zl', 'Zp'):
            return True
    return False


def _valid_utf8(text):
    try:
        text.encode('utf-8')
    except UnicodeError:
        return False
    return True


def _clean_text(value, limit=MAX_TEXT):
    if value is None:
        return ''
    if not isinstance(value, str):
        try:
            value = str(value)
        except Exception:
            return ''
    try:
        if len(value) > max(limit * 8, 2048):
            value = value[:max(limit * 8, 2048)]
        cleaned = w.redact(value)
    except Exception:
        cleaned = ''
    out = []
    for char in cleaned:
        code = ord(char)
        if char in '\n\r\t':
            out.append(' ')
        elif code < 32 or 127 <= code <= 159:
            continue
        elif unicodedata.category(char) in ('Cs', 'Cf', 'Zl', 'Zp'):
            continue
        else:
            out.append(char)
    return ''.join(out).strip()[:limit]


def _redact_error(value, *extra_secrets):
    if isinstance(value, dict):
        try:
            value = json.dumps(w.redact(value), sort_keys=True, ensure_ascii=True)
        except Exception:
            value = ''
    try:
        text = w.redact(str(value or ''))
    except Exception:
        text = ''
    for secret in extra_secrets:
        if not isinstance(secret, str) or len(secret) < MIN_SECRET_LENGTH:
            continue
        variants = {secret, secret.strip()}
        try:
            variants.add(json.dumps(secret)[1:-1])
        except Exception:
            pass
        for candidate in sorted((item for item in variants if item), key=len, reverse=True):
            text = text.replace(candidate, '[REDACTED]')
    return _clean_text(text, MAX_ERROR_CHARS)


def _validate_bot_policy(bot, tier):
    candidate = bot.strip().lower() if isinstance(bot, str) else bot
    w.authorize(candidate, tier)
    name, home = b._profile_home(bot)
    return name, home


SOURCE_POLICY_KEYS = ('allowed_event_sources', 'event_sources', 'allowed_sources')


def _validate_source_list(values):
    if (not isinstance(values, list) or len(values) > 16
            or not all(isinstance(item, str) and item.strip().lower() in SOURCES
                       for item in values)):
        raise b.BridgeError('Invalid policy file; access denied')
    return {item.strip().lower() for item in values}


def _resolve_source_policy_value(bot, value):
    if isinstance(value, dict):
        for map_bot, mapped in value.items():
            if (not isinstance(map_bot, str)
                    or (map_bot != '*' and not b.PROFILE_ID.fullmatch(map_bot))):
                raise b.BridgeError('Invalid policy file; access denied')
            _validate_source_list(mapped)
        if bot in value:
            value = value[bot]
        elif '*' in value:
            value = value['*']
        else:
            return set()
    return _validate_source_list(value)


def _enforce_source_policy(bot, source):
    policy = w.policy()
    if policy is None:
        return
    bots = policy.get('bots', {})
    if not isinstance(bots, dict):
        raise b.BridgeError('Invalid policy file; access denied')
    entry = bots.get(bot, {})
    if not isinstance(entry, dict):
        raise b.BridgeError('Invalid policy file; access denied')
    restrictions = []
    for key in SOURCE_POLICY_KEYS:
        if key in policy:
            restrictions.append(
                _resolve_source_policy_value(bot, policy[key]))
        if key in entry:
            restrictions.append(_validate_source_list(entry[key]))
    if not restrictions:
        return
    allowed = set(restrictions[0])
    for restriction in restrictions[1:]:
        allowed &= restriction
    if source not in allowed:
        raise b.BridgeError('Policy denies this event source')


def _validate_source(source):
    if not isinstance(source, str):
        raise b.BridgeError('source must be a string')
    text = source.strip().lower()
    if text not in SOURCES:
        raise b.BridgeError("source must be 'github' or 'gitlab'")
    return text


def _validate_job_id(job_id):
    if not isinstance(job_id, str) or not JOB_ID_RE.fullmatch(job_id):
        raise b.BridgeError('Invalid job_id')
    return job_id


def _validate_secret_ref(secret_ref):
    if not isinstance(secret_ref, str) or not SECRET_REF_RE.fullmatch(secret_ref):
        raise b.BridgeError(
            'Invalid secret_ref: use a credential reference such as env:VAR or '
            'profile_env:VAR; raw secret values are not accepted')
    return secret_ref


def _validate_expected_revision(expected_revision):
    if (not isinstance(expected_revision, str) or len(expected_revision) > MAX_REVISION_CHARS
            or not _valid_utf8(expected_revision) or _has_forbidden_text(expected_revision)):
        raise b.BridgeError('expected_revision must be a string of at most 128 characters')
    return expected_revision


def _validate_event_type(event_type):
    if event_type is None:
        return ''
    if (not isinstance(event_type, str) or len(event_type) > MAX_EVENT_TYPE_CHARS
            or not _valid_utf8(event_type) or _has_forbidden_text(event_type)):
        raise b.BridgeError('event_type must be a safe string of at most 128 characters')
    return event_type


def _validate_delivery_id(delivery_id):
    if delivery_id is None:
        return ''
    if not isinstance(delivery_id, str):
        raise b.BridgeError('Invalid delivery_id')
    if delivery_id == '':
        return ''
    if not DELIVERY_ID_RE.fullmatch(delivery_id):
        raise b.BridgeError('Invalid delivery_id')
    return delivery_id


def _validate_repositories(repositories):
    if not isinstance(repositories, list) or not 1 <= len(repositories) <= MAX_REPOSITORIES:
        raise b.BridgeError('allowed_repositories must be a nonempty list of at most 100 repositories')
    seen = set()
    cleaned = []
    for item in repositories:
        if not isinstance(item, str) or not REPO_RE.fullmatch(item):
            raise b.BridgeError('Invalid allowed_repositories entry: expected owner/repository')
        owner, name = item.split('/', 1)
        if owner in ('.', '..') or name in ('.', '..'):
            raise b.BridgeError('Invalid allowed_repositories entry: expected owner/repository')
        folded = item.casefold()
        if folded in seen:
            continue
        seen.add(folded)
        cleaned.append(item)
    if not cleaned:
        raise b.BridgeError('allowed_repositories must contain at least one repository')
    return cleaned


def _validate_actions(actions):
    if not isinstance(actions, list) or not 1 <= len(actions) <= MAX_ACTIONS:
        raise b.BridgeError('allowed_actions must be a nonempty list of at most 100 actions')
    seen = set()
    cleaned = []
    for item in actions:
        if not isinstance(item, str):
            raise b.BridgeError('Invalid allowed_actions entry')
        folded = item.casefold()
        if not ACTION_RE.fullmatch(folded):
            raise b.BridgeError('Invalid allowed_actions entry: expected an action/event token')
        if folded in seen:
            continue
        seen.add(folded)
        cleaned.append(folded)
    if not cleaned:
        raise b.BridgeError('allowed_actions must contain at least one action')
    return cleaned


def _validate_payload(payload):
    if not isinstance(payload, dict):
        raise b.BridgeError('payload must be a JSON object')

    def check(value, depth):
        if depth > MAX_JSON_DEPTH:
            raise b.BridgeError('Invalid payload: nesting is too deep')
        if value is None or type(value) is bool or type(value) is int:
            return
        if type(value) is float:
            if not math.isfinite(value):
                raise b.BridgeError('Invalid payload: non-finite number')
            return
        if type(value) is str:
            if len(value) > MAX_PAYLOAD_BYTES or not _valid_utf8(value) or _has_forbidden_text(value):
                raise b.BridgeError('Invalid payload: string is too large or contains unsafe controls')
            return
        if type(value) is list:
            for item in value:
                check(item, depth + 1)
            return
        if type(value) is dict:
            for key, item in value.items():
                if type(key) is not str:
                    raise b.BridgeError('Invalid payload: keys must be strings')
                if len(key) > 1024 or not _valid_utf8(key) or _has_forbidden_text(key):
                    raise b.BridgeError('Invalid payload: unsafe key')
                check(item, depth + 1)
            return
        raise b.BridgeError('Invalid payload: must contain only JSON values')

    try:
        check(payload, 0)
        canonical = json.dumps(
            payload, sort_keys=True, separators=(',', ':'), ensure_ascii=False,
            allow_nan=False,
        )
        encoded = canonical.encode('utf-8')
    except b.BridgeError:
        raise
    except (TypeError, ValueError, OverflowError, RecursionError, UnicodeError):
        raise b.BridgeError('Invalid payload: must be a finite JSON object') from None
    if len(encoded) > MAX_PAYLOAD_BYTES:
        raise b.BridgeError('Invalid payload: exceeds 64 KiB')
    return canonical, encoded


def canonical_payload(payload):
    """Return the canonical UTF-8 JSON string signed by event sources."""
    canonical, _ = _validate_payload(payload)
    return canonical


def signature_for(secret, payload, source='github'):
    """Return a GitHub/GitLab-style sha256 signature for a payload (test support)."""
    if not isinstance(secret, str) or len(secret.strip()) < MIN_SECRET_LENGTH:
        raise b.BridgeError('Event trigger secret is missing or too weak')
    if source not in SOURCES:
        raise b.BridgeError("source must be 'github' or 'gitlab'")
    _, encoded = _validate_payload(payload)
    digest = hmac.new(secret.strip().encode('utf-8'), encoded, hashlib.sha256).hexdigest()
    return 'sha256=' + digest


def _verify_signature(source, canonical_bytes, secret, signature):
    if not isinstance(signature, str) or not signature or len(signature) > 512:
        return False
    if not _valid_utf8(signature):
        return False
    provided = signature.strip()
    if not provided:
        return False
    expected_hex = None
    if source == 'github':
        if not provided.startswith('sha256='):
            return False
        candidate = provided[7:]
        if not SIGNATURE_HEX_RE.fullmatch(candidate):
            return False
        expected_hex = hmac.new(
            secret.encode('utf-8'), canonical_bytes, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected_hex, candidate.lower())
    if provided.startswith('sha256='):
        candidate = provided[7:]
        if not SIGNATURE_HEX_RE.fullmatch(candidate):
            return False
        expected_hex = hmac.new(
            secret.encode('utf-8'), canonical_bytes, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected_hex, candidate.lower())
    try:
        return hmac.compare_digest(secret, provided)
    except TypeError:
        return False


# --------------------------------------------------------------------------------------
# Private SQLite store trust and access
# --------------------------------------------------------------------------------------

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
            raise b.BridgeError('Cannot create private event trigger directory') from None
    except OSError:
        raise b.BridgeError('Cannot inspect private event trigger directory') from None
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid()):
        raise b.BridgeError('Refusing private event trigger directory: untrusted directory')
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise b.BridgeError('Refusing private event trigger directory: untrusted directory')
    return base


def _check_sidecars(path):
    for suffix in ('-wal', '-shm', '-journal'):
        sidecar = str(path) + suffix
        try:
            side = os.lstat(sidecar)
        except FileNotFoundError:
            continue
        except OSError:
            raise b.BridgeError('Refusing event trigger store: untrusted file') from None
        if (stat.S_ISLNK(side.st_mode) or not stat.S_ISREG(side.st_mode)
                or side.st_uid != os.getuid() or side.st_nlink != 1
                or stat.S_IMODE(side.st_mode) & 0o077):
            raise b.BridgeError('Refusing event trigger store: untrusted file')


def _trusted_store_path(base):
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
                raise b.BridgeError('Refusing event trigger store: untrusted file') from None
            raise b.BridgeError('Refusing event trigger store: untrusted file')
        return path, None
    except OSError:
        raise b.BridgeError('Cannot inspect event trigger store') from None
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid() or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) & 0o077):
        raise b.BridgeError('Refusing event trigger store: untrusted file')
    _check_sidecars(path)
    return path, info


def _table_columns(db, table):
    entry = db.execute(
        "SELECT type FROM sqlite_master WHERE name=?", (table,)).fetchone()
    if entry is None:
        return None
    if str(entry[0]) != 'table':
        return set()
    return {str(row[1]) for row in db.execute(
        'PRAGMA table_info(' + table + ')').fetchall()}


def _has_write_conflicts(db):
    entry = db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='trigger' AND tbl_name IN "
        "('triggers','event_deliveries') LIMIT 1").fetchone()
    return entry is not None


def _read_schema_ok(db):
    present = []
    for table, required in (('triggers', TRIGGER_COLUMNS),
                            ('event_deliveries', DELIVERY_COLUMNS)):
        columns = _table_columns(db, table)
        if columns is None:
            present.append(False)
            continue
        if not required <= columns:
            return False
        present.append(True)
    if len(set(present)) != 1:
        return False
    return not _has_write_conflicts(db)


def _validate_write_schema(db):
    for table, required in (('triggers', TRIGGER_COLUMNS),
                            ('event_deliveries', DELIVERY_COLUMNS)):
        columns = _table_columns(db, table)
        if columns is None or not required <= columns or _has_write_conflicts(db):
            raise b.BridgeError(STORE_UNAVAILABLE)


@contextmanager
def _write_db():
    base = _trusted_base(create=True)
    path, existing = _trusted_store_path(base)
    if existing is not None:
        try:
            with b._read_sqlite(path, allow_closed_wal=True) as db:
                if not _read_schema_ok(db):
                    raise b.BridgeError(STORE_UNAVAILABLE)
                triggers_table = _table_columns(db, 'triggers')
                deliveries_table = _table_columns(db, 'event_deliveries')
                if (triggers_table is None) != (deliveries_table is None):
                    raise b.BridgeError(STORE_UNAVAILABLE)
                if triggers_table is None:
                    other = db.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' LIMIT 1").fetchone()
                    if other is not None:
                        raise b.BridgeError(STORE_UNAVAILABLE)
        except b.BridgeError:
            raise
        except (sqlite3.Error, ValueError, TypeError, KeyError, OSError):
            raise b.BridgeError(STORE_UNAVAILABLE) from None
    try:
        fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    except OSError:
        raise b.BridgeError('Cannot open event trigger store') from None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1):
            raise b.BridgeError('Refusing event trigger store: untrusted file')
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            raise b.BridgeError('Refusing event trigger store: untrusted file') from None
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) & 0o077):
            raise b.BridgeError('Refusing event trigger store: untrusted file')
    finally:
        os.close(fd)
    try:
        db = sqlite3.connect(str(path), timeout=10)
    except sqlite3.Error:
        raise b.BridgeError(STORE_UNAVAILABLE) from None
    try:
        after = path.lstat()
        if ((after.st_dev, after.st_ino) != (info.st_dev, info.st_ino)
                or not stat.S_ISREG(after.st_mode)
                or after.st_uid != os.getuid() or after.st_nlink != 1):
            raise b.BridgeError('Refusing event trigger store: untrusted file')
    except OSError:
        db.close()
        raise b.BridgeError('Refusing event trigger store: untrusted file') from None
    except BaseException:
        db.close()
        raise
    db.row_factory = sqlite3.Row
    try:
        try:
            db.executescript(SCHEMA)
        except sqlite3.Error:
            raise b.BridgeError('Event trigger store schema is unavailable') from None
        _validate_write_schema(db)
        yield db
    finally:
        db.close()


def _trigger_revision(bot, job_id, source, secret_ref, repositories, actions, enabled):
    canonical = json.dumps(dict(
        bot=bot,
        job_id=job_id,
        source=source,
        secret_ref=secret_ref,
        allowed_repositories=list(repositories),
        allowed_actions=list(actions),
        enabled=bool(enabled),
    ), sort_keys=True, separators=(',', ':'), ensure_ascii=True)
    return hashlib.sha256(canonical.encode('utf-8')).hexdigest()


def _trusted_time(value):
    if (not isinstance(value, str) or not 1 <= len(value) <= 64
            or not _valid_utf8(value) or _has_forbidden_text(value)):
        raise b.BridgeError(STORE_UNAVAILABLE)
    return value


def _trigger_from_row(row):
    if row is None:
        return None
    try:
        data = dict(row)
    except (TypeError, ValueError):
        raise b.BridgeError(STORE_UNAVAILABLE) from None
    bot = data.get('bot')
    job_id = data.get('job_id')
    source = data.get('source')
    secret_ref = data.get('secret_ref')
    if (not isinstance(bot, str) or not b.PROFILE_ID.fullmatch(bot)
            or not isinstance(job_id, str) or not JOB_ID_RE.fullmatch(job_id)
            or source not in SOURCES
            or not isinstance(secret_ref, str) or not SECRET_REF_RE.fullmatch(secret_ref)):
        raise b.BridgeError(STORE_UNAVAILABLE)
    try:
        raw_repos = json.loads(data.get('allowed_repositories'))
        raw_actions = json.loads(data.get('allowed_actions'))
    except (TypeError, ValueError, RecursionError):
        raise b.BridgeError(STORE_UNAVAILABLE) from None
    try:
        repositories = _validate_repositories(raw_repos)
        actions = _validate_actions(raw_actions)
    except b.BridgeError:
        raise b.BridgeError(STORE_UNAVAILABLE) from None
    enabled = data.get('enabled')
    if type(enabled) is not int or enabled not in (0, 1):
        raise b.BridgeError(STORE_UNAVAILABLE)
    revision = data.get('revision')
    if not isinstance(revision, str) or not REVISION_RE.fullmatch(revision):
        raise b.BridgeError(STORE_UNAVAILABLE)
    expected_revision = _trigger_revision(
        bot, job_id, source, secret_ref, repositories, actions, bool(enabled))
    if revision != expected_revision:
        raise b.BridgeError(STORE_UNAVAILABLE)
    created_at = _trusted_time(data.get('created_at'))
    updated_at = _trusted_time(data.get('updated_at'))
    return dict(
        bot=bot,
        job_id=job_id,
        source=source,
        secret_ref=secret_ref,
        allowed_repositories=repositories,
        allowed_actions=actions,
        enabled=bool(enabled),
        revision=revision,
        created_at=created_at,
        updated_at=updated_at,
    )


def _public_trigger(trigger):
    if trigger is None:
        return None
    return dict(
        bot=trigger['bot'],
        job_id=trigger['job_id'],
        source=trigger['source'],
        secret_ref=trigger['secret_ref'],
        allowed_repositories=list(trigger['allowed_repositories']),
        allowed_actions=list(trigger['allowed_actions']),
        enabled=bool(trigger['enabled']),
        revision=trigger['revision'],
        created_at=trigger['created_at'],
        updated_at=trigger['updated_at'],
    )


def _read_trigger(bot, job_id):
    base = _trusted_base(create=False)
    if base is None:
        return None
    path, info = _trusted_store_path(base)
    if info is None:
        return None
    try:
        with b._read_sqlite(path, allow_closed_wal=True) as db:
            if not _read_schema_ok(db):
                raise b.BridgeError(STORE_UNAVAILABLE)
            if _table_columns(db, 'triggers') is None:
                return None
            row = db.execute(
                'SELECT * FROM triggers WHERE bot=? AND job_id=? LIMIT 1',
                (bot, job_id)).fetchone()
            return _trigger_from_row(row)
    except b.BridgeError:
        raise
    except (sqlite3.Error, ValueError, TypeError, KeyError, OSError):
        raise b.BridgeError(STORE_UNAVAILABLE) from None


def _read_duplicate(bot, job_id, source, key_hash):
    base = _trusted_base(create=False)
    if base is None:
        return False
    path, info = _trusted_store_path(base)
    if info is None:
        return False
    try:
        with b._read_sqlite(path, allow_closed_wal=True) as db:
            if not _read_schema_ok(db):
                raise b.BridgeError(STORE_UNAVAILABLE)
            if _table_columns(db, 'event_deliveries') is None:
                return False
            row = db.execute(
                'SELECT 1 FROM event_deliveries WHERE bot=? AND job_id=? '
                'AND source=? AND idempotency_key_hash=? LIMIT 1',
                (bot, job_id, source, key_hash)).fetchone()
            return row is not None
    except b.BridgeError:
        raise
    except (sqlite3.Error, ValueError, TypeError, KeyError, OSError):
        raise b.BridgeError(STORE_UNAVAILABLE) from None


# --------------------------------------------------------------------------------------
# Secret resolution (reference only; values are never stored or returned)
# --------------------------------------------------------------------------------------

def _usable_secret(value):
    if not isinstance(value, str):
        return None
    text = value.strip()
    if len(text) < MIN_SECRET_LENGTH or not _valid_utf8(text):
        return None
    return text


def _resolve_secret(home, secret_ref):
    kind, var = secret_ref.split(':', 1)
    try:
        if kind == 'env':
            value = os.environ.get(var)
        else:
            try:
                env = b._read_env_vars(home)
            except (b.BridgeError, OSError):
                return None
            value = env.get(var) if isinstance(env, dict) else None
    except Exception:
        return None
    return _usable_secret(value)


# --------------------------------------------------------------------------------------
# Event extraction, signature verification, filters and deduplication
# --------------------------------------------------------------------------------------

def _derive_repository(source, payload):
    repo = payload.get('repository')
    if isinstance(repo, dict):
        if source == 'github':
            candidate = repo.get('full_name')
        else:
            candidate = repo.get('path_with_namespace') or repo.get('full_name')
        if isinstance(candidate, str):
            return candidate
    elif isinstance(repo, str):
        return repo
    if source == 'gitlab':
        project = payload.get('project')
        if isinstance(project, dict):
            candidate = project.get('path_with_namespace') or project.get('full_name')
            if isinstance(candidate, str):
                return candidate
        elif isinstance(project, str):
            return project
    return ''


def _derive_event(payload, event_type):
    # Prefer signed payload tokens for allowlist filtering. Caller-supplied
    # event_type metadata is only a fallback when the signed payload has none,
    # so unsigned metadata cannot satisfy an action filter for another action.
    for key in ('action', 'object_kind', 'event', 'event_type'):
        value = payload.get(key)
        if isinstance(value, str) and value:
            return value
    if event_type:
        return event_type
    return ''


def _signature_scheme(source):
    if source == 'github':
        return (
            'github: HMAC-SHA256 over the canonical UTF-8 JSON payload '
            '(sort_keys, compact separators), sent as sha256=<hex> in the '
            'X-Hub-Signature-256 style signature header')
    return (
        'gitlab: HMAC-SHA256 over the canonical UTF-8 JSON payload as '
        'sha256=<hex>, or constant-time comparison of the raw X-Gitlab-Token secret token')


def _filter_summary(repositories, actions):
    return dict(
        allowed_repositories=list(repositories),
        allowed_actions=list(actions),
        repository_count=len(repositories),
        action_count=len(actions),
        repository_matching='casefold_exact',
        action_matching='casefold_exact',
        filter_mode='all_configured_filters_required',
    )


def _event_result(bot, job_id, source, *, signature_valid=False, accepted=False,
                  matched=False, duplicate=False, would_dispatch=False, enabled=False,
                  repository='', event_type='', fingerprint='', reason='', status='rejected',
                  code='', error=''):
    result = dict(
        bot=bot,
        job_id=job_id,
        source=source,
        signature_valid=bool(signature_valid),
        accepted=bool(accepted),
        matched=bool(matched),
        duplicate=bool(duplicate),
        would_dispatch=bool(would_dispatch),
        enabled=bool(enabled),
        repository=repository,
        event_type=event_type,
        idempotency_key_fingerprint=fingerprint,
        reason=reason,
        status=status,
        delivery_attempted=False,
        dispatch_attempted=False,
        observed_at=w.now(),
    )
    if code:
        result['code'] = code
    if error:
        result['error'] = error
    return result


def _ascii_lower(value):
    if not isinstance(value, str) or not value.isascii():
        return None
    return value.lower()


def _idempotency_key_hash(bot, job_id, source, canonical_bytes, delivery_id):
    if delivery_id:
        material = ['delivery_id', bot, job_id, source, delivery_id]
    else:
        material = [
            'payload', bot, job_id, source,
            hashlib.sha256(canonical_bytes).hexdigest(),
        ]
    encoded = json.dumps(
        material, separators=(',', ':'), ensure_ascii=True,
    ).encode('utf-8')
    return hashlib.sha256(encoded).hexdigest()


def _evaluate_event(bot, home, job_id, source, payload, canonical_bytes, signature,
                    event_type, delivery_id):
    try:
        trigger = _read_trigger(bot, job_id)
    except b.BridgeError:
        raise
    if trigger is None:
        result = _event_result(
            bot, job_id, source, reason='event_trigger_not_found',
            code='event_trigger_not_found', error='Event trigger not found')
        return result, None
    if source != trigger['source']:
        result = _event_result(
            bot, job_id, source, reason='source_mismatch',
            code='source_mismatch', error='Event source does not match the configured trigger source')
        return result, None
    secret = _resolve_secret(home, trigger['secret_ref'])
    if secret is None:
        result = _event_result(
            bot, job_id, source, reason='signature_secret_unavailable')
        return result, dict(trigger=trigger)
    if not _verify_signature(source, canonical_bytes, secret, signature):
        result = _event_result(bot, job_id, source, reason='invalid_signature')
        return result, dict(trigger=trigger)
    repository = _derive_repository(source, payload)
    event_name = _derive_event(payload, event_type)
    safe_repository = _clean_text(repository, MAX_TEXT)
    safe_event = _clean_text(event_type or event_name, MAX_EVENT_TYPE_CHARS)
    allowed_repos = {item.casefold() for item in trigger['allowed_repositories']}
    repo_key = _ascii_lower(repository)
    if (repo_key is None or not REPO_RE.fullmatch(repository)
            or repo_key not in allowed_repos):
        result = _event_result(
            bot, job_id, source, signature_valid=True, accepted=True, matched=False,
            enabled=trigger['enabled'], repository=safe_repository,
            event_type=safe_event, reason='repository_not_allowed', status='filtered_out')
        return result, dict(trigger=trigger)
    allowed_actions = {item.casefold() for item in trigger['allowed_actions']}
    action_key = _ascii_lower(event_name)
    if (action_key is None or len(event_name) > 64
            or not ACTION_RE.fullmatch(action_key)
            or action_key not in allowed_actions):
        result = _event_result(
            bot, job_id, source, signature_valid=True, accepted=True, matched=False,
            enabled=trigger['enabled'], repository=safe_repository,
            event_type=safe_event, reason='action_not_allowed', status='filtered_out')
        return result, dict(trigger=trigger)
    key_hash = _idempotency_key_hash(
        bot, job_id, source, canonical_bytes, delivery_id)
    fingerprint = key_hash[:16]
    duplicate = _read_duplicate(bot, job_id, source, key_hash)
    context = dict(trigger=trigger, key_hash=key_hash, repository=safe_repository,
                   event_type=safe_event, fingerprint=fingerprint, secret=secret)
    if duplicate:
        result = _event_result(
            bot, job_id, source, signature_valid=True, accepted=True, matched=True,
            duplicate=True, would_dispatch=False, enabled=trigger['enabled'],
            repository=safe_repository, event_type=safe_event, fingerprint=fingerprint,
            reason='duplicate_event', status='duplicate')
        return result, context
    if not trigger['enabled']:
        result = _event_result(
            bot, job_id, source, signature_valid=True, accepted=True, matched=True,
            duplicate=False, would_dispatch=False, enabled=False,
            repository=safe_repository, event_type=safe_event, fingerprint=fingerprint,
            reason='trigger_disabled', status='disabled')
        return result, context
    result = _event_result(
        bot, job_id, source, signature_valid=True, accepted=True, matched=True,
        duplicate=False, would_dispatch=True, enabled=True,
        repository=safe_repository, event_type=safe_event, fingerprint=fingerprint,
        reason='matched', status='planned')
    return result, context


# --------------------------------------------------------------------------------------
# MCP tools
# --------------------------------------------------------------------------------------

def configure_event_trigger(bot: str, job_id: str, source: str, secret_ref: str,
                            allowed_repositories: list[str], allowed_actions: list[str],
                            enabled: bool = True, expected_revision: str = '',
                            dry_run: bool = True) -> dict:
    """Preview or apply an approved signed event trigger for an existing local job."""
    name, home = _validate_bot_policy(bot, 'operate')
    if type(dry_run) is not bool:
        raise b.BridgeError('dry_run must be a boolean')
    if type(enabled) is not bool:
        raise b.BridgeError('enabled must be a boolean')
    job_id = _validate_job_id(job_id)
    source = _validate_source(source)
    _enforce_source_policy(name, source)
    secret_ref = _validate_secret_ref(secret_ref)
    repositories = _validate_repositories(allowed_repositories)
    actions = _validate_actions(allowed_actions)
    expected_revision = _validate_expected_revision(expected_revision)

    jobs = w.jobs_raw(home)
    job = next((item for item in jobs if isinstance(item, dict) and item.get('id') == job_id), None)
    if job is None:
        return dict(
            bot=name,
            job_id=job_id,
            code='job_not_found',
            error='Job not found',
            applied=False,
            dry_run=dry_run,
            observed_at=w.now(),
        )
    job_summary = dict(id=job_id, name=_clean_text(job.get('name'), MAX_TEXT))

    target_revision = _trigger_revision(
        name, job_id, source, secret_ref, repositories, actions, enabled)
    before = _read_trigger(name, job_id)
    before_revision = before['revision'] if before else ''
    conflict = bool(expected_revision and expected_revision != before_revision)
    before_public = _public_trigger(before)
    target_config = dict(
        bot=name,
        job_id=job_id,
        source=source,
        secret_ref=secret_ref,
        allowed_repositories=list(repositories),
        allowed_actions=list(actions),
        enabled=enabled,
        revision=target_revision,
        created_at=before['created_at'] if before else '',
        updated_at=before['updated_at'] if before else '',
    )
    warnings = []
    if not enabled:
        warnings.append('Trigger is disabled; matching events are accepted but will not dispatch.')
    result = dict(
        bot=name,
        job_id=job_id,
        job=job_summary,
        source=source,
        secret_ref=secret_ref,
        allowed_repositories=list(repositories),
        allowed_actions=list(actions),
        enabled=enabled,
        before=before_public,
        after=target_config,
        trigger=dict(before=before_public, after=target_config),
        previous_revision=before_revision,
        before_revision=before_revision,
        revision=before_revision,
        target_revision=target_revision,
        revision_conflict=conflict,
        applied=False,
        dry_run=dry_run,
        signature_scheme=_signature_scheme(source),
        filter_summary=_filter_summary(repositories, actions),
        warnings=warnings,
        observed_at=w.now(),
    )
    if dry_run:
        if conflict:
            result['error'] = 'Event trigger changed; refresh the revision before retrying'
        return result

    if conflict:
        result.update(
            code='revision_conflict',
            error='Event trigger changed; refresh the revision before retrying',
            applied=False,
            observed_at=w.now(),
        )
        return result

    stamp = w.now()
    with _write_db() as db:
        db.execute('BEGIN IMMEDIATE')
        try:
            row = db.execute(
                'SELECT * FROM triggers WHERE bot=? AND job_id=? LIMIT 1',
                (name, job_id)).fetchone()
            current = _trigger_from_row(row)
            current_revision = current['revision'] if current else ''
            if expected_revision and expected_revision != current_revision:
                db.rollback()
                result.update(
                    before=_public_trigger(current),
                    trigger=dict(before=_public_trigger(current), after=target_config),
                    previous_revision=current_revision,
                    before_revision=current_revision,
                    revision=current_revision,
                    revision_conflict=True,
                    code='revision_conflict',
                    error='Event trigger changed; refresh the revision before retrying',
                    applied=False,
                    observed_at=w.now(),
                )
                return result
            created_at = current['created_at'] if current else stamp
            db.execute(
                'INSERT INTO triggers (bot, job_id, source, secret_ref, '
                'allowed_repositories, allowed_actions, enabled, revision, '
                'created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?) '
                'ON CONFLICT(bot, job_id) DO UPDATE SET '
                'source=excluded.source, secret_ref=excluded.secret_ref, '
                'allowed_repositories=excluded.allowed_repositories, '
                'allowed_actions=excluded.allowed_actions, enabled=excluded.enabled, '
                'revision=excluded.revision, updated_at=excluded.updated_at',
                (name, job_id, source, secret_ref,
                 json.dumps(repositories, separators=(',', ':')),
                 json.dumps(actions, separators=(',', ':')),
                 1 if enabled else 0, target_revision, created_at, stamp))
            db.commit()
        except BaseException:
            try:
                db.rollback()
            except Exception:
                pass
            raise
    previous_public = _public_trigger(current) if current else None
    after_public = dict(
        bot=name,
        job_id=job_id,
        source=source,
        secret_ref=secret_ref,
        allowed_repositories=list(repositories),
        allowed_actions=list(actions),
        enabled=enabled,
        revision=target_revision,
        created_at=created_at,
        updated_at=stamp,
    )
    outcomes = dict(
        action='configure_event_trigger',
        tier='operate',
        outcome='success',
        revision=target_revision,
        before_hash=current_revision,
        after_hash=target_revision,
    )
    try:
        w.record_audit(
            name, 'configure_event_trigger', 'operate',
            revision=target_revision,
            before_hash=current_revision,
            after_hash=target_revision,
            outcome='success',
        )
    except (b.BridgeError, OSError):
        outcomes['recorded'] = False
    else:
        outcomes['recorded'] = True
    outcomes['recorded_at'] = w.now()
    result.update(
        before=previous_public,
        after=after_public,
        trigger=dict(before=previous_public, after=after_public),
        previous_revision=current_revision,
        before_revision=current_revision,
        revision=target_revision,
        target_revision=target_revision,
        revision_conflict=False,
        applied=True,
        dry_run=False,
        audit=outcomes,
        observed_at=w.now(),
    )
    return result


def _simulate_common(bot, job_id, source, payload, signature, event_type, delivery_id):
    name, home = _validate_bot_policy(bot, 'read')
    source = _validate_source(source)
    _enforce_source_policy(name, source)
    job_id = _validate_job_id(job_id)
    event_type = _validate_event_type(event_type)
    delivery_id = _validate_delivery_id(delivery_id)
    _, canonical_bytes = _validate_payload(payload)
    result, context = _evaluate_event(
        name, home, job_id, source, payload, canonical_bytes, signature,
        event_type, delivery_id)
    result['read_only'] = True
    result['delivery_attempted'] = False
    result['dispatch_attempted'] = False
    return result, context


def simulate_event_trigger(bot: str, job_id: str, source: str, payload: dict,
                           signature: str, event_type: str = '',
                           delivery_id: str = '') -> dict:
    """Verify and simulate one signed event without writing, auditing or dispatching."""
    result, _context = _simulate_common(
        bot, job_id, source, payload, signature, event_type, delivery_id)
    return result


async def ingest_event_trigger(bot: str, job_id: str, source: str, payload: dict,
                               signature: str, event_type: str = '',
                               delivery_id: str = '', dry_run: bool = True) -> dict:
    """Preview or apply one signed event: reserve deduplication then run the job."""
    if type(dry_run) is not bool:
        raise b.BridgeError('dry_run must be a boolean')
    name, home = _validate_bot_policy(bot, 'operate')
    source = _validate_source(source)
    _enforce_source_policy(name, source)
    job_id = _validate_job_id(job_id)
    event_type = _validate_event_type(event_type)
    delivery_id = _validate_delivery_id(delivery_id)
    _, canonical_bytes = _validate_payload(payload)
    result, context = _evaluate_event(
        name, home, job_id, source, payload, canonical_bytes, signature,
        event_type, delivery_id)
    result.update(
        dry_run=dry_run,
        applied=False,
        dispatched=False,
        delivery_attempted=False,
        dispatch_attempted=False,
        read_only=dry_run,
    )
    if dry_run:
        return result
    if not result['signature_valid'] or not result['accepted'] or not result['matched']:
        return result
    if result['duplicate']:
        result['status'] = 'duplicate'
        result['applied'] = False
        return result
    if not result['enabled']:
        result['status'] = 'disabled'
        return result
    if not context:
        result['status'] = 'rejected'
        return result
    trigger = context['trigger']
    key_hash = context['key_hash']
    received_at = w.now()
    try:
        with _write_db() as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                row = db.execute(
                    'SELECT * FROM triggers WHERE bot=? AND job_id=? LIMIT 1',
                    (name, job_id)).fetchone()
                current = _trigger_from_row(row)
                if current is None or current['revision'] != trigger['revision']:
                    db.rollback()
                    result.update(
                        signature_valid=False,
                        accepted=False,
                        matched=False,
                        duplicate=False,
                        would_dispatch=False,
                        enabled=bool(current['enabled']) if current else False,
                        dispatched=False,
                        applied=False,
                        status='rejected',
                        reason=('event_trigger_not_found' if current is None
                                else 'trigger_changed'),
                        code=('event_trigger_not_found' if current is None
                              else 'trigger_changed'),
                        error=('Event trigger not found' if current is None
                               else 'Event trigger changed before ingestion; refresh the configuration and retry'),
                        read_only=False,
                        observed_at=w.now(),
                    )
                    return result
                existing = db.execute(
                    'SELECT 1 FROM event_deliveries WHERE bot=? AND job_id=? '
                    'AND source=? AND idempotency_key_hash=? LIMIT 1',
                    (name, job_id, source, key_hash)).fetchone()
                if existing is not None:
                    db.rollback()
                    result.update(
                        duplicate=True,
                        would_dispatch=False,
                        matched=True,
                        accepted=True,
                        signature_valid=True,
                        dispatched=False,
                        applied=False,
                        status='duplicate',
                        reason='duplicate_event',
                        read_only=False,
                        observed_at=w.now(),
                    )
                    return result
                db.execute(
                    'INSERT INTO event_deliveries (bot, job_id, source, '
                    'idempotency_key_hash, event_type, repository, status, '
                    'received_at, dispatched_at, error) VALUES (?,?,?,?,?,?,?,?,?,?)',
                    (name, job_id, source, key_hash, context['event_type'],
                     context['repository'], 'dispatching', received_at, '', ''))
                db.commit()
            except BaseException:
                try:
                    db.rollback()
                except Exception:
                    pass
                raise
    except sqlite3.IntegrityError:
        result.update(
            duplicate=True,
            would_dispatch=False,
            matched=True,
            accepted=True,
            signature_valid=True,
            dispatched=False,
            applied=False,
            status='duplicate',
            reason='duplicate_event',
            read_only=False,
            observed_at=w.now(),
        )
        return result

    status = 'dispatch_failed'
    dispatched = False
    error_text = ''
    reason = 'dispatch_failed'
    try:
        dispatch_result = await wave3.run_bot_job(name, job_id, dry_run=False)
        if not isinstance(dispatch_result, dict):
            dispatch_result = {'error': 'Job dispatch returned an unexpected response'}
        if dispatch_result.get('error') or dispatch_result.get('code'):
            error_text = _redact_error(
                dispatch_result.get('error') or dispatch_result.get('code')
                or 'Job dispatch failed',
                context.get('secret'), signature)
            code_text = _clean_text(
                _redact_error(dispatch_result.get('code'), context.get('secret'), signature), 64)
            reason = code_text or 'dispatch_failed'
        else:
            status = 'dispatched'
            dispatched = True
            reason = 'dispatched'
    except Exception as exc:
        error_text = _redact_error(
            exc, context.get('secret'), signature) or 'Job dispatch failed'
        reason = 'dispatch_failed'

    dispatched_at = w.now() if dispatched else ''
    with _write_db() as db:
        db.execute('BEGIN IMMEDIATE')
        try:
            db.execute(
                'UPDATE event_deliveries SET status=?, dispatched_at=?, error=? '
                'WHERE bot=? AND job_id=? AND source=? AND idempotency_key_hash=?',
                (status, dispatched_at, error_text, name, job_id, source, key_hash))
            db.commit()
        except BaseException:
            try:
                db.rollback()
            except Exception:
                pass
            raise

    outcome = 'dispatched' if dispatched else 'dispatch_failed'
    audit_receipt = dict(
        action='ingest_event_trigger',
        tier='operate',
        outcome=outcome,
        revision=trigger['revision'],
        error=error_text,
        recorded_at=w.now(),
    )
    try:
        w.record_audit(
            name, 'ingest_event_trigger', 'operate',
            revision=trigger['revision'], outcome=outcome, error=error_text)
        audit_receipt['recorded'] = True
    except (b.BridgeError, OSError):
        audit_receipt['recorded'] = False
    result.update(
        duplicate=False,
        would_dispatch=False,
        dispatched=dispatched,
        dispatch_attempted=True,
        applied=True,
        status=status,
        reason=reason,
        error=error_text,
        idempotency_key_fingerprint=context['fingerprint'],
        audit=audit_receipt,
        read_only=False,
        observed_at=w.now(),
    )
    return result


def _delivery_public(row):
    if row is None:
        return None
    try:
        data = dict(row)
    except (TypeError, ValueError):
        return None
    key_hash = data.get('idempotency_key_hash')
    if isinstance(key_hash, str) and HEX64_RE.fullmatch(key_hash):
        fingerprint = key_hash[:16]
    else:
        fingerprint = _clean_text(key_hash, 16)
    return dict(
        idempotency_key_fingerprint=fingerprint,
        source=_clean_text(data.get('source'), 32),
        event_type=_clean_text(data.get('event_type'), MAX_EVENT_TYPE_CHARS),
        repository=_clean_text(data.get('repository'), MAX_TEXT),
        status=_clean_text(data.get('status'), 32),
        received_at=_clean_text(data.get('received_at'), 64),
        dispatched_at=_clean_text(data.get('dispatched_at'), 64),
        error=_redact_error(data.get('error')),
    )


def _job_summary_for(home, job_id):
    try:
        jobs = w.jobs_raw(home)
    except (b.BridgeError, OSError):
        return None
    job = next((item for item in jobs if isinstance(item, dict) and item.get('id') == job_id), None)
    if job is None:
        return None
    return dict(id=job_id, name=_clean_text(job.get('name'), MAX_TEXT))


def get_event_trigger(bot: str, job_id: str = '') -> dict:
    """Read configured event triggers and bounded redacted delivery state."""
    name, home = _validate_bot_policy(bot, 'read')
    wanted = ''
    if job_id not in ('', None):
        wanted = _validate_job_id(job_id)
    observed_at = w.now()
    try:
        base = _trusted_base(create=False)
        triggers = []
        deliveries = []
        has_more = False
        if base is not None:
            path, info = _trusted_store_path(base)
            if info is not None:
                with b._read_sqlite(path, allow_closed_wal=True) as db:
                    if not _read_schema_ok(db):
                        raise b.BridgeError(STORE_UNAVAILABLE)
                    if _table_columns(db, 'triggers') is not None:
                        if wanted:
                            rows = db.execute(
                                'SELECT * FROM triggers WHERE bot=? AND job_id=? LIMIT 1',
                                (name, wanted)).fetchall()
                        else:
                            rows = db.execute(
                                'SELECT * FROM triggers WHERE bot=? '
                                'ORDER BY updated_at DESC, job_id ASC LIMIT ?',
                                (name, MAX_TRIGGERS + 1)).fetchall()
                            has_more = len(rows) > MAX_TRIGGERS
                            rows = rows[:MAX_TRIGGERS]
                        for row in rows:
                            triggers.append(_trigger_from_row(row))
                    if wanted and _table_columns(db, 'event_deliveries') is not None:
                        rows = db.execute(
                            'SELECT * FROM event_deliveries WHERE bot=? AND job_id=? '
                            'ORDER BY received_at DESC, rowid DESC LIMIT ?',
                            (name, wanted, MAX_DELIVERIES)).fetchall()
                        deliveries = [item for item in (_delivery_public(row) for row in rows)
                                      if item is not None]
    except (b.BridgeError, sqlite3.Error, ValueError, TypeError, KeyError, OSError):
        if wanted:
            return dict(
                bot=name,
                job_id=wanted,
                trigger=None,
                job=_job_summary_for(home, wanted),
                recent_deliveries=[],
                store_available=False,
                code='event_trigger_store_unavailable',
                error=STORE_UNAVAILABLE,
                observed_at=observed_at,
            )
        return dict(
            bot=name,
            triggers=[],
            count=0,
            limit=MAX_TRIGGERS,
            has_more=False,
            store_available=False,
            note=STORE_UNAVAILABLE,
            observed_at=observed_at,
        )

    if wanted:
        trigger = triggers[0] if triggers else None
        if trigger is None:
            return dict(
                bot=name,
                job_id=wanted,
                trigger=None,
                job=_job_summary_for(home, wanted),
                recent_deliveries=[],
                store_available=True,
                code='event_trigger_not_found',
                error='Event trigger not found',
                observed_at=observed_at,
            )
        return dict(
            bot=name,
            job_id=wanted,
            trigger=_public_trigger(trigger),
            job=_job_summary_for(home, wanted),
            recent_deliveries=deliveries,
            store_available=True,
            observed_at=observed_at,
        )
    public = [_public_trigger(trigger) for trigger in triggers]
    return dict(
        bot=name,
        triggers=public,
        count=len(public),
        limit=MAX_TRIGGERS,
        has_more=has_more,
        store_available=True,
        observed_at=observed_at,
    )
