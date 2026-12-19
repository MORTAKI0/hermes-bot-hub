"""Approved isolated canary upgrade staging, verification and marker-only rollback.

A canary rollout is represented by an isolated canary profile marker and a private
0600 rollout store. Staging never installs Hermes code, modifies the source bot,
credentials, schedules, global runtime, or services. Verification runs one
profile-scoped inference probe on the canary and requires one verified delivery
receipt before broad rollout metadata becomes true. Unhealthy or missing evidence
blocks progression. Rollback only restores the canary marker baseline.
"""
import asyncio
import concurrent.futures
from contextlib import ExitStack, contextmanager
import hashlib
import inspect
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import stat

import clone_canary as cc
import delivery_canary as dc
import wave1 as w
import wave4
import wave5

b = None

STORE_NAME = 'canary_upgrades.db'
MARKER_NAME = 'canary_upgrade.json'
SHA_RE = re.compile(r'[0-9a-fA-F]{7,40}\Z')
HEX64_RE = re.compile(r'[0-9a-f]{64}\Z')
PLAN_ID_RE = re.compile(r'[0-9a-f]{32}\Z')
RECEIPT_CANARY_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,254}\Z')
CODE_RE = re.compile(r'[a-z0-9_]{1,80}\Z')
MAX_MARKER_BYTES = 65536
MAX_EXPECTED_REVISION = 256
MAX_REASON = 500
MAX_STORED_JSON = 32768
MAX_STORED_ROWS = 512

ACTIVE_STATES = frozenset({
    'staged', 'verified_healthy', 'blocked_unhealthy', 'blocked_missing_receipt',
})
ALL_STATES = ACTIVE_STATES | {'rolled_back'}
MISSING_RECEIPT_CODES = frozenset({'missing_receipt', 'receipt_canary_not_found'})

STORE_SCHEMA = '''
CREATE TABLE IF NOT EXISTS rollouts (
    bot TEXT NOT NULL,
    canary_id TEXT NOT NULL,
    plan_id TEXT NOT NULL,
    candidate_sha TEXT NOT NULL,
    state TEXT NOT NULL,
    revision INTEGER NOT NULL,
    prior_marker_digest TEXT NOT NULL DEFAULT '',
    prior_marker_json TEXT,
    marker_digest TEXT NOT NULL DEFAULT '',
    staged_at TEXT NOT NULL DEFAULT '',
    verified_at TEXT NOT NULL DEFAULT '',
    healthy INTEGER,
    inference_json TEXT NOT NULL DEFAULT '',
    receipt_json TEXT NOT NULL DEFAULT '',
    blocked_reasons_json TEXT NOT NULL DEFAULT '[]',
    rolled_back_at TEXT NOT NULL DEFAULT '',
    rollback_reason TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (bot, canary_id, plan_id)
);
'''

ROLLOUT_COLUMNS = (
    'bot', 'canary_id', 'plan_id', 'candidate_sha', 'state', 'revision',
    'prior_marker_digest', 'prior_marker_json', 'marker_digest', 'staged_at',
    'verified_at', 'healthy', 'inference_json', 'receipt_json',
    'blocked_reasons_json', 'rolled_back_at', 'rollback_reason', 'created_at',
    'updated_at',
)


# --------------------------------------------------------------------------------------
# Safe text and validation helpers
# --------------------------------------------------------------------------------------

def _safe_text(value, limit=256):
    if value is None:
        return ''
    try:
        if isinstance(value, str):
            text = value
        elif isinstance(value, bool):
            text = 'true' if value else 'false'
        elif isinstance(value, (int, float)):
            text = str(value)
        else:
            text = str(value)
        cap = max(limit * 4, 1024)
        if len(text) > cap:
            text = text[:cap]
        text = w.redact(text)
        if not isinstance(text, str):
            return ''
        text = ''.join(ch if ch.isprintable() or ch in '\t\n' else ' ' for ch in text)
        return text.strip()[:limit]
    except Exception:
        return ''


def _safe_code(value, default='invalid'):
    text = _safe_text(value, 80).lower()
    if text and CODE_RE.fullmatch(text):
        return text
    return default


def _valid_utf8(value):
    try:
        value.encode('utf-8')
        return True
    except UnicodeEncodeError:
        return False


def _has_control(value):
    return any(ord(ch) < 32 or 127 <= ord(ch) <= 159 for ch in value)


def _validate_expected_revision(expected_revision):
    if (not isinstance(expected_revision, str)
            or len(expected_revision) > MAX_EXPECTED_REVISION
            or not _valid_utf8(expected_revision)
            or _has_control(expected_revision)):
        raise b.BridgeError(
            'expected_revision must be a string of at most 256 characters')
    return expected_revision


def _validate_reason(reason):
    if (not isinstance(reason, str) or len(reason) > MAX_REASON
            or not _valid_utf8(reason)):
        raise b.BridgeError('reason must be a string of at most 500 characters')
    return reason


def _validate_dry_run(dry_run):
    if type(dry_run) is not bool:
        raise b.BridgeError('dry_run must be a boolean')
    return dry_run


def _validate_approved(approved):
    if type(approved) is not bool:
        raise b.BridgeError('approved must be a boolean')
    return approved


def _validate_receipt_canary_id(receipt_canary_id):
    if receipt_canary_id == '':
        return ''
    if (not isinstance(receipt_canary_id, str)
            or not RECEIPT_CANARY_ID_RE.fullmatch(receipt_canary_id)):
        raise b.BridgeError('Invalid receipt_canary_id')
    return receipt_canary_id


def _authorize_pair(bot, canary_id, source_tier):
    if not isinstance(bot, str):
        raise b.BridgeError('Bot name must be a string')
    source = bot.strip().lower()
    reserved = getattr(b, '_RESERVED_PROFILE_NAMES', frozenset())
    if (not b.PROFILE_ID.fullmatch(source) or source == 'default'
            or source in reserved):
        raise b.BridgeError(
            "Invalid bot name. Use a Hermes profile id: lowercase letters, digits, "
            "'-' or '_' (1-64 characters).")
    canary = b._new_profile_id(canary_id)
    if canary == source:
        raise b.BridgeError('Canary profile must differ from source bot')
    # Policy is checked before any profile or store lookup, for both source and canary.
    w.authorize(source, source_tier)
    w.authorize(canary, source_tier)
    return source, canary


def _load_plan(plan_id):
    if not isinstance(plan_id, str):
        raise b.BridgeError('Invalid plan_id')
    try:
        plan = wave4.load_plan(plan_id)
    except b.BridgeError:
        raise
    except Exception:
        raise b.BridgeError('Upgrade plan unavailable') from None
    if not isinstance(plan, dict):
        raise b.BridgeError('Upgrade plan is invalid')
    if plan.get('auto_upgrade_allowed') is True:
        raise b.BridgeError('Upgrade plan is invalid')
    return plan


def _plan_candidate(plan):
    candidate = plan.get('candidate_sha') if isinstance(plan, dict) else None
    if not isinstance(candidate, str) or not SHA_RE.fullmatch(candidate):
        return None
    return candidate


def _plan_summary(plan_id, plan, candidate_sha):
    installed = plan.get('installed_sha')
    channel = plan.get('target_channel')
    if not isinstance(installed, str):
        installed = ''
    if channel not in ('stable', 'main'):
        channel = _safe_text(channel, 32)
    return {
        'plan_id': plan_id,
        'candidate_sha': candidate_sha,
        'target_channel': channel or '',
        'installed_sha': _safe_text(installed, 64),
        'candidate_pinned': True,
        'requires_operator_approval': True,
        'auto_upgrade_allowed': False,
    }


def _rollout_id(bot, canary_id, plan_id):
    return f'{bot}:{canary_id}:{plan_id}'


def _audit_meta(action, tier, revision, before_hash, after_hash, outcome='success'):
    return {
        'action': action,
        'outcome': outcome,
        'tier': tier,
        'revision': revision,
        'before_hash': before_hash,
        'after_hash': after_hash,
    }


def _warnings_limitations(marker, isolation):
    warnings = []
    limitations = [
        'Staging records only an isolated canary marker and rollout record; it does not install Hermes code, modify global HERMES_AGENT, the source bot, credentials, schedules, or restart services.',
        'Broad rollout requires explicit verification of canary inference readiness and one verified delivery receipt; no automatic fleet rollout or production restart is supported.',
        'The canary marker baseline is the only rollback backup; no credentials, session state, or source profile data are copied.',
    ]
    if not isolation.get('source_bot_verified'):
        warnings.append('Canary has no matching clone manifest; source_bot_verified is false.')
    if marker.get('present'):
        warnings.append('Existing canary upgrade marker content and digest will be retained as the rollback baseline.')
    return warnings, limitations


# --------------------------------------------------------------------------------------
# Trusted private base/store helpers
# --------------------------------------------------------------------------------------

def _trusted_base(create=False):
    base = Path(b.BASE)
    try:
        info = base.lstat()
    except FileNotFoundError:
        if not create:
            return None
        try:
            base.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(base, 0o700)
            info = base.lstat()
        except OSError:
            raise b.BridgeError('Cannot create private canary upgrade directory') from None
    except OSError:
        raise b.BridgeError('Cannot inspect private canary upgrade directory') from None
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid()):
        raise b.BridgeError('Refusing private canary upgrade directory: untrusted directory')
    if stat.S_IMODE(info.st_mode) & 0o022:
        raise b.BridgeError('Refusing private canary upgrade directory: untrusted directory')
    return base


def _check_sidecars(path):
    for suffix in ('-wal', '-shm', '-journal'):
        sidecar = str(path) + suffix
        try:
            info = os.lstat(sidecar)
        except FileNotFoundError:
            continue
        except OSError:
            raise b.BridgeError('Refusing canary upgrade store: untrusted file') from None
        if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid() or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) & 0o077):
            raise b.BridgeError('Refusing canary upgrade store: untrusted file')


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
                raise b.BridgeError('Refusing canary upgrade store: untrusted file') from None
            raise b.BridgeError('Refusing canary upgrade store: untrusted file')
        return path, None
    except OSError:
        raise b.BridgeError('Cannot inspect canary upgrade store') from None
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid() or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600):
        raise b.BridgeError('Refusing canary upgrade store: untrusted file')
    _check_sidecars(path)
    return path, info


def _schema_ok(db):
    try:
        entry = db.execute(
            "SELECT type FROM sqlite_master WHERE name = 'rollouts'").fetchone()
        if entry is None or str(entry[0]) != 'table':
            return False
        columns = {
            str(row[1]) for row in db.execute('PRAGMA table_info(rollouts)').fetchall()
        }
        if not set(ROLLOUT_COLUMNS) <= columns:
            return False
        conflict = db.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'rollouts' "
            'LIMIT 1').fetchone()
        return conflict is None
    except sqlite3.Error:
        return False


def _json_field(raw):
    if not isinstance(raw, str) or len(raw) > MAX_STORED_JSON:
        raise ValueError()
    return json.loads(raw)

def _row_from_db(row):
    try:
        data = dict(row)
        bot = data.get('bot')
        canary_id = data.get('canary_id')
        plan_id = data.get('plan_id')
        candidate = data.get('candidate_sha')
        state = data.get('state')
        revision = data.get('revision')
        if (not isinstance(bot, str) or not b.PROFILE_ID.fullmatch(bot)
                or not isinstance(canary_id, str) or not b.PROFILE_ID.fullmatch(canary_id)
                or not isinstance(plan_id, str) or not PLAN_ID_RE.fullmatch(plan_id)
                or not isinstance(candidate, str) or not SHA_RE.fullmatch(candidate)
                or state not in ALL_STATES
                or type(revision) is not int or revision < 1):
            raise ValueError()
        prior_digest = data.get('prior_marker_digest')
        marker_digest = data.get('marker_digest')
        if (not isinstance(prior_digest, str)
                or (prior_digest and not HEX64_RE.fullmatch(prior_digest))
                or not isinstance(marker_digest, str) or not HEX64_RE.fullmatch(marker_digest)):
            raise ValueError()
        prior_marker = data.get('prior_marker_json')
        if prior_marker is not None:
            if not isinstance(prior_marker, str) or len(prior_marker) > MAX_MARKER_BYTES:
                raise ValueError()
        if not prior_digest and prior_marker is not None:
            raise ValueError()
        if prior_digest and prior_marker is None:
            raise ValueError()
        healthy_raw = data.get('healthy')
        if healthy_raw not in (None, 0, 1, False, True):
            raise ValueError()
        healthy = None if healthy_raw is None else bool(healthy_raw)
        inference_raw = data.get('inference_json')
        receipt_raw = data.get('receipt_json')
        blocked_raw = data.get('blocked_reasons_json')
        if not isinstance(inference_raw, str) or len(inference_raw) > MAX_STORED_JSON:
            raise ValueError()
        if not isinstance(receipt_raw, str) or len(receipt_raw) > MAX_STORED_JSON:
            raise ValueError()
        if not isinstance(blocked_raw, str) or len(blocked_raw) > MAX_STORED_JSON:
            raise ValueError()
        inference = _json_field(inference_raw) if inference_raw else None
        receipt = _json_field(receipt_raw) if receipt_raw else None
        blocked = _json_field(blocked_raw) if blocked_raw else []
        if inference is not None and not isinstance(inference, dict):
            raise ValueError()
        if receipt is not None and not isinstance(receipt, dict):
            raise ValueError()
        if not isinstance(blocked, list) or not all(isinstance(x, dict) for x in blocked):
            raise ValueError()
        verified_at_raw = data.get('verified_at')
        if not isinstance(verified_at_raw, str) or len(verified_at_raw) > 64:
            raise ValueError()
        if state == 'verified_healthy':
            if (healthy is not True or not verified_at_raw or blocked
                    or not isinstance(inference, dict) or inference.get('ready') is not True
                    or not isinstance(receipt, dict) or receipt.get('verified') is not True):
                raise ValueError()
        elif state in ('blocked_unhealthy', 'blocked_missing_receipt'):
            if healthy is True or not blocked:
                raise ValueError()
        elif state == 'staged':
            if healthy is not None or inference is not None or receipt is not None or blocked:
                raise ValueError()
        elif state == 'rolled_back' and healthy is True:
            raise ValueError()
        def stamp(name):
            value = data.get(name)
            if not isinstance(value, str) or len(value) > 64:
                raise ValueError()
            return value
        def text_field(name):
            value = data.get(name)
            if not isinstance(value, str) or len(value) > 1024:
                raise ValueError()
            return value
        return {
            'bot': bot,
            'canary_id': canary_id,
            'plan_id': plan_id,
            'candidate_sha': candidate,
            'state': state,
            'revision': revision,
            'prior_marker_digest': prior_digest,
            'prior_marker_json': prior_marker,
            'marker_digest': marker_digest,
            'staged_at': stamp('staged_at'),
            'verified_at': stamp('verified_at'),
            'healthy': healthy,
            'inference': inference,
            'receipt': receipt,
            'blocked_reasons': blocked,
            'rolled_back_at': stamp('rolled_back_at'),
            'rollback_reason': text_field('rollback_reason'),
            'created_at': stamp('created_at'),
            'updated_at': stamp('updated_at'),
        }
    except (TypeError, ValueError, KeyError, json.JSONDecodeError, RecursionError, OverflowError):
        raise b.BridgeError('Canary upgrade store is unavailable') from None


@contextmanager
def _read_store_rows(bot, canary_id, plan_id=''):
    base = _trusted_base(False)
    if base is None:
        yield []
        return
    path, info = _trusted_store_path(base)
    if info is None:
        yield []
        return
    try:
        with b._read_sqlite(path, allow_closed_wal=True) as db:
            if not _schema_ok(db):
                raise b.BridgeError('Canary upgrade store is unavailable')
            sql = 'SELECT * FROM rollouts WHERE bot=? AND canary_id=?'
            params = [bot, canary_id]
            if plan_id:
                sql += ' AND plan_id=?'
                params.append(plan_id)
            sql += ' ORDER BY updated_at DESC, revision DESC, plan_id ASC LIMIT ?'
            params.append(MAX_STORED_ROWS + 1)
            rows = [dict(r) for r in db.execute(sql, params).fetchall()]
            if len(rows) > MAX_STORED_ROWS:
                raise b.BridgeError('Canary upgrade store is unavailable')
    except b.BridgeError as exc:
        if str(exc) == 'Canary upgrade store is unavailable':
            raise
        raise b.BridgeError('Canary upgrade store is unavailable') from None
    except (sqlite3.Error, OSError, ValueError, TypeError, OverflowError):
        raise b.BridgeError('Canary upgrade store is unavailable') from None
    parsed = []
    for row in rows:
        parsed.append(_row_from_db(row))
    yield parsed


@contextmanager
def _write_store():
    base = _trusted_base(True)
    path, existing = _trusted_store_path(base)
    if existing is not None:
        try:
            with b._read_sqlite(path, allow_closed_wal=True) as check:
                if not _schema_ok(check):
                    raise b.BridgeError('Canary upgrade store is unavailable')
        except b.BridgeError as exc:
            if str(exc) == 'Canary upgrade store is unavailable':
                raise
            raise b.BridgeError('Canary upgrade store is unavailable') from None
        except (sqlite3.Error, OSError, ValueError, TypeError, OverflowError):
            raise b.BridgeError('Canary upgrade store is unavailable') from None
    try:
        fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    except OSError:
        raise b.BridgeError('Cannot open canary upgrade store') from None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1):
            raise b.BridgeError('Refusing canary upgrade store: untrusted file')
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            raise b.BridgeError('Refusing canary upgrade store: untrusted file') from None
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
            raise b.BridgeError('Refusing canary upgrade store: untrusted file')
    finally:
        os.close(fd)
    try:
        db = sqlite3.connect(str(path), timeout=10)
    except sqlite3.Error:
        raise b.BridgeError('Canary upgrade store is unavailable') from None
    try:
        after = path.lstat()
        if ((after.st_dev, after.st_ino) != (info.st_dev, info.st_ino)
                or not stat.S_ISREG(after.st_mode)
                or after.st_uid != os.getuid() or after.st_nlink != 1):
            raise b.BridgeError('Refusing canary upgrade store: untrusted file')
    except OSError:
        db.close()
        raise b.BridgeError('Refusing canary upgrade store: untrusted file') from None
    except BaseException:
        db.close()
        raise
    db.row_factory = sqlite3.Row
    try:
        if existing is None:
            try:
                db.executescript(STORE_SCHEMA)
            except sqlite3.Error:
                raise b.BridgeError('Canary upgrade store schema is unavailable') from None
        if not _schema_ok(db):
            raise b.BridgeError('Canary upgrade store is unavailable')
        yield db
    finally:
        db.close()


def _json_text(value):
    text = json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True)
    if len(text) > MAX_STORED_JSON:
        raise b.BridgeError('Canary upgrade state is too large')
    return text


def _write_rollout_row(db, record):
    values = [record.get(column) for column in ROLLOUT_COLUMNS]
    placeholders = ','.join('?' for _ in ROLLOUT_COLUMNS)
    db.execute(
        f'INSERT OR REPLACE INTO rollouts ({",".join(ROLLOUT_COLUMNS)}) VALUES ({placeholders})',
        values)


# --------------------------------------------------------------------------------------
# Marker helpers
# --------------------------------------------------------------------------------------

def _sha256_bytes(raw):
    return hashlib.sha256(raw).hexdigest()


def _sha256_text(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def _read_marker(canary_home):
    path = canary_home / MARKER_NAME
    try:
        info = path.lstat()
    except FileNotFoundError:
        return dict(present=False, raw=None, digest='', data=None)
    except OSError:
        raise b.BridgeError('Cannot inspect canary upgrade marker') from None
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid() or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600):
        raise b.BridgeError('Refusing canary upgrade marker: untrusted file')
    try:
        fd = os.open(
            path,
            os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
    except OSError:
        raise b.BridgeError('Cannot read canary upgrade marker') from None
    try:
        opened = os.fstat(fd)
        if ((opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)
                or not stat.S_ISREG(opened.st_mode)
                or opened.st_uid != os.getuid() or opened.st_nlink != 1
                or stat.S_IMODE(opened.st_mode) != 0o600):
            raise b.BridgeError('Refusing canary upgrade marker: untrusted file')
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_MARKER_BYTES:
                raise b.BridgeError('Existing canary upgrade marker is invalid')
            chunks.append(chunk)
    finally:
        os.close(fd)
    raw_bytes = b''.join(chunks)
    try:
        text = raw_bytes.decode('utf-8')
        data = json.loads(text)
    except (UnicodeDecodeError, ValueError, TypeError, RecursionError, OverflowError):
        raise b.BridgeError('Existing canary upgrade marker is invalid') from None
    if not isinstance(data, dict):
        raise b.BridgeError('Existing canary upgrade marker is invalid')
    return dict(present=True, raw=text, digest=_sha256_bytes(raw_bytes), data=data)


def _marker_payload(plan_id, candidate_sha, plan, staged_at, revision):
    installed = plan.get('installed_sha')
    if not isinstance(installed, str):
        installed = ''
    return {
        'schema': 'canary_upgrade_marker_v1',
        'plan_id': plan_id,
        'candidate_sha': candidate_sha,
        'installed_sha': _safe_text(installed, 64),
        'target_channel': _plan_summary(plan_id, plan, candidate_sha)['target_channel'],
        'staged_at': staged_at,
        'state': 'staged',
        'rollout_revision': revision,
    }


def _marker_text(payload):
    return json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=True) + '\n'


def _write_marker_text(canary_home, text):
    path = canary_home / MARKER_NAME
    try:
        b._atomic_write_text(path, text, 0o600)
    except (OSError, ValueError, b.BridgeError):
        raise b.BridgeError('Cannot write canary upgrade marker') from None
    try:
        after = _read_marker(canary_home)
    except b.BridgeError:
        raise b.BridgeError('Cannot verify canary upgrade marker') from None
    digest = _sha256_text(text)
    if not after['present'] or after['digest'] != digest:
        raise b.BridgeError('Cannot verify canary upgrade marker')
    return digest


def _delete_marker(canary_home):
    path = canary_home / MARKER_NAME
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    except OSError:
        raise b.BridgeError('Cannot inspect canary upgrade marker') from None
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid() or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600):
        raise b.BridgeError('Refusing canary upgrade marker: untrusted file')
    try:
        path.unlink()
    except OSError:
        raise b.BridgeError('Cannot remove canary upgrade marker') from None
    try:
        dir_fd = os.open(canary_home, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass
    return True


def _marker_exists(canary_home):
    try:
        (canary_home / MARKER_NAME).lstat()
        return True
    except FileNotFoundError:
        return False
    except OSError:
        return True


def _restore_marker_baseline(canary_home, prior_text, prior_digest):
    if prior_text is None:
        if prior_digest:
            raise b.BridgeError('Canary upgrade marker baseline is invalid')
        removed = _delete_marker(canary_home)
        return {
            'marker_restored': False,
            'prior_absent_marker_removed': bool(removed),
            'marker_present_after': _marker_exists(canary_home),
        }
    if not isinstance(prior_text, str) or not prior_digest:
        raise b.BridgeError('Canary upgrade marker baseline is invalid')
    if _sha256_text(prior_text) != prior_digest:
        raise b.BridgeError('Canary upgrade marker baseline is invalid')
    _write_marker_text(canary_home, prior_text)
    return {
        'marker_restored': True,
        'prior_absent_marker_removed': False,
        'marker_present_after': True,
    }


def _marker_matches_row(marker, row):
    if not marker.get('present') or not isinstance(marker.get('data'), dict):
        return False
    if marker.get('digest') != row.get('marker_digest'):
        return False
    data = marker['data']
    if data.get('plan_id') != row.get('plan_id'):
        return False
    if data.get('candidate_sha') != row.get('candidate_sha'):
        return False
    if data.get('state') != 'staged':
        return False
    revision = data.get('rollout_revision')
    row_revision = row.get('revision')
    if type(revision) is not int or revision < 1 or type(row_revision) is not int:
        return False
    if row.get('state') == 'staged':
        if revision != row_revision:
            return False
    elif revision >= row_revision:
        return False
    return True


def _marker_public(marker):
    if not marker.get('present'):
        return {
            'filename': MARKER_NAME,
            'present': False,
            'trusted': True,
            'state': 'absent',
            'digest': '',
            'plan_id': '',
            'candidate_sha': '',
        }
    data = marker.get('data') if isinstance(marker.get('data'), dict) else {}
    revision = data.get('rollout_revision')
    return {
        'filename': MARKER_NAME,
        'present': True,
        'trusted': True,
        'state': _safe_text(data.get('state'), 64),
        'digest': marker.get('digest', ''),
        'plan_id': _safe_text(data.get('plan_id'), 64),
        'candidate_sha': _safe_text(data.get('candidate_sha'), 64),
        'rollout_revision': revision if type(revision) is int and revision >= 1 else None,
    }


def _marker_public_safe(canary_home):
    try:
        marker = _read_marker(canary_home)
    except b.BridgeError:
        return {
            'filename': MARKER_NAME,
            'present': _marker_exists(canary_home),
            'trusted': False,
            'state': 'unavailable',
            'digest': '',
            'plan_id': '',
            'candidate_sha': '',
        }
    return _marker_public(marker)


# --------------------------------------------------------------------------------------
# Isolation, source profile and plan preflight
# --------------------------------------------------------------------------------------

def _read_clone_manifest(canary_id):
    try:
        base = cc._trusted_base(False)
        if base is None:
            return None, 'not_present'
        path, existing = cc._trusted_store_path(base)
        if existing is None:
            return None, 'not_present'
        try:
            with b._read_sqlite(path, allow_closed_wal=True) as db:
                if not cc._schema_ok(db):
                    raise b.BridgeError('Canary clone store is unavailable')
                row = db.execute(
                    'SELECT * FROM canary_clones WHERE canary_id = ? LIMIT 1',
                    (canary_id,)).fetchone()
        except b.BridgeError as exc:
            if str(exc) == 'Canary clone store is unavailable':
                raise
            raise b.BridgeError('Canary clone store is unavailable') from None
        except (sqlite3.Error, OSError, ValueError, TypeError, OverflowError):
            raise b.BridgeError('Canary clone store is unavailable') from None
        manifest = cc._manifest_from_row(row)
        return manifest, ('ok' if manifest is not None else 'missing')
    except b.BridgeError:
        raise
    except Exception:
        raise b.BridgeError('Canary clone store is unavailable') from None


def _isolation(source_name, source_home, canary_id, canary_home):
    problems = []
    parked = cc._parked_present(canary_home)
    if not parked:
        problems.append(('canary_not_parked', 'Canary profile must be parked and isolated'))
    try:
        jobs = cc._jobs_summary(canary_home)
    except b.BridgeError:
        raise b.BridgeError('Cannot verify canary isolation: untrusted jobs file') from None
    enabled = jobs.get('enabled') if isinstance(jobs, dict) else None
    if type(enabled) is not int:
        raise b.BridgeError('Cannot verify canary isolation')
    if enabled != 0:
        problems.append(('canary_enabled_jobs', 'Canary profile has enabled jobs'))
    state = w.gateway_state()
    served_raw = state.get('served_profiles') if isinstance(state, dict) else None
    if isinstance(served_raw, (list, dict)):
        served = canary_id in served_raw
    else:
        served = 'unknown'
    if served is True:
        problems.append(('canary_served', 'Canary profile is actively served'))
    try:
        manifest, manifest_status = _read_clone_manifest(canary_id)
    except b.BridgeError:
        raise b.BridgeError('Canary clone manifest is unavailable') from None
    source_bot_verified = False
    if manifest_status == 'ok' and manifest is not None:
        if manifest.get('source_bot') != source_name:
            problems.append(('canary_manifest_source_mismatch',
                             'Canary clone manifest does not match the source bot'))
        elif manifest.get('canary_id') != canary_id:
            problems.append(('canary_manifest_mismatch',
                             'Canary clone manifest is inconsistent'))
        else:
            try:
                canary_revision = w.profile_revision(canary_home)
            except b.BridgeError:
                raise b.BridgeError('Cannot read canary profile revision safely') from None
            if manifest.get('clone_revision') != canary_revision:
                problems.append(('canary_manifest_changed',
                                 'Canary profile changed after clone'))
            else:
                source_bot_verified = True
    elif manifest_status not in ('missing', 'not_present'):
        raise b.BridgeError('Canary clone manifest is unavailable')
    summary = {
        'parked': bool(parked),
        'enabled_jobs': enabled,
        'source_bot_verified': bool(source_bot_verified),
        'served': served,
        'isolated': not problems,
        'manifest_status': _safe_text(manifest_status, 64),
    }
    return summary, problems


def _require_isolated(source_name, source_home, canary_id, canary_home):
    summary, problems = _isolation(source_name, source_home, canary_id, canary_home)
    if problems:
        raise b.BridgeError(problems[0][1])
    return summary


def _source_revision(source_home):
    try:
        return w.profile_revision(source_home)
    except b.BridgeError:
        raise b.BridgeError('Cannot read source profile revision safely') from None


# --------------------------------------------------------------------------------------
# Safe summaries and receipt/inference evidence
# --------------------------------------------------------------------------------------

def _blocked(code, message):
    code = _safe_code(code, 'blocked')
    return {'code': code, 'message': _safe_text(message, 300)}


def _sanitize_value(value, depth=0):
    if depth > 5:
        return None
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value if abs(value) <= 2 ** 63 - 1 else None
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        return _safe_text(value, 500)
    if isinstance(value, dict):
        out = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= 32:
                break
            clean_key = _safe_text(key, 64)
            if not clean_key:
                continue
            if w._redact_mapping_key(key) and clean_key != 'api_credential_state':
                out[clean_key] = '[REDACTED]'
            else:
                out[clean_key] = _sanitize_value(item, depth + 1)
        return out
    if isinstance(value, list):
        return [_sanitize_value(item, depth + 1) for item in value[:32]]
    return None


def _sanitize_blocked_list(value):
    if not isinstance(value, list):
        return []
    out = []
    for item in value[:32]:
        if isinstance(item, dict):
            out.append(_blocked(item.get('code'), item.get('message', '')))
        elif isinstance(item, str):
            out.append(_blocked(item, ''))
    return out


def _row_public(row):
    if row is None:
        return None
    state = row['state']
    healthy = row['healthy']
    blocked = _sanitize_blocked_list(row.get('blocked_reasons'))
    inference = row.get('inference')
    receipt = row.get('receipt')
    evidence_ok = bool(
        isinstance(inference, dict) and inference.get('ready') is True
        and isinstance(receipt, dict) and receipt.get('verified') is True)
    if healthy is True:
        reported_healthy = bool(state == 'verified_healthy' and evidence_ok)
    else:
        reported_healthy = healthy
    allowed = bool(
        state == 'verified_healthy' and reported_healthy is True and evidence_ok)
    block_reason = ''
    if not allowed:
        if state == 'staged':
            block_reason = 'verification_required'
        elif state == 'rolled_back':
            block_reason = 'rolled_back'
        elif state in ('blocked_unhealthy', 'blocked_missing_receipt'):
            block_reason = blocked[0]['code'] if blocked else state
        elif state == 'verified_healthy' and healthy is True and not evidence_ok:
            block_reason = 'evidence_invalid'
        else:
            block_reason = 'canary_unhealthy'
    return {
        'rollout_id': _rollout_id(row['bot'], row['canary_id'], row['plan_id']),
        'plan_id': row['plan_id'],
        'candidate_sha': row['candidate_sha'],
        'state': state,
        'revision': row['revision'],
        'healthy': reported_healthy,
        'broad_rollout_allowed': allowed,
        'broad_rollout_block_reason': block_reason,
        'staged_at': _safe_text(row.get('staged_at'), 64),
        'verified_at': _safe_text(row.get('verified_at'), 64),
        'verified': bool(row.get('verified_at')),
        'rollback_available': state != 'rolled_back',
        'rolled_back_at': _safe_text(row.get('rolled_back_at'), 64),
        'rollback_reason': _safe_text(row.get('rollback_reason'), 500),
        'marker_digest': row.get('marker_digest', ''),
        'prior_marker_digest': row.get('prior_marker_digest', ''),
        'inference': _sanitize_value(inference) if isinstance(inference, dict) else None,
        'receipt': _sanitize_value(receipt) if isinstance(receipt, dict) else None,
        'blocked_reasons': blocked,
        'production_restart_performed': False,
        'fleet_rollout_performed': False,
        'automatic_rollout_supported': False,
    }


def _minimal_yaml_model(raw):
    model = {}
    in_model = False
    model_indent = None
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith('#') or stripped in ('---', '...'):
            continue
        indent = len(line) - len(line.lstrip(' '))
        if not in_model:
            if stripped == 'model:' or re.match(r'^model:\s*(?:#.*)?$', stripped):
                in_model = True
                model_indent = indent
            continue
        if indent <= model_indent:
            break
        match = re.match(r'^([A-Za-z0-9_-]+)\s*:\s*(.*)$', stripped)
        if not match:
            continue
        key, value = match.group(1), match.group(2).strip()
        if value and value[0] in ('"', "'") and value[-1:] == value[0] and len(value) >= 2:
            value = value[1:-1]
        else:
            value = re.split(r'\s+#', value, maxsplit=1)[0].strip()
        if key in ('provider', 'default', 'model'):
            model[key] = value
    return {'model': model} if model else {}


def _read_route_readonly(home):
    try:
        raw = b._trusted_read_text(home / 'config.yaml', allow_missing=True)
    except b.BridgeError:
        return {'provider': '', 'model': ''}
    if not raw:
        return {'provider': '', 'model': ''}
    try:
        cfg = json.loads(raw)
    except (ValueError, TypeError, RecursionError, OverflowError):
        cfg = _minimal_yaml_model(raw)
    if not isinstance(cfg, dict):
        return {'provider': '', 'model': ''}
    model_value = cfg.get('model')
    if isinstance(model_value, str):
        return {'provider': '', 'model': _safe_text(model_value, 200)}
    if isinstance(model_value, dict):
        provider = model_value.get('provider') or ''
        model = model_value.get('default') or model_value.get('model') or ''
        if not isinstance(provider, str):
            provider = ''
        if not isinstance(model, str):
            model = ''
        return {'provider': _safe_text(provider, 200), 'model': _safe_text(model, 200)}
    return {'provider': '', 'model': ''}


def _static_precheck(canary_home):
    observed = w.now()
    api_state = 'unavailable'
    try:
        key = b._existing_key(canary_home)
        api_state = 'configured' if b._usable_key(key) else ('invalid' if key else 'missing')
    except Exception:
        api_state = 'unavailable'
    configured = _read_route_readonly(canary_home)
    provider = configured.get('provider') or ''
    model = configured.get('model') or ''
    provider_authenticated = False
    try:
        auth_info = wave5.profile_provider_auth(canary_home)
        if provider:
            provider_authenticated = wave5.provider_authenticated_in_profile(
                provider, auth_info)
        else:
            provider_authenticated = False
    except Exception:
        provider_authenticated = 'unknown'
    static_ready = bool(
        api_state == 'configured' and provider and model
        and provider_authenticated is not False)
    return {
        'api_credential_state': api_state,
        'provider_authenticated': provider_authenticated,
        'configured_provider': provider,
        'configured_model': {'provider': provider, 'model': model},
        'provider': provider,
        'model': model,
        'static_inference_ready': static_ready,
        'observed_at': observed,
    }


def _receipt_failure_code(status):
    status = str(status or '')
    if status in ('pending', 'unknown', 'unverified'):
        return 'receipt_pending'
    if status == 'failed':
        return 'receipt_failed'
    if status in ('not_sent', 'absent', ''):
        return 'missing_receipt'
    return 'receipt_unverified'


def _delivery_view_summary(view):
    if not isinstance(view, dict):
        return None, False
    receipts = view.get('receipts') if isinstance(view.get('receipts'), list) else []
    verified = []
    for item in receipts:
        if (isinstance(item, dict) and item.get('status') == 'delivered'
                and item.get('reconciled') is True):
            verified.append(item)
    rec = view.get('reconciled_receipt') if isinstance(view.get('reconciled_receipt'), dict) else None
    reconciled_count = view.get('reconciled_receipt_count')
    if not isinstance(reconciled_count, int) or isinstance(reconciled_count, bool):
        reconciled_count = 0
    verified_ok = bool(
        view.get('delivery_verified') is True
        and view.get('delivery_status') == 'delivered'
        and len(verified) <= 1
        and ((len(verified) == 1) or (reconciled_count == 1 and rec is not None)))
    chosen = verified[0] if len(verified) == 1 else rec
    summary = {
        'source': 'delivery_canary',
        'canary_id': _safe_text(view.get('canary_id'), 255),
        'receipt_id': _safe_text(
            (chosen or {}).get('receipt_id') or view.get('reconciled_receipt_id') or '', 255),
        'status': _safe_text(view.get('delivery_status'), 64),
        'execution_status': _safe_text(view.get('execution_status'), 64),
        'execution_success': view.get('execution_success') is True,
        'delivered': view.get('delivery_status') == 'delivered',
        'reconciled': bool(chosen and chosen.get('reconciled') is True),
        'delivery_verified': view.get('delivery_verified') is True,
        'reconciled_receipt_count': reconciled_count,
        'receipt_count': view.get('receipt_count') if isinstance(view.get('receipt_count'), int) else 0,
        'verified': verified_ok,
        'finished_at': _safe_text((chosen or {}).get('finished_at'), 64),
        'created_at': _safe_text((chosen or {}).get('created_at'), 64),
    }
    return summary, verified_ok


def _delivery_receipt(canary_id, receipt_canary_id=''):
    if receipt_canary_id:
        try:
            got = dc.get_delivery_canary(canary_id, receipt_canary_id)
        except b.BridgeError:
            return {
                'source': 'delivery_canary',
                'canary_id': _safe_text(receipt_canary_id, 255),
                'receipt_id': '',
                'status': 'unavailable',
                'delivered': False,
                'reconciled': False,
                'delivery_verified': False,
                'verified': False,
            }, 'receipt_store_unavailable', 'Delivery canary receipt store is unavailable'
        if not isinstance(got, dict) or got.get('found') is not True:
            return {
                'source': 'delivery_canary',
                'canary_id': _safe_text(receipt_canary_id, 255),
                'receipt_id': '',
                'status': 'not_found',
                'delivered': False,
                'reconciled': False,
                'delivery_verified': False,
                'verified': False,
            }, 'receipt_canary_not_found', 'Delivery canary receipt not found'
        if _safe_text(got.get('canary_id'), 255) != receipt_canary_id:
            return {
                'source': 'delivery_canary',
                'canary_id': _safe_text(receipt_canary_id, 255),
                'receipt_id': '',
                'status': 'mismatch',
                'delivered': False,
                'reconciled': False,
                'delivery_verified': False,
                'verified': False,
            }, 'receipt_canary_mismatch', 'Delivery canary receipt does not match receipt_canary_id'
        summary, ok = _delivery_view_summary(got)
        if ok:
            return summary, None, None
        status = summary.get('status') if summary else ''
        code = _receipt_failure_code(status)
        return summary, code, 'Delivery canary receipt is not verified as delivered'
    try:
        listing = dc.get_delivery_canary(canary_id)
    except b.BridgeError:
        return None, 'receipt_store_unavailable', 'Delivery canary receipt store is unavailable'
    canaries = listing.get('canaries') if isinstance(listing, dict) else []
    if not isinstance(canaries, list):
        canaries = []
    candidates = []
    latest_summary = None
    for view in canaries:
        if not isinstance(view, dict):
            continue
        summary, ok = _delivery_view_summary(view)
        if summary is not None and latest_summary is None:
            latest_summary = summary
        if ok and summary is not None:
            candidates.append(summary)
    if candidates:
        def stamp(item):
            return str(item.get('finished_at') or item.get('created_at') or '')
        chosen = max(candidates, key=stamp) if len(candidates) > 1 else candidates[0]
        return chosen, None, None
    return latest_summary, None, None


def _job_receipt_from_ledgers(canary_id):
    _, home = b._profile_home(canary_id)
    try:
        jobs = w.jobs_raw(home)
        executions = w.ledger(home, 'executions.db', 'executions')
        deliveries = w.ledger(home, 'deliveries.db', 'deliveries')
        tombstones = w.ledger(home, 'deliveries.db', 'delivery_tombstones')
    except (b.BridgeError, OSError, ValueError):
        return None
    rows = []
    for job in jobs:
        if not isinstance(job, dict):
            continue
        jid = job.get('id')
        history = sorted(
            [item for item in executions if item.get('job_id') == jid],
            key=lambda item: str(item.get('claimed_at', '')))
        latest = history[-1] if history else {}
        receipt = next(
            (item for item in deliveries + tombstones
             if item.get('execution_id') == latest.get('id')),
            {}) if latest else {}
        delivery = receipt.get(
            'status', receipt.get('terminal_status', 'unverified' if latest else 'unknown'))
        if delivery == 'delivering':
            delivery = 'pending'
        if delivery not in ('delivered', 'failed', 'unverified', 'pending', 'unknown'):
            delivery = 'unknown'
        if not receipt and job.get('last_delivery_error'):
            delivery = 'unverified' if job.get('last_delivery_unverified') else 'failed'
        last_success = next(
            (item.get('finished_at') for item in reversed(history)
             if item.get('status') == 'completed'),
            None)
        rows.append({
            'id': jid,
            'execution_status': latest.get('status', 'unknown'),
            'delivery_status': delivery,
            'last_run_at': job.get('last_run_at'),
            'last_successful_execution_at': last_success,
        })
    return {'jobs': rows, 'observed_at': w.now()}


def _job_receipt(canary_id):
    try:
        original_yaml = (
            getattr(b._yaml_load, '__module__', '') == 'bridge'
            and getattr(b._yaml_load, '__name__', '') == '_yaml_load')
        original_lister = (
            getattr(w.list_bot_jobs, '__module__', '') == 'wave1'
            and getattr(w.list_bot_jobs, '__name__', '') == 'list_bot_jobs')
        if original_yaml and original_lister:
            result = _job_receipt_from_ledgers(canary_id)
        else:
            result = w.list_bot_jobs(canary_id)
    except Exception:
        result = None
    if not isinstance(result, dict):
        return None, None, None
    jobs = result.get('jobs') if isinstance(result, dict) else []
    if not isinstance(jobs, list):
        jobs = []
    valid = [job for job in jobs if isinstance(job, dict)]
    if not valid:
        return None, None, None
    latest = max(
        valid,
        key=lambda job: str(
            job.get('last_run_at') or job.get('last_successful_execution_at') or ''),
        default={})
    execution_status = _safe_text(latest.get('execution_status'), 64)
    delivery_status = _safe_text(latest.get('delivery_status'), 64)
    delivered = bool(execution_status == 'completed' and delivery_status == 'delivered')
    summary = {
        'source': 'job_delivery',
        'job_id': _safe_text(latest.get('id'), 128),
        'canary_id': canary_id,
        'receipt_id': '',
        'status': delivery_status,
        'execution_status': execution_status,
        'execution_success': execution_status == 'completed',
        'delivered': delivery_status == 'delivered',
        'reconciled': False,
        'delivery_verified': delivered,
        'completed': execution_status == 'completed',
        'verified': delivered,
        'finished_at': _safe_text(
            latest.get('last_successful_execution_at') or latest.get('last_run_at'), 64),
        'observed_at': _safe_text(result.get('observed_at'), 64),
    }
    if delivered:
        return summary, None, None
    code = _receipt_failure_code(delivery_status)
    return summary, code, 'Canary job delivery receipt is not verified'


def _find_receipt(canary_id, receipt_canary_id=''):
    if receipt_canary_id:
        summary, error, message = _delivery_receipt(canary_id, receipt_canary_id)
        if error:
            return summary, error, message
        if summary and summary.get('verified'):
            return summary, None, None
        return summary, 'receipt_unverified', 'Delivery canary receipt is not verified'
    summary, error, message = _delivery_receipt(canary_id)
    if summary and summary.get('verified'):
        return summary, None, None
    job_summary, job_error, job_message = _job_receipt(canary_id)
    if job_summary and job_summary.get('verified'):
        return job_summary, None, None
    if summary is not None:
        status = summary.get('status')
        code = _receipt_failure_code(status)
        if code != 'missing_receipt':
            return summary, code, 'Canary delivery receipt is not verified'
        if error and error != 'receipt_store_unavailable':
            return summary, error, message
    if job_summary is not None:
        if job_error:
            return job_summary, job_error, job_message
        if summary is None:
            summary = job_summary
    if summary is not None:
        return summary, _receipt_failure_code(summary.get('status')), \
            'Canary delivery receipt is not verified as delivered'
    if error:
        return summary, error, message
    if job_error:
        return job_summary, job_error, job_message
    return None, 'missing_receipt', 'No verified canary delivery receipt was found'


def _safe_inference(raw, fallback_observed):
    if not isinstance(raw, dict):
        return {
            'executed': True,
            'ready': False,
            'code': 'invalid_probe_result',
            'error': 'Inference probe returned an invalid result',
            'provider': '',
            'model': '',
            'latency_ms': None,
            'observed_at': fallback_observed,
            'api_credential_state': '',
            'provider_authenticated': 'unknown',
        }
    ready = raw.get('ready') is True
    code_value = raw.get('code')
    code = _safe_text(code_value, 64) if code_value is not None else ('' if ready else 'inference_failed')
    latency = raw.get('latency_ms')
    if not isinstance(latency, (int, float)) or isinstance(latency, bool) or not math.isfinite(latency):
        latency = None
    auth = raw.get('provider_authenticated')
    if isinstance(auth, bool):
        provider_auth = auth
    elif auth == 'unknown':
        provider_auth = 'unknown'
    else:
        provider_auth = 'unknown'
    return {
        'executed': True,
        'ready': ready,
        'code': code,
        'error': _safe_text(raw.get('error'), 300) if raw.get('error') else '',
        'provider': _safe_text(raw.get('provider'), 200),
        'model': _safe_text(raw.get('model'), 200),
        'latency_ms': latency,
        'observed_at': _safe_text(raw.get('observed_at'), 64) or fallback_observed,
        'api_credential_state': _safe_text(raw.get('api_credential_state'), 32),
        'provider_authenticated': provider_auth,
    }


def _run_inference_probe(canary_id):
    observed = w.now()
    try:
        result = wave5.test_bot_inference(
            canary_id, prompt='Reply with OK.', max_tokens=16, timeout_seconds=20)
        if inspect.isawaitable(result):
            try:
                result = asyncio.run(result)
            except RuntimeError:
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                    result = pool.submit(asyncio.run, result).result(timeout=30)
        return _safe_inference(result, observed)
    except Exception:
        return {
            'executed': True,
            'ready': False,
            'code': 'inference_probe_failed',
            'error': 'Inference probe failed',
            'provider': '',
            'model': '',
            'latency_ms': None,
            'observed_at': observed,
            'api_credential_state': '',
            'provider_authenticated': 'unknown',
        }


# --------------------------------------------------------------------------------------
# Profile locking helpers
# --------------------------------------------------------------------------------------

@contextmanager
def _thread_lock(lock):
    lock.acquire()
    try:
        yield
    finally:
        lock.release()


@contextmanager
def _locked_profiles(source_home, canary_home, *, write_canary=False):
    homes = sorted([source_home, canary_home], key=lambda item: str(item))
    locks = [b._profile_lock(home) for home in homes]
    with ExitStack() as stack:
        for lock in locks:
            stack.enter_context(_thread_lock(lock))
        if write_canary:
            stack.enter_context(b._profile_write_lock(canary_home))
        yield


# --------------------------------------------------------------------------------------
# Public tools
# --------------------------------------------------------------------------------------

def stage_canary_upgrade(plan_id: str, bot: str, canary_id: str,
                         approved: bool = False, expected_revision: str = '',
                         dry_run: bool = True) -> dict:
    """Preview or stage an approved plan marker on an isolated parked canary."""
    dry_run = _validate_dry_run(dry_run)
    source, canary = _authorize_pair(bot, canary_id, 'admin')
    approved = _validate_approved(approved)
    expected_revision = _validate_expected_revision(expected_revision)

    plan = _load_plan(plan_id)
    candidate_sha = _plan_candidate(plan)
    if candidate_sha is None:
        return {
            'bot': source,
            'source_bot': source,
            'canary_id': canary,
            'plan_id': plan_id,
            'code': 'candidate_unpinned',
            'error': 'Upgrade plan does not pin a valid candidate SHA; replan before staging',
            'validation': 'invalid',
            'valid': False,
            'dry_run': dry_run,
            'approved': approved,
            'approval_required': True,
            'applied': False,
            'would_apply': False,
            'candidate_pinned': False,
            'broad_rollout_allowed': False,
            'production_restart_required': False,
            'production_restart_performed': False,
            'fleet_rollout_performed': False,
            'automatic_rollout_supported': False,
            'observed_at': w.now(),
        }

    _, source_home = b._profile_home(source)
    try:
        _, canary_home = b._profile_home(canary)
    except b.BridgeError as exc:
        message = str(exc).lower()
        if 'not found' in message or 'not a hermes profile' in message:
            raise b.BridgeError('Canary profile not found or not trusted') from None
        raise
    if source_home == canary_home:
        raise b.BridgeError('Canary profile must differ from source bot')

    plan_summary = _plan_summary(plan_id, plan, candidate_sha)
    observed = w.now()

    def gather():
        source_rev = _source_revision(source_home)
        try:
            canary_rev = w.profile_revision(canary_home)
        except b.BridgeError:
            raise b.BridgeError('Cannot read canary profile revision safely') from None
        isolation, problems = _isolation(source, source_home, canary, canary_home)
        if problems:
            raise b.BridgeError(problems[0][1])
        marker = _read_marker(canary_home)
        with _read_store_rows(source, canary) as rows:
            return source_rev, canary_rev, isolation, marker, rows

    def conflict_payload(current_rev):
        return {
            'bot': source,
            'source_bot': source,
            'canary_id': canary,
            'plan_id': plan_id,
            'revision_conflict': True,
            'error': 'Canary rollout revision changed; refresh before retrying',
            'revision': current_rev,
            'validation': 'valid',
            'valid': True,
            'dry_run': dry_run,
            'approved': approved,
            'approval_required': True,
            'applied': False,
            'would_apply': False,
            'candidate_pinned': True,
            'plan': plan_summary,
            'plan_summary': plan_summary,
            'broad_rollout_allowed': False,
            'production_restart_required': False,
            'production_restart_performed': False,
            'fleet_rollout_performed': False,
            'automatic_rollout_supported': False,
            'observed_at': w.now(),
        }

    def conflict_rollout(existing):
        return {
            'bot': source,
            'source_bot': source,
            'canary_id': canary,
            'plan_id': plan_id,
            'code': 'rollout_conflict',
            'error': 'Another canary upgrade rollout is active for this canary',
            'active_plan_id': existing['plan_id'] if existing else '',
            'validation': 'valid',
            'valid': True,
            'dry_run': dry_run,
            'approved': approved,
            'approval_required': True,
            'applied': False,
            'would_apply': False,
            'candidate_pinned': True,
            'plan': plan_summary,
            'plan_summary': plan_summary,
            'broad_rollout_allowed': False,
            'production_restart_required': False,
            'production_restart_performed': False,
            'fleet_rollout_performed': False,
            'automatic_rollout_supported': False,
            'observed_at': w.now(),
        }

    def idempotent(existing, current_marker):
        summary = _row_public(existing)
        warnings = []
        if not current_marker.get('present'):
            warnings.append('Canary upgrade marker is missing for the staged rollout.')
        return {
            'bot': source,
            'source_bot': source,
            'canary_id': canary,
            'plan_id': plan_id,
            'rollout_id': summary['rollout_id'],
            'revision': existing['revision'],
            'previous_revision': existing['revision'],
            'before_revision': existing['revision'],
            'state': existing['state'],
            'healthy': existing['healthy'],
            'already_staged': True,
            'unchanged': True,
            'applied': False,
            'would_apply': False,
            'dry_run': dry_run,
            'approved': approved,
            'approval_required': True,
            'validation': 'valid',
            'valid': True,
            'candidate_pinned': True,
            'candidate_sha': candidate_sha,
            'plan': plan_summary,
            'plan_summary': plan_summary,
            'canary_isolation': isolation,
            'broad_rollout_allowed': summary['broad_rollout_allowed'],
            'rollout': summary,
            'production_restart_required': False,
            'production_restart_performed': False,
            'fleet_rollout_performed': False,
            'automatic_rollout_supported': False,
            'warnings': warnings,
            'observed_at': w.now(),
        }

    def select_existing(rows):
        same = next((row for row in rows if row['plan_id'] == plan_id), None)
        active_other = next(
            (row for row in rows
             if row['plan_id'] != plan_id and row['state'] in ACTIVE_STATES),
            None)
        return same, active_other

    source_rev, canary_rev, isolation, marker, rows = gather()
    same, active_other = select_existing(rows)
    current_rev = same['revision'] if same else ''
    if expected_revision and expected_revision != (str(current_rev) if current_rev != '' else ''):
        return conflict_payload(current_rev if current_rev != '' else '')
    if active_other is not None:
        return conflict_rollout(active_other)
    if same is not None:
        if same['candidate_sha'] != candidate_sha:
            return conflict_rollout(same)
        if same['state'] in ACTIVE_STATES:
            if not _marker_matches_row(marker, same):
                return {
                    'bot': source,
                    'source_bot': source,
                    'canary_id': canary,
                    'plan_id': plan_id,
                    'code': 'marker_mismatch',
                    'error': 'Canary upgrade marker does not match the staged rollout',
                    'applied': False,
                    'would_apply': False,
                    'dry_run': dry_run,
                    'approved': approved,
                    'approval_required': True,
                    'broad_rollout_allowed': False,
                    'production_restart_required': False,
                    'production_restart_performed': False,
                    'fleet_rollout_performed': False,
                    'observed_at': w.now(),
                }
            return idempotent(same, marker)

    proposed_change = {
        'candidate_sha': candidate_sha,
        'marker_filename': MARKER_NAME,
        'canary_baseline_revision': canary_rev,
        'previous_marker_digest': marker['digest'] if marker['present'] else '',
        'previous_marker_absent': not marker['present'],
    }
    rollback_plan = {
        'available': True,
        'backup_kind': 'marker_baseline_only',
        'production_backup_required': True,
        'secrets_copied': False,
        'note': 'Only the prior canary upgrade marker baseline is recorded; no credentials, sessions, or source profile content are copied.',
    }
    warnings, limitations = _warnings_limitations(marker, isolation)
    base_result = {
        'bot': source,
        'source_bot': source,
        'canary_id': canary,
        'plan_id': plan_id,
        'rollout_id': _rollout_id(source, canary, plan_id),
        'revision': current_rev if current_rev != '' else '',
        'previous_revision': current_rev if current_rev != '' else '',
        'before_revision': current_rev if current_rev != '' else '',
        'target_revision': (same['revision'] + 1) if same is not None else 1,
        'validation': 'valid',
        'valid': True,
        'dry_run': dry_run,
        'approved': approved,
        'approval_required': True,
        'applied': False,
        'would_apply': True,
        'candidate_pinned': True,
        'candidate_sha': candidate_sha,
        'plan': plan_summary,
        'plan_summary': plan_summary,
        'canary_isolation': isolation,
        'canary_isolation_summary': isolation,
        'proposed_change': proposed_change,
        'rollback_plan': rollback_plan,
        'source_revision': source_rev,
        'canary_revision': canary_rev,
        'production_restart_required': False,
        'production_restart_performed': False,
        'broad_rollout_allowed': False,
        'fleet_rollout_performed': False,
        'automatic_rollout_supported': False,
        'auto_upgrade_allowed': False,
        'warnings': warnings,
        'limitations': limitations,
        'observed_at': observed,
    }

    if dry_run:
        return base_result
    if approved is not True:
        return {
            'bot': source,
            'source_bot': source,
            'canary_id': canary,
            'plan_id': plan_id,
            'code': 'approval_required',
            'error': 'Explicit operator approval is required to stage a canary upgrade',
            'applied': False,
            'would_apply': False,
            'dry_run': False,
            'approved': False,
            'approval_required': True,
            'validation': 'valid',
            'valid': True,
            'broad_rollout_allowed': False,
            'production_restart_required': False,
            'production_restart_performed': False,
            'fleet_rollout_performed': False,
            'automatic_rollout_supported': False,
            'auto_upgrade_allowed': False,
            'before': _row_public(same) if same is not None else {},
            'observed_at': w.now(),
        }

    with _locked_profiles(source_home, canary_home, write_canary=True):
        # Revalidate under locks before creating or mutating any store.
        source_rev2, canary_rev2, isolation2, marker2, rows2 = gather()
        if source_rev2 != source_rev:
            return {
                'bot': source,
                'source_bot': source,
                'canary_id': canary,
                'plan_id': plan_id,
                'code': 'source_changed',
                'error': 'Source profile changed; refresh before retrying',
                'applied': False,
                'would_apply': False,
                'dry_run': False,
                'approved': approved,
                'approval_required': True,
                'source_unchanged': False,
                'broad_rollout_allowed': False,
                'production_restart_required': False,
                'production_restart_performed': False,
                'fleet_rollout_performed': False,
                'observed_at': w.now(),
            }
        same, active_other = select_existing(rows2)
        current_rev = same['revision'] if same else ''
        if expected_revision and expected_revision != (str(current_rev) if current_rev != '' else ''):
            return conflict_payload(current_rev if current_rev != '' else '')
        if active_other is not None:
            return conflict_rollout(active_other)
        if same is not None:
            if same['candidate_sha'] != candidate_sha:
                return conflict_rollout(same)
            if same['state'] in ACTIVE_STATES:
                if not _marker_matches_row(marker2, same):
                    return {
                        'bot': source,
                        'source_bot': source,
                        'canary_id': canary,
                        'plan_id': plan_id,
                        'code': 'marker_mismatch',
                        'error': 'Canary upgrade marker does not match the staged rollout',
                        'applied': False,
                        'would_apply': False,
                        'dry_run': False,
                        'approved': approved,
                        'approval_required': True,
                        'broad_rollout_allowed': False,
                        'production_restart_required': False,
                        'production_restart_performed': False,
                        'fleet_rollout_performed': False,
                        'observed_at': w.now(),
                    }
                return idempotent(same, marker2)

        before_rev = same['revision'] if same is not None else ''
        new_revision = (same['revision'] + 1) if same is not None else 1
        now = w.now()
        prior_marker_text = marker2['raw'] if marker2['present'] else None
        prior_marker_digest = marker2['digest'] if marker2['present'] else ''
        payload = _marker_payload(plan_id, candidate_sha, plan, now, new_revision)
        marker_text = _marker_text(payload)
        expected_marker_digest = _sha256_text(marker_text)
        created_at = same['created_at'] if same is not None else now
        record = {
            'bot': source,
            'canary_id': canary,
            'plan_id': plan_id,
            'candidate_sha': candidate_sha,
            'state': 'staged',
            'revision': new_revision,
            'prior_marker_digest': prior_marker_digest,
            'prior_marker_json': prior_marker_text,
            'marker_digest': expected_marker_digest,
            'staged_at': now,
            'verified_at': '',
            'healthy': None,
            'inference_json': '',
            'receipt_json': '',
            'blocked_reasons_json': '[]',
            'rolled_back_at': '',
            'rollback_reason': '',
            'created_at': created_at,
            'updated_at': now,
        }
        previous_record = None
        if same is not None:
            previous_record = {
                'bot': same['bot'],
                'canary_id': same['canary_id'],
                'plan_id': same['plan_id'],
                'candidate_sha': same['candidate_sha'],
                'state': same['state'],
                'revision': same['revision'],
                'prior_marker_digest': same['prior_marker_digest'],
                'prior_marker_json': same['prior_marker_json'],
                'marker_digest': same['marker_digest'],
                'staged_at': same['staged_at'],
                'verified_at': same['verified_at'],
                'healthy': same['healthy'],
                'inference_json': _json_text(same['inference']) if same.get('inference') is not None else '',
                'receipt_json': _json_text(same['receipt']) if same.get('receipt') is not None else '',
                'blocked_reasons_json': _json_text(same.get('blocked_reasons') or []),
                'rolled_back_at': same['rolled_back_at'],
                'rollback_reason': same['rollback_reason'],
                'created_at': same['created_at'],
                'updated_at': same['updated_at'],
            }
        marker_written = False
        db_committed = False
        audit_done = False
        try:
            _write_marker_text(canary_home, marker_text)
            marker_written = True
            if _source_revision(source_home) != source_rev:
                raise b.BridgeError('Source profile changed during staging')
            with _write_store() as db:
                db.execute('BEGIN IMMEDIATE')
                try:
                    current = db.execute(
                        'SELECT * FROM rollouts WHERE bot=? AND canary_id=? AND plan_id=?',
                        (source, canary, plan_id)).fetchone()
                    current_row = _row_from_db(current) if current is not None else None
                    if current_row is not None:
                        if current_row['revision'] != (same['revision'] if same else None):
                            raise b.BridgeError('Canary upgrade rollout changed concurrently')
                        if current_row['state'] in ACTIVE_STATES:
                            raise b.BridgeError('Canary upgrade rollout changed concurrently')
                    active = db.execute(
                        'SELECT plan_id FROM rollouts WHERE bot=? AND canary_id=? '
                        'AND plan_id<>? AND state IN (?,?,?,?) LIMIT 1',
                        (source, canary, plan_id, *sorted(ACTIVE_STATES))).fetchone()
                    if active is not None:
                        raise b.BridgeError('Canary upgrade rollout changed concurrently')
                    _write_rollout_row(db, record)
                    db.commit()
                    db_committed = True
                except sqlite3.Error:
                    db.rollback()
                    raise b.BridgeError('Canary upgrade store is unavailable') from None
                except BaseException:
                    db.rollback()
                    raise
            if _source_revision(source_home) != source_rev:
                raise b.BridgeError('Source profile changed during staging')
            w.record_audit(
                source, 'stage_canary_upgrade', 'admin',
                revision=new_revision, before_hash=before_rev,
                after_hash=new_revision, outcome='success')
            audit_done = True
        except Exception as exc:
            if db_committed:
                try:
                    with _write_store() as db:
                        db.execute('BEGIN IMMEDIATE')
                        if previous_record is not None:
                            _write_rollout_row(db, previous_record)
                        else:
                            db.execute(
                                'DELETE FROM rollouts WHERE bot=? AND canary_id=? AND plan_id=?',
                                (source, canary, plan_id))
                        db.commit()
                except Exception:
                    pass
            if marker_written or _marker_exists(canary_home):
                try:
                    _restore_marker_baseline(
                        canary_home, prior_marker_text, prior_marker_digest)
                except Exception:
                    pass
            if isinstance(exc, b.BridgeError):
                raise
            raise b.BridgeError('Cannot stage canary upgrade safely') from None
        if not audit_done:
            raise b.BridgeError('Cannot record canary upgrade audit receipt')

    result = dict(base_result)
    summary = _row_public(record)
    result.update({
        'revision': new_revision,
        'previous_revision': before_rev,
        'before_revision': before_rev,
        'state': 'staged',
        'healthy': None,
        'applied': True,
        'would_apply': True,
        'dry_run': False,
        'approved': True,
        'approval_required': True,
        'canary_marker_digest': expected_marker_digest,
        'marker_digest': expected_marker_digest,
        'marker': {
            'filename': MARKER_NAME,
            'state': 'staged',
            'digest': expected_marker_digest,
            'plan_id': plan_id,
            'candidate_sha': candidate_sha,
        },
        'source_revision_unchanged': True,
        'source_unchanged': True,
        'canary_isolation': isolation2,
        'canary_isolation_summary': isolation2,
        'rollback_available': True,
        'rollout': summary,
        'audit': _audit_meta(
            'stage_canary_upgrade', 'admin', new_revision, before_rev, new_revision),
        'warnings': _warnings_limitations(marker2, isolation2)[0],
        'limitations': _warnings_limitations(marker2, isolation2)[1],
        'observed_at': w.now(),
    })
    return result


def verify_canary_upgrade(plan_id: str, bot: str, canary_id: str,
                          receipt_canary_id: str = '', dry_run: bool = True) -> dict:
    """Preview or apply one canary inference probe plus one verified receipt check."""
    dry_run = _validate_dry_run(dry_run)
    source, canary = _authorize_pair(bot, canary_id, 'operate')
    receipt_canary_id = _validate_receipt_canary_id(receipt_canary_id)
    plan = _load_plan(plan_id)
    candidate_sha = _plan_candidate(plan)
    if candidate_sha is None:
        return {
            'bot': source,
            'source_bot': source,
            'canary_id': canary,
            'plan_id': plan_id,
            'code': 'candidate_unpinned',
            'error': 'Upgrade plan does not pin a valid candidate SHA; replan before verifying',
            'applied': False,
            'dry_run': dry_run,
            'healthy': False,
            'broad_rollout_allowed': False,
            'production_restart_required': False,
            'production_restart_performed': False,
            'fleet_rollout_performed': False,
            'automatic_rollout_supported': False,
            'observed_at': w.now(),
        }
    plan_summary = _plan_summary(plan_id, plan, candidate_sha)
    _, source_home = b._profile_home(source)
    try:
        _, canary_home = b._profile_home(canary)
    except b.BridgeError as exc:
        message = str(exc).lower()
        if 'not found' in message or 'not a hermes profile' in message:
            raise b.BridgeError('Canary profile not found or not trusted') from None
        raise
    if source_home == canary_home:
        raise b.BridgeError('Canary profile must differ from source bot')

    def marker_mismatch_payload(error='Canary upgrade marker does not match the rollout'):
        return {
            'bot': source,
            'source_bot': source,
            'canary_id': canary,
            'plan_id': plan_id,
            'code': 'marker_mismatch',
            'error': error,
            'applied': False,
            'dry_run': dry_run,
            'healthy': False,
            'broad_rollout_allowed': False,
            'plan': plan_summary,
            'plan_summary': plan_summary,
            'production_restart_required': False,
            'production_restart_performed': False,
            'fleet_rollout_performed': False,
            'automatic_rollout_supported': False,
            'observed_at': w.now(),
        }

    def base_rollout_missing(code, error):
        return {
            'bot': source,
            'source_bot': source,
            'canary_id': canary,
            'plan_id': plan_id,
            'code': code,
            'error': error,
            'applied': False,
            'dry_run': dry_run,
            'healthy': False,
            'broad_rollout_allowed': False,
            'plan': plan_summary,
            'plan_summary': plan_summary,
            'production_restart_required': False,
            'production_restart_performed': False,
            'fleet_rollout_performed': False,
            'automatic_rollout_supported': False,
            'observed_at': w.now(),
        }

    source_rev = _source_revision(source_home)
    try:
        isolation, isolation_problems = _isolation(
            source, source_home, canary, canary_home)
    except b.BridgeError:
        raise
    try:
        marker = _read_marker(canary_home)
    except b.BridgeError:
        return marker_mismatch_payload(
            'Canary upgrade marker is unavailable or invalid')
    with _read_store_rows(source, canary, plan_id) as rows:
        row = rows[0] if rows else None
    if row is None:
        return base_rollout_missing(
            'rollout_not_found', 'Canary upgrade rollout not found; stage an approved plan first')
    if row['state'] == 'rolled_back':
        return base_rollout_missing(
            'rollout_rolled_back', 'Canary upgrade rollout was rolled back')
    if row['state'] not in ACTIVE_STATES or row['candidate_sha'] != candidate_sha:
        raise b.BridgeError('Canary upgrade rollout is inconsistent')
    if not _marker_matches_row(marker, row):
        return marker_mismatch_payload()

    precheck = _static_precheck(canary_home)
    preview_receipt, preview_receipt_error, preview_receipt_message = _find_receipt(
        canary, receipt_canary_id)
    public_row = _row_public(row)
    preview_receipt_safe = (
        _sanitize_value(preview_receipt)
        if isinstance(preview_receipt, dict) else preview_receipt)
    observed = w.now()

    if dry_run:
        preview_allowed = bool(
            public_row['broad_rollout_allowed']
            and not isolation_problems
            and precheck.get('static_inference_ready') is True
            and isinstance(preview_receipt, dict)
            and preview_receipt.get('verified') is True)
        return {
            'bot': source,
            'source_bot': source,
            'canary_id': canary,
            'plan_id': plan_id,
            'rollout_id': public_row['rollout_id'],
            'revision': row['revision'],
            'previous_revision': row['revision'],
            'state': row['state'],
            'healthy': row['healthy'],
            'dry_run': True,
            'applied': False,
            'validation': 'valid',
            'valid': True,
            'plan': plan_summary,
            'plan_summary': plan_summary,
            'canary_isolation': isolation,
            'canary_isolation_summary': isolation,
            'canary_still_isolated': not isolation_problems,
            'source_revision': source_rev,
            'source_unchanged': True,
            'precheck': precheck,
            'latest_receipt': preview_receipt_safe,
            'receipt': preview_receipt_safe,
            'receipt_error': preview_receipt_error or '',
            'receipt_error_message': preview_receipt_message or '',
            'would_run_inference': True,
            'broad_rollout_allowed': preview_allowed,
            'rollout': public_row,
            'production_restart_required': False,
            'production_restart_performed': False,
            'fleet_rollout_performed': False,
            'automatic_rollout_supported': False,
            'auto_upgrade_allowed': False,
            'warnings': _warnings_limitations(marker, isolation)[0],
            'limitations': _warnings_limitations(marker, isolation)[1],
            'observed_at': observed,
        }

    with _locked_profiles(source_home, canary_home, write_canary=True):
        source_rev_lock = _source_revision(source_home)
        if source_rev_lock != source_rev:
            return {
                'bot': source,
                'source_bot': source,
                'canary_id': canary,
                'plan_id': plan_id,
                'code': 'source_changed',
                'error': 'Source profile changed; refresh before retrying',
                'applied': False,
                'dry_run': False,
                'healthy': False,
                'source_unchanged': False,
                'broad_rollout_allowed': False,
                'production_restart_required': False,
                'production_restart_performed': False,
                'fleet_rollout_performed': False,
                'observed_at': w.now(),
            }
        with _read_store_rows(source, canary, plan_id) as rows:
            current = rows[0] if rows else None
        if current is None:
            return base_rollout_missing(
                'rollout_not_found', 'Canary upgrade rollout not found; stage an approved plan first')
        if current['state'] == 'rolled_back':
            return base_rollout_missing(
                'rollout_rolled_back', 'Canary upgrade rollout was rolled back')
        if current['revision'] != row['revision'] or current['state'] != row['state']:
            return {
                'bot': source,
                'source_bot': source,
                'canary_id': canary,
                'plan_id': plan_id,
                'code': 'rollout_conflict',
                'error': 'Canary upgrade rollout changed concurrently',
                'applied': False,
                'dry_run': False,
                'healthy': False,
                'broad_rollout_allowed': False,
                'production_restart_required': False,
                'production_restart_performed': False,
                'fleet_rollout_performed': False,
                'observed_at': w.now(),
            }
        try:
            marker_lock = _read_marker(canary_home)
        except b.BridgeError:
            return marker_mismatch_payload(
                'Canary upgrade marker is unavailable or invalid')
        if not _marker_matches_row(marker_lock, current):
            return marker_mismatch_payload()
        isolation_lock, problems_lock = _isolation(
            source, source_home, canary, canary_home)
        precheck_lock = _static_precheck(canary_home)
        blocked_reasons = []
        seen_codes = set()

        def add_reason(code, message):
            item = _blocked(code, message)
            if item['code'] not in seen_codes:
                seen_codes.add(item['code'])
                blocked_reasons.append(item)

        for code, message in problems_lock:
            add_reason(code, message)

        if problems_lock:
            inference_summary = {
                'executed': False,
                'ready': False,
                'code': 'not_run_canary_not_isolated',
                'error': 'Inference probe was not run because the canary is not isolated',
                'provider': precheck_lock.get('provider', ''),
                'model': precheck_lock.get('model', ''),
                'latency_ms': None,
                'observed_at': w.now(),
                'api_credential_state': precheck_lock.get('api_credential_state', ''),
                'provider_authenticated': precheck_lock.get('provider_authenticated', 'unknown'),
            }
        else:
            inference_summary = _run_inference_probe(canary)
            if not inference_summary.get('ready'):
                add_reason(
                    inference_summary.get('code') or 'inference_failed',
                    inference_summary.get('error')
                    or 'Canary inference probe did not report ready')

        if not precheck_lock.get('static_inference_ready'):
            if inference_summary.get('ready') or not problems_lock:
                if inference_summary.get('ready'):
                    add_reason(
                        'static_readiness_unhealthy',
                        'Canary static credential/model checks are not healthy')

        isolation_after, problems_after = _isolation(
            source, source_home, canary, canary_home)
        for code, message in problems_after:
            add_reason(code, message)

        receipt_summary, receipt_error, receipt_message = _find_receipt(
            canary, receipt_canary_id)
        if receipt_error:
            add_reason(receipt_error, receipt_message)
        elif not receipt_summary or not receipt_summary.get('verified'):
            add_reason('missing_receipt', 'No verified canary delivery receipt was found')

        try:
            marker_final = _read_marker(canary_home)
        except b.BridgeError:
            return marker_mismatch_payload(
                'Canary upgrade marker is unavailable or invalid')
        if not _marker_matches_row(marker_final, current):
            return marker_mismatch_payload(
                'Canary upgrade marker changed during verification')

        if _source_revision(source_home) != source_rev:
            return {
                'bot': source,
                'source_bot': source,
                'canary_id': canary,
                'plan_id': plan_id,
                'code': 'source_changed',
                'error': 'Source profile changed during verification',
                'applied': False,
                'dry_run': False,
                'healthy': False,
                'source_unchanged': False,
                'broad_rollout_allowed': False,
                'production_restart_required': False,
                'production_restart_performed': False,
                'fleet_rollout_performed': False,
                'observed_at': w.now(),
            }

        healthy = bool(
            not blocked_reasons
            and inference_summary.get('ready') is True
            and precheck_lock.get('static_inference_ready') is True
            and receipt_summary is not None and receipt_summary.get('verified') is True
            and not problems_lock and not problems_after)
        if healthy:
            new_state = 'verified_healthy'
            primary_code = ''
            primary_message = ''
            outcome = 'success'
        else:
            primary = blocked_reasons[0] if blocked_reasons else _blocked(
                'unhealthy_canary', 'Canary verification did not pass')
            if not blocked_reasons:
                blocked_reasons.append(primary)
            primary_code = primary['code']
            primary_message = primary['message']
            if primary_code in MISSING_RECEIPT_CODES and len(blocked_reasons) == 1:
                new_state = 'blocked_missing_receipt'
            else:
                new_state = 'blocked_unhealthy'
            outcome = primary_code
        previous_revision = current['revision']
        new_revision = previous_revision + 1
        now = w.now()
        if receipt_summary is not None:
            receipt_summary = _sanitize_value(receipt_summary)
        inference_summary = _sanitize_value(inference_summary)
        prior_record = {
            'bot': current['bot'],
            'canary_id': current['canary_id'],
            'plan_id': current['plan_id'],
            'candidate_sha': current['candidate_sha'],
            'state': current['state'],
            'revision': current['revision'],
            'prior_marker_digest': current['prior_marker_digest'],
            'prior_marker_json': current['prior_marker_json'],
            'marker_digest': current['marker_digest'],
            'staged_at': current['staged_at'],
            'verified_at': current['verified_at'],
            'healthy': current['healthy'],
            'inference_json': _json_text(current['inference']) if current.get('inference') is not None else '',
            'receipt_json': _json_text(current['receipt']) if current.get('receipt') is not None else '',
            'blocked_reasons_json': _json_text(current.get('blocked_reasons') or []),
            'rolled_back_at': current['rolled_back_at'],
            'rollback_reason': current['rollback_reason'],
            'created_at': current['created_at'],
            'updated_at': current['updated_at'],
        }
        db_committed = False
        try:
            with _write_store() as db:
                db.execute('BEGIN IMMEDIATE')
                try:
                    db.execute(
                        'UPDATE rollouts SET state=?, revision=?, healthy=?, verified_at=?, '
                        'inference_json=?, receipt_json=?, blocked_reasons_json=?, updated_at=? '
                        'WHERE bot=? AND canary_id=? AND plan_id=? AND revision=?',
                        (new_state, new_revision, 1 if healthy else 0, now,
                         _json_text(inference_summary),
                         _json_text(receipt_summary) if receipt_summary is not None else '',
                         _json_text(blocked_reasons), now,
                         source, canary, plan_id, previous_revision))
                    if db.total_changes != 1:
                        raise sqlite3.OperationalError('rollout changed concurrently')
                    db.commit()
                    db_committed = True
                except sqlite3.Error:
                    db.rollback()
                    raise b.BridgeError('Canary upgrade rollout changed concurrently') from None
                except BaseException:
                    db.rollback()
                    raise
            w.record_audit(
                source, 'verify_canary_upgrade', 'operate',
                revision=new_revision, before_hash=previous_revision,
                after_hash=new_revision, outcome=outcome,
                error=primary_code if not healthy else '')
        except Exception as exc:
            if db_committed:
                try:
                    with _write_store() as db:
                        db.execute('BEGIN IMMEDIATE')
                        _write_rollout_row(db, prior_record)
                        db.commit()
                except Exception:
                    pass
            if isinstance(exc, b.BridgeError):
                raise
            raise b.BridgeError('Cannot record canary verification safely') from None

        with _read_store_rows(source, canary, plan_id) as rows:
            updated_row = rows[0] if rows else None
        public_updated = _row_public(updated_row)
        source_unchanged = _source_revision(source_home) == source_rev
        return {
            'bot': source,
            'source_bot': source,
            'canary_id': canary,
            'plan_id': plan_id,
            'rollout_id': _rollout_id(source, canary, plan_id),
            'revision': new_revision,
            'previous_revision': previous_revision,
            'before_revision': previous_revision,
            'state': new_state,
            'healthy': healthy,
            'applied': True,
            'dry_run': False,
            'validation': 'valid',
            'valid': True,
            'plan': plan_summary,
            'plan_summary': plan_summary,
            'canary_isolation': isolation_after,
            'canary_isolation_summary': isolation_after,
            'canary_still_isolated': not problems_after,
            'source_revision': source_rev,
            'source_unchanged': source_unchanged,
            'precheck': precheck_lock,
            'verification': {
                'inference': inference_summary,
                'receipt': receipt_summary,
            },
            'inference': inference_summary,
            'receipt': receipt_summary,
            'blocked_reasons': blocked_reasons,
            'blocked_reason_codes': [item['code'] for item in blocked_reasons],
            'rollout': public_updated,
            'broad_rollout_allowed': bool(healthy),
            'broad_rollout_block_reason': '' if healthy else primary_code,
            'production_restart_required': False,
            'production_restart_performed': False,
            'fleet_rollout_performed': False,
            'automatic_rollout_supported': False,
            'auto_upgrade_allowed': False,
            'automatic_rollback_performed': False,
            'audit': _audit_meta(
                'verify_canary_upgrade', 'operate', new_revision,
                previous_revision, new_revision, outcome=outcome),
            'warnings': _warnings_limitations(marker_lock, isolation_after)[0],
            'limitations': _warnings_limitations(marker_lock, isolation_after)[1],
            'observed_at': w.now(),
        }


def rollback_canary_upgrade(bot: str, canary_id: str, plan_id: str = '',
                            reason: str = '', dry_run: bool = True) -> dict:
    """Preview or apply a marker-only canary rollout rollback."""
    dry_run = _validate_dry_run(dry_run)
    source, canary = _authorize_pair(bot, canary_id, 'operate')
    reason = _validate_reason(reason)
    if plan_id != '' and (not isinstance(plan_id, str) or not PLAN_ID_RE.fullmatch(plan_id)):
        raise b.BridgeError('Invalid plan_id')
    _, source_home = b._profile_home(source)
    try:
        _, canary_home = b._profile_home(canary)
    except b.BridgeError as exc:
        message = str(exc).lower()
        if 'not found' in message or 'not a hermes profile' in message:
            raise b.BridgeError('Canary profile not found or not trusted') from None
        raise
    if source_home == canary_home:
        raise b.BridgeError('Canary profile must differ from source bot')
    source_rev = _source_revision(source_home)
    with _read_store_rows(source, canary, plan_id) as rows:
        all_rows = list(rows)
    if plan_id:
        row = all_rows[0] if all_rows else None
        if row is None:
            return {
                'bot': source,
                'source_bot': source,
                'canary_id': canary,
                'plan_id': plan_id,
                'code': 'rollout_not_found',
                'error': 'Canary upgrade rollout not found',
                'applied': False,
                'dry_run': dry_run,
                'state': '',
                'production_restart_required': False,
                'production_restart_performed': False,
                'fleet_rollout_performed': False,
                'automatic_rollout_supported': False,
                'observed_at': w.now(),
            }
    else:
        active_rows = [item for item in all_rows if item['state'] in ACTIVE_STATES]
        if len(active_rows) > 1:
            return {
                'bot': source,
                'source_bot': source,
                'canary_id': canary,
                'code': 'rollout_ambiguous',
                'error': 'Multiple active canary rollouts exist; specify plan_id',
                'applied': False,
                'dry_run': dry_run,
                'production_restart_required': False,
                'production_restart_performed': False,
                'fleet_rollout_performed': False,
                'automatic_rollout_supported': False,
                'observed_at': w.now(),
            }
        if active_rows:
            row = active_rows[0]
        elif len(all_rows) == 1 and all_rows[0]['state'] == 'rolled_back':
            row = all_rows[0]
        elif not all_rows:
            return {
                'bot': source,
                'source_bot': source,
                'canary_id': canary,
                'code': 'rollout_not_found',
                'error': 'Canary upgrade rollout not found',
                'applied': False,
                'dry_run': dry_run,
                'state': '',
                'production_restart_required': False,
                'production_restart_performed': False,
                'fleet_rollout_performed': False,
                'automatic_rollout_supported': False,
                'observed_at': w.now(),
            }
        else:
            row = all_rows[0]
    if row['state'] == 'rolled_back':
        public = _row_public(row)
        return {
            'bot': source,
            'source_bot': source,
            'canary_id': canary,
            'plan_id': row['plan_id'],
            'rollout_id': public['rollout_id'],
            'revision': row['revision'],
            'state': 'rolled_back',
            'already_rolled_back': True,
            'applied': False,
            'dry_run': dry_run,
            'would_apply': False,
            'healthy': False,
            'broad_rollout_allowed': False,
            'rollout': public,
            'production_restart_required': False,
            'production_restart_performed': False,
            'fleet_rollout_performed': False,
            'automatic_rollout_supported': False,
            'observed_at': w.now(),
        }
    try:
        marker = _read_marker(canary_home)
    except b.BridgeError:
        raise b.BridgeError('Canary upgrade marker is unavailable or invalid') from None
    if not _marker_matches_row(marker, row):
        raise b.BridgeError('Canary upgrade marker does not match the rollout')
    try:
        isolation, isolation_problems = _isolation(
            source, source_home, canary, canary_home)
    except b.BridgeError:
        raise
    public_row = _row_public(row)
    baseline_available = bool(
        row['prior_marker_json'] is not None or row['prior_marker_digest'] == '')
    actions = [
        'restore prior canary_upgrade.json baseline (delete or restore prior content)',
        'mark rollout rolled_back',
        'keep source/fleet untouched',
        'no production restart',
    ]
    rollback_plan = {
        'actions': actions,
        'baseline_available': baseline_available,
        'backup_kind': 'marker_baseline_only',
        'prior_marker_absent': row['prior_marker_json'] is None,
        'prior_marker_digest': row['prior_marker_digest'],
        'secrets_copied': False,
        'production_backup_required': True,
        'note': 'Only the canary marker baseline is restored; source profile, fleet, credentials, schedules and services are not modified.',
    }
    if dry_run:
        return {
            'bot': source,
            'source_bot': source,
            'canary_id': canary,
            'plan_id': row['plan_id'],
            'rollout_id': public_row['rollout_id'],
            'revision': row['revision'],
            'previous_revision': row['revision'],
            'before_state': row['state'],
            'state': row['state'],
            'healthy': row['healthy'],
            'broad_rollout_allowed': bool(
                public_row['broad_rollout_allowed'] and not isolation_problems),
            'dry_run': True,
            'applied': False,
            'would_apply': True,
            'rollout': public_row,
            'canary_marker_present': marker['present'],
            'canary_marker_digest': marker['digest'],
            'marker': _marker_public(marker),
            'canary_isolation': isolation,
            'canary_isolated': isolation.get('isolated') is True,
            'rollback_plan': rollback_plan,
            'production_restart_required': False,
            'production_restart_performed': False,
            'fleet_rollout_performed': False,
            'automatic_rollout_supported': False,
            'observed_at': w.now(),
        }

    with _locked_profiles(source_home, canary_home, write_canary=True):
        if _source_revision(source_home) != source_rev:
            return {
                'bot': source,
                'source_bot': source,
                'canary_id': canary,
                'plan_id': row['plan_id'],
                'code': 'source_changed',
                'error': 'Source profile changed; refresh before retrying',
                'applied': False,
                'dry_run': False,
                'state': row['state'],
                'source_unchanged': False,
                'broad_rollout_allowed': False,
                'production_restart_required': False,
                'production_restart_performed': False,
                'fleet_rollout_performed': False,
                'observed_at': w.now(),
            }
        with _read_store_rows(source, canary, row['plan_id']) as rows:
            current = rows[0] if rows else None
        if current is None or current['revision'] != row['revision']:
            return {
                'bot': source,
                'source_bot': source,
                'canary_id': canary,
                'plan_id': row['plan_id'],
                'code': 'rollout_conflict',
                'error': 'Canary upgrade rollout changed concurrently',
                'applied': False,
                'dry_run': False,
                'state': '',
                'broad_rollout_allowed': False,
                'production_restart_required': False,
                'production_restart_performed': False,
                'fleet_rollout_performed': False,
                'observed_at': w.now(),
            }
        if current['state'] == 'rolled_back':
            public = _row_public(current)
            return {
                'bot': source,
                'source_bot': source,
                'canary_id': canary,
                'plan_id': current['plan_id'],
                'rollout_id': public['rollout_id'],
                'revision': current['revision'],
                'state': 'rolled_back',
                'already_rolled_back': True,
                'applied': False,
                'dry_run': False,
                'would_apply': False,
                'healthy': False,
                'broad_rollout_allowed': False,
                'rollout': public,
                'production_restart_required': False,
                'production_restart_performed': False,
                'fleet_rollout_performed': False,
                'automatic_rollout_supported': False,
                'observed_at': w.now(),
            }
        try:
            marker_lock = _read_marker(canary_home)
        except b.BridgeError:
            raise b.BridgeError('Canary upgrade marker is unavailable or invalid') from None
        if not _marker_matches_row(marker_lock, current):
            raise b.BridgeError('Canary upgrade marker does not match the rollout')
        prior_text = current['prior_marker_json']
        prior_digest = current['prior_marker_digest']
        staged_text = marker_lock['raw']
        staged_digest = marker_lock['digest']
        marker_restore = None
        try:
            marker_restore = _restore_marker_baseline(
                canary_home, prior_text, prior_digest)
        except b.BridgeError:
            raise
        except Exception:
            raise b.BridgeError('Cannot restore canary upgrade marker baseline') from None
        previous_revision = current['revision']
        new_revision = previous_revision + 1
        now = w.now()
        safe_reason = _safe_text(reason, MAX_REASON)
        prior_record = {
            'bot': current['bot'],
            'canary_id': current['canary_id'],
            'plan_id': current['plan_id'],
            'candidate_sha': current['candidate_sha'],
            'state': current['state'],
            'revision': current['revision'],
            'prior_marker_digest': current['prior_marker_digest'],
            'prior_marker_json': current['prior_marker_json'],
            'marker_digest': current['marker_digest'],
            'staged_at': current['staged_at'],
            'verified_at': current['verified_at'],
            'healthy': current['healthy'],
            'inference_json': _json_text(current['inference']) if current.get('inference') is not None else '',
            'receipt_json': _json_text(current['receipt']) if current.get('receipt') is not None else '',
            'blocked_reasons_json': _json_text(current.get('blocked_reasons') or []),
            'rolled_back_at': current['rolled_back_at'],
            'rollback_reason': current['rollback_reason'],
            'created_at': current['created_at'],
            'updated_at': current['updated_at'],
        }
        db_committed = False
        audit_done = False
        try:
            with _write_store() as db:
                db.execute('BEGIN IMMEDIATE')
                try:
                    db.execute(
                        'UPDATE rollouts SET state=?, revision=?, healthy=0, '
                        'rolled_back_at=?, rollback_reason=?, updated_at=? '
                        'WHERE bot=? AND canary_id=? AND plan_id=? AND revision=?',
                        ('rolled_back', new_revision, now, safe_reason, now,
                         source, canary, current['plan_id'], previous_revision))
                    if db.total_changes != 1:
                        raise sqlite3.OperationalError('rollout changed concurrently')
                    db.commit()
                    db_committed = True
                except sqlite3.Error:
                    db.rollback()
                    raise b.BridgeError('Canary upgrade rollout changed concurrently') from None
                except BaseException:
                    db.rollback()
                    raise
            w.record_audit(
                source, 'rollback_canary_upgrade', 'operate',
                revision=new_revision, before_hash=previous_revision,
                after_hash=new_revision, outcome='success')
            audit_done = True
        except Exception as exc:
            if not audit_done:
                try:
                    if db_committed:
                        with _write_store() as db:
                            db.execute('BEGIN IMMEDIATE')
                            _write_rollout_row(db, prior_record)
                            db.commit()
                    _write_marker_text(canary_home, staged_text)
                except Exception:
                    pass
            if isinstance(exc, b.BridgeError):
                raise
            raise b.BridgeError('Cannot roll back canary upgrade safely') from None
        if not audit_done:
            raise b.BridgeError('Cannot record canary rollback audit receipt')
        source_unchanged = _source_revision(source_home) == source_rev
        if not source_unchanged:
            # Compensate a concurrent source profile mutation; rollback never touches source.
            try:
                with _write_store() as db:
                    db.execute('BEGIN IMMEDIATE')
                    _write_rollout_row(db, prior_record)
                    db.commit()
                _write_marker_text(canary_home, staged_text)
                w.record_audit(
                    source, 'rollback_canary_upgrade', 'operate',
                    revision=previous_revision, before_hash=previous_revision,
                    after_hash=previous_revision, outcome='error',
                    error='source_changed')
            except Exception:
                pass
            return {
                'bot': source,
                'source_bot': source,
                'canary_id': canary,
                'plan_id': current['plan_id'],
                'code': 'source_changed',
                'error': 'Source profile changed during rollback',
                'applied': False,
                'dry_run': False,
                'state': current['state'],
                'source_unchanged': False,
                'broad_rollout_allowed': False,
                'production_restart_required': False,
                'production_restart_performed': False,
                'fleet_rollout_performed': False,
                'observed_at': w.now(),
            }
        with _read_store_rows(source, canary, current['plan_id']) as rows:
            updated_row = rows[0] if rows else None
        public_updated = _row_public(updated_row)
        marker_after = _marker_public_safe(canary_home)
        return {
            'bot': source,
            'source_bot': source,
            'canary_id': canary,
            'plan_id': current['plan_id'],
            'rollout_id': _rollout_id(source, canary, current['plan_id']),
            'revision': new_revision,
            'previous_revision': previous_revision,
            'before_revision': previous_revision,
            'before_state': current['state'],
            'state': 'rolled_back',
            'healthy': False,
            'applied': True,
            'dry_run': False,
            'validation': 'valid',
            'valid': True,
            'rollout': public_updated,
            'rollback': {
                'marker_restored': marker_restore['marker_restored'],
                'prior_absent_marker_removed': marker_restore['prior_absent_marker_removed'],
                'prior_marker_digest': prior_digest,
                'marker_present_after': marker_restore['marker_present_after'],
                'marker_digest_after': marker_after.get('digest', ''),
                'secrets_copied': False,
            },
            'marker_after': marker_after,
            'canary_isolation': isolation,
            'canary_isolated': isolation.get('isolated') is True,
            'source_revision': source_rev,
            'source_unchanged': True,
            'broad_rollout_allowed': False,
            'broad_rollout_block_reason': 'rolled_back',
            'production_restart_required': False,
            'production_restart_performed': False,
            'fleet_rollout_performed': False,
            'automatic_rollout_supported': False,
            'auto_upgrade_allowed': False,
            'before': public_row,
            'automatic_rollback_performed': False,
            'audit': _audit_meta(
                'rollback_canary_upgrade', 'operate', new_revision,
                previous_revision, new_revision),
            'observed_at': w.now(),
        }


def get_canary_upgrade_status(bot: str, canary_id: str) -> dict:
    """Read canary rollout, marker and isolation status without writes or probes."""
    source, canary = _authorize_pair(bot, canary_id, 'read')
    _, source_home = b._profile_home(source)
    try:
        _, canary_home = b._profile_home(canary)
    except b.BridgeError as exc:
        message = str(exc).lower()
        if 'not found' in message or 'not a hermes profile' in message:
            raise b.BridgeError('Canary profile not found or not trusted') from None
        raise
    if source_home == canary_home:
        raise b.BridgeError('Canary profile must differ from source bot')
    observed = w.now()
    source_rev_before = _source_revision(source_home)

    try:
        isolation, problems = _isolation(source, source_home, canary, canary_home)
    except b.BridgeError:
        isolation = {
            'parked': cc._parked_present(canary_home),
            'enabled_jobs': None,
            'source_bot_verified': False,
            'served': 'unknown',
            'isolated': False,
            'manifest_status': 'unavailable',
        }
        problems = [('canary_status_unavailable', 'Canary isolation status is unavailable')]
    marker_summary = _marker_public_safe(canary_home)
    store_status = 'ok'
    all_rows = []
    try:
        with _read_store_rows(source, canary) as rows:
            all_rows = list(rows)
    except b.BridgeError:
        store_status = 'unavailable'
        all_rows = []
    active_rows = [item for item in all_rows if item['state'] in ACTIVE_STATES]
    if active_rows:
        row = max(
            active_rows,
            key=lambda item: (str(item.get('updated_at') or ''),
                              item.get('revision') or 0))
    elif all_rows:
        row = max(
            all_rows,
            key=lambda item: (str(item.get('updated_at') or ''),
                              item.get('revision') or 0))
    else:
        row = None
    source_rev_after = _source_revision(source_home)
    source_unchanged = source_rev_after == source_rev_before
    canary_isolated = bool(isolation.get('isolated') is True and not problems)
    base = {
        'bot': source,
        'source_bot': source,
        'canary_id': canary,
        'canary_isolation': isolation,
        'canary_isolation_summary': isolation,
        'canary_isolated': canary_isolated,
        'marker': marker_summary,
        'marker_summary': marker_summary,
        'source_revision': source_rev_after,
        'source_unchanged': source_unchanged,
        'production_restart_performed': False,
        'fleet_rollout_performed': False,
        'automatic_rollout_supported': False,
        'auto_upgrade_allowed': False,
        'read_only': True,
        'writes_performed': False,
        'store': store_status,
        'observed_at': observed,
    }
    if store_status != 'ok':
        return dict(
            base,
            found=False,
            code='store_unavailable',
            error='Canary upgrade store is unavailable',
            rollout=None,
        )
    if row is None:
        return dict(
            base,
            found=False,
            code='rollout_not_found',
            error='Canary upgrade rollout not found',
            rollout=None,
        )
    public = _row_public(row)
    if not canary_isolated and public['broad_rollout_allowed']:
        public['broad_rollout_allowed'] = False
        public['broad_rollout_block_reason'] = (
            problems[0][0] if problems else 'canary_not_isolated')
    try:
        marker_check = _read_marker(canary_home)
        marker_matches = _marker_matches_row(marker_check, row)
    except b.BridgeError:
        marker_matches = False
    if not marker_matches and public['broad_rollout_allowed']:
        public['broad_rollout_allowed'] = False
        public['broad_rollout_block_reason'] = 'marker_mismatch'
    return dict(base, found=True, rollout=public)
