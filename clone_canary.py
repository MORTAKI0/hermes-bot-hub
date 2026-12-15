"""Preview and clone selected profile fields into an isolated, parked canary.

The clone is created through the existing Hermes profile boundary and receives only
explicitly selected, approved profile configuration. Credentials, session history,
destinations, MCP configuration, schedules, and enabled routines are never copied.
Both tools are read-only unless ``clone_bot_to_canary`` is called with
``dry_run=False``; preview and inspection create no files, databases, or audit rows.
"""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat

import wave1 as w
import wave3
import wave6

b = None

APPROVED_FIELDS = ('title', 'description', 'soul', 'model', 'provider', 'toolsets')
MAX_PREVIEW_CHARS = 500
MAX_TOOLSET_ITEMS = 64
MAX_TOOLSET_NAME_CHARS = 128
MAX_PLATFORM_ITEMS = 64
MAX_PROVIDER_CHARS = 200
STORE_NAME = 'canary_clones.db'
HEX64_RE = re.compile(r'[0-9a-f]{64}\Z')
CLONED_AT_RE = re.compile(
    r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}'
    r'(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})\Z')
UNSAFE_TOOLSET_NAME_RE = re.compile(
    r'(?i)(^|[._:-])(mcp|credential|credentials|secret|secrets|token|tokens|'
    r'api[_-]?key|apikey|password|passwd|auth|authorization)([._:-]|$)')
_LEDGER_FILES = (
    'executions.db', 'executions.db-wal', 'executions.db-shm', 'executions.db-journal',
    'deliveries.db', 'deliveries.db-wal', 'deliveries.db-shm', 'deliveries.db-journal',
)
FORBIDDEN_CLONE_FILES = (
    '.env', 'auth.json', 'state.db', 'state.db-wal', 'state.db-shm', 'state.db-journal',
    'hermes_state.db', 'hermes_state.db-wal', 'hermes_state.db-shm', 'hermes_state.db-journal',
    'gateway.pid', 'gateway_state.json', 'processes.json', 'gateway.lock',
) + _LEDGER_FILES
FORBIDDEN_CLONE_DIRS = ('sessions', 'skills', 'memories', 'plugins')
FORBIDDEN_CRON_FILES = _LEDGER_FILES
_SENSITIVE_CONFIG_KEY_EXACT = frozenset({
    'platforms', 'gateway', 'channels', 'mcp', 'mcp_servers', 'credentials',
    'secrets', 'tokens', 'auth', 'providers', 'custom_endpoints',
})
_SENSITIVE_CONFIG_KEY_RE = re.compile(
    r'(?i)(^|[_-])(mcp|credential|credentials|secret|secrets|token|tokens|'
    r'api[_-]?key|apikey|password|passwd|auth|authorization|bearer|base[_-]?url|'
    r'endpoints?|urls?|uris?|webhooks?|destinations?|deliver|delivery|'
    r'providers?|channels?|gateway)([_-]|$)')

STORE_SCHEMA = '''
CREATE TABLE IF NOT EXISTS canary_clones (
    canary_id TEXT PRIMARY KEY,
    source_bot TEXT NOT NULL,
    selected_fields TEXT NOT NULL,
    toolsets_digest TEXT NOT NULL,
    source_revision TEXT NOT NULL,
    clone_revision TEXT NOT NULL,
    cloned_at TEXT NOT NULL,
    revision INTEGER NOT NULL
);
'''

EXCLUDED = dict(
    credentials_copied=False,
    secrets_copied=False,
    sessions_copied=False,
    jobs_copied=False,
    destinations_copied=False,
    schedules_copied=False,
    mcp_servers_copied=False,
    base_url_copied=False,
)


class _PostFailure(Exception):
    """Internal fail-closed signal after the clone directory exists."""


# --------------------------------------------------------------------------------------
# Validation and safe summaries
# --------------------------------------------------------------------------------------

def _validate_fields(fields):
    if fields is None:
        return list(APPROVED_FIELDS)
    if not isinstance(fields, list):
        raise b.BridgeError('fields must be a list of approved field names or None')
    if not fields:
        raise b.BridgeError('fields must not be empty')
    selected = []
    seen = set()
    for item in fields:
        if not isinstance(item, str) or item not in APPROVED_FIELDS:
            raise b.BridgeError(
                'Unsupported clone field. Allowed fields: ' + ', '.join(APPROVED_FIELDS))
        if item in seen:
            raise b.BridgeError(f'Duplicate clone field: {item}')
        seen.add(item)
        selected.append(item)
    return selected


def _validate_safe_text(value, label, *, multiline=False):
    if not isinstance(value, str):
        raise b.BridgeError(f'{label} must be a string')
    try:
        value.encode('utf-8')
    except UnicodeEncodeError:
        raise b.BridgeError(f'Invalid characters in {label}') from None
    for char in value:
        code = ord(char)
        if code == 0 or 0xD800 <= code <= 0xDFFF or 0x7F <= code <= 0x9F:
            raise b.BridgeError(f'Invalid characters in {label}')
        if code < 32 and not (multiline and char in '\n\r\t'):
            raise b.BridgeError(f'Invalid characters in {label}')
    return value


def _validate_title(title):
    if not isinstance(title, str):
        raise b.BridgeError('title must be a string')
    b._validate_profile_fields(title, None, None, None)
    _validate_safe_text(title, 'title', multiline=False)
    return title.strip()


def _sha256_text(value):
    if value is None:
        return None
    return hashlib.sha256(value.encode('utf-8', 'surrogateescape')).hexdigest()


def _safe_preview(value, limit=MAX_PREVIEW_CHARS):
    if value is None:
        return None
    try:
        text = w.redact(str(value))
    except Exception:
        return ''
    return text[:limit]


def _soul_summary(soul):
    if soul is None:
        return None
    digest = _sha256_text(soul)
    return dict(chars=len(soul), sha256=digest, digest=digest, preview=_safe_preview(soul))


def _sanitize_names(value, label, warnings):
    if not isinstance(value, list):
        raise b.BridgeError(f'Invalid {label} list')
    out = []
    seen = set()
    dropped = 0
    truncated = False
    for item in value:
        if len(out) >= MAX_TOOLSET_ITEMS:
            truncated = True
            break
        if (not isinstance(item, str) or not item or len(item) > MAX_TOOLSET_NAME_CHARS
                or not wave6.identifier(item) or w.redact(item) != item
                or UNSAFE_TOOLSET_NAME_RE.search(item)):
            dropped += 1
            continue
        if item in seen:
            continue
        seen.add(item)
        out.append(item)
    if dropped or truncated:
        note = f'{label}: ignored {dropped} invalid or duplicate entries'
        if truncated:
            note += '; list truncated'
        warnings.append(note)
    return out


def _extract_toolsets(config, warnings):
    toolsets = dict(
        enabled_toolsets=[],
        platform_toolsets={},
        disabled_toolsets=[],
        agent_disabled_toolsets=[],
    )
    present = dict(enabled=False, platform=False, disabled=False, agent_disabled=False)
    if 'enabled_toolsets' in config:
        present['enabled'] = True
        toolsets['enabled_toolsets'] = _sanitize_names(
            config.get('enabled_toolsets'), 'enabled_toolsets', warnings)
    if 'platform_toolsets' in config:
        present['platform'] = True
        raw = config.get('platform_toolsets')
        if not isinstance(raw, dict):
            raise b.BridgeError('Invalid platform_toolsets config')
        platforms = {}
        dropped_platforms = 0
        for platform, items in raw.items():
            if len(platforms) >= MAX_PLATFORM_ITEMS:
                warnings.append('platform_toolsets: extra platforms ignored')
                break
            if (not isinstance(platform, str) or not platform
                    or len(platform) > MAX_TOOLSET_NAME_CHARS
                    or platform not in wave6.TOOLSET_PLATFORMS):
                dropped_platforms += 1
                continue
            platforms[platform] = _sanitize_names(
                items, f'platform_toolsets.{platform}', warnings)
        if dropped_platforms:
            warnings.append(
                f'platform_toolsets: ignored {dropped_platforms} invalid platform names')
        toolsets['platform_toolsets'] = platforms
    if 'disabled_toolsets' in config:
        present['disabled'] = True
        toolsets['disabled_toolsets'] = _sanitize_names(
            config.get('disabled_toolsets'), 'disabled_toolsets', warnings)
    agent_cfg = config.get('agent')
    if isinstance(agent_cfg, dict) and 'disabled_toolsets' in agent_cfg:
        present['agent_disabled'] = True
        toolsets['agent_disabled_toolsets'] = _sanitize_names(
            agent_cfg.get('disabled_toolsets'), 'agent.disabled_toolsets', warnings)
    return toolsets, present


def _redacted_toolsets(toolsets):
    return dict(
        enabled_toolsets=[w.redact(item) for item in toolsets.get('enabled_toolsets', [])],
        platform_toolsets={
            w.redact(platform): [w.redact(item) for item in items]
            for platform, items in toolsets.get('platform_toolsets', {}).items()
        },
        disabled_toolsets=[w.redact(item) for item in toolsets.get('disabled_toolsets', [])],
        agent_disabled_toolsets=[
            w.redact(item) for item in toolsets.get('agent_disabled_toolsets', [])
        ],
    )


def _empty_toolsets():
    return dict(
        enabled_toolsets=[],
        platform_toolsets={},
        disabled_toolsets=[],
        agent_disabled_toolsets=[],
    )


def _resolve_route(route, selected, canary_id, source_name, warnings):
    src_provider = route.get('provider') if isinstance(route.get('provider'), str) else ''
    src_model = route.get('model') if isinstance(route.get('model'), str) else ''
    include_model = 'model' in selected
    include_provider = 'provider' in selected
    if not (include_model or include_provider):
        return None, ''
    chosen_model = src_model.strip() if include_model else ''
    chosen_provider = src_provider.strip() if include_provider else ''
    if chosen_provider:
        if (len(chosen_provider) > MAX_PROVIDER_CHARS
                or any(char in chosen_provider for char in '\r\n\x00')
                or not wave6.identifier(chosen_provider)):
            raise b.BridgeError('Invalid provider')
        _validate_safe_text(chosen_provider, 'provider', multiline=False)
    if chosen_model:
        b._validate_profile_fields(None, None, None, chosen_model)
        _validate_safe_text(chosen_model, 'model', multiline=False)
        if (not w.model_allowed(source_name, chosen_provider, chosen_model)
                or not w.model_allowed(canary_id, chosen_provider, chosen_model)):
            raise b.BridgeError('Policy denies this provider/model')
        if include_model and not include_provider and src_provider.strip():
            warnings.append(
                'Provider was not selected; model copied without a pinned provider')
        return chosen_model, chosen_provider
    if chosen_provider:
        warnings.append('Provider was not copied because the source has no model')
    else:
        warnings.append('No model route found in the selected source profile')
    return None, ''


def _toolsets_digest(selected, toolsets, present):
    if 'toolsets' not in selected:
        payload = {}
    else:
        payload = dict(
            enabled_toolsets=(toolsets['enabled_toolsets'] if present['enabled'] else None),
            platform_toolsets=(toolsets['platform_toolsets'] if present['platform'] else None),
            disabled_toolsets=(toolsets['disabled_toolsets'] if present['disabled'] else None),
            agent_disabled_toolsets=(
                toolsets['agent_disabled_toolsets'] if present['agent_disabled'] else None),
        )
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=True, separators=(',', ':'))
    return hashlib.sha256(raw.encode('utf-8')).hexdigest()


def _preview_payload(ctx):
    selected = ctx['selected_fields']
    toolsets = ctx['toolsets']
    return dict(
        title=_safe_preview(ctx['effective_title']),
        description=(
            _safe_preview(ctx['source_description'])
            if 'description' in selected and ctx['source_description'] is not None
            else None
        ),
        soul=(
            _soul_summary(ctx['source_soul'])
            if 'soul' in selected else None
        ),
        model=_safe_preview(ctx['target_model']) if ctx['target_model'] else None,
        provider=_safe_preview(ctx['target_provider']) if ctx['target_provider'] else '',
        toolsets=(
            _redacted_toolsets(toolsets) if 'toolsets' in selected else _empty_toolsets()
        ),
    )


# --------------------------------------------------------------------------------------
# Private manifest store (0600 SQLite, trusted base, BEGIN IMMEDIATE)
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
            os.chmod(base, 0o700)
            info = base.lstat()
        except OSError:
            raise b.BridgeError('Cannot create private canary clone directory') from None
    except OSError:
        raise b.BridgeError('Cannot inspect private canary clone directory') from None
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid()):
        raise b.BridgeError('Refusing private canary clone directory: untrusted directory')
    if stat.S_IMODE(info.st_mode) & 0o022:
        raise b.BridgeError('Refusing private canary clone directory: untrusted directory')
    return base


@contextmanager
def _base_lock(base, *, shared):
    flags = os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0) | getattr(os, 'O_NOFOLLOW', 0)
    try:
        fd = os.open(base, flags)
    except OSError:
        raise b.BridgeError('Cannot open private canary clone directory') from None
    try:
        info = os.fstat(fd)
        try:
            current = base.lstat()
        except OSError:
            raise b.BridgeError(
                'Refusing private canary clone directory: untrusted directory') from None
        if (stat.S_ISLNK(current.st_mode) or not stat.S_ISDIR(current.st_mode)
                or not stat.S_ISDIR(info.st_mode)
                or info.st_uid != os.getuid() or current.st_uid != os.getuid()
                or (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino)
                or stat.S_IMODE(info.st_mode) & 0o022
                or stat.S_IMODE(current.st_mode) & 0o022):
            raise b.BridgeError(
                'Refusing private canary clone directory: untrusted directory')
        try:
            fcntl.flock(fd, fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
        except OSError:
            raise b.BridgeError('Cannot lock private canary clone directory') from None
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)


def _check_sidecars(path):
    for suffix in ('-wal', '-shm', '-journal'):
        sidecar = str(path) + suffix
        try:
            info = os.lstat(sidecar)
        except FileNotFoundError:
            continue
        except OSError:
            raise b.BridgeError('Refusing canary clone store: untrusted file') from None
        if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid() or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) & 0o077):
            raise b.BridgeError('Refusing canary clone store: untrusted file')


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
                raise b.BridgeError('Refusing canary clone store: untrusted file') from None
            raise b.BridgeError('Refusing canary clone store: untrusted file')
        return path, None
    except OSError:
        raise b.BridgeError('Cannot inspect canary clone store') from None
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid() or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600):
        raise b.BridgeError('Refusing canary clone store: untrusted file')
    _check_sidecars(path)
    return path, info


def _schema_ok(db):
    try:
        entry = db.execute(
            "SELECT type FROM sqlite_master WHERE name = 'canary_clones'").fetchone()
        if entry is None or str(entry[0]) != 'table':
            return False
        columns = {
            str(row[1]) for row in db.execute('PRAGMA table_info(canary_clones)').fetchall()
        }
        required = {
            'canary_id', 'source_bot', 'selected_fields', 'toolsets_digest',
            'source_revision', 'clone_revision', 'cloned_at', 'revision',
        }
        if not required <= columns:
            return False
        conflict = db.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'canary_clones' "
            'LIMIT 1').fetchone()
        return conflict is None
    except sqlite3.Error:
        return False


def _manifest_from_row(row):
    if row is None:
        return None
    try:
        data = dict(row)
        canary_id = data.get('canary_id')
        source_bot = data.get('source_bot')
        raw_fields = data.get('selected_fields')
        toolsets_digest = data.get('toolsets_digest')
        source_revision = data.get('source_revision')
        clone_revision = data.get('clone_revision')
        cloned_at = data.get('cloned_at')
        revision = data.get('revision')
        if (not isinstance(canary_id, str) or not b.PROFILE_ID.fullmatch(canary_id)
                or not isinstance(source_bot, str) or not b.PROFILE_ID.fullmatch(source_bot)):
            raise ValueError()
        fields = json.loads(raw_fields)
        if (not isinstance(fields, list) or not fields
                or any(not isinstance(item, str) or item not in APPROVED_FIELDS for item in fields)
                or len(set(fields)) != len(fields)):
            raise ValueError()
        if (not isinstance(toolsets_digest, str) or not HEX64_RE.fullmatch(toolsets_digest)
                or not isinstance(source_revision, str) or not HEX64_RE.fullmatch(source_revision)
                or not isinstance(clone_revision, str) or not HEX64_RE.fullmatch(clone_revision)):
            raise ValueError()
        if (not isinstance(cloned_at, str) or not CLONED_AT_RE.fullmatch(cloned_at)
                or not isinstance(revision, int) or isinstance(revision, bool) or revision < 1):
            raise ValueError()
        return dict(
            canary_id=canary_id,
            source_bot=source_bot,
            selected_fields=fields,
            toolsets_digest=toolsets_digest,
            source_revision=source_revision,
            clone_revision=clone_revision,
            cloned_at=cloned_at,
            revision=revision,
        )
    except (TypeError, ValueError, json.JSONDecodeError):
        raise b.BridgeError('Canary clone store is unavailable') from None


def _read_manifest(canary_id):
    base = _trusted_base(False)
    if base is None:
        return None, 'not_present'
    with _base_lock(base, shared=True):
        path, existing = _trusted_store_path(base)
        if existing is None:
            return None, 'not_present'
        try:
            with b._read_sqlite(path, allow_closed_wal=True) as db:
                if not _schema_ok(db):
                    raise b.BridgeError('Canary clone store is unavailable')
                row = db.execute(
                    'SELECT * FROM canary_clones WHERE canary_id = ? LIMIT 1',
                    (canary_id,)).fetchone()
        except b.BridgeError as exc:
            if str(exc) == 'Canary clone store is unavailable':
                raise
            raise b.BridgeError('Canary clone store is unavailable') from None
        except sqlite3.Error:
            raise b.BridgeError('Canary clone store is unavailable') from None
        manifest = _manifest_from_row(row)
        return manifest, ('ok' if manifest is not None else 'missing')


def _write_manifest(canary_id, source_bot, selected_fields, toolsets_digest,
                    source_revision, clone_revision):
    base = _trusted_base(True)
    with _base_lock(base, shared=False):
        path, existing = _trusted_store_path(base)
        if existing is not None:
            try:
                with b._read_sqlite(path, allow_closed_wal=True) as check:
                    if not _schema_ok(check):
                        raise b.BridgeError('Canary clone store is unavailable')
            except b.BridgeError as exc:
                if str(exc) == 'Canary clone store is unavailable':
                    raise
                raise b.BridgeError('Canary clone store is unavailable') from None
            except sqlite3.Error:
                raise b.BridgeError('Canary clone store is unavailable') from None
        try:
            fd = os.open(
                path, os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0), 0o600)
        except OSError:
            raise b.BridgeError('Cannot open canary clone store') from None
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_nlink != 1):
                raise b.BridgeError('Refusing canary clone store: untrusted file')
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                raise b.BridgeError('Refusing canary clone store: untrusted file') from None
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
                raise b.BridgeError('Refusing canary clone store: untrusted file')
        finally:
            os.close(fd)
        try:
            db = sqlite3.connect(str(path), timeout=10)
        except sqlite3.Error:
            raise b.BridgeError('Canary clone store is unavailable') from None
        try:
            after = path.lstat()
            if ((after.st_dev, after.st_ino) != (info.st_dev, info.st_ino)
                    or not stat.S_ISREG(after.st_mode)
                    or after.st_uid != os.getuid() or after.st_nlink != 1):
                raise b.BridgeError('Refusing canary clone store: untrusted file')
        except OSError:
            db.close()
            raise b.BridgeError('Refusing canary clone store: untrusted file') from None
        except BaseException:
            db.close()
            raise
        db.row_factory = sqlite3.Row
        try:
            if existing is None:
                try:
                    db.executescript(STORE_SCHEMA)
                except sqlite3.Error:
                    raise b.BridgeError('Canary clone store schema is unavailable') from None
            if not _schema_ok(db):
                raise b.BridgeError('Canary clone store is unavailable')
            db.execute('BEGIN IMMEDIATE')
            try:
                row = db.execute(
                    'SELECT revision FROM canary_clones WHERE canary_id = ?',
                    (canary_id,)).fetchone()
                previous = int(row[0]) if row is not None and isinstance(row[0], int) else 0
                revision = previous + 1
                cloned_at = w.now()
                db.execute(
                    'INSERT OR REPLACE INTO canary_clones '
                    '(canary_id, source_bot, selected_fields, toolsets_digest, '
                    'source_revision, clone_revision, cloned_at, revision) '
                    'VALUES (?,?,?,?,?,?,?,?)',
                    (canary_id, source_bot,
                     json.dumps(list(selected_fields), ensure_ascii=True),
                     toolsets_digest, source_revision, clone_revision,
                     cloned_at, revision))
                db.commit()
            except sqlite3.Error:
                db.rollback()
                raise b.BridgeError('Canary clone store is unavailable') from None
            except BaseException:
                db.rollback()
                raise
            return dict(
                canary_id=canary_id,
                source_bot=source_bot,
                selected_fields=list(selected_fields),
                toolsets_digest=toolsets_digest,
                source_revision=source_revision,
                clone_revision=clone_revision,
                cloned_at=cloned_at,
                revision=revision,
            )
        finally:
            db.close()


def _delete_manifest(canary_id):
    try:
        base = _trusted_base(False)
        if base is None:
            return
        with _base_lock(base, shared=False):
            path, existing = _trusted_store_path(base)
            if existing is None:
                return
            db = sqlite3.connect(str(path), timeout=10)
            try:
                db.execute('BEGIN IMMEDIATE')
                db.execute('DELETE FROM canary_clones WHERE canary_id = ?', (canary_id,))
                db.commit()
            except sqlite3.Error:
                db.rollback()
            finally:
                db.close()
    except Exception:
        return


def _manifest_public(manifest):
    if manifest is None:
        return None
    return dict(
        canary_id=manifest['canary_id'],
        source_bot=manifest['source_bot'],
        selected_fields=list(manifest['selected_fields']),
        toolsets_digest=manifest['toolsets_digest'],
        source_revision=manifest['source_revision'],
        clone_revision=manifest['clone_revision'],
        cloned_at=manifest['cloned_at'],
        revision=manifest['revision'],
    )


# --------------------------------------------------------------------------------------
# Clone filesystem and job helpers
# --------------------------------------------------------------------------------------

def _parked_present(home):
    try:
        info = (home / 'gateway.parked').lstat()
    except OSError:
        return False
    return (
        stat.S_ISREG(info.st_mode)
        and info.st_uid == os.getuid()
        and info.st_nlink == 1
        and stat.S_IMODE(info.st_mode) == 0o600
    )


def _present(path):
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False
    except OSError:
        return True


def _unlink_trusted_file(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if info.st_uid != os.getuid():
        raise b.BridgeError('Refusing untrusted clone file')
    if stat.S_ISLNK(info.st_mode):
        path.unlink()
        return True
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise b.BridgeError('Refusing untrusted clone file')
    path.unlink()
    return True


def _remove_trusted_tree(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if info.st_uid != os.getuid():
        raise b.BridgeError('Refusing untrusted clone directory')
    if stat.S_ISLNK(info.st_mode):
        path.unlink()
        return
    if stat.S_ISDIR(info.st_mode):
        for child in list(path.iterdir()):
            _remove_trusted_tree(child)
        path.rmdir()
    elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
        path.unlink()
    else:
        raise b.BridgeError('Refusing untrusted clone file')


def _remove_forbidden_clone_files(home):
    try:
        info = home.lstat()
    except OSError:
        raise b.BridgeError('Cannot inspect clone profile') from None
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid()):
        raise b.BridgeError('Refusing untrusted clone directory')
    for name in FORBIDDEN_CLONE_FILES:
        _unlink_trusted_file(home / name)
    for name in FORBIDDEN_CLONE_DIRS:
        path = home / name
        if path.exists() or path.is_symlink():
            _remove_trusted_tree(path)
    cron_path = home / 'cron'
    try:
        cron_info = cron_path.lstat()
    except FileNotFoundError:
        cron_info = None
    except OSError:
        raise b.BridgeError('Cannot inspect clone cron directory') from None
    if (cron_info is not None and not stat.S_ISLNK(cron_info.st_mode)
            and stat.S_ISDIR(cron_info.st_mode) and cron_info.st_uid == os.getuid()):
        for name in FORBIDDEN_CRON_FILES:
            _unlink_trusted_file(cron_path / name)


def _forbidden_clone_entries(home):
    found = {}
    for name in FORBIDDEN_CLONE_FILES:
        found[name] = _present(home / name)
    for name in FORBIDDEN_CLONE_DIRS:
        path = home / name
        found[name] = _present(path)
    cron_path = home / 'cron'
    try:
        cron_info = cron_path.lstat()
    except FileNotFoundError:
        cron_info = None
    except OSError:
        found['cron'] = True
        cron_info = None
    if cron_info is not None:
        if (stat.S_ISLNK(cron_info.st_mode) or not stat.S_ISDIR(cron_info.st_mode)
                or cron_info.st_uid != os.getuid()):
            found['cron'] = True
        else:
            for name in FORBIDDEN_CRON_FILES:
                found['cron/' + name] = _present(cron_path / name)
    return found


def _disable_jobs(home):
    cron = w.cron_home(home)
    jobs_path = cron / 'jobs.json'
    try:
        info = jobs_path.lstat()
    except FileNotFoundError:
        return dict(total=0, enabled=0, disabled=0), 0
    except OSError:
        raise b.BridgeError('Cannot inspect jobs.json') from None
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid() or info.st_nlink != 1):
        raise b.BridgeError('Refusing jobs.json: untrusted file')
    raw = b._trusted_read_text(jobs_path, allow_missing=False, max_bytes=w.MAX_JOBS_FILE_BYTES)
    try:
        data = json.loads(raw) if raw else []
    except (ValueError, TypeError, RecursionError, OverflowError):
        raise b.BridgeError('Invalid jobs file') from None
    if isinstance(data, dict):
        rows = data.get('jobs', [])
        wrapper = True
    elif isinstance(data, list):
        rows = data
        wrapper = False
    else:
        raise b.BridgeError('Invalid jobs file')
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise b.BridgeError('Invalid jobs file')
    total = len(rows)
    for row in rows:
        _sanitize_disabled_job(row)
    if wrapper:
        data['jobs'] = rows
        output = data
    else:
        output = rows
    b._atomic_write_text(jobs_path, json.dumps(output), 0o600)
    return dict(total=total, enabled=0, disabled=total), total


_JOB_DESTINATION_KEYS = frozenset({
    'deliver', 'failure_deliver', 'destination', 'destinations', 'webhook',
    'webhook_url', 'url', 'base_url', 'channel', 'chat_id', 'recipient',
    'target', 'to',
})


def _safe_job_destinations(home):
    try:
        rows = w.jobs_raw(home)
    except Exception:
        return False
    for row in rows:
        for key, value in row.items():
            raw = re.sub(r'(?<=[a-z0-9])(?=[A-Z])', '_', key.strip()) if isinstance(key, str) else ''
            normalized = raw.lower().replace('-', '_')
            if normalized == 'deliver':
                if value != 'local':
                    return False
            elif normalized in _JOB_DESTINATION_KEYS:
                if value not in (None, '', 'local'):
                    return False
    return True


def _sanitize_disabled_job(row):
    row['enabled'] = False
    row['paused'] = True
    for key in list(row):
        raw = re.sub(r'(?<=[a-z0-9])(?=[A-Z])', '_', key.strip()) if isinstance(key, str) else ''
        normalized = raw.lower().replace('-', '_')
        if key == 'deliver':
            row[key] = 'local'
        elif key == 'failure_deliver' or normalized in _JOB_DESTINATION_KEYS:
            row.pop(key, None)
        elif normalized not in ('id', 'name', 'prompt', 'schedule', 'timezone', 'skills', 'repeat', 'model', 'provider') and _sensitive_config_key(key):
            row.pop(key, None)


def _jobs_summary(home):
    rows = w.jobs_raw(home)
    total = len(rows)
    enabled = 0
    for job in rows:
        flag = job.get('enabled', True)
        paused = job.get('paused') is True
        state = str(job.get('state') or '').strip().lower()
        if flag and not paused and state not in ('paused', 'disabled', 'stopped'):
            enabled += 1
    return dict(total=total, enabled=enabled, disabled=total - enabled)


def _has_forbidden_clone_entries(home):
    try:
        return any(_forbidden_clone_entries(home).values())
    except Exception:
        return True


def _sanitize_parked_config(home):
    path = home / 'config.yaml'
    try:
        info = path.lstat()
    except FileNotFoundError:
        return True
    except OSError:
        return False
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid() or info.st_nlink != 1):
        return False
    try:
        config = wave6.load_config(home)
    except Exception:
        return False
    if not isinstance(config, dict):
        return False
    cleaned = _scrub_config_value(config)
    changed = cleaned != config
    config = cleaned
    for key in ('model', 'mcp_servers', 'mcp'):
        if key in config:
            config.pop(key, None)
            changed = True
    if not changed:
        return True
    try:
        yaml_text = wave3.dump_yaml(config)
        b._atomic_write_text(path, yaml_text, 0o600)
    except Exception:
        return False
    return True


def _safe_park_and_disable(home, *, protected_home=None):
    if protected_home is not None and home == protected_home:
        return False
    try:
        info = home.lstat()
    except OSError:
        return False
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
        return False
    parked = False
    try:
        b._atomic_write_text(home / 'gateway.parked', 'Canary clone parked\n', 0o600)
        parked = _parked_present(home)
    except Exception:
        parked = False
    try:
        _remove_forbidden_clone_files(home)
    except Exception:
        parked = False
    try:
        if not _sanitize_parked_config(home):
            parked = False
    except Exception:
        parked = False
    try:
        cron_path = home / 'cron'
        try:
            cron_info = cron_path.lstat()
        except FileNotFoundError:
            cron_info = None
        if (cron_info is not None and stat.S_ISLNK(cron_info.st_mode)
                and cron_info.st_uid == os.getuid()):
            cron_path.unlink()
    except Exception:
        parked = False
    try:
        _disable_jobs(home)
    except Exception:
        try:
            cron = w.cron_home(home)
            path = cron / 'jobs.json'
            if path.is_symlink():
                link_info = path.lstat()
                if link_info.st_uid == os.getuid():
                    path.unlink()
            elif path.exists():
                info = path.lstat()
                if (stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                        and info.st_nlink == 1):
                    b._atomic_write_text(path, '[]\n', 0o600)
        except Exception:
            pass
    try:
        if _has_forbidden_clone_entries(home):
            parked = False
    except Exception:
        parked = False
    try:
        jobs = _jobs_summary(home)
        if jobs.get('enabled') != 0:
            parked = False
    except Exception:
        parked = False
    return parked


def _apply_profile_fields(home, ctx):
    selected = ctx['selected_fields']
    meta_path = home / 'profile.yaml'
    meta = b._yaml_load(meta_path)
    if not isinstance(meta, dict):
        raise _PostFailure('Invalid clone profile metadata')
    meta = dict(meta)
    changed = False
    if 'title' in selected or ctx['title_override']:
        ui_meta = meta.get('ui_meta')
        if not isinstance(ui_meta, dict):
            ui_meta = {}
        else:
            ui_meta = dict(ui_meta)
        bots = ui_meta.get('hermes-bots')
        if not isinstance(bots, dict):
            bots = {}
        else:
            bots = dict(bots)
        if ctx['effective_title']:
            if bots.get('title') != ctx['effective_title']:
                bots['title'] = ctx['effective_title']
                changed = True
        else:
            if 'title' in bots:
                bots.pop('title', None)
                changed = True
            if 'display_name' in meta:
                meta.pop('display_name', None)
                changed = True
        ui_meta['hermes-bots'] = bots
        meta['ui_meta'] = ui_meta
    else:
        ui_meta = meta.get('ui_meta')
        if isinstance(ui_meta, dict):
            ui_meta = dict(ui_meta)
            bots = ui_meta.get('hermes-bots')
            if isinstance(bots, dict) and ('title' in bots):
                bots = dict(bots)
                bots.pop('title', None)
                ui_meta['hermes-bots'] = bots
                meta['ui_meta'] = ui_meta
                changed = True
        if 'display_name' in meta:
            meta.pop('display_name', None)
            changed = True
    if 'description' in selected:
        description = ctx['source_description']
        if description is not None:
            if meta.get('description') != description:
                meta['description'] = description
                changed = True
        elif 'description' in meta:
            meta.pop('description', None)
            changed = True
    elif 'description' in meta:
        meta.pop('description', None)
        changed = True
    if changed or not meta_path.exists():
        yaml_text = wave3.dump_yaml(meta)
        b._atomic_write_text(meta_path, yaml_text, 0o600)

    soul_path = home / 'SOUL.md'
    if 'soul' in selected:
        soul = ctx['source_soul']
        if soul is not None:
            b._atomic_write_text(soul_path, soul, 0o600)
        elif soul_path.exists() or soul_path.is_symlink():
            _unlink_trusted_file(soul_path)
    elif soul_path.exists() or soul_path.is_symlink():
        _unlink_trusted_file(soul_path)


def _sensitive_config_key(key):
    if not isinstance(key, str):
        return False
    raw = re.sub(r'(?<=[a-z0-9])(?=[A-Z])', '_', key.strip())
    normalized = raw.lower().replace('-', '_')
    if normalized in ('enabled_toolsets', 'platform_toolsets', 'disabled_toolsets', 'agent', 'model'):
        return False
    if normalized in _SENSITIVE_CONFIG_KEY_EXACT:
        return True
    return bool(_SENSITIVE_CONFIG_KEY_RE.search(normalized))


def _scrub_config_value(value, depth=0):
    if depth > 32:
        raise _PostFailure('Invalid clone configuration')
    if isinstance(value, dict):
        cleaned = {}
        for key, item in value.items():
            if _sensitive_config_key(key):
                continue
            cleaned[key] = _scrub_config_value(item, depth + 1)
        return cleaned
    if isinstance(value, list):
        return [_scrub_config_value(item, depth + 1) for item in value]
    return value


def _apply_config(home, ctx):
    selected = ctx['selected_fields']
    config = wave6.load_config(home)
    if not isinstance(config, dict):
        raise _PostFailure('Invalid clone configuration')
    cleaned = _scrub_config_value(config)
    changed = cleaned != config
    config = cleaned
    for forbidden in ('mcp_servers', 'mcp'):
        if forbidden in config:
            config.pop(forbidden, None)
            changed = True
    model = ctx['target_model'] if ('model' in selected or 'provider' in selected) else None
    provider = ctx['target_provider']
    if model:
        if provider:
            config['model'] = dict(provider=provider, default=model)
        else:
            config['model'] = model
        changed = True
    elif 'model' in config:
        config.pop('model', None)
        changed = True
    if isinstance(config.get('model'), dict) and 'base_url' in config['model']:
        model_cfg = dict(config['model'])
        model_cfg.pop('base_url', None)
        config['model'] = model_cfg
        changed = True
    if 'toolsets' in selected:
        toolsets = ctx['toolsets']
        present = ctx['toolsets_present']
        if present['enabled']:
            config['enabled_toolsets'] = list(toolsets['enabled_toolsets'])
            changed = True
        elif 'enabled_toolsets' in config:
            config.pop('enabled_toolsets', None)
            changed = True
        if present['platform']:
            config['platform_toolsets'] = {
                platform: list(items)
                for platform, items in toolsets['platform_toolsets'].items()
            }
            changed = True
        elif 'platform_toolsets' in config:
            config.pop('platform_toolsets', None)
            changed = True
        if present['disabled']:
            config['disabled_toolsets'] = list(toolsets['disabled_toolsets'])
            changed = True
        elif 'disabled_toolsets' in config:
            config.pop('disabled_toolsets', None)
            changed = True
        agent_cfg = config.get('agent')
        if isinstance(agent_cfg, dict) and 'disabled_toolsets' in agent_cfg:
            agent_cfg = dict(agent_cfg)
            agent_cfg.pop('disabled_toolsets', None)
            config['agent'] = agent_cfg
            changed = True
        if present['agent_disabled']:
            agent_cfg = config.get('agent')
            if not isinstance(agent_cfg, dict):
                agent_cfg = {}
            else:
                agent_cfg = dict(agent_cfg)
            agent_cfg['disabled_toolsets'] = list(toolsets['agent_disabled_toolsets'])
            config['agent'] = agent_cfg
            changed = True
    else:
        for key in ('enabled_toolsets', 'platform_toolsets', 'disabled_toolsets'):
            if key in config:
                config.pop(key, None)
                changed = True
        agent_cfg = config.get('agent')
        if isinstance(agent_cfg, dict) and 'disabled_toolsets' in agent_cfg:
            agent_cfg = dict(agent_cfg)
            agent_cfg.pop('disabled_toolsets', None)
            config['agent'] = agent_cfg
            changed = True
    config_path = home / 'config.yaml'
    if changed or not config_path.exists():
        yaml_text = wave3.dump_yaml(config)
        b._atomic_write_text(config_path, yaml_text, 0o600)


# --------------------------------------------------------------------------------------
# Collection and apply
# --------------------------------------------------------------------------------------

def _collect(bot, canary_id, fields, title):
    selected = _validate_fields(fields)
    title_override = _validate_title(title) or None
    canary = b._new_profile_id(canary_id)
    if not isinstance(bot, str):
        raise b.BridgeError('Bot name must be a string')
    source_name = bot.strip().lower()
    if not b.PROFILE_ID.fullmatch(source_name) or source_name == 'default':
        raise b.BridgeError(
            'Invalid bot name. Use a Hermes profile id: lowercase letters, digits, '
            "'-' or '_' (1-64 characters).")
    w.authorize(source_name, 'admin')
    creation_cfg = w.authorize_bot_creation(canary)
    if canary == source_name:
        raise b.BridgeError('Canary profile must differ from source bot')
    source_name, source_home = b._profile_home(source_name)
    target_home = b.PROFILES / canary
    if target_home.exists() or target_home.is_symlink():
        raise b.BridgeError(f'Hermes profile already exists: {canary}')
    if b._tombstone(target_home).exists():
        raise b.BridgeError(f'Refusing {canary}: the profile was deleted')
    source_revision = w.profile_revision(source_home)
    try:
        src_title, src_desc, src_soul, _ = b._profile_fields(source_home)
        route = w.route(source_home)
        config = wave6.load_config(source_home)
    except b.BridgeError:
        raise b.BridgeError('Cannot read source profile configuration') from None
    except Exception:
        raise b.BridgeError('Cannot read source profile configuration') from None
    warnings = []
    toolsets, present = _extract_toolsets(config, warnings)
    if 'title' in selected and src_title is not None:
        b._validate_profile_fields(src_title, None, None, None)
        _validate_safe_text(src_title, 'title', multiline=False)
    if 'description' in selected and src_desc is not None:
        b._validate_profile_fields(None, src_desc, None, None)
        _validate_safe_text(src_desc, 'description', multiline=True)
    if 'soul' in selected and src_soul is not None:
        b._validate_profile_fields(None, None, src_soul, None)
        _validate_safe_text(src_soul, 'soul', multiline=True)
    target_model, target_provider = _resolve_route(
        route, selected, canary, source_name, warnings)
    if w.profile_revision(source_home) != source_revision:
        raise b.BridgeError('Source profile changed while reading; retry')
    effective_title = title_override
    if effective_title is None and 'title' in selected and src_title:
        effective_title = src_title
    ctx = dict(
        source_name=source_name,
        source_home=source_home,
        canary_id=canary,
        target_home=target_home,
        selected_fields=selected,
        title_override=bool(title_override),
        effective_title=effective_title,
        source_title=src_title,
        source_description=src_desc,
        source_soul=src_soul,
        source_revision=source_revision,
        toolsets=toolsets,
        toolsets_present=present,
        target_model=target_model,
        target_provider=target_provider or '',
        warnings=warnings,
        will_auto_register=bool((creation_cfg or {}).get('auto_register')),
    )
    return ctx


def _partial_failure(ctx, message, clone_parked):
    audit = None
    try:
        w.record_audit(
            ctx['canary_id'], 'clone_bot_to_canary', 'admin',
            revision='', before_hash=ctx.get('source_revision') or '',
            after_hash='', outcome='partial_failure', error=message)
        audit = dict(
            action='clone_bot_to_canary',
            outcome='partial_failure',
            revision='',
            before_hash=ctx.get('source_revision') or '',
            after_hash='',
        )
    except Exception:
        audit = None
    return dict(
        applied=False,
        code='clone_partial_failure',
        error=message,
        clone_parked=bool(clone_parked),
        parked=bool(clone_parked),
        source_bot=ctx['source_name'],
        canary_id=ctx['canary_id'],
        selected_fields=list(ctx['selected_fields']),
        source_revision=ctx['source_revision'],
        source_unchanged=(
            w.profile_revision(ctx['source_home']) == ctx['source_revision']
            if ctx.get('source_home') is not None else False
        ),
        credentials_copied=False,
        secrets_copied=False,
        sessions_copied=False,
        jobs_copied=False,
        destinations_copied=False,
        schedules_copied=False,
        mcp_servers_copied=False,
        base_url_copied=False,
        audit=audit,
    )


def _apply(ctx):
    source_name = ctx['source_name']
    source_home = ctx['source_home']
    canary = ctx['canary_id']
    target_home = ctx['target_home']
    selected = ctx['selected_fields']
    with b._profile_lock(source_home):
        with b._profile_lock(target_home):
            w.authorize(source_name, 'admin')
            w.authorize_bot_creation(canary)
            if target_home.exists() or target_home.is_symlink():
                raise b.BridgeError(f'Hermes profile already exists: {canary}')
            if b._tombstone(target_home).exists():
                raise b.BridgeError(f'Refusing {canary}: the profile was deleted')
            current_rev = w.profile_revision(source_home)
            if current_rev != ctx['source_revision']:
                return dict(
                    code='revision_conflict',
                    error='Source profile changed; refresh before retrying',
                    applied=False,
                    source_bot=source_name,
                    canary_id=canary,
                    source_revision=current_rev,
                )
            if (ctx['target_model'] is not None
                    and (not w.model_allowed(
                        source_name, ctx['target_provider'], ctx['target_model'])
                         or not w.model_allowed(
                             canary, ctx['target_provider'], ctx['target_model']))):
                raise b.BridgeError('Policy denies this provider/model')
            create_title = ctx['effective_title'] or canary
            create_description = (
                ctx['source_description'] if 'description' in selected else None)
            create_soul = ctx['source_soul'] if 'soul' in selected else None
            try:
                created = b.create_bot.__wrapped__(
                    canary, create_title, create_description, create_soul)
            except Exception as exc:
                message = str(exc).lower()
                if 'already exists' in message or 'profile was deleted' in message:
                    if 'profile was deleted' in message:
                        raise b.BridgeError(
                            f'Refusing {canary}: the profile was deleted') from None
                    raise b.BridgeError(
                        f'Hermes profile already exists: {canary}') from None
                if target_home.exists() or target_home.is_symlink():
                    parked = _safe_park_and_disable(
                        target_home, protected_home=source_home)
                    return _partial_failure(
                        ctx, 'Clone creation was incomplete; the clone is parked', parked)
                raise b.BridgeError('Hermes profile creation failed') from None
            if not isinstance(created, dict) or not created.get('created'):
                created_text = ''
                if isinstance(created, dict):
                    created_text = (str(created.get('error', '')) + ' '
                                    + ' '.join(str(x) for x in (created.get('errors') or [])
                                               if x is not None)).lower()
                if 'already exists' in created_text or 'profile was deleted' in created_text:
                    if 'profile was deleted' in created_text:
                        raise b.BridgeError(
                            f'Refusing {canary}: the profile was deleted') from None
                    raise b.BridgeError(
                        f'Hermes profile already exists: {canary}') from None
                if target_home.exists() or target_home.is_symlink():
                    parked = _safe_park_and_disable(
                        target_home, protected_home=source_home)
                    return _partial_failure(
                        ctx, 'Clone creation was incomplete; the clone is parked', parked)
                raise b.BridgeError('Hermes profile creation failed')
            policy_registered = False
            try:
                if 'policy_registered' in created:
                    policy_registered = bool(created.get('policy_registered'))
                else:
                    policy_registered = bool(w.register_bot_in_policy(canary))
            except Exception:
                parked = _safe_park_and_disable(
                    target_home, protected_home=source_home)
                return _partial_failure(
                    ctx, 'Clone policy registration failed; the clone is parked', parked)
            manifest = None
            try:
                _, clone_home = b._profile_home(canary)
                if clone_home != target_home or clone_home == source_home:
                    raise _PostFailure('Clone path mismatch')
                with b._profile_write_lock(clone_home):
                    b._atomic_write_text(
                        clone_home / 'gateway.parked', 'Canary clone parked\n', 0o600)
                    _remove_forbidden_clone_files(clone_home)
                    jobs_info, jobs_disabled_count = _disable_jobs(clone_home)
                    _apply_profile_fields(clone_home, ctx)
                    _apply_config(clone_home, ctx)
                clone_revision = w.profile_revision(clone_home)
                if w.profile_revision(source_home) != ctx['source_revision']:
                    raise _PostFailure('Source profile changed during clone')
                if not _parked_present(clone_home):
                    raise _PostFailure('Clone parking marker is missing')
                forbidden = _forbidden_clone_entries(clone_home)
                if any(forbidden.values()):
                    raise _PostFailure('Clone contains disallowed credential or state files')
                jobs_summary = _jobs_summary(clone_home)
                if jobs_info.get('enabled') != 0 or jobs_summary.get('enabled') != 0:
                    raise _PostFailure('Clone routines are not all disabled')
                toolsets_digest = _toolsets_digest(
                    selected, ctx['toolsets'], ctx['toolsets_present'])
                manifest = _write_manifest(
                    canary, source_name, selected, toolsets_digest,
                    ctx['source_revision'], clone_revision)
                if w.profile_revision(source_home) != ctx['source_revision']:
                    _delete_manifest(canary)
                    raise _PostFailure('Source profile changed during clone')
                try:
                    w.record_audit(
                        canary, 'clone_bot_to_canary', 'admin',
                        revision=clone_revision,
                        before_hash=ctx['source_revision'],
                        after_hash=clone_revision,
                        outcome='success')
                except Exception:
                    _delete_manifest(canary)
                    raise
            except Exception:
                parked = _safe_park_and_disable(
                    target_home, protected_home=source_home)
                return _partial_failure(
                    ctx, 'Clone post-creation configuration failed; the clone is parked',
                    parked)
            return dict(
                applied=True,
                dry_run=False,
                source_bot=source_name,
                canary_id=canary,
                selected_fields=list(selected),
                source_revision=ctx['source_revision'],
                clone_revision=clone_revision,
                source_unchanged=True,
                isolated=True,
                parked=True,
                jobs=jobs_info,
                jobs_disabled_count=jobs_disabled_count,
                credentials_copied=False,
                secrets_copied=False,
                sessions_copied=False,
                jobs_copied=False,
                destinations_copied=False,
                schedules_copied=False,
                mcp_servers_copied=False,
                base_url_copied=False,
                policy_registered=policy_registered,
                will_auto_register=ctx['will_auto_register'],
                audit=dict(
                    action='clone_bot_to_canary',
                    outcome='success',
                    revision=clone_revision,
                    before_hash=ctx['source_revision'],
                    after_hash=clone_revision,
                ),
                manifest=_manifest_public(manifest),
                manifest_revision=manifest['revision'],
                warnings=list(ctx['warnings']),
            )


# --------------------------------------------------------------------------------------
# Public tools
# --------------------------------------------------------------------------------------

def clone_bot_to_canary(
    bot: str,
    canary_id: str,
    fields: list[str] | None = None,
    title: str = '',
    dry_run: bool = True,
) -> dict:
    """Preview or clone selected profile fields into a parked, isolated canary."""
    if type(dry_run) is not bool:
        raise b.BridgeError('dry_run must be a boolean')
    ctx = _collect(bot, canary_id, fields, title)
    if dry_run:
        w.authorize(ctx['source_name'], 'admin')
        w.authorize_bot_creation(ctx['canary_id'])
        return dict(
            applied=False,
            validation='valid',
            valid=True,
            dry_run=True,
            read_only=True,
            source_bot=ctx['source_name'],
            canary_id=ctx['canary_id'],
            source_revision=ctx['source_revision'],
            selected_fields=list(ctx['selected_fields']),
            preview=_preview_payload(ctx),
            excluded=dict(EXCLUDED),
            clone_plan=dict(parked=True, all_routines_disabled=True, isolated=True),
            will_auto_register=ctx['will_auto_register'],
            warnings=list(ctx['warnings']),
            model_calls=0,
        )
    return _apply(ctx)


def get_bot_canary_clone(bot: str, canary_id: str) -> dict:
    """Read a canary clone's safe configuration and isolation evidence."""
    if not isinstance(bot, str):
        raise b.BridgeError('Bot name must be a string')
    source_name = bot.strip().lower()
    if not b.PROFILE_ID.fullmatch(source_name) or source_name == 'default':
        raise b.BridgeError(
            'Invalid bot name. Use a Hermes profile id: lowercase letters, digits, '
            "'-' or '_' (1-64 characters).")
    canary = b._new_profile_id(canary_id)
    if canary == source_name:
        raise b.BridgeError('Canary profile must differ from source bot')
    w.authorize(source_name, 'read')
    w.authorize(canary, 'read')
    target_home = b.PROFILES / canary
    observed = w.now()
    try:
        info = target_home.lstat()
    except FileNotFoundError:
        return dict(
            source_bot=source_name,
            canary_id=canary,
            found=False,
            code='canary_not_found',
            error='Canary clone profile not found',
            isolated=False,
            parked=False,
            observed_at=observed,
        )
    except OSError:
        raise b.BridgeError('Cannot inspect canary clone profile') from None
    if b._tombstone(target_home).exists():
        return dict(
            source_bot=source_name,
            canary_id=canary,
            found=False,
            code='canary_not_found',
            error='Canary clone profile not found',
            isolated=False,
            parked=False,
            observed_at=observed,
        )
    try:
        _, home = b._profile_home(canary)
    except b.BridgeError as exc:
        message = str(exc).lower()
        if 'not found' in message or 'not a hermes profile' in message:
            return dict(
                source_bot=source_name,
                canary_id=canary,
                found=False,
                code='canary_not_found',
                error='Canary clone profile not found',
                isolated=False,
                parked=False,
                observed_at=observed,
            )
        raise
    try:
        title, description, soul, model = b._profile_fields(home)
        config = wave6.load_config(home)
    except b.BridgeError:
        raise b.BridgeError('Cannot read canary clone profile safely') from None
    except Exception:
        raise b.BridgeError('Cannot read canary clone profile safely') from None
    warnings = []
    config_valid = True
    try:
        toolsets, _ = _extract_toolsets(config, warnings)
    except b.BridgeError:
        toolsets = _empty_toolsets()
        config_valid = False
    try:
        route = w.config_route(config)
    except Exception:
        route = {}
        config_valid = False
    clone_revision = w.profile_revision(home)
    jobs_unavailable = False
    try:
        jobs_info = _jobs_summary(home)
    except b.BridgeError:
        jobs_info = dict(total=0, enabled=0, disabled=0, unavailable=True)
        jobs_unavailable = True
    parked = _parked_present(home)
    secret_files_present = dict(
        env=_present(home / '.env'),
        auth_json=_present(home / 'auth.json'),
        state_db=_present(home / 'state.db'),
    )
    sessions_dir = home / 'sessions'
    sessions_present = False
    try:
        if sessions_dir.exists() or sessions_dir.is_symlink():
            sessions_present = True
    except OSError:
        sessions_present = True
    forbidden = _forbidden_clone_entries(home)

    try:
        manifest, manifest_status = _read_manifest(canary)
    except Exception:
        manifest, manifest_status = None, 'unavailable'
    source_current_revision = None
    try:
        _, source_home = b._profile_home(source_name)
        source_current_revision = w.profile_revision(source_home)
    except b.BridgeError:
        source_current_revision = None
    source_revision_matches = bool(
        manifest is not None
        and source_current_revision is not None
        and manifest.get('source_revision') == source_current_revision)
    manifest_consistent = bool(
        manifest is not None
        and manifest.get('source_bot') == source_name
        and manifest.get('canary_id') == canary
        and manifest.get('clone_revision') == clone_revision)
    isolated = bool(
        parked
        and config_valid
        and not jobs_unavailable
        and jobs_info.get('enabled') == 0
        and _safe_job_destinations(home)
        and not any(secret_files_present.values())
        and not sessions_present
        and not any(forbidden.values())
        and manifest_consistent)
    provider = route.get('provider') if isinstance(route.get('provider'), str) else ''
    soul_info = _soul_summary(soul)
    config_summary = dict(
        title=_safe_preview(title) if title is not None else None,
        description=_safe_preview(description) if description is not None else None,
        soul=soul_info,
        soul_chars=len(soul) if soul is not None else 0,
        soul_digest=_sha256_text(soul),
        soul_preview=_safe_preview(soul),
        model=_safe_preview(model) if model is not None else None,
        provider=_safe_preview(provider),
        toolsets=_redacted_toolsets(toolsets),
        revision=clone_revision,
    )
    return dict(
        source_bot=source_name,
        canary_id=canary,
        found=True,
        isolated=isolated,
        parked=parked,
        jobs=jobs_info,
        sessions_present=sessions_present,
        secret_files_present=secret_files_present,
        config=config_summary,
        revision=clone_revision,
        manifest=_manifest_public(manifest) if manifest is not None else None,
        manifest_status=manifest_status,
        source_revision_matches=source_revision_matches,
        config_valid=config_valid,
        warnings=list(warnings),
        observed_at=observed,
    )
