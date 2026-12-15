"""Kanban dependencies, review handoffs and revision-bound review receipts.

Every tool previews by default and only mutates on explicit ``dry_run=False``.
Card access goes through Wave 7 authorization (assignee policy and bot scope) and
native Hermes Kanban functions own the real transitions. Review handoffs and
receipts live in a private 0600 store inside the bridge state directory; they
never contain raw prompts, results or credentials. This module performs no
merging, deployment or automatic approval.
"""
import hashlib
import json
import os
import re
import sqlite3
import stat
from contextlib import contextmanager
from pathlib import Path

import wave1 as w
import wave7 as k

b = None

REVISION_PATTERN = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}\Z')
CONTROL_PATTERN = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]')
TASK_TABLES = ('tasks', 'task_links', 'task_comments', 'task_runs', 'task_events',
               'task_attachments')
MARKER_TABLES = ('task_comments', 'task_runs', 'task_events', 'task_attachments')
SETTLED_STATUSES = ('done', 'archived')
REVIEWABLE_STATUSES = ('running', 'ready')
COMPLETABLE_STATUSES = ('review', 'running', 'ready', 'blocked')
DECISIONS = ('approved', 'changes_requested')
STORE_NAME = 'kanban_reviews.db'
STORE_SIDECARS = ('-journal', '-wal', '-shm')
MAX_SUMMARY = 4000
MAX_RESULT = 4000
RECENT = 10
MAX_REVISION_ROWS = 10000
MAX_GRAPH_NODES = 10000
READ_TEXT_LIMIT = 2048
TABLE_FIELDS = {
    'review_handoffs': (
        'id', 'card_id', 'revision', 'card_revision', 'from_assignee', 'to_assignee',
        'summary', 'created_at',
    ),
    'review_receipts': (
        'id', 'card_id', 'revision', 'card_revision', 'decision', 'reviewer',
        'summary', 'created_at',
    ),
}
REVIEW_SCHEMA = """
CREATE TABLE IF NOT EXISTS review_handoffs (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    card_id       TEXT NOT NULL,
    revision      TEXT NOT NULL,
    card_revision TEXT NOT NULL,
    from_assignee TEXT,
    to_assignee   TEXT,
    summary       TEXT,
    created_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS review_handoffs_card ON review_handoffs (card_id, id);
CREATE TABLE IF NOT EXISTS review_receipts (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    card_id       TEXT NOT NULL,
    revision      TEXT NOT NULL,
    card_revision TEXT NOT NULL,
    decision      TEXT NOT NULL,
    reviewer      TEXT,
    summary       TEXT,
    created_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS review_receipts_card ON review_receipts (card_id, id);
"""


# --------------------------------------------------------------------------------------
# Validation
# --------------------------------------------------------------------------------------

def _validate_dry_run(dry_run):
    if type(dry_run) is not bool:
        raise b.BridgeError('dry_run must be a boolean')


def _validate_revision(revision):
    if not isinstance(revision, str) or not REVISION_PATTERN.fullmatch(revision):
        raise b.BridgeError(
            'Invalid revision. Use 1-128 characters: letters, digits, ".", "_", ":", "/", '
            '"+", or "-".')


def _redacted_text(value, field, maximum):
    k.validate_text(value, field, maximum, empty=True)
    if CONTROL_PATTERN.search(value):
        raise b.BridgeError(f'Invalid {field}')
    return w.redact(value)[:maximum]


def _validate_card_id(card_id):
    if not isinstance(card_id, str) or not k.CARD_ID.fullmatch(card_id):
        raise b.BridgeError('Invalid card ID')


# --------------------------------------------------------------------------------------
# Card snapshots, dependencies and deterministic revision binding
# --------------------------------------------------------------------------------------

def _quote_ident(name):
    return '"' + str(name).replace('"', '""') + '"'


def _table_columns(db, table):
    rows = db.execute(f'PRAGMA table_info({_quote_ident(table)})').fetchall()
    return sorted(row[1] for row in rows if isinstance(row[1], str))


def _link_ids(db, card_id):
    available = k.columns(db, 'task_links')
    if not {'parent_id', 'child_id'} <= available:
        return [], []
    parents = [row[0] for row in db.execute(
        'SELECT parent_id FROM task_links WHERE child_id = ? ORDER BY parent_id LIMIT ?',
        (card_id, MAX_GRAPH_NODES + 1))]
    children = [row[0] for row in db.execute(
        'SELECT child_id FROM task_links WHERE parent_id = ? ORDER BY child_id LIMIT ?',
        (card_id, MAX_GRAPH_NODES + 1))]
    if len(parents) > MAX_GRAPH_NODES or len(children) > MAX_GRAPH_NODES:
        raise b.BridgeError('Card dependency graph is too large to evaluate safely')
    return parents, children


def _linked_statuses(db, card_id, relation):
    """Return linked card id/status/assignee for ``relation`` ('parents'/'children')."""
    available = k.columns(db, 'task_links')
    if not {'parent_id', 'child_id'} <= available or not {'id', 'status', 'assignee'} <= k.columns(db, 'tasks'):
        return []
    match = 'child_id' if relation == 'parents' else 'parent_id'
    other = 'parent_id' if relation == 'parents' else 'child_id'
    rows = db.execute(
        f'SELECT t.id AS id, t.status AS status, t.assignee AS assignee FROM task_links l '
        f'JOIN tasks t ON t.id = l.{other} WHERE l.{match} = ? ORDER BY t.id LIMIT ?',
        (card_id, MAX_GRAPH_NODES + 1)).fetchall()
    if len(rows) > MAX_GRAPH_NODES:
        raise b.BridgeError('Card dependency graph is too large to evaluate safely')
    return [dict(id=row['id'], status=row['status'], assignee=row['assignee']) for row in rows]


def _visible(rows):
    items, hidden = [], 0
    for row in rows:
        if k.can_read(row.get('assignee')):
            items.append(dict(id=row.get('id'), status=row.get('status')))
        else:
            hidden += 1
    return items, hidden


def _dependencies(db, card_id):
    parents, parents_hidden = _visible(_linked_statuses(db, card_id, 'parents'))
    children, children_hidden = _visible(_linked_statuses(db, card_id, 'children'))
    return dict(parents=parents, children=children, parents_hidden=parents_hidden,
                children_hidden=children_hidden)


def _would_cycle(db, parent_id, child_id):
    available = k.columns(db, 'task_links')
    if not {'parent_id', 'child_id'} <= available:
        return False
    seen, stack = set(), [child_id]
    while stack:
        node = stack.pop()
        if node == parent_id:
            return True
        if node in seen:
            continue
        if len(seen) >= MAX_GRAPH_NODES:
            raise b.BridgeError('Dependency graph is too large to evaluate safely')
        seen.add(node)
        rows = db.execute(
            'SELECT child_id FROM task_links WHERE parent_id = ? LIMIT ?',
            (node, MAX_GRAPH_NODES + 1)).fetchall()
        if len(rows) > MAX_GRAPH_NODES:
            raise b.BridgeError('Dependency graph is too large to evaluate safely')
        stack.extend(row[0] for row in rows)
    return False


def _linked(db, parent_id, child_id):
    if not {'parent_id', 'child_id'} <= k.columns(db, 'task_links'):
        return False
    return db.execute('SELECT 1 FROM task_links WHERE parent_id = ? AND child_id = ?',
                      (parent_id, child_id)).fetchone() is not None


def _safe_value(value):
    if value is None or isinstance(value, (int, float, str)):
        return value
    if isinstance(value, bytes):
        return value.hex()
    return str(value)


def _digest_feed(hasher, obj):
    hasher.update(json.dumps(obj, sort_keys=True, ensure_ascii=True,
                             separators=(',', ':')).encode('utf-8'))
    hasher.update(b'\n')


def _revision_digest(db, card_id):
    """Hash all stored card fields, links and related rows for ``card_id``.

    Every column of the card row is covered, along with every row linked to the
    card and every related comment, run, event or attachment row (including
    in-place updates to existing rows), bounded by ``MAX_REVISION_ROWS``.
    """
    task_cols = _table_columns(db, 'tasks')
    if 'id' not in task_cols:
        return None
    selected = ', '.join(_quote_ident(col) for col in task_cols)
    row = db.execute(f'SELECT {selected} FROM tasks WHERE id = ?', (card_id,)).fetchone()
    if row is None:
        return None
    hasher = hashlib.sha256()
    _digest_feed(hasher, {col: _safe_value(row[i]) for i, col in enumerate(task_cols)})
    link_cols = _table_columns(db, 'task_links')
    _digest_feed(hasher, 'task_links')
    if {'parent_id', 'child_id'} <= set(link_cols):
        selected = ', '.join(_quote_ident(col) for col in link_cols)
        rows = db.execute(
            f'SELECT {selected} FROM task_links WHERE parent_id = ? OR child_id = ? '
            f'ORDER BY {selected}', (card_id, card_id)).fetchmany(MAX_REVISION_ROWS + 1)
        if len(rows) > MAX_REVISION_ROWS:
            raise ValueError('Card dependency state is too large to revision safely')
        _digest_feed(hasher, len(rows))
        for item in rows:
            _digest_feed(hasher, [_safe_value(item[i]) for i in range(len(link_cols))])
    else:
        _digest_feed(hasher, 0)
    for table in MARKER_TABLES:
        cols = _table_columns(db, table)
        _digest_feed(hasher, table)
        if not cols:
            _digest_feed(hasher, 0)
            continue
        selected = ', '.join(_quote_ident(col) for col in cols)
        if 'task_id' in cols:
            query = (f'SELECT {selected} FROM {_quote_ident(table)} '
                     f'WHERE task_id = ? ORDER BY {selected}')
            params = (card_id,)
        else:
            query = f'SELECT {selected} FROM {_quote_ident(table)} ORDER BY {selected}'
            params = ()
        rows = db.execute(query, params).fetchmany(MAX_REVISION_ROWS + 1)
        if len(rows) > MAX_REVISION_ROWS:
            raise ValueError('Card history is too large to revision safely')
        _digest_feed(hasher, len(rows))
        for item in rows:
            _digest_feed(hasher, [_safe_value(item[i]) for i in range(len(cols))])
    return hasher.hexdigest()


def card_revision(db, card_id):
    """Return a deterministic digest covering the card and all related state."""
    try:
        return _revision_digest(db, card_id)
    except ValueError as exc:
        raise b.BridgeError(str(exc)) from None


def _snapshot_in_db(db, card_id):
    return (card_revision(db, card_id), _dependencies(db, card_id),
            _linked_statuses(db, card_id, 'parents'))


def _snapshot(card_id):
    with b._read_sqlite(b.KANBAN_DB, allow_closed_wal=True) as db:
        return _snapshot_in_db(db, card_id)


def _revision_now(card_id):
    revision, _, _ = _snapshot(card_id)
    if revision is None:
        raise b.BridgeError('Card no longer exists. Re-read the board before retrying.')
    return revision


def _read_card_in_db(db, card_id, tier):
    _validate_card_id(card_id)
    row = next(iter(k.task_rows(db, card_id=card_id)), None)
    if row is None:
        return None
    card = dict(row)
    k.authorized(card.get('assignee'), tier)
    return card


def _state_hash(parent_revision, child_revision):
    return w.revision_for(dict(parent=parent_revision or '', child=child_revision or ''))


def _depends_on_pending(parents):
    return any(parent.get('status') not in SETTLED_STATUSES for parent in parents)


# --------------------------------------------------------------------------------------
# Private review store (0600, owner-only, trusted reads)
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
            raise b.BridgeError('Cannot create private review store directory') from None
    except OSError:
        raise b.BridgeError('Cannot inspect private review store directory') from None
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid()):
        raise b.BridgeError('Refusing private review store: untrusted directory')
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise b.BridgeError('Refusing private review store: untrusted directory')
    return base


def _store_path():
    return b.BASE / STORE_NAME


def _sidecars_trusted(path):
    for suffix in STORE_SIDECARS:
        sidecar = Path(str(path) + suffix)
        try:
            info = sidecar.lstat()
        except FileNotFoundError:
            continue
        except OSError:
            return False
        if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid() or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) & 0o077):
            return False
    return True


def _store_table_state(db, table):
    """Validate the private store schema and return 'ok', 'missing' or 'untrusted'."""
    try:
        objects = db.execute(
            "SELECT type, name FROM sqlite_master WHERE type IN ('trigger', 'view') "
            "LIMIT 1").fetchone()
        if objects is not None:
            return 'untrusted'
        tables = {row['name'] for row in db.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'")}
        if not tables <= set(TABLE_FIELDS) | {'sqlite_sequence'}:
            return 'untrusted'
        entry = db.execute("SELECT type FROM sqlite_master WHERE name = ?",
                           (table,)).fetchone()
        if entry is None:
            return 'missing'
        if entry['type'] != 'table':
            return 'untrusted'
        info = db.execute(f'PRAGMA table_info({_quote_ident(table)})').fetchall()
        columns = {row['name']: row for row in info}
        expected = set(TABLE_FIELDS[table])
        if not expected <= set(columns):
            return 'untrusted'
        id_info = columns.get('id')
        if (id_info is None or (id_info['type'] or '').upper() != 'INTEGER'
                or id_info['pk'] != 1):
            return 'untrusted'
        return 'ok'
    except sqlite3.Error:
        return 'untrusted'


def _store_schema_trusted(db):
    return all(_store_table_state(db, table) == 'ok' for table in TABLE_FIELDS)


@contextmanager
def _write_db():
    base = _trusted_base(True)
    path = base / STORE_NAME
    if not _sidecars_trusted(path):
        raise b.BridgeError('Refusing private review store: untrusted sidecar')
    try:
        fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0)
                     | getattr(os, 'O_NONBLOCK', 0), 0o600)
    except OSError:
        raise b.BridgeError('Cannot open private review store') from None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) & 0o077):
            raise b.BridgeError('Refusing private review store: untrusted file')
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            raise b.BridgeError('Refusing private review store: untrusted file') from None
        info = os.fstat(fd)
        if stat.S_IMODE(info.st_mode) & 0o077:
            raise b.BridgeError('Refusing private review store: untrusted file')
    finally:
        os.close(fd)
    try:
        db = sqlite3.connect(str(path), timeout=10)
    except sqlite3.Error:
        raise b.BridgeError('Private review store is unavailable') from None
    try:
        after = path.lstat()
        if ((after.st_dev, after.st_ino) != (info.st_dev, info.st_ino)
                or not stat.S_ISREG(after.st_mode)
                or after.st_uid != os.getuid() or after.st_nlink != 1):
            raise b.BridgeError('Refusing private review store: untrusted file')
    except OSError:
        db.close()
        raise b.BridgeError('Refusing private review store: untrusted file') from None
    except BaseException:
        db.close()
        raise
    db.row_factory = sqlite3.Row
    try:
        try:
            existing_tables = {row['name'] for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'")}
        except sqlite3.Error:
            raise b.BridgeError('Private review store schema is unavailable') from None
        if existing_tables:
            if (not existing_tables <= set(TABLE_FIELDS) | {'sqlite_sequence'}
                    or not _store_schema_trusted(db)):
                raise b.BridgeError('Refusing private review store: untrusted schema')
        else:
            try:
                db.executescript(REVIEW_SCHEMA)
            except sqlite3.Error:
                raise b.BridgeError('Private review store schema is unavailable') from None
            if not _store_schema_trusted(db):
                raise b.BridgeError('Refusing private review store: untrusted schema')
        try:
            with db:
                yield db
        except sqlite3.Error:
            raise b.BridgeError('Private review store is unavailable') from None
    finally:
        db.close()


def _row_int(value):
    return value if type(value) is int and 0 <= value <= 2 ** 53 else 0


def _row_text(value, cap, *, secret=False):
    if not isinstance(value, str):
        return ''
    try:
        value.encode('utf-8')
    except UnicodeEncodeError:
        return ''
    return (w.redact(value) if secret else value)[:cap]


def _handoff_view(row):
    row = dict(row)
    return dict(handoff_id=_row_int(row.get('id')), card_id=_row_text(row.get('card_id'), 128),
                revision=_row_text(row.get('revision'), 128),
                card_revision=_row_text(row.get('card_revision'), 128),
                from_assignee=_row_text(row.get('from_assignee'), 128),
                to_assignee=_row_text(row.get('to_assignee'), 128),
                summary=_row_text(row.get('summary'), 400, secret=True),
                created_at=_row_text(row.get('created_at'), 64))


def _receipt_view(row):
    row = dict(row)
    decision = row.get('decision')
    return dict(receipt_id=_row_int(row.get('id')), card_id=_row_text(row.get('card_id'), 128),
                revision=_row_text(row.get('revision'), 128),
                card_revision=_row_text(row.get('card_revision'), 128),
                decision=decision if decision in DECISIONS else 'invalid',
                reviewer=_row_text(row.get('reviewer'), 128),
                summary=_row_text(row.get('summary'), 400, secret=True),
                created_at=_row_text(row.get('created_at'), 64))


def _read_records(table, card_id, limit=RECENT):
    """Read recent rows for a card; degrade instead of leaking or writing."""
    fields = TABLE_FIELDS[table]
    try:
        base = _trusted_base(False)
    except b.BridgeError:
        return [], 'unavailable'
    if base is None:
        return [], 'not_present'
    path = base / STORE_NAME
    try:
        info = path.lstat()
    except FileNotFoundError:
        return [], 'not_present'
    except OSError:
        return [], 'unavailable'
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid() or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) & 0o077
            or not _sidecars_trusted(path)):
        return [], 'unavailable'
    try:
        with b._read_sqlite(path, allow_closed_wal=True) as db:
            tables = {row['name'] for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'")}
            if not tables:
                return [], 'not_present'
            if not _store_schema_trusted(db):
                return [], 'unavailable'
            selected_parts = []
            for field in fields:
                if field == 'id':
                    selected_parts.append(
                        "CASE WHEN typeof(id) = 'integer' THEN id ELSE NULL END AS id")
                else:
                    quoted = _quote_ident(field)
                    selected_parts.append(
                        f"CASE WHEN typeof({quoted}) = 'text' "
                        f"THEN substr({quoted}, 1, {READ_TEXT_LIMIT}) ELSE NULL END AS {quoted}")
            selected = ', '.join(selected_parts)
            rows = [dict(row) for row in db.execute(
                f'SELECT {selected} FROM {_quote_ident(table)} '
                f'WHERE card_id = ? ORDER BY id DESC LIMIT ?',
                (card_id, limit))]
    except b.BridgeError:
        return [], 'unavailable'
    view = _handoff_view if table == 'review_handoffs' else _receipt_view
    return [view(row) for row in rows], 'available'


def _store_status(*states):
    if all(state == 'available' for state in states):
        return 'available'
    if all(state == 'not_present' for state in states):
        return 'not_present'
    return 'unavailable'


def _insert_handoff(card_id, revision, card_revision, from_assignee, to_assignee, summary):
    with _write_db() as db:
        cursor = db.execute(
            'INSERT INTO review_handoffs (card_id, revision, card_revision, from_assignee, '
            'to_assignee, summary, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
            (card_id, revision, card_revision, from_assignee, to_assignee, summary, w.now()))
        row = db.execute('SELECT * FROM review_handoffs WHERE id = ?',
                         (cursor.lastrowid,)).fetchone()
    return _handoff_view(row)


def _insert_receipt(card_id, revision, card_revision, decision, reviewer, summary):
    with _write_db() as db:
        cursor = db.execute(
            'INSERT INTO review_receipts (card_id, revision, card_revision, decision, reviewer, '
            'summary, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
            (card_id, revision, card_revision, decision, reviewer, summary, w.now()))
        row = db.execute('SELECT * FROM review_receipts WHERE id = ?',
                         (cursor.lastrowid,)).fetchone()
    return _receipt_view(row)


# --------------------------------------------------------------------------------------
# Native Hermes boundary (single explicit apply step, no retries)
# --------------------------------------------------------------------------------------

KANBAN_NATIVE_GOV = """
import hashlib, json, os, sqlite3, stat, sys
from contextlib import closing
from pathlib import Path

def _rev_quote(name):
    return '"' + str(name).replace('"', '""') + '"'

def _rev_columns(db, table):
    try:
        rows = db.execute(f'PRAGMA table_info({_rev_quote(table)})').fetchall()
    except Exception:
        return []
    return sorted(row[1] for row in rows if isinstance(row[1], str))

def _rev_safe(value):
    if value is None or isinstance(value, (int, float, str)):
        return value
    if isinstance(value, bytes):
        return value.hex()
    return str(value)

def _rev_feed(hasher, obj):
    hasher.update(json.dumps(obj, sort_keys=True, ensure_ascii=True,
                             separators=(',', ':')).encode('utf-8'))
    hasher.update(b'\\n')

def _rev_digest(db, card_id):
    task_cols = _rev_columns(db, 'tasks')
    if 'id' not in task_cols:
        return None
    selected = ', '.join(_rev_quote(col) for col in task_cols)
    row = db.execute(f'SELECT {selected} FROM tasks WHERE id = ?', (card_id,)).fetchone()
    if row is None:
        return None
    hasher = hashlib.sha256()
    _rev_feed(hasher, {col: _rev_safe(row[i]) for i, col in enumerate(task_cols)})
    link_cols = _rev_columns(db, 'task_links')
    _rev_feed(hasher, 'task_links')
    if {'parent_id', 'child_id'} <= set(link_cols):
        selected = ', '.join(_rev_quote(col) for col in link_cols)
        rows = db.execute(
            f'SELECT {selected} FROM task_links WHERE parent_id = ? OR child_id = ? '
            f'ORDER BY {selected}', (card_id, card_id)).fetchmany(10001)
        if len(rows) > 10000:
            raise ValueError('Card dependency state is too large to revision safely')
        _rev_feed(hasher, len(rows))
        for item in rows:
            _rev_feed(hasher, [_rev_safe(item[i]) for i in range(len(link_cols))])
    else:
        _rev_feed(hasher, 0)
    for table in ('task_comments', 'task_runs', 'task_events', 'task_attachments'):
        cols = _rev_columns(db, table)
        _rev_feed(hasher, table)
        if not cols:
            _rev_feed(hasher, 0)
            continue
        selected = ', '.join(_rev_quote(col) for col in cols)
        if 'task_id' in cols:
            query = (f'SELECT {selected} FROM {_rev_quote(table)} '
                     f'WHERE task_id = ? ORDER BY {selected}')
            params = (card_id,)
        else:
            query = f'SELECT {selected} FROM {_rev_quote(table)} ORDER BY {selected}'
            params = ()
        rows = db.execute(query, params).fetchmany(10001)
        if len(rows) > 10000:
            raise ValueError('Card history is too large to revision safely')
        _rev_feed(hasher, len(rows))
        for item in rows:
            _rev_feed(hasher, [_rev_safe(item[i]) for i in range(len(cols))])
    return hasher.hexdigest()

def _has_table(db, table):
    return db.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
                      (table,)).fetchone() is not None

p = json.load(sys.stdin)
db_path = Path(p['db'])
try:
    board_stat = os.lstat(db_path)
except OSError:
    raise ValueError('Board is unavailable')
if (stat.S_ISLNK(board_stat.st_mode) or not stat.S_ISREG(board_stat.st_mode)
        or board_stat.st_uid != os.getuid() or board_stat.st_nlink != 1):
    raise ValueError('Board is not a trusted regular file')
try:
    check_fd = os.open(db_path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
                       | getattr(os, 'O_NONBLOCK', 0))
    try:
        check_stat = os.fstat(check_fd)
        if ((check_stat.st_dev, check_stat.st_ino)
                != (board_stat.st_dev, board_stat.st_ino)):
            raise ValueError('Board changed while opening')
        header = os.read(check_fd, 100)
    finally:
        os.close(check_fd)
except OSError:
    raise ValueError('Board is unavailable')
if len(header) < 100 or not header.startswith(b'SQLite format 3\\x00'):
    raise ValueError('Board has an unsupported SQLite header')
for suffix in ('-journal', '-wal', '-shm'):
    sidecar = Path(str(db_path) + suffix)
    try:
        side_stat = os.lstat(sidecar)
    except FileNotFoundError:
        continue
    except OSError:
        raise ValueError('Board sidecar is unavailable')
    if (stat.S_ISLNK(side_stat.st_mode) or not stat.S_ISREG(side_stat.st_mode)
            or side_stat.st_uid != os.getuid() or side_stat.st_nlink != 1):
        raise ValueError('Board sidecar is not trusted')

os.environ.update(HERMES_HOME=p['home'], HERMES_KANBAN_DB=p['db'], PYTHONDONTWRITEBYTECODE='1')
sys.dont_write_bytecode = True
os.environ.pop('HERMES_KANBAN_BOARD', None)
from hermes_cli import kanban_db as kb

def _open_board():
    conn = sqlite3.connect(str(db_path), timeout=10)
    try:
        conn.row_factory = sqlite3.Row
        if hasattr(kb, '_lossy_text'):
            conn.text_factory = kb._lossy_text
        conn.execute('PRAGMA foreign_keys=ON')
        conn.execute('PRAGMA secure_delete=ON')
        conn.execute('PRAGMA cell_size_check=ON')
    except Exception:
        conn.close()
        raise
    return conn

action = p['action']
result = {}
expected_revs = p.get('expected_revisions') or {}
with closing(_open_board()) as db:

    def guard_card(card_id):
        task = kb.get_task(db, card_id)
        if task is None:
            raise ValueError('Card no longer exists')
        expected = expected_revs.get(card_id)
        if expected is not None and _rev_digest(db, card_id) != expected:
            raise ValueError('Card changed since authorization')
        return task

    def guard():
        task = guard_card(p['card_id'])
        for field, value in p['expected'].items():
            if getattr(task, field, None) != value:
                raise ValueError('Card changed since authorization')

    if expected_revs:
        db.execute('CREATE TEMP TABLE bridge_guard (card_id TEXT PRIMARY KEY, revision TEXT NOT NULL)')
        for card_id, revision in expected_revs.items():
            db.execute('INSERT INTO bridge_guard (card_id, revision) VALUES (?, ?)',
                       (card_id, revision))
        db.execute('CREATE TEMP TABLE bridge_guard_state (done INTEGER NOT NULL)')
        db.execute('INSERT INTO bridge_guard_state (done) VALUES (0)')
        db.create_function('bridge_card_revision', 1,
                           lambda card_id: _rev_digest(db, card_id) or '')
        db.create_function('bridge_guard_card', 0, lambda: p.get('card_id') or '')
        db.create_function('bridge_guard_edge_parent', 0, lambda: p.get('parent_id') or '')
        db.create_function('bridge_guard_edge_child', 0, lambda: p.get('child_id') or '')
        if action in ('review', 'complete'):
            db.execute('''
                CREATE TEMP TRIGGER bridge_guard_tasks BEFORE UPDATE ON main.tasks
                WHEN OLD.id = bridge_guard_card()
                     AND (SELECT done FROM bridge_guard_state) = 0
                BEGIN
                    SELECT CASE WHEN bridge_card_revision(OLD.id) IS NOT (
                        SELECT revision FROM bridge_guard WHERE card_id = OLD.id)
                        THEN RAISE(ABORT, 'Card changed since authorization') END;
                    UPDATE bridge_guard_state SET done = 1;
                END
            ''')
            for table, event, key in (
                ('task_events', 'INSERT', 'NEW'),
                ('task_runs', 'INSERT', 'NEW'),
                ('task_runs', 'UPDATE', 'OLD'),
                ('task_comments', 'INSERT', 'NEW'),
                ('task_attachments', 'INSERT', 'NEW'),
            ):
                if not _has_table(db, table) or 'task_id' not in _rev_columns(db, table):
                    continue
                db.execute(f'''
                    CREATE TEMP TRIGGER bridge_guard_{table}_{event.lower()}
                    BEFORE {event} ON main.{table}
                    WHEN {key}.task_id = bridge_guard_card()
                         AND (SELECT done FROM bridge_guard_state) = 0
                    BEGIN
                        SELECT CASE WHEN bridge_card_revision({key}.task_id) IS NOT (
                            SELECT revision FROM bridge_guard WHERE card_id = {key}.task_id)
                            THEN RAISE(ABORT, 'Card changed since authorization') END;
                        UPDATE bridge_guard_state SET done = 1;
                    END
                ''')
        if action in ('link', 'unlink') and _has_table(db, 'task_links'):
            for event, key in (('INSERT', 'NEW'), ('DELETE', 'OLD')):
                db.execute(f'''
                    CREATE TEMP TRIGGER bridge_guard_links_{event.lower()}
                    BEFORE {event} ON main.task_links
                    WHEN {key}.parent_id = bridge_guard_edge_parent()
                         AND {key}.child_id = bridge_guard_edge_child()
                         AND (SELECT done FROM bridge_guard_state) = 0
                    BEGIN
                        SELECT CASE WHEN bridge_card_revision({key}.parent_id) IS NOT (
                                         SELECT revision FROM bridge_guard WHERE card_id = {key}.parent_id)
                                       OR bridge_card_revision({key}.child_id) IS NOT (
                                         SELECT revision FROM bridge_guard WHERE card_id = {key}.child_id)
                            THEN RAISE(ABORT, 'Card changed since authorization') END;
                        UPDATE bridge_guard_state SET done = 1;
                    END
                ''')
        db.commit()

    if action in ('link', 'unlink'):
        for card_id in (p['parent_id'], p['child_id']):
            guard_card(card_id)
        if action == 'link':
            result['gated'] = bool(kb.link_tasks(db, p['parent_id'], p['child_id']))
        else:
            result['removed'] = bool(kb.unlink_tasks(db, p['parent_id'], p['child_id']))
            if result['removed']:
                kb.recompute_ready(db)
    elif action == 'review':
        guard()
        ok, reason = kb.request_review(db, p['card_id'], summary=p.get('summary'),
                                       metadata=p.get('metadata'), reviewer=p.get('reviewer'),
                                       force=False, with_reason=True)
        result['ok'] = bool(ok)
        result['reason'] = reason
    elif action == 'complete':
        guard()
        result['ok'] = bool(kb.complete_task(db, p['card_id'], result=p.get('result'),
                                             summary=p.get('summary')))
    else:
        raise ValueError('Unsupported action')
print(json.dumps(result))
"""


def _native(payload):
    payload = dict(payload, home=str(b.KANBAN_DB.parent), db=str(b.KANBAN_DB))
    return b._run_hermes(KANBAN_NATIVE_GOV, payload, timeout=60)


# --------------------------------------------------------------------------------------
# Dependencies
# --------------------------------------------------------------------------------------

def _dependency_preview(parent, child, before, after, *, action, **extra):
    return dict(action=action, parent=k.public_row(parent), child=k.public_row(child),
                before=before, after=after, child_status=child.get('status'),
                parent_status=parent.get('status'), applied=False, **extra)


def _link_view(dependencies, side, card_id, status, added):
    view = dict(dependencies)
    items = [item for item in view[side] if item['id'] != card_id]
    if added:
        items.append(dict(id=card_id, status=status))
    view[side] = sorted(items, key=lambda item: item['id'])
    return view


def add_kanban_dependency(parent_id: str, child_id: str, dry_run: bool = True) -> dict:
    """Preview or add a native Kanban dependency so an unfinished parent gates the child."""
    _validate_dry_run(dry_run)
    _validate_card_id(parent_id)
    if not k.present(b.KANBAN_DB):
        return dict(code='card_not_found', applied=False)
    with b._read_sqlite(b.KANBAN_DB, allow_closed_wal=True) as db:
        parent = _read_card_in_db(db, parent_id, 'operate')
        if parent is None:
            return dict(code='card_not_found', applied=False)
        child = _read_card_in_db(db, child_id, 'operate')
        if child is None:
            return dict(code='card_not_found', applied=False)
        if parent_id == child_id:
            return dict(code='invalid_dependency', applied=False)
        before = dict(parent=_dependencies(db, parent_id), child=_dependencies(db, child_id))
        cycle = _would_cycle(db, parent_id, child_id)
        linked = _linked(db, parent_id, child_id)
        parent_revision = card_revision(db, parent_id)
        child_revision = card_revision(db, child_id)
    if cycle:
        return dict(code='dependency_cycle', applied=False)
    if linked:
        return dict(code='dependency_exists', applied=False)
    if child.get('status') == 'running':
        return dict(code='dependency_child_running', applied=False)
    would_demote = (parent.get('status') not in SETTLED_STATUSES
                    and child.get('status') == 'ready')
    after = dict(parent=_link_view(before['parent'], 'children', child_id,
                                   child.get('status'), True),
                 child=_link_view(before['child'], 'parents', parent_id,
                                  parent.get('status'), True))
    if dry_run:
        return _dependency_preview(parent, child, before, after, action='add_dependency',
                                   would_demote=would_demote, parent_revision=parent_revision,
                                   child_revision=child_revision)
    try:
        result = _native(dict(
            action='link', parent_id=parent_id, child_id=child_id,
            expected_revisions={parent_id: parent_revision, child_id: child_revision}))
        if not isinstance(result, dict):
            raise b.BridgeError('Hermes returned an invalid response')
    except b.BridgeError:
        raise b.BridgeError(
            'Hermes refused the dependency change. Re-read both cards before retrying.') from None
    after_parent = k.read_card(parent_id, 'operate')
    after_child = k.read_card(child_id, 'operate')
    if after_parent is None or after_child is None:
        raise b.BridgeError('A card disappeared during the dependency change')
    new_parent_revision, parent_dependencies, _ = _snapshot(parent_id)
    new_child_revision, child_dependencies, _ = _snapshot(child_id)
    w.record_audit(parent.get('assignee') or child.get('assignee') or '',
                   'add_kanban_dependency', 'operate',
                   before_hash=_state_hash(parent_revision, child_revision),
                   after_hash=_state_hash(new_parent_revision, new_child_revision))
    return dict(parent=k.public_row(after_parent), child=k.public_row(after_child),
                dependencies=dict(parent=parent_dependencies, child=child_dependencies),
                gated=bool(result.get('gated')),
                demoted=bool(child.get('status') != after_child.get('status')
                             and after_child.get('status') == 'todo'),
                applied=True)


def remove_kanban_dependency(parent_id: str, child_id: str, dry_run: bool = True) -> dict:
    """Preview or remove a native Kanban dependency and re-evaluate the child."""
    _validate_dry_run(dry_run)
    _validate_card_id(parent_id)
    if not k.present(b.KANBAN_DB):
        return dict(code='card_not_found', applied=False)
    with b._read_sqlite(b.KANBAN_DB, allow_closed_wal=True) as db:
        parent = _read_card_in_db(db, parent_id, 'operate')
        if parent is None:
            return dict(code='card_not_found', applied=False)
        child = _read_card_in_db(db, child_id, 'operate')
        if child is None:
            return dict(code='card_not_found', applied=False)
        if parent_id == child_id:
            return dict(code='invalid_dependency', applied=False)
        before = dict(parent=_dependencies(db, parent_id), child=_dependencies(db, child_id))
        linked = _linked(db, parent_id, child_id)
        parent_revision = card_revision(db, parent_id)
        child_revision = card_revision(db, child_id)
    if not linked:
        return dict(code='dependency_not_found', applied=False)
    after = dict(parent=_link_view(before['parent'], 'children', child_id,
                                   child.get('status'), False),
                 child=_link_view(before['child'], 'parents', parent_id,
                                  parent.get('status'), False))
    if dry_run:
        return _dependency_preview(parent, child, before, after, action='remove_dependency',
                                   parent_revision=parent_revision,
                                   child_revision=child_revision)
    try:
        result = _native(dict(
            action='unlink', parent_id=parent_id, child_id=child_id,
            expected_revisions={parent_id: parent_revision, child_id: child_revision}))
        if not isinstance(result, dict):
            raise b.BridgeError('Hermes returned an invalid response')
    except b.BridgeError:
        raise b.BridgeError(
            'Hermes refused the dependency change. Re-read both cards before retrying.') from None
    if not result.get('removed'):
        return dict(code='dependency_not_found', applied=False)
    after_parent = k.read_card(parent_id, 'operate')
    after_child = k.read_card(child_id, 'operate')
    if after_parent is None or after_child is None:
        raise b.BridgeError('A card disappeared during the dependency change')
    new_parent_revision, parent_dependencies, _ = _snapshot(parent_id)
    new_child_revision, child_dependencies, _ = _snapshot(child_id)
    w.record_audit(parent.get('assignee') or child.get('assignee') or '',
                   'remove_kanban_dependency', 'operate',
                   before_hash=_state_hash(parent_revision, child_revision),
                   after_hash=_state_hash(new_parent_revision, new_child_revision))
    return dict(parent=k.public_row(after_parent), child=k.public_row(after_child),
                dependencies=dict(parent=parent_dependencies, child=child_dependencies),
                applied=True)


# --------------------------------------------------------------------------------------
# Review handoff
# --------------------------------------------------------------------------------------

def _resolve_reviewer(card, reviewer_bot):
    if not isinstance(reviewer_bot, str):
        raise b.BridgeError('Invalid reviewer bot')
    if not reviewer_bot.strip():
        return card.get('assignee') or ''
    name = b._profile_home(reviewer_bot)[0]
    k.authorized(name, 'operate')
    return name


def request_kanban_review(card_id: str, revision: str, summary: str = '',
                          reviewer_bot: str = '', dry_run: bool = True) -> dict:
    """Preview or hand a running/ready card to a reviewer and record the handoff.

    The handoff row binds the caller revision to the card revision observed after the
    native ``review`` transition. No assignment fan-out, merge or deploy occurs.
    """
    _validate_dry_run(dry_run)
    _validate_revision(revision)
    summary_value = _redacted_text(summary, 'summary', MAX_SUMMARY)
    _validate_card_id(card_id)
    if not k.present(b.KANBAN_DB):
        return dict(code='card_not_found', applied=False)
    with b._read_sqlite(b.KANBAN_DB, allow_closed_wal=True) as db:
        card = _read_card_in_db(db, card_id, 'operate')
        if card is None:
            return dict(code='card_not_found', applied=False)
        if card.get('status') not in REVIEWABLE_STATUSES:
            return dict(code='card_not_reviewable', status=card.get('status'), applied=False)
        card_revision_now, dependencies, parents = _snapshot_in_db(db, card_id)
    if card_revision_now is None:
        return dict(code='card_not_found', applied=False)
    reviewer = _resolve_reviewer(card, reviewer_bot)
    if reviewer_bot.strip():
        model = card.get('model_override')
        provider = card.get('provider_override')
        if (model and w.policy() is not None
                and (not provider or not w.model_allowed(reviewer or '', provider, model))):
            raise b.BridgeError('Policy denies the existing model override for this reviewer')
    if dry_run:
        return dict(card=k.public_row(card), reviewer=reviewer or None, revision=revision,
                    card_revision=card_revision_now, action='review_handoff',
                    summary=summary_value, dependencies=dependencies,
                    dependencies_ready=not _depends_on_pending(parents), applied=False)
    payload = dict(action='review', card_id=card_id,
                   expected=dict(assignee=card.get('assignee'), status=card.get('status')),
                   expected_revisions={card_id: card_revision_now},
                   summary=summary_value or None, metadata={'hub_revision': revision},
                   reviewer=reviewer or None)
    try:
        result = _native(payload)
        if not isinstance(result, dict):
            raise b.BridgeError('Hermes returned an invalid response')
    except b.BridgeError:
        raise b.BridgeError(
            'Hermes refused the review handoff or did not persist it. Re-read the card '
            'before retrying.') from None
    if not result.get('ok'):
        reason_text = str(result.get('reason') or 'review request refused')[:2000]
        return dict(code='review_request_failed',
                    error=w.redact(reason_text)[:300],
                    card_id=card_id, revision=revision, applied=False)
    after = k.read_card(card_id, 'operate')
    if after is None or after.get('status') != 'review':
        raise b.BridgeError(
            'Hermes did not persist the review handoff. Re-read the card before retrying.')
    new_revision = _revision_now(card_id)
    try:
        handoff = _insert_handoff(card_id, revision, new_revision,
                                  card.get('assignee') or '', after.get('assignee') or '',
                                  summary_value)
    except b.BridgeError:
        w.record_audit(after.get('assignee') or '', 'request_kanban_review', 'operate',
                       before_hash=card_revision_now, after_hash=new_revision,
                       outcome='partial_failure', error='private review store unavailable')
        raise b.BridgeError(
            'Review handoff applied but the private review store could not record it. '
            'Re-read the card.') from None
    w.record_audit(after.get('assignee') or '', 'request_kanban_review', 'operate',
                   before_hash=card_revision_now, after_hash=new_revision)
    return dict(card=k.public_row(after), handoff=handoff, reviewer=reviewer or None,
                revision=revision, card_revision=new_revision, applied=True)


# --------------------------------------------------------------------------------------
# Review receipt
# --------------------------------------------------------------------------------------

def record_kanban_review_receipt(card_id: str, revision: str, decision: str,
                                 summary: str = '', dry_run: bool = True) -> dict:
    """Preview or store an approved/changes-requested receipt for a card in review.

    The receipt binds the caller revision and the current card revision. A
    ``changes_requested`` receipt never completes the card.
    """
    _validate_dry_run(dry_run)
    _validate_revision(revision)
    if not isinstance(decision, str) or decision not in DECISIONS:
        raise b.BridgeError("decision must be 'approved' or 'changes_requested'")
    summary_value = _redacted_text(summary, 'summary', MAX_SUMMARY)
    _validate_card_id(card_id)
    if not k.present(b.KANBAN_DB):
        return dict(code='card_not_found', applied=False)
    with b._read_sqlite(b.KANBAN_DB, allow_closed_wal=True) as db:
        card = _read_card_in_db(db, card_id, 'operate')
        if card is None:
            return dict(code='card_not_found', applied=False)
        if card.get('status') != 'review':
            return dict(code='card_not_in_review', status=card.get('status'), applied=False)
        card_revision_now = card_revision(db, card_id)
    if card_revision_now is None:
        return dict(code='card_not_found', applied=False)
    handoffs, store = _read_records('review_handoffs', card_id, 1)
    if store != 'available':
        return dict(code='review_handoff_required', store=store, applied=False)
    if not handoffs:
        return dict(code='review_handoff_required', applied=False)
    handoff = handoffs[0]
    if handoff['revision'] != revision:
        return dict(code='revision_mismatch', handoff_revision=handoff['revision'],
                    revision=revision, applied=False)
    if handoff['card_revision'] != card_revision_now:
        return dict(code='review_handoff_invalidated',
                    reason='card revision changed since review handoff',
                    card_revision=card_revision_now, handoff=handoff, applied=False)
    reviewer = card.get('assignee') or ''
    if dry_run:
        return dict(card=k.public_row(card),
                    receipt=dict(card_id=card_id, revision=revision,
                                 card_revision=card_revision_now, decision=decision,
                                 reviewer=reviewer, summary=summary_value, applied=False),
                    handoff=handoff, applied=False)
    receipt = _insert_receipt(card_id, revision, card_revision_now, decision, reviewer,
                              summary_value)
    w.record_audit(reviewer, 'record_kanban_review_receipt', 'operate',
                   before_hash=card_revision_now, after_hash=card_revision_now,
                   outcome=decision)
    return dict(card=k.public_row(card), receipt=receipt, handoff=handoff, applied=True)


# --------------------------------------------------------------------------------------
# Completion
# --------------------------------------------------------------------------------------

def _completion_check(card_id, revision, *, apply=False, card_revision_now=None,
                      dependencies=None, parents=None):
    """Return (refusal, card_revision, receipt) for a completion attempt."""
    receipts, store = _read_records('review_receipts', card_id, RECENT)
    if store != 'available':
        if store == 'unavailable' and apply:
            raise b.BridgeError(
                'Private review store is unavailable; cannot verify the review receipt')
        return dict(code='review_receipt_required', store=store, applied=False), None, None
    if not receipts:
        return dict(code='review_receipt_required', applied=False), None, None
    receipt = receipts[0]
    if card_revision_now is None:
        card_revision_now = _revision_now(card_id)
    if receipt['decision'] != 'approved':
        return dict(code='review_changes_requested', decision=receipt['decision'],
                    receipt=receipt, applied=False), card_revision_now, receipt
    if receipt['revision'] != revision or receipt['card_revision'] != card_revision_now:
        return dict(code='review_receipt_invalidated',
                    reason='card revision changed since approval',
                    card_revision=card_revision_now, receipt=receipt,
                    applied=False), card_revision_now, receipt
    if dependencies is None or parents is None:
        with b._read_sqlite(b.KANBAN_DB, allow_closed_wal=True) as db:
            dependencies, parents = _snapshot_in_db(db, card_id)[1:]
    blocking = [parent for parent in parents if parent.get('status') not in SETTLED_STATUSES]
    if blocking:
        return dict(code='dependencies_unsatisfied', status='blocked',
                    blocking_count=len(blocking), dependencies=dependencies,
                    applied=False), card_revision_now, receipt
    return None, card_revision_now, receipt


def complete_kanban_card(card_id: str, revision: str, result: str = '', summary: str = '',
                         dry_run: bool = True) -> dict:
    """Preview or complete an approved card whose review receipt matches its revision.

    Completion requires an approved receipt bound to the current card revision and
    satisfied parent dependencies. Nothing is merged or deployed.
    """
    _validate_dry_run(dry_run)
    _validate_revision(revision)
    result_value = _redacted_text(result, 'result', MAX_RESULT)
    summary_value = _redacted_text(summary, 'summary', MAX_SUMMARY)
    _validate_card_id(card_id)
    if not k.present(b.KANBAN_DB):
        return dict(code='card_not_found', applied=False)
    with b._read_sqlite(b.KANBAN_DB, allow_closed_wal=True) as db:
        card = _read_card_in_db(db, card_id, 'operate')
        if card is None:
            return dict(code='card_not_found', applied=False)
        if card.get('status') not in COMPLETABLE_STATUSES:
            return dict(code='card_not_completable', status=card.get('status'), applied=False)
        card_revision_now, dependencies, parents = _snapshot_in_db(db, card_id)
    if card_revision_now is None:
        return dict(code='card_not_found', applied=False)
    evidence = (result_value.strip() or summary_value.strip()
                or str(card.get('result') or '').strip())
    if not evidence and card.get('status') != 'review':
        raise b.BridgeError('Completion requires result evidence')
    refusal, card_revision_now, receipt = _completion_check(
        card_id, revision, apply=not dry_run, card_revision_now=card_revision_now,
        dependencies=dependencies, parents=parents)
    if refusal is not None:
        return refusal
    if dry_run:
        return dict(would_complete=True, card=k.public_row(card), revision=revision,
                    card_revision=card_revision_now, receipt=receipt, applied=False)
    payload = dict(action='complete', card_id=card_id,
                   expected=dict(assignee=card.get('assignee'), status=card.get('status')),
                   expected_revisions={card_id: card_revision_now},
                   result=result_value or None, summary=summary_value or None)
    try:
        applied = _native(payload)
        if not isinstance(applied, dict):
            raise b.BridgeError('Hermes returned an invalid response')
    except b.BridgeError:
        raise b.BridgeError(
            'Hermes refused the completion or the card changed. Re-read the card before '
            'retrying.') from None
    if not applied.get('ok'):
        raise b.BridgeError(
            'Hermes refused the completion. Re-read the card before retrying.')
    after = k.read_card(card_id, 'operate')
    if after is None or after.get('status') != 'done':
        raise b.BridgeError(
            'Hermes did not persist the completion. Re-read the card before retrying.')
    new_revision, dependencies, _ = _snapshot(card_id)
    w.record_audit(after.get('assignee') or '', 'complete_kanban_card', 'operate',
                   before_hash=card_revision_now, after_hash=new_revision)
    return dict(card=k.public_row(after), receipt=receipt, dependencies=dependencies,
                revision=revision, card_revision=new_revision, applied=True)


# --------------------------------------------------------------------------------------
# Read-only review state
# --------------------------------------------------------------------------------------

def get_kanban_card_review(card_id: str) -> dict:
    """Read a visible card's dependencies, review handoffs and receipt state."""
    _validate_card_id(card_id)
    if not k.present(b.KANBAN_DB):
        return dict(code='card_not_found', observed_at=w.now())
    with b._read_sqlite(b.KANBAN_DB, allow_closed_wal=True) as db:
        card = _read_card_in_db(db, card_id, 'read')
        if card is None:
            return dict(code='card_not_found', observed_at=w.now())
        card_revision_now, dependencies, parents = _snapshot_in_db(db, card_id)
    if card_revision_now is None:
        return dict(code='card_not_found', observed_at=w.now())
    handoffs, handoff_store = _read_records('review_handoffs', card_id)
    receipts, receipt_store = _read_records('review_receipts', card_id)
    latest = receipts[0] if receipts else None
    if latest is None:
        receipt_status, receipt_valid = 'missing', False
    elif latest['decision'] != 'approved':
        receipt_status, receipt_valid = 'changes_requested', False
    elif latest['card_revision'] == card_revision_now:
        receipt_status, receipt_valid = 'valid', True
    else:
        receipt_status, receipt_valid = 'invalidated', False
    return dict(card=k.public_row(card), card_revision=card_revision_now,
                dependencies=dependencies,
                dependencies_ready=not _depends_on_pending(parents),
                handoffs=handoffs, receipts=receipts, latest_receipt=latest,
                receipt_valid=receipt_valid, receipt_status=receipt_status,
                review_store=_store_status(handoff_store, receipt_store),
                observed_at=w.now())
