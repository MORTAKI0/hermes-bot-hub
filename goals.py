"""Owner-scoped bounded goals backed by the native Hermes GoalManager.

Goal creation defaults to a read-only preview. Applying writes the native
session goal through the existing Hermes goal boundary and records a private,
digest-only Hub guard row (allowed tools, budget and contract digests). Text is
treated as untrusted data: raw objective/contract text is never stored in the
Hub guard store, audit log, or returned unredacted.
"""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import math
import os
import re
import sqlite3
import stat
import unicodedata

import capabilities
import run_budgets
import wave1 as w
import wave6

b = None

STORE_NAME = 'bot_goals.db'
STORE_UNAVAILABLE = 'Bot goal store is unavailable'
CONTRACT_FIELDS = ('outcome', 'verification', 'constraints', 'boundaries', 'stop_when')
GOAL_STATUSES = ('active', 'paused', 'done', 'cleared')
TOOL_RE = re.compile(r'[a-z0-9][a-z0-9_.:-]{0,63}\Z')
HEX64_RE = re.compile(r'[0-9a-f]{64}\Z')

MAX_TOOL_ITEMS = 64
MAX_TURNS = 50
MAX_TOKEN_BUDGET = 10 ** 12
MAX_TIME_BUDGET = 604800
MAX_EXPECTED_REVISION = 256
MAX_GOAL_ROWS = 1000
MAX_GOAL_RAW = 512 * 1024
MAX_TEXT = 1000
MAX_REASON = 500
MAX_CONTRACT = 1000
MAX_SUBGOALS = 20
MAX_GATES = 20
MAX_GOAL_KEY_CHARS = 5 + 128

# Hermes built-in toolsets known to this bridge version. A profile may explicitly
# enable a plugin or MCP toolset name in enabled_toolsets or api_server platform_toolsets;
# unconstrained profiles are restricted to this static catalog so arbitrary or MCP-like
# identifiers cannot be smuggled into a goal guard.
KNOWN_HERMES_TOOLSETS = frozenset({
    'web', 'search', 'x_search', 'vision', 'video', 'image_gen', 'video_gen',
    'computer_use', 'terminal', 'skills', 'browser', 'cronjob', 'cron', 'file',
    'tts', 'todo', 'memory', 'context_engine', 'session_search', 'connections',
    'project', 'bot_room', 'desktop_ui', 'onboarding', 'catalog', 'clarify',
    'code_execution', 'delegation', 'kanban', 'discord', 'discord_admin',
    'debugging', 'safe', 'coding', 'hermes', 'hermes-acp', 'hermes-api-server',
    'hermes-cli', 'hermes-cron', 'hermes-telegram', 'hermes-discord',
    'hermes-whatsapp', 'hermes-slack', 'hermes-signal', 'hermes-bluebubbles',
    'hermes-email', 'hermes-mattermost', 'hermes-matrix', 'hermes-sms',
    'hermes-webhook', 'hermes-gateway', 'hermes-weixin', 'hermes-qqbot',
})

JWT_RE = re.compile(
    r'eyJ[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*')
AWS_ACCESS_KEY_RE = re.compile(
    r'(?<![A-Za-z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASCA)[A-Z0-9]{16}(?![A-Za-z0-9])')
PRIVATE_KEY_RE = re.compile(
    r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)',
    re.S | re.I)
GITHUB_TOKEN_RE = re.compile(r'\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]+\b')
SLACK_TOKEN_RE = re.compile(r'\b(?:xox[baprs]|xapp)-[A-Za-z0-9-]+\b')
DISCORD_WEBHOOK_RE = re.compile(
    r'(?i)(https?://(?:[a-z0-9-]+\.)?discord(?:app)?\.com/api/webhooks/\d+/)[^\s]+')
SLACK_WEBHOOK_RE = re.compile(
    r'(?i)(https?://hooks\.slack\.com/services/)[^\s]+')
TELEGRAM_BOT_RE = re.compile(
    r'(?i)(https?://api\.telegram\.org/bot)[A-Za-z0-9:_-]+')
WEBHOOK_PATH_RE = re.compile(
    r'(?i)(https?://[^\s?/#@]+/(?:[^\s?#]*/)?webhooks?/)[^\s?#]+')

STORE_COLUMNS = frozenset({
    'bot', 'session_id', 'allowed_tools', 'max_turns', 'token_budget',
    'time_budget_seconds', 'contract_digest', 'goal_digest', 'native_created_at',
    'revision', 'created_at', 'updated_at',
})

SCHEMA = '''
CREATE TABLE IF NOT EXISTS bot_goals (
    bot TEXT NOT NULL,
    session_id TEXT NOT NULL,
    allowed_tools TEXT NOT NULL,
    max_turns INTEGER NOT NULL,
    token_budget INTEGER,
    time_budget_seconds INTEGER,
    contract_digest TEXT NOT NULL,
    goal_digest TEXT NOT NULL,
    native_created_at REAL NOT NULL,
    revision TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (bot, session_id)
);
'''


# --------------------------------------------------------------------------------------
# Validation / safe text helpers
# --------------------------------------------------------------------------------------

def _valid_utf8(text):
    try:
        text.encode('utf-8')
    except UnicodeError:
        return False
    return True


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


def _validate_text(value, field, maximum, *, required=True):
    if not isinstance(value, str) or len(value) > maximum:
        raise b.BridgeError(f'Invalid {field}')
    if not _valid_utf8(value) or _has_forbidden_text(value):
        raise b.BridgeError(f'Invalid {field}')
    text = value.strip()
    if required and not text:
        raise b.BridgeError(f'Invalid {field}')
    return text


def _redact_text(value):
    try:
        value = w.redact(value)
    except Exception:
        return ''
    value = PRIVATE_KEY_RE.sub('[REDACTED]', value)
    value = JWT_RE.sub('[REDACTED]', value)
    value = AWS_ACCESS_KEY_RE.sub('[REDACTED]', value)
    value = GITHUB_TOKEN_RE.sub('[REDACTED]', value)
    value = SLACK_TOKEN_RE.sub('[REDACTED]', value)
    value = DISCORD_WEBHOOK_RE.sub(r'\1[REDACTED]', value)
    value = SLACK_WEBHOOK_RE.sub(r'\1[REDACTED]', value)
    value = TELEGRAM_BOT_RE.sub(r'\1[REDACTED]', value)
    value = WEBHOOK_PATH_RE.sub(r'\1[REDACTED]', value)
    return value


def _safe_text(value, limit=MAX_TEXT):
    if value is None:
        return ''
    if not isinstance(value, str):
        if isinstance(value, (bool, int, float)):
            value = str(value)
        else:
            return ''
    if len(value) > 65536:
        value = value[:65536]
    value = _redact_text(value)
    out = []
    for char in value:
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


def _public_tools(tools):
    return [_safe_text(tool, 64) for tool in tools]


def _bounded_int(value, default, low, high):
    if type(value) is int and low <= value <= high:
        return value
    return default


def _finite_number(value):
    if type(value) in (int, float) and not isinstance(value, bool):
        try:
            number = float(value)
        except (OverflowError, ValueError):
            return None
        if math.isfinite(number) and 0 <= number <= 10 ** 15:
            return number
    return None


def _authorize_bot(bot, tier):
    if not isinstance(bot, str):
        raise b.BridgeError('Bot name must be a string')
    name = bot.strip().lower()
    # Policy is checked before profile existence to avoid an existence oracle.
    w.authorize(name, tier)
    name, home = b._profile_home(name)
    return name, home


def _validate_session_id(session_id):
    if not isinstance(session_id, str) or not b.SESSION_ID.fullmatch(session_id):
        raise b.BridgeError('Invalid session ID')
    return session_id


def _validate_allowed_tools(allowed_tools):
    if (not isinstance(allowed_tools, list)
            or not 1 <= len(allowed_tools) <= MAX_TOOL_ITEMS):
        raise b.BridgeError(
            'allowed_tools must be a non-empty list of at most 64 toolsets')
    seen = set()
    cleaned = []
    for item in allowed_tools:
        if not isinstance(item, str) or not TOOL_RE.fullmatch(item):
            raise b.BridgeError('Invalid allowed_tools entry')
        if item in seen:
            continue
        seen.add(item)
        cleaned.append(item)
    if not cleaned:
        raise b.BridgeError('allowed_tools must contain at least one toolset')
    return cleaned


def _validate_expected_revision(expected_revision):
    if not isinstance(expected_revision, str) or len(expected_revision) > MAX_EXPECTED_REVISION:
        raise b.BridgeError('expected_revision must be a string of at most 256 characters')
    if (not _valid_utf8(expected_revision)
            or _has_forbidden_text(expected_revision)
            or any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in expected_revision)):
        raise b.BridgeError('expected_revision must be a safe string')
    return expected_revision


def _validate_optional_budget(value, field, low, high):
    if value is None:
        return None
    if type(value) is not int or not low <= value <= high:
        raise b.BridgeError(f'Invalid {field}')
    return value


def _validate_max_turns(max_turns):
    if type(max_turns) is not int or not 1 <= max_turns <= MAX_TURNS:
        raise b.BridgeError('max_turns must be an integer from 1 to 50')
    return max_turns


def _canonical_digest(payload):
    encoded = json.dumps(
        payload, sort_keys=True, separators=(',', ':'), ensure_ascii=True,
    ).encode('utf-8')
    return hashlib.sha256(encoded).hexdigest()


def _contract_dict(contract):
    return {field: str((contract or {}).get(field) or '') for field in CONTRACT_FIELDS}


def _contract_digest(contract):
    return _canonical_digest(_contract_dict(contract))


def _goal_digest(objective, contract, max_turns):
    return _canonical_digest(dict(
        goal=objective,
        status='active',
        max_turns=max_turns,
        turns_used=0,
        contract=_contract_dict(contract),
    ))


def _guard_revision(bot, session_id, allowed_tools, max_turns, token_budget,
                    time_budget_seconds, contract_digest, goal_digest):
    return _canonical_digest(dict(
        bot=bot,
        session_id=session_id,
        allowed_tools=list(allowed_tools),
        max_turns=max_turns,
        token_budget=token_budget,
        time_budget_seconds=time_budget_seconds,
        contract_digest=contract_digest,
        goal_digest=goal_digest,
    ))


def _public_contract(contract):
    return {field: _safe_text((contract or {}).get(field, ''), MAX_CONTRACT)
            for field in CONTRACT_FIELDS}


def _public_goal_summary(state):
    if not isinstance(state, dict):
        return None
    status = state.get('status', 'active')
    if status not in GOAL_STATUSES:
        status = 'active'
    objective = state.get('goal', '')
    if not isinstance(objective, str):
        objective = ''
    safe_objective = _safe_text(objective, MAX_TEXT)
    max_turns = _bounded_int(state.get('max_turns'), 20, 1, 10000)
    turns_used = _bounded_int(state.get('turns_used'), 0, 0, 10 ** 9)
    last_verdict = state.get('last_verdict')
    if not isinstance(last_verdict, str) or not last_verdict.strip():
        last_verdict = None
    else:
        last_verdict = _safe_text(last_verdict, 64)
    last_reason = state.get('last_reason')
    last_reason = (_safe_text(last_reason, MAX_REASON)
                   if isinstance(last_reason, str) else None)
    paused_reason = state.get('paused_reason')
    paused_reason = (_safe_text(paused_reason, MAX_REASON)
                     if isinstance(paused_reason, str) else None)
    raw_subgoals = state.get('subgoals')
    subgoals = []
    if isinstance(raw_subgoals, list):
        for item in raw_subgoals[:MAX_SUBGOALS]:
            if isinstance(item, str):
                subgoals.append(_safe_text(item, 300))
    raw_gates = state.get('gates')
    gates = []
    gates_count = 0
    if isinstance(raw_gates, list):
        gates_count = len(raw_gates)
        for gate in raw_gates[:MAX_GATES]:
            if not isinstance(gate, dict):
                continue
            gates.append(dict(
                command='[REDACTED]',
                timeout_seconds=_bounded_int(gate.get('timeout_seconds'), 300, 1, 86400),
                max_retries=_bounded_int(gate.get('max_retries'), 3, 0, 100),
                attempts=_bounded_int(gate.get('attempts'), 0, 0, 10 ** 6),
                last_exit_code=_bounded_int(gate.get('last_exit_code'), None, -10 ** 6, 10 ** 6)
                if type(gate.get('last_exit_code')) is int else None,
            ))
    contract = state.get('contract')
    if not isinstance(contract, dict):
        contract = {}
    return dict(
        status=status,
        objective=safe_objective,
        goal=safe_objective,
        max_turns=max_turns,
        turns_used=turns_used,
        budget_remaining=max(0, max_turns - turns_used),
        created_at=_finite_number(state.get('created_at')) or 0.0,
        last_turn_at=_finite_number(state.get('last_turn_at')) or 0.0,
        last_verdict=last_verdict,
        last_reason=last_reason,
        paused_reason=paused_reason,
        contract=_public_contract(contract),
        subgoals=subgoals,
        gates=gates,
        gates_count=gates_count,
    )


# --------------------------------------------------------------------------------------
# Native profile state (read-only) and guard store
# --------------------------------------------------------------------------------------

def _present(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def _state_meta_columns(db):
    try:
        return {str(row[1]) for row in db.execute('PRAGMA table_info(state_meta)').fetchall()}
    except sqlite3.Error:
        raise b.BridgeError('Profile database is unavailable or has an unsupported schema') from None


def _parse_goal_state(raw):
    if not isinstance(raw, str) or len(raw) > MAX_GOAL_RAW:
        return None
    try:
        data = json.loads(raw)
    except (TypeError, ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    goal = data.get('goal')
    if not isinstance(goal, str) or not goal.strip():
        return None
    status = data.get('status', 'active')
    if status not in GOAL_STATUSES:
        return None
    return data


def _read_goal_record(home, session_id):
    path = home / 'state.db'
    if not _present(path):
        return None
    with b._read_sqlite(path, allow_closed_wal=True) as db:
        if not {'key', 'value'} <= _state_meta_columns(db):
            return None
        try:
            row = db.execute(
                'SELECT value FROM state_meta WHERE key = ? '
                "AND typeof(value) = 'text' AND length(value) <= ? LIMIT 1",
                ('goal:' + session_id, MAX_GOAL_RAW)).fetchone()
        except sqlite3.Error:
            raise b.BridgeError('Profile database is unavailable or has an unsupported schema') from None
    if row is None:
        return None
    raw = row['value']
    state = _parse_goal_state(raw)
    if state is None:
        return None
    return dict(state=state, raw=raw, status=state.get('status', 'active'))


def _read_goal_records(home):
    path = home / 'state.db'
    if not _present(path):
        return [], False
    with b._read_sqlite(path, allow_closed_wal=True) as db:
        if not {'key', 'value'} <= _state_meta_columns(db):
            return [], False
        try:
            rows = db.execute(
                "SELECT key, value FROM state_meta WHERE key GLOB 'goal:*' "
                "AND typeof(key) = 'text' AND length(key) <= ? "
                "AND typeof(value) = 'text' AND length(value) <= ? "
                'ORDER BY key LIMIT ?',
                (MAX_GOAL_KEY_CHARS, MAX_GOAL_RAW, MAX_GOAL_ROWS + 1)).fetchall()
        except sqlite3.Error:
            raise b.BridgeError('Profile database is unavailable or has an unsupported schema') from None
    truncated = len(rows) > MAX_GOAL_ROWS
    records = []
    for row in rows[:MAX_GOAL_ROWS]:
        key = row['key']
        if not isinstance(key, str) or not key.startswith('goal:'):
            continue
        session_id = key[5:]
        if not b.SESSION_ID.fullmatch(session_id):
            continue
        state = _parse_goal_state(row['value'])
        if state is None:
            continue
        records.append(dict(
            session_id=session_id,
            state=state,
            raw=row['value'],
            status=state.get('status', 'active'),
        ))
    return records, truncated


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
            raise b.BridgeError('Cannot create private bot goal directory') from None
    except OSError:
        raise b.BridgeError('Cannot inspect private bot goal directory') from None
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid()):
        raise b.BridgeError('Refusing private bot goal directory: untrusted directory')
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise b.BridgeError('Refusing private bot goal directory: untrusted directory')
    return base


@contextmanager
def _guard_base_lock(base, *, shared):
    flags = (os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0)
             | getattr(os, 'O_NOFOLLOW', 0))
    try:
        fd = os.open(base, flags)
    except OSError:
        raise b.BridgeError('Cannot open private bot goal directory') from None
    try:
        info = os.fstat(fd)
        try:
            current = base.lstat()
        except OSError:
            raise b.BridgeError(
                'Refusing private bot goal directory: untrusted directory') from None
        if (stat.S_ISLNK(current.st_mode) or not stat.S_ISDIR(current.st_mode)
                or not stat.S_ISDIR(info.st_mode)
                or info.st_uid != os.getuid() or current.st_uid != os.getuid()
                or (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino)
                or stat.S_IMODE(info.st_mode) & 0o077
                or stat.S_IMODE(current.st_mode) & 0o077):
            raise b.BridgeError(
                'Refusing private bot goal directory: untrusted directory')
        try:
            fcntl.flock(fd, fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
        except OSError:
            raise b.BridgeError('Cannot lock private bot goal directory') from None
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
            side = os.lstat(sidecar)
        except FileNotFoundError:
            continue
        except OSError:
            raise b.BridgeError('Refusing bot goal store: untrusted file') from None
        if (stat.S_ISLNK(side.st_mode) or not stat.S_ISREG(side.st_mode)
                or side.st_uid != os.getuid() or side.st_nlink != 1
                or stat.S_IMODE(side.st_mode) != 0o600):
            raise b.BridgeError('Refusing bot goal store: untrusted file')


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
                raise b.BridgeError('Refusing bot goal store: untrusted file') from None
            raise b.BridgeError('Refusing bot goal store: untrusted file')
        return path, None
    except OSError:
        raise b.BridgeError('Cannot inspect bot goal store') from None
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid() or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600):
        raise b.BridgeError('Refusing bot goal store: untrusted file')
    _check_sidecars(path)
    return path, info


def _schema_ok(db):
    try:
        entry = db.execute(
            "SELECT type FROM sqlite_master WHERE name = 'bot_goals'").fetchone()
        if entry is None or str(entry[0]) != 'table':
            return False
        columns = {str(row[1]) for row in db.execute(
            'PRAGMA table_info(bot_goals)').fetchall()}
        if not STORE_COLUMNS <= columns:
            return False
        conflict = db.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'bot_goals' "
            'LIMIT 1').fetchone()
        return conflict is None
    except sqlite3.Error:
        return False


def _guard_from_row(row):
    if row is None:
        return None
    try:
        data = dict(row)
    except (TypeError, ValueError):
        raise b.BridgeError(STORE_UNAVAILABLE) from None
    bot = data.get('bot')
    session_id = data.get('session_id')
    if (not isinstance(bot, str) or not b.PROFILE_ID.fullmatch(bot)
            or not isinstance(session_id, str) or not b.SESSION_ID.fullmatch(session_id)):
        raise b.BridgeError(STORE_UNAVAILABLE)
    try:
        raw_tools = json.loads(data.get('allowed_tools'))
        if not isinstance(raw_tools, list):
            raise ValueError()
        allowed_tools = _validate_allowed_tools(raw_tools)
    except (TypeError, ValueError, b.BridgeError):
        raise b.BridgeError(STORE_UNAVAILABLE) from None
    if len(allowed_tools) != len(raw_tools):
        raise b.BridgeError(STORE_UNAVAILABLE)
    max_turns = data.get('max_turns')
    if type(max_turns) is not int or not 1 <= max_turns <= MAX_TURNS:
        raise b.BridgeError(STORE_UNAVAILABLE)
    token_budget = data.get('token_budget')
    if token_budget is not None and (type(token_budget) is not int
                                     or not 1 <= token_budget <= MAX_TOKEN_BUDGET):
        raise b.BridgeError(STORE_UNAVAILABLE)
    time_budget_seconds = data.get('time_budget_seconds')
    if time_budget_seconds is not None and (
            type(time_budget_seconds) is not int
            or not 1 <= time_budget_seconds <= MAX_TIME_BUDGET):
        raise b.BridgeError(STORE_UNAVAILABLE)
    contract_digest = data.get('contract_digest')
    goal_digest = data.get('goal_digest')
    revision = data.get('revision')
    if (not isinstance(contract_digest, str) or not HEX64_RE.fullmatch(contract_digest)
            or not isinstance(goal_digest, str) or not HEX64_RE.fullmatch(goal_digest)
            or not isinstance(revision, str) or not HEX64_RE.fullmatch(revision)):
        raise b.BridgeError(STORE_UNAVAILABLE)
    native_created_at = _finite_number(data.get('native_created_at'))
    if native_created_at is None:
        raise b.BridgeError(STORE_UNAVAILABLE)
    created_at = data.get('created_at')
    updated_at = data.get('updated_at')
    for stamp in (created_at, updated_at):
        if (not isinstance(stamp, str) or not 1 <= len(stamp) <= 64
                or not _valid_utf8(stamp) or _has_forbidden_text(stamp)):
            raise b.BridgeError(STORE_UNAVAILABLE)
    expected = _guard_revision(
        bot, session_id, allowed_tools, max_turns, token_budget,
        time_budget_seconds, contract_digest, goal_digest)
    if revision != expected:
        raise b.BridgeError(STORE_UNAVAILABLE)
    return dict(
        bot=bot,
        session_id=session_id,
        allowed_tools=allowed_tools,
        max_turns=max_turns,
        token_budget=token_budget,
        time_budget_seconds=time_budget_seconds,
        contract_digest=contract_digest,
        goal_digest=goal_digest,
        native_created_at=native_created_at,
        revision=revision,
        created_at=created_at,
        updated_at=updated_at,
    )


def _guard_public(guard):
    if guard is None:
        return None
    return dict(
        allowed_tools=_public_tools(guard['allowed_tools']),
        budget=dict(
            max_turns=guard['max_turns'],
            token_budget=guard['token_budget'],
            time_budget_seconds=guard['time_budget_seconds'],
        ),
        revision=guard['revision'],
        goal_digest=guard['goal_digest'],
        contract_digest=guard['contract_digest'],
        native_created_at=guard['native_created_at'],
        created_at=guard['created_at'],
        updated_at=guard['updated_at'],
    )


def _read_guard_record(bot, session_id):
    base = _trusted_base(False)
    if base is None:
        return None
    with _guard_base_lock(base, shared=True):
        path, existing = _trusted_store_path(base)
        if existing is None:
            return None
        try:
            with b._read_sqlite(path, allow_closed_wal=True) as db:
                if not _schema_ok(db):
                    raise b.BridgeError(STORE_UNAVAILABLE)
                row = db.execute(
                    'SELECT * FROM bot_goals WHERE bot = ? AND session_id = ? LIMIT 1',
                    (bot, session_id)).fetchone()
        except b.BridgeError as exc:
            if str(exc) == STORE_UNAVAILABLE:
                raise
            raise b.BridgeError(STORE_UNAVAILABLE) from None
        except sqlite3.Error:
            raise b.BridgeError(STORE_UNAVAILABLE) from None
        return _guard_from_row(row)


def _read_guard_records(bot):
    base = _trusted_base(False)
    if base is None:
        return {}
    with _guard_base_lock(base, shared=True):
        path, existing = _trusted_store_path(base)
        if existing is None:
            return {}
        try:
            with b._read_sqlite(path, allow_closed_wal=True) as db:
                if not _schema_ok(db):
                    raise b.BridgeError(STORE_UNAVAILABLE)
                rows = db.execute(
                    'SELECT * FROM bot_goals WHERE bot = ? ORDER BY session_id LIMIT ?',
                    (bot, MAX_GOAL_ROWS + 1)).fetchall()
        except b.BridgeError as exc:
            if str(exc) == STORE_UNAVAILABLE:
                raise
            raise b.BridgeError(STORE_UNAVAILABLE) from None
        except sqlite3.Error:
            raise b.BridgeError(STORE_UNAVAILABLE) from None
    records = {}
    for row in rows[:MAX_GOAL_ROWS]:
        guard = _guard_from_row(row)
        if guard['bot'] == bot:
            records[guard['session_id']] = guard
    return records


@contextmanager
def _write_db():
    base = _trusted_base(create=True)
    db = None
    try:
        # Serialize private guard-store initialization and schema creation across all
        # profiles (and threads) using an advisory lock on the already-trusted base
        # directory. Readers take the shared lock, so a first-time writer cannot expose
        # a half-initialized bot_goals.db to a concurrent pre-lock read.
        with _guard_base_lock(base, shared=False):
            path, existing = _trusted_store_path(base)
            if existing is not None:
                try:
                    with b._read_sqlite(path, allow_closed_wal=True) as check:
                        if not _schema_ok(check):
                            raise b.BridgeError(STORE_UNAVAILABLE)
                except b.BridgeError as exc:
                    if str(exc) == STORE_UNAVAILABLE:
                        raise
                    raise b.BridgeError(STORE_UNAVAILABLE) from None
                except sqlite3.Error:
                    raise b.BridgeError(STORE_UNAVAILABLE) from None
            try:
                fd = os.open(
                    path,
                    os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0),
                    0o600)
            except OSError:
                raise b.BridgeError('Cannot open bot goal store') from None
            try:
                info = os.fstat(fd)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                        or info.st_nlink != 1):
                    raise b.BridgeError('Refusing bot goal store: untrusted file')
                try:
                    os.fchmod(fd, 0o600)
                except OSError:
                    raise b.BridgeError('Refusing bot goal store: untrusted file') from None
                info = os.fstat(fd)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                        or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
                    raise b.BridgeError('Refusing bot goal store: untrusted file')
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
                        or after.st_uid != os.getuid() or after.st_nlink != 1
                        or stat.S_IMODE(after.st_mode) != 0o600):
                    raise b.BridgeError('Refusing bot goal store: untrusted file')
            except OSError:
                db.close()
                db = None
                raise b.BridgeError('Refusing bot goal store: untrusted file') from None
            except BaseException:
                db.close()
                db = None
                raise
            db.row_factory = sqlite3.Row
            try:
                if existing is None:
                    try:
                        db.executescript(SCHEMA)
                    except sqlite3.Error:
                        raise b.BridgeError('Bot goal store schema is unavailable') from None
                if not _schema_ok(db):
                    raise b.BridgeError(STORE_UNAVAILABLE)
            except BaseException:
                db.close()
                db = None
                raise
        yield db
    finally:
        if db is not None:
            db.close()


# --------------------------------------------------------------------------------------
# Profile tool gates and run budget limits
# --------------------------------------------------------------------------------------

def _raw_config_names(value):
    if isinstance(value, str):
        value = value.strip()
        return [value] if value else []
    if isinstance(value, list):
        return [item.strip() for item in value
                if isinstance(item, str) and item.strip()]
    return []


def _profile_allows_tools(home, allowed_tools):
    # Read-only profile config load; capabilities._toolset_gate is the shared gate.
    config = wave6.load_config(home)
    raw_enabled = config.get('enabled_toolsets')
    raw_enabled_items = _raw_config_names(raw_enabled)
    enabled_explicit = ('enabled_toolsets' in config
                        and raw_enabled is not None)
    enabled = [w.redact(item) for item in raw_enabled_items
               if wave6.identifier(item)]
    if any(item in ('all', '*') for item in raw_enabled_items):
        if 'all' not in enabled:
            enabled.append('all')
    raw_disabled_items = _raw_config_names(config.get('disabled_toolsets'))
    raw_agent = config.get('agent')
    if isinstance(raw_agent, dict):
        raw_disabled_items += _raw_config_names(
            raw_agent.get('disabled_toolsets'))
    disabled = list(dict.fromkeys(
        list(wave6.disabled_toolsets_summary(config)) + raw_disabled_items))
    platforms_summary = wave6.platform_toolsets_summary(config)
    raw_platforms = config.get('platform_toolsets')
    raw_api = None
    raw_api_items = None
    if raw_platforms is not None and not isinstance(raw_platforms, dict):
        platforms_summary = {'api_server': []}
    elif isinstance(raw_platforms, dict) and 'api_server' in raw_platforms:
        raw_api = raw_platforms.get('api_server')
        raw_api_items = _raw_config_names(raw_api)
        platform_api = [w.redact(item) for item in raw_api_items
                        if wave6.identifier(item)]
        if any(item in ('all', '*') for item in raw_api_items):
            if 'all' not in platform_api:
                platform_api.append('all')
        platforms_summary = dict(platforms_summary)
        platforms_summary['api_server'] = platform_api
    profile = dict(
        enabled_toolsets=enabled,
        disabled_toolsets=disabled,
        platform_toolsets={
            w.redact(platform): [w.redact(item) for item in items]
            for platform, items in platforms_summary.items()
        },
        mcp_servers={},
    )
    api_toolsets = platforms_summary.get('api_server')
    disabled_wildcard = any(
        item.lower() in ('all', '*') for item in raw_disabled_items)
    for tool in allowed_tools:
        ok, _reasons = capabilities._toolset_gate(profile, tool)
        if not ok:
            raise b.BridgeError(
                f'Toolset is not allowed by the bot profile: {w.redact(tool)}')
        aliases = capabilities._toolset_aliases(tool)
        if disabled_wildcard or (enabled_explicit and not enabled):
            # A wildcard disabled_toolsets entry disables every toolset; an
            # explicit but empty/invalid enabled_toolsets list enables none.
            raise b.BridgeError(
                f'Toolset is not allowed by the bot profile: {w.redact(tool)}')
        explicitly_configured = any(
            alias in raw_enabled_items
            or (isinstance(raw_api_items, list) and alias in raw_api_items)
            for alias in aliases)
        known = any(alias in KNOWN_HERMES_TOOLSETS for alias in aliases)
        if not known and not explicitly_configured:
            raise b.BridgeError(
                'Toolset is not a known Hermes toolset or explicitly enabled '
                f'by the bot profile: {w.redact(tool)}')
def _budget_value(resolved, field):
    effective = resolved.get('effective')
    entry = effective.get(field) if isinstance(effective, dict) else None
    if not isinstance(entry, dict):
        return None, ''
    value = entry.get('value')
    if type(value) is not int or isinstance(value, bool):
        value = None
    source = entry.get('source')
    return value, (source if isinstance(source, str) else '')


def _resolve_goal_budget(name, max_turns, token_budget, time_budget_seconds):
    resolved = run_budgets.resolve_budget(name)
    turn_limit, turn_source = _budget_value(resolved, 'turn_limit')
    token_limit, token_source = _budget_value(resolved, 'token_limit')
    time_limit, time_source = _budget_value(resolved, 'time_limit_seconds')
    if turn_limit is not None and max_turns > turn_limit:
        raise b.BridgeError(
            f'max_turns {max_turns} exceeds the bot run budget turn_limit {turn_limit}')
    token_inherited = False
    if token_limit is not None:
        if token_budget is None:
            token_budget = token_limit
            token_inherited = True
        elif token_budget > token_limit:
            raise b.BridgeError(
                f'token_budget {token_budget} exceeds the bot run budget token_limit {token_limit}')
    time_inherited = False
    if time_limit is not None:
        if time_budget_seconds is None:
            time_budget_seconds = time_limit
            time_inherited = True
        elif time_budget_seconds > time_limit:
            raise b.BridgeError(
                'time_budget_seconds exceeds the bot run budget '
                f'time_limit_seconds {time_limit}')
    budget = dict(
        max_turns=max_turns,
        token_budget=token_budget,
        time_budget_seconds=time_budget_seconds,
        effective_budget=dict(
            turn_limit=turn_limit,
            token_limit=token_limit,
            time_limit_seconds=time_limit,
        ),
        source=dict(
            turn_limit=turn_source,
            token_limit=token_source,
            time_limit_seconds=time_source,
        ),
        revision=resolved.get('revision', '') if isinstance(resolved, dict) else '',
    )
    return budget, token_inherited, time_inherited


# --------------------------------------------------------------------------------------
# Native Hermes goal boundary
# --------------------------------------------------------------------------------------

GOAL_NATIVE = """
import json, os, sys
p = json.load(sys.stdin)
os.environ['HERMES_HOME'] = p['home']
sys.dont_write_bytecode = True
from hermes_cli.goals import GoalContract, GoalManager, GoalState, load_goal, save_goal
outcome = (p.get('outcome') or '').strip()
contract = GoalContract.from_dict(p.get('contract'))
existing = load_goal(p['session_id'])
if existing is not None and existing.status in ('active', 'paused'):
    raise ValueError('An active or paused goal already exists')
previous_raw = existing.to_json() if existing is not None else None
manager = GoalManager(p['session_id'])
written = None
try:
    written = manager.set(outcome, max_turns=p['max_turns'], contract=contract)
    manager.refresh()
    state = load_goal(p['session_id'])
    if state is None:
        raise ValueError('Goal was not persisted')
    if state.status != 'active':
        raise ValueError('Goal is not active after creation')
    if (state.goal or '').strip() != outcome:
        raise ValueError('Goal text mismatch after creation')
    if int(state.max_turns) != int(p['max_turns']):
        raise ValueError('Goal max_turns mismatch after creation')
    if state.contract.to_dict() != contract.to_dict():
        raise ValueError('Goal contract mismatch after creation')
except Exception:
    try:
        current = load_goal(p['session_id'])
        if (current is not None and current.status == 'active'
                and (current.goal or '').strip() == outcome):
            written_at = (float(getattr(written, 'created_at', 0.0) or 0.0)
                          if written is not None else None)
            current_at = float(getattr(current, 'created_at', 0.0) or 0.0)
            if written_at is not None and abs(current_at - written_at) <= 1e-6:
                if previous_raw is not None:
                    save_goal(p['session_id'], GoalState.from_json(previous_raw))
                else:
                    current.status = 'cleared'
                    save_goal(p['session_id'], current)
    except Exception:
        pass
    raise
print(json.dumps({
    'status': state.status,
    'max_turns': state.max_turns,
    'turns_used': state.turns_used,
    'created_at': state.created_at,
}))
"""

GOAL_CLEAR_NATIVE = """
import json, os, sys
p = json.load(sys.stdin)
os.environ['HERMES_HOME'] = p['home']
sys.dont_write_bytecode = True
from hermes_cli.goals import GoalManager, load_goal
state = load_goal(p['session_id'])
if state is None or state.status != 'active':
    raise ValueError('Goal is no longer active')
if (state.goal or '').strip() != (p.get('expected_goal') or '').strip():
    raise ValueError('Goal no longer matches')
expected_created_at = p.get('expected_created_at')
if expected_created_at is not None and abs(float(state.created_at) - float(expected_created_at)) > 1e-6:
    raise ValueError('Goal creation timestamp mismatch')
manager = GoalManager(p['session_id'])
manager.refresh()
if manager.state is None or manager.state.status != 'active':
    raise ValueError('Goal changed before clear')
manager.clear()
after = load_goal(p['session_id'])
if after is None or after.status != 'cleared':
    raise ValueError('Goal clear failed')
print(json.dumps({'status': after.status}))
"""

GOAL_RESTORE_NATIVE = """
import json, os, sys
p = json.load(sys.stdin)
os.environ['HERMES_HOME'] = p['home']
sys.dont_write_bytecode = True
from hermes_cli.goals import GoalState, load_goal, save_goal
state = load_goal(p['session_id'])
if state is None or state.status != 'active':
    raise ValueError('Goal is no longer active')
if (state.goal or '').strip() != (p.get('expected_goal') or '').strip():
    raise ValueError('Goal no longer matches')
expected_created_at = p.get('expected_created_at')
if expected_created_at is not None and abs(float(state.created_at) - float(expected_created_at)) > 1e-6:
    raise ValueError('Goal creation timestamp mismatch')
previous = GoalState.from_json(p['previous_raw'])
save_goal(p['session_id'], previous)
after = load_goal(p['session_id'])
if after is None:
    raise ValueError('Goal restore failed')
if (after.status != previous.status
        or (after.goal or '').strip() != (previous.goal or '').strip()
        or abs(float(after.created_at) - float(previous.created_at)) > 1e-6
        or after.contract.to_dict() != previous.contract.to_dict()):
    raise ValueError('Goal restore failed')
print(json.dumps({'status': after.status}))
"""


def _rollback_native(home, session_id, objective, native_created_at, previous_raw):
    try:
        if previous_raw is not None:
            b._run_hermes(GOAL_RESTORE_NATIVE, dict(
                home=str(home),
                session_id=session_id,
                expected_goal=objective,
                expected_created_at=native_created_at,
                previous_raw=previous_raw,
            ))
        else:
            b._run_hermes(GOAL_CLEAR_NATIVE, dict(
                home=str(home),
                session_id=session_id,
                expected_goal=objective,
                expected_created_at=native_created_at,
            ))
    except Exception:
        pass


def _parse_native_goal_result(result, max_turns):
    if not isinstance(result, dict) or result.get('status') != 'active':
        raise ValueError('invalid native goal result')
    if type(result.get('max_turns')) is not int or result.get('max_turns') != max_turns:
        raise ValueError('invalid native goal max_turns')
    if type(result.get('turns_used')) is not int or result.get('turns_used') != 0:
        raise ValueError('invalid native goal turns_used')
    native_created_at = _finite_number(result.get('created_at'))
    if native_created_at is None:
        raise ValueError('invalid native goal created_at')
    return native_created_at


# --------------------------------------------------------------------------------------
# Public tools
# --------------------------------------------------------------------------------------

def create_bot_goal(
    bot: str,
    session_id: str,
    objective: str,
    success_criteria: str,
    scope: str,
    stop_conditions: str,
    allowed_tools: list[str],
    constraints: str = '',
    max_turns: int = 20,
    token_budget: int | None = None,
    time_budget_seconds: int | None = None,
    expected_revision: str = '',
    dry_run: bool = True,
) -> dict:
    """Preview or create an owner-scoped bounded native Hermes goal."""
    name, home = _authorize_bot(bot, 'operate')
    if type(dry_run) is not bool:
        raise b.BridgeError('dry_run must be a boolean')
    session_id = _validate_session_id(session_id)
    objective = _validate_text(objective, 'objective', 4000)
    success_criteria = _validate_text(success_criteria, 'success_criteria', 2000)
    scope = _validate_text(scope, 'scope', 2000)
    stop_conditions = _validate_text(stop_conditions, 'stop_conditions', 2000)
    constraints = _validate_text(constraints, 'constraints', 2000, required=False)
    allowed_tools = _validate_allowed_tools(allowed_tools)
    expected_revision = _validate_expected_revision(expected_revision)
    max_turns = _validate_max_turns(max_turns)
    token_budget = _validate_optional_budget(
        token_budget, 'token_budget', 1, MAX_TOKEN_BUDGET)
    time_budget_seconds = _validate_optional_budget(
        time_budget_seconds, 'time_budget_seconds', 1, MAX_TIME_BUDGET)
    contract = dict(
        outcome=objective,
        verification=success_criteria,
        constraints=constraints,
        boundaries=scope,
        stop_when=stop_conditions,
    )
    contract_digest = _contract_digest(contract)
    goal_digest = _goal_digest(objective, contract, max_turns)
    requested_max_turns = max_turns
    requested_token_budget = token_budget
    requested_time_budget_seconds = time_budget_seconds

    # Read-only validation pass first so denied/invalid calls never take a write lock.
    _profile_allows_tools(home, allowed_tools)
    budget, token_inherited, time_inherited = _resolve_goal_budget(
        name, requested_max_turns, requested_token_budget, requested_time_budget_seconds)
    max_turns = budget['max_turns']
    token_budget = budget['token_budget']
    time_budget_seconds = budget['time_budget_seconds']
    target_revision = _guard_revision(
        name, session_id, allowed_tools, max_turns, token_budget,
        time_budget_seconds, contract_digest, goal_digest)
    prelock_deferred = False
    current_guard = _read_guard_record(name, session_id)
    current_revision = current_guard['revision'] if current_guard else ''

    try:
        existing = _read_goal_record(home, session_id)
    except b.BridgeError:
        trusted_state_file = False
        try:
            state_info = (home / 'state.db').lstat()
            trusted_state_file = (
                stat.S_ISREG(state_info.st_mode)
                and state_info.st_uid == os.getuid()
                and state_info.st_nlink == 1)
        except OSError:
            trusted_state_file = False
        if dry_run or not trusted_state_file:
            raise
        # A concurrent apply may be creating/initializing a regular state.db.
        # Apply re-reads native goal state under the profile lock below.
        existing = None
        prelock_deferred = True
    if not prelock_deferred and existing and existing['status'] in ('active', 'paused'):
        return dict(
            code='goal_exists',
            applied=False,
            dry_run=dry_run,
            bot=name,
            session_id=session_id,
            owner=name,
            owner_bot=name,
            existing_goal=_public_goal_summary(existing['state']),
            observed_at=w.now(),
        )
    if (not prelock_deferred and not dry_run and expected_revision
            and expected_revision != current_revision):
        return dict(
            code='revision_conflict',
            error='Bot goal changed; refresh the revision before retrying',
            applied=False,
            dry_run=False,
            bot=name,
            session_id=session_id,
            owner=name,
            owner_bot=name,
            before_revision=current_revision,
            current_revision=current_revision,
            revision=current_revision,
            guard_revision=current_revision,
            target_revision=target_revision,
            observed_at=w.now(),
        )
    before_public = (_public_goal_summary(existing['state'])
                     if existing is not None else None)
    warnings = []
    if token_inherited:
        warnings.append('token_budget inherited from bot run budget token_limit')
    if time_inherited:
        warnings.append('time_budget_seconds inherited from bot run budget time_limit_seconds')
    limitations = [
        'Hermes native goals persist max_turns and the completion contract; '
        'token_budget and time_budget_seconds are recorded in the Hub guard record '
        'and remain bounded by existing run budget limits.',
        'Allowed tools are validated against the owning bot profile and the known '
        'Hermes toolset catalog; unknown or MCP-like identifiers require explicit '
        'profile enablement and profile permissions are never modified.',
    ]
    objective_public = _safe_text(objective, MAX_TEXT)
    contract_public = _public_contract(contract)
    native_preview = dict(status='active', max_turns=max_turns, turns_used=0)

    if dry_run:
        return dict(
            valid=True,
            dry_run=True,
            read_only=True,
            applied=False,
            bot=name,
            session_id=session_id,
            owner=name,
            owner_bot=name,
            objective=objective_public,
            contract=contract_public,
            allowed_tools=_public_tools(allowed_tools),
            budget=budget,
            native_goal=native_preview,
            before_goal=before_public,
            guard_revision=target_revision,
            target_revision=target_revision,
            revision=current_revision,
            before_revision=current_revision,
            current_revision=current_revision,
            previous_revision=current_revision,
            revision_conflict=bool(expected_revision and expected_revision != current_revision),
            warnings=warnings,
            limitations=limitations,
            model_calls=0,
            observed_at=w.now(),
        )

    with b._profile_write_lock(home):
        # Re-check policy, inputs-local profile, budget and native/guard state under lock.
        name, home = _authorize_bot(name, 'operate')
        _profile_allows_tools(home, allowed_tools)
        budget, token_inherited, time_inherited = _resolve_goal_budget(
            name, requested_max_turns, requested_token_budget,
            requested_time_budget_seconds)
        max_turns = budget['max_turns']
        token_budget = budget['token_budget']
        time_budget_seconds = budget['time_budget_seconds']
        target_revision = _guard_revision(
            name, session_id, allowed_tools, max_turns, token_budget,
            time_budget_seconds, contract_digest, goal_digest)
        current_guard = _read_guard_record(name, session_id)
        current_revision = current_guard['revision'] if current_guard else ''
        if expected_revision and expected_revision != current_revision:
            return dict(
                code='revision_conflict',
                error='Bot goal changed; refresh the revision before retrying',
                applied=False,
                dry_run=False,
                bot=name,
                session_id=session_id,
                owner=name,
                owner_bot=name,
                before_revision=current_revision,
                current_revision=current_revision,
                revision=current_revision,
                guard_revision=current_revision,
                target_revision=target_revision,
                observed_at=w.now(),
            )
        existing = _read_goal_record(home, session_id)
        if existing and existing['status'] in ('active', 'paused'):
            return dict(
                code='goal_exists',
                applied=False,
                dry_run=False,
                bot=name,
                session_id=session_id,
                owner=name,
                owner_bot=name,
                existing_goal=_public_goal_summary(existing['state']),
                observed_at=w.now(),
            )
        before_public = (_public_goal_summary(existing['state'])
                         if existing is not None else None)
        warnings = []
        if token_inherited:
            warnings.append('token_budget inherited from bot run budget token_limit')
        if time_inherited:
            warnings.append('time_budget_seconds inherited from bot run budget time_limit_seconds')

        # Apply: guard writes happen under profile lock and SQLite BEGIN IMMEDIATE.
        applied_goal = None
        applied_guard = None
        before_revision = current_revision
        before_hash = ''
        native_created_at = 0.0
        previous_raw = existing['raw'] if existing is not None else None
        stamp = None
        try:
            with _write_db() as db:
                try:
                    db.execute('BEGIN IMMEDIATE')
                    row = db.execute(
                        'SELECT * FROM bot_goals WHERE bot = ? AND session_id = ? LIMIT 1',
                        (name, session_id)).fetchone()
                    current = _guard_from_row(row)
                    before_revision = current['revision'] if current else ''
                    before_hash = (before_revision if before_revision else
                                   (hashlib.sha256(previous_raw.encode('utf-8')).hexdigest()
                                    if isinstance(previous_raw, str) else ''))
                    if expected_revision and expected_revision != before_revision:
                        db.rollback()
                        return dict(
                            code='revision_conflict',
                            error=('Bot goal changed; refresh the revision before retrying'),
                            applied=False,
                            dry_run=False,
                            bot=name,
                            session_id=session_id,
                            owner=name,
                            owner_bot=name,
                            before_revision=before_revision,
                            current_revision=before_revision,
                            revision=before_revision,
                            guard_revision=before_revision,
                            target_revision=target_revision,
                            observed_at=w.now(),
                        )
                    raced = _read_goal_record(home, session_id)
                    if raced and raced['status'] in ('active', 'paused'):
                        db.rollback()
                        return dict(
                            code='goal_exists',
                            applied=False,
                            dry_run=False,
                            bot=name,
                            session_id=session_id,
                            owner=name,
                            owner_bot=name,
                            existing_goal=_public_goal_summary(raced['state']),
                            observed_at=w.now(),
                        )
                    previous_raw = raced['raw'] if raced is not None else None
                    before_public = (_public_goal_summary(raced['state'])
                                     if raced is not None else None)
                    if current is not None:
                        before_hash = current['revision']
                    elif isinstance(previous_raw, str):
                        before_hash = hashlib.sha256(
                            previous_raw.encode('utf-8')).hexdigest()
                    else:
                        before_hash = ''
                    stamp = w.now()
                    guard_created_at = current['created_at'] if current else stamp

                    try:
                        native_result = b._run_hermes(GOAL_NATIVE, dict(
                            home=str(home),
                            session_id=session_id,
                            outcome=objective,
                            max_turns=max_turns,
                            contract=dict(contract),
                        ))
                    except b.BridgeError:
                        db.rollback()
                        raise b.BridgeError(
                            'Hermes goal write failed. Re-read the goal before retrying.'
                        ) from None
                    except Exception:
                        db.rollback()
                        raise b.BridgeError(
                            'Hermes goal write failed. Re-read the goal before retrying.'
                        ) from None
                    try:
                        native_created_at = _parse_native_goal_result(
                            native_result, max_turns)
                    except ValueError:
                        db.rollback()
                        partial_created_at = (
                            _finite_number(native_result.get('created_at'))
                            if isinstance(native_result, dict) else None)
                        _rollback_native(
                            home, session_id, objective,
                            partial_created_at if partial_created_at is not None else 0.0,
                            previous_raw)
                        raise b.BridgeError(
                            'Hermes goal write failed. Re-read the goal before retrying.'
                        ) from None

                    try:
                        db.execute(
                            'INSERT INTO bot_goals (bot, session_id, allowed_tools, '
                            'max_turns, token_budget, time_budget_seconds, contract_digest, '
                            'goal_digest, native_created_at, revision, created_at, updated_at) '
                            'VALUES (?,?,?,?,?,?,?,?,?,?,?,?) '
                            'ON CONFLICT(bot, session_id) DO UPDATE SET '
                            'allowed_tools=excluded.allowed_tools, '
                            'max_turns=excluded.max_turns, '
                            'token_budget=excluded.token_budget, '
                            'time_budget_seconds=excluded.time_budget_seconds, '
                            'contract_digest=excluded.contract_digest, '
                            'goal_digest=excluded.goal_digest, '
                            'native_created_at=excluded.native_created_at, '
                            'revision=excluded.revision, '
                            'updated_at=excluded.updated_at',
                            (
                                name, session_id,
                                json.dumps(allowed_tools, separators=(',', ':')),
                                max_turns, token_budget, time_budget_seconds,
                                contract_digest, goal_digest, native_created_at,
                                target_revision, guard_created_at, stamp,
                            ))
                        db.commit()
                    except Exception:
                        try:
                            db.rollback()
                        except sqlite3.Error:
                            pass
                        _rollback_native(
                            home, session_id, objective, native_created_at, previous_raw)
                        raise b.BridgeError(
                            'Cannot save bot goal guard record; native goal rollback attempted'
                        ) from None
                    applied_goal = _public_goal_summary(dict(
                        goal=objective,
                        status='active',
                        turns_used=0,
                        max_turns=max_turns,
                        created_at=native_created_at,
                        last_turn_at=0.0,
                        contract=contract,
                        subgoals=[],
                        gates=[],
                    ))
                    applied_guard = dict(
                        allowed_tools=list(allowed_tools),
                        max_turns=max_turns,
                        token_budget=token_budget,
                        time_budget_seconds=time_budget_seconds,
                        contract_digest=contract_digest,
                        goal_digest=goal_digest,
                        native_created_at=native_created_at,
                        revision=target_revision,
                        created_at=guard_created_at,
                        updated_at=stamp,
                    )
                except b.BridgeError:
                    raise
                except sqlite3.Error:
                    raise b.BridgeError(STORE_UNAVAILABLE) from None
        except b.BridgeError:
            raise

        w.record_audit(
            name, 'create_bot_goal', 'operate',
            revision=target_revision,
            before_hash=before_hash,
            after_hash=target_revision,
        )
        audit_receipt = dict(
            action='create_bot_goal',
            outcome='success',
            revision=target_revision,
            before_hash=before_hash,
            after_hash=target_revision,
        )
        return dict(
            applied=True,
            dry_run=False,
            read_only=False,
            bot=name,
            session_id=session_id,
            owner=name,
            owner_bot=name,
            objective=objective_public,
            contract=contract_public,
            allowed_tools=_public_tools(allowed_tools),
            budget=budget,
            goal=applied_goal,
            native_goal=dict(
                status='active',
                max_turns=max_turns,
                turns_used=0,
                created_at=native_created_at,
            ),
            guard=_guard_public(applied_guard),
            before_goal=before_public,
            guard_revision=target_revision,
            target_revision=target_revision,
            revision=target_revision,
            before_revision=before_revision,
            previous_revision=before_revision,
            current_revision=before_revision,
            audit=audit_receipt,
            warnings=warnings,
            limitations=limitations,
            model_calls=0,
            observed_at=w.now(),
        )


def get_bot_goal(bot: str, session_id: str) -> dict:
    """Read one owner-scoped native goal and its Hub guard summary."""
    name, home = _authorize_bot(bot, 'read')
    session_id = _validate_session_id(session_id)
    record = _read_goal_record(home, session_id)
    guard = _read_guard_record(name, session_id)
    guard_public = _guard_public(guard)
    if record is None:
        return dict(
            code='goal_not_found',
            found=False,
            bot=name,
            session_id=session_id,
            owner=name,
            owner_bot=name,
            goal=None,
            guard=guard_public,
            budget_exhausted=False,
            observed_at=w.now(),
        )
    summary = _public_goal_summary(record['state'])
    return dict(
        found=True,
        bot=name,
        session_id=session_id,
        owner=name,
        owner_bot=name,
        goal=summary,
        guard=guard_public,
        budget_exhausted=summary['turns_used'] >= summary['max_turns'],
        observed_at=w.now(),
    )


def list_bot_goals(bot: str, limit: int = 50) -> dict:
    """List owner-scoped persisted native goals with bounded safe summaries."""
    name, home = _authorize_bot(bot, 'read')
    if type(limit) is not int or not 1 <= limit <= 100:
        raise b.BridgeError('limit must be an integer from 1 to 100')
    records, scan_truncated = _read_goal_records(home)
    guards = _read_guard_records(name)
    goals = []
    for record in records:
        if len(goals) >= limit:
            break
        summary = _public_goal_summary(record['state'])
        guard = guards.get(record['session_id'])
        goals.append(dict(
            session_id=record['session_id'],
            **summary,
            budget_exhausted=summary['turns_used'] >= summary['max_turns'],
            guard=_guard_public(guard),
        ))
    truncated = scan_truncated or len(records) > limit
    return dict(
        bot=name,
        owner=name,
        owner_bot=name,
        goals=goals,
        count=len(goals),
        total=len(records),
        truncated=truncated,
        observed_at=w.now(),
    )
