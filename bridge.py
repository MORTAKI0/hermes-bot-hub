"""Private Hermes Bot Hub bridge for MCP clients.

Trust model: this process runs on the Hermes host as the profile owner. Every valid,
locally-owned Hermes profile directory is therefore trusted; there is no per-bot
allowlist and no per-bot approval step. The only credentials involved are the
per-profile Hermes API_SERVER_KEY values, which stay in each profile's private .env.

Hermes owns conversation data. Reads use a profile-scoped read-only SQLite connection;
the gateway remains responsible for messaging. The bridge never writes session records.
"""
import asyncio
import fcntl
import json
import os
import re
import secrets
import sqlite3
import stat
import sys
import tempfile
import uuid
from datetime import datetime, timezone
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import quote

import httpx
from mcp.server.fastmcp import FastMCP

HOME = Path.home()
PROFILES = HOME / ".hermes" / "profiles"
BASE = HOME / ".local" / "share" / "hermes-mcp-bridge"
GATEWAY_STATE = HOME / ".hermes" / "gateway_state.json"
API = "http://127.0.0.1:8642"

mcp = FastMCP("Hermes Bot Hub")

# Hermes canonical profile-id grammar (hermes_constants.PROFILE_ID_RE).
PROFILE_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}\Z")
SESSION_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")

# A directory is a Hermes profile only when one of these markers identifies it
# (hermes_constants._PROFILE_IDENTITY_MARKERS). Marker-less side-effect dirs are not bots.
IDENTITY_MARKERS = (
    "config.yaml", ".env", "SOUL.md", "profile.yaml", "auth.json", "state.db",
)

ENV_NAME = ".env"
ENV_KEY = "API_SERVER_KEY"
ENV_KEY_LINE = re.compile(r"^[ \t]*(?:export[ \t]+)?API_SERVER_KEY[ \t]*=(.*)$")
MIN_KEY_LENGTH = 16  # Hermes api_server startup guard: has_usable_secret(min_length=16).

BOT_CHAT_TITLE = "Bot Chat"
MAX_MESSAGE_CHARS = 8000
MAX_TOTAL_MESSAGE_CHARS = 60000
MAX_PREVIEW_CHARS = 500


class BridgeError(ValueError):
    """A local, actionable refusal. Message text never contains a secret."""


# --------------------------------------------------------------------------------------
# Local profile discovery and credential provisioning
# --------------------------------------------------------------------------------------

def _tombstone(home):
    # hermes_constants.profile_tombstone_path: profiles/.deleted/<name>
    return home.parent / ".deleted" / home.name


def _profile_home(bot):
    """Validate *bot* as a local, owned Hermes profile and return ``(name, home)``."""
    if not isinstance(bot, str):
        raise BridgeError("Bot name must be a string")
    name = bot.strip().lower()
    if not PROFILE_ID.fullmatch(name):
        raise BridgeError(
            "Invalid bot name. Use a Hermes profile id: lowercase letters, digits, "
            "'-' or '_' (1-64 characters).")
    if name == "default":
        raise BridgeError(
            "The host default profile is not a bot. Use a named profile created in Hermes Desktop.")

    home = PROFILES / name
    try:
        info = home.lstat()
    except FileNotFoundError:
        raise BridgeError(f"Hermes profile not found: {name}") from None
    except OSError as exc:
        raise BridgeError(f"Cannot inspect Hermes profile {name}: {exc.strerror or 'I/O error'}") from None

    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise BridgeError(f"Refusing {name}: profile path is not a real directory")
    if info.st_uid != os.getuid():
        raise BridgeError(f"Refusing {name}: profile is not owned by the current user")
    try:
        root = PROFILES.resolve(strict=True)
        resolved = home.resolve(strict=True)
    except OSError:
        raise BridgeError(f"Cannot resolve Hermes profile {name}") from None
    if resolved.parent != root:
        raise BridgeError(f"Refusing {name}: profile path escapes the profiles directory")
    if _tombstone(home).exists():
        raise BridgeError(f"Refusing {name}: the profile was deleted")

    if not any((home / marker).exists() for marker in IDENTITY_MARKERS):
        raise BridgeError(f"Refusing {name}: not a Hermes profile (no identity marker)")
    return name, home


def _discovered_names():
    if not PROFILES.is_dir():
        return []
    found = []
    try:
        entries = sorted(PROFILES.iterdir(), key=lambda p: p.name)
    except OSError:
        return []
    for entry in entries:
        try:
            _profile_home(entry.name)
        except (BridgeError, OSError):
            continue
        found.append(entry.name)
    return found


def _served_profiles():
    """Names the running gateway advertises in gateway_state.json (read-only hint)."""
    try:
        state = json.loads(GATEWAY_STATE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return set()
    served = state.get("served_profiles")
    if not isinstance(served, list):
        return set()
    return {item for item in served if isinstance(item, str)}


def _env_key_value(raw):
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    else:
        value = re.split(r"[ \t]+#", value, maxsplit=1)[0].strip()
    return value


def _read_key_bytes(data):
    """Return the API_SERVER_KEY value from .env bytes, or None. Last assignment wins."""
    text = data.decode("utf-8", "surrogateescape")
    found = None
    for line in text.splitlines():
        match = ENV_KEY_LINE.match(line)
        if match:
            found = _env_key_value(match.group(1))
    return found


def _usable_key(value):
    if not value or len(value) < MIN_KEY_LENGTH:
        return False
    lowered = value.lower()
    return not any(token in lowered for token in ("changeme", "change-me", "placeholder", "your-key", "your_key"))


def _read_env_file(home):
    """Read .env without following a symlink; returns bytes or None when absent."""
    env = home / ENV_NAME
    try:
        info = env.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise BridgeError(f"Cannot inspect {ENV_NAME}: {exc.strerror or 'I/O error'}") from None
    if stat.S_ISLNK(info.st_mode):
        raise BridgeError(f"Refusing {ENV_NAME}: it is a symlink")
    if not stat.S_ISREG(info.st_mode):
        raise BridgeError(f"Refusing {ENV_NAME}: it is not a regular file")
    try:
        fd = os.open(env, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        raise BridgeError(f"Cannot read {ENV_NAME}: {exc.strerror or 'I/O error'}") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise BridgeError(f"Refusing {ENV_NAME}: it is not a regular file")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            return handle.read()
    finally:
        os.close(fd)


def _existing_key(home):
    data = _read_env_file(home)
    if data is None:
        return None
    return _read_key_bytes(data)


def _with_key(data, key):
    """Return new .env bytes with *key* installed, preserving every other byte/line."""
    newline = "\r\n" if b"\r\n" in data else "\n"
    line = f"{ENV_KEY}={key}"
    if data and not data.endswith((b"\n", b"\r")):
        data += newline.encode()

    text = data.decode("utf-8", "surrogateescape")
    out = []
    replaced = False
    for raw_line in text.splitlines(keepends=True):
        match = ENV_KEY_LINE.match(raw_line)
        if match and not replaced:
            ending = raw_line[len(raw_line.rstrip("\r\n")):] or newline
            out.append(line + ending)
            replaced = True
        else:
            out.append(raw_line)
    if not replaced:
        out.append(line + newline)
    return "".join(out).encode("utf-8", "surrogateescape")


def _atomic_install_key(home, key):
    """Atomically replace .env with a 0600 file holding *key*. Caller holds the dir lock."""
    data = _read_env_file(home) or b""
    updated = _with_key(data, key)
    fd, tmp_name = tempfile.mkstemp(prefix=".env.bridge-", dir=str(home))
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb", closefd=True) as handle:
            handle.write(updated)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, home / ENV_NAME)
        os.chmod(home / ENV_NAME, 0o600)
        dir_fd = os.open(home, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def _provision_key(name, home):
    """Return a usable API_SERVER_KEY, generating one atomically if absent.

    Existing keys and every other .env line are preserved. Concurrent bridge processes
    serialize on the profile directory, and each re-reads after locking, so a key is
    generated once and never duplicated. The value is never logged or included in errors.
    """
    dir_fd = os.open(home, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
    try:
        fcntl.flock(dir_fd, fcntl.LOCK_EX)
        value = _existing_key(home)
        if value is not None and value != "":
            if not _usable_key(value):
                raise BridgeError(
                    f"{ENV_NAME} has an API_SERVER_KEY that Hermes will reject (too short or a "
                    "placeholder). The bridge does not overwrite an existing key. Replace it with "
                    "a strong secret, then retry.")
            return value
        key = secrets.token_urlsafe(32)
        _atomic_install_key(home, key)
        installed = _existing_key(home)
        if installed != key:
            raise BridgeError("Failed to install the per-profile API key atomically")
        return key
    finally:
        try:
            fcntl.flock(dir_fd, fcntl.LOCK_UN)
        finally:
            os.close(dir_fd)


def api_key(bot):
    """Validated profile plus its usable API key. Provisions a key on first authorized use."""
    name, home = _profile_home(bot)
    return _provision_key(name, home)


# --------------------------------------------------------------------------------------
# Hermes gateway calls
# --------------------------------------------------------------------------------------

def _error_text(payload):
    if not isinstance(payload, dict):
        return "", ""
    err = payload.get("error")
    if isinstance(err, dict):
        message = err.get("message") or err.get("detail") or ""
        code = err.get("code") or err.get("type") or ""
        return str(message), str(code)
    if isinstance(err, str):
        return err, str(payload.get("code") or "")
    return str(payload.get("message") or ""), str(payload.get("code") or "")


def _hint(code, status, message=""):
    text = f"{message} {code}".lower()
    if code == "permission_denied" or "permission_denied" in text:
        return (
            "This conversation is owned by another Hermes surface (CLI, TUI, Desktop, or a "
            "messaging platform). Message it from that surface; the bridge will not start a "
            "second writer on it.")
    if code in ("bot_chat_not_local", "bot_chat_unbound") or "bot_chat_not_local" in text \
            or "bot_chat_unbound" in text:
        return (
            "The profile's 'Bot Chat' is not a local chat this gateway can own. The bridge "
            "will not delete, rename, or replace it. Open or rename it from the Hermes client "
            "that owns it, or create a fresh bot/profile with its own 'Bot Chat'.")
    if code in ("profile_not_served", "unknown_profile") or "profile not served" in text:
        return (
            "The running Hermes gateway does not serve this profile. Create/activate the bot "
            "in Hermes Desktop so the gateway serves it, then retry. No data was changed.")
    if status == 401:
        return (
            "Hermes rejected the profile API key. The gateway may not have reloaded the "
            "profile's .env yet; retry after the profile is active in Hermes Desktop.")
    if code == "session_not_found":
        return "No conversation with that id exists in this profile."
    if code == "idempotency_key_conflict":
        return "That request_id was already used with a different payload. Use a new request_id."
    if status == 429:
        return "Hermes is at its API run concurrency limit. Back off and retry."
    if code == "runtime_draining" or code == "storage_unavailable":
        return "Hermes is temporarily draining or its state store is locked. Retry shortly."
    return ""


def _decode_response(response):
    try:
        payload = response.json()
    except Exception:
        text = (response.text or "").strip()[:2000]
        payload = {"error": text or "Hermes API returned a non-JSON response"}

    if response.status_code >= 400:
        message, code = _error_text(payload)
        result = {
            "error": message or "Hermes API rejected the request",
            "http_status": response.status_code,
        }
        if code:
            result["code"] = code
        hint = _hint(code, response.status_code, message)
        if hint:
            result["hint"] = hint
        return result
    return payload if isinstance(payload, dict) else {"data": payload}


async def _api(bot, method, path, params=None, payload=None, request_id="", timeout=20.0):
    """Call the profile-scoped Hermes API. Returns a JSON dict; HTTP failures are returned."""
    key = api_key(bot)
    headers = {"Authorization": f"Bearer {key}"}
    if request_id:
        headers["Idempotency-Key"] = request_id

    async with httpx.AsyncClient(
        timeout=timeout,
        trust_env=False,
        follow_redirects=False,
    ) as client:
        try:
            response = await client.request(
                method,
                f"{API}/p/{quote(bot, safe='')}{path}",
                headers=headers,
                params=params,
                json=payload,
            )
        except httpx.TimeoutException:
            return {"error": "Hermes API timed out"}
        except httpx.RequestError:
            return {"error": "Hermes API is unreachable"}
    return _decode_response(response)


def _session_projection(session):
    """Client-safe session summary. Never includes prompts, model_config, or secrets."""
    if not isinstance(session, dict):
        return {}
    keys = (
        "id", "title", "source", "model", "started_at", "ended_at", "end_reason",
        "last_active", "last_activity_at", "message_count", "tool_call_count",
        "parent_session_id", "pinned", "archived", "hidden", "is_internal_child",
    )
    out = {key: session[key] for key in keys if key in session}
    preview = session.get("preview")
    if isinstance(preview, str):
        out["preview"] = preview[:MAX_PREVIEW_CHARS]
    if isinstance(out.get("title"), str):
        out["title"] = out["title"][:300]
    return out


def _clip_content(value):
    if value is None:
        return "", False
    if not isinstance(value, str):
        try:
            value = json.dumps(value, ensure_ascii=False)
        except (TypeError, ValueError):
            value = str(value)
    if len(value) > MAX_MESSAGE_CHARS:
        return value[:MAX_MESSAGE_CHARS], True
    return value, False


def _message_projection(message, budget):
    if not isinstance(message, dict):
        return None, budget
    content, clipped = _clip_content(message.get("content"))
    if budget <= 0:
        content, clipped = "", True
    elif len(content) > budget:
        content, clipped = content[:budget], True
    budget -= len(content)
    out = {
        key: message[key]
        for key in ("id", "role", "tool_name", "timestamp", "finish_reason", "display_kind")
        if key in message
    }
    out["content"] = content
    if clipped:
        out["truncated"] = True
    if isinstance(out.get("tool_name"), str):
        out["tool_name"] = out["tool_name"][:200]
    return out, budget


# --------------------------------------------------------------------------------------
# Canonical Bot Chat resolution
# --------------------------------------------------------------------------------------

async def _list_title(bot, title):
    result = await _api(
        bot, "GET", "/api/sessions",
        params={"title": title, "include_hidden": "1", "limit": 200},
    )
    if "error" in result:
        return result, []
    rows = result.get("data")
    if not isinstance(rows, list):
        return {"error": "Hermes session list returned an unexpected shape"}, []
    matches = [
        row for row in rows
        if isinstance(row, dict)
        and str(row.get("title") or "").strip() == title
        and isinstance(row.get("id"), str)
        and SESSION_ID.fullmatch(row["id"])
    ]
    return None, matches


async def _canonical_bot_chat(bot):
    """Return ``(session_id, error)`` for exactly one canonical Bot Chat.

    Mirrors ``hermes peer dm``: exact-title lookup including hidden rows, then a
    ``POST /api/sessions`` create-if-missing with only ``{title, source}``, then a
    requery so a concurrent creator is resolved instead of guessed.
    """
    error, matches = await _list_title(bot, BOT_CHAT_TITLE)
    if error:
        return "", error
    if len(matches) > 1:
        ids = [row["id"] for row in matches[:10]]
        return "", {
            "error": "Multiple 'Bot Chat' conversations exist; no task started",
            "matches": len(matches),
            "session_ids": ids,
            "hint": "Resolve the duplicates in Hermes first. The bridge will not guess.",
        }
    if len(matches) == 1:
        return matches[0]["id"], None

    created = await _api(
        bot, "POST", "/api/sessions",
        payload={"title": BOT_CHAT_TITLE, "source": "cli"},
    )
    # Requery regardless of the create response: another writer may have won the title.
    for _ in range(3):
        error, matches = await _list_title(bot, BOT_CHAT_TITLE)
        if error:
            return "", error
        if len(matches) > 1:
            ids = [row["id"] for row in matches[:10]]
            return "", {
                "error": "Multiple 'Bot Chat' conversations exist; no task started",
                "matches": len(matches),
                "session_ids": ids,
                "hint": "Resolve the duplicates in Hermes first. The bridge will not guess.",
            }
        if len(matches) == 1:
            return matches[0]["id"], None
        await asyncio.sleep(0.05)

    detail = dict(created) if isinstance(created, dict) else {}
    detail.setdefault("error", "Hermes did not expose the Bot Chat after creation; no task started")
    detail["hint"] = (
        "The Bot Chat could not be created or listed for this profile. No existing "
        "conversation was changed; retry from Hermes Desktop.")
    return "", detail


def _run_hint(result):
    if not isinstance(result, dict):
        return result
    reason = str(result.get("reason") or "")
    text = f"{result.get('error') or ''} {reason}".lower()
    hint = _hint(reason, result.get("http_status") or 0, str(result.get("error") or ""))
    if not hint and ("bot_chat_not_local" in text or "bot_chat_unbound" in text):
        hint = _hint("bot_chat_not_local", 0, text)
    if hint:
        result.setdefault("hint", hint)
    return result


async def _probe_admission(bot, result):
    """Briefly read a just-created run so a locked/legacy Bot Chat refusal is actionable now.

    Hermes reports the Bot Chat refusal on the run receipt, not on the 202 that created it.
    This never starts another run and never changes a conversation.
    """
    run_id = result.get("run_id")
    if not isinstance(run_id, str) or not RUN_ID.fullmatch(run_id):
        return result
    for _ in range(5):
        status = await _api(bot, "GET", f"/v1/runs/{quote(run_id, safe='')}")
        if not isinstance(status, dict) or "error" in status:
            break
        reason = str(status.get("reason") or "")
        outcome = str(status.get("status") or "")
        if outcome == "failed" and (
            reason in ("bot_chat_not_local", "bot_chat_unbound")
            or "bot_chat_" in str(status.get("error") or "")
        ):
            return _run_hint(status)
        if outcome in ("failed", "completed", "cancelled", "interrupted"):
            break
        await asyncio.sleep(0.1)
    return result


# Read the existing profile store without invoking Hermes session recovery or bootstrap.
@contextmanager
def _read_store(bot):
    name, home = _profile_home(bot)
    path = home / "state.db"
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
                raise BridgeError("Profile database is not a trusted regular file")
            header = os.read(fd, 100)
        finally:
            os.close(fd)
        if len(header) < 100 or not header.startswith(b"SQLite format 3\x00"):
            raise BridgeError("Profile database has an unsupported SQLite header")
        # Avoid SQLite creating WAL sidecars; active WAL requires both existing files.
        if header[18:20] == b"\x02\x02":
            for suffix in ("-wal", "-shm"):
                side = Path(str(path) + suffix).lstat()
                if not stat.S_ISREG(side.st_mode) or side.st_uid != os.getuid() or side.st_nlink != 1:
                    raise BridgeError("Untrusted SQLite WAL sidecar")
        uri = "file:" + quote(str(path), safe="/") + "?mode=ro"
        db = sqlite3.connect(uri, uri=True, timeout=2)
        try:
            after = path.lstat()
            if (after.st_dev, after.st_ino) != (info.st_dev, info.st_ino) or not stat.S_ISREG(after.st_mode):
                raise BridgeError("Profile database changed while opening")
            db.execute("PRAGMA query_only=ON")
            db.row_factory = sqlite3.Row
            db.execute("BEGIN")
            yield name, db
        finally:
            db.close()
    except FileNotFoundError:
        raise BridgeError("Profile database or required WAL sidecar is unavailable") from None
    except (OSError, sqlite3.Error):
        raise BridgeError("Profile database is unavailable or has an unsupported schema") from None


def _row_session(row):
    return _session_projection(dict(row))


def _continuation(db, session_id):
    # Return only unambiguous compression-linked segments. The output is raw stored
    # active rows, not Hermes's more elaborate deduplicated display projection.
    columns = "id, parent_session_id, end_reason, source, model_config, started_at"
    def load(sid):
        return db.execute(f"SELECT {columns} FROM sessions WHERE id=?", (sid,)).fetchone()
    def is_fork(row):
        if row["source"] == "tool":
            return True
        try:
            cfg = json.loads(row["model_config"] or "{}")
        except (TypeError, ValueError):
            raise BridgeError("Cannot safely interpret continuation metadata") from None
        if not isinstance(cfg, dict):
            raise BridgeError("Cannot safely interpret continuation metadata")
        return row["parent_session_id"] in (cfg.get("_branched_from"), cfg.get("_delegate_from"), cfg.get("_reset_from")) if row["parent_session_id"] else False
    current = load(session_id)
    if current is None:
        return None
    chain = [current]; seen = {session_id}
    while current["parent_session_id"] and not is_fork(current):
        parent = load(current["parent_session_id"])
        if not parent or parent["end_reason"] != "compression":
            break
        if parent["id"] in seen or len(chain) >= 100:
            raise BridgeError("Ambiguous or cyclic conversation lineage")
        chain.insert(0, parent); seen.add(parent["id"]); current = parent
    current = chain[-1]
    while current["end_reason"] == "compression":
        children = db.execute(f"SELECT {columns} FROM sessions WHERE parent_session_id=? ORDER BY started_at,id LIMIT 101", (current["id"],)).fetchall()
        if len(children) > 100:
            raise BridgeError("Ambiguous conversation lineage")
        eligible = [child for child in children if not is_fork(child)]
        if not eligible:
            break
        if len(eligible) != 1 or eligible[0]["id"] in seen or len(chain) >= 100:
            raise BridgeError("Ambiguous or cyclic conversation lineage")
        current = eligible[0]; chain.append(current); seen.add(current["id"])
    return [r["id"] for r in chain]


# --------------------------------------------------------------------------------------
# MCP tools
# --------------------------------------------------------------------------------------

@mcp.tool()
def list_bots() -> dict:
    """Discover local Hermes bots.

    Every valid, locally-owned Hermes profile is trusted by this private bridge; there
    are no per-bot approvals. A key is generated only when a tool first uses that bot.
    """
    served = _served_profiles()
    bots = []
    for name in _discovered_names():
        home = PROFILES / name
        try:
            configured = bool(_existing_key(home))
        except BridgeError:
            configured = False
        bots.append({
            "name": name,
            "approved": True,
            "trusted": "local-profile",
            "api_key_configured": configured,
            "served": name in served,
        })
    return {"bots": bots, "approval": "local-profile", "count": len(bots)}


@mcp.tool()
async def list_conversations(
    bot: str,
    limit: int = 50,
    offset: int = 0,
    title: str = "",
    include_hidden: bool = False,
) -> dict:
    """List stored sessions without Hermes recovery; default includes hidden Bot Chat candidates.

    Pagination counts stored session rows, not Hermes's collapsed sidebar conversations.
    Other hidden sessions are excluded; include_hidden is unsupported.
    """
    if type(limit) is not int or not 1 <= limit <= 200:
        raise BridgeError("limit must be an integer from 1 to 200")
    if type(offset) is not int or not 0 <= offset <= 1_000_000:
        raise BridgeError("offset must be a non-negative integer")
    if not isinstance(title, str) or len(title) > 200:
        raise BridgeError("Invalid title")
    if include_hidden:
        return {"code": "unsupported", "error": "Listing unrelated hidden sessions is unsupported"}
    cols = "id,title,source,model,started_at,ended_at,end_reason,last_activity_at,message_count,tool_call_count,parent_session_id,pinned,archived,hidden"
    with _read_store(bot) as (name, db):
        where = "(hidden=0 OR (hidden=1 AND title=? AND archived=0))"
        params = [BOT_CHAT_TITLE]
        if title.strip():
            where += " AND title=?"; params.append(title.strip())
        total = db.execute("SELECT count(*) FROM sessions WHERE " + where, params).fetchone()[0]
        rows = db.execute(f"SELECT {cols} FROM sessions WHERE {where} ORDER BY CASE WHEN hidden=1 AND title=? AND archived=0 THEN 0 ELSE 1 END, COALESCE(last_activity_at,started_at) DESC,id DESC LIMIT ? OFFSET ?", (*params, BOT_CHAT_TITLE, limit, offset)).fetchall()
        return {"bot": name, "conversations": [_row_session(row) for row in rows], "count": len(rows),
                "total": total, "offset": offset, "limit": limit, "has_more": offset + len(rows) < total,
                "next_offset": offset + len(rows) if offset + len(rows) < total else None,
                "note": "Stored session rows; hidden Bot Chat rows are candidates, not verified canonical ownership. Pages may shift between calls."}


@mcp.tool()
async def read_conversation(
    bot: str,
    session_id: str,
    limit: int = 50,
    offset: int = 0,
    order: str = "oldest",
    include_compacted: bool = False,
) -> dict:
    """Read active stored messages from an unambiguous compression lineage.

    Returns raw rows ordered by insertion id; Hermes display deduplication and compacted history are unsupported.
    """
    if not isinstance(session_id, str) or not SESSION_ID.fullmatch(session_id.strip()):
        raise BridgeError("Invalid session_id")
    session_id = session_id.strip()
    if type(limit) is not int or not 1 <= limit <= 500:
        raise BridgeError("limit must be an integer from 1 to 500")
    if type(offset) is not int or not 0 <= offset <= 1_000_000:
        raise BridgeError("offset must be a non-negative integer")
    if order not in ("oldest", "latest"):
        raise BridgeError("order must be 'oldest' or 'latest'")
    if include_compacted:
        return {"code": "unsupported", "error": "Compacted display history requires Hermes display deduplication"}
    with _read_store(bot) as (name, db):
        lineage = _continuation(db, session_id)
        if lineage is None:
            return {"code": "session_not_found", "error": "Session not found in this profile"}
        marks = ",".join("?" for _ in lineage)
        where = f"session_id IN ({marks}) AND active=1"
        total = db.execute("SELECT count(*) FROM messages WHERE " + where, lineage).fetchone()[0]
        rows = db.execute("SELECT id,session_id,role,substr(content,1,?) AS content,length(content) AS content_length,tool_name,timestamp,finish_reason,display_kind FROM messages WHERE " + where + " ORDER BY id " + ("DESC" if order == "latest" else "ASC") + " LIMIT ? OFFSET ?", (MAX_MESSAGE_CHARS+1, *lineage, limit, offset)).fetchall()
        if order == "latest": rows = rows[::-1]
        budget = MAX_TOTAL_MESSAGE_CHARS; messages = []
        for row in rows:
            item = dict(row); raw_length = item.pop("content_length")
            projected, budget = _message_projection(item, budget)
            projected["session_id"] = item["session_id"]
            if raw_length is not None and raw_length > len(projected["content"]): projected["truncated"] = True
            messages.append(projected)
        more = offset + len(rows) < total
        return {"bot": name, "session_id": session_id, "lineage": lineage, "messages": messages,
                "count": len(messages), "total": total, "offset": offset, "limit": limit, "order": order,
                "has_more": more, "next_offset": offset + len(rows) if more else None,
                "truncated": any(m.get("truncated", False) for m in messages),
                "note": "Raw active stored rows in insertion order; compression copies may repeat and Hermes display deduplication is not applied."}


@mcp.tool()
async def ask_bot(
    bot: str,
    message: str,
    request_id: str = "",
    session_id: str = "",
) -> dict:
    """Return a blocked result without starting a task.

    Sending is currently blocked: canonical discovery can mutate session metadata, and
    installed Hermes admission may retarget the requested conversation. No run is started.
    """
    if not isinstance(message, str) or not message.strip() or len(message) > 12000:
        raise BridgeError("Message must contain 1-12000 characters")

    if request_id:
        if not isinstance(request_id, str) or not 1 <= len(request_id) <= 255 \
                or any(ord(ch) < 33 or ord(ch) > 126 for ch in request_id):
            raise BridgeError("request_id must be 1-255 visible ASCII characters")
    else:
        request_id = f"hermes-bridge-{uuid.uuid4().hex}"

    _profile_home(bot)
    if not isinstance(session_id, str):
        raise BridgeError("Invalid session_id")
    chosen = session_id.strip()
    if chosen and not SESSION_ID.fullmatch(chosen):
        raise BridgeError("Invalid session_id")
    return {
        "bot": bot, "session_id": chosen or None, "status": "blocked",
        "code": "unsafe_operation_blocked",
        "error": "Hermes cannot guarantee Bot Chat discovery and admission preserve the requested conversation; no run started.",
    }


@mcp.tool()
async def send_to_conversation(bot: str, session_id: str, message: str, request_id: str = "") -> dict:
    """Selected-session sending is blocked until Hermes can guarantee the target is preserved."""
    _profile_home(bot)
    if not isinstance(session_id, str) or not SESSION_ID.fullmatch(session_id.strip()):
        raise BridgeError("Invalid session_id")
    if not isinstance(message, str) or not message.strip() or len(message) > 12000:
        raise BridgeError("Message must contain 1-12000 characters")
    if request_id and (not isinstance(request_id, str) or len(request_id) > 255 or any(ord(ch) < 33 or ord(ch) > 126 for ch in request_id)):
        raise BridgeError("request_id must be 1-255 visible ASCII characters")
    return {"bot": bot, "session_id": session_id.strip(), "status": "blocked", "code": "unsafe_operation_blocked", "error": "Installed Hermes admission may retarget or alter the selected conversation; no run started."}


@mcp.tool()
def get_bot_status(bot: str) -> dict:
    """Return local discovery and credential configuration facts without provisioning or sending."""
    name, home = _profile_home(bot)
    try:
        key = _existing_key(home)
        auth = "configured" if _usable_key(key) else ("invalid" if key else "missing")
    except (BridgeError, OSError):
        auth = "unknown"
    try:
        state = json.loads(GATEWAY_STATE.read_text(encoding="utf-8"))
        served = state.get("served_profiles")
        served = name in served if isinstance(served, list) else None
    except (OSError, ValueError, AttributeError):
        served = None
    return {"bot": name, "discovered": True, "trusted": True, "served": served,
            "credential_state": auth, "gateway_reachable": None, "admission": "unknown",
            "status": "unknown",
            "observed_at": datetime.now(timezone.utc).isoformat(),
            "sources": {"discovery": "local profile", "served": "gateway state file (may be stale)", "credential_state": "profile configuration"},
            "note": "This snapshot does not predict whether a future send will be admitted."}


@mcp.tool()
async def get_bot_run(bot: str, run_id: str) -> dict:
    """Get an existing run; first authorized API use may create a profile API key."""
    if not isinstance(run_id, str) or not RUN_ID.fullmatch(run_id.strip()):
        raise BridgeError("Invalid run ID")
    result = await _api(bot, "GET", f"/v1/runs/{quote(run_id.strip(), safe='')}")
    return _run_hint(result)


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "--check":
        print(json.dumps(list_bots(), indent=2))
    else:
        mcp.run(transport="stdio")
