"""Private Hermes Bot Hub bridge for MCP clients.

Trust model: this process runs on the Hermes host as the profile owner. Every valid,
locally-owned Hermes profile directory is trusted by default. Optional policy.json
restricts bot and action access. The only credentials involved are the
per-profile Hermes API_SERVER_KEY values, which stay in each profile's private .env.

Hermes owns conversation data. Reads use a profile-scoped read-only SQLite connection;
the gateway remains responsible for messaging. The bridge never writes session records.
"""
import asyncio
import fcntl
import hashlib
import json
import os
import re
import secrets
import sqlite3
import stat
import subprocess
import threading
import sys
import tempfile
import uuid
from datetime import datetime, timezone
from contextlib import contextmanager
from pathlib import Path
from typing import Optional
from urllib.parse import quote

import httpx
from mcp.server import MCPServer as FastMCP
from mcp.server.mcpserver.exceptions import ToolError as _MCPToolError

HOME = Path.home()
KANBAN_DB = HOME / ".hermes" / "kanban.db"
PROFILES = HOME / ".hermes" / "profiles"
BASE = HOME / ".local" / "share" / "hermes-mcp-bridge"
GATEWAY_STATE = HOME / ".hermes" / "gateway_state.json"
API = "http://127.0.0.1:8642"

mcp = FastMCP("Hermes Bot Hub")
POLICY_PATH = None
import wave1
import wave2
import wave3
import wave4
import wave5
wave5.b = sys.modules[__name__]
import wave6
wave6.b = sys.modules[__name__]
import wave7
wave7.b = sys.modules[__name__]
import kanban_governance
kanban_governance.b = sys.modules[__name__]
import capabilities
capabilities.b = sys.modules[__name__]
import run_timeline
run_timeline.b = sys.modules[__name__]
import run_budgets
run_budgets.b = sys.modules[__name__]
import job_preview
job_preview.b = sys.modules[__name__]
import delivery_canary
delivery_canary.b = sys.modules[__name__]
import external_heartbeat
external_heartbeat.b = sys.modules[__name__]
import mcp_connectors
mcp_connectors.b = sys.modules[__name__]
import config_bundles
config_bundles.b = sys.modules[__name__]
import bot_inspector
bot_inspector.b = sys.modules[__name__]
import workflow_recipes
workflow_recipes.b = sys.modules[__name__]
import replay_lab
replay_lab.b = sys.modules[__name__]
import context_audit
context_audit.b = sys.modules[__name__]
import skill_drafts
skill_drafts.b = sys.modules[__name__]
import script_jobs
script_jobs.b = sys.modules[__name__]
import event_triggers
event_triggers.b = sys.modules[__name__]
import goals
goals.b = sys.modules[__name__]
import goal_blockers
goal_blockers.b = sys.modules[__name__]
import clone_canary
clone_canary.b = sys.modules[__name__]
import plugin_updates
plugin_updates.b = sys.modules[__name__]
import fleet_audit
fleet_audit.b = sys.modules[__name__]
import commitments
commitments.b = sys.modules[__name__]
import launch_readiness
launch_readiness.b = sys.modules[__name__]
import onboarding_progress
onboarding_progress.b = sys.modules[__name__]
wave4.b = sys.modules[__name__]
wave3.b = sys.modules[__name__]
wave2.b = sys.modules[__name__]
wave1.b = sys.modules[__name__]
_govern = wave1.govern
_profile_revision = wave1.profile_revision
_record_audit = wave1.record_audit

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
CHAT_TIMEOUT_SECONDS = 120.0
MAX_MESSAGE_CHARS = 8000
MAX_TOTAL_MESSAGE_CHARS = 60000
MAX_PREVIEW_CHARS = 500


class BridgeError(ValueError, _MCPToolError):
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


ENV_ASSIGNMENT_LINE = re.compile(r"^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*=(.*)$")


def _parse_env_bytes(data):
    """Parse KEY=VALUE assignments from .env bytes (last assignment wins)."""
    if not data:
        return {}
    text = data.decode("utf-8", "surrogateescape")
    parsed = {}
    for line in text.splitlines():
        match = ENV_ASSIGNMENT_LINE.match(line)
        if match:
            parsed[match.group(1)] = _env_key_value(match.group(2))
    return parsed


def _read_env_vars(home):
    """Read and parse .env assignments without following symlinks."""
    data = _read_env_file(home)
    if data is None:
        return {}
    return _parse_env_bytes(data)


def _format_env_value(value):
    """Format a .env value so special characters (#, $, quotes, whitespace) round-trip safely."""
    if not value:
        return ""
    needs_quote = any(c in value for c in " \t#$'\"") or value != value.strip()
    if not needs_quote:
        return value
    if "'" not in value:
        return f"'{value}'"
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$")
    return f'"{escaped}"'


def _with_env_vars(data, updates):
    """Return new .env bytes with *updates* installed, preserving untouched lines."""
    newline = "\r\n" if b"\r\n" in data else "\n"
    if data and not data.endswith((b"\n", b"\r")):
        data += newline.encode()
    text = data.decode("utf-8", "surrogateescape")
    remaining = dict(updates)
    out = []
    for raw_line in text.splitlines(keepends=True):
        match = ENV_ASSIGNMENT_LINE.match(raw_line)
        if match and match.group(1) in updates:
            key = match.group(1)
            if key in remaining:
                ending = raw_line[len(raw_line.rstrip("\r\n")):] or newline
                out.append(f"{key}={_format_env_value(remaining.pop(key))}{ending}")
            # Drop duplicate older assignments for updated keys so last-wins is unambiguous.
            continue
        out.append(raw_line)
    for key, val in remaining.items():
        out.append(f"{key}={_format_env_value(val)}{newline}")
    return "".join(out).encode("utf-8", "surrogateescape")


def _atomic_install_env_vars(home, updates):
    """Atomically upsert *updates* into home/.env with 0600 permissions under dir flock."""
    if not updates:
        return
    for key, val in updates.items():
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", str(key)):
            raise BridgeError("Invalid environment variable name")
        if not isinstance(val, str) or any(c in val for c in "\r\n\x00"):
            raise BridgeError(f"Invalid value for {key}")
    dir_fd = os.open(home, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
    try:
        fcntl.flock(dir_fd, fcntl.LOCK_EX)
        data = _read_env_file(home) or b""
        updated = _with_env_vars(data, updates)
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
            os.fsync(dir_fd)
        except BaseException:
            try:
                tmp.unlink()
            except OSError:
                pass
            raise
    finally:
        try:
            fcntl.flock(dir_fd, fcntl.LOCK_UN)
        finally:
            os.close(dir_fd)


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


def _provision_key(name, home, *, require_missing=False):
    """Return a usable API_SERVER_KEY, generating one atomically if absent.

    Existing keys and every other .env line are preserved. Concurrent bridge processes
    serialize on the profile directory, and each re-reads after locking, so a key is
    generated once and never duplicated. The value is never logged or included in errors.
    With require_missing, reject empty assignments and return None for an existing usable key.
    """
    dir_fd = os.open(home, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
    try:
        fcntl.flock(dir_fd, fcntl.LOCK_EX)
        value = _existing_key(home)
        if value is not None and (value != "" or require_missing):
            if not _usable_key(value):
                raise BridgeError(
                    f"{ENV_NAME} has an API_SERVER_KEY that Hermes will reject (too short or a "
                    "placeholder). The bridge does not overwrite an existing key. Replace it with "
                    "a strong secret, then retry.")
            return None if require_missing else value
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


async def _api(bot, method, path, params=None, payload=None, request_id="", timeout=20.0, existing_only=False):
    """Call the profile-scoped Hermes API. Returns a JSON dict; HTTP failures are returned."""
    if method.upper() == "GET" or existing_only:
        _, home = _profile_home(bot)
        key = _existing_key(home)
        if not _usable_key(key):
            return {"error": "A usable existing API key is required", "code": "api_key_missing" if existing_only else "credential_unavailable"}
    else:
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
    with _read_sqlite(home / "state.db") as db:
        yield name, db


@contextmanager
def _read_sqlite(path, allow_closed_wal: bool = False):
    try:
        fd = os.open(
            path,
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
        )
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
                raise BridgeError("Profile database is not a trusted regular file")
            header = os.read(fd, 100)
        finally:
            os.close(fd)
        if len(header) < 100 or not header.startswith(b"SQLite format 3\x00"):
            raise BridgeError("Profile database has an unsupported SQLite header")
        # Closed ledgers can be read immutably; state.db still requires active WAL.
        sidecars = [Path(str(path) + suffix) for suffix in ("-wal", "-shm")]
        closed_wal = False
        if header[18:20] == b"\x02\x02":
            present = []
            for sidecar in sidecars:
                try:
                    side = sidecar.lstat()
                except FileNotFoundError:
                    present.append(False)
                    continue
                if not stat.S_ISREG(side.st_mode) or side.st_uid != os.getuid() or side.st_nlink != 1:
                    raise BridgeError("Untrusted SQLite WAL sidecar")
                present.append(True)
            if not all(present):
                if any(present) or not allow_closed_wal:
                    raise BridgeError("Profile database or required WAL sidecar is unavailable")
                closed_wal = True
        uri = "file:" + quote(str(path), safe="/") + "?mode=ro"
        if closed_wal:
            uri += "&immutable=1"
        db = sqlite3.connect(uri, uri=True, timeout=2)
        try:
            after = path.lstat()
            if (after.st_dev, after.st_ino) != (info.st_dev, info.st_ino) or not stat.S_ISREG(after.st_mode):
                raise BridgeError("Profile database changed while opening")
            if closed_wal:
                for sidecar in sidecars:
                    try:
                        sidecar.lstat()
                    except FileNotFoundError:
                        continue
                    raise BridgeError("SQLite WAL sidecar appeared while opening")
            db.execute("PRAGMA query_only=ON")
            db.row_factory = sqlite3.Row
            db.execute("BEGIN")
            yield db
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
# Bot profile management (V1)
# --------------------------------------------------------------------------------------

_RESERVED_PROFILE_NAMES = frozenset({"hermes", "default", "test", "tmp", "root", "sudo"})
MAX_TITLE_CHARS = 64
MAX_DESCRIPTION_CHARS = 10000
MAX_SOUL_CHARS = 200000
MAX_MODEL_CHARS = 200


def _trusted_read_text(path, allow_missing=True, max_bytes=None):
    if not path.exists():
        if allow_missing:
            return None
        raise BridgeError(f"{path.name} is unavailable")
    try:
        fd = os.open(
            path,
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
        )
    except OSError as exc:
        raise BridgeError(f"Cannot read {path.name}: {exc.strerror or 'I/O error'}") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
            raise BridgeError(f"Refusing {path.name}: untrusted file")
        chunks = []
        total = 0
        while True:
            data = os.read(fd, 65536)
            if not data:
                break
            total += len(data)
            if max_bytes is not None and total > max_bytes:
                raise BridgeError(f"Refusing {path.name}: file is too large")
            chunks.append(data)
    finally:
        os.close(fd)
    return b"".join(chunks).decode("utf-8", "surrogateescape")


def _run_hermes(code, payload=None, timeout=30):
    if not HERMES_PYTHON.is_file():
        raise BridgeError("Hermes runtime Python is unavailable")
    env = os.environ.copy()
    existing_pythonpath = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = str(HERMES_AGENT) + (os.pathsep + existing_pythonpath if existing_pythonpath else "")
    env["PROFILES_ROOT"] = str(PROFILES)
    env["HERMES_AGENT"] = str(HERMES_AGENT)
    try:
        proc = subprocess.run(
            [str(HERMES_PYTHON), "-c", code],
            input=(json.dumps(payload) if payload is not None else None),
            text=True,
            capture_output=True,
            env=env,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise BridgeError(f"Hermes profile operation failed: {exc}") from None
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()[:500]
        raise BridgeError(f"Hermes profile operation failed: {detail or 'unknown error'}")
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        raise BridgeError("Hermes profile operation returned invalid JSON")


HERMES_PYTHON = Path("/home/ubuntu/.hermes/hermes-agent/venv/bin/python")
HERMES_AGENT = Path("/home/ubuntu/.hermes/hermes-agent")


def _yaml_load(path):
    if not path.exists():
        return {}
    content = _trusted_read_text(path, allow_missing=False)
    result = _run_hermes(
        "import json, sys\nsys.dont_write_bytecode = True\nimport hermes_yaml as yaml\n"
        "payload = json.load(sys.stdin)\n"
        "data = yaml.safe_load(payload['content'])\n"
        "if data is None:\n    data = {}\n"
        "if not isinstance(data, dict):\n    raise ValueError('YAML top level must be a mapping')\n"
        "print(json.dumps(data))",
        {"content": content},
    )
    if not isinstance(result, dict):
        raise BridgeError(f"Cannot read {path.name}: invalid response")
    return result


def _atomic_write_text(path, content, mode=None, *, errors="strict"):
    if path.exists() or path.is_symlink():
        try:
            info = path.lstat()
        except OSError as exc:
            raise BridgeError(f"Cannot inspect {path.name}: {exc.strerror or 'I/O error'}") from None
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
            raise BridgeError(f"Refusing {path.name}: untrusted file")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.bridge-", dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        if mode is not None:
            os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8", errors=errors, closefd=True) as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        if mode is not None:
            os.chmod(tmp, mode)
        os.replace(tmp, path)
        dir_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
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


def _profile_fields(home):
    meta = _yaml_load(home / "profile.yaml")
    title = None
    ui_meta = meta.get("ui_meta")
    if isinstance(ui_meta, dict):
        bots = ui_meta.get("hermes-bots")
        if isinstance(bots, dict):
            candidate = bots.get("title")
            if isinstance(candidate, str) and candidate.strip():
                title = candidate.strip()
    if title is None:
        candidate = meta.get("display_name")
        if isinstance(candidate, str) and candidate.strip():
            title = candidate.strip()
    description = meta.get("description")
    if not isinstance(description, str):
        description = None
    else:
        description = description.strip()
    soul = _trusted_read_text(home / "SOUL.md", allow_missing=True)
    config = _yaml_load(home / "config.yaml")
    model = None
    raw_model = config.get("model")
    if isinstance(raw_model, str):
        model = raw_model.strip() or None
    elif isinstance(raw_model, dict):
        for key in ("default", "model"):
            value = raw_model.get(key)
            if isinstance(value, str) and value.strip():
                model = value.strip()
                break
    return title, description, soul, model


ALLOWED_AVATAR_KEYS = frozenset({
    "style", "silhouette", "color", "accent", "background", "seed", "icon", "emoji", "label",
})
AVATAR_STYLES = frozenset({"blob", "geometric", "initials", "icon"})
HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
COLOR_NAME_RE = re.compile(r"^[a-zA-Z0-9_-]{1,24}$")
REASONING_EFFORTS = frozenset({"none", "low", "medium", "high", "xhigh"})
SERVICE_TIERS = frozenset({"auto", "default", "flex", "priority", "fast"})


def _validate_avatar(avatar):
    if avatar is None:
        return None
    if not isinstance(avatar, dict):
        raise BridgeError("avatar must be an object")
    if len(avatar) > len(ALLOWED_AVATAR_KEYS):
        raise BridgeError("avatar contains too many fields")
    extra = set(avatar) - ALLOWED_AVATAR_KEYS
    if extra:
        raise BridgeError("avatar contains unsupported fields; allowed: " + ", ".join(sorted(ALLOWED_AVATAR_KEYS)))
    cleaned = {}
    for key, val in avatar.items():
        if val is None:
            continue
        if not isinstance(val, str):
            raise BridgeError(f"avatar.{key} must be a string")
        text = val.strip()
        if not text:
            continue
        if len(text) > 64 or any(ord(c) < 32 or ord(c) == 127 for c in text):
            raise BridgeError(f"avatar.{key} must be a single-line string of at most 64 characters")
        try:
            text.encode("utf-8")
        except UnicodeEncodeError:
            raise BridgeError(f"avatar.{key} must be valid UTF-8") from None
        lowered = text.lower()
        if any(tok in lowered for tok in ("<", ">", "http://", "https://", "javascript:", "data:", "..", "/", "\\")):
            raise BridgeError(f"avatar.{key} contains disallowed characters")
        if key == "style":
            if lowered not in AVATAR_STYLES:
                raise BridgeError("avatar.style must be one of: " + ", ".join(sorted(AVATAR_STYLES)))
            cleaned[key] = lowered
        elif key in ("color", "accent", "background"):
            if not (HEX_COLOR_RE.fullmatch(text) or COLOR_NAME_RE.fullmatch(text)):
                raise BridgeError(f"avatar.{key} must be a #RRGGBB hex color or simple color name")
            cleaned[key] = text
        else:
            cleaned[key] = text
    return cleaned


def _validate_reasoning_effort(value):
    if value is None:
        return None
    if not isinstance(value, str):
        raise BridgeError("reasoning_effort must be a string")
    text = value.strip().lower()
    if text == "":
        return ""
    if text not in REASONING_EFFORTS:
        raise BridgeError("reasoning_effort must be one of: " + ", ".join(sorted(REASONING_EFFORTS)))
    return text


def _validate_service_tier(value):
    if value is None:
        return None
    if not isinstance(value, str):
        raise BridgeError("service_tier must be a string")
    text = value.strip().lower()
    if text == "":
        return ""
    if text not in SERVICE_TIERS:
        raise BridgeError("service_tier must be one of: " + ", ".join(sorted(SERVICE_TIERS)))
    return text


UI_META_SECRET_KEY_RE = re.compile(r"(api[_-]?key|token|secret|password|passwd|authorization|cookie|bearer|private[_-]?key|credential)", re.IGNORECASE)
UI_META_SECRET_VAL_RE = re.compile(r"(sk-[A-Za-z0-9_-]{10,}|Bearer\s+\S+|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AIza[A-Za-z0-9_-]{20,})")
MAX_UI_META_BYTES = 8 * 1024


def _validate_ui_meta(value, depth=0):
    """Validate optional ui_meta: bounded JSON object, no secret-like keys or values."""
    if depth > 6:
        raise BridgeError("ui_meta is nested too deeply")
    if isinstance(value, dict):
        if len(value) > 50:
            raise BridgeError("ui_meta has too many keys")
        out = {}
        for key, item in value.items():
            if not isinstance(key, str) or not key or len(key) > 64 or any(ord(c) < 32 for c in key):
                raise BridgeError("ui_meta keys must be non-empty strings of at most 64 characters")
            if UI_META_SECRET_KEY_RE.search(key):
                raise BridgeError("Refusing secret-like key in ui_meta")
            out[key] = _validate_ui_meta(item, depth + 1)
        return out
    if isinstance(value, list):
        if len(value) > 50:
            raise BridgeError("ui_meta list is too long")
        return [_validate_ui_meta(item, depth + 1) for item in value]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        if len(value) > 1000 or any(ord(c) < 32 and c not in "\t" for c in value):
            raise BridgeError("ui_meta strings must be at most 1000 characters without control characters")
        if UI_META_SECRET_VAL_RE.search(value):
            raise BridgeError("Refusing secret-like value in ui_meta")
        return value
    raise BridgeError("ui_meta values must be JSON objects, arrays, strings, numbers, booleans, or null")


def _validate_ui_meta_arg(ui_meta):
    if ui_meta is None:
        return None
    if not isinstance(ui_meta, dict):
        raise BridgeError("ui_meta must be an object")
    cleaned = _validate_ui_meta(ui_meta)
    if len(json.dumps(cleaned).encode("utf-8")) > MAX_UI_META_BYTES:
        raise BridgeError("ui_meta exceeds maximum size (8 KB)")
    return cleaned


def _merge_ui_meta(existing, incoming):
    merged = dict(existing) if isinstance(existing, dict) else {}
    for key, value in incoming.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _merge_ui_meta(merged[key], value)
        else:
            merged[key] = value
    return merged


def _apply_ui_meta(home, ui_meta):
    """Merge validated ui_meta into profile.yaml without dropping unrelated metadata."""
    meta_path = home / "profile.yaml"
    meta = _yaml_load(meta_path)
    if not isinstance(meta, dict):
        meta = {}
    meta["ui_meta"] = _merge_ui_meta(meta.get("ui_meta"), ui_meta)
    _atomic_write_text(meta_path, _yaml_dump(meta), 0o600)
    return meta["ui_meta"]


def _read_ui_meta(home):
    try:
        meta = _yaml_load(home / "profile.yaml")
    except (BridgeError, OSError, ValueError):
        return None
    ui_meta = meta.get("ui_meta") if isinstance(meta, dict) else None
    return wave1.redact(ui_meta) if isinstance(ui_meta, dict) else None


def _profile_display_meta(home, bot_name=None):
    meta = _yaml_load(home / "profile.yaml")
    avatar = None
    ui_meta = meta.get("ui_meta") if isinstance(meta, dict) else None
    if isinstance(ui_meta, dict):
        bots = ui_meta.get("hermes-bots")
        if isinstance(bots, dict):
            candidates = []
            if bot_name and isinstance(bots.get(bot_name), dict):
                candidates.append(bots[bot_name].get("avatar"))
            candidates.append(bots.get("avatar"))
            for raw in candidates:
                if isinstance(raw, dict) and raw:
                    try:
                        valid = _validate_avatar(raw)
                        if valid:
                            avatar = valid
                            break
                    except BridgeError:
                        continue
    config = _yaml_load(home / "config.yaml")
    raw_model = config.get("model") if isinstance(config, dict) else None
    reasoning_effort = None
    service_tier = None
    if isinstance(raw_model, dict):
        re_val = raw_model.get("reasoning_effort")
        if isinstance(re_val, str) and re_val.strip().lower() in REASONING_EFFORTS:
            reasoning_effort = re_val.strip().lower()
        st_val = raw_model.get("service_tier")
        if isinstance(st_val, str) and st_val.strip().lower() in SERVICE_TIERS:
            service_tier = st_val.strip().lower()
    return avatar, reasoning_effort, service_tier


def _yaml_dump(data):
    out = _run_hermes(
        "import json, sys\nsys.dont_write_bytecode = True\nimport hermes_yaml as yaml\n"
        "p = json.load(sys.stdin)\nprint(json.dumps({'content': yaml.safe_dump(p['data'], sort_keys=False)}))",
        {"data": data},
    )
    if not isinstance(out, dict) or not isinstance(out.get("content"), str):
        raise BridgeError("Cannot serialize YAML")
    return out["content"]


def _apply_ui_meta_avatar(home, name, avatar):
    meta_path = home / "profile.yaml"
    meta = _yaml_load(meta_path)
    if not isinstance(meta, dict):
        meta = {}
    ui_meta = meta.get("ui_meta")
    if not isinstance(ui_meta, dict):
        ui_meta = {}
    bots = ui_meta.get("hermes-bots")
    if not isinstance(bots, dict):
        bots = {}
    per_bot = bots.get(name)
    if not isinstance(per_bot, dict):
        per_bot = {}
    if avatar:
        bots["avatar"] = dict(avatar)
        per_bot["avatar"] = dict(avatar)
        bots[name] = per_bot
    else:
        bots.pop("avatar", None)
        per_bot.pop("avatar", None)
        if per_bot:
            bots[name] = per_bot
        else:
            bots.pop(name, None)
    ui_meta["hermes-bots"] = bots
    meta["ui_meta"] = ui_meta
    serialized = _yaml_dump(meta)
    _atomic_write_text(meta_path, serialized, 0o600)


def _apply_model_options(home, reasoning_effort=None, service_tier=None):
    if reasoning_effort is None and service_tier is None:
        return
    cfg_path = home / "config.yaml"
    raw = _trusted_read_text(cfg_path, allow_missing=True) or "{}"
    cfg = wave1.parse_config(raw)
    if not isinstance(cfg, dict):
        cfg = {}
    raw_model = cfg.get("model")
    if isinstance(raw_model, str):
        cfg["model"] = {"default": raw_model}
    elif not isinstance(raw_model, dict):
        cfg["model"] = {}
    if reasoning_effort is not None:
        if reasoning_effort == "":
            cfg["model"].pop("reasoning_effort", None)
        else:
            cfg["model"]["reasoning_effort"] = reasoning_effort
    if service_tier is not None:
        if service_tier == "":
            cfg["model"].pop("service_tier", None)
        else:
            cfg["model"]["service_tier"] = service_tier
    _atomic_write_text(cfg_path, _yaml_dump(cfg), 0o600)


def _new_profile_id(bot):
    if not isinstance(bot, str):
        raise BridgeError('Bot ID must be a string')
    name = bot.strip().lower()
    if not PROFILE_ID.fullmatch(name):
        raise BridgeError('Invalid bot ID. Use a Hermes profile id: lowercase letters, digits, "-" or "_" (1-64 characters).')
    if name == 'default' or name in _RESERVED_PROFILE_NAMES:
        raise BridgeError(f'Reserved or invalid bot ID: {name}')
    return name

def _validate_profile_fields(title, description, soul, model, *, title_required=False):
    if title_required:
        if not isinstance(title, str) or not title.strip():
            raise BridgeError("title is required")
        if len(title.strip()) > MAX_TITLE_CHARS:
            raise BridgeError(f"title must be at most {MAX_TITLE_CHARS} characters")
    elif title is not None:
        if not isinstance(title, str):
            raise BridgeError("title must be a string")
        if title.strip() and len(title.strip()) > MAX_TITLE_CHARS:
            raise BridgeError(f"title must be at most {MAX_TITLE_CHARS} characters")
    if description is not None:
        if not isinstance(description, str):
            raise BridgeError("description must be a string")
        if len(description) > MAX_DESCRIPTION_CHARS:
            raise BridgeError(f"description must be at most {MAX_DESCRIPTION_CHARS} characters")
    if soul is not None:
        if not isinstance(soul, str):
            raise BridgeError("soul must be a string")
        if len(soul) > MAX_SOUL_CHARS:
            raise BridgeError(f"soul must be at most {MAX_SOUL_CHARS} characters")
    if model is not None:
        if not isinstance(model, str):
            raise BridgeError("model must be a string")
        if model.strip() == "":
            return
        if len(model.strip()) > MAX_MODEL_CHARS or "\n" in model:
            raise BridgeError("model must be a single-line identifier")


def _staging_path(home):
    return home.parent / f".{home.name}.staging-{os.getpid()}-{uuid.uuid4().hex}"


# --------------------------------------------------------------------------------------
# MCP tools
# --------------------------------------------------------------------------------------

@mcp.tool()
@_govern("read")
def list_bots() -> dict:
    """Discover local Hermes bots.

    Valid locally-owned profiles are visible unless restricted by policy.json.
    This read never generates a credential.
    """
    served = _served_profiles()
    bots = []
    for name in _discovered_names():
        try:
            wave1.authorize(name, "read")
        except BridgeError:
            continue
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
@_govern("read")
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
@_govern("read")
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
    name, home = _profile_home(bot)
    if _usable_key(_existing_key(home)):
        inc_flag = "true" if include_compacted else "false"
        query = "/api/sessions/" + quote(session_id, safe="") + f"/messages?include_compacted={inc_flag}&limit={limit}&offset={offset}&order={order}"
        try:
            data = await _api(name, "GET", query, existing_only=True)
        except Exception:
            data = None
        if isinstance(data, dict) and not data.get("error"):
            raw_list = data.get("messages") if isinstance(data.get("messages"), list) else (
                data.get("data") if isinstance(data.get("data"), list) else None
            )
            if raw_list is not None:
                seen_keys = set()
                budget = MAX_TOTAL_MESSAGE_CHARS
                messages = []
                for item in raw_list:
                    if not isinstance(item, dict):
                        continue
                    content_text = item.get("content") if isinstance(item.get("content"), str) else ""
                    content_hash = hashlib.sha256(content_text.encode("utf-8", errors="replace")).hexdigest()
                    dedup_key = (item.get("id"), item.get("role"), item.get("timestamp"), item.get("tool_name"), content_hash)
                    content_key = (item.get("role"), item.get("timestamp"), item.get("tool_name"), content_hash)
                    if dedup_key in seen_keys or content_key in seen_keys:
                        continue
                    seen_keys.add(dedup_key)
                    seen_keys.add(content_key)
                    projected, budget = _message_projection(dict(item, content=content_text), budget)
                    projected["session_id"] = item.get("session_id") or session_id
                    if len(content_text) > len(projected["content"]):
                        projected["truncated"] = True
                    messages.append(projected)
                total = data.get("total") if isinstance(data.get("total"), int) else len(messages)
                more = bool(data.get("has_more")) if "has_more" in data else (offset + len(messages) < total)
                return {
                    "bot": name,
                    "session_id": session_id,
                    "lineage": data.get("lineage") if isinstance(data.get("lineage"), list) else [session_id],
                    "messages": messages,
                    "count": len(messages),
                    "total": total,
                    "offset": offset,
                    "limit": limit,
                    "order": order,
                    "include_compacted": include_compacted,
                    "deduplicated": True,
                    "source": "gateway",
                    "has_more": more,
                    "next_offset": offset + len(messages) if more else None,
                    "truncated": any(m.get("truncated", False) for m in messages),
                }
    if include_compacted:
        return {"code": "unsupported", "error": "Compacted display history requires Hermes gateway or display deduplication"}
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
        seen_lineage_rows = set()
        deduplicated = False
        for row in rows:
            item = dict(row); raw_length = item.pop("content_length")
            if len(lineage) > 1:
                c_text = item.get("content") or ""
                row_sig = (
                    item.get("role"),
                    item.get("timestamp"),
                    item.get("tool_name"),
                    hashlib.sha256(c_text.encode("utf-8", errors="replace")).hexdigest(),
                )
                if row_sig in seen_lineage_rows:
                    deduplicated = True
                    continue
                seen_lineage_rows.add(row_sig)
            projected, budget = _message_projection(item, budget)
            projected["session_id"] = item["session_id"]
            if raw_length is not None and raw_length > len(projected["content"]): projected["truncated"] = True
            messages.append(projected)
        more = offset + len(rows) < total
        return {"bot": name, "session_id": session_id, "lineage": lineage, "messages": messages,
                "count": len(messages), "total": total, "offset": offset, "limit": limit, "order": order,
                "include_compacted": False, "deduplicated": deduplicated, "source": "sqlite",
                "has_more": more, "next_offset": offset + len(rows) if more else None,
                "truncated": any(m.get("truncated", False) for m in messages),
                "note": "Read-only active stored rows; duplicate compression-lineage copies deduplicated."}


CREATE_PROFILE_CODE = r'''
import errno, json, os, stat, sys
from pathlib import Path
sys.path.insert(0, os.environ["HERMES_AGENT"])
profiles_root = Path(os.environ["PROFILES_ROOT"])
import hermes_cli.profiles as profiles_mod
profiles_mod._get_profiles_root = lambda: profiles_root
profiles_mod._get_default_hermes_home = lambda: profiles_root.parent
payload = json.load(sys.stdin)
name = payload["name"]
title = payload.get("title")
description = payload.get("description")
soul = payload.get("soul")
model = payload.get("model")

home = profiles_root / name
tombstone = profiles_root / ".deleted" / name
if home.exists() or home.is_symlink():
    print(json.dumps({"ok": False, "error": f"Hermes profile already exists: {name}"}))
    raise SystemExit(0)
if tombstone.exists():
    print(json.dumps({"ok": False, "error": f"Refusing {name}: the profile was deleted"}))
    raise SystemExit(0)

if os.environ.get("HERMES_BOT_HUB_TEST") == "1":
    profiles_mod._notify_multiplexer = lambda canon: None
try:
    profile_dir = profiles_mod.create_profile(
        name,
        no_alias=True,
        description=description,
        soul=soul,
        seed_model=False,
    )
except Exception as exc:
    duplicate = isinstance(exc, FileExistsError) or getattr(exc, "errno", None) in (errno.EEXIST, errno.ENOTEMPTY)
    print(json.dumps({"ok": False, "error": str(exc), "duplicate": duplicate}))
    raise SystemExit(0)

config_path = profile_dir / "config.yaml"
if not config_path.exists():
    config_path.write_text("{}\n", encoding="utf-8")

errors = []
if title is not None and str(title).strip():
    try:
        import hermes_yaml as yaml
        from utils import atomic_yaml_write
        meta_path = profile_dir / "profile.yaml"
        meta = yaml.safe_load(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
        if not isinstance(meta, dict):
            meta = {}
        ui_meta = meta.get("ui_meta")
        if not isinstance(ui_meta, dict):
            ui_meta = {}
        bots = ui_meta.get("hermes-bots")
        if not isinstance(bots, dict):
            bots = {}
        bots["title"] = str(title).strip()
        ui_meta["hermes-bots"] = bots
        meta["ui_meta"] = ui_meta
        atomic_yaml_write(meta_path, meta, sort_keys=False)
    except Exception as exc:
        errors.append(f"profile.yaml: {exc}")

if model is not None and str(model).strip():
    try:
        from hermes_cli.config import atomic_config_replace, read_user_config_raw
        config_path = profile_dir / "config.yaml"
        cfg = read_user_config_raw(config_path) if config_path.exists() else {}
        if not isinstance(cfg, dict):
            raise ValueError("config.yaml must contain a mapping")
        existing = cfg.get("model")
        if existing is not None and not isinstance(existing, (str, dict)):
            raise ValueError("unsupported model configuration")
        if not isinstance(cfg.get("model"), dict):
            cfg["model"] = {}
        cfg["model"]["default"] = str(model).strip()
        atomic_config_replace(config_path, cfg)
    except Exception as exc:
        errors.append(f"config.yaml: {exc}")

meta = {}
try:
    import hermes_yaml as yaml
    meta_path = profile_dir / "profile.yaml"
    meta = yaml.safe_load(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
    if not isinstance(meta, dict):
        meta = {}
except Exception:
    meta = {}
ui_meta = meta.get("ui_meta") if isinstance(meta.get("ui_meta"), dict) else {}
bots = ui_meta.get("hermes-bots") if isinstance(ui_meta.get("hermes-bots"), dict) else {}
final_title = bots.get("title") if isinstance(bots.get("title"), str) and bots.get("title").strip() else meta.get("display_name")
if not (isinstance(final_title, str) and final_title.strip()):
    final_title = None
final_description = meta.get("description")
if not isinstance(final_description, str):
    final_description = None
final_soul = None
soul_path = profile_dir / "SOUL.md"
if soul_path.exists():
    try:
        final_soul = soul_path.read_text(encoding="utf-8")
    except OSError:
        final_soul = None
from hermes_cli.profiles import _read_config_model
final_model, _ = _read_config_model(profile_dir)
if isinstance(final_model, str):
    final_model = final_model.strip() or None
else:
    final_model = None

print(json.dumps({
    "ok": True,
    "errors": errors,
    "profile": str(profile_dir),
    "title": final_title,
    "description": final_description,
    "soul": final_soul,
    "model": final_model,
}))
'''

UPDATE_PROFILE_CODE = r'''
import json, os, stat, sys
from pathlib import Path
sys.path.insert(0, os.environ["HERMES_AGENT"])
profiles_root = Path(os.environ["PROFILES_ROOT"])
payload = json.load(sys.stdin)
profile_dir = Path(payload["profile_path"])
title = payload.get("title")
description = payload.get("description")
soul = payload.get("soul")
model = payload.get("model")

def trusted_existing(path):
    try:
        st = path.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"untrusted profile file: {path}")
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ValueError(f"untrusted profile file: {path}")
    if st.st_uid != os.getuid() or st.st_nlink != 1:
        raise ValueError(f"untrusted profile file: {path}")

for managed in (profile_dir / "profile.yaml", profile_dir / "config.yaml", profile_dir / "SOUL.md"):
    trusted_existing(managed)

import hermes_yaml as yaml
from utils import atomic_yaml_write

applied = []
errors = []

meta_path = profile_dir / "profile.yaml"
meta = yaml.safe_load(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
if meta is None:
    meta = {}
if not isinstance(meta, dict):
    raise ValueError("profile.yaml must contain a mapping")

# Conflict detection: capture file mtimes before any write.
_initial = {}
for _managed in (meta_path, profile_dir / "config.yaml", profile_dir / "SOUL.md"):
    try:
        _initial[str(_managed)] = _managed.stat().st_mtime_ns
    except FileNotFoundError:
        _initial[str(_managed)] = None

def _unchanged():
    for _managed, _mtime in _initial.items():
        _path = Path(_managed)
        _current = _path.stat().st_mtime_ns if _path.exists() else None
        if _current != _mtime:
            raise ValueError("profile changed concurrently; refusing to overwrite")

def _refresh(*paths):
    targets = paths if paths else (meta_path, profile_dir / "config.yaml", profile_dir / "SOUL.md")
    for _managed in targets:
        _managed = Path(_managed)
        try:
            _initial[str(_managed)] = _managed.stat().st_mtime_ns
        except FileNotFoundError:
            _initial[str(_managed)] = None

# Validate model shape before any write.
if model is not None and str(model).strip() != "":
    from hermes_cli.config import read_user_config_raw
    config_path = profile_dir / "config.yaml"
    cfg = read_user_config_raw(config_path) if config_path.exists() else {}
    if not isinstance(cfg, dict):
        raise ValueError("config.yaml must contain a mapping")
    existing = cfg.get("model")
    if existing is not None and not isinstance(existing, (str, dict)):
        raise ValueError("unsupported model configuration")

profile_changed = False
if title is not None:
    ui_meta = meta.get("ui_meta")
    if not isinstance(ui_meta, dict):
        ui_meta = {}
    bots = ui_meta.get("hermes-bots")
    if not isinstance(bots, dict):
        bots = {}
    if str(title).strip():
        bots["title"] = str(title).strip()
    else:
        bots.pop("title", None)
    ui_meta["hermes-bots"] = bots
    meta["ui_meta"] = ui_meta
    profile_changed = True
if description is not None:
    meta["description"] = str(description).strip()
    profile_changed = True
_unchanged()
if profile_changed:
    try:
        atomic_yaml_write(meta_path, meta, sort_keys=False)
        _refresh(meta_path)
        if title is not None:
            applied.append("title")
        if description is not None:
            applied.append("description")
    except Exception as exc:
        errors.append(f"profile.yaml: {exc}")

if soul is not None:
    try:
        _unchanged()
        import tempfile
        soul_path = profile_dir / "SOUL.md"
        fd, tmp_name = tempfile.mkstemp(prefix=".SOUL.md.", dir=str(profile_dir))
        tmp = Path(tmp_name)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8", closefd=True) as handle:
                handle.write(str(soul))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, soul_path)
            _refresh(soul_path)
            applied.append("soul")
        except BaseException:
            try:
                tmp.unlink()
            except OSError:
                pass
            raise
    except Exception as exc:
        errors.append(f"SOUL.md: {exc}")

if model is not None:
    try:
        _unchanged()
        from hermes_cli.config import atomic_config_replace, read_user_config_raw
        config_path = profile_dir / "config.yaml"
        cfg = read_user_config_raw(config_path) if config_path.exists() else {}
        if not isinstance(cfg, dict):
            raise ValueError("config.yaml must contain a mapping")
        existing = cfg.get("model")
        if str(model).strip() == "":
            if isinstance(existing, dict):
                existing.pop("default", None)
                existing.pop("model", None)
                if not existing:
                    cfg.pop("model", None)
            elif isinstance(existing, str):
                cfg.pop("model", None)
        else:
            if isinstance(existing, str):
                cfg["model"] = str(model).strip()
            else:
                if not isinstance(cfg.get("model"), dict):
                    cfg["model"] = {}
                cfg["model"].pop("model", None)
                cfg["model"]["default"] = str(model).strip()
        atomic_config_replace(config_path, cfg)
        _refresh(config_path)
        applied.append("model")
    except Exception as exc:
        errors.append(f"config.yaml: {exc}")

meta = yaml.safe_load(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
if not isinstance(meta, dict):
    meta = {}
ui_meta = meta.get("ui_meta") if isinstance(meta.get("ui_meta"), dict) else {}
bots = ui_meta.get("hermes-bots") if isinstance(ui_meta.get("hermes-bots"), dict) else {}
final_title = bots.get("title") if isinstance(bots.get("title"), str) and str(bots.get("title")).strip() else None
if final_title is None:
    candidate = meta.get("display_name")
    if isinstance(candidate, str) and candidate.strip():
        final_title = candidate.strip()
final_description = meta.get("description")
if not isinstance(final_description, str):
    final_description = None
else:
    final_description = final_description.strip()
final_soul = None
soul_path = profile_dir / "SOUL.md"
if soul_path.exists():
    try:
        final_soul = soul_path.read_text(encoding="utf-8")
    except OSError:
        final_soul = None
from hermes_cli.profiles import _read_config_model
final_model, _ = _read_config_model(profile_dir)
if isinstance(final_model, str):
    final_model = final_model.strip() or None
else:
    final_model = None

print(json.dumps({
    "ok": True,
    "applied": applied,
    "errors": errors,
    "title": final_title,
    "description": final_description,
    "soul": final_soul,
    "model": final_model,
}))
'''

_profile_locks = {}
_profile_locks_guard = threading.Lock()


@contextmanager
def _profile_write_lock(home):
    lock_path = home / ".bridge.lock"
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

def _profile_lock(home):
    key = str(home)
    with _profile_locks_guard:
        lock = _profile_locks.get(key)
        if lock is None:
            lock = threading.Lock()
            _profile_locks[key] = lock
        return lock


@mcp.tool()
@_govern("read")
def get_bot_profile(bot: str) -> dict:
    """Read a local Hermes bot profile's five V1 fields.

    Returns explicit null values for missing title, description, SOUL.md, or model.
    Reads only; no credential is generated and no conversation data is changed.
    """
    name, home = _profile_home(bot)
    title, description, soul, model = _profile_fields(home)
    avatar, reasoning_effort, service_tier = _profile_display_meta(home, name)
    return {
        "bot": name,
        "id": name,
        "title": title,
        "description": description,
        "soul": soul,
        "model": model,
        "avatar": avatar,
        "reasoning_effort": reasoning_effort,
        "service_tier": service_tier,
        "revision": _profile_revision(home),
        "provider": wave1.route(home)['provider'],
    }


@mcp.tool()
@_govern("admin", scoped=True)
def create_bot(
    bot_id: str,
    title: str,
    description: Optional[str] = None,
    soul: Optional[str] = None,
    model: Optional[str] = None,
    dry_run: bool = False,
    request_id: str = "",
    provider: Optional[str] = None,
    reasoning_effort: Optional[str] = None,
    service_tier: Optional[str] = None,
    avatar: Optional[dict] = None,
    ui_meta: Optional[dict] = None,
) -> dict:
    """Create a new isolated Hermes bot profile without cloning sessions or credentials.

    The profile ID is immutable. Metadata, SOUL.md, avatar, and model routing are applied
    after native profile initialization. No gateway is activated and no conversation is started.
    """
    if type(dry_run) is not bool:
        raise BridgeError('dry_run must be a boolean')
    if not isinstance(request_id, str) or len(request_id) > 255 or any(ord(c) < 33 or ord(c) > 126 for c in request_id):
        raise BridgeError('request_id must be 1-255 visible ASCII characters')
    name = _new_profile_id(bot_id)
    _validate_profile_fields(title, description, soul, model, title_required=True)
    if provider is not None:
        if not isinstance(provider, str) or len(provider.strip()) > MAX_MODEL_CHARS or "\n" in provider:
            raise BridgeError("provider must be a single-line identifier")
        provider = provider.strip() or None
    validated_reasoning = _validate_reasoning_effort(reasoning_effort)
    validated_tier = _validate_service_tier(service_tier)
    validated_avatar = _validate_avatar(avatar)
    validated_ui_meta = _validate_ui_meta_arg(ui_meta)
    creation_cfg = wave1.authorize_bot_creation(name)
    if (provider is not None or model is not None) and not wave1.model_allowed(name, provider or '', model or ''):
        raise BridgeError("Policy denies this provider/model")
    digest = None
    if request_id and not dry_run:
        digest_items = ['create_bot', name, title, description, soul, model]
        if any(v is not None for v in (provider, validated_reasoning, validated_tier, validated_avatar)):
            digest_items.extend([provider, validated_reasoning, validated_tier, validated_avatar])
        if validated_ui_meta is not None:
            digest_items.append(validated_ui_meta)
        digest = hashlib.sha256(json.dumps(digest_items, sort_keys=True).encode()).hexdigest()
        with wave2.database('operations') as db:
            existing = db.execute('SELECT payload_hash, status, result FROM operations WHERE bot=? AND request_id=?', (name, request_id)).fetchone()
        if existing is not None:
            if existing['payload_hash'] != digest:
                return {"bot": name, "id": name, "status": "conflict", "code": "idempotency_key_conflict", "http_status": 409, "created": False}
            if existing['status'] == 'completed' and existing['result']:
                try:
                    saved = json.loads(existing['result'])
                except (ValueError, TypeError):
                    saved = None
                if isinstance(saved, dict):
                    return dict(saved, replayed=True)
    if dry_run:
        preview_home = PROFILES / name
        if preview_home.exists() or preview_home.is_symlink():
            raise BridgeError(f"Hermes profile already exists: {name}")
        if _tombstone(preview_home).exists():
            raise BridgeError(f"Refusing {name}: the profile was deleted")
        return {
            "bot": name,
            "id": name,
            "created": False,
            "applied": False,
            "dry_run": True,
            "title": title.strip() if isinstance(title, str) else title,
            "description": description.strip() if isinstance(description, str) else description,
            "soul": soul,
            "model": model.strip() or None if isinstance(model, str) else model,
            "provider": provider,
            "reasoning_effort": validated_reasoning or None,
            "service_tier": validated_tier or None,
            "avatar": validated_avatar,
            "ui_meta": validated_ui_meta,
            "will_auto_register": bool((creation_cfg or {}).get("auto_register")),
        }
    if isinstance(title, str):
        title = title.strip()
    if isinstance(description, str):
        description = description.strip()
    if isinstance(model, str):
        model = model.strip() or None

    root = PROFILES
    try:
        root.mkdir(parents=True, exist_ok=True)
        root.resolve(strict=True)
    except OSError as exc:
        raise BridgeError(f"Cannot access profiles directory: {exc.strerror or 'I/O error'}") from None
    home = root / name
    tombstone = _tombstone(home)
    existed_before = home.exists() or home.is_symlink()
    if existed_before:
        raise BridgeError(f"Hermes profile already exists: {name}")
    if tombstone.exists():
        raise BridgeError(f"Refusing {name}: the profile was deleted")

    if request_id:
        stamp = wave1.now()
        with wave2.database('operations') as db:
            try:
                db.execute('INSERT INTO operations (bot, request_id, payload_hash, mode, status, result, error, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)',
                           (name, request_id, digest, 'create_bot', 'pending', None, '', stamp, stamp))
            except sqlite3.IntegrityError:
                raced = db.execute('SELECT payload_hash, status, result FROM operations WHERE bot=? AND request_id=?', (name, request_id)).fetchone()
                if raced is not None and raced['payload_hash'] != digest:
                    return {"bot": name, "id": name, "status": "conflict", "code": "idempotency_key_conflict", "http_status": 409, "created": False}
                if raced is not None and raced['status'] == 'completed' and raced['result']:
                    saved = json.loads(raced['result'])
                    if isinstance(saved, dict):
                        return dict(saved, replayed=True)
                raise BridgeError('Bot creation already in progress for this request_id') from None

    try:
        result = _run_hermes(CREATE_PROFILE_CODE, {
            "name": name,
            "title": title,
            "description": description,
            "soul": soul,
            "model": model,
        }, timeout=120)
    except BridgeError as exc:
        message = str(exc)
        if "already exists" in message.lower() or existed_before:
            raise BridgeError(f"Hermes profile already exists: {name}") from None
        if home.exists() or home.is_symlink():
            final_title, final_description, final_soul, final_model = _profile_fields(home)
            return {
                "bot": name,
                "id": name,
                "created": None,
                "title": final_title,
                "description": final_description,
                "soul": final_soul,
                "model": final_model,
                "errors": [message],
                "code": "creation_uncertain",
            }
        raise
    if not isinstance(result, dict) or not result.get("ok"):
        message = str(result.get("error") if isinstance(result, dict) else "Profile creation failed")
        if (isinstance(result, dict) and result.get("duplicate") is True) or "already exists" in message.lower() or existed_before:
            raise BridgeError(f"Hermes profile already exists: {name}") from None
        if home.exists() or home.is_symlink():
            final_title, final_description, final_soul, final_model = _profile_fields(home)
            return {
                "bot": name,
                "id": name,
                "created": None,
                "title": final_title,
                "description": final_description,
                "soul": final_soul,
                "model": final_model,
                "errors": [message],
                "code": "creation_uncertain",
            }
        raise BridgeError(message)
    final_home = home
    post_errors = list(result.get("errors") or [])
    if provider is not None and model:
        try:
            prepared = wave1.prepare_model(final_home, provider, model, '')
            effective = wave1.config_route(wave1.parse_config(prepared))
            if not wave1.model_allowed(name, effective['provider'], effective['model']):
                raise BridgeError('Policy denies the validated provider/model')
            _atomic_write_text(final_home / 'config.yaml', prepared, 0o600)
        except Exception as exc:
            post_errors.append(f"provider/model: {exc}")
    if validated_reasoning is not None or validated_tier is not None:
        try:
            _apply_model_options(final_home, validated_reasoning, validated_tier)
        except Exception as exc:
            post_errors.append(f"model_options: {exc}")
    if validated_ui_meta is not None:
        try:
            _apply_ui_meta(final_home, validated_ui_meta)
        except Exception as exc:
            post_errors.append(f"ui_meta: {exc}")
    if validated_avatar is not None:
        try:
            _apply_ui_meta_avatar(final_home, name, validated_avatar)
        except Exception as exc:
            post_errors.append(f"avatar: {exc}")
    if post_errors:
        result["errors"] = post_errors
    title, description, soul, model = _profile_fields(final_home)
    final_avatar, final_reasoning, final_tier = _profile_display_meta(final_home, name)
    response = {
        "bot": name,
        "id": name,
        "created": True,
        "title": title,
        "description": description,
        "soul": soul,
        "model": model,
        "provider": wave1.route(final_home)['provider'],
        "avatar": final_avatar,
        "ui_meta": _read_ui_meta(final_home),
        "reasoning_effort": final_reasoning,
        "service_tier": final_tier,
    }
    if result.get("errors"):
        response["errors"] = result["errors"]
        response["code"] = "partial_failure"
    registered = wave1.register_bot_in_policy(name)
    response["policy_registered"] = registered
    if request_id:
        saved_response = dict(response)
        with wave2.database('operations') as db:
            db.execute("UPDATE operations SET status='completed', result=?, updated_at=? WHERE bot=? AND request_id=?",
                       (json.dumps(saved_response), wave1.now(), name, request_id))
    return response


@mcp.tool()
@_govern("admin")
def update_bot(
    bot: str,
    title: Optional[str] = None,
    description: Optional[str] = None,
    soul: Optional[str] = None,
    model: Optional[str] = None,
    expected_revision: str = "",
    provider: Optional[str] = None,
    avatar: Optional[dict] = None,
    reasoning_effort: Optional[str] = None,
    service_tier: Optional[str] = None,
    ui_meta: Optional[dict] = None,
) -> dict:
    """Patch an existing Hermes bot profile without changing its ID or unrelated settings.

    Omitted fields are not changed. Empty strings clear the corresponding field where
    supported. Partial write failures are reported in ``errors``.
    """
    _validate_profile_fields(title, description, soul, model)
    validated_avatar = _validate_avatar(avatar)
    validated_reasoning = _validate_reasoning_effort(reasoning_effort)
    validated_tier = _validate_service_tier(service_tier)
    validated_ui_meta = _validate_ui_meta_arg(ui_meta)
    name, home = _profile_home(bot)
    if isinstance(title, str):
        title = title.strip() if title.strip() else ""
    if isinstance(description, str):
        description = description.strip()
    if isinstance(model, str):
        model = model.strip() if model.strip() else ""
    with _profile_write_lock(home):
        mismatch = wave1.conflict(home, expected_revision)
        if mismatch:
            return mismatch
        configured = wave1.route(home)
        if model is not None and configured['provider'] and provider is None:
            raise BridgeError("Pass provider with model, or use set_bot_model for a provider-pinned profile")
        prepared = None
        if provider is not None:
            selected = model if model is not None else configured['model']
            if not wave1.model_allowed(name, provider, selected):
                raise BridgeError("Policy denies this provider/model")
            prepared = wave1.prepare_model(home, provider, selected, '')
            effective = wave1.config_route(wave1.parse_config(prepared))
            if not wave1.model_allowed(name, effective['provider'], effective['model']):
                raise BridgeError('Policy denies the validated provider/model')
        elif model is not None and not wave1.model_allowed(name, configured['provider'], model):
            raise BridgeError("Policy denies this provider/model")
        previous = wave1.snapshot(home)
        result = _run_hermes(UPDATE_PROFILE_CODE, {
            "profile_path": str(home),
            "title": title,
            "description": description,
            "soul": soul,
            "model": None if prepared is not None else model,
        }, timeout=120)
        if prepared is not None and isinstance(result, dict) and result.get('ok'):
            _atomic_write_text(home / 'config.yaml', prepared, 0o600)
            effective = wave1.route(home)
            result['model'] = effective['model']
            result['provider'] = effective['provider']
            result.setdefault('applied', []).extend(['provider', 'model'])
        if validated_ui_meta is not None and isinstance(result, dict) and result.get('ok'):
            _apply_ui_meta(home, validated_ui_meta)
            result.setdefault('applied', []).append('ui_meta')
        if validated_avatar is not None and isinstance(result, dict) and result.get('ok'):
            _apply_ui_meta_avatar(home, name, validated_avatar)
            result.setdefault('applied', []).append('avatar')
        if (validated_reasoning is not None or validated_tier is not None) and isinstance(result, dict) and result.get('ok'):
            _apply_model_options(home, validated_reasoning, validated_tier)
            if validated_reasoning is not None:
                result.setdefault('applied', []).append('reasoning_effort')
            if validated_tier is not None:
                result.setdefault('applied', []).append('service_tier')
        current_revision = _profile_revision(home)
        _record_audit(name, 'update_bot', 'admin', current_revision, previous, current_revision,
                      outcome='partial_failure' if not isinstance(result, dict) or result.get('errors') or not result.get('ok') else 'success')
    if not isinstance(result, dict) or not result.get("ok"):
        raise BridgeError(str(result.get("error") if isinstance(result, dict) else "Profile update failed"))
    response = {
        "bot": name,
        "id": name,
        "revision": current_revision,
        "previous_revision": previous,
        "provider": wave1.route(home)['provider'],
        "updated": not bool(result.get("errors")),
        "applied": result.get("applied", []),
        "title": result.get("title"),
        "description": result.get("description"),
        "soul": result.get("soul"),
        "model": result.get("model"),
        "avatar": _profile_display_meta(home, name)[0],
        "ui_meta": _read_ui_meta(home),
        "reasoning_effort": _profile_display_meta(home, name)[1],
        "service_tier": _profile_display_meta(home, name)[2],
    }
    if result.get("errors"):
        response["errors"] = result["errors"]
        response["code"] = "partial_failure"
    return response


for _tool_name, _tier in (
    ('get_audit_log', 'read'), ('list_bot_models', 'read'),
    ('set_bot_model', 'operate'), ('rollback_bot_profile', 'operate'),
    ('get_gateway_health', 'read'), ('get_bot_status', 'read'),
    ('list_bot_jobs', 'read'), ('get_job_delivery', 'read'),
):
    globals()[_tool_name] = mcp.tool()(_govern(_tier)(getattr(wave1, _tool_name)))

for _tool_name, _tier in (
    ('ask_bot', 'operate'), ('get_bot_run', 'read'), ('stop_bot_run', 'operate'), ('steer_bot_run', 'operate'),
    ('approve_bot_run', 'operate'), ('resolve_unknown_bot_run', 'operate'), ('clarify_bot_run', 'operate'),
    ('evaluate_alerts', 'read'), ('list_incidents', 'read'),
):
    globals()[_tool_name] = mcp.tool()(_govern(_tier)(getattr(wave2, _tool_name)))

for _tool_name, _tier in (
    ('create_bot_job', 'operate'), ('update_bot_job', 'operate'), ('delete_bot_job', 'operate'),
    ('pause_bot_job', 'operate'), ('resume_bot_job', 'operate'), ('run_bot_job', 'operate'),
    ('cancel_bot_job_run', 'operate'), ('get_bot_job_checkpoint', 'read'), ('set_bot_job_checkpoint', 'operate'),
    ('rearm_bot_job', 'operate'), ('purge_test_bot', 'admin'),
    ('retry_job_delivery', 'operate'), ('list_bot_templates', 'read'),
    ('preview_bot_update', 'read'),
    ('pause_bot', 'operate'), ('resume_bot', 'operate'), ('archive_bot', 'admin'),
):
    if _tool_name == 'purge_test_bot':
        # Admin + policy checks run inside purge_test_bot so orphaned disposable test
        # profiles that were already unregistered from policy can still be cleaned up.
        globals()[_tool_name] = mcp.tool()(_govern(_tier, scoped=True)(getattr(wave3, _tool_name)))
        continue
    globals()[_tool_name] = mcp.tool()(_govern(_tier)(getattr(wave3, _tool_name)))
globals()['create_bot_from_template'] = mcp.tool()(_govern('admin', scoped=True)(getattr(wave3, 'create_bot_from_template')))

for _tool_name, _tier in (
    ('create_conversation', 'operate'),
    ('send_to_conversation', 'operate'), ('set_session_model', 'operate'),
    ('plan_hermes_upgrade', 'admin'), ('verify_hermes_upgrade', 'read'),
    ('get_alert_delivery_readiness', 'read'),
):
    globals()[_tool_name] = mcp.tool()(_govern(_tier)(getattr(wave4, _tool_name)))

for _tool_name, _tier in (
    ('get_fleet_overview', 'read'), ('provision_bot_api_key', 'admin'), ('get_bot_usage', 'read'),
    ('get_bot_provider_auth_status', 'read'), ('sync_bot_provider_credentials', 'admin'),
    ('test_bot_inference', 'operate'),
):
    globals()[_tool_name] = mcp.tool()(_govern(_tier)(getattr(wave5, _tool_name)))

for _tool_name, _tier in (
    ('read_bot_memory', 'read'), ('update_bot_memory', 'operate'), ('rollback_bot_memory', 'operate'),
    ('list_bot_context', 'read'),
    ('list_bot_skills', 'read'), ('read_bot_skill', 'read'),
    ('upsert_bot_skill', 'operate'), ('copy_bot_skill', 'operate'),
    ('toggle_bot_skill', 'operate'),
    ('delete_bot_skill', 'operate'), ('rollback_bot_skill', 'operate'),
    ('list_bot_toolsets', 'read'), ('set_bot_toolsets', 'operate'), ('toggle_bot_mcp_server', 'operate'),
    ('attach_readonly_fleet_mcp', 'admin'),
    ('get_bot_model_routing', 'read'), ('set_bot_fallback_models', 'operate'),
    ('set_bot_auxiliary_model', 'operate'),
):
    globals()[_tool_name] = mcp.tool()(_govern(_tier)(getattr(wave6, _tool_name)))

for _tool_name, _tier in (
    ('list_kanban_cards', 'read'), ('get_kanban_card', 'read'),
    ('create_kanban_card', 'operate'), ('update_kanban_card', 'operate'), ('retry_kanban_card', 'operate'),
    ('list_bot_loops', 'read'), ('control_bot_loop', 'operate'),
):
    globals()[_tool_name] = mcp.tool()(
        _govern(_tier, scoped=_tool_name.endswith(('_card', '_cards')))(getattr(wave7, _tool_name))
    )

for _tool_name, _tier in (
    ('add_kanban_dependency', 'operate'), ('remove_kanban_dependency', 'operate'),
    ('request_kanban_review', 'operate'), ('record_kanban_review_receipt', 'operate'),
    ('complete_kanban_card', 'operate'), ('get_kanban_card_review', 'read'),
):
    globals()[_tool_name] = mcp.tool()(
        _govern(_tier, scoped=True)(getattr(kanban_governance, _tool_name))
    )

globals()['get_bot_capabilities'] = mcp.tool()(_govern('read')(getattr(capabilities, 'get_bot_capabilities')))
globals()['inspect_bot'] = mcp.tool()(_govern('read')(getattr(bot_inspector, 'inspect_bot')))
globals()['get_bot_run_timeline'] = mcp.tool()(_govern('read')(getattr(run_timeline, 'get_bot_run_timeline')))
globals()['get_bot_run_budget'] = mcp.tool()(_govern('read')(getattr(run_budgets, 'get_bot_run_budget')))
globals()['set_bot_run_budget'] = mcp.tool()(_govern('operate')(getattr(run_budgets, 'set_bot_run_budget')))
globals()['get_bot_run_budget_state'] = mcp.tool()(_govern('read')(getattr(run_budgets, 'get_bot_run_budget_state')))
globals()['preview_bot_job_schedule'] = mcp.tool()(_govern('read')(getattr(job_preview, 'preview_bot_job_schedule')))
globals()['send_delivery_canary'] = mcp.tool()(_govern('operate')(getattr(delivery_canary, 'send_delivery_canary')))
globals()['retry_delivery_canary'] = mcp.tool()(_govern('operate')(getattr(delivery_canary, 'retry_delivery_canary')))
globals()['get_delivery_canary'] = mcp.tool()(_govern('read')(getattr(delivery_canary, 'get_delivery_canary')))
globals()['ingest_gateway_heartbeat_observation'] = mcp.tool()(
    _govern('operate')(getattr(external_heartbeat, 'ingest_gateway_heartbeat_observation')))
globals()['get_external_heartbeat_status'] = mcp.tool()(
    _govern('read')(getattr(external_heartbeat, 'get_external_heartbeat_status')))
for _tool_name, _tier in (
    ('list_mcp_connectors', 'read'),
    ('configure_mcp_connector', 'operate'),
    ('discover_mcp_connector', 'operate'),
):
    globals()[_tool_name] = mcp.tool()(_govern(_tier)(getattr(mcp_connectors, _tool_name)))
for _tool_name, _tier in (
    ('apply_bot_config_bundle', 'operate'),
    ('get_bot_config_bundle_state', 'read'),
):
    globals()[_tool_name] = mcp.tool()(_govern(_tier)(getattr(config_bundles, _tool_name)))
globals()['export_workflow_recipe'] = mcp.tool()(
    _govern('read')(getattr(workflow_recipes, 'export_workflow_recipe')))
globals()['import_workflow_recipe'] = mcp.tool()(
    _govern('admin', scoped=True)(getattr(workflow_recipes, 'import_workflow_recipe')))
globals()['run_replay_experiment'] = mcp.tool()(
    _govern('operate')(getattr(replay_lab, 'run_replay_experiment')))
globals()['audit_bot_context'] = mcp.tool()(
    _govern('read')(getattr(context_audit, 'audit_bot_context')))
for _tool_name, _tier in (
    ('list_job_collectors', 'read'),
    ('run_approved_collector', 'read'),
    ('create_collector_job', 'operate'),
    ('get_collector_job', 'read'),
):
    globals()[_tool_name] = mcp.tool()(_govern(_tier)(getattr(script_jobs, _tool_name)))
for _tool_name, _tier in (
    ('configure_event_trigger', 'operate'),
    ('simulate_event_trigger', 'read'),
    ('ingest_event_trigger', 'operate'),
    ('get_event_trigger', 'read'),
):
    globals()[_tool_name] = mcp.tool()(_govern(_tier)(getattr(event_triggers, _tool_name)))
for _tool_name, _tier in (
    ('create_bot_goal', 'operate'),
    ('get_bot_goal', 'read'),
    ('list_bot_goals', 'read'),
):
    globals()[_tool_name] = mcp.tool()(_govern(_tier)(getattr(goals, _tool_name)))

for _tool_name, _tier in (
    ('get_bot_goal_blocker', 'read'),
    ('list_bot_goal_blockers', 'read'),
):
    globals()[_tool_name] = mcp.tool()(
        _govern(_tier)(getattr(goal_blockers, _tool_name)))

for _tool_name, _tier in (
    ('clone_bot_to_canary', 'admin'),
    ('get_bot_canary_clone', 'read'),
):
    globals()[_tool_name] = mcp.tool()(_govern(_tier)(getattr(clone_canary, _tool_name)))

for _tool_name, _tier in (
    ('list_bot_plugins', 'read'),
    ('preview_plugin_update', 'read'),
    ('set_plugin_update_pin', 'operate'),
):
    globals()[_tool_name] = mcp.tool()(_govern(_tier)(getattr(plugin_updates, _tool_name)))

globals()['generate_fleet_audit_report'] = mcp.tool()(
    _govern('read')(getattr(fleet_audit, 'generate_fleet_audit_report')))
globals()['generate_gymtrack_launch_brief'] = mcp.tool()(
    _govern('read')(getattr(launch_readiness, 'generate_gymtrack_launch_brief')))
globals()['generate_onboarding_progress_report'] = mcp.tool()(
    _govern('read')(getattr(onboarding_progress, 'generate_onboarding_progress_report')))
globals()['reconcile_meeting_commitments'] = mcp.tool()(
    _govern('read')(getattr(commitments, 'reconcile_meeting_commitments')))
globals()['draft_skill_from_run'] = mcp.tool()(
    _govern('operate', audit_preview_failures=False)(
        getattr(skill_drafts, 'draft_skill_from_run')))
globals()['get_skill_draft'] = mcp.tool()(
    _govern('read')(getattr(skill_drafts, 'get_skill_draft')))

for _tool_name, _tier in (
    ('search_bot_sessions', 'read'),
    ('review_pending_memory', 'operate'),
    ('set_bot_subagent_config', 'operate'),
    ('reset_bot_skills', 'operate'),
    ('search_plugin_catalog', 'read'),
    ('install_bot_plugin', 'operate'),
):
    globals()[_tool_name] = mcp.tool()(_govern(_tier)(getattr(wave6, _tool_name)))

if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "--check":
        print(json.dumps(list_bots(), indent=2))
    else:
        mcp.run(transport="stdio")
