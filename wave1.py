"""Policy, revision operations and read-only operational evidence for the bridge."""
import functools
import hashlib
import inspect
import json
import os
import re
import sqlite3
import stat
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from pathlib import Path

b = None
FILES = ('profile.yaml', 'config.yaml', 'SOUL.md')


def now():
    return datetime.now(timezone.utc).isoformat()


def policy():
    path = Path(b.POLICY_PATH or os.environ.get('HERMES_BRIDGE_POLICY') or b.BASE / 'policy.json')
    if not path.exists() and not path.is_symlink():
        return None
    try:
        data = json.loads(b._trusted_read_text(path, False))
        if not isinstance(data, dict) or not isinstance(data.get('allowed_bots'), list):
            raise ValueError()
        for key in ('allowed_tiers', 'allowed_models', 'allowed_destinations'):
            if key in data and not isinstance(data[key], (list, dict)):
                raise ValueError()
        if not all(isinstance(x, str) and b.PROFILE_ID.fullmatch(x) for x in data['allowed_bots']):
            raise ValueError()
        if not isinstance(data.get('bots', {}), dict):
            raise ValueError()
        for key in ('allowed_tiers', 'allowed_models', 'allowed_destinations'):
            values = data.get(key, [])
            lists = values.values() if isinstance(values, dict) else [values]
            if any(not isinstance(items, list) or not all(isinstance(x, str) for x in items) for items in lists):
                raise ValueError()
        tier_lists = data.get('allowed_tiers', [])
        tier_lists = tier_lists.values() if isinstance(tier_lists, dict) else [tier_lists]
        if any(not set(items) <= {'read', 'operate', 'admin'} for items in tier_lists):
            raise ValueError()
        for entry in data.get('bots', {}).values():
            if not isinstance(entry, dict):
                raise ValueError()
            for key in ('allowed_tiers', 'allowed_models', 'allowed_destinations'):
                if key in entry and (not isinstance(entry[key], list) or not all(isinstance(x, str) for x in entry[key])):
                    raise ValueError()
            if not set(entry.get('allowed_tiers', [])) <= {'read', 'operate', 'admin'}:
                raise ValueError()
        if 'bot_creation' in data:
            creation = data['bot_creation']
            if not isinstance(creation, dict):
                raise ValueError()
            for key in ('enabled', 'auto_register'):
                if key in creation and type(creation[key]) is not bool:
                    raise ValueError()
            if 'allowed_patterns' in creation:
                patterns = creation['allowed_patterns']
                if not isinstance(patterns, list) or not all(isinstance(x, str) and x for x in patterns):
                    raise ValueError()
            if creation.get('enabled') is True:
                patterns = creation.get('allowed_patterns')
                if not isinstance(patterns, list) or not patterns or not all(isinstance(x, str) and x for x in patterns):
                    raise ValueError()
            if 'default_tiers' in creation:
                tiers = creation['default_tiers']
                if not isinstance(tiers, list) or not all(isinstance(x, str) for x in tiers):
                    raise ValueError()
                if not set(tiers) <= {'read', 'operate', 'admin'}:
                    raise ValueError()
        if 'provider_credentials' in data:
            creds = data['provider_credentials']
            if not isinstance(creds, dict):
                raise ValueError()
            if 'allow_copy_from_default' in creds and type(creds['allow_copy_from_default']) is not bool:
                raise ValueError()
            if 'allowed_sources' in creds:
                sources = creds['allowed_sources']
                if not isinstance(sources, list) or not all(
                    isinstance(x, str) and (x == 'default' or b.PROFILE_ID.fullmatch(x)) for x in sources
                ):
                    raise ValueError()
            if 'allowed_providers' in creds:
                provs = creds['allowed_providers']
                if not isinstance(provs, list) or not all(isinstance(x, str) and x for x in provs):
                    raise ValueError()
        return data
    except (ValueError, OSError):
        raise b.BridgeError('Invalid policy file; access denied') from None


def scope(p, key, bot, default):
    value = p.get(key, default)
    if isinstance(value, dict):
        value = value.get(bot, value.get('*', default))
    per_bot = p.get('bots', {}).get(bot, {})
    return per_bot.get(key, value)


def authorize_bot_creation(bot_id):
    p = policy()
    if p is None:
        return None
    tiers = scope(p, 'allowed_tiers', '', [])
    if not isinstance(tiers, list) or 'admin' not in tiers:
        raise b.BridgeError('Policy denies bot creation (global admin tier required)')
    cfg = p.get('bot_creation')
    if not isinstance(cfg, dict) or cfg.get('enabled') is not True:
        raise b.BridgeError('Policy denies bot creation (bot_creation is not enabled)')
    patterns = cfg.get('allowed_patterns', [])
    if not isinstance(patterns, list) or not any(isinstance(pat, str) and fnmatchcase(bot_id, pat) for pat in patterns):
        raise b.BridgeError('Policy denies creating this bot ID (does not match bot_creation.allowed_patterns)')
    return cfg


def authorize_provider_credential_sync(target_bot, source_bot, providers):
    p = policy()
    if p is None:
        return
    authorize(target_bot, 'admin')
    creds = p.get('provider_credentials')
    if source_bot == 'default':
        tiers = scope(p, 'allowed_tiers', '', [])
        if not isinstance(tiers, list) or 'admin' not in tiers:
            raise b.BridgeError('Policy denies copying provider credentials from default profile (global admin tier required)')
        if isinstance(creds, dict) and creds.get('allow_copy_from_default') is False:
            raise b.BridgeError('Policy denies copying provider credentials from default profile')
    else:
        authorize(source_bot, 'read')
    if isinstance(creds, dict):
        if 'allowed_sources' in creds and source_bot not in creds['allowed_sources']:
            raise b.BridgeError('Policy denies copying provider credentials from this source profile')
        if 'allowed_providers' in creds:
            allowed_provs = creds['allowed_providers']
            for prov in providers:
                if not any(fnmatchcase(prov, pat) for pat in allowed_provs):
                    raise b.BridgeError(f'Policy denies syncing credentials for provider: {prov}')


def register_bot_in_policy(bot_id):
    p = policy()
    if p is None:
        return False
    cfg = p.get('bot_creation')
    if not isinstance(cfg, dict) or not cfg.get('auto_register'):
        return False
    policy_path = Path(b.POLICY_PATH or os.environ.get('HERMES_BRIDGE_POLICY') or b.BASE / 'policy.json')
    policy_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    lock_path = policy_path.parent / '.policy.lock'
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    try:
        b.fcntl.flock(fd, b.fcntl.LOCK_EX)
        data = policy()
        if data is None:
            return False
        current_cfg = data.get('bot_creation', {})
        if not isinstance(current_cfg, dict) or not current_cfg.get('auto_register'):
            return False
        allowed = sorted(set(data.get('allowed_bots', [])) | {bot_id})
        data['allowed_bots'] = allowed
        default_tiers = current_cfg.get('default_tiers')
        if isinstance(default_tiers, list) and default_tiers:
            bots = data.get('bots')
            if not isinstance(bots, dict):
                bots = {}
                data['bots'] = bots
            entry = bots.get(bot_id)
            if not isinstance(entry, dict):
                entry = {}
                bots[bot_id] = entry
            entry['allowed_tiers'] = list(default_tiers)
        b._atomic_write_text(policy_path, json.dumps(data, indent=2) + '\n', 0o600)
        record_audit(bot_id, 'register_bot_in_policy', 'admin', outcome='success')
    finally:
        try:
            b.fcntl.flock(fd, b.fcntl.LOCK_UN)
        finally:
            os.close(fd)
    return True



def hub_sha() -> str:
    """Return deployed Hub git SHA if available, or a deterministic file fingerprint."""
    root = Path(__file__).resolve().parent
    git_dir = root / '.git'
    try:
        head_file = git_dir / 'HEAD'
        if head_file.is_file():
            head = head_file.read_text(encoding='utf-8').strip()
            if head.startswith('ref:'):
                ref = head.split(':', 1)[1].strip()
                ref_file = git_dir / ref
                if ref_file.is_file():
                    sha = ref_file.read_text(encoding='utf-8').strip()
                    if re.fullmatch(r'[0-9a-fA-F]{7,40}', sha):
                        return sha[:12].lower()
                packed = git_dir / 'packed-refs'
                if packed.is_file():
                    for line in packed.read_text(encoding='utf-8').splitlines():
                        if not line or line.startswith('#') or line.startswith('^'):
                            continue
                        parts = line.split(' ', 1)
                        if len(parts) == 2 and parts[1].strip() == ref and re.fullmatch(r'[0-9a-fA-F]{7,40}', parts[0].strip()):
                            return parts[0].strip()[:12].lower()
            elif re.fullmatch(r'[0-9a-fA-F]{7,40}', head):
                return head[:12].lower()
    except OSError:
        pass
    for marker in (root / '.hub_sha', root / 'HUB_SHA'):
        try:
            if marker.is_file():
                text = marker.read_text(encoding='utf-8').strip()
                if text and re.fullmatch(r'[0-9a-fA-F]{7,40}', text):
                    return text[:12].lower()
        except OSError:
            pass
    try:
        py_files = sorted(
            p for p in root.iterdir()
            if p.is_file() and not p.is_symlink() and p.suffix == '.py' and not p.name.startswith('test_')
        )
        if py_files:
            h = hashlib.sha256()
            for p in py_files:
                h.update(p.name.encode('utf-8'))
                h.update(b'\x00')
                h.update(p.read_bytes())
                h.update(b'\x00')
            return f'file:{h.hexdigest()[:12]}'
    except OSError:
        pass
    return 'unknown'


def unregister_bot_from_policy(bot_id):
    policy_path = Path(b.POLICY_PATH or os.environ.get('HERMES_BRIDGE_POLICY') or b.BASE / 'policy.json')
    if policy_path.is_symlink() or not policy_path.is_file():
        return False
    p = policy()
    if p is None:
        return False
    policy_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    lock_path = policy_path.parent / '.policy.lock'
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    try:
        b.fcntl.flock(fd, b.fcntl.LOCK_EX)
        data = policy()
        if data is None:
            return False
        changed = False
        allowed = data.get('allowed_bots')
        if isinstance(allowed, list) and bot_id in allowed:
            data['allowed_bots'] = [x for x in allowed if x != bot_id]
            changed = True
        bots = data.get('bots')
        if isinstance(bots, dict) and bot_id in bots:
            bots.pop(bot_id, None)
            changed = True
        if changed:
            b._atomic_write_text(policy_path, json.dumps(data, indent=2) + '\n', 0o600)
            record_audit(bot_id, 'unregister_bot_from_policy', 'admin', outcome='success')
        return changed
    finally:
        try:
            b.fcntl.flock(fd, b.fcntl.LOCK_UN)
        finally:
            os.close(fd)


def authorize(bot='', tier='read'):
    p = policy()
    if p is None:
        return
    if bot and bot not in p['allowed_bots']:
        raise b.BridgeError('Policy denies access to this bot')
    if not bot and tier == 'read' and any(tier in scope(p, 'allowed_tiers', name, []) for name in p['allowed_bots']):
        return
    tiers = scope(p, 'allowed_tiers', bot, [])
    if not isinstance(tiers, list) or tier not in tiers:
        raise b.BridgeError('Policy denies the requested tier: ' + tier)


def model_allowed(bot, provider, model):
    p = policy()
    if p is None:
        return True
    patterns = scope(p, 'allowed_models', bot, [])
    return isinstance(patterns, list) and any(isinstance(x, str) and fnmatchcase(provider + '/' + model, x) for x in patterns)


_REDACT_KEY_RE = re.compile(
    r'key|token|secret|authorization|password|passwd|credential|bearer|'
    r'signature|^auth$|^sig$', re.I)
_REDACT_PRESERVED_KEYS = frozenset({'credential_ref_names', 'requires_auth'})
_REDACT_QUERY_WORDS = (
    'key', 'token', 'secret', 'password', 'passwd', 'sig', 'signature', 'auth',
    'credential',
)
_REDACT_VALUE_WORDS = (
    'key', 'token', 'secret', 'password', 'passwd', 'sig', 'signature',
    'authorization', 'auth', 'credential',
)
_REDACT_WHITESPACE = frozenset(' \t\n\r\f\v')
_REDACT_ASCII_LOWER = str.maketrans(
    'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz')


def _is_redact_space(char):
    return char in _REDACT_WHITESPACE or char.isspace()


def _is_redact_key_char(char):
    return ('a' <= char <= 'z' or 'A' <= char <= 'Z'
            or '0' <= char <= '9' or char in '_-')


def _is_redact_scheme_char(char):
    return ('a' <= char <= 'z' or 'A' <= char <= 'Z'
            or '0' <= char <= '9' or char in '+.-')


def _redact_bearer_tokens(value):
    out = []
    pos = 0
    search = 0
    lowered = value.translate(_REDACT_ASCII_LOWER)
    length = len(value)
    while True:
        found = lowered.find('bearer', search)
        if found < 0:
            out.append(value[pos:])
            break
        after = found + 6
        cursor = after
        while cursor < length and _is_redact_space(value[cursor]):
            cursor += 1
        if cursor == after or cursor >= length or value[cursor] in ',;"\'':
            out.append(value[pos:after])
            pos = after
            search = after
            continue
        end = cursor + 1
        while end < length and not _is_redact_space(value[end]) and value[end] not in ',;"\'':
            end += 1
        out.append(value[pos:found])
        out.append('Bearer [REDACTED]')
        pos = end
        search = end
    return ''.join(out)


def _redact_authorization_values(value):
    out = []
    pos = 0
    search = 0
    lowered = value.translate(_REDACT_ASCII_LOWER)
    length = len(value)
    while True:
        found = lowered.find('authorization', search)
        if found < 0:
            out.append(value[pos:])
            break
        cursor = found + 13
        while cursor < length and _is_redact_space(value[cursor]):
            cursor += 1
        if cursor >= length or value[cursor] not in '=:':
            out.append(value[pos:found + 13])
            pos = found + 13
            search = found + 13
            continue
        cursor += 1
        while cursor < length and _is_redact_space(value[cursor]):
            cursor += 1
        prefix_end = cursor
        for scheme in ('basic', 'bearer', 'token'):
            if lowered.startswith(scheme, cursor):
                scheme_end = cursor + len(scheme)
                if scheme_end < length and _is_redact_space(value[scheme_end]):
                    while scheme_end < length and _is_redact_space(value[scheme_end]):
                        scheme_end += 1
                    cursor = scheme_end
                break
        if cursor >= length or value[cursor] in ',;"\'':
            out.append(value[pos:found + 13])
            pos = found + 13
            search = found + 13
            continue
        end = cursor + 1
        while end < length and not _is_redact_space(value[end]) and value[end] not in ',;"\'':
            end += 1
        out.append(value[pos:found])
        out.append(value[found:prefix_end])
        out.append('[REDACTED]')
        pos = end
        search = end
    return ''.join(out)


def _redact_sk_tokens(value):
    out = []
    pos = 0
    search = 0
    length = len(value)
    while True:
        found = value.find('sk-', search)
        if found < 0:
            out.append(value[pos:])
            break
        end = found + 3
        while end < length and _is_redact_key_char(value[end]):
            end += 1
        if end == found + 3:
            out.append(value[pos:found + 1])
            pos = found + 1
            search = found + 1
            continue
        out.append(value[pos:found])
        out.append('[REDACTED]')
        pos = end
        search = end
    return ''.join(out)


def _redact_url_userinfo(value):
    out = []
    pos = 0
    search = 0
    length = len(value)
    while True:
        marker = value.find('://', search)
        if marker < 0:
            out.append(value[pos:])
            break
        start = marker
        while start > 0 and _is_redact_scheme_char(value[start - 1]):
            start -= 1
        while start < marker and not (
                'a' <= value[start] <= 'z' or 'A' <= value[start] <= 'Z'):
            start += 1
        if start >= marker:
            search = marker + 3
            continue
        cursor = marker + 3
        while cursor < length and value[cursor] != '@' and value[cursor] != '/':
            if _is_redact_space(value[cursor]):
                break
            cursor += 1
        if cursor < length and value[cursor] == '@' and cursor > marker + 3:
            out.append(value[pos:start])
            out.append(value[start:marker + 3])
            out.append('[REDACTED]@')
            pos = cursor + 1
            search = pos
            continue
        search = marker + 3
    return ''.join(out)


def _redact_query_values(value):
    out = []
    pos = 0
    cursor = 0
    length = len(value)
    lowered = value.translate(_REDACT_ASCII_LOWER)
    while cursor < length:
        char = value[cursor]
        if char not in '?&#':
            cursor += 1
            continue
        scan = cursor + 1
        while scan < length and value[scan] not in '=&#':
            if _is_redact_space(value[scan]):
                break
            scan += 1
        if scan >= length or value[scan] != '=':
            if scan >= length:
                break
            cursor = scan if value[scan] in '&#' else scan + 1
            continue
        key = lowered[cursor + 1:scan]
        if not any(word in key for word in _REDACT_QUERY_WORDS):
            cursor = scan + 1
            continue
        value_start = scan + 1
        if (value_start >= length or value[value_start] in '&#'
                or _is_redact_space(value[value_start])):
            cursor = scan + 1
            continue
        end = value_start
        while end < length and value[end] not in '&#' and not _is_redact_space(value[end]):
            end += 1
        out.append(value[pos:scan + 1])
        out.append('[REDACTED]')
        pos = end
        cursor = end
    out.append(value[pos:])
    return ''.join(out)


def _redact_key_values(value):
    out = []
    pos = 0
    cursor = 0
    length = len(value)
    lowered = value.translate(_REDACT_ASCII_LOWER)
    while cursor < length:
        if lowered[cursor] not in 'akctps':
            cursor += 1
            continue
        matched = False
        for word in _REDACT_VALUE_WORDS:
            if not lowered.startswith(word, cursor):
                continue
            end = cursor + len(word)
            if end < length and value[end] in '"\'':
                end += 1
            while end < length and _is_redact_space(value[end]):
                end += 1
            if end >= length or value[end] not in '=:':
                continue
            end += 1
            while end < length and _is_redact_space(value[end]):
                end += 1
            quote = None
            if end < length and value[end] in '"\'':
                quote = value[end]
                end += 1
            if end >= length:
                continue
            if quote is not None:
                if value[end] == quote:
                    continue
                stop = end
                while stop < length and value[stop] != quote:
                    stop += 1
                if stop == end:
                    continue
            else:
                if _is_redact_space(value[end]) or value[end] in ',;"\'':
                    continue
                stop = end + 1
                while (stop < length and not _is_redact_space(value[stop])
                       and value[stop] not in ',;"\''):
                    stop += 1
            out.append(value[pos:end])
            out.append('[REDACTED]')
            pos = stop
            cursor = stop
            matched = True
            break
        if matched:
            continue
        cursor += 1
    out.append(value[pos:])
    return ''.join(out)


def _redact_text(value):
    value = _redact_bearer_tokens(value)
    value = _redact_authorization_values(value)
    value = _redact_sk_tokens(value)
    value = _redact_url_userinfo(value)
    value = _redact_query_values(value)
    value = _redact_key_values(value)
    return value


def _redact_mapping_key(key):
    if isinstance(key, str) and key.strip().lower() in _REDACT_PRESERVED_KEYS:
        return False
    return isinstance(key, str) and bool(_REDACT_KEY_RE.search(key))


def redact(value):
    if isinstance(value, dict):
        return {k: '[REDACTED]' if _redact_mapping_key(k) else redact(v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v) for v in value]
    if isinstance(value, str):
        value = _redact_text(value)
    return value


def record_audit(bot='', action='', tier='read', revision='', before_hash='', after_hash='', outcome='success', error=''):
    base = Path(b.BASE)
    try:
        base_info = base.lstat()
    except FileNotFoundError:
        try:
            base.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(base, 0o700)
            base_info = base.lstat()
        except OSError:
            raise b.BridgeError('Cannot create private audit directory') from None
    except OSError:
        raise b.BridgeError('Cannot inspect private audit directory') from None
    if (stat.S_ISLNK(base_info.st_mode) or not stat.S_ISDIR(base_info.st_mode)
            or base_info.st_uid != os.getuid()):
        raise b.BridgeError('Refusing private audit directory: untrusted directory')
    if stat.S_IMODE(base_info.st_mode) & 0o022:
        try:
            os.chmod(base, 0o700)
            base_info = base.lstat()
        except OSError:
            raise b.BridgeError('Cannot secure private audit directory') from None
        if (stat.S_ISLNK(base_info.st_mode) or not stat.S_ISDIR(base_info.st_mode)
                or base_info.st_uid != os.getuid()
                or stat.S_IMODE(base_info.st_mode) & 0o022):
            raise b.BridgeError('Refusing private audit directory: untrusted directory')
    try:
        dir_fd = os.open(base, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0)
                         | getattr(os, 'O_NOFOLLOW', 0))
    except OSError:
        raise b.BridgeError('Refusing private audit directory: untrusted directory') from None
    try:
        dir_info = os.fstat(dir_fd)
        if not stat.S_ISDIR(dir_info.st_mode) or dir_info.st_uid != os.getuid():
            raise b.BridgeError('Refusing private audit directory: untrusted directory')
        try:
            os.fchmod(dir_fd, 0o700)
        except OSError:
            pass
        receipt = redact(dict(ts=now(), actor='uid:' + str(os.getuid()), bot=bot, action=action, tier=tier,
                              revision=revision, before_hash=before_hash, after_hash=after_hash, outcome=outcome, error=error))
        try:
            fd = os.open('audit.jsonl', os.O_WRONLY | os.O_CREAT | os.O_APPEND
                         | getattr(os, 'O_NOFOLLOW', 0), 0o600, dir_fd=dir_fd)
        except OSError:
            raise b.BridgeError('Cannot open audit file') from None
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
                raise b.BridgeError('Untrusted audit file')
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
            b.fcntl.flock(fd, b.fcntl.LOCK_EX)
            os.write(fd, (json.dumps(receipt) + '\n').encode())
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        os.close(dir_fd)


def govern(tier, *, scoped=False, audit_preview_failures=True):
    def decorate(func):
        signature = inspect.signature(func)
        def bot_argument(args, kwargs):
            bound = signature.bind(*args, **kwargs)
            arguments = bound.arguments
            bot = arguments.get('bot', arguments.get('bot_id', arguments.get('target_bot', '')))
            return bot.strip().lower() if isinstance(bot, str) else bot
        def check(args, kwargs):
            bot = bot_argument(args, kwargs)
            if not scoped:
                authorize(bot, tier)
            return bot
        def failure(args, kwargs, exc):
            if tier != 'read':
                if not audit_preview_failures:
                    try:
                        bound = signature.bind_partial(*args, **kwargs)
                        if bound.arguments.get('dry_run', True) is True:
                            return
                    except Exception:
                        pass
                record_audit(bot=str(bot_argument(args, kwargs)), action=func.__name__, tier=tier,
                             outcome='error', error=str(exc))
        def finish(result):
            if isinstance(result, dict):
                result['policy_active'] = policy() is not None
            return result
        if inspect.iscoroutinefunction(func):
            @functools.wraps(func)
            async def wrapped(*args, **kwargs):
                try:
                    check(args, kwargs)
                    return finish(await func(*args, **kwargs))
                except Exception as exc:
                    failure(args, kwargs, exc)
                    raise
        else:
            @functools.wraps(func)
            def wrapped(*args, **kwargs):
                try:
                    bot = check(args, kwargs)
                    result = finish(func(*args, **kwargs))
                    if tier != 'read' and result.get('code') == 'revision_conflict':
                        record_audit(bot, func.__name__, tier, revision=result.get('revision', ''), outcome='revision_conflict')
                    if func.__name__ == 'create_bot' and not result.get('dry_run'):
                        record_audit(bot, func.__name__, tier, outcome='success' if result.get('created') else 'uncertain')
                    return result
                except Exception as exc:
                    failure(args, kwargs, exc)
                    raise
        return wrapped
    return decorate


def contents(home):
    return {name: b._trusted_read_text(home / name) for name in FILES}


def revision_for(files):
    return hashlib.sha256(json.dumps(files, sort_keys=True, ensure_ascii=True).encode()).hexdigest()


def profile_revision(home):
    return revision_for(contents(home))


def snapshot(home):
    files = contents(home)
    rev = revision_for(files)
    directory = b.BASE / 'revisions' / home.name
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = directory / (rev + '.json')
    # Refresh save order when identical content is encountered again.
    b._atomic_write_text(path, json.dumps(dict(revision=rev, saved_at=now(), files=files)), 0o600)
    return rev


def conflict(home, expected):
    rev = profile_revision(home)
    if expected and expected != rev:
        return dict(code='revision_conflict', error='Profile changed; refresh the revision before retrying', revision=rev, applied=False)


def parse_config(content):
    return b._run_hermes("import json, sys\nsys.dont_write_bytecode = True\nimport hermes_yaml as yaml\np = json.load(sys.stdin)\nprint(json.dumps(yaml.safe_load(p['content']) or {}))", {'content': content or '{}'})


def config_route(config):
    model = config.get('model') or {}
    if isinstance(model, str):
        return dict(provider='', model=model, base_url='')
    return dict(provider=model.get('provider') or '', model=model.get('default', model.get('model', '')) or '', base_url=model.get('base_url') or '')


def route(home):
    return config_route(b._yaml_load(home / 'config.yaml'))


MODEL_CODE = '''import json, sys, os, re
from pathlib import Path
import hermes_yaml as yaml
p = json.load(sys.stdin)
home_path = Path(p['home'])
os.environ['HERMES_HOME'] = str(home_path)
for env_key in p.get('clear_env_keys', ()):
    os.environ.pop(env_key, None)
loaded = False
try:
    from hermes_cli.env_loader import load_hermes_dotenv
    load_hermes_dotenv(hermes_home=home_path)
    loaded = True
except (ImportError, TypeError, AttributeError):
    loaded = False
if not loaded:
    env_file = home_path / '.env'
    if env_file.is_file() and not env_file.is_symlink():
        line_re = re.compile(r'^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*=(.*)$')
        for raw in env_file.read_text(encoding='utf-8', errors='surrogateescape').splitlines():
            m = line_re.match(raw)
            if not m:
                continue
            k, v = m.group(1), m.group(2).strip()
            if k in ('HERMES_HOME', 'HERMES_MANAGED_DIR'):
                continue
            if len(v) >= 2 and v[0] == v[-1] and v[0] in ('"', "'"):
                v = v[1:-1]
            else:
                v = re.split(r'[ \t]+#', v, maxsplit=1)[0].strip()
            os.environ[k] = v
from hermes_cli.model_assignment import validated_main_model_selection, apply_main_model_assignment
cfg = yaml.safe_load(p['content']) or {}
try:
    selection = validated_main_model_selection(cfg, p['provider'], p['model'], p['base_url'])
except Exception as exc:
    print(json.dumps({
        'ok': False,
        'error_type': type(exc).__name__,
        'error': str(exc),
    }))
    raise SystemExit(0)
cfg['model'] = apply_main_model_assignment(cfg.get('model'), selection)
print(json.dumps({'ok': True, 'content': yaml.safe_dump(cfg, sort_keys=False)}))
'''


def _model_error_payload(bot_name, provider, model, error_type, error_text):
    clean = redact(str(error_text or 'Model assignment rejected').strip())
    lowered = clean.lower()
    is_auth = any(phrase in lowered for phrase in (
        'is not connected', 'no api key', 'login was found', 'not authenticated',
        'missing api key', 'credentials found',
    ))
    code = 'provider_not_authenticated' if is_auth else 'model_assignment_rejected'
    hint = (
        f'Provider "{provider}" has no usable credential in profile "{bot_name}". '
        f'Run sync_bot_provider_credentials(bot="{bot_name}", providers=["{provider}"], dry_run=False) '
        f'or authenticate via `hermes -p {bot_name} model`, then retry set_bot_model.'
        if is_auth else
        'Check that the provider, model identifier, and base_url are valid for this Hermes profile.'
    )
    return dict(
        code=code,
        error_type=str(error_type or 'ModelAssignmentRejected'),
        error=clean,
        provider=provider,
        model=model,
        hint=hint,
    )


def validate_route(provider, model, base_url):
    if not all(isinstance(x, str) for x in (provider, model, base_url)) or not provider.strip() or not model.strip():
        raise b.BridgeError('provider and model are required')
    b._validate_profile_fields(None, None, None, model)
    if any(c in provider + base_url for c in '\r\n\x00'):
        raise b.BridgeError('Invalid model route')


def prepare_model(home, provider, model, base_url):
    validate_route(provider, model, base_url)
    # Tests stub this boundary; native validation errors always fail closed.
    clear_env_keys = sorted({
        key
        for group in (b.wave5.PROVIDER_ENV_KEYS, b.wave5.PROVIDER_OPTIONAL_ENV_KEYS)
        for keys in group.values()
        for key in keys
    })
    res = b._run_hermes(MODEL_CODE, dict(home=str(home), content=b._trusted_read_text(home / 'config.yaml') or '{}',
                                         provider=provider, model=model, base_url=base_url,
                                         clear_env_keys=clear_env_keys))
    if isinstance(res, dict) and res.get('ok') is False:
        details = _model_error_payload(home.name, provider, model, res.get('error_type'), res.get('error'))
        exc = b.BridgeError(f"{details['error_type']}: {details['error']}")
        exc.structured = details
        raise exc
    return res['content']


def cron_home(home):
    path = home / 'cron'
    try:
        info = path.lstat()
    except FileNotFoundError:
        return path
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
        raise b.BridgeError('Untrusted cron directory')
    return path


MAX_JOBS_FILE_BYTES = 8 * 1024 * 1024


def jobs_raw(home):
    path = cron_home(home) / 'jobs.json'
    if path.is_symlink():
        raise b.BridgeError('Refusing jobs.json: untrusted file')
    raw = b._trusted_read_text(path, max_bytes=MAX_JOBS_FILE_BYTES)
    try:
        data = json.loads(raw) if raw else []
    except (ValueError, TypeError, RecursionError, OverflowError):
        raise b.BridgeError('Invalid jobs file') from None
    rows = data.get('jobs', []) if isinstance(data, dict) else data
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise b.BridgeError('Invalid jobs file')
    return rows


def affected(home):
    return [dict(id=j.get('id'), name=j.get('name'), enabled=j.get('enabled', True)) for j in jobs_raw(home) if not j.get('model')]


def set_bot_model(
    bot: str,
    provider: str,
    model: str,
    base_url: str = '',
    expected_revision: str = '',
    dry_run: bool = True,
    reasoning_effort: str | None = None,
    service_tier: str | None = None,
) -> dict:
    """Preview or apply a validated provider/model route with optimistic concurrency."""
    name, home = b._profile_home(bot)
    validate_route(provider, model, base_url)
    validated_reasoning = b._validate_reasoning_effort(reasoning_effort)
    validated_tier = b._validate_service_tier(service_tier)
    if not model_allowed(name, provider, model):
        raise b.BridgeError('Policy denies this provider/model')
    mismatch = conflict(home, expected_revision)
    if mismatch:
        return mismatch
    before = route(home)
    rev = profile_revision(home)
    after = dict(provider=provider, model=model, base_url=base_url)
    result = dict(
        bot=name,
        before=before,
        after=after,
        requested_provider=provider,
        requested_model=model,
        actual_model=None,
        revision=rev,
        affected_jobs=affected(home),
        applied=False,
    )
    if validated_reasoning is not None or validated_tier is not None:
        result['requested_reasoning_effort'] = validated_reasoning
        result['requested_service_tier'] = validated_tier
        result['gateway_supported'] = dict(
            reasoning_effort='config_persisted' if validated_reasoning is not None else 'unchanged',
            service_tier='config_persisted' if validated_tier is not None else 'unchanged',
        )
    # Preview avoids native credential/catalog validation, which may refresh credentials.
    if dry_run:
        return result
    with b._profile_write_lock(home):
        mismatch = conflict(home, expected_revision or rev)
        if mismatch:
            return mismatch
        try:
            content = prepare_model(home, provider, model, base_url)
        except b.BridgeError as exc:
            details = getattr(exc, 'structured', None)
            if isinstance(details, dict):
                record_audit(name, 'set_bot_model', 'operate', rev, outcome='error', error=details['error'])
                return dict(result, **details)
            raise
        effective = config_route(parse_config(content))
        if not model_allowed(name, effective['provider'], effective['model']):
            raise b.BridgeError('Policy denies the validated provider/model')
        mismatch = conflict(home, expected_revision or rev)
        if mismatch:
            return mismatch
        result['after'] = effective
        previous = snapshot(home)
        b._atomic_write_text(home / 'config.yaml', content, 0o600)
        if validated_reasoning is not None or validated_tier is not None:
            b._apply_model_options(home, validated_reasoning, validated_tier)
            _, eff_reasoning, eff_tier = b._profile_display_meta(home, name)
            result['effective_reasoning_effort'] = eff_reasoning
            result['effective_service_tier'] = eff_tier
        final_route = route(home)
        result.update(
            applied=True,
            after=final_route,
            actual_model=final_route.get('model'),
            actual_provider=final_route.get('provider'),
            previous_revision=previous,
            revision=profile_revision(home),
        )
        record_audit(name, 'set_bot_model', 'operate', result['revision'], previous, result['revision'])
    return result


def rollback_bot_profile(bot: str, target_revision: str = '', expected_revision: str = '', dry_run: bool = True) -> dict:
    """Restore a saved profile snapshot, retaining the current state in history."""
    name, home = b._profile_home(bot)
    directory = b.BASE / 'revisions' / name
    if target_revision and not re.fullmatch(r'[a-f0-9]{64}', target_revision):
        raise b.BridgeError('Invalid revision')
    paths = sorted(directory.glob('*.json'), key=lambda p: p.stat().st_mtime_ns) if directory.exists() else []
    path = directory / (target_revision + '.json') if target_revision else (paths[-1] if paths else None)
    if path is None or not path.exists():
        raise b.BridgeError('Saved revision not found')
    saved = json.loads(b._trusted_read_text(path, False))
    files = saved.get('files', {})
    if set(files) != set(FILES) or revision_for(files) != saved.get('revision') or path.stem != saved['revision']:
        raise b.BridgeError('Invalid revision snapshot')
    if policy() is not None:
        restored = config_route(parse_config(files['config.yaml']))
        if not model_allowed(name, restored['provider'], restored['model']):
            raise b.BridgeError('Policy denies the saved provider/model')
    mismatch = conflict(home, expected_revision)
    if mismatch:
        return mismatch
    rev = profile_revision(home)
    result = dict(bot=name, revision=rev, target_revision=saved['revision'], before=redact(contents(home)), after=redact(files), applied=False)
    if dry_run:
        return result
    with b._profile_write_lock(home):
        mismatch = conflict(home, expected_revision or rev)
        if mismatch:
            return mismatch
        previous = snapshot(home)
        for filename, content in files.items():
            # Validate all destinations before writing any file.
            b._trusted_read_text(home / filename)
        for filename, content in files.items():
            if content is None:
                (home / filename).unlink(missing_ok=True)
            else:
                b._atomic_write_text(home / filename, content, 0o600)
        result.update(applied=True, previous_revision=previous, revision=profile_revision(home))
        record_audit(name, 'rollback_bot_profile', 'operate', result['revision'], previous, result['revision'])
    return result


def get_audit_log(bot: str = '', limit: int = 50) -> dict:
    """Read redacted receipts, restricted to the permitted bot scope."""
    if not isinstance(limit, int) or not 1 <= limit <= 1000:
        raise b.BridgeError('limit must be between 1 and 1000')
    p = policy()
    raw = b._trusted_read_text(b.BASE / 'audit.jsonl') or ''
    rows = []
    for line in raw.splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if bot and row.get('bot') != bot:
            continue
        if p and row.get('bot') not in p['allowed_bots'] and not (not bot and row.get('bot') == '' and 'read' in scope(p, 'allowed_tiers', '', [])):
            continue
        if p:
            try:
                authorize(row.get('bot', ''), 'read')
            except b.BridgeError:
                continue
        rows.append(redact(row))
    return dict(receipts=rows[-limit:], count=len(rows[-limit:]))


async def list_bot_models(bot: str, refresh: bool = False, provider: str = '', query: str = '',
                          available_only: bool = False, limit: int = 0) -> dict:
    """Read and filter profile-scoped model options using existing credentials only."""
    if not isinstance(provider, str) or not isinstance(query, str) or type(available_only) is not bool:
        raise b.BridgeError('Invalid model filter')
    if type(limit) is not int or not 0 <= limit <= 500:
        raise b.BridgeError('limit must be an integer from 0 to 500')
    provider_filter, query = provider.casefold(), query.casefold()
    name, home = b._profile_home(bot)
    configured = route(home)
    key = b._existing_key(home)
    auth = 'configured' if b._usable_key(key) else ('invalid' if key else 'missing')
    provider_auth = b.wave5.profile_provider_auth(home)
    result = dict(bot=name, **configured, current=configured, revision=profile_revision(home),
                  credential_state=auth, api_credential_state=auth,
                  profile_authenticated_providers=provider_auth['authenticated_providers'],
                  auth_json_present=provider_auth['auth_json_present'],
                  observed_at=now(), availability='unknown', authenticated_availability='unknown',
                  models=[], total_matched=0, truncated=False)
    if auth != 'configured':
        return result
    options = await b._api(name, 'GET', '/api/model/options', params={'refresh': str(bool(refresh)).lower()})
    if options.get('error'):
        result['error'] = redact(options['error'])
        return result
    rows = options.get('models', options.get('options', []))
    rows = list(rows) if isinstance(rows, list) else []
    for provider_row in options.get('providers', []):
        provider_id = provider_row.get('provider', provider_row.get('id', provider_row.get('slug', '')))
        unavailable = set(provider_row.get('unavailable_models') or ())
        for model_id in provider_row.get('models', []):
            item = dict(model_id) if isinstance(model_id, dict) else {'model': model_id}
            item.setdefault('provider', provider_id)
            item['available'] = bool(provider_row.get('authenticated', False))
            item['unavailable'] = item.get('model', item.get('id')) in unavailable
            for hint in ('capabilities', 'pricing'):
                hints = provider_row.get(hint, {})
                if isinstance(hints, dict):
                    value = hints.get(item.get('model', item.get('id')))
                    if value is not None:
                        item.setdefault(hint, value)
            rows.append(item)
    for item in rows:
        if not isinstance(item, dict):
            continue
        provider = item.get('provider', '')
        model = item.get('model', item.get('id', ''))
        if isinstance(provider, str) and isinstance(model, str) and model_allowed(name, provider, model):
            entry = {k: item[k] for k in ('capabilities', 'pricing', 'context_length', 'name') if k in item}
            catalog_avail = 'unavailable' if item.get('unavailable') else ('available' if item.get('available', True) else 'configured_only')
            prof_auth = b.wave5.provider_authenticated_in_profile(provider, provider_auth)
            ready = catalog_avail == 'available' and prof_auth is not False
            entry.update(
                provider=provider,
                model=model,
                availability=catalog_avail,
                catalog_availability=catalog_avail,
                profile_authenticated=prof_auth,
                ready_for_profile=ready,
            )
            result['models'].append(entry)
    result['availability'] = 'available' if any(x['availability'] == 'available' for x in result['models']) else 'configured_only'
    if any(x['ready_for_profile'] for x in result['models']):
        result['authenticated_availability'] = 'available'
    elif result['availability'] == 'available':
        result['authenticated_availability'] = 'unauthenticated_in_profile'
    else:
        result['authenticated_availability'] = 'configured_only'
    matched = [entry for entry in result['models']
               if (not provider_filter or entry['provider'].casefold() == provider_filter)
               and (not available_only or entry['ready_for_profile'])
               and (not query or any(query in str(entry.get(field, '')).casefold()
                                     for field in ('provider', 'model', 'name')))]
    result['models'] = matched[:limit] if limit else matched
    result['total_matched'] = len(matched)
    result['truncated'] = len(matched) > len(result['models'])
    return result


def epoch(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        try:
            return datetime.fromisoformat(value.replace('Z', '+00:00')).timestamp()
        except (ValueError, TypeError, AttributeError):
            return None


def gateway_state():
    try:
        state = json.loads(b._trusted_read_text(b.GATEWAY_STATE, False))
        return state if isinstance(state, dict) else {}
    except (b.BridgeError, OSError, ValueError):
        return {}


def get_gateway_health(stale_after_seconds: int = 120) -> dict:
    """Report gateway liveness from current PID and heartbeat evidence."""
    if stale_after_seconds < 1:
        raise b.BridgeError('stale_after_seconds must be positive')
    state = gateway_state()
    heartbeat = state
    for field in ('platforms', 'api_server', 'metrics', 'last_heartbeat'):
        heartbeat = heartbeat.get(field) if isinstance(heartbeat, dict) else None
    stamp = epoch(heartbeat)
    age = datetime.now(timezone.utc).timestamp() - stamp if stamp is not None else None
    pid = state.get('pid')
    alive = isinstance(pid, int) and pid > 0 and Path('/proc', str(pid)).is_dir()
    fresh = age is not None and -5 <= age <= stale_after_seconds
    channel = state.get('update_channel')
    config_path = b.HOME / '.hermes' / 'config.yaml'
    if channel is None and config_path.is_file():
        try:
            cfg = b._yaml_load(config_path)
            update = cfg.get('update', {})
            install_id = hashlib.sha256(str(b.HERMES_AGENT.resolve()).encode()).hexdigest()[:16]
            installs = update.get('installs', {}) if isinstance(update, dict) else {}
            record = installs.get(install_id, {}) if isinstance(installs, dict) else {}
            channel = record.get('channel') if isinstance(record, dict) else None
        except (b.BridgeError, OSError, ValueError):
            pass
    def visible(names):
        if not isinstance(names, (list, dict)):
            return []
        result = []
        for name in names:
            try:
                authorize(name, 'read')
            except b.BridgeError:
                continue
            result.append(name)
        return result
    return dict(status='healthy' if state and alive and fresh else 'unknown', pid=pid, pid_alive=alive,
                code_version=state.get('code_version'), code_sha=state.get('code_sha'), updated_at=state.get('updated_at'),
                served_profiles=visible(state.get('served_profiles', [])), parked_profiles=visible(state.get('parked_profiles', [])),
                heartbeat_age_seconds=age, heartbeat_fresh=fresh, gateway_reachable=None,
                update_channel=channel, hub_sha=hub_sha(), observed_at=now(), sources=['gateway_state.json', '/proc'])


def get_bot_status(bot: str, stale_after_seconds: int = 120) -> dict:
    """Return profile and live gateway evidence without provisioning credentials."""
    name, home = b._profile_home(bot)
    health = get_gateway_health(stale_after_seconds)
    try:
        key = b._existing_key(home)
        auth = 'configured' if b._usable_key(key) else ('invalid' if key else 'missing')
    except (b.BridgeError, OSError):
        auth = 'unknown'
    state = gateway_state()
    served = name in state['served_profiles'] if isinstance(state.get('served_profiles'), list) else None
    parked_names = state.get('parked_profiles')
    parked = (isinstance(parked_names, (list, dict)) and name in parked_names) or (home / 'gateway.parked').exists()
    try:
        configured = route(home)
    except b.BridgeError:
        configured = dict(provider=None, model=None, base_url=None)
    try:
        provider_auth = b.wave5.profile_provider_auth(home)
        prov_authenticated = (
            b.wave5.provider_authenticated_in_profile(configured['provider'], provider_auth)
            if configured.get('provider') else False
        )
    except (b.BridgeError, OSError):
        prov_authenticated = 'unknown'
    inference_ready = bool(
        served and not parked and auth == 'configured'
        and configured.get('provider') and configured.get('model')
        and prov_authenticated is not False
    )
    return dict(bot=name, discovered=True, trusted=True, served=served, parked=parked,
                credential_state=auth, api_credential_state=auth,
                provider_authenticated=prov_authenticated, inference_ready=inference_ready,
                **configured, gateway_reachable=health['gateway_reachable'], heartbeat_fresh=health['heartbeat_fresh'],
                admission='unknown', status='unknown' if health['status'] == 'unknown' else ('healthy' if served and not parked and auth == 'configured' else 'degraded'),
                observed_at=now(), sources={'gateway': 'gateway_state.json and /proc', 'profile': 'local profile configuration'},
                note='Gateway status reflects liveness and Bot Hub API key only; check provider_authenticated and inference_ready (or test_bot_inference) for model readiness.')


def ledger(home, filename, table, max_rows=None):
    if max_rows is not None and (type(max_rows) is not int or max_rows < 1):
        raise b.BridgeError('Invalid ledger row limit')
    path = cron_home(home) / filename
    if path.is_symlink():
        raise b.BridgeError(f'Refusing {filename}: untrusted file')
    if not path.exists():
        return []
    # Reuse the audited SQLite opener, including ownership, WAL sidecar and inode checks.
    with b._read_sqlite(path, allow_closed_wal=True) as db:
        try:
            query = 'SELECT * FROM ' + table
            params = ()
            if max_rows is not None:
                query += ' LIMIT ?'
                params = (max_rows,)
            return [dict(row) for row in db.execute(query, params)]
        except sqlite3.Error:
            return []


def list_bot_jobs(bot: str) -> dict:
    """Read schedules and separate execution and delivery evidence without scheduler writes."""
    name, home = b._profile_home(bot)
    configured = route(home)
    executions = ledger(home, 'executions.db', 'executions')
    deliveries = ledger(home, 'deliveries.db', 'deliveries')
    tombstones = ledger(home, 'deliveries.db', 'delivery_tombstones')
    rows = []
    for job in jobs_raw(home):
        jid = job.get('id')
        history = sorted([e for e in executions if e.get('job_id') == jid], key=lambda e: str(e.get('claimed_at', '')))
        latest = history[-1] if history else {}
        receipt = next((d for d in deliveries + tombstones if d.get('execution_id') == latest.get('id')), {}) if latest else {}
        delivery = receipt.get('status', receipt.get('terminal_status', 'unverified' if latest else 'unknown'))
        delivery = 'pending' if delivery == 'delivering' else delivery
        if delivery not in ('delivered', 'failed', 'unverified', 'pending', 'unknown'):
            delivery = 'unknown'
        if not receipt and job.get('last_delivery_error'):
            delivery = 'unverified' if job.get('last_delivery_unverified') else 'failed'
        next_time = epoch(job.get('next_run_at'))
        missed = bool(job.get('enabled', True) and next_time is not None and next_time < datetime.now(timezone.utc).timestamp())
        row = {key: job.get(key) for key in ('id', 'name', 'state', 'schedule', 'schedule_display', 'timezone', 'next_run_at', 'last_run_at', 'deliver')}
        if not row['schedule_display']:
            schedule = row['schedule']
            row['schedule_display'] = next((schedule[k] for k in ('display', 'value', 'expr', 'run_at') if schedule.get(k)), '') if isinstance(schedule, dict) else schedule
        row['state'] = row['state'] or ('scheduled' if job.get('enabled', True) else 'paused')
        pin = job.get('model')
        row.update(enabled=job.get('enabled', True), missed=missed, missed_runs=1 if missed else 0,
                   last_successful_execution_at=next((e.get('finished_at') for e in reversed(history) if e.get('status') == 'completed'), None),
                   execution_status=latest.get('status', 'unknown'), delivery_status=delivery,
                   last_delivery_error=redact(receipt.get('error') or job.get('last_delivery_error')), effective_model=dict(provider=job.get('provider') or '', model=pin, base_url=job.get('base_url') or '') if pin else configured, model_source='job_pin' if pin else 'bot_default')
        rows.append(row)
    markers = {}
    for marker in ('ticker_heartbeat', 'ticker_last_success'):
        markers[marker] = b._trusted_read_text(home / 'cron' / marker)
    return dict(bot=name, jobs=rows, observed_at=now(), **markers)


def get_job_delivery(bot: str, job_id: str) -> dict:
    """Read the latest execution and delivery disposition for a job."""
    result = list_bot_jobs(bot)
    row = next((row for row in result['jobs'] if row['id'] == job_id), None)
    return dict(bot=bot, job=row, observed_at=result['observed_at'], **({} if row else {'code': 'job_not_found'}))
