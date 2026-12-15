"""Review-only audit of loaded profile context and skills.

Private instruction contents, task text, and secrets are never returned. The
tool only reads owned, non-symlinked regular profile files with bounded sizes
and never changes skills, profiles, or audit state.
"""
import hashlib
import hmac
import json
import math
import os
import re
import stat
from contextlib import contextmanager

import wave1 as w
import wave6

b = None

MAX_TASK_CHARS = 2000
MAX_CONFIG_FILE_BYTES = 1024 * 1024
MAX_CONTEXT_FILE_BYTES = 2 * 1024 * 1024
MAX_SKILL_FILE_BYTES = 2 * 1024 * 1024
MAX_AUX_FILE_BYTES = 2 * 1024 * 1024
MAX_AUX_FILES = 200
MAX_AUX_ENTRIES = 1000
MAX_SKILLS_WALK = 2000
MAX_SKILLS_TOTAL_BYTES = 16 * 1024 * 1024
MAX_ITEMS = 20
MAX_LINES_PER_SOURCE = 2000
MAX_LINES_TOTAL = 20000
MAX_DESCRIPTION_CHARS = 65536
MAX_LIST_ITEMS = 100
MAX_LIST_ITEM_CHARS = 200
MAX_SEARCH_CHARS = 65536
MAX_FRONTMATTER_FIELDS = 256
MAX_FRONTMATTER_VALUES = 1000
DEFAULT_INDEX_DESC_LIMIT = 200
MIN_INDEX_DESC_LIMIT = 60
MAX_INDEX_DESC_LIMIT = 1024
# Private instruction lines are hashed with a per-process secret so the
# published identifiers cannot be used as an offline dictionary of the text.
_HASH_KEY = os.urandom(32)
VERSION_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._+-]{0,31}\Z')
FRONTMATTER_KEY_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z')
SENSITIVE_KEY_RE = re.compile(
    r'(?:^|[_-])(?:api[_-]?key|key|token|secret|password|passwd|credential|'
    r'authorization|bearer|auth)(?:$|[_-])', re.I)
REQUIRED_GUIDANCE_RE = re.compile(
    r"\b(?:must|required?|requires?|mandatory|always|never|do\s+not|dont|shall|"
    r"ensure|ensures?|verify|verified|test|tests|testing|check|checks|checking|"
    r"security|safety)\b")
STOPWORDS = frozenset({
    'the', 'and', 'for', 'with', 'that', 'this', 'from', 'into', 'your', 'you',
    'are', 'was', 'were', 'will', 'would', 'could', 'should', 'can', 'may',
    'might', 'have', 'has', 'had', 'not', 'but', 'all', 'any', 'use', 'using',
    'when', 'then', 'than', 'them', 'they', 'their', 'there', 'here', 'about',
    'before', 'after', 'please', 'need', 'needs', 'want', 'wants', 'make',
    'sure', 'only', 'also', 'very', 'just', 'more', 'most', 'some', 'such',
    'each', 'other', 'over', 'under', 'again', 'once', 'does', 'did', 'doing',
    'done', 'been', 'being', 'its', 'our', 'out', 'off', 'per', 'via', 'while',
    'what', 'which', 'who', 'how', 'why', 'where', 'without', 'within', 'upon',
})
POLARITY_PREFIXES = (
    ('negative', 'must not '),
    ('negative', 'should not '),
    ('negative', 'do not '),
    ('negative', 'dont '),
    ('negative', 'never '),
    ('negative', 'refrain from '),
    ('negative', 'prohibit '),
    ('negative', 'forbid '),
    ('negative', 'avoid '),
    ('positive', 'make sure '),
    ('positive', 'required to '),
    ('positive', 'always '),
    ('positive', 'shall '),
    ('positive', 'should '),
    ('positive', 'ensure '),
    ('positive', 'require '),
    ('positive', 'required '),
    ('positive', 'must '),
)
NOTE = (
    'Review-only context audit. Private instruction contents and secrets are never returned; '
    'no skills or profile files were changed.'
)


def _utf8_bytes(value):
    """Encode text deterministically, tolerating lone surrogates."""
    try:
        return value.encode('utf-8', 'surrogateescape')
    except UnicodeEncodeError:
        chunks = []
        for char in value:
            try:
                chunks.append(char.encode('utf-8', 'surrogateescape'))
            except UnicodeEncodeError:
                chunks.append(char.encode('utf-8', 'surrogatepass'))
        return b''.join(chunks)


def _sha256_text(value):
    return hashlib.sha256(_utf8_bytes(value)).hexdigest()


def _opaque_digest(value):
    return hmac.new(_HASH_KEY, _utf8_bytes(value), hashlib.sha256).hexdigest()


def _opaque_short(value):
    return _opaque_digest(value)[:16]


def _tokens_for_chars(chars):
    return int(math.ceil(chars / 4.0)) if chars > 0 else 0


def _token_estimate(text):
    return _tokens_for_chars(len(text))


def _bounded_label(value, limit=160):
    if not isinstance(value, str):
        value = '' if value is None else str(value)
    value = value[:max(limit * 4, 1024)]
    value = ''.join(ch if ch.isprintable() else ' ' for ch in value)
    value = ' '.join(value.split())
    value = w.redact(value)
    value = ''.join(ch if ch.isprintable() else ' ' for ch in value)
    value = ' '.join(value.split())
    return value[:limit]


def _row_provenance():
    return {
        'size_bytes': 'measured',
        'estimated_tokens': 'estimated',
        'token_estimate_method': 'chars/4',
    }


@contextmanager
def _trusted_directory(root, *parts):
    """Open a pinned directory and reject one another user can modify."""
    with wave6.directory(root, *parts) as parent:
        if parent is not None:
            info = os.fstat(int(parent.name))
            if stat.S_IMODE(info.st_mode) & 0o002:
                raise b.BridgeError('Refusing untrusted profile directory')
        yield parent


def _read_trusted_text(parent, filename, max_bytes):
    """Read one owned, single-link regular file below a pinned directory."""
    if parent is None:
        return None
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    try:
        fd = os.open(parent / filename, flags)
    except FileNotFoundError:
        return None
    except OSError:
        raise b.BridgeError('Cannot open trusted profile file') from None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) & 0o002):
            raise b.BridgeError('Refusing untrusted profile file')
        if info.st_size > max_bytes:
            raise b.BridgeError('Profile file is too large')
        chunks = []
        total = 0
        while True:
            data = os.read(fd, 65536)
            if not data:
                break
            total += len(data)
            if total > max_bytes:
                raise b.BridgeError('Profile file is too large')
            chunks.append(data)
    finally:
        os.close(fd)
    return b''.join(chunks).decode('utf-8', 'surrogateescape')


def _parse_profile_config(content):
    """Parse profile config, preferring the in-process JSON subset."""
    text = content or '{}'
    try:
        try:
            config = json.loads(text)
        except ValueError:
            config = w.parse_config(text)
    except Exception:
        # Parser errors can quote the private config; keep them opaque.
        raise b.BridgeError('Cannot read profile config') from None
    if config is None:
        config = {}
    if not isinstance(config, dict):
        raise b.BridgeError('Invalid profile config')
    return config


def _config_strings(value, depth=0):
    if depth > 4:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        out = []
        for item in value[:1000]:
            if isinstance(item, str):
                out.append(item)
            elif isinstance(item, (list, dict)):
                out.extend(_config_strings(item, depth + 1))
        return out
    if isinstance(value, dict):
        out = []
        for item in list(value.values())[:1000]:
            out.extend(_config_strings(item, depth + 1))
        return out
    return []


def _matches_config(values, candidates):
    wanted = set(candidates)
    for raw in values:
        if not isinstance(raw, str):
            continue
        value = raw.strip().casefold()
        if value and value in wanted:
            return True
    return False


def _index_description_limit(skills_cfg):
    raw = skills_cfg.get('index_desc_limit')
    value = None
    if type(raw) is int:
        value = raw
    elif isinstance(raw, str) and raw.strip().isdigit():
        try:
            value = int(raw.strip())
        except ValueError:
            value = None
    if value is None:
        value = DEFAULT_INDEX_DESC_LIMIT
    return max(MIN_INDEX_DESC_LIMIT, min(MAX_INDEX_DESC_LIMIT, value))


def _extract_terms(text):
    if not isinstance(text, str) or not text:
        return set()
    terms = set()
    for token in re.findall(r'[a-z0-9]+', text.lower()):
        if len(token) >= 3 and token not in STOPWORDS:
            terms.add(token)
    return terms


def _strip_yaml_comment(value):
    quote = None
    for index, char in enumerate(value):
        if quote:
            if char == quote:
                quote = None
        elif char in ('"', "'"):
            quote = char
        elif char == '#' and (index == 0 or value[index - 1].isspace()):
            return value[:index].rstrip()
    return value


def _parse_frontmatter(content):
    """Return (fields, body) for simple safe YAML-like frontmatter."""
    lines = content.splitlines()
    body = content
    fields = {}
    if lines and lines[0].strip() == '---':
        end = next((idx for idx in range(1, len(lines)) if lines[idx].strip() == '---'), None)
        if end is not None:
            body = '\n'.join(lines[end + 1:])
            current = None
            for raw in lines[1:end]:
                if not raw.strip():
                    continue
                match = None
                if not raw.startswith((' ', '\t')):
                    match = FRONTMATTER_KEY_RE.fullmatch(raw.split(':', 1)[0].strip())
                if match and ':' in raw:
                    key = raw.split(':', 1)[0].strip().lower()
                    if key not in fields:
                        if len(fields) >= MAX_FRONTMATTER_FIELDS:
                            current = None
                            continue
                        fields[key] = []
                    current = key
                    value = _strip_yaml_comment(raw.split(':', 1)[1].strip())
                    if (value and not re.fullmatch(r'[|>][+-]?', value)
                            and len(fields[current]) < MAX_FRONTMATTER_VALUES):
                        fields[current].append(value)
                elif current is not None and (
                        raw.startswith((' ', '\t')) or raw.lstrip().startswith('- ')):
                    stripped = _strip_yaml_comment(raw.strip())
                    if stripped and len(fields[current]) < MAX_FRONTMATTER_VALUES:
                        fields[current].append(stripped)
                elif raw.strip():
                    current = None
    return fields, body


def _clean_scalar(parts):
    value = ' '.join(' '.join(part for part in parts if isinstance(part, str)).split())
    if len(value) >= 2 and value[0] in ('"', "'") and value[-1] == value[0]:
        value = value[1:-1].strip()
    return value


def _iter_inline_list(value):
    current = []
    quote = None
    for ch in value:
        if quote:
            current.append(ch)
            if ch == quote:
                quote = None
        elif ch in ('"', "'"):
            quote = ch
            current.append(ch)
        elif ch == ',':
            yield ''.join(current)
            current = []
        else:
            current.append(ch)
    if current or value.endswith(','):
        yield ''.join(current)


def _split_inline_list(value):
    return list(_iter_inline_list(value))


def _parse_list_field(parts):
    values = []
    for part in parts:
        if not isinstance(part, str):
            continue
        item = part.strip()
        if item.startswith('- '):
            item = item[2:].strip()
        elif item == '-':
            continue
        if item.startswith('[') and item.endswith(']'):
            pieces = _iter_inline_list(item[1:-1])
        else:
            pieces = _iter_inline_list(item)
        for piece in pieces:
            value = piece.strip()[:MAX_LIST_ITEM_CHARS]
            if len(value) >= 2 and value[0] in ('"', "'") and value[-1] == value[0]:
                value = value[1:-1].strip()
            if value:
                values.append(value)
            if len(values) >= MAX_LIST_ITEMS:
                return values
    return values


def _parse_skill_metadata(content):
    fields, body = _parse_frontmatter(content)
    raw_name = _clean_scalar(fields.get('name', []))
    display_name = _bounded_label(raw_name, 120) if raw_name else ''
    if not display_name:
        heading = next(
            (re.sub(r'^#{1,6}\s+', '', line).strip()
             for line in body.splitlines() if re.match(r'^#{1,6}\s+', line)),
            '')
        display_name = _bounded_label(heading, 120)
    description = _clean_scalar(fields.get('description', []))[:MAX_DESCRIPTION_CHARS]
    keywords = _parse_list_field(fields.get('keywords', []))
    tags = _parse_list_field(fields.get('tags', []))
    raw_version = _clean_scalar(fields.get('version', []))
    if raw_version and VERSION_RE.fullmatch(raw_version) and w.redact(raw_version) == raw_version:
        version = raw_version
        version_source = 'frontmatter'
    else:
        version = 'unknown'
        version_source = 'unavailable'
    always_load = wave6.boolish(_clean_scalar(fields.get('always_load', [])), False) is True
    keys = []
    for key in sorted(fields):
        if SENSITIVE_KEY_RE.search(key):
            continue
        cleaned = _bounded_label(key, 64)
        if cleaned and cleaned not in keys:
            keys.append(cleaned)
        if len(keys) >= 64:
            break
    return {
        'raw_name': raw_name,
        'name': display_name,
        'description': description,
        'keywords': keywords,
        'tags': tags,
        'version': version,
        'version_source': version_source,
        'always_load': always_load,
        'frontmatter_keys': keys,
        'body': body,
    }


def _normalize_guidance(line):
    text = line.strip()
    text = re.sub(r'^(?:[-*+]\s+|\d{1,3}[.)]\s+)', '', text)
    text = text.replace('`', '')
    text = text.lower()
    text = text.replace("'", '').replace('\u2019', '')
    text = re.sub(r'[^\w\s]', ' ', text)
    return re.sub(r'\s+', ' ', text).strip()


def _polarity_and_core(normalized):
    for polarity, prefix in POLARITY_PREFIXES:
        if normalized.startswith(prefix):
            return polarity, normalized[len(prefix):].strip()
    return 'neutral', normalized


def _instruction_lines(text, limit=None):
    """Extract ordered guidance lines without retaining raw text in output."""
    lines = []
    if limit is None:
        limit = MAX_LINES_PER_SOURCE
    if not isinstance(text, str):
        return lines
    # Skip YAML frontmatter when present.
    source_lines = text.splitlines()
    if source_lines and source_lines[0].strip() == '---':
        end = next((idx for idx in range(1, len(source_lines))
                    if source_lines[idx].strip() == '---'), None)
        if end is not None:
            source_lines = source_lines[end + 1:]
    in_fence = False
    for raw in source_lines:
        stripped = raw.strip()
        if stripped.startswith(('```', '~~~')):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if not stripped or re.match(r'^#{1,6}(?:\s|$)', stripped):
            continue
        normalized = _normalize_guidance(raw)
        if len(normalized) < 24:
            continue
        polarity, core = _polarity_and_core(normalized)
        required = bool(REQUIRED_GUIDANCE_RE.search(normalized))
        lines.append({
            'line_hash': _opaque_short(normalized),
            'core': core,
            'polarity': polarity,
            'required': required,
            'raw_bytes': len(_utf8_bytes(stripped)),
            'raw_chars': len(stripped),
        })
        if len(lines) >= limit:
            break
    return lines


def _read_auxiliary(root):
    rows = []
    groups_present = {}
    for group in ('hooks', 'plans'):
        present = False
        try:
            with _trusted_directory(int(root.name), group) as parent:
                if parent is not None:
                    present = True
                    names = sorted(os.listdir(parent))
                    if len(names) > MAX_AUX_ENTRIES:
                        raise b.BridgeError(
                            'Too many auxiliary context files to inspect safely')
                    for filename in names:
                        if len(rows) >= MAX_AUX_FILES:
                            break
                        if filename.lower() == 'auth.json' or filename.lower().startswith('.env'):
                            continue
                        try:
                            info = (parent / filename).lstat()
                        except FileNotFoundError:
                            continue
                        except OSError:
                            raise b.BridgeError('Cannot inspect trusted profile file') from None
                        if stat.S_ISLNK(info.st_mode):
                            raise b.BridgeError('Refusing untrusted profile file')
                        if not stat.S_ISREG(info.st_mode):
                            continue
                        content = _read_trusted_text(parent, filename, MAX_AUX_FILE_BYTES)
                        if content is None:
                            continue
                        size_bytes = len(_utf8_bytes(content))
                        tokens = _token_estimate(content)
                        rows.append({
                            'id': f'{group}/' + _bounded_label(filename, 120),
                            'name': _bounded_label(filename, 120),
                            'kind': 'auxiliary',
                            'group': group,
                            'present': True,
                            'loaded': False,
                            'selection_reasons': ['auxiliary_context_file'],
                            'size_bytes': size_bytes,
                            'estimated_tokens': tokens,
                            'digest': _sha256_text(content),
                            'provenance': _row_provenance(),
                        })
        except b.BridgeError:
            raise
        except (ValueError, OSError):
            raise b.BridgeError('Cannot inspect trusted auxiliary context') from None
        groups_present[group] = present
    return rows, groups_present


def _context_source_row(source_id, name, kind, content, loaded, reason):
    if content is None:
        return {
            'id': source_id,
            'name': name,
            'kind': kind,
            'present': False,
            'loaded': False,
            'selection_reasons': [],
            'size_bytes': 0,
            'estimated_tokens': 0,
            'digest': None,
            'provenance': _row_provenance(),
        }
    size_bytes = len(_utf8_bytes(content))
    return {
        'id': source_id,
        'name': name,
        'kind': kind,
        'present': True,
        'loaded': bool(loaded),
        'selection_reasons': [reason],
        'size_bytes': size_bytes,
        'estimated_tokens': _token_estimate(content),
        'digest': _sha256_text(content),
        'provenance': _row_provenance(),
    }


def _discover_skills(home):
    """Safely collect one- and two-level skill documents in sorted order."""
    rows = []
    seen = 0
    used_bytes = 0
    with _trusted_directory(home, 'skills') as root:
        if root is None:
            return rows, False

        def visit(parent, prefix=''):
            nonlocal seen, used_bytes
            try:
                names = sorted(os.listdir(parent))
            except OSError:
                raise b.BridgeError('Cannot list trusted skills directory') from None
            for entry in names:
                skill = prefix + entry
                if not wave6.SKILL_PATH_RE.fullmatch(skill):
                    continue
                seen += 1
                if seen > MAX_SKILLS_WALK:
                    raise b.BridgeError('Too many profile skills to inspect safely')
                try:
                    info = (parent / entry).lstat()
                except FileNotFoundError:
                    continue
                except OSError:
                    raise b.BridgeError('Cannot inspect trusted skills directory') from None
                if stat.S_ISLNK(info.st_mode):
                    raise b.BridgeError('Refusing untrusted skill path')
                if not stat.S_ISDIR(info.st_mode):
                    continue
                with _trusted_directory(int(parent.name), entry) as skill_parent:
                    remaining = MAX_SKILLS_TOTAL_BYTES - used_bytes
                    if remaining <= 0:
                        raise b.BridgeError(
                            'Profile skills are too large to inspect safely')
                    content = _read_trusted_text(
                        skill_parent, 'SKILL.md', min(MAX_SKILL_FILE_BYTES, remaining))
                    if content is not None:
                        size_bytes = len(_utf8_bytes(content))
                        used_bytes += size_bytes
                        rows.append((skill, content))
                    if skill_parent is not None and not prefix:
                        visit(skill_parent, skill + '/')

        visit(root)
    rows.sort(key=lambda item: item[0])
    return rows, True


def _skill_public_row(record):
    return {
        'skill': record['skill'],
        'path': record['path'],
        'name': record['name'],
        'version': record['version'],
        'version_source': record['version_source'],
        'revision': record['revision'],
        'size_bytes': record['size_bytes'],
        'estimated_tokens': record['estimated_tokens'],
        'content_digest': record['content_digest'],
        'available': record['available'],
        'indexed': record['indexed'],
        'content_loaded': record['content_loaded'],
        'loaded': record['loaded'],
        'disabled': record['disabled'],
        'selection_reasons': list(record['selection_reasons']),
        'relevance_score': record['relevance_score'],
        'frontmatter_keys': list(record['frontmatter_keys']),
        'required_guidance_count': record['required_guidance_count'],
        'index_estimated_chars': record['index_estimated_chars'],
        'index_estimated_bytes': record['index_estimated_bytes'],
        'index_estimated_tokens': record['index_estimated_tokens'],
        'index_description_limit': record['index_description_limit'],
        'provenance': _row_provenance(),
    }


def _build_skills(discovered, config, task_terms, task_provided, max_skills):
    skills_cfg = config.get('skills')
    skills_cfg = skills_cfg if isinstance(skills_cfg, dict) else {}
    disabled_values = (
        _config_strings(skills_cfg.get('disabled'))
        + _config_strings(skills_cfg.get('platform_disabled'))
    )
    auto_load_values = _config_strings(skills_cfg.get('auto_load'))
    desc_limit = _index_description_limit(skills_cfg)
    enabled_toolsets = wave6.toolset_names(config.get('enabled_toolsets'))
    disabled_toolsets = wave6.disabled_toolsets_summary(config)
    api_toolsets = wave6.platform_toolsets_summary(config).get('api_server')
    toolset_available = not (
        (bool(enabled_toolsets) and 'skills' not in enabled_toolsets)
        or 'skills' in disabled_toolsets
        or (isinstance(api_toolsets, list) and 'skills' not in api_toolsets)
    )
    records = []
    remaining_lines = MAX_LINES_TOTAL
    for skill_path, content in discovered:
        selected = len(records) < max_skills
        meta = _parse_skill_metadata(content)
        name = meta['name'] or _bounded_label(skill_path.split('/')[-1], 120)
        path = f'skills/{skill_path}/SKILL.md'
        leaf = skill_path.split('/')[-1]
        candidates = {x.casefold() for x in (
            skill_path, leaf, path, f'skills/{skill_path}',
            meta['raw_name'] or name,
        ) if isinstance(x, str) and x}
        disabled = _matches_config(disabled_values, candidates)
        auto_configured = _matches_config(auto_load_values, candidates)
        always_load = bool(meta['always_load'])
        size_bytes = len(_utf8_bytes(content))
        revision = wave6.skill_revision(content)
        desc_truncated = meta['description'][:desc_limit]
        index_chars = len(name) + len(desc_truncated)
        index_bytes = (
            len(_utf8_bytes(name))
            + len(_utf8_bytes(desc_truncated))
        )
        # Only returned skills need guidance analysis; bound retained lines
        # across the whole report to keep large profiles predictable.
        lines = []
        required_count = 0
        if selected:
            parsed_lines = _instruction_lines(meta['body'])
            required_count = sum(1 for line in parsed_lines if line['required'])
            if remaining_lines > 0:
                lines = parsed_lines[:remaining_lines]
                remaining_lines -= len(lines)
        score = 0
        if selected and task_provided:
            searchable = ' '.join(filter(None, [
                meta['raw_name'] or name,
                meta['description'],
                ' '.join(meta['keywords']),
                ' '.join(meta['tags']),
            ]))[:MAX_SEARCH_CHARS]
            score = len(task_terms & _extract_terms(searchable))
        record = {
            'skill': skill_path,
            'path': path,
            'raw_name': meta['raw_name'],
            'name': name,
            'description': meta['description'],
            'keywords': meta['keywords'],
            'tags': meta['tags'],
            'version': meta['version'],
            'version_source': meta['version_source'],
            'revision': revision,
            'size_bytes': size_bytes,
            'estimated_tokens': _token_estimate(content),
            'content_digest': revision,
            'available': True,
            'indexed': False,
            'content_loaded': False,
            'loaded': False,
            'disabled': False,
            'selection_reasons': [],
            'relevance_score': 0,
            'frontmatter_keys': meta['frontmatter_keys'],
            'required_guidance_count': required_count,
            'index_estimated_chars': index_chars,
            'index_estimated_bytes': index_bytes,
            'index_estimated_tokens': _tokens_for_chars(index_chars),
            'index_description_limit': desc_limit,
            'lines': lines,
        }
        if disabled:
            record['available'] = False
            record['disabled'] = True
            record['selection_reasons'] = ['disabled_in_profile']
        elif not toolset_available:
            record['selection_reasons'] = ['skills_toolset_disabled']
        elif auto_configured or always_load:
            record['indexed'] = True
            record['content_loaded'] = True
            record['loaded'] = True
            record['relevance_score'] = score
            record['selection_reasons'] = [
                'auto_load_configured' if auto_configured else 'always_load_metadata'
            ]
        else:
            record['indexed'] = True
            record['loaded'] = True
            record['relevance_score'] = score
            reasons = ['skills_index_available']
            if task_provided:
                reasons.append('task_keyword_match' if score > 0 else 'no_task_match')
            record['selection_reasons'] = reasons
        records.append(record)
    selected = records[:max_skills]
    return records, selected


def _analyze_evidence(evidence_sources):
    """Detect duplicate and conflicting guidance without returning raw text."""
    line_groups = {}
    core_groups = {}
    for source_id, lines in evidence_sources:
        for line in lines:
            entry = line_groups.get(line['line_hash'])
            if entry is None:
                entry = {
                    'sources': set(),
                    'occurrences': 0,
                    'required': False,
                    'min_bytes': line['raw_bytes'],
                    'min_chars': line['raw_chars'],
                }
                line_groups[line['line_hash']] = entry
            entry['sources'].add(source_id)
            entry['occurrences'] += 1
            entry['required'] = entry['required'] or line['required']
            entry['min_bytes'] = min(entry['min_bytes'], line['raw_bytes'])
            entry['min_chars'] = min(entry['min_chars'], line['raw_chars'])
            if line['polarity'] != 'neutral' and len(line['core']) >= 12:
                core_groups.setdefault(line['core'], []).append({
                    'source': source_id,
                    'line_hash': line['line_hash'],
                    'polarity': line['polarity'],
                    'required': line['required'],
                })

    duplicates = []
    optional_internal = []
    for line_hash in sorted(line_groups):
        info = line_groups[line_hash]
        if len(info['sources']) < 2:
            continue
        group = {
            'id': 'duplicate-' + line_hash[:12],
            'kind': 'duplicate_guidance',
            'line_hash': line_hash,
            'sources': sorted(info['sources']),
            'occurrences': info['occurrences'],
            'required': bool(info['required']),
            'required_preserved': True,
            'recommended_action': 'keep_all_required' if info['required'] else 'deduplicate_optional',
        }
        duplicates.append(group)
        if not group['required']:
            optional_internal.append((group, info))

    conflicts = []
    for core in sorted(core_groups):
        entries = core_groups[core]
        positives = [item for item in entries if item['polarity'] == 'positive']
        negatives = [item for item in entries if item['polarity'] == 'negative']
        if not positives or not negatives:
            continue
        positive_sources = {item['source'] for item in positives}
        negative_sources = {item['source'] for item in negatives}
        # A conflict requires opposite polarity in different sources. Checking
        # source sets keeps detection linear even for many repeated lines.
        if len(positive_sources | negative_sources) < 2:
            continue
        sources = sorted(positive_sources | negative_sources)
        line_hashes = sorted({item['line_hash'] for item in entries})
        required = any(item['required'] for item in entries)
        core_hash = _opaque_short(core)
        group = {
            'id': 'conflict-' + core_hash[:12],
            'kind': 'conflict_guidance',
            'line_hashes': line_hashes,
            'sources': sources,
            'polarities': sorted({item['polarity'] for item in entries}),
            'required': required,
            'required_preserved': True,
            'recommended_action': 'review_conflict',
            'review_only': True,
            'applied': False,
        }
        conflicts.append(group)

    duplicates = duplicates[:MAX_ITEMS]
    conflicts = conflicts[:MAX_ITEMS]

    retained_required = []
    for group in duplicates:
        if not group['required']:
            continue
        retained_required.append({
            'id': 'retained-' + group['line_hash'][:12],
            'kind': 'duplicate_guidance',
            'line_hash': group['line_hash'],
            'line_hashes': [group['line_hash']],
            'sources': list(group['sources']),
            'required': True,
            'required_preserved': True,
            'reason': 'required guidance retained',
        })
    for group in conflicts:
        if not group['required']:
            continue
        retained_required.append({
            'id': 'retained-' + group['id'],
            'kind': 'conflict_guidance',
            'line_hashes': list(group['line_hashes']),
            'sources': list(group['sources']),
            'required': True,
            'required_preserved': True,
            'reason': 'required guidance retained',
        })
    retained_required = retained_required[:MAX_ITEMS]

    # Review-only suggestions, aggregated by the source set to review and
    # limited to optional duplicate guidance. Required guidance is never
    # proposed for removal.
    buckets = {}
    for group, info in optional_internal:
        key = tuple(group['sources'])
        bucket = buckets.get(key)
        if bucket is None:
            bucket = {
                'sources_to_review': list(key),
                'line_hashes': set(),
                'saved_bytes': 0,
                'saved_chars': 0,
            }
            buckets[key] = bucket
        bucket['line_hashes'].add(group['line_hash'])
        redundant = max(1, info['occurrences'] - 1)
        bucket['saved_bytes'] += info['min_bytes'] * redundant
        bucket['saved_chars'] += info['min_chars'] * redundant
    trimming_suggestions = []
    for key in sorted(buckets):
        bucket = buckets[key]
        hashes = sorted(bucket['line_hashes'])
        digest = _opaque_short('\n'.join(list(key) + hashes))
        trimming_suggestions.append({
            'id': 'trim-' + digest[:12],
            'action': 'deduplicate_optional_guidance',
            'sources_to_review': list(bucket['sources_to_review']),
            'line_hashes': hashes,
            'estimated_saved_bytes': bucket['saved_bytes'],
            'estimated_saved_tokens': _tokens_for_chars(bucket['saved_chars']),
            'required_preserved': True,
            'review_only': True,
            'applied': False,
            'reason': (
                'Review duplicate optional guidance for deduplication; '
                'all required guidance is preserved.'
            ),
        })
    trimming_suggestions = trimming_suggestions[:MAX_ITEMS]
    return duplicates, conflicts, retained_required, trimming_suggestions


def audit_bot_context(bot: str, task: str = '', max_skills: int = 100) -> dict:
    """Explain loaded profile instructions, skills, selection reasons, and size.

    Review-only: no files, skills, profiles, audit records, APIs, or networks
    are changed. Private instruction content, task text, and secrets are never
    returned.
    """
    if isinstance(bot, str):
        w.authorize(bot.strip().lower(), 'read')
    name, home = b._profile_home(bot)
    if not isinstance(task, str):
        raise b.BridgeError('task must be a string')
    if len(task) > MAX_TASK_CHARS:
        raise b.BridgeError('task is too long')
    if type(max_skills) is not int or not 1 <= max_skills <= 200:
        raise b.BridgeError('max_skills must be an integer from 1 to 200')

    task_terms = _extract_terms(task)
    task_provided = bool(task.strip())
    task_info = {
        'provided': task_provided,
        'chars': len(task),
        'digest': _sha256_text(task),
        'terms_count': len(task_terms),
    }

    with _trusted_directory(home) as root:
        config_content = _read_trusted_text(root, 'config.yaml', MAX_CONFIG_FILE_BYTES)
        config = _parse_profile_config(config_content)
        soul_content = _read_trusted_text(root, 'SOUL.md', MAX_CONTEXT_FILE_BYTES)
        agents_content = _read_trusted_text(root, 'AGENTS.md', MAX_CONTEXT_FILE_BYTES)
        aux_rows, aux_present = _read_auxiliary(root)
        discovered, skills_dir_present = _discover_skills(int(root.name))

    context_sources = [
        _context_source_row('SOUL.md', 'SOUL.md', 'identity', soul_content,
                            soul_content is not None, 'identity_prompt_loaded'),
        _context_source_row('AGENTS.md', 'AGENTS.md', 'context', agents_content,
                            agents_content is not None, 'context_file_loaded'),
    ]
    context_sources.extend(aux_rows)

    evidence_sources = []
    if soul_content is not None:
        evidence_sources.append(('SOUL.md', _instruction_lines(soul_content)))
    if agents_content is not None:
        evidence_sources.append(('AGENTS.md', _instruction_lines(agents_content)))

    all_records, selected_records = _build_skills(
        discovered, config, task_terms, task_provided, max_skills)
    for record in selected_records:
        if (record['available'] and not record['disabled']
                and (record['indexed'] or record['content_loaded'])):
            evidence_sources.append((record['path'], record['lines']))

    # Bound total evidence lines deterministically.
    bounded_evidence = []
    remaining = MAX_LINES_TOTAL
    for source_id, lines in evidence_sources:
        if remaining <= 0:
            break
        bounded_evidence.append((source_id, lines[:remaining]))
        remaining -= len(lines[:remaining])
    duplicates, conflicts, retained_required, trimming_suggestions = _analyze_evidence(
        bounded_evidence)

    skills = [_skill_public_row(record) for record in selected_records]
    loaded_context_rows = [row for row in context_sources
                           if row['loaded'] and row['kind'] in ('identity', 'context')]
    context_files_loaded = len(loaded_context_rows)
    context_bytes = sum(row['size_bytes'] for row in loaded_context_rows)
    context_tokens = sum(row['estimated_tokens'] for row in loaded_context_rows)

    indexed_records = [record for record in all_records if record['indexed']]
    content_loaded_records = [record for record in all_records if record['content_loaded']]
    indexed_index_bytes = sum(r['index_estimated_bytes'] for r in indexed_records)
    indexed_index_tokens = sum(r['index_estimated_tokens'] for r in indexed_records)
    indexed_file_bytes = sum(r['size_bytes'] for r in indexed_records)
    loaded_content_bytes = sum(r['size_bytes'] for r in content_loaded_records)
    loaded_content_tokens = sum(r['estimated_tokens'] for r in content_loaded_records)
    total_estimated_bytes = context_bytes + indexed_index_bytes + loaded_content_bytes
    total_estimated_tokens = context_tokens + indexed_index_tokens + loaded_content_tokens

    summary = {
        'status': 'complete',
        'skills_total': len(all_records),
        'skills_returned': len(skills),
        'skills_truncated': len(all_records) > len(skills),
        'skills_available': sum(1 for r in all_records if r['available']),
        'skills_indexed': sum(1 for r in all_records if r['indexed']),
        'skills_content_loaded': sum(1 for r in all_records if r['content_loaded']),
        'skills_disabled': sum(1 for r in all_records if r['disabled']),
        'available': sum(1 for r in all_records if r['available']),
        'indexed': sum(1 for r in all_records if r['indexed']),
        'content_loaded': sum(1 for r in all_records if r['content_loaded']),
        'disabled': sum(1 for r in all_records if r['disabled']),
        'context_files_loaded': context_files_loaded,
        'measured_bytes': {
            'context_files': context_bytes,
            'indexed_skills': indexed_file_bytes,
            'indexed_skills_index_estimate': indexed_index_bytes,
            'content_loaded_skills': loaded_content_bytes,
            'content_loaded': loaded_content_bytes,
            'fully_loaded_content': loaded_content_bytes,
            'total': context_bytes + loaded_content_bytes,
            'total_context': total_estimated_bytes,
            'total_estimated_context': total_estimated_bytes,
        },
        'estimated_tokens': {
            'context_files': context_tokens,
            'indexed_skills': indexed_index_tokens,
            'content_loaded_skills': loaded_content_tokens,
            'content_loaded': loaded_content_tokens,
            'fully_loaded_content': loaded_content_tokens,
            'total': total_estimated_tokens,
            'total_context': total_estimated_tokens,
            'total_estimated_context': total_estimated_tokens,
        },
        'context_files_measured_bytes': context_bytes,
        'context_files_estimated_tokens': context_tokens,
        'indexed_skills_measured_bytes': indexed_file_bytes,
        'indexed_skills_estimated_bytes': indexed_index_bytes,
        'indexed_skills_estimated_tokens': indexed_index_tokens,
        'content_loaded_measured_bytes': loaded_content_bytes,
        'content_loaded_estimated_tokens': loaded_content_tokens,
        'total_measured_bytes': context_bytes + loaded_content_bytes,
        'total_estimated_context_bytes': total_estimated_bytes,
        'total_estimated_tokens': total_estimated_tokens,
        'duplicates_count': len(duplicates),
        'conflicts_count': len(conflicts),
        'retained_required_count': len(retained_required),
        'trimming_suggestions_count': len(trimming_suggestions),
        'index_description_limit': _index_description_limit(
            config.get('skills') if isinstance(config.get('skills'), dict) else {}),
    }

    sources = [
        {'name': 'SOUL.md', 'kind': 'identity', 'present': soul_content is not None},
        {'name': 'AGENTS.md', 'kind': 'context', 'present': agents_content is not None},
        {'name': 'config.yaml', 'kind': 'profile_config',
         'present': config_content is not None},
        {'name': 'skills', 'kind': 'profile_skills', 'present': skills_dir_present},
        {'name': 'hooks', 'kind': 'auxiliary', 'present': aux_present.get('hooks', False)},
        {'name': 'plans', 'kind': 'auxiliary', 'present': aux_present.get('plans', False)},
    ]
    provenance = {
        'source': 'local-profile',
        'sources': ['SOUL.md', 'AGENTS.md', 'config.yaml', 'skills', 'hooks', 'plans'],
        'skill_discovery': 'profile skills directory, one or two levels, sorted',
        'selection_reasons': ['config.yaml', 'skill_frontmatter', 'task_keyword_overlap'],
        'size_bytes': 'measured',
        'estimated_tokens': 'estimated:ceil(chars/4)',
        'index_size': 'estimated:name+truncated_description',
        'skill_revision': 'sha256(SKILL.md content)',
        'line_hash': 'keyed-hmac-sha256(normalized_guidance)[:16]',
        'policy': 'read tier via bridge governance',
        'review_only': True,
        'applied': False,
        'changes_applied': False,
    }
    return {
        'bot': name,
        'task': task_info,
        'context_sources': context_sources,
        'skills': skills,
        'skills_truncated': len(all_records) > len(skills),
        'truncated': len(all_records) > len(skills),
        'total_skills': len(all_records),
        'skills_total': len(all_records),
        'summary': summary,
        'duplicates': duplicates,
        'conflicts': conflicts,
        'retained_required': retained_required,
        'trimming_suggestions': trimming_suggestions,
        'review_only': True,
        'applied': False,
        'changes_applied': False,
        'sources': sources,
        'provenance': provenance,
        'note': NOTE,
        'observed_at': w.now(),
    }
