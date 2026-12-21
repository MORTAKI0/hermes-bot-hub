"""Review-only reconciliation of meeting commitments against existing Kanban tasks.

Approved meeting notes live in a profile's ``meetings/`` directory as regular,
owned, non-symlinked ``.md`` or ``.txt`` files. A note is considered approved
only when its simple YAML-like frontmatter explicitly says ``approved: true``
(or yes/1/approved) or ``status: approved`` (or accepted/final). Other notes are
skipped.

This module extracts explicit commitments, marks vague/hedged suggestions as
inferred and uncertain, deduplicates overlapping copies across notes, and
matches commitments against visible existing Kanban task records. Only missing
commitments receive review-only draft task suggestions. It never creates or
updates tasks, never contacts participants, never writes files, audit records,
locks, databases or sidecars, never calls network/model/subprocess APIs, and
never invents owners or deadlines. Every returned string is redacted and
bounded.
"""
from datetime import date
import hashlib
import os
import re
import stat
import unicodedata

import wave1 as w
import wave6
import wave7

b = None

NOTES_DIR = 'meetings'
NOTE_EXTENSIONS = ('.md', '.txt')
SOURCE_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z')

MAX_NOTE_BYTES = 256 * 1024
MAX_TOTAL_NOTE_BYTES = 2 * 1024 * 1024
MAX_NOTE_ENTRIES = 500
MAX_NOTES = 100
MAX_LINES_PER_NOTE = 2000
MAX_LINE_CHARS = 1000
MAX_COMMITMENT_CHARS = 320
MAX_TITLE_CHARS = 160
MAX_OWNER_CHARS = 80
MAX_SOURCE_CHARS = 140
MAX_CANDIDATES = 200
MAX_SOURCES_PER_CANDIDATE = 50
MAX_TASKS = 1000
MAX_TASK_BODY_CHARS = 4096
MAX_TASK_TITLE_CHARS = 200
DEFAULT_MAX_SUGGESTIONS = 50
MAX_SUGGESTIONS = 200
MAX_SOURCE_POLICY_ITEMS = 200
MAX_OCCURRENCES = 2000
MAX_OWNERS_PER_CANDIDATE = 20
MAX_DUE_DATES_PER_CANDIDATE = 20

SOURCE_POLICY_KEYS = (
    'allowed_commitment_sources', 'commitment_sources', 'allowed_sources',
)

NOTES = [
    'Review-only reconciliation from approved, policy-scoped profile notes and '
    'visible Kanban records. No task was created, updated, sent, or scheduled, '
    'and no participant was contacted.',
    'Owners and due dates are returned only when explicitly stated in the note; '
    'no deadline or assignee is invented.',
    'Inferred commitments come from hedged or vague suggestions and are marked '
    'uncertain with low confidence; confirm them before any task is created.',
]
LIMITATIONS = [
    'Matches are based on bounded token overlap against visible existing task '
    'records and may need human confirmation.',
    'Only notes stored under the profile meetings directory with explicit '
    'approval frontmatter are inspected.',
]

_SECRET_PATTERNS = (
    (re.compile(
        r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?'
        r'(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)', re.S | re.I),
     r'[REDACTED]'),
    (re.compile(
        r'eyJ[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*'),
     r'[REDACTED]'),
    (re.compile(
        r'(?<![A-Za-z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASCA)'
        r'[A-Z0-9]{16}(?![A-Za-z0-9])'), r'[REDACTED]'),
    (re.compile(r'\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b'),
     r'[REDACTED]'),
    (re.compile(r'\b(?:xox[baprs]|xapp)-[A-Za-z0-9-]+\b'), r'[REDACTED]'),
    (re.compile(
        r'(?i)(https?://(?:[a-z0-9-]+\.)?discord(?:app)?\.com/api/webhooks/\d+/)[^\s]+'),
     r'\1[REDACTED]'),
    (re.compile(r'(?i)(https?://hooks\.slack\.com/services/)[^\s]+'),
     r'\1[REDACTED]'),
    (re.compile(r'(?i)(https?://api\.telegram\.org/bot)[A-Za-z0-9:_-]+'),
     r'\1[REDACTED]'),
    (re.compile(
        r'(?i)(https?://[^\s?/#@]+/(?:[^\s?#]*/)?webhooks?/)[^\s?#]+'),
     r'\1[REDACTED]'),
    (re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b'),
     r'[REDACTED]'),
    (re.compile(
        r'(?i)\b[A-Za-z0-9._-]*(?:secret|token|passwd|password|credential|'
        r'api[_-]?key)[A-Za-z0-9._-]*\b'), r'[REDACTED]'),
    (re.compile(
        r'(?i)\b(?:password|passwd|secret|token|api[_-]?key|credential)s?\b'
        r'(?:\s*(?:[:=]|is)\s*|\s+)\S{3,}'), r'[REDACTED]'),
)

def _redact_text(value):
    if not isinstance(value, str):
        return ''
    try:
        text = w.redact(value)
    except Exception:
        return ''
    if not isinstance(text, str):
        return ''
    for pattern, replacement in _SECRET_PATTERNS:
        try:
            text = pattern.sub(replacement, text)
        except Exception:
            return ''
    return text

EXPLICIT_RE = re.compile(
    r'\b(?:will|shall|committed\s+to|agreed\s+to|promised\s+to|promises\s+to|'
    r'action\s+item|action|todo|owner|assignee|assigned\s+to)\b'
    r'|(?:^|\s)(?:action|todo|owner|assignee|due|deadline)\s*[:=]', re.I)
VAGUE_RE = re.compile(
    r'\b(?:maybe|perhaps|possibly|probably|might|could|should|consider|'
    r'considering|suggest(?:ed|ion|ions)?|idea|ideas|look\s+into|think\s+about|'
    r'someday|sometime|eventually|tbd|to\s+be\s+determined|would\s+be\s+nice|'
    r'nice\s+to\s+have|not\s+sure|unclear|wonder(?:ing)?|what\s+if)\b', re.I)
ACTION_RE = re.compile(
    r'\b(?:send|share|prepare|draft|create|add|update|fix|review|schedule|'
    r'publish|write|build|investigate|look\s+into|follow\s+up|followup|'
    r'improve|deliver|test|document|contact|email|call|set\s+up|clean\s+up|'
    r'migrate|deploy|check|plan|organize|organise|confirm|provide|complete|'
    r'finish|own|handle|ensure|book|order|buy|renew|release|ship|implement|'
    r'design|refactor|audit|verify|validate|arrange|coordinate|collect|'
    r'gather|summarize|summarise|report|present|teach|train|onboard|assign|'
    r'remove|delete|archive|backup|restore|monitor|measure|close|open|notify|'
    r'respond|reply|edit|post|move|rename|split|merge|prioritize|prioritise|'
    r'finalize|finalise|resolve|decide|ask|request|approve|sign|pay|invoice|'
    r'budget|hire|interview|do|make|take|run|lead|support|help|talk|meet|'
    r'discuss|owns|handle|deliver|produce|submit|record|track|escalate|'
    r'mitigate|prevent|retry|reconcile|rotate|patch|upgrade|install|'
    r'configure|setup|wire|connect|integrate)\b', re.I)
STRONG_PROMISE_RE = re.compile(
    r'\b(?:committed\s+to|agreed\s+to|promised\s+to|promises\s+to)\s+\S', re.I)
ACTION_FIELD_RE = re.compile(
    r'(?:^|\s)(?:action|todo|next\s+step)\s*[:=]\s*\S', re.I)
HEADING_ACTION_RE = re.compile(
    r'\b(?:action(?:s|\s+items?)?|commitments?|follow[- ]?ups?|next\s+steps?|'
    r'tasks?|todo)\b', re.I)

OWNER_STOP_WORDS = (
    r'(?:will|shall|agreed|committed|promised|owns|due|deadline|by|before|on|'
    r'to|send|share|prepare|draft|create|add|update|fix|review|schedule|'
    r'publish|write|build|investigate|follow|up|improve|deliver|test|document|'
    r'contact|email|call|set|clean|migrate|deploy|check|plan|organize|organise|'
    r'confirm|provide|complete|finish|handle|ensure|book|order|buy|renew|release|'
    r'ship|implement|design|refactor|audit|verify|validate|arrange|coordinate|'
    r'collect|gather|summarize|summarise|report|present|teach|train|onboard|'
    r'assign|remove|delete|archive|backup|restore|monitor|measure|close|open|'
    r'notify|respond|reply|edit|post|move|rename|split|merge|prioritize|'
    r'prioritise|finalize|finalise|resolve|decide|ask|request|approve|sign|pay|'
    r'invoice|budget|hire|interview|do|make|take|run|lead|support|help|talk|'
    r'meet|discuss|produce|submit|record|track|escalate|mitigate|prevent|retry|'
    r'reconcile|rotate|patch|upgrade|install|configure|setup|wire|connect|'
    r'integrate|the|a|an)'
)
OWNER_FIELD_RE = re.compile(
    r'\b(?:owner|assignee|assigned\s+to)\s*[:=]\s*'
    r'([A-Za-z0-9@][A-Za-z0-9._@-]{0,63}'
    r'(?:\s+(?!' + OWNER_STOP_WORDS + r'\b)[A-Z][A-Za-z0-9._@-]{0,31})?)'
    r'(?=\s*(?:[,;|\n]|$|\s+' + OWNER_STOP_WORDS + r'\b))', re.I)
OWNER_MENTION_RE = re.compile(r'(?<![A-Za-z0-9])@([A-Za-z][A-Za-z0-9._-]{1,63})')
OWNER_PROMISE_RE = re.compile(
    r'(?:^|[\s:;,-])([A-Z][A-Za-z0-9._-]{1,31}'
    r'(?:\s+[A-Z][A-Za-z0-9._-]{0,31})?)\s+'
    r'(?:will|shall|agreed\s+to|committed\s+to|promised\s+to|owns)\b')
OWNER_EXCLUDE = frozenset({
    'the', 'we', 'i', 'this', 'it', 'next', 'team', 'everyone', 'someone',
    'maybe', 'perhaps', 'please', 'they', 'you', 'he', 'she', 'our', 'my',
    'your', 'action', 'owner', 'due', 'deadline', 'today', 'tomorrow',
    'monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday',
    'sunday', 'weekly', 'daily', 'monthly', 'all', 'both', 'each', 'one',
    'some', 'any', 'no', 'not', 'and', 'but', 'also', 'then', 'there',
})
DATE_FIELD_RE = re.compile(
    r'\b(?:due(?:\s+date)?|deadline|by|before)\s*[:=]?\s*'
    r'(\d{4}-\d{2}-\d{2})\b', re.I)
DATE_TOKEN_RE = re.compile(r'\b\d{4}-\d{2}-\d{2}\b')
FENCE_RE = re.compile(r'^(?:```|~~~)')
HEADING_RE = re.compile(r'^#{1,6}\s+(.*)$')
BULLET_RE = re.compile(r'^\s*(?:>\s*)*(?:[-*+]\s+|\d{1,3}[.)]\s+|\[[ xX]\]\s+)?')
TRAILING_MD_RE = re.compile(r'^[*_`~]+|[*_`~]+$')
TABLE_SEP_RE = re.compile(r'^[\s|:.-]+$')

STOPWORDS = frozenset({
    'the', 'and', 'for', 'with', 'that', 'this', 'from', 'into', 'your', 'you',
    'are', 'was', 'were', 'will', 'would', 'could', 'should', 'can', 'may',
    'might', 'must', 'shall', 'have', 'has', 'had', 'not', 'but', 'all', 'any',
    'use', 'using', 'when', 'then', 'than', 'them', 'they', 'their', 'there',
    'here', 'about', 'before', 'after', 'please', 'need', 'needs', 'want',
    'wants', 'make', 'sure', 'only', 'also', 'very', 'just', 'more', 'most',
    'some', 'such', 'each', 'other', 'over', 'under', 'again', 'once', 'does',
    'did', 'doing', 'done', 'been', 'being', 'its', 'our', 'out', 'off', 'per',
    'via', 'while', 'what', 'which', 'who', 'how', 'why', 'where', 'without',
    'within', 'upon', 'maybe', 'perhaps', 'possibly', 'probably', 'sometime',
    'someday', 'eventually', 'consider', 'considering', 'suggest', 'suggested',
    'suggestion', 'suggestions', 'idea', 'ideas', 'tbd', 'would', 'nice',
    'have', 'soon', 'later', 'now', 'we', 'i', 'me', 'my', 'mine', 'us', 'ours',
    'he', 'him', 'his', 'she', 'her', 'hers', 'it', 'its', 'they', 'them',
    'their', 'theirs', 'am', 'is', 'be', 'being', 'been', 'do', 'does', 'did',
    'will', 'shall', 'to', 'of', 'in', 'on', 'at', 'by', 'as', 'an', 'a', 'or',
    'if', 'so', 'no', 'yes', 'up', 'down', 'redacted', 'owner', 'assignee',
    'due', 'date', 'deadline', 'action', 'item', 'items', 'todo', 'assigned',
    'thing', 'things', 'someone', 'somebody', 'something', 'stuff',
})


# --------------------------------------------------------------------------------------
# Bounded redaction and validation helpers
# --------------------------------------------------------------------------------------

def _clean_text(value, limit=MAX_COMMITMENT_CHARS):
    if value is None:
        return ''
    if not isinstance(value, str):
        try:
            value = str(value)
        except Exception:
            return ''
    cleaned = _redact_text(value)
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
    return ' '.join(''.join(out).split())[:limit]


def _invalid_policy():
    raise b.BridgeError('Invalid policy file; access denied')


def _validate_source_id(source):
    if not isinstance(source, str):
        raise b.BridgeError('source must be a string')
    text = source.strip()
    if not text:
        return ''
    if len(text) > 128 or not SOURCE_ID_RE.fullmatch(text):
        raise b.BridgeError('Invalid commitment source')
    return text


def _validate_max_suggestions(value):
    if (type(value) is not int or isinstance(value, bool)
            or not 1 <= value <= MAX_SUGGESTIONS):
        raise b.BridgeError(
            f'max_suggestions must be an integer from 1 to {MAX_SUGGESTIONS}')
    return value


# --------------------------------------------------------------------------------------
# Policy scope (read tier, bot scope, and approved-note source scope)
# --------------------------------------------------------------------------------------

def _validate_source_list(values):
    if not isinstance(values, list) or len(values) > MAX_SOURCE_POLICY_ITEMS:
        _invalid_policy()
    cleaned = set()
    for item in values:
        if not isinstance(item, str):
            _invalid_policy()
        text = item.strip()
        if not text or len(text) > 128 or not SOURCE_ID_RE.fullmatch(text):
            _invalid_policy()
        cleaned.add(text)
    return cleaned


def _resolve_source_policy_value(bot, value):
    if isinstance(value, dict):
        for map_bot, mapped in value.items():
            if (not isinstance(map_bot, str)
                    or (map_bot != '*' and not b.PROFILE_ID.fullmatch(map_bot))):
                _invalid_policy()
            _validate_source_list(mapped)
        if bot in value:
            value = value[bot]
        elif '*' in value:
            value = value['*']
        else:
            return set()
    return _validate_source_list(value)


def _source_allowlist(bot):
    """Return the effective approved-note source allowlist, or None if unrestricted."""
    policy = w.policy()
    if policy is None:
        return None
    bots = policy.get('bots', {})
    if not isinstance(bots, dict):
        _invalid_policy()
    entry = bots.get(bot, {})
    if not isinstance(entry, dict):
        _invalid_policy()
    restrictions = []
    for key in SOURCE_POLICY_KEYS:
        if key in policy:
            restrictions.append(_resolve_source_policy_value(bot, policy[key]))
        if key in entry:
            restrictions.append(_validate_source_list(entry[key]))
    if not restrictions:
        return None
    allowed = set(restrictions[0])
    for restriction in restrictions[1:]:
        allowed &= restriction
    return allowed


def _deny_source():
    raise b.BridgeError('Policy denies this commitment source')


# --------------------------------------------------------------------------------------
# Trusted approved-note reading
# --------------------------------------------------------------------------------------

def _frontmatter(text):
    lines = text.splitlines()
    if not lines or lines[0].strip() != '---':
        return {}, lines, 0
    end = None
    for index in range(1, min(len(lines), 200)):
        if lines[index].strip() == '---':
            end = index
            break
    if end is None:
        return {}, lines, 0
    fields = {}
    for raw in lines[1:end]:
        if not raw or raw[0] in (' ', '\t') or ':' not in raw:
            continue
        key, value = raw.split(':', 1)
        key = key.strip().lower()
        value = value.split('#', 1)[0].strip().strip('"\'').lower()
        if key and len(key) <= 64:
            fields[key] = value[:64]
    return fields, lines, end + 1


def _is_approved(fields):
    if not fields:
        return False
    if fields.get('approved') in ('true', 'yes', '1', 'approved'):
        return True
    return fields.get('status') in ('approved', 'accepted', 'final')


def _read_note(parent, filename):
    path = parent / filename
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError:
        raise b.BridgeError('Cannot inspect trusted meeting note') from None
    if stat.S_ISLNK(info.st_mode):
        raise b.BridgeError('Refusing untrusted meeting note')
    if not stat.S_ISREG(info.st_mode):
        return None
    if (info.st_uid != os.getuid() or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) & 0o022):
        raise b.BridgeError('Refusing untrusted meeting note')
    if info.st_size > MAX_NOTE_BYTES:
        raise b.BridgeError('Meeting note is too large')
    flags = (os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
             | getattr(os, 'O_NONBLOCK', 0))
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError:
        raise b.BridgeError('Refusing untrusted meeting note') from None
    try:
        opened = os.fstat(fd)
        if (not stat.S_ISREG(opened.st_mode) or opened.st_uid != os.getuid()
                or opened.st_nlink != 1
                or stat.S_IMODE(opened.st_mode) & 0o022):
            raise b.BridgeError('Refusing untrusted meeting note')
        if opened.st_size > MAX_NOTE_BYTES:
            raise b.BridgeError('Meeting note is too large')
        chunks = []
        total = 0
        while True:
            data = os.read(fd, 65536)
            if not data:
                break
            total += len(data)
            if total > MAX_NOTE_BYTES:
                raise b.BridgeError('Meeting note is too large')
            chunks.append(data)
    finally:
        os.close(fd)
    return b''.join(chunks).decode('utf-8', 'surrogateescape')


def _read_approved_notes(home, allowed_sources, requested_source):
    """Return approved note bodies and bounded counters without writing anything."""
    notes = []
    counters = {
        'approved_notes_read': 0,
        'unapproved_notes_skipped': 0,
        'denied_sources_skipped': 0,
        'notes_truncated': False,
        'requested_source_present': False,
    }
    total_bytes = 0
    with wave6.directory(home, NOTES_DIR) as parent:
        if parent is None:
            return notes, counters
        info = os.fstat(int(parent.name))
        if stat.S_IMODE(info.st_mode) & 0o022:
            raise b.BridgeError('Refusing untrusted meeting notes directory')
        names = sorted(os.listdir(parent))
        if len(names) > MAX_NOTE_ENTRIES:
            raise b.BridgeError('Too many meeting notes to inspect safely')
        for filename in names:
            if filename.startswith('.') or not SOURCE_ID_RE.fullmatch(filename):
                continue
            if not filename.lower().endswith(NOTE_EXTENSIONS):
                continue
            if requested_source and filename != requested_source:
                continue
            if allowed_sources is not None and filename not in allowed_sources:
                counters['denied_sources_skipped'] += 1
                continue
            if len(notes) >= MAX_NOTES:
                counters['notes_truncated'] = True
                break
            content = _read_note(parent, filename)
            if content is None:
                continue
            if requested_source:
                counters['requested_source_present'] = True
            total_bytes += len(content)
            if total_bytes > MAX_TOTAL_NOTE_BYTES:
                raise b.BridgeError('Meeting notes exceed the safe size limit')
            fields, _lines, _start = _frontmatter(content)
            if not _is_approved(fields):
                counters['unapproved_notes_skipped'] += 1
                continue
            counters['approved_notes_read'] += 1
            notes.append({
                'source': filename,
                'path': f'{NOTES_DIR}/{filename}',
                'content': content,
            })
    return notes, counters


# --------------------------------------------------------------------------------------
# Commitment extraction, owner/date parsing, canonicalization and dedupe
# --------------------------------------------------------------------------------------

def _strip_markup(text):
    value = BULLET_RE.sub('', text, count=1).strip()
    value = TRAILING_MD_RE.sub('', value).strip()
    value = value.replace('**', '').replace('__', '').replace('`', '')
    return ' '.join(value.split())


def _extract_owner(text):
    match = OWNER_FIELD_RE.search(text)
    if match:
        raw = match.group(1)
        raw = re.split(r'[;,|\[]', raw, 1)[0]
        raw = ' '.join(raw.split()).strip(' .:-')
        cleaned = _clean_text(raw, MAX_OWNER_CHARS)
        if cleaned and cleaned != '[REDACTED]':
            return cleaned
    match = OWNER_MENTION_RE.search(text)
    if match:
        return _clean_text('@' + match.group(1), MAX_OWNER_CHARS) or None
    match = OWNER_PROMISE_RE.search(text)
    if match:
        name = ' '.join(match.group(1).split())
        words = [word.strip('.,;:').lower() for word in name.split() if word.strip('.,;:')]
        if words and all(word not in OWNER_EXCLUDE for word in words):
            return _clean_text(name, MAX_OWNER_CHARS) or None
    return None


def _extract_due_date(text):
    for match in DATE_FIELD_RE.finditer(text):
        raw = match.group(1)
        try:
            parsed = date.fromisoformat(raw)
        except ValueError:
            continue
        return parsed.isoformat()
    return None


def _canonical_tokens(text):
    cleaned = _redact_text(text or '')
    cleaned = DATE_TOKEN_RE.sub(' ', cleaned)
    cleaned = OWNER_FIELD_RE.sub(' ', cleaned)
    cleaned = OWNER_MENTION_RE.sub(' ', cleaned)
    cleaned = OWNER_PROMISE_RE.sub(' ', cleaned)
    lowered = cleaned.lower()
    tokens = set()
    for token in re.findall(r'[a-z0-9]+', lowered):
        if len(token) < 2 or token in STOPWORDS or token == 'redacted':
            continue
        if len(token) > 3 and token.endswith('s') and not token.endswith('ss'):
            token = token[:-1]
        if token not in STOPWORDS:
            tokens.add(token)
    return tokens


def _extract_occurrences(note, limit=None):
    source = note['source']
    content = note['content']
    fields, lines, body_start = _frontmatter(content)
    occurrences = []
    truncated = len(lines) > body_start + MAX_LINES_PER_NOTE
    in_fence = False
    heading_action = False
    for index in range(body_start, min(len(lines), body_start + MAX_LINES_PER_NOTE)):
        raw = lines[index]
        if len(raw) > MAX_LINE_CHARS:
            truncated = True
        stripped = raw.strip()
        if FENCE_RE.match(stripped):
            in_fence = not in_fence
            continue
        if in_fence or not stripped:
            continue
        heading = HEADING_RE.match(stripped)
        if heading:
            heading_action = bool(HEADING_ACTION_RE.search(heading.group(1)))
            continue
        if TABLE_SEP_RE.fullmatch(stripped):
            continue
        cleaned_line = _clean_text(raw, MAX_LINE_CHARS)
        body = _strip_markup(cleaned_line)
        if len(body) < 6 or TABLE_SEP_RE.fullmatch(body):
            continue
        vague = bool(VAGUE_RE.search(body))
        has_explicit_marker = bool(EXPLICIT_RE.search(body))
        has_action = bool(ACTION_RE.search(body))
        explicit = (
            ((has_explicit_marker and has_action)
             or bool(ACTION_FIELD_RE.search(body))
             or bool(STRONG_PROMISE_RE.search(body))
             or (heading_action and has_action and not vague))
        )
        inferred = vague and (has_action or bool(STRONG_PROMISE_RE.search(body)))
        if inferred:
            basis = 'inferred'
        elif explicit:
            basis = 'explicit'
        else:
            continue
        owner = _extract_owner(body)
        due_date = _extract_due_date(body)
        text = _clean_text(body, MAX_COMMITMENT_CHARS)
        tokens = _canonical_tokens(text)
        if not text or not tokens:
            continue
        occurrences.append({
            'source': source,
            'line': index + 1,
            'basis': basis,
            'text': text,
            'owner': owner,
            'due_date': due_date,
            'tokens': tokens,
        })
        if limit is not None and len(occurrences) >= limit:
            truncated = True
            break
    return occurrences, truncated


def _jaccard(left, right):
    if not left or not right:
        return 0.0
    return len(left & right) / len(left | right)


def _dedupe_occurrences(occurrences):
    clusters = []
    for occurrence in occurrences:
        tokens = occurrence['tokens']
        matched_cluster = None
        for cluster in clusters:
            if tokens == cluster['tokens']:
                matched_cluster = cluster
                break
            shared = len(tokens & cluster['tokens'])
            if shared >= 2 and _jaccard(tokens, cluster['tokens']) >= 0.82:
                matched_cluster = cluster
                break
        if matched_cluster is None:
            clusters.append({
                'tokens': set(tokens),
                'occurrences': [occurrence],
            })
        else:
            matched_cluster['occurrences'].append(occurrence)
            matched_cluster['tokens'] |= tokens
    for cluster in clusters:
        cluster['occurrences'].sort(key=lambda item: (item['source'], item['line']))
    clusters.sort(key=lambda item: (
        item['occurrences'][0]['source'], item['occurrences'][0]['line']))
    return clusters


def _cluster_public(cluster, match):
    occurrences = cluster['occurrences']
    primary = occurrences[0]
    basis = (
        'inferred'
        if any(item['basis'] == 'inferred' for item in occurrences)
        else 'explicit'
    )
    all_owners = sorted({item['owner'] for item in occurrences if item['owner']})
    all_due_dates = sorted({
        item['due_date'] for item in occurrences if item['due_date']})
    owners = all_owners[:MAX_OWNERS_PER_CANDIDATE]
    due_dates = all_due_dates[:MAX_DUE_DATES_PER_CANDIDATE]
    owners_truncated = len(all_owners) > len(owners)
    due_dates_truncated = len(all_due_dates) > len(due_dates)
    owner = owners[0] if len(all_owners) == 1 else None
    due_date = due_dates[0] if len(all_due_dates) == 1 else None
    sources = []
    seen_provenance = set()
    sources_truncated = False
    for item in occurrences:
        key = (item['source'], item['line'])
        if key in seen_provenance:
            continue
        seen_provenance.add(key)
        if len(sources) >= MAX_SOURCES_PER_CANDIDATE:
            sources_truncated = True
            break
        sources.append({
            'source': _clean_text(item['source'], MAX_SOURCE_CHARS),
            'path': _clean_text(f'{NOTES_DIR}/{item["source"]}', MAX_SOURCE_CHARS + 16),
            'line': item['line'],
            'basis': item['basis'],
            'approved': True,
        })
    digest = hashlib.sha256(
        '|'.join(sorted(cluster['tokens'])).encode('utf-8', 'surrogateescape')
    ).hexdigest()[:12]
    candidate_id = 'cmt-' + digest
    summary = _clean_text(primary['text'], MAX_COMMITMENT_CHARS)
    existing_task = match[1] if match else None
    match_score = match[0] if match else 0.0
    record = {
        'candidate_id': candidate_id,
        'commitment_id': candidate_id,
        'summary': summary,
        'text': summary,
        'basis': basis,
        'uncertainty': basis,
        'uncertain': basis == 'inferred',
        'confidence': 'high' if basis == 'explicit' else 'low',
        'needs_confirmation': basis == 'inferred',
        'owner': _clean_text(owner, MAX_OWNER_CHARS) if owner else None,
        'owners': [_clean_text(item, MAX_OWNER_CHARS) for item in owners],
        'owner_conflict': len(owners) > 1,
        'due_date': due_date,
        'due_dates': due_dates,
        'due_date_conflict': len(due_dates) > 1,
        'source': _clean_text(primary['source'], MAX_SOURCE_CHARS),
        'sources': sources,
        'sources_truncated': sources_truncated,
        'source_count': len(occurrences),
        'owners_truncated': owners_truncated,
        'due_dates_truncated': due_dates_truncated,
        'status': 'matched_existing' if match else 'missing_task',
        'matched_existing': bool(match),
        'existing_task': existing_task,
        'matched_task_id': existing_task['task_id'] if existing_task else None,
        'match_score': match_score,
        'review_only': True,
        'auto_created': False,
        'requires_approval': True,
        'applied': False,
    }
    return record


# --------------------------------------------------------------------------------------
# Read-only visible Kanban task matching
# --------------------------------------------------------------------------------------

def _load_visible_tasks():
    path = b.KANBAN_DB
    if not wave7.present(path):
        return [], False, False
    tasks = []
    truncated = False
    with b._read_sqlite(path, allow_closed_wal=True) as db:
        available = wave7.columns(db, 'tasks')
        if 'id' not in available:
            return [], True, False
        fields = ('id', 'title', 'body', 'assignee', 'status', 'created_at')
        selected = ', '.join(field for field in fields if field in available)
        order = ('created_at DESC, id DESC' if 'created_at' in available else 'id DESC')
        rows = db.execute(
            f'SELECT {selected} FROM tasks ORDER BY {order} LIMIT ?',
            (MAX_TASKS + 1,),
        ).fetchall()
        if len(rows) > MAX_TASKS:
            truncated = True
            rows = rows[:MAX_TASKS]
        for row in rows:
            item = dict(row)
            assignee = item.get('assignee')
            if not wave7.can_read(assignee):
                continue
            task_id = _clean_text(item.get('id'), 128)
            if not task_id:
                continue
            title = _clean_text(item.get('title'), MAX_TASK_TITLE_CHARS)
            body = _clean_text(item.get('body'), MAX_TASK_BODY_CHARS)
            tokens = _canonical_tokens(title + ' ' + body)
            if not tokens:
                continue
            tasks.append({
                'task_id': task_id,
                'title': title,
                'status': _clean_text(item.get('status'), 64),
                'assignee': _clean_text(assignee, 64),
                'tokens': tokens,
            })
    return tasks, True, truncated


def _match_score(left, right):
    if not left or not right:
        return 0.0
    shared = len(left & right)
    if not shared:
        return 0.0
    union = len(left | right)
    jaccard = shared / union
    containment = shared / min(len(left), len(right))
    if shared >= 2 and (jaccard >= 0.45 or containment >= 0.75):
        return round(max(jaccard, containment * 0.9), 4)
    if len(left) == 1 and len(right) <= 3 and containment == 1.0:
        return 0.5
    return 0.0


def _best_task_match(tokens, tasks):
    best = None
    for task in tasks:
        score = _match_score(tokens, task['tokens'])
        if score <= 0:
            continue
        if best is None or score > best[0] or (
                score == best[0] and task['task_id'] < best[1]['task_id']):
            best = (score, task)
    if best is None:
        return None
    score, task = best
    public = {
        'task_id': task['task_id'],
        'title': task['title'],
        'status': task['status'],
        'assignee': task['assignee'],
        'match_score': score,
        'match_confidence': 'high' if score >= 0.75 else 'medium',
        'read_only': True,
    }
    return score, public


def _suggestion(record):
    draft_title = _clean_text(record['summary'], MAX_TITLE_CHARS)
    return {
        'suggestion_id': record['candidate_id'],
        'candidate_id': record['candidate_id'],
        'summary': record['summary'],
        'basis': record['basis'],
        'uncertainty': record['uncertainty'],
        'uncertain': record['uncertain'],
        'confidence': record['confidence'],
        'needs_confirmation': record['needs_confirmation'],
        'owner': record['owner'],
        'due_date': record['due_date'],
        'source': record['source'],
        'sources': list(record['sources']),
        'action': 'draft_task_suggestion',
        'draft_task': {
            'title': draft_title,
            'description': (
                'Review-only draft suggestion from approved meeting notes. '
                'Confirm scope, owner, and any due date before creating a task.'
            ),
            'owner': record['owner'],
            'due_date': record['due_date'],
            'source': record['source'],
            'requires_approval': True,
        },
        'review_only': True,
        'applied': False,
        'auto_created': False,
        'created': False,
        'requires_approval': True,
    }


# --------------------------------------------------------------------------------------
# Public review-only tool
# --------------------------------------------------------------------------------------

def reconcile_meeting_commitments(
    bot: str,
    source: str = '',
    max_suggestions: int = DEFAULT_MAX_SUGGESTIONS,
) -> dict:
    """Summarize approved meeting commitments and draft missing task suggestions.

    Review-only: reads policy-scoped approved profile notes and visible Kanban
    records without creating tasks, contacting participants, writing files,
    audit receipts, locks, databases, or sidecars, or calling network/model APIs.
    """
    if not isinstance(bot, str):
        raise b.BridgeError('Bot name must be a string')
    bot_name = bot.strip().lower()
    # Policy is checked before profile existence to avoid an existence oracle.
    w.authorize(bot_name, 'read')
    source_filter = _validate_source_id(source)
    max_suggestions = _validate_max_suggestions(max_suggestions)
    allowed_sources = _source_allowlist(bot_name)
    if source_filter:
        if allowed_sources is not None and source_filter not in allowed_sources:
            _deny_source()
    elif allowed_sources is not None and not allowed_sources:
        _deny_source()

    name, home = b._profile_home(bot)
    notes, note_counts = _read_approved_notes(home, allowed_sources, source_filter)
    all_occurrences = []
    occurrences_truncated = False
    source_rows = []
    for note in notes:
        remaining = MAX_OCCURRENCES - len(all_occurrences)
        if remaining <= 0:
            occurrences = []
            occurrences_truncated = True
        else:
            occurrences, note_truncated = _extract_occurrences(note, remaining)
            occurrences_truncated = occurrences_truncated or note_truncated
        all_occurrences.extend(occurrences)
        source_rows.append({
            'source': _clean_text(note['source'], MAX_SOURCE_CHARS),
            'path': _clean_text(note['path'], MAX_SOURCE_CHARS + 16),
            'approved': True,
            'read_only': True,
            'commitments_found': len(occurrences),
        })
    clusters = _dedupe_occurrences(all_occurrences)
    tasks, kanban_present, tasks_truncated = _load_visible_tasks()
    all_commitments = []
    for cluster in clusters:
        match = _best_task_match(cluster['tokens'], tasks)
        all_commitments.append(_cluster_public(cluster, match))

    total_commitments = len(all_commitments)
    total_explicit = sum(1 for item in all_commitments if item['basis'] == 'explicit')
    total_inferred = sum(1 for item in all_commitments if item['basis'] == 'inferred')
    total_matched = sum(1 for item in all_commitments if item['matched_existing'])
    selected_commitments = all_commitments[:MAX_CANDIDATES]
    all_suggestions = [
        _suggestion(item) for item in all_commitments if not item['matched_existing']
    ]
    selected_suggestions = all_suggestions[:max_suggestions]
    cluster_truncated = any(
        item.get('sources_truncated') or item.get('owners_truncated')
        or item.get('due_dates_truncated')
        for item in all_commitments
    )
    truncated = (
        total_commitments > len(selected_commitments)
        or len(all_suggestions) > len(selected_suggestions)
        or note_counts['notes_truncated']
        or occurrences_truncated
        or cluster_truncated
    )
    return {
        'tool': 'reconcile_meeting_commitments',
        'mode': 'review_only',
        'bot': name,
        'read_only': True,
        'applied': False,
        'auto_created': False,
        'tasks_created': False,
        'outreach_performed': False,
        'participants_contacted': False,
        'policy_enforced': True,
        'observed_at': w.now(),
        'scope': {
            'bot': name,
            'source_filter': _clean_text(source_filter, 128),
            'policy_enforced': True,
        },
        'sources': source_rows,
        'note_scan': {
            **note_counts,
            'requested_source_present': bool(note_counts['requested_source_present']),
            'kanban_db_present': kanban_present,
            'tasks_truncated': tasks_truncated,
            'occurrences_truncated': occurrences_truncated,
            'max_occurrences': MAX_OCCURRENCES,
        },
        'commitments': selected_commitments,
        'candidates': selected_commitments,
        'suggestions': selected_suggestions,
        'counts': {
            'approved_notes_read': note_counts['approved_notes_read'],
            'total_commitments': total_commitments,
            'returned_commitments': len(selected_commitments),
            'explicit_commitments': total_explicit,
            'inferred_commitments': total_inferred,
            'matched_existing': total_matched,
            'total_suggestions': len(all_suggestions),
            'returned_suggestions': len(selected_suggestions),
            'tasks_created': 0,
            'outreach_attempts': 0,
        },
        'truncated': truncated,
        'notes': list(NOTES),
        'limitations': list(LIMITATIONS),
    }
