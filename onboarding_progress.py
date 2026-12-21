"""Read-only aggregate onboarding progress report for Hermes Bot Hub.

Summarizes supported aggregate onboarding events by funnel step for approved
test cohorts, including setup completion and drop-off. Only aggregate counts
from a strict allowlisted schema are read; individual identifiers, free-form
text, and customer contact data are rejected and never returned. Missing or
unavailable event sources remain explicitly unknown instead of being treated as
zero. This module never writes profiles, audit records, databases, sidecars,
locks, or policy files, and never calls network, model, or outreach helpers.
"""
import json
import os
import re
import stat

import wave1 as w

b = None

REPORT_VERSION = '1.0'

SOURCE_DEFS = {
    'provisioning': {
        'path': 'onboarding/provisioning_events.jsonl',
        'steps': ('requested', 'approved', 'workspace_created'),
    },
    'activation': {
        'path': 'onboarding/activation_events.jsonl',
        'steps': ('bot_created', 'first_message', 'setup_complete'),
    },
}
SOURCE_NAMES = tuple(SOURCE_DEFS)
STEPS = tuple(
    step for source_name in SOURCE_NAMES for step in SOURCE_DEFS[source_name]['steps']
)
STEP_SOURCE = {
    step: source_name
    for source_name in SOURCE_NAMES
    for step in SOURCE_DEFS[source_name]['steps']
}
EVENT_TYPES = ('entered', 'completed', 'dropped')
ROW_KEYS = frozenset({'cohort', 'step', 'event', 'count'})

COHORT_RE = re.compile(r'[a-z0-9][a-z0-9_-]{0,63}\Z')
MAX_COUNT = 10 ** 9
MAX_SOURCE_BYTES = 2 * 1024 * 1024
MAX_RECORDS = 10000
MAX_COHORTS = 50
MAX_POLICY_LIST = 200

SOURCE_POLICY_KEYS = (
    'allowed_onboarding_sources',
    'onboarding_sources',
    'allowed_event_sources',
    'event_sources',
    'allowed_sources',
)
COHORT_POLICY_KEYS = (
    'approved_onboarding_cohorts',
    'approved_test_cohorts',
    'approved_cohorts',
    'allowed_cohorts',
    'test_cohorts',
)

INVALID_POLICY = 'Invalid policy file; access denied'
DENIED_BOT = 'Policy denies access to this bot'
DENIED_TIER = 'Policy denies the requested tier: read'
DENIED_SOURCE = 'Policy denies access to this onboarding event source'
DENIED_COHORT = 'Policy denies access to this onboarding test cohort'

REASON_TEXT = {
    'source_not_in_scope': 'Event source is not in the approved policy scope',
    'missing_source': 'Event source file is missing; counts remain unknown',
    'unavailable_source': 'Event source is unavailable; counts remain unknown',
    'no_events': 'No aggregate events recorded for this cohort step; counts remain unknown',
    'incomplete_events': 'Missing aggregate event types for this step; counts remain unknown',
}

NOTES = [
    'Read-only aggregate report from local profile onboarding event files only; '
    'no profile writes, audit writes, locks, database creation, network calls, '
    'model invocations, policy changes, or customer outreach occurred.',
    'Supported event sources contain strict aggregate rows with only cohort, step, '
    'event, and integer count keys. Individual identifiers, free-form text, and '
    'customer contact fields are rejected and never echoed.',
    'Each observed step requires explicit aggregate counts for entered, completed, '
    'and dropped events. Missing event sources, unavailable files, and absent '
    'event rows stay unknown and are never reported as zero or estimated.',
    'Completion and drop-off rates are computed only from consistent aggregate '
    'counts; impossible counts are reported as inconsistent with unknown rates.',
]


# --------------------------------------------------------------------------------------
# Policy scope (bot, source, and approved test cohort)
# --------------------------------------------------------------------------------------

def _normalize_source_value(value):
    if not isinstance(value, str):
        raise b.BridgeError(INVALID_POLICY)
    text = value.strip().lower()
    if text not in SOURCE_DEFS:
        raise b.BridgeError(INVALID_POLICY)
    return text


def _normalize_cohort_value(value):
    if not isinstance(value, str):
        raise b.BridgeError(INVALID_POLICY)
    text = value.strip().lower()
    if not COHORT_RE.fullmatch(text):
        raise b.BridgeError(INVALID_POLICY)
    return text


def _validate_policy_list(values, normalizer):
    if not isinstance(values, list) or len(values) > MAX_POLICY_LIST:
        raise b.BridgeError(INVALID_POLICY)
    return {normalizer(item) for item in values}


def _resolve_policy_value(bot, value, normalizer):
    if isinstance(value, dict):
        for map_bot, mapped in value.items():
            if (not isinstance(map_bot, str)
                    or (map_bot != '*' and not b.PROFILE_ID.fullmatch(map_bot))):
                raise b.BridgeError(INVALID_POLICY)
            _validate_policy_list(mapped, normalizer)
        if bot in value:
            value = value[bot]
        elif '*' in value:
            value = value['*']
        else:
            return set()
    return _validate_policy_list(value, normalizer)


def _policy_restrictions(policy, bot, keys, normalizer):
    if policy is None:
        return []
    bots = policy.get('bots', {})
    if not isinstance(bots, dict):
        raise b.BridgeError(INVALID_POLICY)
    entry = bots.get(bot, {})
    if not isinstance(entry, dict):
        raise b.BridgeError(INVALID_POLICY)
    restrictions = []
    for key in keys:
        if key in policy:
            restrictions.append(
                _resolve_policy_value(bot, policy[key], normalizer))
        if key in entry:
            restrictions.append(
                _validate_policy_list(entry[key], normalizer))
    return restrictions


def _allowed_sources(policy, bot):
    restrictions = _policy_restrictions(
        policy, bot, SOURCE_POLICY_KEYS, _normalize_source_value)
    if not restrictions:
        return set(SOURCE_NAMES)
    allowed = set(restrictions[0])
    for restriction in restrictions[1:]:
        allowed &= restriction
    return allowed


def _approved_cohort_predicate(policy, bot):
    restrictions = _policy_restrictions(
        policy, bot, COHORT_POLICY_KEYS, _normalize_cohort_value)
    if not restrictions:
        # Without an explicit approval list, only IDs that declare themselves
        # as test cohorts are eligible.
        return lambda cohort: cohort.startswith('test-')
    return lambda cohort: all(cohort in restriction for restriction in restrictions)


# --------------------------------------------------------------------------------------
# Trusted read-only source handling
# --------------------------------------------------------------------------------------

def _source_descriptor(name):
    definition = SOURCE_DEFS[name]
    return {
        'name': name,
        'kind': 'profile-jsonl',
        'path': definition['path'],
        'steps': list(definition['steps']),
        'read_only': True,
        'status': 'missing',
        'error': None,
        'records_read': 0,
        'valid_records': 0,
        'invalid_records': 0,
    }


def _read_source(home, name):
    """Read one aggregate event JSONL source with trusted-file checks."""
    descriptor = _source_descriptor(name)
    directory = home / 'onboarding'
    path = home / SOURCE_DEFS[name]['path']

    try:
        dir_info = directory.lstat()
    except FileNotFoundError:
        descriptor['error'] = 'Event source file is missing'
        return descriptor, None
    except OSError:
        descriptor.update(
            status='unavailable', error='Event source directory is unavailable')
        return descriptor, None
    if (stat.S_ISLNK(dir_info.st_mode) or not stat.S_ISDIR(dir_info.st_mode)
            or dir_info.st_uid != os.getuid()
            or stat.S_IMODE(dir_info.st_mode) & 0o022):
        descriptor.update(
            status='unavailable', error='Event source directory is unavailable')
        return descriptor, None

    try:
        info = path.lstat()
    except FileNotFoundError:
        descriptor['error'] = 'Event source file is missing'
        return descriptor, None
    except OSError:
        descriptor.update(
            status='unavailable', error='Event source file is unavailable')
        return descriptor, None
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid() or info.st_nlink != 1):
        descriptor.update(
            status='unavailable', error='Event source file is unavailable or untrusted')
        return descriptor, None
    if stat.S_IMODE(info.st_mode) & 0o077:
        descriptor.update(
            status='unavailable', error='Event source file permissions are too broad')
        return descriptor, None

    try:
        fd = os.open(
            path,
            os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
            | getattr(os, 'O_NONBLOCK', 0),
        )
    except OSError:
        descriptor.update(
            status='unavailable', error='Event source file is unavailable')
        return descriptor, None
    try:
        opened = os.fstat(fd)
        if (not stat.S_ISREG(opened.st_mode) or opened.st_uid != os.getuid()
                or opened.st_nlink != 1
                or stat.S_IMODE(opened.st_mode) & 0o077):
            descriptor.update(
                status='unavailable', error='Event source file is unavailable or untrusted')
            return descriptor, None
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_SOURCE_BYTES:
                descriptor.update(
                    status='unavailable', error='Event source file exceeds size limit')
                return descriptor, None
            chunks.append(chunk)
    except OSError:
        descriptor.update(
            status='unavailable', error='Event source file is unreadable')
        return descriptor, None
    finally:
        os.close(fd)

    try:
        text = b''.join(chunks).decode('utf-8')
    except UnicodeDecodeError:
        descriptor.update(
            status='unavailable', error='Event source file is not valid UTF-8')
        return descriptor, None

    rows = []
    invalid = 0
    records = 0
    steps = set(SOURCE_DEFS[name]['steps'])
    for raw_line in text.splitlines():
        if not raw_line.strip():
            continue
        records += 1
        if records > MAX_RECORDS:
            descriptor.update(
                status='unavailable', error='Event source has too many records')
            return descriptor, None
        try:
            obj = json.loads(raw_line)
        except (ValueError, TypeError, RecursionError):
            invalid += 1
            continue
        if not isinstance(obj, dict) or set(obj.keys()) != ROW_KEYS:
            invalid += 1
            continue
        cohort = obj.get('cohort')
        step = obj.get('step')
        event = obj.get('event')
        count = obj.get('count')
        if (not isinstance(cohort, str) or not COHORT_RE.fullmatch(cohort)
                or not isinstance(step, str) or step not in steps
                or not isinstance(event, str) or event not in EVENT_TYPES
                or type(count) is not int or isinstance(count, bool)
                or not 0 <= count <= MAX_COUNT):
            invalid += 1
            continue
        rows.append({'cohort': cohort, 'step': step, 'event': event, 'count': count})

    descriptor.update(
        status='ok',
        records_read=records,
        valid_records=len(rows),
        invalid_records=invalid,
    )
    return descriptor, rows


# --------------------------------------------------------------------------------------
# Aggregate derivation
# --------------------------------------------------------------------------------------

def _rate(numerator, denominator):
    if denominator <= 0:
        return None
    return round(numerator / denominator, 6)


def _unknown_step(step, source, reason_code):
    return {
        'step': step,
        'source': source,
        'status': 'unknown',
        'reason_code': reason_code,
        'reason': REASON_TEXT[reason_code],
        'entered': None,
        'completed': None,
        'dropped': None,
        'in_progress': None,
        'completion_rate': None,
        'drop_off_rate': None,
        'quality': None,
    }


def _build_step(step, source, events):
    if any(event not in events for event in EVENT_TYPES):
        return _unknown_step(step, source, 'incomplete_events')
    entered = events['entered']
    completed = events['completed']
    dropped = events['dropped']
    quality = 'ok'
    if entered is not None:
        if ((completed is not None and completed > entered)
                or (dropped is not None and dropped > entered)
                or (completed is not None and dropped is not None
                    and completed + dropped > entered)):
            quality = 'inconsistent'
    completion_rate = None
    drop_off_rate = None
    in_progress = None
    if quality == 'ok':
        if entered is not None and completed is not None:
            completion_rate = _rate(completed, entered)
        if entered is not None and dropped is not None:
            drop_off_rate = _rate(dropped, entered)
        if entered is not None and completed is not None and dropped is not None:
            in_progress = entered - completed - dropped
    return {
        'step': step,
        'source': source,
        'status': 'observed',
        'reason_code': None,
        'reason': None,
        'entered': entered,
        'completed': completed,
        'dropped': dropped,
        'in_progress': in_progress,
        'completion_rate': completion_rate,
        'drop_off_rate': drop_off_rate,
        'quality': quality,
    }


def _conversion(previous, current):
    result = {
        'from': previous['step'],
        'to': current['step'],
        'from_completed': None,
        'to_entered': None,
        'converted': None,
        'drop_off': None,
        'conversion_rate': None,
        'status': 'unknown',
    }
    if previous['status'] != 'observed' or current['status'] != 'observed':
        return result
    if previous['completed'] is None or current['entered'] is None:
        return result
    if current['entered'] > previous['completed']:
        result['status'] = 'inconsistent'
        return result
    result.update(
        status='observed',
        from_completed=previous['completed'],
        to_entered=current['entered'],
        converted=current['entered'],
        drop_off=previous['completed'] - current['entered'],
        conversion_rate=_rate(current['entered'], previous['completed']),
    )
    return result


def _build_cohort(cohort, aggregate, descriptors, effective_sources):
    descriptor_map = {item['name']: item for item in descriptors}
    steps = []
    for step in STEPS:
        source = STEP_SOURCE[step]
        if source not in effective_sources:
            steps.append(_unknown_step(step, source, 'source_not_in_scope'))
            continue
        descriptor = descriptor_map[source]
        if descriptor['status'] == 'missing':
            steps.append(_unknown_step(step, source, 'missing_source'))
            continue
        if descriptor['status'] != 'ok':
            steps.append(_unknown_step(step, source, 'unavailable_source'))
            continue
        events = {}
        for event in EVENT_TYPES:
            if (step, event) in aggregate:
                events[event] = aggregate[(step, event)]
        if not events:
            steps.append(_unknown_step(step, source, 'no_events'))
            continue
        steps.append(_build_step(step, source, events))

    conversions = [
        _conversion(previous, current)
        for previous, current in zip(steps, steps[1:])
    ]
    observed_steps = [step for step in steps if step['status'] == 'observed']
    unknown_steps = [step['step'] for step in steps if step['status'] == 'unknown']
    all_observed = len(observed_steps) == len(STEPS)
    if all_observed:
        overall_status = 'observed'
    elif observed_steps:
        overall_status = 'partial'
    else:
        overall_status = 'unknown'
    final = steps[-1]
    setup_completed = None
    setup_completion_rate = None
    drop_off_total = None
    if all_observed:
        setup_completed = final['completed']
        setup_completion_rate = final['completion_rate']
        if all(step['dropped'] is not None for step in steps):
            drop_off_total = sum(step['dropped'] for step in steps)
    observed_drop_off_total = None
    if observed_steps and all(
            step['dropped'] is not None for step in observed_steps):
        observed_drop_off_total = sum(
            step['dropped'] for step in observed_steps)
    return {
        'cohort': cohort,
        'steps': steps,
        'conversions': conversions,
        'overall': {
            'status': overall_status,
            'setup_completed': setup_completed,
            'setup_completion_rate': setup_completion_rate,
            'drop_off_total': drop_off_total,
            'observed_drop_off_total': observed_drop_off_total,
            'observed_steps': [step['step'] for step in observed_steps],
            'unknown_steps': unknown_steps,
        },
    }


# --------------------------------------------------------------------------------------
# Public tool
# --------------------------------------------------------------------------------------

def generate_onboarding_progress_report(
    bot: str,
    cohort: str = '',
    source: str = 'all',
) -> dict:
    """Report aggregate approved test-cohort onboarding progress without writes.

    Reads aggregate onboarding events for one Hermes profile and summarizes
    completion and drop-off by supported funnel step. Missing or unavailable
    sources remain explicitly unknown. No customer identifiers are accepted or
    returned, no customer contact occurs, and no state is written.
    """
    if not isinstance(bot, str):
        raise b.BridgeError('Bot name must be a string')
    name = bot.strip().lower()
    # Policy tier and bot scope are enforced before profile existence or reads.
    w.authorize(name, 'read')
    policy = w.policy()

    if not isinstance(cohort, str):
        raise b.BridgeError('cohort must be a string')
    requested_cohort = cohort.strip().lower()
    if requested_cohort and not COHORT_RE.fullmatch(requested_cohort):
        raise b.BridgeError(
            "Invalid cohort id. Use lowercase letters, digits, '-' or '_' "
            "(1-64 characters).")

    if not isinstance(source, str):
        raise b.BridgeError('source must be a string')
    source_text = source.strip().lower()
    if source_text in ('', 'all'):
        source_arg = 'all'
    elif source_text in SOURCE_DEFS:
        source_arg = source_text
    else:
        raise b.BridgeError("source must be 'all' or a supported onboarding event source")

    # Validate scope policy early so malformed policy always fails closed.
    allowed_sources = _allowed_sources(policy, name)
    cohort_approved = _approved_cohort_predicate(policy, name)

    if source_arg == 'all':
        effective_sources = [
            source_name for source_name in SOURCE_NAMES
            if source_name in allowed_sources
        ]
        if not effective_sources:
            raise b.BridgeError(DENIED_SOURCE)
    else:
        if source_arg not in allowed_sources:
            raise b.BridgeError(DENIED_SOURCE)
        effective_sources = [source_arg]
    effective_set = set(effective_sources)

    if requested_cohort and not cohort_approved(requested_cohort):
        raise b.BridgeError(DENIED_COHORT)

    name, home = b._profile_home(name)
    generated_at = w.now()

    descriptors = []
    rows_by_source = {}
    for source_name in SOURCE_NAMES:
        if source_name not in effective_set:
            continue
        descriptor, rows = _read_source(home, source_name)
        descriptors.append(descriptor)
        rows_by_source[source_name] = rows or []

    if requested_cohort:
        cohorts = [requested_cohort]
        cohorts_truncated = False
    else:
        discovered = set()
        for source_name in effective_sources:
            for row in rows_by_source[source_name]:
                discovered.add(row['cohort'])
        approved = sorted(
            item for item in discovered if cohort_approved(item))
        cohorts = approved[:MAX_COHORTS]
        cohorts_truncated = len(approved) > len(cohorts)

    cohort_entries = []
    used_counts = {source_name: 0 for source_name in effective_sources}
    for cohort_id in cohorts:
        aggregate = {}
        for source_name in effective_sources:
            for row in rows_by_source[source_name]:
                if row['cohort'] != cohort_id:
                    continue
                used_counts[source_name] += 1
                key = (row['step'], row['event'])
                aggregate[key] = aggregate.get(key, 0) + row['count']
        cohort_entries.append(
            _build_cohort(
                cohort_id, aggregate, descriptors, effective_sources))

    for descriptor in descriptors:
        descriptor['records_used'] = used_counts.get(descriptor['name'], 0)

    missing_sources = []
    for descriptor in descriptors:
        if descriptor['status'] == 'ok':
            continue
        missing_sources.append({
            'name': descriptor['name'],
            'status': descriptor['status'],
            'reason': descriptor['error'],
            'steps': list(SOURCE_DEFS[descriptor['name']]['steps']),
        })

    unknown_step_map = {}
    for entry in cohort_entries:
        for step in entry['steps']:
            if step['status'] != 'unknown':
                continue
            key = (step['step'], step['source'], step['reason_code'])
            unknown_step_map[key] = {
                'step': step['step'],
                'source': step['source'],
                'reason_code': step['reason_code'],
                'reason': step['reason'],
            }
    unknown_steps = [
        unknown_step_map[key] for key in sorted(unknown_step_map)
    ]
    has_missing_data = bool(missing_sources or unknown_steps)

    missing_data = {
        'has_missing_data': has_missing_data,
        'missing_sources': missing_sources,
        'missing_source_names': [item['name'] for item in missing_sources],
        'unknown_steps': unknown_steps,
        'unknown_step_names': sorted({item['step'] for item in unknown_steps}),
        'note': (
            'Missing or unavailable event sources and absent aggregate events '
            'stay unknown; they are never reported as zero or estimated.'
        ),
    }

    summary = {
        'read_only': True,
        'cohorts_reported': len(cohort_entries),
        'cohorts_truncated': cohorts_truncated,
        'sources_ok': sum(
            1 for descriptor in descriptors if descriptor['status'] == 'ok'),
        'sources_missing': sum(
            1 for descriptor in descriptors if descriptor['status'] == 'missing'),
        'sources_unavailable': sum(
            1 for descriptor in descriptors if descriptor['status'] == 'unavailable'),
        'has_missing_data': has_missing_data,
    }

    report = {
        'report_version': REPORT_VERSION,
        'generated_at': generated_at,
        'read_only': True,
        'applied': False,
        'mutated': False,
        'writes_performed': False,
        'audit_performed': False,
        'outreach_sent': False,
        'customer_contact': False,
        'policy_enforced': True,
        'policy_active': policy is not None,
        'bot': name,
        'scope': {
            'cohort': requested_cohort or None,
            'source': source_arg,
            'approved_sources': [
                source_name for source_name in SOURCE_NAMES
                if source_name in allowed_sources
            ],
            'selected_sources': effective_sources,
            'supported_sources': list(SOURCE_NAMES),
            'supported_steps': list(STEPS),
            'supported_events': list(EVENT_TYPES),
            'max_cohorts': MAX_COHORTS,
        },
        'sources': descriptors,
        'cohorts': cohort_entries,
        'cohort_count': len(cohort_entries),
        'cohorts_truncated': cohorts_truncated,
        'missing_data': missing_data,
        'summary': summary,
        'notes': list(NOTES),
    }
    return w.redact(report)
