"""Fleet health, explicit credential onboarding, and read-only usage evidence."""
from collections import defaultdict
from datetime import datetime, timezone
import json
import math

import wave1 as w
from wave2 import allowed

b = None


def visible_bots():
    return [name for name in b._discovered_names() if allowed(name)]


def open_incidents():
    try:
        with b._read_sqlite(b.BASE / 'incidents.db', allow_closed_wal=True) as db:
            return dict(db.execute("SELECT bot, COUNT(*) FROM incidents WHERE state='open' GROUP BY bot"))
    except b.BridgeError:
        return {}


def get_fleet_overview(stale_after_seconds: int = 120) -> dict:
    """Summarize gateway evidence and health, schedules and incidents for visible bots."""
    if type(stale_after_seconds) is not int or stale_after_seconds < 1:
        raise b.BridgeError('stale_after_seconds must be a positive integer')
    health = w.get_gateway_health(stale_after_seconds)
    gateway = {key: health[key] for key in ('status', 'code_version', 'code_sha', 'update_channel',
                                            'heartbeat_fresh', 'heartbeat_age_seconds')}
    incidents = open_incidents()
    bots = []
    for name in visible_bots():
        status = w.get_bot_status(name, stale_after_seconds)
        bot = {key: status[key] for key in ('bot', 'status', 'served', 'parked', 'credential_state',
                                            'provider', 'model')}
        try:
            jobs = w.list_bot_jobs(name)['jobs']
            bot.update(job_count=len(jobs),
                       failed_jobs=sum(job['execution_status'] == 'failed' for job in jobs),
                       missed_jobs=sum(job['missed'] for job in jobs),
                       failed_deliveries=sum(job['delivery_status'] == 'failed' for job in jobs))
        except (b.BridgeError, OSError, ValueError) as exc:
            bot.update(job_count=None, failed_jobs=None, missed_jobs=None, failed_deliveries=None,
                       jobs_error=w.redact(str(exc)))
        bots.append(dict(bot, open_incidents=incidents.get(name, 0)))

    summary = dict(total_bots=len(bots),
                   healthy_bots=sum(bot['status'] == 'healthy' for bot in bots),
                   degraded_bots=sum(bot['status'] == 'degraded' for bot in bots),
                   unknown_bots=sum(bot['status'] == 'unknown' for bot in bots),
                   missing_api_keys=sum(bot['credential_state'] == 'missing' for bot in bots))
    summary.update({key: sum(bot[key] or 0 for bot in bots)
                    for key in ('open_incidents', 'failed_deliveries', 'missed_jobs')})
    return dict(gateway=w.redact(gateway), bots=bots, summary=summary, observed_at=w.now())


def provision_bot_api_key(bot: str, dry_run: bool = True) -> dict:
    """Preview or atomically install a missing per-profile API key."""
    if type(dry_run) is not bool:
        raise b.BridgeError('dry_run must be a boolean')
    name, home = b._profile_home(bot)
    result = dict(bot=name, status='already_configured', applied=False, credential_state='configured')
    existing = b._existing_key(home)
    if existing is not None:
        if not b._usable_key(existing):
            result.update(status='blocked', code='invalid_existing_key', credential_state='invalid')
    elif dry_run:
        result.update(status='preview', credential_state='missing', will_create_key=True)
    else:
        try:
            created = b._provision_key(name, home, require_missing=True) is not None
        except b.BridgeError:
            # An invalid assignment may have appeared after the initial inspection.
            current = b._existing_key(home)
            if current is None or b._usable_key(current):
                raise
            result.update(status='blocked', code='invalid_existing_key', credential_state='invalid')
        else:
            if not b._usable_key(b._existing_key(home)):
                raise b.BridgeError('Could not verify the installed API key')
            if created:
                result.update(status='provisioned', applied=True,
                              gateway_reload_note='Hermes gateway may require reload/profile refresh if the profile was previously served without a key')
    w.record_audit(name, 'provision_bot_api_key', 'admin', outcome=result['status'])
    return result


COUNTERS = ('cron_runs', 'cron_prompt_tokens', 'cron_completion_tokens', 'cron_total_tokens',
            'cron_errors', 'session_count', 'session_input_tokens', 'session_output_tokens',
            'session_total_tokens')
DURATION = ('duration_sum', 'duration_count')


def public_usage(counts):
    return {**{key: counts[key] for key in COUNTERS},
            'avg_duration_ms': round(counts['duration_sum'] / counts['duration_count'], 2)
            if counts['duration_count'] else None}


def counter(value):
    return value if type(value) is int and value >= 0 else 0


def bucket(value):
    return w.redact(value) if isinstance(value, str) and value else 'unknown'


def cron_usage(home, start, end):
    raw = b._trusted_read_text(w.cron_home(home) / 'usage_audit.jsonl') or ''
    for line in raw.splitlines():
        try:
            row = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if not isinstance(row, dict):
            continue
        stamp = w.epoch(row.get('ts'))
        if stamp is None or not start <= stamp <= end:
            continue
        prompt = counter(row.get('prompt_tokens'))
        completion = counter(row.get('completion_tokens'))
        total = row.get('total_tokens')
        duration = row.get('duration_ms')
        counts = dict(cron_runs=1, cron_prompt_tokens=prompt, cron_completion_tokens=completion,
                      cron_total_tokens=counter(total) if total is not None else prompt + completion,
                      cron_errors=int(bool(row.get('error'))))
        if type(duration) is int and 0 <= duration <= 2**63 - 1:
            counts.update(duration_sum=duration, duration_count=1)
        yield bucket(row.get('model')), bucket(row.get('job_id')), counts


def session_usage(home, start, end):
    with b._read_sqlite(home / 'state.db', allow_closed_wal=True) as db:
        columns = {row['name'] for row in db.execute('PRAGMA table_info(sessions)')}
        # Hermes stores UNIX timestamps. A schema without a timestamp cannot establish window membership.
        if 'started_at' not in columns:
            return []
        model = 'model' if 'model' in columns else 'NULL'
        inputs = 'COALESCE(input_tokens, 0)' if 'input_tokens' in columns else '0'
        outputs = 'COALESCE(output_tokens, 0)' if 'output_tokens' in columns else '0'
        total = f'{inputs} + {outputs}'
        if 'total_tokens' in columns:
            total = f'COALESCE(total_tokens, {total})'
        sums = ', '.join(f'SUM(CAST(({expr}) AS INTEGER))' for expr in (inputs, outputs, total))
        return db.execute(
            f'SELECT {model}, COUNT(*), {sums} '
            'FROM sessions WHERE started_at BETWEEN ? AND ? GROUP BY 1', (start, end)
        ).fetchall()


def add_counts(buckets, key, counts):
    target = buckets[key]
    for name, count in counts.items():
        target[name] += count


def gateway_metrics_today():
    metrics = w.gateway_state()
    for key in ('platforms', 'api_server', 'metrics', 'metrics_today'):
        metrics = metrics.get(key) if isinstance(metrics, dict) else None
    if not isinstance(metrics, dict):
        return None
    # Only the documented gateway-wide counters are exposed.
    result = {key: value for key in ('requests', 'messages', 'tokens', 'latency_p95_ms')
              if type(value := metrics.get(key)) in (int, float) and 0 <= value < math.inf}
    day = metrics.get('day')
    if isinstance(day, str):
        result['day'] = w.redact(day)
    return result


def get_bot_usage(bot: str = '', days: int = 7) -> dict:
    """Read cron and session usage in the requested window for policy-visible bots."""
    if type(days) is not int or not 1 <= days <= 90:
        raise b.BridgeError('days must be an integer between 1 and 90')
    names = [b._profile_home(bot)[0]] if bot != '' else visible_bots()
    observed = datetime.now(timezone.utc)
    end = observed.timestamp()
    start = end - days * 86400
    bots = []
    fleet = defaultdict(int)
    fleet_models = defaultdict(lambda: defaultdict(int))
    for name in names:
        w.authorize(name, 'read')
        _, home = b._profile_home(name)
        totals = defaultdict(int)
        models = defaultdict(lambda: defaultdict(int))
        jobs = defaultdict(lambda: defaultdict(int))
        errors = {}
        try:
            for model, job, counts in cron_usage(home, start, end):
                add_counts(models, model, counts)
                add_counts(jobs, job, counts)
        except (b.BridgeError, OSError) as exc:
            errors['cron'] = w.redact(str(exc))
        try:
            for model, count, inputs, outputs, total in session_usage(home, start, end):
                add_counts(models, bucket(model), dict(session_count=count,
                           session_input_tokens=int(inputs), session_output_tokens=int(outputs),
                           session_total_tokens=int(total)))
        except b.BridgeError as exc:
            errors['sessions'] = w.redact(str(exc))
        for model, counts in models.items():
            add_counts(fleet_models, model, counts)
            for key in COUNTERS + DURATION:
                totals[key] += counts[key]
                fleet[key] += counts[key]
        bots.append(dict(bot=name, **public_usage(totals), errors=errors,
                         by_model={key: public_usage(counts) for key, counts in models.items()},
                         by_job={key: public_usage(counts) for key, counts in jobs.items()}))
    return dict(days=days, bots=bots, totals=public_usage(fleet),
                by_model={key: public_usage(counts) for key, counts in fleet_models.items()},
                gateway_metrics_today=gateway_metrics_today(), observed_at=observed.isoformat())
