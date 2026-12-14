"""Fleet health, explicit credential onboarding, and read-only usage evidence."""
from collections import defaultdict
from datetime import datetime, timezone
import json
import math
import time

import wave1 as w
from wave2 import allowed
import usage_attribution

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
                                            'api_credential_state', 'provider_authenticated', 'inference_ready',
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
    return usage_attribution._bucket(value)


def _error_text(exc):
    return usage_attribution._redact(str(exc), 300) or 'Usage source is unavailable'


def cron_usage(home, start, end):
    usage_attribution.b = b
    for row in usage_attribution.cron_usage_rows(home, start, end):
        yield row['model'], row['job_id'], row['counts']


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


def _merge_attribution(target, extra):
    if not isinstance(extra, dict):
        return
    preserved = {key: target[key] for key in COUNTERS + ('avg_duration_ms',) if key in target}
    for key, value in extra.items():
        if key in COUNTERS or key == 'avg_duration_ms':
            continue
        target[key] = value
    target.update(preserved)


def get_bot_usage(bot: str = '', days: int = 7) -> dict:
    """Read cron and session usage in the requested window for policy-visible bots."""
    if type(days) is not int or not 1 <= days <= 90:
        raise b.BridgeError('days must be an integer between 1 and 90')
    names = [b._profile_home(bot)[0]] if bot != '' else visible_bots()
    observed = datetime.now(timezone.utc)
    end = observed.timestamp()
    start = end - days * 86400
    bots = []
    bot_attributions = []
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
        except Exception as exc:
            errors['cron'] = _error_text(exc)
        try:
            for model, count, inputs, outputs, total in session_usage(home, start, end):
                add_counts(models, bucket(model), dict(
                    session_count=usage_attribution._legacy_sql_int(count),
                    session_input_tokens=usage_attribution._legacy_sql_int(inputs),
                    session_output_tokens=usage_attribution._legacy_sql_int(outputs),
                    session_total_tokens=usage_attribution._legacy_sql_int(total),
                ))
        except Exception as exc:
            errors['sessions'] = _error_text(exc)
        for model, counts in models.items():
            add_counts(fleet_models, model, counts)
            for key in COUNTERS + DURATION:
                totals[key] += counts[key]
                fleet[key] += counts[key]
        public_models = {key: public_usage(counts) for key, counts in models.items()}
        public_jobs = {key: public_usage(counts) for key, counts in jobs.items()}
        usage_attribution.b = b
        existing_totals = {key: totals.get(key, 0) for key in COUNTERS + DURATION}
        try:
            attr = usage_attribution.attribute_bot(
                name, home, start, end, existing_totals=existing_totals
            )
        except Exception as exc:
            reason = _error_text(exc)
            errors['attribution'] = reason
            attr = usage_attribution.unavailable_attribution(
                name, existing_totals=existing_totals, reason=reason
            )
        model_extra = attr.pop('model_extra', {}) or {}
        job_extra = attr.pop('job_extra', {}) or {}
        attr.pop('by_model', None)
        attr.pop('by_job', None)
        attr.pop('bot', None)
        merged_models = {}
        for key, base in public_models.items():
            entry = dict(base)
            _merge_attribution(entry, model_extra.get(key))
            merged_models[key] = entry
        for key, extra in model_extra.items():
            if key not in merged_models and isinstance(extra, dict):
                merged_models[key] = dict(extra)
        merged_jobs = {}
        for key, base in public_jobs.items():
            entry = dict(base)
            _merge_attribution(entry, job_extra.get(key))
            merged_jobs[key] = entry
        for key, extra in job_extra.items():
            if key not in merged_jobs and isinstance(extra, dict):
                merged_jobs[key] = dict(extra)
        bot_entry = dict(bot=name, **public_usage(totals), errors=errors,
                         by_model=merged_models, by_job=merged_jobs)
        for key in ('by_run', 'by_run_truncated', 'by_run_total', 'by_context', 'by_source',
                    'cache', 'provenance', 'reconciliation', 'measurement_policy', 'notes'):
            bot_entry[key] = attr.get(key)
        bots.append(bot_entry)
        bot_attributions.append(dict(bot=name, **attr, model_extra=model_extra))

    fleet_totals = public_usage(fleet)
    fleet_existing_totals = {key: fleet.get(key, 0) for key in COUNTERS + DURATION}
    root_models = {key: public_usage(counts) for key, counts in fleet_models.items()}
    usage_attribution.b = b
    try:
        root_attr = usage_attribution.aggregate_fleet(
            bot_attributions, existing_totals=fleet_existing_totals
        )
    except Exception as exc:
        reason = _error_text(exc)
        fallback = usage_attribution.unavailable_attribution(
            'fleet', existing_totals=fleet_existing_totals, reason=reason
        )
        root_attr = usage_attribution.aggregate_fleet(
            [fallback], existing_totals=fleet_existing_totals
        )
    root_model_extra = root_attr.pop('model_extra', {}) or {}
    root_models_merged = {}
    for key, base in root_models.items():
        entry = dict(base)
        _merge_attribution(entry, root_model_extra.get(key))
        root_models_merged[key] = entry
    for key, extra in root_model_extra.items():
        if key not in root_models_merged and isinstance(extra, dict):
            root_models_merged[key] = dict(extra)
    result = dict(days=days, bots=bots, totals=fleet_totals,
                  by_model=root_models_merged,
                  gateway_metrics_today=gateway_metrics_today(), observed_at=observed.isoformat())
    for key in ('by_run', 'by_run_truncated', 'by_run_total', 'by_context', 'by_source',
                'cache', 'provenance', 'reconciliation', 'measurement_policy', 'notes'):
        result[key] = root_attr.get(key)
    return result


# Allowlisted inference-provider environment variable mappings.
# Never include API_SERVER_KEY, messaging tokens, HERMES_HOME, or OAuth auth.json.
PROVIDER_ENV_KEYS = {
    'opencode-go': ('OPENCODE_GO_API_KEY',),
    'opencode': ('OPENCODE_API_KEY',),
    'openrouter': ('OPENROUTER_API_KEY',),
    'openai': ('OPENAI_API_KEY',),
    'anthropic': ('ANTHROPIC_API_KEY',),
    'deepseek': ('DEEPSEEK_API_KEY',),
    'google': ('GEMINI_API_KEY', 'GOOGLE_API_KEY'),
    'gemini': ('GEMINI_API_KEY', 'GOOGLE_API_KEY'),
    'xai': ('XAI_API_KEY',),
    'groq': ('GROQ_API_KEY',),
    'mistral': ('MISTRAL_API_KEY',),
    'glm': ('GLM_API_KEY', 'ZHIPU_API_KEY'),
    'zhipu': ('ZHIPU_API_KEY', 'GLM_API_KEY'),
    'minimax': ('MINIMAX_API_KEY',),
    'moonshot': ('MOONSHOT_API_KEY',),
    'together': ('TOGETHER_API_KEY',),
    'fireworks': ('FIREWORKS_API_KEY',),
    'perplexity': ('PERPLEXITY_API_KEY',),
    'nous': ('NOUS_API_KEY',),
    'ollama': ('OLLAMA_API_KEY',),
}

PROVIDER_OPTIONAL_ENV_KEYS = {
    'opencode-go': ('OPENCODE_GO_BASE_URL',),
    'opencode': ('OPENCODE_BASE_URL',),
    'openai': ('OPENAI_BASE_URL',),
    'anthropic': ('ANTHROPIC_BASE_URL',),
    'ollama': ('OLLAMA_HOST', 'OLLAMA_BASE_URL'),
}

# Providers that may authenticate via auth.json OAuth even without an env API key.
OAUTH_CAPABLE_PROVIDERS = frozenset({'nous', 'anthropic', 'openai', 'openai-codex', 'google', 'gemini'})


def _usable_provider_secret(value):
    if not isinstance(value, str):
        return False
    cleaned = value.strip()
    if len(cleaned) < 8:
        return False
    lowered = cleaned.lower()
    return not any(tok in lowered for tok in ('changeme', 'change-me', 'placeholder', 'your-key', 'your_key'))


def _normalize_provider(provider):
    if not isinstance(provider, str) or not provider.strip():
        raise b.BridgeError('Provider name must be a non-empty string')
    slug = provider.strip().lower()
    if any(c in slug for c in '\r\n\x00/\\ '):
        raise b.BridgeError('Invalid provider name')
    return slug


def profile_provider_auth(home):
    """Inspect profile-local .env and auth.json presence without exposing any secret values."""
    env_vars = b._read_env_vars(home)
    auth_json = home / 'auth.json'
    auth_json_present = auth_json.is_file() and not auth_json.is_symlink()
    providers = {}
    authenticated = []
    for slug, key_names in PROVIDER_ENV_KEYS.items():
        present = [k for k in key_names if _usable_provider_secret(env_vars.get(k))]
        optional_present = [k for k in PROVIDER_OPTIONAL_ENV_KEYS.get(slug, ()) if (env_vars.get(k) or '').strip()]
        has_env = bool(present)
        if has_env:
            authenticated.append(slug)
        providers[slug] = dict(
            provider=slug,
            env_vars=list(key_names),
            configured_env_vars=present,
            configured_optional_vars=optional_present,
            authenticated=has_env,
            source='profile_env' if has_env else ('auth_json_possible' if auth_json_present and slug in OAUTH_CAPABLE_PROVIDERS else 'missing'),
        )
    return dict(
        authenticated_providers=sorted(authenticated),
        auth_json_present=auth_json_present,
        providers=providers,
    )


def provider_authenticated_in_profile(provider, auth_info):
    """Return True/False/'unknown' for whether *provider* is authenticated in this profile."""
    if not isinstance(provider, str) or not provider.strip():
        return False
    slug = provider.strip().lower()
    entry = auth_info['providers'].get(slug)
    if entry is None:
        return 'unknown'
    if entry['authenticated']:
        return True
    if slug in OAUTH_CAPABLE_PROVIDERS and auth_info.get('auth_json_present'):
        return 'unknown'
    return False


def get_bot_provider_auth_status(bot: str, provider: str = '') -> dict:
    """Report profile-scoped inference provider authentication readiness separately from API_SERVER_KEY."""
    if not isinstance(provider, str):
        raise b.BridgeError('provider must be a string')
    name, home = b._profile_home(bot)
    key = b._existing_key(home)
    api_state = 'configured' if b._usable_key(key) else ('invalid' if key else 'missing')
    configured = w.route(home)
    auth_info = profile_provider_auth(home)
    filter_slug = _normalize_provider(provider) if provider.strip() else ''

    if filter_slug:
        if filter_slug in auth_info['providers']:
            rows = [auth_info['providers'][filter_slug]]
        else:
            rows = [dict(
                provider=filter_slug,
                env_vars=[],
                configured_env_vars=[],
                configured_optional_vars=[],
                authenticated='unknown',
                source='unmapped_provider',
            )]
    else:
        rows = [auth_info['providers'][slug] for slug in sorted(auth_info['providers'])]

    configured_prov = configured.get('provider') or ''
    configured_prov_auth = (
        provider_authenticated_in_profile(configured_prov, auth_info)
        if configured_prov else False
    )
    inference_ready = bool(
        api_state == 'configured'
        and configured_prov
        and configured.get('model')
        and configured_prov_auth is not False
    )
    return dict(
        bot=name,
        api_credential_state=api_state,
        credential_state=api_state,
        configured_model=configured,
        configured_provider_authenticated=configured_prov_auth,
        inference_ready=inference_ready,
        authenticated_providers=auth_info['authenticated_providers'],
        auth_json_present=auth_info['auth_json_present'],
        providers=rows,
        observed_at=w.now(),
    )


def sync_bot_provider_credentials(
    bot: str,
    providers: list[str],
    source_bot: str = 'default',
    overwrite: bool = False,
    dry_run: bool = True,
) -> dict:
    """Explicitly copy allowlisted provider API keys from an authorized source profile into a bot's .env.

    Secret values are never returned, logged, or audited; only variable names and statuses are reported.
    OAuth auth.json files, API_SERVER_KEY, and messaging tokens are never copied.
    """
    if type(overwrite) is not bool or type(dry_run) is not bool:
        raise b.BridgeError('overwrite and dry_run must be booleans')
    if not isinstance(providers, list) or not providers or not all(isinstance(x, str) and x.strip() for x in providers):
        raise b.BridgeError('providers must be a non-empty list of provider slugs')
    if not isinstance(source_bot, str) or not source_bot.strip():
        raise b.BridgeError('source_bot must be "default" or a valid profile ID')

    target_name, target_home = b._profile_home(bot)
    source_norm = source_bot.strip().lower()
    if source_norm == target_name:
        raise b.BridgeError('source_bot and target bot must be different')
    if source_norm == 'default':
        source_home = b.PROFILES.parent
        if not source_home.is_dir():
            raise b.BridgeError('Default Hermes home directory is unavailable')
    else:
        source_norm, source_home = b._profile_home(source_norm)

    normalized_providers = []
    seen = set()
    for raw in providers:
        slug = _normalize_provider(raw)
        if slug not in PROVIDER_ENV_KEYS:
            raise b.BridgeError(f'Unsupported provider for credential sync: {slug}')
        if slug not in seen:
            seen.add(slug)
            normalized_providers.append(slug)

    w.authorize_provider_credential_sync(target_name, source_norm, normalized_providers)

    source_env = b._read_env_vars(source_home)
    target_env = b._read_env_vars(target_home)

    to_write = {}
    skipped_existing = []
    missing_in_source = []
    for slug in normalized_providers:
        primary_keys = PROVIDER_ENV_KEYS[slug]
        found_primary = False
        for env_key in primary_keys:
            val = source_env.get(env_key)
            if _usable_provider_secret(val):
                found_primary = True
                if not overwrite and _usable_provider_secret(target_env.get(env_key)):
                    skipped_existing.append(env_key)
                else:
                    to_write[env_key] = val
        if not found_primary:
            missing_in_source.append(slug)
            continue
        for opt_key in PROVIDER_OPTIONAL_ENV_KEYS.get(slug, ()):
            opt_val = (source_env.get(opt_key) or '').strip()
            if opt_val:
                if not overwrite and (target_env.get(opt_key) or '').strip():
                    skipped_existing.append(opt_key)
                else:
                    to_write[opt_key] = opt_val

    result = dict(
        bot=target_name,
        source_bot=source_norm,
        providers=normalized_providers,
        dry_run=dry_run,
        overwrite=overwrite,
        applied=False,
        will_copy_keys=sorted(to_write.keys()),
        copied_keys=[],
        skipped_existing_keys=sorted(set(skipped_existing)),
        missing_in_source_providers=missing_in_source,
        observed_at=w.now(),
    )

    if dry_run:
        result['status'] = 'preview' if to_write else ('missing_in_source' if missing_in_source else 'already_configured')
        return result

    if to_write:
        b._atomic_install_env_vars(target_home, to_write)
        result['applied'] = True
        result['copied_keys'] = sorted(to_write.keys())
        result['status'] = 'synced' if not missing_in_source else 'partial_sync'
        result['gateway_reload_note'] = (
            'Hermes gateway may require reload/profile refresh if the profile was previously served '
            'without these provider credentials.'
        )
    else:
        result['status'] = 'missing_in_source' if missing_in_source else 'already_configured'

    result['provider_auth'] = get_bot_provider_auth_status(target_name)
    w.record_audit(target_name, 'sync_bot_provider_credentials', 'admin', outcome=result['status'])
    return result


async def test_bot_inference(
    bot: str,
    prompt: str = 'Reply with OK.',
    max_tokens: int = 16,
    timeout_seconds: int = 20,
) -> dict:
    """Run a lightweight profile-scoped inference probe to verify end-to-end model readiness."""
    if not isinstance(prompt, str) or not prompt.strip() or len(prompt) > 500:
        raise b.BridgeError('prompt must be 1-500 characters')
    if type(max_tokens) is not int or not 1 <= max_tokens <= 64:
        raise b.BridgeError('max_tokens must be an integer from 1 to 64')
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 60:
        raise b.BridgeError('timeout_seconds must be an integer from 1 to 60')

    name, home = b._profile_home(bot)
    configured = w.route(home)
    key = b._existing_key(home)
    api_state = 'configured' if b._usable_key(key) else ('invalid' if key else 'missing')
    auth_info = profile_provider_auth(home)
    prov = configured.get('provider') or ''
    model = configured.get('model') or ''
    prov_auth = provider_authenticated_in_profile(prov, auth_info) if prov else False

    base = dict(
        bot=name,
        provider=prov,
        model=model,
        api_credential_state=api_state,
        provider_authenticated=prov_auth,
        observed_at=w.now(),
    )
    if api_state != 'configured':
        return dict(base, ready=False, code='api_key_missing',
                    error='Bot Hub API_SERVER_KEY is missing or invalid for this profile')
    if not prov or not model:
        return dict(base, ready=False, code='model_not_configured',
                    error='No primary provider/model is configured for this profile')
    if prov_auth is False:
        return dict(base, ready=False, code='provider_not_authenticated',
                    error=f'Provider "{prov}" has no usable credential in this profile .env')

    api_model = 'hermes-agent'
    models_resp = await b._api(name, 'GET', '/v1/models', timeout=min(5.0, float(timeout_seconds)), existing_only=True)
    if isinstance(models_resp, dict) and isinstance(models_resp.get('data'), list) and models_resp['data']:
        first = models_resp['data'][0]
        if isinstance(first, dict) and isinstance(first.get('id'), str) and first['id'].strip():
            api_model = first['id'].strip()

    started = time.monotonic()
    resp = await b._api(
        name,
        'POST',
        '/v1/chat/completions',
        payload={
            'model': api_model,
            'messages': [{'role': 'user', 'content': prompt.strip()}],
            'max_tokens': max_tokens,
            'temperature': 0,
            'stream': False,
        },
        timeout=float(timeout_seconds),
        existing_only=True,
    )
    latency_ms = round((time.monotonic() - started) * 1000, 1)
    if resp.get('error'):
        err = w.redact(resp['error'])
        lowered = str(err).lower()
        code = resp.get('code') or (
            'provider_not_authenticated'
            if any(p in lowered for p in ('not connected', 'no api key', 'unauthorized', 'invalid api key', 'authentication'))
            else 'inference_failed'
        )
        w.record_audit(name, 'test_bot_inference', 'operate', outcome='error', error=str(err))
        return dict(base, ready=False, latency_ms=latency_ms, http_status=resp.get('http_status'),
                    code=code, error=err)

    preview = ''
    choices = resp.get('choices')
    if isinstance(choices, list) and choices and isinstance(choices[0], dict):
        msg = choices[0].get('message')
        if isinstance(msg, dict) and isinstance(msg.get('content'), str):
            preview = msg['content'].strip()[:200]
    w.record_audit(name, 'test_bot_inference', 'operate', outcome='success')
    return dict(base, ready=True, latency_ms=latency_ms, http_status=200,
                response_preview=w.redact(preview))
