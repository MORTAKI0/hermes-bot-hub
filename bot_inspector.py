"""Consolidated, bounded, read-only Bot Inspector joining existing profile, gateway, and ledger evidence."""
import hashlib
import inspect
import sqlite3

import capabilities
import wave1 as w
import wave2 as v
import wave5
import wave6

b = None

VALID_HEALTH_STATES = frozenset({
    'healthy',
    'degraded',
    'missing_evidence',
    'parked',
    'unauthorized',
    'unsupported',
})


def _safe_call(section, missing_sections, recent_errors, fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except Exception as exc:
        missing_sections.append(section)
        recent_errors.append(dict(section=section, error=w.redact(str(exc))[:300]))
        return None


def _soul_revision(home):
    try:
        text = b._trusted_read_text(home / 'SOUL.md', allow_missing=True)
    except Exception:
        return None
    if text is None:
        return None
    return hashlib.sha256(text.encode('utf-8', 'surrogateescape')).hexdigest()



def _read_conversations(name, home, limit=10):
    fn = getattr(b, 'list_conversations', None)
    if callable(fn) and not inspect.iscoroutinefunction(fn):
        res = fn(name, limit)
        if inspect.iscoroutine(res):
            res.close()
        elif isinstance(res, dict):
            return res
    db_path = home / 'state.db'
    if not db_path.exists() or db_path.is_symlink():
        return dict(bot=name, conversations=[])
    conn = sqlite3.connect(f'file:{db_path}?mode=ro', uri=True)
    try:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id, title, source, updated_at FROM sessions ORDER BY updated_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
        convs = [dict(r) for r in rows]
    except sqlite3.Error:
        convs = []
    finally:
        conn.close()
    return dict(bot=name, conversations=convs)


def _active_runs(name):
    try:
        with v.database('operations') as db:
            rows = db.execute(
                "SELECT request_id, run_id, status, session_id, updated_at "
                "FROM operations WHERE bot=? AND status IN ('submitted', 'running', 'queued', 'pending', 'unknown', 'awaiting_approval', 'awaiting_clarification') "
                "ORDER BY updated_at DESC LIMIT 10",
                (name,),
            ).fetchall()
            cols = [c[0] for c in db.execute("SELECT request_id, run_id, status, session_id, updated_at FROM operations LIMIT 0").description]
            return [dict(zip(cols, row)) for row in rows]
    except Exception:
        return []


def _recent_audit_errors(name):
    try:
        log = w.get_audit_log(bot=name, limit=25)
        entries = log.get('entries', []) if isinstance(log, dict) else []
        out = []
        for item in entries:
            if not isinstance(item, dict):
                continue
            outcome = str(item.get('outcome') or '').lower()
            err = item.get('error') or ''
            if outcome in ('error', 'failed', 'partial_failure', 'denied') or err:
                out.append(dict(
                    ts=item.get('ts'),
                    action=item.get('action'),
                    outcome=outcome or 'error',
                    error=w.redact(str(err))[:300],
                ))
            if len(out) >= 10:
                break
        return out
    except Exception:
        return []


def inspect_bot(bot: str, days: int = 7) -> dict:
    """Return a consolidated, bounded, read-only E2E overview for one bot."""
    if type(days) is not int or not 1 <= days <= 90:
        raise b.BridgeError('days must be an integer from 1 to 90')
    name, home = b._profile_home(bot)

    missing_sections = []
    recent_errors = []
    blockers = []
    suggested_actions = []

    profile_info = _safe_call('profile', missing_sections, recent_errors, b.get_bot_profile, name)
    status_info = _safe_call('status', missing_sections, recent_errors, w.get_bot_status, name)
    caps_info = _safe_call('capabilities', missing_sections, recent_errors, capabilities.get_bot_capabilities, name)
    skills_info = _safe_call('skills', missing_sections, recent_errors, wave6.list_bot_skills, name)
    toolsets_info = _safe_call('toolsets', missing_sections, recent_errors, wave6.list_bot_toolsets, name)
    routing_info = _safe_call('model_routing', missing_sections, recent_errors, wave6.get_bot_model_routing, name)
    auth_info = _safe_call('provider_auth', missing_sections, recent_errors, wave5.get_bot_provider_auth_status, name)
    conv_info = _safe_call('conversations', missing_sections, recent_errors, _read_conversations, name, home, 10)
    jobs_info = _safe_call('jobs', missing_sections, recent_errors, w.list_bot_jobs, name)
    usage_info = _safe_call('usage', missing_sections, recent_errors, wave5.get_bot_usage, name, days)

    audit_errors = _recent_audit_errors(name)
    for err in audit_errors:
        if len(recent_errors) < 10:
            recent_errors.append(err)

    # 1. Identity
    bot_scope = (caps_info or {}).get('bot_scope') or {}
    gw = (caps_info or {}).get('gateway') or {}
    parked = bool(bot_scope.get('parked'))
    served = bool(bot_scope.get('served'))
    policy_active = bool(bot_scope.get('policy_active'))
    allowed_tiers = bot_scope.get('allowed_tiers') or []

    try:
        profile_rev = w.profile_revision(home)
    except Exception:
        profile_rev = None

    identity = dict(
        bot=name,
        id=name,
        title=(profile_info or {}).get('title'),
        description=(profile_info or {}).get('description'),
        avatar=(profile_info or {}).get('avatar'),
        soul_revision=_soul_revision(home),
        profile_revision=profile_rev,
        hub_sha=w.hub_sha(),
        profile_status='parked' if parked else ('served' if served else ('active' if status_info else 'unknown')),
        parked=parked,
        served=served,
        gateway_version=gw.get('version') or (status_info or {}).get('code_version'),
        gateway_sha=gw.get('sha') or (status_info or {}).get('code_sha'),
        gateway_state_present=bool(gw.get('state_present')),
    )

    # 2. Capabilities
    skill_rows = (skills_info or {}).get('skills') or []
    enabled_skills = [s['skill'] for s in skill_rows if isinstance(s, dict) and s.get('enabled', True)]
    disabled_skills = (skills_info or {}).get('disabled_skills') or []
    mcp_map = (toolsets_info or {}).get('mcp_servers') or {}
    mcp_summary = [
        dict(name=k, enabled=bool(v_item.get('enabled')), transport_type=v_item.get('transport_type', ''))
        for k, v_item in mcp_map.items()
        if isinstance(v_item, dict)
    ]
    cap_section = dict(
        configured_toolsets=(toolsets_info or {}).get('toolsets') or [],
        enabled_toolsets=(toolsets_info or {}).get('enabled_toolsets') or [],
        disabled_toolsets=(toolsets_info or {}).get('disabled_toolsets') or [],
        platform_toolsets=(toolsets_info or {}).get('platform_toolsets') or {},
        skills=dict(
            total=len(skill_rows),
            enabled=len(enabled_skills),
            disabled=len(disabled_skills),
            disabled_skills=disabled_skills[:50],
        ),
        mcp_servers=mcp_summary[:50],
        feature_summary=(caps_info or {}).get('summary') or {},
        gateway_discovery_reachable=bool(((caps_info or {}).get('gateway_discovery') or {}).get('reachable')),
    )

    # 3. Model routing & credential readiness (NO secret values)
    # get_bot_provider_auth_status is the authoritative readiness source: its provider rows
    # expose 'authenticated' (bool) and 'configured_env_vars', never 'configured'/'ready'.
    providers_auth = (auth_info or {}).get('providers') if isinstance(auth_info, dict) else None
    configured_providers = []
    missing_providers = []
    unknown_providers = []

    def _provider_state(prov_state):
        if 'authenticated' in prov_state:
            value = prov_state.get('authenticated')
            if value is True:
                return 'configured'
            if value == 'unknown':
                return 'unknown'
            if prov_state.get('configured_env_vars'):
                return 'configured'
            return 'missing'
        if prov_state.get('configured') or prov_state.get('ready') or prov_state.get('present') or prov_state.get('configured_env_vars'):
            return 'configured'
        return 'missing'

    rows = []
    if isinstance(providers_auth, dict):
        rows = [(k, v) for k, v in providers_auth.items()]
    elif isinstance(providers_auth, list):
        rows = [(v.get('provider') or v.get('name'), v) for v in providers_auth if isinstance(v, dict)]
    for prov_name, prov_state in rows:
        if not prov_name or not isinstance(prov_state, dict):
            continue
        state = _provider_state(prov_state)
        if state == 'configured':
            configured_providers.append(prov_name)
        elif state == 'unknown':
            unknown_providers.append(prov_name)
        else:
            missing_providers.append(prov_name)
    if isinstance(auth_info, dict):
        for prov_name in auth_info.get('authenticated_providers') or []:
            if isinstance(prov_name, str) and prov_name not in configured_providers:
                configured_providers.append(prov_name)
                if prov_name in missing_providers:
                    missing_providers.remove(prov_name)
    primary_route = (routing_info or {}).get('primary') or {}
    primary_provider = primary_route.get('provider') or ''
    authoritative_auth = (auth_info or {}).get('configured_provider_authenticated') if isinstance(auth_info, dict) else None
    authoritative_provider = ''
    if isinstance(auth_info, dict) and isinstance(auth_info.get('configured_model'), dict):
        authoritative_provider = str(auth_info['configured_model'].get('provider') or '')
    if not primary_provider and authoritative_provider:
        primary_provider = authoritative_provider
    primary_slug = primary_provider.strip().lower()
    if isinstance(auth_info, dict) and authoritative_auth is not None and (
            not authoritative_provider or authoritative_provider.strip().lower() == primary_slug or not primary_slug):
        # True, or 'unknown' (e.g. OAuth-capable provider with auth.json): never call it unconfigured.
        cred_ready = authoritative_auth is not False
        auth_source = 'get_bot_provider_auth_status'
    else:
        cred_ready = (
            (primary_slug in [p.lower() for p in configured_providers + unknown_providers])
            if primary_slug and (configured_providers or missing_providers or unknown_providers)
            else bool(configured_providers)
        )
        auth_source = 'provider_rows'
    model_section = dict(
        primary=primary_route,
        primary_source=(routing_info or {}).get('primary_source', 'unknown'),
        requested_model=(routing_info or {}).get('requested_model'),
        actual_model=(routing_info or {}).get('actual_model'),
        reasoning_effort=(routing_info or {}).get('reasoning_effort', ''),
        service_tier=(routing_info or {}).get('service_tier', ''),
        fallback_count=len((routing_info or {}).get('fallback_providers') or []),
        fallback_providers=((routing_info or {}).get('fallback_providers') or [])[:10],
        auxiliary=(routing_info or {}).get('auxiliary') or {},
        auxiliary_sources=(routing_info or {}).get('auxiliary_sources') or {},
        subagent_routing=(routing_info or {}).get('subagent_routing') or {},
        auth_readiness=dict(
            ready=cred_ready,
            primary_provider=primary_provider or None,
            configured_provider_authenticated=authoritative_auth,
            inference_ready=(auth_info or {}).get('inference_ready') if isinstance(auth_info, dict) else None,
            source=auth_source,
            configured_providers=sorted(configured_providers),
            missing_providers=sorted(missing_providers),
            unknown_providers=sorted(unknown_providers),
        ),
    )

    # 4. Conversations & active runs
    sessions = (conv_info or {}).get('conversations') or (conv_info or {}).get('sessions') or []
    canonical_id = None
    recent_sessions = []
    for s in sessions[:10]:
        if not isinstance(s, dict):
            continue
        sid = s.get('id') or s.get('session_id')
        if s.get('is_canonical') or s.get('canonical'):
            canonical_id = sid
        if len(recent_sessions) < 5:
            recent_sessions.append(dict(
                id=sid,
                title=s.get('title'),
                source=s.get('source'),
                updated_at=s.get('updated_at') or s.get('last_active'),
            ))
    active_runs = _active_runs(name)
    conv_section = dict(
        canonical_session_id=canonical_id,
        canonical_bound=bool(canonical_id),
        recent_sessions_count=len(sessions),
        recent_sessions=recent_sessions,
        active_runs_count=len(active_runs),
        active_runs=active_runs,
    )

    # 5. Automation (cron jobs & deliveries)
    job_rows = (jobs_info or {}).get('jobs') or []
    paused_jobs = [j for j in job_rows if isinstance(j, dict) and (j.get('enabled') is False or j.get('state') == 'paused' or j.get('paused_at'))]
    active_jobs = [j for j in job_rows if isinstance(j, dict) and j not in paused_jobs]
    next_runs = [str(j.get('next_run_at')) for j in active_jobs if j.get('next_run_at')]
    last_runs = [str(j.get('last_run_at')) for j in job_rows if isinstance(j, dict) and j.get('last_run_at')]
    delivery_failures = []
    failed_job_ids = []
    try:
        deliveries = w.ledger(home, 'deliveries.db', 'deliveries', max_rows=100)
        for row in deliveries:
            st = str(row.get('status') or '').lower()
            if st in ('failed', 'unknown', 'unverified'):
                jid = row.get('job_id') or ''
                if jid and jid not in failed_job_ids:
                    failed_job_ids.append(jid)
                if len(delivery_failures) < 5:
                    delivery_failures.append(dict(
                        job_id=jid,
                        execution_id=row.get('execution_id'),
                        status=st,
                        created_at=row.get('created_at'),
                    ))
    except Exception:
        pass
    job_ids = [j.get('id') for j in job_rows if isinstance(j, dict) and j.get('id')][:25]
    automation_section = dict(
        total_jobs=len(job_rows),
        active_jobs=len(active_jobs),
        paused_jobs=len(paused_jobs),
        next_run_at=min(next_runs) if next_runs else None,
        last_run_at=max(last_runs) if last_runs else None,
        delivery_failures_count=len(delivery_failures),
        delivery_failures=delivery_failures,
        job_ids=job_ids,
    )

    # 6. Usage (measured only — never fabricated billing charges)
    usage_totals = (usage_info or {}).get('totals') if isinstance(usage_info, dict) else None
    if not isinstance(usage_totals, dict):
        usage_totals = usage_info if isinstance(usage_info, dict) else {}
    usage_section = dict(
        days=days,
        measured_only=True,
        billing_estimated=False,
        total_tokens=usage_totals.get('total_tokens', 0),
        input_tokens=usage_totals.get('input_tokens', 0),
        output_tokens=usage_totals.get('output_tokens', 0),
        total_runs=usage_totals.get('runs', usage_totals.get('total_runs', 0)),
        models=(usage_info or {}).get('models') if isinstance(usage_info, dict) else [],
    )

    # 7. Health classification
    if parked:
        blockers.append('Bot profile is parked')
        suggested_actions.append('Call resume_bot when ready to activate this profile')
    if primary_provider and not cred_ready and (configured_providers or missing_providers):
        blockers.append(f'Primary provider {primary_provider} credentials are not configured')
        suggested_actions.append('Configure provider credentials or call sync_bot_provider_credentials')
    if delivery_failures:
        blockers.append(f'{len(delivery_failures)} recent job delivery failure(s) or unknown outcome(s)')
        suggested_actions.append('Inspect with get_job_delivery and call retry_job_delivery where appropriate')
    if not gw.get('state_present'):
        suggested_actions.append('Verify gateway health via get_gateway_health')

    feature_summary = cap_section['feature_summary']
    all_unsupported = bool(
        feature_summary.get('total', 0) > 0
        and feature_summary.get('unsupported', 0) == feature_summary.get('total', 0)
    )

    if policy_active and not allowed_tiers:
        health_state = 'unauthorized'
        blockers.append('Policy grants no tiers for this bot')
    elif parked:
        health_state = 'parked'
    elif missing_sections or not gw.get('state_present'):
        health_state = 'missing_evidence'
    elif all_unsupported:
        health_state = 'unsupported'
        blockers.append('Installed gateway version does not support core features')
    elif blockers or recent_errors:
        health_state = 'degraded'
    else:
        health_state = 'healthy'

    health_section = dict(
        state=health_state,
        blockers=blockers[:15],
        missing_sections=missing_sections,
        recent_errors=recent_errors[:10],
        suggested_actions=suggested_actions[:10],
        drill_down=dict(
            bot=name,
            profile_revision=profile_rev,
            canonical_session_id=canonical_id,
            job_ids=job_ids,
            failed_job_ids=failed_job_ids[:10],
        ),
    )

    safe_usage = dict(
        days=days,
        measured_only=True,
        billing_estimated=False,
        total_tokens=int(usage_section['total_tokens']) if isinstance(usage_section.get('total_tokens'), (int, float)) else 0,
        input_tokens=int(usage_section['input_tokens']) if isinstance(usage_section.get('input_tokens'), (int, float)) else 0,
        output_tokens=int(usage_section['output_tokens']) if isinstance(usage_section.get('output_tokens'), (int, float)) else 0,
        total_runs=int(usage_section['total_runs']) if isinstance(usage_section.get('total_runs'), (int, float)) else 0,
        models=w.redact(usage_section.get('models') or []),
    )
    return dict(
        bot=name,
        days=days,
        hub_sha=w.hub_sha(),
        identity=w.redact(identity),
        capabilities=w.redact(cap_section),
        model_routing=w.redact(model_section),
        conversations=w.redact(conv_section),
        automation=w.redact(automation_section),
        usage=safe_usage,
        health=w.redact(health_section),
        observed_at=w.now(),
    )
