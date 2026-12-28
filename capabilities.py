"""Read-only effective capability inventory for a Hermes bot profile."""
import json
import os
import re
import stat

import wave1 as w
import wave6

b = None

SHA_RE = re.compile(r'[0-9a-fA-F]{7,64}\Z')
VERSION_RE = re.compile(r'[0-9]+\.[0-9]+(?:\.[0-9]+)?\Z')
TIERS = ('read', 'operate', 'admin')
FEATURE_SOURCE = 'gateway_state.json+config.yaml+policy.json'

FEATURE_CATALOG = (
    dict(id='conversation_read', description='read stored conversations', required_tier='read',
         minimum_gateway_version='0.1.0', toolset=None),
    dict(id='run_control', description='dispatch and control bot runs', required_tier='operate',
         minimum_gateway_version='0.1.0', toolset=None),
    dict(id='run_wait', description='wait for bounded run completion', required_tier='operate',
         minimum_gateway_version='1.0.0', toolset=None),
    dict(id='session_reply', description='reply to existing API-server sessions', required_tier='operate',
         minimum_gateway_version='1.0.0', toolset=None),
    dict(id='session_model_lock', description='lock session model during reply', required_tier='operate',
         minimum_gateway_version='1.0.0', toolset=None),
    dict(id='job_management', description='read and manage scheduled jobs', required_tier='operate',
         minimum_gateway_version='0.1.0', toolset='cronjob'),
    dict(id='job_model_pinning', description='pin provider/model on jobs', required_tier='operate',
         minimum_gateway_version='1.0.1', toolset='cronjob'),
    dict(id='model_routing', description='inspect and update model routes', required_tier='operate',
         minimum_gateway_version='0.1.0', toolset=None),
    dict(id='provider_auth', description='inspect and sync provider credentials', required_tier='admin',
         minimum_gateway_version='1.0.0', toolset=None),
    dict(id='memory_management', description='read and edit profile memory', required_tier='operate',
         minimum_gateway_version='0.1.0', toolset='memory'),
    dict(id='skill_management', description='read and manage profile skills', required_tier='operate',
         minimum_gateway_version='0.1.0', toolset='skills'),
    dict(id='toolset_controls', description='inspect and configure profile toolsets', required_tier='operate',
         minimum_gateway_version='1.0.2', toolset=None),
    dict(id='mcp_connectors', description='inspect and manage MCP connectors', required_tier='operate',
         minimum_gateway_version='1.0.0', toolset=None),
    dict(id='usage_reporting', description='report token usage by job and session', required_tier='read',
         minimum_gateway_version='1.0.0', toolset=None),
    dict(id='fleet_audit', description='summarize fleet health and alerts', required_tier='read',
         minimum_gateway_version='1.0.0', toolset=None),
    dict(id='kanban_control', description='read and manage Kanban cards', required_tier='operate',
         minimum_gateway_version='0.1.0', toolset=None),
    dict(id='loop_control', description='read and control bot loops', required_tier='operate',
         minimum_gateway_version='0.1.0', toolset=None),
    dict(id='bot_profile_management', description='create and update bot profiles', required_tier='admin',
         minimum_gateway_version='0.1.0', toolset=None),
)


def _version_tuple(value):
    if not isinstance(value, str) or len(value) > 32 or not VERSION_RE.fullmatch(value):
        return None
    try:
        parts = [int(part) for part in value.split('.')]
    except ValueError:
        return None
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)


def _revision(value):
    return value if isinstance(value, str) and SHA_RE.fullmatch(value) else None


def _safe_gateway_state():
    try:
        raw = b._trusted_read_text(b.GATEWAY_STATE, True)
    except (b.BridgeError, OSError):
        return None
    if raw is None:
        return None
    try:
        data = json.loads(raw)
    except (TypeError, ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def _parked_marker(home):
    try:
        info = (home / 'gateway.parked').lstat()
    except OSError:
        return False
    return (
        stat.S_ISREG(info.st_mode)
        and info.st_uid == os.getuid()
        and info.st_nlink == 1
    )


def _safe_summary(server):
    summary = wave6.server_summary(server)
    return {
        'enabled': bool(summary.get('enabled', False)),
        'transport_type': w.redact(summary.get('transport_type', '')),
        'url_host_or_command': w.redact(summary.get('url_host_or_command', '')),
    }


def _summary_toolsets(value):
    """Redacted names preserving explicit wildcards and scalar config entries."""
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        return []
    names = []
    for item in value:
        if not isinstance(item, str):
            continue
        stripped = item.strip()
        if stripped in ('all', '*'):
            if stripped not in names:
                names.append(stripped)
        elif wave6.identifier(stripped):
            names.append(w.redact(stripped))
    return names


def _summary_disabled_toolsets(config):
    agent_cfg = wave6.mapping(config.get('agent'))
    merged = _summary_toolsets(agent_cfg.get('disabled_toolsets'))
    for item in _summary_toolsets(config.get('disabled_toolsets')):
        if item not in merged:
            merged.append(item)
    return merged


def _profile_summary(home):
    config = wave6.load_config(home)
    raw_platforms = wave6.mapping(config.get('platform_toolsets'))
    platforms = {
        w.redact(platform): _summary_toolsets(items)
        for platform, items in raw_platforms.items()
        if isinstance(platform, str)
    }
    servers = {}
    for key, server in wave6.mapping(config.get('mcp_servers')).items():
        if isinstance(key, str) and isinstance(server, dict):
            servers[w.redact(key)] = _safe_summary(server)
    return dict(
        enabled_toolsets=_summary_toolsets(config.get('enabled_toolsets')),
        disabled_toolsets=_summary_disabled_toolsets(config),
        platform_toolsets=platforms,
        mcp_servers=servers,
    )


def _allowed_tiers(policy, bot):
    if policy is None:
        return list(TIERS)
    tiers = w.scope(policy, 'allowed_tiers', bot, [])
    if not isinstance(tiers, list):
        return []
    return [tier for tier in TIERS if tier in tiers]


def _toolset_aliases(toolset):
    if toolset in ('cronjob', 'cron'):
        return ('cronjob', 'cron')
    return (toolset,)


def _has_toolset(granted, aliases):
    return ('all' in granted or '*' in granted
            or any(alias in granted for alias in aliases))


def _toolset_gate(profile, toolset):
    if not toolset:
        return True, []
    aliases = _toolset_aliases(toolset)
    safe_toolset = w.redact(toolset)
    reasons = []
    disabled = profile['disabled_toolsets']
    if (any(alias in disabled for alias in aliases)
            or 'all' in disabled or '*' in disabled):
        reasons.append(f'Toolset disabled by profile: {safe_toolset}')
    enabled = profile['enabled_toolsets']
    if enabled and not _has_toolset(enabled, aliases):
        reasons.append(f'Toolset not enabled by profile: {safe_toolset}')
    platforms = profile['platform_toolsets']
    api_toolsets = platforms.get('api_server')
    if isinstance(api_toolsets, list) and not _has_toolset(api_toolsets, aliases):
        reasons.append(f'Toolset not enabled for api_server: {safe_toolset}')
    return not reasons, reasons


def _mcp_gate(profile, safe_name, summary):
    reasons = []
    if not summary.get('enabled', False):
        reasons.append(f'MCP connector disabled by profile: {safe_name}')
    api_toolsets = profile['platform_toolsets'].get('api_server')
    if isinstance(api_toolsets, list) and safe_name not in api_toolsets:
        reasons.append(f'MCP connector not enabled in platform_toolsets: {safe_name}')
    return not reasons, reasons


def _feature(base, profile, policy_active, allowed_tiers, sha, version_tuple, gateway_version,
             *, mcp_name=None, mcp_summary=None):
    required_version = _version_tuple(base['minimum_gateway_version'])
    support_reason = None
    if sha is None:
        supported = False
        support_reason = 'Gateway revision unavailable'
    elif version_tuple is None:
        supported = False
        support_reason = 'Gateway version/revision unverifiable'
    elif required_version is None or version_tuple < required_version:
        supported = False
        support_reason = (
            f"Gateway version {gateway_version} is below required "
            f"{base['minimum_gateway_version']}"
        )
    else:
        supported = True

    policy_reasons = []
    if policy_active and base['required_tier'] not in allowed_tiers:
        policy_reasons.append(f"Policy denies required tier: {base['required_tier']}")
    policy_blocked = bool(policy_reasons)

    if mcp_summary is not None:
        profile_enabled, profile_reasons = _mcp_gate(profile, mcp_name, mcp_summary)
    else:
        profile_enabled, profile_reasons = _toolset_gate(profile, base.get('toolset'))

    if not supported:
        status = 'unsupported'
    elif policy_blocked:
        status = 'denied'
    elif not profile_enabled:
        status = 'disabled'
    else:
        status = 'enabled'

    reasons = []
    if support_reason:
        reasons.append(support_reason)
    reasons.extend(policy_reasons)
    reasons.extend(profile_reasons)

    enabled = supported and profile_enabled and not policy_blocked
    entry = dict(
        id=w.redact(base['id']),
        description=w.redact(base['description']),
        required_tier=base['required_tier'],
        minimum_gateway_version=base['minimum_gateway_version'],
        supported=supported,
        profile_enabled=profile_enabled,
        policy_blocked=policy_blocked,
        enabled=enabled,
        status=status,
        reason=None if enabled else (reasons[0] if reasons else 'Unavailable'),
        reasons=reasons,
        source=FEATURE_SOURCE,
    )
    if mcp_summary is not None:
        entry.update(
            connector_enabled=bool(mcp_summary.get('enabled', False)),
            transport_type=w.redact(mcp_summary.get('transport_type', '')),
            url_host_or_command=w.redact(mcp_summary.get('url_host_or_command', '')),
        )
    return entry


def get_bot_capabilities(bot: str) -> dict:
    """Report effective capabilities for one bot from local profile, gateway, and policy evidence."""
    name, home = b._profile_home(bot)
    state = _safe_gateway_state()
    state_present = state is not None

    raw_sha = state.get('code_sha') if state else None
    raw_version = state.get('code_version') if state else None
    sha = _revision(raw_sha)
    version_tuple = _version_tuple(raw_version)
    gateway_version = w.redact(raw_version) if version_tuple is not None else None

    try:
        config_present = stat.S_ISREG((home / 'config.yaml').lstat().st_mode)
    except OSError:
        config_present = False
    profile = _profile_summary(home)

    policy = w.policy()
    policy_active = policy is not None
    allowed_tiers = _allowed_tiers(policy, name)

    served_names = state.get('served_profiles') if state else None
    served = isinstance(served_names, list) and name in served_names
    parked_names = state.get('parked_profiles') if state else None
    parked = (
        (isinstance(parked_names, (list, dict)) and name in parked_names)
        or _parked_marker(home)
    )

    features = [
        _feature(item, profile, policy_active, allowed_tiers, sha, version_tuple, gateway_version)
        for item in FEATURE_CATALOG
    ]
    for safe_name, summary in profile['mcp_servers'].items():
        base = dict(
            id=f'mcp:{safe_name}',
            description=f'MCP connector {safe_name}',
            required_tier='operate',
            minimum_gateway_version='1.0.0',
            toolset=None,
        )
        features.append(_feature(
            base, profile, policy_active, allowed_tiers, sha, version_tuple, gateway_version,
            mcp_name=safe_name, mcp_summary=summary,
        ))

    counts = {status: 0 for status in ('enabled', 'disabled', 'denied', 'unsupported')}
    for feature in features:
        counts[feature['status']] += 1
    summary = dict(counts, total=len(features))

    gateway = dict(
        revision=sha,
        sha=sha,
        version=gateway_version,
        state_present=state_present,
        revision_available=sha is not None,
        source='gateway_state.json',
    )
    sources = [
        dict(name='gateway_state.json', kind='gateway', present=state_present,
             revision=sha, version=gateway_version),
        dict(name='config.yaml', kind='profile', present=config_present),
        dict(name='policy.json', kind='policy', active=policy_active),
    ]
    gw_toolsets, toolsets_reason = wave6._gateway_get_json_with_reason(name, home, '/v1/toolsets')
    gw_skills, skills_reason = wave6._gateway_get_json_with_reason(name, home, '/v1/skills')
    gateway_discovery = dict(
        reachable=bool(gw_toolsets is not None or gw_skills is not None),
        available_toolsets=(
            (gw_toolsets.get('toolsets', gw_toolsets.get('data', [])) if isinstance(gw_toolsets, dict) else gw_toolsets)[:200]
            if isinstance(gw_toolsets, (dict, list)) else None
        ),
        available_skills=(
            (gw_skills.get('skills', gw_skills.get('data', [])) if isinstance(gw_skills, dict) else gw_skills)[:200]
            if isinstance(gw_skills, (dict, list)) else None
        ),
    )
    if not gateway_discovery['reachable']:
        gateway_discovery['fallback_reason'] = toolsets_reason or skills_reason or 'unexpected_payload'
    elif gw_toolsets is None or gw_skills is None:
        gateway_discovery['partial_fallback_reason'] = dict(
            toolsets=toolsets_reason or ('' if gw_toolsets is not None else 'unexpected_payload'),
            skills=skills_reason or ('' if gw_skills is not None else 'unexpected_payload'),
        )
        gateway_discovery['partial_fallback_reason'] = {
            k: v for k, v in gateway_discovery['partial_fallback_reason'].items() if v}
    disabled_skills = wave6._safe_disabled_skills(home)
    if gateway_discovery['reachable']:
        sources.append(dict(name='gateway_api', kind='gateway', present=True, endpoints=['/v1/toolsets', '/v1/skills']))

    return dict(
        bot=name,
        bot_scope=dict(
            bot=name,
            source='local-profile',
            served=bool(served),
            parked=bool(parked),
            policy_active=policy_active,
            allowed_tiers=allowed_tiers,
        ),
        source='local-profile+gateway_state.json+policy.json' + ('+gateway_api' if gateway_discovery['reachable'] else ''),
        sources=sources,
        gateway_revision=sha,
        gateway=gateway,
        gateway_discovery=gateway_discovery,
        disabled_skills=disabled_skills,
        profile=profile,
        features=features,
        summary=summary,
        observed_at=w.now(),
    )
