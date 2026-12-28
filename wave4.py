"""Owned-session operations, operator-only upgrade plans and polling readiness."""
import hashlib
import json
import re
import subprocess
import uuid
from urllib.parse import quote
import wave1 as w
import wave2 as v
import run_budgets

b = None


def ownership(bot, session_id):
    bot, _ = b._profile_home(bot)
    if not isinstance(session_id, str) or not b.SESSION_ID.fullmatch(session_id.strip()):
        raise b.BridgeError('Invalid session_id')
    sid = session_id.strip()
    blocked = dict(bot=bot, session_id=sid, status='blocked', code='unsafe_operation_blocked')
    try:
        with b._read_store(bot) as (_, db):
            row = db.execute('SELECT * FROM sessions WHERE id=?', (sid,)).fetchone()
            if row is None:
                return None, dict(blocked, code='session_not_found')
            row = dict(row)
            # Missing ownership/visibility columns are unverifiable, not permissive defaults.
            if (row.get('source') != 'api_server' or 'title' not in row or row['title'] == 'Bot Chat'
                    or row.get('hidden') != 0 or row.get('archived') != 0):
                return None, blocked
            return row, None
    except (b.BridgeError, OSError, ValueError):
        return None, blocked


def model_gate(bot, provider, model, strict):
    if strict and not (provider and model):
        return dict(status='blocked', code='model_lock_requires_provider_and_model')
    if (provider or model) and not w.model_allowed(bot, provider, model):
        return dict(status='blocked', code='model_not_allowed')


def audit(bot, action, result, tier='operate'):
    w.record_audit(bot, action, tier, outcome=result.get('status', result.get('verdict', 'unknown')),
                   error=result.get('code', result.get('error', '')))
    return w.redact(result)


def _validate_title(title):
    if not isinstance(title, str) or len(title) > 200 or any(ord(c) < 32 or ord(c) == 127 for c in title):
        raise b.BridgeError('title must be a single-line string of at most 200 characters')
    return title.strip()


def _ui_meta_main_session_id(bot, home):
    try:
        meta = b._yaml_load(home / 'profile.yaml')
    except Exception:
        return ''
    if not isinstance(meta, dict):
        return ''
    ui_meta = meta.get('ui_meta')
    if not isinstance(ui_meta, dict):
        return ''
    bots = ui_meta.get('hermes-bots')
    if not isinstance(bots, dict):
        return ''
    candidates = [bots]
    per_bot = bots.get(bot)
    if isinstance(per_bot, dict):
        candidates.insert(0, per_bot)
    for mapping in candidates:
        for key in ('bot_chat_session_id', 'main_session_id', 'canonical_session_id'):
            val = mapping.get(key)
            if isinstance(val, str) and b.SESSION_ID.fullmatch(val.strip()):
                return val.strip()
    return ''


def _session_visible(item):
    if not isinstance(item, dict):
        return False
    if item.get('hidden') in (1, True) or item.get('archived') in (1, True):
        return False
    sid = item.get('session_id') or item.get('id')
    return isinstance(sid, str) and bool(b.SESSION_ID.fullmatch(sid.strip()))


def _session_id_of(item):
    sid = item.get('session_id') or item.get('id')
    return sid.strip() if isinstance(sid, str) else ''


async def _resolve_main_session(bot, home):
    """Resolve canonical Bot Chat via gateway authority and/or profile ui_meta; never title alone."""
    policy = w.policy() if hasattr(w, 'policy') else {}
    if isinstance(policy, dict) and policy.get('allow_bot_chat') is False:
        return None, dict(bot=bot, status='blocked', code='bot_chat_policy_denied',
                          error='Policy denies sending to main Bot Chat')
    if not b._usable_key(b._existing_key(home)):
        return None, dict(bot=bot, status='blocked', code='api_key_missing')
    try:
        data = await v.api(bot, 'GET', '/api/sessions')
    except Exception as exc:
        return None, dict(bot=bot, status='blocked', code='gateway_sessions_unavailable', error=v.short(exc))
    if not isinstance(data, dict) or data.get('error'):
        return None, dict(bot=bot, status='blocked', code='gateway_sessions_unavailable',
                          error=v.short(data.get('error') if isinstance(data, dict) else 'Gateway did not return sessions'))
    raw_sessions = data.get('sessions') if isinstance(data.get('sessions'), list) else (
        data.get('data') if isinstance(data.get('data'), list) else None
    )
    if raw_sessions is None:
        return None, dict(bot=bot, status='blocked', code='gateway_sessions_unavailable',
                          error='Gateway did not advertise a sessions list')
    visible = [item for item in raw_sessions if _session_visible(item)]
    canonical = [
        item for item in visible
        if (item.get('is_bot_chat') is True or item.get('canonical_bot_chat') is True
            or item.get('is_main') is True or item.get('kind') == 'bot_chat'
            or item.get('role') == 'main')
    ]
    if not canonical:
        bound_id = _ui_meta_main_session_id(bot, home)
        if bound_id:
            canonical = [item for item in visible if _session_id_of(item) == bound_id]
    unique_ids = []
    unique_items = []
    for item in canonical:
        sid = _session_id_of(item)
        if sid and sid not in unique_ids:
            unique_ids.append(sid)
            unique_items.append(item)
    if len(unique_items) > 1:
        return None, dict(
            bot=bot, status='blocked', code='ambiguous_main_session',
            session_ids=unique_ids[:10],
            error='Multiple canonical main sessions reported by gateway authority',
        )
    if not unique_items:
        return None, dict(
            bot=bot, status='blocked', code='main_session_not_found',
            error='No canonical Bot Chat session advertised by gateway authority or profile ui_meta; title-only matching is refused',
        )
    return unique_items[0], None


async def create_conversation(bot: str, title: str = '', provider: str = '', model: str = '') -> dict:
    """Create a named independent side conversation through gateway authority."""
    bot, home = b._profile_home(bot)
    clean_title = _validate_title(title) or 'Bridge conversation'
    failure = model_gate(bot, provider, model, False)
    if failure:
        return audit(bot, 'create_conversation', failure)
    if not b._usable_key(b._existing_key(home)):
        return audit(bot, 'create_conversation', dict(bot=bot, status='blocked', code='api_key_missing'))
    payload = dict(title=clean_title, source='api_server')
    if provider:
        payload['provider'] = provider
    if model:
        payload['model'] = model
    try:
        data = await v.api(bot, 'POST', '/api/sessions', payload=payload)
    except Exception as exc:
        return audit(bot, 'create_conversation', dict(bot=bot, status='unknown', code='session_creation_unconfirmed', error=v.short(exc)))
    if not isinstance(data, dict) or data.get('error'):
        http_status = data.get('http_status') if isinstance(data, dict) else None
        unsupported = http_status in (404, 405, 501)
        out = dict(
            bot=bot,
            status='blocked' if unsupported else 'unknown',
            code='gateway_sessions_unavailable' if unsupported else 'session_creation_unconfirmed',
            error=v.short(data.get('error') if isinstance(data, dict) else 'Invalid gateway response'),
        )
        if http_status:
            out['http_status'] = http_status
        return audit(bot, 'create_conversation', out)
    sid = data.get('session_id') or data.get('id') or (data.get('session') or {}).get('id')
    if not isinstance(sid, str) or not b.SESSION_ID.fullmatch(sid.strip()):
        return audit(bot, 'create_conversation', dict(
            bot=bot, status='unknown', code='session_creation_unconfirmed',
            error='Gateway did not return a valid session_id',
        ))
    sid = sid.strip()
    out = dict(
        bot=bot,
        session_id=sid,
        title=data.get('title') if isinstance(data.get('title'), str) and data.get('title').strip() else clean_title,
        source='api_server',
        status='created',
        session=w.redact(data),
        audit=dict(action='create_conversation', outcome='created', session_id=sid),
    )
    return audit(bot, 'create_conversation', out)


def send_receipt(row):
    result = v.receipt(row)
    result['audit']['action'] = 'send_to_conversation'
    if result.get('error') == 'target_retargeted':
        result['code'] = 'target_retargeted'
    return result


async def send_to_conversation(
    bot: str,
    session_id: str = '',
    message: str = '',
    request_id: str = '',
    provider: str = '',
    model: str = '',
    strict_model_lock: bool = False,
    target: str = 'existing',
    title: str = '',
    if_busy: str = '',
) -> dict:
    """Route a message to main Bot Chat, a new named side conversation, or an owned existing session."""
    if not isinstance(target, str) or target.strip().lower() not in ('main', 'new', 'existing'):
        raise b.BridgeError("target must be 'main', 'new', or 'existing'")
    target = target.strip().lower()
    if not isinstance(if_busy, str) or if_busy.strip().lower() not in v.BUSY_POLICIES:
        raise b.BridgeError("if_busy must be 'queue', 'steer', or 'interrupt'")
    if_busy = if_busy.strip().lower()
    clean_title = _validate_title(title)

    if target == 'existing':
        row, failure = ownership(bot, session_id)
        if failure:
            return audit(bot, 'send_to_conversation', failure)
        bot, home = b._profile_home(bot)
        sid = row['id']
    else:
        bot, home = b._profile_home(bot)
        if not isinstance(session_id, str):
            raise b.BridgeError('Invalid session_id')
        sid = session_id.strip()
        if target == 'new' and sid:
            raise b.BridgeError('session_id cannot be set when target is new')
        if target == 'main' and sid and not b.SESSION_ID.fullmatch(sid):
            raise b.BridgeError('Invalid session_id')

    if not isinstance(message, str) or not message.strip() or len(message) > 12000:
        raise b.BridgeError('Message must contain 1-12000 characters')
    if request_id and (not isinstance(request_id, str) or len(request_id) > 255 or any(ord(c) < 33 or ord(c) > 126 for c in request_id)):
        raise b.BridgeError('request_id must be 1-255 visible ASCII characters')
    failure = model_gate(bot, provider, model, strict_model_lock)
    if failure:
        return audit(bot, 'send_to_conversation', failure)

    resolved_title = clean_title
    if target == 'main':
        main_session, main_failure = await _resolve_main_session(bot, home)
        if main_failure:
            return audit(bot, 'send_to_conversation', main_failure)
        resolved_sid = _session_id_of(main_session)
        if sid and sid != resolved_sid:
            return audit(bot, 'send_to_conversation', dict(
                bot=bot, session_id=sid, resolved_session_id=resolved_sid,
                status='blocked', code='session_mismatch',
                error='Provided session_id does not match canonical Bot Chat session',
            ))
        sid = resolved_sid
        resolved_title = main_session.get('title') if isinstance(main_session.get('title'), str) else 'Bot Chat'

    request_id = request_id or 'hermes-bridge-' + uuid.uuid4().hex
    if target == 'existing':
        digest_items = ['send_to_conversation', sid, message, provider, model, strict_model_lock]
        if if_busy:
            digest_items.append(if_busy)
    elif target == 'main':
        digest_items = ['send_to_conversation', 'main', sid, message, provider, model, strict_model_lock, if_busy]
    else:
        digest_items = ['send_to_conversation', 'new', clean_title, message, provider, model, strict_model_lock, if_busy]
    digest = hashlib.sha256(json.dumps(digest_items).encode()).hexdigest()

    use_runs_api = (target in ('main', 'new') or bool(if_busy)) and not strict_model_lock
    op_mode = 'runs' if use_runs_api else ('owned_session' if target == 'existing' else 'session_lock')

    with v.database('operations') as db:
        db.execute('BEGIN IMMEDIATE')
        old = db.execute('SELECT * FROM operations WHERE bot=? AND request_id=?', (bot, request_id)).fetchone()
        if old:
            if old['payload_hash'] != digest:
                return audit(bot, 'send_to_conversation', dict(status='conflict', code='idempotency_key_conflict', http_status=409))
            result = send_receipt(old)
            if result['status'] == 'pending':
                result.update(status='unknown', reconcile_required=True)
            result['target'] = target
            return dict(result, replayed=True)
        if not b._usable_key(b._existing_key(home)):
            return audit(bot, 'send_to_conversation', dict(status='blocked', code='api_key_missing'))
        budget = run_budgets.resolve_budget(bot)
        if budget.get('configured'):
            max_runs = budget['effective_values'].get('max_concurrent_runs')
            if max_runs is not None:
                active = db.execute(
                    "SELECT COUNT(*) FROM operations WHERE bot=? "
                    "AND status IN ('queued','admitted','pending','running','unknown')",
                    (bot,),
                ).fetchone()[0]
                if active >= max_runs:
                    w.record_audit(
                        bot, 'send_to_conversation', 'operate', outcome='blocked',
                        error='budget_exceeded: max_concurrent_runs',
                    )
                    return dict(
                        status='blocked', code='budget_exceeded',
                        limit_kind='max_concurrent_runs', limit_value=max_runs,
                        active_runs=active, applied=False, retry_restart_allowed=False,
                    )
        stamp = w.now()
        db.execute('INSERT INTO operations VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                   (bot, request_id, digest, op_mode, sid, '', provider, model, '', '', '', 'pending', None, '', stamp, stamp))

    delivery_meta = {}
    try:
        if target == 'new':
            resolved_title = clean_title or ('Bridge task ' + request_id[:64])
            created = await v.api(bot, 'POST', '/api/sessions', payload=dict(title=resolved_title, source='api_server'))
            created_sid = (created.get('session_id') or created.get('id') or (created.get('session') or {}).get('id')) if isinstance(created, dict) else None
            if not isinstance(created_sid, str) or not b.SESSION_ID.fullmatch(created_sid.strip()):
                result = v.save(bot, request_id, status='unknown', error=v.short(
                    created.get('error', 'Session creation unconfirmed') if isinstance(created, dict) else 'Session creation unconfirmed'
                ))
                result['target'] = 'new'
                result['audit']['action'] = 'send_to_conversation'
                return audit(bot, 'send_to_conversation', result)
            sid = created_sid.strip()
            v.save(bot, request_id, session_id=sid)

        if use_runs_api:
            payload = dict(input=message, session_id=sid)
            payload.update({k: val for k, val in dict(provider=provider, model=model, if_busy=if_busy).items() if val})
            data = await v.api(bot, 'POST', '/v1/runs', payload=payload, request_id=request_id)
        else:
            payload = dict(message=message)
            payload.update({k: val for k, val in dict(provider=provider, model=model).items() if val})
            if strict_model_lock:
                payload['require_model_lock'] = True
            data = await v.api(bot, 'POST', '/api/sessions/' + quote(sid, safe='') + '/chat',
                               payload=payload, request_id=request_id, timeout=b.CHAT_TIMEOUT_SECONDS)

        delivery_meta = v.extract_delivery_meta(data)
        if isinstance(data, dict) and data.get('session_id') and data['session_id'] != sid:
            result = v.save(bot, request_id, status='unknown', error='target_retargeted')
            result['code'] = 'target_retargeted'
        else:
            if not use_runs_api and isinstance(data, dict) and not data.get('error') and any(k in data for k in ('response', 'result', 'message')):
                data = dict(data, status='completed')
            fields = v.project(data if isinstance(data, dict) else {})
            if isinstance(data, dict) and data.get('run_id'):
                fields['run_id'] = data['run_id']
            result = v.save(bot, request_id, **fields)
    except Exception as exc:
        result = v.save(bot, request_id, status='unknown', error=v.short(exc))
    if delivery_meta:
        result.update(delivery_meta)
    if target != 'existing':
        result['target'] = target
        if resolved_title:
            result['title'] = resolved_title
    result['audit']['action'] = 'send_to_conversation'
    return audit(bot, 'send_to_conversation', result)


async def set_session_model(
    bot: str,
    session_id: str,
    provider: str,
    model: str,
    dry_run: bool = True,
    reasoning_effort: str | None = None,
    service_tier: str | None = None,
) -> dict:
    """Preview or pin the model of a proven API-owned session."""
    validated_reasoning = b._validate_reasoning_effort(reasoning_effort)
    validated_tier = b._validate_service_tier(service_tier)
    row, failure = ownership(bot, session_id)
    if failure:
        return audit(bot, 'set_session_model', failure)
    failure = model_gate(bot, provider, model, True)
    if failure:
        return audit(bot, 'set_session_model', failure)
    bot, home = b._profile_home(bot)
    requested = dict(provider=provider, model=model)
    if validated_reasoning is not None:
        requested['reasoning_effort'] = validated_reasoning
    if validated_tier is not None:
        requested['service_tier'] = validated_tier
    result = dict(
        bot=bot,
        session_id=row['id'],
        dry_run=dry_run,
        current=dict(model=row.get('model'), model_config=row.get('model_config')),
        requested=requested,
        requested_model=model,
        actual_model=None,
        status='preview',
    )
    if validated_reasoning is not None or validated_tier is not None:
        result['gateway_supported'] = dict(
            reasoning_effort='unverified_preview' if validated_reasoning is not None else 'unchanged',
            service_tier='unverified_preview' if validated_tier is not None else 'unchanged',
        )
    if not dry_run:
        if not b._usable_key(b._existing_key(home)):
            return audit(bot, 'set_session_model', dict(result, status='blocked', code='api_key_missing'))
        payload = dict(provider=provider, model=model, require_model_lock=True)
        if validated_reasoning is not None:
            payload['reasoning_effort'] = validated_reasoning
        if validated_tier is not None:
            payload['service_tier'] = validated_tier
        data = await v.api(bot, 'POST', '/api/sessions/' + quote(row['id'], safe='') + '/model', payload=payload)
        actual_model = data.get('model') if isinstance(data, dict) else None
        result.update(
            status='unknown' if data.get('error') else 'applied',
            actual_model=actual_model,
            result=data,
        )
        if validated_reasoning is not None or validated_tier is not None:
            gw_support = {}
            if validated_reasoning is not None:
                echoed = data.get('reasoning_effort') if isinstance(data, dict) else None
                gw_support['reasoning_effort'] = 'confirmed' if echoed == validated_reasoning else 'unconfirmed'
            if validated_tier is not None:
                echoed = data.get('service_tier') if isinstance(data, dict) else None
                gw_support['service_tier'] = 'confirmed' if echoed == validated_tier else 'unconfirmed'
            result['gateway_supported'] = gw_support
            result['effective_reasoning_effort'] = data.get('reasoning_effort') if isinstance(data, dict) else None
            result['effective_service_tier'] = data.get('service_tier') if isinstance(data, dict) else None
        if data.get('session_id') and data['session_id'] != row['id']:
            result.update(status='unknown', code='target_retargeted')
    return audit(bot, 'set_session_model', result)


def _collect_upgrade_evidence(target_channel, candidate_sha, include_preview_diff):
    """Inspect only local git metadata; no fetch, updater, service action or shell."""
    def git(*args):
        try:
            run = subprocess.run(['git', '-C', str(b.HERMES_AGENT), *args], capture_output=True, text=True,
                                 timeout=5, check=False, env={'PATH': '/usr/bin:/bin', 'GIT_OPTIONAL_LOCKS': '0', 'GIT_CONFIG_NOSYSTEM': '1'})
            return w.redact(run.stdout.strip()) if run.returncode == 0 else ''
        except (OSError, subprocess.TimeoutExpired):
            return ''
    ref = candidate_sha or ('refs/remotes/origin/stable' if target_channel == 'stable' else 'refs/remotes/origin/main')
    candidate = git('rev-parse', '--verify', ref + '^{commit}')
    installed = git('rev-parse', 'HEAD')
    changes = git('log', '--no-show-signature', '--format=%h %s', '-n', '20', installed + '..' + candidate).splitlines() if installed and candidate else []
    preview = git('log', '--no-show-signature', '--format=%h %s', '-n', '20', 'refs/remotes/origin/stable..refs/remotes/origin/main').splitlines() if include_preview_diff else []
    return dict(candidate_sha=candidate, source='local git refs only; upstream freshness unverified',
                stable_changes=changes if target_channel == 'stable' else [], preview_changes=changes if target_channel == 'main' else preview)


def plan_hermes_upgrade(target_channel: str = 'stable', candidate_sha: str = '', include_preview_diff: bool = True) -> dict:
    """Persist a pinned manual plan. This tool never performs an upgrade."""
    if target_channel not in ('stable', 'main') or (candidate_sha and not re.fullmatch(r'[0-9a-fA-F]{7,40}', candidate_sha)):
        raise b.BridgeError('Invalid channel or candidate SHA')
    health = w.get_gateway_health()
    evidence = w.redact(_collect_upgrade_evidence(target_channel, candidate_sha, include_preview_diff))
    pinned = evidence.get('candidate_sha') or candidate_sha
    if pinned and not re.fullmatch(r'[0-9a-fA-F]{7,40}', pinned):
        raise b.BridgeError('Invalid upstream candidate SHA')
    plan_id = uuid.uuid4().hex
    plan = dict(plan_id=plan_id, created_at=w.now(), status='pending_operator_approval', requires_operator_approval=True,
                auto_upgrade_allowed=False, candidate_pinned=bool(pinned), installed_version=health.get('code_version'), installed_sha=health.get('code_sha'),
                installed_channel=health.get('update_channel'), target_channel=target_channel, candidate_sha=pinned,
                stable_changes=evidence.get('stable_changes', []), preview_changes=evidence.get('preview_changes', []), evidence=evidence,
                backup_steps=['Operator: back up Hermes configuration, profiles, session databases and service configuration; verify restore.'],
                isolated_arm64_test_steps=['Operator: create a disposable ARM64 profile without live keys or sessions.',
                                          'Test the pinned candidate and confirm a synthetic task plus delivery receipt in isolation.'],
                operator_commands=[f'hermes update --set-channel {target_channel}'],
                operator_instructions='Explicit operator approval required. If no candidate SHA is pinned, stop and replan with verified upstream evidence. Verify candidate SHA against this plan before running; the channel command is not SHA-pinned. Stop and replan if the channel has moved.',
                post_upgrade_checks=['Run verify_hermes_upgrade with this plan_id and an approved canary_bot.',
                                     'Confirm fresh heartbeat, candidate SHA, version, served profiles and delivered canary receipt.'])
    plan = w.redact(plan)
    directory = b.BASE / 'upgrade_plans'
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    b._atomic_write_text(directory / (plan_id + '.json'), json.dumps(plan, indent=2), mode=0o600)
    return audit('', 'plan_hermes_upgrade', plan, 'admin')


def load_plan(plan_id):
    if not re.fullmatch(r'[0-9a-f]{32}', plan_id):
        raise b.BridgeError('Invalid plan_id')
    try:
        return json.loads(b._trusted_read_text(b.BASE / 'upgrade_plans' / (plan_id + '.json'), allow_missing=False))
    except (OSError, ValueError) as exc:
        raise b.BridgeError('Upgrade plan unavailable') from exc


def verify_hermes_upgrade(plan_id: str = '', canary_bot: str = '', stale_after_seconds: int = 120) -> dict:
    """Read post-upgrade evidence without triggering tasks or delivery."""
    plan = load_plan(plan_id) if plan_id else {}
    health = w.get_gateway_health(stale_after_seconds=stale_after_seconds)
    policy = w.policy()
    candidates = policy['allowed_bots'] if policy is not None else b._discovered_names()
    names = [name for name in candidates if v.allowed(name)]
    served = health.get('served_profiles', [])
    checks = dict(heartbeat_fresh=health.get('heartbeat_fresh') is True, gateway_healthy=health.get('status') == 'healthy',
                  version_present=bool(health.get('code_version')), sha_present=bool(health.get('code_sha')),
                  served_profiles=dict(expected=names, missing=[n for n in names if n not in served]),
                  sha_match=None, version_match=None)
    if plan.get('candidate_sha'):
        checks['sha_match'] = health.get('code_sha') == plan['candidate_sha']
    expected_version = plan.get('evidence', {}).get('candidate_version')
    if expected_version:
        checks['version_match'] = health.get('code_version') == expected_version
    degraded = not checks['gateway_healthy'] or bool(checks['served_profiles']['missing']) or checks['sha_match'] is False or checks['version_match'] is False
    partial = not (checks['version_present'] and checks['sha_present'] and plan.get('candidate_sha'))
    if canary_bot:
        w.authorize(canary_bot, 'read')
        try:
            status = w.get_bot_status(canary_bot)
            jobs = w.list_bot_jobs(canary_bot).get('jobs', [])
        except (b.BridgeError, OSError, ValueError) as exc:
            status, jobs = dict(status='unknown', error=v.short(exc)), []
        latest = max(jobs, key=lambda job: str(job.get('last_run_at') or job.get('last_successful_execution_at') or ''), default={})
        checks['canary'] = dict(bot=canary_bot, status=status, latest_job=latest)
        degraded |= status.get('status') == 'degraded' or latest.get('delivery_status') == 'failed' or latest.get('execution_status') == 'failed'
        partial |= status.get('status') != 'healthy' or latest.get('delivery_status') != 'delivered' or latest.get('execution_status') != 'completed'
    else:
        partial = True
    verdict = 'UNKNOWN' if not checks['heartbeat_fresh'] else ('DEGRADED' if degraded else ('PARTIAL' if partial else 'VERIFIED'))
    return w.redact(dict(verdict=verdict, checks=checks, health=health, plan_id=plan_id, observed_at=w.now()))


def get_alert_delivery_readiness() -> dict:
    """Report cursor polling capability; stdio cannot push to an inactive chat."""
    count, cursor, store = 0, 0, 'absent'
    path = b.BASE / 'incidents.db'
    if path.exists():
        try:
            with b._read_sqlite(path, allow_closed_wal=True) as db:
                rows = db.execute('SELECT bot,state FROM incidents').fetchall()
                count = sum(r['state'] == 'open' and (not r['bot'] or v.allowed(r['bot'])) for r in rows)
                cursor = max((r['cursor'] for r in db.execute('SELECT bot,cursor FROM incident_events') if not r['bot'] or v.allowed(r['bot'])), default=0)
                store = 'readable'
        except b.BridgeError:
            count, cursor, store = None, None, 'unavailable'
    return dict(transport='stdio', service='hermes-tunnel', unprompted_server_to_chat_push=False,
                capability='request_response_cursor_polling', open_incident_count=count, latest_cursor=cursor, incident_store=store,
                external_heartbeat_observer_required=True,
                note='A full VM outage requires a heartbeat observer outside this VM. Client schedules must initiate polling.',
                polling=dict(interval_seconds=60, evaluate_alerts=dict(stale_after_seconds=120),
                             list_incidents=dict(state='all', since_cursor=cursor, limit=50),
                             cursor_rule='Persist next_cursor; drain full pages before the next scheduled poll.'))
