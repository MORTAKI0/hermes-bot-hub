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


def send_receipt(row):
    result = v.receipt(row)
    result['audit']['action'] = 'send_to_conversation'
    if result.get('error') == 'target_retargeted':
        result['code'] = 'target_retargeted'
    return result


async def send_to_conversation(bot: str, session_id: str, message: str, request_id: str = '',
                               provider: str = '', model: str = '', strict_model_lock: bool = False) -> dict:
    """Reply only to a proven API-owned session; uncertain retries never resend."""
    row, failure = ownership(bot, session_id)
    if failure:
        return audit(bot, 'send_to_conversation', failure)
    bot, home = b._profile_home(bot)
    sid = row['id']
    if not isinstance(message, str) or not message.strip() or len(message) > 12000:
        raise b.BridgeError('Message must contain 1-12000 characters')
    if request_id and (not isinstance(request_id, str) or len(request_id) > 255 or any(ord(c) < 33 or ord(c) > 126 for c in request_id)):
        raise b.BridgeError('request_id must be 1-255 visible ASCII characters')
    failure = model_gate(bot, provider, model, strict_model_lock)
    if failure:
        return audit(bot, 'send_to_conversation', failure)
    request_id = request_id or 'hermes-bridge-' + uuid.uuid4().hex
    digest = hashlib.sha256(json.dumps(['send_to_conversation', sid, message, provider, model, strict_model_lock]).encode()).hexdigest()
    with v.database('operations') as db:
        db.execute('BEGIN IMMEDIATE')
        old = db.execute('SELECT * FROM operations WHERE bot=? AND request_id=?', (bot, request_id)).fetchone()
        if old:
            if old['payload_hash'] != digest:
                return audit(bot, 'send_to_conversation', dict(status='conflict', code='idempotency_key_conflict', http_status=409))
            # No request-correlated chat receipt endpoint exists. Old assistant turns are not proof.
            result = send_receipt(old)
            if result['status'] == 'pending':
                result.update(status='unknown', reconcile_required=True)
            return dict(result, replayed=True)
        if not b._usable_key(b._existing_key(home)):
            return audit(bot, 'send_to_conversation', dict(status='blocked', code='api_key_missing'))
        budget = run_budgets.resolve_budget(bot)
        if budget.get('configured'):
            max_runs = budget['effective_values'].get('max_concurrent_runs')
            if max_runs is not None:
                active = db.execute(
                    "SELECT COUNT(*) FROM operations WHERE bot=? "
                    "AND status IN ('pending','running','unknown')",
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
                   (bot, request_id, digest, 'owned_session', sid, '', provider, model, '', '', '', 'pending', None, '', stamp, stamp))
    payload = dict(message=message)
    payload.update({k: val for k, val in dict(provider=provider, model=model).items() if val})
    if strict_model_lock:
        payload['require_model_lock'] = True
    try:
        data = await v.api(bot, 'POST', '/api/sessions/' + quote(sid, safe='') + '/chat', payload=payload, request_id=request_id, timeout=b.CHAT_TIMEOUT_SECONDS)
        if data.get('session_id') and data['session_id'] != sid:
            result = v.save(bot, request_id, status='unknown', error='target_retargeted')
            result['code'] = 'target_retargeted'
        else:
            if not data.get('error') and any(k in data for k in ('response', 'result', 'message')):
                data = dict(data, status='completed')
            result = v.save(bot, request_id, **v.project(data))
    except Exception as exc:
        result = v.save(bot, request_id, status='unknown', error=v.short(exc))
    result['audit']['action'] = 'send_to_conversation'
    return audit(bot, 'send_to_conversation', result)


async def set_session_model(bot: str, session_id: str, provider: str, model: str, dry_run: bool = True) -> dict:
    """Preview or pin the model of a proven API-owned session."""
    row, failure = ownership(bot, session_id)
    if failure:
        return audit(bot, 'set_session_model', failure)
    failure = model_gate(bot, provider, model, True)
    if failure:
        return audit(bot, 'set_session_model', failure)
    bot, home = b._profile_home(bot)
    result = dict(bot=bot, session_id=row['id'], dry_run=dry_run, current=dict(model=row.get('model'), model_config=row.get('model_config')),
                  requested=dict(provider=provider, model=model), status='preview')
    if not dry_run:
        if not b._usable_key(b._existing_key(home)):
            return audit(bot, 'set_session_model', dict(result, status='blocked', code='api_key_missing'))
        data = await v.api(bot, 'POST', '/api/sessions/' + quote(row['id'], safe='') + '/model',
                           payload=dict(provider=provider, model=model, require_model_lock=True))
        result.update(status='unknown' if data.get('error') else 'applied', result=data)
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
