"""Read Hermes Kanban and loop state, and delegate mutations to Hermes."""
import json
import re
from typing import Optional

import wave1 as w

b = None
CARD_ID = re.compile(r'[A-Za-z0-9._:-]{1,128}')
CARD_FIELDS = (
    'id', 'title', 'body', 'assignee', 'status', 'priority', 'created_by', 'created_at',
    'started_at', 'completed_at', 'result', 'consecutive_failures', 'last_failure_error',
    'provider_override', 'model_override', 'goal_mode', 'goal_max_turns', 'session_id',
)
TRANSITIONS = {
    'blocked': {'ready', 'running'},
    'ready': {'todo', 'blocked'},
    'archived': {'triage', 'todo', 'scheduled', 'ready', 'running', 'blocked', 'review', 'done'},
}
LOOP_STATUS = {'pause': 'paused', 'resume': 'active', 'stop': 'cleared'}


def authorized(assignee, tier):
    if assignee:
        w.authorize(assignee, tier)
    else:
        policy = w.policy()
        if policy is not None and tier not in w.scope(policy, 'allowed_tiers', '', []):
            raise b.BridgeError('Policy denies the requested global tier: ' + tier)


def can_read(assignee):
    try:
        authorized(assignee, 'read')
    except b.BridgeError:
        return False
    return True


def public_row(row):
    redacted = w.redact(row)
    for key in ('body', 'result', 'summary', 'error', 'last_failure_error'):
        if isinstance(redacted.get(key), str):
            redacted[key] = redacted[key][:4000]
    return redacted


def columns(db, table):
    return {row['name'] for row in db.execute(f'PRAGMA table_info({table})')}


def task_rows(db, *, card_id=None, bot='', status=''):
    available = columns(db, 'tasks')
    if 'id' not in available:
        return ()
    # An old schema without assignees has no bot-owned cards.
    if (bot and 'assignee' not in available) or (status and 'status' not in available):
        return ()
    fields = ', '.join(field for field in CARD_FIELDS if field in available)
    filters = [(field, value) for field, value in
               (('id', card_id), ('assignee', bot), ('status', status)) if value]
    where = ' AND '.join(f'{field} = ?' for field, _ in filters) or '1'
    order = 'created_at DESC, id DESC' if 'created_at' in available else 'id DESC'
    return db.execute(f'SELECT {fields} FROM tasks WHERE {where} ORDER BY {order}',
                      [value for _, value in filters])


def present(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def list_kanban_cards(bot: str = '', status: str = '', limit: int = 50) -> dict:
    """List visible cards, optionally filtered by assignee and status."""
    if type(limit) is not int or not 1 <= limit <= 200:
        raise b.BridgeError('limit must be an integer from 1 to 200')
    if not isinstance(bot, str) or not isinstance(status, str):
        raise b.BridgeError('Invalid card filter')
    bot = bot.strip().lower()
    w.authorize(bot, 'read')
    exists = present(b.KANBAN_DB)
    cards = []
    if exists:
        with b._read_sqlite(b.KANBAN_DB, allow_closed_wal=True) as db:
            for row in task_rows(db, bot=bot, status=status):
                card = dict(row)
                if can_read(card.get('assignee')):
                    cards.append(public_row(card))
                    if len(cards) == limit:
                        break
    return dict(cards=cards, count=len(cards), kanban_db_present=exists, observed_at=w.now())


def related_rows(db, table, card_id, timestamp, limit, fields):
    available = columns(db, table)
    if 'task_id' not in available:
        return []
    selected = ', '.join(field for field in fields if field in available)
    if not selected:
        return []
    order = ', '.join(field + ' DESC' for field in (timestamp, 'id') if field in available) or '1'
    return [public_row(dict(row)) for row in db.execute(
        f'SELECT {selected} FROM {table} WHERE task_id = ? ORDER BY {order} LIMIT ?',
        (card_id, limit))]


def read_card(card_id, tier, *, history=False):
    if not isinstance(card_id, str) or not CARD_ID.fullmatch(card_id):
        raise b.BridgeError('Invalid card ID')
    if present(b.KANBAN_DB):
        with b._read_sqlite(b.KANBAN_DB, allow_closed_wal=True) as db:
            row = next(iter(task_rows(db, card_id=card_id)), None)
            if row is not None:
                card = dict(row)
                authorized(card.get('assignee'), tier)
                if not history:
                    return card
                return dict(
                    card=public_row(card),
                    comments=related_rows(db, 'task_comments', card_id, 'created_at', 20,
                                          ('id', 'task_id', 'author', 'body', 'created_at')),
                    runs=related_rows(db, 'task_runs', card_id, 'started_at', 10,
                                      ('id', 'task_id', 'profile', 'step_key', 'status', 'started_at',
                                       'ended_at', 'outcome', 'summary', 'error')),
                    observed_at=w.now(),
                )


def get_kanban_card(card_id: str) -> dict:
    """Read a visible card, its latest comments and its latest runs."""
    return read_card(card_id, 'read', history=True) or dict(code='card_not_found')


KANBAN_NATIVE = """
import json, os, sys
from contextlib import closing
from pathlib import Path
p = json.load(sys.stdin)
os.environ.update(HERMES_HOME=p['home'], HERMES_KANBAN_DB=p['db'], PYTHONDONTWRITEBYTECODE='1')
sys.dont_write_bytecode = True
os.environ.pop('HERMES_KANBAN_BOARD', None)
from hermes_cli import kanban_db as kb
from hermes_cli.kanban_db_connect import connect
with closing(connect(Path(p['db']))) as db:
    if 'create' in p:
        fields = p['create']
        with kb.write_txn(db):
            card_id = kb.create_task(db, **fields)
            task = kb.get_task(db, card_id)
            if task.assignee != fields['assignee']:
                raise ValueError('Idempotency conflict')
    else:
        card_id = p['card_id']
        task = kb.get_task(db, card_id)
        expected = p['expected']
        if not task or any(getattr(task, field) != value for field, value in expected.items()):
            raise ValueError('Card changed since authorization')

        # Guard native transactions against a concurrent ownership or model change
        # between authorization and a write, without nesting Hermes transactions.
        db.create_function('bridge_card_id', 0, lambda: card_id)
        db.create_function('bridge_assignee', 0, lambda: expected['assignee'])
        db.create_function('bridge_provider', 0, lambda: expected['provider_override'])
        db.create_function('bridge_model', 0, lambda: expected['model_override'])
        db.create_function('bridge_retry_status', 0, lambda: expected['status'] if p.get('retry') else None)
        db.executescript('''
            CREATE TEMP TRIGGER bridge_task_guard BEFORE UPDATE ON main.tasks
            WHEN OLD.id = bridge_card_id() AND (
                OLD.assignee IS NOT bridge_assignee() OR
                OLD.provider_override IS NOT bridge_provider() OR
                OLD.model_override IS NOT bridge_model() OR
                (bridge_retry_status() IS NOT NULL AND OLD.status IS NOT bridge_retry_status()))
            BEGIN SELECT RAISE(ABORT, 'Card changed since authorization'); END;
            CREATE TEMP TRIGGER bridge_comment_guard BEFORE INSERT ON main.task_comments
            WHEN NEW.task_id = bridge_card_id() AND NOT EXISTS (
                SELECT 1 FROM tasks WHERE id = NEW.task_id AND assignee IS bridge_assignee()
                    AND provider_override IS bridge_provider() AND model_override IS bridge_model()
            )
            BEGIN SELECT RAISE(ABORT, 'Card changed since authorization'); END;
        ''')
        if p.get('retry') and not kb.unblock_task(db, card_id):
            raise ValueError('Retry refused')
        status = p['status']
        if status == 'ready' and task.status != status:
            if not kb.promote_task(db, card_id, actor='bot-hub', dry_run=True)[0]:
                raise ValueError('Task cannot be promoted')
        if p['reassign']:
            if not kb.assign_task(db, card_id, p['assignee']):
                raise ValueError('Assignment refused')
            expected['assignee'] = p['assignee']
        if p['comment'] is not None:
            kb.add_comment(db, card_id, 'bot-hub', p['comment'])
        if status and task.status != status:
            if status == 'ready':
                ok, _ = kb.promote_task(db, card_id, actor='bot-hub')
            elif status == 'blocked':
                ok = kb.block_task(db, card_id, reason='Blocked via Bot Hub', kind='needs_input')
            elif status == 'archived':
                ok = kb.archive_task(db, card_id)
            else:
                raise ValueError('Unsupported status')
            if not ok:
                raise ValueError('Transition refused')
        task = kb.get_task(db, card_id)
        if not task or task.assignee != expected['assignee']:
            raise ValueError('Card changed during update')
    print(json.dumps({field: getattr(task, field, None) for field in p['fields']}))
"""


def validate_text(value, field, maximum, *, empty=False):
    if not isinstance(value, str) or len(value) > maximum or (not empty and not value.strip()):
        raise b.BridgeError(f'Invalid {field}')
    try:
        value.encode('utf-8')
    except UnicodeEncodeError:
        raise b.BridgeError(f'Invalid {field}') from None


def validate_dry_run(dry_run):
    if type(dry_run) is not bool:
        raise b.BridgeError('dry_run must be a boolean')


def apply_card(payload, action, assignee, before=None):
    path = b.KANBAN_DB
    if present(path):
        with b._read_sqlite(path, allow_closed_wal=True):
            pass
    try:
        card = b._run_hermes(KANBAN_NATIVE, dict(payload, home=str(path.parent), db=str(path),
                                                fields=CARD_FIELDS))
    except b.BridgeError:
        raise b.BridgeError('Hermes Kanban write failed. Re-read the card before retrying.') from None
    w.record_audit(assignee or '', action, 'operate',
                   before_hash=w.revision_for(before) if before else '',
                   after_hash=w.revision_for(card))
    return dict(card=public_row(card), applied=True)


def create_kanban_card(title: str, body: str, assignee_bot: str = '', priority: int = 0,
                       provider: str = '', model: str = '', goal_mode: bool = False,
                       goal_max_turns: int = 0, idempotency_key: str = '', dry_run: bool = True) -> dict:
    """Preview or create a native Hermes Kanban card."""
    validate_dry_run(dry_run)
    validate_text(title, 'title', 200)
    validate_text(body, 'body', 12000)
    validate_text(idempotency_key, 'idempotency key', 256, empty=True)
    if type(priority) is not int or not -10 <= priority <= 10:
        raise b.BridgeError('Invalid priority')
    if type(goal_mode) is not bool or type(goal_max_turns) is not int or not 0 <= goal_max_turns <= 50:
        raise b.BridgeError('Invalid goal settings')
    assignee = b._profile_home(assignee_bot)[0] if assignee_bot != '' else None
    authorized(assignee, 'operate')
    if provider != '' or model != '':
        w.validate_route(provider, model, '')
        provider, model = provider.strip(), model.strip()
        if not w.model_allowed(assignee or '', provider, model):
            raise b.BridgeError('Policy denies this provider/model')
    fields = dict(title=title.strip(), body=body, assignee=assignee, priority=priority,
                  provider_override=provider or None, model_override=model or None,
                  goal_mode=goal_mode, goal_max_turns=goal_max_turns or None, created_by='bot-hub')
    if dry_run:
        return dict(card=public_row(fields), applied=False)
    # Scope caller keys to the original assignee and keep their raw value out of the board.
    fields['idempotency_key'] = ('bot-hub:' + w.revision_for([assignee, idempotency_key])
                                 if idempotency_key else None)
    return apply_card(dict(create=fields), 'create_kanban_card', assignee)


def update_kanban_card(card_id: str, assignee_bot: Optional[str] = None,
                       comment: Optional[str] = None, status: Optional[str] = None,
                       dry_run: bool = True) -> dict:
    """Preview or apply reassignment, a comment and a supported native transition."""
    validate_dry_run(dry_run)
    before = read_card(card_id, 'operate')
    if before is None:
        return dict(code='card_not_found', applied=False)
    assignee = before.get('assignee') or None
    if assignee_bot is not None:
        assignee = b._profile_home(assignee_bot)[0] if assignee_bot != '' else None
        authorized(assignee, 'operate')
        provider, model = before.get('provider_override'), before.get('model_override')
        if model and w.policy() is not None and (not provider or not w.model_allowed(assignee or '', provider, model)):
            raise b.BridgeError('Policy denies the existing model override for this assignee')
    if comment is not None:
        validate_text(comment, 'comment', 12000)
    if status is not None:
        if not isinstance(status, str) or status not in TRANSITIONS:
            raise b.BridgeError('Unsupported Kanban status')
        if status != before.get('status') and before.get('status') not in TRANSITIONS[status]:
            raise b.BridgeError('Invalid Kanban transition')
    if dry_run:
        after = dict(before, assignee=assignee, status=status or before.get('status'))
        return dict(before=public_row(before), after=public_row(after),
                    comment=w.redact(comment), applied=False)
    expected = {field: before.get(field) for field in ('assignee', 'status', 'provider_override', 'model_override')}
    return apply_card(dict(card_id=card_id, status=status, expected=expected, assignee=assignee,
                           reassign=assignee_bot is not None, comment=comment),
                      'update_kanban_card', assignee, before)


def retry_kanban_card(card_id: str, comment: Optional[str] = None, dry_run: bool = True) -> dict:
    """Preview or unblock a blocked or scheduled card using Hermes."""
    validate_dry_run(dry_run)
    before = read_card(card_id, 'operate')
    if before is None:
        return dict(code='card_not_found', applied=False)
    status = before.get('status')
    if status not in ('blocked', 'scheduled'):
        return dict(code='card_not_retryable', status=status, applied=False)
    assignee = before.get('assignee')
    provider, model = before.get('provider_override'), before.get('model_override')
    if model and w.policy() is not None and (not provider or not w.model_allowed(assignee or '', provider, model)):
        raise b.BridgeError('Policy denies the existing model override')
    if comment is not None:
        validate_text(comment, 'comment', 12000)
    if dry_run:
        return dict(before=public_row(before), action='unblock_retry', comment=w.redact(comment), applied=False)
    expected = dict(assignee=assignee, status=status, provider_override=provider, model_override=model)
    return apply_card(dict(card_id=card_id, retry=True, status=None, expected=expected,
                           reassign=False, comment=comment), 'retry_kanban_card', assignee, before)


def read_loops(home, session_id=None):
    path = home / 'state.db'
    if not present(path):
        return []
    with b._read_sqlite(path, allow_closed_wal=True) as db:
        if not {'key', 'value'} <= columns(db, 'state_meta'):
            return []
        operator, key = ('=', 'loop:' + session_id) if session_id else ('GLOB', 'loop:*')
        rows = db.execute(f'SELECT key, value FROM state_meta WHERE key {operator} ? ORDER BY key', (key,))
        loops = []
        for row in rows:
            sid = row['key'][5:]
            if not b.SESSION_ID.fullmatch(sid):
                continue
            try:
                state = json.loads(row['value'])
            except (ValueError, TypeError):
                continue
            if not isinstance(state, dict):
                continue
            status = state.get('status', 'active')
            if status not in ('active', 'paused', 'done', 'cleared'):
                continue
            def number(field):
                value = state.get(field, 0)
                return value if type(value) in (float, int) and abs(value) <= 1e15 else 0
            prompt = state.get('prompt')
            reason = state.get('paused_reason')
            loops.append(dict(
                session_id=sid, status=status, interval_seconds=number('interval_seconds'),
                schedule='self_paced' if state.get('mode') == 'self_paced' else 'interval',
                prompt_preview=w.redact(prompt)[:300] if isinstance(prompt, str) else '',
                iteration=number('ticks_fired'), max_iterations=number('times') or number('max_ticks'),
                next_due_at=number('next_due_at'),
                paused_reason=w.redact(reason)[:300] if isinstance(reason, str) else None,
            ))
        return loops


def list_bot_loops(bot: str) -> dict:
    """List persisted autonomous loop state for a bot."""
    name, home = b._profile_home(bot)
    w.authorize(name, 'read')
    loops = read_loops(home)
    return dict(bot=name, loops=loops, count=len(loops), observed_at=w.now())


LOOP_NATIVE = """
import json, os, sys
p = json.load(sys.stdin)
os.environ['HERMES_HOME'] = p['home']
sys.dont_write_bytecode = True
from hermes_cli.loops import LoopManager, load_loop
manager = LoopManager(p['session_id'])
if not manager.state:
    raise ValueError('Loop no longer exists')
if p['action'] == 'pause':
    changed = manager.pause(p['reason'] or 'user-paused')
elif p['action'] == 'resume':
    changed = manager.resume()
else:
    changed = manager.clear()
state = load_loop(p['session_id'])
print(json.dumps({'status': state.status if changed and state else None}))
"""


def control_bot_loop(bot: str, session_id: str, action: str, reason: str = '',
                     dry_run: bool = True) -> dict:
    """Preview or pause, resume or stop a persisted Hermes loop."""
    validate_dry_run(dry_run)
    if not isinstance(session_id, str) or not b.SESSION_ID.fullmatch(session_id):
        raise b.BridgeError('Invalid session ID')
    if not isinstance(action, str) or action not in LOOP_STATUS:
        raise b.BridgeError('Invalid loop action')
    validate_text(reason, 'reason', 1000, empty=True)
    name, home = b._profile_home(bot)
    w.authorize(name, 'operate')
    loops = read_loops(home, session_id)
    if not loops:
        return dict(code='loop_not_found', applied=False)
    result = dict(bot=name, session_id=session_id, before_status=loops[0]['status'],
                  action=action, applied=False)
    if dry_run:
        return result
    try:
        updated = b._run_hermes(LOOP_NATIVE, dict(home=str(home), session_id=session_id,
                                                 action=action, reason=reason))
    except b.BridgeError:
        raise b.BridgeError('Hermes loop write failed') from None
    if updated.get('status') != LOOP_STATUS[action]:
        raise b.BridgeError('Hermes refused the loop action or did not persist it')
    w.record_audit(name, 'control_bot_loop', 'operate',
                   before_hash=w.revision_for(loops[0]), after_hash=w.revision_for(updated))
    return dict(result, status=updated['status'], applied=True)
