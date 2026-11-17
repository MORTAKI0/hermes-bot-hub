import os,tempfile,asyncio,sqlite3,sys,types
sys.modules["hermes_bootstrap"]=types.ModuleType("hermes_bootstrap")
sys.modules["hermes_bootstrap"]._happy_eyeballs_create_connection = None
from pathlib import Path
from unittest.mock import AsyncMock, patch
with tempfile.TemporaryDirectory(prefix='hermes-proof-') as tmp:
 os.environ['HERMES_HOME']=tmp
 os.environ['HOME']=tmp
 from aiohttp import web
 from aiohttp.test_utils import TestClient,TestServer
 from gateway.config import PlatformConfig
 from gateway.platforms.api_server import APIServerAdapter
 from hermes_state import SessionDB
 async def run():
  db=SessionDB(Path(tmp)/'state.db')
  def snap():
   with sqlite3.connect(db.db_path) as c: return '\n'.join(c.iterdump())
  db.create_session('hidden','api_server'); db.set_session_title('hidden','Bot Chat'); db._write_sql('UPDATE sessions SET hidden=1 WHERE id=?',('hidden',))
  db.create_session('root','api_server'); db.replace_messages('root',[{'role':'user','content':'one'},{'role':'assistant','content':'two'}]); db.end_session('root','compression'); db.create_session('tip','api_server',parent_session_id='root'); db.append_message('tip',role='user',content='three')
  before_flush=snap(); db.flush_for_read(); after_flush=snap()
  print('flush_for_read unchanged',before_flush==after_flush); assert before_flush==after_flush
  a=APIServerAdapter(PlatformConfig(enabled=True)); a._session_db=db
  app=web.Application(); app.router.add_get('/api/sessions',a._handle_list_sessions); app.router.add_get('/api/sessions/{session_id}',a._handle_get_session); app.router.add_get('/api/sessions/{session_id}/messages',a._handle_session_messages)
  async with TestClient(TestServer(app)) as cli:
   with db._token_queue_cond: db._token_queue.append(('root', {'input_tokens': 7}))
   before=snap(); resp=await cli.get('/api/sessions'); await resp.json(); after=snap()
   print('list drains stranded accounting update',before!=after); assert before!=after
   with sqlite3.connect(db.db_path) as c: assert c.execute("SELECT input_tokens FROM sessions WHERE id='root'").fetchone()[0] == 7
   for path in ['/api/sessions','/api/sessions?title=Bot%20Chat&include_hidden=1','/api/sessions/tip','/api/sessions/tip/messages?limit=2&offset=0','/api/sessions/tip/messages?limit=2&offset=2']:
    before=snap(); resp=await cli.get(path); data=await resp.json(); after=snap(); print(path,'status',resp.status,'unchanged',before==after,'roles',[m.get('role') for m in data.get('data',[]) if 'role' in m]); assert resp.status == 200 and before == after
   db._write_sql('UPDATE sessions SET archived=1, end_reason=? WHERE id=?',('ws_orphan_reap','hidden'))
   before=snap(); resp=await cli.get('/api/sessions?title=Bot%20Chat&include_hidden=1'); await resp.json(); print('recoverable unchanged',before==snap(),'archived',db.get_session('hidden')['archived']); assert before != snap() and not db.get_session('hidden')['archived']
   db._write_sql('UPDATE sessions SET archived=1, end_reason=? WHERE id=?',('session_reset','hidden'))
   before=snap(); resp=await cli.get('/api/sessions?title=Bot%20Chat&include_hidden=1'); await resp.json(); print('deliberate unchanged',before==snap(),'archived',db.get_session('hidden')['archived']); assert before == snap() and db.get_session('hidden')['archived']
  # Native /v1/runs handler with a simulated owner; no model execution or live service.
  from gateway.platforms import api_server_runs as runs
  app=web.Application(); app.router.add_post('/v1/runs',a._handle_runs)
  async def no_execute(*args, **kwargs): pass
  a._admit_to_live_bot_chat=AsyncMock(return_value=(Path(tmp), {'session_id':'other', 'status':'queued'}))
  with patch.object(runs, '_execute_run_via_live_owner', no_execute):
   async with TestClient(TestServer(app)) as cli:
    headers={'Idempotency-Key':'synthetic-retry'}
    bad=await cli.post('/v1/runs',json={'input':''},headers=headers); assert bad.status==400
    first=await cli.post('/v1/runs',json={'input':'synthetic','session_id':'tip'},headers=headers)
    one=await first.json(); assert first.status==202, one
    second=await cli.post('/v1/runs',json={'input':'synthetic','session_id':'tip'},headers=headers)
    two=await second.json(); assert second.status==202 and one['run_id']==two['run_id']
    assert second.headers.get('Idempotency-Replayed')=='true'
    conflict=await cli.post('/v1/runs',json={'input':'different','session_id':'tip'},headers=headers); assert conflict.status==409
    assert a._run_statuses[one['run_id']]['session_id']=='other'
    assert a._admit_to_live_bot_chat.await_count==1
    print('runs: invalid rejected, retry reused, changed payload rejected, target retargeted')
  # Exercise the native authority refusal cleanup with the authority admission boundary mocked.
  from hermes_state_runtime import RuntimeStoreError
  a.gateway_runner=types.SimpleNamespace(session_authority=types.SimpleNamespace(db=db))
  a._admit_to_live_bot_chat=AsyncMock(return_value=None)
  with patch('gateway.session_api_turn.admit_api_turn_async', new=AsyncMock(side_effect=RuntimeStoreError('permission_denied'))) as refuse:
   async with TestClient(TestServer(app)) as cli:
    headers={'Idempotency-Key':'refusal-retry'}
    before=snap()
    for _ in range(2):
     response=await cli.post('/v1/runs',json={'input':'synthetic','session_id':'tip'},headers=headers)
     body=await response.json(); assert response.status==409 and body['error']['code']=='permission_denied', body
    assert refuse.await_count==2 and before==snap()
    print('runs: authority refusal repeated safely without database change')
  db.close()
 asyncio.run(run())
