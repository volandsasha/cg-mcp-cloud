"""Portable sessions: untrusted announcements, operator grants, durable asset cards."""
import hashlib,json,re,time,uuid
from fastapi import HTTPException,Request
ID=re.compile(r'^[a-f0-9]{32}$')
KEY=re.compile(r'^[A-Za-z0-9_-]{43}$')
LEASE=30
TOOLS=['agent.probe']+['dc.'+x for x in ('create_directory edit_block force_terminate get_config get_file_info get_more_search_results get_recent_tool_calls get_usage_stats interact_with_process kill_process list_directory list_processes list_searches list_sessions move_file read_file read_multiple_files read_process_output set_config_value start_process start_search stop_search write_file write_pdf').split()]
SCHEMA="""CREATE TABLE IF NOT EXISTS portable_assets(id TEXT PRIMARY KEY,identity_hash TEXT UNIQUE,info TEXT NOT NULL,card TEXT NOT NULL DEFAULT '{}',rev INTEGER NOT NULL DEFAULT 0,created INTEGER NOT NULL,seen INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS portable_sessions(id TEXT PRIMARY KEY,identity_hash TEXT NOT NULL,secret_hash TEXT NOT NULL UNIQUE,info TEXT NOT NULL,state TEXT NOT NULL,created INTEGER NOT NULL,seen INTEGER NOT NULL,asset TEXT REFERENCES portable_assets(id),device TEXT UNIQUE REFERENCES devices(id));
CREATE INDEX IF NOT EXISTS portable_session_identity ON portable_sessions(identity_hash,state);"""
def now():return int(time.time())
def digest(v):return hashlib.sha256(v.encode()).hexdigest()
def dump(v):return json.dumps(v,ensure_ascii=False,separators=(',',':'))
def fail(n,s):raise HTTPException(n,s)
def key(v):
 if not isinstance(v,str) or not KEY.fullmatch(v):fail(400,'invalid key')
 return digest(v)
def bearer(req):
 a=req.headers.get('authorization','')
 return key(a[7:] if a.startswith('Bearer ') else '')
def init(store):
 with store.tx() as c:c.executescript(SCHEMA)
def fresh(r):
 return r['state'] in ('PENDING','ACTIVE') and now()-r['seen']<=LEASE and (r['state']!='PENDING' or now()-r['created']<=600)
def close(c,store,r,state='CLOSED'):
 c.execute('UPDATE portable_sessions SET state=? WHERE id=?',(state,r['id']))
 if r['device']:
  c.execute('UPDATE devices SET revoked=1 WHERE id=?',(r['device'],))
  c.execute("UPDATE jobs SET state='CANCELLED',updated=? WHERE device=? AND state='QUEUED'",(now(),r['device']))
  c.execute("UPDATE jobs SET state='CANCEL_REQUESTED',updated=? WHERE device=? AND state IN ('CLAIMED','RUNNING')",(now(),r['device']))
 store.audit(c,'portable','session_'+state.lower(),r['id'])
def sweep(c,store):
 for r in c.execute("SELECT * FROM portable_sessions WHERE state IN ('PENDING','ACTIVE')").fetchall():
  if not fresh(r):close(c,store,r,'EXPIRED')
  elif r['device'] and not c.execute('SELECT 1 FROM devices WHERE id=? AND revoked=0',(r['device'],)).fetchone():close(c,store,r,'REVOKED')
 # Unapproved offline announcements are removed, not added to inventory.
 c.execute("DELETE FROM portable_sessions WHERE asset IS NULL AND state NOT IN ('PENDING','ACTIVE')")
def guard(c,device):
 r=c.execute('SELECT * FROM portable_sessions WHERE device=?',(device,)).fetchone()
 if r and (r['state']!='ACTIVE' or not fresh(r)):fail(403,'portable session expired')
def identify(c,req):
 r=c.execute('SELECT * FROM portable_sessions WHERE secret_hash=?',(bearer(req),)).fetchone()
 if not r or not fresh(r):fail(403,'session unavailable')
 if r['device'] and not c.execute('SELECT 1 FROM devices WHERE id=? AND revoked=0',(r['device'],)).fetchone():fail(403,'session revoked')
 return r
def info(v):
 if not isinstance(v,dict) or set(v)-{'hostname','os','arch','client_version'}:fail(400,'invalid info')
 if any(not isinstance(x,str) or not 0<len(x)<=128 or any(ord(z)<32 for z in x) for x in v.values()):fail(400,'invalid info')
 if not v.get('hostname') or v.get('os')!='windows':fail(400,'Windows required')
 return v
def register(app,store,op):
 init(store)
 @app.post('/v1/portable/announce')
 def announce(req:Request,p:dict):
  if set(p)!={'identity','info'}:fail(400,'invalid announcement')
  ident=key(p['identity']);sh=bearer(req);meta=info(p['info']);t=now()
  with store.tx() as c:
   sweep(c,store)
   r=c.execute('SELECT * FROM portable_sessions WHERE secret_hash=?',(sh,)).fetchone()
   if r:
    if r['identity_hash']!=ident or not fresh(r):fail(409,'session conflict')
    return {'session_id':r['id'],'state':r['state']}
   if c.execute("SELECT count(*) FROM portable_sessions WHERE state='PENDING'").fetchone()[0]>=128:fail(429,'pending limit')
   if c.execute("SELECT 1 FROM portable_sessions WHERE identity_hash=? AND state IN ('PENDING','ACTIVE')",(ident,)).fetchone():fail(409,'already connected')
   asset=c.execute('SELECT id FROM portable_assets WHERE identity_hash=?',(ident,)).fetchone()
   sid=uuid.uuid4().hex
   c.execute('INSERT INTO portable_sessions VALUES(?,?,?,?,?,?,?,?,?)',(sid,ident,sh,dump(meta),'PENDING',t,t,asset['id'] if asset else None,None))
   return {'session_id':sid,'state':'PENDING'}
 @app.post('/v1/portable/heartbeat')
 def heartbeat(req:Request):
  with store.tx() as c:
   r=identify(c,req);t=now()
   c.execute('UPDATE portable_sessions SET seen=? WHERE id=?',(t,r['id']))
   if r['device']:c.execute('UPDATE devices SET seen=? WHERE id=?',(t,r['device']))
   if r['asset']:c.execute('UPDATE portable_assets SET seen=? WHERE id=?',(t,r['asset']))
   return {'session_id':r['id'],'state':r['state'],'device_id':r['device'],'tools':TOOLS if r['state']=='ACTIVE' else [],'protocol':1}
 @app.post('/v1/portable/close')
 def end(req:Request):
  with store.tx() as c:
   r=identify(c,req);close(c,store,r);sweep(c,store)
   return {'state':'CLOSED'}
 @app.get('/v1/portable/pending')
 def pending(req:Request):
  op(req)
  with store.tx() as c:
   sweep(c,store)
   return {'pending':[{'session_id':r['id'],'asset_id':r['asset'],'info':json.loads(r['info']),'seen':r['seen']} for r in c.execute("SELECT * FROM portable_sessions WHERE state='PENDING'")]}
 @app.post('/v1/portable/approve')
 def approve(req:Request,p:dict):
  op(req)
  if set(p)!={'session_id','confirmed'} or p['confirmed'] is not True or not isinstance(p['session_id'],str) or not ID.fullmatch(p['session_id']):fail(400,'explicit confirmation required')
  with store.tx() as c:
   r=c.execute('SELECT * FROM portable_sessions WHERE id=?',(p['session_id'],)).fetchone()
   if not r or not fresh(r):fail(409,'not online')
   if r['state']=='ACTIVE' and not c.execute('SELECT 1 FROM devices WHERE id=? AND revoked=0',(r['device'],)).fetchone():fail(409,'revoked')
   if r['state']=='ACTIVE':return {'asset_id':r['asset'],'device_id':r['device'],'state':'ACTIVE'}
   a=r['asset'] or uuid.uuid4().hex;t=now();d=uuid.uuid4().hex;meta=json.loads(r['info'])
   if not r['asset']:c.execute('INSERT INTO portable_assets(id,identity_hash,info,created,seen) VALUES(?,?,?,?,?)',(a,r['identity_hash'],r['info'],t,t))
   else:c.execute('UPDATE portable_assets SET info=?,seen=? WHERE id=?',(r['info'],t,a))
   c.execute('INSERT INTO devices(id,label,token_hash,tools,info,seen) VALUES(?,?,?,?,?,?)',(d,'Portable '+meta['hostname'],r['secret_hash'],dump(TOOLS),r['info'],t))
   c.execute("UPDATE portable_sessions SET asset=?,device=?,state='ACTIVE' WHERE id=?",(a,d,r['id']))
   store.audit(c,'operator','portable_approve',r['id'])
   return {'asset_id':a,'device_id':d,'state':'ACTIVE'}
 @app.post('/v1/portable/revoke')
 def revoke(req:Request,p:dict):
  op(req)
  if set(p)!={'session_id'} or not isinstance(p['session_id'],str) or not ID.fullmatch(p['session_id']):fail(400,'invalid session')
  with store.tx() as c:
   r=c.execute('SELECT * FROM portable_sessions WHERE id=?',(p['session_id'],)).fetchone()
   if not r:fail(404,'unknown session')
   close(c,store,r,'REVOKED');sweep(c,store)
   return {'state':'REVOKED'}
 @app.post('/v1/portable/assets')
 def assets(req:Request,p:dict):
  op(req)
  if set(p)-{'query','offset'}:fail(400,'invalid query')
  q=p.get('query','');offset=p.get('offset',0)
  if not isinstance(q,str) or len(q)>256 or type(offset)!=int or not 0<=offset<=100000:fail(400,'invalid query')
  with store.tx() as c:
   sweep(c,store);out=[]
   for a in c.execute('SELECT * FROM portable_assets ORDER BY seen DESC,id').fetchall():
    item={k:a[k] for k in ('id','rev','created','seen')}
    item.update(info=json.loads(a['info']),card=json.loads(a['card']))
    live=c.execute("SELECT id,device FROM portable_sessions WHERE asset=? AND state='ACTIVE'",(a['id'],)).fetchone()
    item.update(online=bool(live),session_id=live['id'] if live else None,device_id=live['device'] if live else None)
    if not q or q.casefold() in dump(item).casefold():out.append(item)
   return {'assets':out[offset:offset+50],'total':len(out),'next_offset':offset+50 if offset+50<len(out) else None}
 @app.post('/v1/portable/card')
 def card(req:Request,p:dict):
  op(req)
  if set(p)!={'asset_id','expected_rev','fields'} or not isinstance(p['asset_id'],str) or not ID.fullmatch(p['asset_id']) or type(p['expected_rev'])!=int:fail(400,'invalid update')
  f=p['fields']
  if not isinstance(f,dict) or not f or set(f)-{'owner','organization','location','label','notes'}:fail(400,'invalid fields')
  if any(not isinstance(v,str) or len(v)>(4000 if k=='notes' else 256) or '\x00' in v for k,v in f.items()):fail(400,'invalid text')
  with store.tx() as c:
   a=c.execute('SELECT * FROM portable_assets WHERE id=?',(p['asset_id'],)).fetchone()
   if not a:fail(404,'unknown asset')
   if a['rev']!=p['expected_rev']:fail(409,'revision conflict')
   val={**json.loads(a['card']),**f}
   c.execute('UPDATE portable_assets SET card=?,rev=rev+1 WHERE id=?',(dump(val),a['id']))
   store.audit(c,'operator','portable_card_update',a['id'])
   return {'asset_id':a['id'],'rev':a['rev']+1,'card':val}
 @app.post('/v1/portable/history')
 def history(req:Request,p:dict):
  op(req)
  if set(p)!={'asset_id'} or not isinstance(p['asset_id'],str) or not ID.fullmatch(p['asset_id']):fail(400,'invalid asset')
  with store.tx() as c:
   sweep(c,store)
   return {'sessions':[dict(r) for r in c.execute('SELECT id,state,created,seen,device FROM portable_sessions WHERE asset=? ORDER BY created DESC LIMIT 100',(p['asset_id'],))]}
