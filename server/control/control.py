"""CG Control staging server. No local shell execution; agents pull authorized jobs."""
import base64, contextlib, hashlib, hmac, json, os, re, secrets, sqlite3, time, uuid
from pathlib import Path
from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, Field, ConfigDict
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from graph_job import TOOLS as GRAPH_TOOLS,validate as validate_graph

MAX_JOB_BYTES=64*1024*1024
MAX_TOTAL_BYTES=1024*1024*1024
MAX_BODY=512*1024
ID=r'^[a-zA-Z0-9_.:-]{1,128}$'
TERMINAL={'SUCCEEDED','FAILED','CANCELLED'}
TOOLS={'agent.probe','dc.list_directory','dc.read_file','dc.start_process','dc.read_process_output','dc.interact_with_process','dc.kill_process','dc.write_file','dc.edit_block','dc.search','worker.run','worker.delegate','worker.status','worker.result','worker.followup','worker.cancel','project.index','project.query','transfer.send','transfer.receive'}

TOOLS.update(GRAPH_TOOLS)

def now(): return int(time.time())
def digest(s): return hashlib.sha256(s.encode()).hexdigest()
def token(): return secrets.token_urlsafe(32)
def enc(x): return json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False)
def uid(): return uuid.uuid4().hex
def fail(code,msg): raise HTTPException(code,msg)

SCHEMA='''
CREATE TABLE IF NOT EXISTS pairs(hash TEXT PRIMARY KEY,label TEXT NOT NULL,tools TEXT NOT NULL,expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY,label TEXT NOT NULL,token_hash TEXT NOT NULL UNIQUE,tools TEXT NOT NULL,info TEXT NOT NULL,seen INTEGER NOT NULL,revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY,request_id TEXT NOT NULL UNIQUE,device TEXT NOT NULL REFERENCES devices(id),tool TEXT NOT NULL,args TEXT NOT NULL,state TEXT NOT NULL,created INTEGER NOT NULL,updated INTEGER NOT NULL,claim TEXT,result TEXT);
CREATE INDEX IF NOT EXISTS jobs_device_state ON jobs(device,state,created);
CREATE TABLE IF NOT EXISTS output(job TEXT NOT NULL REFERENCES jobs(id),seq INTEGER NOT NULL,stream TEXT NOT NULL,data BLOB NOT NULL,PRIMARY KEY(job,seq));
CREATE TABLE IF NOT EXISTS records(kind TEXT NOT NULL,key TEXT NOT NULL,rev INTEGER NOT NULL,value TEXT NOT NULL,updated INTEGER NOT NULL,PRIMARY KEY(kind,key));
CREATE TABLE IF NOT EXISTS vault(key TEXT PRIMARY KEY,nonce BLOB NOT NULL,cipher BLOB NOT NULL,updated INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY AUTOINCREMENT,ts INTEGER NOT NULL,actor TEXT NOT NULL,action TEXT NOT NULL,target TEXT NOT NULL);
'''
class Store:
    def __init__(self,root):
        self.root=Path(root); self.root.mkdir(mode=0o700,parents=True,exist_ok=True); self.db=self.root/'control.sqlite3'
        with self.tx() as c: c.executescript(SCHEMA)
    @contextlib.contextmanager
    def tx(self):
        c=sqlite3.connect(self.db,timeout=10,isolation_level=None); c.row_factory=sqlite3.Row
        try:
            c.execute('PRAGMA foreign_keys=ON'); c.execute('PRAGMA busy_timeout=10000'); c.execute('PRAGMA journal_mode=WAL'); c.execute('BEGIN IMMEDIATE'); yield c; c.commit()
        except BaseException: c.rollback(); raise
        finally: c.close()
    def audit(self,c,actor,action,target): c.execute('INSERT INTO audit(ts,actor,action,target) VALUES(?,?,?,?)',(now(),actor,action,target))
    def pair(self,label,tools,ttl=600):
        if not 1<=len(label)<=128 or not tools or not set(tools)<=TOOLS or not 1<=ttl<=1800: raise ValueError('invalid pairing policy')
        t=token()
        with self.tx() as c:
            c.execute('DELETE FROM pairs WHERE expires<?',(now(),)); c.execute('INSERT INTO pairs VALUES(?,?,?,?)',(digest(t),label,enc(sorted(set(tools))),now()+ttl)); self.audit(c,'admin','pair_created',label)
        return t
    def revoke(self,device):
        with self.tx() as c:
            if c.execute('UPDATE devices SET revoked=1 WHERE id=?',(device,)).rowcount!=1: raise ValueError('unknown device')
            c.execute("UPDATE jobs SET state='CANCELLED',updated=? WHERE device=? AND state='QUEUED'",(now(),device)); c.execute("UPDATE jobs SET state='CANCEL_REQUESTED',updated=? WHERE device=? AND state IN ('CLAIMED','RUNNING')",(now(),device)); self.audit(c,'admin','revoke',device)
    def vault_put(self,key,value):
        if not re.fullmatch(ID,key) or len(value.encode())>65536: raise ValueError('invalid secret')
        k=(self.root/'vault.key').read_bytes(); nonce=os.urandom(12); cipher=AESGCM(k).encrypt(nonce,value.encode(),key.encode())
        with self.tx() as c: c.execute('INSERT OR REPLACE INTO vault VALUES(?,?,?,?)',(key,nonce,cipher,now())); self.audit(c,'admin','vault_write',key)
    def vault_get_local(self,key):
        with self.tx() as c: r=c.execute('SELECT * FROM vault WHERE key=?',(key,)).fetchone()
        if not r: raise KeyError(key)
        return AESGCM((self.root/'vault.key').read_bytes()).decrypt(r['nonce'],r['cipher'],key.encode()).decode()
    def job(self,c,jid,device=None):
        r=c.execute('SELECT * FROM jobs WHERE id=?',(jid,)).fetchone()
        if not r or (device is not None and r['device']!=device): fail(404,'job not found')
        return r

def graph_granted(d,tool):
    grants=json.loads(d['tools']) if d and not d['revoked'] else []
    return tool in grants and (tool!='worker.graph_result' or 'worker.graph_analyze' in grants)

def require_graph_grant(c,j):
    if j['tool'] in GRAPH_TOOLS:
        d=c.execute('SELECT tools,revoked FROM devices WHERE id=?',(j['device'],)).fetchone()
        if not graph_granted(d,j['tool']):fail(403,'graph permission revoked')

def public_job(r,agent=False):
    d={k:r[k] for k in ('id','request_id','device','tool','state','created','updated')}
    if r['result'] is not None: d['result']=json.loads(r['result'])
    if agent: d.update(args=json.loads(r['args']),claim=r['claim'])
    return d

class Model(BaseModel): model_config=ConfigDict(extra='forbid',strict=True)
class Pair(Model): code:str=Field(min_length=40,max_length=128); info:dict=Field(default_factory=dict)
class Submit(Model): request_id:str=Field(pattern=ID); device:str=Field(pattern=ID); tool:str=Field(pattern=ID); args:dict=Field(default_factory=dict)
class Claim(Model): claim:str=Field(min_length=32,max_length=128)
class Output(Claim): seq:int=Field(ge=0,le=1000000); stream:str=Field(pattern=r'^(stdout|stderr|event)$'); data_b64:str=Field(max_length=90000)
class Finish(Claim): state:str=Field(pattern=r'^(SUCCEEDED|FAILED|CANCELLED)$'); result:dict=Field(default_factory=dict)
class Record(Model): expected_rev:int=Field(ge=0); value:dict

class LimitBody:
    def __init__(self,app): self.app=app
    async def __call__(self,scope,receive,send):
        if scope['type']!='http': return await self.app(scope,receive,send)
        # Buffer only bounded requests before the framework sees them, including chunked requests.
        body=bytearray()
        while True:
            msg=await receive()
            if msg['type']=='http.disconnect': return
            body.extend(msg.get('body',b''))
            if len(body)>MAX_BODY:
                await send({'type':'http.response.start','status':413,'headers':[(b'content-type',b'application/json')]}); await send({'type':'http.response.body','body':b'{"detail":"body too large"}'}); return
            if not msg.get('more_body',False): break
        used=False
        async def replay():
            nonlocal used
            if not used: used=True; return {'type':'http.request','body':bytes(body),'more_body':False}
            return await receive()
        await self.app(scope,replay,send)

def create_app(store,operator_token):
    if len(operator_token)<40: raise ValueError('operator token too short')
    app=FastAPI(title='CG Control stage',docs_url=None,redoc_url=None,openapi_url=None); app.add_middleware(LimitBody)
    def bearer(req):
        a=req.headers.get('authorization',''); return a[7:] if a.startswith('Bearer ') else ''
    def op(req):
        if not hmac.compare_digest(digest(bearer(req)),digest(operator_token)): fail(401,'unauthorized')
    from portable_registry import register as register_portable,guard as portable_guard,sweep as portable_sweep
    register_portable(app,store,op)
    def dev(c,req):
        r=c.execute('SELECT * FROM devices WHERE token_hash=? AND revoked=0',(digest(bearer(req)),)).fetchone()
        if not r: fail(401,'unauthorized')
        portable_guard(c,r['id'])
        c.execute('UPDATE devices SET seen=? WHERE id=?',(now(),r['id'])); return r
    def owned(c,req,jid,claim):
        d=dev(c,req); j=store.job(c,jid,d['id'])
        if not j['claim'] or not hmac.compare_digest(j['claim'],claim): fail(409,'invalid claim')
        return d,j
    @app.get('/health')
    def health(): return {'status':'ok','protocol':1,'mode':'stage'}
    @app.post('/v1/pair')
    def pair(p:Pair):
        if len(enc(p.info).encode())>8192: fail(413,'info too large')
        with store.tx() as c:
            r=c.execute('SELECT * FROM pairs WHERE hash=? AND expires>=?',(digest(p.code),now())).fetchone()
            if not r: fail(401,'invalid or expired pairing')
            t=token(); d=uid(); c.execute('DELETE FROM pairs WHERE hash=?',(digest(p.code),)); c.execute('INSERT INTO devices(id,label,token_hash,tools,info,seen) VALUES(?,?,?,?,?,?)',(d,r['label'],digest(t),r['tools'],enc(p.info),now())); store.audit(c,d,'registered',d)
            return {'device_id':d,'device_token':t,'tools':json.loads(r['tools']),'heartbeat_seconds':15,'protocol':1}
    @app.get('/v1/devices')
    def devices(req:Request):
        op(req)
        with store.tx() as c:
            portable_sweep(c,store)
            rows=c.execute('SELECT id,label,tools,info,seen,revoked FROM devices WHERE id NOT IN (SELECT device FROM portable_sessions WHERE device IS NOT NULL AND state!=\'ACTIVE\') ORDER BY label LIMIT 1000').fetchall()
            return {'devices':[{**dict(r),'tools':json.loads(r['tools']),'info':json.loads(r['info']),'online':not r['revoked'] and now()-r['seen']<=45} for r in rows]}
    @app.post('/v1/jobs')
    def submit(p:Submit,req:Request):
        op(req); args=enc(p.args)
        if len(args.encode())>65536: fail(413,'arguments too large')
        with store.tx() as c:
            old=c.execute('SELECT * FROM jobs WHERE request_id=?',(p.request_id,)).fetchone()
            if old:
                if (old['device'],old['tool'],old['args'])!=(p.device,p.tool,args): fail(409,'request_id conflict')
                require_graph_grant(c,old)
                return public_job(old)
            d=c.execute('SELECT * FROM devices WHERE id=? AND revoked=0',(p.device,)).fetchone()
            if not d: fail(404,'device unavailable')
            portable_guard(c,d['id'])
            if p.tool not in json.loads(d['tools']): fail(403,'tool not permitted for device')
            if p.tool in GRAPH_TOOLS:
                try: validate_graph(p.tool,p.args)
                except ValueError as e: fail(400,str(e))
                if p.tool=='worker.graph_result':
                    if 'worker.graph_analyze' not in json.loads(d['tools']):fail(403,'graph analyze permission required')
                    src=store.job(c,p.args['job_id'],p.device)
                    if src['tool']!='worker.graph_analyze' or src['state']!='SUCCEEDED':fail(409,'original graph admission not successful')
            if p.tool in ('worker.run','worker.result') and 'dc.start_process' not in json.loads(d['tools']):
                fail(403,'original process capability required')
            if p.tool=='worker.result':
                if 'worker.run' not in json.loads(d['tools']) or set(p.args)!={'job_id'} or not isinstance(p.args['job_id'],str) or not re.fullmatch(r'[a-f0-9]{32}',p.args['job_id']):
                    fail(403,'invalid or ungranted Worker result')
                src=store.job(c,p.args['job_id'],p.device)
                if src['tool']!='worker.run' or src['state']!='SUCCEEDED':
                    fail(409,'original Worker admission not successful')

            if c.execute("SELECT count(*) FROM jobs WHERE device=? AND state NOT IN ('SUCCEEDED','FAILED','CANCELLED')",(p.device,)).fetchone()[0]>=100: fail(429,'device queue full')
            jid=uid(); ts=now(); c.execute('INSERT INTO jobs VALUES(?,?,?,?,?,?,?,?,?,?)',(jid,p.request_id,p.device,p.tool,args,'QUEUED',ts,ts,None,None)); store.audit(c,'operator','submit',jid); return public_job(store.job(c,jid))
    @app.get('/v1/jobs/{jid}')
    def status(jid:str,req:Request):
        op(req)
        with store.tx() as c:
            portable_sweep(c,store)
            j=store.job(c,jid); require_graph_grant(c,j); d=c.execute('SELECT seen,revoked FROM devices WHERE id=?',(j['device'],)).fetchone(); out=public_job(j); out['device_online']=not d['revoked'] and now()-d['seen']<=45; out['reconciliation_required']=j['state'] in ('CLAIMED','RUNNING','CANCEL_REQUESTED') and not out['device_online']; return out
    @app.post('/v1/jobs/{jid}/cancel')
    def cancel(jid:str,req:Request):
        op(req)
        with store.tx() as c:
            j=store.job(c,jid)
            if j['state'] not in TERMINAL:
                state='CANCELLED' if j['state']=='QUEUED' else 'CANCEL_REQUESTED'; c.execute('UPDATE jobs SET state=?,updated=? WHERE id=?',(state,now(),jid)); store.audit(c,'operator','cancel',jid)
            updated=store.job(c,jid)
            if updated['tool'] in GRAPH_TOOLS and not graph_granted(c.execute('SELECT tools,revoked FROM devices WHERE id=?',(updated['device'],)).fetchone(),updated['tool']):return {'id':jid,'state':updated['state'],'result_withheld':True}
            return public_job(updated)
    @app.post('/v1/agent/poll')
    def poll(req:Request):
        with store.tx() as c:
            d=dev(c,req); pending=c.execute("SELECT * FROM jobs WHERE device=? AND state IN ('CLAIMED','RUNNING','CANCEL_REQUESTED') ORDER BY created,id",(d['id'],)).fetchall()
            # One in-flight job per device at stage 1. Existing claims returned for reconciliation, never requeued automatically.
            if pending: return {'new':None,'reconcile':[public_job(j,True) for j in pending],'tools':json.loads(d['tools'])}
            j=c.execute("SELECT * FROM jobs WHERE device=? AND state='QUEUED' ORDER BY created,id LIMIT 1",(d['id'],)).fetchone()
            if not j: return {'new':None,'reconcile':[],'tools':json.loads(d['tools'])}
            c.execute("UPDATE jobs SET state='CLAIMED',claim=?,updated=? WHERE id=?",(token(),now(),j['id'])); store.audit(c,d['id'],'claim',j['id']); return {'new':public_job(store.job(c,j['id']),True),'reconcile':[],'tools':json.loads(d['tools'])}
    @app.post('/v1/agent/jobs/{jid}/start')
    def start(jid:str,p:Claim,req:Request):
        with store.tx() as c:
            d,j=owned(c,req,jid,p.claim)
            if j['tool'] in GRAPH_TOOLS and not graph_granted(d,j['tool']):fail(403,'graph permission revoked')
            if j['state']=='CLAIMED': c.execute("UPDATE jobs SET state='RUNNING',updated=? WHERE id=?",(now(),jid)); store.audit(c,d['id'],'start',jid)
            elif j['state']!='RUNNING': fail(409,'job cannot start')
            return public_job(store.job(c,jid))
    @app.post('/v1/agent/jobs/{jid}/output')
    def output(jid:str,p:Output,req:Request):
        try: data=base64.b64decode(p.data_b64,validate=True)
        except ValueError: fail(400,'invalid base64')
        if not 0<len(data)<=65536: fail(413,'chunk must be 1..65536 bytes')
        with store.tx() as c:
            d,j=owned(c,req,jid,p.claim); old=c.execute('SELECT stream,data FROM output WHERE job=? AND seq=?',(jid,p.seq)).fetchone()
            if old:
                if old['stream']!=p.stream or old['data']!=data: fail(409,'sequence conflict')
                return {'accepted':True,'next_seq':p.seq+1}
            if j['state'] not in ('RUNNING','CANCEL_REQUESTED'): fail(409,'job not running')
            n,size=c.execute('SELECT count(*),coalesce(sum(length(data)),0) FROM output WHERE job=?',(jid,)).fetchone()
            if p.seq!=n: fail(409,'sequence gap')
            total=c.execute('SELECT coalesce(sum(length(data)),0) FROM output').fetchone()[0]
            if size+len(data)>MAX_JOB_BYTES or total+len(data)>MAX_TOTAL_BYTES: fail(507,'storage quota exceeded; retain spool on client')
            c.execute('INSERT INTO output VALUES(?,?,?,?)',(jid,p.seq,p.stream,data)); return {'accepted':True,'next_seq':p.seq+1}
    @app.get('/v1/jobs/{jid}/output')
    def read_output(jid:str,req:Request,offset:int=0,limit:int=4):
        op(req)
        if offset<0 or not 1<=limit<=4: fail(400,'invalid page')
        with store.tx() as c:
            require_graph_grant(c,store.job(c,jid)); rows=c.execute('SELECT seq,stream,data FROM output WHERE job=? AND seq>=? ORDER BY seq LIMIT ?',(jid,offset,limit)).fetchall(); n=c.execute('SELECT count(*) FROM output WHERE job=?',(jid,)).fetchone()[0]
            return {'chunks':[{'seq':r['seq'],'stream':r['stream'],'data_b64':base64.b64encode(r['data']).decode(),'sha256':hashlib.sha256(r['data']).hexdigest()} for r in rows],'next_offset':rows[-1]['seq']+1 if rows else offset,'total_chunks':n}
    @app.post('/v1/agent/jobs/{jid}/finish')
    def finish(jid:str,p:Finish,req:Request):
        result=enc(p.result)
        if len(result.encode())>65536: fail(413,'result too large')
        with store.tx() as c:
            d,j=owned(c,req,jid,p.claim)
            if j['state'] in TERMINAL:
                if j['state']!=p.state or j['result']!=result: fail(409,'terminal result conflict')
            else:
                if j['state'] not in ('RUNNING','CANCEL_REQUESTED') and not (j['state']=='CLAIMED' and p.state=='FAILED'): fail(409,'invalid finish state')
                if p.state=='CANCELLED' and j['state']!='CANCEL_REQUESTED': fail(409,'cancellation not requested')
                c.execute('UPDATE jobs SET state=?,result=?,updated=? WHERE id=?',(p.state,result,now(),jid)); store.audit(c,d['id'],'finish:'+p.state,jid)
            return public_job(store.job(c,jid))
    @app.get('/v1/records/{kind}/{key}')
    def get_record(kind:str,key:str,req:Request):
        op(req); check_record(kind,key)
        with store.tx() as c:
            r=c.execute('SELECT * FROM records WHERE kind=? AND key=?',(kind,key)).fetchone()
            if not r: fail(404,'record not found')
            return {'kind':kind,'key':key,'rev':r['rev'],'value':json.loads(r['value'])}
    @app.put('/v1/records/{kind}/{key}')
    def put_record(kind:str,key:str,p:Record,req:Request):
        op(req); check_record(kind,key); value=enc(p.value)
        if len(value.encode())>262144: fail(413,'record too large')
        with store.tx() as c:
            r=c.execute('SELECT rev FROM records WHERE kind=? AND key=?',(kind,key)).fetchone(); rev=r['rev'] if r else 0
            if rev!=p.expected_rev: fail(409,'revision conflict')
            c.execute('INSERT OR REPLACE INTO records VALUES(?,?,?,?,?)',(kind,key,rev+1,value,now())); store.audit(c,'operator','record_write',kind+':'+key); return {'rev':rev+1}
    from connection_api import register
    register(app,store,op)
    return app

def check_record(kind,key):
    if kind not in ('memory','project','map_manifest') or not re.fullmatch(ID,key): fail(400,'invalid record key')
