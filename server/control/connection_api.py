"""Internal operator-only connection API. Targets are granted locally; no credential export."""
import hashlib,json,re,threading,time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from fastapi import Request,HTTPException
from pydantic import BaseModel,ConfigDict,Field
from connection_registry import Connections,canonical_host
from connection_executor import Executor, SUDO_ACTIONS, validate_admin_command
from control import now,enc
import cg_enrollment as enrollment
import admin_policy
import worker_route
ID=r'^[A-Za-z0-9_.:-]{1,128}$'
OPS={'ssh_exec','sftp_stat','sudo_diagnostics','sudo_exec'}
TERMINAL={'DONE','UNKNOWN'}
PUBLIC=('id','label','hostname','ip','port','protocol','login','auth','purpose','last_used','last_outcome')

class Run(BaseModel):
    model_config=ConfigDict(extra='forbid',strict=True)
    target:str=Field(pattern=ID)
    request_id:str=Field(pattern=ID)
    operation:str=Field(pattern=r'^(ssh_exec|sftp_stat|sudo_diagnostics|sudo_exec)$')
    argument:str=Field(min_length=1,max_length=8192)
    profile:str|None=Field(default=None,pattern=ID)
    find:str|None=Field(default=None,min_length=1,max_length=1000)
    wait:bool=False
    worker:bool=True

class EnrollmentRequest(BaseModel):
    model_config=ConfigDict(extra='forbid',strict=True)
    profile:str=Field(pattern=ID)
    request_id:str=Field(pattern=ID)
    fingerprint:str|None=Field(default=None,pattern=r'^SHA256:[A-Za-z0-9+/]{43}$')

class Service:
    def __init__(self,store,known_hosts,executor=None,recover=True):
        self.s=store; self.c=Connections(store); self.e=executor or Executor(store,known_hosts)
        self.pool=ThreadPoolExecutor(max_workers=2,thread_name_prefix='cg-connection'); self.lock=threading.Lock()
        with self.s.tx() as c:
            c.execute('CREATE TABLE IF NOT EXISTS connection_targets (id TEXT PRIMARY KEY,host TEXT NOT NULL,port INTEGER NOT NULL,login TEXT NOT NULL,operations TEXT NOT NULL)')
            c.execute('CREATE TABLE IF NOT EXISTS connection_requests (id TEXT PRIMARY KEY,fingerprint TEXT NOT NULL,target TEXT NOT NULL,operation TEXT NOT NULL,state TEXT NOT NULL,created INTEGER NOT NULL,updated INTEGER NOT NULL,result TEXT)')
            admin_policy.schema(c)
            if recover: c.execute("UPDATE connection_requests SET state='UNKNOWN',updated=? WHERE state='RUNNING'",(now(),))
    def grant(self,target,host,port,login,operations):
        if not re.fullmatch(ID,target) or type(port) is not int or not 1<=port<=65535 or not login or len(login)>256 or not operations or not set(operations)<=OPS: raise ValueError('invalid target')
        host=canonical_host(host)
        with self.s.tx() as c:
            if 'sudo_exec' not in operations:
                c.execute('DELETE FROM sudo_action_policy WHERE target=?',(target,))
            else:
                c.execute('DELETE FROM sudo_action_policy WHERE target=? AND (host<>? OR port<>? OR login<>?)',(target,host,port,login))
            c.execute('INSERT INTO connection_targets VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET host=excluded.host,port=excluded.port,login=excluded.login,operations=excluded.operations',(target,host,port,login,enc(sorted(set(operations)))))
            self.s.audit(c,'admin','connection_target_grant',target)
    def targets(self):
        with self.s.tx() as c: rows=[dict(r) for r in c.execute('SELECT * FROM connection_targets ORDER BY id')]
        for r in rows: r['operations']=json.loads(r['operations'])
        return rows
    def list(self):
        targets=self.targets(); profiles=self.c.r.list()
        return {'targets':targets,'profiles':[{k:p[k] for k in PUBLIC} for p in profiles if any(p['login']==t['login'] and p['port']==t['port'] and t['host'] in {canonical_host(x) for x in (p['hostname'],p['ip']) if x} for t in targets)]}
    def history(self,profile,limit):
        if not any(x['id']==profile for x in self.list()['profiles']): raise HTTPException(404,'profile not found')
        return {'usage':self.c.r.history(profile,limit),'authentication':self.c.history(profile,limit)}
    @staticmethod
    def public(r):
        out={k:r[k] for k in ('id','target','operation','state','created','updated')}
        if r['result'] is not None: out['result']=json.loads(r['result'])
        if out['state']=='UNKNOWN': out['note']='Interrupted; outcome unknown. Do not automatically repeat.'
        return out
    def status(self,rid):
        with self.s.tx() as c: r=c.execute('SELECT * FROM connection_requests WHERE id=?',(rid,)).fetchone()
        if r is None: raise HTTPException(404,'request not found')
        return self.public(r)
    def worker_status(self,rid):
        original=self.status(rid)
        result=original.get('result',{})
        jid=result.get('worker',{}).get('job_id')
        if not jid or original['state']!='DONE': return original
        target=original['target']
        with self.s.tx() as c:
            t=c.execute('SELECT * FROM connection_targets WHERE id=?',(target,)).fetchone()
            if not t or 'ssh_exec' not in json.loads(t['operations']) or any(t[k]!=result.get('worker_target',{}).get(k) for k in ('host','port','login')):
                raise HTTPException(403,'Worker target approval changed')
            t=dict(t)
        exe=worker_route.executable(target,t['host'],t['port'],t['login'])
        if not exe: raise HTTPException(403,'Worker route no longer configured')
        r=self.e.run(target,t['host'],t['port'],t['login'],'ssh_exec',worker_route.result_command(exe,jid),result.get('profile_id'))
        return {**original,'result':{**result,'worker':worker_route.decode(r,expected=jid)}}
    def submit(self,p):
        if p.operation=='sudo_diagnostics' and p.argument not in SUDO_ACTIONS: raise HTTPException(400,'unsupported diagnostic')
        if p.operation=='sudo_exec':
            try: validate_admin_command(p.argument)
            except ValueError: raise HTTPException(400,'invalid administrative command') from None
        if p.operation!='ssh_exec' and (p.find is not None or p.wait or not p.worker):
            raise HTTPException(400,'worker options supported only for ssh_exec')
        if not p.worker and (p.find is not None or p.wait):
            raise HTTPException(400,'worker=false conflicts with find/wait; command not started')
        use_worker=p.worker and (p.find is not None or p.wait)
        payload=p.model_dump()
        # Keep old fingerprints for unchanged legacy requests.
        if p.find is None: payload.pop('find')
        if not p.wait: payload.pop('wait')
        if p.worker: payload.pop('worker')
        fp=hashlib.sha256(enc(payload).encode()).hexdigest()
        with self.lock:
            with self.s.tx() as c:
                old=c.execute('SELECT * FROM connection_requests WHERE id=?',(p.request_id,)).fetchone()
                if old:
                    if old['fingerprint']!=fp: raise HTTPException(409,'request ID conflict')
                    return self.public(old)
                t=c.execute('SELECT * FROM connection_targets WHERE id=?',(p.target,)).fetchone()
                if not t or p.operation not in json.loads(t['operations']): raise HTTPException(403,'target or operation not granted')
                if use_worker and not worker_route.executable(p.target,t['host'],t['port'],t['login']):
                    raise HTTPException(403,'Worker route not locally configured for this target; command not started')
                if p.operation=='sudo_exec':
                    try: action,resource,_=admin_policy.resolve(c,p.target,t['host'],t['port'],t['login'],p.argument)
                    except PermissionError: raise HTTPException(403,'administrative operation not approved') from None
                if c.execute("SELECT COUNT(*) FROM connection_requests WHERE state='RUNNING'").fetchone()[0]>=2: raise HTTPException(429,'connection executor busy')
                stamp=now(); c.execute('INSERT INTO connection_requests VALUES(?,?,?,?,?,?,?,NULL)',(p.request_id,fp,p.target,p.operation,'RUNNING',stamp,stamp))
                self.s.audit(c,'operator','connection_request',p.request_id)
                if p.operation=='sudo_exec': self.s.audit(c,'operator','sudo_exec_request',p.target+':'+action+':'+resource+':'+p.request_id)
                target=dict(t)
            try: future=self.pool.submit(self._run,p,target)
            except RuntimeError:
                with self.s.tx() as c: c.execute("UPDATE connection_requests SET state='UNKNOWN',updated=? WHERE id=?",(now(),p.request_id))
                raise HTTPException(503,'executor unavailable')
        try: future.result(timeout=4)
        except TimeoutError: pass
        return self.status(p.request_id)
    def _run(self,p,t):
        try:
            # Check grant again before starting network activity.
            with self.s.tx() as c: current=c.execute('SELECT * FROM connection_targets WHERE id=?',(p.target,)).fetchone()
            if current is None or dict(current)!=t: result={'status':'target_policy_changed'}
            elif p.worker and (p.find is not None or p.wait):
                exe=worker_route.executable(p.target,t['host'],t['port'],t['login'])
                if not exe: result={'status':'worker_route_not_configured'}
                else:
                    launch=worker_route.submit_command(exe,p.request_id,p.argument,p.find or 'Wait for completion')
                    if len(launch)>8192: result={'status':'worker_command_too_long','note':'Command not started'}
                    else:
                        r=self.e.run(p.target,t['host'],t['port'],t['login'],'ssh_exec',launch,p.profile)
                        result={'status':'worker_submitted','worker':worker_route.decode(r,submission=True),
                                'worker_target':{k:t[k] for k in ('host','port','login')},'profile_id':r.get('profile_id')}
            else: result=self.e.run(p.target,t['host'],t['port'],t['login'],p.operation,p.argument,p.profile)
            data=enc(result)
            if len(data.encode())>400*1024: data=enc({'status':'output_limit','note':'Execution may have completed; do not retry automatically'})
        except Exception: data=enc({'status':'executor_failed','note':'Execution outcome may be unknown; do not retry automatically'})
        with self.s.tx() as c: c.execute("UPDATE connection_requests SET state='DONE',result=?,updated=? WHERE id=? AND state='RUNNING'",(data,now(),p.request_id))

def register(app,store,op,known_hosts='/app/known_hosts.cg'):
    if known_hosts=='/app/known_hosts.cg': known_hosts=enrollment.known_hosts(store,known_hosts)
    service=Service(store,known_hosts)
    @app.get('/v1/connections')
    def list_connections(req:Request):
        op(req); result=service.list(); pending=enrollment.pending(service)
        if pending: result["pending_enrollments"]=pending
        with store.tx() as c: result["sudo_policy"]=admin_policy.visible(c)
        return result
    @app.post("/v1/connections/enroll")
    def connection_enroll(p:EnrollmentRequest,req:Request):
        op(req); return enrollment.schedule(service,p.profile,p.request_id,p.fingerprint)
    @app.get('/v1/connections/history/{profile}')
    def connection_history(profile:str,req:Request,limit:int=30):
        op(req)
        if not re.fullmatch(ID,profile) or not 1<=limit<=100: raise HTTPException(400,'invalid history request')
        return service.history(profile,limit)
    @app.post('/v1/connections/run')
    def connection_run(p:Run,req:Request):
        op(req); return service.submit(p)
    @app.get('/v1/connections/status/{rid}')
    def connection_status(rid:str,req:Request,refresh_worker:bool=False):
        op(req)
        if not re.fullmatch(ID,rid): raise HTTPException(400,'invalid request ID')
        return service.worker_status(rid) if refresh_worker else service.status(rid)
    return service
