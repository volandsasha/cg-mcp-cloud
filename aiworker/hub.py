"""One durable workflow owner (DBOS); small authenticated loopback API for CLI/MCP."""
import hmac, json, os, secrets, threading, time, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from dbos import DBOS, SetWorkflowID
from . import core, runtime, live_stats, diagnostics, operation_watch, graph_slice

VERSION='0.4.0-rc1'; PATCH='cg-worker-stage-28'; PORT=int(os.environ.get('AIW_PORT','18767'))
SUBMIT_LOCK=threading.Lock()
PUBLISH_LOCK=threading.Lock()
TERMINAL={'SUCCEEDED','PARTIAL','FAILED','CANCELLED','NEEDS_INFO','POLICY_BLOCKED'}

def durable_id(request_id):
    if request_id is None: return uuid.uuid4().hex
    if not isinstance(request_id,str) or not 1<=len(request_id)<=200: raise core.InputError('Invalid request_id')
    import hashlib
    return hashlib.sha256(('aiw-request-v1:'+request_id).encode()).hexdigest()[:32]

def final(jid,report):
    with PUBLISH_LOCK: return _final(jid,report)

def _final(jid,report):
    # Only the workflow may publish a result. Attempts can never write result.json.
    base=core.jobdir(jid); old=core.load(base/'result.json')
    if old is not None: return old
    if core.cancel_requested(jid): report={'state':'CANCELLED','summary':'Отмена принята. Незавершённые удалённые запросы могут ещё завершаться.'}
    completion=core.load(base/'completion.json')
    if completion:
        report['operation']=completion
        code=completion.get('exit_code')
        if report['state']=='SUCCEEDED' and (completion.get('capture_complete') is not True or completion.get('capture_verified') is not True):
            report['state']='PARTIAL'
            report['summary']='COMPLETED; CAPTURE UNVERIFIED'
        if type(code) is int and code!=0 and report['state'] in ('SUCCEEDED','PARTIAL','NEEDS_INFO'):
            report['state']='FAILED'
            report['summary']='ERROR: exit code '+str(code)+'; '+str(report.get('summary',''))

    diag=core.load(base/'diagnostics-summary.json')
    if diag:
        report['diagnostics']=diag
        if diag.get('scan_complete') is False and report['state']=='SUCCEEDED': report['state']='PARTIAL'
    report={'job_id':jid,**report}; core.atomic(base/'result.json',report); core.state(jid,report['state']); return report

@DBOS.step()
def prepare(jid,req):
    try:
        if core.cancel_requested(jid): raise core.Cancelled()
        if req.get('graph_selection'):graph_slice.scope(req)
        core.state(jid,'PREPARING'); m=core.snapshot(jid,req)
        operation_watch.verify_snapshot(jid,req,m)
        diag=diagnostics.scan_snapshot(jid)
        core.atomic(core.jobdir(jid)/'diagnostics-summary.json',diag)
        return {'ok':True,'files':len(m['files']),'bytes':m['bytes'],'omitted':m['omitted_count'],'diagnostic_errors':diag['errors'],'diagnostic_complete':diag['scan_complete']}
    except core.Cancelled: return {'ok':False,'state':'CANCELLED','summary':'Отменено.'}
    except (core.InputError,core.PolicyError,OSError) as e: return {'ok':False,'state':'POLICY_BLOCKED' if isinstance(e,core.PolicyError) else 'NEEDS_INFO','summary':str(e)[:500]}

@DBOS.step()
def run_attempt(jid,req,used,iteration):
    if core.cancel_requested(jid): return {'cancelled':True}
    # Revalidate cloud authorization every time, including after a long durable wait.
    if req['privacy']=='public' and not all(core.approved(Path(s),'cloud',core.settings()) for s in req['sources']):
        return {'blocked':True}
    try:
        r=runtime.attempt_once(jid,req,[tuple(x) for x in used],iteration)
        if r.get('wait'): core.state(jid,'WAITING_RESOURCE',reason=r['reason'],next_check=time.time()+r.get('retry_after',30))
        return r
    except core.Cancelled: return {'cancelled':True}
    except core.PolicyError: return {'blocked':True}
    except Exception as e:
        # Structured local diagnostic; no raw stack trace or confidential content to caller.
        print('Runtime error',jid,type(e).__name__,flush=True); return {'wait':True,'reason':'Runtime '+type(e).__name__}

@DBOS.step()
def commit(jid,report): return final(jid,report)

@DBOS.step()
def wait_operation(jid,req):
    return operation_watch.check_marker(jid,req)

@DBOS.workflow()
def process_job(jid,req):
    if req.get('completion'):
        for _ in range(1800):
            w=wait_operation(jid,req)
            if w.get('ready'): break
            if w.get('cancelled'): return commit(jid,{'state':'CANCELLED','summary':'CANCELLED'})
            if w.get('blocked'): return commit(jid,{'state':'POLICY_BLOCKED','summary':'Completion marker authorization revoked'})
            if w.get('invalid'): return commit(jid,{'state':'NEEDS_INFO','summary':'Invalid completion marker'})
            DBOS.sleep(2)
        else: return commit(jid,{'state':'FAILED','summary':'UNKNOWN: process completion timed out'})
    p=prepare(jid,req)
    if not p['ok']: return commit(jid,{k:v for k,v in p.items() if k!='ok'})
    if req.get('completion') and req['task'].casefold().strip('.') in ('wait for completion','check process completion','check completion'):
        code=w['exit_code']
        d={'errors':p.get('diagnostic_errors',0)}
        if not code and (p.get('omitted') or not p.get('files') or not p.get('diagnostic_complete')): return commit(jid,{'state':'PARTIAL','summary':'COMPLETED; LOG UNVERIFIED'})
        return commit(jid,{'state':'FAILED' if code else ('PARTIAL' if d.get('errors') else 'SUCCEEDED'),'summary':'ERROR: exit code '+str(code) if code else ('COMPLETED WITH ERRORS' if d.get('errors') else 'OK')})
    used=[]; best=None; attempts=0; max_attempts=4; waits=0; resource_failures=0; history=[]
    if req.get('graph_selection'): max_attempts=1
    # Bounded waiting/retries; no manual release, no polling by Codex.
    # DBOS durable sleep retains the wakeup across restarts. This version occupies a worker slot while waiting.
    for i in range(256):
        r=run_attempt(jid,req,used,i)
        if r.get('cancelled'): return commit(jid,{'state':'CANCELLED','summary':'Отменено.'})
        if r.get('blocked'): return commit(jid,{'state':'POLICY_BLOCKED','summary':'Разрешение обработки отозвано или недоступно.'})
        if r.get('wait'):
            waits+=1
            if waits>=120: break
            # When the previous pool has been exhausted, allow its cooled-down routes to return.
            used=[]; DBOS.sleep(r.get('retry_after',30)); continue
        if r.get('route'): used.append(r['route'])
        history.append({'model':'/'.join(r.get('route',[])),'reason':r.get('reason'),'attempt':r.get('attempt'),'resource_failure':bool(r.get('resource_failure')),**({'tool_errors':r['tool_errors']} if r.get('tool_errors') else {}),**({'detail':r['detail']} if r.get('detail') else {}),**({'provider_error':r['provider_error']} if r.get('provider_error') else {})})
        if r.get('resource_failure'):
            resource_failures+=1
            # A pinned Groq task must never be silently restarted from the
            # beginning after an exhausted real rate limit. cloud() already
            # attempted native in-session retries and OpenCode --session resume.
            # A fresh run would repeat completed tools and consume more TPM.
            if (str(req.get('model','')).startswith('groq/') and
                    (r.get('reason')=='429' or str(r.get('reason','')).startswith('qualification_failed:429'))):
                return commit(jid,{
                    'state':'FAILED',
                    'summary':'Groq returned HTTP 429. The task was not rerun from scratch. '
                              'Rate limit is enforced by Groq; retry manually after the account quota resets.',
                    'failure_kind':'GROQ_RATE_LIMIT',
                    'attempts':attempts,'resource_failures':resource_failures,
                    'attempt_history':history[-30:]})
            continue
        attempts+=1
        report=r.get('report')
        if report:
            report={**report,'model':'/'.join(r['route']),'attempts':attempts,'resource_failures':resource_failures,'attempt_history':history[-30:]}
            if report['state'] in ('SUCCEEDED','NEEDS_INFO'): return commit(jid,report)
            if best is None or len(report.get('findings',[]))>len(best.get('findings',[])): best=report
        if attempts>=max_attempts: break
        if r.get('route')==['local','bonsai']:
            # A semantic or evidence failure is specific to this job, not a model outage.
            used=[route for route in used if route!=['local','bonsai']]
    if best:
        best.update(state='PARTIAL',attempts=attempts,resource_failures=resource_failures,attempt_history=history[-30:]); best.setdefault('limitations',[]).append('Исчерпан бюджет попыток; сохранён лучший частичный результат; неподтверждённые выводы не считаются проверенными.')
        return commit(jid,best)
    return commit(jid,{'state':'FAILED','summary':'Не получен проверяемый результат: исчерпан бюджет выполнения или ожидания ресурсов.','attempts':attempts,'resource_failures':resource_failures,'attempt_history':history[-30:]})

def submit(data):
    parent=data.get('parent'); privacy=data.get('privacy','private')
    if parent:
        old=core.load(core.jobdir(parent)/'request.json')
        if not old: raise core.InputError('Unknown parent job')
        if old.get('graph_selection'):raise core.PolicyError('Use a new explicitly selected graph request')
        privacy=old['privacy']
    req=core.normalize(data.get('task'),data.get('source'),privacy,data.get('request_id'),parent)
    if 'graph_selection' in data:
        if parent or data.get('completion') is not None or data.get('model') is not None:
            raise core.PolicyError('Graph selection is a separate private analysis request')
        req['graph_selection']=graph_slice.selectors(data['graph_selection'])
        graph_slice.scope(req)
    if data.get('completion') is not None:
        if not data.get('_admin'): raise core.PolicyError('Only trusted local executor may attach completion marker')
        req['completion']=operation_watch.normalize_marker(data['completion'],req)
    model=data.get('model')
    if model is not None:
        if not data.get('_admin') or privacy!='public' or not isinstance(model,str) or not runtime.SAFE_MODEL.fullmatch(model) or not model.startswith(('opencode/','kilo/','local/')): raise core.PolicyError('Model pin is allowed only for local admin public jobs')
        req['model']=model
    if not data.get('_admin') and not all(any(core.inside(Path(s).resolve(),Path(x['path']).resolve()) for x in core.settings().get('sources',[])) for s in req['sources']):
        raise core.PolicyError('Source root not authorized. Authorize the project once locally; no raw input needed.')
    jid=durable_id(data.get('request_id')); base=core.jobdir(jid)
    with SUBMIT_LOCK:
        base.mkdir(parents=True,exist_ok=True); old=core.load(base/'request.json')
        if old is not None and core.fingerprint(old)!=core.fingerprint(req): raise core.InputError('request_id already used for a different task')
        if old is None: core.atomic(base/'request.json',req); core.state(jid,'QUEUED')
        # Idempotent workflow ID. DBOS 3 preserves inputs when returning existing; no own scheduler.
        with SetWorkflowID(jid): DBOS.enqueue_workflow('aiw-watch' if req.get('completion') else ('aiw-private' if req['privacy']=='private' else 'aiw-public'),process_job,jid,req)
    return jid

def export_allowed(req):
    cfg=core.settings()
    if req.get('graph_selection'):
        try: graph_slice.scope(req)
        except (ValueError,OSError,KeyError,TypeError): return False
    return all(core.approved(Path(p),'cloud' if req['privacy']=='public' else 'export',cfg) for p in req['sources'])

def response(jid,wait=0,local=False,detail=False,offset=0):
    base=core.jobdir(jid); req=core.load(base/'request.json')
    if not req: raise core.InputError('Unknown job ID')
    end=time.monotonic()+max(0,min(float(wait),25))
    while time.monotonic()<end and not (base/'result.json').exists(): time.sleep(.25)
    r=core.load(base/'result.json'); s=core.load(base/'state.json',{'job_id':jid,'state':'QUEUED'})
    if r is None:
        if core.cancel_requested(jid): s={'job_id':jid,'state':'CANCEL_REQUESTED'}
        # Do not expose raw model content or internal paths to Codex.
        if s.get('state')=='RUNNING' and s.get('attempt'):
            t=live_stats.current(base/'attempts'/s['attempt'])
            if t: s['live']=live_stats.compact(t)
            quota_wait=core.load(base/'attempts'/s['attempt']/'quota-wait.json',{})
            if quota_wait.get('state')=='WAITING_LOCAL_QUOTA': s['local_quota_wait']=quota_wait
        return s
    if not local and not export_allowed(req):
        return {'job_id':jid,'state':r['state'],'result_withheld':True,'summary':'Результат сохранён локально. Разрешение на передачу в Codex не предоставлено.'}
    # Result pages preserve full evidence, never truncate JSON mid-record.
    findings=r.get('findings',[]); result={k:v for k,v in r.items() if k!='findings'}
    if not local and core.SECRET.search(json.dumps(result,ensure_ascii=False)):
        return {'job_id':jid,'state':r['state'],'result_withheld':True,'summary':'В результате обнаружены возможные секреты. Просмотр только локально.'}
    limit=110000 if detail else 18000; page=[]; size=len(json.dumps(result,ensure_ascii=False)); n=max(0,int(offset))
    for f in findings[n:]:
        text=json.dumps(f,ensure_ascii=False)
        if not local and core.SECRET.search(text): return {'job_id':jid,'state':r['state'],'result_withheld':True,'summary':'В доказательствах возможные секреты. Просмотр только локально.'}
        if page and size+len(text)>limit: break
        page.append(f); size+=len(text)
    result['findings']=page; result['findings_total']=len(findings)
    if n+len(page)<len(findings): result['next_offset']=n+len(page)
    return result

class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def reply(self,code,data):
        b=json.dumps(data,ensure_ascii=False,allow_nan=False).encode('utf-8'); self.send_response(code); self.send_header('Content-Type','application/json; charset=utf-8'); self.send_header('Content-Length',str(len(b))); self.end_headers()
        try: self.wfile.write(b)
        except (BrokenPipeError,ConnectionResetError): pass
    def do_POST(self):
        self.connection.settimeout(35)
        # Separate client and administrator tokens. MCP can never request local-only results or stop service.
        auth=self.headers.get('Authorization',''); admin=hmac.compare_digest(auth,'Bearer '+self.server.admin_token)
        client=hmac.compare_digest(auth,'Bearer '+self.server.client_token)
        if not (admin or client): self.reply(401,{'error':'Unauthorized'}); return
        try:
            n=int(self.headers.get('Content-Length','0'))
            if not 0<n<=65536: raise core.InputError('Invalid request size')
            d=json.loads(self.rfile.read(n)); op=d.get('op'); jid=d.get('job_id')
            if op=='health': out={'state':'READY','version':VERSION,'engine':'DBOS','port':PORT,'patch':PATCH}
            elif op=='routes' and admin:
                out={'state':'READY','eligible':['/'.join(r) for r in runtime.candidates('public')],**runtime.route_diagnostics()}
            elif op=='memory_query':
                from .central_memory import query
                if set(d)-{'op','query','limit','answer'}:raise core.InputError('Invalid memory request')
                out=query(core.ROOT,d.get('query'),d.get('limit',12),d.get('answer',False))
            elif op=='graph_lookup':
                req=core.normalize('Graph navigation',d.get('source'),'private')
                out=graph_slice.lookup(req,d.get('symbol'))
            elif op in ('delegate','followup'):
                if op=='followup': d['parent']=jid
                d['_admin']=admin
                jid=submit(d); out=response(jid,d.get('wait_seconds',20),local=admin)
            elif op=='graph_result':
                req=core.load(core.jobdir(jid)/'request.json',{})
                if not req.get('graph_selection'):raise core.PolicyError('Not a graph job')
                out=response(jid,d.get('wait_seconds',0),local=False,detail=True,offset=0)
            elif op in ('status','result'):
                out=response(jid,d.get('wait_seconds',0),local=admin,detail=op=='result',offset=d.get('offset',0))
                if d.get('compact') and out.get('state') in TERMINAL and not out.get('result_withheld'):
                    out=diagnostics.compact(out)
            elif op=='cancel':
                base=core.jobdir(jid)
                if not (base/'request.json').exists(): raise core.InputError('Unknown job ID')
                with PUBLISH_LOCK:
                    if not (base/'result.json').exists(): (base/'cancel').touch()
                out=response(jid,local=admin)
            elif op=='stop' and admin:
                out={'state':'STOPPING'}; threading.Thread(target=self.server.shutdown,daemon=True).start()
            else: raise core.InputError('Unknown operation')
            self.reply(200,out)
        except core.PolicyError as e: self.reply(200,{'state':'POLICY_BLOCKED','summary':str(e)[:500]})
        except (core.InputError,ValueError,TypeError,KeyError,AttributeError) as e: self.reply(200,{'state':'NEEDS_INFO','summary':str(e)[:500]})
        except Exception as e: self.reply(500,{'state':'FAILED','summary':'Hub internal error: '+type(e).__name__})

def token(name):
    p=core.ROOT/name
    if not p.exists():
        try:
            with p.open('x',encoding='ascii') as f: f.write(secrets.token_hex(32))
        except FileExistsError: pass
    return p.read_text(encoding='ascii').strip()

def main():
    core.ROOT.mkdir(parents=True,exist_ok=True)
    # Bind first: a second service cannot start another DBOS worker with the same DB.
    server=ThreadingHTTPServer(('127.0.0.1',PORT),Handler); server.daemon_threads=True
    server.client_token=token('client.token'); server.admin_token=token('admin.token')
    url='sqlite:///'+(core.ROOT/'workflows.sqlite').as_posix()
    DBOS(config={'name':'ai-worker-hub','system_database_url':url,'application_version':VERSION,'enable_otlp':False})
    DBOS.launch(); DBOS.register_queue('aiw-private',worker_concurrency=1); DBOS.register_queue('aiw-public',worker_concurrency=12); DBOS.register_queue('aiw-watch',worker_concurrency=8)
    # Reconcile only requests durably recorded but not yet handed to DBOS (crash between two commits).
    for p in (core.ROOT/'jobs').glob('*/request.json'):
        try:
            jid=p.parent.name; req=core.load(p)
            if not (p.parent/'result.json').exists() and DBOS.get_workflow_status(jid) is None:
                with SetWorkflowID(jid): DBOS.enqueue_workflow('aiw-watch' if req.get('completion') else ('aiw-private' if req['privacy']=='private' else 'aiw-public'),process_job,jid,req)
        except Exception as e: print('Reconcile failed:',p.parent.name,type(e).__name__,flush=True)
    print('AI-Worker Hub ready on 127.0.0.1:'+str(PORT),flush=True)
    try: server.serve_forever(poll_interval=.3)
    finally:
        server.server_close(); DBOS.destroy()
if __name__=='__main__': main()
