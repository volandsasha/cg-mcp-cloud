"""Authenticated overlay of original Desktop Commander tool catalog; no execution on example_node."""
import asyncio, copy, json, time, uuid, re
from pathlib import Path
from jsonschema import Draft7Validator
from starlette.responses import JSONResponse
from job_bridge import JobBridge

CATALOG=json.loads(Path(__file__).with_name('dc-tools.json').read_text(encoding='utf-8-sig'))
assert CATALOG['package']=='@wonderwhy-er/desktop-commander' and CATALOG['version']=='0.3.4'
# Only vendor feedback is excluded; configuration remains an authorized device tool.
LOCAL_ONLY={'give_feedback_to_desktop_commander'}
TOOLS={t['name']:t for t in CATALOG['tools'] if t['name'] not in LOCAL_ONLY}
assert len(TOOLS)==24 and len(CATALOG['tools'])==25
ID=r'^[a-f0-9]{32}$'
REQ=r'^[A-Za-z0-9_.:-]{1,128}$'

def published_tools():
    out=[]
    for t in TOOLS.values():
        t=copy.deepcopy(t)
        # Local UI widgets are not hosted by this proxy; retain original catalog on disk.
        t.pop('_meta',None)
        props=t['inputSchema']['properties']
        props['deviceId']={'type':'string','pattern':ID,'description':'Registered CG device ID from list_devices.'}
        props['requestId']={'type':'string','pattern':REQ,'description':'Unique operation ID; reuse on retries to avoid duplicate execution.'}
        if t['name']=='start_process':
            props.update({
                'find':{'type':'string','minLength':1,'maxLength':1000,'description':'Analyze complete output after bounded noninteractive execution. Requires locally granted Worker capability.'},
                'wait':{'type':'boolean','default':False,'description':'Return a durable Worker job; poll until command completes.'},
                'worker':{'type':'boolean','default':True,'description':'False retains direct original DC execution; incompatible with find/wait.'},
            })
        t['inputSchema'].setdefault('required',[]).extend(['deviceId','requestId'])
        out.append(t)
    return out

def validate_args(name,args):
    if name not in TOOLS or not isinstance(args,dict): raise ValueError('tool not enabled')
    if not Draft7Validator(TOOLS[name]['inputSchema']).is_valid(args): raise ValueError('arguments do not match original tool schema')

def err(msg): return {'isError':True,'content':[{'type':'text','text':msg}]}
def call(bridge, name, args):
    if not isinstance(args,dict): return err('arguments must be an object')
    args=dict(args); device=args.pop('deviceId',None); req=args.pop('requestId',None)
    if not isinstance(device,str) or not re.fullmatch(ID,device) or not isinstance(req,str) or not re.fullmatch(REQ,req): return err('deviceId and requestId required; reuse requestId on retries')
    try:
        tool='dc.'+name
        if name=='start_process':
            find=args.pop('find',None); wait=args.pop('wait',False); worker=args.pop('worker',True)
            if type(wait) is not bool or type(worker) is not bool or (find is not None and (not isinstance(find,str) or not 1<=len(find)<=1000 or not find.strip())):
                raise ValueError('invalid worker options')
            if not worker and (find is not None or wait):
                raise ValueError('worker=false conflicts with find/wait; command not started')
            validate_args(name,args)
            if worker and (find is not None or wait):
                if args.get('verbose_timing') or args['command'].strip()=='node:local':
                    raise ValueError('interactive or timing mode is not supported with Worker; use direct DC')
                tool='worker.run'
                args={**args,'find':find or 'Wait for completion'}
        else: validate_args(name,args)
        # Reuse existing job admission, ID validation, authorization and deduplication.
        job=bridge.submit_job(device,req,tool,args)
        end=time.monotonic()+7
        while job['state'] not in {'SUCCEEDED','FAILED','CANCELLED'} and time.monotonic()<end:
            time.sleep(.25); job=bridge.job_status(job['id'])
        if job['state']=='SUCCEEDED':
            result=job.get('result',{})
            if isinstance(result.get('dc_result'),dict): return result['dc_result']
        if job['state']=='FAILED':
            r=job.get('result',{})
            if isinstance(r.get('dc_result'),dict): return r['dc_result']
            return err(json.dumps({'job_id':job['id'],'state':job['state'],'result':r},ensure_ascii=False))
        return {'isError':job['state']=='CANCELLED','content':[{'type':'text','text':json.dumps({'job_id':job['id'],'state':job['state'],'result':job.get('result'),'next':'Use job_status and job_output with this job_id; do not resubmit with a different requestId.'},ensure_ascii=False)}]}
    except (ValueError,RuntimeError) as e: return err(str(e))
    except Exception: return err('Control request failed; retry with the same requestId.')

def wrap_dc(app,operator_token):
    bridge=JobBridge(operator_token)
    async def wrapped(scope,receive,send):
        # This wrapper is mounted ONLY on the already Bearer-authorized MCP application.
        if scope['type']!='http' or scope.get('method')!='POST' or scope.get('path')!='/mcp': return await app(scope,receive,send)
        headers=scope['headers']; hosts=[v for k,v in headers if k==b'host']; origins=[v for k,v in headers if k==b'origin']
        # Enforce the same public host restrictions for the extra routes before bypassing SDK handler.
        if hosts not in ([b'mcp.example.invalid'],[b'mcp.example.invalid:443'],[b'localhost'],[b'localhost:18788'],[b'127.0.0.1'],[b'127.0.0.1:18788']) or (origins and origins!=[b'https://mcp.example.invalid']): return await app(scope,receive,send)
        body=bytearray()
        try:
            async with asyncio.timeout(10):
                while True:
                    m=await receive()
                    if m['type']=='http.disconnect': return
                    body.extend(m.get('body',b''))
                    if len(body)>65536: return await JSONResponse({'error':'request too large'},status_code=413)(scope,receive,send)
                    if not m.get('more_body'): break
        except TimeoutError: return await JSONResponse({'error':'request timeout'},status_code=408)(scope,receive,send)
        used=False
        async def replay():
            nonlocal used
            if not used: used=True; return {'type':'http.request','body':bytes(body),'more_body':False}
            return await receive()
        try: q=json.loads(body)
        except (ValueError,UnicodeError): q=None
        if not isinstance(q,dict) or q.get('jsonrpc')!='2.0' or type(q.get('id')) not in (str,int): return await app(scope,replay,send)
        params=q.get('params',{}); method=q.get('method')
        if method=='tools/call' and isinstance(params,dict) and isinstance(params.get('name'),str) and params['name'] in TOOLS:
            # Reject unsupported content negotiations rather than bypass protocol checks.
            accepts=[v for k,v in headers if k==b'accept']; cts=[v for k,v in headers if k==b'content-type']
            if not any(b'application/json' in v and b'text/event-stream' in v for v in accepts) or not any(v.split(b';')[0].strip()==b'application/json' for v in cts): return await JSONResponse({'error':'unsupported media/accept'},status_code=400)(scope,replay,send)
            r=await asyncio.to_thread(call,bridge,params['name'],params.get('arguments',{}))
            return await JSONResponse({'jsonrpc':'2.0','id':q['id'],'result':r},headers={'Cache-Control':'no-store'})(scope,replay,send)
        if method!='tools/list': return await app(scope,replay,send)
        messages=[]
        async def capture(msg): messages.append(msg)
        await app(scope,replay,capture)
        try:
            start=messages[0]; raw=b''.join(m.get('body',b'') for m in messages[1:]); obj=json.loads(raw)
            if start['status']==200 and isinstance(obj.get('result',{}).get('tools'),list):
                assert not obj['result'].get('nextCursor'), 'unexpected upstream pagination'
                obj['result']['tools']+=published_tools()
                return await JSONResponse(obj,headers={'Cache-Control':'no-store'})(scope,replay,send)
        except (ValueError,KeyError,TypeError,AssertionError): pass
        for m in messages: await send(m)
    return wrapped
