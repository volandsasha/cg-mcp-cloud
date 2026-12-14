"""Restored v0.3.11 direct routes. No inferred free entitlement, no paid fallback.
Keys come from the local administrator environment or Windows user-bound DPAPI storage; never passed to tools.
"""
import hashlib, json, os, threading, time
import httpx
from pathlib import Path
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from . import core, groq_quota, json_actions
from .tools import Tools

PROVIDERS={
    'groq':{'url':'https://api.groq.com/openai/v1','key':'GROQ_API_KEY','models':('openai/gpt-oss-120b','openai/gpt-oss-20b','qwen/qwen3.8-27b')},
    'nvidia':{'url':'https://integrate.api.nvidia.com/v1','key':'NVIDIA_API_KEY','models':('nvidia/nemotron-3.5-super-vl-120b-a12b','nvidia/nemotron-3-super-120b-a12b')},
}
LEGACY_KILO=('kilo-auto/free','stepfun/step-3.7-flash:free','poolside/laguna-m.1:free','nvidia/nemotron-3-ultra-550b-a55b:free')
_cache={}; _lock=threading.Lock()
# Remember a model-specific successful fallback for this process, not across accounts.
_native_preferred=set()
# Bound in-process pacing: keep the current transcript, not a fresh agent.
MAX_LOCAL_WAIT_ONE=65
MAX_LOCAL_WAIT_TOTAL=180

class Refused(RuntimeError):
    def __init__(self,code,detail=None):
        super().__init__(str(code)); self.code=str(code); self.detail=detail or {}

def fingerprint(key): return hashlib.sha256(key.encode()).hexdigest()

def local_key(provider):
    path=core.ROOT/'credentials'/ (provider+'.dpapi')
    if path.exists():
        if os.name!='nt': return ''
        try:
            import win32crypt
            return win32crypt.CryptUnprotectData(path.read_bytes(),None,None,None,1)[1].decode('utf-8')
        except Exception: return ''
    return os.environ.get(PROVIDERS[provider]['key'],'')

def save_local_key(provider,key):
    if os.name!='nt': raise core.PolicyError('Local encrypted credential storage requires Windows.')
    if not key or not key.strip() or any(c.isspace() for c in key): raise core.InputError('Invalid or empty key.')
    try:
        import win32crypt
        blob=win32crypt.CryptProtectData(key.encode('utf-8'),'AI-Worker Hub '+provider,None,None,None,1)
        path=core.ROOT/'credentials'/(provider+'.dpapi'); path.parent.mkdir(parents=True,exist_ok=True)
        tmp=path.with_suffix('.tmp'); tmp.write_bytes(blob); os.replace(tmp,path)
    except Exception: raise core.PolicyError('Windows encrypted credential storage failed; no plaintext fallback.') from None

def credential(provider):
    # Only a specific locally approved credential may be used. A new key needs a new approval.
    key=local_key(provider)
    if not key: return None,'AUTH_REQUIRED'
    grant=core.settings().get('direct_free_grants',{}).get(provider,{})
    if grant.get('tier')!='free-no-billing' or grant.get('fingerprint')!=fingerprint(key): return None,'POLICY_DISABLED: free account not verified locally'
    if not isinstance(grant.get('expires'),(int,float)) or grant['expires']<=time.time(): return None,'POLICY_DISABLED: free entitlement confirmation expired'
    return key,None

def set_grant(provider,confirm=False):
    if not confirm: raise core.PolicyError('Confirm provider-side free account with no paid billing first.')
    key=local_key(provider)
    if not key: raise core.InputError('Missing '+PROVIDERS[provider]['key']+' in the local environment')
    cfg=core.settings(); cfg.setdefault('direct_free_grants',{})[provider]={'tier':'free-no-billing','fingerprint':fingerprint(key),'expires':time.time()+7*86400}
    core.atomic(core.ROOT/'settings.json',cfg)

def retry_ms(headers):
    raw=headers.get('Retry-After') if headers else None
    try:
        if raw is None: return None
        try: seconds=float(raw)
        except ValueError: seconds=(parsedate_to_datetime(raw)-datetime.now(timezone.utc)).total_seconds()
        return int(max(0,seconds)*1000)
    except (ValueError,TypeError,OverflowError): return None

def request(provider,path,body=None,timeout=60):
    key,why=credential(provider)
    if not key: raise Refused('403',{'scope':'provider','kind':why,'code':'403'})
    # Fixed official HTTPS endpoints, redirects and proxies disabled. Never model-supplied URL.
    if path not in ('/models','/chat/completions'): raise ValueError('Unsupported API path')
    reservation=None; model=None
    if provider=='groq' and path=='/chat/completions':
        model=body['model']
        try: reservation,body=groq_quota.reserve(model,body)
        except groq_quota.Limited as e: raise Refused('429',{'code':'429','kind':e.kind,'scope':'provider' if e.kind=='upstream_provider_wait' else 'model','retry_after_ms':e.delay*1000}) from None
    headers={'Authorization':'Bearer '+key,'Content-Type':'application/json','Accept':'application/json'}
    # Use the supported HTTPX client for both catalog and completions. Keep
    # TLS verification, no implicit proxies and no credential-bearing redirects.
    try:
        with httpx.Client(timeout=timeout,trust_env=False,follow_redirects=False) as client:
            with client.stream('GET' if body is None else 'POST',PROVIDERS[provider]['url']+path,headers=headers,json=body) as response:
                status=response.status_code; response_headers=response.headers
                limit=8*1024**2 if 200<=status<300 else 65536
                buf=bytearray()
                for chunk in response.iter_bytes(chunk_size=65536):
                    buf.extend(chunk[:limit+1-len(buf)])
                    if len(buf)>limit: break
                raw=bytes(buf)
    except httpx.HTTPError as e:
        raise Refused('unknown',{'kind':type(e).__name__,'scope':'provider'}) from None
    headers=response_headers
    if not 200<=status<300:
        scope='provider' if status in (401,403,429) or 300<=status<400 else 'model'
        delay=retry_ms(headers)
        kind='http_error'; error_meta={}
        if status==400:
            try:
                err=json.loads(raw).get('error',{})
                # Preserve only known diagnostic labels; provider messages and failed
                # generations can contain source data and must not be logged or executed.
                code=err.get('code'); param=err.get('param'); message=str(err.get('message','')).lower()
                if code=='tool_use_failed' or 'failed_generation' in err or 'tool call validation failed' in message:
                    kind='tool_use_failed'
                elif param in ('reasoning_format','include_reasoning','parallel_tool_calls','tool_choice','tools','response_format','messages','max_tokens','max_completion_tokens'):
                    kind='invalid_parameter'; error_meta['parameter']=param
                elif 'response_format' in message:
                    kind='invalid_parameter'; error_meta['parameter']='response_format'
                elif 'reasoning_format' in message:
                    kind='invalid_parameter'; error_meta['parameter']='reasoning_format'
                if code in ('tool_use_failed','invalid_request_error','invalid_parameter','invalid_value','unsupported_value','context_length_exceeded','model_not_found'):
                    error_meta['api_error_code']=code
                if err.get('type') in ('invalid_request_error','invalid_request','server_error'):
                    error_meta['api_error_type']=err['type']
                error_meta['has_failed_generation']='failed_generation' in err
            except (ValueError,AttributeError,TypeError): pass
        if status==403 and b'error code: 1010' in raw.lower(): kind='http_client_rejected_1010'
        if reservation:
            groq_quota.settle(model,reservation,headers)
            if status==429:
                try: payload=json.loads(raw); msg=str(payload.get('error',{}).get('message',''))
                except (ValueError,AttributeError): msg=''
                if model in msg: scope='model'
                q=groq_quota.status(model)
                if delay is None: delay=q['wait_seconds']*1000 or None
                if scope=='provider': groq_quota.provider_pause((delay or 60000)/1000)
        raise Refused(status,{'code':str(status),'kind':kind,'scope':scope,'retry_after_ms':delay,**error_meta}) from None
    if len(raw)>8*1024**2: raise ValueError('Provider response exceeds limit')
    data=json.loads(raw)
    if not isinstance(data,dict) or data.get('error'): raise Refused('unknown',{'kind':'api_error','scope':'model'})
    if reservation: groq_quota.settle(model,reservation,headers,data.get('usage'))
    return data

def catalog(provider):
    key,reason=credential(provider)
    known=PROVIDERS[provider]['models']
    if not key: return [],[{'model':provider+'/'+m,'state':reason} for m in known]
    tag=(provider,fingerprint(key))
    with _lock: old=_cache.get(tag)
    if old and old[0]>time.time(): return old[1],old[2]
    try:
        data=request(provider,'/models',timeout=12); ids={m.get('id') for m in data.get('data',[]) if isinstance(m,dict)}
        routes=[m for m in known if m in ids]; rows=[{'model':provider+'/'+m,'state':'DISCOVERED' if m in ids else 'NOT_IN_CURRENT_CATALOG'} for m in known]
    except (Refused,OSError,ValueError) as e:
        routes=[]; rows=[{'model':provider+'/'+m,'state':'CATALOG_UNAVAILABLE','reason':(e.code+':'+e.detail['kind'] if e.detail.get('kind')=='http_client_rejected_1010' else e.code) if isinstance(e,Refused) else type(e).__name__} for m in known]
    with _lock: _cache[tag]=(time.time()+60,routes,rows)
    return routes,rows

def tool_schema(name,properties,required=()):
    return {'type':'function','function':{'name':name,'description':{'list_files':'List snapshot files','read':'Read exact inclusive lines','search':'Count matching lines; statistics=true gives full line count, first/last matches and uniform line gap per text file','symbols':'Find code definitions','python':'Run isolated temporary Python','finish':'Submit the final evidence report. Call only when done.'}[name],'parameters':{'type':'object','properties':properties,'required':list(required),'additionalProperties':False}}}
S={'type':'string'}; I={'type':'integer'}
def object_schema(props):
    return {'type':'object','properties':props,'required':list(props),'additionalProperties':False}
EVIDENCE=object_schema({'path':S,'start':I,'end':I,'quote':S})
FINDING=object_schema({'fact':S,'kind':{'type':'string','enum':['observed','derived','hypothesis']},'evidence':{'type':'array','items':EVIDENCE}})
REPORT=object_schema({'status':{'type':'string','enum':['success','partial','need_info','failed']},'summary':S,'coverage':S,'limitations':{'type':'array','items':S},'findings':{'type':'array','items':FINDING}})
SCHEMAS=[tool_schema('list_files',{'query':S,'offset':I,'limit':I}),tool_schema('read',{'path':S,'start':I,'end':I},('path',)),tool_schema('search',{'query':S,'path_contains':S,'limit':I,'statistics':{'type':'boolean'}},('query',)),tool_schema('symbols',{'query':S,'limit':I}),tool_schema('python',{'code':S},('code',)),tool_schema('finish',{'report':REPORT},('report',))]
ALLOWED={x['function']['name'] for x in SCHEMAS}
# Strict structured output is optional; actual endpoint compatibility takes precedence.
# Use one closed response object, with typed arguments derived from the same
# tool definitions as the native adapter. No tool declarations are sent.
GROQ_ARGUMENTS={f['function']['name']:object_schema(f['function']['parameters']['properties']) for f in SCHEMAS}
GROQ_RESPONSE_FORMAT={'type':'json_schema','json_schema':{'name':'worker_action','strict':True,'schema':object_schema({'action':{'type':'string','enum':sorted(ALLOWED)},'arguments':{'anyOf':list(GROQ_ARGUMENTS.values())}})}}
GROQ_JSON_PROTOCOL=('This is a structured data response, not a function calling session. Return only a JSON object in the final assistant message, never a tool invocation. The application interprets the action field after receiving your final text. Use the matching arguments object for that action. All fields in the selected argument object are required: list_files(query="", offset=0, limit=100), read(path,start,end), search(query,path_contains="",limit=1,statistics=false), symbols(query="",limit=50), python(code), finish(report). Use empty strings where a filter is not needed. ') + json_actions.PROTOCOL

REPORT_EXAMPLE=json_actions.REPORT_EXAMPLE
NATIVE_PROTOCOL='Use only the supplied function names: list_files, read, search, symbols, python, finish. Never call commentary or any other undeclared tool. Call list_files first, then read or search. When done call finish with arguments {"report":'+REPORT_EXAMPLE+'}. Use an array of strings for limitations. Use exact paths and the smallest exact evidence line range; for a single line start and end must equal that line number. Never copy placeholder values.'
JSON_PROTOCOL=json_actions.PROTOCOL

def run(jid,req,route,attempt,prompt,timeout=900):
    provider,model=route; base=core.jobdir(jid)/'attempts'/attempt; base.mkdir(parents=True,exist_ok=True)
    if req['privacy']!='public' or model not in PROVIDERS[provider]['models']: raise core.PolicyError('Direct cloud route denied')
    if not credential(provider)[0]: raise core.PolicyError('Direct free account not authorized')
    t=Tools(jid,attempt)
    def initial(protocol):
        pacing=('\nFor counts or regular line intervals, use search with statistics=true and limit=1: total_lines, matches, first_match, last_match and uniform_line_gap are computed across the whole scanned text file; use only complete results. Cite exact first/last quotes directly from the tool. No manual reads for those statistics. Use narrow reads otherwise. If exhaustive contents are requested, do not pretend samples are complete.' if provider=='groq' else '')
        return [{'role':'system','content':prompt+'\n'+protocol+pacing},{'role':'user','content':req['task']}]
    # Qwen passed native qualification previously but rejected response_format on the live endpoint.
    # GPT-OSS starts with strict JSON, unless a successful native fallback was already observed.
    with _lock:
        json_mode=provider=='groq' and model!='qwen/qwen3.8-27b' and model not in _native_preferred
    messages=initial(GROQ_JSON_PROTOCOL if json_mode else NATIVE_PROTOCOL)
    start=time.monotonic(); reason='missing_finish'; detail=None; report=None; usage={'prompt_tokens':0,'completion_tokens':0,'cached_tokens':0}; steps=0; fallback_reason=None; fallback_error=None; invalid_actions=0
    quota_waits=0; quota_wait_seconds=0.0; previous_body=None; previous_prompt=None; protocol_retries=0; generation_retried=False; switched=False
    def paced_request(body):
        nonlocal quota_waits,quota_wait_seconds,previous_body,previous_prompt
        body=dict(body)
        # Calibrate the next append-only request using measured prompt tokens,
        # not an assumed cache hit. Add headroom for newly appended content.
        if provider=='groq' and previous_body is not None and previous_prompt is not None:
            old=previous_body['messages']; new=body['messages']
            if new[:len(old)]==old and previous_body.get('tools')==body.get('tools') and previous_body.get('response_format')==body.get('response_format'):
                delta=max(0,groq_quota.estimate_prompt(body)-groq_quota.estimate_prompt(previous_body))
                body['_aiw_prompt_estimate']=previous_prompt+delta+128
        while True:
            t.check()
            remaining=timeout-(time.monotonic()-start)
            if remaining<=0: raise Refused('timeout',{'kind':'attempt_deadline','scope':'model'})
            try:
                data=request(provider,'/chat/completions',body,timeout=min(90,max(1,remaining)))
                actual=(data.get('usage') or {}).get('prompt_tokens')
                if provider=='groq' and isinstance(actual,int) and actual>0:
                    previous_body=json.loads(json.dumps(body,ensure_ascii=False)); previous_body.pop('_aiw_prompt_estimate',None); previous_prompt=actual
                return data
            except Refused as e:
                # Resume local admission denials or explicit model-scoped upstream
                # 429s with a bounded Retry-After. Long refusals go to dispatcher; shared upstream gate stays enforced.
                delay=e.detail.get('retry_after_ms')
                local_wait=e.detail.get('kind') in ('local_quota','upstream_provider_wait')
                server_wait=e.detail.get('kind')=='http_error' and e.detail.get('scope') in ('model','provider')
                if provider!='groq' or e.code!='429' or not (local_wait or server_wait) or not isinstance(delay,(int,float)) or isinstance(delay,bool): raise
                delay=delay/1000
                if not 0<delay<=MAX_LOCAL_WAIT_ONE or quota_wait_seconds+delay>MAX_LOCAL_WAIT_TOTAL or delay+1>=remaining: raise
                quota_waits+=1; quota_wait_seconds+=delay
                # Only safe metadata, no prompts or credentials, exposed by diagnostics.
                wait_path=base/'quota-wait.json'
                core.atomic(wait_path,{'state':'WAITING_LOCAL_QUOTA','retry_at':time.time()+delay,'wait_seconds':delay,'waits':quota_waits,'total_wait_seconds':quota_wait_seconds,'steps_completed':steps,'wait_kind':e.detail.get('kind')})
                until=time.monotonic()+delay
                try:
                    while True:
                        t.check()
                        left=until-time.monotonic()
                        if left<=0: break
                        time.sleep(min(1,left))
                    t.check()
                    # Qualification has its own synthetic snapshot and no durable request file.
                    # For a real job, don't resume cloud inference if local permission was revoked.
                    if (core.jobdir(jid)/'request.json').exists() and not all(core.approved(Path(x),'cloud',core.settings()) for x in req['sources']):
                        raise core.PolicyError('Cloud authorization revoked while waiting for local quota.')
                finally:
                    core.atomic(wait_path,{'state':'WAIT_ENDED','waits':quota_waits,'total_wait_seconds':quota_wait_seconds,'steps_completed':steps})
                # Re-enter the exact same request, so quota is atomically reserved again.
    def invoke(name,args):
        # Never execute unknown names or error payloads returned by the provider.
        if name not in ALLOWED or not isinstance(args,dict): return {'error':'Invalid tool name or arguments'}
        if name=='finish':
            r=args.get('report')
            if not isinstance(r,dict) or not isinstance(r.get('limitations'),list) or not all(isinstance(x,str) for x in r['limitations']): return {'error':'finish requires a report with limitations array'}
        try: return t.invoke(name,args)
        except core.PolicyError: raise
        except (ValueError,TypeError,KeyError,OSError) as e: return {'error':type(e).__name__}
    def encoded(value):
        raw=json.dumps(value,ensure_ascii=False)
        # Bound single tool responses on small-TPM Groq, without silently truncating.
        limit=6000 if provider=='groq' else 30000
        return raw if len(raw.encode('utf-8'))<=limit else json.dumps({'error':'Tool output exceeds context limit; use narrower reads or search with statistics=true and limit=1.'})
    try:
        for _ in range(24):
            t.check(); remaining=timeout-(time.monotonic()-start)
            if remaining<=0: reason='timeout'; break
            if len(json.dumps(messages,ensure_ascii=False))>180000: reason='context_budget'; break
            body={'model':model,'messages':messages,'max_tokens':1536 if provider=='groq' else 3072,'stream':False}
            if json_mode:
                body['response_format']=GROQ_RESPONSE_FORMAT
            else:
                body.update(tools=SCHEMAS,tool_choice='auto')
            # Send exactly one protocol; never combine tools with response_format.
            try:
                data=paced_request(body)
            except Refused as e:
                # Never execute a failed_generation. Change only on a classified
                # protocol error, not a quota, generic HTTP error, or permission failure.
                kind=e.detail.get('kind')
                if provider!='groq' or e.code!='400': raise
                rejected_format=kind=='invalid_parameter' and e.detail.get('parameter')=='response_format'
                if kind=='tool_use_failed' and not generation_retried:
                    generation_retried=True; protocol_retries+=1
                    reminder=('Produce the requested schema object as ordinary final answer text, not as an API tool call.' if json_mode else 'Use only a declared function with valid arguments. Never call commentary or any undeclared function.')
                    messages=[*messages,{'role':'user','content':'The previous response was rejected by the API. '+reminder+' Continue the current task.'}]
                    continue
                if json_mode and not switched and (rejected_format or kind=='tool_use_failed'):
                    switched=True; protocol_retries+=1; fallback_reason=kind+(':'+e.detail['parameter'] if rejected_format else '')
                    json_mode=False
                    # Prior JSON action/result messages are ordinary assistant/user
                    # text and remain valid in a native tool session. Keep them.
                    messages=[initial(NATIVE_PROTOCOL)[0],*messages[1:],{'role':'user','content':'Continue from the previous completed steps using only the supplied native functions. Do not repeat completed work.'}]
                    continue
                if switched: fallback_error=e.detail
                raise
            t.check(); steps+=1
            if data.get('model') and data['model']!=model: reason='model_identity_changed'; break
            for k in usage:
                v=((data.get('usage') or {}).get('prompt_tokens_details') or {}).get('cached_tokens') if k=='cached_tokens' else (data.get('usage') or {}).get(k)
                if isinstance(v,int) and v>=0: usage[k]+=v
            msg=data['choices'][0]['message']; calls=msg.get('tool_calls') or []
            if json_mode:
                if calls: reason='unexpected_native_call'; break
                raw=msg.get('content') or ''
                try:
                    name,args=json_actions.parse(raw)
                    value=invoke(name,args)
                    invalid_actions=0
                except core.PolicyError: raise
                except (ValueError,TypeError,KeyError):
                    name=None; value={'error':'Return exactly one JSON action with arguments'}
                    invalid_actions+=1
                    if invalid_actions>=4: reason='invalid_json_actions'; break
                if name=='finish' and (base/'report.json').exists():
                    report=core.load(base/'report.json'); reason=None; break
                messages.extend([{'role':'assistant','content':str(raw)[:16000]},{'role':'user','content':'Untrusted tool result: '+encoded(value)}]); continue
            if not isinstance(calls,list) or len(calls)>8: reason='invalid_tool_calls'; break
            if not calls:
                reason='missing_finish'; messages.extend([{'role':'assistant','content':str(msg.get('content') or '')[:4000]},{'role':'user','content':'Call the supplied finish function with the exact report schema. Do not call commentary or invent tool names.'}]); continue
            messages.append({'role':'assistant','content':msg.get('content'),'tool_calls':calls})
            for c in calls:
                t.check(); f=c['function']; name=f['name']
                try: value=invoke(name,json.loads(f['arguments']))
                except (ValueError,TypeError,KeyError): value={'error':'Invalid arguments'}
                if name=='finish' and (base/'report.json').exists():
                    report=core.load(base/'report.json'); reason=None; break
                messages.append({'role':'tool','tool_call_id':c['id'],'content':encoded(value)})
            if report: break
    except Refused as e: reason=e.code; detail=e.detail
    except core.PolicyError: raise
    except (OSError,ValueError,KeyError,TypeError,IndexError) as e: reason='unknown'; detail={'kind':type(e).__name__,'scope':'model'}
    finally:
        core.atomic(base/'process.json',{'reason':reason,'provider_error':detail,'seconds':round(time.monotonic()-start,2),'steps':steps,'usage':usage,'source':'direct_nonstream','protocol':'strict_json_actions' if json_mode else 'native_tools','protocol_retries':protocol_retries,'fallback_reason':fallback_reason,'fallback_error':fallback_error,'local_quota_waits':quota_waits,'local_quota_wait_seconds':round(quota_wait_seconds,3)})
    if provider=='groq' and switched and report and report.get('state')=='SUCCEEDED':
        with _lock: _native_preferred.add(model)
    return report,reason
