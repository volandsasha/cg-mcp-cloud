"""Persistent conservative Groq admission control, shared by all jobs and keys.
Published free defaults: https://console.groq.com/docs/rate-limits (2026-11-25).
Authoritative fresh account headers govern RPD/TPM. RPM/TPD remain local estimates.
Confirmed server reset boundaries supersede older rolling entries for RPD/TPM only.
No extra inference probes. Unknown usage retains the reservation for 24 hours.
"""
import json, math, re, threading, time, uuid
from . import core

DEFAULTS={'rpm':30,'rpd':1000,'tpm':8000,'tpd':200000}
WINDOWS={'rpm':60,'rpd':86400,'tpm':60,'tpd':86400}
MIN_OUTPUT=256
LOCK=threading.RLock()

class Limited(Exception):
    def __init__(self, delay, kind='local_quota'):
        self.delay=max(1,math.ceil(delay)); self.kind=kind
        super().__init__(kind)

def duration(value):
    if not isinstance(value,str): return None
    try:
        if re.fullmatch(r'\d+(?:\.\d+)?',value): return float(value)
        parts=re.findall(r'(\d+(?:\.\d+)?)(ms|s|m|h|d)',value)
        if not parts or ''.join(n+u for n,u in parts)!=value: return None
        return sum(float(n)*{'ms':.001,'s':1,'m':60,'h':3600,'d':86400}[u] for n,u in parts)
    except (ValueError,OverflowError): return None

def number(value):
    try:
        n=int(value)
        return n if n>=0 else None
    except (ValueError,TypeError,OverflowError): return None

def load():
    # Do not reset an unreadable ledger and silently spend a new budget.
    return core.load(core.ROOT/'groq-quota.json',{})

def save(data): core.atomic(core.ROOT/'groq-quota.json',data)

def provider_pause(delay):
    """Shared organization-level refusal, not a per-model throughput limit."""
    with LOCK:
        data=load(); gate=data.setdefault('_provider',{})
        gate['until']=max(gate.get('until',0),time.time()+max(1,delay))
        save(data)

def provider_wait(data,now):
    return max(0,math.ceil(data.get('_provider',{}).get('until',0)-now))

def model_row(data,model,now):
    row=data.setdefault(model,{'events':[],'headers':{}})
    row['events']=[e for e in row['events'] if e['at']>now-86400]
    return row

def caps(row):
    limits=DEFAULTS.copy()
    for name in ('rpd','tpm'):
        limit=row['headers'].get(name,{}).get('limit')
        if isinstance(limit,int): limits[name]=min(limits[name],limit)
    return limits

def estimate_prompt(body):
    # Approximate only: UTF-8 bytes/3 plus overhead and 20% headroom.
    raw=json.dumps({k:body.get(k) for k in ('messages','tools','tool_choice','response_format')},ensure_ascii=False,separators=(',',':')).encode('utf-8')
    return math.ceil(len(raw)/2.5)+256

def available(row,now):
    limits=caps(row); result={}
    for name,span in WINDOWS.items():
        events=[e for e in row['events'] if e['at']>now-span]
        token=name.startswith('t')
        used=sum(e['tokens'] if token else 1 for e in events)
        left=max(0,limits[name]-used)
        result[name]={'limit':limits[name],'local_remaining_estimate':left,'remaining_for_admission':left,'reset_seconds':max(0,math.ceil(min((e['at']+span-now for e in events),default=0)))}
        header=row['headers'].get(name,{})
        if header.get('until',0)>now and isinstance(header.get('remaining'),int):
            result[name]['server_remaining']=header['remaining']
            result[name]['server_reset_seconds']=math.ceil(header['until']-now)
            # Server accounting includes its real cache hits and refill. Do not
            # take min with a conflicting rolling approximation. Reservations
            # made after the header are debited immediately by reserve().
            if name in ('rpd','tpm') and header.get('confirmed_reset'):
                result[name]['remaining_for_admission']=min(limits[name],header['remaining'])
                result[name]['admission_source']='server_header'
            else:
                result[name]['remaining_for_admission']=min(left,header['remaining'])
                result[name]['admission_source']='conservative_header'
        elif name in ('rpd','tpm') and header.get('confirmed_reset') and 0<header.get('until',0)<=now:
            # A reported reset is not a rolling 60s window. Keep reservations
            # after that boundary, but do not charge pre-reset usage a second time.
            post=[e for e in events if e['at']>=header['until']]
            used_post=sum(e['tokens'] if token else 1 for e in post)
            result[name]['remaining_for_admission']=max(0,limits[name]-used_post)
            result[name]['admission_source']='server_reset_then_local'
            result[name]['reset_seconds']=max(0,math.ceil(min((e['at']+span-now for e in post),default=0)))
        else:
            result[name]['admission_source']='local_rolling'
    return result

def wait_for(row,name,needed,now):
    a=available(row,now)[name]; span=WINDOWS[name]; limit=a['limit']; delay=0
    if needed>limit: return span
    if a.get('admission_source')=='server_header':
        return max(1,a['server_reset_seconds']) if a['remaining_for_admission']<needed else 0
    used=limit-a['remaining_for_admission']
    for e in sorted(row['events'],key=lambda e:e['at']):
        if used+needed<=limit: break
        if e['at']>now-span and (a.get('admission_source')!='server_reset_then_local' or e['at']>=row['headers'][name]['until']):
            used-=e['tokens'] if name.startswith('t') else 1
            delay=max(delay,e['at']+span-now)
    if a.get('server_remaining',needed)<needed: delay=max(delay,a.get('server_reset_seconds',span))
    return max(1,delay)

def reserve(model,body):
    """Reserve before HTTP; durable even if process dies. Reduce output only, never truncate prompt."""
    now=time.time(); body=dict(body); measured=body.pop('_aiw_prompt_estimate',None); prompt=estimate_prompt(body)
    if isinstance(measured,int) and measured>0: prompt=min(prompt,measured)
    with LOCK:
        data=load(); shared=provider_wait(data,now)
        if shared: raise Limited(shared,'upstream_provider_wait')
        row=model_row(data,model,now); a=available(row,now)
        if prompt+MIN_OUTPUT>min(a['tpm']['limit'],a['tpd']['limit']):
            raise Limited(60,'quota_context_too_large')
        need={'rpm':1,'rpd':1,'tpm':prompt+MIN_OUTPUT,'tpd':prompt+MIN_OUTPUT}
        delays=[wait_for(row,k,n,now) for k,n in need.items() if a[k]['remaining_for_admission']<n]
        if delays: raise Limited(max(delays))
        out=min(int(body.get('max_completion_tokens',body.get('max_tokens',3072))),a['tpm']['remaining_for_admission']-prompt,a['tpd']['remaining_for_admission']-prompt)
        body.pop('max_tokens',None); body['max_completion_tokens']=out
        reserved=prompt+out; rid=uuid.uuid4().hex
        row['events'].append({'id':rid,'at':now,'tokens':reserved})
        for name,amount in [('rpd',1),('tpm',reserved)]:
            h=row['headers'].get(name,{})
            if h.get('until',0)>now and isinstance(h.get('remaining'),int): h['remaining']=max(0,h['remaining']-amount)
        save(data)
    return rid,body

def settle(model,rid,headers=None,usage=None):
    now=time.time(); headers=headers or {}; usage=usage or {}
    with LOCK:
        data=load(); row=model_row(data,model,now)
        total=number(usage.get('total_tokens'))
        if total is None:
            p=number(usage.get('prompt_tokens')); c=number(usage.get('completion_tokens'))
            if p is not None and c is not None: total=p+c
        if total is not None:
            cached=number((usage.get('prompt_tokens_details') or {}).get('cached_tokens')) or 0
            total=max(0,total-min(cached,number(usage.get('prompt_tokens')) or 0))
            for e in row['events']:
                if e['id']==rid: e['tokens']=total; break
        for name,label in [('rpd','requests'),('tpm','tokens')]:
            h=row['headers'].setdefault(name,{})
            limit=number(headers.get('x-ratelimit-limit-'+label)); rem=number(headers.get('x-ratelimit-remaining-'+label)); reset=duration(headers.get('x-ratelimit-reset-'+label))
            if limit is not None: h['limit']=limit
            if rem is not None:
                h['remaining']=rem; h['until']=now+(reset if reset is not None and reset>=0 else WINDOWS[name])
                h['confirmed_reset']=reset is not None and reset>=0
        save(data)

def status(model):
    now=time.time()
    with LOCK:
        data=load(); row=model_row(data,model,now); a=available(row,now)
        delays=[wait_for(row,k,1 if k.startswith('r') else MIN_OUTPUT,now) for k in a if a[k]['remaining_for_admission']<(1 if k.startswith('r') else MIN_OUTPUT)]
        return {'source':'server_headers_for_rpd_tpm_local_estimates_for_rpm_tpd','limits':a,'wait_seconds':max(provider_wait(data,now),math.ceil(max(delays,default=0))),'provider_wait_seconds':provider_wait(data,now),'account_total_known':False}
