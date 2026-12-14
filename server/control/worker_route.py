"""Explicit unprivileged worker route. Fixed host/path; no policy or sudo changes."""
import hashlib,json,re,shlex
from connection_registry import canonical_host

WORKERS = {}  # No authorized worker routes by default.
JOB=re.compile(r'[a-f0-9]{32}\Z')
PENDING={'QUEUED','RUNNING','PREPARING','WAITING_PROCESS','WAITING_RESOURCE','CANCEL_REQUESTED'}
TERMINAL={'SUCCEEDED','PARTIAL','FAILED','CANCELLED','NEEDS_INFO','POLICY_BLOCKED'}
def executable(target,host,port,login):
    return WORKERS.get((target,canonical_host(host),port,login))
def key(request_id):
    return 'cg-ssh-'+hashlib.sha256(request_id.encode()).hexdigest()
def submit_command(exe,request_id,command,find):
    return shlex.join([exe,'run','--require-worker','--id',key(request_id),
                       '--find='+find,'--','/bin/bash','-c',command])
def result_command(exe,job_id):
    if not isinstance(job_id,str) or not JOB.fullmatch(job_id): raise ValueError('invalid worker job id')
    return shlex.join([exe,'result',job_id])
def decode(response,submission=False,expected=None):
    raw=response.get('result',{})
    stdout=raw.get('stdout','')
    # Plain OK is the CLI's exact success sentinel, not JSON.
    if not submission and response.get('status')=='success' and raw.get('exit_code')==0 and stdout.strip()=='OK':
        return {'job_id':expected,'state':'SUCCEEDED','summary':'OK'}
    try: r=json.loads(stdout)
    except (ValueError,TypeError): r=None
    if submission and isinstance(r,dict) and r.get('state') in {'FAILED','NEEDS_INFO','POLICY_BLOCKED','UNAVAILABLE','UNKNOWN'} and not r.get('job_id'):
        return {'state':r['state'],'summary':str(r.get('summary','Worker admission failed'))[:500]}
    if response.get('status')!='success' or raw.get('exit_code')!=0 or not isinstance(r,dict):
        return {'state':'UNKNOWN','summary':'Worker transport or admission failed; inspect original request. Do not retry with a new ID.'}
    j=r.get('job_id')
    if not isinstance(j,str) or not JOB.fullmatch(j) or (expected is not None and j!=expected):
        return {'state':'UNKNOWN','summary':'Worker job ID not verified; do not repeat command.'}
    if submission:
        if r.get('state') not in PENDING|TERMINAL|{'EXISTING'}: return {'state':'UNKNOWN','summary':'Unknown worker state'}
        return {'job_id':j,'state':r['state'],'next':'Poll original connection_status with refresh_worker=true.'}
    if r.get('state') not in PENDING|TERMINAL: return {'job_id':j,'state':'UNKNOWN','summary':'Worker status unavailable; do not repeat command.'}
    return r
