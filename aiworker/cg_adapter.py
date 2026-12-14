"""CG-side adapter: handle original data before trimming, without executing new commands."""
import hashlib,json,os,tempfile,uuid
from pathlib import Path
from . import core
from .client import call

def enabled(worker=True):
    return worker and core.settings().get('worker_enabled',True) is True

def find_source(source,find,request_id=None,worker=True):
    if not enabled(worker): return {'state':'BYPASS'}
    # Only a prior local administrator cloud approval can enable cloud.
    # A caller cannot elevate privacy via the find text or raw tool data.
    paths=[source] if isinstance(source,str) else source
    cfg=core.settings()
    privacy='public' if isinstance(paths,list) and paths and all(isinstance(p,str) and core.approved(Path(p),'cloud',cfg) for p in paths) else 'private'
    return call('delegate',task=find,source=source,privacy=privacy,request_id=request_id,wait_seconds=0)

def process_output(raw,find,request_id,worker=True):
    if not enabled(worker): return raw
    if not isinstance(request_id,str) or not request_id: raise core.InputError('request_id required')
    payload=json.dumps(raw,ensure_ascii=False,allow_nan=False,sort_keys=True).encode('utf-8')
    if len(payload)>16*1024*1024: raise core.InputError('Use authorized full source path for larger data')
    root=Path(core.settings()['result_spool']).resolve(strict=True)
    if not core.approved(root,'export',core.settings()): raise core.PolicyError('Result spool not authorized')
    ident=hashlib.sha256(request_id.encode()+b'\0'+payload).hexdigest()
    dest=root/ident
    if not dest.exists():
        tmp=Path(tempfile.mkdtemp(dir=root,prefix='.ingest-'))
        try:
            (tmp/'raw.json').write_bytes(payload)
            if isinstance(raw,str): (tmp/'data.log').write_text(raw,encoding='utf-8')
            elif isinstance(raw,dict):
                result=raw.get('result',raw)
                if isinstance(result,dict): result=result.get('result',result)
                if not isinstance(result,dict): result=raw
                lines=[]
                for k in ('stdout','stderr'):
                    if isinstance(result.get(k),str): (tmp/(k+'.log')).write_text(result[k],encoding='utf-8')
                if result.get('stderr') and isinstance(result['stderr'],str): lines.append('WARNING nonempty stderr; see stderr.log')
                if isinstance(raw.get('content'),list):
                    texts=[x.get('text') for x in raw['content'] if isinstance(x,dict) and isinstance(x.get('text'),str)]
                    if texts: (tmp/'content.log').write_text('\n'.join(texts),encoding='utf-8')
                if type(result.get('exit_code')) is int and result['exit_code']!=0: lines.append('ERROR exit_code='+str(result['exit_code']))
                if raw.get('isError') is True or raw.get('state') in ('FAILED','UNKNOWN','CANCELLED') or result.get('status')=='failure':
                    lines.append('ERROR tool reports failure/unknown/cancellation')
                if lines: (tmp/'operation.log').write_text('\n'.join(lines)+'\n',encoding='utf-8')
            try: os.rename(tmp,dest)
            except FileExistsError: pass
        finally:
            if tmp.exists():
                import shutil
                shutil.rmtree(tmp)
    if dest.is_symlink() or (dest/'raw.json').read_bytes()!=payload: raise core.PolicyError('Spool integrity mismatch')
    return find_source(str(dest),find,request_id,worker)

def compact_result(job_id):
    r=call('result',job_id=job_id,wait_seconds=0,compact=True)
    if r.get('state') in ('QUEUED','RUNNING','PREPARING','WAITING_PROCESS','WAITING_RESOURCE','CANCEL_REQUESTED'):
        return {k:r[k] for k in ('job_id','state','reason','next_check') if k in r}
    if r.get('state')=='SUCCEEDED' and r.get('summary')=='OK' and set(r)<= {'job_id','state','summary'}: return 'OK'
    return r
