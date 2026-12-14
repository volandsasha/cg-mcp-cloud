"""Local administrator CLI; no GUI required. Settings changes never originate from MCP."""
import argparse, json, shutil, sys, subprocess, time, os
from pathlib import Path
from . import core,local_llm,direct_providers
from .client import call

def main():
    p=argparse.ArgumentParser(prog='ai-worker'); s=p.add_subparsers(dest='cmd',required=True)
    d=s.add_parser('submit'); d.add_argument('task'); d.add_argument('--source',action='append'); d.add_argument('--privacy',choices=['private','public'],default='private'); d.add_argument('--model',help='Public job only: exact price-verified provider/model'); d.add_argument('--request-id'); d.add_argument('--wait',type=int,default=20)
    for op in ('status','result','cancel'):
        a=s.add_parser(op); a.add_argument('job_id'); a.add_argument('--offset',type=int,default=0)
    f=s.add_parser('followup'); f.add_argument('job_id'); f.add_argument('task')
    s.add_parser('doctor'); s.add_parser('routes'); a=s.add_parser('diagnose'); a.add_argument('job_id'); s.add_parser('stop'); s.add_parser('start')
    a=s.add_parser('authorize'); a.add_argument('source'); a.add_argument('--cloud',action='store_true'); a.add_argument('--export',action='store_true'); a.add_argument('--default',action='store_true')
    a=s.add_parser('revoke'); a.add_argument('source')
    a=s.add_parser('local'); a.add_argument('url'); a.add_argument('--model')
    a=s.add_parser('provider'); a.add_argument('provider',choices=tuple(direct_providers.PROVIDERS)); a.add_argument('--confirm-free-no-billing',action='store_true'); a.add_argument('--prompt-key',action='store_true')
    args=p.parse_args(); core.ROOT.mkdir(parents=True,exist_ok=True)
    if args.cmd=='provider':
        try:
            if args.prompt_key:
                import getpass
                if input('Confirm this is a free account with NO paid billing (type YES): ').strip()!='YES': raise core.PolicyError('Free account not confirmed.')
                if not sys.stdin.isatty(): raise core.PolicyError('Use a local interactive console for key entry.')
                key=getpass.getpass('Paste NEW API key (hidden): ')
                direct_providers.save_local_key(args.provider,key); del key
            direct_providers.set_grant(args.provider,args.confirm_free_no_billing or args.prompt_key)
            out={'state':'SAVED','provider':args.provider,'note':'Grant expires after seven days. Encrypted local credentials are read dynamically; environment-only keys require hub restart.'}
        except (core.PolicyError,core.InputError) as e: out={'state':'POLICY_BLOCKED','summary':str(e)}
    elif args.cmd in ('authorize','revoke','local'):
        cfg=core.settings()
        if args.cmd=='local': cfg['local_url']=local_llm.base_url(args.url); cfg['local_model']=args.model
        else:
            try: path=Path(args.source).expanduser().resolve(strict=args.cmd=='authorize')
            except FileNotFoundError: print(json.dumps({'state':'NEEDS_INFO','summary':'Source directory does not exist'},ensure_ascii=False)); return 1
            rows=[x for x in cfg.get('sources',[]) if Path(x['path'])!=path]
            if args.cmd=='authorize':
                if path==Path(path.anchor) or core.inside(core.ROOT,path) or core.inside(path,core.ROOT): raise SystemExit('Refusing broad/sensitive source')
                rows.append({'path':str(path),'cloud':args.cloud,'export':args.export})
                if args.default: cfg['default_source']=str(path)
            elif cfg.get('default_source')==str(path): cfg.pop('default_source')
            cfg['sources']=rows
        core.atomic(core.ROOT/'settings.json',cfg); out={'state':'SAVED'}
    elif args.cmd=='start':
        out=call('health',admin=True)
        if out.get('state')!='READY':
            log=(core.ROOT/'hub.log').open('ab'); env=os.environ.copy(); env.update(PYTHONUTF8='1',AIW_HOME=str(core.ROOT))
            subprocess.Popen([sys.executable,'-m','aiworker.hub'],cwd=core.APP,env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=log,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0)|getattr(subprocess,'DETACHED_PROCESS',0),start_new_session=os.name!='nt'); log.close()
            for _ in range(40):
                time.sleep(.5); out=call('health',admin=True)
                if out.get('state')=='READY': break
    elif args.cmd=='doctor':
        out=call('health',admin=True); cfg=core.settings()
        out['opencode']=bool(shutil.which('opencode') or shutil.which('opencode.cmd')); out['docker']=bool(shutil.which('docker')); out['sandbox_configured']=bool(cfg.get('sandbox_image')); out['default_source_configured']=bool(cfg.get('default_source'))
        try:
            url=local_llm.base_url(cfg.get('local_url',local_llm.DEFAULT_URL)); out['local_models']=[x.get('id') for x in local_llm.request(url,'/v1/models',timeout=5).get('data',[])]
        except Exception as e: out['local_models']=[]; out['local_error']=type(e).__name__
    elif args.cmd=='routes': out=call('routes',admin=True)
    elif args.cmd=='diagnose':
        base=core.jobdir(args.job_id); rows=[]
        for path in sorted((base/'attempts').glob('*/attempt-meta.json')):
            outcome=core.load(path.parent/'outcome.json',{}); q=core.load(path.parent/'qualification-ref.json',{}); meta=core.load(path,{})
            rows.append({**meta,'attempt':path.parent.name,'reason':outcome.get('reason'),'detail':outcome.get('detail'),'qualification':q,'console_log':str(path.parent/'console.log') if (path.parent/'console.log').exists() else None,'qualification_log':str(core.jobdir(q['qualification_job'])/'attempts'/q['qualification_attempt']/'console.log') if q.get('qualification_job') else None})
            process=core.load(path.parent/'process.json',{})
            rows[-1]['provider_error']=process.get('provider_error') or outcome.get('provider_error') or q.get('provider_error')
            rows[-1]['process']=process or None
            rows[-1]['quota_wait']=core.load(path.parent/'quota-wait.json')
            if q.get('qualification_job'):
                rows[-1]['qualification_process']=core.load(core.jobdir(q['qualification_job'])/'attempts'/q['qualification_attempt']/'process.json')
        rows.sort(key=lambda r:r.get('iteration',0))
        out={'job_id':args.job_id,'state':'DIAGNOSTIC','attempts':rows}
    elif args.cmd=='submit':
        out=call('delegate',admin=True,task=args.task,source=args.source,privacy=args.privacy,request_id=args.request_id,model=args.model,wait_seconds=min(25,args.wait))
        deadline=time.monotonic()+max(0,args.wait-25)
        while out.get('state') in ('QUEUED','PREPARING','WAITING_RESOURCE','RUNNING','CANCEL_REQUESTED') and out.get('job_id') and time.monotonic()<deadline:
            out=call('result',admin=True,job_id=out['job_id'],wait_seconds=min(25,max(0,deadline-time.monotonic())))
    elif args.cmd=='followup': out=call('followup',admin=True,job_id=args.job_id,task=args.task)
    elif args.cmd=='stop': out=call('stop',admin=True)
    else: out=call(args.cmd,admin=True,job_id=args.job_id,offset=args.offset)
    print(json.dumps(out,ensure_ascii=False,indent=2)); return 1 if out.get('state') in ('UNAVAILABLE','FAILED','POLICY_BLOCKED','NEEDS_INFO') else 0
if __name__=='__main__': raise SystemExit(main())
