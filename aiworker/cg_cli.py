"""Explicit local operator CLI. The model never executes host commands."""
import argparse,hashlib,json,os,subprocess,sys,uuid
from pathlib import Path
from . import core,cg_adapter
from .client import call

def emit(obj):
    print(obj if isinstance(obj,str) else json.dumps(obj,ensure_ascii=False))

def runner(log,marker,argv):
    from .capture31 import capture
    job=core.load(Path(log).parent/'submission.json',{}).get('job_id')
    if not isinstance(job,str) or not core.ID.fullmatch(job):
        raise core.InputError('Missing durable Worker job identity; command not started')
    capture(log,marker,argv,cancel_requested=lambda:core.cancel_requested(job))
    return 0

def run_command(args):
    argv=args.command
    if argv and argv[0]=='--': argv=argv[1:]
    if not argv: raise core.InputError('Specify command after --')
    if not cg_adapter.enabled(not args.raw):
        if args.require_worker: raise core.PolicyError('Worker disabled; command not started')
        # The caller explicitly requested ordinary execution, no analysis.
        return subprocess.call(argv)
    if not args.request_id: raise core.InputError('run requires --id for safe retry')
    root=Path(core.settings()['result_spool']).resolve(strict=True)
    if not core.approved(root,'export',core.settings()): raise core.PolicyError('Result spool not authorized')
    ident=hashlib.sha256(('run:'+args.request_id).encode()).hexdigest()
    folder=root/('run-'+ident); task=args.find
    digest=hashlib.sha256(json.dumps([task,argv],ensure_ascii=False).encode()).hexdigest()
    try: folder.mkdir(mode=0o700)
    except FileExistsError:
        if folder.is_symlink(): raise core.PolicyError('Invalid operation directory')
        old=core.load(folder/'submission.json',{})
        if old.get('digest')!=digest: raise core.InputError('Existing or interrupted operation: do not execute again')
        if old.get('job_id'):
            emit({'job_id':old['job_id'],'state':'EXISTING'}); return 0
        emit({'state':'UNKNOWN','summary':'Operation admission interrupted; inspect existing state, do not rerun.'}); return 2
    log=folder/'command.log'; marker=folder/'command.done.json'; log.touch(mode=0o600)
    core.atomic(folder/'submission.json',{'digest':digest})
    # The trusted local operator CLI may submit a completion marker. The
    # worker receives only the file path, never the host command.
    result=call('delegate',admin=True,task=task,source=str(log),completion=str(marker),privacy='private',request_id='cg-cli-run:'+args.request_id,wait_seconds=0)
    if not result.get('job_id'):
        emit(result); return 2
    core.atomic(folder/'submission.json',{'digest':digest,'job_id':result['job_id']})
    try:
        subprocess.Popen([sys.executable,'-m','aiworker.cg_cli','_runner',str(log),str(marker),'--',*argv],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=os.name!='nt',creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0)|getattr(subprocess,'DETACHED_PROCESS',0))
    except OSError:
        with log.open('a') as f:f.write('ERROR command launcher failed\n')
        core.atomic(marker,{'done':True,'exit_code':127})
    emit(result); return 0

def main():
    if len(sys.argv)>1 and sys.argv[1]=='_runner':
        if len(sys.argv)<6 or sys.argv[4]!='--': return 2
        return runner(sys.argv[2],sys.argv[3],sys.argv[5:])
    p=argparse.ArgumentParser(prog='cg-worker')
    sub=p.add_subparsers(dest='op',required=True)
    f=sub.add_parser('find'); f.add_argument('task'); f.add_argument('source',nargs='+'); f.add_argument('--id',dest='request_id'); f.add_argument('--raw',action='store_true')
    r=sub.add_parser('result'); r.add_argument('job_id')
    e=sub.add_parser('run'); e.add_argument('--id',dest='request_id'); e.add_argument('--find',default='Wait for completion'); e.add_argument('--raw',action='store_true'); e.add_argument('--require-worker',action='store_true'); e.add_argument('command',nargs=argparse.REMAINDER)
    args=p.parse_args()
    try:
        if args.op=='find':
            emit(cg_adapter.find_source(args.source,args.task,args.request_id or uuid.uuid4().hex,not args.raw)); return 0
        if args.op=='result': emit(cg_adapter.compact_result(args.job_id)); return 0
        return run_command(args)
    except (core.InputError,core.PolicyError,OSError) as e:
        emit({'state':'FAILED','summary':str(e)[:300]}); return 2
if __name__=='__main__': raise SystemExit(main())
