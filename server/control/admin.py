import argparse, getpass, os
from pathlib import Path
from control import Store, token, TOOLS

def main():
    os.umask(0o077)
    p=argparse.ArgumentParser(); p.add_argument('--data',default=os.getenv('CG_DATA','./data')); sub=p.add_subparsers(dest='cmd',required=True)
    sub.add_parser('init'); a=sub.add_parser('pair'); a.add_argument('label'); a.add_argument('--tool',action='append',choices=sorted(TOOLS),default=[]); a=sub.add_parser('revoke'); a.add_argument('device'); a=sub.add_parser('vault-put'); a.add_argument('key'); a=sub.add_parser('serve'); a.add_argument('--host',default='127.0.0.1'); a.add_argument('--port',type=int,default=18789)
    a=p.parse_args(); s=Store(a.data)
    if a.cmd=='init':
        for name,data in [('operator.token',token().encode()),('vault.key',os.urandom(32))]:
            try:
                fd=os.open(s.root/name,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
                with os.fdopen(fd,'wb') as f: f.write(data); f.flush(); os.fsync(f.fileno())
            except FileExistsError: pass
        print('Initialized; keys not printed.')
    elif a.cmd=='pair': print(s.pair(a.label,a.tool or ['agent.probe']))
    elif a.cmd=='revoke': s.revoke(a.device)
    elif a.cmd=='vault-put': s.vault_put(a.key,getpass.getpass('Secret: '))
    elif a.cmd=='serve':
        from control import create_app
        import uvicorn
        uvicorn.run(create_app(s,(s.root/'operator.token').read_text().strip()),host=a.host,port=a.port,access_log=False,proxy_headers=False,timeout_keep_alive=5,limit_concurrency=64)
if __name__=='__main__': main()
