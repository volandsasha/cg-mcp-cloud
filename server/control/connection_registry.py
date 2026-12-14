"""Local metadata-only Agent 3 resolver integration for CG Control.
Selection is a recommendation, not authorization. No secret retrieval or network executor.
"""
import argparse,json,os,ipaddress
from datetime import datetime,timezone,timedelta
from control import Store,now
from credential_registry import Registry,ident,bounded
from agent3_resolver import Credential,Usage,resolve_best,resolve_recent_selection

PURPOSES=('ssh_login','ssh-key-bootstrap','workspace_files','sudo','ssh_login+sudo','workspace_files+sudo','rdp','smb','database','api','web','other')
RESULTS=('selected','accepted','rejected','unknown')

def canonical_host(s):
    s=bounded(s,253).strip().rstrip('.').casefold()
    if not s: raise ValueError('target host required')
    try: return str(ipaddress.ip_address(s))
    except ValueError: return s

def dt(t): return datetime.fromtimestamp(t,timezone.utc)

class Connections:
    def __init__(self,store):
        self.s=store; self.r=Registry(store)
        with store.tx() as c:
            c.execute('''CREATE TABLE IF NOT EXISTS credential_profile_policy (profile_id TEXT PRIMARY KEY REFERENCES credential_profiles(id), scope TEXT NOT NULL, purposes TEXT NOT NULL, selection_cutoff INTEGER NOT NULL DEFAULT 0)''')
            c.execute('''CREATE TABLE IF NOT EXISTS credential_auth_history (seq INTEGER PRIMARY KEY AUTOINCREMENT, profile_id TEXT NOT NULL REFERENCES credential_profiles(id), target_id TEXT NOT NULL, host TEXT NOT NULL, ip TEXT NOT NULL, port INTEGER NOT NULL, purpose TEXT NOT NULL, result TEXT NOT NULL, ts INTEGER NOT NULL)''')
            c.execute('CREATE INDEX IF NOT EXISTS credential_auth_target ON credential_auth_history(host,port,purpose,seq)')
    def configure(self,profile,scope,purposes):
        ident(profile); bounded(scope,2048)
        if not purposes or not set(purposes)<=set(PURPOSES): raise ValueError('invalid purposes')
        with self.s.tx() as c:
            if not c.execute('SELECT 1 FROM credential_profiles WHERE id=?',(profile,)).fetchone(): raise ValueError('unknown profile')
            cutoff=c.execute('SELECT COALESCE(MAX(seq),0) FROM credential_auth_history').fetchone()[0]
            c.execute('INSERT INTO credential_profile_policy VALUES(?,?,?,?) ON CONFLICT(profile_id) DO UPDATE SET scope=excluded.scope,purposes=excluded.purposes,selection_cutoff=excluded.selection_cutoff',(profile,scope,json.dumps(sorted(set(purposes))),cutoff))
            self.s.audit(c,'admin','credential_policy_write',profile)
    def _eligible(self,c,host,port,protocol,login,purpose):
        rows=c.execute('SELECT p.*,a.scope,a.purposes,a.selection_cutoff FROM credential_profiles p JOIN credential_profile_policy a ON a.profile_id=p.id WHERE p.port=? AND p.protocol=?',(port,protocol)).fetchall()
        return [r for r in rows if host in {canonical_host(x) for x in (r['hostname'],r['ip']) if x} and (not login or login==r['login']) and purpose in json.loads(r['purposes'])]
    def resolve(self,target,host,port,protocol,login,purpose):
        ident(target); host=canonical_host(host)
        if purpose not in PURPOSES: raise ValueError('invalid purpose')
        with self.s.tx() as c:
            rows=self._eligible(c,host,port,protocol,login,purpose)
            items=[]; rejected=set()
            for r in rows:
                h=c.execute("SELECT * FROM credential_auth_history WHERE profile_id=? AND target_id=? AND host=? AND port=? AND purpose=? AND result IN ('accepted','rejected') ORDER BY seq DESC LIMIT 1",(r['id'],target,host,port,purpose)).fetchone()
                if h and h['result']=='rejected': rejected.add(r['id'])
                items.append(Credential(r['id'],r['label'],r['login'],r['scope'],dt(h['ts']) if h else None,h['result'] if h else '',h['target_id'] if h else '',h['host'] if h else '',h['ip'] if h else ''))
            # Exact target + purpose isolation is stricter than the original fuzzy scoring.
            h=c.execute('SELECT * FROM credential_auth_history WHERE target_id=? AND host=? AND port=? AND purpose=? ORDER BY seq DESC LIMIT 1',(target,host,port,purpose)).fetchone()
            events=[Usage(h['profile_id'],h['target_id'],h['host'],h['ip'],h['purpose'],h['result'],dt(h['ts']))] if h and any(r['id']==h['profile_id'] and h['seq']>r['selection_cutoff'] for r in rows) else []
            selected=resolve_recent_selection(items,events,target,host,purpose)
            best=selected or resolve_best([i for i in items if i.id not in rejected],target,host,login,purpose)
            public=[{'id':r['id'],'label':r['label'],'login':r['login'],'hostname':r['hostname'],'ip':r['ip'],'port':r['port'],'protocol':r['protocol'],'auth':r['auth']} for r in rows]
            return {'status':'candidate' if best else 'selection_required' if items else 'no_match','profile_id':best.id if best else None,'candidates':public,'authorization_granted':False}
    def record(self,profile,target,host,port,protocol,login,purpose,result):
        ident(profile); ident(target); host=canonical_host(host)
        if result not in RESULTS or purpose not in PURPOSES: raise ValueError('invalid event')
        with self.s.tx() as c:
            r=next((r for r in self._eligible(c,host,port,protocol,login,purpose) if r['id']==profile),None)
            if not r: raise ValueError('profile not eligible for exact target and purpose')
            c.execute('INSERT INTO credential_auth_history(profile_id,target_id,host,ip,port,purpose,result,ts) VALUES(?,?,?,?,?,?,?,?)',(profile,target,host,r['ip'],port,purpose,result,now()))
            self.s.audit(c,'admin','credential_auth_'+result,profile)
    def history(self,profile,limit=50):
        ident(profile)
        if not 1<=limit<=1000: raise ValueError('invalid limit')
        with self.s.tx() as c: return [dict(r) for r in c.execute('SELECT * FROM credential_auth_history WHERE profile_id=? ORDER BY seq DESC LIMIT ?',(profile,limit))]

def main():
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--data',default=os.getenv('CG_DATA','/data'));sub=p.add_subparsers(dest='cmd',required=True)
    a=sub.add_parser('configure');a.add_argument('profile');a.add_argument('--scope',default='');a.add_argument('--purposes',nargs='+',choices=PURPOSES,required=True)
    for cmd in ('resolve','record'):
        a=sub.add_parser(cmd);a.add_argument('--target',required=True);a.add_argument('--host',required=True);a.add_argument('--port',type=int,required=True);a.add_argument('--protocol',required=True);a.add_argument('--login',default='');a.add_argument('--purpose',choices=PURPOSES,required=True)
        if cmd=='record':a.add_argument('profile');a.add_argument('--result',choices=RESULTS,required=True)
    a=sub.add_parser('history');a.add_argument('profile');a.add_argument('--limit',type=int,default=50)
    a=p.parse_args();v=Connections(Store(a.data));args=vars(a)
    if a.cmd=='configure': v.configure(a.profile,a.scope,a.purposes);print('Metadata policy saved.')
    elif a.cmd=='history': print(json.dumps(v.history(a.profile,a.limit),ensure_ascii=False,indent=2))
    else:
        t=[args[k] for k in ('target','host','port','protocol','login','purpose')]
        if a.cmd=='resolve':print(json.dumps(v.resolve(*t),ensure_ascii=False,indent=2))
        else:v.record(a.profile,*t,a.result);print('Metadata event recorded.')
if __name__=='__main__':main()
