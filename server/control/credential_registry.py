"""Local administrative registry for the existing CG Control vault. No secret export or remote execution."""
import argparse, getpass, ipaddress, json, os, re, sys, warnings
from control import Store, ID, now
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PROTOCOLS=('ssh','sftp','rdp','smb','database','api','web','other')
AUTH=('password','ssh-key','token','other')
SCHEMA=(
'''CREATE TABLE IF NOT EXISTS credential_profiles (
 id TEXT PRIMARY KEY, secret_ref TEXT NOT NULL REFERENCES vault(key), label TEXT NOT NULL,
 hostname TEXT NOT NULL, ip TEXT NOT NULL, port INTEGER NOT NULL, protocol TEXT NOT NULL,
 login TEXT NOT NULL, auth TEXT NOT NULL, purpose TEXT NOT NULL, notes TEXT NOT NULL,
 created INTEGER NOT NULL, updated INTEGER NOT NULL)''',
'''CREATE TABLE IF NOT EXISTS credential_usage (
 seq INTEGER PRIMARY KEY AUTOINCREMENT, profile_id TEXT NOT NULL REFERENCES credential_profiles(id),
 ts INTEGER NOT NULL, target TEXT NOT NULL, operation TEXT NOT NULL, outcome TEXT NOT NULL)''',
'''CREATE INDEX IF NOT EXISTS credential_usage_profile ON credential_usage(profile_id,seq)''')
FIELDS=('label','hostname','ip','port','protocol','login','auth','purpose','notes')

def ident(x):
    if not re.fullmatch(ID,x): raise ValueError('invalid identifier')
    return x

def bounded(x,n):
    if not isinstance(x,str) or len(x)>n or any(ord(c)<32 for c in x): raise ValueError('invalid metadata field')
    return x

def validate(m):
    m=dict(m)
    for k in FIELDS:
        if k!='port': m[k]=bounded(m[k],2048 if k=='notes' else 256)
    if not m['label'] or not (m['hostname'] or m['ip']): raise ValueError('label and hostname or IP required')
    if m['ip']: m['ip']=str(ipaddress.ip_address(m['ip']))
    if m['hostname'] and not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,252}',m['hostname']): raise ValueError('invalid hostname')
    if m['protocol'] not in PROTOCOLS or m['auth'] not in AUTH or not 1<=m['port']<=65535: raise ValueError('invalid protocol, auth or port')
    if m['protocol'] in ('ssh','sftp','rdp','smb','database') and not m['login']: raise ValueError('login required')
    return m

class Registry:
    def __init__(self,store):
        self.s=store
        with store.tx() as c:
            for stmt in SCHEMA: c.execute(stmt)
    def save(self,profile,ref,meta,secret=None):
        ident(profile); ident(ref); m=validate(meta)
        with self.s.tx() as c:
            existing=c.execute('SELECT 1 FROM vault WHERE key=?',(ref,)).fetchone()
            if secret is not None:
                if existing: raise ValueError('secret reference already exists; use link or existing vault rotation')
                if not secret or len(secret.encode())>65536: raise ValueError('invalid secret length')
                nonce=os.urandom(12)
                cipher=AESGCM((self.s.root/'vault.key').read_bytes()).encrypt(nonce,secret.encode(),ref.encode())
                c.execute('INSERT INTO vault VALUES(?,?,?,?)',(ref,nonce,cipher,now()))
                self.s.audit(c,'admin','vault_write',ref)
            elif not existing: raise ValueError('secret reference does not exist')
            prev=c.execute('SELECT created FROM credential_profiles WHERE id=?',(profile,)).fetchone()
            t=now()
            c.execute('''INSERT INTO credential_profiles VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(id) DO UPDATE SET secret_ref=excluded.secret_ref,label=excluded.label,hostname=excluded.hostname,ip=excluded.ip,port=excluded.port,protocol=excluded.protocol,login=excluded.login,auth=excluded.auth,purpose=excluded.purpose,notes=excluded.notes,updated=excluded.updated''',
            (profile,ref,*(m[k] for k in FIELDS),prev['created'] if prev else t,t))
            self.s.audit(c,'admin','credential_profile_write',profile)
    def list(self,query=''):
        with self.s.tx() as c:
            rows=c.execute('''SELECT p.*, (SELECT ts FROM credential_usage u WHERE u.profile_id=p.id ORDER BY seq DESC LIMIT 1) AS last_used,
              (SELECT outcome FROM credential_usage u WHERE u.profile_id=p.id ORDER BY seq DESC LIMIT 1) AS last_outcome
              FROM credential_profiles p ORDER BY p.id''').fetchall()
        q=query.casefold(); return [dict(r) for r in rows if q in ' '.join(str(r[k]) for k in ('id','label','hostname','ip','login','protocol','purpose','notes')).casefold()]
    def record(self,profile,target,operation,outcome):
        ident(profile); bounded(target,256); bounded(operation,128)
        if not target or not operation or outcome not in ('success','failure','unknown'): raise ValueError('invalid usage event')
        with self.s.tx() as c:
            if not c.execute('SELECT 1 FROM credential_profiles WHERE id=?',(profile,)).fetchone(): raise ValueError('profile not found')
            c.execute('INSERT INTO credential_usage(profile_id,ts,target,operation,outcome) VALUES(?,?,?,?,?)',(profile,now(),target,operation,outcome))
            self.s.audit(c,'admin','credential_usage_'+outcome,profile)
    def history(self,profile,limit=50):
        ident(profile)
        if not 1<=limit<=1000: raise ValueError('invalid history limit')
        with self.s.tx() as c: return [dict(r) for r in c.execute('SELECT * FROM credential_usage WHERE profile_id=? ORDER BY seq DESC LIMIT ?',(profile,limit))]

def main():
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--data',default=os.getenv('CG_DATA','/data')); sub=p.add_subparsers(dest='cmd',required=True)
    for cmd in ('link','add'):
        a=sub.add_parser(cmd); a.add_argument('id'); a.add_argument('--secret-ref',required=True)
        a.add_argument('--label',required=True); a.add_argument('--hostname',default=''); a.add_argument('--ip',default=''); a.add_argument('--port',type=int,required=True); a.add_argument('--protocol',choices=PROTOCOLS,required=True); a.add_argument('--login',default=''); a.add_argument('--auth',choices=AUTH,default='password'); a.add_argument('--purpose',default=''); a.add_argument('--notes',default='')
    a=sub.add_parser('list'); a.add_argument('query',nargs='?',default='')
    a=sub.add_parser('record'); a.add_argument('id'); a.add_argument('--target',required=True); a.add_argument('--operation',required=True); a.add_argument('--outcome',required=True,choices=('success','failure','unknown'))
    a=sub.add_parser('history'); a.add_argument('id'); a.add_argument('--limit',type=int,default=50)
    args=p.parse_args(); r=Registry(Store(args.data))
    if args.cmd in ('link','add'):
        secret=None
        if args.cmd=='add':
            with warnings.catch_warnings():
                warnings.simplefilter('error',getpass.GetPassWarning)
                secret=getpass.getpass('Secret (not echoed): ')
                if secret!=getpass.getpass('Repeat secret: '): raise ValueError('secrets do not match')
        r.save(args.id,args.secret_ref,{k:getattr(args,k) for k in FIELDS},secret); print('Profile saved; secret not printed.')
    elif args.cmd=='list': print(json.dumps(r.list(args.query),ensure_ascii=False,indent=2))
    elif args.cmd=='record': r.record(args.id,args.target,args.operation,args.outcome); print('Usage event recorded.')
    elif args.cmd=='history': print(json.dumps(r.history(args.id,args.limit),ensure_ascii=False,indent=2))

if __name__=='__main__':
    try: main()
    except (ValueError, OSError, getpass.GetPassWarning) as e:
        print('Registry operation failed: '+str(e),file=sys.stderr); sys.exit(1)
