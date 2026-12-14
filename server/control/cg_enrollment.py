"""Persistent SSH trust and locally approved enrollment; no secret-export interface."""
import argparse, base64, fcntl, getpass, hashlib, ipaddress, os, re, shutil, socket, tempfile
from pathlib import Path

def fingerprint(key):
    return 'SHA256:'+base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip('=')

def known_hosts(store, seed='/app/known_hosts.cg'):
    path=store.root/'ssh_known_hosts'
    with (store.root/'ssh_known_hosts.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if not path.exists():
            fd,tmp=tempfile.mkstemp(dir=store.root,prefix='.ssh_hosts-')
            try:
                with os.fdopen(fd,'wb') as out, open(seed,'rb') as src: shutil.copyfileobj(src,out)
                os.replace(tmp,path)
            finally:
                if os.path.exists(tmp): os.unlink(tmp)
    return path

def pin(store,path,host,port,key,expected):
    import paramiko
    if fingerprint(key)!=expected: raise ValueError('Host fingerprint mismatch')
    name=host if port==22 else f'[{host}]:{port}'
    with (store.root/'ssh_known_hosts.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        hosts=paramiko.HostKeys(str(path))
        if name in hosts:
            if not hosts.check(name,key): raise ValueError('Existing host key differs; local rotation required')
            return False
        fd,tmp=tempfile.mkstemp(dir=store.root,prefix='.ssh_hosts-')
        try:
            with os.fdopen(fd,'wb') as out:
                old=path.read_bytes()
                out.write(old)
                if old and not old.endswith(b'\n'): out.write(b'\n')
                out.write(f'{name} {key.get_name()} {key.get_base64()}\n'.encode())
            os.replace(tmp,path)
        finally:
            if os.path.exists(tmp): os.unlink(tmp)
        return True

def discover(host,port,timeout=8):
    import paramiko
    sock=socket.create_connection((host,port),timeout)
    transport=paramiko.Transport(sock)
    try:
        transport.start_client(timeout=timeout)
        return transport.get_remote_server_key()
    finally:
        transport.close()
        sock.close()

def snapshot(p):
    from credential_registry import ident
    ident(p['id'])
    host=str(ipaddress.ip_address(p['ip']))
    if p['protocol']!='ssh' or p['auth']!='password' or p['purpose'].casefold()!='ssh':
        raise ValueError('Only explicitly saved SSH login profiles are eligible')
    return (p['id'],host,p['port'],p['login'],p['secret_ref'])

def schema(c):
    c.execute('CREATE TABLE IF NOT EXISTS ssh_enrollment_approval (profile_id TEXT PRIMARY KEY REFERENCES credential_profiles(id),host TEXT NOT NULL,port INTEGER NOT NULL,login TEXT NOT NULL,secret_ref TEXT NOT NULL)')

def approve(store,profile):
    from credential_registry import Registry
    Registry(store)
    with store.tx() as c:
        schema(c)
        p=c.execute('SELECT * FROM credential_profiles WHERE id=?',(profile,)).fetchone()
        if p is None: raise ValueError('Unknown local profile')
        data=snapshot(p)
        c.execute('INSERT INTO ssh_enrollment_approval VALUES(?,?,?,?,?) ON CONFLICT(profile_id) DO UPDATE SET host=excluded.host,port=excluded.port,login=excluded.login,secret_ref=excluded.secret_ref',data)
        store.audit(c,'admin','ssh_enrollment_approved',profile)

def approved(store,profile):
    with store.tx() as c:
        schema(c)
        a=c.execute('SELECT * FROM ssh_enrollment_approval WHERE profile_id=?',(profile,)).fetchone()
        p=c.execute('SELECT * FROM credential_profiles WHERE id=?',(profile,)).fetchone()
        if a is None or p is None or tuple(a)!=snapshot(p):
            raise ValueError('Local enrollment approval required')
        return snapshot(p)

def enroll(service,profile,expected):
    from connection_executor import SSHTransport
    from connection_registry import Connections
    if not re.fullmatch(r'SHA256:[A-Za-z0-9+/]{43}',expected): raise ValueError('Invalid fingerprint')
    store=service.s
    path=known_hosts(store)
    with (store.root/'ssh_enrollment.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        ident,host,port,login,ref=approved(store,profile)
        existing=next((t for t in service.targets() if t['id']==ident),None)
        if existing and (existing['host'],existing['port'],existing['login'])!=(host,port,login):
            raise ValueError('Target metadata conflict')
        key=discover(host,port)
        pin(store,path,host,port,key,expected)
        conn=SSHTransport(host,port,path)
        secret=None
        try:
            if approved(store,profile)!=(ident,host,port,login,ref): raise ValueError('Approval changed')
            secret=store.vault_get_local(ref)
            if not conn.authenticate(login,secret): return {'status':'authentication_rejected','profile':profile}
        finally:
            secret=None
            conn.close()
        v=Connections(store)
        with store.tx() as c:
            policy=c.execute('SELECT * FROM credential_profile_policy WHERE profile_id=?',(ident,)).fetchone()
        if policy:
            import json
            v.configure(ident,policy['scope'],list(set(json.loads(policy['purposes']))|{'ssh_login'}))
        else:
            v.configure(ident,ident+' '+host,['ssh_login'])
        service.grant(ident,host,port,login,list(set((existing or {}).get('operations',[]))|{'ssh_exec'}))
        v.record(ident,ident,host,port,'ssh',login,'ssh_login','accepted')
        v.r.record(ident,ident,'ssh_enrollment','success')
        return {'status':'success','target':ident,'host':host,'port':port,'login':login,'fingerprint':expected}

def main():
    from control import Store
    from credential_registry import Registry
    p=argparse.ArgumentParser()
    s=p.add_subparsers(dest='action',required=True)
    a=s.add_parser('approve-existing'); a.add_argument('profile')
    a=s.add_parser('add'); a.add_argument('profile'); a.add_argument('host'); a.add_argument('login'); a.add_argument('--port',type=int,default=22)
    a=s.add_parser('finish'); a.add_argument('profile'); a.add_argument('fingerprint')
    args=p.parse_args()
    store=Store('/data')
    if args.action=='finish':
        from connection_api import Service
        import json
        service=Service(store,known_hosts(store),recover=False)
        try: result=enroll(service,args.profile,args.fingerprint)
        finally: service.pool.shutdown()
        print(json.dumps(result,ensure_ascii=False))
        if result.get('status')!='success': raise SystemExit(1)
        return
    if args.action=='add':
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter('error',getpass.GetPassWarning)
            secret=getpass.getpass('SSH password (not echoed): ')
            if secret!=getpass.getpass('Repeat password: '): raise ValueError('Passwords do not match')
        Registry(store).save(args.profile,args.profile+'-ssh',dict(label=args.profile,hostname='',ip=args.host,port=args.port,protocol='ssh',login=args.login,auth='password',purpose='SSH',notes=''),secret)
        secret=None
    approve(store,args.profile)
    print('Local enrollment approved; password not returned.')



def probe(service,profile):
    import paramiko
    _,host,port,login,_=approved(service.s,profile)
    path=known_hosts(service.s)
    key=discover(host,port)
    name=host if port==22 else f'[{host}]:{port}'
    hosts=paramiko.HostKeys(str(path))
    if name in hosts and not hosts.check(name,key):
        return {'status':'host_key_changed','profile':profile,'host':host}
    return {'status':'confirmation_required','profile':profile,'host':host,'port':port,'login':login,'fingerprint':fingerprint(key),'note':'Confirm fingerprint independently before enrollment. No password sent.'}

def schedule(service,profile,request_id,expected=None):
    import json
    from fastapi import HTTPException
    from control import enc,now
    from concurrent.futures import TimeoutError
    fp=hashlib.sha256(enc({'operation':'ssh_enrollment','profile':profile,'fingerprint':expected}).encode()).hexdigest()
    with service.lock:
        with service.s.tx() as c:
            old=c.execute('SELECT * FROM connection_requests WHERE id=?',(request_id,)).fetchone()
            if old:
                if old['fingerprint']!=fp: raise HTTPException(409,'request ID conflict')
                return service.public(old)
        try: approved(service.s,profile)
        except ValueError: raise HTTPException(403,'local enrollment approval required') from None
        with service.s.tx() as c:
            if c.execute("SELECT COUNT(*) FROM connection_requests WHERE state='RUNNING'").fetchone()[0]>=2: raise HTTPException(429,'connection executor busy')
            stamp=now()
            c.execute('INSERT INTO connection_requests VALUES(?,?,?,?,?,?,?,NULL)',(request_id,fp,profile,'ssh_enrollment','RUNNING',stamp,stamp))
            service.s.audit(c,'operator','ssh_enrollment_request',request_id)
        def work():
            try:
                result=probe(service,profile) if expected is None else enroll(service,profile,expected)
            except ValueError as e:
                safe={'Host fingerprint mismatch','Existing host key differs; local rotation required','Local enrollment approval required','Target metadata conflict','Approval changed','Invalid fingerprint'}
                result={'status':'enrollment_rejected','reason':str(e) if str(e) in safe else 'Validation failed'}
            except Exception:
                result={'status':'enrollment_failed','note':'Check connectivity and local approval; do not retry authentication automatically.'}
            with service.s.tx() as c:
                c.execute("UPDATE connection_requests SET state='DONE',result=?,updated=? WHERE id=? AND state='RUNNING'",(enc(result),now(),request_id))
        try: future=service.pool.submit(work)
        except RuntimeError:
            with service.s.tx() as c: c.execute("UPDATE connection_requests SET state='UNKNOWN',updated=? WHERE id=? AND state='RUNNING'",(now(),request_id))
            raise HTTPException(503,'executor unavailable')
    try: future.result(timeout=4)
    except TimeoutError: pass
    return service.status(request_id)

def pending(service):
    with service.s.tx() as c:
        schema(c)
        rows=c.execute('SELECT p.* FROM credential_profiles p JOIN ssh_enrollment_approval a ON a.profile_id=p.id WHERE NOT EXISTS(SELECT 1 FROM connection_targets t WHERE t.id=p.id)').fetchall()
    result=[]
    for p in rows:
        try:
            ident,host,port,login,_=approved(service.s,p['id'])
            result.append({'id':ident,'host':host,'port':port,'login':login})
        except ValueError: pass
    return result

if __name__=='__main__': main()
