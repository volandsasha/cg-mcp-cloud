"""Local, explicitly invoked SSH/SFTP executor. No secret-export endpoint. Sudo supports fixed diagnostics only."""
import argparse, json, os, socket, time, secrets, shlex
from pathlib import Path
from control import Store
from connection_registry import Connections, canonical_host
import admin_policy

MAX_OUTPUT = 256 * 1024
SUDO_ACTIONS = {'identity':'/usr/bin/id -u', 'docker_ps':'/usr/bin/docker ps -a', 'docker_stats':'/usr/bin/docker stats --no-stream'}

def validate_admin_command(command):
    admin_policy.parse(command)

class SSHTransport:
    def __init__(self, host, port, known_hosts):
        import paramiko
        self.p = paramiko
        self.t = None
        self.sock = socket.create_connection((host, port), timeout=10)
        try:
            self.t = paramiko.Transport(self.sock)
            self.t.start_client(timeout=10)
            hosts = paramiko.HostKeys(str(known_hosts))
            keyname = host if port == 22 else f'[{host}]:{port}'
            if not hosts.check(keyname, self.t.get_remote_server_key()):
                raise ValueError('unverified host key')
        except BaseException:
            self.close()
            raise
    def authenticate(self, login, secret):
        try:
            self.t.auth_password(login, secret, fallback=False)
            return self.t.is_authenticated()
        except self.p.AuthenticationException:
            return False
    def execute(self, command):
        channel = self.t.open_session(timeout=10)
        try:
            channel.settimeout(10)
            channel.exec_command(command)
            buffers = [bytearray(), bytearray()]
            deadline = time.monotonic()+30
            while True:
                for ready, recv, buf in ((channel.recv_ready,channel.recv,buffers[0]),(channel.recv_stderr_ready,channel.recv_stderr,buffers[1])):
                    if ready():
                        buf.extend(recv(32768))
                        if sum(map(len,buffers)) > MAX_OUTPUT: raise ValueError('output limit')
                if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                    return {'exit_code':channel.recv_exit_status(),'stdout':buffers[0].decode('utf-8','replace'),'stderr':buffers[1].decode('utf-8','replace')}
                if time.monotonic() >= deadline: raise TimeoutError('command timeout')
                time.sleep(.02)
        finally: channel.close()
    def sudo_diagnostic(self, action, password):
        if action not in SUDO_ACTIONS:
            raise ValueError('unsupported diagnostic')
        return self._sudo_command(SUDO_ACTIONS[action],password)
    def sudo_exec(self, argv, password):
        # Only a fixed argv produced by admin_policy.resolve reaches this method.
        return self._sudo_command(shlex.join(argv),password)
    def _sudo_command(self, command, password):
        if not password or any(c in password for c in '\r\n\x00'):
            raise ValueError('invalid sudo password')
        prompt='CG-SUDO-'+secrets.token_hex(16)+': '
        marker=prompt.encode()
        channel=self.t.open_session(timeout=10)
        try:
            channel.settimeout(10)
            channel.exec_command("sudo -S -k -p '"+prompt+"' -- "+command)
            out,err=bytearray(),bytearray(); sent=False
            deadline=time.monotonic()+45
            while True:
                if channel.recv_ready(): out.extend(channel.recv(32768))
                if channel.recv_stderr_ready(): err.extend(channel.recv_stderr(32768))
                if marker in err:
                    if sent: raise PermissionError('sudo authentication rejected')
                    err=bytearray(bytes(err).replace(marker,b'',1))
                    channel.sendall((password+'\n').encode())
                    channel.shutdown_write(); sent=True
                if len(out)+len(err)>MAX_OUTPUT: raise ValueError('output limit')
                if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                    return {'exit_code':channel.recv_exit_status(),'stdout':out.decode('utf-8','replace'),'stderr':err.decode('utf-8','replace')}
                if time.monotonic()>=deadline: raise TimeoutError('sudo diagnostic timeout')
                time.sleep(.02)
        finally: channel.close()
    def stat(self, path):
        with self.p.SFTPClient.from_transport(self.t) as sftp:
            sftp.get_channel().settimeout(10)
            x=sftp.stat(path)
            return {'size':x.st_size,'mode':x.st_mode,'mtime':x.st_mtime}
    def close(self):
        if self.t is not None: self.t.close()
        self.sock.close()

class Executor:
    def __init__(self, store, known_hosts, transport=SSHTransport):
        self.store=store; self.c=Connections(store); self.known_hosts=Path(known_hosts); self.transport=transport
        with store.tx() as db: admin_policy.schema(db)
    def run(self, target, host, port, login, operation, argument, profile=None):
        if operation=='sudo_diagnostics': return self.run_sudo(target,host,port,login,argument,profile)
        if operation=='sudo_exec': return self.run_sudo(target,host,port,login,argument,profile,administrative=True)
        if operation not in ('ssh_exec','sftp_stat'): raise ValueError('unsupported operation')
        if not login or not isinstance(argument,str) or not argument or len(argument)>8192: raise ValueError('invalid operation arguments')
        host=canonical_host(host)
        protocol,purpose=('ssh','ssh_login') if operation=='ssh_exec' else ('sftp','workspace_files')
        args=(target,host,port,protocol,login,purpose)
        result=self.c.resolve(*args)
        public=result['candidates']
        if not result['profile_id'] and profile is None:
            return {'status':result['status'],'candidates':public}
        selected=profile or result['profile_id']
        if not any(x['id']==selected and x['auth']=='password' for x in public):
            return {'status':'profile_not_eligible','candidates':public}
        if profile is not None: self.c.record(selected,*args,'selected')
        conn=None; secret=None; authenticated=False
        try:
            # Verify server identity before decrypting or transmitting a password.
            conn=self.transport(host,port,self.known_hosts)
            # Recheck the exact target policy after the network handshake.
            with self.store.tx() as db:
                row=next((x for x in self.c._eligible(db,host,port,protocol,login,purpose) if x['id']==selected and x['auth']=='password'),None)
                if row is None: raise ValueError('profile changed')
                ref=row['secret_ref']
            secret=self.store.vault_get_local(ref)
            if not conn.authenticate(login,secret):
                self.c.record(selected,*args,'rejected')
                self.c.r.record(selected,target,operation,'failure')
                return {'status':'authentication_rejected','profile_id':selected}
            authenticated=True
            self.c.record(selected,*args,'accepted')
            output=conn.execute(argument) if operation=='ssh_exec' else conn.stat(argument)
            outcome='success' if output.get('exit_code',0)==0 else 'failure'
            self.c.r.record(selected,target,operation,outcome)
            # Do not return the credential, even if echoed by the peer.
            output={k:(v.replace(secret,'[REDACTED]') if isinstance(v,str) and secret else v) for k,v in output.items()}
            return {'status':outcome,'profile_id':selected,'result':output}
        except Exception:
            if not authenticated: self.c.record(selected,*args,'unknown')
            self.c.r.record(selected,target,operation,'failure')
            return {'status':'operation_failed' if authenticated else 'connection_failed','profile_id':selected}
        finally:
            secret=None
            if conn is not None: conn.close()

    def run_sudo(self,target,host,port,login,action,profile=None,administrative=False):
        if administrative: validate_admin_command(action)
        elif action not in SUDO_ACTIONS: raise ValueError('unsupported diagnostic')
        usage_operation='sudo_exec' if administrative else 'sudo_'+action
        host=canonical_host(host)
        if administrative:
            with self.store.tx() as db: admin_policy.resolve(db,target,host,port,login,action)
        ssh_args=(target,host,port,'ssh',login,'ssh_login')
        sudo_args=(target,host,port,'ssh',login,'sudo')
        sr=self.c.resolve(*ssh_args); pr=self.c.resolve(*sudo_args)
        if not sr['profile_id']:
            return {'status':sr['status'],'role':'ssh','candidates':sr['candidates']}
        sid=sr['profile_id']; pid=profile or pr['profile_id']
        if pid is None:
            return {'status':pr['status'],'role':'sudo','candidates':pr['candidates']}
        if sid==pid or not any(x['id']==pid and x['auth']=='password' for x in pr['candidates']):
            return {'status':'sudo_profile_not_eligible'}
        conn=None; ssh_secret=None; sudo_secret=None; authenticated=False; attempted=False
        try:
            conn=self.transport(host,port,self.known_hosts)
            with self.store.tx() as db:
                def ref(args,selected):
                    _,h,p,proto,l,purpose=args
                    row=next((r for r in self.c._eligible(db,h,p,proto,l,purpose) if r['id']==selected and r['auth']=='password'),None)
                    if row is None: raise ValueError('profile changed')
                    return row['secret_ref']
                ssh_ref=ref(ssh_args,sid); sudo_ref=ref(sudo_args,pid)
            ssh_secret=self.store.vault_get_local(ssh_ref)
            if not conn.authenticate(login,ssh_secret):
                self.c.record(sid,*ssh_args,'rejected');self.c.r.record(sid,target,'ssh_login','failure')
                return {'status':'authentication_rejected','role':'ssh','profile_id':sid}
            authenticated=True;self.c.record(sid,*ssh_args,'accepted')
            self.c.r.record(sid,target,'ssh_login','success')
            with self.store.tx() as db:
                sudo_ref=ref(sudo_args,pid)
                if administrative: _,_,argv=admin_policy.resolve(db,target,host,port,login,action)
            sudo_secret=self.store.vault_get_local(sudo_ref)
            attempted=True
            output=conn.sudo_exec(argv,sudo_secret) if administrative else conn.sudo_diagnostic(action,sudo_secret)
            outcome='success' if output.get('exit_code')==0 else 'failure'
            self.c.record(pid,*sudo_args,'accepted' if outcome=='success' else 'unknown')
            self.c.r.record(pid,target,usage_operation,outcome)
            for k,v in output.items():
                if isinstance(v,str):
                    for secret in (ssh_secret,sudo_secret):
                        if secret: v=v.replace(secret,'[REDACTED]')
                    output[k]=v
            return {'status':outcome,'profile_id':pid,'result':output}
        except Exception as e:
            if attempted:
                self.c.record(pid,*sudo_args,'rejected' if isinstance(e,PermissionError) else 'unknown')
                self.c.r.record(pid,target,usage_operation,'failure')
            elif not authenticated:
                self.c.record(sid,*ssh_args,'unknown')
            return {'status':'sudo_failed' if attempted else 'connection_failed','profile_id':pid}
        finally:
            ssh_secret=sudo_secret=None
            if conn is not None: conn.close()

def main():
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--data',default='/data');p.add_argument('--known-hosts',required=True)
    p.add_argument('--target',required=True);p.add_argument('--host',required=True);p.add_argument('--port',type=int,default=22);p.add_argument('--login',required=True);p.add_argument('--profile')
    p.add_argument('operation',choices=['ssh_exec','sftp_stat']);p.add_argument('argument')
    a=p.parse_args()
    if not (Path(a.data)/'control.sqlite3').is_file() or not Path(a.known_hosts).is_file(): p.error('existing database and verified known_hosts required')
    result=Executor(Store(a.data),a.known_hosts).run(a.target,a.host,a.port,a.login,a.operation,a.argument,a.profile)
    print(json.dumps(result,ensure_ascii=False)); return 0 if result['status']=='success' else 1
if __name__=='__main__': raise SystemExit(main())
