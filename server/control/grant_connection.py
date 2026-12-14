"""Local administrator only; grant an explicit target, no secret values involved."""
import argparse,os
from pathlib import Path
from control import Store
from connection_api import Service
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('target');p.add_argument('host');p.add_argument('login');p.add_argument('--port',type=int,default=22);p.add_argument('--operation',action='append',choices=['ssh_exec','sftp_stat','sudo_diagnostics','sudo_exec'],required=True)
a=p.parse_args(); data=Path(os.getenv('CG_DATA','/data'))
if not (data/'control.sqlite3').is_file(): p.error('existing database required')
# Do not mark any live requests interrupted when called separately from core.
s=Service(Store(data),'/app/known_hosts.cg',recover=False)
s.grant(a.target,a.host,a.port,a.login,a.operation)
print('Authorized target:',a.target,', '.join(a.operation))
