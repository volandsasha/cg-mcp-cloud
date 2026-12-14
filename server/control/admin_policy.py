"""CG privileged policy: fixed lifecycle/deploy actions, exact local grants, no free-form root shell."""
import argparse,json,re,shlex
from connection_registry import canonical_host

ACTIONS=('identity','docker_ps','docker_stats','docker_restart','docker_start','docker_stop',
         'service_status','service_restart','service_start','service_stop','deploy_approved','deploy_status')
# These deployment resources are fixed in server code, never supplied as paths.
DEPLOY_UNITS={'cg-mcp-server':'cg-deploy-mcp.service',
              'cg-control-stage_control_1':'cg-deploy-control.service'}
GLOBAL={
    'identity':('/usr/bin/id','-u'),
    'docker_ps':('/usr/bin/docker','ps','-a'),
    'docker_stats':('/usr/bin/docker','stats','--no-stream'),
}
CONTAINER=re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z')
UNIT=re.compile(r'[A-Za-z0-9][A-Za-z0-9_.@-]{0,119}\.service\Z')

def command(action,resource=''):
    if type(action) is not str or type(resource) is not str:
        raise ValueError('invalid action or resource')
    if action in GLOBAL:
        if resource: raise ValueError('resource not supported for this action')
        return GLOBAL[action]
    if action in ('docker_restart','docker_start','docker_stop') and CONTAINER.fullmatch(resource):
        verb=action.removeprefix('docker_')
        options=('--time','10') if verb in ('restart','stop') else ()
        return ('/usr/bin/docker',verb,*options,'--',resource)
    if action in ('deploy_approved','deploy_status') and resource in DEPLOY_UNITS:
        unit=DEPLOY_UNITS[resource]
        if action=='deploy_approved':
            # Detached systemd job survives the container/API restarting.
            return ('/usr/bin/systemctl','start','--no-block','--',unit)
        return ('/usr/bin/systemctl','show','--no-pager','--property=ActiveState',
                '--property=SubState','--property=Result','--property=ExecMainStatus',
                '--property=InvocationID','--',unit)
    if action=='service_status' and UNIT.fullmatch(resource):
        return ('/usr/bin/systemctl','show','--no-pager','--property=ActiveState','--property=SubState','--property=MainPID','--',resource)
    if action in ('service_restart','service_start','service_stop') and UNIT.fullmatch(resource):
        return ('/usr/bin/systemctl',action.removeprefix('service_'),'--',resource)
    raise ValueError('unsupported action or invalid resource')

def parse(argument):
    if not isinstance(argument,str) or len(argument)>512:
        raise ValueError('invalid administrative operation')
    try:
        p=json.loads(argument,object_pairs_hook=_unique)
    except (ValueError,TypeError): raise ValueError('invalid administrative operation') from None
    if type(p) is not dict or set(p)!={'action','resource'}:
        raise ValueError('expected an action and resource')
    return p['action'],p['resource'],command(p['action'],p['resource'])

def _unique(pairs):
    result={}
    for k,v in pairs:
        if k in result: raise ValueError('duplicate field')
        result[k]=v
    return result

def schema(c):
    c.execute('''CREATE TABLE IF NOT EXISTS sudo_action_policy (
      target TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL, login TEXT NOT NULL,
      action TEXT NOT NULL, resource TEXT NOT NULL,
      PRIMARY KEY(target,host,port,login,action,resource))''')

def resolve(c,target,host,port,login,argument):
    action,resource,argv=parse(argument)
    host=canonical_host(host)
    t=c.execute('SELECT * FROM connection_targets WHERE id=?',(target,)).fetchone()
    if not t or (t['host'],t['port'],t['login'])!=(host,port,login) or 'sudo_exec' not in json.loads(t['operations']):
        raise PermissionError('administrative target not approved')
    if not c.execute('SELECT 1 FROM sudo_action_policy WHERE target=? AND host=? AND port=? AND login=? AND action=? AND resource=?',(target,host,port,login,action,resource)).fetchone():
        raise PermissionError('administrative action/resource not approved')
    return action,resource,argv

def local_change(store,target,action,resource='',allow=True):
    command(action,resource)
    with store.tx() as c:
        schema(c)
        t=c.execute('SELECT * FROM connection_targets WHERE id=?',(target,)).fetchone()
        if t is None or 'sudo_exec' not in json.loads(t['operations']):
            raise ValueError('target must be locally granted sudo_exec first')
        key=(target,t['host'],t['port'],t['login'],action,resource)
        if allow:
            c.execute('INSERT OR IGNORE INTO sudo_action_policy VALUES(?,?,?,?,?,?)',key)
        else:
            c.execute('DELETE FROM sudo_action_policy WHERE target=? AND host=? AND port=? AND login=? AND action=? AND resource=?',key)
        store.audit(c,'admin','sudo_policy_allow' if allow else 'sudo_policy_revoke',target+':'+action+':'+resource)

def visible(c):
    schema(c)
    rows=c.execute('''SELECT p.target,p.action,p.resource,t.operations FROM sudo_action_policy p JOIN connection_targets t
      ON t.id=p.target AND t.host=p.host AND t.port=p.port AND t.login=p.login
      ORDER BY p.target,p.action,p.resource''').fetchall()
    return [{k:r[k] for k in ('target','action','resource')} for r in rows if 'sudo_exec' in json.loads(r['operations'])]

def main():
    from control import Store
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='cmd',required=True)
    for name in ('allow','revoke'):
        a=sub.add_parser(name);a.add_argument('target');a.add_argument('action',choices=ACTIONS);a.add_argument('resource',nargs='?',default='')
    sub.add_parser('list')
    args=p.parse_args();s=Store('/data')
    if args.cmd=='list':
        with s.tx() as c: print(json.dumps(visible(c),ensure_ascii=False))
    else:
        local_change(s,args.target,args.action,args.resource,args.cmd=='allow')
        print('Policy updated:',args.target,args.action,args.resource)
if __name__=='__main__': main()
