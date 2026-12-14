"""Conservative cross-project matching. Explicit network scopes, never guess DNS identity."""
import ipaddress, re,time
from registry import text
from snapshots import Snapshots
from freshness import remote_status
def address(host,port,scheme):
 host=text(host,253).lower().rstrip('.')
 try:host=ipaddress.ip_address(host).compressed
 except ValueError:
  if not re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?',host):raise ValueError('invalid hostname')
 if type(port) is not int or not 1<=port<=65535 or scheme not in ('http','https','ws','wss'):raise ValueError('invalid endpoint')
 return host,port,scheme
class Topology:
 def __init__(self,g):
  self.g=g;self.s=Snapshots(g)
  with g.tx() as c:
   c.execute("""CREATE TABLE IF NOT EXISTS network_scopes(binding TEXT PRIMARY KEY REFERENCES bindings(id),scope TEXT NOT NULL)""")
   c.execute("""CREATE TABLE IF NOT EXISTS service_endpoints(node TEXT NOT NULL REFERENCES nodes(id),scope TEXT NOT NULL,host TEXT NOT NULL,port INTEGER NOT NULL,scheme TEXT NOT NULL,PRIMARY KEY(node,scope,host,port,scheme))""")
 def set_scope(self,binding,scope):
  scope=text(scope,128)
  with self.g.tx() as c:
   if not c.execute('SELECT 1 FROM bindings WHERE id=?',(binding,)).fetchone():raise ValueError('unknown binding')
   c.execute('INSERT INTO network_scopes VALUES(?,?) ON CONFLICT(binding) DO UPDATE SET scope=excluded.scope',(binding,scope))
   self.g.audit(c,'network_scope',{'binding':binding,'scope':scope})
 def endpoint(self,node,scope,host,port,scheme):
  scope=text(scope,128);host,port,scheme=address(host,port,scheme)
  # Localhost aliases are not safe across workspaces in a shared network.
  if host=='localhost' or host.endswith('.localhost'):raise ValueError('loopback requires a device-specific scope')
  try:
   if ipaddress.ip_address(host).is_loopback:raise ValueError('loopback endpoints not supported')
  except ValueError as e:
   if str(e)=='loopback endpoints not supported':raise
  with self.g.tx() as c:
   if self.g.node(c,node)['kind'] not in ('service','api'):raise ValueError('endpoint requires service or API')
   c.execute('INSERT OR IGNORE INTO service_endpoints VALUES(?,?,?,?,?)',(node,scope,host,port,scheme))
   self.g.audit(c,'endpoint_register',{'node':node,'scope':scope,'host':host,'port':port,'scheme':scheme})
 def candidates(self,max_rows=500):
  if not 1<=max_rows<=5000:raise ValueError('invalid result limit')
  # One consistent read transaction across snapshot and endpoint tables.
  with self.g.tx() as c:return self._candidates(c,max_rows)
 def _candidates(self,c,max_rows):
  rows=c.execute("""SELECT b.id binding,b.node,ns.scope FROM bindings b JOIN network_scopes ns ON b.id=ns.binding ORDER BY b.id""").fetchall()
  out=[];ambiguous=[];stale=[];truncated=False
  import json
  for r in rows:
   last=c.execute('SELECT rev,complete,facts FROM snapshots WHERE binding=? ORDER BY rev DESC LIMIT 1',(r['binding'],)).fetchone()
   sync=remote_status(c,r['binding'])
   if not last or not last['complete'] or (sync and sync['stale']):
    stale.append(r['binding']);continue
   for f in json.loads(last['facts']):
    if f.get('kind')!='endpoint':continue
    ep=f['value']
    try:host,port,scheme=address(ep['host'],ep['port'],ep['scheme'])
    except (KeyError,ValueError,TypeError):continue
    hits=c.execute('SELECT node FROM service_endpoints WHERE scope=? AND host=? AND port=? AND scheme=? ORDER BY node',(r['scope'],host,port,scheme)).fetchall()
    ids=[h['node'] for h in hits]
    if len(ids)>1:
     if len(ambiguous)<max_rows:ambiguous.append({'binding':r['binding'],'host':host,'port':port,'possible_nodes':ids[:50]})
     else:truncated=True
     continue
    if len(ids)!=1 or ids[0]==r['node']:continue
    if len(out)>=max_rows:truncated=True;continue
    out.append({'source':r['node'],'target':ids[0],'relation':'calls','status':'candidate','binding':r['binding'],'snapshot_revision':last['rev'],'evidence':{'path':f.get('path'),'line':f.get('line'),'sha256':f.get('sha256')},'endpoint':{'scheme':scheme,'host':host,'port':port,'path':ep.get('path')}})
  return {'candidates':out,'ambiguous':ambiguous,'stale_bindings':stale,'truncated':truncated,'scope':'registered exact endpoint matches only'}
