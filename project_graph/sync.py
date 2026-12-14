"""Central snapshot intake; caller identity must come from authenticated transport."""
import hashlib,re,time,uuid
from registry import Conflict,encode
from snapshots import Snapshots
CAP=32*1024*1024
HASH=re.compile(r'[a-f0-9]{64}\Z')
def digest(value):return hashlib.sha256(encode(value).encode()).hexdigest()
def path_ok(p):
 return isinstance(p,str) and 0<len(p)<=1024 and not any(x in p for x in ('\\','\x00',':')) and not p.startswith('/') and all(x not in ('','.','..') for x in p.split('/'))
def validate(payload):
 if not isinstance(payload,dict) or set(payload)!={'manifest','facts','errors','complete'} or type(payload['complete']) is not bool:raise ValueError('bad snapshot')
 if len(encode(payload).encode())>CAP:raise ValueError('snapshot too large')
 m,f,e=(payload[k] for k in ('manifest','facts','errors'))
 if not all(isinstance(v,list) for v in (m,f,e)) or len(m)>10000 or len(f)>50002 or len(e)>10000:raise ValueError('snapshot budget')
 if payload['complete'] and e:raise ValueError('complete snapshot contains errors')
 hashes={}
 for row in m:
  if not isinstance(row,dict) or set(row)-{'path','sha256','bytes'} or not path_ok(row.get('path')) or not isinstance(row.get('sha256'),str) or not HASH.fullmatch(row['sha256']) or row['path'] in hashes:raise ValueError('bad manifest')
  if 'bytes' in row and (type(row['bytes']) is not int or not 0<=row['bytes']<=2*1024*1024):raise ValueError('bad file size')
  hashes[row['path']]=row['sha256']
 for row in f:
  if not isinstance(row,dict):raise ValueError('bad fact')
  k=row.get('kind')
  if k=='scanner_version':
   if type(row.get('version')) is not int:raise ValueError('bad version')
   continue
  if k=='graphify_index':
   g=row.get('value')
   if not isinstance(g,dict) or not isinstance(g.get('manifest'),dict) or any(hashes.get(p)!=h for p,h in g['manifest'].items()):raise ValueError('graph manifest mismatch')
   nodes,edges=g.get('nodes'),g.get('edges')
   if not isinstance(nodes,list) or not isinstance(edges,list) or len(nodes)>200000 or len(edges)>500000:raise ValueError('graph budget')
   ids=set()
   for n in nodes:
    if not isinstance(n,dict) or not isinstance(n.get('id'),str) or n['id'] in ids:raise ValueError('graph identity')
    ids.add(n['id'])
   for item in nodes+edges:
    if not isinstance(item,dict):raise ValueError('bad graph item')
    p=item.get('evidence')
    if p is not None and (not isinstance(p,dict) or not isinstance(p.get('path'),str) or p['path'] not in hashes or hashes[p['path']]!=p.get('sha256')):raise ValueError('graph evidence mismatch')
   for edge in edges:
    if edge.get('source') not in ids or edge.get('target') not in ids or edge.get('status') not in ('candidate','observed_static'):raise ValueError('invalid graph edge')
    if edge['status']=='observed_static' and not edge.get('evidence'):raise ValueError('missing evidence')
   continue
  if k not in {'import','queue','http_client','endpoint','package','service','service_dependency','service_port'}:raise ValueError('unknown fact kind')
  if not isinstance(row.get('path'),str) or row['path'] not in hashes or hashes[row['path']]!=row.get('sha256') or row.get('status')!='observed_static':raise ValueError('fact evidence mismatch')
  if 'line' in row and (type(row['line']) is not int or row['line']<1):raise ValueError('bad line')
  if 'line' not in row and not isinstance(row.get('locator'),str):raise ValueError('missing locator')
  if k=='endpoint':
   from topology import address
   v=row.get('value')
   if not isinstance(v,dict):raise ValueError('bad endpoint')
   address(v.get('host'),v.get('port'),v.get('scheme'))
 return payload
class Intake:
 def __init__(self,g):
  self.g=g;Snapshots(g)
  with g.tx() as c:
   c.execute('CREATE TABLE IF NOT EXISTS sync_grants(binding TEXT PRIMARY KEY REFERENCES bindings(id),device TEXT NOT NULL,epoch TEXT NOT NULL,enabled INTEGER NOT NULL,last_seq INTEGER NOT NULL)')
   c.execute('CREATE TABLE IF NOT EXISTS sync_receipts(binding TEXT NOT NULL,epoch TEXT NOT NULL,seq INTEGER NOT NULL,sha256 TEXT NOT NULL,central_rev INTEGER NOT NULL,PRIMARY KEY(binding,epoch,seq))')
   c.execute('CREATE TABLE IF NOT EXISTS sync_freshness(binding TEXT PRIMARY KEY REFERENCES bindings(id),epoch TEXT NOT NULL,at REAL NOT NULL,seq INTEGER NOT NULL)')
 def grant(self,binding,device):
  with self.g.tx() as c:
   b=c.execute('SELECT device FROM bindings WHERE id=?',(binding,)).fetchone()
   if not b or b['device']!=device:raise ValueError('binding ownership mismatch')
   old=c.execute('SELECT * FROM sync_grants WHERE binding=?',(binding,)).fetchone()
   if old and old['enabled']:return old['epoch']
   epoch=uuid.uuid4().hex
   c.execute('INSERT INTO sync_grants VALUES(?,?,?,1,0) ON CONFLICT(binding) DO UPDATE SET device=excluded.device,epoch=excluded.epoch,enabled=1,last_seq=0',(binding,device,epoch))
   self.g.audit(c,'sync_grant',{'binding':binding,'device':device,'epoch':epoch});return epoch
 def revoke(self,binding):
  with self.g.tx() as c:
   c.execute('UPDATE sync_grants SET enabled=0 WHERE binding=?',(binding,))
   self.g.audit(c,'sync_revoke',{'binding':binding})
 def _touch(self,c,binding,epoch,seq):
  c.execute('INSERT INTO sync_freshness VALUES(?,?,?,?) ON CONFLICT(binding) DO UPDATE SET epoch=excluded.epoch,at=excluded.at,seq=excluded.seq',(binding,epoch,time.time(),seq))
 def heartbeat(self,device,binding,epoch,seq,sha256):
  # An authenticated collector reports that it rechecked the same source revision.
  # No heartbeat can resurrect an older snapshot or a revoked grant.
  with self.g.tx() as c:
   q=c.execute('SELECT * FROM sync_grants WHERE binding=?',(binding,)).fetchone()
   if not q or not q['enabled'] or q['device']!=device or q['epoch']!=epoch:raise PermissionError('sync not authorized')
   if type(seq) is not int or seq!=q['last_seq'] or seq<1:raise Conflict('outdated heartbeat')
   r=c.execute('SELECT sha256 FROM sync_receipts WHERE binding=? AND epoch=? AND seq=?',(binding,epoch,seq)).fetchone()
   if not r or r['sha256']!=sha256:raise Conflict('heartbeat snapshot mismatch')
   self._touch(c,binding,epoch,seq)
   return {'state':'CHECKED','seq':seq}
 def accept(self,device,binding,epoch,seq,payload,sha256):
  if type(seq) is not int or not 1<=seq<=2**53-1:raise ValueError('bad sequence')
  validate(payload)
  if digest(payload)!=sha256:raise ValueError('snapshot hash mismatch')
  with self.g.tx() as c:
   q=c.execute('SELECT * FROM sync_grants WHERE binding=?',(binding,)).fetchone()
   if not q or not q['enabled'] or q['device']!=device or q['epoch']!=epoch:raise PermissionError('sync not authorized')
   old=c.execute('SELECT * FROM sync_receipts WHERE binding=? AND epoch=? AND seq=?',(binding,epoch,seq)).fetchone()
   if old:
    if old['sha256']!=sha256:raise Conflict('sequence reused with different data')
    return {'state':'EXISTING','revision':old['central_rev']}
   if seq<=q['last_seq']:raise Conflict('outdated snapshot')
   rev=c.execute('SELECT COALESCE(MAX(rev),0)+1 FROM snapshots WHERE binding=?',(binding,)).fetchone()[0]
   c.execute('INSERT INTO snapshots VALUES(?,?,?,?,?,?,?)',(binding,rev,time.time(),int(payload['complete']),encode(payload['manifest']),encode(payload['facts']),encode(payload['errors'])))
   c.execute('INSERT INTO sync_receipts VALUES(?,?,?,?,?)',(binding,epoch,seq,sha256,rev))
   c.execute('UPDATE sync_grants SET last_seq=? WHERE binding=?',(seq,binding))
   self._touch(c,binding,epoch,seq)
   self.g.audit(c,'sync_accept',{'device':device,'binding':binding,'seq':seq,'revision':rev,'sha256':sha256})
   return {'state':'ACCEPTED','revision':rev}
def export_snapshot(g,binding):
 row=Snapshots(g).view(binding)['latest']
 if not row:raise ValueError('no local snapshot')
 payload={k:bool(row[k]) if k=='complete' else row[k] for k in ('manifest','facts','errors','complete')}
 return {'seq':row['rev'],'payload':payload,'sha256':digest(payload)}
