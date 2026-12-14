"""Atomic scan publication, preserving last complete view on a failed scan."""
import json,time,hashlib
from registry import Graph,Conflict,encode
from scan import scan
class Snapshots:
 def __init__(self,graph):
  self.g=graph
  with graph.tx() as c:
   c.execute("CREATE TABLE IF NOT EXISTS snapshots(binding TEXT NOT NULL REFERENCES bindings(id),rev INTEGER NOT NULL,at REAL NOT NULL,complete INTEGER NOT NULL,manifest TEXT NOT NULL,facts TEXT NOT NULL,errors TEXT NOT NULL,PRIMARY KEY(binding,rev))")
 def publish(self,binding,expected_rev,result,lease=None):
  with self.g.tx() as c:
   if not c.execute('SELECT 1 FROM bindings WHERE id=?',(binding,)).fetchone():raise ValueError('unknown binding')
   if lease is not None:
    q=c.execute('SELECT enabled,lease,lease_until FROM refresh_schedule WHERE binding=?',(binding,)).fetchone()
    if not q or not q['enabled'] or q['lease']!=lease or q['lease_until']<=time.time():raise Conflict('refresh lease expired or revoked')

   rev=c.execute('SELECT COALESCE(MAX(rev),0) FROM snapshots WHERE binding=?',(binding,)).fetchone()[0]
   if rev!=expected_rev:raise Conflict('scan revision changed')
   m,f,e=(encode(result[k]) for k in ('manifest','facts','errors'))
   if len(m.encode())+len(f.encode())+len(e.encode())>32*1024*1024:raise ValueError('snapshot exceeds cap')
   c.execute('INSERT INTO snapshots VALUES(?,?,?,?,?,?,?)',(binding,rev+1,time.time(),int(result['complete']),m,f,e))
   self.g.audit(c,'snapshot',{'binding':binding,'rev':rev+1,'complete':result['complete'],'sha256':hashlib.sha256((m+f+e).encode()).hexdigest()})
   return rev+1
 def view(self,binding):
  with self.g.tx() as c:
   last=c.execute('SELECT * FROM snapshots WHERE binding=? ORDER BY rev DESC LIMIT 1',(binding,)).fetchone()
   good=c.execute('SELECT * FROM snapshots WHERE binding=? AND complete=1 ORDER BY rev DESC LIMIT 1',(binding,)).fetchone()
   def row(r):
    if r is None:return None
    d=dict(r)
    for k in ('manifest','facts','errors'):d[k]=json.loads(d[k])
    return d
   return {'latest':row(last),'current_complete':row(good),'stale':last is not None and (good is None or last['rev']!=good['rev'])}
 def scan_local(self,binding,device,root,expected_rev):
  # Only the registered local workspace is accepted; caller supplies locally authenticated device identity.
  from pathlib import Path
  import os
  with self.g.tx() as c:
   b=c.execute('SELECT * FROM bindings WHERE id=?',(binding,)).fetchone()
   if not b or b['device']!=device:raise ValueError('binding not on this device')
   p=Path(root)
   platform='windows' if os.name=='nt' else 'linux'
   canonical=str(p).casefold() if platform=='windows' else str(p)
   if b['platform']!=platform or canonical!=b['root']:raise ValueError('workspace mismatch')
  return self.publish(binding,expected_rev,scan(p))
