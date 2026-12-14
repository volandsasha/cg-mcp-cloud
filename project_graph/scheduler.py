"""Local bounded refresh scheduler. No new workspaces are enrolled by discovery."""
import time,uuid
from registry import text
from refresh import refresh
class Scheduler:
 def __init__(self,g):
  self.g=g
  with g.tx() as c:
   c.execute("""CREATE TABLE IF NOT EXISTS refresh_schedule(binding TEXT PRIMARY KEY REFERENCES bindings(id),enabled INTEGER NOT NULL,interval INTEGER NOT NULL,next_at REAL NOT NULL,failures INTEGER NOT NULL,lease TEXT,lease_until REAL,last_state TEXT)""")
 def enable(self,binding,interval=300,now=None):
  if type(interval) is not int or not 60<=interval<=86400:raise ValueError('invalid interval')
  now=time.time() if now is None else now
  with self.g.tx() as c:
   if not c.execute('SELECT 1 FROM bindings WHERE id=?',(binding,)).fetchone():raise ValueError('unknown binding')
   c.execute("""INSERT INTO refresh_schedule VALUES(?,1,?,?,0,NULL,NULL,NULL)
    ON CONFLICT(binding) DO UPDATE SET enabled=1,interval=excluded.interval,next_at=MIN(refresh_schedule.next_at,excluded.next_at)""",(binding,interval,now))
   self.g.audit(c,'schedule_enable',{'binding':binding,'interval':interval})
 def disable(self,binding):
  with self.g.tx() as c:
   c.execute('UPDATE refresh_schedule SET enabled=0 WHERE binding=?',(binding,))
   self.g.audit(c,'schedule_disable',{'binding':binding})
 def claim(self,device,now=None):
  device=text(device,128);now=time.time() if now is None else now
  with self.g.tx() as c:
   r=c.execute("""SELECT q.*,b.root,b.platform,b.device FROM refresh_schedule q JOIN bindings b ON b.id=q.binding
    WHERE b.device=? AND q.enabled=1 AND q.next_at<=? AND (q.lease IS NULL OR q.lease_until<=?)
    ORDER BY q.next_at,q.binding LIMIT 1""",(device,now,now)).fetchone()
   if not r:return None
   lease=uuid.uuid4().hex
   c.execute('UPDATE refresh_schedule SET lease=?,lease_until=? WHERE binding=?',(lease,now+900,r['binding']))
   return {**dict(r),'lease':lease,'lease_until':now+900}
 def finish(self,job,state,now=None):
  now=time.time() if now is None else now
  if state not in ('UPDATED','UNCHANGED','INCOMPLETE','ERROR'):raise ValueError('invalid state')
  with self.g.tx() as c:
   r=c.execute('SELECT * FROM refresh_schedule WHERE binding=?',(job['binding'],)).fetchone()
   if not r or r['lease']!=job['lease']:return False
   fails=0 if state in ('UPDATED','UNCHANGED') else min(10,r['failures']+1)
   delay=min(86400,r['interval']*(2**fails))
   c.execute('UPDATE refresh_schedule SET lease=NULL,lease_until=NULL,next_at=?,failures=?,last_state=? WHERE binding=?',(now+delay,fails,state,job['binding']))
   return True
 def tick(self,device,graphify=None,max_jobs=1):
  if not 1<=max_jobs<=10:raise ValueError('invalid tick budget')
  out=[]
  for _ in range(max_jobs):
   job=self.claim(device)
   if not job:break
   try:r=refresh(self.g,job['binding'],device,job['root'],graphify,lease=job['lease'])
   except Exception as e:r={'state':'ERROR','reason':type(e).__name__}
   self.finish(job,r['state'])
   out.append({'binding':job['binding'],**r})
  return out
