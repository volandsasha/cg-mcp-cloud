"""Read-only listener observations for explicitly selected local TCP ports.

A listening socket is not proof of service identity, health or a client call.
Never collect process command lines, environment, or credentials.
"""
import hashlib,ipaddress,subprocess,time
from pathlib import Path
from registry import encode,text
def parse_linux(raw,ports):
 ports=set(ports)
 if not ports or len(ports)>128 or any(type(p) is not int or not 1<=p<=65535 for p in ports):raise ValueError('invalid scoped ports')
 out=set()
 for line in raw.splitlines():
  fields=line.split()
  if len(fields)<5 or fields[0]!='LISTEN':continue
  host,sep,p=fields[3].rpartition(':')
  if not sep or not p.isdigit() or int(p) not in ports:continue
  host=host.strip('[]')
  if host!='*':
   try:host=ipaddress.ip_address(host.split('%',1)[0]).compressed
   except ValueError:continue
  out.add((host,int(p)))
 return [{'address':a,'port':p,'protocol':'tcp','state':'listening'} for a,p in sorted(out)]
def collect_linux(ports):
 exe=Path('/usr/bin/ss')
 if not exe.is_file():raise OSError('ss unavailable')
 r=subprocess.run([str(exe),'-H','-ltn'],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=5,check=True,text=True,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'})
 if len(r.stdout)>1024*1024:raise ValueError('listener inventory exceeds cap')
 return parse_linux(r.stdout,ports)
class Inventory:
 def __init__(self,g):
  self.g=g
  with g.tx() as c:
   c.execute("""CREATE TABLE IF NOT EXISTS listener_observations(device TEXT NOT NULL,rev INTEGER NOT NULL,at REAL NOT NULL,ports TEXT NOT NULL,observations TEXT NOT NULL,sha256 TEXT NOT NULL,PRIMARY KEY(device,rev))""")
 def record_linux(self,device,ports,collector=collect_linux):
  device=text(device,128);ports=sorted(set(ports));items=collector(ports);data=encode(items);h=hashlib.sha256(data.encode()).hexdigest()
  with self.g.tx() as c:
   if not c.execute('SELECT 1 FROM bindings WHERE device=? LIMIT 1',(device,)).fetchone():raise ValueError('unregistered device')
   rev=c.execute('SELECT COALESCE(MAX(rev),0)+1 FROM listener_observations WHERE device=?',(device,)).fetchone()[0]
   c.execute('INSERT INTO listener_observations VALUES(?,?,?,?,?,?)',(device,rev,time.time(),encode(ports),data,h))
   self.g.audit(c,'listener_observation',{'device':device,'rev':rev,'sha256':h})
  return {'device':device,'revision':rev,'observations':items,'sha256':h,'scope':'TCP listeners only; no service ownership or health inferred'}
