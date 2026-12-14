"""Persistent per-device inventory and explicit executable references."""
import sqlite3,json,time,hashlib
from pathlib import Path
from contextlib import contextmanager
from inventory import discover,resolve_executable,LIMIT
class Programs:
 def __init__(self,path):
  self.path=str(path)
  with self.connection() as c:
   c.execute('CREATE TABLE IF NOT EXISTS inventories(device TEXT PRIMARY KEY,rev INTEGER NOT NULL,at REAL NOT NULL,items TEXT NOT NULL)')
   c.execute('CREATE TABLE IF NOT EXISTS executables(device TEXT,name TEXT,path TEXT,sha256 TEXT,at REAL,PRIMARY KEY(device,name))')
 @contextmanager
 def connection(self):
  c=sqlite3.connect(self.path)
  try:
   with c:yield c
  finally:c.close()
 def refresh(self,device,collector=discover):
  if not isinstance(device,str) or not 1<=len(device)<=128:raise ValueError('invalid device')
  rows=collector()
  if not isinstance(rows,list) or len(rows)>LIMIT:raise ValueError('invalid inventory')
  data=json.dumps(rows,ensure_ascii=False,separators=(',',':'),allow_nan=False)
  if len(data.encode())>16*1024*1024:raise ValueError('inventory budget')
  with self.connection() as c:
   c.execute('BEGIN IMMEDIATE')
   r=c.execute('SELECT rev,items FROM inventories WHERE device=?',(device,)).fetchone()
   rev=(r[0] if r[1]==data else r[0]+1) if r else 1
   c.execute('INSERT INTO inventories VALUES(?,?,?,?) ON CONFLICT(device) DO UPDATE SET rev=excluded.rev,at=excluded.at,items=excluded.items',(device,rev,time.time(),data))
  return {'device':device,'revision':rev,'count':len(rows)}
 def search(self,device,query,offset=0,limit=50):
  if not isinstance(query,str) or len(query)>200 or type(offset)is not int or offset<0 or type(limit)is not int or not 1<=limit<=100:raise ValueError('invalid query')
  with self.connection() as c:r=c.execute('SELECT rev,at,items FROM inventories WHERE device=?',(device,)).fetchone()
  if not r:return {'items':[],'total':0,'revision':None,'state':'UNINDEXED'}
  rows=[x for x in json.loads(r[2]) if query.casefold() in x['name'].casefold()]
  return {'items':rows[offset:offset+limit],'total':len(rows),'revision':r[0],'observed_at':r[1],'next_offset':offset+limit if offset+limit<len(rows) else None}
 def remember(self,device,name,resolver=resolve_executable):
  r=resolver(name)
  if r is None:return {'state':'NOT_FOUND'}
  with self.connection() as c:
   c.execute('INSERT OR REPLACE INTO executables VALUES(?,?,?,?,?)',(device,name,r['path'],r['sha256'],time.time()))
  return r
 def verify(self,device,name):
  with self.connection() as c:r=c.execute('SELECT path,sha256 FROM executables WHERE device=? AND name=?',(device,name)).fetchone()
  if not r:return {'state':'NOT_REGISTERED'}
  p=Path(r[0])
  if not p.is_file():return {'state':'MISSING'}
  with p.open('rb') as f:h=hashlib.file_digest(f,'sha256').hexdigest()
  return {'state':'UNCHANGED' if h==r[1] else 'CHANGED','path':r[0],'sha256':h}
