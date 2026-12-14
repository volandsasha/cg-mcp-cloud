"""Isolated persistent project graph. Logical identity never moves physical files."""
import sqlite3, uuid, json, time, re
from contextlib import contextmanager
from pathlib import PurePosixPath,PureWindowsPath
ID=re.compile(r'[a-f0-9]{32}\Z')
REL={'uses','depends_on','calls','provides_service','alternative_version','publishes_to','consumes_from'}
KINDS={'project','component','service','queue','api','database','library','model'}
def encode(x):return json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(',',':'))
def text(x,n):
 if not isinstance(x,str) or not x.strip() or len(x)>n or '\x00' in x:raise ValueError('invalid text')
 return x.strip()
class Conflict(ValueError):pass
class Graph:
 def __init__(self,path):
  self.path=str(path)
  with self.tx() as c:
   c.executescript("""
   CREATE TABLE IF NOT EXISTS nodes(id TEXT PRIMARY KEY,kind TEXT NOT NULL,name TEXT NOT NULL,parent TEXT REFERENCES nodes(id),rev INTEGER NOT NULL,created REAL NOT NULL,updated REAL NOT NULL);
   CREATE TABLE IF NOT EXISTS bindings(id TEXT PRIMARY KEY,node TEXT NOT NULL REFERENCES nodes(id),device TEXT NOT NULL,root TEXT NOT NULL,platform TEXT NOT NULL,UNIQUE(device,root,platform));
   CREATE TABLE IF NOT EXISTS edges(src TEXT NOT NULL REFERENCES nodes(id),dst TEXT NOT NULL REFERENCES nodes(id),rel TEXT NOT NULL,status TEXT NOT NULL,rev INTEGER NOT NULL,PRIMARY KEY(src,dst,rel));
   CREATE TABLE IF NOT EXISTS evidence(src TEXT,dst TEXT,rel TEXT,source TEXT NOT NULL,locator TEXT NOT NULL,sha256 TEXT NOT NULL,observed REAL NOT NULL,PRIMARY KEY(src,dst,rel,source,locator,sha256),FOREIGN KEY(src,dst,rel) REFERENCES edges(src,dst,rel));
   CREATE TABLE IF NOT EXISTS history(seq INTEGER PRIMARY KEY,action TEXT NOT NULL,body TEXT NOT NULL,at REAL NOT NULL);
   """)
 @contextmanager
 def tx(self):
  c=sqlite3.connect(self.path,timeout=5);c.row_factory=sqlite3.Row;c.execute('PRAGMA foreign_keys=ON');c.execute('BEGIN IMMEDIATE')
  try:yield c;c.commit()
  except BaseException:c.rollback();raise
  finally:c.close()
 def node(self,c,n):
  r=c.execute('SELECT * FROM nodes WHERE id=?',(n,)).fetchone()
  if not r:raise ValueError('unknown node')
  return dict(r)
 def audit(self,c,a,b):c.execute('INSERT INTO history(action,body,at) VALUES(?,?,?)',(a,encode(b),time.time()))
 def create(self,kind,name,parent=None):
  if kind not in KINDS:raise ValueError('unknown kind')
  name=text(name,200);n=uuid.uuid4().hex
  with self.tx() as c:
   if parent:self.node(c,parent)
   t=time.time();c.execute('INSERT INTO nodes VALUES(?,?,?,?,?,?,?)',(n,kind,name,parent,1,t,t));self.audit(c,'create',{'id':n,'parent':parent})
  return n
 def reparent(self,n,parent,expected_rev):
  with self.tx() as c:
   old=self.node(c,n)
   if old['rev']!=expected_rev:raise Conflict('revision conflict')
   seen={n};p=parent
   while p:
    if p in seen:raise ValueError('hierarchy cycle')
    seen.add(p);p=self.node(c,p)['parent']
   c.execute('UPDATE nodes SET parent=?,rev=rev+1,updated=? WHERE id=?',(parent,time.time(),n));self.audit(c,'reparent',{'id':n,'old':old['parent'],'new':parent})
   return self.node(c,n)
 def bind(self,n,device,root,platform):
  device=text(device,128);root=text(root,1024)
  cls={'windows':PureWindowsPath,'linux':PurePosixPath}.get(platform)
  if not cls:raise ValueError('invalid platform')
  p=cls(root)
  if not p.is_absolute() or '..' in p.parts or p==cls(p.anchor):raise ValueError('root must be scoped absolute path')
  normalized=str(p).casefold() if platform=='windows' else str(p)
  with self.tx() as c:
   self.node(c,n);existing=c.execute('SELECT * FROM bindings WHERE device=? AND root=? AND platform=?',(device,normalized,platform)).fetchone()
   if existing:
    if existing['node']!=n:raise Conflict('physical workspace already registered')
    return existing['id']
   i=uuid.uuid4().hex;c.execute('INSERT INTO bindings VALUES(?,?,?,?,?)',(i,n,device,normalized,platform));self.audit(c,'bind',{'id':i,'node':n})
   return i
 def observe(self,src,dst,rel,source,locator,sha256,status='candidate'):
  if rel not in REL or src==dst or status not in {'candidate','confirmed'}:raise ValueError('invalid edge')
  source=text(source,128);locator=text(locator,1024)
  if not isinstance(sha256,str) or not re.fullmatch('[a-f0-9]{64}',sha256):raise ValueError('evidence hash required')
  # A parser observation never upgrades or downgrades a manually reviewed relation.
  if status=='confirmed' and source!='reviewed':raise ValueError('confirmation requires review')
  with self.tx() as c:
   self.node(c,src);self.node(c,dst)
   old=c.execute('SELECT * FROM edges WHERE src=? AND dst=? AND rel=?',(src,dst,rel)).fetchone()
   if old is None:c.execute('INSERT INTO edges VALUES(?,?,?,?,1)',(src,dst,rel,status))
   elif status=='confirmed' and old['status']!='confirmed':c.execute('UPDATE edges SET status=?,rev=rev+1 WHERE src=? AND dst=? AND rel=?',(status,src,dst,rel))
   c.execute('INSERT OR IGNORE INTO evidence VALUES(?,?,?,?,?,?,?)',(src,dst,rel,source,locator,sha256,time.time()))
   self.audit(c,'observe',{'src':src,'dst':dst,'rel':rel,'status':status,'sha256':sha256})
 def impact(self,n,include_candidates=False,max_nodes=500):
  if not 1<=max_nodes<=500:raise ValueError('invalid bound')
  with self.tx() as c:
   self.node(c,n);seen={n};front=[n];results=[];truncated=False
   while front:
    target=front.pop(0)
    for r in c.execute("SELECT * FROM edges WHERE dst=? AND rel IN ('uses','depends_on','calls','consumes_from') ORDER BY src,rel",(target,)):
     if not include_candidates and r['status']!='confirmed':continue
     if r['src'] in seen:continue
     if len(seen)>=max_nodes:truncated=True;continue
     seen.add(r['src']);front.append(r['src'])
     results.append({'node':self.node(c,r['src']),'via':dict(r)})
   return {'affected':results,'truncated':truncated,'scope':'registered graph only'}
