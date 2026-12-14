"""Explicit local policy. Restricted views are read-only, owner mode is opt-in."""
import contextvars,functools,json,sqlite3,os
from contextlib import contextmanager,closing
from pathlib import Path
from registry import Graph,ID,encode
MAX_VIEW=64*1024*1024
MAX_ITEMS=4096
READS={'project_list','project_get','project_workspace','project_facts','project_symbols','project_impact','project_notes','project_chats'}
FIELDS={'nodes','bindings','notes','chats'}
class AccessError(ValueError):pass
def load_policy(path):
 p=Path(path)
 if not p.is_absolute() or not p.is_file() or any(q.is_symlink() or getattr(q.lstat(),'st_file_attributes',0)&0x400 for q in (p,*p.parents)):raise AccessError('Project access not configured')
 if p.stat().st_size>256*1024:raise AccessError('Project policy too large')
 d=json.loads(p.read_text(encoding='utf-8'))
 if d=={'mode':'owner'}:return d
 if not isinstance(d,dict) or set(d)!=FIELDS|{'mode'} or d['mode']!='restricted':raise AccessError('Invalid project policy')
 for k in FIELDS:
  v=d[k]
  if not isinstance(v,list) or len(v)>MAX_ITEMS or any(not isinstance(x,str) or not ID.fullmatch(x) for x in v) or len(set(v))!=len(v):raise AccessError('Invalid project scope')
 return d
class BoundGraph(Graph):
 def __init__(self,base):
  self.base=base;self.path=base.path;self.current=contextvars.ContextVar('cg_project_tx',default=None);self.initializing=True
 @contextmanager
 def tx(self):
  c=self.current.get()
  if c is not None:yield c
  elif self.initializing:
   with self.base.tx() as c:yield c
  else:raise AccessError('Project call outside authorized transaction')
def project_view(src,policy):
 """Copy permitted rows only; no hidden history/counts or endpoint inference."""
 dst=sqlite3.connect(':memory:');dst.row_factory=sqlite3.Row
 try:
  tables=('nodes','bindings','edges','evidence','history','snapshots','notes','note_history','aliases','merge_changes','chats','chat_projects','sync_grants','sync_freshness','network_scopes','service_endpoints')
  for t in tables:
   r=src.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?",(t,)).fetchone()
   if r:
    if not r[0].upper().startswith('CREATE TABLE '):raise AccessError('Unexpected schema')
    dst.execute(r[0])
  allowed={k:set(policy[k]) for k in FIELDS};used=0
  def present(t):return dst.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(t,)).fetchone() is not None
  def put(t,row):
   nonlocal used
   row=dict(row);used+=len(encode(row).encode())
   if used>MAX_VIEW:raise AccessError('Project view exceeds budget')
   dst.execute('INSERT INTO '+t+' VALUES('+','.join('?' for _ in row)+')',list(row.values()))
  def selected(t,col,ids):
   if not present(t):return
   for i in sorted(ids):
    for r in src.execute('SELECT * FROM '+t+' WHERE '+col+'=?',(i,)):yield dict(r)
  nodes=list(selected('nodes','id',allowed['nodes']));actual={r['id'] for r in nodes}
  for n in nodes:
   if n['parent'] not in actual:n['parent']=None
   put('nodes',n)
  bindings=set()
  for b in selected('bindings','id',allowed['bindings']):
   if b['node'] not in actual:continue
   put('bindings',b);bindings.add(b['id'])
  for node in sorted(actual):
   for r in src.execute('SELECT * FROM edges WHERE src=?',(node,)):
    if r['dst'] in actual:put('edges',r)
   if present('aliases'):
    for r in src.execute('SELECT * FROM aliases WHERE source=?',(node,)):
     if r['target'] in actual:put('aliases',r)
  for n in selected('notes','id',allowed['notes']):
   if n['node'] in actual:put('notes',n)
  if present('chats') and present('chat_projects'):
   for c in selected('chats','id',allowed['chats']):
    links=[dict(r) for r in src.execute('SELECT * FROM chat_projects WHERE chat=?',(c['id'],)) if r['node'] in actual]
    if links:
     put('chats',c)
     for r in links:put('chat_projects',r)
  if present('snapshots'):
   for b in sorted(bindings):
    rows=src.execute('SELECT rev,length(CAST(manifest AS BLOB))+length(CAST(facts AS BLOB))+length(CAST(errors AS BLOB)) AS bytes FROM snapshots WHERE binding=? AND (rev=(SELECT MAX(rev) FROM snapshots WHERE binding=?) OR rev=(SELECT MAX(rev) FROM snapshots WHERE binding=? AND complete=1))',(b,b,b)).fetchall()
    for r in rows:
     if r['bytes']>32*1024*1024 or used+r['bytes']>MAX_VIEW:raise AccessError('Project view exceeds budget')
     put('snapshots',src.execute('SELECT * FROM snapshots WHERE binding=? AND rev=?',(b,r['rev'])).fetchone())
  for t in ('sync_grants','sync_freshness'):
   for r in selected(t,'binding',bindings):put(t,r)
  dst.commit()
  if dst.execute('PRAGMA foreign_key_check').fetchone():raise AccessError('Invalid scoped registry')
  return dst
 except BaseException:
  dst.close();raise
class ScopedRegistration:
 def __init__(self,server,base,policy):
  self.server=server;self.graph=BoundGraph(base);self.policy=Path(policy)
 def tool(self,**kwargs):
  def register(fn):
   @functools.wraps(fn)
   def guarded(*args,**kw):
    try:
     policy=load_policy(self.policy)
     if policy['mode']=='restricted' and fn.__name__ not in READS:raise AccessError('Project operation not permitted')
     with self.graph.base.tx() as c:
      if policy['mode']=='owner':
       mark=self.graph.current.set(c)
       try:r=fn(*args,**kw)
       finally:self.graph.current.reset(mark)
      else:
       with closing(project_view(c,policy)) as v:
        mark=self.graph.current.set(v)
        try:r={**fn(*args,**kw),'access_scope':'restricted','coverage':'authorized view only; hidden projects and endpoint inference excluded'}
        finally:self.graph.current.reset(mark)
      if load_policy(self.policy)!=policy:raise AccessError('Project policy changed')
      if len(encode(r).encode())>128*1024:raise AccessError('Project response exceeds budget')
      return r
    except (ValueError,KeyError,TypeError,OSError,sqlite3.Error):
     raise AccessError('Project operation unavailable in current scope') from None
   return self.server.tool(**kwargs)(guarded)
  return register
