"""Versioned project notes and explicit reversible logical groups.
No physical source movement. Grouping preserves source identities and evidence.
"""
import json,uuid,time,hashlib
from registry import Conflict,text,encode
from catalog import page
CATEGORIES={'decision','task','milestone','documentation','verified_fact','blocked','next_step','chat_reference'}
class Memory:
 def __init__(self,g):
  self.g=g
  with g.tx() as c:
   c.execute('CREATE TABLE IF NOT EXISTS notes(id TEXT PRIMARY KEY,node TEXT NOT NULL REFERENCES nodes(id),category TEXT NOT NULL,title TEXT NOT NULL,body TEXT NOT NULL,rev INTEGER NOT NULL,at REAL NOT NULL)')
   c.execute('CREATE TABLE IF NOT EXISTS note_history(id TEXT NOT NULL,rev INTEGER NOT NULL,body TEXT NOT NULL,at REAL NOT NULL,PRIMARY KEY(id,rev))')
   c.execute('CREATE TABLE IF NOT EXISTS aliases(source TEXT PRIMARY KEY REFERENCES nodes(id),target TEXT NOT NULL REFERENCES nodes(id),change_id TEXT NOT NULL)')
   c.execute('CREATE TABLE IF NOT EXISTS merge_changes(id TEXT PRIMARY KEY,body TEXT NOT NULL,undone INTEGER NOT NULL)')
 def note(self,node,category,title,body,note_id=None,expected_rev=0):
  if category not in CATEGORIES:raise ValueError('invalid note category')
  title=text(title,200);body=text(body,16000)
  if type(expected_rev) is not int or expected_rev<0:raise ValueError('invalid revision')
  with self.g.tx() as c:
   self.g.node(c,node)
   n=note_id or uuid.uuid4().hex
   old=c.execute('SELECT * FROM notes WHERE id=?',(n,)).fetchone()
   if old:
    if old['node']!=node or old['rev']!=expected_rev:raise Conflict('note revision or owner mismatch')
    rev=old['rev']+1
    c.execute('UPDATE notes SET category=?,title=?,body=?,rev=?,at=? WHERE id=?',(category,title,body,rev,time.time(),n))
   else:
    if note_id or expected_rev:raise Conflict('note absent')
    rev=1
    c.execute('INSERT INTO notes VALUES(?,?,?,?,?,?,?)',(n,node,category,title,body,rev,time.time()))
   row=dict(c.execute('SELECT * FROM notes WHERE id=?',(n,)).fetchone())
   c.execute('INSERT INTO note_history VALUES(?,?,?,?)',(n,rev,encode(row),time.time()))
   self.g.audit(c,'project_note',{'id':n,'node':node,'rev':rev})
   return row
 def resolve(self,c,node):
  self.g.node(c,node);seen=set()
  while True:
   if node in seen:raise Conflict('alias cycle')
   seen.add(node)
   r=c.execute('SELECT target FROM aliases WHERE source=?',(node,)).fetchone()
   if not r:return node
   node=r['target']
 def members(self,c,node):
  root=self.resolve(c,node)
  members=[r['id'] for r in c.execute('SELECT id FROM nodes ORDER BY id') if self.resolve(c,r['id'])==root]
  return root,members
 def notes(self,node,category=None,offset=0,limit=30):
  if category is not None and category not in CATEGORIES:raise ValueError('invalid category')
  with self.g.tx() as c:
   root,ids=self.members(c,node);rows=[]
   for i in ids:
    rows.extend(dict(r) for r in c.execute('SELECT * FROM notes WHERE node=? ORDER BY at DESC,id',(i,)) if category is None or r['category']==category)
   rows.sort(key=lambda r:(-r['at'],r['id']))
   return {'canonical':root,**page(rows,offset,limit)}
 def _preview(self,c,source,target):
  a=self.g.node(c,source);b=self.g.node(c,target)
  if source==target or a['kind']!=b['kind']:raise ValueError('different kinds or same identity')
  if self.resolve(c,source)!=source or self.resolve(c,target)!=target:raise Conflict('merge requires canonical nodes')
  # Do not merge an ancestor with its descendant. Physical and logical hierarchy remain intact.
  for x,y in ((source,target),(target,source)):
   p=self.g.node(c,x)['parent']
   while p:
    if p==y:raise Conflict('ancestor merge not allowed')
    p=self.g.node(c,p)['parent']
  _,aa=self.members(c,source);_,bb=self.members(c,target)
  def inventory(ids):
   out=[]
   for i in ids:
    n=self.g.node(c,i)
    out.append({'node':i,'revision':n['rev'],'bindings':[dict(r) for r in c.execute('SELECT * FROM bindings WHERE node=? ORDER BY id',(i,))],'notes':c.execute('SELECT COUNT(*) FROM notes WHERE node=?',(i,)).fetchone()[0],'children':[r['id'] for r in c.execute('SELECT id FROM nodes WHERE parent=? ORDER BY id',(i,))]})
   return out
  v={'source':source,'target':target,'source_members':inventory(aa),'target_members':inventory(bb),'history_revision':c.execute('SELECT COALESCE(MAX(seq),0) FROM history').fetchone()[0]}
  v['preview_hash']=hashlib.sha256(encode(v).encode()).hexdigest();return v
 def preview(self,source,target):
  with self.g.tx() as c:return self._preview(c,source,target)
 def merge(self,source,target,preview_hash):
  with self.g.tx() as c:
   v=self._preview(c,source,target)
   if v['preview_hash']!=preview_hash:raise Conflict('merge preview changed')
   change=uuid.uuid4().hex
   c.execute('INSERT INTO aliases VALUES(?,?,?)',(source,target,change))
   c.execute('INSERT INTO merge_changes VALUES(?,?,0)',(change,encode(v)))
   self.g.audit(c,'logical_merge',{'change':change,'source':source,'target':target})
   return {'change_id':change,'canonical':target,'physical_files_moved':False}
 def undo(self,change):
  with self.g.tx() as c:
   r=c.execute('SELECT * FROM merge_changes WHERE id=?',(change,)).fetchone()
   if not r or r['undone']:raise Conflict('merge absent or undone')
   v=json.loads(r['body']);source=v['source'];target=v['target']
   if self.resolve(c,target)!=target:raise Conflict('undo later merge first')
   if c.execute('DELETE FROM aliases WHERE source=? AND target=? AND change_id=?',(source,target,change)).rowcount!=1:raise Conflict('alias changed')
   c.execute('UPDATE merge_changes SET undone=1 WHERE id=?',(change,))
   self.g.audit(c,'merge_undo',{'change':change});return {'state':'UNDONE','source':source}
