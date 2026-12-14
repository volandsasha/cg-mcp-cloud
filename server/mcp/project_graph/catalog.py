"""Local administrator query facade for eventual authenticated MCP integration.
No untrusted remote callers. Explicit page and output limits.
"""
import json,time
from registry import text,encode
from snapshots import Snapshots
from impact import analyze
from freshness import remote_status
MAX_PAGE=100
MAX_BYTES=96*1024
def page_args(offset,limit):
 if type(offset) is not int or not 0<=offset<=1000000 or type(limit) is not int or not 1<=limit<=MAX_PAGE:raise ValueError('invalid pagination')
def page(items,offset,limit):
 page_args(offset,limit)
 rows=[];used=0
 for row in items[offset:offset+limit]:
  size=len(encode(row).encode())
  if size>MAX_BYTES:raise ValueError('single record exceeds page budget; narrow query')
  if used+size>MAX_BYTES:break
  used+=size;rows.append(row)
 end=offset+len(rows)
 return {'items':rows,'total':len(items),'next_offset':end if end<len(items) else None}
class Catalog:
 def __init__(self,g):self.g=g;self.s=Snapshots(g)
 def projects(self,query='',offset=0,limit=50):
  page_args(offset,limit)
  if not isinstance(query,str) or len(query)>200:raise ValueError('invalid query')
  with self.g.tx() as c:
   rows=[]
   for n in c.execute('SELECT * FROM nodes ORDER BY name COLLATE NOCASE,id'):
    if query.casefold() not in n['name'].casefold():continue
    b=c.execute('SELECT id,device,root,platform FROM bindings WHERE node=? ORDER BY id',(n['id'],)).fetchall()
    rows.append({**dict(n),'bindings':[dict(x) for x in b]})
  return page(rows,offset,limit)
 def workspace(self,binding):
  with self.g.tx() as c:
   b=c.execute('SELECT * FROM bindings WHERE id=?',(binding,)).fetchone()
   if not b:raise ValueError('unknown workspace')
   last=c.execute('SELECT rev,at,complete FROM snapshots WHERE binding=? ORDER BY rev DESC LIMIT 1',(binding,)).fetchone()
   good=c.execute('SELECT rev,at,manifest,facts FROM snapshots WHERE binding=? AND complete=1 ORDER BY rev DESC LIMIT 1',(binding,)).fetchone()
   counts={}
   graph=None
   if good:
    for f in json.loads(good['facts']):
     counts[f['kind']]=counts.get(f['kind'],0)+1
     if f['kind']=='graphify_index':
      g=f['value'];graph={'nodes':len(g['nodes']),'edges':len(g['edges']),'unverified_edges':g.get('unverified_edges')}
   sync=remote_status(c,binding)
   return {'binding':dict(b),'sync':sync,'latest':dict(last) if last else None,'current_complete_revision':good['rev'] if good else None,'stale':not last or not last['complete'] or bool(sync and sync['stale']),'files':len(json.loads(good['manifest'])) if good else 0,'fact_counts':counts,'graph':graph}
 def facts(self,binding,kind,query='',offset=0,limit=50):
  page_args(offset,limit);kind=text(kind,100)
  if kind=='graphify_index':raise ValueError('use symbols for Graphify data')
  if not isinstance(query,str) or len(query)>200:raise ValueError('invalid query')
  v=self.s.view(binding);good=v['current_complete']
  with self.g.tx() as c: sync=remote_status(c,binding)
  stale=v['stale'] or bool(sync and sync['stale'])
  if not good:return {'items':[],'total':0,'next_offset':None,'revision':None,'stale':True}
  rows=[f for f in good['facts'] if f.get('kind')==kind and query.casefold() in encode(f.get('value')).casefold()]
  return {**page(rows,offset,limit),'revision':good['rev'],'stale':stale}
 def symbols(self,binding,query,offset=0,limit=30):
  page_args(offset,limit);query=text(query,200).casefold()
  v=self.s.view(binding);good=v['current_complete']
  with self.g.tx() as c: sync=remote_status(c,binding)
  stale=v['stale'] or bool(sync and sync['stale'])
  if not good:return {'items':[],'total':0,'next_offset':None,'revision':None,'stale':True}
  idx=next((f['value'] for f in good['facts'] if f.get('kind')=='graphify_index'),None)
  rows=[] if not idx else [n for n in idx['nodes'] if query in n['id'].casefold() or query in n.get('label','').casefold()]
  return {**page(rows,offset,limit),'revision':good['rev'],'stale':stale}
 def dependencies(self,node,include_candidates=True,offset=0,limit=30):
  page_args(offset,limit)
  if type(include_candidates) is not bool:raise ValueError('invalid mode')
  result=analyze(self.g,node,include_candidates,limit=500)
  return {**page(result.pop('affected'),offset,limit),**result}
