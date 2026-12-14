"""Logical grouping views keep original source ids on all evidence."""
from project_memory import Memory
from catalog import Catalog,page
from impact import analyze
class Groups:
 def __init__(self,g):self.g=g;self.m=Memory(g);self.c=Catalog(g)
 def project(self,node):
  with self.g.tx() as c:
   root,ids=self.m.members(c,node)
   rows=[]
   for i in ids:
    n=self.g.node(c,i)
    n['bindings']=[dict(b) for b in c.execute('SELECT * FROM bindings WHERE node=? ORDER BY id',(i,))]
    rows.append(n)
   return {'canonical':root,'members':rows,'physical_files_moved':False}
 def dependencies(self,node,include_candidates=True,offset=0,limit=30):
  if type(include_candidates) is not bool:raise ValueError('invalid mode')
  # Keep paths in original graph; grouping is not proof of new runtime relationships.
  with self.g.tx() as c:
   root,ids=self.m.members(c,node)
  affected={};stale=set();ambiguous=[];truncated=False
  for i in ids:
   result=analyze(self.g,i,include_candidates,limit=500)
   truncated|=result['truncated'];stale.update(result['stale_bindings']);ambiguous.extend(result['ambiguous_endpoints'])
   with self.g.tx() as c:
    for row in result['affected']:
     canonical=self.m.resolve(c,row['node']['id'])
     if canonical==root:continue
     old=affected.get(canonical)
     if not old or (row['status']=='reviewed_path' and old['status']!='reviewed_path') or (row['status']==old['status'] and row['depth']<old['depth']):
      affected[canonical]={**row,'canonical':canonical,'source_member':i}
  return {'canonical':root,**page(sorted(affected.values(),key=lambda r:r['canonical']),offset,limit),'stale_bindings':sorted(stale),'ambiguous_endpoints':ambiguous[:100],'truncated':truncated or len(ambiguous)>100,'scope':'original evidence paths grouped by logical identity; no inferred runtime calls'}
