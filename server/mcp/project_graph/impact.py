"""Impact view combines reviewed links and current static candidates without promoting guesses."""
from collections import defaultdict,deque
from topology import Topology
def analyze(g,node,include_candidates=True,limit=500):
 if type(limit) is not int or not 1<=limit<=500:raise ValueError('invalid bound')
 topology=Topology(g)
 with g.tx() as c:
  top=topology._candidates(c,5000)
  g.node(c,node);nodes={r['id']:dict(r) for r in c.execute('SELECT * FROM nodes')}
  edges=[dict(r) for r in c.execute('SELECT * FROM edges ORDER BY src,dst,rel')]
 adj=defaultdict(list)
 def add(a,b,e):
  if a in nodes and b in nodes:adj[a].append((b,e))
 for e in edges:
  if e['status']!='confirmed' and not include_candidates:continue
  # Consumer -> dependency, producer -> queue; a changed provider also impacts its published service.
  if e['rel'] in ('uses','depends_on','calls','consumes_from','publishes_to'):add(e['dst'],e['src'],e)
  if e['rel']=='provides_service':add(e['src'],e['dst'],e)
 if include_candidates:
  for r in top['candidates']:
   add(r['target'],r['source'],{'src':r['source'],'dst':r['target'],'rel':r['relation'],'status':'candidate','evidence':r['evidence'],'snapshot_revision':r['snapshot_revision']})
 # Two traversals: reviewed paths first, then possible paths. A candidate path must not mask a reviewed one.
 found={};truncated=top['truncated']
 for confirmed_only in (True,False) if include_candidates else (True,):
  q=deque([(node,[],True)]);seen={node}
  while q:
   current,path,certain=q.popleft()
   for other,e in adj[current]:
    if confirmed_only and e['status']!='confirmed':continue
    if other in seen:continue
    if len(seen)>=limit:truncated=True;continue
    seen.add(other);proof=path+[e];ok=certain and e['status']=='confirmed'
    if other not in found:
     if len(found)>=limit-1:truncated=True;continue
     found[other]={'node':nodes[other],'status':'reviewed_path' if ok else 'candidate_path','path':proof,'depth':len(proof)}
    q.append((other,proof,ok))
 return {'affected':list(found.values()),'truncated':truncated,'stale_bindings':top['stale_bindings'],'ambiguous_endpoints':top['ambiguous'],'scope':'registered reviewed links and current static candidates, not verified runtime calls'}
