"""Explicit graph-guided private analysis over immutable Worker snapshots.
No database paths or executable commands supplied by the remote caller."""
import ast,hashlib,json,sqlite3,re,os,time
from pathlib import Path
from contextlib import closing
from . import core
MAX_INDEX=32*1024*1024
MAX_CONTEXT=18000
SELECTOR=re.compile(r'[A-Za-z0-9_./-]+\.py:[A-Za-z_][A-Za-z0-9_.]*\Z')
def scope(req):
 cfg=core.settings()
 if cfg.get('graphify_enabled') is not True or req.get('privacy')!='private' or req.get('parent') or len(req.get('sources',[]))!=1:raise core.PolicyError('Graphify scope not authorized')
 root=Path(req['sources'][0])
 if not root.is_dir() or any(core.is_link(p) for p in (root,*root.parents)) or not core.approved(root,'export',cfg):raise core.PolicyError('Graphify source not approved')
 rows=[x for x in cfg.get('graphify_sources',[]) if isinstance(x,dict) and x.get('root')==str(root)]
 if len(rows)!=1:raise core.PolicyError('Graphify binding not configured')
 row=rows[0];db=Path(row['db'])
 if not core.ID.fullmatch(row['binding']) or not db.is_absolute() or not db.is_file() or any(core.is_link(p) for p in (db,*db.parents)):raise core.PolicyError('Invalid configured graph database')
 return root,db,row['binding']
def selectors(value):
 if not isinstance(value,list) or not 1<=len(value)<=8 or any(not isinstance(x,str) or len(x)>240 or not SELECTOR.fullmatch(x) or '..' in Path(x.split(':')[0]).parts for x in value) or len(set(value))!=len(value):raise core.InputError('Use 1-8 explicit file.py:qualified_function selectors')
 return value
def load_index(req):
 root,db,binding=scope(req)
 with closing(sqlite3.connect(db.as_uri()+'?mode=ro',uri=True,timeout=3)) as c:
  c.row_factory=sqlite3.Row;c.execute('PRAGMA query_only=ON');c.execute('BEGIN')
  b=c.execute('SELECT root,platform FROM bindings WHERE id=?',(binding,)).fetchone()
  plat='windows' if os.name=='nt' else 'linux';canonical=str(root).casefold() if plat=='windows' else str(root)
  if not b or b['root']!=canonical or b['platform']!=plat:raise core.PolicyError('Graph binding mismatch')
  r=c.execute('SELECT rev,complete,length(facts) AS size FROM snapshots WHERE binding=? ORDER BY rev DESC LIMIT 1',(binding,)).fetchone()
  if not r or not r['complete'] or r['size']>MAX_INDEX:raise core.InputError('Graph index unavailable or incomplete')
  rev=r['rev'];raw=c.execute('SELECT facts FROM snapshots WHERE binding=? AND rev=?',(binding,rev)).fetchone()[0]
  graphs=[f['value'] for f in json.loads(raw) if f.get('kind')=='graphify_index']
 if len(graphs)!=1 or not graphs[0].get('complete'):raise core.InputError('Graphify index unavailable')
 return root,rev,graphs[0]
def definitions(raw):
 out={}
 def visit(node,prefix=''):
  for n in ast.iter_child_nodes(node):
   if isinstance(n,(ast.ClassDef,ast.FunctionDef,ast.AsyncFunctionDef)):
    name=prefix+n.name
    if not isinstance(n,ast.ClassDef):
     if name in out:raise core.InputError('Ambiguous function definition')
     out[name]=(n.lineno,n.end_lineno)
    visit(n,name+'.')
   else:visit(n,prefix)
 visit(ast.parse(raw));return out
def build(jid,req):
 root,rev,g=load_index(req);wanted=selectors(req['graph_selection'])
 base=core.jobdir(jid);snap=base/'snapshot';m=core.load(snap/'manifest.json');prefix='01_'+root.name+'/'
 hashes=g['manifest'];files=m['files']
 if not isinstance(hashes,dict) or not 1<=len(hashes)<=5000 or any(not isinstance(n,str) or files.get(prefix+n,{}).get('sha256')!=h for n,h in hashes.items()):raise core.InputError('Graph source changed; refresh index')
 # No claims about unindexed source; only selected verified definitions.
 rows={};nodes=set();fallback=[]
 for spec in wanted:
  if core.cancel_requested(jid):raise core.Cancelled()
  path,name=spec.split(':',1);key=prefix+path
  if path not in hashes:raise core.InputError('Selected file not indexed')
  p=core.source_file(snap,key)
  with p.open('rb') as f:raw=f.read(2*1024*1024+1)
  if len(raw)>2*1024*1024 or hashlib.sha256(raw).hexdigest()!=hashes[path]:raise core.InputError('Snapshot source digest mismatch')
  text=raw.decode('utf-8-sig');span=definitions(text).get(name)
  if not span:raise core.InputError('Selected definition missing')
  a,b=span
  if b-a>160:raise core.InputError('Selected definition too large; narrow task')
  matches=[n['id'] for n in g['nodes'] if isinstance(n.get('evidence'),dict) and n['evidence'].get('path')==path and n['evidence'].get('sha256')==hashes[path] and n['evidence'].get('location')=='L'+str(a)]
  if len(matches)==1:nodes.add(matches[0])
  else:fallback.append(spec)
  lines=text.splitlines()
  for i in range(a,b+1):
   if lines[i-1].strip():rows[(key,i)]=lines[i-1]
 refs={f'E{i:03d}':{'path':p,'line':n,'text':text} for i,((p,n),text) in enumerate(sorted(rows.items()),1)}
 source='\n'.join(f'{k} {r["path"]}:{r["line"]} {r["text"]}' for k,r in refs.items())
 if len(source)>MAX_CONTEXT:raise core.InputError('Graph context budget exceeded')
 hints=[]
 for e in g['edges']:
  if e.get('source') not in nodes or e.get('target') not in nodes or e.get('relation')!='calls':continue
  p=e.get('evidence')
  if not isinstance(p,dict) or p.get('sha256')!=hashes.get(p.get('path')):continue
  loc=re.fullmatch(r'L([1-9][0-9]*)',str(p.get('location','')))
  if loc and (prefix+p['path'],int(loc.group(1))) in rows:
   hints.append({'source':e['source'],'target':e['target'],'status':'static_hint'})
   if len(hints)>=20:break
 if core.SECRET.search(source):raise core.PolicyError('Possible credential in selected code')
 return {'scope':tuple(str(x) for x in scope(req)),'revision':rev,'snapshot':m['id'],'refs':refs,'source':source,'hints':hints,'fallback':fallback,'selected':wanted}
def report(jid,req,context,value):
 if tuple(str(x) for x in scope(req))!=context['scope']:raise core.PolicyError('Graph binding changed')
 if not isinstance(value,dict) or set(value)!={'status','summary','refs','limitations'}:raise core.InputError('Invalid compact report')
 refs=value['refs']
 if not isinstance(refs,list) or len(refs)>20 or any(not isinstance(i,str) or i not in context['refs'] or not context['refs'][i]['text'].strip() for i in refs):raise core.InputError('Unknown evidence ID')
 snap=core.jobdir(jid)/'snapshot'
 evidence=[{'path':r['path'],'start':r['line'],'end':r['line'],'quote':r['text']} for r in (context['refs'][i] for i in dict.fromkeys(refs))]
 v={'status':value['status'],'summary':value['summary'],'coverage':'Explicitly selected functions only; static graph is incomplete.','limitations':value['limitations'],'findings':[{'fact':value['summary'],'kind':'derived','evidence':evidence}] if evidence else []}
 r=core.validate_report(snap,v)
 r['graph_context']={'revision':context['revision'],'selected':context['selected'],'fallback':context['fallback'],'lines':len(context['refs']),'static_hints':len(context['hints'])}
 return r

def lookup(req,name):
 """Exact-name navigation on one locally approved graph. No claim of completeness."""
 if not isinstance(name,str) or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,99}',name):raise core.InputError('Invalid symbol')
 root,rev,g=load_index(req);hits=set();checked={};deadline=time.monotonic()+5
 for n in g['nodes']:
  e=n.get('evidence')
  if not isinstance(e,dict) or not isinstance(n.get('label'),str) or n['label'].strip('.').removesuffix('()')!=name:continue
  path=e.get('path')
  if not isinstance(path,str) or not SELECTOR.fullmatch(path+':'+name) or '..' in Path(path).parts or e.get('sha256')!=g['manifest'].get(path):continue
  p=root/path
  if not p.is_file() or any(core.is_link(q) for q in (p,*p.parents)) or not core.inside(p.resolve(strict=True),root):continue
  if time.monotonic()>deadline:raise core.InputError('Graph lookup time budget')
  if path not in checked:
   if len(checked)>=32:raise core.InputError('Too many candidate files; narrow query')
   with p.open('rb') as f:raw=f.read(2*1024*1024+1)
   if len(raw)>2*1024*1024 or hashlib.sha256(raw).hexdigest()!=e['sha256']:raise core.InputError('Graph source changed; refresh index')
   checked[path]=definitions(raw.decode('utf-8-sig'))
  loc=re.fullmatch(r'L([1-9][0-9]*)',str(e.get('location','')))
  if not loc:continue
  for q,(a,b) in checked[path].items():
   if q.rsplit('.',1)[-1]==name and a==int(loc.group(1)):hits.add((path+':'+q,a,b))
  if len(hits)>100:raise core.InputError('Too many matches; narrow graph query')
 scope(req)
 return {'state':'READY','revision':rev,'matches':[{'selector':q,'start':a,'end':b} for q,a,b in sorted(hits)[:30]],'total':len(hits),'truncated':len(hits)>30,'complete':False,'note':'Only indexed matching definitions; missing results do not prove absence.'}
