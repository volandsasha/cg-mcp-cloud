"""Graphify AST adapter. Source is copied into a bounded temporary tree."""
import hashlib,json,os,re,stat,subprocess,tempfile
from pathlib import Path
from scan import SKIP,MAX_FILE,MAX_TOTAL,MAX_FILES,is_link,SECRET
CODE={'.py','.cs','.js','.jsx','.ts','.tsx','.go','.rs','.java','.kt','.c','.h','.cpp','.hpp','.rb','.php','.swift','.scala','.sh','.ps1','.sql','.proto','.vue','.svelte'}
def manifest(root):
 root=Path(root)
 if not root.is_absolute() or not root.is_dir() or root==Path(root.anchor) or any(is_link(p) for p in (root,*root.parents)):raise ValueError('invalid root')
 files={};total=0
 def walk_error(exc):raise exc
 for base,dirs,names in os.walk(root,followlinks=False,onerror=walk_error):
  dirs[:]=sorted(d for d in dirs if d.lower() not in SKIP|{'graphify-out','outputs','artifacts','packages','bin','obj'} and not d.startswith('.') and not is_link(Path(base)/d))
  for n in sorted(names):
   p=Path(base)/n
   if p.suffix.lower() not in CODE or n.startswith('.') or SECRET.search(n) or is_link(p):continue
   if not stat.S_ISREG(p.stat().st_mode):continue
   with p.open('rb') as f:data=f.read(MAX_FILE+1)
   total+=len(data)
   if len(data)>MAX_FILE or len(files)>=MAX_FILES or total>MAX_TOTAL:raise ValueError('Graphify source budget exceeded')
   files[p.relative_to(root).as_posix()]=data
 return files
def validate_graph(raw,hashes):
 if not isinstance(raw,dict) or not isinstance(raw.get('nodes'),list) or not isinstance(raw.get('edges'),list):raise ValueError('invalid graph schema')
 if len(raw['nodes'])>200000 or len(raw['edges'])>500000:raise ValueError('graph size limit')
 def proof(item):
  p=item.get('source_file')
  loc=item.get('source_location')
  if not isinstance(p,str) or not isinstance(loc,str):return None
  p=p.replace('\\','/')
  if p not in hashes or not re.fullmatch(r'L[1-9][0-9]*(?::[1-9][0-9]*)?(?:-L?[1-9][0-9]*)?',loc):return None
  return {'path':p,'location':loc,'sha256':hashes[p]}
 nodes=[];ids=set()
 for n in raw['nodes']:
  if not isinstance(n,dict) or not isinstance(n.get('id'),str) or not n['id'] or len(n['id'])>512 or n['id'] in ids:raise ValueError('invalid node identity')
  ids.add(n['id'])
  nodes.append({'id':n['id'],'label':str(n.get('label',''))[:512],'evidence':proof(n)})
 original_ids=set(ids);edges=[];unverified=0
 for e in raw['edges']:
  if not isinstance(e,dict) or e.get('source') not in original_ids:raise ValueError('dangling source')
  p=proof(e)
  target=e.get('target')
  if target not in ids:
   # Graphify represents external imports as edges without target nodes.
   if not isinstance(target,str) or not re.fullmatch(r'[A-Za-z0-9_@./:-]{1,512}',target) or e.get('relation') not in ('imports','imports_from') or not p:raise ValueError('dangling edge')
   ids.add(target);nodes.append({'id':target,'label':target,'external':True,'evidence':None})
  status='observed_static' if p and e.get('confidence')=='EXTRACTED' and e.get('_origin')=='ast' else 'candidate'
  if status=='candidate':unverified+=1
  edges.append({'source':e['source'],'target':e['target'],'relation':str(e.get('relation',''))[:128],'status':status,'evidence':p})
 return {'nodes':nodes,'edges':edges,'unverified_edges':unverified}
def extract(root,executable,timeout=120):
 exe=Path(executable)
 if not exe.is_absolute() or not exe.is_file() or not 1<=timeout<=600:raise ValueError('invalid locally configured tool')
 files=manifest(root);hashes={p:hashlib.sha256(b).hexdigest() for p,b in files.items()}
 if not files:return {'nodes':[],'edges':[],'unverified_edges':0,'manifest':hashes,'complete':True}
 allow={'SYSTEMROOT','WINDIR','PATH','PATHEXT','TEMP','TMP','USERPROFILE','LOCALAPPDATA','APPDATA','COMSPEC','SYSTEMDRIVE','HOMEDRIVE','HOMEPATH','HOME','LANG','LC_ALL','TMPDIR'}
 env={k:v for k,v in os.environ.items() if k.upper() in allow};env['PYTHONIOENCODING']='utf-8'
 with tempfile.TemporaryDirectory(prefix='cg-graphify-') as d:
  work=Path(d)
  for n,b in files.items():
   p=work/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b)
  # Never ask Graphify for semantic extraction, global merge, hooks or model calls.
  with tempfile.TemporaryFile() as log:
   r=subprocess.run([str(exe),'extract',str(work),'--code-only','--no-cluster','--max-workers','2'],cwd=work,env=env,stdout=log,stderr=subprocess.STDOUT,timeout=timeout)
   if r.returncode:raise ValueError('Graphify failed: exit '+str(r.returncode))
  p=work/'graphify-out/graph.json'
  if not p.is_file() or p.stat().st_size>64*1024*1024:raise ValueError('Graphify output missing or too large')
  result=validate_graph(json.loads(p.read_text(encoding='utf-8-sig')),hashes)
  result.update(manifest=hashes,complete=True,graph_sha256=hashlib.sha256(p.read_bytes()).hexdigest())
  return result
