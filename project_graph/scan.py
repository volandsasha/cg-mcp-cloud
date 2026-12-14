"""Conservative local scan of explicitly scoped source roots. Never executes code."""
import ast, hashlib, os, re
from pathlib import Path
from urllib.parse import urlsplit
SKIP={'.git','.ssh','.venv','venv','node_modules','__pycache__','credentials','secrets','logs','data','backup','backups','dist','build','vendor'}
MAX_FILE=2*1024*1024
MAX_TOTAL=64*1024*1024
MAX_FILES=5000
SCANNER_VERSION=2
SECRET=re.compile(r'(?i)(password|passwd|token|secret|api[_-]?key|authorization|credential)')
QUEUE={'Queue','PriorityQueue','SimpleQueue','LifoQueue','asyncio.Queue','queue.Queue','asyncio.PriorityQueue','multiprocessing.Queue','asyncio.LifoQueue'}
HTTP={'requests.get','requests.post','requests.put','requests.delete','httpx.get','httpx.post','urllib.request.urlopen','aiohttp.ClientSession','httpx.Client','httpx.AsyncClient'}
def is_link(p):return p.is_symlink() or bool(getattr(p.lstat(),'st_file_attributes',0)&1024)
def qname(n):
 if isinstance(n,ast.Name):return n.id
 if isinstance(n,ast.Attribute):
  p=qname(n.value);return p+'.'+n.attr if p else None
 return None
def endpoint(v):
 if not isinstance(v,str) or len(v)>2048:return None
 try:
  u=urlsplit(v)
  if u.scheme not in ('http','https','ws','wss') or not u.hostname or u.username or u.password or SECRET.search(u.path):return None
  return {'scheme':u.scheme,'host':u.hostname,'port':u.port or (443 if u.scheme in ('https','wss') else 80),'path':u.path or '/'}
 except ValueError:return None
def scan(root,max_files=MAX_FILES,max_total=MAX_TOTAL,previous=None):
 root=Path(root)
 if not root.is_absolute() or not root.is_dir() or root==Path(root.anchor) or any(is_link(p) for p in (root,*root.parents)):raise ValueError('scoped existing non-link root required')
 if not 1<=max_files<=MAX_FILES or not 1<=max_total<=MAX_TOTAL:raise ValueError('invalid limits')
 root=root.resolve(strict=True); facts=[];manifest=[];errors=[];total=0;complete=True
 parsed=0;reused=0;cache={};old_hash={}
 if previous and previous.get('complete') and previous.get('scanner_version')==SCANNER_VERSION:
  old_hash={m['path']:m['sha256'] for m in previous['manifest'] if m['path'].endswith('.py')}
  for f in previous['facts']:
   if f.get('path') in old_hash and f.get('sha256')==old_hash[f['path']] and f.get('kind') in {'import','queue','http_client','endpoint'}:
    cache.setdefault(f['path'],[]).append(f)

 def add(rel,digest,node,kind,value):
  if len(facts)>=50000:return False
  facts.append({'kind':kind,'value':value,'path':rel,'line':node.lineno,'sha256':digest,'status':'observed_static'})
  return True
 def walk_error(exc):
  # Windows may report an 8.3 alias, or an inaccessible path may not resolve.
  # Report the incomplete scan even when the diagnostic path cannot be relativized.
  try:rel=str(Path(exc.filename).relative_to(root)) if exc.filename else '.'
  except (ValueError,OSError):rel='.'
  errors.append({'reason':'directory_read_error','path':rel})
 for base,dirs,files in os.walk(root,followlinks=False,onerror=walk_error):
  dirs[:]=sorted(d for d in dirs if d.lower() not in SKIP and not d.startswith('.') and not is_link(Path(base)/d))
  for name in sorted(files):
   p=Path(base)/name
   if p.suffix!='.py' or name.startswith('.') or SECRET.search(name):continue
   rel=p.relative_to(root).as_posix()
   try:
    if is_link(p):continue
    if not p.is_file():
     complete=False;errors.append({'path':rel,'reason':'not_regular_file'});continue
    size=p.stat().st_size
    if size>MAX_FILE:
     complete=False;errors.append({'path':rel,'reason':'file_size_limit'});continue
    if len(manifest)>=max_files or total+size>max_total:return {'manifest':manifest,'facts':facts,'complete':False,'errors':errors+[{'reason':'scan_budget'}]}
    with p.open('rb') as f:data=f.read(MAX_FILE+1)
    if len(data)>MAX_FILE or total+len(data)>max_total:complete=False;errors.append({'path':rel,'reason':'scan_budget'});continue
    digest=hashlib.sha256(data).hexdigest();total+=len(data);manifest.append({'path':rel,'sha256':digest,'bytes':len(data)})
    if old_hash.get(rel)==digest:
     prev=cache.get(rel,[])
     if len(facts)+len(prev)>50000:complete=False;errors.append({'path':rel,'reason':'fact_budget'});continue
     facts.extend(prev);reused+=1;continue
    parsed+=1
    tree=ast.parse(data,filename=rel)
    for n in ast.walk(tree):
     if isinstance(n,ast.Import):
      for v in n.names:complete=add(rel,digest,n,'import',v.name) and complete
     elif isinstance(n,ast.ImportFrom) and n.module:complete=add(rel,digest,n,'import',n.module) and complete
     elif isinstance(n,ast.Call):
      f=qname(n.func)
      if f in QUEUE:
       kw=next((k.value.value for k in n.keywords if k.arg=='maxsize' and isinstance(k.value,ast.Constant) and type(k.value.value)is int),None)
       complete=add(rel,digest,n,'queue',{'constructor':f,'maxsize':kw}) and complete
      if f in HTTP:
       complete=add(rel,digest,n,'http_client',f) and complete
       if n.args and isinstance(n.args[0],ast.Constant):
        ep=endpoint(n.args[0].value)
        if ep:complete=add(rel,digest,n,'endpoint',ep) and complete
   except (OSError,SyntaxError,ValueError) as e:
    complete=False;errors.append({'path':rel,'reason':type(e).__name__})
 return {'manifest':manifest,'facts':facts,'complete':complete and not errors,'errors':errors,'scope':'Python static literals only; no runtime dependency confirmation','scanner_version':SCANNER_VERSION,'parsed_files':parsed,'reused_files':reused}
