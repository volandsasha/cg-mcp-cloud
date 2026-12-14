"""Extract allowlisted configuration fields, never arbitrary env values."""
import hashlib,json,re
from pathlib import Path
from scan import is_link,endpoint,MAX_FILE,SECRET
NAME=re.compile(r'[A-Za-z0-9_.-]{1,128}\Z')
PKG=re.compile(r'(?:@?[A-Za-z0-9_.-]+/)?[A-Za-z0-9_.-]+\Z')
def facts_from(name,data):
 h=hashlib.sha256(data).hexdigest();out=[]
 def add(kind,value,locator):
  out.append({'kind':kind,'value':value,'path':name,'locator':locator,'sha256':h,'status':'observed_static'})
 if name=='package.json':
  d=json.loads(data)
  for section in ('dependencies','devDependencies','peerDependencies','optionalDependencies'):
   for pkg,ver in d.get(section,{}).items():
    if PKG.fullmatch(pkg) and not SECRET.search(pkg):
     # Only package identifiers and simple version selectors, not private Git URLs.
     v=ver if isinstance(ver,str) and re.fullmatch(r'[~^<>=*v0-9., |+-]{1,80}',ver) else None
     add('package',{'name':pkg,'version':v,'section':section},'/'+section+'/'+pkg)
 elif name in ('compose.yaml','compose.yml','docker-compose.yaml','docker-compose.yml'):
  import yaml
  d=yaml.safe_load(data)
  for s,info in (d or {}).get('services',{}).items():
   if not isinstance(s,str) or not NAME.fullmatch(s) or not isinstance(info,dict):continue
   add('service',s,'/services/'+s)
   deps=info.get('depends_on',{})
   if isinstance(deps,(list,dict)):
    for dep in deps:
     if isinstance(dep,str) and NAME.fullmatch(dep):add('service_dependency',{'service':s,'depends_on':dep},'/services/'+s+'/depends_on')
   for p in info.get('ports',[]) or []:
    if isinstance(p,(str,int)) and re.fullmatch(r'(?:[0-9.]+:)?(?:[0-9]{1,5}:)?[0-9]{1,5}(?:/(?:tcp|udp))?',str(p)):
     add('service_port',{'service':s,'port':str(p)},'/services/'+s+'/ports')
 elif name=='requirements.txt':
  for i,line in enumerate(data.decode('utf-8-sig').splitlines(),1):
   m=re.fullmatch(r'\s*([A-Za-z0-9_.-]+)\s*([<>=!~][0-9A-Za-z.,<>=!~*+-]+)?\s*(?:#.*)?',line)
   if m and not SECRET.search(m[1]):add('package',{'name':m[1],'version':m[2],'section':'requirements'},str(i))
 return out
def scan_configs(root):
 root=Path(root)
 if not root.is_absolute() or not root.is_dir() or root==Path(root.anchor) or any(is_link(p) for p in (root,*root.parents)):raise ValueError('invalid root')
 names=('package.json','compose.yaml','compose.yml','docker-compose.yaml','docker-compose.yml','requirements.txt')
 facts=[];manifest=[];errors=[]
 # Only root-level declarations; recursion is handled by separately registered workspace scopes.
 for name in names:
  p=root/name
  if not p.exists():continue
  try:
   if is_link(p) or not p.is_file() or p.stat().st_size>MAX_FILE:raise ValueError('unsafe or oversized config')
   with p.open('rb') as f:b=f.read(MAX_FILE+1)
   if len(b)>MAX_FILE:raise ValueError('oversized config')
   manifest.append({'path':name,'sha256':hashlib.sha256(b).hexdigest(),'bytes':len(b)})
   facts.extend(facts_from(name,b))
  except Exception as e:errors.append({'path':name,'reason':type(e).__name__})
 return {'facts':facts,'manifest':manifest,'complete':not errors,'errors':errors}
