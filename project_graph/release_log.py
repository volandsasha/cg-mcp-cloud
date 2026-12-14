"""Append-only release checkpoints, tied to actual artifact manifests and tested results."""
import hashlib,zipfile,json,time,re
from pathlib import Path
from registry import encode,Conflict
class Releases:
 def __init__(self,g):
  self.g=g
  with g.tx() as c:
   c.execute('CREATE TABLE IF NOT EXISTS releases(node TEXT NOT NULL REFERENCES nodes(id),stage INTEGER NOT NULL,sha256 TEXT NOT NULL,artifact TEXT NOT NULL,manifest_count INTEGER NOT NULL,bytes INTEGER NOT NULL,checks TEXT NOT NULL,remaining TEXT NOT NULL,at REAL NOT NULL,PRIMARY KEY(node,stage))')
 def record(self,node,stage,path,checks,remaining):
  if type(stage) is not int or stage<1:raise ValueError('invalid stage')
  p=Path(path)
  if not p.is_absolute() or not p.is_file() or p.is_symlink():raise ValueError('artifact must be local regular file')
  if not isinstance(checks,list) or not isinstance(remaining,list) or any(not isinstance(x,str) or not x or len(x)>2000 for x in checks+remaining):raise ValueError('invalid release notes')
  if len(checks)+len(remaining)>100:raise ValueError('release note budget')
  with p.open('rb') as f:
   h=hashlib.file_digest(f,'sha256').hexdigest()
   size=f.tell();f.seek(0)
   with zipfile.ZipFile(f) as z:
    names=z.namelist()
    if len(names)!=len(set(names)) or len(names)>5000:raise ValueError('invalid archive inventory')
    manifest=json.loads(z.read('MANIFEST.json'))
    if not isinstance(manifest,list) or len(manifest)!=len(names)-1:raise ValueError('manifest count mismatch')
    seen=set()
    for x in manifest:
     n=x['path']
     if n=='MANIFEST.json' or n in seen or n.startswith('/') or '\\' in n or '..' in n.split('/') or n not in names:raise ValueError('invalid manifest path')
     seen.add(n)
     info=z.getinfo(n)
     if info.file_size!=x['size'] or info.file_size>256*1024*1024:raise ValueError('artifact size mismatch')
     with z.open(n) as src:
      digest=hashlib.sha256()
      while chunk:=src.read(1024*1024):digest.update(chunk)
     if digest.hexdigest()!=x['sha256']:raise ValueError('artifact hash mismatch')
    if seen!=set(names)-{'MANIFEST.json'}:raise ValueError('unlisted artifact')
  row={'node':node,'stage':stage,'sha256':h,'artifact':str(p),'manifest_count':len(names),'bytes':size,'checks':checks,'remaining':remaining}
  with self.g.tx() as c:
   self.g.node(c,node);old=c.execute('SELECT * FROM releases WHERE node=? AND stage=?',(node,stage)).fetchone()
   if old:
    x=dict(old);x.pop('at');x['checks']=json.loads(x['checks']);x['remaining']=json.loads(x['remaining'])
    if x!=row:raise Conflict('release checkpoint is immutable')
    return {'state':'EXISTING',**row}
   c.execute('INSERT INTO releases VALUES(?,?,?,?,?,?,?,?,?)',(node,stage,h,str(p),len(names),size,encode(checks),encode(remaining),time.time()))
   self.g.audit(c,'release_record',{'node':node,'stage':stage,'sha256':h})
  return {'state':'RECORDED',**row}
 def list(self,node):
  with self.g.tx() as c:
   self.g.node(c,node);rows=[dict(r) for r in c.execute('SELECT * FROM releases WHERE node=? ORDER BY stage DESC',(node,))]
  for r in rows:
   for k in ('checks','remaining'):r[k]=json.loads(r[k])
  return rows
