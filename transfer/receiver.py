"""Local resumable transfer receiver. One writer per transfer.
Only explicitly configured directories; no remote path selection or overwrite.
"""
import os,hashlib,json,re,stat,uuid
from pathlib import Path
from contextlib import contextmanager
MAX_SIZE=4*1024**3
CHUNK=4*1024**2
def sha(b):return hashlib.sha256(b).hexdigest()
def valid_hash(s):return isinstance(s,str) and re.fullmatch(r'[a-f0-9]{64}',s)
def filename(s):
 if not isinstance(s,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,159}',s) or s.endswith('.') or s.split('.')[0].upper() in {'CON','PRN','AUX','NUL',*(f'COM{i}' for i in range(1,10)),*(f'LPT{i}' for i in range(1,10))}:raise ValueError('invalid portable filename')
 return s
def safe_dir(p):
 p=Path(p)
 if not p.is_absolute() or p==Path(p.anchor):raise ValueError('scoped directory required')
 for q in (p,*p.parents):
  s=q.lstat()
  if not stat.S_ISDIR(s.st_mode) or getattr(s,'st_file_attributes',0)&1024:raise ValueError('directory link or invalid path')
 return p
class Receiver:
 def __init__(self,root,spool):
  self.root=safe_dir(root);self.spool=safe_dir(spool)
  if self.root==self.spool or self.root.stat().st_dev!=self.spool.stat().st_dev:raise ValueError('separate spool on destination volume required')
 def paths(self,i):
  if not isinstance(i,str) or not re.fullmatch(r'[a-f0-9]{32}',i):raise ValueError('invalid transfer id')
  return tuple(self.spool/(i+s) for s in ('.json','.part','.lock'))
 @contextmanager
 def lock(self,i):
  m,p,l=self.paths(i)
  # Persistent lock file, kernel releases advisory lock on process exit.
  # The spool is exclusively owned by the locally configured receiver.
  fd=os.open(l,os.O_CREAT|os.O_RDWR|getattr(os,'O_NOFOLLOW',0),0o600)
  try:
   if os.name=='nt':
    import msvcrt
    if os.fstat(fd).st_size==0:os.write(fd,b'0')
    os.lseek(fd,0,os.SEEK_SET);msvcrt.locking(fd,msvcrt.LK_NBLCK,1)
   else:
    import fcntl
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
   yield m,p
  finally:os.close(fd)
 def save(self,m,x):
  t=m.with_name(m.name+'.'+uuid.uuid4().hex+'.tmp')
  try:
   with t.open('x',encoding='utf-8') as f:
    json.dump(x,f,separators=(',',':'));f.flush();os.fsync(f.fileno())
   os.replace(t,m)
  finally:t.unlink(missing_ok=True)
 def load(self,m):
  if m.is_symlink() or not m.is_file() or m.stat().st_size>4096:raise ValueError('invalid metadata')
  return json.loads(m.read_text(encoding='utf-8'))
 def begin(self,i,name,size,sha256):
  name=filename(name)
  if type(size)is not int or not 0<=size<=MAX_SIZE or not valid_hash(sha256):raise ValueError('invalid transfer descriptor')
  descriptor={'name':name,'size':size,'sha256':sha256,'state':'OPEN'}
  with self.lock(i) as (m,p):
   if m.exists():
    old=self.load(m)
    if any(old[k]!=descriptor[k] for k in ('name','size','sha256')):raise ValueError('transfer id conflict')
    return self.status_locked(old,p)
   if (self.root/name).exists() or (self.root/name).is_symlink():raise FileExistsError('destination exists')
   # A crash before metadata publication can leave an empty partial file.
   if p.exists():
    if p.is_symlink() or not p.is_file() or p.stat().st_size!=0:raise ValueError('orphan partial requires local recovery')
   else:
    with p.open('xb'):pass
   self.save(m,descriptor)
   return {'state':'OPEN','offset':0}
 def status_locked(self,x,p):
  if x['state']=='DONE':
   dest=self.root/filename(x['name'])
   if dest.is_symlink() or not dest.is_file() or dest.stat().st_size!=x['size']:raise ValueError('published file missing or changed')
   with dest.open('rb') as f:
    if hashlib.file_digest(f,'sha256').hexdigest()!=x['sha256']:raise ValueError('published file hash changed')
   return {'state':'DONE','offset':x['size'],'sha256':x['sha256']}
  if p.is_symlink() or not p.is_file():raise ValueError('partial file invalid')
  n=p.stat().st_size
  if n>x['size']:raise ValueError('partial file oversized')
  return {'state':'OPEN','offset':n}
 def status(self,i):
  with self.lock(i) as (m,p):return self.status_locked(self.load(m),p)
 def append(self,i,offset,data,sha256):
  if type(offset)is not int or offset<0 or not isinstance(data,bytes) or not 1<=len(data)<=CHUNK or sha(data)!=sha256:raise ValueError('invalid chunk')
  with self.lock(i) as (m,p):
   x=self.load(m);s=self.status_locked(x,p)
   if s['state']!='OPEN':raise ValueError('already complete')
   n=s['offset']
   if offset+len(data)>x['size']:raise ValueError('size exceeded')
   if offset<n:
    if offset+len(data)>n:raise ValueError('overlapping chunk')
    with p.open('rb') as f:f.seek(offset);old=f.read(len(data))
    if old!=data:raise ValueError('replay mismatch')
    return s
   if offset!=n:raise ValueError('offset mismatch')
   with p.open('ab') as f:f.write(data);f.flush();os.fsync(f.fileno())
   return {'state':'OPEN','offset':n+len(data)}
 def finish(self,i):
  with self.lock(i) as (m,p):
   x=self.load(m);s=self.status_locked(x,p)
   if s['state']=='DONE':return s
   if s['offset']!=x['size']:raise ValueError('incomplete transfer')
   with p.open('rb') as f:h=hashlib.file_digest(f,'sha256').hexdigest()
   if h!=x['sha256']:raise ValueError('whole-file hash mismatch')
   # Atomic, no overwrite. Hard link requires a local filesystem supporting it.
   dest=self.root/filename(x['name'])
   if dest.exists() or dest.is_symlink():
    if not dest.is_symlink() and os.path.samefile(p,dest):pass # interrupted commit recovery
    else:raise FileExistsError('destination exists')
   else:os.link(p,dest)
   x['state']='DONE';self.save(m,x);p.unlink()
   return {'state':'DONE','offset':x['size'],'sha256':h}
