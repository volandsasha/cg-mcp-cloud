"""Locally approved executable version probes. No shell, arbitrary remote argv or installation."""
import hashlib,os,re,subprocess,tempfile,time
from pathlib import Path
def run_probe(recipe,timeout=10):
 if type(timeout) is not int or not 1<=timeout<=30:raise ValueError('invalid timeout')
 if not isinstance(recipe,dict) or set(recipe)!={'path','sha256','argv'}:raise ValueError('invalid local recipe')
 p=Path(recipe['path'])
 if not p.is_absolute() or not p.is_file() or p.is_symlink():raise ValueError('invalid executable')
 argv=recipe['argv']
 if not isinstance(argv,list) or len(argv)>8 or any(not isinstance(x,str) or len(x)>200 or '\x00' in x for x in argv):raise ValueError('invalid arguments')
 with p.open('rb') as f:h=hashlib.file_digest(f,'sha256').hexdigest()
 if h!=recipe['sha256']:raise ValueError('executable changed; local review required')
 # This is a local approved recipe, not a sandbox. Only trusted binaries.
 env={k:v for k,v in os.environ.items() if k.upper() in {'SYSTEMROOT','WINDIR','PATH','PATHEXT','TEMP','TMP','HOME','USERPROFILE','LANG','LC_ALL'}}
 start=time.monotonic()
 with tempfile.TemporaryDirectory() as cwd,tempfile.TemporaryFile() as out:
  try:r=subprocess.run([str(p),*argv],cwd=cwd,env=env,stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.STDOUT,timeout=timeout)
  except subprocess.TimeoutExpired:return {'state':'TIMEOUT','elapsed_ms':round((time.monotonic()-start)*1000)}
  out.seek(0);b=out.read(4097)
 return {'state':'VERIFIED' if r.returncode==0 else 'FAILED','exit_code':r.returncode,'output':b[:4096].decode('utf-8',errors='replace'),'truncated':len(b)>4096,'elapsed_ms':round((time.monotonic()-start)*1000)}
