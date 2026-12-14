"""Read-only local inventory. Installed metadata is evidence, not proof of execution."""
import os,sys,subprocess,re,shutil,hashlib
from pathlib import Path
LIMIT=20000
def linux():
 exe=Path('/usr/bin/dpkg-query')
 if not exe.is_file():raise OSError('dpkg-query unavailable')
 r=subprocess.run([str(exe),'-W','-f=${binary:Package}\t${Version}\t${db:Status-Status}\n'],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=15,check=True,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'})
 if len(r.stdout)>8*1024*1024:raise ValueError('inventory budget')
 rows=[]
 for line in r.stdout.decode('utf-8',errors='replace').splitlines():
  f=line.split('\t')
  if len(f)==3 and f[2]=='installed' and len(f[0])<=200 and len(f[1])<=200:
   rows.append({'name':f[0],'version':f[1],'source':'dpkg-query','identity':'dpkg:'+f[0]})
 if len(rows)>LIMIT:raise ValueError('inventory budget')
 return rows
def windows():
 import winreg as w
 rows=[]
 for h,hname in [(w.HKEY_LOCAL_MACHINE,'HKLM'),(w.HKEY_CURRENT_USER,'HKCU')]:
  for view,vname in [(w.KEY_WOW64_64KEY,'64'),(w.KEY_WOW64_32KEY,'32')]:
   try:k=w.OpenKey(h,r'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',0,w.KEY_READ|view)
   except FileNotFoundError:continue
   with k:
    count=w.QueryInfoKey(k)[0]
    if count>LIMIT:raise ValueError('inventory budget')
    for i in range(count):
     sub=w.EnumKey(k,i)
     try:
      with w.OpenKey(k,sub) as s:
       def get(n):
        try:v,_=w.QueryValueEx(s,n);return v if isinstance(v,str) and len(v)<=1024 else ''
        except FileNotFoundError:return ''
       name=get('DisplayName')
       if not name:continue
       rows.append({'name':name,'version':get('DisplayVersion'),'source':'registry_uninstall','identity':hname+':'+vname+':'+sub,'location':get('InstallLocation')})
     except FileNotFoundError:continue
 if len(rows)>LIMIT:raise ValueError('inventory budget')
 return rows
def discover():
 rows=windows() if os.name=='nt' else linux()
 return sorted(rows,key=lambda x:(x['name'].casefold(),x['identity']))
def resolve_executable(name):
 if not isinstance(name,str) or not re.fullmatch(r'[A-Za-z0-9_.+-]{1,100}',name):raise ValueError('invalid executable name')
 p=shutil.which(name)
 if not p:return None
 p=Path(p).resolve(strict=True)
 if not p.is_file():return None
 with p.open('rb') as f:h=hashlib.file_digest(f,'sha256').hexdigest()
 return {'path':str(p),'sha256':h,'state':'FILE_FOUND','scope':'PATH resolution only; execution not verified'}
