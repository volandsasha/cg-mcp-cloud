"""Trusted input boundary, immutable snapshots and report validation. No LLM or scheduler here."""
import hashlib, json, os, re, shutil, time, uuid
from pathlib import Path

ROOT=Path(os.environ.get('AIW_HOME',str(Path(os.environ.get('LOCALAPPDATA',str(Path.home()/'.local/share')))/'AI-Worker-Hub'))).resolve()
APP=Path(__file__).resolve().parents[1]
MAX_BYTES=2*1024**3
MAX_FILES=20000
MAX_REPLY=120000
SECRET=re.compile(r'(?i)(?:-----BEGIN [A-Z ]*PRIVATE KEY-----|\b(?:api[_ -]?key|access[_ -]?token|password|passwd|secret[_ -]?key|authorization)\s*[:=]\s*["\']?[^\s"\',;]{6,}|\b(?:sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{20,}|gsk_[A-Za-z0-9_-]{12,}|nvapi-[A-Za-z0-9_-]{12,}))')
SKIP_DIR={'.git','.hg','.svn','node_modules','.venv','venv','__pycache__','.ssh','.aws','.gnupg','.codex','.opencode','.idea','.aiworker'}
SKIP_NAMES={'auth.json','credentials.json','id_rsa','id_ed25519','cookies.sqlite','local-settings.json'}
ID=re.compile(r'^[a-f0-9]{32}$')
class InputError(ValueError): pass
class PolicyError(ValueError): pass
class Cancelled(Exception): pass

def atomic(path,obj):
    """Durable atomic JSON write; tolerate transient Windows file-sharing locks.

    Windows os.replace can briefly fail with ACCESS_DENIED / SHARING_VIOLATION
    while another process (including our CLI status reader) has state.json open.
    Do not delete the destination or fall back to a non-atomic copy. A persistent
    permission failure must still be raised after bounded retries.
    """
    path=Path(path); path.parent.mkdir(parents=True,exist_ok=True)
    tmp=path.with_name('.'+path.name+'-'+uuid.uuid4().hex+'.tmp')
    try:
        with tmp.open('w',encoding='utf-8',newline='\n') as f:
            json.dump(obj,f,ensure_ascii=False,allow_nan=False); f.flush(); os.fsync(f.fileno())
        deadline=time.monotonic()+3.0
        delay=0.025
        while True:
            try:
                os.replace(tmp,path)
                break
            except PermissionError as e:
                # WinError 5: ACCESS_DENIED; 32: sharing violation;
                # 33: lock violation. Other errors are not recoverable by waiting.
                if getattr(e,'winerror',None) not in (5,32,33) or time.monotonic()>=deadline:
                    raise
                time.sleep(delay)
                delay=min(delay*1.6,0.25)
    finally: tmp.unlink(missing_ok=True)

def load(path,default=None):
    try: return json.loads(Path(path).read_text(encoding='utf-8-sig'))
    except FileNotFoundError: return default

def settings():
    return load(ROOT/'settings.json',{})

def jobdir(jid):
    if not isinstance(jid,str) or not ID.fullmatch(jid): raise InputError('Invalid job ID')
    return ROOT/'jobs'/jid

def cancel_requested(jid): return (jobdir(jid)/'cancel').exists()

def state(jid,status,**fields):
    atomic(jobdir(jid)/'state.json',{'job_id':jid,'state':status,'updated':time.time(),**fields})

def inside(p,root):
    try: return p.is_relative_to(root)
    except (ValueError,OSError): return False

def skipped(p):
    n=p.name.lower()
    return n in SKIP_DIR or n in SKIP_NAMES or n=='.env' or n.startswith('.env.') or n.endswith(('.pem','.pfx','.p12','.key','.kdbx'))

def is_link(p):
    return p.is_symlink() or bool(getattr(p.lstat(),'st_file_attributes',0)&1024)

def approved(source,flag,cfg):
    """Canonicalize request and locally approved root; reject unresolved paths."""
    try:
        item=Path(source)
        if not item.is_absolute(): return False
        item=item.resolve(strict=True)
        for row in cfg.get('sources',[]):
            if not isinstance(row,dict) or row.get(flag) is not True: continue
            raw=row.get('path')
            if not isinstance(raw,str) or not raw: continue
            try:
                root=Path(raw)
                if root.is_absolute() and inside(item,root.resolve(strict=True)):
                    return True
            except (OSError,ValueError,RuntimeError,TypeError):
                # A missing or invalid grant cannot authorize this source.
                # It must not invalidate other independently approved roots.
                continue
    except (OSError,ValueError,RuntimeError,TypeError):
        return False
    return False

def normalize(task,source=None,privacy='private',request_id=None,parent=None):
    if not isinstance(task,str) or not task.strip() or len(task)>12000: raise InputError('Provide a short task (1–12000 characters), not raw logs.')
    if privacy not in ('private','public'): raise InputError('privacy must be private or public')
    cfg=settings(); task=task.strip()
    if privacy=='public' and SECRET.search(task): raise PolicyError('Possible credential in task; cloud denied')
    if parent:
        old=load(jobdir(parent)/'request.json')
        if not old or not (jobdir(parent)/'snapshot'/'manifest.json').is_file(): raise InputError('Original snapshot unavailable')
        if privacy!=old['privacy']: raise PolicyError('Follow-up may not change privacy')
        return {'task':task,'sources':old['sources'],'privacy':privacy,'export':old['export'],'parent':parent}
    if source is None:
        default=cfg.get('default_source')
        if default: source=[default]
        else: raise InputError('Specify source path or configure one default source; do not paste the data.')
    if isinstance(source,str): source=[source]
    if not isinstance(source,list) or not 1<=len(source)<=16 or not all(isinstance(x,str) for x in source): raise InputError('Provide 1–16 source paths')
    paths=[]
    for name in source:
        p=Path(name).expanduser()
        if not p.is_absolute() or not p.exists(): raise InputError('Source not found or not absolute')
        if is_link(p): raise PolicyError('Links/reparse points not supported')
        p=p.resolve(strict=True)
        if p==Path(p.anchor) or inside(p,ROOT) or inside(ROOT,p): raise PolicyError('Whole drive or hub state may not be used as a source')
        if skipped(p): raise PolicyError('Protected source type')
        if not (p.is_file() or p.is_dir()): raise InputError('Source must be a file or directory')
        if privacy=='public' and not approved(p,'cloud',cfg): raise PolicyError('Cloud source not authorized by local administrator')
        if str(p) not in paths: paths.append(str(p))
    # Permission to process locally is not permission to export to Codex.
    export=all(approved(Path(x),'export',cfg) for x in paths) if privacy=='private' else True
    return {'task':task,'sources':paths,'privacy':privacy,'export':export,'parent':None}

def fingerprint(request):
    return hashlib.sha256(json.dumps(request,sort_keys=True,ensure_ascii=False).encode()).hexdigest()

def snapshot(jid,request):
    base=jobdir(jid); target=base/'snapshot'; saved=load(target/'manifest.json')
    if saved is not None: return saved
    if request.get('parent'):
        # Keep parent immutable and copy only its trusted snapshot, not intermediate artifacts.
        source=jobdir(request['parent'])/'snapshot'; m=load(source/'manifest.json')
        if not m: raise InputError('Original snapshot disappeared')
        tmp=base/('snapshot-'+uuid.uuid4().hex)
        shutil.copytree(source,tmp); os.replace(tmp,target); return m
    tmp=base/('snapshot-'+uuid.uuid4().hex); (tmp/'data').mkdir(parents=True)
    files={}; omitted=[]; total=0; seen=0
    def omit(name,reason):
        nonlocal seen
        seen+=1
        if len(omitted)<100: omitted.append({'path':name,'reason':reason})
    def copy_file(p,rel):
        nonlocal total
        if cancel_requested(jid): raise Cancelled()
        if is_link(p) or skipped(p): omit(rel,'protected/link'); return
        if len(files)>=MAX_FILES: raise InputError('Source exceeds file cap; narrow the scope.')
        before=p.stat(); size=before.st_size
        if total+size>MAX_BYTES: raise InputError('Snapshot exceeds 2 GiB; narrow source/range.')
        dest=tmp/'data'/rel; dest.parent.mkdir(parents=True,exist_ok=True); h=hashlib.sha256(); possible_secret=False; tail=''
        with p.open('rb') as fi,dest.open('xb') as fo:
            remaining=size
            while remaining:
                if cancel_requested(jid): raise Cancelled()
                chunk=fi.read(min(1024*1024,remaining))
                if not chunk: break
                fo.write(chunk); h.update(chunk); remaining-=len(chunk)
                if request['privacy']=='public':
                    s=tail+chunk.decode('utf-8','replace'); possible_secret|=bool(SECRET.search(s)); tail=s[-512:]
        after=p.stat()
        if remaining or before.st_size!=after.st_size or before.st_mtime_ns!=after.st_mtime_ns or is_link(p):
            dest.unlink(); omit(rel,'source changed during snapshot'); return
        if possible_secret: dest.unlink(); omit(rel,'possible credential'); return
        # Cloud default: only textual content; unknown/binary data may contain secrets.
        if request['privacy']=='public':
            with dest.open('rb') as f: head=f.read(8192)
            if b'\x00' in head: dest.unlink(); omit(rel,'binary/cloud denied'); return
        files[rel]={'bytes':size,'sha256':h.hexdigest()}; total+=size
    try:
        for i,name in enumerate(request['sources']):
            p=Path(name); prefix=f'{i+1:02d}_{p.name}'
            if p.is_file(): copy_file(p,prefix); continue
            for folder,dirs,names in os.walk(p,followlinks=False,onerror=lambda e:omit(prefix,'unreadable directory')):
                f=Path(folder)
                for d in list(dirs):
                    q=f/d
                    if skipped(q) or is_link(q): dirs.remove(d); omit(prefix+'/'+q.relative_to(p).as_posix(),'protected/link')
                for n in names:
                    q=f/n; rel=prefix+'/'+q.relative_to(p).as_posix()
                    try: copy_file(q,rel)
                    except (PermissionError,FileNotFoundError,OSError) as e: omit(rel,type(e).__name__)
        if not files: raise InputError('No readable approved files in source')
        m={'id':uuid.uuid4().hex,'files':files,'bytes':total,'omitted_count':seen,'omitted_examples':omitted,'created':time.time()}
        atomic(tmp/'manifest.json',m); os.replace(tmp,target); return m
    finally:
        if tmp.exists(): shutil.rmtree(tmp,ignore_errors=True)

def source_file(snap,name):
    m=load(snap/'manifest.json'); files=m['files']
    if not isinstance(name,str) or name not in files: raise InputError('Use a path from list_files')
    p=(snap/'data'/name).resolve(strict=True)
    if not inside(p,(snap/'data').resolve()) or not p.is_file(): raise PolicyError('Invalid snapshot path')
    return p

def decode(raw):
    if raw.startswith((b'\xff\xfe',b'\xfe\xff')): return raw.decode('utf-16')
    try: return raw.decode('utf-8-sig')
    except UnicodeError: return raw.decode('cp1251',errors='replace')

def read_lines(snap,name,start=1,end=100,max_chars=MAX_REPLY):
    if type(start) is not int or type(end) is not int or not 1<=start<=end or end-start>20000: raise InputError('Invalid line range')
    p=source_file(snap,name)
    # TextIO streaming, including UTF-16 BOM and cp1251 fallback. No huge read into RAM.
    with p.open('rb') as f: head=f.read(65536)
    enc='utf-16' if head.startswith((b'\xff\xfe',b'\xfe\xff')) else 'utf-8-sig'
    if enc=='utf-8-sig':
        try: head.decode('utf-8-sig',errors='strict')
        except UnicodeError: enc='cp1251'
    out=[]; chars=0; actual=start-1; truncated=False
    with p.open('r',encoding=enc,errors='replace',newline=None) as f:
        for i,line in enumerate(f,1):
            if i<start: continue
            if i>end: break
            line=line.rstrip('\r\n')
            if chars+len(line)>max_chars: truncated=True; break
            out.append(line); chars+=len(line)+1; actual=i
    return {'path':name,'start':start,'end':actual,'text':'\n'.join(out),'truncated':truncated,'encoding':enc}

def validate_report(snap,obj):
    if not isinstance(obj,dict): raise InputError('Expected structured report')
    if obj.get('status') not in ('success','partial','need_info','failed'): raise InputError('Unknown result status')
    summary=obj.get('summary')
    if not isinstance(summary,str) or not summary.strip() or len(summary)>16000: raise InputError('Missing/oversized summary')
    findings=obj.get('findings',[])
    if not isinstance(findings,list) or len(findings)>100: raise InputError('Invalid findings')
    m=load(snap/'manifest.json'); result=[]; invalid=0
    for f in findings:
        if not isinstance(f,dict) or not isinstance(f.get('fact'),str) or len(f['fact'])>5000: invalid+=1; continue
        refs=[]; ref_size=0; ev=f.get('evidence',[])
        if not isinstance(ev,list) or len(ev)>20: invalid+=1; continue
        for e in ev:
            try:
                q=read_lines(snap,e['path'],e['start'],e['end'],max_chars=40000)
                if q['truncated'] or q['end']!=e['end'] or not isinstance(e.get('quote'),str) or not e['quote'].strip() or len(e['quote'])>40000 or e['quote'] not in q['text']: raise InputError('Unverified quotation')
                if ref_size+len(e['quote'])>50000: raise InputError('Finding evidence exceeds page limit; split finding')
                ref_size+=len(e['quote'])
                refs.append({'path':e['path'],'start':e['start'],'end':e['end'],'quote':e['quote'],'snapshot':m['id'],'sha256':m['files'][e['path']]['sha256']})
            except (KeyError,TypeError,ValueError,OSError): invalid+=1
        kind=f.get('kind','observed')
        if kind not in ('observed','derived','hypothesis'): invalid+=1; continue
        if not refs: invalid+=1; continue
        result.append({'fact':f['fact'],'kind':kind,'evidence':refs})
    status={'success':'SUCCEEDED','partial':'PARTIAL','need_info':'NEEDS_INFO','failed':'FAILED'}[obj['status']]
    limits=obj.get('limitations',[])
    limits=[x[:1000] for x in limits[:20] if isinstance(x,str)] if isinstance(limits,list) else []
    coverage=obj.get('coverage','')
    if invalid or (status=='SUCCEEDED' and (not result or not isinstance(coverage,str) or not coverage.strip())) or m['omitted_count']:
        if status=='SUCCEEDED': status='PARTIAL'
        if invalid: limits.append(f'Некоторые ссылки не прошли проверку: {invalid}.')
        if not result: limits.append('Нет подтверждённых ссылок на источники.')
        if m['omitted_count']: limits.append(f'Исключено источников: {m["omitted_count"]}.')
    report={'state':status,'summary':summary,'findings':result,'coverage':coverage[:2000] if isinstance(coverage,str) else '', 'limitations':limits,'snapshot':m['id'],'verification':'Цитаты и диапазоны проверены; истинность смысловых выводов и полнота анализа не гарантированы.'}
    # Never silently truncate a large result. Store it locally and page via evidence API.
    return report
