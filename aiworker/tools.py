"""Narrow read-only tools and temporary code in an optional Docker sandbox."""
import json, os, re, shutil, subprocess, tempfile, time, uuid
from pathlib import Path
from . import core

class Tools:
    def __init__(self,jid,attempt):
        self.jid=jid; self.base=core.jobdir(jid)/'attempts'/attempt
        self.snap=core.jobdir(jid)/'snapshot'
        self.manifest=core.load(self.snap/'manifest.json')
        self.base.mkdir(parents=True,exist_ok=True)
    def check(self):
        if core.cancel_requested(self.jid): raise core.Cancelled()
    def evidence_refs(self,value):
        """Assign stable references to actual tool-returned source lines."""
        import hashlib
        rows=[]
        if isinstance(value,dict) and 'path' in value and 'text' in value and 'start' in value:
            for n,line in enumerate(value['text'].split('\n'),value['start']):
                if line.strip(): rows.append((value['path'],n,line[:1200]))
        elif isinstance(value,dict):
            for x in value.get('examples',[]):
                if isinstance(x,dict) and all(k in x for k in ('path','line','text')):
                    rows.append((x['path'],x['line'],x['text']))
        if not rows: return value
        target=self.base/'evidence-refs.json'
        refs=core.load(target,{})
        # Bounded persistent catalog; never accept model-supplied evidence IDs.
        ids={}
        for path,n,quote in rows:
            key='r'+hashlib.sha256(json.dumps([path,n,quote],ensure_ascii=False).encode()).hexdigest()[:12]
            if key not in refs and len(refs)>=4000: continue
            refs[key]={'path':path,'start':n,'end':n,'quote':quote}
            ids[str(n) if 'path' in value else path+':'+str(n)]=key
        core.atomic(target,refs)
        return {**value,'refs':ids}
    def expand_report(self,report):
        if not isinstance(report,dict): return report
        refs=core.load(self.base/'evidence-refs.json',{})
        if 'refs' not in report: return report
        result=dict(report)
        ids=result.pop('refs')
        if not isinstance(ids,list) or not all(isinstance(i,str) and i in refs for i in ids) or len(ids)>20:
            raise core.InputError('Unknown evidence reference; use IDs returned by read/search')
        if result.get('findings'): raise core.InputError('Use refs or findings, not both')
        result['findings']=[{'fact':result.get('summary',''),'kind':'derived','evidence':[refs[i] for i in dict.fromkeys(ids)]}] if ids else []
        result.setdefault('coverage','Inspected authorized source using recorded tool references.')
        result.setdefault('limitations',[])
        return result
    def list_files(self,query:str='',offset:int=0,limit:int=100):
        self.check(); limit=max(1,min(200,limit)); offset=max(0,offset)
        matches=[{'path':n,'bytes':x['bytes']} for n,x in self.manifest['files'].items() if query.casefold() in n.casefold()]
        return {'total':len(matches),'offset':offset,'files':matches[offset:offset+limit],'omitted':self.manifest['omitted_count']}
    def read(self,path:str,start:int=1,end:int=100):
        self.check(); return self.evidence_refs(core.read_lines(self.snap,path,start,end,max_chars=24000))
    def search(self,query:str,path_contains:str='',limit:int=60,statistics:bool=False):
        """Literal text search with source locations. Use isolated Python for semantic/complex cases."""
        self.check()
        if not query or len(query)>1000: raise core.InputError('Search query must contain 1–1000 characters')
        limit=max(1,min(100,limit)); results=[]; matches=0; scanned=0; deadline=time.monotonic()+30; complete=True; stats=[]
        for name in self.manifest['files']:
            if path_contains.casefold() not in name.casefold(): continue
            self.check(); p=core.source_file(self.snap,name)
            with p.open('rb') as f: head=f.read(65536)
            if b'\x00' in head and not head.startswith((b'\xff\xfe',b'\xfe\xff')): continue
            enc='utf-16' if head.startswith((b'\xff\xfe',b'\xfe\xff')) else 'utf-8-sig'
            if enc=='utf-8-sig':
                try: head.decode(enc)
                except UnicodeError: enc='cp1251'
            lines=0; hits=0; first=None; last=None; gap=None; uniform=True
            with p.open('r',encoding=enc,errors='replace') as f:
                for i,line in enumerate(f,1):
                    if i%2048==0:
                        self.check()
                        if time.monotonic()>deadline: complete=False; break
                    lines=i
                    if query.casefold() in line.casefold():
                        matches+=1; hits+=1
                        hit={'path':name,'line':i,'text':line.rstrip()[:1200]}
                        if first is None: first=hit
                        if last is not None:
                            delta=i-last['line']
                            if gap is None: gap=delta
                            elif gap!=delta: uniform=False
                        last=hit
                        if len(results)<limit: results.append({'path':name,'line':i,'text':line.rstrip()[:1200]})
            scanned+=1
            if statistics and len(stats)<20:
                stats.append({'path':name,'total_lines':lines,'matches':hits,'first_match':first,'last_match':last,'uniform_line_gap':gap if uniform and hits>=2 else None,'complete':complete})
            if not complete or time.monotonic()>deadline: complete=False; break
        result={'matches_in_scanned':matches,'files_scanned':scanned,'complete':complete,'examples':results,'more_matches':matches>len(results)}
        if statistics: result.update(file_statistics=stats,statistics_truncated=scanned>len(stats))
        return self.evidence_refs(result)
    def symbols(self,query:str='',limit:int=50):
        """Use Universal Ctags (if installed) for definitions; literal search for call sites."""
        self.check(); exe=shutil.which('ctags')
        if not exe: return {'available':False,'reason':'Universal Ctags not installed; use search/read for definitions and call sites.'}
        index=self.snap.parent/'symbols.jsonl'
        if not index.exists():
            tmp=self.base/('tags-'+uuid.uuid4().hex+'.jsonl')
            try:
                with tmp.open('wb') as out:
                    p=subprocess.run([exe,'--options=NONE','--output-format=json','--fields=+nK','--extras=+q','--sort=no','-f','-','-R','.'],cwd=self.snap/'data',stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.DEVNULL,timeout=60)
                if p.returncode or tmp.stat().st_size>64*1024**2: return {'available':False,'reason':'Ctags index failed/too large; use search.'}
                os.replace(tmp,index)
            except (OSError,subprocess.SubprocessError): return {'available':False,'reason':'Ctags unavailable; use search.'}
            finally: tmp.unlink(missing_ok=True)
        matches=[]; total=0; limit=max(1,min(100,limit))
        with index.open(encoding='utf-8',errors='replace') as f:
            for raw in f:
                try: e=json.loads(raw)
                except ValueError: continue
                name=e.get('name',''); path=str(e.get('path','')).replace('\\','/').removeprefix('./')
                if e.get('_type')!='tag' or path not in self.manifest['files'] or query.casefold() not in name.casefold(): continue
                total+=1
                if len(matches)<limit: matches.append({'name':name,'path':path,'line':e.get('line'),'kind':e.get('kind'),'scope':e.get('scope')})
        return {'available':True,'total':total,'definitions':matches,'note':'Definitions only; use search/read to verify call sites. Dynamic references may be missed.'}
    def python(self,code:str):
        """Run temporary Python in a network-disabled sandbox with read-only input."""
        self.check(); cfg=core.settings(); docker=shutil.which('docker'); image=cfg.get('sandbox_image')
        if not isinstance(code,str) or len(code)>40000: raise core.InputError('Invalid code length')
        if cfg.get('sandbox_wasm'):
            return self._python_wasm(code,Path(cfg['sandbox_wasm']))
        if not docker or not isinstance(image,str) or not re.fullmatch(r'sha256:[a-f0-9]{64}',image):
            return {'error':'Isolated Python unavailable. No host code executed.'}
        snap=str((self.snap/'data').resolve())
        if ',' in snap: return {'error':'Docker bind mount path with comma not supported'}
        name='aiw-'+uuid.uuid4().hex
        # Never pull images or mount the host Docker socket from a model request.
        args=[docker,'run','--rm','--name',name,'--pull','never','--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--pids-limit','64','--memory','768m','--cpus','1','--user','65534:65534','--tmpfs','/tmp:rw,nosuid,nodev,noexec,size=64m','--mount',f'type=bind,source={snap},target=/input,readonly','-i',image,'python','-I','-']
        script=self.base/('script-'+uuid.uuid4().hex+'.py'); script.write_text(code,encoding='utf-8')
        log=script.with_suffix('.out'); start=time.monotonic(); reason=None
        try:
            with script.open('rb') as inp,log.open('wb') as out:
                p=subprocess.Popen(args,stdin=inp,stdout=out,stderr=subprocess.STDOUT,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
                while p.poll() is None:
                    if core.cancel_requested(self.jid) or time.monotonic()-start>90 or log.stat().st_size>4*1024*1024:
                        reason='cancelled/timeout/output limit'; break
                    time.sleep(.2)
                if reason: p.kill(); p.wait(timeout=5)
                rc=p.returncode
        except (OSError,subprocess.SubprocessError) as e: return {'error':type(e).__name__}
        finally:
            try: subprocess.run([docker,'rm','-f',name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
            except (OSError,subprocess.SubprocessError): pass
        with log.open('rb') as f: raw=f.read(24000)
        return {'exit_code':rc,'output':raw.decode('utf-8','replace'),'truncated':log.stat().st_size>len(raw),'reason':reason,'bytes':log.stat().st_size}
    def _python_wasm(self,code,wasm):
        import sys
        script=self.base/('script-'+uuid.uuid4().hex+'.py')
        script.write_text(code,encoding='utf-8')
        output=script.with_suffix('.out'); err=script.with_suffix('.err'); runner=script.with_suffix('.runner')
        source=(self.snap/'data').resolve()
        argv=[sys.executable,'-I',str(Path(__file__).with_name('wasm_sandbox.py')),str(wasm),str(source),str(script),str(output),str(err)]
        reason=None; start=time.monotonic()
        try:
            with runner.open('wb') as out:
                proc=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.STDOUT,start_new_session=os.name!='nt',creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
                try:
                    while proc.poll() is None:
                        sizes=sum(p.stat().st_size for p in (output,err,runner) if p.exists())
                        if core.cancel_requested(self.jid) or time.monotonic()-start>60 or sizes>4*1024**2:
                            reason='cancelled/timeout/output limit'; proc.kill(); break
                        time.sleep(.1)
                    rc=proc.wait(timeout=5)
                finally:
                    if proc.poll() is None: proc.kill();proc.wait(timeout=5)
        except (OSError,subprocess.SubprocessError) as e: return {'error':type(e).__name__,'sandbox':'wasi'}
        total=sum(p.stat().st_size for p in (output,err,runner) if p.exists())
        chunks=[]; remaining=24000
        for p in (output,err,runner):
            if p.exists() and remaining:
                with p.open('rb') as f: raw=f.read(remaining)
                chunks.append(raw);remaining-=len(raw)
        return {'exit_code':rc,'output':b'\n'.join(chunks).decode('utf-8','replace'),'truncated':total>24000,'reason':reason,'bytes':total,'sandbox':'wasi'}
    def finish(self,report:dict):
        self.check(); checked=core.validate_report(self.snap,self.expand_report(report))
        core.atomic(self.base/'report.json',checked)
        return {'accepted':True,'state':checked['state'],'limitations':checked['limitations'],'verified_findings':len(checked['findings'])}
    def invoke(self,name,arguments):
        if name not in ('list_files','read','search','symbols','python','finish'): raise core.InputError('Unknown tool')
        if not isinstance(arguments,dict): raise core.InputError('Tool arguments must be object')
        return getattr(self,name)(**arguments)
