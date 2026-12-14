"""Passive telemetry. No model calls. No raw content in snapshots sent to Codex."""
import json, os, time, re, math, uuid
from collections import deque
from pathlib import Path

FILES={'live-events.jsonl','live.json','.aiw-live-enabled'}

def atomic(path,value):
    tmp=path.with_name('.'+path.name+'-'+uuid.uuid4().hex+'.tmp')
    try:
        tmp.write_text(json.dumps(value,ensure_ascii=False),encoding='utf-8'); os.replace(tmp,path)
    finally:
        try: tmp.unlink(missing_ok=True)
        except OSError: pass

def load(path):
    try: return json.loads(path.read_text(encoding='utf-8'))
    except (OSError,ValueError): return None

def seconds(x):
    return round(max(0,x),2)

def number(x):
    return x if isinstance(x,(int,float)) and not isinstance(x,bool) and math.isfinite(x) and x>=0 else None

class Tail:
    def __init__(self,path): self.path=path; self.offset=0; self.pending=b''; self.discard=False
    def read(self,final=False):
        try:
            with self.path.open('rb') as f:
                f.seek(self.offset); data=f.read(2*1024*1024); self.offset=f.tell()
        except OSError: return []
        parts=(self.pending+data).split(b'\n'); self.pending=parts.pop()
        if self.discard and parts: parts.pop(0); self.discard=False
        if len(self.pending)>2*1024*1024: self.pending=b''; self.discard=True
        if final and self.pending and not self.discard: parts.append(self.pending); self.pending=b''
        out=[]
        for line in parts:
            try:
                e=json.loads(line.decode('utf-8-sig'))
                if isinstance(e,dict): out.append(e)
            except (ValueError,UnicodeError): pass
        return out

class Tracker:
    def __init__(self,base,source='cli_blocks',now=None):
        self.base=Path(base); self.source=source; self.started=time.time() if now is None else now
        self.last=self.started; self.phase='starting'; self.first=None; self.step_start=None; self.step_first=None
        self.stream_end=None; self.step_count=0; self.usage_steps=0; self.tokens={}; self.tools={}; self.completed_tools=0
        self.retries=0; self.chars=0; self.reason_chars=0; self.samples=deque(); self.seen=set(); self.session=None
        self.usage_keys=set(); self.last_tool=None; self.last_ttft=None; self.last_tps=None; self.last_tps_source=None; self.status='running'; self.exit_code=None; self.last_generation=None; self.history=[]
    def feed(self,e,now=None):
        now=time.time() if now is None else now
        # v2 timestamps originate in the same local server clock; preserve actual inter-event timing.
        if self.source=='server_events' and number(e.get('timestamp')) is not None:
            stamp=e['timestamp']/1000
            if self.started-2 <= stamp <= now+2: now=max(self.started,stamp)
        t=e.get('type',''); p=e.get('part') or {}; sid=e.get('sessionID')
        if not isinstance(t,str) or not isinstance(p,dict): return
        if sid:
            if self.session and sid!=self.session: return
            self.session=sid
        eid=e.get('id') or (p.get('id') if t in ('step_start','step_finish','tool_use','text','reasoning') else None)
        if eid:
            key=(t,str(eid))
            if key in self.seen: return
            self.seen.add(key)
        if not (t.startswith('session.') or t in ('step_start','step_finish','text','reasoning','tool_use','retry','error','background_wait','local_request','local_delta','local_end','local_tool_start','local_tool_end')): return
        self.last=now
        if t in ('session.step.started','step_start','local_request'):
            self.step_count+=1; self.step_start=now; self.step_first=None; self.stream_end=None; self.phase='waiting_first_token' if self.source!='cli_blocks' else 'waiting_for_output_block'; self.last_generation=None
        elif t=='session.step.first-token':
            self.first_token(now); self.phase='receiving_output'
        elif t in ('session.text.delta','session.reasoning.delta','session.tool.input.delta','local_delta','text','reasoning'):
            self.first_token(now,exact=t not in ('text','reasoning'))
            n=number(e.get('chars')) if t not in ('text','reasoning') else len(str(p.get('text','')))
            n=int(n or 0); self.last_generation=now
            if t in ('reasoning','session.reasoning.delta') or e.get('reasoning') is True: self.reason_chars+=n; self.phase='reasoning_output'
            else: self.chars+=n; self.phase='tool_arguments' if t=='session.tool.input.delta' else 'receiving_output'
            if self.source!='cli_blocks': self.samples.append((now,n))
        elif t=='session.tool.input.started': self.phase='tool_arguments'; self.last_tool=self.tool_name(e.get('tool') or 'tool')
        elif t=='session.step.streamed': self.stream_end=now; self.phase='tool_running' if self.tools else 'step_settling'
        elif t in ('session.tool.called','session.shell.started','local_tool_start'):
            self.tools[str(e.get('call') or t)]=now; self.last_tool=self.tool_name(e.get('tool') or ('shell' if 'shell' in t else 'tool')); self.phase='tool_running'
        elif t in ('session.tool.progress',): self.phase='tool_running'
        elif t in ('session.tool.success','session.tool.failed','session.shell.ended','local_tool_end','tool_use'):
            self.completed_tools+=1; self.tools.pop(str(e.get('call') or 'local_tool_start'),None); self.last_tool=self.tool_name(e.get('tool') or p.get('tool') or self.last_tool or 'tool'); self.phase='tool_running' if self.tools else 'tool_completed'
        elif t in ('session.step.ended','session.step.failed','step_finish','local_end'):
            self.phase='tool_running' if self.tools else 'step_completed'; self.add_usage(e.get('tokens') or p.get('tokens'))
            self.stream_end=self.stream_end or now
            # Use explicit llama.cpp timings, or v2 first-token -> stream boundary.
            speed=number(e.get('tps'))
            output=number((e.get('tokens') or {}).get('output'))
            if speed is not None: self.last_tps=round(speed,2); self.last_tps_source='llama_cpp_reported'
            elif self.source=='server_events' and self.step_first is not None and self.stream_end-self.step_first>=0.1 and output is not None:
                self.last_tps=round(output/(self.stream_end-self.step_first),2); self.last_tps_source='provider_output_tokens_over_observed_stream'
        elif t in ('session.retry.scheduled','retry'): self.retries+=1; self.phase='retry_wait'
        elif t=='session.compaction.started': self.phase='compaction'
        elif t=='session.compaction.ended': self.phase='step_completed'
        elif t=='session.execution.started': self.phase='starting'
        elif t in ('session.execution.succeeded','session.execution.failed','session.execution.interrupted'): self.phase=t.rsplit('.',1)[-1]
        elif t=='error': self.phase='error_event'
        elif t=='background_wait': self.phase='background_wait'
        # Bound history and memory; never preserve raw provider text here.
        if t not in ('session.text.delta','session.reasoning.delta','session.tool.input.delta','local_delta','session.tool.progress'):
            self.history.append({'event':t,'at_seconds':seconds(now-self.started),'tool':self.last_tool if 'tool' in t else None}); self.history=self.history[-16:]
    def first_token(self,now,exact=True):
        if self.first is None: self.first=now
        if self.step_first is None:
            self.step_first=now
            if self.step_start is not None and exact:
                delta=now-self.step_start
                # Same-timestamp or near-simultaneous buffered events cannot establish a useful TTFT.
                self.last_ttft=seconds(delta) if delta>=0.02 else None
    @staticmethod
    def tool_name(s): return s if isinstance(s,str) and re.fullmatch(r'[\w.-]{1,60}',s) else 'tool'
    def add_usage(self,u):
        if not isinstance(u,dict): return
        added=False
        for k,v in list((k,u.get(k)) for k in ('input','output','reasoning'))+[(f'cache_{k}',(u.get('cache') or {}).get(k)) for k in ('read','write')]:
            v=number(v)
            if v is not None: self.tokens[k]=self.tokens.get(k,0)+int(v); added=True
        if added: self.usage_steps+=1
    def finish(self,rc,now=None):
        self.status='timeout_unconfirmed' if rc is None else 'client_exited'; self.exit_code=rc; self.save(now)
    def snapshot(self,now=None):
        now=time.time() if now is None else now; end=now
        while self.samples and self.samples[0][0]<now-10: self.samples.popleft()
        speed=None
        if self.status=='running' and self.source in ('server_events','local_stream') and self.phase in ('receiving_output','reasoning_output','tool_arguments') and len(self.samples)>1 and now-self.samples[-1][0]<=3:
            span=now-self.samples[0][0]
            if span>=1: speed=round(sum(n for _,n in self.samples)/4/span,2)
        idle=seconds(now-self.last); phase=self.phase
        if self.status=='running' and idle>=60 and phase not in ('tool_running','retry_wait','compaction','background_wait'): phase='no_visible_activity'
        return {'source':self.source,'status':self.status,'phase':phase,'last_event_phase':self.phase,'session_id':self.session,'started_at':self.started,'updated_at':now,'elapsed_seconds':seconds(end-self.started),'silence_seconds':idle,'first_output_seconds':seconds(self.first-self.started) if self.first is not None else None,'first_output_kind':'block_observed' if self.source=='cli_blocks' else 'first_visible_output','last_ttft_seconds':self.last_ttft,'steps':self.step_count,'usage_steps':self.usage_steps,'usage_complete':False if self.usage_steps<self.step_count or self.source=='cli_blocks' else None,'tokens_reported':self.tokens,'live_tps_estimate':speed,'live_tps_method':'characters/4 over last 10s (estimate)' if speed is not None else None,'last_step_tps':self.last_tps,'last_step_tps_method':self.last_tps_source,'last_tool':self.last_tool,'active_tools':len(self.tools),'oldest_active_tool_seconds':seconds(now-min(self.tools.values())) if self.tools else None,'completed_tools':self.completed_tools,'retries':self.retries,'output_chars':self.chars,'reasoning_chars':self.reason_chars,'exit_code':self.exit_code,'recent_events':self.history}
    def save(self,now=None):
        try: atomic(self.base/'live.json',self.snapshot(now))
        except OSError: pass

class Observer:
    def __init__(self,base,log):
        self.base=Path(base); self.cli=Tracker(base); self.server=Tracker(base,'server_events',self.cli.started); self.ct=Tail(log); self.st=Tail(self.base/'live-events.jsonl')
    def update(self,final=False):
        for tail,tracker in ((self.ct,self.cli),(self.st,self.server)):
            for _ in range(128 if final else 1):
                prev=tail.offset
                try: end=tail.path.stat().st_size
                except OSError: end=prev
                for e in tail.read(final and end-prev<=2*1024*1024):
                    try: tracker.feed(e)
                    except (ValueError,TypeError,AttributeError,OverflowError): pass  # unknown event shape must not interrupt the job
                if tail.offset>=end or tail.offset==prev: break
        return self.server if self.server.session else self.cli
    def finish(self,rc):
        t=self.update(True); t.finish(rc); return t

def current(base,now=None,*,advance=True):
    r=load(Path(base)/'live.json')
    if not isinstance(r,dict): return None
    now=time.time() if now is None else now
    if not advance:
        # Historical / unconfirmed sessions must not acquire fictitious elapsed time.
        r['live_tps_estimate']=None
        r['live_tps_method']=None
        r['telemetry_frozen']=True
        return r
    if r.get('status')=='running':
        age=max(0,now-r.get('updated_at',now)); r['snapshot_age_seconds']=seconds(age)
        if age>5:
            r['observer_stale']=True; r['live_tps_estimate']=None
            r['silence_seconds']=seconds(r.get('silence_seconds',0)+age); r['elapsed_seconds']=seconds(r.get('elapsed_seconds',0)+age)
            if r['silence_seconds']>=60 and r.get('phase') not in ('tool_running','retry_wait','compaction','background_wait'): r['phase']='no_visible_activity'
    return r

def compact(r):
    if not r: return None
    return {k:v for k,v in r.items() if k not in ('recent_events','session_id','started_at','updated_at')}

def preview(base):
    """Explicit public-only inspection; not included in default monitor output."""
    p=Path(base)/'console.log'; tail=Tail(p)
    try: tail.offset=max(0,p.stat().st_size-256*1024)
    except OSError: return []
    result=[]
    for e in tail.read(True):
        part=e.get('part') or {}
        if e.get('type') in ('text','reasoning') and isinstance(part,dict) and isinstance(part.get('text'),str):
            result.append({'type':e['type'],'text':part['text'][-500:]})
    return result[-3:]
