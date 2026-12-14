"""Deterministic log-severity scan and compact result rendering."""
import json,re,time
from pathlib import Path
from . import core
SEVERITY=re.compile(r'(?i)(?:^|[\s\[|])(?P<level>ERROR|FATAL|CRITICAL|WARNING|WARN)(?=$|[\s\]:|,])|^\s*Traceback \(most recent call last\):')
LOG_EXT={'.log','.out','.err','.stderr','.stdout'}
def scan_snapshot(jid):
    base=core.jobdir(jid); snap=base/'snapshot'; m=core.load(snap/'manifest.json',{})
    counts={'errors':0,'warnings':0}; examples=[]; last={}; complete=True; scanned=0
    deadline=time.monotonic()+60
    with (base/'diagnostics.jsonl').open('w',encoding='utf-8') as out:
        for name in m.get('files',{}):
            if Path(name).suffix.lower() not in LOG_EXT: continue
            scanned+=1
            try:
                p=core.source_file(snap,name)
                with p.open('rb') as f: head=f.read(65536)
                enc='utf-16' if head.startswith((b'\xff\xfe',b'\xfe\xff')) else 'utf-8-sig'
                if b'\x00' in head and enc!='utf-16': complete=False; continue
                try: head.decode(enc)
                except UnicodeError: enc='cp1251'
                with p.open('r',encoding=enc,errors='replace') as f:
                    line_no=1; matched=False
                    while True:
                        if core.cancel_requested(jid): raise core.Cancelled()
                        if time.monotonic()>deadline: complete=False; break
                        part=f.readline(65536)
                        if not part: break
                        hit=SEVERITY.search(part)
                        if hit and not matched:
                            level=(hit.group('level') or 'ERROR').upper()
                            counts['warnings' if level in ('WARNING','WARN') else 'errors']+=1
                            row={'path':name,'line':line_no,'level':level,'text':part[max(0,hit.start()-100):hit.start()+400].strip()}
                            out.write(json.dumps(row,ensure_ascii=False)+'\n')
                            last['warning' if level in ('WARNING','WARN') else 'error']=row
                            if len(examples)<8: examples.append(row)
                            matched=True
                        if part.endswith('\n'): line_no+=1; matched=False
                    if not complete and time.monotonic()>deadline: break
            except OSError: complete=False
    return {'scan_complete':complete,'scanned_logs':scanned,**counts,'examples':examples,'last':last,'more':max(0,sum(counts.values())-len(examples))}
def compact(out):
    if out.get('result_withheld'): return out
    result={k:out[k] for k in ('job_id','state','summary') if k in out}
    op=out.get('operation',{})
    if op and (op.get('exit_code')!=0 or op.get('capture_verified') is not True or op.get('capture_complete') is not True):result['operation']=op
    if out.get('fallback'): result['fallback']=out['fallback']
    d=out.get('diagnostics',{})
    if d.get('errors') or d.get('warnings') or d.get('scan_complete') is False: result['diagnostics']={k:v for k,v in d.items() if k!='last'}
    if out.get('tool_errors'): result['tool_errors']=out['tool_errors']
    history=[x for x in out.get('attempt_history',[]) if x.get('reason') or x.get('tool_errors') or x.get('provider_error')]
    if history: result['attempt_errors']=history
    if out.get('limitations'): result['limitations']=out['limitations']
    # Keep answer-bearing findings even if the model wrote a vague summary.
    # Evidence was checked and screened for export before this function.
    summary=str(out.get('summary',''))
    seen=set()
    facts=[]
    for f in out.get('findings',[]):
        fact=f.get('fact','')
        kind=f.get('kind','observed')
        if not isinstance(fact,str) or not fact.strip() or (kind!='hypothesis' and fact in summary) or (kind,fact) in seen:
            continue
        seen.add((kind,fact))
        facts.append({'fact':fact,'kind':kind})
    if facts: result['facts']=facts
    # A page is not the full report. Never turn an incomplete page into OK.
    if 'next_offset' in out:
        result['next_offset']=out['next_offset']
        result['findings_total']=out.get('findings_total')
    return result
