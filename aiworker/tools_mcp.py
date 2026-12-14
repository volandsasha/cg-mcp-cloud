"""Official MCP SDK serves only snapshot-scoped tools to OpenCode."""
import sys, os, threading
from mcp.server.fastmcp import FastMCP
from .tools import Tools
from . import core

def main():
    # OpenCode's Groq credential must not reach tools or their subprocesses.
    for name in ('GROQ_API_KEY','NVIDIA_API_KEY'):
        os.environ.pop(name,None)
    t=Tools(sys.argv[1],sys.argv[2]); m=FastMCP('aiw_source')
    lock=threading.Lock()
    def tracked(fn,*args,**kwargs):
        def record(note):
            with lock:
                p=t.base/'tool-errors.json'; core.atomic(p,core.load(p,[])+[note])
        try: result=fn(*args,**kwargs)
        except (ValueError,TypeError,KeyError,OSError) as e:
            record({'tool':fn.__name__,'error':str(e)[:500]}); raise
        if isinstance(result,dict) and (result.get('error') or result.get('exit_code') not in (None,0) or result.get('available') is False):
            record({'tool':fn.__name__,'error':str(result.get('error') or result.get('reason') or 'nonzero exit')[:500],'exit_code':result.get('exit_code')})
        return result
    @m.tool()
    def list_files(query:str='',offset:int=0,limit:int=100)->dict:
        """List the authorized snapshot file names and sizes, optionally filtering by name."""
        return tracked(t.list_files,query,offset,limit)
    @m.tool()
    def read(path:str,start:int=1,end:int=100)->dict:
        """Read exact line ranges from an authorized source file."""
        return tracked(t.read,path,start,end)
    @m.tool()
    def search(query:str,path_contains:str='',limit:int=60,statistics:bool=False)->dict:
        """Literal case-insensitive search of authorized files. Returns verified line numbers and counts."""
        return tracked(t.search,query,path_contains,limit,statistics=statistics)
    @m.tool()
    def symbols(query:str='',limit:int=50)->dict:
        """Find code definitions using Universal Ctags when installed; verify calls with search/read."""
        return tracked(t.symbols,query,limit)
    @m.tool()
    def python(code:str)->dict:
        """Run a short temporary Python script in an isolated sandbox. Read sources under /input. No external network."""
        return tracked(t.python,code)
    @m.tool()
    def finish(report:dict|None=None, status:str|None=None, summary:str|None=None,
               coverage:str|None=None, limitations:list[str]|None=None,
               findings:list[dict]|None=None, refs:list[str]|None=None)->dict:
        """Submit the final verified report. Prefer FLAT arguments: status, summary,
        coverage, limitations, findings. Example:
        {"status":"success","summary":"...","coverage":"searched file",
         "limitations":[],"findings":[{"fact":"...","kind":"observed",
         "evidence":[{"path":"file.txt","start":2,"end":2,"quote":"EXACT source line"}]}]}.
        Prefer report={status,summary,refs:[actual IDs from read/search],limitations:[]}. Host resolves IDs. Legacy evidence quotes must be exact.
        Counts computed by aiw_search are derived findings: cite real matching lines,
        never invent a numeric quote such as "58" for a line without that text.
        Legacy {"report":{...}} calls are also accepted.
        """
        if report is None:
            report={'status':status,'summary':summary,'coverage':coverage,
                    'limitations':limitations,'findings':findings}
            if refs is not None: report['refs']=refs
        elif any(v is not None for v in (status,summary,coverage,limitations,findings,refs)):
            return {'accepted':False,'error':'Use flat fields OR report, not both.'}
        # Groq treats invalid tool argument shapes as an HTTP 400, so accept
        # both historically used input shapes but NEVER waive verification.
        t.check()
        rejected=t.base/'finish-corrections.json'
        errors=[]
        try:
            checked=core.validate_report(t.snap,t.expand_report(report))
            if report.get('status')=='success' and checked['state']=='PARTIAL':
                errors=[x for x in checked['limitations']
                        if 'ссылки' in x or 'подтверждённых' in x]
        except (core.InputError,core.PolicyError,ValueError,TypeError,KeyError) as e:
            errors=[str(e)[:180]]
        if errors:
            count=core.load(rejected,{}).get('count',0)
            if not isinstance(count,int): count=0
            if count<2:
                core.atomic(rejected,{'count':count+1})
                return {'accepted':False,'state':'CORRECTION_REQUIRED','issues':errors,
                        'instruction':'Fix the evidence and call aiw_finish again. Every quote must literally appear inside the cited path/start/end source lines. For computed totals, cite actual source examples and put numeric totals in fact/summary; never cite invented numeric-only quotes.'}
        return tracked(t.finish,report)
    m.run(transport='stdio')
if __name__=='__main__': main()
