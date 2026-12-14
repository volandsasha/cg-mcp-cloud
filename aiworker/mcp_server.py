"""Codex interface: one short natural-language task, no temporary JSON job files."""
from mcp.server.fastmcp import FastMCP
from .client import call
from . import cg_adapter
m=FastMCP('ai-worker-hub')
@m.tool()
def delegate(task:str,source:str|list[str]|None=None,privacy:str='private',request_id:str|None=None,wait_seconds:int=20)->dict:
    """Get relevant information from files/logs/code. Worker chooses tools and writes auxiliary scripts. Use absolute source path(s) if known. Private by default. Public requires locally approved source. Do not paste raw data."""
    return call('delegate',task=task,source=source,privacy=privacy,request_id=request_id,wait_seconds=wait_seconds)
@m.tool()
def status(job_id:str)->dict:
    """Get compact job state; do not poll in a tight loop."""
    return call('status',job_id=job_id)
@m.tool()
def result(job_id:str,offset:int=0,wait_seconds:int=20)->dict:
    """Get the compact verified report or a page of findings (use returned next_offset)."""
    return call('result',job_id=job_id,offset=offset,wait_seconds=wait_seconds)
@m.tool()
def followup(job_id:str,task:str,request_id:str|None=None,wait_seconds:int=20)->dict:
    """Ask a follow-up using the original authorized snapshot."""
    return call('followup',job_id=job_id,task=task,request_id=request_id,wait_seconds=wait_seconds)
@m.tool()
def cancel(job_id:str)->dict:
    """Request cancellation. Completed work remains stored."""
    return call('cancel',job_id=job_id)
@m.tool()
def worker_find(source:str|list[str],find:str,request_id:str|None=None,worker:bool=True)->dict:
    """One short goal in English. Worker reads the authorized full source before trimming. Cloud only for roots explicitly approved locally for cloud; otherwise local only. Returns job ID immediately; use worker_result later. If disabled, call the original tool unchanged."""
    return cg_adapter.find_source(source,find,request_id,worker)
@m.tool()
def process_data(data:dict|str,find:str,request_id:str,worker:bool=True)->dict|str:
    """Extract a short factual answer from data already obtained through any tool. For large files use worker_find with a path. Never hide errors. Private local processing. When disabled, return original data."""
    return cg_adapter.process_output(data,find,request_id,worker)
@m.tool()
def worker_result(job_id:str)->dict|str:
    """Read compact result; OK may be the entire response. Errors and missing information are always retained. Use result for full evidence."""
    return cg_adapter.compact_result(job_id)
if __name__=='__main__': m.run(transport='stdio')
