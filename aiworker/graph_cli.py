"""Bounded locally authenticated client; never starts arbitrary commands."""
import json,sys
from . import client,core
from .graph_job import validate
def run(op,job,args):
 if not core.ID.fullmatch(job):raise ValueError('invalid CG job')
 if op=='graph_result':
  if not isinstance(args,dict) or set(args)!={'worker_job_id'} or not isinstance(args['worker_job_id'],str) or not core.ID.fullmatch(args['worker_job_id']):raise ValueError('invalid Worker ID')
  return client.call('graph_result',job_id=args['worker_job_id'],wait_seconds=0)
 validate('worker.'+op,args)
 if op=='graph_lookup':return client.call('graph_lookup',**args)
 if op=='graph_analyze':return client.call('delegate',**args,privacy='private',request_id='cg-graph-'+job,wait_seconds=0)
 raise ValueError('unknown operation')
def main():
 try:
  raw=sys.stdin.buffer.read(65537)
  if len(raw)>65536:raise ValueError('request too large')
  out=run(sys.argv[1],sys.argv[2],json.loads(raw))
 except (ValueError,KeyError,TypeError,IndexError):out={'state':'NEEDS_INFO','summary':'Invalid graph request'}
 print(json.dumps(out,ensure_ascii=True))
if __name__=='__main__':main()
