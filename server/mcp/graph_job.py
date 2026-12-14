"""Strict private graph job schema."""
import re
TOOLS=frozenset(('worker.graph_lookup','worker.graph_analyze','worker.graph_result'))
ID=re.compile(r'[a-f0-9]{32}\Z')
SEL=re.compile(r'[A-Za-z0-9_./-]+\.py:[A-Za-z_][A-Za-z0-9_.]*\Z')
def validate(tool,args):
 if tool not in TOOLS or not isinstance(args,dict):raise ValueError('unknown graph operation')
 fields={'worker.graph_lookup':{'source','symbol'},'worker.graph_analyze':{'source','task','graph_selection'},'worker.graph_result':{'job_id'}}[tool]
 if set(args)!=fields:raise ValueError('invalid graph fields')
 if tool=='worker.graph_result':
  if not isinstance(args['job_id'],str) or not ID.fullmatch(args['job_id']):raise ValueError('invalid original CG job ID')
  return
 s=args['source']
 if not isinstance(s,str) or not 1<=len(s)<=1024 or any(ord(c)<32 for c in s) or not (s.startswith('/') or re.match(r'^[A-Za-z]:[\\/]',s)):raise ValueError('explicit absolute source required')
 if tool=='worker.graph_lookup':
  if not isinstance(args['symbol'],str) or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,99}',args['symbol']):raise ValueError('invalid symbol')
 else:
  t=args['task'];v=args['graph_selection']
  if not isinstance(t,str) or not 1<=len(t)<=12000 or not t.strip():raise ValueError('invalid task')
  if not isinstance(v,list) or not 1<=len(v)<=8 or any(not isinstance(x,str) or len(x)>240 or not SEL.fullmatch(x) or x.startswith('/') or '..' in x.split(':')[0].split('/') for x in v) or len(set(v))!=len(v):raise ValueError('invalid selectors')
