"""Authenticated same-process HTTP route for Workers, and direct MCP query.
No listener of its own in production. Distinct per-client credentials, read-only."""
import hashlib,hmac,json,re,asyncio
from pathlib import Path
from starlette.responses import JSONResponse
from memory_index import policy
from memory_core import Core
class Endpoint:
 def __init__(self,core,clients,hosts=('mcp.example.invalid','localhost','127.0.0.1')):
  self.core=core;self.clients=Path(clients);self.slots=asyncio.Semaphore(8);self.hosts=tuple(hosts)
 def authorized(self,headers):
  a=[v for k,v in headers if k.lower()==b'authorization']
  if len(a)!=1 or not a[0].startswith(b'Bearer ') or not 40<=len(a[0])-7<=256:return None
  if not self.clients.is_file() or self.clients.stat().st_size>256*1024:return None
  rows=json.loads(self.clients.read_text())
  if not isinstance(rows,list) or len(rows)>128:return None
  digest=hashlib.sha256(a[0][7:]).hexdigest()
  for r in rows:
   if set(r)!={'sha256','scope'} or not re.fullmatch('[a-f0-9]{64}',r['sha256']):return None
   if hmac.compare_digest(digest,r['sha256']):
    p=self.core.scope if r['scope']=='central' else Path(r['scope'])
    if r['scope']!='central' and (p.parent!=self.clients.parent or not p.name.startswith('scope-')):return None
    policy(p);return p
  return None
 async def __call__(self,scope,receive,send):
  async def reply(code,data):await JSONResponse(data,status_code=code)(scope,receive,send)
  try:
   if scope['path']!='/memory/query' or scope['method']!='POST':return await reply(404,{'state':'UNAVAILABLE'})
   host=[v.decode('ascii').lower().split(':')[0] for k,v in scope['headers'] if k.lower()==b'host']
   if len(host)!=1 or host[0] not in self.hosts:return await reply(421,{'state':'POLICY_BLOCKED'})
   p=self.authorized(scope['headers'])
   if not p:return await reply(401,{'state':'POLICY_BLOCKED'})
   if self.slots.locked():return await reply(429,{'state':'BUSY'})
   async with self.slots:
    raw=bytearray()
    while True:
     r=await asyncio.wait_for(receive(),timeout=5)
     if r['type']!='http.request':return
     raw.extend(r.get('body',b''))
     if len(raw)>16384:return await reply(413,{'state':'NEEDS_INFO'})
     if not r.get('more_body'):break
    d=json.loads(raw)
    if not isinstance(d,dict) or not {'query'}<=set(d)<={'query','limit','answer'}:raise ValueError('invalid request')
    result=await asyncio.to_thread(self.core.query,**d,client_scope=p)
    if self.authorized(scope['headers'])!=p:return await reply(403,{'state':'POLICY_BLOCKED'})
    return await reply(200,result)
  except (ValueError,KeyError,TypeError,OSError,TimeoutError):
   return await reply(400,{'state':'UNAVAILABLE','summary':'Memory query unavailable in current scope'})
def register_memory(server,core,annotation):
 @server.tool(annotations=annotation)
 def memory_query(query:str,limit:int=12,answer:bool=False)->dict:
  """Query the unified central project memory. Optional answer uses configured local model; evidence is returned without it by default. No client database or source paths."""
  return core.query(query,limit,answer)
