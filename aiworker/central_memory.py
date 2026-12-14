"""Worker-side stateless client. No local graph, model, source upload, or fallback."""
import ipaddress,json,ssl,urllib.request,urllib.error
from urllib.parse import urlsplit
from pathlib import Path
class NoRedirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,*args,**kwargs):return None
def query(root,query,limit=12,answer=False):
 if not isinstance(query,str) or not query.strip() or len(query)>2000 or type(limit) is not int or not 1<=limit<=24 or type(answer) is not bool:return {'state':'NEEDS_INFO'}
 root=Path(root);config=root/'central-memory.json'
 try:
  if not config.is_file() or config.stat().st_size>8192:return {'state':'UNAVAILABLE','summary':'Central memory is not configured'}
  cfg=json.loads(config.read_text(encoding='utf-8-sig'))
  if set(cfg)-{'url','ca_file'} or 'url' not in cfg:raise ValueError('invalid local config')
  u=urlsplit(cfg['url'])
  if u.scheme!='https' or u.path!='/memory/query' or u.query or u.fragment or u.username or u.password:raise ValueError('invalid central endpoint')
  if u.hostname!='mcp.example.invalid':
   ip=ipaddress.ip_address(u.hostname or '')
   if not (ip.is_private and cfg.get('ca_file')):raise ValueError('unapproved endpoint')
  elif u.port not in (None,443):raise ValueError('invalid production port')
  if cfg.get('ca_file'):
   ca=Path(cfg['ca_file'])
   if not ca.is_absolute() or not ca.is_file() or ca.stat().st_size>128*1024:raise ValueError('invalid TLS CA')
   context=ssl.create_default_context(cafile=str(ca))
  else:context=ssl.create_default_context()
  token=(root/'central-memory.token').read_text(encoding='ascii').strip()
  if not 40<=len(token)<=256:raise ValueError('invalid token')
  req=urllib.request.Request(cfg['url'],data=json.dumps({'query':query,'limit':limit,'answer':answer},ensure_ascii=False).encode(),headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'})
  with urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=context)).open(req,timeout=40 if answer else 8) as r:raw=r.read(24*1024+1)
  if len(raw)>24*1024:raise ValueError('oversize result')
  d=json.loads(raw)
  if not isinstance(d,dict) or not isinstance(d.get('state'),str):raise ValueError('bad result')
  return d
 except urllib.error.HTTPError as e:
  return {'state':'POLICY_BLOCKED' if e.code in (401,403) else 'BUSY' if e.code==429 else 'UNAVAILABLE'}
 except (ValueError,KeyError,TypeError,OSError):return {'state':'UNAVAILABLE','summary':'Central memory unavailable; no local/cloud fallback'}
