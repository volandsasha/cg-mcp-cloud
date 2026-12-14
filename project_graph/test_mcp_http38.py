import hmac,json,tempfile,unittest
from pathlib import Path
from contextlib import asynccontextmanager,AsyncExitStack
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.testclient import TestClient
from mcp.server import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from project_mcp import register_project_tools
from registry import Graph
class Tests(unittest.TestCase):
 def test_http_gate(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'test.db';g=Graph(p);n=g.create('project','HTTP canary')
   public=MCPServer('public');secure=MCPServer('secure')
   @public.tool()
   def health()->str:return 'ok'
   register_project_tools(secure,p)
   def app(s):
    return s.streamable_http_app(streamable_http_path='/mcp',stateless_http=True,json_response=True,max_request_body_size=65536,transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=True,allowed_hosts=['testserver'],allowed_origins=['https://testserver']))
   pub,sec=app(public),app(secure)
   @asynccontextmanager
   async def lifespan(_):
    async with AsyncExitStack() as stack:
     for child in (pub,sec):await stack.enter_async_context(child.router.lifespan_context(child))
     yield
   lifecycle=Starlette(lifespan=lifespan)
   async def gate(scope,receive,send):
    if scope['type']!='http':return await lifecycle(scope,receive,send)
    headers=[v for k,v in scope['headers'] if k==b'authorization']
    if not headers:target=pub
    elif len(headers)==1 and hmac.compare_digest(headers[0],b'Bearer synthetic-stage38-test'):target=sec
    else:return await JSONResponse({'error':'unauthorized'},status_code=401)(scope,receive,send)
    return await target(scope,receive,send)
   with TestClient(gate) as client:
    headers={'Accept':'application/json, text/event-stream','Content-Type':'application/json','MCP-Protocol-Version':'2025-11-25'}
    private={**headers,'Authorization':'Bearer synthetic-stage38-test'}
    def call(method,params=None,h=headers):
     r=client.post('/mcp',headers=h,json={'jsonrpc':'2.0','id':1,'method':method,'params':params or {}})
     self.assertEqual(r.status_code,200,r.text)
     return r.json()
    self.assertEqual({x['name'] for x in call('tools/list')['result']['tools']},{'health'})
    self.assertEqual(len(call('tools/list',h=private)['result']['tools']),16)
    r=call('tools/call',{'name':'project_list','arguments':{'query':'HTTP canary'}},private)['result']
    self.assertFalse(r.get('isError'));self.assertEqual(json.loads(r['content'][0]['text'])['items'][0]['id'],n)
    r=call('tools/call',{'name':'project_create','arguments':{'kind':'project','name':'must not create'}})
    self.assertTrue('error' in r or r['result'].get('isError'))
    self.assertEqual(client.post('/mcp',headers={**headers,'Authorization':'Bearer wrong'},json={'jsonrpc':'2.0','id':1,'method':'tools/list'}).status_code,401)
    with g.tx() as c:self.assertEqual(c.execute('SELECT count(*) FROM nodes').fetchone()[0],1)
if __name__=='__main__':unittest.main()
