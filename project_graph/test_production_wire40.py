"""Exercise actual CG HTTP bridge with synthetic credentials and no live calls."""
import importlib.util,sys,unittest,tempfile,json,os
from pathlib import Path
from unittest.mock import patch
from starlette.testclient import TestClient
class Tests(unittest.TestCase):
 def test_actual_bridge(self):
  root=Path(__file__).resolve().parents[1]/'server/mcp'
  with tempfile.TemporaryDirectory() as d:
   from project_mcp import register_project_tools as original
   def register(server,database):
    self.assertEqual(database,'/project-data/graph.sqlite3')
    return original(server,Path(d)/'graph.db')
   read_bytes=Path.read_bytes;read_text=Path.read_text
   def rb(p,*a,**kw):
    if str(p)=='/run/cg-secrets/cloud.token':return b'c'*48
    return read_bytes(p,*a,**kw)
   def rt(p,*a,**kw):
    if str(p)=='/run/cg-secrets/operator.token':return 'o'*48
    return read_text(p,*a,**kw)
   sys.path.insert(0,str(root))
   try:
    with patch.dict(os.environ,{'CG_PROJECT_GRAPH_ENABLED':'1'}),patch('project_mcp.register_project_tools',register),patch.object(Path,'read_bytes',rb),patch.object(Path,'read_text',rt):
     spec=importlib.util.spec_from_file_location('bridge40_test',root/'control_bridge.py');mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    # Explicit lifespan; stateless SDK still requires its manager started.
    with TestClient(mod.app,base_url='http://localhost:18788') as client:
     headers={'Accept':'application/json, text/event-stream','Content-Type':'application/json','MCP-Protocol-Version':'2025-11-25'}
     private={**headers,'Authorization':'Bearer '+'c'*48}
     def call(method,params=None,h=headers):
      r=client.post('/mcp',headers=h,json={'jsonrpc':'2.0','id':1,'method':method,'params':params or {}})
      self.assertEqual(r.status_code,200,r.text);return r.json()
     public={x['name'] for x in call('tools/list')['result']['tools']}
     full={x['name'] for x in call('tools/list',h=private)['result']['tools']}
     self.assertEqual(public,{'server_status','echo_message','add_numbers'})
     self.assertEqual(len(full),56)
     self.assertTrue({'start_process','project_create','project_list','project_chats','ssh_exec'}<=full)
     r=call('tools/call',{'name':'project_create','arguments':{'kind':'project','name':'canary'}},private)['result']
     self.assertFalse(r.get('isError'))
     r=call('tools/call',{'name':'project_list','arguments':{'query':'canary'}},private)['result']
     self.assertEqual(json.loads(r['content'][0]['text'])['total'],1)
     r=call('tools/call',{'name':'project_create','arguments':{'kind':'project','name':'blocked'}})
     self.assertTrue('error' in r or r['result'].get('isError'))
     self.assertEqual(client.post('/mcp',headers={**headers,'Authorization':'Bearer wrong'},json={'jsonrpc':'2.0','id':1,'method':'tools/list'}).status_code,401)
   finally:sys.path.remove(str(root))
if __name__=='__main__':unittest.main()
