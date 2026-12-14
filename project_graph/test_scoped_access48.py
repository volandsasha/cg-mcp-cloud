import tempfile,json,unittest,asyncio
from pathlib import Path
from registry import Graph
from project_memory import Memory
from chat_links import Chats
from snapshots import Snapshots
from project_mcp import register_project_tools
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import UnexpectedToolError
class Tests(unittest.TestCase):
 def test_scope(self):
  with tempfile.TemporaryDirectory() as tmp:
   p=Path(tmp).resolve();g=Graph(p/'graph.db');m=Memory(g);ch=Chats(g);s=Snapshots(g)
   a=g.create('project','VISIBLE');b=g.create('project','HIDDEN_SECRET_PROJECT')
   x=g.create('service','Shared',b);y=g.create('service','HIDDEN_MEMBER',b)
   ab=g.bind(x,'visible-device','/visible','linux');hb=g.bind(x,'hidden-device','/HIDDEN_ROOT','linux')
   g.observe(a,x,'uses','reviewed','visible','a'*64,'confirmed')
   g.observe(b,x,'uses','reviewed','HIDDEN_EVIDENCE','b'*64,'confirmed')
   n=m.note(x,'decision','Visible note','Visible body')['id'];m.note(x,'documentation','HIDDEN_NOTE','HIDDEN_BODY')
   ca=ch.link(x,'https://chatgpt.com/c/11111111-1111-1111-1111-111111111111','Visible chat')['id']
   ch.link(x,'https://chatgpt.com/c/22222222-2222-2222-2222-222222222222','HIDDEN_CHAT')
   s.publish(ab,0,{'complete':True,'manifest':[],'facts':[{'kind':'scanner_version','version':2}],'errors':[]})
   s.publish(hb,0,{'complete':True,'manifest':[],'facts':[{'kind':'private','value':'HIDDEN_FACT'}],'errors':[]})
   policy=p/'scope.json';policy.write_text(json.dumps({'mode':'restricted','nodes':[a,x],'bindings':[ab],'notes':[n],'chats':[ca]}))
   server=MCPServer('scope-test');register_project_tools(server,p/'graph.db',policy)
   async def run():
    async def call(name,args,ok=True):
     try:r=await server.call_tool(name,args)
     except UnexpectedToolError:
      if not ok:return
      raise
     self.assertEqual(not r.is_error,ok,(name,r.content[0].text))
     t=r.content[0].text
     if ok:
      self.assertNotIn('HIDDEN',t);self.assertNotIn(hb,t);self.assertNotIn(b,t);self.assertNotIn(y,t)
      return json.loads(t)
    r=await call('project_list',{});self.assertEqual(r['total'],2)
    r=await call('project_get',{'node':x});self.assertIsNone(r['members'][0]['parent']);self.assertEqual(len(r['members'][0]['bindings']),1)
    self.assertEqual((await call('project_notes',{'node':x}))['total'],1)
    self.assertEqual((await call('project_chats',{'node':x}))['total'],1)
    self.assertEqual((await call('project_impact',{'node':x}))['total'],1)
    await call('project_workspace',{'binding':ab});await call('project_workspace',{'binding':hb},False)
    await call('project_get',{'node':b},False)
    await call('project_note_save',{'node':x,'category':'decision','title':'Blocked','body':'No'},False)
    await call('project_merge_preview',{'source':x,'target':y},False)
    policy.unlink();await call('project_list',{},False)
    policy.write_text('{"mode":"owner"}')
    r=await server.call_tool('project_create',{'kind':'project','name':'Owner created'});self.assertFalse(r.is_error)
    r=await server.call_tool('project_note_save',{'node':x,'category':'decision','title':'Owner edit','body':'Allowed'});self.assertFalse(r.is_error)
   asyncio.run(run())
   with g.tx() as c:self.assertEqual(c.execute("SELECT count(*) FROM notes WHERE title='Owner edit'").fetchone()[0],1)
if __name__=='__main__':unittest.main()
