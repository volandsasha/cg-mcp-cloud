import json,asyncio,tempfile,unittest
from pathlib import Path
from mcp.server import MCPServer
from project_mcp import register_project_tools
from registry import Graph
class Tests(unittest.TestCase):
 def test_tools(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'test.db';g=Graph(p);n=g.create('project','MCP canary')
   server=MCPServer('project-test');register_project_tools(server,p)
   async def run():
    tools=await server.list_tools()
    self.assertEqual(len(tools),16)
    result=await server.call_tool('project_list',{'query':'canary'})
    self.assertFalse(result.is_error)
    self.assertEqual(json.loads(result.content[0].text)['items'][0]['id'],n)
    result=await server.call_tool('project_note_save',{'node':n,'category':'decision','title':'Test','body':'Local test'})
    self.assertFalse(result.is_error)
    result=await server.call_tool('project_notes',{'node':n})
    self.assertFalse(result.is_error);self.assertEqual(json.loads(result.content[0].text)['total'],1)
   asyncio.run(run())
if __name__=='__main__':unittest.main()
