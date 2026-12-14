import tempfile,unittest
from pathlib import Path
from registry import Graph
from snapshots import Snapshots
from catalog import Catalog,page
class Tests(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);self.g=Graph(Path(self.t.name)/'g.db')
  self.n=self.g.create('project','Phone');self.b=self.g.bind(self.n,'win',r'C:\Work\Phone','windows');self.c=Catalog(self.g)
 def test_projects(self):
  self.assertEqual(self.c.projects('phone')['items'][0]['id'],self.n)
  self.assertEqual(self.c.projects('notfound')['total'],0)
 def test_workspace(self):
  self.assertTrue(self.c.workspace(self.b)['stale'])
  Snapshots(self.g).publish(self.b,0,{'manifest':[],'facts':[],'errors':[],'complete':True})
  self.assertFalse(self.c.workspace(self.b)['stale'])
 def test_page(self):
  self.assertEqual(page([1,2,3],0,2)['next_offset'],2)
  self.assertIsNone(page([1,2,3],2,2)['next_offset'])
  with self.assertRaises(ValueError):page([],0,101)
 def test_impact(self):
  s=self.g.create('service','TTS');self.g.observe(self.n,s,'calls','reviewed','sample', 'a'*64,'confirmed')
  self.assertEqual(self.c.dependencies(s)['items'][0]['node']['id'],self.n)
if __name__=='__main__':unittest.main()
