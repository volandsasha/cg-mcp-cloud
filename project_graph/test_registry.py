import tempfile,unittest
from pathlib import Path
from registry import Graph,Conflict
class Tests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.g=Graph(Path(self.tmp.name)/'graph.db')
  self.a=self.g.create('project','example_node');self.b=self.g.create('component','TTS');self.c=self.g.create('project','Phone')
 def test_shared(self):
  for n in [self.a,self.c]:self.g.observe(n,self.b,'uses','reviewed','synthetic:1','a'*64,'confirmed')
  self.assertEqual({x['node']['id'] for x in self.g.impact(self.b)['affected']},{self.a,self.c})
 def test_transitive_and_candidate(self):
  self.g.observe(self.a,self.b,'uses','parser','sample.py:1','a'*64)
  self.g.observe(self.c,self.a,'depends_on','reviewed','synthetic:2','b'*64,'confirmed')
  self.assertFalse(self.g.impact(self.b)['affected'])
  self.assertEqual(len(self.g.impact(self.b,True)['affected']),2)
 def test_cycle(self):
  self.g.reparent(self.a,self.b,1)
  with self.assertRaises(ValueError):self.g.reparent(self.b,self.a,1)
  with self.assertRaises(Conflict):self.g.reparent(self.a,None,1)
 def test_identity(self):
  x=self.g.bind(self.a,'win','C:\\Work\\example_node','windows')
  self.assertEqual(x,self.g.bind(self.a,'win','c:\\work\\example_node','windows'))
  with self.assertRaises(Conflict):self.g.bind(self.c,'win','c:\\work\\example_node','windows')
  self.assertNotEqual(x,self.g.bind(self.a,'linux','/home/example/example_node','linux'))
 def test_no_false_confirm(self):
  with self.assertRaises(ValueError):self.g.observe(self.a,self.b,'calls','parser','x','a'*64,'confirmed')
 def test_persist(self):
  self.g.observe(self.a,self.b,'calls','reviewed','x','a'*64,'confirmed')
  self.assertEqual(len(Graph(self.g.path).impact(self.b)['affected']),1)
 def test_bounded(self):
  self.g.observe(self.a,self.b,'calls','reviewed','x','a'*64,'confirmed')
  self.assertTrue(self.g.impact(self.b,max_nodes=1)['truncated'])
if __name__=='__main__':unittest.main()
