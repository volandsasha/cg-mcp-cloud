import tempfile,unittest,os
from pathlib import Path
from registry import Graph,Conflict
from snapshots import Snapshots
class Tests(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);r=Path(self.t.name);self.root=r/'src';self.root.mkdir()
  self.g=Graph(r/'graph.db');n=self.g.create('project','example');self.b=self.g.bind(n,'lab',str(self.root),'windows' if os.name=='nt' else 'linux');self.s=Snapshots(self.g)
 def test_complete_and_failed(self):
  p=self.root/'client.py';p.write_text('import requests\n')
  self.assertEqual(self.s.scan_local(self.b,'lab',self.root,0),1)
  p.write_text('def broken(')
  self.assertEqual(self.s.scan_local(self.b,'lab',self.root,1),2)
  v=self.s.view(self.b);self.assertTrue(v['stale']);self.assertEqual(v['current_complete']['rev'],1);self.assertEqual(v['latest']['rev'],2)
 def test_cas(self):
  self.s.scan_local(self.b,'lab',self.root,0)
  with self.assertRaises(Conflict):self.s.scan_local(self.b,'lab',self.root,0)
 def test_scope(self):
  with self.assertRaises(ValueError):self.s.scan_local(self.b,'other',self.root,0)
  with self.assertRaises(ValueError):self.s.scan_local(self.b,'lab',self.root.parent,0)
if __name__=='__main__':unittest.main()
