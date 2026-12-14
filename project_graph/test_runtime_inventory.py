import tempfile,unittest,os
from pathlib import Path
from registry import Graph
from runtime_inventory import parse_linux,Inventory
class Tests(unittest.TestCase):
 def test_scope(self):
  x=parse_linux('LISTEN 0 20 127.0.0.1:18789 0.0.0.0:*\nLISTEN 0 20 [::]:18789 [::]:*\nLISTEN 0 20 0.0.0.0:22 0.0.0.0:*',[18789])
  self.assertEqual({r['address'] for r in x},{'127.0.0.1','::'});self.assertTrue(all(r['port']==18789 for r in x))
 def test_persistence(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d);g=Graph(p/'g.db');g.bind(g.create('project','sample'),'lab',str(p/'src'),'windows' if os.name=='nt' else 'linux')
   i=Inventory(g);self.assertEqual(i.record_linux('lab',[18789],lambda ports:[])['revision'],1)
   self.assertEqual(i.record_linux('lab',[18789],lambda ports:[])['revision'],2)
   with self.assertRaises(ValueError):i.record_linux('unknown',[18789],lambda ports:[])
if __name__=='__main__':unittest.main()
