import tempfile,unittest,os
from pathlib import Path
from registry import Graph
from snapshots import Snapshots
from refresh import refresh
class Tests(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);p=Path(self.t.name);self.root=p/'src';self.root.mkdir()
  self.g=Graph(p/'graph.db');self.b=self.g.bind(self.g.create('project','sample'),'lab',str(self.root),'windows' if os.name=='nt' else 'linux')
 def run_refresh(self,**kw):return refresh(self.g,self.b,'lab',self.root,**kw)
 def test_unchanged_and_changed(self):
  f=self.root/'a.py';f.write_text('import requests')
  self.assertEqual(self.run_refresh()['revision'],1);self.assertEqual(self.run_refresh()['state'],'UNCHANGED')
  f.write_text('import asyncio');self.assertEqual(self.run_refresh()['revision'],2)
  f.unlink();self.assertEqual(self.run_refresh()['revision'],3);self.assertEqual(self.run_refresh()['state'],'UNCHANGED')
 def test_failure_preserves(self):
  f=self.root/'a.py';f.write_text('import requests');self.run_refresh();f.write_text('def broken(')
  self.assertEqual(self.run_refresh()['state'],'INCOMPLETE');self.assertEqual(Snapshots(self.g).view(self.b)['current_complete']['rev'],1)
 def test_only_changed_file_parsed(self):
  a=self.root/'a.py';b=self.root/'b.py';a.write_text('import requests');b.write_text('import asyncio')
  r=self.run_refresh();self.assertEqual((r['parsed_files'],r['reused_files']),(2,0))
  r=self.run_refresh();self.assertEqual((r['parsed_files'],r['reused_files']),(0,2))
  b.write_text('import json');r=self.run_refresh();self.assertEqual((r['parsed_files'],r['reused_files']),(1,1))
  facts=Snapshots(self.g).view(self.b)['current_complete']['facts'];self.assertIn('json',[f.get('value') for f in facts]);self.assertNotIn('asyncio',[f.get('value') for f in facts])
 def test_config_change(self):
  p=self.root/'requirements.txt';p.write_text('requests==2.0');self.run_refresh();p.write_text('requests==2.1');self.assertEqual(self.run_refresh()['revision'],2)
if __name__=='__main__':unittest.main()
