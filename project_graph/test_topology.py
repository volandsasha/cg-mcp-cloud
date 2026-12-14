import tempfile,unittest,os
from pathlib import Path
from registry import Graph
from refresh import refresh
from topology import Topology
class Tests(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);p=Path(self.t.name)
  self.root=p/'app';self.root.mkdir();self.f=self.root/'client.py';self.f.write_text('import requests\nrequests.post("http://tts:8080/speak")')
  self.g=Graph(p/'graph.db');self.n=self.g.create('project','Phone');self.service=self.g.create('service','TTS');self.b=self.g.bind(self.n,'test',str(self.root),'windows' if os.name=='nt' else 'linux');self.top=Topology(self.g)
  self.top.set_scope(self.b,'network-a');self.top.endpoint(self.service,'network-a','tts',8080,'http');refresh(self.g,self.b,'test',self.root)
 def test_match_and_remove(self):
  x=self.top.candidates()['candidates'];self.assertEqual(len(x),1);self.assertEqual(x[0]['target'],self.service);self.assertEqual(x[0]['status'],'candidate')
  self.f.write_text('import requests');refresh(self.g,self.b,'test',self.root);self.assertFalse(self.top.candidates()['candidates'])
 def test_scope(self):
  self.top.set_scope(self.b,'network-b');self.assertFalse(self.top.candidates()['candidates'])
 def test_ambiguous(self):
  n=self.g.create('service','Other TTS');self.top.endpoint(n,'network-a','tts',8080,'http')
  x=self.top.candidates();self.assertFalse(x['candidates']);self.assertEqual(len(x['ambiguous']),1)
 def test_stale(self):
  self.f.write_text('def invalid(');refresh(self.g,self.b,'test',self.root);x=self.top.candidates();self.assertFalse(x['candidates']);self.assertEqual(x['stale_bindings'],[self.b])
 def test_loopback(self):
  with self.assertRaises(ValueError):self.top.endpoint(self.service,'network-a','127.0.0.1',8080,'http')
if __name__=='__main__':unittest.main()
