import unittest,tempfile,os
from pathlib import Path
from registry import Graph
from topology import Topology
from refresh import refresh
from impact import analyze
class Tests(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);p=Path(self.t.name);self.g=Graph(p/'g.db')
  self.component=self.g.create('component','TTS model');self.service=self.g.create('service','TTS server');self.phone=self.g.create('project','Phone');self.example_node=self.g.create('project','example_node');self.queue=self.g.create('queue','Audio queue')
  self.g.observe(self.component,self.service,'provides_service','reviewed','synthetic','a'*64,'confirmed')
  self.g.observe(self.example_node,self.service,'calls','reviewed','synthetic','a'*64,'confirmed')
  self.g.observe(self.phone,self.queue,'publishes_to','reviewed','synthetic','a'*64,'confirmed')
  self.g.observe(self.example_node,self.queue,'consumes_from','reviewed','synthetic','a'*64,'confirmed')
  self.root=p/'phone';self.root.mkdir();self.f=self.root/'client.py';self.f.write_text('import requests\nrequests.post("http://tts:8080/speak")')
  self.b=self.g.bind(self.phone,'lab',str(self.root),'windows' if os.name=='nt' else 'linux')
  self.top=Topology(self.g);self.top.set_scope(self.b,'net');self.top.endpoint(self.service,'net','tts',8080,'http')
  refresh(self.g,self.b,'lab',self.root)
 def test_provider_and_candidates(self):
  a={r['node']['id']:r for r in analyze(self.g,self.component)['affected']}
  self.assertEqual(a[self.example_node]['status'],'reviewed_path');self.assertEqual(a[self.phone]['status'],'candidate_path');self.assertEqual(a[self.phone]['depth'],2)
  self.assertNotIn(self.phone,{r['node']['id'] for r in analyze(self.g,self.component,False)['affected']})
 def test_queue(self):
  self.assertEqual({r['node']['id'] for r in analyze(self.g,self.queue)['affected']},{self.phone,self.example_node})
 def test_deleted_call(self):
  self.f.write_text('import requests');refresh(self.g,self.b,'lab',self.root)
  self.assertNotIn(self.phone,{r['node']['id'] for r in analyze(self.g,self.component)['affected']})
 def test_reviewed_precedence(self):
  self.g.observe(self.phone,self.example_node,'depends_on','reviewed','synthetic','a'*64,'confirmed')
  self.assertEqual(next(r for r in analyze(self.g,self.component)['affected'] if r['node']['id']==self.phone)['status'],'reviewed_path')
if __name__=='__main__':unittest.main()
