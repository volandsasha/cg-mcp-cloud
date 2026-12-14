import hashlib,json,tempfile,unittest,zipfile
from pathlib import Path
from registry import Graph,Conflict
from release_log import Releases
class Tests(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);p=Path(self.t.name).resolve()
  self.g=Graph(p/'db');self.n=self.g.create('project','demo');self.r=Releases(self.g);self.p=p/'release.zip'
 def pack(self,b=b'test',bad=False):
  with zipfile.ZipFile(self.p,'w') as z:
   z.writestr('source.py',b);z.writestr('MANIFEST.json',json.dumps([{'path':'source.py','size':len(b),'sha256':'a'*64 if bad else hashlib.sha256(b).hexdigest()}]))
 def test_replay(self):
  self.pack();self.assertEqual(self.r.record(self.n,1,self.p,['ok'],['pending'])['state'],'RECORDED');self.assertEqual(self.r.record(self.n,1,self.p,['ok'],['pending'])['state'],'EXISTING')
  self.assertEqual(len(self.r.list(self.n)),1)
 def test_immutable(self):
  self.pack();self.r.record(self.n,1,self.p,['ok'],[]);self.pack(b'new')
  with self.assertRaises(Conflict):self.r.record(self.n,1,self.p,['ok'],[])
 def test_bad_hash(self):
  self.pack(bad=True)
  with self.assertRaises(ValueError):self.r.record(self.n,1,self.p,[],[])
  self.assertEqual(self.r.list(self.n),[])
if __name__=='__main__':unittest.main()
