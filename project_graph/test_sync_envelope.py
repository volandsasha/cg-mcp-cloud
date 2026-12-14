import tempfile,unittest,os,base64
from pathlib import Path
from cryptography.exceptions import InvalidTag
from registry import Graph,Conflict
from sync import Intake
from sync_envelope import seal,receive,open_envelope
class Tests(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup)
  self.g=Graph(Path(self.t.name)/'db');self.b=self.g.bind(self.g.create('project','test'),'win',r'C:\lab','windows');self.i=Intake(self.g);self.e=self.i.grant(self.b,'win');self.key=os.urandom(32)
  self.p={'manifest':[],'facts':[],'errors':[],'complete':True}
 def lookup(self,b,e):
  if (b,e)!=(self.b,self.e):raise PermissionError('not provisioned')
  return 'win',self.key
 def test_roundtrip_replay(self):
  p=seal(self.key,self.b,self.e,1,self.p)
  self.assertEqual(receive(self.i,p,self.lookup)['state'],'ACCEPTED')
  self.assertEqual(receive(self.i,p,self.lookup)['state'],'EXISTING')
 def test_tamper(self):
  p=seal(self.key,self.b,self.e,1,self.p)
  with self.assertRaises(InvalidTag):receive(self.i,{**p,'seq':2},self.lookup)
  raw=bytearray(base64.b64decode(p['ciphertext']));raw[0]^=1
  with self.assertRaises(InvalidTag):receive(self.i,{**p,'ciphertext':base64.b64encode(raw).decode()},self.lookup)
  with self.assertRaises(InvalidTag):open_envelope(os.urandom(32),p)
 def test_revoked(self):
  p=seal(self.key,self.b,self.e,1,self.p);self.i.revoke(self.b)
  with self.assertRaises(PermissionError):receive(self.i,p,self.lookup)
 def test_unprovisioned(self):
  p=seal(self.key,self.b,self.e,1,self.p)
  with self.assertRaises(PermissionError):receive(self.i,{**p,'binding':'a'*32},self.lookup)
 def test_old(self):
  receive(self.i,seal(self.key,self.b,self.e,3,self.p),self.lookup)
  with self.assertRaises(Conflict):receive(self.i,seal(self.key,self.b,self.e,2,self.p),self.lookup)
if __name__=='__main__':unittest.main()
