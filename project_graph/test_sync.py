import tempfile,unittest
from pathlib import Path
from registry import Graph,Conflict
from sync import Intake,digest
from snapshots import Snapshots
class Tests(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);self.g=Graph(Path(self.t.name)/'g.db')
  self.b=self.g.bind(self.g.create('project','remote'),'win',r'C:\Work\Project','windows');self.i=Intake(self.g);self.e=self.i.grant(self.b,'win')
  self.p={'manifest':[{'path':'a.py','sha256':'a'*64}],'facts':[{'kind':'import','path':'a.py','sha256':'a'*64,'status':'observed_static','value':'sys','line':1}],'errors':[],'complete':True}
 def send(self,seq=1,p=None,device='win',epoch=None):
  p=self.p if p is None else p
  return self.i.accept(device,self.b,epoch or self.e,seq,p,digest(p))
 def test_replay(self):
  self.assertEqual(self.send()['state'],'ACCEPTED');self.assertEqual(self.send()['state'],'EXISTING')
  with self.assertRaises(Conflict):self.send(p={**self.p,'complete':False})
 def test_old(self):
  self.send(3)
  with self.assertRaises(Conflict):self.send(2)
 def test_scope_revocation(self):
  with self.assertRaises(PermissionError):self.send(device='other')
  self.i.revoke(self.b)
  with self.assertRaises(PermissionError):self.send()
  new=self.i.grant(self.b,'win');self.assertNotEqual(new,self.e)
  with self.assertRaises(PermissionError):self.send()
  self.assertEqual(self.send(epoch=new)['state'],'ACCEPTED')
 def test_bad_evidence(self):
  with self.assertRaises(ValueError):self.send(p={**self.p,'facts':[{**self.p['facts'][0],'sha256':'b'*64}]})
  with self.assertRaises(ValueError):self.send(p={**self.p,'manifest':[{'path':'../a.py','sha256':'a'*64}]})
 def test_partial(self):
  self.send();self.send(2,p={**self.p,'complete':False})
  v=Snapshots(self.g).view(self.b);self.assertTrue(v['stale']);self.assertEqual(v['current_complete']['rev'],1)
 def test_heartbeat(self):
  from catalog import Catalog
  self.send();self.assertFalse(Catalog(self.g).workspace(self.b)['stale'])
  with self.g.tx() as c:c.execute('UPDATE sync_freshness SET at=0')
  self.assertTrue(Catalog(self.g).workspace(self.b)['stale'])
  self.i.heartbeat('win',self.b,self.e,1,digest(self.p))
  self.assertFalse(Catalog(self.g).workspace(self.b)['stale'])
  self.send(2)
  with self.assertRaises(Conflict):self.i.heartbeat('win',self.b,self.e,1,digest(self.p))
  self.i.revoke(self.b)
  self.assertTrue(Catalog(self.g).workspace(self.b)['stale'])
  with self.assertRaises(PermissionError):self.i.heartbeat('win',self.b,self.e,2,digest(self.p))
 def test_hash(self):
  with self.assertRaises(ValueError):self.i.accept('win',self.b,self.e,1,self.p,'b'*64)
if __name__=='__main__':unittest.main()
