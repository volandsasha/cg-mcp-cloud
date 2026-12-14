import os,tempfile,time,unittest
from pathlib import Path
from registry import Graph,Conflict
from sync import Intake,digest
from sync_delivery import Outbox
from sync_heartbeat import sign,accept,check_ack,next_counter
class Tests(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);p=Path(self.t.name)
  self.g=Graph(p/'db');self.b=self.g.bind(self.g.create('project','demo'),'win',r'C:\lab','windows');self.i=Intake(self.g);self.e=self.i.grant(self.b,'win');self.key=os.urandom(32);self.o=Outbox(p/'queue');self.p={'manifest':[],'facts':[],'errors':[],'complete':True};self.d=digest(self.p);self.i.accept('win',self.b,self.e,1,self.p,self.d);self.now=int(time.time())
 def lookup(self,b,e):return 'win',self.key
 def packet(self,c=1,now=None):return sign(self.key,self.b,self.e,1,self.d,c,self.now if now is None else now)
 def receive(self,p,now=None):return accept(self.i,p,self.lookup,self.now if now is None else now)
 def test_replay_no_refresh(self):
  p=self.packet();a=self.receive(p);self.assertEqual(check_ack(self.key,p,a),'CHECKED')
  self.assertEqual(self.receive(p,self.now+20)['state'],'EXISTING')
  with self.g.tx() as c:self.assertEqual(c.execute('SELECT at FROM sync_freshness').fetchone()[0],self.now)
  self.receive(self.packet(2),self.now+30)
  with self.assertRaises(Conflict):self.receive(p,self.now+31)
 def test_auth_and_expiry(self):
  p=self.packet()
  with self.assertRaises(PermissionError):self.receive({**p,'counter':2})
  with self.assertRaises(ValueError):self.receive(p,self.now+61)
  a=self.receive(p)
  with self.assertRaises(PermissionError):check_ack(self.key,p,{**a,'mac':'0'*64})
 def test_revoked(self):
  self.i.revoke(self.b)
  with self.assertRaises(PermissionError):self.receive(self.packet())
 def test_counter_persistent(self):
  self.assertEqual(next_counter(self.o,self.b,self.e),1)
  self.assertEqual(next_counter(Outbox(self.o.path),self.b,self.e),2)
if __name__=='__main__':unittest.main()
