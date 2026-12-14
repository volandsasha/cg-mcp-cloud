import os,tempfile,unittest
from pathlib import Path
from registry import Graph,Conflict
from sync import Intake
from sync_delivery import Outbox,deliver
class Tests(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);p=Path(self.t.name)
  self.g=Graph(p/'central.db');self.b=self.g.bind(self.g.create('project','test'),'win',r'C:\lab','windows');self.i=Intake(self.g);self.e=self.i.grant(self.b,'win');self.key=os.urandom(32);self.path=p/'outbox.db';self.o=Outbox(self.path)
  self.p={'manifest':[],'facts':[],'errors':[],'complete':True}
 def send(self,p):return deliver(self.i,p,lambda b,e:('win',self.key))
 def queue(self,seq=1):return self.o.enqueue(self.key,self.b,self.e,seq,self.p)
 def test_lost_receipt(self):
  p=self.queue()
  def lost(p):self.send(p);raise OSError('connection closed')
  with self.assertRaises(OSError):self.o.flush_one(self.key,self.b,self.e,lost)
  o=Outbox(self.path);self.assertEqual(o.pending(self.b,self.e),p)
  self.assertEqual(o.flush_one(self.key,self.b,self.e,self.send)['revision'],1)
  self.assertIsNone(o.pending(self.b,self.e))
 def test_fake_receipt(self):
  p=self.queue();r=self.send(p);r['mac']='0'*64
  with self.assertRaises(PermissionError):self.o.acknowledge(self.key,p,r)
  self.assertEqual(self.o.pending(self.b,self.e),p)
 def test_order(self):
  self.queue(2);self.queue(1)
  self.assertEqual(self.o.pending(self.b,self.e)['seq'],1)
  for i in (1,2):self.assertEqual(self.o.flush_one(self.key,self.b,self.e,self.send)['revision'],i)
 def test_conflict(self):
  self.queue()
  with self.assertRaises(Conflict):self.o.enqueue(self.key,self.b,self.e,1,{**self.p,'complete':False})
 def test_revoked(self):
  self.queue();self.i.revoke(self.b)
  with self.assertRaises(PermissionError):self.o.flush_one(self.key,self.b,self.e,self.send)
  self.assertIsNotNone(self.o.pending(self.b,self.e))
if __name__=='__main__':unittest.main()
