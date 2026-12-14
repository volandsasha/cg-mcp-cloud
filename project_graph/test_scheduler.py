import tempfile,unittest,os
from pathlib import Path
from registry import Graph
from scheduler import Scheduler
class Tests(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);p=Path(self.t.name);self.root=p/'src';self.root.mkdir()
  self.g=Graph(p/'g.db');self.b=self.g.bind(self.g.create('project','test'),'lab',str(self.root),'windows' if os.name=='nt' else 'linux');self.s=Scheduler(self.g)
 def test_lease_and_recovery(self):
  self.s.enable(self.b,60,now=100);a=self.s.claim('lab',100);self.assertTrue(a);self.assertIsNone(self.s.claim('lab',101));b=self.s.claim('lab',1001);self.assertTrue(b);self.assertFalse(self.s.finish(a,'UPDATED',1002));self.assertTrue(self.s.finish(b,'UPDATED',1002))
 def test_scope_and_disable(self):
  self.s.enable(self.b,60,now=100);self.assertIsNone(self.s.claim('other',100));self.s.disable(self.b);self.assertIsNone(self.s.claim('lab',100))
 def test_backoff(self):
  self.s.enable(self.b,60,now=100);a=self.s.claim('lab',100);self.s.finish(a,'ERROR',110);self.assertIsNone(self.s.claim('lab',229));self.assertTrue(self.s.claim('lab',230))
 def test_revoked_lease_cannot_publish(self):
  from snapshots import Snapshots
  from registry import Conflict
  import time
  now=time.time();self.s.enable(self.b,60,now=now);a=self.s.claim('lab',now)
  self.s.disable(self.b)
  with self.assertRaises(Conflict):Snapshots(self.g).publish(self.b,0,{'manifest':[],'facts':[],'errors':[],'complete':True},lease=a['lease'])
  self.assertIsNone(Snapshots(self.g).view(self.b)['latest'])
 def test_replaced_lease_cannot_publish(self):
  from snapshots import Snapshots
  from registry import Conflict
  import time
  now=time.time();self.s.enable(self.b,60,now=now);a=self.s.claim('lab',now);b=self.s.claim('lab',now+901)
  with self.assertRaises(Conflict):Snapshots(self.g).publish(self.b,0,{'manifest':[],'facts':[],'errors':[],'complete':True},lease=a['lease'])
  self.assertTrue(b)
 def test_real_tick(self):
  (self.root/'client.py').write_text('import asyncio');self.s.enable(self.b,60,now=0);self.assertEqual(self.s.tick('lab')[0]['state'],'UPDATED');self.assertFalse(self.s.tick('lab'))
if __name__=='__main__':unittest.main()
