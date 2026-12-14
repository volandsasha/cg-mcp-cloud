import os,tempfile,unittest
from pathlib import Path
from registry import Graph
from sync import Intake
from sync_delivery import Outbox,deliver
from collector_cycle import cycle
from snapshots import Snapshots
class Tests(unittest.TestCase):
 def test_cycle(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d).resolve();root=p/'source';root.mkdir();f=root/'main.py';f.write_text('import sys')
   local=Graph(p/'local');remote=Graph(p/'central');plat='windows' if os.name=='nt' else 'linux'
   lb=local.bind(local.create('project','demo'),'lab',str(root),plat);rb=remote.bind(remote.create('project','demo'),'lab',str(root),plat)
   i=Intake(remote);epoch=i.grant(rb,'lab');key=os.urandom(32);o=Outbox(p/'outbox')
   def transport(packet):return deliver(i,packet,lambda b,e:('lab',key))
   from sync_heartbeat import accept
   def beat(p):return accept(i,p,lambda b,e:('lab',key))
   def run(send=transport):return cycle(local,o,'lab',lb,root,rb,epoch,key,send,heartbeat_transport=beat)
   def drop(packet):transport(packet);raise OSError('lost response')
   with self.assertRaises(OSError):run(drop)
   self.assertEqual(run()['delivered'],[1]);self.assertEqual(run()['heartbeat'],'CHECKED')
   f.write_text('import json')
   self.assertEqual(run()['delivered'],[2]);self.assertEqual(run()['delivered'],[])
   self.assertEqual(Snapshots(remote).view(rb)['latest']['rev'],2)
   with o.tx() as c:self.assertEqual(c.execute('SELECT count(*) FROM queue').fetchone()[0],1)
if __name__=='__main__':unittest.main()
