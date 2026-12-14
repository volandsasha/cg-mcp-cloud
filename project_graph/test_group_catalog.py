import tempfile,unittest
from pathlib import Path
from registry import Graph
from group_catalog import Groups
class Tests(unittest.TestCase):
 def test_group_dependency(self):
  with tempfile.TemporaryDirectory() as d:
   g=Graph(Path(d)/'g.db');x=Groups(g)
   a=g.create('component','TTS');b=g.create('component','Old TTS');p=g.create('project','Phone');q=g.create('project','Phone duplicate')
   g.observe(p,a,'uses','reviewed','a','a'*64,'confirmed');g.observe(q,b,'uses','reviewed','b','b'*64,'confirmed')
   x.m.merge(b,a,x.m.preview(b,a)['preview_hash']);x.m.merge(q,p,x.m.preview(q,p)['preview_hash'])
   self.assertEqual(len(x.project(a)['members']),2)
   rows=x.dependencies(a)['items'];self.assertEqual(len(rows),1);self.assertEqual(rows[0]['canonical'],p);self.assertEqual(rows[0]['status'],'reviewed_path')
if __name__=='__main__':unittest.main()
