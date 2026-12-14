import unittest,tempfile
from pathlib import Path
from registry import Graph,Conflict
from project_memory import Memory
class Tests(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);self.g=Graph(Path(self.t.name)/'g.db');self.m=Memory(self.g)
  self.a=self.g.create('project','example_node');self.b=self.g.create('project','example_node old');self.c=self.g.create('project','Phone')
 def test_notes(self):
  n=self.m.note(self.a,'decision','Use TTS','Keep local')
  n2=self.m.note(self.a,'decision','Use TTS','Keep local v2',n['id'],1)
  self.assertEqual(n2['rev'],2)
  with self.assertRaises(Conflict):self.m.note(self.a,'decision','Title','Body',n['id'],1)
  with self.assertRaises(Conflict):self.m.note(self.b,'decision','Title','Body',n['id'],2)
  with self.g.tx() as c:self.assertEqual(c.execute('SELECT COUNT(*) FROM note_history').fetchone()[0],2)
 def test_merge_and_undo(self):
  self.g.bind(self.a,'example_node','/opt/example','linux');self.g.bind(self.b,'win',r'C:\Work\example_node','windows')
  self.m.note(self.a,'task','One','One');self.m.note(self.b,'task','Two','Two')
  p=self.m.preview(self.b,self.a);r=self.m.merge(self.b,self.a,p['preview_hash'])
  self.assertFalse(r['physical_files_moved']);self.assertEqual(self.m.notes(self.a)['total'],2);self.assertEqual(self.m.notes(self.b)['canonical'],self.a)
  self.m.undo(r['change_id']);self.assertEqual(self.m.notes(self.a)['total'],1);self.assertEqual(self.m.notes(self.b)['total'],1)
  with self.assertRaises(Conflict):self.m.undo(r['change_id'])
 def test_stale_preview(self):
  p=self.m.preview(self.b,self.a);self.m.note(self.b,'task','New','Change')
  with self.assertRaises(Conflict):self.m.merge(self.b,self.a,p['preview_hash'])
 def test_ancestor(self):
  self.g.reparent(self.b,self.a,1)
  with self.assertRaises(Conflict):self.m.preview(self.b,self.a)
 def test_chain_undo(self):
  x=self.m.merge(self.b,self.a,self.m.preview(self.b,self.a)['preview_hash'])
  y=self.m.merge(self.a,self.c,self.m.preview(self.a,self.c)['preview_hash'])
  with self.assertRaises(Conflict):self.m.undo(x['change_id'])
  self.m.undo(y['change_id']);self.m.undo(x['change_id'])
 def test_kind(self):
  x=self.g.create('service','A')
  with self.assertRaises(ValueError):self.m.preview(x,self.a)
if __name__=='__main__':unittest.main()
