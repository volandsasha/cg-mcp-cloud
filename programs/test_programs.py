import unittest,tempfile,hashlib
from pathlib import Path
from catalog import Programs
class Tests(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);self.p=Path(self.t.name);self.c=Programs(self.p/'programs.db')
  self.rows=[{'name':'Example','version':'1','identity':'x','source':'fixture'}]
 def test_refresh(self):
  self.assertEqual(self.c.refresh('d',lambda:self.rows)['revision'],1)
  self.assertEqual(self.c.refresh('d',lambda:self.rows)['revision'],1)
  self.rows[0]['version']='2';self.assertEqual(self.c.refresh('d',lambda:self.rows)['revision'],2)
  self.assertEqual(self.c.search('d','example')['items'][0]['version'],'2')
 def test_failure_preserves(self):
  self.c.refresh('d',lambda:self.rows)
  def fail():raise OSError('failure')
  with self.assertRaises(OSError):self.c.refresh('d',fail)
  self.assertEqual(self.c.search('d','example')['total'],1)
 def test_executable_change(self):
  p=self.p/'tool';p.write_bytes(b'old')
  self.c.remember('d','tool',lambda _: {'path':str(p),'sha256':hashlib.sha256(b'old').hexdigest(),'state':'FILE_FOUND'})
  self.assertEqual(self.c.verify('d','tool')['state'],'UNCHANGED');p.write_bytes(b'new');self.assertEqual(self.c.verify('d','tool')['state'],'CHANGED');p.unlink();self.assertEqual(self.c.verify('d','tool')['state'],'MISSING')
if __name__=='__main__':unittest.main()
