import unittest,tempfile,uuid
from pathlib import Path
from receiver import Receiver,sha
class Tests(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);p=Path(self.t.name).resolve();self.root=p/'dest';self.spool=p/'spool';self.root.mkdir();self.spool.mkdir();self.r=Receiver(self.root,self.spool);self.i=uuid.uuid4().hex;self.data=b'abcdef'
 def begin(self):return self.r.begin(self.i,'file.bin',6,sha(self.data))
 def test_resume(self):
  self.begin();self.r.append(self.i,0,b'abc',sha(b'abc'));r=Receiver(self.root,self.spool);self.assertEqual(r.status(self.i)['offset'],3);self.assertEqual(r.append(self.i,0,b'abc',sha(b'abc'))['offset'],3);r.append(self.i,3,b'def',sha(b'def'));self.assertEqual(r.finish(self.i)['state'],'DONE');self.assertEqual((self.root/'file.bin').read_bytes(),self.data);self.assertEqual(r.finish(self.i)['state'],'DONE')
 def test_no_overwrite(self):
  self.begin();self.r.append(self.i,0,self.data,sha(self.data));(self.root/'file.bin').write_bytes(b'old')
  with self.assertRaises(FileExistsError):self.r.finish(self.i)
  self.assertEqual((self.root/'file.bin').read_bytes(),b'old')
 def test_bad_chunks(self):
  self.begin()
  for offset,data,h in [(1,b'a',sha(b'a')),(0,b'a','x'),(0,b'abcdefg',sha(b'abcdefg'))]:
   with self.assertRaises(ValueError):self.r.append(self.i,offset,data,h)
  self.assertEqual(self.r.status(self.i)['offset'],0)
 def test_whole_hash(self):
  self.begin();self.r.append(self.i,0,b'xxxxxx',sha(b'xxxxxx'))
  with self.assertRaises(ValueError):self.r.finish(self.i)
  self.assertFalse((self.root/'file.bin').exists())
 def test_name(self):
  for n in ('../x','a/b','NUL','C:x','x.'):
   with self.assertRaises(ValueError):self.r.begin(self.i,n,6,sha(self.data))
 def test_crash_lock_release(self):
  import subprocess,sys
  self.begin()
  cmd=[sys.executable,'-c','import os,sys;from receiver import Receiver;r=Receiver(sys.argv[1],sys.argv[2]);l=r.lock(sys.argv[3]);l.__enter__();os._exit(9)',str(self.root),str(self.spool),self.i]
  self.assertEqual(subprocess.run(cmd).returncode,9)
  self.assertEqual(self.r.status(self.i)['offset'],0)
 def test_changed_destination(self):
  self.begin();self.r.append(self.i,0,self.data,sha(self.data));self.r.finish(self.i)
  (self.root/'file.bin').write_bytes(b'ABCDEF')
  with self.assertRaises(ValueError):self.r.status(self.i)
 def test_interrupted_commit(self):
  import os
  self.begin();self.r.append(self.i,0,self.data,sha(self.data));_,p,_=self.r.paths(self.i);os.link(p,self.root/'file.bin')
  self.assertEqual(self.r.finish(self.i)['state'],'DONE')
if __name__=='__main__':unittest.main()
