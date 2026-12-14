import hashlib,sys,unittest
from pathlib import Path
from launch_check import run_probe
class Tests(unittest.TestCase):
 def recipe(self,args):
  p=Path(sys.executable).resolve()
  with p.open('rb') as f:h=hashlib.file_digest(f,'sha256').hexdigest()
  return {'path':str(p),'sha256':h,'argv':args}
 def test_success(self):
  r=run_probe(self.recipe(['--version']));self.assertEqual(r['state'],'VERIFIED');self.assertIn('Python',r['output'])
 def test_changed(self):
  with self.assertRaises(ValueError):run_probe({**self.recipe(['--version']),'sha256':'0'*64})
 def test_failed(self):
  r=run_probe(self.recipe(['-c','raise SystemExit(7)']));self.assertEqual(r['exit_code'],7);self.assertEqual(r['state'],'FAILED')
 def test_timeout(self):
  self.assertEqual(run_probe(self.recipe(['-c','import time;time.sleep(5)']),timeout=1)['state'],'TIMEOUT')
if __name__=='__main__':unittest.main()
