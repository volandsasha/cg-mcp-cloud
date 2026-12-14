import tempfile,unittest
from pathlib import Path
from scan import scan
class Tests(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);self.r=Path(self.t.name)
  (self.r/'client.py').write_text('import requests\nimport asyncio\nq=asyncio.Queue(maxsize=32)\nrequests.post("http://tts:8080/speak?token=private-sample")\nrequests.get("http://example-user:example-password@host:80/secret")\n')
 def test_facts(self):
  x=scan(self.r);self.assertTrue(x['complete']);self.assertEqual(len([f for f in x['facts'] if f['kind']=='endpoint']),1)
  self.assertIn("'maxsize': 32",str(x));self.assertNotIn('private-sample',str(x));self.assertNotIn('user:pass',str(x))
 def test_skip(self):
  (self.r/'secrets').mkdir();(self.r/'secrets'/'hidden.py').write_text('import hidden')
  self.assertEqual(len(scan(self.r)['manifest']),1)
 def test_budget(self):
  (self.r/'extra.py').write_text('import extra')
  self.assertFalse(scan(self.r,max_files=1)['complete'])
 def test_syntax(self):
  (self.r/'bad.py').write_text('def invalid(')
  self.assertFalse(scan(self.r)['complete'])
 def test_root(self):
  with self.assertRaises(ValueError):scan(Path(self.r.anchor))
if __name__=='__main__':unittest.main()
