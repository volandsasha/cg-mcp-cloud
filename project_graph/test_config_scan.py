import unittest,json,tempfile
from pathlib import Path
from config_scan import facts_from,scan_configs
class Tests(unittest.TestCase):
 def test_packages(self):
  x=facts_from('package.json',json.dumps({'dependencies':{'foo':'^1.2.3','bar':'https://example-user:example-password@host/repo'},'scripts':{'test':'secret'}}).encode())
  self.assertEqual(len(x),2);self.assertIsNone(x[1]['value']['version']);self.assertNotIn('secret',str(x))
 def test_requirements(self):
  x=facts_from('requirements.txt',b'requests==2.0\n--index-url https://secret@host\nfoo @ git+https://secret@host\n')
  self.assertEqual(len(x),1)
 def test_compose(self):
  x=facts_from('compose.yaml',b'services:\n  tts:\n    ports: ["8080:80"]\n    environment:\n      TOKEN: private-value\n  phone:\n    depends_on: [tts]\n')
  self.assertEqual(len(x),4);self.assertNotIn('private-value',str(x));self.assertIn('service_dependency',str(x))
 def test_failed_config(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d);(p/'package.json').write_text('{broken')
   self.assertFalse(scan_configs(p)['complete'])
if __name__=='__main__':unittest.main()
