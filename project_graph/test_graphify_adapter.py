import tempfile,unittest
from pathlib import Path
from graphify_adapter import manifest,validate_graph
class Tests(unittest.TestCase):
 def test_manifest(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d);(p/'a.py').write_text('pass');(p/'token.py').write_text('secret');(p/'graphify-out').mkdir();(p/'graphify-out/x.py').write_text('bad')
   self.assertEqual(list(manifest(p)),['a.py'])
 def test_evidence(self):
  nodes=[{'id':'a','source_file':'a.py','source_location':'L1'},{'id':'b'}]
  edge={'source':'a','target':'b','source_file':'a.py','source_location':'L2','confidence':'EXTRACTED','_origin':'ast','relation':'calls'}
  r=validate_graph({'nodes':nodes,'edges':[edge,{**edge,'source_file':'../escape.py'}]}, {'a.py':'a'*64})
  self.assertEqual(r['edges'][0]['status'],'observed_static');self.assertEqual(r['edges'][1]['status'],'candidate');self.assertIsNone(r['edges'][1]['evidence'])
 def test_external_import(self):
  r=validate_graph({'nodes':[{'id':'a'}],'edges':[{'source':'a','target':'sqlite3','relation':'imports','source_file':'a.py','source_location':'L1','confidence':'EXTRACTED','_origin':'ast'}]}, {'a.py':'a'*64})
  self.assertTrue(r['nodes'][1]['external']);self.assertEqual(len(r['edges']),1)
 def test_bad_identity(self):
  with self.assertRaises(ValueError):validate_graph({'nodes':[{'id':'a'},{'id':'a'}],'edges':[]},{})
 def test_dangling(self):
  with self.assertRaises(ValueError):validate_graph({'nodes':[{'id':'a'}],'edges':[{'source':'a','target':'b'}]},{})
if __name__=='__main__':unittest.main()
