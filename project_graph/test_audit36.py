import tempfile,unittest,os,shutil
from pathlib import Path
from unittest.mock import patch
from registry import Graph
from snapshots import Snapshots
from refresh import refresh
from scan import scan
from graphify_adapter import validate_graph
class Audit(unittest.TestCase):
 def test_removed_root(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d);root=p/'source';root.mkdir();(root/'a.py').write_text('import sys')
   g=Graph(p/'g.db');b=g.bind(g.create('project','test'),'test',str(root),'windows' if os.name=='nt' else 'linux')
   self.assertEqual(refresh(g,b,'test',root)['state'],'UPDATED');shutil.rmtree(root)
   self.assertEqual(refresh(g,b,'test',root)['state'],'INCOMPLETE');self.assertTrue(Snapshots(g).view(b)['stale'])
 def test_walk_permission(self):
  with tempfile.TemporaryDirectory() as d:
   def walk(*args,**kwargs):
    kwargs['onerror'](PermissionError(13,'denied',str(Path(d)/'hidden')))
    return iter([])
   with patch('scan.os.walk',side_effect=walk):self.assertFalse(scan(Path(d))['complete'])
 def test_external_cannot_originate_edge(self):
  edge={'source':'a','target':'ext','relation':'imports','source_file':'a.py','source_location':'L1','confidence':'EXTRACTED','_origin':'ast'}
  with self.assertRaises(ValueError):
   validate_graph({'nodes':[{'id':'a'}],'edges':[edge,{**edge,'source':'ext','target':'a'}]},{'a.py':'a'*64})
if __name__=='__main__':unittest.main()
