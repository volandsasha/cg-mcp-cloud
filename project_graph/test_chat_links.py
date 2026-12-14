import tempfile,unittest
from pathlib import Path
from registry import Graph,Conflict
from chat_links import Chats,normalize
URL='https://chatgpt.com/c/01234567-89ab-cdef-0123-456789abcdef'
class Tests(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);self.g=Graph(Path(self.t.name)/'g.db');self.c=Chats(self.g)
  self.a=self.g.create('project','A');self.b=self.g.create('project','B')
 def test_shared_chat(self):
  x=self.c.link(self.a,URL+'?tracking=foo','Design','First')
  y=self.c.link(self.b,URL.replace('chatgpt.com','chat.openai.com'),'Design','Second')
  self.assertEqual(x['id'],y['id']);self.assertEqual(x['url'],URL)
  self.assertEqual(self.c.list(self.b)['items'][0]['context'],'Second')
 def test_revision(self):
  x=self.c.link(self.a,URL,'Design')
  with self.assertRaises(Conflict):self.c.link(self.a,URL,'Design','changed')
  y=self.c.link(self.a,URL,'Design','changed',expected_rev=1)
  self.assertEqual(y['rev'],2)
  with self.assertRaises(Conflict):self.c.unlink(self.a,x['id'],1)
  self.c.unlink(self.a,x['id'],2);self.assertEqual(self.c.list(self.a)['total'],0)
 def test_wrong_host(self):
  for x in ('https://chatgpt.com.evil.invalid/c/01234567-89ab-cdef-0123-456789abcdef','https://developer@example.invalid/c/01234567-89ab-cdef-0123-456789abcdef','http://chatgpt.com/c/01234567-89ab-cdef-0123-456789abcdef'):
   with self.assertRaises(ValueError):normalize(x)
if __name__=='__main__':unittest.main()
