"""Explicit references to chats, not conversation scraping or authentication."""
import re,time,uuid
from urllib.parse import urlsplit
from registry import text,Conflict
from catalog import page
from project_memory import Memory
CHAT=re.compile(r'/c/([a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12})/?\Z')
def normalize(url):
 url=text(url,1024);p=urlsplit(url)
 m=CHAT.fullmatch(p.path)
 if p.scheme!='https' or p.netloc not in ('chatgpt.com','chat.openai.com') or not m:raise ValueError('expected an explicit ChatGPT conversation URL')
 # Strip query/fragment; never store tracking params or credentials.
 return 'https://chatgpt.com/c/'+m.group(1).lower()
class Chats:
 def __init__(self,g):
  self.g=g;self.m=Memory(g)
  with g.tx() as c:
   c.execute('CREATE TABLE IF NOT EXISTS chats(id TEXT PRIMARY KEY,url TEXT NOT NULL UNIQUE,title TEXT NOT NULL,rev INTEGER NOT NULL,updated REAL NOT NULL)')
   c.execute('CREATE TABLE IF NOT EXISTS chat_projects(chat TEXT NOT NULL REFERENCES chats(id),node TEXT NOT NULL REFERENCES nodes(id),context TEXT NOT NULL,rev INTEGER NOT NULL,updated REAL NOT NULL,PRIMARY KEY(chat,node))')
 def link(self,node,url,title,context='',expected_rev=0):
  url=normalize(url);title=text(title,200)
  if not isinstance(context,str) or len(context)>16000 or '\x00' in context or type(expected_rev) is not int or expected_rev<0:raise ValueError('invalid context or revision')
  with self.g.tx() as c:
   self.g.node(c,node);old=c.execute('SELECT * FROM chats WHERE url=?',(url,)).fetchone()
   if old:i=old['id']
   else:
    i=uuid.uuid4().hex;c.execute('INSERT INTO chats VALUES(?,?,?,?,?)',(i,url,title,1,time.time()))
   r=c.execute('SELECT * FROM chat_projects WHERE chat=? AND node=?',(i,node)).fetchone()
   if r:
    if r['rev']!=expected_rev:raise Conflict('chat link revision mismatch')
    c.execute('UPDATE chat_projects SET context=?,rev=rev+1,updated=? WHERE chat=? AND node=?',(context,time.time(),i,node))
   else:
    if expected_rev:raise Conflict('chat link not found')
    c.execute('INSERT INTO chat_projects VALUES(?,?,?,?,?)',(i,node,context,1,time.time()))
   self.g.audit(c,'chat_link',{'chat':i,'node':node})
   return dict(c.execute('SELECT c.id,c.url,c.title,p.node,p.context,p.rev,p.updated FROM chats c JOIN chat_projects p ON p.chat=c.id WHERE c.id=? AND p.node=?',(i,node)).fetchone())
 def list(self,node,offset=0,limit=30):
  with self.g.tx() as c:
   root,ids=self.m.members(c,node);rows=[]
   for i in ids:
    rows.extend(dict(r) for r in c.execute('SELECT c.id,c.url,c.title,p.node,p.context,p.rev,p.updated FROM chats c JOIN chat_projects p ON p.chat=c.id WHERE p.node=? ORDER BY p.updated DESC,c.id',(i,)))
   rows.sort(key=lambda r:(-r['updated'],r['id'],r['node']))
   return {'canonical':root,**page(rows,offset,limit)}
 def unlink(self,node,chat,expected_rev):
  if type(expected_rev) is not int or expected_rev<1:raise ValueError('invalid revision')
  with self.g.tx() as c:
   if c.execute('DELETE FROM chat_projects WHERE node=? AND chat=? AND rev=?',(node,chat,expected_rev)).rowcount!=1:raise Conflict('chat link revision mismatch')
   self.g.audit(c,'chat_unlink',{'chat':chat,'node':node})
   return {'state':'UNLINKED','chat':chat,'node':node}
