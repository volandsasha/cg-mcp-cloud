"""Central, derived search index. Authoritative registry is never modified.
Run only on example_node, from explicit locally approved scope. No client scanning."""
import argparse,hashlib,json,sqlite3,time,re,ast
from pathlib import Path
from contextlib import closing
ID=re.compile(r'[a-f0-9]{32}\Z')
FIELDS={'nodes','bindings','notes'}
MAX_SNAPSHOT=32*1024*1024
INDEX_VERSION=4
PRIVATE=re.compile(r'(?i)(?:-----BEGIN [A-Z ]*PRIVATE KEY-----|\b(?:api[_ -]?key|access[_ -]?token|password|passwd|secret[_ -]?key|authorization)\s*[:=]\s*[\"\x27]?[^\s\"\x27,;]{6,}|\b(?:sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{20,}|gsk_[A-Za-z0-9_-]{12,}|nvapi-[A-Za-z0-9_-]{12,}))')
def canonical(v):return json.dumps(v,sort_keys=True,ensure_ascii=False,separators=(',',':'))
def policy(path):
 p=Path(path)
 if not p.is_absolute() or not p.is_file() or p.stat().st_size>256*1024 or any(x.is_symlink() for x in (p,*p.parents)):raise ValueError('policy unavailable')
 d=json.loads(p.read_text())
 if not isinstance(d,dict) or set(d)!=FIELDS:raise ValueError('invalid scope')
 for k in FIELDS:
  a=d[k]
  if not isinstance(a,list) or len(a)>4096 or any(not isinstance(x,str) or not ID.fullmatch(x) for x in a) or len(a)!=len(set(a)):raise ValueError('invalid scope')
 return {k:sorted(v) for k,v in d.items()}
def open_index(path):
 c=sqlite3.connect(path,timeout=10)
 c.execute('PRAGMA journal_mode=DELETE');c.execute('PRAGMA synchronous=FULL')
 c.execute('PRAGMA busy_timeout=10000')
 c.executescript("""CREATE TABLE IF NOT EXISTS groups(k TEXT PRIMARY KEY,signature TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS records(id INTEGER PRIMARY KEY,group_key TEXT NOT NULL,doc TEXT NOT NULL,project TEXT NOT NULL,binding TEXT NOT NULL,note TEXT NOT NULL);
 CREATE INDEX IF NOT EXISTS records_group ON records(group_key);
 CREATE VIRTUAL TABLE IF NOT EXISTS search USING fts5(title,body,tokenize='unicode61 remove_diacritics 2');
 CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY,v TEXT NOT NULL);""")
 return c
def update_group(c,key,sig,documents):
 sig=hashlib.sha256((str(INDEX_VERSION)+':'+sig).encode()).hexdigest()
 old=c.execute('SELECT signature FROM groups WHERE k=?',(key,)).fetchone()
 if old and old[0]==sig:return False
 c.execute('DELETE FROM search WHERE rowid IN (SELECT id FROM records WHERE group_key=?)',(key,))
 c.execute('DELETE FROM records WHERE group_key=?',(key,))
 for title,body,doc in documents():
  if len(title)>512 or len(body)>6000:raise ValueError('index record budget')
  p,b,n=(doc.get(k,'') for k in ('project','binding','note'))
  row=c.execute('INSERT INTO records(group_key,doc,project,binding,note) VALUES(?,?,?,?,?)',(key,canonical(doc),p,b,n))
  c.execute('INSERT INTO search(rowid,title,body) VALUES(?,?,?)',(row.lastrowid,title,body))
 c.execute('INSERT OR REPLACE INTO groups VALUES(?,?)',(key,sig))
 return True
def index(registry,target,scope):
 scope=policy(scope);t=time.monotonic();seen=set();changed=0
 with closing(sqlite3.connect(Path(registry).as_uri()+'?mode=ro',uri=True,timeout=10)) as src, closing(open_index(target)) as dst:
  src.row_factory=sqlite3.Row;src.execute('PRAGMA query_only=ON');src.execute('BEGIN')
  nodes={}
  for n in scope['nodes']:
   r=src.execute('SELECT id,name,kind,parent,rev FROM nodes WHERE id=?',(n,)).fetchone()
   if r:nodes[n]=dict(r)
  with dst:
   for n,r in nodes.items():
    # No unapproved parent or hidden project edge.
    r['parent']=r['parent'] if r['parent'] in nodes else None
    key='node:'+n;seen.add(key)
    edges=[dict(x) for x in src.execute('SELECT dst,rel,status,rev FROM edges WHERE src=?',(n,)) if x['dst'] in nodes]
    sig=canonical([r,[(e,nodes[e["dst"]]["name"]) for e in edges]])
    def docs():
     yield r['name'],r['kind'],{'kind':'project','project':n,'value':r}
     for e in edges:
      title=r['name']+' '+e['rel']+' '+nodes[e['dst']]['name']
      yield title,e['status'],{'kind':'relation','project':n,'value':e}
    changed+=update_group(dst,key,sig,docs)
   for n in scope['notes']:
    r=src.execute('SELECT id,node,category,title,body,rev FROM notes WHERE id=?',(n,)).fetchone()
    if not r or r['node'] not in nodes:continue
    r=dict(r);key='note:'+n;seen.add(key)
    def docs():
     body=r['body']
     for i in range(0,len(body),2000):
      if PRIVATE.search(body[i:i+2000]):continue
      yield r['title'],body[i:i+2000],{'kind':'note','project':r['node'],'note':n,'revision':r['rev'],'category':r['category'],'title':r['title'],'text':body[i:i+2000],'offset':i}
    changed+=update_group(dst,key,canonical(r),docs)
   for b in scope['bindings']:
    r=src.execute('SELECT id,node,device,platform,root FROM bindings WHERE id=?',(b,)).fetchone()
    if not r or r['node'] not in nodes:continue
    r=dict(r);root=Path(r.pop('root'));key='binding:'+b;seen.add(key)
    latest=src.execute('SELECT rev,complete FROM snapshots WHERE binding=? ORDER BY rev DESC LIMIT 1',(b,)).fetchone()
    good=src.execute('SELECT rev,length(CAST(facts AS BLOB)) AS size FROM snapshots WHERE binding=? AND complete=1 ORDER BY rev DESC LIMIT 1',(b,)).fetchone()
    sig=canonical([r,list(latest) if latest else None,list(good) if good else None])
    def docs():
     base={'project':r['node'],'binding':b,'revision':good['rev'] if good else None,'stale':not latest or not good or latest['rev']!=good['rev']}
     yield nodes[r['node']]['name'],r['device']+' '+r['platform'],{**base,'kind':'workspace','value':r}
     if not good:return
     if good['size']>MAX_SNAPSHOT:raise ValueError('snapshot over budget')
     row=src.execute('SELECT facts FROM snapshots WHERE binding=? AND rev=?',(b,good['rev'])).fetchone()
     for f in json.loads(row[0]):
      if f.get('kind')=='graphify_index':
       g=f['value'];labels={x['id']:x.get('label','') for x in g['nodes']}
       cached={};loaded=0
       def proof(ev,definition=False):
        nonlocal loaded
        # Only exact locally registered example_node sources, verified against graph digest.
        rel=ev.get('path');loc=re.fullmatch(r'L([1-9][0-9]*)',str(ev.get('location','')))
        if r['device']!='example_node' or r['platform']!='linux' or not loc or not isinstance(rel,str):return None
        fp=Path(rel)
        if fp.is_absolute() or '..' in fp.parts or fp.suffix!='.py':return None
        if rel not in cached:
         q=root/fp
         try:
          if not root.is_absolute() or any(x.is_symlink() for x in (q,*q.parents)) or not q.resolve(strict=True).is_relative_to(root.resolve(strict=True)) or not q.is_file() or q.stat().st_size>2*1024*1024 or loaded+q.stat().st_size>64*1024*1024:return None
          with q.open('rb') as h:raw=h.read(2*1024*1024+1)
          if len(raw)>2*1024*1024 or hashlib.sha256(raw).hexdigest()!=ev['sha256']:return None
          loaded+=len(raw);text=raw.decode('utf-8-sig');tree=ast.parse(text)
          defs={x.lineno:x.end_lineno for x in ast.walk(tree) if isinstance(x,(ast.FunctionDef,ast.AsyncFunctionDef))}
          cached[rel]=(text.splitlines(),defs)
         except (OSError,UnicodeError,SyntaxError,ValueError):return None
        lines,defs=cached[rel];a=int(loc[1])
        if not 1<=a<=len(lines):return None
        z=min(defs.get(a,a) if definition else a,a+24,len(lines))
        v='\n'.join(lines[a-1:z])
        if len(v)>1800 or PRIVATE.search(v):return None
        return {'start':a,'end':z,'text':v}

       for x in g['nodes']:
        ev=x.get('evidence')
        if not isinstance(ev,dict) or ev.get('sha256')!=g['manifest'].get(ev.get('path')):continue
        code=proof(ev,True)
        yield str(x['label'])[:512],(str(x['id'])+' '+str(ev['path'])+' '+(code['text'] if code else ''))[:6000],{**base,'kind':'symbol','value':{'id':x['id'],'label':x['label'],'evidence':ev,'verified_excerpt':code}}
       for e in g['edges']:
        ev=e.get('evidence')
        if not isinstance(ev,dict) or ev.get('sha256')!=g['manifest'].get(ev.get('path')) or e['source'] not in labels or e['target'] not in labels:continue
        title=(labels[e['source']]+' '+e['relation']+' '+labels[e['target']])[:512]
        code=proof(ev)
        v={**e,'source_label':labels[e['source']],'target_label':labels[e['target']],'direction':labels[e['source']]+' -> '+labels[e['target']],'verified_excerpt':code}
        yield title,(str(ev['path'])+' '+(code['text'] if code else ''))[:6000],{**base,'kind':'graph_edge','value':v}
      elif f.get('kind') in ('import','queue','http_client','endpoint'):
       val=canonical(f.get('value'))
       yield f['kind'],(val+' '+str(f.get('path','')))[:6000],{**base,'kind':'fact','value':f}
    changed+=update_group(dst,key,sig,docs)
   for (k,) in dst.execute('SELECT k FROM groups').fetchall():
    if k not in seen:
     dst.execute('DELETE FROM search WHERE rowid IN (SELECT id FROM records WHERE group_key=?)',(k,))
     dst.execute('DELETE FROM records WHERE group_key=?',(k,));dst.execute('DELETE FROM groups WHERE k=?',(k,));changed+=1
   dst.execute('INSERT OR REPLACE INTO meta VALUES(?,?)',('updated',str(time.time())))
   dst.execute('INSERT OR REPLACE INTO meta VALUES(?,?)',('scope_sha256',hashlib.sha256(canonical(scope).encode()).hexdigest()))
  count=dst.execute('SELECT count(*) FROM records').fetchone()[0]
 return {'state':'READY','records':count,'groups_changed':changed,'seconds':round(time.monotonic()-t,4)}
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('registry');p.add_argument('index');p.add_argument('scope');a=p.parse_args()
 print(canonical(index(a.registry,a.index,a.scope)))
