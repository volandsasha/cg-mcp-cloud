import tempfile,unittest,sqlite3,json,hashlib,os
from pathlib import Path
from unittest.mock import patch
from . import core,graph_slice,runtime
class Tests(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);p=Path(self.t.name).resolve()
  self.root=p/'src';self.root.mkdir();self.db=p/'graph.db';self.state=p/'state';self.state.mkdir()
  patcher=patch.object(core,'ROOT',self.state);patcher.start();self.addCleanup(patcher.stop)
  self.data=b'def first():\n return second()\n\ndef second():\n return 42\n';(self.root/'code.py').write_bytes(self.data)
  h=hashlib.sha256(self.data).hexdigest();self.b='b'*32
  self.graph={'complete':True,'manifest':{'code.py':h},'nodes':[{'id':'first','label':'first()','evidence':{'path':'code.py','sha256':h,'location':'L1'}},{'id':'second','label':'second()','evidence':{'path':'code.py','sha256':h,'location':'L4'}}],'edges':[{'source':'first','target':'second','relation':'calls','evidence':{'path':'code.py','sha256':h,'location':'L2'}}]}
  with sqlite3.connect(self.db) as c:
   c.execute('CREATE TABLE bindings(id,root,platform)');c.execute('CREATE TABLE snapshots(binding,rev,complete,facts)')
   c.execute('INSERT INTO bindings VALUES(?,?,?)',(self.b,str(self.root).casefold() if os.name=='nt' else str(self.root),'windows' if os.name=='nt' else 'linux'))
   c.execute('INSERT INTO snapshots VALUES(?,?,?,?)',(self.b,1,1,json.dumps([{'kind':'graphify_index','value':self.graph}])))
  c.close()
  self.cfg={'graphify_enabled':True,'sources':[{'path':str(self.root),'export':True}],'graphify_sources':[{'root':str(self.root),'db':str(self.db),'binding':self.b}]}
  core.atomic(self.state/'settings.json',self.cfg)
  self.req=core.normalize('Find value',str(self.root));self.req['graph_selection']=['code.py:first','code.py:second'];self.j='a'*32
 def build(self):
  core.snapshot(self.j,self.req);return graph_slice.build(self.j,self.req)
 def test_lookup(self):
  r=graph_slice.lookup(self.req,'first')
  self.assertEqual(r['matches'],[{'selector':'code.py:first','start':1,'end':2}])
  self.assertFalse(r['complete'])
 def test_lookup_stale(self):
  (self.root/'code.py').write_bytes(b'def first(): pass')
  with self.assertRaises(core.InputError):graph_slice.lookup(self.req,'first')
 def test_context(self):
  v=self.build();self.assertEqual(v['hints'],[{'source':'first','target':'second','status':'static_hint'}])
  self.assertEqual(len(v['refs']),4)
  r=graph_slice.report(self.j,self.req,v,{'status':'success','summary':'42','refs':['E004'],'limitations':[]})
  self.assertEqual(r['state'],'SUCCEEDED');self.assertEqual(r['findings'][0]['evidence'][0]['start'],5)
 def test_revoked(self):
  v=self.build();core.atomic(self.state/'settings.json',{**self.cfg,'graphify_enabled':False})
  with self.assertRaises(core.PolicyError):graph_slice.report(self.j,self.req,v,{'status':'success','summary':'42','refs':['E004'],'limitations':[]})
 def test_cloud(self):
  with self.assertRaises(core.PolicyError):graph_slice.scope({**self.req,'privacy':'public'})
 def test_stale(self):
  (self.root/'code.py').write_bytes(b'def first(): pass\n')
  with self.assertRaises(core.InputError):self.build()
 def test_invalid_ref(self):
  v=self.build()
  with self.assertRaises(core.InputError):graph_slice.report(self.j,self.req,v,{'status':'success','summary':'42','refs':['E999'],'limitations':[]})
 def test_selectors(self):
  for s in (['../code.py:first'],['code.py:first','code.py:first'],[],['code.py:missing?']):
   with self.assertRaises(core.InputError):graph_slice.selectors(s)
 def test_incomplete(self):
  with sqlite3.connect(self.db) as c:c.execute('UPDATE snapshots SET complete=0')
  c.close()
  with self.assertRaises(core.InputError):self.build()
 def test_runtime_repairs_invalid_evidence(self):
  self.build()
  first=json.dumps({'status':'success','summary':'42','refs':['E999'],'limitations':[]})
  second=json.dumps({'status':'success','summary':'42','refs':['E004'],'limitations':[]})
  with patch.object(runtime.local_llm,'request',return_value={'data':[{'id':'bonsai-test'}]}),patch.object(runtime.local_llm,'stream_complete',side_effect=[(first,'stop',None),(second,'stop',None)]) as model:
   r,reason=runtime.local(self.j,self.req,'c'*32)
  self.assertEqual(r['state'],'SUCCEEDED');self.assertEqual(r['graph_context']['inference_calls'],2);self.assertEqual(model.call_count,2)
 def test_runtime_bad_evidence_stays_unverified(self):
  self.build();bad=json.dumps({'status':'success','summary':'42','refs':['E999'],'limitations':[]})
  with patch.object(runtime.local_llm,'request',return_value={'data':[{'id':'bonsai-test'}]}),patch.object(runtime.local_llm,'stream_complete',return_value=(bad,'stop',None)) as model:
   r,reason=runtime.local(self.j,self.req,'c'*32)
  self.assertEqual(r['state'],'NEEDS_INFO');self.assertEqual(model.call_count,2)
 def test_runtime(self):
  self.build();sent=[]
  def completion(url,model,messages,tracker,**kw):
   sent.extend(messages);return json.dumps({'status':'success','summary':'42','refs':['E004'],'limitations':[]}), 'stop',model
  with patch.object(runtime.local_llm,'request',return_value={'data':[{'id':'bonsai-test'}]}),patch.object(runtime.local_llm,'stream_complete',side_effect=completion):
   r,reason=runtime.local(self.j,self.req,'c'*32)
  self.assertEqual(r['state'],'SUCCEEDED');self.assertEqual(len(sent),2);self.assertIn('return 42',sent[1]['content']);self.assertIsNone(reason)
if __name__=='__main__':unittest.main()
