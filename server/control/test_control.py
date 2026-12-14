import base64, tempfile, unittest, os, concurrent.futures
from pathlib import Path
from fastapi.testclient import TestClient
from control import Store, create_app, token

class ControlTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.s=Store(self.tmp.name); self.op=token(); self.c=TestClient(create_app(self.s,self.op)); self.h={'Authorization':'Bearer '+self.op}
        self.d,self.a=self.pair('one'); self.d2,self.a2=self.pair('two')
    def tearDown(self): self.c.close(); self.tmp.cleanup()
    def pair(self,label,tools=None):
        t=self.s.pair(label,tools or ['agent.probe']); r=self.c.post('/v1/pair',json={'code':t,'info':{'os':'windows'}}); self.assertEqual(r.status_code,200); v=r.json(); return v['device_id'],{'Authorization':'Bearer '+v['device_token']}
    def submit(self,r='r1',d=None,tool='agent.probe',args=None): return self.c.post('/v1/jobs',headers=self.h,json={'request_id':r,'device':d or self.d,'tool':tool,'args':args or {}})
    def poll(self,h=None): return self.c.post('/v1/agent/poll',headers=h or self.a).json()
    def started(self):
        j=self.submit().json(); n=self.poll()['new']; self.assertEqual(j['id'],n['id']); self.assertEqual(self.c.post('/v1/agent/jobs/'+j['id']+'/start',headers=self.a,json={'claim':n['claim']}).status_code,200); return j['id'],n['claim']
    def test_auth_and_role(self):
        self.assertEqual(self.c.get('/v1/devices').status_code,401); self.assertEqual(self.c.get('/v1/devices',headers=self.a).status_code,401); self.assertEqual(self.c.post('/v1/agent/poll',headers=self.h).status_code,401)
    def test_pair_once(self):
        t=self.s.pair('another',['agent.probe']); p={'code':t}; self.assertEqual(self.c.post('/v1/pair',json=p).status_code,200); self.assertEqual(self.c.post('/v1/pair',json=p).status_code,401)
    def test_capability(self): self.assertEqual(self.submit(tool='dc.start_process').status_code,403)
    def test_idempotency(self):
        self.assertEqual(self.submit().json()['id'],self.submit().json()['id']); self.assertEqual(self.submit(args={'different':1}).status_code,409)
    def test_job_isolation(self):
        jid,claim=self.started(); self.assertEqual(self.c.post('/v1/agent/jobs/'+jid+'/finish',headers=self.a2,json={'claim':claim,'state':'SUCCEEDED'}).status_code,404)
    def test_reconnect(self):
        jid,claim=self.started(); v=self.poll(); self.assertIsNone(v['new']); self.assertEqual(v['reconcile'][0]['claim'],claim)
        with TestClient(create_app(Store(self.tmp.name),self.op)) as c: self.assertEqual(c.post('/v1/agent/poll',headers=self.a).json()['reconcile'][0]['id'],jid)
    def test_parallel_devices(self):
        one=self.submit().json()['id']; two=self.submit('r2',self.d2).json()['id']; self.assertEqual(self.poll()['new']['id'],one); self.assertEqual(self.poll(self.a2)['new']['id'],two)
    def test_concurrent_claim(self):
        self.submit()
        with concurrent.futures.ThreadPoolExecutor(4) as pool: vals=list(pool.map(lambda _:self.poll(),range(4)))
        self.assertEqual(sum(v['new'] is not None for v in vals),1)
    def test_output_and_finish(self):
        jid,claim=self.started(); url='/v1/agent/jobs/'+jid; d={'claim':claim,'seq':0,'stream':'stdout','data_b64':base64.b64encode(b'hello\n').decode()}
        self.assertEqual(self.c.post(url+'/output',headers=self.a,json={**d,'seq':1}).status_code,409)
        self.assertEqual(self.c.post(url+'/output',headers=self.a,json=d).status_code,200); self.assertEqual(self.c.post(url+'/output',headers=self.a,json=d).status_code,200)
        self.assertEqual(self.c.post(url+'/output',headers=self.a,json={**d,'stream':'stderr'}).status_code,409)
        result=self.c.get('/v1/jobs/'+jid+'/output',headers=self.h).json(); self.assertEqual(base64.b64decode(result['chunks'][0]['data_b64']),b'hello\n'); self.assertEqual(result['next_offset'],1)
        f={'claim':claim,'state':'SUCCEEDED','result':{'exit_code':0}}; self.assertEqual(self.c.post(url+'/finish',headers=self.a,json=f).status_code,200); self.assertEqual(self.c.post(url+'/finish',headers=self.a,json=f).status_code,200); self.assertEqual(self.c.post(url+'/finish',headers=self.a,json={**f,'state':'FAILED'}).status_code,409)
    def test_cancel(self):
        jid,claim=self.started(); self.assertEqual(self.c.post('/v1/jobs/'+jid+'/cancel',headers=self.h).json()['state'],'CANCEL_REQUESTED'); self.assertEqual(self.poll()['reconcile'][0]['state'],'CANCEL_REQUESTED'); self.assertEqual(self.c.post('/v1/agent/jobs/'+jid+'/finish',headers=self.a,json={'claim':claim,'state':'CANCELLED'}).json()['state'],'CANCELLED')
        j2=self.submit('r2').json()['id']; self.assertEqual(self.c.post('/v1/jobs/'+j2+'/cancel',headers=self.h).json()['state'],'CANCELLED'); self.assertIsNone(self.poll()['new'])
    def test_revocation(self):
        j=self.submit().json()['id']; self.s.revoke(self.d); self.assertEqual(self.c.post('/v1/agent/poll',headers=self.a).status_code,401); self.assertEqual(self.c.get('/v1/jobs/'+j,headers=self.h).json()['state'],'CANCELLED')
    def test_record_revision(self):
        url='/v1/records/memory/p1'; p={'expected_rev':0,'value':{'fact':'test'}}; self.assertEqual(self.c.put(url,headers=self.h,json=p).json()['rev'],1); self.assertEqual(self.c.put(url,headers=self.h,json=p).status_code,409); self.assertEqual(self.c.get(url,headers=self.h).json()['value'],p['value'])
    def test_vault(self):
        Path(self.tmp.name,'vault.key').write_bytes(os.urandom(32)); self.s.vault_put('test','synthetic-not-real-password'); self.assertEqual(self.s.vault_get_local('test'),'synthetic-not-real-password');
        with self.s.tx() as c: self.assertNotIn(b'synthetic-not-real-password',c.execute('select cipher from vault').fetchone()[0])
        self.assertEqual(self.c.get('/v1/vault/test',headers=self.h).status_code,404)
    def test_size(self): self.assertEqual(self.c.post('/v1/jobs',headers=self.h,content=b'x'*600000).status_code,413)

if __name__=='__main__': unittest.main()
