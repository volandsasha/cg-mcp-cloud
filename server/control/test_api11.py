import tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from fastapi.testclient import TestClient
from control import Store,create_app,token
import admin_policy,cg_enrollment
from connection_api import Service
from connection_executor import Executor
class API11(unittest.TestCase):
    def test_endpoint_requires_local_grant_and_target(self):
        with tempfile.TemporaryDirectory() as d:
            store=Store(d);t=token()
            seed=Path('known_hosts.cg').resolve();orig=cg_enrollment.known_hosts
            with patch.object(cg_enrollment,'known_hosts',side_effect=lambda s,ignored:orig(s,str(seed))), patch.object(Executor,'run',return_value={'status':'success','result':{'exit_code':0}}) as execution:
                with TestClient(create_app(store,t)) as c:
                    s=Service(store,seed,recover=False);s.grant('example_node','192.0.2.10',22,'user',['ssh_exec','sudo_exec'])
                    hdr={'Authorization':'Bearer '+t}
                    r={'target':'example_node','request_id':'test-11','operation':'sudo_exec','argument':'{"action":"deploy_approved","resource":"cg-mcp-server"}'}
                    self.assertEqual(c.post('/v1/connections/run',json=r).status_code,401)
                    self.assertEqual(c.post('/v1/connections/run',json=r,headers=hdr).status_code,403)
                    execution.assert_not_called()
                    admin_policy.local_change(store,'example_node','deploy_approved','cg-mcp-server')
                    denied={**r,'request_id':'other-11','argument':'{"action":"deploy_approved","resource":"cg-control-stage_control_1"}'}
                    self.assertEqual(c.post('/v1/connections/run',json=denied,headers=hdr).status_code,403)
                    execution.assert_not_called()
                    accepted=c.post('/v1/connections/run',json=r,headers=hdr)
                    self.assertEqual(accepted.status_code,200)
                    self.assertEqual(accepted.json()['state'],'DONE')
                    execution.assert_called_once()
                    admin_policy.local_change(store,'example_node','deploy_approved','cg-mcp-server',False)
                    self.assertEqual(c.post('/v1/connections/run',json={**r,'request_id':'revoked-11'},headers=hdr).status_code,403)
                    s.pool.shutdown(wait=True)
if __name__=='__main__': unittest.main()
