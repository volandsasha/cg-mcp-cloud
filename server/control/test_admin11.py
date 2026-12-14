import unittest,sqlite3,json,ast
from pathlib import Path
import admin_policy as p
class Policy11(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(':memory:');self.db.row_factory=sqlite3.Row
        self.db.execute('CREATE TABLE connection_targets(id TEXT PRIMARY KEY,host TEXT,port INTEGER,login TEXT,operations TEXT)')
        self.db.execute('INSERT INTO connection_targets VALUES(?,?,?,?,?)',('example_node','192.0.2.10',22,'user',json.dumps(['ssh_exec','sudo_exec'])))
        p.schema(self.db)
    def tearDown(self): self.db.close()
    def resolve(self,action,resource,host='192.0.2.10',port=22,login='user',target='example_node'):
        return p.resolve(self.db,target,host,port,login,json.dumps({'action':action,'resource':resource}))
    def grant(self,action,resource):
        self.db.execute('INSERT INTO sudo_action_policy VALUES(?,?,?,?,?,?)',('example_node','192.0.2.10',22,'user',action,resource))
    def test_requires_exact_local_grant(self):
        for a in ('docker_start','docker_stop','docker_restart','deploy_approved','deploy_status'):
            with self.subTest(action=a):
                with self.assertRaises(PermissionError):self.resolve(a,'cg-mcp-server')
                self.grant(a,'cg-mcp-server')
                self.assertEqual(self.resolve(a,'cg-mcp-server')[0],a)
                with self.assertRaises(PermissionError):self.resolve(a,'cg-control-stage_control_1')
    def test_wrong_host_port_login_and_target(self):
        self.grant('deploy_approved','cg-mcp-server')
        for kw in ({'host':'192.0.2.11'},{'port':2222},{'login':'root'},{'target':'other'}):
            with self.subTest(kw=kw):
                with self.assertRaises(PermissionError):self.resolve('deploy_approved','cg-mcp-server',**kw)
    def test_revoke(self):
        self.grant('deploy_approved','cg-mcp-server');self.resolve('deploy_approved','cg-mcp-server')
        self.db.execute('DELETE FROM sudo_action_policy')
        with self.assertRaises(PermissionError):self.resolve('deploy_approved','cg-mcp-server')
    def test_cannot_use_arbitrary_paths(self):
        for resource in ('/tmp/release','other','../cg-mcp-server','cg-mcp-server;id','--help',''):
            with self.subTest(resource=resource):
                with self.assertRaises(ValueError):p.command('deploy_approved',resource)
    def test_reject_extra_arguments(self):
        for raw in ('{"action":"deploy_approved","resource":"cg-mcp-server","command":"id"}','{"action":"identity","action":"deploy_approved","resource":"cg-mcp-server"}','{"action":"shell","resource":"id"}','{"action":"docker_start","resource":"--help"}'):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):p.parse(raw)
    def test_fixed_deploy_commands(self):
        self.assertEqual(p.command('deploy_approved','cg-mcp-server'),('/usr/bin/systemctl','start','--no-block','--','cg-deploy-mcp.service'))
        self.assertEqual(p.command('deploy_approved','cg-control-stage_control_1')[-1],'cg-deploy-control.service')
        self.assertIn('--property=InvocationID',p.command('deploy_status','cg-mcp-server'))
    def test_service_lifecycle(self):
        for action in ('service_start','service_stop','service_restart'):
            self.assertEqual(p.command(action,'example.service'),('/usr/bin/systemctl',action.split('_')[1],'--','example.service'))
            with self.assertRaises(ValueError):p.command(action,'example.service;id')
    def test_catalog_matches_policy(self):
        tree=ast.parse((Path(__file__).resolve().parents[1]/'mcp/connection_mcp.py').read_text())
        func=next(n for n in ast.walk(tree) if isinstance(n,ast.FunctionDef) and n.name=='sudo_exec')
        enum=next(a.annotation for a in func.args.args if a.arg=='action')
        self.assertEqual(set(p.ACTIONS),{n.value for n in enum.slice.elts})
if __name__=='__main__':unittest.main()
