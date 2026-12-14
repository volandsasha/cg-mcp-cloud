import tempfile,unittest,sys
from pathlib import Path
from unittest.mock import patch
from . import core,operation_watch,diagnostics
from .capture31 import capture
class Tests(unittest.TestCase):
 def setUp(self):
    self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);p=Path(self.t.name).resolve()
    self.root=p/'state';self.root.mkdir();self.src=p/'spool';self.src.mkdir()
    self.log=self.src/'command.log';self.log.touch();self.marker=self.src/'command.done.json'
    self.j='a'*32;self.req={'sources':[str(self.log)],'completion':str(self.marker),'privacy':'private'}
    self.patch=patch.object(core,'ROOT',self.root);self.patch.start();self.addCleanup(self.patch.stop)
    core.atomic(self.root/'settings.json',{'sources':[{'path':str(self.src),'export':True}]})
 def execute(self,code='print("ok")',**kw):
    return capture(self.log,self.marker,[sys.executable,'-u','-c',code],**kw)
 def prepare(self):
    self.assertTrue(operation_watch.check_marker(self.j,self.req).get('ready'))
    return core.snapshot(self.j,self.req)
 def test_complete(self):
    r=self.execute();m=self.prepare();operation_watch.verify_snapshot(self.j,self.req,m)
    result=core.load(core.jobdir(self.j)/'completion.json')
    self.assertTrue(result['capture_verified']);self.assertEqual(result['log_sha256'],r['log_sha256'])
 def test_nonzero_and_tail(self):
    self.execute("import sys;sys.stdout.buffer.write(b'x'*650000+b'\\nWARNING tail\\nERROR last\\n');sys.exit(7)")
    m=self.prepare();operation_watch.verify_snapshot(self.j,self.req,m)
    d=diagnostics.scan_snapshot(self.j);self.assertEqual((d['warnings'],d['errors']),(1,1))
    op=core.load(core.jobdir(self.j)/'completion.json')
    self.assertEqual(op['exit_code'],7);self.assertTrue(op['capture_verified'])
    self.assertIn('operation',diagnostics.compact({'state':'FAILED','operation':op,'diagnostics':d}))
 def test_tampered_log(self):
    self.execute();raw=self.log.read_bytes();self.log.write_bytes(bytes([raw[0]^1])+raw[1:])
    m=self.prepare()
    with self.assertRaises(core.InputError):operation_watch.verify_snapshot(self.j,self.req,m)
 def test_truncated(self):
    self.execute("print('x'*100000)",max_bytes=100)
    m=self.prepare();operation_watch.verify_snapshot(self.j,self.req,m)
    op=core.load(core.jobdir(self.j)/'completion.json')
    self.assertTrue(op['capture_verified']);self.assertFalse(op['capture_complete']);self.assertEqual(op['exit_code'],125)
 def test_legacy(self):
    core.atomic(self.marker,{'done':True,'exit_code':0})
    self.assertFalse(operation_watch.check_marker(self.j,self.req)['capture_verified'])
 def test_cancel_before_launch(self):
    r=self.execute('raise SystemExit("must not run")',cancel_requested=lambda:True)
    self.assertEqual(r['reason'],'cancelled');self.assertEqual(r['captured_bytes'],0)
    self.assertIsNone(r['child_exit_code'])
 def test_active_cancel(self):
    import time
    start=time.monotonic()
    r=self.execute('import time;print("started",flush=True);time.sleep(30)',cancel_requested=lambda:time.monotonic()-start>1)
    self.assertEqual(r['reason'],'cancelled');self.assertEqual(r['exit_code'],130)
    self.assertIsNotNone(r['child_exit_code']);self.assertIn(b'started',self.log.read_bytes())
 def test_invalid(self):
    r=self.execute();core.atomic(self.marker,{**r,'capture_complete':False,'exit_code':0})
    self.assertTrue(operation_watch.check_marker(self.j,self.req)['invalid'])
if __name__=='__main__':unittest.main()
