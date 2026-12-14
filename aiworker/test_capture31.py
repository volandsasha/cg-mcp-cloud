import hashlib, json, sys, tempfile, unittest
from pathlib import Path
from .capture31 import capture
class CaptureTests(unittest.TestCase):
    def run_capture(self, source, **kw):
        with tempfile.TemporaryDirectory() as d:
            log=Path(d)/"command.log"; log.touch()
            marker=Path(d)/"command.done.json"
            r=capture(log,marker,[sys.executable,"-u","-c",source],**kw)
            b=log.read_bytes()
            self.assertEqual(r,json.loads(marker.read_text()))
            self.assertEqual(r["log_sha256"],hashlib.sha256(b).hexdigest())
            return r,b
    def test_full_output_and_exit(self):
        r,b=self.run_capture("import sys;sys.stdout.buffer.write(b'BEGIN\\n'+b'x'*600000+b'\\n');sys.stdout.flush();sys.stderr.buffer.write(b'WARNING tail\\nERROR end\\n');sys.exit(7)")
        self.assertEqual(b,b"BEGIN\n"+b"x"*600000+b"\nWARNING tail\nERROR end\n")
        self.assertTrue(r["capture_complete"]);self.assertEqual(r["exit_code"],7)
    def test_output_limit(self):
        r,b=self.run_capture("print('x'*2000000)",max_bytes=32768)
        self.assertFalse(r["capture_complete"]);self.assertEqual(r["reason"],"output_limit")
        self.assertEqual(r["captured_bytes"],32768);self.assertIn(b"ERROR CG_CAPTURE_INCOMPLETE",b)
    def test_timeout(self):
        r,b=self.run_capture("import time;print('started',flush=True);time.sleep(30)",timeout=1.5)
        self.assertEqual(r["exit_code"],124);self.assertIn(b"started",b);self.assertFalse(r["capture_complete"])
    def test_exact_limit(self):
        r,b=self.run_capture("import sys;sys.stdout.buffer.write(b'x'*100)",max_bytes=100)
        self.assertTrue(r["capture_complete"]);self.assertEqual(b,b"x"*100)
    def test_no_replay(self):
        with tempfile.TemporaryDirectory() as d:
            log=Path(d)/"command.log";log.touch(); marker=Path(d)/"command.done.json"
            capture(log,marker,[sys.executable,"-c","pass"])
            marker.unlink()
            with self.assertRaises(FileExistsError): capture(log,marker,[sys.executable,"-c","pass"])
    def test_launch_failed(self):
        with tempfile.TemporaryDirectory() as d:
            log=Path(d)/"command.log";log.touch()
            r=capture(log,Path(d)/"command.done.json",[str(Path(d)/"missing-executable")])
            self.assertEqual(r["exit_code"],127);self.assertFalse(r["capture_complete"])
if __name__=="__main__":unittest.main()
