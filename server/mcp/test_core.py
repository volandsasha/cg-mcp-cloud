import unittest
from datetime import datetime
import tools_core as t

class CoreTests(unittest.TestCase):
    def test_status(self):
        result = t.server_status()
        self.assertEqual(result['status'], 'ok')
        self.assertIsNotNone(datetime.fromisoformat(result['utc']).tzinfo)
    def test_echo(self):
        self.assertEqual(t.echo_message('Привет, MCP!'), 'Привет, MCP!')
    def test_echo_limits(self):
        self.assertEqual(t.echo_message('x'*512), 'x'*512)
        with self.assertRaises(ValueError): t.echo_message('x'*513)
        with self.assertRaises(ValueError): t.echo_message(123)
    def test_add(self):
        self.assertEqual(t.add_numbers(17,25),42)
        self.assertEqual(t.add_numbers(-10, 3),-7)
    def test_add_limits(self):
        for args in [(True,1),(1.5,2),(1000001,0)]:
            with self.assertRaises(ValueError): t.add_numbers(*args)

if __name__ == '__main__': unittest.main()
