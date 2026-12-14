import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from .central_memory import query

class CentralMemoryTests(unittest.TestCase):
    def test_invalid_queries(self):
        for args in [('',), ('x', 0), ('x', 25), ('x', True), ('x', 12, 1)]:
            self.assertEqual(query('.', *args)['state'], 'NEEDS_INFO')

    def test_unconfigured_never_calls_network(self):
        with tempfile.TemporaryDirectory() as root, patch('urllib.request.build_opener') as opener:
            self.assertEqual(query(root, 'test')['state'], 'UNAVAILABLE')
            opener.assert_not_called()

    def test_reject_unapproved_endpoints(self):
        with tempfile.TemporaryDirectory() as root, patch('urllib.request.build_opener') as opener:
            p = Path(root) / 'central-memory.json'
            for url in ('http://example.invalid/memory/query', 'https://example.invalid/memory/query', 'https://127.0.0.1/memory/query', 'https://mcp.example.invalid/other'):
                p.write_text(json.dumps({'url': url}), encoding='utf-8')
                self.assertEqual(query(root, 'test')['state'], 'UNAVAILABLE')
            opener.assert_not_called()

if __name__ == '__main__':
    unittest.main()
