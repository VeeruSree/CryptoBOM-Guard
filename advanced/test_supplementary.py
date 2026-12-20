import unittest
import tempfile
from pathlib import Path
from supplementary import *
class SupplementaryTests(unittest.TestCase):
    def test_oid(self):
        self.assertEqual(binary_indicators(bytes.fromhex(OIDS["RSA"]))[0]["algorithm"],"RSA")
        self.assertEqual(binary_indicators(b"none"),[])
    def test_keys(self):
        self.assertEqual(key_sizes("rsa.generate_private_key(key_size=2048)")[0]["bits"],2048)
        self.assertEqual(key_sizes("rsa.generate_private_key(key_size=n)"),[])
    def test_graph(self):
        self.assertEqual(dependency_closure({"a":["b"],"b":["c"],"c":["a"]})["a"],["b","c"])
    def test_patch(self):
        self.assertIn("+    return hashlib.sha256",migration_patch("def f(data):\n    return hashlib.md5(data).hexdigest()  # cryptobom: demo-integrity\n"))
        self.assertEqual(migration_patch("hashlib.md5(data)"),"")
    def test_persistence(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"state.db";r=[{"file":"a","algorithm":"MD5"}]
            self.assertEqual(track(p,r),track(p,r))
            self.assertEqual(len(track(p,[])),1)
