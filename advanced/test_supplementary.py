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

    def test_patch_applies_and_runs(self):
        import subprocess
        import hashlib
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            source="import hashlib\ndef digest(data):\n    return hashlib.md5(data).hexdigest()  # cryptobom: demo-integrity\n"
            (p/"demo.py").write_text(source)
            patch=migration_patch(source)
            subprocess.run(["git","apply","--check","-"],input=patch,text=True,cwd=d,check=True)
            subprocess.run(["git","apply","-"],input=patch,text=True,cwd=d,check=True)
            result=subprocess.check_output(["python3","-c","import demo; print(demo.digest(b'fixture'))"],cwd=d,text=True).strip()
            self.assertEqual(result,hashlib.sha256(b"fixture").hexdigest())
