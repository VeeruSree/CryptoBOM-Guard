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

    def test_cli_separates_real_evidence_and_scan_errors(self):
        import json
        import subprocess
        import sys

        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            source = root / "source"
            source.mkdir()
            good = source / "valid.py"
            good.write_text("rsa.generate_private_key(key_size=3072)\n")
            broken = source / "broken.py"
            broken.write_text("def broken(:\n")
            binary = root / "fixture.bin"
            binary.write_bytes(b"prefix" + bytes.fromhex(OIDS["SHA-256"]))
            missing = root / "missing.bin"
            report = root / "report.json"
            report.write_text(json.dumps({"findings": []}))
            out = root / "out"
            script = Path(__file__).with_name("supplementary.py").resolve()

            subprocess.run([sys.executable, str(script), "--report", str(report),
                            "--out", str(out), "--source-root", str(source),
                            "--binary", str(binary), "--binary", str(missing)],
                           check=True)
            result = json.loads((out / "supplementary.json").read_text())
            self.assertEqual(result["source_evidence"],
                             [{"line": 1, "bits": 3072, "kind": "literal key-size candidate",
                               "file": str(good)}])
            self.assertEqual(result["binary_evidence"],
                             [{"algorithm": "SHA-256", "offset": 6, "kind": "DER OID indicator",
                               "file": str(binary)}])
            self.assertEqual({e["file"] for e in result["scan_errors"]},
                             {str(broken), str(missing)})
            self.assertTrue(all(e["error"] for e in result["scan_errors"]))
            self.assertEqual(result["oid_indicators"][0]["algorithm"], "RSA")

    def test_tracking_distinguishes_locations_and_evidence_layers(self):
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "state.db"
            first = {"file": "a.py", "algorithm": "MD5", "line": 1, "layer": "source"}
            rows = [first, {**first, "line": 2}, {**first, "layer": "binary"}, first]
            initial = track(db, rows)
            self.assertEqual(len(initial), 3)
            self.assertEqual(len({r["id"] for r in initial}), 3)
            self.assertTrue(all(r["status"] == "open" for r in initial))
            self.assertEqual(track(db, list(reversed(rows))), initial)
            self.assertEqual(track(db, []), initial)
