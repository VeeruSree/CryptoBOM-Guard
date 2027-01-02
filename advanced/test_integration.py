import unittest
from integration import combine,cbom,regressions,proposals
class Tests(unittest.TestCase):
    def test_merge(self):
        r=combine([dict(layer="source",asset="a.py",line=1,algorithm="SHA-1",risk=90)],[dict(file="demo/a.py",line=1,algorithm="SHA1")],[],[{"handshake":"client_hello"}])
        self.assertEqual(len(r["findings"]),1)
        self.assertEqual(len(r["findings"][0]["sources"]),2)
        self.assertEqual(len(cbom(r)["components"]),2)
        self.assertEqual(len(proposals(r)),1)
        self.assertEqual(len(regressions({"findings":[]},r)),1)
        self.assertEqual(regressions(r,r),[])
    def test_binary(self):
        r=combine([],[],[dict(file="x",symbol="EVP_md5")],[])
        self.assertEqual(r["findings"][0]["algorithm"],"MD5")

    def test_dependencies(self):
        r=combine([dict(layer="source",asset="a.py",line=1,algorithm="MD5",risk=95),dict(layer="source",asset="a.py",line=2,algorithm="SHA-1",risk=90),dict(layer="source",asset="b.py",line=1,algorithm="MD5",risk=95)],[],[],[])
        b=cbom(r)
        refs={c["bom-ref"] for c in b["components"]}
        self.assertEqual(len(refs),5)
        self.assertEqual({d["ref"] for d in b["dependencies"]},refs)
        self.assertTrue(all(set(d["dependsOn"])<=refs for d in b["dependencies"]))
        self.assertEqual(sorted(len(d["dependsOn"]) for d in b["dependencies"]),[0,0,0,1,2])
        self.assertEqual(b,cbom(r))

    def test_regression_counts_threshold_and_layer_isolation(self):
        def row(layer, line, risk):
            return dict(layer=layer, asset="shared", line=line, algorithm="MD5", risk=risk)
        base = combine([row("source", 1, 80), row("source", 2, 79)], [], [], [])
        current = combine([row("source", 1, 80), row("source", 2, 80),
                           row("binary", 1, 90)], [], [], [])
        self.assertCountEqual(regressions(base, current),
                              [("source", "shared", "MD5"), ("binary", "shared", "MD5")])
        self.assertEqual(regressions(current, base), [])
        self.assertEqual(regressions(base, base), [])

    def test_regression_deduplicates_evidence(self):
        finding = dict(layer="source", asset="a.py", line=1, algorithm="SHA-1", risk=80)
        base = combine([finding], [], [], [])
        current = combine([finding], [dict(file="demo/a.py", line=1, algorithm="SHA1")], [], [])
        self.assertEqual(len(current["findings"]), 1)
        self.assertEqual(current["findings"][0]["risk"], 90)
        self.assertEqual(regressions(base, current), [])
