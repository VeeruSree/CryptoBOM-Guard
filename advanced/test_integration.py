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
