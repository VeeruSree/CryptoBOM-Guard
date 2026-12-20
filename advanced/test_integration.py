import unittest
from integration import combine,cbom,regressions,proposals
class Tests(unittest.TestCase):
    def test_merge(self):
        r=combine([dict(layer="source",asset="a.py",line=1,algorithm="SHA-1",risk=90)],[dict(file="demo/a.py",line=1,algorithm="SHA1")],[],[{"handshake":"client_hello"}])
        self.assertEqual(len(r["findings"]),1)
        self.assertEqual(len(r["findings"][0]["sources"]),2)
        self.assertEqual(len(cbom(r)["components"]),1)
        self.assertEqual(len(proposals(r)),1)
        self.assertEqual(len(regressions({"findings":[]},r)),1)
        self.assertEqual(regressions(r,r),[])
    def test_binary(self):
        r=combine([],[],[dict(file="x",symbol="EVP_md5")],[])
        self.assertEqual(r["findings"][0]["algorithm"],"MD5")
