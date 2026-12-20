import unittest
from unittest.mock import patch
from hybrid_pqc import plan,probe
class HybridTests(unittest.TestCase):
    def test_blocked(self):
        for local,peer in [(False,False),(True,False),(False,True)]:
            p=plan(local,peer)
            self.assertEqual(p["status"],"blocked")
            self.assertIsNone(p["candidate_openssl_conf"])
    def test_candidate(self):
        p=plan(True,True)
        self.assertIn("X25519MLKEM768",p["candidate_openssl_conf"])
        self.assertFalse(p["applied"])
    @patch("hybrid_pqc.subprocess.run",side_effect=FileNotFoundError)
    def test_missing_openssl(self,mock):
        self.assertFalse(probe())
