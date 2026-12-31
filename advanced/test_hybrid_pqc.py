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

    def test_probe_requires_exact_group_and_successful_exit(self):
        from subprocess import CompletedProcess
        cases = [(0, "X25519 X25519MLKEM768\n", True),
                 (0, "X25519MLKEM768_TEST", False),
                 (0, "", False),
                 (1, "X25519MLKEM768", False)]
        for code, stdout, expected in cases:
            with self.subTest(code=code, stdout=stdout):
                with patch("hybrid_pqc.subprocess.run",
                           return_value=CompletedProcess([], code, stdout, "")) as run:
                    self.assertEqual(probe(), expected)
                    self.assertEqual(run.call_args.kwargs["timeout"], 10)

    def test_probe_timeout_fails_closed(self):
        from subprocess import TimeoutExpired
        with patch("hybrid_pqc.subprocess.run",
                   side_effect=TimeoutExpired("openssl", 10)):
            self.assertFalse(probe())
            self.assertEqual(plan(probe(), True)["status"], "blocked")
