import unittest
from quantum_risk import assess
class RiskTests(unittest.TestCase):
    def test_retention(self):
        r={"algorithm":"RSA","risk":65}
        self.assertGreater(assess(r,{"retention_years":15,"sensitivity":"restricted"})["quantum_priority"],assess(r,{"retention_years":1,"sensitivity":"public"})["quantum_priority"])
    def test_unknown(self):
        self.assertIsNone(assess({"algorithm":"RSA","risk":65})["quantum_priority"])
        self.assertIsNone(assess({"algorithm":"AES","risk":0},{"retention_years":1,"sensitivity":"public"})["quantum_priority"])
    def test_classical(self):
        r=assess({"algorithm":"MD5","risk":95},{"retention_years":1,"sensitivity":"internal"})
        self.assertEqual(r["classical_risk"],95)
    def test_invalid(self):
        with self.assertRaises(ValueError): assess({"algorithm":"RSA"},{"retention_years":-1})

    def test_priority_cap_and_zero_exposure(self):
        row = {"algorithm": "rsa-2048", "risk": 65}
        for years, sensitivity, expected in [
            (0, "public", 70),
            (5, "confidential", 87),
            (10, "restricted", 100),
            (100, "restricted", 100),
        ]:
            with self.subTest(years=years, sensitivity=sensitivity):
                result = assess(row, {"retention_years": years, "sensitivity": sensitivity})
                self.assertEqual(result["quantum_priority"], expected)
                self.assertEqual(result["status"], "estimated")
                self.assertTrue(result["quantum_vulnerable_public_key"])
                self.assertEqual(result["classical_risk"], 65)

    def test_missing_context_never_becomes_an_estimate(self):
        row = {"algorithm": "ECDSA", "risk": 65}
        for context in [
            {"retention_years": 5},
            {"sensitivity": "restricted"},
            {"retention_years": 0, "sensitivity": "unknown"},
        ]:
            with self.subTest(context=context):
                result = assess(row, context)
                self.assertIsNone(result["quantum_priority"])
                self.assertEqual(result["status"], "review_required")
                self.assertTrue(result["quantum_vulnerable_public_key"])

    def test_invalid_context_boundaries(self):
        row = {"algorithm": "RSA", "risk": 65}
        for invalid in (True, False, "5", float("nan"), float("inf"), -0.01):
            with self.subTest(retention_years=invalid):
                with self.assertRaises(ValueError):
                    assess(row, {"retention_years": invalid, "sensitivity": "public"})
        with self.assertRaises(ValueError):
            assess(row, {"retention_years": 5, "sensitivity": "secret"})

    def test_non_public_key_priority_preserves_classical_risk(self):
        for algorithm in ("AES-256-GCM", "MD5", "SHA-1"):
            with self.subTest(algorithm=algorithm):
                result = assess({"algorithm": algorithm, "risk": 90},
                                {"retention_years": 100, "sensitivity": "restricted"})
                self.assertEqual(result["quantum_priority"], 0)
                self.assertEqual(result["classical_risk"], 90)
                self.assertFalse(result["quantum_vulnerable_public_key"])
                self.assertEqual(result["status"], "estimated")
