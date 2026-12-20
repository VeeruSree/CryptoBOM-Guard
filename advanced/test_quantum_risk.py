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
