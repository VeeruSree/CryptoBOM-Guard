import unittest
from asset_inventory import enrich
class InventoryTests(unittest.TestCase):
    def test_explicit_and_unknown(self):
        r=enrich({"findings":[{"file":"a"},{"file":"b"}]},{"a":{"owner":"demo-team","tier":"0"}})
        self.assertEqual(r["findings"][0]["tier"],"0")
        self.assertEqual(r["findings"][1]["owner"],"unassigned")
        self.assertEqual(r["unassigned"],1)
    def test_invalid(self):
        with self.assertRaises(ValueError):
            enrich({"findings":[{"file":"a"}]},{"a":{"tier":"invalid"}})
