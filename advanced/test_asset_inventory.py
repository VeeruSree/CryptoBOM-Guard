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

    def test_exact_paths_do_not_share_ownership(self):
        report = {"findings": [{"file": "app/service.py"}, {"file": "vendor/service.py"}]}
        inventory = {"app/service.py": {"owner": "app-team", "tier": "0"}}
        result = enrich(report, inventory)
        self.assertEqual(result["findings"][0]["owner"], "app-team")
        self.assertEqual(result["findings"][1]["owner"], "unassigned")
        self.assertEqual(result["findings"][1]["tier"], "unknown")
        self.assertEqual(result["unassigned"], 1)

    def test_empty_report_and_input_preservation(self):
        self.assertEqual(enrich({"findings": []}, {}), {"findings": [], "unassigned": 0})
        report = {"findings": [{"file": "a", "algorithm": "SHA1"}]}
        result = enrich(report, {"a": {"tier": "2"}})
        self.assertEqual(result["findings"][0]["algorithm"], "SHA1")
        self.assertEqual(result["findings"][0]["owner"], "unassigned")
        self.assertEqual(result["findings"][0]["tier"], "2")
        self.assertEqual(report, {"findings": [{"file": "a", "algorithm": "SHA1"}]})
