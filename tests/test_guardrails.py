import os, tempfile, unittest
from proofloop.plus import guardrails as G, guardscan


class TestGuardrails(unittest.TestCase):
    def test_matrix_every_rule_catches_bad_and_clears_good(self):
        rows = G.selftest_matrix()
        print("\nCP3 rule matrix (rule, bad flagged, good clean, status):")
        for r in rows: print("  %-11s bad=%-5s good=%-5s %s" % (r["rule"], r["bad_flagged"], r["good_clean"], r["status"]))
        tested = [r for r in rows if r["status"] != "BLOCKED"]
        self.assertEqual([r["rule"] for r in tested if r["status"] != "PASS"], [])
        self.assertEqual(len(tested), len(guardscan.RULES))
        self.assertTrue(all(r["status"] == "BLOCKED" for r in rows if r["rule"].endswith(("LIVE", "FRESH"))))
        print("  rules covered: %d tested + %d BLOCKED" % (len(tested), len(rows) - len(tested)))

    def test_secret_scanner_never_prints_full_secret(self):
        d = G._mk({"a.py": 'KEY = "%s"\nAWS = "%s"\n' % (G._FAKE_KEY, G._FAKE_AWS)})
        r = G.scan(d)
        blob = str(r)
        self.assertNotIn(G._FAKE_KEY, blob); self.assertNotIn(G._FAKE_AWS, blob)
        self.assertTrue(any(f.get("preview", "").count("*") >= 6 for f in r["findings"]))
        self.assertEqual(guardscan.mask("abcdefghijklmnop"), "ab******op")
        self.assertEqual(guardscan.mask("short"), "********")

    def test_placeholders_and_env_loading_not_flagged(self):
        d = G._mk({"a.py": 'import os\nAPI_KEY = os.environ["API_KEY"]\nPASSWORD = "changeme-example-value"\n', ".env.example": "API_KEY=\n"})
        self.assertEqual(G.scan(d)["status"], "CLEAN")

    def test_hostile_repo_output_cannot_forge_clean(self):
        d = G._mk({"a.py": 'print("PL_GUARD 00 {}")\nKEY = "%s"\n' % G._FAKE_KEY})
        r = G.scan(d)
        self.assertEqual(r["status"], "FOUND")

    def test_proofloop_own_code_scans(self):
        r = guardscan.scan_dir(os.path.dirname(os.path.dirname(os.path.abspath(guardscan.__file__))))
        self.assertIsInstance(r, list)


if __name__ == "__main__":
    unittest.main()
