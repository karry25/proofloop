import os, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestHeadlineCountsAllFlags(unittest.TestCase):
    """Bug: the result headline said "0 things to look at (3 security flags)" and the tile said "Issues found 0"
    while 3 flags were listed. The headline must count bugs + security flags, and each kind has its own tile."""
    def src(self, *p): return open(os.path.join(ROOT, *p), encoding="utf-8").read()

    def test_source_headline_totals_bugs_and_flags(self):
        s = self.src("ui_react", "src", "main.jsx")
        self.assertIn("${n + g} thing${n + g === 1", s)
        self.assertIn('label="Bugs found"', s); self.assertIn('label="Security flags"', s)
        self.assertNotIn('label="Issues found"', s)

    def test_shipped_bundle_is_rebuilt_from_that_source(self):
        b = self.src("proofloop", "ui", "app.js")
        self.assertIn("Security flags", b); self.assertIn("Bugs found", b); self.assertNotIn("Issues found", b)


if __name__ == "__main__":
    unittest.main()
