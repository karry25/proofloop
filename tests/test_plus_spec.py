import os, tempfile, unittest
from proofloop.plus import spec, reflib

APP = """def add(a, b):\n    return a - b\n\ndef half(n):\n    if n < 0:\n        raise ValueError('neg')\n    return n / 2\n\ndef greet(name):\n    return 'hi ' + name\n"""
MD = """# Checkpoints
- `add(2, 3)` returns `5`
- `half(-1)` raises `ValueError`
- `half(4) == 2.0`
- `greet('a')` returns `'hello a'`
- `export_csv()` is implemented
- The app sends a monthly invoice reminder email
"""

class T(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(); open(os.path.join(self.d, "app.py"), "w").write(APP)
    def test_parse(self):
        cps = spec.parse(MD)
        self.assertEqual(len(cps), 6)
        self.assertEqual([c["check"]["kind"] if c["check"] else None for c in cps], ["call", "raises", "call", "call", "exists", None])
    def test_statuses_and_repair(self):
        r = spec.check_and_fix(self.d, MD)
        by = {x["id"]: x for x in r["rows"]}
        self.assertEqual(by["S01"]["before"], "MISMATCH"); self.assertEqual(by["S01"]["after"], "MATCH")
        self.assertEqual(by["S02"]["before"], "MATCH"); self.assertEqual(by["S03"]["after"], "MATCH")
        self.assertEqual(by["S04"]["after"], "MISMATCH")          # string literal edit is out of scope: honest, not faked
        self.assertEqual(by["S05"]["after"], "NOT_FOUND")
        self.assertEqual(by["S06"]["after"], "NOT_FOUND")          # keyword heuristic, labelled
        self.assertTrue(r["original_unchanged"])
        self.assertIn("a - b", open(os.path.join(self.d, "app.py")).read())   # original not edited
        self.assertIn("a + b", open(os.path.join(r["work"], "app.py")).read())
    def test_no_fix_mode(self):
        r = spec.check_and_fix(self.d, MD, fix=False)
        self.assertEqual({x["id"]: x["after"] for x in r["rows"]}["S01"], "MISMATCH")
    def test_reflib(self):
        self.assertEqual(reflib.verify_library(), [])
        for r in reflib.RULES: self.assertTrue(r["refs"])
        f = reflib.check_source("import pickle\nx=pickle.loads(b)\n")
        self.assertEqual(f, [("RL-INT-PICKLE", 2)])
if __name__ == "__main__": unittest.main()

class T2(unittest.TestCase):
    def test_scan_and_emit(self):
        d = tempfile.mkdtemp(); open(os.path.join(d, "a.py"), "w").write("import subprocess\nsubprocess.run('x', shell=True)\n")
        f = reflib.scan_project(d)
        self.assertEqual(f[0]["rule"], "RL-INJ-SHELL"); self.assertTrue(f[0]["sources"][0]["url"].startswith("https://"))
        e = tempfile.mkdtemp(); self.assertEqual(reflib.emit_evals(d, e), len(reflib.RULES))
    def test_cli(self):
        from proofloop.plus import __main__ as M
        d = tempfile.mkdtemp(); open(os.path.join(d, "app.py"), "w").write(APP); m = os.path.join(d, "cp.md"); open(m, "w").write(MD)
        self.assertEqual(M.main(["spec", d, m]), 0); self.assertEqual(M.main(["refscan", d]), 0)

class T3(unittest.TestCase):
    def test_gold_numbers_are_real(self):
        from proofloop.plus import specgold as G
        a = G.measure(cases=G.CASES); b = G.measure(cases=G.HELDOUT)
        self.assertGreaterEqual(a["correct"], 43); self.assertGreaterEqual(b["correct"], 18)
        self.assertEqual(a["total"], 45); self.assertEqual(b["total"], 23)
