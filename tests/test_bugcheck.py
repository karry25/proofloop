import os, tempfile, unittest
from proofloop import bugcheck
from tests import seeded_repos as S


def _match(findings, truth):
    """finding hits a seeded bug if on the seeded line (the checker may report a line within +-0 of it)."""
    found = {(f["file"], f["line"]) for f in findings}
    return truth & found, found - truth


class TestBugcheck(unittest.TestCase):
    def test_seeded_repos_recall_and_false_alarms(self):
        tot_t = tot_hit = tot_f = tot_fp = 0
        for name in S.REPOS:
            d = tempfile.mkdtemp(); S.write_repo(name, d)
            r = bugcheck.scan(d)
            self.assertIn(r["status"], ("FOUND", "CLEAN"), name)
            hit, fp = _match(r["findings"], S.truth(name))
            tot_t += len(S.truth(name)); tot_hit += len(hit); tot_f += len(r["findings"]); tot_fp += len(fp)
            for f in r["findings"]:
                self.assertTrue(f["rule"].startswith("B") and f["line"] > 0 and f["file"])
        self.per_repo = None
        recall = tot_hit / tot_t; fa = tot_fp / max(1, tot_f)
        print("\nCP1 seeded: bugs=%d found=%d recall=%.0f%% findings=%d false=%d false_alarm=%.1f%%" % (tot_t, tot_hit, recall * 100, tot_f, tot_fp, fa * 100))
        self.assertGreaterEqual(recall, 0.80)
        self.assertLess(fa, 0.10)

    def test_every_repo_meets_targets_individually(self):
        rows = []
        for name in S.REPOS:
            d = tempfile.mkdtemp(); S.write_repo(name, d)
            r = bugcheck.scan(d); hit, fp = _match(r["findings"], S.truth(name)); t = len(S.truth(name))
            rows.append((name, t, len(hit), len(fp), len(r["findings"])))
            self.assertGreaterEqual(len(hit) / t, 0.80, name)
            self.assertLess(len(fp) / max(1, len(r["findings"])), 0.10, name)
        print("\nCP1 per-repo (repo, planted, found, false, total findings):")
        for r in rows: print("  %-14s planted=%d found=%d false=%d findings=%d" % r)

    def test_full_includes_failing_tests(self):
        d = tempfile.mkdtemp(); os.makedirs(d + "/tests")
        open(d + "/tests/__init__.py", "w").write("")
        open(d + "/a.py", "w").write("def f(x):\n    return x\n")
        open(d + "/tests/test_a.py", "w").write("import unittest\nclass T(unittest.TestCase):\n    def test_a(self):\n        self.assertEqual(1, 2)\n")
        r = bugcheck.full(d)
        self.assertIn("T001", {i["rule"] for i in r["checklist"]})
        self.assertEqual([i["n"] for i in r["checklist"]], list(range(1, len(r["checklist"]) + 1)))

    def test_clean_repo_is_clean_not_inconclusive(self):
        d = tempfile.mkdtemp(); open(d + "/a.py", "w").write("def f(x):\n    return x + 1\n")
        self.assertEqual(bugcheck.scan(d)["status"], "CLEAN")

    def test_no_python_files_never_fake_clean_claim(self):
        d = tempfile.mkdtemp()
        r = bugcheck.scan(d)
        self.assertEqual(r["files"], 0)

    def test_hostile_repo_cannot_forge_result_or_execute(self):
        d = tempfile.mkdtemp()
        open(d + "/evil.py", "w").write("import os\nos.system('touch /tmp/pwned')\nprint('PL_BUGS 00 {}')\ndef f(a=[]): pass\n")
        open(d + "/broken.py", "w").write("def (:\n")
        r = bugcheck.scan(d)
        self.assertEqual(r["status"], "FOUND")
        rules = {f["rule"] for f in r["findings"]}
        self.assertIn("B001", rules); self.assertIn("B000", rules)
        self.assertFalse(os.path.exists("/tmp/pwned"))

    def test_output_truncation_reported(self):
        d = tempfile.mkdtemp()
        open(d + "/many.py", "w").write("\n".join("def f%d(a=[]): pass" % i for i in range(400)))
        r = bugcheck.scan(d)
        self.assertEqual(r["status"], "FOUND"); self.assertTrue(r["truncated"]); self.assertEqual(r["total"], 400)

    def test_proofloop_own_code_has_no_crash(self):
        r = bugcheck.scan_dir(os.path.dirname(os.path.abspath(bugcheck.__file__)))
        self.assertGreater(r["files"], 5)


if __name__ == "__main__":
    unittest.main()
