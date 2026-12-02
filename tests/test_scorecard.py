import os, json, tempfile, unittest, copy
from proofloop import evidence
from proofloop.plus import scorecard as SC, common
from tests import seeded_security as SS
from tests.test_guardadd import mk


class TestScorecard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = mk(SS.REPOS["shopapi"]); cls.before = common.tree_hash(cls.src)
        cls.data = tempfile.mkdtemp(); cls.out = SC.analyze(cls.src, cls.data, mutation_cap=12)
        cls.key = evidence.load_key(cls.data)

    def test_signed_report_verifies_and_original_untouched(self):
        r = self.out["report"]
        v = SC.verify_report(self.key, r, self.src)
        print("\nCP6 sample report: bugs=%d guardrails_added=%d open=%d verdict=%s mutation=%s not_checked=%d" % (
            r["bug_count"], len(r["guardrails"]["added"]), len(r["guardrails"]["open"]), r["loop"]["verdict"], r["evals"]["mutation"], len(r["not_checked"])))
        print("CP6 verify:", v)
        self.assertTrue(v["valid"]); self.assertEqual(common.tree_hash(self.src), self.before)
        self.assertGreater(r["bug_count"], 5); self.assertTrue(r["not_checked"])

    def test_tamper_detected(self):
        r = copy.deepcopy(self.out["report"]); r["bug_count"] = 0
        v = SC.verify_report(self.key, r, self.src); print("CP6 tamper(bug_count=0):", v)
        self.assertFalse(v["signature_ok"]); self.assertFalse(v["valid"])
        r2 = copy.deepcopy(self.out["report"]); r2["loop"]["verdict"] = "CLEAN"
        self.assertFalse(SC.verify_report(self.key, r2)["valid"])
        r3 = copy.deepcopy(self.out["report"]); r3["guardrails"]["open"] = []
        self.assertFalse(SC.verify_report(self.key, r3)["valid"])
        wrong = tempfile.mkdtemp(); self.assertFalse(SC.verify_report(evidence.load_key(wrong), self.out["report"])["valid"])

    def test_changed_commit_invalidates_old_report(self):
        src2 = mk(SS.REPOS["shopapi"]); out = SC.analyze(src2, self.data, fix=False, mutation_cap=4)
        key = evidence.load_key(self.data)
        self.assertTrue(SC.verify_report(key, out["report"], src2)["valid"])
        open(src2 + "/shop/cart.py", "a").write("\n# new commit\n")
        v = SC.verify_report(key, out["report"], src2); print("CP6 changed commit:", v)
        self.assertTrue(v["signature_ok"]); self.assertFalse(v["commit_match"]); self.assertFalse(v["valid"])

    def test_no_secrets_or_file_contents_in_report(self):
        blob = json.dumps(self.out["report"])
        for s in (SS._K, "hunter2hunter2", "live_abcdef123456789", "def total", "price"):
            self.assertNotIn(s, blob)

    def test_git_head_bound_when_repo(self):
        from proofloop import checks
        d = mk({"a.py": "x = 1\n"})
        checks.git(d, "init", "-q"); checks.git(d, "-c", "user.name=t", "-c", "user.email=t@t", "add", "-A"); checks.git(d, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "m")
        c = SC.commit_id(d); self.assertEqual(len(c["git_head"]), 40)


if __name__ == "__main__":
    unittest.main()
