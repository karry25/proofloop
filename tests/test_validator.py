import copy, tempfile, unittest, os
from proofloop import validator, evidence
from proofloop.plus import scorecard as SC
from tests import seeded_security as SS
from tests.test_guardadd import mk


class TestValidator(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = mk(SS.REPOS["shopapi"]); cls.data = tempfile.mkdtemp()
        cls.out = SC.analyze(cls.src, cls.data, fix=False, mutation_cap=4); cls.key = evidence.load_key(cls.data)

    def test_honest_report_validated(self):
        v = validator.validate(self.out["report"], self.src, self.key)
        self.assertEqual(v["verdict"], "VALIDATED", v); self.assertEqual(self.out["validation"]["verdict"], "VALIDATED")

    def _resign(self, r):
        return evidence.sign(self.key, {k: v for k, v in r.items() if k != "sig"})

    def test_tamper_and_lies_rejected(self):
        r = copy.deepcopy(self.out["report"]); r["bug_count"] = 0
        self.assertEqual(validator.validate(r, self.src, self.key)["verdict"], "REJECTED")       # bad signature
        r = copy.deepcopy(self.out["report"]); r["bug_count"] = 0
        v = validator.validate(self._resign(r), self.src, self.key)                                  # validly signed but inconsistent
        self.assertEqual(v["verdict"], "REJECTED"); self.assertEqual([c["id"] for c in v["checks"] if c["result"] == "FAIL"], ["V4"])
        r = copy.deepcopy(self.out["report"]); r["bugs_found"][0]["file"] = "../../etc/passwd"
        v = validator.validate(self._resign(r), self.src, self.key); self.assertIn("V3", [c["id"] for c in v["checks"] if c["result"] == "FAIL"])
        r = copy.deepcopy(self.out["report"]); r["loop"]["verdict"] = "CLEAN"; r["loop"]["after_total"] = 3
        v = validator.validate(self._resign(r), self.src, self.key); self.assertIn("V5", [c["id"] for c in v["checks"] if c["result"] == "FAIL"])

    def test_changed_project_rejected(self):
        d = mk(SS.REPOS["shopapi"]); out = SC.analyze(d, self.data, fix=False, mutation_cap=2)
        open(os.path.join(d, "shop/cart.py"), "a").write("\n# changed\n")
        v = validator.validate(out["report"], d, self.key); self.assertIn("V2", [c["id"] for c in v["checks"] if c["result"] == "FAIL"])


if __name__ == "__main__":
    unittest.main()
