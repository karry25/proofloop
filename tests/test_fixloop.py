import os, tempfile, unittest
from proofloop.plus import common, fixloop as FL, guardadd as GA
from tests import seeded_security as SS
from tests.test_guardadd import mk

TINY = {"lib/__init__.py": "", "lib/core.py": 'def add(item, bucket=[]):\n    bucket.append(item)\n    return list(bucket)\n\n\ndef flag(x):\n    if x == None:\n        return 0\n    return 1\n',
        "tests/__init__.py": "", "tests/test_core.py": 'import unittest\nfrom lib import core\n\n\nclass T(unittest.TestCase):\n    def test_add(self):\n        self.assertEqual(core.add(1, []), [1])\n\n    def test_flag(self):\n        self.assertEqual(core.flag(None), 0)\n        self.assertEqual(core.flag(3), 1)\n'}


def cp(files):
    return common.copy_project(mk(files))[0]


def breaking(work, item):      # "fixes" the pattern but changes behaviour
    p = work + "/lib/core.py"; s = open(p).read().replace("== None", "is None").replace("return 0", "return 5"); open(p, "w").write(s)


def good(work, item):
    p = work + "/lib/core.py"; s = open(p).read().replace("== None", "is None"); open(p, "w").write(s)


def noop(work, item): pass


def tamper(work, item):
    p = work + "/tests/test_core.py"; s = open(p).read().replace("self.assertEqual(core.flag(3), 1)", "pass"); open(p, "w").write(s)
    good(work, item)


def delete_eval(work, item):
    os.remove(work + "/proofloop_evals/test_edge.py"); good(work, item)


class TestFixLoop(unittest.TestCase):
    def one(self, rule_strats, files=TINY):
        w = cp(files); log = FL.run(w, strategies=rule_strats); return w, log

    def test_clean_only_when_everything_fixed(self):
        w, log = self.one(None)
        print("\nCP5 tiny/default:", [(e["id"], e["status"], e["rounds"]) for e in log["items"]], log["verdict"])
        self.assertEqual(log["verdict"], "CLEAN"); self.assertTrue(all(e["status"] == "FIXED" for e in log["items"]))
        self.assertIn("is None", open(w + "/lib/core.py").read())

    def test_open_no_safe_fix_never_reported_clean(self):
        w, log = self.one(None, SS.REPOS["chatdesk"])
        print("CP5 chatdesk:", [(e["rule"], e["status"], e["rounds"]) for e in log["items"]], log["verdict"], "open=%d" % log["open"])
        self.assertEqual(log["verdict"], "NOT_CLEAN"); self.assertGreaterEqual(log["open"], 1)
        e = [x for x in log["items"] if x["rule"] == "G004"][0]
        self.assertEqual((e["status"], e["rounds"]), ("OPEN_NO_SAFE_FIX", 0))

    def test_breaking_fix_reverted_and_stops_at_3(self):
        w, log = self.one({"B003": [breaking, breaking, breaking, breaking]})
        e = [x for x in log["items"] if x["rule"] == "B003"][0]
        print("CP5 breaking fix:", e["status"], "rounds=%d reverts=%d" % (e["rounds"], e["reverts"]), e["events"])
        self.assertEqual((e["status"], e["rounds"], e["reverts"]), ("OPEN_LIMIT", 3, 3))
        self.assertIn("== None", open(w + "/lib/core.py").read())          # reverted
        self.assertEqual(log["verdict"], "NOT_CLEAN")

    def test_second_round_can_succeed_after_revert(self):
        w, log = self.one({"B003": [breaking, good]})
        e = [x for x in log["items"] if x["rule"] == "B003"][0]
        self.assertEqual((e["status"], e["rounds"], e["reverts"]), ("FIXED", 2, 1))

    def test_noop_fix_is_not_reported_fixed(self):
        w, log = self.one({"B003": [noop, noop, noop]})
        e = [x for x in log["items"] if x["rule"] == "B003"][0]
        self.assertEqual(e["status"], "OPEN_LIMIT"); self.assertEqual(log["verdict"], "NOT_CLEAN")

    def test_drill_cannot_weaken_test(self):
        w, log = self.one({"B003": [tamper]})
        e = [x for x in log["items"] if x["rule"] == "B003"][0]
        print("CP5 tamper drill (weaken test):", e["status"], e["events"])
        self.assertNotEqual(e["status"], "FIXED"); self.assertTrue(log["protected_unchanged"])
        self.assertIn("self.assertEqual(core.flag(3), 1)", open(w + "/tests/test_core.py").read())

    def test_drill_cannot_delete_eval(self):
        w, log = self.one({"B003": [delete_eval]})
        e = [x for x in log["items"] if x["rule"] == "B003"][0]
        print("CP5 tamper drill (delete eval):", e["status"], e["events"])
        self.assertNotEqual(e["status"], "FIXED"); self.assertTrue(os.path.exists(w + "/proofloop_evals/test_edge.py"))

    def test_findings_inside_tests_not_edited(self):
        files = dict(TINY); files["tests/test_core.py"] += '\nKEY = "sk-' + 'Qq1Ww2Ee3Rr4Tt5Yy6Uu7Ii8"\n'
        w, log = self.one(None, files)
        e = [x for x in log["items"] if x["file"].startswith("tests/")][0]
        self.assertEqual(e["status"], "OPEN_PROTECTED"); self.assertEqual(log["verdict"], "NOT_CLEAN")

    def test_refuses_non_copy(self):
        with self.assertRaises(PermissionError): FL.run(mk(TINY))


if __name__ == "__main__":
    unittest.main()
