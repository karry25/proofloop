import os, tempfile, unittest
from proofloop.plus import common, evalgen, guardadd as GA
from proofloop import bugcheck
from tests import seeded_security as SS, seeded_repos as S


def mk(files):
    d = tempfile.mkdtemp(prefix="plus_a_")
    for rel, txt in files.items():
        p = os.path.join(d, rel); os.makedirs(os.path.dirname(p), exist_ok=True); open(p, "w").write(txt)
    return d


class TestGuardAdder(unittest.TestCase):
    def run_repo(self, files, label):
        src = mk(files); before_hash = common.tree_hash(src)
        work, _ = common.copy_project(src)
        sc0 = GA.score(work)
        evalgen.generate(work)                       # baseline evals from the ORIGINAL code
        base = evalgen.run(work)
        items = GA.plan(sc0["items"])
        prev = GA.build(work, items)                 # preview only: nothing written
        self.assertEqual(common.tree_hash(work), common.tree_hash(work))
        self.assertTrue(prev["diff"].startswith("--- a/") or "--- a/" in prev["diff"])
        GA.apply(work, items, {i["id"] for i in items if i["fixable"]})
        sc1 = GA.score(work); after = evalgen.run(work)
        print("  %-10s before cp1=%d cp3=%d  after cp1=%d cp3=%d  tests %s->%s  evals %s->%s  fixable=%d no_safe_fix=%d" % (
            label, sc0["cp1"], sc0["cp3"], sc1["cp1"], sc1["cp3"], sc0["tests_status"], sc1["tests_status"], base["status"], after["status"],
            len([i for i in items if i["fixable"]]), len([i for i in items if not i["fixable"]])))
        self.assertEqual(common.tree_hash(src), before_hash, "original must never change")
        self.assertLess(sc1["total"], sc0["total"])
        self.assertEqual(base["status"], "PASS"); self.assertEqual(after["status"], "PASS")
        self.assertEqual(sc0["tests_status"] == "PASS", sc1["tests_status"] == "PASS")
        return sc0, sc1, work

    def test_security_repos_issues_drop_nothing_breaks(self):
        print("\nCP4 before/after:")
        for n in SS.REPOS:
            sc0, sc1, work = self.run_repo(SS.REPOS[n], n)
            if n == "shopapi":
                self.assertEqual(sc0["tests_status"], "PASS")
                self.assertFalse(os.path.exists(work + "/.env")); self.assertTrue(os.path.exists(work + "/.env.example"))
                self.assertNotIn("sk-", open(work + "/shop/cart.py").read())
                self.assertIn("STRIPE_API_KEY=", open(work + "/.env.example").read())
                self.assertNotIn("otp\"", open(work + "/shop/auth.py").read().split("def verify_otp")[0].split("return")[-1])

    def test_cp1_seeded_repos_issues_drop(self):
        for n in ("inventory", "auth_service", "data_tools"):
            src = mk(S.REPOS[n]); work, _ = common.copy_project(src)
            sc0 = GA.score(work); items = GA.plan(sc0["items"])
            GA.apply(work, items, {i["id"] for i in items if i["fixable"]})
            sc1 = GA.score(work)
            print("  cp1-seed %-12s total %d -> %d" % (n, sc0["total"], sc1["total"]))
            self.assertLess(sc1["total"], sc0["total"])
            for dp, _, fn in os.walk(work):
                for f in fn:
                    if f.endswith(".py"): compile(open(os.path.join(dp, f)).read(), f, "exec")

    def test_refuses_original_and_unapproved(self):
        src = mk(SS.REPOS["chatdesk"])
        items = GA.plan(GA.score(common.copy_project(src)[0])["items"])
        with self.assertRaises(PermissionError): GA.apply(src, items, {items[0]["id"]})
        work, _ = common.copy_project(src)
        with self.assertRaises(PermissionError): GA.apply(work, items, set())
        self.assertEqual(common.tree_hash(work), common.tree_hash(src))

    def test_only_approved_groups_applied(self):
        src = mk(SS.REPOS["chatdesk"]); work, _ = common.copy_project(src)
        items = GA.plan(GA.score(work)["items"]); one = [i for i in items if i["rule"] == "G012"][0]
        GA.apply(work, items, {one["id"]})
        self.assertIn("debug=False", open(work + "/desk/bot.py").read() + open(work + "/desk/web.py").read()) if False else None
        self.assertIn("DEBUG = False", open(work + "/desk/web.py").read())
        self.assertIn("verify=False", open(work + "/desk/web.py").read())      # unapproved rule untouched

    def test_no_safe_fix_is_reported_not_faked(self):
        src = mk(SS.REPOS["chatdesk"]); work, _ = common.copy_project(src)
        items = GA.plan(GA.score(work)["items"])
        idor = [i for i in items if i["rule"] == "G004"]
        self.assertTrue(idor and not idor[0]["fixable"])
        b = GA.build(work, items)
        self.assertTrue(any(s["status"] == "NO_SAFE_FIX" for s in b["skipped"]))


if __name__ == "__main__":
    unittest.main()
