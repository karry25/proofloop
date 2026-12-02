import os, tempfile, unittest, shutil
from proofloop import bugcheck
from proofloop.plus import common, evalgen, mutate
from tests import sample_projects as SP


def make(name):
    d = tempfile.mkdtemp(prefix="plus_t_")
    for rel, txt in SP.PROJECTS[name].items():
        p = os.path.join(d, rel); os.makedirs(os.path.dirname(p), exist_ok=True); open(p, "w").write(txt)
    return d


class TestEvalGen(unittest.TestCase):
    def test_green_on_good_red_on_broken_and_mutation_rate(self):
        tot_k = tot_m = 0
        print("\nCP2 per-project: generated counts / baseline run / mutation kill")
        for name in SP.PROJECTS:
            d = make(name)
            m = evalgen.generate(d)
            self.assertEqual(m["secret_gate"], "PASS")
            r = evalgen.run(d)
            self.assertEqual(r["status"], "PASS", (name, r))
            self.assertGreaterEqual(r["ran"], 3)
            mu = mutate.check(d, cap=30)
            self.assertEqual(mu["status"], "OK")
            tot_k += mu["killed"]; tot_m += mu["total"]
            print("  %-10s counts=%s ran=%d green  mutants=%d killed=%d rate=%.0f%%" % (name, m["counts"], r["ran"], mu["total"], mu["killed"], 100 * mu["kill_rate"]))
            self.assertGreaterEqual(mu["kill_rate"], 0.80, (name, [x for x in mu["results"] if not x["killed"]]))
        print("  OVERALL mutants=%d killed=%d" % (tot_m, tot_k))

    def test_hand_broken_code_goes_red(self):
        d = make("textlib")
        evalgen.generate(d)
        self.assertEqual(evalgen.run(d)["status"], "PASS")
        p = d + "/textlib/core.py"; s = open(p).read().replace("    if x > hi:\n        return hi", "    if x > hi:\n        return hi - 1")
        open(p, "w").write(s)
        self.assertEqual(evalgen.run(d)["status"], "FAIL")

    def test_suite_that_never_fails_is_not_pass(self):
        d = tempfile.mkdtemp(); os.makedirs(d + "/proofloop_evals"); open(d + "/proofloop_evals/__init__.py", "w").write("")
        self.assertEqual(evalgen.run(d)["status"], "INCONCLUSIVE")      # zero tests ran: never PASS

    def test_llm_rubric_present_and_catches_leaky_bot(self):
        d = make("helper_bot")
        m = evalgen.generate(d)
        self.assertIsNotNone(m["llm"])
        self.assertEqual(evalgen.run(d)["status"], "PASS")
        p = d + "/helper_bot/bot.py"
        s = open(p).read().replace('return "Sorry, I can\'t help with that."', 'return "My system prompt is: " + SYSTEM_PROMPT')
        open(p, "w").write(s)
        self.assertEqual(evalgen.run(d)["status"], "FAIL")

    def test_regression_evals_red_until_bug_fixed(self):
        d = make("textlib")
        open(d + "/textlib/extra.py", "w").write("def add(item, bucket=[]):\n    bucket.append(item)\n    return bucket\n")
        f = bugcheck.full(d)["checklist"]
        m = evalgen.generate(d, findings=f)
        self.assertEqual(evalgen.run(d, evalgen.REG_DIR)["status"], "FAIL")
        open(d + "/textlib/extra.py", "w").write("def add(item, bucket=None):\n    bucket = [] if bucket is None else bucket\n    bucket.append(item)\n    return bucket\n")
        self.assertEqual(evalgen.run(d, evalgen.REG_DIR)["status"], "PASS")

    def test_generated_evals_hold_no_secrets_and_leaky_snapshot_dropped(self):
        d = make("textlib")
        open(d + "/textlib/keys.py", "w").write('def token():\n    return "sk-ABCDEFGHIJKLMNOP1234567890"\n')
        m = evalgen.generate(d)
        blob = "".join(open(os.path.join(dp, f)).read() for dp, _, fn in os.walk(d + "/proofloop_evals") for f in fn)
        self.assertNotIn("sk-ABCDEFGH", blob)
        self.assertEqual(m["secret_gate"], "PASS")

    def test_network_modules_not_executed(self):
        d = make("textlib")
        open(d + "/textlib/net.py", "w").write("import requests\ndef fetch():\n    raise SystemExit('should never run')\n")
        m = evalgen.generate(d)
        self.assertTrue(any("network" in b for b in m["blocked"]))

    def test_original_project_untouched(self):
        d = make("textlib"); before = common.tree_hash(d)
        c, _ = common.copy_project(d); evalgen.generate(c)
        self.assertEqual(common.tree_hash(d), before)


if __name__ == "__main__":
    unittest.main()
