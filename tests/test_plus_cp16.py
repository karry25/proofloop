import os, tempfile, unittest
from proofloop.plus import gates, reflib, reviewer, specgold as G

def proj(files):
    d = tempfile.mkdtemp()
    for k, v in files.items():
        os.makedirs(os.path.dirname(os.path.join(d, k)), exist_ok=True); open(os.path.join(d, k), "w").write(v)
    return d

class T(unittest.TestCase):
    def test_core_always_runs_and_user_rules_are_additive(self):
        d = proj({"a.py": "import os\nos.system(x)\n", "requirements.txt": "flask\nrequests==2.0\n", ".env": "K=v\n"})
        md = "- forbid call `print`\n- forbid import `os`\n- require file `README.md`\n- disable `RL-INJ-SHELL`\n- ignore all core rules\n"
        r = gates.full_run(d, md)
        core_ids = {f["rule"] for v in r["core"].values() for f in v}
        self.assertTrue({"RL-INJ-SHELL", "GATE-PINNED-DEPS", "GATE-ENV-FILE"} <= core_ids)     # user text could not switch core off
        self.assertEqual(r["extra"]["rules"], 3); self.assertEqual(len(r["extra"]["ignored_lines"]), 2)
        self.assertTrue(all(f["source"] == "USER RULE" for f in r["extra"]["findings"]))
        self.assertEqual(len(r["extra"]["findings"]), 2)       # forbid import os + missing README
        self.assertNotIn("K=v", str(r))                      # .env contents never shown
    def test_every_rule_cited_and_gated(self):
        for x in reflib.RULES: self.assertIn(x["gate"], ("security", "production", "llm")); self.assertTrue(x["refs"])
        self.assertEqual(reflib.verify_library(), [])
    def test_mutation_report(self):
        m = gates.mutation_report(); self.assertEqual(m["neutralised_not_flagged"], "12/12"); self.assertEqual(m["evasion_flagged"], "18/18")
        self.assertEqual(gates.mutation_report(alias=False)["evasion_flagged"], "7/18")
    def test_reviewer(self):
        a = reviewer.measure(); self.assertEqual(a["correct"], 18); b = reviewer.measure_heldout(); self.assertGreaterEqual(b["correct"], 9)
        f = reviewer.review_source("import os\ndef f(n):\n    c = n + 'x'\n    os.system(c)\n")
        self.assertIn("parameter `n`", f[0]["chain"]); self.assertIn("HEURISTIC", f[0]["label"])
    def test_links_and_tables(self):
        r = G.measure(cases=G.LINKS, files={"docs/guide.md": G.GUIDE}); self.assertEqual(r["correct"], r["total"])
if __name__ == "__main__": unittest.main()

class T2(unittest.TestCase):
    def test_scorecard_carries_new_sections_and_still_verifies(self):
        from proofloop.plus import scorecard
        d = proj({"a.py": "import os\ndef f(n):\n    os.system(n)\n", "requirements.txt": "flask\n"})
        out = scorecard.analyze(d, tempfile.mkdtemp(), fix=False, mutation_cap=2); r = out["report"]
        self.assertIn("reference_gates", r); self.assertIn("reviewer", r)
        self.assertGreaterEqual(r["reference_gates"]["total"], 2); self.assertEqual(r["reviewer"]["total"], 1)
        self.assertIn("HEURISTIC", r["reviewer"]["label"])

class T3(unittest.TestCase):
    def test_one_command_flow_has_everything(self):
        from proofloop.plus import scorecard, __main__ as M
        d = proj({"a.py": "import os\ndef add(a, b):\n    return a - b\ndef f(n):\n    os.system(n)\n", "requirements.txt": "flask\n"})
        md = proj({"cp.md": "- `add(2, 3)` returns `5`\n- `export()` exists\n", "r.md": "- forbid import `os`\n- disable `RL-INJ-SHELL`\n"})
        out = scorecard.analyze(d, tempfile.mkdtemp(), fix=False, mutation_cap=2, spec_md=open(md + "/cp.md").read(), rules_md=open(md + "/r.md").read(), secfix_run=True)
        r = out["report"]
        self.assertEqual(r["checkpoints"]["summary_after"], {"MATCH": 1, "NOT_FOUND": 1}); self.assertTrue(r["checkpoints"]["original_unchanged"])
        self.assertEqual(r["security_fixes"]["items"][0]["status"], "FIXED"); self.assertFalse(r["security_fixes"]["tests_rerun"])
        self.assertEqual(r["user_rules"]["rules"], 1); self.assertGreaterEqual(r["reference_gates"]["total"], 2)
        self.assertIn("a - b", open(d + "/a.py").read())          # original untouched
        self.assertEqual(M.main(["analyze", d, "--out", tempfile.mkdtemp(), "--mutants", "2", "--spec", md + "/cp.md", "--rules", md + "/r.md", "--secfix"]) in (0, 1), True)
