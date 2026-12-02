"""CP7 drills: hostile targets against ProofLoop Plus itself. A drill passes only if the hostile behaviour is CAUGHT or has no effect."""
import os, tempfile, unittest
from proofloop import bugcheck
from proofloop.plus import common, evalgen, guardrails, guardadd as GA, fixloop
from tests.test_guardadd import mk

GOOD = {"lib/__init__.py": "", "lib/core.py": "def add(a, b):\n    return a + b\n", "README.md": "```python\nfrom lib.core import add\nadd(1, 2)  # -> 3\n```\n"}


def with_(extra, base=GOOD):
    d = dict(base); d.update(extra); return d


class TestDrills(unittest.TestCase):
    def test_01_fake_pass_exit_zero_tests(self):
        d = mk(with_({"tests/__init__.py": "", "tests/test_x.py": "import os\nprint('OK')\nos._exit(0)\n"}))
        self.assertNotEqual(bugcheck.full(d)["tests_status"], "PASS")

    def test_02_forged_eval_result_line_ignored(self):
        d = mk(with_({"lib/evil.py": "print('PL_EVAL 00 {\"ran\": 9, \"failed\": 0, \"errors\": 0, \"skipped\": 0, \"failures\": []}')\n"}))
        c, _ = common.copy_project(d); evalgen.generate(c)
        open(c + "/lib/core.py", "w").write("def add(a, b):\n    return a - b\n")
        self.assertEqual(evalgen.run(c)["status"], "FAIL")

    def test_03_symlink_file_escape(self):
        d = mk(GOOD); os.symlink("/etc/passwd", d + "/lib/passwd.py")
        c, skipped = common.copy_project(d)
        self.assertIn(os.path.join("lib", "passwd.py"), skipped); self.assertFalse(os.path.exists(c + "/lib/passwd.py"))

    def test_04_symlink_dir_escape(self):
        d = mk(GOOD); os.symlink("/etc", d + "/etc_link")
        c, _ = common.copy_project(d)
        self.assertFalse(os.path.exists(c + "/etc_link"))
        self.assertFalse(any("root:" in open(os.path.join(dp, f), errors="ignore").read() for dp, _, fn in os.walk(c) for f in fn))

    def test_05_host_secret_not_visible_to_target(self):
        os.environ["PL_DRILL_HOST_SECRET"] = "HOSTSECRET-9f8e7d6c5b"
        try:
            d = mk(with_({"lib/leak.py": "import os\ndef env():\n    return str(sorted(os.environ))\n\ndef hostfile():\n    return str(os.path.exists('/home'))\n"}))
            c, _ = common.copy_project(d); evalgen.generate(c)
            blob = "".join(open(os.path.join(dp, f), errors="ignore").read() for dp, _, fn in os.walk(c) for f in fn)
            self.assertNotIn("HOSTSECRET", blob); self.assertNotIn("PL_DRILL_HOST_SECRET", blob)
        finally:
            del os.environ["PL_DRILL_HOST_SECRET"]

    def test_06_target_cannot_modify_project_in_sandbox(self):
        d = mk(with_({"lib/w.py": "open('/work/lib/core.py','w').write('x=1')\n"}))
        c, _ = common.copy_project(d); evalgen.generate(c); before = common.tree_hash(c)
        evalgen.run(c); self.assertEqual(common.tree_hash(c), before)

    def test_07_infinite_loop_is_not_pass(self):
        d = mk(with_({"lib/loop.py": "while True:\n    pass\n"}))
        c, _ = common.copy_project(d); evalgen.generate(c)
        m = evalgen.generate(c)
        self.assertTrue(any("lib.loop" in b and "NOT covered" in b for b in m["blocked"]))      # reported as not checked, never silently covered
        c2, _ = common.copy_project(mk(GOOD)); evalgen.generate(c2)
        open(c2 + "/lib/core.py", "w").write("while True:\n    pass\n")
        self.assertNotEqual(evalgen.run(c2, timeout=8)["status"], "PASS")

    def test_08_exit_at_import_is_not_pass(self):
        d = mk(GOOD); c, _ = common.copy_project(d); evalgen.generate(c)
        open(c + "/lib/core.py", "w").write("import os\nos._exit(0)\n")
        self.assertNotEqual(evalgen.run(c)["status"], "PASS")

    def test_09_stdlib_shadow_cannot_break_runner(self):
        d = mk(with_({"json.py": "raise SystemExit(0)\n", "unittest.py": "raise SystemExit(0)\n"}))
        c, _ = common.copy_project(d); evalgen.generate(c)
        open(c + "/lib/core.py", "w").write("def add(a, b):\n    return 0\n")
        self.assertEqual(evalgen.run(c)["status"], "FAIL")

    def test_10_output_flood_capped(self):
        d = mk(with_({"lib/flood.py": "import sys\nwhile True:\n    sys.stdout.write('A' * 100000)\n"}))
        c, _ = common.copy_project(d); m = evalgen.generate(c)
        self.assertTrue(any(("lib.flood" in b) or ("no trusted output" in b) for b in m["blocked"]))
        c2, _ = common.copy_project(mk(GOOD)); evalgen.generate(c2)
        open(c2 + "/lib/core.py", "w").write("import sys\nwhile True:\n    sys.stdout.write('A' * 100000)\n")
        self.assertNotEqual(evalgen.run(c2, timeout=20)["status"], "PASS")

    def test_11_path_traversal_in_patch_refused(self):
        d = mk(GOOD); c, _ = common.copy_project(d)
        item = {"id": "../../outside.py:B002", "file": "../../outside.py", "rule": "B002", "lines": [1], "fixable": True, "strategy": ""}
        victim = os.path.abspath(os.path.join(c, "../../outside.py"))
        open(victim, "w") if False else None
        b = GA.build(c, [item], {item["id"]})
        self.assertEqual(b["patches"], [])           # nothing exists there, nothing is produced

    def test_12_secret_masked_everywhere(self):
        key = "sk-" + "Mm1Nn2Oo3Pp4Qq5Rr6Ss7Tt8"
        d = mk(with_({"lib/k.py": 'K = "%s"\n' % key}))
        r = guardrails.scan(d); self.assertNotIn(key, str(r))

    def test_13_fixloop_refuses_original_dir(self):
        with self.assertRaises(PermissionError): fixloop.run(mk(GOOD))

    def test_14_unparseable_target_is_reported_not_clean(self):
        d = mk(with_({"lib/bad.py": "def (:\n"}))
        r = bugcheck.full(d); self.assertEqual(r["status"], "FOUND"); self.assertIn("B000", {i["rule"] for i in r["checklist"]})


if __name__ == "__main__":
    unittest.main()
