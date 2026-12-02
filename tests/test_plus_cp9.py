"""CP9: stand-ins for missing third-party packages and the project-own-tests replay."""
import os, unittest, tempfile, shutil
from proofloop.plus import common, evalgen, mutate


def _proj(files):
    d = tempfile.mkdtemp(prefix="cp9_")
    for rel, txt in files.items():
        p = os.path.join(d, rel); os.makedirs(os.path.dirname(p), exist_ok=True); open(p, "w").write(txt)
    return d


FILES = {
    "pkg/__init__.py": "",
    "pkg/calc.py": "import notinstalled_pkg_xyz\nclass Acc:\n    def add(self, a, b):\n        if a < 0:\n            return 0\n        return a + b\n",
    "tests/__init__.py": "",
    "tests/test_calc.py": "import pytest\nfrom pkg.calc import Acc\n\ndef test_add():\n    assert Acc().add(2, 3) == 5\n\ndef test_neg():\n    assert Acc().add(-1, 3) == 0\n\ndef test_raises():\n    with pytest.raises(TypeError):\n        Acc().add('a', 1)\n",
}


class CP9(unittest.TestCase):
    def test_missing_package_stubbed_reported_and_own_tests_replayed(self):
        d = _proj(FILES)
        try:
            w, _ = common.copy_project(d); m = evalgen.generate(w, [])
            self.assertIn("notinstalled_pkg_xyz", " ".join(m["blocked"]))      # reported, never hidden
            self.assertGreaterEqual(m["counts"].get("own_tests_replayed", 0), 3)
            self.assertEqual(evalgen.run(w)["status"], "PASS")
            # a deliberate break in the project is caught by its own tests / class-method snapshot
            killed = 0
            ms = mutate.mutants(w, 6)
            self.assertTrue(ms)
            for rel, idx, _ in ms:
                if not rel.startswith("pkg/"): continue
                sc, _ = common.copy_project(w)
                try:
                    mutate.apply(sc, rel, idx); killed += evalgen.run(sc)["status"] == "FAIL"
                finally: shutil.rmtree(sc, ignore_errors=True)
            self.assertGreaterEqual(killed, 2)
        finally: shutil.rmtree(d, ignore_errors=True)

    def test_failing_own_test_is_not_counted_as_pass(self):
        f = dict(FILES); f["tests/test_calc.py"] += "\ndef test_bad():\n    assert Acc().add(1, 1) == 3\n"
        d = _proj(f)
        try:
            w, _ = common.copy_project(d); evalgen.generate(w, [])
            import json; own = json.load(open(os.path.join(w, "proofloop_evals/own_tests.json")))["pass"]
            self.assertFalse(any("test_bad" in t for t in own))
        finally: shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__": unittest.main()
