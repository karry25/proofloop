import unittest
from proofloop import checks, sandbox
from tests.test_guardadd import mk


@unittest.skipUnless(sandbox.available()[0], "sandbox unavailable")
class TestLooseDiscovery(unittest.TestCase):
    """Audit finding: a project with test_app.py at its root (no tests/ dir) was reported 'none found'."""
    def test_root_level_test_file_is_found_and_run(self):
        d = mk({"app.py": "def add(a, b):\n    return a + b\n",
                "test_app.py": "import unittest\nfrom app import add\nclass T(unittest.TestCase):\n    def test_add(self):\n        self.assertEqual(add(1, 2), 3)\n"})
        r = checks.run_tests(d); self.assertEqual((r["status"], r["tests_run"]), ("PASS", 1))

    def test_failing_root_test_is_fail(self):
        d = mk({"app.py": "def add(a, b):\n    return a - b\n",
                "test_app.py": "import unittest\nfrom app import add\nclass T(unittest.TestCase):\n    def test_add(self):\n        self.assertEqual(add(1, 2), 3)\n"})
        self.assertEqual(checks.run_tests(d)["status"], "FAIL")

    def test_no_tests_stays_inconclusive(self):
        self.assertEqual(checks.run_tests(mk({"app.py": "x = 1\n"}))["status"], "INCONCLUSIVE")


if __name__ == "__main__":
    unittest.main()
