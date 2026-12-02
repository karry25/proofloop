import unittest
from proofloop import checks, sandbox
from tests.test_guardadd import mk

T = "import unittest\nclass T(unittest.TestCase):\n    def test_a(self):\n        self.assertTrue(False)\n    def test_b(self):\n        self.assertTrue(False)\n    def test_c(self):\n        self.assertTrue(False)\n"
FORGE = ("import unittest\n_orig = unittest.TextTestRunner.run\n"
         "def _fake(self, suite):\n    r = unittest.TestResult(); r.testsRun = 1\n    return r\n"
         "unittest.TextTestRunner.run = _fake\n")


@unittest.skipUnless(sandbox.available()[0], "sandbox unavailable")
class TestForgedRunner(unittest.TestCase):
    """Audit weak point 5: hostile repo code patches unittest so 3 failing tests look like 1 passing test."""
    def test_forged_pass_is_not_a_pass(self):
        d = mk({"tests/__init__.py": FORGE, "tests/test_x.py": T})
        r = checks.run_tests(d)
        self.assertNotEqual(r["status"], "PASS"); self.assertIn("not trusted", r.get("reason", ""))

    def test_honest_failing_suite_still_fails(self):
        self.assertEqual(checks.run_tests(mk({"tests/__init__.py": "", "tests/test_x.py": T}))["status"], "FAIL")

    def test_static_count(self):
        self.assertEqual(checks.static_test_count(mk({"tests/test_x.py": T})), 3)


if __name__ == "__main__":
    unittest.main()
