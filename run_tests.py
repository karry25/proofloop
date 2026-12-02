"""Runs every test and labels results honestly. Tests that need the bubblewrap sandbox are reported BLOCKED
(never PASS) when the sandbox is unavailable. Exit 0 only if everything PASSED with nothing BLOCKED/FAILED."""
import os, sys, unittest, time
os.environ["PL_ACCESS_LOG"] = "0"
from proofloop import sandbox


class R(unittest.TextTestResult):
    blocked = []

    def addError(self, test, err):
        if err[0].__name__ == "SandboxUnavailable":
            R.blocked.append(str(test)); return
        super().addError(test, err)


ok, why = sandbox.available()
print("sandbox:", "AVAILABLE" if ok else "UNAVAILABLE (%s)" % why)
suite = unittest.defaultTestLoader.discover("tests", top_level_dir=".")
res = unittest.TextTestRunner(resultclass=R, verbosity=1).run(suite)
bad = len(res.failures) + len(res.errors)
print("\nSUMMARY: ran=%d passed=%d FAILED=%d BLOCKED(sandbox unavailable)=%d" % (res.testsRun, res.testsRun - bad - len(R.blocked), bad, len(R.blocked)))
if R.blocked:
    print("BLOCKED tests (NOT passed; need a Linux host with bubblewrap + user namespaces):"); [print("  -", b) for b in R.blocked]
sys.exit(0 if not bad and not R.blocked else (1 if bad else 2))
