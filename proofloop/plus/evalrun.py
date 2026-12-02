# Runs INSIDE the sandbox: python3 -I /proofloop/evalrun.py <evals_dir>   (nonce on stdin). Trusted ProofLoop code.
import sys, json, os, time, unittest, doctest, traceback
nonce = sys.stdin.read().strip()
import fcntl; _OUT = os.fdopen(fcntl.fcntl(1, fcntl.F_DUPFD, 500), "w")   # result channel project code cannot close
os.chdir("/work")
sys.path.append("/work"); sys.path.append("/work/src") if __import__("os").path.isdir("/work/src") else None; sys.path.append("/deps")            # appended: the stdlib always wins over a target module with the same name
sys.path.append("/proofloop")
d = sys.argv[1] if len(sys.argv) > 1 else "proofloop_evals"
res = {"ran": 0, "failed": 0, "errors": 0, "skipped": 0, "failures": []}
try:
    suite = unittest.defaultTestLoader.discover(d, pattern="test_*.py", top_level_dir="/work")
    r = unittest.TextTestRunner(stream=open(os.devnull, "w"), verbosity=0).run(suite)
    res.update(ran=r.testsRun, failed=len(r.failures), errors=len(r.errors), skipped=len(r.skipped))
    res["failures"] = [(str(t[0])[:80] + " :: " + t[1].strip().splitlines()[-1][:300]) for t in (r.failures + r.errors)][:15]
except BaseException as e:
    res["errors"] += 1; res["failures"].append("runner: %s" % type(e).__name__)
_OUT.write("\nPL_EVAL %s %s\n" % (nonce, json.dumps(res)))
_OUT.flush()
