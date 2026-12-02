"""Trusted in-sandbox test harness (mounted read-only OUTSIDE the repo). Run as: python3 -I harness.py MODE ARG
Two processes: the PARENT (never imports repo code) reads the nonce from stdin immediately, makes itself non-dumpable
(so same-uid repo code cannot read its memory/environ), then runs the CHILD (which imports and runs the repo's tests)
with stdin closed. Only the parent prints the nonce marker. Missing marker => INCONCLUSIVE.
Closes: stdin nonce theft, /proc/<ppid>/mem|environ theft. Residual limit: the child still runs repo code, so it can
lie about its OWN pass/fail counts (e.g. monkeypatch unittest). Human review of the diff remains required for that."""
import sys, os, subprocess, json


def child(mode, arg):
    import unittest, io
    sys.path.append("/work")          # appended, never prepended: repo files cannot shadow the stdlib
    if mode == "discover":
        # arg is "tests" (a tests/ directory) or "." (loose test*.py files at the project root / src layout)
        start = "/work" if arg in (".", "") else "/work/" + arg
        suite = unittest.defaultTestLoader.discover(start, pattern="test*.py", top_level_dir="/work")
    else:
        sys.path.insert(0, "/proofloop/repro")
        suite = unittest.defaultTestLoader.loadTestsFromName(arg)
    buf = io.StringIO()
    res = unittest.TextTestRunner(stream=buf, verbosity=0).run(suite)
    sys.stderr.write(buf.getvalue())
    bad = len(res.failures) + len(res.errors) + len(res.skipped) + len(res.expectedFailures) + len(res.unexpectedSuccesses)
    sys.__stdout__.write("\nPL_CHILD ran=%d bad=%d\n" % (res.testsRun, bad))
    sys.__stdout__.flush()


def parent(mode, arg):
    nonce = sys.stdin.read().strip()
    try:
        import ctypes
        ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)      # PR_SET_DUMPABLE=0
    except Exception:
        pass
    p = subprocess.run([sys.executable, "-I", os.path.abspath(__file__), "--child", mode, arg], stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=None, timeout=None)
    out = p.stdout.decode("utf-8", "replace")
    sys.stdout.write(out.replace("PL_RESULT", "PL_RES_"))    # repo output can never contain our marker text
    import re
    m = re.findall(r"^PL_CHILD ran=(\d+) bad=(\d+)$", out, re.M)
    if p.returncode == 0 and len(m) == 1:
        ran, bad = int(m[0][0]), int(m[0][1])
        print("PL_RESULT %s ran=%d bad=%d" % (nonce, ran, bad))
        sys.exit(0 if (bad == 0 and ran > 0) else 1)
    sys.exit(3)       # child crashed / exited early / printed no or several summaries: no marker


if __name__ == "__main__":
    if sys.argv[1] == "--child":
        child(sys.argv[2], sys.argv[3])
    else:
        parent(sys.argv[1], sys.argv[2])
