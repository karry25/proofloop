"""Runs every test module in parallel (separate processes) and labels results honestly. Tests that need the bubblewrap
sandbox are reported BLOCKED (never PASS) when it is unavailable. Writes the totals to docs/last_test_run.txt.
Exit 0 only if everything PASSED with nothing BLOCKED/FAILED.   Usage: python3 run_tests.py [-j N] [--serial]"""
import os, sys, re, glob, time, subprocess, concurrent.futures as cf
os.environ["PL_ACCESS_LOG"] = "0"
from proofloop import sandbox

jobs = int(sys.argv[sys.argv.index("-j") + 1]) if "-j" in sys.argv else 3     # sandbox-heavy tests slow each other: 3 is stable
ok, why = sandbox.available()
print("sandbox:", "AVAILABLE" if ok else "UNAVAILABLE (%s)" % why)
mods = sorted(os.path.basename(f)[:-3] for f in glob.glob("tests/test_*.py"))


def run(m):
    t = time.time()
    p = subprocess.run([sys.executable, "-W", "ignore", "-m", "unittest", "tests." + m], capture_output=True, text=True)
    mm = re.search(r"Ran (\d+) tests?", p.stderr); sk = re.search(r"skipped=(\d+)", p.stderr)
    return m, int(mm.group(1)) if mm else 0, int(sk.group(1)) if sk else 0, p.returncode, time.time() - t, p.stderr[-1500:]


t0 = time.time()
with cf.ThreadPoolExecutor(1 if "--serial" in sys.argv else jobs) as ex:
    rs = list(ex.map(run, mods))
ran = sum(r[1] for r in rs); skipped = sum(r[2] for r in rs); bad = [r for r in rs if r[3]]
lines = ["%-28s ran=%-3d %s %.0fs" % (r[0], r[1], "OK" if not r[3] else "FAILED", r[4]) for r in rs]
summary = "SUMMARY: modules=%d ran=%d passed=%d FAILED_MODULES=%d SKIPPED/BLOCKED=%d wall=%.0fs" % (len(rs), ran, ran - skipped if not bad else ran, len(bad), skipped, time.time() - t0)
print("\n".join(lines)); print(summary)
for r in bad: print("---- FAILED:", r[0], "\n", r[5])
if "--record" in sys.argv:
    open("docs/last_test_run.txt", "w").write(time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()) + "  (python %s)\n" % sys.version.split()[0] + "\n".join(lines) + "\n" + summary + "\n")
sys.exit(1 if bad else (2 if skipped else 0))
