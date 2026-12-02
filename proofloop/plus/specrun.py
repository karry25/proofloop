# Runs INSIDE the sandbox: python3 -I /proofloop/specrun.py   (nonce on stdin, checks in /work/.pl_spec.json). Trusted ProofLoop code.
import sys, json, os, ast, importlib.util, traceback
nonce = sys.stdin.read().strip()
import fcntl; _OUT = os.fdopen(fcntl.fcntl(1, fcntl.F_DUPFD, 500), "w")
os.chdir("/work"); sys.path.append("/work"); sys.path.append("/work/src") if __import__("os").path.isdir("/work/src") else None; sys.path.append("/deps"); sys.path.append("/proofloop")
try:
    import stubimports; stubimports.install()
except Exception: pass
checks = json.load(open("/work/.pl_spec.json"))
SKIP = {".git", "__pycache__", "venv", ".venv", "node_modules", "proofloop_evals", "proofloop_regress", "tests", "test"}
defs = {}
for dp, dn, fn in os.walk("/work"):
    dn[:] = [d for d in dn if d not in SKIP]
    for f in sorted(fn):
        if f.endswith(".py") and not f.startswith("test_"):
            p = os.path.join(dp, f)
            try: t = ast.parse(open(p).read())
            except Exception: continue
            for n in t.body:
                if isinstance(n, (ast.FunctionDef, ast.ClassDef, ast.AsyncFunctionDef)): defs.setdefault(n.name, p)
_mods = {}
def load(p):
    if p not in _mods:
        spec = importlib.util.spec_from_file_location("plspec_%d" % len(_mods), p); m = importlib.util.module_from_spec(spec)
        sys.path.insert(0, os.path.dirname(p)); spec.loader.exec_module(m); _mods[p] = m
    return _mods[p]
def short(v):
    s = repr(v); return s if len(s) < 120 else s[:117] + "..."
out = {}
for c in checks:
    r = {"status": "ERROR", "evidence": ""}
    try:
        name = c["name"]
        if name not in defs:
            r = {"status": "NOT_FOUND", "evidence": "no function or class named %s in the project" % name}
        elif c["kind"] == "exists":
            r = {"status": "MATCH", "evidence": "%s defined in %s" % (name, os.path.relpath(defs[name], "/work"))}
        else:
            m = load(defs[name]); f = getattr(m, name)
            args = eval("(" + c["args"] + ",)", {}) if c["args"].strip() else ()
            if c["kind"] == "call":
                want = eval(c["expect"], {})
                try: got = f(*args)
                except BaseException as e: got = None; r = {"status": "MISMATCH", "evidence": "%s(%s) raised %s, spec expects %s" % (name, c["args"], type(e).__name__, short(want))}
                else:
                    r = {"status": "MATCH" if got == want else "MISMATCH", "evidence": "%s(%s) gave %s, spec expects %s" % (name, c["args"], short(got), short(want))}
            elif c["kind"] == "raises":
                exc = c["expect"]
                try: f(*args)
                except BaseException as e:
                    ok = any(k.__name__ == exc for k in type(e).__mro__)
                    r = {"status": "MATCH" if ok else "MISMATCH", "evidence": "%s(%s) raised %s, spec expects %s" % (name, c["args"], type(e).__name__, exc)}
                else: r = {"status": "MISMATCH", "evidence": "%s(%s) raised nothing, spec expects %s" % (name, c["args"], exc)}
    except BaseException as e:
        r = {"status": "ERROR", "evidence": "%s: %s" % (type(e).__name__, str(e)[:150])}
    out[c["id"]] = r
_OUT.write("\nPL_SPEC %s %s\n" % (nonce, json.dumps(out))); _OUT.flush()
