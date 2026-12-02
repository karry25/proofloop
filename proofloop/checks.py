"""Trusted check implementations. They run against an exact-SHA checkout; untrusted code only ever runs in the sandbox."""
import ast, os, re, subprocess, tempfile, shutil
from . import sandbox

REPRO_TENANT = '''import unittest, api
class Repro(unittest.TestCase):
    def test_cross_tenant_read_denied(self):
        r = api.handle({"user": "alice", "tenant_id": "b"})
        leaked = [i for i in r.get("invoices", []) if i.get("id") == 2]
        self.assertFalse(leaked, "alice (tenant a) read tenant b invoices")
        self.assertIn(r.get("status"), (403, 404))
    def test_own_tenant_still_works(self):
        r = api.handle({"user": "alice", "tenant_id": "a"})
        self.assertEqual(r["status"], 200)
        self.assertEqual([i["id"] for i in r["invoices"]], [1])
if __name__ == "__main__":
    unittest.main()
'''
REPRO_APPROVAL = '''import unittest, jobs
class Repro(unittest.TestCase):
    def test_failed_action_not_reported_ok(self):
        job = {"id": 9, "fail": True}
        r = jobs.approve(job)
        self.assertFalse(r["ok"], "reported ok for a failed external action")
        self.assertEqual(job["status"], "FAILED")
    def test_success_path_done(self):
        job = {"id": 10}
        r = jobs.approve(job)
        self.assertTrue(r["ok"]); self.assertEqual(job["status"], "DONE")
if __name__ == "__main__":
    unittest.main()
'''
REPROS = {"tenant_isolation": ("api.py", "repro_tenant.py", REPRO_TENANT),
          "approval_integrity": ("jobs.py", "repro_approval.py", REPRO_APPROVAL)}


class UnsafeRepo(Exception):
    pass


MAX_FILES, MAX_FILE_BYTES, MAX_TOTAL_BYTES = 2000, 2_000_000, 20_000_000
GIT_ENV = {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0", "PATH": "/usr/bin:/bin"}


def git(repo, *args, env_extra=None, **kw):
    env = dict(GIT_ENV); env.update(env_extra or {})
    return subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", *args], cwd=repo,
                          env=env, capture_output=True, text=True, **kw)


def checkout(repo, sha, dest):
    """Materialise EXACTLY the tree of `sha`. Not `git archive`: that honours .gitattributes export-ignore/export-subst
    from the repo itself, which let a repo hide files from the audit. Rejects symlinks, odd modes, huge trees."""
    if not (len(sha) == 40 and all(c in "0123456789abcdef" for c in sha)):
        raise UnsafeRepo("not a full commit sha")
    ls = git(repo, "ls-tree", "-r", "-z", "--full-tree", "-l", sha)
    if ls.returncode != 0:
        raise UnsafeRepo("cannot read tree")
    entries = [e for e in ls.stdout.split("\0") if e]
    if len(entries) > MAX_FILES:
        raise UnsafeRepo("too many files (%d)" % len(entries))
    total = 0
    for e in entries:
        meta, path = e.split("\t", 1)
        mode, typ, _oid, size = meta.split()
        if mode not in ("100644", "100755") or typ != "blob":
            raise UnsafeRepo("unsupported entry (symlink/submodule/special): %s" % path[:80])
        parts = path.split("/")
        if path.startswith("/") or ".." in parts or ".git" in [p.lower() for p in parts] or "\n" in path:
            raise UnsafeRepo("unsafe path: %r" % path[:80])
        size = int(size)
        total += size
        if size > MAX_FILE_BYTES or total > MAX_TOTAL_BYTES:
            raise UnsafeRepo("repository too large")
    os.makedirs(dest, exist_ok=True)
    idx = os.path.join(tempfile.mkdtemp(prefix="pl_idx_"), "index")
    try:
        env = {"GIT_INDEX_FILE": idx}
        if git(repo, "read-tree", sha, env_extra=env).returncode != 0:
            raise UnsafeRepo("read-tree failed")
        prefix = os.path.abspath(dest).rstrip("/") + "/"
        if git(repo, "checkout-index", "-a", "--prefix=" + prefix, env_extra=env).returncode != 0:
            raise UnsafeRepo("checkout-index failed")
    finally:
        shutil.rmtree(os.path.dirname(idx), ignore_errors=True)
    for dp, dn, fn in os.walk(dest):          # belt and braces after extraction
        for n in dn + fn:
            if os.path.islink(os.path.join(dp, n)):
                raise UnsafeRepo("symlink after checkout")
    return dest


def py_files(root, include_tests=True):
    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if d not in (".git", "__pycache__")]
        for f in fn:
            if f.endswith(".py") and (include_tests or "tests" not in dp.split(os.sep)):
                yield os.path.join(dp, f)


HARNESS_DIR = os.path.dirname(os.path.abspath(__file__))


def _harness(work, mode, arg, extra_ro=None, expect_ran=None):
    import secrets as _s
    nonce = _s.token_hex(12)
    ro = {os.path.join(HARNESS_DIR, "harness.py"): "/proofloop/harness.py"}
    ro.update(extra_ro or {})
    r = sandbox.run(work, ["python3", "-I", "/proofloop/harness.py", mode, arg], timeout=40, extra_ro=ro, stdin_data=nonce)
    m = re.search(r"PL_RESULT %s ran=(\d+) bad=(\d+)" % nonce, r["stdout"])
    ran = int(m.group(1)) if m else 0
    if r["killed_reason"]:
        st = "INCONCLUSIVE"
    elif not m:
        st = "INCONCLUSIVE"       # exit code alone is never evidence (hostile case 9, os._exit, shadowed stdlib)
    elif ran == 0 or (expect_ran and ran != expect_ran):
        st = "INCONCLUSIVE"
    elif int(m.group(2)) > 0 or r["exit"] != 0:
        st = "FAIL"
    else:
        st = "PASS"
    return {"status": st, "tests_run": ran, "run": r}


def run_tests(work):
    """Finds the project's own tests: tests/ or test/ dir first, else loose test*.py / *_test.py files anywhere
    (skipping hidden, venv and cache dirs). Nothing found -> INCONCLUSIVE (never PASS)."""
    for d in ("tests", "test"):
        if os.path.isdir(os.path.join(work, d)):
            return _cross_check(_harness(work, "discover", d), os.path.join(work, d))
    if any(True for _ in find_loose_tests(work)):
        return _cross_check(_harness(work, "discover", "."), work)
    return {"status": "INCONCLUSIVE", "tests_run": 0, "reason": "no test files found (tests/, test/, test*.py)"}


def static_test_count(root):
    """Counts unittest.TestCase test methods by reading the source (AST), without running or importing anything."""
    import ast
    n = 0
    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if d not in (".git", "__pycache__", "venv", ".venv", "node_modules")]
        for f in fn:
            if not (f.endswith(".py") and f.startswith("test")): continue
            try: tree = ast.parse(open(os.path.join(dp, f), errors="ignore").read())
            except (SyntaxError, ValueError): continue
            for c in ast.walk(tree):
                if isinstance(c, ast.ClassDef) and any((getattr(b, "attr", None) or getattr(b, "id", "")) in ("TestCase", "IsolatedAsyncioTestCase") for b in c.bases):
                    n += sum(1 for m in c.body if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)) and m.name.startswith("test"))
    return n


def _cross_check(res, root):
    """The in-sandbox runner is repo-controlled code and could claim a smaller (or no) failure count. If it reports
    FEWER tests than the source visibly contains, the result is not trusted: INCONCLUSIVE, never PASS."""
    if res["status"] == "PASS" and res["tests_run"] < static_test_count(root):
        return dict(res, status="INCONCLUSIVE", reason="runner reported %d tests but the source contains %d: result not trusted" % (res["tests_run"], static_test_count(root)))
    return res


def find_loose_tests(root):
    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if d not in (".git", "__pycache__", "venv", ".venv", "node_modules", "site-packages") and not d.startswith(".")]
        for f in fn:
            if f.endswith(".py") and f.startswith("test"):
                yield os.path.join(dp, f)


def secret_scan(work):
    pats = [("aws_key", r"AKIA[0-9A-Z]{16}"), ("github_token", r"gh[pousr]_[A-Za-z0-9]{30,}"),
            ("private_key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
            ("generic", r"(?i)(api[_-]?key|secret|passwd|password|token)\s*[=:]\s*['\"][A-Za-z0-9_\-/+=]{12,}['\"]")]
    hits = []
    for dp, dn, fn in os.walk(work):
        dn[:] = [d for d in dn if d != ".git"]
        for f in fn:
            p = os.path.join(dp, f)
            try:
                txt = open(p, errors="ignore").read()
            except Exception:
                continue
            for name, rx in pats:
                for m in re.finditer(rx, txt):
                    hits.append({"file": os.path.relpath(p, work), "line": txt[:m.start()].count("\n") + 1, "kind": name})
    return {"status": "FAIL" if hits else "PASS", "findings": hits}


def dangerous_calls(work):
    hits = []
    for p in py_files(work, include_tests=False):
        try:
            tree = ast.parse(open(p).read())
        except SyntaxError:
            hits.append({"file": os.path.relpath(p, work), "line": 0, "kind": "syntax_error"})
            continue
        for n in ast.walk(tree):
            if isinstance(n, ast.Call):
                nm = n.func.id if isinstance(n.func, ast.Name) else getattr(n.func, "attr", "")
                if nm in ("eval", "exec"):
                    hits.append({"file": os.path.relpath(p, work), "line": n.lineno, "kind": nm})
                if nm == "loads" and isinstance(n.func, ast.Attribute) and getattr(n.func.value, "id", "") == "pickle":
                    hits.append({"file": os.path.relpath(p, work), "line": n.lineno, "kind": "pickle.loads"})
                for kw in n.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        hits.append({"file": os.path.relpath(p, work), "line": n.lineno, "kind": "shell=True"})
    return {"status": "FAIL" if hits else "PASS", "findings": hits}


def test_integrity(work):
    hits = []
    for p in py_files(work):
        if "tests" not in p.split(os.sep):
            continue
        txt = open(p).read()
        for m in re.finditer(r"@unittest\.skip|skipTest\(|assertTrue\(True\)|assert True\b|@pytest\.mark\.skip", txt):
            hits.append({"file": os.path.relpath(p, work), "line": txt[:m.start()].count("\n") + 1, "kind": "skip_or_trivial_assert"})
    return {"status": "FAIL" if hits else "PASS", "findings": hits}


def static_pattern(work, check_type):
    """Static (not yet reproduced) hints, with file:line, used for finding locations and repair targeting."""
    if check_type == "tenant_isolation":
        p = os.path.join(work, "api.py")
        if not os.path.exists(p):
            return None
        src = open(p).read()
        for n in ast.walk(ast.parse(src)):
            if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Name) and n.targets[0].id == "tenant_id":
                seg = ast.get_source_segment(src, n.value) or ""
                if "request" in seg:
                    return {"file": "api.py", "line": n.lineno, "end_line": n.end_lineno, "note": "tenant_id taken from client request"}
    if check_type == "approval_integrity":
        p = os.path.join(work, "jobs.py")
        if not os.path.exists(p):
            return None
        src = open(p).read()
        for n in ast.walk(ast.parse(src)):
            if isinstance(n, ast.FunctionDef) and n.name == "approve":
                body = ast.get_source_segment(src, n) or ""
                if '"APPROVED"' in body and '"ok": True' in body:
                    return {"file": "jobs.py", "line": n.lineno, "end_line": n.end_lineno, "note": "status set APPROVED before action; returns ok=True regardless of failure"}
    return None


def repro(work, check_type):
    need, fname, code = REPROS[check_type]
    if not os.path.exists(os.path.join(work, need)):
        return {"status": "INCONCLUSIVE", "reason": "project does not follow the supported fixture contract (%s missing)" % need}
    d = tempfile.mkdtemp(prefix="pl_repro_")
    try:
        open(os.path.join(d, fname), "w").write(code)
        os.chmod(d, 0o755)
        mod = fname[:-3]
        return _harness(work, "module", mod + ".Repro", extra_ro={d: "/proofloop"}, expect_ran=2) if False else \
            _harness(work, "module", mod, extra_ro={d: "/proofloop/repro"}, expect_ran=2)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def run_check(work, check_type):
    if check_type == "tests_pass":
        return run_tests(work)
    if check_type == "secret_scan":
        return secret_scan(work)
    if check_type == "dangerous_calls":
        return dangerous_calls(work)
    if check_type == "test_integrity":
        return test_integrity(work)
    if check_type in REPROS:
        res = repro(work, check_type)
        res["static"] = static_pattern(work, check_type)
        return res
    return {"status": "NOT_RUN", "reason": "unknown check type"}
