"""CP9: runs a project's OWN pytest-style tests inside the sandbox when pytest is not installed (no network, no pip).
A small stand-in covers the common subset: plain test functions, Test classes, unittest.TestCase, fixtures (incl. yield and
conftest.py), parametrize, raises, approx, skip, monkeypatch, tmp_path. Anything else is reported as 'unsupported', never as pass."""
import sys, os, re, types, importlib, importlib.util, inspect, itertools, signal, tempfile, shutil, unittest, math


class Skipped(Exception): pass
class Failed(AssertionError): pass


class _Raises:
    def __init__(self, exc, match=None): self.exc, self.match, self.value = exc, match, None
    def __enter__(self): return self
    def __exit__(self, t, v, tb):
        if t is None: raise Failed("DID NOT RAISE")
        if not issubclass(t, self.exc): return False
        if self.match and not re.search(self.match, str(v)): raise Failed("raise message did not match")
        self.value = v; return True


class _Approx:
    def __init__(self, x, rel=1e-6, abs=1e-12): self.x, self.rel, self.abs = x, rel, abs
    def __eq__(self, o): return math.isclose(o, self.x, rel_tol=self.rel, abs_tol=self.abs)


class _Mark:
    def __getattr__(self, name):
        def deco(*a, **k):
            if name == "parametrize": return lambda f: (f.__dict__.setdefault("_pl_params", []).append((a, k)), f)[1]
            if name in ("skip", "skipif", "xfail") and not (len(a) == 1 and callable(a[0])):
                def d(f): f._pl_skip = True; return f
                return d
            if len(a) == 1 and callable(a[0]) and not k: return a[0]
            return lambda f: f
        return deco


def _fixture(*a, **k):
    if len(a) == 1 and callable(a[0]) and not k: a[0]._pl_fixture = True; return a[0]
    def d(f): f._pl_fixture = True; return f
    return d


def _install_pytest():
    m = types.ModuleType("pytest")
    m.raises, m.approx, m.mark, m.fixture = _Raises, _Approx, _Mark(), _fixture
    def skip(reason="", **k): raise Skipped(reason)
    def fail(reason="", **k): raise Failed(reason)
    m.skip, m.fail, m.importorskip = skip, fail, (lambda name, *a, **k: importlib.import_module(name))
    sys.modules["pytest"] = m


class _Monkey:
    def __init__(self): self.undo = []
    def setattr(self, t, n=None, v=None, raising=True):
        if isinstance(t, str): mod, _, attr = t.rpartition("."); v = n; t = importlib.import_module(mod); n = attr
        self.undo.append((t, n, getattr(t, n, None), hasattr(t, n))); setattr(t, n, v)
    def setenv(self, k, v): self.undo.append((os.environ, k, os.environ.get(k), k in os.environ)); os.environ[k] = str(v)
    def delenv(self, k, raising=True):
        self.undo.append((os.environ, k, os.environ.get(k), k in os.environ)); os.environ.pop(k, None)
    def chdir(self, p): self.undo.append(("cwd", os.getcwd())); os.chdir(p)
    def close(self):
        for u in reversed(self.undo):
            if u[0] == "cwd": os.chdir(u[1]); continue
            t, n, old, had = u
            if t is os.environ:
                if had: os.environ[n] = old
                else: os.environ.pop(n, None)
            elif had: setattr(t, n, old)
            else: delattr(t, n)


class TO(Exception): pass
def _alarm(*a): raise TO()


def _load(path, root):
    rel = os.path.relpath(path, root)[:-3].replace(os.sep, ".")
    try: return importlib.import_module(rel)
    except ImportError:
        # test folders without __init__.py: load by file path, with the file's own folder importable (pytest "rootdir" behaviour)
        d = os.path.dirname(path)
        if d not in sys.path: sys.path.insert(0, d)
        spec = importlib.util.spec_from_file_location("pl_t_" + rel.replace(".", "_"), path)
        m = importlib.util.module_from_spec(spec); sys.modules[spec.name] = m; spec.loader.exec_module(m); return m


def collect(root):
    tdirs = [os.path.join(root, d) for d in ("tests", "test") if os.path.isdir(os.path.join(root, d))]
    files = []
    for d in tdirs:
        for dp, dn, fn in os.walk(d):
            dn[:] = sorted(x for x in dn if not x.startswith((".", "__")) and x not in ("node_modules", "venv", ".venv"))
            for f in sorted(fn):
                if re.match(r"(test_.*|.*_test)\.py$", f): files.append(os.path.join(dp, f))
    for f in sorted(os.listdir(root)):
        if re.match(r"test_.*\.py$", f) and os.path.join(root, f) not in files: files.append(os.path.join(root, f))
    return files


def run_all(root="/work", per_test=5, budget=60, only=None, slow=1.0):
    import time
    t0 = time.time()
    try: import pytest  # noqa
    except ImportError: _install_pytest()
    sys.path.insert(0, root); sys.path.append("/deps")
    if os.path.isdir(os.path.join(root, "src")): sys.path.insert(1, os.path.join(root, "src"))
    try:
        sys.path.append("/proofloop"); import stubimports; stubimports.install(root)
    except ImportError: pass
    signal.signal(signal.SIGALRM, _alarm)
    res, unsupported = {}, []
    confs = {}
    _dirs = set()
    for f in collect(root):
        d = os.path.dirname(f)
        while len(d) >= len(root): _dirs.add(d); d = os.path.dirname(d)
    for d in sorted(_dirs):
        cp = os.path.join(d, "conftest.py")
        if os.path.isfile(cp):
            try: confs[d] = _load(cp, root)
            except BaseException: pass
    for path in collect(root):
        rel = os.path.relpath(path, root)
        try: mod = _load(path, root)
        except BaseException as e: res[rel + "::<import>"] = "unsupported"; continue
        fixtures = {}
        _anc, _d = [], os.path.dirname(path)
        while len(_d) >= len(root): _anc.append(_d); _d = os.path.dirname(_d)
        for src in [confs.get(x) for x in reversed(_anc)] + [mod]:
            if src: fixtures.update({n: o for n, o in vars(src).items() if getattr(o, "_pl_fixture", False)})
        items = []
        for n, o in vars(mod).items():
            if n.startswith("test") and inspect.isfunction(o): items.append((n, o, None))
            elif n.startswith("Test") and inspect.isclass(o):
                if issubclass(o, unittest.TestCase): continue
                for mn, mo in vars(o).items():
                    if mn.startswith("test") and inspect.isfunction(mo): items.append((n + "::" + mn, mo, o))
        for cn, co in list(vars(mod).items()):
            if not (isinstance(co, type) and issubclass(co, unittest.TestCase) and co.__module__ == mod.__name__): continue
            for mn in sorted(x for x in dir(co) if x.startswith("test") and callable(getattr(co, x))):
                tid = rel + "::" + cn + "::" + mn
                if only is not None and tid not in only: continue
                if time.time() - t0 > budget: res[tid] = "unsupported"; continue
                if re.search(r"load|soak|bench|perf|stress|slow|network|live", tid, re.I): res[tid] = "unsupported"; continue
                try:
                    signal.alarm(per_test); _t = time.time()
                    tr = unittest.TestResult(); co(mn).run(tr); signal.alarm(0)
                    res[tid] = "skip" if tr.skipped else ("pass" if tr.wasSuccessful() and (only is not None or time.time() - _t <= slow) else ("slow" if tr.wasSuccessful() else "fail"))
                except BaseException: signal.alarm(0); res[tid] = "fail"
        if not items and not any(isinstance(o, type) and issubclass(o, unittest.TestCase) for o in vars(mod).values()):
            tid = rel + "::<script>"
            if only is None or tid in only:
                import runpy, io, contextlib
                try:
                    signal.alarm(per_test * 2); _t = time.time()
                    with contextlib.redirect_stdout(io.StringIO()): runpy.run_path(path, run_name="__main__")
                    signal.alarm(0); res[tid] = "pass" if (only is not None or time.time() - _t <= slow * 3) else "slow"
                except SystemExit as e: signal.alarm(0); res[tid] = "pass" if e.code in (0, None) else "fail"
                except BaseException: signal.alarm(0); res[tid] = "fail"
        for name, fn, cls in items:
            if time.time() - t0 > budget: res[rel + "::" + name] = "unsupported"; continue
            pars = list(fn.__dict__.get("_pl_params", []))
            combos = [{}]
            for a, k in pars:
                names = [x.strip() for x in a[0].split(",")] if isinstance(a[0], str) else list(a[0])
                vals = a[1]
                combos = [dict(c, **(dict(zip(names, v if len(names) > 1 else [v])))) for c in combos for v in vals]
            for ci, extra in enumerate(combos):
                tid = rel + "::" + name + ("[%d]" % ci if len(combos) > 1 else "")
                if only is not None and tid not in only: continue
                if getattr(fn, "_pl_skip", False): res[tid] = "skip"; continue
                teardowns, mk, tmp = [], None, None
                if re.search(r"load|soak|bench|perf|stress|slow|network|live", tid, re.I): res[tid] = "unsupported"; continue
                try:
                    def get(pn, stack=()):
                        nonlocal mk, tmp
                        if pn in extra: return extra[pn]
                        if pn == "monkeypatch": mk = mk or _Monkey(); return mk
                        if pn in ("tmp_path", "tmpdir"):
                            tmp = tmp or tempfile.mkdtemp(prefix="pl_tmp_"); 
                            import pathlib; return pathlib.Path(tmp)
                        if pn in fixtures and pn not in stack:
                            f = fixtures[pn]; kw = {p: get(p, stack + (pn,)) for p in inspect.signature(f).parameters}
                            r = f(**kw)
                            if inspect.isgenerator(r):
                                v = next(r); teardowns.append(r); return v
                            return r
                        raise LookupError(pn)
                    sig = [p for p in inspect.signature(fn).parameters if p != "self"]
                    kw = {p: get(p) for p in sig}
                    signal.alarm(per_test); _t = time.time()
                    target = fn if cls is None else getattr(cls(), fn.__name__)
                    target(**kw) if cls is None else target(**kw)
                    signal.alarm(0); res[tid] = "pass" if (only is not None or time.time() - _t <= slow) else "slow"
                except LookupError: signal.alarm(0); res[tid] = "unsupported"
                except Skipped: signal.alarm(0); res[tid] = "skip"
                except TO: res[tid] = "fail"
                except BaseException: signal.alarm(0); res[tid] = "fail"
                finally:
                    for g in teardowns:
                        try: next(g)
                        except BaseException: pass
                    if mk: mk.close()
                    if tmp: shutil.rmtree(tmp, ignore_errors=True)
    return res


if __name__ == "__main__":
    import json
    nonce = sys.stdin.read().strip(); os.chdir("/work")
    only = None
    if len(sys.argv) > 1:
        only = set(json.load(open(sys.argv[1]))["pass"])
    r = run_all("/work", only=only)
    try: st = list(sys.modules["stubimports"].STUBBED)
    except Exception: st = []
    sys.stdout.write("\nPL_OWN %s %s\n" % (nonce, json.dumps({"results": r, "stubbed": st})))
