# Runs INSIDE the sandbox: records what the project's functions do on edge inputs (characterization snapshot).
# python3 -I /proofloop/evalprobe.py   (nonce on stdin). Never calls anything over a network (sandbox has none).
import sys, os, ast, json, importlib, signal, itertools, inspect
nonce = sys.stdin.read().strip()
import fcntl; _OUT = os.fdopen(fcntl.fcntl(1, fcntl.F_DUPFD, 500), "w")      # kept apart: probed project code must not be able to close or hijack our result channel
os.chdir("/work"); sys.path.append("/work"); sys.path.append("/work/src") if os.path.isdir("/work/src") else None; sys.path.append("/proofloop"); sys.path.append("/deps")
import stubimports; stubimports.install()
NETWORK = {"openai", "anthropic", "google", "requests", "httpx", "urllib3", "socket", "aiohttp", "boto3", "groq", "cohere"}
RISKY_NAME = ("hash", "digest", "encrypt", "sign", "password", "token", "uuid", "random", "salt", "nonce", "otp", "now", "time", "remove", "delete", "write", "send", "exec", "run", "kill", "drop", "wipe", "post", "upload", "save", "main", "serve", "start")
BY_NAME = {"method": ["GET", "POST", "DELETE"], "path": ["/", "/items", "/items/1", "/nope"], "body": [None, {}, {"name": "x"}],
           "name": ["", "a", "Ada Lovelace"], "text": ["", "hello world", "  spaced  "], "s": ["", "abc", "Hello World"], "prompt": ["hi", "what is 2+2?"],
           "xs": [[], [1], [3, 1, 2], [1, 2, 3, 4]], "items": [[], [1], [3, 1, 2], [1, 2, 3, 4]], "values": [[], [5], [3, 1, 2], [1, 2, 3, 4]], "nums": [[], [2], [3, 1, 2], [1, 2, 3, 4]],
           "n": [-1, 0, 1, 3, 5, 10], "k": [-1, 0, 1, 3, 5], "count": [-1, 0, 1, 3, 5], "size": [-1, 0, 1, 3, 5], "limit": [-1, 0, 1, 3, 5],
           "x": [-1, 0, 1, 5, 10, 15], "y": [-1, 0, 1, 5, 10], "lo": [-1, 0, 5], "hi": [0, 5, 10], "a": [-1, 0, 1, 5], "b": [-1, 0, 1, 5], "amount": [0, 1, 99, -5], "price": [0, 1, 99, -5]}
BY_ANN = {"int": [0, 1, -1, 7], "float": [0.0, 2.5, -1.5], "str": ["", "a", "Hello World"], "list": [[], [1, 2, 3]], "dict": [{}, {"a": 1}], "bool": [True, False]}
GENERIC = [0, 1, -1, 3, "", "abc", None, [], [1, 2, 3]]


def _fds():
    try: return set(os.listdir("/proc/self/fd"))
    except OSError: return set()
_FD0 = _fds()
_BAD = set()


class TO(Exception): pass
def _alarm(*a): raise TO()
signal.signal(signal.SIGALRM, _alarm)


import re as _re
TEXTY = {"query", "q", "question", "text", "sentence", "message", "msg", "prompt", "title", "line", "doc", "content", "s", "name", "label", "phrase", "claim", "answer"}
def harvest():
    """realistic sentences already present in the project's own docs/code (3-14 words), so text functions get meaningful input"""
    out = []
    try: out += [l.strip() for l in open("/work/.pl_harvest.txt").read().splitlines() if l.strip()]
    except OSError: pass
    for dp, dn, fn in os.walk("/work"):
        dn[:] = sorted(d for d in dn if d not in (".git", "__pycache__", "node_modules", "venv", ".venv", "data", "proofloop_evals"))
        for f in sorted(fn):
            p_ = os.path.join(dp, f)
            try:
                if f.lower().endswith((".md", ".txt")) and os.path.getsize(p_) < 200000:
                    for ln in open(p_, errors="ignore").read().splitlines():
                        ln = ln.strip(" -*>`#\t")
                        if 3 <= len(ln.split()) <= 14 and len(ln) <= 120 and _re.fullmatch(r"[A-Za-z0-9 ,.'?%$/()-]+", ln): out.append(ln)
                elif f.endswith(".py") and os.path.getsize(p_) < 200000:
                    for n in ast.walk(ast.parse(open(p_, errors="ignore").read())):
                        if isinstance(n, ast.Constant) and isinstance(n.value, str) and 3 <= len(n.value.split()) <= 14 and len(n.value) <= 120 and _re.fullmatch(r"[A-Za-z0-9 ,.'?%$/()-]+", n.value): out.append(n.value)
            except Exception: pass
    seen, uniq = set(), []
    for x in out:
        if x not in seen: seen.add(x); uniq.append(x)
    step = max(1, len(uniq) // 24)
    return uniq[::step][:24]
HARV = harvest()


def call_sites():
    """literal arguments the project itself passes to its functions (tests, scripts, docs examples): realistic inputs for free"""
    out = {}
    for dp, dn, fn in os.walk("/work"):
        dn[:] = sorted(d for d in dn if d not in (".git", "__pycache__", "node_modules", "venv", ".venv", "data", "proofloop_evals", "proofloop_regress"))
        for f in sorted(fn):
            if not f.endswith(".py"): continue
            p_ = os.path.join(dp, f)
            try:
                if os.path.getsize(p_) > 300000: continue
                for n in ast.walk(ast.parse(open(p_, errors="ignore").read())):
                    if isinstance(n, ast.Call) and not n.keywords and n.args:
                        nm = n.func.id if isinstance(n.func, ast.Name) else n.func.attr if isinstance(n.func, ast.Attribute) else None
                        if not nm: continue
                        try: a = [ast.literal_eval(x) for x in n.args]
                        except Exception: continue
                        if len(json.dumps(a, default=str)) < 300 and a not in out.setdefault(nm, []) and len(out[nm]) < 12: out[nm].append(a)
            except Exception: pass
    return out
SITES = call_sites()


OBJECTY = {"scheme", "profile", "record", "item", "data", "config", "cfg", "row", "entry", "obj", "d", "payload", "user", "rule", "doc", "event", "order", "account", "params", "options", "ctx", "context", "state", "result", "response", "request", "info"}
_OBJ = {"n": -1, "v": []}
def objpool():
    """dict values the project itself defines (module-level tables and lists of dicts): realistic structured inputs"""
    mods = [m for m in list(sys.modules.values()) if str(getattr(m, "__file__", "") or "").startswith("/work/") and "proofloop_" not in str(m.__file__)]
    if len(mods) == _OBJ["n"]: return _OBJ["v"]
    out = []
    for m in mods:
        for k, v in list(vars(m).items()):
            if k.startswith("_") or inspect.ismodule(v) or inspect.isclass(v) or callable(v): continue
            cands = [v] if isinstance(v, dict) else [x for x in (v if isinstance(v, (list, tuple)) else []) if isinstance(x, dict)][:4]
            if isinstance(v, dict): cands += [x for x in list(v.values())[:4] if isinstance(x, dict)]
            for c in cands:
                try:
                    r = repr(c)
                    if len(r) < 2500 and ast.literal_eval(r) == c and c not in out: out.append(c)
                except Exception: pass
    out.sort(key=lambda c: len(repr(c)))
    _OBJ["n"], _OBJ["v"] = len(mods), out[:8]
    return _OBJ["v"]


def pool(p):
    if (p.name in OBJECTY or (isinstance(p.annotation, str) and p.annotation == "dict") or getattr(p.annotation, "__name__", "") == "dict") and p.name not in BY_NAME:
        ob = objpool()
        if ob: return ob + [{}]
    if p.name in TEXTY and HARV: return HARV + BY_NAME.get(p.name, ["", "abc"])
    if p.name in BY_NAME: return BY_NAME[p.name]
    ann = p.annotation if isinstance(p.annotation, str) else getattr(p.annotation, "__name__", "")
    if ann in BY_ANN: return BY_ANN[ann]
    if p.default is not inspect.Parameter.empty and p.default is not None: return [p.default, GENERIC[0], GENERIC[1]]
    return GENERIC


def modules():
    out = []
    for dp, dn, fn in os.walk("/work"):
        dn[:] = sorted(d for d in dn if d not in (".git", "__pycache__", "tests", "test", "proofloop_evals", "venv", ".venv", "node_modules"))
        for f in sorted(fn):
            if f.endswith(".py") and not f.startswith(("test_", "setup", "conftest", "_")) or f == "__init__.py" and False:
                rel = os.path.relpath(os.path.join(dp, f), "/work")[:-3].replace(os.sep, ".")
                if rel.startswith("src.") and os.path.isdir("/work/src"): rel = rel[4:]      # src layout: import as the installed package name
                out.append((rel, os.path.join(dp, f)))
    return out


def argrepr(v):
    r = repr(v)
    return r if len(r) <= 3000 else None


def jsonable(v):
    import hashlib
    try:
        import datetime
        r = repr(v).replace(datetime.date.today().isoformat(), "<TODAY>")
        return r if len(r) <= 200 else "sha1:" + hashlib.sha1(r.encode("utf-8", "replace")).hexdigest() + ":" + r[:60]
    except Exception: return "<unrepr>"


cases, imports = [], []
for mod, path in modules()[:40]:
    try:
        tree = ast.parse(open(path, "rb").read())
    except Exception:
        imports.append([mod, "SyntaxError"]); continue
    mods_used = {(n.names[0].name if isinstance(n, ast.Import) else (n.module or "")).split(".")[0] for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom))}
    if mods_used & NETWORK:
        imports.append([mod, "SKIPPED_NETWORK"]); continue
    try:
        signal.alarm(3); m = importlib.import_module(mod); signal.alarm(0)
    except BaseException as e:
        signal.alarm(0); imports.append([mod, "ImportError:" + type(e).__name__]); continue
    imports.append([mod, "ok"])
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and not node.name.startswith("_") and not any(t in RISKY_NAME for t in node.name.lower().split('_')):
            fn = getattr(m, node.name, None)
            if not callable(fn): continue
            try: sig = inspect.signature(fn)
            except (ValueError, TypeError): continue
            params = [p for p in sig.parameters.values() if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD) and (p.default is inspect.Parameter.empty or p.name in BY_NAME)]
            if len(params) > 4: continue
            pools = [pool(p) for p in params]
            combos = list(itertools.islice(itertools.product(*pools), 0, 400))
            seeded = [tuple(a) for a in SITES.get(node.name, []) if len(a) == len(params)]
            combos = seeded + combos
            step = max(1, (len(combos) - len(seeded)) // 60)
            for args in (seeded + combos[len(seeded)::step][:60]):
                import copy
                a = copy.deepcopy(list(args))
                try:
                    signal.alarm(2); r = fn(*a); signal.alarm(0); out = ["ok", jsonable(r)]
                except TO: out = ["timeout", ""]
                except BaseException as e: signal.alarm(0); out = ["raise", type(e).__name__]
                if _FD0 - _fds(): _BAD.add((mod, node.name)); break
                if out[0] == "timeout": continue
                try:                         # nondeterministic behaviour is not a stable baseline: drop it
                    signal.alarm(2); r2 = fn(*copy.deepcopy(list(args))); signal.alarm(0)
                    if out[0] == "ok" and jsonable(r2) != out[1]: continue
                except BaseException: signal.alarm(0)
                if ' at 0x' in json.dumps(out): continue
                ar = argrepr(list(args))
                if ar is None: continue
                cases.append([mod, node.name, ar, out])

def run_case(mod, qual, ctor, args):
    """one fresh object per call; returns ['ok'|'raise'|'timeout', ...]"""
    import copy
    out = None
    try:
        signal.alarm(2)
        m = importlib.import_module(mod)
        try: obj = getattr(m, qual[0])(*copy.deepcopy(ctor)); f = getattr(obj, qual[1])
        except BaseException: signal.alarm(0); return None
        r = f(*copy.deepcopy(args)); signal.alarm(0); out = ["ok", jsonable(r)]
    except TO: out = ["timeout", ""]
    except BaseException as e: signal.alarm(0); out = ["raise", type(e).__name__]
    return out


for mod, path in modules()[:40]:
    if not any(i[0] == mod and i[1] == "ok" for i in imports): continue
    try: tree = ast.parse(open(path, "rb").read())
    except Exception: continue
    for node in tree.body:
        if not isinstance(node, ast.ClassDef) or node.name.startswith("_"): continue
        m = sys.modules.get(mod); cls = getattr(m, node.name, None)
        if cls is None or not inspect.isclass(cls): continue
        try: csig = inspect.signature(cls)
        except (ValueError, TypeError): continue
        cps = [p for p in csig.parameters.values() if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD) and p.default is inspect.Parameter.empty]
        if len(cps) > 2: continue
        ctor = [pool(p)[0] for p in cps]
        for fnode in node.body:
            if not isinstance(fnode, ast.FunctionDef) or fnode.name.startswith("_") or any(t in RISKY_NAME for t in fnode.name.lower().split('_')): continue
            meth = getattr(cls, fnode.name, None)
            if not callable(meth): continue
            try: sig = inspect.signature(meth)
            except (ValueError, TypeError): continue
            ps = [p for p in list(sig.parameters.values())[1:] if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD) and p.default is inspect.Parameter.empty]
            if len(ps) > 3: continue
            combos = list(itertools.islice(itertools.product(*[pool(p) for p in ps]), 0, 200))
            seeded = [tuple(a) for a in SITES.get(fnode.name, []) if len(a) == len(ps)]
            for args in (seeded + combos[::max(1, len(combos) // 16)][:16]):
                o1 = run_case(mod, (node.name, fnode.name), ctor, list(args))
                if _FD0 - _fds(): _BAD.add((mod, node.name + "." + fnode.name)); break
                if o1 is None or o1[0] == "timeout": continue
                o2 = run_case(mod, (node.name, fnode.name), ctor, list(args))
                if o1 != o2 or ' at 0x' in json.dumps(o1): continue
                ar, cr = argrepr(list(args)), argrepr(ctor)
                if ar is None or cr is None: continue
                try: ast.literal_eval(ar); ast.literal_eval(cr)
                except Exception: continue
                cases.append([mod, node.name + "." + fnode.name, ar, o1, cr])
cases = [c for c in cases if (c[0], c[1]) not in _BAD]
_per = {}
_trim = []
for c in cases:
    k = (c[0], c[1]); _per[k] = _per.get(k, 0) + 1
    if _per[k] <= 14 or (c[3][0] == "ok" and _per[k] <= 20): _trim.append(c)
cases = _trim

def _doc_baseline():
    """Per-example doctest results of README/docs on the ORIGINAL code, so later runs can demand that every example that passed still passes."""
    import doctest, io
    res = {}
    class R(doctest.DocTestRunner):
        def __init__(s, *a, **k): super().__init__(*a, **k); s.bad = set()
        def report_failure(s, out, test, example, got): s.bad.add(test.examples.index(example))
        def report_unexpected_exception(s, out, test, example, exc_info): s.bad.add(test.examples.index(example))
        def report_start(s, *a): pass
        def report_success(s, *a): pass
    for dp, dn, fn in os.walk("/work"):
        dn[:] = [d for d in dn if d not in (".git", "node_modules", "proofloop_evals", "proofloop_regress", "__pycache__", ".venv", "venv")]
        for f in fn:
            if f.lower().endswith((".md", ".rst", ".txt")) and (f.lower().startswith("readme") or "docs" in dp.split(os.sep)):
                p = os.path.join(dp, f)
                try: txt = open(p, errors="ignore").read()
                except OSError: continue
                if ">>>" not in txt: continue
                bad, n = set(), 0
                for _ in range(2):          # twice: an example that differs between runs (clock, randomness) is not a stable baseline
                    try:
                        t = doctest.DocTestParser().get_doctest(txt, {}, f, p, 0); n = len(t.examples)
                        r = R(optionflags=doctest.ELLIPSIS | doctest.NORMALIZE_WHITESPACE, verbose=False)
                        signal.alarm(20)
                        try: r.run(t, out=lambda x: None, clear_globs=True)
                        finally: signal.alarm(0)
                        bad |= r.bad
                    except BaseException: bad |= set(range(n))
                res[os.path.relpath(p, "/work")] = {"n": n, "failed": sorted(bad)}
    return res

try: _docs = _doc_baseline()
except BaseException: _docs = {}
_OUT.write("\nPL_PROBE %s %s\n" % (nonce, json.dumps({"imports": imports, "cases": cases[:2400], "stubbed": list(stubimports.STUBBED), "docs": _docs})))
_OUT.flush()
