"""CP18: free local reviewer. HEURISTIC, rule-based data-flow pass (not an LLM, no network, no cost).
Follows values from function parameters / input() / sys.argv / request.* through assignments into risky calls, and shows the chain.
Cleaners that stop a flow: int(), float(), shlex.quote(), os.path.basename(), re.escape(), and list-form subprocess arguments.
It misses flows through attributes, containers, other functions and loops: that is why it is labelled heuristic."""
import ast, os
from . import reflib

SOURCES_CALL = {"input", "sys.stdin.read", "sys.stdin.readline"}
SOURCE_ATTR = ("sys.argv", "request.args", "request.form", "request.json", "request.values", "request.data", "request.GET", "request.POST")
CLEAN = {"int", "float", "bool", "len", "shlex.quote", "os.path.basename", "re.escape", "str.isdigit", "uuid.UUID", "ipaddress.ip_address"}
SHELL_FN = {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput"}
SUBP = {"subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output", "subprocess.Popen"}

def _names(e):
    return [n.id for n in ast.walk(e) if isinstance(n, ast.Name)]

def _tainted_expr(e, taint, chain):
    if isinstance(e, ast.Call):
        f = reflib._name(e.func)
        if f in CLEAN: return None
        if f in SOURCES_CALL: return "value from %s()" % f
    if isinstance(e, ast.Attribute) or isinstance(e, ast.Subscript) or isinstance(e, ast.Name):
        nm = reflib._name0(e.value if isinstance(e, ast.Subscript) else e)
        if any(nm == s or nm.startswith(s + ".") for s in SOURCE_ATTR): return "value from %s" % nm
    if isinstance(e, ast.Name) and e.id in taint: return chain.get(e.id, e.id)
    for ch in ast.iter_child_nodes(e):
        r = _tainted_expr(ch, taint, chain)
        if r: return r
    return None

def review_source(src, fname="<src>"):
    out = []
    try: tree = ast.parse(src)
    except SyntaxError: return out
    reflib._set_alias(tree)
    for fn in [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]:
        taint = {a.arg for a in fn.args.args + fn.args.kwonlyargs if a.arg not in ("self", "cls")}
        chain = {a: "parameter `%s`" % a for a in taint}
        stmts = [n for n in ast.walk(fn) if isinstance(n, (ast.Assign, ast.AugAssign))]
        for _ in range(2):
            for st in stmts:
                val = st.value; r = _tainted_expr(val, taint, chain)
                tg = st.targets if isinstance(st, ast.Assign) else [st.target]
                for t in tg:
                    if isinstance(t, ast.Name):
                        if r and not (isinstance(val, ast.Call) and reflib._name(val.func) in CLEAN):
                            taint.add(t.id); chain.setdefault(t.id, "%s -> `%s`" % (r, t.id))
                        elif not r and t.id in taint and isinstance(st, ast.Assign): taint.discard(t.id)
        for lp in [n for n in ast.walk(fn) if isinstance(n, ast.For)]:
            r = _tainted_expr(lp.iter, taint, chain)
            if r and isinstance(lp.target, ast.Name): taint.add(lp.target.id); chain.setdefault(lp.target.id, "%s -> loop variable `%s`" % (r, lp.target.id))
        assigned = {t.id for st in stmts if isinstance(st, ast.Assign) for t in st.targets if isinstance(t, ast.Name) and not isinstance(st.value, ast.Constant)}
        for c in [n for n in ast.walk(fn) if isinstance(n, ast.Call)]:
            f = reflib._name(c.func); arg0 = c.args[0] if c.args else None
            if arg0 is None: continue
            why = None
            if f in SHELL_FN or (f in SUBP and reflib._true(reflib._kw(c, "shell"))):
                r = _tainted_expr(arg0, taint, chain); why = ("command injection", "A05 Injection") if r else None
            elif f in ("eval", "exec"):
                r = _tainted_expr(arg0, taint, chain); why = ("code injection", "A05 Injection") if r else None
            elif f.endswith((".execute", ".executemany")) and (reflib._dyn(arg0) or (isinstance(arg0, ast.Name) and arg0.id in assigned)):
                r = _tainted_expr(arg0, taint, chain); why = ("SQL injection", "A05 Injection") if r else None
            elif f in ("pickle.loads", "pickle.load"):
                r = _tainted_expr(arg0, taint, chain); why = ("unsafe deserialisation", "A08 Software or Data Integrity Failures") if r else None
            elif f == "open":
                r = _tainted_expr(arg0, taint, chain); why = ("path from user input (path traversal)", "A01 Broken Access Control") if r else None
            if why: out.append(dict(file=fname, line=c.lineno, issue=why[0], owasp="OWASP Top 10 2025 " + why[1], chain="%s -> used in %s()" % (r, f), label="HEURISTIC LOCAL REVIEWER (rule-based, not an LLM)"))
    return out

def review_project(root):
    out = []
    for dp, dn, fn in os.walk(root):
        dn[:] = sorted(d for d in dn if d not in (".git", "__pycache__", "node_modules", "venv", ".venv") and not d.startswith("proofloop_"))
        for f in sorted(fn):
            if f.endswith(".py") and not f.startswith("test_"):
                p = os.path.join(dp, f)
                if os.path.getsize(p) < 500_000: out += review_source(open(p, errors="ignore").read(), os.path.relpath(p, root))
    return out

GOLD = [  # (source, should_flag) OWN set, written for this checkpoint
 ("import os\ndef f(name):\n    os.system('echo ' + name)\n", True),
 ("import os, shlex\ndef f(name):\n    os.system('echo ' + shlex.quote(name))\n", False),
 ("import subprocess\ndef f(n):\n    cmd = f'ls {n}'\n    subprocess.run(cmd, shell=True)\n", True),
 ("import subprocess\ndef f(n):\n    subprocess.run(['ls', n])\n", False),
 ("def f(s):\n    return eval(s)\n", True), ("def f():\n    return eval('1+1')\n", False),
 ("def f(cur, n):\n    cur.execute('select * from t where a=' + n)\n", True),
 ("def f(cur, n):\n    cur.execute('select * from t where a=?', (n,))\n", False),
 ("def f(cur, n):\n    n = int(n)\n    cur.execute(f'select * from t where a={n}')\n", False),
 ("import pickle\ndef f(b):\n    return pickle.loads(b)\n", True),
 ("def f(p):\n    return open(p).read()\n", True), ("import os\ndef f(p):\n    return open(os.path.basename(p)).read()\n", False),
 ("import os\ndef f():\n    q = input()\n    os.system('echo ' + q)\n", True),
 ("import os\ndef f(a):\n    x = a\n    y = x + '!'\n    os.system(y)\n", True),
 ("import os\ndef f(a):\n    x = a\n    x = 'fixed'\n    os.system(x)\n", False),
 ("import os, sys\ndef main():\n    os.system(sys.argv[1])\n", True),
 ("import os\ndef f(self, a):\n    os.system('ls')\n", False),
 ("from subprocess import run\ndef f(a):\n    run(a, shell=True)\n", True),
]
def measure():
    tp = fp = tn = fn = 0
    for src, want in GOLD:
        got = bool(review_source(src))
        tp += want and got; fn += want and not got; fp += (not want) and got; tn += (not want) and not got
    return dict(total=len(GOLD), correct=tp + tn, found="%d/%d" % (tp, tp + fn), false_alarms="%d/%d" % (fp, fp + tn))

HELDOUT = [  # written after GOLD, run once, not tuned on
 ("import os\ndef f(user):\n    cmd = 'ping ' + user\n    os.popen(cmd)\n", True),
 ("import subprocess\ndef f(user):\n    subprocess.check_output('ls ' + user, shell=True)\n", True),
 ("def f(cur, who):\n    q = 'select * from u where n=%s' % who\n    cur.execute(q)\n", True),
 ("def f(cur, who):\n    cur.execute('select * from u where n=%s', (who,))\n", False),
 ("import os\ndef f(n):\n    os.system('echo ' + str(int(n)))\n", False),
 ("import os\nclass A:\n    def f(self, n):\n        self.x = n\n        os.system(self.x)\n", True),
 ("import os\ndef f(items):\n    for i in items:\n        os.system(i)\n", True),
 ("import os\ndef f(a):\n    os.system(helper(a))\n", True),
 ("import pickle\ndef f():\n    return pickle.loads(open('cache.bin','rb').read())\n", False),
 ("def f(x):\n    return exec(x)\n", True),
]
def measure_heldout():
    tp = fp = tn = fn = 0; miss = []
    for src, want in HELDOUT:
        got = bool(review_source(src)); tp += want and got; fn += want and not got; fp += (not want) and got; tn += (not want) and not got
        if got != want: miss.append(src.splitlines()[1][:60] if len(src.splitlines()) > 1 else src[:60])
    return dict(total=len(HELDOUT), correct=tp + tn, found="%d/%d" % (tp, tp + fn), false_alarms="%d/%d" % (fp, fp + tn), misses=miss)
