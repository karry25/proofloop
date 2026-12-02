"""CP1 bug-check engine. Static (AST) checker: it only PARSES repo code, never imports or runs it, and it runs inside
the bwrap sandbox like every other check. Output is a checklist of (file, line, rule id).
Run:  bugcheck.scan(work_dir) -> {"status","findings":[{file,line,rule,msg}],"files":n}
Rules are deliberately narrow (high precision) so false alarms stay low."""
import ast, os, re, sys, json

RULES = {
    "B001": "mutable default argument (shared between calls)",
    "B002": "bare except swallows every error incl. KeyboardInterrupt",
    "B003": "comparison to None with ==/!= (use is / is not)",
    "B004": "assert on a tuple is always true",
    "B005": "open() result not closed (no with block)",
    "B006": "is / is not compared to a str/number literal",
    "B007": "unreachable code after return/raise/continue/break",
    "B008": "range(len(x)+1) indexing x[i] runs past the end",
    "B009": "list changed while looping over it",
    "B010": "shell=True in subprocess call",
    "B011": "eval/exec on non-literal input",
    "B012": "SQL built with string formatting (injection)",
    "B013": "yaml.load without SafeLoader",
    "B014": "except Exception: pass hides every error",
    "B015": "value compared with itself",
    "B016": "possible division by zero: dividing by len() / a count without a guard",
}
_MUT = (ast.List, ast.Dict, ast.Set)
_SQL = re.compile(r"\b(select|insert|update|delete)\b.*\b(from|into|set|where)\b", re.I | re.S)


def _is_call(n, *names):
    f = n.func
    if isinstance(f, ast.Name): return f.id in names
    if isinstance(f, ast.Attribute): return f.attr in names
    return False


def _fn_name(n):
    f = n.func
    return f.id if isinstance(f, ast.Name) else (f.attr if isinstance(f, ast.Attribute) else "")


def _check_tree(tree, rel):
    out = []
    def add(node, rule): out.append({"file": rel, "line": getattr(node, "lineno", 0), "rule": rule, "msg": RULES[rule]})
    with_opens = set()
    for n in ast.walk(tree):
        if isinstance(n, (ast.With, ast.AsyncWith)):
            for it in n.items:
                for sub in ast.walk(it.context_expr): with_opens.add(id(sub))
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            for d in list(n.args.defaults) + [d for d in n.args.kw_defaults if d is not None]:
                if isinstance(d, _MUT) or (isinstance(d, ast.Call) and _fn_name(d) in ("list", "dict", "set")):
                    add(d, "B001")
        if isinstance(n, ast.ExceptHandler):
            if n.type is None: add(n, "B002")
            elif len(n.body) == 1 and isinstance(n.body[0], ast.Pass) and isinstance(n.type, ast.Name) and n.type.id in ("Exception", "BaseException"): add(n.body[0], "B014")
        if isinstance(n, ast.Compare):
            for op, c in zip(n.ops, n.comparators):
                if isinstance(op, (ast.Eq, ast.NotEq)) and isinstance(c, ast.Constant) and c.value is None: add(n, "B003")
                if isinstance(op, (ast.Is, ast.IsNot)) and isinstance(c, ast.Constant) and isinstance(c.value, (str, int, float)) and not isinstance(c.value, bool):
                    add(n, "B006")
            if len(n.ops) == 1 and isinstance(n.ops[0], ast.Eq) and isinstance(n.left, ast.Name) and isinstance(n.comparators[0], ast.Name) and n.left.id == n.comparators[0].id:
                add(n, "B015")
        if isinstance(n, ast.Assert) and isinstance(n.test, ast.Tuple) and n.test.elts: add(n, "B004")
        if isinstance(n, ast.Call):
            if isinstance(n.func, ast.Name) and n.func.id == "open" and id(n) not in with_opens: 
                out.append(("OPEN", n))
            for kw in n.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True: add(n, "B010")
            if isinstance(n.func, ast.Name) and n.func.id in ("eval", "exec") and n.args and not isinstance(n.args[0], ast.Constant):
                add(n, "B011")
            if _fn_name(n) == "load" and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name) and n.func.value.id == "yaml":
                if not any(k.arg == "Loader" for k in n.keywords) and len(n.args) < 2: add(n, "B013")
            if _fn_name(n) in ("execute", "executemany") and n.args:
                a = n.args[0]
                if isinstance(a, ast.JoinedStr) and _SQL.search("".join(v.value for v in a.values if isinstance(v, ast.Constant))): add(n, "B012")
                elif isinstance(a, ast.BinOp) and isinstance(a.op, (ast.Add, ast.Mod)):
                    strs = [x.value for x in ast.walk(a) if isinstance(x, ast.Constant) and isinstance(x.value, str)]
                    if _SQL.search(" ".join(strs)): add(n, "B012")
                elif isinstance(a, ast.Call) and _fn_name(a) == "format" and isinstance(a.func.value, ast.Constant) and isinstance(a.func.value.value, str) and _SQL.search(a.func.value.value):
                    add(n, "B012")
        if isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Div, ast.FloorDiv, ast.Mod)):
            r = n.right
            if isinstance(r, ast.Call) and isinstance(r.func, ast.Name) and r.func.id == "len": out.append(("DIV", n))
            if isinstance(r, ast.Constant) and r.value == 0: add(n, "B016")
        # unreachable code
        for field in ("body", "orelse", "finalbody"):
            blk = getattr(n, field, None)
            if isinstance(blk, list):
                for i, s in enumerate(blk[:-1]):
                    if isinstance(s, (ast.Return, ast.Raise, ast.Continue, ast.Break)):
                        add(blk[i + 1], "B007"); break
        if isinstance(n, ast.For):
            # list modified while iterating
            if isinstance(n.iter, (ast.Name, ast.Attribute)):
                want = ast.dump(n.iter)
                for s in ast.walk(n):
                    if isinstance(s, ast.Call) and isinstance(s.func, ast.Attribute) and s.func.attr in ("remove", "append", "insert", "pop") \
                            and ast.dump(s.func.value) == want:
                        add(s, "B009"); break
            # range(len(x)+1) with x[i]
            it = n.iter
            if isinstance(it, ast.Call) and isinstance(it.func, ast.Name) and it.func.id == "range" and len(it.args) == 1 and isinstance(it.args[0], ast.BinOp) \
                    and isinstance(it.args[0].op, ast.Add) and isinstance(it.args[0].right, ast.Constant) and it.args[0].right.value == 1:
                l = it.args[0].left
                if isinstance(l, ast.Call) and isinstance(l.func, ast.Name) and l.func.id == "len" and l.args and isinstance(l.args[0], ast.Name) and isinstance(n.target, ast.Name):
                    seq, var = l.args[0].id, n.target.id
                    for s in ast.walk(n):
                        if isinstance(s, ast.Subscript) and isinstance(s.value, ast.Name) and s.value.id == seq and isinstance(s.slice, ast.Name) and s.slice.id == var:
                            add(s, "B008"); break
    # resolve deferred rules
    final = []
    parent = {}
    for p_ in ast.walk(tree):
        for c_ in ast.iter_child_nodes(p_): parent[c_] = p_
    def scope(n):
        while n in parent:
            n = parent[n]
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)): return n
        return tree
    guarded_lines = _guarded_div_lines(tree)
    for x in out:
        if isinstance(x, tuple):
            kind, n = x
            if kind == "OPEN":
                if not _open_is_closed(scope(n), n): final.append({"file": rel, "line": n.lineno, "rule": "B005", "msg": RULES["B005"]})
            elif kind == "DIV" and n.lineno not in guarded_lines and not _len_guarded(scope(n), n):
                final.append({"file": rel, "line": n.lineno, "rule": "B016", "msg": RULES["B016"]})
        else:
            final.append(x)
    return final


def _open_is_closed(tree, call):
    """open(...) is fine if assigned to a name that is later .close()d, or used as an argument/chained read (f.read())."""
    for p in ast.walk(tree):
        if isinstance(p, ast.Attribute) and p.value is call and p.attr in ("read", "readlines", "readline"): return True   # open(p).read(): freed at once
        tgt = None
        if isinstance(p, ast.Assign) and p.value is call and len(p.targets) == 1: tgt = p.targets[0]
        elif isinstance(p, ast.AnnAssign) and p.value is call: tgt = p.target       # `f: IO[str] = open(...)` (found by hand-check on python-dotenv)
        if isinstance(tgt, ast.Name):
            nm = tgt.id
            for s in ast.walk(tree):
                if isinstance(s, ast.Call) and isinstance(s.func, ast.Attribute) and s.func.attr == "close" and isinstance(s.func.value, ast.Name) and s.func.value.id == nm:
                    return True
            return False
        if isinstance(p, ast.Return) and p.value is call: return True     # caller owns it
        if isinstance(p, (ast.Call,)) and call in p.args and p.func is not call:  # passed on to something else
            return True
    return False


def _len_guarded(fn, div):
    """x / len(y) is guarded when an earlier `if` in the same function tests y (if not y, if len(y) ..., if y)."""
    name = ast.dump(div.right.args[0]) if div.right.args else None
    for s in ast.walk(fn):
        if isinstance(s, ast.If) and s.lineno < div.lineno:
            if any(ast.dump(x) == name for x in ast.walk(s.test)): return True
    return False


def _guarded_div_lines(tree):
    """Lines of divisions that sit inside an `if` / ternary / and-or testing the same len() or inside try/except ZeroDivisionError."""
    ok = set()
    for n in ast.walk(tree):
        if isinstance(n, (ast.If, ast.IfExp, ast.While)):
            for s in ast.walk(n): 
                if isinstance(s, ast.BinOp): ok.add(s.lineno)
        if isinstance(n, ast.BoolOp):
            for s in ast.walk(n):
                if isinstance(s, ast.BinOp): ok.add(s.lineno)
        if isinstance(n, ast.Try):
            if any(isinstance(h.type, ast.Name) and h.type.id in ("ZeroDivisionError", "Exception", "ArithmeticError") for h in n.handlers if h.type is not None):
                for s in ast.walk(n):
                    if isinstance(s, ast.BinOp): ok.add(s.lineno)
    return ok


def scan_dir(root, include_tests=False):
    findings, files = [], 0
    for dp, dn, fn in os.walk(root):
        dn[:] = sorted(d for d in dn if d not in (".git", "__pycache__", "node_modules", "venv", ".venv", "proofloop_evals", "proofloop_regress"))
        if not include_tests and any(p in ("tests", "test") for p in os.path.relpath(dp, root).split(os.sep)): continue
        for f in sorted(fn):
            if not f.endswith(".py") or (not include_tests and f.startswith("test_")): continue
            p = os.path.join(dp, f)
            if os.path.islink(p) or os.path.getsize(p) > 500_000: continue
            files += 1
            try:
                with open(p, "rb") as fh: tree = ast.parse(fh.read(), p)
            except (SyntaxError, ValueError, MemoryError, RecursionError):
                findings.append({"file": os.path.relpath(p, root), "line": 1, "rule": "B000", "msg": "file does not parse"})
                continue
            findings += _check_tree(tree, os.path.relpath(p, root))
    findings.sort(key=lambda x: (x["file"], x["line"], x["rule"]))
    return {"files": files, "findings": findings}


def main():       # runs INSIDE the sandbox:  python3 -I bugcheck.py /work   (nonce on stdin)
    nonce = sys.stdin.read().strip()
    res = scan_dir(sys.argv[1])
    slim = [[f["file"], f["line"], f["rule"]] for f in res["findings"]]
    total = len(slim)
    while len(json.dumps(slim)) > 3000 and slim: slim.pop()
    print("PL_BUGS %s %s" % (nonce, json.dumps({"files": res["files"], "total": total, "findings": slim})))


def scan(work):
    """Host side: scan `work` inside the sandbox. Missing/garbled output is INCONCLUSIVE, never a clean PASS."""
    import secrets
    from . import sandbox
    nonce = secrets.token_hex(12)
    r = sandbox.run(work, ["python3", "-I", "/proofloop/bugcheck.py", "/work"], timeout=40,
                    extra_ro={os.path.abspath(__file__): "/proofloop/bugcheck.py"}, stdin_data=nonce)
    m = re.search(r"PL_BUGS %s (\{.*\})" % nonce, r["stdout"])
    if r["killed_reason"] or not m:
        return {"status": "INCONCLUSIVE", "findings": [], "files": 0}
    d = json.loads(m.group(1))
    fl = [{"file": a, "line": b, "rule": c, "msg": RULES.get(c, "")} for a, b, c in d["findings"]]
    return {"status": "FOUND" if d["total"] else "CLEAN", "total": d["total"], "truncated": d["total"] > len(fl),
            "findings": fl, "files": d["files"]}


def full(work):
    """Plan scope: failing tests + crashes (syntax/import-time parse errors) + risky patterns, one numbered checklist.
    Tests run through the existing sandboxed harness; no tests dir -> reported as NOT CHECKED, not as passing."""
    from . import checks
    res = scan(work)
    items = [dict(f, kind="pattern") for f in res["findings"]]
    tests = checks.run_tests(work)
    if tests["status"] == "FAIL": items.append({"file": "tests/", "line": 0, "rule": "T001", "msg": "target's own tests fail", "kind": "tests"})
    not_checked = []
    if tests["status"] == "INCONCLUSIVE": not_checked.append("target tests (none found or did not run)")
    if res["status"] == "INCONCLUSIVE": not_checked.append("static scan (sandbox output missing)")
    for i, it in enumerate(items, 1): it["n"] = i
    return {"status": "INCONCLUSIVE" if res["status"] == "INCONCLUSIVE" else ("FOUND" if items else "CLEAN"),
            "checklist": items, "files": res["files"], "tests_status": tests["status"], "not_checked": not_checked,
            "truncated": res.get("truncated", False)}


if __name__ == "__main__":
    main()
