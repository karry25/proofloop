"""CP15: fix security findings from the cited rule library, on a COPY, and verify the fix.
Verification = (1) the rule no longer fires on the fixed file, (2) the unsafe construct is gone from the syntax tree, (3) the file still parses,
(4) the project's own tests are not worse (when it has some). All checks are defensive: they look for the safe outcome, they never run an exploit.
Rules with no safe automatic fix are reported as OPEN with the reason; nothing is faked."""
import ast, os
from . import reflib, common, guardadd as GA

def _offs(src):
    o, a = [], 0
    for ln in src.splitlines(True): o.append(a); a += len(ln)
    return o

def _span(o, n): return o[n.lineno - 1] + n.col_offset, o[n.end_lineno - 1] + n.end_col_offset

def _find(tree, pred):
    return [n for n in ast.walk(tree) if pred(n)]

def _drop_kw(src, o, call, kw):
    """edit that removes keyword `kw` (with its comma) from call."""
    k = next(x for x in call.keywords if x.arg == kw); s, e = _span(o, k)
    i = call.keywords.index(k)
    if i > 0 or call.args:
        prev = call.keywords[i - 1] if i > 0 else call.args[-1]; ps, pe = _span(o, prev)
        return (pe, e, "")
    return (s, e, "")

def fix_source(rule, src):
    """-> (new_src, note) or (None, reason)."""
    tree = ast.parse(src); o = _offs(src); ed = []; imports = set(); name = reflib._name
    if rule == "RL-INJ-SHELL":
        for c in _find(tree, lambda n: isinstance(n, ast.Call) and name(n.func).startswith("subprocess.") and reflib._true(reflib._kw(n, "shell"))):
            if not c.args: continue
            ed.append(_drop_kw(src, o, c, "shell")); a = c.args[0]; s, e = _span(o, a); ed.append((s, e, "shlex.split(%s)" % src[s:e])); imports.add("shlex")
        for c in _find(tree, lambda n: isinstance(n, ast.Call) and name(n.func) == "os.system"):
            s, e = _span(o, c); ed.append((s, e, "subprocess.run(shlex.split(%s))" % src[_span(o, c.args[0])[0]:_span(o, c.args[0])[1]])); imports |= {"shlex", "subprocess"}
        note = "shell off: command text is split into an argument list, so shell characters are not interpreted (a command that relied on pipes or globbing needs rewriting by hand)"
    elif rule == "RL-INJ-EVAL":
        for c in _find(tree, lambda n: isinstance(n, ast.Call) and name(n.func) == "eval"):
            s, e = _span(o, c.func); ed.append((s, e, "ast.literal_eval")); imports.add("ast")
        if any(isinstance(n, ast.Call) and name(n.func) == "exec" for n in ast.walk(tree)): return None, "exec cannot be replaced safely: needs a human"
        note = "eval -> ast.literal_eval: only literals are accepted (expressions that need real evaluation will now raise)"
    elif rule == "RL-FS-MKTEMP":
        for c in _find(tree, lambda n: isinstance(n, ast.Call) and name(n.func) == "tempfile.mktemp"):
            s, e = _span(o, c); ed.append((s, e, "tempfile.NamedTemporaryFile(delete=False).name"))
        note = "mktemp -> NamedTemporaryFile(delete=False): the file is created atomically (remember to delete it)"
    elif rule == "RL-AUTH-HARDCODED":
        for n in _find(tree, lambda n: isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str) and len(n.value.value) >= 8 and any(isinstance(t, ast.Name) and reflib.re.search(r"password|passwd|secret|api_?key|token", t.id, reflib.re.I) for t in n.targets)):
            t = next(t for t in n.targets if isinstance(t, ast.Name)); s, e = _span(o, n.value); ed.append((s, e, "os.environ[%r]" % t.id.upper())); imports.add("os")
        note = "secret removed from the source; it is now read from the environment variable named after the variable (set it before running; the old value must be rotated because it was in the code)"
    elif rule == "RL-CFG-DEBUG":
        for c in _find(tree, lambda n: isinstance(n, ast.Call) and name(n.func).endswith(".run") and reflib._true(reflib._kw(n, "debug"))): ed.append(_drop_kw(src, o, c, "debug"))
        note = "debug flag removed"
    elif rule == "RL-CRY-NOVERIFY":
        for c in _find(tree, lambda n: isinstance(n, ast.Call) and reflib._false(reflib._kw(n, "verify"))): ed.append(_drop_kw(src, o, c, "verify"))
        note = "certificate verification back on (default)"
    elif rule == "RL-LLM-NOCAP":
        for c in _find(tree, lambda n: isinstance(n, ast.Call) and reflib._LLMCALL.search(name(n.func)) and not any(reflib._kw(n, k) is not None for k in ("max_tokens", "max_output_tokens", "max_completion_tokens", "timeout", "generation_config"))):
            s, e = _span(o, c); ed.append((e - 1, e - 1, (", " if (c.args or c.keywords) else "") + "max_tokens=1024"))
        note = "max_tokens=1024 added (some SDKs name this differently; check yours)"
    elif rule == "RL-PROD-NOTIMEOUT":
        for c in _find(tree, lambda n: isinstance(n, ast.Call) and name(n.func).startswith("requests.") and reflib._kw(n, "timeout") is None and name(n.func) in ("requests.get", "requests.post", "requests.put", "requests.delete", "requests.head", "requests.patch", "requests.request")):
            s, e = _span(o, c); ed.append((e - 1, e - 1, ", timeout=30"))
        note = "timeout=30 seconds added (change it if a call legitimately needs longer)"
    else:
        return None, "no safe automatic fix for this rule: needs a human decision"
    if not ed: return None, "construct not found for fixing"
    new = src
    for s, e, r in sorted(set(ed), key=lambda x: -x[0]): new = new[:s] + r + new[e:]
    need = [i for i in sorted(imports) if not any(isinstance(n, ast.Import) and any(a.name == i for a in n.names) for n in ast.walk(tree))]
    if need:
        lines = new.splitlines(True); at = 0
        t2 = ast.parse(new)
        for n in t2.body:
            if isinstance(n, (ast.Import, ast.ImportFrom)): at = n.end_lineno; break
            if isinstance(n, ast.Expr) and isinstance(getattr(n, "value", None), ast.Constant): at = n.end_lineno; continue
            break
        lines.insert(at, "".join("import %s\n" % i for i in need)); new = "".join(lines)
    ast.parse(new)
    return new, note

def _verify_file(rule, new_src, old_findings_line_count):
    """defensive checks on the fixed source. Returns list of (check, ok)."""
    tree = ast.parse(new_src)
    still = [x for x in (reflib.check_source(new_src, [r for r in reflib.RULES if r["id"] == rule]) or [])]
    res = [("rule %s no longer fires" % rule, not still), ("file still parses", True)]
    if rule == "RL-INJ-SHELL": res.append(("no shell=True and no os.system left in the tree", not any(isinstance(n, ast.Call) and (reflib._true(reflib._kw(n, "shell")) or reflib._name(n.func) == "os.system") for n in ast.walk(tree))))
    if rule == "RL-INJ-EVAL": res.append(("no bare eval call left", not any(isinstance(n, ast.Call) and reflib._name(n.func) == "eval" for n in ast.walk(tree))))
    if rule == "RL-AUTH-HARDCODED": res.append(("no string literal assigned to a secret-named variable", not reflib.r_secret(tree)))
    if rule == "RL-CFG-DEBUG": res.append(("no debug=True left", not reflib.r_debug(tree)))
    if rule == "RL-CRY-NOVERIFY": res.append(("no verify=False left", not reflib.r_verify(tree)))
    if rule == "RL-LLM-NOCAP": res.append(("every LLM call has an output cap or timeout", not reflib.r_llm_nocap(tree)))
    if rule == "RL-PROD-NOTIMEOUT": res.append(("every requests call has a timeout", not reflib.r_noto(tree)))
    if rule == "RL-FS-MKTEMP": res.append(("no mktemp left", not reflib.r_mktemp(tree)))
    return res

def fix_project(src_root, run_tests=True):
    """Whole flow on a copy. Returns dict(items=[...], work, original_unchanged). Each item: plain-English report, fix, verification."""
    work, _ = common.copy_project(src_root); h0 = common.tree_hash(src_root)
    try: tests0 = GA.score(work)["tests_status"] if run_tests else "NOT_RUN"
    except Exception: tests0 = "UNKNOWN"
    items = []
    findings = reflib.scan_project(work)
    done = set()
    for f in findings:
        key = (f["file"], f["rule"])
        if key in done: continue
        done.add(key)
        p = os.path.join(work, f["file"]); src = open(p).read()
        it = dict(rule=f["rule"], file=f["file"], line=f["line"], problem=f["title"], why=f["tags"][0], source=f["sources"][0]["url"], fix_hint=f["fix"])
        new, note = fix_source(f["rule"], src)
        if new is None:
            it.update(status="OPEN", explanation=note); items.append(it); continue
        checks = _verify_file(f["rule"], new, 0)
        open(p, "w").write(new)
        it.update(explanation=note, checks=[(c, bool(ok)) for c, ok in checks])
        if not all(ok for _, ok in checks): open(p, "w").write(src); it.update(status="REVERTED", explanation="fix did not verify, reverted")
        else: it.update(status="FIXED")
        items.append(it)
    after = reflib.scan_project(work)
    try: tests1 = GA.score(work)["tests_status"] if run_tests else "NOT_RUN"
    except Exception: tests1 = "UNKNOWN"
    for it in items:
        if it["status"] == "FIXED" and tests1 == "FAIL" and tests0 != "FAIL": it["status"] = "FIXED_BUT_TESTS_FAIL"
    return dict(items=items, work=work, still_open=[(a["file"], a["line"], a["rule"]) for a in after], tests_before=tests0, tests_after=tests1, original_unchanged=(common.tree_hash(src_root) == h0))
