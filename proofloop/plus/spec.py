"""CP14: check code against a markdown checkpoint list. Simple on purpose.
Per checkpoint: MATCH / MISMATCH / NOT_FOUND, or UNVERIFIED when the line has nothing machine-checkable (never a fake MATCH).
Checkable forms (backticks needed):  `f(2, 3)` returns `5` | `f(2, 3) == 5` | `f(-1)` raises `ValueError` | `name` / `name()` exists/is implemented.
Local and free: no model, no network. Fix attempts are a small repair search on a COPY (operator, constant and comparison edits)."""
import re, os, json, ast, copy
from . import common

ID = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
LINE = re.compile(r"^(\s*)(?:([-*+])\s+(?:\[[ xX]\]\s*)?|(\d+[.)])\s+|(#{1,6})\s+)(.+?)\s*$")
VERB = re.compile(r"\s*(?:==|=>|->|\u2192|=|:|\b(?:should|must|will|shall)\s+(?:return|be|give|equal|yield|produce)s?|\b(?:returns?|gives?|yields?|produces?|outputs?|evaluates to|equals?|results? in|is|are|gets?)\b)\s*", re.I)
RAISE = re.compile(r"\s*\b(?:(?:should|must|will|shall)\s+)?(?:raises?|throws?|errors? with|fails? with)\s+(?:an?\s+)?([A-Za-z_]\w*)", re.I)
EXISTS = re.compile(r"\b(exists?|is implemented|implements?|provides?|defines?|must have|should have|has an?|has|supports?|includes?|contains?)\b", re.I)
STOP = {"with", "that", "this", "should", "must", "have", "from", "when", "then", "into", "each", "will", "does", "only", "code", "function", "value", "values", "supports", "provides", "handles", "implements", "returns", "return", "raises", "class", "method", "app", "application", "program", "given", "using", "called", "calling"}

def _balanced(text, start):
    """text[start] == '(' -> index of its matching ')' or -1 (quotes respected)."""
    depth, q, i = 0, None, start
    while i < len(text):
        ch = text[i]
        if q:
            if ch == "\\": i += 1
            elif ch == q: q = None
        elif ch in "'\"": q = ch
        elif ch in "([{": depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0: return i
        i += 1
    return -1

def _literal(txt):
    """Longest leading literal of txt (numbers, True/False/None, strings, list/tuple/dict). Returns source text or None."""
    txt = txt.strip().rstrip(".;,").strip()
    toks = txt.split(" ")
    for k in range(len(toks), 0, -1):
        cand = " ".join(toks[:k]).rstrip(".;,")
        try: ast.literal_eval(cand); return cand
        except Exception: pass
    return None

def _args_from_phrase(ph):
    ph = re.sub(r"^\W*(?:when|if|calling|called|call|given|with|for|of|on|passing|and)\b\W*", "", ph.strip(), flags=re.I).strip(" ,:")
    ph = re.sub(r"^(?:called\s+)?(?:with|given|for|of|on)\s+", "", ph, flags=re.I)
    if not ph: return None
    parts = [x.strip() for x in re.split(r",\s*(?![^\[\(\{]*[\]\)\}])|\s+and\s+", ph) if x.strip()]
    try:
        for x in parts: ast.literal_eval(x)
    except Exception: return None
    return ", ".join(parts)

LINK = re.compile(r"\[([^\]]*)\]\(([^)\s]+)\)")

def _check(cid, text, ctx=None):
    lk = LINK.findall(text)
    if lk:
        plain = LINK.sub(lambda m: m.group(1) or m.group(2), text)
        inner = _check(cid, plain, ctx)
        if inner and inner["kind"] in ("call", "raises"): return inner
        tgt = lk[0][1]
        if tgt.startswith("#"): return dict(id=cid, kind="link", target=tgt, ext=False, anchor=True)
        return dict(id=cid, kind="link", target=tgt, ext=bool(re.match(r"^[a-z][a-z0-9+.-]*:", tgt, re.I)), anchor=False)
    t = text.replace("`", "")
    # direct form: name(args) VERB expect / raises
    for m in re.finditer(r"([A-Za-z_]\w*)\(", t):
        e = _balanced(t, m.end() - 1)
        if e < 0: continue
        name, args, rest = m.group(1), t[m.end():e], t[e + 1:]
        r = RAISE.match(rest)
        if r: return dict(id=cid, kind="raises", name=name, args=args, expect=r.group(1))
        v = VERB.match(rest)
        if v:
            lit = _literal(rest[v.end():])
            if lit: return dict(id=cid, kind="call", name=name, args=args, expect=lit)
            if EXISTS.search(rest): continue
            return dict(id=cid, kind="unparsed")
    # phrase forms: ... NAME ... (with|given) ARGS ... VERB expect, or "(args) returns x" with a parent name
    for rm in re.finditer(RAISE, t):
        left = t[:rm.start()]; name, args = _name_args(left, ctx)
        if name and args is not None: return dict(id=cid, kind="raises", name=name, args=args, expect=rm.group(1))
    for vm in VERB.finditer(t):
        left, right = t[:vm.start()], t[vm.end():]
        lit = _literal(right)
        if not lit: continue
        name, args = _name_args(left, ctx)
        if name and args is not None: return dict(id=cid, kind="call", name=name, args=args, expect=lit)
    if VERB.search(t) and re.search(r"\b(returns?|raises?|throws?|yields?|gives?)\b", t, re.I) and (re.findall(r"`([A-Za-z_]\w*)(?:\(\))?`", text) or ctx):
        return dict(id=cid, kind="unparsed")
    spans = re.findall(r"`([A-Za-z_]\w*)(?:\(\))?`", text)
    if spans and (EXISTS.search(t) or len(spans) >= 1): return dict(id=cid, kind="exists", name=spans[0], args="", expect="")
    return None

def _name_args(left, ctx):
    m = re.match(r"^\W*\((.*)\)\W*$", left.strip())
    if m and ctx: return ctx, m.group(1)
    names = re.findall(r"([A-Za-z_]\w*)", left)
    if not left.strip() or not names: return None, None
    # name = last identifier that is not plain English filler
    cand = [n for n in names if n.lower() not in {"when", "if", "calling", "called", "call", "given", "with", "for", "of", "on", "and", "the", "function", "passing", "true", "false", "none"}]
    if ctx and not cand:
        a = _args_from_phrase(left); return (ctx, a) if a is not None else (None, None)
    for n in reversed(cand):
        rest = left.replace(n, " ", 1)
        a = _args_from_phrase(rest)
        if a is not None and n in re.sub(r"[^\w ]", " ", left).split(): return n, a
    if ctx:
        a = _args_from_phrase(left)
        if a is not None: return ctx, a
    return None, None

def parse(md, base=None, _depth=0, _seen=None, _root=None):
    """Checkpoints = leaf bullets / numbered / checkboxes, table rows (call | expected), assert lines in code fences, and
    headings that carry a checkable form. A bullet with sub-bullets is context for its children, not a checkpoint itself
    (its first `name` is inherited by children written as '(args) returns x')."""
    items, fence, hdr = [], False, None
    _seen = _seen if _seen is not None else set(); _root = _root or base
    for ln in md.splitlines():
        if ln.strip().startswith("```"): fence = not fence; continue
        if fence:
            m = re.match(r"\s*assert\s+(.+)$", ln)
            if m:
                body = m.group(1).strip()
                if not re.search(r"==|\bis\b|!=", body): body += " == True"
                items.append((0, "assert", body.replace(" is ", " == ", 1) if " is " in body and "==" not in body else body))
            continue
        tm = re.match(r"^\s*\|(.+)\|\s*$", ln)
        if tm:
            cells = [c.strip() for c in tm.group(1).split("|")]
            if set("".join(cells)) <= set("-: "): continue
            if hdr is None and not any("`" in c for c in cells): hdr = [c.lower() for c in cells]; continue
            def col(*names):
                for i, h in enumerate(hdr or []):
                    if any(x in h for x in names) and i < len(cells): return cells[i].strip("` ")
            fn_, inp, exp, rz = col("function", "name", "api", "method"), col("input", "args", "argument", "call with", "params"), col("expected", "returns", "output", "result"), col("raises", "error", "exception")
            if hdr and fn_ and ID.match(fn_) and (inp is not None) and (exp or rz):
                if rz and rz not in ("", "-", "none", "None"): items.append((0, "row", "%s(%s) raises %s" % (fn_, inp, rz)))
                elif exp: items.append((0, "row", "%s(%s) returns %s" % (fn_, inp, exp)))
            elif len(cells) >= 2 and ("`" in cells[0] or LINK.search(cells[0])):
                items.append((0, "row", cells[0] + " returns " + cells[1]))
            continue
        if hdr is not None and not ln.strip().startswith("|"): hdr = None
        m = LINE.match(ln)
        if not m: continue
        indent = len(m.group(1).replace("\t", "    "))
        kind = "head" if m.group(4) else "bullet"
        items.append((indent if kind == "bullet" else -1, kind, m.group(5)))
    cps, n, stack = [], 0, []   # stack of (indent, ctxname)
    for i, (ind, kind, text) in enumerate(items):
        has_child = kind == "bullet" and i + 1 < len(items) and items[i + 1][1] == "bullet" and items[i + 1][0] > ind
        if kind == "head": stack = []
        else:
            while stack and stack[-1][0] >= ind: stack.pop()
        ctx = stack[-1][1] if stack else None
        if kind == "head":
            ck = _check("x", text, None)
            names = re.findall(r"`([A-Za-z_]\w*)(?:\(\))?`", text)
            if names: stack = [(-1, names[0])]
            if not (ck and ck["kind"] in ("call", "raises")): continue
        chk = _check("x", text, ctx)
        if has_child and not (chk and chk["kind"] in ("call", "raises")):
            names = re.findall(r"`([A-Za-z_]\w*)(?:\(\))?`", text)
            stack.append((ind, names[0] if names else ctx)); continue
        if has_child: stack.append((ind, ctx))
        n += 1; cid = "S%02d" % n
        if chk: chk["id"] = cid
        if chk and chk["kind"] == "link" and not chk["ext"] and not chk["anchor"] and _root and base != _root:   # nested md: make the target relative to the project root
            frag = chk["target"].partition("#"); chk["target"] = os.path.relpath(os.path.realpath(os.path.join(base, frag[0])), os.path.realpath(_root)) + (frag[1] + frag[2])
        cps.append(dict(id=cid, text=text, check=chk))
        if chk and chk["kind"] == "link" and base and not chk["ext"] and not chk["anchor"] and chk["target"].split("#")[0].endswith(".md") and _depth < 2:
            tp = os.path.realpath(os.path.join(base, chk["target"].split("#")[0]))
            if tp.startswith(os.path.realpath(base) + os.sep) and os.path.isfile(tp) and tp not in _seen:   # inside the project only, once each
                _seen.add(tp)
                for sub in parse(open(tp, errors="ignore").read(), base=os.path.dirname(tp), _depth=_depth + 1, _seen=_seen, _root=_root):
                    sub["text"] = "(from %s) %s" % (chk["target"], sub["text"]); cps.append(sub)
    if _depth == 0:
        for i, c in enumerate(cps, 1):
            c["id"] = "S%02d" % i
            if c["check"]: c["check"]["id"] = c["id"]
    return cps

def _words(text):
    return {w for w in re.findall(r"[a-z]{4,}", text.lower())} - STOP

def _code_vocab(work):
    voc = set()
    for dp, dn, fn in os.walk(work):
        dn[:] = [d for d in dn if d not in common.SKIP_DIRS and not d.startswith("proofloop_")]
        for f in fn:
            if f.endswith(".py") and not f.startswith("test_"):
                try: voc |= set(re.findall(r"[a-z]{4,}", open(os.path.join(dp, f), errors="ignore").read().lower()))
                except OSError: pass
    return voc

def _link_status(work, k):
    if k.get("anchor"): return {"status": "UNVERIFIED", "evidence": "in-page link %s, nothing to check" % k["target"]}
    if k["ext"]: return {"status": "UNVERIFIED", "evidence": "external link %s not fetched (local-only check)" % k["target"][:80]}
    path, _, frag = k["target"].partition("#")
    root = os.path.realpath(work); p = os.path.realpath(os.path.join(work, path))
    if not p.startswith(root + os.sep) and p != root: return {"status": "UNVERIFIED", "evidence": "link points outside the project, not followed"}
    if not os.path.exists(p): return {"status": "NOT_FOUND", "evidence": "linked file %s does not exist" % path}
    if frag and ID.match(frag) and p.endswith(".py"):
        try: t = ast.parse(open(p).read())
        except Exception: return {"status": "UNVERIFIED", "evidence": "linked file does not parse"}
        if any(isinstance(n, (ast.FunctionDef, ast.ClassDef, ast.AsyncFunctionDef)) and n.name == frag for n in ast.walk(t)): return {"status": "MATCH", "evidence": "%s defines %s" % (path, frag)}
        return {"status": "NOT_FOUND", "evidence": "%s has no %s" % (path, frag)}
    return {"status": "MATCH", "evidence": "linked file %s exists" % path}

def run_checks(work, cps):
    """Runs machine-checkable checkpoints in the sandbox; returns {id: {status, evidence}}."""
    res, checks = {}, [c["check"] for c in cps if c["check"] and c["check"]["kind"] not in ("unparsed", "link")]
    for c in cps:
        if c["check"] and c["check"]["kind"] == "link": res[c["id"]] = _link_status(work, c["check"])
    if checks:
        json.dump(checks, open(os.path.join(work, ".pl_spec.json"), "w"))
        nonce, r = common.run_sandboxed(work, os.path.join(common.PLUS_DIR, "specrun.py"), timeout=40)
        got = common.framed(nonce, "PL_SPEC", r.get("stdout_full", "")) or {}
        for c in checks: res[c["id"]] = got.get(c["id"], {"status": "ERROR", "evidence": "sandbox gave no result for this checkpoint"})
        try: os.remove(os.path.join(work, ".pl_spec.json"))
        except OSError: pass
    voc = None
    for c in cps:
        if c["check"] and c["check"]["kind"] == "unparsed":
            res[c["id"]] = {"status": "UNVERIFIED", "evidence": "looks like a call/raises checkpoint but the wording or values could not be parsed; write it as `f(args)` returns `x`"}
        if c["check"]: continue
        voc = voc or _code_vocab(work)
        w = _words(c["text"]); stems = {v[:5] for v in voc}; hit = sorted(x for x in w if x[:5] in stems)
        if w and not hit: res[c["id"]] = {"status": "NOT_FOUND", "evidence": "text only, keyword heuristic: none of %s appear in the code" % sorted(w)[:6]}
        else: res[c["id"]] = {"status": "UNVERIFIED", "evidence": "text only, nothing machine-checkable (keywords found %d/%d); write it as `f(args)` returns `x` to check it" % (len(hit), len(w))}
    return res

# ---- repair search on a copy -------------------------------------------------------------
_SWAP = {ast.Add: ast.Sub, ast.Sub: ast.Add, ast.Mult: ast.Add, ast.Div: ast.Mult, ast.FloorDiv: ast.Div, ast.Mod: ast.FloorDiv}
_CMP = {ast.Lt: ast.LtE, ast.LtE: ast.Lt, ast.Gt: ast.GtE, ast.GtE: ast.Gt, ast.Eq: ast.NotEq, ast.NotEq: ast.Eq}

def _candidates(tree, fname):
    fn = next((n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == fname), None)
    if not fn: return
    sites = [n for n in ast.walk(fn) if isinstance(n, (ast.BinOp, ast.Compare, ast.Constant, ast.UnaryOp, ast.BoolOp))]
    for i, s in enumerate(sites):
        if isinstance(s, ast.BinOp) and type(s.op) in _SWAP: yield i, "binop", None
        elif isinstance(s, ast.Compare) and type(s.ops[0]) in _CMP: yield i, "cmp", None
        elif isinstance(s, ast.Constant) and type(s.value) in (int, float) and not isinstance(s.value, bool):
            for d in (1, -1): yield i, "const", d
        elif isinstance(s, ast.BoolOp): yield i, "bool", None
        elif isinstance(s, ast.UnaryOp) and isinstance(s.op, ast.USub): yield i, "neg", None

def _apply(tree, fname, idx, kind, d):
    t = copy.deepcopy(tree)
    fn = next(n for n in ast.walk(t) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == fname)
    sites = [n for n in ast.walk(fn) if isinstance(n, (ast.BinOp, ast.Compare, ast.Constant, ast.UnaryOp, ast.BoolOp))]
    s = sites[idx]
    if kind == "binop": s.op = _SWAP[type(s.op)]()
    elif kind == "cmp": s.ops[0] = _CMP[type(s.ops[0])]()
    elif kind == "const": s.value = s.value + d
    elif kind == "bool": s.op = ast.Or() if isinstance(s.op, ast.And) else ast.And()
    elif kind == "neg": s.op = ast.UAdd()
    return ast.unparse(ast.fix_missing_locations(t))

def _find_file(work, fname):
    for dp, dn, fn in os.walk(work):
        dn[:] = [d for d in dn if d not in common.SKIP_DIRS and not d.startswith("proofloop_") and d not in ("tests", "test")]
        for f in sorted(fn):
            if f.endswith(".py") and not f.startswith("test_"):
                p = os.path.join(dp, f)
                try: t = ast.parse(open(p).read())
                except Exception: continue
                if any(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == fname for n in t.body): return p, t
    return None, None

def try_fix(work, cps, res, cid, max_cands=60):
    """One MISMATCH checkpoint: try small edits inside the named function on `work` (a copy). Accept only if this checkpoint
    passes and no checkpoint that matched before stops matching. Returns (fixed, note)."""
    c = next(x for x in cps if x["id"] == cid)["check"]
    if not c or c["kind"] not in ("call", "raises"): return False, "no machine-checkable form, nothing to repair against"
    p, tree = _find_file(work, c["name"])
    if not p: return False, "function file not found"
    orig = open(p).read(); matched_before = [k for k, v in res.items() if v["status"] == "MATCH"]
    tried = 0
    for idx, kind, d in _candidates(tree, c["name"]):
        if tried >= max_cands: break
        tried += 1
        try: new = _apply(tree, c["name"], idx, kind, d)
        except Exception: continue
        open(p, "w").write(new)
        r2 = run_checks(work, cps)
        if r2.get(cid, {}).get("status") == "MATCH" and all(r2.get(k, {}).get("status") == "MATCH" for k in matched_before):
            return True, "edit %s at site %d (tried %d); re-verified, other matching checkpoints unchanged" % (kind, idx, tried)
    open(p, "w").write(orig)
    return False, "no small edit in %s satisfied the checkpoint without breaking others (tried %d); needs a human" % (c["name"], tried)

def check_and_fix(src, md_text, fix=True):
    """Whole flow on a COPY. Returns dict(rows, summary, work). The original project is never touched."""
    work, _skipped = common.copy_project(src)
    h0 = common.tree_hash(src)
    cps = parse(md_text, base=work)
    before = run_checks(work, cps)
    after = dict(before); notes = {}
    if fix:
        for c in cps:
            if before[c["id"]]["status"] == "MISMATCH":
                ok, note = try_fix(work, cps, after, c["id"])
                notes[c["id"]] = note
                after = run_checks(work, cps)
            elif before[c["id"]]["status"] == "NOT_FOUND":
                notes[c["id"]] = "missing feature: not auto-built (no model; ProofLoop does not invent code). Listed for a human."
    rows = [dict(id=c["id"], text=c["text"], before=before[c["id"]]["status"], after=after[c["id"]]["status"], evidence=before[c["id"]]["evidence"], after_evidence=after[c["id"]]["evidence"], fix_note=notes.get(c["id"], "")) for c in cps]
    summ = {}
    for r in rows: summ[r["after"]] = summ.get(r["after"], 0) + 1
    return dict(rows=rows, summary=summ, work=work, original_unchanged=(common.tree_hash(src) == h0))
