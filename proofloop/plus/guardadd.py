"""CP4 guardrail adder: turns findings into concrete fixes/guards, shown as a unified diff. Works ONLY on a copy
(refuses anything else) and applies only the groups (file:rule) the user approved. Fixes that cannot be made safely
are reported NO_SAFE_FIX, never faked. Each patched .py file must still parse or the patch is dropped."""
import ast, os, re, difflib
from . import common

RATE_HELPER = '''
_PL_HITS = {}


def _pl_rate_limited(fn):
    """ProofLoop guard: max 5 failed attempts per first argument (in-memory, single process; use a shared store in production)."""
    import functools

    @functools.wraps(fn)
    def wrapper(*a, **k):
        key = (fn.__name__, repr(a[:1]))
        if _PL_HITS.get(key, 0) >= 5:
            raise PermissionError("too many attempts")
        result = fn(*a, **k)
        if result:
            _PL_HITS.pop(key, None)
        else:
            _PL_HITS[key] = _PL_HITS.get(key, 0) + 1
        return result
    return wrapper

'''
PW_HELPER = '''
def _pl_hash_password(password):
    """ProofLoop guard: salted scrypt instead of a fast hash. NOTE: output format differs from the old hash, so stored hashes need migration."""
    import hashlib, os
    salt = os.urandom(16)
    return salt.hex() + "$" + hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1).hex()

'''
UNTRUSTED_HELPER = '''
def _pl_untrusted(text):
    """ProofLoop guard: treat user text as data: cap length and stop it closing the delimiter."""
    return str(text)[:2000].replace("</user>", "")

'''
FIXABLE = {"B001", "B002", "B003", "B006", "B011", "B013", "G001", "G002", "G003", "G005", "G006", "G008", "G009", "G011", "G012", "G013"}
NOTE = {"B001": "use None as default, create the list/dict inside", "B002": "except Exception instead of bare except", "B003": "use is / is not None",
        "B006": "compare with == for str/number literals", "B011": "ast.literal_eval instead of eval", "B013": "yaml.safe_load",
        "G001": "load the secret from an environment variable and list it in .env.example", "G002": "replace .env with a blanked .env.example",
        "G003": "require auth in the access rule", "G005": "add an attempt limiter guard", "G006": "stop returning the code in the response",
        "G008": "use salted scrypt (stored-hash format changes)", "G009": "wrap user text in delimiters and cap it", "G011": "bump to the fixed version",
        "G012": "turn debug off", "G013": "turn TLS verification back on"}


def _offsets(text):
    starts, pos = [], 0
    for line in text.splitlines(True):
        starts.append(pos); pos += len(line)
    return starts


def _off(text, starts, lineno, col):
    line = text.splitlines(True)[lineno - 1]
    return starts[lineno - 1] + len(line.encode()[:col].decode(errors="ignore"))


def _seg(text, node):
    st = _offsets(text)
    return _off(text, st, node.lineno, node.col_offset), _off(text, st, node.end_lineno, node.end_col_offset)


def _ensure_import(text, mod):
    try: tree = ast.parse(text)
    except SyntaxError: return text
    for n in tree.body:
        if isinstance(n, ast.Import) and any(a.name == mod for a in n.names): return text
    lines = text.splitlines(True); at = 0
    for n in tree.body:
        if isinstance(n, ast.Expr) and isinstance(getattr(n, "value", None), ast.Constant) and isinstance(n.value.value, str): at = n.end_lineno
        elif isinstance(n, ast.ImportFrom) and n.module == "__future__": at = n.end_lineno
        else: break
    lines.insert(at, "import %s\n" % mod)
    return "".join(lines)


def _first_func_or_class_line(tree):
    for n in tree.body:
        if isinstance(n, (ast.FunctionDef, ast.ClassDef, ast.AsyncFunctionDef)): return (min([d.lineno for d in n.decorator_list] + [n.lineno]))
    return len(tree.body) and tree.body[-1].end_lineno + 1 or 1


def _insert_helper(text, helper, marker):
    if marker in text: return text
    tree = ast.parse(text); line = _first_func_or_class_line(tree)
    lines = text.splitlines(True)
    return "".join(lines[:line - 1]) + helper.lstrip("\n") + "\n\n" + "".join(lines[line - 1:])


# ---- per-rule text fixers: each fixes ONE occurrence and returns new text, or None when nothing (more) to fix ----
def fix_B001(text):
    tree = ast.parse(text)
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)): continue
        a = fn.args; pos = a.posonlyargs + a.args
        pairs = list(zip(pos[len(pos) - len(a.defaults):], a.defaults)) + [(k, d) for k, d in zip(a.kwonlyargs, a.kw_defaults) if d is not None]
        for arg, d in pairs:
            mut = isinstance(d, (ast.List, ast.Dict, ast.Set)) or (isinstance(d, ast.Call) and isinstance(d.func, ast.Name) and d.func.id in ("list", "dict", "set") and not d.args)
            if not mut: continue
            s, e = _seg(text, d); default_src = text[s:e]
            if "\n" in default_src: return None
            body0 = fn.body[0]; indent = " " * body0.col_offset
            ins_line = body0.lineno
            if isinstance(body0, ast.Expr) and isinstance(getattr(body0, "value", None), ast.Constant) and isinstance(body0.value.value, str):
                ins_line = body0.end_lineno + 1
                if len(fn.body) == 1: return None
            new = text[:s] + "None" + text[e:]
            lines = new.splitlines(True)
            if fn.body[0].lineno == fn.lineno: return None   # one-liner def: cannot insert safely
            lines.insert(ins_line - 1, "%sif %s is None:\n%s    %s = %s\n" % (indent, arg.arg, indent, arg.arg, default_src))
            return "".join(lines)
    return None


def _regex_fix(text, rx, repl, count=1):
    new, n = re.subn(rx, repl, text, count=count)
    return new if n and new != text else None


def fix_B002(text): return _regex_fix(text, r"(?m)^(\s*)except\s*:", r"\1except Exception:")
def fix_B003(text): return _regex_fix(text, r"(\S)\s*==\s*None\b", r"\1 is None") or _regex_fix(text, r"(\S)\s*!=\s*None\b", r"\1 is not None")


def fix_B006(text):
    tree = ast.parse(text)
    for n in ast.walk(tree):
        if isinstance(n, ast.Compare) and isinstance(n.ops[0], (ast.Is, ast.IsNot)) and isinstance(n.comparators[0], ast.Constant) and isinstance(n.comparators[0].value, (str, int, float)) and not isinstance(n.comparators[0].value, bool):
            s, e = _seg(text, n); new = ast.unparse(ast.Compare(n.left, [ast.Eq() if isinstance(n.ops[0], ast.Is) else ast.NotEq()], n.comparators))
            return text[:s] + new + text[e:]
    return None


def fix_B011(text):
    tree = ast.parse(text)
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "eval" and n.args and not isinstance(n.args[0], ast.Constant):
            s, e = _seg(text, n.func); out = text[:s] + "ast.literal_eval" + text[e:]
            return _ensure_import(out, "ast")
    return None


def fix_B013(text):
    return _regex_fix(text, r"\byaml\.load\(\s*([^,()]+(?:\([^()]*\))?[^,()]*)\)", r"yaml.safe_load(\1)")


def fix_G012(text):
    return _regex_fix(text, r"debug\s*=\s*True", "debug=False") or _regex_fix(text, r"(?m)^(\s*DEBUG\s*=\s*)True", r"\1False")


def fix_G013(text):
    return _regex_fix(text, r"\bverify\s*=\s*False", "verify=True")


def fix_G001(text, extra):
    tree = ast.parse(text)
    from .guardscan import SECRET_PATTERNS, PLACEHOLDER
    for n in tree.body:
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str):
            v = n.value.value
            if PLACEHOLDER.search(v): continue
            name_hit = re.search(r"(?i)key|secret|token|passw|auth", n.targets[0].id) and re.fullmatch(r"[A-Za-z0-9_\-/+=.]{12,}", v)
            if name_hit or any(re.fullmatch(p, v) for p in SECRET_PATTERNS[:5]):
                s, e = _seg(text, n.value); nm = n.targets[0].id
                extra.setdefault(".env.example", set()).add(nm)
                return _ensure_import(text[:s] + 'os.environ.get("%s")' % nm + text[e:], "os")
    return None


def fix_G005(text):
    tree = ast.parse(text)
    for fn in ast.walk(tree):
        if isinstance(fn, ast.FunctionDef) and re.search(r"otp|verify_code|check_code|verify_pin|confirm_code|mfa_code", fn.name.lower()) and any(k in fn.name.lower() for k in ("verify", "check", "confirm", "validate", "login")):
            if any(isinstance(d, ast.Name) and d.id == "_pl_rate_limited" for d in fn.decorator_list): continue
            if any(w in (ast.get_source_segment(text, fn) or "").lower() for w in ("rate", "limit", "attempt", "throttle", "lock")): continue
            lines = text.splitlines(True); first = min([d.lineno for d in fn.decorator_list] + [fn.lineno])
            lines.insert(first - 1, "%s@_pl_rate_limited\n" % (" " * fn.col_offset))
            return _insert_helper("".join(lines), RATE_HELPER, "def _pl_rate_limited")
    return None


def fix_G006(text):
    tree = ast.parse(text)
    for fn in ast.walk(tree):
        if isinstance(fn, ast.FunctionDef) and re.search(r"otp|send_code|generate_code|verification_code|mfa", fn.name.lower()) and not any(k in fn.name.lower() for k in ("verify", "check", "validate")):
            for r in ast.walk(fn):
                if isinstance(r, ast.Return) and isinstance(r.value, ast.Dict):
                    keep = [(k, v) for k, v in zip(r.value.keys, r.value.values) if not (isinstance(k, ast.Constant) and re.fullmatch(r"(otp|code|otp_code|verification_code|pin)", str(k.value), re.I))]
                    if len(keep) != len(r.value.keys):
                        s, e = _seg(text, r.value)
                        return text[:s] + ast.unparse(ast.Dict([k for k, _ in keep], [v for _, v in keep])) + text[e:]
    return None


def fix_G008(text):
    tree = ast.parse(text)
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "hexdigest" and isinstance(n.func.value, ast.Call):
            inner = n.func.value
            if isinstance(inner.func, ast.Attribute) and inner.func.attr in ("md5", "sha1", "sha256", "sha512") and isinstance(inner.func.value, ast.Name) and inner.func.value.id == "hashlib" and inner.args:
                a0 = inner.args[0]
                if isinstance(a0, ast.Call) and isinstance(a0.func, ast.Attribute) and a0.func.attr == "encode" and re.search(r"pass|pwd", ast.unparse(a0.func.value), re.I):
                    s, e = _seg(text, n)
                    return _insert_helper(text[:s] + "_pl_hash_password(%s)" % ast.unparse(a0.func.value) + text[e:], PW_HELPER, "def _pl_hash_password")
    return None


def fix_G009(text):
    tree = ast.parse(text)
    from .guardscan import USER_INPUT_NAMES
    for fn in ast.walk(tree):
        if not isinstance(fn, ast.FunctionDef): continue
        ps = {a.arg for a in fn.args.args} & USER_INPUT_NAMES
        for a in ast.walk(fn):
            if isinstance(a, ast.Assign) and isinstance(a.value, ast.JoinedStr) and any(isinstance(t, ast.Name) and re.search(r"prompt|messages|content", t.id, re.I) for t in a.targets):
                new_vals, changed = [], False
                for v in a.value.values:
                    if isinstance(v, ast.FormattedValue) and isinstance(v.value, ast.Name) and v.value.id in ps:
                        new_vals += [ast.Constant("<user>"), ast.FormattedValue(ast.Call(ast.Name("_pl_untrusted", ast.Load()), [v.value], []), -1), ast.Constant("</user>")]; changed = True
                    else: new_vals.append(v)
                if changed:
                    s, e = _seg(text, a.value)
                    return _insert_helper(text[:s] + ast.unparse(ast.JoinedStr(new_vals)) + text[e:], UNTRUSTED_HELPER, "def _pl_untrusted")
    return None


PY_FIXERS = {"B001": fix_B001, "B002": fix_B002, "B003": fix_B003, "B006": fix_B006, "B011": fix_B011, "B013": fix_B013, "G005": fix_G005, "G006": fix_G006,
             "G008": fix_G008, "G009": fix_G009, "G012": fix_G012, "G013": fix_G013}


def _fix_file(rule, rel, text, extra):
    """Apply a rule's fixer to every occurrence in one file (bounded). Returns new text or None."""
    cur, changed = text, False
    for _ in range(50):
        try:
            new = fix_G001(cur, extra) if rule == "G001" else PY_FIXERS[rule](cur)
            if new is None or new == cur: break
            ast.parse(new)
        except SyntaxError:
            return None            # the fix would break the file: refuse
        cur, changed = new, True
    return cur if changed else None


def plan(findings):
    """Group findings by (file, rule). fixable=False means NO_SAFE_FIX (reported, never faked)."""
    groups = {}
    for f in findings:
        if f.get("kind") == "tests" or f["rule"] == "T001" or f["rule"] == "B000": continue
        g = groups.setdefault("%s:%s" % (f["file"], f["rule"]), {"id": "%s:%s" % (f["file"], f["rule"]), "file": f["file"], "rule": f["rule"], "lines": []})
        g["lines"].append(f.get("line", 0))
    for g in groups.values():
        g["fixable"] = g["rule"] in FIXABLE
        g["strategy"] = NOTE.get(g["rule"], "no safe automatic fix: needs a human")
    return sorted(groups.values(), key=lambda g: g["id"])


def build(work, items, approved=None):
    """Compute the patches (new file contents + unified diffs) WITHOUT writing. approved=None -> all fixable items (preview)."""
    patches, skipped, files, extra = [], [], {}, {}
    for it in items:
        if not it["fixable"]:
            skipped.append({"id": it["id"], "status": "NO_SAFE_FIX", "why": it["strategy"]}); continue
        if approved is not None and it["id"] not in approved: continue
        rel, rule = it["file"], it["rule"]
        p = os.path.join(work, rel)
        if rule == "G002":
            if os.path.isfile(p):
                vals = re.findall(r"(?m)^\s*([A-Z_][A-Z0-9_]*)\s*=", open(p).read())
                files[rel] = None; files[rel + ".example"] = "".join("%s=\n" % v for v in vals); patches.append({"id": it["id"], "rule": rule})
            continue
        if rule == "G003":
            t = files.get(rel, open(p).read()) if os.path.isfile(p) else None
            if t:
                new = re.sub(r'("\.(?:read|write)"\s*:\s*)true', r'\1"auth != null"', t)
                if new != t: files[rel] = new; patches.append({"id": it["id"], "rule": rule})
            continue
        if rule == "G011":
            t = files.get(rel, open(p).read()) if os.path.isfile(p) else None
            if t is None: continue
            from .guardscan import ADVISORIES
            out = []
            for line in t.splitlines(True):
                m = re.match(r"(\s*)([A-Za-z0-9_.\-]+)(\s*==\s*)([0-9][0-9.]*)(.*)", line, re.S)
                if m:
                    nm = m.group(2).lower().replace("_", "-"); ver = tuple(int(x) for x in m.group(4).split(".") if x.isdigit())
                    for pkg, fixed, _cve in ADVISORIES:
                        if nm == pkg and (ver + (0, 0, 0))[:3] < fixed:
                            line = "%s%s%s%s%s" % (m.group(1), m.group(2), m.group(3), ".".join(map(str, fixed)), m.group(5))
                out.append(line)
            files[rel] = "".join(out); patches.append({"id": it["id"], "rule": rule}); continue
        if not rel.endswith(".py") or not os.path.isfile(p): continue
        cur = files.get(rel) or open(p).read()
        new = _fix_file(rule, rel, cur, extra)
        if new is not None: files[rel] = new; patches.append({"id": it["id"], "rule": rule})
        else: skipped.append({"id": it["id"], "status": "NO_SAFE_FIX", "why": "fixer could not produce a safe, parseable change"})
    for rel, names in extra.items():                          # .env.example additions from G001
        ep = os.path.join(work, rel); old = files.get(rel) if rel in files else (open(ep).read() if os.path.isfile(ep) else "")
        have = set(re.findall(r"(?m)^([A-Z_][A-Z0-9_]*)=", old)); files[rel] = old + "".join("%s=\n" % n for n in sorted(names) if n not in have)
    diffs = []
    for rel, new in sorted(files.items()):
        p = os.path.join(work, rel); old = open(p).read() if os.path.isfile(p) else ""
        d = "".join(difflib.unified_diff(old.splitlines(True), (new or "").splitlines(True), "a/" + rel, "b/" + rel if new is not None else "/dev/null"))
        if d: diffs.append(d)
    return {"files": files, "patches": patches, "skipped": skipped, "diff": "\n".join(diffs)}


def apply(work, items, approved):
    """Write the approved patches to the COPY. Refuses a non-copy and an empty approval."""
    if not common.is_copy(work): raise PermissionError("refusing to edit a directory that is not a ProofLoop analysis copy")
    if not approved: raise PermissionError("nothing approved: no diff is applied without approval")
    b = build(work, items, approved=set(approved))
    for rel, new in b["files"].items():
        p = os.path.join(work, rel)
        if os.path.realpath(p) != os.path.join(os.path.realpath(work), rel): raise PermissionError("path escapes the copy: " + rel)
        if new is None:
            if os.path.exists(p): os.remove(p)
        else:
            os.makedirs(os.path.dirname(p), exist_ok=True); open(p, "w").write(new)
    return b


def score(work, findings_fn=None):
    """Counts used for before/after: CP1 pattern findings + CP3 guardrail findings (+ original tests status)."""
    from .. import bugcheck
    from . import guardrails
    bc = bugcheck.full(work); g = guardrails.scan(work)
    items = [dict(f, src="cp1") for f in bc["checklist"] if f["rule"] != "T001"] + [dict(f, src="cp3", kind="guardrail") for f in g["findings"]]
    return {"cp1": len([i for i in items if i["src"] == "cp1"]), "cp3": len([i for i in items if i["src"] == "cp3"]), "total": len(items),
            "tests_status": bc["tests_status"], "items": items, "inconclusive": bc["status"] == "INCONCLUSIVE" or g["status"] == "INCONCLUSIVE"}
