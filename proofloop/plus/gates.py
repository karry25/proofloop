"""CP16/CP17: the gate catalogue. CORE = ProofLoop's own cited rules (reflib, security/production/llm gates) + project gates. Always runs.
EXTRA = rules the user writes in markdown; additive only, reported separately, can never switch a core rule off."""
import os, re, ast
from . import reflib

PROJECT_GATES = [
 dict(id="GATE-PINNED-DEPS", gate="production", title="Dependency not pinned to an exact version", refs=["PIPREP", "T10"], tags=["OWASP Top 10 2025 A03 Software Supply Chain Failures", "pip Repeatable Installs"]),
 dict(id="GATE-ENV-FILE", gate="security", title=".env file shipped with the project", refs=["F12CFG", "T10"], tags=["Twelve-Factor III Config", "OWASP Top 10 2025 A02 Security Misconfiguration"]),
]

def project_gates(root):
    out = []
    g = {x["id"]: x for x in PROJECT_GATES}
    for dp, dn, fn in os.walk(root):
        dn[:] = sorted(d for d in dn if d not in (".git", "__pycache__", "node_modules", "venv", ".venv") and not d.startswith("proofloop_"))
        for f in sorted(fn):
            rel = os.path.relpath(os.path.join(dp, f), root)
            if f == ".env" or (f.startswith(".env.") and not f.endswith((".example", ".sample", ".template"))):
                out.append(dict(rule="GATE-ENV-FILE", file=rel, line=0, detail="file present (contents not read or shown)"))
            if re.match(r"requirements.*\.txt$", f) and not re.search(r"(?i)(^|[-_/\\])(dev|docs?|tests?|test-requirements|bench\w*|fuzz\w*|profil\w*|scripts?|lint\w*|ci)([-_./\\]|$)", rel):   # dev-only requirement files are not production gates (hand-check on tomli, python-dotenv)
                for i, ln in enumerate(open(os.path.join(dp, f), errors="ignore").read().splitlines(), 1):
                    l = ln.split("#")[0].strip()
                    if l and not l.startswith(("-", "http", "git+")) and "==" not in l and "@" not in l:
                        out.append(dict(rule="GATE-PINNED-DEPS", file=rel, line=i, detail=re.split(r"[<>=~! ;\[]", l)[0]))
    for x in out:
        r = g[x["rule"]]; x.update(title=r["title"], gate=r["gate"], tags=r["tags"], sources=[dict(url=reflib.FETCHED[k][0], shows=reflib.FETCHED[k][1]) for k in r["refs"]])
    return out

def core_scan(root):
    """Always-on core. Returns findings grouped by gate."""
    res = {}
    for f in reflib.scan_project(root):
        r = next(x for x in reflib.RULES if x["id"] == f["rule"]); res.setdefault(r["gate"], []).append(f)
    for f in project_gates(root): res.setdefault(f["gate"], []).append(f)
    from . import jsrules
    for f in jsrules.scan_project(root): res.setdefault("security", []).append(f)       # JS/TS rules (line-level patterns, less exact than the Python rules)
    return res

# ---------------- user rules (CP17) ----------------
USER = re.compile(r"^\s*[-*]?\s*(forbid|require)\s+(call|import|file)\s+`([^`]+)`\s*(.*)$", re.I)
def parse_user_rules(md):
    rules, ignored = [], []
    for ln in md.splitlines():
        m = USER.match(ln)
        if m: rules.append(dict(verb=m.group(1).lower(), what=m.group(2).lower(), target=m.group(3), why=m.group(4).strip(" :-")[:120]))
        elif re.match(r"^\s*[-*]\s+\S", ln): ignored.append(ln.strip()[:80])
    return rules, ignored

def apply_user_rules(root, md):
    rules, ignored = parse_user_rules(md); out = []
    calls, imports, files = {}, {}, set()
    for dp, dn, fn in os.walk(root):
        dn[:] = sorted(d for d in dn if d not in (".git", "__pycache__", "node_modules", "venv", ".venv") and not d.startswith("proofloop_"))
        for f in fn:
            p = os.path.join(dp, f); rel = os.path.relpath(p, root); files.add(rel)
            if f.endswith(".py") and not f.startswith("test_") and os.path.getsize(p) < 500_000:
                try: t = ast.parse(open(p, errors="ignore").read())
                except SyntaxError: continue
                reflib._set_alias(t)
                for c, name in reflib._calls(t): calls.setdefault(name, []).append((rel, c.lineno))
                for n in ast.walk(t):
                    if isinstance(n, ast.Import):
                        for a in n.names: imports.setdefault(a.name, []).append((rel, n.lineno))
                    elif isinstance(n, ast.ImportFrom) and n.module: imports.setdefault(n.module, []).append((rel, n.lineno))
    for r in rules:
        tgt = r["target"]
        if r["what"] == "call": hits = calls.get(tgt, []) + [h for k, v in calls.items() if k.endswith("." + tgt) for h in v]
        elif r["what"] == "import": hits = imports.get(tgt, [])
        else: hits = [(tgt, 0)] if tgt in files else []
        if r["verb"] == "forbid": out += [dict(source="USER RULE", rule="forbid %s %s" % (r["what"], tgt), file=f, line=ln, why=r["why"]) for f, ln in hits]
        elif not hits: out.append(dict(source="USER RULE", rule="require %s %s" % (r["what"], tgt), file="-", line=0, why=r["why"] or "required item not found"))
    return dict(findings=out, rules=len(rules), ignored_lines=ignored)

def full_run(root, user_md=None):
    core = core_scan(root)
    extra = apply_user_rules(root, user_md) if user_md else dict(findings=[], rules=0, ignored_lines=[])
    return dict(core=core, core_total=sum(len(v) for v in core.values()), extra=extra)

# ---------------- mutation checks of the rules (CP16) ----------------
EVASION = [  # code a careless or unusual author could write; every one SHOULD be flagged
 ("RL-INJ-SHELL", "from subprocess import run\nrun('ls ' + x, shell=True)\n"), ("RL-INJ-SHELL", "import subprocess as sp\nsp.Popen(cmd, shell=True)\n"),
 ("RL-INJ-SHELL", "from os import system\nsystem(cmd)\n"), ("RL-INT-PICKLE", "from pickle import loads\nloads(b)\n"), ("RL-INT-PICKLE", "import pickle as pk\npk.load(f)\n"),
 ("RL-FS-MKTEMP", "from tempfile import mktemp\nmktemp()\n"), ("RL-CRY-WEAKHASH", "from hashlib import md5\nmd5(b'x')\n"), ("RL-CRY-WEAKHASH", "import hashlib as h\nh.sha1(b'x')\n"),
 ("RL-CRY-NOVERIFY", "import requests as r\nr.get('u', verify=False)\n"), ("RL-INT-XML", "from xml.etree import ElementTree as ET\nET.fromstring(x)\n"),
 ("RL-INJ-SQL", "def f(c, n):\n    c.execute('select ' + n)\n"), ("RL-INJ-SQL", "def f(c, n):\n    c.execute('select %s' % n)\n"), ("RL-INJ-SQL", "def f(c, n):\n    c.execute('select {}'.format(n))\n"),
 ("RL-PROD-NOTIMEOUT", "import requests as rq\nrq.post('u', json={})\n"), ("RL-PROD-NOTIMEOUT", "from requests import get\nget('u')\n"),
 ("RL-INJ-EVAL", "def f(s):\n    return eval(s, {})\n"), ("RL-AUTH-HARDCODED", "class C:\n    password = 'hunter2hunter2'\n"),
 ("RL-CFG-DEBUG", "from flask import Flask\napp = Flask(__name__)\napp.run(host='0.0.0.0', debug=True)\n"),
]

def _neutralise(src):
    """rename every called function -> the rule must stop firing (it must key on the real call, not on lucky text)."""
    class T(ast.NodeTransformer):
        def visit_Call(self, n):
            self.generic_visit(n)
            if isinstance(n.func, ast.Name): n.func.id += "_x"
            elif isinstance(n.func, ast.Attribute): n.func.attr += "_x"
            return n
    return ast.unparse(ast.fix_missing_locations(T().visit(ast.parse(src))))

def mutation_report(alias=True):
    """Own mutation checks of the rule set. neutralise: bad samples with the call renamed must NOT fire. evasion: unusual spellings SHOULD fire."""
    neut_ok = neut_tot = 0; neut_bad = []
    for r in reflib.RULES:
        if r["id"] in ("RL-AUTH-HARDCODED", "RL-ERR-SWALLOW", "RL-CFG-DEBUG", "RL-LLM-NOCAP"): continue   # not call-name rules
        neut_tot += 1
        if not reflib.check_source(_neutralise(r["bad"]), [r]): neut_ok += 1
        else: neut_bad.append(r["id"])
    ev_ok, miss = 0, []
    saved = reflib._set_alias
    if not alias: reflib._set_alias = lambda t: reflib._ALIAS.clear()
    try:
        for rid, src in EVASION:
            rule = next(x for x in reflib.RULES if x["id"] == rid)
            if reflib.check_source(src, [rule]): ev_ok += 1
            else: miss.append((rid, src.splitlines()[0][:50]))
    finally: reflib._set_alias = saved
    return dict(neutralised_not_flagged="%d/%d" % (neut_ok, neut_tot), neutralise_failures=neut_bad, evasion_flagged="%d/%d" % (ev_ok, len(EVASION)), evasion_missed=miss)
