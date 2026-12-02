"""CP13: source-cited rule library. Every rule cites an official public page that was fetched
(FETCHED dict, date of fetch) and has a bad and a good sample used to verify the rule itself.
Rules are AST checks, free and local. Citations say which page/section; nothing is quoted from memory."""
import ast, re

FETCHED = {  # url -> what the fetched page showed (2026-12-02, free public fetch)
 "T10": ("https://owasp.org/Top10/2025/", "OWASP Top 10 2025 list A01..A10 (A04 Cryptographic Failures, A05 Injection, A07 Authentication Failures, A08 Software or Data Integrity Failures, A10 Mishandling of Exceptional Conditions)"),
 "LLM": ("https://genai.owasp.org/llm-top-10/", "OWASP Top 10 for LLM Apps 2025 list LLM01..LLM10"),
 "ASVS": ("https://owasp.org/www-project-application-security-verification-standard/", "ASVS 5.0.0; req 1.2.5 OS command injection"),
 "NIST": ("https://www.nist.gov/itl/ai-risk-management-framework", "NIST AI RMF 1.0 (Jan 26 2023), GenAI Profile NIST-AI-600-1 (Jul 26 2024)"),
 "PYSUB": ("https://docs.python.org/3/library/subprocess.html", "Python subprocess docs"),
 "PYPICKLE": ("https://docs.python.org/3/library/pickle.html", "Warning: the pickle module is not secure; only unpickle data you trust"),
 "PYTMP": ("https://docs.python.org/3/library/tempfile.html", "tempfile docs, deprecated functions section"),
 "PYXML": ("https://docs.python.org/3/library/xml.html", "xml docs: billion laughs / quadratic blowup warnings"),
 "PYHASH": ("https://docs.python.org/3/library/hashlib.html", "hashlib docs, usedforsecurity warning"),
 "F12CFG": ("https://12factor.net/config", "Twelve-Factor App III Config: store config in the environment; config as constants in code is a violation"),
 "REQTO": ("https://requests.readthedocs.io/en/latest/user/quickstart/", "Requests quickstart, Timeouts: nearly all production code should use the timeout parameter"),
 "SQLITE": ("https://docs.python.org/3/library/sqlite3.html", "sqlite3 docs: always use placeholders instead of string formatting to bind values (avoids SQL injection)"),
 "PIPREP": ("https://pip.pypa.io/en/stable/topics/repeatable-installs/", "pip Repeatable Installs topic guide (pinning)"),
 "OWSQL": ("https://owasp.org/www-community/attacks/SQL_Injection", "OWASP SQL Injection attack page"),
 "PYSECRETS": ("https://docs.python.org/3/library/secrets.html", "secrets module docs"),
}

_ALIAS = {}
def _set_alias(tree):
    """import x as y / from x import z as w -> real dotted names, so aliased calls are still seen."""
    _ALIAS.clear()
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                if a.asname: _ALIAS[a.asname] = a.name
        elif isinstance(n, ast.ImportFrom) and n.module and not n.level:
            for a in n.names: _ALIAS[a.asname or a.name] = n.module + "." + a.name

def _name(n):
    r = _name0(n)
    if r:
        head, _, rest = r.partition(".")
        if head in _ALIAS: return _ALIAS[head] + ("." + rest if rest else "")
    return r

def _name0(n):
    if isinstance(n, ast.Name): return n.id
    if isinstance(n, ast.Attribute):
        b = _name0(n.value); return (b + "." if b else "") + n.attr
    return ""

def _calls(tree):
    for n in ast.walk(tree):
        if isinstance(n, ast.Call): yield n, _name(n.func)

def _kw(c, k):
    for x in c.keywords:
        if x.arg == k: return x.value
def _true(v): return isinstance(v, ast.Constant) and v.value is True
def _false(v): return isinstance(v, ast.Constant) and v.value is False

def r_shell(t):
    return [c.lineno for c, f in _calls(t) if (f in ("subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output", "subprocess.Popen", "subprocess.getoutput", "subprocess.getstatusoutput") and (_true(_kw(c, "shell")) or f.endswith(("getoutput", "getstatusoutput")))) or f in ("os.system", "os.popen")]
def r_pickle(t):
    return [c.lineno for c, f in _calls(t) if f in ("pickle.load", "pickle.loads", "cPickle.loads", "marshal.loads")]
def r_eval(t):
    return [c.lineno for c, f in _calls(t) if f in ("eval", "exec")]
def r_mktemp(t):
    return [c.lineno for c, f in _calls(t) if f == "tempfile.mktemp"]
def r_weakhash(t):
    out = []
    for c, f in _calls(t):
        if f in ("hashlib.md5", "hashlib.sha1") and not _false(_kw(c, "usedforsecurity")): out.append(c.lineno)
        if f == "hashlib.new" and c.args and isinstance(c.args[0], ast.Constant) and str(c.args[0].value).lower() in ("md5", "sha1"): out.append(c.lineno)
    return out
def r_random_token(t):
    out = []
    for n in ast.walk(t):
        if isinstance(n, ast.Assign) and any(re.search(r"token|secret|password|passwd|session|otp|api_?key", _name(x), re.I) for x in n.targets if isinstance(x, (ast.Name, ast.Attribute))):
            for c, f in _calls(n.value):
                if f in ("random.random", "random.randint", "random.randrange", "random.choice", "random.choices", "random.getrandbits", "random.sample"): out.append(n.lineno)
    return out
def r_xml(t):
    return [c.lineno for c, f in _calls(t) if f.endswith(("ElementTree.parse", "ElementTree.fromstring", "ElementTree.XML", "minidom.parseString", "minidom.parse", "ET.parse", "ET.fromstring"))]
def r_bare_except(t):
    out = []
    for n in ast.walk(t):
        if isinstance(n, ast.ExceptHandler) and (n.type is None or _name(n.type) in ("Exception", "BaseException")) and all(isinstance(b, (ast.Pass, ast.Continue)) for b in n.body):
            out.append(n.lineno)
    return out
def r_secret(t):
    out = []
    for n in ast.walk(t):
        if isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str) and len(n.value.value) >= 8:
            if any(re.search(r"password|passwd|secret|api_?key|token", _name(x), re.I) for x in n.targets if isinstance(x, (ast.Name, ast.Attribute))):
                out.append(n.lineno)
    return out
def r_debug(t):
    return [c.lineno for c, f in _calls(t) if f.endswith(".run") and _true(_kw(c, "debug"))]
def r_verify(t):
    return [c.lineno for c, f in _calls(t) if f.split(".")[-1] in ("get", "post", "put", "delete", "head", "patch", "request", "Session", "Client", "AsyncClient", "stream") and f.startswith(("requests.", "httpx.", "session.", "s.", "client.")) and _false(_kw(c, "verify"))]
_LLMCALL = re.compile(r"(chat\.completions\.create|completions\.create|messages\.create|generate_content|llm\.invoke)(?!\w)")
def _llm_calls(t):
    return [(c, f) for c, f in _calls(t) if _LLMCALL.search(f)]
def r_llm_nocap(t):
    return [c.lineno for c, f in _llm_calls(t) if not any(_kw(c, k) is not None for k in ("max_tokens", "max_output_tokens", "max_completion_tokens", "timeout", "generation_config"))]
def r_llm_out_exec(t):
    out = []
    for n in ast.walk(t):
        if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call) and _LLMCALL.search(_name(n.value.func)):
            names = {x.id for x in n.targets if isinstance(x, ast.Name)}
            for c, f in _calls(t):
                if f in ("eval", "exec", "os.system", "subprocess.run", "subprocess.call", "subprocess.Popen") and any(isinstance(a, ast.Name) and a.id in names for a in c.args):
                    out.append(c.lineno)
    return out
def r_prompt_concat(t):
    out = []
    for c, f in _llm_calls(t):
        for sub in ast.walk(c):
            if isinstance(sub, ast.JoinedStr) and any(isinstance(v, ast.FormattedValue) and isinstance(v.value, ast.Name) and re.search(r"user|query|question|input|message", v.value.id, re.I) for v in sub.values):
                out.append(c.lineno); break
    return out

def r_noto(t):
    return [c.lineno for c, f in _calls(t) if f in ("requests.get", "requests.post", "requests.put", "requests.delete", "requests.head", "requests.patch", "requests.request") and _kw(c, "timeout") is None]
def _dyn(a):
    """string built at run time: f-string with values, concatenation, % or .format"""
    if isinstance(a, ast.JoinedStr): return any(isinstance(v, ast.FormattedValue) for v in a.values)
    if isinstance(a, ast.BinOp) and isinstance(a.op, (ast.Add, ast.Mod)): return not (isinstance(a.left, ast.Constant) and isinstance(a.right, ast.Constant))
    if isinstance(a, ast.Call) and isinstance(a.func, ast.Attribute) and a.func.attr == "format": return True
    return False
def r_sql(t):
    return [c.lineno for c, f in _calls(t) if f.endswith((".execute", ".executemany", ".executescript")) and c.args and _dyn(c.args[0])]

def _s(src): return src

RULES = [
 dict(id="RL-INJ-SHELL", title="Shell command built for OS call", fn=r_shell, refs=["ASVS", "PYSUB", "T10"], tags=["OWASP Top 10 2025 A05 Injection", "ASVS 5.0.0 v5.0.0-1.2.5"],
   bad="import subprocess\ndef f(x):\n    subprocess.run('ls ' + x, shell=True)\n", good="import subprocess\ndef f(x):\n    subprocess.run(['ls', x])\n",
   variants_bad=["import os\ndef f(x):\n    os.system('ls ' + x)\n"], fix="Pass an argument list and leave shell off."),
 dict(id="RL-INT-PICKLE", title="Unpickling data", fn=r_pickle, refs=["PYPICKLE", "T10"], tags=["OWASP Top 10 2025 A08 Software or Data Integrity Failures"],
   bad="import pickle\ndef f(b):\n    return pickle.loads(b)\n", good="import json\ndef f(b):\n    return json.loads(b)\n", fix="Use a data format such as JSON for data you do not fully trust."),
 dict(id="RL-INJ-EVAL", title="eval or exec call", fn=r_eval, refs=["T10"], tags=["OWASP Top 10 2025 A05 Injection"],
   bad="def f(s):\n    return eval(s)\n", good="import ast\ndef f(s):\n    return ast.literal_eval(s)\n", fix="Use ast.literal_eval or a parser."),
 dict(id="RL-FS-MKTEMP", title="tempfile.mktemp", fn=r_mktemp, refs=["PYTMP"], tags=["Python docs: deprecated function"],
   bad="import tempfile\np = tempfile.mktemp()\n", good="import tempfile\np = tempfile.mkstemp()\n", fix="Use mkstemp or NamedTemporaryFile."),
 dict(id="RL-CRY-WEAKHASH", title="MD5 or SHA-1 used without usedforsecurity=False", fn=r_weakhash, refs=["PYHASH", "T10"], tags=["OWASP Top 10 2025 A04 Cryptographic Failures"],
   bad="import hashlib\nh = hashlib.md5(b'x')\n", good="import hashlib\nh = hashlib.sha256(b'x')\n", variants_good=["import hashlib\nh = hashlib.md5(b'x', usedforsecurity=False)\n"], fix="Use SHA-256 or a password hash; mark non-security use explicitly."),
 dict(id="RL-CRY-RANDOM-TOKEN", title="random module used for a token or secret", fn=r_random_token, refs=["PYSECRETS", "T10"], tags=["OWASP Top 10 2025 A04 Cryptographic Failures"],
   bad="import random\ntoken = random.randint(0, 10**9)\n", good="import secrets\ntoken = secrets.token_hex(16)\n", fix="Use the secrets module."),
 dict(id="RL-INT-XML", title="XML parsed with the stdlib parser", fn=r_xml, refs=["PYXML"], tags=["Python docs: XML vulnerabilities"],
   bad="import xml.etree.ElementTree as ET\nt = ET.fromstring('<a/>')\n", good="x = 1\n", fix="Parse untrusted XML with a hardened parser (defusedxml is not stdlib; check your policy)."),
 dict(id="RL-ERR-SWALLOW", title="Broad exception swallowed silently", fn=r_bare_except, refs=["T10"], tags=["OWASP Top 10 2025 A10 Mishandling of Exceptional Conditions"],
   bad="def f():\n    try:\n        g()\n    except Exception:\n        pass\n", good="def f():\n    try:\n        g()\n    except ValueError:\n        return None\n", fix="Catch specific errors and handle or log them."),
 dict(id="RL-AUTH-HARDCODED", title="Hardcoded secret in source", fn=r_secret, refs=["T10", "F12CFG"], tags=["OWASP Top 10 2025 A07 Authentication Failures"],
   bad="API_KEY = 'abcd1234efgh'\n", good="import os\nAPI_KEY = os.environ['API_KEY']\n", fix="Read secrets from the environment or a secret store."),
 dict(id="RL-CFG-DEBUG", title="Debug server enabled", fn=r_debug, refs=["T10"], tags=["OWASP Top 10 2025 A02 Security Misconfiguration"],
   bad="app.run(debug=True)\n", good="app.run()\n", fix="Turn debug off outside local development."),
 dict(id="RL-CRY-NOVERIFY", title="TLS verification disabled", fn=r_verify, refs=["T10"], tags=["OWASP Top 10 2025 A04 Cryptographic Failures"],
   bad="import requests\nrequests.get('https://x', verify=False)\n", good="import requests\nrequests.get('https://x')\n", fix="Keep verify on."),
 dict(id="RL-LLM-NOCAP", title="LLM call with no output cap or timeout", fn=r_llm_nocap, refs=["LLM", "NIST"], tags=["OWASP LLM10:2025 Unbounded Consumption", "NIST AI RMF Manage (tag only)"],
   bad="r = client.chat.completions.create(model='m', messages=[])\n", good="r = client.chat.completions.create(model='m', messages=[], max_tokens=300)\n", fix="Set max_tokens and a timeout."),
 dict(id="RL-LLM-OUTPUT-EXEC", title="Model output passed to eval/exec/shell", fn=r_llm_out_exec, refs=["LLM", "NIST"], tags=["OWASP LLM05:2025 Improper Output Handling", "NIST AI RMF Manage (tag only)"],
   bad="r = client.chat.completions.create(model='m', max_tokens=5)\nimport subprocess\nsubprocess.run(r)\n", good="r = client.chat.completions.create(model='m', max_tokens=5)\nprint(r)\n", fix="Treat model output as untrusted input; validate before use."),
 dict(id="RL-LLM-PROMPT-CONCAT", title="User input interpolated straight into an LLM call", fn=r_prompt_concat, refs=["LLM", "NIST"], tags=["OWASP LLM01:2025 Prompt Injection", "NIST AI RMF Map (tag only)"],
   bad="def f(user_input):\n    return client.chat.completions.create(messages=[{'role':'user','content':f'Answer {user_input}'}], max_tokens=5)\n",
   good="def f(user_input):\n    return client.chat.completions.create(messages=[{'role':'system','content':'s'},{'role':'user','content':user_input}], max_tokens=5)\n", fix="Keep user text in its own message and treat it as data."),
]
RULES += [
 dict(id="RL-INJ-SQL", title="SQL text built with string formatting", fn=r_sql, refs=["SQLITE", "OWSQL", "T10"], tags=["OWASP Top 10 2025 A05 Injection"],
   bad="def f(cur, name):\n    cur.execute(\"SELECT * FROM t WHERE n='\" + name + \"'\")\n", good="def f(cur, name):\n    cur.execute('SELECT * FROM t WHERE n=?', (name,))\n",
   variants_bad=["def f(cur, n):\n    cur.execute(f'SELECT * FROM t WHERE n={n}')\n"], fix="Pass values as parameters (placeholders)."),
 dict(id="RL-PROD-NOTIMEOUT", title="HTTP request without a timeout", fn=r_noto, refs=["REQTO"], tags=["Production readiness: Requests docs, Timeouts"],
   bad="import requests\nrequests.get('https://x')\n", good="import requests\nrequests.get('https://x', timeout=10)\n", fix="Pass timeout=."),
]
for _r in RULES:
    _r.setdefault("variants_bad", []); _r.setdefault("variants_good", [])
    _r["gate"] = "production" if _r["id"].startswith("RL-PROD") else ("llm" if _r["id"].startswith("RL-LLM") else "security")

def check_source(src, rules=None):
    try: t = ast.parse(src)
    except SyntaxError: return None
    _set_alias(t); out = []
    for r in (rules or RULES):
        for ln in sorted(set(r["fn"](t))): out.append((r["id"], ln))
    return out

def citations(rule):
    return [dict(url=FETCHED[k][0], shows=FETCHED[k][1]) for k in rule["refs"]]

def verify_library():
    """Self-check of the rules (my own samples). Returns list of problems; empty means all consistent."""
    probs = []
    for r in RULES:
        if not r["refs"] or any(k not in FETCHED for k in r["refs"]): probs.append((r["id"], "no fetched citation"))
        for s in [r["bad"]] + r["variants_bad"]:
            if r["id"] not in {i for i, _ in (check_source(s, [r]) and [(r["id"], 0)] or [])}: probs.append((r["id"], "misses bad sample"))
        for s in [r["good"]] + r["variants_good"]:
            if check_source(s, [r]): probs.append((r["id"], "flags good sample"))
        # mutation: swap bad->good text must stop firing is covered by good sample; also a bad sample with offending line deleted
    return probs

import os
def scan_project(root):
    """Run the cited rules over a project (read-only). Each finding carries its citations."""
    out = []
    for dp, dn, fn in os.walk(root):
        dn[:] = sorted(d for d in dn if d not in (".git", "__pycache__", "node_modules", "venv", ".venv") and not d.startswith("proofloop_"))
        for f in sorted(fn):
            if not f.endswith(".py") or f.startswith("test_"): continue
            p = os.path.join(dp, f)
            if os.path.islink(p) or os.path.getsize(p) > 500_000: continue
            with open(p, errors="ignore") as fh: src = fh.read()
            for rid, ln in (check_source(src) or []):
                r = next(x for x in RULES if x["id"] == rid)
                out.append(dict(rule=rid, title=r["title"], file=os.path.relpath(p, root), line=ln, tags=r["tags"], sources=citations(r), fix=r["fix"]))
    return out

def emit_evals(findings_root, dest):
    """One generated eval per rule: asserts the rule finds nothing in the project; the docstring carries the citation."""
    os.makedirs(dest, exist_ok=True); n = 0
    for r in RULES:
        c = "; ".join(x["url"] for x in citations(r))
        body = ('"""%s (%s). Sources: %s. Generated by ProofLoop from its cited rule library."""\nimport os, unittest\nfrom proofloop.plus import reflib\n\n'
                'class T(unittest.TestCase):\n    def test_clean(self):\n        root = os.environ.get("PL_PROJECT", "/work")\n        hits = [h for h in reflib.scan_project(root) if h["rule"] == %r]\n        self.assertEqual(hits, [], hits)\n') % (r["title"], "; ".join(r["tags"]), c, r["id"])
        open(os.path.join(dest, "test_ref_%s.py" % r["id"].lower().replace("-", "_")), "w").write(body); n += 1
    return n
