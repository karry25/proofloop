"""CP3 guardrail and security rule pack. Stdlib only; PARSES target files, never runs them. Runs in the sandbox
(python3 -I /proofloop/guardscan.py /work, nonce on stdin) or directly in tests. Secrets are only ever shown masked."""
import ast, os, re, sys, json

RULES = {
 "G001": ("high", "hardcoded API key / secret / token in code"),
 "G002": ("high", ".env file with real values shipped in the project"),
 "G003": ("high", "open database / permissive access rule (public read/write, RLS off, grant to public)"),
 "G004": ("high", "record fetched by a caller-supplied id with no owner/tenant check (cross-user access)"),
 "G005": ("high", "OTP / code verification with no rate limit or attempt lock"),
 "G006": ("high", "OTP / verification code returned in the API response"),
 "G007": ("medium", "state-changing HTTP endpoints but no CSRF protection anywhere"),
 "G008": ("high", "password hashed with a fast hash (md5/sha1/sha256) instead of scrypt/bcrypt/argon2/pbkdf2"),
 "G009": ("high", "LLM prompt built from raw user input with no injection guard"),
 "G010": ("high", "unsafe shell / deserialization / path use"),
 "G011": ("high", "dependency pinned to a version with a known vulnerability (offline advisory snapshot)"),
 "G012": ("medium", "debug mode enabled"),
 "G013": ("high", "TLS certificate verification disabled"),
}
BLOCKED_RULES = {"G003-LIVE": "is a deployed database actually reachable without auth: needs a live host; cannot be tested locally",
                 "G011-FRESH": "advisory list is a small offline snapshot; freshness against live CVE feeds cannot be checked without network"}

ADVISORIES = [  # (package, fixed_in, id)  snapshot, incomplete by design
 ("requests", (2, 31, 0), "CVE-2023-32681"), ("pyyaml", (5, 4, 0), "CVE-2020-14343"), ("urllib3", (1, 26, 5), "CVE-2021-33503"),
 ("jinja2", (3, 1, 3), "CVE-2024-22195"), ("pillow", (10, 0, 1), "CVE-2023-4863"), ("flask", (2, 2, 5), "CVE-2023-30861"),
]
SECRET_PATTERNS = [r"sk-[A-Za-z0-9_\-]{16,}", r"AKIA[0-9A-Z]{16}", r"gh[pousr]_[A-Za-z0-9]{30,}", r"AIza[0-9A-Za-z_\-]{30,}",
                   r"xox[baprs]-[A-Za-z0-9\-]{10,}", r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
                   r"(?i)(?:api[_-]?key|secret|passwd|password|token|auth)\w*\s*[=:]\s*['\"]([A-Za-z0-9_\-/+=.]{12,})['\"]"]
PLACEHOLDER = re.compile(r"(?i)(example|placeholder|changeme|your[_-]|xxx|<.*>|dummy|test|\$\{|os\.environ|getenv)")
GUARD_WORDS = ("rate", "limit", "attempt", "throttle", "lock", "retries", "max_tries", "captcha")
OWNER_WORDS = ("user", "owner", "tenant", "current_user", "session", "auth", "account", "org", "permission", "can_access")
INJ_GUARD = ("sanitize", "injection", "guard", "delimiter", "untrusted", "moderat", "escape_prompt", "<user", "```user", "strip_instructions", "filter_input")
USER_INPUT_NAMES = {"user_input", "question", "query", "message", "user_message", "text", "prompt", "user_prompt", "msg", "input_text"}
FAST_HASH = {"md5", "sha1", "sha256", "sha512"}


def mask(s):
    s = str(s)
    return "*" * 8 if len(s) <= 8 else s[:2] + "*" * 6 + s[-2:]


def redact(text):
    """Mask any secret-looking value in free text (used before a diff leaves the sandbox/service)."""
    def sub(m):
        val = m.group(1) if m.groups() else m.group(0)
        if PLACEHOLDER.search(val) or PLACEHOLDER.search(m.group(0)): return m.group(0)
        return m.group(0).replace(val, mask(val))
    for rx in SECRET_PATTERNS + [r"(?m)\b[A-Z][A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASS|PASSWORD|PWD|AUTH)[A-Z0-9_]*\s*=\s*([^\s\"']{6,})", r"://[^:/\s@]+:([^@\s]{3,})@"]:
        text = re.sub(rx, sub, text)
    return text


def _read(p):
    try:
        with open(p, "rb") as f: return f.read(1_000_000).decode("utf-8", "replace")
    except OSError: return ""


def _funcs(tree):
    return [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]


def _src(txt, n):
    return ast.get_source_segment(txt, n) or ""


def scan_dir(root):
    F = []
    def add(rel, line, rule, extra=None):
        d = {"file": rel, "line": line, "rule": rule, "sev": RULES[rule][0], "msg": RULES[rule][1]}
        if extra: d.update(extra)
        F.append(d)
    csrf_seen, post_lines, llm_files = False, [], set()
    files = []
    for dp, dn, fn in os.walk(root):
        dn[:] = sorted(d for d in dn if d not in (".git", "__pycache__", "node_modules", "venv", ".venv", "proofloop_evals", "proofloop_regress"))
        for f in sorted(fn):
            p = os.path.join(dp, f)
            if os.path.islink(p) or os.path.getsize(p) > 1_000_000: continue
            files.append((p, os.path.relpath(p, root)))
    for p, rel in files:
        base = os.path.basename(rel)
        txt = _read(p)
        low = txt.lower()
        # G002 .env
        if re.fullmatch(r"\.env(\.[\w-]+)?", base) and not base.endswith((".example", ".sample", ".template")):
            if re.search(r"(?m)^\s*[A-Z_]+\s*=\s*\S{6,}", txt): add(rel, 1, "G002")
        # G001 secrets (all text-ish files)
        if base.endswith((".py", ".js", ".ts", ".json", ".yml", ".yaml", ".toml", ".cfg", ".ini", ".env", ".md", ".txt", ".sh")) or base.startswith(".env"):
            for rx in SECRET_PATTERNS:
                for m in re.finditer(rx, txt):
                    val = m.group(1) if m.groups() else m.group(0)
                    if PLACEHOLDER.search(val) or PLACEHOLDER.search(m.group(0)): continue
                    add(rel, txt[:m.start()].count("\n") + 1, "G001", {"preview": mask(val)})
        # G003 open DB / permissive rules
        if base.endswith((".json", ".rules", ".sql", ".yml", ".yaml", ".conf", ".cfg")):
            if re.search(r'"\.(read|write)"\s*:\s*(true|"true")', low) or re.search(r"disable\s+row\s+level\s+security", low) \
               or re.search(r"grant\s+all\b[^;]*\bto\s+(public|anon)\b", low) or re.search(r"bind_?ip\s*[:=]\s*['\"]?0\.0\.0\.0", low) and "auth" not in low:
                m = re.search(r'"\.(read|write)"|disable\s+row|grant\s+all|bind_?ip', low)
                add(rel, low[:m.start()].count("\n") + 1 if m else 1, "G003")
        # G011 deps
        if re.fullmatch(r"requirements[\w.-]*\.txt", base):
            for i, line in enumerate(txt.splitlines(), 1):
                m = re.match(r"\s*([A-Za-z0-9_.\-]+)\s*==\s*([0-9][0-9.]*)", line)
                if not m: continue
                name, ver = m.group(1).lower().replace("_", "-"), tuple(int(x) for x in m.group(2).split(".") if x.isdigit())
                for pkg, fixed, cve in ADVISORIES:
                    if name == pkg and (ver + (0, 0, 0))[:3] < (fixed + (0, 0, 0))[:3]:
                        add(rel, i, "G011", {"advisory": cve, "fixed_in": ".".join(map(str, fixed))})
        if not base.endswith(".py"): continue
        if re.search(r"csrf|xsrf|samesite", low): csrf_seen = True
        if re.search(r"\b(openai|anthropic|genai|groq|langchain|llm|system_prompt|chat\.completions|messages\s*=)", low): llm_files.add(rel)
        try: tree = ast.parse(txt)
        except (SyntaxError, ValueError, RecursionError): continue
        for n in ast.walk(tree):
            if isinstance(n, ast.FunctionDef) and n.name == "do_POST": post_lines.append((rel, n.lineno))
            if isinstance(n, ast.FunctionDef):
                for d in n.decorator_list:
                    s = ast.dump(d).lower()
                    if ("post" in s and ("route" in s or "post" in s)) and re.search(r"'(post|put|delete|patch)'", s.replace('"', "'")) or (isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in ("post", "put", "delete", "patch")):
                        post_lines.append((rel, n.lineno))
            if isinstance(n, ast.Call):
                fname = n.func.attr if isinstance(n.func, ast.Attribute) else (n.func.id if isinstance(n.func, ast.Name) else "")
                owner = ast.unparse(n.func.value) if isinstance(n.func, ast.Attribute) else ""
                kws = {k.arg: k.value for k in n.keywords}
                if fname in FAST_HASH and owner.endswith("hashlib") and n.args and re.search(r"pass|pwd", ast.unparse(n.args[0]), re.I): add(rel, n.lineno, "G008")
                if fname == "new" and owner.endswith("hashlib") and n.args and isinstance(n.args[0], ast.Constant) and str(n.args[0].value).lower() in FAST_HASH and len(n.args) > 1 and re.search(r"pass|pwd", ast.unparse(n.args[1]), re.I): add(rel, n.lineno, "G008")
                if (fname == "system" and owner == "os") or (fname in ("run", "call", "Popen", "check_output", "check_call") and "subprocess" in owner and isinstance(kws.get("shell"), ast.Constant) and kws["shell"].value is True) \
                   or (fname in ("loads", "load") and owner in ("pickle", "cPickle", "marshal", "dill")) or (fname == "load" and owner == "yaml" and "Loader" not in kws and len(n.args) < 2) \
                   or (fname == "extractall" and "filter" not in kws and "tar" in ast.unparse(n.func.value).lower()):
                    add(rel, n.lineno, "G010")
                if fname in ("eval", "exec") and isinstance(n.func, ast.Name) and n.args and not isinstance(n.args[0], ast.Constant): add(rel, n.lineno, "G010")
                if kws.get("verify") is not None and isinstance(kws["verify"], ast.Constant) and kws["verify"].value is False: add(rel, n.lineno, "G013")
                if fname == "_create_unverified_context": add(rel, n.lineno, "G013")
                if fname == "run" and isinstance(kws.get("debug"), ast.Constant) and kws["debug"].value is True and owner.lower() in ("app", "flask", "self.app"): add(rel, n.lineno, "G012")
            if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "DEBUG" for t in n.targets) and isinstance(n.value, ast.Constant) and n.value.value is True: add(rel, n.lineno, "G012")
        for fn_ in _funcs(tree):
            s = _src(txt, fn_); sl = s.lower(); name = fn_.name.lower()
            params = {a.arg for a in fn_.args.args + fn_.args.kwonlyargs}
            # G004 cross-user access
            idp = [a for a in params if a in ("id", "pk") or a.endswith("_id")]
            reads_req = re.search(r"request\.(args|json|form|values|view_args|path_params)|request\.match_info|\.query_params|\.path_params", s) is not None
            fetches = re.search(r"\.get\(|\.filter|\.query|select\s|\.find_one|\.fetchone|\.objects\.|\.get_or_404|\.first\(", s, re.I) is not None
            if (idp or (reads_req and re.search(r"[\"'](id|pk|\w+_id)[\"']", s))) and fetches and not any(w in sl for w in OWNER_WORDS) and not name.startswith("_") and (reads_req or "route" in "".join(ast.dump(d).lower() for d in fn_.decorator_list) or name.startswith(("get_", "show_", "view_", "read_", "fetch_", "download_", "delete_", "update_"))):
                add(rel, fn_.lineno, "G004")
            # G005 / G006 OTP
            if re.search(r"otp|verify_code|check_code|verify_pin|confirm_code|mfa_code", name):
                if any(k in name for k in ("verify", "check", "confirm", "validate", "login")) and not any(w in sl for w in GUARD_WORDS):
                    if not any(w in "".join(ast.dump(d).lower() for d in fn_.decorator_list) for w in GUARD_WORDS): add(rel, fn_.lineno, "G005")
            if re.search(r"otp|send_code|generate_code|verification_code|mfa", name) and not any(k in name for k in ("verify", "check", "validate")):
                for r in ast.walk(fn_):
                    if isinstance(r, ast.Return) and r.value is not None:
                        keys = [k.value for k in ast.walk(r.value) if isinstance(k, ast.Constant) and isinstance(k.value, str)]
                        kws2 = [k.arg for k in ast.walk(r.value) if isinstance(k, ast.keyword)]
                        if any(re.fullmatch(r"(otp|code|otp_code|verification_code|pin)", str(k), re.I) for k in keys + kws2):
                            add(rel, r.lineno, "G006"); break
            # G009 prompt injection
            if rel in llm_files and (params & USER_INPUT_NAMES):
                built = False
                for a in ast.walk(fn_):
                    if isinstance(a, ast.Assign) and any(isinstance(t, ast.Name) and re.search(r"prompt|messages|content", t.id, re.I) for t in a.targets):
                        v = ast.unparse(a.value)
                        if any(re.search(r"\b%s\b" % u, v) for u in (params & USER_INPUT_NAMES)) and isinstance(a.value, (ast.JoinedStr, ast.BinOp, ast.Call)): built = True
                if built and not any(w in sl for w in INJ_GUARD): add(rel, fn_.lineno, "G009")
            # G010 path use
            for c in ast.walk(fn_):
                if isinstance(c, ast.Call) and isinstance(c.func, ast.Name) and c.func.id == "open" and c.args:
                    a0 = ast.unparse(c.args[0])
                    if any(re.search(r"\b%s\b" % re.escape(pn), a0) for pn in params if pn not in ("self", "cls")) and (re.search(r"request|upload|user_", sl) or params & {"filename", "file_name", "user_path", "requested_path", "upload_path", "rel_path"}) \
                       and not any(w in sl for w in ("realpath", "abspath", "commonpath", "secure_filename", "resolve(", "basename", "is_relative_to")):
                        add(rel, c.lineno, "G010"); break
    if post_lines and not csrf_seen:
        add(post_lines[0][0], post_lines[0][1], "G007")
    seen, out = set(), []
    for f in F:
        k = (f["file"], f["line"], f["rule"])
        if k not in seen: seen.add(k); out.append(f)
    out.sort(key=lambda x: (x["file"], x["line"], x["rule"]))
    return out


def main():
    nonce = sys.stdin.read().strip()
    fl = scan_dir(sys.argv[1])
    slim = [[f["file"], f["line"], f["rule"], f.get("preview", "")] for f in fl]
    total = len(slim)
    while len(json.dumps(slim)) > 20000 and slim: slim.pop()
    print("PL_GUARD %s %s" % (nonce, json.dumps({"total": total, "findings": slim})))


if __name__ == "__main__":
    main()
