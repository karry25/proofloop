"""CP23: cited security rules for JavaScript / TypeScript. Line-level pattern rules (NOT a parser, NOT data-flow), so they are
cheaper and less exact than the Python rules: they can flag safe code and miss unusual spellings. Comments are blanked first.
Category mapping comes from the OWASP Top 10 2025 page fetched on 2026-12-02 (reflib.FETCHED["T10"]); what each JS API does
(for example innerHTML parsing markup) is NOT from a separately fetched source and is labelled that way in the finding."""
import os, re
from . import reflib

T10 = "OWASP Top 10 2025 "
RULES = [
 dict(id="RL-JS-EVAL", title="eval or new Function on text", rx=r"\beval\s*\(|\bnew\s+Function\s*\(", tag=T10 + "A05 Injection", fix="Parse the data (JSON.parse) or call a fixed function instead of running text as code.",
      bad="function f(s) { return eval(s); }\n", good="function f(s) { return JSON.parse(s); }\n"),
 dict(id="RL-JS-SHELL", title="Shell command built from text", rx=r"\b(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|[^)\n]*['\"`]\s*\+|[A-Za-z_$][\w$]*\s*[,)])", tag=T10 + "A05 Injection",
      fix="Use execFile/spawn with an argument array and no shell.", bad="const cp = require('child_process');\nfunction f(x) { cp.exec('ls ' + x); }\n", good="const cp = require('child_process');\nfunction f(x) { cp.execFile('ls', [x]); }\n"),
 dict(id="RL-JS-XSS", title="HTML built from text in the page", rx=r"\.innerHTML\s*=(?!\s*['\"`][^'\"`$]*['\"`]\s*;)|\bdangerouslySetInnerHTML\b|\bdocument\.write\s*\(", tag=T10 + "A05 Injection",
      fix="Set textContent, or sanitise the markup first.", bad="function f(el, s) { el.innerHTML = s; }\n", good="function f(el, s) { el.textContent = s; }\n"),
 dict(id="RL-JS-SQL", title="SQL built by joining text", rx=r"\.(?:query|execute)\s*\(\s*(?:`[^`]*\$\{|['\"][^'\"\n]*['\"]\s*\+)", tag=T10 + "A05 Injection",
      fix="Use placeholders and pass the values separately.", bad="function f(db, n) { return db.query('select * from t where a=' + n); }\n", good="function f(db, n) { return db.query('select * from t where a=?', [n]); }\n"),
 dict(id="RL-JS-NOSQL", title="Database query condition built from text ($where)", rx=r"\$where\s*:\s*(?:`[^`]*\$\{|['\"][^'\"\n]*['\"]\s*\+)", tag=T10 + "A05 Injection",
      fix="Use normal query operators with values, not a JavaScript condition built from text.", bad="const q = { $where: `this.id == ${id}` };\n", good="const q = { id: id };\n"),
 dict(id="RL-JS-WEAKHASH", title="MD5 or SHA-1 hash", rx=r"createHash\(\s*['\"](?:md5|sha1)['\"]", tag=T10 + "A04 Cryptographic Failures",
      fix="Use SHA-256 or better for integrity; use scrypt/argon2 for passwords.", bad="const c = require('crypto');\nconst h = (p) => c.createHash('md5').update(p).digest('hex');\n", good="const c = require('crypto');\nconst h = (p) => c.createHash('sha256').update(p).digest('hex');\n"),
 dict(id="RL-JS-RANDOM", title="Math.random used for a secret or id", rx=r"(?i)(?:token|secret|password|passwd|session|nonce|otp|apikey|api_key)\w*[^;\n]*Math\.random\s*\(|Math\.random\s*\([^;\n]*(?:token|secret|password|session|nonce|otp)", tag=T10 + "A04 Cryptographic Failures",
      fix="Use crypto.randomBytes or crypto.randomUUID.", bad="const token = Math.random().toString(36);\n", good="const token = require('crypto').randomBytes(16).toString('hex');\n"),
 dict(id="RL-JS-TLS", title="TLS certificate check turned off", rx=r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0", tag=T10 + "A04 Cryptographic Failures",
      fix="Leave certificate checks on; trust a private CA explicitly if needed.", bad="const o = { rejectUnauthorized: false };\n", good="const o = { rejectUnauthorized: true };\n"),
 dict(id="RL-JS-ERR-SWALLOW", title="Empty catch block hides errors", rx=r"catch\s*(?:\([^)]*\))?\s*\{\s*\}", tag=T10 + "A10 Mishandling of Exceptional Conditions",
      fix="Handle or log the error, or rethrow it.", bad="function f() { try { g(); } catch (e) {} }\n", good="function f() { try { g(); } catch (e) { console.error(e); } }\n"),
]
EXTS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx")
SKIP = {".git", "node_modules", "dist", "build", "vendor", "__pycache__", "venv", ".venv", "test", "tests", "__tests__", "examples", "example", "benchmarks"}
_BLOCK = re.compile(r"/\*.*?\*/", re.S)


def _blank(src):
    src = _BLOCK.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), src)
    return "\n".join(re.sub(r"(?<![:'\"`\\])//.*$", "", ln) for ln in src.split("\n"))


def check_source(src):
    out = []
    for i, ln in enumerate(_blank(src).split("\n"), 1):
        for r in RULES:
            if re.search(r["rx"], ln): out.append((r["id"], i))
    return out


def scan_project(root):
    out = []
    by = {r["id"]: r for r in RULES}
    cite = [dict(url=reflib.FETCHED["T10"][0], shows=reflib.FETCHED["T10"][1][:90] + " (category only; the JS API behaviour is not from a fetched source)")]
    for dp, dn, fn in os.walk(root):
        dn[:] = sorted(d for d in dn if d not in SKIP and not d.startswith("proofloop_"))
        for f in sorted(fn):
            if not f.endswith(EXTS) or re.search(r"(\.(test|spec)\.|^test|\.d\.ts$|\.min\.)", f): continue
            p = os.path.join(dp, f)
            if os.path.islink(p) or os.path.getsize(p) > 500_000: continue
            for rid, ln in check_source(open(p, errors="ignore").read()):
                r = by[rid]
                out.append(dict(rule=rid, title=r["title"], file=os.path.relpath(p, root), line=ln, tags=[r["tag"]], sources=cite, fix=r["fix"], gate="security"))
    return out


def verify_library():
    """Self-check on my own samples: every rule flags its bad sample and not its good sample."""
    probs = []
    for r in RULES:
        if r["id"] not in [x for x, _ in check_source(r["bad"])]: probs.append(r["id"] + ": bad sample not flagged")
        if r["id"] in [x for x, _ in check_source(r["good"])]: probs.append(r["id"] + ": good sample flagged")
    return probs
