"""Shared helpers for ProofLoop Plus. Target repos are only ever touched as COPIES, and their code only runs in the sandbox."""
import os, shutil, hashlib, re, json, secrets, tempfile
from .. import sandbox

SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", ".mypy_cache"}
MAX_COPY_BYTES = 30_000_000
MAX_FILE_BYTES = 2_000_000  # data blobs are skipped and listed, not analysed
PLUS_DIR = os.path.dirname(os.path.abspath(__file__))


DEPS = {}  # copy dir -> installed-dependencies dir (mounted read-only at /deps in the sandbox)
BIG = {}   # copy dir -> [(host path, relative path)]: large data files are mounted READ-ONLY into the sandbox, never copied or run


def copy_project(src, dest=None):
    """Copy a project for analysis. Symlinks are NOT followed or copied (symlink-escape drill); .env files are copied
    but flagged by the guardrail scanner; oversized trees are refused."""
    dest = dest or tempfile.mkdtemp(prefix="plus_copy_")
    total, skipped = 0, []
    bigs = list(BIG.get(os.path.abspath(src), []))
    _deps = DEPS.get(os.path.abspath(src))
    for dp, dn, fn in os.walk(src):
        dn[:] = [d for d in dn if d not in SKIP_DIRS and not os.path.islink(os.path.join(dp, d))]
        for f in fn:
            p = os.path.join(dp, f)
            rel = os.path.relpath(p, src)
            if os.path.islink(p) or not os.path.isfile(p):
                skipped.append(rel); continue
            if os.path.getsize(p) > MAX_FILE_BYTES: bigs.append((os.path.abspath(p), rel)); continue
            total += os.path.getsize(p)
            if total > MAX_COPY_BYTES: raise ValueError("project too large")
            t = os.path.join(dest, rel); os.makedirs(os.path.dirname(t), exist_ok=True)
            shutil.copyfile(p, t)
    bigs = list({rel: (host, rel) for host, rel in bigs}.values())
    _harvest_big(dest, bigs)
    for host, rel in bigs:      # empty placeholder so the sandbox can bind the real file over it, read-only
        t = os.path.join(dest, rel); os.makedirs(os.path.dirname(t), exist_ok=True)
        if not os.path.exists(t): open(t, "w").close()
    BIG[os.path.abspath(dest)] = bigs
    if _deps: DEPS[os.path.abspath(dest)] = _deps
    open(os.path.join(dest, ".proofloop_copy"), "w").write("analysis copy; ProofLoop Plus never edits the original\n")
    return dest, skipped


def _harvest_big(dest, bigs):
    """Realistic example sentences from big data files (questions, queries): a few hundred short strings, no secrets, written next to the copy."""
    hp = os.path.join(dest, ".pl_harvest.txt")
    if os.path.exists(hp) or not bigs: return
    out, seen = [], set()
    for host, rel in bigs:
        if not rel.lower().endswith((".jsonl", ".json", ".csv", ".txt", ".tsv")): continue
        try:
            with open(host, errors="ignore") as f:
                for i, line in enumerate(f):
                    if i > 4000 or len(out) > 600: break
                    try: obj = json.loads(line)
                    except ValueError: obj = line.strip()
                    vals = [obj] if isinstance(obj, str) else [v for k, v in obj.items() if isinstance(v, str) and k.lower() in ("question", "query", "q", "prompt", "text", "title")] if isinstance(obj, dict) else []
                    for v in vals:
                        v = " ".join(v.split())
                        if 3 <= len(v.split()) <= 25 and len(v) <= 160 and v not in seen and re.fullmatch(r"[A-Za-z0-9 ,.'?%$/():&-]+", v): seen.add(v); out.append(v)
        except OSError: pass
    if out:
        step = max(1, len(out) // 40)
        open(hp, "w").write("\n".join(out[::step][:40]) + "\n")


def is_copy(work):
    return os.path.isfile(os.path.join(work, ".proofloop_copy"))


def tree_hash(root, ignore_dirs=("proofloop_evals", "proofloop_regress")):
    """Content hash of a project (path + bytes, sorted). Used to bind reports to the exact state that was analysed."""
    h = hashlib.sha256()
    for dp, dn, fn in os.walk(root):
        dn[:] = sorted(d for d in dn if d not in SKIP_DIRS and d not in ignore_dirs)
        for f in sorted(fn):
            p = os.path.join(dp, f)
            if os.path.islink(p) or f == ".proofloop_copy": continue
            h.update(os.path.relpath(p, root).encode() + b"\0")
            with open(p, "rb") as fh: h.update(hashlib.sha256(fh.read()).digest())
    return h.hexdigest()


def mask(s):
    """Never show a secret in full: first 2 + last 2 chars only, length hidden for short values."""
    s = str(s)
    return "*" * 8 if len(s) <= 8 else s[:2] + "*" * 6 + s[-2:]


def run_sandboxed(work, host_script, args=(), timeout=40, extra_ro=None):
    """Run a trusted ProofLoop script (read-only mounted at /proofloop/x.py) over `work` in the sandbox.
    Returns (nonce, result_dict). Output is only believed when it carries the per-run nonce."""
    nonce = secrets.token_hex(12)
    ro = {os.path.abspath(host_script): "/proofloop/" + os.path.basename(host_script), os.path.join(PLUS_DIR, "stubimports.py"): "/proofloop/stubimports.py", os.path.join(PLUS_DIR, "ownrun.py"): "/proofloop/ownrun.py"}
    if DEPS.get(os.path.abspath(work)): ro[DEPS[os.path.abspath(work)]] = "/deps"
    if os.environ.get("PL_DATA_MOUNT") == "1":      # opt-in: real data can exceed the sandbox CPU/memory caps
        for host, rel in BIG.get(os.path.abspath(work), []): ro[host] = "/work/" + rel
    ro.update(extra_ro or {})
    r = sandbox.run(work, ["python3", "-I", "/proofloop/" + os.path.basename(host_script), *args], timeout=timeout, extra_ro=ro, stdin_data=nonce)
    return nonce, r


def framed(nonce, tag, stdout):
    m = re.search(r"%s %s (\{.*\})" % (tag, nonce), stdout)
    if not m: return None
    try: return json.loads(m.group(1))
    except ValueError: return None
