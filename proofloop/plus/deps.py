"""CP12 product mode: install the project's DECLARED dependencies so its code really runs, instead of empty stand-ins.
Design (what is implemented here vs. what needs an owner decision):
  * parse requirements*.txt / pyproject.toml / setup.cfg into plain 'name[spec]' requirements. URLs, VCS, local paths,
    index/option lines and --hash pins are REJECTED and listed (nothing from the project chooses where files come from).
  * install = WHEELS ONLY (--only-binary=:all:, never runs setup.py), into a fresh target dir, from a local wheel directory
    (offline, --no-index) . This is implemented and drilled.
  * online mode (NOT enabled): same pip call but through an allowlisted proxy (pypi.org + files.pythonhosted.org only),
    started by ProofLoop, with a per-run size and time cap. Needs a host that can run the proxy; not built offline.
  * the installed tree is mounted READ-ONLY at /deps inside the sandbox (sandbox itself keeps no network).
  * packages that could not be installed fall back to labelled stand-ins: 'not really tested'."""
import os, re, subprocess, tempfile, sys, json

REQ_FILES = ("requirements.txt", "requirements.lock", "requirements-dev.txt", "requirements/base.txt", "requirements/prod.txt")
NAME_RX = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[A-Za-z0-9_,.-]+\])?\s*((?:[<>=!~]=?|===)\s*[A-Za-z0-9.*+!_-]+(?:\s*,\s*(?:[<>=!~]=?|===)\s*[A-Za-z0-9.*+!_-]+)*)?\s*(?:;.*)?$")


def _clean(line):
    line = line.split(" #")[0].strip()
    if not line or line.startswith("#"): return None, None
    if line.startswith("-") or "://" in line or line.startswith((".", "/", "git+", "file:")) or "@" in line.split(";")[0] or "--hash" in line:
        return None, line
    m = NAME_RX.match(line)
    if not m: return None, line
    return (m.group(1) + (m.group(3) or "").replace(" ", "")), None


def parse(work):
    """-> {'requirements': [...], 'rejected': [...], 'sources': [...]}"""
    reqs, rej, src = [], [], []
    for rel in REQ_FILES:
        p = os.path.join(work, rel)
        if os.path.isfile(p):
            src.append(rel)
            for l in open(p, errors="ignore"):
                r, bad = _clean(l)
                if r: reqs.append(r)
                elif bad: rej.append(bad[:80])
    p = os.path.join(work, "pyproject.toml")
    if os.path.isfile(p):
        t = open(p, errors="ignore").read()
        m = re.search(r"^dependencies\s*=\s*\[(.*?)\]", t, re.S | re.M)
        if m:
            src.append("pyproject.toml")
            for s in re.findall(r"[\"']([^\"']+)[\"']", m.group(1)):
                r, bad = _clean(s)
                if r: reqs.append(r)
                elif bad: rej.append(bad[:80])
    p = os.path.join(work, "setup.cfg")
    if os.path.isfile(p):
        m = re.search(r"install_requires\s*=\s*\n((?:[ \t]+.+\n?)+)", open(p, errors="ignore").read())
        if m:
            src.append("setup.cfg")
            for l in m.group(1).splitlines():
                r, bad = _clean(l)
                if r: reqs.append(r)
                elif bad: rej.append(bad[:80])
    seen, out = set(), []
    for r in reqs:
        k = re.split(r"[<>=!~\[]", r)[0].lower().replace("_", "-")
        if k not in seen: seen.add(k); out.append(r)
    return {"requirements": out, "rejected": rej, "sources": src}


def install(work, wheel_dir, timeout=120):
    """Offline wheels-only install into a fresh dir. Returns {'dir', 'installed': [...], 'failed': [...], 'rejected': [...]}."""
    plan = parse(work)
    target = tempfile.mkdtemp(prefix="pl_deps_")
    res = {"dir": target, "installed": [], "failed": [], "rejected": plan["rejected"], "declared": plan["requirements"]}
    if not wheel_dir or not os.path.isdir(wheel_dir):
        res["failed"] = list(plan["requirements"]); res["why"] = "no wheel directory given (online mode is not enabled)"
        return res
    for r in plan["requirements"]:
        p = subprocess.run([sys.executable, "-m", "pip", "install", "--no-index", "--find-links", wheel_dir, "--only-binary=:all:",
                            "--no-input", "--disable-pip-version-check", "--no-warn-script-location", "--target", target, r],
                           capture_output=True, text=True, timeout=timeout, cwd=target, env={"PATH": "/usr/bin:/bin", "HOME": target, "PIP_CONFIG_FILE": os.devnull})
        (res["installed"] if p.returncode == 0 else res["failed"]).append(r)
    return res
