"""Repair agent. UNTRUSTED: has no signing key, cannot mark gates. Only a rule-based repair for the two registered
finding types exists. No language model is connected, so no AI patches are claimed (spec section 16)."""
import difflib, os, re

FIXES = {
 "tenant_isolation": ('    tenant_id = user["tenant"]\n'
                      '    requested = request.get("tenant_id")\n'
                      '    if requested is not None and requested != tenant_id:\n'
                      '        return {"status": 403}\n'),
 "approval_integrity": ('def approve(job):\n'
                        '    job["status"] = "APPROVED"\n'
                        '    try:\n'
                        '        run_action(job)\n'
                        '    except Exception as exc:\n'
                        '        job["status"] = "FAILED"\n'
                        '        job["error"] = str(exc)\n'
                        '        return {"ok": False, "status": job["status"]}\n'
                        '    job["status"] = "DONE"\n'
                        '    return {"ok": True, "status": job["status"]}\n'),
}


class NoModelConnected(Exception):
    pass


def model_patch(*_a, **_k):
    raise NoModelConnected("no model adapter configured; AI repair not available")


def propose(work, check_type, static):
    """Return {file: new_text} or None when no safe rule-based fix exists."""
    if check_type not in FIXES or not static:
        return None
    path = os.path.join(work, static["file"])
    lines = open(path).read().splitlines(keepends=True)
    s, e = static["line"] - 1, static["end_line"]
    new = lines[:s] + [FIXES[check_type]] + lines[e:]
    return {static["file"]: "".join(new)}


def unified(work, changes):
    out = []
    for f, new in changes.items():
        old = open(os.path.join(work, f)).read()
        out += difflib.unified_diff(old.splitlines(True), new.splitlines(True), "a/" + f, "b/" + f)
    return "".join(out)


PROTECTED = re.compile(r"^(tests/|\.proofloop/|policy|\.github/)")


def guard(changes_or_files, work=None, new_texts=None):
    """Reject patches that touch tests, policy or CI config, or add skip/trivial asserts."""
    problems = []
    for f in changes_or_files:
        if PROTECTED.match(f):
            problems.append("patch touches protected path: " + f)
    for f, txt in (new_texts or {}).items():
        if re.search(r"@unittest\.skip|skipTest\(|assertTrue\(True\)", txt):
            problems.append("patch introduces skip/trivial assertion in " + f)
    return problems
