"""Independent validator: a second, separate checker that re-examines a signed ProofLoop scorecard.
It shares NO code with the builder (does not import evidence.py, checks.py, bugcheck.py or plus/*): it re-implements
the signature check with hashlib/hmac and the tree hash on its own, and it only reads. It is deterministic, local, no
network, no AI model. A different (LLM) reviewer can be bolted on later, only with the owner's OK per project.
What it checks (each is PASS / FAIL, never silently skipped):
  V1 signature is valid for the runner key
  V2 the report still describes this exact project state (tree hash)
  V3 every reported bug points at a real file, a real line, inside the project
  V4 numbers agree with each other (bug_count, mutation killed<=mutants, loop totals)
  V5 a CLEAN verdict is not claimed while checks are open, tests did not run, or bugs remain
  V6 the report holds no secret-looking value
What it cannot do: judge whether the rules are good, or find bugs the rules miss. It says so in the output."""
import hashlib, hmac, json, os, re, sys

_SKIP = {".git", "__pycache__", "node_modules", "venv", ".venv"}
_SECRET = re.compile(r"AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|(?i:(api[_-]?key|secret|password|token))\s*[=:]\s*['\"][A-Za-z0-9_\-/+=]{12,}['\"]")


def _sig_ok(key, rec):
    body = json.dumps({k: v for k, v in rec.items() if k != "sig"}, sort_keys=True, separators=(",", ":"))
    return hmac.compare_digest(hmac.new(key, body.encode(), hashlib.sha256).hexdigest(), str(rec.get("sig", "")))


def _tree(root):
    h = hashlib.sha256()
    for dp, dn, fn in os.walk(root):
        dn[:] = sorted(d for d in dn if d not in _SKIP and d not in ("proofloop_evals", "proofloop_regress"))
        for f in sorted(fn):
            p = os.path.join(dp, f)
            if os.path.islink(p) or f == ".proofloop_copy": continue
            h.update(os.path.relpath(p, root).encode() + b"\0")
            with open(p, "rb") as fh: h.update(hashlib.sha256(fh.read()).digest())
    return h.hexdigest()


def _line_count(p):
    with open(p, "rb") as fh: return sum(1 for _ in fh)


def validate(report, src, key):
    checks = []

    def add(cid, ok, note):
        checks.append({"id": cid, "result": "PASS" if ok else "FAIL", "note": note})

    add("V1", bool(key) and _sig_ok(key, report), "signature matches the runner key")
    c = report.get("commit") or {}
    add("V2", c.get("tree_sha256") == _tree(src), "report describes this exact project state")
    root = os.path.realpath(src); bad = []
    for b in report.get("bugs_found", []):
        p = os.path.realpath(os.path.join(src, str(b.get("file", ""))))
        if not (p == root or p.startswith(root + os.sep)) or not os.path.isfile(p): bad.append("%s (no such file)" % b.get("file")); continue
        ln = int(b.get("line") or 0)
        if ln and ln > _line_count(p): bad.append("%s:%d (past end of file)" % (b.get("file"), ln))
    add("V3", not bad, "all %d reported bugs point at real files and lines" % len(report.get("bugs_found", [])) if not bad else "bad pointers: " + "; ".join(bad[:5]))
    ev = (report.get("evals") or {}).get("mutation") or {}; lp = report.get("loop") or {}; probs = []
    if report.get("bug_count") != len(report.get("bugs_found", [])): probs.append("bug_count differs from the bug list")
    if "mutants" in ev and not (0 <= ev.get("killed", 0) <= ev["mutants"]): probs.append("mutants killed exceeds mutants")
    if lp.get("after_total") is not None and lp.get("before_total") is not None and lp["after_total"] > lp["before_total"]: probs.append("more bugs after the fix loop than before")
    add("V4", not probs, "numbers agree" if not probs else "; ".join(probs))
    probs = []
    if lp.get("verdict") == "CLEAN":
        if (report.get("guardrails") or {}).get("open"): probs.append("CLEAN but guardrail items are open")
        if lp.get("after_total"): probs.append("CLEAN but bugs remain after the loop")
        if report.get("tests_before") == "INCONCLUSIVE" and not any("test" in str(x) for x in report.get("not_checked", [])): probs.append("CLEAN while target tests did not run and this is not listed as not checked")
    add("V5", not probs, "verdict is consistent with the evidence" if not probs else "; ".join(probs))
    hit = _SECRET.search(json.dumps(report))
    add("V6", not hit, "no secret-looking value in the report" if not hit else "secret-like text found in the report")
    ok = all(x["result"] == "PASS" for x in checks)
    return {"verdict": "VALIDATED" if ok else "REJECTED", "checks": checks,
            "limits": "Deterministic re-check of the report only. It cannot tell whether the rules are good or find bugs the rules miss."}


def main(argv=None):
    a = argv or sys.argv[1:]
    if len(a) != 3:
        print("usage: python -m proofloop.validator REPORT.json PROJECT_DIR KEY_FILE"); return 2
    rep = json.load(open(a[0])); key = open(a[2], "rb").read().strip()
    out = validate(rep.get("report", rep), a[1], key); print(json.dumps(out, indent=2)); return 0 if out["verdict"] == "VALIDATED" else 1


if __name__ == "__main__":
    sys.exit(main())
