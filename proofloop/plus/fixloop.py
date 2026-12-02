"""CP5 fix-and-recheck loop. For each open item: try a fix, re-check, repeat, MAX 3 rounds per item, then stop and say so.
A fix is KEPT only if (1) the item is really gone on re-detection, (2) the baseline evals generated from the ORIGINAL code
are still green, (3) the target's own tests did not get worse, (4) every file still parses, and (5) no protected file
(tests, evals) was touched. Otherwise it is reverted. The loop never reports clean while anything is open."""
import os, hashlib, ast
from . import common, evalgen, guardadd as GA

MAX_ROUNDS = 3
PROTECTED_DIRS = ("tests", "test", evalgen.EVAL_DIR, evalgen.REG_DIR)


def _is_protected(rel):
    parts = rel.replace("\\", "/").split("/")
    return parts[0] in PROTECTED_DIRS or os.path.basename(rel).startswith("test_") or os.path.basename(rel) == "conftest.py"


def _walk(work):
    for dp, dn, fn in os.walk(work):
        dn[:] = [d for d in dn if d not in common.SKIP_DIRS]
        for f in fn:
            p = os.path.join(dp, f)
            if not os.path.islink(p): yield p, os.path.relpath(p, work)


def snapshot(work):
    return {rel: open(p, "rb").read() for p, rel in _walk(work)}


def restore(work, snap):
    for p, rel in list(_walk(work)):
        if rel not in snap: os.remove(p)
    for rel, data in snap.items():
        p = os.path.join(work, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        if not os.path.exists(p) or open(p, "rb").read() != data: open(p, "wb").write(data)


def protected_hash(work):
    h = hashlib.sha256()
    for p, rel in sorted(_walk(work), key=lambda x: x[1]):
        if _is_protected(rel): h.update(rel.encode() + b"\0" + open(p, "rb").read())
    return h.hexdigest()


def _parses(work):
    for p, rel in _walk(work):
        if rel.endswith(".py"):
            try: ast.parse(open(p, "rb").read())
            except (SyntaxError, ValueError): return False
    return True


def _default_strategy(work, item):
    GA.apply(work, [item], {item["id"]})


def _open_ids(sc):
    return {"%s:%s" % (i["file"], i["rule"]) for i in sc["items"] if i["rule"] not in ("T001", "B000")}


def run(work, strategies=None, max_rounds=MAX_ROUNDS):
    """work: a COPY (refused otherwise). strategies: optional {rule: [callable(work, item), ...]} (used by drills)."""
    if not common.is_copy(work): raise PermissionError("fix loop works on analysis copies only")
    max_rounds = min(max_rounds, MAX_ROUNDS)
    before = GA.score(work)
    ev = evalgen.generate(work, findings=[i for i in before["items"] if i["src"] == "cp1"])
    base_evals = evalgen.run(work)
    log = {"eval_blocked": ev["blocked"], "baseline_evals": base_evals["status"], "tests_before": before["tests_status"], "items": [], "before_total": before["total"]}
    if base_evals["status"] != "PASS":
        log.update(verdict="BLOCKED", reason="baseline evals are not green on the original code (%s): cannot judge fixes" % base_evals["status"], after_total=before["total"], open=before["total"])
        return log
    prot0 = protected_hash(work)
    for item in GA.plan(before["items"]):
        entry = {"id": item["id"], "file": item["file"], "rule": item["rule"], "rounds": 0, "reverts": 0, "events": [], "status": "OPEN"}
        log["items"].append(entry)
        if _is_protected(item["file"]):
            entry["events"].append("protected file: the loop never edits tests or evals"); entry["status"] = "OPEN_PROTECTED"; continue
        strat = (strategies or {}).get(item["rule"])
        if strat is None:
            if not item["fixable"]:
                entry["events"].append("no safe fix exists: stopped before round 1"); entry["status"] = "OPEN_NO_SAFE_FIX"; continue
            strat = [_default_strategy]
        for rnd in range(1, max_rounds + 1):
            if rnd > len(strat):
                entry["events"].append("no further strategy after round %d" % (rnd - 1)); break
            entry["rounds"] = rnd
            snap = snapshot(work)
            try:
                strat[rnd - 1](work, item)
            except Exception as e:
                restore(work, snap); entry["reverts"] += 1; entry["events"].append("round %d: fix raised %s: reverted" % (rnd, type(e).__name__)); continue
            why = None
            if protected_hash(work) != prot0: why = "touched a protected test/eval file"
            elif not _parses(work): why = "a file no longer parses"
            else:
                ev_now = evalgen.run(work)
                sc = GA.score(work)
                if ev_now["status"] != "PASS": why = "evals no longer green (%s)" % ev_now["status"]
                elif before["tests_status"] == "PASS" and sc["tests_status"] != "PASS": why = "target tests got worse (%s)" % sc["tests_status"]
                elif sc["inconclusive"]: why = "re-check inconclusive"
                elif item["id"] in _open_ids(sc): why = "item still present after the fix"
            if why:
                restore(work, snap); entry["reverts"] += 1; entry["events"].append("round %d: %s: reverted" % (rnd, why)); continue
            entry["status"] = "FIXED"; entry["events"].append("round %d: fixed and re-verified" % rnd); break
        else:
            pass
        if entry["status"] != "FIXED":
            entry["status"] = "OPEN_LIMIT" if entry["rounds"] >= max_rounds else "OPEN"
            entry["events"].append("stopped: item remains open")
    after = GA.score(work); ev_final = evalgen.run(work)
    open_items = [e for e in log["items"] if e["status"] != "FIXED"]
    ok = (not open_items and not after["inconclusive"] and ev_final["status"] == "PASS" and after["tests_status"] != "FAIL" and after["total"] == 0 and protected_hash(work) == prot0)
    log.update(after_total=after["total"], tests_after=after["tests_status"], evals_after=ev_final["status"], open=len(open_items) + (0 if open_items else after["total"]),
               protected_unchanged=protected_hash(work) == prot0, verdict="CLEAN" if ok else "NOT_CLEAN")
    return log
