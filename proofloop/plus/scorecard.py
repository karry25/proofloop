"""CP6 signed evidence + scorecard, and the one-call pipeline: find bugs -> make evals -> guardrails -> fix loop -> signed report.
The report is signed with ProofLoop's existing HMAC evidence signer and bound to the exact state of the analysed project
(content hash of the tree, plus the git HEAD when there is one). It holds file paths, line numbers and rule ids only:
no file contents and no secret values."""
import os, json, time, subprocess
from .. import evidence, bugcheck, checks
from ..bugcheck import RULES as BUG_RULES
from . import common, evalgen, mutate, guardadd as GA, guardrails, fixloop
from .guardscan import RULES as G_RULES, BLOCKED_RULES

KIND = "proofloop-plus-scorecard/1"


def _git_head(src):
    if not os.path.isdir(os.path.join(src, ".git")): return None
    r = checks.git(src, "rev-parse", "HEAD")
    return r.stdout.strip() if r.returncode == 0 and len(r.stdout.strip()) == 40 else None


def commit_id(src):
    return {"tree_sha256": common.tree_hash(src), "git_head": _git_head(src)}


def build(src, sc_before, manifest, mutation, loop, not_checked):
    bugs = [{"n": i + 1, "file": x["file"], "line": x.get("line", 0), "rule": x["rule"], "source": x["src"]} for i, x in enumerate(sc_before["items"])]
    ev_base = {"status": loop.get("baseline_evals"), "generated": manifest["counts"], "blocked": manifest["blocked"]}
    rec = {"kind": KIND, "commit": commit_id(src), "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "bugs_found": bugs, "bug_count": len(bugs), "tests_before": sc_before["tests_status"],
           "evals": {"baseline": ev_base, "pass_rate_after": loop.get("evals_after"),
                     "mutation": ({"mutants": mutation["total"], "killed": mutation["killed"], "kill_rate": round(mutation["kill_rate"], 3)} if mutation and mutation.get("status") == "OK" else {"status": (mutation or {}).get("status", "NOT_RUN")})},
           "guardrails": {"added": [i["id"] for i in loop["items"] if i["status"] == "FIXED"],
                          "open": [{"id": i["id"], "status": i["status"], "rounds": i["rounds"]} for i in loop["items"] if i["status"] != "FIXED"]},
           "loop": {"verdict": loop["verdict"], "before_total": loop["before_total"], "after_total": loop.get("after_total"), "protected_unchanged": loop.get("protected_unchanged"),
                    "reverts": sum(i["reverts"] for i in loop["items"])},
           "not_checked": not_checked}
    return rec


def sign_report(key, rec):
    return evidence.sign(key, rec)


def verify_report(key, rec, src=None):
    """signature must verify; if `src` is given the report must still describe that exact state of the project."""
    sig_ok = evidence.verify(key, rec)
    commit_ok = None
    if src is not None:
        cur = commit_id(src); c = rec.get("commit", {})
        commit_ok = c.get("tree_sha256") == cur["tree_sha256"] and c.get("git_head") == cur["git_head"]
    return {"signature_ok": sig_ok, "commit_match": commit_ok, "valid": bool(sig_ok and (commit_ok is None or commit_ok))}


def analyze(src, data_dir, fix=True, mutation_cap=20, spec_md=None, rules_md=None, secfix_run=False):
    """Full pipeline on a COPY of src (src is never modified). Returns {"report": signed record, "loop": log, "work": copy dir}."""
    os.makedirs(data_dir, exist_ok=True)
    key = evidence.load_key(data_dir)
    work, skipped = common.copy_project(src)
    dep_notes = []
    wd = os.environ.get("PL_WHEEL_DIR")
    if wd:
        from . import deps as _deps
        di = _deps.install(work, wd)
        if di["installed"]: common.DEPS[os.path.abspath(work)] = di["dir"]
        dep_notes = ["installed from local wheels (real packages, wheels only): " + ", ".join(di["installed"])] if di["installed"] else []
        dep_notes += ["declared dependency %s not installed (no wheel): replaced by an empty stand-in, NOT really tested" % x for x in di["failed"]]
        dep_notes += ["dependency line not installable by design (url/vcs/path/hash): %s" % x for x in di["rejected"]]
    sc0 = GA.score(work)
    not_checked = ["live database exposure (%s)" % BLOCKED_RULES["G003-LIVE"], "advisory freshness (%s)" % BLOCKED_RULES["G011-FRESH"],
                   "non-Python source files are only checked by secret/config rules (no bug or code-pattern rules)"]
    not_checked += dep_notes
    if skipped: not_checked.append("%d files skipped (symlinks never followed; files over 2 MB not analysed)" % len(skipped))
    if sc0["tests_status"] == "INCONCLUSIVE": not_checked.append("target tests (none found or did not run)")
    if sc0["inconclusive"]: not_checked.append("part of the scan was inconclusive in the sandbox (treated as NOT checked)")
    plan = GA.plan(sc0["items"]); preview = GA.build(work, plan)
    loop = fixloop.run(work) if fix else None
    if loop is None:
        manifest = evalgen.generate(work, findings=[i for i in sc0["items"] if i["src"] == "cp1"])
        loop = {"items": [], "verdict": "NOT_CLEAN" if sc0["total"] else "NOT_VERIFIED", "baseline_evals": evalgen.run(work)["status"], "before_total": sc0["total"], "after_total": sc0["total"]}
    else:
        manifest = {"counts": {k: v for k, v in _manifest_counts(work).items()}, "blocked": []}
    not_checked += list(loop.get("eval_blocked") or manifest.get("blocked") or [])
    mut = None
    if loop.get("baseline_evals") == "PASS":
        scratch, _ = common.copy_project(src); evalgen.generate(scratch)         # mutate the ORIGINAL code's evals, on a scratch copy
        mut = mutate.check(scratch, cap=mutation_cap)
    else:
        not_checked.append("mutation check (baseline evals not green)")
    rec = build(src, sc0, manifest, mut, loop, not_checked)
    from . import gates as _gates, reviewer as _reviewer     # CP16/CP18: always-on cited core + heuristic reviewer (read-only scans of the copy)
    _core = _gates.core_scan(src)
    rec["reference_gates"] = {"counts": {g: len(v) for g, v in _core.items()}, "total": sum(len(v) for v in _core.values()),
                              "findings": [{"file": f["file"], "line": f.get("line", 0), "rule": f["rule"], "source": f["sources"][0]["url"]} for v in _core.values() for f in v][:40]}
    if rules_md:      # CP17: user's own rules, additive, shown separately
        ur = _gates.apply_user_rules(src, rules_md)
        rec["user_rules"] = {"label": "USER RULES (extra, core always runs)", "rules": ur["rules"], "lines_not_understood": len(ur["ignored_lines"]),
                             "findings": [{"file": f["file"], "line": f["line"], "rule": f["rule"]} for f in ur["findings"]][:40]}
    if spec_md:       # CP14: checkpoint list checked against the code, on a copy, with fix attempts
        from . import spec as _spec
        sr = _spec.check_and_fix(src, spec_md, fix=True)
        rec["checkpoints"] = {"summary_after": sr["summary"], "original_unchanged": sr["original_unchanged"],
                              "rows": [{"id": r["id"], "before": r["before"], "after": r["after"], "evidence": r["evidence"][:160], "fix_note": r["fix_note"][:160]} for r in sr["rows"]][:100]}
    if secfix_run:    # CP15: security fixes on a copy, verified (project tests are not re-run here: labelled)
        from . import secfix as _sf
        sf = _sf.fix_project(src, run_tests=False)
        rec["security_fixes"] = {"tests_rerun": False, "original_unchanged": sf["original_unchanged"], "still_open": len(sf["still_open"]),
                                 "items": [{"rule": i["rule"], "file": i["file"], "line": i["line"], "status": i["status"], "why": i["why"], "explanation": i["explanation"][:200], "checks": i.get("checks", [])} for i in sf["items"]][:60]}
    _rv = _reviewer.review_project(src)
    rec["reviewer"] = {"label": "HEURISTIC LOCAL REVIEWER (rule-based, not an LLM)", "total": len(_rv),
                       "findings": [{"file": f["file"], "line": f["line"], "issue": f["issue"], "chain": f["chain"][:140]} for f in _rv][:40]}
    from .guardscan import redact
    signed = sign_report(key, rec)
    from .. import validator as _validator      # independent second checker: shares no code with the builder
    validation = _validator.validate(signed, src, key)
    return {"report": signed, "validation": validation, "loop": loop, "work": work, "mutation": mut, "plan": plan, "preview_diff": redact(preview["diff"])[:30000],
            "no_safe_fix": preview["skipped"]}


def _manifest_counts(work):
    import json as _j
    out = {}
    p = os.path.join(work, evalgen.EVAL_DIR, "snapshot.json")
    if os.path.exists(p):
        d = _j.load(open(p)); out["edge_cases"] = len(d["cases"]); out["modules_importing"] = sum(1 for _, s in d["imports"] if s == "ok")
    return out
