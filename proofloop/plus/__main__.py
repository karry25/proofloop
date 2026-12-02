"""One-command CLI.   python3 -m proofloop.plus analyze PROJECT [--fix] [--out DIR]
                      python3 -m proofloop.plus verify REPORT.json PROJECT --data DIR
Everything runs on a COPY of PROJECT in the sandbox; PROJECT itself is never modified. Nothing is uploaded or pushed."""
import argparse, json, os, sys, tempfile
from .. import evidence
from . import scorecard


def main(argv=None):
    ap = argparse.ArgumentParser(prog="proofloop.plus")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyze"); a.add_argument("project"); a.add_argument("--fix", action="store_true", help="run the fix-and-recheck loop on the copy"); a.add_argument("--out", default="proofloop_plus_out"); a.add_argument("--mutants", type=int, default=20); a.add_argument("--spec", help="markdown checkpoint list to check the code against"); a.add_argument("--rules", help="your own extra rules (markdown), additive"); a.add_argument("--secfix", action="store_true", help="also fix security findings on the copy and verify")
    v = sub.add_parser("verify"); v.add_argument("report"); v.add_argument("project"); v.add_argument("--data", default="proofloop_plus_out")
    sp = sub.add_parser("spec"); sp.add_argument("project"); sp.add_argument("checkpoints_md"); sp.add_argument("--no-fix", action="store_true")
    rs = sub.add_parser("refscan"); rs.add_argument("project")
    sf = sub.add_parser("secfix"); sf.add_argument("project")
    gp = sub.add_parser("gates"); gp.add_argument("project"); gp.add_argument("--rules", help="optional markdown file with your own extra rules (additive)")
    rv = sub.add_parser("review"); rv.add_argument("project")
    lg = sub.add_parser("langs"); lg.add_argument("project"); lg.add_argument("--mutants", type=int, default=10)
    args = ap.parse_args(argv)
    if args.cmd == "langs":
        from . import langs
        rep = langs.analyze(args.project, args.mutants)
        for l, i in rep["languages"].items(): print("%-11s %4d files %7d lines  [%s] %s" % (l, i["files"], i["lines"], i["support"], i["note"]))
        for l, v in rep["per_language"].items():
            print("%s: %s" % (l, v["status"]), ("mutants %s killed %s (own set, small, not independent)" % (v.get("mutants_run"), v.get("killed"))) if v["status"] == "OK" else v.get("why", ""))
            for n in v.get("baseline", {}).get("notes", []): print("   note:", n)
        return 0
    if args.cmd == "gates":
        from . import gates
        r = gates.full_run(os.path.abspath(args.project), open(args.rules).read() if args.rules else None)
        for g, fs in r["core"].items():
            print("[core:%s] %d" % (g, len(fs)))
            for f in fs: print("   %s:%s %s | %s" % (f["file"], f["line"], f["rule"], f["sources"][0]["url"]))
        for f in r["extra"]["findings"]: print("[user rule] %s:%s %s %s" % (f["file"], f["line"], f["rule"], f["why"]))
        print("core findings:", r["core_total"], "| user rules applied:", r["extra"]["rules"], "| lines not understood:", len(r["extra"]["ignored_lines"])); return 0
    if args.cmd == "review":
        from . import reviewer
        for f in reviewer.review_project(os.path.abspath(args.project)): print("%s:%s %s | %s | %s" % (f["file"], f["line"], f["issue"], f["chain"], f["owasp"]))
        print("(heuristic local reviewer, rule-based, not an LLM)"); return 0
    if args.cmd == "secfix":
        from . import secfix
        r = secfix.fix_project(os.path.abspath(args.project))
        for i in r["items"]:
            print("%s %s:%s %s | why: %s | source: %s\n   %s" % (i["status"], i["file"], i["line"], i["problem"], i["why"], i["source"], i["explanation"]))
            for c, ok in i.get("checks", []): print("     check: %s -> %s" % (c, "ok" if ok else "FAIL"))
        print("still open after fixes:", r["still_open"], "| tests", r["tests_before"], "->", r["tests_after"], "| original unchanged:", r["original_unchanged"], "| fixed copy:", r["work"]); return 0
    if args.cmd == "refscan":
        from . import reflib
        from . import jsrules
        f = reflib.scan_project(os.path.abspath(args.project)) + jsrules.scan_project(os.path.abspath(args.project))
        for x in f: print("%s:%s %s [%s] source: %s" % (x["file"], x["line"], x["rule"], x["tags"][0], x["sources"][0]["url"]))
        print("%d findings (own rule library: Python by AST, JS/TS by line patterns, not a full audit)" % len(f)); return 0 if not f else 1
    if args.cmd == "spec":
        from . import spec
        r = spec.check_and_fix(os.path.abspath(args.project), open(args.checkpoints_md).read(), fix=not args.no_fix)
        for x in r["rows"]: print("%s %-10s -> %-10s %s | %s %s" % (x["id"], x["before"], x["after"], x["text"][:50], x["evidence"], x["fix_note"]))
        print("summary after:", r["summary"], "| original unchanged:", r["original_unchanged"], "| fixed copy:", r["work"]); return 0
    if args.cmd == "analyze":
        if not os.path.isdir(args.project): print("not a directory: %s" % args.project); return 2
        out = scorecard.analyze(os.path.abspath(args.project), args.out, fix=args.fix, mutation_cap=args.mutants, spec_md=(open(args.spec).read() if args.spec else None), rules_md=(open(args.rules).read() if args.rules else None), secfix_run=args.secfix)
        r = out["report"]; os.makedirs(args.out, exist_ok=True)
        with open(os.path.join(args.out, "scorecard.json"), "w") as f: json.dump(r, f, indent=1)
        print("ProofLoop Plus: %d issues found | guardrails added %d | still open %d | verdict %s" % (r["bug_count"], len(r["guardrails"]["added"]), len(r["guardrails"]["open"]), r["loop"]["verdict"]))
        print("evals: %s | mutation: %s" % (r["evals"]["pass_rate_after"], r["evals"]["mutation"]))
        for b in r["bugs_found"][:25]: print("  #%d %s:%s %s" % (b["n"], b["file"], b["line"], b["rule"]))
        print("reference gates (cited core): %d | reviewer (heuristic): %d" % (r["reference_gates"]["total"], r["reviewer"]["total"]))
        if "checkpoints" in r: print("checkpoints:", r["checkpoints"]["summary_after"])
        if "security_fixes" in r: print("security fixes:", {k: sum(1 for i in r["security_fixes"]["items"] if i["status"] == k) for k in ("FIXED", "OPEN", "REVERTED")})
        if "user_rules" in r: print("user rules: %d rules, %d findings" % (r["user_rules"]["rules"], len(r["user_rules"]["findings"])))
        print("NOT CHECKED:"); [print("  -", n) for n in r["not_checked"]]
        print("report: %s (signed; the project was not modified)" % os.path.join(args.out, "scorecard.json"))
        return 0 if r["loop"]["verdict"] == "CLEAN" else 1
    rec = json.load(open(args.report)); key = evidence.load_key(args.data)
    res = scorecard.verify_report(key, rec, os.path.abspath(args.project)); print(json.dumps(res)); return 0 if res["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
