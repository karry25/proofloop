# ProofLoop

A local tool that checks a project for bugs and security problems, writes tests ("evals") for it, adds guardrails, and shows an honest report of what was proven and what was not.

Drop a zip or paste code, run analyze, read the report. Everything runs on your own machine. No accounts, no network calls, no AI model, no paid services. Your project is only ever touched as a copy inside a sandbox (bubblewrap).

Status: working prototype by one student. Not audited by a third party. Not a replacement for a real security review.

## Quick start

    python3 -m proofloop.server          # then open http://127.0.0.1:8765
    python3 -m proofloop.plus analyze /path/to/project --out out_dir
    python3 -m proofloop.plus verify out_dir/scorecard.json /path/to/project --data out_dir
    python3 -m proofloop.plus langs /path/to/project

Needs Python 3.10+ and `bwrap` (bubblewrap) on Linux. Go and Node are used only if you analyze Go or JavaScript projects. The React UI is already bundled (`proofloop/ui/app.js`); to rebuild it: `cd ui_react && npm install && npx esbuild src/main.jsx --bundle --minify --outfile=../proofloop/ui/app.js --loader:.jsx=jsx`.

Tests: `python3 run_tests.py --record` runs every test module in parallel and writes `docs/last_test_run.txt` (needs `bwrap`). Dec 3 2026 recorded run: 227 tests, all pass, about 60 s.

Independent validator: after every analysis a separate checker (`proofloop/validator.py`, shares no code with the builder) re-verifies the signed report: signature, exact project state, every bug's file and line, numbers agree, no CLEAN claim while checks are open, no secrets. Run it by hand: `python3 -m proofloop.validator REPORT.json PROJECT KEYFILE`. It is deterministic and rule-based. It cannot tell whether the rules are good.

Trust limit: the project's tests run as repo code inside the sandbox, so hostile code could lie about its result. ProofLoop now refuses a PASS when fewer tests ran than the source visibly contains (INCONCLUSIVE instead). It still cannot catch a lie that keeps the count right.

## What is built, partly built, not built

| Area | Status | Notes |
| --- | --- | --- |
| Python bug check, eval generator, mutation check | Built | Mutation = break a line on purpose, see if tests notice. |
| Python security rules (AST based, OWASP-tagged) | Built | Rule-based, can miss things and flag harmless code. |
| Guardrail adder, fix-and-recheck loop (max 3 rounds) | Built | Approved diffs only, on a copy. Small set of fix shapes. |
| Signed scorecard tied to an exact commit | Built | Detects tampering with the report. |
| Web UI: login, drop zip, paste code, report | Built | React, local only. Safe unzip (size, path and link limits). |
| JavaScript: project's own tests + mutation | Partly | Uses `node --test`. The `ava` runner is a look-alike, not really tested. |
| JavaScript security rules (9 patterns) | Partly | Line patterns, not data-flow. Misses and false alarms happen. |
| Go: project's own tests + mutation | Partly | Compiled on the host with cgo off, test binaries run in the sandbox. One flaky BLOCKED seen on first run. |
| TypeScript, Java, C/C++, Rust, Ruby, PHP | Not built | Detected only, no checks. |
| Missing third-party packages | Partly | Replaced by empty stand-ins. Code using them is only import-checked, labelled "not really tested". |
| Live database checks, CVE freshness | Not built | Need network. |
| Hosting, TLS deployment, multi-user use | Not built | Local use only. |
| Independent accuracy benchmark | Not built | See numbers below. |

## Numbers (own small sets, not independent)

- Own seeded set and hand-triage only. Samples are small; some rule sets were tuned on the cases they are scored on.
- JS rules, held-out own set: 21 of 22 correct (one false alarm on `eval(` inside a string).
- OWASP NodeGoat (deliberately vulnerable app): 5 findings, 4 true, 1 false. Other known NodeGoat bugs are outside the 9 rules.
- Mutants caught by the project's own tests: is-plain-obj (JS) 10/10, go-shellquote (Go) 10/10, shlex (Go) 7/10, humanize (Python) 10/15, itsdangerous (Python) 5/15.
- Python rule hand-triage on itsdangerous: 2 flags, both false alarms. On bottle: 11 flags, 2 real but guarded, 3 by design, 2 intentional, 4 false.

## Safety rules the tool follows

Free and local only. Core gates always run; user rules can only add. Sandbox limits are never loosened. No real attack payloads in tests. Stand-ins are always labelled.

## Docs

`docs/architecture.md`, `docs/threat-model.md`, `docs/CP8_SECURITY_REVIEW.md`, `docs/evaluations.md`, `docs/OLD_README_NOTES.md` (earlier notes). Wording in older docs may predate later changes.

## License

MIT, see `LICENSE`.
