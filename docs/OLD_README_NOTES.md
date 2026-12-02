# ProofLoop (local MVP, v0.1)
Run: `python3 -m proofloop.server` -> http://127.0.0.1:8765 (create account, create a fixture project, parse standards, activate, run audit, repair).
Test: `python3 -m unittest discover -s tests -t .` (needs `bwrap`).
Honest limits: no GitHub connection, no AI model, repair covers 2 fixture bug shapes only, local use only (no TLS). See CHECKPOINT_STATUS.md.

## Run / operate
`python3 -m proofloop.server` (local) | tests: `bash scripts/ci_local.sh` | load: `python3 scripts/loadtest.py` | backup: `python3 -m proofloop.ops backup DATA OUT`. See docs/deployment.md, docs/incident-response.md, .env.example. Status of every gate: CHECKPOINT_STATUS.md. Not deployed anywhere. Not GitHub-connected. No AI model used.

## ProofLoop Plus (evals and guardrails) - checkpoint build, Dec 2, 2026
CLI (works on a COPY of your project in the sandbox; the project is never edited, nothing is uploaded):

    python3 -m proofloop.plus analyze /path/to/project --fix --out out_dir
    python3 -m proofloop.plus verify out_dir/scorecard.json /path/to/project --data out_dir

What it does: bug-check (plus/ + bugcheck.py), eval generator + mutation check (plus/evalgen.py, mutate.py), 13 guardrail rules (plus/guardscan.py),
guardrail adder with approved diffs (plus/guardadd.py), fix-and-recheck loop, max 3 rounds (plus/fixloop.py), signed scorecard bound to the exact commit (plus/scorecard.py).
Not built yet: the "Evals and guardrails" screen in the web UI (CP8). Live-database and CVE-freshness checks are BLOCKED (need network/hosts).
Process limit: set PL_NPROC if your box has many leftover defunct processes.

## Evals and guardrails screen
Sign in, pick a case, click 'evals & guardrails'. 'Check' runs analysis on a copy; 'Try the fixes on a copy' runs the fix loop. CLI: `python3 -m proofloop.plus analyze <path>` / `verify`. Original code is never edited; nothing is pushed.

## Real dependencies (product mode)
Set `PL_WHEEL_DIR=/path/to/wheels` and the declared dependencies are installed from those wheels (offline, wheels only) and used for real. Missing ones become labelled stand-ins. See docs/PRODUCT_MODE_DEPENDENCIES.md.
