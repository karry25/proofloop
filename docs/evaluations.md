# Evaluation (real runs, 2 synthetic fixtures)
- Reproduction rate: 2/2 seeded bugs reproduced on the baseline commit by the trusted repro test (fail before).
- Verified fix rate: 2/2 rule-based fixes pass the repro, existing tests, skip scan, secret scan, dangerous-call scan.
- Regression-free: 2/2. Regressions introduced: 0.
- False-positive rate: NOT MEASURED (only 2 seeded cases; no real-world repos).
- Baseline comparison (plain CI + scanner): NOT RUN. A plain unittest suite does NOT catch either bug (existing tests pass), but the repro tests are ProofLoop's own, so this is not a fair win claim.
- Latency: a full audit of a fixture takes about 1-2 s locally. Load/p95: NOT MEASURED.
- Limits: repair covers only code shaped exactly like the fixtures; this is not general repair.

## Audit + release rounds (2026-11-11, local box, bwrap 0.6.1, python 3.10)
- Suite: 95 tests (30 original, 46 audit-hardening, 19 release-readiness). Evidence: docs/last_test_run.txt.
- Mutation checks: removing the nonce-marker, duplicate-webhook guard, per-session CSRF check, and backup hash check each made tests fail.
- Load (fixtures only, 5 users x 8 audits): 8 threads p50 0.48 s / p95 0.94 s / 15.9 per s / 0 errors; 32 threads p50 1.07 s / p95 2.08 s / 18.2 per s / 0 errors; 54 MB RSS. docs/last_load_run.txt. NOT measured: real repos, large repos, many hours, many tenants.
- Limits of the evidence: all targets are 2 synthetic fixture repos, so detection rate / false positive rate on real code is UNKNOWN. Black-box verification and an external pen test are not done.
