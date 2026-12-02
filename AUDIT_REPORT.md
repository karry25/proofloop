# ProofLoop independent audit (2026-11-11, local dev box, bwrap 0.6.1, Python 3.10)
Labels: CONFIRMED = reproduced by a script/test. SUSPECTED = code reading only. NOT TESTED. NOT APPLICABLE. FIXED = fix + regression test.
Baseline before changes: 30/30 pass (so the old suite missed every CONFIRMED item below).

## Critical / High
| ID | Sev | Finding | Status | Where | Fix + test |
|---|---|---|---|---|---|
| F01 | CRITICAL | Repo file `unittest.py` shadowed the stdlib; a real tenant bug got **PASS** | CONFIRMED -> FIXED | sandbox/checks (PYTHONPATH=/work) | trusted harness outside repo, `-I`, /work only appended. test_F01 |
| F02 | CRITICAL | Repo code calling `os._exit(0)` at import gave **PASS** (exit code was trusted) | CONFIRMED -> FIXED | checks.repro | PASS now needs a nonce result marker + exact test count; else INCONCLUSIVE. test_F02, F02b |
| F03 | HIGH | `.gitattributes export-ignore` hid a committed secret from the scan (`git archive`) | CONFIRMED -> FIXED | checks.checkout | read-tree + checkout-index of the exact tree. test_F03 |
| F04 | HIGH | Symlink in repo made the **trusted host-side scanner read host files** | CONFIRMED -> FIXED | checks.secret_scan | symlinks/special modes/huge or odd paths rejected before checkout (INCONCLUSIVE, gate BLOCKED). test_F04, F04b, F04c |
| F05 | HIGH | Host environment (secrets) readable by sandboxed code via `/proc/1/environ` (bwrap init kept host env) | CONFIRMED (found by new test) -> FIXED | sandbox.run | Popen with minimal env. test_F09 |
| F06 | HIGH | Unbounded output capture: a test printing endlessly **OOM-killed the host process** | CONFIRMED -> FIXED | sandbox.run | streamed capture, 1 MB kept, kill at 8 MB. test_F06 |
| F07 | MED | `/tmp` was RAM tmpfs with no size cap (270 MB written) | CONFIRMED -> FIXED (watchdog, not a hard quota) | sandbox.run | disk scratch + 50 MB watchdog. test_F07 |
| F08 | MED | Timeout cleanup of process tree | SUSPECTED -> FIXED | sandbox.run | new session + killpg + die-with-parent. test_F08 (weak assertion, see risks) |
| F09 | HIGH | `ref` passed to `git rev-parse` unvalidated (option injection, 500s, odd sha) | CONFIRMED -> FIXED | service.head/audit | regex + must exist in refs table + `--end-of-options`. test_ref_validation |
| F10 | MED | bwrap "available" only checked `which`; unusable bwrap (no userns) would pass the check then error | CONFIRMED by code -> FIXED | sandbox.available | real namespace probe; tests report BLOCKED. test_F11 |
| F12 | HIGH | Standards parser: negation ("isolation is not required"), thresholds ("coverage >= 90%"), compound lines, "Passwords must be hashed" were all mapped to a check = **falsely implied verification** | CONFIRMED -> FIXED | policy.parse | one clear match only, else HUMAN_REVIEW_REQUIRED with reason. test_F12 |
| F13-15 | HIGH | Repair that breaks other behaviour / weakens tests / fails repeatedly | NOT TESTED before -> now tested, behaviour correct | service.repair | test_F13, F14, F15 |
| F16 | HIGH | 4 concurrent repairs made 4 duplicate verified branches; quota check-then-insert racy | CONFIRMED -> FIXED | service | per-project/user locks + `repairs` idempotency table. test_F16, F16b |
| F17 | MED | Interrupted audit: no partial result, lock released | NOT TESTED -> tested OK | service | test_F17 |
| F18 | MED | Restart keeps evidence verifiable (key + DB persist) | NOT TESTED -> tested OK | evidence | test_F18 |
| F19 | MED | Evidence never expired; not bound to project | CONFIRMED -> FIXED | gate | 24 h max age, project_id binding. test_F19 |
| F20 | LOW | Cookie lacked `Secure` option | CONFIRMED -> FIXED (opt-in via PL_SECURE_COOKIES=1 behind TLS) | server | test_secure_cookie |
| F21 | LOW | scrypt n=2^14 (legacy minimum), no max password length | CONFIRMED -> FIXED (2^15, 256 cap, legacy hashes still verify) | service | test_F21 |
| F22 | MED | No Host/Origin check: DNS-rebinding and cross-site POSTs to the local server | CONFIRMED -> FIXED | server | 421 on bad Host, 403 on foreign Origin. test_F22 |
| F23 | LOW | Bad Content-Length -> 500; no socket timeout (slowloris) | CONFIRMED -> FIXED | server | 400 + 15 s timeout |
| F24 | LOW | Unlimited sign-ups, email enumeration via 409, no retention/deletion | CONFIRMED -> PARTLY FIXED | service | 10 sign-ups/IP/h, DELETE project, session purge. Enumeration message remains (local MVP). |

## CSRF verdict (asked explicitly)
`X-PL-CSRF: 1` is a constant, not a secret token. It protects ONLY because (a) a custom header forces a CORS preflight and the server sends no CORS headers and (b) the session cookie is SameSite=Strict. That is acceptable for a same-origin local app and is now reinforced by Host and Origin checks. It is NOT sufficient if the app is ever served on a shared parent domain, behind a proxy that adds CORS, or with SameSite relaxed: then switch to a per-session random token (double-submit). Marked: SUFFICIENT for local; NOT SUFFICIENT for hosted beta.

## Still open (honest)
- In-process verification limit: repo code under test runs in the same Python process as the assertion. Hostile code could still forge the result marker. Mitigated, not eliminated. Hosted use needs black-box checks via a separate process/HTTP or a stronger boundary. CONFIRMED limitation.
- Sandbox is bubblewrap on a shared kernel (not a VM). Disk limit is polling (0.1 s), not a quota. PID/CPU limits are rlimits per uid. NOT TESTED: kernel-exploit-level escape.
- CSP still allows `unsafe-inline` (UI uses inline handlers); all dynamic text is escaped. SUSPECTED low risk, NOT FIXED.
- SQLite single connection behind an RLock + WAL: fine for one process; NOT a multi-worker design. PostgreSQL/queue NOT justified at measured load (below).
- No TLS, MFA, password reset, audit-log export, backups, alerting. GitHub integration, AI repair: NOT BUILT (need your approval).
- run_tests.py in an environment with no sandbox: 31 tests BLOCKED (never PASS); 4 more show FAILED there because threaded/mocked tests assume a sandbox. Never a false PASS.
- Path-traversal names in git trees: validation code exists but git refuses to commit such paths, so NOT TESTED end to end.

## Measurements (local, 2 vCPU, 2 GB)
audit of 4 rules p50 0.22 s, max 0.23 s (10 runs); 8 projects audited concurrently (2 sandboxes at a time) 0.91 s total = 8.8 audits/s; repair incl. verify + re-audit 0.56 s; peak RSS 49 MB. Fixture repos only (tiny): large-repo cost NOT MEASURED. Workload is process-spawn bound; a queue/Postgres is not justified yet.

## Repair architecture decision
Keep deterministic rule repair for registered finding types (correct by construction, ~0.5 s, $0). A bounded LLM adapter is only worth adding after core verification is proven: it must emit a patch only, never hold the signing key, and be re-verified by the same trusted harness (already enforced: repair.py cannot import evidence/hmac, test_repair_module_cannot_sign). Free-tier cost: each attempt is 1 model call plus up to 2 retries; not started.
