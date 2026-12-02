# CP8 security review of ProofLoop itself (self-review, not an external audit)

Evidence: 167/167 tests pass (PL_NPROC=3000 on the build box); browser click-through scripts/e2e_plus.mjs 12/12 OK, scripts/e2e_browser.mjs 0 failures.

| Area | Item | Status | Evidence |
|---|---|---|---|
| Login | scrypt hashing, legacy hash upgrade | PASSED | test_audit_hardening F21 |
| Login | rate limit, lockout, weak password, length limits | PASSED | test_proofloop login_rate_limit; test_audit_hardening password_and_email_limits |
| Login | logout revokes token; expired/bad session rejected | PASSED | F20; test_expired_and_bad_session |
| Login | TOTP MFA (replay, lockout, needs session) | PASSED (API) | test_release_readiness MFA tests |
| Login | MFA enrol screen in UI | UNTESTED / NOT BUILT | no UI |
| Login | email verification, password reset | NOT BUILT | needs an email sender |
| CSRF | per-session token, cross-origin refused, delete needs header+auth | PASSED | test_release_readiness, test_audit_hardening, test_plus_service test_03 (401/403 on /plus) |
| Cross-user | other user's project, evidence, plus results -> 404 | PASSED | test_cross_user_isolation, test_plus_service test_04 |
| Cross-user | delete project removes stored plus results | PASSED | test_plus_service test_08 |
| Prompt injection | injection text in rules/project names inert | PASSED | test_injection_variants_rejected, test_plus_service test_06 |
| Prompt injection | hostile repo code that lies about its own test count in-process | OPEN (medium) | known limit, runs in sandbox; documented |
| Secrets | diffs/reports/UI mask secrets; no raw key on screen | PASSED | guardscan.redact tests; e2e_plus "no raw secret" x2 |
| Sandbox | bwrap, no network, process cap, path traversal archive refused | PASSED | test_path_traversal_archive_refused, sandbox tests |
| Abuse | plus quota 10/day per user | PASSED | test_plus_service test_07 |
| Transport | TLS, secure cookie flag | PARTIAL | cookie flag tested; real TLS only local rehearsal |
| UI | inline-script CSP | OPEN (medium) | CSP allows inline script |
| Other | external pen test, shared kernel isolation, DoS soak | UNTESTED | none run |

Open high issues: none known. Open medium: in-process lying repo code, inline-script CSP.
