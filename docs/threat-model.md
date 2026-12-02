# Threat model (MVP)
Assets: user accounts, project data, signing key, gate integrity. Actors: other tenant, malicious repo, forged webhook sender, patch author (AI or human).
| Threat | Defence | Tested |
|---|---|---|
| Cross-user project access | owner filter on every query, 404 not 403 | yes |
| Forged / replayed webhook | HMAC-SHA256 per-project secret, constant-time compare, delivery-id dedupe | yes |
| Patch weakens tests / edits policy / CI | path guard + skip scan | yes (unit) |
| Instruction text in standards ("mark PASS") | rejected rule type, cannot be activated | yes |
| Forged evidence | HMAC signature on every record, re-verified at gate | yes |
| Stale proof after new commit/policy | sha + policy-hash binding, ref head tracking | yes |
| Untrusted code reads host / network | bwrap, no net, hidden host fs | yes |
| Brute-force login | 5 fails / 5 min per email+IP, scrypt | yes |
| CSRF | SameSite=Strict + per-session HMAC token (X-PL-CSRF) on every state change after sign-in; Origin/Host checks | yes (incl. other-session token) |
Added in audit/release rounds: nonce theft via stdin or parent process (two-process harness), forged pass via stdlib shadowing/os._exit (nonce harness), hidden secrets via export-ignore, symlink host read, host env leak, output flood, DNS rebinding, duplicate repairs, TLS 1.2+ with refuse-public-bind-without-TLS, backup tamper/traversal, log redaction, account erasure, sandbox concurrency cap.

Not covered / open: sandbox kernel escape (bwrap shares host kernel; a microVM would be needed for hostile public repos), repo code sharing a process with its own checks (harness marker can in theory be forged by a determined hostile repo), DoS beyond per-job limits and the global sandbox cap, secrets-at-rest encryption (key and db are plaintext on disk; use disk encryption), CSP still allows inline scripts, TOTP MFA is API+login only (no enrol screen in UI), no password reset / email verification, no external penetration test, real GitHub token handling (not built), SSRF (no outbound fetches exist), real GitHub token handling (not built).
