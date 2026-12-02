# ADR-002 Sandbox for untrusted repo code
Status: accepted for local demo; NOT sufficient for public hostile repos. (Reasoning from known isolation properties; options were NOT benchmarked here.)
| Option | Isolation | Cost/ops | Verdict |
|---|---|---|---|
| bubblewrap (current) | namespaces, no net, ro fs; shares host kernel | free, tiny, fast (~0.2 s audit) | OK for demo/closed beta of trusted users |
| Docker rootless | namespaces + seccomp, shared kernel | needs daemon, image mgmt | similar risk, more moving parts |
| gVisor (runsc) | user-space kernel, smaller kernel attack surface | free, moderate setup, slower I/O | candidate for public beta |
| Firecracker/microVM | separate kernel (hardware virtualisation) | needs KVM host, orchestration | required for public hostile multi-tenant |
Decision: keep bwrap; fail closed when missing; add concurrency cap, disk/output/time limits (done). Revisit trigger: any user who is not trusted submits a repo, or any real customer code. Then move check execution to a separate disposable host/microVM with no secrets, which also removes the residual "repo code shares a process with its harness" risk.
# ADR-003 Auth
Stdlib scrypt (2^15), server-side sessions (hash stored), per-session HMAC CSRF, TOTP MFA (RFC 6238, tested vs RFC vectors), IP+email lockout. Rejected for now: OAuth/password-less (needs external accounts). Missing: email verification and password reset (need an email sender = account use, BLOCKED pending her yes). TOTP secrets are stored unencrypted in SQLite (disk encryption assumed).
