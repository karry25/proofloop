# Incident response (single-operator draft)
Owner: Kareena Jahagirdar (named human reviewer; no on-call rota exists, so response is best-effort until a second person is added).

| Sev | Meaning | Target | Action |
|---|---|---|---|
| S1 | Gate false PASS in the wild, cross-user data exposure, signing key leaked, sandbox escape | stop now | Stop service. Rotate: delete runner.key (all old evidence becomes invalid, which is correct), revoke all sessions (`DELETE FROM sessions`). Preserve logs + backup. Notify affected users. Add a failing regression test before restart. |
| S2 | Service down, db corruption, repeated 5xx | 4 h | `/readyz`, check disk and logs, `ops verify`, restore last backup if corrupt. |
| S3 | One audit wrong/INCONCLUSIVE, UI bug | next release | Reproduce, add test, fix. |

Steps: 1 contain, 2 preserve evidence (access log, audit table, backup copy), 3 fix + test, 4 restore service, 5 write a short postmortem (what, why, detection time, fix, test added) in docs/postmortems/.
Logs: JSON lines on stderr, redacted by design (test_access_log_has_no_secrets). Keep 30 days via the process manager.
Maintenance cadence (not automated): weekly OS/Python patching, monthly backup-restore drill, monthly review of 5xx count and disk.
