# Deployment, release and rollback
Status: **runbook written; NOT executed on a real staging or production host.** Nothing is deployed. Public hosting needs the owner's explicit approval.

## Requirements on the host
Linux, Python 3.10+, git, bubblewrap with unprivileged user namespaces (`bwrap --version`; `GET /readyz` reports `sandbox:true`). Without bubblewrap the audit runs return INCONCLUSIVE/BLOCKED, never PASS.

## Run
1. `cp .env.example .env`, fill values. Public bind needs TLS cert+key (or `PL_BEHIND_TLS_PROXY=1`) and `PL_ALLOWED_HOSTS`; otherwise the server refuses to start (tested).
2. Run as an unprivileged user, own data dir `chmod 700`, on an encrypted volume. Example systemd unit: `ExecStart=/usr/bin/python3 -m proofloop.server`, `User=proofloop`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ReadWritePaths=/var/lib/proofloop`, `Restart=on-failure`.
3. Probes: `/healthz` (process up), `/readyz` (db ok + sandbox flag; 503 if db fails). `/metrics` only with `PL_METRICS_TOKEN`.
4. Alert on: `/readyz` != 200 for 2 min, `errors_5xx` rising, `sandbox:false`, disk > 80%. (Alert delivery itself is NOT built: use any free uptime monitor on `/readyz`.)

## Backup and restore (tested)
- Backup (online-safe): `python3 -m proofloop.ops backup $PROOFLOOP_DATA /safe/place/pl-$(date +%F).tar.gz` daily via cron. Archive is 0600 and contains runner.key: keep it encrypted off-box.
- Restore rehearsal: `python3 -m proofloop.ops restore ARCHIVE /new/dir` (refuses non-empty target, path traversal, hash mismatch) then `python3 -m proofloop.ops verify /new/dir`. Evidence: docs/last_staging_rehearsal.txt, tests TestBackupRestore.
- Targets (proposed, unproven in production): RPO 24 h (daily backup), RTO 1 h (restore + restart). Revisit after the first real restore on the real host.

## Release and rollback
1. CI green (`scripts/ci_local.sh`, `.github/workflows/ci.yml`) on the exact commit; tag it `vX.Y.Z`.
2. Backup first. Deploy by checking out the tag. Schema is `CREATE TABLE IF NOT EXISTS` only (no destructive migrations yet; a real migration tool is needed before any schema change).
3. Smoke: `/readyz`, register, create fixture project, audit, repair on a test account; then delete that account (`DELETE /api/account`).
4. Rollback: stop service, check out previous tag, restart. If data was damaged: restore the pre-release backup. Rollback of data after a schema change is NOT rehearsed because no schema change has happened.

## Retention and privacy
Audits/evidence/proofs/log older than `PL_RETENTION_DAYS` (default 90) are purged hourly. Users can delete a project or their whole account (password re-entry). No analytics, no third-party calls. A privacy notice and data-processing terms are NOT written (owner/legal decision before real users).
