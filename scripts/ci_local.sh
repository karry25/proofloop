#!/usr/bin/env bash
# Same steps CI runs. Exit non-zero on any failure. No third-party dependencies exist (stdlib only), so there is no lockfile.
set -euo pipefail
cd "$(dirname "$0")/.."
echo "== compile"; python3 -m compileall -q proofloop tests run_tests.py
echo "== secret scan"
if grep -rInE "(AKIA[0-9A-Z]{16}|gsk_[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{30,}|-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----)" --exclude-dir=.git --exclude-dir=data --exclude-dir=__pycache__ --exclude=ci_local.sh --exclude=test_audit_hardening.py --exclude=test_proofloop.py --exclude=AUDIT_REPORT.md .; then echo "SECRET-LIKE STRING FOUND"; exit 1; fi
echo "== dangerous-call scan (server code must not use (checks.py/policy.py hold the detector patterns themselves) shell=True / eval / exec / pickle)"
if grep -nE "shell=True|\beval\(|\bexec\(|pickle" proofloop/*.py | grep -vE "^proofloop/(harness|checks|policy).py"; then echo "DANGEROUS CALL FOUND"; exit 1; fi
echo "== dependency check"; test ! -f requirements.txt && echo "no third-party deps (stdlib only)"
echo "== tests"; python3 -W ignore run_tests.py 2>&1 | tee docs/last_test_run.txt | tail -8
grep -q "FAILED=0" docs/last_test_run.txt
echo "CI-LOCAL: OK"
