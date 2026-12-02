# Gate 00 - need, alternatives, facts vs assumptions
## Alternatives (verified from vendor docs on 2026-11-11)
- GitHub Copilot Autofix / agentic autofix: LLM-generated fixes for code scanning alerts; agentic mode "generates and validates a fix, and opens a pull request". https://docs.github.com/en/code-security/concepts/code-scanning/autofix-for-code-scanning and https://docs.github.com/en/code-security/how-tos/manage-security-alerts/manage-code-scanning-alerts/resolve-alerts
- Semgrep Autofix: AI proposes changes for Semgrep Code findings, creates a branch and opens a draft PR. https://docs.semgrep.dev/semgrep-code/triage-remediation/autofix
- Snyk Agent Fix (formerly DeepCode AI Fix): "autonomously generates and validates fixes". https://docs.snyk.io/scan-fix-and-prevent/scan-with-snyk/snyk-code/manage-code-vulnerabilities/fix-code-vulnerabilities-automatically
## What this means (reasoning, not measured)
Big vendors already generate and validate fixes for THEIR OWN scanner's findings. ProofLoop's different bet: the user's own written standards (Markdown) become checks, the release verdict is bound to one commit and policy, evidence is signed and expires, and anything not machine-checkable is marked "a human must verify" instead of implied. That is a narrower, honesty-first niche, not a better scanner. Detection depth is far below those products (2 fixture bug shapes + 4 generic checks).
## Facts vs assumptions
FACT: the 3 alternatives above exist with those documented behaviours. FACT: ProofLoop's own tests (docs/last_test_run.txt).
ASSUMPTION (unvalidated, no users interviewed): developers want a per-commit "proved / not proved" ledger; teams will write standards in Markdown; hackathon judges value verifiable claims. Validation plan: 5-10 developer interviews and a trial on 3 real repos with the owner's approval (needs her yes + people). Gate 00 stays PARTIAL until then.
