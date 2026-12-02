# CP13 cited rule library, CP14 checkpoint checker
CP13: proofloop/plus/reflib.py. 14 AST rules, each citing official pages fetched on 2026-12-02 (OWASP Top 10 2025, OWASP LLM Top 10 2025, ASVS 5.0.0, NIST AI RMF, Python docs). Citations are page-level; NIST/LLM tags are labelled "tag only". Self-check: every rule has a bad and a good sample (own samples). Not a full audit. CLI: `python3 -m proofloop.plus refscan PROJECT`.
CP14: proofloop/plus/spec.py + specrun.py. Markdown checkpoint list in, per-checkpoint MATCH / MISMATCH / NOT_FOUND (UNVERIFIED for text with nothing checkable, never a fake MATCH). Forms: `f(a)` returns `x`, `f(a) == x`, `f(a)` raises `E`, `name` exists. Runs in the sandbox on a copy. Fix attempt: small edit search inside the named function on the copy, accepted only if the checkpoint passes and other matches stay. Missing features and string/logic changes are not auto-built (no model). CLI: `python3 -m proofloop.plus spec PROJECT checkpoints.md`.
Not built yet: CP15 free local reviewer (labelled), CP16 mutation verification of the rules beyond sample variants, UI wiring.

# CP15
secfix.py: security findings fixed on a copy; 7 rules have an automatic fix (shell, eval, mktemp, hardcoded secret, debug, TLS verify, LLM output cap); the rest are reported OPEN with the reason. Verification is defensive and static: rule no longer fires, the construct is gone from the syntax tree, file parses, project tests not worse. No exploit is run. CLI: `python3 -m proofloop.plus secfix PROJECT`.
Spec checker accuracy (own sets): tuned set 45/45, held-out set (written after tuning, run once) 20/23 with 2 wrong verdicts. Known weak spots: text-only lines can get a false NOT_FOUND from the keyword heuristic; "Evaluates f(..) as x" wording not parsed.

# CP16-CP18
- gates.py: core catalogue (16 cited rules in security / production / llm gates + 2 project gates: unpinned dependencies, .env shipped) always runs. User rules (`forbid call|import`, `require file|call`) are additive, reported as USER RULE, cannot switch core off. New sources: 12factor.net/config, Requests Timeouts, sqlite3 placeholders, OWASP SQL Injection, pip repeatable installs.
- Rule mutation checks: import-alias evasion, renamed-call neutralisation. Rules now resolve import aliases.
- reviewer.py: HEURISTIC local reviewer (rule-based data flow from parameters/input()/argv to shell, eval, SQL, pickle, open). Not an LLM.
- spec.py: links ([x](file.py#name), nested .md followed inside the project only, once each, depth 2, external links UNVERIFIED not fetched) and header-aware tables.
