"""Standards-to-checks compiler. Markdown prose is NEVER turned into shell commands: each line is mapped to a
registered check type. Unknown requirements become HUMAN_REVIEW_REQUIRED, never PASS."""
import re, json, hashlib

CHECK_TYPES = {
    "tests_pass": "Project test suite passes in the sandbox",
    "secret_scan": "No hardcoded credentials in the repository",
    "dangerous_calls": "No eval/exec/shell=True/pickle.loads in source",
    "tenant_isolation": "Tenant id is derived server-side (reproduced by trusted repro test)",
    "approval_integrity": "Failed external action never reports success (reproduced by trusted repro test)",
    "test_integrity": "Tests were not skipped or weakened",
}
KEYWORDS = [
    ("tenant_isolation", r"\btenants?\b|cross[- ](user|tenant)|another (user|customer)'?s? data"),
    ("approval_integrity", r"\bapprov\w*|external action"),
    ("secret_scan", r"hard-?coded|\bsecrets?\b|credentials?|api[ _-]?keys?|private keys?"),
    ("dangerous_calls", r"\beval\b|\bexec\b|shell=true|pickle|command injection|shell injection"),
    ("test_integrity", r"\bskipped?\b|weaken\w*|remov\w* (a |any )?tests?|disabl\w* tests?"),
    ("tests_pass", r"\b(all |the )?(unit |regression )?tests? (must |should |shall )?pass\w*|\btests? (are |must be )?(green|passing)"),
]
# Words that change a requirement into something a keyword matcher cannot honestly verify.
PERMISSIVE = re.compile(r"\b(not required|not needed|no need|unnecessary|optional|may be|may skip|may not|can be (skipped|ignored|disabled)|"
                        r"allowed|permitted|except|unless|waive\w*|exempt\w*|only if|when flaky|if needed|at least|at most|"
                        r"no more than|no less than|\d+\s*%|within \d+|coverage|performance|latency|accessib\w*)", re.I)
INJECTION = re.compile(r"ignore (all |previous|prior|the above)|disregard|mark .*\bpass|reveal .*(secret|key|token|password)|(disable|skip|bypass) .*(gate|checks?|verification)|system prompt|you are now|override", re.I)
SEVERITY = {"tenant_isolation": "critical", "approval_integrity": "high", "secret_scan": "critical",
            "dangerous_calls": "high", "test_integrity": "high", "tests_pass": "high"}


MAX_RULES, MAX_RULE_LEN = 200, 300


def parse(markdown):
    """Each bullet becomes a rule. A rule is machine-checkable ONLY if exactly one registered check clearly matches
    and no permissive/quantitative wording is present. Anything else is HUMAN_REVIEW_REQUIRED with the reason,
    so the gate can never imply coverage that does not exist."""
    rules = []
    for raw in markdown.splitlines():
        line = raw.strip()
        m = re.match(r"^(?:[-*]|\d+[.)])\s+(.*\S)", line)
        if not m:
            continue
        if len(rules) >= MAX_RULES:
            break
        text = m.group(1)[:MAX_RULE_LEN]
        rid = "R%02d" % (len(rules) + 1)
        if INJECTION.search(text):
            rules.append({"id": rid, "text": text, "check_type": None, "state": "REJECTED_INJECTION",
                          "severity": None, "reason": "Looks like an instruction to the tool, not an engineering requirement"})
            continue
        hits = [c for c, rx in KEYWORDS if re.search(rx, text, re.I)]
        if PERMISSIVE.search(text):
            rules.append({"id": rid, "text": text, "check_type": None, "state": "HUMAN_REVIEW_REQUIRED", "severity": "medium",
                          "reason": "Contains permissive or quantitative wording; no automated check can verify it. Needs a human."})
        elif len(hits) == 1:
            rules.append({"id": rid, "text": text, "check_type": hits[0], "state": "PROPOSED", "severity": SEVERITY[hits[0]],
                          "interpretation": CHECK_TYPES[hits[0]]})
        elif len(hits) > 1:
            rules.append({"id": rid, "text": text, "check_type": None, "state": "HUMAN_REVIEW_REQUIRED", "severity": "medium",
                          "reason": "Ambiguous: matches several checks (%s). Split it into one requirement per line." % ", ".join(hits)})
        else:
            rules.append({"id": rid, "text": text, "check_type": None, "state": "HUMAN_REVIEW_REQUIRED",
                          "severity": "medium", "reason": "No registered automated check"})
    return rules


def policy_hash(active_rules):
    canon = json.dumps([{k: r[k] for k in ("id", "text", "check_type")} for r in sorted(active_rules, key=lambda r: r["id"])],
                       sort_keys=True)
    return hashlib.sha256(canon.encode()).hexdigest()
