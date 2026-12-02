"""Deterministic release gate. Fails closed. Eligibility is for REVIEW only, never a security certification."""
import calendar, time
from . import evidence, policy

MAX_EVIDENCE_AGE = 24 * 3600


def evaluate(key, active_rules, p_hash, sha, records, supersede_sha=None, project_id=None, now=None, max_age=MAX_EVIDENCE_AGE):
    reasons, per_rule = [], []
    if supersede_sha and supersede_sha != sha:
        return {"decision": "BLOCKED", "sha": sha, "policy_hash": p_hash,
                "reasons": ["a newer commit %s exists; proof for %s is stale" % (supersede_sha[:8], sha[:8])], "rules": []}
    if not active_rules:
        return {"decision": "BLOCKED", "sha": sha, "policy_hash": p_hash, "reasons": ["no active policy"], "rules": []}
    for r in active_rules:
        st, why = None, None
        if r["check_type"] is None:
            st, why = "HUMAN_REVIEW_REQUIRED", "no automated check"
        else:
            cand = [x for x in records if x.get("check_type") == r["check_type"]]
            if not cand:
                st, why = "NOT_RUN", "no evidence"
            else:
                x = cand[-1]
                if not evidence.verify(key, x):
                    st, why = "BLOCKED", "evidence signature invalid (forged or tampered)"
                elif project_id and x.get("project_id") != project_id:
                    st, why = "BLOCKED", "evidence belongs to a different project"
                elif _age(x, now) is None or _age(x, now) > max_age:
                    st, why = "BLOCKED", "evidence is expired or has no valid timestamp"
                elif x.get("sha") != sha:
                    st, why = "BLOCKED", "evidence is for a different commit"
                elif x.get("policy_hash") != p_hash:
                    st, why = "BLOCKED", "evidence is for a different policy version"
                elif x.get("status") != "PASS":
                    st, why = x.get("status"), "check status is %s" % x.get("status")
                else:
                    st, why = "PASS", "verified at exact sha and policy"
        per_rule.append({"rule": r["id"], "text": r["text"], "check_type": r["check_type"], "status": st, "why": why,
                         "interpretation": policy.CHECK_TYPES.get(r["check_type"]) if r["check_type"] else None,
                         "human_review": r["check_type"] is None,
                         "evidence_ts": next((x.get("ts") for x in reversed(records) if x.get("check_type") == r["check_type"]), None)})
        if st != "PASS":
            reasons.append("%s: %s (%s)" % (r["id"], st, why))
    return {"decision": "BLOCKED" if reasons else "ELIGIBLE_FOR_REVIEW", "sha": sha, "policy_hash": p_hash,
            "reasons": reasons, "rules": per_rule,
            "note": "ELIGIBLE_FOR_REVIEW is not production certification: only the listed checks passed on this commit."}


def _age(rec, now=None):
    try:
        return (now or time.time()) - calendar.timegm(time.strptime(rec["ts"], "%Y-%m-%dT%H:%M:%SZ"))
    except Exception:
        return None
