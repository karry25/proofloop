# ProofLoop privacy notice - DRAFT, NOT LEGAL REVIEW, NOT PUBLISHED
What we store: email, password hash (scrypt), session hashes, optional TOTP secret, project names, a copy of each repository you submit, audit results and signed evidence, an action log (user id, action, project id, time).
What we do not do: no ads, no analytics, no third-party sharing, no AI model sees your code in this version (AI repair is not built; it would need your explicit opt-in per project).
Where it runs: the host named in docs/deployment.md (to be filled). Code you submit is executed in a sandbox with no network.
Retention: audits, evidence and log lines are deleted after 90 days (configurable). You can delete a project or your whole account at any time (account deletion needs your password).
Backups: daily, contain your data and the signing key, kept 30 days (proposed), then deleted; deleted accounts disappear from backups when old ones expire.
Security limits we state openly: not production-certified; ProofLoop proves only the checks it lists, on one commit.
Contact/controller/jurisdiction/lawful-basis: TO BE FILLED by the owner. Legal review required before real users.
