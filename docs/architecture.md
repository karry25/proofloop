# ADR-001 Architecture (MVP)
- **Stdlib-only Python** (http.server, sqlite3, unittest, hashlib.scrypt, hmac): no pip installs were possible in the build box, zero dependency risk, zero cost. Trade-off: no async server, no ORM, basic HTTP. Revisit: FastAPI + Postgres for a hosted beta.
- **Sandbox: bubblewrap** (user namespaces, no network, read-only workspace, tmpfs /tmp, rlimits, wall-clock timeout). Fails closed if bwrap is missing. Residual risk: shared kernel, not a VM; Docker/gVisor/Firecracker needed for hostile multi-tenant hosting.
- **Deterministic workflow, not autonomous agents**: policy compiler -> trusted checks -> (untrusted) repair proposal -> independent verifier -> deterministic gate. AI adds no measurable value in the MVP, so **no model is connected**; repair is rule-based for two registered finding types.
- **Verifier independence**: repro tests live in the trusted package and are mounted read-only from outside the repo; patches touching tests/, policy, .github or adding skips are rejected before running.
- **Evidence**: HMAC-signed per check, bound to commit SHA + policy hash; gate re-verifies on every read. Limit: signing key and repair code share one process/host in the MVP (separation is by module, not by process).
- **Local git repos only**; no GitHub App yet.
