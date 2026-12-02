"""Orchestrator: users, projects, policy, audit, repair, gate, webhook. Deterministic workflow, no autonomous planning."""
import os, json, re, sqlite3, secrets, hashlib, hmac, time, tempfile, shutil, subprocess, threading
from . import checks, policy, repair, gate, evidence, sandbox, fixtures

DAILY_AUDIT_QUOTA = 20
LOGIN_FAIL_LIMIT = 5
REGISTER_PER_IP_HOUR = 10
REF_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$')
SCRYPT_N = 2 ** 15


class Err(Exception):
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code, self.msg = code, msg


SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, email TEXT UNIQUE, salt BLOB, pw BLOB, created REAL);
CREATE TABLE IF NOT EXISTS sessions(th TEXT PRIMARY KEY, user_id TEXT, expires REAL);
CREATE TABLE IF NOT EXISTS projects(id TEXT PRIMARY KEY, owner TEXT, name TEXT, repo_path TEXT, webhook_secret TEXT,
  policy_md TEXT DEFAULT '', rules TEXT DEFAULT '[]', created REAL);
CREATE TABLE IF NOT EXISTS refs(project_id TEXT, ref TEXT, sha TEXT, PRIMARY KEY(project_id, ref));
CREATE TABLE IF NOT EXISTS audits(id TEXT PRIMARY KEY, project_id TEXT, sha TEXT, ref TEXT, policy_hash TEXT, ts REAL, body TEXT);
CREATE TABLE IF NOT EXISTS evidence(id INTEGER PRIMARY KEY AUTOINCREMENT, project_id TEXT, audit_id TEXT, body TEXT);
CREATE TABLE IF NOT EXISTS proofs(id TEXT PRIMARY KEY, project_id TEXT, body TEXT, ts REAL);
CREATE TABLE IF NOT EXISTS deliveries(delivery_id TEXT, project_id TEXT, PRIMARY KEY(delivery_id, project_id));
CREATE TABLE IF NOT EXISTS log(ts REAL, user_id TEXT, action TEXT, project_id TEXT);
CREATE TABLE IF NOT EXISTS fails(k TEXT, ts REAL);
CREATE TABLE IF NOT EXISTS mfa(user_id TEXT PRIMARY KEY, secret TEXT, enabled INTEGER, last_step INTEGER);
CREATE TABLE IF NOT EXISTS repairs(audit_id TEXT, check_type TEXT, proof TEXT, PRIMARY KEY(audit_id, check_type));
"""


class Service:
    def __init__(self, data_dir):
        self.dir = data_dir
        os.makedirs(os.path.join(data_dir, "repos"), exist_ok=True)
        self.key = evidence.load_key(data_dir)
        self.db = sqlite3.connect(os.path.join(data_dir, "proofloop.db"), check_same_thread=False, timeout=15)
        self.db.execute("PRAGMA journal_mode=WAL"); self.db.execute("PRAGMA busy_timeout=15000")
        self.db.executescript(SCHEMA)
        self.lock = threading.RLock()
        self._locks, self._locks_guard = {}, threading.Lock()
        self.purge()

    def lock_for(self, name):
        with self._locks_guard:
            return self._locks.setdefault(name, threading.RLock())

    def purge(self):
        """Retention: drop expired sessions and old failed-login rows."""
        self.q("DELETE FROM sessions WHERE expires<?", time.time())
        self.q("DELETE FROM fails WHERE ts<?", time.time() - 3600)

    # ---- helpers
    def q(self, sql, *a):
        with self.lock:
            cur = self.db.execute(sql, a)
            self.db.commit()
            return cur.fetchall()

    def x(self, sql, *a):
        """Execute and return rowcount (used for atomic insert-or-ignore dedupe)."""
        with self.lock:
            cur = self.db.execute(sql, a)
            self.db.commit()
            return cur.rowcount

    def log(self, user, action, pid=None):
        self.q("INSERT INTO log VALUES(?,?,?,?)", time.time(), user, action, pid)  # never log passwords/tokens

    # ---- auth
    @staticmethod
    def _hash(pw, salt, n=None):
        n = n or SCRYPT_N
        return b"s%d$" % n + hashlib.scrypt(pw.encode(), salt=salt, n=n, r=8, p=1, dklen=32, maxmem=128 * 1024 * 1024)

    @staticmethod
    def _hash_legacy(pw, salt):
        return hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)

    def _verify(self, pw, salt, stored):
        if stored.startswith(b"s") and b"$" in stored[:8]:
            n = int(stored[1:stored.index(b"$")])
            return hmac.compare_digest(self._hash(pw, salt, n), stored)
        return hmac.compare_digest(self._hash_legacy(pw, salt), stored)

    def register(self, email, pw, ip="?"):
        email = (email or "").strip().lower()
        if not isinstance(pw, str) or not re.fullmatch(r"[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,}", email) or not (10 <= len(pw) <= 256):
            raise Err(400, "valid email and password of 10 to 256 characters required")
        if self.q("SELECT count(*) FROM fails WHERE k=? AND ts>?", "reg|" + ip, time.time() - 3600)[0][0] >= REGISTER_PER_IP_HOUR:
            raise Err(429, "too many sign-ups from this address, try later")
        self.q("INSERT INTO fails VALUES(?,?)", "reg|" + ip, time.time())
        salt = os.urandom(16)
        try:
            uid = "u_" + secrets.token_hex(8)
            self.q("INSERT INTO users VALUES(?,?,?,?,?)", uid, email, salt, self._hash(pw, salt), time.time())
        except sqlite3.IntegrityError:
            raise Err(409, "email already registered")
        self.log(uid, "register")
        return self._session(uid)

    def _session(self, uid):
        tok = secrets.token_urlsafe(32)
        self.q("INSERT INTO sessions VALUES(?,?,?)", hashlib.sha256(tok.encode()).hexdigest(), uid, time.time() + 86400)
        return tok

    # ---- TOTP MFA (RFC 6238, SHA1, 30 s, 6 digits; +-1 step window; each step usable once)
    @staticmethod
    def totp(secret_b32, step):
        import base64, struct
        key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
        h = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
        o = h[-1] & 15
        return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)

    def _totp_ok(self, uid, code, now=None):
        r = self.q("SELECT secret, last_step FROM mfa WHERE user_id=?", uid)
        if not r or not isinstance(code, str) or not re.fullmatch(r"\d{6}", code):
            return False
        cur = int((now or time.time()) // 30)
        for st in (cur - 1, cur, cur + 1):
            if st > (r[0][1] or 0) and hmac.compare_digest(self.totp(r[0][0], st), code):
                self.q("UPDATE mfa SET last_step=? WHERE user_id=?", st, uid)    # replay of the same code is refused
                return True
        return False

    def mfa_setup(self, uid):
        import base64
        sec = base64.b32encode(os.urandom(20)).decode().rstrip("=")
        self.q("INSERT OR REPLACE INTO mfa VALUES(?,?,0,0)", uid, sec)
        em = self.q("SELECT email FROM users WHERE id=?", uid)[0][0]
        return {"secret": sec, "otpauth": "otpauth://totp/ProofLoop:%s?secret=%s&issuer=ProofLoop" % (em, sec)}

    def mfa_enable(self, uid, code):
        if not self._totp_ok(uid, code):
            raise Err(400, "wrong code")
        self.q("UPDATE mfa SET enabled=1 WHERE user_id=?", uid)
        self.log(uid, "mfa_enable")
        return {"enabled": True}

    def mfa_disable(self, uid, password, code):
        rows = self.q("SELECT salt, pw FROM users WHERE id=?", uid)
        en = self.q("SELECT enabled FROM mfa WHERE user_id=?", uid)
        if not rows or not isinstance(password, str) or not self._verify(password[:256], rows[0][0], rows[0][1]) or (en and en[0][0] and not self._totp_ok(uid, code)):
            raise Err(403, "password and current code required")
        self.q("DELETE FROM mfa WHERE user_id=?", uid)
        self.log(uid, "mfa_disable")
        return {"enabled": False}

    def login(self, email, pw, ip="?", code=None):
        email = (email or "").strip().lower()
        k = "%s|%s" % (email, ip)
        n = self.q("SELECT count(*) FROM fails WHERE k=? AND ts>?", k, time.time() - 300)[0][0]
        if n >= LOGIN_FAIL_LIMIT:
            raise Err(429, "too many failed logins, try again in 5 minutes")
        rows = self.q("SELECT id, salt, pw FROM users WHERE email=?", email)
        ok = False
        pw = pw if isinstance(pw, str) and len(pw) <= 256 else ""
        if rows:
            ok = self._verify(pw, rows[0][1], rows[0][2])
        else:
            self._hash(pw, b"0" * 16)  # equalize timing
        if not ok:
            self.q("INSERT INTO fails VALUES(?,?)", k, time.time())
            raise Err(401, "invalid email or password")
        m = self.q("SELECT enabled FROM mfa WHERE user_id=?", rows[0][0])
        if m and m[0][0]:
            if code is None:
                raise Err(401, "mfa code required")           # password was right; no session until the code is too
            if not self._totp_ok(rows[0][0], code):
                self.q("INSERT INTO fails VALUES(?,?)", k, time.time())    # wrong codes count toward the same lockout
                raise Err(401, "invalid email, password or code")
        self.log(rows[0][0], "login")
        return self._session(rows[0][0])

    def user_for(self, tok):
        if not tok:
            return None
        r = self.q("SELECT user_id, expires FROM sessions WHERE th=?", hashlib.sha256(tok.encode()).hexdigest())
        if r and r[0][1] > time.time():
            return r[0][0]
        return None

    def csrf_for(self, tok):
        """Per-session CSRF token: HMAC(server key, session token). Not guessable cross-site, rotates with the session."""
        return hmac.new(self.key if isinstance(self.key, bytes) else str(self.key).encode(), b"csrf|" + tok.encode(), hashlib.sha256).hexdigest()[:32]

    def retention(self, days=90):
        """Delete audits/evidence/proofs/log rows older than `days`. Returns counts. Projects themselves are kept."""
        cut = time.time() - days * 86400
        n = {}
        old = [r[0] for r in self.q("SELECT id FROM audits WHERE ts<?", cut)]
        for a in old:
            self.q("DELETE FROM evidence WHERE audit_id=?", a)
            self.q("DELETE FROM repairs WHERE audit_id=?", a)
        n["audits"] = self.x("DELETE FROM audits WHERE ts<?", cut)
        n["proofs"] = self.x("DELETE FROM proofs WHERE ts<?", cut)
        n["log"] = self.x("DELETE FROM log WHERE ts<?", cut)
        return n

    def delete_account(self, uid, password):
        """Privacy: user erases their account and all their projects/data. Requires the password again."""
        rows = self.q("SELECT salt, pw FROM users WHERE id=?", uid)
        if not rows or not isinstance(password, str) or not self._verify(password[:256], rows[0][0], rows[0][1]):
            raise Err(403, "password required to delete account")
        for p in self.q("SELECT id FROM projects WHERE owner=?", uid):
            self.delete_project(uid, p[0])
        self.q("DELETE FROM sessions WHERE user_id=?", uid)
        self.q("DELETE FROM mfa WHERE user_id=?", uid)
        self.q("DELETE FROM users WHERE id=?", uid)
        self.q("INSERT INTO log VALUES(?,?,?,?)", time.time(), "deleted-user", "delete_account", None)
        return {"deleted": True}

    def ready(self):
        """Readiness: DB answers and integrity is ok. Sandbox availability is reported, not required."""
        ok = self.q("SELECT 1")[0][0] == 1
        return {"db": ok, "sandbox": sandbox.available()[0]}

    def logout(self, tok):
        self.q("DELETE FROM sessions WHERE th=?", hashlib.sha256(tok.encode()).hexdigest())

    # ---- projects (tenant isolation: every query filters by owner; foreign ids look like 404)
    def project(self, uid, pid):
        r = self.q("SELECT id, owner, name, repo_path, webhook_secret, policy_md, rules FROM projects WHERE id=? AND owner=?", pid, uid)
        if not r:
            raise Err(404, "project not found")
        return {"id": r[0][0], "owner": r[0][1], "name": r[0][2], "repo_path": r[0][3], "webhook_secret": r[0][4],
                "policy_md": r[0][5], "rules": json.loads(r[0][6])}

    def create_project(self, uid, name, fixture):
        if fixture not in fixtures.FIXTURES:
            raise Err(400, "unknown fixture; this MVP supports local fixture repos only: " + ", ".join(fixtures.FIXTURES))
        pid = "p_" + secrets.token_hex(8)
        path = os.path.join(self.dir, "repos", pid)
        sha = fixtures.create_fixture_repo(fixture, path)
        self.q("INSERT INTO projects VALUES(?,?,?,?,?,?,?,?)", pid, uid, (name or fixture)[:80], path,
               secrets.token_hex(16), "", "[]", time.time())
        self.q("INSERT INTO refs VALUES(?,?,?)", pid, "main", sha)
        self.log(uid, "create_project", pid)
        return self.public(self.project(uid, pid))

    UPLOAD_DAILY = 20

    def upload_project(self, uid, name, zip_bytes=None, code=None, filename=None):
        """Create a case from a user's zip or pasted code. Safe unpack into a fresh folder, then one local git commit."""
        from . import upload
        used = self.q("SELECT count(*) FROM log WHERE user_id=? AND action='upload' AND ts>?", uid, time.time() - 86400)[0][0]
        if used >= self.UPLOAD_DAILY: raise Err(429, "daily upload quota (%d) reached" % self.UPLOAD_DAILY)
        pid = "p_" + secrets.token_hex(8)
        path = os.path.join(self.dir, "repos", pid)
        stage = tempfile.mkdtemp(prefix="pl_up_")
        try:
            try:
                files = upload.safe_extract_zip(zip_bytes, stage) if zip_bytes is not None else upload.write_code(code, stage, filename)
            except upload.UploadRefused as e:
                raise Err(422, "upload refused: %s" % e)
            shutil.copytree(stage, path)
        finally:
            shutil.rmtree(stage, ignore_errors=True)
        g = lambda *a: subprocess.run(["git", "-c", "user.name=proofloop", "-c", "user.email=proofloop@example.invalid", "-c", "core.hooksPath=/dev/null",
                                       "-c", "core.fsmonitor=false", *a], cwd=path, check=True, capture_output=True, text=True).stdout.strip()
        try:
            g("init", "-q", "-b", "main"); g("add", "-A"); g("commit", "-q", "-m", "uploaded by user"); sha = g("rev-parse", "HEAD")
        except subprocess.CalledProcessError:
            shutil.rmtree(path, ignore_errors=True); raise Err(422, "upload refused: the files could not be stored")
        self.q("INSERT INTO projects VALUES(?,?,?,?,?,?,?,?)", pid, uid, (re.sub(r"[^\w .\-]", "", name or "") or "Uploaded code")[:80], path, secrets.token_hex(16), "", "[]", time.time())
        self.q("INSERT INTO refs VALUES(?,?,?)", pid, "main", sha)
        self.log(uid, "upload", pid)
        out = self.public(self.project(uid, pid)); out["files"] = len(files); out["mode"] = "UPLOADED (local only, nothing sent anywhere)"
        return out

    def list_projects(self, uid):
        return [self.public(self.project(uid, r[0])) for r in self.q("SELECT id FROM projects WHERE owner=? ORDER BY created", uid)]

    def public(self, p):
        refs = {r[0]: r[1] for r in self.q("SELECT ref, sha FROM refs WHERE project_id=?", p["id"])}
        return {"id": p["id"], "name": p["name"], "refs": refs, "rules": p["rules"], "mode": "LOCAL_FIXTURE (no GitHub connected)"}

    def set_policy(self, uid, pid, md):
        p = self.project(uid, pid)
        rules = policy.parse(md[:50000])
        self.q("UPDATE projects SET policy_md=?, rules=? WHERE id=?", md, json.dumps(rules), pid)
        self.log(uid, "policy_propose", pid)
        return rules

    def activate(self, uid, pid, rule_ids):
        p = self.project(uid, pid)
        for r in p["rules"]:
            if r["state"] == "REJECTED_INJECTION":
                if r["id"] in rule_ids:
                    raise Err(400, "rule %s was rejected and cannot be activated" % r["id"])
            elif r["id"] in rule_ids:
                r["state"] = "ACTIVE" if r["check_type"] else "ACTIVE_HUMAN_REVIEW"
            elif r["state"].startswith("ACTIVE"):
                r["state"] = "PROPOSED" if r["check_type"] else "HUMAN_REVIEW_REQUIRED"
        self.q("UPDATE projects SET rules=? WHERE id=?", json.dumps(p["rules"]), pid)
        self.log(uid, "policy_activate", pid)
        return p["rules"]

    @staticmethod
    def active(p):
        return [r for r in p["rules"] if r["state"].startswith("ACTIVE")]

    # ---- audit
    def head(self, p, ref="main"):
        if not isinstance(ref, str) or not REF_RE.match(ref) or ".." in ref:
            raise Err(400, "invalid ref name")
        if not self.q("SELECT 1 FROM refs WHERE project_id=? AND ref=?", p["id"], ref):
            raise Err(404, "unknown ref")
        r = checks.git(p["repo_path"], "rev-parse", "--verify", "--end-of-options", "refs/heads/" + ref + "^{commit}")
        sha = r.stdout.strip()
        if r.returncode != 0 or not re.fullmatch(r"[0-9a-f]{40}", sha):
            raise Err(404, "ref has no commit")
        return sha

    def _run_checks(self, p, sha, ref, audit_id):
        act = self.active(p)
        ph = policy.policy_hash(act)
        work = tempfile.mkdtemp(prefix="pl_work_")
        recs, findings = [], []
        try:
            try:
                checks.checkout(p["repo_path"], sha, work)
                unsafe = None
            except checks.UnsafeRepo as e:
                unsafe = str(e)
            for ct in sorted({r["check_type"] for r in act if r["check_type"]}):
                res = {"status": "INCONCLUSIVE", "reason": "unsafe repository content: " + unsafe} if unsafe else checks.run_check(work, ct)
                rec = evidence.sign(self.key, {
                    "project_id": p["id"], "check_type": ct, "status": res["status"], "sha": sha, "ref": ref,
                    "policy_hash": ph, "runner": "local-bwrap", "versions": sandbox.versions(),
                    "details": json.loads(json.dumps(res))})
                recs.append(rec)
                self.q("INSERT INTO evidence(project_id, audit_id, body) VALUES(?,?,?)", p["id"], audit_id, json.dumps(rec))
                if res["status"] != "PASS":
                    findings.append(self._finding(ct, res))
        finally:
            shutil.rmtree(work, ignore_errors=True)
        return recs, findings, ph

    @staticmethod
    def _finding(ct, res):
        fl = res.get("findings") or []
        st = res.get("static") or (fl[0] if fl else None)
        if ct in checks.REPROS:
            repro_status = "REPRODUCED" if res["status"] == "FAIL" else "NOT_REPRODUCED_" + res["status"]
        else:
            repro_status = "STATIC_ONLY" if ct in ("dangerous_calls", "secret_scan", "test_integrity") else "TEST_RUN_" + res["status"]
        return {"check_type": ct, "severity": policy.SEVERITY.get(ct), "status": res["status"],
                "confidence": "high" if repro_status in ("REPRODUCED",) or ct == "tests_pass" else "medium",
                "repro": repro_status, "location": st, "reason": res.get("reason")}

    def audit(self, uid, pid, ref="main"):
        with self.lock_for("user:" + uid), self.lock_for("proj:" + pid):
            return self._audit_locked(uid, pid, ref)

    def _audit_locked(self, uid, pid, ref):
        p = self.project(uid, pid)
        if not self.active(p):
            raise Err(409, "activate at least one policy rule first")
        today = time.time() - 86400
        used = self.q("SELECT count(*) FROM audits a JOIN projects p ON p.id=a.project_id WHERE p.owner=? AND a.ts>?", uid, today)[0][0]
        if used >= DAILY_AUDIT_QUOTA:
            raise Err(429, "daily audit quota (%d) reached" % DAILY_AUDIT_QUOTA)
        sha = self.head(p, ref)
        aid = "a_" + secrets.token_hex(6)
        recs, findings, ph = self._run_checks(p, sha, ref, aid)
        g = gate.evaluate(self.key, self.active(p), ph, sha, recs, supersede_sha=self._ref_sha(pid, ref), project_id=pid)
        body = {"id": aid, "sha": sha, "ref": ref, "policy_hash": ph, "findings": findings, "gate": g,
                "evidence": [{k: v for k, v in r.items() if k != "details"} for r in recs]}
        self.q("INSERT INTO audits VALUES(?,?,?,?,?,?,?)", aid, pid, sha, ref, ph, time.time(), json.dumps(body))
        self.log(uid, "audit", pid)
        return body

    def _ref_sha(self, pid, ref):
        r = self.q("SELECT sha FROM refs WHERE project_id=? AND ref=?", pid, ref)
        return r[0][0] if r else None

    def gate_now(self, uid, pid, audit_id):
        p = self.project(uid, pid)
        r = self.q("SELECT sha, ref, policy_hash FROM audits WHERE id=? AND project_id=?", audit_id, pid)
        if not r:
            raise Err(404, "audit not found")
        sha, ref, _ = r[0]
        recs = [json.loads(x[0]) for x in self.q("SELECT body FROM evidence WHERE audit_id=? ORDER BY id", audit_id)]
        act = self.active(p)
        return gate.evaluate(self.key, act, policy.policy_hash(act), sha, recs, supersede_sha=self._ref_sha(pid, ref), project_id=pid)

    def get_audit(self, uid, pid, aid):
        self.project(uid, pid)
        r = self.q("SELECT body FROM audits WHERE id=? AND project_id=?", aid, pid)
        if not r:
            raise Err(404, "audit not found")
        b = json.loads(r[0][0])
        b["gate"] = self.gate_now(uid, pid, aid)  # always re-evaluated, never cached
        return b

    # ---- repair
    def repair(self, uid, pid, audit_id, check_type):
        with self.lock_for("proj:" + pid):
            p = self.project(uid, pid)
            row = self.q("SELECT sha FROM audits WHERE id=? AND project_id=?", audit_id, pid)
            if not row:
                raise Err(404, "audit not found")
            done = self.q("SELECT proof FROM repairs WHERE audit_id=? AND check_type=?", audit_id, str(check_type)[:40])
            if done:   # idempotent: a repeated request returns the first result, creates no second branch
                return json.loads(done[0][0])["bundle"]
            out = self._repair_locked(p, pid, audit_id, check_type, row[0][0])
            if out.get("outcome") in ("VERIFIED_LOCAL_BRANCH",):
                self.q("INSERT OR IGNORE INTO repairs VALUES(?,?,?)", audit_id, str(check_type)[:40], json.dumps({"bundle": out}))
            return out

    def _repair_locked(self, p, pid, audit_id, check_type, base):
        bundle = {"audit_id": audit_id, "check_type": check_type, "baseline_sha": base, "model": "none (rule-based repair only)",
                  "retries_used": 0, "steps": []}
        w0 = tempfile.mkdtemp(prefix="pl_base_")
        w1 = tempfile.mkdtemp(prefix="pl_fix_")
        try:
            try:
                checks.checkout(p["repo_path"], base, w0)
            except checks.UnsafeRepo as e:
                return self._final(pid, bundle, "NOT_REPAIRABLE", "unsafe repository content: " + str(e))
            before = checks.run_check(w0, check_type)
            bundle["before_status"] = before["status"]
            if check_type not in checks.REPROS:
                return self._final(pid, bundle, "NOT_REPAIRABLE", "only reproducible finding types are repaired in this MVP")
            if before["status"] != "FAIL":
                return self._final(pid, bundle, "NOT_REPRODUCED", "no reproduced failure on baseline; refusing to patch")
            ch = repair.propose(w0, check_type, before.get("static"))
            if not ch:
                return self._final(pid, bundle, "NO_SAFE_FIX", "no rule-based fix matches this code shape; human work required")
            diff = repair.unified(w0, ch)
            bundle["patch"] = diff
            probs = repair.guard(list(ch), new_texts=ch)
            if probs:
                return self._final(pid, bundle, "PATCH_REJECTED", "; ".join(probs))
            checks.checkout(p["repo_path"], base, w1)
            for f, t in ch.items():
                open(os.path.join(w1, f), "w").write(t)
            after = checks.run_check(w1, check_type)
            reg = {ct: checks.run_check(w1, ct)["status"] for ct in ("tests_pass", "test_integrity", "dangerous_calls", "secret_scan")}
            bundle.update(after_status=after["status"], regression=reg)
            if after["status"] != "PASS" or any(v != "PASS" for v in reg.values()):
                return self._final(pid, bundle, "UNVERIFIED", "patched code did not pass the repro and regression checks")
            branch = "proofloop/fix-%s-%s" % (check_type.replace("_", "-"), secrets.token_hex(3))
            new_sha = self._commit_branch(p["repo_path"], base, branch, ch, "ProofLoop: fix %s (rule-based)" % check_type)
            bundle.update(branch=branch, fixed_sha=new_sha)
            self.q("INSERT OR REPLACE INTO refs VALUES(?,?,?)", pid, branch, new_sha)
            # independent re-audit of the new commit, signed by the trusted runner
            aid = "a_" + secrets.token_hex(6)
            recs, findings, ph = self._run_checks(p, new_sha, branch, aid)
            g = gate.evaluate(self.key, self.active(p), ph, new_sha, recs, supersede_sha=new_sha, project_id=pid)
            self.q("INSERT INTO audits VALUES(?,?,?,?,?,?,?)", aid, pid, new_sha, branch, ph, time.time(),
                   json.dumps({"id": aid, "sha": new_sha, "ref": branch, "policy_hash": ph, "findings": findings, "gate": g, "evidence": []}))
            bundle.update(reaudit_id=aid, gate_on_fix=g)
            return self._final(pid, bundle, "VERIFIED_LOCAL_BRANCH", "branch committed locally; NOT merged, NOT pushed, no PR created")
        finally:
            shutil.rmtree(w0, ignore_errors=True)
            shutil.rmtree(w1, ignore_errors=True)

    def _commit_branch(self, repo, base, branch, changes, msg):
        wt = tempfile.mkdtemp(prefix="pl_wt_")
        g = lambda *a: subprocess.run(["git", "-c", "user.name=ProofLoop", "-c", "user.email=proofloop@example.invalid", *a],
                                      cwd=wt if os.path.exists(os.path.join(wt, ".git")) else repo, check=True, capture_output=True, text=True).stdout.strip()
        subprocess.run(["git", "worktree", "add", "-q", "-b", branch, wt, base], cwd=repo, check=True, capture_output=True)
        try:
            for f, t in changes.items():
                open(os.path.join(wt, f), "w").write(t)
            g("add", "-A")
            g("commit", "-q", "-m", msg)
            return g("rev-parse", "HEAD")
        finally:
            subprocess.run(["git", "worktree", "remove", "--force", wt], cwd=repo, capture_output=True)

    def _final(self, pid, bundle, outcome, note):
        bundle.update(outcome=outcome, note=note)
        proof = evidence.sign(self.key, {"type": "proof_bundle", "project_id": pid, "bundle": bundle})
        self.q("INSERT INTO proofs VALUES(?,?,?,?)", "pf_" + secrets.token_hex(6), pid, json.dumps(proof), time.time())
        return proof["bundle"]

    # ---- webhook
    def webhook(self, pid, body, sig_header, delivery_id, event):
        r = self.q("SELECT webhook_secret FROM projects WHERE id=?", pid)
        if not r:
            raise Err(404, "unknown project")
        want = "sha256=" + hmac.new(r[0][0].encode(), body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(want, sig_header or ""):
            raise Err(401, "bad signature")
        if not delivery_id:
            raise Err(400, "missing delivery id")
        if not isinstance(delivery_id, str) or len(delivery_id) > 100:
            raise Err(400, "bad delivery id")
        if self.x("INSERT OR IGNORE INTO deliveries VALUES(?,?)", delivery_id, pid) == 0:
            return {"status": "duplicate_ignored"}
        if event == "push":
            d = json.loads(body)
            ref, after = d.get("ref", ""), d.get("after", "")
            if ref.startswith("refs/heads/") and REF_RE.match(ref[11:]) and ".." not in ref and len(after) == 40 and all(c in "0123456789abcdef" for c in after):
                self.q("INSERT OR REPLACE INTO refs VALUES(?,?,?)", pid, ref[len("refs/heads/"):], after)
                return {"status": "head_updated", "ref": ref, "sha": after}
        return {"status": "ignored_event"}

    def delete_project(self, uid, pid):
        """Retention/deletion: removes the project, its repo copy, audits, evidence and proofs."""
        p = self.project(uid, pid)
        with self.lock_for("proj:" + pid):
            for t in ("refs", "audits", "evidence", "proofs", "deliveries"):
                self.q("DELETE FROM %s WHERE project_id=?" % t, pid)
            self.q("DELETE FROM repairs WHERE audit_id NOT IN (SELECT id FROM audits)")
            self.q("DELETE FROM projects WHERE id=?", pid)
            shutil.rmtree(p["repo_path"], ignore_errors=True)
            try: os.remove(self._plus_path(pid))
            except OSError: pass
        self.log(uid, "delete_project", pid)
        return {"deleted": pid}

    # ---- ProofLoop Plus: bug check, evals, guardrails, fix loop, signed scorecard (runs on a COPY of the project's commit)
    PLUS_DAILY = 10

    def _plus_path(self, pid):
        if not re.fullmatch(r"p_[0-9a-f]+", pid): raise Err(400, "bad project id")
        return os.path.join(self.dir, "plus_%s.json" % pid)

    def plus(self, uid, pid, mode="analyze", ref="main"):
        from .plus import scorecard
        if mode not in ("analyze", "fix"): raise Err(400, "mode must be analyze or fix")
        with self.lock_for("user:" + uid), self.lock_for("proj:" + pid):
            p = self.project(uid, pid)                         # 404 for any project the caller does not own
            sha = self.head(p, ref)
            used = self.q("SELECT count(*) FROM log WHERE user_id=? AND action='plus' AND ts>?", uid, time.time() - 86400)[0][0]
            if used >= self.PLUS_DAILY: raise Err(429, "daily Evals and guardrails quota (%d) reached" % self.PLUS_DAILY)
            tmp = tempfile.mkdtemp(prefix="pl_plus_")
            try:
                src = checks.checkout(p["repo_path"], sha, os.path.join(tmp, "src"))
                out = scorecard.analyze(src, self.dir, fix=(mode == "fix"), mutation_cap=6)
                loop = out["loop"]; rep = out["report"]
                body = {"mode": mode, "ref": ref, "sha": sha, "report": rep, "verify": scorecard.verify_report(self.key, rep),
                        "checklist": rep["bugs_found"], "preview_diff": out["preview_diff"], "no_safe_fix": [x["id"] for x in out["no_safe_fix"]],
                        "loop": [{"id": i["id"], "rule": i["rule"], "status": i["status"], "rounds": i["rounds"], "reverts": i["reverts"], "events": i["events"]} for i in loop["items"]],
                        "original_modified": False, "ts": time.time()}
                try:
                    from .plus import langs
                    body["languages"] = langs.detect(src)       # which languages are here and how far ProofLoop really supports each
                    body["language_checks"] = {}
                    if mode == "analyze" and any(k in body["languages"] for k in ("javascript", "go")):
                        body["language_checks"] = langs.analyze(src, n=5, budget=40)["per_language"]     # project's own tests + deliberate breaks, in the sandbox
                except Exception: body["languages"] = body.get("languages", {}); body["language_checks"] = {}
                try:
                    from .plus import reflib as _rl, guardscan as _gs
                    from . import bugcheck as _bc
                    body["names"] = {**{k: v[1] for k, v in _gs.RULES.items()}, **{k: v for k, v in _bc.RULES.items()}, **{r["id"]: r["title"] for r in _rl.RULES}}
                    from .plus import jsrules as _js
                    body["names"].update({r["id"]: r["title"] for r in _js.RULES})
                except Exception: body["names"] = {}
                shutil.rmtree(out["work"], ignore_errors=True)
            except checks.UnsafeRepo as e:
                raise Err(422, "project refused: %s" % e)
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
            with open(self._plus_path(pid), "w") as f: json.dump(body, f)
            self.log(uid, "plus", pid)
            return body

    def plus_last(self, uid, pid):
        self.project(uid, pid)
        pth = self._plus_path(pid)
        if not os.path.exists(pth): raise Err(404, "no Evals and guardrails run yet")
        body = json.load(open(pth))
        from .plus import scorecard
        body["verify"] = scorecard.verify_report(self.key, body["report"])      # always re-verified, never cached
        return body

    def webhook_secret(self, uid, pid):
        return self.project(uid, pid)["webhook_secret"]
