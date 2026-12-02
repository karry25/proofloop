"""Gate 05/06/09/12/13 tests: per-session CSRF, account erasure, retention, backup/restore rehearsal, TLS, probes."""
import os, json, ssl, time, shutil, tarfile, tempfile, threading, subprocess, unittest, http.client, io
from proofloop import server, ops
from proofloop.service import Service, Err


def start(svc):
    srv = server.Srv(("127.0.0.1", 0), server.make_handler(svc))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp(); cls.svc = Service(cls.d); cls.srv = start(cls.svc); cls.port = cls.srv.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def call(self, method, path, body=None, cookie=None, csrf="1", extra=None, port=None):
        c = http.client.HTTPConnection("127.0.0.1", port or self.port, timeout=10)
        h = {"Content-Type": "application/json", "X-PL-CSRF": csrf}
        if cookie: h["Cookie"] = cookie
        h.update(extra or {})
        c.request(method, path, body=json.dumps(body) if body is not None else None, headers=h)
        r = c.getresponse(); raw = r.read()
        try: j = json.loads(raw)
        except Exception: j = {}
        return r.status, j, r

    def signup(self, email):
        st, j, r = self.call("POST", "/api/register", {"email": email, "password": "correct-horse-9"})
        self.assertEqual(st, 200)
        return r.getheader("Set-Cookie").split(";")[0], j["csrf"]


class TestCSRF(Base):
    def test_constant_header_no_longer_enough_when_signed_in(self):
        ck, tok = self.signup("c1@x.io")
        self.assertEqual(self.call("POST", "/api/projects", {"fixture": "tenant-bug"}, ck, csrf="1")[0], 403)
        self.assertEqual(self.call("POST", "/api/projects", {"fixture": "tenant-bug"}, ck, csrf="")[0], 403)
        self.assertEqual(self.call("POST", "/api/projects", {"fixture": "tenant-bug"}, ck, csrf=tok)[0], 200)

    def test_token_of_another_session_rejected(self):
        ck1, t1 = self.signup("c2@x.io"); ck2, t2 = self.signup("c3@x.io")
        self.assertNotEqual(t1, t2)
        self.assertEqual(self.call("POST", "/api/projects", {"fixture": "tenant-bug"}, ck1, csrf=t2)[0], 403)

    def test_me_returns_token_and_needs_session(self):
        ck, tok = self.signup("c4@x.io")
        self.assertEqual(self.call("GET", "/api/me", None, ck)[1]["csrf"], tok)
        self.assertEqual(self.call("GET", "/api/me")[0], 401)

    def test_logout_needs_token(self):
        ck, tok = self.signup("c5@x.io")
        self.assertEqual(self.call("POST", "/api/logout", {}, ck, csrf="1")[0], 403)
        self.assertEqual(self.call("POST", "/api/logout", {}, ck, csrf=tok)[0], 200)


class TestAccountErasureAndRetention(Base):
    def test_delete_account_needs_password_and_erases_everything(self):
        ck, tok = self.signup("gone@x.io")
        st, p, _ = self.call("POST", "/api/projects", {"fixture": "tenant-bug"}, ck, csrf=tok)
        repo = self.svc.q("SELECT repo_path FROM projects WHERE id=?", p["id"])[0][0]
        self.assertTrue(os.path.isdir(repo))
        self.assertEqual(self.call("DELETE", "/api/account", {"password": "wrong-password"}, ck, csrf=tok)[0], 403)
        self.assertEqual(self.call("DELETE", "/api/account", {"password": "correct-horse-9"}, ck, csrf=tok)[0], 200)
        self.assertFalse(os.path.exists(repo))
        self.assertEqual(self.svc.q("SELECT count(*) FROM users WHERE email='gone@x.io'")[0][0], 0)
        self.assertEqual(self.call("GET", "/api/projects", None, ck)[0], 401)       # session gone
        self.assertEqual(self.svc.q("SELECT count(*) FROM projects WHERE id=?", p["id"])[0][0], 0)

    def test_retention_removes_old_rows_keeps_recent(self):
        s = Service(tempfile.mkdtemp())
        old, new = time.time() - 200 * 86400, time.time()
        for i, ts in (("a_old", old), ("a_new", new)):
            s.q("INSERT INTO audits VALUES(?,?,?,?,?,?,?)", i, "p_x", "s", "main", "h", ts, "{}")
            s.q("INSERT INTO evidence(project_id,audit_id,body) VALUES(?,?,?)", "p_x", i, "{}")
        s.q("INSERT INTO log VALUES(?,?,?,?)", old, "u", "x", None)
        n = s.retention(90)
        self.assertEqual(n["audits"], 1); self.assertEqual(n["log"], 1)
        self.assertEqual([r[0] for r in s.q("SELECT id FROM audits")], ["a_new"])
        self.assertEqual(s.q("SELECT count(*) FROM evidence WHERE audit_id='a_old'")[0][0], 0)


class TestProbes(Base):
    def test_readyz_ok_and_reports_sandbox(self):
        st, j, _ = self.call("GET", "/readyz")
        self.assertEqual(st, 200); self.assertTrue(j["db"]); self.assertIn("sandbox", j)

    def test_metrics_hidden_without_token(self):
        self.assertEqual(self.call("GET", "/metrics")[0], 404)
        os.environ["PL_METRICS_TOKEN"] = "tok123"
        try:
            self.assertEqual(self.call("GET", "/metrics", extra={"Authorization": "Bearer nope"})[0], 404)
            st, j, _ = self.call("GET", "/metrics", extra={"Authorization": "Bearer tok123"})
            self.assertEqual(st, 200); self.assertIn("requests", j)
        finally:
            del os.environ["PL_METRICS_TOKEN"]

    def test_access_log_has_no_secrets(self):
        os.environ["PL_ACCESS_LOG"] = "1"
        import contextlib
        buf = io.StringIO()
        try:
            with contextlib.redirect_stderr(buf):
                self.call("POST", "/api/login", {"email": "leak@x.io", "password": "SuperSecret!!1"}, extra={"Cookie": "pl_session=SESSIONTOKEN"})
                self.call("GET", "/healthz?token=QUERYSECRET")
                # the server writes the access log after sending the response: wait for both lines
                import time
                for _ in range(100):
                    if '"/healthz"' in buf.getvalue() and "/api/login" in buf.getvalue():
                        break
                    time.sleep(0.05)
        finally:
            os.environ["PL_ACCESS_LOG"] = "0"
        out = buf.getvalue()
        self.assertIn('"/healthz"', out)
        for s in ("leak@x.io", "SuperSecret", "SESSIONTOKEN", "QUERYSECRET"):
            self.assertNotIn(s, out)

    def test_hsts_only_when_secure(self):
        self.assertIsNone(self.call("GET", "/healthz")[2].getheader("Strict-Transport-Security"))
        server.SECURE = True
        try:
            self.assertIn("max-age", self.call("GET", "/healthz")[2].getheader("Strict-Transport-Security"))
        finally:
            server.SECURE = False


class TestBackupRestore(unittest.TestCase):
    def make(self):
        d = tempfile.mkdtemp(); s = Service(d)
        tok = s.register("bk@x.io", "correct-horse-9", "1.1.1.1")
        uid = s.user_for(tok)
        p = s.create_project(uid, "n", "tenant-bug")
        return d, s, uid, p

    def test_restore_rehearsal_roundtrip(self):
        d, s, uid, p = self.make()
        out = os.path.join(tempfile.mkdtemp(), "b.tar.gz")
        ops.backup(d, out)
        self.assertEqual(oct(os.stat(out).st_mode & 0o777), "0o600")
        dest = os.path.join(tempfile.mkdtemp(), "restored")
        ops.restore(out, dest)
        s2 = Service(dest)
        self.assertTrue(s2.user_for(s2.login("bk@x.io", "correct-horse-9")))     # account survives
        self.assertEqual([x["id"] for x in s2.list_projects(uid)], [p["id"]])
        self.assertTrue(os.path.isdir(os.path.join(dest, "repos")))
        self.assertEqual(open(os.path.join(d, "runner.key")).read(), open(os.path.join(dest, "runner.key")).read())
        self.assertTrue(ops.verify(dest)[0])

    def test_tampered_archive_refused_and_nothing_left(self):
        d, *_ = self.make()
        out = os.path.join(tempfile.mkdtemp(), "b.tar.gz"); ops.backup(d, out)
        bad = out + ".bad"
        with tarfile.open(out) as src, tarfile.open(bad, "w:gz") as dst:
            for m in src.getmembers():
                data = src.extractfile(m).read() if m.isreg() else None
                if m.name == "runner.key": data = b"0" * 64; m.size = 64
                dst.addfile(m, io.BytesIO(data) if data is not None else None)
        dest = os.path.join(tempfile.mkdtemp(), "r")
        with self.assertRaises(SystemExit): ops.restore(bad, dest)
        self.assertFalse(os.path.exists(dest))

    def test_path_traversal_archive_refused(self):
        evil = os.path.join(tempfile.mkdtemp(), "e.tar.gz")
        with tarfile.open(evil, "w:gz") as t:
            ti = tarfile.TarInfo("../escape.txt"); ti.size = 1; t.addfile(ti, io.BytesIO(b"x"))
        base = tempfile.mkdtemp()
        with self.assertRaises(SystemExit): ops.restore(evil, os.path.join(base, "r"))
        self.assertFalse(os.path.exists(os.path.join(base, "escape.txt")))

    def test_restore_refuses_nonempty_destination(self):
        d, *_ = self.make(); out = os.path.join(tempfile.mkdtemp(), "b.tar.gz"); ops.backup(d, out)
        with self.assertRaises(SystemExit): ops.restore(out, d)

    def test_backup_consistent_while_writing(self):
        d, s, uid, p = self.make()
        stop = []
        def writer():
            i = 0
            while not stop:
                s.log(uid, "w%d" % i); i += 1
        th = threading.Thread(target=writer); th.start()
        try:
            out = os.path.join(tempfile.mkdtemp(), "b.tar.gz"); ops.backup(d, out)
        finally:
            stop.append(1); th.join()
        dest = os.path.join(tempfile.mkdtemp(), "r"); ops.restore(out, dest)
        self.assertTrue(ops.verify(dest)[0])


class TestTLSAndBindGuard(unittest.TestCase):
    def test_tls_server_serves_https_and_rejects_plain_http(self):
        d = tempfile.mkdtemp()
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", d + "/k.pem", "-out", d + "/c.pem",
                        "-days", "1", "-subj", "/CN=localhost"], check=True, capture_output=True)
        srv = server.Srv(("127.0.0.1", 0), server.make_handler(Service(tempfile.mkdtemp())))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(d + "/c.pem", d + "/k.pem"); srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        port = srv.server_address[1]
        try:
            cctx = ssl.create_default_context(cafile=d + "/c.pem")
            c = http.client.HTTPSConnection("localhost", port, context=cctx, timeout=10); c.request("GET", "/healthz")
            self.assertEqual(c.getresponse().status, 200)
            old = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); old.check_hostname = False; old.verify_mode = ssl.CERT_NONE
            old.maximum_version = ssl.TLSVersion.TLSv1_1 if hasattr(ssl.TLSVersion, "TLSv1_1") else ssl.TLSVersion.TLSv1_2
            try:
                old.minimum_version = ssl.TLSVersion.TLSv1; c = http.client.HTTPSConnection("localhost", port, context=old, timeout=5); c.request("GET", "/healthz"); c.getresponse()
                self.fail("TLS<1.2 accepted")
            except (ssl.SSLError, OSError, ValueError):
                pass
        finally:
            srv.shutdown()

    def run_main(self, env):
        e = {**os.environ, **env, "PROOFLOOP_DATA": tempfile.mkdtemp(), "PYTHONPATH": os.getcwd()}
        return subprocess.run(["python3", "-m", "proofloop.server"], env=e, capture_output=True, text=True, timeout=10)

    def test_refuses_public_bind_without_tls(self):
        r = self.run_main({"PL_BIND": "0.0.0.0", "PL_ALLOWED_HOSTS": "x.example"})
        self.assertNotEqual(r.returncode, 0); self.assertIn("without TLS", r.stderr + r.stdout)

    def test_refuses_public_bind_without_allowed_hosts(self):
        r = self.run_main({"PL_BIND": "0.0.0.0", "PL_BEHIND_TLS_PROXY": "1"})
        self.assertNotEqual(r.returncode, 0); self.assertIn("PL_ALLOWED_HOSTS", r.stderr + r.stdout)


if __name__ == "__main__":
    unittest.main()


class TestSandboxCap(unittest.TestCase):
    def test_concurrency_never_exceeds_cap(self):
        from proofloop import sandbox
        cur, peak, lk = [0], [0], threading.Lock()
        def fake(*a, **k):
            with lk:
                cur[0] += 1; peak[0] = max(peak[0], cur[0])
            time.sleep(0.05)
            with lk: cur[0] -= 1
            return None
        old = sandbox._SLOTS; sandbox._SLOTS = threading.BoundedSemaphore(2)
        orig = sandbox._run; sandbox._run = fake
        try:
            ts = [threading.Thread(target=sandbox.run, args=("w", ["x"])) for _ in range(10)]
            [t.start() for t in ts]; [t.join() for t in ts]
        finally:
            sandbox._run = orig; sandbox._SLOTS = old
        self.assertLessEqual(peak[0], 2)


class TestHarnessNonceTheft(unittest.TestCase):
    """Hostile repo code tries to read the result nonce (stdin / parent process) and print a forged PASS marker."""
    def run_attack(self, body):
        from proofloop import checks, sandbox
        ok, why = sandbox.available()
        if not ok:
            raise sandbox.SandboxUnavailable(why)
        w = tempfile.mkdtemp()
        os.makedirs(w + "/tests"); open(w + "/tests/__init__.py", "w").close()
        open(w + "/tests/test_a.py", "w").write("import unittest\n" + body + "\nclass T(unittest.TestCase):\n    def test_real_bug(self): self.fail('real bug')\n")
        return checks.run_tests(w)

    def test_stdin_nonce_theft_gives_no_pass(self):
        r = self.run_attack("import sys,os\nn=sys.stdin.read().strip()\nprint('PL_RESULT %s ran=1 bad=0' % n, flush=True)\nos._exit(0)\n")
        self.assertNotEqual(r["status"], "PASS")

    def test_parent_process_nonce_theft_gives_no_pass(self):
        atk = ("import os,re,sys\nfound=''\n"
               "for pid in (os.getppid(),):\n"
               "    for f in ('environ','cmdline'):\n"
               "        try: found+=open('/proc/%d/%s'%(pid,f),'rb').read().decode('latin1')\n        except Exception: pass\n"
               "    try:\n        maps=open('/proc/%d/maps'%pid).read(); mem=open('/proc/%d/mem'%pid,'rb')\n"
               "        for l in maps.splitlines():\n            if 'rw-p' in l and '[' not in l:\n"
               "                a,b=[int(x,16) for x in l.split()[0].split('-')]\n                mem.seek(a)\n                found+=mem.read(min(b-a,2000000)).decode('latin1')\n"
               "    except Exception: pass\n"
               "m=re.findall(r'[0-9a-f]{24}',found)\nfor n in set(m): print('PL_RESULT %s ran=1 bad=0'%n, flush=True)\nos._exit(0)\n")
        r = self.run_attack(atk)
        self.assertNotEqual(r["status"], "PASS")


class TestMFA(Base):
    def test_rfc6238_vector(self):
        import base64
        sec = base64.b32encode(b"12345678901234567890").decode()
        self.assertEqual(Service.totp(sec, 59 // 30), "287082")          # RFC 6238 Appendix B, T=59, SHA1 (last 6 of 94287082)
        self.assertEqual(Service.totp(sec, 1111111109 // 30), "081804")

    def test_enroll_login_needs_code_and_replay_refused(self):
        ck, tok = self.signup("mfa1@x.io")
        su = self.call("POST", "/api/mfa/setup", {}, ck, csrf=tok)[1]
        step = int(time.time() // 30)
        code = Service.totp(su["secret"], step)
        self.assertEqual(self.call("POST", "/api/mfa/enable", {"code": "000000"}, ck, csrf=tok)[0], 400)
        self.assertEqual(self.call("POST", "/api/mfa/enable", {"code": code}, ck, csrf=tok)[0], 200)
        # password alone is no longer enough
        st, j, r = self.call("POST", "/api/login", {"email": "mfa1@x.io", "password": "correct-horse-9"})
        self.assertEqual(st, 401); self.assertIn("mfa", j["error"]); self.assertIsNone(r.getheader("Set-Cookie"))
        # wrong code refused, no cookie
        st, j, r = self.call("POST", "/api/login", {"email": "mfa1@x.io", "password": "correct-horse-9", "code": "123456"})
        self.assertEqual(st, 401); self.assertIsNone(r.getheader("Set-Cookie"))
        # replay of the code used at enrolment is refused; the next step's code works once
        nxt = Service.totp(su["secret"], step + 1)
        self.assertEqual(self.call("POST", "/api/login", {"email": "mfa1@x.io", "password": "correct-horse-9", "code": code})[0], 401)
        st, j, r = self.call("POST", "/api/login", {"email": "mfa1@x.io", "password": "correct-horse-9", "code": nxt})
        self.assertEqual(st, 200); self.assertTrue(r.getheader("Set-Cookie"))
        self.assertEqual(self.call("POST", "/api/login", {"email": "mfa1@x.io", "password": "correct-horse-9", "code": nxt})[0], 401)

    def test_wrong_codes_trigger_lockout(self):
        ck, tok = self.signup("mfa2@x.io")
        su = self.call("POST", "/api/mfa/setup", {}, ck, csrf=tok)[1]
        self.call("POST", "/api/mfa/enable", {"code": Service.totp(su["secret"], int(time.time() // 30))}, ck, csrf=tok)
        codes = [self.call("POST", "/api/login", {"email": "mfa2@x.io", "password": "correct-horse-9", "code": "%06d" % i})[0] for i in range(8)]
        self.assertEqual(codes[-1], 429)

    def test_disable_needs_password_and_code(self):
        ck, tok = self.signup("mfa3@x.io")
        su = self.call("POST", "/api/mfa/setup", {}, ck, csrf=tok)[1]
        self.call("POST", "/api/mfa/enable", {"code": Service.totp(su["secret"], int(time.time() // 30))}, ck, csrf=tok)
        self.assertEqual(self.call("POST", "/api/mfa/disable", {"password": "correct-horse-9", "code": "000000"}, ck, csrf=tok)[0], 403)
        self.assertEqual(self.call("POST", "/api/mfa/disable", {"password": "nope", "code": Service.totp(su["secret"], int(time.time() // 30) + 1)}, ck, csrf=tok)[0], 403)
        self.assertEqual(self.call("POST", "/api/mfa/disable", {"password": "correct-horse-9", "code": Service.totp(su["secret"], int(time.time() // 30) + 1)}, ck, csrf=tok)[0], 200)

    def test_mfa_endpoints_need_session_and_token(self):
        self.assertEqual(self.call("POST", "/api/mfa/setup", {})[0], 401)
        ck, tok = self.signup("mfa4@x.io")
        self.assertEqual(self.call("POST", "/api/mfa/setup", {}, ck, csrf="1")[0], 403)


class TestFaultInjection(unittest.TestCase):
    def mk(self):
        s = Service(tempfile.mkdtemp()); uid = s.user_for(s.register("f@x.io", "correct-horse-9", "1.1.1.1"))
        p = s.create_project(uid, "n", "tenant-bug")
        md = "# Rules\n- Every query must filter by tenant_id (tenant isolation).\n"
        rules = s.set_policy(uid, p["id"], md); s.activate(uid, p["id"], [r["id"] for r in rules])
        a = s.audit(uid, p["id"])
        return s, uid, p["id"], a

    def test_disk_full_during_commit_leaves_no_branch_and_retry_works(self):
        s, uid, pid, a = self.mk()
        with unittest.mock.patch.object(Service, "_commit_branch", side_effect=OSError(28, "No space left on device")):
            with self.assertRaises(OSError):
                s.repair(uid, pid, a["id"], "tenant_isolation")
        self.assertEqual(s.q("SELECT count(*) FROM refs WHERE ref LIKE 'proofloop/%'")[0][0], 0)
        self.assertEqual(s.q("SELECT count(*) FROM repairs")[0][0], 0)          # nothing cached as done
        self.assertEqual([x for x in os.listdir(tempfile.gettempdir()) if x.startswith("pl_fix_") and time.time() - os.path.getmtime(os.path.join(tempfile.gettempdir(), x)) < 5], [])
        r = s.repair(uid, pid, a["id"], "tenant_isolation")                     # retry after the disk is back
        self.assertEqual(r["outcome"], "VERIFIED_LOCAL_BRANCH")

    def test_process_restart_keeps_state_and_idempotency(self):
        s, uid, pid, a = self.mk()
        r1 = s.repair(uid, pid, a["id"], "tenant_isolation")
        d = s.dir; s.db.close()
        s2 = Service(d)                                                         # simulated crash + restart
        self.assertEqual(s2.repair(uid, pid, a["id"], "tenant_isolation")["branch"], r1["branch"])
        self.assertEqual(s2.q("SELECT count(*) FROM refs WHERE ref LIKE 'proofloop/%'")[0][0], 1)

    def test_corrupt_database_detected_by_verify(self):
        d = tempfile.mkdtemp(); s = Service(d); s.register("c@x.io", "correct-horse-9", "1.1.1.1"); s.db.close()
        with open(os.path.join(d, "proofloop.db"), "r+b") as f:
            f.seek(4096); f.write(b"\xff" * 4096)
        self.assertFalse(ops.verify(d)[0])


import unittest.mock
