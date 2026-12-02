"""HTTP API + UI (stdlib only). Binds to 127.0.0.1 by default."""
import urllib.parse, json, os, re, sys, time, uuid, ssl, hmac, threading, http.server, socketserver, urllib.parse
from .service import Service, Err
from . import upload

UI = os.path.join(os.path.dirname(__file__), "ui", "index.html")
MAX_BODY = 200_000
HEADERS = {"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
           "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'",
           "Cache-Control": "no-store"}


SECURE = os.environ.get("PL_SECURE_COOKIES") == "1"   # set when served over HTTPS (behind a TLS terminator)
METRICS = {"requests": 0, "errors_4xx": 0, "errors_5xx": 0, "started": time.time()}
_MLOCK = threading.Lock()


def jlog(**kw):
    """Structured access log (JSON line on stderr). Never contains query strings, bodies, cookies, tokens or emails."""
    sys.stderr.write(json.dumps(kw, separators=(",", ":")) + "\n")


def make_handler(svc, allowed_hosts=None):
    allowed = set(allowed_hosts or [])
    class H(http.server.BaseHTTPRequestHandler):
        server_version = "ProofLoop"
        timeout = 15          # slow-client protection

        def _check_host(self):
            host = (self.headers.get("Host") or "").lower()
            ok = host in allowed or host.rsplit(":", 1)[0] in ("127.0.0.1", "localhost", "[::1]")
            if not ok:
                raise Err(421, "unexpected Host header")          # blocks DNS-rebinding
            org = self.headers.get("Origin")
            if org and urllib.parse.urlparse(org).netloc.lower() != host:
                raise Err(403, "cross-origin request refused")

        def log_message(self, *a):
            pass

        def _count(self, code):
            with _MLOCK:
                METRICS["requests"] += 1
                if 400 <= code < 500: METRICS["errors_4xx"] += 1
                if code >= 500: METRICS["errors_5xx"] += 1

        def _send(self, code, obj, ctype="application/json", extra=None):
            data = obj.encode() if isinstance(obj, str) else json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            hdr = dict(HEADERS)
            if SECURE:
                hdr["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
            for k, v in {**hdr, **(extra or {})}.items():
                self.send_header(k, v)
            self._status = code
            self._count(code)
            self.end_headers()
            self.wfile.write(data)

        def _token(self):
            m = re.search(r"pl_session=([^;]+)", self.headers.get("Cookie", ""))
            return m.group(1) if m else None

        def _body(self, raw=False, limit=None):
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                raise Err(400, "bad Content-Length")
            if n < 0:
                raise Err(400, "bad Content-Length")
            if n > (limit or MAX_BODY):
                raise Err(413, "body too large")
            b = self.rfile.read(n)
            return b if raw else (json.loads(b or b"{}") if b else {})

        def _route(self, method):
            self._check_host()
            path = self.path.split("?")[0]
            if method == "GET" and path == "/":
                react = os.path.join(os.path.dirname(UI), "react.html")
                return self._send(200, open(react if os.path.exists(os.path.join(os.path.dirname(UI), "app.js")) else UI).read(), "text/html; charset=utf-8")
            if method == "GET" and path == "/classic":
                return self._send(200, open(UI).read(), "text/html; charset=utf-8")
            if method == "GET" and path in ("/app.js", "/app.css"):       # fixed allow-list of two built files, no path from the request is used
                return self._send(200, open(os.path.join(os.path.dirname(UI), path[1:])).read(), "text/javascript; charset=utf-8" if path.endswith(".js") else "text/css; charset=utf-8")
            if method == "GET" and path == "/healthz":
                return self._send(200, {"ok": True})
            if method == "GET" and path == "/readyz":
                r = svc.ready()
                return self._send(200 if r["db"] else 503, r)
            if method == "GET" and path == "/metrics":
                tok = os.environ.get("PL_METRICS_TOKEN")
                got = (self.headers.get("Authorization") or "").removeprefix("Bearer ")
                if not tok or not hmac.compare_digest(tok, got):
                    raise Err(404, "not found")        # hidden unless a token is configured and supplied
                return self._send(200, {**METRICS, "uptime_s": int(time.time() - METRICS["started"])})
            m = re.fullmatch(r"/webhook/(p_[0-9a-f]+)", path)
            if method == "POST" and m:
                body = self._body(raw=True)
                r = svc.webhook(m.group(1), body, self.headers.get("X-Hub-Signature-256"),
                                self.headers.get("X-GitHub-Delivery"), self.headers.get("X-GitHub-Event"))
                return self._send(200, r)
            pre_auth = method == "POST" and path in ("/api/register", "/api/login")
            if method in ("POST", "DELETE"):
                if pre_auth:
                    if self.headers.get("X-PL-CSRF") != "1":     # no session yet: custom header forces CORS preflight
                        raise Err(403, "missing CSRF header")
                else:
                    t = self._token()
                    got = self.headers.get("X-PL-CSRF") or ""
                    if not t or not hmac.compare_digest(got, svc.csrf_for(t)):
                        raise Err(403, "bad or missing CSRF token") if t else Err(401, "not signed in")
            ip = self.client_address[0]
            if pre_auth:
                b = self._body()
                tok = svc.register(b.get("email"), b.get("password"), ip) if path == "/api/register" else svc.login(b.get("email"), b.get("password"), ip, b.get("code"))
                return self._send(200, {"ok": True, "csrf": svc.csrf_for(tok)}, extra={"Set-Cookie": "pl_session=%s; HttpOnly; SameSite=Strict; Path=/; Max-Age=86400%s" % (tok, "; Secure" if SECURE else "")})
            uid = svc.user_for(self._token())
            if not uid:
                raise Err(401, "not signed in")
            if method == "GET" and path == "/api/me":
                return self._send(200, {"csrf": svc.csrf_for(self._token())})
            if method == "POST" and path == "/api/mfa/setup":
                return self._send(200, svc.mfa_setup(uid))
            if method == "POST" and path == "/api/mfa/enable":
                return self._send(200, svc.mfa_enable(uid, self._body().get("code")))
            if method == "POST" and path == "/api/mfa/disable":
                b = self._body()
                return self._send(200, svc.mfa_disable(uid, b.get("password"), b.get("code")))
            if method == "DELETE" and path == "/api/account":
                r = svc.delete_account(uid, self._body().get("password"))
                return self._send(200, r, extra={"Set-Cookie": "pl_session=; Max-Age=0; Path=/"})
            if method == "POST" and path == "/api/logout":
                svc.logout(self._token())
                return self._send(200, {"ok": True}, extra={"Set-Cookie": "pl_session=; Max-Age=0; Path=/"})
            if method == "GET" and path == "/api/projects":
                return self._send(200, svc.list_projects(uid))
            if method == "POST" and path == "/api/projects":
                b = self._body()
                return self._send(200, svc.create_project(uid, b.get("name"), b.get("fixture")))
            if method == "POST" and path == "/api/upload/zip":
                q = urllib.parse.parse_qs(self.path.partition("?")[2])
                return self._send(200, svc.upload_project(uid, (q.get("name") or [""])[0][:80], zip_bytes=self._body(raw=True, limit=upload.MAX_ZIP_BYTES)))
            if method == "POST" and path == "/api/upload/code":
                b = self._body(limit=upload.MAX_CODE + 2000)
                return self._send(200, svc.upload_project(uid, str(b.get("name", ""))[:80], code=b.get("code"), filename=b.get("filename")))
            m = re.fullmatch(r"/api/projects/(p_[0-9a-f]+)/(policy|activate|audit|repair|webhook-secret)", path)
            if m and method == "POST":
                pid, act = m.groups()
                b = self._body()
                if act == "policy":
                    return self._send(200, svc.set_policy(uid, pid, str(b.get("markdown", ""))))
                if act == "activate":
                    return self._send(200, svc.activate(uid, pid, list(b.get("rule_ids", []))))
                if act == "audit":
                    return self._send(200, svc.audit(uid, pid, b.get("ref", "main")))
                if act == "repair":
                    return self._send(200, svc.repair(uid, pid, b.get("audit_id", ""), b.get("check_type", "")))
                if act == "webhook-secret":
                    return self._send(200, {"secret": svc.webhook_secret(uid, pid)})
            m = re.fullmatch(r"/api/projects/(p_[0-9a-f]+)/plus", path)
            if m and method == "POST":
                b = self._body()
                return self._send(200, svc.plus(uid, m.group(1), str(b.get("mode", "analyze")), b.get("ref", "main")))
            if m and method == "GET":
                return self._send(200, svc.plus_last(uid, m.group(1)))
            m = re.fullmatch(r"/api/projects/(p_[0-9a-f]+)", path)
            if m and method == "DELETE":
                return self._send(200, svc.delete_project(uid, m.group(1)))
            m = re.fullmatch(r"/api/projects/(p_[0-9a-f]+)/audits/(a_[0-9a-f]+)", path)
            if m and method == "GET":
                return self._send(200, svc.get_audit(uid, m.group(1), m.group(2)))
            m = re.fullmatch(r"/api/projects/(p_[0-9a-f]+)/pull-request", path)
            if m and method == "POST":
                svc.project(uid, m.group(1))
                return self._send(409, {"status": "BLOCKED", "reason": "GitHub is not connected in this MVP and no PR is created without explicit authorization. The fix exists as a local branch."})
            raise Err(404, "not found")

        def _do(self, method):
            t0 = time.time(); self._status = 0
            rid = uuid.uuid4().hex[:8]
            try:
                self._do2(method)
            finally:
                if os.environ.get("PL_ACCESS_LOG", "1") == "1":
                    p = re.sub(r"(p_|a_)[0-9a-f]+", r"\1*", self.path.split("?")[0])[:80]
                    jlog(ts=int(t0), rid=rid, m=method, path=p, status=self._status, ms=int((time.time() - t0) * 1000))

        def _do2(self, method):
            try:
                self._route(method)
            except Err as e:
                self._send(e.code, {"error": e.msg})
            except (json.JSONDecodeError, UnicodeDecodeError):
                self._send(400, {"error": "bad json"})
            except Exception as e:
                sys.stderr.write("internal error: %s\n" % type(e).__name__)    # type only: never bodies, tokens or paths
                self._send(500, {"error": "internal error"})  # no stack traces to clients

        def do_GET(self):
            self._do("GET")

        def do_POST(self):
            self._do("POST")

        def do_DELETE(self):
            self._do("DELETE")
    return H


class Srv(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


def main():
    data = os.environ.get("PROOFLOOP_DATA", "./data")
    os.makedirs(data, exist_ok=True)
    port = int(os.environ.get("PORT", "8765"))
    global SECURE
    host = os.environ.get("PL_BIND", "127.0.0.1")
    cert, key = os.environ.get("PL_TLS_CERT"), os.environ.get("PL_TLS_KEY")
    if host not in ("127.0.0.1", "localhost", "::1") and not (cert and key) and os.environ.get("PL_BEHIND_TLS_PROXY") != "1":
        sys.exit("refusing to bind %s without TLS: set PL_TLS_CERT+PL_TLS_KEY, or PL_BEHIND_TLS_PROXY=1 behind a TLS terminator" % host)
    allowed = [h for h in os.environ.get("PL_ALLOWED_HOSTS", "").lower().split(",") if h]
    if host not in ("127.0.0.1", "localhost", "::1") and not allowed:
        sys.exit("set PL_ALLOWED_HOSTS (comma list of public host[:port]) when binding a non-loopback address")
    svc = Service(data)
    days = int(os.environ.get("PL_RETENTION_DAYS", "90"))
    def janitor():
        while True:
            try: svc.purge(); svc.retention(days)
            except Exception as e: sys.stderr.write("janitor error: %s\n" % type(e).__name__)
            time.sleep(3600)
    threading.Thread(target=janitor, daemon=True).start()
    srv = Srv((host, port), make_handler(svc, allowed))
    scheme = "http"
    if cert and key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert, key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True); scheme = "https"
    if scheme == "https" or os.environ.get("PL_BEHIND_TLS_PROXY") == "1":
        SECURE = True
    print("ProofLoop on %s://%s:%d (%s)" % (scheme, host, port, "TLS" if scheme == "https" else "local fixture mode"))
    srv.serve_forever()


if __name__ == "__main__":
    main()
