"""Load scenario (fixtures only, local box). python3 scripts/loadtest.py [users] [audits_per_user] [threads]"""
import os, sys, json, time, threading, tempfile, http.client, statistics, resource
os.environ["PL_ACCESS_LOG"] = "0"
sys.path.insert(0, os.getcwd())
from proofloop import server
from proofloop.service import Service
U, N, T = (int(x) for x in (sys.argv[1:4] + ["5", "8", "8"][len(sys.argv) - 1:])) if len(sys.argv) > 1 else (5, 8, 8)
svc = Service(tempfile.mkdtemp()); srv = server.Srv(("127.0.0.1", 0), server.make_handler(svc)); port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
MD = "# Rules\n- Every query must filter by tenant_id (tenant isolation).\n"
def call(m, p, b, ck=None, csrf="1"):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    h = {"Content-Type": "application/json", "X-PL-CSRF": csrf}
    if ck: h["Cookie"] = ck
    c.request(m, p, json.dumps(b) if b is not None else None, h); r = c.getresponse(); d = json.loads(r.read() or b"{}"); return r.status, d, r
jobs = []
for u in range(U):
    st, d, r = call("POST", "/api/register", {"email": "l%d@x.io" % u, "password": "correct-horse-9"}); ck = r.getheader("Set-Cookie").split(";")[0]; tk = d["csrf"]
    st, p, _ = call("POST", "/api/projects", {"fixture": "tenant-bug"}, ck, tk)
    st, rules, _ = call("POST", "/api/projects/%s/policy" % p["id"], {"markdown": MD}, ck, tk)
    call("POST", "/api/projects/%s/activate" % p["id"], {"rule_ids": [x["id"] for x in rules]}, ck, tk)
    jobs += [(p["id"], ck, tk)] * N
lat, errs, lock = [], [], threading.Lock()
def worker(q):
    while True:
        with lock:
            if not q: return
            pid, ck, tk = q.pop()
        t = time.time(); st, d, _ = call("POST", "/api/projects/%s/audit" % pid, {}, ck, tk); dt = time.time() - t
        with lock:
            lat.append(dt)
            if st != 200: errs.append(st)
t0 = time.time(); ths = [threading.Thread(target=worker, args=(jobs,)) for _ in range(T)]
[t.start() for t in ths]; [t.join() for t in ths]; wall = time.time() - t0
lat.sort(); pc = lambda q: lat[min(len(lat) - 1, int(q * len(lat)))]
print(json.dumps({"audits": len(lat), "threads": T, "users": U, "wall_s": round(wall, 2), "throughput_per_s": round(len(lat) / wall, 2),
                  "p50_s": round(pc(.5), 2), "p95_s": round(pc(.95), 2), "max_s": round(lat[-1], 2), "errors": len(errs), "error_codes": sorted(set(errs)),
                  "peak_rss_mb": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024}))
