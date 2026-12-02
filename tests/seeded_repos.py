"""Five small seeded repos for CP1. A line ending in `# SEEDED` carries one real bug (ground truth). All other code is
clean, including near-miss patterns that must NOT be flagged (false-alarm traps)."""
REPOS = {
"inventory": {
"inv/stock.py": '''import json

def load(path):
    with open(path) as f:
        return json.load(f)

def add_item(item, bucket=[]):  # SEEDED
    bucket.append(item)
    return bucket

def average_price(items):
    if not items:
        return 0
    return sum(i["price"] for i in items) / len(items)

def ratio(a, b):
    return a / len(b)  # SEEDED

def find(items, name):
    for i in items:
        if i["name"] == name:
            return i
    return None

def check(x):
    if x == None:  # SEEDED
        return False
    return x is not None
''',
"inv/report.py": '''def render(rows):
    out = []
    for i in range(len(rows) + 1):
        out.append(rows[i])  # SEEDED
    return out

def tidy(rows):
    for r in rows:
        if not r:
            rows.remove(r)  # SEEDED
    return rows

def ok_loop(rows):
    for i in range(len(rows)):
        yield rows[i]
''',
},
"auth_service": {
"auth/login.py": '''import subprocess, sqlite3

def lookup(db, name):
    cur = db.cursor()
    cur.execute("SELECT * FROM users WHERE name = '%s'" % name)  # SEEDED
    return cur.fetchone()

def lookup_safe(db, name):
    cur = db.cursor()
    cur.execute("SELECT * FROM users WHERE name = ?", (name,))
    return cur.fetchone()

def ping(host):
    return subprocess.run("ping -c1 " + host, shell=True)  # SEEDED

def ping_safe(host):
    return subprocess.run(["ping", "-c1", host])

def calc(expr):
    return eval(expr)  # SEEDED

def const():
    return eval("1+1")

def parse(s):
    try:
        return int(s)
    except:  # SEEDED
        return 0
''',
"auth/session.py": '''def check(token, expected):
    assert (token, "token missing")  # SEEDED
    return token == expected

def name_is(n):
    return n is "admin"  # SEEDED

def is_flag(v):
    return v is True or v is None
''',
},
"data_tools": {
"dt/io.py": '''import yaml

def read_cfg(p):
    f = open(p)  # SEEDED
    data = f.read()
    return data

def read_ok(p):
    with open(p) as f:
        return f.read()

def read_closed(p):
    f = open(p)
    try:
        return f.read()
    finally:
        f.close()

def parse(txt):
    return yaml.load(txt)  # SEEDED

def parse_ok(txt):
    return yaml.safe_load(txt)

def swallow(fn):
    try:
        fn()
    except Exception:
        pass  # SEEDED
''',
"dt/stats.py": '''def mean(xs):
    return sum(xs) / len(xs)  # SEEDED

def mean_ok(xs):
    if len(xs) == 0:
        return 0.0
    return sum(xs) / len(xs)

def safe_div(a, b):
    try:
        return a / len(b)
    except ZeroDivisionError:
        return 0

def pct(a, b):
    return a * 100 / b

def clamp(x, lo, hi):
    return max(lo, min(x, hi))
''',
},
"web_helpers": {
"web/util.py": '''def slug(s):
    return s.lower().replace(" ", "-")

def pick(a, opts={}):  # SEEDED
    opts[a] = 1
    return opts

def early(x):
    if x:
        return 1
        print("never")  # SEEDED
    return 2

def same(a):
    return a == a  # SEEDED

def fine(a, b=None, c=()):
    return a, b, c
''',
"web/render.py": '''import sqlite3

def q(conn, uid):
    return conn.execute(f"SELECT * FROM t WHERE id = {uid}")  # SEEDED

def q2(conn, uid):
    return conn.execute("SELECT * FROM t WHERE id = ?", (uid,))

def q3(conn, uid):
    return conn.execute("SELECT * FROM t WHERE id = {}".format(uid))  # SEEDED

def title(s):
    return f"<h1>{s}</h1>"
''',
},
"queue_lib": {
"q/core.py": '''class Queue:
    def __init__(self, items=None):
        self.items = items or []

    def drain(self):
        for it in self.items:
            if it is None:
                self.items.remove(it)  # SEEDED
        return self.items

    def last(self):
        return self.items[-1] if self.items else None

    def stop(self):
        raise RuntimeError("stopped")
        self.items = []  # SEEDED

    def ratio(self, n):
        return n / 0  # SEEDED

    def avg(self, n):
        return n / 2

    def loop(self):
        for i in range(len(self.items)):
            yield self.items[i]
''',
"q/util.py": '''def dedupe(xs):
    seen = set()
    out = []
    for x in xs:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out

def first(xs, default=None):
    return xs[0] if xs else default

def log(path, msg):
    f = open(path, "a")  # SEEDED
    f.write(msg)
''',
},
}


def write_repo(name, dest):
    import os
    for rel, src in REPOS[name].items():
        p = os.path.join(dest, rel); os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "w").write(src)


def truth(name):
    t = set()
    for rel, src in REPOS[name].items():
        for n, line in enumerate(src.splitlines(), 1):
            if line.rstrip().endswith("# SEEDED"): t.add((rel, n))
    return t
