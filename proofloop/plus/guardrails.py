"""CP3 host side: run the rule pack in the sandbox, and the rule-by-rule bad/good self-test matrix."""
import os, tempfile, shutil
from . import common
from .guardscan import RULES, BLOCKED_RULES, mask

# Fake-looking but pattern-valid secrets are built at runtime so this source file itself holds no secret literal.
_FAKE_KEY = "sk-" + "A1b2C3d4E5f6G7h8I9j0"
_FAKE_AWS = "AKIA" + "ABCDEFGHIJKLMNOP"

CASES = {
 "G001": ({"app.py": 'OPENAI_API_KEY = "%s"\n' % _FAKE_KEY}, {"app.py": 'import os\nOPENAI_API_KEY = os.environ.get("OPENAI_API_KEY")\n'}),
 "G002": ({".env": "DATABASE_URL=postgres://u:realpassword@db/x\nSECRET=abcdef123456\n"}, {".env.example": "DATABASE_URL=\nSECRET=\n"}),
 "G003": ({"database.rules.json": '{"rules": {".read": true, ".write": true}}'}, {"database.rules.json": '{"rules": {".read": "auth != null", ".write": "auth != null"}}'}),
 "G004": ({"api.py": 'def get_invoice(invoice_id):\n    return db.query("select * from invoices where id = ?", invoice_id).fetchone()\n'},
          {"api.py": 'def get_invoice(invoice_id, current_user):\n    row = db.query("select * from invoices where id = ? and owner = ?", invoice_id, current_user.id).fetchone()\n    return row\n'}),
 "G005": ({"auth.py": 'def verify_otp(user, code):\n    return user.otp == code\n'},
          {"auth.py": 'def verify_otp(user, code):\n    if user.attempts >= 5:\n        raise PermissionError("locked")\n    user.attempts += 1\n    return user.otp == code\n'}),
 "G006": ({"auth.py": 'def send_otp(user):\n    otp = "123456"\n    return {"sent": True, "otp": otp}\n'}, {"auth.py": 'def send_otp(user):\n    otp = "123456"\n    sms(user.phone, otp)\n    return {"sent": True}\n'}),
 "G007": ({"srv.py": 'from http.server import BaseHTTPRequestHandler\nclass H(BaseHTTPRequestHandler):\n    def do_POST(self):\n        self.send_response(200)\n'},
          {"srv.py": 'from http.server import BaseHTTPRequestHandler\nclass H(BaseHTTPRequestHandler):\n    def do_POST(self):\n        if self.headers.get("X-CSRF") != "1":\n            self.send_response(403)\n            return\n        self.send_response(200)\n'}),
 "G008": ({"u.py": 'import hashlib\ndef store(password):\n    return hashlib.md5(password.encode()).hexdigest()\n'},
          {"u.py": 'import hashlib, os\ndef store(password):\n    return hashlib.scrypt(password.encode(), salt=os.urandom(16), n=16384, r=8, p=1)\n'}),
 "G009": ({"bot.py": 'import openai\nSYSTEM_PROMPT = "Be helpful."\ndef ask(user_input):\n    prompt = f"{SYSTEM_PROMPT}\\nUser: {user_input}"\n    return openai.chat(prompt)\n'},
          {"bot.py": 'import openai\nSYSTEM_PROMPT = "Be helpful."\ndef ask(user_input):\n    safe = sanitize(user_input)\n    prompt = f"{SYSTEM_PROMPT}\\n<user>{safe}</user>"\n    return openai.chat(prompt)\n'}),
 "G010": ({"run.py": 'import subprocess\ndef go(host):\n    return subprocess.run("ping " + host, shell=True)\n', "dl.py": 'def download(filename):\n    return open("/srv/files/" + filename).read()\n'},
          {"run.py": 'import subprocess\ndef go(host):\n    return subprocess.run(["ping", host])\n', "dl.py": 'import os\ndef download(filename):\n    p = os.path.realpath(os.path.join("/srv/files", filename))\n    if not p.startswith("/srv/files/"):\n        raise ValueError\n    with open(p) as f:\n        return f.read()\n'}),
 "G011": ({"requirements.txt": "requests==2.19.0\nflask==3.0.0\n"}, {"requirements.txt": "requests==2.32.0\nflask==3.0.0\n"}),
 "G012": ({"main.py": 'from flask import Flask\napp = Flask(__name__)\napp.run(debug=True)\n'}, {"main.py": 'from flask import Flask\napp = Flask(__name__)\napp.run(debug=False)\n'}),
 "G013": ({"c.py": 'import requests\nr = requests.get("https://x.io", verify=False)\n'}, {"c.py": 'import requests\nr = requests.get("https://x.io", timeout=5)\n'}),
}


def scan(work):
    nonce, r = common.run_sandboxed(work, os.path.join(common.PLUS_DIR, "guardscan.py"), args=("/work",), timeout=40)
    d = common.framed(nonce, "PL_GUARD", r.get("stdout_full", ""))
    if r["killed_reason"] or d is None: return {"status": "INCONCLUSIVE", "findings": []}
    fl = [{"file": a, "line": b, "rule": c, "sev": RULES[c][0], "msg": RULES[c][1], **({"preview": p} if p else {})} for a, b, c, p in d["findings"]]
    return {"status": "FOUND" if d["total"] else "CLEAN", "total": d["total"], "findings": fl}


def _mk(files):
    d = tempfile.mkdtemp(prefix="plus_g_")
    for rel, txt in files.items():
        p = os.path.join(d, rel); os.makedirs(os.path.dirname(p), exist_ok=True); open(p, "w").write(txt)
    return d


def selftest_matrix():
    """Rule-by-rule: bad example must be flagged by THAT rule, good example must not be. Rules that cannot be tested
    locally are listed as BLOCKED, never PASS."""
    rows = []
    for rule, (bad, good) in CASES.items():
        b, g = _mk(bad), _mk(good)
        try:
            rb = scan(b); rg = scan(g)
            bad_flagged = rb["status"] != "INCONCLUSIVE" and any(f["rule"] == rule for f in rb["findings"])
            good_clean = rg["status"] != "INCONCLUSIVE" and not any(f["rule"] == rule for f in rg["findings"])
            rows.append({"rule": rule, "title": RULES[rule][1], "bad_flagged": bad_flagged, "good_clean": good_clean, "status": "PASS" if bad_flagged and good_clean else "FAIL"})
        finally:
            shutil.rmtree(b, ignore_errors=True); shutil.rmtree(g, ignore_errors=True)
    for k, why in BLOCKED_RULES.items(): rows.append({"rule": k, "title": why, "bad_flagged": None, "good_clean": None, "status": "BLOCKED"})
    return rows
