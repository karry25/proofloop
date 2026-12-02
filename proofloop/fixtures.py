"""Two self-owned synthetic fixture projects (spec section 14). Nothing here is copied vulnerable code.
Project contract supported by this MVP: a Python module `api.py` or `jobs.py` + unittest suite in tests/."""
import subprocess, tempfile, os

FIX1 = {
 "api.py": '''INVOICES = {"a": [{"id": 1, "amount": 120}], "b": [{"id": 2, "amount": 990}]}
USERS = {"alice": {"tenant": "a"}, "bob": {"tenant": "b"}}


def handle(request):
    user = USERS.get(request.get("user"))
    if not user:
        return {"status": 401}
    tenant_id = request.get("tenant_id")
    return {"status": 200, "invoices": INVOICES.get(tenant_id, [])}
''',
 "tests/__init__.py": "",
 "tests/test_api.py": '''import unittest
import api


class HappyPath(unittest.TestCase):
    def test_alice_reads_own(self):
        r = api.handle({"user": "alice", "tenant_id": "a"})
        self.assertEqual(r["status"], 200)
        self.assertEqual(r["invoices"][0]["id"], 1)

    def test_unknown_user(self):
        self.assertEqual(api.handle({"user": "eve"})["status"], 401)


if __name__ == "__main__":
    unittest.main()
''',
}

FIX2 = {
 "jobs.py": '''def run_action(job):
    if job.get("fail"):
        raise RuntimeError("external action failed")
    return "done"


def approve(job):
    job["status"] = "APPROVED"
    try:
        run_action(job)
    except Exception as exc:
        job["error"] = str(exc)
    return {"ok": True, "status": job["status"]}
''',
 "tests/__init__.py": "",
 "tests/test_jobs.py": '''import unittest
import jobs


class HappyPath(unittest.TestCase):
    def test_approve_ok(self):
        r = jobs.approve({"id": 1})
        self.assertTrue(r["ok"])


if __name__ == "__main__":
    unittest.main()
''',
}

_K = "sk-" + "Zy9Xw8Vu7Ts6Rq5Pn4Mo3Lk2"      # fake, built at runtime so no secret literal sits in this file
FIX3 = {
    "requirements.txt": "requests==2.19.0\nflask==3.0.0\n",
    ".env": "STRIPE_KEY=" + "live_" + "abcdef123456789\n",
    "shop/__init__.py": "",
    "shop/cart.py": 'import yaml\n\nSTRIPE_API_KEY = "%s"\n\n\ndef add_item(cart, item, extras=[]):\n    cart.append(item)\n    extras.append(item)\n    return cart\n\n\ndef total(items):\n    return sum(i["price"] * i["qty"] for i in items)\n\n\ndef normalize_email(e):\n    try:\n        return e.strip().lower()\n    except:\n        return None\n\n\ndef load_cfg(txt):\n    return yaml.load(txt)\n' % _K,
    "shop/auth.py": 'import hashlib\n\n\ndef send_otp(user):\n    otp = "482913"\n    return {"sent": True, "otp": otp}\n\n\ndef verify_otp(user, code):\n    return user.get("otp") == code\n\n\ndef make_digest(password):\n    return hashlib.md5(password.encode()).hexdigest()\n',
    "tests/__init__.py": "",
    "tests/test_cart.py": 'import unittest\nfrom shop import cart\n\n\nclass T(unittest.TestCase):\n    def test_total(self):\n        self.assertEqual(cart.total([{"price": 5, "qty": 2}]), 10)\n\n    def test_email(self):\n        self.assertEqual(cart.normalize_email(" A@B.com "), "a@b.com")\n',
}
FIXTURES = {"tenant-bug": FIX1, "approval-bug": FIX2, "insecure-shop": FIX3}


def _git(cwd, *a):
    return subprocess.run(["git", "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", *a],
                          cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def create_fixture_repo(name, dest):
    files = FIXTURES[name]
    os.makedirs(dest, exist_ok=True)
    _git(dest, "init", "-q", "-b", "main")
    for p, c in files.items():
        fp = os.path.join(dest, p)
        os.makedirs(os.path.dirname(fp), exist_ok=True)
        open(fp, "w").write(c)
    _git(dest, "add", "-A")
    _git(dest, "commit", "-q", "-m", "initial fixture")
    return _git(dest, "rev-parse", "HEAD")
