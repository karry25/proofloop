import os, tempfile, unittest
from proofloop.plus import secfix, reflib
SRC = """import subprocess, requests
API_KEY = 'abcd1234efgh5678'
def run(cmd):
    return subprocess.run('echo ' + cmd, shell=True)
def calc(s):
    return eval(s)
def get(u):
    return requests.get(u, verify=False)
def ask(client):
    return client.chat.completions.create(model='m', messages=[])
def load(b):
    import pickle
    return pickle.loads(b)
"""
class T(unittest.TestCase):
    def test_flow(self):
        d = tempfile.mkdtemp(); open(os.path.join(d, "app.py"), "w").write(SRC)
        r = secfix.fix_project(d); by = {i["rule"]: i for i in r["items"]}
        for k in ("RL-INJ-SHELL", "RL-INJ-EVAL", "RL-CRY-NOVERIFY", "RL-LLM-NOCAP", "RL-AUTH-HARDCODED", "RL-PROD-NOTIMEOUT"): self.assertEqual(by[k]["status"], "FIXED", k)
        self.assertEqual(by["RL-INT-PICKLE"]["status"], "OPEN")              # no safe automatic fix: honest
        self.assertEqual([x[2] for x in r["still_open"]], ["RL-INT-PICKLE"])
        new = open(os.path.join(r["work"], "app.py")).read()
        self.assertNotIn("abcd1234", new); self.assertNotIn("shell=True", new); self.assertIn("shlex.split", new); compile(new, "x", "exec")
        self.assertIn("abcd1234", open(os.path.join(d, "app.py")).read())   # original untouched
        self.assertTrue(r["original_unchanged"])
    def test_every_fix_changes_rule_count(self):
        for rid in ("RL-INJ-SHELL", "RL-INJ-EVAL", "RL-FS-MKTEMP", "RL-AUTH-HARDCODED", "RL-CFG-DEBUG", "RL-CRY-NOVERIFY", "RL-LLM-NOCAP", "RL-PROD-NOTIMEOUT"):
            rule = next(x for x in reflib.RULES if x["id"] == rid)
            new, note = secfix.fix_source(rid, rule["bad"]); self.assertIsNotNone(new, rid)
            self.assertFalse(reflib.check_source(new, [rule]), rid)
if __name__ == "__main__": unittest.main()
