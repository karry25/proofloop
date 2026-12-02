"""CP12 drill: declared dependencies are installed from a LOCAL wheel directory (offline, wheels only) and mounted read-only;
missing ones fall back to labelled stand-ins."""
import os, shutil, tempfile, unittest, zipfile, hashlib, base64
from proofloop.plus import common, deps, evalgen, mutate


def _wheel(dirpath, name, version, files):
    rec = []
    fn = os.path.join(dirpath, "%s-%s-py3-none-any.whl" % (name, version))
    di = "%s-%s.dist-info" % (name, version)
    allf = dict(files)
    allf[di + "/METADATA"] = "Metadata-Version: 2.1\nName: %s\nVersion: %s\n" % (name, version)
    allf[di + "/WHEEL"] = "Wheel-Version: 1.0\nGenerator: drill\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
    with zipfile.ZipFile(fn, "w") as z:
        for k, v in allf.items():
            z.writestr(k, v)
            d = base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()
            rec.append("%s,sha256=%s,%d" % (k, d, len(v.encode())))
        z.writestr(di + "/RECORD", "\n".join(rec + [di + "/RECORD,,"]) + "\n")
    return fn


PROJ = {
    "requirements.txt": "pl_demo_dep>=1.0\n# comment\ngit+https://example.invalid/x.git\n-r other.txt\nnot_in_wheels==2.0\n",
    "app/__init__.py": "",
    "app/calc.py": "import pl_demo_dep\n\ndef triple_plus(x):\n    if x < 0:\n        return 0\n    return pl_demo_dep.double(x) + x\n",
}


class Deps(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="cp12_")
        self.w = os.path.join(self.t, "wheels"); os.makedirs(self.w)
        _wheel(self.w, "pl_demo_dep", "1.0", {"pl_demo_dep/__init__.py": "def double(x):\n    return x * 2\n"})
        self.p = os.path.join(self.t, "proj")
        for rel, txt in PROJ.items():
            q = os.path.join(self.p, rel); os.makedirs(os.path.dirname(q), exist_ok=True); open(q, "w").write(txt)

    def tearDown(self): shutil.rmtree(self.t, ignore_errors=True)

    def test_parse_rejects_urls_and_options(self):
        pl = deps.parse(self.p)
        self.assertEqual(pl["requirements"], ["pl_demo_dep>=1.0", "not_in_wheels==2.0"])
        self.assertEqual(len(pl["rejected"]), 2)          # git+url and -r line are listed, never followed

    def test_offline_install_and_real_run(self):
        w, _ = common.copy_project(self.p)
        di = deps.install(w, self.w)
        self.assertEqual(di["installed"], ["pl_demo_dep>=1.0"]); self.assertEqual(di["failed"], ["not_in_wheels==2.0"])
        common.DEPS[os.path.abspath(w)] = di["dir"]
        m = evalgen.generate(w, [])
        self.assertNotIn("pl_demo_dep", " ".join(m["blocked"]))                   # real package, no stand-in
        self.assertEqual(evalgen.run(w)["status"], "PASS")
        killed = 0
        for rel, idx, _ in mutate.mutants(w, 8):
            if not rel.startswith("app/"): continue
            sc, _ = common.copy_project(w)
            try: mutate.apply(sc, rel, idx); killed += evalgen.run(sc)["status"] == "FAIL"
            finally: shutil.rmtree(sc, ignore_errors=True)
        self.assertGreaterEqual(killed, 2)
        shutil.rmtree(di["dir"], ignore_errors=True)

    def test_without_wheels_falls_back_to_labelled_stand_in(self):
        w, _ = common.copy_project(self.p)
        di = deps.install(w, None)
        self.assertEqual(di["installed"], []); self.assertIn("pl_demo_dep>=1.0", di["failed"])
        m = evalgen.generate(w, [])
        self.assertIn("pl_demo_dep", " ".join(m["blocked"]))                      # reported as not really tested
        shutil.rmtree(di["dir"], ignore_errors=True)

    def test_no_setup_py_is_ever_run(self):
        sd = os.path.join(self.w, "evil-1.0.tar.gz")
        open(sd, "w").write("not a wheel")
        w, _ = common.copy_project(self.p)
        open(os.path.join(w, "requirements.txt"), "w").write("evil==1.0\n")
        di = deps.install(w, self.w)
        self.assertEqual(di["installed"], []); shutil.rmtree(di["dir"], ignore_errors=True)


if __name__ == "__main__": unittest.main()
