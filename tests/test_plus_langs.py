import os, tempfile, unittest
from proofloop.plus import langs


def mk(files):
    d = tempfile.mkdtemp()
    for k, v in files.items():
        os.makedirs(os.path.dirname(os.path.join(d, k)), exist_ok=True); open(os.path.join(d, k), "w").write(v)
    return d


class Langs(unittest.TestCase):
    def test_detect_and_honest_support(self):
        d = mk({"a.js": "x", "b.go": "x", "c.rs": "x", "d.java": "x"})
        r = langs.detect(d)
        self.assertEqual(r["rust"]["support"], "not built"); self.assertEqual(r["java"]["support"], "not built")
        self.assertEqual(r["javascript"]["support"], "partly")

    def test_js_tests_and_mutation(self):
        d = mk({"index.js": "export const gt = (a, b) => a > b;\nexport const same = (a, b) => a === b;\n",
                "test.js": "import test from 'node:test'; import assert from 'node:assert/strict'; import {gt, same} from './index.js';\n"
                           "test('gt', () => { assert.equal(gt(2, 1), true); assert.equal(gt(1, 2), false); });\n"
                           "test('same', () => { assert.equal(same(1, 1), true); assert.equal(same(1, 2), false); });\n",
                "package.json": '{"type":"module"}'})
        r = langs.run_tests(d, "javascript")
        self.assertEqual(r["status"], "PASS", r)
        m = langs.mutation_report(d, "javascript", 4)
        self.assertEqual(m["status"], "OK"); self.assertGreaterEqual(m["killed"], 1)

    def test_broken_baseline_is_blocked_not_pass(self):
        d = mk({"index.js": "export const f = () => 1;\n",
                "test.js": "import test from 'node:test'; import assert from 'node:assert/strict'; import {f} from './index.js';\ntest('x', () => assert.equal(f(), 2));\n",
                "package.json": '{"type":"module"}'})
        self.assertEqual(langs.mutation_report(d, "javascript", 3)["status"], "BLOCKED")

    def test_go_tests_run_in_sandbox(self):
        d = mk({"go.mod": "module t\n\ngo 1.20\n", "a.go": "package t\nfunc Add(a, b int) int { return a + b }\nfunc Pos(a int) bool { return a > 0 }\n",
                "a_test.go": "package t\nimport \"testing\"\nfunc TestA(t *testing.T) { if Add(1, 2) != 3 { t.Fatal(\"x\") }; if !Pos(1) || Pos(-1) { t.Fatal(\"p\") } }\n"})
        r = langs.run_tests(d, "go"); self.assertEqual(r["status"], "PASS", r)
        m = langs.mutation_report(d, "go", 4); self.assertEqual(m["status"], "OK"); self.assertGreaterEqual(m["killed"], 1)

    def test_no_runner_is_not_a_pass(self):
        d = mk({"A.java": "class A {}"})
        self.assertEqual(langs.run_tests(d, "java")["status"], "NO_RUNNER")


class LangIsolation(unittest.TestCase):
    """Defensive regression checks: project tests in other languages cannot reach the network or the host environment."""
    def test_go_test_binary_has_no_network_and_no_host_env(self):
        os.environ["PL_HOST_SECRET_PROBE"] = "should-not-be-visible"
        d = mk({"go.mod": "module t\n\ngo 1.20\n", "a.go": "package t\n",
                "a_test.go": 'package t\nimport ("testing";"net";"os";"time")\nfunc TestIso(t *testing.T) {\n if os.Getenv("PL_HOST_SECRET_PROBE") != "" { t.Fatal("host env visible") }\n if c, err := net.DialTimeout("tcp", "1.1.1.1:80", 2*time.Second); err == nil { c.Close(); t.Fatal("network reachable") }\n}\n'})
        r = langs.run_tests(d, "go"); self.assertEqual(r["status"], "PASS", r)

    def test_node_test_has_no_network_and_no_host_env(self):
        os.environ["PL_HOST_SECRET_PROBE"] = "should-not-be-visible"
        d = mk({"package.json": '{"type":"module"}', "test.js": "import test from 'node:test'; import assert from 'node:assert/strict'; import net from 'node:net';\n"
                "test('iso', async () => { assert.equal(process.env.PL_HOST_SECRET_PROBE, undefined);\n"
                " const ok = await new Promise(res => { const s = net.connect({host:'1.1.1.1', port:80, timeout:2000}); s.on('connect', () => {s.destroy(); res(true)}); s.on('error', () => res(false)); s.on('timeout', () => {s.destroy(); res(false)}); });\n"
                " assert.equal(ok, false); });\n"})
        r = langs.run_tests(d, "javascript"); self.assertEqual(r["status"], "PASS", r)

    def test_source_copy_is_not_modified(self):
        d = mk({"index.js": "export const f = () => 1;\n", "test.js": "import test from 'node:test'; test('x', () => {});\n", "package.json": '{"type":"module"}'})
        import hashlib
        h = lambda: hashlib.md5(b"".join(open(os.path.join(dp, f), "rb").read() for dp, _, fs in sorted(os.walk(d)) for f in sorted(fs))).hexdigest()
        a = h(); langs.analyze(d, 3); self.assertEqual(a, h())


class BigFile(unittest.TestCase):
    def test_huge_source_file_does_not_hang_mutation_listing(self):
        import time
        from proofloop.plus import mutate
        d = mk({"big.py": "\n".join("def g%d(x):\n    return x + %d" % (i, i) for i in range(30000)) + "\n", "ok.py": "def f(a, b):\n    return a + b\n"})
        t = time.time(); m = mutate.mutants(d, cap=5)
        self.assertLess(time.time() - t, 40)
        self.assertIn("big.py", mutate.SKIPPED_BIG)
        self.assertTrue(all(r.startswith("ok.py") for r, _, _ in m))
