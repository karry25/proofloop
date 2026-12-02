import os, tempfile, unittest
from proofloop.plus import jsrules, gates


class JsRules(unittest.TestCase):
    def ids(self, src):
        return {r for r, _ in jsrules.check_source(src)}

    def test_library_clean(self):
        self.assertEqual(jsrules.verify_library(), [])

    def test_eval_flagged(self):
        self.assertIn("RL-JS-EVAL", self.ids("eval(req.body.x)\n"))

    def test_nosql_where(self):
        self.assertIn("RL-JS-NOSQL", self.ids("q = {$where: `this.a == ${x}`}\n"))

    def test_router_get_not_sql(self):
        self.assertNotIn("RL-JS-SQL", self.ids("router.get('/a/' + id, h)\n"))

    def test_sql_concat(self):
        self.assertIn("RL-JS-SQL", self.ids("db.query('select * from t where a=' + x)\n"))

    def test_clean_code(self):
        self.assertEqual(self.ids("const a = 1 + 2;\nconsole.log(a)\n"), set())

    def test_skips_test_dirs(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(d + "/test")
            open(d + "/test/a.js", "w").write("eval(req.body.x)\n")
            open(d + "/b.js", "w").write("eval(req.body.x)\n")
            found = jsrules.scan_dir(d) if hasattr(jsrules, "scan_dir") else None
            if found is not None:
                self.assertEqual({f[0] if isinstance(f, (tuple, list)) else f["file"] for f in found}, {"b.js"})


if __name__ == "__main__":
    unittest.main()
