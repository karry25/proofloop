import os, tempfile, unittest
from proofloop import sandbox
from proofloop.plus import evalgen


class SrcLayout(unittest.TestCase):
    def test_src_layout_modules_are_probed_by_package_name(self):
        d = tempfile.mkdtemp()
        os.makedirs(d + "/src/mypkg")
        open(d + "/src/mypkg/__init__.py", "w").write("")
        open(d + "/src/mypkg/calc.py", "w").write("def add(a, b):\n    return a + b\n")
        m = evalgen.generate(d)
        bad = [b for b in m["blocked"] if "could not be imported" in b]
        self.assertEqual(bad, [], bad)
        self.assertGreaterEqual(m["counts"]["modules_importing"], 1)
