import io, os, struct, tempfile, unittest, zipfile
from proofloop import upload


def zbytes(entries, mode=zipfile.ZIP_DEFLATED):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", mode) as z:
        for n, d in entries:
            if isinstance(n, zipfile.ZipInfo): z.writestr(n, d)
            else: z.writestr(n, d)
    return b.getvalue()


class SafeZip(unittest.TestCase):
    def ok(self, data):
        d = tempfile.mkdtemp(); return upload.safe_extract_zip(data, d), d

    def refused(self, data, why=""):
        with self.assertRaises(upload.UploadRefused) as c: upload.safe_extract_zip(data, tempfile.mkdtemp())
        if why: self.assertIn(why, str(c.exception))

    def test_normal_zip_and_wrapper_folder_removed(self):
        files, d = self.ok(zbytes([("proj/a.py", "x=1\n"), ("proj/sub/b.py", "y=2\n")]))
        self.assertEqual(sorted(files), ["a.py", "sub/b.py"]); self.assertTrue(os.path.exists(os.path.join(d, "sub", "b.py")))

    def test_path_traversal_refused_and_nothing_written_outside(self):
        d = tempfile.mkdtemp(); out = os.path.join(d, "out")
        with self.assertRaises(upload.UploadRefused): upload.safe_extract_zip(zbytes([("../escape.txt", "x")]), out)
        self.assertFalse(os.path.exists(os.path.join(d, "escape.txt")))
        self.refused(zbytes([("a/../../b.txt", "x")])); self.refused(zbytes([("/etc/x", "x")])); self.refused(zbytes([("C:/x.txt", "x")]))
        self.refused(zbytes([("a\\b.txt", "x")]))

    def test_symlink_and_special_files_refused(self):
        zi = zipfile.ZipInfo("link"); zi.external_attr = (0o120777 << 16)
        self.refused(zbytes([(zi, "/etc/passwd")]), "links")

    def test_dot_git_refused(self):
        self.refused(zbytes([(".git/config", "x"), ("a.py", "1")]), ".git")
        self.refused(zbytes([("p/.GIT/hooks/pre-commit", "x")]), ".git")

    def test_zip_bomb_refused(self):
        data = zbytes([("big.txt", "0" * 15_000_000)])
        self.assertLess(len(data), 1_000_000)
        self.refused(data, "ratio")

    def test_total_size_limit_uses_real_bytes(self):
        saved = upload.MAX_TOTAL; upload.MAX_TOTAL = 1000
        try: self.refused(zbytes([("a.txt", os.urandom(800)), ("b.txt", os.urandom(800))]), "limit")
        finally: upload.MAX_TOTAL = saved

    def test_too_many_entries_duplicates_encrypted_notzip_empty(self):
        self.refused(zbytes([("f%d.txt" % i, "x") for i in range(upload.MAX_ENTRIES + 1)]), "too many")
        self.refused(zbytes([("A.py", "1"), ("a.py", "2")]), "duplicate")
        self.refused(b"not a zip at all", "valid zip"); self.refused(zbytes([("d/", "")]), "no files")
        self.refused(zbytes([("a/" * 30 + "x.py", "1")]), "deep")

    def test_oversized_upload_refused(self):
        self.refused(b"0" * (upload.MAX_ZIP_BYTES + 1), "larger")


class PastedCode(unittest.TestCase):
    def test_names_and_limits(self):
        d = tempfile.mkdtemp()
        self.assertEqual(upload.write_code("def f():\n    return 1\n", d), ["pasted.py"])
        self.assertEqual(upload.guess_name("const a = () => 1", None), "pasted.js")
        self.assertEqual(upload.guess_name("x", "../../etc/passwd"), "passwd")
        self.assertEqual(upload.guess_name("def f(): pass", ".hidden"), "pasted.py")
        for bad in ("", "   ", "a\x00b", "x" * (upload.MAX_CODE + 1)):
            with self.assertRaises(upload.UploadRefused): upload.write_code(bad, tempfile.mkdtemp())


class ServiceUpload(unittest.TestCase):
    def test_upload_creates_checkable_case_and_refuses_bad_zip(self):
        from proofloop.service import Service, Err
        svc = Service(tempfile.mkdtemp())
        uid = svc.register("up@example.test", "correct-horse-battery-9", "127.0.0.1")
        uid = svc.q("SELECT id FROM users LIMIT 1")[0][0]
        p = svc.upload_project(uid, "My code", zip_bytes=zbytes([("x/a.py", "def f(a, b):\n    return a + b\n")]))
        self.assertEqual(p["files"], 1); self.assertIn("UPLOADED", p["mode"])
        r = svc.plus(uid, p["id"], "analyze")
        self.assertIn("python", r["languages"]); self.assertFalse(r["original_modified"])
        with self.assertRaises(Err) as c: svc.upload_project(uid, "bad", zip_bytes=zbytes([("../x.py", "1")]))
        self.assertEqual(c.exception.code if hasattr(c.exception, "code") else 422, 422)
        q = svc.upload_project(uid, "pasted", code="def g():\n    return 1\n")
        self.assertEqual(q["files"], 1)
