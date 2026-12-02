"""Backup / restore / verify for a ProofLoop data dir (stdlib only).
  python3 -m proofloop.ops backup  DATA_DIR OUT.tar.gz
  python3 -m proofloop.ops restore ARCHIVE.tar.gz NEW_DATA_DIR
  python3 -m proofloop.ops verify  DATA_DIR
The archive contains runner.key (signs evidence) and user data: store it like a secret (0600, encrypted disk/volume).
Backup uses SQLite's online backup API, so it is consistent while the server runs."""
import os, sys, io, json, time, sqlite3, tarfile, hashlib, shutil, tempfile


def _sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(65536), b""):
            h.update(b)
    return h.hexdigest()


def verify(data_dir):
    """Returns (ok, detail). Checks SQLite integrity + key present + tables readable."""
    db = os.path.join(data_dir, "proofloop.db")
    if not os.path.exists(db):
        return False, "no database"
    c = sqlite3.connect(db)
    try:
        r = c.execute("PRAGMA integrity_check").fetchone()[0]
        if r != "ok":
            return False, "integrity_check: %s" % r
        users = c.execute("SELECT count(*) FROM users").fetchone()[0]
    except sqlite3.DatabaseError as e:
        return False, "db error: %s" % e
    finally:
        c.close()
    if not os.path.exists(os.path.join(data_dir, "runner.key")):
        return False, "runner.key missing"
    return True, "ok users=%d" % users


def backup(data_dir, out):
    tmp = tempfile.mkdtemp()
    try:
        snap = os.path.join(tmp, "proofloop.db")
        src = sqlite3.connect(os.path.join(data_dir, "proofloop.db")); dst = sqlite3.connect(snap)
        src.backup(dst); dst.close(); src.close()
        files = {"proofloop.db": snap, "runner.key": os.path.join(data_dir, "runner.key")}
        repos = os.path.join(data_dir, "repos")
        manifest = {"created": int(time.time()), "files": {}}
        with tarfile.open(out, "w:gz") as t:
            for name, p in files.items():
                t.add(p, arcname=name); manifest["files"][name] = _sha(p)
            for root, _, fs in os.walk(repos):
                for f in fs:
                    p = os.path.join(root, f)
                    if os.path.islink(p):
                        continue
                    arc = os.path.relpath(p, data_dir)
                    t.add(p, arcname=arc); manifest["files"][arc] = _sha(p)
            data = json.dumps(manifest, sort_keys=True).encode()
            ti = tarfile.TarInfo("MANIFEST.json"); ti.size = len(data); t.addfile(ti, io.BytesIO(data))
        os.chmod(out, 0o600)
        return manifest
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def restore(archive, dest):
    """Safe extract: refuses absolute/.. paths, links, and any file whose hash differs from MANIFEST. Then verify()."""
    if os.path.exists(dest) and os.listdir(dest):
        raise SystemExit("destination not empty: refusing to overwrite")
    os.makedirs(dest, exist_ok=True)
    root = os.path.realpath(dest)
    with tarfile.open(archive, "r:gz") as t:
        members = t.getmembers()
        for m in members:
            tgt = os.path.realpath(os.path.join(root, m.name))
            if not (m.isreg() or m.isdir()) or m.name.startswith("/") or not (tgt == root or tgt.startswith(root + os.sep)):
                raise SystemExit("unsafe archive member refused: %r" % m.name)
        mf = [m for m in members if m.name == "MANIFEST.json"]
        if not mf:
            raise SystemExit("archive has no MANIFEST.json")
        manifest = json.loads(t.extractfile(mf[0]).read())
        for m in members:
            if m.name != "MANIFEST.json":
                t.extract(m, dest)           # members were validated above
    for name, h in manifest["files"].items():
        p = os.path.join(dest, name)
        if not os.path.exists(p) or _sha(p) != h:
            shutil.rmtree(dest, ignore_errors=True)
            raise SystemExit("hash mismatch for %s: archive corrupt or tampered; restore aborted" % name)
    os.chmod(os.path.join(dest, "runner.key"), 0o600)
    ok, why = verify(dest)
    if not ok:
        raise SystemExit("restored data failed verification: " + why)
    return manifest


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "backup":
        m = backup(sys.argv[2], sys.argv[3]); print("backup ok, %d files" % len(m["files"]))
    elif len(sys.argv) == 4 and sys.argv[1] == "restore":
        m = restore(sys.argv[2], sys.argv[3]); print("restore ok, verified (%d files)" % len(m["files"]))
    elif len(sys.argv) == 3 and sys.argv[1] == "verify":
        ok, why = verify(sys.argv[2]); print(why); sys.exit(0 if ok else 1)
    else:
        sys.exit(__doc__)
