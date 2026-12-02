"""Safe intake of a user's zip or pasted code. Nothing from the archive is trusted: names, sizes, types and ratios are all
checked, and real sizes are counted while extracting (the sizes written in the zip header are not believed).
Defensive limits only. Extracted files are plain data in a fresh folder: nothing is executed here."""
import io, os, re, stat, zipfile, posixpath

MAX_ZIP_BYTES = 20 * 1024 * 1024          # compressed upload
MAX_ENTRIES = 3000
MAX_TOTAL = 100 * 1024 * 1024             # real uncompressed bytes
MAX_ONE = 20 * 1024 * 1024
MAX_RATIO = 100                           # per entry and overall; zip bombs are far above this
MAX_DEPTH = 20
MAX_NAME = 200
MAX_CODE = 190_000


class UploadRefused(Exception):
    pass


def _clean(name):
    if "\x00" in name or "\\" in name or "\n" in name: raise UploadRefused("unsafe file name")
    if name.startswith("/") or re.match(r"^[A-Za-z]:", name): raise UploadRefused("absolute path in zip: %s" % name[:60])
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if ".." in parts: raise UploadRefused("path traversal in zip: %s" % name[:60])
    if any(p.lower() == ".git" for p in parts): raise UploadRefused(".git folder inside the zip is not accepted")
    if len(parts) > MAX_DEPTH or len(name) > MAX_NAME: raise UploadRefused("path too deep or too long: %s" % name[:60])
    return "/".join(parts)


def safe_extract_zip(data, dest):
    """Returns the list of relative file names written. Raises UploadRefused on anything unsafe."""
    if len(data) > MAX_ZIP_BYTES: raise UploadRefused("zip is larger than %d MB" % (MAX_ZIP_BYTES >> 20))
    try: z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile: raise UploadRefused("this is not a valid zip file")
    infos = z.infolist()
    if len(infos) > MAX_ENTRIES: raise UploadRefused("too many files in the zip (%d, limit %d)" % (len(infos), MAX_ENTRIES))
    seen, plan = set(), []
    for zi in infos:
        if zi.flag_bits & 0x1: raise UploadRefused("encrypted zips are not accepted")
        mode = (zi.external_attr >> 16) & 0xFFFF
        if mode and (stat.S_ISLNK(mode) or stat.S_ISCHR(mode) or stat.S_ISBLK(mode) or stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode)):
            raise UploadRefused("links and special files are not accepted: %s" % zi.filename[:60])
        name = _clean(zi.filename)
        if zi.is_dir() or not name: continue
        if name.lower() in seen: raise UploadRefused("duplicate file name in zip: %s" % name[:60])
        seen.add(name.lower())
        if zi.file_size > MAX_ONE: raise UploadRefused("a file is larger than %d MB: %s" % (MAX_ONE >> 20, name[:60]))
        if zi.compress_size and zi.file_size / max(zi.compress_size, 1) > MAX_RATIO and zi.file_size > 1_000_000:
            raise UploadRefused("suspicious compression ratio (zip bomb?): %s" % name[:60])
        plan.append((zi, name))
    tops = {n.split("/")[0] for _, n in plan}
    strip = len(tops) == 1 and all("/" in n for _, n in plan)        # one wrapper folder: remove it
    total, written = 0, []
    os.makedirs(dest, exist_ok=True)
    root = os.path.realpath(dest)
    for zi, name in plan:
        rel = name.split("/", 1)[1] if strip else name
        target = os.path.realpath(os.path.join(root, rel))
        if not target.startswith(root + os.sep): raise UploadRefused("path escapes the folder: %s" % name[:60])
        os.makedirs(os.path.dirname(target), exist_ok=True)
        n = 0
        with z.open(zi) as src, open(target, "wb") as out:
            while True:
                chunk = src.read(65536)
                if not chunk: break
                n += len(chunk); total += len(chunk)
                if n > MAX_ONE or total > MAX_TOTAL: raise UploadRefused("unpacked size is over the limit (%d MB total)" % (MAX_TOTAL >> 20))
                out.write(chunk)
        if zi.compress_size and n / max(zi.compress_size, 1) > MAX_RATIO and n > 1_000_000: raise UploadRefused("suspicious compression ratio (zip bomb?): %s" % name[:60])
        os.chmod(target, 0o644)
        written.append(rel)
    if not written: raise UploadRefused("the zip has no files")
    return written


EXT_BY_HINT = {"python": ".py", "javascript": ".js", "typescript": ".ts", "go": ".go", "java": ".java", "c": ".c", "rust": ".rs", "ruby": ".rb", "php": ".php"}


def guess_name(code, filename=None):
    if filename:
        f = posixpath.basename(filename.replace("\\", "/"))
        if re.fullmatch(r"[A-Za-z0-9_.\-]{1,80}", f) and not f.startswith(".") and ".." not in f: return f
    if re.search(r"^\s*(def |import |from \w+ import|class \w+)", code, re.M) and not re.search(r"[;{]\s*$", code, re.M): return "pasted.py"
    if re.search(r"^\s*package \w+", code, re.M) and "func " in code: return "pasted.go"
    if re.search(r"\b(const|let|var|function)\b|=>", code): return "pasted.js"
    return "pasted.py"


def write_code(code, dest, filename=None):
    if not isinstance(code, str) or not code.strip(): raise UploadRefused("nothing to check: the pasted code is empty")
    if len(code.encode()) > MAX_CODE: raise UploadRefused("pasted code is larger than %d KB: upload a zip instead" % (MAX_CODE >> 10))
    if "\x00" in code: raise UploadRefused("pasted text contains binary data")
    name = guess_name(code, filename)
    os.makedirs(dest, exist_ok=True)
    with open(os.path.join(dest, name), "w") as f: f.write(code)
    return [name]
