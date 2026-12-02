"""Signed evidence records. Only the trusted runner holds the key; the repair module never imports this file's signer."""
import hmac, hashlib, json, os, time


def _canon(d):
    return json.dumps({k: v for k, v in d.items() if k != "sig"}, sort_keys=True, separators=(",", ":"))


def load_key(data_dir):
    p = os.path.join(data_dir, "runner.key")
    if not os.path.exists(p):
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, os.urandom(32).hex().encode())
        os.close(fd)
    return open(p).read().strip().encode()


def sign(key, record):
    record = dict(record)
    record["ts"] = record.get("ts") or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    record["sig"] = hmac.new(key, _canon(record).encode(), hashlib.sha256).hexdigest()
    return record


def verify(key, record):
    good = hmac.new(key, _canon(record).encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(good, record.get("sig", ""))
