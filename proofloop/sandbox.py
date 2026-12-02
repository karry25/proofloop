"""Sandbox runner: bubblewrap, no network, read-only workspace, disk scratch /tmp with a size watchdog, rlimits,
wall-clock timeout, capped output, whole-process-group kill. Fails CLOSED: if bwrap is missing OR unusable
(e.g. user namespaces disabled), nothing runs. Residual risk: shared kernel (not a VM)."""
import subprocess, shutil, resource, os, sys, threading, tempfile, signal, time

MAX_OUT = 1_000_000          # bytes of stdout/stderr we will ever hold per stream
MAX_TOTAL = 8_000_000        # kill the run if a stream produces more than this
MAX_SCRATCH = 50 * 1024 * 1024
_SEM = threading.BoundedSemaphore(int(os.environ.get("PL_MAX_SANDBOXES", "2")))
_probe = {"ok": None, "why": ""}
BASE = ["bwrap", "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib64", "/lib64", "--proc", "/proc", "--dev", "/dev"]


class SandboxUnavailable(Exception):
    pass


def _limits():
    resource.setrlimit(resource.RLIMIT_CPU, (20, 20))
    resource.setrlimit(resource.RLIMIT_AS, (768 * 1024 * 1024, 768 * 1024 * 1024))
    _np = int(os.environ.get("PL_NPROC", "256")); resource.setrlimit(resource.RLIMIT_NPROC, (_np, _np))
    resource.setrlimit(resource.RLIMIT_FSIZE, (10 * 1024 * 1024, 10 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def available(refresh=False):
    """Real probe: bwrap must be present AND able to start an isolated namespace. Returns (ok, reason)."""
    if _probe["ok"] is not None and not refresh:
        return _probe["ok"], _probe["why"]
    if not shutil.which("bwrap"):
        _probe.update(ok=False, why="bwrap not installed")
    else:
        try:
            p = subprocess.run(BASE + ["--unshare-all", "--die-with-parent", "--", "/usr/bin/true"],
                               capture_output=True, text=True, timeout=10, env={"PATH": "/usr/bin:/bin"})
            _probe.update(ok=p.returncode == 0, why="" if p.returncode == 0 else "bwrap cannot create namespaces: " + p.stderr.strip()[:200])
        except Exception as e:
            _probe.update(ok=False, why="bwrap probe failed: %s" % type(e).__name__)
    return _probe["ok"], _probe["why"]


def versions():
    out = {"python": sys.version.split()[0]}
    try:
        out["bwrap"] = subprocess.run(["bwrap", "--version"], capture_output=True, text=True).stdout.strip()
    except Exception:
        out["bwrap"] = "missing"
    return out


def _dirsize(path):
    t = 0
    for dp, dn, fn in os.walk(path):
        for f in fn:
            try:
                t += os.lstat(os.path.join(dp, f)).st_size
            except OSError:
                pass
    return t


class _Reader(threading.Thread):
    def __init__(self, f):
        super().__init__(daemon=True)
        self.f, self.buf, self.total = f, bytearray(), 0

    def run(self):
        while True:
            c = self.f.read(65536)
            if not c:
                return
            self.total += len(c)
            if len(self.buf) < MAX_OUT:
                self.buf += c[:MAX_OUT - len(self.buf)]


_SLOTS = threading.BoundedSemaphore(int(os.environ.get("PL_MAX_SANDBOX", "6")))   # global cap on concurrent sandboxes (CPU/RAM protection)


def run(workdir, argv, timeout=30, extra_ro=None, stdin_data=None):
    if not _SLOTS.acquire(timeout=120):
        raise RuntimeError("sandbox queue timeout")
    try:
        return _run(workdir, argv, timeout, extra_ro, stdin_data)
    finally:
        _SLOTS.release()


def _become_subreaper():
    """Orphaned bwrap helpers would otherwise be re-parented to PID 1, which may never reap them (defunct processes
    pile up and exhaust namespaces). Become the subreaper so we can reap them ourselves."""
    try:
        import ctypes
        ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0)   # PR_SET_CHILD_SUBREAPER
    except Exception:
        pass


_ACTIVE = set()


def _reap_orphans():
    me = os.getpid()
    try:
        pids = [int(x) for x in os.listdir("/proc") if x.isdigit()]
    except OSError:
        return
    for pid in pids:
        try:
            with open("/proc/%d/stat" % pid) as f:
                rest = f.read().rsplit(")", 1)[1].split()
            if rest[0] == "Z" and int(rest[1]) == me and pid not in _ACTIVE:
                os.waitpid(pid, os.WNOHANG)   # only already-dead orphans: live Popen children are never zombies we still wait on
        except (OSError, IndexError, ValueError):
            pass


_become_subreaper()


def _run(workdir, argv, timeout=30, extra_ro=None, stdin_data=None):
    ok, why = available()
    if not ok:
        raise SandboxUnavailable("sandbox unavailable (%s) - refusing to run untrusted code unsandboxed" % why)
    scratch = tempfile.mkdtemp(prefix="pl_scratch_")
    cmd = BASE + ["--bind", scratch, "/tmp", "--ro-bind", workdir, "/work", "--chdir", "/work"]
    for host, guest in (extra_ro or {}).items():
        cmd += ["--ro-bind", host, guest]
    cmd += ["--unshare-all", "--die-with-parent", "--new-session", "--clearenv", "--setenv", "PATH", "/usr/bin:/bin",
            "--setenv", "HOME", "/tmp", "--setenv", "PYTHONDONTWRITEBYTECODE", "1", "--"] + argv
    with _SEM:
        p = subprocess.Popen(cmd, stdin=subprocess.PIPE if stdin_data is not None else subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, preexec_fn=_limits, start_new_session=True,
                             env={"PATH": "/usr/bin:/bin"})   # bwrap's own env is readable at /proc/1/environ: keep host secrets out of it
        _ACTIVE.add(p.pid)
        ro, re_ = _Reader(p.stdout), _Reader(p.stderr)
        ro.start(); re_.start()
        if stdin_data is not None:
            try:
                p.stdin.write(stdin_data.encode()); p.stdin.close()
            except OSError:
                pass
        reason, t0 = None, time.time()
        while p.poll() is None:
            if time.time() - t0 > timeout:
                reason = "timeout"
            elif max(ro.total, re_.total) > MAX_TOTAL:
                reason = "output_limit"
            elif _dirsize(scratch) > MAX_SCRATCH:
                reason = "disk_limit"
            if reason:
                break
            time.sleep(0.1)
        if reason:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except OSError:
                pass
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
        ro.join(2); re_.join(2)
        _ACTIVE.discard(p.pid)
        shutil.rmtree(scratch, ignore_errors=True)
        _reap_orphans()
    return {"cmd": argv, "exit": None if reason else p.returncode, "stdout_full": ro.buf.decode(errors="replace"), "stdout": ro.buf.decode(errors="replace")[-4000:],
            "stderr": re_.buf.decode(errors="replace")[-4000:], "timed_out": reason == "timeout", "killed_reason": reason}
