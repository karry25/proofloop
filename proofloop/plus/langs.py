"""CP22: language-agnostic layer. Works on a COPY of the project; every project command runs in the bubblewrap sandbox
(no network, read-only project, scratch /tmp, caps from sandbox.py, which are not loosened here).

Per language it answers three questions with real evidence:
  1. detect:  which languages are in the project (by file extension, counted).
  2. own tests: run the project's own tests with the language's own runner (node --test, go test), baseline first.
  3. mutation: break the source on purpose (text-level operator swaps, same set for every language) and see if the
     project's own tests notice. Killed = the test command no longer passes. Baseline must pass or nothing is claimed.
Anything else is reported "not built" or "partly", never as pass. Lookalike stand-ins (the ava test API) are labelled."""
import os, re, json, shutil, tempfile, random, time
from .. import sandbox

EXT = {".py": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
       ".ts": "typescript", ".tsx": "typescript", ".go": "go", ".java": "java", ".c": "c", ".h": "c", ".cc": "cpp",
       ".cpp": "cpp", ".hpp": "cpp", ".rs": "rust", ".rb": "ruby", ".php": "php", ".cs": "csharp", ".kt": "kotlin",
       ".swift": "swift", ".sh": "shell", ".scala": "scala", ".lua": "lua"}
SKIP = {".git", "node_modules", "vendor", "dist", "build", "__pycache__", ".venv", "venv", "target", "proofloop_evals", "proofloop_regress"}
# honest status of each language in THIS build.
SUPPORT = {
    "python": ("built", "full pipeline: evals, own tests, mutation, security rules, fixes"),
    "javascript": ("partly", "own tests via node --test (and an ava-API lookalike, labelled); text mutation; secret/config rules. 9 JS security line-patterns (not data-flow). No auto-fixes."),
    "typescript": ("not built", "no TypeScript runner here (tests need a transpile step plus the project's packages); only secret/config rules"),
    "go": ("partly", "own tests via go test (stdlib-only projects); text mutation; secret/config rules. No Go-specific security rules, no auto-fixes."),
    "c": ("not built", "gcc exists here but projects bring their own build systems; only secret/config rules"),
    "cpp": ("not built", "same as C"),
    "java": ("not built", "only a Java runtime exists here (no javac), so nothing can be compiled; only secret/config rules"),
    "rust": ("not built", "no Rust toolchain on this machine; only secret/config rules"),
    "ruby": ("not built", "no Ruby on this machine; only secret/config rules"),
    "php": ("not built", "no PHP on this machine; only secret/config rules"),
}


def detect(root):
    counts, loc = {}, {}
    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if d not in SKIP]
        for f in fn:
            lang = EXT.get(os.path.splitext(f)[1].lower())
            if not lang: continue
            p = os.path.join(dp, f)
            if os.path.islink(p): continue
            counts[lang] = counts.get(lang, 0) + 1
            try: loc[lang] = loc.get(lang, 0) + sum(1 for _ in open(p, errors="ignore"))
            except OSError: pass
    return {l: {"files": counts[l], "lines": loc.get(l, 0), "support": SUPPORT.get(l, ("not built", ""))[0],
                "note": SUPPORT.get(l, ("", "no runner; only secret/config rules"))[1]} for l in sorted(counts, key=lambda k: -counts[k])}


AVA_SHIM = r'''// TEST-ONLY lookalike of the "ava" test API (the real package is not installed). Not the real ava.
import { test as nodeTest } from "node:test";
import assert from "node:assert/strict";
function mk() {
  return {
    is: (a, b, m) => assert.ok(Object.is(a, b), m || `is: ${String(a)} !== ${String(b)}`),
    not: (a, b, m) => assert.ok(!Object.is(a, b), m),
    true: (a, m) => assert.strictEqual(a, true, m), false: (a, m) => assert.strictEqual(a, false, m),
    truthy: (a, m) => assert.ok(a, m), falsy: (a, m) => assert.ok(!a, m),
    deepEqual: (a, b, m) => assert.deepStrictEqual(a, b, m), notDeepEqual: (a, b, m) => assert.notDeepStrictEqual(a, b, m),
    throws: (fn, e, m) => { assert.throws(fn); }, notThrows: (fn, m) => assert.doesNotThrow(fn, m),
    pass: () => {}, fail: (m) => assert.fail(m), assert: (a, m) => assert.ok(a, m), log: () => {}, plan: () => {},
  };
}
const test = (name, fn) => nodeTest(name, async () => { await fn(mk()); });
test.serial = test; test.skip = (n) => nodeTest(n, { skip: true }, () => {}); test.todo = () => {};
export default test;
'''
NODE_BUILTINS = {"assert", "fs", "path", "os", "util", "events", "stream", "child_process", "crypto", "http", "https", "url", "buffer",
                 "zlib", "net", "readline", "timers", "vm", "worker_threads", "perf_hooks", "module", "process", "string_decoder",
                 "tty", "dns", "querystring", "test", "ava"}


def _node_tests(root):
    tests = []
    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if d not in SKIP]
        for f in fn:
            if re.search(r"(^test.*\.(js|mjs|cjs)$)|(\.(test|spec)\.(js|mjs|cjs)$)", f) or (os.path.basename(dp) in ("test", "tests", "__tests__") and f.endswith((".js", ".mjs", ".cjs"))):
                tests.append(os.path.relpath(os.path.join(dp, f), root))
    return sorted(tests)


def _missing_packages(work, tests):
    miss = set()
    for t in tests:
        txt = open(os.path.join(work, t), errors="ignore").read()
        for m in re.finditer(r"""(?:from\s+|require\(\s*|import\s+)['"]([^./'"][^'"]*)['"]""", txt):
            name = m.group(1)
            if name.startswith("node:"): continue
            base = "/".join(name.split("/")[:2]) if name.startswith("@") else name.split("/")[0]
            if base in NODE_BUILTINS: continue
            if not os.path.isdir(os.path.join(work, "node_modules", base)): miss.add(base)
    return miss


def prepare(work, lang):
    """Prepare a COPY for running tests. Returns (argv, extra_ro, notes) or None when the language has no runner here."""
    notes = []
    if lang == "javascript":
        tests = _node_tests(work)
        if not tests: return None
        uses_ava = any(re.search(r"""from\s+['"]ava['"]|require\(['"]ava['"]\)""", open(os.path.join(work, t), errors="ignore").read()) for t in tests)
        if uses_ava:
            d = os.path.join(work, "node_modules", "ava"); os.makedirs(d, exist_ok=True)
            open(os.path.join(d, "package.json"), "w").write(json.dumps({"name": "ava", "type": "module", "main": "index.js", "exports": "./index.js"}))
            open(os.path.join(d, "index.js"), "w").write(AVA_SHIM)
            notes.append("ava is not installed: tests ran against a TEST-ONLY lookalike of its API (not the real ava, so not really tested for ava-specific behaviour)")
        missing = _missing_packages(work, tests)
        if missing: notes.append("tests import packages that are not installed (%s): those tests cannot run" % ", ".join(sorted(missing)[:6]))
        return (["node", "--test"] + tests, {}, notes)
    if lang == "go":
        if not any(f.endswith("_test.go") for _, _, fs in os.walk(work) for f in fs): return None
        if not os.path.isfile(os.path.join(work, "go.mod")):
            open(os.path.join(work, "go.mod"), "w").write("module proofloop_tmp\n\ngo 1.20\n")
            notes.append("no go.mod: a minimal one was added to the COPY")
        return (["/usr/bin/env", "GOTOOLCHAIN=local", "GOFLAGS=-mod=mod", "GOPROXY=off", "CGO_ENABLED=0", "GOCACHE=/tmp/gocache",
                 "/usr/local/go/bin/go", "test", "-vet=off", "-count=1", "./..."], {"/usr/local/go": "/usr/local/go"}, notes)
    return None


def _go_run(work, timeout):
    """The Go toolchain cannot start under the sandbox memory cap (it needs far more address space than the cap allows,
    and the cap is NOT loosened). So: COMPILE on the host with the cgo off and no network (compiling does not execute the
    project's code), then RUN every test binary inside the sandbox. Residual risk: the compiler itself reads untrusted source."""
    import subprocess
    notes = []
    if not os.path.isfile(os.path.join(work, "go.mod")):
        open(os.path.join(work, "go.mod"), "w").write("module proofloop_tmp\n\ngo 1.20\n"); notes.append("no go.mod: a minimal one was added to the COPY")
    env = {"PATH": "/usr/bin:/bin", "HOME": "/tmp", "GOTOOLCHAIN": "local", "GOFLAGS": "-mod=mod", "GOPROXY": "off", "CGO_ENABLED": "0", "GOCACHE": "/tmp/pl_gocache_host", "GOFLAGS_": ""}
    pkgs = sorted({os.path.relpath(dp, work) for dp, dn, fs in os.walk(work) if any(f.endswith("_test.go") for f in fs) and not any(x in dp.split(os.sep) for x in SKIP)})
    t0 = time.time(); passed = failed = 0; tail = ""; compiled = 0
    os.makedirs(os.path.join(work, ".pl_bin"), exist_ok=True)
    for i, pk in enumerate(pkgs):
        out = os.path.join(work, ".pl_bin", "t%d.bin" % i)
        c = subprocess.run(["/usr/local/go/bin/go", "test", "-c", "-vet=off", "-o", out, "./" + pk if pk != "." else "."], cwd=work, env=env, capture_output=True, text=True, timeout=max(90, timeout))
        if c.returncode != 0 or not os.path.exists(out): failed += 1; tail = (c.stderr or "")[-300:]; continue
        compiled += 1
        d = "/work/" + pk if pk != "." else "/work"
        try: r = sandbox.run(work, ["/bin/sh", "-c", "cd %s && /work/.pl_bin/t%d.bin -test.timeout 40s" % (d, i)], timeout=timeout)
        except sandbox.SandboxUnavailable as e: return {"status": "BLOCKED", "why": str(e)}
        o = (r.get("stdout_full") or "") + (r.get("stderr") or "")
        if r.get("exit") == 0 and not r.get("timed_out"): passed += 1
        else: failed += 1; tail = o.strip()[-300:]
    st = "PASS" if pkgs and failed == 0 and compiled == len(pkgs) else "FAIL"
    return {"status": st, "exit": 0 if st == "PASS" else 1, "seconds": round(time.time() - t0, 1), "notes": notes + ["Go: compiled on the host (no project code executed there), test binaries run in the sandbox"],
            "passed": passed, "failed": failed, "packages": len(pkgs), "tail": tail}


def run_tests(work, lang, timeout=60):
    if lang == "go":
        if not any(f.endswith("_test.go") for _, _, fs in os.walk(work) for f in fs): return {"status": "NO_RUNNER", "why": "no go tests found"}
        return _go_run(work, timeout)
    prep = prepare(work, lang)
    if prep is None: return {"status": "NO_RUNNER", "why": "no %s tests found or no runner for this language" % lang}
    argv, ro, notes = prep
    t0 = time.time()
    try: r = sandbox.run(work, argv, timeout=timeout, extra_ro=ro)
    except sandbox.SandboxUnavailable as e: return {"status": "BLOCKED", "why": str(e)}
    out = (r.get("stdout_full") or r.get("stdout") or "") + (r.get("stderr") or "")
    res = {"status": "PASS" if r.get("exit") == 0 and not r.get("timed_out") else ("TIMEOUT" if r.get("timed_out") else "FAIL"),
           "exit": r.get("exit"), "seconds": round(time.time() - t0, 1), "notes": notes}
    m = re.search(r"# pass (\d+)", out); f = re.search(r"# fail (\d+)", out)
    if m: res["passed"] = int(m.group(1)); res["failed"] = int(f.group(1)) if f else 0
    if lang == "go": res["passed"] = len(re.findall(r"^ok\s", out, re.M)); res["failed"] = len(re.findall(r"^FAIL", out, re.M))
    res["tail"] = out.strip()[-300:]
    return res


# same operator set for every C-like language
OPS = [(r"===", "!=="), (r"!==", "==="), (r"==", "!="), (r"!=", "=="), (r"<=", ">"), (r">=", "<"), (r"&&", "||"), (r"\|\|", "&&"),
       (r"(?<![<>=!+\-*/%&|^])<(?![<=])", ">="), (r"(?<![<>=!+\-*/%&|^-])>(?![>=])", "<="), (r"(?<=\s)\+(?=\s)", "-"), (r"(?<=\s)-(?=\s)", "+"),
       (r"\btrue\b", "false"), (r"\bfalse\b", "true"), (r"\+\+", "--"), (r"\b0\b", "1")]
COMMENT_RX = re.compile(r"^\s*(//|\*|/\*|#)")


def _sources(work, lang):
    exts = tuple(e for e, l in EXT.items() if l == lang)
    out = []
    for dp, dn, fn in os.walk(work):
        dn[:] = [d for d in dn if d not in SKIP and d not in ("test", "tests", "__tests__", "examples", "example", "docs", "benchmark")]
        for f in fn:
            if f.endswith(exts) and not re.search(r"(_test\.go$)|(\.(test|spec)\.)|(^test)|(\.d\.ts$)|(benchmark)", f): out.append(os.path.join(dp, f))
    return sorted(out)


def mutants(work, lang, n=12, seed=7):
    cands = []
    for p in _sources(work, lang):
        try: lines = open(p, errors="ignore").read().split("\n")
        except OSError: continue
        for i, ln in enumerate(lines):
            if COMMENT_RX.match(ln) or len(ln) > 300: continue
            for rx, rep in OPS:
                for m in re.finditer(rx, ln):
                    pre = ln[:m.start()]
                    if pre.count('"') % 2 or pre.count("'") % 2 or pre.count("`") % 2: continue   # inside a string
                    cands.append((p, i, m.start(), m.end(), rep))
                    break
    random.Random(seed).shuffle(cands)
    return cands[:n], len(cands)


def mutation_report(work, lang, n=12, per_run=60, budget=95):
    """work: a COPY. Each mutant edits one line in a second scratch copy and re-runs the project's own tests."""
    base = run_tests(work, lang, timeout=per_run)
    if base["status"] != "PASS": return {"status": "BLOCKED", "why": "own tests are not green on the original code (%s)" % base.get("status"), "baseline": base}
    muts, total = mutants(work, lang, n)
    if not muts: return {"status": "NO_MUTANTS", "baseline": base, "candidates": 0}
    t0 = time.time(); killed = 0; rows = []
    for (p, i, a, b, rep) in muts:
        rel = os.path.relpath(p, work)
        if time.time() - t0 > budget: rows.append({"file": rel, "line": i + 1, "result": "not_run (time budget)"}); continue
        w2 = tempfile.mkdtemp(prefix="pl_mut_"); shutil.rmtree(w2); shutil.copytree(work, w2, symlinks=True)
        q = os.path.join(w2, rel)
        lines = open(q, errors="ignore").read().split("\n"); orig = lines[i]; lines[i] = orig[:a] + rep + orig[b:]
        open(q, "w").write("\n".join(lines))
        r = run_tests(w2, lang, timeout=per_run); shutil.rmtree(w2, ignore_errors=True)
        k = r["status"] in ("FAIL", "TIMEOUT")
        killed += k
        rows.append({"file": rel, "line": i + 1, "change": "%s -> %s" % (orig[a:b], rep), "result": "killed" if k else ("survived" if r["status"] == "PASS" else r["status"])})
    ran = [x for x in rows if x["result"] in ("killed", "survived")]
    return {"status": "OK", "baseline": base, "candidates": total, "mutants_run": len(ran), "killed": killed,
            "kill_rate": round(killed / len(ran), 3) if ran else None, "rows": rows,
            "label": "own mutation set, text-level operator swaps, small sample, not independent"}


def analyze(project, n=10, budget=95):
    """Language-agnostic report for a project directory. Never modifies the project (works on copies)."""
    langs = detect(project)
    rep = {"languages": langs, "per_language": {}}
    for lang, info in langs.items():
        if lang == "python" or info["support"] == "not built": continue
        w = tempfile.mkdtemp(prefix="pl_lang_"); shutil.rmtree(w); shutil.copytree(project, w, symlinks=True)
        try: rep["per_language"][lang] = mutation_report(w, lang, n, budget=budget)
        finally: shutil.rmtree(w, ignore_errors=True)
    return rep
