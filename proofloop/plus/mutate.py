"""Mutation check: deliberately break the target (on copies) and see whether the evals notice.
Operators: flip comparison, flip arithmetic, shift int constant, negate if-condition, return None, swap and/or, drop a statement."""
import time, ast, os, shutil, copy, random
from . import common, evalgen

CMP = {ast.Lt: ast.GtE, ast.GtE: ast.Lt, ast.Gt: ast.LtE, ast.LtE: ast.Gt, ast.Eq: ast.NotEq, ast.NotEq: ast.Eq}
ARITH = {ast.Add: ast.Sub, ast.Sub: ast.Add, ast.Mult: ast.Add, ast.FloorDiv: ast.Mult}


class _Mut(ast.NodeTransformer):
    def __init__(self, target):
        self.target, self.i, self.done, self.desc = target, -1, False, ""

    def _hit(self, desc):
        self.i += 1
        if self.i == self.target: self.done, self.desc = True, desc; return True
        return False

    def visit_Compare(self, n):
        self.generic_visit(n)
        if type(n.ops[0]) in CMP and self._hit("flip comparison"): n.ops[0] = CMP[type(n.ops[0])]()
        return n

    def visit_BinOp(self, n):
        self.generic_visit(n)
        if type(n.op) in ARITH and self._hit("flip arithmetic"): n.op = ARITH[type(n.op)]()
        return n

    def visit_Constant(self, n):
        if type(n.value) is int and self._hit("shift constant"): return ast.copy_location(ast.Constant(n.value + 1), n)
        if type(n.value) is bool and self._hit("flip boolean"): return ast.copy_location(ast.Constant(not n.value), n)
        return n

    def visit_If(self, n):
        self.generic_visit(n)
        if self._hit("negate condition"): n.test = ast.copy_location(ast.UnaryOp(ast.Not(), n.test), n.test)
        return n

    def visit_Return(self, n):
        if n.value is not None and not (isinstance(n.value, ast.Constant) and n.value.value is None) and self._hit("return None"): n.value = ast.Constant(None)
        return n

    def visit_BoolOp(self, n):
        self.generic_visit(n)
        if self._hit("swap and/or"): n.op = ast.Or() if isinstance(n.op, ast.And) else ast.And()
        return n


def _targets(work):
    for dp, dn, fn in os.walk(work):
        dn[:] = sorted(d for d in dn if d not in common.SKIP_DIRS | {"tests", "test", evalgen.EVAL_DIR, evalgen.REG_DIR})
        for f in sorted(fn):
            if f.endswith(".py") and not f.startswith(("test_", "setup", "conftest")): yield os.path.join(dp, f)


MAX_SRC_BYTES = 300_000
ENUM_BUDGET_S = 25
SKIPPED_BIG = []      # files not mutated (too large or out of time budget): reported, never silently dropped


def mutants(work, cap=40, seed=7):
    """List of (relpath, index, description) for the deterministic sample of up to `cap` mutants."""
    allm = []
    SKIPPED_BIG.clear(); t0 = time.time()
    for p in _targets(work):
        if os.path.getsize(p) > MAX_SRC_BYTES or time.time() - t0 > ENUM_BUDGET_S:     # enumerating mutants copies the syntax tree once per candidate: big files would hang the run
            SKIPPED_BIG.append(os.path.relpath(p, work)); continue
        try: tree = ast.parse(open(p).read())
        except SyntaxError: continue
        i = 0
        while i < 400 and time.time() - t0 <= ENUM_BUDGET_S:
            m = _Mut(i); m.visit(copy.deepcopy(tree))
            if not m.done: break
            allm.append((os.path.relpath(p, work), i, m.desc)); i += 1
    random.Random(seed).shuffle(allm)
    return sorted(allm[:cap])


def apply(work, rel, idx):
    p = os.path.join(work, rel); tree = ast.parse(open(p).read()); m = _Mut(idx)
    new = m.visit(tree); ast.fix_missing_locations(new)
    open(p, "w").write(ast.unparse(new) + "\n")
    return m.desc


def check(work, cap=40):
    """Run the baseline evals against each mutant of a scratch copy. Killed = evals no longer green.
    Equivalent mutants (no behaviour change) count against us, so the kill rate is a floor, not a flattering number."""
    results = []
    base = evalgen.run(work)
    if base["status"] != "PASS": return {"status": "BLOCKED", "reason": "baseline evals are not green (%s)" % base["status"], "results": []}
    for rel, idx, desc in mutants(work, cap):
        scratch, _ = common.copy_project(work)
        try:
            d = apply(scratch, rel, idx)
            r = evalgen.run(scratch)
            results.append({"file": rel, "mutant": idx, "what": d, "killed": r["status"] == "FAIL", "status": r["status"]})
        finally:
            shutil.rmtree(scratch, ignore_errors=True)
    k = sum(1 for r in results if r["killed"])
    return {"status": "OK", "total": len(results), "killed": k, "kill_rate": (k / len(results)) if results else 0.0, "results": results,
            "not_mutated_files": list(SKIPPED_BIG), "sampling": "first 400 candidates per file, %d s enumeration budget, files over %d bytes skipped" % (ENUM_BUDGET_S, MAX_SRC_BYTES)}
