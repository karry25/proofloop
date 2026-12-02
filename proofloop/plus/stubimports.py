"""CP9: stand-ins for third-party packages that are NOT installed in the sandbox (no network, no pip).
Real modules always win: the finder sits LAST on sys.meta_path and only answers for a top-level name that nothing
else can provide. Code that needs the real package's behaviour is therefore only import-checked, not really tested,
and the names are reported in the scorecard. Used inside the sandbox only."""
import sys, importlib.abc, importlib.machinery, types, os

STUBBED = []


class _Meta(type):
    def __getattr__(cls, name):
        if name.startswith("__"): raise AttributeError(name)
        return _mk(name)
    def __iter__(cls): return iter(())


def _mk(name):
    return _Meta(name, (_Stub,), {})


class _Stub(metaclass=_Meta):
    def __init__(self, *a, **k): pass
    def __getattr__(self, name):
        if name.startswith("__"): raise AttributeError(name)
        return _mk(name)()
    def __call__(self, *a, **k):
        if len(a) == 1 and not k and callable(a[0]) and not isinstance(a[0], (_Stub, _Meta)): return a[0]   # decorator passthrough
        return _mk("result")()
    def __iter__(self): return iter(())
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def __bool__(self): return False
    def __repr__(self): return "<stub>"
    def __len__(self): return 0


class _Mod(types.ModuleType):
    __path__ = []
    def __getattr__(self, name):
        if name.startswith("__"): raise AttributeError(name)
        v = _mk(name); setattr(self, name, v); return v


LOOKALIKE_BM25 = """
import math
class BM25Okapi:
    # TEST-ONLY lookalike of rank_bm25.BM25Okapi (same formula, k1=1.5, b=0.75, epsilon=0.25). Not the real package.
    def __init__(self, corpus, k1=1.5, b=0.75, epsilon=0.25):
        self.k1, self.b, self.epsilon = k1, b, epsilon
        self.corpus_size = len(corpus); self.doc_len = [len(d) for d in corpus]
        self.avgdl = (sum(self.doc_len) / self.corpus_size) if corpus else 0
        self.doc_freqs = []; nd = {}
        for d in corpus:
            f = {}
            for w in d: f[w] = f.get(w, 0) + 1
            self.doc_freqs.append(f)
            for w in f: nd[w] = nd.get(w, 0) + 1
        self.idf = {}; neg = []; s = 0
        for w, fr in nd.items():
            i = math.log(self.corpus_size - fr + 0.5) - math.log(fr + 0.5)
            self.idf[w] = i; s += i
            if i < 0: neg.append(w)
        avg = s / len(self.idf) if self.idf else 0
        for w in neg: self.idf[w] = self.epsilon * avg
    def get_scores(self, query):
        import numpy as np
        score = np.zeros(self.corpus_size)
        dl = np.array(self.doc_len)
        for q in query:
            qf = np.array([d.get(q) or 0 for d in self.doc_freqs])
            score += (self.idf.get(q) or 0) * (qf * (self.k1 + 1) / (qf + self.k1 * (1 - self.b + self.b * dl / self.avgdl)))
        return score
    def get_top_n(self, query, documents, n=5):
        sc = self.get_scores(query)
        import numpy as np
        return [documents[i] for i in np.argsort(sc)[::-1][:n]]
"""
LOOKALIKES = {"rank_bm25": LOOKALIKE_BM25}


BUILD_GENERATED = {"_version", "_version_info", "_scm_version"}


class _Finder(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    def __init__(self, local_roots): self.local = set(local_roots)
    def find_spec(self, fullname, path=None, target=None):
        top = fullname.split(".")[0]
        if fullname.rsplit(".", 1)[-1] in BUILD_GENERATED and "." in fullname and top in self.local:
            return importlib.machinery.ModuleSpec(fullname, self, is_package=False)      # file the project's build step normally writes
        if top in self.local or top.startswith("_") or top in sys.stdlib_module_names: return None
        if "." in fullname and not any(x.split(" ")[0] == top for x in STUBBED): return None
        return importlib.machinery.ModuleSpec(fullname, self, is_package=True)
    def create_module(self, spec):
        top = spec.name.split(".")[0]
        if spec.name.rsplit(".", 1)[-1] in BUILD_GENERATED and top in self.local:
            n = "build-generated file %s (TEST-ONLY stand-in, version 0.0.0+proofloop, not really tested)" % spec.name
            if n not in STUBBED: STUBBED.append(n)
            m = types.ModuleType(spec.name)
            m.__version__ = m.version = "0.0.0+proofloop"; m.__version_tuple__ = m.version_tuple = (0, 0, 0)
            return m
        if top not in STUBBED: STUBBED.append(top + (" (TEST-ONLY LOOKALIKE, not the real package)" if top in LOOKALIKES else ""))
        return _Mod(spec.name)
    def exec_module(self, module):
        if module.__name__ in LOOKALIKES: exec(LOOKALIKES[module.__name__], module.__dict__)


def install(root="/work"):
    local = set()
    try:
        for f in os.listdir(root):
            local.add(f[:-3] if f.endswith(".py") else f)
        if os.path.isdir(os.path.join(root, "src")):
            for f in os.listdir(os.path.join(root, "src")): local.add(f[:-3] if f.endswith(".py") else f)
    except OSError: pass
    sys.meta_path.append(_Finder(local))
