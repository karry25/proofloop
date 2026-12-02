"""CP15: labelled test set for the checkpoint checker. OWN set, written by ProofLoop's builder: not independent, small.
Each case = (markdown snippet, [gold status per checkpoint in order])."""
import os, tempfile
from . import spec

APP = '''def add(a, b):
    return a + b

def mul(a, b):
    return a + b

def half(n):
    if n < 0:
        raise ValueError("neg")
    return n / 2

def safe_div(a, b):
    if b == 0:
        return None
    return a / b

def clamp(x, lo, hi):
    return max(lo, min(x, hi))

def is_even(n):
    return n % 2 == 0

def shout(s):
    return s.upper() + "!"

def first(xs):
    return xs[0]

class Cart:
    def __init__(self):
        self.items = []
    def total(self):
        return sum(self.items)
'''
M, X, N, U = "MATCH", "MISMATCH", "NOT_FOUND", "UNVERIFIED"
CASES = [
 ("- `add(2, 3)` returns `5`", [M]), ("- `add(2, 3) == 5`", [M]), ("- add(2, 3) should return 5", [M]),
 ("- Calling `add` with 2 and 3 gives 5", [M]), ("- `add(2,3)` \u2192 `5`", [M]), ("- `add(2, 3)` yields `6`", [X]),
 ("- When given 2 and 3, `mul` returns 6", [X]), ("- mul(2, 3) = 6", [X]),
 ("- `half(-1)` raises `ValueError`", [M]), ("- `half(-1)` must throw ValueError", [M]),
 ("- `safe_div(1, 0)` raises `ZeroDivisionError`", [X]), ("- `clamp(5, 0, 3)` returns `3`", [M]),
 ("- `is_even(4)` is `True`", [M]), ("- `is_even(3)` returns `True`", [X]),
 ("- `shout('hi')` returns `'HI!'`", [M]), ("- shout('hi') should be 'HI!'", [M]), ("- `first([])` raises `IndexError`", [M]),
 ("- The function `export_csv` exists", [N]), ("- Provides `send_email()`", [N]), ("- Implements a `Cart` class", [M]), ("- `add` is implemented", [M]),
 ("- The app emails a monthly invoice", [N]), ("- Supports exporting reports to PDF", [N]),
 ("- Clamps a value between a low and a high bound", [U]), ("- Totals the items in the cart", [U]),
 ("- `clamp`\n  - `clamp(5, 0, 3)` returns `3`\n  - `clamp(-1, 0, 3)` returns `0`", [M, M]),
 ("- `mul`\n  - (2, 3) returns 6\n  - (0, 5) returns 0", [X, X]),
 ("1. Math\n   1. `add(1, 1)` returns `2`\n   2. `mul(2, 5)` returns `10`", [M, X]),
 ("- [x] `is_even(2)` returns `True`\n- [ ] `is_even(2)` returns `False`", [M, X]),
 ("```python\nassert add(2, 3) == 5\nassert mul(2, 3) == 6\n```", [M, X]),
 ("| call | expected |\n|---|---|\n| `half(4)` | `2.0` |\n| `add(1, 2)` | `4` |", [M, X]),
 ("## CP1\n- Must have `export_csv()`\n- Must have `half()`", [N, M]),
 ("* `shout` upper-cases and adds an exclamation mark: `shout('a')` gives `'A!'`", [M]),
 ("- `clamp(9, 0, 3)` returns 3 (upper bound)", [M]),
 ("- `half(10)` returns `5`", [M]), ("- `half(3)` returns `1`", [X]),
 ("- `first([7, 8])` returns `7`", [M]),
 ("- `add` with 2 and 3 returns 6", [X]),
]

HELDOUT = [   # written AFTER the parser was tuned on CASES; run once, not tuned on
 ("- Given 10, `half` returns 5", [M]), ("- `is_even(7)` should be `False`", [M]), ("- `clamp(-5, 0, 3)` gives `0`", [M]),
 ("- `shout('')` returns `'!'`", [M]), ("- `shout('ab')` returns `'ab!'`", [X]), ("- `half(-3)` should raise `ValueError`", [M]),
 ("- `first([])` returns `None`", [X]), ("- `Cart` class is implemented", [M]), ("- `checkout()` exists", [N]),
 ("- The system notifies users by SMS", [N]), ("- Rounds prices to two decimals", [N]),
 ("- Safe division\n  - `safe_div(6, 3)` returns `2.0`\n  - `safe_div(1, 0)` returns `None`", [M, M]),
 ("1. Parsing\n   - `mul(3, 3)` returns `9`", [X]), ("- [x] `add(-1, 1)` returns `0`", [M]),
 ("```\nassert is_even(10)\nassert half(9) == 4\n```", [M, X]),
 ("| `add(5, 5)` | `10` |\n| `half(2)` | `1.0` |", [M, M]),
 ("- Is fast and user friendly", [U]), ("- `add(1, 1)` and `mul(1, 1)` both work", [U]),
 ("- Evaluates `clamp(1, 2, 3)` as `2`", [M]), ("- calling `safe_div` with 1 and 0 raises `ZeroDivisionError`", [X]),
]

GUIDE = "- `add(1, 1)` returns `2`\n- `mul(2, 2)` returns `5`\n- [self](guide.md)\n"
LINKS = [   # links, nested md files, header-aware tables. Written for CP16; own set.
 ("- See [add](app.py#add)", [M]), ("- See [export](app.py#export_csv)", [N]), ("- [spec](https://example.com/spec)", [U]),
 ("- [missing](nope.py)", [N]), ("- [outside](../../etc/hosts)", [U]), ("- Docs in [guide](docs/guide.md)", [M, M, X, M]),
 ("| function | input | expected |\n|---|---|---|\n| add | 1, 2 | 3 |\n| mul | 2, 2 | 9 |", [M, X]),
 ("| function | input | raises |\n|---|---|---|\n| half | -1 | ValueError |\n| half | 1 | ValueError |", [M, X]),
 ("- [add](app.py#add) with 2 and 3 returns 5", [M]),
]

def measure(fix=False, cases=None, files=None):
    cases = cases or CASES
    rows, tot, ok, wrong, abst = [], 0, 0, 0, 0
    d = tempfile.mkdtemp(); open(os.path.join(d, "app.py"), "w").write(APP)
    for rel, txt in (files or {}).items():
        os.makedirs(os.path.dirname(os.path.join(d, rel)), exist_ok=True); open(os.path.join(d, rel), "w").write(txt)
    by = {}
    for md, gold in cases:
        r = spec.check_and_fix(d, md, fix=fix)
        got = [x["before"] for x in r["rows"]]
        for i, g in enumerate(gold):
            tot += 1
            s = got[i] if i < len(got) else "MISSED"
            hit = s == g
            ok += hit
            if not hit:
                if s in ("UNVERIFIED", "MISSED"): abst += 1
                else: wrong += 1
            b = by.setdefault(g, [0, 0]); b[1] += 1; b[0] += hit
            if not hit: rows.append((md.replace("\n", " / ")[:70], g, s))
        if len(got) > len(gold): wrong += len(got) - len(gold); rows.append((md[:70], "extra checkpoints", len(got) - len(gold)))
    return dict(total=tot, correct=ok, wrong_verdict=wrong, abstained_or_missed=abst, by_gold={k: "%d/%d" % tuple(v) for k, v in by.items()}, misses=rows)

if __name__ == "__main__":
    import json; r = measure(); print(json.dumps({k: v for k, v in r.items() if k != "misses"}, indent=1))
    for m in r["misses"]: print(" ", m)
