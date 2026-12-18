"""Stage 3 tests.

    python -m pytest tests/stage3            (or: python tests/stage3/test_stage3.py)

Snippets (tests/stage3/snippets): each runs through Stage 1, Stage 2 and Stage 3, and
every candidate register's invariant (intervals, known bits the intervals do not
imply, bit and register relations) must equal the one in its header, derived by hand
from the input domain. With unicorn, the run is repeated with a small fault
campaign: no fault-free run may be flagged by any probe. Among them: external calls
(unknown results; frames reachable through sp + r1 or a stored pointer are refused,
one that provably is not is accepted), GE flags changed by a callee, a stray store
that the next faulty run must not see, candidates inside IT blocks (observed after
the block), and a literal-pool load (refused). The other tests: the invariants on
hand-made terms against brute force over the whole domain, the interval arithmetic
and the value count against brute force, every probe template assembled and run in
Unicorn against its Python function, the Thumb-2 immediate rule against GNU as, the
symbolic P-code semantics against Unicorn, every domain check, sampled inputs
against the symbolic constraints, stratified samples, a solver 'unknown' at a branch,
the Unicorn properties the concrete runs rely on, fault injection in every IT slot
and into memory accesses against hand-computed results (natively and slot by slot,
with the registers recorded after the block), one step budget per whole run, the
refusal of fault models that do not apply, the campaign rates (only the output
decides), the refusal of unverified Stage-2 results, poly_tomsg O3 at 0x32 (the
invariants of the README, reduced campaigns) and decompose (Dilithium) at 0x6.
Needs z3-solver and arm-none-eabi binutils (Stage 2 assembles the s-forms, Stage 3
the probes); the concrete parts need unicorn.
"""
from __future__ import annotations

import importlib.util
import io
import json
import os
import random
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]

HAVE_Z3 = importlib.util.find_spec("z3") is not None
HAVE_UNICORN = importlib.util.find_spec("unicorn") is not None

from tests.runner import run_all                                  # noqa: E402
from tests.stage2.test_static import EXAMPLES, HAVE_BINUTILS, pipeline  # noqa: E402
from tests.stage3.cases import SNIPPETS, invariant_of, parse_invariant  # noqa: E402

DECOMPOSE = ROOT / "examples" / "decompose"
MASK = 0xFFFFFFFF

if HAVE_Z3:
    from fault_prop.stage3 import cli as cli3                     # noqa: E402
    from fault_prop.stage3.step1_load import Stage3Error, load_domain  # noqa: E402


def need(concrete: bool = False):
    if not HAVE_Z3:
        raise unittest.SkipTest("z3-solver not installed (pip install z3-solver)")
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    if concrete and not HAVE_UNICORN:
        raise unittest.SkipTest("unicorn not installed (pip install unicorn)")


def stage3(s2: dict, domain: dict | str, args: list[str]) -> tuple[int, str, dict, str]:
    """Stage-3 CLI in-process on a Stage-2 result. Returns exit code, report, JSON, stderr."""
    with tempfile.TemporaryDirectory() as tmp:
        p2, p3 = os.path.join(tmp, "s2.json"), os.path.join(tmp, "s3.json")
        json.dump(s2, open(p2, "w"))
        if isinstance(domain, dict):
            pd = os.path.join(tmp, "domain.json")
            json.dump(domain, open(pd, "w"))
        else:
            pd = domain
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = cli3.main([p2, "--domain", pd, "--json", p3] + args)
        d = json.load(open(p3)) if os.path.exists(p3) else {}
    return rc, out.getvalue(), d, err.getvalue()


def _invariants(d: dict) -> dict:
    return {(iv["point"], iv["reg"]): invariant_of(iv) for iv in d["invariants"]}


def _show(inv: dict) -> str:
    return "\n".join(f"  {a:#010x} {r} {v}" for (a, r), v in sorted(inv.items()))


def _check_campaigns(name: str, d: dict) -> None:
    assert d["ok"] and not d["golden_flagged"], f"{name}: a fault-free run was flagged"
    for c in d["campaigns"]:
        sm = c["summary"]
        assert not c["golden_outside"] and not c["golden_violated"], name
        assert sm["detected_not_activated"] == 0, f"{name}: detection without fault"
        assert sm["attempted"] == sm["injected"] == len(c["runs"]), name
        assert sm["tp"] + sm["fn"] == sm["faulty"], name
        assert sm["fp"] + sm["tn"] == sm["correct_output"], name
        for v in sm["per_probe"].values():
            assert v["tp"] + v["fn"] == sm["faulty"] and v["fp"] + v["tn"] == sm["correct_output"]
            assert v["tp"] <= sm["tp"] and v["fp"] <= sm["fp"], name


def _snippet_test(name, concrete):
    def t():
        need(concrete)
        s = SNIPPETS[name]
        rc2, rep2, s2, _ = pipeline(s.path, s.stage1)
        assert rc2 == 0, f"{name}: stage 2 failed\n{rep2}"
        args = list(s.stage3) + (["--inputs", "40"] if concrete and "--inputs" not in s.stage3
                                 else []) + ([] if concrete else ["--no-campaign"])
        rc, report, d, err = stage3(s2, s.domain, args)
        if s.error:
            assert rc == 2 and s.error in err, f"{name}: expected error {s.error!r}, got {rc} {err}"
            return
        if concrete and s.campaign_error:
            assert rc == 2 and s.campaign_error in err, \
                f"{name}: expected campaign error {s.campaign_error!r}, got {rc} {err}"
            return
        assert rc == 0, f"{name}: exit code {rc}\n{report}\n{err}"
        got = _invariants(d)
        assert got == s.invariants, f"{name}: invariants\n{_show(got)}\nexpected\n" \
            f"{_show(s.invariants)}"
        for text in s.expect:
            assert text in report, f"{name}: report lacks {text!r}"
        for expr in s.json:
            assert eval(expr, {}, {"d": d}), f"{name}: JSON check failed: {expr}"
        for p in d["probes"]:                  # benign values are values the probe can show
            assert set(p["benign"]) < set(p["possible"]), f"{name}: probe {p['id']}"
        if concrete:
            _check_campaigns(name, d)
            for expr in s.campaign:
                assert eval(expr, {}, {"d": d}), f"{name}: campaign check failed: {expr}"
    kind = "campaign" if concrete else "invariants"
    t.__name__ = f"test_{'concrete' if concrete else 'snippet'}_{name}"
    t.__doc__ = f"snippet {name} ({kind}): {SNIPPETS[name].desc}"
    return t


for _n in SNIPPETS:
    globals()[f"test_snippet_{_n}"] = _snippet_test(_n, False)
    if not SNIPPETS[_n].error:
        globals()[f"test_concrete_{_n}"] = _snippet_test(_n, True)


# ---------------------------------------------------------------------- invariants
def _toy_domain():
    return load_domain({"objects": {"a": {"size": 2, "align": 1, "elements": {
        "type": "int8", "range": [-20, 30]}}}, "memory": [["0x20000000", "0x2000ffff"]],
        "stack_bytes": 0}, (0x08000000, 0x08000100))


def test_invariants_against_brute_force():
    """Invariants of hand-made terms over two int8 elements in [-20, 30] (every input
    enumerated): the signed interval and the known bits equal the brute-force ones,
    and so does the unsigned interval when the signed one excludes 0 (else it holds
    every value); every bit relation and register relation holds for every value,
    the expected relations are found, and the interval arithmetic holds every value.
    Two passes of different terms are one union."""
    need()
    import z3
    from fault_prop.stage3.step2_symexec import OBSERVED, Observation, SymResult
    from fault_prop.stage3.step3_invariants import Intervals, Point, invariants, signed
    dom = _toy_domain()
    a0, a1 = dom.elems["a"]
    x, y = z3.SignExt(24, a0), z3.SignExt(24, a1)
    vals = [(p, q) for p in range(-20, 31) for q in range(-20, 31)]
    cases = [   # (name, [(r0 term, python r0) per pass], r1 term, python r1, relations)
        ("x * 5 + 3", [(x * 5 + 3, lambda p, q: p * 5 + 3)], y, lambda p, q: q, []),
        ("x * x - 3 * y", [(x * x - 3 * y, lambda p, q: p * p - 3 * q)], y, lambda p, q: q, []),
        ("(x << 4) | 7", [((x << 4) | 7, lambda p, q: (p << 4) | 7)], y, lambda p, q: q, []),
        ("(x & 12) + 16", [((x & 12) + 16, lambda p, q: (p & 12) + 16)], y, lambda p, q: q, []),
        ("LShR(x * 1000, 3)", [(z3.LShR(x * 1000, 3), lambda p, q: ((p * 1000) & MASK) >> 3)],
         y, lambda p, q: q, []),
        ("(y << 2) + 7", [((y << 2) + 7, lambda p, q: (q << 2) + 7)], y, lambda p, q: q,
         ["r0 = (r1 << 2) + 7"]),
        ("7 - y", [(7 - y, lambda p, q: 7 - q)], y, lambda p, q: q, ["r0 = 7 - r1"]),
        ("union of 3x and y + 100", [(3 * x, lambda p, q: 3 * p), (y + 100, lambda p, q: q + 100)],
         z3.BitVecVal(5, 32), lambda p, q: 5, []),
        ("x & -x (lowest bit)", [(x & -x, lambda p, q: p & -p)], y, lambda p, q: q, []),
    ]
    ivs = Intervals(dom)
    for name, passes, other, other_py, want_rel in cases:
        obs = []
        for i, (t, _) in enumerate(passes):
            regs = {r: z3.BitVecVal(0, 32) for r in OBSERVED}
            regs["r0"], regs["r1"] = t, other
            obs.append(Observation(0x100, i, regs, []))
        sym = SymResult(obs, 1, 0, [], [])
        res = invariants(dom, sym, {0x100: Point(0x100, name, regs=["r0"])}, samples=12)
        iv = res.by_reg[(0x100, "r0")]
        got = sorted({f(p, q) & MASK for _, f in passes for p, q in vals})
        sv = [signed(v) for v in got]
        assert iv.signed == (min(sv), max(sv)), (name, iv.signed, (min(sv), max(sv)))
        if min(sv) >= 0 or max(sv) < 0:
            assert iv.unsigned == (min(got), max(got)), (name, iv.unsigned)
        else:
            assert iv.unsigned[0] <= min(got) and iv.unsigned[1] >= max(got), name
        const = [b for b in range(32) if len({v >> b & 1 for v in got}) == 1]
        assert iv.known_mask == sum(1 << b for b in const), (name, hex(iv.known_mask))
        assert iv.known_value == sum((got[0] >> b & 1) << b for b in const), name
        for i, j, eq in iv.bit_relations:
            assert all(((v >> i & 1) == (v >> j & 1)) == eq for v in got), (name, i, j, eq)
        for r in iv.relations:
            assert all(r.holds(f(p, q) & MASK, other_py(p, q) & MASK)
                       for _, f in passes for p, q in vals), (name, r)
        assert [r.text("r0") for r in iv.relations] == want_rel, (name, iv.relations)
        assert iv.tight, name
        for t, f in passes:
            lo, hi = ivs.of(t) or (0, MASK)
            assert all((f(p, q) - lo) % (1 << 32) <= hi - lo for p, q in vals), (name, lo, hi)


def test_bit_relations_found():
    """A register that is 0 or 0x7fe001 (Dilithium's q, or 0): bits 13-22 equal bit 0,
    found as a chain of consecutive members (bit 13 = bit 0, bit 14 = bit 13, ...),
    the zero bits 1-12 known, and every relation true on both values."""
    need()
    import z3
    from fault_prop.stage3.step2_symexec import OBSERVED, Observation, SymResult
    from fault_prop.stage3.step3_invariants import Point, invariants
    dom = _toy_domain()
    a0 = dom.elems["a"][0]
    t = z3.If(a0 < 5, z3.BitVecVal(0, 32), z3.BitVecVal(0x7FE001, 32))
    regs = {r: z3.BitVecVal(0, 32) for r in OBSERVED}
    regs["r0"] = t
    sym = SymResult([Observation(0x10, 0, regs, [])], 1, 0, [], [])
    iv = invariants(dom, sym, {0x10: Point(0x10, "t", regs=["r0"])}, samples=16).by_reg[(0x10, "r0")]
    assert iv.signed == (0, 0x7FE001) and iv.known_mask & 0x1FFE == 0x1FFE
    assert iv.known_value & 0x1FFE == 0
    assert sorted(iv.bit_relations) == sorted([(13, 0, True)] + [(b, b - 1, True)
                                                                for b in range(14, 23)])


def test_unsigned_interval_when_signed_holds_zero():
    """The review's example: x in {-3, -2, -1, 1, 2, 3} (signed [-3, 3]) has the
    unsigned interval [1, 0xffffffff], which excludes 0: an unsigned lower-bound
    probe (cmp x, #1, C clear -> handler) catches a fault that sets x to 0, which the
    signed range cannot."""
    need()
    import z3
    from fault_prop.stage3.step2_symexec import OBSERVED, Observation, SymResult
    from fault_prop.stage3.step3_invariants import Point, invariants
    from fault_prop.stage3.step4_probes import specs_for
    dom = load_domain({"objects": {"a": {"size": 1, "elements": {"type": "int8",
                                                                  "range": [-3, 3]}}},
                       "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0},
                      (0x08000000, 0x08000100))
    a0 = dom.elems["a"][0]
    regs = {r: z3.BitVecVal(0, 32) for r in OBSERVED}
    regs["r0"] = z3.If(a0 == 0, z3.BitVecVal(1, 32), z3.SignExt(24, a0))
    sym = SymResult([Observation(0x10, 0, regs, [])], 1, 0, [], [])
    iv = invariants(dom, sym, {0x10: Point(0x10, "t", regs=["r0"])}, samples=8).by_reg[(0x10, "r0")]
    assert iv.signed == (-3, 3) and iv.unsigned == (1, MASK), (iv.signed, iv.unsigned)
    lower = [sp for sp in specs_for(iv) if sp.kind == "unsigned lower"]
    assert len(lower) == 1 and lower[0].lines == ["cmp r0, #1"]
    assert not lower[0].fn(0) & 2 and all(lower[0].fn(v & MASK) & 2 for v in (-3, -1, 1, 3))


def test_bit_relations_from_few_samples():
    """The review's example: values {0, 2, 5, 7}, bit 2 = bit 0. With the samples 0
    and 7 only, bits 0-2 all look equal; bit 1 = bit 0 and bit 2 = bit 1 fail (their
    models 2 and 5 join the samples) and bit 2 = bit 0 is still tried and proved,
    because every pair is."""
    need()
    import z3
    from fault_prop.stage3.step2_symexec import OBSERVED, Observation
    from fault_prop.stage3.step3_invariants import register_invariant
    dom = load_domain({"objects": {"a": {"size": 1, "elements": {"type": "uint8",
                                                                  "range": [0, 3]}}},
                       "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0},
                      (0x08000000, 0x08000100))
    a0 = z3.ZeroExt(24, dom.elems["a"][0])
    t = z3.If(a0 == 0, z3.BitVecVal(0, 32), z3.If(a0 == 1, z3.BitVecVal(2, 32),
                                                  z3.If(a0 == 2, z3.BitVecVal(5, 32),
                                                        z3.BitVecVal(7, 32))))
    regs = {r: z3.BitVecVal(0, 32) for r in OBSERVED}
    regs["r0"] = t
    iv = register_invariant(dom, 0x10, "r0", [Observation(0x10, 0, regs, [])],
                            [{"r0": 0}, {"r0": 7}])
    assert iv.bit_relations == [(2, 0, True)], iv.bit_relations
    assert iv.signed == (0, 7) and iv.known_mask & 0xFFFFFFF8 == 0xFFFFFFF8


def test_relations_every_candidate():
    """The review's example: x + y = 0 (mod 2^32), sampled only at y = 0 and
    y = 0x80000000, where x = y holds too. Both x = y and x = -y are candidates; the
    first is refuted (its model joins the samples) and the second is still proved."""
    need()
    import z3
    from fault_prop.stage3.step2_symexec import OBSERVED, Observation
    from fault_prop.stage3.step3_invariants import (Canon, Relation, _relations,
                                                    register_invariant)
    dom = load_domain({"objects": {"a": {"size": 1, "elements": {"type": "uint8",
                                                                  "range": [0, 3]}}},
                       "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0},
                      (0x08000000, 0x08000100))
    a0 = z3.ZeroExt(24, dom.elems["a"][0])
    y = z3.If(a0 == 0, z3.BitVecVal(0, 32), z3.If(a0 == 1, z3.BitVecVal(0x80000000, 32),
                                                  z3.If(a0 == 2, z3.BitVecVal(5, 32),
                                                        z3.BitVecVal(0x1234, 32))))
    regs = {r: z3.BitVecVal(0, 32) for r in OBSERVED}
    regs["r0"], regs["r1"] = -y, y
    obs = [Observation(0x10, 0, regs, [])]
    smp = [{**{r: 0 for r in OBSERVED}, "r0": 0, "r1": 0},
           {**{r: 0 for r in OBSERVED}, "r0": 0x80000000, "r1": 0x80000000}]
    iv = register_invariant(dom, 0x10, "r0", obs, smp)
    _relations(dom, iv, obs, smp, 30000, Canon(dom))
    assert iv.relations == [Relation("r1", -1, 0, 0)], iv.relations
    assert iv.relations[0].text("r0") == "r0 = -r1" and iv.tight


def test_interval_choice_by_set():
    """The signed and unsigned intervals each give probes when it excludes a value the
    other allows. Equal counts do not make equal sets: [0x10, 0x1f] and [0x18, 0x27]
    have 16 values each and both are needed (0x10 is only outside the unsigned one,
    0x27 only outside the signed one); one interval when the sets are the same."""
    need()
    from fault_prop.stage3.step3_invariants import Invariant
    from fault_prop.stage3.step4_probes import specs_for
    kinds = lambda iv: [sp.kind for sp in specs_for(iv)]
    assert kinds(Invariant(0, "r1", 1, (0x10, 0x1F), (0x18, 0x27))) == [
        "signed range", "signed lower", "signed upper",
        "unsigned range", "unsigned lower", "unsigned upper"]
    assert kinds(Invariant(0, "r1", 1, (0x10, 0x1F), (0x10, 0x1F))) == [
        "signed range", "signed lower", "signed upper"]
    assert kinds(Invariant(0, "r1", 1, (0x10, 0x1F), (0x12, 0x1F))) == [
        "unsigned range", "unsigned lower", "unsigned upper"]
    assert kinds(Invariant(0, "r1", 1, (0x10, 0x1F), (0x0, 0x1F))) == [
        "signed range", "signed lower", "signed upper"]


def test_relations_rare_values():
    """The review's example: a register that is 1 for one input in 256 and 0 otherwise
    shows one value in every sample, which used to skip the relation search. The
    solver now looks for a pass where each register the samples show constant
    differs; its model joins the samples, so r0 = r1 + 5 is found and proved. A
    search cut short by the proof limit is marked relations_complete = False."""
    need()
    import z3
    import fault_prop.stage3.step3_invariants as S3
    from fault_prop.stage3.step2_symexec import OBSERVED, Observation
    dom = load_domain({"objects": {"a": {"size": 1, "elements": {"type": "uint8",
                                                                  "range": [0, 255]}}},
                       "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0},
                      (0x08000000, 0x08000100))
    a0 = z3.ZeroExt(24, dom.elems["a"][0])
    r1 = z3.If(a0 == 77, z3.BitVecVal(1, 32), z3.BitVecVal(0, 32))
    regs = {r: z3.BitVecVal(0, 32) for r in OBSERVED}
    regs["r0"], regs["r1"] = r1 + 5, r1
    obs = [Observation(0x10, 0, regs, [])]
    smp = [{**{r: 0 for r in OBSERVED}, "r0": 5, "r1": 0} for _ in range(32)]
    psmp, const, q, decided = S3._diversify(dom, obs, smp, 30000, S3.Canon(dom))
    assert decided and const == set(OBSERVED) - {"r0", "r1"} and q == 1   # one model
    assert {(d["r0"], d["r1"]) for d in psmp} == {(5, 0), (6, 1)}           # does both
    iv = S3.register_invariant(dom, 0x10, "r0", obs, psmp)
    S3._relations(dom, iv, obs, psmp, 30000, S3.Canon(dom), const)
    assert iv.relations == [S3.Relation("r1", 1, 0, 5)] and iv.relations_complete
    old = S3.MAX_PROOFS
    try:
        S3.MAX_PROOFS = 0
        iv = S3.register_invariant(dom, 0x10, "r0", obs, psmp)
        S3._relations(dom, iv, obs, psmp, 30000, S3.Canon(dom), const)
        assert iv.relations == [] and not iv.relations_complete
    finally:
        S3.MAX_PROOFS = old


def test_golden_flagged_runs_counted_once():
    """A fault-free run that several probes flag is one flagged run: with every probe
    made to fire on every record, each of the 20 golden runs is flagged once
    (golden_flagged_runs = 20, also in the report), while the per-probe counts add up
    to more; the result is not ok."""
    need(concrete=True)
    import fault_prop.stage3.step4_probes as S4
    s = SNIPPETS["exit_liveness"]
    rc2, _, s2, _ = pipeline(s.path, s.stage1)
    detect = S4.Evaluator.detect
    try:
        S4.Evaluator.detect = lambda self, key, vals: tuple(
            pid for pid, *_ in self.compiled.get(key, ()))
        rc, report, d, err = stage3(s2, s.domain, ["--inputs", "20"])
    finally:
        S4.Evaluator.detect = detect
    assert rc == 1 and not d["ok"], err
    c = d["campaigns"][0]
    assert c["golden_checked"] == c["golden_flagged_runs"] == 20
    assert sum(c["golden_violated"].values()) > 20 and len(c["golden_violated"]) > 1
    assert "fault-free runs checked 20, flagged by a probe: 20" in report


def test_analysis_without_unicorn():
    """The analysis (--no-campaign) imports nothing that needs Unicorn: the fault
    definitions and their validation live in faults.py. Fault models are validated
    in both modes: computation at pop {r4, pc} is refused also without a campaign."""
    need()
    import subprocess
    import fault_prop
    src = os.path.dirname(os.path.dirname(fault_prop.__file__))
    s = SNIPPETS["memory_pop"]
    rc2, _, s2, _ = pipeline(s.path, s.stage1)
    assert rc2 == 0
    code = ("import sys; sys.modules['unicorn'] = None\n"
            "from fault_prop.stage3 import cli\nsys.exit(cli.main(sys.argv[1:]))")
    env = dict(os.environ, PYTHONPATH=src + os.pathsep + os.environ.get("PYTHONPATH", ""))
    with tempfile.TemporaryDirectory() as tmp:
        p2, pd, p3 = (os.path.join(tmp, x) for x in ("s2.json", "domain.json", "s3.json"))
        json.dump(s2, open(p2, "w"))
        json.dump(s.domain, open(pd, "w"))
        run = lambda *a: subprocess.run([sys.executable, "-c", code, p2, "--domain", pd,  # noqa: E731
                                         "--json", p3, *a], env=env, capture_output=True,
                                        text=True, timeout=600)
        r = run("--no-campaign")
        assert r.returncode == 0 and json.load(open(p3))["campaigns"] == [], r.stderr
        r = run("--no-campaign", "--fault-models", "computation")
        assert r.returncode == 2 and "a memory access is not a computation" in r.stderr, \
            (r.returncode, r.stderr)
        r = run()
        assert r.returncode == 2 and "unicorn" in r.stderr, (r.returncode, r.stderr)


def test_timeout_reaches_every_solver():
    """--timeout applies to every solver Stage 3 creates: the domain check, the
    symbolic execution (branch feasibility, frame pointers), the samples, the
    invariants and the benign sets (it used to miss the symbolic execution, whose
    solver had no timeout at all). An undecided branch still stops the analysis."""
    need()
    import z3
    made = []

    class Recorded(z3.Solver):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            self.timeout = None
            made.append(self)

        def set(self, *a, **k):
            if a and a[0] == "timeout":
                self.timeout = a[1]
            return super().set(*a, **k)
    s = SNIPPETS["frame_pointer_safe"]                   # a call, branches, a frame check
    rc2, _, s2, _ = pipeline(s.path, s.stage1)
    orig = z3.Solver
    try:
        z3.Solver = Recorded
        rc, _, d, err = stage3(s2, s.domain, ["--no-campaign", "--fault-models", "flag",
                                              "--timeout", "4321"])
    finally:
        z3.Solver = orig
    assert rc == 0, err
    assert made and {x.timeout for x in made} == {4321}, \
        sorted({str(x.timeout) for x in made})
    assert d["symbolic"]["branch_queries"] > 0
    # an undecided branch: the analysis stops instead of guessing the paths
    from fault_prop.stage3.step1_load import Stage3Error
    import fault_prop.stage3.step2_symexec as S2
    from fault_prop.stage1.step1_listing import load_listing
    from fault_prop.stage1.step2_lift import lift
    dom = load_domain(s.domain, (0x08000000, 0x08000100))
    sx = S2.SymExec(lift(load_listing("cmp r0, #0\n", 0x08000000)), dom, timeout_ms=1)

    class Undecided:
        push = pop = lambda self: None
        add = lambda self, *a: None                                    # noqa: E731
        check = lambda self, *a: z3.unknown                            # noqa: E731
        reason_unknown = lambda self: "timeout"                        # noqa: E731
    sx.solver = Undecided()
    x = z3.BitVec("x", 32)
    try:
        sx.decide(S2._State({}, {}, 0, []), x == 1)
    except Stage3Error as e:
        assert "branch feasibility unknown (solver: timeout)" in str(e), e
    else:
        raise AssertionError("an undecided branch did not stop the analysis")


def test_completeness_propagated():
    """Every solver search reports whether it finished, and analysis_complete is the
    conjunction (bounds, bits, relations, diversification, possible flags, benign
    flags). An unfinished search for second register values, and an unfinished
    enumeration of what a probe's last instruction can show (taken as every observed
    value, so the branch choice stays sound), each make the analysis not complete
    while ok stays true; the campaign still flags no fault-free run."""
    need(concrete=True)
    import fault_prop.stage3.step3_invariants as S3
    import fault_prop.stage3.step4_probes as S4
    s = SNIPPETS["exit_liveness"]
    rc2, _, s2, _ = pipeline(s.path, s.stage1)
    rc, _, d, err = stage3(s2, s.domain, ["--no-campaign"])
    assert rc == 0 and d["analysis_complete"] and all(d["completeness"].values()), err
    div, enum = S3._diversify, S4._enumerate
    try:
        S3._diversify = lambda *a: div(*a)[:3] + (False,)
        rc, _, d, err = stage3(s2, s.domain, ["--no-campaign"])
        assert rc == 0 and d["ok"] and not d["analysis_complete"], err
        assert [k for k, v in d["completeness"].items() if not v] == ["diversification"]
        assert all(not iv["diversification_complete"] for iv in d["invariants"])
        S3._diversify = div
        S4._enumerate = lambda sv, F, m: (set(), False) if not sv.assertions() else enum(sv, F, m)
        rc, _, d, err = stage3(s2, s.domain, ["--inputs", "20"])
        assert rc == 0 and d["ok"] and not d["golden_flagged"], err
        assert [k for k, v in d["completeness"].items() if not v] == ["possible_flags"]
        active = [p for p in d["probes"] if p["kind"] != "flags"]
        assert active and all(not p["possible_complete"] and len(p["possible"]) ==
                              1 << sum(1 for f in "NZCV" if f in p["observe"]) for p in active)
    finally:
        S3._diversify, S4._enumerate = div, enum


def test_unknown_names():
    """Unknown values are told by provenance (the names SymExec.fresh() made, in
    SymResult.unknowns); without it, only the exact form unknown<n>_<what> counts,
    so an object's element or byte is never one, whatever the object is called."""
    need()
    from fault_prop.stage3.step3_invariants import is_unknown_name
    assert is_unknown_name("unknown3_r0") and is_unknown_name("unknown12_load")
    for name in ("unknownBuffer.byte0", "unknown[0]", "unknownBuffer[1]", "unknown3_x[0]",
                 "unknown3_x.byte2", "unknown", "base_unknown3_r0"):
        assert not is_unknown_name(name), name
    assert is_unknown_name("whatever", frozenset({"whatever"}))
    assert not is_unknown_name("unknown3_r0", frozenset())


def test_flag_only_point_not_diversified():
    """A point whose instruction writes only flags (cmp r0, #0 in flag_cmp.s) has no
    register to analyse, so no search for second values runs there: a timeout of that
    search used to leave a note while analysis_complete stayed true."""
    need()
    import fault_prop.stage3.step3_invariants as S3
    s = SNIPPETS["flag_cmp"]
    rc2, _, s2, _ = pipeline(s.path, s.stage1)
    div, keys = S3._diversify, []

    def fake(dom, obs, *a):
        keys.append(obs[0].key)
        out = div(dom, obs, *a)
        return out[:3] + (out[3] and obs[0].key != 0x08000000,)   # a timeout there
    try:
        S3._diversify = fake
        rc, report, d, err = stage3(s2, s.domain, ["--no-campaign", "--fault-models", "flag"])
    finally:
        S3._diversify = div
    assert rc == 0 and keys and 0x08000000 not in keys, (keys, err)
    assert d["analysis_complete"] and "second values" not in report


def test_diversify_without_samples():
    """With no sample at the point, a first model of the union is taken before any
    register is compared, and then every register gets its own search for a second
    value: r0 (an element in [0, 3]) is found to vary, r1 = 7 and the zero registers
    are constant (constant terms need no query)."""
    need()
    import z3
    import fault_prop.stage3.step3_invariants as S3
    from fault_prop.stage3.step2_symexec import OBSERVED, Observation
    dom = load_domain({"objects": {"a": {"size": 1, "elements": {"type": "uint8",
                                                                  "range": [0, 3]}}},
                       "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0},
                      (0x08000000, 0x08000100))
    regs = {r: z3.BitVecVal(0, 32) for r in OBSERVED}
    regs["r0"], regs["r1"] = z3.ZeroExt(24, dom.elems["a"][0]), z3.BitVecVal(7, 32)
    obs = [Observation(0x10, 0, regs, [])]
    smp, const, q, decided = S3._diversify(dom, obs, [], 30000, S3.Canon(dom))
    assert decided and q == 2                       # the first model, then r0's second value
    assert len({d["r0"] for d in smp}) == 2 and const == set(OBSERVED) - {"r0"}


def test_analysis_complete():
    """ok says nothing is wrong; analysis_complete says the solver decided every query.
    A search cut short (here the relation proof limit set to 0, on exit_liveness.s
    whose r2 has two relations) keeps ok true and makes analysis_complete false,
    listing the part (also in the report's analysis line); the settings the result
    depends on are in the JSON."""
    need()
    import fault_prop.stage3.step3_invariants as S3
    s = SNIPPETS["exit_liveness"]
    rc2, _, s2, _ = pipeline(s.path, s.stage1)
    assert rc2 == 0
    rc, report, d, err = stage3(s2, s.domain, ["--no-campaign", "--samples", "16",
                                               "--timeout", "20000", "--seed", "5"])
    assert rc == 0 and d["ok"] and d["analysis_complete"] and d["incomplete"] == [], err
    assert d["settings"] == {"seed": 5, "analysis_seed": 5, "sample_seed": 15, "samples": 16,
                             "timeout_ms": 20000,
                             "campaign": False, "inputs": None, "fault_models": None,
                             "fault_regs": [], "max_steps": 200000, "planned_runs": None,
                             "probe_mode": "combined", "output_bits": True}
    assert all(iv["relations_complete"] for iv in d["invariants"])
    old = S3.MAX_PROOFS
    try:
        S3.MAX_PROOFS = 0
        rc, report, d, err = stage3(s2, s.domain, ["--no-campaign"])
    finally:
        S3.MAX_PROOFS = old
    assert rc == 0 and d["ok"] and not d["analysis_complete"], err
    assert d["incomplete"] == [f"{iv['point']:#x} {iv['reg']}: register-relation search not "
                               "finished" for iv in d["invariants"]
                               if not iv["relations_complete"]] != []
    assert "analysis    : not complete" in report


def test_ast_id_caches_keep_their_terms():
    """Intervals and SymExec._mentions_stack cache by Z3 AST id, which is unique only
    while the AST lives: a temporary term (a projected register's term, an address)
    freed after its query could hand its id, and its cached result, to a new term
    (the review's case: 1 << 3 cached as 8, then 1 << 8 got the same id and 8). The
    caches keep every term they hold alive, so each new term gets its own answer."""
    need()
    import gc
    from types import SimpleNamespace

    import z3
    from fault_prop.stage3.step2_symexec import SymExec
    from fault_prop.stage3.step3_invariants import Intervals
    iv = Intervals(SimpleNamespace(memory=[(0x20000000, 0x2000FFFF)], objects={},
                                   registers={}))
    base = z3.BitVec("base_stack", 32)
    sx = SimpleNamespace(_stack_memo={}, _stack_keep={},
                         dom=SimpleNamespace(bases={"stack": base}))
    for i in range(64):
        k = 3 + i % 20
        a = z3.BitVecVal(1, 32) << z3.BitVecVal(k, 32)
        assert iv.of(a) == (1 << k, 1 << k)
        s1 = base + z3.BitVecVal(4 * i + 4, 32)
        assert SymExec._mentions_stack(sx, s1)
        del a, s1
        gc.collect()
        b = z3.BitVecVal(1, 32) << z3.BitVecVal(25, 32)
        assert iv.of(b) == (1 << 25, 1 << 25), (i, iv.of(b))
        s2 = z3.BitVec("r1", 32) + z3.BitVecVal(4 * i + 4, 32)
        assert not SymExec._mentions_stack(sx, s2), i
        del b, s2
        gc.collect()


def test_relation_checks_merge_only_equivalent():
    """Step 4 builds a relation probe once per check, not per direction: two specs share
    relation_check exactly when they flag the same register values. Over all bits and
    without a shift the two directions are one check (x = y + 5 is y = x - 5, x = 7 - y
    is y = 7 - x); with a shift they are two (the reverse is proved, or not, on its
    own); on output-sensitive bits each direction has its own mask: on a low field
    the equation holds mod 2^w either way, above bit 0 only (x ^ y) & m is
    symmetric (a constant or a sign brings borrows from below). Each pair is checked
    on edge and random values with the probes' own Python functions."""
    need()
    from fault_prop.stage3.step3_invariants import Invariant, Projection, Relation
    from fault_prop.stage3.step4_probes import projected_relation_spec, specs_for
    full = ((-(1 << 31), (1 << 31) - 1), (0, MASK))

    def whole(x, rel):
        sp, = [s for s in specs_for(Invariant(0, x, 1, *full, relations=[rel]))
               if s.kind == "relation"]
        return sp

    def alarms(sp, a, b):                      # Z clear: the relation does not hold
        v = {"r0": a, "r1": b}
        return not sp.fn(*[v[r] for r in sp.reads]) & 4
    lo8, b1 = Projection(0xFF, 0, 8), Projection(0xFF00, 8, 8)
    pairs = [   # (spec 1, spec 2, same check)
        (whole("r0", Relation("r1", 1, 0, 5)), whole("r1", Relation("r0", 1, 0, MASK - 4)), True),
        (whole("r0", Relation("r1", -1, 0, 7)), whole("r1", Relation("r0", -1, 0, 7)), True),
        (whole("r0", Relation("r1", 1, 0, 0)), whole("r1", Relation("r0", 1, 0, 0)), True),
        (whole("r0", Relation("r1", 1, 2, 0)), whole("r1", Relation("r0", 1, 2, 0)), False),
        (projected_relation_spec("r0", Relation("r1", 1, 0, 0), lo8),
         projected_relation_spec("r1", Relation("r0", 1, 0, 0), lo8), True),
        (projected_relation_spec("r0", Relation("r1", 1, 0, 0), lo8),
         projected_relation_spec("r1", Relation("r0", 1, 0, 0), b1), False),
        (projected_relation_spec("r0", Relation("r1", 1, 0, 0x80), lo8),    # mod 2^8
         projected_relation_spec("r1", Relation("r0", 1, 0, MASK - 0x7F), lo8), True),
        (projected_relation_spec("r0", Relation("r1", 1, 0, 0x80), b1),     # borrows
         projected_relation_spec("r1", Relation("r0", 1, 0, MASK - 0x7F), b1), False),
        (projected_relation_spec("r0", Relation("r1", -1, 0, 0), b1),
         projected_relation_spec("r1", Relation("r0", -1, 0, 0), b1), False),
        (projected_relation_spec("r0", Relation("r1", -1, 0, 0), lo8),
         projected_relation_spec("r1", Relation("r0", -1, 0, 0), lo8), True),
    ]
    rng = random.Random(3)
    edge = [0, 1, 0x7F, 0x80, 0xFF, 0x100, 0xFFFF, 0x7FFFFFFF, 0x80000000, MASK]
    for s1, s2, same in pairs:
        assert (s1.check == s2.check) == same, (s1.what, s2.what)
        vals = [(a, b) for a in edge for b in edge] + \
            [(rng.getrandbits(32), rng.getrandbits(32)) for _ in range(2000)]
        vals += [(b + 5 & MASK, b) for _, b in vals[:200]] + [(7 - b & MASK, b) for _, b in vals[:200]]
        differ = any(alarms(s1, a, b) != alarms(s2, a, b) for a, b in vals)
        assert differ != same, (s1.what, s2.what)


def test_count_values():
    """count_values (digit DP over the 32 bits) against brute force: signed and
    unsigned windows, both, and masks with ones and zeros."""
    need()
    from fault_prop.stage3.step3_invariants import count_values, signed
    rng = random.Random(5)
    full_s, full_u = (-(1 << 31), (1 << 31) - 1), (0, MASK)
    for _ in range(60):
        mask = rng.getrandbits(12) | (rng.getrandbits(1) << 31)
        value = rng.getrandbits(32) & mask
        lo = rng.randint(-3000, 3000)
        s = (lo, lo + rng.randint(0, 3000))
        want = sum(1 for v in range(s[0], s[1] + 1) if (v & MASK) & mask == value)
        assert count_values(s, full_u, mask, value) == want, (s, hex(mask), hex(value))
        ulo = rng.choice([0, 0x7FFFF000, 0xFFFFF000, rng.getrandbits(32) & ~0xFFF])
        u = (ulo, min(MASK, ulo + rng.randint(0, 3000)))
        want = sum(1 for v in range(u[0], u[1] + 1) if v & mask == value)
        assert count_values(full_s, u, mask, value) == want, (u, hex(mask))
        want = sum(1 for v in range(u[0], u[1] + 1)
                   if v & mask == value and s[0] <= signed(v) <= s[1])
        assert count_values(s, u, mask, value) == want, (s, u)
    assert count_values(full_s, full_u, 0, 0) == 1 << 32


def test_canon_groups_passes():
    """poly_tomsg O3: the 32 passes through each point differ only in which coefficient
    they read; renamed, they are one group (one representative for the solver)."""
    need()
    from fault_prop.stage1.step2_lift import lift
    from fault_prop.stage3.step1_load import load_stage2
    from fault_prop.stage3.step2_symexec import SymExec
    from fault_prop.stage3.step3_invariants import Canon, candidate_points
    rc, rep, s2, _ = pipeline(EXAMPLES / "poly_tomsg_O3.dis", [["--fault", "0x32", "--noalias"]])
    tmp = tempfile.mkdtemp()
    json.dump(s2, open(os.path.join(tmp, "s2.json"), "w"))
    S2 = load_stage2(os.path.join(tmp, "s2.json"))
    L = lift(S2.patched)
    dom = load_domain(str(EXAMPLES / "domain.json"), (0, max(i.end for i in S2.patched)))
    pts, _, _ = candidate_points(S2, L)
    sym = SymExec(L, dom, set(pts)).run(0)
    canon = Canon(dom)
    for key, p in pts.items():
        obs = [o for o in sym.observations if o.key == key]
        assert len(obs) == 32 and len(canon.passes(obs, p.regs)) == 1, hex(key)


# ---------------------------------------------------------------------- probes
def test_memory_data_destinations():
    """Memory data corruption of a load: every word goes to the registers its P-code
    takes it to (sp included); Stage 3's slice is seeded with exactly the registers
    the campaign's fault values reach; a word that goes to pc is not faulted
    (control-flow corruption is not supported), and a load whose every word goes to
    pc is refused by the campaign and has no slice. (faults.py: no Unicorn needed.)"""
    need()
    from fault_prop.stage1.step1_listing import load_listing
    from fault_prop.stage1.step2_lift import lift
    from fault_prop.stage3.step1_load import Stage3Error
    from fault_prop.stage3.step3_invariants import load_destinations, slice_seed
    from fault_prop.stage3.faults import fault_values
    src = ("pop {r4, pc}\npop {pc}\nldr.w pc, [r0]\nldr.w sp, [r0]\nldr.w r0, [r1], #4\n"
           "ldrd r0, r1, [r2]\nldrb r0, [r1]\npop {r4, r5, lr}\nldmia r0!, {r1, r2}\n")
    Ls = lift(load_listing(src, 0x08000000))
    want = [
        ("pop {r4, pc}", [("r4",), ("pc",)], ("r4",), ["read 0 (4 bytes, r4)", "read 1 (4 "
         "bytes, pc: not faulted, control-flow corruption is not supported)"]),
        ("pop {pc}", [("pc",)], (), None),
        ("ldr.w pc, [r0]", [("pc",)], (), None),
        ("ldr.w sp, [r0]", [("sp",)], ("sp",), ["read 0 (4 bytes, sp)"]),
        ("ldr.w r0, [r1], #4", [("r0",)], ("r0",), ["read 0 (4 bytes, r0)"]),
        ("ldrd r0, r1, [r2]", [("r0",), ("r1",)], ("r0", "r1"),
         ["read 0 (4 bytes, r0)", "read 1 (4 bytes, r1)"]),
        ("ldrb r0, [r1, #0]", [("r0",)], ("r0",), ["read 0 (1 byte, r0)"]),
        ("ldmia.w sp!, {r4, r5, lr}", [("r4",), ("r5",), ("lr",)], ("r4", "r5", "lr"),
         ["read 0 (4 bytes, r4)", "read 1 (4 bytes, r5)", "read 2 (4 bytes, lr)"]),
        ("ldmia r0!, {r1, r2}", [("r1",), ("r2",)], ("r1", "r2"),
         ["read 0 (4 bytes, r1)", "read 1 (4 bytes, r2)"]),
    ]
    assert [L.insn.text for L in Ls] == [w[0] for w in want]
    for L, (text, dests, seeds, targets) in zip(Ls, want):
        assert load_destinations(L) == dests, text
        assert slice_seed("memory-data", L, {}) == ("regs", seeds), text
        if targets is None:
            try:
                fault_values(L, "memory-data")
            except Stage3Error as e:
                assert "every word it loads goes to pc" in str(e), text
            else:
                raise AssertionError(f"{text}: memory-data accepted")
        else:
            tg, faults = fault_values(L, "memory-data")
            assert tg == targets, (text, tg)
            assert sorted({f.target for f in faults}) == \
                [str(j) for j, t in enumerate(targets) if "not faulted" not in t], text


def test_slice_per_fault_model():
    """The slice follows the campaign's fault models, not only Stage 1's: on
    model_slices, --fault-models reg-file --fault-regs r0 seeds r0 at the site (a
    candidate there with the destination r1; its use is the address of the str, not
    a point) and none of the movs is a point; reg-writeback and skip are in the
    snippet itself."""
    need()
    s = SNIPPETS["model_slices"]
    rc, _, s2, _ = pipeline(s.path, s.stage1)
    rc, report, d, err = stage3(s2, s.domain, ["--no-campaign", "--fault-models", "reg-file",
                                               "--fault-regs", "r0"])
    assert rc == 0, err
    assert [(p["key"], p["regs"], p["faults"]) for p in d["points"]] == \
        [(0x08000002, ["r0", "r1"], ["0x8000002:data:noalias reg-file"])]
    assert [u["addr"] for u in d["unobserved"]] == [0x0800000c]


def test_thumb_imm_matches_gnu_as():
    """thumb_imm (ThumbExpandImm) against GNU as: every value it accepts assembles as
    tst.w r0, #v; a sample of the values it refuses does not; chunks() splits a mask
    into accepted values that add up to it."""
    need()
    from fault_prop.stage1.step1_listing import ListingError
    from fault_prop.stage2.step3_encode import assemble
    from fault_prop.stage3.step4_probes import chunks, thumb_imm
    rng = random.Random(3)
    cand = [0, 1, 0xFF, 0x100, 0x1FE, 0x3FC000, 0x7F800000, 0x00AB00AB, 0xAB00AB00,
            0xABABABAB, 0x80000000, 0xFF000000, 0x1381, 0x101, 0x7FE001, 0xFFFFFF00]
    cand += [rng.getrandbits(8) << rng.randint(0, 24) for _ in range(30)]
    cand += [rng.getrandbits(32) for _ in range(10)]
    yes = [v for v in cand if thumb_imm(v)]
    no = [v for v in cand if not thumb_imm(v)]
    got = assemble([("", f"tst.w r0, #{v:#x}") for v in yes])
    assert [L.insn.mnem for L in got] == ["tst.w"] * len(yes), [L.insn.text for L in got]
    for v in no[:8]:
        try:
            assemble([("", f"tst.w r0, #{v:#x}")])
        except ListingError:
            continue
        raise AssertionError(f"{v:#x} assembled but thumb_imm refuses it")
    for m in [0x1FFE, 0x3FE000, 0xFFFFFFFF, 0x80000001, 0x7FE001, 0]:
        cs = chunks(m)
        assert all(thumb_imm(c) for c in cs) and sum(cs) == m, (hex(m), cs)
    assert chunks(0x01010101) == [0x01010101]
    assert chunks(0x01010101, (0x00010101,)) == [1, 0x100, 0x10000, 0x1000000]


def test_probe_templates_match_unicorn():
    """Every template (bounds with plain, cmn and movw/movt constants, ranges with
    sub/add, subw/addw and movw/movt offsets, equality, known bits all-zero, mixed and
    single, bit relations equal and opposite, register relations by cmp, cmn and
    sub/add + compare, sp read through mov): assembled with GNU as and run in Unicorn
    on edge and random values, the observed flags equal the Python function's. The
    review's masks: known bits 0x01010101 = 0x00010101 and bit relations whose
    opposite bits 0x00010101 lie in the encodable 0x01010101 are split into 8-bit
    windows (GNU as would refuse eor #0x00010101)."""
    need(concrete=True)
    from unicorn import UC_ARCH_ARM, UC_MODE_MCLASS, UC_MODE_THUMB, Uc
    from unicorn import arm_const as A

    from fault_prop.stage1.validate import REGS
    from fault_prop.stage2.step3_encode import assemble
    from fault_prop.stage3.step3_invariants import Invariant, Projection, Relation
    from fault_prop.stage3.step4_probes import (projected_relation_spec, projected_specs,
                                                specs_for)
    full_s, full_u = (-(1 << 31), (1 << 31) - 1), (0, MASK)
    invs = [
        Invariant(0, "r1", 1, (-1663, 4993), full_u, 1, 1),
        Invariant(0, "r1", 1, (-261887, 8380416), full_u),
        Invariant(0, "r1", 1, (0, 2047), (0, 2047)),
        Invariant(0, "r1", 1, full_s, (0x7FFFFF10, 0x80000108)),
        Invariant(0, "r1", 1, (-200, -100), (0xFFFFFF38, 0xFFFFFF9C)),
        Invariant(0, "r1", 1, (1001, 3000), (1001, 3000)),
        Invariant(0, "r1", 1, (-1001, 50), full_u),
        Invariant(0, "r1", 1, (5, 5), (5, 5)),
        Invariant(0, "r1", 1, (-5, -5), (MASK - 4, MASK - 4)),
        Invariant(0, "r1", 1, (0x12345678, 0x12345678), (0x12345678, 0x12345678)),
        Invariant(0, "r1", 1, full_s, full_u, 0xF0, 0x50),
        Invariant(0, "r1", 1, full_s, full_u, 0x3F0, 0),
        Invariant(0, "r1", 1, full_s, full_u, 0, 0,
                  bit_relations=[(3, 2, True), (4, 3, True), (22, 19, False), (13, 0, True)]),
        Invariant(0, "r1", 1, full_s, full_u, relations=[
            Relation("r2", 1, 0, 0), Relation("r2", -1, 3, 0), Relation("r2", 1, 9, 4177920),
            Relation("r2", -1, 0, 0x12345), Relation("r2", 1, 2, MASK - 6)]),
        # the review's masks: 0x01010101 is a modified immediate, 0x00010101 is not
        Invariant(0, "r1", 1, full_s, full_u, 0x01010101, 0x00010101),
        Invariant(0, "r1", 1, full_s, full_u, 0, 0, bit_relations=[
            (1, 0, False), (9, 8, False), (17, 16, False), (25, 24, True)]),
        # sp: read through a copy
        Invariant(0, "sp", 1, (0x20000008, 0x2000FFB8), (0x20000008, 0x2000FFB8), 7, 0),
        Invariant(0, "r1", 1, full_s, full_u, relations=[Relation("sp", 1, 0, 8),
                                                        Relation("sp", -1, 2, 0)]),
    ]
    specs = [sp for iv in invs for sp in specs_for(iv)]
    # output-sensitive parts (outbits.py): low field (lsl), middle field (ubfx, lsl),
    # top field (lsr, lsl), sp's low field through a copy; exact masks with holes (and,
    # bic, movw/movt and); relations on the kept bits, with the other register as the
    # reference (tst, lsls, lsrs, lsl + lsrs, movw/movt + tst; plus, minus, shifted,
    # constants of every kind, sp on either side)
    for reg, pr, out in (
            ("r1", Projection(0x1FFFFFFF, 0, 29),
             Invariant(0, "r1", 1, (-13304, 39944), (8, 0xFFFFFFF8), 0xF, 0x8)),
            ("r1", Projection(0x3C00000, 22, 4),
             Invariant(0, "r1", 1, (0, 0x30000000), (0, 0x30000000))),
            ("r1", Projection(0x80000000, 31, 1), Invariant(0, "r1", 1, (0, 0), (0, 0))),
            ("r1", Projection(0xFFFFFFF8, 3, 29), Invariant(0, "r1", 1, full_s,
                                                           (0x100, 0xFFFFFF00), 0, 0,
                                                           bit_relations=[(9, 8, True)])),
            ("sp", Projection(0xFFFFF, 0, 20),
             Invariant(0, "sp", 1, (0x100000, 0x7FFFF000), full_u, 0xFFF, 0)),
            ("r1", Projection(0x84, 2, 6, True), Invariant(0, "r1", 1, (0, 4), (0, 4))),
            ("r1", Projection(0xFFFF00FF, 0, 32, True),
             Invariant(0, "r1", 1, full_s, (0, 0xFFFF00FE), 0x1, 0)),
            ("r1", Projection(0x80000001, 0, 32, True),
             Invariant(0, "r1", 1, (0, 1), (0, 1)))):
        iv = Invariant(0, reg, 1, full_s, full_u, relations=[Relation("r2", 1, 0, 0)])
        iv.proj, iv.out = pr, out
        specs += projected_specs(iv)
    for x, rel, pr in (
            ("r1", Relation("r2", 1, 0, 0), Projection(0xFF, 0, 8)),
            ("r1", Relation("r2", 1, 3, 1), Projection(0x1FFFFFFF, 0, 29)),
            ("r1", Relation("r2", -1, 0, 4190208), Projection(0x80000000, 31, 1)),
            ("r1", Relation("r2", -1, 2, MASK - 6), Projection(0xFFF00000, 20, 12)),
            ("r1", Relation("r2", 1, 9, 0x12345), Projection(0x0FFFF000, 12, 16)),
            ("r1", Relation("r2", 1, 0, 0x1000), Projection(0x80000001, 0, 32, True)),
            ("r1", Relation("sp", 1, 0, 8), Projection(0xFFFF, 0, 16)),
            ("sp", Relation("r2", -1, 2, 0), Projection(0xFFFFF, 0, 20))):
        specs.append(projected_relation_spec(x, rel, pr))
    kinds = {sp.kind for sp in specs}
    assert kinds >= {"signed range", "signed lower", "signed upper", "unsigned range",
                     "unsigned lower", "unsigned upper", "equal", "known bits", "known bit",
                     "bit relation", "relation"}, kinds
    lines = [[x.format(t="r11", u="r12", v="r10") for x in sp.lines] for sp in specs]
    texts = " ".join(" ".join(ls) for ls in lines)
    for form in ("cmn", "movw", "movt", "subw", "addw", "sub.w", "add.w", "eor.w", "tst",
                 "lsl #", "lsr #", "mov r10, sp", "#0x1000000", "lsl.w r10, r1, #3",
                 "ubfx r10, r1, #22, #4", "lsr.w r10, r1, #31", "lsl.w r10, r10, #31",
                 "lsr.w r10, r1, #3", "lsl.w r10, r10, #12", "and.w r10, r1, #0x84",
                 "bic.w r10, r1, #0xff00", "and.w r10, r10, r1", "tst r11, #0xff",
                 "lsls.w r11, r11, #3", "lsrs.w r11, r11, #20", "lsrs.w r11, r11, #16",
                 "rsb.w r11, r2, #0", "eor.w r11, r11, r1", "tst r11, r12",
                 "mov r11, r10", "eor.w r11, r11, r10"):
        assert form in texts, form
    lifted = assemble([("", x) for ls in lines for x in ls])
    rng = random.Random(7)
    edge = [0, 1, 2, 5, 0x7F, 0x80, 0xFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0xFFFFFFFB,
            0x12345678, 1001, 3000, 0x7FE001]
    base = 0x08000000
    pos = 0
    for sp, ls in zip(specs, lines):
        Ls = lifted[pos:pos + len(ls)]
        pos += len(ls)
        code = b"".join(L.insn.raw for L in Ls)
        mask = sum({"N": 8, "Z": 4, "C": 2, "V": 1}[f] for f in sp.observe)
        for trial in range(40):
            vals = {r: (rng.choice(edge) if trial % 2 else rng.getrandbits(32)) for r in sp.reads}
            if "sp" in vals:
                vals["sp"] &= ~3                 # M profile: sp bits 1:0 read as zero
            uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
            uc.ctl_set_cpu_model(A.UC_CPU_ARM_CORTEX_M4)
            uc.mem_map(base, 0x1000)
            uc.mem_write(base, code)
            for r in ("r1", "r2", "r10", "r11", "r12", "sp"):
                uc.reg_write(REGS[r], vals.get(r, rng.getrandbits(32) & ~3))
            uc.reg_write(A.UC_ARM_REG_APSR_NZCV, rng.randrange(16) << 28)
            uc.emu_start(base | 1, base + len(code))
            got = (uc.reg_read(A.UC_ARM_REG_APSR_NZCV) >> 28) & mask
            want = sp.fn(*[vals[r] for r in sp.reads]) & mask
            assert got == want, (sp.what, ls, {r: hex(v) for r, v in vals.items()}, got, want)


def test_probes_benign_sets_and_checks():
    """poly_tomsg O3 at 0x32 with --probe-mode original (every bit checked; the
    original set of the default mode): lr in [-1663, 4993] gives the range probe addw r4, lr,
    #0x67f; cmp r4, #0x1a00 with benign {cz, CZ} (C clear, or equal) and bhi to the
    handler; lr odd gives tst lr, #1 with benign {z} and beq; the upper bound's exact
    set is stricter than le (no overflow, by the lower bound), so it needs a lookup
    and also has a bgt form with nzV added. 93 probes, passive ones at the 12 points
    after the site, whose flags are as in the README."""
    need()
    rc, report, d, err = _poly(["--no-campaign", "--probe-mode", "original"])
    assert rc == 0, err
    assert d["settings"]["output_bits"] is False and len(d["probes"]) == 93
    assert "probe mode  : original" in report        # no output bits computed: every
    assert {p["family"] for p in d["probes"]} == {"original"}   # probe is just original
    assert all(iv["projection"] is None and iv["output_mask"] == MASK for iv in d["invariants"])
    flags = {p["point"]: p["benign_text"] for p in d["probes"]
             if p["kind"] == "flags" and p["check"] == "lookup"}
    assert flags[0x36] == ["nzCv", "Nzcv"] and flags[0x42] == ["nzcv", "nzCv", "nZcv", "nZCv"]
    assert len(flags) == 12
    P = {(p["point"], p["what"]): p for p in d["probes"]}
    p = P[(0x32, "lr in [-1663, 4993]")]
    assert p["lines"] == ["addw r4, lr, #0x67f", "cmp r4, #0x1a00"] and p["observe"] == "CZ"
    assert p["benign_text"] == ["cz", "CZ"] and p["check"] == "bhi" and p["bytes"] == 8
    assert p["scratch"] == ["r4"] and p["scratch_free"]
    p = P[(0x32, "lr bit 0 = 1")]
    assert p["lines"] == ["tst lr, #1"] and p["benign_text"] == ["z"] and p["check"] == "beq"
    p = P[(0x32, "lr <= 4993")]
    assert p["check"] == "lookup" and p["benign_text"] == ["nZv", "Nzv"]
    p = P[(0x32, "lr <= 4993 (bgt form)")]
    assert p["check"] == "bgt" and p["benign_text"] == ["nzV", "nZv", "Nzv"]


# ---------------------------------------------------------------------- output bits
def _outbits(src: str, outputs: list[str]):
    from fault_prop.stage1.step1_listing import load_listing
    from fault_prop.stage1.step2_lift import lift
    from fault_prop.stage3.outbits import analyse
    lifted = lift(load_listing(src))
    return [L.insn.addr for L in lifted], analyse(lifted, outputs)


def test_output_bits_analysis():
    """The backward bit-level analysis (outbits.py) on small programs, each result
    derived by hand: an AND mask, a shift, ubfx (its shift amounts are folded
    constants), STRB (8 bits), ADD and MUL (only bits up to the highest one demanded:
    carries go up), asr #31 (only the sign), a loop counter and the flag bne reads, an
    IT-predicated mov (the old value may survive: both demanded), a call (everything
    demanded), load addresses (in full), and flags nothing reads (not demanded)."""
    need()
    a, ob = _outbits("ands r1, r2, #0xff0\nlsr r1, r1, #4\nubfx r0, r1, #2, #3\nbx lr\n",
                     ["r0"])
    assert [ob.reg(a[i], r) for i, r in ((2, "r0"), (1, "r1"), (0, "r1"))] == \
        [MASK, 0x1C, 0x1C0], ob.after
    assert ob.before[a[0]].get("r2") == 0x1C0 and ob.flags(a[0]) == ""
    assert ob.reg(a[2], "lr") == MASK                   # the return target
    a, ob = _outbits("add r1, r2, r3\nmul r1, r1, r4\nstrb r1, [r0]\nbx lr\n", [])
    assert ob.reg(a[1], "r1") == ob.reg(a[0], "r1") == 0xFF
    assert ob.before[a[1]]["r4"] == ob.before[a[0]]["r2"] == ob.before[a[0]]["r3"] == 0xFF
    assert ob.reg(a[0], "r0") == MASK                   # the store address, in full
    a, ob = _outbits("asr r1, r2, #31\nand r0, r0, r1\nbx lr\n", ["r0"])
    assert ob.reg(a[0], "r1") == MASK and ob.before[a[0]]["r2"] == 0x80000000
    a, ob = _outbits("movs r0, #0\nloop:\nadd r0, r0, r2\nsubs r1, r1, #1\nbne loop\n"
                     "bx lr\n", ["r0"])
    assert ob.flags(a[2]) == "Z" and ob.reg(a[2], "r1") == MASK
    assert ob.reg(a[1], "r0") == ob.reg(a[1], "r2") == MASK
    a, ob = _outbits("cmp r2, #5\nit lt\nmovlt r0, r1\nbx lr\n", ["r0"])
    k = a[2]                                            # the predicated mov
    assert ob.flags(a[0]) == "NV" and ob.reg(a[0], "r0") == ob.reg(a[0], "r1") == MASK
    assert ob.before[k]["r0"] == ob.before[k]["r1"] == MASK
    a, ob = _outbits("add r4, r5, #1\nbl 0x08001000\nbx lr\n", [])
    assert ob.reg(a[0], "r4") == MASK                   # a callee may read anything
    a, ob = _outbits("ldr r0, [r1, r2]\nmovs r3, r0\nbx lr\n", [])
    assert ob.before[a[0]].get("r1") == ob.before[a[0]].get("r2") == MASK
    assert ob.reg(a[0], "r0") == 0 and ob.flags(a[1]) == ""


def test_output_bits_need_outputs():
    """Without the domain's outputs nothing is known about what reaches them: every
    bit and flag is checked, with a note; with them, settings.output_bits is true."""
    need()
    s = SNIPPETS["exit_liveness"]
    rc2, _, s2, _ = pipeline(s.path, s.stage1)
    assert rc2 == 0
    dom = dict(s.domain)
    dom.pop("outputs")
    rc, report, d, err = stage3(s2, dom, ["--no-campaign"])
    assert rc == 0, err
    assert d["settings"]["output_bits"] is False and "probe mode  : combined" in report
    assert any("output-sensitive bits need the outputs" in n for n in d["notes"])
    assert all(iv["output_mask"] == MASK and not iv["projection"] for iv in d["invariants"])
    assert d["probes"] and {p["family"] for p in d["probes"]} == {"both"}   # one set


# ---------------------------------------------------------------------- symbolic core
def test_pcode_semantics_match_unicorn():
    """The Z3 semantics of the P-code ops: every register-only instruction of the
    Stage-1 snippets and of poly_tomsg (O0, O3), 20 random register/flag states each,
    one symbolic step against Unicorn: the same registers and NZCV after it."""
    need(concrete=True)
    import z3
    from unicorn import UC_ARCH_ARM, UC_MODE_MCLASS, UC_MODE_THUMB, Uc
    from unicorn import arm_const as A

    from fault_prop.stage1.step1_listing import load_listing
    from fault_prop.stage1.step2_lift import lift
    from fault_prop.stage1.validate import REGS
    from fault_prop.stage3.step2_symexec import SymExec, _State
    from tests.stage1.cases import SNIPPETS as S1

    srcs = [s.src for s in S1.values()] + [
        (EXAMPLES / f).read_text() for f in ("poly_tomsg_O0.dis", "poly_tomsg_O3.dis")] + [
        (DECOMPOSE / "decompose_O3.dis").read_text()]
    skip_ops = {"LOAD", "STORE", "BRANCH", "CBRANCH", "BRANCHIND", "CALL", "CALLIND",
                "RETURN", "CALLOTHER"}
    known = {f"r{i}" for i in range(13)} | {"lr", "NG", "ZR", "CY", "OV"}
    insns, seen = [], set()
    for src in srcs:
        for L in lift(load_listing(src)):
            if L.insn.raw in seen or L.insn.mnem.startswith("it") or L.conditional:
                continue
            if {op.opcode for op in L.ops} & skip_ops:
                continue
            if {"pc", "sp"} & (set(L.reg_writes) | set(L.reg_reads)) or \
                    set(L.reg_reads) - known:            # Q, GE, ...: not in the state here
                continue
            seen.add(L.insn.raw)
            insns.append(L)
    assert len(insns) > 60, len(insns)
    dom = load_domain({"objects": {}, "memory": [["0x20000000", "0x2000ffff"]],
                       "stack_bytes": 0}, (0x08000000, 0x08001000))
    rng = random.Random(3)
    regs = [f"r{i}" for i in range(13)] + ["lr"]
    flags = (("NG", 3), ("ZR", 2), ("CY", 1), ("OV", 0))
    bad = []
    for L in insns:
        sx = SymExec([L], dom)
        for _ in range(20):
            vals = {r: rng.choice([0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, rng.getrandbits(32),
                                   rng.getrandbits(5), -rng.getrandbits(8) & 0xFFFFFFFF])
                    for r in regs}
            nzcv = rng.randrange(16)
            uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
            uc.ctl_set_cpu_model(A.UC_CPU_ARM_CORTEX_M4)
            uc.mem_map(L.insn.addr & ~0xFFF, 0x2000)
            uc.mem_write(L.insn.addr, L.insn.raw)
            for r, v in vals.items():
                uc.reg_write(REGS[r], v)
            uc.reg_write(A.UC_ARM_REG_APSR_NZCV, nzcv << 28)
            uc.emu_start(L.insn.addr | 1, L.insn.end, count=1)
            want = {r: uc.reg_read(REGS[r]) for r in regs}
            want["nzcv"] = uc.reg_read(A.UC_ARM_REG_APSR_NZCV) >> 28
            st = _State({}, {}, L.insn.addr, [])
            for r, v in vals.items():
                sx.rput(st, *sx.rmap[r], z3.BitVecVal(v, 32))
            for f, b in flags:
                sx.rput(st, *sx.rmap[f], z3.BitVecVal((nzcv >> b) & 1, 8))
            (st2, out), = sx.run_insn(st, L)
            got = {r: z3.simplify(sx.rget(st2, *sx.rmap[r])).as_long() for r in regs}
            got["nzcv"] = z3.simplify(sx.nzcv(st2)).as_long()
            if got != want:
                diff = {k: (hex(got[k]), hex(want[k])) for k in want if got[k] != want[k]}
                bad.append(f"{L.insn.text} {diff}")
                break
    assert not bad, "\n".join(bad[:10])


def test_domain_checks():
    """Every field of the domain is checked, with the field named in the error."""
    need()
    base = {"objects": {"a": {"size": 16, "align": 4}}, "registers": {"r0": "a"},
            "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0,
            "outputs": {"objects": ["a"]}}
    code = (0x08000000, 0x08000100)
    load_domain(base, code)
    cases = [
        ({"objects": {"a": {"size": 16, "align": 3}}}, "power of two"),
        ({"objects": {"a": {"size": 16, "align": 0}}}, "power of two"),
        ({"objects": {"a": {"size": 0}}}, "must be positive"),
        ({"objects": {"a": {"size": 0x20000}}}, "do not fit"),
        ({"objects": {"a": {"size": 16, "algin": 4}}}, "unknown key"),
        ({"objects": {"a": {"size": 4, "elements": {"type": "int8", "range": [-200, 3]}}}},
         "outside"),
        ({"objects": {"a": {"size": 5, "elements": {"type": "int16", "range": [0, 3]}}}},
         "multiple of the element size"),
        ({"objects": {"a": {"size": 0x8000}, "b": {"size": 0x8000}}}, "cannot all be placed"),
        ({"memory": [["0x20000000", "0x20000020"]]}, "does not fit"),
        ({"memory": [["0x08000000", "0x0800ffff"]]}, "overlaps the listing"),
        ({"memory": [["0x20000000", "0x1ffffffff"]]}, "32-bit"),
        ({"memory": [["0x20000000", "0x2000ffff"], ["0x20008000", "0x2001ffff"]]}, "overlap"),
        ({"memory": [["0x0f000000", "0x0f00ffff"]]}, "return address"),
        ({"stack_bytes": 12}, "multiple of 8"),
        ({"stack_bytes": -8}, "multiple of 8"),
        ({"flags": 16}, "flags"),
        ({"registers": {"r0": "a", "r15": 3}}, "unknown key"),
        ({"registers": {"r0": "b"}}, "no object named b"),
        ({"registers": {"r2": {"range": [5, 3]}}}, "empty"),
        ({"registers": {"r2": {"range": [-1, 0x80000000]}}}, "32-bit"),
        ({"registers": {"r2": 0x100000000}}, "32-bit"),
        ({"outptus": {}}, "unknown key"),
        ({"outputs": {"objects": ["b"]}}, "not an object"),
        ({"outputs": {"registers": ["pc"]}}, "r0-r12"),
        ({"preserve": {"objects": ["a"]}}, "listed as output and as preserved"),
    ]
    for change, text in cases:
        try:
            load_domain({**base, **change}, code)
        except Stage3Error as e:
            assert text in str(e), f"{change}: {e}"
        else:
            raise AssertionError(f"{change}: accepted")


def test_domain_sample_agrees_with_constraints():
    """Concrete inputs (alignment by b - b % align, placement by tries or the solver's
    model) satisfy the symbolic constraints (alignment by b & (align - 1) == 0), signed
    and unsigned register ranges included; the default preserved registers are the
    AAPCS callee-saved ones minus the outputs."""
    need()
    import z3
    code = (0x08000000, 0x08000100)
    doms = [
        {"objects": {"a": {"size": 30, "align": 8}, "b": {"size": 7, "align": 2},
                     "c": {"size": 4, "align": 4, "elements": {"type": "int16",
                                                               "range": [-3, 3]}}},
         "registers": {"r0": "a", "r1": {"range": [-5, 5]}, "r2": {"range": [7, 9]}},
         "memory": [["0x20000001", "0x2000017f"]], "stack_bytes": 8, "flags": 6,
         "outputs": {"registers": ["r4", "r0"]}},
        {"objects": {"x": {"size": 0x7f00, "align": 256}}, "registers": {},   # tight: solver
         "memory": [["0x20000000", "0x20007fff"]], "stack_bytes": 64}]
    for spec in doms:
        dom = load_domain(spec, code)
        rng = random.Random(1)
        for _ in range(30):
            inp = dom.sample(rng)
            subs = [(b, z3.BitVecVal(inp["bases"][o], 32)) for o, b in dom.bases.items()]
            subs += [(dom.reg_init(r, 32), z3.BitVecVal(inp["regs"][r] & 0xFFFFFFFF, 32))
                     for r in ("r1", "r2") if r in dom.registers]
            for c in dom.constraints:
                t = z3.simplify(z3.substitute(c, *subs))
                assert not z3.is_false(t), f"{spec}: sample {inp['bases']} breaks {c}"
    d0 = load_domain(doms[0], code)
    assert d0.preserve["registers"] == ["r5", "r6", "r7", "r8", "r9", "r10", "r11", "sp"]


def test_branch_feasibility_unknown_stops():
    """A solver answer of unknown for either side of a branch stops Stage 3 (it is
    neither sat nor unsat: dropping or keeping the side could both be wrong)."""
    need()
    import z3
    from fault_prop.stage3.step2_symexec import SymExec, _State

    class Unknown:
        def push(self):
            pass

        def pop(self):
            pass

        def add(self, *a):
            pass

        def check(self, *a):
            return z3.unknown

        def reason_unknown(self):
            return "timeout (test)"

    sx = SymExec.__new__(SymExec)             # only decide() is used
    sx.solver, sx.queries = Unknown(), 0
    st = _State({}, {}, 0, [])
    x = z3.BitVec("x", 32)
    try:
        sx.decide(st, x == 3, "0x8 (beq): ")
    except Stage3Error as e:
        assert "feasibility unknown" in str(e) and "timeout (test)" in str(e), str(e)
    else:
        raise AssertionError("unknown accepted")


# ---------------------------------------------------------------------- concrete runs
def _program(name, points=None, it_last=()):
    """Stage-2 result of a snippet: (Stage2Input, lifted, domain, Machine)."""
    from fault_prop.stage1.step2_lift import lift
    from fault_prop.stage3.step1_load import load_stage2
    from fault_prop.stage3.step5_concrete import Machine
    s = SNIPPETS[name]
    rc, rep, s2, _ = pipeline(s.path, s.stage1)
    assert rc == 0, rep
    tmp = tempfile.mkdtemp()
    json.dump(s2, open(os.path.join(tmp, "s2.json"), "w"))
    S2 = load_stage2(os.path.join(tmp, "s2.json"))
    code = (min(i.addr for i in S2.patched), max(i.end for i in S2.patched))
    dom = load_domain(s.domain, code)
    return S2, lift(S2.patched), dom, Machine(S2.patched, dom, points, it_last)


def _run(m, dom, buf0, fault=None, site=None, nzcv=0, post=False):
    rng = random.Random(4)
    inp = dom.sample(rng)
    inp["elems"]["buf"][0] = buf0
    inp["nzcv"] = nzcv
    uc = m.new(inp, m.image(inp, rng))
    r = m.run(uc, 0x08000000, fault=fault, fault_site=site, post=post)
    base = inp["bases"]["buf"]
    words = [int.from_bytes(bytes(uc.mem_read(base + 4 * i, 4)), "little") for i in (0, 1)]
    return r, words, inp


def test_unicorn_probe():
    """The installed Unicorn behaves as the concrete runs assume: IT blocks (hooks,
    register writes, NOP patches) and Q / GE readable from XPSR in a hook."""
    need(concrete=True)
    from fault_prop.stage3.step5_concrete import _asm_probe
    assert all(_asm_probe().values()), _asm_probe()


def test_injection_inside_it_block():
    """Faults at the first slot of an ITE block, each against the hand-computed result:
    golden buf[1] = buf[0] + 1; skip leaves r2's input value and the else slot does not
    run; a write-back flip changes the stored value; with buf[0] >= 5 the slot does
    not execute and the fault is not reached. Stopping at the IT instruction and
    continuing from the saved state, natively or slot by slot, gives the same
    results, and r2 is recorded once after the block (its point)."""
    need(concrete=True)
    from unicorn.arm_const import UC_ARM_REG_PC
    from fault_prop.stage3.step5_concrete import Fault
    _, _, dom, m = _program("it_fault", {0x0800000c: ["r2"]}, {0x0800000c})
    site, it = 0x08000008, 0x08000006
    r, w, inp = _run(m, dom, 3)
    assert r.status == "returned" and w[1] == 4 and r.records == [(0x0800000c, (4,))]
    r, w, inp = _run(m, dom, 3, Fault("skip"), site)
    assert (r.fault_reached, r.fault_injected) == (True, True)
    assert w[1] == inp["regs"]["r2"] and w[1] != 9, (w, inp["regs"]["r2"])
    r, w, _ = _run(m, dom, 3, Fault("reg-writeback", "r2", "flip", 16), site)
    assert w[1] == 4 ^ 16 and r.fault_injected and r.records == [(0x0800000c, (4 ^ 16,))]
    r, w, _ = _run(m, dom, 7, Fault("skip"), site)
    assert w[1] == 9 and not r.fault_reached and not r.fault_injected
    assert r.records == [(0x0800000c, (9,))]            # the slot did not run: still recorded
    # from a state saved at the IT instruction
    rng = random.Random(4)
    inp = dom.sample(rng)
    inp["elems"]["buf"][0] = 3
    uc = m.new(inp, m.image(inp, rng))
    pre = m.run(uc, 0x08000000, stop_site=it, stop_k=0)
    assert pre.status == "stopped" and uc.reg_read(UC_ARM_REG_PC) & ~1 == it
    assert pre.records == []
    ctx = uc.context_save()
    for manual in (False, True):
        for f, want in ((Fault("skip"), inp["regs"]["r2"]),
                        (Fault("reg-writeback", "r2", "flip", 1 << 20), 4 ^ (1 << 20)),
                        (Fault("none"), 4)):
            uc.context_restore(ctx)
            r = m.run(uc, it, fault=f, fault_site=site, manual=manual)
            b = inp["bases"]["buf"]
            got = int.from_bytes(bytes(uc.mem_read(b + 4, 4)), "little")
            assert got == want and r.records == [(0x0800000c, (want,))], (manual, f.label())


def test_flag_and_computation_inside_it_block():
    """At the converted adds.w in the last IT slot (r1 = 3, so r1 + 1 = 4: nzcv): a
    flipped Z shows in the state right after the slot (nZcv) and leaves r2 = 4; a
    computation fault on bit 31 gives r2 = 4 ^ 2^31 with N from the wrong result and
    C, V as computed (Nzcv)."""
    need(concrete=True)
    from fault_prop.stage3.step5_concrete import Fault
    _, _, dom, m = _program("it_flag", {0x08000008: ["r2"]}, {0x08000008})
    site = 0x08000008

    def nzcv(r):
        return r.post[2] >> 28
    r, w, _ = _run(m, dom, 3, Fault("none"), site, post=True)
    assert nzcv(r) == 0b0000 and w[1] == 4 and r.records == [(site, (4,))]
    r, w, _ = _run(m, dom, 3, Fault("flag", "Z", "flip", 1, 1), site, post=True)
    assert nzcv(r) == 0b0100 and w[1] == 4 and r.fault_injected
    r, w, _ = _run(m, dom, 3, Fault("computation", "r2", "flip", 1 << 31, nz=("N", "Z")), site,
                   post=True)
    assert nzcv(r) == 0b1000 and w[1] == 4 ^ (1 << 31) and r.records == [(site, (w[1],))]


def test_faults_in_every_it_slot():
    """ITTTT CC with adds.w in slots 1-3 (r1 = 3: no carry, every slot runs; golden
    buf[1..4] = 4, 5, 6, 7; r3-r5 start at 0). Runs stop at the IT instruction and
    run the block slot by slot, as the campaign does; r2-r5 are recorded once, after
    the block. A flipped C makes the later slots fail their condition: at slot 1 they
    all stay 0, at slot 2 r4 and r5, at slot 3 r5. A flipped N changes no condition.
    Computation on slot 2 (bit 31) sets N from the wrong result and keeps C, so slots
    3-4 still run. A skip of slot 2 leaves r3 at 0 and slots 3-4 still run (the IT
    state advances). Without a fault the slot-by-slot run equals the native run.
    (Natively, Unicorn tests a slot's condition before the hook that could flip the
    flag: the flipped C at slot 1 would change nothing.)"""
    need(concrete=True)
    from fault_prop.stage3.step5_concrete import Fault
    end = 0x08000018
    _, _, dom, m = _program("it_slots", {end: ["r2", "r3", "r4", "r5"]}, {end})
    it, s1, s2, s3 = 0x0800000a, 0x0800000c, 0x08000010, 0x08000014

    def outs(fault=None, site=s1, manual=True):
        rng = random.Random(4)
        inp = dom.sample(rng)
        inp["elems"]["buf"][0] = 3
        uc = m.new(inp, m.image(inp, rng))
        pre = m.run(uc, 0x08000000, stop_site=it, stop_k=0)
        assert pre.status == "stopped"
        r = m.run(uc, it, fault=fault or Fault("none"), fault_site=site, manual=manual,
                  post=True)
        assert r.status == "returned", r.status
        b = inp["bases"]["buf"]
        w = [int.from_bytes(bytes(uc.mem_read(b + 4 * i, 4)), "little") for i in range(1, 5)]
        assert r.records == [(end, tuple(w))], (r.records, w)
        return r, w

    flip = lambda f: Fault("flag", f, "flip", 1, 1)               # noqa: E731
    r0, w = outs(manual=False)
    r1, w1 = outs()
    assert w == w1 == [4, 5, 6, 7] and r0.records == r1.records and r0.final == r1.final
    assert outs(flip("C"), s1)[1] == [4, 0, 0, 0]
    assert outs(flip("C"), s1, manual=False)[1] == [4, 5, 6, 7]      # too late natively
    assert outs(flip("C"), s2)[1] == [4, 5, 0, 0]
    assert outs(flip("C"), s3)[1] == [4, 5, 6, 0]
    r, w = outs(flip("N"), s2)
    assert w == [4, 5, 6, 7] and r.post[2] >> 31 == 1 and r.fault_injected
    r, w = outs(Fault("computation", "r3", "flip", 1 << 31, nz=("N", "Z")), s2)
    assert w == [4, 5 ^ (1 << 31), 6, 7] and r.post[2] >> 31 == 1
    r, w = outs(Fault("skip"), s2)
    assert w == [4, 0, 6, 7] and r.fault_injected
    r, w = outs(Fault("reg-writeback", "r2", "flip", 1 << 4), s1)
    assert w == [4 ^ 16, 5, 6, 7]


def test_duplicate_fault_registers_and_models():
    """A register or a fault model named twice is refused (reg-file r0,r0,r1 ran
    every r0 fault twice while the summary, keyed by the fault's label, counted it
    once: 102 runs, 68 in per_fault, and a TPR of 66.67 % instead of 50 %), by
    fault_values and by the command line, with or without the campaign."""
    need()
    from fault_prop.stage1.step1_listing import load_listing
    from fault_prop.stage1.step2_lift import lift
    from fault_prop.stage3.faults import fault_values
    from fault_prop.stage3.step1_load import Stage3Error
    L = lift(load_listing("adds r0, r0, #1\n", 0x08000000))[0]
    assert len(fault_values(L, "reg-file", ("r0", "r1"))[1]) == 68
    try:
        fault_values(L, "reg-file", ("r0", "r0", "r1"))
    except Stage3Error as e:
        assert "r0 named more than once" in str(e), e
    else:
        raise AssertionError("duplicate register accepted")
    s = SNIPPETS["regfile_nop"]
    rc2, _, s2, _ = pipeline(s.path, s.stage1)
    for args, err_ in ((["--fault-regs", "r0,r0"], "--fault-regs: r0 given more than once"),
                       (["--fault-models", "reg-file,reg-file"],
                        "--fault-models: reg-file given more than once")):
        rc, _, _, err = stage3(s2, s.domain, ["--no-campaign"] + args)
        assert rc == 2 and err_ in err, (args, rc, err)


def test_unicorn_tests_declared():
    """A test that imports what needs Unicorn (step5_concrete, step6_campaign), or calls
    a helper that does, declares it with need(concrete=True), so that without Unicorn
    it is skipped instead of failing with ModuleNotFoundError; the campaign's plan
    (plan.py) and fault definitions (faults.py) need no Unicorn."""
    import ast
    tree = ast.parse(Path(__file__).read_text())
    heavy = ("step5_concrete", "step6_campaign")

    def imports(fn):
        return any(isinstance(n, ast.ImportFrom) and n.module and n.module.endswith(heavy)
                   or isinstance(n, ast.Import) and any(a.name.endswith(heavy) for a in n.names)
                   for n in ast.walk(fn))

    def calls(fn, names):
        return any(isinstance(n, ast.Call) and getattr(n.func, "id", None) in names
                   for n in ast.walk(fn))

    def concrete(fn):
        return any(isinstance(n, ast.Call) and getattr(n.func, "id", None) == "need" and
                   (any(k.arg == "concrete" and getattr(k.value, "value", False) is True
                        for k in n.keywords) or
                    any(getattr(a, "value", None) is True for a in n.args))
                   for n in ast.walk(fn))
    fns = [f for f in tree.body if isinstance(f, ast.FunctionDef)]
    helpers = {f.name for f in fns if not f.name.startswith("test_") and imports(f)}
    bad = [f.name for f in fns if f.name.startswith("test_")
           and (imports(f) or calls(f, helpers)) and not concrete(f)]
    assert not bad, bad
    import subprocess
    import fault_prop
    src = os.path.dirname(os.path.dirname(fault_prop.__file__))
    code = ("import sys; sys.modules['unicorn'] = None\n"
            "import fault_prop.stage3.plan, fault_prop.stage3.faults")
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                       env=dict(os.environ, PYTHONPATH=src + os.pathsep +
                                os.environ.get("PYTHONPATH", "")))
    assert r.returncode == 0, r.stderr


def test_sweep_plan():
    """Swept inputs are (execution, value) pairs, and a value is never tied to one
    execution. Values [0, 7] with K = 4 and 8 inputs: every value once, every
    execution twice, and the executions do not each get one residue class of the
    values (t mod K with sorted values gave execution k only k and k + 4). Two values
    and 32 executions: the full grid, 64 pairs (it used to be 2 inputs, so only
    executions 0 and 1). 3329 values, 32 executions, 4096 inputs: every value, every
    execution 128 times, distinct pairs."""
    need()
    from fault_prop.stage3.plan import sweep_coverage, sweep_plan
    plan = sweep_plan(list(range(8)), 8, 4, 8, random.Random(1))
    cv = sweep_coverage(plan, 8, 4)
    assert (cv["mode"], cv["values_covered"], cv["per_execution_min"],
            cv["per_execution_max"], cv["pairs_covered"]) == ("sampled", 8, 2, 2, 8)
    assert any(v % 4 != k for k, v in plan), plan
    plan = sweep_plan([0, 1], 2, 32, 4096, random.Random(1))
    assert sorted(plan) == [(k, v) for k in range(32) for v in (0, 1)]
    assert sweep_coverage(plan, 2, 32)["mode"] == "full"
    vals = list(range(-1664, 1665))
    plan = sweep_plan(vals, 3329, 32, 4096, random.Random(1))
    cv = sweep_coverage(plan, 3329, 32)
    assert (cv["mode"], cv["values_covered"], cv["executions_covered"],
            cv["pairs_covered"]) == ("sampled", 3329, 32, 4096)
    assert cv["per_execution_max"] - cv["per_execution_min"] <= 2, cv
    for n in (100, 3329, 3400, 3329 * 32 - 1):        # balanced and distinct at any size
        plan = sweep_plan(vals, 3329, 32, n, random.Random(n))
        cv = sweep_coverage(plan, 3329, 32)
        assert len(plan) == n == cv["pairs_covered"], n
        assert cv["per_execution_max"] - cv["per_execution_min"] <= 1, (n, cv)
    # the review's case: 2 values, 32 executions, 32 inputs - every execution once (the
    # block starts used to be only 0 and 1, so executions 17-31 were never tested)
    plan = sweep_plan([0, 1], 2, 32, 32, random.Random(1))
    assert sorted(k for k, _ in plan) == list(range(32))
    for m in (1, 2, 3, 5, 8, 31, 32, 33, 100):          # fewer or more values than executions
        for K in (1, 2, 7, 32, 33):
            for n in {1, K - 1, K, K + 1, m + 1, 3 * K, m * K // 2, m * K - 1} - {0}:
                if n >= m * K:
                    continue
                plan = sweep_plan(list(range(m)), m, K, n, random.Random(n + m + K))
                per, vc = [0] * K, [0] * m
                for k, v in plan:
                    per[k] += 1
                    vc[v] += 1
                used = [c for c in vc if c]
                assert len(set(plan)) == n, (m, K, n)
                assert max(per) - min(per) <= 1 and max(used) - min(used) <= 1, (m, K, n)
                assert sum(1 for c in per if c) == min(n, K), (m, K, n)
                assert len(used) == min(n, m), (m, K, n)


def test_campaign_memory_bounds():
    """Every campaign is kept until the end, so the faulty runs of all fault sites
    together are checked before the first one runs: effects.s has three sites (204,
    408 and 6 runs with 6 inputs), each under a limit of 500, together over it. The
    JSON writes the runs in batches (no list of all rows next to the campaign's own)
    and is the same JSON as before; the summary is one pass, kept until the runs
    change."""
    need(concrete=True)
    import fault_prop.stage3.step1_load as S1
    import fault_prop.stage3.plan as S6
    import fault_prop.stage3.step7_report as S7
    s = SNIPPETS["effects"]
    rc2, _, s2, _ = pipeline(s.path, s.stage1)
    args = ["--inputs", "6", "--max-steps", "3000"]
    old = S1.MAX_RUNS, S6.MAX_RUNS
    try:
        S1.MAX_RUNS = S6.MAX_RUNS = 500
        import fault_prop.stage3.cli as C
        C.MAX_RUNS = 500
        rc, _, d, err = stage3(s2, s.domain, args)
    finally:
        S1.MAX_RUNS, S6.MAX_RUNS = old
        C.MAX_RUNS = old[0]
    assert rc == 2 and "the campaigns of the 3 fault sites would make 618 faulty runs" in err, err
    calls = []
    orig = S7._write_runs
    try:
        S7._write_runs = lambda fh, runs, batch=8192: (calls.append(len(runs)),
                                                        orig(fh, runs, batch=7))
        rc, _, d, err = stage3(s2, s.domain, args)
    finally:
        S7._write_runs = orig
    assert rc == 0 and d["settings"]["planned_runs"] == 618, err
    assert calls == [len(c["runs"]) for c in d["campaigns"]] == [204, 408, 6]
    assert all(len(r) == 10 and isinstance(r[9], list) for c in d["campaigns"]
               for r in c["runs"])


def test_random_campaign_executions():
    """Random inputs fault the execution faulted least often so far among those the
    input's run has, ties at random (k = t mod executions always took 0-7 for 8
    inputs and a 32-iteration loop). random_executions.s with 64 inputs: every one of
    the 32 executions exactly twice. With counts that vary (a run executes the site 10
    or 3 times), the executions only the long runs reach are taken whenever such a run
    comes; coverage counts every observed execution, a never faulted one as 0."""
    need(concrete=True)
    from fault_prop.stage3.plan import pick_execution, random_coverage
    s = SNIPPETS["random_executions"]
    rc2, _, s2, _ = pipeline(s.path, s.stage1)
    rc, _, d, err = stage3(s2, s.domain, ["--inputs", "64"])
    assert rc == 0, err
    c = d["campaigns"][0]
    assert c["coverage"] == {"mode": "random", "executions_observed": 32,
                             "executions_covered": 32, "per_execution_min": 2,
                             "per_execution_max": 2}, c["coverage"]
    rng, counts = random.Random(4), {}
    for t in range(26):                                   # 13 long runs, 13 short ones
        k = pick_execution(10 if t % 2 else 3, counts, rng)
        counts[k] = counts.get(k, 0) + 1
    assert set(counts) == set(range(10)), counts       # 0-2 also get every short run
    assert all(counts[k] in (1, 2) for k in range(3, 10)), counts
    assert random_coverage({0: 2, 5: 1}, 8) == {
        "mode": "random", "executions_observed": 8, "executions_covered": 2,
        "per_execution_min": 0, "per_execution_max": 2}
    import fault_prop.stage3.cli as C                     # a built campaign is frozen
    with tempfile.TemporaryDirectory() as tmp:
        p2 = os.path.join(tmp, "s2.json")
        json.dump(s2, open(p2, "w"))
        r = C.analyse(p2, s.domain, inputs=8)
    assert r.campaigns and all(isinstance(x.runs, tuple) for x in r.campaigns)


def test_campaign_seed():
    """--campaign-seed changes the campaign alone (other inputs and fault executions:
    an independent test set for Stage 4) and keeps the analysis, so the invariants and
    probes are the very same; settings record both seeds (seed = the campaign's)."""
    need(concrete=True)
    s = SNIPPETS["random_executions"]
    rc2, _, s2, _ = pipeline(s.path, s.stage1)
    assert rc2 == 0
    runs = []
    for extra in ([], ["--campaign-seed", "12"]):
        rc, _, d, err = stage3(s2, s.domain, ["--inputs", "16"] + extra)
        assert rc == 0, err
        runs.append(d)
    a, b = runs
    assert a["probes"] == b["probes"] and a["invariants"] == b["invariants"]
    assert (a["settings"]["seed"], a["settings"]["analysis_seed"]) == (11, 11)
    assert (b["settings"]["seed"], b["settings"]["analysis_seed"]) == (12, 11)
    assert a["settings"]["sample_seed"] == b["settings"]["sample_seed"] == 21
    assert a["campaigns"][0]["runs"] != b["campaigns"][0]["runs"]
    assert not set(a["campaigns"][0]["input_fingerprints"]) & \
        set(b["campaigns"][0]["input_fingerprints"])


def test_execution_counts():
    """Passes per call (Stage 4's costs). A branch on loaded data, then `adds r3, r2, #2`
    where the two paths meet: symbolically that point has 2 passes over all paths, but
    a call passes it once (max_executions 1, once in every fault-free run); each side of
    the branch passes once on its own path and in the fault-free runs of the inputs that
    take it, the two sides together once per input; the site, before the branch, once.
    Every input has a fingerprint."""
    need(concrete=True)
    asm = """ldr    r1, [r0]
cmp    r1, #5
bgt.n  big
adds   r2, r1, #1
b.n    done
big:
subs   r2, r1, #6
done:
adds   r3, r2, #2
str    r3, [r0, #4]
bx     lr
"""
    domain = {"objects": {"buf": {"size": 8, "align": 4, "elements": {
        "type": "uint32", "range": [0, 10]}}}, "registers": {"r0": "buf"},
        "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0,
        "outputs": {"objects": ["buf"]}}
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "merge.s"
        src.write_text(asm)
        rc2, rep, s2, _ = pipeline(src, [["--fault", "0x08000000", "--noalias"]])
    assert rc2 == 0, rep
    rc, _, d, err = stage3(s2, domain, ["--inputs", "40"])
    assert rc == 0, err
    pts = {p["key"]: p for p in d["points"]}
    site, lo, hi, merge = (pts[0x08000000], pts[0x08000006], pts[0x0800000a],
                           pts[0x0800000c])
    assert d["symbolic"]["paths"] == 2
    once = {"runs": 40, "total": 40, "mean": 1.0, "max": 1, "histogram": {"1": 40}}
    assert (site["executions"], site["max_executions"]) == (1, 1)
    assert (merge["executions"], merge["max_executions"]) == (2, 1)
    assert site["golden_executions"] == merge["golden_executions"] == once
    for p in (lo, hi):
        assert (p["executions"], p["max_executions"]) == (1, 1)
        g = p["golden_executions"]
        assert g["runs"] == 40 and g["max"] == 1 and 0 < g["total"] < 40, g
    assert lo["golden_executions"]["total"] + hi["golden_executions"]["total"] == 40
    c = d["campaigns"][0]
    assert c["golden_executions"][str(0x08000006)] == {
        "0": 40 - lo["golden_executions"]["total"], "1": lo["golden_executions"]["total"]}
    assert len(c["input_fingerprints"]) == 40 and len(set(c["input_fingerprints"])) > 30


def test_input_fingerprint():
    """An input's fingerprint is its values: a register holding an object's address
    counts as that object (where the objects lie does not count), nor do the stack's
    bytes; an element, another register or the flags do."""
    need()
    from fault_prop.stage3.plan import input_fingerprint
    dom = load_domain({"objects": {"buf": {"size": 8, "align": 4, "elements": {
        "type": "uint32", "range": [0, 10]}}}, "registers": {"r0": "buf"},
        "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 16,
        "outputs": {"objects": ["buf"]}}, (0x08000000, 0x08000100), 20000)
    inp = dom.sample(random.Random(1))
    img = dom.memory_image(inp, random.Random(2))
    fp = input_fingerprint(dom, inp, img)
    moved = json.loads(json.dumps(inp))
    moved["bases"] = {"buf": inp["bases"]["buf"] + 64, "stack": inp["bases"]["stack"] - 64}
    moved["regs"]["r0"] = moved["bases"]["buf"]
    moved["regs"]["sp"] = moved["bases"]["stack"] + 16
    img2 = dom.memory_image(moved, random.Random(3))      # other stack bytes
    assert input_fingerprint(dom, moved, img2) == fp and len(fp) == 16
    for change in (("elems", "buf", 0), ("regs", "r1", None), ("nzcv", None, None)):
        other = json.loads(json.dumps(inp))
        if change[0] == "elems":
            other["elems"]["buf"][0] = (other["elems"]["buf"][0] + 1) % 11
        elif change[0] == "regs":
            other["regs"]["r1"] ^= 1
        else:
            other["nzcv"] ^= 1
        assert input_fingerprint(dom, other, img) != fp, change


def test_campaign_size_limit():
    """One size limit whatever --inputs says ('all', a number, the default): at most
    MAX_INPUTS inputs and MAX_RUNS faulty runs (all of a site's fault values; each
    run is kept for the detection matrix). entry_option.s sweeps buf[0] (10 values, 1
    execution): with the limits lowered, --inputs all and --inputs 8 are refused the
    same way, and 5 inputs x 34 fault values exceed 100 runs."""
    need(concrete=True)
    import fault_prop.stage3.plan as S6
    s = SNIPPETS["entry_option"]
    rc2, _, s2, _ = pipeline(s.path, s.stage1)
    base = ["--entry", "0x08000004", "--fault-models", "reg-writeback"]
    old = S6.MAX_INPUTS, S6.MAX_RUNS
    try:
        S6.MAX_INPUTS = 5
        for n in ("all", "8"):
            rc, _, _, err = stage3(s2, s.domain, base + ["--inputs", n])
            assert rc == 2 and "inputs (at most 5); lower --inputs" in err, (n, err)
        S6.MAX_INPUTS, S6.MAX_RUNS = old[0], 100
        rc, _, _, err = stage3(s2, s.domain, base + ["--inputs", "5"])
        assert rc == 2 and "5 inputs x 34 fault values = 170 faulty runs (at most 100" in err, err
    finally:
        S6.MAX_INPUTS, S6.MAX_RUNS = old
    rc, _, d, err = stage3(s2, s.domain, base + ["--inputs", "all"])
    assert rc == 0 and d["campaigns"][0]["coverage"]["mode"] == "full", err


def test_stratified_values():
    """A sample of a range holds its boundaries (ends and neighbours, 0, +-1, powers of
    two) and one value per stratum, sorted and distinct; a uint32 range is never
    listed (its cover values are a 4096-value sample)."""
    need()
    code = (0x08000000, 0x08000100)
    dom = load_domain({"objects": {"a": {"size": 512, "align": 2, "elements": {
        "type": "int16", "range": [-1664, 1664]}}, "u": {"size": 8, "elements": {
            "type": "uint32", "range": [0, 0xFFFFFFFF]}}},
        "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0}, code)
    a, u = dom.objects["a"], dom.objects["u"]
    v = a.sample_values(128, random.Random(1))
    assert len(v) == len(set(v)) == 128 and v == sorted(v)
    assert {-1664, -1663, -1, 0, 1, 1663, 1664, 1024, -1024, 1023} <= set(v)
    gaps = [y - x for x, y in zip(v, v[1:])]
    assert max(gaps) <= 2 * 3329 // (128 - len(a.boundaries())) + 1, max(gaps)
    assert a.sample_values(5000, random.Random(1)) == list(range(-1664, 1665))
    assert len(a.cover_values()) == 3329
    assert u.n_values == 1 << 32 and len(u.cover_values()) == 4096
    assert {0, 1, 0xFFFFFFFF, 0x80000000, 0x7FFFFFFF} <= set(u.cover_values())
    inp = dom.sample(random.Random(2), cover=7)
    assert len(inp["elems"]["u"]) == 2


def test_one_budget_per_run():
    """A run continued from a saved state gets what the prefix left of the budget:
    with max_steps = the whole run's length the golden continuation returns, with one
    instruction less it hangs (separate budgets would let both halves finish)."""
    need(concrete=True)
    from fault_prop.stage3.step5_concrete import Fault, Machine
    S2, _, dom, m = _program("effects")
    rng = random.Random(3)
    inp = dom.sample(rng)
    img = m.image(inp, rng)
    whole = m.run(m.new(inp, img), 0x08000000)
    assert whole.status == "returned"
    for steps, want in ((whole.steps, "returned"), (whole.steps - 1, "hung")):
        mm = Machine(S2.patched, dom, max_steps=steps)
        uc = mm.new(inp, img)
        pre = mm.run(uc, 0x08000000, stop_site=0x08000004, stop_k=3)
        assert pre.status == "stopped" and 0 < pre.steps < steps
        r = mm.run(uc, 0x08000004, fault=Fault("none"), fault_site=0x08000004,
                   budget=mm.max_steps - pre.steps)
        assert r.status == want, (steps, r.status)


def test_budget_boundary():
    """An instruction the step budget stops before it runs is neither observed nor
    faulted; what completed before it is kept. effects.s: movs, adds, then subs r3
    (a point) at 0x08000004. With a budget of 2 the subs never runs: no record of its
    point, the fault at it not reached, the run hangs. With 3 the subs completes and
    its record (r3 = 3) is kept, though the bne after it is stopped."""
    need(concrete=True)
    from fault_prop.stage3.step5_concrete import Fault
    S2, _, dom, m = _program("effects", {0x08000004: ["r3"]})
    rng = random.Random(3)
    inp = dom.sample(rng)
    img = m.image(inp, rng)
    r = m.run(m.new(inp, img), 0x08000000, budget=2)
    assert (r.status, r.records, r.steps) == ("hung", [], 2), (r.status, r.records)
    f = Fault("reg-writeback", "r3", "flip", 1)
    r = m.run(m.new(inp, img), 0x08000000, fault=f, fault_site=0x08000004, post=True,
              budget=2)
    assert r.status == "hung" and not r.fault_reached and not r.fault_injected and r.post is None
    r = m.run(m.new(inp, img), 0x08000000, budget=3)
    assert (r.status, r.records, r.steps) == ("hung", [(0x08000004, (3,))], 3), r.records
    r = m.run(m.new(inp, img), 0x08000000, fault=f, fault_site=0x08000004, post=True,
              budget=3)
    assert r.fault_reached and r.fault_injected and r.records == [(0x08000004, (2,))]


def test_it_budget_false_slot():
    """In the slot-by-slot run of an IT block, a slot whose condition fails needs no
    budget. it_budget.s: ITE EQ with r3 = 0; a budget of exactly the IT instruction
    and moveq completes the block (movne does not run), so the point after the block
    is recorded (r0 = r1) before the run stops at bx lr. The budget check used to come
    before the condition, so the run stopped at movne and lost that record."""
    need(concrete=True)
    from fault_prop.stage3.step5_concrete import Fault
    S2, _, dom, m = _program("it_budget", {0x08000006: ["r0"]}, {0x08000006})
    rng = random.Random(5)
    inp = dom.sample(rng)
    inp["regs"]["r3"] = 0
    img = m.image(inp, rng)
    uc = m.new(inp, img)
    pre = m.run(uc, 0x08000000, stop_site=0x08000002, stop_k=0)
    assert pre.status == "stopped" and pre.steps == 1
    r = m.run(uc, 0x08000002, fault=Fault("none"), fault_site=0x08000004, budget=2,
              manual=True)
    assert r.status == "hung" and r.steps == 2, (r.status, r.steps)
    assert r.records == [(0x08000006, (inp["regs"]["r1"] & 0xFFFFFFFF,))], r.records


def test_memory_data_injection():
    """Load corruption: the register gets the wrong data, memory keeps the right value.
    Store corruption: memory gets the wrong data. buf[0] = 3."""
    need(concrete=True)
    from fault_prop.stage3.step5_concrete import Fault
    _, _, dom, m = _program("memory_fault")
    r, w, _ = _run(m, dom, 3, Fault("memory-data", "0", "flip", 16, 32, access="read"),
                   0x08000000)
    assert w == [3, (3 ^ 16) + 1] and r.fault_injected
    r, w, _ = _run(m, dom, 3, Fault("memory-data", "0", "flip", 16, 32, access="write"),
                   0x08000004)
    assert w == [3, 4 ^ 16] and r.final["r1"] == 4 and r.fault_injected


def test_fault_models_refused():
    """A model that does not apply to the instruction is refused with the reason;
    models Stage 3 does not implement and unknown names are refused by name."""
    need(concrete=True)
    from fault_prop.stage3.faults import check_model, fault_values
    S2, lifted, _, _ = _program("memory_fault")
    L = {x.insn.addr: x for x in lifted}
    ldr, adds, st, bx = (L[a] for a in (0x08000000, 0x08000002, 0x08000004, 0x08000006))
    for ins, model, text in [
            (ldr, "computation", "memory access is not a computation"),
            (adds, "memory-data", "accesses no memory"),
            (ldr, "flag", "writes no flag"),
            (bx, "reg-writeback", "writes back no register"),
            (bx, "computation", "branch is not a computation"),
            (adds, "reg-file", "no register named")]:
        try:
            fault_values(ins, model)
        except Stage3Error as e:
            assert text in str(e), f"{model} at {ins.insn.text}: {e}"
        else:
            raise AssertionError(f"{model} at {ins.insn.text} accepted")
    assert [f.label() for f in fault_values(adds, "flag")[1]] == \
        ["flip N", "flip Z", "flip C", "flip V"]
    assert len(fault_values(st, "memory-data")[1]) == 34
    for name, text in [("pc", "not supported"), ("opcode", "not supported"),
                       ("data-flow", "unknown")]:
        try:
            check_model(name)
        except Stage3Error as e:
            assert text in str(e), e
        else:
            raise AssertionError(name)
    s = SNIPPETS["memory_fault"]
    rc, _, s2, _ = pipeline(s.path, s.stage1)
    rc, _, _, err = stage3(s2, s.domain, ["--fault-models", "computation"])
    assert rc == 2 and "memory access is not a computation" in err, err


def test_campaign_rates():
    """Only the output decides: output-corrupt and crash runs are faulty (positives);
    side-effect-corrupt and ineffective runs have the right output and count as
    fault-free (negatives), so detecting them is a false positive. Rates (TPR, FPR,
    precision, accuracy) are per model over the runs that reached the fault, for all
    probes together and per probe as if it were the only check; a detection without
    an activated fault is counted (it is an error)."""
    need()
    from fault_prop.stage3.faults import Campaign, Fault, FaultRun
    c = Campaign(0x10, "adds r0, #1", "reg-writeback", "x", ["r0"],
                 [Fault("reg-writeback", "r0", "flip", 1)], 1, "test")
    rows = [(True, True, True, "output-corrupt", [1]),               # TP
            (True, True, True, "crash", []),                          # FN
            (True, True, True, "side-effect-corrupt", [1]),           # FP
            (True, True, True, "ineffective", [1, 2]),                # FP
            (True, True, False, "ineffective", []),                   # TN
            (False, False, False, "ineffective", [])]                 # not reached
    c.runs = [FaultRun(i, 0, None, 0, *r) for i, r in enumerate(rows)]
    c.probe_ids = [1, 2, 3]                    # probe 3 flags no run: it still has a row
    sm = c.summary()
    assert (sm["attempted"], sm["activated"], sm["faulty"], sm["correct_output"]) == (5, 4, 2, 3)
    assert (sm["tp"], sm["fn"], sm["fp"], sm["tn"]) == (1, 1, 2, 1)
    assert (sm["tpr"], sm["fpr"], sm["precision"], sm["accuracy"]) == (0.5, 2 / 3, 1 / 3, 0.4)
    assert sm["per_probe"] == {
        1: {"tp": 1, "fn": 1, "fp": 2, "tn": 1, "tpr": 0.5, "fpr": 2 / 3,
            "precision": 1 / 3, "accuracy": 0.4, "unique_tp": 1},
        2: {"tp": 0, "fn": 2, "fp": 1, "tn": 2, "tpr": 0.0, "fpr": 1 / 3,
            "precision": 0.0, "accuracy": 0.4, "unique_tp": 0},
        3: {"tp": 0, "fn": 2, "fp": 0, "tn": 3, "tpr": 0.0, "fpr": 0.0,
            "precision": None, "accuracy": 0.6, "unique_tp": 0}}
    assert sm["per_fault"]["r0 flip bit 0"] == {"runs": 5, "activated": 4, "faulty": 2,
                                                "tp": 1, "fp": 2}
    assert not sm["effects"]["side-effect-corrupt"]["faulty"] and sm["effects"]["crash"]["faulty"]
    assert sm["detected_not_activated"] == 0
    c.runs.append(FaultRun(9, 0, None, 0, True, True, False, "ineffective", [1]))
    assert c.summary()["detected_not_activated"] == 1


def test_summary_never_stale():
    """The review's case: one output-corrupt run that probe 1 detects (TPR 100 %);
    with the detection taken away the summary says 0 %, not the kept 100 %. While
    the runs are a list nothing is kept; once frozen (campaign() freezes them) they
    are a tuple of tuples, which nothing changes in place, and a new tuple is a new
    summary. Every call returns a copy. rates(probes) evaluates any probe set
    without a cache (for Stage 4) and agrees with the summary."""
    need()
    from fault_prop.stage3.faults import Campaign, Fault, FaultRun
    c = Campaign(0x10, "adds r0, #1", "reg-writeback", "x", ["r0"],
                 [Fault("reg-writeback", "r0", "flip", 1)], 1, "test")
    c.probe_ids = [1, 2]
    c.runs = [FaultRun(0, 0, None, 0, True, True, True, "output-corrupt", (1,))]
    assert c.summary()["tpr"] == 1.0
    c.runs[0] = c.runs[0]._replace(detected_by=())
    assert c.summary()["tpr"] == 0.0                      # used to stay 1.0
    sm = c.summary()
    sm["tpr"], sm["per_probe"][1]["tp"] = 7, 99           # the caller's copy only
    assert c.summary()["tpr"] == 0.0 and c.summary()["per_probe"][1]["tp"] == 0
    c.runs = [FaultRun(0, 0, None, 0, True, True, True, "output-corrupt", (1,)),
              FaultRun(1, 0, None, 0, True, True, True, "ineffective", (2,))]
    c.freeze()
    assert isinstance(c.runs, tuple) and c.summary()["tpr"] == 1.0
    try:
        c.runs[0] = c.runs[0]._replace(detected_by=())
    except TypeError:
        pass
    else:
        raise AssertionError("a frozen run was replaced")
    c.runs = (c.runs[0]._replace(detected_by=()), c.runs[1])
    assert c.summary()["tpr"] == 0.0                      # a new tuple, a new summary
    c.golden_runs = 5
    assert c.summary()["inputs"] == 5                     # so are new counters
    assert c.rates({1, 2}) == {k: c.summary()[k] for k in
                               ("tp", "fn", "fp", "tn", "tpr", "fpr", "precision", "accuracy")}
    r2 = c.rates({2})
    assert (r2["tp"], r2["fp"]) == (0, 1) and \
        {k: v for k, v in c.summary()["per_probe"][2].items() if k != "unique_tp"} == r2


def test_refuses_unverified_stage2():
    """A Stage-2 result whose patched program failed (or skipped) verification is refused."""
    need()
    s = SNIPPETS["range_bounds"]
    rc, _, s2, _ = pipeline(s.path, s.stage1)
    assert rc == 0
    s2["verification"]["ok"] = False
    rc, _, _, err = stage3(s2, s.domain, ["--no-campaign"])
    assert rc == 2 and "verification" in err, err


# ---------------------------------------------------------------------- examples
def _poly(args):
    rc, rep, s2, _ = pipeline(EXAMPLES / "poly_tomsg_O3.dis", [["--fault", "0x32", "--noalias"]])
    assert rc == 0, rep
    return stage3(s2, str(EXAMPLES / "domain.json"), args)


POLY_O3 = [   # derived by hand: a in [-1664, 1664], lr0 = 2a + 1665 in [-1663, 4993], odd;
              # unsigned: the smallest non-negative and the largest negative value (lr0 = 1
              # at a = -832, lr0 = -1 at a = -833, times the chain's constant)
    "0x32 lr -1663 4993 0x1 0xffffffff 0x1=0x1",                  # 2a + 1665
    "0x36 r4 -104769 314559 0x3f 0xffffffc1 0x1=0x1",             # 63 lr0
    "0x3a lr -26819201 80522111 0x3eff 0xffffc101 0x1=0x1",       # 16127 lr0
    "0x3e lr -134096005 402610555 0x13afb 0xfffec505 0x1=0x1",    # 80635 lr0
    "0x42 lr 0 31 0x0 0x1f 0x0=0x0 | bit 3 = bit 2; bit 4 = bit 3",  # >> 27: 0..2 or 31
    "0x46 lr 0 2 0x0 0x2 0x1=0x0",                                # & 2: 0 or 2
    "0x4a r3 0 3 0x0 0x3 0x0=0x0",
    "0x70 r3 0 7 0x0 0x7 0x0=0x0",
    "0x96 r3 0 15 0x0 0xf 0x0=0x0",
    "0xbc r3 0 31 0x0 0x1f 0x0=0x0",
    "0xe4 r3 0 63 0x0 0x3f 0x0=0x0",
    "0x10a r3 0 127 0x0 0x7f 0x0=0x0",
    "0x12c r3 0 2047 0x0 0x7ff 0x0=0x0 | bit 10 = bit 9; bit 9 = bit 8",  # | {0, 1, 15} << 7
]


def test_poly_tomsg_invariants():
    """poly_tomsg O3, fault 0x32: one path, 13 candidate points (the site and the 12
    register-writing instructions of its slice; all but the site also write flags,
    so they have passive probes) passed 32 times each; every invariant as derived by
    hand (POLY_O3) and as in the README's table."""
    need()
    rc, report, d, err = _poly(["--no-campaign"])
    assert rc == 0, err
    assert d["symbolic"]["paths"] == 1 and d["symbolic"]["passes"] == 13 * 32
    want = dict(parse_invariant(x) for x in POLY_O3)
    got = _invariants(d)
    assert got == want, f"\n{_show(got)}\nexpected\n{_show(want)}"
    assert all(iv["tight"] for iv in d["invariants"])
    assert [p["key"] for p in d["points"] if p["flags"]] == [k for k, _ in want][1:]
    # output bits: only bit 28 of 80635 lr0 decides the message bit (lsr #27, and #2),
    # and the product's low 29 bits need only the low 29 bits of lr0 (carries go up);
    # each message bit then goes through orr into the strb (8 bits); no flag of the
    # chain is read (the loop's cmp sets its own)
    assert {(iv["point"], iv["reg"]): iv["output_mask"] for iv in d["invariants"]} == \
        dict(zip(want, POLY_O3_OUT_BITS)), [hex(iv["output_mask"]) for iv in d["invariants"]]
    proj = {(iv["point"], iv["reg"]): invariant_of(iv["projection"]) for iv in d["invariants"]}
    assert proj == dict(parse_invariant(x) for x in POLY_O3_OUT), \
        "\n".join(f"{k[0]:#x} {k[1]} {v}" for k, v in proj.items())
    assert [p["output_flags"] for p in d["points"]] == [""] * 13
    assert d["settings"]["probe_mode"] == "combined"   # every register is narrowed: the
    fam = [p["family"] for p in d["probes"]]           # original 93 and 51 output-sensitive
    assert (fam.count("original"), fam.count("projected"), fam.count("both")) == (93, 51, 0)
    assert not [p for p in d["probes"] if p["kind"] == "flags" and p["family"] != "original"]
    assert sum(1 for x in d["dropped_probes"] if "passive" in x[1]) == 12
    P = {(p["point"], p["what"]): p for p in d["probes"]}
    p = P[(0x32, "(lr << 3) in [-13304, 39944]")]
    assert p["lines"][0] == "lsl.w r12, lr, #3" and p["check"] == "bhi"
    p = P[(0x32, "(lr << 3) bit 3 = 1")]
    assert p["lines"] == ["lsl.w r4, lr, #3", "tst r4, #8"] and p["check"] == "beq"
    assert p["scratch"] == ["r4"] and p["scratch_free"] and p["bytes"] == 8
    assert not [p for p in d["probes"] if p["point"] in (0x3e, 0x42, 0x12c)   # every value
                and p["family"] == "projected"]
    table = (EXAMPLES / "README.md").read_text()
    text = {p["key"]: p["text"] for p in d["points"]}
    for iv in d["invariants"]:
        row = _readme_row(iv, text)
        assert row in table, f"README table lacks {row}"
        row = _readme_out_row(iv, text)
        assert row in table, f"README table lacks {row}"


POLY_O3_OUT_BITS = [0x1FFFFFFF, 0x1FFFFF, 0x1FFFFFFF, 0x10000000, 0x2, 0xFF] + [0xFF] * 7
POLY_O3_OUT = [   # the fields top-aligned, by hand: lr0 = 2a + 1665 in [-1663, 4993], odd
    "0x32 lr -13304 39944 0x8 0xfffffff8 0x8=0x8",          # lr0 << 3 = 8 lr0
    "0x36 r4 -214566912 644216832 0x1f800 0xfffe0800 0x800=0x800",   # 63 lr0 << 11
    "0x3a lr -214553608 644176888 0x1f7f8 0xfffe0808 0x8=0x8",       # 16127 lr0 << 3
    "0x3e lr -2147483648 0 0x0 0x80000000 0x0=0x0",          # bit 28: both values
    "0x42 lr -2147483648 0 0x0 0x80000000 0x0=0x0",          # bit 1: both values
    "0x46 lr 0 33554432 0x0 0x2000000 0x1000000=0x0",        # {0, 2} << 24
    "0x4a r3 0 50331648 0x0 0x3000000 0x0=0x0",              # [0, 3] << 24
    "0x70 r3 0 117440512 0x0 0x7000000 0x0=0x0",
    "0x96 r3 0 251658240 0x0 0xf000000 0x0=0x0",
    "0xbc r3 0 520093696 0x0 0x1f000000 0x0=0x0",
    "0xe4 r3 0 1056964608 0x0 0x3f000000 0x0=0x0",
    "0x10a r3 0 2130706432 0x0 0x7f000000 0x0=0x0",
    "0x12c r3 -2147483648 2130706432 0x0 0xff000000 0x0=0x0",   # the low byte: any value
]


def _family(d: dict, fam: str) -> set:
    """Ids of the probes in a set (original or projected; 'both' is in each)."""
    return {p["id"] for p in d["probes"] if p["family"] in (fam, "both")}


def _flagged_by(c: dict, ids: set, label: str) -> list[tuple[int, bool]]:
    """(faulty, flagged by one of ids) of each run of the fault value label."""
    i = c["faults"].index(label)
    return [(r[8], bool(ids & set(r[9]))) for r in c["runs"] if r[3] == i]


def _readme_out_row(iv: dict, text: dict) -> str:
    o = iv["projection"]
    s, u = o["signed"], o["unsigned"]
    own = o["known_mask"] & ~o["implied_mask"]
    rel = [f"bit {i} {'=' if eq else '!='} bit {j}" for i, j, eq in o["bit_relations"]]
    known = f"bits {own:#x} = {o['known_value'] & own:#x}" if own else "-"
    return (f"| `{iv['point']:#06x}` | {iv['reg']} | {iv['output_mask']:#x} | `{o['expr']}` | "
            f"[{s[0]}, {s[1]}] | [{u[0]:#x}, {u[1]:#x}] | {known} | {'; '.join(rel) or '-'} |")


def _readme_row(iv: dict, text: dict) -> str:
    s, u = iv["signed"], iv["unsigned"]
    own = iv["known_mask"] & ~iv["implied_mask"]
    rel = [f"bit {i} {'=' if eq else '!='} bit {j}" for i, j, eq in iv["bit_relations"]]
    rel += [r["text"] for r in iv["relations"]]
    uns = "any" if u == [0, MASK] else f"[{u[0]:#x}, {u[1]:#x}]"
    known = f"bits {own:#x} = {iv['known_value'] & own:#x}" if own else "-"
    return (f"| `{iv['point']:#06x}` | `{text[iv['point']]}` | {iv['reg']} | "
            f"[{s[0]}, {s[1]}] | {uns} | {known} | {'; '.join(rel) or '-'} |")


def test_poly_tomsg_campaign():
    """poly_tomsg O3 at 0x32, campaigns over 128 inputs (skip, reg-writeback): no
    fault-free run flagged, every run reached and injected, no detection without an
    activated fault, the matrices add up (overall and per probe); every skip leaves
    lr even and is caught by tst lr, #1 (TPR 100%); write-back faults are caught by
    the range at the site and more by all probes together; the 128 coefficient values
    are a stratified sample of the whole range with its boundaries."""
    need(concrete=True)
    rc, report, d, err = _poly(["--inputs", "128", "--fault-models", "skip,reg-writeback"])
    assert rc == 0, report + err
    _check_campaigns("poly_tomsg", d)
    assert [c["model"] for c in d["campaigns"]] == ["skip", "reg-writeback"]
    for c, n in zip(d["campaigns"], (1, 34)):
        assert c["summary"]["runs"] == 128 * n
    ids = {(p["point"], p["what"]): p["id"] for p in d["probes"]}
    skip = d["campaigns"][0]["summary"]
    assert skip["tpr"] == 1.0 and \
        skip["per_probe"][str(ids[(0x32, "(lr << 3) bit 3 = 1")])]["tpr"] == 1.0
    wb = d["campaigns"][1]["summary"]
    rng_ = wb["per_probe"][str(ids[(0x32, "(lr << 3) in [-13304, 39944]")])]
    assert 0 < rng_["tp"] < wb["tp"] < wb["faulty"] and wb["fp"] > 0
    proj, orig = _family(d, "projected"), _family(d, "original")
    c = d["campaigns"][1]                # bits 29-31 of lr never reach the message: those
    for b in (29, 30, 31):               # flips are right-output runs, which the original
        rows = _flagged_by(c, proj, f"lr flip bit {b}")   # set flags (the whole-register
        assert rows == [(0, False)] * 128, b              # range) and the output-sensitive
        assert _flagged_by(c, orig, f"lr flip bit {b}") == [(0, True)] * 128   # set does not
    assert _flagged_by(c, proj, "lr flip bit 28") == [(1, True)] * 128
    bf = wb["by_family"]                 # the same TP, fewer false alarms; all probes
    assert bf["projected"]["tp"] == bf["original"]["tp"] == wb["tp"]   # together = original
    assert bf["projected"]["fp"] < bf["original"]["fp"] == wb["fp"]
    ops = {r[2] for r in d["campaigns"][1]["runs"]}       # stratified, not the first 128
    assert len(ops) == 128 and {-1664, -1663, -1, 0, 1, 1663, 1664} <= ops
    assert max(ops) - min(ops) == 3328
    cv = d["campaigns"][1]["coverage"]                     # 4 inputs per execution
    assert (cv["mode"], cv["executions_covered"], cv["per_execution_min"],
            cv["per_execution_max"], cv["values_covered"], cv["pairs"]) == \
        ("sampled", 32, 4, 4, 128, 32 * 3329)
    ks = {}
    for r in d["campaigns"][0]["runs"]:
        ks.setdefault(r[1], set()).add(r[2] % 32)
    assert any(len(v) > 1 for v in ks.values())           # no execution tied to a residue


DECOMPOSE_O3 = [   # derived by hand, and by brute force over every a in [0, Q - 1]:
                   # Q = 8380417, 2 GAMMA2 = 523776
    "0x06 r3 0 67108800 0x0 0x3ffffc0 0x0=0x0",          # ((a + 127) >> 7) * 1025
    "0x0a r3 2097152 69205952 0x200000 0x41fffc0 0x0=0x0",  # + 2^21
    "0x0e r3 0 15 0x0 0xf 0x0=0x0",                      # a1 = bits 22-25 (16 -> 0)
    "0x12 r2 -15345 0 0x0 0xfffffc01 0x3f0=0x0 | bit 10 = bit 0",   # -1023 a1
    "0x16 r1 -261887 8380416 0x0 0xffffffff 0x0=0x0 | bit 20 = bit 19; bit 21 = bit 20; "
    "bit 22 = bit 21",                                   # a - a1 * 2 GAMMA2
    "0x1a r12 -4202496 4439807 0x3bc100 0xffc3deff 0x0=0x0 | r12 = 4177920 - r1",
    "0x22 r12 -4190208 4452095 0x3bf100 0xffc40eff 0x0=0x0 | r12 = 4190208 - r1",
    "0x2a r2 0 8380417 0x0 0x7fe001 0x1ffe=0x0 | bit 13 = bit 0; bit 14 = bit 13; "
    "bit 15 = bit 14; bit 16 = bit 15; bit 17 = bit 16; bit 18 = bit 17; bit 19 = bit 18; "
    "bit 20 = bit 19; bit 21 = bit 20; bit 22 = bit 21",  # 0 or Q
    "0x2e r1 -261888 261888 0x0 0xffffffff 0x0=0x0",     # a0 in [-GAMMA2, GAMMA2]
    "0x32 r0 0 15 0x0 0xf 0x0=0x0 | r0 = r3",            # return a1
]


DECOMPOSE_OUT_BITS = [0x3FFFFFF, 0x3C00000, MASK, 0x7FFFFF, MASK, MASK, 0x80000000, MASK,
                      MASK, MASK]
DECOMPOSE_OUT = [   # the fields top-aligned, by hand: r3 = 1025 m, m = (a + 127) >> 7
    "0x06 r3 -2147420096 2147481600 0x0 0xfffff000 0x0=0x0",   # bits 0-25: 64 r3; signed:
    # the largest 1025 m below 2^25 (m = 32736) and the smallest at or above (32737)
    "0x0a r3 -2147483648 1879048192 0x0 0xf0000000 0x0=0x0",   # bits 22-25 = a1: all 16
    "0x12 r2 -7856640 0 0x0 0xfff80200 0x7e000=0x0 | bit 19 = bit 9",  # -1023 a1 << 9
    "0x22 r12 -2147483648 0 0x0 0x80000000 0x0=0x0",          # its sign: both values
]


def test_decompose():
    """Dilithium decompose (GAMMA2 = (Q-1)/32, -O3, -mslow-flash-data) with the fault
    at 0x6 (a1 * 1025): every invariant as derived by hand (DECOMPOSE_O3: the
    output a0 lies in [-GAMMA2, GAMMA2], a1 in [0, 15], the mask is 0 or Q); campaigns
    over 256 inputs (reg-writeback, skip, computation): no fault-free run flagged, and
    every faulty run detected. Output bits: a1 * 1025 matters only in bits 0-25
    (ubfx takes bits 22-25 of the sum, carries come from below), r2 = -1023 a1 in bits
    0-22 (lsl #9 into the 32-bit r1), r12 in its sign (asr #31); every field's
    invariant by hand (DECOMPOSE_OUT); the relations through r12's sign and r3 (dead
    after movs r0, r3) are not probed, the one at 0x1a is; no flag is read, so no
    passive probe. Flips of r3's bits 26-31 at the site never change the output and
    no probe flags them; skips raise no false alarm."""
    need(concrete=True)
    rc, rep, s2, _ = pipeline(DECOMPOSE / "decompose_O3.dis", [["--fault", "0x6", "--noalias"]])
    assert rc == 0, rep
    rc, report, d, err = stage3(s2, str(DECOMPOSE / "domain.json"),
                                ["--inputs", "256", "--fault-models", "reg-writeback,skip,computation"])
    assert rc == 0, report + err
    want = dict(parse_invariant(x) for x in DECOMPOSE_O3)
    got = _invariants(d)
    assert got == want, f"\n{_show(got)}\nexpected\n{_show(want)}"
    assert [iv["output_mask"] for iv in d["invariants"]] == DECOMPOSE_OUT_BITS
    proj = {(iv["point"], iv["reg"]): invariant_of(iv["projection"]) for iv in d["invariants"]
            if iv["projection"]}
    assert proj == dict(parse_invariant(x) for x in DECOMPOSE_OUT), proj
    assert [(p["family"], p["what"]) for p in d["probes"] if p["kind"] == "relation"] == [
        ("both", "r12 = 4177920 - r1"), ("original", "r12 = 4190208 - r1"),
        ("projected", "r12 = 4190208 - r1 on (r12 & 0x80000000)"), ("both", "r0 = r3")]
    assert not [p for p in d["probes"] if p["family"] == "projected" and (
        p["kind"] == "flags" or p["point"] == 0xa)]
    _check_campaigns("decompose", d)
    proj = _family(d, "projected")
    for c in d["campaigns"]:
        sm = c["summary"]
        assert sm["faulty"] > 0 and sm["tpr"] == 1.0, c["model"]
        assert sm["by_family"]["projected"]["tpr"] == sm["by_family"]["original"]["tpr"] == 1.0
    by = {c["model"]: c["summary"]["by_family"] for c in d["campaigns"]}
    assert by["skip"]["projected"]["fp"] == 0 < by["skip"]["original"]["fp"], by["skip"]
    assert by["reg-writeback"]["projected"]["fpr"] < 0.01 < by["reg-writeback"]["original"]["fpr"]
    for c in d["campaigns"]:
        if c["model"] in ("reg-writeback", "computation"):
            for b in range(26, 32):
                assert _flagged_by(c, proj, f"r3 flip bit {b}") == [(0, False)] * 256, (c, b)
    table = (DECOMPOSE / "README.md").read_text()
    text = {p["key"]: p["text"] for p in d["points"]}
    for iv in d["invariants"]:
        row = _readme_row(iv, text)
        assert row in table, f"README table lacks {row}"
        if iv["projection"]:
            row = _readme_out_row(iv, text)
            assert row in table, f"README table lacks {row}"


if __name__ == "__main__":
    sys.exit(run_all(globals()))
