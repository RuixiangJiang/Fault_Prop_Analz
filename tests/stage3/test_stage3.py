"""Stage 3 tests.

    python -m pytest tests/stage3            (or: python tests/stage3/test_stage3.py)

Snippets (tests/stage3/snippets): each runs through Stage 1, Stage 2 and Stage 3, and
every monitor point's benign set (and its unconfirmed values) must equal the one in
its header, derived by hand from the input domain. With unicorn, the run is repeated
with the checks (witness replay, benign sweep) and a small fault campaign, which must
pass. Among them: external calls that can reach the caller's frame through sp + r1
or a pointer stored in an object (refused), one that provably cannot, stack
arguments, GE flags changed by a callee, a stray store outside an object that the
next faulty run must not see, and flag-setting instructions in every slot of an IT
block. The other tests: the symbolic P-code semantics against Unicorn on random
states, every domain check, sampled inputs against the symbolic constraints,
stratified samples, a solver 'unknown' at a branch, the Unicorn properties the
concrete runs rely on, fault injection in every IT slot and into memory accesses
against hand-computed results (natively and slot by slot), one step budget per
whole run, the refusal of fault models that do not apply, the campaign rates (only
the output decides), the refusal of unverified Stage-2 results, and poly_tomsg O3 at
0x32 (the benign sets of the README, checks, and reduced campaigns). Needs z3-solver
and arm-none-eabi binutils (Stage 2 assembles the s-forms); the concrete parts need
unicorn.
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
from tests.stage3.cases import SNIPPETS, parse_nzcv               # noqa: E402

if HAVE_Z3:
    from fault_prop.stage3 import cli as cli3                     # noqa: E402
    from fault_prop.stage3.step1_load import Stage3Error, load_domain  # noqa: E402
    from fault_prop.stage3.step3_benign import nzcv_text           # noqa: E402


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


def _sets(d: dict) -> dict[int, set[int]]:
    return {m["addr"]: set(m["benign"]) for m in d["monitors"]}


def _show(sets: dict[int, set[int]]) -> str:
    return "; ".join(f"{a:#x} " + ",".join(nzcv_text(v) for v in sorted(s))
                     for a, s in sorted(sets.items()))


def _snippet_test(name, concrete):
    def t():
        need(concrete)
        s = SNIPPETS[name]
        rc2, rep2, s2, _ = pipeline(s.path, s.stage1)
        assert rc2 == 0, f"{name}: stage 2 failed\n{rep2}"
        args = list(s.stage3) + (["--random-runs", "100", "--inputs", "40"] if concrete
                                 else ["--no-check", "--no-campaign"])
        rc, report, d, err = stage3(s2, s.domain, args)
        if s.error:
            assert rc == 2 and s.error in err, f"{name}: expected error {s.error!r}, got {rc} {err}"
            return
        assert rc == 0, f"{name}: exit code {rc}\n{report}\n{err}"
        got = _sets(d)
        assert got == s.benign, f"{name}: benign sets {_show(got)}; expected {_show(s.benign)}"
        un = {m["addr"]: set(m["unconfirmed"]) for m in d["monitors"] if m["unconfirmed"]}
        assert un == s.unconfirmed, f"{name}: unconfirmed {_show(un)}; expected " \
            f"{_show(s.unconfirmed)}"
        assert all(m["complete"] for m in d["monitors"]), name
        assert all(m["exact"] == (m["addr"] not in un) for m in d["monitors"]), name
        for text in s.expect:
            assert text in report, f"{name}: report lacks {text!r}"
        for expr in s.json:
            assert eval(expr, {}, {"d": d}), f"{name}: JSON check failed: {expr}"
        if concrete:
            assert d["ok"] and d["checks"]["ok"], f"{name}: checks failed\n{report}"
            for c in d["campaigns"]:
                sm = c["summary"]
                assert not c["golden_outside"] and not c["golden_violated"], name
                assert sm["detected_not_activated"] == 0, f"{name}: detection without fault"
                assert sm["attempted"] == sm["injected"] == len(c["runs"]), name
            for expr in s.campaign:
                assert eval(expr, {}, {"d": d}), f"{name}: campaign check failed: {expr}"
    kind = "checks and campaign" if concrete else "benign sets"
    t.__name__ = f"test_{'concrete' if concrete else 'snippet'}_{name}"
    t.__doc__ = f"snippet {name} ({kind}): {SNIPPETS[name].desc}"
    return t


for _n in SNIPPETS:
    globals()[f"test_snippet_{_n}"] = _snippet_test(_n, False)
    if not SNIPPETS[_n].error:
        globals()[f"test_concrete_{_n}"] = _snippet_test(_n, True)


def test_nzcv_text():
    """NZCV letters: bit 3 = N ... bit 0 = V, upper case = set, and back."""
    need()
    assert nzcv_text(0b1010) == "NzCv" and nzcv_text(0) == "nzcv" and nzcv_text(15) == "NZCV"
    assert all(parse_nzcv(nzcv_text(v)) == v for v in range(16))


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
        (EXAMPLES / f).read_text() for f in ("poly_tomsg_O0.dis", "poly_tomsg_O3.dis")]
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
        sx = SymExec([L], dom, set())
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


def _program(name):
    """Stage-2 result of a snippet: (Stage2Input, lifted, domain, Machine)."""
    from fault_prop.stage1.step2_lift import lift
    from fault_prop.stage3.step1_load import load_stage2
    from fault_prop.stage3.step4_concrete import Machine
    s = SNIPPETS[name]
    rc, rep, s2, _ = pipeline(s.path, s.stage1)
    assert rc == 0, rep
    tmp = tempfile.mkdtemp()
    json.dump(s2, open(os.path.join(tmp, "s2.json"), "w"))
    S2 = load_stage2(os.path.join(tmp, "s2.json"))
    code = (min(i.addr for i in S2.patched), max(i.end for i in S2.patched))
    dom = load_domain(s.domain, code)
    return S2, lift(S2.patched), dom, Machine(S2.patched, dom, [m["addr"] for m in S2.monitors])


def _run(m, dom, buf0, fault=None, site=None, nzcv=0):
    rng = random.Random(4)
    inp = dom.sample(rng)
    inp["elems"]["buf"][0] = buf0
    inp["nzcv"] = nzcv
    uc = m.new(inp, m.image(inp, rng))
    r = m.run(uc, 0x08000000, fault=fault, fault_site=site)
    base = inp["bases"]["buf"]
    words = [int.from_bytes(bytes(uc.mem_read(base + 4 * i, 4)), "little") for i in (0, 1)]
    return r, words, inp


def test_unicorn_probe():
    """The installed Unicorn behaves as the concrete runs assume: IT blocks (hooks,
    register writes, NOP patches) and Q / GE readable from XPSR in a hook."""
    need(concrete=True)
    from fault_prop.stage3.step4_concrete import _asm_probe
    assert all(_asm_probe().values()), _asm_probe()


def test_injection_inside_it_block():
    """Faults at the first slot of an ITE block, each against the hand-computed result:
    golden buf[1] = buf[0] + 1; skip leaves r2's input value and the else slot does not
    run; a write-back flip changes the stored value; with buf[0] >= 5 the slot does
    not execute and the fault is not reached. Stopping at the IT instruction and
    continuing from the saved state, natively or slot by slot, gives the same
    results."""
    need(concrete=True)
    from unicorn.arm_const import UC_ARM_REG_PC
    from fault_prop.stage3.step4_concrete import Fault
    _, _, dom, m = _program("it_fault")
    site, it = 0x08000008, 0x08000006
    r, w, inp = _run(m, dom, 3)
    assert r.status == "returned" and w[1] == 4
    r, w, inp = _run(m, dom, 3, Fault("skip"), site)
    assert (r.fault_reached, r.fault_injected) == (True, True)
    assert w[1] == inp["regs"]["r2"] and w[1] != 9, (w, inp["regs"]["r2"])
    r, w, _ = _run(m, dom, 3, Fault("reg-writeback", "r2", "flip", 16), site)
    assert w[1] == 4 ^ 16 and r.fault_injected
    r, w, _ = _run(m, dom, 7, Fault("skip"), site)
    assert w[1] == 9 and not r.fault_reached and not r.fault_injected
    # from a state saved at the IT instruction
    rng = random.Random(4)
    inp = dom.sample(rng)
    inp["elems"]["buf"][0] = 3
    uc = m.new(inp, m.image(inp, rng))
    pre = m.run(uc, 0x08000000, stop_site=it, stop_k=0)
    assert pre.status == "stopped" and uc.reg_read(UC_ARM_REG_PC) & ~1 == it
    ctx = uc.context_save()
    for manual in (False, True):
        for f, want in ((Fault("skip"), inp["regs"]["r2"]),
                        (Fault("reg-writeback", "r2", "flip", 1 << 20), 4 ^ (1 << 20)),
                        (Fault("none"), 4)):
            uc.context_restore(ctx)
            r = m.run(uc, it, fault=f, fault_site=site, manual=manual)
            b = inp["bases"]["buf"]
            got = int.from_bytes(bytes(uc.mem_read(b + 4, 4)), "little")
            assert got == want, (manual, f.label())


def test_flag_and_computation_inside_it_block():
    """At the converted adds.w in the last IT slot (r1 = 3, so r1 + 1 = 4: nzcv): a
    flipped Z is what the monitor reads (nZcv); a computation fault on bit 31 gives
    r2 = 4 ^ 2^31 with N from the wrong result and C, V as computed (Nzcv)."""
    need(concrete=True)
    from fault_prop.stage3.step4_concrete import Fault
    _, _, dom, m = _program("it_flag")
    site = 0x08000008
    r, w, _ = _run(m, dom, 3)
    assert (site, 0b0000) in r.records and w[1] == 4
    r, w, _ = _run(m, dom, 3, Fault("flag", "Z", "flip", 1, 1), site)
    assert (site, 0b0100) in r.records and w[1] == 4 and r.fault_injected
    r, w, _ = _run(m, dom, 3, Fault("computation", "r2", "flip", 1 << 31, nz=("N", "Z")), site)
    assert (site, 0b1000) in r.records and w[1] == 4 ^ (1 << 31)


def test_faults_in_every_it_slot():
    """ITTTT CC with adds.w in slots 1-3 (r1 = 3: no carry, every slot runs; golden
    buf[1..4] = 4, 5, 6, 7; r3-r5 start at 0). Runs stop at the IT instruction and
    run the block slot by slot, as the campaign does. A flipped C makes the later
    slots fail their condition: at slot 1 they all stay 0, at slot 2 r4 and r5, at
    slot 3 r5. A flipped N changes no condition (only the monitor's value).
    Computation on slot 2 (bit 31) sets N from the wrong result and keeps C, so slots
    3-4 still run. A skip of slot 2 leaves r3 at 0 and slots 3-4 still run (the IT
    state advances). Without a fault the slot-by-slot run equals the native run.
    (Natively, Unicorn tests a slot's condition before the hook that could flip the
    flag: the flipped C at slot 1 would change nothing.)"""
    need(concrete=True)
    from fault_prop.stage3.step4_concrete import Fault
    _, _, dom, m = _program("it_slots")
    it, s1, s2, s3 = 0x0800000a, 0x0800000c, 0x08000010, 0x08000014

    def outs(fault=None, site=s1, manual=True):
        rng = random.Random(4)
        inp = dom.sample(rng)
        inp["elems"]["buf"][0] = 3
        uc = m.new(inp, m.image(inp, rng))
        pre = m.run(uc, 0x08000000, stop_site=it, stop_k=0)
        assert pre.status == "stopped"
        r = m.run(uc, it, fault=fault or Fault("none"), fault_site=site, manual=manual)
        assert r.status == "returned", r.status
        b = inp["bases"]["buf"]
        return r, [int.from_bytes(bytes(uc.mem_read(b + 4 * i, 4)), "little")
                   for i in range(1, 5)]

    flip = lambda f: Fault("flag", f, "flip", 1, 1)               # noqa: E731
    r0, w = outs(manual=False)
    r1, w1 = outs()
    assert w == w1 == [4, 5, 6, 7] and r0.records == r1.records and r0.final == r1.final
    assert outs(flip("C"), s1)[1] == [4, 0, 0, 0]
    assert outs(flip("C"), s1, manual=False)[1] == [4, 5, 6, 7]      # too late natively
    assert outs(flip("C"), s2)[1] == [4, 5, 0, 0]
    assert outs(flip("C"), s3)[1] == [4, 5, 6, 0]
    r, w = outs(flip("N"), s2)
    assert w == [4, 5, 6, 7] and (s2, 0b1000) in r.records and r.fault_injected
    r, w = outs(Fault("computation", "r3", "flip", 1 << 31, nz=("N", "Z")), s2)
    assert w == [4, 5 ^ (1 << 31), 6, 7] and (s2, 0b1000) in r.records
    r, w = outs(Fault("skip"), s2)
    assert w == [4, 0, 6, 7] and r.fault_injected and s2 not in [a for a, _ in r.records]
    r, w = outs(Fault("reg-writeback", "r2", "flip", 1 << 4), s1)
    assert w == [4 ^ 16, 5, 6, 7]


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
    from fault_prop.stage3.step4_concrete import Fault, Machine
    S2, _, dom, m = _program("effects")
    rng = random.Random(3)
    inp = dom.sample(rng)
    img = m.image(inp, rng)
    whole = m.run(m.new(inp, img), 0x08000000)
    assert whole.status == "returned"
    for steps, want in ((whole.steps, "returned"), (whole.steps - 1, "hung")):
        mm = Machine(S2.patched, dom, [x["addr"] for x in S2.monitors], max_steps=steps)
        uc = mm.new(inp, img)
        pre = mm.run(uc, 0x08000000, stop_site=0x08000004, stop_k=3)
        assert pre.status == "stopped" and 0 < pre.steps < steps
        r = mm.run(uc, 0x08000004, fault=Fault("none"), fault_site=0x08000004,
                   budget=mm.max_steps - pre.steps)
        assert r.status == want, (steps, r.status)


def test_memory_data_injection():
    """Load corruption: the register gets the wrong data, memory keeps the right value.
    Store corruption: memory gets the wrong data. buf[0] = 3."""
    need(concrete=True)
    from fault_prop.stage3.step4_concrete import Fault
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
    from fault_prop.stage3.step5_campaign import check_model, fault_values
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
    rc, _, _, err = stage3(s2, s.domain, ["--no-check", "--fault-models", "computation"])
    assert rc == 2 and "memory access is not a computation" in err, err


def test_campaign_rates():
    """Only the output decides: output-corrupt and crash runs are faulty (positives);
    side-effect-corrupt and ineffective runs have the right output and count as
    fault-free (negatives), so detecting them is a false positive. Rates (TPR, FPR,
    precision, accuracy) are per model over the runs that reached the fault, and per
    monitor point as if it were the only check; a detection without an activated
    fault is counted (it is an error)."""
    need()
    from fault_prop.stage3.step4_concrete import Fault
    from fault_prop.stage3.step5_campaign import Campaign, FaultRun
    c = Campaign(0x10, "adds r0, #1", "reg-writeback", "x", ["r0"],
                 [Fault("reg-writeback", "r0", "flip", 1)], 1, "test")
    rows = [(True, True, True, "output-corrupt", [0x20]),            # TP
            (True, True, True, "crash", []),                          # FN
            (True, True, True, "side-effect-corrupt", [0x20]),        # FP
            (True, True, True, "ineffective", [0x20, 0x24]),          # FP
            (True, True, False, "ineffective", []),                   # TN
            (False, False, False, "ineffective", [])]                 # not reached
    c.runs = [FaultRun(i, 0, None, 0, *r) for i, r in enumerate(rows)]
    sm = c.summary()
    assert (sm["attempted"], sm["activated"], sm["faulty"], sm["correct_output"]) == (5, 4, 2, 3)
    assert (sm["tp"], sm["fn"], sm["fp"], sm["tn"]) == (1, 1, 2, 1)
    assert (sm["tpr"], sm["fpr"], sm["precision"], sm["accuracy"]) == (0.5, 2 / 3, 1 / 3, 0.4)
    assert sm["per_monitor"] == {
        0x20: {"tp": 1, "fn": 1, "fp": 2, "tn": 1, "tpr": 0.5, "fpr": 2 / 3,
               "precision": 1 / 3, "accuracy": 0.4, "unique_tp": 1},
        0x24: {"tp": 0, "fn": 2, "fp": 1, "tn": 2, "tpr": 0.0, "fpr": 1 / 3,
               "precision": 0.0, "accuracy": 0.4, "unique_tp": 0}}
    assert sm["per_fault"]["r0 flip bit 0"] == {"runs": 5, "activated": 4, "faulty": 2,
                                                "tp": 1, "fp": 2}
    assert not sm["effects"]["side-effect-corrupt"]["faulty"] and sm["effects"]["crash"]["faulty"]
    assert sm["detected_not_activated"] == 0
    c.runs.append(FaultRun(9, 0, None, 0, True, True, False, "ineffective", [0x20]))
    assert c.summary()["detected_not_activated"] == 1


def test_refuses_unverified_stage2():
    """A Stage-2 result whose patched program failed (or skipped) verification is refused."""
    need()
    s = SNIPPETS["range_bounds"]
    rc, _, s2, _ = pipeline(s.path, s.stage1)
    assert rc == 0
    s2["verification"]["ok"] = False
    rc, _, _, err = stage3(s2, s.domain, ["--no-check", "--no-campaign"])
    assert rc == 2 and "verification" in err, err


POLY_O3 = {   # some benign sets of poly_tomsg O3 (examples/poly_tomsg/README.md)
    0x02: "nzCv",                     # subs r2, r0, #1: msg - 1, msg in SRAM
    0x04: "nzcv",                     # adds.w ip, r1, #512
    0x08: "nZcv",                     # movs r0, #0
    0x2e: "nzcv,nZcv,NzCv",           # movs.w lr, lr, lsl #1: 2a, a in [-1664, 1664]
    0x36: "nzCv,Nzcv",                # rsbs r4, lr, lr, lsl #6: 63 lr
    0x3e: "nzcv,NzCv",                # adds.w lr, lr, lr, lsl #2: 5 lr
    0x42: "nzcv,nzCv,nZcv,nZCv",      # movs.w lr, lr, lsr #27
    0x130: "nzCv,nZCv",               # cmp ip, r1: loop end
}


def _poly(args):
    rc, rep, s2, _ = pipeline(EXAMPLES / "poly_tomsg_O3.dis", [["--fault", "0x32", "--noalias"]])
    assert rc == 0, rep
    return stage3(s2, str(EXAMPLES / "domain.json"), args)


def test_poly_tomsg_benign_sets():
    """poly_tomsg O3, fault 0x32, Barrett-reduced input: one path, 1731 monitor
    executions, 57 monitor points with 154 benign values, all exact; spot values
    derived by hand, and every set as in the README's table."""
    need()
    rc, report, d, err = _poly(["--no-check", "--no-campaign"])
    assert rc == 0, err
    sets = _sets(d)
    assert d["symbolic"]["paths"] == 1 and d["symbolic"]["monitor_executions"] == 1731
    assert len(sets) == 57 and sum(map(len, sets.values())) == 154, _show(sets)
    assert all(m["exact"] for m in d["monitors"])
    for a, vals in POLY_O3.items():
        assert sets[a] == {parse_nzcv(v) for v in vals.split(",")}, f"{a:#x}: {_show({a: sets[a]})}"
    # the README's table lists the same sets
    table = (EXAMPLES / "README.md").read_text()
    for m in d["monitors"]:
        row = f"| `{m['addr']:#06x}` | `{m['text']}` | {m['origin']} | {m['executions']} | " + \
            " ".join(f"`{v}`" for v in m["benign_text"]) + " |"
        assert row in table, f"README table lacks {row}"


def test_poly_tomsg_checks_and_campaign():
    """poly_tomsg O3: witness replay and benign sweep pass; campaigns over 128 inputs,
    one per model (skip, reg-writeback): no golden run flagged, every run reached and
    injected, no detection without an activated fault, TP + FN = faulty runs and
    FP + TN = runs with the right output (overall and per monitor), some faulty runs
    detected, the faulted register's next use (0x36) among the detectors, and the 128
    coefficient values a stratified sample of the whole range with its boundaries."""
    need(concrete=True)
    rc, report, d, err = _poly(["--random-runs", "50", "--inputs", "128",
                                "--fault-models", "skip,reg-writeback"])
    assert rc == 0, report + err
    assert d["checks"]["ok"] and d["checks"]["replayed"] == 154
    assert [c["model"] for c in d["campaigns"]] == ["skip", "reg-writeback"]
    for c, n in zip(d["campaigns"], (1, 34)):
        sm = c["summary"]
        assert not c["golden_outside"] and sm["runs"] == 128 * n
        assert sm["attempted"] == sm["injected"] == sm["runs"]
        assert sm["detected_not_activated"] == 0
        assert sm["tp"] + sm["fn"] == sm["faulty"] and sm["fp"] + sm["tn"] == sm["correct_output"]
        assert sm["faulty"] + sm["correct_output"] == sm["attempted"]
    sm = d["campaigns"][1]["summary"]
    assert 0 < sm["tp"] < sm["faulty"] and sm["fp"] > 0
    assert sm["per_monitor"]["0x36"]["tp"] > 0
    pm = sm["per_monitor"]["0x36"]
    assert pm["tp"] + pm["fn"] == sm["faulty"] and pm["fp"] + pm["tn"] == sm["correct_output"]
    ops = {r[2] for r in d["campaigns"][1]["runs"]}       # stratified, not the first 128
    assert len(ops) == 128 and {-1664, -1663, -1, 0, 1, 1663, 1664} <= ops
    assert max(ops) - min(ops) == 3328


if __name__ == "__main__":
    sys.exit(run_all(globals()))
