"""Stage 3 tests.

    python -m pytest tests/stage3            (or: python tests/stage3/test_stage3.py)

Snippets (tests/stage3/snippets): each runs through Stage 1, Stage 2 and Stage 3, and
every monitor point's benign set must equal the one in its header, derived by hand
from the input domain. With unicorn, the run is repeated with the checks (witness
replay, benign sweep) and a small fault campaign, which must pass. The other tests:
the symbolic P-code semantics against Unicorn on random states (every instruction
of the Stage-1 snippets and of poly_tomsg), the domain checks, the refusal of
unverified Stage-2 results, and poly_tomsg O3 at 0x32 (the benign sets of the README,
checks, and a reduced campaign). Needs z3-solver and arm-none-eabi binutils (Stage 2
assembles the s-forms); the concrete parts need unicorn.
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
        for text in s.expect:
            assert text in report, f"{name}: report lacks {text!r}"
        for expr in s.json:
            assert eval(expr, {}, {"d": d}), f"{name}: JSON check failed: {expr}"
        if concrete:
            assert d["ok"] and d["checks"]["ok"], f"{name}: checks failed\n{report}"
            assert all(not c["golden_outside"] for c in d["campaigns"]), name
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
    """Domain errors: an object that fits no memory region, overlapping fixed bases,
    an element range outside its type, an unknown register name."""
    need()
    base = {"objects": {"a": {"size": 16, "align": 4}}, "registers": {"r0": "a"},
            "memory": [["0x20000000", "0x2000ffff"]], "stack_bytes": 0}
    load_domain(base, (0x08000000, 0x08000100))
    for change, text in [
            ({"memory": [["0x20000000", "0x20000020"]]}, "no placement"),
            ({"objects": {"a": {"size": 4, "elements": {"type": "int8", "range": [-200, 3]}}}},
             "outside"),
            ({"registers": {"r0": "a", "r15": 3}}, "register"),
            ({"registers": {"r0": "b"}}, "object")]:
        try:
            load_domain({**base, **change}, (0x08000000, 0x08000100))
        except Stage3Error as e:
            assert text in str(e), f"{change}: {e}"
        else:
            raise AssertionError(f"{change}: accepted")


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
    """poly_tomsg O3: witness replay and benign sweep pass; a campaign over 128 inputs
    has no detection of a golden run, detects some effective runs, and the faulted
    register's next use (0x36) is among the detectors."""
    need(concrete=True)
    rc, report, d, err = _poly(["--random-runs", "50", "--inputs", "128"])
    assert rc == 0, report + err
    assert d["checks"]["ok"] and d["checks"]["replayed"] == 154
    c = d["campaigns"][0]
    sm = c["summary"]
    assert not c["golden_outside"] and sm["runs"] == 128 * 35
    assert 0 < sm["detected_effective"] <= sm["effective"]
    assert "0x36" in sm["per_monitor"]


if __name__ == "__main__":
    sys.exit(run_all(globals()))
