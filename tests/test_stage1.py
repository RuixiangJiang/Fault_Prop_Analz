"""Stage 1 regression tests. Run:  python3 tests/test_stage1.py   (or pytest tests/)

Each case: plain assembly, faulted address, model, expected set of affected
addresses. Plain-assembly cases need arm-none-eabi binutils; the objdump case
does not.
"""
from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from stage1.step1_listing import find_tool, load_listing           # noqa: E402
from stage1.step2_lift import lift                                  # noqa: E402
from stage1.step3_cfg import CFG                                    # noqa: E402
from stage1.step4_domain import expand_regs                         # noqa: E402
from stage1.step5_slice import run_slice                            # noqa: E402
from stage1.step6_report import s1                                  # noqa: E402

HAVE_BINUTILS = all(find_tool("arm-none-eabi-" + t) for t in ("as", "ld", "objdump"))


def affected(src, fault, model="data", regs="", noalias=False):
    insns = load_listing(src)
    lifted = lift(insns)
    cfg = CFG.build(lifted)
    k = next(i.idx for i in insns if i.addr == fault)
    res = run_slice(lifted, cfg, k, model, expand_regs(regs) if regs else (), noalias)
    return {lifted[j].insn.addr for j in res.affected()}, res


CASES = {
    # ------------------------------------------------------------- the user's example
    "example": ("""
0x08000480: LDR   R0, [R4]
0x08000482: ADD.W R1, R0, #1
0x08000486: ADD.W R2, R0, #2
0x0800048A: ADD.W R3, R0, #3
0x0800048E: MOV.W R5, #10
0x08000492: ADD.W R6, R1, R2
""", 0x08000480, "data", {}, {0x08000482, 0x08000486, 0x0800048A, 0x08000492}),

    # ------------------------------------------------------------- redefinition kills taint
    "kill": ("""
0x08000480: LDR   R0, [R4]
0x08000482: MOV.W R0, #0
0x08000486: ADD.W R7, R0, #1
""", 0x08000480, "data", {}, set()),

    # ------------------------------------------------------------- memory: same base, offsets
    "memory_conservative": ("""
0x08000480: LDR R0, [R4]
0x08000482: STR R0, [R4, #8]
0x08000484: LDR R6, [R4, #8]
0x08000486: LDR R7, [R4, #12]
0x08000488: LDR R1, [R5]
""", 0x08000480, "data", {}, {0x08000482, 0x08000484, 0x08000488}),
    "memory_noalias": ("""
0x08000480: LDR R0, [R4]
0x08000482: STR R0, [R4, #8]
0x08000484: LDR R6, [R4, #8]
0x08000486: LDR R7, [R4, #12]
0x08000488: LDR R1, [R5]
""", 0x08000480, "data", {"noalias": True}, {0x08000482, 0x08000484}),

    # ------------------------------------------------------------- flags -> branch -> control region
    "control": ("""
0x08000480: LDR   R0, [R4]
0x08000482: CMP   R0, #3
0x08000484: BEQ   0x0800048A
0x08000486: MOVS  R6, #1
0x08000488: ADDS  R5, R5, #1
0x0800048A: ADD.W R7, R6, #0
0x0800048E: ADD.W R2, R3, #4
""", 0x08000480, "data", {}, {0x08000482, 0x08000484, 0x08000486, 0x08000488, 0x0800048A}),

    # ------------------------------------------------------------- IT-block predication
    "it_block": ("""
0x08000480: LDR   R0, [R4]
0x08000482: CMP   R0, #0
0x08000484: IT    EQ
0x08000486: MOVEQ R1, #5
0x08000488: ADD.W R2, R1, #1
0x0800048C: ADD.W R3, R5, #1
""", 0x08000480, "data", {}, {0x08000482, 0x08000486, 0x08000488}),

    # ------------------------------------------------------------- loop; flags overwritten by subs
    "loop": ("""
0x08000480: LDR   R0, [R4]
0x08000482: MOVS  R3, #0
0x08000484: ADDS  R3, R3, R0
0x08000486: SUBS  R5, R5, #1
0x08000488: BNE   0x08000484
0x0800048A: ADD.W R6, R3, #0
0x0800048E: ADD.W R7, R5, #0
""", 0x08000480, "data", {}, {0x08000484, 0x0800048A}),

    # ------------------------------------------------------------- ANDS rewrites N,Z but keeps V
    "partial_flags": ("""
0x08000480: ADDS  R1, R0, #1
0x08000482: ANDS  R2, R3
0x08000484: IT    VS
0x08000486: MOVVS R5, #1
0x08000488: IT    EQ
0x0800048A: MOVEQ R6, #1
""", 0x08000480, "skip", {}, {0x08000486}),

    # ------------------------------------------------------------- post-increment: op-level precision
    "post_increment": ("""
0x08000480: STR   R5, [R0]
0x08000482: LDR.W R1, [R0], #4
0x08000486: ADD.W R2, R0, #0
0x0800048A: ADD.W R3, R1, #0
""", 0x08000480, "skip", {}, {0x08000482, 0x0800048A}),

    # ------------------------------------------------------------- data fault on a load with writeback
    "load_writeback_data": ("""
0x08000480: LDR.W R1, [R2], #4
0x08000484: ADD.W R3, R2, #0
0x08000488: ADD.W R5, R1, #0
""", 0x08000480, "data", {}, {0x08000488}),
    "load_writeback_skip": ("""
0x08000480: LDR.W R1, [R2], #4
0x08000484: ADD.W R3, R2, #0
0x08000488: ADD.W R5, R1, #0
""", 0x08000480, "skip", {}, {0x08000484, 0x08000488}),

    # ------------------------------------------------------------- AAPCS call
    "call": ("""
0x08000480: LDR   R0, [R4]
0x08000482: BL    0x08000800
0x08000486: ADD.W R6, R1, #0
0x0800048A: ADD.W R7, R4, #0
""", 0x08000480, "data", {}, {0x08000482, 0x08000486}),

    # ------------------------------------------------------------- explicit register corruption
    "regs_model": ("""
0x08000480: CMP   R0, #3
0x08000482: IT    EQ
0x08000484: MOVEQ R1, #1
0x08000486: ADDS  R2, R3, #1
""", 0x08000480, "regs", {"regs": "ZR"}, {0x08000484}),

    # ------------------------------------------------------------- -O0 spill/reload: pointer reloaded
    # from the stack before each use; the second load of msg[0] must see the
    # tainted byte even with --noalias (store-to-load forwarding keeps 'r0@in')
    "spill_reload_noalias": ("""
0x08000480: STR   R0, [SP, #4]
0x08000482: LDR   R1, [R4]
0x08000484: LDR   R3, [SP, #4]
0x08000486: STRB  R1, [R3, #0]
0x08000488: LDR   R2, [SP, #4]
0x0800048A: LDRB  R5, [R2, #0]
0x0800048C: LDR   R6, [SP, #8]
""", 0x08000482, "data", {"noalias": True}, {0x08000486, 0x0800048A}),

    # ------------------------------------------------------------- DSP SIMD: SLEIGH reads 2-byte
    # pieces of a 4-byte temporary; taint must survive the size change
    "dsp_halfwords": ("""
0x08000480: LDR    R2, [R0]
0x08000482: UADD16 R3, R2, R4
0x08000486: ADD.W  R5, R3, #0
0x0800048A: ADD.W  R6, R4, #0
""", 0x08000480, "data", {}, {0x08000482, 0x08000486}),

    # ------------------------------------------------------------- LSLS by a nonzero constant: the new
    # C comes from the shifted register only; a tainted old C must not leak through
    "lsl_carry_not_from_old_c": ("""
0x08000480: ADDS  R1, R0, #1
0x08000482: LSLS  R2, R3, #3
0x08000484: ADD.W R5, R2, #0
""", 0x08000480, "skip", {}, set()),

    # ------------------------------------------------------------- review cases (Dec 2026)
    # a pointer reloaded in every loop iteration: [r4] from iteration k and [r4, #4]
    # from iteration k+1 can be the same word, so the reload must see the store
    "loop_reloaded_pointer_noalias": ("""
0x08000480: LDR   R6, [R1]
0x08000482: LDR.W R4, [R0], #4
0x08000486: LDR   R5, [R4, #4]
0x08000488: STR   R6, [R4]
0x0800048A: SUBS  R7, #1
0x0800048C: BNE   0x08000482
0x0800048E: ADD.W R8, R5, #0
""", 0x08000480, "data", {"noalias": True}, {0x08000482, 0x08000486, 0x08000488, 0x0800048E}),

    # --noalias separates only snippet-entry registers: r4 and r5 are loaded
    # pointers and may be equal even though r0 != r1
    "equal_loaded_pointers_noalias": ("""
0x08000480: LDR R2, [R6]
0x08000482: LDR R4, [R0]
0x08000484: LDR R5, [R1]
0x08000486: STR R2, [R4]
0x08000488: LDR R3, [R5]
""", 0x08000480, "data", {"noalias": True}, {0x08000486, 0x08000488}),

    # skipped branch: the fall-through loop has a predecessor (itself) but is
    # reached only through the skip; the dataflow must follow that edge
    "skip_branch_into_loop": ("""
0x08000480: B.N   0x0800048A
0x08000482: MOVS  R0, #1
0x08000484: CMP   R2, #0
0x08000486: BNE   0x08000482
0x08000488: B.N   0x0800048A
0x0800048A: ADD.W R3, R0, #1
""", 0x08000480, "skip", {}, {0x08000482, 0x08000484, 0x08000486, 0x08000488, 0x0800048A}),

    # skipped IT: the predicated MOVS runs unconditionally (and sets flags)
    "skip_it": ("""
0x08000480: CMP   R0, #0
0x08000482: IT    EQ
0x08000484: MOVEQ R1, #5
0x08000486: ADD.W R2, R1, #1
0x0800048A: ADD.W R3, R4, #1
""", 0x08000482, "skip", {}, {0x08000484, 0x08000486}),

    # ------------------------------------------------------------- skipped unconditional branch
    "skip_branch": ("""
0x08000480: B.N   0x08000486
0x08000482: MOVS  R1, #7
0x08000484: MOVS  R2, #8
0x08000486: ADD.W R3, R1, R2
""", 0x08000480, "skip", {}, {0x08000482, 0x08000484, 0x08000486}),
}

OBJDUMP_EXAMPLE = """
08000480 <start>:
 8000480:	6820      	ldr	r0, [r4, #0]
 8000482:	f100 0101 	add.w	r1, r0, #1
 8000486:	f100 0202 	add.w	r2, r0, #2
 800048a:	f100 0303 	add.w	r3, r0, #3
 800048e:	f04f 050a 	mov.w	r5, #10
 8000492:	eb01 0602 	add.w	r6, r1, r2
"""


def _run_case(name):
    src, fault, model, opts, expect = CASES[name]
    got, _ = affected(src, fault, model, opts.get("regs", ""), opts.get("noalias", False))
    return got, expect


def test_objdump_input():
    got, res = affected(OBJDUMP_EXAMPLE, 0x08000480)
    assert got == {0x08000482, 0x08000486, 0x0800048A, 0x08000492}, sorted(map(hex, got))
    assert [res.lifted[k].insn.addr for k in s1(res)] == sorted(got)


def _make(name):
    def t():
        if not HAVE_BINUTILS:
            raise unittest.SkipTest("arm-none-eabi binutils not found")
        got, expect = _run_case(name)
        assert got == expect, f"{name}: got {sorted(map(hex, got))} expected {sorted(map(hex, expect))}"
    t.__name__ = f"test_{name}"
    return t


for _n in CASES:
    globals()[f"test_{_n}"] = _make(_n)


if __name__ == "__main__":
    fails = skips = 0
    tests = [("objdump_input", test_objdump_input)] + [(n, globals()[f"test_{n}"]) for n in CASES]
    for n, fn in tests:
        try:
            fn()
            print(f"PASS  {n}")
        except unittest.SkipTest as e:
            skips += 1
            print(f"SKIP  {n}: {e}")
        except AssertionError as e:
            fails += 1
            print(f"FAIL  {n}: {e}")
    ran = len(tests) - skips
    print(f"\n{ran - fails}/{ran} passed" + (f", {skips} skipped (no arm-none-eabi binutils; "
          "see --toolchain-dir / ARM_TOOLCHAIN_BIN)" if skips else ""))
    sys.exit(1 if fails else 0)
