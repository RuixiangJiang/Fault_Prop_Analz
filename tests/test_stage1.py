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

    # ------------------------------------------------------------- review round 2 (Dec 2026)
    # [r4, #-2] is r4 + 0xfffffffe: a 4-byte store there covers the byte at [r4]
    "negative_offset_overlap": ("""
ldr   r0, [r1]
str.w r0, [r4, #-2]
ldrb  r2, [r4]
add.w r3, r2, #1
""", 0x08000000, "data", {}, {0x08000002, 0x08000006, 0x08000008}),

    # ANDS with a shifted register: C = r0[31]; SLEIGH omits that write (Ghidra #6568)
    "ands_shifter_carry": ("""
ldr    r0, [r4]
cmp    r3, r3
ands.w r1, r2, r0, lsl #1
adc.w  r5, r6, r7
add.w  r8, r5, #1
""", 0x08000000, "data", {}, {0x08000004, 0x08000008, 0x0800000C}),

    # a call that runs or not depending on a corrupted branch may write any memory
    "call_under_corrupted_branch": ("""
ldr    r4, [r0]
cmp    r4, #0
beq.n  join
bl     0x08000800
join:
ldr.w  r5, [r8]
add.w  r6, r5, #1
""", 0x08000000, "data", {}, {0x08000002, 0x08000004, 0x08000006, 0x0800000A, 0x0800000E}),

    # indirect jump to a constant target inside the snippet
    "bx_constant_target": ("""
ldr   r0, [r4]
adr.w r3, target
orr.w r3, r3, #1
bx    r3
target:
add.w r1, r0, #1
add.w r2, r1, #1
""", 0x08000000, "data", {}, {0x0800000C, 0x08000010}),

    # skipped IT: the predicated beq becomes an unconditional b
    "skip_it_with_branch": ("""
cmp    r0, #0
it     eq
beq.n  target
mov.w  r4, #1
target:
add.w  r5, r4, #1
""", 0x08000002, "skip", {}, {0x08000004, 0x08000006, 0x0800000A}),

    # skipped branch closes a loop (start -> b.n done skipped -> add -> b.n start)
    "skip_closes_loop": ("""
start:
ldr   r4, [r0]
b.n   done
add.w r0, r0, #4
b.n   start
done:
ldr   r5, [r4]
add.w r6, r5, #1
""", 0x08000002, "skip", {}, {0x08000000, 0x08000004, 0x08000008, 0x0800000A, 0x0800000C}),

    # the faulted instruction cannot run: nothing is affected
    "unreachable_fault": ("""
b.n   done
dead:
ldr   r0, [r4]
done:
add.w r1, r0, #1
""", 0x08000002, "data", {}, set()),

    # strb overwrites byte 0 of the corrupted word with a clean value
    "partial_overwrite": ("""
ldr   r0, [r1]
str   r0, [r4]
movs  r2, #0
strb  r2, [r4]
ldrb  r5, [r4]
ldrb  r6, [r4, #1]
add.w r7, r5, #1
add.w r8, r6, #1
""", 0x08000000, "data", {}, {0x08000002, 0x0800000A, 0x08000010}),

    # x ^ x and x - x are 0 whatever x is
    "self_cancelling": ("""
ldr   r0, [r4]
eor.w r1, r0, r0
sub.w r2, r0, r0
add.w r3, r1, #1
add.w r5, r2, #1
add.w r6, r0, #1
""", 0x08000000, "data", {}, {0x08000012}),

    # data fault on a store corrupts the stored word
    "store_data_fault": ("""
str   r0, [r4]
ldr   r1, [r4]
add.w r2, r1, #1
""", 0x08000000, "data", {}, {0x08000002, 0x08000004}),

    # ------------------------------------------------------------- review round 3 (Dec 2026)
    # --noalias: r3 is r4 on one path and an absolute address on the other
    "absolute_or_pointer_noalias": ("""
ldr   r0, [r1]
cmp   r2, #0
beq.n absolute
mov   r3, r4
b.n   join
absolute:
mov.w r3, #0x20000000
join:
str   r0, [r3]
ldr   r6, [r5]
add.w r7, r6, #1
""", 0x08000000, "data", {"noalias": True}, {0x0800000E, 0x08000010, 0x08000012}),

    # indirect jump through a target loaded from memory: may land anywhere
    "bx_loaded_target": ("""
ldr   r0, [r4]
ldr   r3, [r5]
bx    r3
target:
add.w r1, r0, #1
add.w r2, r1, #1
""", 0x08000000, "data", {}, {0x08000006, 0x0800000A}),

    # indirect jump with two constant targets after a join
    "bx_two_constant_targets": ("""
ldr   r0, [r4]
cmp   r5, #0
beq.n select_b
adr.w r3, target_a
b.n   dispatch
select_b:
adr.w r3, target_b
dispatch:
orr.w r3, r3, #1
bx    r3
target_a:
add.w r1, r0, #1
b.n   done
target_b:
add.w r2, r0, #2
done:
nop
""", 0x08000000, "data", {}, {0x08000016, 0x0800001C}),

    # call into the snippet: the callee body is analysed, bx lr returns to the call site
    "internal_call": ("""
ldr   r0, [r4]
bl    helper
b.n   done
helper:
add.w r1, r0, #1
add.w r2, r1, #1
bx    lr
done:
nop
""", 0x08000000, "data", {}, {0x08000002, 0x08000008, 0x0800000C}),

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


def test_skip_closes_loop_in_loop():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    src, fault, model, _, _ = CASES["skip_closes_loop"]
    _, res = affected(src, fault, model)
    in_loop = [res.cfg.block_of[k] in res.cyclic for k in range(len(res.lifted))]
    assert in_loop == [True, True, True, True, False, False], in_loop


def test_call_exit_memory_unknown():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    src, fault, model, _, _ = CASES["call_under_corrupted_branch"]
    _, res = affected(src, fault, model)
    assert "mem[?]" in res.exit_mem, res.exit_mem


def test_s_form_classes():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    from stage1.step6_report import classify_mnemonic, s_form
    src = """
ldr   r0, [r4]
addw  r1, r0, #128
addw  r2, r0, #1665
subw  r3, r0, #128
add.w r5, r0, #1
adds  r6, r0, #1
add   r7, sp, #8
mla   r8, r0, r1, r2
"""
    got = []
    for L in lift(load_listing(src))[1:]:
        got.append(s_form(classify_mnemonic(L.insn.mnem), L.flags_written, L.insn.ops))
    assert got == ["operand_dependent"] * 3 + ["potentially_available", "already",
                                               "operand_dependent", "unavailable"], got


def _result(src, fault, model="data"):
    insns = load_listing(src)
    lifted = lift(insns)
    k = next(i.idx for i in insns if i.addr == fault)
    return run_slice(lifted, CFG.build(lifted), k, model)


def test_flag_semantics():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    from stage1.step6_report import flag_table
    res = _result("adds r0, r1, #1\nadd.w r2, r0, #1\nlsls r3, r2, #6\n"
                  "ands.w r4, r3, #1\nadc.w r5, r4, r6\nlsls.w r7, r6, r7\n", 0x08000000)
    f = flag_table(res)
    assert f[2] == {"effective_read": [], "must_write": ["NG", "ZR", "CY"],
                    "may_write": [], "preserved": ["OV"]}, f[2]               # lsls #6
    assert "CY" in res.lifted[2].reg_reads                                     # syntactic read kept
    assert f[4]["effective_read"] == ["CY"], f[4]                              # adc
    assert f[5] == {"effective_read": [], "must_write": ["NG", "ZR"],
                    "may_write": ["CY"], "preserved": ["OV"]}, f[5]            # lsls by register


def test_conversion_check_and_fault_site():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    from stage1.step6_report import conversion_check, flag_table, s1
    src = ("ldr r0, [r4]\ncmp r5, #0\nadd.w r1, r0, #1\nlsls.w r2, r6, r7\n"
           "bcs.n target\nmov.w r3, #1\ntarget:\nnop\n")
    res = _result(src, 0x08000000)
    assert [res.lifted[k].insn.addr for k in res.affected()] == [0x08000004]
    conv = conversion_check(res, flag_table(res), dead_at_exit=True)
    c = conv[2]
    assert c["s_form"] == "adds.w" and c["verdict"] == "UNSAFE", c
    assert [r["flag"] for r in c["reasons"]] == ["CY"], c["reasons"]
    r = c["reasons"][0]
    assert r["reader"] == 0x0800000C and r["may_preserve"] == [0x08000008], r
    assert "shift amount is zero" in r["text"], r["text"]
    # default: leaving the snippet counts as a possible read of OV too
    assert [r["flag"] for r in conversion_check(res, flag_table(res))[2]["reasons"]] == ["CY", "OV"]
    # the fault site is part of the output; an arithmetic fault site is part of S1
    res2 = _result("add.w r0, r1, #1\nadd.w r2, r0, #1\n", 0x08000000)
    assert s1(res2) == [0, 1], s1(res2)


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
    tests = ([("objdump_input", test_objdump_input),
              ("skip_closes_loop: in_loop flags", test_skip_closes_loop_in_loop),
              ("call: mem[?] at exit", test_call_exit_memory_unknown),
              ("s_form classes", test_s_form_classes),
              ("flag semantics", test_flag_semantics),
              ("conversion check + fault site", test_conversion_check_and_fault_site)]
             + [(n, globals()[f"test_{n}"]) for n in CASES])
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
