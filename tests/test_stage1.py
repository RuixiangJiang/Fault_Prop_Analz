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

    # ------------------------------------------------------------- review round 4 (Dec 2026)
    # r3 = (r4 & 0) | 0x20000000 is an absolute address: it may alias [r5] under --noalias
    "and_zero_absolute_noalias": ("""
ldr   r0, [r1]
and.w r3, r4, #0
orr.w r3, r3, #0x20000000
str   r0, [r3]
ldr   r6, [r5]
add.w r7, r6, #1
""", 0x08000000, "data", {"noalias": True}, {0x0800000A, 0x0800000C, 0x0800000E}),

    # corrupted target: the faulty run may land on target_b, which the golden run never runs
    "corrupted_indirect_target": ("""
adr.w r3, target_a
orr.w r3, r3, #1
bx    r3
target_a:
mov.w r1, #10
b.n   done
target_b:
mov.w r2, #20
done:
add.w r4, r2, #1
""", 0x08000000, "data", {},
        {0x08000004, 0x08000008, 0x0800000A, 0x0800000E, 0x08000010, 0x08000014}),

    # conditional call into the snippet: when it is not taken, add.w reads the faulted r0
    "conditional_internal_call": ("""
ldr   r0, [r4]
cmp   r5, #0
it    eq
bleq  helper
add.w r1, r0, #1
b.n   done
helper:
mov.w r0, #0
bx    lr
done:
nop
""", 0x08000000, "data", {}, {0x08000006, 0x0800000A}),

    # ------------------------------------------------------------- review round 5 (Dec 2026)
    # bic of a pointer leaves its object: r3 may be r5's buffer even under --noalias
    "bic_pointer_noalias": ("""
ldr   r0, [r1]
bic.w r3, r4, #255
str   r0, [r3]
ldr   r6, [r5]
add.w r7, r6, #1
""", 0x08000000, "data", {"noalias": True}, {0x08000006, 0x08000008, 0x0800000A}),

    # ------------------------------------------------------------- review round 6 (Dec 2026)
    # skipped call into the snippet: helper does not run, so r0 is not 7
    "skip_internal_call": ("""
bl    helper
after_call:
add.w r1, r0, #1
b.n   done
helper:
mov.w r0, #7
b.n   after_call
done:
nop
""", 0x08000000, "skip", {}, {0x08000004, 0x0800000A, 0x0800000E}),

    # 0 - r4 is no pointer into r4's object: it may alias r5 even under --noalias
    "negated_pointer_noalias": ("""
ldr    r0, [r1]
rsb.w  r3, r4, #0
str    r0, [r3]
ldr    r6, [r5]
add.w  r7, r6, #1
""", 0x08000000, "data", {"noalias": True}, {0x08000006, 0x08000008, 0x0800000A}),

    # aligning a pointer down by up to 3 bytes can leave its object too
    "aligned_pointer_noalias": ("""
ldrb  r0, [r1]
bic.w r3, r4, #3
strb  r0, [r3]
ldrb  r6, [r5]
add.w r7, r6, #1
""", 0x08000000, "data", {"noalias": True}, {0x08000006, 0x08000008, 0x0800000A}),

    # fault inside a callee reached through blx r3: pop {pc} returns after the blx
    "fault_in_indirect_callee": ("""
ldr   r3, [r7]
blx   r3
after_call:
add.w r2, r0, #1
b.n   done
helper:
push  {lr}
str   r6, [r5]
ldr   r0, [r4]
pop   {pc}
done:
nop
""", 0x0800000E, "data", {}, {0x08000004}),

    # corrupted pc: the faulty run may continue anywhere
    "corrupted_pc": ("""
nop
mov.w r0, #1
add.w r1, r0, #2
""", 0x08000000, "regs", {"regs": "pc"}, {0x08000002, 0x08000006}),

    # ------------------------------------------------------------- review round 7 (Dec 2026)
    # corrupted sp: an external callee reads its stack arguments through sp
    "call_reads_stack_argument": ("""
nop
bl    0x08000800
add.w r4, r0, #1
""", 0x08000000, "regs", {"regs": "sp"}, {0x08000002, 0x08000006}),

    # ------------------------------------------------------------- review round 8 (Dec 2026)
    # bx to lr + 16 is no return to the caller: the target is unknown, target: may run
    "lr_offset_target": ("""
ldr    r0, [r4]
add.w  r3, lr, #16
bx     r3
target:
add.w  r1, r0, #1
""", 0x08000000, "data", {}, {0x08000008}),

    # ------------------------------------------------------------- review round 9 (Dec 2026)
    # ((r4 + 1) & ~1) - (r4 & ~1) - 1 is -1 (r4 even) or 1 (r4 odd), never 0: same
    # roots do not make masked values comparable by offset
    "masked_offset_difference": ("""
ldr    r0, [r1]
bic.w  r2, r4, #1
add.w  r3, r4, #1
bic.w  r3, r3, #1
sub.w  r3, r3, r2
sub.w  r3, r3, #1
and.w  r6, r0, r3
add.w  r7, r6, #1
""", 0x08000000, "data", {}, {0x08000016, 0x0800001A}),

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


def _gas(lines: list[str]) -> set[int]:
    """Assemble one line per entry with GNU as (warnings are errors); return the
    indices of the lines it rejects."""
    import re
    import subprocess
    import tempfile
    head = [".syntax unified", ".thumb", ".cpu cortex-m4", ".text"]
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "a.s")
        with open(path, "w") as fh:
            fh.write("\n".join(head + lines) + "\n")
        r = subprocess.run([find_tool("arm-none-eabi-as"), "-mthumb", "-mcpu=cortex-m4",
                            "--fatal-warnings", path, "-o", os.path.join(d, "a.o")],
                           capture_output=True, text=True)
    return {int(m.group(1)) - len(head) - 1 for m in re.finditer(r"a\.s:(\d+): (?:Error|Warning)", r.stderr)}


def test_modified_immediates_match_gas():
    """modified_imm() against GNU as for 0..4095 and a few hundred wider constants."""
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    import random
    from stage1.step6_report import modified_imm
    rng = random.Random(4)
    vals = list(range(4096)) + [rng.getrandbits(32) for _ in range(300)]
    vals += [(b << k) & 0xFFFFFFFF for b in (0x81, 0xFF, 0xA5) for k in range(0, 32)]
    vals += [b * m for b in (1, 0x5A, 0xFF) for m in (0x00010001, 0x01000100, 0x01010101)]
    rejected = _gas([f"teq.w r0, #{v}" for v in vals])          # teq has no substitute form
    bad = [hex(v) for n, v in enumerate(vals) if modified_imm(v)[0] == (n in rejected)]
    assert not bad, f"modified_imm disagrees with GNU as for {bad[:10]}"
    assert modified_imm(128) == (True, False) and modified_imm(1665) == (False, False)
    assert modified_imm(0x20000000) == (True, True) and modified_imm(0xFF00FF00) == (True, False)


# (original instruction, IT condition or None, expected s-form name or None = unavailable)
S_FORMS = [
    ("mov r1, r0", None, "movs"), ("mov r9, r8", None, "movs.w"), ("mov.w r1, r0", None, "movs.w"),
    ("movne r1, r0", "ne", "movs.w"), ("mov.w r1, #0xff00", None, "movs.w"),
    ("mov.w r1, #0x20000000", None, "movs.w"), ("movne r1, #5", "ne", "movs.w"),
    ("movw r1, #128", None, "movs.w"), ("movw r1, #0x8000", None, "movs.w"), ("movw r1, #0x1234", None, None),
    ("mvn.w r1, r0", None, "mvns.w"), ("mvn r1, #0xff", None, "mvns.w"), ("mvn.w r1, r0, lsl #3", None, "mvns.w"),
    ("lsl.w r1, r0, #3", None, "lsls.w"), ("lsr.w r1, r0, #32", None, "lsrs.w"), ("asr.w r1, r0, #5", None, "asrs.w"),
    ("ror.w r1, r0, #7", None, "rors.w"), ("rrx r1, r0", None, "rrxs.w"), ("lsl.w r2, r6, r7", None, "lsls.w"),
    ("lslne r1, r1, r2", "ne", "lsls.w"), ("lslne r1, r0, #3", "ne", "lsls.w"),
    ("add.w r1, r0, #1", None, "adds.w"), ("addw r1, r0, #128", None, "adds.w"),
    ("addw r2, r0, #1665", None, None), ("subw r3, r0, #128", None, "subs.w"),
    ("subw r3, r0, #1665", None, None), ("add r8, r1", None, "adds.w"), ("add r1, r0", None, "adds"),
    ("add r0, sp, #8", None, "adds.w"), ("sub sp, #8", None, "subs.w"), ("add r1, sp", None, "adds.w"),
    ("add sp, r1", None, "adds.w"), ("add.w r1, r0, r2, lsl #2", None, "adds.w"),
    ("addeq r1, r1, r2", "eq", "adds.w"), ("addne r1, #200", "ne", "adds.w"), ("add r0, pc, #8", None, None),
    ("addw r1, sp, #16", None, "adds.w"), ("addw r1, sp, #1665", None, None),
    ("sub.w r1, r0, r2, asr #3", None, "subs.w"), ("adc.w r5, r4, r6", None, "adcs.w"),
    ("adceq r1, r1, r2", "eq", "adcs.w"), ("sbc.w r1, r2, #255", None, "sbcs.w"),
    ("rsb r1, r0, #0", None, "rsbs.w"), ("rsb r1, r0, #100", None, "rsbs.w"),
    ("rsbne r1, r0, #0", "ne", "rsbs.w"), ("rsb r1, r0, r2, lsl #4", None, "rsbs.w"),
    ("and.w r1, r2, r0, lsl #1", None, "ands.w"), ("and.w r1, r2, #0xff", None, "ands.w"),
    ("and.w r1, r2, #0xff000000", None, "ands.w"), ("orr.w r3, r3, #0x20000000", None, "orrs.w"),
    ("eor.w r1, r2, r3", None, "eors.w"), ("bic.w r1, r2, #3", None, "bics.w"), ("orn r1, r2, r3", None, "orns.w"),
    ("andeq r1, r1, r2", "eq", "ands.w"), ("orr.w r1, r2, r3, rrx", None, "orrs.w"),
    ("mul.w r0, r1, r0", None, "muls"), ("mul.w r0, r0, r1", None, "muls"), ("mul.w r0, r1, r2", None, None),
    ("mul.w r8, r1, r8", None, None), ("muleq r0, r1, r0", "eq", None), ("mla r8, r0, r1, r2", None, None),
]


def pcode_run(L, inputs: dict[str, int]) -> dict[str, int]:
    """Concrete P-code interpreter for one data-processing instruction: registers in,
    registers out (byte-addressed register and unique spaces; a CBRANCH to the next
    instruction ends it, as an IT condition that fails)."""
    from stage1.step2_lift import register_map
    from stage1.step4_domain import _fold, mask
    rmap = register_map()
    space = {"register": {}, "unique": {}}

    def put(sp, off, size, val):
        for b in range(size):
            space[sp][off + b] = (val >> (8 * b)) & 0xFF

    def get(v):
        if v.space == "const":
            return v.offset & mask(v.size)
        return sum(space[v.space].get(v.offset + b, 0) << (8 * b) for b in range(v.size))

    for name, val in inputs.items():
        put("register", *rmap[name], val & mask(rmap[name][1]))
    for op in L.ops:
        if op.opcode == "CBRANCH":
            if op.ins[0].space != "ram" or op.ins[0].offset != L.insn.end:
                raise ValueError(f"{L.insn.text}: unexpected CBRANCH")
            if get(op.ins[1]):
                break
            continue
        if op.out is None or op.opcode in ("LOAD", "STORE", "CALLOTHER"):
            raise ValueError(f"{L.insn.text}: cannot interpret {op}")
        r = _fold(op.opcode, [get(v) for v in op.ins], [v.size for v in op.ins], op.out.size)
        if r is None:
            raise ValueError(f"{L.insn.text}: no concrete rule for {op.opcode}")
        put(op.out.space, op.out.offset, op.out.size, r & mask(op.out.size))
    return {n: sum(space["register"].get(rmap[n][0] + b, 0) << (8 * b) for b in range(rmap[n][1]))
            for n in inputs}


ARCH_REGS = [f"r{i}" for i in range(13)] + ["sp", "lr"]
_EDGE = [0, 1, 2, 31, 32, 33, 255, 256, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0xFFFFFFFE]


def semantic_mismatch(orig, sform, info: dict, trials: int = 400, seed: int = 3) -> str | None:
    """Run the original and the proposed s-form on the same random inputs (edge values
    included): every architectural register must end up the same, and every flag the
    s-form is not stated to write must keep its value. Returns the first difference."""
    import random
    rng = random.Random(seed)
    kept = [f for f in ("NG", "ZR", "CY", "OV") if f not in info["must"] + info["may"]]
    for _ in range(trials):
        inp = {r: rng.choice(_EDGE) if rng.random() < 0.3 else rng.getrandbits(32) for r in ARCH_REGS}
        inp.update({f: rng.getrandbits(1) for f in ("NG", "ZR", "CY", "OV")})
        a, b = pcode_run(orig, inp), pcode_run(sform, inp)
        diff = [r for r in ARCH_REGS if a[r] != b[r]] + [f for f in kept if b[f] != inp[f]]
        if diff:
            return (f"{orig.insn.text} vs {sform.insn.text}: {diff[0]} differs for inputs "
                    + ", ".join(f"{r}={inp[r]:#x}" for r in ARCH_REGS[:8]))
    return None


def test_semantic_check_catches_wrong_operation():
    """The equivalence check is not vacuous: add.w r1, r2, r3 and subs.w r1, r2, r3 have
    the same destination, size and flag writes as a correct s-form, but compute
    different values."""
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    add, subs, adds = lift(load_listing("add.w r1, r2, r3\nsubs.w r1, r2, r3\nadds.w r1, r2, r3\n"))
    info = {"must": ["NG", "ZR", "CY", "OV"], "may": []}
    assert semantic_mismatch(add, subs, info) is not None
    assert semantic_mismatch(add, adds, info) is None


def test_s_forms_match_gas_and_pcode():
    """For every case: the s-form name; GNU as accepts the s-form text (warnings are
    errors) and gives the stated size; the lifted s-form writes exactly the stated
    must/may flags and the same registers as the original; running both P-codes on
    the same inputs gives the same registers and leaves every other flag unchanged
    (semantic equivalence apart from the new flag writes). For the unavailable ones,
    GNU as rejects the obvious s-form spelling or encodes something that sets no flags."""
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    from stage1.step4_domain import flag_semantics
    from stage1.step6_report import classify_mnemonic, s_form_info

    def prog(text, cond):
        return f"it {cond}\n{text}" if cond else text

    problems, naive = [], []
    for text, cond, name in S_FORMS:
        L = lift(load_listing(prog(text, cond)))[-1]
        info = s_form_info(L)
        if info["name"] != name:
            problems.append(f"{text}: s-form {info['name']} ({info['note']}), expected {name}")
            continue
        if name is None:
            cls = classify_mnemonic(L.insn.mnem)
            base = {"addw": "add", "subw": "sub", "movw": "mov"}.get(cls["op"], cls["op"])
            naive.append((text, prog(f"{base}s{cls['cond']}.w {L.insn.ops}", cond)))
            continue
        S = lift(load_listing(prog(info["text"], cond)))[-1]
        fs = flag_semantics(S)
        flags = {"NG", "ZR", "CY", "OV"}
        if len(S.insn.raw) != info["size"]:
            problems.append(f"{text}: {info['text']} is {len(S.insn.raw)} bytes, stated {info['size']}")
        if (fs["must_write"], fs["may_write"]) != (info["must"], info["may"]):
            problems.append(f"{text}: {S.insn.text} writes must {fs['must_write']} may "
                            f"{fs['may_write']}, stated {info['must']} {info['may']}")
        if S.reg_writes - flags != L.reg_writes - flags:
            problems.append(f"{text}: {S.insn.text} writes {sorted(S.reg_writes - flags)}")
        mismatch = semantic_mismatch(L, S, info)
        if mismatch:
            problems.append(mismatch)
    rejected = _gas([line for _, p in naive for line in p.split("\n")])
    rows, n = [], 0
    for text, p in naive:                     # line indices of each naive program
        k = p.count("\n") + 1
        rows.append((text, set(range(n, n + k))))
        n += k
    for (text, p), (_, idx) in zip(naive, rows):
        if not idx & rejected:                # accepted: it must not have become flag-setting
            got = lift(load_listing(p))[-1]   # (as turns adds.w r0, pc, #8 into addw)
            if got.flags_written:
                problems.append(f"{text}: stated unavailable, but GNU as encodes {got.insn.text}")
    assert not problems, "\n".join(problems)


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
                  "ands.w r4, r3, #1\nadc.w r5, r4, r6\nlsls.w r7, r6, r7\n"
                  "eors.w r1, r2, r3\nadcs.w r1, r2, r3\n", 0x08000000)
    f = flag_table(res)
    assert f[2] == {"effective_read": [], "must_write": ["NG", "ZR", "CY"],
                    "may_write": [], "preserved": ["OV"]}, f[2]               # lsls #6
    assert "CY" in res.lifted[2].reg_reads                                     # syntactic read kept
    assert f[4]["effective_read"] == ["CY"], f[4]                              # adc
    assert f[5] == {"effective_read": [], "must_write": ["NG", "ZR"],
                    "may_write": ["CY"], "preserved": ["OV"]}, f[5]            # lsls by register
    # SLEIGH writes CY = CY and OV = OV for EORS: written back unchanged = preserved
    assert f[6] == {"effective_read": [], "must_write": ["NG", "ZR"],
                    "may_write": [], "preserved": ["CY", "OV"]}, f[6]
    assert f[7] == {"effective_read": ["CY"], "must_write": ["NG", "ZR", "OV"],
                    "may_write": ["CY"], "preserved": []}, f[7]               # adcs: carry in


def test_conversion_check_and_fault_site():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    from stage1.step6_report import conversion_check, flag_table, s1
    src = ("ldr r0, [r4]\ncmp r5, #0\nadd.w r1, r0, #1\nlsls.w r2, r6, r7\n"
           "bcs.n target\nmov.w r3, #1\ntarget:\nnop\n")
    res = _result(src, 0x08000000)
    assert [res.lifted[k].insn.addr for k in res.affected()] == [0x08000004]
    conv = conversion_check(res, flag_table(res))
    c = conv[2]
    assert c["s_form"] == "adds.w" and c["verdict"] == "UNSAFE", c
    assert [r["flag"] for r in c["reasons"]] == ["CY"], c["reasons"]
    r = c["reasons"][0]
    assert r["reader"] == 0x0800000C and r["may_preserve"] == [0x08000008], r
    assert "shift amount is zero" in r["text"], r["text"]
    # --scope region: leaving the snippet counts as a possible read of OV too
    assert [r["flag"] for r in conversion_check(res, flag_table(res), scope="region")[2]["reasons"]] \
        == ["CY", "OV"]
    # the fault site is part of the output; an arithmetic fault site is part of S1
    res2 = _result("add.w r0, r1, #1\nadd.w r2, r0, #1\n", 0x08000000)
    assert s1(res2) == [0, 1], s1(res2)


def test_unreachable_fault_site_not_output():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    import json
    import tempfile
    from stage1.step6_report import s1, to_json
    res = _result("b.n done\nadd.w r0, r1, #1\ndone:\nnop\n", 0x08000002)
    assert not res.fault_reachable and s1(res) == [] and res.affected() == []
    with tempfile.TemporaryDirectory() as d:
        to_json(res, os.path.join(d, "o.json"))
        out = json.load(open(os.path.join(d, "o.json")))
    assert out["output"] == [] and out["S1"] == [], (out["output"], out["S1"])


def test_conditional_internal_call_cfg():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    src = CASES["conditional_internal_call"][0]
    res = _result(src, 0x08000000)
    cfg, L = res.cfg, res.lifted
    b = cfg.block_of[3]                                       # bleq helper
    firsts = [L[cfg.blocks[x][0]].insn.addr for x in cfg.succ[b]]
    assert firsts == [0x08000010, 0x0800000A], [hex(a) for a in firsts]   # helper, add.w
    assert not any("unknown target" in w for w in res.warnings), res.warnings   # bx lr resolved


def test_conditional_external_call_flags():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    from stage1.step6_report import conversion_check, flag_table
    src = ("ldr r0, [r4]\ncmp r5, r6\nmov.w r1, r0\nit vs\nblvs 0x08000800\n"
           "beq.n target\nmov.w r2, #1\ntarget:\nnop\n")
    res = _result(src, 0x08000000)
    f = flag_table(res)
    assert f[4] == {"effective_read": ["OV"], "must_write": [],
                    "may_write": ["NG", "ZR", "CY", "OV"], "preserved": []}, f[4]
    c = conversion_check(res, f)[2]
    assert c["s_form"] == "movs.w" and c["verdict"] == "UNSAFE", c
    assert [(r["flag"], r["reader"], r["may_preserve"]) for r in c["reasons"]] == \
        [("ZR", 0x0800000E, [0x0800000A])], c["reasons"]


def test_conditional_return_keeps_fall_through():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    from stage1.step6_report import conversion_check, flag_table
    src = ("ldr r0, [r4]\ncmp r5, r6\nmov.w r1, r0\nit vs\nbxvs lr\n"
           "beq.n target\nmov.w r2, #1\ntarget:\nbx lr\n")
    res = _result(src, 0x08000000)
    c = conversion_check(res, flag_table(res), scope="region")[2]
    assert c["verdict"] == "UNSAFE" and [(r["flag"], r["reader"]) for r in c["reasons"]] == \
        [("ZR", 0x0800000C)], c


def test_addw_and_mov_conversions():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    from stage1.step6_report import conversion_check, flag_table
    res = _result("ldr r0, [r4]\naddw r1, r0, #128\naddw r2, r0, #1665\ncmp r5, #0\nbx lr\n",
                  0x08000000)
    conv = conversion_check(res, flag_table(res))
    assert (conv[1]["s_form"], conv[1]["verdict"]) == ("adds.w", "SAFE"), conv[1]
    assert conv[2]["verdict"] == "UNAVAILABLE" and "modified immediate" in conv[2]["note"], conv[2]
    res = _result("ldr r0, [r4]\ncmp r5, #0\nmov r1, r0\nbcs.n target\nmov.w r2, #1\n"
                  "target:\nnop\n", 0x08000000)
    c = conversion_check(res, flag_table(res))[2]
    assert (c["s_form"], c["verdict"], c["writes"]) == ("movs", "SAFE", ["NG", "ZR"]), c


def test_lsr32_patch():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    L = lift(load_listing("lsrs.w r1, r0, #32\nlsrs r1, r0, #32\nands.w r1, r2, r0, lsr #32\n"))
    assert [x.sleigh_lsr32_fixed for x in L] == [True, False, False]


def test_faulted_call_reaches_callee():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    res = _result("bl helper\nb.n done\nhelper:\nmov r1, lr\nadd.w r2, r1, #1\nbx lr\n"
                  "done:\nnop\n", 0x08000000)
    assert {2, 3, 4} <= set(res.affected()), res.affected()     # corrupted lr reaches helper
    assert 4 in res.decisions, res.decisions                    # bx lr decides differently


def test_indirect_call_maybe_internal():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    from stage1.step6_report import conversion_check, flag_table
    src = ("ldr r0, [r4]\nldr r3, [r7]\ncmp r5, r6\nmov.w r1, r0\nblx r3\nb.n done\n"
           "helper:\nbeq.n ret\nmov.w r2, #1\nret:\nbx lr\ndone:\nnop\n")
    res = _result(src, 0x08000000)
    f = flag_table(res)
    assert f[4]["must_write"] == [] and f[4]["may_write"] == ["NG", "ZR", "CY", "OV"], f[4]
    assert [res.lifted[k].insn.addr for k in res.affected()] == [0x08000006, 0x0800000A], res.affected()
    c = conversion_check(res, f)[3]
    assert c["verdict"] == "UNSAFE" and [(r["flag"], r["reader"], r["may_preserve"]) for r in c["reasons"]] \
        == [("ZR", 0x0800000E, [0x0800000A])], c["reasons"]
    assert "target is inside the snippet" in c["reasons"][0]["text"]


def test_scope_function_and_region():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    from stage1.step6_report import conversion_check, flag_table
    src = "cmp r5, #0\nldr r0, [r4]\nmov.w r1, r0\nbeq.n target\nmov.w r2, #1\ntarget:\nnop\n"
    res = _result(src, 0x08000002)
    fl = flag_table(res)

    def reasons(**kw):
        return [(r["flag"], r["kind"]) for r in conversion_check(res, fl, **kw)[2]["reasons"]]
    assert reasons() == [("ZR", "read")]
    assert reasons(scope="region") == [("NG", "region_exit"), ("ZR", "read")]
    region = (0x08000002, 0x08000004)
    assert reasons(scope="region", region=region) == [("NG", "region_exit"), ("ZR", "region_exit")]
    assert reasons(scope="function", region=region) == [("ZR", "read")]
    assert 4 not in conversion_check(res, fl, scope="region", region=(0x08000002, 0x08000002))


def test_exit_memory_bytes():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    res = _result("ldr r0, [r1]\nstr r0, [r4]\nmovs r0, #0\nstrb r0, [r4]\n", 0x08000000)
    assert res.exit_mem == ["mem[r4@in+0x1:3]"] and res.exit_regs == [], (res.exit_mem, res.exit_regs)


def test_s1_propagation_and_observation():
    """and.w r1, r2, r0, lsl #1 with r2 = 0: the result is 0 whatever r0 is (not
    propagated), but ANDS.W would set C from r0 (observed)."""
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    from stage1.step6_report import s1, s_observation
    src = "ldr r0, [r4]\nmov.w r2, #0\nand.w r1, r2, r0, lsl #1\ncmp r5, #0\nnop\n"
    res = _result(src, 0x08000000)
    assert 2 not in res.affected() and s1(res) == [], (res.affected(), s1(res))
    obs = s_observation(res)
    assert obs == {2: {"flags": ["CY"], "exact": True}}, obs
    # the other way round: propagated and observed (adds sets NZCV from the faulted r0)
    res = _result("ldr r0, [r4]\nadd.w r1, r0, #1\nnop\n", 0x08000000)
    assert s1(res) == [1] and s_observation(res)[1]["flags"] == ["NG", "ZR", "CY", "OV"]
    # a control-dependent instruction is observed: whether its flags are written differs
    res = _result("ldr r0, [r4]\ncmp r0, #0\nbeq.n done\nmov.w r1, #1\ndone:\nnop\n",
                  0x08000000)
    assert s_observation(res).get(3, {}).get("flags") == ["NG", "ZR"], s_observation(res)


def test_s_observation_without_gnu_as():
    """Without GNU as the s-forms cannot be lifted: observation falls back to 'every
    s-form flag of an instruction with a tainted input', marked exact = False."""
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    from unittest.mock import patch
    from stage1.step6_report import s_observation
    res = _result("ldr r0, [r4]\nmov.w r2, #0\nand.w r1, r2, r0, lsl #1\ncmp r5, #0\nnop\n",
                  0x08000000)
    with patch("stage1.step6_report._lift_s_forms", return_value={}):
        obs = s_observation(res)
    assert 2 in obs and "CY" in obs[2]["flags"] and obs[2]["exact"] is False, obs
    # register (write-back) fault: the fault site's own flags stay clean, also here
    insns = load_listing("add.w r0, r1, #1\nadd.w r2, r0, #1\ncmp r5, #0\nnop\n")
    lifted = lift(insns)
    res = run_slice(lifted, CFG.build(lifted), 0, "regs", expand_regs("r0"))
    with patch("stage1.step6_report._lift_s_forms", return_value={}):
        obs = s_observation(res)
    assert 0 not in obs and 1 in obs, obs


def test_s_observation_fault_models():
    """At the fault site: data = fault in the computation (s-form flags differ),
    skip = flags stale (differ), regs = write-back fault (flags correct)."""
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    from stage1.step6_report import s_observation
    insns = load_listing("add.w r0, r1, #1\nadd.w r2, r0, #1\ncmp r5, #0\nnop\n")
    lifted = lift(insns)
    for model, regs, fault_site_observed in (("regs", "r0", False), ("data", "", True),
                                             ("skip", "", True), ("regs", "r0,ZR", True)):
        res = run_slice(lifted, CFG.build(lifted), 0, model, expand_regs(regs) if regs else ())
        obs = s_observation(res)
        assert (0 in obs) == fault_site_observed and 1 in obs, (model, regs, obs)
    assert obs[0]["flags"] == ["ZR"], obs        # --regs r0,ZR: only the named flag


def test_json_s1_sets():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    import json
    import tempfile
    from stage1.step6_report import to_json
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "o.json")
        res = _result("ldr r0, [r4]\nmov.w r2, #0\nand.w r1, r2, r0, lsl #1\ncmp r5, #0\nnop\n",
                      0x08000000)
        to_json(res, path)
        out = json.load(open(path))
        assert set(out["S1_candidates"]) == set(out["S1_propagation"]) | set(out["S1_observation"])
        assert out["S1"] == out["S1_candidates"] == [2], out["S1"]
        assert out["instructions"][2]["conversion"]["verdict"] == "SAFE"
        res = _result("ldr r0, [r4]\nadd.w r1, r0, #1\nadd.w r2, r1, #1\nadd.w r3, r2, #1\n",
                      0x08000000)
        to_json(res, path, region=(0x08000000, 0x08000006))
        out = json.load(open(path))
        got = {k: out[k] for k in ("affected", "S1_propagation", "S1_observation",
                                   "S1_region_candidates")}
        assert got == {"affected": [1, 2, 3], "S1_propagation": [1, 2, 3],
                       "S1_observation": [1, 2, 3], "S1_region_candidates": [1, 2]}, got


def test_same_root_subtraction_needs_single_valued_roots():
    """Two values with the same root cancel only if the root has one value per run."""
    from stage1.step4_domain import AV, Env, evaluate
    root = frozenset({"ld@8000004.0"})
    a, b = AV(root, 0), AV(root, 0)
    env = Env(cyclic_addrs={0x08000004})
    assert not env.single_root("ld@8000004.0")
    r = evaluate("INT_SUB", [a, b], [4, 4], 4, env)
    assert r.off is None and root <= r.base, r                       # not the constant 0
    assert evaluate("INT_SUB", [a, b], [4, 4], 4, Env(cyclic_addrs=set())) == AV(frozenset(), 0)
    r4 = frozenset({"r4@in"})
    assert evaluate("INT_SUB", [AV(r4, 8), AV(r4, 2)], [4, 4], 4, env) == AV(frozenset(), 6)
    assert evaluate("INT_SUB", [a, b], [4, 4], 4).off is None          # no env: no cancelling


def test_external_call_reads_sp():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    insns = load_listing("nop\nbl 0x08000800\nadd.w r4, r0, #1\n")
    lifted = lift(insns)
    res = run_slice(lifted, CFG.build(lifted), 0, "regs", expand_regs("sp"))
    assert {1, 2} <= set(res.affected()), res.affected()
    assert "r4" in res.exit_regs, res.exit_regs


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
              ("modified immediates vs GNU as", test_modified_immediates_match_gas),
              ("semantic check catches add.w vs subs.w", test_semantic_check_catches_wrong_operation),
              ("s-forms vs GNU as and P-code", test_s_forms_match_gas_and_pcode),
              ("flag semantics", test_flag_semantics),
              ("conversion check + fault site", test_conversion_check_and_fault_site),
              ("unreachable fault site not output", test_unreachable_fault_site_not_output),
              ("conditional internal call: CFG", test_conditional_internal_call_cfg),
              ("conditional external call: flags", test_conditional_external_call_flags),
              ("conditional return: fall-through", test_conditional_return_keeps_fall_through),
              ("addw / mov conversions", test_addw_and_mov_conversions),
              ("LSR #32 patch", test_lsr32_patch),
              ("faulted bl: corrupted lr reaches the callee", test_faulted_call_reaches_callee),
              ("blx r3 that may call into the snippet", test_indirect_call_maybe_internal),
              ("--scope function / region", test_scope_function_and_region),
              ("exit memory byte-precise", test_exit_memory_bytes),
              ("S1 by propagation and by observation", test_s1_propagation_and_observation),
              ("external call reads its stack arguments through sp", test_external_call_reads_sp),
              ("S1 by observation without GNU as", test_s_observation_without_gnu_as),
              ("S1 by observation: data / skip / regs at the fault site", test_s_observation_fault_models),
              ("JSON: S1 candidates and region candidates", test_json_s1_sets),
              ("same-root subtraction needs single-valued roots",
               test_same_root_subtraction_needs_single_valued_roots)]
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
