"""Concrete soundness tests (optional: needs `pip install unicorn`).

Run:  python3 tests/test_concrete.py      (or pytest tests/)

1. SLEIGH semantics (after the CY and LSR #32 patches) against Unicorn's Cortex-M4
   model, and every flag-setting form that step 6 proposes against the original
   instruction (same results, only the stated flags change).
2. Fixed scenarios: registers and memory chosen so the faulted run really differs at
   the instructions the scenario is about. Each one checks
       required <= observed <= static      (and registers at exit)
   so a scenario that stops exercising its case fails instead of passing quietly.
3. Random states for every case of test_stage1.py: never UNSOUND; INCONCLUSIVE
   (fault never reached or never activated) only where expected, PASS otherwise.
"""
from __future__ import annotations

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(HERE, "..", "tools"))
sys.path.insert(0, HERE)

try:
    from validate_concrete import RAM, check, check_scenario     # noqa: E402
    HAVE_UNICORN = True
except ImportError:
    HAVE_UNICORN = False

from stage1.step1_listing import load_listing                     # noqa: E402
from test_stage1 import CASES, HAVE_BINUTILS, S_FORMS             # noqa: E402

P = 0x20000800                    # a pointer value placed in memory by the scenarios
B = 0x08000000                    # base address of label-only listings

# name: (source, fault address, model, noalias, registers, memory words,
#        required observed addresses, options)
# A memory word given as "@k" is the Thumb address of instruction k of the listing.
SCENARIOS = {
    "loop_reloaded_pointer": ("""
0x08000480: LDR   R6, [R1]
0x08000482: LDR.W R4, [R0], #4
0x08000486: LDR   R5, [R4, #4]
0x08000488: STR   R6, [R4]
0x0800048A: SUBS  R7, #1
0x0800048C: BNE   0x08000482
0x0800048E: ADD.W R8, R5, #0
""", 0x08000480, "data", True,
        {"r0": RAM + 0x100, "r1": RAM + 0x200, "r7": 2},
        {RAM + 0x100: P, RAM + 0x104: P - 4, RAM + 0x200: 0x1111},
        {0x08000486, 0x08000488, 0x0800048E}, {}),

    "equal_loaded_pointers": ("""
0x08000480: LDR R2, [R6]
0x08000482: LDR R4, [R0]
0x08000484: LDR R5, [R1]
0x08000486: STR R2, [R4]
0x08000488: LDR R3, [R5]
""", 0x08000480, "data", True,
        {"r0": RAM + 0x100, "r1": RAM + 0x200, "r6": RAM + 0x300},
        {RAM + 0x100: P, RAM + 0x200: P, RAM + 0x300: 0x2222},
        {0x08000486, 0x08000488}, {}),

    "skip_branch_into_loop": ("""
0x08000480: B.N   0x0800048A
0x08000482: MOVS  R0, #1
0x08000484: CMP   R2, #0
0x08000486: BNE   0x08000482
0x08000488: B.N   0x0800048A
0x0800048A: ADD.W R3, R0, #1
""", 0x08000480, "skip", False, {"r0": 7, "r2": 0}, {},
        {0x08000482, 0x08000484, 0x08000486, 0x08000488, 0x0800048A}, {}),

    "skip_it": ("""
0x08000480: CMP   R0, #0
0x08000482: IT    EQ
0x08000484: MOVEQ R1, #5
0x08000486: ADD.W R2, R1, #1
0x0800048A: ADD.W R3, R4, #1
""", 0x08000482, "skip", False, {"r0": 1, "r1": 9}, {},
        {0x08000484, 0x08000486}, {}),

    "negative_offset_overlap": ("""
ldr   r0, [r1]
str.w r0, [r4, #-2]
ldrb  r2, [r4]
add.w r3, r2, #1
""", B, "data", False, {"r1": RAM + 0x100, "r4": RAM + 0x402}, {RAM + 0x100: 0x11223344},
        {B + 0x2, B + 0x6, B + 0x8}, {"flip": 0xFFFFFFFF}),

    "ands_shifter_carry": ("""
ldr    r0, [r4]
cmp    r3, r3
ands.w r1, r2, r0, lsl #1
adc.w  r5, r6, r7
add.w  r8, r5, #1
""", B, "data", False, {"r4": RAM + 0x100, "r2": 0xFFFFFFFF}, {RAM + 0x100: 0x00000005},
        {B + 0x4, B + 0x8, B + 0xC}, {}),

    # golden: r4 == 0 skips the call; faulted: the callee runs and writes [r8]
    "call_under_corrupted_branch": ("""
ldr    r4, [r0]
cmp    r4, #0
beq.n  join
bl     0x08000800
join:
ldr.w  r5, [r8]
add.w  r6, r5, #1
""", B, "data", False, {"r0": RAM + 0x100, "r8": RAM + 0x500}, {RAM + 0x100: 0},
        {B + 0x2, B + 0x4, B + 0x6, B + 0xA, B + 0xE},
        {"stub": "0921" "c8f80010" "7047"}),        # movs r1,#9 ; str.w r1,[r8] ; bx lr

    "bx_constant_target": ("""
ldr   r0, [r4]
adr.w r3, target
orr.w r3, r3, #1
bx    r3
target:
add.w r1, r0, #1
add.w r2, r1, #1
""", B, "data", False, {"r4": RAM + 0x100}, {RAM + 0x100: 0x77}, {B + 0xC, B + 0x10}, {}),

    # golden: r0 != 0, beq not taken, r4 = 1; skipped IT: b taken, r4 unchanged
    "skip_it_with_branch": ("""
cmp    r0, #0
it     eq
beq.n  target
mov.w  r4, #1
target:
add.w  r5, r4, #1
""", B + 0x2, "skip", False, {"r0": 3, "r4": 9}, {}, {B + 0x4, B + 0x6, B + 0xA}, {}),

    # golden: r4 = [r0]; skipped b.n: one more iteration, r4 = [r0 + 4]
    "skip_closes_loop": ("""
start:
ldr   r4, [r0]
b.n   done
add.w r0, r0, #4
b.n   start
done:
ldr   r5, [r4]
add.w r6, r5, #1
""", B + 0x2, "skip", False, {"r0": RAM + 0x100},
        {RAM + 0x100: RAM + 0x700, RAM + 0x104: RAM + 0x710, RAM + 0x700: 0x11, RAM + 0x710: 0x22},
        {B + 0x0, B + 0x4, B + 0x8, B + 0xA, B + 0xC}, {}),

    "store_data_fault": ("""
str   r0, [r4]
ldr   r1, [r4]
add.w r2, r1, #1
""", B, "data", False, {"r0": 0x1234, "r4": RAM + 0x600}, {}, {B + 0x2, B + 0x4}, {}),

    # --noalias: r3 is r4 on one path and the absolute address 0x20000000 on the other
    "absolute_or_pointer": ("""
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
""", B, "data", True, {"r1": RAM + 0x100, "r2": 0, "r4": RAM + 0x300, "r5": 0x20000000},
        {RAM + 0x100: 0x55}, {B + 0xE, B + 0x10, B + 0x12}, {}),

    # target loaded from memory
    "bx_loaded_target": ("""
ldr   r0, [r4]
ldr   r3, [r5]
bx    r3
target:
add.w r1, r0, #1
add.w r2, r1, #1
""", B, "data", False, {"r4": RAM + 0x100, "r5": RAM + 0x200},
        {RAM + 0x100: 0x66, RAM + 0x200: "@3"}, {B + 0x6, B + 0xA}, {}),

    # two possible constant targets; r5 != 0 selects target_a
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
""", B, "data", False, {"r4": RAM + 0x100, "r5": 1}, {RAM + 0x100: 0x66}, {B + 0x16}, {}),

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
""", B, "data", False, {"r4": RAM + 0x100}, {RAM + 0x100: 0x66}, {B + 0x8, B + 0xC}, {}),

    # review round 4 ------------------------------------------------------------------
    "and_zero_absolute": ("""
ldr   r0, [r1]
and.w r3, r4, #0
orr.w r3, r3, #0x20000000
str   r0, [r3]
ldr   r6, [r5]
add.w r7, r6, #1
""", B, "data", True, {"r1": RAM + 0x1000, "r4": RAM + 0x2000, "r5": RAM}, {RAM + 0x1000: 0x77},
        {B + 0xA, B + 0xC, B + 0xE}, {}),

    # flip 0x1a turns target_a (0x0a) into target_b (0x10): the faulty run executes mov r2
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
""", B, "data", False, {"r2": 3}, {}, {B + 0x4, B + 0x8, B + 0xA, B + 0x10, B + 0x14},
        {"flip": 0x1A}),

    # r5 != 0: bleq not taken, add.w r1 reads the faulted r0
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
""", B, "data", False, {"r4": RAM + 0x100, "r5": 1}, {RAM + 0x100: 0x66}, {B + 0xA}, {}),

    "conditional_external_call": ("""
ldr   r0, [r4]
cmp   r5, r6
mov.w r1, r0
it    vs
blvs  0x08000800
beq.n target
mov.w r2, #1
target:
nop
""", B, "data", False, {"r4": RAM + 0x100, "r5": 1, "r6": 1}, {RAM + 0x100: 5}, {B + 0x4}, {}),

    "conditional_return": ("""
ldr   r0, [r4]
cmp   r5, r6
mov.w r1, r0
it    vs
bxvs  lr
beq.n target
mov.w r2, #1
target:
bx    lr
""", B, "data", False, {"r4": RAM + 0x100, "r5": 1, "r6": 1}, {RAM + 0x100: 5}, {B + 0x4}, {}),

    # snippet at 0x08000800: the external-call stub must not overwrite it
    "snippet_at_0x08000800": ("""
0x08000800: ldr   r0, [r4]
0x08000802: add.w r1, r0, #1
0x08000806: add.w r2, r1, #1
""", 0x08000800, "data", False, {"r4": RAM + 0x100}, {RAM + 0x100: 0x66},
        {0x08000802, 0x08000806}, {}),

    # review round 5 ------------------------------------------------------------------
    "bic_pointer": ("""
ldr   r0, [r1]
bic.w r3, r4, #255
str   r0, [r3]
ldr   r6, [r5]
add.w r7, r6, #1
""", B, "data", True, {"r1": RAM + 0x1000, "r4": RAM + 0x80, "r5": RAM}, {RAM + 0x1000: 0x77},
        {B + 0x6, B + 0x8, B + 0xA}, {}),

    # data fault on bl: lr corrupted, the callee reads it and returns elsewhere
    "faulted_call": ("""
bl    helper
b.n   done
helper:
mov   r1, lr
add.w r2, r1, #1
bx    lr
done:
nop
""", B, "data", False, {}, {}, {B + 0x6, B + 0x8, B + 0xC}, {"flip": 0x100}),

    # blx r3 with r3 loaded from memory: here it calls helper inside the snippet
    "indirect_call_into_snippet": ("""
ldr   r0, [r4]
ldr   r3, [r7]
cmp   r5, r6
mov.w r1, r0
blx   r3
b.n   done
helper:
beq.n ret
mov.w r2, #1
ret:
bx    lr
done:
nop
""", B, "data", False, {"r4": RAM + 0x100, "r7": RAM + 0x200, "r5": 1, "r6": 1},
        {RAM + 0x100: 5, RAM + 0x200: "@6"}, {B + 0x6}, {}),

    # skipped IT: moveq.n runs as movs (sets Z), so beq falls through
    "it_skip_flags": ("""
cmp     r0, #0
it      eq
moveq.n r1, #1
beq.n   done
mov.w   r2, #1
done:
nop
""", B + 0x2, "skip", False, {"r0": 0, "r1": 9, "r2": 7}, {}, {B + 0x4, B + 0x6, B + 0x8}, {}),

    # golden r0 == 0: moveq runs only in the golden run (Unicorn does not trace a
    # condition-failed instruction), r2 differs after it
    "it_predicated_count": ("""
ldr    r0, [r4]
cmp    r0, #0
it     eq
moveq  r1, #1
add.w  r2, r1, #1
""", B, "data", False, {"r4": RAM + 0x100, "r1": 9}, {RAM + 0x100: 0}, {B + 0x2, B + 0x6, B + 0x8}, {}),

    # review round 6 ------------------------------------------------------------------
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
""", B, "skip", False, {"r0": 3}, {}, {B + 0x4, B + 0xA, B + 0xE}, {}),

    # r4 = -RAM, so r3 = 0 - r4 = RAM = r5
    "negated_pointer": ("""
ldr    r0, [r1]
rsb.w  r3, r4, #0
str    r0, [r3]
ldr    r6, [r5]
add.w  r7, r6, #1
""", B, "data", True, {"r1": RAM + 0x1000, "r4": (-RAM) & 0xFFFFFFFF, "r5": RAM},
        {RAM + 0x1000: 0x77}, {B + 0x6, B + 0x8, B + 0xA}, {}),

    # r4 = RAM + 3, so r3 = r4 & ~3 = RAM = r5
    "aligned_pointer": ("""
ldrb  r0, [r1]
bic.w r3, r4, #3
strb  r0, [r3]
ldrb  r6, [r5]
add.w r7, r6, #1
""", B, "data", True, {"r1": RAM + 0x1000, "r4": RAM + 3, "r5": RAM}, {RAM + 0x1000: 0x77},
        {B + 0x6, B + 0x8, B + 0xA}, {}),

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
""", B + 0xE, "data", False, {"r7": RAM + 0x200, "r5": RAM + 0x300, "r4": RAM + 0x100},
        {RAM + 0x200: "@4", RAM + 0x100: 0x66}, {B + 0x4}, {}),

    # review round 7 ------------------------------------------------------------------
    # str taints 4 bytes, strb clears byte 0: bytes 1-3 differ at exit (flip all bytes)
    "exit_memory_bytes": ("""
ldr   r0, [r1]
str   r0, [r4]
movs  r0, #0
strb  r0, [r4]
""", B, "data", False, {"r1": RAM + 0x100, "r4": RAM + 0x400}, {RAM + 0x100: 0x11223344},
        {B + 0x2}, {"flip": 0xFFFFFFFF, "mem_diff": {"r4 + 1", "r4 + 2", "r4 + 3"}}),

    # absolute exit location mem[0x20000000:4]
    "exit_memory_absolute": ("""
ldr    r0, [r1]
mov.w  r4, #0x20000000
str    r0, [r4]
""", B, "data", False, {"r1": RAM + 0x100}, {RAM + 0x100: 0x11223344}, {B + 0x6},
        {"flip": 0xFFFFFFFF}),

    # corrupted sp: the external callee reads its stack argument through it
    "call_reads_stack_argument": ("""
nop
bl    0x08000800
add.w r4, r0, #1
""", B, "regs", False, {"sp": RAM + 0x1FF00}, {RAM + 0x1FF00: 5, RAM + 0x1FF10: 9},
        {B + 0x2, B + 0x6}, {"regs": "sp", "flip": 0x10, "stub": "0098" "7047"}),  # ldr r0, [sp] ; bx lr

    # review round 8: lr + 16 lands on target
    "lr_offset_target": ("""
ldr    r0, [r4]
add.w  r3, lr, #16
bx     r3
target:
add.w  r1, r0, #1
""", B, "data", False, {"r4": RAM + 0x100, "lr": 0x07FFFFF9}, {RAM + 0x100: 0x66}, {B + 0x8}, {}),

    # review round 9: r4 even, so r3 = -1 and r6 = r0
    "masked_offset_difference": ("""
ldr    r0, [r1]
bic.w  r2, r4, #1
add.w  r3, r4, #1
bic.w  r3, r3, #1
sub.w  r3, r3, r2
sub.w  r3, r3, #1
and.w  r6, r0, r3
add.w  r7, r6, #1
""", B, "data", False, {"r1": RAM + 0x200, "r4": RAM + 0x100}, {RAM + 0x200: 0x66},
        {B + 0x16, B + 0x1A}, {}),

    # golden r0 == 0: beq taken; faulted: falls through to mov
    "branch_decision_observed": ("""
ldr   r0, [r4]
cmp   r0, #0
beq.n done
mov.w r1, #1
done:
nop
""", B, "data", False, {"r4": RAM + 0x100}, {RAM + 0x100: 0}, {B + 0x2, B + 0x4, B + 0x6}, {}),
}

# random cases where the fault cannot run (unreachable; only reachable through a blx
# whose random target never hits the callee: the fixed scenario covers that one)
INCONCLUSIVE_OK = {"unreachable_fault", "fault_in_indirect_callee"}
UNSUPPORTED_OK = {"corrupted_pc"}            # pc cannot be corrupted by this checker


def _need():
    if not HAVE_UNICORN:
        raise unittest.SkipTest("unicorn not installed")
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")


def _scenario(name):
    def t():
        _need()
        src, fault, model, noalias, regs, mem, required, opt = SCENARIOS[name]
        insns = load_listing(src)
        mem = {a: (insns[int(v[1:])].addr | 1 if isinstance(v, str) else v) for a, v in mem.items()}
        r = check_scenario(src, fault, model, opt.get("regs", ""), noalias, regs, mem,
                           flip=opt.get("flip", 0x80005A5A), stub_hex=opt.get("stub"))
        assert r.valid, f"{name}: fault not reached/activated ({r.summary()})"
        assert required <= r.observed, (f"{name}: scenario no longer exercises "
                                        f"{sorted(map(hex, required - r.observed))}")
        assert r.observed <= r.static, f"{name}: missed {sorted(map(hex, r.observed - r.static))}"
        assert not r.missed_exit, f"{name}: differs at exit but not tainted {sorted(r.missed_exit)}"
        assert not r.missed_mem, f"{name}: memory differs at exit but not tainted {sorted(r.missed_mem)}"
        if "mem_diff" in opt:
            assert r.mem_diff == opt["mem_diff"], f"{name}: bytes differing at exit {sorted(r.mem_diff)}"
        assert r.verdict == "PASS", r.verdict_line()
    t.__name__ = f"test_scenario_{name}"
    return t


def _random(name):
    def t():
        _need()
        src, fault, model, opts, _ = CASES[name]
        r = check(src, fault, model, opts.get("regs", ""), opts.get("noalias", False), trials=60)
        assert r.verdict != "UNSOUND", (f"{name}: missed {sorted(map(hex, r.missed))}"
                                        + (f", exit {sorted(r.missed_exit)}" if r.missed_exit else ""))
        if name in UNSUPPORTED_OK:
            assert r.verdict == "UNSUPPORTED", r.verdict_line()
        elif name not in INCONCLUSIVE_OK:
            assert r.verdict == "PASS", f"{name}: {r.verdict}\n{r.summary()}"
    t.__name__ = f"test_random_{name}"
    return t


for _n in SCENARIOS:
    globals()[f"test_scenario_{_n}"] = _scenario(_n)
for _n in CASES:
    globals()[f"test_random_{_n}"] = _random(_n)


def test_unreachable_is_inconclusive():
    _need()
    r = check("b.n done\nldr r0, [r4]\ndone:\nnop\n", B + 0x2, "data", trials=10)
    assert r.verdict == "INCONCLUSIVE" and r.reached == 0 and r.valid == 0, r.summary()


def test_skipped_it_fully_comparable():
    _need()
    src = SCENARIOS["it_skip_flags"][0]
    r = check_scenario(src, B + 0x2, "skip", "", False, {"r0": 0, "r1": 9, "r2": 7})
    assert (r.trials, r.reached, r.activated, r.full) == (1, 1, 1, 1), r.summary()


def test_stub_overlap_unsupported():
    _need()
    src = "0x08000800: ldr r0, [r4]\n0x08000802: bl 0x080007fe\n0x08000806: add.w r1, r0, #1\n"
    for r in (check(src, 0x08000800, trials=3), check_scenario(src, 0x08000800)):
        assert r.verdict == "UNSUPPORTED" and r.verdict_line().startswith(
            "UNSUPPORTED: external stub overlaps input code"), r.verdict_line()


def test_call_fault_after_callee_returns():
    """A data fault on a call to an external function corrupts the callee's results:
    the stub runs first (r1 = r1 ^ r0 = 6), then r0-r3 are flipped."""
    _need()
    src = "bl 0x08000800\nadd.w r2, r1, #1\nadd.w r3, r2, #1\n"
    r = check_scenario(src, B, "data", "", False, {"r0": 5, "r1": 3}, flip=1)
    got = {k: r.exit_values[k] for k in ("r0", "r1", "r2", "r3")}
    assert got == {"r0": (5, 4), "r1": (6, 7), "r2": (7, 8), "r3": (8, 9)}, got
    assert r.verdict == "PASS", r.verdict_line()


def test_exit_memory_compared():
    _need()
    src = "ldr r0, [r1]\nstr r0, [r4]\nmovs r0, #0\nstrb r0, [r4]\n"
    r = check(src, B, trials=40)
    assert r.mem_diff == {"r4 + 1", "r4 + 2", "r4 + 3"} and not r.missed_mem, r.summary()
    assert r.verdict == "PASS", r.verdict_line()
    # not vacuous: without the static exit memory the same differences are a miss
    from validate_concrete import _Stats, _static, run
    insns, lifted, k, res, corrupt, cm = _static(src, B, "data", "", False)
    init = {f"r{i}": 0 for i in range(13)}
    init.update(r1=RAM + 0x100, r4=RAM + 0x400, sp=RAM + 0x1F000)
    ram = bytearray(0x20000)
    ram[0x100:0x104] = (0x11223344).to_bytes(4, "little")
    g = run(insns, init, bytes(ram), None, "data", (), 0)
    f = run(insns, init, bytes(ram), k, "data", corrupt, 0xFFFFFFFF, corrupt_mem=cm)
    st = _Stats()
    st.add(g, f, lifted, B, init, exit_locs=())
    assert st.missed_mem == {"r4 + 1", "r4 + 2", "r4 + 3"}, st.missed_mem
    assert st.result(res, lifted).verdict == "UNSOUND"


def test_injection_unsupported():
    _need()
    r = check("nop\nmrs r0, APSR\nadd.w r1, r0, #1\n", B, "regs", "Q", trials=3)
    assert r.verdict_line() == "UNSUPPORTED: concrete injection for Q is not implemented.", \
        r.verdict_line()
    r = check_scenario("nop\nmov.w r0, #1\nadd.w r1, r0, #2\n", B, "regs", "pc")
    assert r.verdict == "UNSUPPORTED" and "pc" in r.note, r.verdict_line()


def test_stubs_overlapping_each_other():
    _need()
    src = "ldr r0, [r4]\nbl 0x08000800\nbl 0x08000802\nadd.w r1, r0, #1\n"
    r = check(src, B, trials=3)
    assert r.verdict == "UNSUPPORTED" and "overlap each other" in r.note, r.verdict_line()


def test_covered_absolute_locations():
    _need()
    from stage1.step4_domain import EMPTY, Loc
    from validate_concrete import covered
    locs = [Loc(EMPTY, 0x20000000, 4)]
    assert covered(0x20000000, locs, {}) and covered(0x20000003, locs, {})
    assert not covered(0x20000004, locs, {}) and not covered(0x20001000, locs, {})
    assert covered(0x00000001, [Loc(EMPTY, 0xFFFFFFFE, 4)], {})            # wraps around
    assert covered(0x20000105, [Loc(frozenset({"r4@in"}), 1, 3)], {"r4": 0x20000104})


def test_fault_induced_exception():
    """The faulted pointer leaves RAM: the faulty run raises at ldr r1, [r0]. Only the
    prefix is comparable; the raising instruction counts as behaving differently."""
    _need()
    src = "ldr r0, [r4]\nldr r1, [r0]\nadd.w r2, r1, #1\nadd.w r3, r2, #1\n"
    r = check_scenario(src, B, "data", "", False, {"r4": RAM + 0x100},
                       {RAM + 0x100: RAM + 0x200, RAM + 0x200: 5}, flip=0x80000000)
    assert (r.trials, r.reached, r.activated, r.full, r.partial, r.exceptions) == (1, 1, 1, 0, 1, 1), \
        r.summary()
    assert r.observed == {B + 0x2} and r.verdict == "PASS", (r.observed, r.verdict)
    assert r.verdict_line() == "PASS: No counterexample observed"


# SLEIGH flag semantics vs the Cortex-M4 model in Unicorn, after the CY patch
SLEIGH_FLAG_INSNS = [
    "ands.w r1, r2, r0, lsl #1", "ands.w r1, r2, r0, lsr #3", "ands.w r1, r2, r0, asr #5",
    "ands.w r1, r2, r0, ror #7", "ands.w r1, r2, r0, rrx", "ands.w r1, r2, r0",
    "ands.w r1, r0, #0xff", "ands.w r1, r0, #0xff00", "ands.w r1, r0, #0x00ff00ff",
    "ands.w r1, r0, #0xff000000", "orrs.w r1, r2, r0, lsl #4", "eors.w r1, r2, r0, lsr #1",
    "bics.w r1, r2, r0, asr #31", "orns r1, r2, r0, lsl #2", "mvns.w r1, r0, lsl #2",
    "movs.w r1, #0xff00", "movs.w r1, #0x80000000", "mvns.w r1, #0xff00",
    "tst.w r0, #0xff00", "tst.w r0, r2, lsl #3", "teq.w r0, #0x80000000",
    "teq.w r0, r2, ror #4", "lsls.w r1, r0, #3", "lsls.w r1, r0, r2", "asrs.w r1, r0, #31",
    "adds.w r1, r0, r2", "subs.w r1, r0, r2", "adcs.w r1, r0, r2", "sbcs.w r1, r0, r2",
    # LSR #32 (imm5 = 0): SLEIGH used a shift of 0 for the 32-bit MOV form (patched)
    "lsrs.w r1, r0, #32", "lsr.w r1, r0, #32", "asrs.w r1, r0, #32", "lsrs r1, r0, #32",
    "ands.w r1, r2, r0, lsr #32", "adds.w r1, r2, r0, lsr #32"]


def test_sleigh_flags_match_hardware():
    _need()
    import random
    from unicorn import Uc, UC_ARCH_ARM, UC_MODE_MCLASS, UC_MODE_THUMB
    from unicorn import arm_const as A
    from stage1.step2_lift import lift, register_map
    from stage1.step4_domain import _fold, mask
    reg = register_map()
    fl = {"NG": 31, "ZR": 30, "CY": 29, "OV": 28}
    rng = random.Random(9)
    bad = []
    for text in SLEIGH_FLAG_INSNS:
        L = lift(load_listing(f"0x08000000: {text}\n"))[0]
        for _ in range(100):
            regs = {f"r{i}": rng.getrandbits(32) for i in range(8)}
            if "r0, r2" in text and "lsls" in text:
                regs["r2"] = rng.choice([0, 1, 31, 32, 33, rng.getrandbits(8)])
            nzcv = rng.getrandbits(4)
            st = {reg[n]: v for n, v in regs.items()}
            st.update({reg[f]: (nzcv >> (b - 28)) & 1 for f, b in fl.items()})
            u = {}
            for op in L.ops:
                vals = [v.offset & mask(v.size) if v.space == "const" else
                        (u if v.space == "unique" else st).get((v.offset, v.size), 0) for v in op.ins]
                r = _fold(op.opcode, vals, [v.size for v in op.ins], op.out.size) & mask(op.out.size)
                (u if op.out.space == "unique" else st)[(op.out.offset, op.out.size)] = r
            uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
            uc.ctl_set_cpu_model(A.UC_CPU_ARM_CORTEX_M4)
            uc.mem_map(0x08000000, 0x1000)
            uc.mem_write(0x08000000, L.insn.raw)
            for n, v in regs.items():
                uc.reg_write(getattr(A, f"UC_ARM_REG_{n.upper()}"), v)
            uc.reg_write(A.UC_ARM_REG_XPSR, (nzcv << 28) | (1 << 24))
            uc.emu_start(0x08000001, 0x08000000 + L.insn.size)
            x = uc.reg_read(A.UC_ARM_REG_XPSR)
            hw = {f: (x >> b) & 1 for f, b in fl.items()}
            if any(st[reg[f]] != hw[f] for f in fl) or (
                    not text.startswith(("tst", "teq")) and st[reg["r1"]] != uc.reg_read(A.UC_ARM_REG_R1)):
                bad.append(text)
                break
    assert not bad, f"P-code flags differ from hardware for: {bad}"


def test_s_forms_match_hardware():
    """Each proposed flag-setting form computes the same registers as the original on
    the Cortex-M4 model, and leaves every flag outside its stated writes unchanged."""
    _need()
    import random
    from unicorn import Uc, UC_ARCH_ARM, UC_MODE_MCLASS, UC_MODE_THUMB
    from unicorn import arm_const as A
    from stage1.step2_lift import lift
    from stage1.step6_report import s_form_info
    rng = random.Random(5)
    regs = [getattr(A, f"UC_ARM_REG_R{i}") for i in range(13)] + [A.UC_ARM_REG_SP, A.UC_ARM_REG_LR]
    bits = {"NG": 31, "ZR": 30, "CY": 29, "OV": 28}

    def execute(insns, init, nzcv):
        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        uc.ctl_set_cpu_model(A.UC_CPU_ARM_CORTEX_M4)
        uc.mem_map(0x08000000, 0x1000)
        for i in insns:
            uc.mem_write(i.addr, i.raw)
        for r, v in zip(regs, init):
            uc.reg_write(r, v)
        uc.reg_write(A.UC_ARM_REG_XPSR, (nzcv << 28) | (1 << 24))
        uc.emu_start(insns[0].addr | 1, insns[-1].end, count=len(insns))
        return [uc.reg_read(r) for r in regs], uc.reg_read(A.UC_ARM_REG_XPSR) >> 28

    bad = []
    for text, cond, name in S_FORMS:
        if name is None:
            continue
        pre = f"it {cond}\n" if cond else ""
        orig = load_listing(pre + text)
        info = s_form_info(lift(orig)[-1])
        sf = load_listing(pre + info["text"])
        for _ in range(60):
            init = [rng.getrandbits(32) for _ in regs]
            init[13] = 0x20000000 + 4 * rng.randrange(1 << 10)     # sp: word aligned
            for i in (6, 7, 2):
                if rng.random() < 0.4:
                    init[i] = rng.choice([0, 1, 31, 32, 33])        # shift amounts
            nzcv = rng.getrandbits(4)
            ro, _ = execute(orig, init, nzcv)
            rs, fs = execute(sf, init, nzcv)
            kept = [f for f in bits if f not in info["must"] + info["may"]]
            if ro != rs or any((fs >> (bits[f] - 28)) & 1 != (nzcv >> (bits[f] - 28)) & 1 for f in kept):
                bad.append(f"{text} -> {info['text']}")
                break
    assert not bad, f"s-form differs from the original: {bad}"


if __name__ == "__main__":
    tests = ([("sleigh flags vs hardware", test_sleigh_flags_match_hardware),
              ("s-forms vs hardware", test_s_forms_match_hardware),
              ("unreachable fault -> INCONCLUSIVE", test_unreachable_is_inconclusive),
              ("fault-induced exception stats", test_fault_induced_exception),
              ("skipped IT: activated, fully comparable", test_skipped_it_fully_comparable),
              ("stub over the code -> UNSUPPORTED", test_stub_overlap_unsupported),
              ("call fault after the callee returns", test_call_fault_after_callee_returns),
              ("exit memory compared", test_exit_memory_compared),
              ("Q / pc injection -> UNSUPPORTED", test_injection_unsupported),
              ("stubs overlapping each other -> UNSUPPORTED", test_stubs_overlapping_each_other),
              ("covered(): absolute and entry-register locations", test_covered_absolute_locations)]
             + [(f"scenario {n}", globals()[f"test_scenario_{n}"]) for n in SCENARIOS]
             + [(f"random   {n}", globals()[f"test_random_{n}"]) for n in CASES])
    fails = skips = 0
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
    print(f"\n{ran - fails}/{ran} passed" + (f", {skips} skipped" if skips else ""))
    sys.exit(1 if fails else 0)
