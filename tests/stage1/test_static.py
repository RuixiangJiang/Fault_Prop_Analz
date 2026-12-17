"""Stage 1 static tests.

    python -m pytest tests/stage1            (or: python tests/stage1/test_static.py)

Every snippet in tests/stage1/snippets is run through the CLI and checked against
its header (affected instructions, report text, JSON). The other tests check single
parts: s-form rules against GNU as and P-code, flag semantics, the conversion
check, S1 by propagation and by observation. Tests that assemble plain text need
arm-none-eabi binutils and are skipped without them.
"""
from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]

from fault_prop.stage1 import cli                                   # noqa: E402
from fault_prop.stage1.step1_listing import find_tool, load_listing  # noqa: E402
from fault_prop.stage1.step2_lift import lift                       # noqa: E402
from fault_prop.stage1.step3_cfg import CFG                         # noqa: E402
from fault_prop.stage1.step4_domain import expand_regs              # noqa: E402
from fault_prop.stage1.step5_slice import run_slice                 # noqa: E402
from fault_prop.stage1.step6_report import s1                       # noqa: E402
from tests.runner import run_all                                    # noqa: E402
from tests.stage1.cases import S_FORMS, SNIPPETS                    # noqa: E402

HAVE_BINUTILS = all(find_tool("arm-none-eabi-" + t) for t in ("as", "ld", "objdump"))


def affected(src, fault, model="data", regs="", noalias=False):
    insns = load_listing(src)
    lifted = lift(insns)
    cfg = CFG.build(lifted)
    k = next(i.idx for i in insns if i.addr == fault)
    res = run_slice(lifted, cfg, k, model, expand_regs(regs) if regs else (), noalias)
    return {lifted[j].insn.addr for j in res.affected()}, res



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
    s = SNIPPETS["skip_closes_loop"]
    _, res = affected(s.src, s.fault, s.model)
    in_loop = [res.cfg.block_of[k] in res.cyclic for k in range(len(res.lifted))]
    assert in_loop == [True, True, True, True, False, False], in_loop


def test_call_exit_memory_unknown():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    s = SNIPPETS["call_under_corrupted_branch"]
    _, res = affected(s.src, s.fault, s.model)
    assert "mem[?]" in res.exit_mem, res.exit_mem


def _gas(lines: list[str]) -> set[int]:
    """Assemble one line per entry with GNU as (warnings are errors); return the
    indices of the lines it rejects."""
    import re
    import subprocess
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
    from fault_prop.stage1.step6_report import modified_imm
    rng = random.Random(4)
    vals = list(range(4096)) + [rng.getrandbits(32) for _ in range(300)]
    vals += [(b << k) & 0xFFFFFFFF for b in (0x81, 0xFF, 0xA5) for k in range(0, 32)]
    vals += [b * m for b in (1, 0x5A, 0xFF) for m in (0x00010001, 0x01000100, 0x01010101)]
    rejected = _gas([f"teq.w r0, #{v}" for v in vals])          # teq has no substitute form
    bad = [hex(v) for n, v in enumerate(vals) if modified_imm(v)[0] == (n in rejected)]
    assert not bad, f"modified_imm disagrees with GNU as for {bad[:10]}"
    assert modified_imm(128) == (True, False) and modified_imm(1665) == (False, False)
    assert modified_imm(0x20000000) == (True, True) and modified_imm(0xFF00FF00) == (True, False)


def pcode_run(L, inputs: dict[str, int]) -> dict[str, int]:
    """Concrete P-code interpreter for one data-processing instruction: registers in,
    registers out (byte-addressed register and unique spaces; a CBRANCH to the next
    instruction ends it, as an IT condition that fails)."""
    from fault_prop.stage1.step2_lift import register_map
    from fault_prop.stage1.step4_domain import _fold, mask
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
    from fault_prop.stage1.step4_domain import flag_semantics
    from fault_prop.stage1.step6_report import classify_mnemonic, s_form_info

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
    from fault_prop.stage1.step6_report import flag_table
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
    from fault_prop.stage1.step6_report import conversion_check, flag_table, s1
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
    from fault_prop.stage1.step6_report import s1, to_json
    res = _result("b.n done\nadd.w r0, r1, #1\ndone:\nnop\n", 0x08000002)
    assert not res.fault_reachable and s1(res) == [] and res.affected() == []
    with tempfile.TemporaryDirectory() as d:
        to_json(res, os.path.join(d, "o.json"))
        out = json.load(open(os.path.join(d, "o.json")))
    assert out["output"] == [] and out["S1"] == [], (out["output"], out["S1"])


def test_exclusive_entries():
    """CFG.build(..., exclusive_entries=True): only the given entry addresses are
    entries, not also the first instruction and the function symbols. A routine at
    0x08000004 entered there alone cannot reach the code at 0x08000000, which is
    otherwise an entry of its own; the default keeps both."""
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    src = "movs r0, #1\nbx lr\nldr r1, [r0]\nadds r1, #1\nstr r1, [r0, #4]\nbx lr\n"
    lifted = lift(load_listing(src))
    g = CFG.build(lifted, None, (0x08000004,))
    x = CFG.build(lifted, None, (0x08000004,), exclusive_entries=True)
    first = lambda c: sorted(lifted[c.blocks[b][0]].insn.addr for b in c.entry_blocks)
    assert first(g) == [0x08000000, 0x08000004] and first(x) == [0x08000004]
    k0 = 0                                       # movs r0, #1: only reachable from 0x0
    res = run_slice(lifted, g, k0, "data", entry_addrs=(0x08000004,))
    assert res.fault_reachable
    res = run_slice(lifted, x, k0, "data", entry_addrs=(0x08000004,), exclusive_entries=True)
    assert not res.fault_reachable and res.affected() == []
    assert any("(--entry only)" in w for w in res.warnings)
    try:
        CFG.build(lifted, None, (), exclusive_entries=True)
    except ValueError:
        pass
    else:
        raise AssertionError("exclusive_entries without entries accepted")


def test_conditional_internal_call_cfg():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    src = SNIPPETS["conditional_internal_call"].src
    res = _result(src, 0x08000000)
    cfg, L = res.cfg, res.lifted
    b = cfg.block_of[3]                                       # bleq helper
    firsts = [L[cfg.blocks[x][0]].insn.addr for x in cfg.succ[b]]
    assert firsts == [0x08000010, 0x0800000A], [hex(a) for a in firsts]   # helper, add.w
    assert not any("unknown target" in w for w in res.warnings), res.warnings   # bx lr resolved


def test_conditional_external_call_flags():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    from fault_prop.stage1.step6_report import conversion_check, flag_table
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
    from fault_prop.stage1.step6_report import conversion_check, flag_table
    src = ("ldr r0, [r4]\ncmp r5, r6\nmov.w r1, r0\nit vs\nbxvs lr\n"
           "beq.n target\nmov.w r2, #1\ntarget:\nbx lr\n")
    res = _result(src, 0x08000000)
    c = conversion_check(res, flag_table(res), scope="region")[2]
    assert c["verdict"] == "UNSAFE" and [(r["flag"], r["reader"]) for r in c["reasons"]] == \
        [("ZR", 0x0800000C)], c


def test_addw_and_mov_conversions():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    from fault_prop.stage1.step6_report import conversion_check, flag_table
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
    from fault_prop.stage1.step6_report import conversion_check, flag_table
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
    from fault_prop.stage1.step6_report import conversion_check, flag_table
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
    from fault_prop.stage1.step6_report import s1, s_observation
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
    from fault_prop.stage1.step6_report import s_observation
    res = _result("ldr r0, [r4]\nmov.w r2, #0\nand.w r1, r2, r0, lsl #1\ncmp r5, #0\nnop\n",
                  0x08000000)
    with patch("fault_prop.stage1.step6_report._lift_s_forms", return_value={}):
        obs = s_observation(res)
    assert 2 in obs and "CY" in obs[2]["flags"] and obs[2]["exact"] is False, obs
    # register (write-back) fault: the fault site's own flags stay clean, also here
    insns = load_listing("add.w r0, r1, #1\nadd.w r2, r0, #1\ncmp r5, #0\nnop\n")
    lifted = lift(insns)
    res = run_slice(lifted, CFG.build(lifted), 0, "regs", expand_regs("r0"))
    with patch("fault_prop.stage1.step6_report._lift_s_forms", return_value={}):
        obs = s_observation(res)
    assert 0 not in obs and 1 in obs, obs


def test_s_observation_fault_models():
    """At the fault site: data = fault in the computation (s-form flags differ),
    skip = flags stale (differ), regs = write-back fault (flags correct)."""
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    from fault_prop.stage1.step6_report import s_observation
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
    from fault_prop.stage1.step6_report import to_json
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
    from fault_prop.stage1.step4_domain import AV, Env, evaluate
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


def test_objdump_input():
    got, res = affected(OBJDUMP_EXAMPLE, 0x08000480)
    assert got == {0x08000482, 0x08000486, 0x0800048A, 0x08000492}, sorted(map(hex, got))
    assert [res.lifted[k].insn.addr for k in s1(res)] == sorted(got)


def run_cli(path, args: list[str]) -> tuple[int, str, dict]:
    """Run the stage-1 CLI in-process; return exit code, report text, JSON output."""
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "out.json")
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main([str(path)] + args + ["--json", out])
        return rc, buf.getvalue(), (json.load(open(out)) if rc == 0 else {})


def _snippet_test(name):
    def t():
        if not HAVE_BINUTILS:
            raise unittest.SkipTest("arm-none-eabi binutils not found")
        s = SNIPPETS[name]
        rc, report, d = run_cli(s.path, s.run)
        assert rc == 0, f"{name}: exit code {rc}"
        got = {d["instructions"][k]["addr"] for k in d["affected"]}
        assert got == s.affected, (f"{name}: affected {sorted(map(hex, got))}, "
                                   f"expected {sorted(map(hex, s.affected))}")
        for text in s.expect:
            assert text in report, f"{name}: report lacks {text!r}"
        for expr in s.json:
            assert eval(expr, {}, {"d": d}), f"{name}: JSON check failed: {expr}"
    t.__name__ = f"test_snippet_{name}"
    t.__doc__ = f"snippet {name}: {SNIPPETS[name].desc}"
    return t


for _n in SNIPPETS:
    globals()[f"test_snippet_{_n}"] = _snippet_test(_n)


if __name__ == "__main__":
    sys.exit(run_all(dict(globals())))
