"""Step 6 - classify, print, and export.

S1 = affected instructions that are arithmetic / data-processing. For each one
this step records what Stage 2 will need:
    op          base operation ('add', 'sub', 'and', ...)
    flags now   flags the instruction already writes (from P-code)
    s-form      coarse class; the exact encoding check belongs to Stage 2
                'already'                sets flags now (adds, cmp, tst, ...): a free monitor
                'potentially_available'  the operation has a flag-setting T32 form
                                         (add -> adds.w, and -> ands.w, ...)
                'operand_dependent'      depends on the operands: addw/subw/movw (only if
                                         the immediate is a modified immediate, e.g.
                                         #128 yes, #1665 no), mul (16-bit MULS only, low
                                         registers, Rd == Rm), any form using sp or pc
                'unavailable'            no flag-setting form (mla, umull, ubfx, uxtb, ...)
    IT-cond     executes under an IT condition (16-bit forms do not set flags there)
"""
from __future__ import annotations

import json
import re

from .step5_slice import SliceResult

_COND = "eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al"
WITH_S = {"adc", "add", "and", "asr", "bic", "eor", "lsl", "lsr", "mov", "mul", "mvn",
          "neg", "orn", "orr", "ror", "rrx", "rsb", "sbc", "sub"}
COMPARE = {"cmn", "cmp", "teq", "tst"}
NO_S = {
    "addw", "subw", "movw", "movt", "mla", "mls", "umull", "smull", "umlal", "smlal", "umaal",
    "sdiv", "udiv", "ubfx", "sbfx", "bfi", "bfc", "rbit", "rev", "rev16", "revsh", "clz",
    "uxtb", "uxth", "sxtb", "sxth", "uxtab", "uxtah", "sxtab", "sxtah", "uxtb16", "sxtb16",
    "uxtab16", "sxtab16", "ssat", "usat", "ssat16", "usat16", "qadd", "qsub", "qdadd",
    "qdsub", "qadd16", "qadd8", "qsub16", "qsub8", "qasx", "qsax", "sadd16", "sadd8",
    "ssub16", "ssub8", "sasx", "ssax", "uadd16", "uadd8", "usub16", "usub8", "uasx", "usax",
    "shadd16", "shadd8", "shsub16", "shsub8", "shasx", "shsax", "uhadd16", "uhadd8",
    "uhsub16", "uhsub8", "uhasx", "uhsax", "uqadd16", "uqadd8", "uqsub16", "uqsub8",
    "uqasx", "uqsax", "smulbb", "smulbt", "smultb", "smultt", "smulwb", "smulwt", "smlabb",
    "smlabt", "smlatb", "smlatt", "smlawb", "smlawt", "smlad", "smladx", "smlsd", "smlsdx",
    "smlald", "smlaldx", "smlsld", "smlsldx", "smlalbb", "smlalbt", "smlaltb", "smlaltt",
    "smuad", "smuadx", "smusd", "smusdx", "smmul", "smmulr", "smmla", "smmlar", "smmls",
    "smmlsr", "usad8", "usada8", "sel", "pkhbt", "pkhtb"}
_BASES = sorted(WITH_S | COMPARE | NO_S, key=len, reverse=True)
_SUFFIX = re.compile(rf"^(s?)({_COND})?$")


def classify_mnemonic(mnem: str) -> dict:
    m = mnem.lower()
    width = ""
    if m.endswith((".w", ".n")):
        m, width = m[:-2], m[-2:]
    for base in _BASES:
        if m.startswith(base):
            mm = _SUFFIX.match(m[len(base):])
            if mm:
                group = "with_s" if base in WITH_S else "compare" if base in COMPARE else "no_s"
                return {"arith": True, "op": base, "group": group,
                        "s_suffix": bool(mm.group(1)), "cond": mm.group(2) or "", "width": width}
    return {"arith": False, "op": m, "group": "", "s_suffix": False, "cond": "", "width": width}


OPERAND_DEPENDENT = {"addw", "subw", "movw", "mul"}
_SP_PC = re.compile(r"\b(sp|pc|r13|r15)\b")


def s_form(cls: dict, flags_now: list[str], ops: str = "") -> str:
    if cls["group"] == "compare" or flags_now:
        return "already"
    if cls["op"] in OPERAND_DEPENDENT:
        return "operand_dependent"
    if cls["group"] == "with_s":
        return "operand_dependent" if _SP_PC.search(ops.lower()) else "potentially_available"
    return "unavailable"


def s1(res: SliceResult) -> list[int]:
    return [k for k in res.affected()
            if classify_mnemonic(res.lifted[k].insn.mnem)["arith"]]


def _why(res: SliceResult, k: int) -> str:
    e = res.effects.get(k)
    parts = []
    if e and e.reads_tainted:
        parts.append("data: " + ", ".join(sorted(e.reads_tainted)))
    if k in res.control_from:
        parts.append("control: " + ", ".join(
            f"{res.lifted[d].insn.addr:#x}" for d in sorted(res.control_from[k])))
    if e and e.decision_tainted:
        parts.append("branch decision")
    if e and e.call_tainted:
        parts.append("call inputs")
    return "; ".join(parts) or "-"


def print_report(res: SliceResult, show_all: bool = False, show_pcode: bool = False) -> None:
    L = res.lifted
    f = L[res.fault_idx].insn
    alias = ("no-alias (distinct base pointers assumed disjoint)" if res.noalias
             else "conservative (distinct base pointers may alias; --noalias to assume disjoint)")
    print("Stage 1 - forward slice of a faulted instruction")
    print(f"  fault       : [{f.idx}] {f.addr:#010x}  {f.text}")
    print(f"  model       : {res.model}" + (f" {','.join(res.seed_regs)}" if res.seed_regs else ""))
    print(f"  corrupts    : {' '.join(res.seed_desc) or '(nothing architectural)'}")
    print(f"  alias model : {alias}")
    print(f"  blocks/loops: {len(res.cfg.blocks)} blocks, "
          f"{len(res.cyclic)} in loops, {res.rounds} control round(s)")
    print()

    aff = res.affected()
    rows = range(len(L)) if show_all else aff
    title = "All instructions" if show_all else "Affected instructions"
    print(f"{title}: {len(aff)} affected of {len(L)}")
    w = max([len(L[k].insn.text) for k in rows] + [11])
    print(f"  {'idx':>4}  {'address':<10}  {'instruction':<{w}}  why")
    for k in rows:
        ins = L[k].insn
        mark = ">" if k == res.fault_idx else ("*" if L[k].sleigh_cy_suspect else " ")
        why = "FAULT SITE" if k == res.fault_idx else (_why(res, k) if res.is_affected(k) else "")
        print(f" {mark}{k:>4}  {ins.addr:#010x}  {ins.text:<{w}}  {why}")
        if show_pcode and (k in aff or k == res.fault_idx):
            for op in L[k].ops:
                print(f"{'':>20}| {op}")
    print()

    s = s1(res)
    print(f"S1 - affected arithmetic instructions: {len(s)}")
    if s:
        w = max(len(L[k].insn.text) for k in s)
        print(f"  {'idx':>4}  {'address':<10}  {'instruction':<{w}}  {'op':<6} "
              f"{'flags now':<12} {'s-form':<22} IT-cond")
        for k in s:
            ins = L[k].insn
            cls = classify_mnemonic(ins.mnem)
            fl = L[k].flags_written
            mark = "*" if L[k].sleigh_cy_suspect else " "
            print(f" {mark}{k:>4}  {ins.addr:#010x}  {ins.text:<{w}}  {cls['op']:<6} "
                  f"{(','.join(fl) or '-'):<12} {s_form(cls, fl, ins.ops):<22} "
                  f"{'yes' if L[k].conditional else 'no'}")
    print()
    print(f"Tainted at snippet exit: {' '.join(res.exit_regs) or '-'}"
          + (f"  |  memory: {' '.join(res.exit_mem)}" if res.exit_mem else ""))
    for wmsg in res.warnings:
        print(f"note: {wmsg}")


def to_json(res: SliceResult, path: str) -> None:
    L = res.lifted
    recs = []
    for k, Lk in enumerate(L):
        ins = Lk.insn
        e = res.effects.get(k)
        cls = classify_mnemonic(ins.mnem)
        recs.append({
            "idx": k, "addr": ins.addr, "addr_hex": f"{ins.addr:#010x}",
            "user_addr": ins.user_addr, "bytes": ins.raw.hex(), "text": ins.text,
            "func": ins.func, "fault_site": k == res.fault_idx,
            "affected": res.is_affected(k),
            "why": {
                "data_inputs": sorted(e.reads_tainted) if e else [],
                "control_from": [L[d].insn.addr for d in sorted(res.control_from.get(k, ()))],
                "decision_tainted": bool(e and e.decision_tainted),
                "call_tainted": bool(e and e.call_tainted),
            },
            "arith": cls, "s_form": s_form(cls, Lk.flags_written, ins.ops),
            "flags_written_now": Lk.flags_written,
            "reg_reads": sorted(Lk.reg_reads), "reg_writes": sorted(Lk.reg_writes),
            "kind": Lk.kind, "conditional": Lk.conditional,
            "block": res.cfg.block_of[k], "in_loop": res.cfg.block_of[k] in res.cyclic,
            "sleigh_cy_suspect": Lk.sleigh_cy_suspect,
            "pcode": [str(op) for op in Lk.ops],
        })
    out = {
        "stage": 1,
        "fault": {"idx": res.fault_idx, "addr": L[res.fault_idx].insn.addr,
                  "text": L[res.fault_idx].insn.text, "model": res.model,
                  "seed_regs": list(res.seed_regs), "corrupts": res.seed_desc},
        "noalias": res.noalias,
        "affected": res.affected(),
        "S1": s1(res),
        "exit_taint": {"regs": res.exit_regs, "mem": res.exit_mem},
        "warnings": res.warnings,
        "instructions": recs,
    }
    with open(path, "w") as fh:
        json.dump(out, fh, indent=2)
