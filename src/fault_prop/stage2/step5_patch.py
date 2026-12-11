"""Step 5 - build the patched program and verify it statically.

Every CONVERT decision replaces the instruction's bytes in place (a shorter s-form is
followed by a 16-bit nop, so every address stays where it was). REASSEMBLE decisions
are not applied: they need the assembly source.

The patched program is lifted again from its bytes, in its own IT context, and
compared with the original:
    layout     every original address still starts an instruction of the same size
               (a padded one: s-form + nop)
    unchanged  every instruction that was not patched has the same P-code
    patched    each s-form, as decoded in place, passes the step-3 comparison (flag
               writes as stated, no new flag read, same registers written, same
               register values on random inputs)
    control    the fault-free CFG of the patched program has the same successors for
               every instruction (nops skipped)
    flags      the reaching-definitions check of step 4 on the patched program with
               its own flag table: no flag written by a converted instruction
               reaches a reader (or a region exit, --scope region)
"""
from __future__ import annotations

from dataclasses import dataclass, field

from ..stage1.step1_listing import Insn, ListingError
from ..stage1.step2_lift import Lifted, lift
from ..stage1.step3_cfg import EXIT
from ..stage1.step5_slice import SliceResult
from ..stage1.step6_report import _insn_succs, flag_table
from .step2_golden import golden_analysis
from .step3_encode import NOP16, Encoding, compare
from .step4_select import Decision, describe, flag_reaching_check


@dataclass
class Patched:
    insns: list[Insn]
    lifted: list[Lifted]
    res: SliceResult                       # fault-free analysis of the patched program
    region: tuple[int, int] | None         # region, extended over a trailing nop
    patched: dict[int, int] = field(default_factory=dict)   # address -> index in patched
    pads: set[int] = field(default_factory=set)              # addresses of inserted nops
    problems: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems


def build(insns: list[Insn], decisions: dict[int, Decision], enc: dict[int, Encoding]
          ) -> tuple[list[Insn], set[int]]:
    """Patched instruction list (same addresses; nops after shorter s-forms)."""
    conv = {d.idx: d for d in decisions.values() if d.decision == "CONVERT"}
    out: list[Insn] = []
    pads: set[int] = set()
    for i in insns:
        d = conv.get(i.idx)
        if d is None:
            out.append(Insn(len(out), i.addr, i.raw, i.mnem, i.ops, i.func, i.user_addr))
            continue
        S = enc[d.idx].lifted.insn
        out.append(Insn(len(out), i.addr, S.raw, S.mnem, S.ops, i.func, i.user_addr))
        if len(S.raw) < len(i.raw):
            pad = i.addr + len(S.raw)
            out.append(Insn(len(out), pad, NOP16, "nop", "", i.func))
            pads.add(pad)
    return out, pads


def _succ_addrs(res: SliceResult, k: int, pads: set[int]) -> set:
    L = res.lifted
    out = set()
    for s in _insn_succs(res, k):
        while s != EXIT and L[s].insn.addr in pads:          # step over an inserted nop
            nxt = _insn_succs(res, s)
            s = nxt[0] if len(nxt) == 1 else EXIT
        out.add("EXIT" if s == EXIT else L[s].insn.addr)
    return out


def patch_and_verify(orig: SliceResult, decisions: dict[int, Decision], enc: dict[int, Encoding],
                     scope: str, region: tuple[int, int] | None, noalias: bool,
                     entries: tuple[int, ...]) -> Patched:
    L0 = orig.lifted
    insns0 = [L.insn for L in L0]
    insns, pads = build(insns0, decisions, enc)
    if region is not None and region[1] + 2 in pads:
        region = (region[0], region[1] + 2)
    problems: list[str] = []
    try:
        lifted = lift(insns)
    except ListingError as e:
        return Patched(insns, [], orig, region, {}, pads, [f"patched program does not decode: {e}"])
    idx = {L.insn.addr: k for k, L in enumerate(lifted)}
    conv = {d.addr: d for d in decisions.values() if d.decision == "CONVERT"}

    for k0, L in enumerate(L0):
        a = L.insn.addr
        P = lifted[idx[a]] if a in idx else None
        if P is None:
            problems.append(f"{a:#x}: no instruction starts here in the patched program")
            continue
        if a in conv:
            d = conv[a]
            if P.insn.raw != d.new_bytes:
                problems.append(f"{a:#x}: patched bytes {P.insn.raw.hex()} != {d.new_bytes.hex()}")
            for p in compare(L, P, d.must, d.may, len(d.new_bytes), trials=100):
                problems.append(f"{a:#x}: {p}")
        elif [str(o) for o in P.ops] != [str(o) for o in L.ops] or P.insn.raw != L.insn.raw:
            problems.append(f"{a:#x}: {L.insn.text} decodes differently in the patched program "
                            f"({P.insn.text})")

    res = golden_analysis(lifted, noalias, entries)
    for k0, L in enumerate(L0):
        a = L.insn.addr
        if a not in idx:
            continue
        s0 = _succ_addrs(orig, k0, set())
        s1 = _succ_addrs(res, idx[a], pads)
        if s0 != s1:
            fmt = lambda s: ", ".join(sorted(x if isinstance(x, str) else f"{x:#x}" for x in s))  # noqa: E731
            problems.append(f"{a:#x}: successors {fmt(s1)} in the patched program, {fmt(s0)} "
                            "in the original")

    converted = [idx[a] for a in conv if a in idx]
    for v in flag_reaching_check(res, flag_table(res), converted, scope, region):
        problems.append("patched program: " + describe(res, v))
    return Patched(insns, lifted, res, region, {a: idx[a] for a in conv if a in idx}, pads,
                   problems)
