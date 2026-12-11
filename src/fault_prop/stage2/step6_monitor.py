"""Step 6 - monitor points of the patched program, for Stage 3.

A monitor is a Stage-1 candidate that sets flags in the patched program: an
instruction that set them already (ALREADY) or a converted one (CONVERT). For each:

    observed    per fault, the flags the monitor writes that may differ between the
                golden and the faulty run (a flag it keeps may differ too, but then
                because of an earlier instruction). Stage 1 is run again, on the
                patched program, for every fault of the input files. Stage 1's own observation was computed on
                the original program, one hypothetical s-form at a time; in the
                patched program a flag that an instruction may keep (C of
                LSLS Rd, Rm, Rs with a zero shift, every flag under an IT condition)
                can carry the value of another converted instruction, so only the
                rerun is exact for the patched program.
    free_regs   registers that are dead right after the monitor (fault-free
                liveness): an instruction inserted there to read the flags
                (mrs Rd, APSR) may overwrite one of them. Liveness at a return to the
                caller follows AAPCS (r0-r11 and sp live, r12 and lr dead); wherever
                else control leaves the listing, every register is live.
    in_it       the monitor is predicated: an instruction inserted after it must be
                part of its IT block
"""
from __future__ import annotations

from dataclasses import dataclass, field

from ..stage1.step2_lift import FLAG_REGS, Lifted
from ..stage1.step3_cfg import CFG, EXIT
from ..stage1.step4_domain import flag_semantics
from ..stage1.step5_slice import SliceResult, run_slice
from ..stage1.step6_report import _insn_succs, _returns_to_caller, s_observation
from .step1_load import Stage1Input
from .step4_select import Decision

GPRS = [f"r{i}" for i in range(13)] + ["sp", "lr"]
RET_LIVE = {f"r{i}" for i in range(12)} | {"sp"}       # at a return to the caller (AAPCS)
CALL_USE = {"r0", "r1", "r2", "r3", "sp"}               # external call: arguments
CALL_KILL = {"r0", "r1", "r2", "r3", "r12", "lr"}       # external call: caller-saved


@dataclass
class Monitor:
    idx: int                         # index in the patched program
    addr: int
    text: str
    origin: str                      # 'already' | 'converted'
    original_text: str
    must: list[str]
    may: list[str]
    observed: dict[str, list[str]] = field(default_factory=dict)       # fault -> flags
    stage1_observed: dict[str, list[str]] = field(default_factory=dict)
    free_regs: list[str] = field(default_factory=list)
    in_it: bool = False


def reg_use_kill(L: Lifted, env) -> tuple[set[str], set[str]]:
    """Registers an instruction reads, and the ones it always overwrites (none under an
    IT condition). An external call reads r0-r3 and sp and overwrites r0-r3, r12 and
    lr (AAPCS); a call that may go into the listing overwrites only what it writes."""
    use = {r for r in L.reg_reads if r in GPRS}
    kill = set() if L.conditional else {r for r in L.reg_writes if r in GPRS}
    if L.kind in ("call", "callind") and env is not None and L.insn.addr not in env.internal_calls:
        use |= CALL_USE
        if not L.conditional and L.insn.addr not in env.mixed_calls:
            kill |= CALL_KILL
    return use, kill


def reg_liveness(res: SliceResult) -> dict[int, set[str]]:
    """Live general-purpose registers after every instruction (fault-free CFG)."""
    L = res.lifted
    n = len(L)
    env = res.env
    use, kill = {}, {}
    for j in range(n):
        use[j], kill[j] = reg_use_kill(L[j], env)
    exit_live = {}
    succ = {}
    for j in range(n):
        s = _insn_succs(res, j)
        succ[j] = [x for x in s if x != EXIT]
        if EXIT in s:
            exit_live[j] = set(RET_LIVE) if (L[j].kind == "return" and _returns_to_caller(res, j)) \
                else set(GPRS)
    live_in = {j: set() for j in range(n)}
    live_out = {j: set() for j in range(n)}
    changed = True
    while changed:
        changed = False
        for j in reversed(range(n)):
            o = set(exit_live.get(j, ()))
            for s in succ[j]:
                o |= live_in[s]
            i = use[j] | (o - kill[j])
            if o != live_out[j] or i != live_in[j]:
                live_out[j], live_in[j] = o, i
                changed = True
    return live_out


def monitors(inp: Stage1Input, decisions: dict[int, Decision], patched_lifted: list[Lifted],
             patched_res: SliceResult, tool_dir: str | None = None
             ) -> tuple[list[Monitor], list[str]]:
    idx = {L.insn.addr: k for k, L in enumerate(patched_lifted)}
    out: list[Monitor] = []
    for d in sorted(decisions.values(), key=lambda d: d.addr):
        if d.decision not in ("ALREADY", "CONVERT"):
            continue
        k = idx[d.addr]
        P = patched_lifted[k]
        fs = flag_semantics(P, patched_res.env)
        out.append(Monitor(k, d.addr, P.insn.text,
                           "already" if d.decision == "ALREADY" else "converted",
                           d.text, fs["must_write"], fs["may_write"],
                           stage1_observed=dict(d.observed), in_it=P.conditional))
    live = reg_liveness(patched_res)
    for m in out:
        m.free_regs = [r for r in GPRS if r not in live[m.idx] and r != "sp"]

    notes: list[str] = []
    cfg = CFG.build(patched_lifted)
    for flt in inp.faults:
        if flt.addr not in idx:
            notes.append(f"fault {flt.label}: {flt.addr:#x} is not an instruction of the "
                         "patched program")
            continue
        res = run_slice(patched_lifted, cfg, idx[flt.addr], flt.model, flt.seed_regs,
                        flt.noalias, entry_addrs=inp.entries)
        obs = s_observation(res, tool_dir)
        for m in out:
            fl = [f for f in FLAG_REGS if f in obs.get(m.idx, {}).get("flags", ())
                  and f in m.must + m.may]
            if fl:
                m.observed[flt.label] = fl
        if not res.fault_reachable:
            notes.append(f"fault {flt.label}: not reachable in the patched program")
    return out, notes
