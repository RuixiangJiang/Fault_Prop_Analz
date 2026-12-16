"""Step 6 - monitor points of the patched program, for Stage 3.

A monitor is an instruction of the decision set that sets flags in the patched
program: one that set them already (ALREADY) or a converted one (CONVERT). For each:

    observed     per fault, the flags the monitor writes that may differ between the
                 golden and the faulty run (a flag it keeps may differ too, but then
                 because of an earlier instruction). Stage 1 is run again on the
                 patched program for every fault: the converted program is the program
                 that runs, and a fault can behave differently there (a skipped cmp
                 lets the flags of a converted add reach the next branch). Per fault the
                 JSON also lists the affected instructions of both programs.
    free_regs    registers dead right after the monitor (fault-free liveness): an
                 inserted instruction may overwrite them (mrs Rd, APSR). At a return to
                 the caller r0-r11 and sp are live (AAPCS), wherever else control leaves
                 the listing every register is live.
    live_flags / free_flags
                 flags live / dead right after the monitor: inserted code that tests the
                 flag value (tst, cmp) may overwrite only the free ones. A return to the
                 caller ends the flags (AAPCS); where control leaves the listing they are
                 dead with --scope function and live with --scope region, as is any
                 edge leaving the region.
    IT block     for a predicated monitor: address and condition of its IT, its slot
                 (1-based) and condition, the number of slots, and whether an
                 instruction inserted right after it needs the IT block rewritten (it
                 is not the last slot; an IT covers at most 4 instructions)
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..stage1.step2_lift import FLAG_REGS, Lifted
from ..stage1.step3_cfg import CFG, EXIT
from ..stage1.step4_domain import flag_semantics
from ..stage1.step5_slice import SliceResult, run_slice
from ..stage1.step6_report import _insn_succs, _returns_to_caller, flag_table, s_observation
from .step1_load import Stage1Input
from .step4_select import Decision
from .step5_patch import Patched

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
    live_flags: list[str] = field(default_factory=list)
    free_flags: list[str] = field(default_factory=list)
    in_it: bool = False
    it: dict = field(default_factory=dict)          # IT-block metadata (empty outside IT)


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


def reg_liveness(res: SliceResult, ret_live: set[str] | None = None) -> dict[int, set[str]]:
    """Live general-purpose registers after every instruction (fault-free CFG). At a
    return to the caller ret_live is live (default: the AAPCS r0-r11 and sp)."""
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
            exit_live[j] = set(RET_LIVE if ret_live is None else ret_live) \
                if (L[j].kind == "return" and _returns_to_caller(res, j)) else set(GPRS)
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


def flag_liveness(res: SliceResult, scope: str, region: tuple[int, int] | None) -> dict[int, set[str]]:
    """Live flags after every instruction (fault-free CFG, flag table of res)."""
    L = res.lifted
    n = len(L)
    flags = flag_table(res)
    every = set(FLAG_REGS)

    def inside(j: int) -> bool:
        return region is None or region[0] <= L[j].insn.addr <= region[1]

    succ, fixed = {}, {}
    for j in range(n):
        ret = L[j].kind == "return" and _returns_to_caller(res, j)
        succ[j], fixed[j] = [], set()
        for s in _insn_succs(res, j):
            if s == EXIT:
                if not ret and scope == "region":
                    fixed[j] |= every                  # the code after the region may read them
            elif scope == "region" and not inside(s):
                fixed[j] |= every
            else:
                succ[j].append(s)
    live_in = {j: set() for j in range(n)}
    live_out = {j: set() for j in range(n)}
    changed = True
    while changed:
        changed = False
        for j in reversed(range(n)):
            o = set(fixed[j])
            for s in succ[j]:
                o |= live_in[s]
            i = set(flags[j]["effective_read"]) | (o - set(flags[j]["must_write"]))
            if o != live_out[j] or i != live_in[j]:
                live_out[j], live_in[j] = o, i
                changed = True
    return live_out


_INVERSE = {"eq": "ne", "ne": "eq", "cs": "cc", "hs": "lo", "cc": "cs", "lo": "hs", "mi": "pl",
            "pl": "mi", "vs": "vc", "vc": "vs", "hi": "ls", "ls": "hi", "ge": "lt", "lt": "ge",
            "gt": "le", "le": "gt"}
_IT = re.compile(r"^it[te]{0,3}$")


def it_block(lifted: list[Lifted], k: int) -> dict:
    """IT-block metadata of a predicated instruction (empty if it is not in an IT block)."""
    if not lifted[k].conditional or lifted[k].kind in ("cbranch",):
        return {}
    for back in range(1, 5):
        j = k - back
        if j < 0:
            break
        m = lifted[j].insn.mnem.lower()
        if _IT.match(m):
            length = len(m) - 1
            if back > length:
                break
            cond = lifted[j].insn.ops.strip().lower()
            slot_cond = cond if m[back] == "t" else _INVERSE.get(cond, "?")
            return {"it_address": lifted[j].insn.addr, "it_text": lifted[j].insn.text,
                    "it_condition": cond, "it_slot": back, "it_length": length,
                    "slot_condition": slot_cond, "requires_it_rewrite": back < length}
    return {"it_address": None, "it_text": None, "it_condition": None, "it_slot": None,
            "it_length": None, "slot_condition": None, "requires_it_rewrite": True}


def monitors(inp: Stage1Input, decisions: dict[int, Decision], patched: Patched,
             tool_dir: str | None = None) -> tuple[list[Monitor], list[str]]:
    lifted, pres = patched.lifted, patched.res
    idx = {L.insn.addr: k for k, L in enumerate(lifted)}
    out: list[Monitor] = []
    for d in sorted(decisions.values(), key=lambda d: d.addr):
        if d.decision not in ("ALREADY", "CONVERT"):
            continue
        k = idx[d.addr]
        P = lifted[k]
        fs = flag_semantics(P, pres.env)
        out.append(Monitor(k, d.addr, P.insn.text,
                           "already" if d.decision == "ALREADY" else "converted",
                           d.text, fs["must_write"], fs["may_write"],
                           stage1_observed=dict(d.observed), in_it=bool(it_block(lifted, k)),
                           it=it_block(lifted, k)))
    live = reg_liveness(pres)
    lflags = flag_liveness(pres, inp.scope, patched.region)
    for m in out:
        m.free_regs = [r for r in GPRS if r not in live[m.idx] and r != "sp"]
        m.live_flags = [f for f in FLAG_REGS if f in lflags[m.idx]]
        m.free_flags = [f for f in FLAG_REGS if f not in lflags[m.idx]]

    notes: list[str] = []
    cfg = CFG.build(lifted)
    for flt in inp.faults:
        if flt.addr not in idx:
            notes.append(f"fault {flt.label}: {flt.addr:#x} is not an instruction of the "
                         "patched program")
            continue
        res = run_slice(lifted, cfg, idx[flt.addr], flt.model, flt.seed_regs,
                        flt.noalias, entry_addrs=inp.entries)
        obs = s_observation(res, tool_dir)
        for m in out:
            fl = [f for f in FLAG_REGS if f in obs.get(m.idx, {}).get("flags", ())
                  and f in m.must + m.may]
            if fl:
                m.observed[flt.label] = fl
        flt.patched_reachable = res.fault_reachable
        flt.patched_affected = [lifted[k].insn.addr for k in res.affected()]
        if flt.reachable and not res.fault_reachable:
            notes.append(f"fault {flt.label}: not reachable in the patched program")
    return out, notes
