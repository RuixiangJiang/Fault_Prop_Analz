"""Step 5 - seed the fault and run the analysis to a fixpoint.

Inner loop: a standard forward worklist over basic blocks (reverse post-order
priority). Block in-states are joined (union of taint, join of golden values)
until nothing changes. The faulted instruction is re-seeded every time it is
visited, so a fault inside a loop is modelled as "may happen in any iteration".

Faults that change which instructions run get extra edges and taint:
  * a skipped branch / return / indirect jump falls through, so the fall-through
    block is added as a successor of the faulted block in the dataflow graph
    itself (not only for the control region); code reachable only that way is
    then analysed with the state that actually reaches it
  * an indirect transfer whose target the fault may corrupt (bx r3 after a
    corrupted adr, a data fault on bx/pop {pc} itself) may continue at any
    instruction: the CFG gets edges to every instruction and to EXIT
  * a skipped or corrupted IT instruction lets its 1-4 predicated instructions run
    unconditionally, and their 16-bit encodings then set flags: those
    instructions are treated as control-dependent and NG/ZR/CY/OV are tainted
    after the last of them

Outer loop: control dependence. After each inner fixpoint, every instruction
whose control decision is tainted (a branch reading a tainted flag/register, a
return through a tainted pc, or the faulted branch itself) contributes its
control region from step 3. Every instruction in those regions is re-run with
force=True (all of its writes are tainted, because whether and how it executes
depends on the corrupted decision). Regions only grow, so this terminates.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from heapq import heappop, heappush

from .step2_lift import Lifted
from .step3_cfg import CFG, EXIT
from .step2_lift import FLAG_REGS
from .step4_domain import AV, EMPTY, Effect, Env, State, _span, exec_insn, fmt_loc, reg_vn


@dataclass
class SliceResult:
    lifted: list[Lifted]
    cfg: CFG
    fault_idx: int
    model: str
    seed_regs: tuple[str, ...]
    noalias: bool
    effects: dict[int, Effect]
    control_from: dict[int, set[int]]
    decisions: set[int]
    seed_desc: list[str]
    exit_regs: list[str]
    exit_mem: list[str]
    rounds: int
    warnings: list[str] = field(default_factory=list)
    cyclic: set[int] = field(default_factory=set)    # blocks on a loop, fault edges included
    env: Env | None = None
    fault_reachable: bool = True                     # False: nothing can be affected
    exit_locs: list = field(default_factory=list)    # tainted memory at exit (Loc)
    before: dict = field(default_factory=dict)       # abstract state in front of each insn

    def is_affected(self, k: int) -> bool:
        if k == self.fault_idx:
            return False
        e = self.effects.get(k)
        return bool(k in self.control_from or
                    (e and (e.out_tainted or e.decision_tainted or e.call_tainted)))

    def affected(self) -> list[int]:
        return [k for k in range(len(self.lifted)) if self.is_affected(k)]


def _fixpoint(lifted, cfg: CFG, succ, env: Env, fault_idx, model, seed_regs, forced,
              post_taint, max_visits):
    # edge from a call into the snippet to its callee: lr holds the return address
    # there (needed for bleq inside an IT, whose lr write is otherwise a may-write).
    # Its golden value is set; its taint is cleared (the call wrote a constant) unless
    # the call is the faulted instruction, whose corrupted lr must reach the callee.
    call_edge = {}
    for k, L in enumerate(lifted):
        if L.kind == "call" and L.insn.addr in env.internal_calls and L.targets:
            tk = next((j for j, M in enumerate(lifted) if M.insn.addr == L.targets[0]), None)
            if tk is not None:
                call_edge[(cfg.block_of[k], cfg.block_of[tk])] = (L.insn.end | 1, k != fault_idx)
    lr = reg_vn("lr")
    idx_of = {L.insn.addr: j for j, L in enumerate(lifted)}
    fall_of = {b: cfg.block_of[idx_of[lifted[blk[-1]].insn.end]] for b, blk in enumerate(cfg.blocks)
               if lifted[blk[-1]].insn.end in idx_of}
    rpo = cfg.rpo()
    prio = {b: i for i, b in enumerate(rpo)}
    in_state: dict[int, State] = {}
    heap: list[tuple[int, int]] = []
    queued: set[int] = set()
    for e in cfg.entries():
        in_state[e] = State()
        heappush(heap, (prio[e], e))
        queued.add(e)
    effects: dict[int, Effect] = {}
    before: dict[int, State] = {}      # state in front of each instruction (last visit)
    exit_state: State | None = None
    visits = 0
    while heap:
        _, b = heappop(heap)
        queued.discard(b)
        visits += 1
        if visits > max_visits:
            raise RuntimeError(f"fixpoint did not converge after {max_visits} block visits")
        st = in_state[b].copy()
        pre = None                 # state before a blx whose callee may be in the snippet
        for k in cfg.blocks[b]:
            if (k == cfg.blocks[b][-1] and k != fault_idx
                    and lifted[k].insn.addr in env.mixed_calls):
                pre = st.copy()
            seed = model if k == fault_idx else None
            before[k] = st.copy()
            eff = exec_insn(lifted[k], st, env, seed, seed_regs, force=k in forced)
            for name in post_taint.get(k, ()):
                st.rt.update(range(*_span(name)))
            effects.setdefault(k, Effect()).merge(eff)
        for s in succ[b]:
            if s == EXIT:
                exit_state = st.copy() if exit_state is None else exit_state.join(st)
                continue
            out = st
            if pre is not None and s != fall_of.get(b):
                # into a possible internal callee: the callee starts from the state
                # before the call (no AAPCS clobber), with lr = return address
                L = lifted[cfg.blocks[b][-1]]
                out = pre.copy()
                out.set_val(lr, AV(EMPTY, L.insn.end | 1))
                out.rt.difference_update(range(*_span("lr")))
            elif (b, s) in call_edge:
                ret, clean = call_edge[(b, s)]
                out = st.copy()
                out.set_val(lr, AV(EMPTY, ret))
                if clean:
                    out.rt.difference_update(range(*_span("lr")))
            new = out.copy() if s not in in_state else in_state[s].join(out)
            if s not in in_state or new != in_state[s]:
                in_state[s] = new
                if s not in queued:
                    heappush(heap, (prio[s], s))
                    queued.add(s)
    return effects, exit_state, before


def run_slice(lifted: list[Lifted], cfg: CFG, fault_idx: int, model: str = "data",
              seed_regs: tuple[str, ...] = (), noalias: bool = False,
              max_visits: int = 200000, entry_addrs: tuple[int, ...] = (),
              exclusive_entries: bool = False) -> SliceResult:
    if model not in ("data", "skip", "regs"):
        raise ValueError("model must be data, skip or regs")
    if model == "regs" and not seed_regs:
        raise ValueError("model 'regs' needs a register list")
    idx_of = {L.insn.addr: k for k, L in enumerate(lifted)}
    Lf = lifted[fault_idx]
    resolved: dict[int, tuple[frozenset, bool, bool, bool]] = {}
    if entry_addrs or exclusive_entries:
        cfg = CFG.build(lifted, resolved, entry_addrs, exclusive_entries)

    # outer loop: rebuild the CFG whenever an indirect jump resolves to new targets
    while True:
        # dataflow successors; a skipped control transfer also falls through
        succ = {b: list(ss) for b, ss in cfg.succ.items()}
        fault_block = cfg.block_of[fault_idx]
        skip_extra = None
        skipped_jump = Lf.kind in ("branch", "return", "branchind", "cbranch") or (
            Lf.kind in ("call", "callind") and Lf.insn.addr in cfg.internal_calls)
        if model == "skip" and skipped_jump:
            ft = idx_of.get(Lf.insn.end)
            skip_extra = [cfg.block_of[ft] if ft is not None else EXIT]
            succ[fault_block] = list(dict.fromkeys(succ[fault_block] + skip_extra))
        # loops of the graph the faulty run can take (a skip can close a loop)
        cyclic = cfg.find_cyclic(succ)
        cyclic_addrs = {lifted[k].insn.addr for b in cyclic for k in cfg.blocks[b]}
        env = Env(cyclic_addrs, noalias, cfg.internal_calls, cfg.mixed_calls)

        # a faulted IT: its predicated instructions may run unconditionally and set flags
        it_forced: dict[int, set[int]] = {}
        post_taint: dict[int, tuple[str, ...]] = {}
        if model in ("skip", "data") and Lf.insn.mnem.startswith("it"):
            k = fault_idx + 1
            while k < len(lifted) and k - fault_idx <= 4 and lifted[k].conditional:
                it_forced[k] = {fault_idx}
                k += 1
            if it_forced:
                post_taint[max(it_forced)] = FLAG_REGS

        forced: dict[int, set[int]] = dict(it_forced)
        rounds = 0
        while True:
            rounds += 1
            effects, exit_state, before = _fixpoint(lifted, cfg, succ, env, fault_idx, model,
                                            seed_regs, forced, post_taint, max_visits)
            decisions = {k for k, e in effects.items() if e.decision_tainted}
            # start from the previous round: regions only grow, so this terminates
            new_forced: dict[int, set[int]] = {k: set(v) for k, v in forced.items()}
            for d in sorted(decisions):
                b = cfg.block_of[d]
                if cfg.blocks[b][-1] != d:
                    continue
                extra = list(skip_extra) if (d == fault_idx and skip_extra) else []
                if len(set(succ[b]) | set(extra)) < 2:
                    continue    # one successor: nothing inside the snippet depends on it
                for rb in cfg.region(b, extra or None):
                    for k in cfg.blocks[rb]:
                        new_forced.setdefault(k, set()).add(d)
            if new_forced == forced:
                break
            forced = new_forced

        # constant targets of indirect jumps found by the dataflow (adr; orr #1; bx r3)
        new_resolved = dict(resolved)
        for k, e in effects.items():
            if e.ind_corrupt or ((lifted[k].indirect or lifted[k].kind == "callind") and (
                    e.ind_targets or e.ind_unknown or e.ind_caller)):
                old_t, old_u, old_c, old_x = new_resolved.get(k, (frozenset(), False, False, False))
                new_resolved[k] = (old_t | frozenset(e.ind_targets), old_u or e.ind_unknown,
                                   old_c or e.ind_caller, old_x or e.ind_corrupt)
        if new_resolved == resolved:
            break
        resolved = new_resolved
        cfg = CFG.build(lifted, resolved, entry_addrs, exclusive_entries)

    warnings = list(cfg.warnings)
    probe = State()                              # what the seed corrupts, for the report
    exec_insn(Lf, probe, env, model, seed_regs)
    seed_desc = probe.tainted_names() + sorted(fmt_loc(m) for m in probe.mem)
    fault_reachable = cfg.block_of[fault_idx] in cfg.reachable(succ)
    if not fault_reachable:
        warnings.append("the faulted instruction is not reachable from an entry point "
                        + ("(--entry only)" if exclusive_entries else
                           "(first instruction, function symbols, --entry)")
                        + ": nothing is affected")
    elif cfg.block_of[fault_idx] in cyclic:
        warnings.append("faulted instruction is inside a loop"
                        + (" (or can run again after a corrupted jump)"
                           if any(v[3] for v in resolved.values()) else "")
                        + ": the fault is assumed possible in any iteration")
    for k, (targets, unknown, _caller, corrupt) in sorted(resolved.items()):
        a = lifted[k].insn.addr
        if corrupt:
            what = (f"indirect transfer at {a:#x}: the fault may corrupt its target"
                    if lifted[k].indirect or lifted[k].kind == "callind"
                    else f"the fault corrupts pc at {a:#x}")
            warnings.append(what + ", so the faulty run may continue at any instruction of "
                            "the snippet or leave it"
                            + (" (golden target " + ", ".join(f"{t:#x}" for t in sorted(targets))
                               + ")" if targets else ""))
        elif targets:
            warnings.append(f"indirect transfer at {a:#x} resolved to "
                            + ", ".join(f"{t:#x}" for t in sorted(targets))
                            + (" (and unknown targets)" if unknown else ""))
        elif unknown:
            where = ("after any call that may go into the snippet" if lifted[k].kind == "return"
                     else "to any instruction of the snippet")
            warnings.append(f"indirect transfer at {a:#x} has an unknown target: assumed "
                            f"to go {where} or leave the snippet")
    if any(L.sleigh_cy_suspect for L in lifted):
        warnings.append("SLEIGH omits the C update of some flag-setting instructions with a "
                        "shifted register or rotated immediate (Ghidra issue #6568); the "
                        "missing CY = shifter-carry write was added. Marked '*' below.")
    if any(L.sleigh_lsr32_fixed for L in lifted):
        warnings.append("SLEIGH decodes MOV(S).W Rd, Rm, LSR #32 with a shift amount of 0; "
                        "the amount was corrected to 32. Marked '*' below.")

    exit_regs = exit_state.tainted_names() if exit_state else []
    exit_mem = sorted(fmt_loc(m) for m in exit_state.mem) if exit_state else []
    return SliceResult(lifted, cfg, fault_idx, model, seed_regs, noalias, effects, forced,
                       decisions, seed_desc, exit_regs, exit_mem, rounds, warnings, cyclic, env,
                       fault_reachable, sorted(exit_state.mem, key=fmt_loc) if exit_state else [],
                       before)
