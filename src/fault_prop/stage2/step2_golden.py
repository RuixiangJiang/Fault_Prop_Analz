"""Step 2 - fault-free analysis and flag-liveness check of every instruction to decide.

A converted instruction must not change what the program does when no fault occurs.
The flags it newly writes are therefore checked on the fault-free program: Stage 1's
dataflow (golden address values, indirect-target resolution, internal calls) is run
without seeding a fault, so the CFG has no fault-induced edges (a corrupted bx r3
that may go anywhere, the fall-through of a skipped branch). Stage 1's own
conversion verdicts were computed on a CFG with those edges and can only be more
conservative; where they differ, the report says so.

The flag-liveness check itself is Stage 1's conversion_check: every flag the s-form
writes is followed forward until an instruction must-write it; reaching a reader
(branch, IT-predicated instruction, adc/sbc, mrs, ...) makes the conversion UNSAFE;
a return to the caller ends it (AAPCS); with --scope region, leaving the region
counts as a reader.
"""
from __future__ import annotations

from ..stage1.step2_lift import Lifted
from ..stage1.step3_cfg import CFG
from ..stage1.step4_domain import Env
from ..stage1.step5_slice import SliceResult, _fixpoint
from ..stage1.step6_report import conversion_check, flag_table

GOLDEN = -1          # fault index of the fault-free analysis (no instruction is seeded)


def golden_analysis(lifted: list[Lifted], noalias: bool = False,
                    entry_addrs: tuple[int, ...] = (), max_visits: int = 200000) -> SliceResult:
    """Stage 1's fixpoint with no fault: the outer loop of run_slice that rebuilds the
    CFG until every indirect jump's constant targets are known, without the
    fault-specific edges, control regions and seeding. The result has the fields
    conversion_check and flag_table use (cfg, env, effects, before)."""
    resolved: dict[int, tuple[frozenset, bool, bool, bool]] = {}
    cfg = CFG.build(lifted, resolved, entry_addrs)
    while True:
        succ = {b: list(ss) for b, ss in cfg.succ.items()}
        cyclic = cfg.find_cyclic(succ)
        cyclic_addrs = {lifted[k].insn.addr for b in cyclic for k in cfg.blocks[b]}
        env = Env(cyclic_addrs, noalias, cfg.internal_calls, cfg.mixed_calls)
        effects, _exit, before = _fixpoint(lifted, cfg, succ, env, GOLDEN, "data", (), {}, {},
                                           max_visits)
        new_resolved = dict(resolved)
        for k, e in effects.items():
            if (lifted[k].indirect or lifted[k].kind == "callind") and (
                    e.ind_targets or e.ind_unknown or e.ind_caller):
                old_t, old_u, old_c, old_x = new_resolved.get(k, (frozenset(), False, False, False))
                new_resolved[k] = (old_t | frozenset(e.ind_targets), old_u or e.ind_unknown,
                                   old_c or e.ind_caller, old_x)
        if new_resolved == resolved:
            break
        resolved = new_resolved
        cfg = CFG.build(lifted, resolved, entry_addrs)
    return SliceResult(lifted=lifted, cfg=cfg, fault_idx=GOLDEN, model="none", seed_regs=(),
                       noalias=noalias, effects=effects, control_from={}, decisions=set(),
                       seed_desc=[], exit_regs=[], exit_mem=[], rounds=1,
                       warnings=list(cfg.warnings), cyclic=cyclic, env=env,
                       fault_reachable=True, exit_locs=[], before=before)


def golden_conversion(res: SliceResult, cand_idx: list[int], scope: str,
                      region: tuple[int, int] | None) -> tuple[dict[int, dict], list[dict]]:
    """Conversion verdict of instructions cand_idx on the fault-free program, and the flag
    table (effective_read / must_write / may_write / preserved per instruction)."""
    flags = flag_table(res)
    return conversion_check(res, flags, scope, region, candidates=cand_idx), flags
