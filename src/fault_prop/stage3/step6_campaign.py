"""Step 6 - fault campaign: which probes detect which faulty runs.

Detection rule (no golden reference at run time): a run is detected by probe p if
some pass through p's point gives register values for which p shows flags outside
its benign set (step 4). The benign sets hold every value of a fault-free run with a
valid input, so a fault-free run is never detected; the campaign checks this on every
golden run (and stops Stage 3's ok status if one is). Probes are evaluated on the
recorded registers, not inserted: they change nothing in the run.

Fault models. Each is named, injected on its own and reported on its own; results of
different models are never added up:

    skip            instruction skip: the instruction does nothing
    reg-writeback   register write-back corruption: a destination register
                    (r0-r12, lr) receives a wrong value; flags as computed
    reg-file        register corruption: a named register (Stage 1's regs model, or
                    --fault-regs) is wrong right after the instruction
    computation     computation corruption: the result is wrong inside the datapath,
                    so the destination and the N and Z flags the instruction sets
                    follow it; C and V as computed
    memory-data     memory data corruption: a load reads, or a store writes, wrong data
                    (a loaded word that goes to pc is not faulted: control-flow
                    corruption; a load whose every word does is refused)
    flag            flag corruption: one of the flags the instruction writes is flipped

Values: 32 single-bit flips, all zeros and all ones of the target (a register, or the
accessed data at its width); one flip per written flag; one skip. A model that does
not apply to the instruction (computation of a load, memory-data of an add, flag of
an instruction that sets no flag, ...) is refused with the reason, as are the models
Stage 3 does not implement (pc / control-flow corruption, instruction replacement,
memory address corruption, multiple faults).

The fault models, their fault values and the result types (Campaign, FaultRun) are in
faults.py, which needs no Unicorn; they are re-exported here.

Runs. A fault hits the k-th execution of the fault site. An input whose run never
executes the site is a fault-free input: its whole run is checked like a golden run
(it returns, keeps the preserved state and the caller's frame, no probe flags it) and
it is not faulted. For each other input:
    1. run to just before the k-th execution, save the state: registers, and every
       mapped page (for a site inside an IT block: just before the IT instruction of
       that block, since Unicorn cannot stop inside a block; the faulty runs then
       execute that block slot by slot, so a corrupted flag reaches the next slot's
       condition - Machine.run, manual - and a fault-free slot-by-slot run must equal
       the native golden run for every input)
    2. continue without a fault: the golden run
    3. for each model and each fault value: restore the registers and every page a
       store wrote since the saved state (a write hook records them, code pages
       included; translations of restored pages are dropped), continue with the fault
The golden run and every faulty run get what is left of the step budget after the
run to the saved state, so a whole run has one budget.
Each faulty run records whether the faulted execution was reached, whether the fault
was injected, and whether it was activated: the architectural state right after the
instruction differs from the golden run's - pc, r0-r12, sp, lr, N Z C V Q GE, the IT
state, and the bytes of every page either run wrote (memory outside the domain's
objects and code bytes included).

Effect of a run, against the golden run (the domain's outputs and preserve):
    crash                 Unicorn stopped with an error (bad access, bad instruction)
    hang                  step limit, or the run never left the listing
    exit-error            control left the listing other than by returning to the caller
    output-corrupt        returned, an output (object bytes, register) differs
    side-effect-corrupt   returned, outputs right, preserved state differs (preserved
                          objects and registers, the caller's frame above sp)
    ineffective           returned, outputs and preserved state as in the golden run

Faulty or not. Only the function's output decides: a run is faulty (a positive)
when the output is wrong or never delivered (output-corrupt, crash, hang,
exit-error). A run that returns the right output is treated as a fault-free run (a
negative), whatever happened inside it: ineffective and side-effect-corrupt runs.
Detecting a negative is a false alarm.

Rates per model, over the runs that reached the fault (TP, FN: faulty runs detected or
not; FP, TN: correct-output runs detected or not):
    TPR = TP / (TP + FN)        FPR = FP / (FP + TN)
    precision = TP / (TP + FP)  accuracy = (TP + TN) / all
for all probes together (Stage 3's detection: the most it can reach), and the same
matrix per probe (as if it were the only check), with the faulty runs only it
detects (unique TP).
Reached, injected and activated are counts of the fault's progress, not bases of a
rate. A detection without an activated fault is impossible (the run then equals the
golden run) and is counted as an error.

Inputs. Step 2 records, for every execution of the fault site, the terms of the
registers it reads. If each execution reads exactly one input element (poly_tomsg at
0x32: lr = 2 * a[8k+1]), the campaign sweeps that element: input t faults execution
k_t of the site, whose element takes the value v_t, the other elements random. The
pairs (k_t, v_t) come from sweep_plan: every execution with every value (the full
grid of K x values) if --inputs allows it (--inputs all asks for it), else n distinct
pairs in which the values (the whole range, or a stratified sample: the boundary
values - both ends and their neighbours, 0, +-1, the middle, powers of two and those
minus one - and one random value from each equal-width stratum of the rest) and the
executions are assigned independently at random (disjoint diagonals of the grid,
relabelled at random), each execution floor or ceil n / K times - all of them once
n >= K - and each value floor or ceil n / values times. A value is never tied to one
execution (t mod K with sorted values tested each execution only on one residue
class). Random inputs (no element to sweep) each fault the execution faulted least
often so far among those the input's run has, ties at random (pick_execution).
Campaign.coverage reports the executions, values and pairs tested. However
--inputs gives the size, a campaign has at most MAX_INPUTS inputs and MAX_RUNS
faulty runs (check_size): every run is kept for the detection matrix.
Otherwise the inputs are random (uniform, boundary values one time in eight).
"""
from __future__ import annotations

import math
import random
import re
import time
import z3.z3util

from ..stage1.step2_lift import Lifted
from ..stage2.step6_monitor import it_block
from .step1_load import CALLER_AREA, COVER_MAX, MAX_INPUTS, MAX_RUNS, Domain, Stage3Error
from .step2_symexec import SymResult
from .faults import (EFFECTS, FAULTY, GPR, MODELS, NOT_IMPLEMENTED, Campaign, Fault,
                     FaultRun, check_model, default_models, fault_values)
from .step4_probes import Evaluator
from .step5_concrete import Machine

# the fault definitions live in faults.py (no Unicorn); re-exported for callers of step 6
__all__ = ["EFFECTS", "FAULTY", "GPR", "MODELS", "NOT_IMPLEMENTED", "Campaign", "Fault",
           "FaultRun", "check_model", "default_models", "fault_values", "campaign",
           "swept_elements"]

_ELEM = re.compile(r"^(\w+)\[(\d+)\]$")
def check_size(n: int, runs_per_input: int, what: str) -> None:
    """One limit for every way the size is given (--inputs all, a number, the default):
    at most MAX_INPUTS inputs and MAX_RUNS faulty runs."""
    if n > MAX_INPUTS:
        raise Stage3Error(f"{what}: {n} inputs (at most {MAX_INPUTS}); lower --inputs")
    if n * runs_per_input > MAX_RUNS:
        raise Stage3Error(f"{what}: {n} inputs x {runs_per_input} fault values = "
                          f"{n * runs_per_input} faulty runs (at most {MAX_RUNS}, each kept "
                          "for the detection matrix); lower --inputs or use fewer fault models")


def sweep_plan(values: list[int], total: int, K: int, n: int, rng: random.Random
               ) -> list[tuple[int, int]]:
    """n distinct (execution, value) pairs. values: the values to use (all of the range
    when n >= total, else a sample of min(n, total)); total: the range's size. n >= K
    * total: the full grid. Otherwise the m x K grid of (value index, execution) is
    split into g = gcd(m, K) disjoint diagonals of L = lcm(m, K) pairs each, diagonal
    d = {(j mod m, (j + d) mod K) : 0 <= j < L}, and input t takes pair t mod L of
    diagonal t div L. Consecutive inputs walk through the values and the executions
    in step, so every value is used floor or ceil n / m times and every execution
    floor or ceil n / K times (all of them once n >= K, also with fewer values than
    executions), and no pair repeats. The values, the executions and the order of the
    diagonals are relabelled at random, so no value is tied to an execution."""
    if n >= K * total:
        return [(k, v) for v in values for k in range(K)]
    vals = list(values)
    rng.shuffle(vals)
    m = len(vals)
    ks = list(range(K))
    rng.shuffle(ks)
    g = math.gcd(m, K)
    L = m * K // g
    diags = list(range(g))
    rng.shuffle(diags)
    out: list[tuple[int, int]] = []
    for t in range(n):                                # n < m K = g L, so t // L < g
        d, j = divmod(t, L)
        out.append((ks[(j + diags[d]) % K], vals[j % m]))
    return out


def _inputs_count(dom: Domain, sym: SymResult, site: int, inputs) -> tuple[int, list | None, int | None]:
    """(inputs n, swept elements or None, executions K) of the campaign at site."""
    sweep = swept_elements(dom, sym, site)
    K = len(sym.watched.get(site, [])) if sym.paths == 1 else None
    if sweep:
        total = dom.objects[sweep[0][0]].n_values
        n = total * K if inputs == "all" else min(total * K, COVER_MAX if inputs is None
                                                  else inputs)
        return n, sweep, K
    if inputs == "all":
        raise Stage3Error(f"--inputs all: the executions of {site:#x} do not each read one "
                          "input element, so there is no grid to sweep (give a number)")
    return inputs or 1000, None, K


def campaign_size(dom: Domain, sym: SymResult, lifted: list[Lifted], fault: dict,
                  models: list[str], inputs=None, regs: tuple[str, ...] = ()) -> tuple[int, int]:
    """(inputs, fault values per input) of the campaign at one fault site: its faulty
    runs are the product. For the total over all sites before any campaign runs."""
    L_site = next(L for L in lifted if L.insn.addr == fault["addr"])
    regs = tuple(regs) or tuple(fault.get("seed_regs", ()))
    per = sum(len(fault_values(L_site, m, regs)[1]) for m in models)
    return _inputs_count(dom, sym, fault["addr"], inputs)[0], per


def pick_execution(available: int, counts: dict[int, int], rng: random.Random) -> int:
    """For a random input whose run executes the site `available` times: the execution
    to fault, the one faulted least often so far among 0 .. available-1 (ties broken
    at random). With a fixed count this is a random round-robin (32 executions, 8
    inputs: 8 different executions, not 0-7); with a count that varies, an execution
    only some inputs reach is taken whenever such an input comes and it is behind."""
    least = min(counts.get(k, 0) for k in range(available))
    return rng.choice([k for k in range(available) if counts.get(k, 0) == least])


def random_coverage(counts: dict[int, int], observed: int) -> dict:
    """Coverage of a random campaign: executions observed (the most any input's run
    had), executions faulted, and the inputs per execution over all observed ones
    (an execution never faulted counts 0)."""
    per = [counts.get(k, 0) for k in range(observed)]
    return {"mode": "random", "executions_observed": observed,
            "executions_covered": sum(1 for c in per if c),
            "per_execution_min": min(per, default=0), "per_execution_max": max(per, default=0)}


def sweep_coverage(plan: list[tuple[int, int]], total: int, K: int) -> dict:
    per = [0] * K
    for k, _ in plan:
        per[k] += 1
    return {"mode": "full" if len(plan) >= K * total else "sampled", "executions": K,
            "executions_covered": sum(1 for c in per if c), "per_execution_min": min(per),
            "per_execution_max": max(per), "values": total,
            "values_covered": len({v for _, v in plan}), "pairs": K * total,
            "pairs_covered": len(set(plan))}


def swept_elements(dom: Domain, sym: SymResult, site: int) -> list[tuple[str, int]] | None:
    """(object, index) of the one element each execution of site reads, or None."""
    if sym.paths != 1 or site not in sym.watched or not sym.watched[site]:
        return None
    out = []
    for regs in sym.watched[site]:
        vs = set()
        for t in regs.values():
            vs |= {str(v) for v in z3.z3util.get_vars(t)}
        es = [m for m in (_ELEM.match(v) for v in vs) if m and m.group(1) in dom.elems]
        others = [v for v in vs if not _ELEM.match(v)]
        if len(es) != 1 or others:
            return None
        out.append((es[0].group(1), int(es[0].group(2))))
    objs = {o for o, _ in out}
    return out if len(objs) == 1 else None


def _outcome(m: Machine, uc, run, inp: dict) -> tuple:
    """(outputs, preserved state) at the end of a run."""
    dom = m.dom
    rd = lambda o: bytes(uc.mem_read(inp["bases"][o], dom.objects[o].size))  # noqa: E731
    sp0 = inp["bases"]["stack"] + dom.stack_bytes
    outs = (tuple(run.final[r] for r in dom.outputs["registers"]),
            tuple(rd(o) for o in dom.outputs["objects"]))
    keep = (tuple(run.final[r] for r in dom.preserve["registers"]),
            tuple(rd(o) for o in dom.preserve["objects"]),
            bytes(uc.mem_read(sp0, CALLER_AREA)))
    return outs, keep


def effect_of(run, out: tuple, gold_out: tuple) -> str:
    if run.status == "crashed":
        return "crash"
    if run.status == "hung":
        return "hang"
    if run.status != "returned":
        return "exit-error"
    if out[0] != gold_out[0]:
        return "output-corrupt"
    if out[1] != gold_out[1]:
        return "side-effect-corrupt"
    return "ineffective"


def campaign(m: Machine, dom: Domain, ev: Evaluator, sym: SymResult, lifted: list[Lifted],
             fault: dict, entry: int, models: list[str], inputs: int | None = None,
             seed: int = 11, regs: tuple[str, ...] = (), progress=None) -> list[Campaign]:
    """One Campaign per model, from the same inputs and saved states. m records the
    registers ev's probes read (Machine.points = Probes.reads())."""
    t0 = time.time()
    if not dom.has_outputs:
        raise Stage3Error("the domain has no \"outputs\": the campaign classifies a fault by "
                          "the function's outputs ({\"outputs\": {\"objects\": [...], "
                          "\"registers\": [...]}})")
    if not dom.outputs["objects"] and not dom.outputs["registers"]:
        raise Stage3Error("the domain's outputs are empty")
    site = fault["addr"]
    idx = {L.insn.addr: i for i, L in enumerate(lifted)}
    L_site = lifted[idx[site]]
    regs = tuple(regs) or tuple(fault.get("seed_regs", ()))
    plans = []
    if len(set(models)) != len(models):
        raise Stage3Error(f"fault models given more than once: {', '.join(models)}")
    for model in models:
        check_model(model)
        targets, faults = fault_values(L_site, model, regs)
        labels = [f.label() for f in faults]       # the summary is keyed by label
        if len(set(labels)) != len(labels):
            raise Stage3Error(f"fault model {model} at {site:#x}: a fault value occurs twice")
        plans.append((model, targets, faults))
    itb = it_block(lifted, idx[site])
    if itb and itb.get("it_address") is None:
        raise Stage3Error(f"fault site {site:#x} is predicated but its IT instruction was not "
                          "found within 4 instructions")
    anchor = itb["it_address"] if itb else site
    manual = anchor != site                  # inside an IT block: run it slot by slot
    if manual:
        for a in m.it_blocks.get(anchor, []):
            if m.pc_relative(a):
                raise Stage3Error(f"fault site {site:#x} is in the IT block at {anchor:#x}, "
                                  f"whose slot {a:#x} ({m.addrs[a].text}) depends on its "
                                  "address: the slot-by-slot run that injects a fault inside "
                                  "a block cannot execute it elsewhere")
    n, sweep, K = _inputs_count(dom, sym, site, inputs)
    plan = coverage = None
    if sweep:
        obj = sweep[0][0]
        spec = dom.objects[obj]
        total = spec.n_values
        check_size(n, sum(len(f) for _, _, f in plans),
                   f"fault site {site:#x}, {K} executions x {total} values of {obj}")
        vals = spec.sample_values(min(n, total), random.Random(seed + 1))
        plan = sweep_plan(vals, total, K, n, random.Random(seed + 2))
        coverage = sweep_coverage(plan, total, K)
        how = (f"each execution of the site reads one element of {obj}; "
               + (f"every one of the {K} executions with each of its {total} values"
                  if coverage["mode"] == "full" else
                  f"{n} (execution, value) pairs of {K} x {total}, executions and "
                  + ("values" if len(vals) == total else
                     f"{len(vals)} values (stratified: the boundaries, then one per stratum)")
                  + " assigned independently at random")
               + ", other elements random")
    else:
        check_size(n, sum(len(f) for _, _, f in plans), f"fault site {site:#x}")
        how = (f"{n} random inputs, each faulting the execution of the site faulted least "
               "often so far among those its run has (ties at random)")
    camps = [Campaign(site, L_site.insn.text, model, fault["label"], targets, faults, K or 0,
                      how, None if anchor == site else anchor) for model, targets, faults in plans]
    for c in camps:
        c.probe_ids = list(ev.ids)
        c.coverage = dict(coverage) if coverage else {}
    per_k: dict[int, int] = {}                       # random inputs: executions faulted
    observed = 0                                     # ... and the most a run executes it
    pick_rng = random.Random(seed + 3)               # (its own: the inputs stay the same)
    rng = random.Random(seed)

    def check_golden(t, run, uc, inp, img, records):
        """A fault-free run of input t (every input, whether or not it runs the site):
        it returns to the caller, keeps what the domain says is preserved and the
        caller's frame, and no probe flags it."""
        if run.status != "returned":
            raise Stage3Error(f"input {t}: the fault-free run did not return to the caller "
                              f"({run.status} at {run.final['pc']:#x})")
        for o in dom.preserve["objects"]:               # the domain must be right about it
            b = inp["bases"][o]
            if bytes(uc.mem_read(b, dom.objects[o].size)) != img[b]:
                raise Stage3Error(f"preserve.objects: {o} is changed by the fault-free run "
                                  f"(input {t})")
        for r in dom.preserve["registers"]:
            if run.final[r] != inp["regs"][r] & 0xFFFFFFFF:
                raise Stage3Error(f"preserve.registers: {r} is changed by the fault-free run "
                                  f"(input {t})")
        sp0 = inp["bases"]["stack"] + dom.stack_bytes
        if bytes(uc.mem_read(sp0, CALLER_AREA)) != img[inp["bases"]["stack"]][-CALLER_AREA:]:
            raise Stage3Error(f"the fault-free run writes the caller's frame (input {t})")
        flagged = set()
        for key, regs_ in records:
            for pid in ev.detect(key, regs_):
                if pid not in flagged:
                    flagged.add(pid)
                    for c in camps:
                        c.golden_violated[pid] = c.golden_violated.get(pid, 0) + 1
                        if len(c.golden_outside) < 20:
                            c.golden_outside.append((t, pid, key))
        for c in camps:
            c.golden_checked += 1
            c.golden_flagged_runs += bool(flagged)

    for t in range(n):
        inp = dom.sample(rng)
        operand = None
        if sweep:
            k, operand = plan[t]
            o, i_el = sweep[k]
            inp["elems"][o][i_el] = operand
        img = m.image(inp, rng)
        uc = m.new(inp, img)
        if not sweep or anchor != site:               # where the k-th execution starts
            probe = m.run(uc, entry, count=(site, anchor))
            if not probe.anchors:                      # this input never runs the site: a
                check_golden(t, probe, uc, inp, img, probe.records)   # fault-free input,
                for c in camps:                        # checked, not faulted
                    c.site_not_run += 1
                continue
            if not sweep:
                observed = max(observed, len(probe.anchors))
                k = pick_execution(len(probe.anchors), per_k, pick_rng)
                per_k[k] = per_k.get(k, 0) + 1
            stop_k = probe.anchors[k] - 1 if anchor != site else k
            uc = m.new(inp, img)
        else:
            stop_k = k
        pre = m.run(uc, entry, stop_site=anchor, stop_k=stop_k)
        if pre.status != "stopped":
            raise Stage3Error(f"fault site {site:#x}: execution {k} not reached ({pre.status})")
        remaining = m.max_steps - pre.steps           # one budget for the whole run
        ctx = uc.context_save()
        snap = {p: bytes(uc.mem_read(p, 0x1000))
                for b, e, _ in uc.mem_regions() for p in range(b, e + 1, 0x1000)}
        dirty: set[int] = set()

        def restore():
            uc.context_restore(ctx)
            for p in dirty:
                if p in snap:                         # (a store to an unmapped page is
                    uc.mem_write(p, snap[p])          # recorded before it crashes)
                    uc.ctl_remove_cache(p, p + 0x1000)    # code written by a stray store
            dirty.clear()

        def same_post(a, b) -> bool:
            if a is None or b is None:
                return a is b
            if a[:4] != b[:4]:
                return False
            return all(a[4].get(p, snap.get(p)) == b[4].get(p, snap.get(p))
                       for p in a[4].keys() | b[4].keys())

        gold = m.run(uc, anchor, fault=Fault("none"), fault_site=site, post=True,
                     budget=remaining, dirty=dirty)
        if gold.status == "returned" and not gold.fault_reached:
            raise Stage3Error(f"input {t}: execution {k} of {site:#x} not reached after the "
                              "saved state")
        check_golden(t, gold, uc, inp, img, pre.records + gold.records)
        g_out = _outcome(m, uc, gold, inp)
        gold_post = gold.post
        if manual:                                    # the slot-by-slot run without a
            restore()                                 # fault must be the native run
            ref = m.run(uc, anchor, fault=Fault("none"), fault_site=site, post=True,
                        budget=remaining, dirty=dirty, manual=True)
            if (ref.records, ref.status, ref.final, _outcome(m, uc, ref, inp)) != \
                    (gold.records, gold.status, gold.final, g_out):
                raise Stage3Error(f"input {t}: running the IT block at {anchor:#x} slot by "
                                  "slot does not reproduce the native fault-free run")
            gold_post = ref.post
        for c in camps:
            c.golden_runs += 1
        for c in camps:
            for i, f in enumerate(c.faults):
                restore()
                run = m.run(uc, anchor, fault=f, fault_site=site, post=True,
                            budget=remaining, dirty=dirty, manual=manual)
                det = tuple(sorted({pid for key, regs_ in run.records
                                    for pid in ev.detect(key, regs_)}))   # () is shared
                activated = run.fault_injected and not same_post(gold_post, run.post)
                c.runs.append(FaultRun(t, k, operand, i, run.fault_reached, run.fault_injected,
                                       activated, effect_of(run, _outcome(m, uc, run, inp),
                                                            g_out), det))
        if progress and (t + 1) % 200 == 0:
            progress(t + 1, n)
    if all(c.golden_runs == 0 for c in camps):
        raise Stage3Error(f"fault site {site:#x} executes for none of the {n} inputs")
    for c in camps:
        c.seconds = (time.time() - t0) / len(camps)
        if not c.coverage:                            # random inputs: what was faulted
            c.coverage = random_coverage(per_k, observed)
    return camps
