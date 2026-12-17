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
0x32: lr = 2 * a[8k+1]), the campaign sweeps that element: its whole range if it has
at most --inputs values (default 4096), else a stratified sample - the boundary
values (both ends and their neighbours, 0, +-1, the middle, powers of two and those
minus one) and one random value from each equal-width stratum of the rest. Input t
faults execution k = t mod K with sample value number t, the other elements random.
Otherwise the inputs are random (uniform, boundary values one time in eight).
"""
from __future__ import annotations

import random
import re
import time
from dataclasses import dataclass, field

import z3.z3util

from ..stage1.step2_lift import Lifted
from ..stage2.step6_monitor import it_block
from .step1_load import CALLER_AREA, COVER_MAX, Domain, Stage3Error
from .step2_symexec import SymResult
from .step3_invariants import load_destinations
from .step4_probes import Evaluator
from .step5_concrete import Fault, Machine

GPR = [f"r{i}" for i in range(13)] + ["lr"]

MODELS = {
    "skip": "instruction skip",
    "reg-writeback": "register write-back corruption",
    "reg-file": "register corruption",
    "computation": "computation corruption",
    "memory-data": "memory data corruption",
    "flag": "flag corruption",
}
NOT_IMPLEMENTED = {
    "pc": "program counter (control-flow) corruption",
    "control-flow": "control-flow corruption",
    "branch": "branch corruption",
    "instruction-replacement": "instruction replacement (opcode corruption)",
    "opcode": "instruction replacement (opcode corruption)",
    "memory-address": "memory address corruption",
    "address": "memory address corruption",
    "multi": "multiple faults in one run",
    "double": "multiple faults in one run",
}
EFFECTS = ("output-corrupt", "side-effect-corrupt", "crash", "hang", "exit-error",
           "ineffective")
FAULTY = ("output-corrupt", "crash", "hang", "exit-error")    # the output is wrong or
                                                              # never delivered
_BRANCH_OPS = {"BRANCH", "BRANCHIND", "CALL", "CALLIND", "RETURN"}


def check_model(name: str) -> str:
    if name in MODELS:
        return name
    if name in NOT_IMPLEMENTED:
        raise Stage3Error(f"fault model {name}: {NOT_IMPLEMENTED[name]} is not supported by "
                          f"Stage 3 (supported: {', '.join(MODELS)})")
    raise Stage3Error(f"fault model {name}: unknown (supported: {', '.join(MODELS)})")


def default_models(fault: dict) -> list[str]:
    """The model that matches Stage 1's fault model."""
    return {"data": ["reg-writeback"], "skip": ["skip"], "regs": ["reg-file"]}[fault["model"]]


def _corrupt(model: str, target: str, width: int, **kw) -> list[Fault]:
    out = [Fault(model, target, "flip", 1 << b, width, **kw) for b in range(width)]
    return out + [Fault(model, target, "set", 0, width, **kw),
                  Fault(model, target, "set", (1 << width) - 1, width, **kw)]


def fault_values(L: Lifted, model: str, regs: tuple[str, ...] = ()) -> tuple[list[str], list[Fault]]:
    """(targets, fault values) of model at instruction L; Stage3Error if the model does
    not apply to it."""
    where = f"fault model {model} at {L.insn.addr:#x} ({L.insn.text})"
    ops = [op.opcode for op in L.ops]
    mem = [("read" if op.opcode == "LOAD" else "write", op.out.size if op.opcode == "LOAD"
            else op.ins[2].size) for op in L.ops if op.opcode in ("LOAD", "STORE")]
    dests = [r for r in GPR if r in L.reg_writes]
    if model == "skip":
        return [], [Fault("skip")]
    if model == "reg-writeback":
        if not dests:
            raise Stage3Error(f"{where}: the instruction writes back no register among r0-r12 "
                              "and lr (sp and pc are not faulted)")
        return dests, [f for r in dests for f in _corrupt(model, r, 32)]
    if model == "reg-file":
        if not regs:
            raise Stage3Error(f"{where}: no register named (Stage 1's --regs, or --fault-regs)")
        bad = [r for r in regs if r not in GPR]
        if bad:
            raise Stage3Error(f"{where}: {', '.join(bad)} cannot be faulted (r0-r12 and lr)")
        return list(regs), [f for r in regs for f in _corrupt(model, r, 32)]
    if model == "computation":
        if mem:
            raise Stage3Error(f"{where}: a memory access is not a computation (use memory-data "
                              "or reg-writeback)")
        if set(ops) & _BRANCH_OPS or "pc" in L.reg_writes:
            raise Stage3Error(f"{where}: a branch is not a computation")
        if len(dests) != 1:
            raise Stage3Error(f"{where}: supported for one destination register, the "
                              f"instruction writes {', '.join(dests) or 'none'}")
        nz = tuple(f for f, r in (("N", "NG"), ("Z", "ZR")) if r in L.reg_writes)
        return dests, _corrupt(model, dests[0], 32, nz=nz)
    if model == "memory-data":
        if not mem:
            raise Stage3Error(f"{where}: the instruction accesses no memory")
        kinds = {k for k, _ in mem}
        if len(kinds) != 1:
            raise Stage3Error(f"{where}: an instruction that both loads and stores is not "
                              "supported")
        kind = kinds.pop()
        dests = load_destinations(L) if kind == "read" else []
        out, targets = [], []
        for j, (_, size) in enumerate(mem):
            nb = f"{size} byte{'s' if size != 1 else ''}"
            if kind == "read":
                to = dests[j] if j < len(dests) else ()
                if "pc" in to:             # the same as Stage 3's slice (slice_seed)
                    targets.append(f"read {j} ({nb}, pc: not faulted, control-flow "
                                   "corruption is not supported)")
                    continue
                targets.append(f"read {j} ({nb}, {', '.join(to) or 'no register'})")
            else:
                targets.append(f"write {j} ({nb})")
            out += _corrupt(model, str(j), 8 * size, access=kind)
        if not out:
            raise Stage3Error(f"{where}: every word it loads goes to pc: program counter "
                              "(control-flow) corruption is not supported by Stage 3")
        return targets, out
    if model == "flag":
        written = [f for f, r in (("N", "NG"), ("Z", "ZR"), ("C", "CY"), ("V", "OV"))
                   if r in L.reg_writes]
        if not written:
            raise Stage3Error(f"{where}: the instruction writes no flag")
        return written, [Fault("flag", f, "flip", 1, 1) for f in written]
    check_model(model)
    raise AssertionError(model)


@dataclass
class FaultRun:
    t: int                         # input number
    k: int                         # execution of the fault site
    operand: int | None            # swept element value (None for random inputs)
    fault: int                     # index into Campaign.faults
    reached: bool
    injected: bool
    activated: bool
    effect: str                    # one of EFFECTS
    detected_by: list[int]         # probes with flags outside their benign set

    @property
    def faulty(self) -> bool:
        """A positive: the output is wrong or never delivered."""
        return self.effect in FAULTY


@dataclass
class Campaign:
    site: int
    site_text: str
    model: str                     # fault model (MODELS)
    label: str                     # the Stage-2 fault
    targets: list[str]
    faults: list[Fault]
    executions: int                # executions of the site per run (0: varies)
    sweep: str                     # how inputs were chosen
    anchor: int | None = None      # IT instruction the runs stop at (site in an IT block)
    runs: list[FaultRun] = field(default_factory=list)
    golden_runs: int = 0           # inputs the faults are injected in (they run the site)
    site_not_run: int = 0          # inputs whose run never executes the site: fault-free
                                   # runs, checked like the others, not faulted
    golden_checked: int = 0        # fault-free runs checked (every input)
    golden_outside: list = field(default_factory=list)   # (input, probe, point) of golden runs
                                                         # a probe flags (capped; must be empty)
    golden_violated: dict = field(default_factory=dict)  # probe -> golden runs it flags (all)
    seconds: float = 0.0
    probe_ids: list = field(default_factory=list)  # every probe: per_probe has a row for
                                                   # each, also one that flags no run

    @property
    def name(self) -> str:
        return MODELS[self.model]

    def summary(self) -> dict:
        att = [r for r in self.runs if r.reached]
        pos = [r for r in att if r.faulty]
        neg = [r for r in att if not r.faulty]
        P, N = len(pos), len(neg)

        def rate(a, b):
            return a / b if b else None

        def matrix(tp, fp) -> dict:
            fn, tn = P - tp, N - fp
            return {"tp": tp, "fn": fn, "fp": fp, "tn": tn,
                    "tpr": rate(tp, P), "fpr": rate(fp, N),
                    "precision": rate(tp, tp + fp), "accuracy": rate(tp + tn, P + N)}

        per_fault = {}
        for i, f in enumerate(self.faults):
            rs = [r for r in att if r.fault == i]
            per_fault[f.label()] = {
                "runs": len(rs), "activated": sum(r.activated for r in rs),
                "faulty": sum(r.faulty for r in rs),
                "tp": sum(bool(r.detected_by) and r.faulty for r in rs),
                "fp": sum(bool(r.detected_by) and not r.faulty for r in rs)}
        p_tp: dict[int, int] = {}
        p_fp: dict[int, int] = {}
        p_unique: dict[int, int] = {}
        for r in att:
            for a in r.detected_by:
                if r.faulty:
                    p_tp[a] = p_tp.get(a, 0) + 1
                    if len(r.detected_by) == 1:
                        p_unique[a] = p_unique.get(a, 0) + 1
                else:
                    p_fp[a] = p_fp.get(a, 0) + 1
        per_probe = {a: {**matrix(p_tp.get(a, 0), p_fp.get(a, 0)),
                         "unique_tp": p_unique.get(a, 0)}
                     for a in sorted(set(self.probe_ids) | set(p_tp) | set(p_fp))}
        effects = {e: {"runs": 0, "detected": 0, "faulty": e in FAULTY} for e in EFFECTS}
        for r in att:
            effects[r.effect]["runs"] += 1
            effects[r.effect]["detected"] += bool(r.detected_by)
        return {"runs": len(self.runs), "inputs": self.golden_runs,
                "inputs_without_site": self.site_not_run,
                "golden_checked": self.golden_checked,
                "attempted": len(att), "injected": sum(r.injected for r in att),
                "activated": sum(r.activated for r in att),
                "faulty": P, "correct_output": N,
                **matrix(sum(1 for r in pos if r.detected_by),
                         sum(1 for r in neg if r.detected_by)),
                "detected_not_activated": sum(1 for r in att
                                              if r.detected_by and not r.activated),
                "effects": effects, "per_fault": per_fault, "per_probe": per_probe}


_ELEM = re.compile(r"^(\w+)\[(\d+)\]$")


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
    for model in models:
        check_model(model)
        targets, faults = fault_values(L_site, model, regs)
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
    sweep = swept_elements(dom, sym, site)
    K = len(sym.watched.get(site, [])) if sym.paths == 1 else None
    if sweep:
        obj = sweep[0][0]
        spec = dom.objects[obj]
        total = spec.n_values
        n = min(total, COVER_MAX if inputs is None else inputs)
        vals = spec.sample_values(n, random.Random(seed + 1))
        how = (f"each execution of the site reads one element of {obj}; that element takes "
               + (f"all its {total} values" if n == total else
                  f"{n} of its {total} values (stratified: the boundaries, then one per "
                  "stratum)")
               + f", execution k = t mod {K}, other elements random")
    else:
        vals = None
        n = inputs or 1000
        how = f"{n} random inputs, execution k = t mod (executions in the run)"
    camps = [Campaign(site, L_site.insn.text, model, fault["label"], targets, faults, K or 0,
                      how, None if anchor == site else anchor) for model, targets, faults in plans]
    for c in camps:
        c.probe_ids = list(ev.ids)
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

    for t in range(n):
        inp = dom.sample(rng)
        operand = None
        if sweep:
            k = t % K
            o, i_el = sweep[k]
            inp["elems"][o][i_el] = vals[t]
            operand = vals[t]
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
                k = t % len(probe.anchors)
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
                det = sorted({pid for key, regs_ in run.records for pid in ev.detect(key, regs_)})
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
    return camps
