"""Step 5 - fault campaign: which monitor points detect which faulty runs.

Detection rule (no golden reference at run time): a run is detected by monitor m if
some execution of m shows an NZCV value outside its benign set B_m. With complete
sets a fault-free run is never detected; the campaign checks this on every golden run.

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
    flag            flag corruption: one of the flags the instruction writes is flipped

Values: 32 single-bit flips, all zeros and all ones of the target (a register, or the
accessed data at its width); one flip per written flag; one skip. A model that does
not apply to the instruction (computation of a load, memory-data of an add, flag of
an instruction that sets no flag, ...) is refused with the reason, as are the models
Stage 3 does not implement (pc / control-flow corruption, instruction replacement,
memory address corruption, multiple faults).

Runs. A fault hits the k-th execution of the fault site. For each input:
    1. run to just before the k-th execution, save the state (for a site inside an
       IT block: just before the IT instruction of that block, since Unicorn cannot
       stop inside a block)
    2. continue without a fault: the golden run
    3. for each model and each fault value: restore the state, continue with the fault
Each faulty run records whether the faulted execution was reached, whether the fault
was injected, and whether it was activated (the architectural state right after the
instruction - registers, flags, pc, the bytes of every object and of the stack -
differs from the golden run's).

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

Rates per model, over the runs that reached the fault:
    TPR = detected faulty runs / faulty runs           (true positives / positives)
    FPR = detected correct-output runs / correct-output runs
Reached, injected and activated are counts of the fault's progress, not bases of a
rate. A detection without an activated fault is impossible (the run then equals the
golden run) and is counted as an error.

Inputs. Step 2 records, for every execution of the fault site, the terms of the
registers it reads. If each execution reads exactly one input element (poly_tomsg at
0x32: lr = 2 * a[8k+1]), the campaign sweeps that element over its whole range:
input t faults execution k = t mod K with element value number t, the other elements
random, so every value of the faulted operand is tried with every fault value.
Otherwise the inputs are random.
"""
from __future__ import annotations

import random
import re
import time
from dataclasses import dataclass, field

import z3.z3util

from ..stage1.step2_lift import Lifted
from ..stage2.step6_monitor import it_block
from .step1_load import CALLER_AREA, Domain, Stage3Error
from .step2_symexec import SymResult
from .step3_benign import Benign
from .step4_concrete import Fault, Machine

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
        out, targets = [], []
        for kind in sorted(kinds):
            accs = [n for k, n in mem if k == kind]
            for j, size in enumerate(accs):
                tgt = str(j) if len(kinds) == 1 else None
                if tgt is None:
                    raise Stage3Error(f"{where}: an instruction that both loads and stores is "
                                      "not supported")
                targets.append(f"{kind} {j} ({size} bytes)")
                out += _corrupt(model, tgt, 8 * size, access=kind)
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
    detected_by: list[int]         # monitors with a value outside their benign set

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
    golden_runs: int = 0
    site_not_run: int = 0          # inputs whose run never executes the site
    golden_outside: list = field(default_factory=list)   # benign values outside B (must be empty)
    seconds: float = 0.0

    @property
    def name(self) -> str:
        return MODELS[self.model]

    def summary(self) -> dict:
        att = [r for r in self.runs if r.reached]
        pos = [r for r in att if r.faulty]
        neg = [r for r in att if not r.faulty]
        tp = sum(1 for r in pos if r.detected_by)
        fp = sum(1 for r in neg if r.detected_by)

        def rate(a, b):
            return a / b if b else None

        per_fault = {}
        for i, f in enumerate(self.faults):
            rs = [r for r in att if r.fault == i]
            per_fault[f.label()] = {
                "runs": len(rs), "activated": sum(r.activated for r in rs),
                "faulty": sum(r.faulty for r in rs),
                "tp": sum(bool(r.detected_by) and r.faulty for r in rs),
                "fp": sum(bool(r.detected_by) and not r.faulty for r in rs)}
        per_mon: dict[int, dict] = {}
        for r in att:
            for a in r.detected_by:
                d = per_mon.setdefault(a, {"tp": 0, "fp": 0, "only_tp": 0})
                if r.faulty:
                    d["tp"] += 1
                    d["only_tp"] += len(r.detected_by) == 1
                else:
                    d["fp"] += 1
        effects = {e: {"runs": 0, "detected": 0, "faulty": e in FAULTY} for e in EFFECTS}
        for r in att:
            effects[r.effect]["runs"] += 1
            effects[r.effect]["detected"] += bool(r.detected_by)
        return {"runs": len(self.runs), "inputs": self.golden_runs,
                "inputs_without_site": self.site_not_run,
                "attempted": len(att), "injected": sum(r.injected for r in att),
                "activated": sum(r.activated for r in att),
                "faulty": len(pos), "correct_output": len(neg),
                "tp": tp, "fn": len(pos) - tp, "fp": fp, "tn": len(neg) - fp,
                "tpr": rate(tp, len(pos)), "fpr": rate(fp, len(neg)),
                "detected_not_activated": sum(1 for r in att
                                              if r.detected_by and not r.activated),
                "effects": effects, "per_fault": per_fault, "per_monitor": per_mon}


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


def campaign(m: Machine, dom: Domain, ben: Benign, sym: SymResult, lifted: list[Lifted],
             fault: dict, entry: int, models: list[str], inputs: int | None = None,
             seed: int = 11, regs: tuple[str, ...] = (), progress=None) -> list[Campaign]:
    """One Campaign per model, from the same inputs and saved states."""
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
    sweep = swept_elements(dom, sym, site)
    K = len(sym.watched.get(site, [])) if sym.paths == 1 else None
    if sweep:
        obj = sweep[0][0]
        vals = dom.objects[obj].values()
        n = len(vals) if inputs is None else min(inputs, len(vals))
        how = (f"each execution of the site reads one element of {obj}; that element sweeps "
               f"its {len(vals)} values" + ("" if n == len(vals) else f" (first {n})")
               + f", execution k = t mod {K}, other elements random")
    else:
        vals = None
        n = inputs or 1000
        how = f"{n} random inputs, execution k = t mod (executions in the run)"
    camps = [Campaign(site, L_site.insn.text, model, fault["label"], targets, faults, K or 0,
                      how, None if anchor == site else anchor) for model, targets, faults in plans]
    rng = random.Random(seed)
    regions = None
    for t in range(n):
        inp = dom.sample(rng)
        operand = None
        if sweep:
            k = t % K
            o, i_el = sweep[k]
            inp["elems"][o][i_el] = vals[t]
            operand = vals[t]
        img = m.image(inp, rng)
        regions = [(b, dom.objects[o].size) for o, b in sorted(inp["bases"].items())]
        uc = m.new(inp, img)
        if not sweep or anchor != site:               # where the k-th execution starts
            probe = m.run(uc, entry, count=(site, anchor))
            if not probe.anchors:                      # this input never runs the site
                for c in camps:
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
        ctx = uc.context_save()
        saved = {b: bytes(uc.mem_read(b, size)) for b, size in regions}
        sp0 = inp["bases"]["stack"] + dom.stack_bytes

        def restore():
            uc.context_restore(ctx)
            for b, data in saved.items():
                uc.mem_write(b, data)

        gold = m.run(uc, anchor, fault=Fault("none"), fault_site=site, post_regions=regions)
        if gold.status != "returned":
            raise Stage3Error(f"input {t}: the fault-free run did not return to the caller "
                              f"({gold.status} at {gold.final['pc']:#x})")
        if not gold.fault_reached:
            raise Stage3Error(f"input {t}: execution {k} of {site:#x} not reached after the "
                              "saved state")
        g_out = _outcome(m, uc, gold, inp)
        for o in dom.preserve["objects"]:               # the domain must be right about it
            b = inp["bases"][o]
            if bytes(uc.mem_read(b, dom.objects[o].size)) != img[b]:
                raise Stage3Error(f"preserve.objects: {o} is changed by the fault-free run "
                                  f"(input {t})")
        for r in dom.preserve["registers"]:
            if gold.final[r] != inp["regs"][r] & 0xFFFFFFFF:
                raise Stage3Error(f"preserve.registers: {r} is changed by the fault-free run "
                                  f"(input {t})")
        if bytes(uc.mem_read(sp0, CALLER_AREA)) != img[inp["bases"]["stack"]][-CALLER_AREA:]:
            raise Stage3Error(f"the fault-free run writes the caller's frame (input {t})")
        for c in camps:
            c.golden_runs += 1
        for a, v in pre.records + gold.records:
            if v not in ben.sets.get(a, ()) and len(camps[0].golden_outside) < 20:
                for c in camps:
                    c.golden_outside.append((t, a, v))
        for c in camps:
            for i, f in enumerate(c.faults):
                restore()
                run = m.run(uc, anchor, fault=f, fault_site=site, post_regions=regions)
                det = sorted({a for a, v in run.records if v not in ben.sets.get(a, ())})
                activated = run.fault_injected and run.post != gold.post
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
