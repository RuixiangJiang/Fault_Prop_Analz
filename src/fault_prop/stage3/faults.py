"""Fault models, their fault values and the campaign's results - everything about the
faults that does not run code, so the analysis (--no-campaign) needs no Unicorn.

check_model / fault_values validate a model at an instruction (also without a
campaign); Fault is one fault value; FaultRun and Campaign hold a campaign's runs and
rates (step 6 fills them, step 7 reports them). A built campaign is frozen: its runs
are a tuple, and its summary is kept only for that tuple and returned as a copy.
detection_rates (Campaign.rates) gives the rates of any probe set, for Stage 4.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import NamedTuple

from ..stage1.step2_lift import Lifted
from .step1_load import Stage3Error
from .step3_invariants import load_destinations


@dataclass(frozen=True)
class Fault:
    """One fault at one execution of the site, in one named fault model.

    skip            the instruction does nothing (NOP of the same size)
    reg-writeback   the value written back to destination register `target` is wrong
    reg-file        register `target` is corrupted right after the instruction
    computation     the result is wrong inside the datapath: the destination and the
                    N and Z flags the instruction sets follow the wrong result (C and V
                    as computed)
    memory-data     the data of memory access number `target` (0 = first) is wrong:
                    a load reads wrong data (memory keeps the right value), a store
                    writes wrong data
    flag            flag `target` (N, Z, C or V) that the instruction writes is flipped
    op: 'flip' (xor value) or 'set' (value); width: bits of the target;
    access: 'read' | 'write' (memory-data); nz: the flags among N, Z the instruction
    sets (computation)
    """
    model: str
    target: str = ""
    op: str = "skip"
    value: int = 0
    width: int = 32
    access: str = ""
    nz: tuple = ()

    def label(self) -> str:
        if self.model == "skip":
            return "skip"
        if self.model == "flag":
            return f"flip {self.target}"
        what = f"access {self.target}" if self.model == "memory-data" else self.target
        if self.op == "flip":
            return f"{what} flip bit {self.value.bit_length() - 1}"
        return f"{what} = {self.value:#x}"

    def apply(self, v: int) -> int:
        mask = (1 << self.width) - 1
        return (v ^ self.value) & mask if self.op == "flip" else self.value & mask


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
        dup = sorted({r for r in regs if list(regs).count(r) > 1})
        if dup:                                 # each fault value once: a repeated one
            raise Stage3Error(f"{where}: {', '.join(dup)} named more than once")  # would
                                                # be run twice and counted once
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


def detection_rates(runs, probes) -> dict:
    """TP FN FP TN, TPR, FPR, precision and accuracy over the reached runs, a run
    counting as detected when one of `probes` (probe ids) flags it."""
    probes = set(probes)
    P = N = tp = fp = 0
    for r in runs:
        if not r.reached:
            continue
        bad = r.effect in FAULTY
        det = not probes.isdisjoint(r.detected_by)
        P += bad
        N += not bad
        tp += det and bad
        fp += det and not bad

    def rate(a, b):
        return a / b if b else None
    return {"tp": tp, "fn": P - tp, "fp": fp, "tn": N - fp, "tpr": rate(tp, P),
            "fpr": rate(fp, N), "precision": rate(tp, tp + fp),
            "accuracy": rate(tp + N - fp, P + N)}


class FaultRun(NamedTuple):
    """One faulty run (a tuple: a campaign may hold millions of them)."""
    t: int                         # input number
    k: int                         # execution of the fault site
    operand: int | None            # swept element value (None for random inputs)
    fault: int                     # index into Campaign.faults
    reached: bool
    injected: bool
    activated: bool
    effect: str                    # one of EFFECTS
    detected_by: tuple             # probes with flags outside their benign set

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
    runs: list[FaultRun] = field(default_factory=list)   # a tuple once frozen
    golden_runs: int = 0           # inputs the faults are injected in (they run the site)
    site_not_run: int = 0          # inputs whose run never executes the site: fault-free
                                   # runs, checked like the others, not faulted
    golden_checked: int = 0        # fault-free runs checked (every input)
    golden_outside: list = field(default_factory=list)   # (input, probe, point) of golden runs
                                                         # a probe flags (capped; must be empty)
    golden_violated: dict = field(default_factory=dict)  # probe -> golden runs it flags (all)
    golden_flagged_runs: int = 0   # fault-free runs some probe flags (each counted once,
                                   # however many probes flag it)
    seconds: float = 0.0
    coverage: dict = field(default_factory=dict)  # executions, values and (execution,
                                                  # value) pairs the inputs fault
    golden_executions: dict = field(default_factory=dict)   # point -> {passes: fault-free
                                   # runs}: how often each probe point ran in the fault-free
                                   # run of every input (Stage 4's average cost)
    input_fingerprints: list = field(default_factory=list)  # per input: plan.input_fingerprint
    probe_ids: list = field(default_factory=list)  # every probe: per_probe has a row for
                                                   # each, also one that flags no run
    _summary: tuple | None = field(default=None, repr=False, compare=False)

    @property
    def name(self) -> str:
        return MODELS[self.model]

    def freeze(self) -> None:
        """The campaign is built: its runs become a tuple of tuples (FaultRun), so no
        run can be replaced or changed in place, and the summary can be kept."""
        self.runs = tuple(self.runs)
        self._summary = None

    def invalidate(self) -> None:
        """Forget the kept summary (after changing the campaign's counters or runs)."""
        self._summary = None

    def rates(self, probes) -> dict:
        """TP FN FP TN and rates over the reached runs if only the probes in `probes`
        were inserted: a run is detected when one of them flags it. Computed from the
        runs each time (for Stage 4's candidate probe sets); nothing is kept."""
        return detection_rates(self.runs, probes)

    def summary(self) -> dict:
        """Counts and rates, in one pass over the runs (no copies of them: a campaign
        may hold millions). Kept only for frozen runs (a tuple, which nothing can
        change in place; the kept result holds that very tuple and the counters it
        was made from), and every call returns a copy, so a caller's changes never
        reach a later call."""
        key = (self.golden_runs, self.site_not_run, self.golden_checked,
               self.golden_flagged_runs, tuple(self.probe_ids), tuple(self.faults))
        if (isinstance(self.runs, tuple) and self._summary is not None
                and self._summary[0] is self.runs and self._summary[1] == key):
            return copy.deepcopy(self._summary[2])
        nf = len(self.faults)
        f_runs, f_act, f_faulty, f_tp, f_fp = ([0] * nf for _ in range(5))
        p_tp: dict[int, int] = {}
        p_fp: dict[int, int] = {}
        p_unique: dict[int, int] = {}
        effects = {e: {"runs": 0, "detected": 0, "faulty": e in FAULTY} for e in EFFECTS}
        att = inj = act = P = N = tp = fp = dna = 0
        for r in self.runs:
            if not r.reached:
                continue
            att += 1
            inj += bool(r.injected)
            act += bool(r.activated)
            bad = r.effect in FAULTY
            det = bool(r.detected_by)
            P += bad
            N += not bad
            tp += det and bad
            fp += det and not bad
            dna += det and not r.activated
            i = r.fault
            f_runs[i] += 1
            f_act[i] += bool(r.activated)
            f_faulty[i] += bad
            f_tp[i] += det and bad
            f_fp[i] += det and not bad
            effects[r.effect]["runs"] += 1
            effects[r.effect]["detected"] += det
            for a in r.detected_by:
                if bad:
                    p_tp[a] = p_tp.get(a, 0) + 1
                    if len(r.detected_by) == 1:
                        p_unique[a] = p_unique.get(a, 0) + 1
                else:
                    p_fp[a] = p_fp.get(a, 0) + 1

        def rate(a, b):
            return a / b if b else None

        def matrix(tp, fp) -> dict:
            fn, tn = P - tp, N - fp
            return {"tp": tp, "fn": fn, "fp": fp, "tn": tn,
                    "tpr": rate(tp, P), "fpr": rate(fp, N),
                    "precision": rate(tp, tp + fp), "accuracy": rate(tp + tn, P + N)}

        per_fault = {f.label(): {"runs": f_runs[i], "activated": f_act[i],
                                 "faulty": f_faulty[i], "tp": f_tp[i], "fp": f_fp[i]}
                     for i, f in enumerate(self.faults)}
        per_probe = {a: {**matrix(p_tp.get(a, 0), p_fp.get(a, 0)),
                         "unique_tp": p_unique.get(a, 0)}
                     for a in sorted(set(self.probe_ids) | set(p_tp) | set(p_fp))}
        out = {"runs": len(self.runs), "inputs": self.golden_runs,
               "inputs_without_site": self.site_not_run,
               "golden_checked": self.golden_checked,
               "golden_flagged_runs": self.golden_flagged_runs,
               "attempted": att, "injected": inj, "activated": act,
               "faulty": P, "correct_output": N, **matrix(tp, fp),
               "detected_not_activated": dna,
               "effects": effects, "per_fault": per_fault, "per_probe": per_probe}
        if isinstance(self.runs, tuple):
            self._summary = (self.runs, key, out)
        return copy.deepcopy(out)
