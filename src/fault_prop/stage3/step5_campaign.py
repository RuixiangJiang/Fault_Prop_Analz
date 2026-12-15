"""Step 5 - fault campaign: which monitor points detect which faulty runs.

Detection rule (no golden reference at run time): a run is detected by monitor m if
some execution of m shows an NZCV value outside its benign set B_m. With complete
sets a fault-free run is never detected (no false positive); the campaign checks this
again on every golden run.

Runs. A fault hits the k-th execution of the fault site. For each input:
    1. run to the k-th execution of the site, save the state
    2. continue without a fault: the golden run (outputs, and every value checked
       against B_m)
    3. for each fault value: restore the state, continue with the fault
Fault values for the data model: the instruction is skipped, one bit of the result is
flipped (each bit of each destination register), the result is 0, the result is all
ones. The skip model has the skip only; regs flips the named registers.

Inputs. Step 2 records, for every execution of the fault site, the terms of the
registers it reads. If each execution reads exactly one input element (poly_tomsg at
0x32: lr = 2 * a[8k+1]), the campaign sweeps that element over its whole range:
input t faults execution k = t mod K with element value number t, the other elements
random, so every value of the faulted operand is tried with every fault value.
Otherwise the inputs are random.

A run is effective if the fault changed the outcome: the run ends differently (crash,
step limit, exit address) or an output differs (the bytes of every object but the
stack, r0 and r1 at the end). TPR is reported over all faulty runs and over the
effective ones.
"""
from __future__ import annotations

import random
import re
import time
from dataclasses import dataclass, field

import z3.z3util

from ..stage1.step2_lift import Lifted
from .step1_load import Domain, Stage3Error
from .step2_symexec import SymResult
from .step3_benign import Benign
from .step4_concrete import Fault, Machine

GPR = [f"r{i}" for i in range(13)] + ["lr"]


@dataclass
class FaultRun:
    t: int                         # input number
    k: int                         # execution of the fault site
    operand: int | None            # swept element value (None for random inputs)
    fault: int                     # index into Campaign.faults
    status: str
    effective: bool
    detected_by: list[int]         # monitors with a value outside their benign set


@dataclass
class Campaign:
    site: int
    site_text: str
    model: str
    label: str
    dest: list[str]
    faults: list[Fault]
    executions: int                # executions of the site per run
    sweep: str                     # how inputs were chosen
    runs: list[FaultRun] = field(default_factory=list)
    golden_runs: int = 0
    golden_outside: list = field(default_factory=list)   # benign values outside B (must be empty)
    seconds: float = 0.0

    def summary(self) -> dict:
        n = len(self.runs)
        eff = [r for r in self.runs if r.effective]
        det = [r for r in self.runs if r.detected_by]
        det_eff = [r for r in eff if r.detected_by]
        per_fault = {}
        for i, f in enumerate(self.faults):
            rs = [r for r in self.runs if r.fault == i]
            e = [r for r in rs if r.effective]
            per_fault[f.label()] = {"runs": len(rs), "effective": len(e),
                                    "detected": sum(bool(r.detected_by) for r in rs),
                                    "detected_effective": sum(bool(r.detected_by) for r in e)}
        per_mon: dict[int, dict] = {}
        for r in self.runs:
            for a in r.detected_by:
                d = per_mon.setdefault(a, {"detected": 0, "detected_effective": 0, "only": 0})
                d["detected"] += 1
                d["detected_effective"] += r.effective
                d["only"] += len(r.detected_by) == 1
        status = {}
        for r in self.runs:
            status[r.status] = status.get(r.status, 0) + 1
        return {"runs": n, "effective": len(eff), "detected": len(det),
                "detected_effective": len(det_eff),
                "tpr_all": len(det) / n if n else 0.0,
                "tpr_effective": len(det_eff) / len(eff) if eff else 0.0,
                "false_alarms_on_ineffective": len(det) - len(det_eff),
                "status": status, "per_fault": per_fault, "per_monitor": per_mon}


def fault_values(L: Lifted, model: str, regs: tuple[str, ...]) -> tuple[list[str], list[Fault]]:
    site = L.insn.addr
    if model == "skip":
        return [], [Fault(site, "skip")]
    dest = list(regs) if model == "regs" else [r for r in GPR if r in L.reg_writes]
    if model == "regs" and any(r not in GPR for r in dest):
        raise Stage3Error(f"--model regs: only r0-r12 and lr can be faulted here ({dest})")
    out = [] if model == "regs" else [Fault(site, "skip")]
    for r in dest:
        out += [Fault(site, "xor", (r,), 1 << b) for b in range(32)]
        out += [Fault(site, "set", (r,), 0), Fault(site, "set", (r,), 0xFFFFFFFF)]
    if not out:
        raise Stage3Error(f"{L.insn.text}: no destination register to fault")
    return dest, out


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


def campaign(m: Machine, dom: Domain, ben: Benign, sym: SymResult, L_site: Lifted,
             fault: dict, entry: int, inputs: int | None = None, seed: int = 11,
             progress=None) -> Campaign:
    t0 = time.time()
    site = L_site.insn.addr
    dest, faults = fault_values(L_site, fault["model"], tuple(fault.get("seed_regs", ())))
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
    c = Campaign(site, L_site.insn.text, fault["model"], fault["label"], dest, faults, K or 0, how)
    rng = random.Random(seed)
    for t in range(n):
        inp = dom.sample(rng)
        if sweep:
            k = t % K
            o, idx = sweep[k]
            inp["elems"][o][idx] = vals[t]
            operand = vals[t]
        else:
            operand = None
        img = m.image(inp, rng)
        uc = m.new(inp, img)
        if not sweep:                                     # count the site's executions
            probe = m.run(uc, entry, stop_site=site, stop_k=1 << 30)
            if probe.site_count == 0:
                raise Stage3Error(f"fault site {site:#x} does not execute for input {t}")
            k = t % probe.site_count
            uc = m.new(inp, img)
        pre = m.run(uc, entry, stop_site=site, stop_k=k)
        if pre.status != "stopped":
            raise Stage3Error(f"fault site {site:#x}: execution {k} not reached ({pre.status})")
        ctx = uc.context_save()
        regions = {b: bytes(uc.mem_read(b, dom.objects[o].size)) for o, b in inp["bases"].items()}

        def restore():
            uc.context_restore(ctx)
            for b, data in regions.items():
                uc.mem_write(b, data)

        def outcome(run):
            return (run.status, run.final["pc"], run.final["r0"], run.final["r1"],
                    tuple(sorted(m.memory(uc, inp).items())))

        gold = m.run(uc, site)
        g_out = outcome(gold)
        c.golden_runs += 1
        for a, v in pre.records + gold.records:
            if v not in ben.sets.get(a, ()) and len(c.golden_outside) < 20:
                c.golden_outside.append((t, a, v))
        for i, f in enumerate(faults):
            restore()
            run = m.run(uc, site, fault=f)
            det = sorted({a for a, v in run.records if v not in ben.sets.get(a, ())})
            c.runs.append(FaultRun(t, k, operand, i, run.status, outcome(run) != g_out, det))
        if progress and (t + 1) % 200 == 0:
            progress(t + 1, n)
    c.seconds = time.time() - t0
    return c
