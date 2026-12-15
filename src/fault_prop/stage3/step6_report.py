"""Step 6 - report and JSON for Stage 4.

JSON (--json)
    stage, source, domain (file, description, parsed), entry
    monitors      per monitor point: address, text, origin, executions (on every path
                  together), benign (NZCV values, 4-bit N:Z:C:V), mask (bit v set for
                  each benign value v: the 16-bit lookup a run-time check uses),
                  benign_text ('nZCv', upper case = set), exact (false: the set depends
                  on an unknown value), flags (per flag: the values it takes), witnesses
                  (value -> a valid input that shows it)
    symbolic      paths, instructions, monitor executions, solver queries, seconds,
                  notes (inexact spots), how the paths ended
    checks        witness replay and benign sweep results
    campaigns     per fault: site, model, fault values, how inputs were chosen, summary
                  (TPR over all and over effective runs, per fault value, per monitor),
                  runs [[t, k, operand, fault value index, status, effective,
                  [detecting monitors]]] - the detection matrix for Stage 4
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from .step1_load import Domain, Stage2Input
from .step2_symexec import SymResult
from .step3_benign import Benign, nzcv_text
from .step4_concrete import CheckResult
from .step5_campaign import Campaign


@dataclass
class Stage3Result:
    s2: Stage2Input
    domain: Domain
    domain_file: str
    entry: int
    sym: SymResult
    benign: Benign
    checks: CheckResult | None
    campaigns: list[Campaign] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return ((self.checks is None or self.checks.ok)
                and all(not c.golden_outside for c in self.campaigns))


def _pct(x: float) -> str:
    return f"{100 * x:.2f}%"


def print_report(r: Stage3Result) -> None:
    s2, ben, sym = r.s2, r.benign, r.sym
    text = {i.addr: i.text for i in s2.patched}
    print("Stage 3 - benign flag sets and detection")
    print(f"  input       : {s2.path}")
    print(f"  domain      : {r.domain_file}")
    if r.domain.description:
        print(f"                {r.domain.description}")
    print(f"  entry       : {r.entry:#x}")
    print(f"  symbolic    : {sym.paths} path(s), {sym.steps} instructions, "
          f"{len(sym.occurrences)} monitor executions; ends: {', '.join(sorted(set(sym.ends)))}")
    print(f"  solver      : {ben.queries} queries in {ben.seconds:.1f} s; every value outside "
          "each set is unsatisfiable for every execution")
    print()
    print("Benign flag sets (NZCV after the monitor point; upper case = flag set)")
    w = max(len(text[m["addr"]]) for m in s2.monitors)
    print(f"  {'address':<10}  {'instruction':<{w}}  {'origin':<9} {'runs':>5}  values")
    for m in s2.monitors:
        a = m["addr"]
        vals = " ".join(nzcv_text(v) for v in sorted(ben.sets[a])) or "(never executes)"
        print(f"  {a:#010x}  {text[a]:<{w}}  {m['origin']:<9} {ben.executions[a]:>5}  {vals}"
              + ("  [inexact: depends on an unknown value]" if a in ben.inexact else ""))
    if r.checks is not None:
        c = r.checks
        print()
        print("Checks (Unicorn)")
        print(f"  witness replay : {c.replayed - len(c.replay_failures)} of {c.replayed} values "
              "shown by the run of their solver model"
              + (f" ({c.not_replayed} values of inexact monitors not replayed)"
                 if c.not_replayed else ""))
        for mon, v, what in c.replay_failures[:10]:
            print(f"      {mon:#x} {nzcv_text(v)}: {what}")
        print(f"  benign sweep   : {c.runs} runs ({c.cover_runs} cover runs: every element value "
              f"at every position; {c.runs - c.cover_runs} random), {c.executions} monitor "
              f"executions, {len(c.outside)} outside the sets" +
              (f", {c.abnormal} runs ended abnormally" if c.abnormal else ""))
        for a, v, kind, run in c.outside[:10]:
            print(f"      {a:#x} showed {nzcv_text(v)} ({kind} run {run})")
        unseen = {a: B - c.seen.get(a, set()) for a, B in ben.sets.items()}
        unseen = {a: s for a, s in unseen.items() if s}
        if unseen:
            print("  values never shown by the sweep (only by their witness): " + "; ".join(
                f"{a:#x} " + ",".join(nzcv_text(v) for v in sorted(s)) for a, s in unseen.items()))
    for c in r.campaigns:
        sm = c.summary()
        print()
        print(f"Fault campaign: {c.label} at {c.site:#x} ({c.site_text}), destination "
              f"{', '.join(c.dest) or '-'}")
        print(f"  inputs      : {c.sweep}")
        print(f"  fault values: {len(c.faults)} ({', '.join(f.label() for f in c.faults[:3])}"
              + (", ..." if len(c.faults) > 3 else "") + f") at one execution each, "
              f"{c.golden_runs} inputs, {c.seconds:.0f} s")
        print(f"  runs        : {sm['runs']} faulty, " + ", ".join(
            f"{v} {k}" for k, v in sm["status"].items()) +
            f"; golden runs outside the sets: {len(c.golden_outside)}")
        print(f"  effective   : {sm['effective']} runs change the outcome")
        print(f"  TPR         : {_pct(sm['tpr_effective'])} of the effective runs detected "
              f"({sm['detected_effective']}/{sm['effective']}); {_pct(sm['tpr_all'])} of all "
              f"faulty runs ({sm['detected']}/{sm['runs']}); {sm['false_alarms_on_ineffective']} "
              "detected runs did not change the outcome")
        print(f"  {'fault value':<14} {'runs':>6} {'effective':>9} {'detected':>9} "
              f"{'det. eff.':>9}")
        for lab, v in sm["per_fault"].items():
            print(f"  {lab:<14} {v['runs']:>6} {v['effective']:>9} {v['detected']:>9} "
                  f"{v['detected_effective']:>9}")
        if sm["per_monitor"]:
            print(f"  {'monitor':<10}  {'instruction':<{w}}  {'detects':>8} {'effective':>9} "
                  f"{'only it':>8}")
            for a, v in sorted(sm["per_monitor"].items()):
                print(f"  {a:#010x}  {text[a]:<{w}}  {v['detected']:>8} "
                      f"{v['detected_effective']:>9} {v['only']:>8}")
    for n in sym.notes + r.notes:
        print(f"note: {n}")


def to_json(path: str, r: Stage3Result) -> None:
    s2, ben = r.s2, r.benign
    text = {i.addr: i.text for i in s2.patched}
    dom = r.domain
    mons = []
    for m in s2.monitors:
        a = m["addr"]
        B = sorted(ben.sets[a])
        mons.append({
            "addr": a, "addr_hex": f"{a:#010x}", "text": text[a], "origin": m["origin"],
            "executions": ben.executions[a], "benign": B, "mask": sum(1 << v for v in B),
            "exact": a not in ben.inexact,
            "benign_text": [nzcv_text(v) for v in B],
            "flags": {f: sorted(v) for f, v in ben.per_flag[a].items()},
            "witnesses": {nzcv_text(v): ben.witnesses[(a, v)] for v in B}})
    checks = None
    if r.checks is not None:
        c = r.checks
        checks = {"replayed": c.replayed, "not_replayed": c.not_replayed,
                  "replay_failures": [list(x) for x in c.replay_failures],
                  "sweep_runs": c.runs, "cover_runs": c.cover_runs, "executions": c.executions,
                  "outside": [list(x) for x in c.outside], "ok": c.ok}
    camps = []
    for c in r.campaigns:
        camps.append({
            "site": c.site, "site_text": c.site_text, "model": c.model, "label": c.label,
            "dest": c.dest, "faults": [f.label() for f in c.faults], "executions": c.executions,
            "inputs": c.sweep, "golden_runs": c.golden_runs,
            "golden_outside": [list(x) for x in c.golden_outside], "seconds": round(c.seconds, 1),
            "summary": {k: v for k, v in c.summary().items() if k != "per_monitor"} | {
                "per_monitor": {f"{a:#x}": v for a, v in c.summary()["per_monitor"].items()}},
            "run_fields": ["t", "k", "operand", "fault", "status", "effective", "detected_by"],
            "runs": [[x.t, x.k, x.operand, x.fault, x.status, int(x.effective), x.detected_by]
                     for x in c.runs]})
    out = {
        "stage": 3,
        "source": s2.path,
        "domain": {"file": r.domain_file, "description": dom.description,
                   "objects": {o: {"size": s.size, "align": s.align, "elements":
                                   ({"type": s.elem_type, "range": list(s.elem_range)}
                                    if s.elem_type else None)}
                               for o, s in dom.objects.items() if o != "stack"},
                   "registers": {k: (list(v) if isinstance(v, tuple) else v)
                                 for k, v in dom.registers.items()},
                   "memory": [list(x) for x in dom.memory], "stack_bytes": dom.stack_bytes,
                   "flags": "any" if dom.flags is None else dom.flags},
        "entry": r.entry,
        "monitors": mons,
        "symbolic": {"paths": r.sym.paths, "instructions": r.sym.steps,
                     "monitor_executions": len(r.sym.occurrences), "queries": ben.queries,
                     "seconds": round(ben.seconds, 1), "notes": r.sym.notes,
                     "ends": sorted(set(r.sym.ends))},
        "checks": checks,
        "campaigns": camps,
        "ok": r.ok,
    }
    with open(path, "w") as fh:
        json.dump(out, fh)
