"""Step 6 - report and JSON for Stage 4.

JSON (--json)
    stage, source, domain (file, description, parsed, outputs, preserve), entry
    monitors      per monitor point: address, text, origin, executions (on every path
                  together), benign (NZCV values, 4-bit N:Z:C:V; the complete set),
                  confirmed (values with an input that shows them whatever the
                  unknown values are), unconfirmed (the rest), complete, exact,
                  depends_on (unknown values its flags or path depend on), mask (bit
                  v set for each benign value v: the 16-bit lookup a run-time check
                  uses), benign_text ('nZCv', upper case = set), flags (per flag: the
                  values it takes), witnesses (confirmed value -> input)
    symbolic      paths, instructions, monitor executions, solver queries, seconds,
                  notes, how the paths ended
    checks        witness replay and benign sweep results
    campaigns     one per fault site and fault model: site, model, model name,
                  targets, fault values, how inputs were chosen, summary (counts,
                  TP FN FP TN, TPR, FPR, precision, accuracy, effects, per fault
                  value, per monitor: the same matrix and rates, unique TP), runs
                  [[t, k, operand, fault value index, reached, injected, activated,
                  effect, faulty, [detecting monitors]]] - the detection matrix for
                  Stage 4; faulty = 1 when the output is wrong or not delivered (a
                  positive), 0 when it is right (a negative, like a fault-free run)
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from .step1_load import Domain, Stage2Input
from .step2_symexec import SymResult
from .step3_benign import Benign, nzcv_text
from .step4_concrete import CheckResult
from .step5_campaign import EFFECTS, FAULTY, Campaign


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
    def violated_monitors(self) -> set[int]:
        """Monitor points a concrete fault-free run showed a value outside the set:
        the benign sweep and every golden run of the campaigns (all of them; the
        lists of examples in the report are capped)."""
        out = set(self.checks.violated) if self.checks is not None else set()
        for c in self.campaigns:
            out |= set(c.golden_violated)
        return out

    def complete(self, m: int) -> bool:
        """Every value m shows in a fault-free run with a valid input is in its set:
        the solver enumeration ended with unsat (else Stage 3 stops), and no concrete
        fault-free run - benign sweep or campaign golden run - showed a value outside
        it."""
        return m not in self.violated_monitors

    def exact(self, m: int) -> bool:
        """Complete, and every value has an input that shows it (confirmed for every
        unknown value; replayed concretely when the checks ran)."""
        return (self.complete(m) and self.benign.exact(m)
                and (self.checks is None
                     or all(a != m for a, *_ in self.checks.replay_failures)))

    @property
    def ok(self) -> bool:
        return ((self.checks is None or self.checks.ok) and not self.violated_monitors
                and all(not c.summary()["detected_not_activated"] for c in self.campaigns))


def _pct(x) -> str:
    return "-" if x is None else f"{100 * x:.2f}%"


def print_report(r: Stage3Result) -> None:
    s2, ben, sym, dom = r.s2, r.benign, r.sym, r.domain
    text = {i.addr: i.text for i in s2.patched}
    print("Stage 3 - benign flag sets and detection")
    print(f"  input       : {s2.path}")
    print(f"  domain      : {r.domain_file}")
    if dom.description:
        print(f"                {dom.description}")
    if dom.has_outputs:
        print("  outputs     : " + (", ".join(dom.outputs["objects"] + dom.outputs["registers"])
                                    or "(none)"))
        print("  preserved   : " + ", ".join(dom.preserve["objects"] + dom.preserve["registers"]
                                             + ["the caller's frame"]))
    print(f"  entry       : {r.entry:#x}")
    print(f"  symbolic    : {sym.paths} path(s), {sym.steps} instructions, "
          f"{len(sym.occurrences)} monitor executions; ends: {', '.join(sorted(set(sym.ends)))}")
    print(f"  solver      : {ben.queries} queries in {ben.seconds:.1f} s; every value outside "
          "each set is unsatisfiable for every execution")
    n_ex = sum(r.exact(a) for a in ben.sets)
    print(f"  sets        : {len(ben.sets)} complete, {n_ex} exact"
          + ("" if n_ex == len(ben.sets) else
             " (not exact: some values need an unknown value - a callee's result, a load "
             "outside the domain - to take a particular value, and may be unreachable)"))
    print()
    print("Benign flag sets (NZCV after the monitor point; upper case = flag set;"
          " values in [] are unconfirmed)")
    w = max([len(text[m["addr"]]) for m in s2.monitors] + [11])
    print(f"  {'address':<10}  {'instruction':<{w}}  {'origin':<9} {'runs':>5}  values")
    for m in s2.monitors:
        a = m["addr"]
        un = ben.unconfirmed(a)
        vals = " ".join(f"[{nzcv_text(v)}]" if v in un else nzcv_text(v)
                        for v in sorted(ben.sets[a])) or "(never executes)"
        tag = "" if r.exact(a) else ("  not exact" if r.complete(a) else "  NOT COMPLETE")
        print(f"  {a:#010x}  {text[a]:<{w}}  {m['origin']:<9} {ben.executions[a]:>5}  {vals}{tag}")
    if r.checks is not None:
        c = r.checks
        print()
        print("Checks (Unicorn)")
        print(f"  witness replay : {c.replayed - len(c.replay_failures)} of {c.replayed} "
              "confirmed values shown by the run of their solver model"
              + (f"; {c.not_replayed} unconfirmed values have no witness" if c.not_replayed
                 else ""))
        for mon, v, what in c.replay_failures[:10]:
            print(f"      {mon:#x} {nzcv_text(v)}: {what}")
        print(f"  benign sweep   : {c.runs} runs ({c.cover_runs} cover runs: every cover value "
              f"at every position; {c.runs - c.cover_runs} random), {c.executions} monitor "
              f"executions, {sum(map(len, c.violated.values()))} values outside the sets" +
              (f", {c.abnormal} runs did not return" if c.abnormal else ""))
        for a, v, kind, run in c.outside[:10]:
            print(f"      {a:#x} showed {nzcv_text(v)} ({kind} run {run})")
        unseen = {a: B - c.seen.get(a, set()) for a, B in ben.sets.items()}
        unseen = {a: s for a, s in unseen.items() if s}
        if unseen:
            print("  values the sweep did not show: " + "; ".join(
                f"{a:#x} " + ",".join(nzcv_text(v) for v in sorted(s)) for a, s in unseen.items()))
    for c in r.campaigns:
        sm = c.summary()
        print()
        print(f"Fault campaign: {c.name} ({c.model}) at {c.site:#x} ({c.site_text})")
        if c.targets:
            print(f"  targets     : {', '.join(c.targets)}")
        if c.anchor is not None:
            print(f"  IT block    : runs stop at the IT instruction {c.anchor:#x}")
        print(f"  inputs      : {c.sweep}"
              + (f"; {c.site_not_run} inputs never run the site" if c.site_not_run else ""))
        print(f"  fault values: {len(c.faults)} ({', '.join(f.label() for f in c.faults[:3])}"
              + (", ..." if len(c.faults) > 3 else "") + f"), one execution each, "
              f"{c.golden_runs} inputs")
        print(f"  runs        : {sm['runs']}; reached {sm['attempted']}, injected "
              f"{sm['injected']}, activated {sm['activated']}; golden-run values outside "
              f"the sets: {sum(map(len, c.golden_violated.values()))}")
        for t_, a, v in c.golden_outside[:10]:
            print(f"      input {t_}: {a:#x} showed {nzcv_text(v)}")
        print(f"  outcome     : {sm['faulty']} faulty (output wrong or not delivered), "
              f"{sm['correct_output']} with the right output (counted as fault-free)")
        print("  effects     : " + ", ".join(
            f"{e} {v['runs']} ({v['detected']} detected)" for e, v in sm["effects"].items()
            if v["runs"]))
        print(f"  matrix      : TP {sm['tp']}, FN {sm['fn']}, FP {sm['fp']}, TN {sm['tn']}")
        print(f"  TPR         : {_pct(sm['tpr'])} ({sm['tp']} of {sm['faulty']} faulty runs "
              "detected)")
        print(f"  FPR         : {_pct(sm['fpr'])} ({sm['fp']} of {sm['correct_output']} "
              "runs with the right output flagged)")
        print(f"  precision   : {_pct(sm['precision'])}; accuracy {_pct(sm['accuracy'])}")
        if sm["detected_not_activated"]:
            print(f"  ERROR       : {sm['detected_not_activated']} runs detected without an "
                  "activated fault")
        print(f"  {'fault value':<22} {'runs':>6} {'activated':>9} {'faulty':>7} "
              f"{'TP':>6} {'FP':>6}")
        for lab, v in sm["per_fault"].items():
            print(f"  {lab:<22} {v['runs']:>6} {v['activated']:>9} {v['faulty']:>7} "
                  f"{v['tp']:>6} {v['fp']:>6}")
        if sm["per_monitor"]:
            print("  per monitor point, as the only check:")
            print(f"  {'monitor':<10}  {'instruction':<{w}}  {'TP':>6} {'FN':>6} {'FP':>6} "
                  f"{'TN':>6} {'TPR':>7} {'FPR':>7} {'prec.':>7} {'unique TP':>9}")
            for a, v in sorted(sm["per_monitor"].items()):
                print(f"  {a:#010x}  {text[a]:<{w}}  {v['tp']:>6} {v['fn']:>6} {v['fp']:>6} "
                      f"{v['tn']:>6} {_pct(v['tpr']):>7} {_pct(v['fpr']):>7} "
                      f"{_pct(v['precision']):>7} {v['unique_tp']:>9}")
    for n in sym.notes + ben.notes + r.notes:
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
            "confirmed": sorted(ben.confirmed[a]), "unconfirmed": sorted(ben.unconfirmed(a)),
            "complete": r.complete(a), "exact": r.exact(a),
            "depends_on": ben.depends.get(a, []),
            "benign_text": [nzcv_text(v) for v in B],
            "flags": {f: sorted(v) for f, v in ben.per_flag[a].items()},
            "witnesses": {nzcv_text(v): ben.witnesses[(a, v)] for v in B
                          if (a, v) in ben.witnesses}})
    checks = None
    if r.checks is not None:
        c = r.checks
        checks = {"replayed": c.replayed, "not_replayed": c.not_replayed,
                  "replay_failures": [list(x) for x in c.replay_failures],
                  "sweep_runs": c.runs, "cover_runs": c.cover_runs, "executions": c.executions,
                  "outside": [list(x) for x in c.outside],
                  "violated": {f"{a:#x}": sorted(v) for a, v in c.violated.items()},
                  "abnormal": c.abnormal, "ok": c.ok}
    camps = []
    for c in r.campaigns:
        sm = c.summary()
        sm["per_monitor"] = {f"{a:#x}": v for a, v in sm["per_monitor"].items()}
        camps.append({
            "site": c.site, "site_text": c.site_text, "fault": c.label, "model": c.model,
            "model_name": c.name, "targets": c.targets, "anchor": c.anchor,
            "faults": [f.label() for f in c.faults], "executions": c.executions,
            "inputs": c.sweep, "golden_runs": c.golden_runs,
            "golden_outside": [list(x) for x in c.golden_outside],
            "golden_violated": {f"{a:#x}": sorted(v) for a, v in c.golden_violated.items()},
            "summary": sm,
            "effects": list(EFFECTS), "faulty_effects": list(FAULTY),
            "run_fields": ["t", "k", "operand", "fault", "reached", "injected", "activated",
                           "effect", "faulty", "detected_by"],
            "runs": [[x.t, x.k, x.operand, x.fault, int(x.reached), int(x.injected),
                      int(x.activated), x.effect, int(x.faulty), x.detected_by]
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
                   "flags": "any" if dom.flags is None else dom.flags,
                   "outputs": dom.outputs if dom.has_outputs else None,
                   "preserve": dom.preserve},
        "entry": r.entry,
        "monitors": mons,
        "symbolic": {"paths": r.sym.paths, "instructions": r.sym.steps,
                     "monitor_executions": len(r.sym.occurrences),
                     "branch_queries": r.sym.queries, "queries": ben.queries,
                     "seconds": round(ben.seconds, 1), "notes": r.sym.notes + ben.notes,
                     "ends": sorted(set(r.sym.ends))},
        "checks": checks,
        "campaigns": camps,
        "violated_monitors": sorted(r.violated_monitors),
        "ok": r.ok,
    }
    with open(path, "w") as fh:
        json.dump(out, fh)
