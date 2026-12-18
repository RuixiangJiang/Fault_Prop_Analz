"""Stage 4 result: text report and JSON."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from fractions import Fraction

import numpy as np

from .step1_load import Data, rates
from .step2_cost import ProbeCost, decision_cost
from .step3_select import CLASSES, Choice, Problem
from .step4_rule import Rule


@dataclass
class Stage4Result:
    data: Data
    pb: Problem
    costs: dict[int, ProbeCost]
    rule_class: str                         # the class reported as the selection
    delta: Fraction
    mode: str | None
    eps: Fraction
    choices: dict[str, Choice]
    rules: dict[str, Rule]
    validation: dict
    time_limit: float
    notes: list[str] = field(default_factory=list)

    @property
    def proved(self) -> bool:
        return all(c.proved for c in self.choices.values()) and self.validation.get("proved", True)


def _mean(rs: list[dict | None], key: str):
    v = [r[key] for r in rs if r is not None and r[key] is not None]
    return sum(v) / len(v) if v else None


def _pct(v) -> str:
    return "   n/a " if v is None else f"{100 * v:6.2f}%"


def _hx(v: int) -> str:
    return f"{v:#x}"


def summary(r: Stage4Result, cls: str) -> dict:
    ch, rule, d = r.choices[cls], r.rules[cls], r.data
    perf = [rates(c) for c in d.counts(rule.decisions(d))]
    probes = []
    for i in rule.probes:
        p, c = d.probes[i], r.costs[i]
        probes.append({"id": i, "point": p["point"], "point_hex": _hx(p["point"]),
                       "at": d.points[p["point"]]["text"], "what": p["what"],
                       "family": p["family"], "check": p["check"], "lines": p["lines"],
                       "executions": c.executions, "hot_instructions": c.hot_instructions,
                       "dynamic_per_call": c.dynamic, "static_bytes": c.static_bytes,
                       "spill": c.spill, "flags_saved": c.flags_saved,
                       "aliases": r.pb.aliases.get(i, [])})
    dec = decision_cost(rule.form, len(rule.probes), rule.benign_words())
    dyn = sum(r.costs[i].dynamic for i in rule.probes)
    val = r.validation["classes"].get(cls)
    return {
        "rule_class": cls, "form": rule.form,
        "probes": rule.probes, "points": sorted({p["point"] for p in probes}),
        "probe_details": probes,
        "rule": {"benign_patterns": [sorted(w) for w in rule.benign],
                 "benign_words": [_hx(w) for w in [0] + rule.benign_words()],
                 "bit_of_probe": {str(i): b for b, i in enumerate(rule.probes)},
                 "unseen_pattern": "alarm" if rule.form != "subset" else
                 "alarm unless below a benign pattern"},
        "need_tp": {c.name: n for c, n in zip(d.campaigns, ch.need)},
        "performance": {c.name: p for c, p in zip(d.campaigns, perf)},
        "mean_tpr": _mean(perf, "tpr"), "mean_fpr": _mean(perf, "fpr"),
        "overhead": {
            "probes_dynamic_per_call": dyn,
            "decision_per_call_fault_free": dec["per_call_fault_free"],
            "decision_per_call_worst": dec["per_call_worst"],
            "dynamic_per_call": dyn + dec["per_call_fault_free"],
            "static_instructions": sum(r.costs[i].static_instructions for i in rule.probes)
            + dec["static_instructions"],
            "static_bytes": sum(r.costs[i].static_bytes for i in rule.probes)
            + dec["static_bytes"],
            "status_words": dec["status_words"], "ram_bytes": dec["ram_bytes"]},
        "optimality": {"proved": ch.proved,
                       "stages": [{"objective": s["objective"], "sense": s["sense"],
                                   "value": float(s["value"]), "exact": str(s["value"]),
                                   "status": s["status"]} for s in ch.stages],
                       "lazy_cuts": ch.cuts, "solver_rounds": ch.rounds,
                       "seconds": round(ch.seconds, 3)},
        "validation": None if val is None else {
            "kind": r.validation["kind"],
            "performance": {c.name: v for c, v in zip(d.campaigns, val)},
            "mean_tpr": _mean(val, "tpr"), "mean_fpr": _mean(val, "fpr")},
    }


def baseline(r: Stage4Result) -> dict:
    d = r.data
    perf = [rates(c) for c in d.counts(np.array([bool(p) for p in d.pats]))]
    val = r.validation["all_probes_or"]
    return {"probes": len(d.probes),
            "dynamic_per_call": sum(c.dynamic for c in r.costs.values()),
            "static_bytes": sum(c.static_bytes for c in r.costs.values()),
            "static_instructions": sum(c.static_instructions for c in r.costs.values()),
            "performance": {c.name: p for c, p in zip(d.campaigns, perf)},
            "mean_tpr": _mean(perf, "tpr"), "mean_fpr": _mean(perf, "fpr"),
            "validation": {c.name: v for c, v in zip(d.campaigns, val)}}


def to_dict(r: Stage4Result) -> dict:
    d, pb = r.data, r.pb
    return {
        "stage": 4,
        "source": {"path": d.path, "sha256": d.sha256, "settings": d.settings},
        "settings": {"rule": r.rule_class, "mode": r.mode, "delta": str(r.delta),
                     "eps": str(r.eps), "time_limit_s": r.time_limit,
                     "validation": r.validation["kind"]},
        "campaigns": [{"name": c.name, "site": c.site, "model": c.model, "fault": c.fault,
                       "P": pb.P[i], "N": pb.N[i], "tp_max": pb.tp_max[i]}
                      for i, c in enumerate(d.campaigns)],
        "candidates": {"probes": len(d.probes), "columns": len(pb.cols),
                       "patterns": int(pb.B.shape[0]), "silent_probes": pb.silent,
                       "aliases": {str(k): v for k, v in pb.aliases.items() if v}},
        "selected": summary(r, r.rule_class),
        "classes": {cls: summary(r, cls) for cls in CLASSES},
        "baseline_all_probes_or": baseline(r),
        "validation": {k: v for k, v in r.validation.items() if k != "classes"},
        "proved": r.proved,
        "notes": d.notes + r.notes,
    }


def print_report(r: Stage4Result, out=None) -> None:
    import sys
    out = out or sys.stdout
    w = lambda s="": print(s, file=out)   # noqa: E731
    d = r.data
    J = to_dict(r)
    w(f"Stage 4: {d.path}")
    w(f"  {len(d.probes)} candidate probes ({len(r.pb.cols)} distinct columns, "
      f"{len(r.pb.silent)} flag no run), {r.pb.B.shape[0]} observed patterns, "
      f"{len(d.run_pat)} faulty runs in {len(d.campaigns)} campaigns")
    w(f"  TP kept: delta = {r.delta}" + (f" ({r.mode})" if r.mode else "")
      + f"; FPR tolerance eps = {r.eps}; validation: {r.validation['kind']}")
    w()
    w("Campaign            P        N   TP max   need")
    for c in J["campaigns"]:
        need = J["selected"]["need_tp"][c["name"]]
        w(f"  {c['name']:16s} {c['P']:7d} {c['N']:8d} {c['tp_max']:8d} {need:6d}")
    w()
    for cls in [r.rule_class] + [c for c in CLASSES if c != r.rule_class]:
        s = J["classes"][cls]
        tag = "SELECTED" if cls == r.rule_class else "alternative"
        o = s["overhead"]
        w(f"[{tag}] rule class {cls}: {s['form']} over {len(s['probes'])} probes, "
          f"{o['dynamic_per_call']} instructions per call "
          f"(probes {o['probes_dynamic_per_call']}, decision {o['decision_per_call_fault_free']}), "
          f"{o['static_bytes']} bytes, optimal: {s['optimality']['proved']}")
        if cls == r.rule_class:
            for p in s["probe_details"]:
                al = f"  (same column: {p['aliases']})" if p["aliases"] else ""
                w(f"    probe {p['id']:4d} at {p['point_hex']} {p['at']:28s} {p['what']}  "
                  f"[{p['family']}, {p['check']}, {p['executions']} x {p['hot_instructions']}"
                  f" = {p['dynamic_per_call']}]{al}")
            if s["form"] != "or":
                w(f"    benign patterns ({s['rule']['unseen_pattern']} otherwise): "
                  + "  ".join("{" + ", ".join(map(str, b)) + "}" for b in s["rule"]["benign_patterns"]))
            st = s["optimality"]["stages"]
            w("    optimum: " + "; ".join(f"{x['sense']} {x['objective']} {x['exact']}"
                                         + ("" if x["status"] == "optimal" else f" ({x['status']})")
                                         for x in st)
              + f"  [{s['optimality']['lazy_cuts']} pair constraints, "
                f"{s['optimality']['seconds']} s]")
        for c in d.campaigns:
            p = s["performance"][c.name]
            v = s["validation"]["performance"][c.name] if s["validation"] else None
            w(f"    {c.name:16s} TPR {_pct(p['tpr'])} FPR {_pct(p['fpr'])}   "
              f"(TP {p['tp']} FN {p['fn']} FP {p['fp']} TN {p['tn']})"
              + ("" if v is None else f"   validation TPR {_pct(v['tpr'])} FPR {_pct(v['fpr'])}"))
        w()
    b = J["baseline_all_probes_or"]
    w(f"[Stage 3] OR of all {b['probes']} probes: {b['dynamic_per_call']} instructions per "
      f"call, {b['static_bytes']} bytes")
    for c in d.campaigns:
        p, v = b["performance"][c.name], b["validation"][c.name]
        w(f"    {c.name:16s} TPR {_pct(p['tpr'])} FPR {_pct(p['fpr'])}"
          + ("" if v is None else f"   validation TPR {_pct(v['tpr'])} FPR {_pct(v['fpr'])}"))
    for n in J["notes"]:
        w(f"note: {n}")
    if not r.proved:
        w("NOT PROVED: a solver stage stopped at its time limit (see optimality)")


def to_json(path: str, r: Stage4Result) -> None:
    with open(path, "w") as fh:
        json.dump(to_dict(r), fh, indent=1)
