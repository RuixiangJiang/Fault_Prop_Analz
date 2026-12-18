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
    cost_mode: str                          # average or worst: the MILP's cost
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
    def optimization_proved(self) -> bool:
        return all(c.proved for c in self.choices.values()) and self.validation.get("proved", True)

    @property
    def proved(self) -> bool:
        return self.optimization_proved


def _mean(rs: list[dict | None], key: str):
    v = [r[key] for r in rs if r is not None and r[key] is not None]
    return sum(v) / len(v) if v else None


def _pct(v) -> str:
    return "   n/a " if v is None else f"{100 * v:6.2f}%"


def _hx(v: int) -> str:
    return f"{v:#x}"


def _num(x: Fraction) -> float:
    return round(float(x), 4)


def summary(r: Stage4Result, cls: str) -> dict:
    ch, rule, d = r.choices[cls], r.rules[cls], r.data
    perf = [rates(c) for c in d.counts(rule.decisions(d))]
    probes = []
    for i in rule.probes:
        p, c = d.probes[i], r.costs[i]
        probes.append({"id": i, "point": p["point"], "point_hex": _hx(p["point"]),
                       "at": d.points[p["point"]]["text"], "what": p["what"],
                       "family": p["family"], "check": p["check"], "lines": p["lines"],
                       "hot_instructions": c.hot_instructions,
                       "passes_per_call": {"mean": _num(c.mean_passes),
                                           "observed_max": c.observed_max,
                                           "max": c.max_passes},
                       "dynamic_per_call": {"average": _num(c.average), "worst": c.worst},
                       "static_bytes": c.static_bytes, "spill": c.spill,
                       "flags_saved": c.flags_saved, "aliases": r.pb.aliases.get(i, [])})
    kept = [r.costs[i] for i in rule.probes]
    dec = decision_cost(rule.form, kept, rule.benign_words())
    avg = sum((c.average for c in kept), Fraction(0))
    worst = sum(c.worst for c in kept)
    val = r.validation["classes"].get(cls)
    tp = r.validation.get("tp", {}).get(cls)
    names = [c.name for c in d.campaigns]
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
            "cost_objective": r.cost_mode,
            "probes_per_call": {"average": _num(avg), "worst": worst},
            "decision": dec,
            "per_call_fault_free": {"average": _num(avg + dec["fault_free_per_call"]),
                                    "worst": worst + dec["fault_free_per_call"]},
            "static_instructions": sum(c.static_instructions for c in kept)
            + dec["static_instructions"],
            "static_bytes": sum(c.static_bytes for c in kept) + dec["static_bytes"],
            "ram_bytes": dec["ram_bytes"]},
        "optimality": {"proved": ch.proved,
                       "stages": [{"objective": s["objective"], "sense": s["sense"],
                                   "value": float(s["value"]), "exact": str(s["value"]),
                                   "status": s["status"]} for s in ch.stages],
                       "decision_code": bool(ch.u),
                       "lazy_cuts": ch.cuts, "solver_rounds": ch.rounds,
                       "seconds": round(ch.seconds, 3)},
        "optimization_proved": ch.proved,
        "validation": None if val is None else {
            "kind": r.validation["kind"],
            "performance": {n: v for n, v in zip(names, val)},
            "mean_tpr": _mean(val, "tpr"), "mean_fpr": _mean(val, "fpr"),
            "tp_need": {n: v for n, v in zip(names, tp["need"])},
            "tp_loss": {n: v for n, v in zip(names, tp["loss"])},
            "tp_status": {n: v for n, v in zip(names, tp["status"])}},
        "validation_tp_preserved": None if tp is None else tp["preserved"],
        "validation_tp_loss": None if tp is None else
        {n: v for n, v, st in zip(names, tp["loss"], tp["status"])
         if st in ("kept", "lost")},
    }


def baseline(r: Stage4Result) -> dict:
    d = r.data
    perf = [rates(c) for c in d.counts(np.array([bool(p) for p in d.pats]))]
    val = r.validation["all_probes_or"]
    return {"probes": len(d.probes),
            "per_call": {"average": _num(sum((c.average for c in r.costs.values()),
                                             Fraction(0))),
                         "worst": sum(c.worst for c in r.costs.values())},
            "static_bytes": sum(c.static_bytes for c in r.costs.values()),
            "static_instructions": sum(c.static_instructions for c in r.costs.values()),
            "performance": {c.name: p for c, p in zip(d.campaigns, perf)},
            "mean_tpr": _mean(perf, "tpr"), "mean_fpr": _mean(perf, "fpr"),
            "validation": {c.name: v for c, v in zip(d.campaigns, val)}}


def to_dict(r: Stage4Result) -> dict:
    d, pb = r.data, r.pb
    sel = summary(r, r.rule_class)
    return {
        "stage": 4,
        "source": {"path": d.path, "sha256": d.sha256, "settings": d.settings},
        "settings": {"rule": r.rule_class, "mode": r.mode, "delta": str(r.delta),
                     "eps": str(r.eps), "cost": r.cost_mode, "time_limit_s": r.time_limit,
                     "validation": r.validation["kind"]},
        "campaigns": [{"name": c.name, "site": c.site, "model": c.model, "fault": c.fault,
                       "P": pb.P[i], "N": pb.N[i], "tp_max": pb.tp_max[i]}
                      for i, c in enumerate(d.campaigns)],
        "candidates": {"probes": len(d.probes), "columns": len(pb.cols),
                       "patterns": int(pb.B.shape[0]), "silent_probes": pb.silent,
                       "aliases": {str(k): v for k, v in pb.aliases.items() if v},
                       "fault_free_runs": pb.scale if r.cost_mode == "average" else None},
        "selected": sel,
        "classes": {cls: summary(r, cls) for cls in CLASSES},
        "baseline_all_probes_or": baseline(r),
        "validation": {k: v for k, v in r.validation.items() if k not in ("classes", "tp")},
        "optimization_proved": r.optimization_proved,
        "proved": r.optimization_proved,
        "validation_tp_preserved": sel["validation_tp_preserved"],
        "validation_tp_loss": sel["validation_tp_loss"],
        "notes": d.notes + r.notes,
    }


def print_report(r: Stage4Result, out=None) -> None:
    import sys
    out = out or sys.stdout
    w = lambda s="": print(s, file=out)   # noqa: E731
    d = r.data
    J = to_dict(r)
    v = r.validation
    w(f"Stage 4: {d.path}")
    w(f"  {len(d.probes)} candidate probes ({len(r.pb.cols)} distinct columns, "
      f"{len(r.pb.silent)} flag no run), {r.pb.B.shape[0]} observed patterns, "
      f"{len(d.run_pat)} faulty runs in {len(d.campaigns)} campaigns")
    w(f"  TP kept: delta = {r.delta}" + (f" ({r.mode})" if r.mode else "")
      + f"; FPR tolerance eps = {r.eps}; cost: {r.cost_mode} instructions per call")
    if v["kind"] == "independent":
        t = v["overlap_total"]
        w(f"  validation: independent, {v['path']} (campaign seed {v['campaign_seed']}): "
          f"{t['also_in_training']} of its {t['inputs']} inputs also in the training set "
          f"(any campaign), {t['runs_left_out']} runs left out, {v['runs']} used")
        for n, o in v["overlap"].items():
            w(f"    {n}: {o['also_in_training']} of {o['inputs']} inputs in the training set "
              f"({o['also_in_same_campaign']} in its own campaign), {o['runs_left_out']} runs "
              "left out")
    else:
        w(f"  validation: {v['kind']} (seed {v['seed']}, {v['inputs'][0]} + {v['inputs'][1]} "
          "inputs)")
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
        dec = o["decision"]
        w(f"[{tag}] rule class {cls}: {s['form']} over {len(s['probes'])} probes, per call "
          f"{o['per_call_fault_free']['average']} instructions on average, "
          f"{o['per_call_fault_free']['worst']} at most (decision code "
          f"{dec['fault_free_per_call']}), {o['static_bytes']} bytes; optimization proved: "
          f"{s['optimization_proved']}")
        if cls == r.rule_class:
            for p in s["probe_details"]:
                al = f"  (same column: {p['aliases']})" if p["aliases"] else ""
                pp = p["passes_per_call"]
                w(f"    probe {p['id']:4d} at {p['point_hex']} {p['at']:28s} {p['what']}  "
                  f"[{p['family']}, {p['check']}, {pp['mean']} (max {pp['max']}) x "
                  f"{p['hot_instructions']}]{al}")
            if s["form"] != "or":
                w(f"    benign patterns ({s['rule']['unseen_pattern']} otherwise): "
                  + "  ".join("{" + ", ".join(map(str, b)) + "}"
                              for b in s["rule"]["benign_patterns"]))
                w(f"    decision code when a probe fires (worst case per call): status "
                  f"updates {dec['status_update_worst']}, classification "
                  f"{dec['classification_worst']}, in all {dec['worst_per_call']}")
            st = s["optimality"]["stages"]
            w("    optimum: " + "; ".join(f"{x['sense']} {x['objective']} {x['exact']}"
                                         + ("" if x["status"] == "optimal" else f" ({x['status']})")
                                         for x in st)
              + f"  [{s['optimality']['lazy_cuts']} pair constraints, "
                f"{s['optimality']['seconds']} s]")
        for c in d.campaigns:
            p = s["performance"][c.name]
            vv = s["validation"]["performance"][c.name] if s["validation"] else None
            w(f"    {c.name:16s} TPR {_pct(p['tpr'])} FPR {_pct(p['fpr'])}   "
              f"(TP {p['tp']} FN {p['fn']} FP {p['fp']} TN {p['tn']})"
              + ("" if vv is None else f"   validation TPR {_pct(vv['tpr'])} FPR "
                 f"{_pct(vv['fpr'])}"))
        if s["validation"]:
            sv = s["validation"]
            st = sv["tp_status"]
            unchecked = ", ".join(f"{n} ({st[n]}"
                                  + (f": {v['not_validated_why'][n]}"
                                     if n in v.get("not_validated_why", {}) else "") + ")"
                                  for n in st if st[n] not in ("kept", "lost"))
            if s["validation_tp_preserved"] is True:
                w("    validation: every fault model keeps its TP (need: "
                  "ceil((1 - delta) x the TP of every probe there))")
            elif s["validation_tp_preserved"] is False:
                lost = ", ".join(f"{n} {sv['tp_loss'][n]} (need {sv['tp_need'][n]})"
                                 for n in st if st[n] == "lost")
                w(f"    validation: TP NOT KEPT on the validation runs: lost {lost}"
                  + (f"; not checked: {unchecked}" if unchecked else ""))
            else:
                w(f"    validation: TP NOT CHECKED for every fault model: {unchecked}; the "
                  "others keep their TP")
        w()
    b = J["baseline_all_probes_or"]
    w(f"[Stage 3] OR of all {b['probes']} probes: per call {b['per_call']['average']} "
      f"instructions on average, {b['per_call']['worst']} at most, {b['static_bytes']} bytes")
    for c in d.campaigns:
        p, vv = b["performance"][c.name], b["validation"][c.name]
        w(f"    {c.name:16s} TPR {_pct(p['tpr'])} FPR {_pct(p['fpr'])}"
          + ("" if vv is None else f"   validation TPR {_pct(vv['tpr'])} FPR {_pct(vv['fpr'])}"))
    for n in J["notes"]:
        w(f"note: {n}")
    if not r.optimization_proved:
        w("NOT PROVED: a solver stage stopped at its time limit (see optimality)")


def to_json(path: str, r: Stage4Result) -> None:
    with open(path, "w") as fh:
        json.dump(to_dict(r), fh, indent=1)
