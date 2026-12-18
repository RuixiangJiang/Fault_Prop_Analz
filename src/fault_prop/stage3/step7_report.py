"""Step 7 - report and JSON for Stage 4.

JSON (--json)
    stage, source, domain (file, description, parsed, outputs, preserve,
    call_stack_args), settings (seed, sample_seed, samples, timeout_ms, campaign,
    inputs, fault_models, fault_regs, max_steps), entry
    points        per probe point: address, instruction, the candidate instructions
                  it covers, candidate registers, flags (a covered instruction writes
                  a flag: passive probe), IT instruction (a point after an IT
                  block), faults ("<fault> <model>"), site, executions (all paths
                  together), free registers and live flags right after it
    invariants    per point and register: signed and unsigned interval, known bits
                  (mask, value) and those the intervals imply, bit relations
                  [i, j, equal], register relations (x = const + sign * (other <<
                  shift)), values (how many 32-bit values the intervals and known
                  bits allow), free bits (log2 of that), slack (32 - free bits), tight
                  (bounds and bits complete), bounds_complete, bits_complete,
                  relations_complete, diversification_complete (each search
                  finished), unknown_inputs (it depends on an external
                  call's result or an unknown load)
    probes        per probe: id, point, kind (kind "flags": the program's own N:Z:C:V
                  after the point, no instruction), register(s), the invariant it
                  checks, instructions (scratch registers filled in), observed flags,
                  benign (N:Z:C:V values with the unobserved bits 0), benign_text,
                  benign_mask (16-bit lookup: bit v set when value v is benign
                  whatever the unobserved bits), possible (what its last instruction
                  can show at all), check (b<cond> to the fault handler, or "lookup"),
                  bytes, instructions, scratch registers, scratch_free (dead after
                  the point), flags it writes, live_flags (written and live after the
                  point: they need saving), executions
    dropped_probes  probes not kept: [point, what, why]
    unobserved    site and slice instructions no probe can follow: address, text,
                  reason (a branch, a call, a return, writes only memory, an IT
                  instruction), faults
    symbolic      paths, instructions, passes, branch queries, notes, path ends
    campaigns     one per fault site and fault model: site, model, model name,
                  targets, fault values, how inputs were chosen, golden runs checked
                  and flagged (golden_flagged_runs: each flagged run once), summary
                  (counts,
                  TP FN FP TN, TPR, FPR, precision, accuracy for all probes
                  together, effects, per fault value, per probe - every probe, also
                  one that flags no run: the same matrix and rates, unique TP), runs [[t, k, operand, fault value index,
                  reached, injected, activated, effect, faulty, [detecting probe
                  ids]]] - the detection matrix for Stage 4; faulty = 1 when the
                  output is wrong or not delivered (a positive), 0 when it is right
                  (a negative, like a fault-free run)
    golden_flagged  probes some fault-free run flagged (must be empty)
    ok            nothing is wrong (no fault-free run flagged, no detection without
                  an activated fault)
    analysis_complete, completeness, incomplete   whether every solver search
                  finished (bounds, bits, relations, diversification, possible
                  flags, benign flags), else the parts that did not (what is kept is
                  sound; ok may still be true)
    notes         the analysis notes
The runs of a campaign are written in batches (to_json), not built as one list.
"""
from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field

from .step1_load import Domain, Stage2Input
from .step2_symexec import SymResult
from .step3_invariants import MASK, Invariants, Point, Unobserved
from .step4_probes import FAMILIES, Probes, flags_text

SET = {"original": "orig", "projected": "proj", "both": "both"}


def family_sets(pr: Probes) -> dict[str, list[int]]:
    """The probe ids of each set: original (every bit and flag) and projected (only
    what can reach the outputs); a probe in both sets is in each."""
    return {"original": [p.pid for p in pr.probes if p.family in ("original", "both")],
            "projected": [p.pid for p in pr.probes if p.family in ("projected", "both")]}
from .faults import EFFECTS, FAULTY, Campaign


@dataclass
class Stage3Result:
    s2: Stage2Input
    domain: Domain
    domain_file: str
    entry: int
    sym: SymResult
    points: dict[int, Point]
    invariants: Invariants
    probes: Probes
    campaigns: list[Campaign] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    unobserved: list[Unobserved] = field(default_factory=list)
    settings: dict = field(default_factory=dict)   # the options the result depends on

    @property
    def golden_flagged(self) -> set[int]:
        """Probes some fault-free (golden) run of a campaign flagged: every one would be
        an unsound invariant or a mismatch between the symbolic and the concrete run."""
        out = set()
        for c in self.campaigns:
            out |= set(c.golden_violated)
        return out

    @property
    def ok(self) -> bool:
        """Nothing is wrong: no fault-free run flagged, no detection without a fault. A
        search left incomplete does not make it false (see incomplete)."""
        return not self.golden_flagged and all(
            not c.summary()["detected_not_activated"] for c in self.campaigns)

    @property
    def completeness(self) -> dict[str, bool]:
        """Every kind of solver search, and whether all of it was decided (no query
        'unknown', no limit reached)."""
        ivs = list(self.invariants.by_reg.values())
        ivs += [iv.out for iv in ivs if iv.out is not None]
        return {
            "bounds": all(iv.bounds_complete for iv in ivs),
            "bits": all(iv.bits_complete for iv in ivs),
            "relations": all(iv.relations_complete for iv in ivs),
            "diversification": all(iv.diversification_complete for iv in ivs),
            "possible_flags": all(p.possible_complete for p in self.probes.probes),
            "benign_flags": not any("could not finish" in why
                                    for _, _, why in self.probes.dropped)}

    @property
    def incomplete(self) -> list[str]:
        """The parts of the search the solver did not finish (a query timed out, the
        relation proof limit): what is kept is sound, but an invariant may be wider,
        a relation or a probe missing, a branch form less exact."""
        out = []
        every = [(k, reg, iv) for (k, reg), iv in self.invariants.by_reg.items()]
        every += [(k, iv.proj_expr(), iv.out) for k, _r, iv in every if iv.out is not None]
        for k, reg, iv in every:
            if not iv.bounds_complete:
                out.append(f"{k:#x} {reg}: interval not tight (a solver query timed out)")
            if not iv.bits_complete:
                out.append(f"{k:#x} {reg}: known bits or bit relations not all decided")
            if not iv.relations_complete:
                out.append(f"{k:#x} {reg}: register-relation search not finished")
            if not iv.diversification_complete:
                out.append(f"{k:#x} {reg}: search for second register values not finished")
        for p in self.probes.probes:
            if not p.possible_complete:
                out.append(f"{p.key:#x} {p.what}: possible flags not enumerated to the end "
                           "(taken as every value)")
        for key, what, why in self.probes.dropped:
            if "could not finish" in why:
                out.append(f"{key:#x} {what}: benign set not finished, probe dropped")
        return out

    @property
    def analysis_complete(self) -> bool:
        return all(self.completeness.values())


def _pct(x) -> str:
    return "-" if x is None else f"{100 * x:.2f}%"


def _ival(iv, unsigned: bool) -> str:
    lo, hi = iv
    if unsigned:
        return "any" if (lo, hi) == (0, 0xFFFFFFFF) else f"[{lo:#x}, {hi:#x}]"
    return "any" if (lo, hi) == (-(1 << 31), (1 << 31) - 1) else f"[{lo}, {hi}]"


def _known(iv) -> str:
    if not iv.known_mask:
        return "-"
    own = iv.known_mask & ~iv.implied_mask
    if not own:
        return "(by range)"
    return f"{own:#x}={iv.known_value & own:#x}"


def check_text(p) -> str:
    return f"b{p.branch}" if p.branch else "lookup"


def print_report(r: Stage3Result) -> None:
    s2, sym, dom = r.s2, r.sym, r.domain
    inv, pr = r.invariants, r.probes
    print("Stage 3 - invariant probes and detection")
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
          f"{len(sym.observations)} passes through {len(r.points)} probe points; ends: "
          f"{', '.join(sorted(set(sym.ends)))}")
    print(f"  invariants  : {len(inv.by_reg)} registers, {inv.queries} solver queries, "
          f"{inv.samples} sampled inputs, {inv.seconds:.1f} s")
    print(f"  probes      : {len(pr.probes)} probes, {pr.queries} solver queries for their "
          f"benign sets, {pr.seconds:.1f} s" + (f"; {len(pr.dropped)} not kept" if pr.dropped
                                                 else ""))
    mode = r.settings.get("probe_mode", "combined")
    fams = {f: sum(1 for p in pr.probes if p.family == f) for f in FAMILIES}
    if r.settings.get("output_bits"):
        narrowed = [iv for iv in inv.by_reg.values() if iv.proj is not None]
        exact = [iv for iv in narrowed if iv.proj.exact]
        none_ = [iv for iv in inv.by_reg.values() if not iv.out_mask]
        print(f"  output bits : {len(narrowed)} registers narrowed to what can reach the "
              f"outputs ({len(exact)} by an exact mask), {len(none_)} with no such bit; "
              f"flags that can at {sum(1 for p in r.points.values() if p.flags and p.flags_out)}"
              f" of {sum(1 for p in r.points.values() if p.flags)} flag-writing points")
    print(f"  probe mode  : {mode}: " + {
        "original": "every bit of every register and every flag",
        "projected": "only the bits and flags that can reach the outputs",
        "combined": f"{fams['original']} original (they also check bits or flags that "
                    f"cannot reach the outputs), {fams['projected']} output-sensitive, "
                    f"{fams['both']} in both sets"}[mode])
    inc = r.incomplete
    print("  analysis    : " + ("complete (every solver query decided)" if not inc else
                                f"not complete, {len(inc)} part(s): " + "; ".join(inc[:4])
                                + ("; ..." if len(inc) > 4 else "")))
    print()
    print("Invariants (candidate registers at the fault site and in its slice; the probe "
          "goes right after the instruction, or after its IT block)")
    w = max([len(p.text) for p in r.points.values()] + [11])
    print(f"  {'point':<10}  {'instruction':<{w}}  {'reg':<3} {'runs':>5}  {'signed':<26} "
          f"{'unsigned':<26} {'known bits':<12} {'free':>5}  relations")
    for (key, reg), iv in inv.by_reg.items():
        rel = [f"bit {i} {'=' if eq else '!='} bit {j}" for i, j, eq in iv.bit_relations]
        rel += [x.text(reg) for x in iv.relations]
        tag = ("" if iv.tight else "  (not tight)") + \
            ("" if iv.relations_complete else "  (relation search not finished)") + \
            ("" if iv.diversification_complete else "  (second values not searched to the end)")
        print(f"  {key:#010x}  {r.points[key].text:<{w}}  {reg:<3} {iv.executions:>5}  "
              f"{_ival(iv.signed, False):<26} {_ival(iv.unsigned, True):<26} {_known(iv):<12} "
              f"{iv.free_bits:>5.1f}  {'; '.join(rel) or '-'}{tag}")
        if iv.out_mask == MASK:
            continue
        if not iv.out_mask:
            print(f"  {'':<10}  {'-> no bit of ' + reg + ' reaches the outputs':<{w}}")
        elif iv.out is None:
            print(f"  {'':<10}  {f'-> output bits {iv.out_mask:#x}: checked whole':<{w}}")
        else:
            o = iv.out
            rel = [f"bit {i} {'=' if eq else '!='} bit {j}" for i, j, eq in o.bit_relations]
            print(f"  {'':<10}  {f'-> output bits {iv.out_mask:#x}':<{w}}  "
                  f"{iv.proj_expr()}\n  {'':<10}  {'':<{w}}  {'':<3} {'':>5}  "
                  f"{_ival(o.signed, False):<26} {_ival(o.unsigned, True):<26} "
                  f"{_known(o):<12} {o.free_bits:>5.1f}  {'; '.join(rel) or '-'}"
                  + ("" if o.tight else "  (not tight)"))
    if r.unobserved:
        print()
        print("Site and slice instructions no probe can follow")
        for u in r.unobserved:
            print(f"  {u.addr:#010x}  {u.text:<{w}}  {u.reason}")
    print()
    print("Probes (flags: observed, benign: their values in fault-free runs, upper case = "
          "set; check: branch to the fault handler, or a lookup of the benign mask; "
          "kind flags: the program's own N:Z:C:V, no instruction)")
    print(f"  {'id':>3}  {'point':<10}  {'set':<4}  {'checks':<34} {'instructions':<46} "
          f"{'flags':<5} {'benign':<12} {'check':<6} {'bytes':>5}  scratch")
    for p in pr.probes:
        ins = "; ".join(p.lines) or "(none: the program's flags)"
        sc = ",".join(p.scratch) + ("" if p.scratch_free else " (not free)") if p.scratch else "-"
        lf = f"  saves {''.join(p.live_flags)}" if p.live_flags else ""
        print(f"  {p.pid:>3}  {p.key:#010x}  {SET[p.family]:<4}  {p.what:<34} {ins:<46} "
              f"{p.observe:<5} "
              f"{','.join(flags_text(v, p.observe) for v in sorted(p.benign)):<12} "
              f"{check_text(p):<6} {p.size:>5}  {sc}{lf}")
    for key, what, why in pr.dropped[:20]:
        print(f"  not kept: {key:#x} {what}: {why}")
    if len(pr.dropped) > 20:
        print(f"  ... {len(pr.dropped) - 20} more not kept")
    by_id = {p.pid: p for p in pr.probes}
    for c in r.campaigns:
        sm = c.summary()
        print()
        print(f"Fault campaign: {c.name} ({c.model}) at {c.site:#x} ({c.site_text})")
        if c.targets:
            print(f"  targets     : {', '.join(c.targets)}")
        if c.anchor is not None:
            print(f"  IT block    : runs stop at the IT instruction {c.anchor:#x}")
        print(f"  inputs      : {c.sweep}"
              + (f"; {c.site_not_run} inputs never run the site (fault-free: checked, not "
                 "faulted)" if c.site_not_run else ""))
        cv = c.coverage
        if cv.get("mode") in ("full", "sampled"):
            print(f"  coverage    : {cv['mode']}; executions {cv['executions_covered']}/"
                  f"{cv['executions']} ({cv['per_execution_min']}-{cv['per_execution_max']} "
                  f"inputs each), values {cv['values_covered']}/{cv['values']}, (execution, "
                  f"value) pairs {cv['pairs_covered']}/{cv['pairs']}")
        elif cv:
            print(f"  coverage    : random inputs; executions {cv['executions_covered']}/"
                  f"{cv['executions_observed']} faulted ({cv['per_execution_min']}-"
                  f"{cv['per_execution_max']} inputs each, of all observed)")
        print(f"  fault values: {len(c.faults)} ({', '.join(f.label() for f in c.faults[:3])}"
              + (", ..." if len(c.faults) > 3 else "") + f"), one execution each, "
              f"{c.golden_runs} inputs")
        print(f"  runs        : {sm['runs']}; reached {sm['attempted']}, injected "
              f"{sm['injected']}, activated {sm['activated']}; fault-free runs checked "
              f"{c.golden_checked}, flagged by a probe: {c.golden_flagged_runs}")
        for t_, pid, key in c.golden_outside[:10]:
            print(f"      input {t_}: probe {pid} at {key:#x} flagged the fault-free run")
        print(f"  outcome     : {sm['faulty']} faulty (output wrong or not delivered), "
              f"{sm['correct_output']} with the right output (counted as fault-free)")
        print("  effects     : " + ", ".join(
            f"{e} {v['runs']} ({v['detected']} detected)" for e, v in sm["effects"].items()
            if v["runs"]))
        print(f"  all probes  : TP {sm['tp']}, FN {sm['fn']}, FP {sm['fp']}, TN {sm['tn']}")
        print(f"  TPR         : {_pct(sm['tpr'])} ({sm['tp']} of {sm['faulty']} faulty runs "
              "detected)")
        print(f"  FPR         : {_pct(sm['fpr'])} ({sm['fp']} of {sm['correct_output']} "
              "runs with the right output flagged)")
        print(f"  precision   : {_pct(sm['precision'])}; accuracy {_pct(sm['accuracy'])}")
        if mode == "combined":
            for f, ids in family_sets(pr).items():
                x = c.rates(ids)
                print(f"  {f:<12}: TPR {_pct(x['tpr'])}, FPR {_pct(x['fpr'])} (TP "
                      f"{x['tp']}, FP {x['fp']}; the {len(ids)} probes of that set alone)")
        if sm["detected_not_activated"]:
            print(f"  ERROR       : {sm['detected_not_activated']} runs detected without an "
                  "activated fault")
        print(f"  {'fault value':<22} {'runs':>6} {'activated':>9} {'faulty':>7} "
              f"{'TP':>6} {'FP':>6}")
        for lab, v in sm["per_fault"].items():
            print(f"  {lab:<22} {v['runs']:>6} {v['activated']:>9} {v['faulty']:>7} "
                  f"{v['tp']:>6} {v['fp']:>6}")
        pp = sm["per_probe"]
        if pp:
            never = sum(1 for v in pp.values() if v["tp"] == v["fp"] == 0)
            print("  per probe, as the only check (every probe" + (f"; {never} flag no run"
                                                                  if never else "") + "):")
            print(f"  {'id':>3}  {'point':<10}  {'checks':<34} {'TP':>6} {'FN':>6} {'FP':>6} "
                  f"{'TN':>6} {'TPR':>7} {'FPR':>7} {'prec.':>7} {'unique TP':>9}")
            for a, v in sorted(pp.items()):
                p = by_id[a]
                print(f"  {a:>3}  {p.key:#010x}  {p.what:<34} {v['tp']:>6} {v['fn']:>6} "
                      f"{v['fp']:>6} {v['tn']:>6} {_pct(v['tpr']):>7} {_pct(v['fpr']):>7} "
                      f"{_pct(v['precision']):>7} {v['unique_tp']:>9}")
    for n in sym.notes + inv.notes + pr.notes + r.notes:
        print(f"note: {n}")


def golden_executions(camps, key: int) -> dict | None:
    """Passes of point key per fault-free run, over the inputs of every fault site's
    campaigns (the fault models of a site share their inputs: one campaign per site):
    runs, mean, max and the histogram {passes: runs}; None without a campaign or when
    the point has no probe (not recorded)."""
    hist: dict[int, int] = {}
    seen = set()
    for c in camps:
        if c.site in seen or key not in c.golden_executions:
            continue
        seen.add(c.site)
        for n, v in c.golden_executions[key].items():
            hist[n] = hist.get(n, 0) + v
    runs = sum(hist.values())
    if not runs:
        return None
    total = sum(n * v for n, v in hist.items())
    return {"runs": runs, "total": total, "mean": total / runs,
            "max": max(n for n, v in hist.items() if v),
            "histogram": {str(n): v for n, v in sorted(hist.items())}}


def to_json(path: str, r: Stage3Result) -> None:
    token = f"runs-{uuid.uuid4().hex}-"          # placeholder of each campaign's runs
    dom = r.domain
    pts = [{"key": p.key, "key_hex": f"{p.key:#010x}", "text": p.text, "insns": p.insns,
            "regs": p.regs, "flags": p.flags, "it": p.it, "faults": p.faults, "site": p.site,
            "executions": p.executions, "max_executions": p.max_executions,
            "golden_executions": golden_executions(r.campaigns, p.key),
            "free_regs": p.free_regs, "live_flags": p.live_flags,
            "output_bits": dict(p.out_bits) if p.out_bits else {x: MASK for x in p.regs},
            "output_flags": p.flags_out}
           for p in r.points.values()]

    def inv_json(k, reg, iv):
        return {"point": k, "reg": reg, "executions": iv.executions, "signed": list(iv.signed),
                "unsigned": list(iv.unsigned), "known_mask": iv.known_mask,
                "known_value": iv.known_value, "implied_mask": iv.implied_mask,
                "bit_relations": [list(x) for x in iv.bit_relations],
                "relations": [{"other": x.other, "sign": x.sign, "shift": x.shift,
                               "const": x.const, "text": x.text(reg)} for x in iv.relations],
                "values": iv.values, "free_bits": round(iv.free_bits, 3),
                "slack": round(iv.slack, 3), "tight": iv.tight,
                "bounds_complete": iv.bounds_complete, "bits_complete": iv.bits_complete,
                "relations_complete": iv.relations_complete,
                "diversification_complete": iv.diversification_complete,
                "unknown_inputs": iv.unknown_inputs, "samples": iv.samples,
                "output_mask": iv.out_mask,
                "projection": None if iv.out is None else {
                    "mode": "exact" if iv.proj.exact else "field", "mask": iv.proj.keep,
                    "lo": iv.proj.lo, "width": iv.proj.width, "expr": iv.proj_expr(),
                    **inv_json(k, iv.proj_expr(), iv.out)}}
    invs = [inv_json(k, reg, iv) for (k, reg), iv in r.invariants.by_reg.items()]
    probes = [{"id": p.pid, "point": p.key, "kind": p.kind, "reg": p.reg, "other": p.other,
               "what": p.what, "lines": p.lines, "observe": p.observe, "reads": list(p.reads),
               "benign": sorted(p.benign),
               "benign_text": [flags_text(v, p.observe) for v in sorted(p.benign)],
               "benign_mask": p.benign_mask, "possible": sorted(p.possible),
               "check": check_text(p), "bytes": p.size, "instructions": len(p.lines),
               "scratch": p.scratch, "scratch_free": p.scratch_free,
               "writes_flags": p.writes_flags, "live_flags": p.live_flags,
               "executions": p.executions, "possible_complete": p.possible_complete,
               "family": p.family}
              for p in r.probes.probes]
    sets = family_sets(r.probes) if r.settings.get("probe_mode") == "combined" else {}
    camps = []
    for c in r.campaigns:
        sm = dict(c.summary())                    # a copy: the summary is kept
        sm["per_probe"] = {str(a): v for a, v in sm["per_probe"].items()}
        if sets:                                  # combined: each set as the only one
            sm["by_family"] = {f: c.rates(ids) for f, ids in sets.items()}
        camps.append({
            "site": c.site, "site_text": c.site_text, "fault": c.label, "model": c.model,
            "model_name": c.name, "targets": c.targets, "anchor": c.anchor,
            "faults": [f.label() for f in c.faults], "executions": c.executions,
            "inputs": c.sweep, "coverage": c.coverage, "golden_runs": c.golden_runs,
            "golden_checked": c.golden_checked, "inputs_without_site": c.site_not_run,
            "golden_flagged_runs": c.golden_flagged_runs,
            "golden_outside": [list(x) for x in c.golden_outside],
            "golden_violated": {str(a): n for a, n in c.golden_violated.items()},
            "golden_executions": {str(k): {str(n): v for n, v in h.items()}
                                  for k, h in c.golden_executions.items()},
            "input_fingerprints": c.input_fingerprints,
            "summary": sm,
            "effects": list(EFFECTS), "faulty_effects": list(FAULTY),
            "run_fields": ["t", "k", "operand", "fault", "reached", "injected", "activated",
                           "effect", "faulty", "detected_by"],
            "runs": f"{token}{len(camps)}"})      # written in batches, see below
    out = {
        "stage": 3,
        "source": r.s2.path,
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
                   "preserve": dom.preserve, "call_stack_args": dom.call_stack_args},
        "settings": r.settings,
        "entry": r.entry,
        "points": pts,
        "invariants": invs,
        "probes": probes,
        "dropped_probes": [list(x) for x in r.probes.dropped],
        "unobserved": [{"addr": u.addr, "text": u.text, "reason": u.reason, "faults": u.faults}
                       for u in r.unobserved],
        "symbolic": {"paths": r.sym.paths, "instructions": r.sym.steps,
                     "passes": len(r.sym.observations), "branch_queries": r.sym.queries,
                     "invariant_queries": r.invariants.queries,
                     "probe_queries": r.probes.queries,
                     "seconds": round(r.invariants.seconds + r.probes.seconds, 1),
                     "notes": r.sym.notes + r.invariants.notes + r.probes.notes,
                     "ends": sorted(set(r.sym.ends))},
        "campaigns": camps,
        "golden_flagged": sorted(r.golden_flagged),
        "ok": r.ok,
        "analysis_complete": r.analysis_complete,
        "completeness": r.completeness,
        "incomplete": r.incomplete,
        "notes": r.notes,
    }
    # the runs (millions of rows for a large campaign) are written in batches, so no list
    # of all of them is built next to the campaign's own
    text = json.dumps(out)
    with open(path, "w") as fh:
        for n, c in enumerate(r.campaigns):
            mark = json.dumps(f"{token}{n}")
            head, text = text.split(mark, 1)
            fh.write(head)
            _write_runs(fh, c.runs)
        fh.write(text)


def _write_runs(fh, runs, batch: int = 8192) -> None:
    fh.write("[")
    for i in range(0, len(runs), batch):
        rows = [[x.t, x.k, x.operand, x.fault, int(x.reached), int(x.injected),
                 int(x.activated), x.effect, int(x.faulty), list(x.detected_by)]
                for x in runs[i:i + batch]]
        fh.write(("," if i else "") + json.dumps(rows)[1:-1])
    fh.write("]")
