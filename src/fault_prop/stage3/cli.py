"""Stage 3 driver: Stage-2 result + input domain -> invariants at the fault site and in
its slice, the probes they give with their benign flag sets, and a fault campaign
that scores every probe (the detection matrix for Stage 4).

Example
  python -m fault_prop.stage1 examples/poly_tomsg/poly_tomsg_O3.dis --fault 0x32 --noalias --json s1.json
  python -m fault_prop.stage2 s1.json --json s2.json
  python -m fault_prop.stage3 s2.json --domain examples/poly_tomsg/domain.json --json s3.json
"""
from __future__ import annotations

import argparse
import sys

from ..stage1.step2_lift import lift
from .faults import check_model, default_models, fault_values
from .outbits import mark_points
from .step1_load import MAX_RUNS, Stage3Error, load_domain, load_stage2
from .step2_symexec import SymExec
from .step3_invariants import TIMEOUT_MS, candidate_points, invariants
from .step4_probes import build_probes
from .step7_report import Stage3Result, print_report, to_json


def analyse(s2_path: str, domain_path, entry: int | None = None, campaign: bool = True,
            inputs: int | None = None, seed: int = 11, progress=None,
            models: list[str] | None = None, fault_regs: tuple[str, ...] = (),
            max_steps: int = 200000, samples: int = 32, timeout_ms: int = TIMEOUT_MS,
            tool_dir: str | None = None, probe_mode: str = "combined",
            campaign_seed: int | None = None) -> Stage3Result:
    s2 = load_stage2(s2_path)
    lifted = lift(s2.patched)
    cseed = seed if campaign_seed is None else campaign_seed   # the campaign's inputs only
    code = (min(i.addr for i in s2.patched), max(i.end for i in s2.patched))
    dom = load_domain(domain_path, code, timeout_ms)
    entry = s2.entry_points[0] if entry is None else entry
    notes = []
    if entry not in {i.addr for i in s2.patched}:
        raise Stage3Error(f"--entry {entry:#x} is not an instruction address")
    others = [a for a in s2.entry_points if a != entry]
    if others:
        notes.append("the program has other entry points (" + ", ".join(f"{a:#x}" for a in others)
                     + "); Stage 3 analyses the function at " + f"{entry:#x} with this domain")
    for what, xs in (("--fault-models", models or []), ("--fault-regs", fault_regs)):
        dup = sorted({x for x in xs if list(xs).count(x) > 1})
        if dup:
            raise Stage3Error(f"{what}: {', '.join(dup)} given more than once")
    sites = {f["addr"] for f in s2.faults} if campaign else set()
    by_addr = {L.insn.addr: L for L in lifted}    # refuse unsupported models up front,
    for f in s2.faults:                           # with or without the campaign
        for mod in models or default_models(f):
            check_model(mod)
            fault_values(by_addr[f["addr"]], mod,
                         tuple(fault_regs) or tuple(f.get("seed_regs", ())))
    points, unobserved, pnotes = candidate_points(                          # step 3a
        s2, lifted, dom, (lambda f: models) if models else None, tuple(fault_regs), entry)
    notes += pnotes
    from .step4_probes import MODES
    if probe_mode not in MODES:
        raise Stage3Error(f"--probe-mode {probe_mode}: one of {', '.join(MODES)}")
    if probe_mode != "original":             # the bits that can reach the outputs
        notes += mark_points(points, lifted, dom)[1]
    it_last = {k for k, p in points.items() if p.it is not None}
    sx = SymExec(lifted, dom, set(points), it_last, watch=sites,            # step 2
                 timeout_ms=timeout_ms)
    sym = sx.run(entry)
    inv = invariants(dom, sym, points, samples, seed + 10, timeout_ms)      # step 3
    probes = build_probes(dom, sym, points, inv, tool_dir, timeout_ms,      # step 4
                          probe_mode=probe_mode)
    camps = []
    planned = None
    if campaign:
        try:
            from .step4_probes import Evaluator
            from .step5_concrete import Machine
            from .step6_campaign import campaign as run_campaign, campaign_size
        except ImportError as e:
            raise Stage3Error(f"the campaign needs unicorn (pip install unicorn): {e}")
        # every campaign is kept until the end (and written to the JSON), so the size of
        # all of them together is checked before the first one runs
        sizes = [(f, *campaign_size(dom, sym, lifted, f, models or default_models(f),
                                    inputs, tuple(fault_regs))) for f in s2.faults]
        planned = sum(n * per for _, n, per in sizes)
        if planned > MAX_RUNS:
            raise Stage3Error(
                f"the campaigns of the {len(sizes)} fault sites would make {planned} faulty "
                f"runs together (at most {MAX_RUNS}; every run is kept for the detection "
                "matrix): " + "; ".join(f"{f['addr']:#x}: {n} inputs x {per}"
                                        for f, n, per in sizes)
                + "; lower --inputs, use fewer fault models or fewer sites")
        reads = probes.reads()                     # only points with a probe are recorded
        m = Machine(s2.patched, dom, reads, it_last & set(reads), max_steps=max_steps)  # 5
        ev = Evaluator(probes)
        for f in s2.faults:                                                  # step 6
            camps += run_campaign(m, dom, ev, sym, lifted, f, entry,
                                  models or default_models(f), inputs, cseed,
                                  tuple(fault_regs), progress)
    settings = {"seed": cseed, "analysis_seed": seed, "sample_seed": seed + 10,
                "samples": samples,
                "timeout_ms": timeout_ms, "campaign": campaign, "inputs": inputs,
                "fault_models": models, "fault_regs": list(fault_regs),
                "max_steps": max_steps, "planned_runs": planned,
                "probe_mode": probe_mode,
                "output_bits": probe_mode != "original" and dom.has_outputs}
    return Stage3Result(s2, dom, domain_path if isinstance(domain_path, str) else "(inline)",
                        entry, sym, points, inv, probes, camps, notes, unobserved, settings)


def _inputs(x: str):
    if x == "all":
        return x
    try:
        n = int(x)
    except ValueError:
        raise argparse.ArgumentTypeError("a positive number or 'all'")
    if n <= 0:
        raise argparse.ArgumentTypeError("a positive number or 'all'")
    from .step1_load import MAX_INPUTS
    if n > MAX_INPUTS:                         # checked again with the fault values, before
        raise argparse.ArgumentTypeError(      # the campaign (step 6)
            f"at most {MAX_INPUTS} inputs")
    return n


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m fault_prop.stage3", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("stage2_json", help="Stage-2 JSON (python -m fault_prop.stage2 ... --json)")
    ap.add_argument("--domain", required=True, metavar="FILE",
                    help="valid inputs of the function (JSON; see the Stage 3 README)")
    ap.add_argument("--entry", type=lambda s: int(s, 16), metavar="ADDR",
                    help="function entry (hex; default: the first entry point of Stage 2)")
    ap.add_argument("--json", metavar="PATH", help="write the result for Stage 4")
    ap.add_argument("--no-campaign", action="store_true",
                    help="invariants and probes only (no Unicorn runs)")
    ap.add_argument("--inputs", type=_inputs, metavar="N|all",
                    help="campaign inputs: random inputs (default 1000), or for a swept "
                         "element the (execution, value) pairs (default: the full grid of "
                         "executions x values if it has at most 4096 pairs, else 4096 "
                         "sampled pairs, values and executions assigned independently); "
                         "'all': the full grid")
    ap.add_argument("--fault-models", metavar="M[,M...]",
                    help="fault models of the campaign, each run and reported on its own: "
                         "skip, reg-writeback, reg-file, computation, memory-data, flag "
                         "(default: the one matching Stage 1's model: data -> reg-writeback, "
                         "skip -> skip, regs -> reg-file)")
    ap.add_argument("--fault-regs", metavar="R[,R...]",
                    help="registers of the reg-file model (default: Stage 1's --regs)")
    ap.add_argument("--max-steps", type=int, default=200000, metavar="N",
                    help="instructions a concrete run may take before it counts as a hang "
                         "(default 200000)")
    ap.add_argument("--samples", type=int, default=32, metavar="N",
                    help="valid inputs drawn to propose relations (default 32; every "
                         "relation kept is proved by the solver)")
    ap.add_argument("--timeout", type=int, default=TIMEOUT_MS, metavar="MS",
                    help=f"solver time per query, for every solver query of Stage 3 "
                         f"(default {TIMEOUT_MS} ms): in the symbolic execution an undecided "
                         "branch or frame-pointer query stops the analysis; in the "
                         "invariants and benign sets a timeout widens what it concerns, "
                         "soundly, and makes the analysis not complete")
    ap.add_argument("--tool-dir", metavar="DIR",
                    help="directory containing arm-none-eabi-as/ld/objdump (the probes are "
                         "assembled with GNU as)")
    ap.add_argument("--probe-mode", choices=("original", "projected", "combined"),
                    default="combined",
                    help="which probes to build: original (every bit of every candidate "
                         "register and every flag), projected (only the bits and flags "
                         "that can still reach the function's outputs), or combined "
                         "(both, default: the larger candidate set for Stage 4; the "
                         "report gives each set's rates too; see the README)")
    ap.add_argument("--seed", type=int, default=11,
                    help="random seed of the analysis (relation samples) and, unless "
                         "--campaign-seed is given, of the campaign (default 11)")
    ap.add_argument("--campaign-seed", type=int, metavar="N",
                    help="random seed of the campaign alone: other inputs and fault "
                         "executions with the very same probes (an independent test set "
                         "for Stage 4's --validate; default: --seed)")
    a = ap.parse_args(argv)

    def progress(done, total):
        print(f"  campaign: {done}/{total} inputs", file=sys.stderr)

    try:
        r = analyse(a.stage2_json, a.domain, a.entry, not a.no_campaign, a.inputs, a.seed,
                    progress,
                    [x.strip() for x in a.fault_models.split(",") if x.strip()]
                    if a.fault_models else None,
                    tuple(x.strip() for x in (a.fault_regs or "").split(",") if x.strip()),
                    a.max_steps, a.samples, a.timeout, a.tool_dir, a.probe_mode,
                    a.campaign_seed)
    except Stage3Error as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    print_report(r)
    if a.json:
        to_json(a.json, r)
        print(f"\nwrote {a.json}")
    return 0 if r.ok else 1


if __name__ == "__main__":
    sys.exit(main())
