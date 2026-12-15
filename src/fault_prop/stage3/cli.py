"""Stage 3 driver: Stage-2 result + input domain -> complete benign flag sets of every
monitor point, their checks, and a fault campaign (the detection matrix for Stage 4).

Example
  python -m fault_prop.stage1 examples/poly_tomsg/poly_tomsg_O3.dis --fault 0x32 --noalias --json s1.json
  python -m fault_prop.stage2 s1.json --json s2.json
  python -m fault_prop.stage3 s2.json --domain examples/poly_tomsg/domain.json --json s3.json
"""
from __future__ import annotations

import argparse
import sys

from ..stage1.step2_lift import lift
from .step1_load import Stage3Error, load_domain, load_stage2
from .step2_symexec import SymExec
from .step3_benign import benign_sets
from .step6_report import Stage3Result, print_report, to_json


def analyse(s2_path: str, domain_path, entry: int | None = None, check: bool = True,
            random_runs: int = 200, campaign: bool = True, inputs: int | None = None,
            seed: int = 11, progress=None, models: list[str] | None = None,
            fault_regs: tuple[str, ...] = (), max_steps: int = 200000) -> Stage3Result:
    s2 = load_stage2(s2_path)
    lifted = lift(s2.patched)
    code = (min(i.addr for i in s2.patched), max(i.end for i in s2.patched))
    dom = load_domain(domain_path, code)
    entry = s2.entry_points[0] if entry is None else entry
    notes = []
    if entry not in {i.addr for i in s2.patched}:
        raise Stage3Error(f"--entry {entry:#x} is not an instruction address")
    others = [a for a in s2.entry_points if a != entry]
    if others:
        notes.append("the program has other entry points (" + ", ".join(f"{a:#x}" for a in others)
                     + "); Stage 3 analyses the function at " + f"{entry:#x} with this domain")
    monitors = [m["addr"] for m in s2.monitors]
    sites = {f["addr"] for f in s2.faults} if campaign else set()
    if campaign:                                  # refuse unsupported models up front
        from .step5_campaign import check_model, default_models, fault_values
        by_addr = {L.insn.addr: L for L in lifted}
        for f in s2.faults:
            for mod in models or default_models(f):
                check_model(mod)
                fault_values(by_addr[f["addr"]], mod,
                             tuple(fault_regs) or tuple(f.get("seed_regs", ())))
    sx = SymExec(lifted, dom, set(monitors), watch=sites)                   # step 2
    sym = sx.run(entry)
    ben = benign_sets(dom, sym, monitors)                                   # step 3
    if ben.never:
        notes.append("monitor points that never execute from this entry (empty set): "
                     + ", ".join(f"{a:#x}" for a in ben.never))
    checks = None
    camps = []
    if check or campaign:
        try:
            from .step4_concrete import CheckResult, Machine, replay_witnesses, sweep
            from .step5_campaign import campaign as run_campaign
        except ImportError as e:
            raise Stage3Error(f"the checks and the campaign need unicorn (pip install unicorn): {e}")
        m = Machine(s2.patched, dom, monitors, max_steps=max_steps)
        if check:                                                           # step 4
            checks = CheckResult()
            replay_witnesses(m, ben, entry, checks)
            sweep(m, ben, entry, checks, cover=True, random_runs=random_runs)
        for f in (s2.faults if campaign else []):                            # step 5
            camps += run_campaign(m, dom, ben, sym, lifted, f, entry,
                                  models or default_models(f), inputs, seed,
                                  tuple(fault_regs), progress)
    return Stage3Result(s2, dom, domain_path if isinstance(domain_path, str) else "(inline)",
                        entry, sym, ben, checks, camps, notes)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m fault_prop.stage3", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("stage2_json", help="Stage-2 JSON (python -m fault_prop.stage2 ... --json)")
    ap.add_argument("--domain", required=True, metavar="FILE",
                    help="valid inputs of the function (JSON; see the Stage 3 README)")
    ap.add_argument("--entry", type=lambda s: int(s, 16), metavar="ADDR",
                    help="function entry (hex; default: the first entry point of Stage 2)")
    ap.add_argument("--json", metavar="PATH", help="write the result for Stage 4")
    ap.add_argument("--no-check", action="store_true",
                    help="skip the Unicorn checks (witness replay, benign sweep)")
    ap.add_argument("--random-runs", type=int, default=200,
                    help="random benign runs after the cover sweep (default 200)")
    ap.add_argument("--no-campaign", action="store_true", help="skip the fault campaign")
    ap.add_argument("--inputs", type=int, metavar="N",
                    help="campaign inputs (default: the whole range of the swept element, "
                         "or 1000 random inputs)")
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
    ap.add_argument("--seed", type=int, default=11)
    a = ap.parse_args(argv)

    def progress(done, total):
        print(f"  campaign: {done}/{total} inputs", file=sys.stderr)

    try:
        r = analyse(a.stage2_json, a.domain, a.entry, not a.no_check, a.random_runs,
                    not a.no_campaign, a.inputs, a.seed, progress,
                    [x.strip() for x in a.fault_models.split(",") if x.strip()]
                    if a.fault_models else None,
                    tuple(x.strip() for x in (a.fault_regs or "").split(",") if x.strip()),
                    a.max_steps)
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
