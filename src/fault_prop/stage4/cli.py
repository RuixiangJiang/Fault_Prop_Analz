"""Stage 4 driver: Stage 3's candidate probes and detection matrix -> the probes to
insert and the detection rule over them: the TP of every fault model kept (all of
Stage 3's, or all but a fraction delta), then the lowest mean FPR, then the lowest
overhead, then the fewest probes (exact, MILP), validated on runs it was not chosen on.

Example
  python -m fault_prop.stage3 s2.json --domain examples/poly_tomsg/domain.json \\
      --fault-models skip,reg-writeback --json s3.json
  python -m fault_prop.stage3 s2.json --domain examples/poly_tomsg/domain.json \\
      --fault-models skip,reg-writeback --campaign-seed 12 --json s3_test.json
  python -m fault_prop.stage4 s3.json --validate s3_test.json --json s4.json
"""
from __future__ import annotations

import argparse
import sys
from fractions import Fraction

from .step1_load import Stage4Error, load
from .step2_cost import COST_MODES, costs
from .step3_select import CLASSES, MODES, problem, solve
from .step4_rule import rule_of
from .step5_validate import cross_validate, independent
from .step6_report import Stage4Result, print_report, to_json


def analyse(path: str, rule: str = "arbitrary", delta: Fraction | None = None,
            mode: str | None = "strict", eps: Fraction = Fraction(0),
            validate: str | None = None, cv_seed: int = 0,
            time_limit: float = 600.0, cost: str = "average") -> Stage4Result:
    if rule not in CLASSES:
        raise Stage4Error(f"--rule {rule}: one of {', '.join(CLASSES)}")
    if cost not in COST_MODES:
        raise Stage4Error(f"--cost {cost}: one of {', '.join(COST_MODES)}")
    if delta is None:
        if mode not in MODES:
            raise Stage4Error(f"--mode {mode}: one of {', '.join(MODES)}")
        delta = Fraction(MODES[mode])
    else:
        mode = next((k for k, v in MODES.items() if Fraction(v) == delta), None)
    if not 0 <= delta < 1:
        raise Stage4Error(f"delta {delta}: in [0, 1)")
    if not 0 <= eps <= 1:
        raise Stage4Error(f"eps {eps}: in [0, 1]")
    data = load(path)
    pc, runs = costs(data)
    scale = runs if cost == "average" else 1
    dyn = {i: c.scaled(cost) for i, c in pc.items()}
    static = {i: c.static_bytes for i, c in pc.items()}
    pb = problem(data, dyn, static, scale)
    choices, rules = {}, {}
    for cls in CLASSES:
        choices[cls] = solve(pb, cls, delta, eps, time_limit)
        rules[cls] = rule_of(choices[cls], pb, data)
    if validate:
        val = independent(rules, data, load(validate), delta)
    else:
        val = cross_validate(data, CLASSES, delta, eps, dyn, static, scale, cv_seed,
                             time_limit)
    return Stage4Result(data, pb, pc, cost, rule, delta, mode, eps, choices, rules, val,
                        time_limit)


def _fraction(s: str) -> Fraction:
    try:
        v = Fraction(s)
    except (ValueError, ZeroDivisionError):
        raise argparse.ArgumentTypeError("a number such as 0.001 or 1/1000")
    if v < 0:
        raise argparse.ArgumentTypeError("not negative")
    return v


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m fault_prop.stage4", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("stage3_json", help="Stage-3 JSON with its campaign (--probe-mode "
                                        "combined, the default, gives the most candidates)")
    ap.add_argument("--rule", choices=CLASSES, default="arbitrary",
                    help="rule class of the selection (all three are computed and reported): "
                         "arbitrary (default: a whitelist of benign patterns of the chosen "
                         "probes), monotone (an extra violated probe never turns an alarm "
                         "off), or (any chosen probe alarms)")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--mode", choices=tuple(MODES), default="strict",
                   help="TP kept per fault model: strict (all of Stage 3's, default), "
                        "balanced (all but 0.1%%), relaxed (1%%), exploratory (5%%)")
    g.add_argument("--delta", type=_fraction, metavar="X",
                   help="fraction of each fault model's TP that may be lost (instead of --mode)")
    ap.add_argument("--eps", type=_fraction, default=Fraction(0), metavar="X",
                    help="mean FPR allowed above its optimum to lower the overhead (absolute: "
                         "0.001 = 0.1 percentage points; default 0)")
    ap.add_argument("--cost", choices=COST_MODES, default="average",
                    help="dynamic cost minimised: average (default: instructions per call, "
                         "each point's passes averaged over the fault-free runs of the "
                         "campaign) or worst (the most passes of any path: the worst call)")
    ap.add_argument("--validate", metavar="S3.json",
                    help="independent test set: the same Stage 3 analysis with another "
                         "--campaign-seed (checked: another file and seed, the same probes, "
                         "program, domain and faults; inputs both campaigns drew are left "
                         "out); default: 2-fold cross-validation by input")
    ap.add_argument("--cv-seed", type=int, default=0, metavar="N",
                    help="seed of the cross-validation split (default 0)")
    ap.add_argument("--time-limit", type=float, default=600.0, metavar="S",
                    help="seconds per solver call (default 600); a stage that hits it is "
                         "reported as not proved optimal")
    ap.add_argument("--json", metavar="PATH", help="write the result")
    a = ap.parse_args(argv)
    try:
        r = analyse(a.stage3_json, a.rule, a.delta, a.mode, a.eps, a.validate, a.cv_seed,
                    a.time_limit, a.cost)
    except Stage4Error as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    print_report(r)
    if a.json:
        to_json(a.json, r)
        print(f"\nwrote {a.json}")
    return 0 if r.optimization_proved else 1


if __name__ == "__main__":
    sys.exit(main())
