"""Validation: the rule on runs it was not chosen on.

Independent (--validate): another Stage 3 run with the same probes (another
--campaign-seed: other inputs, other fault executions); the rule chosen on the first
is applied to every reached run of the second, per campaign of the same name.

Otherwise 2-fold cross-validation by input: the inputs (t) are split in two halves at
random (seeded); the whole choice (probes and rule, same class and options) is made on
the runs of one half and applied to the runs of the other, both ways; each run is
tested once. It estimates how the procedure does on new inputs; the rule reported is
the one chosen on all runs.
"""
from __future__ import annotations

from fractions import Fraction

import numpy as np

from .step1_load import Data, Stage4Error, rates
from .step3_select import problem, solve
from .step4_rule import rule_of


def _sum(a: list[dict], b: list[dict]) -> list[dict]:
    return [{k: x[k] + y[k] for k in x} for x, y in zip(a, b)]


def independent(rules: dict, train: Data, test: Data) -> dict:
    """Counts per class (and for every probe together) on the test data."""
    names = [c.name for c in train.campaigns]
    tnames = [c.name for c in test.campaigns]
    missing = [n for n in tnames if n not in names]
    if missing:
        raise Stage4Error(f"{test.path}: campaigns {missing} not in {train.path}")
    order = [tnames.index(n) if n in tnames else None for n in names]

    def per_campaign(counts):
        return [rates(counts[j]) if j is not None else None for j in order]
    out = {"kind": "independent", "path": test.path, "sha256": test.sha256,
           "runs": int(len(test.run_pat)),
           "not_validated": [n for n, j in zip(names, order) if j is None], "classes": {}}
    out["all_probes_or"] = per_campaign(test.counts(np.array([bool(p) for p in test.pats])))
    for cls, rule in rules.items():
        out["classes"][cls] = per_campaign(test.counts(rule.decisions(test)))
    return out


def cross_validate(data: Data, classes, delta: Fraction, eps: Fraction, cost: dict,
                   static: dict, seed: int, time_limit: float) -> dict:
    ts = np.unique(data.t)
    rng = np.random.default_rng(seed)
    half = set(rng.permutation(ts)[: len(ts) // 2].tolist())
    fold = np.array([t in half for t in data.t.tolist()], bool)
    M = len(data.campaigns)
    zero = [{"tp": 0, "fn": 0, "fp": 0, "tn": 0} for _ in range(M)]
    acc = {cls: list(zero) for cls in classes}
    acc_or = list(zero)
    proved = True
    for train_mask in (fold, ~fold):
        tr, te = data.subset(train_mask), data.subset(~train_mask)
        if not len(tr.run_pat) or not len(te.run_pat):
            raise Stage4Error("too few inputs for 2-fold cross-validation (give --validate)")
        pb = problem(tr, cost, static)
        acc_or = _sum(acc_or, te.counts(np.array([bool(p) for p in te.pats])))
        for cls in classes:
            ch = solve(pb, cls, delta, eps, time_limit)
            proved &= ch.proved
            acc[cls] = _sum(acc[cls], te.counts(rule_of(ch, pb, tr).decisions(te)))
    return {"kind": "2-fold cross-validation by input", "seed": seed,
            "inputs": [len(half), len(ts) - len(half)],
            "all_probes_or": [rates(c) for c in acc_or],
            "classes": {cls: [rates(c) for c in acc[cls]] for cls in classes},
            "proved": proved, "not_validated": []}
