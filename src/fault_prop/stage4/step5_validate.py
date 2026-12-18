"""Validation: the rule on runs it was not chosen on.

Independent (--validate): another Stage 3 run of the very same analysis (same probes,
program, domain, entry and fault configuration) with another campaign seed and
another file (checked: step1_load.check_independent). Inputs the training campaign
drew too (same fingerprint: the same values) are found and their runs left out, so the
test set is disjoint from the training set; their number is reported. The rule chosen
on the first is applied to every remaining run of the second, per campaign of the same
name.

Otherwise 2-fold cross-validation by input: the distinct inputs (fingerprints) are
split in two halves at random (seeded), so equal inputs fall in the same half; the
whole choice (probes and rule, same class and options) is made on the runs of one half
and applied to the runs of the other, both ways; each run is tested once. It estimates
how the procedure does on new inputs; the rule reported is the one chosen on all runs.

TP on the validation runs. The optimum keeps the TP on the runs it was chosen on; on
other runs it may lose some (a faulty run whose pattern the training runs only showed
with a right output). Per class and campaign: the validation baseline = what every
probe together (Stage 3) detects there, the need = ceil((1 - delta) x baseline), the
loss = baseline - TP; `tp_preserved` = every campaign meets its need.
"""
from __future__ import annotations

import math
from fractions import Fraction

import numpy as np

from .step1_load import Data, Stage4Error, check_independent, rates
from .step3_select import problem, solve
from .step4_rule import rule_of


def _sum(a: list[dict], b: list[dict]) -> list[dict]:
    return [{k: x[k] + y[k] for k in x} for x, y in zip(a, b)]


def _or_all(d: Data) -> list[dict]:
    return d.counts(np.array([bool(p) for p in d.pats]))


def tp_check(counts: list[dict | None], base: list[dict | None], delta: Fraction) -> dict:
    """Need, loss and whether every campaign keeps its TP on the validation runs."""
    need, loss = [], []
    for c, b in zip(counts, base):
        if c is None:
            need.append(None)
            loss.append(None)
            continue
        need.append(math.ceil((1 - delta) * b["tp"]))
        loss.append(b["tp"] - c["tp"])
    ok = all(c is None or c["tp"] >= n for c, n in zip(counts, need))
    return {"need": need, "loss": loss, "preserved": ok}


def independent(rules: dict, train: Data, test: Data, delta: Fraction) -> dict:
    """Counts per class (and for every probe together) on the test runs whose input the
    training campaign did not draw."""
    check_independent(train, test)
    names = [c.name for c in train.campaigns]
    tnames = [c.name for c in test.campaigns]
    missing = [n for n in tnames if n not in names]
    if missing:
        raise Stage4Error(f"{test.path}: campaigns {missing} not in {train.path}")
    seen = {c.name: set(c.fingerprints) for c in train.campaigns}
    fp_of_run = np.array([test.fps[i] for i in test.fp.tolist()], dtype=object)
    camp_name = np.array([tnames[i] for i in test.camp.tolist()], dtype=object)
    shared = np.array([f in seen[n] for f, n in zip(fp_of_run, camp_name)], bool)
    overlap = {}
    for c in test.campaigns:
        mine = set(c.fingerprints)
        overlap[c.name] = {"inputs": len(mine), "also_in_training": len(mine & seen[c.name]),
                           "runs_left_out": int((shared & (camp_name == c.name)).sum())}
    kept = test.subset(~shared)
    if not len(kept.run_pat):
        raise Stage4Error(f"{test.path}: every input of the test campaign is in {train.path}")
    order = [tnames.index(n) if n in tnames else None for n in names]

    def per_campaign(counts):
        return [counts[j] if j is not None else None for j in order]
    base = per_campaign(_or_all(kept))
    out = {"kind": "independent", "path": test.path, "sha256": test.sha256,
           "campaign_seed": test.settings.get("seed"), "runs": int(len(kept.run_pat)),
           "overlap": overlap,
           "not_validated": [n for n, j in zip(names, order) if j is None],
           "all_probes_or": [rates(c) if c else None for c in base],
           "classes": {}, "tp": {}}
    for cls, rule in rules.items():
        counts = per_campaign(kept.counts(rule.decisions(kept)))
        out["classes"][cls] = [rates(c) if c else None for c in counts]
        out["tp"][cls] = tp_check(counts, base, delta)
    return out


def cross_validate(data: Data, classes, delta: Fraction, eps: Fraction, cost: dict,
                   static: dict, scale: int, seed: int, time_limit: float) -> dict:
    ids = np.unique(data.fp)
    rng = np.random.default_rng(seed)
    half = set(rng.permutation(ids)[: len(ids) // 2].tolist())
    fold = np.array([f in half for f in data.fp.tolist()], bool)
    M = len(data.campaigns)
    zero = [{"tp": 0, "fn": 0, "fp": 0, "tn": 0} for _ in range(M)]
    acc = {cls: list(zero) for cls in classes}
    acc_or = list(zero)
    proved = True
    for train_mask in (fold, ~fold):
        tr, te = data.subset(train_mask), data.subset(~train_mask)
        if not len(tr.run_pat) or not len(te.run_pat):
            raise Stage4Error("too few inputs for 2-fold cross-validation (give --validate)")
        pb = problem(tr, cost, static, scale)
        acc_or = _sum(acc_or, _or_all(te))
        for cls in classes:
            ch = solve(pb, cls, delta, eps, time_limit)
            proved &= ch.proved
            acc[cls] = _sum(acc[cls], te.counts(rule_of(ch, pb, tr).decisions(te)))
    return {"kind": "2-fold cross-validation by input", "seed": seed,
            "inputs": [len(half), len(ids) - len(half)],
            "all_probes_or": [rates(c) for c in acc_or],
            "classes": {cls: [rates(c) for c in acc[cls]] for cls in classes},
            "tp": {cls: tp_check(acc[cls], acc_or, delta) for cls in classes},
            "proved": proved, "not_validated": []}
