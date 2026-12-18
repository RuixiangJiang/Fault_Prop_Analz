"""Validation: the rule on runs it was not chosen on.

Independent (--validate): another Stage 3 run of the very same analysis (same probes,
program, domain, entry and fault configuration) with another campaign seed and
another file (checked: step1_load.check_independent). One detector is chosen on the
runs of every training campaign together, so a test input is not new if any training
campaign drew it, whatever its site or model: test runs whose input (fingerprint: its
values) is among the inputs of all training campaigns are left out, and the test set is
disjoint from the whole training set. Reported per test campaign: its inputs, those
in the training set (any campaign) and in the same-named training campaign, the runs
left out; and in all. The rule is applied to every remaining run, per campaign of the
same name. A training campaign without remaining runs (not in the test file, or every
run left out) is not validated, and listed with the reason.

Otherwise 2-fold cross-validation by input: the distinct inputs (fingerprints) are
split in two halves at random (seeded), so equal inputs fall in the same half; the
whole choice (probes and rule, same class and options) is made on the runs of one half
and applied to the runs of the other, both ways; each run is tested once. It estimates
how the procedure does on new inputs; the rule reported is the one chosen on all runs.

TP on the validation runs. The optimum keeps the TP on the runs it was chosen on; on
other runs it may lose some (a faulty run whose pattern the training runs only showed
with a right output). Per class and campaign: the validation baseline = what every
probe together (Stage 3) detects there, the need = ceil((1 - delta) x baseline), the
loss = baseline - TP, and a status: `kept` (need met), `lost`, `not validated` (no
validation run) or `no TP to keep` (validation runs, but every probe together detects
none of them: the TP cannot be checked). `preserved` = false if some campaign lost TP,
else null (unknown) if some campaign is not validated or has no TP to keep, else true.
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


KEPT, LOST, NOT_VALIDATED, NO_TP = "kept", "lost", "not validated", "no TP to keep"


def tp_check(counts: list[dict | None], base: list[dict | None], delta: Fraction) -> dict:
    """Per campaign need, loss and status on the validation runs (counts None: no
    validation run); preserved: True, False, or None when not every campaign could be
    checked."""
    need, loss, status = [], [], []
    for c, b in zip(counts, base):
        if c is None:
            need.append(None)
            loss.append(None)
            status.append(NOT_VALIDATED)
            continue
        n = math.ceil((1 - delta) * b["tp"])
        need.append(n)
        loss.append(b["tp"] - c["tp"])
        status.append(NO_TP if b["tp"] == 0 else KEPT if c["tp"] >= n else LOST)
    if LOST in status:
        ok = False
    elif all(s == KEPT for s in status):
        ok = True
    else:
        ok = None
    return {"need": need, "loss": loss, "status": status, "preserved": ok}




def independent(rules: dict, train: Data, test: Data, delta: Fraction) -> dict:
    """Counts per class (and for every probe together) on the test runs whose input the
    training campaign did not draw."""
    check_independent(train, test)
    names = [c.name for c in train.campaigns]
    tnames = [c.name for c in test.campaigns]
    missing = [n for n in tnames if n not in names]
    if missing:
        raise Stage4Error(f"{test.path}: campaigns {missing} not in {train.path}")
    # one detector for every training campaign: an input of any of them is not new
    seen = {fp for c in train.campaigns for fp in c.fingerprints}
    same = {c.name: set(c.fingerprints) for c in train.campaigns}
    fp_of_run = [test.fps[i] for i in test.fp.tolist()]
    camp_name = np.array([tnames[i] for i in test.camp.tolist()], dtype=object)
    shared = np.array([f in seen for f in fp_of_run], bool)
    overlap = {}
    for c in test.campaigns:
        mine = set(c.fingerprints)
        overlap[c.name] = {"inputs": len(mine), "also_in_training": len(mine & seen),
                           "also_in_same_campaign": len(mine & same[c.name]),
                           "runs_left_out": int((shared & (camp_name == c.name)).sum())}
    every = {fp for c in test.campaigns for fp in c.fingerprints}
    total = {"inputs": len(every), "also_in_training": len(every & seen),
             "runs_left_out": int(shared.sum())}
    kept = test.subset(~shared)
    if not len(kept.run_pat):
        raise Stage4Error(f"{test.path}: every input of the test campaign is in {train.path}")
    order = [tnames.index(n) if n in tnames else None for n in names]
    runs = [int((kept.camp == j).sum()) if j is not None else 0 for j in order]
    reason = {}
    for n, j, k in zip(names, order, runs):
        if j is None:
            reason[n] = "not in the test file"
        elif not k:
            reason[n] = ("every input also in the training set" if overlap[n]["runs_left_out"]
                         else "no reached run")

    def per_campaign(counts):
        return [counts[j] if j is not None and k else None for j, k in zip(order, runs)]
    base = per_campaign(_or_all(kept))
    out = {"kind": "independent", "path": test.path, "sha256": test.sha256,
           "campaign_seed": test.settings.get("seed"), "runs": int(len(kept.run_pat)),
           "overlap": overlap, "overlap_total": total,
           "not_validated": [n for n in names if n in reason], "not_validated_why": reason,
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
    present = [int((data.camp == i).sum()) > 0 for i in range(M)]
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
    keep = lambda cs: [c if ok else None for c, ok in zip(cs, present)]   # noqa: E731
    names = [c.name for c in data.campaigns]
    return {"kind": "2-fold cross-validation by input", "seed": seed,
            "inputs": [len(half), len(ids) - len(half)],
            "all_probes_or": [rates(c) if c else None for c in keep(acc_or)],
            "classes": {cls: [rates(c) if c else None for c in keep(acc[cls])]
                        for cls in classes},
            "tp": {cls: tp_check(keep(acc[cls]), keep(acc_or), delta) for cls in classes},
            "proved": proved,
            "not_validated": [n for n, ok in zip(names, present) if not ok],
            "not_validated_why": {n: "no reached run" for n, ok in zip(names, present)
                                  if not ok}}
