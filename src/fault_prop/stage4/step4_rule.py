"""The detection rule of a choice, as the code would run it.

Every rule is a set W of benign patterns over the kept probes (sets of kept probes
that fired); the run's pattern projected onto the kept probes is s:

    or          alarm iff s is not empty                       (W = {{}})
    whitelist   alarm iff s is not in W        (arbitrary rule: W = the silent
                observed patterns, projected, and the empty one)
    subset      alarm iff s is a subset of no w in W   (monotone rule: W = the
                maximal silent observed patterns, projected)

So a pattern never observed alarms, unless (subset) it lies below a silent one; an
alarming observed pattern is never in W (whitelist) and never below a w (subset): the
MILP's constraints. An arbitrary or monotone choice whose W is {{}} is the OR rule (the
MILP's u = 0: no decision code).
Bit b of the status word is the b-th kept probe (in the order of their ids).
"""
from __future__ import annotations

from dataclasses import dataclass

import numpy as np

from .step1_load import Data, Stage4Error
from .step3_select import Choice, Problem


@dataclass
class Rule:
    form: str                        # or, whitelist, subset
    probes: list[int]                # kept probe ids, bit order
    benign: list[frozenset]          # W (sets of probe ids)

    def bits(self, s: frozenset) -> int:
        return sum(1 << b for b, i in enumerate(self.probes) if i in s)

    def alarm(self, pattern: frozenset) -> bool:
        s = pattern & set(self.probes)
        if not s:
            return False
        if self.form == "or":
            return True
        if self.form == "whitelist":
            return s not in self.benign
        return not any(s <= w for w in self.benign)

    def decisions(self, data: Data) -> np.ndarray:
        """Decision per pattern of data (index into data.pats)."""
        return np.array([self.alarm(p) for p in data.pats], bool)

    def benign_words(self) -> list[int]:
        """The status-word values of W other than 0 (the decision code tests them)."""
        return sorted(self.bits(w) for w in self.benign if w)


def rule_of(choice: Choice, pb: Problem, data: Data) -> Rule:
    probes = sorted(choice.probes)
    kept = set(probes)
    used_rows = np.nonzero(pb.row_of_pattern >= 0)[0]
    silent = {frozenset()}
    for pi in used_rows:
        if not choice.y[pb.row_of_pattern[pi]]:
            silent.add(data.pats[pi] & kept)
    if choice.cls == "or" or silent == {frozenset()}:
        rule = Rule("or", probes, [frozenset()])
    elif choice.cls == "arbitrary":
        rule = Rule("whitelist", probes, sorted(silent, key=lambda s: (len(s), sorted(s))))
    else:
        top = [s for s in silent if not any(s < t for t in silent)]
        rule = Rule("subset", probes, sorted(top, key=lambda s: (len(s), sorted(s))))
    if not choice.u and rule.form != "or":
        raise Stage4Error("internal: a choice without decision code is not an OR rule")
    # the rule must reproduce the MILP's decision on every observed pattern
    for pi in used_rows:
        want = bool(choice.y[pb.row_of_pattern[pi]])
        if rule.alarm(data.pats[pi]) != want:
            raise Stage4Error(f"internal: the {rule.form} rule decides pattern "
                              f"{sorted(data.pats[pi])} unlike the MILP")
    return rule
