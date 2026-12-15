"""Step 3 - benign flag set of every monitor point: complete, and exact where it can
be shown.

For every execution of a monitor point that step 2 recorded (monitor m, NZCV term e,
path condition P), the solver is asked for an NZCV value outside the set found so far:

        domain  and  P  and  e not in B_m        sat   -> the model's value of e joins B_m
                                                  unsat -> no valid input gives any other
                                                           value at this execution
                                                  unknown -> Stage 3 stops

The loop ends with unsat for every execution, so B_m holds every value m can show in
a fault-free run with a valid input: B_m is **complete**.

A value is **confirmed** when a valid input makes m show it whatever the unknown
values are (an external call's results, a load outside the domain's objects): the
unknowns u occur neither in P nor in e, or the solver finds an input with

        domain  and  forall u: (P and e = v)

Otherwise the value is unconfirmed: the call may never return what it takes (r1 = 0
always, so `cmp r1, #0` never shows z), and the value may be unreachable. B_m is
**exact** when every value is confirmed: no value in it lacks a run. The detection
uses the complete set either way (an unreachable value in B_m can hide a fault but
never raises a false alarm).

To confirm as many values as possible without the quantifier, the executions that
do not depend on unknowns are enumerated first. Each confirmed value keeps its
model as a witness input; step 4 replays it concretely.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

import z3

from .step1_load import Domain, Stage3Error
from .step2_symexec import Occurrence, SymResult

FLAG_ORDER = "NZCV"
FORALL_TIMEOUT_MS = 20000


def nzcv_text(v: int) -> str:
    """4-bit N:Z:C:V value as letters, upper case = set: 'nZCv'."""
    return "".join(c if v >> (3 - i) & 1 else c.lower() for i, c in enumerate(FLAG_ORDER))


@dataclass
class Benign:
    sets: dict[int, set[int]]                       # monitor -> NZCV values (complete)
    confirmed: dict[int, set[int]]                  # monitor -> values with a witness that
                                                    # holds for every unknown value
    witnesses: dict[tuple[int, int], dict]          # (monitor, confirmed value) -> input
    executions: dict[int, int]                      # monitor -> executions over all paths
    never: list[int]                                # monitors that never execute
    queries: int = 0
    seconds: float = 0.0
    per_flag: dict[int, dict[str, set[int]]] = field(default_factory=dict)
    depends: dict[int, list[str]] = field(default_factory=dict)  # monitor -> unknowns its
                                                    # NZCV or path depends on (names)
    notes: list[str] = field(default_factory=list)

    def exact(self, m: int) -> bool:
        return self.sets[m] == self.confirmed[m]

    def unconfirmed(self, m: int) -> set[int]:
        return self.sets[m] - self.confirmed[m]


def model_input(m: z3.ModelRef, dom: Domain) -> dict:
    """Concrete input (as Domain.sample gives it) from a solver model."""
    ev = lambda t: m.eval(t, model_completion=True).as_long()  # noqa: E731
    bases = {o: ev(b) for o, b in dom.bases.items()}
    elems = {}
    for o, es in dom.elems.items():
        w = dom.objects[o].width
        vals = [ev(e) for e in es]
        elems[o] = [v - (1 << 8 * w) if v >> (8 * w - 1) and dom.objects[o].elem_range[0] < 0
                    else v for v in vals]
    regs = {r: ev(dom.reg_init(r, 32)) for r in [f"r{i}" for i in range(13)] + ["sp", "lr"]}
    nzcv = sum(ev(dom.reg_init(f, 8)) << (3 - i) for i, f in enumerate(("NG", "ZR", "CY", "OV")))
    raw = {}
    for (o, off), t in dom._bytes.items():
        raw.setdefault(o, {})[off] = ev(t)
    return {"bases": bases, "elems": elems, "regs": regs, "nzcv": nzcv, "bytes": raw}


class _Unknowns:
    """Unknown values (step 2's fresh variables, named unknown...) a term depends on.
    Walks the term as a DAG, memoised per node, so shared subterms cost once."""

    def __init__(self, any_unknown: bool = True):
        self.any = any_unknown
        self.memo: dict[int, frozenset] = {}

    def of(self, t) -> frozenset:
        if not self.any:
            return frozenset()
        memo = self.memo
        stack = [t]
        while stack:
            n = stack[-1]
            k = n.get_id()
            if k in memo:
                stack.pop()
                continue
            kids = n.children()
            todo = [c for c in kids if c.get_id() not in memo]
            if todo:
                stack.extend(todo)
                continue
            stack.pop()
            if not kids:
                memo[k] = (frozenset([n]) if z3.is_const(n) and n.decl().kind() ==
                           z3.Z3_OP_UNINTERPRETED and str(n).startswith("unknown")
                           else frozenset())
            else:
                r = frozenset()
                for c in kids:
                    r |= memo[c.get_id()]
                memo[k] = r
        return memo[t.get_id()]

    def occurrence(self, occ: Occurrence) -> frozenset:
        u = self.of(occ.nzcv)
        for c in occ.path:
            u |= self.of(c)
        return u


def benign_sets(dom: Domain, res: SymResult, monitors: list[int]) -> Benign:
    t0 = time.time()
    s = z3.Solver()
    s.add(*dom.constraints)
    sets: dict[int, set[int]] = {m: set() for m in monitors}
    conf: dict[int, set[int]] = {m: set() for m in monitors}
    wit: dict[tuple[int, int], dict] = {}
    execs: dict[int, int] = {m: 0 for m in monitors}
    unk = _Unknowns(res.fresh > 0)
    q = 0
    dep_occ: list[tuple[Occurrence, frozenset]] = []
    depends: dict[int, set[str]] = {}
    for occ in res.occurrences:
        execs[occ.addr] += 1
        u = unk.occurrence(occ)
        if u:
            dep_occ.append((occ, u))
            depends.setdefault(occ.addr, set()).update(str(v) for v in u)
    # pass 1: executions without unknowns, every value found is confirmed;
    # pass 2: the others, new values are confirmed below if possible
    first = [o for o in res.occurrences if not unk.occurrence(o)]
    for sure, occs in ((True, first), (False, [o for o, _ in dep_occ])):
        for occ in occs:
            B = sets[occ.addr]
            while True:
                s.push()
                s.add(*occ.path)
                if B:
                    s.add(z3.And([occ.nzcv != v for v in sorted(B)]))
                r = s.check()
                q += 1
                if r == z3.sat:
                    m = s.model()
                    v = m.eval(occ.nzcv, model_completion=True).as_long()
                    B.add(v)
                    if sure:
                        conf[occ.addr].add(v)
                        wit[(occ.addr, v)] = model_input(m, dom)
                    s.pop()
                    continue
                reason = s.reason_unknown() if r == z3.unknown else ""
                s.pop()
                if r == z3.unsat:
                    break
                raise Stage3Error(f"solver gave 'unknown' ({reason}) for monitor {occ.addr:#x}: "
                                  "the benign set cannot be guaranteed complete")
    # values found only at executions that depend on unknowns: forall the unknowns
    notes = []
    for m in monitors:
        for v in sorted(sets[m] - conf[m]):
            for occ, u in dep_occ:
                if occ.addr != m:
                    continue
                fs = z3.Solver()
                fs.set("timeout", FORALL_TIMEOUT_MS)
                fs.add(*dom.constraints)
                fs.add(z3.ForAll(sorted(u, key=str), z3.And(*occ.path, occ.nzcv == v)))
                r = fs.check()
                q += 1
                if r == z3.sat:
                    conf[m].add(v)
                    wit[(m, v)] = model_input(fs.model(), dom)
                    break
                if r == z3.unknown:
                    notes.append(f"{m:#x} {nzcv_text(v)}: confirmation unknown "
                                 f"({fs.reason_unknown()}); left unconfirmed")
    per_flag = {m: {f: {(v >> (3 - i)) & 1 for v in B} for i, f in enumerate(FLAG_ORDER)}
                for m, B in sets.items()}
    never = [m for m in monitors if execs[m] == 0]
    return Benign(sets, conf, wit, execs, never, q, time.time() - t0, per_flag,
                  {m: sorted(d) for m, d in depends.items()}, notes)
