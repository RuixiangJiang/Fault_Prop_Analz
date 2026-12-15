"""Step 3 - complete benign flag set of every monitor point.

For every execution of a monitor point that step 2 recorded (monitor m, n-th
execution on a path, NZCV term e, path condition P), the solver is asked for an NZCV
value outside the set found so far:

        domain  and  P  and  e not in B_m        sat   -> the model's value of e joins B_m
                                                  unsat -> no valid input gives any other
                                                           value at this execution

The loop ends with unsat for every execution, so B_m holds every value m can show in
a fault-free run with a valid input (complete), and each value has a satisfying
input (exact: no value is in B_m without one). Each such input is kept as a witness
and replayed concretely in step 4. Where the NZCV term depends on an unknown value
(the result of an external call, a load outside the domain's objects), the set is
still complete but a value may have no real run; such monitors are marked inexact
and their witnesses are not replayed.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

import z3
import z3.z3util

from .step1_load import Domain, Stage3Error
from .step2_symexec import SymResult

FLAG_ORDER = "NZCV"


def nzcv_text(v: int) -> str:
    """4-bit N:Z:C:V value as letters, upper case = set: 'nZCv'."""
    return "".join(c if v >> (3 - i) & 1 else c.lower() for i, c in enumerate(FLAG_ORDER))


@dataclass
class Benign:
    sets: dict[int, set[int]]                       # monitor -> NZCV values
    witnesses: dict[tuple[int, int], dict]          # (monitor, value) -> concrete input
    executions: dict[int, int]                      # monitor -> executions over all paths
    never: list[int]                                # monitors that never execute
    queries: int = 0
    seconds: float = 0.0
    per_flag: dict[int, dict[str, set[int]]] = field(default_factory=dict)
    inexact: set[int] = field(default_factory=set)  # monitors whose NZCV depends on an
                                                    # unknown value (external call, load
                                                    # outside the objects): complete, but a
                                                    # value may have no real run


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


def benign_sets(dom: Domain, res: SymResult, monitors: list[int]) -> Benign:
    t0 = time.time()
    s = z3.Solver()
    s.add(*dom.constraints)
    sets: dict[int, set[int]] = {m: set() for m in monitors}
    wit: dict[tuple[int, int], dict] = {}
    execs: dict[int, int] = {m: 0 for m in monitors}
    q = 0
    inexact: set[int] = set()
    for occ in res.occurrences:
        execs[occ.addr] += 1
        if occ.addr not in inexact and any(
                str(v).startswith("unknown") for v in z3.z3util.get_vars(occ.nzcv)):
            inexact.add(occ.addr)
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
                wit[(occ.addr, v)] = model_input(m, dom)
                s.pop()
                continue
            s.pop()
            if r == z3.unsat:
                break
            raise Stage3Error(f"solver gave '{r}' for monitor {occ.addr:#x}: the benign set "
                              "cannot be guaranteed complete")
    per_flag = {m: {f: {(v >> (3 - i)) & 1 for v in B} for i, f in enumerate(FLAG_ORDER)}
                for m, B in sets.items()}
    never = [m for m in monitors if execs[m] == 0]
    return Benign(sets, wit, execs, never, q, time.time() - t0, per_flag, inexact)
