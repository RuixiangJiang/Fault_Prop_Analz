"""The campaign's plan - which inputs, which executions, how many runs - and its
coverage: pure functions on the domain and the symbolic result, without Unicorn
(the concrete runs are step 6's), so they can be used and tested without it.

    sweep_plan / sweep_coverage   (execution, value) pairs of a swept element
    pick_execution / random_coverage   the execution a random input faults
    check_size / campaign_size    the size limits (MAX_INPUTS, MAX_RUNS)
    swept_elements                the element each execution of the site reads
"""
from __future__ import annotations

import math
import random
import re

import z3.z3util

from ..stage1.step2_lift import Lifted
from .faults import fault_values
from .step1_load import COVER_MAX, MAX_INPUTS, MAX_RUNS, Domain, Stage3Error
from .step2_symexec import SymResult

_ELEM = re.compile(r"^(\w+)\[(\d+)\]$")
def input_fingerprint(dom: Domain, inp: dict, img: dict[int, bytes]) -> str:
    """16 hex digits identifying an input by its values: the registers (a register
    holding an object's address by the object's name, so where the objects lie does not
    count), the elements of every object, the bytes of the other objects (not the
    stack), object bytes set by a fault model, and the flags. Two inputs with the same
    fingerprint give the function the same values (Stage 4: overlap of two campaigns)."""
    import hashlib
    import json
    regs = {}
    for r in [f"r{i}" for i in range(13)]:
        spec = dom.registers.get(r)
        regs[r] = f"&{spec}" if isinstance(spec, str) else inp["regs"][r] & 0xFFFFFFFF
    objs = {}
    for name, o in sorted(dom.objects.items()):
        if name == "stack":
            continue
        if o.elem_type:
            objs[name] = list(inp["elems"][name])
        else:
            objs[name] = img[inp["bases"][name]].hex()
    extra = {o: sorted(raw.items()) for o, raw in sorted(inp.get("bytes", {}).items())}
    key = json.dumps([regs, objs, extra, inp["nzcv"] if dom.flags is None else None],
                     sort_keys=True)
    return hashlib.sha256(key.encode()).hexdigest()[:16]


def check_size(n: int, runs_per_input: int, what: str) -> None:
    """One limit for every way the size is given (--inputs all, a number, the default):
    at most MAX_INPUTS inputs and MAX_RUNS faulty runs."""
    if n > MAX_INPUTS:
        raise Stage3Error(f"{what}: {n} inputs (at most {MAX_INPUTS}); lower --inputs")
    if n * runs_per_input > MAX_RUNS:
        raise Stage3Error(f"{what}: {n} inputs x {runs_per_input} fault values = "
                          f"{n * runs_per_input} faulty runs (at most {MAX_RUNS}, each kept "
                          "for the detection matrix); lower --inputs or use fewer fault models")


def sweep_plan(values: list[int], total: int, K: int, n: int, rng: random.Random
               ) -> list[tuple[int, int]]:
    """n distinct (execution, value) pairs. values: the values to use (all of the range
    when n >= total, else a sample of min(n, total)); total: the range's size. n >= K
    * total: the full grid. Otherwise the m x K grid of (value index, execution) is
    split into g = gcd(m, K) disjoint diagonals of L = lcm(m, K) pairs each, diagonal
    d = {(j mod m, (j + d) mod K) : 0 <= j < L}, and input t takes pair t mod L of
    diagonal t div L. Consecutive inputs walk through the values and the executions
    in step, so every value is used floor or ceil n / m times and every execution
    floor or ceil n / K times (all of them once n >= K, also with fewer values than
    executions), and no pair repeats. The values, the executions and the order of the
    diagonals are relabelled at random, so no value is tied to an execution."""
    if n >= K * total:
        return [(k, v) for v in values for k in range(K)]
    vals = list(values)
    rng.shuffle(vals)
    m = len(vals)
    ks = list(range(K))
    rng.shuffle(ks)
    g = math.gcd(m, K)
    L = m * K // g
    diags = list(range(g))
    rng.shuffle(diags)
    out: list[tuple[int, int]] = []
    for t in range(n):                                # n < m K = g L, so t // L < g
        d, j = divmod(t, L)
        out.append((ks[(j + diags[d]) % K], vals[j % m]))
    return out


def _inputs_count(dom: Domain, sym: SymResult, site: int, inputs) -> tuple[int, list | None, int | None]:
    """(inputs n, swept elements or None, executions K) of the campaign at site."""
    sweep = swept_elements(dom, sym, site)
    K = len(sym.watched.get(site, [])) if sym.paths == 1 else None
    if sweep:
        total = dom.objects[sweep[0][0]].n_values
        n = total * K if inputs == "all" else min(total * K, COVER_MAX if inputs is None
                                                  else inputs)
        return n, sweep, K
    if inputs == "all":
        raise Stage3Error(f"--inputs all: the executions of {site:#x} do not each read one "
                          "input element, so there is no grid to sweep (give a number)")
    return inputs or 1000, None, K


def campaign_size(dom: Domain, sym: SymResult, lifted: list[Lifted], fault: dict,
                  models: list[str], inputs=None, regs: tuple[str, ...] = ()) -> tuple[int, int]:
    """(inputs, fault values per input) of the campaign at one fault site: its faulty
    runs are the product. For the total over all sites before any campaign runs."""
    L_site = next(L for L in lifted if L.insn.addr == fault["addr"])
    regs = tuple(regs) or tuple(fault.get("seed_regs", ()))
    per = sum(len(fault_values(L_site, m, regs)[1]) for m in models)
    return _inputs_count(dom, sym, fault["addr"], inputs)[0], per


def pick_execution(available: int, counts: dict[int, int], rng: random.Random) -> int:
    """For a random input whose run executes the site `available` times: the execution
    to fault, the one faulted least often so far among 0 .. available-1 (ties broken
    at random). With a fixed count this is a random round-robin (32 executions, 8
    inputs: 8 different executions, not 0-7); with a count that varies, an execution
    only some inputs reach is taken whenever such an input comes and it is behind."""
    least = min(counts.get(k, 0) for k in range(available))
    return rng.choice([k for k in range(available) if counts.get(k, 0) == least])


def random_coverage(counts: dict[int, int], observed: int) -> dict:
    """Coverage of a random campaign: executions observed (the most any input's run
    had), executions faulted, and the inputs per execution over all observed ones
    (an execution never faulted counts 0)."""
    per = [counts.get(k, 0) for k in range(observed)]
    return {"mode": "random", "executions_observed": observed,
            "executions_covered": sum(1 for c in per if c),
            "per_execution_min": min(per, default=0), "per_execution_max": max(per, default=0)}


def sweep_coverage(plan: list[tuple[int, int]], total: int, K: int) -> dict:
    per = [0] * K
    for k, _ in plan:
        per[k] += 1
    return {"mode": "full" if len(plan) >= K * total else "sampled", "executions": K,
            "executions_covered": sum(1 for c in per if c), "per_execution_min": min(per),
            "per_execution_max": max(per), "values": total,
            "values_covered": len({v for _, v in plan}), "pairs": K * total,
            "pairs_covered": len(set(plan))}


def swept_elements(dom: Domain, sym: SymResult, site: int) -> list[tuple[str, int]] | None:
    """(object, index) of the one element each execution of site reads, or None."""
    if sym.paths != 1 or site not in sym.watched or not sym.watched[site]:
        return None
    out = []
    for regs in sym.watched[site]:
        vs = set()
        for t in regs.values():
            vs |= {str(v) for v in z3.z3util.get_vars(t)}
        es = [m for m in (_ELEM.match(v) for v in vs) if m and m.group(1) in dom.elems]
        others = [v for v in vs if not _ELEM.match(v)]
        if len(es) != 1 or others:
            return None
        out.append((es[0].group(1), int(es[0].group(2))))
    objs = {o for o, _ in out}
    return out if len(objs) == 1 else None
