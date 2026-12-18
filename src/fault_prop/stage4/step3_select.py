"""Joint choice of the probes and the detection rule (exact, MILP).

A detector reads the bits of the probes it keeps; it is a function of the observation
pattern projected onto them. Variables: z_k = 1 iff probe k is kept, y_p = 1 iff the
detector alarms on observed (non-zero) pattern p. A rule exists exactly when

    every alarming pattern differs from the all-zero pattern (which every fault-free
    run has, and must stay silent) on a kept probe:  y_p <= sum_{k in p} z_k
    two patterns with different decisions differ on a kept probe; per rule class:
      arbitrary  y_i - y_j <= sum_{k : p_i(k) != p_j(k)} z_k        (both orders)
      monotone   y_i - y_j <= sum_{k : p_i(k) = 1, p_j(k) = 0} z_k  (an alarm is never
                 a subset of a silent pattern: one more violated probe never turns an
                 alarm off)
      or         y_p = OR_{k in p} z_k

The pair constraints (quadratic in the number of patterns) are added lazily: solve,
add every pair the solution violates, solve again, until none is violated; every
constraint added is one of the problem's, so the final solution is optimal for the
whole problem. Probes whose columns (over the observed patterns) are equal are
interchangeable: the cheapest is kept, the others reported as its aliases; probes
that flag no run carry no information and are not candidates.

The decision code is paid for: u = 1 iff the rule is not an OR of the kept probes
(it then needs a status word and the code that tests it, step2_cost). With u = 0 the
rule must be the OR: y_p >= z_k - u for every probe k of pattern p (and y_p <= sum z_k
as always); the OR class has u = 0. One status word holds 32 probes; the integer v
counts the further ones (sum z_k - 32 v + n u <= 32 + n).

Per campaign m: TP_m = sum_p pos[p, m] y_p >= need_m = ceil((1 - delta) TP_m^max),
TP^max = the OR of every probe. Objectives, lexicographic (each optimum then fixed):
  1. min mean FPR over the campaigns (with a negative) - then allowed up to opt + eps
  2. min dynamic cost per call: the kept probes' (average or worst case) and, with
     u = 1, the decision code's on every call (12, +2 per further status word)
  3. min number of kept probes
  4. min mean FPR (only with eps > 0)
  5. max mean TPR over the campaigns (with a positive)
The means are exact: sum_m FP_m / N_m scaled by the lcm of the N_m to integers.
Solved by HiGHS (scipy.optimize.milp) with relative gap 0.
"""
from __future__ import annotations

import math
import time
from dataclasses import dataclass, field
from fractions import Fraction

import numpy as np

from .step1_load import Data, Stage4Error

CLASSES = ("arbitrary", "monotone", "or")
MODES = {"strict": "0", "balanced": "0.001", "relaxed": "0.01", "exploratory": "0.05"}
EXACT = 2 ** 53
MAX_CUTS = 50000                 # per round (a round adds at least one violated pair)
CHUNK = 1 << 22                  # elements of one block of the monotone pair search


@dataclass
class Problem:
    """The data of the MILP: non-zero patterns over the candidate columns."""
    B: np.ndarray                    # K x n, 0/1: pattern p has probe column k
    pos: np.ndarray                  # K x M: positives of campaign m with pattern p
    neg: np.ndarray                  # K x M: negatives
    P: list[int]                     # per campaign
    N: list[int]
    tp_max: list[int]                # OR of every probe
    cols: list[int]                  # probe id of each column
    cost: list[int]                  # dynamic cost per call of each column, x scale
    aliases: dict[int, list[int]]    # kept probe -> probes with the same column
    silent: list[int]                # probes that flag no run
    row_of_pattern: np.ndarray       # Data pattern index -> row of B (-1: all-zero)
    scale: int = 1                   # cost = instructions per call x scale


def problem(data: Data, cost: dict[int, int], static: dict[int, int],
            scale: int = 1) -> Problem:
    M = len(data.campaigns)
    used = sorted({i for p in data.pats for i in p})
    used_pats = sorted(set(data.run_pat.tolist()) - {0})
    # columns of every probe over the patterns that occur in these runs
    occurs = {i: set() for i in used}
    for r, pi in enumerate(used_pats):
        for i in data.pats[pi]:
            occurs[i].add(r)
    groups: dict[frozenset, list[int]] = {}
    for i in used:
        if occurs[i]:
            groups.setdefault(frozenset(occurs[i]), []).append(i)
    keep, aliases = [], {}
    for g in groups.values():
        best = min(g, key=lambda i: (cost[i], static[i], i))
        keep.append(best)
        aliases[best] = sorted(i for i in g if i != best)
    keep.sort()
    col = {i: k for k, i in enumerate(keep)}
    K, n = len(used_pats), len(keep)
    B = np.zeros((K, n), np.uint8)
    for r, pi in enumerate(used_pats):
        for i in data.pats[pi]:
            if i in col:
                B[r, col[i]] = 1
    row = np.full(len(data.pats), -1, np.int64)
    for r, pi in enumerate(used_pats):
        row[pi] = r
    pos = np.zeros((K, M), np.int64)
    neg = np.zeros((K, M), np.int64)
    rr = row[data.run_pat]
    nz = rr >= 0
    np.add.at(pos, (rr[nz & data.faulty], data.camp[nz & data.faulty]), 1)
    np.add.at(neg, (rr[nz & ~data.faulty], data.camp[nz & ~data.faulty]), 1)
    P = [int((data.faulty & (data.camp == m)).sum()) for m in range(M)]
    N = [int((~data.faulty & (data.camp == m)).sum()) for m in range(M)]
    silent = sorted(set(data.probes) - set(i for i in used if occurs[i]))
    return Problem(B, pos, neg, P, N, [int(v) for v in pos.sum(axis=0)] if K else [0] * M,
                   keep, [int(cost[i]) for i in keep], aliases, silent, row, scale)


def weights(den: list[int]) -> tuple[list[int], int]:
    """w_m with sum_m w_m a_m = L * sum_m a_m / den_m over den_m > 0; and L."""
    ok = [d for d in den if d > 0]
    L = math.lcm(*ok) if ok else 1
    if len(ok) * L >= EXACT:
        raise Stage4Error(f"objective weights too large for an exact solve (lcm {L})")
    return [L // d if d > 0 else 0 for d in den], L


class _Model:
    """Rows sum_j a_j x_j in [lo, hi] over x = (y_0..y_{K-1}, z_0..z_{n-1}), binary."""

    def __init__(self, nv: int, time_limit: float, ub=None):
        self.nv = nv
        self.time_limit = time_limit
        self.ub = np.ones(nv) if ub is None else np.asarray(ub, float)
        self.ri: list[int] = []
        self.ci: list[int] = []
        self.va: list[float] = []
        self.lo: list[float] = []
        self.hi: list[float] = []

    def add(self, idx, val, lo=-np.inf, hi=np.inf):
        r = len(self.lo)
        self.ri += [r] * len(idx)
        self.ci += list(idx)
        self.va += list(val)
        self.lo.append(lo)
        self.hi.append(hi)

    def check(self, x) -> bool:
        A = self._matrix()
        v = A @ x
        return bool(np.all(v >= np.array(self.lo) - 1e-6) and np.all(v <= np.array(self.hi) + 1e-6))

    def _matrix(self):
        from scipy.sparse import csr_matrix
        return csr_matrix((self.va, (self.ri, self.ci)), shape=(len(self.lo), self.nv))

    def solve(self, c) -> tuple[np.ndarray | None, str]:
        from scipy.optimize import Bounds, LinearConstraint, milp
        cons = [LinearConstraint(self._matrix(), self.lo, self.hi)] if self.lo else []
        res = milp(np.asarray(c, float), constraints=cons, integrality=np.ones(self.nv),
                   bounds=Bounds(np.zeros(self.nv), self.ub),
                   options={"mip_rel_gap": 0.0, "time_limit": self.time_limit})
        if res.status == 0:
            status = "optimal"
        elif res.status == 1 and res.x is not None:
            status = "time limit (best found, not proved optimal)"
        elif res.status == 2:
            return None, "infeasible"
        else:
            raise Stage4Error(f"MILP solver: {res.message}")
        x = np.round(res.x).astype(np.int64)
        if not self.check(x):
            raise Stage4Error("MILP solver returned a point outside the constraints")
        return x, status


@dataclass
class Choice:
    cls: str
    delta: Fraction
    eps: Fraction
    need: list[int]
    y: np.ndarray                     # decision per row of B
    kept: list[int]                   # kept columns
    probes: list[int]                 # their probe ids
    u: int = 0                        # the rule needs decision code (not an OR)
    stages: list[dict] = field(default_factory=list)
    cuts: int = 0
    rounds: int = 0
    seconds: float = 0.0

    @property
    def proved(self) -> bool:
        return all(s["status"] == "optimal" for s in self.stages)


def _pairs_violated(cls: str, B: np.ndarray, y: np.ndarray, kept: list[int]):
    """(i, j) with y_i = 1, y_j = 0 that the kept probes do not tell apart."""
    if cls == "or" or not len(y):
        return []
    S = B[:, kept] if kept else np.zeros((len(B), 0), np.uint8)
    alarm = np.nonzero(y == 1)[0]
    silent = np.nonzero(y == 0)[0]
    if not len(alarm) or not len(silent):
        return []
    if cls == "arbitrary":
        key = {}
        for j in silent:
            key.setdefault(S[j].tobytes(), []).append(int(j))
        out = []
        for i in alarm:
            for j in key.get(S[i].tobytes(), ()):
                out.append((int(i), j))
                if len(out) >= MAX_CUTS:
                    return out
        return out
    # monotone: the alarm's kept bits are a subset of the silent pattern's; in blocks of
    # alarm rows (a block x every silent pattern at most CHUNK elements), stopping at
    # MAX_CUTS pairs
    notN = (1 - S[silent].astype(np.int32)).T
    step = max(1, CHUNK // max(1, len(silent)))
    out = []
    for a0 in range(0, len(alarm), step):
        blk = S[alarm[a0:a0 + step]].astype(np.int32) @ notN
        for a, b in np.argwhere(blk == 0):
            out.append((int(alarm[a0 + a]), int(silent[b])))
            if len(out) >= MAX_CUTS:
                return out
    return out


def solve(pb: Problem, cls: str, delta: Fraction, eps: Fraction = Fraction(0),
          time_limit: float = 600.0) -> Choice:
    if cls not in CLASSES:
        raise Stage4Error(f"rule class {cls}: one of {', '.join(CLASSES)}")
    t0 = time.time()
    K, n = pb.B.shape
    M = len(pb.P)
    need = [math.ceil((1 - delta) * pb.tp_max[m]) for m in range(M)]
    if K == 0:                        # no probe ever flags a run: never alarm
        if any(v > 0 for v in need):
            raise Stage4Error("no probe flags any run, yet a TP is needed")
        stages = [{"objective": o, "sense": s, "value": 0, "status": "optimal"} for o, s in
                  (("mean FPR", "min"), ("dynamic cost", "min"), ("probes", "min"),
                   ("mean TPR", "max"))]
        return Choice(cls, delta, eps, need, np.zeros(0, np.int64), [], [], 0, stages)
    from .step2_cost import DECISION_FAULT_FREE, PER_WORD
    Y, Z = np.arange(K), K + np.arange(n)
    U, V = K + n, K + n + 1
    ub = np.ones(K + n + 2)
    ub[V] = max(0, (n + 31) // 32 - 1)
    if cls == "or":
        ub[U] = ub[V] = 0
    m = _Model(K + n + 2, time_limit, ub)
    for i in range(M):
        if need[i] > 0:
            nz = np.nonzero(pb.pos[:, i])[0]
            m.add(Y[nz], pb.pos[nz, i], lo=need[i])
    for p in range(K):
        on = np.nonzero(pb.B[p])[0]
        m.add([Y[p]] + list(Z[on]), [1] + [-1] * len(on), hi=0)
        for k in on:                  # without decision code (u = 0): the OR rule
            m.add([Y[p], Z[k], U], [1, -1, 1], lo=0)
    m.add(list(Z) + [V, U], [1] * n + [-32, n], hi=32 + n)    # status words
    wF, LF = weights(pb.N)
    wT, LT = weights(pb.P)
    nF = sum(1 for v in pb.N if v)
    nv = K + n + 2
    cF = np.zeros(nv, np.int64)
    cF[Y] = pb.neg @ np.array(wF, np.int64)
    cT = np.zeros(nv, np.int64)
    cT[Y] = pb.pos @ np.array(wT, np.int64)
    cC = np.zeros(nv, np.int64)
    cC[Z] = pb.cost
    cC[U] = DECISION_FAULT_FREE * pb.scale
    cC[V] = PER_WORD[0] * pb.scale
    if int(cC.sum()) >= EXACT:
        raise Stage4Error("costs too large for an exact solve")
    cS = np.zeros(nv, np.int64)
    cS[Z] = 1
    ch = Choice(cls, delta, eps, need, np.zeros(K, np.int64), [], [])

    def run(c, sense):
        while True:
            x, status = m.solve(c if sense == "min" else -c)
            if x is None:
                raise Stage4Error("infeasible (cannot happen: every probe kept meets every "
                                  "TP need)")
            kept = [k for k in range(n) if x[Z[k]]]
            bad = _pairs_violated(cls, pb.B, x[:K], kept)
            ch.rounds += 1
            if not bad:
                return x, status
            for i, j in bad:
                diff = (np.nonzero(pb.B[i] != pb.B[j])[0] if cls == "arbitrary"
                        else np.nonzero((pb.B[i] == 1) & (pb.B[j] == 0))[0])
                m.add([Y[i], Y[j]] + list(Z[diff]), [1, -1] + [-1] * len(diff), hi=0)
            ch.cuts += len(bad)

    def fix(c, v, sense):
        nz = np.nonzero(c)[0]
        if sense == "min":
            m.add(nz, c[nz], hi=v)
        else:
            m.add(nz, c[nz], lo=v)

    plan = [("mean FPR", cF, "min"), ("dynamic cost", cC, "min"), ("probes", cS, "min")]
    if eps > 0:
        plan.append(("mean FPR", cF, "min"))
    plan.append(("mean TPR", cT, "max"))
    x = None
    for s, (name, c, sense) in enumerate(plan):
        x, status = run(c, sense)
        v = int(c @ x)
        bound = v
        if s == 0 and eps > 0:        # mean FPR <= opt + eps
            bound = v + math.floor(eps * nF * LF)
        if np.any(c):
            fix(c, bound, sense)
        value = (Fraction(v, nF * LF) if name == "mean FPR" and nF else
                 Fraction(v, sum(1 for p in pb.P if p) * LT) if name == "mean TPR" and any(pb.P)
                 else Fraction(v, pb.scale) if name == "dynamic cost" else v)
        ch.stages.append({"objective": name, "sense": sense, "value": value, "status": status})
    ch.y = x[:K].astype(np.int64)
    ch.kept = [k for k in range(n) if x[Z[k]]]
    ch.probes = [pb.cols[k] for k in ch.kept]
    ch.u = int(x[U])
    ch.seconds = time.time() - t0
    return ch
