"""Stage 4 tests.

    python -m pytest tests/stage4            (or: python tests/stage4/test_stage4.py)

On constructed Stage 3 JSONs and problems: the joint MILP (probes and rule, lazy pair
constraints, the decision code's cost, lexicographic objectives, delta and eps)
against brute force over every probe subset and every rule of each class; the A AND B
example (a probe with no TP of its own kept for the FPR) and an OR that is cheaper
than A AND B with its decision code; the rules as the code runs them (whitelist,
subset, or; unseen patterns); the cost model (average and worst passes per call,
decision code); the monotone pair search in blocks; every input check; equal columns
and silent probes; campaigns without positives or negatives; independent validation
(another file, seed and the same analysis required; shared inputs left out; TP loss
against the test set's own baseline) and 2-fold cross-validation; the CLI. With z3, binutils and unicorn: decompose (Dilithium) at
0x6 from the listing to Stage 4, validated on a campaign with another --campaign-seed.
Needs numpy and scipy.
"""
from __future__ import annotations

import copy
import importlib.util
import io
import itertools
import json
import math
import os
import random
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from fractions import Fraction
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]

HAVE_SCIPY = importlib.util.find_spec("scipy") is not None and \
    importlib.util.find_spec("numpy") is not None
HAVE_Z3 = importlib.util.find_spec("z3") is not None
HAVE_UNICORN = importlib.util.find_spec("unicorn") is not None

from tests.runner import run_all                                  # noqa: E402

if HAVE_SCIPY:
    import numpy as np                                            # noqa: E402
    from fault_prop.stage4 import cli as cli4                     # noqa: E402
    from fault_prop.stage4.step1_load import Stage4Error, load    # noqa: E402
    from fault_prop.stage4.step2_cost import (decision_cost, probe_cost,  # noqa: E402
                                              thumb_imm)
    from fault_prop.stage4 import step3_select as S3              # noqa: E402
    from fault_prop.stage4.step3_select import Problem, solve     # noqa: E402
    from fault_prop.stage4.step4_rule import Rule                 # noqa: E402

FIELDS = ["t", "k", "operand", "fault", "reached", "injected", "activated", "effect",
          "faulty", "detected_by"]
DECOMPOSE = ROOT / "examples" / "decompose"


def need(concrete: bool = False):
    if not HAVE_SCIPY:
        raise unittest.SkipTest("scipy / numpy not installed (pip install scipy)")
    if concrete:
        from tests.stage2.test_static import HAVE_BINUTILS
        if not (HAVE_Z3 and HAVE_UNICORN and HAVE_BINUTILS):
            raise unittest.SkipTest("needs z3-solver, unicorn and arm-none-eabi binutils")


# ---- constructed Stage 3 JSONs ------------------------------------------------------

def probe(i, point=0x10, check="bne", lines=("tst.w r0, #1",), instructions=1, nbytes=4,
          scratch=(), writes=("N", "Z", "C"), live=(), executions=1, family="both", what=None):
    return {"id": i, "point": point, "kind": "known bits", "reg": "r0", "what": what or f"p{i}",
            "lines": list(lines), "observe": "Z", "check": check, "benign_mask": 1,
            "bytes": nbytes, "instructions": instructions, "scratch": list(scratch),
            "scratch_free": True, "writes_flags": list(writes), "live_flags": list(live),
            "executions": executions, "family": family}


RUNS = 100                    # fault-free runs behind every point's pass counts


def point(key, free=("r4", "r5"), live=(), executions=1, passes=None, max_passes=None):
    """passes: {passes per call: fault-free runs} (default: once in every run)."""
    hist = passes or {executions: RUNS}
    total = sum(n * v for n, v in hist.items())
    return {"key": key, "text": f"insn at {key:#x}", "free_regs": list(free),
            "live_flags": list(live), "executions": executions,
            "max_executions": max_passes if max_passes is not None else max(hist),
            "golden_executions": {"runs": sum(hist.values()), "total": total,
                                  "mean": total / sum(hist.values()), "max": max(hist),
                                  "histogram": {str(n): v for n, v in hist.items()}}}


def run(t, faulty, det, reached=True, fields=FIELDS):
    v = {"t": t, "k": 0, "operand": None, "fault": 0, "reached": reached, "injected": True,
         "activated": True, "effect": "output-corrupt" if faulty else "ineffective",
         "faulty": faulty, "detected_by": list(det)}
    return [v[f] for f in fields]


def s3(probes, camps, points=None, fields=FIELDS, seed=11, fps=None, **top):
    """camps: [(site, model, [(t, faulty, detected_by[, reached])...])]; fps(t): the
    fingerprint of input t (default: t itself, the same input in every campaign), or a
    list of such functions, one per campaign."""
    out = []
    fpf = fps if isinstance(fps, list) else [fps] * len(camps)
    for (site, model, runs), fpc in zip(camps, fpf):
        tp = fn = fp = tn = 0
        rows = []
        for r in runs:
            t, f, det = r[:3]
            reached = r[3] if len(r) > 3 else True
            rows.append(run(t, f, det, reached, fields))
            if reached:
                hit = bool(det)
                tp += f and hit
                fn += f and not hit
                fp += (not f) and hit
                tn += (not f) and not hit
        n = 1 + max((r[0] for r in runs), default=0)
        out.append({"site": site, "model": model, "fault": f"{site:#x}:data:noalias",
                    "faults": ["flip"], "golden_flagged_runs": 0, "run_fields": list(fields),
                    "input_fingerprints": [(fpc or (lambda t: f"{t:016x}"))(t)
                                           for t in range(n)],
                    "summary": {"tp": tp, "fn": fn, "fp": fp, "tn": tn}, "runs": rows})
    pts = points or [point(k) for k in sorted({p["point"] for p in probes})]
    d = {"stage": 3, "settings": {"campaign": True, "probe_mode": "combined", "seed": seed,
                                  "analysis_seed": 11},
         "domain": {"objects": {}}, "entry": 0,
         "ok": True, "probes": probes, "points": pts, "campaigns": out}
    d.update(top)
    return d


def write(d, tmp, name="s3.json"):
    p = os.path.join(tmp, name)
    with open(p, "w") as fh:
        json.dump(d, fh)
    return p


def analyse(d, **kw):
    with tempfile.TemporaryDirectory() as tmp:
        return cli4.analyse(write(d, tmp), **kw)


def rows(spec):
    """[(n, faulty, det)] -> runs with distinct inputs t."""
    out, t = [], 0
    for n, f, det in spec:
        for _ in range(n):
            out.append((t, f, det))
            t += 1
    return out


A, B, C = 1, 2, 3
TOY = rows([(2, True, [A, B]), (1, True, [A, B, C]), (1, False, [A]), (1, False, [A, C]),
            (1, False, [B, C]), (1, False, [])])


# ---- the A AND B example ------------------------------------------------------------

def test_and_rule_keeps_a_probe_without_tp_of_its_own():
    """Samples 1-3 faulty (A B, A B C, A B), 4-7 correct (A, A C, B C, none): A alone
    100 % / 50 %, A OR B 100 % / 75 %; B adds no TP to A, yet A AND B is 100 % / 0 %:
    the monotone and the arbitrary class keep {A, B} (the only pair that separates
    them); or keeps B alone (100 % / 25 %: better than A)."""
    need()
    d = s3([probe(A), probe(B), probe(C)], [(0x10, "skip", TOY)])
    r = analyse(d, validate=None)
    for cls in ("arbitrary", "monotone"):
        ch, rule = r.choices[cls], r.rules[cls]
        assert ch.probes == [A, B] and ch.proved, (cls, ch.probes)
        perf = r.data.counts(rule.decisions(r.data))[0]
        assert perf == {"tp": 3, "fn": 0, "fp": 0, "tn": 4}, (cls, perf)
        assert rule.alarm(frozenset({A, B})) and not rule.alarm(frozenset({A}))
        assert not rule.alarm(frozenset({B, C})) and not rule.alarm(frozenset())
    assert r.rules["monotone"].form == "subset"
    assert sorted(map(sorted, r.rules["monotone"].benign)) == [[A], [B]]
    assert r.choices["or"].probes == [B]
    assert r.data.counts(r.rules["or"].decisions(r.data))[0] == {"tp": 3, "fn": 0, "fp": 1, "tn": 3}


# ---- the MILP against brute force ---------------------------------------------------

def _random_problem(rng, n, K, M=2):
    pats = set()
    while len(pats) < K:
        s = tuple(sorted(rng.sample(range(n), rng.randint(1, n))))
        pats.add(s)
    pats = sorted(pats)
    Bm = np.zeros((K, n), np.uint8)
    for p, s in enumerate(pats):
        Bm[p, list(s)] = 1
    pos = np.array([[rng.choice([0, 0, 1, 2, 3]) for _ in range(M)] for _ in range(K)], np.int64)
    neg = np.array([[rng.choice([0, 1, 2, 4]) for _ in range(M)] for _ in range(K)], np.int64)
    P = [int(pos[:, m].sum()) + rng.randint(0, 2) for m in range(M)]
    N = [int(neg[:, m].sum()) + rng.randint(0, 3) for m in range(M)]
    cost = [rng.randint(1, 30) for _ in range(n)]
    return Problem(Bm, pos, neg, P, N, [int(v) for v in pos.sum(axis=0)], list(range(n)),
                   cost, {}, [], np.full(1, -1), rng.choice([1, 1, 2]))


def _mean(vals):
    v = [x for x in vals if x is not None]
    return sum(v, Fraction(0)) / len(v) if v else Fraction(0)


def _brute(pb, cls, delta, eps):
    K, n = pb.B.shape
    M = len(pb.P)
    need_ = [math.ceil((1 - delta) * pb.tp_max[m]) for m in range(M)]
    sols = []
    for r in range(n + 1):
        for S in itertools.combinations(range(n), r):
            keys = [tuple(pb.B[p, list(S)]) for p in range(K)]
            groups = sorted(set(keys))
            for dec in itertools.product((0, 1), repeat=len(groups)):
                y = dict(zip(groups, dec))
                if any(y[g] and not any(g) for g in groups):
                    continue                  # the all-zero projection must stay silent
                if cls == "or" and any(y[g] != any(g) for g in groups):
                    continue
                if cls == "monotone" and any(
                        y[a] and not y[b] and all(x <= z for x, z in zip(a, b))
                        for a in groups for b in groups):
                    continue
                yp = [y[k] for k in keys]
                is_or = all(y[g] == any(g) for g in groups)     # no decision code needed
                code = 0 if is_or else 12 * pb.scale
                tp = [sum(pb.pos[p, m] * yp[p] for p in range(K)) for m in range(M)]
                if any(tp[m] < need_[m] for m in range(M)):
                    continue
                fp = [sum(pb.neg[p, m] * yp[p] for p in range(K)) for m in range(M)]
                F = _mean([Fraction(fp[m], pb.N[m]) if pb.N[m] else None for m in range(M)])
                T = _mean([Fraction(tp[m], pb.P[m]) if pb.P[m] else None for m in range(M)])
                sols.append((F, sum(pb.cost[k] for k in S) + code, len(S), T))
    F0 = min(s[0] for s in sols)
    ok = [s for s in sols if s[0] <= F0 + eps]
    best = min(ok, key=lambda s: (s[1], s[2], s[0], -s[3]))
    return F0, best


def test_milp_against_brute_force():
    """Random problems (4-5 probes, 3-7 patterns, 2 campaigns, some without a positive
    or a negative), every class, delta 0 and 0.25, eps 0 and 0.1: the first stage's
    optimum (mean FPR) and the chosen solution's (cost with the decision code's 12 per
    call when the rule is not an OR, probes, mean FPR, mean TPR) equal the best of every
    probe subset and every rule of the class; the lazy pair constraints were needed on
    some of them, and some optima pay for decision code, some do not."""
    need()
    rng = random.Random(7)
    cuts = {"arbitrary": 0, "monotone": 0}
    code = set()
    for case in range(28):
        n = 4 if case % 3 else 5
        pb = _random_problem(rng, n, rng.randint(3, 7))
        for cls in ("arbitrary", "monotone", "or"):
            for delta, eps in ((Fraction(0), Fraction(0)), (Fraction(1, 4), Fraction(0)),
                               (Fraction(0), Fraction(1, 10))):
                ch = solve(pb, cls, delta, eps)
                F0, (F, cost, k, T) = _brute(pb, cls, delta, eps)
                assert ch.proved
                assert ch.stages[0]["value"] == F0, (case, cls, ch.stages, F0)
                yp = ch.y
                M = len(pb.P)
                tp = [int(pb.pos[:, m] @ yp) for m in range(M)]
                fp = [int(pb.neg[:, m] @ yp) for m in range(M)]
                got = (_mean([Fraction(fp[m], pb.N[m]) if pb.N[m] else None for m in range(M)]),
                       sum(pb.cost[c] for c in ch.kept) + 12 * pb.scale * ch.u, len(ch.kept),
                       _mean([Fraction(tp[m], pb.P[m]) if pb.P[m] else None for m in range(M)]))
                assert got == (F, cost, k, T), (case, cls, delta, eps, got, (F, cost, k, T))
                assert all(tp[m] >= ch.need[m] for m in range(M))
                if cls in cuts:
                    cuts[cls] += ch.cuts
                    code.add(ch.u)
    assert cuts["arbitrary"] > 0 and cuts["monotone"] > 0, cuts
    assert code == {0, 1}


# ---- rules -------------------------------------------------------------------------

def test_rule_forms():
    """whitelist: alarm iff the kept probes that fired are not a benign pattern (an
    unseen one alarms); subset: alarm iff they lie below no benign pattern; or: any
    kept probe; probes not kept are ignored; no fired probe never alarms; bit b of the
    status word is the b-th kept probe."""
    need()
    w = Rule("whitelist", [3, 5, 9], [frozenset(), frozenset({3, 5})])
    assert not w.alarm(frozenset()) and not w.alarm(frozenset({7}))
    assert not w.alarm(frozenset({3, 5, 7})) and w.alarm(frozenset({3}))
    assert w.alarm(frozenset({3, 5, 9})) and w.alarm(frozenset({9}))
    assert w.benign_words() == [0b011]
    s = Rule("subset", [3, 5, 9], [frozenset({3, 5}), frozenset({9})])
    assert not s.alarm(frozenset({3})) and not s.alarm(frozenset({9, 1}))
    assert s.alarm(frozenset({3, 9})) and s.alarm(frozenset({3, 5, 9}))
    o = Rule("or", [3], [frozenset()])
    assert o.alarm(frozenset({3, 4})) and not o.alarm(frozenset({4}))


def test_rule_reproduces_the_optimum():
    """The rule built from a choice decides every observed pattern as the MILP did; a
    decision no rule of the class can give is refused."""
    need()
    from fault_prop.stage4.step3_select import problem
    from fault_prop.stage4.step4_rule import rule_of
    d = s3([probe(A), probe(B), probe(C)], [(0x10, "skip", TOY)])
    with tempfile.TemporaryDirectory() as tmp:
        data = load(write(d, tmp))
    cost = {i: 1 for i in data.probes}
    pb = problem(data, cost, cost)
    ch = solve(pb, "arbitrary", Fraction(0))
    rule_of(ch, pb, data)
    bad = copy.deepcopy(ch)               # {A} alarming while {A, C} (also {A} on the
    row = pb.row_of_pattern[data.pats.index(frozenset({A}))]      # kept A, B) is silent
    bad.y[row] = 1
    try:
        rule_of(bad, pb, data)
    except Stage4Error as e:
        assert "unlike the MILP" in str(e)
    else:
        raise AssertionError("an inconsistent choice was accepted")


# ---- costs -------------------------------------------------------------------------

def test_cost_model():
    """Hot path = lines + check (branch 1 / lookup 6) + flag save (2; a passive probe's
    msr 1) + spill (2) when the point has too few free registers. Per call: average =
    hot path x the point's mean passes over the fault-free runs, worst = x the most
    passes of one path (never the sum over paths)."""
    need()
    pt = point(0x10, free=("r4",), live=(), executions=64, passes={32: 90, 0: 10},
               max_passes=32)
    c = probe_cost(probe(1, scratch=("r4",), executions=64, instructions=2, nbytes=6), pt)
    assert (c.hot_instructions, c.static_bytes, c.spill) == (3, 10, False)
    assert (c.mean_passes, c.average, c.worst, c.observed_max) == (Fraction(144, 5),
                                                                   Fraction(432, 5), 96, 32)
    assert c.scaled("average") == 3 * 2880 and c.scaled("worst") == 96
    pt = point(0x10, free=("r4",))
    c = probe_cost(probe(1, scratch=("r4", "r12"), instructions=5, nbytes=20), pt)
    assert (c.hot_instructions, c.static_bytes, c.spill) == (8, 32, True)
    c = probe_cost(probe(1, check="lookup", lines=(), instructions=0, nbytes=0, writes=()), pt)
    assert (c.hot_instructions, c.static_bytes, c.spill, c.registers) == (8, 32, True, 2)
    pt2 = point(0x10, free=("r4", "r5", "r6"), live=("Z",))
    c = probe_cost(probe(1, check="lookup", lines=(), instructions=0, nbytes=0, writes=()), pt2)
    assert (c.hot_instructions, c.flags_saved, c.spill) == (7, True, False)
    c = probe_cost(probe(1, writes=("N", "Z")), pt2)                 # tst over a live Z
    assert (c.hot_instructions, c.flags_saved) == (4, True)
    c = probe_cost(probe(1, writes=("N",)), point(0x10, live=("C",)))
    assert (c.hot_instructions, c.flags_saved) == (2, False)


def test_decision_cost():
    """OR: no decision code. Otherwise every call pays 12 (entry and exit, +2 per
    further status word); when probes fire, the stubs' status updates (8 per pass of a
    chosen probe, at most every pass) and the classification (6, a test per benign
    pattern: 2, 3 or 4 instructions, the branch to the handler)."""
    need()
    a = probe_cost(probe(1), point(0x10, passes={4: RUNS}))
    b = probe_cost(probe(2), point(0x10, passes={1: RUNS}))
    assert decision_cost("or", [a, b], [])["worst_per_call"] == 0
    dc = decision_cost("whitelist", [a, b, b], [0b011, 0x12345, 0x1234])
    assert dc["fault_free_per_call"] == 12 and dc["status_words"] == 1
    assert dc["status_update_worst"] == 8 * (4 + 1 + 1)
    assert dc["classification_worst"] == 6 + 2 + 4 + 3 + 1
    assert dc["worst_per_call"] == 6 + 48 + 16 and dc["ram_bytes"] == 4
    assert dc["static_instructions"] == 6 + 6 + 1 + 9 + 3 * 8
    many = decision_cost("subset", [b] * 40, [1])
    assert many["status_words"] == 2 and many["fault_free_per_call"] == 14


def test_thumb_immediates():
    """thumb_imm is Stage 3's rule (ThumbExpandImm), on edge cases and random values."""
    need()
    for v, ok in ((0xFF, True), (0x100, True), (0x1FE, True), (0x101, False),
                  (0x00AB00AB, True), (0xAB00AB00, True), (0xABABABAB, True),
                  (0xFF000000, True), (0x1FE00000, True), (0x80000001, False)):
        assert thumb_imm(v) == ok, hex(v)
    if HAVE_Z3:
        from fault_prop.stage3.step4_probes import thumb_imm as t3
        rng = random.Random(3)
        for _ in range(3000):
            v = rng.getrandbits(32) >> rng.randint(0, 31)
            assert thumb_imm(v) == t3(v), hex(v)


# ---- input checks ------------------------------------------------------------------

def test_load_checks():
    """Refused: not Stage 3, no campaign, ok false, a flagged fault-free run, run
    fields missing, a run of another shape, an unknown probe, counts unlike Stage 3's,
    two campaigns not told apart. run_fields are read by name; unreached runs are left
    out; a campaign is named by site and model (and fault label when needed)."""
    need()
    base = s3([probe(A), probe(B)], [(0x10, "skip", rows([(2, True, [A]), (2, False, [B])])),
                                     (0x20, "skip", rows([(1, True, [B]), (1, False, [])]))])

    def refused(d, msg):
        try:
            analyse(d)
        except Stage4Error as e:
            assert msg in str(e), (msg, str(e))
        else:
            raise AssertionError(f"accepted: {msg}")
    d = copy.deepcopy(base); d["stage"] = 2; refused(d, "not a Stage 3 JSON")
    d = copy.deepcopy(base); d["campaigns"] = []; refused(d, "no campaign")
    d = copy.deepcopy(base); d["ok"] = False; refused(d, "ok is false")
    d = copy.deepcopy(base); d["campaigns"][0]["golden_flagged_runs"] = 1
    refused(d, "fault-free runs flagged")
    d = copy.deepcopy(base); d["campaigns"][0]["run_fields"].remove("faulty")
    refused(d, "run_fields")
    d = copy.deepcopy(base); d["campaigns"][0]["runs"][0].append(0); refused(d, "does not match")
    d = copy.deepcopy(base); d["campaigns"][0]["runs"][0][-1] = [9]; refused(d, "unknown probes")
    d = copy.deepcopy(base); d["campaigns"][0]["summary"]["fp"] += 1; refused(d, "reported")
    d = copy.deepcopy(base); del d["probes"][0]["executions"]; refused(d, "lacks")
    d = copy.deepcopy(base); d["campaigns"][1]["site"] = 0x10
    d["campaigns"][1]["fault"] = d["campaigns"][0]["fault"]; refused(d, "not told apart")
    r = analyse(base)
    assert [c.name for c in r.data.campaigns] == ["0x10 skip", "0x20 skip"]
    d = copy.deepcopy(base); d["campaigns"][1]["site"] = 0x10
    d["campaigns"][1]["fault"] = "0x10:control:noalias"
    assert [c.name for c in analyse(d).data.campaigns] == ["0x10:data:noalias skip",
                                                          "0x10:control:noalias skip"]
    rev = s3([probe(A), probe(B)], [(0x10, "skip", rows([(2, True, [A]), (2, False, [B])])
                                     + [(9, True, [A], False)]),
                                    (0x20, "skip", rows([(1, True, [B]), (1, False, [])]))],
             fields=FIELDS[::-1])
    r2 = analyse(rev)
    assert r2.data.counts(np.array([bool(p) for p in r2.data.pats])) == \
        r.data.counts(np.array([bool(p) for p in r.data.pats]))
    assert len(r2.data.run_pat) == len(r.data.run_pat)


def test_equal_columns_and_silent_probes():
    """Probes flagging the same runs are one column: the cheapest is a candidate, the
    others its aliases; a probe flagging no run is no candidate."""
    need()
    d = s3([probe(A, instructions=3, nbytes=12), probe(B, instructions=1),
            probe(C), probe(4)],
           [(0x10, "skip", rows([(3, True, [A, B]), (2, False, [C]), (1, False, [])]))])
    r = analyse(d)
    assert r.pb.cols == [B, C] and r.pb.aliases[B] == [A] and r.pb.silent == [4]
    assert r.choices["arbitrary"].probes == [B]


def test_zero_denominators_and_delta():
    """A campaign whose outputs are all wrong has no FPR, one with none wrong no TPR:
    null, out of the means, and the other campaign's FPR still minimised; with
    delta = 10 % reg-writeback may drop the TP that costs 10 false alarms."""
    need()
    d = s3([probe(A), probe(B), probe(C)],
           [(0x32, "skip", rows([(3, True, [A])])),
            (0x32, "reg-writeback", rows([(20, True, [A]), (1, True, [B]), (10, False, [B]),
                                          (5, False, [])])),
            (0x32, "computation", rows([(4, False, [C]), (4, False, [])]))])
    r = analyse(d, mode="strict")
    s = {c.name: v for c, v in zip(r.data.campaigns, r.data.counts(
        r.rules["arbitrary"].decisions(r.data)))}
    assert s["0x32 reg-writeback"]["fp"] == 10 and s["0x32 computation"]["fp"] == 0
    r = analyse(d, delta=Fraction(1, 10))
    perf = [c for c in r.data.counts(r.rules["arbitrary"].decisions(r.data))]
    assert perf[1] == {"tp": 20, "fn": 1, "fp": 0, "tn": 15}
    assert r.choices["arbitrary"].probes == [A] and r.mode is None
    from fault_prop.stage4.step6_report import to_dict
    J = to_dict(r)
    perf = J["selected"]["performance"]
    assert perf["0x32 skip"]["fpr"] is None and perf["0x32 computation"]["tpr"] is None
    assert J["selected"]["mean_fpr"] == 0


def test_eps_trades_fpr_for_cost():
    """With eps the mean FPR may exceed its optimum by eps to lower the cost: probe A
    (cheap, 1 false alarm in 10) instead of B (8 times dearer, none)."""
    need()
    d = s3([probe(A), probe(B, instructions=7, nbytes=28)],
           [(0x10, "skip", rows([(5, True, [A, B]), (1, False, [A]), (9, False, [])]))])
    assert analyse(d).choices["arbitrary"].probes == [B]
    r = analyse(d, eps=Fraction(1, 10))
    assert r.choices["arbitrary"].probes == [A]
    assert r.choices["arbitrary"].stages[0]["value"] == 0


# ---- validation --------------------------------------------------------------------

def test_independent_validation():
    """The rule chosen on one campaign applied to another of the same analysis: counts
    per campaign, on the inputs the training campaign did not draw (shared inputs, by
    fingerprint, are left out and counted). Refused: the same file, the same campaign
    seed, other probes, another domain, other fault values, a campaign the training
    lacks; a campaign the test set lacks is listed as not validated."""
    need()
    train = s3([probe(A), probe(B), probe(C)], [(0x10, "skip", TOY)])
    tst = rows([(2, True, [A, B]), (1, True, [A]), (1, False, [A, B]), (2, False, [B])])
    test = s3([probe(A), probe(B), probe(C)], [(0x10, "skip", tst)], seed=12,
              fps=lambda t: f"{t + 100:016x}")
    with tempfile.TemporaryDirectory() as tmp:
        tr = write(train, tmp)

        def refused(d, msg, name="b.json"):
            try:
                cli4.analyse(tr, validate=write(d, tmp, name) if d is not None else tr)
            except Stage4Error as e:
                assert msg in str(e), (msg, str(e))
            else:
                raise AssertionError(f"accepted: {msg}")
        r = cli4.analyse(tr, validate=write(test, tmp, "t.json"))
        v = r.validation
        assert v["kind"] == "independent" and v["classes"]["arbitrary"][0]["tp"] == 2
        assert v["classes"]["arbitrary"][0]["fp"] == 1 and v["classes"]["or"][0]["fp"] == 3
        assert v["all_probes_or"][0]["tp"] == 3 and v["all_probes_or"][0]["fp"] == 3
        assert v["overlap"] == {"0x10 skip": {"inputs": 6, "also_in_training": 0,
                                              "also_in_same_campaign": 0, "runs_left_out": 0}}
        assert v["overlap_total"] == {"inputs": 6, "also_in_training": 0, "runs_left_out": 0}
        tp = v["tp"]["arbitrary"]                   # A AND B misses the run only A flags
        assert tp == {"need": [3], "loss": [1], "status": ["lost"], "preserved": False}
        refused(None, "the same file")
        same_seed = copy.deepcopy(train)
        same_seed["note"] = "another file, the same campaign"
        refused(same_seed, "the same campaign seed")
        bad = copy.deepcopy(test); bad["probes"][0]["what"] = "other"
        refused(bad, "differs")
        bad = copy.deepcopy(test); bad["domain"] = {"objects": {"x": 1}}
        refused(bad, "domain")
        bad = copy.deepcopy(test); bad["settings"]["fault_models"] = ["skip"]
        refused(bad, "fault_models")
        bad = copy.deepcopy(test); bad["campaigns"][0]["faults"] = ["other"]
        refused(bad, "other fault values")
        bad = copy.deepcopy(test); bad["campaigns"][0]["input_fingerprints"] = \
            train["campaigns"][0]["input_fingerprints"][:6]
        refused(bad, "every input of the test campaign is in")
        two = s3([probe(A), probe(B), probe(C)], [(0x10, "skip", TOY), (0x20, "skip", TOY)],
                 seed=13, fps=lambda t: f"{t + 200:016x}")
        refused(two, "not in")
        r = cli4.analyse(write(two, tmp, "c.json"), validate=write(test, tmp, "t.json"))
        assert r.validation["not_validated"] == ["0x20 skip"]
        assert r.validation["not_validated_why"] == {"0x20 skip": "not in the test file"}
        assert r.validation["classes"]["arbitrary"][1] is None
        assert r.validation["tp"]["arbitrary"]["status"] == ["lost", "not validated"]
        assert r.validation["tp"]["arbitrary"]["preserved"] is False     # a loss decides
        # inputs drawn by both campaigns: their runs are left out
        half = s3([probe(A), probe(B), probe(C)], [(0x10, "skip", tst)], seed=12,
                  fps=lambda t: f"{t:016x}" if t < 2 else f"{t + 100:016x}")
        r = cli4.analyse(tr, validate=write(half, tmp, "h.json"))
        assert r.validation["overlap"]["0x10 skip"] == {
            "inputs": 6, "also_in_training": 2, "also_in_same_campaign": 2, "runs_left_out": 2}
        assert r.validation["runs"] == 4
        assert r.validation["all_probes_or"][0]["tp"] == 1


def test_cross_validation():
    """2-fold by input: each run tested once (the counts add up to the runs), the split
    seeded, equal inputs (fingerprints) in the same fold, so the same inputs of two
    campaigns fall together."""
    need()
    rng = random.Random(1)
    runs = [(t, rng.random() < 0.4, sorted(rng.sample([A, B, C], rng.randint(0, 2))))
            for t in range(60)]
    d = s3([probe(A), probe(B), probe(C)], [(0x10, "skip", runs), (0x10, "reg-writeback", runs)],
           fps=lambda t: f"{t // 2:016x}")
    r = analyse(d, cv_seed=3)
    v = r.validation
    assert v["kind"].startswith("2-fold") and sum(v["inputs"]) == 30
    for cls in ("arbitrary", "monotone", "or"):
        for c in v["classes"][cls]:
            assert c["tp"] + c["fn"] + c["fp"] + c["tn"] == 60
        assert v["classes"][cls][0] == v["classes"][cls][1]      # same runs, same split
        assert set(v["tp"][cls]) == {"need", "loss", "status", "preserved"}
    assert analyse(d, cv_seed=3).validation == v
    # a campaign without a reached run has no validation run: not validated, unknown
    d3 = s3([probe(A), probe(B), probe(C)], [(0x10, "skip", runs), (0x10, "reg-writeback", runs),
                                             (0x30, "skip", [(0, True, [], False)])])
    v = analyse(d3, cv_seed=3).validation
    assert v["not_validated"] == ["0x30 skip"] and v["classes"]["or"][2] is None
    assert v["tp"]["or"]["status"][2] == "not validated" and v["tp"]["or"]["preserved"] is None


def test_decision_code_is_paid_for():
    """The decision code is part of the cost: A and B (2 instructions each) flag the
    faulty run and one correct run each, C (5 instructions) only the faulty run. A AND B
    needs a status word (4 + 12 per call), C alone is an OR (5): every class takes C.
    With C dearer than A AND B and its code (30), arbitrary and monotone take A AND B,
    or (no decision code) still C."""
    need()
    runs = rows([(1, True, [A, B, C]), (1, False, [A]), (1, False, [B])])
    d = s3([probe(A), probe(B), probe(C, instructions=4, nbytes=16)], [(0x10, "skip", runs)])
    r = analyse(d)
    for cls in ("arbitrary", "monotone", "or"):
        ch = r.choices[cls]
        assert ch.probes == [C] and ch.u == 0 and r.rules[cls].form == "or", (cls, ch.probes)
        assert ch.stages[1]["value"] == 5
    d = s3([probe(A), probe(B), probe(C, instructions=29, nbytes=60)], [(0x10, "skip", runs)])
    r = analyse(d)
    for cls in ("arbitrary", "monotone"):
        ch = r.choices[cls]
        assert ch.probes == [A, B] and ch.u == 1 and ch.stages[1]["value"] == 16, cls
    assert r.choices["or"].probes == [C] and r.choices["or"].stages[1]["value"] == 30
    from fault_prop.stage4.step6_report import to_dict
    o = to_dict(r)["selected"]["overhead"]
    assert o["per_call_fault_free"] == {"average": 16.0, "worst": 16}
    assert o["decision"]["fault_free_per_call"] == 12


def test_cost_per_call_not_per_path():
    """Probes A (3 instructions, before a branch: one pass in every call; two symbolic
    paths, so 2 passes over all paths) and B (10 instructions, on a branch taken in 1
    of 100 runs) flag the same runs. Average cost: B (0.1 per call) beats A (3); worst
    case: A (3) beats B (10). The sum over paths is never used."""
    need()
    pts = [point(0x10, executions=2, passes={1: RUNS}),
           point(0x20, executions=1, passes={1: 1, 0: RUNS - 1}, max_passes=1)]
    d = s3([probe(A, point=0x10, instructions=2), probe(B, point=0x20, instructions=9)],
           [(0x10, "skip", rows([(3, True, [A, B]), (3, False, [])]))], points=pts)
    r = analyse(d)
    assert r.choices["arbitrary"].probes == [B] and r.pb.aliases[B] == [A]
    assert r.choices["arbitrary"].stages[1]["value"] == Fraction(1, 10)
    r = analyse(d, cost="worst")
    assert r.choices["arbitrary"].probes == [A]
    assert r.choices["arbitrary"].stages[1]["value"] == 3


def test_monotone_pairs_in_blocks():
    """The monotone pair search goes through the alarm patterns in blocks and stops at
    MAX_CUTS pairs: the same pairs as the whole matrix, in order, at any block size."""
    need()
    rng = np.random.default_rng(5)
    B = rng.integers(0, 2, (300, 6)).astype(np.uint8)
    y = rng.integers(0, 2, 300)
    kept = [0, 2, 3]
    S = B[:, kept].astype(np.int64)
    al, si = np.nonzero(y == 1)[0], np.nonzero(y == 0)[0]
    full = [(int(al[a]), int(si[b])) for a, b in np.argwhere((S[al] @ (1 - S[si]).T) == 0)]
    old = (S3.CHUNK, S3.MAX_CUTS)
    try:
        for chunk in (1, 7, 1000, 1 << 22):
            S3.CHUNK = chunk
            assert S3._pairs_violated("monotone", B, y, kept) == full
        S3.MAX_CUTS = 10
        S3.CHUNK = 3
        assert S3._pairs_violated("monotone", B, y, kept) == full[:10]
    finally:
        S3.CHUNK, S3.MAX_CUTS = old


def test_validation_tp_loss():
    """Strict keeps the TP on the runs the rule was chosen on; on others it may lose
    some: a faulty run of the test campaign showing only A (a pattern the training runs
    had only with a right output) is missed by A AND B but caught by all probes
    together. Reported apart from the optimum's proof: optimization proved, validation
    TP not kept, lost 1, need from the test set's own baseline."""
    need()
    train = s3([probe(A), probe(B), probe(C)], [(0x10, "skip", TOY)])
    test = s3([probe(A), probe(B), probe(C)],
              [(0x10, "skip", rows([(2, True, [A, B]), (1, True, [A]), (2, False, [A])]))],
              seed=12, fps=lambda t: f"{t + 100:016x}")
    from fault_prop.stage4.step6_report import print_report, to_dict
    with tempfile.TemporaryDirectory() as tmp:
        r = cli4.analyse(write(train, tmp), validate=write(test, tmp, "t.json"))
    J = to_dict(r)
    assert J["optimization_proved"] is True and J["validation_tp_preserved"] is False
    assert J["validation_tp_loss"] == {"0x10 skip": 1}
    sel = J["selected"]
    assert sel["validation"]["tp_need"] == {"0x10 skip": 3}
    assert J["classes"]["or"]["validation_tp_preserved"] is False        # B alone
    buf = io.StringIO()
    print_report(r, buf)
    assert "TP NOT KEPT on the validation runs: lost 0x10 skip 1 (need 3)" in buf.getvalue()


def _fp(*vals):
    return lambda t: f"{vals[t]:016x}"


def test_overlap_across_campaigns():
    """One detector is chosen on every training campaign together, so a test input that
    any training campaign drew is not new: training site A drew inputs 1-3, site B 4-6;
    a test campaign with A on 4-6 and B on 1-3 has no new input at all (refused), though
    no campaign repeats its own inputs; with A on 4-7 and B on 1-3 and 8, only the runs
    of inputs 7 and 8 are used. Per campaign: inputs in the training set and in the same
    campaign; in all."""
    need()
    runs3 = rows([(2, True, [A]), (1, False, [B])])
    camps = lambda rs: [(0x10, "skip", rs), (0x20, "skip", rs)]   # noqa: E731
    train = s3([probe(A), probe(B)], camps(runs3), fps=[_fp(1, 2, 3), _fp(4, 5, 6)])
    swapped = s3([probe(A), probe(B)], camps(runs3), seed=12, fps=[_fp(4, 5, 6), _fp(1, 2, 3)])
    runs4 = runs3 + [(3, True, [A])]
    more = s3([probe(A), probe(B)], camps(runs4), seed=12,
              fps=[_fp(4, 5, 6, 7), _fp(1, 2, 3, 8)])
    with tempfile.TemporaryDirectory() as tmp:
        tr = write(train, tmp)
        try:
            cli4.analyse(tr, validate=write(swapped, tmp, "s.json"))
        except Stage4Error as e:
            assert "every input of the test campaign is in" in str(e)
        else:
            raise AssertionError("a test set of training inputs accepted")
        v = cli4.analyse(tr, validate=write(more, tmp, "m.json")).validation
    assert v["overlap"] == {
        "0x10 skip": {"inputs": 4, "also_in_training": 3, "also_in_same_campaign": 0,
                      "runs_left_out": 3},
        "0x20 skip": {"inputs": 4, "also_in_training": 3, "also_in_same_campaign": 0,
                      "runs_left_out": 3}}
    assert v["overlap_total"] == {"inputs": 8, "also_in_training": 6, "runs_left_out": 6}
    assert v["runs"] == 2 and v["not_validated"] == []
    assert [c["tp"] for c in v["all_probes_or"]] == [1, 1]


def test_tp_unknown_without_validation_runs():
    """A campaign whose test inputs were all in the training set has no validation run:
    not validated (with the reason), its TP status `not validated`, and TP preservation
    unknown (null), not true, while the other campaign keeps its TP. A campaign whose
    validation runs every probe together misses (no TP to keep) cannot be checked
    either; a loss elsewhere still makes it false."""
    need()
    runs3 = rows([(2, True, [A, B]), (1, False, [B])])
    train = s3([probe(A), probe(B)], [(0x10, "skip", runs3), (0x20, "skip", runs3)],
               fps=[_fp(1, 2, 3), _fp(4, 5, 6)])
    test = s3([probe(A), probe(B)], [(0x10, "skip", runs3), (0x20, "skip", runs3)], seed=12,
              fps=[_fp(1, 2, 3), _fp(7, 8, 9)])
    from fault_prop.stage4.step6_report import print_report, to_dict
    with tempfile.TemporaryDirectory() as tmp:
        tr = write(train, tmp)
        r = cli4.analyse(tr, validate=write(test, tmp, "t.json"))
        v = r.validation
        assert v["not_validated"] == ["0x10 skip"]
        assert v["not_validated_why"] == {"0x10 skip": "every input also in the training set"}
        tp = v["tp"]["arbitrary"]
        assert tp["status"] == ["not validated", "kept"] and tp["need"] == [None, 2]
        assert tp["preserved"] is None
        J = to_dict(r)
        assert J["validation_tp_preserved"] is None
        assert J["validation_tp_loss"] == {"0x20 skip": 0}
        assert J["selected"]["validation"]["tp_status"] == {"0x10 skip": "not validated",
                                                           "0x20 skip": "kept"}
        buf = io.StringIO()
        print_report(r, buf)
        assert "TP NOT CHECKED for every fault model: 0x10 skip (not validated: every " \
               "input also in the training set)" in buf.getvalue()
        # validation runs, but no TP of every probe there: no TP to keep, unknown
        none = s3([probe(A), probe(B)], [(0x10, "skip", rows([(2, True, []), (1, False, [B])])),
                                         (0x20, "skip", runs3)], seed=12,
                  fps=[_fp(10, 11, 12), _fp(7, 8, 9)])
        tp = cli4.analyse(tr, validate=write(none, tmp, "n.json")).validation["tp"]["or"]
        assert tp["status"] == ["no TP to keep", "kept"] and tp["preserved"] is None
        # a loss decides: false (the rule chosen is A alone; B flags the test's faults)
        assert r.choices["arbitrary"].probes == [A]
        lost = s3([probe(A), probe(B)], [(0x10, "skip", runs3),
                                         (0x20, "skip", rows([(2, True, [B]), (1, False, [])]))],
                  seed=12, fps=[_fp(1, 2, 3), _fp(7, 8, 9)])
        tp = cli4.analyse(tr, validate=write(lost, tmp, "l.json")).validation["tp"]["arbitrary"]
        assert tp["status"] == ["not validated", "lost"] and tp["preserved"] is False


# ---- CLI ---------------------------------------------------------------------------

def test_cli():
    """The report and the JSON; exit code 0, 2 with an error message."""
    need()
    d = s3([probe(A), probe(B), probe(C)], [(0x10, "skip", TOY)])
    with tempfile.TemporaryDirectory() as tmp:
        p, out = write(d, tmp), os.path.join(tmp, "s4.json")
        o, e = io.StringIO(), io.StringIO()
        with redirect_stdout(o), redirect_stderr(e):
            rc = cli4.main([p, "--rule", "monotone", "--mode", "balanced", "--json", out])
        assert rc == 0, e.getvalue()
        text = o.getvalue()
        assert "[SELECTED] rule class monotone: subset over 2 probes" in text, text
        assert "[Stage 3] OR of all 3 probes" in text
        J = json.load(open(out))
        assert J["stage"] == 4 and J["settings"]["mode"] == "balanced"
        assert J["selected"]["probes"] == [A, B] and J["proved"]
        assert J["selected"]["rule"]["benign_words"] == ["0x0", "0x1", "0x2"]
        assert J["classes"]["or"]["probes"] == [B]
        assert J["source"]["sha256"] and J["candidates"]["columns"] == 3
        with redirect_stdout(io.StringIO()), redirect_stderr(e):
            rc = cli4.main([os.path.join(tmp, "missing.json")])
        assert rc == 2 and "cannot read" in e.getvalue()


# ---- decompose, from the listing ---------------------------------------------------

def test_decompose_end_to_end():
    """Dilithium decompose at 0x6: Stage 1-3 (reg-writeback, skip, computation; 128
    inputs), then Stage 3 again with --campaign-seed 12 (the same probes, other runs),
    then Stage 4 validated on it: every model keeps all its TP with no false alarm,
    with one probe (r1's range after subs r1, r1, r2: the output a0; one pass per call),
    on the test campaign too (its inputs barely overlap the first's); Stage 3's OR of
    every probe has false alarms there."""
    need(concrete=True)
    from tests.stage2.test_static import pipeline
    from tests.stage3.test_stage3 import stage3
    rc, rep, s2, _ = pipeline(DECOMPOSE / "decompose_O3.dis", [["--fault", "0x6", "--noalias"]])
    assert rc == 0, rep
    args = ["--inputs", "128", "--fault-models", "reg-writeback,skip,computation"]
    with tempfile.TemporaryDirectory() as tmp:
        paths = []
        for extra in ([], ["--campaign-seed", "12"]):
            rc, report, d, err = stage3(s2, str(DECOMPOSE / "domain.json"), args + extra)
            assert rc == 0, report + err
            paths.append(write(d, tmp, f"s3_{len(paths)}.json"))
        r = cli4.analyse(paths[0], validate=paths[1])
    ch, rule = r.choices["arbitrary"], r.rules["arbitrary"]
    assert ch.proved and rule.form == "or" and len(ch.probes) == 1
    p = r.data.probes[ch.probes[0]]
    assert p["reg"] == "r1" and r.data.points[p["point"]]["text"].startswith("subs")
    for c in r.data.counts(rule.decisions(r.data)):
        assert c["fn"] == 0 and c["fp"] == 0 and c["tp"] > 0, c
    for c in r.validation["classes"]["arbitrary"]:
        assert c["fn"] == 0 and c["fp"] == 0 and c["tp"] > 0, c
    assert r.validation["tp"]["arbitrary"]["preserved"]
    assert any(c["fp"] > 0 for c in r.validation["all_probes_or"])
    ov = r.validation["overlap"]
    assert set(ov) == {c.name for c in r.data.campaigns}
    assert all(o["inputs"] == 128 and o["also_in_training"] < 8 for o in ov.values()), ov
    c = r.costs[ch.probes[0]]
    assert c.mean_passes == 1 and c.max_passes == 1 and c.runs == 128
    assert c.average < sum(x.average for x in r.costs.values()) / 10


if __name__ == "__main__":
    sys.exit(run_all(globals()))
