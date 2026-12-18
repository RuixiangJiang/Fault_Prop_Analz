"""Stage 4 tests.

    python -m pytest tests/stage4            (or: python tests/stage4/test_stage4.py)

On constructed Stage 3 JSONs and problems: the joint MILP (probes and rule, lazy pair
constraints, lexicographic objectives, delta and eps) against brute force over every
probe subset and every rule of each class; the A AND B example (a probe with no TP of
its own kept for the FPR); the rules as the code runs them (whitelist, subset, or;
unseen patterns); the cost model; every input check; equal columns and silent probes;
campaigns without positives or negatives; independent validation and 2-fold
cross-validation; the CLI. With z3, binutils and unicorn: decompose (Dilithium) at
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


def point(key, free=("r4", "r5"), live=(), executions=1):
    return {"key": key, "text": f"insn at {key:#x}", "free_regs": list(free),
            "live_flags": list(live), "executions": executions}


def run(t, faulty, det, reached=True, fields=FIELDS):
    v = {"t": t, "k": 0, "operand": None, "fault": 0, "reached": reached, "injected": True,
         "activated": True, "effect": "output-corrupt" if faulty else "ineffective",
         "faulty": faulty, "detected_by": list(det)}
    return [v[f] for f in fields]


def s3(probes, camps, points=None, fields=FIELDS, **top):
    """camps: [(site, model, [(t, faulty, detected_by[, reached])...])]."""
    out = []
    for site, model, runs in camps:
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
        out.append({"site": site, "model": model, "fault": f"{site:#x}:data:noalias",
                    "golden_flagged_runs": 0, "run_fields": list(fields),
                    "summary": {"tp": tp, "fn": fn, "fp": fp, "tn": tn}, "runs": rows})
    pts = points or [point(k) for k in sorted({p["point"] for p in probes})]
    d = {"stage": 3, "settings": {"campaign": True, "probe_mode": "combined", "seed": 11},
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
    cost = [rng.randint(1, 6) for _ in range(n)]
    return Problem(Bm, pos, neg, P, N, [int(v) for v in pos.sum(axis=0)], list(range(n)),
                   cost, {}, [], np.full(1, -1))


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
                tp = [sum(pb.pos[p, m] * yp[p] for p in range(K)) for m in range(M)]
                if any(tp[m] < need_[m] for m in range(M)):
                    continue
                fp = [sum(pb.neg[p, m] * yp[p] for p in range(K)) for m in range(M)]
                F = _mean([Fraction(fp[m], pb.N[m]) if pb.N[m] else None for m in range(M)])
                T = _mean([Fraction(tp[m], pb.P[m]) if pb.P[m] else None for m in range(M)])
                sols.append((F, sum(pb.cost[k] for k in S), len(S), T))
    F0 = min(s[0] for s in sols)
    ok = [s for s in sols if s[0] <= F0 + eps]
    best = min(ok, key=lambda s: (s[1], s[2], s[0], -s[3]))
    return F0, best


def test_milp_against_brute_force():
    """Random problems (4-5 probes, 3-7 patterns, 2 campaigns, some without a positive
    or a negative), every class, delta 0 and 0.25, eps 0 and 0.1: the first stage's
    optimum (mean FPR) and the chosen solution's (cost, probes, mean FPR, mean TPR)
    equal the best of every probe subset and every rule of the class; the lazy pair
    constraints were needed on some of them."""
    need()
    rng = random.Random(7)
    cuts = {"arbitrary": 0, "monotone": 0}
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
                       sum(pb.cost[c] for c in ch.kept), len(ch.kept),
                       _mean([Fraction(tp[m], pb.P[m]) if pb.P[m] else None for m in range(M)]))
                assert got == (F, cost, k, T), (case, cls, delta, eps, got, (F, cost, k, T))
                assert all(tp[m] >= ch.need[m] for m in range(M))
                if cls in cuts:
                    cuts[cls] += ch.cuts
    assert cuts["arbitrary"] > 0 and cuts["monotone"] > 0, cuts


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
    msr 1) + spill (2) when the point has too few free registers; x executions."""
    need()
    pt = point(0x10, free=("r4",), live=())
    c = probe_cost(probe(1, scratch=("r4",), executions=32, instructions=2, nbytes=6), pt)
    assert (c.hot_instructions, c.dynamic, c.static_bytes, c.spill) == (3, 96, 10, False)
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
    assert decision_cost("or", 3, [])["per_call_fault_free"] == 0
    dc = decision_cost("whitelist", 3, [0b011, 0b101])
    assert dc["per_call_fault_free"] == 12 and dc["per_call_worst"] == 12 + 4 + 1
    assert dc["static_instructions"] == 6 + 6 + 1 + 4 + 3 * 8 and dc["ram_bytes"] == 4
    assert decision_cost("subset", 40, [0x12345])["status_words"] == 2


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
    """The rule chosen on one campaign applied to another with the same probes: counts
    per campaign; other probes, or a campaign the first lacks, are refused; a campaign
    the test set lacks is listed as not validated."""
    need()
    train = s3([probe(A), probe(B), probe(C)], [(0x10, "skip", TOY)])
    test = s3([probe(A), probe(B), probe(C)],
              [(0x10, "skip", rows([(2, True, [A, B]), (1, True, [A]), (1, False, [A, B]),
                                    (2, False, [B])]))])
    with tempfile.TemporaryDirectory() as tmp:
        r = cli4.analyse(write(train, tmp), validate=write(test, tmp, "t.json"))
        v = r.validation
        assert v["kind"] == "independent" and v["classes"]["arbitrary"][0]["tp"] == 2
        assert v["classes"]["arbitrary"][0]["fp"] == 1 and v["classes"]["or"][0]["fp"] == 3
        assert v["all_probes_or"][0]["tp"] == 3 and v["all_probes_or"][0]["fp"] == 3
        bad = copy.deepcopy(test)
        bad["probes"][0]["what"] = "other"
        try:
            cli4.analyse(write(train, tmp), validate=write(bad, tmp, "b.json"))
        except Stage4Error as e:
            assert "differs" in str(e)
        else:
            raise AssertionError("other probes accepted")
        two = s3([probe(A), probe(B), probe(C)], [(0x10, "skip", TOY), (0x20, "skip", TOY)])
        try:
            cli4.analyse(write(train, tmp), validate=write(two, tmp, "c.json"))
        except Stage4Error as e:
            assert "not in" in str(e)
        else:
            raise AssertionError("an unknown campaign accepted")
        r = cli4.analyse(write(two, tmp, "c.json"), validate=write(test, tmp, "t.json"))
        assert r.validation["not_validated"] == ["0x20 skip"]
        assert r.validation["classes"]["arbitrary"][1] is None


def test_cross_validation():
    """2-fold by input: each run tested once (the counts add up to the runs), the split
    seeded, the same inputs of every campaign in the same fold."""
    need()
    rng = random.Random(1)
    runs = [(t, rng.random() < 0.4, sorted(rng.sample([A, B, C], rng.randint(0, 2))))
            for t in range(60)]
    d = s3([probe(A), probe(B), probe(C)], [(0x10, "skip", runs), (0x10, "reg-writeback", runs)])
    r = analyse(d, cv_seed=3)
    v = r.validation
    assert v["kind"].startswith("2-fold") and sum(v["inputs"]) == 60
    for cls in ("arbitrary", "monotone", "or"):
        for c in v["classes"][cls]:
            assert c["tp"] + c["fn"] + c["fp"] + c["tn"] == 60
        assert v["classes"][cls][0] == v["classes"][cls][1]      # same runs, same split
    assert analyse(d, cv_seed=3).validation == v
    assert analyse(d, cv_seed=4).validation["inputs"] == v["inputs"]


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
    with one probe (r1's range after subs r1, r1, r2: the output a0), on the test
    campaign too; Stage 3's OR of every probe has false alarms there."""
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
    assert any(c["fp"] > 0 for c in r.validation["all_probes_or"])
    assert r.costs[ch.probes[0]].dynamic < sum(c.dynamic for c in r.costs.values()) / 10


if __name__ == "__main__":
    sys.exit(run_all(globals()))
