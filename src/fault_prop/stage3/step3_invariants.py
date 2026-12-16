"""Step 3 - candidate points and their invariants (Z3).

Candidates. A fault can only show where its effect is: at the fault site and at the
instructions of its forward slice (Stage 2's slice of the program that runs). Every
such instruction that writes general-purpose registers (r0-r12, lr) and does not
branch is a candidate; its candidate registers are the ones it writes (for the regs
fault model also the faulted registers, at the site). The probe point is right after
the instruction. Inside an IT block a probe cannot go there (it would become part of
the block), so the point is right after the block: the registers there, whether or
not each slot ran.

Invariants. Step 2 gives, for every pass of a path through a point, the term of
every register and the path condition. For a candidate register x with passes
(P_i, t_i) the solver works on their union,

        domain  and  (sel = i  ->  P_i and X = t_i)  for every i,

so a model is a valid input and one pass, and finds:

    unsigned interval   [min X, max X], unsigned. The maximum is built from the top
                        bit down: with the best value found so far, a bit it already
                        has is kept, for one it lacks the solver is asked for a value
                        with the same higher bits and that bit set (sat: the model is
                        the new best; unsat: the bit is 0 in the maximum). The
                        minimum is the maximum of ~X.
    signed interval     the same on X xor 2^31.
    known bits          bits that take one value in every pass: one query per bit
                        that no sample or model has shown both ways.
    bit relations       bit i = bit j, or bit i != bit j, in every pass (classes of
                        bits the samples show equal or opposite, proved as chains of
                        consecutive members).
    register relations  x = c + (y << k) or x = c - (y << k), for another register y
                        at the same point (k = 0: equality or a constant difference).

Relations are proposed from samples (valid inputs drawn from the domain, evaluated on
the terms; a sample counts for a pass only if it satisfies the pass's path
condition) and kept only if the solver proves them (the negation is unsat over the
union). Bit relations and known bits that the intervals already imply are marked as
implied (a probe for them would detect nothing more). Unknown values (an external
call's results, a load outside the objects) are free variables, so every invariant
holds whatever they are.

A solver 'unknown' (the per-query timeout) gives up only what it concerns, soundly:
a bound becomes the widest value with the bits decided so far, a bit is not known, a
relation is not kept. The invariant is then marked not tight.

values: the number of 32-bit values inside both intervals with the known bits; its
log2 is the register's free bits, and 32 minus that is the slack a probe can use.
"""
from __future__ import annotations

import math
import random
import re
import time
from dataclasses import dataclass, field

import z3

from ..stage1.step2_lift import FLAG_REGS, Lifted
from ..stage1.step3_cfg import CFG
from ..stage1.step5_slice import run_slice
from ..stage2.step6_monitor import flag_liveness, it_block, reg_liveness
from .step1_load import Domain, Stage2Input, Stage3Error
from .step2_symexec import OBSERVED, Observation, SymResult

MASK = 0xFFFFFFFF
SIGN = 0x80000000
GPRS = [f"r{i}" for i in range(13)] + ["sp", "lr"]
FLAG_LETTER = {"NG": "N", "ZR": "Z", "CY": "C", "OV": "V"}
TIMEOUT_MS = 30000
MAX_PROOFS = 64                  # relation proofs per candidate register
_IT = re.compile(r"^it[te]{0,3}$")
_ELEM = re.compile(r"^(\w+)\[(\d+)\]$")


def signed(v: int) -> int:
    v &= MASK
    return v - (1 << 32) if v & SIGN else v


# ---------------------------------------------------------------------- candidates
@dataclass
class Point:
    key: int                       # the probe follows this instruction (the last slot of
                                   # an IT block for a point after the block)
    text: str
    insns: list[int] = field(default_factory=list)      # candidate instructions it covers
    regs: list[str] = field(default_factory=list)       # candidate registers
    it: int | None = None          # IT instruction, for a point after an IT block
    faults: list[str] = field(default_factory=list)     # faults whose site or slice has it
    site: bool = False             # the site of some fault
    free_regs: list[str] = field(default_factory=list)  # dead right after the point
    live_flags: list[str] = field(default_factory=list) # N Z C V live right after it
    executions: int = 0            # passes over all paths (step 2)


def candidate_points(s2: Stage2Input, lifted: list[Lifted]) -> tuple[dict[int, Point], list[str]]:
    idx = {L.insn.addr: k for k, L in enumerate(lifted)}
    cfg = CFG.build(lifted)
    points: dict[int, Point] = {}
    notes: list[str] = []
    live = lflags = None
    entries = tuple(s2.data.get("entries") or ())
    for f in s2.faults:
        a = f["addr"]
        if a not in idx:
            raise Stage3Error(f"fault {f['label']}: {a:#x} is not an instruction of the program")
        seeds = tuple(f.get("seed_regs") or ())
        res = run_slice(lifted, cfg, idx[a], f["model"], seeds, bool(f.get("noalias")),
                        entry_addrs=entries)
        if live is None:                         # fault-free liveness (any fault's result)
            live = reg_liveness(res)
            lflags = flag_liveness(res, s2.scope, s2.region)
        rec = (f.get("patched") or {}).get("affected")
        aff = rec if rec is not None else [lifted[k].insn.addr for k in res.affected()]
        if not (f.get("patched") or {}).get("reachable", True):
            notes.append(f"fault {f['label']}: not reachable in the program, no candidates")
            continue
        for c in [a] + [x for x in aff if x != a]:
            k = idx[c]
            L = lifted[k]
            if L.kind != "fall" or "pc" in L.reg_writes or _IT.match(L.insn.mnem.lower()):
                continue
            regs = [r for r in OBSERVED if r in L.reg_writes]
            if c == a and f["model"] == "regs":
                regs += [r for r in seeds if r in OBSERVED and r not in regs]
            if not regs:
                continue
            itb = it_block(lifted, k)
            it = None
            key = c
            if itb:
                it = itb.get("it_address")
                if it is None:
                    notes.append(f"{c:#x} ({L.insn.text}): predicated, but no IT instruction "
                                 "found; no probe point")
                    continue
                key = lifted[idx[it] + itb["it_length"]].insn.addr
            p = points.get(key)
            if p is None:
                p = points[key] = Point(key, lifted[idx[key]].insn.text, it=it)
            if c not in p.insns:
                p.insns.append(c)
            p.regs += [r for r in regs if r not in p.regs]
            if f["label"] not in p.faults:
                p.faults.append(f["label"])
            p.site = p.site or c == a
    for p in points.values():
        k = idx[p.key]
        p.insns.sort()
        p.regs.sort(key=OBSERVED.index)
        p.free_regs = [r for r in GPRS if r not in live[k] and r != "sp"]
        p.live_flags = [FLAG_LETTER[f] for f in FLAG_REGS if f in lflags[k]]
    return dict(sorted(points.items())), notes


# ---------------------------------------------------------------------- samples
def _leaves(terms, memo: dict) -> dict:
    """Uninterpreted constants of the terms (a memoised DAG walk), name -> variable."""
    out = {}
    for t in terms:
        stack = [t]
        while stack:
            n = stack.pop()
            k = n.get_id()
            if k in memo:
                continue
            memo[k] = True
            kids = n.children()
            if not kids:
                if z3.is_const(n) and n.decl().kind() == z3.Z3_OP_UNINTERPRETED:
                    out[str(n)] = n
            else:
                stack.extend(kids)
    return out


def _value(dom: Domain, inp: dict, name: str, bits: int, rng: random.Random) -> int:
    m = _ELEM.match(name)
    if name.startswith("base_") and name[5:] in inp["bases"]:
        v = inp["bases"][name[5:]]
    elif m and m.group(1) in inp["elems"]:
        v = inp["elems"][m.group(1)][int(m.group(2))]
    elif name == "lr_at_entry":
        v = inp["regs"]["lr"]
    elif name.startswith("in_") and name[3:] in inp["regs"]:
        v = inp["regs"][name[3:]]
    elif name in ("in_NG", "in_ZR", "in_CY", "in_OV"):
        v = inp["nzcv"] >> {"in_NG": 3, "in_ZR": 2, "in_CY": 1, "in_OV": 0}[name] & 1
    elif name.startswith("in_") and bits == 8:            # Q, GE, ...: 0 or 1
        v = rng.getrandbits(1)
    else:                                                  # unknown values, other bytes
        v = rng.getrandbits(bits)
    return v & ((1 << bits) - 1)


def sample_passes(dom: Domain, sym: SymResult, n: int, seed: int = 21
                  ) -> dict[int, list[dict[str, int]]]:
    """Register values at every pass of every point, for n valid inputs drawn from the
    domain (Domain.sample; unknown values random): point -> [{register: value}], one
    entry per (input, pass) whose path condition the input satisfies."""
    out: dict[int, list[dict[str, int]]] = {}
    if n <= 0 or not sym.observations:
        return out
    terms = [t for o in sym.observations for t in o.regs.values()]
    terms += [c for o in sym.observations for c in o.path]
    leaves = _leaves(terms, {})
    rng = random.Random(seed)
    for _ in range(n):
        inp = dom.sample(rng)
        s = z3.Solver()
        s.add(*[v == _value(dom, inp, name, v.size() if z3.is_bv(v) else 1, rng)
                for name, v in leaves.items() if z3.is_bv(v)])
        if s.check() != z3.sat:
            continue
        m = s.model()
        cache: dict[int, int] = {}

        def ev(t):
            k = t.get_id()
            if k not in cache:
                cache[k] = m.eval(t, model_completion=True).as_long()
            return cache[k]
        for o in sym.observations:
            if all(z3.is_true(m.eval(c, model_completion=True)) for c in o.path):
                out.setdefault(o.key, []).append({r: ev(t) for r, t in o.regs.items()})
    return out


# ---------------------------------------------------------------------- the union
class Canon:
    """Passes up to renaming. In a pass, the elements of each object are renamed in
    the order they first occur (a[9] -> a[~0], a[8] -> a[~1], ...), and so are the
    unconstrained values (unknown..., bytes of objects without elements). Elements
    of one object share one range and are independent, so a renamed pass takes the
    same values as the pass; passes equal after renaming (a loop over an array) are
    one group, and the solver needs one representative per group."""

    def __init__(self, dom: Domain):
        self.dom = dom
        self.obj_of: dict[str, str] = {str(e): o for o, es in dom.elems.items() for e in es}
        self.vars: dict[tuple, object] = {}
        self.constraints: list = []

    def _var(self, kind: str, k: int, width: int):
        key = (kind, k, width)
        v = self.vars.get(key)
        if v is None:
            v = z3.BitVec(f"{kind}[~{k}]" if width == 0 else f"{kind}[~{k}]:{width}", width)
            self.vars[key] = v
            spec = self.dom.objects.get(kind)
            if spec is not None and spec.elem_type:
                lo, hi = spec.elem_range
                self.constraints.append(z3.And(v >= lo, v <= hi) if lo < 0 else
                                        z3.And(z3.UGE(v, lo), z3.ULE(v, hi)))
        return v

    def passes(self, obs: list[Observation], regs: list[str]) -> list[tuple[list, dict]]:
        """[(path condition, {register: term})], one per group of equal renamed passes."""
        groups: dict[tuple, tuple[list, dict]] = {}
        for o in obs:
            terms = [o.regs[r] for r in regs] + list(o.path)
            seen: set[int] = set()
            count: dict[str, int] = {}
            subs = []
            stack = list(reversed(terms))
            while stack:
                n = stack.pop()
                k = n.get_id()
                if k in seen:
                    continue
                seen.add(k)
                kids = n.children()
                if kids:
                    stack.extend(reversed(kids))
                    continue
                if not (z3.is_const(n) and n.decl().kind() == z3.Z3_OP_UNINTERPRETED
                        and z3.is_bv(n)):
                    continue
                name = str(n)
                kind = self.obj_of.get(name)
                if kind is None and (name.startswith("unknown") or ".byte" in name):
                    kind = "free"
                if kind is None:
                    continue
                i = count.get(kind, 0)
                count[kind] = i + 1
                subs.append((n, self._var(kind, i, n.size())))
            ct = [z3.substitute(t, *subs) if subs else t for t in terms]
            key = tuple(t.get_id() for t in ct)
            if key not in groups:
                groups[key] = (ct[len(regs):], dict(zip(regs, ct[:len(regs)])))
        return list(groups.values())


class _Union:
    """Solver over the union of a point's passes (one per group, Canon), for some of
    its registers."""

    def __init__(self, dom: Domain, passes: list[tuple[list, dict]], regs: list[str],
                 timeout_ms: int, extra: list = ()):
        s = z3.Solver()
        s.set("timeout", timeout_ms)
        s.add(*dom.constraints, *extra)
        self.X = {r: z3.BitVec(f"x_{r}", 32) for r in regs}
        if len(passes) == 1:
            path, terms = passes[0]
            s.add(*path, *[self.X[r] == terms[r] for r in regs])
        else:
            w = max(1, (len(passes) - 1).bit_length())
            sel = z3.BitVec("sel", w)
            if len(passes) < 1 << w:
                s.add(z3.ULT(sel, len(passes)))
            for i, (path, terms) in enumerate(passes):
                s.add(z3.Implies(sel == i, z3.And(*path, *[self.X[r] == terms[r] for r in regs])))
        self.s = s
        self.queries = 0
        self.unknowns = 0
        self.values: dict[str, set[int]] = {r: set() for r in regs}   # from the models

    def check(self, *extra):
        self.queries += 1
        r = self.s.check(*extra)
        if r == z3.sat:
            m = self.s.model()
            for name, x in self.X.items():
                self.values[name].add(m.eval(x, model_completion=True).as_long())
            return r, m
        if r == z3.unknown:
            self.unknowns += 1
        return r, None


def _umax(u: _Union, Y, start: int | None, cap: int | None = None) -> tuple[int | None, bool]:
    """Unsigned maximum of the 32-bit term Y over the union (start: a value Y takes,
    or None; cap: a sound upper bound of Y, or None); (bound, tight). A prefix above
    cap needs no query. On 'unknown' the bound is the widest value with the bits
    decided so far (sound, not tight). None if the union is empty."""
    best = start
    if best is None:
        r, m = u.check()
        if r == z3.unsat:
            return None, True
        if r == z3.unknown:
            return MASK, False
        best = m.eval(Y, model_completion=True).as_long()
    for b in range(31, -1, -1):
        if best >> b & 1:
            continue
        want = ((best >> (b + 1)) << 1) | 1
        if cap is not None and want << b > cap:
            continue                             # above the sound bound: the bit is 0
        r, m = u.check(z3.Extract(31, b, Y) == z3.BitVecVal(want, 32 - b))
        if r == z3.sat:
            best = m.eval(Y, model_completion=True).as_long()
        elif r == z3.unknown:
            return (want << b) | ((1 << b) - 1), False
    return best, True


# ---------------------------------------------------------------------- intervals
def _norm(iv, w: int, signed_: bool):
    """The same residues mod 2^w as an interval inside [0, 2^w) (or the signed range),
    or None if they wrap around its end."""
    if iv is None:
        return None
    lo, hi = iv
    off = (1 << (w - 1)) if signed_ else 0
    k = (lo + off) >> w
    if (hi + off) >> w != k:
        return None
    return lo - (k << w), hi - (k << w)


def _hull(a, b, w: int):
    """Smallest interval holding the residues of both (shifting b by 2^w if that helps)."""
    if a is None or b is None:
        return None
    best = None
    for k in (-1, 0, 1):
        lo, hi = min(a[0], b[0] + (k << w)), max(a[1], b[1] + (k << w))
        if hi - lo < 1 << w and (best is None or hi - lo < best[1] - best[0]):
            best = (lo, hi)
    return best


class Intervals:
    """Interval arithmetic over Z3 bit-vector terms (abstract interpretation): for a
    term of width w, an integer interval [lo, hi] (hi - lo < 2^w) holding a
    representative of every value the term takes, for every input of the domain
    (path conditions ignored: sound, maybe wide), or None (any value). Input ranges:
    elements, registers with a range, flags, and object bases (inside the memory).

    Beside the interval, a term that is linear in the inputs (add, sub, negation,
    multiplication and left shift by constants, extensions that cannot wrap) keeps
    its affine form c0 + sum c_i * v_i; its interval is then exact over the input
    ranges (each input counted once: (2a + 1) * 63 - (2a + 1) is 124a + 62, not the
    difference of two independent intervals)."""

    def __init__(self, dom: Domain):
        self.memo: dict[int, tuple] = {}
        self.var: dict[str, tuple[int, int]] = {}
        mlo, mhi = min(r[0] for r in dom.memory), max(r[1] for r in dom.memory)
        for o, spec in dom.objects.items():
            self.var[f"base_{o}"] = (mlo, mhi - spec.size + 1)
            if spec.elem_type:
                for i in range(spec.count):
                    self.var[f"{o}[{i}]"] = spec.elem_range
        for r, spec in dom.registers.items():
            if isinstance(spec, tuple):
                self.var[f"in_{r}"] = spec
        for f in ("NG", "ZR", "CY", "OV", "Q", "GE1", "GE2", "GE3", "GE4", "TB"):
            self.var[f"in_{f}"] = (0, 1)

    def of(self, t):
        return self._get(t)[0]

    def _get(self, t):
        memo = self.memo
        stack = [t]
        while stack:
            n = stack[-1]
            k = n.get_id()
            if k in memo:
                stack.pop()
                continue
            kids = [c for c in n.children() if z3.is_bv(c)]
            todo = [c for c in kids if c.get_id() not in memo]
            if todo:
                stack.extend(todo)
                continue
            stack.pop()
            memo[k] = self._node(n, [memo[c.get_id()] for c in kids]) if z3.is_bv(n) \
                else (None, None)
        return memo[t.get_id()]

    def _aff_iv(self, aff):
        if aff is None:
            return None
        c0, terms = aff
        lo = hi = c0
        for name, c in terms:
            r = self.var.get(name)
            if r is None:
                return None
            lo += min(c * r[0], c * r[1])
            hi += max(c * r[0], c * r[1])
        return (lo, hi)

    @staticmethod
    def _lin(parts):
        """Sum of (scale, affine) parts, or None."""
        c0, acc = 0, {}
        for k, a in parts:
            if a is None:
                return None
            c0 += k * a[0]
            for name, c in a[1]:
                acc[name] = acc.get(name, 0) + k * c
        return (c0, tuple(sorted((n_, c) for n_, c in acc.items() if c)))

    def _node(self, n, ch):
        w = n.size()
        if z3.is_bv_value(n):
            v = n.as_long()
            return (v, v), (v, ())
        kind = n.decl().kind()
        if kind == z3.Z3_OP_UNINTERPRETED and not n.children():
            r = self.var.get(str(n))
            return (r if r is not None and r[1] - r[0] < 1 << w else None), (0, ((str(n), 1),))
        ivs = [c[0] for c in ch]
        affs = [c[1] for c in ch]
        kids = n.children()
        r, aff = None, None

        def const(i):
            """Child i's value if it has one value (unsimplified constants too)."""
            a = ivs[i] if i < len(ivs) else None
            if a is None or a[0] != a[1]:
                return None
            return a[0] % (1 << kids[i].size())
        if kind == z3.Z3_OP_BADD:
            aff = self._lin([(1, a) for a in affs])
            if all(c is not None for c in ivs):
                r = (sum(c[0] for c in ivs), sum(c[1] for c in ivs))
        elif kind == z3.Z3_OP_BSUB:
            aff = self._lin([(1, affs[0]), (-1, affs[1])])
            if all(c is not None for c in ivs):
                r = (ivs[0][0] - ivs[1][1], ivs[0][1] - ivs[1][0])
        elif kind == z3.Z3_OP_BNEG:
            aff = self._lin([(-1, affs[0])])
            if ivs[0] is not None:
                r = (-ivs[0][1], -ivs[0][0])
        elif kind == z3.Z3_OP_BNOT:
            aff = self._lin([(-1, affs[0]), (-1, (1, ()))])
            if ivs[0] is not None:
                r = (-ivs[0][1] - 1, -ivs[0][0] - 1)
        elif kind == z3.Z3_OP_BMUL:
            consts = [a for a in affs if a is not None and not a[1]]
            if len(consts) >= len(affs) - 1:
                k = 1
                for a in consts:
                    k *= a[0]
                rest = [a for a in affs if a is None or a[1]]
                aff = self._lin([(k, rest[0] if rest else (1, ()))])
            if all(c is not None for c in ivs):
                r = ivs[0]
                for c in ivs[1:]:
                    ps = [r[0] * c[0], r[0] * c[1], r[1] * c[0], r[1] * c[1]]
                    r = (min(ps), max(ps))
        elif kind == z3.Z3_OP_BSHL and const(1) is not None:
            k = const(1)
            if k >= w:
                return (0, 0), (0, ())
            aff = self._lin([(1 << k, affs[0])])
            if ivs[0] is not None:
                r = (ivs[0][0] << k, ivs[0][1] << k)
        elif kind == z3.Z3_OP_BLSHR and const(1) is not None:
            k = const(1)
            a = _norm(ivs[0], w, False) or (0, (1 << w) - 1)
            r = (0, 0) if k >= w else (a[0] >> k, a[1] >> k)
        elif kind == z3.Z3_OP_BASHR and const(1) is not None:
            k = min(const(1), w - 1)
            a = _norm(ivs[0], w, True) or (-(1 << (w - 1)), (1 << (w - 1)) - 1)
            r = (a[0] >> k, a[1] >> k)
        elif kind in (z3.Z3_OP_SIGN_EXT, z3.Z3_OP_ZERO_EXT):
            wc = kids[0].size()
            sg = kind == z3.Z3_OP_SIGN_EXT
            full = (-(1 << (wc - 1)), (1 << (wc - 1)) - 1) if sg else (0, (1 << wc) - 1)
            r = _norm(ivs[0], wc, sg) or full
            ai = self._aff_iv(affs[0])
            if ai is not None and full[0] <= ai[0] and ai[1] <= full[1]:
                aff = affs[0]                 # the value cannot wrap: the form holds
        elif kind == z3.Z3_OP_EXTRACT:
            h, l = n.params()
            if l == 0:
                r, aff = ivs[0], affs[0]      # low bits: the same residues
            else:
                a = _norm(ivs[0], kids[0].size(), False)
                if a is not None:
                    r = (a[0] >> l, a[1] >> l)
        elif kind == z3.Z3_OP_CONCAT:
            r = (0, 0)
            for c, kid in zip(ivs, kids):
                a = _norm(c, kid.size(), False) or (0, (1 << kid.size()) - 1)
                r = ((r[0] << kid.size()) + a[0], (r[1] << kid.size()) + a[1])
        elif kind == z3.Z3_OP_BAND:
            his = [a[1] for a in (_norm(c, w, False) for c in ivs) if a is not None]
            if his:
                r = (0, min(his))
        elif kind in (z3.Z3_OP_BOR, z3.Z3_OP_BXOR):
            us = [_norm(c, w, False) for c in ivs]
            if all(a is not None for a in us):
                top = (1 << max(a[1] for a in us).bit_length()) - 1
                r = (max(a[0] for a in us) if kind == z3.Z3_OP_BOR else 0, top)
        elif kind == z3.Z3_OP_BUREM and const(1):
            r = (0, const(1) - 1)
        elif kind == z3.Z3_OP_BUDIV and const(1):
            a = _norm(ivs[0], w, False) or (0, (1 << w) - 1)
            d = const(1)
            r = (a[0] // d, a[1] // d)
        elif kind == z3.Z3_OP_ITE:
            r = _hull(ivs[0], ivs[1], w)
        ai = self._aff_iv(aff)
        if ai is not None and ai[1] - ai[0] < 1 << w:
            if r is None or ai[1] - ai[0] <= r[1] - r[0]:
                r = ai
        if r is not None and r[1] - r[0] >= 1 << w:
            r = None
        return r, aff

    def union(self, terms, signed_: bool):
        """Interval (signed or unsigned values) of every term together, or None."""
        out = None
        for t in terms:
            a = _norm(self.of(t), t.size(), signed_)
            if a is None:
                return None
            out = a if out is None else (min(out[0], a[0]), max(out[1], a[1]))
        return out


# ---------------------------------------------------------------------- value sets
def arcs_to_intervals(s: tuple[int, int], u: tuple[int, int]) -> list[tuple[int, int]]:
    """Unsigned intervals of the 32-bit values inside the signed interval s and the
    unsigned interval u."""
    lo, hi = s
    if lo < 0 <= hi:
        sv = [(0, hi), (lo & MASK, MASK)]
    else:
        sv = [(lo & MASK, hi & MASK)]
    out = []
    for a, b in sv:
        x, y = max(a, u[0]), min(b, u[1])
        if x <= y:
            out.append((x, y))
    return sorted(out)


def _count_le(n: int, mask: int, value: int) -> int:
    """Values v in [0, n] with v & mask == value (digit DP over the 32 bits)."""
    if n < 0:
        return 0
    total = 0
    for b in range(31, -1, -1):
        free_below = sum(1 for j in range(b) if not mask >> j & 1)
        if n >> b & 1:
            if not mask >> b & 1 or not value >> b & 1:          # bit b = 0 is allowed
                total += 1 << free_below
            if mask >> b & 1 and not value >> b & 1:              # bit b = 1 is not
                return total
        elif mask >> b & 1 and value >> b & 1:                    # needs 1, n has 0
            return total
    return total + 1


def count_values(s: tuple[int, int], u: tuple[int, int], mask: int, value: int) -> int:
    return sum(_count_le(b, mask, value) - _count_le(a - 1, mask, value)
               for a, b in arcs_to_intervals(s, u))


class Box:
    """The 32-bit values an invariant allows (intervals and known bits), for the check
    whether another property follows from it."""

    def __init__(self, s: tuple[int, int], u: tuple[int, int], mask: int = 0, value: int = 0):
        self.V = z3.BitVec("v", 32)
        self.s = z3.Solver()
        V = self.V
        self.s.add(V >= s[0], V <= s[1], z3.UGE(V, u[0]), z3.ULE(V, u[1]))
        if mask:
            self.s.add(V & mask == value)

    def implies(self, prop) -> bool:
        """prop(V) holds for every value of the box (its negation is unsat)."""
        return self.s.check(z3.Not(prop(self.V))) == z3.unsat


# ---------------------------------------------------------------------- invariants
@dataclass
class Relation:
    other: str                     # register y
    sign: int                      # x = c + sign * (y << shift)  (mod 2^32)
    shift: int
    const: int

    def text(self, x: str) -> str:
        y = self.other if self.shift == 0 else f"({self.other} << {self.shift})"
        c = signed(self.const)
        if self.sign > 0:
            return f"{x} = {y}" + (f" + {c}" if c > 0 else f" - {-c}" if c < 0 else "")
        return f"{x} = {c} - {y}"

    def holds(self, x: int, y: int) -> bool:
        return (x - self.sign * (y << self.shift) - self.const) & MASK == 0


@dataclass
class Invariant:
    key: int
    reg: str
    executions: int
    signed: tuple[int, int]
    unsigned: tuple[int, int]
    known_mask: int = 0
    known_value: int = 0
    implied_mask: int = 0          # known bits the intervals already imply
    bit_relations: list[tuple[int, int, bool]] = field(default_factory=list)  # (i, j, equal)
    relations: list[Relation] = field(default_factory=list)
    tight: bool = True             # no solver 'unknown' widened anything
    unknown_inputs: bool = False   # its terms or paths involve unknown values
    values: int = 1 << 32
    samples: int = 0               # (input, pass) samples at the point
    queries: int = 0

    @property
    def free_bits(self) -> float:
        return math.log2(self.values) if self.values else 0.0

    @property
    def slack(self) -> float:
        return 32 - self.free_bits

    @property
    def trivial(self) -> bool:
        return (self.values == 1 << 32 and not self.bit_relations and not self.relations)


def _unknown_vars(obs: list[Observation], reg: str, memo: dict) -> bool:
    terms = [o.regs[reg] for o in obs] + [c for o in obs for c in o.path]
    return any(n.startswith("unknown") for n in _leaves(terms, memo))


def _bounds(u: _Union, X, xs: list[int], terms: list, ivs: Intervals) -> tuple[tuple, tuple, bool]:
    """(signed interval, unsigned interval, tight). Interval arithmetic gives sound
    bounds; a bound some pass reaches (one sat query) is exact. Otherwise the bitwise
    search of _umax, keeping the tighter of the two. The unsigned interval follows
    from the signed one when that does not hold 0; when it does, the unsigned order
    wraps inside the values and the unsigned interval could only exclude values next
    to 0 that the signed one allows, so it is the abstract one if a pass reaches both
    ends, else not searched ([0, 2^32 - 1])."""
    if u.check()[0] == z3.unsat:
        raise Stage3Error("no valid input reaches the point (inconsistent path condition)")
    tight = True
    a_s = ivs.union(terms, True)
    out = {}
    for name in ("smax", "smin"):
        ab = None if a_s is None else (a_s[1] if name == "smax" else a_s[0])
        if ab is not None and u.check(X == (ab & MASK))[0] == z3.sat:
            out[name] = ab
            continue
        if name == "smax":
            Y, back, fwd = X ^ SIGN, (lambda m: signed(m ^ SIGN)), (lambda v: v ^ SIGN)
        else:
            Y, back, fwd = (~(X ^ SIGN), (lambda m: signed((~m & MASK) ^ SIGN)),
                            (lambda v: ~(v ^ SIGN)))
        start = max(fwd(v) & MASK for v in xs) if xs else None
        m, t = _umax(u, Y, start, None if ab is None else fwd(ab & MASK) & MASK)
        v = back(m)
        if ab is not None:
            v = min(v, ab) if name == "smax" else max(v, ab)
        out[name] = v
        tight = tight and t
    smin, smax = out["smin"], out["smax"]
    if smin >= 0 or smax < 0:
        return (smin, smax), (smin & MASK, smax & MASK), tight
    a_u = ivs.union(terms, False)
    if a_u is not None and all(u.check(X == v)[0] == z3.sat for v in a_u):
        return (smin, smax), a_u, tight
    return (smin, smax), (0, MASK), tight


def register_invariant(dom: Domain, key: int, reg: str, obs: list[Observation],
                       samples: list[dict[str, int]], timeout_ms: int = TIMEOUT_MS,
                       ivs: Intervals | None = None, canon: Canon | None = None) -> Invariant:
    canon = canon or Canon(dom)
    u = _Union(dom, canon.passes(obs, [reg]), [reg], timeout_ms, canon.constraints)
    X = u.X[reg]
    xs = [d[reg] for d in samples]
    ivs = ivs or Intervals(dom)
    try:
        (smin, smax), (umin, umax), tight = _bounds(u, X, xs, [o.regs[reg] for o in obs], ivs)
    except Stage3Error as e:
        raise Stage3Error(f"{key:#x} {reg}: {e}")
    # known bits: the ones no sample or model shows both ways, then the solver
    seen = set(xs) | u.values[reg]
    ones = zeros = 0
    for v in seen:
        ones |= v
        zeros |= ~v & MASK
    kmask = kval = 0
    box0 = Box((smin, smax), (umin, umax))
    for b in range(32):
        one, zero = ones >> b & 1, zeros >> b & 1
        if one and zero:
            continue
        cand = 1 if one else 0
        if box0.implies(lambda V, b=b, c=cand: z3.Extract(b, b, V) == c):
            kmask |= 1 << b                       # the intervals imply it: no query
            kval |= cand << b
            continue
        r, mm = u.check(z3.Extract(b, b, X) != cand)
        if r == z3.unsat:
            kmask |= 1 << b
            kval |= cand << b
        elif r == z3.unknown:
            tight = False
        else:
            for v in u.values[reg]:
                ones |= v
                zeros |= ~v & MASK
    inv = Invariant(key, reg, len(obs), (smin, smax), (umin, umax), kmask, kval,
                    tight=tight, samples=len(xs))
    for b in range(32):
        if kmask >> b & 1 and box0.implies(lambda V, b=b: z3.Extract(b, b, V) == (kval >> b & 1)):
            inv.implied_mask |= 1 << b
    # bit relations among the bits that are not known: classes of bits the samples
    # show equal or opposite (union-find with parity), each proved as a chain of
    # consecutive members (by transitivity the chain holds iff every pair holds)
    vals = sorted(set(xs))
    if len(vals) >= 2:
        box = Box(inv.signed, inv.unsigned, kmask, kval)
        free = [b for b in range(32) if not kmask >> b & 1]
        parent = {b: (b, 0) for b in free}            # bit -> (parent, parity to it)

        def find(b):
            p, par = parent[b]
            if p == b:
                return b, 0
            r, rp = find(p)
            parent[b] = (r, par ^ rp)
            return r, par ^ rp
        for i in free:
            for j in free:
                if j >= i:
                    continue
                d = {(v >> i & 1) ^ (v >> j & 1) for v in vals}
                if len(d) == 1:
                    (ri, pi), (rj, pj) = find(i), find(j)
                    if ri != rj:
                        parent[ri] = (rj, pi ^ pj ^ d.pop())
        classes: dict[int, list[tuple[int, int]]] = {}
        for b in free:
            r, par = find(b)
            classes.setdefault(r, []).append((b, par))
        proofs = 0
        for members in classes.values():
            members.sort()
            for (j, pj), (i, pi) in zip(members, members[1:]):
                eq = pi == pj

                def rel(V, i=i, j=j, eq=eq):
                    a, b = z3.Extract(i, i, V), z3.Extract(j, j, V)
                    return a == b if eq else a != b
                if box.implies(rel):
                    continue
                if proofs >= MAX_PROOFS:
                    break
                proofs += 1
                a, b = z3.Extract(i, i, X), z3.Extract(j, j, X)
                r, _ = u.check(a != b if eq else a == b)
                if r == z3.unsat:
                    inv.bit_relations.append((i, j, eq))
                elif r == z3.unknown:
                    inv.tight = False
        inv.bit_relations.sort(key=lambda x: (x[0] - x[1], x[1]))
    inv.queries = u.queries
    inv.tight = inv.tight and tight
    inv.values = count_values(inv.signed, inv.unsigned, kmask, kval)
    return inv


def _relations(dom: Domain, inv: Invariant, obs: list[Observation], samples: list[dict],
               timeout_ms: int, skip: set, canon: Canon) -> None:
    """Register relations x = c +- (y << k) at the point, proposed by the samples and
    proved by the solver; at most one per other register y."""
    x = inv.reg
    xs = [d[x] for d in samples]
    if len(set(xs)) < 2:
        return
    proofs = 0
    for y in OBSERVED:
        if y == x or (y, x) in skip:
            continue
        pairs = sorted({(d[x], d[y]) for d in samples})
        if len({p[1] for p in pairs}) < 2:          # y constant: x would be constant too
            continue
        found = None
        for k in range(32):
            for sign in (1, -1):
                c = {(xv - sign * (yv << k)) & MASK for xv, yv in pairs}
                if len(c) == 1:
                    found = Relation(y, sign, k, c.pop())
                    break
            if found:
                break
        if found is None:
            continue
        if proofs >= MAX_PROOFS:
            break
        proofs += 1
        u = _Union(dom, canon.passes(obs, [x, y]), [x, y], timeout_ms, canon.constraints)
        X, Y = u.X[x], u.X[y]
        r, _ = u.check(X - found.sign * (Y << found.shift) != found.const)
        inv.queries += u.queries
        if r == z3.unsat:
            inv.relations.append(found)
            skip.add((x, y))
        elif r == z3.unknown:
            inv.tight = False


@dataclass
class Invariants:
    by_reg: dict[tuple[int, str], Invariant]
    samples: int                   # valid inputs drawn
    seconds: float = 0.0
    queries: int = 0
    notes: list[str] = field(default_factory=list)


def invariants(dom: Domain, sym: SymResult, points: dict[int, Point], samples: int = 32,
               seed: int = 21, timeout_ms: int = TIMEOUT_MS, progress=None) -> Invariants:
    t0 = time.time()
    by_key: dict[int, list[Observation]] = {}
    for o in sym.observations:
        by_key.setdefault(o.key, []).append(o)
    for p in points.values():
        p.executions = len(by_key.get(p.key, []))
    smp = sample_passes(dom, sym, samples, seed)
    out: dict[tuple[int, str], Invariant] = {}
    notes = []
    memo: dict = {}
    ivs = Intervals(dom)
    canon = Canon(dom)
    q = 0
    for p in points.values():
        obs = by_key.get(p.key, [])
        if not obs:
            notes.append(f"{p.key:#x} ({p.text}): never executes from this entry, no invariant")
            continue
        skip: set = set()
        for reg in p.regs:
            inv = register_invariant(dom, p.key, reg, obs, smp.get(p.key, []), timeout_ms, ivs,
                                     canon)
            _relations(dom, inv, obs, smp.get(p.key, []), timeout_ms, skip, canon)
            inv.unknown_inputs = _unknown_vars(obs, reg, memo)
            if not inv.tight:
                notes.append(f"{p.key:#x} {reg}: the solver timed out on some query; the "
                             "invariant is sound but not tight")
            out[(p.key, reg)] = inv
            q += inv.queries
            if progress:
                progress(p.key, reg)
    return Invariants(out, samples, time.time() - t0, q, notes)
