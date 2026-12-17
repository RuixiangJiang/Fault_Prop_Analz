"""Step 4 - probes: flag-setting checks built from the invariants, and the benign
flag set of each (Z3).

A probe is a short instruction sequence placed at a point (step 3) that ends in a
flag-setting instruction; the flags it observes are compared with its benign set,
the flag values it shows in every fault-free run with a valid input. Template library
(x: the candidate register; t, u: scratch registers):

    invariant             probe                                          observes
    x = v (constant)      cmp x, #v                                      Z
    range [lo, hi]        sub t, x, #lo ; cmp t, #(hi - lo)              C Z
      (signed or unsigned: the interval is an arc of the 32-bit circle, and x - lo
      moves it to [0, hi - lo], an unsigned compare)
    signed lower bound    cmp x, #lo                                     N V
    signed upper bound    cmp x, #hi                                     N Z V
    unsigned lower bound  cmp x, #lo                                     C
    unsigned upper bound  cmp x, #hi                                     C Z
    known bits, all 0     tst x, #M                                      Z
    known bits, mixed     eor t, x, #P ; tst t, #M                       Z
    one known bit         tst x, #(1 << b)                               Z
    bit relations         eor t, x, x, lsr #d ; [eor t, t, #D] ;         Z
      (bit j+d = bit j     tst t, #M   (bit j of t is bit j xor bit j+d; D flips the
       or != bit j)                     bits that must differ)
    register relation     cmp x, y, lsl #k        (x = y << k)           Z
                          cmn x, y, lsl #k        (x = -(y << k))        Z
                          sub t, x, y, lsl #k ; cmp t, #c                Z
                          add t, x, y, lsl #k ; cmp t, #c                Z
    flags (passive)       none: the program's own flags at a point whose  N Z C V
                          instruction writes one (cmp r0, #0 with r0 = 0 is nZCv;
                          a fault that only flips Z shows here)

sp cannot be an operand of tst, eor or a shifted register (UNPREDICTABLE), so a probe
that reads sp starts with mov v, sp and reads the copy.

Two sets (--probe-mode; Probe.family): the original probes check whole registers
and every flag; the projected (output-sensitive) ones only what can reach the
outputs (outbits.py, Point.out_bits / out_flags); combined builds both, a probe that
is the same in both once (family both). Projected: a register none of whose bits
count gets no probe of its own; one with fewer is checked on its projection, put
into a scratch register v first (lsl.w v, x, #(32 - w) for a field from bit 0; lsr.w
v, x, #lo ; lsl.w v, v, #lo for one up to bit 31; ubfx v, x, #lo, #w ; lsl.w v, v,
#(32 - w) otherwise; and.w / bic.w / movw, movt, and.w for a mask with holes), with
the templates on its invariant (Invariant.out); a projected value that takes every
value gets none. A register relation x = c +- (y << k) checks x with y as the
reference, whatever y's own bits: as is when every bit of x counts, else on the kept
bits of x (projected_relation_spec: z into t, eor with x, test of the kept bits).
Both directions of two related candidate registers are relations of their own; two
relation specs with the same relation_check (they flag the same register values) are
built once, in the union of their sets. A passive probe observes only the flags that
can reach the outputs, and there is none where no flag can. --probe-mode original
computes no output-sensitive bit: every probe is original.

A probe is built only for what the invariant does not already give through another
probe of the same register: bounds only for a side that is not the end of the
32-bit range, the unsigned interval only if it excludes values the signed one
allows (and the reverse), known bits only if the intervals do not imply them, bit
relations only if the intervals and known bits do not imply them. Each range also
gets its one-sided probes (one instruction, no scratch), so step 6 can score both
forms for Stage 4. A single known bit uses tst (Z), which needs no scratch
register (lsrs would).

Constants. #K must be a Thumb-2 modified immediate; otherwise cmn #-K if that one
is, for subtraction subw/addw (0-4095), else movw/movt into a scratch register. A
mask is split into 8-bit windows unless it and every pattern taken from it (known
ones, bits that must differ) are modified immediates: 0x01010101 is one, its subset
0x00010101 is not; every subset of an 8-bit window is.

Every active probe is assembled with GNU as and lifted to P-code (Stage 1). Its
benign set is enumerated by the solver over the union of the point's passes (step
3): the observed flags of the probe's P-code applied to the registers' terms, until
no other value is satisfiable; a passive probe's set is the recorded N:Z:C:V itself,
and a fault may leave any of its 16 values. The set is complete by construction, whatever the
template intended. The campaign evaluates probes in Python; each Python function is
checked against the probe's P-code on edge-case and random register values before
use (a mismatch stops Stage 3). A probe whose benign set holds every flag value its
last instruction can produce detects nothing and is dropped.

Check: when the benign set is exactly where some condition code holds (among the
flag values the last instruction can produce), a run-time check is one branch to a
fault handler on the inverse condition (bhi, bne, ...); otherwise it needs mrs and a
lookup of the 16-bit benign mask. The exact set can be stricter than the template's
condition (cmp x, #hi never overflows when x also has a lower bound), so such a
probe gets a second entry, its branch form: the same instructions with the template's
condition (le for an upper bound: bgt to the handler) as benign set, if that holds on
every benign value, else the sound condition that holds on the fewest values. Both
are scored; Stage 4 chooses.

Cost data for Stage 4 (Stage 3 itself ignores cost): instructions and bytes,
scratch registers needed and whether that many are free after the point, the flags
the probe overwrites that are live after the point (they need saving), and the
point's executions.
"""
from __future__ import annotations

import random
import re
import time
from dataclasses import dataclass, field
from typing import Callable

import z3

from ..stage1.step1_listing import ListingError
from ..stage1.step2_lift import FLAG_REGS
from ..stage2.step3_encode import assemble
from .step1_load import Domain, Stage3Error
from .step2_symexec import Observation, SymExec, SymResult, _State
from .step3_invariants import (MASK, Canon, Invariant, Invariants, Point, Projection,
                               Relation, count_values)

INT_MIN, INT_MAX = -(1 << 31), (1 << 31) - 1
FLAG_ORDER = "NZCV"
BIT = {"N": 8, "Z": 4, "C": 2, "V": 1}
FALLBACK_SCRATCH = ["r12", "r11", "r10", "r9", "r8", "r7", "r6", "r5", "r4", "r3", "r2",
                    "r1", "r0", "lr"]
CONDS = {    # condition -> (flags it reads, holds(n, z, c, v))
    "eq": ("Z", lambda n, z, c, v: z), "ne": ("Z", lambda n, z, c, v: not z),
    "cs": ("C", lambda n, z, c, v: c), "cc": ("C", lambda n, z, c, v: not c),
    "mi": ("N", lambda n, z, c, v: n), "pl": ("N", lambda n, z, c, v: not n),
    "vs": ("V", lambda n, z, c, v: v), "vc": ("V", lambda n, z, c, v: not v),
    "hi": ("CZ", lambda n, z, c, v: c and not z), "ls": ("CZ", lambda n, z, c, v: not c or z),
    "ge": ("NV", lambda n, z, c, v: n == v), "lt": ("NV", lambda n, z, c, v: n != v),
    "gt": ("NZV", lambda n, z, c, v: not z and n == v),
    "le": ("NZV", lambda n, z, c, v: z or n != v)}
INVERSE = {"eq": "ne", "ne": "eq", "cs": "cc", "cc": "cs", "mi": "pl", "pl": "mi",
           "vs": "vc", "vc": "vs", "hi": "ls", "ls": "hi", "ge": "lt", "lt": "ge",
           "gt": "le", "le": "gt"}


def flags_text(v: int, observe: str) -> str:
    """Observed flags of a 4-bit N:Z:C:V value: upper case = set ('Cz')."""
    return "".join(f if v & BIT[f] else f.lower() for f in observe)


def thumb_imm(v: int) -> bool:
    """v is a Thumb-2 modified immediate (ThumbExpandImm)."""
    v &= MASK
    if v <= 0xFF:
        return True
    b0, b1 = v & 0xFF, (v >> 8) & 0xFF
    if v == b0 * 0x00010001 or v == b1 * 0x01000100 or v == b0 * 0x01010101:
        return True
    hs, ls = v.bit_length() - 1, (v & -v).bit_length() - 1
    return hs - ls <= 7                  # an 8-bit window [hs - 7, hs], hs >= 8


def chunks(m: int, subs=()) -> list[int]:
    """Split mask m into parts that are Thumb-2 modified immediates together with each
    of their sub-masks s & part (s in subs): m itself if it and every s & m are, else
    8-bit windows (every subset of an 8-bit window is a modified immediate; a subset
    of an encodable mask need not be: 0x00010101 of 0x01010101)."""
    if not m:
        return []
    if thumb_imm(m) and all(thumb_imm(x & m) for x in subs):
        return [m]
    out = []
    while m:
        lo = (m & -m).bit_length() - 1
        c = m & (0xFF << lo)
        out.append(c)
        m &= ~c
    return out


def _h(v: int) -> str:
    v &= MASK
    return f"#{v}" if v < 10 else f"#{v:#x}"


# ---------------------------------------------------------------------- Python flags
def _cmp(a: int, b: int) -> int:
    r = (a - b) & MASK
    return (r >> 31) << 3 | (r == 0) << 2 | (a >= b) << 1 | (((a ^ b) & (a ^ r)) >> 31)


def _cmn(a: int, b: int) -> int:
    s = a + b
    r = s & MASK
    return (r >> 31) << 3 | (r == 0) << 2 | (s >> 32) << 1 | ((~(a ^ b) & (a ^ r)) >> 31 & 1)


def _tst(a: int, m: int) -> int:
    r = a & m
    return (r >> 31) << 3 | (r == 0) << 2


# ---------------------------------------------------------------------- templates
@dataclass
class Spec:
    """A probe before assembly: lines use {t} and {u} for scratch registers."""
    kind: str
    reg: str
    what: str
    lines: list[str]
    observe: str
    reads: tuple[str, ...]
    fn: Callable                   # register values (reads order) -> N:Z:C:V
    other: str | None = None
    intent: str | None = None      # the condition the template means (benign side)
    check: tuple | None = None     # a relation's condition, the same for two specs that
                                   # flag the same register values (relation_check)

    @property
    def scratch(self) -> int:
        return sum(1 for s in ("{t}", "{u}", "{v}") if any(s in x for x in self.lines))


def _vs_const(src: str, K: int, tmp: str) -> tuple[list[str], Callable]:
    """Lines comparing src with K (flags of src - K, or of src + -K for cmn); fn(s)."""
    K &= MASK
    if thumb_imm(K):
        return [f"cmp {src}, {_h(K)}"], lambda s: _cmp(s, K)
    n = -K & MASK
    if thumb_imm(n):
        return [f"cmn {src}, {_h(n)}"], lambda s: _cmn(s, n)
    lines = [f"movw {tmp}, {_h(K & 0xFFFF)}"] + ([f"movt {tmp}, {_h(K >> 16)}"] if K >> 16 else [])
    return lines + [f"cmp {src}, {tmp}"], lambda s: _cmp(s, K)


def _minus_const(x: str, lo: int) -> tuple[list[str], Callable, str]:
    """Lines putting x - lo into {t} (none if lo = 0); fn(x) -> the difference; the
    register holding it."""
    L = lo & MASK
    if L == 0:
        return [], lambda v: v, x
    n = -L & MASK
    if thumb_imm(L):
        lines = [f"sub.w {{t}}, {x}, {_h(L)}"]
    elif thumb_imm(n):
        lines = [f"add.w {{t}}, {x}, {_h(n)}"]
    elif L <= 4095:
        lines = [f"subw {{t}}, {x}, {_h(L)}"]
    elif n <= 4095:
        lines = [f"addw {{t}}, {x}, {_h(n)}"]
    else:
        lines = [f"movw {{t}}, {_h(L & 0xFFFF)}", f"movt {{t}}, {_h(L >> 16)}",
                 f"sub.w {{t}}, {x}, {{t}}"]
    return lines, lambda v: (v - L) & MASK, "{t}"


def _range(x: str, lo: int, hi: int, what: str, kind: str) -> Spec:
    pre, f1, src = _minus_const(x, lo)
    K = (hi - lo) & MASK
    cmp_, f2 = _vs_const(src, K, "{u}" if src == "{t}" else "{t}")
    return Spec(kind, x, what, pre + cmp_, "CZ", (x,), lambda v: f2(f1(v)), intent="ls")


def _bound(x: str, K: int, observe: str, what: str, kind: str, intent: str) -> Spec:
    lines, f = _vs_const(x, K, "{t}")
    return Spec(kind, x, what, lines, observe, (x,), f, intent=intent)


def _shifted(y: str, k: int) -> str:
    return y if k == 0 else f"{y}, lsl #{k}"


def specs_for(inv: Invariant) -> list[Spec]:
    """Probe specs for one register's invariant (see the module docstring)."""
    x = inv.reg
    (slo, shi), (ulo, uhi) = inv.signed, inv.unsigned
    out: list[Spec] = []
    if slo == shi:                                          # one value
        lines, f = _vs_const(x, slo, "{t}")
        return [Spec("equal", x, f"{x} = {slo}", lines, "Z", (x,), f)]
    full_s = (slo, shi) == (INT_MIN, INT_MAX)
    full_u = (ulo, uhi) == (0, MASK)
    n_s = count_values((slo, shi), (0, MASK), 0, 0)
    n_u = count_values((INT_MIN, INT_MAX), (ulo, uhi), 0, 0)
    n_su = count_values((slo, shi), (ulo, uhi), 0, 0)
    # each interval only if it excludes a value the other allows; one of the two when
    # they are the same set (equal counts are not enough: [0x10, 0x1f] and [0x18,
    # 0x27] have 16 values each and both are needed)
    same_set = n_s == n_u == n_su
    use_s = not full_s and (n_su < n_u or same_set)
    use_u = not full_u and n_su < n_s
    if use_s:
        if slo > INT_MIN and shi < INT_MAX:
            out.append(_range(x, slo, shi, f"{x} in [{slo}, {shi}]", "signed range"))
        if slo > INT_MIN:
            out.append(_bound(x, slo, "NV", f"{x} >= {slo}", "signed lower", "ge"))
        if shi < INT_MAX:
            out.append(_bound(x, shi, "NZV", f"{x} <= {shi}", "signed upper", "le"))
    if use_u:
        if ulo > 0 and uhi < MASK:
            out.append(_range(x, ulo, uhi, f"{x} in [{ulo:#x}, {uhi:#x}] unsigned",
                              "unsigned range"))
        if ulo > 0:
            out.append(_bound(x, ulo, "C", f"{x} >= {ulo:#x} unsigned", "unsigned lower",
                              "cs"))
        if uhi < MASK:
            out.append(_bound(x, uhi, "CZ", f"{x} <= {uhi:#x} unsigned", "unsigned upper",
                              "ls"))
    # known bits the intervals do not imply
    nm = inv.known_mask & ~inv.implied_mask
    kv = inv.known_value & nm
    for c in chunks(nm, (kv, nm & ~kv)):
        p = inv.known_value & c
        bits = [b for b in range(32) if c >> b & 1]
        if len(bits) == 1:
            b = bits[0]
            out.append(Spec("known bit", x, f"{x} bit {b} = {p >> b & 1}",
                            [f"tst {x}, {_h(c)}"], "Z", (x,), lambda v, c=c: _tst(v, c)))
            continue
        if p == 0:
            out.append(Spec("known bits", x, f"{x} & {c:#x} = 0", [f"tst {x}, {_h(c)}"], "Z",
                            (x,), lambda v, c=c: _tst(v, c)))
            continue
        out.append(Spec("known bits", x, f"{x} & {c:#x} = {p:#x}",
                        [f"eor.w {{t}}, {x}, {_h(p)}", f"tst {{t}}, {_h(c)}"], "Z", (x,),
                        lambda v, c=c, p=p: _tst(v ^ p, c)))
        z = c & ~p
        if len([b for b in range(32) if z >> b & 1]) > 0:
            out.append(Spec("known bits", x, f"{x} & {z:#x} = 0", [f"tst {x}, {_h(z)}"], "Z",
                            (x,), lambda v, z=z: _tst(v, z)))
        for b in bits:
            if p >> b & 1:
                out.append(Spec("known bit", x, f"{x} bit {b} = 1", [f"tst {x}, {_h(1 << b)}"],
                                "Z", (x,), lambda v, m=1 << b: _tst(v, m)))
    # bit relations, by distance
    by_d: dict[int, tuple[int, int]] = {}
    for i, j, eq in inv.bit_relations:
        me, md = by_d.get(i - j, (0, 0))
        by_d[i - j] = (me | (1 << j), md) if eq else (me, md | (1 << j))
    for d, (me, md) in sorted(by_d.items()):
        for c in chunks(me | md, (md,)):
            e, df = me & c, md & c
            desc = ", ".join([f"bit {j + d} = bit {j}" for j in range(32) if e >> j & 1] +
                             [f"bit {j + d} != bit {j}" for j in range(32) if df >> j & 1])
            lines = [f"eor.w {{t}}, {x}, {x}, lsr #{d}"]
            if df:
                lines.append(f"eor.w {{t}}, {{t}}, {_h(df)}")
            lines.append(f"tst {{t}}, {_h(c)}")
            out.append(Spec("bit relation", x, f"{x} {desc}", lines, "Z", (x,),
                            lambda v, d=d, df=df, c=c: _tst((v ^ (v >> d)) ^ df, c)))
    # register relations
    for r in inv.relations:
        y, k, c = r.other, r.shift, r.const
        if r.sign > 0:
            if c == 0:
                lines = [f"cmp{'.w' if k else ''} {x}, {_shifted(y, k)}"]
                f = (lambda a, b, k=k: _cmp(a, (b << k) & MASK))
            else:
                cmp_, g = _vs_const("{t}", c, "{u}")
                lines = [f"sub.w {{t}}, {x}, {_shifted(y, k)}"] + cmp_
                f = (lambda a, b, k=k, g=g: g((a - (b << k)) & MASK))
        else:
            if c == 0:
                lines = [f"cmn{'.w' if k else ''} {x}, {_shifted(y, k)}"]
                f = (lambda a, b, k=k: _cmn(a, (b << k) & MASK))
            else:
                cmp_, g = _vs_const("{t}", c, "{u}")
                lines = [f"add.w {{t}}, {x}, {_shifted(y, k)}"] + cmp_
                f = (lambda a, b, k=k, g=g: g((a + (b << k)) & MASK))
        out.append(Spec("relation", x, r.text(x), lines, "Z", (x, y), f, other=y,
                        check=relation_check(x, r)))
    return [_via_copy(sp) for sp in out]


def _via_copy(sp: Spec) -> Spec:
    """sp cannot be an operand of tst, eor or a shifted register (UNPREDICTABLE in
    Thumb-2): a probe that reads it reads a copy (mov {v}, sp) instead."""
    if "sp" not in sp.reads:
        return sp
    lines = ["mov {v}, sp"] + [re.sub(r"\bsp\b", "{v}", x) for x in sp.lines]
    return Spec(sp.kind, sp.reg, sp.what, lines, sp.observe, sp.reads, sp.fn, sp.other,
                sp.intent, sp.check)


def project_lines(x: str, pr: Projection) -> list[str]:
    """Lines putting the projected value of x (Projection.value) into {v}."""
    pre, src = [], x
    if x == "sp":                      # sp cannot be a shifted or and operand
        pre, src = ["mov {v}, sp"], "{v}"
    if pr.exact:                       # x & mask (never sp: projection_of)
        m = pr.mask
        if thumb_imm(m):
            return pre + [f"and.w {{v}}, {src}, {_h(m)}"]
        if thumb_imm(~m & MASK):
            return pre + [f"bic.w {{v}}, {src}, {_h(~m & MASK)}"]
        return pre + [f"movw {{v}}, {_h(m & 0xFFFF)}"] + \
            ([f"movt {{v}}, {_h(m >> 16)}"] if m >> 16 else []) + [f"and.w {{v}}, {{v}}, {src}"]
    lo, w = pr.lo, pr.width
    if lo == 0:
        return pre + [f"lsl.w {{v}}, {src}, #{32 - w}"]
    if lo + w == 32:
        return pre + [f"lsr.w {{v}}, {src}, #{lo}", f"lsl.w {{v}}, {{v}}, #{lo}"]
    return pre + [f"ubfx {{v}}, {src}, #{lo}, #{w}", f"lsl.w {{v}}, {{v}}, #{32 - w}"]


def projected_specs(inv: Invariant) -> list[Spec]:
    """Probes for the output-sensitive part of a register (inv.proj, the invariant of
    the projected value inv.out): the projected value is put into a scratch register,
    then the templates check it like a register. Relations: projected_relation_spec."""
    pr, x = inv.proj, inv.reg
    name = pr.text(x)
    base = Invariant(**{**inv.out.__dict__, "reg": "{v}", "relations": []})
    pre = project_lines(x, pr)
    return [Spec(sp.kind, x, sp.what.replace("{v}", name), pre + sp.lines, sp.observe, (x,),
                 lambda v, f=sp.fn: f(pr.value(v)), None, sp.intent)
            for sp in specs_for(base)]


def relation_check(x: str, r: Relation, mask: int = MASK) -> tuple:
    """The condition a relation probe flags, alike for two directions that flag the
    same register values. Without a shift, x - s y = c (s = +-1) is y - s x = -s c
    over all bits, and also on a low field (mask 2^w - 1: the same equation mod 2^w),
    and (x ^ y) & m = 0 is symmetric for any mask; anything else is kept as it is (with
    a shift the reverse relation is another check, and on a field above bit 0 a sign
    or a constant brings borrows from below that differ between the directions)."""
    s, k, c, y = r.sign, r.shift, r.const & MASK, r.other
    low = mask & (mask + 1) == 0                        # 2^w - 1, the whole register too
    if k == 0 and (low or (s > 0 and c == 0)):
        a, b = sorted((x, y), key=lambda n: (len(n), n))
        if a != x:
            c = -s * c & MASK
        return (a, b, s, 0, c & mask, mask)
    return (x, y, s, k, c, mask)


def _add_const(r: str, c: int, tmp: str) -> list[str]:
    """Lines adding c to r (mod 2^32)."""
    c &= MASK
    n = -c & MASK
    if c == 0:
        return []
    if thumb_imm(c):
        return [f"add.w {r}, {r}, {_h(c)}"]
    if thumb_imm(n):
        return [f"sub.w {r}, {r}, {_h(n)}"]
    if c <= 4095:
        return [f"addw {r}, {r}, {_h(c)}"]
    if n <= 4095:
        return [f"subw {r}, {r}, {_h(n)}"]
    return [f"movw {tmp}, {_h(c & 0xFFFF)}"] + ([f"movt {tmp}, {_h(c >> 16)}"] if c >> 16
                                                else []) + [f"add.w {r}, {r}, {tmp}"]


def _zero_test(r: str, m: int, tmp: str) -> list[str]:
    """Lines setting Z iff r & m == 0 (r may be overwritten)."""
    if thumb_imm(m):
        return [f"tst {r}, {_h(m)}"]
    lo, hi = (m & -m).bit_length() - 1, m.bit_length() - 1
    w = hi - lo + 1
    if m == ((1 << w) - 1) << lo:                     # a field
        if lo == 0:
            return [f"lsls.w {r}, {r}, #{32 - w}"]
        if hi == 31:
            return [f"lsrs.w {r}, {r}, #{lo}"]
        return [f"lsl.w {r}, {r}, #{31 - hi}", f"lsrs.w {r}, {r}, #{32 - w}"]
    return [f"movw {tmp}, {_h(m & 0xFFFF)}"] + ([f"movt {tmp}, {_h(m >> 16)}"] if m >> 16
                                                else []) + [f"tst {r}, {tmp}"]


def projected_relation_spec(x: str, r: Relation, pr: Projection) -> Spec:
    """x = c + sign (y << k) on the bits of x the projection keeps: z = c + sign (y <<
    k) into t, then t ^ x on those bits must be 0 (Z). y is the reference, whether or
    not its own bits can reach the outputs; a borrow cannot leak into the kept bits
    (xor, not subtraction)."""
    y, k, c, sg, m = r.other, r.shift, r.const, r.sign, pr.keep
    if sg > 0:
        lines = [f"lsl.w {{t}}, {y}, #{k}"] if k else [f"mov {{t}}, {y}"]
    else:
        lines = [f"rsb.w {{t}}, {y}, #0"] + ([f"lsl.w {{t}}, {{t}}, #{k}"] if k else [])
    lines += _add_const("{t}", c, "{u}") + [f"eor.w {{t}}, {{t}}, {x}"] + \
        _zero_test("{t}", m, "{u}")

    def fn(a, b):
        z = (c + sg * ((b << k) & MASK)) & MASK
        return (((z ^ a) & m) == 0) << 2
    return _via_copy(Spec("relation", x, f"{r.text(x)} on {pr.text(x)}", lines, "Z", (x, y),
                          fn, other=y, check=relation_check(x, r, m)))


FAMILIES = ("original", "projected", "both")
MODES = {"original": ("original", "both"), "projected": ("projected", "both"),
         "combined": FAMILIES}


def passive_spec(pt: Point, observe: str = "NZCV") -> Spec:
    """The program's own flags right after the point (those in observe): no
    instruction, N:Z:C:V read."""
    return Spec("flags", "nzcv", f"{observe} after {pt.text}", [], observe, ("nzcv",),
                lambda v: v & 0xF)


# ---------------------------------------------------------------------- probes
@dataclass
class Probe:
    pid: int
    key: int                       # point: the probe follows this instruction
    kind: str
    reg: str
    other: str | None
    what: str                      # the invariant it checks
    lines: list[str]               # instructions (scratch registers filled in)
    observe: str                   # observed flags, e.g. 'CZ'
    reads: tuple[str, ...]
    fn: Callable = field(repr=False)
    benign: set[int] = field(default_factory=set)      # observed N:Z:C:V values (others 0)
    possible: set[int] = field(default_factory=set)    # what the last instruction can show
    branch: str | None = None      # b<branch> to the fault handler, if one condition fits
    size: int = 0                  # bytes
    scratch: list[str] = field(default_factory=list)   # scratch registers used
    scratch_free: bool = True      # they are dead after the point
    writes_flags: list[str] = field(default_factory=list)
    live_flags: list[str] = field(default_factory=list)  # overwritten and live after the point
    executions: int = 0            # passes of the point over all paths
    possible_complete: bool = True     # 'possible' was enumerated to the end; else it
                                       # is every observed value (an over-approximation)
    family: str = "both"           # original: checks bits (or flags) that cannot reach
                                   # the outputs too; projected: only those that can;
                                   # both: the same probe in either set

    @property
    def mask(self) -> int:
        return sum(BIT[f] for f in self.observe)

    @property
    def benign_mask(self) -> int:
        """16-bit lookup: bit v set for each benign N:Z:C:V value v (observed bits;
        the others may be anything)."""
        out = 0
        for v in range(16):
            if v & self.mask in self.benign:
                out |= 1 << v
        return out

    def detects(self, *vals) -> bool:
        return (self.fn(*vals) & self.mask) not in self.benign


@dataclass
class Probes:
    probes: list[Probe]
    dropped: list[tuple[int, str, str]]        # (point, what, why)
    seconds: float = 0.0
    queries: int = 0
    notes: list[str] = field(default_factory=list)

    def at(self, key: int) -> list[Probe]:
        return [p for p in self.probes if p.key == key]

    def reads(self) -> dict[int, list[str]]:
        out: dict[int, list[str]] = {}
        for p in self.probes:
            regs = out.setdefault(p.key, [])
            regs += [r for r in p.reads if r not in regs]
        return out


class Evaluator:
    """Fast detection of recorded register values: (point, values in reads(point)
    order) -> ids of the probes outside their benign set."""

    def __init__(self, probes: Probes):
        self.reads = probes.reads()
        self.ids = [p.pid for p in probes.probes]      # every probe, in id order
        self.compiled: dict[int, list] = {}
        for p in probes.probes:
            order = self.reads[p.key]
            self.compiled.setdefault(p.key, []).append(
                (p.pid, p.fn, tuple(order.index(r) for r in p.reads), p.mask,
                 frozenset(p.benign)))
        self.cache: dict = {}

    def detect(self, key: int, vals: tuple) -> tuple[int, ...]:
        k = (key, vals)
        hit = self.cache.get(k)
        if hit is None:
            hit = tuple(pid for pid, fn, idx, m, B in self.compiled.get(key, ())
                        if fn(*[vals[i] for i in idx]) & m not in B)
            if len(self.cache) > 500000:
                self.cache.clear()
            self.cache[k] = hit
        return hit


_EDGE = [0, 1, 2, 0x7F, 0x80, 0xFF, 0x7FFFFFFF, 0x80000000, 0x80000001, 0xFFFFFFFF,
         0xFFFFFFFE, 0xFFFF, 0x10000]


def _sym_flags(sx: SymExec, lifted, reads: tuple[str, ...]):
    """(input variables, N:Z:C:V term) of the probe's P-code on free inputs."""
    st = _State({}, {}, lifted[0].insn.addr, [])
    vars_ = {}
    for r in reads:
        v = z3.BitVec(f"probe_{r}", 32)
        vars_[r] = v
        sx.rput(st, *sx.rmap[r], v)
    for f in FLAG_REGS:
        sx.rput(st, *sx.rmap[f], z3.ZeroExt(7, z3.BitVec(f"probe_flag_{f}", 1)))
    for L in lifted:
        (st, out), = sx.run_insn(st, L)
    return vars_, z3.simplify(sx.nzcv(st))


def _enumerate(s: z3.Solver, F, mask: int) -> tuple[set[int], bool]:
    """Values of F & mask (4 bits) satisfiable in s; (values, complete)."""
    vals: set[int] = set()
    while True:
        r = s.check(*[F & mask != v for v in sorted(vals)])
        if r == z3.sat:
            vals.add(s.model().eval(F & mask, model_completion=True).as_long())
        elif r == z3.unsat:
            return vals, True
        else:
            return vals, False


def _holds(cc: str, v: int) -> bool:
    return bool(CONDS[cc][1](*(bool(v & BIT[f]) for f in FLAG_ORDER)))


def _branch(benign: set[int], possible: set[int], observe: str) -> str | None:
    """Condition to branch to the fault handler: its inverse holds exactly on the
    benign values among the possible ones."""
    for cc, (uses, _) in CONDS.items():
        if set(uses) <= set(observe) and all((v in benign) == _holds(cc, v) for v in possible):
            return INVERSE[cc]
    return None


def _sound_branch(benign: set[int], possible: set[int], observe: str,
                  intent: str | None = None) -> str | None:
    """The branch-only form of a probe whose benign set no condition matches: the
    template's own condition if it holds on every benign value (and not on every
    possible one), else the condition with that property that holds on the fewest
    possible values. Its inverse is the branch to the handler."""
    if intent is not None:
        H = {v for v in possible if _holds(intent, v)}
        if benign <= H and H != possible:
            return intent
    best = None
    for cc, (uses, _) in CONDS.items():
        if not set(uses) <= set(observe):
            continue
        H = {v for v in possible if _holds(cc, v)}
        if benign <= H and H != possible and (best is None or len(H) < len(best[1])):
            best = (cc, H)
    return best[0] if best else None


def build_probes(dom: Domain, sym: SymResult, points: dict[int, Point], inv: Invariants,
                 tool_dir: str | None = None, timeout_ms: int = 30000, seed: int = 31,
                 probe_mode: str = "combined") -> Probes:
    t0 = time.time()
    by_key: dict[int, list[Observation]] = {}
    for o in sym.observations:
        by_key.setdefault(o.key, []).append(o)
    raw: list[tuple[Point, Spec, str]] = []
    dropped: list[tuple[int, str, str]] = []
    if probe_mode not in MODES:
        raise Stage3Error(f"probe mode {probe_mode!r}: one of {', '.join(MODES)}")
    want = MODES[probe_mode]
    cand: list[list] = []                           # [point, spec, family], in order
    by_check: dict[tuple, list] = {}
    SETS = {"original": {"o"}, "projected": {"p"}, "both": {"o", "p"}}

    def add(pt, sp, fam):
        """A relation that flags the same values as one already there (the other
        direction over all bits) is that probe, in the union of both sets."""
        if sp.check is not None:
            seen = by_check.get((pt.key, sp.check))
            if seen is not None:
                u = SETS[seen[2]] | SETS[fam]
                seen[2] = "both" if u == {"o", "p"} else seen[2]
                return
        item = [pt, sp, fam]
        cand.append(item)
        if sp.check is not None:
            by_check[(pt.key, sp.check)] = item
    for key, pt in points.items():
        if pt.flags and by_key.get(key):
            out = pt.flags_out
            if out == "NZCV":
                add(pt, passive_spec(pt), "both")
            else:
                add(pt, passive_spec(pt), "original")
                if out:
                    add(pt, passive_spec(pt, out), "projected")
                elif probe_mode != "original":
                    dropped.append((key, f"NZCV after {pt.text} (passive, output-sensitive)",
                                    "no flag can reach the outputs after it"))
        for reg in pt.regs:
            iv = inv.by_reg.get((key, reg))
            if iv is None:
                continue
            same = iv.out_mask and iv.proj is None     # nothing to narrow: one set
            for sp in specs_for(iv):
                add(pt, sp, "both" if same else "original")
            if same or probe_mode == "original":
                continue
            if not iv.out_mask:
                dropped.append((key, f"{reg} (output-sensitive probes)",
                                "no bit of it can reach the outputs after the point"))
                continue
            pr = iv.proj
            if iv.out.values >= 1 << pr.bits and not iv.out.bit_relations:
                dropped.append((key, f"{iv.proj_expr()} (output-sensitive probes)",
                                "the projected value takes every value: nothing to check"))
            else:
                for sp in projected_specs(iv):
                    add(pt, sp, "projected")
            for r in iv.relations:                     # the other register is the
                add(pt, projected_relation_spec(reg, r, pr), "projected")   # reference
    for pt, sp, fam in cand:
        if fam in want:                  # without output bits (original mode) a probe is
            raw.append((pt, sp, "original" if probe_mode == "original" else fam))  # no
                                         # more than an original one
    if not raw:
        return Probes([], dropped, time.time() - t0)
    # scratch registers: dead ones after the point first
    lines_all: list[list[str]] = []
    scratch_of: list[tuple[list[str], bool]] = []
    for pt, sp, _fam in raw:
        n = sp.scratch
        free = [r for r in pt.free_regs if r not in sp.reads]
        pick = free[:n]
        ok = len(pick) == n
        pick += [r for r in FALLBACK_SCRATCH if r not in sp.reads and r not in pick][:n - len(pick)]
        names = dict(zip([x for x in ("t", "u", "v") if any("{" + x + "}" in y for y in sp.lines)],
                         pick))
        lines_all.append([x.format(**names) if names else x for x in sp.lines])
        scratch_of.append((pick, ok))
    flat = [("", x) for ls in lines_all for x in ls]
    try:
        lifted_all = assemble(flat, tool_dir) if flat else []
    except ListingError as e:
        raise Stage3Error(f"the probes do not assemble (GNU as): {e}")
    sx = SymExec(lifted_all, dom, timeout_ms=timeout_ms) if lifted_all else None
    canon = Canon(dom, sym.unknowns)
    rng = random.Random(seed)
    probes: list[Probe] = []
    q = 0
    pos = 0
    for (pt, sp, fam), lines, (pick, ok) in zip(raw, lines_all, scratch_of):
        lifted = lifted_all[pos:pos + len(lines)]
        pos += len(lines)
        mask = sum(BIT[f] for f in sp.observe)
        if lifted:
            vars_, F = _sym_flags(sx, lifted, sp.reads)
        else:                                        # passive: the flags themselves
            vars_ = {"nzcv": z3.BitVec("probe_nzcv", 4)}
            F = vars_["nzcv"]
        G = z3.simplify(F & mask)
        flagvars = {str(v) for v in z3.z3util.get_vars(G)} - {str(v) for v in vars_.values()}
        if flagvars:
            raise Stage3Error(f"probe {lines}: the observed flags {sp.observe} depend on the "
                              "flags before it (template error)")
        # the Python function against the P-code
        for trial in range(48):
            vals = tuple(rng.getrandbits(4) if r == "nzcv" else
                         rng.choice(_EDGE) if trial % 2 else rng.getrandbits(32)
                         for r in sp.reads)
            subs = [(vars_[r], z3.BitVecVal(v, vars_[r].size()))
                    for r, v in zip(sp.reads, vals)]
            want = z3.simplify(z3.substitute(G, *subs)).as_long()
            if sp.fn(*vals) & mask != want:
                raise Stage3Error(f"probe {'; '.join(lines)}: Python flags "
                                  f"{sp.fn(*vals) & mask:#x} != P-code {want:#x} for "
                                  f"{dict(zip(sp.reads, map(hex, vals)))} (template error)")
        # what the last instruction can show at all
        possible_ok = True
        if lifted:
            ps = z3.Solver()
            ps.set("timeout", timeout_ms)
            possible, possible_ok = _enumerate(ps, F, mask)
            q += len(possible) + 1
            if not possible_ok:                  # not finished: every observed value, so
                possible = {v & mask for v in range(16)}  # the branch choice stays sound
        else:
            possible = {v & mask for v in range(16)}
        # benign set over the union of the point's passes
        passes = canon.passes(by_key.get(pt.key, []), list(sp.reads))
        s = z3.Solver()
        s.set("timeout", timeout_ms)
        s.add(*dom.constraints)
        Fv = z3.BitVec("probe_flags", 4)
        w = max(1, (len(passes) - 1).bit_length())
        sel = z3.BitVec("sel", w)
        if len(passes) < 1 << w:
            s.add(z3.ULT(sel, len(passes)))
        for i, (path, terms) in enumerate(passes):
            s.add(z3.Implies(sel == i, z3.And(*path, Fv == z3.substitute(
                F, *[(vars_[r], terms[r]) for r in sp.reads]))))
        s.add(*canon.constraints)
        benign, complete = _enumerate(s, Fv, mask)
        q += len(benign) + 1
        what = f"{sp.what} ({'; '.join(lines)})"
        if not complete:
            dropped.append((pt.key, what, "the solver could not finish its benign set"))
            continue
        if possible <= benign:
            dropped.append((pt.key, what, "its benign set holds every value it can show"))
            continue
        writes = [f for f in FLAG_ORDER if any(
            {"N": "NG", "Z": "ZR", "C": "CY", "V": "OV"}[f] in L.reg_writes for L in lifted)]
        size = sum(L.insn.size for L in lifted)
        live = [f for f in writes if f in pt.live_flags]
        br = _branch(benign, possible, sp.observe)
        probes.append(Probe(0, pt.key, sp.kind, sp.reg, sp.other, sp.what, lines, sp.observe,
                            sp.reads, sp.fn, benign, possible, br, size, pick, ok, writes,
                            live, pt.executions, possible_ok, fam))
        if br is None:                         # also the branch-only form, if one is sound
            cc = _sound_branch(benign, possible, sp.observe, sp.intent)
            if cc is not None:
                H = {v for v in possible if _holds(cc, v)}
                probes.append(Probe(0, pt.key, sp.kind, sp.reg, sp.other,
                                    f"{sp.what} (b{INVERSE[cc]} form)", lines, sp.observe,
                                    sp.reads, sp.fn, H, possible, INVERSE[cc], size, pick, ok,
                                    writes, live, pt.executions, possible_ok, fam))
    for i, p in enumerate(probes):
        p.pid = i + 1
    return Probes(probes, dropped, time.time() - t0, q)
