"""Step 3 - candidate points and their invariants (Z3).

Candidates. A fault can only show where its effect is: at the fault site and at the
instructions of its forward slice, which Stage 1 computes on the program that runs
for every fault model the campaign uses (slice_seed: a skip, the corrupted
destinations, named registers, flags, the registers a load's faulted words go to, a
store's memory), entered at Stage 3's --entry. Every such instruction that does not
branch and writes a register a probe can read (r0-r12, lr, sp) or a flag is a
candidate (at a reg-file fault's site, its corrupted registers count as written): its registers get invariants (active probes, step 4), and if it writes
a flag the program's own N:Z:C:V right after it is a passive probe (cmp r0, #0 with
r0 always 0 shows Z; a fault that only flips Z changes nothing else). The probe point
is right after the instruction. Inside an IT block a probe cannot go there (it would
become part of the block), so the point is right after the block: the registers and
flags there, whether or not each slot ran. The other instructions of a site or slice
(branches, calls, returns, stores, an IT instruction) are listed as unobserved with
the reason.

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
    bit relations       bit i = bit j, or bit i != bit j, in every pass: every pair
                        the samples allow, proved unless proven ones imply it (a
                        failed proof's model joins the samples); kept as chains of
                        consecutive members of each class of related bits.
    register relations  x = c + (y << k) or x = c - (y << k), for another register y
                        at the same point (k = 0: equality or a constant difference):
                        every (sign, k) the samples allow is proved (a failed
                        proof's model joins the samples); all proven ones are kept.

Relations are proposed from samples (valid inputs drawn from the domain, evaluated on
the terms; a sample counts for a pass only if it satisfies the pass's path
condition) and kept only if the solver proves them (the negation is unsat over the
union). Bit relations and known bits that the intervals already imply are marked as
implied (a probe for them would detect nothing more). Unknown values (an external
call's results, a load outside the objects) are free variables, so every invariant
holds whatever they are.

A solver 'unknown' (the per-query timeout) gives up only what it concerns, soundly:
a bound becomes the widest value with the bits decided so far, a bit is not known, a
relation is not kept. Each kind of search records whether it finished
(bounds_complete, bits_complete, relations_complete, diversification_complete;
tight = bounds and bits). A point that writes only flags has no register to analyse
and no such search.

Canon renames object elements and unconstrained values in separate namespaces
(~obj:<name>[i] with the object's range, ~unknown[i]), so an object's name never
constrains an unknown value; unknown values are known by provenance (the names
SymExec.fresh() made, SymResult.unknowns; the domain's byte_names), not by name.

values: the number of 32-bit values inside both intervals with the known bits; its
log2 is the register's free bits, and 32 minus that is the slack a probe can use.

Output-sensitive part. When only part of the register can reach the outputs
(Point.out_bits, outbits.py), the same search runs on its projection (Projection: a
contiguous field moved to the top of the register, (x >> lo) << (32 - w), so its
signed and unsigned order are the field's own; for a mask with holes x & mask; the
bits the projection clears are zero by construction and count as implied) and gives
Invariant.out; no register relations for it (step 4 checks the register's relations
on the kept bits). Step 4 builds the output-sensitive probes from it.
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


@dataclass(frozen=True)
class Projection:
    """The part of a register that can reach the outputs (outbits.py's mask), as a
    value a probe can check:

      field   the mask is contiguous, bits lo .. lo + width - 1: the field moved to
              the top, (x >> lo) << (32 - width), so its signed and unsigned order are
              the field's own; the bits below it are 0
      exact   the mask has holes: x & mask, every other bit 0 (a span would keep the
              holes' bits, which cannot reach the outputs)
    """
    mask: int
    lo: int
    width: int
    exact: bool = False

    @property
    def keep(self) -> int:
        """The register's bits the projection keeps."""
        return self.mask if self.exact else ((1 << self.width) - 1) << self.lo

    @property
    def bits(self) -> int:
        return bin(self.keep).count("1")

    @property
    def zeros(self) -> int:
        """Bits of the projected value that are 0 by construction."""
        return ~self.mask & MASK if self.exact else (1 << (32 - self.width)) - 1

    def value(self, v: int) -> int:
        if self.exact:
            return v & self.mask
        return ((v & MASK) >> self.lo) << (32 - self.width) & MASK

    def term(self, t):
        return t & self.mask if self.exact else z3.LShR(t, self.lo) << (32 - self.width)

    def text(self, reg: str) -> str:
        if self.exact or self.lo + self.width == 32:
            return f"({reg} & {self.keep:#x})"
        if self.lo == 0:
            return f"({reg} << {32 - self.width})"
        return f"(({reg} >> {self.lo}) << {32 - self.width})"


def projection_of(mask: int, reg: str = "") -> Projection | None:
    """The projection for a register's output-sensitive mask; None when there is
    nothing to narrow (the whole register, or no bit at all). A mask with holes is
    taken exactly (x & mask), except for sp, which and cannot read (its span then)."""
    if not mask or mask == MASK:
        return None
    lo, hi = (mask & -mask).bit_length() - 1, mask.bit_length() - 1
    span = ((1 << (hi - lo + 1)) - 1) << lo
    if mask != span and reg != "sp":
        return Projection(mask, lo, hi - lo + 1, True)
    if span == MASK:
        return None
    return Projection(span, lo, hi - lo + 1)


# ---------------------------------------------------------------------- candidates
@dataclass
class Point:
    key: int                       # the probe follows this instruction (the last slot of
                                   # an IT block for a point after the block)
    text: str
    insns: list[int] = field(default_factory=list)      # candidate instructions it covers
    regs: list[str] = field(default_factory=list)       # candidate registers
    flags: bool = False            # a covered instruction writes N, Z, C or V: the
                                   # program's own flags there are a (passive) probe
    it: int | None = None          # IT instruction, for a point after an IT block
    faults: list[str] = field(default_factory=list)     # "<fault> <model>" whose site or
                                                        # slice has it
    site: bool = False             # the site of some fault
    free_regs: list[str] = field(default_factory=list)  # dead right after the point
    live_flags: list[str] = field(default_factory=list) # N Z C V live right after it
    executions: int = 0            # passes over all paths (step 2)
    max_executions: int = 0        # most passes of one path: a call's worst case (step 2)
    out_bits: dict[str, int] = field(default_factory=dict)   # register -> the bits that
                                   # can still reach the outputs after it (outbits.py);
                                   # empty: not analysed, every bit counts
    out_flags: str | None = None   # the flags that can (None: not analysed, all four)

    def bits(self, reg: str) -> int:
        return self.out_bits.get(reg, MASK) if self.out_bits else MASK

    @property
    def flags_out(self) -> str:
        return "NZCV" if self.out_flags is None else self.out_flags


FAULTABLE = [f"r{i}" for i in range(13)] + ["lr"]


def load_destinations(L: Lifted) -> list[tuple[str, ...]]:
    """For every memory read of L (its P-code LOADs, in order): the registers among
    r0-r12, sp, lr and pc its data reaches within the instruction (pop {r4, pc}: r4,
    then pc)."""
    def key(v):
        return (v.space, v.offset, v.size)
    out = []
    for i, op in enumerate(L.ops):
        if op.opcode != "LOAD" or op.out is None:
            continue
        tainted = {key(op.out)}
        regs = {op.out.name} if op.out.space == "register" else set()
        for nxt in L.ops[i + 1:]:
            if nxt.out is None:
                continue
            if any(key(v) in tainted for v in nxt.ins):
                tainted.add(key(nxt.out))
                if nxt.out.space == "register":
                    regs.add(nxt.out.name)
            else:
                tainted.discard(key(nxt.out))      # overwritten by something else
        out.append(tuple(r for r in OBSERVED + ["pc"] if r in regs))
    return out


def slice_seed(model: str, L: Lifted, fault: dict, fault_regs: tuple[str, ...] = ()
               ) -> tuple[str, tuple[str, ...]]:
    """(Stage 1 model, seed registers) whose forward slice is where a fault of this
    Stage 3 model at L can show: a skip is Stage 1's skip; a corrupted destination,
    named register or flag is Stage 1's regs model seeded with exactly those (a
    computation fault also corrupts the N and Z it writes); a load's wrong data reaches
    the registers its words go to (sp included; a word that goes to pc is not faulted:
    control-flow corruption is not supported), a store's wrong data is Stage 1's data
    model (the memory it writes)."""
    dests = tuple(r for r in FAULTABLE if r in L.reg_writes)
    flags = tuple(f for f in FLAG_REGS if f in L.reg_writes)
    if model == "skip":
        return "skip", ()
    if model == "reg-writeback":
        return "regs", dests
    if model == "computation":
        return "regs", dests + tuple(f for f in ("NG", "ZR") if f in flags)
    if model == "reg-file":
        return "regs", tuple(fault_regs) or tuple(fault.get("seed_regs") or ())
    if model == "flag":
        return "regs", flags
    if model == "memory-data":
        if not L.has_load:
            return "data", ()
        to = [d for d in load_destinations(L) if "pc" not in d]
        return "regs", tuple(r for r in OBSERVED if any(r in d for d in to))
    raise Stage3Error(f"fault model {model}: unknown")


@dataclass
class Unobserved:
    """An instruction of a site or slice where no probe can look."""
    addr: int
    text: str
    reason: str
    faults: list[str] = field(default_factory=list)


def _why_not(L: Lifted, corrupted: tuple[str, ...] = ()) -> str | None:
    """Why no probe can follow L (None: right after it, a register a probe reads or a
    flag holds what L wrote or what the fault corrupted: corrupted, a reg-file fault's
    registers at its site)."""
    if _IT.match(L.insn.mnem.lower()):
        return "an IT instruction (its slots are points of their own)"
    if "pc" in L.reg_writes or L.kind != "fall":
        return {"call": "a call", "callind": "a call", "return": "a return"}.get(
            L.kind, "a branch") + " (writes pc)"
    if any(r in L.reg_writes or r in corrupted for r in OBSERVED) \
            or any(f in L.reg_writes for f in FLAG_REGS):
        return None
    if L.has_store:
        return "writes only memory (seen by the slice's later loads)"
    return "writes no register or flag"


def candidate_points(s2: Stage2Input, lifted: list[Lifted], dom: Domain | None = None,
                     models_of=None, fault_regs: tuple[str, ...] = (),
                     entry: int | None = None
                     ) -> tuple[dict[int, Point], list[Unobserved], list[str]]:
    """Points of every fault and every fault model it is analysed with (models_of(f),
    default Stage 1's: data -> reg-writeback, skip -> skip, regs -> reg-file): the
    site and the forward slice of that model, from Stage 1 on the program that runs,
    entered at entry only (Stage 3's --entry; default Stage 2's first entry point;
    Stage 1's exclusive_entries: not also the first instruction and the function
    symbols), where lr holds the caller's return address. Liveness at a return to the caller: the
    domain's outputs and preserved registers and sp (AAPCS r0-r11 and sp without a
    domain)."""
    idx = {L.insn.addr: k for k, L in enumerate(lifted)}
    entries = (s2.entry_points[0] if entry is None else entry,)
    cfg = CFG.build(lifted, None, entries, exclusive_entries=True)
    points: dict[int, Point] = {}
    unobs: dict[int, Unobserved] = {}
    notes: list[str] = []
    live = lflags = None
    ret_live = None
    if dom is not None:
        ret_live = set(dom.outputs["registers"]) | set(dom.preserve["registers"]) | {"sp"}
    default = {"data": ["reg-writeback"], "skip": ["skip"], "regs": ["reg-file"]}
    for f in s2.faults:
        a = f["addr"]
        if a not in idx:
            raise Stage3Error(f"fault {f['label']}: {a:#x} is not an instruction of the program")
        L_site = lifted[idx[a]]
        for model in (models_of(f) if models_of else default[f["model"]]):
            m1, seeds = slice_seed(model, L_site, f, fault_regs)
            if m1 == "regs" and not seeds:
                why = ("every word it loads goes to pc (control-flow corruption is not "
                       "supported)" if model == "memory-data" else "nothing to corrupt")
                notes.append(f"fault {f['label']}, {model}: {why} at {a:#x} "
                             f"({L_site.insn.text}), no slice")
                continue
            res = run_slice(lifted, cfg, idx[a], m1, seeds, bool(f.get("noalias")),
                            entry_addrs=entries, exclusive_entries=True)
            if live is None:                     # fault-free liveness (any slice's CFG)
                live = reg_liveness(res, ret_live)
                lflags = flag_liveness(res, s2.scope, s2.region)
            if not res.fault_reachable:
                notes.append(f"fault {f['label']}, {model}: the site is not reachable from "
                             f"the entry {entries[0]:#x}, no slice")
                continue
            label = f"{f['label']} {model}"
            for c in [a] + [lifted[k].insn.addr for k in res.affected() if k != idx[a]]:
                k = idx[c]
                L = lifted[k]
                # a reg-file fault corrupts its registers right after the site, whatever
                # the site writes (a nop included)
                corrupted = tuple(seeds) if c == a and model == "reg-file" else ()
                why = _why_not(L, corrupted)
                if why is not None:
                    u = unobs.setdefault(c, Unobserved(c, L.insn.text, why))
                    if label not in u.faults:
                        u.faults.append(label)
                    continue
                regs = [r for r in OBSERVED if r in L.reg_writes or r in corrupted]
                itb = it_block(lifted, k)
                it = None
                key = c
                if itb:
                    it = itb.get("it_address")
                    if it is None:
                        notes.append(f"{c:#x} ({L.insn.text}): predicated, but no IT "
                                     "instruction found; no probe point")
                        continue
                    key = lifted[idx[it] + itb["it_length"]].insn.addr
                p = points.get(key)
                if p is None:
                    p = points[key] = Point(key, lifted[idx[key]].insn.text, it=it)
                if c not in p.insns:
                    p.insns.append(c)
                p.regs += [r for r in regs if r not in p.regs]
                p.flags = p.flags or any(x in L.reg_writes for x in FLAG_REGS)
                if label not in p.faults:
                    p.faults.append(label)
                p.site = p.site or c == a
    for p in points.values():
        k = idx[p.key]
        p.insns.sort()
        p.regs.sort(key=OBSERVED.index)
        p.free_regs = [r for r in GPRS if r not in live[k] and r != "sp"]
        p.live_flags = [FLAG_LETTER[f] for f in FLAG_REGS if f in lflags[k]]
    return dict(sorted(points.items())), sorted(unobs.values(), key=lambda u: u.addr), notes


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


_UNKNOWN = re.compile(r"unknown\d+_\w+")


def is_unknown_name(name: str, unknowns: frozenset | None = None) -> bool:
    """A value step 2 made up (an external call's result, a load outside the objects).
    By provenance when the names SymExec.fresh() made are known (unknowns), else by
    its exact form 'unknown<n>_<what>' - an object's element '<object>[i]' or byte
    '<object>.byte<k>' never has it, whatever the object is called (unknownBuffer)."""
    if unknowns is not None:
        return name in unknowns
    return _UNKNOWN.fullmatch(name) is not None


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


def sample_passes(dom: Domain, sym: SymResult, n: int, seed: int = 21,
                  timeout_ms: int | None = None) -> dict[int, list[dict[str, int]]]:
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
        if timeout_ms is not None:          # undecided: the sample is left out (samples
            s.set("timeout", timeout_ms)    # only propose)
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

    def __init__(self, dom: Domain, unknowns: frozenset | None = None):
        self.dom = dom
        self.unknowns = unknowns                  # SymResult.unknowns (provenance)
        self.obj_of: dict[str, str] = {str(e): o for o, es in dom.elems.items() for e in es}
        self.vars: dict[tuple, object] = {}
        self.constraints: list = []

    def _var(self, ns: tuple, k: int, width: int):
        """The k-th renamed variable of a namespace: ("object", name) for an object's
        elements (they keep its range), ("unknown",) for unconstrained values. The two
        never share a key or a Z3 name, so an object may be called anything (free,
        unknown, ...) without constraining an unknown value."""
        key = ns + (k, width)
        v = self.vars.get(key)
        if v is None:
            name = (f"~obj:{ns[1]}[{k}]:{width}" if ns[0] == "object"
                    else f"~unknown[{k}]:{width}")
            v = z3.BitVec(name, width)
            self.vars[key] = v
            spec = self.dom.objects.get(ns[1]) if ns[0] == "object" else None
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
            count: dict[tuple, int] = {}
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
                obj = self.obj_of.get(name)
                if obj is not None:
                    ns = ("object", obj)
                elif is_unknown_name(name, self.unknowns) or name in self.dom.byte_names:
                    ns = ("unknown",)
                else:
                    continue
                i = count.get(ns, 0)
                count[ns] = i + 1
                subs.append((n, self._var(ns, i, n.size())))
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
        # keyed by Z3 AST id: an id is unique only while its AST lives, so every term
        # cached is kept alive here (a projected term built for one register and
        # dropped could otherwise hand its id, and its interval, to another)
        self.memo: dict[int, tuple] = {}
        self.keep: dict[int, object] = {}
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
            self.keep[k] = n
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

    def __init__(self, s: tuple[int, int], u: tuple[int, int], mask: int = 0, value: int = 0,
                 timeout_ms: int | None = None):
        self.V = z3.BitVec("v", 32)
        self.s = z3.Solver()
        if timeout_ms is not None:          # undecided: not implied (the property is then
            self.s.set("timeout", timeout_ms)   # checked or probed anyway)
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
        return f"{x} = -{y}" if c == 0 else f"{x} = {c} - {y}"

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
    tight: bool = True             # bounds_complete and bits_complete
    bounds_complete: bool = True   # no solver 'unknown' widened an interval
    bits_complete: bool = True     # every known-bit and bit-relation query decided
    relations_complete: bool = True    # every register-relation candidate decided
    diversification_complete: bool = True  # the point's search for second values decided

    @property
    def complete(self) -> bool:
        return (self.bounds_complete and self.bits_complete and self.relations_complete
                and self.diversification_complete)
    unknown_inputs: bool = False   # its terms or paths involve unknown values
    values: int = 1 << 32
    samples: int = 0               # (input, pass) samples at the point
    queries: int = 0
    out_mask: int = MASK           # its bits that can reach the outputs (outbits.py)
    proj: Projection | None = None   # how a probe narrows the register to them
    out: "Invariant | None" = None   # the invariant of the projected value

    def proj_expr(self) -> str | None:
        return None if self.proj is None else self.proj.text(self.reg)

    @property
    def free_bits(self) -> float:
        return math.log2(self.values) if self.values else 0.0

    @property
    def slack(self) -> float:
        return 32 - self.free_bits

    @property
    def trivial(self) -> bool:
        return (self.values == 1 << 32 and not self.bit_relations and not self.relations)


def _unknown_vars(obs: list[Observation], reg: str, unknowns: frozenset | None = None) -> bool:
    """Whether the register's terms or the paths involve an unknown value. Each call
    walks with its own visited set: a node seen for another register must be seen
    again (r0 = unknown1, r1 = unknown1 + 1: both involve unknown1)."""
    terms = [o.regs[reg] for o in obs] + [c for o in obs for c in o.path]
    return any(is_unknown_name(n, unknowns) for n in _leaves(terms, {}))


def _bounds(u: _Union, X, xs: list[int], terms: list, ivs: Intervals) -> tuple[tuple, tuple, bool]:
    """(signed interval, unsigned interval, tight). Interval arithmetic gives sound
    bounds; a bound some pass reaches (one sat query) is exact. Otherwise the bitwise
    search of _umax, keeping the tighter of the two. The unsigned interval follows
    from the signed one when that does not hold 0; when it does, it is the
    interval-arithmetic one if a pass reaches both ends, else searched the same way
    (x in {-3, ..., -1, 1, ..., 3}: signed [-3, 3], unsigned [1, 0xffffffff], which
    excludes 0)."""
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
    # the values hold 0 in signed order: in unsigned order the negative ones are the
    # largest; the bounds are the smallest non-negative and the largest negative value
    m, t1 = _umax(u, X, max(xs) if xs else None)
    m2, t2 = _umax(u, ~X, max(~v & MASK for v in xs) if xs else None)
    return (smin, smax), (~m2 & MASK, m), tight and t1 and t2


def register_invariant(dom: Domain, key: int, reg: str, obs: list[Observation],
                       samples: list[dict[str, int]], timeout_ms: int = TIMEOUT_MS,
                       ivs: Intervals | None = None, canon: Canon | None = None) -> Invariant:
    canon = canon or Canon(dom)
    u = _Union(dom, canon.passes(obs, [reg]), [reg], timeout_ms, canon.constraints)
    X = u.X[reg]
    xs = [d[reg] for d in samples]
    ivs = ivs or Intervals(dom)
    try:
        (smin, smax), (umin, umax), bounds_ok = _bounds(u, X, xs, [o.regs[reg] for o in obs],
                                                        ivs)
    except Stage3Error as e:
        raise Stage3Error(f"{key:#x} {reg}: {e}")
    bits_ok = True
    # known bits: the ones no sample or model shows both ways, then the solver
    seen = set(xs) | u.values[reg]
    ones = zeros = 0
    for v in seen:
        ones |= v
        zeros |= ~v & MASK
    kmask = kval = 0
    box0 = Box((smin, smax), (umin, umax), timeout_ms=timeout_ms)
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
            bits_ok = False
        else:
            for v in u.values[reg]:
                ones |= v
                zeros |= ~v & MASK
    inv = Invariant(key, reg, len(obs), (smin, smax), (umin, umax), kmask, kval,
                    samples=len(xs))
    for b in range(32):
        if kmask >> b & 1 and box0.implies(lambda V, b=b: z3.Extract(b, b, V) == (kval >> b & 1)):
            inv.implied_mask |= 1 << b
    # bit relations among the bits that are not known: every pair (i, j) the samples
    # and the solver's models so far show always equal or always opposite is proved
    # (unsat of its negation) unless proven relations (union-find with parity) or the
    # intervals and known bits already imply it; a failed proof's model joins the
    # samples. Each class of related bits is kept as a chain of consecutive members
    # (by transitivity the chain holds iff every pair holds).
    vals = set(xs) | u.values[reg]
    if len(vals) >= 2:
        box = Box(inv.signed, inv.unsigned, kmask, kval, timeout_ms)
        free = [b for b in range(32) if not kmask >> b & 1]
        parent = {b: (b, 0) for b in free}            # bit -> (parent, parity to it)

        def find(b):
            p, par = parent[b]
            if p == b:
                return b, 0
            r, rp = find(p)
            parent[b] = (r, par ^ rp)
            return r, par ^ rp

        def rel(V, i, j, eq):
            a, b = z3.Extract(i, i, V), z3.Extract(j, j, V)
            return a == b if eq else a != b
        pairs = sorted(((i, j) for i in free for j in free if j < i),
                       key=lambda ij: (ij[0] - ij[1], ij[1]))
        for i, j in pairs:
            d = {(v >> i & 1) ^ (v >> j & 1) for v in vals}
            if len(d) != 1:
                continue
            (ri, pi), (rj, pj) = find(i), find(j)
            if ri == rj:
                continue                              # follows from proven ones
            eq = d == {0}
            if not box.implies(lambda V: rel(V, i, j, eq)):
                r, _ = u.check(z3.Not(rel(X, i, j, eq)))
                if r == z3.sat:
                    vals |= u.values[reg]
                    continue
                if r == z3.unknown:
                    bits_ok = False
                    continue
            parent[ri] = (rj, pi ^ pj ^ (0 if eq else 1))
        classes: dict[int, list[tuple[int, int]]] = {}
        for b in free:
            r, par = find(b)
            classes.setdefault(r, []).append((b, par))
        for members in classes.values():
            members.sort()
            for (j, pj), (i, pi) in zip(members, members[1:]):
                eq = pi == pj
                if not box.implies(lambda V, i=i, j=j, eq=eq: rel(V, i, j, eq)):
                    inv.bit_relations.append((i, j, eq))
        inv.bit_relations.sort(key=lambda x: (x[1], x[0]))   # a chain, from the low end
    elif smin != smax:                 # it varies, but no second value to compare with
        bits_ok = False
    inv.queries = u.queries
    inv.bounds_complete, inv.bits_complete = bounds_ok, bits_ok
    inv.tight = bounds_ok and bits_ok
    inv.values = count_values(inv.signed, inv.unsigned, kmask, kval)
    return inv


def _diversify(dom: Domain, obs: list[Observation], samples: list[dict], timeout_ms: int,
               canon: Canon) -> tuple[list[dict], set[str], int, bool]:
    """Samples are random valid inputs, so a rare value (r0 = 1 for 1 % of the inputs)
    may never show. Without any sample at the point, a first model of the union gives
    one. Then for every register the samples show with one value the solver looks for
    a pass where it differs: the model (every register's value in that pass) joins the
    samples, or unsat proves the register constant at the point. Returns (samples,
    constant registers, queries, decided: no query was 'unknown')."""
    samples = list(samples)
    const: set[str] = set()
    q, decided = 0, True
    u = None

    def union():
        nonlocal u
        if u is None:
            u = _Union(dom, canon.passes(obs, OBSERVED), OBSERVED, timeout_ms,
                       canon.constraints)
        return u

    def add(m):
        samples.append({k: m.eval(u.X[k], model_completion=True).as_long() for k in OBSERVED})

    if not samples:                                  # one witness before any comparison
        n0 = union().queries
        res, m = u.check()
        q += u.queries - n0
        if res == z3.sat:
            add(m)
        elif res == z3.unsat:                         # no valid pass at all: nothing varies
            return samples, set(OBSERVED), q, True
        else:
            return samples, set(), q, False
    for r in OBSERVED:
        vals = {d[r] for d in samples}
        if len(vals) > 1:
            continue
        v = vals.pop()
        if all(z3.is_bv_value(t) and t.as_long() == v
               for t in (z3.simplify(o.regs[r]) for o in obs)):
            const.add(r)                              # a constant term in every pass
            continue
        n0 = union().queries
        res, m = u.check(u.X[r] != v)
        q += u.queries - n0
        if res == z3.sat:
            add(m)
        elif res == z3.unsat:
            const.add(r)
        else:
            decided = False
    return samples, const, q, decided


def _relations(dom: Domain, inv: Invariant, obs: list[Observation], samples: list[dict],
               timeout_ms: int, canon: Canon, const: set = frozenset()) -> None:
    """Register relations x = c +- (y << k) at the point. Every (sign, k) the samples
    allow (they fix c) is a candidate and is proved by the solver; a failed proof's
    model joins the samples and removes the candidates it refutes (samples x = y in
    {0, 0x80000000} allow x = y and x = -y; the first fails, the second is still
    proved). Every proven relation is kept. The samples come from _diversify: a
    register they show with one value is constant (const) unless the solver could not
    decide it. relations_complete is False when the search did not
    decide every candidate (an undecided query, or MAX_PROOFS). Every other register
    is a candidate y, also one whose own relation to x is proved: the reverse
    direction is proved on its own (with a shift it need not hold, and on
    output-sensitive bits it checks other bits; step 4 merges equal checks)."""
    x = inv.reg
    xs = [d[x] for d in samples]
    if len(set(xs)) < 2:
        if x not in const:                           # x varies, no second value found
            inv.relations_complete = False
        return
    proofs = 0
    for y in OBSERVED:
        if y == x:                 # each direction on its own: with a shift the reverse need
            continue               # not hold, and on output-sensitive bits the two
                                   # directions check different bits (step 4 merges
                                   # the checks that are the same)
        pairs = {(d[x], d[y]) for d in samples}
        if len({p[1] for p in pairs}) < 2:          # y constant: x would be constant too
            if y not in const:                       # no second value of y was found
                inv.relations_complete = False
            continue
        u = None
        for k in range(32):
            for sign in (1, -1):
                c = {(xv - sign * (yv << k)) & MASK for xv, yv in pairs}
                if len(c) != 1:
                    continue                         # refuted by a sample or a model
                if proofs >= MAX_PROOFS:
                    inv.relations_complete = False   # candidates left undecided
                    return
                proofs += 1
                rel = Relation(y, sign, k, c.pop())
                if u is None:
                    u = _Union(dom, canon.passes(obs, [x, y]), [x, y], timeout_ms,
                               canon.constraints)
                X, Y = u.X[x], u.X[y]
                n0 = u.queries
                r, m = u.check(X - rel.sign * (Y << rel.shift) != rel.const)
                inv.queries += u.queries - n0
                if r == z3.unsat:
                    inv.relations.append(rel)
                elif r == z3.sat:
                    pairs.add((m.eval(X, model_completion=True).as_long(),
                               m.eval(Y, model_completion=True).as_long()))
                else:
                    inv.relations_complete = False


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
        p.max_executions = max((o.index + 1 for o in by_key.get(p.key, [])), default=0)
    smp = sample_passes(dom, sym, samples, seed, timeout_ms)
    out: dict[tuple[int, str], Invariant] = {}
    notes = []
    ivs = Intervals(dom)
    canon = Canon(dom, sym.unknowns)
    q = 0
    for p in points.values():
        obs = by_key.get(p.key, [])
        if not obs:
            notes.append(f"{p.key:#x} ({p.text}): never executes from this entry, no invariant")
            continue
        if not p.regs:                    # flags only (cmp, tst): its passive probe needs
            continue                      # no invariant and no second values
        psmp, const, dq, decided = _diversify(dom, obs, smp.get(p.key, []), timeout_ms,
                                              canon)
        q += dq
        if not decided:
            notes.append(f"{p.key:#x}: the search for second values of the registers did "
                         "not finish (solver timeout); relations may be missing")
        for reg in p.regs:
            inv = register_invariant(dom, p.key, reg, obs, psmp, timeout_ms, ivs, canon)
            _relations(dom, inv, obs, psmp, timeout_ms, canon, const)
            inv.diversification_complete = decided
            inv.unknown_inputs = _unknown_vars(obs, reg, sym.unknowns)
            inv.out_mask = p.bits(reg)
            inv.proj = pr = projection_of(inv.out_mask, reg)
            if pr is not None:                        # only part of it reaches the
                pobs = [Observation(o.key, o.index, {**o.regs, reg: pr.term(o.regs[reg])},
                                    o.path) for o in obs]          # outputs: its own
                pspl = [{**d, reg: pr.value(d[reg])} for d in psmp]   # invariant
                pinv = register_invariant(dom, p.key, reg, pobs, pspl, timeout_ms, ivs, canon)
                pinv.implied_mask |= pr.zeros             # zero by construction
                pinv.known_mask |= pr.zeros
                pinv.known_value &= ~pr.zeros & MASK
                pinv.diversification_complete = decided
                pinv.unknown_inputs = inv.unknown_inputs
                pinv.out_mask, inv.out = inv.out_mask, pinv
                q += pinv.queries
                if not pinv.tight:
                    notes.append(f"{p.key:#x} {inv.proj_expr()}: the solver timed out on "
                                 "some query; the invariant is sound but not tight")
            if not inv.tight:
                notes.append(f"{p.key:#x} {reg}: the solver timed out on some query; the "
                             "invariant is sound but not tight")
            if not inv.relations_complete:
                notes.append(f"{p.key:#x} {reg}: the register-relation search did not "
                             "decide every candidate (solver timeout or the proof limit); "
                             "the relations kept are proved, others may be missing")
            out[(p.key, reg)] = inv
            q += inv.queries
            if progress:
                progress(p.key, reg)
    return Invariants(out, samples, time.time() - t0, q, notes)
