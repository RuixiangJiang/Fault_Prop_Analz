"""Step 4 - abstract state and the per-instruction transfer function.

The state carries two things at every program point:

1. TAINT ("may differ from the fault-free run")
     rt   : set of tainted register-space BYTE offsets. Byte granularity makes
            NG/ZR/CY/OV independent and handles s0/s1 vs d0 aliasing.
     mem  : set of tainted memory locations Loc(base, off, size).
            Loc(None, ...) = TOP = "some unknown address" (aliases everything).

2. GOLDEN ADDRESS VALUES (to decide whether two memory accesses can overlap)
     vals : register -> AV(base, off). `base` is the set of provenance roots the
            value was computed from (e.g. {'r4@in'} = r4 at snippet entry,
            {'ld@8000482.3'} = a value loaded by that instruction), `off` is the
            exact constant offset from that root, or None if not affine.
            Constants are AV(frozenset(), c).
     mv   : must-location -> AV stored there (store-to-load forwarding). At -O0
            every pointer is spilled to the stack and reloaded before each use;
            forwarding keeps the reloaded pointer's provenance (e.g. 'r0@in')
            instead of a fresh root per reload, which --noalias relies on.

Taint propagates at P-code-op granularity (not instruction granularity), so
`ldr r1, [r2], #4` with tainted memory taints r1 but not r2, and `ands` leaves
the taint of OV alone because it does not write OV.

Rules that matter for soundness:
  * a P-code output is tainted if any input is tainted; LOAD also checks the
    memory taint at every location the address may alias
  * a store through a tainted address taints TOP (the value went somewhere
    unknown) and the golden location (it was not written as expected)
  * after `if (!cond) goto <next insn>` (IT-block predication) all writes are
    weak (old taint OR new taint); if cond itself is tainted they are tainted
  * a clean store kills taint only for a must-location: exact offset, single
    root, and that root is not re-defined inside a loop
  * calls follow AAPCS: the callee depends on r0-r3, s0-s15 and memory, and
    clobbers r0-r3, r12, flags, s0-s15 (and memory, when an input is tainted)
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import NamedTuple

from .step2_lift import FLAG_REGS, LOCAL_REGS, Lifted, V, register_map

EMPTY: frozenset = frozenset()


def mask(nbytes: int) -> int:
    return (1 << (8 * nbytes)) - 1


class AV(NamedTuple):
    base: frozenset
    off: int | None
    alts: frozenset | None = None    # base empty, off None: the value is one of these constants


UNKNOWN_INT = AV(EMPTY, None)
MAX_ALTS = 8
# root added when a pointer-derived value meets a value with no root (a constant or
# plain integer) at a join: the result may be an absolute address, so --noalias
# must not separate it from anything
ABS = frozenset({"#abs"})
THUMB = frozenset({"#thumb"})      # x & ~1: a branch target with the Thumb bit cleared


def const_set(a: AV) -> frozenset | None:
    """Possible values of a root-free value, if known."""
    if a.base:
        return None
    if a.off is not None:
        return frozenset({a.off})
    return a.alts


def av_join(a: AV, b: AV) -> AV:
    if a == b:
        return a
    sa, sb = const_set(a), const_set(b)
    if sa is not None and sb is not None:
        u = sa | sb
        return AV(EMPTY, None, u) if len(u) <= MAX_ALTS else UNKNOWN_INT
    if not a.base and not b.base:
        return UNKNOWN_INT
    base = a.base | b.base
    if not a.base or not b.base:
        base |= ABS
    return AV(base, None)


class Loc(NamedTuple):
    base: frozenset | None
    off: int | None
    size: int


TOP = Loc(None, None, 0)


def fmt_loc(loc: Loc) -> str:
    if loc.base is None:
        return "mem[?]"
    if loc.off is None:
        off = "+?"
    else:
        so = loc.off - (1 << 32) if loc.off >= 1 << 31 else loc.off      # signed for display
        off = f"-{-so:#x}" if so < 0 else f"+{so:#x}"
    if not loc.base:
        return f"mem[{loc.off:#x}:{loc.size}]" if loc.off is not None else f"mem[?:{loc.size}]"
    return f"mem[{'+'.join(sorted(loc.base))}{off}:{loc.size}]"


# --------------------------------------------------------------------------- registers

_REGMAP = register_map()
_NAME_OF = {}
for _n, (_o, _s) in _REGMAP.items():
    _NAME_OF.setdefault((_o, _s), _n)

# call inputs (AAPCS): r0-r3 and s0-s15, and sp, through which the callee reads the
# arguments passed on the stack (a corrupted sp makes it read other words)
ARG_REGS = ["r0", "r1", "r2", "r3"] + [f"s{i}" for i in range(16)] + ["sp"]
CALL_CLOBBER = (["r0", "r1", "r2", "r3", "r12"] + list(FLAG_REGS) +
                ["Q", "GE1", "GE2", "GE3", "GE4"] + [f"s{i}" for i in range(16)])


def reg_vn(name: str) -> V:
    off, size = _REGMAP[name]
    return V("register", off, size, name)


def default_root(key: tuple[int, int]) -> AV:
    name = _NAME_OF.get(key, f"reg{key[0]:x}_{key[1]}")
    return AV(frozenset({f"{name}@in"}), 0)


# --------------------------------------------------------------------------- state

class State:
    __slots__ = ("rt", "vals", "mem", "mv")

    def __init__(self, rt=None, vals=None, mem=None, mv=None):
        self.rt: set[int] = rt if rt is not None else set()
        self.vals: dict[tuple[int, int], AV] = vals if vals is not None else {}
        self.mem: set[Loc] = mem if mem is not None else set()
        self.mv: dict[Loc, AV] = mv if mv is not None else {}

    def copy(self) -> "State":
        return State(set(self.rt), dict(self.vals), set(self.mem), dict(self.mv))

    def __eq__(self, o) -> bool:
        return (self.rt == o.rt and self.mem == o.mem and self.vals == o.vals
                and self.mv == o.mv)

    def join(self, o: "State") -> "State":
        vals = {}
        for k in self.vals.keys() | o.vals.keys():
            a = self.vals.get(k) or default_root(k)
            b = o.vals.get(k) or default_root(k)
            j = av_join(a, b)
            if j != default_root(k):
                vals[k] = j
        mv = {k: av_join(v, o.mv[k]) for k, v in self.mv.items() if k in o.mv}
        return State(self.rt | o.rt, vals, self.mem | o.mem, mv)

    # register helpers
    def reg_tainted(self, v: V) -> bool:
        return any(b in self.rt for b in range(v.offset, v.offset + v.size))

    def get_val(self, v: V, insn_addr: int) -> AV:
        key = (v.offset, v.size)
        if key in self.vals:
            return self.vals[key]
        for (o, s) in self.vals:
            if o < v.offset + v.size and v.offset < o + s:       # overlapping, other shape
                return AV(frozenset({f"mix@{insn_addr:x}.{v.offset:x}"}), 0)
        return default_root(key)

    def set_val(self, v: V, val: AV) -> None:
        key = (v.offset, v.size)
        for k in [k for k in self.vals if k != key and k[0] < v.offset + v.size
                  and v.offset < k[0] + k[1]]:
            del self.vals[k]
        if val == default_root(key):
            self.vals.pop(key, None)
        else:
            self.vals[key] = val

    def tainted_names(self) -> list[str]:
        out = []
        for n, (o, s) in _REGMAP.items():
            if n in LOCAL_REGS or s > 4:
                continue
            if any(b in self.rt for b in range(o, o + s)):
                out.append(n)
        return out


# --------------------------------------------------------------------------- aliasing

@dataclass
class Env:
    cyclic_addrs: set[int]
    noalias: bool = False
    internal_calls: frozenset = frozenset()   # call sites whose callee is inside the snippet
    mixed_calls: frozenset = frozenset()      # indirect calls whose callee may be either

    def single_root(self, root: str) -> bool:
        if root.endswith("@in"):
            return True
        try:
            a = int(root.split("@", 1)[1].split(".", 1)[0], 16)
        except (IndexError, ValueError):
            return False
        return a not in self.cyclic_addrs


def rel(x: int, y: int) -> int:
    """x - y as a signed 32-bit number (offsets wrap: [r4, #-2] is r4 + 0xfffffffe)."""
    return ((x - y + (1 << 31)) & 0xFFFFFFFF) - (1 << 31)


def overlap(a: Loc, b: Loc) -> bool:
    d = rel(b.off, a.off)                      # b starts d bytes after a
    return -b.size < d < a.size


def subtract(m: Loc, cut: Loc) -> list[Loc]:
    """Parts of m not covered by cut (same base, known offsets)."""
    start = rel(m.off, cut.off)                # m = [start, start+size) relative to cut
    end = start + m.size
    if end <= 0 or start >= cut.size:
        return [m]
    out = []
    if start < 0:
        out.append(Loc(m.base, m.off, -start))
    if end > cut.size:
        out.append(Loc(m.base, (cut.off + cut.size) & 0xFFFFFFFF, end - cut.size))
    return out


def may_alias(a: Loc, b: Loc, env: Env) -> bool:
    """Can two golden locations overlap?

    * TOP (unknown address) overlaps everything.
    * Same provenance: compare offsets, but only when every root has a single value
      per run. A root defined inside a loop (e.g. a pointer loaded in every
      iteration) names a different address in each iteration, so [r4] stored in
      iteration k and [r4, #4] loaded in iteration k+1 can be the same word.
    * Different provenance: may overlap. With --noalias, two locations are disjoint
      only if both are built from snippet-entry registers (r0@in, sp@in, ...) and
      share no root. Pointers loaded from memory, call results and absolute
      addresses are never assumed distinct: two pointers loaded from different
      places can hold the same address, and an argument can point to a global.
    """
    if a.base is None or b.base is None:
        return True
    if a.base == b.base:
        if a.off is None or b.off is None or any(r.startswith("#") for r in a.base):
            return True                            # (p & ~1) and (p+1 & ~1) can coincide
        if not all(env.single_root(r) for r in a.base):
            return True
        return overlap(a, b)
    if not env.noalias or not a.base or not b.base:
        return True
    if not all(r.endswith("@in") for r in a.base | b.base):
        return True
    return not a.base.isdisjoint(b.base)


def is_must(loc: Loc, env: Env) -> bool:
    return (loc.base is not None and loc.off is not None and len(loc.base) <= 1
            and all(env.single_root(r) for r in loc.base))


# --------------------------------------------------------------------------- constant folding

def _sx(v: int, n: int) -> int:
    v &= mask(n)
    return v - (1 << (8 * n)) if v >> (8 * n - 1) else v


def _fold(oc: str, a: list[int], s: list[int], o: int) -> int | None:
    x = a[0] if a else 0
    y = a[1] if len(a) > 1 else 0
    if oc == "COPY":
        return x
    if oc == "INT_ADD":
        return x + y
    if oc == "INT_SUB":
        return x - y
    if oc == "INT_MULT":
        return x * y
    if oc == "INT_AND":
        return x & y
    if oc == "INT_OR":
        return x | y
    if oc == "INT_XOR":
        return x ^ y
    if oc == "INT_LEFT":
        return x << y if y < 8 * o else 0
    if oc == "INT_RIGHT":
        return x >> y if y < 8 * s[0] else 0
    if oc == "INT_SRIGHT":
        return _sx(x, s[0]) >> min(y, 8 * s[0])
    if oc == "INT_NEGATE":
        return ~x
    if oc == "INT_2COMP":
        return -x
    if oc == "INT_ZEXT":
        return x
    if oc == "INT_SEXT":
        return _sx(x, s[0])
    if oc == "INT_EQUAL":
        return int(x == y)
    if oc == "INT_NOTEQUAL":
        return int(x != y)
    if oc == "INT_LESS":
        return int(x < y)
    if oc == "INT_LESSEQUAL":
        return int(x <= y)
    if oc == "INT_SLESS":
        return int(_sx(x, s[0]) < _sx(y, s[1]))
    if oc == "INT_SLESSEQUAL":
        return int(_sx(x, s[0]) <= _sx(y, s[1]))
    if oc == "INT_CARRY":
        return int(x + y > mask(s[0]))
    if oc == "INT_SCARRY":
        r = _sx(x, s[0]) + _sx(y, s[1])
        return int(r != _sx(r, s[0]))
    if oc == "INT_SBORROW":
        r = _sx(x, s[0]) - _sx(y, s[1])
        return int(r != _sx(r, s[0]))
    if oc == "BOOL_NEGATE":
        return int(not x)
    if oc == "BOOL_AND":
        return int(bool(x) and bool(y))
    if oc == "BOOL_OR":
        return int(bool(x) or bool(y))
    if oc == "BOOL_XOR":
        return int(bool(x) != bool(y))
    if oc == "SUBPIECE":
        return x >> (8 * y)
    if oc == "PIECE":
        return (x << (8 * s[1])) | y
    if oc == "POPCOUNT":
        return bin(x & mask(s[0])).count("1")
    if oc in ("INT_DIV", "INT_REM") and y:
        return x // y if oc == "INT_DIV" else x % y
    return None


def _absorbed(oc: str, vals: list[AV], sizes: list[int], out_size: int) -> int | None:
    """Result fixed by one constant operand whatever the others are: x & 0, x * 0,
    x | ~0, a shift by at least the operand width, BOOL_AND false / BOOL_OR true."""
    consts = [v.off for v in vals if not v.base and v.off is not None]
    if oc in ("INT_AND", "INT_MULT", "BOOL_AND") and 0 in consts:
        return 0
    if oc == "INT_OR" and mask(out_size) in [c & mask(out_size) for c in consts]:
        return mask(out_size)
    if oc == "BOOL_OR" and any(c for c in consts):
        return 1
    if (oc in ("INT_LEFT", "INT_RIGHT") and len(vals) == 2 and not vals[1].base
            and vals[1].off is not None and vals[1].off >= 8 * sizes[0]):
        return 0
    return None


def _affine(v: AV) -> bool:
    """v is exactly 'sum of its roots + v.off' (no #abs / #thumb marker)."""
    return v.off is not None and not any(r.startswith("#") for r in v.base)


def evaluate(oc: str, vals: list[AV], sizes: list[int], out_size: int,
             env: "Env | None" = None) -> AV:
    r = _absorbed(oc, vals, sizes, out_size)
    if r is not None:                           # and.w r3, r4, #0 -> 0 whatever r4 is
        return AV(EMPTY, r)
    if vals and all(not v.base and v.off is not None for v in vals):
        r = _fold(oc, [v.off for v in vals], sizes, out_size)
        if r is not None:
            return AV(EMPTY, r & mask(out_size))
    sets = [const_set(v) for v in vals]
    if vals and all(x is not None for x in sets):            # small constant sets
        combos = [[]]
        for st_ in sets:
            combos = [c + [x] for c in combos for x in st_]
            if len(combos) > 4 * MAX_ALTS:
                break
        if len(combos) <= 4 * MAX_ALTS:
            res = set()
            for c in combos:
                r = _fold(oc, c, sizes, out_size)
                if r is None:
                    res = None
                    break
                res.add(r & mask(out_size))
            if res is not None:
                if len(res) == 1:
                    return AV(EMPTY, res.pop())
                return AV(EMPTY, None, frozenset(res)) if len(res) <= MAX_ALTS else UNKNOWN_INT
    base = frozenset().union(*(v.base for v in vals)) if vals else EMPTY
    if oc in ("COPY", "INT_ZEXT") and vals:
        return vals[0]
    # offsets are added and subtracted only for affine values (roots + offset); a
    # value carrying a marker (#thumb: x & ~1, #abs) is not root + offset, so
    # (r4 + 1) & ~1 - (r4 & ~1) is 0 or 2 depending on r4, not 1
    if oc == "INT_ADD" and len(vals) == 2:
        a, b = vals
        if not (a.base and b.base) and _affine(a) and _affine(b):
            return AV(base, (a.off + b.off) & mask(out_size))
    if oc == "INT_SUB" and len(vals) == 2:
        a, b = vals
        if _affine(a) and _affine(b):
            if not b.base:
                return AV(a.base, (a.off - b.off) & mask(out_size))
            # same roots cancel only if each root has one value per run: a pointer
            # loaded in a loop names a different address in every iteration
            if a.base == b.base and env is not None and all(env.single_root(r) for r in a.base):
                return AV(EMPTY, (a.off - b.off) & mask(out_size))
    # one pointer plus or minus an integer stays inside the pointer's object; anything
    # else built from a pointer (0 - r4, r4 + r5, bic r3, r4, #3, mul, shifts) can be
    # an address outside it, so it may alias anything, even under --noalias
    if oc == "INT_ADD" and sum(1 for v in vals if v.base) == 1:
        return AV(base, None)
    if oc == "INT_SUB" and len(vals) == 2 and vals[0].base and not vals[1].base:
        return AV(base, None)
    if oc == "INT_SEXT" and vals:
        return AV(base, None)
    if (oc == "INT_AND" and base and len(vals) == 2
            and any(not v.base and v.off == mask(out_size) & ~1 for v in vals)):
        # pc = x & ~1: keep x's offset, so that lr & ~1 resolves as a return to the
        # caller but (lr + 16) & ~1 does not
        x = next(v for v in vals if v.base)
        return AV(base | THUMB, x.off if _affine(x) else None)
    return AV(base | ABS if base else EMPTY, None)


# op(x, x) is a constant whatever x is, in the golden and the faulty run alike
SELF_IDENTITY = {"INT_XOR": 0, "INT_SUB": 0, "BOOL_XOR": 0, "INT_NOTEQUAL": 0,
                 "INT_LESS": 0, "INT_SLESS": 0, "INT_SBORROW": 0,
                 "INT_EQUAL": 1, "INT_LESSEQUAL": 1, "INT_SLESSEQUAL": 1}


def decided_by_clean_const(oc: str, ins: list[tuple[bool, AV]], out_size: int) -> bool:
    """True if a clean operand alone fixes the result (AND/MULT with 0, OR with all
    ones, BOOL_OR with true, a shift by at least the width). A clean operand has its golden value in the faulty run
    too, so the result cannot differ. Needed because SLEIGH writes e.g. the LSLS carry
    as `((n == 0) && CY) || ...`: with n = 3 the old CY never reaches the new CY."""
    if oc in ("INT_LEFT", "INT_RIGHT"):          # shift by a clean amount >= the width
        amt_t, amt = ins[1]
        return not amt_t and not amt.base and amt.off is not None and amt.off >= 8 * out_size
    clean = [a for t, a in ins if not t]
    return bool(clean) and _absorbed(oc, clean, [out_size] * len(clean), out_size) is not None


# --------------------------------------------------------------------------- transfer

@dataclass
class Effect:
    reads_tainted: set[str] = field(default_factory=set)   # tainted architectural inputs
    arch_writes: set[str] = field(default_factory=set)
    mem_writes: list[Loc] = field(default_factory=list)
    ind_targets: set[int] = field(default_factory=set)   # constant golden targets (bx r3)
    ind_corrupt: bool = False   # target may differ in the faulty run: may go anywhere
    ind_unknown: bool = False                            # some visit had a non-constant target
    ind_caller: bool = False                             # some visit returned to the caller (lr@in)
    out_tainted: bool = False        # some architectural output may differ
    decision_tainted: bool = False   # its control decision may differ
    call_tainted: bool = False       # a call whose inputs may differ

    def merge(self, o: "Effect") -> None:
        self.reads_tainted |= o.reads_tainted
        self.arch_writes |= o.arch_writes
        self.ind_targets |= o.ind_targets
        self.ind_unknown |= o.ind_unknown
        self.ind_caller |= o.ind_caller
        self.ind_corrupt |= o.ind_corrupt
        self.out_tainted |= o.out_tainted
        self.decision_tainted |= o.decision_tainted
        self.call_tainted |= o.call_tainted


def exec_insn(L: Lifted, st: State, env: Env, seed: str | None = None,
              seed_regs: tuple[str, ...] = (), force: bool = False) -> Effect:
    """Apply one instruction to `st` in place and return what it did.

    seed  None   ordinary instruction
          'data' faulted instruction, data-fault model: values it loads from memory
                 are corrupted (for an instruction without loads: all destinations)
          'skip' faulted instruction, skip model: every destination keeps a stale
                 value; a skipped branch may also fall through
          'regs' faulted instruction executes, then `seed_regs` are corrupted
    force  True  instruction is control-dependent on a tainted decision: all of
                 its architectural writes are tainted (implicit flow)
    """
    eff = Effect()
    addr = L.insn.addr
    ut: set[int] = set()                         # tainted bytes of unique-space temporaries
    uv: dict[tuple[int, int], AV] = {}           # their golden values
    cond = {"mode": False, "taint": False}
    data_seed = seed == "data" and L.has_load
    wrote: set[int] = set()          # register bytes written so far by this instruction
    # Per-op record for the "why" column: which tainted inputs each op read and what
    # it wrote. A backward pass at the end keeps only inputs that reach a tainted
    # architectural output, a tainted store, or a tainted decision.
    trace: list[dict] = []
    cur: list[tuple] = []            # reads of the op being executed: (space, start, size, tainted, label)
    why: set[str] = set()
    vid: dict[tuple, object] = {}    # value identity of varnodes written in this insn
    # values written after a predication CBRANCH: the state after the instruction gets
    # old-or-new, but later ops of the same instruction run only when the condition
    # held, so they read the new value (bxvs lr: the target is lr, not lr-or-old-pc)
    strong: dict[tuple, AV] = {}

    def implicit() -> bool:
        return cond["mode"] and cond["taint"]

    def rd(v: V) -> tuple[bool, AV]:
        if v.space == "const":
            return False, AV(EMPTY, v.offset & mask(v.size))
        if v.space == "unique":
            # byte-granular: SLEIGH often writes a 4-byte temporary and reads 2-byte
            # pieces of it (uadd16, usub16, sadd16, ...)
            t = any(b in ut for b in range(v.offset, v.offset + v.size))
            cur.append(("unique", v.offset, v.size, t, None))
            val = strong.get(("unique", v.offset, v.size)) or uv.get((v.offset, v.size))
            if val is None:
                over = [a for (o, sz), a in uv.items() if o < v.offset + v.size and v.offset < o + sz]
                val = AV(frozenset().union(*(a.base for a in over)), None) if over else UNKNOWN_INT
            return t, val
        if v.space == "register":
            t = st.reg_tainted(v)
            true_input = v.name not in LOCAL_REGS and not any(
                b in wrote for b in range(v.offset, v.offset + v.size))
            cur.append(("register", v.offset, v.size, t, v.label() if true_input else None))
            return t, strong.get(("register", v.offset, v.size)) or st.get_val(v, addr)
        if v.space == "ram":                                   # direct memory read
            loc = Loc(EMPTY, v.offset, v.size)
            hits = [m for m in st.mem if may_alias(m, loc, env)]
            cur.append(("ram", v.offset, v.size, bool(hits), fmt_loc(loc)))
            return bool(hits) or data_seed, loaded_value(loc, f"{v.offset:x}")
        return False, UNKNOWN_INT

    def loaded_value(loc: Loc, tag: str) -> AV:
        if is_must(loc, env) and loc in st.mv:
            return st.mv[loc]                      # forwarded from an earlier store
        return AV(frozenset({f"ld@{addr:x}.{tag}"}), 0)

    def remember(loc: Loc, val: AV) -> None:
        """Golden memory values: what this store leaves in memory (taint is separate)."""
        clobbered = [k for k in st.mv if may_alias(k, loc, env)]
        if is_must(loc, env) and not cond["mode"]:
            for k in clobbered:
                del st.mv[k]
            st.mv[loc] = val
        elif is_must(loc, env) and loc in st.mv:     # predicated store: either value
            old = st.mv[loc]
            for k in clobbered:
                del st.mv[k]
            st.mv[loc] = av_join(old, val)
        else:
            for k in clobbered:
                del st.mv[k]

    def store(aval: AV, size: int, vt: bool, at: bool, val: AV = UNKNOWN_INT) -> None:
        vt = vt or force or implicit()
        loc = Loc(aval.base, aval.off, size)
        remember(loc, val)
        eff.mem_writes.append(loc)
        trace.append({"sink": at or vt, "reads": list(cur)})
        if at:
            st.mem.update((TOP, loc))
            eff.out_tainted = True
        elif vt:
            st.mem.add(loc)
            eff.out_tainted = True
        elif not cond["mode"] and is_must(loc, env):
            # a clean store overwrites exactly its bytes: keep the rest of any
            # tainted location it partially covers (str 4 bytes, then strb 1 byte)
            hit = [m for m in st.mem if m.base == loc.base and m.off is not None
                   and overlap(m, loc)]
            for m in hit:
                st.mem.discard(m)
                st.mem.update(subtract(m, loc))

    def wr(v: V, t: bool, val: AV) -> None:
        weak = cond["mode"]
        if weak and v.space in ("unique", "register"):
            for k in [k for k in strong if k[0] == v.space and k[1] < v.offset + v.size
                      and v.offset < k[1] + k[2]]:
                del strong[k]
            strong[(v.space, v.offset, v.size)] = val
        if v.space == "unique":
            key = (v.offset, v.size)
            rng = range(v.offset, v.offset + v.size)
            t = t or implicit()
            if weak and key in uv:
                val = av_join(uv[key], val)
            trace.append({"w": ("unique", v.offset, v.size), "t": t, "weak": weak,
                          "arch": False, "reads": list(cur)})
            if t:
                ut.update(rng)
            elif not weak:
                ut.difference_update(rng)
            for k in [k for k in uv if k != key and k[0] < v.offset + v.size and v.offset < k[0] + k[1]]:
                del uv[k]
            uv[key] = val
            return
        if v.space == "register":
            arch = v.name not in LOCAL_REGS
            t = t or implicit() or (force and arch)
            rng = range(v.offset, v.offset + v.size)
            trace.append({"w": ("register", v.offset, v.size), "t": t, "weak": weak,
                          "arch": arch, "reads": list(cur)})
            wrote.update(rng)
            if t:
                st.rt.update(rng)
            elif not weak:
                st.rt.difference_update(rng)
            st.set_val(v, av_join(st.get_val(v, addr), val) if weak else val)
            if arch:
                eff.arch_writes.add(v.label())
                eff.out_tainted |= t
            return
        if v.space == "ram":
            store(AV(EMPTY, v.offset), v.size, t, False, val)

    def call_effect(target_t: bool) -> None:
        """AAPCS summary of an external call (for blx r3 whose callee may also be code
        of the snippet, step 5 sends the state before the call to those callees)."""
        tainted_args = [n for n in ARG_REGS if st.reg_tainted(reg_vn(n))]
        tin = target_t or bool(tainted_args) or bool(st.mem) or force or implicit()
        if tin:
            why.update(tainted_args)
            if st.mem:
                why.add("memory")
        for n in CALL_CLOBBER:
            v = reg_vn(n)
            val = AV(frozenset({f"ret@{addr:x}.{n}"}), 0) if n.startswith("r") else UNKNOWN_INT
            wr(v, tin, val)
        st.mv.clear()                              # callee may write any memory
        if tin:
            st.mem.add(TOP)
            eff.call_tainted = True

    def record_target(tv: AV, tainted: bool) -> None:
        """Golden target(s) of an indirect transfer; a tainted target means the faulty
        run may continue at any instruction (or leave the snippet)."""
        eff.ind_corrupt |= tainted
        cs = const_set(tv)
        if cs:
            eff.ind_targets.update(x & ~1 for x in cs)
        elif tv.base - THUMB == frozenset({"lr@in"}) and tv.off == 0:
            eff.ind_caller = True                  # return to whoever called the snippet
        else:
            eff.ind_unknown = True

    def ident(v: V):
        """Same id => same value in the faulty run too."""
        if v.space == "const":
            return ("c", v.offset)
        key = (v.space, v.offset, v.size)
        if key in vid:
            return vid[key]
        if v.space == "register" and not any(b in wrote for b in range(v.offset, v.offset + v.size)):
            return ("in",) + key               # register as it was at instruction start
        return ("?", key, len(trace))          # unknown: never equal to anything else

    for i, op in enumerate(L.ops):
        oc = op.opcode
        cur.clear()
        if op.out is not None:
            same_in = len(op.ins) == 2 and ident(op.ins[0]) == ident(op.ins[1])
            copy_id = ident(op.ins[0]) if oc == "COPY" else None
            okey = (op.out.space, op.out.offset, op.out.size)
            for k in [k for k in vid if k[0] == okey[0] and k[1] < okey[1] + okey[2]
                      and okey[1] < k[1] + k[2]]:
                del vid[k]
        if oc == "LOAD":
            at, aval = rd(op.ins[1])
            loc = Loc(aval.base, aval.off, op.out.size)
            hits = [m for m in st.mem if may_alias(m, loc, env)]
            cur.append(("ram", 0, 0, bool(hits), fmt_loc(loc)))
            wr(op.out, at or bool(hits) or data_seed, loaded_value(loc, f"{i}"))
        elif oc == "STORE":
            at, aval = rd(op.ins[1])
            vt, vval = rd(op.ins[2])
            store(aval, op.ins[2].size, vt, at, vval)
        elif oc == "CBRANCH":
            t, _ = rd(op.ins[1])
            tgt = op.ins[0]
            trace.append({"sink": t, "reads": list(cur)})
            if tgt.space == "ram" and tgt.offset != L.insn.end:
                eff.decision_tainted |= t or implicit()
            else:                                  # predication / internal skip
                cond["mode"] = True
                cond["taint"] |= t
        elif oc == "BRANCH":
            eff.decision_tainted |= implicit()
        elif oc in ("BRANCHIND", "RETURN"):
            t, tv = rd(op.ins[0])
            record_target(tv, t)
            trace.append({"sink": t, "reads": list(cur)})
            eff.decision_tainted |= t or implicit()
        elif oc in ("CALL", "CALLIND"):
            tt, tv = rd(op.ins[0]) if oc == "CALLIND" else (False, None)
            if tv is not None:
                record_target(tv, tt)
            trace.append({"sink": tt, "reads": list(cur)})
            tt = tt or implicit()
            eff.decision_tainted |= tt
            if addr in env.internal_calls:
                # callee is analysed as part of the snippet: no AAPCS summary; still
                # report a call whose arguments may differ
                tainted_args = [n for n in ARG_REGS if st.reg_tainted(reg_vn(n))]
                if tainted_args or tt:
                    eff.call_tainted = True
                    why.update(tainted_args)
            else:
                call_effect(tt)
        elif oc == "CALLOTHER":
            ins = [rd(v) for v in op.ins[1:]]
            if op.out is not None:
                base = frozenset().union(*(a.base for _, a in ins)) if ins else EMPTY
                wr(op.out, any(t for t, _ in ins), AV(base | ABS if base else EMPTY, None))
        else:
            ins = [rd(v) for v in op.ins]
            if op.out is not None:
                val = evaluate(oc, [a for _, a in ins], [v.size for v in op.ins], op.out.size, env)
                t = any(t for t, _ in ins) and not decided_by_clean_const(oc, ins, op.out.size)
                if same_in and oc in SELF_IDENTITY:
                    t, val = False, AV(EMPTY, SELF_IDENTITY[oc])
                wr(op.out, t, val)
                if oc == "COPY" and not cond["mode"]:      # a predicated copy may not happen
                    vid[okey] = copy_id

    # ---- why: walk the op trace backwards from tainted sinks and final arch writes
    needed: set[tuple[str, int]] = set()
    last_seen: set[int] = set()
    for e in reversed(trace):
        if "w" in e:
            sp, start, size = e["w"]
            nb = [(sp, b) for b in range(start, start + size)]
            final_arch = (sp == "register" and e["arch"]
                          and not any(b in last_seen for b in range(start, start + size)))
            if sp == "register":
                last_seen.update(range(start, start + size))
            matters = e["t"] and (final_arch or any(x in needed for x in nb))
            if not e["weak"]:
                needed.difference_update(nb)
        else:
            matters = e["sink"]
        if matters:
            for (sp, start, size, t, label) in e["reads"]:
                if not t:
                    continue
                if label:
                    why.add(label)
                else:
                    needed.update((sp, b) for b in range(start, start + size))
    eff.reads_tainted |= why

    # inside a control region the instruction may or may not run at all, so if it
    # transfers control (beq inside a skipped IT, a nested branch) that decision
    # differs as well
    if force and (L.succs != [L.insn.end] or L.kind == "callind"):
        eff.decision_tainted = True

    # ---- fault seeding (applied after the golden execution of the faulted insn)
    if seed in ("data", "skip") and not data_seed:
        for name in eff.arch_writes:
            st.rt.update(range(*_span(name)))
        st.mem.update(eff.mem_writes)
        if L.kind in ("call", "callind"):
            st.mem.add(TOP)                         # callee's stores did not happen
        eff.out_tainted |= bool(eff.arch_writes or eff.mem_writes)
        if L.kind in ("cbranch", "branch", "return", "branchind", "callind") or L.is_decision:
            eff.decision_tainted = True
        if seed == "skip" and L.kind == "call" and addr in env.internal_calls:
            eff.decision_tainted = True             # the callee does not run
        if seed == "data" and L.kind in ("return", "branchind", "callind"):
            eff.ind_corrupt = True                  # corrupted target register / pc
    elif seed == "regs":
        for name in seed_regs:
            st.rt.update(range(*_span(name)))
        eff.out_tainted = True
        if "pc" in seed_regs:                       # corrupted pc: continue anywhere
            eff.decision_tainted = True
            eff.ind_corrupt = True
    return eff


def flag_semantics(L: Lifted, env: Env | None = None) -> dict[str, list[str]]:
    """What the instruction really does with NG/ZR/CY/OV, from its P-code.

    effective_read  input flag that can change an architectural output, a store or a
                    branch decision (LSLS #6 reads CY in P-code but cannot use it)
    must_write      written on every execution, new value independent of the old one
    may_write       written, but the new value depends on the old one: the old value
                    can survive (LSLS Rd, Rm, Rs with a zero shift amount; any flag
                    write under an IT condition) or feeds the new one (C of ADCS/SBCS)
    preserved       not written, or written back unchanged (SLEIGH writes OV = OV for
                    EORS/ORRS/ORNS and CY = CY for EORS Rd, Rn, Rm)
    Each flag is corrupted on its own and the instruction's P-code is run with the
    same transfer function as the slice (constant and identity rules included).
    """
    env = env or Env(set())
    out = {"effective_read": [], "must_write": [], "may_write": [], "preserved": []}
    for f in FLAG_REGS:
        st = State()
        st.rt.update(range(*_span(f)))
        e = exec_insn(L, st, env)
        others = [n for n in e.arch_writes if n != f]
        if (e.decision_tainted or e.call_tainted
                or any(st.reg_tainted(reg_vn(n)) for n in others if n in _REGMAP)
                or any(m for m in st.mem)):
            out["effective_read"].append(f)
        v = reg_vn(f)
        if f not in L.reg_writes or st.get_val(v, L.insn.addr) == default_root((v.offset, v.size)):
            out["preserved"].append(f)
        else:
            out["may_write" if st.reg_tainted(v) else "must_write"].append(f)
    return out


def _span(name: str) -> tuple[int, int]:
    off, size = _REGMAP[name]
    return off, off + size


def expand_regs(spec: str) -> tuple[str, ...]:
    """'r0,flags,ZR' -> ('r0','NG','ZR','CY','OV')"""
    out: list[str] = []
    lookup = {n.lower(): n for n in _REGMAP}
    for tok in (t.strip() for t in spec.split(",") if t.strip()):
        if tok.lower() in ("flags", "nzcv", "apsr"):
            out += list(FLAG_REGS)
        elif tok.lower() in lookup:
            out.append(lookup[tok.lower()])
        elif tok.lower() in ("n", "z", "c", "v"):
            out.append({"n": "NG", "z": "ZR", "c": "CY", "v": "OV"}[tok.lower()])
        else:
            raise ValueError(f"unknown register '{tok}'")
    return tuple(dict.fromkeys(out))
