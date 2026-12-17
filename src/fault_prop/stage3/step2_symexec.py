"""Step 2 - symbolic execution of the program over the input domain (Z3).

The P-code of every instruction (Stage 1's lifting, SLEIGH fixes included) is
executed on Z3 bit-vector terms. The initial state is the input domain of step 1:
object base addresses, element values, registers and flags are Z3 variables with the
domain's constraints. At a conditional branch the solver checks both sides: a side
that is unsat is dropped, if both are sat the path splits, and an `unknown` for
either side stops the analysis. Every time a path passes a probe point (right after
a candidate instruction, or right after an IT block that holds one, step 3), it
records the terms of r0-r12, lr, sp and N:Z:C:V there together with the path
condition. Every
execution on every path is recorded, so an invariant that the solver proves over
these records holds in every fault-free run with a valid input.

Memory is a set of objects (the domain's buffers and the stack frame). An address
must simplify to an object's base plus a constant; such loads and stores are exact.
A load that resolves to no object returns an unknown value (a fresh variable named
unknown...: an invariant must hold whatever it is). A store that resolves to no
object, or that leaves its object, stops the analysis: a write to an unknown
location could change any later value, and no invariant could be guaranteed.

External calls (AAPCS): r0-r3, r12 and every flag the callee may change (N, Z, C, V,
Q, GE) get unknown values, lr the return address, and every object, the stack below
sp and the callee's stack arguments become unknown. If any value the callee receives
can point into the caller's frame (checked with the solver), the analysis stops. A
return to the caller (a jump to lr's value at entry) ends a path. Control going
anywhere else that is not an instruction of the listing (a branch outside it, a fall
through its end, a jump into the middle of an instruction) stops the analysis.
"""
from __future__ import annotations

from dataclasses import dataclass, field

import z3

from ..stage1.step2_lift import FLAG_REGS, Lifted, register_map
from .step1_load import Domain, Stage3Error

MASK32 = 0xFFFFFFFF


OBSERVED = [f"r{i}" for i in range(13)] + ["lr", "sp"]   # registers a probe can read
RECORDED = OBSERVED + ["nzcv"]                            # what a point records


@dataclass
class Observation:
    """One pass of a path through a probe point: the terms there."""
    key: int                   # the point (instruction the probe follows)
    index: int                 # n-th pass of this path through the point
    regs: dict                 # name -> term: the OBSERVED registers (32 bits) and
                               # "nzcv" (4 bits, N:Z:C:V)
    path: list                 # path condition (list of Z3 booleans)


@dataclass
class _State:
    regs: dict                 # register-space offset -> (size, term)
    mem: dict                  # object name -> {offset: 8-bit term}
    pc: int
    path: list
    steps: int = 0
    seen: dict = field(default_factory=dict)      # point -> passes so far

    def copy(self) -> "_State":
        return _State(dict(self.regs), {k: dict(v) for k, v in self.mem.items()}, self.pc,
                      list(self.path), self.steps, dict(self.seen))


@dataclass
class SymResult:
    observations: list[Observation]
    paths: int
    steps: int
    notes: list[str]           # where unknown values enter (external calls, loads outside)
    ends: list[str]            # how each path ended
    watched: dict = field(default_factory=dict)   # site -> [{register: term}] per execution
    loaded: set = field(default_factory=set)      # objects that some load reads
    queries: int = 0                              # branch feasibility checks
    fresh: int = 0                                # unknown values created
    unknowns: frozenset | None = None             # their names (by provenance: fresh());
                                                  # None: not known, judged by the name


def _bv(v: int, bits: int):
    return z3.BitVecVal(v & ((1 << bits) - 1), bits)


def _b2bv(cond, bits: int = 8):
    return z3.If(cond, _bv(1, bits), _bv(0, bits))


def _fit(x, bits: int):
    """Zero-extend or truncate x to bits."""
    n = x.size()
    if n == bits:
        return x
    if n < bits:
        return z3.ZeroExt(bits - n, x)
    return z3.Extract(bits - 1, 0, x)


def _shift(kind: str, x, y):
    n = x.size()
    if y.size() < n:
        y = z3.ZeroExt(n - y.size(), y)
    elif y.size() > n:
        big = z3.UGE(y, _bv(n, y.size()))
        y2 = z3.Extract(n - 1, 0, y)
        if kind == "INT_SRIGHT":
            return z3.If(big, x >> (n - 1), x >> y2)
        return z3.If(big, _bv(0, n), z3.LShR(x, y2) if kind == "INT_RIGHT" else x << y2)
    if kind == "INT_LEFT":
        return x << y                      # SMT-LIB: shift >= width gives 0, as P-code
    if kind == "INT_RIGHT":
        return z3.LShR(x, y)
    return x >> y                          # arithmetic: sign fill, as P-code


def _sign(x):
    return z3.Extract(x.size() - 1, x.size() - 1, x) == 1


def pcode_op(oc: str, a: list, out_bits: int):
    """Z3 term of one P-code operation (output width out_bits)."""
    x = a[0] if a else None
    y = a[1] if len(a) > 1 else None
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
    if oc in ("INT_LEFT", "INT_RIGHT", "INT_SRIGHT"):
        return _shift(oc, x, y)
    if oc == "INT_NEGATE":
        return ~x
    if oc == "INT_2COMP":
        return -x
    if oc == "INT_ZEXT":
        return z3.ZeroExt(out_bits - x.size(), x)
    if oc == "INT_SEXT":
        return z3.SignExt(out_bits - x.size(), x)
    if oc == "INT_EQUAL":
        return _b2bv(x == y)
    if oc == "INT_NOTEQUAL":
        return _b2bv(x != y)
    if oc == "INT_LESS":
        return _b2bv(z3.ULT(x, y))
    if oc == "INT_LESSEQUAL":
        return _b2bv(z3.ULE(x, y))
    if oc == "INT_SLESS":
        return _b2bv(x < y)
    if oc == "INT_SLESSEQUAL":
        return _b2bv(x <= y)
    if oc == "INT_CARRY":
        n = x.size()
        return _b2bv(z3.Extract(n, n, z3.ZeroExt(1, x) + z3.ZeroExt(1, y)) == 1)
    if oc == "INT_SCARRY":
        r = x + y
        return _b2bv(z3.And(_sign(x) == _sign(y), _sign(r) != _sign(x)))
    if oc == "INT_SBORROW":
        r = x - y
        return _b2bv(z3.And(_sign(x) != _sign(y), _sign(r) != _sign(x)))
    if oc == "BOOL_NEGATE":
        return _b2bv(x == 0, x.size())
    if oc == "BOOL_AND":
        return _b2bv(z3.And(x != 0, y != 0), x.size())
    if oc == "BOOL_OR":
        return _b2bv(z3.Or(x != 0, y != 0), x.size())
    if oc == "BOOL_XOR":
        return _b2bv(z3.Xor(x != 0, y != 0), x.size())
    if oc == "PIECE":
        return z3.Concat(x, y)
    if oc == "INT_DIV":                   # Cortex-M UDIV by zero gives 0 (DIV_0_TRP off)
        return z3.If(y == 0, _bv(0, x.size()), z3.UDiv(x, y))
    if oc == "INT_REM":
        return z3.If(y == 0, x, z3.URem(x, y))
    if oc == "INT_SDIV":
        return z3.If(y == 0, _bv(0, x.size()), x / y)
    if oc == "INT_SREM":
        return z3.If(y == 0, x, z3.SRem(x, y))
    if oc == "POPCOUNT":
        n = x.size()
        s = sum(z3.ZeroExt(out_bits - 1, z3.Extract(i, i, x)) for i in range(n))
        return s
    if oc == "LZCOUNT":
        n = x.size()
        r = _bv(n, out_bits)
        for i in range(n):                # highest set bit wins (last assignment)
            r = z3.If(z3.Extract(i, i, x) == 1, _bv(n - 1 - i, out_bits), r)
        return r
    return None


class SymExec:
    """Symbolic executor of one program (list of Lifted) over one Domain."""

    def __init__(self, lifted: list[Lifted], domain: Domain, points: set[int] = frozenset(),
                 it_last: set[int] = frozenset(), max_steps: int = 400000,
                 max_paths: int = 64, watch: set[int] = frozenset(),
                 timeout_ms: int | None = None):
        """points: instructions a probe follows; those in it_last are the last slot of
        an IT block, whose probe follows the block (recorded when control falls
        through the slot, whether or not it ran). timeout_ms: solver time per query
        (Stage 3's --timeout); a branch whose feasibility, or a pointer whose reach
        into the caller's frame, the solver cannot decide in time stops the analysis
        (Stage3Error), since the paths would not be guaranteed complete."""
        self.L = {x.insn.addr: x for x in lifted}
        self.code = (min(self.L), max(x.insn.end for x in lifted))
        self.dom = domain
        self.points = set(points)
        self.it_last = set(it_last)
        self.max_steps = max_steps
        self.max_paths = max_paths
        self.rmap = register_map()
        self.rname_exact = {}
        for name, (off, size) in self.rmap.items():
            self.rname_exact.setdefault((off, size), name)
        self.solver = z3.Solver()
        if timeout_ms is not None:
            self.solver.set("timeout", timeout_ms)
        self.queries = 0                         # branch feasibility checks
        self.solver.add(*domain.constraints)
        self.notes: list[str] = []
        self._fresh = 0
        self.unknown_names: set[str] = set()
        self.watch = set(watch)
        self.watched: dict[int, list[dict]] = {a: [] for a in self.watch}   # inputs per execution
        self.loaded: set[str] = set()            # objects some load reads
        self._stack_memo: dict[int, bool] = {}   # by AST id: the ASTs are kept alive
        self._stack_keep: dict[int, object] = {}  # (an id is unique only while its AST is)

    # ---------------------------------------------------------------- helpers
    def fresh(self, bits: int, what: str):
        """An unknown value (an external call's result, a load outside the objects, ...);
        its name is recorded, so later steps tell unknowns by where they came from, not
        by what an object happens to be called."""
        self._fresh += 1
        name = f"unknown{self._fresh}_{what}"
        self.unknown_names.add(name)
        return z3.BitVec(name, bits)

    def _note(self, text: str) -> None:
        if text not in self.notes:
            self.notes.append(text)

    def _init_byte(self, off: int):
        """Initial content of register-space byte off (from the domain's registers)."""
        best = None
        for name, (o, s) in self.rmap.items():
            if o <= off < o + s and (best is None or s > best[2]):
                best = (name, o, s)
        if best is None:
            return z3.BitVec(f"init_reg_{off:#x}", 8)
        name, o, s = best
        v = self.dom.reg_init(name, 8 * s)
        b = off - o
        return z3.Extract(8 * b + 7, 8 * b, v)

    def rget(self, st: _State, off: int, size: int):
        e = st.regs.get(off)
        if e is not None and e[0] == size:
            return e[1]
        name = self.rname_exact.get((off, size))
        if name is not None and not any(o < off + size and off < o + s
                                        for o, (s, _) in st.regs.items()):
            return self.dom.reg_init(name, 8 * size)      # untouched register: its input
        parts = []
        for b in range(off, off + size):
            parts.append(self._byte(st.regs, b))
        return parts[0] if size == 1 else z3.simplify(z3.Concat(*reversed(parts)))

    def _byte(self, regs: dict, b: int):
        for o, (s, t) in regs.items():
            if o <= b < o + s:
                return z3.Extract(8 * (b - o) + 7, 8 * (b - o), t) if s > 1 else t
        return self._init_byte(b)

    def rput(self, st: _State, off: int, size: int, val) -> None:
        for o in [o for o, (s, _) in st.regs.items() if o < off + size and off < o + s]:
            s, t = st.regs.pop(o)
            for b in range(o, o + s):           # keep the bytes outside the new value
                if not off <= b < off + size:
                    st.regs[b] = (1, z3.Extract(8 * (b - o) + 7, 8 * (b - o), t) if s > 1 else t)
        st.regs[off] = (size, val)

    def resolve(self, addr) -> tuple[str | None, int | None, object]:
        a = z3.simplify(addr)
        if z3.is_bv_value(a):
            return None, a.as_long(), a
        terms = a.children() if z3.is_app_of(a, z3.Z3_OP_BADD) else [a]
        const, syms = 0, []
        for t in terms:
            if z3.is_bv_value(t):
                const += t.as_long()
            else:
                syms.append(t)
        if len(syms) == 1:
            obj = self.dom.object_of_base(syms[0])
            if obj is not None:
                off = const & MASK32
                return obj, off - (1 << 32) if off >= 1 << 31 else off, a
        return None, None, a

    def load(self, st: _State, addr, size: int):
        obj, off, a = self.resolve(addr)
        if obj is not None and 0 <= off and off + size <= self.dom.size(obj):
            self.loaded.add(obj)
            parts = [st.mem[obj].get(off + i) for i in range(size)]
            parts = [p if p is not None else self.dom.init_byte(obj, off + i)
                     for i, p in enumerate(parts)]
            return parts[0] if size == 1 else z3.simplify(z3.Concat(*reversed(parts)))
        where = f"{obj}+{off}" if obj is not None else str(a)
        self._note(f"load of {size} byte(s) from {where} (no domain object): any value assumed")
        return self.fresh(8 * size, "load")

    def store(self, st: _State, addr, size: int, val, insn) -> None:
        obj, off, a = self.resolve(addr)
        if obj is None or off < 0 or off + size > self.dom.size(obj):
            where = f"{obj}+{off}" if obj is not None else str(a)
            raise Stage3Error(f"{insn.addr:#x} ({insn.text}): store to {where}, outside every "
                              "object of the input domain; no invariant could be guaranteed "
                              "(describe the buffer in the domain)")
        for i in range(size):
            st.mem[obj][off + i] = z3.Extract(8 * i + 7, 8 * i, val) if size > 1 else val

    def is_return(self, st: _State, target) -> bool:
        t = z3.simplify(z3.Extract(31, 1, target) == z3.Extract(31, 1, self.dom.ret))
        if z3.is_true(t):
            return True
        if z3.is_false(t):
            return False
        return self.decide(st, t, "return check: ") is True

    def decide(self, st: _State, cond, where: str = "") -> bool | None:
        """True / False if only that side of cond is feasible on this path, None if
        both are. The solver must answer sat or unsat for both sides: unknown would
        drop a feasible side (an invariant could then fail on it) or keep an
        infeasible one, so it stops the analysis."""
        c = z3.simplify(cond)
        if z3.is_true(c):
            return True
        if z3.is_false(c):
            return False
        s = self.solver
        s.push()
        try:
            s.add(*st.path)
            rt = s.check(c)
            reason = s.reason_unknown() if rt == z3.unknown else ""
            rf = s.check(z3.Not(c))
            if rf == z3.unknown:
                reason = reason or s.reason_unknown()
        finally:
            s.pop()
        self.queries += 2
        if z3.unknown in (rt, rf):
            raise Stage3Error(f"{where}branch feasibility unknown (solver: {reason}); the "
                              "paths, and so the invariants, could not be guaranteed complete")
        can_t, can_f = rt == z3.sat, rf == z3.sat
        if can_t and not can_f:
            return True
        if can_f and not can_t:
            return False
        if not can_t and not can_f:
            raise Stage3Error(f"{where}infeasible path reached (inconsistent domain?)")
        return None

    # ---------------------------------------------------------------- one instruction
    def get(self, st: _State, uniq: dict, v):
        if v.space == "const":
            return _bv(v.offset, 8 * v.size)
        if v.space == "register":
            return self.rget(st, v.offset, v.size)
        if v.space == "unique":
            e = uniq.get(v.offset)
            if e is None or e[0] < v.size:
                raise Stage3Error(f"read of unique[{v.offset:#x}:{v.size}] before it is written")
            return e[1] if e[0] == v.size else z3.Extract(8 * v.size - 1, 0, e[1])
        raise Stage3Error(f"varnode in space {v.space} not supported")

    def put(self, st: _State, uniq: dict, v, val) -> None:
        val = _fit(val, 8 * v.size)
        if v.space == "register":
            self.rput(st, v.offset, v.size, val)
        elif v.space == "unique":
            uniq[v.offset] = (v.size, val)
        else:
            raise Stage3Error(f"write to space {v.space} not supported")

    def run_insn(self, st: _State, L: Lifted, i: int = 0, uniq: dict | None = None) -> list:
        """Execute L's P-code from op i. Returns [(state, outcome)] with outcome
        ('next', addr, executed) | ('return',). The run loop checks that addr is an
        instruction of the listing."""
        uniq = {} if uniq is None else uniq
        ops = L.ops
        if i == 0:
            for op in ops:
                for v in list(op.ins) + ([op.out] if op.out is not None else []):
                    if v.space == "ram" and op.opcode not in ("BRANCH", "CBRANCH", "CALL"):
                        raise Stage3Error(
                            f"{L.insn.addr:#x} ({L.insn.text}): reads memory at the constant "
                            f"address {v.offset:#x}, a literal pool: Stage 1 keeps no data "
                            "words of the listing, so its value is not known here (compile "
                            "with -mslow-flash-data or -mpure-code: constants then come from "
                            "movw/movt)")
        while i < len(ops):
            op = ops[i]
            oc = op.opcode
            if oc in ("BRANCH", "CBRANCH"):
                cond = True if oc == "BRANCH" else (self.get(st, uniq, op.ins[1]) != 0)
                d = True if oc == "BRANCH" else self.decide(
                    st, cond, f"{L.insn.addr:#x} ({L.insn.text}): ")
                if d is None:                    # split the path
                    out = []
                    for take in (True, False):
                        s2 = st.copy()
                        s2.path.append(cond if take else z3.Not(cond))
                        out += self._branch(s2, L, i, op, take, dict(uniq))
                    return out
                return self._branch(st, L, i, op, d, uniq)
            if oc in ("BRANCHIND", "RETURN", "CALLIND"):
                t = self.get(st, uniq, op.ins[0])
                if self.is_return(st, t):
                    return [(st, ("return",))]
                ts = z3.simplify(t)
                if not z3.is_bv_value(ts):
                    raise Stage3Error(f"{L.insn.addr:#x} ({L.insn.text}): indirect target "
                                      f"{ts} is neither constant nor the return address")
                a = ts.as_long() & ~1
                if oc == "CALLIND" and a not in self.L:
                    self._external_call(st, L)
                    return [(st, ("next", L.insn.end, True))]
                return [(st, ("next", a, False))]
            if oc == "CALL":
                a = op.ins[0].offset
                if a in self.L:
                    return [(st, ("next", a, False))]
                self._external_call(st, L)
                return [(st, ("next", L.insn.end, True))]
            if oc == "LOAD":
                val = self.load(st, self.get(st, uniq, op.ins[1]), op.out.size)
                self.put(st, uniq, op.out, val)
            elif oc == "STORE":
                v = self.get(st, uniq, op.ins[2])
                self.store(st, self.get(st, uniq, op.ins[1]), op.ins[2].size, v, L.insn)
            elif oc == "CALLOTHER":
                if op.out is not None:
                    self._note(f"{L.insn.text}: {op.userop} gives any value")
                    self.put(st, uniq, op.out, self.fresh(8 * op.out.size, "callother"))
            elif oc == "SUBPIECE":
                x = self.get(st, uniq, op.ins[0])
                c = op.ins[1].offset
                lo, n = 8 * c, 8 * op.out.size
                x = z3.ZeroExt(max(0, lo + n - x.size()), x)
                self.put(st, uniq, op.out, z3.Extract(lo + n - 1, lo, x))
            else:
                args = [self.get(st, uniq, v) for v in op.ins]
                r = pcode_op(oc, args, 8 * op.out.size if op.out else 0)
                if r is None:
                    raise Stage3Error(f"{L.insn.addr:#x} ({L.insn.text}): P-code op {oc} "
                                      "not supported")
                if op.out is not None:
                    self.put(st, uniq, op.out, r)
            i += 1
        return [(st, ("next", L.insn.end, True))]

    def _branch(self, st, L, i, op, take: bool, uniq) -> list:
        tgt = op.ins[0]
        if not take:
            return self.run_insn(st, L, i + 1, uniq)
        if tgt.space == "const":                 # jump inside the instruction's P-code
            j = i + (tgt.offset - (1 << 64) if tgt.offset >= 1 << 63 else tgt.offset)
            return self.run_insn(st, L, j, uniq)
        a = tgt.offset
        return [(st, ("next", a, False))]        # a == L.insn.end: IT condition false

    def _external_call(self, st: _State, L: Lifted) -> None:
        """AAPCS call to code outside the listing.

        Unknown afterwards: r0-r3, r12, every flag the callee may change (N, Z, C, V,
        Q, GE1-4), every object, the stack below sp, and the domain's call_stack_args
        words at sp (the callee's stack arguments). lr is the return address.

        The caller's frame (sp and above) is kept, so the callee must not be able to
        reach it: if any value it receives - r0-r3, a word of an object, a stack
        argument - can point into [sp, top of the stack), the solver finds an input
        for it and Stage 3 stops. Only values derived from sp can point there (inputs
        and constants predate the frame); for those the check is exact, whatever the
        form of the address (sp + r1, a pointer stored in an object, ...)."""
        where = f"{L.insn.addr:#x} ({L.insn.text})"
        self._note(f"{L.insn.text} at {L.insn.addr:#x}: external call, r0-r3, r12, the "
                   "flags (N, Z, C, V, Q, GE), every object, the stack below sp and the "
                   "stack arguments become unknown")
        sp = self.rget(st, *self.rmap["sp"])
        sp_obj, sp_off, _ = self.resolve(sp)
        if sp_obj != "stack":
            raise Stage3Error(f"{where}: sp is not inside the stack at an external call")
        nargs = 4 * self.dom.call_stack_args
        if sp_off + nargs > self.dom.size("stack"):
            raise Stage3Error(f"{where}: {self.dom.call_stack_args} stack arguments do not fit "
                              "above sp")
        top = z3.ZeroExt(1, self.dom.bases["stack"]) + self.dom.size("stack")

        def check(v, what):
            if not self._mentions_stack(v):
                return
            v33 = z3.ZeroExt(1, v)
            cond = z3.And(z3.UGE(v33, z3.ZeroExt(1, sp)), z3.ULT(v33, top))
            s = self.solver
            s.push()
            try:
                s.add(*st.path)
                r = s.check(cond)
                reason = s.reason_unknown() if r == z3.unknown else ""
                m = s.model() if r == z3.sat else None
            finally:
                s.pop()
            self.queries += 1
            if r == z3.unknown:
                raise Stage3Error(f"{where}: cannot decide whether {what} can point into the "
                                  f"caller's stack frame (solver: {reason})")
            if r == z3.sat:
                ex = m.eval(v - sp, model_completion=True).as_long()
                raise Stage3Error(f"{where}: {what} can point into the caller's stack frame "
                                  f"(e.g. sp + {ex:#x}); the callee could write it, so no "
                                  "invariant could be guaranteed")

        for r in ("r0", "r1", "r2", "r3"):
            check(self.rget(st, *self.rmap[r]), r)
        for obj, mem in st.mem.items():                 # pointers the callee can load
            if obj == "stack":
                lo, hi = sp_off, sp_off + nargs          # its stack arguments
            else:
                lo, hi = 0, self.dom.size(obj)
            starts = set()
            for k, t in mem.items():
                if lo <= k < hi and self._mentions_stack(t):
                    starts |= {w for w in range(k - 3, k + 1) if lo <= w and w + 4 <= hi}
            for w in sorted(starts):
                word = z3.Concat(*[mem.get(w + b, self.dom.init_byte(obj, w + b))
                                   for b in (3, 2, 1, 0)])
                check(word, f"the word at {obj} + {w}" if obj != "stack" else
                      f"the stack argument at sp + {w - sp_off}")
        for r in ("r0", "r1", "r2", "r3", "r12"):
            o, sz = self.rmap[r]
            self.rput(st, o, sz, self.fresh(32, r))
        o, sz = self.rmap["lr"]
        self.rput(st, o, sz, _bv(L.insn.end | 1, 32))
        for f in FLAG_REGS + ("Q", "GE1", "GE2", "GE3", "GE4"):
            o, sz = self.rmap[f]
            self.rput(st, o, sz, z3.ZeroExt(7, self.fresh(1, f)))
        if "cpsr" in self.rmap:                          # the whole-register view too
            o, sz = self.rmap["cpsr"]
            self.rput(st, o, sz, self.fresh(8 * sz, "cpsr"))
        for obj in st.mem:
            if obj == "stack":
                rng = list(range(sp_off)) + list(range(sp_off, sp_off + nargs))
            else:
                rng = range(self.dom.size(obj))
            for k in rng:
                st.mem[obj][k] = self.fresh(8, obj)

    def _mentions_stack(self, t) -> bool:
        """Whether term t depends on the stack's base address (a DAG walk, memoised)."""
        memo = self._stack_memo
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
            memo[k] = (z3.eq(n, self.dom.bases["stack"]) if not kids
                       else any(memo[c.get_id()] for c in kids))
            self._stack_keep[k] = n
        return memo[t.get_id()]

    def nzcv(self, st: _State):
        """N:Z:C:V as one 4-bit term."""
        f = [self.rget(st, self.rmap[n][0], 1) for n in FLAG_REGS]
        return z3.simplify(z3.Concat(*[z3.Extract(0, 0, x) for x in f]))

    # ---------------------------------------------------------------- whole program
    def run(self, entry: int) -> SymResult:
        st0 = _State({}, {o: {} for o in self.dom.objects}, entry, [])
        work = [st0]
        occ: list[Observation] = []
        ends: list[str] = []
        paths = 1
        steps = 0
        while work:
            st = work.pop()
            while True:
                if st.steps > self.max_steps:
                    raise Stage3Error(f"path longer than {self.max_steps} instructions (loop "
                                      "bound depends on the input?); the paths could not be "
                                      "followed to their end")
                L = self.L[st.pc]
                pre = None
                if st.pc in self.watch:              # the site's inputs, if it executes
                    pre = {r: self.rget(st, *self.rmap[r]) for r in sorted(L.reg_reads)
                           if r in self.rmap and r not in FLAG_REGS and r != "pc"}
                outs = self.run_insn(st, L)
                if pre is not None and len(outs) == 1 and self._executed(L, outs[0][1]):
                    self.watched[L.insn.addr].append(pre)
                if len(outs) > 1:
                    paths += len(outs) - 1
                    if paths > self.max_paths:
                        raise Stage3Error(f"more than {self.max_paths} paths; the paths could "
                                          "not all be followed")
                for s2, out in outs[1:]:
                    s2.steps += 1
                    self._after(s2, L, out, occ)
                    if out[0] == "next":
                        s2.pc = self._target(L, out[1])
                        work.append(s2)
                    else:
                        ends.append("return to the caller")
                st, out = outs[0]
                st.steps += 1
                self._after(st, L, out, occ)
                if out[0] != "next":
                    ends.append("return to the caller")
                    break
                st.pc = self._target(L, out[1])
            steps += st.steps
        return SymResult(occ, paths, steps, self.notes, ends, self.watched, self.loaded,
                         self.queries, self._fresh, frozenset(self.unknown_names))

    def _target(self, L: Lifted, a: int) -> int:
        """The next pc must be an instruction of the listing: code elsewhere is not
        analysed, so a path that goes there could break any invariant."""
        if a in self.L:
            return a
        lo, hi = self.code
        where = ("into the middle of an instruction" if lo <= a < hi else
                 "past the end of the listing" if a == L.insn.end else "outside the listing")
        raise Stage3Error(f"{L.insn.addr:#x} ({L.insn.text}): control goes to {a:#x}, "
                          f"{where}; Stage 3 cannot follow it (no invariant could be "
                          "guaranteed)")

    @staticmethod
    def _executed(L: Lifted, out) -> bool:
        """False only for an instruction skipped by its IT condition."""
        return out[0] == "next" and out[2] or (out[0] != "next" and not L.conditional)

    def _after(self, st: _State, L: Lifted, out, occ: list) -> None:
        a = L.insn.addr
        if a not in self.points:
            return
        if a in self.it_last:                       # after the IT block: fall through
            if not (out[0] == "next" and out[1] == L.insn.end):
                return
        elif not self._executed(L, out):
            return
        n = st.seen.get(a, 0)
        st.seen[a] = n + 1
        regs = {r: self.rget(st, *self.rmap[r]) for r in OBSERVED}
        regs["nzcv"] = self.nzcv(st)
        occ.append(Observation(a, n, regs, list(st.path)))
