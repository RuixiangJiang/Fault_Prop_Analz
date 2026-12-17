"""Output-sensitive bits: which bits of a register (and which flags) right after an
instruction can still change what the function delivers.

A fault whose effect stays in bits the outputs never read leaves the output right,
so the run counts as fault-free (only the output decides, step 6), and a probe that
checks those bits can only raise a false alarm. This is a backward bit-level
data-flow analysis on the raw P-code (Stage 1's lift), from the outputs to every
instruction:

    D_out[a][r]   the bits of r right after the instruction at a that may change
                  the function's outcome: its output registers at the return, every
                  byte a store writes, and whether the run returns at all.

Seeds: at a return, the domain's output registers (all 32 bits) and the return
target; the bits a store writes (STRB: the 8 bits it writes; the address in full);
every load address in full; every branch condition and indirect target (a corrupted
address or decision can crash, hang or take the other path: a fault). A call, an
indirect jump that is not a return, or a jump out of the program demands every
register and flag in full (the code there is unknown).

Transfer per P-code op, from the demand d on its result to its operands:

    COPY, INT_NEGATE, INT_XOR        d
    INT_AND x, #c                    d & c               (masked bits are dropped)
    INT_OR  x, #c                    d & ~c              (bits forced to 1 are dropped)
    INT_LEFT  x, #s                  d >> s              (bits shifted out are dropped)
    INT_RIGHT x, #s                  d << s
    INT_SRIGHT x, #s                 d << s, and the sign bit if d reads a copy of it
    SUBPIECE x, #k                   d << 8k             (STRB: the low byte)
    INT_ZEXT, INT_SEXT               the low part (and the sign bit if it is copied)
    INT_ADD, INT_SUB, INT_MULT,
    INT_2COMP                        every bit up to the highest bit of d (carries and
                                     borrows only move up; MUL's low bits need only
                                     the operands' low bits)
    INT_SLESS x, #0                  the sign bit (the N flag)
    other compares, INT_CARRY,
    INT_SCARRY, INT_SBORROW          every bit, if the result is demanded
    a shift by a register            the amount in full, x on the side it reads from
    anything else                    every bit, if the result is demanded

Constants computed inside an instruction (SLEIGH builds ubfx's shift amounts in
temporaries) are folded first, so ubfx r3, r3, #22, #4 demands bits 22-25 of r3.
An instruction under an IT condition may not run: the demand after it also passes
through unchanged (CBRANCH to the next instruction joins both). Loops: iterated to a
fixpoint (the masks only grow). Memory is not tracked: every stored bit is demanded,
so a value spilled and reloaded is never missed.

Sound by construction: a bit outside D_out[a][r] cannot reach an output, a store,
an address or a branch on any path from a, so a fault confined to such bits right
after a leaves the outputs right (unless it also corrupts something else).

Step 3 proves the invariant of the projection onto these bits (step3_invariants.
Projection: a contiguous field, or x & mask for a mask with holes), step 4 builds the
output-sensitive (projected) probes from it, and their passive probes observe only
the flags in D_out (--probe-mode: original, projected, or combined: both sets).
"""
from __future__ import annotations

from dataclasses import dataclass, field

from ..stage1.step2_lift import Lifted

MASK = 0xFFFFFFFF
FLAGS = {"NG": "N", "ZR": "Z", "CY": "C", "OV": "V"}
GPRS = [f"r{i}" for i in range(13)] + ["sp", "lr"]
SCRATCH = {"tmpNG", "tmpZR", "tmpCY", "tmpOV", "shift_carry", "mult_addr", "TB"}
EVERYTHING = {**{r: MASK for r in GPRS}, **{f: 0xFF for f in FLAGS}}


def _full(w: int) -> int:
    return (1 << w) - 1


def _low(d: int) -> int:
    """Every bit up to the highest bit of d."""
    return (1 << d.bit_length()) - 1 if d else 0


def _high(d: int, w: int) -> int:
    """Every bit from the lowest bit of d up."""
    if not d:
        return 0
    return _full(w) & ~((1 << ((d & -d).bit_length() - 1)) - 1)


def _key(v):
    if v.space == "register":
        return ("r", v.name or f"reg{v.offset:#x}")
    if v.space == "unique":
        return ("u", v.offset)
    return None


_EVAL = {
    "COPY": lambda a: a, "INT_ADD": lambda a, b: a + b, "INT_SUB": lambda a, b: a - b,
    "INT_MULT": lambda a, b: a * b, "INT_AND": lambda a, b: a & b,
    "INT_OR": lambda a, b: a | b, "INT_XOR": lambda a, b: a ^ b,
    "INT_LEFT": lambda a, b: a << b, "INT_RIGHT": lambda a, b: a >> b,
    "INT_ZEXT": lambda a: a,
}


def fold_constants(ops) -> list[list[int | None]]:
    """For each op, the constant value of each input or None; unique temporaries set
    from constants earlier in the instruction count as constants."""
    known: dict = {}
    out = []
    for op in ops:
        vals = []
        for v in op.ins:
            if v.space == "const":
                vals.append(v.offset)
            elif v.space == "unique":
                vals.append(known.get(("u", v.offset)))
            else:
                vals.append(None)
        out.append(vals)
        if op.out is not None and op.out.space == "unique":
            f = _EVAL.get(op.opcode)
            k = ("u", op.out.offset)
            if f and op.ins and all(x is not None for x in vals):
                known[k] = f(*vals) & _full(op.out.size * 8)
            else:
                known.pop(k, None)
    return out


def transfer(op, consts: list, d: int) -> list[int]:
    """Demand on each input of op (aligned with op.ins), given demand d on its output."""
    opc = op.opcode
    W = [v.size * 8 for v in op.ins]
    res = [0] * len(op.ins)
    if not d:
        return res
    if opc in ("COPY", "INT_NEGATE"):
        res[0] = d & _full(W[0])
    elif opc == "INT_XOR":
        res = [d & _full(w) for w in W]
    elif opc == "INT_AND":
        a, b = consts
        res[0] = d & (b if b is not None else _full(W[0]))
        res[1] = d & (a if a is not None else _full(W[1]))
    elif opc == "INT_OR":
        a, b = consts
        res[0] = d & ~(b or 0) & _full(W[0])
        res[1] = d & ~(a or 0) & _full(W[1])
    elif opc in ("INT_ADD", "INT_SUB", "INT_MULT", "INT_2COMP"):
        res = [_low(d) & _full(w) for w in W]
    elif opc in ("INT_LEFT", "INT_RIGHT", "INT_SRIGHT"):
        s, w = consts[1], W[0]
        if s is not None:
            if opc == "INT_LEFT":
                res[0] = (d >> s) & _full(w) if s < w else 0
            else:
                res[0] = (d << s) & _full(w) if s < w else 0
                if opc == "INT_SRIGHT" and d >> max(w - s, 0):
                    res[0] |= 1 << (w - 1)
        else:
            res[0] = _low(d) & _full(w) if opc == "INT_LEFT" else _high(d, w)
            if opc == "INT_SRIGHT":
                res[0] |= 1 << (w - 1)
            res[1] = _full(W[1])
    elif opc == "SUBPIECE":
        res[0] = (d << (8 * (consts[1] or 0))) & _full(W[0])
    elif opc == "PIECE":
        res[1] = d & _full(W[1])
        res[0] = (d >> W[1]) & _full(W[0])
    elif opc == "INT_ZEXT":
        res[0] = d & _full(W[0])
    elif opc == "INT_SEXT":
        res[0] = d & _full(W[0])
        if d >> W[0]:
            res[0] |= 1 << (W[0] - 1)
    elif opc in ("BOOL_NEGATE", "BOOL_AND", "BOOL_OR", "BOOL_XOR"):
        res = [1] * len(op.ins)
    elif opc == "INT_SLESS" and consts[1] == 0:
        res[0] = 1 << (W[0] - 1)
    else:                     # compares, carries, division, ...: every bit of every input
        res = [_full(w) for w in W]
    return res


@dataclass
class OutputBits:
    after: dict[int, dict[str, int]] = field(default_factory=dict)   # D_out
    before: dict[int, dict[str, int]] = field(default_factory=dict)  # D_in
    rounds: int = 0

    def reg(self, addr: int, r: str) -> int:
        return self.after.get(addr, {}).get(r, 0)

    def flags(self, addr: int) -> str:
        """Flags (N Z C V letters) that may still change the outcome after addr."""
        d = self.after.get(addr, {})
        return "".join(FLAGS[f] for f in FLAGS if d.get(f))


def analyse(lifted: list[Lifted], outputs: list[str]) -> OutputBits:
    """Fixpoint of the backward analysis over the program (see the module docstring);
    outputs: the registers the caller reads at the return."""
    by_addr = {L.insn.addr: L for L in lifted}
    order = [L.insn.addr for L in lifted]
    consts = {a: fold_constants(by_addr[a].ops) for a in order}
    exit_ = {r: MASK for r in outputs}
    res = OutputBits({a: {} for a in order}, {a: {} for a in order})

    def at(target):
        if target is None or target not in res.before:
            return dict(EVERYTHING)            # unknown code
        return res.before[target]

    def regs(d: dict) -> dict:
        return {("r", k): v for k, v in d.items()}

    changed = True
    while changed:
        changed = False
        res.rounds += 1
        if res.rounds > 10000:
            raise RuntimeError("output bits: no fixpoint")
        for a in reversed(order):
            L = by_addr[a]
            falls = L.kind in ("fall", "cbranch", "call", "callind") or L.conditional
            end = dict(at(L.insn.end)) if falls else {}
            st = regs(end)
            for op, cv in zip(reversed(L.ops), reversed(consts[a])):
                opc = op.opcode
                if opc in ("CBRANCH", "BRANCH"):
                    t = op.ins[0]
                    tgt = t.offset if t.space == "ram" else None   # p-code relative: unknown
                    there = regs(at(tgt))
                    if opc == "BRANCH":
                        st = there
                        continue
                    for k, v in there.items():
                        st[k] = st.get(k, 0) | v
                    k = _key(op.ins[1])
                    if k:
                        st[k] = st.get(k, 0) | _full(op.ins[1].size * 8)
                    continue
                if opc == "RETURN" or (opc == "BRANCHIND" and L.kind == "return"):
                    st = regs(exit_)
                elif opc in ("BRANCHIND", "CALL", "CALLIND"):
                    st = regs(EVERYTHING)
                if opc in ("RETURN", "BRANCHIND", "CALL", "CALLIND", "LOAD", "STORE",
                           "CALLOTHER"):
                    if op.out is not None and _key(op.out):
                        st.pop(_key(op.out), None)
                    first = 1 if opc in ("LOAD", "STORE", "CALLOTHER") else 0
                    for v in op.ins[first:]:          # addresses, targets, stored bits
                        k = _key(v)
                        if k:
                            st[k] = st.get(k, 0) | _full(v.size * 8)
                    continue
                if op.out is None:
                    continue
                ko = _key(op.out)
                d = st.pop(ko, 0) & _full(op.out.size * 8) if ko else 0
                for v, dm in zip(op.ins, transfer(op, cv, d)):
                    k = _key(v)
                    if k and dm:
                        st[k] = st.get(k, 0) | dm
            new_in = {k[1]: v for k, v in st.items()
                      if k[0] == "r" and v and k[1] not in SCRATCH}
            new_out = {k: v for k, v in end.items() if v}
            if new_in != res.before[a] or new_out != res.after[a]:
                res.before[a], res.after[a] = new_in, new_out
                changed = True
    return res


def mark_points(points: dict, lifted: list[Lifted], dom) -> tuple[OutputBits | None, list[str]]:
    """Sets every point's out_bits (register -> mask right after it, for every
    register a probe can read) and out_flags. Without the domain's outputs nothing can
    be said: every bit counts (the points keep their defaults)."""
    if dom is None or not dom.has_outputs:
        return None, ["the domain gives no \"outputs\": every bit of every register and "
                      "every flag is checked (output-sensitive bits need the outputs)"]
    ob = analyse(lifted, list(dom.outputs["registers"]))
    for p in points.values():
        p.out_bits = {r: ob.reg(p.key, r) for r in GPRS}
        p.out_flags = ob.flags(p.key)
    return ob, []
