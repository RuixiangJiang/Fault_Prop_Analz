"""Step 2 - lift every instruction to raw P-code with pypcode (Ghidra SLEIGH).

Why raw P-code: it is a 1:1 translation of each machine instruction, and the
ARM specification models the four condition flags as separate 1-bit registers
NG, ZR, CY, OV. (Ghidra's decompiler output, "high" P-code, is post-simplification
and drops instructions; VEX lumps the flags into a lazy CC_OP/CC_DEP thunk.)

Each contiguous run of instructions is translated in one call, so the IT-block
state set by an `it` instruction reaches the instructions it predicates.

Per instruction this step also classifies the control behaviour:
    kind        'fall' | 'cbranch' | 'branch' | 'call' | 'callind' | 'return' | 'branchind'
    targets     direct branch / call targets
    conditional True if the instruction executes under an IT condition
                (Ghidra encodes this as `if (!cond) goto <next instruction>`)
    succs       static successor addresses (None = leaves the snippet / unknown)
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

import pypcode

from .step1_listing import Insn, ListingError, contiguous_runs

LANGUAGE = "ARM:LE:32:Cortex"      # Thumb-only Cortex-M profile

# Register-space names that SLEIGH uses as per-instruction scratch. They are not
# architectural state, so they never make an instruction "affected" by themselves.
LOCAL_REGS = {"tmpNG", "tmpZR", "tmpCY", "tmpOV", "shift_carry", "mult_addr", "TB", "pc"}
FLAG_REGS = ("NG", "ZR", "CY", "OV")


@dataclass(frozen=True)
class V:
    """A varnode: (space, offset, size) plus the register name if it is one."""
    space: str
    offset: int
    size: int
    name: str = ""

    def label(self) -> str:
        if self.space == "register":
            return self.name or f"reg[{self.offset:#x}:{self.size}]"
        if self.space == "const":
            return f"{self.offset:#x}"
        if self.space == "space":
            return self.name
        return f"{self.space}[{self.offset:#x}:{self.size}]"


@dataclass(frozen=True)
class Op:
    opcode: str
    out: V | None
    ins: tuple
    userop: str | None = None

    def __str__(self) -> str:
        lhs = f"{self.out.label()} = " if self.out else ""
        name = self.userop or self.opcode
        return f"{lhs}{name}({', '.join(v.label() for v in self.ins)})"


@dataclass
class Lifted:
    insn: Insn
    ops: list[Op]
    kind: str = "fall"
    targets: list[int] = field(default_factory=list)
    conditional: bool = False
    succs: list[int | None] = field(default_factory=list)
    reg_reads: set[str] = field(default_factory=set)    # architectural, read-before-write
    reg_writes: set[str] = field(default_factory=set)   # architectural
    has_load: bool = False
    has_store: bool = False
    sleigh_cy_suspect: bool = False
    sleigh_lsr32_fixed: bool = False

    @property
    def flags_written(self) -> list[str]:
        return [f for f in FLAG_REGS if f in self.reg_writes]

    @property
    def is_decision(self) -> bool:
        return len(set(self.succs)) > 1

    @property
    def indirect(self) -> bool:
        """Target comes from a register (bx r3, pop {pc}, tbb ...)."""
        return self.kind in ("return", "branchind")


_REG_CTX: pypcode.Context | None = None     # only used to read the register table; never reset


def register_map() -> dict[str, tuple[int, int]]:
    global _REG_CTX
    if _REG_CTX is None:
        _REG_CTX = pypcode.Context(LANGUAGE)
    return {n: (v.offset, v.size) for n, v in _REG_CTX.registers.items()}


def _conv_vn(vn) -> V:
    sp = vn.space.name
    name = vn.getRegisterName() if sp == "register" else ""
    return V(sp, vn.offset, vn.size, name or "")


def _conv_op(op) -> Op:
    ins = tuple(_conv_vn(v) for v in op.inputs)
    if op.opcode.name in ("LOAD", "STORE"):
        # input 0 encodes a pointer to the address space; keep only its name so the
        # output is identical across runs
        ins = (V("space", 0, 0, op.inputs[0].getSpaceFromConst().name),) + ins[1:]
    out = _conv_vn(op.output) if op.output is not None else None
    userop = None
    if op.opcode.name == "CALLOTHER":
        try:
            userop = op.inputs[0].getUserDefinedOpName()
        except Exception:
            userop = "CALLOTHER"
    return Op(op.opcode.name, out, ins, userop)


def lift(insns: list[Insn]) -> list[Lifted]:
    # A fresh Context per call. SLEIGH stores IT-block state per address inside the
    # Context, so a reused Context leaks an earlier snippet's IT predication into this
    # one. Context.reset() clears that state but corrupts pypcode's native memory when
    # used repeatedly (wrong lifts, then a segfault, in a 300-round stress test), so it
    # is not used. Everything is converted to plain Python objects before returning;
    # no pypcode object outlives this function.
    ctx = pypcode.Context(LANGUAGE)
    by_addr = {i.addr: i for i in insns}
    lifted: dict[int, Lifted] = {}
    for run in contiguous_runs(insns):
        buf = b"".join(i.raw for i in run)
        start = run[0].addr
        try:
            tx = ctx.translate(buf, base_address=start)
        except Exception as e:
            raise ListingError(f"pypcode cannot decode instruction at {start:#x}: {e}")
        cur: Lifted | None = None
        for op in tx.ops:
            if op.opcode.name == "IMARK":
                a = op.inputs[0].offset
                ln = op.inputs[0].size
                ins = by_addr.get(a)
                if ins is None or ln != ins.size:
                    raise ListingError(
                        f"SLEIGH decoded a {ln}-byte instruction at {a:#x}, the listing has "
                        f"{'nothing' if ins is None else str(ins.size) + ' bytes'} there")
                cur = Lifted(ins, [])
                lifted[a] = cur
                continue
            cur.ops.append(_conv_op(op))
        missing = [i for i in run if i.addr not in lifted]
        if missing:
            m = missing[0]
            try:
                ctx.translate(m.raw, base_address=m.addr)
            except Exception as e:
                raise ListingError(f"pypcode cannot lift '{m.text}' at {m.addr:#x}: {e}")
            raise ListingError(f"translation stopped before {m.addr:#x} ('{m.text}')")

    out = [lifted[i.addr] for i in insns]
    for L in out:
        _fix_lsr32(L)
        _classify(L)
    return out


_LSR32 = re.compile(r",\s*lsr\s+#32$")


def _fix_lsr32(L: Lifted) -> None:
    """SLEIGH decodes the 32-bit MOV(S).W Rd, Rm, LSR #32 (= LSR(S).W Rd, Rm, #32;
    imm5 = 0 means 32) with a shift amount of 0: Rd = Rm and C unchanged, while the
    hardware gives Rd = 0 and C = Rm[31]. The amount constant is patched to 32
    (checked against Unicorn in tests/stage1/test_concrete.py). Shifted operands of other
    instructions (ands.w r1, r2, r0, lsr #32) and the 16-bit LSRS are decoded right."""
    if len(L.insn.raw) != 4 or not L.insn.mnem.lower().startswith("mov") \
            or not _LSR32.search(L.insn.ops.lower()):
        return
    amount = {op.ins[1] for op in L.ops if op.opcode == "INT_RIGHT" and op.ins[1].space == "unique"}
    for n, op in enumerate(L.ops):
        if (op.opcode == "COPY" and op.out in amount and op.ins[0].space == "const"
                and op.ins[0].offset == 0):
            L.ops[n] = Op("COPY", op.out, (V("const", 32, op.ins[0].size, ""),), op.userop)
            L.sleigh_lsr32_fixed = True


def _classify(L: Lifted) -> None:
    fall = L.insn.end
    written: set[tuple[int, int]] = set()
    cy_written = False
    shift_carry_computed = False
    for op in L.ops:
        oc = op.opcode
        # read-before-write architectural registers (for reporting)
        for v in op.ins:
            if v.space == "register" and v.name not in LOCAL_REGS and (v.offset, v.size) not in written:
                L.reg_reads.add(v.label())
        if op.out is not None and op.out.space == "register":
            written.add((op.out.offset, op.out.size))
            if op.out.name not in LOCAL_REGS:
                L.reg_writes.add(op.out.label())
            if op.out.name == "CY":
                cy_written = True
            if op.out.name == "shift_carry" and not (oc == "COPY" and op.ins[0].name == "CY"):
                shift_carry_computed = True
        if oc not in ("BRANCH", "CBRANCH", "CALL") and (
                oc == "LOAD" or any(v.space == "ram" for v in op.ins)):
            L.has_load = True
        if oc == "STORE" or (op.out is not None and op.out.space == "ram"):
            L.has_store = True
        if oc == "CBRANCH":
            t = op.ins[0]
            if t.space == "ram" and t.offset != fall:
                L.kind = "cbranch"
                L.targets.append(t.offset)
            else:
                L.conditional = True
        elif oc == "BRANCH":
            t = op.ins[0]
            if t.space == "ram":
                if t.offset != fall:
                    L.kind = "branch"
                    L.targets.append(t.offset)
            else:
                L.conditional = True
        elif oc == "CALL":
            L.kind = "call"
            L.targets.append(op.ins[0].offset)
        elif oc == "CALLIND":
            L.kind = "callind"
        elif oc == "RETURN":
            L.kind = "return"
        elif oc == "BRANCHIND":
            L.kind = "branchind"

    if L.kind in ("fall", "call", "callind"):
        L.succs = [fall]
    elif L.kind == "cbranch":
        L.succs = L.targets + [fall]
    elif L.kind == "branch":
        L.succs = L.targets + ([fall] if L.conditional else [])
    else:  # return, branchind: leave the snippet (indirect targets are not followed)
        L.succs = [None] + ([fall] if L.conditional else [])

    # Ghidra issue #6568: flag-setting logical ops with a shifted register or a
    # rotated immediate compute shift_carry but never write it to CY, while the
    # hardware sets C = shifter carry-out. Keeping the old CY would lose taint
    # (e.g. ANDS r1, r2, r0, LSL #1 with a corrupted r0[31]), so the missing write
    # is appended. Checked against Unicorn in tests/stage1/test_concrete.py.
    sets_nz = "NG" in L.reg_writes or "ZR" in L.reg_writes
    L.sleigh_cy_suspect = sets_nz and shift_carry_computed and not cy_written
    if L.sleigh_cy_suspect:
        regs = register_map()
        cy = V("register", *regs["CY"], "CY")
        sc = V("register", *regs["shift_carry"], "shift_carry")
        L.ops.append(Op("COPY", cy, (sc,)))
        L.reg_writes.add("CY")
