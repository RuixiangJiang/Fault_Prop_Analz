#!/usr/bin/env bash
# Stage 1 (forward slice of a faulted Thumb-2 instruction) -- writes every file into the
# current directory:  stage1/ (one module per step), stage1_cli.py, tests/, tools/, examples/
#
#   bash make_stage1.sh
#   python3 -m pip install -r requirements.txt      # pypcode (+ unicorn, optional)
#   python3 tests/test_stage1.py                      # 41 static regression checks
#   python3 tests/test_concrete.py                    # 53 concrete checks (needs unicorn)
#   python3 stage1_cli.py examples/example1.s --fault 0x08000480
#   python3 stage1_cli.py examples/review3/m6_convsafety.s --fault 0x08000000 --flags-dead-at-exit
set -euo pipefail
mkdir -p stage1 tests tools examples/review3

cat > requirements.txt <<'STAGE1_EOF'
pypcode>=4.1          # Ghidra SLEIGH lifter (tested with 4.1.0)
# optional, only for tools/validate_concrete.py and tests/test_concrete.py:
# unicorn>=2.1
STAGE1_EOF

cat > stage1/__init__.py <<'STAGE1_EOF'
"""Stage 1: static forward slice of a faulted Thumb-2 instruction.

Pipeline (one module per step):
    step1_listing  - read objdump output or plain assembly -> list[Insn]
    step2_lift     - lift each instruction to raw P-code with pypcode -> list[Lifted]
    step3_cfg      - basic blocks, successors, loops, post-dominators -> CFG
    step4_domain   - abstract state (taint + golden address values) and the
                     per-instruction transfer function
    step5_slice    - seed the fault, run the fixpoint, add control regions
    step6_report   - S1 (affected arithmetic instructions), per-flag semantics,
                     flag-liveness check of the s-form conversion, table and JSON
"""
STAGE1_EOF

cat > stage1/step1_listing.py <<'STAGE1_EOF'
"""Step 1 - load the listing into a list of instructions.

Two input formats are accepted and auto-detected:

(a) objdump -d output (GNU arm-none-eabi-objdump or llvm-objdump).
    The encoded bytes are taken from the listing, so the instructions that are
    lifted are exactly the ones in the firmware image. No assembler needed.

        8000480:  6820       ldr    r0, [r4, #0]
        8000482:  f100 0101  add.w  r1, r0, #1

(b) Plain assembly, one instruction per line, optionally prefixed by its address:

        0x08000480: LDR   R0, [R4]
        0x08000482: ADD.W R1, R0, #1

    These lines are assembled and linked at the given addresses with GNU binutils
    (arm-none-eabi-as / -ld / -objdump), then read back through format (a).
    Branch targets written as numbers are turned into labels: a target that is an
    address inside the snippet becomes a local label, any other target becomes an
    absolute symbol defined at link time.

Output: list[Insn] in address order. Data words (.word/.short/.byte) are dropped.
"""
from __future__ import annotations

import glob
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass


@dataclass
class Insn:
    idx: int                      # position in the snippet; stable key across stages
    addr: int
    raw: bytes
    mnem: str                     # GNU mnemonic, lower case ('add.w', 'adds', 'moveq')
    ops: str                      # operand text, comments removed
    func: str | None = None       # enclosing symbol from objdump, if any
    user_addr: int | None = None  # address written in plain-text input, if any

    @property
    def size(self) -> int:
        return len(self.raw)

    @property
    def end(self) -> int:
        return self.addr + len(self.raw)

    @property
    def text(self) -> str:
        return f"{self.mnem} {self.ops}".strip()


class ListingError(Exception):
    pass


# --------------------------------------------------------------------------- (a) objdump

_FUNC_RE = re.compile(r"^\s*([0-9a-fA-F]+)\s+<([^>]+)>:\s*$")
_LINE_RE = re.compile(r"^\s*([0-9a-fA-F]+):\s+(.*\S)\s*$")
_HEXCHARS = set("0123456789abcdefABCDEF")
_DATA_MNEMS = {".word", ".short", ".hword", ".byte", ".2byte", ".4byte", ".long"}


def _strip_comment(ops: str) -> str:
    # GNU uses '@' for ARM comments and ';' for annotations; llvm uses '@' as well.
    for ch in ("@", ";", "//"):
        pos = ops.find(ch)
        if pos >= 0:
            ops = ops[:pos]
    return ops.strip()


def _bytes_from_tokens(tokens: list[str]) -> bytes:
    out = bytearray()
    for tok in tokens:
        val = int(tok, 16)
        if len(tok) == 2:      # llvm-objdump: bytes in memory order
            out.append(val)
        elif len(tok) == 4:    # GNU Thumb: little-endian halfwords
            out += val.to_bytes(2, "little")
        else:                  # 8 hex digits: little-endian word
            out += val.to_bytes(4, "little")
    return bytes(out)


def _is_byte_token(tok: str) -> bool:
    return len(tok) in (2, 4, 8) and all(c in _HEXCHARS for c in tok)


def looks_like_objdump(text: str) -> bool:
    for line in text.splitlines():
        m = _LINE_RE.match(line)
        if m:
            first = m.group(2).split()[0]
            if _is_byte_token(first):
                return True
    return False


def parse_objdump(text: str) -> list[Insn]:
    insns: list[Insn] = []
    func = None
    for line in text.splitlines():
        fm = _FUNC_RE.match(line)
        if fm:
            func = fm.group(2)
            continue
        m = _LINE_RE.match(line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        rest = m.group(2)
        spans = list(re.finditer(r"\S+", rest))
        tokens = [s.group(0) for s in spans]
        n = 0
        while n < len(tokens) and _is_byte_token(tokens[n]):
            n += 1
        if n == 0 or n == len(tokens):
            continue
        raw = _bytes_from_tokens(tokens[:n])
        mnem = tokens[n].lower()
        ops = _strip_comment(rest[spans[n].end():])   # operand text after the mnemonic
        if mnem in _DATA_MNEMS:
            continue
        insns.append(Insn(len(insns), addr, raw, mnem, ops, func))
    if not insns:
        raise ListingError("no instructions found in objdump listing")
    insns.sort(key=lambda i: i.addr)
    for k, ins in enumerate(insns):
        ins.idx = k
    return insns


# --------------------------------------------------------------------------- (b) plain text

_ADDR_PREFIX = re.compile(r"^\s*(0x[0-9a-fA-F]+|[0-9a-fA-F]{5,})\s*:\s*(.*)$")
_LABEL_LINE = re.compile(r"^\s*([A-Za-z_.$][\w.$]*)\s*:\s*(.*)$")
_BRANCH_MNEM = re.compile(
    r"^(b|bl|blx|cbz|cbnz)(eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al)?(\.w|\.n)?$",
    re.IGNORECASE,
)
_NUM_TARGET = re.compile(r"^#?(0x[0-9a-fA-F]+|[0-9a-fA-F]{5,})$")


def _plain_lines(text: str):
    """Yield (user_addr or None, label or None, instruction text or '') per input line."""
    for line in text.splitlines():
        line = _strip_comment(line)
        if not line:
            continue
        addr = None
        m = _ADDR_PREFIX.match(line)
        if m:
            addr = int(m.group(1), 16)
            line = m.group(2).strip()
        label = None
        m = _LABEL_LINE.match(line)
        if m and not _BRANCH_MNEM.match(m.group(1)):
            label, line = m.group(1), m.group(2).strip()
        yield addr, label, line


def _version_key(path: str):
    return [int(x) if x.isdigit() else x for x in re.split(r"(\d+)", path)]


def toolchain_dirs() -> list[str]:
    """Where arm-none-eabi binutils usually live when they are not on PATH.
    GUI-launched IDEs on macOS (PyCharm from the Dock) do not read ~/.zprofile,
    so a toolchain that works in Terminal can be invisible to them."""
    home = os.path.expanduser("~")
    dirs = [os.environ.get("ARM_TOOLCHAIN_BIN", "")]
    for pat in ("/Applications/ArmGNUToolchain/*/arm-none-eabi/bin",
                home + "/.local/xPacks/@xpack-dev-tools/arm-none-eabi-gcc/*/.content/bin",
                "/opt/gcc-arm-none-eabi*/bin", "/usr/local/gcc-arm-none-eabi*/bin",
                home + "/.platformio/packages/toolchain-gccarmnoneeabi*/bin"):
        dirs += sorted(glob.glob(pat), key=_version_key, reverse=True)
    dirs += ["/opt/homebrew/bin", "/usr/local/bin", "/opt/local/bin", "/usr/bin"]
    return [d for d in dirs if d]


def find_tool(name: str, tool_dir: str | None = None) -> str | None:
    if tool_dir:
        p = os.path.join(os.path.expanduser(tool_dir), name)
        return p if os.access(p, os.X_OK) else None
    p = shutil.which(name)
    if p:
        return p
    for d in toolchain_dirs():
        p = os.path.join(d, name)
        if os.access(p, os.X_OK):
            return p
    return None


def assemble_plain(text: str, base: int | None = None,
                   prefix: str = "arm-none-eabi-", tool_dir: str | None = None) -> list[Insn]:
    tools = {t: find_tool(prefix + t, tool_dir) for t in ("as", "ld", "objdump")}
    missing = [prefix + t for t, p in tools.items() if p is None]
    if missing:
        where = f"in {tool_dir}" if tool_dir else "on PATH or in " + ", ".join(toolchain_dirs())
        raise ListingError(
            f"plain-assembly input needs GNU binutils; not found {where}: {', '.join(missing)}\n"
            "  - installed but not found (common for PyCharm on macOS): run `which "
            f"{prefix}as` in Terminal and pass its directory with --toolchain-dir, or set "
            "ARM_TOOLCHAIN_BIN in the run configuration's environment\n"
            f"  - not installed: macOS `brew install {prefix}binutils`; "
            f"Ubuntu `sudo apt install binutils-{prefix.rstrip('-')}`\n"
            "  - or pass objdump -d output, which needs no binutils")

    lines = list(_plain_lines(text))
    user_addrs = [a for a, _, ins in lines if ins and a is not None]
    if base is None:
        base = user_addrs[0] if user_addrs else 0x08000000
    if base & 1:
        raise ListingError(f"base address {base:#x} is odd; give the even instruction address")
    in_snippet = set(user_addrs)

    src = [".syntax unified", ".thumb", ".cpu cortex-m4", ".fpu fpv4-sp-d16", ".text",
           ".global _stage1_entry", ".type _stage1_entry, %function", ".thumb_func",
           "_stage1_entry:"]
    defsyms: dict[str, int] = {}
    user_addr_list: list[int | None] = []
    for addr, label, ins in lines:
        if addr is not None and ins:
            src.append(f".L_{addr:08x}:")
        if label:
            src.append(f"{label}:")
        if not ins:
            continue
        parts = ins.split(None, 1)
        if _BRANCH_MNEM.match(parts[0]) and len(parts) == 2:
            operands = [p.strip() for p in parts[1].split(",")]
            tm = _NUM_TARGET.match(operands[-1])
            if tm:
                tgt = int(tm.group(1), 16)
                if tgt in in_snippet:
                    operands[-1] = f".L_{tgt:08x}"
                else:
                    sym = f"ext_{tgt:08x}"
                    defsyms[sym] = tgt | 1     # Thumb target
                    operands[-1] = sym
                ins = parts[0] + " " + ", ".join(operands)
        src.append("    " + ins)
        user_addr_list.append(addr)

    work = tempfile.mkdtemp(prefix="stage1_")
    try:
        s_path, o_path, e_path = (os.path.join(work, n) for n in ("in.s", "in.o", "in.elf"))
        with open(s_path, "w") as f:
            f.write("\n".join(src) + "\n")
        _run([tools["as"], "-mthumb", "-mcpu=cortex-m4", "-mfpu=fpv4-sp-d16",
              "-mfloat-abi=hard", s_path, "-o", o_path], "assembler")
        ld_cmd = [tools["ld"], f"-Ttext={base:#x}", "-e", "_stage1_entry", "-nostdlib",
                  o_path, "-o", e_path]
        for sym, val in defsyms.items():
            ld_cmd.insert(1, f"--defsym={sym}={val:#x}")
        _run(ld_cmd, "linker")
        dump = _run([tools["objdump"], "-d", e_path], "objdump")
    finally:
        shutil.rmtree(work, ignore_errors=True)

    insns = parse_objdump(dump)
    if len(insns) != len(user_addr_list):
        print(f"[step1] note: {len(user_addr_list)} input lines assembled to "
              f"{len(insns)} instructions", file=sys.stderr)
    for ins, ua in zip(insns, user_addr_list):
        ins.user_addr = ua
    for ins in insns:
        ins.func = None      # labels in plain assembly are labels, not function entry points
    bad = [(i, i.user_addr) for i in insns if i.user_addr is not None and i.user_addr != i.addr]
    if bad:
        first = bad[0]
        print(f"[step1] WARNING: {len(bad)} instruction(s) assembled at a different address "
              f"than written; first: '{first[0].text}' written at {first[1]:#x}, assembled at "
              f"{first[0].addr:#x} ({first[0].size} bytes). Encoding width differs from the "
              f"original; add .w/.n or use objdump input. Assembled addresses are used.",
              file=sys.stderr)
    return insns


def _run(cmd: list[str], what: str) -> str:
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        raise ListingError(f"{what} failed:\n{p.stderr.strip()}")
    return p.stdout


# --------------------------------------------------------------------------- entry point

def load_listing(text: str, base: int | None = None,
                 prefix: str = "arm-none-eabi-", tool_dir: str | None = None) -> list[Insn]:
    if looks_like_objdump(text):
        return parse_objdump(text)
    return assemble_plain(text, base=base, prefix=prefix, tool_dir=tool_dir)


def contiguous_runs(insns: list[Insn]) -> list[list[Insn]]:
    """Split into runs of back-to-back instructions (gaps = literal pools, other code)."""
    runs: list[list[Insn]] = []
    for ins in insns:
        if runs and runs[-1][-1].end == ins.addr:
            runs[-1].append(ins)
        else:
            runs.append([ins])
    return runs
STAGE1_EOF

cat > stage1/step2_lift.py <<'STAGE1_EOF'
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
        _classify(L)
    return out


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
    # is appended. Checked against Unicorn in tests/test_concrete.py.
    sets_nz = "NG" in L.reg_writes or "ZR" in L.reg_writes
    L.sleigh_cy_suspect = sets_nz and shift_carry_computed and not cy_written
    if L.sleigh_cy_suspect:
        regs = register_map()
        cy = V("register", *regs["CY"], "CY")
        sc = V("register", *regs["shift_carry"], "shift_carry")
        L.ops.append(Op("COPY", cy, (sc,)))
        L.reg_writes.add("CY")
STAGE1_EOF

cat > stage1/step3_cfg.py <<'STAGE1_EOF'
"""Step 3 - control-flow graph of the snippet.

Blocks are maximal straight-line runs. A block ends after any instruction with
more than one successor or a non-fallthrough successor, and a new block starts at
every branch target inside the snippet and after every gap (literal pool).

EXIT (= -1) stands for "leaves the snippet": a return to the snippet's caller,
branches to addresses outside the snippet, and falling off the end.

Indirect transfers are resolved by the dataflow (step 5 rebuilds the CFG):
  * constant target(s) (adr; orr #1; bx r3, also one of a few constants after a
    join) -> edges to them
  * RETURN (bx lr, pop {pc}) of the snippet's own lr -> EXIT
  * RETURN with any other unknown target -> after any internal call, or EXIT
  * BRANCHIND (bx r3, mov pc, ldr pc) with an unknown target -> any instruction
    of the snippet, or EXIT
Calls whose target is inside the snippet (bl helper) are edges into the callee;
the callee's return comes back through its resolved bx lr. Other calls are
summarised by the AAPCS rule in step 4.

Entry points: the first instruction, every symbol in objdump input that no branch
inside the snippet targets (a targeted symbol is a loop/join label), and any
address passed with --entry. Labels in plain-assembly input are never entries.
Code not reachable from an entry is not analysed (a fault there affects nothing).

Also computed:
    cyclic       blocks that lie on a loop (strongly connected, or self-loop);
                 used to decide when a memory location denotes a single address
    postdoms     post-dominator sets, with EXIT as the root
    region(b)    blocks control-dependent on the decision that ends block b:
                 everything reachable from b's successors before reaching b's
                 immediate post-dominator (the reconvergence point)
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .step2_lift import Lifted

EXIT = -1


@dataclass
class CFG:
    lifted: list[Lifted]
    blocks: list[list[int]] = field(default_factory=list)   # instruction indices
    block_of: dict[int, int] = field(default_factory=dict)  # insn idx -> block id
    succ: dict[int, list[int]] = field(default_factory=dict)
    pred: dict[int, list[int]] = field(default_factory=dict)
    cyclic: set[int] = field(default_factory=set)
    entry_blocks: list[int] = field(default_factory=list)
    internal_calls: frozenset = frozenset()     # addresses of calls into the snippet
    warnings: list[str] = field(default_factory=list)

    # ------------------------------------------------------------------ build
    @classmethod
    def build(cls, lifted: list[Lifted],
              resolved: dict[int, tuple[frozenset, bool, bool]] | None = None,
              entry_addrs: tuple[int, ...] = ()) -> "CFG":
        """resolved: {insn idx: (constant targets, unknown?, returns-to-caller?)}
        for indirect jumps and indirect calls, as found by the dataflow."""
        g = cls(lifted)
        idx_of = {L.insn.addr: k for k, L in enumerate(lifted)}
        n = len(lifted)
        resolved = resolved or {}
        all_addrs = [L.insn.addr for L in lifted]

        # calls whose callee is inside the snippet
        internal: set[int] = set()
        for k, L in enumerate(lifted):
            if L.kind == "call" and L.targets and L.targets[0] in idx_of:
                internal.add(k)
            elif L.kind == "callind" and k in resolved:
                t, unknown, _ = resolved[k]
                if t and not unknown and all(x in idx_of for x in t):
                    internal.add(k)
        g.internal_calls = frozenset(lifted[k].insn.addr for k in internal)
        return_sites = sorted({lifted[k].insn.end for k in internal})

        def succs_of(k):
            L = lifted[k]
            fall = [L.insn.end] if L.conditional else []
            if L.kind == "call":
                return [L.targets[0]] if k in internal else L.succs
            if L.kind == "callind":
                if k not in resolved:
                    return L.succs
                t, unknown, _ = resolved[k]
                inside = sorted(x for x in t if x in idx_of)
                external = unknown or len(inside) < len(t)
                return (inside + ([L.insn.end] if external else [])
                        + (all_addrs if unknown else []))
            if L.indirect and k in resolved:
                t, unknown, caller = resolved[k]
                out = sorted(x for x in t if x in idx_of)
                if caller or len(out) < len(t):
                    out.append(None)
                if unknown:
                    out += (return_sites if L.kind == "return" else all_addrs) + [None]
                return list(dict.fromkeys(out + fall))
            return L.succs

        def target_idx(addr):
            if addr is None:
                return None
            k = idx_of.get(addr)
            if k is None:
                inside = any(L.insn.addr < addr < L.insn.end for L in lifted)
                if inside:
                    g.warnings.append(f"branch target {addr:#x} is inside an instruction")
            return k

        leaders = {0}
        for k, L in enumerate(lifted):
            if k + 1 < n and lifted[k + 1].insn.addr != L.insn.end:
                leaders.add(k + 1)                       # gap
            if succs_of(k) != [L.insn.end] and k + 1 < n:
                leaders.add(k + 1)                       # after any control transfer
            for a in succs_of(k):
                t = target_idx(a)
                if t is not None and a != L.insn.end:
                    leaders.add(t)                       # branch target

        # function symbols in objdump input are entries, unless a branch inside the
        # snippet jumps there (then it is a loop/join label of hand-written assembly)
        branch_targets = {t for L in lifted if L.kind in ("branch", "cbranch") for t in L.targets}
        entry_idx = {0}
        entry_idx |= {k for k in range(1, n) if lifted[k].insn.func is not None
                      and lifted[k].insn.func != lifted[k - 1].insn.func
                      and lifted[k].insn.addr not in branch_targets}
        for a in entry_addrs:
            if a & ~1 in idx_of:
                entry_idx.add(idx_of[a & ~1])
            else:
                g.warnings.append(f"--entry {a:#x} is not an instruction address")
        leaders |= entry_idx

        cur: list[int] = []
        for k in range(n):
            if k in leaders and cur:
                g.blocks.append(cur)
                cur = []
            cur.append(k)
        if cur:
            g.blocks.append(cur)
        for b, blk in enumerate(g.blocks):
            for k in blk:
                g.block_of[k] = b

        g.entry_blocks = sorted({g.block_of[k] for k in entry_idx})
        for b, blk in enumerate(g.blocks):
            last = lifted[blk[-1]]
            outs: list[int] = []
            for a in succs_of(blk[-1]):
                t = target_idx(a)
                if t is None:
                    if a is not None and a == last.insn.end and blk[-1] + 1 < n:
                        g.warnings.append(f"{last.insn.addr:#x} falls through into a gap")
                    outs.append(EXIT)
                else:
                    outs.append(g.block_of[t])
            g.succ[b] = list(dict.fromkeys(outs))
        g.pred = {b: [] for b in range(len(g.blocks))}
        for b, ss in g.succ.items():
            for s in ss:
                if s != EXIT:
                    g.pred[s].append(b)
        g.cyclic = g.find_cyclic()
        return g

    # ------------------------------------------------------------------ loops
    def find_cyclic(self, succ: dict[int, list[int]] | None = None) -> set[int]:
        """Blocks on a cycle of `succ` (default: the CFG; step 5 passes the graph
        with fault-induced edges, e.g. a skipped branch that falls into a loop)."""
        succ = succ if succ is not None else self.succ
        index, low, onstack, stack, out = {}, {}, set(), [], set()
        counter = [0]

        def strong(v):                       # iterative Tarjan would be nicer; snippets are small
            index[v] = low[v] = counter[0]
            counter[0] += 1
            stack.append(v)
            onstack.add(v)
            for w in succ[v]:
                if w == EXIT:
                    continue
                if w not in index:
                    strong(w)
                    low[v] = min(low[v], low[w])
                elif w in onstack:
                    low[v] = min(low[v], index[w])
            if low[v] == index[v]:
                comp = []
                while True:
                    w = stack.pop()
                    onstack.discard(w)
                    comp.append(w)
                    if w == v:
                        break
                if len(comp) > 1 or v in succ[v]:
                    out.update(comp)

        import sys
        sys.setrecursionlimit(max(10000, 4 * len(self.blocks)))
        for v in range(len(self.blocks)):
            if v not in index:
                strong(v)
        return out

    # ------------------------------------------------------------------ post-dominators
    def postdoms(self, extra: dict[int, list[int]] | None = None) -> dict[int, set[int]]:
        succ = {b: list(s) for b, s in self.succ.items()}
        for b, more in (extra or {}).items():
            succ[b] = list(dict.fromkeys(succ[b] + more))
        nodes = list(range(len(self.blocks)))
        # blocks that cannot reach EXIT (infinite loops) get a virtual edge to EXIT
        reach = {EXIT}
        changed = True
        while changed:
            changed = False
            for b in nodes:
                if b not in reach and any(s in reach for s in succ[b]):
                    reach.add(b)
                    changed = True
        for b in nodes:
            if b not in reach:
                succ[b] = succ[b] + [EXIT]
        allset = set(nodes) | {EXIT}
        pd = {b: set(allset) for b in nodes}
        pd[EXIT] = {EXIT}
        changed = True
        while changed:
            changed = False
            for b in reversed(nodes):
                new = set.intersection(*(pd[s] for s in succ[b])) | {b}
                if new != pd[b]:
                    pd[b] = new
                    changed = True
        self._succ_aug = succ
        return pd

    @staticmethod
    def ipdom(pd: dict[int, set[int]], b: int) -> int:
        strict = pd[b] - {b}
        for d in strict:
            if pd[d] == strict:
                return d
        return EXIT

    def region(self, b: int, extra_succs: list[int] | None = None) -> set[int]:
        """Blocks whose execution depends on the decision at the end of block b."""
        extra = {b: extra_succs} if extra_succs else None
        pd = self.postdoms(extra)
        succ = self._succ_aug
        ip = self.ipdom(pd, b)
        seen: set[int] = set()
        stack = [s for s in succ[b] if s not in (ip, EXIT)]
        while stack:
            x = stack.pop()
            if x in seen or x == ip or x == EXIT:
                continue
            seen.add(x)
            stack.extend(succ[x])
        return seen

    # ------------------------------------------------------------------ helpers
    def entries(self) -> list[int]:
        return list(self.entry_blocks)

    def reachable(self, succ: dict[int, list[int]] | None = None) -> set[int]:
        succ = succ if succ is not None else self.succ
        seen, stack = set(), list(self.entry_blocks)
        while stack:
            b = stack.pop()
            if b in seen or b == EXIT:
                continue
            seen.add(b)
            stack.extend(succ[b])
        return seen

    def rpo(self) -> list[int]:
        seen, order = set(), []

        def dfs(v):
            seen.add(v)
            for w in self.succ[v]:
                if w != EXIT and w not in seen:
                    dfs(w)
            order.append(v)

        for e in self.entries():
            if e not in seen:
                dfs(e)
        for b in range(len(self.blocks)):
            if b not in seen:
                dfs(b)
        return list(reversed(order))
STAGE1_EOF

cat > stage1/step4_domain.py <<'STAGE1_EOF'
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

ARG_REGS = ["r0", "r1", "r2", "r3"] + [f"s{i}" for i in range(16)]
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
        if a.off is None or b.off is None:
            return True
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


def evaluate(oc: str, vals: list[AV], sizes: list[int], out_size: int) -> AV:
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
    if oc == "INT_ADD" and len(vals) == 2:
        a, b = vals
        if not (a.base and b.base) and a.off is not None and b.off is not None:
            return AV(base, (a.off + b.off) & mask(out_size))
    if oc == "INT_SUB" and len(vals) == 2:
        a, b = vals
        if a.off is not None and b.off is not None:
            if not b.base:
                return AV(a.base, (a.off - b.off) & mask(out_size))
            if a.base == b.base:
                return AV(EMPTY, (a.off - b.off) & mask(out_size))
    return AV(base, None)


# op(x, x) is a constant whatever x is, in the golden and the faulty run alike
SELF_IDENTITY = {"INT_XOR": 0, "INT_SUB": 0, "BOOL_XOR": 0, "INT_NOTEQUAL": 0,
                 "INT_LESS": 0, "INT_SLESS": 0, "INT_SBORROW": 0,
                 "INT_EQUAL": 1, "INT_LESSEQUAL": 1, "INT_SLESSEQUAL": 1}


def decided_by_clean_const(oc: str, ins: list[tuple[bool, AV]], out_size: int) -> bool:
    """True if a clean operand alone fixes the result (AND/MULT with 0, OR with all
    ones, BOOL_OR with true). A clean operand has its golden value in the faulty run
    too, so the result cannot differ. Needed because SLEIGH writes e.g. the LSLS carry
    as `((n == 0) && CY) || ...`: with n = 3 the old CY never reaches the new CY."""
    for t, a in ins:
        if t or a.base or a.off is None:
            continue
        if oc in ("BOOL_AND", "INT_AND", "INT_MULT") and a.off == 0:
            return True
        if oc == "BOOL_OR" and a.off != 0:
            return True
        if oc == "INT_OR" and a.off == mask(out_size):
            return True
    return False


# --------------------------------------------------------------------------- transfer

@dataclass
class Effect:
    reads_tainted: set[str] = field(default_factory=set)   # tainted architectural inputs
    arch_writes: set[str] = field(default_factory=set)
    mem_writes: list[Loc] = field(default_factory=list)
    ind_targets: set[int] = field(default_factory=set)   # constant golden targets (bx r3)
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
            val = uv.get((v.offset, v.size))
            if val is None:
                over = [a for (o, sz), a in uv.items() if o < v.offset + v.size and v.offset < o + sz]
                val = AV(frozenset().union(*(a.base for a in over)), None) if over else UNKNOWN_INT
            return t, val
        if v.space == "register":
            t = st.reg_tainted(v)
            true_input = v.name not in LOCAL_REGS and not any(
                b in wrote for b in range(v.offset, v.offset + v.size))
            cur.append(("register", v.offset, v.size, t, v.label() if true_input else None))
            return t, st.get_val(v, addr)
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

    def record_target(tv: AV) -> None:
        cs = const_set(tv)
        if cs:
            eff.ind_targets.update(x & ~1 for x in cs)
        elif tv.base == frozenset({"lr@in"}):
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
            record_target(tv)
            trace.append({"sink": t, "reads": list(cur)})
            eff.decision_tainted |= t or implicit()
        elif oc in ("CALL", "CALLIND"):
            tt, tv = rd(op.ins[0]) if oc == "CALLIND" else (False, None)
            if tv is not None:
                record_target(tv)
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
                wr(op.out, any(t for t, _ in ins), AV(base, None))
        else:
            ins = [rd(v) for v in op.ins]
            if op.out is not None:
                val = evaluate(oc, [a for _, a in ins], [v.size for v in op.ins], op.out.size)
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
    elif seed == "regs":
        for name in seed_regs:
            st.rt.update(range(*_span(name)))
        eff.out_tainted = True
    return eff


def flag_semantics(L: Lifted, env: Env | None = None) -> dict[str, list[str]]:
    """What the instruction really does with NG/ZR/CY/OV, from its P-code.

    effective_read  input flag that can change an architectural output, a store or a
                    branch decision (LSLS #6 reads CY in P-code but cannot use it)
    must_write      written on every execution, new value independent of the old one
    may_write       written, but the old value can survive (LSLS Rd, Rm, Rs with a
                    zero shift amount; any flag write under an IT condition)
    preserved       not written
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
        if f in L.reg_writes:
            out["may_write" if st.reg_tainted(reg_vn(f)) else "must_write"].append(f)
        else:
            out["preserved"].append(f)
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
STAGE1_EOF

cat > stage1/step5_slice.py <<'STAGE1_EOF'
"""Step 5 - seed the fault and run the analysis to a fixpoint.

Inner loop: a standard forward worklist over basic blocks (reverse post-order
priority). Block in-states are joined (union of taint, join of golden values)
until nothing changes. The faulted instruction is re-seeded every time it is
visited, so a fault inside a loop is modelled as "may happen in any iteration".

Faults that change which instructions run get extra edges and taint:
  * a skipped branch / return / indirect jump falls through, so the fall-through
    block is added as a successor of the faulted block in the dataflow graph
    itself (not only for the control region); code reachable only that way is
    then analysed with the state that actually reaches it
  * a skipped or corrupted IT instruction lets its 1-4 predicated instructions run
    unconditionally, and their 16-bit encodings then set flags: those
    instructions are treated as control-dependent and NG/ZR/CY/OV are tainted
    after the last of them

Outer loop: control dependence. After each inner fixpoint, every instruction
whose control decision is tainted (a branch reading a tainted flag/register, a
return through a tainted pc, or the faulted branch itself) contributes its
control region from step 3. Every instruction in those regions is re-run with
force=True (all of its writes are tainted, because whether and how it executes
depends on the corrupted decision). Regions only grow, so this terminates.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from heapq import heappop, heappush

from .step2_lift import Lifted
from .step3_cfg import CFG, EXIT
from .step2_lift import FLAG_REGS
from .step4_domain import Effect, Env, State, _span, exec_insn, fmt_loc


@dataclass
class SliceResult:
    lifted: list[Lifted]
    cfg: CFG
    fault_idx: int
    model: str
    seed_regs: tuple[str, ...]
    noalias: bool
    effects: dict[int, Effect]
    control_from: dict[int, set[int]]
    decisions: set[int]
    seed_desc: list[str]
    exit_regs: list[str]
    exit_mem: list[str]
    rounds: int
    warnings: list[str] = field(default_factory=list)
    cyclic: set[int] = field(default_factory=set)    # blocks on a loop, fault edges included
    env: Env | None = None

    def is_affected(self, k: int) -> bool:
        if k == self.fault_idx:
            return False
        e = self.effects.get(k)
        return bool(k in self.control_from or
                    (e and (e.out_tainted or e.decision_tainted or e.call_tainted)))

    def affected(self) -> list[int]:
        return [k for k in range(len(self.lifted)) if self.is_affected(k)]


def _fixpoint(lifted, cfg: CFG, succ, env: Env, fault_idx, model, seed_regs, forced,
              post_taint, max_visits):
    rpo = cfg.rpo()
    prio = {b: i for i, b in enumerate(rpo)}
    in_state: dict[int, State] = {}
    heap: list[tuple[int, int]] = []
    queued: set[int] = set()
    for e in cfg.entries():
        in_state[e] = State()
        heappush(heap, (prio[e], e))
        queued.add(e)
    effects: dict[int, Effect] = {}
    exit_state: State | None = None
    visits = 0
    while heap:
        _, b = heappop(heap)
        queued.discard(b)
        visits += 1
        if visits > max_visits:
            raise RuntimeError(f"fixpoint did not converge after {max_visits} block visits")
        st = in_state[b].copy()
        for k in cfg.blocks[b]:
            seed = model if k == fault_idx else None
            eff = exec_insn(lifted[k], st, env, seed, seed_regs, force=k in forced)
            for name in post_taint.get(k, ()):
                st.rt.update(range(*_span(name)))
            effects.setdefault(k, Effect()).merge(eff)
        for s in succ[b]:
            if s == EXIT:
                exit_state = st.copy() if exit_state is None else exit_state.join(st)
                continue
            new = st.copy() if s not in in_state else in_state[s].join(st)
            if s not in in_state or new != in_state[s]:
                in_state[s] = new
                if s not in queued:
                    heappush(heap, (prio[s], s))
                    queued.add(s)
    return effects, exit_state


def run_slice(lifted: list[Lifted], cfg: CFG, fault_idx: int, model: str = "data",
              seed_regs: tuple[str, ...] = (), noalias: bool = False,
              max_visits: int = 200000, entry_addrs: tuple[int, ...] = ()) -> SliceResult:
    if model not in ("data", "skip", "regs"):
        raise ValueError("model must be data, skip or regs")
    if model == "regs" and not seed_regs:
        raise ValueError("model 'regs' needs a register list")
    idx_of = {L.insn.addr: k for k, L in enumerate(lifted)}
    Lf = lifted[fault_idx]
    resolved: dict[int, tuple[frozenset, bool, bool]] = {}
    if entry_addrs:
        cfg = CFG.build(lifted, resolved, entry_addrs)

    # outer loop: rebuild the CFG whenever an indirect jump resolves to new targets
    while True:
        # dataflow successors; a skipped control transfer also falls through
        succ = {b: list(ss) for b, ss in cfg.succ.items()}
        fault_block = cfg.block_of[fault_idx]
        skip_extra = None
        skipped_jump = Lf.kind in ("branch", "return", "branchind", "cbranch") or (
            Lf.kind in ("call", "callind") and Lf.insn.addr in cfg.internal_calls)
        if model == "skip" and skipped_jump:
            ft = idx_of.get(Lf.insn.end)
            skip_extra = [cfg.block_of[ft] if ft is not None else EXIT]
            succ[fault_block] = list(dict.fromkeys(succ[fault_block] + skip_extra))
        # loops of the graph the faulty run can take (a skip can close a loop)
        cyclic = cfg.find_cyclic(succ)
        cyclic_addrs = {lifted[k].insn.addr for b in cyclic for k in cfg.blocks[b]}
        env = Env(cyclic_addrs, noalias, cfg.internal_calls)

        # a faulted IT: its predicated instructions may run unconditionally and set flags
        it_forced: dict[int, set[int]] = {}
        post_taint: dict[int, tuple[str, ...]] = {}
        if model in ("skip", "data") and Lf.insn.mnem.startswith("it"):
            k = fault_idx + 1
            while k < len(lifted) and k - fault_idx <= 4 and lifted[k].conditional:
                it_forced[k] = {fault_idx}
                k += 1
            if it_forced:
                post_taint[max(it_forced)] = FLAG_REGS

        forced: dict[int, set[int]] = dict(it_forced)
        rounds = 0
        while True:
            rounds += 1
            effects, exit_state = _fixpoint(lifted, cfg, succ, env, fault_idx, model,
                                            seed_regs, forced, post_taint, max_visits)
            decisions = {k for k, e in effects.items() if e.decision_tainted}
            new_forced: dict[int, set[int]] = {k: set(v) for k, v in it_forced.items()}
            for d in sorted(decisions):
                L = lifted[d]
                b = cfg.block_of[d]
                if cfg.blocks[b][-1] != d:
                    continue
                extra = list(skip_extra) if (d == fault_idx and skip_extra) else []
                if L.indirect:
                    extra.append(EXIT)          # a corrupted target can go anywhere
                if len(set(succ[b]) | set(extra)) < 2:
                    continue    # one successor: nothing inside the snippet depends on it
                for rb in cfg.region(b, extra or None):
                    for k in cfg.blocks[rb]:
                        new_forced.setdefault(k, set()).add(d)
            if new_forced == forced:
                break
            forced = new_forced

        # constant targets of indirect jumps found by the dataflow (adr; orr #1; bx r3)
        new_resolved = dict(resolved)
        for k, e in effects.items():
            if (lifted[k].indirect or lifted[k].kind == "callind") and (
                    e.ind_targets or e.ind_unknown or e.ind_caller):
                old_t, old_u, old_c = new_resolved.get(k, (frozenset(), False, False))
                new_resolved[k] = (old_t | frozenset(e.ind_targets), old_u or e.ind_unknown,
                                   old_c or e.ind_caller)
        if new_resolved == resolved:
            break
        resolved = new_resolved
        cfg = CFG.build(lifted, resolved, entry_addrs)

    warnings = list(cfg.warnings)
    probe = State()                              # what the seed corrupts, for the report
    exec_insn(Lf, probe, env, model, seed_regs)
    seed_desc = probe.tainted_names() + sorted(fmt_loc(m) for m in probe.mem)
    if cfg.block_of[fault_idx] not in cfg.reachable(succ):
        warnings.append("the faulted instruction is not reachable from an entry point "
                        "(first instruction, function symbols, --entry): nothing is affected")
    elif cfg.block_of[fault_idx] in cyclic:
        warnings.append("faulted instruction is inside a loop: the fault is assumed "
                        "possible in any iteration")
    for k, (targets, unknown, _caller) in sorted(resolved.items()):
        a = lifted[k].insn.addr
        if targets:
            warnings.append(f"indirect transfer at {a:#x} resolved to "
                            + ", ".join(f"{t:#x}" for t in sorted(targets))
                            + (" (and unknown targets)" if unknown else ""))
        elif unknown:
            where = ("after any internal call" if lifted[k].kind == "return"
                     else "to any instruction of the snippet")
            warnings.append(f"indirect transfer at {a:#x} has an unknown target: assumed "
                            f"to go {where} or leave the snippet")
    if any(L.sleigh_cy_suspect for L in lifted):
        warnings.append("SLEIGH omits the C update of some flag-setting instructions with a "
                        "shifted register or rotated immediate (Ghidra issue #6568); the "
                        "missing CY = shifter-carry write was added. Marked '*' below.")

    exit_regs = exit_state.tainted_names() if exit_state else []
    exit_mem = sorted(fmt_loc(m) for m in exit_state.mem) if exit_state else []
    return SliceResult(lifted, cfg, fault_idx, model, seed_regs, noalias, effects, forced,
                       decisions, seed_desc, exit_regs, exit_mem, rounds, warnings, cyclic, env)
STAGE1_EOF

cat > stage1/step6_report.py <<'STAGE1_EOF'
"""Step 6 - classify, print, and export.

S1 = affected instructions that are arithmetic / data-processing. For each one
this step records what Stage 2 will need:
    op          base operation ('add', 'sub', 'and', ...)
    flags now   flags the instruction already writes (from P-code)
    s-form      coarse class; the exact encoding check belongs to Stage 2
                'already'                sets flags now (adds, cmp, tst, ...): a free monitor
                'potentially_available'  the operation has a flag-setting T32 form
                                         (add -> adds.w, and -> ands.w, ...)
                'operand_dependent'      depends on the operands: addw/subw/movw (only if
                                         the immediate is a modified immediate, e.g.
                                         #128 yes, #1665 no), mul (16-bit MULS only, low
                                         registers, Rd == Rm), any form using sp or pc
                'unavailable'            no flag-setting form (mla, umull, ubfx, uxtb, ...)
    IT-cond     executes under an IT condition (16-bit forms do not set flags there)
"""
from __future__ import annotations

import json
import re

from .step2_lift import FLAG_REGS
from .step3_cfg import EXIT
from .step4_domain import Env, flag_semantics
from .step5_slice import SliceResult

_COND = "eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al"
WITH_S = {"adc", "add", "and", "asr", "bic", "eor", "lsl", "lsr", "mov", "mul", "mvn",
          "neg", "orn", "orr", "ror", "rrx", "rsb", "sbc", "sub"}
COMPARE = {"cmn", "cmp", "teq", "tst"}
NO_S = {
    "addw", "subw", "movw", "movt", "mla", "mls", "umull", "smull", "umlal", "smlal", "umaal",
    "sdiv", "udiv", "ubfx", "sbfx", "bfi", "bfc", "rbit", "rev", "rev16", "revsh", "clz",
    "uxtb", "uxth", "sxtb", "sxth", "uxtab", "uxtah", "sxtab", "sxtah", "uxtb16", "sxtb16",
    "uxtab16", "sxtab16", "ssat", "usat", "ssat16", "usat16", "qadd", "qsub", "qdadd",
    "qdsub", "qadd16", "qadd8", "qsub16", "qsub8", "qasx", "qsax", "sadd16", "sadd8",
    "ssub16", "ssub8", "sasx", "ssax", "uadd16", "uadd8", "usub16", "usub8", "uasx", "usax",
    "shadd16", "shadd8", "shsub16", "shsub8", "shasx", "shsax", "uhadd16", "uhadd8",
    "uhsub16", "uhsub8", "uhasx", "uhsax", "uqadd16", "uqadd8", "uqsub16", "uqsub8",
    "uqasx", "uqsax", "smulbb", "smulbt", "smultb", "smultt", "smulwb", "smulwt", "smlabb",
    "smlabt", "smlatb", "smlatt", "smlawb", "smlawt", "smlad", "smladx", "smlsd", "smlsdx",
    "smlald", "smlaldx", "smlsld", "smlsldx", "smlalbb", "smlalbt", "smlaltb", "smlaltt",
    "smuad", "smuadx", "smusd", "smusdx", "smmul", "smmulr", "smmla", "smmlar", "smmls",
    "smmlsr", "usad8", "usada8", "sel", "pkhbt", "pkhtb"}
_BASES = sorted(WITH_S | COMPARE | NO_S, key=len, reverse=True)
_SUFFIX = re.compile(rf"^(s?)({_COND})?$")


def classify_mnemonic(mnem: str) -> dict:
    m = mnem.lower()
    width = ""
    if m.endswith((".w", ".n")):
        m, width = m[:-2], m[-2:]
    for base in _BASES:
        if m.startswith(base):
            mm = _SUFFIX.match(m[len(base):])
            if mm:
                group = "with_s" if base in WITH_S else "compare" if base in COMPARE else "no_s"
                return {"arith": True, "op": base, "group": group,
                        "s_suffix": bool(mm.group(1)), "cond": mm.group(2) or "", "width": width}
    return {"arith": False, "op": m, "group": "", "s_suffix": False, "cond": "", "width": width}


OPERAND_DEPENDENT = {"addw", "subw", "movw", "mul"}
_SP_PC = re.compile(r"\b(sp|pc|r13|r15)\b")


def s_form(cls: dict, flags_now: list[str], ops: str = "") -> str:
    if cls["group"] == "compare" or flags_now:
        return "already"
    if cls["op"] in OPERAND_DEPENDENT:
        return "operand_dependent"
    if cls["group"] == "with_s":
        return "operand_dependent" if _SP_PC.search(ops.lower()) else "potentially_available"
    return "unavailable"


def s1(res: SliceResult) -> list[int]:
    """Affected arithmetic instructions, the fault site first if it is one."""
    out = [k for k in res.affected() if classify_mnemonic(res.lifted[k].insn.mnem)["arith"]]
    if classify_mnemonic(res.lifted[res.fault_idx].insn.mnem)["arith"]:
        out = [res.fault_idx] + out
    return out


# ------------------------------------------------------------------ flags and conversion safety

# flags a flag-setting variant may write (a superset: logical ops write C only with a
# shifted register or rotated immediate; the exact encoding is Stage 2's job)
_ARITH_NZCV = {"add", "adc", "sub", "sbc", "rsb", "neg", "addw", "subw"}
_NZC = {"and", "orr", "eor", "bic", "orn", "mvn", "mov", "movw", "lsl", "lsr", "asr", "ror", "rrx"}
_SHIFTS = {"lsl", "lsr", "asr", "ror"}


def s_form_writes(op: str) -> list[str]:
    if op in _ARITH_NZCV:
        return ["NG", "ZR", "CY", "OV"]
    if op in _NZC:
        return ["NG", "ZR", "CY"]
    if op == "mul":
        return ["NG", "ZR"]
    return []


def s_form_name(cls: dict) -> str:
    base = {"addw": "add", "subw": "sub", "movw": "mov"}.get(cls["op"], cls["op"])
    return f"{base}s" + (".w" if cls["width"] == ".w" or cls["op"] in ("addw", "subw", "movw") else "")


def flag_table(res: SliceResult) -> list[dict[str, list[str]]]:
    """flag_semantics for every instruction; external calls follow AAPCS (callee does
    not read the flags, the caller cannot rely on them afterwards)."""
    env = res.env or Env(set())
    out = []
    for L in res.lifted:
        if L.kind in ("call", "callind") and L.insn.addr not in env.internal_calls:
            out.append({"effective_read": [], "must_write": list(FLAG_REGS),
                        "may_write": [], "preserved": []})
        else:
            out.append(flag_semantics(L, env))
    return out


def _insn_succs(res: SliceResult, k: int) -> list[int]:
    cfg = res.cfg
    b = cfg.block_of[k]
    blk = cfg.blocks[b]
    pos = blk.index(k)
    if pos + 1 < len(blk):
        return [blk[pos + 1]]
    return [EXIT if s == EXIT else cfg.blocks[s][0] for s in cfg.succ[b]]


def _may_hint(L, cls: dict) -> str:
    if L.conditional:
        return "when its IT condition is false"
    if cls["op"] in _SHIFTS and "#" not in L.insn.ops:
        return "when the shift amount is zero"
    return "on some executions"


def conversion_check(res: SliceResult, flags: list[dict], dead_at_exit: bool = False) -> dict[int, dict]:
    """For each S1 candidate with a possible flag-setting form: would the extra flag
    writes reach a reader in the original program? A flag is followed forward until
    an instruction must-writes it; a may-writer (LSLS Rd, Rm, Rs; IT-predicated
    writes) does not stop it. Leaving the snippet through a return of the snippet's
    own lr makes the flags dead (AAPCS); any other exit counts as a read unless
    dead_at_exit."""
    L = res.lifted
    out: dict[int, dict] = {}
    for k in s1(res):
        cls = classify_mnemonic(L[k].insn.mnem)
        sf = s_form(cls, L[k].flags_written, L[k].insn.ops)
        if sf not in ("potentially_available", "operand_dependent"):
            continue
        writes = s_form_writes(cls["op"])
        reasons = []
        for f in writes:
            seen: set[int] = set()
            stack = [(j, ()) for j in _insn_succs(res, k)]
            found = None
            while stack and found is None:
                j, mays = stack.pop(0)
                if j == EXIT:
                    if not dead_at_exit:
                        found = ("exit", None, mays)
                    continue
                if j in seen:
                    continue
                seen.add(j)
                if f in flags[j]["effective_read"]:
                    found = ("read", j, mays)
                    break
                if f in flags[j]["must_write"]:
                    continue
                nm = mays + ((j,) if f in flags[j]["may_write"] else ())
                if L[j].kind == "return" and _returns_to_caller(res, j):
                    continue                          # flags are dead after a return
                stack.extend((x, nm) for x in _insn_succs(res, j))
            if found is None:
                continue
            what, j, mays = found
            via = "; ".join(
                f"{L[m].insn.text} ({L[m].insn.addr:#x}) may leave {f} unchanged "
                f"{_may_hint(L[m], classify_mnemonic(L[m].insn.mnem))} "
                f"[must-write {','.join(flags[m]['must_write']) or '-'}, may-write "
                f"{','.join(flags[m]['may_write']) or '-'}, preserved "
                f"{','.join(flags[m]['preserved']) or '-'}]" for m in mays)
            if what == "read":
                txt = f"{f} is read by {L[j].insn.text} ({L[j].insn.addr:#x})"
            else:
                txt = (f"{f} reaches the end of the snippet without being overwritten "
                       f"(code after it may read {f}; --flags-dead-at-exit if the snippet "
                       f"is a complete function)")
            reasons.append({"flag": f, "kind": what,
                            "reader": None if j is None else L[j].insn.addr,
                            "may_preserve": [L[m].insn.addr for m in mays],
                            "text": txt + (f"; {via}" if via else "")})
        out[k] = {"s_form": s_form_name(cls), "writes": writes,
                  "verdict": "UNSAFE" if reasons else "SAFE", "reasons": reasons}
    return out


def _returns_to_caller(res: SliceResult, k: int) -> bool:
    e = res.effects.get(k)
    return bool(e and e.ind_caller and not e.ind_unknown and not e.ind_targets)


def _why(res: SliceResult, k: int) -> str:
    e = res.effects.get(k)
    parts = []
    if e and e.reads_tainted:
        parts.append("data: " + ", ".join(sorted(e.reads_tainted)))
    if k in res.control_from:
        parts.append("control: " + ", ".join(
            f"{res.lifted[d].insn.addr:#x}" for d in sorted(res.control_from[k])))
    if e and e.decision_tainted:
        parts.append("branch decision")
    if e and e.call_tainted:
        parts.append("call inputs")
    return "; ".join(parts) or "-"


def print_report(res: SliceResult, show_all: bool = False, show_pcode: bool = False,
                 dead_at_exit: bool = False) -> None:
    L = res.lifted
    f = L[res.fault_idx].insn
    alias = ("no-alias (distinct base pointers assumed disjoint)" if res.noalias
             else "conservative (distinct base pointers may alias; --noalias to assume disjoint)")
    print("Stage 1 - forward slice of a faulted instruction")
    print(f"  fault       : [{f.idx}] {f.addr:#010x}  {f.text}")
    print(f"  model       : {res.model}" + (f" {','.join(res.seed_regs)}" if res.seed_regs else ""))
    print(f"  corrupts    : {' '.join(res.seed_desc) or '(nothing architectural)'}")
    print(f"  alias model : {alias}")
    print(f"  blocks/loops: {len(res.cfg.blocks)} blocks, "
          f"{len(res.cyclic)} in loops, {res.rounds} control round(s)")
    print()

    aff = res.affected()
    rows = range(len(L)) if show_all else [res.fault_idx] + aff
    title = "All instructions" if show_all else "Affected instructions"
    print(f"{title}: {len(aff)} affected of {len(L)}")
    w = max([len(L[k].insn.text) for k in rows] + [11])
    print(f"  {'idx':>4}  {'address':<10}  {'instruction':<{w}}  why")
    for k in rows:
        ins = L[k].insn
        mark = ">" if k == res.fault_idx else ("*" if L[k].sleigh_cy_suspect else " ")
        why = "FAULT SITE" if k == res.fault_idx else (_why(res, k) if res.is_affected(k) else "")
        print(f" {mark}{k:>4}  {ins.addr:#010x}  {ins.text:<{w}}  {why}")
        if show_pcode and (k in aff or k == res.fault_idx):
            for op in L[k].ops:
                print(f"{'':>20}| {op}")
    print()

    s = s1(res)
    flags = flag_table(res)
    conv = conversion_check(res, flags, dead_at_exit)
    print(f"S1 - affected arithmetic instructions: {len(s)}"
          + (" (fault site included, marked >)" if s and s[0] == res.fault_idx else ""))
    if s:
        w = max(len(L[k].insn.text) for k in s)
        print(f"  {'idx':>4}  {'address':<10}  {'instruction':<{w}}  {'op':<6} "
              f"{'flags now':<12} {'s-form':<22} {'IT-cond':<8} convert")
        for k in s:
            ins = L[k].insn
            cls = classify_mnemonic(ins.mnem)
            fl = L[k].flags_written
            mark = ">" if k == res.fault_idx else ("*" if L[k].sleigh_cy_suspect else " ")
            c = conv.get(k)
            print(f" {mark}{k:>4}  {ins.addr:#010x}  {ins.text:<{w}}  {cls['op']:<6} "
                  f"{(','.join(fl) or '-'):<12} {s_form(cls, fl, ins.ops):<22} "
                  f"{'yes' if L[k].conditional else 'no':<8} "
                  f"{(c['s_form'] + ': ' + c['verdict']) if c else '-'}")
        unsafe = [k for k in s if k in conv and conv[k]["reasons"]]
        if unsafe:
            print()
            print("Conversion check (flag liveness in the original program; exact encoding: Stage 2)")
            for k in unsafe:
                c = conv[k]
                print(f"  {L[k].insn.addr:#010x}  {L[k].insn.text} -> {c['s_form']}: {c['verdict']}")
                for r in c["reasons"]:
                    print(f"      {r['text']}")
    print()
    print(f"Tainted at snippet exit: {' '.join(res.exit_regs) or '-'}"
          + (f"  |  memory: {' '.join(res.exit_mem)}" if res.exit_mem else ""))
    for wmsg in res.warnings:
        print(f"note: {wmsg}")


def to_json(res: SliceResult, path: str, dead_at_exit: bool = False) -> None:
    L = res.lifted
    flags = flag_table(res)
    conv = conversion_check(res, flags, dead_at_exit)
    recs = []
    for k, Lk in enumerate(L):
        ins = Lk.insn
        e = res.effects.get(k)
        cls = classify_mnemonic(ins.mnem)
        recs.append({
            "idx": k, "addr": ins.addr, "addr_hex": f"{ins.addr:#010x}",
            "user_addr": ins.user_addr, "bytes": ins.raw.hex(), "text": ins.text,
            "func": ins.func, "fault_site": k == res.fault_idx,
            "affected": res.is_affected(k),
            "why": {
                "data_inputs": sorted(e.reads_tainted) if e else [],
                "control_from": [L[d].insn.addr for d in sorted(res.control_from.get(k, ()))],
                "decision_tainted": bool(e and e.decision_tainted),
                "call_tainted": bool(e and e.call_tainted),
            },
            "arith": cls, "s_form": s_form(cls, Lk.flags_written, ins.ops),
            "flags_written_now": Lk.flags_written,
            "flags_effective_read": flags[k]["effective_read"],
            "flags_must_write": flags[k]["must_write"],
            "flags_may_write": flags[k]["may_write"],
            "flags_preserved": flags[k]["preserved"],
            "conversion": conv.get(k),
            "reg_reads": sorted(Lk.reg_reads), "reg_writes": sorted(Lk.reg_writes),
            "kind": Lk.kind, "conditional": Lk.conditional,
            "block": res.cfg.block_of[k], "in_loop": res.cfg.block_of[k] in res.cyclic,
            "sleigh_cy_suspect": Lk.sleigh_cy_suspect,
            "pcode": [str(op) for op in Lk.ops],
        })
    out = {
        "stage": 1,
        "fault": {"idx": res.fault_idx, "addr": L[res.fault_idx].insn.addr,
                  "text": L[res.fault_idx].insn.text, "model": res.model,
                  "seed_regs": list(res.seed_regs), "corrupts": res.seed_desc},
        "noalias": res.noalias,
        "affected": res.affected(),
        "output": [res.fault_idx] + res.affected(),
        "S1": s1(res),
        "exit_taint": {"regs": res.exit_regs, "mem": res.exit_mem},
        "warnings": res.warnings,
        "instructions": recs,
    }
    with open(path, "w") as fh:
        json.dump(out, fh, indent=2)
STAGE1_EOF

cat > stage1_cli.py <<'STAGE1_EOF'
#!/usr/bin/env python3
"""Stage 1 driver: listing + faulted instruction -> potentially affected instructions.

Examples
  python3 stage1_cli.py examples/example1.s --fault 0x08000480
  python3 stage1_cli.py examples/poly_tomsg_O0.dis --fault 0x2a --noalias --json s1.json
  arm-none-eabi-objdump -d fw.elf --disassemble=poly_tomsg | python3 stage1_cli.py - --fault 0x0800124c
"""
from __future__ import annotations

import argparse
import sys

from stage1.step1_listing import ListingError, load_listing
from stage1.step2_lift import lift
from stage1.step3_cfg import CFG
from stage1.step4_domain import expand_regs
from stage1.step5_slice import run_slice
from stage1.step6_report import print_report, to_json


def find_fault(insns, addr: int | None, index: int | None) -> int:
    if index is not None:
        if not 0 <= index < len(insns):
            raise SystemExit(f"--fault-index {index} out of range 0..{len(insns) - 1}")
        return index
    addr &= ~1                                            # accept Thumb-bit addresses
    for i in insns:
        if i.addr == addr:
            return i.idx
    for i in insns:
        if i.user_addr == addr:
            print(f"[stage1] note: {addr:#x} is the written address of '{i.text}', "
                  f"assembled at {i.addr:#x}", file=sys.stderr)
            return i.idx
    near = min(insns, key=lambda i: abs(i.addr - addr))
    raise SystemExit(f"no instruction at {addr:#x} (nearest: {near.addr:#x} '{near.text}')")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("listing", help="objdump -d output or plain assembly ('-' = stdin)")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--fault", type=lambda s: int(s, 16), help="address of the faulted instruction (hex)")
    g.add_argument("--fault-index", type=int, help="0-based position of the faulted instruction")
    ap.add_argument("--model", choices=["data", "skip", "regs"], default="data",
                    help="data: loaded value / result corrupted (default); skip: instruction "
                         "skipped; regs: corrupt the registers given with --regs")
    ap.add_argument("--regs", default="", help="for --model regs, e.g. 'r0' or 'r0,flags' or 'ZR'")
    ap.add_argument("--entry", type=lambda s: int(s, 16), action="append", default=[],
                    metavar="ADDR", help="extra entry point (hex); repeatable. Default entries: "
                    "the first instruction and every function symbol in objdump input")
    ap.add_argument("--noalias", action="store_true",
                    help="assume pointers with different provenance never overlap")
    ap.add_argument("--json", metavar="PATH", help="write the full result for Stage 2")
    ap.add_argument("--flags-dead-at-exit", action="store_true",
                    help="conversion check: the snippet is a complete function, so flags are "
                         "dead wherever it leaves (default: leaving counts as a possible read)")
    ap.add_argument("--all", action="store_true", help="list every instruction, not only affected ones")
    ap.add_argument("--pcode", action="store_true", help="print P-code of fault site and affected instructions")
    ap.add_argument("--base", type=lambda s: int(s, 16), help="base address for plain assembly without addresses")
    ap.add_argument("--prefix", default="arm-none-eabi-", help="binutils prefix for plain-assembly input")
    ap.add_argument("--toolchain-dir", metavar="DIR",
                    help="directory containing arm-none-eabi-as/ld/objdump (default: PATH, "
                         "$ARM_TOOLCHAIN_BIN, then the usual install locations)")
    a = ap.parse_args(argv)

    text = sys.stdin.read() if a.listing == "-" else open(a.listing).read()
    try:
        insns = load_listing(text, base=a.base, prefix=a.prefix,
                             tool_dir=a.toolchain_dir)                     # step 1
        lifted = lift(insns)                                               # step 2
    except ListingError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    cfg = CFG.build(lifted)                                                # step 3
    fault_idx = find_fault(insns, a.fault, a.fault_index)
    regs = expand_regs(a.regs) if a.model == "regs" else ()
    res = run_slice(lifted, cfg, fault_idx, a.model, regs, a.noalias,
                    entry_addrs=tuple(a.entry))                            # steps 4+5
    print_report(res, show_all=a.all, show_pcode=a.pcode,
                 dead_at_exit=a.flags_dead_at_exit)                        # step 6
    if a.json:
        to_json(res, a.json, a.flags_dead_at_exit)
        print(f"\nwrote {a.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
STAGE1_EOF

cat > tests/test_stage1.py <<'STAGE1_EOF'
"""Stage 1 regression tests. Run:  python3 tests/test_stage1.py   (or pytest tests/)

Each case: plain assembly, faulted address, model, expected set of affected
addresses. Plain-assembly cases need arm-none-eabi binutils; the objdump case
does not.
"""
from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from stage1.step1_listing import find_tool, load_listing           # noqa: E402
from stage1.step2_lift import lift                                  # noqa: E402
from stage1.step3_cfg import CFG                                    # noqa: E402
from stage1.step4_domain import expand_regs                         # noqa: E402
from stage1.step5_slice import run_slice                            # noqa: E402
from stage1.step6_report import s1                                  # noqa: E402

HAVE_BINUTILS = all(find_tool("arm-none-eabi-" + t) for t in ("as", "ld", "objdump"))


def affected(src, fault, model="data", regs="", noalias=False):
    insns = load_listing(src)
    lifted = lift(insns)
    cfg = CFG.build(lifted)
    k = next(i.idx for i in insns if i.addr == fault)
    res = run_slice(lifted, cfg, k, model, expand_regs(regs) if regs else (), noalias)
    return {lifted[j].insn.addr for j in res.affected()}, res


CASES = {
    # ------------------------------------------------------------- the user's example
    "example": ("""
0x08000480: LDR   R0, [R4]
0x08000482: ADD.W R1, R0, #1
0x08000486: ADD.W R2, R0, #2
0x0800048A: ADD.W R3, R0, #3
0x0800048E: MOV.W R5, #10
0x08000492: ADD.W R6, R1, R2
""", 0x08000480, "data", {}, {0x08000482, 0x08000486, 0x0800048A, 0x08000492}),

    # ------------------------------------------------------------- redefinition kills taint
    "kill": ("""
0x08000480: LDR   R0, [R4]
0x08000482: MOV.W R0, #0
0x08000486: ADD.W R7, R0, #1
""", 0x08000480, "data", {}, set()),

    # ------------------------------------------------------------- memory: same base, offsets
    "memory_conservative": ("""
0x08000480: LDR R0, [R4]
0x08000482: STR R0, [R4, #8]
0x08000484: LDR R6, [R4, #8]
0x08000486: LDR R7, [R4, #12]
0x08000488: LDR R1, [R5]
""", 0x08000480, "data", {}, {0x08000482, 0x08000484, 0x08000488}),
    "memory_noalias": ("""
0x08000480: LDR R0, [R4]
0x08000482: STR R0, [R4, #8]
0x08000484: LDR R6, [R4, #8]
0x08000486: LDR R7, [R4, #12]
0x08000488: LDR R1, [R5]
""", 0x08000480, "data", {"noalias": True}, {0x08000482, 0x08000484}),

    # ------------------------------------------------------------- flags -> branch -> control region
    "control": ("""
0x08000480: LDR   R0, [R4]
0x08000482: CMP   R0, #3
0x08000484: BEQ   0x0800048A
0x08000486: MOVS  R6, #1
0x08000488: ADDS  R5, R5, #1
0x0800048A: ADD.W R7, R6, #0
0x0800048E: ADD.W R2, R3, #4
""", 0x08000480, "data", {}, {0x08000482, 0x08000484, 0x08000486, 0x08000488, 0x0800048A}),

    # ------------------------------------------------------------- IT-block predication
    "it_block": ("""
0x08000480: LDR   R0, [R4]
0x08000482: CMP   R0, #0
0x08000484: IT    EQ
0x08000486: MOVEQ R1, #5
0x08000488: ADD.W R2, R1, #1
0x0800048C: ADD.W R3, R5, #1
""", 0x08000480, "data", {}, {0x08000482, 0x08000486, 0x08000488}),

    # ------------------------------------------------------------- loop; flags overwritten by subs
    "loop": ("""
0x08000480: LDR   R0, [R4]
0x08000482: MOVS  R3, #0
0x08000484: ADDS  R3, R3, R0
0x08000486: SUBS  R5, R5, #1
0x08000488: BNE   0x08000484
0x0800048A: ADD.W R6, R3, #0
0x0800048E: ADD.W R7, R5, #0
""", 0x08000480, "data", {}, {0x08000484, 0x0800048A}),

    # ------------------------------------------------------------- ANDS rewrites N,Z but keeps V
    "partial_flags": ("""
0x08000480: ADDS  R1, R0, #1
0x08000482: ANDS  R2, R3
0x08000484: IT    VS
0x08000486: MOVVS R5, #1
0x08000488: IT    EQ
0x0800048A: MOVEQ R6, #1
""", 0x08000480, "skip", {}, {0x08000486}),

    # ------------------------------------------------------------- post-increment: op-level precision
    "post_increment": ("""
0x08000480: STR   R5, [R0]
0x08000482: LDR.W R1, [R0], #4
0x08000486: ADD.W R2, R0, #0
0x0800048A: ADD.W R3, R1, #0
""", 0x08000480, "skip", {}, {0x08000482, 0x0800048A}),

    # ------------------------------------------------------------- data fault on a load with writeback
    "load_writeback_data": ("""
0x08000480: LDR.W R1, [R2], #4
0x08000484: ADD.W R3, R2, #0
0x08000488: ADD.W R5, R1, #0
""", 0x08000480, "data", {}, {0x08000488}),
    "load_writeback_skip": ("""
0x08000480: LDR.W R1, [R2], #4
0x08000484: ADD.W R3, R2, #0
0x08000488: ADD.W R5, R1, #0
""", 0x08000480, "skip", {}, {0x08000484, 0x08000488}),

    # ------------------------------------------------------------- AAPCS call
    "call": ("""
0x08000480: LDR   R0, [R4]
0x08000482: BL    0x08000800
0x08000486: ADD.W R6, R1, #0
0x0800048A: ADD.W R7, R4, #0
""", 0x08000480, "data", {}, {0x08000482, 0x08000486}),

    # ------------------------------------------------------------- explicit register corruption
    "regs_model": ("""
0x08000480: CMP   R0, #3
0x08000482: IT    EQ
0x08000484: MOVEQ R1, #1
0x08000486: ADDS  R2, R3, #1
""", 0x08000480, "regs", {"regs": "ZR"}, {0x08000484}),

    # ------------------------------------------------------------- -O0 spill/reload: pointer reloaded
    # from the stack before each use; the second load of msg[0] must see the
    # tainted byte even with --noalias (store-to-load forwarding keeps 'r0@in')
    "spill_reload_noalias": ("""
0x08000480: STR   R0, [SP, #4]
0x08000482: LDR   R1, [R4]
0x08000484: LDR   R3, [SP, #4]
0x08000486: STRB  R1, [R3, #0]
0x08000488: LDR   R2, [SP, #4]
0x0800048A: LDRB  R5, [R2, #0]
0x0800048C: LDR   R6, [SP, #8]
""", 0x08000482, "data", {"noalias": True}, {0x08000486, 0x0800048A}),

    # ------------------------------------------------------------- DSP SIMD: SLEIGH reads 2-byte
    # pieces of a 4-byte temporary; taint must survive the size change
    "dsp_halfwords": ("""
0x08000480: LDR    R2, [R0]
0x08000482: UADD16 R3, R2, R4
0x08000486: ADD.W  R5, R3, #0
0x0800048A: ADD.W  R6, R4, #0
""", 0x08000480, "data", {}, {0x08000482, 0x08000486}),

    # ------------------------------------------------------------- LSLS by a nonzero constant: the new
    # C comes from the shifted register only; a tainted old C must not leak through
    "lsl_carry_not_from_old_c": ("""
0x08000480: ADDS  R1, R0, #1
0x08000482: LSLS  R2, R3, #3
0x08000484: ADD.W R5, R2, #0
""", 0x08000480, "skip", {}, set()),

    # ------------------------------------------------------------- review cases (Dec 2026)
    # a pointer reloaded in every loop iteration: [r4] from iteration k and [r4, #4]
    # from iteration k+1 can be the same word, so the reload must see the store
    "loop_reloaded_pointer_noalias": ("""
0x08000480: LDR   R6, [R1]
0x08000482: LDR.W R4, [R0], #4
0x08000486: LDR   R5, [R4, #4]
0x08000488: STR   R6, [R4]
0x0800048A: SUBS  R7, #1
0x0800048C: BNE   0x08000482
0x0800048E: ADD.W R8, R5, #0
""", 0x08000480, "data", {"noalias": True}, {0x08000482, 0x08000486, 0x08000488, 0x0800048E}),

    # --noalias separates only snippet-entry registers: r4 and r5 are loaded
    # pointers and may be equal even though r0 != r1
    "equal_loaded_pointers_noalias": ("""
0x08000480: LDR R2, [R6]
0x08000482: LDR R4, [R0]
0x08000484: LDR R5, [R1]
0x08000486: STR R2, [R4]
0x08000488: LDR R3, [R5]
""", 0x08000480, "data", {"noalias": True}, {0x08000486, 0x08000488}),

    # skipped branch: the fall-through loop has a predecessor (itself) but is
    # reached only through the skip; the dataflow must follow that edge
    "skip_branch_into_loop": ("""
0x08000480: B.N   0x0800048A
0x08000482: MOVS  R0, #1
0x08000484: CMP   R2, #0
0x08000486: BNE   0x08000482
0x08000488: B.N   0x0800048A
0x0800048A: ADD.W R3, R0, #1
""", 0x08000480, "skip", {}, {0x08000482, 0x08000484, 0x08000486, 0x08000488, 0x0800048A}),

    # skipped IT: the predicated MOVS runs unconditionally (and sets flags)
    "skip_it": ("""
0x08000480: CMP   R0, #0
0x08000482: IT    EQ
0x08000484: MOVEQ R1, #5
0x08000486: ADD.W R2, R1, #1
0x0800048A: ADD.W R3, R4, #1
""", 0x08000482, "skip", {}, {0x08000484, 0x08000486}),

    # ------------------------------------------------------------- review round 2 (Dec 2026)
    # [r4, #-2] is r4 + 0xfffffffe: a 4-byte store there covers the byte at [r4]
    "negative_offset_overlap": ("""
ldr   r0, [r1]
str.w r0, [r4, #-2]
ldrb  r2, [r4]
add.w r3, r2, #1
""", 0x08000000, "data", {}, {0x08000002, 0x08000006, 0x08000008}),

    # ANDS with a shifted register: C = r0[31]; SLEIGH omits that write (Ghidra #6568)
    "ands_shifter_carry": ("""
ldr    r0, [r4]
cmp    r3, r3
ands.w r1, r2, r0, lsl #1
adc.w  r5, r6, r7
add.w  r8, r5, #1
""", 0x08000000, "data", {}, {0x08000004, 0x08000008, 0x0800000C}),

    # a call that runs or not depending on a corrupted branch may write any memory
    "call_under_corrupted_branch": ("""
ldr    r4, [r0]
cmp    r4, #0
beq.n  join
bl     0x08000800
join:
ldr.w  r5, [r8]
add.w  r6, r5, #1
""", 0x08000000, "data", {}, {0x08000002, 0x08000004, 0x08000006, 0x0800000A, 0x0800000E}),

    # indirect jump to a constant target inside the snippet
    "bx_constant_target": ("""
ldr   r0, [r4]
adr.w r3, target
orr.w r3, r3, #1
bx    r3
target:
add.w r1, r0, #1
add.w r2, r1, #1
""", 0x08000000, "data", {}, {0x0800000C, 0x08000010}),

    # skipped IT: the predicated beq becomes an unconditional b
    "skip_it_with_branch": ("""
cmp    r0, #0
it     eq
beq.n  target
mov.w  r4, #1
target:
add.w  r5, r4, #1
""", 0x08000002, "skip", {}, {0x08000004, 0x08000006, 0x0800000A}),

    # skipped branch closes a loop (start -> b.n done skipped -> add -> b.n start)
    "skip_closes_loop": ("""
start:
ldr   r4, [r0]
b.n   done
add.w r0, r0, #4
b.n   start
done:
ldr   r5, [r4]
add.w r6, r5, #1
""", 0x08000002, "skip", {}, {0x08000000, 0x08000004, 0x08000008, 0x0800000A, 0x0800000C}),

    # the faulted instruction cannot run: nothing is affected
    "unreachable_fault": ("""
b.n   done
dead:
ldr   r0, [r4]
done:
add.w r1, r0, #1
""", 0x08000002, "data", {}, set()),

    # strb overwrites byte 0 of the corrupted word with a clean value
    "partial_overwrite": ("""
ldr   r0, [r1]
str   r0, [r4]
movs  r2, #0
strb  r2, [r4]
ldrb  r5, [r4]
ldrb  r6, [r4, #1]
add.w r7, r5, #1
add.w r8, r6, #1
""", 0x08000000, "data", {}, {0x08000002, 0x0800000A, 0x08000010}),

    # x ^ x and x - x are 0 whatever x is
    "self_cancelling": ("""
ldr   r0, [r4]
eor.w r1, r0, r0
sub.w r2, r0, r0
add.w r3, r1, #1
add.w r5, r2, #1
add.w r6, r0, #1
""", 0x08000000, "data", {}, {0x08000012}),

    # data fault on a store corrupts the stored word
    "store_data_fault": ("""
str   r0, [r4]
ldr   r1, [r4]
add.w r2, r1, #1
""", 0x08000000, "data", {}, {0x08000002, 0x08000004}),

    # ------------------------------------------------------------- review round 3 (Dec 2026)
    # --noalias: r3 is r4 on one path and an absolute address on the other
    "absolute_or_pointer_noalias": ("""
ldr   r0, [r1]
cmp   r2, #0
beq.n absolute
mov   r3, r4
b.n   join
absolute:
mov.w r3, #0x20000000
join:
str   r0, [r3]
ldr   r6, [r5]
add.w r7, r6, #1
""", 0x08000000, "data", {"noalias": True}, {0x0800000E, 0x08000010, 0x08000012}),

    # indirect jump through a target loaded from memory: may land anywhere
    "bx_loaded_target": ("""
ldr   r0, [r4]
ldr   r3, [r5]
bx    r3
target:
add.w r1, r0, #1
add.w r2, r1, #1
""", 0x08000000, "data", {}, {0x08000006, 0x0800000A}),

    # indirect jump with two constant targets after a join
    "bx_two_constant_targets": ("""
ldr   r0, [r4]
cmp   r5, #0
beq.n select_b
adr.w r3, target_a
b.n   dispatch
select_b:
adr.w r3, target_b
dispatch:
orr.w r3, r3, #1
bx    r3
target_a:
add.w r1, r0, #1
b.n   done
target_b:
add.w r2, r0, #2
done:
nop
""", 0x08000000, "data", {}, {0x08000016, 0x0800001C}),

    # call into the snippet: the callee body is analysed, bx lr returns to the call site
    "internal_call": ("""
ldr   r0, [r4]
bl    helper
b.n   done
helper:
add.w r1, r0, #1
add.w r2, r1, #1
bx    lr
done:
nop
""", 0x08000000, "data", {}, {0x08000002, 0x08000008, 0x0800000C}),

    # ------------------------------------------------------------- skipped unconditional branch
    "skip_branch": ("""
0x08000480: B.N   0x08000486
0x08000482: MOVS  R1, #7
0x08000484: MOVS  R2, #8
0x08000486: ADD.W R3, R1, R2
""", 0x08000480, "skip", {}, {0x08000482, 0x08000484, 0x08000486}),
}

OBJDUMP_EXAMPLE = """
08000480 <start>:
 8000480:	6820      	ldr	r0, [r4, #0]
 8000482:	f100 0101 	add.w	r1, r0, #1
 8000486:	f100 0202 	add.w	r2, r0, #2
 800048a:	f100 0303 	add.w	r3, r0, #3
 800048e:	f04f 050a 	mov.w	r5, #10
 8000492:	eb01 0602 	add.w	r6, r1, r2
"""


def test_skip_closes_loop_in_loop():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    src, fault, model, _, _ = CASES["skip_closes_loop"]
    _, res = affected(src, fault, model)
    in_loop = [res.cfg.block_of[k] in res.cyclic for k in range(len(res.lifted))]
    assert in_loop == [True, True, True, True, False, False], in_loop


def test_call_exit_memory_unknown():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    src, fault, model, _, _ = CASES["call_under_corrupted_branch"]
    _, res = affected(src, fault, model)
    assert "mem[?]" in res.exit_mem, res.exit_mem


def test_s_form_classes():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    from stage1.step6_report import classify_mnemonic, s_form
    src = """
ldr   r0, [r4]
addw  r1, r0, #128
addw  r2, r0, #1665
subw  r3, r0, #128
add.w r5, r0, #1
adds  r6, r0, #1
add   r7, sp, #8
mla   r8, r0, r1, r2
"""
    got = []
    for L in lift(load_listing(src))[1:]:
        got.append(s_form(classify_mnemonic(L.insn.mnem), L.flags_written, L.insn.ops))
    assert got == ["operand_dependent"] * 3 + ["potentially_available", "already",
                                               "operand_dependent", "unavailable"], got


def _result(src, fault, model="data"):
    insns = load_listing(src)
    lifted = lift(insns)
    k = next(i.idx for i in insns if i.addr == fault)
    return run_slice(lifted, CFG.build(lifted), k, model)


def test_flag_semantics():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    from stage1.step6_report import flag_table
    res = _result("adds r0, r1, #1\nadd.w r2, r0, #1\nlsls r3, r2, #6\n"
                  "ands.w r4, r3, #1\nadc.w r5, r4, r6\nlsls.w r7, r6, r7\n", 0x08000000)
    f = flag_table(res)
    assert f[2] == {"effective_read": [], "must_write": ["NG", "ZR", "CY"],
                    "may_write": [], "preserved": ["OV"]}, f[2]               # lsls #6
    assert "CY" in res.lifted[2].reg_reads                                     # syntactic read kept
    assert f[4]["effective_read"] == ["CY"], f[4]                              # adc
    assert f[5] == {"effective_read": [], "must_write": ["NG", "ZR"],
                    "may_write": ["CY"], "preserved": ["OV"]}, f[5]            # lsls by register


def test_conversion_check_and_fault_site():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    from stage1.step6_report import conversion_check, flag_table, s1
    src = ("ldr r0, [r4]\ncmp r5, #0\nadd.w r1, r0, #1\nlsls.w r2, r6, r7\n"
           "bcs.n target\nmov.w r3, #1\ntarget:\nnop\n")
    res = _result(src, 0x08000000)
    assert [res.lifted[k].insn.addr for k in res.affected()] == [0x08000004]
    conv = conversion_check(res, flag_table(res), dead_at_exit=True)
    c = conv[2]
    assert c["s_form"] == "adds.w" and c["verdict"] == "UNSAFE", c
    assert [r["flag"] for r in c["reasons"]] == ["CY"], c["reasons"]
    r = c["reasons"][0]
    assert r["reader"] == 0x0800000C and r["may_preserve"] == [0x08000008], r
    assert "shift amount is zero" in r["text"], r["text"]
    # default: leaving the snippet counts as a possible read of OV too
    assert [r["flag"] for r in conversion_check(res, flag_table(res))[2]["reasons"]] == ["CY", "OV"]
    # the fault site is part of the output; an arithmetic fault site is part of S1
    res2 = _result("add.w r0, r1, #1\nadd.w r2, r0, #1\n", 0x08000000)
    assert s1(res2) == [0, 1], s1(res2)


def _run_case(name):
    src, fault, model, opts, expect = CASES[name]
    got, _ = affected(src, fault, model, opts.get("regs", ""), opts.get("noalias", False))
    return got, expect


def test_objdump_input():
    got, res = affected(OBJDUMP_EXAMPLE, 0x08000480)
    assert got == {0x08000482, 0x08000486, 0x0800048A, 0x08000492}, sorted(map(hex, got))
    assert [res.lifted[k].insn.addr for k in s1(res)] == sorted(got)


def _make(name):
    def t():
        if not HAVE_BINUTILS:
            raise unittest.SkipTest("arm-none-eabi binutils not found")
        got, expect = _run_case(name)
        assert got == expect, f"{name}: got {sorted(map(hex, got))} expected {sorted(map(hex, expect))}"
    t.__name__ = f"test_{name}"
    return t


for _n in CASES:
    globals()[f"test_{_n}"] = _make(_n)


if __name__ == "__main__":
    fails = skips = 0
    tests = ([("objdump_input", test_objdump_input),
              ("skip_closes_loop: in_loop flags", test_skip_closes_loop_in_loop),
              ("call: mem[?] at exit", test_call_exit_memory_unknown),
              ("s_form classes", test_s_form_classes),
              ("flag semantics", test_flag_semantics),
              ("conversion check + fault site", test_conversion_check_and_fault_site)]
             + [(n, globals()[f"test_{n}"]) for n in CASES])
    for n, fn in tests:
        try:
            fn()
            print(f"PASS  {n}")
        except unittest.SkipTest as e:
            skips += 1
            print(f"SKIP  {n}: {e}")
        except AssertionError as e:
            fails += 1
            print(f"FAIL  {n}: {e}")
    ran = len(tests) - skips
    print(f"\n{ran - fails}/{ran} passed" + (f", {skips} skipped (no arm-none-eabi binutils; "
          "see --toolchain-dir / ARM_TOOLCHAIN_BIN)" if skips else ""))
    sys.exit(1 if fails else 0)
STAGE1_EOF

cat > tests/test_concrete.py <<'STAGE1_EOF'
"""Concrete soundness tests (optional: needs `pip install unicorn`).

Run:  python3 tests/test_concrete.py      (or pytest tests/)

1. SLEIGH flag semantics (after the CY patch) against Unicorn's Cortex-M4 model.
2. Fixed scenarios: registers and memory chosen so the faulted run really differs at
   the instructions the scenario is about. Each one checks
       required <= observed <= static      (and registers at exit)
   so a scenario that stops exercising its case fails instead of passing quietly.
3. Random states for every case of test_stage1.py: never UNSOUND; INCONCLUSIVE
   (fault never reached or never activated) only where expected.
"""
from __future__ import annotations

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(HERE, "..", "tools"))
sys.path.insert(0, HERE)

try:
    from validate_concrete import RAM, check, check_scenario     # noqa: E402
    HAVE_UNICORN = True
except ImportError:
    HAVE_UNICORN = False

from stage1.step1_listing import load_listing                     # noqa: E402
from test_stage1 import CASES, HAVE_BINUTILS                      # noqa: E402

P = 0x20000800                    # a pointer value placed in memory by the scenarios
B = 0x08000000                    # base address of label-only listings

# name: (source, fault address, model, noalias, registers, memory words,
#        required observed addresses, options)
# A memory word given as "@k" is the Thumb address of instruction k of the listing.
SCENARIOS = {
    "loop_reloaded_pointer": ("""
0x08000480: LDR   R6, [R1]
0x08000482: LDR.W R4, [R0], #4
0x08000486: LDR   R5, [R4, #4]
0x08000488: STR   R6, [R4]
0x0800048A: SUBS  R7, #1
0x0800048C: BNE   0x08000482
0x0800048E: ADD.W R8, R5, #0
""", 0x08000480, "data", True,
        {"r0": RAM + 0x100, "r1": RAM + 0x200, "r7": 2},
        {RAM + 0x100: P, RAM + 0x104: P - 4, RAM + 0x200: 0x1111},
        {0x08000486, 0x08000488, 0x0800048E}, {}),

    "equal_loaded_pointers": ("""
0x08000480: LDR R2, [R6]
0x08000482: LDR R4, [R0]
0x08000484: LDR R5, [R1]
0x08000486: STR R2, [R4]
0x08000488: LDR R3, [R5]
""", 0x08000480, "data", True,
        {"r0": RAM + 0x100, "r1": RAM + 0x200, "r6": RAM + 0x300},
        {RAM + 0x100: P, RAM + 0x200: P, RAM + 0x300: 0x2222},
        {0x08000486, 0x08000488}, {}),

    "skip_branch_into_loop": ("""
0x08000480: B.N   0x0800048A
0x08000482: MOVS  R0, #1
0x08000484: CMP   R2, #0
0x08000486: BNE   0x08000482
0x08000488: B.N   0x0800048A
0x0800048A: ADD.W R3, R0, #1
""", 0x08000480, "skip", False, {"r0": 7, "r2": 0}, {},
        {0x08000482, 0x08000484, 0x08000486, 0x08000488, 0x0800048A}, {}),

    "skip_it": ("""
0x08000480: CMP   R0, #0
0x08000482: IT    EQ
0x08000484: MOVEQ R1, #5
0x08000486: ADD.W R2, R1, #1
0x0800048A: ADD.W R3, R4, #1
""", 0x08000482, "skip", False, {"r0": 1, "r1": 9}, {},
        {0x08000484, 0x08000486}, {}),

    "negative_offset_overlap": ("""
ldr   r0, [r1]
str.w r0, [r4, #-2]
ldrb  r2, [r4]
add.w r3, r2, #1
""", B, "data", False, {"r1": RAM + 0x100, "r4": RAM + 0x402}, {RAM + 0x100: 0x11223344},
        {B + 0x2, B + 0x6, B + 0x8}, {"flip": 0xFFFFFFFF}),

    "ands_shifter_carry": ("""
ldr    r0, [r4]
cmp    r3, r3
ands.w r1, r2, r0, lsl #1
adc.w  r5, r6, r7
add.w  r8, r5, #1
""", B, "data", False, {"r4": RAM + 0x100, "r2": 0xFFFFFFFF}, {RAM + 0x100: 0x00000005},
        {B + 0x4, B + 0x8, B + 0xC}, {}),

    # golden: r4 == 0 skips the call; faulted: the callee runs and writes [r8]
    "call_under_corrupted_branch": ("""
ldr    r4, [r0]
cmp    r4, #0
beq.n  join
bl     0x08000800
join:
ldr.w  r5, [r8]
add.w  r6, r5, #1
""", B, "data", False, {"r0": RAM + 0x100, "r8": RAM + 0x500}, {RAM + 0x100: 0},
        {B + 0x2, B + 0x4, B + 0x6, B + 0xA, B + 0xE},
        {"stub": "0921" "c8f80010" "7047"}),        # movs r1,#9 ; str.w r1,[r8] ; bx lr

    "bx_constant_target": ("""
ldr   r0, [r4]
adr.w r3, target
orr.w r3, r3, #1
bx    r3
target:
add.w r1, r0, #1
add.w r2, r1, #1
""", B, "data", False, {"r4": RAM + 0x100}, {RAM + 0x100: 0x77}, {B + 0xC, B + 0x10}, {}),

    # golden: r0 != 0, beq not taken, r4 = 1; skipped IT: b taken, r4 unchanged
    "skip_it_with_branch": ("""
cmp    r0, #0
it     eq
beq.n  target
mov.w  r4, #1
target:
add.w  r5, r4, #1
""", B + 0x2, "skip", False, {"r0": 3, "r4": 9}, {}, {B + 0x4, B + 0x6, B + 0xA}, {}),

    # golden: r4 = [r0]; skipped b.n: one more iteration, r4 = [r0 + 4]
    "skip_closes_loop": ("""
start:
ldr   r4, [r0]
b.n   done
add.w r0, r0, #4
b.n   start
done:
ldr   r5, [r4]
add.w r6, r5, #1
""", B + 0x2, "skip", False, {"r0": RAM + 0x100},
        {RAM + 0x100: RAM + 0x700, RAM + 0x104: RAM + 0x710, RAM + 0x700: 0x11, RAM + 0x710: 0x22},
        {B + 0x0, B + 0x4, B + 0x8, B + 0xA, B + 0xC}, {}),

    "store_data_fault": ("""
str   r0, [r4]
ldr   r1, [r4]
add.w r2, r1, #1
""", B, "data", False, {"r0": 0x1234, "r4": RAM + 0x600}, {}, {B + 0x2, B + 0x4}, {}),

    # --noalias: r3 is r4 on one path and the absolute address 0x20000000 on the other
    "absolute_or_pointer": ("""
ldr   r0, [r1]
cmp   r2, #0
beq.n absolute
mov   r3, r4
b.n   join
absolute:
mov.w r3, #0x20000000
join:
str   r0, [r3]
ldr   r6, [r5]
add.w r7, r6, #1
""", B, "data", True, {"r1": RAM + 0x100, "r2": 0, "r4": RAM + 0x300, "r5": 0x20000000},
        {RAM + 0x100: 0x55}, {B + 0xE, B + 0x10, B + 0x12}, {}),

    # target loaded from memory
    "bx_loaded_target": ("""
ldr   r0, [r4]
ldr   r3, [r5]
bx    r3
target:
add.w r1, r0, #1
add.w r2, r1, #1
""", B, "data", False, {"r4": RAM + 0x100, "r5": RAM + 0x200},
        {RAM + 0x100: 0x66, RAM + 0x200: "@3"}, {B + 0x6, B + 0xA}, {}),

    # two possible constant targets; r5 != 0 selects target_a
    "bx_two_constant_targets": ("""
ldr   r0, [r4]
cmp   r5, #0
beq.n select_b
adr.w r3, target_a
b.n   dispatch
select_b:
adr.w r3, target_b
dispatch:
orr.w r3, r3, #1
bx    r3
target_a:
add.w r1, r0, #1
b.n   done
target_b:
add.w r2, r0, #2
done:
nop
""", B, "data", False, {"r4": RAM + 0x100, "r5": 1}, {RAM + 0x100: 0x66}, {B + 0x16}, {}),

    "internal_call": ("""
ldr   r0, [r4]
bl    helper
b.n   done
helper:
add.w r1, r0, #1
add.w r2, r1, #1
bx    lr
done:
nop
""", B, "data", False, {"r4": RAM + 0x100}, {RAM + 0x100: 0x66}, {B + 0x8, B + 0xC}, {}),

    # golden r0 == 0: beq taken; faulted: falls through to mov
    "branch_decision_observed": ("""
ldr   r0, [r4]
cmp   r0, #0
beq.n done
mov.w r1, #1
done:
nop
""", B, "data", False, {"r4": RAM + 0x100}, {RAM + 0x100: 0}, {B + 0x2, B + 0x4, B + 0x6}, {}),
}

INCONCLUSIVE_OK = {"unreachable_fault"}      # random cases where the fault cannot run


def _need():
    if not HAVE_UNICORN:
        raise unittest.SkipTest("unicorn not installed")
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")


def _scenario(name):
    def t():
        _need()
        src, fault, model, noalias, regs, mem, required, opt = SCENARIOS[name]
        insns = load_listing(src)
        mem = {a: (insns[int(v[1:])].addr | 1 if isinstance(v, str) else v) for a, v in mem.items()}
        r = check_scenario(src, fault, model, "", noalias, regs, mem,
                           flip=opt.get("flip", 0x80005A5A), stub_hex=opt.get("stub"))
        assert r.valid, f"{name}: fault not reached/activated ({r.summary()})"
        assert required <= r.observed, (f"{name}: scenario no longer exercises "
                                        f"{sorted(map(hex, required - r.observed))}")
        assert r.observed <= r.static, f"{name}: missed {sorted(map(hex, r.observed - r.static))}"
        assert not r.missed_exit, f"{name}: differs at exit but not tainted {sorted(r.missed_exit)}"
    t.__name__ = f"test_scenario_{name}"
    return t


def _random(name):
    def t():
        _need()
        src, fault, model, opts, _ = CASES[name]
        r = check(src, fault, model, opts.get("regs", ""), opts.get("noalias", False), trials=60)
        assert r.verdict != "UNSOUND", (f"{name}: missed {sorted(map(hex, r.missed))}"
                                        + (f", exit {sorted(r.missed_exit)}" if r.missed_exit else ""))
        if name not in INCONCLUSIVE_OK:
            assert r.verdict == "SOUND", f"{name}: {r.verdict}\n{r.summary()}"
    t.__name__ = f"test_random_{name}"
    return t


for _n in SCENARIOS:
    globals()[f"test_scenario_{_n}"] = _scenario(_n)
for _n in CASES:
    globals()[f"test_random_{_n}"] = _random(_n)


def test_unreachable_is_inconclusive():
    _need()
    r = check("b.n done\nldr r0, [r4]\ndone:\nnop\n", B + 0x2, "data", trials=10)
    assert r.verdict == "INCONCLUSIVE" and r.reached == 0 and r.valid == 0, r.summary()


# SLEIGH flag semantics vs the Cortex-M4 model in Unicorn, after the CY patch
SLEIGH_FLAG_INSNS = [
    "ands.w r1, r2, r0, lsl #1", "ands.w r1, r2, r0, lsr #3", "ands.w r1, r2, r0, asr #5",
    "ands.w r1, r2, r0, ror #7", "ands.w r1, r2, r0, rrx", "ands.w r1, r2, r0",
    "ands.w r1, r0, #0xff", "ands.w r1, r0, #0xff00", "ands.w r1, r0, #0x00ff00ff",
    "ands.w r1, r0, #0xff000000", "orrs.w r1, r2, r0, lsl #4", "eors.w r1, r2, r0, lsr #1",
    "bics.w r1, r2, r0, asr #31", "orns r1, r2, r0, lsl #2", "mvns.w r1, r0, lsl #2",
    "movs.w r1, #0xff00", "movs.w r1, #0x80000000", "mvns.w r1, #0xff00",
    "tst.w r0, #0xff00", "tst.w r0, r2, lsl #3", "teq.w r0, #0x80000000",
    "teq.w r0, r2, ror #4", "lsls.w r1, r0, #3", "lsls.w r1, r0, r2", "asrs.w r1, r0, #31",
    "adds.w r1, r0, r2", "subs.w r1, r0, r2", "adcs.w r1, r0, r2", "sbcs.w r1, r0, r2"]


def test_sleigh_flags_match_hardware():
    _need()
    import random
    from unicorn import Uc, UC_ARCH_ARM, UC_MODE_MCLASS, UC_MODE_THUMB
    from unicorn import arm_const as A
    from stage1.step2_lift import lift, register_map
    from stage1.step4_domain import _fold, mask
    reg = register_map()
    fl = {"NG": 31, "ZR": 30, "CY": 29, "OV": 28}
    rng = random.Random(9)
    bad = []
    for text in SLEIGH_FLAG_INSNS:
        L = lift(load_listing(f"0x08000000: {text}\n"))[0]
        for _ in range(100):
            regs = {f"r{i}": rng.getrandbits(32) for i in range(8)}
            if "r0, r2" in text and "lsls" in text:
                regs["r2"] = rng.choice([0, 1, 31, 32, 33, rng.getrandbits(8)])
            nzcv = rng.getrandbits(4)
            st = {reg[n]: v for n, v in regs.items()}
            st.update({reg[f]: (nzcv >> (b - 28)) & 1 for f, b in fl.items()})
            u = {}
            for op in L.ops:
                vals = [v.offset & mask(v.size) if v.space == "const" else
                        (u if v.space == "unique" else st).get((v.offset, v.size), 0) for v in op.ins]
                r = _fold(op.opcode, vals, [v.size for v in op.ins], op.out.size) & mask(op.out.size)
                (u if op.out.space == "unique" else st)[(op.out.offset, op.out.size)] = r
            uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
            uc.ctl_set_cpu_model(A.UC_CPU_ARM_CORTEX_M4)
            uc.mem_map(0x08000000, 0x1000)
            uc.mem_write(0x08000000, L.insn.raw)
            for n, v in regs.items():
                uc.reg_write(getattr(A, f"UC_ARM_REG_{n.upper()}"), v)
            uc.reg_write(A.UC_ARM_REG_XPSR, (nzcv << 28) | (1 << 24))
            uc.emu_start(0x08000001, 0x08000000 + L.insn.size)
            x = uc.reg_read(A.UC_ARM_REG_XPSR)
            hw = {f: (x >> b) & 1 for f, b in fl.items()}
            if any(st[reg[f]] != hw[f] for f in fl) or (
                    not text.startswith(("tst", "teq")) and st[reg["r1"]] != uc.reg_read(A.UC_ARM_REG_R1)):
                bad.append(text)
                break
    assert not bad, f"P-code flags differ from hardware for: {bad}"


if __name__ == "__main__":
    tests = ([("sleigh flags vs hardware", test_sleigh_flags_match_hardware),
              ("unreachable fault -> INCONCLUSIVE", test_unreachable_is_inconclusive)]
             + [(f"scenario {n}", globals()[f"test_scenario_{n}"]) for n in SCENARIOS]
             + [(f"random   {n}", globals()[f"test_random_{n}"]) for n in CASES])
    fails = skips = 0
    for n, fn in tests:
        try:
            fn()
            print(f"PASS  {n}")
        except unittest.SkipTest as e:
            skips += 1
            print(f"SKIP  {n}: {e}")
        except AssertionError as e:
            fails += 1
            print(f"FAIL  {n}: {e}")
    ran = len(tests) - skips
    print(f"\n{ran - fails}/{ran} passed" + (f", {skips} skipped" if skips else ""))
    sys.exit(1 if fails else 0)
STAGE1_EOF

cat > tools/validate_concrete.py <<'STAGE1_EOF'
"""Optional soundness check for Stage 1 (needs: pip install unicorn).

Runs the snippet concretely twice from the same state: golden, and with the fault
applied at its first execution. Then checks the static result against what
actually differed:

  * every instruction whose outputs (registers/flags it writes, bytes it stores)
    differ in some execution, whose next instruction differs (a branch that
    decides differently), or that runs a different number of times, must be in
    the static affected set
  * every register that differs when the snippet exits must be in the static
    "tainted at exit" set

When both runs leave the snippet normally, executions are matched per instruction
occurrence (k-th execution against k-th execution), so code after a control
divergence is checked too. When a run crashes or hits the step limit, only the
common prefix up to the first divergence is compared.

A trial counts only if the faulty run reached the fault site and the fault changed
the state there (activated). With no such trial the verdict is INCONCLUSIVE, never
SOUND.

Two ways to use it:
  random states   python3 tools/validate_concrete.py LISTING --fault ADDR [--model ...] [--trials N]
  fixed scenario  check_scenario(...) from Python, with chosen registers and memory
                  words, e.g. two pointers in memory that are equal (see tests/test_concrete.py)
"""
from __future__ import annotations

import argparse
import os
import random
import sys
from dataclasses import dataclass

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from unicorn import (Uc, UcError, UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE,  # noqa: E402
                     UC_MODE_MCLASS, UC_MODE_THUMB)
from unicorn import arm_const as A                                                # noqa: E402

from stage1.step1_listing import load_listing                                     # noqa: E402
from stage1.step2_lift import lift                                                # noqa: E402
from stage1.step3_cfg import CFG                                                  # noqa: E402
from stage1.step4_domain import expand_regs                                       # noqa: E402
from stage1.step5_slice import run_slice                                          # noqa: E402

RAM, RAM_SZ = 0x20000000, 0x20000
NEVER = 0x0BAD0000           # "until" address that is never reached (also the fake LR)
STUB = 0x08000800            # external call target: eors r1, r0 ; bx lr  (r1 depends on r0)
REGS = {f"r{i}": getattr(A, f"UC_ARM_REG_R{i}") for i in range(13)}
REGS.update(sp=A.UC_ARM_REG_SP, lr=A.UC_ARM_REG_LR)
FLAGBIT = {"NG": 31, "ZR": 30, "CY": 29, "OV": 28}
CALLW = {"r0", "r1", "r2", "r3", "r12", "NG", "ZR", "CY", "OV"}


@dataclass
class Run:
    trace: list            # [(addr, state_after, [(addr, size, value) stored])]
    final: dict            # register/flag state when the run stopped
    normal: bool           # left the snippet (not a crash, not the step limit)
    reached: bool = False  # faulty run: the fault site was reached


@dataclass
class Result:
    verdict: str           # SOUND | UNSOUND | INCONCLUSIVE
    static: set
    observed: set
    missed: set            # observed but not static
    missed_exit: set       # registers differing at exit but not in the static exit taint
    trials: int = 0
    reached: int = 0
    activated: int = 0
    valid: int = 0

    @property
    def ok(self) -> bool:
        return self.verdict == "SOUND"

    def summary(self) -> str:
        return (f"Total trials:        {self.trials:6d}\n"
                f"Fault site reached:  {self.reached:6d}\n"
                f"Fault activated:     {self.activated:6d}\n"
                f"Valid fault trials:  {self.valid:6d}")


def snapshot(uc) -> dict:
    s = {n: uc.reg_read(r) for n, r in REGS.items()}
    apsr = uc.reg_read(A.UC_ARM_REG_XPSR)
    for f, b in FLAGBIT.items():
        s[f] = (apsr >> b) & 1
    return s


DEFAULT_STUB = bytes.fromhex("4140" "7047")      # eors r1, r0 ; bx lr


def run(insns, init_regs, init_ram, fault, model, corrupt, flip, max_steps=2000,
        corrupt_mem=False, stub=DEFAULT_STUB) -> Run:
    """corrupt: registers XOR-ed with flip after the faulted instruction (data/regs);
    corrupt_mem: also XOR the bytes the faulted instruction stored (data fault on a store)."""
    lo = min(i.addr for i in insns) & ~0xFFF
    hi = (max(i.end for i in insns) + 0xFFF) & ~0xFFF
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    uc.ctl_set_cpu_model(A.UC_CPU_ARM_CORTEX_M4)        # DSP + FPU instructions
    uc.mem_map(lo, max(hi - lo, 0x1000))
    if not lo <= STUB < hi:
        uc.mem_map(STUB & ~0xFFF, 0x1000)
    for i in insns:
        uc.mem_write(i.addr, i.raw)
    uc.mem_write(STUB, stub)
    uc.mem_map(RAM, RAM_SZ)
    uc.mem_write(RAM, init_ram)
    for n, v in init_regs.items():
        uc.reg_write(REGS[n], v)
    uc.reg_write(A.UC_ARM_REG_LR, NEVER | 1)
    addrs = {i.addr: i for i in insns}
    trace = []
    pending = {"addr": None, "w": []}

    def finish(state):
        if pending["addr"] is not None:
            trace.append((pending["addr"], state, pending["w"]))
        pending["addr"], pending["w"] = None, []

    def on_code(uc_, addr, size, _):
        if addr in addrs:
            finish(snapshot(uc_))
        if addr not in addrs and not STUB <= addr < STUB + 4:
            uc_.emu_stop()
            return
        if addr in addrs:
            pending["addr"] = addr
        if len(trace) > max_steps:
            uc_.emu_stop()

    def on_write(uc_, access, address, size, value, _):
        pending["w"].append((address, size, value & ((1 << (8 * size)) - 1)))

    uc.hook_add(UC_HOOK_CODE, on_code)
    uc.hook_add(UC_HOOK_MEM_WRITE, on_write)
    start = insns[0].addr
    crashed = False
    reached = False
    try:
        if fault is None:
            uc.emu_start(start | 1, NEVER, count=max_steps)
        else:
            f = insns[fault]
            at_fault = True
            if f.addr != start:
                uc.emu_start(start | 1, f.addr, count=max_steps)
                at_fault = uc.reg_read(A.UC_ARM_REG_PC) & ~1 == f.addr
            if at_fault:
                reached = True
                if model == "skip":
                    finish(snapshot(uc))
                    trace.append((f.addr, snapshot(uc), []))
                    nxt = f.end
                else:
                    uc.emu_start(f.addr | 1, NEVER, count=1)
                    finish(snapshot(uc))
                    for n in corrupt:
                        if n in REGS:
                            uc.reg_write(REGS[n], uc.reg_read(REGS[n]) ^ flip)
                        elif n in FLAGBIT:
                            uc.reg_write(A.UC_ARM_REG_XPSR,
                                         uc.reg_read(A.UC_ARM_REG_XPSR) ^ (1 << FLAGBIT[n]))
                    stored = trace[-1][2] if trace and trace[-1][0] == f.addr else []
                    if corrupt_mem:
                        new = []
                        for a, size, val in stored:
                            bad = (val ^ flip) & ((1 << (8 * size)) - 1)
                            uc.mem_write(a, bad.to_bytes(size, "little"))
                            new.append((a, size, bad))
                        stored = new
                    nxt = uc.reg_read(A.UC_ARM_REG_PC) & ~1
                    if trace and trace[-1][0] == f.addr:      # the faulted step's outputs
                        trace[-1] = (f.addr, snapshot(uc), stored)
                if nxt in addrs:
                    uc.emu_start(nxt | 1, NEVER, count=max_steps)
    except UcError:
        crashed = True
    finish(snapshot(uc))
    pc = uc.reg_read(A.UC_ARM_REG_PC) & ~1
    normal = not crashed and pc not in addrs and len(trace) <= max_steps
    return Run(trace, snapshot(uc), normal, reached)


def activated(g: Run, f: Run, fault_addr) -> bool:
    """Did the fault change anything right after the fault site: registers, flags,
    stored bytes, or the next instruction (a skipped branch or IT changes only that)?"""
    gi = next((n for n, (a, _, _) in enumerate(g.trace) if a == fault_addr), None)
    fi = next((n for n, (a, _, _) in enumerate(f.trace) if a == fault_addr), None)
    if gi is None or fi is None:
        return fi is not None and gi is None        # golden never ran it: state differs
    (_, gs, gw), (_, fs, fw) = g.trace[gi], f.trace[fi]
    gn = g.trace[gi + 1][0] if gi + 1 < len(g.trace) else None
    fn = f.trace[fi + 1][0] if fi + 1 < len(f.trace) else None
    return gs != fs or gw != fw or gn != fn


def compare(g: Run, f: Run, lifted, fault_addr) -> tuple[set[int], set[str]]:
    """Instructions whose behaviour differed, and registers that differ at exit."""
    writes = {L.insn.addr: L.reg_writes | (CALLW if L.kind == "call" else set()) for L in lifted}
    mnem = {L.insn.addr: L.insn.mnem for L in lifted}
    observed: set[int] = set()
    exit_diff: set[str] = set()

    def differs(a, gs, gw, fs, fw):
        names = [w for w in writes[a] if w in gs]
        return any(gs[w] != fs[w] for w in names) or gw != fw

    if g.normal and f.normal:
        def occurrences(run):
            occ = {}
            for n, (a, s, w) in enumerate(run.trace):
                nxt = run.trace[n + 1][0] if n + 1 < len(run.trace) else None
                occ.setdefault(a, []).append((s, w, nxt))
            return occ
        occ_g, occ_f = occurrences(g), occurrences(f)
        for a in occ_g.keys() | occ_f.keys():
            eg, ef = occ_g.get(a, []), occ_f.get(a, [])
            if len(eg) != len(ef):
                observed.add(a)                      # ran a different number of times
                continue
            # an IT makes no decision itself: each predicated instruction decides and
            # is observed through its own execution count
            decides = not mnem[a].startswith("it")
            for (gs, gw, gn), (fs, fw, fn) in zip(eg, ef):
                if differs(a, gs, gw, fs, fw) or (decides and gn != fn):
                    observed.add(a)
                    break
        exit_diff = {r for r in g.final if r != "pc" and g.final[r] != f.final[r]}
    else:
        start = next((n for n, (a, _, _) in enumerate(f.trace) if a == fault_addr), None)
        if start is not None:
            for n in range(start + 1, min(len(g.trace), len(f.trace))):
                ga, gs, gw = g.trace[n]
                fa, fs, fw = f.trace[n]
                if ga != fa:
                    prev = g.trace[n - 1][0]
                    observed.add(min(ga, fa) if mnem[prev].startswith("it") else prev)
                    break
                if differs(ga, gs, gw, fs, fw):
                    observed.add(ga)
    observed.discard(fault_addr)
    return observed, exit_diff


def _static(src, fault_addr, model, regs, noalias):
    insns = load_listing(src)
    lifted = lift(insns)
    cfg = CFG.build(lifted)
    k = next(i.idx for i in insns if i.addr == fault_addr)
    seed_regs = expand_regs(regs) if regs else ()
    res = run_slice(lifted, cfg, k, model, seed_regs, noalias)
    corrupt = ([n for n in res.seed_desc if not n.startswith("mem")] if model == "data"
               else list(seed_regs))
    corrupt_mem = model == "data" and any(n.startswith("mem") for n in res.seed_desc)
    return insns, lifted, k, res, corrupt, corrupt_mem


def _verdict(res, lifted, observed, exit_diff, trials, reached, act, valid) -> Result:
    static = {lifted[j].insn.addr for j in res.affected()}
    missed = observed - static
    missed_exit = exit_diff - set(res.exit_regs)
    if missed or missed_exit:
        verdict = "UNSOUND"
    elif valid == 0:
        verdict = "INCONCLUSIVE"
    else:
        verdict = "SOUND"
    return Result(verdict, static, observed, missed, missed_exit, trials, reached, act, valid)


def check_scenario(src, fault_addr, model="data", regs="", noalias=False, init_regs=None,
                   mem_words=None, flip=0x5A5A, max_steps=2000, stub_hex=None):
    """One concrete run pair from a chosen state. mem_words: {address: 32-bit value};
    stub_hex: Thumb code for the external callee at 0x08000800 (default eors r1, r0; bx lr)."""
    insns, lifted, k, res, corrupt, corrupt_mem = _static(src, fault_addr, model, regs, noalias)
    stub = bytes.fromhex(stub_hex) if stub_hex else DEFAULT_STUB
    init = {f"r{i}": 0 for i in range(13)}
    init.update(init_regs or {})
    init.setdefault("sp", RAM + RAM_SZ - 0x100)
    ram = bytearray(RAM_SZ)
    for a, v in (mem_words or {}).items():
        ram[a - RAM: a - RAM + 4] = (v & 0xFFFFFFFF).to_bytes(4, "little")
    g = run(insns, init, bytes(ram), None, model, (), 0, max_steps, stub=stub)
    f = run(insns, init, bytes(ram), k, model, corrupt, flip, max_steps, corrupt_mem, stub)
    act = f.reached and activated(g, f, fault_addr)
    observed, exit_diff = compare(g, f, lifted, fault_addr) if act else (set(), set())
    return _verdict(res, lifted, observed, exit_diff, 1, int(f.reached), int(act), int(act))


def check(src, fault_addr, model="data", regs="", noalias=False, trials=300, seed=1,
          max_steps=2000):
    """Many run pairs from random states."""
    insns, lifted, k, res, corrupt, corrupt_mem = _static(src, fault_addr, model, regs, noalias)
    rng = random.Random(seed)
    observed: set[int] = set()
    exit_diff: set[str] = set()
    reached = act = 0
    for _ in range(trials):
        if noalias:                               # disjoint buffers per base register
            init = {f"r{i}": RAM + i * 0x1000 + 4 * rng.randrange(256) for i in range(13)}
        else:
            init = {f"r{i}": RAM + 4 * rng.randrange(RAM_SZ // 4 - 64) for i in range(13)}
        for i in (2, 3, 5, 6, 7):                 # some small integers (counters, flags)
            if rng.random() < 0.5:
                init[f"r{i}"] = rng.randrange(8)
        init["sp"] = RAM + RAM_SZ - 0x100
        ram = bytes(rng.randrange(256) if rng.random() < 0.7 else 0 for _ in range(RAM_SZ))
        flip = rng.choice([1 << rng.randrange(32), rng.getrandbits(32) | 1])
        g = run(insns, init, ram, None, model, (), 0, max_steps)
        f = run(insns, init, ram, k, model, corrupt, flip, max_steps, corrupt_mem)
        if not f.reached:
            continue
        reached += 1
        if not activated(g, f, fault_addr):
            continue
        act += 1
        o, e = compare(g, f, lifted, fault_addr)
        observed |= o
        exit_diff |= e
    return _verdict(res, lifted, observed, exit_diff, trials, reached, act, act)


def main():
    ap = argparse.ArgumentParser(description="concrete soundness check for Stage 1")
    ap.add_argument("listing")
    ap.add_argument("--fault", type=lambda s: int(s, 16), required=True)
    ap.add_argument("--model", default="data", choices=["data", "skip", "regs"])
    ap.add_argument("--regs", default="")
    ap.add_argument("--noalias", action="store_true")
    ap.add_argument("--trials", type=int, default=300)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--max-steps", type=int, default=2000)
    a = ap.parse_args()
    r = check(open(a.listing).read(), a.fault, a.model, a.regs, a.noalias, a.trials, a.seed,
              a.max_steps)
    print(f"static affected : {sorted(map(hex, r.static))}")
    print(f"observed differ : {sorted(map(hex, r.observed))}")
    print(r.summary())
    print()
    if r.verdict == "UNSOUND":
        print(f"UNSOUND: observed but not static: {sorted(map(hex, r.missed))}"
              + (f"; differ at exit but not tainted: {sorted(r.missed_exit)}" if r.missed_exit else ""))
    else:
        print(r.verdict)
    sys.exit({"SOUND": 0, "UNSOUND": 1, "INCONCLUSIVE": 2}[r.verdict])


if __name__ == "__main__":
    main()
STAGE1_EOF

cat > examples/example1.s <<'STAGE1_EOF'
0x08000480: LDR   R0, [R4]
0x08000482: ADD.W R1, R0, #1
0x08000486: ADD.W R2, R0, #2
0x0800048A: ADD.W R3, R0, #3
0x0800048E: MOV.W R5, #10
0x08000492: ADD.W R6, R1, R2
STAGE1_EOF

cat > examples/poly_tomsg_O0.dis <<'STAGE1_EOF'

tomsg_O0.o:     file format elf32-littlearm


Disassembly of section .text:

00000000 <poly_tomsg>:
   0:	b480      	push	{r7}
   2:	b087      	sub	sp, #28
   4:	af00      	add	r7, sp, #0
   6:	6078      	str	r0, [r7, #4]
   8:	6039      	str	r1, [r7, #0]
   a:	2300      	movs	r3, #0
   c:	617b      	str	r3, [r7, #20]
   e:	e03e      	b.n	8e <poly_tomsg+0x8e>
  10:	697b      	ldr	r3, [r7, #20]
  12:	687a      	ldr	r2, [r7, #4]
  14:	4413      	add	r3, r2
  16:	2200      	movs	r2, #0
  18:	701a      	strb	r2, [r3, #0]
  1a:	2300      	movs	r3, #0
  1c:	613b      	str	r3, [r7, #16]
  1e:	e030      	b.n	82 <poly_tomsg+0x82>
  20:	697b      	ldr	r3, [r7, #20]
  22:	00da      	lsls	r2, r3, #3
  24:	693b      	ldr	r3, [r7, #16]
  26:	441a      	add	r2, r3
  28:	683b      	ldr	r3, [r7, #0]
  2a:	f933 3012 	ldrsh.w	r3, [r3, r2, lsl #1]
  2e:	60fb      	str	r3, [r7, #12]
  30:	68fb      	ldr	r3, [r7, #12]
  32:	005b      	lsls	r3, r3, #1
  34:	60fb      	str	r3, [r7, #12]
  36:	68fb      	ldr	r3, [r7, #12]
  38:	f203 6381 	addw	r3, r3, #1665	@ 0x681
  3c:	60fb      	str	r3, [r7, #12]
  3e:	68fa      	ldr	r2, [r7, #12]
  40:	4613      	mov	r3, r2
  42:	019b      	lsls	r3, r3, #6
  44:	1a9b      	subs	r3, r3, r2
  46:	021b      	lsls	r3, r3, #8
  48:	1a9b      	subs	r3, r3, r2
  4a:	009a      	lsls	r2, r3, #2
  4c:	4413      	add	r3, r2
  4e:	60fb      	str	r3, [r7, #12]
  50:	68fb      	ldr	r3, [r7, #12]
  52:	0f1b      	lsrs	r3, r3, #28
  54:	60fb      	str	r3, [r7, #12]
  56:	68fb      	ldr	r3, [r7, #12]
  58:	f003 0301 	and.w	r3, r3, #1
  5c:	60fb      	str	r3, [r7, #12]
  5e:	697b      	ldr	r3, [r7, #20]
  60:	687a      	ldr	r2, [r7, #4]
  62:	4413      	add	r3, r2
  64:	7819      	ldrb	r1, [r3, #0]
  66:	68fa      	ldr	r2, [r7, #12]
  68:	693b      	ldr	r3, [r7, #16]
  6a:	fa02 f303 	lsl.w	r3, r2, r3
  6e:	b2da      	uxtb	r2, r3
  70:	697b      	ldr	r3, [r7, #20]
  72:	6878      	ldr	r0, [r7, #4]
  74:	4403      	add	r3, r0
  76:	430a      	orrs	r2, r1
  78:	b2d2      	uxtb	r2, r2
  7a:	701a      	strb	r2, [r3, #0]
  7c:	693b      	ldr	r3, [r7, #16]
  7e:	3301      	adds	r3, #1
  80:	613b      	str	r3, [r7, #16]
  82:	693b      	ldr	r3, [r7, #16]
  84:	2b07      	cmp	r3, #7
  86:	ddcb      	ble.n	20 <poly_tomsg+0x20>
  88:	697b      	ldr	r3, [r7, #20]
  8a:	3301      	adds	r3, #1
  8c:	617b      	str	r3, [r7, #20]
  8e:	697b      	ldr	r3, [r7, #20]
  90:	2b1f      	cmp	r3, #31
  92:	ddbd      	ble.n	10 <poly_tomsg+0x10>
  94:	bf00      	nop
  96:	bf00      	nop
  98:	371c      	adds	r7, #28
  9a:	46bd      	mov	sp, r7
  9c:	f85d 7b04 	ldr.w	r7, [sp], #4
  a0:	4770      	bx	lr
STAGE1_EOF

cat > examples/poly_tomsg_O3.dis <<'STAGE1_EOF'

tomsg_O3.o:     file format elf32-littlearm


Disassembly of section .text:

00000000 <poly_tomsg>:
   0:	b510      	push	{r4, lr}
   2:	1e42      	subs	r2, r0, #1
   4:	f501 7c00 	add.w	ip, r1, #512	@ 0x200
   8:	2000      	movs	r0, #0
   a:	f802 0f01 	strb.w	r0, [r2, #1]!
   e:	f9b1 3000 	ldrsh.w	r3, [r1]
  12:	005b      	lsls	r3, r3, #1
  14:	f203 6381 	addw	r3, r3, #1665	@ 0x681
  18:	ebc3 1483 	rsb	r4, r3, r3, lsl #6
  1c:	ebc3 2304 	rsb	r3, r3, r4, lsl #8
  20:	eb03 0383 	add.w	r3, r3, r3, lsl #2
  24:	f3c3 7300 	ubfx	r3, r3, #28, #1
  28:	7013      	strb	r3, [r2, #0]
  2a:	f9b1 e002 	ldrsh.w	lr, [r1, #2]
  2e:	ea4f 0e4e 	mov.w	lr, lr, lsl #1
  32:	f20e 6e81 	addw	lr, lr, #1665	@ 0x681
  36:	ebce 148e 	rsb	r4, lr, lr, lsl #6
  3a:	ebce 2e04 	rsb	lr, lr, r4, lsl #8
  3e:	eb0e 0e8e 	add.w	lr, lr, lr, lsl #2
  42:	ea4f 6ede 	mov.w	lr, lr, lsr #27
  46:	f00e 0e02 	and.w	lr, lr, #2
  4a:	ea43 030e 	orr.w	r3, r3, lr
  4e:	7013      	strb	r3, [r2, #0]
  50:	f9b1 e004 	ldrsh.w	lr, [r1, #4]
  54:	ea4f 0e4e 	mov.w	lr, lr, lsl #1
  58:	f20e 6e81 	addw	lr, lr, #1665	@ 0x681
  5c:	ebce 148e 	rsb	r4, lr, lr, lsl #6
  60:	ebce 2e04 	rsb	lr, lr, r4, lsl #8
  64:	eb0e 0e8e 	add.w	lr, lr, lr, lsl #2
  68:	ea4f 6e9e 	mov.w	lr, lr, lsr #26
  6c:	f00e 0e04 	and.w	lr, lr, #4
  70:	ea43 030e 	orr.w	r3, r3, lr
  74:	7013      	strb	r3, [r2, #0]
  76:	f9b1 e006 	ldrsh.w	lr, [r1, #6]
  7a:	ea4f 0e4e 	mov.w	lr, lr, lsl #1
  7e:	f20e 6e81 	addw	lr, lr, #1665	@ 0x681
  82:	ebce 148e 	rsb	r4, lr, lr, lsl #6
  86:	ebce 2e04 	rsb	lr, lr, r4, lsl #8
  8a:	eb0e 0e8e 	add.w	lr, lr, lr, lsl #2
  8e:	ea4f 6e5e 	mov.w	lr, lr, lsr #25
  92:	f00e 0e08 	and.w	lr, lr, #8
  96:	ea43 030e 	orr.w	r3, r3, lr
  9a:	7013      	strb	r3, [r2, #0]
  9c:	f9b1 e008 	ldrsh.w	lr, [r1, #8]
  a0:	ea4f 0e4e 	mov.w	lr, lr, lsl #1
  a4:	f20e 6e81 	addw	lr, lr, #1665	@ 0x681
  a8:	ebce 148e 	rsb	r4, lr, lr, lsl #6
  ac:	ebce 2e04 	rsb	lr, lr, r4, lsl #8
  b0:	eb0e 0e8e 	add.w	lr, lr, lr, lsl #2
  b4:	ea4f 6e1e 	mov.w	lr, lr, lsr #24
  b8:	f00e 0e10 	and.w	lr, lr, #16
  bc:	ea43 030e 	orr.w	r3, r3, lr
  c0:	7013      	strb	r3, [r2, #0]
  c2:	f9b1 e00a 	ldrsh.w	lr, [r1, #10]
  c6:	ea4f 0e4e 	mov.w	lr, lr, lsl #1
  ca:	f20e 6e81 	addw	lr, lr, #1665	@ 0x681
  ce:	ebce 148e 	rsb	r4, lr, lr, lsl #6
  d2:	ebce 2e04 	rsb	lr, lr, r4, lsl #8
  d6:	eb0e 0e8e 	add.w	lr, lr, lr, lsl #2
  da:	ea4f 5ede 	mov.w	lr, lr, lsr #23
  de:	f00e 0e20 	and.w	lr, lr, #32
  e2:	3110      	adds	r1, #16
  e4:	ea43 030e 	orr.w	r3, r3, lr
  e8:	7013      	strb	r3, [r2, #0]
  ea:	f931 ec04 	ldrsh.w	lr, [r1, #-4]
  ee:	ea4f 0e4e 	mov.w	lr, lr, lsl #1
  f2:	f20e 6e81 	addw	lr, lr, #1665	@ 0x681
  f6:	ebce 148e 	rsb	r4, lr, lr, lsl #6
  fa:	ebce 2e04 	rsb	lr, lr, r4, lsl #8
  fe:	eb0e 0e8e 	add.w	lr, lr, lr, lsl #2
 102:	ea4f 5e9e 	mov.w	lr, lr, lsr #22
 106:	f00e 0e40 	and.w	lr, lr, #64	@ 0x40
 10a:	ea43 030e 	orr.w	r3, r3, lr
 10e:	7013      	strb	r3, [r2, #0]
 110:	f931 ec02 	ldrsh.w	lr, [r1, #-2]
 114:	ea4f 0e4e 	mov.w	lr, lr, lsl #1
 118:	f20e 6e81 	addw	lr, lr, #1665	@ 0x681
 11c:	ebce 148e 	rsb	r4, lr, lr, lsl #6
 120:	ebce 2e04 	rsb	lr, lr, r4, lsl #8
 124:	eb0e 0e8e 	add.w	lr, lr, lr, lsl #2
 128:	ea4f 7e1e 	mov.w	lr, lr, lsr #28
 12c:	ea43 13ce 	orr.w	r3, r3, lr, lsl #7
 130:	458c      	cmp	ip, r1
 132:	7013      	strb	r3, [r2, #0]
 134:	f47f af69 	bne.w	a <poly_tomsg+0xa>
 138:	bd10      	pop	{r4, pc}
 13a:	bf00      	nop
STAGE1_EOF

cat > examples/review3/m1_absjoin.s <<'STAGE1_EOF'
ldr   r0, [r1]
cmp   r2, #0
beq.n absolute
mov   r3, r4
b.n   join
absolute:
mov.w r3, #0x20000000
join:
str   r0, [r3]
ldr   r6, [r5]
add.w r7, r6, #1
STAGE1_EOF

cat > examples/review3/m2_bxloaded.s <<'STAGE1_EOF'
ldr   r0, [r4]
ldr   r3, [r5]
bx    r3
target:
add.w r1, r0, #1
add.w r2, r1, #1
STAGE1_EOF

cat > examples/review3/m3_twotargets.s <<'STAGE1_EOF'
ldr   r0, [r4]
cmp   r5, #0
beq.n select_b
adr.w r3, target_a
b.n   dispatch
select_b:
adr.w r3, target_b
dispatch:
orr.w r3, r3, #1
bx    r3
target_a:
add.w r1, r0, #1
b.n   done
target_b:
add.w r2, r0, #2
done:
nop
STAGE1_EOF

cat > examples/review3/m4_internalcall.s <<'STAGE1_EOF'
ldr   r0, [r4]
bl    helper
b.n   done
helper:
add.w r1, r0, #1
add.w r2, r1, #1
bx    lr
done:
nop
STAGE1_EOF

cat > examples/review3/m5_flagsem.s <<'STAGE1_EOF'
adds   r0, r1, #1
add.w  r2, r0, #1
lsls   r3, r2, #6
ands.w r4, r3, #1
adc.w  r5, r4, r6
STAGE1_EOF

cat > examples/review3/m6_convsafety.s <<'STAGE1_EOF'
ldr    r0, [r4]
cmp    r5, #0
add.w  r1, r0, #1
lsls.w r2, r6, r7
bcs.n  target
mov.w  r3, #1
target:
nop
STAGE1_EOF

cat > examples/review3/m7_beqobserved.s <<'STAGE1_EOF'
ldr   r0, [r4]
cmp   r0, #0
beq.n done
mov.w r1, #1
done:
nop
STAGE1_EOF

cat > examples/review3/m8_unreach.s <<'STAGE1_EOF'
b.n done
ldr r0, [r4]
done:
nop
STAGE1_EOF

chmod +x stage1_cli.py
echo "Stage 1 written to $(pwd): stage1/ stage1_cli.py tests/ tools/ examples/ requirements.txt"