#!/usr/bin/env bash
# Stage 1 (forward slice of a faulted Thumb-2 instruction) -- writes every file into the
# current directory:  stage1/ (one module per step), stage1_cli.py, tests/, tools/, examples/
#
#   bash make_stage1.sh
#   python3 -m pip install -r requirements.txt      # pypcode (+ unicorn, optional)
#   python3 tests/test_stage1.py                      # 71 static regression checks
#   python3 tests/test_concrete.py                    # 94 concrete checks (needs unicorn)
#   python3 stage1_cli.py examples/example1.s --fault 0x08000480
#   python3 stage1_cli.py examples/review7/a_obs.s --fault 0x08000000
#   python3 stage1_cli.py examples/review5/d_region.s --fault 0x08000002 --scope region --region 0x08000002:0x08000004
#   python3 tools/validate_concrete.py examples/review4/h_exception.s --fault 0x08000000 --trials 100
#   python3 tools/validate_concrete.py examples/review6/f_call_data.s --fault 0x08000000 --init r0=5,r1=3 --flip 1
set -euo pipefail
mkdir -p stage1 tests tools examples/review3 examples/review4 examples/review5 examples/review6 examples/review7 examples/review8 examples/review9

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
    (checked against Unicorn in tests/test_concrete.py). Shifted operands of other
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
  * RETURN with any other unknown target -> after any call that may go into the
    snippet (bl helper, or blx r3 with a possibly internal target), or EXIT
  * BRANCHIND (bx r3, mov pc, ldr pc) with an unknown target -> any instruction
    of the snippet, or EXIT
  * a target the fault may corrupt (bx r3 after a corrupted adr, a faulted bx) ->
    additionally any instruction of the snippet, or EXIT: these are fault-induced
    edges, so code that only the faulty run can reach is analysed as well
Calls whose target is inside the snippet (bl helper) are edges into the callee
(and to the next instruction if the call is conditional, bleq inside an IT);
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
    mixed_calls: frozenset = frozenset()        # indirect calls that may go inside or outside
    warnings: list[str] = field(default_factory=list)

    # ------------------------------------------------------------------ build
    @classmethod
    def build(cls, lifted: list[Lifted],
              resolved: dict[int, tuple[frozenset, bool, bool, bool]] | None = None,
              entry_addrs: tuple[int, ...] = ()) -> "CFG":
        """resolved: {insn idx: (constant targets, unknown?, returns-to-caller?,
        corrupted?)} for indirect jumps and indirect calls, as found by the dataflow."""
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
                t, unknown, _, corrupt = resolved[k]
                if t and not unknown and not corrupt and all(x in idx_of for x in t):
                    internal.add(k)
        g.internal_calls = frozenset(lifted[k].insn.addr for k in internal)
        # blx r3 with an unknown, corrupted, or partly internal target: the callee may
        # be code of the snippet (no AAPCS clobber) or outside it (clobber)
        g.mixed_calls = frozenset(
            lifted[k].insn.addr for k, (t, unknown, _, corrupt) in resolved.items()
            if lifted[k].kind == "callind" and k not in internal
            and (unknown or corrupt or any(x in idx_of for x in t)))
        # where a callee of the snippet can return to: after every call that may go
        # into the snippet (bl helper, and blx r3 whose target may be inside)
        mixed = {k for k, L in enumerate(lifted) if L.insn.addr in g.mixed_calls}
        return_sites = sorted({lifted[k].insn.end for k in internal | mixed
                               if lifted[k].insn.end in idx_of})

        def succs_of0(k):
            L = lifted[k]
            fall = [L.insn.end] if L.conditional else []
            if L.kind == "call":
                return list(dict.fromkeys([L.targets[0]] + fall)) if k in internal else L.succs
            if L.kind == "callind":
                if k not in resolved:
                    return L.succs
                t, unknown, _, corrupt = resolved[k]
                inside = sorted(x for x in t if x in idx_of)
                external = unknown or corrupt or len(inside) < len(t)
                return list(dict.fromkeys(inside + ([L.insn.end] if external else [])
                                          + (all_addrs if unknown or corrupt else []) + fall))
            if L.indirect and k in resolved:
                t, unknown, caller, corrupt = resolved[k]
                out = sorted(x for x in t if x in idx_of)
                if caller or len(out) < len(t):
                    out.append(None)
                if unknown:
                    out += (return_sites if L.kind == "return" else all_addrs) + [None]
                if corrupt:
                    out += all_addrs + [None]
                return list(dict.fromkeys(out + fall))
            return L.succs

        def succs_of(k):
            out = succs_of0(k)
            # a fault that corrupts pc at any instruction (--model regs --regs pc)
            if k in resolved and resolved[k][3] and not (lifted[k].indirect
                                                         or lifted[k].kind == "callind"):
                out = list(dict.fromkeys(out + all_addrs + [None]))
            return out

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
  * an indirect transfer whose target the fault may corrupt (bx r3 after a
    corrupted adr, a data fault on bx/pop {pc} itself) may continue at any
    instruction: the CFG gets edges to every instruction and to EXIT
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
from .step4_domain import AV, EMPTY, Effect, Env, State, _span, exec_insn, fmt_loc, reg_vn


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
    fault_reachable: bool = True                     # False: nothing can be affected
    exit_locs: list = field(default_factory=list)    # tainted memory at exit (Loc)
    before: dict = field(default_factory=dict)       # abstract state in front of each insn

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
    # edge from a call into the snippet to its callee: lr holds the return address
    # there (needed for bleq inside an IT, whose lr write is otherwise a may-write).
    # Its golden value is set; its taint is cleared (the call wrote a constant) unless
    # the call is the faulted instruction, whose corrupted lr must reach the callee.
    call_edge = {}
    for k, L in enumerate(lifted):
        if L.kind == "call" and L.insn.addr in env.internal_calls and L.targets:
            tk = next((j for j, M in enumerate(lifted) if M.insn.addr == L.targets[0]), None)
            if tk is not None:
                call_edge[(cfg.block_of[k], cfg.block_of[tk])] = (L.insn.end | 1, k != fault_idx)
    lr = reg_vn("lr")
    idx_of = {L.insn.addr: j for j, L in enumerate(lifted)}
    fall_of = {b: cfg.block_of[idx_of[lifted[blk[-1]].insn.end]] for b, blk in enumerate(cfg.blocks)
               if lifted[blk[-1]].insn.end in idx_of}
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
    before: dict[int, State] = {}      # state in front of each instruction (last visit)
    exit_state: State | None = None
    visits = 0
    while heap:
        _, b = heappop(heap)
        queued.discard(b)
        visits += 1
        if visits > max_visits:
            raise RuntimeError(f"fixpoint did not converge after {max_visits} block visits")
        st = in_state[b].copy()
        pre = None                 # state before a blx whose callee may be in the snippet
        for k in cfg.blocks[b]:
            if (k == cfg.blocks[b][-1] and k != fault_idx
                    and lifted[k].insn.addr in env.mixed_calls):
                pre = st.copy()
            seed = model if k == fault_idx else None
            before[k] = st.copy()
            eff = exec_insn(lifted[k], st, env, seed, seed_regs, force=k in forced)
            for name in post_taint.get(k, ()):
                st.rt.update(range(*_span(name)))
            effects.setdefault(k, Effect()).merge(eff)
        for s in succ[b]:
            if s == EXIT:
                exit_state = st.copy() if exit_state is None else exit_state.join(st)
                continue
            out = st
            if pre is not None and s != fall_of.get(b):
                # into a possible internal callee: the callee starts from the state
                # before the call (no AAPCS clobber), with lr = return address
                L = lifted[cfg.blocks[b][-1]]
                out = pre.copy()
                out.set_val(lr, AV(EMPTY, L.insn.end | 1))
                out.rt.difference_update(range(*_span("lr")))
            elif (b, s) in call_edge:
                ret, clean = call_edge[(b, s)]
                out = st.copy()
                out.set_val(lr, AV(EMPTY, ret))
                if clean:
                    out.rt.difference_update(range(*_span("lr")))
            new = out.copy() if s not in in_state else in_state[s].join(out)
            if s not in in_state or new != in_state[s]:
                in_state[s] = new
                if s not in queued:
                    heappush(heap, (prio[s], s))
                    queued.add(s)
    return effects, exit_state, before


def run_slice(lifted: list[Lifted], cfg: CFG, fault_idx: int, model: str = "data",
              seed_regs: tuple[str, ...] = (), noalias: bool = False,
              max_visits: int = 200000, entry_addrs: tuple[int, ...] = ()) -> SliceResult:
    if model not in ("data", "skip", "regs"):
        raise ValueError("model must be data, skip or regs")
    if model == "regs" and not seed_regs:
        raise ValueError("model 'regs' needs a register list")
    idx_of = {L.insn.addr: k for k, L in enumerate(lifted)}
    Lf = lifted[fault_idx]
    resolved: dict[int, tuple[frozenset, bool, bool, bool]] = {}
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
        env = Env(cyclic_addrs, noalias, cfg.internal_calls, cfg.mixed_calls)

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
            effects, exit_state, before = _fixpoint(lifted, cfg, succ, env, fault_idx, model,
                                            seed_regs, forced, post_taint, max_visits)
            decisions = {k for k, e in effects.items() if e.decision_tainted}
            # start from the previous round: regions only grow, so this terminates
            new_forced: dict[int, set[int]] = {k: set(v) for k, v in forced.items()}
            for d in sorted(decisions):
                b = cfg.block_of[d]
                if cfg.blocks[b][-1] != d:
                    continue
                extra = list(skip_extra) if (d == fault_idx and skip_extra) else []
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
            if e.ind_corrupt or ((lifted[k].indirect or lifted[k].kind == "callind") and (
                    e.ind_targets or e.ind_unknown or e.ind_caller)):
                old_t, old_u, old_c, old_x = new_resolved.get(k, (frozenset(), False, False, False))
                new_resolved[k] = (old_t | frozenset(e.ind_targets), old_u or e.ind_unknown,
                                   old_c or e.ind_caller, old_x or e.ind_corrupt)
        if new_resolved == resolved:
            break
        resolved = new_resolved
        cfg = CFG.build(lifted, resolved, entry_addrs)

    warnings = list(cfg.warnings)
    probe = State()                              # what the seed corrupts, for the report
    exec_insn(Lf, probe, env, model, seed_regs)
    seed_desc = probe.tainted_names() + sorted(fmt_loc(m) for m in probe.mem)
    fault_reachable = cfg.block_of[fault_idx] in cfg.reachable(succ)
    if not fault_reachable:
        warnings.append("the faulted instruction is not reachable from an entry point "
                        "(first instruction, function symbols, --entry): nothing is affected")
    elif cfg.block_of[fault_idx] in cyclic:
        warnings.append("faulted instruction is inside a loop"
                        + (" (or can run again after a corrupted jump)"
                           if any(v[3] for v in resolved.values()) else "")
                        + ": the fault is assumed possible in any iteration")
    for k, (targets, unknown, _caller, corrupt) in sorted(resolved.items()):
        a = lifted[k].insn.addr
        if corrupt:
            what = (f"indirect transfer at {a:#x}: the fault may corrupt its target"
                    if lifted[k].indirect or lifted[k].kind == "callind"
                    else f"the fault corrupts pc at {a:#x}")
            warnings.append(what + ", so the faulty run may continue at any instruction of "
                            "the snippet or leave it"
                            + (" (golden target " + ", ".join(f"{t:#x}" for t in sorted(targets))
                               + ")" if targets else ""))
        elif targets:
            warnings.append(f"indirect transfer at {a:#x} resolved to "
                            + ", ".join(f"{t:#x}" for t in sorted(targets))
                            + (" (and unknown targets)" if unknown else ""))
        elif unknown:
            where = ("after any call that may go into the snippet" if lifted[k].kind == "return"
                     else "to any instruction of the snippet")
            warnings.append(f"indirect transfer at {a:#x} has an unknown target: assumed "
                            f"to go {where} or leave the snippet")
    if any(L.sleigh_cy_suspect for L in lifted):
        warnings.append("SLEIGH omits the C update of some flag-setting instructions with a "
                        "shifted register or rotated immediate (Ghidra issue #6568); the "
                        "missing CY = shifter-carry write was added. Marked '*' below.")
    if any(L.sleigh_lsr32_fixed for L in lifted):
        warnings.append("SLEIGH decodes MOV(S).W Rd, Rm, LSR #32 with a shift amount of 0; "
                        "the amount was corrected to 32. Marked '*' below.")

    exit_regs = exit_state.tainted_names() if exit_state else []
    exit_mem = sorted(fmt_loc(m) for m in exit_state.mem) if exit_state else []
    return SliceResult(lifted, cfg, fault_idx, model, seed_regs, noalias, effects, forced,
                       decisions, seed_desc, exit_regs, exit_mem, rounds, warnings, cyclic, env,
                       fault_reachable, sorted(exit_state.mem, key=fmt_loc) if exit_state else [],
                       before)
STAGE1_EOF

cat > stage1/step6_report.py <<'STAGE1_EOF'
"""Step 6 - classify, print, and export.

S1 = affected instructions that are arithmetic / data-processing (the fault site
first, if it is one and can run). For each one this step records what Stage 2 needs:
    op          base operation ('add', 'sub', 'and', ...)
    flags now   flags the instruction already writes (from P-code)
    s-form      s_form_info(): decided from the operands with the ARMv7-M encoding rules
                'already'                sets flags now (adds, cmp, tst, ...): a free monitor
                'potentially_available'  a flag-setting form with the same operands exists:
                                         its exact text, size, and must/may flag writes are
                                         given (addw r1, r0, #128 -> adds.w r1, r0, #128;
                                         mov r1, r0 -> movs r1, r0 writes NZ only)
                'unavailable'            none exists, with the reason (addw #1665: not a
                                         modified immediate; mla, ubfx: no S form; MULS only
                                         as 16-bit with low registers outside IT; sp/pc rules)
                'operand_dependent'      operands not recognised: left to Stage 2
    IT-cond     executes under an IT condition (16-bit forms do not set flags there)
    convert     conversion check: SAFE / UNSAFE (the new flag writes reach a reader of the
                original program; reasons list the reader and any may-writers on the way)
"""
from __future__ import annotations

import json
import re

from .step1_listing import ListingError, load_listing
from .step2_lift import FLAG_REGS, lift
from .step3_cfg import EXIT
from .step4_domain import _REGMAP, Env, _span, exec_insn, flag_semantics, reg_vn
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


# ------------------------------------------------------------------ flag-setting form (s-form)

_REGNUM = {f"r{i}": i for i in range(16)}
_REGNUM.update(sb=9, sl=10, fp=11, ip=12, sp=13, lr=14, pc=15)
_SHIFT_RE = re.compile(r"^(lsl|lsr|asr|ror)\s+#(\d+)$|^rrx$")
_ARITH = {"add", "sub", "adc", "sbc", "rsb", "neg", "addw", "subw"}
_LOGIC = {"and", "orr", "eor", "bic", "orn"}
_SHIFTS = {"lsl", "lsr", "asr", "ror"}


def modified_imm(v: int) -> tuple[bool, bool]:
    """Thumb-2 modified immediate (ThumbExpandImm): (encodable, writes C).
    0x000000XY, 0x00XY00XY, 0xXY00XY00, 0xXYXYXYXY keep C; an 8-bit value 1bcdefgh
    rotated into bits [k+7:k] (k = 1..24) sets C to bit 31 of the constant."""
    v &= 0xFFFFFFFF
    if v <= 0xFF:
        return True, False
    b0, b1 = v & 0xFF, (v >> 8) & 0xFF
    if (b0 and v == b0 * 0x00010001) or (b1 and v == b1 * 0x01000100) or (b0 and v == b0 * 0x01010101):
        return True, False
    for k in range(1, 25):
        if (v >> k) << k == v and v >> k <= 0xFF and (v >> (k + 7)) & 1:
            return True, True
    return False, False


def _parse_ops(ops: str):
    """'r1, r2, r0, lsl #1' -> (regs [1, 2, 0], imm None, shift 'lsl #1'); None if the
    operands are not a plain data-processing operand list."""
    regs, imm, shift = [], None, None
    for tok in (t.strip().lower() for t in ops.split(",")):
        if tok in _REGNUM and imm is None and shift is None:
            regs.append(_REGNUM[tok])
        elif tok.startswith("#") and imm is None and shift is None:
            try:
                imm = int(tok[1:], 0) & 0xFFFFFFFF
            except ValueError:
                return None
        elif _SHIFT_RE.match(tok) and shift is None and imm is None:
            shift = tok
        else:
            return None
    return regs, imm, shift


def _rn(r: int) -> str:
    return {13: "sp", 14: "lr", 15: "pc"}.get(r, f"r{r}")


def s_form_info(L) -> dict:
    """Can this instruction be replaced by its flag-setting form, and what would that
    form write? Decided from the encoding rules of ARMv7-M (Thumb-2), checked against
    GNU as and the lifted s-form in tests/test_stage1.py.

    class  'already'               sets flags now (adds, cmp, tst, ...): a free monitor
           'potentially_available' a flag-setting form with the same operands exists
           'unavailable'           none exists (mla, ubfx, addw #1665, an sp/pc operand
                                   the S form does not allow, ...); 'note' says why
           'operand_dependent'     operands not recognised: left to Stage 2
    name, text  mnemonic and full instruction of the s-form (with the IT condition)
    size   encoding size of the s-form; the same size as the original whenever possible
    must / may  flags the s-form writes always / only sometimes (C of LSLS Rd, Rm, Rs
           with a zero shift amount; every flag under an IT condition)
    """
    ins = L.insn
    cls = classify_mnemonic(ins.mnem)
    out = {"class": "unavailable", "name": None, "text": None, "size": None,
           "must": [], "may": [], "note": ""}
    if not cls["arith"]:
        out["note"] = "not a data-processing instruction"
        return out
    if cls["group"] == "compare" or L.flags_written or cls["s_suffix"]:
        out["class"] = "already"
        return out
    op = cls["op"]
    if cls["group"] == "no_s" and op not in ("addw", "subw", "movw"):
        out["note"] = f"{op} has no flag-setting form"
        return out
    parsed = _parse_ops(ins.ops)
    if parsed is None:
        out["class"], out["note"] = "operand_dependent", f"operands '{ins.ops}' not recognised"
        return out
    regs, imm, shift = parsed
    in_it, cond, size = L.conditional, cls["cond"], len(ins.raw)

    def no(why: str) -> dict:
        out["note"] = why
        return out

    if 15 in regs:
        return no("uses pc")
    low = all(r < 8 for r in regs)
    small = None                       # operands of a 16-bit flag-setting form, if one exists
    c_must, c_may = False, False
    nzcv = False
    if op in ("mov", "mvn", "movw"):
        if len(regs) == 2 and imm is None:                     # mov Rd, Rm{, shift}
            rd, rm = regs
            if 13 in regs:
                return no("the flag-setting form does not allow sp")
            ops3 = [_rn(rd), _rn(rm)] + ([shift] if shift else [])
            c_must = shift is not None
            if low and not in_it and shift is None:
                small = ops3
            if op == "mov" and shift:          # objdump prints lsl.w as mov.w Rd, Rm, lsl #n
                op = shift.split()[0]
                ops3 = [_rn(rd), _rn(rm)] + ([shift.split()[1]] if op != "rrx" else [])
        elif len(regs) == 1 and imm is not None:               # mov Rd, #imm
            rd = regs[0]
            if rd == 13:
                return no("the flag-setting form does not allow sp")
            ok, c = modified_imm(imm)
            if not ok:
                return no(f"#{imm} is not a Thumb-2 modified immediate")
            c_must = c
            ops3 = [_rn(rd), f"#{imm}"]
            if op == "mov" and rd < 8 and imm <= 0xFF and not in_it:
                small = ops3
        else:
            return no(f"operands '{ins.ops}' not recognised")
        base = "mov" if op == "movw" else op
    elif op in _SHIFTS or op == "rrx":
        if 13 in regs:
            return no("the flag-setting form does not allow sp")
        if op == "rrx":
            if len(regs) != 2:
                return no(f"operands '{ins.ops}' not recognised")
            rd, rm = regs
            ops3, c_must, base = [_rn(rd), _rn(rm)], True, "rrx"
        else:
            base = op
            if imm is not None:                                # lsl Rd, Rm, #n / lsl Rdn, #n
                rd, rm = (regs * 2)[:2] if len(regs) == 1 else regs
                ops3, c_must = [_rn(rd), _rn(rm), f"#{imm}"], True
                if low and not in_it and op != "ror":
                    small = ops3
            else:                                              # lsl Rd, Rn, Rm / lsl Rdn, Rm
                rd, rn, rm = ([regs[0]] + regs) if len(regs) == 2 else regs
                ops3, c_may = [_rn(rd), _rn(rn), _rn(rm)], True
                if low and not in_it and rd == rn:
                    small = [_rn(rd), _rn(rm)]
    elif op == "mul":
        rd, rn, rm = ([regs[0]] + regs) if len(regs) == 2 else regs
        if not (all(r < 8 for r in (rd, rn, rm)) and not in_it and rd in (rn, rm)):
            return no("MULS exists only as a 16-bit encoding: low registers, Rd equal to "
                      "an operand, outside an IT block")
        other = rn if rd == rm else rm
        out.update({"class": "potentially_available", "name": "muls",
                    "text": f"muls {_rn(rd)}, {_rn(other)}, {_rn(rd)}", "size": 2,
                    "must": ["NG", "ZR"], "may": []})
        return out
    elif op in _ARITH or op in _LOGIC:
        base = {"addw": "add", "subw": "sub"}.get(op, op)
        nzcv = op in _ARITH
        if op == "neg":                                        # neg Rd, Rm = rsb Rd, Rm, #0
            base, imm = "rsb", 0
        if len(regs) == 1 and imm is not None:
            regs = regs * 2                                    # add Rdn, #imm
        elif len(regs) == 2 and imm is None:
            if base in ("add", "and", "orr", "eor") and regs[1] == 13:
                regs = [regs[0], 13, regs[0]]                  # add Rdm, sp (commutative)
            else:
                regs = [regs[0]] + regs                        # add Rdn, Rm
        if len(regs) == 2 and imm is not None:
            rd, rn = regs
            if base in ("add", "sub") and rn == 13:
                pass                                           # adds.w Rd, sp, #const
            elif 13 in regs:
                return no("the flag-setting form does not allow sp here")
            ok, c = modified_imm(imm)
            if not ok:
                return no(f"#{imm} is not a Thumb-2 modified immediate")
            c_must = c and not nzcv
            ops3 = [_rn(rd), _rn(rn), f"#{imm}"]
            if base == "rsb" and imm == 0 and low and not in_it:
                small = ops3
        elif len(regs) == 3 and imm is None:
            rd, rn, rm = regs
            if rm == 13:
                return no("the flag-setting form does not allow sp as the second operand")
            if base in ("add", "sub") and rn == 13:
                if rd == 13 and shift and not re.match(r"lsl #[0-3]$", shift):
                    return no("adds sp, sp, Rm allows only lsl #0-3")
            elif 13 in (rd, rn):
                return no("the flag-setting form does not allow sp here")
            c_must = shift is not None and not nzcv
            ops3 = [_rn(rd), _rn(rn), _rn(rm)] + ([shift] if shift else [])
            if low and not in_it and shift is None:
                if base in ("add", "sub"):
                    small = ops3
                elif base in ("adc", "sbc", "and", "orr", "eor", "bic") and rd == rn:
                    small = [_rn(rd), _rn(rm)]
        else:
            return no(f"operands '{ins.ops}' not recognised")
    else:
        return no(f"{op} has no flag-setting form")

    if small is not None and size == 2:
        name, text_ops, ssize = f"{base}s", small, 2
    else:
        name, text_ops, ssize = f"{base}s.w", ops3, 4
    mnem = f"{base}s{cond}" + (".w" if ssize == 4 else "")
    must = ["NG", "ZR"] + (["CY", "OV"] if nzcv else ["CY"] if c_must else [])
    may = ["CY"] if c_may else []
    if base in ("adc", "sbc"):                    # new C depends on the carry in
        must, may = ["NG", "ZR", "OV"], ["CY"]
    if in_it:                                                  # condition false: unchanged
        must, may = [], [f for f in FLAG_REGS if f in must + may]
    out.update({"class": "potentially_available", "name": name,
                "text": f"{mnem} {', '.join(text_ops)}", "size": ssize,
                "must": must, "may": may})
    return out


def s_form(cls: dict, flags_now: list[str], ops: str = "") -> str:
    """Coarse class from the mnemonic alone (kept for callers without the lifted
    instruction); s_form_info() decides from the operands."""
    if cls["group"] == "compare" or flags_now or cls["s_suffix"]:
        return "already"
    if cls["group"] == "with_s" or cls["op"] in ("addw", "subw", "movw"):
        return "potentially_available"
    return "unavailable"


def s1(res: SliceResult) -> list[int]:
    """S1 by propagation: arithmetic instructions whose original outputs may differ
    (the affected ones), the fault site first if it is one and can run."""
    out = [k for k in res.affected() if classify_mnemonic(res.lifted[k].insn.mnem)["arith"]]
    if res.fault_reachable and classify_mnemonic(res.lifted[res.fault_idx].insn.mnem)["arith"]:
        out = [res.fault_idx] + out
    return out


def _lift_s_forms(res: SliceResult, ks: list[int], tool_dir=None) -> dict:
    """Lift the flag-setting forms of instructions ks (assembled with GNU as, each
    after its IT when it is predicated). {} if the assembler is not available."""
    lines, order = [], []
    for k in ks:
        L = res.lifted[k]
        info = s_form_info(L)
        if L.conditional:
            lines.append(f"it {classify_mnemonic(L.insn.mnem)['cond']}")
        lines.append(info["text"])
        order.append(k)
    if not lines:
        return {}
    try:
        insns = load_listing("\n".join(lines) + "\n", tool_dir=tool_dir)
    except ListingError:
        return {}
    lifted = [M for M in lift(insns) if not M.insn.mnem.lower().startswith("it")]
    return dict(zip(order, lifted)) if len(lifted) == len(order) else {}


def s_observation(res: SliceResult, tool_dir=None) -> dict[int, dict]:
    """S1 by observation: arithmetic instructions whose flags, once in flag-setting
    form, may differ between the golden and the faulty run. The s-form (or the
    instruction itself, if it sets flags already) is run through the transfer
    function on the abstract state in front of the instruction, with the fault
    seeded if it is the fault site and forced if it is control-dependent on a
    tainted decision.

    At the fault site the model decides: --model data is a fault in the computation
    (result and flags of the s-form differ), --model skip leaves the flags stale
    (they differ), --model regs corrupts the named registers after write-back (the
    flags come from the correct computation and differ only if a flag is named).

    This differs from S1 by propagation both ways: and.w r1, r2, r0, lsl #1 with a
    clean r2 = 0 has a clean result (not propagated), but ANDS.W sets C from r0
    (observed). Returns {k: {"flags": tainted flags, "exact": False if GNU as was not
    available and the flags were taken as tainted whenever an input is}}."""
    L = res.lifted
    env = res.env or Env(set())
    cands = []
    for k, st in res.before.items():
        cls = classify_mnemonic(L[k].insn.mnem)
        if cls["arith"] and s_form_info(L[k])["class"] in ("already", "potentially_available"):
            cands.append(k)
    need = [k for k in cands if s_form_info(L[k])["class"] == "potentially_available"]
    sforms = _lift_s_forms(res, need, tool_dir)
    out: dict[int, dict] = {}
    for k in sorted(cands):
        info = s_form_info(L[k])
        M = L[k] if info["class"] == "already" else sforms.get(k)
        seed = res.model if k == res.fault_idx else None
        force = k in res.control_from
        if M is not None:
            st = res.before[k].copy()
            exec_insn(M, st, env, seed, res.seed_regs, force=force)
            writes = [f for f in FLAG_REGS if f in M.reg_writes]
            tainted = [f for f in writes if any(b in st.rt for b in range(*_span(f)))]
            exact = True
        else:                                   # no assembler: any tainted input counts
            st = res.before[k]
            inputs = any(st.reg_tainted(reg_vn(n)) for n in L[k].reg_reads if n in _REGMAP)
            writes = [f for f in FLAG_REGS if f in info["must"] + info["may"]]
            if inputs or force or seed in ("data", "skip"):
                tainted = writes
            elif seed == "regs":                # write-back fault: only named flags
                tainted = [f for f in writes if f in res.seed_regs]
            else:
                tainted = []
            exact = False
        if tainted:
            out[k] = {"flags": tainted, "exact": exact}
    return out


# ------------------------------------------------------------------ flags and conversion safety

def flag_table(res: SliceResult) -> list[dict[str, list[str]]]:
    """flag_semantics for every instruction. External calls follow AAPCS: the callee
    does not read the flags and the caller cannot rely on them afterwards, so a call
    writes all four; a conditional call (blvs inside an IT), or an indirect call whose
    callee may be code of the snippet (blx r3 with an unknown target), only may write
    them; the flags then flow on into the possible internal callees."""
    env = res.env or Env(set())
    out = []
    for L in res.lifted:
        sem = flag_semantics(L, env)
        if L.kind in ("call", "callind") and L.insn.addr not in env.internal_calls:
            if L.conditional or L.insn.addr in env.mixed_calls:
                sem = {"effective_read": sem["effective_read"], "must_write": [],
                       "may_write": list(FLAG_REGS), "preserved": []}
            else:
                sem = {"effective_read": sem["effective_read"], "must_write": list(FLAG_REGS),
                       "may_write": [], "preserved": []}
        out.append(sem)
    return out


def _insn_succs(res: SliceResult, k: int) -> list[int]:
    cfg = res.cfg
    b = cfg.block_of[k]
    blk = cfg.blocks[b]
    pos = blk.index(k)
    if pos + 1 < len(blk):
        return [blk[pos + 1]]
    return [EXIT if s == EXIT else cfg.blocks[s][0] for s in cfg.succ[b]]


def _may_hint(L, cls: dict, env=None) -> str:
    if L.kind == "callind" and env is not None and L.insn.addr in env.mixed_calls:
        return ("when its target is inside the snippet (only an external callee clobbers "
                "the flags)")
    if L.conditional:
        if L.kind in ("call", "callind"):
            return "when its IT condition is false (an executed call clobbers the flags)"
        return "when its IT condition is false"
    if cls["op"] in _SHIFTS and "#" not in L.insn.ops:
        return "when the shift amount is zero"
    return "on some executions"


def _returns_to_caller(res: SliceResult, k: int) -> bool:
    e = res.effects.get(k)
    return bool(e and e.ind_caller and not e.ind_unknown and not e.ind_targets
                and not e.ind_corrupt)


def conversion_check(res: SliceResult, flags: list[dict], scope: str = "function",
                     region: tuple[int, int] | None = None,
                     live_at_exit: bool | None = None,
                     candidates: list[int] | None = None) -> dict[int, dict]:
    """For each S1 candidate that is not flag-setting yet: does a flag-setting form
    exist (s_form_info), and would the flags it writes reach a reader in the original
    program? A flag is followed forward until an instruction must-writes it; a
    may-writer (LSLS Rd, Rm, Rs; anything under an IT condition; a conditional call)
    does not stop it. A return to the snippet's caller makes the flags dead (AAPCS);
    a conditional return (bxvs lr) only on its return edge.

    scope 'function'  the listing is a whole function: leaving it (falling off the
                      end, a branch outside) is its end, the flags are dead there
    scope 'region'    the protected region is cut out of a larger function: wherever
                      control leaves the region, the code after it may read the flags
    region            (first, last) instruction address of the protected region inside
                      the listing (default: the whole listing). Only instructions in
                      the region are conversion candidates. With scope 'function',
                      code of the listing after the region is followed as usual.
    live_at_exit      old switch: True = scope 'region'
    candidates        instructions to check (default: S1 by propagation; the report
                      passes S1 by propagation and by observation together)

    verdict  SAFE / UNSAFE / UNAVAILABLE (no flag-setting form; 'note' says why) /
             UNDECIDED (operands not recognised)"""
    if live_at_exit is not None:
        scope = "region" if live_at_exit else "function"
    if scope not in ("function", "region"):
        raise ValueError("scope must be 'function' or 'region'")
    L = res.lifted

    def inside(j: int) -> bool:
        return region is None or region[0] <= L[j].insn.addr <= region[1]

    out: dict[int, dict] = {}
    for k in (s1(res) if candidates is None else candidates):
        if not inside(k):
            continue
        info = s_form_info(L[k])
        if info["class"] == "already":
            continue
        rec = {"s_form": info["name"], "s_form_text": info["text"], "s_form_size": info["size"],
               "must_write": info["must"], "may_write": info["may"],
               "writes": [f for f in FLAG_REGS if f in info["must"] + info["may"]],
               "note": info["note"], "reasons": []}
        if info["class"] != "potentially_available":
            rec["verdict"] = "UNAVAILABLE" if info["class"] == "unavailable" else "UNDECIDED"
            out[k] = rec
            continue
        for f in rec["writes"]:
            seen: set[int] = set()
            queue = [(j, ()) for j in _insn_succs(res, k)]
            found = None
            while queue and found is None:
                j, mays = queue.pop(0)
                if j == EXIT or not inside(j):
                    if scope == "region":
                        found = ("region_exit", None if j == EXIT else j, mays)
                    if j == EXIT or scope == "region":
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
                nxt = _insn_succs(res, j)
                if L[j].kind == "return" and _returns_to_caller(res, j):
                    nxt = [x for x in nxt if x != EXIT]   # flags are dead after a return
                queue.extend((x, nm) for x in nxt)
            if found is None:
                continue
            what, j, mays = found
            via = "; ".join(
                f"{L[m].insn.text} ({L[m].insn.addr:#x}) may leave {f} unchanged "
                f"{_may_hint(L[m], classify_mnemonic(L[m].insn.mnem), res.env)} "
                f"[must-write {','.join(flags[m]['must_write']) or '-'}, may-write "
                f"{','.join(flags[m]['may_write']) or '-'}, preserved "
                f"{','.join(flags[m]['preserved']) or '-'}]" for m in mays)
            if what == "read":
                txt = f"{f} is read by {L[j].insn.text} ({L[j].insn.addr:#x})"
            else:
                txt = (f"{f} may be live at region exit ("
                       + (f"control leaves the region to {L[j].insn.text} at {L[j].insn.addr:#x}"
                          if j is not None else "the end of the snippet")
                       + "; the code after the region may read it)")
            rec["reasons"].append({"flag": f, "kind": what,
                                   "reader": None if j is None else L[j].insn.addr,
                                   "may_preserve": [L[m].insn.addr for m in mays],
                                   "text": txt + (f"; {via}" if via else "")})
        rec["verdict"] = "UNSAFE" if rec["reasons"] else "SAFE"
        out[k] = rec
    return out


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


def print_cfg(res: SliceResult) -> None:
    """Blocks and their successors (fault-induced edges included)."""
    cfg, L = res.cfg, res.lifted
    print(f"Control-flow graph: {len(cfg.blocks)} blocks (EXIT = leaves the snippet)")
    for b, blk in enumerate(cfg.blocks):
        first, last = L[blk[0]].insn, L[blk[-1]].insn
        rng = f"{first.addr:#010x}" + (f"..{last.addr:#010x}" if len(blk) > 1 else "")
        print(f"  B{b:<3} {rng:<22} ends with: {last.text}")
        for n, sb in enumerate(cfg.succ[b], 1):
            tgt = "EXIT" if sb == EXIT else f"B{sb} {L[cfg.blocks[sb][0]].insn.addr:#010x}  {L[cfg.blocks[sb][0]].insn.text}"
            print(f"        successor {n}: {tgt}")
    print()


def s1_candidates(res: SliceResult, prop: list[int], obs: dict) -> list[int]:
    """S1 by propagation and by observation together, the fault site first."""
    out = sorted(set(prop) | set(obs))
    if res.fault_idx in out:
        out = [res.fault_idx] + [k for k in out if k != res.fault_idx]
    return out


def print_report(res: SliceResult, show_all: bool = False, show_pcode: bool = False,
                 scope: str = "function", region: tuple[int, int] | None = None,
                 show_cfg: bool = False, tool_dir: str | None = None) -> None:
    L = res.lifted
    f = L[res.fault_idx].insn
    alias = ("no-alias (distinct base pointers assumed disjoint)" if res.noalias
             else "conservative (distinct base pointers may alias; --noalias to assume disjoint)")
    print("Stage 1 - forward slice of a faulted instruction")
    print(f"  fault       : [{f.idx}] {f.addr:#010x}  {f.text}"
          + ("" if res.fault_reachable else "   (UNREACHABLE)"))
    print(f"  model       : {res.model}" + (f" {','.join(res.seed_regs)}" if res.seed_regs else ""))
    print(f"  corrupts    : {' '.join(res.seed_desc) or '(nothing architectural)'}")
    print(f"  alias model : {alias}")
    print(f"  scope       : {scope}" + (f", protected region {region[0]:#010x}..{region[1]:#010x}"
                                       if region else ""))
    print(f"  blocks/loops: {len(res.cfg.blocks)} blocks, "
          f"{len(res.cyclic)} in loops, {res.rounds} control round(s)")
    print()
    if show_cfg:
        print_cfg(res)

    aff = res.affected()
    head = [res.fault_idx] if res.fault_reachable else []
    rows = range(len(L)) if show_all else head + aff
    title = "All instructions" if show_all else "Affected instructions"
    print(f"{title}: {len(aff)} affected of {len(L)}")
    if rows:
        w = max([len(L[k].insn.text) for k in rows] + [11])
        print(f"  {'idx':>4}  {'address':<10}  {'instruction':<{w}}  why")
    for k in rows:
        ins = L[k].insn
        mark = ">" if k == res.fault_idx else ("*" if L[k].sleigh_cy_suspect or L[k].sleigh_lsr32_fixed else " ")
        why = ("FAULT SITE" + ("" if res.fault_reachable else " (unreachable)")
               if k == res.fault_idx else (_why(res, k) if res.is_affected(k) else ""))
        print(f" {mark}{k:>4}  {ins.addr:#010x}  {ins.text:<{w}}  {why}")
        if show_pcode and (k in aff or k == res.fault_idx):
            for op in L[k].ops:
                print(f"{'':>20}| {op}")
    print()

    prop = s1(res)
    obs = s_observation(res, tool_dir)
    s = s1_candidates(res, prop, obs)
    flags = flag_table(res)
    conv = conversion_check(res, flags, scope, region, candidates=s)
    print(f"S1 - arithmetic instructions: {len(prop)} by propagation (original output may "
          f"differ), {len(obs)} by observation (flags of the s-form may differ)"
          + ("; fault site marked >" if s and s[0] == res.fault_idx else ""))
    if any(not o["exact"] for o in obs.values()):
        print("  (GNU as not found: observation counts every s-form flag of an instruction "
              "with a tainted input)")
    if s:
        w = max(len(L[k].insn.text) for k in s)
        print(f"  {'idx':>4}  {'address':<10}  {'instruction':<{w}}  {'op':<6} "
              f"{'flags now':<12} {'s-form':<22} {'IT-cond':<8} {'prop':<5} {'obs':<12} convert")
        for k in s:
            ins = L[k].insn
            cls = classify_mnemonic(ins.mnem)
            fl = L[k].flags_written
            mark = ">" if k == res.fault_idx else ("*" if L[k].sleigh_cy_suspect or L[k].sleigh_lsr32_fixed else " ")
            c = conv.get(k)
            outside = region is not None and not region[0] <= ins.addr <= region[1]
            cv = ("outside region" if outside else "-" if c is None else
                  f"{c['s_form']}: {c['verdict']}" if c["s_form"] else c["verdict"])
            ob = ",".join(obs[k]["flags"]) if k in obs else "-"
            print(f" {mark}{k:>4}  {ins.addr:#010x}  {ins.text:<{w}}  {cls['op']:<6} "
                  f"{(','.join(fl) or '-'):<12} {s_form_info(L[k])['class']:<22} "
                  f"{'yes' if L[k].conditional else 'no':<8} {'yes' if k in prop else 'no':<5} "
                  f"{ob:<12} {cv}")
        if conv:
            print()
            print("Conversion check (flags the s-form writes vs. flag liveness in the original program)")
            for k in s:
                c = conv.get(k)
                if c is None:
                    continue
                if not c["s_form"]:
                    print(f"  {L[k].insn.addr:#010x}  {L[k].insn.text}: {c['verdict']} ({c['note']})")
                    continue
                size = "" if c["s_form_size"] == len(L[k].insn.raw) else \
                    f", {len(L[k].insn.raw)} -> {c['s_form_size']} bytes"
                print(f"  {L[k].insn.addr:#010x}  {L[k].insn.text} -> {c['s_form']}: "
                      f"{c['verdict']}   ({c['s_form_text']}{size})")
                print(f"      newly written flags: {', '.join(c['must_write']) or '-'}"
                      + (f"; may write: {', '.join(c['may_write'])}" if c["may_write"] else ""))
                for r in c["reasons"]:
                    print(f"      {r['text']}")
    print()
    print(f"Tainted at snippet exit: {' '.join(res.exit_regs) or '-'}"
          + (f"  |  memory: {' '.join(res.exit_mem)}" if res.exit_mem else ""))
    for wmsg in res.warnings:
        print(f"note: {wmsg}")


def to_json(res: SliceResult, path: str, scope: str = "function",
            region: tuple[int, int] | None = None, tool_dir: str | None = None) -> None:
    L = res.lifted
    prop = s1(res)
    obs = s_observation(res, tool_dir)
    flags = flag_table(res)
    cands = s1_candidates(res, prop, obs)
    conv = conversion_check(res, flags, scope, region, candidates=cands)
    in_region = [k for k in cands if region is None or region[0] <= L[k].insn.addr <= region[1]]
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
            "arith": cls, "s_form": s_form_info(Lk),
            "flags_written_now": Lk.flags_written,
            "flags_effective_read": flags[k]["effective_read"],
            "flags_must_write": flags[k]["must_write"],
            "flags_may_write": flags[k]["may_write"],
            "flags_preserved": flags[k]["preserved"],
            "s1_propagation": k in prop,
            "s1_observation": obs.get(k),
            "conversion": conv.get(k),
            "reg_reads": sorted(Lk.reg_reads), "reg_writes": sorted(Lk.reg_writes),
            "kind": Lk.kind, "conditional": Lk.conditional,
            "block": res.cfg.block_of[k], "in_loop": res.cfg.block_of[k] in res.cyclic,
            "sleigh_cy_suspect": Lk.sleigh_cy_suspect,
            "sleigh_lsr32_fixed": Lk.sleigh_lsr32_fixed,
            "pcode": [str(op) for op in Lk.ops],
        })
    out = {
        "stage": 1,
        "fault": {"idx": res.fault_idx, "addr": L[res.fault_idx].insn.addr,
                  "text": L[res.fault_idx].insn.text, "model": res.model,
                  "seed_regs": list(res.seed_regs), "corrupts": res.seed_desc},
        "noalias": res.noalias,
        "scope": scope, "region": list(region) if region else None,
        "affected": res.affected(),
        "fault_reachable": res.fault_reachable,
        "output": ([res.fault_idx] if res.fault_reachable else []) + res.affected(),
        "S1": cands,                      # = S1_candidates
        "S1_candidates": cands,           # by propagation or by observation, fault site first
        "S1_propagation": prop,           # original output may differ
        "S1_observation": sorted(obs),    # flags of the s-form may differ
        "S1_region_candidates": in_region,  # candidates inside --region (all without it)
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
    ap.add_argument("--regs", default="", help="for --model regs, e.g. 'r0' or 'r0,flags' or 'ZR'; "
                    "'pc' corrupts the control flow (the faulty run may continue anywhere)")
    ap.add_argument("--entry", type=lambda s: int(s, 16), action="append", default=[],
                    metavar="ADDR", help="extra entry point (hex); repeatable. Default entries: "
                    "the first instruction and every function symbol in objdump input")
    ap.add_argument("--noalias", action="store_true",
                    help="assume pointers with different provenance never overlap")
    ap.add_argument("--json", metavar="PATH", help="write the full result for Stage 2")
    ap.add_argument("--scope", choices=["function", "region"], default="function",
                    help="conversion check: 'function' = the listing is a whole function, flags "
                         "are dead when it ends; 'region' = the protected region is cut out of a "
                         "larger function, flags may be live wherever control leaves it (a "
                         "return to the caller always kills them)")
    ap.add_argument("--region", metavar="FIRST:LAST",
                    help="protected region inside the listing: addresses of its first and last "
                         "instruction (hex); only its instructions are conversion candidates")
    ap.add_argument("--flags-live-at-exit", action="store_true", help=argparse.SUPPRESS)  # = --scope region
    ap.add_argument("--flags-dead-at-exit", action="store_true", help=argparse.SUPPRESS)  # old default
    ap.add_argument("--cfg", action="store_true", help="print the control-flow graph (blocks and successors)")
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
    scope = "region" if a.flags_live_at_exit else a.scope
    region = None
    if a.region:
        try:
            first, last = (int(x, 16) for x in a.region.split(":"))
        except ValueError:
            print("error: --region takes FIRST:LAST, two hex addresses", file=sys.stderr)
            return 2
        if not any(L.insn.addr == first for L in lifted) or not any(L.insn.addr == last for L in lifted):
            print(f"error: --region {a.region}: both ends must be instruction addresses",
                  file=sys.stderr)
            return 2
        region = (first, last)
    print_report(res, show_all=a.all, show_pcode=a.pcode, scope=scope, region=region,
                 show_cfg=a.cfg, tool_dir=a.toolchain_dir)                 # step 6
    if a.json:
        to_json(res, a.json, scope, region, a.toolchain_dir)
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

    # ------------------------------------------------------------- review round 4 (Dec 2026)
    # r3 = (r4 & 0) | 0x20000000 is an absolute address: it may alias [r5] under --noalias
    "and_zero_absolute_noalias": ("""
ldr   r0, [r1]
and.w r3, r4, #0
orr.w r3, r3, #0x20000000
str   r0, [r3]
ldr   r6, [r5]
add.w r7, r6, #1
""", 0x08000000, "data", {"noalias": True}, {0x0800000A, 0x0800000C, 0x0800000E}),

    # corrupted target: the faulty run may land on target_b, which the golden run never runs
    "corrupted_indirect_target": ("""
adr.w r3, target_a
orr.w r3, r3, #1
bx    r3
target_a:
mov.w r1, #10
b.n   done
target_b:
mov.w r2, #20
done:
add.w r4, r2, #1
""", 0x08000000, "data", {},
        {0x08000004, 0x08000008, 0x0800000A, 0x0800000E, 0x08000010, 0x08000014}),

    # conditional call into the snippet: when it is not taken, add.w reads the faulted r0
    "conditional_internal_call": ("""
ldr   r0, [r4]
cmp   r5, #0
it    eq
bleq  helper
add.w r1, r0, #1
b.n   done
helper:
mov.w r0, #0
bx    lr
done:
nop
""", 0x08000000, "data", {}, {0x08000006, 0x0800000A}),

    # ------------------------------------------------------------- review round 5 (Dec 2026)
    # bic of a pointer leaves its object: r3 may be r5's buffer even under --noalias
    "bic_pointer_noalias": ("""
ldr   r0, [r1]
bic.w r3, r4, #255
str   r0, [r3]
ldr   r6, [r5]
add.w r7, r6, #1
""", 0x08000000, "data", {"noalias": True}, {0x08000006, 0x08000008, 0x0800000A}),

    # ------------------------------------------------------------- review round 6 (Dec 2026)
    # skipped call into the snippet: helper does not run, so r0 is not 7
    "skip_internal_call": ("""
bl    helper
after_call:
add.w r1, r0, #1
b.n   done
helper:
mov.w r0, #7
b.n   after_call
done:
nop
""", 0x08000000, "skip", {}, {0x08000004, 0x0800000A, 0x0800000E}),

    # 0 - r4 is no pointer into r4's object: it may alias r5 even under --noalias
    "negated_pointer_noalias": ("""
ldr    r0, [r1]
rsb.w  r3, r4, #0
str    r0, [r3]
ldr    r6, [r5]
add.w  r7, r6, #1
""", 0x08000000, "data", {"noalias": True}, {0x08000006, 0x08000008, 0x0800000A}),

    # aligning a pointer down by up to 3 bytes can leave its object too
    "aligned_pointer_noalias": ("""
ldrb  r0, [r1]
bic.w r3, r4, #3
strb  r0, [r3]
ldrb  r6, [r5]
add.w r7, r6, #1
""", 0x08000000, "data", {"noalias": True}, {0x08000006, 0x08000008, 0x0800000A}),

    # fault inside a callee reached through blx r3: pop {pc} returns after the blx
    "fault_in_indirect_callee": ("""
ldr   r3, [r7]
blx   r3
after_call:
add.w r2, r0, #1
b.n   done
helper:
push  {lr}
str   r6, [r5]
ldr   r0, [r4]
pop   {pc}
done:
nop
""", 0x0800000E, "data", {}, {0x08000004}),

    # corrupted pc: the faulty run may continue anywhere
    "corrupted_pc": ("""
nop
mov.w r0, #1
add.w r1, r0, #2
""", 0x08000000, "regs", {"regs": "pc"}, {0x08000002, 0x08000006}),

    # ------------------------------------------------------------- review round 7 (Dec 2026)
    # corrupted sp: an external callee reads its stack arguments through sp
    "call_reads_stack_argument": ("""
nop
bl    0x08000800
add.w r4, r0, #1
""", 0x08000000, "regs", {"regs": "sp"}, {0x08000002, 0x08000006}),

    # ------------------------------------------------------------- review round 8 (Dec 2026)
    # bx to lr + 16 is no return to the caller: the target is unknown, target: may run
    "lr_offset_target": ("""
ldr    r0, [r4]
add.w  r3, lr, #16
bx     r3
target:
add.w  r1, r0, #1
""", 0x08000000, "data", {}, {0x08000008}),

    # ------------------------------------------------------------- review round 9 (Dec 2026)
    # ((r4 + 1) & ~1) - (r4 & ~1) - 1 is -1 (r4 even) or 1 (r4 odd), never 0: same
    # roots do not make masked values comparable by offset
    "masked_offset_difference": ("""
ldr    r0, [r1]
bic.w  r2, r4, #1
add.w  r3, r4, #1
bic.w  r3, r3, #1
sub.w  r3, r3, r2
sub.w  r3, r3, #1
and.w  r6, r0, r3
add.w  r7, r6, #1
""", 0x08000000, "data", {}, {0x08000016, 0x0800001A}),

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


def _gas(lines: list[str]) -> set[int]:
    """Assemble one line per entry with GNU as (warnings are errors); return the
    indices of the lines it rejects."""
    import re
    import subprocess
    import tempfile
    head = [".syntax unified", ".thumb", ".cpu cortex-m4", ".text"]
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "a.s")
        with open(path, "w") as fh:
            fh.write("\n".join(head + lines) + "\n")
        r = subprocess.run([find_tool("arm-none-eabi-as"), "-mthumb", "-mcpu=cortex-m4",
                            "--fatal-warnings", path, "-o", os.path.join(d, "a.o")],
                           capture_output=True, text=True)
    return {int(m.group(1)) - len(head) - 1 for m in re.finditer(r"a\.s:(\d+): (?:Error|Warning)", r.stderr)}


def test_modified_immediates_match_gas():
    """modified_imm() against GNU as for 0..4095 and a few hundred wider constants."""
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    import random
    from stage1.step6_report import modified_imm
    rng = random.Random(4)
    vals = list(range(4096)) + [rng.getrandbits(32) for _ in range(300)]
    vals += [(b << k) & 0xFFFFFFFF for b in (0x81, 0xFF, 0xA5) for k in range(0, 32)]
    vals += [b * m for b in (1, 0x5A, 0xFF) for m in (0x00010001, 0x01000100, 0x01010101)]
    rejected = _gas([f"teq.w r0, #{v}" for v in vals])          # teq has no substitute form
    bad = [hex(v) for n, v in enumerate(vals) if modified_imm(v)[0] == (n in rejected)]
    assert not bad, f"modified_imm disagrees with GNU as for {bad[:10]}"
    assert modified_imm(128) == (True, False) and modified_imm(1665) == (False, False)
    assert modified_imm(0x20000000) == (True, True) and modified_imm(0xFF00FF00) == (True, False)


# (original instruction, IT condition or None, expected s-form name or None = unavailable)
S_FORMS = [
    ("mov r1, r0", None, "movs"), ("mov r9, r8", None, "movs.w"), ("mov.w r1, r0", None, "movs.w"),
    ("movne r1, r0", "ne", "movs.w"), ("mov.w r1, #0xff00", None, "movs.w"),
    ("mov.w r1, #0x20000000", None, "movs.w"), ("movne r1, #5", "ne", "movs.w"),
    ("movw r1, #128", None, "movs.w"), ("movw r1, #0x8000", None, "movs.w"), ("movw r1, #0x1234", None, None),
    ("mvn.w r1, r0", None, "mvns.w"), ("mvn r1, #0xff", None, "mvns.w"), ("mvn.w r1, r0, lsl #3", None, "mvns.w"),
    ("lsl.w r1, r0, #3", None, "lsls.w"), ("lsr.w r1, r0, #32", None, "lsrs.w"), ("asr.w r1, r0, #5", None, "asrs.w"),
    ("ror.w r1, r0, #7", None, "rors.w"), ("rrx r1, r0", None, "rrxs.w"), ("lsl.w r2, r6, r7", None, "lsls.w"),
    ("lslne r1, r1, r2", "ne", "lsls.w"), ("lslne r1, r0, #3", "ne", "lsls.w"),
    ("add.w r1, r0, #1", None, "adds.w"), ("addw r1, r0, #128", None, "adds.w"),
    ("addw r2, r0, #1665", None, None), ("subw r3, r0, #128", None, "subs.w"),
    ("subw r3, r0, #1665", None, None), ("add r8, r1", None, "adds.w"), ("add r1, r0", None, "adds"),
    ("add r0, sp, #8", None, "adds.w"), ("sub sp, #8", None, "subs.w"), ("add r1, sp", None, "adds.w"),
    ("add sp, r1", None, "adds.w"), ("add.w r1, r0, r2, lsl #2", None, "adds.w"),
    ("addeq r1, r1, r2", "eq", "adds.w"), ("addne r1, #200", "ne", "adds.w"), ("add r0, pc, #8", None, None),
    ("addw r1, sp, #16", None, "adds.w"), ("addw r1, sp, #1665", None, None),
    ("sub.w r1, r0, r2, asr #3", None, "subs.w"), ("adc.w r5, r4, r6", None, "adcs.w"),
    ("adceq r1, r1, r2", "eq", "adcs.w"), ("sbc.w r1, r2, #255", None, "sbcs.w"),
    ("rsb r1, r0, #0", None, "rsbs.w"), ("rsb r1, r0, #100", None, "rsbs.w"),
    ("rsbne r1, r0, #0", "ne", "rsbs.w"), ("rsb r1, r0, r2, lsl #4", None, "rsbs.w"),
    ("and.w r1, r2, r0, lsl #1", None, "ands.w"), ("and.w r1, r2, #0xff", None, "ands.w"),
    ("and.w r1, r2, #0xff000000", None, "ands.w"), ("orr.w r3, r3, #0x20000000", None, "orrs.w"),
    ("eor.w r1, r2, r3", None, "eors.w"), ("bic.w r1, r2, #3", None, "bics.w"), ("orn r1, r2, r3", None, "orns.w"),
    ("andeq r1, r1, r2", "eq", "ands.w"), ("orr.w r1, r2, r3, rrx", None, "orrs.w"),
    ("mul.w r0, r1, r0", None, "muls"), ("mul.w r0, r0, r1", None, "muls"), ("mul.w r0, r1, r2", None, None),
    ("mul.w r8, r1, r8", None, None), ("muleq r0, r1, r0", "eq", None), ("mla r8, r0, r1, r2", None, None),
]


def pcode_run(L, inputs: dict[str, int]) -> dict[str, int]:
    """Concrete P-code interpreter for one data-processing instruction: registers in,
    registers out (byte-addressed register and unique spaces; a CBRANCH to the next
    instruction ends it, as an IT condition that fails)."""
    from stage1.step2_lift import register_map
    from stage1.step4_domain import _fold, mask
    rmap = register_map()
    space = {"register": {}, "unique": {}}

    def put(sp, off, size, val):
        for b in range(size):
            space[sp][off + b] = (val >> (8 * b)) & 0xFF

    def get(v):
        if v.space == "const":
            return v.offset & mask(v.size)
        return sum(space[v.space].get(v.offset + b, 0) << (8 * b) for b in range(v.size))

    for name, val in inputs.items():
        put("register", *rmap[name], val & mask(rmap[name][1]))
    for op in L.ops:
        if op.opcode == "CBRANCH":
            if op.ins[0].space != "ram" or op.ins[0].offset != L.insn.end:
                raise ValueError(f"{L.insn.text}: unexpected CBRANCH")
            if get(op.ins[1]):
                break
            continue
        if op.out is None or op.opcode in ("LOAD", "STORE", "CALLOTHER"):
            raise ValueError(f"{L.insn.text}: cannot interpret {op}")
        r = _fold(op.opcode, [get(v) for v in op.ins], [v.size for v in op.ins], op.out.size)
        if r is None:
            raise ValueError(f"{L.insn.text}: no concrete rule for {op.opcode}")
        put(op.out.space, op.out.offset, op.out.size, r & mask(op.out.size))
    return {n: sum(space["register"].get(rmap[n][0] + b, 0) << (8 * b) for b in range(rmap[n][1]))
            for n in inputs}


ARCH_REGS = [f"r{i}" for i in range(13)] + ["sp", "lr"]
_EDGE = [0, 1, 2, 31, 32, 33, 255, 256, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0xFFFFFFFE]


def semantic_mismatch(orig, sform, info: dict, trials: int = 400, seed: int = 3) -> str | None:
    """Run the original and the proposed s-form on the same random inputs (edge values
    included): every architectural register must end up the same, and every flag the
    s-form is not stated to write must keep its value. Returns the first difference."""
    import random
    rng = random.Random(seed)
    kept = [f for f in ("NG", "ZR", "CY", "OV") if f not in info["must"] + info["may"]]
    for _ in range(trials):
        inp = {r: rng.choice(_EDGE) if rng.random() < 0.3 else rng.getrandbits(32) for r in ARCH_REGS}
        inp.update({f: rng.getrandbits(1) for f in ("NG", "ZR", "CY", "OV")})
        a, b = pcode_run(orig, inp), pcode_run(sform, inp)
        diff = [r for r in ARCH_REGS if a[r] != b[r]] + [f for f in kept if b[f] != inp[f]]
        if diff:
            return (f"{orig.insn.text} vs {sform.insn.text}: {diff[0]} differs for inputs "
                    + ", ".join(f"{r}={inp[r]:#x}" for r in ARCH_REGS[:8]))
    return None


def test_semantic_check_catches_wrong_operation():
    """The equivalence check is not vacuous: add.w r1, r2, r3 and subs.w r1, r2, r3 have
    the same destination, size and flag writes as a correct s-form, but compute
    different values."""
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    add, subs, adds = lift(load_listing("add.w r1, r2, r3\nsubs.w r1, r2, r3\nadds.w r1, r2, r3\n"))
    info = {"must": ["NG", "ZR", "CY", "OV"], "may": []}
    assert semantic_mismatch(add, subs, info) is not None
    assert semantic_mismatch(add, adds, info) is None


def test_s_forms_match_gas_and_pcode():
    """For every case: the s-form name; GNU as accepts the s-form text (warnings are
    errors) and gives the stated size; the lifted s-form writes exactly the stated
    must/may flags and the same registers as the original; running both P-codes on
    the same inputs gives the same registers and leaves every other flag unchanged
    (semantic equivalence apart from the new flag writes). For the unavailable ones,
    GNU as rejects the obvious s-form spelling or encodes something that sets no flags."""
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    from stage1.step4_domain import flag_semantics
    from stage1.step6_report import classify_mnemonic, s_form_info

    def prog(text, cond):
        return f"it {cond}\n{text}" if cond else text

    problems, naive = [], []
    for text, cond, name in S_FORMS:
        L = lift(load_listing(prog(text, cond)))[-1]
        info = s_form_info(L)
        if info["name"] != name:
            problems.append(f"{text}: s-form {info['name']} ({info['note']}), expected {name}")
            continue
        if name is None:
            cls = classify_mnemonic(L.insn.mnem)
            base = {"addw": "add", "subw": "sub", "movw": "mov"}.get(cls["op"], cls["op"])
            naive.append((text, prog(f"{base}s{cls['cond']}.w {L.insn.ops}", cond)))
            continue
        S = lift(load_listing(prog(info["text"], cond)))[-1]
        fs = flag_semantics(S)
        flags = {"NG", "ZR", "CY", "OV"}
        if len(S.insn.raw) != info["size"]:
            problems.append(f"{text}: {info['text']} is {len(S.insn.raw)} bytes, stated {info['size']}")
        if (fs["must_write"], fs["may_write"]) != (info["must"], info["may"]):
            problems.append(f"{text}: {S.insn.text} writes must {fs['must_write']} may "
                            f"{fs['may_write']}, stated {info['must']} {info['may']}")
        if S.reg_writes - flags != L.reg_writes - flags:
            problems.append(f"{text}: {S.insn.text} writes {sorted(S.reg_writes - flags)}")
        mismatch = semantic_mismatch(L, S, info)
        if mismatch:
            problems.append(mismatch)
    rejected = _gas([line for _, p in naive for line in p.split("\n")])
    rows, n = [], 0
    for text, p in naive:                     # line indices of each naive program
        k = p.count("\n") + 1
        rows.append((text, set(range(n, n + k))))
        n += k
    for (text, p), (_, idx) in zip(naive, rows):
        if not idx & rejected:                # accepted: it must not have become flag-setting
            got = lift(load_listing(p))[-1]   # (as turns adds.w r0, pc, #8 into addw)
            if got.flags_written:
                problems.append(f"{text}: stated unavailable, but GNU as encodes {got.insn.text}")
    assert not problems, "\n".join(problems)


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
                  "ands.w r4, r3, #1\nadc.w r5, r4, r6\nlsls.w r7, r6, r7\n"
                  "eors.w r1, r2, r3\nadcs.w r1, r2, r3\n", 0x08000000)
    f = flag_table(res)
    assert f[2] == {"effective_read": [], "must_write": ["NG", "ZR", "CY"],
                    "may_write": [], "preserved": ["OV"]}, f[2]               # lsls #6
    assert "CY" in res.lifted[2].reg_reads                                     # syntactic read kept
    assert f[4]["effective_read"] == ["CY"], f[4]                              # adc
    assert f[5] == {"effective_read": [], "must_write": ["NG", "ZR"],
                    "may_write": ["CY"], "preserved": ["OV"]}, f[5]            # lsls by register
    # SLEIGH writes CY = CY and OV = OV for EORS: written back unchanged = preserved
    assert f[6] == {"effective_read": [], "must_write": ["NG", "ZR"],
                    "may_write": [], "preserved": ["CY", "OV"]}, f[6]
    assert f[7] == {"effective_read": ["CY"], "must_write": ["NG", "ZR", "OV"],
                    "may_write": ["CY"], "preserved": []}, f[7]               # adcs: carry in


def test_conversion_check_and_fault_site():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    from stage1.step6_report import conversion_check, flag_table, s1
    src = ("ldr r0, [r4]\ncmp r5, #0\nadd.w r1, r0, #1\nlsls.w r2, r6, r7\n"
           "bcs.n target\nmov.w r3, #1\ntarget:\nnop\n")
    res = _result(src, 0x08000000)
    assert [res.lifted[k].insn.addr for k in res.affected()] == [0x08000004]
    conv = conversion_check(res, flag_table(res))
    c = conv[2]
    assert c["s_form"] == "adds.w" and c["verdict"] == "UNSAFE", c
    assert [r["flag"] for r in c["reasons"]] == ["CY"], c["reasons"]
    r = c["reasons"][0]
    assert r["reader"] == 0x0800000C and r["may_preserve"] == [0x08000008], r
    assert "shift amount is zero" in r["text"], r["text"]
    # --scope region: leaving the snippet counts as a possible read of OV too
    assert [r["flag"] for r in conversion_check(res, flag_table(res), scope="region")[2]["reasons"]] \
        == ["CY", "OV"]
    # the fault site is part of the output; an arithmetic fault site is part of S1
    res2 = _result("add.w r0, r1, #1\nadd.w r2, r0, #1\n", 0x08000000)
    assert s1(res2) == [0, 1], s1(res2)


def test_unreachable_fault_site_not_output():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    import json
    import tempfile
    from stage1.step6_report import s1, to_json
    res = _result("b.n done\nadd.w r0, r1, #1\ndone:\nnop\n", 0x08000002)
    assert not res.fault_reachable and s1(res) == [] and res.affected() == []
    with tempfile.TemporaryDirectory() as d:
        to_json(res, os.path.join(d, "o.json"))
        out = json.load(open(os.path.join(d, "o.json")))
    assert out["output"] == [] and out["S1"] == [], (out["output"], out["S1"])


def test_conditional_internal_call_cfg():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    src = CASES["conditional_internal_call"][0]
    res = _result(src, 0x08000000)
    cfg, L = res.cfg, res.lifted
    b = cfg.block_of[3]                                       # bleq helper
    firsts = [L[cfg.blocks[x][0]].insn.addr for x in cfg.succ[b]]
    assert firsts == [0x08000010, 0x0800000A], [hex(a) for a in firsts]   # helper, add.w
    assert not any("unknown target" in w for w in res.warnings), res.warnings   # bx lr resolved


def test_conditional_external_call_flags():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    from stage1.step6_report import conversion_check, flag_table
    src = ("ldr r0, [r4]\ncmp r5, r6\nmov.w r1, r0\nit vs\nblvs 0x08000800\n"
           "beq.n target\nmov.w r2, #1\ntarget:\nnop\n")
    res = _result(src, 0x08000000)
    f = flag_table(res)
    assert f[4] == {"effective_read": ["OV"], "must_write": [],
                    "may_write": ["NG", "ZR", "CY", "OV"], "preserved": []}, f[4]
    c = conversion_check(res, f)[2]
    assert c["s_form"] == "movs.w" and c["verdict"] == "UNSAFE", c
    assert [(r["flag"], r["reader"], r["may_preserve"]) for r in c["reasons"]] == \
        [("ZR", 0x0800000E, [0x0800000A])], c["reasons"]


def test_conditional_return_keeps_fall_through():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    from stage1.step6_report import conversion_check, flag_table
    src = ("ldr r0, [r4]\ncmp r5, r6\nmov.w r1, r0\nit vs\nbxvs lr\n"
           "beq.n target\nmov.w r2, #1\ntarget:\nbx lr\n")
    res = _result(src, 0x08000000)
    c = conversion_check(res, flag_table(res), scope="region")[2]
    assert c["verdict"] == "UNSAFE" and [(r["flag"], r["reader"]) for r in c["reasons"]] == \
        [("ZR", 0x0800000C)], c


def test_addw_and_mov_conversions():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    from stage1.step6_report import conversion_check, flag_table
    res = _result("ldr r0, [r4]\naddw r1, r0, #128\naddw r2, r0, #1665\ncmp r5, #0\nbx lr\n",
                  0x08000000)
    conv = conversion_check(res, flag_table(res))
    assert (conv[1]["s_form"], conv[1]["verdict"]) == ("adds.w", "SAFE"), conv[1]
    assert conv[2]["verdict"] == "UNAVAILABLE" and "modified immediate" in conv[2]["note"], conv[2]
    res = _result("ldr r0, [r4]\ncmp r5, #0\nmov r1, r0\nbcs.n target\nmov.w r2, #1\n"
                  "target:\nnop\n", 0x08000000)
    c = conversion_check(res, flag_table(res))[2]
    assert (c["s_form"], c["verdict"], c["writes"]) == ("movs", "SAFE", ["NG", "ZR"]), c


def test_lsr32_patch():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    L = lift(load_listing("lsrs.w r1, r0, #32\nlsrs r1, r0, #32\nands.w r1, r2, r0, lsr #32\n"))
    assert [x.sleigh_lsr32_fixed for x in L] == [True, False, False]


def test_faulted_call_reaches_callee():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    res = _result("bl helper\nb.n done\nhelper:\nmov r1, lr\nadd.w r2, r1, #1\nbx lr\n"
                  "done:\nnop\n", 0x08000000)
    assert {2, 3, 4} <= set(res.affected()), res.affected()     # corrupted lr reaches helper
    assert 4 in res.decisions, res.decisions                    # bx lr decides differently


def test_indirect_call_maybe_internal():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    from stage1.step6_report import conversion_check, flag_table
    src = ("ldr r0, [r4]\nldr r3, [r7]\ncmp r5, r6\nmov.w r1, r0\nblx r3\nb.n done\n"
           "helper:\nbeq.n ret\nmov.w r2, #1\nret:\nbx lr\ndone:\nnop\n")
    res = _result(src, 0x08000000)
    f = flag_table(res)
    assert f[4]["must_write"] == [] and f[4]["may_write"] == ["NG", "ZR", "CY", "OV"], f[4]
    assert [res.lifted[k].insn.addr for k in res.affected()] == [0x08000006, 0x0800000A], res.affected()
    c = conversion_check(res, f)[3]
    assert c["verdict"] == "UNSAFE" and [(r["flag"], r["reader"], r["may_preserve"]) for r in c["reasons"]] \
        == [("ZR", 0x0800000E, [0x0800000A])], c["reasons"]
    assert "target is inside the snippet" in c["reasons"][0]["text"]


def test_scope_function_and_region():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    from stage1.step6_report import conversion_check, flag_table
    src = "cmp r5, #0\nldr r0, [r4]\nmov.w r1, r0\nbeq.n target\nmov.w r2, #1\ntarget:\nnop\n"
    res = _result(src, 0x08000002)
    fl = flag_table(res)

    def reasons(**kw):
        return [(r["flag"], r["kind"]) for r in conversion_check(res, fl, **kw)[2]["reasons"]]
    assert reasons() == [("ZR", "read")]
    assert reasons(scope="region") == [("NG", "region_exit"), ("ZR", "read")]
    region = (0x08000002, 0x08000004)
    assert reasons(scope="region", region=region) == [("NG", "region_exit"), ("ZR", "region_exit")]
    assert reasons(scope="function", region=region) == [("ZR", "read")]
    assert 4 not in conversion_check(res, fl, scope="region", region=(0x08000002, 0x08000002))


def test_exit_memory_bytes():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    res = _result("ldr r0, [r1]\nstr r0, [r4]\nmovs r0, #0\nstrb r0, [r4]\n", 0x08000000)
    assert res.exit_mem == ["mem[r4@in+0x1:3]"] and res.exit_regs == [], (res.exit_mem, res.exit_regs)


def test_s1_propagation_and_observation():
    """and.w r1, r2, r0, lsl #1 with r2 = 0: the result is 0 whatever r0 is (not
    propagated), but ANDS.W would set C from r0 (observed)."""
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    from stage1.step6_report import s1, s_observation
    src = "ldr r0, [r4]\nmov.w r2, #0\nand.w r1, r2, r0, lsl #1\ncmp r5, #0\nnop\n"
    res = _result(src, 0x08000000)
    assert 2 not in res.affected() and s1(res) == [], (res.affected(), s1(res))
    obs = s_observation(res)
    assert obs == {2: {"flags": ["CY"], "exact": True}}, obs
    # the other way round: propagated and observed (adds sets NZCV from the faulted r0)
    res = _result("ldr r0, [r4]\nadd.w r1, r0, #1\nnop\n", 0x08000000)
    assert s1(res) == [1] and s_observation(res)[1]["flags"] == ["NG", "ZR", "CY", "OV"]
    # a control-dependent instruction is observed: whether its flags are written differs
    res = _result("ldr r0, [r4]\ncmp r0, #0\nbeq.n done\nmov.w r1, #1\ndone:\nnop\n",
                  0x08000000)
    assert s_observation(res).get(3, {}).get("flags") == ["NG", "ZR"], s_observation(res)


def test_s_observation_without_gnu_as():
    """Without GNU as the s-forms cannot be lifted: observation falls back to 'every
    s-form flag of an instruction with a tainted input', marked exact = False."""
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    from unittest.mock import patch
    from stage1.step6_report import s_observation
    res = _result("ldr r0, [r4]\nmov.w r2, #0\nand.w r1, r2, r0, lsl #1\ncmp r5, #0\nnop\n",
                  0x08000000)
    with patch("stage1.step6_report._lift_s_forms", return_value={}):
        obs = s_observation(res)
    assert 2 in obs and "CY" in obs[2]["flags"] and obs[2]["exact"] is False, obs
    # register (write-back) fault: the fault site's own flags stay clean, also here
    insns = load_listing("add.w r0, r1, #1\nadd.w r2, r0, #1\ncmp r5, #0\nnop\n")
    lifted = lift(insns)
    res = run_slice(lifted, CFG.build(lifted), 0, "regs", expand_regs("r0"))
    with patch("stage1.step6_report._lift_s_forms", return_value={}):
        obs = s_observation(res)
    assert 0 not in obs and 1 in obs, obs


def test_s_observation_fault_models():
    """At the fault site: data = fault in the computation (s-form flags differ),
    skip = flags stale (differ), regs = write-back fault (flags correct)."""
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    from stage1.step6_report import s_observation
    insns = load_listing("add.w r0, r1, #1\nadd.w r2, r0, #1\ncmp r5, #0\nnop\n")
    lifted = lift(insns)
    for model, regs, fault_site_observed in (("regs", "r0", False), ("data", "", True),
                                             ("skip", "", True), ("regs", "r0,ZR", True)):
        res = run_slice(lifted, CFG.build(lifted), 0, model, expand_regs(regs) if regs else ())
        obs = s_observation(res)
        assert (0 in obs) == fault_site_observed and 1 in obs, (model, regs, obs)
    assert obs[0]["flags"] == ["ZR"], obs        # --regs r0,ZR: only the named flag


def test_json_s1_sets():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    import json
    import tempfile
    from stage1.step6_report import to_json
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "o.json")
        res = _result("ldr r0, [r4]\nmov.w r2, #0\nand.w r1, r2, r0, lsl #1\ncmp r5, #0\nnop\n",
                      0x08000000)
        to_json(res, path)
        out = json.load(open(path))
        assert set(out["S1_candidates"]) == set(out["S1_propagation"]) | set(out["S1_observation"])
        assert out["S1"] == out["S1_candidates"] == [2], out["S1"]
        assert out["instructions"][2]["conversion"]["verdict"] == "SAFE"
        res = _result("ldr r0, [r4]\nadd.w r1, r0, #1\nadd.w r2, r1, #1\nadd.w r3, r2, #1\n",
                      0x08000000)
        to_json(res, path, region=(0x08000000, 0x08000006))
        out = json.load(open(path))
        got = {k: out[k] for k in ("affected", "S1_propagation", "S1_observation",
                                   "S1_region_candidates")}
        assert got == {"affected": [1, 2, 3], "S1_propagation": [1, 2, 3],
                       "S1_observation": [1, 2, 3], "S1_region_candidates": [1, 2]}, got


def test_same_root_subtraction_needs_single_valued_roots():
    """Two values with the same root cancel only if the root has one value per run."""
    from stage1.step4_domain import AV, Env, evaluate
    root = frozenset({"ld@8000004.0"})
    a, b = AV(root, 0), AV(root, 0)
    env = Env(cyclic_addrs={0x08000004})
    assert not env.single_root("ld@8000004.0")
    r = evaluate("INT_SUB", [a, b], [4, 4], 4, env)
    assert r.off is None and root <= r.base, r                       # not the constant 0
    assert evaluate("INT_SUB", [a, b], [4, 4], 4, Env(cyclic_addrs=set())) == AV(frozenset(), 0)
    r4 = frozenset({"r4@in"})
    assert evaluate("INT_SUB", [AV(r4, 8), AV(r4, 2)], [4, 4], 4, env) == AV(frozenset(), 6)
    assert evaluate("INT_SUB", [a, b], [4, 4], 4).off is None          # no env: no cancelling


def test_external_call_reads_sp():
    if not HAVE_BINUTILS:
        raise unittest.SkipTest("arm-none-eabi binutils not found")
    insns = load_listing("nop\nbl 0x08000800\nadd.w r4, r0, #1\n")
    lifted = lift(insns)
    res = run_slice(lifted, CFG.build(lifted), 0, "regs", expand_regs("sp"))
    assert {1, 2} <= set(res.affected()), res.affected()
    assert "r4" in res.exit_regs, res.exit_regs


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
              ("modified immediates vs GNU as", test_modified_immediates_match_gas),
              ("semantic check catches add.w vs subs.w", test_semantic_check_catches_wrong_operation),
              ("s-forms vs GNU as and P-code", test_s_forms_match_gas_and_pcode),
              ("flag semantics", test_flag_semantics),
              ("conversion check + fault site", test_conversion_check_and_fault_site),
              ("unreachable fault site not output", test_unreachable_fault_site_not_output),
              ("conditional internal call: CFG", test_conditional_internal_call_cfg),
              ("conditional external call: flags", test_conditional_external_call_flags),
              ("conditional return: fall-through", test_conditional_return_keeps_fall_through),
              ("addw / mov conversions", test_addw_and_mov_conversions),
              ("LSR #32 patch", test_lsr32_patch),
              ("faulted bl: corrupted lr reaches the callee", test_faulted_call_reaches_callee),
              ("blx r3 that may call into the snippet", test_indirect_call_maybe_internal),
              ("--scope function / region", test_scope_function_and_region),
              ("exit memory byte-precise", test_exit_memory_bytes),
              ("S1 by propagation and by observation", test_s1_propagation_and_observation),
              ("external call reads its stack arguments through sp", test_external_call_reads_sp),
              ("S1 by observation without GNU as", test_s_observation_without_gnu_as),
              ("S1 by observation: data / skip / regs at the fault site", test_s_observation_fault_models),
              ("JSON: S1 candidates and region candidates", test_json_s1_sets),
              ("same-root subtraction needs single-valued roots",
               test_same_root_subtraction_needs_single_valued_roots)]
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

1. SLEIGH semantics (after the CY and LSR #32 patches) against Unicorn's Cortex-M4
   model, and every flag-setting form that step 6 proposes against the original
   instruction (same results, only the stated flags change).
2. Fixed scenarios: registers and memory chosen so the faulted run really differs at
   the instructions the scenario is about. Each one checks
       required <= observed <= static      (and registers at exit)
   so a scenario that stops exercising its case fails instead of passing quietly.
3. Random states for every case of test_stage1.py: never UNSOUND; INCONCLUSIVE
   (fault never reached or never activated) only where expected, PASS otherwise.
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
from test_stage1 import CASES, HAVE_BINUTILS, S_FORMS             # noqa: E402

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

    # review round 4 ------------------------------------------------------------------
    "and_zero_absolute": ("""
ldr   r0, [r1]
and.w r3, r4, #0
orr.w r3, r3, #0x20000000
str   r0, [r3]
ldr   r6, [r5]
add.w r7, r6, #1
""", B, "data", True, {"r1": RAM + 0x1000, "r4": RAM + 0x2000, "r5": RAM}, {RAM + 0x1000: 0x77},
        {B + 0xA, B + 0xC, B + 0xE}, {}),

    # flip 0x1a turns target_a (0x0a) into target_b (0x10): the faulty run executes mov r2
    "corrupted_indirect_target": ("""
adr.w r3, target_a
orr.w r3, r3, #1
bx    r3
target_a:
mov.w r1, #10
b.n   done
target_b:
mov.w r2, #20
done:
add.w r4, r2, #1
""", B, "data", False, {"r2": 3}, {}, {B + 0x4, B + 0x8, B + 0xA, B + 0x10, B + 0x14},
        {"flip": 0x1A}),

    # r5 != 0: bleq not taken, add.w r1 reads the faulted r0
    "conditional_internal_call": ("""
ldr   r0, [r4]
cmp   r5, #0
it    eq
bleq  helper
add.w r1, r0, #1
b.n   done
helper:
mov.w r0, #0
bx    lr
done:
nop
""", B, "data", False, {"r4": RAM + 0x100, "r5": 1}, {RAM + 0x100: 0x66}, {B + 0xA}, {}),

    "conditional_external_call": ("""
ldr   r0, [r4]
cmp   r5, r6
mov.w r1, r0
it    vs
blvs  0x08000800
beq.n target
mov.w r2, #1
target:
nop
""", B, "data", False, {"r4": RAM + 0x100, "r5": 1, "r6": 1}, {RAM + 0x100: 5}, {B + 0x4}, {}),

    "conditional_return": ("""
ldr   r0, [r4]
cmp   r5, r6
mov.w r1, r0
it    vs
bxvs  lr
beq.n target
mov.w r2, #1
target:
bx    lr
""", B, "data", False, {"r4": RAM + 0x100, "r5": 1, "r6": 1}, {RAM + 0x100: 5}, {B + 0x4}, {}),

    # snippet at 0x08000800: the external-call stub must not overwrite it
    "snippet_at_0x08000800": ("""
0x08000800: ldr   r0, [r4]
0x08000802: add.w r1, r0, #1
0x08000806: add.w r2, r1, #1
""", 0x08000800, "data", False, {"r4": RAM + 0x100}, {RAM + 0x100: 0x66},
        {0x08000802, 0x08000806}, {}),

    # review round 5 ------------------------------------------------------------------
    "bic_pointer": ("""
ldr   r0, [r1]
bic.w r3, r4, #255
str   r0, [r3]
ldr   r6, [r5]
add.w r7, r6, #1
""", B, "data", True, {"r1": RAM + 0x1000, "r4": RAM + 0x80, "r5": RAM}, {RAM + 0x1000: 0x77},
        {B + 0x6, B + 0x8, B + 0xA}, {}),

    # data fault on bl: lr corrupted, the callee reads it and returns elsewhere
    "faulted_call": ("""
bl    helper
b.n   done
helper:
mov   r1, lr
add.w r2, r1, #1
bx    lr
done:
nop
""", B, "data", False, {}, {}, {B + 0x6, B + 0x8, B + 0xC}, {"flip": 0x100}),

    # blx r3 with r3 loaded from memory: here it calls helper inside the snippet
    "indirect_call_into_snippet": ("""
ldr   r0, [r4]
ldr   r3, [r7]
cmp   r5, r6
mov.w r1, r0
blx   r3
b.n   done
helper:
beq.n ret
mov.w r2, #1
ret:
bx    lr
done:
nop
""", B, "data", False, {"r4": RAM + 0x100, "r7": RAM + 0x200, "r5": 1, "r6": 1},
        {RAM + 0x100: 5, RAM + 0x200: "@6"}, {B + 0x6}, {}),

    # skipped IT: moveq.n runs as movs (sets Z), so beq falls through
    "it_skip_flags": ("""
cmp     r0, #0
it      eq
moveq.n r1, #1
beq.n   done
mov.w   r2, #1
done:
nop
""", B + 0x2, "skip", False, {"r0": 0, "r1": 9, "r2": 7}, {}, {B + 0x4, B + 0x6, B + 0x8}, {}),

    # golden r0 == 0: moveq runs only in the golden run (Unicorn does not trace a
    # condition-failed instruction), r2 differs after it
    "it_predicated_count": ("""
ldr    r0, [r4]
cmp    r0, #0
it     eq
moveq  r1, #1
add.w  r2, r1, #1
""", B, "data", False, {"r4": RAM + 0x100, "r1": 9}, {RAM + 0x100: 0}, {B + 0x2, B + 0x6, B + 0x8}, {}),

    # review round 6 ------------------------------------------------------------------
    "skip_internal_call": ("""
bl    helper
after_call:
add.w r1, r0, #1
b.n   done
helper:
mov.w r0, #7
b.n   after_call
done:
nop
""", B, "skip", False, {"r0": 3}, {}, {B + 0x4, B + 0xA, B + 0xE}, {}),

    # r4 = -RAM, so r3 = 0 - r4 = RAM = r5
    "negated_pointer": ("""
ldr    r0, [r1]
rsb.w  r3, r4, #0
str    r0, [r3]
ldr    r6, [r5]
add.w  r7, r6, #1
""", B, "data", True, {"r1": RAM + 0x1000, "r4": (-RAM) & 0xFFFFFFFF, "r5": RAM},
        {RAM + 0x1000: 0x77}, {B + 0x6, B + 0x8, B + 0xA}, {}),

    # r4 = RAM + 3, so r3 = r4 & ~3 = RAM = r5
    "aligned_pointer": ("""
ldrb  r0, [r1]
bic.w r3, r4, #3
strb  r0, [r3]
ldrb  r6, [r5]
add.w r7, r6, #1
""", B, "data", True, {"r1": RAM + 0x1000, "r4": RAM + 3, "r5": RAM}, {RAM + 0x1000: 0x77},
        {B + 0x6, B + 0x8, B + 0xA}, {}),

    "fault_in_indirect_callee": ("""
ldr   r3, [r7]
blx   r3
after_call:
add.w r2, r0, #1
b.n   done
helper:
push  {lr}
str   r6, [r5]
ldr   r0, [r4]
pop   {pc}
done:
nop
""", B + 0xE, "data", False, {"r7": RAM + 0x200, "r5": RAM + 0x300, "r4": RAM + 0x100},
        {RAM + 0x200: "@4", RAM + 0x100: 0x66}, {B + 0x4}, {}),

    # review round 7 ------------------------------------------------------------------
    # str taints 4 bytes, strb clears byte 0: bytes 1-3 differ at exit (flip all bytes)
    "exit_memory_bytes": ("""
ldr   r0, [r1]
str   r0, [r4]
movs  r0, #0
strb  r0, [r4]
""", B, "data", False, {"r1": RAM + 0x100, "r4": RAM + 0x400}, {RAM + 0x100: 0x11223344},
        {B + 0x2}, {"flip": 0xFFFFFFFF, "mem_diff": {"r4 + 1", "r4 + 2", "r4 + 3"}}),

    # absolute exit location mem[0x20000000:4]
    "exit_memory_absolute": ("""
ldr    r0, [r1]
mov.w  r4, #0x20000000
str    r0, [r4]
""", B, "data", False, {"r1": RAM + 0x100}, {RAM + 0x100: 0x11223344}, {B + 0x6},
        {"flip": 0xFFFFFFFF}),

    # corrupted sp: the external callee reads its stack argument through it
    "call_reads_stack_argument": ("""
nop
bl    0x08000800
add.w r4, r0, #1
""", B, "regs", False, {"sp": RAM + 0x1FF00}, {RAM + 0x1FF00: 5, RAM + 0x1FF10: 9},
        {B + 0x2, B + 0x6}, {"regs": "sp", "flip": 0x10, "stub": "0098" "7047"}),  # ldr r0, [sp] ; bx lr

    # review round 8: lr + 16 lands on target
    "lr_offset_target": ("""
ldr    r0, [r4]
add.w  r3, lr, #16
bx     r3
target:
add.w  r1, r0, #1
""", B, "data", False, {"r4": RAM + 0x100, "lr": 0x07FFFFF9}, {RAM + 0x100: 0x66}, {B + 0x8}, {}),

    # review round 9: r4 even, so r3 = -1 and r6 = r0
    "masked_offset_difference": ("""
ldr    r0, [r1]
bic.w  r2, r4, #1
add.w  r3, r4, #1
bic.w  r3, r3, #1
sub.w  r3, r3, r2
sub.w  r3, r3, #1
and.w  r6, r0, r3
add.w  r7, r6, #1
""", B, "data", False, {"r1": RAM + 0x200, "r4": RAM + 0x100}, {RAM + 0x200: 0x66},
        {B + 0x16, B + 0x1A}, {}),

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

# random cases where the fault cannot run (unreachable; only reachable through a blx
# whose random target never hits the callee: the fixed scenario covers that one)
INCONCLUSIVE_OK = {"unreachable_fault", "fault_in_indirect_callee"}
UNSUPPORTED_OK = {"corrupted_pc"}            # pc cannot be corrupted by this checker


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
        r = check_scenario(src, fault, model, opt.get("regs", ""), noalias, regs, mem,
                           flip=opt.get("flip", 0x80005A5A), stub_hex=opt.get("stub"))
        assert r.valid, f"{name}: fault not reached/activated ({r.summary()})"
        assert required <= r.observed, (f"{name}: scenario no longer exercises "
                                        f"{sorted(map(hex, required - r.observed))}")
        assert r.observed <= r.static, f"{name}: missed {sorted(map(hex, r.observed - r.static))}"
        assert not r.missed_exit, f"{name}: differs at exit but not tainted {sorted(r.missed_exit)}"
        assert not r.missed_mem, f"{name}: memory differs at exit but not tainted {sorted(r.missed_mem)}"
        if "mem_diff" in opt:
            assert r.mem_diff == opt["mem_diff"], f"{name}: bytes differing at exit {sorted(r.mem_diff)}"
        assert r.verdict == "PASS", r.verdict_line()
    t.__name__ = f"test_scenario_{name}"
    return t


def _random(name):
    def t():
        _need()
        src, fault, model, opts, _ = CASES[name]
        r = check(src, fault, model, opts.get("regs", ""), opts.get("noalias", False), trials=60)
        assert r.verdict != "UNSOUND", (f"{name}: missed {sorted(map(hex, r.missed))}"
                                        + (f", exit {sorted(r.missed_exit)}" if r.missed_exit else ""))
        if name in UNSUPPORTED_OK:
            assert r.verdict == "UNSUPPORTED", r.verdict_line()
        elif name not in INCONCLUSIVE_OK:
            assert r.verdict == "PASS", f"{name}: {r.verdict}\n{r.summary()}"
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


def test_skipped_it_fully_comparable():
    _need()
    src = SCENARIOS["it_skip_flags"][0]
    r = check_scenario(src, B + 0x2, "skip", "", False, {"r0": 0, "r1": 9, "r2": 7})
    assert (r.trials, r.reached, r.activated, r.full) == (1, 1, 1, 1), r.summary()


def test_stub_overlap_unsupported():
    _need()
    src = "0x08000800: ldr r0, [r4]\n0x08000802: bl 0x080007fe\n0x08000806: add.w r1, r0, #1\n"
    for r in (check(src, 0x08000800, trials=3), check_scenario(src, 0x08000800)):
        assert r.verdict == "UNSUPPORTED" and r.verdict_line().startswith(
            "UNSUPPORTED: external stub overlaps input code"), r.verdict_line()


def test_call_fault_after_callee_returns():
    """A data fault on a call to an external function corrupts the callee's results:
    the stub runs first (r1 = r1 ^ r0 = 6), then r0-r3 are flipped."""
    _need()
    src = "bl 0x08000800\nadd.w r2, r1, #1\nadd.w r3, r2, #1\n"
    r = check_scenario(src, B, "data", "", False, {"r0": 5, "r1": 3}, flip=1)
    got = {k: r.exit_values[k] for k in ("r0", "r1", "r2", "r3")}
    assert got == {"r0": (5, 4), "r1": (6, 7), "r2": (7, 8), "r3": (8, 9)}, got
    assert r.verdict == "PASS", r.verdict_line()


def test_exit_memory_compared():
    _need()
    src = "ldr r0, [r1]\nstr r0, [r4]\nmovs r0, #0\nstrb r0, [r4]\n"
    r = check(src, B, trials=40)
    assert r.mem_diff == {"r4 + 1", "r4 + 2", "r4 + 3"} and not r.missed_mem, r.summary()
    assert r.verdict == "PASS", r.verdict_line()
    # not vacuous: without the static exit memory the same differences are a miss
    from validate_concrete import _Stats, _static, run
    insns, lifted, k, res, corrupt, cm = _static(src, B, "data", "", False)
    init = {f"r{i}": 0 for i in range(13)}
    init.update(r1=RAM + 0x100, r4=RAM + 0x400, sp=RAM + 0x1F000)
    ram = bytearray(0x20000)
    ram[0x100:0x104] = (0x11223344).to_bytes(4, "little")
    g = run(insns, init, bytes(ram), None, "data", (), 0)
    f = run(insns, init, bytes(ram), k, "data", corrupt, 0xFFFFFFFF, corrupt_mem=cm)
    st = _Stats()
    st.add(g, f, lifted, B, init, exit_locs=())
    assert st.missed_mem == {"r4 + 1", "r4 + 2", "r4 + 3"}, st.missed_mem
    assert st.result(res, lifted).verdict == "UNSOUND"


def test_injection_unsupported():
    _need()
    r = check("nop\nmrs r0, APSR\nadd.w r1, r0, #1\n", B, "regs", "Q", trials=3)
    assert r.verdict_line() == "UNSUPPORTED: concrete injection for Q is not implemented.", \
        r.verdict_line()
    r = check_scenario("nop\nmov.w r0, #1\nadd.w r1, r0, #2\n", B, "regs", "pc")
    assert r.verdict == "UNSUPPORTED" and "pc" in r.note, r.verdict_line()


def test_stubs_overlapping_each_other():
    _need()
    src = "ldr r0, [r4]\nbl 0x08000800\nbl 0x08000802\nadd.w r1, r0, #1\n"
    r = check(src, B, trials=3)
    assert r.verdict == "UNSUPPORTED" and "overlap each other" in r.note, r.verdict_line()


def test_covered_absolute_locations():
    _need()
    from stage1.step4_domain import EMPTY, Loc
    from validate_concrete import covered
    locs = [Loc(EMPTY, 0x20000000, 4)]
    assert covered(0x20000000, locs, {}) and covered(0x20000003, locs, {})
    assert not covered(0x20000004, locs, {}) and not covered(0x20001000, locs, {})
    assert covered(0x00000001, [Loc(EMPTY, 0xFFFFFFFE, 4)], {})            # wraps around
    assert covered(0x20000105, [Loc(frozenset({"r4@in"}), 1, 3)], {"r4": 0x20000104})


def test_fault_induced_exception():
    """The faulted pointer leaves RAM: the faulty run raises at ldr r1, [r0]. Only the
    prefix is comparable; the raising instruction counts as behaving differently."""
    _need()
    src = "ldr r0, [r4]\nldr r1, [r0]\nadd.w r2, r1, #1\nadd.w r3, r2, #1\n"
    r = check_scenario(src, B, "data", "", False, {"r4": RAM + 0x100},
                       {RAM + 0x100: RAM + 0x200, RAM + 0x200: 5}, flip=0x80000000)
    assert (r.trials, r.reached, r.activated, r.full, r.partial, r.exceptions) == (1, 1, 1, 0, 1, 1), \
        r.summary()
    assert r.observed == {B + 0x2} and r.verdict == "PASS", (r.observed, r.verdict)
    assert r.verdict_line() == "PASS: No counterexample observed"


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
    "adds.w r1, r0, r2", "subs.w r1, r0, r2", "adcs.w r1, r0, r2", "sbcs.w r1, r0, r2",
    # LSR #32 (imm5 = 0): SLEIGH used a shift of 0 for the 32-bit MOV form (patched)
    "lsrs.w r1, r0, #32", "lsr.w r1, r0, #32", "asrs.w r1, r0, #32", "lsrs r1, r0, #32",
    "ands.w r1, r2, r0, lsr #32", "adds.w r1, r2, r0, lsr #32"]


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


def test_s_forms_match_hardware():
    """Each proposed flag-setting form computes the same registers as the original on
    the Cortex-M4 model, and leaves every flag outside its stated writes unchanged."""
    _need()
    import random
    from unicorn import Uc, UC_ARCH_ARM, UC_MODE_MCLASS, UC_MODE_THUMB
    from unicorn import arm_const as A
    from stage1.step2_lift import lift
    from stage1.step6_report import s_form_info
    rng = random.Random(5)
    regs = [getattr(A, f"UC_ARM_REG_R{i}") for i in range(13)] + [A.UC_ARM_REG_SP, A.UC_ARM_REG_LR]
    bits = {"NG": 31, "ZR": 30, "CY": 29, "OV": 28}

    def execute(insns, init, nzcv):
        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        uc.ctl_set_cpu_model(A.UC_CPU_ARM_CORTEX_M4)
        uc.mem_map(0x08000000, 0x1000)
        for i in insns:
            uc.mem_write(i.addr, i.raw)
        for r, v in zip(regs, init):
            uc.reg_write(r, v)
        uc.reg_write(A.UC_ARM_REG_XPSR, (nzcv << 28) | (1 << 24))
        uc.emu_start(insns[0].addr | 1, insns[-1].end, count=len(insns))
        return [uc.reg_read(r) for r in regs], uc.reg_read(A.UC_ARM_REG_XPSR) >> 28

    bad = []
    for text, cond, name in S_FORMS:
        if name is None:
            continue
        pre = f"it {cond}\n" if cond else ""
        orig = load_listing(pre + text)
        info = s_form_info(lift(orig)[-1])
        sf = load_listing(pre + info["text"])
        for _ in range(60):
            init = [rng.getrandbits(32) for _ in regs]
            init[13] = 0x20000000 + 4 * rng.randrange(1 << 10)     # sp: word aligned
            for i in (6, 7, 2):
                if rng.random() < 0.4:
                    init[i] = rng.choice([0, 1, 31, 32, 33])        # shift amounts
            nzcv = rng.getrandbits(4)
            ro, _ = execute(orig, init, nzcv)
            rs, fs = execute(sf, init, nzcv)
            kept = [f for f in bits if f not in info["must"] + info["may"]]
            if ro != rs or any((fs >> (bits[f] - 28)) & 1 != (nzcv >> (bits[f] - 28)) & 1 for f in kept):
                bad.append(f"{text} -> {info['text']}")
                break
    assert not bad, f"s-form differs from the original: {bad}"


if __name__ == "__main__":
    tests = ([("sleigh flags vs hardware", test_sleigh_flags_match_hardware),
              ("s-forms vs hardware", test_s_forms_match_hardware),
              ("unreachable fault -> INCONCLUSIVE", test_unreachable_is_inconclusive),
              ("fault-induced exception stats", test_fault_induced_exception),
              ("skipped IT: activated, fully comparable", test_skipped_it_fully_comparable),
              ("stub over the code -> UNSUPPORTED", test_stub_overlap_unsupported),
              ("call fault after the callee returns", test_call_fault_after_callee_returns),
              ("exit memory compared", test_exit_memory_compared),
              ("Q / pc injection -> UNSUPPORTED", test_injection_unsupported),
              ("stubs overlapping each other -> UNSUPPORTED", test_stubs_overlapping_each_other),
              ("covered(): absolute and entry-register locations", test_covered_absolute_locations)]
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

When both runs leave the snippet normally (a fully comparable trial), executions
are matched per instruction occurrence (k-th execution against k-th execution), so
code after a control divergence is checked too. When a run raises an exception or
hits the step limit (a partial-trace trial), only the common prefix up to the first
divergence is compared; an instruction that raises only in the faulty run counts as
behaving differently.

A trial counts only if the faulty run reached the fault site and the fault changed
the state there (activated). The verdict is
    PASS          no counterexample observed in any activated trial (evidence, not a proof)
    UNSOUND       an instruction or exit register differed but is not in the static result
    INCONCLUSIVE  no activated trial
    UNSUPPORTED   the snippet cannot be run as given (an external-call stub would
                  overlap its code)

External calls (bl to an address outside the snippet) run a stub placed at the call
target: eors r1, r0 ; bx lr by default, so r1 depends on r0.

Two ways to use it:
  random states   python3 tools/validate_concrete.py LISTING --fault ADDR [--model ...] [--trials N]
  fixed scenario  check_scenario(...) from Python, with chosen registers and memory
                  words, e.g. two pointers in memory that are equal (see tests/test_concrete.py)
"""
from __future__ import annotations

import argparse
import os
import random
import re
from array import array
import sys
from dataclasses import dataclass, field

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
    crashed: bool = False  # an exception (bad memory access, undefined instruction)
    hung: bool = False     # stopped by the step limit
    ram: bytes = b""       # RAM when the run stopped


def _byte_key(name: str):
    reg, _, off = name.partition(" + ")
    return (_reg_key(reg), int(off or 0))


def _reg_key(name: str):
    order = [f"r{i}" for i in range(13)] + ["sp", "lr", "NG", "ZR", "CY", "OV"]
    return (order.index(name), name) if name in order else (len(order), name)


def _bytes(names) -> str:
    return ", ".join(sorted(names, key=_byte_key))


@dataclass
class Result:
    verdict: str           # PASS | UNSOUND | INCONCLUSIVE
    static: set
    observed: set
    missed: set            # observed but not static
    missed_exit: set       # registers differing at exit but not in the static exit taint
    trials: int = 0
    reached: int = 0
    activated: int = 0     # = trials that count
    full: int = 0          # activated, both runs left the snippet normally
    partial: int = 0       # activated, a run raised or hit the step limit: prefix compared
    exceptions: int = 0    # the faulty run raised and the golden run did not
    hangs: int = 0         # the faulty run hit the step limit and the golden run did not
    note: str = ""         # reason for UNSUPPORTED
    mem_diff: set = field(default_factory=set)      # bytes differing at exit ('r4 + 1')
    missed_mem: set = field(default_factory=set)    # ... not in the static exit memory
    exit_values: dict = field(default_factory=dict)  # one-trial runs: reg -> (golden, faulty)

    @property
    def valid(self) -> int:
        return self.activated

    @property
    def ok(self) -> bool:
        return self.verdict == "PASS"

    def summary(self) -> str:
        s = (f"Total trials:              {self.trials:6d}\n"
             f"Fault site reached:        {self.reached:6d}\n"
             f"Fault activated:           {self.activated:6d}\n"
             f"Fully comparable trials:   {self.full:6d}\n"
             f"Partial-trace trials:      {self.partial:6d}\n"
             f"Fault-induced exceptions:  {self.exceptions:6d}")
        if self.hangs:
            s += f"\nFault-induced step-limit:  {self.hangs:6d}"
        if self.mem_diff:
            names = sorted(self.mem_diff, key=_byte_key)
            s += "\nDiffering bytes at exit:\n" + "\n".join(f"    {n}" for n in names[:24])
            if len(names) > 24:
                s += f"\n    ... {len(names) - 24} more"
        return s

    def exit_table(self) -> str:
        if not self.exit_values:
            return ""
        fmt = lambda v: str(v) if v < 0x10000 else f"{v:#010x}"  # noqa: E731
        rows = sorted(self.exit_values, key=_reg_key)
        return "Register  Golden      Faulty\n" + "\n".join(
            f"{r:<9} {fmt(self.exit_values[r][0]):<11} {fmt(self.exit_values[r][1])}" for r in rows)

    def verdict_line(self) -> str:
        if self.verdict == "PASS":
            return "PASS: No counterexample observed"
        if self.verdict == "UNSOUND":
            return ("UNSOUND: observed but not static: " + str(sorted(map(hex, self.missed)))
                    + (f"; differ at exit but not tainted: {sorted(self.missed_exit)}"
                       if self.missed_exit else "")
                    + (f"; memory differing at exit but not tainted: {_bytes(self.missed_mem)}"
                       if self.missed_mem else ""))
        if self.verdict == "UNSUPPORTED":
            return f"UNSUPPORTED: {self.note}"
        return "INCONCLUSIVE"


def snapshot(uc) -> dict:
    s = {n: uc.reg_read(r) for n, r in REGS.items()}
    xpsr = uc.reg_read(A.UC_ARM_REG_XPSR)
    for f, b in FLAGBIT.items():
        s[f] = (xpsr >> b) & 1
    return s


DEFAULT_STUB = bytes.fromhex("4140" "7047")      # eors r1, r0 ; bx lr


_BL = re.compile(r"^bl(eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al)?(\.w)?$")


def stub_sites(insns) -> list[int]:
    """Targets of direct calls that are not instructions of the snippet: a stub runs there."""
    code = {i.addr for i in insns}
    out = set()
    for i in insns:
        if _BL.match(i.mnem.lower()):          # bl / bleq (not bls, ble, blt: branches)
            tok = i.ops.split()[0] if i.ops else ""
            try:
                t = int(tok, 16) & ~1
            except ValueError:
                continue
            if t not in code:
                out.add(t)
    return sorted(out)


def stub_overlap(insns, stub: bytes) -> str | None:
    """Stubs placed at external call targets must not cover any instruction, each
    other, or the RAM that holds the test data."""
    sites = stub_sites(insns)
    for t in sites:
        hit = next((i for i in insns if i.addr < t + len(stub) and t < i.end), None)
        if hit is not None:
            return (f"external stub overlaps input code (stub at {t:#010x}..{t + len(stub) - 1:#010x}, "
                    f"instruction '{hit.text}' at {hit.addr:#010x})")
        if t < RAM + RAM_SZ and RAM < t + len(stub):
            return f"external stub at {t:#010x} overlaps the RAM used for test data"
    for a, b in zip(sites, sites[1:]):
        if b < a + len(stub):
            return (f"external stubs overlap each other (calls to {a:#010x} and {b:#010x}, "
                    f"stub size {len(stub)} bytes)")
    return None


def run(insns, init_regs, init_ram, fault, model, corrupt, flip, max_steps=20000,
        corrupt_mem=False, stub=DEFAULT_STUB) -> Run:
    """corrupt: registers XOR-ed with flip after the faulted instruction (data/regs);
    corrupt_mem: also XOR the bytes the faulted instruction stored (data fault on a store)."""
    lo = min(i.addr for i in insns) & ~0xFFF
    hi = (max(i.end for i in insns) + 0xFFF) & ~0xFFF
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    uc.ctl_set_cpu_model(A.UC_CPU_ARM_CORTEX_M4)        # DSP + FPU instructions
    uc.mem_map(lo, max(hi - lo, 0x1000))
    stubs = stub_sites(insns)
    problem = stub_overlap(insns, stub)
    if problem:
        raise ValueError(problem)
    pages = {p for a in stubs for p in range(a & ~0xFFF, ((a + len(stub) - 1) & ~0xFFF) + 1, 0x1000)}
    for page in sorted(pages):                  # every page a stub touches, once
        if not lo <= page < hi:
            uc.mem_map(page, 0x1000)
    for a in stubs:
        uc.mem_write(a, stub)
    for i in insns:
        uc.mem_write(i.addr, i.raw)
    in_stub = lambda a: any(s <= a < s + len(stub) for s in stubs)  # noqa: E731
    uc.mem_map(RAM, RAM_SZ)
    uc.mem_write(RAM, init_ram)
    for n, v in init_regs.items():
        uc.reg_write(REGS[n], v)
    if "lr" not in init_regs:                    # returning from the snippet ends the run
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
        if addr not in addrs and not in_stub(addr):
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
                    pc = uc.reg_read(A.UC_ARM_REG_PC) & ~1
                    if in_stub(pc):
                        # a call leaving the snippet: its outputs are the callee's
                        # results, so the corruption comes after the callee returns
                        uc.emu_start(pc | 1, f.end, count=max_steps)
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
    hung = not crashed and (len(trace) > max_steps or pc in addrs)
    normal = not crashed and not hung
    return Run(trace, snapshot(uc), normal, reached, crashed, hung,
               bytes(uc.mem_read(RAM, RAM_SZ)))


def activated(g: Run, f: Run, fault_addr) -> bool:
    """Did the fault change anything observable: registers, flags or stored bytes
    after the fault site or any later instruction, the instruction sequence, or how
    the run ended? A skipped IT changes nothing right after the fault site (the IT
    state is not visible to Unicorn's code hook); its effect shows in the predicated
    instructions that follow."""
    gi = next((n for n, (a, _, _) in enumerate(g.trace) if a == fault_addr), None)
    fi = next((n for n, (a, _, _) in enumerate(f.trace) if a == fault_addr), None)
    if gi is None or fi is None:
        return fi is not None and gi is None        # golden never ran it: state differs
    if len(g.trace) - gi != len(f.trace) - fi or g.normal != f.normal or g.final != f.final:
        return True
    return any(x != y for x, y in zip(g.trace[gi:], f.trace[fi:]))


def mem_diff(g: Run, f: Run) -> list[int]:
    """RAM bytes that differ when both runs have stopped."""
    out = []
    for c in range(0, min(len(g.ram), len(f.ram)), 256):
        if g.ram[c:c + 256] != f.ram[c:c + 256]:
            out += [RAM + c + i for i in range(256) if g.ram[c + i] != f.ram[c + i]]
    return out


def covered(addr: int, locs, init: dict) -> bool:
    """Is a concrete byte inside one of the static exit-tainted locations? Absolute
    locations (mem[0x20000000:4]) and entry-register locations (mem[r4@in+0x1:3])
    are evaluated; a location whose address cannot be evaluated from the entry
    registers (TOP, loaded pointers, unknown offsets) counts as covering every byte."""
    for loc in locs:
        if loc.base is None or loc.off is None:
            return True
        if not loc.base:                                   # absolute address
            start = loc.off & 0xFFFFFFFF
        elif len(loc.base) == 1:
            root = next(iter(loc.base))
            name = root[:-3] if root.endswith("@in") else None
            if name not in init:
                return True
            start = (init[name] + loc.off) & 0xFFFFFFFF
        else:
            return True
        if ((addr - start) & 0xFFFFFFFF) < loc.size:        # wraps around 2^32 too
            return True
    return False


def symbolic(addr: int, init: dict) -> str:
    """0x20003105 -> 'r4 + 1' (nearest entry register at or below the address);
    stack bytes just below the entry sp -> 'sp - 8'."""
    sp = init.get("sp")
    if sp is not None and sp - 0x400 <= addr < sp:
        return f"sp - {sp - addr}"
    best = min(((addr - v, n) for n, v in init.items() if n != "lr" and 0 <= addr - v < 0x1000),
               default=None)
    if best is None:
        return f"{addr:#010x}"
    return best[1] if best[0] == 0 else f"{best[1]} + {best[0]}"


def compare(g: Run, f: Run, lifted, fault_addr) -> tuple[set[int], set[str]]:
    """Instructions whose behaviour differed, and registers that differ at exit."""
    writes = {L.insn.addr: L.reg_writes | (CALLW if L.kind == "call" else set()) for L in lifted}
    mnem = {L.insn.addr: L.insn.mnem for L in lifted}
    observed: set[int] = set()
    exit_diff: set[str] = set()
    it_body = {L.insn.addr for L in lifted if L.conditional and L.kind not in ("cbranch",)}

    def differs(a, gs, gw, fs, fw, gp=None, fp=None):
        """Outputs of one execution differ: the registers/flags the instruction writes
        (statically, or dynamically in either run: a skipped IT makes moveq.n a movs
        that also sets flags) and the bytes it stores."""
        names = {w for w in writes[a] if w in gs}
        for pre, post in ((gp, gs), (fp, fs)):
            if pre is not None:
                names |= {k for k in post if k != "pc" and pre.get(k) != post[k]}
        return any(gs[w] != fs[w] for w in names) or gw != fw

    # the last entry of a run that crashed or hit the step limit did not complete
    gt = g.trace if g.normal else g.trace[:-1]
    ft = f.trace if f.normal else f.trace[:-1]

    def occurrences(trace):
        occ = {}
        for n, (a, st, w) in enumerate(trace):
            nxt = trace[n + 1][0] if n + 1 < len(trace) else None
            pre = trace[n - 1][1] if n > 0 else None
            occ.setdefault(a, []).append((st, w, nxt, pre))
        return occ

    # k-th execution against k-th execution. An instruction skipped by its IT
    # condition does not appear in Unicorn's trace at all, so it shows up as a
    # different count. An IT makes no decision itself: each predicated instruction
    # decides and is observed through its own count.
    occ_g, occ_f = occurrences(gt), occurrences(ft)
    full = g.normal and f.normal
    for a in occ_g.keys() | occ_f.keys():
        eg, ef = occ_g.get(a, []), occ_f.get(a, [])
        if full and len(eg) != len(ef):
            observed.add(a)                          # ran a different number of times
            continue
        decides = not mnem[a].startswith("it")
        for (gs, gw, gn, gp), (fs, fw, fn, fp) in zip(eg, ef):
            # next = None: left the snippet (full trace) or cut off (partial trace)
            if differs(a, gs, gw, fs, fw, gp, fp) or (
                    decides and gn != fn and (full or None not in (gn, fn))):
                observed.add(a)
                break
    if full:
        exit_diff = {r for r in g.final if r != "pc" and g.final[r] != f.final[r]}
    else:
        # partial trace: counts are cut off, so also take the first divergence of the
        # two instruction sequences (the instruction that decided it) and an
        # instruction that raised only in the faulty run
        start = next((n for n, (a, _, _) in enumerate(f.trace) if a == fault_addr), None)
        if start is not None:
            diverged = False
            for n in range(start + 1, min(len(gt), len(ft))):
                if gt[n][0] != ft[n][0]:
                    prev = gt[n - 1][0]
                    in_it = mnem[prev].startswith("it") or prev in it_body
                    observed.add(min(gt[n][0], ft[n][0]) if in_it else prev)
                    diverged = True
                    break
            last = len(f.trace) - 1
            if (f.crashed and not diverged and last > start and last < len(g.trace)
                    and g.trace[last][0] == f.trace[last][0]
                    and not (g.crashed and last == len(g.trace) - 1)):
                observed.add(f.trace[last][0])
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


def injection_problem(model: str, corrupt: list[str], corrupt_mem: bool) -> str | None:
    """Registers this checker can corrupt: r0-r12, sp, lr and the NZCV flags. With
    --model regs every named register must be among them. With a data fault the
    others (s0-s15, Q, GE after a call) are left alone, as long as something is
    corrupted."""
    missing = [n for n in corrupt if n not in REGS and n not in FLAGBIT]
    if model == "regs" and missing:
        return f"concrete injection for {', '.join(missing)} is not implemented."
    if model == "data" and corrupt and len(missing) == len(corrupt) and not corrupt_mem:
        return f"concrete injection for {', '.join(missing)} is not implemented."
    return None


class _Stats:
    def __init__(self):
        self.trials = self.reached = self.act = self.full = self.partial = 0
        self.exc = self.hangs = 0
        self.observed: set[int] = set()
        self.exit_diff: set[str] = set()
        self.mem_diff: set[str] = set()       # bytes differing at exit, as 'r4 + 1'
        self.missed_mem: set[str] = set()     # ... and not in the static exit memory
        self.exit_values: dict[str, tuple[int, int]] = {}

    def add(self, g: Run, f: Run, lifted, fault_addr, init=None, exit_locs=(),
            keep_values=False) -> None:
        self.trials += 1
        if not f.reached:
            return
        self.reached += 1
        if not activated(g, f, fault_addr):
            return
        self.act += 1
        if g.normal and f.normal:
            self.full += 1
        else:
            self.partial += 1
            self.exc += f.crashed and not g.crashed
            self.hangs += f.hung and not g.hung
        o, e = compare(g, f, lifted, fault_addr)
        self.observed |= o
        self.exit_diff |= e
        if g.normal and f.normal and init is not None:
            for a in mem_diff(g, f):
                name = symbolic(a, init)
                self.mem_diff.add(name)
                if not covered(a, exit_locs, init):
                    self.missed_mem.add(name)
        if keep_values:                       # one chosen state: show its exit registers
            self.exit_values = {r: (g.final[r], f.final[r]) for r in g.final
                                if r != "pc" and g.final[r] != f.final[r]}

    def result(self, res, lifted, unsupported: str | None = None) -> Result:
        static = {lifted[j].insn.addr for j in res.affected()}
        if unsupported:
            return Result("UNSUPPORTED", static, set(), set(), set(), note=unsupported)
        missed = self.observed - static
        missed_exit = self.exit_diff - set(res.exit_regs)
        if missed or missed_exit or self.missed_mem:
            verdict = "UNSOUND"
        elif self.act == 0:
            verdict = "INCONCLUSIVE"
        else:
            verdict = "PASS"
        return Result(verdict, static, self.observed, missed, missed_exit, self.trials,
                      self.reached, self.act, self.full, self.partial, self.exc, self.hangs,
                      mem_diff=self.mem_diff, missed_mem=self.missed_mem,
                      exit_values=self.exit_values)


def check_scenario(src, fault_addr, model="data", regs="", noalias=False, init_regs=None,
                   mem_words=None, flip=0x5A5A, max_steps=20000, stub_hex=None):
    """One concrete run pair from a chosen state. mem_words: {address: 32-bit value};
    stub_hex: Thumb code run at every external call target (default eors r1, r0; bx lr)."""
    insns, lifted, k, res, corrupt, corrupt_mem = _static(src, fault_addr, model, regs, noalias)
    stub = bytes.fromhex(stub_hex) if stub_hex else DEFAULT_STUB
    problem = stub_overlap(insns, stub) or injection_problem(model, corrupt, corrupt_mem)
    if problem:
        return _Stats().result(res, lifted, problem)
    init = {f"r{i}": 0 for i in range(13)}
    init.update(init_regs or {})
    init.setdefault("sp", RAM + RAM_SZ - 0x100)
    ram = bytearray(RAM_SZ)
    for a, v in (mem_words or {}).items():
        ram[a - RAM: a - RAM + 4] = (v & 0xFFFFFFFF).to_bytes(4, "little")
    g = run(insns, init, bytes(ram), None, model, (), 0, max_steps, stub=stub)
    f = run(insns, init, bytes(ram), k, model, corrupt, flip, max_steps, corrupt_mem, stub)
    st = _Stats()
    st.add(g, f, lifted, fault_addr, init, res.exit_locs, keep_values=True)
    return st.result(res, lifted)


def random_ram(rng) -> bytes:
    """Random memory with plenty of valid pointers, so that pointer-chasing code runs
    in the golden run: 40% of the words point into RAM, 15% are small integers,
    10% are zero, the rest random."""
    words = array("I", rng.randbytes(RAM_SZ))
    n = len(words)
    for i in rng.sample(range(n), n * 65 // 100):
        r = rng.random()
        words[i] = (RAM + 4 * rng.randrange(n - 64) if r < 0.615 else
                    rng.randrange(16) if r < 0.846 else 0)
    return words.tobytes()


def check(src, fault_addr, model="data", regs="", noalias=False, trials=300, seed=1,
          max_steps=20000):
    """Many run pairs from random states."""
    insns, lifted, k, res, corrupt, corrupt_mem = _static(src, fault_addr, model, regs, noalias)
    st = _Stats()
    problem = stub_overlap(insns, DEFAULT_STUB) or injection_problem(model, corrupt, corrupt_mem)
    if problem:
        return st.result(res, lifted, problem)
    rng = random.Random(seed)
    rams = [random_ram(rng) for _ in range(min(trials, 8))]     # memory images, reused
    for t in range(trials):
        if noalias:                               # disjoint buffers per base register
            init = {f"r{i}": RAM + i * 0x1000 + 4 * rng.randrange(256) for i in range(13)}
        else:
            init = {f"r{i}": RAM + 4 * rng.randrange(RAM_SZ // 4 - 64) for i in range(13)}
        for i in (2, 3, 5, 6, 7):                 # some small integers (counters, flags)
            if rng.random() < 0.5:
                init[f"r{i}"] = rng.randrange(8)
        init["sp"] = RAM + RAM_SZ - 0x100
        ram = rams[t % len(rams)]
        flip = rng.choice([1 << rng.randrange(32), rng.getrandbits(32) | 1])
        g = run(insns, init, ram, None, model, (), 0, max_steps)
        f = run(insns, init, ram, k, model, corrupt, flip, max_steps, corrupt_mem)
        st.add(g, f, lifted, fault_addr, init, res.exit_locs)
    return st.result(res, lifted)


def main():
    ap = argparse.ArgumentParser(description="concrete soundness check for Stage 1")
    ap.add_argument("listing")
    ap.add_argument("--fault", type=lambda s: int(s, 16), required=True)
    ap.add_argument("--model", default="data", choices=["data", "skip", "regs"])
    ap.add_argument("--regs", default="")
    ap.add_argument("--noalias", action="store_true")
    ap.add_argument("--trials", type=int, default=300)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--max-steps", type=int, default=20000,
                    help="instructions per run before it counts as hung (partial trace)")
    ap.add_argument("--init", default="", metavar="r0=5,r1=3",
                    help="one chosen state instead of random trials (other registers 0)")
    ap.add_argument("--mem", default="", metavar="ADDR=WORD,...",
                    help="32-bit words in RAM for the chosen state (hex or decimal)")
    ap.add_argument("--flip", type=lambda v: int(v, 0), default=0x5A5A,
                    help="XOR mask of the injected corruption in the chosen state")
    ap.add_argument("--stub", default=None, metavar="HEX",
                    help="Thumb code of the external callee (default: eors r1, r0; bx lr)")
    a = ap.parse_args()
    src = open(a.listing).read()
    if a.init or a.mem:
        pairs = lambda text: [kv.split("=") for kv in text.split(",") if kv.strip()]  # noqa: E731
        init = {k.strip(): int(v, 0) for k, v in pairs(a.init)}
        mem = {int(k, 0): int(v, 0) for k, v in pairs(a.mem)}
        r = check_scenario(src, a.fault, a.model, a.regs, a.noalias, init, mem, a.flip,
                           a.max_steps, a.stub)
    else:
        r = check(src, a.fault, a.model, a.regs, a.noalias, a.trials, a.seed, a.max_steps)
    print(f"static affected : {sorted(map(hex, r.static))}")
    if r.verdict != "UNSUPPORTED":
        print(f"observed differ : {sorted(map(hex, r.observed))}")
        print(r.summary())
        if r.exit_values:
            print()
            print(r.exit_table())
        print()
    print(r.verdict_line())
    sys.exit({"PASS": 0, "UNSOUND": 1, "INCONCLUSIVE": 2, "UNSUPPORTED": 3}[r.verdict])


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

cat > examples/review4/a_andzero.s <<'STAGE1_EOF'
ldr   r0, [r1]
and.w r3, r4, #0
orr.w r3, r3, #0x20000000
str   r0, [r3]
ldr   r6, [r5]
add.w r7, r6, #1
STAGE1_EOF

cat > examples/review4/b_corrupt_bx.s <<'STAGE1_EOF'
adr.w r3, target_a
orr.w r3, r3, #1
bx    r3
target_a:
mov.w r1, #10
b.n   done
target_b:
mov.w r2, #20
done:
add.w r4, r2, #1
STAGE1_EOF

cat > examples/review4/c_bleq.s <<'STAGE1_EOF'
ldr   r0, [r4]
cmp   r5, #0
it    eq
bleq  helper
add.w r1, r0, #1
b.n   done
helper:
mov.w r0, #0
bx    lr
done:
nop
STAGE1_EOF

cat > examples/review4/d_blvs.s <<'STAGE1_EOF'
ldr   r0, [r4]
cmp   r5, r6
mov.w r1, r0
it    vs
blvs  0x08000800
beq.n target
mov.w r2, #1
target:
nop
STAGE1_EOF

cat > examples/review4/e_bxvs.s <<'STAGE1_EOF'
ldr   r0, [r4]
cmp   r5, r6
mov.w r1, r0
it    vs
bxvs  lr
beq.n target
mov.w r2, #1
target:
bx    lr
STAGE1_EOF

cat > examples/review4/f_addw.s <<'STAGE1_EOF'
ldr   r0, [r4]
addw  r1, r0, #128
addw  r2, r0, #1665
cmp   r5, #0
bx    lr
STAGE1_EOF

cat > examples/review4/g_base800.s <<'STAGE1_EOF'
0x08000800: ldr   r0, [r4]
0x08000802: add.w r1, r0, #1
0x08000806: add.w r2, r1, #1
STAGE1_EOF

cat > examples/review4/h_exception.s <<'STAGE1_EOF'
ldr   r0, [r4]
ldr   r1, [r0]
add.w r2, r1, #1
add.w r3, r2, #1
STAGE1_EOF

cat > examples/review4/i_unreach_add.s <<'STAGE1_EOF'
b.n   done
add.w r0, r1, #1
done:
nop
STAGE1_EOF

cat > examples/review4/j_movs.s <<'STAGE1_EOF'
ldr   r0, [r4]
cmp   r5, #0
mov   r1, r0
bcs.n target
mov.w r2, #1
target:
nop
STAGE1_EOF

cat > examples/review5/a_bic.s <<'STAGE1_EOF'
ldr   r0, [r1]
bic.w r3, r4, #255
str   r0, [r3]
ldr   r6, [r5]
add.w r7, r6, #1
STAGE1_EOF

cat > examples/review5/b_bl_fault.s <<'STAGE1_EOF'
bl    helper
b.n   done
helper:
mov   r1, lr
add.w r2, r1, #1
bx    lr
done:
nop
STAGE1_EOF

cat > examples/review5/c_blx_internal.s <<'STAGE1_EOF'
ldr   r0, [r4]
ldr   r3, [r7]
cmp   r5, r6
mov.w r1, r0
blx   r3
b.n   done
helper:
beq.n ret
mov.w r2, #1
ret:
bx    lr
done:
nop
STAGE1_EOF

cat > examples/review5/d_region.s <<'STAGE1_EOF'
cmp   r5, #0
ldr   r0, [r4]
mov.w r1, r0
beq.n target
mov.w r2, #1
target:
nop
STAGE1_EOF

cat > examples/review5/e_itskip.s <<'STAGE1_EOF'
cmp    r0, #0
it     eq
moveq.n r1, #1
beq.n  done
mov.w  r2, #1
done:
nop
STAGE1_EOF

cat > examples/review5/f_stub_overlap.s <<'STAGE1_EOF'
0x08000800: ldr   r0, [r4]
0x08000802: bl    0x080007fe
0x08000806: add.w r1, r0, #1
STAGE1_EOF

cat > examples/review5/g_itcompare.s <<'STAGE1_EOF'
ldr    r0, [r4]
cmp    r0, #0
it     eq
moveq  r1, #1
add.w  r2, r1, #1
STAGE1_EOF

cat > examples/review6/a_skip_bl.s <<'STAGE1_EOF'
bl    helper
after_call:
add.w r1, r0, #1
b.n   done
helper:
mov.w r0, #7
b.n   after_call
done:
nop
STAGE1_EOF

cat > examples/review6/b_rsb.s <<'STAGE1_EOF'
ldr    r0, [r1]
rsb.w  r3, r4, #0
str    r0, [r3]
ldr    r6, [r5]
add.w  r7, r6, #1
STAGE1_EOF

cat > examples/review6/c_bic3.s <<'STAGE1_EOF'
ldrb  r0, [r1]
bic.w r3, r4, #3
strb  r0, [r3]
ldrb  r6, [r5]
add.w r7, r6, #1
STAGE1_EOF

cat > examples/review6/d_mixed_return.s <<'STAGE1_EOF'
ldr   r3, [r7]
blx   r3
after_call:
add.w r2, r0, #1
b.n   done
helper:
push  {lr}
str   r6, [r5]
ldr   r0, [r4]
pop   {pc}
done:
nop
STAGE1_EOF

cat > examples/review6/e_pc_fault.s <<'STAGE1_EOF'
nop
mov.w r0, #1
add.w r1, r0, #2
STAGE1_EOF

cat > examples/review6/f_call_data.s <<'STAGE1_EOF'
bl    0x08000800
add.w r2, r1, #1
add.w r3, r2, #1
STAGE1_EOF

cat > examples/review6/g_exit_mem.s <<'STAGE1_EOF'
ldr   r0, [r1]
str   r0, [r4]
movs  r0, #0
strb  r0, [r4]
STAGE1_EOF

cat > examples/review6/h_q.s <<'STAGE1_EOF'
nop
mrs   r0, APSR
add.w r1, r0, #1
STAGE1_EOF

cat > examples/review7/a_obs.s <<'STAGE1_EOF'
ldr    r0, [r4]
mov.w  r2, #0
and.w  r1, r2, r0, lsl #1
cmp    r5, #0
nop
STAGE1_EOF

cat > examples/review7/b_sp_call.s <<'STAGE1_EOF'
nop
bl    0x08000800
add.w r4, r0, #1
STAGE1_EOF

cat > examples/review7/c_abs_cover.s <<'STAGE1_EOF'
ldr    r0, [r1]
mov.w  r4, #0x20000000
str    r0, [r4]
STAGE1_EOF

cat > examples/review7/d_two_stubs.s <<'STAGE1_EOF'
ldr   r0, [r4]
bl    0x08000800
bl    0x08000802
add.w r1, r0, #1
STAGE1_EOF

cat > examples/review8/a_regs_obs.s <<'STAGE1_EOF'
add.w r0, r1, #1
add.w r2, r0, #1
cmp   r5, #0
nop
STAGE1_EOF

cat > examples/review8/b_lr_offset.s <<'STAGE1_EOF'
ldr    r0, [r4]
add.w  r3, lr, #16
bx     r3
target:
add.w  r1, r0, #1
STAGE1_EOF

cat > examples/review8/c_region_json.s <<'STAGE1_EOF'
ldr    r0, [r4]
add.w  r1, r0, #1
add.w  r2, r1, #1
add.w  r3, r2, #1
STAGE1_EOF

cat > examples/review9/a_mask_diff.s <<'STAGE1_EOF'
ldr    r0, [r1]
bic.w  r2, r4, #1
add.w  r3, r4, #1
bic.w  r3, r3, #1
sub.w  r3, r3, r2
sub.w  r3, r3, #1
and.w  r6, r0, r3
add.w  r7, r6, #1
STAGE1_EOF

chmod +x stage1_cli.py
echo "Stage 1 written to $(pwd): stage1/ stage1_cli.py tests/ tools/ examples/ requirements.txt"