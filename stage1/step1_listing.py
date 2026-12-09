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
