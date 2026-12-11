"""Step 3 - encode every s-form and check it against the original instruction.

Stage 1 decides the s-form from the ARMv7-M encoding rules (s_form_info: text, size,
must/may flag writes). Here every proposed s-form is assembled with GNU as (after an
IT with its condition when the original is predicated), read back, lifted, and
compared with the original instruction:

    size       same size: patched in place; smaller (mul.w -> muls): in place plus a
               16-bit nop; larger (a 16-bit add r8, r1 needs adds.w): every later
               address would move, so it can only be converted in the assembly source
    flags      the lifted s-form must-writes / may-writes exactly the flags Stage 1
               stated, and reads no flag the original does not read (effective_read)
    registers  the same non-flag registers are written, and a concrete P-code run on
               random and edge-value inputs gives the same register values; every
               flag the s-form is not stated to write keeps its value

A difference is reported as ENCODING_MISMATCH (a bug in the s-form rules), never
silently patched.
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field

from ..stage1.step1_listing import ListingError, find_tool, load_listing
from ..stage1.step2_lift import FLAG_REGS, Lifted, lift, register_map
from ..stage1.step4_domain import _fold, flag_semantics, mask
from ..stage1.step6_report import classify_mnemonic, s_form_info

NOP16 = bytes.fromhex("00bf")          # nop (T1), little-endian halfword 0xbf00
ARCH_REGS = [f"r{i}" for i in range(13)] + ["sp", "lr"]
_EDGE = [0, 1, 2, 31, 32, 33, 255, 256, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0xFFFFFFFE]


@dataclass
class Encoding:
    idx: int                       # instruction index in the program
    text: str                      # s-form as assembled and disassembled ('adds.w r1, r0, #128')
    raw: bytes
    fit: str                       # 'same' | 'pad' (shorter: + nop) | 'longer' | 'none'
    must: list[str]
    may: list[str]
    lifted: Lifted | None = None   # the s-form, lifted standalone
    problems: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems


def have_gnu_as(tool_dir: str | None = None, prefix: str = "arm-none-eabi-") -> bool:
    return all(find_tool(prefix + t, tool_dir) for t in ("as", "ld", "objdump"))


# ------------------------------------------------------------------ concrete P-code run

_RMAP: dict | None = None


def _rmap() -> dict:
    global _RMAP
    if _RMAP is None:
        _RMAP = register_map()
    return _RMAP


def pcode_run(L: Lifted, inputs: dict[str, int]) -> dict[str, int]:
    """Concrete P-code interpreter for one data-processing instruction: registers in,
    registers out (byte-addressed register and unique spaces; a CBRANCH to the next
    instruction ends it, as an IT condition that fails)."""
    rmap = _rmap()
    reg = bytearray(max(o + n for o, n in rmap.values()) + 8)
    uniq: dict[int, int] = {}

    def put(v, val):
        val &= mask(v.size)
        if v.space == "register":
            reg[v.offset:v.offset + v.size] = val.to_bytes(v.size, "little")
        else:
            for b in range(v.size):
                uniq[v.offset + b] = (val >> (8 * b)) & 0xFF

    def get(v):
        if v.space == "const":
            return v.offset & mask(v.size)
        if v.space == "register":
            return int.from_bytes(reg[v.offset:v.offset + v.size], "little")
        return sum(uniq.get(v.offset + b, 0) << (8 * b) for b in range(v.size))

    for name, val in inputs.items():
        off, n = rmap[name]
        reg[off:off + n] = (val & mask(n)).to_bytes(n, "little")
    for op in L.ops:
        if op.opcode == "CBRANCH":
            if op.ins[0].space != "ram" or op.ins[0].offset != L.insn.end:
                raise ValueError(f"{L.insn.text}: unexpected CBRANCH")
            if get(op.ins[1]):
                break
            continue
        if op.out is None or op.opcode in ("LOAD", "STORE", "CALLOTHER") \
                or op.out.space not in ("register", "unique"):
            raise ValueError(f"{L.insn.text}: cannot interpret {op}")
        r = _fold(op.opcode, [get(v) for v in op.ins], [v.size for v in op.ins], op.out.size)
        if r is None:
            raise ValueError(f"{L.insn.text}: no concrete rule for {op.opcode}")
        put(op.out, r)
    return {n: int.from_bytes(reg[rmap[n][0]:rmap[n][0] + rmap[n][1]], "little") for n in inputs}


def semantic_mismatch(orig: Lifted, sform: Lifted, writes: list[str], trials: int = 200,
                      seed: int = 3) -> str | None:
    """Run the original and the s-form on the same random inputs (edge values
    included): every architectural register must end up the same, and every flag not
    in 'writes' must keep its value. Returns the first difference, or None."""
    rng = random.Random(seed)
    kept = [f for f in FLAG_REGS if f not in writes]
    for _ in range(trials):
        inp = {r: rng.choice(_EDGE) if rng.random() < 0.3 else rng.getrandbits(32) for r in ARCH_REGS}
        inp.update({f: rng.getrandbits(1) for f in FLAG_REGS})
        try:
            a, b = pcode_run(orig, inp), pcode_run(sform, inp)
        except ValueError as e:
            return f"P-code not comparable: {e}"
        diff = [r for r in ARCH_REGS if a[r] != b[r]] + [f for f in kept if b[f] != inp[f]]
        if diff:
            return (f"{orig.insn.text} vs {sform.insn.text}: {diff[0]} differs for inputs "
                    + ", ".join(f"{r}={inp[r]:#x}" for r in ARCH_REGS[:8]))
    return None


def compare(orig: Lifted, sform: Lifted, must: list[str], may: list[str],
            size: int | None = None, trials: int = 200) -> list[str]:
    """Everything step 3 (and step 5, on the patched program) checks for one pair."""
    out = []
    fo, fs = flag_semantics(orig), flag_semantics(sform)
    if size is not None and len(sform.insn.raw) != size:
        out.append(f"{sform.insn.text} is {len(sform.insn.raw)} bytes, Stage 1 stated {size}")
    if (fs["must_write"], fs["may_write"]) != (must, may):
        out.append(f"{sform.insn.text} must-writes {fs['must_write'] or '-'} and may-writes "
                   f"{fs['may_write'] or '-'}, Stage 1 stated {must or '-'} / {may or '-'}")
    new_reads = [f for f in fs["effective_read"] if f not in fo["effective_read"]]
    if new_reads:
        out.append(f"{sform.insn.text} reads {', '.join(new_reads)}, the original does not")
    flags = set(FLAG_REGS)
    if sform.reg_writes - flags != orig.reg_writes - flags:
        out.append(f"{sform.insn.text} writes {sorted(sform.reg_writes - flags)}, the original "
                   f"{sorted(orig.reg_writes - flags)}")
    if sform.has_load or sform.has_store or sform.kind != orig.kind:
        out.append(f"{sform.insn.text} is not a plain data-processing instruction")
    if not out:
        m = semantic_mismatch(orig, sform, must + may, trials)
        if m:
            out.append(m)
    return out


# ------------------------------------------------------------------ assemble the s-forms

def _it_cond(L: Lifted) -> str:
    return classify_mnemonic(L.insn.mnem)["cond"]


def assemble(lines: list[tuple[str, str]], tool_dir: str | None = None) -> list[Lifted]:
    """Assemble (IT condition or '', instruction text) pairs in one GNU as run and lift
    the result (a predicated instruction is lifted after its IT, so SLEIGH sees it as
    predicated); return one Lifted per pair, the IT instructions dropped."""
    src = []
    for cond, text in lines:
        if cond:
            src.append(f"it {cond}")
        src.append(text)
    lifted = lift(load_listing("\n".join(src) + "\n", tool_dir=tool_dir))
    body = [L for L in lifted if L.insn.mnem != "it"]
    if len(body) != len(lines):
        raise ListingError(f"{len(lines)} s-forms assembled to {len(body)} instructions")
    return body


def encode_s_forms(lifted: list[Lifted], ks: list[int], tool_dir: str | None = None) -> dict[int, Encoding]:
    """Encodings of the s-forms of instructions ks (the 'potentially_available' ones;
    others are skipped). Raises ListingError if GNU as is missing or rejects one."""
    todo = [k for k in ks if s_form_info(lifted[k])["class"] == "potentially_available"]
    if not todo:
        return {}
    infos = {k: s_form_info(lifted[k]) for k in todo}
    lines = [(_it_cond(lifted[k]) if lifted[k].conditional else "", infos[k]["text"]) for k in todo]
    try:
        body: list = assemble(lines, tool_dir)
    except ListingError:                 # one at a time, to find the one GNU as rejects
        body = []
        for line in lines:
            try:
                body += assemble([line], tool_dir)
            except ListingError as e:
                body.append(e)
    out: dict[int, Encoding] = {}
    for k, S in zip(todo, body):
        L, info = lifted[k], infos[k]
        if isinstance(S, ListingError):
            first = str(S).strip().splitlines()[-1] if str(S).strip() else "error"
            out[k] = Encoding(k, info["text"], b"", "none", info["must"], info["may"], None,
                              [f"GNU as rejects {info['text']}: {first}"])
            continue
        n0, n1 = len(L.insn.raw), len(S.insn.raw)
        fit = "same" if n1 == n0 else "longer" if n1 > n0 else "pad"
        enc = Encoding(k, S.insn.text, S.insn.raw, fit, info["must"], info["may"], S)
        if fit == "pad" and (L.conditional or n0 - n1 != 2):
            enc.problems.append(f"{S.insn.text} is shorter than {L.insn.text} and cannot be "
                                "padded with one 16-bit nop here")
        enc.problems += compare(L, S, info["must"], info["may"], info["size"])
        out[k] = enc
    return out
