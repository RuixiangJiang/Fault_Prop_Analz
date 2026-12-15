"""Step 1 - read the Stage-2 result and the input domain.

Stage 2 gives the converted program (patched_instructions), its monitor points and
the faults. Stage 3 also needs to know which inputs are valid: the benign flag set
of a monitor point is the set of NZCV values it shows over every valid input, and
without a domain almost every data-dependent flag can take every value.

Domain file (JSON)
    {
      "description": "...",
      "objects": {                                   buffers the function reads or writes
        "msg": {"size": 32, "align": 1},
        "a":   {"size": 512, "align": 2,
                "elements": {"type": "int16", "range": [-1664, 1664]}}
      },
      "registers": {"r0": "msg", "r1": "a"},         object name = its base address;
                                                     a number, or {"range": [lo, hi]};
                                                     every other register: any value
      "memory": [["0x20000000", "0x3fffffff"]],      where objects and the stack may lie
      "stack_bytes": 256,                            stack the function may use below sp
      "flags": "any"                                 NZCV at entry: "any" or 0-15
    }

Objects are disjoint and lie inside "memory"; their contents are given by
"elements" (type int8/uint8/int16/uint16/int32/uint32, little-endian, inclusive
range) or are unknown. The stack is one more object: sp at entry is 8-byte aligned
and has stack_bytes below it (plus 64 bytes above it for the caller's frame). lr at
entry is the caller's return address: odd (Thumb) and outside the listing.
"""
from __future__ import annotations

import json
import random
from dataclasses import dataclass, field

import z3

from ..stage1.step1_listing import Insn
from ..stage2.step1_load import rebuild_insns

ELEM = {"int8": (1, True), "uint8": (1, False), "int16": (2, True), "uint16": (2, False),
        "int32": (4, True), "uint32": (4, False)}
FLAG1 = ("NG", "ZR", "CY", "OV", "Q", "GE1", "GE2", "GE3", "GE4", "TB")
CALLER_AREA = 64          # bytes above sp at entry (the caller's frame) in the stack object
NEVER = 0x0F000000        # return address used by the concrete runs (as Stage 1/2 checkers)


class Stage3Error(Exception):
    pass


def _num(v) -> int:
    return int(v, 0) if isinstance(v, str) else int(v)


@dataclass
class ObjSpec:
    name: str
    size: int
    align: int = 1
    elem_type: str | None = None
    elem_range: tuple[int, int] | None = None

    @property
    def width(self) -> int:
        return ELEM[self.elem_type][0] if self.elem_type else 1

    @property
    def count(self) -> int:
        return self.size // self.width if self.elem_type else 0

    def values(self) -> list[int]:
        lo, hi = self.elem_range
        return list(range(lo, hi + 1))


@dataclass
class Domain:
    description: str
    objects: dict[str, ObjSpec]
    registers: dict                     # register -> object name | int | (lo, hi)
    memory: list[tuple[int, int]]
    stack_bytes: int
    flags: int | None                   # None = any
    code: tuple[int, int]               # [first address, end) of the listing
    bases: dict = field(default_factory=dict)        # object -> Z3 base address
    elems: dict = field(default_factory=dict)        # object -> [Z3 element]
    constraints: list = field(default_factory=list)
    ret: object = None                               # Z3 lr at entry
    _reg: dict = field(default_factory=dict)
    _bytes: dict = field(default_factory=dict)

    # ------------------------------------------------------------------ symbolic
    def build(self) -> "Domain":
        c = self.constraints
        for name, o in self.objects.items():
            b = z3.BitVec(f"base_{name}", 32)
            self.bases[name] = b
            end = z3.ZeroExt(1, b) + o.size                    # 33 bits: no wrap
            c.append(z3.Or([z3.And(z3.UGE(z3.ZeroExt(1, b), lo), z3.ULE(end, hi + 1))
                            for lo, hi in self.memory]))
            if o.align > 1:
                c.append(b & (o.align - 1) == 0)
            if o.elem_type:
                w, signed = ELEM[o.elem_type]
                lo, hi = o.elem_range
                es = [z3.BitVec(f"{name}[{i}]", 8 * w) for i in range(o.count)]
                self.elems[name] = es
                for e in es:
                    c.append(z3.And(e >= lo, e <= hi) if signed else
                             z3.And(z3.UGE(e, lo), z3.ULE(e, hi)))
        names = list(self.objects)
        for i, p in enumerate(names):
            for q in names[i + 1:]:
                bp, bq = z3.ZeroExt(1, self.bases[p]), z3.ZeroExt(1, self.bases[q])
                c.append(z3.Or(z3.ULE(bp + self.objects[p].size, bq),
                               z3.ULE(bq + self.objects[q].size, bp)))
        c.append(self.bases["stack"] & 7 == 0)
        self.ret = z3.BitVec("lr_at_entry", 32)
        c.append(z3.Extract(0, 0, self.ret) == 1)
        r = self.ret & ~1
        c.append(z3.Or(z3.ULT(r, self.code[0]), z3.UGE(r, self.code[1])))
        for name in [f"r{i}" for i in range(13)] + ["sp", "lr"]:   # their constraints now,
            self.reg_init(name, 32)                                  # before any solver use
        for name in FLAG1:
            self.reg_init(name, 8)
        return self

    def object_of_base(self, t) -> str | None:
        for name, b in self.bases.items():
            if z3.eq(t, b):
                return name
        return None

    def size(self, obj: str) -> int:
        return self.objects[obj].size

    def init_byte(self, obj: str, off: int):
        key = (obj, off)
        if key not in self._bytes:
            o = self.objects[obj]
            if o.elem_type and off < o.count * o.width:
                e = self.elems[obj][off // o.width]
                k = off % o.width
                self._bytes[key] = z3.Extract(8 * k + 7, 8 * k, e) if o.width > 1 else e
            else:
                self._bytes[key] = z3.BitVec(f"{obj}.byte{off}", 8)
        return self._bytes[key]

    def reg_init(self, name: str, bits: int):
        if name in self._reg:
            return self._reg[name]
        spec = self.registers.get(name)
        if name == "sp":
            v = self.bases["stack"] + self.stack_bytes
        elif name == "lr":
            v = self.ret
        elif isinstance(spec, str):
            v = self.bases[spec]
        elif isinstance(spec, int):
            v = z3.BitVecVal(spec & ((1 << bits) - 1), bits)
        else:
            v = z3.BitVec(f"in_{name}", bits)
            if isinstance(spec, tuple):
                self.constraints.append(z3.And(z3.UGE(v, spec[0]), z3.ULE(v, spec[1])))
            if name in FLAG1:
                bit = {"NG": 3, "ZR": 2, "CY": 1, "OV": 0}.get(name)
                if self.flags is not None and bit is not None:
                    self.constraints.append(v == (self.flags >> bit) & 1)
                else:
                    self.constraints.append(z3.ULE(v, 1))
        self._reg[name] = v
        return v

    # ------------------------------------------------------------------ concrete
    def sample(self, rng: random.Random, cover: int | None = None) -> dict:
        """A concrete valid input: object bases, element values, registers, NZCV.
        cover=r: element i of every object gets value number (r + i) of its range,
        so runs r = 0 .. |range|-1 put every value at every position."""
        bases: dict[str, int] = {}
        for name, o in self.objects.items():
            for _ in range(2000):
                lo, hi = rng.choice(self.memory)
                top = hi + 1 - o.size
                if top < lo:
                    continue
                b = rng.randrange(lo, top + 1)
                b -= b % (8 if name == "stack" else o.align)
                if b < lo:
                    continue
                if all(b + o.size <= bases[p] or bases[p] + self.objects[p].size <= b
                       for p in bases):
                    bases[name] = b
                    break
            else:
                raise Stage3Error(f"cannot place object {name} in the domain's memory")
        elems: dict[str, list[int]] = {}
        for name, o in self.objects.items():
            if o.elem_type:
                vals = o.values()
                if cover is None:
                    elems[name] = [rng.choice(vals) for _ in range(o.count)]
                else:
                    elems[name] = [vals[(cover + i) % len(vals)] for i in range(o.count)]
        regs: dict[str, int] = {}
        for r in [f"r{i}" for i in range(13)]:
            spec = self.registers.get(r)
            if isinstance(spec, str):
                regs[r] = bases[spec]
            elif isinstance(spec, int):
                regs[r] = spec & 0xFFFFFFFF
            elif isinstance(spec, tuple):
                regs[r] = rng.randint(spec[0], spec[1])
            else:
                regs[r] = rng.getrandbits(32)
        regs["sp"] = bases["stack"] + self.stack_bytes
        regs["lr"] = NEVER | 1
        nzcv = self.flags if self.flags is not None else rng.randrange(16)
        return {"bases": bases, "elems": elems, "regs": regs, "nzcv": nzcv}

    def memory_image(self, inp: dict, rng: random.Random) -> dict[int, bytes]:
        """Object contents of a concrete input: element bytes, random bytes elsewhere."""
        out = {}
        for name, o in self.objects.items():
            if o.elem_type:
                w = o.width
                data = b"".join((v & ((1 << 8 * w) - 1)).to_bytes(w, "little")
                                for v in inp["elems"][name])
                data += bytes(rng.getrandbits(8) for _ in range(o.size - len(data)))
            else:
                data = bytes(rng.getrandbits(8) for _ in range(o.size))
            out[inp["bases"][name]] = data
        return out


def load_domain(path_or_dict, code: tuple[int, int]) -> Domain:
    d = path_or_dict
    if isinstance(d, str):
        try:
            with open(d) as fh:
                d = json.load(fh)
        except (OSError, ValueError) as e:
            raise Stage3Error(f"{path_or_dict}: cannot read the domain ({e})")
    objs: dict[str, ObjSpec] = {}
    for name, o in d.get("objects", {}).items():
        if name == "stack":
            raise Stage3Error("object name 'stack' is reserved")
        e = o.get("elements")
        spec = ObjSpec(name, _num(o["size"]), _num(o.get("align", 1)))
        if e:
            if e["type"] not in ELEM:
                raise Stage3Error(f"object {name}: element type {e['type']} (use one of "
                                  f"{', '.join(ELEM)})")
            spec.elem_type = e["type"]
            spec.elem_range = (_num(e["range"][0]), _num(e["range"][1]))
            w, signed = ELEM[e["type"]]
            tlo, thi = (-(1 << 8 * w - 1), (1 << 8 * w - 1) - 1) if signed else (0, (1 << 8 * w) - 1)
            lo, hi = spec.elem_range
            if not tlo <= lo <= hi <= thi:
                raise Stage3Error(f"object {name}: element range [{lo}, {hi}] is empty or "
                                  f"outside {e['type']} [{tlo}, {thi}]")
            if spec.size % spec.width:
                raise Stage3Error(f"object {name}: size is not a multiple of the element size")
        objs[name] = spec
    stack = _num(d.get("stack_bytes", 256))
    objs["stack"] = ObjSpec("stack", stack + CALLER_AREA, 8)
    regs = {}
    for r, v in d.get("registers", {}).items():
        if r not in [f"r{i}" for i in range(13)]:
            raise Stage3Error(f"register {r}: only r0-r12 can be given (sp comes from the "
                              "stack, lr is the caller's return address)")
        try:
            if isinstance(v, str) and not v[:1].isdigit():
                if v not in objs or v == "stack":
                    raise Stage3Error(f"register {r}: no object named {v}")
                regs[r] = v
            elif isinstance(v, dict):
                regs[r] = (_num(v["range"][0]), _num(v["range"][1]))
            else:
                regs[r] = _num(v)
        except (KeyError, TypeError, ValueError, IndexError):
            raise Stage3Error(f"register {r}: {v!r} is not an object name, a number or "
                              '{"range": [lo, hi]}')
    mem = [(_num(lo), _num(hi)) for lo, hi in d.get("memory", [["0x20000000", "0x3fffffff"]])]
    flags = d.get("flags", "any")
    dom = Domain(d.get("description", ""), objs, regs, mem, stack,
                 None if flags == "any" else _num(flags), code).build()
    s = z3.Solver()
    s.add(*dom.constraints)
    if s.check() != z3.sat:
        raise Stage3Error("the domain has no valid input: no placement of the objects and the "
                          f"stack ({stack} + {CALLER_AREA} bytes) in the memory regions, or an "
                          "empty register range")
    return dom


@dataclass
class Stage2Input:
    path: str
    data: dict
    original: list[Insn]
    patched: list[Insn]
    monitors: list[dict]
    faults: list[dict]
    entry_points: list[int]


def load_stage2(path: str) -> Stage2Input:
    try:
        with open(path) as fh:
            d = json.load(fh)
    except (OSError, ValueError) as e:
        raise Stage3Error(f"{path}: cannot read JSON ({e})")
    if d.get("stage") != 2:
        raise Stage3Error(f"{path}: not a Stage-2 JSON (python -m fault_prop.stage2 ... --json)")
    if not (d.get("verification") or {}).get("ok"):
        raise Stage3Error(f"{path}: the Stage-2 result failed its static verification")
    return Stage2Input(path, d, rebuild_insns(d["instructions"]),
                       rebuild_insns(d["patched_instructions"]), d["monitors"], d["faults"],
                       d.get("entry_points") or [d["instructions"][0]["addr"]])
